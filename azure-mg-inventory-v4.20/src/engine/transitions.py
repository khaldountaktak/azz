"""Pure in-memory operation rehearsal. Models observed IDs, scope and references.
Not an Azure emulator: no RBAC evaluation, deployments, propagation or write calls.
"""
import copy
import uuid
from collections import Counter
from ..focused import norm, within, MG
from ..inventory import prop
from ..providers.rbac import permissions_signature,role_index
from ..providers.policy import compare_projected

KIND={'create-policyDefinitions':'definitions','create-policySetDefinitions':'definitions','create-role-definition':'role_definitions','create-policy-assignment':'policies','create-role-assignment':'roles','create-exemption':'exemptions'}

def simulate(bundle, plan):
    a=bundle['analysis']; sub='/subscriptions/'+a['subscription']; delta=a['delta']; parent=a['source']
    tables={k:{norm(r['id']):copy.deepcopy(r) for r in delta[k]['retained']+delta[k]['lost']} for k in ('policies','roles','exemptions')}
    tables.update(definitions={norm(r['id']):copy.deepcopy(r) for r in bundle['definitions']},role_definitions={norm(r['id']):copy.deepcopy(r) for r in bundle['roles']})
    originals=copy.deepcopy(tables); journal=[]; outputs={}; errors=[]; trace=[]
    parents={norm(n['id']):norm(n.get('parent')) for n in bundle['topology'] or []}
    def chain():
        c={norm(sub),'/',norm(MG+bundle['metadata']['tenant_id'])};p=norm(MG+parent)
        while p in parents and p not in c:c.add(p);p=parents[p]
        return c
    def definition_access(did,anc):
        k=norm(did);return k in tables['definitions'] and (k.startswith('/providers/microsoft.authorization/') or k.split('/providers/microsoft.authorization/')[0] in anc)
    version_targets={norm(v['replacement']):v for v in plan.get('version_relocations',{}).values()}
    from ..providers.versions import selector_matches,analysis_definition,with_planned_version
    def definition_tree(did,anc,seen=(),selector=None):
        k=norm(did)
        if k in seen or not definition_access(did,anc):return False
        d=tables['definitions'][k]
        if k in version_targets:
            v=prop(d,'version');expected=version_targets[k].get('versions',[version_targets[k]['version']])
            if v!=version_targets[k]['version'] or prop(d,'versions',[v])!=expected:return False
            try:d,_=analysis_definition({'definitionVersion':selector},d)
            except ValueError:return False
        return all(definition_tree(m.get('policyDefinitionId'),anc,seen+(k,),m.get('definitionVersion')) for m in prop(d,'policyDefinitions',[]) or [])
    def role_access(r,anc):
        rd=role_index(list(tables['role_definitions'].values())).get(norm(prop(r,'roleDefinitionId')).rsplit('/',1)[-1]);scope=prop(r,'scope')
        return rd and any(norm(s) in anc or within(scope,s) for s in prop(rd,'assignableScopes',[]) or [] if s)
    def counts():return {k:len(tables[k]) for k in ('policies','roles','exemptions')}
    def addtrace(step,kind,phase,detail,checks=None):trace.append(dict(step=step,kind=kind,phase=phase,parent=parent,counts=counts(),detail=detail,checks=checks or []))
    def references():
        anc=chain();issues=[]
        for r in tables['policies'].values():
            if not definition_tree(prop(r,'policyDefinitionId'),anc,selector=prop(r,'definitionVersion')):issues.append('Policy definition unavailable in '+parent+': '+r['id'])
        for r in tables['roles'].values():
            if not role_access(r,anc):issues.append('Role unavailable in '+parent+': '+r['id'])
        for r in tables['exemptions'].values():
            if norm(prop(r,'policyAssignmentId')) not in tables['policies']:issues.append('Exemption assignment unavailable: '+r['id'])
        return issues
    def runtime(v):
        if isinstance(v,dict):
            if '$operation' in v:
                if v.get('path')!='identity.principalId' or v['$operation'] not in outputs:raise ValueError('Unresolved simulated identity reference')
                return outputs[v['$operation']]
            return {k:runtime(x) for k,x in v.items()}
        if isinstance(v,list):return [runtime(x) for x in v]
        return v
    addtrace('BASELINE','observed governance','baseline','Source parent and observed inherited/local assignments.')
    for op in plan['operations']:
        oid=op['id'];kind=op['kind'];rid=norm(op['resource_id']);checks=[]
        try:
            if not set(op['depends_on'])<={j['id'] for j in journal}:raise ValueError('Operation dependencies not completed')
            if kind=='move-subscription':
                if parent!=a['source']:raise ValueError('Unexpected current parent')
                for k in ('policies','roles','exemptions'):
                    for r in delta[k]['lost']:tables[k].pop(norm(r['id']),None)
                    for r in delta[k]['gained']:tables[k][norm(r['id'])]=copy.deepcopy(r)
                parent=a['target'];checks=references()
                if checks:raise ValueError('; '.join(checks))
                detail='Change only pilot parent; remove lost inheritance and add destination inheritance. Other hierarchy nodes are unchanged.'
            elif kind=='extend-role-assignable-scopes':
                from ..providers.role_extension import payloads,valid_update
                original=tables['role_definitions'].get(rid)
                if not original or not valid_update(op,sub):raise ValueError('Shared role extension is not a valid exact-scope append')
                before,after=payloads(original,sub)
                if before!=op['rollback']['body'] or after!=op['body']:raise ValueError('Role scope extension differs from observed definition')
                tables['role_definitions'][rid]={'id':original['id'],**copy.deepcopy(after)}
                detail='Preserve existing role ID and permission blocks; append only migrating subscription to assignable scopes. No access grant created by this update.'
            elif kind=='retire-role-assignment':
                original=tables['roles'].get(rid); info=plan.get('retired_roles',{}).get(rid,{})
                repl=next((x for x in plan['operations'] if x['id']==info.get('replacement_operation')),None)
                new=tables['roles'].get(norm(repl['resource_id'])) if repl else None
                if not original or not new:raise ValueError('Original or replacement grant missing')
                for field in ('principalId','principalType','scope','condition','conditionVersion','delegatedManagedIdentityResourceId'):
                    if norm(prop(original,field))!=norm(prop(new,field)):raise ValueError('Replacement changes grant '+field)
                defs_index=role_index(list(tables['role_definitions'].values()))
                sig=lambda r:permissions_signature(defs_index.get(norm(prop(r,'roleDefinitionId')).rsplit('/',1)[-1],{}))
                if not sig(original) or sig(original)!=sig(new) or sig(original)!=info.get('permission_signature') or not role_access(new,chain()):raise ValueError('Replacement permission blocks unavailable or unequal')
                del tables['roles'][rid];detail='Retire exact original local grant only after simulated equivalent replacement. Real execution requires verification of live effective access and propagation.'
            elif kind in ('create-policy-definition-version','create-initiative-version'):
                base=rid.rsplit('/versions/',1)[0];original=tables['definitions'].get(base)
                if not original:raise ValueError('Versioned base definition is missing')
                row={'id':op['resource_id'],**runtime(op['body'])}
                if any(not definition_tree(m.get('policyDefinitionId'),chain(),selector=m.get('definitionVersion')) for m in prop(row,'policyDefinitions',[]) or []):raise ValueError('Historical initiative member not available')
                tables['definitions'][base]=with_planned_version(original,row)
                detail='Prepare exact historical version; verify complete catalog before any dependent assignment.'
            else:
                t=KIND[kind]
                if rid in tables[t]:raise ValueError('Simulated object collision')
                body=runtime(op['body']);row={'id':op['resource_id'],'scope':op['resource_id'].rsplit('/providers/Microsoft.Authorization/',1)[0],**body}
                anc=chain()
                if t=='definitions' and any(not definition_tree(m.get('policyDefinitionId'),anc,selector=m.get('definitionVersion')) for m in prop(row,'policyDefinitions',[]) or []):raise ValueError('Initiative member not available at preparation stage')
                if t=='policies' and not definition_tree(prop(row,'policyDefinitionId'),anc,selector=prop(row,'definitionVersion')):raise ValueError('Policy definition unavailable when assignment is created')
                if t=='roles' and not role_access(row,anc):raise ValueError('Role not assignable when grant is created')
                if t=='exemptions' and norm(prop(row,'policyAssignmentId')) not in tables['policies']:raise ValueError('Exemption assignment unavailable when created')
                if t=='policies' and row.get('identity',{}).get('type')=='SystemAssigned':
                    # Stable fictional identity for this rehearsal only. Never persisted
                    # into the real ARM body or reused for live execution.
                    principal=str(uuid.uuid5(uuid.NAMESPACE_URL,'simulation-only|'+rid));outputs[oid]=principal;row['identity']['principalId']=principal
                tables[t][rid]=row;detail=op['resource_id']
                if oid in outputs:detail+=' (new simulated principal; real apply must bind actual response)'
            journal.append({'id':oid,'kind':kind,'status':'SIMULATED','resource_id':op['resource_id']})
            addtrace(oid,kind,op['phase'],detail,['Dependencies satisfied','References checked for current scope'])
        except (KeyError,ValueError,TypeError) as exc:
            errors.append(oid+': '+str(exc));addtrace(oid,kind,op['phase'],str(exc),['FAILED']);break
    if not errors:
        errors.extend(references())
        for k,expected in [('policies','policy_assignment_ids'),('roles','role_assignment_ids'),('exemptions','exemption_ids')]:
            if set(tables[k])!={norm(x) for x in plan['expected'][expected]}:errors.append('Expected '+k+' IDs differ from simulated state')
        if parent!=plan['expected']['parent']:errors.append('Expected parent differs')
        # Independently check source policy obligations against actual planned result.
        choices={norm(c['object']):c for c in plan['changes'] if c['kind']=='policies'}
        replacements=plan.get('replacement_assignments',{})
        for r in delta['policies']['lost']:
            k=norm(r['id']);c=choices.get(k,{})
            if c.get('action') in ('ACCEPT_LOSS','NOT_APPLICABLE'):continue
            v=tables['policies'].get(norm(replacements.get(k)))
            if v is None:errors.append('Missing policy preservation mapping: '+r['id']);continue
            if c.get('action')=='REUSE' and compare_projected(r,v,bundle,list(tables['definitions'].values()))=='UNKNOWN':errors.append('Unproven policy reuse: '+r['id'])
        # Verify that observed lost grants still have a matching pilot grant, including
        # runtime identity replacement and exact narrowed scope. This is not effective access.
        roledefs=role_index(list(tables['role_definitions'].values())); oldroles=role_index(bundle['roles'])
        old_to_new={}
        for i in bundle['identities']:
            oldid=i['identity'].get('principalId');newid=replacements.get(norm(i['assignmentId']))
            rr=tables['policies'].get(norm(newid),{}) if newid else {}
            newprincipal=(rr.get('identity') or {}).get('principalId')
            if oldid and newprincipal:old_to_new[norm(oldid)]=norm(newprincipal)
        role_choices={norm(c['object']):c for c in plan['changes'] if c['kind']=='roles'}
        for r in delta['roles']['lost']:
            if role_choices.get(norm(r['id']),{}).get('action')=='ACCEPT_LOSS':continue
            rid=norm(prop(r,'roleDefinitionId')).rsplit('/',1)[-1];rd=oldroles.get(rid,{});principal=old_to_new.get(norm(prop(r,'principalId')),norm(prop(r,'principalId')));scope=prop(r,'scope');scope=scope if within(scope,sub) else sub
            def same(q):
                qid=norm(prop(q,'roleDefinitionId')).rsplit('/',1)[-1];qd=roledefs.get(qid,{});sig=permissions_signature(rd)
                s=prop(q,'scope');covers=within(scope,s) or norm(s) in chain()
                return covers and norm(prop(q,'principalId'))==principal and all(prop(r,f)==prop(q,f) for f in ('condition','conditionVersion','delegatedManagedIdentityResourceId')) and (qid==rid or sig is not None and sig==permissions_signature(qd))
            if not any(same(q) for q in tables['roles'].values()):errors.append('Missing preserved observed grant: '+r['id'])
        addtrace('FINAL','expected-state verification','validation','Compare simulated parent, assignment IDs and supported preservation obligations.', ['PASSED'] if not errors else errors[:])
    return {'status':'FAILED' if errors else 'SIMULATED_MATCH','errors':errors,'trace':trace,'journal':journal,'final_counts':counts(),'azure_writes':0,'limitations':'In-memory reference and scope model only. No live permissions, policy evaluation, propagation, deployment or remediation; requires real preflight and executor.'}
