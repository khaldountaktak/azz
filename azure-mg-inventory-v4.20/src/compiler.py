"""Offline compiler. Produces typed ARM requests, never dispatches them."""
import copy
import json
import re
import uuid
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from .review import digest, enhance
from .planner import build_plan
from .inventory import prop
from .focused import MG, norm, within
from .conflicts import expand, scan, assess

GATES = {
    'authorization': 'Change ticket, governance owner and CAB approval; confirm pilot scope.',
    'visibility': 'Verify collection coverage, inaccessible ancestors, PIM, deny assignments and group memberships.',
    'versions': 'Verify effective definition and initiative member versions and complex policy applicability; record evidence.',
    'operations': 'Validate existing workload deployments, quota/reservation impact and application owner acceptance.',
    'gitops': 'Confirm Terraform/input-generator reconciliation and change freeze.',
    'rollback': 'Confirm source remains available, return permissions, compensating actions and rollback criteria.',
}
ACTIONS = ['PENDING','KEEP','REUSE','RECREATE','REMAP','ACCEPT_LOSS','MANUAL','BLOCK']
MG_RE = re.compile(r'^[A-Za-z0-9_.()-]{1,90}$')
AUTH='/providers/Microsoft.Authorization/'

def read(path): return json.loads(path.read_text(encoding='utf-8'))
def write(path,obj):
    # Local private atomic replace. A failed write cannot leave a half-written plan.
    fd,tmp=tempfile.mkstemp(prefix='.'+path.name+'.',dir=path.parent)
    try:
        with os.fdopen(fd,'w',encoding='utf-8') as f:
            json.dump(obj,f,indent=2);f.write('\n');f.flush();os.fsync(f.fileno())
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)
def rows(snapshot,folders):
    return [read(p) for folder in folders for p in sorted((snapshot/folder).glob('*.json'))]

def load(snapshot):
    a=read(snapshot/'migration-impact.json'); meta=read(snapshot/'metadata.json')
    errors=read(snapshot/'errors.json'); topology=read(snapshot/'topology.json') if (snapshot/'topology.json').exists() else None
    defs=rows(snapshot,['policies/'+x for x in ('builtin','custom','initiatives','other')]); roles=rows(snapshot,['iam/role-definitions']); ids=read(snapshot/'iam/managed-identities.json')
    plan=enhance(build_plan(a,errors,defs,roles,ids,topology),a,defs,topology)
    return dict(analysis=a,metadata=meta,errors=errors,topology=topology,definitions=defs,roles=roles,identities=ids,plan=plan,resources=read(snapshot/'scope-data/resources.json') if (snapshot/'scope-data/resources.json').exists() else None)

def template(plan, meta=None, roles=None, identities=None):
    # Bind the full rebuilt task register (including evidence instructions) and inventory fingerprint.
    reg=copy.deepcopy(plan['decision_register']); reg['schema_version']=2
    reg['tenant']= (meta or {}).get('tenant_id',''); reg['snapshot_timestamp']=(meta or {}).get('timestamp','')
    reg['plan_fingerprint']=digest({'original':reg['plan_fingerprint'],'tasks':plan['steps'],'blockers':plan['blockers'],'tenant':reg['tenant'],'timestamp':reg['snapshot_timestamp'],'roles':sorted(roles or [],key=lambda r:norm(r['id'])),'identities':sorted(identities or [],key=lambda r:norm(r['assignmentId']))})
    reg['gates']=[dict(id=k,description=v,approved=False,reviewer='',evidence='') for k,v in GATES.items()]
    for d in reg['decisions']:
        s=next(s for s in plan['steps'] if s['id']==d['task_id']); d.update(task=s['action'],detail=s['detail'],role_assignment_ids=[])
    return reg

def approved(d): return d.get('approved') is True and isinstance(d.get('reviewer'),str) and bool(d['reviewer'].strip()) and isinstance(d.get('rationale'),str) and bool(d['rationale'].strip())

def compile_plan(bundle, decisions, max_age_hours=24, now=None, automatic=False, privileged_grants=None, retained_role_replacements=None, planning_profile=None, admin_preserve=None):
    admin_preserve=admin_preserve or set(); privileged_grants=privileged_grants or set(); privileged_candidates={}; retained_role_replacements=retained_role_replacements or set(); replacement_candidates={}; retired_roles={}; planning_profile=planning_profile or {}
    propose_access=automatic and not planning_profile.get('review_each_access_change',False)
    access_proposals=[]
    a=bundle['analysis']; meta=bundle['metadata']; plan=bundle['plan']; expected=template(plan,meta,bundle['roles'],bundle['identities']); blockers=[]; ops=[]; manual=[]
    def block(msg): blockers.append(msg)
    def uid(s): return str(uuid.UUID(s))
    sid=uid(a['subscription']); tenant=uid(meta['tenant_id']); sub='/subscriptions/'+sid; source=a['source']; target=a['target']
    if not all(isinstance(v,str) and MG_RE.fullmatch(v) for v in (source,target)) or norm(source)==norm(target): raise ValueError('Invalid source/target')
    for k in ('schema_version','plan_fingerprint','tenant','subscription','source','target','snapshot_timestamp'):
        if decisions.get(k)!=expected[k]: raise ValueError('Decision register does not match snapshot: '+k)
    def exact_map(items,key,reference):
        if not isinstance(items,list): raise ValueError('Expected list: '+key)
        idx={x[key]:x for x in items}
        if len(idx)!=len(items) or set(idx)!=set(x[key] for x in reference): raise ValueError('Missing, duplicate or unexpected '+key)
        return idx
    dr=exact_map(decisions.get('decisions'), 'task_id',expected['decisions']); gr=exact_map(decisions.get('gates'),'id',expected['gates'])
    def selected(d):
        return (d.get('automatic_proposal') is True if automatic else approved(d))
    for d in expected['decisions']:
        r=dr[d['task_id']]
        if r.get('object')!=d['object']: raise ValueError('Decision object changed: '+d['task_id'])
        if not selected(r) or r.get('action') not in ACTIONS[1:-1]: block('Pending or blocked decision '+d['task_id']+': '+d['task'])
    for k,g in gr.items():
        if not automatic and not approved({**g,'rationale':g.get('evidence')}): block('Preflight evidence missing: '+k)
    now=now or datetime.now(timezone.utc); ts=datetime.fromisoformat(meta['timestamp']); age=(now-ts).total_seconds()/3600
    if age<0 or age>max_age_hours: block('Snapshot is stale or future dated; collect again and review new register.')
    if bundle['errors'] or meta.get('error_count') or a.get('observed_only'): block('A fresh prospective inventory without collection errors is required.')
    if not meta.get('detailed_states'): block('Detailed compliance baseline required; rerun without --summary-only.')
    delta=a['delta']
    for kind in ('policies','roles','exemptions'):
        if delta.get(kind,{}).get('status')!='observed-projection': block('Unknown '+kind+' projection')
    topo=bundle['topology'] or []; parents={norm(n['id']):norm(n.get('parent')) for n in topo}
    if parents.get(norm(sub))!=norm(MG+source) or norm(MG+target) not in parents: block('Topology does not establish source membership and target presence.')
    def ancestry(mg):
        result=set(); cursor=norm(MG+mg)
        while cursor in parents and cursor not in result:
            result.add(cursor); cursor=parents[cursor]
        return result|{norm(sub),'/'}
    old,new=ancestry(source),ancestry(target)
    # Tenant root ID is the tenant ID, so a resolved root-scoped definition is
    # available to both branches without making a direct root MG read.
    old.add(norm(MG+tenant));new.add(norm(MG+tenant))
    if automatic and topo:
        # A visible topology is authoritative only within its collected root. A common
        # ancestor above that root must be observed consistently at both endpoints.
        from .scope_checks import validate_projection
        for issue in validate_projection(a,topo,tenant): block(issue)
    defs={norm(x['id']):x for x in bundle['definitions']}; roledefs={norm(x['id']).rsplit('/',1)[-1]:x for x in bundle['roles']}
    def available(did,anc):
        k=norm(did); base=k.split('/providers/microsoft.authorization/')[0]; return bool(k.startswith('/providers/microsoft.authorization/') or base in anc)
    def role_available(rd,anc): return any(norm(s) in anc for s in prop(rd,'assignableScopes',[]) or [])
    def add(kind,rid,body,dependencies=(),phase='prepare',method='PUT',api='2023-04-01',rollback=None):
        oid='O%03d'%(len(ops)+1); ops.append(dict(id=oid,kind=kind,phase=phase,method=method,resource_id=rid,api_version=api,body=body,depends_on=list(dict.fromkeys(dependencies)),precondition='Must not already exist; compare live state before any write.' if phase=='prepare' else 'Revalidate parent and approved prerequisites before move.',rollback=rollback)); return oid
    def newname(id): return 'mig-'+digest(norm(id))[:20]
    def getrole(r): return roledefs.get(norm(prop(r,'roleDefinitionId')).rsplit('/',1)[-1])
    # One primary decision per object; secondary reviews attest evidence only, never produce writes.
    primary={'Decide equivalent policy coverage','Review lost RBAC','Review lost exemption','Review retained exemption'}
    bytask={s['id']:s for s in plan['steps']}; lost={k:{norm(r['id']):r for r in delta.get(k,{}).get('lost',[])} for k in ('policies','roles','exemptions')}
    future={k:list(delta.get(k,{}).get('retained',[]))+list(delta.get(k,{}).get('gained',[])) for k in lost}; before_p=list(delta.get('policies',{}).get('retained',[]))+list(lost['policies'].values())
    created=[]; defmap={}; replacements={}; identity_principals={str(p).lower() for i in bundle['identities'] for p in [i['identity'].get('principalId')]+[v.get('principalId') for v in (i['identity'].get('userAssignedIdentities') or {}).values() if v] if p}; handled=set(); role_handled=set()
    if automatic:
        identity_principals={str(i['identity'].get('principalId')).lower() for i in bundle['identities'] if norm(i['assignmentId']) in lost['policies'] and str(i['identity'].get('type','')).lower()=='systemassigned' and i['identity'].get('principalId')}
    from .placement import analyze,shared_scope,valid_shared
    placement=analyze(bundle) if automatic else None
    definition_remaps={}; version_relocations={}
    from .providers.versions import verified_relocation_catalog,with_planned_version
    def clone_def(did,stack=(),selector=None,effective=None):
        k=norm(did)
        if k not in defs: raise ValueError('Unresolved definition '+str(did))
        if available(did,old) and available(did,new): return did,[]
        if k in defmap:
            if selector or k in version_relocations: verified_relocation_catalog(defs[k],selector,effective)
            return defmap[k]
        if k in stack: raise ValueError('Definition cycle')
        d=defs[k]; v=None; catalog=[]
        if automatic:
            from .providers.policy import equivalent_definition,versioned
            def reusable(i):
                if not (available(i,old) and available(i,new)):return False
                # A shared initiative cannot reference a subscription-local rule.
                return not shared_scope(placement,k) or norm(i).split('/providers/microsoft.authorization/')[0]!=norm(sub)
            candidate=equivalent_definition(d,list(defs.values()),reusable)
            if candidate and not selector and planning_profile.get('allow_equivalent_definition_remap',True):
                for prepared,deps in defmap.values():
                    if norm(prepared)==norm(candidate['id']):
                        defmap[k]=(prepared,deps)
                        return prepared,deps
                definition_remaps[k]=candidate['id'];return candidate['id'],[]
            if versioned(d) or selector:
                catalog=verified_relocation_catalog(d,selector,effective);v=catalog[-1][0]
        typ='policySetDefinitions' if prop(d,'policyDefinitions') is not None else 'policyDefinitions'
        if str(prop(d,'policyType')).lower()!='custom': raise ValueError('Only custom out-of-scope definitions can be cloned')
        def body_for(row,versioned_body):
            members=prop(row,'policyDefinitions'); deps=[]
            if (members is not None)!=(typ=='policySetDefinitions'):raise ValueError('Version catalog changes definition type')
            keys=('displayName','description','metadata','parameters','mode','policyRule') if members is None else ('displayName','description','metadata','parameters','policyDefinitionGroups')
            props={x:copy.deepcopy(prop(row,x)) for x in keys if prop(row,x,None) is not None}; props['policyType']='Custom'
            if versioned_body:
                from .providers.versions import comparable
                props=copy.deepcopy(comparable(row));props.pop('policyDefinitions',None)
                if props.get('externalEvaluationEnforcementSettings'):raise ValueError('Versioned external evaluation settings require manual preparation')
            if members is not None:
                props['policyDefinitions']=[]
                for m in members:
                    mm=copy.deepcopy(m);mm['policyDefinitionId'],dd=clone_def(m['policyDefinitionId'],stack+(k,),m.get('definitionVersion'),m.get('effectiveDefinitionVersion'));deps+=dd
                    if not automatic and norm(mm['policyDefinitionId'])!=norm(m['policyDefinitionId']) and m.get('definitionVersion'):raise ValueError('Version-pinned initiative member needs manual version-preserving relocation')
                    if automatic:mm.pop('effectiveDefinitionVersion',None);mm.pop('latestDefinitionVersion',None)
                    props['policyDefinitions'].append(mm)
            elif not props.get('policyRule'):raise ValueError('Missing custom policyRule')
            return props,deps
        # First resolve the complete historical member closure. No assignment
        # may refer to this logical definition before all versions are prepared.
        bodies=[(ver,*body_for(row,bool(ver))) for ver,row in (catalog or [(None,d)])]
        shared=shared_scope(placement,k) if automatic else None
        if shared:
            for _,props,_ in bodies:
                for member in props.get('policyDefinitions',[]):
                    base=norm(member['policyDefinitionId']).split('/providers/microsoft.authorization/')[0]
                    if base and (base==norm(sub) or base not in old & new):
                        shared=None
        rid=(shared or sub)+AUTH+typ+'/'+newname(did);op_ids=[];logical=None
        for i,(ver,props,deps) in enumerate(bodies):
            resource_id=rid if i==0 else rid+'/versions/'+ver
            kind='create-'+typ if i==0 else ('create-initiative-version' if typ=='policySetDefinitions' else 'create-policy-definition-version')
            oid=add(kind,resource_id,{'properties':props},deps+op_ids,api='2025-11-01' if ver else '2023-04-01',rollback={'method':'DELETE','resource_id':resource_id,'only_if_created_by_run':True});op_ids.append(oid)
            if shared:
                ops[-1].update(shared_from=did,owner_approval_required=True)
                ops[-1]['precondition']+=' Require shared scope owner approval, definition write permission and a fresh consumer scan. Never assign at the common parent.'
                ops[-1]['rollback']['requires_no_consumers']=True
            row={'id':resource_id,'properties':props};logical=row if i==0 else with_planned_version(logical,row)
            if ver:ops[-1]['precondition']+=' Verify version API availability; after creation verify exact version body and selector resolution before assigning.'
        defs[norm(rid)]=logical; defmap[k]=(rid,op_ids)
        if v:
            version_relocations[k]={'source':did,'replacement':rid,'version':v,'versions':[ver for ver,_,_ in bodies],'selector':selector,'operation':op_ids[0],'operations':op_ids,'limitations':'Complete verified stable catalog. Prepare versions in ascending order, verify exact version bodies, catalog and selector resolution live before assigning. GitOps must synchronize future versions; no automatic version updates.'}
        return defmap[k]
    planned_passive={}
    exemption_targets={norm(prop(e,'policyAssignmentId')) for e in future['exemptions']+list(lost['exemptions'].values())}
    def copy_policy(r,decision):
        did=prop(r,'policyDefinitionId'); ident=r.get('identity') or {}; it=str(ident.get('type','None')).lower()
        if it not in ('none','systemassigned','userassigned') or (it=='userassigned' and not automatic): raise ValueError('Unsupported identity type requires manual preparation and fresh inventory')
        from .identity_access import identity_need,idle_identity_issue
        need=identity_need(r,bundle['definitions'])
        if it=='systemassigned' and need=='UNNEEDED':
            issue=idle_identity_issue(bundle,r)
            if issue:raise ValueError(issue)
            it='none'
        if need=='REQUIRED' and it=='none':
            raise ValueError('Remediation requires an identity. Verify the source identity, region and permissions before granting access.')
        ua=ident.get('userAssignedIdentities') or {}
        if it=='userassigned':
            if len(ua)!=1 or not r.get('location') or any(not within(i,sub) or '/providers/microsoft.managedidentity/userassignedidentities/' not in norm(i) or not v or not v.get('principalId') for i,v in ua.items()):raise ValueError('User-assigned identity must be a single observed pilot-local identity; validate reuse externally otherwise')
        if prop(r,'assignmentType','Custom') not in ('Custom','NotSpecified',None,''): raise ValueError('System assignments cannot be cloned')
        keys=('displayName','description','metadata','parameters','enforcementMode','resourceSelectors','overrides','nonComplianceMessages','definitionVersion')
        props={x:copy.deepcopy(prop(r,x)) for x in keys if prop(r,x,None) is not None}
        props['notScopes']=[x for x in prop(r,'notScopes',[]) or [] if within(x,sub)]
        # Never silently drop exclusions that affect the pilot; source MG-wide exclusions need manual review.
        if automatic:
            from .providers.policy import project_for_pilot
            projection=project_for_pilot(r,bundle,'source')
            if projection is None:raise ValueError('Source policy exclusions require scope verification')
            props['notScopes']=projection['notScopes']
        elif any(not within(x,sub) and not norm(x).startswith('/subscriptions/') for x in prop(r,'notScopes',[]) or []): raise ValueError('Non-subscription exclusions require manual review')
        props['policyDefinitionId'],deps=clone_def(did,selector=props.get('definitionVersion'),effective=prop(r,'effectiveDefinitionVersion'))
        if it=='systemassigned' and need=='UNKNOWN':
            raise ValueError('Resolve the effective policy rules before creating a managed identity')
        if automatic and props.get('definitionVersion') and prop(r,'effectiveDefinitionVersion'):
            from .providers.versions import analysis_version_number
            try:
                effective,_=analysis_version_number(r,defs[norm(did)])
                projected,_=analysis_version_number(props,defs[norm(props['policyDefinitionId'])])
            except ValueError:
                # The exact phase screens report the unresolved rule.
                pass
            else:
                if projected!=effective:
                    raise ValueError('Version-preserving relocation would change effective version from '+effective+' to '+projected+' for '+props['definitionVersion'])
        if not automatic and norm(props['policyDefinitionId'])!=norm(did) and props.get('definitionVersion'): raise ValueError('Version-pinned custom definition needs manual version-preserving relocation')
        rid=sub+AUTH+'policyAssignments/'+newname(r['id']); body={'properties':props}
        if (automatic and need=='UNNEEDED' and it=='none' and norm(r['id']) not in exemption_targets
                and not planning_profile.get('recreate_lost_policy_assignments')):
            # Share only identical projected payloads. Separate exemption targets
            # must remain addressable even when the rules otherwise match.
            key=digest(body)
            if key in planned_passive:
                replacements[norm(r['id'])]=planned_passive[key]
                return
            planned_passive[key]=rid
        if it=='systemassigned':
            if not r.get('location'): raise ValueError('Missing managed identity location')
            body.update(identity={'type':'SystemAssigned'},location=r['location'])
            from .identity_access import assessment,GRANT,NONE,PROPOSE
            review=assessment(bundle,r) if automatic else None
            choice=decision.get('identity_choice') if automatic else None
            if review and review['indirect']:
                raise ValueError('Group-based policy identity access needs review: '+', '.join(x['role']+' at '+x['scope'] for x in review['indirect']))
            if review and review['missing']:
                raise ValueError('Incomplete policy identity discovery: '+', '.join(review['missing']))
            if not decision.get('role_assignment_ids'):
                if not review:raise ValueError('No observed current RBAC grants for replacement policy identity; validate required permissions')
                if review['unknown_rules']:raise ValueError('Unresolved policy rules prevent identity permission review')
                if choice is None and not planning_profile.get('review_each_access_change',False):
                    roles=bundle['analysis']['delta']['roles']
                    observed=any(norm(prop(row,'principalId'))==review['principal']
                                 for part in ('retained','lost','gained') for row in roles[part])
                    if not observed and review['principal']!='/' and review['groups'] is not None:
                        if review['roles'] and planning_profile.get('allow_privileged_grant_decisions',True):
                            choice=PROPOSE
                        elif not review['requires_remediation_access']:
                            choice=NONE
                if choice not in (NONE,GRANT,PROPOSE):raise ValueError('Review replacement policy identity access')
                if choice in (GRANT,PROPOSE) and (not review['roles'] or not planning_profile.get('allow_privileged_grant_decisions',True)):
                    raise ValueError('Unsupported additional remediation access')
            elif choice:raise ValueError('An identity decision cannot replace existing grants')
        if it=='userassigned':body.update(identity={'type':'UserAssigned','userAssignedIdentities':{i:{} for i in ua}},location=r['location'])
        oid=add('create-policy-assignment',rid,body,deps,api='2025-11-01',rollback={'method':'DELETE','resource_id':rid,'only_if_created_by_run':True}); created.append({'id':rid,'scope':sub,**body}); replacements[norm(r['id'])]=rid
        if it=='systemassigned':
            observed=next((x['observedRoleAssignments'] for x in bundle['identities'] if norm(x['assignmentId'])==norm(r['id'])),[]); selected=decision['role_assignment_ids']
            if not isinstance(selected,list) or len(set(selected))!=len(selected): raise ValueError('Invalid role selection')
            if choice:
                ops[-1]['identity_choice']=choice
                ops[-1]['precondition']+=' Verify effective access, group links and remediation with the policy owner before any change.'
                if choice in (GRANT,PROPOSE):
                    for role in review['roles']:
                        scoped_role=sub+AUTH+'roleDefinitions/'+role['id'].rsplit('/',1)[-1]
                        grant_id=sub+AUTH+'roleAssignments/'+str(uuid.uuid5(uuid.NAMESPACE_URL,norm(rid)+'|remediation|'+norm(scoped_role)))
                        props_grant={'roleDefinitionId':scoped_role,'principalType':'ServicePrincipal','principalId':{'$operation':oid,'path':'identity.principalId'}}
                        add('create-role-assignment',grant_id,{'properties':props_grant},[oid],api='2022-04-01',rollback={'method':'DELETE','resource_id':grant_id,'only_if_created_by_run':True})
                        access_proposals.append(dict(key=digest([r['id'],scoped_role,sub]),object=r['id'],
                            action='NEW_REMEDIATION_ACCESS',role_id=scoped_role,role_name=role['name'],
                            source_scope='No observed grant',target_scope=sub,assignment_scope_after=sub,
                            original_principal=None,principal_type='ServicePrincipal',binding_source=r['id'],
                            operation_id=ops[-1]['id'],approval_state='PENDING_WHOLE_PLAN'))
                        ops[-1].update(identity_choice=choice,precondition='NEW access. Verify security owner authorization, least privilege and exact scope before any write.')
            obs={norm(x['id']):x for x in observed}
            for selected_id in selected:
                rr=obs.get(norm(selected_id)); rd=getrole(rr or {})
                if not rr or not rd: raise ValueError('Role selection not observed for this policy identity')
                if not automatic and (not role_available(rd,old) or not role_available(rd,new)): raise ValueError('Role not assignable in both branches')
                if privileged(rd) and not automatic: raise ValueError('Privileged role requires separate manual preparation')
                role_op(rr,{'$operation':oid,'path':'identity.principalId'},[oid],binding_source=r['id']); role_handled.add(norm(rr['id']))
    from .providers.rbac import privilege_facts
    def privileged(rd): return privilege_facts(rd)['broad_or_administrative']
    source_links={}
    cloned_roles={}; grant_ops={}; role_remaps={}; extended_roles={}
    extend_enabled=propose_access and planning_profile.get('allow_custom_role_scope_extension',True)
    def extend_role(rd):
        from .providers.role_extension import payloads
        key=norm(rd['id'])
        if key in extended_roles:return extended_roles[key]['operation_id']
        before,after=payloads(rd,sub)
        oid=add('extend-role-assignable-scopes',rd['id'],after,api='2022-04-01',rollback={'method':'PUT','resource_id':rd['id'],'api_version':'2022-04-01','body':before,'only_if_updated_by_run':True,'requires_source_parent':True,'requires_fresh_approval':True,'requires_no_dependent_grants':True})
        ops[-1].update(shared_definition_update=True,before_fingerprint=digest(before),precondition='Verify exact live role ID, complete prior body and scope list; shared role owner and whole-plan approval required. Verify roleDefinitions/write on all original and added scopes, coordinate GitOps, confirm no concurrent drift and verify propagation before dependent grants or move.')
        extended_roles[key]={'role_id':rd['id'],'role_name':prop(rd,'roleName'),'operation_id':oid,'before_scopes':before['properties']['assignableScopes'],'after_scopes':after['properties']['assignableScopes'],'added_scope':sub,'required_write_scopes':after['properties']['assignableScopes']}
        return oid
    def can_administer_roles(rd): return privilege_facts(rd)['administrative']
    def role_op(r,principal,deps=(),binding_source=''):
        rd=getrole(r)
        if not rd: raise ValueError('Role unavailable; manual preparation required')
        broad=privileged(rd)
        admin=can_administer_roles(rd)
        admin_proposal=None
        if broad and (not automatic or admin):
            from .providers.rbac import admin_candidate, exact_privileged_candidate
            c=admin_candidate(r,rd,sub,'outgoing') if automatic and not binding_source and not isinstance(principal,dict) else None
            if propose_access:
                if not planning_profile.get('allow_admin_access_decisions',True):raise ValueError('Administrative preservation forbidden by planning profile')
                if binding_source or isinstance(principal,dict):raise ValueError('Cannot propose administrative grant to a replacement identity without a separately verified strategy')
                c,reason=exact_privileged_candidate(r,rd,sub,'outgoing')
                if not c:raise ValueError('Cannot propose exact administrative grant: '+str(reason))
                admin_proposal=c
            elif not c or c['key'] not in admin_preserve:raise ValueError('Privileged administration role requires separate manual preparation')
        scope=prop(r,'scope'); scope=scope if within(scope,sub) else sub
        def at_scope(anc): return role_available(rd,anc) or any(within(scope,x) for x in prop(rd,'assignableScopes',[]) or [] if x and norm(x).startswith('/subscriptions/'))
        if not at_scope(old): raise ValueError('Role unavailable in current ancestry')
        role_id=rd['id']
        if not at_scope(new) and automatic and planning_profile.get('allow_equivalent_role_reuse',True) and not broad and not prop(r,'condition') and not prop(r,'delegatedManagedIdentityResourceId'):
            from .providers.rbac import permissions_signature
            sig=permissions_signature(rd)
            candidate=next((x for x in sorted(roledefs.values(),key=lambda x:norm(x['id'])) if sig and norm(x['id'])!=norm(rd['id']) and permissions_signature(x)==sig and role_available(x,old) and role_available(x,new) and not privileged(x)),None)
            if candidate:
                role_remaps[norm(rd['id'])]=candidate['id'];rd=candidate;role_id=rd['id']
        if not at_scope(new) and extend_enabled:
            deps=list(deps)+[extend_role(rd)]
        elif not at_scope(new):
            if broad: raise ValueError('Broad custom role is unavailable in destination; privileged role cloning is not automated')
            if not automatic or not (str(prop(rd,'roleType','')).lower()=='customrole' or str(prop(rd,'type','')).lower()=='customrole' or prop(rd,'isCustom',False)):
                raise ValueError('Role unavailable in destination ancestry; manual preparation required')
            from .providers.rbac import permissions_signature
            if not permissions_signature(rd): raise ValueError('Custom role permissions unavailable or unsupported condition in role definition')
            k=norm(rd['id'])
            if k not in cloned_roles:
                role_id=sub+AUTH+'roleDefinitions/'+str(uuid.uuid5(uuid.NAMESPACE_URL,k+'|'+sub))
                props={'roleName':'Migration '+digest([k,sub])[:24], 'description':prop(rd,'description','') or '', 'type':'CustomRole','permissions':[{k:copy.deepcopy(v) for k,v in p.items() if k in ('actions','notActions','dataActions','notDataActions')} for p in prop(rd,'permissions')],'assignableScopes':[sub]}
                dep=add('create-role-definition',role_id,{'properties':props},api='2022-04-01',rollback={'method':'DELETE','resource_id':role_id,'only_if_created_by_run':True})
                cloned_roles[k]=(role_id,dep)
            role_id,dep=cloned_roles[k];deps=list(deps)+[dep]

        condition=prop(r,'condition'); cv=prop(r,'conditionVersion')
        if prop(r,'delegatedManagedIdentityResourceId'): raise ValueError('Delegated role requires manual preparation')
        if condition and (not automatic or not isinstance(condition,str) or cv!='2.0' or isinstance(principal,dict)): raise ValueError('Conditional role requires exact supported version and unchanged principal; manual preparation required')
        if cv and not condition: raise ValueError('Condition version without condition; manual preparation required')
        if not isinstance(principal,dict) and prop(r,'principalType') not in ('User','Group','ServicePrincipal','ForeignGroup','Device'): raise ValueError('Unverified principal type')
        scope=prop(r,'scope'); scope=scope if within(scope,sub) else sub
        broad_proposal=None
        if broad and not admin:
            # Exact observed grant only; no new role definition, principal or broader scope selected by an input.
            key=digest([norm(r['id']),norm(role_id),norm(scope),norm(binding_source) if binding_source else norm(principal),condition,cv])
            candidate={'key':key,'object':r['id'],'role_id':role_id,'role_name':prop(rd,'roleName') or rd['id'],'source_scope':prop(r,'scope'),'target_scope':scope,'original_principal':prop(r,'principalId'),'binding_source':binding_source,'permissions':prop(rd,'permissions',[]),'condition':condition,'condition_version':cv}
            if propose_access:
                from .providers.rbac import permissions_signature
                if not planning_profile.get('allow_privileged_grant_decisions',True):raise ValueError('Broad grant preservation forbidden by planning profile')
                if not permissions_signature(rd):raise ValueError('Cannot propose exact broad grant: permission blocks are incomplete or unsupported')
                # Preserve observed scope and role; a new identity may only be bound to its creating operation.
                uid(prop(r,'principalId'));uid(norm(role_id).rsplit('/',1)[-1])
                if not prop(r,'scope') or not r.get('id'):raise ValueError('Missing observed grant scope or ID')
                broad_proposal={**candidate,'principal_type':prop(r,'principalType')}
            elif key not in privileged_grants:
                privileged_candidates[key]=candidate
                block('Explicit privileged grant decision required: '+key)
                return None
        grant_key=(norm(scope),norm(role_id).rsplit('/',1)[-1],json.dumps(principal,sort_keys=True),condition,cv)
        if grant_key in grant_ops:
            source_links[norm(r['id'])]=next(o['resource_id'] for o in ops if o['id']==grant_ops[grant_key])
            return grant_ops[grant_key]
        rid=scope+AUTH+'roleAssignments/'+str(uuid.uuid5(uuid.NAMESPACE_URL,norm(r['id'])+'|'+scope.lower()+'|'+json.dumps(principal,sort_keys=True)))
        props={'roleDefinitionId':role_id,'principalId':principal,'principalType':('ServicePrincipal' if isinstance(principal,dict) else prop(r,'principalType') or 'Unknown')}
        if condition: props.update(condition=condition,conditionVersion=cv)
        if prop(r,'description'): props['description']=prop(r,'description')
        grant_ops[grant_key]=add('create-role-assignment',rid,{'properties':props},deps,api='2022-04-01',rollback={'method':'DELETE','resource_id':rid,'only_if_created_by_run':True})
        source_links[norm(r['id'])]=rid
        if admin or broad_proposal:ops[-1]['precondition']+=' Verify whole-plan security/change approval, effective access, execution permissions and exact principal/role/scope before any write.'
        if admin_proposal or broad_proposal:
            c=admin_proposal or broad_proposal
            access_proposals.append({**c,'action':'PRESERVE_OBSERVED_GRANT','operation_id':grant_ops[grant_key],'approval_state':'PENDING_WHOLE_PLAN','assignment_scope_after':scope})
        return grant_ops[grant_key]
    # Primary policies first, followed by role/exemption decisions. Unsupported operations must not silently disappear.
    for task in sorted(plan['steps'],key=lambda s: {'Decide equivalent policy coverage':0,'Review lost RBAC':1,'Review lost exemption':2,'Review retained exemption':2}.get(s['action'],3)):
        d=dr.get(task['id']); action=task['action']; obj=norm(task['object'])
        if not d or not selected(d) or d.get('action') in ('BLOCK','PENDING'): continue
        choice=d['action']
        try:
            if action=='Decide equivalent policy coverage':
                r=lost['policies'][obj]; handled.add(('policies',obj))
                if choice=='RECREATE': copy_policy(r,d)
                elif choice=='REUSE':
                    match=next((x for x in plan['policy_screening']['equivalence'] if norm(x['source'])==obj and norm(x['candidate'])==norm(d.get('replacement_id'))),None)
                    if automatic:
                        from .providers.policy import PolicyProvider
                        exrefs={norm(prop(e,'policyAssignmentId')) for e in future['exemptions']+list(lost['exemptions'].values())}
                        candidates=PolicyProvider().candidates(r,future['policies'],bundle,lambda c:not within(prop(c,'scope'),sub) or norm(prop(c,'scope'))==norm(sub),exrefs)
                        match=next((c for c in candidates if c['strategy']=='REUSE' and norm(c['candidate'])==norm(d.get('replacement_id'))),None)
                        if match:source_links.update(match['grant_links'])
                    if not match: raise ValueError('REUSE must reference a screened candidate; unsupported equivalence requires fresh evidence')
                    replacements[obj]=d['replacement_id']
                elif choice=='ACCEPT_LOSS': pass
                else: raise ValueError('Lost policy requires RECREATE, REUSE or ACCEPT_LOSS; manual changes need fresh inventory')
            elif action=='Review lost RBAC':
                r=lost['roles'][obj]; handled.add(('roles',obj)); principal=prop(r,'principalId')
                if choice=='RECREATE':
                    if str(principal).lower() in identity_principals:
                        if obj not in role_handled: raise ValueError('Old policy identity must not be copied; select new identity role on policy decision')
                    else: role_op(r,uid(principal))
                elif choice=='REUSE':
                    replacement=next((x for x in future['roles'] if norm(x['id'])==norm(d.get('replacement_id'))),None)
                    from .providers.rbac import compare_grant
                    relation=compare_grant(r,replacement,bundle['roles']) if replacement else 'UNKNOWN'
                    if automatic and replacement and source_links.get(obj)==replacement['id']:
                        relation='EXISTING_REMEDIATION_GRANT'
                    if not replacement or relation=='UNKNOWN' or (not automatic and relation!='IDENTICAL_CONFIGURATION') or (automatic and within(prop(replacement,'scope'),sub) and norm(prop(replacement,'scope'))!=norm(sub)): raise ValueError('RBAC reuse candidate does not match principal, permissions, condition and coverage')
                elif choice=='ACCEPT_LOSS': pass
                else: raise ValueError('Lost RBAC requires RECREATE, REUSE or ACCEPT_LOSS')
            elif action in ('Review lost exemption','Review retained exemption'):
                r=lost['exemptions'].get(obj) or next((x for x in future['exemptions'] if norm(x['id'])==obj),None)
                if action=='Review lost exemption': handled.add(('exemptions',obj))
                oldaid=norm(prop(r,'policyAssignmentId')); remap=replacements.get(oldaid)
                if automatic and not remap: remap=next((x['id'] for x in future['policies'] if norm(x['id'])==oldaid),None)
                if choice in ('RECREATE','REMAP'):
                    if not remap: raise ValueError('Exemption remap needs an approved replacement policy')
                    if action=='Review retained exemption': raise ValueError('Retained obsolete exemption requires authorized manual cleanup and fresh snapshot')
                    scope=prop(r,'scope'); scope=scope if within(scope,sub) else sub
                    # Incoming MG policy only applies after move; avoid bypassing assignment scope validation.
                    local=within(remap,sub); phase='prepare' if local or (automatic and norm(remap) in {norm(p['id']) for p in before_p}) else 'post-move'; rid=scope+AUTH+'policyExemptions/'+newname(r['id']); props={k:copy.deepcopy(prop(r,k)) for k in ('displayName','description','metadata','exemptionCategory','expiresOn','policyDefinitionReferenceIds','resourceSelectors') if prop(r,k,None) is not None}; props['policyAssignmentId']=remap
                    if not props.get('exemptionCategory'): raise ValueError('Missing exemption category')
                    deps=[o['id'] for o in ops if o['resource_id']==remap]; add('create-exemption',rid,{'properties':props},deps,phase=phase,api='2022-07-01-preview',rollback={'method':'DELETE','resource_id':rid,'only_if_created_by_run':True})
                    source_links[obj]=rid
                elif choice=='KEEP' and action=='Review retained exemption' and oldaid in {norm(x['id']) for x in future['policies']}: pass
                elif choice=='ACCEPT_LOSS' and action=='Review lost exemption': pass
                else: raise ValueError('Exemption requires valid KEEP, REMAP, RECREATE or ACCEPT_LOSS; obsolete retained exemptions need manual cleanup and fresh snapshot')
            else:
                if choice not in ('KEEP','MANUAL'): raise ValueError('Secondary review requires KEEP or MANUAL evidence; no write operation is generated')
                
                if not automatic: manual.append({'task':task['id'],'evidence':d['rationale'],'reviewer':d['reviewer']})
        except (ValueError,TypeError,KeyError,AttributeError) as exc: block(task['id']+' — '+task['action']+' — '+str(task['object'])+': '+str(exc))
    for k,rr in lost.items():
        for obj in rr:
            if (k,obj) not in handled: block('Missing primary decision: '+obj)
    # Retained policy references and roles must remain valid; review attestation cannot override this check.
    for r in future['policies']+created:
        did=prop(r,'policyDefinitionId'); refs=[did]+[x.get('policyDefinitionId') for x in prop(defs.get(norm(did),{}),'policyDefinitions',[]) or []]
        if any(norm(ref) not in defs or not available(ref,new) for ref in refs): block('Future policy definition unresolved or outside visible ancestry: '+r['id'])
    for r in future['roles']:
        rd=getrole(r)
        if rd and (role_available(rd,new) or (within(prop(r,'scope'),sub) and any(norm(x).startswith('/subscriptions/') and within(prop(r,'scope'),x) for x in prop(rd,'assignableScopes',[]) or [] if x))): continue
        if extend_enabled and rd and within(prop(r,'scope'),sub) and norm(r['id']) in {norm(x['id']) for x in delta['roles']['retained']} and role_available(rd,old):
            try:extend_role(rd);continue
            except (ValueError,TypeError,KeyError) as exc:block('Retained role scope extension unavailable: '+r['id']+' — '+str(exc));continue
        # A retained local role referencing a source-only definition can block the move.
        # Only replace ordinary users/groups with exact permission blocks, after a
        # specific decision. Never retire grants belonging to a managed identity.
        from .providers.rbac import permissions_signature
        scope=prop(r,'scope'); principal=prop(r,'principalId')
        eligible=(automatic and rd and within(scope,sub) and norm(r['id']) in {norm(x['id']) for x in delta['roles']['retained']} and prop(r,'principalType') in ('User','Group') and not any(prop(r,f) for f in ('condition','conditionVersion','delegatedManagedIdentityResourceId')) and role_available(rd,old) and not privileged(rd) and not can_administer_roles(rd) and permissions_signature(rd) and str(prop(rd,'roleType') or prop(rd,'type') or '').lower()=='customrole')
        if not eligible:
            block('Future role availability not verified: '+r['id']);continue
        key=digest(['replace-local-role-v1',r['id'],rd['id'],scope,principal,permissions_signature(rd)])
        c={'key':key,'object':r['id'],'role_id':rd['id'],'role_name':prop(rd,'roleName') or rd['id'],'source_scope':scope,'target_scope':scope,'original_principal':principal,'binding_source':'','permissions':prop(rd,'permissions')}
        if key not in retained_role_replacements:
            replacement_candidates[key]=c;block('Explicit retained role replacement decision required: '+key);continue
        try:
            dep=role_op(r,uid(principal))
            if not dep:raise ValueError('Replacement grant unavailable')
            original={k:prop(r,k) for k in ('roleDefinitionId','principalId','principalType','description') if prop(r,k) is not None}
            oid=add('retire-role-assignment',r['id'],None,[dep],method='DELETE',api='2022-04-01',rollback={'method':'PUT','resource_id':r['id'],'api_version':'2022-04-01','body':{'properties':original},'only_if_deleted_by_run':True,'requires_source_parent':True,'requires_fresh_approval':True})
            ops[-1]['precondition']='Verify exact original grant is unchanged, new equivalent grant exists and effective access has propagated; otherwise stop. Never retire shared grants.'
            retired_roles[norm(r['id'])]={'old':r['id'],'replacement_operation':dep,'retire_operation':oid,'permission_signature':permissions_signature(rd)}
        except (ValueError,TypeError,KeyError) as exc: block('Retained role replacement unavailable: '+r['id']+' — '+str(exc))
    future['roles']=[r for r in future['roles'] if norm(r['id']) not in retired_roles]
    for r in future['exemptions']:
        if norm(prop(r,'policyAssignmentId')) not in {norm(p['id']) for p in future['policies']+created}: block('Future exemption references an unavailable policy assignment: '+r['id'])
    # Screen exact generated assignment bodies at both preparation and destination stages.
    final_screen={}
    from .autoplan import conflict_key, screen_rows
    baseline_rules,baseline_unknown=expand(screen_rows(before_p,sub,old) if automatic else before_p,list(defs.values()))
    existing_keys={conflict_key(f,{}) for f in scan(baseline_rules)}
    originals={norm(v):k for k,v in replacements.items() if norm(v) in {norm(x['id']) for x in created}}
    from .providers.versions import NUMERIC_EFFECTIVE,PREVIEW_SELECTOR_STABLE_GRADUATION
    for stage,policies in [('preparation',before_p+created),('destination',future['policies']+created)]:
        rules,unknown=expand(screen_rows(policies,sub,old if stage=='preparation' else new) if automatic else policies,list(defs.values())); findings=scan(rules)
        from collections import Counter
        final_screen[stage]={'findings':findings,'unknown':unknown,'coverage':{'resolved_entries':len(rules),'unknown_entries':len(unknown),'override_evaluated_entries':sum(r.get('override_evaluated',False) for r in rules),'override_changed_effect_entries':sum(r.get('override_changed_effect',False) for r in rules),'resolved_effect_counts':dict(sorted(Counter(r['effect'] for r in rules).items())),'baseline_unknown_entries':len(baseline_unknown),'selected_version_resolution_counts':dict(sorted(Counter(r.get('version_resolution','CURRENT_CATALOG') for r in rules).items()))}}
        # Record what was actually screened, including offline re-planning.
        # The collector cache deduplicates references across assignments and
        # therefore cannot supply a per-assignment count for the report.
        effective_rows=[]
        for rule in rules:
            if rule.get('version_resolution')==NUMERIC_EFFECTIVE:
                effective_rows.append(dict(assignment=rule['assignment'],member=rule['member'],
                    definition=rule['definition'],selector=rule['member_version'] or rule['version'],
                    effective=rule['resolved_version'],effect=rule['effect']))
        final_screen[stage]['numeric_effective_references']=effective_rows
        # A stable catalog projection is distinct from an Azure-reported effective version.
        graduated={}
        for rule in rules:
            if rule.get('version_resolution')==PREVIEW_SELECTOR_STABLE_GRADUATION:
                row=dict(assignment=rule['assignment'],member=rule['member'],
                         selector=rule['member_version'] or rule['version'],
                         version=rule['resolved_version'])
                graduated[tuple(row.values())]=row
            if rule.get('initiative_version_resolution')==PREVIEW_SELECTOR_STABLE_GRADUATION:
                row=dict(assignment=rule['assignment'],member='Initiative',
                         selector=rule['version'],version=rule['resolved_initiative_version'])
                graduated[tuple(row.values())]=row
        if graduated:final_screen[stage]['preview_graduation_references']=list(graduated.values())
        for f in findings:
            f['pre_existing']=automatic and conflict_key(f,originals) in existing_keys
            if not f['pre_existing']: block('Exact '+stage+' conflict candidate '+f['id']+'; resolve configuration and review fresh plan.')
        if unknown: block('Unresolved policy expressions in exact '+stage+' state; manual preparation or improve resolver before execution.')
    prep=[o['id'] for o in ops if o['phase']=='prepare']; move=add('move-subscription',MG+target+'/subscriptions/'+sid,None,prep,'move',api='2020-05-01',rollback={'method':'PUT','resource_id':MG+source+'/subscriptions/'+sid,'api_version':'2020-05-01','requires_fresh_approval':True})
    for o in ops:
        if o['phase']=='post-move': o['depends_on'].append(move)
    ops.sort(key=lambda o:{'prepare':0,'move':1,'post-move':2}[o['phase']])
    # Detect collisions against visible objects; a future executor must also GET every target ID.
    visible_ids={norm(r['id']) for k in lost for r in future[k]+list(lost[k].values())}|{norm(d['id']) for d in bundle['definitions']}|{norm(d['id']) for d in bundle['roles']}
    seen=set()
    for op in ops:
        k=norm(op['resource_id'])
        if k in seen or (op['kind'] not in ('move-subscription','retire-role-assignment','extend-role-assignable-scopes') and k in visible_ids): block('Generated operation ID collision: '+op['resource_id'])
        seen.add(k)
        if op['kind'] not in ('move-subscription','extend-role-assignable-scopes') and not within(op['resource_id'],sub) and not valid_shared(op,placement): block('Operation outside pilot scope: '+op['resource_id'])
    # Keep candidate operations visible even if blocked; never dispatch them.
    result=dict(schema_version=1,mode='automatic-preservation-dry-run' if automatic else 'offline-dry-run-only',status='BLOCKED' if blockers else ('READY_FOR_DRY_RUN' if automatic else 'PENDING_OPERATION_APPROVAL'),tenant=tenant,subscription=sid,source=source,target=target,plan_fingerprint=expected['plan_fingerprint'],review_fingerprint=digest(decisions),blockers=list(dict.fromkeys(blockers)),operations=ops,manual_reviews=manual,preflight_evidence=list(gr.values()),conflicts=final_screen,expected={'parent':target,'policy_assignment_ids':sorted([r['id'] for r in future['policies']+created]),'role_assignment_ids':sorted([r['id'] for r in future['roles']]+[o['resource_id'] for o in ops if o['kind']=='create-role-assignment']),'exemption_ids':sorted([r['id'] for r in future['exemptions']]+[o['resource_id'] for o in ops if o['kind']=='create-exemption'])},permission_requirements={'subscription':['Microsoft.Management/managementGroups/write','Microsoft.Management/managementGroups/subscriptions/write','Microsoft.Authorization/roleAssignments/write','Microsoft.Authorization/roleAssignments/delete','Microsoft.Management/register/action'],'source_and_target':['Microsoft.Management/managementGroups/write'],'additional':sorted(set('Microsoft.Authorization/'+o['resource_id'].split(AUTH)[-1].split('/')[0]+('/versions' if o['kind'] in ('create-policy-definition-version','create-initiative-version') else '')+('/delete' if o['method']=='DELETE' else '/write') for o in ops if AUTH in o['resource_id'])),'status':'UNVERIFIED; execution identity and effective permissions must be checked separately'},validation=['Verify actual parent and compare BEFORE, expected and AFTER.','Check compliance after reevaluation and application health.','Reconcile Terraform/GitOps.'],rollback_notes=['Never delete shared objects; remove only artifacts journaled as created by this run.','Reverse dependency order and obtain fresh authorization; policy remediation side effects may not be reversible.'])
    if automatic:
        result['source_replacements']={**source_links,**replacements,**definition_remaps,**{k:v[0] for k,v in defmap.items()}}
        result['replacement_assignments']=dict(replacements)
        result['definition_remaps']=dict(definition_remaps)
        result['role_remaps']=dict(role_remaps)
        result['role_scope_extensions']=dict(extended_roles)
        if extended_roles:
            result['permission_requirements']['shared_role_definition_write_scopes']=sorted({s for v in extended_roles.values() for s in v['required_write_scopes']})
            result['rollback_notes'].append('For role scope extensions: never delete the shared role. Restore only the exact old scope list after moving back, removing dependent run-created grants, verifying no other dependent grants or drift, and obtaining fresh approval.')
        result['version_relocations']=version_relocations
        result['privileged_candidates']=list(sorted(privileged_candidates.values(),key=lambda x:x['key']))
        result['access_proposals']=sorted(access_proposals,key=lambda x:(x['operation_id'],x['key']))
        result['replacement_candidates']=list(sorted(replacement_candidates.values(),key=lambda x:x['key']))
        result['retired_roles']=retired_roles
    result['operation_fingerprint']=digest(result)
    return result


def accept_approval(result, approval):
    if result['status']!='PENDING_OPERATION_APPROVAL' or approval.get('operation_fingerprint')!=result['operation_fingerprint'] or approval.get('approved') is not True or not all(isinstance(approval.get(k),str) and approval[k].strip() for k in ('reviewer','evidence')):
        raise ValueError('Approval invalid, stale or blocked; compile and review again')
    result=copy.deepcopy(result); result['status']='PENDING_WRITE_RIGHTS_AND_LIVE_PREFLIGHT'; result['operation_approval']=approval
    return result

def governance_signature(b):
    a=b['analysis']; d=a['delta']
    return digest({'tenant':b['metadata']['tenant_id'],'source':a['source'],'target':a['target'],'subscription':a['subscription'],'observed_only':a.get('observed_only'),'identity_discovery':a.get('identity_discovery',{}),'definition_consumers':a.get('definition_consumers',{}),'cleanup_inventory':a.get('cleanup_inventory',{}), 'delta':{k:{**v,**{part:sorted(v[part],key=lambda r:norm(r['id'])) for part in ('retained','lost','gained')}} for k,v in d.items()},'definitions':sorted(b['definitions'],key=lambda x:norm(x['id'])),'roles':sorted(b['roles'],key=lambda x:norm(x['id'])),'identities':sorted(b['identities'],key=lambda x:norm(x['assignmentId'])),'topology':sorted(b['topology'] or [],key=lambda x:norm(x['id'])),'resources':None if b.get('resources') is None else sorted(b['resources'],key=lambda x:norm(x['id']))})

def check_fresh(result, original, fresh, now=None):
    result=copy.deepcopy(result); now=now or datetime.now(timezone.utc)
    if result['status']!='PENDING_WRITE_RIGHTS_AND_LIVE_PREFLIGHT': raise ValueError('Exact operation approval required first')
    timestamp=datetime.fromisoformat(fresh['metadata']['timestamp']); age=(now-timestamp).total_seconds()
    reasons=[]
    if age<0 or age>3600: reasons.append('Fresh snapshot must be less than one hour old')
    if timestamp<=datetime.fromisoformat(original['metadata']['timestamp']): reasons.append('Fresh snapshot must be newer than original')
    if fresh['errors'] or fresh['metadata'].get('error_count') or not fresh['metadata'].get('detailed_states'): reasons.append('Fresh collection incomplete')
    if governance_signature(original)!=governance_signature(fresh): reasons.append('Visible governance or topology drift detected; rebuild and reapprove')
    result['fresh_snapshot_check']={'timestamp':timestamp.isoformat(),'status':'BLOCKED' if reasons else 'MATCHED_VISIBLE_GOVERNANCE','limitations':'Snapshot comparison only; verify live parent, target ID collisions, permission evaluation, compliance and change window immediately before execution.'}
    result['blockers'].extend(reasons);result['status']='BLOCKED' if reasons else 'PENDING_WRITE_RIGHTS_AND_EXECUTOR'
    return result
