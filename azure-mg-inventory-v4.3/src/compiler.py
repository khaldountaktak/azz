"""Offline compiler. Produces typed ARM requests, never dispatches them."""
import copy
import json
import re
import uuid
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
def write(path,obj): path.write_text(json.dumps(obj,indent=2),encoding='utf-8')
def rows(snapshot,folders):
    return [read(p) for folder in folders for p in sorted((snapshot/folder).glob('*.json'))]

def load(snapshot):
    a=read(snapshot/'migration-impact.json'); meta=read(snapshot/'metadata.json')
    errors=read(snapshot/'errors.json'); topology=read(snapshot/'topology.json') if (snapshot/'topology.json').exists() else None
    defs=rows(snapshot,['policies/'+x for x in ('builtin','custom','initiatives','other')]); roles=rows(snapshot,['iam/role-definitions']); ids=read(snapshot/'iam/managed-identities.json')
    plan=enhance(build_plan(a,errors,defs,roles,ids,topology),a,defs,topology)
    return dict(analysis=a,metadata=meta,errors=errors,topology=topology,definitions=defs,roles=roles,identities=ids,plan=plan)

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

def compile_plan(bundle, decisions, max_age_hours=24, now=None, automatic=False):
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
    def clone_def(did,stack=()):
        k=norm(did)
        if k not in defs: raise ValueError('Unresolved definition '+str(did))
        if available(did,old) and available(did,new): return did,[]
        if k in defmap: return defmap[k]
        if k in stack: raise ValueError('Definition cycle')
        d=defs[k]; members=prop(d,'policyDefinitions'); typ='policySetDefinitions' if members is not None else 'policyDefinitions'
        if str(prop(d,'policyType')).lower()!='custom': raise ValueError('Only custom out-of-scope definitions can be cloned')
        keys=('displayName','description','metadata','parameters','mode','policyRule') if members is None else ('displayName','description','metadata','parameters','policyDefinitionGroups')
        props={x:copy.deepcopy(prop(d,x)) for x in keys if prop(d,x,None) is not None}; props['policyType']='Custom'; deps=[]
        if members is not None:
            props['policyDefinitions']=[]
            for m in members:
                mm=copy.deepcopy(m); mm['policyDefinitionId'],dd=clone_def(m['policyDefinitionId'],stack+(k,)); deps+=dd; props['policyDefinitions'].append(mm)
        elif not props.get('policyRule'): raise ValueError('Missing custom policyRule')
        rid=sub+AUTH+typ+'/'+newname(did); oid=add('create-'+typ,rid,{'properties':props},deps,rollback={'method':'DELETE','resource_id':rid,'only_if_created_by_run':True}); defs[norm(rid)]={'id':rid,'properties':props}; defmap[k]=(rid,[oid]); return defmap[k]
    def copy_policy(r,decision):
        did=prop(r,'policyDefinitionId'); ident=r.get('identity') or {}; it=str(ident.get('type','None')).lower()
        if it not in ('none','systemassigned'): raise ValueError('User-assigned/mixed identities require manual preparation and fresh inventory')
        if prop(r,'assignmentType','Custom') not in ('Custom','NotSpecified',None,''): raise ValueError('System assignments cannot be cloned')
        keys=('displayName','description','metadata','parameters','enforcementMode','resourceSelectors','overrides','nonComplianceMessages','definitionVersion')
        props={x:copy.deepcopy(prop(r,x)) for x in keys if prop(r,x,None) is not None}
        props['notScopes']=[x for x in prop(r,'notScopes',[]) or [] if within(x,sub)]
        # Never silently drop exclusions that affect the pilot; source MG-wide exclusions need manual review.
        if any(not within(x,sub) and not norm(x).startswith('/subscriptions/') for x in prop(r,'notScopes',[]) or []): raise ValueError('Non-subscription exclusions require manual review')
        props['policyDefinitionId'],deps=clone_def(did)
        rid=sub+AUTH+'policyAssignments/'+newname(r['id']); body={'properties':props}
        if it=='systemassigned':
            if not r.get('location'): raise ValueError('Missing managed identity location')
            body.update(identity={'type':'SystemAssigned'},location=r['location'])
            if not decision.get('role_assignment_ids'): raise ValueError('No observed current RBAC grants for replacement policy identity; validate required permissions')
        oid=add('create-policy-assignment',rid,body,deps,api='2025-11-01',rollback={'method':'DELETE','resource_id':rid,'only_if_created_by_run':True}); created.append({'id':rid,'scope':sub,**body}); replacements[norm(r['id'])]=rid
        if it=='systemassigned':
            observed=next((x['observedRoleAssignments'] for x in bundle['identities'] if norm(x['assignmentId'])==norm(r['id'])),[]); selected=decision['role_assignment_ids']
            if not isinstance(selected,list) or len(set(selected))!=len(selected): raise ValueError('Invalid role selection')
            obs={norm(x['id']):x for x in observed}
            for selected_id in selected:
                rr=obs.get(norm(selected_id)); rd=getrole(rr or {})
                if not rr or not rd: raise ValueError('Role selection not observed for this policy identity')
                if not automatic and (not role_available(rd,old) or not role_available(rd,new)): raise ValueError('Role not assignable in both branches')
                if privileged(rd): raise ValueError('Privileged role requires separate manual preparation')
                role_op(rr,{'$operation':oid,'path':'identity.principalId'},[oid]); role_handled.add(norm(rr['id']))
    def privileged(rd):
        # Reject broad authorization writes / wildcard roles and common privileged names, conservatively.
        if str(prop(rd,'roleName','')).lower() in ('owner','user access administrator','role based access control administrator'): return True
        for permission in prop(rd,'permissions',[]) or []:
            actions=[str(x).lower() for x in permission.get('actions',[])]; not_actions=[str(x).lower() for x in permission.get('notActions',[])]
            if any(x=='*' or '*' in x.split('/')[0] or (x.startswith('microsoft.authorization/') and (x.split('/')[1] in ('*','roleassignments','roledefinitions','denyassignments','elevateaccess','roleeligibilityschedulerequests','roleeligibilityschedules','roleassignmentschedules','roleassignmentschedulerequests') or x.startswith('microsoft.authorization/rolemanagement')) and (x.endswith('/write') or x.endswith('/delete') or x.endswith('/action') or '*' in x)) for x in actions): return True
        return False
    cloned_roles={}; grant_ops={}
    def role_op(r,principal,deps=()):
        rd=getrole(r)
        if not rd or privileged(rd): raise ValueError('Role unavailable or privileged; manual preparation required')
        scope=prop(r,'scope'); scope=scope if within(scope,sub) else sub
        def at_scope(anc): return role_available(rd,anc) or any(within(scope,x) for x in prop(rd,'assignableScopes',[]) or [] if x and norm(x).startswith('/subscriptions/'))
        if not at_scope(old): raise ValueError('Role unavailable in current ancestry')
        role_id=rd['id']
        if not at_scope(new):
            if not automatic or not (str(prop(rd,'roleType','')).lower()=='customrole' or str(prop(rd,'type','')).lower()=='customrole' or prop(rd,'isCustom',False)):
                raise ValueError('Role unavailable in destination ancestry; manual preparation required')
            if not prop(rd,'permissions'): raise ValueError('Custom role permissions unavailable')
            k=norm(rd['id'])
            if k not in cloned_roles:
                role_id=sub+AUTH+'roleDefinitions/'+str(uuid.uuid5(uuid.NAMESPACE_URL,k+'|'+sub))
                props={'roleName':'Migration '+digest([k,sub])[:24], 'description':prop(rd,'description','') or '', 'type':'CustomRole','permissions':copy.deepcopy(prop(rd,'permissions')),'assignableScopes':[sub]}
                dep=add('create-role-definition',role_id,{'properties':props},api='2022-04-01',rollback={'method':'DELETE','resource_id':role_id,'only_if_created_by_run':True})
                cloned_roles[k]=(role_id,dep)
            role_id,dep=cloned_roles[k];deps=list(deps)+[dep]

        if prop(r,'condition') or prop(r,'delegatedManagedIdentityResourceId'): raise ValueError('Conditional/delegated role requires manual preparation')
        if not isinstance(principal,dict) and prop(r,'principalType') not in ('User','Group','ServicePrincipal','ForeignGroup','Device'): raise ValueError('Unverified principal type')
        scope=prop(r,'scope'); scope=scope if within(scope,sub) else sub
        grant_key=(norm(scope),norm(role_id).rsplit('/',1)[-1],json.dumps(principal,sort_keys=True))
        if grant_key in grant_ops: return grant_ops[grant_key]
        rid=scope+AUTH+'roleAssignments/'+str(uuid.uuid5(uuid.NAMESPACE_URL,norm(r['id'])+'|'+scope.lower()+'|'+json.dumps(principal,sort_keys=True)))
        grant_ops[grant_key]=add('create-role-assignment',rid,{'properties':{'roleDefinitionId':role_id,'principalId':principal,'principalType':('ServicePrincipal' if isinstance(principal,dict) else prop(r,'principalType') or 'Unknown')}},deps,api='2022-04-01',rollback={'method':'DELETE','resource_id':rid,'only_if_created_by_run':True})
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
                    if not match: raise ValueError('REUSE must reference a screened candidate; semantic alternatives need manual review and fresh inventory')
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
                    if not replacement or norm(prop(r,'principalId'))!=norm(prop(replacement,'principalId')) or norm(prop(r,'roleDefinitionId')).rsplit('/',1)[-1]!=norm(prop(replacement,'roleDefinitionId')).rsplit('/',1)[-1] or any(prop(r,k)!=prop(replacement,k) for k in ('condition','conditionVersion','delegatedManagedIdentityResourceId')): raise ValueError('RBAC reuse candidate does not match principal, role and condition')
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
        if not rd or not (role_available(rd,new) or (within(prop(r,'scope'),sub) and any(norm(x).startswith('/subscriptions/') and within(prop(r,'scope'),x) for x in prop(rd,'assignableScopes',[]) or [] if x))): block('Future role availability not verified: '+r['id'])
    for r in future['exemptions']:
        if norm(prop(r,'policyAssignmentId')) not in {norm(p['id']) for p in future['policies']+created}: block('Future exemption references an unavailable policy assignment: '+r['id'])
    # Screen exact generated assignment bodies at both preparation and destination stages.
    final_screen={}
    from .autoplan import conflict_key, screen_rows
    baseline_rules,_=expand(screen_rows(before_p,sub,old) if automatic else before_p,list(defs.values()))
    existing_keys={conflict_key(f,{}) for f in scan(baseline_rules)}
    originals={norm(v):k for k,v in replacements.items() if norm(v) in {norm(x['id']) for x in created}}
    for stage,policies in [('preparation',before_p+created),('destination',future['policies']+created)]:
        rules,unknown=expand(screen_rows(policies,sub,old if stage=='preparation' else new) if automatic else policies,list(defs.values())); findings=scan(rules); final_screen[stage]={'findings':findings,'unknown':unknown}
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
        if k in seen or (op['kind']!='move-subscription' and k in visible_ids): block('Generated operation ID collision: '+op['resource_id'])
        seen.add(k)
        if op['kind']!='move-subscription' and not within(op['resource_id'],sub): block('Operation outside pilot scope: '+op['resource_id'])
    # Keep candidate operations visible even if blocked; never dispatch them.
    result=dict(schema_version=1,mode='automatic-preservation-dry-run' if automatic else 'offline-dry-run-only',status='BLOCKED' if blockers else ('READY_FOR_DRY_RUN' if automatic else 'PENDING_OPERATION_APPROVAL'),tenant=tenant,subscription=sid,source=source,target=target,plan_fingerprint=expected['plan_fingerprint'],review_fingerprint=digest(decisions),blockers=list(dict.fromkeys(blockers)),operations=ops,manual_reviews=manual,preflight_evidence=list(gr.values()),conflicts=final_screen,expected={'parent':target,'policy_assignment_ids':sorted([r['id'] for r in future['policies']+created]),'role_assignment_ids':sorted([r['id'] for r in future['roles']]+[o['resource_id'] for o in ops if o['kind']=='create-role-assignment']),'exemption_ids':sorted([r['id'] for r in future['exemptions']]+[o['resource_id'] for o in ops if o['kind']=='create-exemption'])},permission_requirements={'subscription':['Microsoft.Management/managementGroups/write','Microsoft.Management/managementGroups/subscriptions/write','Microsoft.Authorization/roleAssignments/write','Microsoft.Authorization/roleAssignments/delete','Microsoft.Management/register/action'],'source_and_target':['Microsoft.Management/managementGroups/write'],'additional':sorted(set('Microsoft.Authorization/'+o['resource_id'].split(AUTH)[-1].split('/')[0]+'/write' for o in ops if AUTH in o['resource_id'])),'status':'UNVERIFIED; execution identity and effective permissions must be checked separately'},validation=['Verify actual parent and compare BEFORE, expected and AFTER.','Check compliance after reevaluation and application health.','Reconcile Terraform/GitOps.'],rollback_notes=['Never delete shared objects; remove only artifacts journaled as created by this run.','Reverse dependency order and obtain fresh authorization; policy remediation side effects may not be reversible.'])
    result['operation_fingerprint']=digest(result)
    return result


def accept_approval(result, approval):
    if result['status']!='PENDING_OPERATION_APPROVAL' or approval.get('operation_fingerprint')!=result['operation_fingerprint'] or approval.get('approved') is not True or not all(isinstance(approval.get(k),str) and approval[k].strip() for k in ('reviewer','evidence')):
        raise ValueError('Approval invalid, stale or blocked; compile and review again')
    result=copy.deepcopy(result); result['status']='PENDING_WRITE_RIGHTS_AND_LIVE_PREFLIGHT'; result['operation_approval']=approval
    return result

def governance_signature(b):
    a=b['analysis']; d=a['delta']
    return digest({'tenant':b['metadata']['tenant_id'],'source':a['source'],'target':a['target'],'subscription':a['subscription'],'observed_only':a.get('observed_only'), 'delta':{k:{**v,**{part:sorted(v[part],key=lambda r:norm(r['id'])) for part in ('retained','lost','gained')}} for k,v in d.items()},'definitions':sorted(b['definitions'],key=lambda x:norm(x['id'])),'roles':sorted(b['roles'],key=lambda x:norm(x['id'])),'identities':sorted(b['identities'],key=lambda x:norm(x['assignmentId'])),'topology':sorted(b['topology'] or [],key=lambda x:norm(x['id']))})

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
