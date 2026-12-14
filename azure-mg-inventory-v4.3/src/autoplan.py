"""Preserve observed governance by default; produce a saved, non-executable plan.
No automatic approvals and no Azure write calls in this release.
"""
import copy
import json
from datetime import datetime, timezone
from pathlib import Path
from .focused import norm, within, MG
from .inventory import prop
from .review import digest


def conflict_key(f, aliases):
    pairs=tuple(sorted((aliases.get(norm(a),norm(a)),str(m)) for a,m in zip(f['assignments'],f['members'])))
    ev=f.get('evidence',{})
    # Symmetric evidence, stable when a clone changes sort order.
    if f['category']=='DISJOINT_DENY':
        values=sorted([ev.get('allowed_a',[]),ev.get('allowed_b',[])])
    elif f['category']=='CONTRADICTORY_WRITE':
        values=sorted([json.dumps([ev.get('operation_a'),ev.get('value_a')],sort_keys=True),json.dumps([ev.get('operation_b'),ev.get('value_b')],sort_keys=True)])
    else: values=ev
    return digest([f['category'],pairs,ev.get('field'),values])


def screen_rows(rows,sub,anc):
    # Evaluate overlap within the pilot only, not across unrelated branches.
    result=[]
    for r in rows:
        scope=prop(r,'scope'); scope=scope if within(scope,sub) else sub
        excluded=prop(r,'notScopes',[]) or []
        if any(norm(x) in anc or within(scope,x) for x in excluded if x): continue
        result.append({**r,'scope':scope})
    return result


def propose(bundle, now=None):
    from .compiler import template, compile_plan, governance_signature
    from .conflicts import expand
    a=bundle['analysis']; d=a['delta']; sub='/subscriptions/'+a['subscription']; plan=bundle['plan']
    reg=template(plan,bundle['metadata'],bundle['roles'],bundle['identities'])
    before={k:d[k]['retained']+d[k]['lost'] for k in ('policies','roles','exemptions')}
    future={k:d[k]['retained']+d[k]['gained'] for k in before}
    old={k:{norm(r['id']):r for r in d[k]['lost']} for k in before}
    roles={norm(r['id']).rsplit('/',1)[-1]:r for r in bundle['roles']}
    ident={norm(i['assignmentId']):i for i in bundle['identities']}
    exrefs={norm(prop(e,'policyAssignmentId')) for e in before['exemptions']+future['exemptions']}
    policy_choices={}; changes=[]; exceptions=[]; notes=[]
    def record(kind,r,action,why,replacement=''):
        changes.append(dict(kind=kind,object=r['id'],name=prop(r,'displayName') or prop(r,'roleDefinitionName') or r.get('name') or r['id'].rsplit('/',1)[-1],scope=prop(r,'scope'),action=action,reason=why,replacement=replacement))
    def problem(message): exceptions.append(message)
    def local(r): return within(prop(r,'scope'),sub)
    def covers(r): return not local(r) or norm(prop(r,'scope'))==norm(sub)
    def effects(r):
        rr,unknown=expand([r],bundle['definitions']);return {x['effect'] for x in rr},unknown
    # Retain exact assignment IDs. The compiler verifies their dependency availability.
    for kind in before:
        for r in d[kind]['retained']: record(kind,r,'KEEP','Same assignment remains visible after the move; no write.')
        for r in d[kind]['gained']: record(kind,r,'INHERIT','Destination governance becomes applicable by inheritance; no write.')
    parents={norm(n['id']):norm(n.get('parent')) for n in bundle['topology'] or []}; source_anc={norm(sub)}; cur=norm(MG+a['source'])
    while cur in parents and cur not in source_anc:
        source_anc.add(cur);cur=parents[cur]
    candidates=plan['policy_screening']['equivalence']
    for r in d['policies']['lost']:
        k=norm(r['id']); ef,unknown=effects(r); identity=r.get('identity') or {}; selected=[]
        # Reuse only full-pilot, stateless exact configuration matches, without exemption mappings.
        match=next((x for x in candidates if norm(x['source'])==k and any(norm(c['id'])==norm(x['candidate']) and covers(c) and not (c.get('identity') or {}) and norm(c['id']) not in exrefs for c in future['policies'])),None)
        if not screen_rows([r],sub,source_anc) and not identity and k not in exrefs:
            action='ACCEPT_LOSS';replacement='';why='Pilot explicitly excluded by notScopes; no effective policy coverage to recreate.'
        elif match and not identity and k not in exrefs and not unknown and ef and ef <= {'deny','audit','auditifnotexists','disabled','denyaction','manual'}:
            action='REUSE'; replacement=match['candidate']; why='Same definition ID and raw assignment settings; candidate covers entire pilot, with no identity or observed exemption mismatch. Effective versions and applicability still need final validation.'
        else:
            action='RECREATE'; replacement=''; why='No sufficiently strong reusable match; preserve source configuration at subscription scope.'
            if str(identity.get('type','')).lower()=='systemassigned':
                current_ids={norm(x['id']) for x in before['roles']}
                selected=sorted({x['id'] for x in ident.get(k,{}).get('observedRoleAssignments',[]) if norm(x['id']) in current_ids})
                why+=' New system identity and observed in-scope grants must be recreated; declared roles are not auto-granted.'
            if identity and str(identity.get('type','')).lower() not in ('systemassigned','none'):
                problem('Unsupported policy identity reuse/recreation: '+r['id'])
            if ef & {'modify','append','deployifnotexists'}:
                notes.append('Replacement write-effect policy may overlap before move; validate deployment side effects and do not trigger remediation automatically: '+r['id'])
        policy_choices[k]=(action,replacement,selected)
        record('policies',r,'NOT_APPLICABLE' if action=='ACCEPT_LOSS' else action,why,replacement)
    retired={str(i['identity'].get('principalId','')).lower() for k,i in ident.items() if k in policy_choices and policy_choices[k][0]=='RECREATE' and str(i['identity'].get('type','')).lower()=='systemassigned'}-{''}
    def role_key(r):
        return (norm(prop(r,'principalId')),norm(prop(r,'roleDefinitionId')).rsplit('/',1)[-1],prop(r,'condition'),prop(r,'conditionVersion'),prop(r,'delegatedManagedIdentityResourceId'))
    role_choices={}
    for r in d['roles']['lost']:
        k=norm(r['id']); match=next((x for x in future['roles'] if covers(x) and role_key(x)==role_key(r)),None)
        if str(prop(r,'principalId')).lower() in retired:
            action='RECREATE'; replacement=''; why='Bind equivalent observed grant to the new policy principal, not the retired identity.'
        elif match:
            action='REUSE'; replacement=match['id']; why='Same principal, role and condition at a scope covering the pilot.'
        else:
            action='RECREATE'; replacement=''; why='Preserve observed grant on the pilot; no expansion to other subscriptions. Privileged and unsupported grants remain blockers.'
        role_choices[k]=(action,replacement);record('roles',r,action,why,replacement)
    # New elevated grants change the security boundary, even without a policy-pair conflict.
    for r in d['roles']['gained']:
        rd=roles.get(norm(prop(r,'roleDefinitionId')).rsplit('/',1)[-1],{})
        if any(covers(x) and role_key(x)==role_key(r) for x in before['roles']): continue
        permissions=prop(rd,'permissions',[]) or []
        actions=[str(x).lower() for p in permissions for x in p.get('actions',[])]
        if str(prop(rd,'roleName','')).lower() in ('owner','user access administrator','role based access control administrator') or any(x=='*' or x.startswith('microsoft.authorization/roleassignments/') and (x.endswith('/write') or x.endswith('/delete') or x.endswith('/*')) for x in actions):
            problem('Incoming privileged access not present in the observed baseline: '+r['id'])
    for r in d['exemptions']['lost']:
        record('exemptions',r,'REMAP','Preserve exemption with the corresponding replacement assignment when supported; never create a broader exemption.')
    # Use the existing compiler for exact bodies, scope checks, and dependency ordering.
    # These are automatic proposals, NOT reviewer approvals. No gate is marked approved.
    for item in reg['decisions']:
        item.update(automatic_proposal=True,action='KEEP',approved=False,reviewer='',rationale='Automatic plan proposal; no approval asserted.')
        k=norm(item['object']); t=item['task']
        if t=='Decide equivalent policy coverage':
            act,rep,sel=policy_choices[k];item.update(action=act,replacement_id=rep,role_assignment_ids=sel)
        elif t=='Review lost RBAC':
            act,rep=role_choices[k];item.update(action=act,replacement_id=rep)
        elif t=='Review lost exemption': item['action']='REMAP'
        elif t=='Review retained exemption': item['action']='KEEP'
    result=compile_plan(bundle,reg,now=now,automatic=True)
    result['blockers']=list(dict.fromkeys(result['blockers']+exceptions))
    result['status']='BLOCKED' if result['blockers'] else 'READY_FOR_DRY_RUN'
    result['changes']=changes
    result['observations']=notes
    result['baseline_signature']=governance_signature(bundle)
    result['approval']='NOT_APPROVED; whole-plan approval and live execution identity required for future writes'
    result['execution_enabled']=False
    result['operation_fingerprint']=digest({k:v for k,v in result.items() if k!='operation_fingerprint'})
    return result


def rehearse(saved,bundle,fresh=None,now=None):
    from .compiler import governance_signature
    now=now or datetime.now(timezone.utc)
    rebuilt=propose(bundle,now=now)
    if saved!=rebuilt: raise ValueError('Saved plan differs from the rebuilt plan or is stale; generate a new plan.')
    if saved['blockers']: raise ValueError('Plan is blocked; resolve the listed issues and run plan again.')
    if fresh is not None:
        ts=datetime.fromisoformat(fresh['metadata']['timestamp'])
        age=(now-ts).total_seconds()
        if fresh['errors'] or fresh['metadata'].get('error_count') or age<0 or age>3600 or governance_signature(fresh)!=saved['baseline_signature']:
            raise ValueError('Fresh snapshot is incomplete, stale or differs from the planned governance; replan.')
    return {'status':'DRY_RUN_COMPLETE','azure_writes':0,'live_preflight_verified':False,'fresh_snapshot_matches':fresh is not None,'operation_fingerprint':saved['operation_fingerprint'],'operations':saved['operations'],'remaining':['Global change approval','Execution identity and live write permission checks','Live resource existence and drift checks','Executor and rollback implementation']}
