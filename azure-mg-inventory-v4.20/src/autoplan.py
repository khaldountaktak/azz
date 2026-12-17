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


def _propose_base(bundle, now=None, omitted=None, profile=None, privileged_grants=None, retained_role_replacements=None, admin_preserve=None, admin_loss=None, admin_inherit=None, progress=None, identity_choices=None):
    progress=progress or (lambda label: None)
    progress('Reconcile policies and roles')
    from .compiler import template, compile_plan, governance_signature
    from .conflicts import expand
    from .profile import normalize_profile
    from .operation_graph import validate_graph
    profile=normalize_profile(profile); omitted=omitted or {};admin_preserve=admin_preserve or set();admin_loss=admin_loss or set();admin_inherit=admin_inherit or set();admin_candidates=[]
    from .providers.rbac import admin_candidate,exact_privileged_candidate,privilege_facts
    propose_access=not profile['review_each_access_change']; incoming_proposals=[]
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
    from .engine.strategy import StrategyRegistry
    registry=StrategyRegistry(); strategy_trace=[]; covered_grants={}
    from .identity_access import identity_need, idle_identity_issue
    for r in d['policies']['lost']:
        k=norm(r['id']); ef,unknown=effects(r); identity=r.get('identity') or {}; selected=[]
        need=identity_need(r,bundle['definitions'])
        evaluation=registry.evaluate('policies',r,future['policies'],bundle,covers,exrefs,profile=profile); strategy_trace.append(evaluation)
        match=evaluation['selected'] if evaluation['selected']['strategy']=='REUSE' else None
        if k in omitted:
            action='ACCEPT_LOSS';replacement='';why='Explicit conflict resolution: omit this source restriction; incoming governance remains. '+omitted[k]['rationale']
        elif not screen_rows([r],sub,source_anc) and k not in exrefs and not idle_identity_issue(bundle,r):
            action='ACCEPT_LOSS';replacement='';why='Pilot explicitly excluded by notScopes; no effective policy coverage to recreate.'
        elif evaluation['selected']['strategy']=='REVIEW':
            action='BLOCK'; replacement=''; why='A matching policy exists. Verify its identity and effective grants before creating a duplicate.'
            problem(why+' '+r['id'])
        elif match:
            covered_grants.update(match['grant_links'])
            action='REUSE'; replacement=match['candidate']; why='Reuse matching coverage on the destination path. '+('Use its existing remediation identity and verify effective access.' if need=='REQUIRED' else 'No new assignment or identity is needed.')
        else:
            action='RECREATE'; replacement=''; why='Preserve the outgoing assignment at subscription scope.'
            if need=='UNNEEDED' and str(identity.get('type','none')).lower()!='userassigned':
                why+=' No remediation effect requires a new identity.'
            if need=='REQUIRED' and str(identity.get('type','')).lower()=='systemassigned':
                why+=' A new assignment needs its own identity for remediation.'
                current_ids={norm(x['id']) for x in before['roles']}
                selected=sorted({x['id'] for x in ident.get(k,{}).get('observedRoleAssignments',[]) if norm(x['id']) in current_ids})
                if selected:
                    why+=' Preserve observed grants for the replacement identity where supported.'
            if identity and str(identity.get('type','')).lower() not in ('systemassigned','userassigned','none'):
                problem('Unsupported policy identity reuse/recreation: '+r['id'])
            if ef & {'modify','append','deployifnotexists'}:
                notes.append('Replacement write-effect policy may overlap before move; validate deployment side effects and do not trigger remediation automatically: '+r['id'])
        policy_choices[k]=(action,replacement,selected)
        record('policies',r,('ACCEPT_LOSS' if k in omitted else 'NOT_APPLICABLE') if action=='ACCEPT_LOSS' else action,why,replacement)
    retired={str(i['identity'].get('principalId','')).lower() for k,i in ident.items() if k in policy_choices and policy_choices[k][0]=='RECREATE' and str(i['identity'].get('type','')).lower()=='systemassigned'}-{''}
    def role_key(r):
        from .focused import role_reference_key
        return (norm(prop(r,'principalId')),role_reference_key(prop(r,'roleDefinitionId')),str(prop(r,'principalType') or '').lower(),prop(r,'condition'),prop(r,'conditionVersion'),prop(r,'delegatedManagedIdentityResourceId'))
    for r in d['roles']['retained']:
        if str(prop(r,'principalId')).lower() in retired and local(r): notes.append('Old policy identity retains an existing local grant after recreation; review whether it should be removed separately. No automatic revocation: '+r['id'])
    role_choices={}
    for r in d['roles']['lost']:
        k=norm(r['id']); evaluation=registry.evaluate('roles',r,future['roles'],bundle,covers,profile=profile); strategy_trace.append(evaluation)
        match=evaluation['selected'] if evaluation['selected']['strategy']=='REUSE' else None
        if k in covered_grants:
            action='REUSE'; replacement=covered_grants[k]; why='The matching policy identity already has this role at the required scope.'
            evaluation['selected']=dict(strategy=action,candidate=replacement,relation='EXISTING_REMEDIATION_GRANT')
        elif str(prop(r,'principalId')).lower() in retired:
            action='RECREATE'; replacement=''; why='Bind equivalent observed grant to the new policy principal, not the retired identity.'
        elif match:
            action='REUSE'; replacement=match['candidate']; why='Reuse '+match['relation']+' at a scope covering the pilot.'
        else:
            rd=roles.get(norm(prop(r,'roleDefinitionId')).rsplit('/',1)[-1],{})
            c=(exact_privileged_candidate(r,rd,sub,'outgoing')[0] if propose_access and privilege_facts(rd)['administrative'] else admin_candidate(r,rd,sub,'outgoing')) if profile['allow_admin_access_decisions'] else None
            if c and c['key'] in admin_loss:
                action='ACCEPT_LOSS';replacement='';why='Explicitly authorized loss of this observed administrative grant; no new grant created.'
            else:
                action='RECREATE'; replacement=''; why='Preserve observed grant on the pilot; no expansion to other subscriptions. Unsupported grants remain blockers.'
                if c and propose_access:why='Propose the exact observed administrative grant on the pilot; review with the whole plan before any future write.'
                elif c and c['key'] not in admin_preserve:admin_candidates.append(c)
                elif c and c['key'] in admin_preserve:why='Explicitly authorized exact existing administrative grant at pilot scope; live effective access and security approval required.'
        role_choices[k]=(action,replacement);record('roles',r,action,why,replacement)
    # New elevated grants change the security boundary, even without a policy-pair conflict.
    for r in d['roles']['gained']:
        rd=roles.get(norm(prop(r,'roleDefinitionId')).rsplit('/',1)[-1],{})
        if any(covers(x) and role_key(x)==role_key(r) for x in before['roles']): continue
        if privilege_facts(rd)['broad_or_administrative']:
            c=(exact_privileged_candidate(r,rd,sub,'incoming')[0] if propose_access else admin_candidate(r,rd,sub,'incoming')) if profile['allow_admin_access_decisions'] else None
            if c and propose_access:
                incoming_proposals.append({**c,'action':'INHERIT_EXISTING_GRANT','operation_id':None,'approval_state':'PENDING_WHOLE_PLAN','assignment_scope_after':c['source_scope']})
                next(x for x in changes if x['kind']=='roles' and norm(x['object'])==norm(r['id']))['reason']='Destination administrative access becomes applicable by inheritance; no write. Review this access change in the whole plan.'
            elif c and c['key'] in admin_inherit:
                notes.append('Explicitly accepted new inherited administrative grant: '+r['id']+'; verify live effective access and security authorization.')
                next(x for x in changes if x['kind']=='roles' and norm(x['object'])==norm(r['id']))['reason']='Explicitly accepted destination administrative inheritance; no write to destination governance.'
            else:
                if c:admin_candidates.append(c)
                if propose_access:
                    reason=exact_privileged_candidate(r,rd,sub,'incoming')[1] if profile['allow_admin_access_decisions'] else 'Incoming privileged inheritance forbidden by planning profile'
                    problem('Cannot verify incoming privileged inheritance: '+r['id']+'; '+str(reason or 'unsupported evidence'))
                else:problem('Incoming privileged access not present in the observed baseline: '+r['id'])
    for r in d['exemptions']['lost']:
        record('exemptions',r,'REMAP','Preserve exemption with the corresponding replacement assignment when supported; never create a broader exemption.')
    # Use the existing compiler for exact bodies, scope checks, and dependency ordering.
    # These are automatic proposals, NOT reviewer approvals. No gate is marked approved.
    for item in reg['decisions']:
        item.update(automatic_proposal=True,action='KEEP',approved=False,reviewer='',rationale='Automatic plan proposal; no approval asserted.')
        k=norm(item['object']); t=item['task']
        if t=='Decide equivalent policy coverage':
            act,rep,sel=policy_choices[k];item.update(action=act,replacement_id=rep,role_assignment_ids=sel,identity_choice=(identity_choices or {}).get(k))
        elif t=='Review lost RBAC':
            act,rep=role_choices[k];item.update(action=act,replacement_id=rep)
        elif t=='Review lost exemption': item['action']='REMAP'
        elif t=='Review retained exemption': item['action']='KEEP'
    progress('Compile operation graph')
    result=compile_plan(bundle,reg,now=now,automatic=True,max_age_hours=profile['max_snapshot_age_hours'],privileged_grants=privileged_grants,retained_role_replacements=retained_role_replacements,planning_profile=profile,admin_preserve=admin_preserve)
    if profile['allowed_target_management_groups'] and norm(a['target']) not in profile['allowed_target_management_groups']: problem('Destination excluded by planning profile: '+a['target'])
    for op in result['operations']:
        if op['kind'] in ('create-policyDefinitions','create-policySetDefinitions','create-policy-definition-version','create-initiative-version') and not profile['allow_custom_policy_cloning']: problem('Custom policy cloning forbidden by profile: '+op['resource_id'])
        if op['kind']=='extend-role-assignable-scopes' and not profile['allow_custom_role_scope_extension']: problem('Role scope extension forbidden by profile: '+op['resource_id'])
        if op['kind']=='create-role-definition' and not profile['allow_custom_role_cloning']: problem('Custom role cloning forbidden by profile: '+op['resource_id'])
    from .placement import analyze
    graph_problems,ordered=validate_graph(result['operations'],a['subscription'],a['source'],a['target'],analyze(bundle))
    result['operations']=ordered
    result['blockers']=list(dict.fromkeys(result['blockers']+exceptions+graph_problems))
    result['status']='BLOCKED' if result['blockers'] else 'READY_FOR_DRY_RUN'
    from .identity_access import GRANT,NONE,PROPOSE
    choices={norm(o['resource_id']):o.get('identity_choice') for o in ordered if o['kind']=='create-policy-assignment'}
    for c in changes:
        choice=choices.get(norm(result['replacement_assignments'].get(norm(c['object']))))
        if choice in (GRANT,PROPOSE):
            c['reason']+=' Propose additional access for remediation subject to security approval.'
        elif choice==NONE:
            c['reason']+=' No new permissions proposed. Verify remediation needs.'
        if norm(c['object']) in result.get('retired_roles',{}):
            c.update(action='REPLACE',reason='Explicitly authorized exact-permission replacement of source-scoped role, grant first and verify live access before retiring original.',replacement=result['retired_roles'][norm(c['object'])]['replacement_operation'])
    # Make the actual assignment location explicit; pilot coverage is not placement.
    future_index={norm(r['id']):r for group in future.values() for r in group}
    for c in changes:
        c['pilot_coverage_scope']=c['scope'] if within(c['scope'],sub) else sub
        c['assignment_scope_after']=None
        c['write_intent']='NO_WRITE' if c['action'] in ('KEEP','INHERIT','REUSE','NOT_APPLICABLE','ACCEPT_LOSS') else 'CANDIDATE_ONLY'
        if c['action'] in ('KEEP','INHERIT'):
            c['assignment_scope_after']=c['scope']
        elif c['action']=='REUSE':
            c['assignment_scope_after']=prop(future_index.get(norm(c['replacement']),{}),'scope')
        elif c['action'] in ('RECREATE','REMAP','REPLACE'):
            c['assignment_scope_after']=c['scope'] if within(c['scope'],sub) else sub
    result['changes']=changes
    result['admin_candidates']=admin_candidates
    result['access_proposals']=result.get('access_proposals',[])+sorted(incoming_proposals,key=lambda x:x['key'])
    if result['access_proposals']:notes.append('Proposed privileged access changes are not authorizations. Review exact principals, scopes, conditions and effective access with the whole plan before any live action.')
    for v in result.get('version_relocations',{}).values():notes.append('Version relocation '+v['source']+' -> '+v['replacement']+' ('+v['version']+'); '+v['limitations'])
    for x in result.get('role_scope_extensions',{}).values():notes.append('Shared custom role scope extension: '+x['role_name']+'; add only '+x['added_scope']+'; permission blocks and role ID unchanged; role owner and whole-plan approval required.')
    result['strategy_evaluations']=strategy_trace
    result['observations']=notes
    result['baseline_signature']=governance_signature(bundle)
    result['approval']='NOT_APPROVED; whole-plan approval and live execution identity required for future writes'
    result['execution_enabled']=False
    from .engine.resource_checks import screen_resources
    progress('Screen resource impact')
    result['resource_screening']=screen_resources(bundle,result)
    for f in result['resource_screening']['findings']:
        result['blockers'].append('New supported resource restriction '+f['id']+': '+f['resource']+'; '+f['detail'])
    if result['resource_screening']['findings']:result['status']='BLOCKED'
    progress('Rehearse transition')
    if not result['blockers']:
        from .engine.transitions import simulate
        result['transition_rehearsal']=simulate(bundle,result)
        if result['transition_rehearsal']['errors']:
            result['blockers'].extend('Transition rehearsal: '+e for e in result['transition_rehearsal']['errors']);result['status']='BLOCKED'
    else: result['transition_rehearsal']={'status':'NOT_RUN_BLOCKED','trace':[],'azure_writes':0,'limitations':'Resolve plan blockers first.'}
    # Advisory handoff only. The tool does not know Terraform addresses, ownership,
    # state or the team's repository layout; it must not guess or alter any of them.
    result['gitops_handoff']={'status':'REQUIRES_OWNER_RECONCILIATION','subscription':a['subscription'],'source_parent':a['source'],'target_parent':a['target'],'proposed_creations':[o['resource_id'] for o in result['operations'] if o['kind'].startswith('create-')],'proposed_role_scope_updates':list(result.get('role_scope_extensions',{}).values()),'proposed_retirements':[o['resource_id'] for o in result['operations'] if o['kind']=='retire-role-assignment'],'definition_remaps':result.get('definition_remaps',{}),'version_relocations':result.get('version_relocations',{}),'role_remaps':result.get('role_remaps',{}),'checks':['Freeze conflicting automation and identify infrastructure owners before future apply.','Update subscription parent in source of truth and align policy/RBAC configuration with approved plan.','Identify Terraform resource addresses and ownership manually; use approved import/state reconciliation workflow only after actual Azure verification.','Run Terraform plan and confirm no unintended recreation or reversal.'],'limitations':'No Terraform state, code, resource addresses or ownership were read; no import/state command is generated or executed.'}
    result['operation_fingerprint']=digest({k:v for k,v in result.items() if k!='operation_fingerprint'})
    return result


def propose(bundle, now=None, decisions=None, profile=None, progress=None):
    """Replay typed inputs against successive deterministic question sets.
    No approval can remove an unrelated blocker. Newly revealed questions are
    accepted only if they were generated by the preceding valid decisions.
    """
    from .decisions import derive_questions, decision_template, validate_inputs, HANDLERS
    from .profile import normalize_profile
    profile=normalize_profile(profile)
    progress=progress or (lambda label: None)
    baseline=_propose_base(bundle,now=now,profile=profile,progress=progress)
    progress('Evaluate required decisions')
    questions=derive_questions(bundle,baseline,profile)
    template=decision_template(bundle,baseline,questions,profile)
    if decisions is None: decisions=template
    if not isinstance(decisions,dict) or set(decisions)!=set(template) or decisions.get('context')!=template['context'] or type(decisions.get('schema_version')) is not int or decisions['schema_version']!=1 or not isinstance(decisions.get('decisions'),list):
        raise ValueError('Decision inputs do not match this snapshot, destination, profile or question set. Regenerate; no decisions reused across snapshots.')
    pending=list(decisions['decisions']); ids=[d.get('question_id') if isinstance(d,dict) else None for d in pending]
    if any(not isinstance(i,str) for i in ids) or len(set(ids))!=len(ids) or len(ids)>256:raise ValueError('Invalid, duplicate or excessive decision inputs')
    result=baseline; accepted=[]; history=[]; state={'identity_choices':{},'omitted':{},'grants':set(),'replacements':set(),'admin_preserve':set(),'admin_loss':set(),'admin_inherit':set()}; seen=set()
    while pending:
        qmap={q['id']:q for q in questions}; applicable=[d for d in pending if d['question_id'] in qmap]
        if not applicable:raise ValueError('Unknown or no longer actionable decision: '+', '.join(d['question_id'] for d in pending))
        validated=validate_inputs({**template,'decisions':applicable},template,questions)['decisions']
        for d in validated:
            q=qmap[d['question_id']];HANDLERS[d['action']](state,q,d)
            history.append({**d,'object':q['object'],'evidence':q.get('conflicts',q.get('candidate'))});accepted.append(d)
        pending=[d for d in pending if d['question_id'] not in {x['question_id'] for x in applicable}]
        key=digest([state['identity_choices'],sorted(state['omitted']),sorted(state['grants']),sorted(state['replacements']),sorted(state['admin_preserve']),sorted(state['admin_loss']),sorted(state['admin_inherit'])])
        if key in seen:raise ValueError('Decision loop detected; replan with corrected input')
        seen.add(key)
        result=_propose_base(bundle,now=now,omitted=state['omitted'],profile=profile,privileged_grants=state['grants'],retained_role_replacements=state['replacements'],admin_preserve=state['admin_preserve'],admin_loss=state['admin_loss'],admin_inherit=state['admin_inherit'],progress=progress,identity_choices=state['identity_choices'])
        questions=derive_questions(bundle,result,profile)
    inputs={**template,'decisions':sorted(accepted,key=lambda d:d['question_id'])}
    result['schema_version']=3
    result['engine_version']='4.20'
    result['synthetic_demo']=bundle['metadata'].get('synthetic_demo') is True
    result['profile']=profile
    result['decision_inputs']=inputs
    result['decision_template']={**template,'decisions':inputs['decisions']}
    result['resolved_decisions']=history
    resolvable={x for q in questions for x in q['resolves']}
    result['status']='DECISION_REQUIRED' if questions and set(result['blockers'])<=resolvable else 'BLOCKED' if result['blockers'] else 'READY_FOR_DRY_RUN'
    result['questions']=questions if result['status']=='DECISION_REQUIRED' else []
    # Expose eligible administrative decisions even while unrelated technical
    # blockers remain. These decisions cannot waive the other blockers.
    result['deferred_questions']=[q for q in questions if q['kind'] in ('OUTGOING_ADMIN_ACCESS','INCOMING_ADMIN_ACCESS','OBSERVED_PRIVILEGED_GRANT','POLICY_IDENTITY_ACCESS')] if result['status']=='BLOCKED' else []
    from .issue_report import issue_details
    result['blocker_details']=issue_details(bundle,result)
    result['deferred_question_count']=len(questions) if result['status']=='BLOCKED' else 0
    from .cleanup import plan as cleanup_plan
    from .placement import describe
    a=bundle['analysis']
    result['definition_placement']=describe(bundle,result)
    result['source_cleanup']=cleanup_plan(bundle,result)
    retiring={g['scope'] for g in result['source_cleanup']['groups'] if g['status']=='REVIEW_AFTER_MOVE'}
    for item in result['definition_placement']:
        if item['strategy']=='RELOCATE' and norm(item['source']).split('/providers/microsoft.authorization/')[0] in retiring and norm(MG+a['target'])!=norm(MG+bundle['metadata']['tenant_id']):
            item['target_candidate']=MG+a['target']
            item['checks'].append('After verification, if the destination needs a shared catalog, reuse or publish the definition at '+a['target']+'. Migrate members before initiatives, switch only the subscription assignment, verify exemptions and identity access, then retire the temporary copy. Otherwise keep the subscription definition.')
    for group in result['source_cleanup']['groups']:
        for row in group['items']:
            decision=next((x for x in result['definition_placement'] if norm(x['source'])==norm(row['id'])),None)
            if not decision:continue
            if decision['strategy']=='SHARE':
                row['action']='Keep until all remaining consumers are switched to the common definition and verified.'
            elif decision['strategy']=='RELOCATE' and group['status']=='KEEP':
                row['action']='Review this definition separately after the move. Keep the group and any definitions still referenced.'
    result['gitops_handoff']['definition_placement']=result['definition_placement']
    result['operation_fingerprint']=digest({k:v for k,v in result.items() if k!='operation_fingerprint'})
    return result


def rehearse(saved,bundle,fresh=None,now=None):
    from .compiler import governance_signature
    now=now or datetime.now(timezone.utc)
    rebuilt=propose(bundle,now=now,decisions=saved.get('decision_inputs'),profile=saved.get('profile'))
    if saved!=rebuilt: raise ValueError('Saved plan differs from the rebuilt plan or is stale; generate a new plan.')
    if saved['blockers']: raise ValueError('Plan is blocked; resolve the listed issues and run plan again.')
    if fresh is not None:
        ts=datetime.fromisoformat(fresh['metadata']['timestamp'])
        age=(now-ts).total_seconds()
        if fresh['errors'] or fresh['metadata'].get('error_count') or not fresh['metadata'].get('detailed_states') or ts<=datetime.fromisoformat(bundle['metadata']['timestamp']) or age<0 or age>60*saved['profile']['max_fresh_age_minutes'] or governance_signature(fresh)!=saved['baseline_signature']:
            raise ValueError('Fresh snapshot is incomplete, stale or differs from the planned governance; replan.')
    return {'status':'DRY_RUN_COMPLETE','azure_writes':0,'live_preflight_verified':False,'fresh_snapshot_matches':fresh is not None,'operation_fingerprint':saved['operation_fingerprint'],'operations':saved['operations'],'transition_rehearsal':saved['transition_rehearsal'],'remaining':['Global change approval','Execution identity and live write permission checks','Live resource existence and drift checks','Executor and rollback implementation']}
