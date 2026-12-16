"""Offline, review-only migration plan. Never executes Azure operations."""
from .inventory import prop
from pathlib import Path
import json
from datetime import datetime, timezone


def norm(x): return str(x or '').rstrip('/').lower()


def build_plan(analysis, errors, definitions, role_defs, identities, topology=None):
    a = analysis or {}
    sid = a.get('subscription', '')
    sub = '/subscriptions/' + sid
    steps = []
    def add(phase, action, obj, scope, detail, depends=()):
        key = 'P%03d' % (len(steps)+1)
        steps.append(dict(id=key, phase=phase, action=action, object=obj, scope=scope, detail=detail, depends_on=list(depends), status='REVIEW_REQUIRED'))
        return key
    blockers = []
    if not a or a.get('observed_only'): blockers.append('A valid prospective inventory is required.')
    if errors: blockers.append('Collection errors must be resolved or formally dispositioned.')
    delta = a.get('delta', {})
    for kind in ('policies','roles','exemptions'):
        if delta.get(kind, {}).get('status') != 'observed-projection': blockers.append('Unknown or unavailable '+kind+' projection.')
    if not topology: blockers.append('Topology unavailable; verify source, destination and ancestry manually.')
    gate = add('01 Preflight','Validate baseline',sid,sub,'Confirm current parent, same tenant, approved destination, snapshot freshness, visibility, PIM/deny assignments, reservations, quotas, and change authorization. Freeze conflicting GitOps pipelines.')
    reviews = [gate]
    defs = {norm(x.get('id')):x for x in definitions}
    roles = {norm(x.get('id')).rsplit('/',1)[-1]:x for x in role_defs}
    mi = {norm(x.get('assignmentId')):x for x in identities}
    for row in delta.get('policies',{}).get('lost',[]):
        aid = row['id']; did = prop(row,'policyDefinitionId',''); definition = defs.get(norm(did))
        refs = [did] + [r.get('policyDefinitionId') for r in prop(definition or {},'policyDefinitions',[]) or []]
        dep = [gate]
        for ref in dict.fromkeys(refs):
            if not ref or norm(ref) not in defs:
                blockers.append('Unresolved policy definition: '+str(ref)); continue
            if norm(ref).startswith('/providers/microsoft.management/managementgroups/'):
                dep.append(add('02 Governance','Review definition availability',ref,sub,'Verify target ancestry and referenced versions. If needed, recreate custom definition at an approved accessible scope before initiative/assignment; avoid widening governance.',[gate]))
        policy = add('02 Governance','Decide equivalent policy coverage',aid,sub,'Review target equivalents, parameters, effects, versions, selectors, overrides and exclusions. If required, prepare a subscription-scoped assignment; do not copy source MG-wide exclusions or modify target MG automatically. Initiative members must be available first.',dep)
        reviews.append(policy)
        if row.get('identity'):
            observed = mi.get(norm(aid),{}).get('observedRoleAssignments',[])
            names = ', '.join(str(prop(r,'roleDefinitionName') or prop(r,'roleDefinitionId')) for r in observed) or 'none observed (verify)'
            reviews.append(add('02 Governance','Review replacement identity and RBAC',aid,sub,'SystemAssigned recreation produces a new principal; UserAssigned reuse needs approval. Observed roles: '+names+'. Validate least privilege and deployment dependencies; never auto-grant Owner from roleDefinitionIds.',[policy]))
    for row in delta.get('policies',{}).get('gained',[]):
        reviews.append(add('02 Governance','Assess incoming policy',row['id'],sub,'Review Deny/Modify/DINE, parameters, scope exclusions, selectors and operational impact. Do not modify the target MG to accommodate the pilot without separate approval.',[gate]))
    for row in delta.get('roles',{}).get('lost',[]):
        rid = prop(row,'roleDefinitionId',''); rd = roles.get(norm(rid).rsplit('/',1)[-1])
        if not rd: blockers.append('Unresolved role definition: '+str(rid))
        reviews.append(add('02 Governance','Review lost RBAC',row['id'],sub,'Principal: '+str(prop(row,'principalId'))+'; role: '+str(rid)+'; assignable scopes: '+str(prop(rd or {},'assignableScopes',[]))+'. Check whether access is still required, equivalent grants exist, and custom role is assignable after move. Do not blindly copy privileged grants or policy identities.',[gate]))
    for row in delta.get('roles',{}).get('retained',[]):
        rid = prop(row,'roleDefinitionId',''); rd = roles.get(norm(rid).rsplit('/',1)[-1])
        if not rd:
            blockers.append('Unresolved retained role definition: '+str(rid))
        elif str(prop(rd,'roleType','')).lower() == 'customrole' or str(prop(rd,'type','')).lower() == 'customrole' or prop(rd,'isCustom',False):
            reviews.append(add('02 Governance','Validate retained custom role',row['id'],sub,'Verify role assignableScopes remain valid after move. Existing assignments can block the move if their role becomes unavailable. Current scopes: '+str(prop(rd,'assignableScopes',[])),[gate]))
    for row in delta.get('policies',{}).get('retained',[]):
        did = prop(row,'policyDefinitionId',''); d=defs.get(norm(did))
        if not d: blockers.append('Unresolved retained policy definition: '+str(did))
        refs=[did]+[r.get('policyDefinitionId') for r in prop(d or {},'policyDefinitions',[]) or []]
        if any(norm(ref).startswith('/providers/microsoft.management/managementgroups/') for ref in refs):
            reviews.append(add('02 Governance','Validate retained policy dependencies',row['id'],sub,'Retained assignment ID does not guarantee its custom definitions remain accessible. Verify all definition locations and initiative references against destination ancestry.',[gate]))
    for row in delta.get('roles',{}).get('gained',[]):
        reviews.append(add('02 Governance','Review incoming access',row['id'],sub,'Validate principal, role, conditions and least privilege; assess unintended access expansion.',[gate]))
    for category in ('lost','gained','retained'):
        for row in delta.get('exemptions',{}).get(category,[]):
            reviews.append(add('02 Governance','Review '+category+' exemption',row['id'],sub,'Validate assignment reference, expiration, category and approved justification. Re-map only if approved.',[gate]))
    for f in a.get('findings',[]):
        reviews.append(add('02 Governance','Resolve '+f['category'],f['object'],sub,f['message'],[gate]))
    prepare = add('03 Change preparation','Approve and prepare governance',sid,sub,'Resolve all reviews, obtain CAB/owner approval, coordinate Terraform/state, prepare approved subscription-specific changes before move where feasible, and validate no unintended impact on other subscriptions.',reviews)
    move = add('04 Move','Move exactly one subscription',sid,sub,'Authorized operator only, after fresh parent and governance checks. Destination MG: '+str(a.get('target'))+'. No move command executed by V4.',[prepare])
    verify = add('05 Validation','Capture AFTER and compare',sid,sub,'Verify parent, policy coverage and equivalence, RBAC, application operations and monitoring. Wait for propagation and evaluation; review new compliance results. Reconcile Terraform/GitOps before resuming pipelines.',[move])
    add('06 Contingency','Rollback if validation fails',sid,sub,'Keep source MG and governance intact. Review authorization and dependencies, move subscription back to '+str(a.get('source'))+', reconcile approved pilot changes, and capture a fresh snapshot. Do not delete shared objects.',[move])
    add('07 Close','Close change after validation',sid,sub,'Record approvals and evidence; no deletion of source MG or shared governance in single-subscription POC.',[verify])
    return dict(schema_version=1, mode='review-only', status='BLOCKED' if blockers else 'REVIEW_REQUIRED', source=a.get('source'), target=a.get('target'), subscription=sid, blockers=list(dict.fromkeys(blockers)), steps=steps, generated_at=datetime.now(timezone.utc).isoformat())


def render_plan(plan):
    from .report import table, raw, e
    return '<h3>'+e(plan['status'])+'</h3><p>Review-only dry run. No Azure writes. No automatic approval or executable commands.</p>'+table(['Blockers'],[(b,) for b in plan['blockers']])+table(['ID','Phase','Action','Object','Scope','Depends on','Review / acceptance criteria'],[(s['id'],s['phase'],s['action'],s['object'],s['scope'],', '.join(s['depends_on']),s['detail']) for s in plan['steps']])+raw(plan)


def offline_plan(snapshot, output):
    from .report import document
    def load(name): return json.loads((snapshot/name).read_text(encoding='utf-8'))
    def optional(name): return load(name) if (snapshot/name).exists() else None
    a = load('migration-impact.json'); errors=load('errors.json')
    defs = [json.loads(p.read_text()) for cat in ('builtin','custom','initiatives','other') for p in (snapshot/'policies'/cat).glob('*.json')]
    roles = [json.loads(p.read_text()) for p in (snapshot/'iam/role-definitions').glob('*.json')]
    plan=build_plan(a,errors,defs,roles,load('iam/managed-identities.json'),optional('topology.json'))
    from .review import enhance, render_graph, render_screen
    plan=enhance(plan,a,defs,optional('topology.json'))
    output.mkdir(parents=True,exist_ok=False)
    from .compiler import template
    from .review_ui import render_register
    reg=template(plan,load('metadata.json'),roles,load('iam/managed-identities.json'))
    (output/'migration-decisions.json').write_text(json.dumps(reg,indent=2))
    (output/'policy-conflicts.json').write_text(json.dumps(plan['policy_screening'],indent=2))
    (output/'migration-plan.json').write_text(json.dumps(plan,indent=2))
    document(output/'report.html','Azure migration plan V4.2',[('Review & approvals',render_register(reg,plan['policy_screening'],load('iam/managed-identities.json'))),('Migration plan',render_graph(plan)),('Policy conflicts & equivalence',render_screen(plan['policy_screening']))])
    return 2 if plan['blockers'] else 0
