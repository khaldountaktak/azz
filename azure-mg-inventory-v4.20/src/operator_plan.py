"""Short, deterministic operator view of the saved plan. Never authorizes writes.
The technical report remains the source of exact requests and raw evidence.
"""
from collections import Counter
from .inventory import prop
from .focused import norm
from .report import e,table

LABELS={'policies':'Policy assignments','roles':'RBAC assignments','exemptions':'Policy exemptions'}
OP_LABELS={'extend-role-assignable-scopes':'Extend existing role scope','create-policyDefinitions':'Create custom policy definition','create-policySetDefinitions':'Create initiative','create-policy-assignment':'Create policy assignment','create-role-definition':'Create custom role','create-role-assignment':'Grant existing permissions','create-exemption':'Restore exemption','retire-role-assignment':'Retire replaced local grant','move-subscription':'Move subscription','create-policy-definition-version':'Restore policy version','create-initiative-version':'Restore initiative version'}
ISSUE_LABELS={'POLICY_IDENTITY_GRANTS':'Verify access for the replacement policy identity','ACCESS_EVIDENCE_OR_CONSTRAINT':'Exact access proposal cannot be verified','POLICY_VERSION_RELOCATION':'Cannot yet preserve the policy version history','POLICY_IDENTITY_DEPENDENCY':'Identity permissions depend on another change','POLICY_ANALYSIS_INCOMPLETE':'Policy compatibility is not fully verified','OUTGOING_PRIVILEGED_ACCESS':'Existing administrative access may be lost','INCOMING_PRIVILEGED_ACCESS':'Destination introduces administrative access'}
CHECKS=[
 ('Change authorization','Review the complete proposed plan (including elevated grants and new inheritance) with the security owner and obtain ticket/CAB approval bound to its fingerprint. No approval is implied by planning.'),
 ('Inventory freshness','Collect a new snapshot immediately before execution; compare hierarchy, governance and versions with the saved plan. Stop if anything differs.'),
 ('Execution and return access','Verify effective write permissions for the migration identity at the subscription, source and destination; verify ability to move back. For any proposed shared role scope extension, verify roleDefinitions/write on every existing and added assignable scope and approval from the role owner. Check PIM, group membership, RBAC conditions and deny assignments.'),
 ('Policy and workload safety','Review actual effective definition versions, exemptions, selectors, DINE/Modify overlap and remediation behavior. Check resource deployment/update tests, resource locks, quotas and reservations as applicable.'),
 ('Terraform / GitOps','Coordinate the configuration owner, freeze competing deployments and reconcile the parent, role assignable scopes and other governance changes before resuming automation.'),
 ('Recovery readiness','Keep source hierarchy intact; verify exact compensation, recovery access, and application owner go/no-go criteria.')]
CAPABILITIES=[
 ('Hierarchy, policy and RBAC inheritance','Collected / projected','Limited to the chosen subscription and target; no change to unrelated subscriptions.'),
 ('Policy definitions, initiatives, exemptions','Supported subset','Exact observed properties, dependency resolution, supported remapping; unknown/system-managed configurations can block.'),
 ('Policy versions and preview','Supported subset','Exact or reported effective versions, compatible catalog projections, preview channel; verified stable custom histories up to four versions; missing/contradictory evidence blocks. Future version lifecycle remains a GitOps responsibility.'),
 ('Managed identities / conditional RBAC','Supported subset','New system identity with observed grants, eligible local user-assigned identity, supported unchanged-principal conditions; exact supported broad/admin grants are proposed, never implicitly authorized; global security/change approval is required.'),
 ('Policy compatibility / application impact','Partial static screening','Not a complete policy evaluator; unsupported expressions block when screened. Resource health and actual enforcement require live verification.'),
 ('PIM, groups, deny assignments, delegated identity','External verification required','No complete effective-access evaluation; do not infer safety from role assignments alone.'),
 ('Resource locks, quotas, reservations, billing, service dependencies','External verification as applicable','No automatic modification. Review workload/platform impact and confirm with owners.'),
 ('Live writes, rollback, concurrent execution','Not implemented','Read-only inventory and in-memory rehearsal only. No production authorization or transactional guarantees.')]

def operator_summary(bundle,result,compliance=None):
    a=bundle['analysis'];nodes={norm(n['id']):n.get('name') for n in bundle.get('topology') or []};sub='/subscriptions/'+a['subscription'];
    roles={norm(x['id']).rsplit('/',1)[-1]:x for x in bundle['roles']}
    roles.update({norm(o['resource_id']).rsplit('/',1)[-1]:o['body'] for o in result['operations'] if o['kind']=='create-role-definition'})
    def role_name(rid):return prop(roles.get(norm(rid).rsplit('/',1)[-1],{}),'roleName') or (rid or '').rsplit('/',1)[-1]
    def scope_name(rid):
        n=norm(rid)
        if n==norm(sub):return 'Migrating subscription'
        if nodes.get(n):return nodes[n]
        if n.startswith(norm(sub)+'/'):return 'Migrating subscription / '+rid[len(sub)+1:]
        if n.startswith('/providers/microsoft.management/managementgroups/'):return rid.rsplit('/',1)[-1]
        return rid or 'Not applicable'
    ops=[]
    for o in result['operations']:
        k=o['kind'];p=(o.get('body') or {}).get('properties',{});scope=o['resource_id'].split('/providers/Microsoft.Authorization/')[0];name=p.get('displayName') or p.get('roleName') or o['resource_id'].rsplit('/',1)[-1];extra=''
        if k=='create-role-assignment':
            name=role_name(p.get('roleDefinitionId')); principal=p.get('principalId');extra='New policy identity from '+principal['$operation'] if isinstance(principal,dict) else 'Same principal: '+str(principal or 'Unknown');
            if p.get('condition'):extra+='; condition retained'
        if k=='extend-role-assignable-scopes':extra='Add only '+scope_name(sub)+' to AssignableScopes; retain every existing scope, role ID and permission block. Shared role owner approval and write checks required.'
        if k=='move-subscription':name=a['source']+' -> '+a['target'];scope='';extra='Only changes the subscription parent; resources are not relocated.'
        elif k in ('create-policyDefinitions','create-policySetDefinitions','create-policy-definition-version','create-initiative-version') and p.get('version'):extra='Version '+p['version']
        elif k=='create-policy-assignment' and p.get('definitionVersion'):extra='Keep selector '+p['definitionVersion']
        ops.append(dict(id=o['id'],identity_choice=o.get('identity_choice'),kind=k,phase=o['phase'],action=OP_LABELS.get(k,k),object=name,scope=scope_name(scope) if scope else a['target'],detail=extra,depends_on=list(o['depends_on']),resource_id=o['resource_id'],principal_type=p.get('principalType'),principal_binding=p.get('principalId',{}).get('$operation') if isinstance(p.get('principalId'),dict) else None,condition_retained=bool(p.get('condition')),identity_type=(o.get('body') or {}).get('identity',{}).get('type'),version=p.get('version'),selector=p.get('definitionVersion'),scope_extension=result.get('role_scope_extensions',{}).get(norm(o['resource_id'])) if k=='extend-role-assignable-scopes' else None))
    changes=[]
    for k,d in a['delta'].items():
        counts=Counter(c['action'] for c in result['changes'] if c['kind']==k)
        changes.append(dict(kind=LABELS[k],before=d.get('before_count',len(d['retained'])+len(d['lost'])),retained=len(d['retained']),lost=len(d['lost']),incoming=len(d['gained']),reuse=counts['REUSE'],recreate=counts['RECREATE']+counts['REMAP']+counts['REPLACE'],accepted_loss=counts['ACCEPT_LOSS'],expected=len(result['expected'][{'policies':'policy_assignment_ids','roles':'role_assignment_ids','exemptions':'exemption_ids'}[k]])))
    issues=result.get('blocker_details',{});byid={x['id']:x for x in issues.get('issues',[])};roots=[]
    for g in issues.get('groups',[]):
        x=byid[g['root']];ev=x.get('evidence',{});roots.append(dict(id=x['id'],code=x['code'],stage=x['stage'],title=ISSUE_LABELS.get(x['code'],x['code'].replace('_',' ').capitalize()),object=ev.get('role_name') or ev.get('name') or x['stage'],reason=x['reason'],next_action=x['next_action'],dependent=len(g['dependent_findings']),category=x['category'],unresolved_entries=len(ev.get('unknown_expressions',[]))))
    titles={'POLICY_IDENTITY_ACCESS':'Choose access for the replacement policy identity','OUTGOING_ADMIN_ACCESS':'Preserve or intentionally retire an existing administrative grant','INCOMING_ADMIN_ACCESS':'Accept intended destination inheritance','OBSERVED_PRIVILEGED_GRANT':'Authorize exact observed broad permissions','RETAINED_ROLE_REPLACEMENT':'Authorize equivalent replacement of a local grant'}
    questions=[dict(id=q['id'],kind=q['kind'],title=titles.get(q['kind'],q['kind'].replace('_',' ').capitalize()),role=q.get('candidate',{}).get('role_name'),deferred=q in result.get('deferred_questions',[])) for q in result.get('questions',[])+result.get('deferred_questions',[])]
    recorded=[]
    for d in result.get('resolved_decisions',[]):
        ev=d.get('evidence') if isinstance(d.get('evidence'),dict) else {}
        recorded.append(dict(action=d['action'],role=ev.get('role_name') or d.get('object',''),reviewer=d.get('reviewer',''),rationale=d.get('rationale','')))
    access=[]
    for c in result.get('access_proposals',[]):
        inherited=c['action']=='INHERIT_EXISTING_GRANT'
        access.append(dict(action='Inherit existing grant (no Azure write)' if inherited else 'New remediation access' if c['action']=='NEW_REMEDIATION_ACCESS' else 'Preserve exact grant',role=c['role_name'],principal=c.get('original_principal'),principal_type=c.get('principal_type'),binding=c.get('binding_source') or '',source_scope=scope_name(c['source_scope']),assignment_scope_after=scope_name(c['assignment_scope_after']),pilot_coverage=scope_name(c['target_scope']),operation=c.get('operation_id') or 'None — inheritance',condition=c.get('condition'),approval_state=c['approval_state'],object=c['object']))
    from .inventory_view import build_hierarchy,build_inventory
    hierarchy=build_hierarchy(bundle)
    inventory=build_inventory(bundle,result,hierarchy,compliance)
    from .operator_view import policy_review
    review=policy_review(issues.get('issues',[]))
    # Link the readable migration narrative to observed assignments and compiled
    # operations. This is a presentation projection, not a second planner.
    inventory_items={norm(i['id']):(layer,i) for layer in inventory['layers'] for i in layer['items']}
    op_by_resource={norm(o['resource_id']):o for o in ops}
    replacements={norm(k):norm(v) for k,v in result.get('replacement_assignments',{}).items()}
    proposal_by_object={norm(x['object']):x for x in access}
    journey=[]
    for c in result['changes']:
        oid=norm(c['object']);layer,item=inventory_items.get(oid,({},{}));rep=norm(c.get('replacement') or replacements.get(oid));other_layer,other=inventory_items.get(rep,({},{}));op=op_by_resource.get(rep,{});ac=proposal_by_object.get(oid,{})
        journey.append(dict(action=c['action'],kind=c['kind'],name=item.get('name') or c['name'],object_id=c['object'],scope=layer.get('name') or scope_name(c.get('scope')),replacement_name=other.get('name'),replacement_scope=other_layer.get('name') or (scope_name(c.get('assignment_scope_after')) if c.get('assignment_scope_after') else None),replacement_id=rep,operation=ac.get('operation') or op.get('id'),reason=c['reason'],principal_type=item.get('subtitle') if c['kind']=='roles' else None))

    # Explicit distinction: a successful rehearsal is not permission to migrate.
    return dict(definition_placement=result.get('definition_placement',[]),source_cleanup=result.get("source_cleanup",{}),schema_version=1,status=result['status'],live_execution='DISABLED — no Azure writes',synthetic=bool(result.get('synthetic_demo')),tenant=bundle['metadata']['tenant_id'],snapshot_timestamp=bundle['metadata']['timestamp'],subscription=a['subscription'],subscription_name=nodes.get(norm(sub)) or a['subscription'],source=a['source'],target=a['target'],fingerprint=result['operation_fingerprint'],governance=changes,journey=journey,operations=ops,access_changes=access,hierarchy=hierarchy,inventory=inventory,root_issues=roots,policy_review=review,raw_blocker_count=len(result['blockers']),decisions=questions,recorded_decision_count=len(recorded),recorded_decisions=recorded,rehearsal=result.get('transition_rehearsal',{}).get('status'),checks=CHECKS,coverage=CAPABILITIES,versions=[dict(phase=phase,unresolved=x.get('coverage',{}).get('unknown_entries'),resolutions=x.get('coverage',{}).get('selected_version_resolution_counts',{})) for phase,x in result.get('conflicts',{}).items()],version_relocations=len(result.get('version_relocations',{})))

def render_operator(s):
    from .operator_view import render
    return render(s)


def markdown(s):
    def cell(x):return str(x if x is not None else '').replace('\\','\\\\').replace('|','\\|').replace('\n',' ').replace('<','&lt;').replace('>','&gt;').replace('`','\\`')
    def tab(head,rows):return ['| '+' | '.join(map(cell,head))+' |','| '+' | '.join('---' for _ in head)+' |',*['| '+' | '.join(map(cell,r))+' |' for r in rows],'']
    lines=['# Subscription migration runbook','',f"**{cell(s['status'])}** — {cell(s['live_execution'])}",'',f"{cell(s['source'])} -> {cell(s['target'])}",f"Subscription: {cell(s['subscription_name'])} ({s['subscription']})",f"Snapshot: {s['snapshot_timestamp']}",f"Plan fingerprint: `{s['fingerprint']}`",'', 'Synthetic demo only.' if s['synthetic'] else 'Private change evidence. Not approval to execute.','', '## 1. Source and destination','']
    h=s['hierarchy'];common=set(h['source_ids'])&set(h['target_ids']);shared=h['shared_path']
    if shared:lines+=['Shared path: '+cell(('… / ' if not (h['source_reaches_root'] and h['target_reaches_root']) else '')+' / '.join(shared)),'']
    for side,title in [('source','Current branch'),('target','Destination branch')]:
        path=[n for k,n in zip(h[side+'_ids'],h[side+'_path']) if k not in common] if shared else h[side+'_path']
        if not path:path=['Directly below shared path'] if shared else [s[side]]
        lines+=[title+': '+cell(' / '.join(path+[s['subscription_name']])),'']
    lines+=['## 2. Governance by level','', 'The same subscription moves between branches. Each scope and its direct assignments are shown once; counts do not represent effective access.','']
    from .layer_view import summary_counts
    inv=s['inventory']
    for group,title in [('shared','Common ancestors'),('source','Source-only branch'),('target','Destination-only branch'),('local','Subscription and child scopes'),('unverified','Scopes with unverified hierarchy')]:
        rows=[x for x in inv['layers'] if x['group']==group]
        if rows:lines+=['### '+title,'']+['- **'+cell(x['name'])+'** — '+cell(summary_counts(x)) for x in rows]+['']
    lines+=['Open each level in the HTML report to inspect assignments and their dependencies. Catalog templates and workload context are in Evidence.','', '### Candidate plan impact','']
    lines+=tab(['Object','Before','Retained','Lost','Incoming','Reuse','Recreate / remap','Candidate after'],[(x['kind'],x['before'],x['retained'],x['lost'],x['incoming'],x['reuse'],x['recreate'],x['expected']) for x in s['governance']])
    lines+=['Counts are candidate assignment IDs; they are not an effective-access or compliance guarantee. A blocked plan can be incomplete.','']
    if s.get('definition_placement'):
        lines+=['### Definition placement','', 'Only definitions can be shared. Replacement assignments stay on the migrating subscription. Follow-up changes require separate review.','']
        lines+=tab(['Rule','Strategy','Preparation scope','Reason','Checks'],[(x['name'],x['strategy'],x['location'],x['reason'],' '.join(x['checks'])) for x in s['definition_placement']])
    if s['access_changes']:
        lines+=['### Proposed privileged access changes','', 'These are candidate actions, not per-role approval requests. Global plan approval and live checks remain mandatory.','']+tab(['Action','Role','Principal / identity','Current assignment scope','Future assignment scope','Operation'],[(x['action'],x['role'],('New policy identity (from '+x['binding']+')' if x['binding'] else x['principal']),x['source_scope'],x['assignment_scope_after'],x['operation']) for x in s['access_changes']])
    lines+=['## 3. Issues and decisions','']
    review=s.get('policy_review',{})
    if review.get('blocker_ids'):
        lines+=['### Policy compatibility check incomplete','',f"{review['distinct_entries']} distinct unresolved diagnostic entries. "+', '.join(f'{k}: {v} reported entries' for k,v in review['phase_counts'].items())+'.','These are analysis limitations, not confirmed conflicts. Both phase checks remain mandatory. Retrieve the required policy evidence and regenerate the plan.','']
        if review['groups']:
            lines+=tab(['Policy / initiative','Origin','Entries by phase','Exact reason'],[(x['name'],x['origin'],', '.join(k+': '+str(v) for k,v in x['counts'].items()),x['reason']) for x in review['groups']])
        else:lines+=['Detailed unresolved expressions unavailable; inspect the raw blockers.','']
    other=[x for x in s['root_issues'] if x.get('code')!='POLICY_ANALYSIS_INCOMPLETE']
    if other:lines+=tab(['Finding','Object','Next action'],[(x['title'],x['object'],x['next_action']) for x in other])
    elif not s['raw_blocker_count']:lines+=['No root findings reported by the supported checks. Live checks remain mandatory.','']
    elif not review.get('blocker_ids'):lines+=['Detailed findings unavailable. Inspect the saved raw blockers.','']
    lines+=[f"Available choices: {len(s['decisions'])}; recorded: {s['recorded_decision_count']}. Review the HTML report and use resolve. Decisions do not override other blockers.",'','## 4. Candidate sequence','']
    for phase in ('prepare','move','post-move'):
        lines+=['### '+phase.capitalize(),'']+tab(['Step','Action','Object','Scope','Details','Depends on'],[(x['id'],x['action'],x['object'],x['scope'],x['detail'],', '.join(x['depends_on'])) for x in s['operations'] if x['phase']==phase])
    lines+=['## 5. Go/no-go checklist (unverified)','']+['- [ ] '+cell(k)+': '+cell(v) for k,v in s['checks']]+['','## 6. Post-move validation and recovery','','- Confirm new parent, policy and role assignments, selected versions, compliance and workload health.','- Reconcile Terraform/GitOps before restarting automation.','- On failure, stop. Obtain fresh authorization and verify return access before moving back. Compensate only known run-owned changes; never remove shared objects. For role scope extensions, restore the original scope list only after moving back, removing dependent run-created grants and verifying no other dependent grants or drift, with fresh approval. No automatic rollback.','','## 7. Capability coverage','']+tab(['Area','Coverage','Notes'],s['coverage'])
    cleanup=s.get('source_cleanup',{})
    if cleanup:
        lines+=['','## 7. Source cleanup after verification','',cleanup['note'],'']
        for group in cleanup['groups']:
            lines+=['### '+cell(group['name'])+' — '+group['status'],'',cell(group['scope']),'',*[cell(x) for x in group['reasons']],'']
            lines+=tab(['Kind','Name','Source ID','Replacement or coverage','Review'],[(x['kind'],x['name'],x['id'],x['replacement'] or 'Verify separately',x['action']) for x in group['items']])
        if cleanup['groups']:lines+=['- [ ] '+cell(x) for x in cleanup['gates']]
    return '\n'.join(lines)+'\n'
