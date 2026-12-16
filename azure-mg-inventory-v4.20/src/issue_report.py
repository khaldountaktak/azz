"""Deterministic, evidence-backed diagnostics for the automatic planner.

This layer is explanatory only: it never waives a blocker or creates an approval.
Raw blocker strings remain authoritative for decision replay and dry-run validation.
"""
from collections import Counter
from .focused import norm, within
from .inventory import prop
from .review import digest


def issue_details(bundle, result):
    a=bundle['analysis']; delta=a['delta']; sub='/subscriptions/'+a['subscription']
    objects={}; partitions={}
    for kind,parts in delta.items():
        for part in ('retained','lost','gained'):
            for row in parts.get(part,[]):
                k=norm(row['id']); objects[k]=row; partitions[k]=(kind,part)
    definitions={norm(r['id']):r for r in bundle['definitions']}
    roles={norm(r['id']).rsplit('/',1)[-1]:r for r in bundle['roles']}
    identities={norm(r['assignmentId']):r for r in bundle['identities']}
    aliases={norm(v):norm(k) for k,v in result.get('replacement_assignments',{}).items()}
    for op in result['operations']:
        if op['kind']=='create-policy-assignment':
            objects[norm(op['resource_id'])]={'id':op['resource_id'],'scope':sub,**op['body']}
        if op['kind'] in ('create-policyDefinitions','create-policySetDefinitions'):
            definitions[norm(op['resource_id'])]={'id':op['resource_id'],**op['body']}
    def policy_info(row):
        did=prop(row,'policyDefinitionId'); d=definitions.get(norm(did),{}); members=[]
        for m in prop(d,'policyDefinitions',[]) or []:
            md=definitions.get(norm(m.get('policyDefinitionId')),{})
            members.append({'reference':m.get('policyDefinitionReferenceId'),'definition':m.get('policyDefinitionId'),'selector':m.get('definitionVersion'),'catalog_version':prop(md,'version'),'metadata_version':(prop(md,'metadata',{}) or {}).get('version'),'definition_observed':bool(md),'effect_expression':(prop(md,'policyRule',{}) or {}).get('then',{}).get('effect')})
        return {'definition':did,'definition_observed':bool(d),'selector':prop(row,'definitionVersion'),'effective_version_reported':prop(row,'effectiveDefinitionVersion'),'catalog_version':prop(d,'version'),'metadata_version':(prop(d,'metadata',{}) or {}).get('version'),'available_versions_reported':prop(d,'versions'),'version_catalog_complete':(d.get('_migration_version_evidence') or {}).get('complete'),'version_catalog_count':len((d.get('_migration_version_evidence') or {}).get('rows') or []),'members':members,'identity_type':(row.get('identity') or {}).get('type'),'identity_principal':(row.get('identity') or {}).get('principalId'),'effect_expression':(prop(d,'policyRule',{}) or {}).get('then',{}).get('effect'),'parameter_names':sorted((prop(row,'parameters',{}) or {}).keys()),'has_overrides':bool(prop(row,'overrides')),'enforcement_mode':prop(row,'enforcementMode','Default')}
    def role_info(row):
        rid=prop(row,'roleDefinitionId'); rd=roles.get(norm(rid).rsplit('/',1)[-1],{})
        principal=prop(row,'principalId'); same=[r for r in delta['roles']['retained']+delta['roles']['lost'] if norm(prop(r,'principalId'))==norm(principal)]
        from .providers.rbac import privilege_facts
        return {'privilege_screening':privilege_facts(rd),'role_name':prop(rd,'roleName') or prop(row,'roleDefinitionName') or '(definition not observed)','role_definition':rid,'definition_observed':bool(rd),'principal_id':principal,'principal_type':prop(row,'principalType'),'assignable_scopes':prop(rd,'assignableScopes',[]) or [],'permissions':prop(rd,'permissions',[]) or [],'condition':prop(row,'condition'),'condition_version':prop(row,'conditionVersion'),'delegated_identity':prop(row,'delegatedManagedIdentityResourceId'),'source_grants_for_principal':[{'id':r['id'],'scope':prop(r,'scope'),'role_definition':prop(r,'roleDefinitionId'),'role_name':prop(roles.get(norm(prop(r,'roleDefinitionId')).rsplit('/',1)[-1],{}),'roleName')} for r in same]}
    def describe(obj):
        k=norm(obj); row=objects.get(k,{})
        if not row:return {'object':obj}
        kind,part=partitions.get(k,('policies','proposed'))
        return {'object':row['id'],'name':prop(row,'displayName') or row.get('name') or row['id'].rsplit('/',1)[-1],'scope':prop(row,'scope'),'kind':kind,'projection':part,**(role_info(row) if kind=='roles' else policy_info(row) if kind=='policies' else {'policy_assignment':prop(row,'policyAssignmentId')})}
    def unknown_rows(stage):
        entries=[]
        for u in result.get('conflicts',{}).get(stage,{}).get('unknown',[]):
            aid=u.get('assignment'); k=norm(aid); origin=aliases.get(k,k); row=objects.get(k,{})
            kind,part=partitions.get(origin,('policies','unknown'))
            info=describe(aid)
            if k!=origin: status='RECREATED'
            elif part=='gained':status='INCOMING'
            elif part=='retained':status='RETAINED_BASELINE'
            elif part=='lost':status='SOURCE_ONLY_BASELINE'
            else:status='UNKNOWN_ORIGIN'
            member=next((m for m in info.get('members',[]) if m['reference']==u.get('member')),None)
            entries.append({**u,'origin':objects.get(origin,{}).get('id',aid),'classification':status,'assignment_name':info.get('name'),'original_scope':prop(objects.get(origin,{}),'scope'),'definition':u.get('definition') or (member or {}).get('definition') or info.get('definition'),'selector':u.get('selector') or (member or {}).get('selector') or info.get('selector'),'effect_expression':(member or {}).get('effect_expression') if member else info.get('effect_expression')})
        return entries
    details=[]
    for message in result['blockers']:
        # Task IDs and raw message remain unchanged; classification is a presentation layer.
        task=None; obj=None; reason=message
        parts=message.split(' — ',2)
        if len(parts)==3 and parts[0].startswith('P') and parts[0][1:].isdigit():
            task=parts[0]; match=next((r for r in bundle['plan']['steps'] if r['id']==task),None)
            if match:obj=match['object']; prefix=str(obj)+': ';reason=parts[2][len(prefix):] if parts[2].startswith(prefix) else parts[2]
        if not obj:
            # Exact resource IDs are matched by longest first, avoiding prefix collisions.
            obj=next((objects[k]['id'] for k in sorted(objects,key=lambda x:(-len(x),x)) if k!='/' and k in message.lower()),None)
        ev=describe(obj) if obj else {}; code='OTHER_SAFETY_CHECK'; category='SAFETY_CHECK'; stage='planning'; action='Inspect the raw finding and matching inventory/operation evidence; resolve the underlying condition and replan.'; impact='This check must pass before rehearsal.'
        if ev.get('kind')=='policies' and norm(obj) in identities:
            ev['observed_identity_grants']=[{'assignment':r['id'],'scope':prop(r,'scope'),**role_info(r)} for r in identities[norm(obj)].get('observedRoleAssignments',[])]
        low=reason.lower(); parent=None
        if any(low.startswith(x) for x in ('review replacement policy identity access','incomplete policy identity discovery','group-based policy identity access','unresolved policy rules prevent identity')):
            code='POLICY_IDENTITY_GRANTS';category='DEPENDENCY';stage='dependency-resolution'
            scan=a.get('identity_discovery',{}).get(norm(obj),{})
            ev['identity_discovery']=scan
            impact='Replacement access requires review before rehearsal.'
            if 'incomplete' in low:
                action='Check the missing reads listed above. Verify directory membership visibility and role assignment reads at the affected scopes, then collect again. A failed read cannot establish absence of access.'
                if 'tenant-root inheritance' in low:
                    action='Compare the source and destination inherited RBAC lists in Evidence → Policy identity discovery. Check different_assignment_ids and endpoint visibility, then refresh both reads. Do not grant roles to clear this warning.'
                elif 'microsoft graph group membership' in low:
                    action='Check Microsoft Graph access to transitive group membership for the current identity. Verify any other listed scopes and collect again.'
            elif 'group-based' in low:
                action='Review the group IDs and role scopes in Evidence with the group owner. A new identity does not inherit the previous identity’s group membership. Prepare an approved replacement separately.'
            elif 'unresolved' in low:
                action='Resolve policy versions, parameters and effects before deciding remediation permissions.'
            else:
                category='AUTHORIZATION'
                reason='No direct or group grant was found in the visible migration scopes.'
                action='Review the options in Decisions. Check external dependencies before accepting no grants. Any added role requires separate authorization.'
        elif 'no observed current rbac grants for replacement policy identity' in low:
            from .conflicts import expand
            code='POLICY_IDENTITY_GRANTS';category='DEPENDENCY';stage='dependency-resolution'
            rules,unknown=expand([objects[norm(obj)]],list(definitions.values())) if norm(obj) in objects else ([],[None])
            declared={}
            for rule in rules:
                if rule.get('effect') not in ('modify','deployifnotexists'):continue
                rule_details=rule.get('details')
                ids=rule_details.get('roleDefinitionIds') if isinstance(rule_details,dict) else None
                if isinstance(ids,list):
                    for rid in ids:
                        if isinstance(rid,str) and rid:
                            rd=roles.get(norm(rid).rsplit('/',1)[-1],{})
                            declared[rid]=prop(rd,'roleName') or rid
            ev['declared_remediation_roles']=declared
            ev['role_analysis_incomplete']=bool(unknown)
            reason='No direct grant was observed for the current policy identity. '
            if declared:reason+='Roles declared for remediation include '+', '.join(sorted(set(declared.values())))+'. '
            if unknown:reason+='Some policy rules could not be resolved. '
            reason+='No new access has been proposed.'
            action='Check the current managed identity in Access control (IAM), including inherited grants and any external resource scopes. Verify that inventory can read role assignments. If remediation needs missing access, have the policy owner approve the minimum role and scope, then collect a new plan.'
            impact='The replacement identity cannot be given verified equivalent access yet.'
        elif 'version' in low and ('relocation' in low or 'version-pinned' in low):
            code='POLICY_VERSION_RELOCATION';category='UNSUPPORTED_STRATEGY';stage='dependency-resolution';action='Verify the effective initiative and member versions, the version selectors and destination-available definitions. Prepare a version-preserving relocation through an approved process, then collect a fresh plan. Never remove the selector to bypass this check.';impact='The policy assignment cannot be recreated with verified version behaviour; its identity and dependent grants may also be blocked.'
            if 'different fields:' in low:
                action='Compare the listed fields on the base definition and its matching version in Azure. Ask the definition owner to reconcile the published versions in source control, then collect again. Keep the original selector.'
            if 'would change effective version' in low:
                action='Compare both rule versions with the policy owner. The same selector would choose a different version on recreation. Resolve this difference before planning the move.'
        elif 'old policy identity must not be copied' in low:
            code='POLICY_IDENTITY_DEPENDENCY';category='DEPENDENCY';stage='dependency-resolution';action='Resolve the parent policy assignment and bind the observed grant to the new assignment principal; never copy the old system identity principal.';impact='The old grant is not a valid replacement for the new policy identity.'
            candidates=[i for i in identities.values() if norm(i['assignmentId']) in objects and partitions.get(norm(i['assignmentId']))==('policies','lost') and str(i['identity'].get('type','')).lower()=='systemassigned' and norm(i['identity'].get('principalId'))==norm(ev.get('principal_id')) and ev.get('principal_id')]
            if len(candidates)==1:parent=candidates[0]['assignmentId'];ev['parent_policy_assignment']=parent
        elif any(x in low for x in ('cannot propose exact administrative grant','cannot propose exact broad grant','cannot propose administrative grant to a replacement identity','cannot verify incoming privileged inheritance','preservation forbidden by planning profile')):
            code='ACCESS_EVIDENCE_OR_CONSTRAINT';category='EVIDENCE_REQUIRED';stage='dependency-resolution';action='Review the exact role type, permissions, principal, condition, assignable scope and planning-profile restriction in the evidence. Supply missing evidence or a supported scoped strategy and replan; do not broaden access to clear the finding.';impact='The engine cannot establish a supported exact preservation or inheritance proposal. No administrative action is authorized.'
        elif 'incoming privileged access' in low:
            code='INCOMING_PRIVILEGED_ACCESS';category='SECURITY_CHANGE';stage='destination';action='Identify the principal and compare actual effective access, including group membership, conditions, PIM and deny assignments. Confirm with the destination security owner whether the inherited privilege is intended. If not, change the destination governance through a separate approved process or select another destination.';impact='The destination may grant new privileged access without any explicit role-creation operation.'
        elif 'privileged administration role' in low or 'privileged role requires' in low:
            code='OUTGOING_PRIVILEGED_ACCESS';category='SECURITY_CHANGE';stage='dependency-resolution';action='Compare this exact grant against destination access and verify the need with the security owner. If the report exposes an eligible exact-grant decision, explicitly preserve the grant or accept its loss; otherwise prepare separately. No administrative grant is compiled without explicit input.';impact='The move may remove an existing administrative grant or the proposed replacement may introduce excessive privilege.'
        elif 'explicit privileged grant decision' in low or 'explicit retained role replacement decision' in low:
            code='EXPLICIT_AUTHORIZATION';category='AUTHORIZATION';action='Resolve any other hard blockers first. When the planner exposes a supported choice, use resolve or the HTML decision export; a local decision is not proof of effective access.'
            for c in result.get('privileged_candidates',[])+result.get('replacement_candidates',[]):
                if c['key'] in message:ev={**describe(c['object']),'candidate':c};obj=c['object'];break
        elif 'unresolved policy expressions in exact' in low:
            code='POLICY_ANALYSIS_INCOMPLETE';category='ANALYSIS_LIMIT';stage='preparation' if 'exact preparation' in low else 'destination';ev={'unknown_expressions':unknown_rows(stage)};action='Inspect each named assignment/member and the unresolved expression. Establish actual rule and version applicability, especially newly inherited or recreated rules. This is not a detected conflict; the analyzer cannot establish safety. Unchanged baseline expressions are identified but still require evidence for new interactions.';impact='Static screening is incomplete in this phase; no absence-of-conflict guarantee.'
            if any('catalog' in str(x.get('reason','')).lower() for x in ev['unknown_expressions']):
                action='Check the listed definition versions in Azure against the requested selector. In Evidence, open Selected policy version collection and check failed list or exact-version reads. Restore read access if denied. If no version matches, ask the policy owner to verify the published history before replanning.'
        elif 'conflict candidate' in low:
            code='POLICY_CONFLICT_CANDIDATE';category='CONFLICT_CANDIDATE';stage='preparation' if 'exact preparation' in low else 'destination';ev={'findings':[f for f in result.get('conflicts',{}).get(stage,{}).get('findings',[]) if f['id'] in message]};action='Review the actual rules, guard conditions, effective versions and exclusions with the governance owner. Establish compatible governance; do not silently disable a policy.';impact='The supported static checks detected potentially incompatible requirements.'
            for finding in ev['findings']:
                evidence=finding['evidence']
                field=evidence['field']
                names=[prop(objects.get(norm(i),{}),'displayName') or i for i in finding['assignments']]
                if finding['category']=='DISJOINT_DENY':
                    lists=[', '.join(evidence['allowed_'+side]) or '(empty)' for side in ('a','b')]
                    reason=f'{names[0]} allows {lists[0]}. {names[1]} allows {lists[1]}. No value for {field} satisfies both where they apply together.'
                    action=f'Which {field} values should be allowed? Confirm the overlap and agree on a common allowed value with both owners. Update the policy configuration and replan.'
                elif finding['category']=='MULTI_DENY_EMPTY_INTERSECTION':
                    reason=f'No common value for {field} across '+', '.join(names)+'.'
                    action=f'Compare all allowed lists for {field} together. Agree on a shared value with the policy owners and replan.'
                elif finding['category']=='CONTRADICTORY_WRITE':
                    reason=f'{names[0]} and {names[1]} propose incompatible changes to {field}.'
                    action=f'Agree on the intended value of {field} with both owners, align the rules and replan.'
        elif 'future role availability' in low or 'role unavailable' in low or 'broad custom role is unavailable' in low:
            code='ROLE_AVAILABILITY';category='DEPENDENCY';action='Verify the exact role definition and assignableScopes against both branches and the pilot scope. Reuse an equivalent available role or prepare a supported authorized replacement; do not assume an inaccessible scope is available.';impact='The retained or replacement grant may not be valid after moving.'
        elif 'new supported resource restriction' in low:
            code='RESOURCE_RESTRICTION';category='CONFLICT_CANDIDATE';stage='destination';ev={'findings':[f for f in result.get('resource_screening',{}).get('findings',[]) if f['id'] in message]};action='Review affected resources and policy applicability before agreeing on the destination restriction.';impact='A new restriction may affect resource deployment or updates.'
        elif 'projection' in low or 'snapshot' in low or 'topology' in low:
            code='INVENTORY_EVIDENCE';category='EVIDENCE_REQUIRED';stage='inventory';action='Review errors.json, collection-log.json and scope-data. Correct collection coverage or refresh the snapshot; do not bypass missing evidence.'
        if code in ('OUTGOING_PRIVILEGED_ACCESS','INCOMING_PRIVILEGED_ACCESS') and obj and norm(obj) in objects:
            from .providers.rbac import admin_eligibility
            row=objects[norm(obj)];rd=roles.get(norm(prop(row,'roleDefinitionId')).rsplit('/',1)[-1],{})
            eligibility=admin_eligibility(row,rd,sub,'outgoing' if code.startswith('OUTGOING') else 'incoming')
            ev['decision_eligibility']=eligibility or 'Eligible exact-grant decision; requires explicit input and security authorization'
        details.append({'id':'B-'+digest(message)[:12],'task_id':task,'code':code,'category':category,'stage':stage,'object':obj,'message':message,'reason':reason,'impact':impact,'next_action':action,'evidence':ev,'parent_policy':parent,'depends_on':[]})
    # Group only when an actual parent blocker exists and the observed identity link is unique.
    for issue in details:
        if issue['parent_policy']:
            issue['depends_on']=[x['id'] for x in details if x['object'] and norm(x['object'])==norm(issue['parent_policy']) and x['id']!=issue['id'] and x['code']!='POLICY_IDENTITY_DEPENDENCY']
    # Keep independent phase findings distinct; their evidence identifies baseline, incoming and recreated rows.
    groups=[]
    for issue in details:
        if issue['depends_on']:continue
        children=[x['id'] for x in details if issue['id'] in x['depends_on']]
        groups.append({'root':issue['id'],'dependent_findings':children})
    return {'schema_version':1,'raw_blocker_count':len(details),'root_finding_count':len(groups),'dependent_finding_count':sum(bool(x['depends_on']) for x in details),'categories':dict(sorted(Counter(x['category'] for x in details).items())),'groups':groups,'issues':details,'limitations':'Explanatory classification only; no blocker waived. Baseline assignment origin is not proof of unchanged interactions or effective policy versions. Role comparison is not effective-access evaluation.'}


def issue_lines(result, verbose=True):
    report=result.get('blocker_details',{}); rows=report.get('issues',[])
    if not rows:return ['  - '+x for x in result['blockers']]
    lines=[f"Blocking findings: {report['raw_blocker_count']} ({report['root_finding_count']} root findings, {report['dependent_finding_count']} dependent)"]
    byid={r['id']:r for r in rows}; order=[]
    for group in report.get('groups',[]):
        order.extend([group['root'],*group['dependent_findings']])
    order=list(dict.fromkeys(order+[r['id'] for r in rows]))
    for row in (byid[k] for k in order):
        ev=row['evidence']; name=ev.get('role_name') or ev.get('name') or row['object'] or row['stage']
        lines.append(f"[{row['id']}] {row['code']} | {row['category']} | {name}"+(f" | task={row['task_id']}" if row['task_id'] else ''))
        lines.append('  Reason: '+row['reason'])
        if row['depends_on']:lines.append('  Depends on: '+', '.join(row['depends_on']))
        if verbose:
            for k,label in [('object','Object'),('scope','Scope'),('definition','Definition'),('selector','Version selector'),('effective_version_reported','Reported effective version'),('catalog_version','Current catalog version (not proof of effective version)'),('role_definition','Role definition'),('principal_id','Principal'),('principal_type','Principal type'),('assignable_scopes','Assignable scopes'),('parent_policy_assignment','Parent policy')]:
                if ev.get(k) is not None:lines.append('  '+label+': '+str(ev[k]))
            if ev.get('privilege_screening'):
                pf=ev['privilege_screening'];lines.append('  Broad action patterns: '+str(pf['broad_action_patterns']));lines.append('  Sample administrative actions not excluded: '+str(pf['sample_admin_actions_not_excluded']))
            for g in ev.get('observed_identity_grants',[]):lines.append('  Observed identity grant: '+g['role_name']+' | '+str(g['scope'])+' | '+g['assignment'])
            for m in ev.get('members',[]):lines.append('  Member: '+str(m['reference'])+' | '+str(m['definition'])+' | selector='+str(m['selector'])+' | catalog='+str(m['catalog_version'] or m['metadata_version']))
            for u in ev.get('unknown_expressions',[]):lines.append('  '+u['classification']+' | '+str(u.get('assignment_name') or u.get('assignment'))+' | member='+str(u.get('member') or '-')+' | '+u['reason']+' | definition='+str(u.get('definition'))+' | effect='+str(u.get('effect_expression')))
            lines.append('  Impact: '+row['impact'])
        lines.append('  Next: '+row['next_action'])
    return lines


def planning_lines(bundle,result):
    """Private, readable planning trace (not an execution journal)."""
    lines=['V4.20 | READ-ONLY MIGRATION PLAN',f"Source: {result['source']} | Target: {result['target']} | Subscription: {result['subscription']}",f"Inventory timestamp: {bundle['metadata']['timestamp']}",f"Plan status: {result['status']}",'Azure writes: NONE','', 'INHERITANCE PROJECTION (by assignment ID, not effective access)']
    for kind,parts in bundle['analysis']['delta'].items():
        lines.append(f"  {kind}: {parts.get('status')} | retained={len(parts.get('retained',[]))} lost={len(parts.get('lost',[]))} gained={len(parts.get('gained',[]))}")
    lines+=['','RECONCILIATION STRATEGIES']
    for c in result['changes']:
        lines.append(f"  {c['action']} | {c['kind']} | {c['name']} | {c['scope']}\n    Object: {c['object']}\n    Reason: {c['reason']}\n    Assignment scope after plan: {c.get('assignment_scope_after') or 'None'} | Write intent: {c.get('write_intent','UNKNOWN')}"+(f"\n    Replacement: {c['replacement']}" if c['replacement'] else ''))
    lines+=['','CANDIDATE OPERATIONS (not executable; blocked plans may be incomplete)']
    for o in result['operations']:
        lines.append(f"  {o['id']} | {o['phase']} | {o['kind']} | {o['method']} {o['resource_id']}\n    Depends on: {', '.join(o['depends_on']) or '-'}\n    Precondition: {o['precondition']}")
    lines+=['','PROPOSED PRIVILEGED ACCESS CHANGES (whole-plan review pending)']
    for c in result.get('access_proposals',[]):lines.append(f"  {c['action']} | {c['role_name']} | {c.get('operation_id') or 'NO_WRITE'} | {c['source_scope']} -> {c['assignment_scope_after']}")
    lines+=['','SCREENING SUMMARY']
    for stage,sc in result['conflicts'].items():
        lines.append(f"  {stage}: {sum(not x.get('pre_existing') for x in sc['findings'])} new conflict candidates, {sum(bool(x.get('pre_existing')) for x in sc['findings'])} existing, {len(sc['unknown'])} unresolved expansion errors")
    lines.append('  Resource screening: '+str(result.get('resource_screening',{}).get('status')))
    lines.append('  Rehearsal: '+str(result.get('transition_rehearsal',{}).get('status')))
    lines+=['','BLOCKERS']+issue_lines(result)+['',f"Actionable decisions: {len(result.get('questions',[]))}; deferred choices: {result.get('deferred_question_count',0)}",'Warnings:']+['  '+str(x) for x in bundle['metadata'].get('warnings',[])]+['','No Azure write, remediation, privilege elevation or live execution was attempted.']
    return lines
