"""Readable terminal narration; separate from deterministic plan and full evidence."""
from collections import defaultdict, Counter
import textwrap

PHASES = {
    'Validate tenant and direct subscription membership': ('01 | Validate migration perimeter', 'Check the tenant, current parent and destination before collecting governance.', 'Prevent analysis of the wrong tenant or subscription. No Azure write.'),
    'Discover visible topology': ('02 | Map the hierarchy', 'Verify both ancestor chains, walk parent links if necessary, and recursively read visible source/target descendants or an explicit root tree.', 'Identify the common ancestor and detect inconsistent parent links; descendant context never expands the write perimeter.'),
    'Collect source and target governance': ('03 | Collect governance baseline', 'Read policies, RBAC and exemptions on the pilot, descendants and destination; capture compliance and resources.', 'Observe inherited assignments and local configuration before projecting changes.'),
    'Calculate inheritance delta': ('04 | Project inheritance after move', 'Compare shared assignments and classify retained, lost and gained objects by ID.', 'Identify governance to preserve and incoming inheritance; normalize harmless role-reference prefixes.'),
    'Resolve policy definitions and initiative members': ('05 | Resolve policy dependencies', 'Read referenced definitions and expand initiative members; collect version evidence for lost custom dependencies.', 'Know the actual rules, parameters and dependencies available to the planner. Complete matching stable version history is required for supported version relocation.'),
    'Resolve selected policy versions for analysis': ('05b | Resolve selected policy versions', 'Compare each assignment and initiative member selector with its catalog version; retrieve missing matching bodies with a per-definition cache.', 'Analyze the intended version rather than the newest unrelated rule. Unknown versions still block; no definitions are modified.'),
    'Search reusable policy definitions': ('06 | Search reusable definitions', 'Look for supported equivalent definitions available to both branches or at subscription scope.', 'Avoid unnecessary custom definition duplication. Optional search failures remain warnings.'),
    'Resolve role definitions': ('07 | Resolve RBAC dependencies', 'Read role permission blocks and assignable scopes for observed and policy-declared roles.', 'Distinguish ordinary access from privileged grants and establish role availability.'),
    'Save baseline and identity links': ('08 | Save baseline and identity links', 'Record the collected objects, link policy identities to observed grants and save private evidence.', 'Preserve the reproducible baseline for offline planning and later comparison.'),
    'Load planning baseline': ('09 | Load the planning baseline', 'Read the saved inventory and validate the profile and decision inputs.', 'Plan from evidence; this step does not contact Azure.'),
    'Reconcile policies and roles': ('10 | Reconcile governance', 'Keep retained objects, inherit destination objects, search equivalent coverage and propose scoped replacements for gaps.', 'Preserve existing governance by default, without unnecessary prompts or shared-scope writes.'),
    'Compile operation graph': ('11 | Compile candidate operations', 'Translate selected strategies into ARM request previews and dependencies; resolve supported effect overrides and screen overlap before and after the move.', 'Verify scope, references, privileges and supported conflict checks. No request is dispatched.'),
    'Screen resource impact': ('12 | Screen resource impact', 'Check supported incoming location and type restrictions against observed resources.', 'Identify potential deployment or update restrictions; this is not full Azure Policy evaluation.'),
    'Rehearse transition': ('13 | Rehearse the transition', 'Simulate candidate operations in dependency order if no blockers remain.', 'Compare simulated references and final governance to the expected state; no live changes.'),
    'Evaluate required decisions': ('14 | Evaluate decisions', 'Derive supported typed choices and replay any supplied decisions; replan when a choice changes the strategy.', 'Ask only when an actionable choice exists. Eligible administrative decisions can be recorded separately while unrelated blockers remain.'),
    'Generate plan and report': ('15 | Generate migration report', 'Save the candidate plan, operator runbook, structured blockers, full planning log and HTML report.', 'Provide an auditable Terraform-style review; actual apply remains disabled.'),
}

def info_block(label):
    title, purpose, why = PHASES[label]
    return '\n'.join(['', '='*72, '[INFO] '+title, *textwrap.wrap('What: '+purpose, width=100, subsequent_indent='      '), *textwrap.wrap('Why:  '+why, width=100, subsequent_indent='      '), '='*72])

def console_phase(label, level='verbose'):
    if level != 'summary': print(info_block(label), flush=True)

def short(value, limit=200):
    s=' '.join(str(value).split())
    return s if len(s)<=limit else s[:limit-3]+'...'

def grouped_unknown(entries, samples=2):
    groups=defaultdict(list)
    for u in entries:
        key=(u.get('classification','UNKNOWN_ORIGIN'),u.get('assignment') or u.get('origin') or '(unknown ID)',u.get('assignment_name') or '(unnamed assignment)',u.get('reason') or '(unknown reason)')
        groups[key].append(u)
    return [(k, len(rows), [str(r.get('member') or '(assignment)') for r in rows[:samples]]) for k,rows in sorted(groups.items(),key=lambda x:(-len(x[1]),str(x[0])))]

def terminal_issues(result, level='verbose', max_groups=6):
    from .issue_report import issue_lines
    if level=='trace': return issue_lines(result,verbose=True)
    if level=='summary': return issue_lines(result,verbose=False)
    report=result.get('blocker_details',{}); rows=report.get('issues',[])
    if not rows:return ['  - '+short(x) for x in result.get('blockers',[])]
    lines=[f"Blocking findings: {report['raw_blocker_count']} ({report['root_finding_count']} root findings, {report['dependent_finding_count']} dependent)"]
    byid={r['id']:r for r in rows}; order=[]
    for group in report.get('groups',[]): order.extend([group['root'],*group['dependent_findings']])
    order=list(dict.fromkeys(order+[r['id'] for r in rows]))
    for row in (byid[k] for k in order):
        ev=row['evidence']; name=ev.get('role_name') or ev.get('name') or row['stage']
        lines.extend(['',f"[{row['id']}] {row['code']} | {row['category']} | {short(name)}"+(f" | task={row['task_id']}" if row['task_id'] else ''),'  Reason: '+short(row['reason'],320)])
        if row['depends_on']:lines.append('  Depends on: '+', '.join(row['depends_on']))
        for k,label in [('selector','Version selector'),('principal_type','Principal type'),('principal_id','Principal'),('scope','Scope')]:
            if ev.get(k) is not None:lines.append('  '+label+': '+short(ev[k]))
        if ev.get('decision_eligibility'):lines.append('  Decision eligibility: '+short(ev['decision_eligibility'],250))
        if ev.get('members'):lines.append(f"  Initiative members: {len(ev['members'])} (full list in evidence)")
        if ev.get('observed_identity_grants'):lines.append('  Observed grants: '+short(', '.join(g['role_name'] for g in ev['observed_identity_grants'])))
        if ev.get('privilege_screening'):lines.append('  Administrative permissions (sample): '+short(ev['privilege_screening'].get('sample_admin_actions_not_excluded',[])))
        unknown=ev.get('unknown_expressions',[])
        if unknown:
            groups=grouped_unknown(unknown); counts=Counter(x.get('classification','UNKNOWN_ORIGIN') for x in unknown)
            lines.append(f'  Unresolved member/assignment entries: {len(unknown)} in {len(groups)} group(s); not confirmed conflicts.')
            lines.append('  Origins: '+', '.join(f'{k}={v}' for k,v in sorted(counts.items())))
            for (origin,aid,name,reason),count,samples in groups[:max_groups]:
                lines.append(f'    {origin} | {short(name,90)} | {count} entries | {short(reason,160)}')
                lines.append('      Sample members: '+short(', '.join(samples)))
            if len(groups)>max_groups:lines.append(f'    ... {len(groups)-max_groups} more groups in blocker-details.json')
            lines.append('  All member IDs, raw expressions and evidence retained in the private report and full logs.')
        lines.extend(['  Impact: '+short(row['impact'],280),'  Next: '+short(row['next_action'],420)])
    return lines
