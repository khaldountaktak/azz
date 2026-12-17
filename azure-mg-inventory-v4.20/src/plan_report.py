"""Four-tab, standalone Terraform-style plan report."""
from collections import Counter
from pathlib import Path
from .report import document,e,table,raw,objects
from .topology import explorer
from .compiler import load,read,write,GATES
from .autoplan import propose
from .decisions import render_questions
from .profile import normalize_profile
from .issue_report import planning_lines
import time

STYLE='''<style>.plan-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:10px;margin:18px 0}.metric,.phase,.op{border:1px solid #dce3ec;border-radius:8px;padding:14px;overflow-wrap:anywhere}.metric strong{display:block;font-size:28px}.metric small,.muted{color:#52657b}.flow{display:flex;gap:12px;flex-wrap:wrap;align-items:center;margin:20px 0}.phase{background:#edf4fc;flex:1;min-width:120px;color:#173f70}.phase a{color:inherit}.op{margin:8px 0}.op summary{font-weight:600}.issue{border-left:4px solid #b91c1c;padding:12px;background:#fff2f2}.ok{border-left:4px solid #16803c;padding:12px;background:#f1faf3}.keep{color:#52657b}.create{color:#16803c}.inherit{color:#175ca5}details{margin:10px 0}code{overflow-wrap:anywhere} .operation-id{font-family:monospace}</style>'''


def fold(name,body): return '<details><summary><strong>'+e(name)+'</strong></summary>'+body+'</details>'

def numeric_version_review(result):
    """Show one row per resolved reference across both phases."""
    names={c['object'].lower():c['name'] for c in result.get('changes',[]) if c['kind']=='policies'}
    grouped={}
    for phase,screen in result.get('conflicts',{}).items():
        for row in screen.get('numeric_effective_references',[]):
            key=tuple(row[k] for k in ('assignment','member','definition','selector','effective','effect'))
            grouped.setdefault(key,[]).append(phase)
    if not grouped:return ''
    rows=[]
    for (aid,member,did,selector,version,effect),phases in grouped.items():
        rows.append((names.get(aid.lower(),aid),member or did.rsplit('/',1)[-1],
                     selector,version,effect,' and '.join(phases)))
    return fold('Verified numeric versions for Preview selectors ('+str(len(rows))+')',
        '<p>Azure reported a numeric version within each requested range. The planner checked the corresponding built-in rules and kept the original selectors. Each reference appears once across the phases shown.</p>'+
        table(['Assignment','Policy reference','Selector','Azure effective version','Effect','Checked during'],rows))


def graduation_review(result):
    names={c['object'].lower():c['name'] for c in result.get('changes',[]) if c['kind']=='policies'}
    grouped={}
    for phase,screen in result.get('conflicts',{}).items():
        for row in screen.get('preview_graduation_references',[]):
            key=tuple(row[k] for k in ('assignment','member','selector','version'))
            grouped.setdefault(key,[]).append(phase)
    if not grouped:return ''
    rows=[(names.get(aid.lower(),aid),member or 'Policy',selector,version,', '.join(phases))
          for (aid,member,selector,version),phases in grouped.items()]
    return fold('Preview wildcard resolved from stable catalog ('+str(len(rows))+')',
        '<p>The catalog lists a stable rule within each shown wildcard range. The original selector is retained. The stable version is an offline projection and still needs live effective-version verification.</p>'+
        table(['Assignment','Policy reference','Original selector','Stable catalog version','Checked during'],rows))


def render_plan_report(path,b,result,snapshot,historical=False):
    a=b['analysis']; d=a['delta']; counts=Counter(c['action'] for c in result['changes']); kinds=Counter(o['kind'] for o in result['operations']); blocked=bool(result['blockers']);
    plan=STYLE+'<h3 class="'+('issue' if blocked else 'ok')+'">'+e(result['status'])+'</h3><p><strong>'+e(a['source'])+' &rarr; '+e(a['target'])+'</strong> | Subscription: <code>'+e(a['subscription'])+'</code></p><p>Preserve observed governance automatically. Reuse strong matching candidates; prepare missing dependencies at pilot scope. No Azure writes. No reviewer approvals have been asserted.</p>'
    if result.get('synthetic_demo'): plan+='<div class="issue"><strong>SYNTHETIC DEMO</strong> — No live Azure data. Do not use as operational evidence.</div>'
    plan+='<div class="plan-grid">'+''.join('<div class="metric"><strong>'+str(counts[k])+'</strong><small>'+e(label)+'</small></div>' for k,label in [('KEEP','Keep'),('REUSE','Reuse'),('RECREATE','Recreate'),('REMAP','Remap'),('REPLACE','Replace'),('INHERIT','New inheritance'),('NOT_APPLICABLE','Excluded'),('ACCEPT_LOSS','Explicit losses')])+'<div class="metric"><strong>'+str(len(result['blockers']))+'</strong><small>Blocking issues</small></div></div>'
    plan+='<h3>Proposed execution flow</h3><div class="flow"><div class="phase">1. Preflight<br><small>Verify identity, scope and drift</small></div><span>&rarr;</span><div class="phase"><a href="#prepare">2. Prepare governance</a><br>'+str(sum(o['phase']=='prepare' for o in result['operations']))+' request previews</div><span>&rarr;</span><div class="phase"><a href="#move">3. Move subscription</a><br>Candidate association change; requires all gates</div><span>&rarr;</span><div class="phase"><a href="#post-move">4. Finish & validate</a><br>'+str(sum(o['phase']=='post-move' for o in result['operations']))+' post-move previews</div></div><p class="muted">Rollback is conditional, not a normal phase. No automatic remediation. Only explicitly authorized, exact pilot-local grant replacements may include retirement; Shared role scope extensions are explicit exceptions: preserve the existing definition and permissions, append only the pilot subscription, and require role-owner approval. Other shared objects remain unchanged.</p>'
    plan+='<h3>Plan summary</h3>'+table(['Proposed ARM operation','Count'],kinds.items())
    for key,label in [('RECREATE','+ Recreate missing governance'),('REMAP','~ Remap dependencies'),('REPLACE','~ Replace invalid retained grant'),('INHERIT','= Incoming inherited governance (no write)'),('REUSE','= Reuse equivalent configuration'),('KEEP','= Keep existing objects'),('NOT_APPLICABLE','= Not applicable to pilot'),('ACCEPT_LOSS','! Explicitly accepted governance loss')]:
        rows=[c for c in result['changes'] if c['action']==key];body=table(['Kind','Name','Observed assignment scope','Assignment scope after plan (candidate if write)','Write intent','Reason','Existing/replacement reference'],[(x['kind'],x['name'],x['scope'],x.get('assignment_scope_after') or 'None',x.get('write_intent'),x['reason'],x['replacement']) for x in rows])+raw(rows)
        plan+=fold(label+' ('+str(len(rows))+')',body)
    plan+='<h3>Exact request previews</h3><p>Expand an operation to inspect its complete ARM request, prerequisites and proposed compensation. A blocked plan can contain partial candidate operations; it must never be applied.</p>'
    for phase in ('prepare','move','post-move'):
        plan+='<h4 id="'+phase+'">'+e(phase.capitalize())+'</h4>'
        for o in result['operations']:
            if o['phase']!=phase:continue
            plan+='<details class="op" id="op-'+e(o['id'])+'"><summary>'+e(o['id'])+' · '+e(o['kind'])+'</summary><p><code>'+e(o['method']+' '+o['resource_id'])+'</code></p><p>'+e(o['precondition'])+'</p><p>Prerequisites: '+', '.join('<a href="#op-'+e(i)+'" onclick="document.getElementById(\'op-'+e(i)+'\').open=true">'+e(i)+'</a>' for i in o['depends_on'])+'</p>'+raw(o)+'</details>'
    sim=result.get('transition_rehearsal',{});plan+='<h3>Transition rehearsal — '+e(sim.get('status'))+'</h3><p>'+e(sim.get('limitations'))+'</p>'+table(['Step','Operation','Current parent','Policies','RBAC','Exemptions','Checks'],[(x['step'],x['kind'],x['parent'],x['counts']['policies'],x['counts']['roles'],x['counts']['exemptions'],str(x['checks'])) for x in sim.get('trace',[])])
    plan+='<h3>Saved plan</h3><p><code>'+e(snapshot/'saved-plan.json')+'</code></p><p>Fingerprint: <code>'+e(result['operation_fingerprint'])+'</code></p><p>Use <code>python3 main.py apply --plan &lt;saved-plan.json&gt; --dry-run</code> to verify and rehearse this exact plan. Actual apply is disabled in this release.</p>'
    issues=STYLE+'<h3>Review by exception</h3><p>Only blocking findings or unsupported safety conditions require individual investigation. Ordinary preservation changes are listed in Plan. Static conflict screening is not a live Azure evaluation.</p>'
    if blocked:
        diagnostic=result.get('blocker_details',{}); rows=diagnostic.get('issues',[])
        issues+='<div class="issue"><strong>'+e(diagnostic.get('root_finding_count',len(result['blockers'])))+' root findings; '+e(diagnostic.get('dependent_finding_count',0))+' dependent findings; '+e(len(result['blockers']))+' total raw blockers.</strong><p>Classification is explanatory; all raw blockers still gate rehearsal. '+(e(result.get('deferred_question_count',0))+' supported choices remain. Recording them cannot waive technical blockers.' if result.get('deferred_question_count') else 'Supported preservation changes are listed in Plan; review the entire candidate plan before any future execution.')+'</p></div>'
        byid={r['id']:r for r in rows}
        def card(row):
            ev=row['evidence']; body='<p><strong>Reason:</strong> '+e(row['reason'])+'</p><p><strong>Impact:</strong> '+e(row['impact'])+'</p><p><strong>Next action:</strong> '+e(row['next_action'])+'</p>'
            if row['depends_on']:body+='<p>Depends on '+', '.join('<a href="#'+e(i)+'">'+e(i)+'</a>' for i in row['depends_on'])+'</p>'
            body+=table(['Evidence','Value'],[(k,v) for k,v in ev.items() if k not in ('permissions','members','unknown_expressions','findings','source_grants_for_principal','candidate','observed_identity_grants','privilege_screening')])
            if ev.get('privilege_screening'):body+=fold('Privilege screening and matched permission patterns',raw(ev['privilege_screening']))
            if ev.get('observed_identity_grants'):body+=fold('Observed policy identity grants',table(['Role','Scope','Assignment'],[(g['role_name'],g['scope'],g['assignment']) for g in ev['observed_identity_grants']])+raw(ev['observed_identity_grants']))
            if ev.get('members'):body+=table(['Member','Definition','Selector','Catalog version (not effective proof)'],[(m['reference'],m['definition'],m['selector'],m['catalog_version'] or m['metadata_version']) for m in ev['members']])
            if ev.get('permissions'):body+=fold('Exact role permission blocks',raw(ev['permissions']))
            if ev.get('source_grants_for_principal'):body+=fold('Observed source grants for this principal',table(['Role','Scope','Assignment'],[(r['role_name'],r['scope'],r['id']) for r in ev['source_grants_for_principal']]))
            if ev.get('unknown_expressions'):body+=fold('All unresolved member entries ('+str(len(ev['unknown_expressions']))+')',table(['Origin','Assignment','Member','Definition','Reason'],[(u['classification'],u.get('assignment_name') or u.get('assignment'),u.get('member'),u.get('definition'),u['reason']) for u in ev['unknown_expressions']]))
            body+=fold('Full evidence and original blocker',raw(row))
            return '<details class="op" id="'+e(row['id'])+'"><summary>'+e(row['id']+' | '+row['code']+' | '+str(ev.get('role_name') or ev.get('name') or row['stage']))+'</summary>'+body+'</details>'
        for g in diagnostic.get('groups',[]):
            issues+=card(byid[g['root']])
            if g['dependent_findings']:issues+=fold('Dependent findings ('+str(len(g['dependent_findings']))+')',''.join(card(byid[i]) for i in g['dependent_findings']))
        issues+=fold('Original raw blockers',raw(result['blockers']))
    else:issues+='<div class="ok">No blocking issue detected by the implemented checks. This is not a migration safety guarantee.</div>'
    rs=result.get('resource_screening',{});issues+=fold('Resource-aware screening — '+str(rs.get('status')), '<p>'+e(rs.get('limitations'))+'</p>'+table(['Resource','Property','Observed','Allowed','Assignment'],[(x['resource'],x['field'],x['observed'],str(x['allowed']),x['assignment']) for x in rs.get('findings',[])]))
    if result['resolved_decisions']: issues+=fold('Recorded actionable decisions',raw(result['resolved_decisions']))
    for stage,sc in result['conflicts'].items():
        issues+='<h3>'+e(stage.capitalize())+' policy screening</h3>'
        if sc.get('coverage'):issues+=table(['Screening coverage','Count'],[(k,v) for k,v in sc['coverage'].items()])
        for f in sc['findings']:
            issues+=fold(('Existing (informational): ' if f.get('pre_existing') else 'Blocking candidate: ')+f['category']+' · '+f['id'], '<p>'+e(f['recommendation'])+'</p>'+table(['Assignment','Member'],zip(f['assignments'],f['members']))+raw(f['evidence'])+'<p>'+e(f['limitations'])+'</p>')
        if sc['unknown']:issues+=fold('Unresolved expressions ('+str(len(sc['unknown']))+')',table(['Assignment','Member','Reason'],[(u.get('assignment',''),u.get('member',''),u['reason']) for u in sc['unknown']]))
    if result['observations']:issues+=fold('Operational cautions (global review)', ''.join('<p>'+e(x)+'</p>' for x in result['observations']))
    issues+='<h3>One final change-level preflight (not individual approvals)</h3><p>All of the following remain unverified. These are prerequisites for any future write-enabled apply, not extra per-object checkboxes.</p>'+table(['Check','Required evidence'],GATES.items())+fold('Required Azure permissions',raw(result['permission_requirements']))
    issues+=fold('Scope and screening limits','<p>Complex expressions, version resolution, selectors, exemptions, policy applicability, DINE/Modify interactions, PIM, deny assignments and effective access cannot be certified by static screening.</p>')
    data=dict(nodes=b['topology'],source=a['source'],target=a['target'],subscription=a['subscription'],delta=d,findings=a.get('findings',[]),policies=d['policies']['retained']+d['policies']['lost']+d['policies']['gained'],roles=d['roles']['retained']+d['roles']['lost']+d['roles']['gained'],exemptions=d['exemptions']['retained']+d['exemptions']['lost']+d['exemptions']['gained'],definitions=b['definitions'],roleDefinitions=b['roles'],identities=b['identities'],compliance=read(snapshot/'scope-data/compliance.json') if (snapshot/'scope-data/compliance.json').exists() else [],observed=False)
    discovery=read(snapshot/'hierarchy.json') if (snapshot/'hierarchy.json').exists() else {}
    visibility=(discovery.get('evidence') or {}).get('tenant_tree',{}).get('status')
    context='Tenant hierarchy visible to the collecting account.' if visibility=='VISIBLE_ONLY' else 'Limited view. Only the paths and branches in this snapshot are available.'
    groups=sum(n['type']=='management-group' for n in data['nodes'] or [])
    subs=sum(n['type']=='subscription' for n in data['nodes'] or [])
    context+=f' {groups} management groups and {subs} subscriptions collected. Use Expand all for the whole snapshot.'
    topo='<p>'+context+' The simulation changes the parent only. See Plan for proposed governance changes.</p>'+explorer(data)
    evidence='<p>Expand technical evidence when needed. Raw files remain in the private snapshot.</p>'+fold('Planning profile and decision inputs',raw({'profile':result['profile'],'decisions':result['decision_inputs']}))+fold('Snapshot metadata and warnings',raw(b['metadata']))+fold('Policy definitions and initiatives ('+str(len(b['definitions']))+')',raw(b['definitions']))+fold('Role definitions ('+str(len(b['roles']))+')',raw(b['roles']))+fold('Managed identities',raw(b['identities']))+fold('Exemptions and assignments',raw(d))+fold('Compliance baseline',raw(data['compliance']))+fold('Expected state',raw(result['expected']))+fold('Verbose diagnostics',raw(b['errors']))+fold('Validation and recovery',raw({'validation':result['validation'],'rollback':result['rollback_notes']}))
    evidence+=fold('Terraform / GitOps handoff',raw(result.get('gitops_handoff',{})))+fold('Provider strategy evaluations',raw(result.get('strategy_evaluations',[])))+fold('Definition remaps',raw(result.get('definition_remaps',{})))+fold('Verified custom version relocation evidence (live verification pending)',raw(result.get('version_relocations',{})))+fold('Simulated transition journal',raw(result.get('transition_rehearsal',{})))
    if (snapshot/'scope-data/policy-version-analysis.json').exists():evidence+=fold('Selected policy version collection',raw(read(snapshot/'scope-data/policy-version-analysis.json')))
    if (snapshot/'hierarchy.json').exists():evidence+=fold('Hierarchy discovery evidence',raw(read(snapshot/'hierarchy.json')))
    comparison_html=''
    if a.get('identity_discovery'):
        from .identity_access import comparison
        checks=[comparison(b,r) for r in d['policies']['lost']]
        comparison_html=fold('Compare policy identity permissions', '<p>Role IDs are compared across visible scopes. A matching name alone cannot establish effective access. External resources, exclusions and remediation eligibility require owner verification.</p>'+table(
            ['Assignment','Policy effect','Direct roles','Declared roles without a direct match','Group grants','Missing reads'],
            [(x['name'],x['required'],', '.join(x['direct']) or 'None observed',', '.join(x['absent']) or '—',x['groups'],', '.join(x['missing']) or '—') for x in checks if x]))
        evidence+=fold('Policy identity discovery — ancestors, groups and unreadable scopes',raw(a['identity_discovery']))
    evidence+=fold('Proposed privileged access changes (global approval pending)',raw(result.get('access_proposals',[])))
    evidence+=fold('Structured blocker evidence',raw(result.get('blocker_details',{})))
    if (snapshot/'collection-log.json').exists():
        collection=read(snapshot/'collection-log.json');evidence+=fold('Collection timing and retry log',table(['UTC timestamp','Stage / call','Status','Seconds','Items'],[(x['timestamp'],x['label'],x['status'],x.get('duration_seconds',''),x.get('items','')) for x in collection['events']])+raw(collection))
    evidence+=fold('Complete planning trace','<pre>'+e('\n'.join(planning_lines(b,result)))+'</pre>')
    from .operator_plan import operator_summary,render_operator
    summary=operator_summary(b,result,compliance=data['compliance'])
    from .operator_view import CSS,review_panel
    summary['historical']=historical
    summary['_plan_path']=str(snapshot/'saved-plan.json')
    summary['_report_context']=(b,result)
    issues=CSS+'<div class="operator"><p class="eyebrow">Review summary</p>'+review_panel(summary,detailed=True)+numeric_version_review(result)+graduation_review(result)+'</div>'+comparison_html+render_questions(result)+fold('Detailed phase checks, diagnostics and preflight evidence',issues)
    from .layer_view import technical_inventory
    evidence=STYLE+fold('Technical plan, exact operations and rehearsal',plan)+fold('Additional inventory: referenced templates and workload context',technical_inventory(summary['inventory']))+evidence
    plan=STYLE+render_operator(summary)
    if historical:plan='<div class="issue"><strong>Historical saved plan</strong> — Snapshot '+e(b['metadata']['timestamp'])+'. This report does not recheck current Azure state or extend plan freshness.</div>'+plan
    document(path,'Azure subscription migration — V4.20',[('Plan',plan),('Topology',topo),('Issues & preflight',issues),('Evidence',evidence)],compact=True)


def plan_snapshot(snapshot, profile=None, decisions=None, reset=False, log_level="verbose"):
    from .guided_log import console_phase
    progress=lambda label: console_phase(label,log_level)
    progress('Load planning baseline')
    start=time.monotonic()
    b=load(snapshot)
    pfile=snapshot/'migration-profile.json'; dfile=snapshot/'migration-resolutions.json'
    if profile is None and pfile.exists(): profile=read(pfile)
    profile=normalize_profile(profile)
    if decisions is None and not reset and dfile.exists(): decisions=read(dfile)
    result=propose(b,profile=profile,decisions=decisions,progress=progress)
    if log_level!='summary':
        print('[RESULT] Transition rehearsal: '+result['transition_rehearsal']['status'],flush=True)
    progress('Generate plan and report')
    render_plan_report(snapshot/'reports/report.html',b,result,snapshot)
    write(pfile,profile)
    # The request is reusable for a new collection, never for carrying approvals
    # across a new snapshot. Preserve the collection mode of this snapshot.
    from .request import normalize_request
    request_file=snapshot/'migration-request.json'
    if request_file.exists():request=read(request_file)
    else:
        a=b['analysis'];hierarchy=read(snapshot/'hierarchy.json') if (snapshot/'hierarchy.json').exists() else {}
        roots=[n for n in b.get('topology') or [] if not n.get('parent')]
        root=hierarchy.get('explicit_topology_root') or (None if hierarchy.get('ancestor_chain_verified') or len(roots)!=1 else roots[0]['id'].rsplit('/',1)[-1])
        request=dict(tenant=b['metadata']['tenant_id'],subscription=a['subscription'],source_management_group=a['source'],target_management_group=a['target'],topology_root=root)
    request['profile']=profile
    write(request_file,normalize_request(request))
    write(dfile,result['decision_inputs'])
    write(snapshot/'saved-plan.json',result)
    from .operator_plan import operator_summary,markdown
    summary=operator_summary(b,result,compliance=read(snapshot/'scope-data/compliance.json') if (snapshot/'scope-data/compliance.json').exists() else None)
    write(snapshot/'operator-plan.json',summary)
    (snapshot/'migration-runbook.md').write_text(markdown(summary),encoding='utf-8')
    write(snapshot/'blocker-details.json',result['blocker_details'])
    (snapshot/'planning-log.txt').write_text('\n'.join(planning_lines(b,result))+f'\nLocal planning and report duration: {time.monotonic()-start:.3f}s\n',encoding='utf-8')
    return result


def failed_report(snapshot,errors):
    evidence=raw(read(snapshot/'collection-log.json')) if (snapshot/'collection-log.json').exists() else '<p>Collection log unavailable.</p>'
    (snapshot/'migration-runbook.md').write_text('# Subscription migration runbook\n\n**BLOCKED — collection failed.** No plan or write is authorized.\n\nReview errors.json and collection-log.json. Fix collection and rerun plan.\n',encoding='utf-8')
    document(snapshot/'reports/report.html','Azure subscription migration — V4.20',[('Plan','<h3>BLOCKED — inventory could not produce a prospective plan.</h3><p>Resolve the collection failure and run plan again. See errors.json and collection-log.json in the private snapshot.</p>'),('Issues & preflight',table(['Operation','Error','Hint'],[(r.get('operation'),r.get('error'),r.get('hint')) for r in errors])+raw(errors)),('Evidence',evidence)])
