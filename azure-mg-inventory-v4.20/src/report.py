from html import escape
import json
from collections import Counter


def e(x): return escape(str(x))
def p(o,k,d=''): return o.get(k,o.get('properties',{}).get(k,d))
def table(headers, rows):
    return '<div class="scroll"><table><thead><tr>'+''.join('<th>'+e(x)+'</th>' for x in headers)+'</tr></thead><tbody>'+''.join('<tr>'+''.join('<td>'+e(x)+'</td>' for x in row)+'</tr>' for row in rows)+'</tbody></table></div>'
def raw(obj): return '<details><summary>JSON details</summary><pre>'+e(json.dumps(obj,indent=2,ensure_ascii=False))+'</pre></details>'
def objects(rows):
    return table(['Name / role','Scope','ID','Definition / principal'],[(p(r,'displayName') or p(r,'roleDefinitionName') or r.get('name',''),p(r,'scope'),r.get('id'),p(r,'policyDefinitionId') or p(r,'principalId') or p(r,'policyAssignmentId')) for r in rows])+raw(rows)
def document(path,title,tabs,compact=False):
    path.parent.mkdir(parents=True,exist_ok=True)
    buttons=''.join(f'<button type="button" data-tab="t{i}">{e(name)}</button>' for i,(name,_) in enumerate(tabs))
    panels=''.join(f'<section id="t{i}"><h2>{e(name)}</h2>{body}</section>' for i,(name,body) in enumerate(tabs))
    path.write_text('''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Azure governance</title><style>
body{font:15px system-ui;color:#17283d;background:#f4f6fa;margin:0}main{max-width:1450px;margin:auto;padding:28px}nav{display:flex;flex-wrap:wrap;gap:6px;position:sticky;top:0;background:#f4f6fa;padding:12px 0}button{background:white;border:1px solid #aebccd;border-radius:6px;padding:10px;cursor:pointer;color:#17283d}button.active{background:#173f70;color:white}section{background:white;border:1px solid #dce3ec;border-radius:10px;padding:20px;margin:12px 0}.scroll{overflow:auto}table{border-collapse:collapse;width:100%;margin:12px 0}td,th{padding:9px;border-bottom:1px solid #dce3ec;text-align:left;overflow-wrap:anywhere;max-width:520px;vertical-align:top}th{background:#e8eef6}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#eef2f7;padding:12px}summary{cursor:pointer}input{padding:9px;width: min(450px,90%)}[hidden]{display:none!important}
main.compact{max-width:1180px;padding:20px}main.compact>h1{font-size:26px;margin:2px 0 7px}main.compact>p{margin:0 0 5px;color:#52657b}main.compact>nav{padding:10px 0;z-index:5}main.compact>section{padding:18px;margin:6px 0}main.compact>section>h2{margin:0 0 10px;font-size:20px}main.compact>#t0>h2{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%);white-space:nowrap}main.compact .operator .route{padding:16px;margin-top:12px}main.compact .operator .result-band{margin-top:12px}main.compact section{scroll-margin-top:65px}@media(max-width:720px){main.compact{padding:10px}main.compact>section{padding:12px}main.compact>h1{font-size:22px}}
</style><main class="'''+('compact' if compact else '')+'''"><h1>'''+e(title)+'''</h1><p>Internal data. Read-only evidence; not migration approval.</p><nav>'''+buttons+'''</nav><label id="filter-label">Filter table rows in active tab <input id="filter" type="search"></label>'''+panels+'''</main><script>
const buttons=[...document.querySelectorAll('nav button')], panels=[...document.querySelectorAll('section')], filter=document.getElementById('filter');let active=0;function search(){const q=filter.value.toLowerCase();panels[active].querySelectorAll('tbody tr').forEach(r=>r.hidden=!r.textContent.toLowerCase().includes(q))}function show(i){active=i;panels.forEach((p,j)=>p.hidden=j!==i);buttons.forEach((b,j)=>{b.classList.toggle('active',j===i);b.setAttribute('aria-pressed',j===i)});filter.value='';document.getElementById('filter-label').hidden='''+('i===0' if compact else 'false')+''';search()}document.querySelectorAll('[data-jump-tab]').forEach(b=>b.onclick=()=>{const i=buttons.findIndex(x=>x.textContent===b.dataset.jumpTab);if(i>=0){show(i);panels[i].scrollIntoView({block:'start'});buttons[i].focus({preventScroll:true})}});buttons.forEach((b,i)=>b.onclick=()=>show(i));filter.oninput=search;show(0);</script></html>''',encoding='utf-8')

def render(inv,identities):
    if getattr(inv,'auto_mode',False):
        from .plan_report import plan_snapshot,failed_report
        if inv.analysis is None:
            failed_report(inv.output,inv.errors)
        else:
            try: plan_snapshot(inv.output,profile=getattr(inv,'planning_profile',None),log_level=inv.log_level)
            except Exception as exc:
                from .diagnostics import diagnostic,emit
                record=diagnostic('automatic-plan',exc);inv.errors.append(record);emit(record);inv.save('errors.json',inv.errors)
                failed_report(inv.output,inv.errors)
        return
    a=getattr(inv,'analysis',None)
    focused=hasattr(inv,'analysis')
    status='FAILED' if focused and a is None else 'PARTIAL' if inv.errors else 'COMPLETE (visible scope only)'
    overview='<h3>'+e(status)+'</h3>'+table(['Metric','Count'],[(k,v) for k,v in [('Nodes',len(inv.nodes)),('Policy assignments',len(inv.assignments)),('Role assignments',len(inv.roles)),('Definitions',len(inv.definitions)),('Identities',len(identities)),('Errors',len(inv.errors))]])+table(['Name','ID'],[(n.get('displayName',n.get('name')),n['id']) for n in inv.nodes])
    impact='<p>Projection by assignment ID, not effective coverage or permissions.</p>'
    if a and a.get('observed_only'): impact+='<p>Observed-only capture: no hypothetical move.</p>'
    if a:
        for kind,d in a['delta'].items():
            impact+='<h3>'+e(kind)+'</h3>'
            if d['status']=='unknown': impact+='<p>UNKNOWN: required collection failed.</p>';continue
            impact+=table(['Before','Projected','Retained','Lost','Gained'],[[d['before_count'],d['projected_count'],*[len(d[k]) for k in ('retained','lost','gained')]]])
            for k in ('lost','gained','retained'): impact+='<h4>'+e(k)+'</h4>'+objects(d[k])
    else: impact+='<p>No projection available.</p>'
    defs=list(inv.definitions.values())
    tabs=[('Overview',overview),('Migration impact',impact),('Policies',objects(list(inv.assignments.values()))),('Definitions & initiatives',table(['Type','Count'],Counter(p(d,'policyType','Unknown') for d in defs).items())+table(['Name','ID'],[(p(d,'displayName'),d['id']) for d in defs])+raw(defs)),('RBAC',objects(list(inv.roles.values()))+table(['Role','Assignable scopes'],[(p(r,'roleName'),p(r,'assignableScopes')) for r in inv.role_defs.values()])+raw(list(inv.role_defs.values()))),('Managed identities',raw(identities)+table(['Assignment','Type','Observed roles'],[(i['assignmentId'],i['identity'].get('type'),len(i['observedRoleAssignments'])) for i in identities])),('Exemptions',objects(list(inv.exemptions.values()))),('Compliance',table(['Subscription','Noncompliant resources','Noncompliant assignments'],[(c['subscription'],c.get('nonCompliantResources','Unknown'),c.get('nonCompliantPolicies','Unknown')) for c in inv.compliance])+raw(inv.compliance)),('Dependencies',table(['Category','Object','Review'],[(f['category'],f['object'],f['message']) for f in (a or {}).get('findings',[])])),('Diagnostics',table(['Operation','Error','Hint'],[(r['operation'],r['error'],r.get('hint','')) for r in inv.errors])+raw(inv.errors)+table(['Warnings'],[(w,) for w in inv.warnings]))]
    from .topology import explorer, payload
    if getattr(inv,'topology',None) is not None or hasattr(inv,'topology'):
        tabs.insert(1, ('Interactive topology & dependencies', explorer(payload(inv,identities))))
    if focused:
        from .planner import build_plan, render_plan
        plan = build_plan(a, inv.errors, defs, list(inv.role_defs.values()), identities, getattr(inv, 'topology', None))
        from .review import enhance, render_graph, render_screen
        plan = enhance(plan,a,defs,getattr(inv,'topology',None))
        inv.save('migration-plan.json', plan)
        from .compiler import template
        from .review_ui import render_register
        reg = template(plan, json.loads((inv.output/'metadata.json').read_text()), list(inv.role_defs.values()), identities)
        inv.save('migration-decisions.json', reg)
        tabs.insert(2, ('Review & approvals', render_register(reg,plan['policy_screening'],identities)))
        inv.save('policy-conflicts.json', plan['policy_screening'])
        tabs.insert(2, ('Migration plan', render_graph(plan)))
        tabs.insert(3, ('Policy conflicts & equivalence', render_screen(plan['policy_screening'])))
    document(inv.output/'reports/report.html','Azure governance inventory V4.2',tabs)
