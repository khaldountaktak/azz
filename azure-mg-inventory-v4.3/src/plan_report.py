"""Four-tab, standalone Terraform-style plan report."""
from collections import Counter
from pathlib import Path
from .report import document,e,table,raw,objects
from .topology import explorer
from .compiler import load,read,write,GATES
from .autoplan import propose

STYLE='''<style>.plan-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:10px;margin:18px 0}.metric,.phase,.op{border:1px solid #dce3ec;border-radius:8px;padding:14px;overflow-wrap:anywhere}.metric strong{display:block;font-size:28px}.metric small,.muted{color:#52657b}.flow{display:flex;gap:12px;flex-wrap:wrap;align-items:center;margin:20px 0}.phase{background:#edf4fc;flex:1;min-width:120px;color:#173f70}.phase a{color:inherit}.op{margin:8px 0}.op summary{font-weight:600}.issue{border-left:4px solid #b91c1c;padding:12px;background:#fff2f2}.ok{border-left:4px solid #16803c;padding:12px;background:#f1faf3}.keep{color:#52657b}.create{color:#16803c}.inherit{color:#175ca5}details{margin:10px 0}code{overflow-wrap:anywhere} .operation-id{font-family:monospace}</style>'''


def fold(name,body): return '<details><summary><strong>'+e(name)+'</strong></summary>'+body+'</details>'

def render_plan_report(path,b,result,snapshot):
    a=b['analysis']; d=a['delta']; counts=Counter(c['action'] for c in result['changes']); kinds=Counter(o['kind'] for o in result['operations']); blocked=bool(result['blockers']);
    plan=STYLE+'<h3 class="'+('issue' if blocked else 'ok')+'">'+e(result['status'])+'</h3><p><strong>'+e(a['source'])+' &rarr; '+e(a['target'])+'</strong> | Subscription: <code>'+e(a['subscription'])+'</code></p><p>Preserve observed governance automatically. Reuse strong matching candidates; prepare missing dependencies at pilot scope. No Azure writes. No reviewer approvals have been asserted.</p>'
    plan+='<div class="plan-grid">'+''.join('<div class="metric"><strong>'+str(counts[k])+'</strong><small>'+e(label)+'</small></div>' for k,label in [('KEEP','Keep'),('REUSE','Reuse'),('RECREATE','Recreate'),('REMAP','Remap'),('INHERIT','New inheritance'),('NOT_APPLICABLE','Excluded')])+'<div class="metric"><strong>'+str(len(result['blockers']))+'</strong><small>Blocking issues</small></div></div>'
    plan+='<h3>Proposed execution flow</h3><div class="flow"><div class="phase">1. Preflight<br><small>Verify identity, scope and drift</small></div><span>&rarr;</span><div class="phase"><a href="#prepare">2. Prepare governance</a><br>'+str(sum(o['phase']=='prepare' for o in result['operations']))+' request previews</div><span>&rarr;</span><div class="phase"><a href="#move">3. Move subscription</a><br>One association change</div><span>&rarr;</span><div class="phase"><a href="#post-move">4. Finish & validate</a><br>'+str(sum(o['phase']=='post-move' for o in result['operations']))+' post-move previews</div></div><p class="muted">Rollback is conditional, not a normal phase. No deletes or automatic remediation are planned. Shared MG objects remain unchanged.</p>'
    plan+='<h3>Plan summary</h3>'+table(['Proposed ARM operation','Count'],kinds.items())
    for key,label in [('RECREATE','+ Recreate missing governance'),('REMAP','~ Remap dependencies'),('INHERIT','+ Incoming inherited governance'),('REUSE','= Reuse equivalent configuration'),('KEEP','= Keep existing objects'),('NOT_APPLICABLE','= Not applicable to pilot')]:
        rows=[c for c in result['changes'] if c['action']==key];body=table(['Kind','Name','Source scope','Reason','Replacement'],[(x['kind'],x['name'],x['scope'],x['reason'],x['replacement']) for x in rows])+raw(rows)
        plan+=fold(label+' ('+str(len(rows))+')',body)
    plan+='<h3>Exact request previews</h3><p>Expand an operation to inspect its complete ARM request, prerequisites and proposed compensation. A blocked plan can contain partial candidate operations; it must never be applied.</p>'
    for phase in ('prepare','move','post-move'):
        plan+='<h4 id="'+phase+'">'+e(phase.capitalize())+'</h4>'
        for o in result['operations']:
            if o['phase']!=phase:continue
            plan+='<details class="op" id="op-'+e(o['id'])+'"><summary>'+e(o['id'])+' · '+e(o['kind'])+'</summary><p><code>'+e(o['method']+' '+o['resource_id'])+'</code></p><p>'+e(o['precondition'])+'</p><p>Prerequisites: '+', '.join('<a href="#op-'+e(i)+'" onclick="document.getElementById(\'op-'+e(i)+'\').open=true">'+e(i)+'</a>' for i in o['depends_on'])+'</p>'+raw(o)+'</details>'
    plan+='<h3>Saved plan</h3><p><code>'+e(snapshot/'saved-plan.json')+'</code></p><p>Fingerprint: <code>'+e(result['operation_fingerprint'])+'</code></p><p>Use <code>python3 main.py apply --plan &lt;saved-plan.json&gt; --dry-run</code> to verify and rehearse this exact plan. Actual apply is disabled in this release.</p>'
    issues=STYLE+'<h3>Review by exception</h3><p>Only blocking findings or unsupported safety conditions require individual investigation. Ordinary preservation changes are listed in Plan. Static conflict screening is not a live Azure evaluation.</p>'
    issues+=('<div class="issue"><strong>Resolve before proceeding</strong><ul>'+''.join('<li>'+e(x)+'</li>' for x in result['blockers'])+'</ul></div>') if blocked else '<div class="ok">No blocking issue detected by the implemented checks. This is not a migration safety guarantee.</div>'
    for stage,sc in result['conflicts'].items():
        issues+='<h3>'+e(stage.capitalize())+' policy screening</h3>'
        for f in sc['findings']:
            issues+=fold(('Existing (informational): ' if f.get('pre_existing') else 'Blocking candidate: ')+f['category']+' · '+f['id'], '<p>'+e(f['recommendation'])+'</p>'+table(['Assignment','Member'],zip(f['assignments'],f['members']))+raw(f['evidence'])+'<p>'+e(f['limitations'])+'</p>')
        if sc['unknown']:issues+=fold('Unresolved expressions ('+str(len(sc['unknown']))+')',table(['Assignment','Member','Reason'],[(u.get('assignment',''),u.get('member',''),u['reason']) for u in sc['unknown']]))
    if result['observations']:issues+=fold('Operational cautions (global review)', ''.join('<p>'+e(x)+'</p>' for x in result['observations']))
    issues+='<h3>One final change-level preflight (not individual approvals)</h3><p>All of the following remain unverified. These are prerequisites for any future write-enabled apply, not extra per-object checkboxes.</p>'+table(['Check','Required evidence'],GATES.items())+fold('Required Azure permissions',raw(result['permission_requirements']))
    issues+=fold('Scope and screening limits','<p>Complex expressions, version resolution, selectors, exemptions, policy applicability, DINE/Modify interactions, PIM, deny assignments and effective access cannot be certified by static screening.</p>')
    data=dict(nodes=b['topology'],source=a['source'],target=a['target'],subscription=a['subscription'],delta=d,findings=a.get('findings',[]),policies=d['policies']['retained']+d['policies']['lost']+d['policies']['gained'],roles=d['roles']['retained']+d['roles']['lost']+d['roles']['gained'],exemptions=d['exemptions']['retained']+d['exemptions']['lost']+d['exemptions']['gained'],definitions=b['definitions'],roleDefinitions=b['roles'],identities=b['identities'],compliance=read(snapshot/'scope-data/compliance.json') if (snapshot/'scope-data/compliance.json').exists() else [],observed=False)
    topo='<p>Current and projected inheritance without planned replacement assignments. See Plan for proposed additions. Only pilot and target governance is collected in detail.</p>'+explorer(data)
    evidence='<p>Expand technical evidence when needed. Raw files remain in the private snapshot.</p>'+fold('Snapshot metadata and warnings',raw(b['metadata']))+fold('Policy definitions and initiatives ('+str(len(b['definitions']))+')',raw(b['definitions']))+fold('Role definitions ('+str(len(b['roles']))+')',raw(b['roles']))+fold('Managed identities',raw(b['identities']))+fold('Exemptions and assignments',raw(d))+fold('Compliance baseline',raw(data['compliance']))+fold('Expected state',raw(result['expected']))+fold('Verbose diagnostics',raw(b['errors']))+fold('Validation and recovery',raw({'validation':result['validation'],'rollback':result['rollback_notes']}))
    document(path,'Azure subscription migration — V4.3',[('Plan',plan),('Topology',topo),('Issues & preflight',issues),('Evidence',evidence)])


def plan_snapshot(snapshot):
    b=load(snapshot); result=propose(b)
    write(snapshot/'saved-plan.json',result)
    render_plan_report(snapshot/'reports/report.html',b,result,snapshot)
    return result


def failed_report(snapshot,errors):
    document(snapshot/'reports/report.html','Azure subscription migration — V4.3',[('Plan','<h3>BLOCKED — inventory could not produce a prospective plan.</h3><p>Resolve the collection failure and run plan again.</p>'),('Issues & preflight',table(['Operation','Error','Hint'],[(r.get('operation'),r.get('error'),r.get('hint')) for r in errors])+raw(errors))])
