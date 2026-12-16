"""Snapshot-bound decision register. No executable commands or Azure writes."""
import hashlib,json
from .conflicts import assess

def digest(obj): return hashlib.sha256(json.dumps(obj,sort_keys=True,separators=(',',':')).encode()).hexdigest()

def enhance(plan,analysis,definitions,topology):
    screen=assess(analysis,definitions)
    plan['policy_screening']=screen
    plan['schema_version']=2
    plan['mode']='review-only'
    steps=plan['steps']; gate=next((s for s in steps if s['phase']=='03 Change preparation'),None)
    if gate:
        idx=steps.index(gate)
        for f in screen['findings']:
            if f['stage']=='CURRENT': continue
            key='C'+str(idx+1).zfill(3)
            s=dict(id=key,phase='02 Governance',action='Resolve potential policy conflict',object=f['id'],scope='/subscriptions/'+plan['subscription'],detail=f['category']+' | '+f['stage']+' | '+str(f['evidence'])+' | '+f['recommendation'],depends_on=[steps[0]['id']],status='REVIEW_REQUIRED')
            steps.insert(idx,s);idx+=1;gate['depends_on'].append(key)
            plan['blockers'].append('Unresolved potential policy conflict: '+f['id']+' ('+f['stage']+')')
    if screen['unknown'] and (analysis or {}).get('delta',{}).get('policies',{}).get('status')=='observed-projection': plan['blockers'].append('Some policy expressions or definitions could not be resolved; inspect policy screening diagnostics.')
    if plan['blockers']: plan['status']='BLOCKED'
    relevant=[s for s in steps if s['phase']=='02 Governance']
    plan['decision_register']={'schema_version':1,'plan_fingerprint':digest({'analysis':analysis,'definitions':sorted(definitions,key=lambda d:d['id'].lower()),'topology':topology}),'subscription':plan['subscription'],'source':plan['source'],'target':plan['target'],'decisions':[dict(task_id=s['id'],object=s['object'],action='PENDING',approved=False,reviewer='',rationale='',replacement_id='',proposed_scope='') for s in relevant]}
    return plan

def render_screen(screen):
    from .report import e,table,raw
    counts={stage:sum(f['stage']==stage for f in screen['findings']) for stage in ('CURRENT','PROJECTED_EXISTING','PROJECTED_NEW','HYPOTHETICAL_OVERLAP')}
    out='<p>Static screening, not live policy evaluation. Findings are potential conflicts, not confirmed resource failures.</p>'+table(['Stage','Candidates'],counts.items())
    for f in screen['findings']:
        out+='<details class="reviewtask"><summary><strong>'+e(f['category'])+'</strong> | '+e(f['stage'])+' | '+e(f['id'])+'</summary><p>'+e(f['recommendation'])+'</p>'+table(['Assignment','Initiative member'],zip(f['assignments'],f['members']))+raw(f['evidence'])+'<p>'+e(f['limitations'])+'</p></details>'
    out+='<h3>Unresolved expressions / definitions</h3>'+table(['Assignment','Member','Reason'],[(u.get('assignment',''),u.get('member',''),u['reason']) for u in screen['unknown']])+'<h3>Possible reuse candidates</h3>'+table(['Lost assignment','Candidate','Reason'],[(x['source'],x['candidate'],x['reason']) for x in screen['equivalence']])+'<h3>Manual coverage required</h3>'+''.join('<p>'+e(x)+'</p>' for x in screen['manual'])
    return out

def render_graph(plan):
    from .report import e,raw
    phases={}
    for s in plan['steps']: phases.setdefault(s['phase'],[]).append(s)
    out='<style>.phaseflow{display:flex;flex-wrap:wrap;gap:12px;margin:20px 0}.phaseflow a{background:#e8eef6;color:#173f70;padding:12px;border-radius:8px;text-decoration:none;flex:1;min-width:120px}.reviewtask{border:1px solid #dce3ec;border-radius:8px;padding:12px;margin:8px 0;overflow-wrap:anywhere}.reviewtask summary{font-weight:600}.phaseblock{border-left:4px solid #3566a0;padding-left:16px;margin:22px 0}.blocklist{border-left:4px solid #b91c1c;padding:12px;background:#fff3f3}.tasklink{color:#174c89}</style>'
    out+='<h3>'+e(plan['status'])+'</h3><p><strong>'+str(len(plan['steps']))+' tasks | '+str(len(plan['blockers']))+' blockers | '+str(len(plan['decision_register']['decisions']))+' decisions pending</strong></p><p>Read-only plan. Follow dependencies; rollback is a contingency, not a mandatory sequential step.</p><div class="phaseflow">'
    for i,(name,ss) in enumerate(phases.items()): out+='<a href="#phase'+str(i)+'">'+e(name)+'<br>'+str(len(ss))+' tasks</a>'
    out+='</div><p><strong>Execution flow:</strong> Preflight &rarr; Governance &rarr; Change preparation &rarr; Move &rarr; Validation &rarr; Close. If validation fails: Contingency / rollback.</p>'
    if plan['blockers']: out+='<div class="blocklist"><strong>Blockers requiring resolution</strong><ul>'+''.join('<li>'+e(b)+'</li>' for b in plan['blockers'])+'</ul></div>'
    for i,(name,ss) in enumerate(phases.items()):
        out+='<div class="phaseblock" id="phase'+str(i)+'"><h3>'+e(name)+'</h3>'
        for s in ss:
            out+='<details class="reviewtask" id="task-'+e(s['id'])+'"><summary>'+e(s['id'])+' — '+e(s['action'])+'</summary><p><strong>Object:</strong> '+e(s['object'])+'</p><p><strong>Scope:</strong> '+e(s['scope'])+'</p><p>'+e(s['detail'])+'</p><p>Prerequisites: '+', '.join('<a class="tasklink" href="#task-'+e(d)+'" onclick="document.getElementById(\'task-'+e(d)+'\').open=true">'+e(d)+'</a>' for d in s['depends_on'])+'</p></details>'
        out+='</div>'
    return out+'<h3>Decision register</h3><p>Review locally using migration-decisions.json. Pending decisions never authorize execution. Supported proposed actions: KEEP, REUSE, RECREATE, REMAP, ACCEPT_LOSS, MANUAL, BLOCK.</p>'+raw(plan['decision_register'])+raw(plan)
