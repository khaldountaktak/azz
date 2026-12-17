"""Progressive-disclosure operator views. Presentation only: no safety gate changes."""
from collections import Counter
import json
from .report import e, table

CSS = '''<style>
.operator{max-width:1120px;margin:0 auto;color:#213247}.operator h3{font-size:21px;margin:30px 0 12px;letter-spacing:-.02em}.operator h4{margin:0 0 7px;font-size:15px}.operator p{line-height:1.55;margin:6px 0 12px}.operator .eyebrow{font-size:11px;text-transform:uppercase;letter-spacing:.11em;font-weight:700;color:#52657b;margin:0 0 8px}.operator .lead{font-size:17px}.operator .route{border:1px solid #dce3ec;border-radius:12px;padding:20px;margin-top:16px;background:#fff}.operator .shared-path{font-size:13px;text-align:center;padding:11px;background:#f3f6fa;border-radius:6px;overflow-wrap:anywhere}.operator .route-grid{display:grid;grid-template-columns:minmax(0,1fr) 64px minmax(0,1fr);align-items:stretch;gap:12px;margin:14px 0}.operator .branch{border:1px solid #dce3ec;border-radius:9px;padding:15px;min-width:0}.operator .branch.target{border-color:#b0c9df;background:#f7fbff}.operator .branch .mg{font-size:17px;font-weight:650;overflow-wrap:anywhere}.operator .crumb{color:#52657b;font-size:12px;line-height:1.5;overflow-wrap:anywhere}.operator .subscription{margin-top:12px;border-left:3px solid #2563eb;padding:10px 12px;background:#f0f5fb;border-radius:4px;overflow-wrap:anywhere}.operator .route-arrow{display:flex;align-items:center;justify-content:center;flex-direction:column;color:#52657b;font-size:23px}.operator .route-arrow small{font-size:11px;text-align:center}.operator .result-band{border:1px solid #e1c487;background:#fffbef;border-radius:8px;padding:12px 15px;margin-top:16px}.operator .result-band.ready{border-color:#b7c8db;background:#f5f8fc}.operator .metrics{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px;margin:12px 0 0}.operator .metrics div{padding:10px 12px;border-left:1px solid #dce3ec;min-width:0}.operator .metrics strong{font-size:24px;display:block;font-variant-numeric:tabular-nums}.operator .metrics small{color:#52657b;line-height:1.3}.operator .impact-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px}.operator .impact-card{border:1px solid #dce3ec;border-radius:8px;padding:14px;min-width:0}.operator .impact-card strong{font-size:23px;font-variant-numeric:tabular-nums}.operator .impact-card .delta{font-size:12px;color:#52657b;line-height:1.45;margin-top:8px}.operator .step{display:grid;grid-template-columns:34px minmax(0,1fr);gap:13px;border-top:1px solid #dce3ec;padding:16px 0}.operator .step-number{width:32px;height:32px;display:grid;place-items:center;background:#e8eff8;border-radius:50%;font-weight:700;color:#28476a}.operator .step p{margin:4px 0 8px}.operator .step .action-list{list-style:none;padding:0;margin:6px 0}.operator .action-list li{padding:6px 0;overflow-wrap:anywhere}.operator .action-list .verb{display:inline-block;font-size:12px;color:#52657b;margin-left:6px}.operator .quiet{color:#52657b;font-size:13px}.operator .review-card{border:1px solid #dce3ec;border-radius:8px;padding:14px;margin:9px 0;overflow-wrap:anywhere}.operator .review-card.blocked{border-left:4px solid #b7791f}.operator .review-card summary{font-weight:650}.operator .review-card ul{margin:8px 0;padding-left:20px}.operator .review-card li{margin:6px 0;line-height:1.4}.operator details{margin:10px 0}.operator details>summary{color:#254d79;font-weight:600;cursor:pointer;padding:3px 0}.operator .jump{background:white;border:1px solid #b0c2d6;color:#204e80;padding:7px 12px;border-radius:6px;font-weight:600;font-size:13px;margin:4px 0}.operator .tiny-table td,.operator .tiny-table th{font-size:13px;padding:8px}.operator .section-note{font-size:13px;color:#52657b;margin-top:5px}.operator .pill{font-size:11px;font-weight:600;background:#e8eef6;padding:3px 7px;border-radius:4px;display:inline-block}.operator .scope-tag{font-size:12px;color:#52657b}.operator .checklist{padding-left:20px}.operator .checklist li{margin:7px 0}.operator .route .arrow-mobile{display:none}
@media(max-width:720px){.operator .route{padding:13px}.operator .route-grid{grid-template-columns:1fr;gap:8px}.operator .route-arrow{min-height:32px;transform:none}.operator .route-arrow .arrow-desktop{display:none}.operator .route .arrow-mobile{display:inline}.operator .impact-grid{grid-template-columns:1fr}.operator .metrics{gap:4px}.operator .metrics div{padding:6px}.operator .metrics strong{font-size:21px}.operator h3{font-size:19px}}
</style>'''


def policy_review(issues):
    """Group *display* findings; keep phase-specific counts and exact entries separate.

    Use the entire diagnostic entry for unique counting, not display names or member IDs
    alone. A changed selector, reason, classification or other evidence is distinct.
    Raw blocker IDs remain independent and authoritative.
    """
    phases={};groups={};all_entries=set();ids=[]
    for issue in issues:
        if issue.get('code')!='POLICY_ANALYSIS_INCOMPLETE':continue
        phase=issue.get('stage') or 'unknown';ids.append(issue['id'])
        rows=issue.get('evidence',{}).get('unknown_expressions',[])
        phases[phase]=phases.get(phase,0)+len(rows)
        for row in rows:
            # Include assignment ID, not just its friendly name. Different phases
            # may report different effective versions, reasons or applicability.
            key=tuple(str(row.get(k) or '') for k in ('assignment','classification','reason','selector','effective_version'))
            if key not in groups:
                groups[key]={'assignment':row.get('assignment'),'name':row.get('assignment_name') or row.get('assignment') or 'Unknown assignment','origin':row.get('classification') or 'UNKNOWN_ORIGIN','reason':row.get('reason') or 'Reason not supplied','selector':row.get('selector'),'effective_version':row.get('effective_version'),'counts':Counter(),'entries':set(),'samples':set()}
            group=groups[key];entry=json.dumps(row,sort_keys=True,ensure_ascii=True);all_entries.add(entry);group['entries'].add(entry);group['counts'][phase]+=1
            if row.get('member'):group['samples'].add(str(row['member']))
    ordered=[]
    for g in groups.values():
        ordered.append({**g,'counts':dict(sorted(g['counts'].items())),'entries':len(g['entries']),'samples':sorted(g['samples'])[:3]})
    ordered.sort(key=lambda g:(-g['entries'],str(g['name']),str(g['reason']),str(g['assignment'])))
    return {'blocker_ids':ids,'phase_counts':phases,'distinct_entries':len(all_entries),'groups':ordered}


def short_reason(g):
    r=g['reason'];low=r.lower()
    if 'ambiguous effective version' in low or 'contradictory preview' in low or 'conflicting duplicate' in low:
        return 'Azure returned conflicting version evidence. Verify the definition and the exact version before proceeding.'
    if 'inconsistent with selector' in low:
        return 'The effective version falls outside the requested range. Check the assignment or initiative member.'
    if 'missing exact built-in body' in low:
        return 'Azure reported a version, but its exact rule could not be verified. Check the version read in Evidence.'
    if 'catalog unavailable for selector' in low or 'no compatible version in catalog' in low:
        return 'The planner could not verify a published rule matching '+str(g.get('selector') or 'the requested version')+'.'
    if 'version' in low and ('catalog' in low or 'selector' in low or 'definition' in low or 'effective' in low):
        return 'The policy version needed for analysis is missing, ambiguous or does not match the collected version.'
    if 'override' in low:return 'The analyzer could not determine the policy effect after assignment overrides.'
    if 'parameter' in low:return 'The analyzer could not resolve a policy parameter or expression.'
    if 'selector' in low:return 'The analyzer could not establish where this policy applies.'
    return 'The analyzer could not fully interpret this policy configuration.'


def disclosure(title, body):return '<details><summary>'+e(title)+'</summary>'+body+'</details>'

def jump(tab,label):return '<button class="jump" type="button" data-jump-tab="'+e(tab)+'">'+e(label)+'</button>'


def review_panel(s, detailed=False):
    review=s.get('policy_review',{});roots=s['root_issues'];other=[x for x in roots if x.get('code')!='POLICY_ANALYSIS_INCOMPLETE'];out=''
    if review.get('blocker_ids'):
        groups=review['groups'];n=review['distinct_entries'];phase=review['phase_counts'];retained=bool(groups) and all(x['origin']=='RETAINED_BASELINE' for x in groups)
        out+='<div class="review-card blocked"><h4>Policy compatibility check incomplete</h4><p>We could not verify every policy involved in '+('both the preparation and destination stages' if 'preparation' in phase and 'destination' in phase else 'the '+', '.join(phase)+' stage')+'. This is an analysis limitation, not a confirmed policy conflict.</p>'
        if groups:
            out+='<p><strong>'+e(n)+' distinct unresolved diagnostic '+('entry' if n==1 else 'entries')+'</strong> across '+e(len({(g['assignment'],g['origin']) for g in groups}))+' affected assignment(s)'+'. '+e('All listed entries are from retained governance. Their interactions with new policies still need verification.' if retained else '')+'</p>'
        else:out+='<p>The detailed unresolved entries were not available in the snapshot. Treat this check as unresolved.</p>'
        out+='<p class="quiet">'+e(' · '.join(p.capitalize()+': '+str(c)+' reported entries' for p,c in phase.items()))+'. The original phase blockers remain in force.</p>'
        if groups:
            # One readable line per assignment/origin, with the exact groups
            # kept in the expandable breakdown below.
            by_assignment={}
            for g in groups:
                key=(g['assignment'],g['origin'])
                item=by_assignment.setdefault(key,{'name':g['name'],'origin':g['origin'],'entries':0,'selectors':set(),'reasons':set()})
                item['entries']+=g['entries'];item['reasons'].add(short_reason(g))
                if g['selector']:item['selectors'].add(g['selector'])
            ordered=sorted(by_assignment.values(),key=lambda x:(-x['entries'],str(x['name']),x['origin']))
            shown=ordered[:5] if detailed else ordered[:3]
            out+='<ul>'
            for g in shown:
                origin={'RETAINED_BASELINE':'Keep existing assignment — no write','SOURCE_ONLY_BASELINE':'Currently inherited; review migration proposal','INCOMING':'New destination inheritance','RECREATED':'Proposed recreation'}.get(g['origin'],'Applicability not verified')
                out+='<li><strong>'+e(g['name'])+'</strong> — '+e(g['entries'])+' '+('entry' if g['entries']==1 else 'entries')+'<br>'+e(origin)+'. '+e(' '.join(sorted(g['reasons'])))+(' <span class="scope-tag">Selectors: '+e(', '.join(sorted(g['selectors'])))+'</span>' if g['selectors'] else '')+'</li>'
            out+='</ul>'
            if len(ordered)>len(shown):out+='<p class="quiet">'+e(len(ordered)-len(shown))+(' more assignments in the expandable breakdown below.' if detailed else ' more assignments in Review.')+'</p>'
            if detailed:
                out+=disclosure('Exact reason and phase breakdown for every group',table(['Policy assignment','Origin','Reason','Selector','Reported effective version','Entries by phase','Sample members'],[(g['name'],g['origin'],g['reason'],g['selector'] or '—',g['effective_version'] or 'Not reported',', '.join(k+': '+str(v) for k,v in g['counts'].items()),', '.join(g['samples'])) for g in groups]))
        if not detailed and groups:
            out+='<p>Verify the published version and parameters for '+e(shown[0]['name'])+' before collecting a new snapshot.</p>'
        elif any('catalog' in g['reason'].lower() for g in groups):
            out+='<p><strong>What to check next</strong></p><p>Open Evidence → Selected policy version collection. Look for the affected definition under version_read_evidence and unresolved. If Azure denied a read, request access to the version history. If the requested version is absent, ask the policy owner to verify the published versions. Keep the selector unchanged and replan once the evidence is available.</p>'
        else:
            out+='<p><strong>What to check next</strong></p><p>Open the breakdown and compare the affected rule, member parameters and version with the Azure assignment. Correct the missing or inconsistent evidence before collecting again.</p>'

        out+='</div>'
    if not detailed:
        findings=s.get('_report_context',({},{}))[1].get('resource_screening',{}).get('findings',[])
        matched=set()
        batches={}
        for f in findings:
            refs=[r['id'] for r in other if r['code']=='RESOURCE_RESTRICTION' and f['id'] in r['reason']]
            if not refs:continue
            matched.update(refs)
            group=(f['assignment'],f['field'],tuple(f['allowed']))
            batches.setdefault(group,[]).append(f)
        other=[r for r in other if r['id'] not in matched]
        for (assignment,field,allowed),items in batches.items():
            rule=assignment.split('/')[-1]
            values=', '.join(sorted({str(x['observed']) for x in items}))
            out+='<div class="review-card blocked"><h4>'+e(rule)+' · '+str(len(items))+' affected resources</h4>'
            out+='<p>'+e(rule)+' allows '+e(field)+' values '+e(', '.join(allowed))+'. Observed on '+e(s['subscription_name'])+' · '+e(values)+'. Future updates may be denied.</p>'
            rows=[]
            for x in items:
                parts=x['resource'].split('/')
                rows.append((parts[-2],parts[-1],x['observed'],', '.join(allowed),x['resource']))
            out+=disclosure('Compare resources against '+rule,table(['Resource type','Name','Current '+field,'Allowed '+field,'Azure ID'],rows))
            out+='<p>Confirm whether '+e(rule)+' applies to these resources before moving '+e(s['subscription_name'])+'.</p></div>'
    # Collapse identical coverage gaps in the summary only. Keep the
    # individual evidence and blockers in the exact phase breakdown.
    gaps={}
    for r in other:
        if r.get('code')=='POLICY_IDENTITY_GRANTS' and r.get('reason','').startswith('Incomplete policy identity discovery:'):
            gaps.setdefault(r['reason'],[]).append(r)
    for reason,rows in gaps.items():
        if len(rows)<2:continue
        out+='<div class="review-card blocked"><h4>One access check affects '+str(len(rows))+' policy assignments</h4><p>'+e(reason)+'</p>'
        out+=disclosure('Affected assignments','<ul>'+''.join('<li>'+e(x['object'])+'</li>' for x in rows)+'</ul>')
        out+='<p>'+e(rows[0]['next_action'])+'</p></div>'
    for r in other:
        if r in gaps.get(r.get('reason'),[]) and len(gaps[r['reason']])>1:continue
        out+='<div class="review-card blocked"><h4>'+e(r['title'])+' — '+e(r['object'])+'</h4><p>'+e(r['reason'])+'</p>'
        if r.get('next_action') and (detailed or r['code']=='POLICY_CONFLICT_CANDIDATE'):out+='<p>'+e(r['next_action'])+'</p>'

        out+='</div>'
    if not roots and not s['raw_blocker_count']:out+='<p>No blocking findings from the supported checks. Live validation and global approval are still required.</p>'
    if s['raw_blocker_count'] and not roots:out+='<div class="review-card blocked">The plan is blocked; detailed root findings are unavailable. Inspect the raw blockers in Review.</div>'
    if s['decisions']:out+='<p><strong>'+e(len(s['decisions']))+' exceptional choices remain.</strong> Review the available actions; recording a choice cannot waive technical blockers.</p>'+ ('' if detailed else jump('Issues & preflight','Review choices'))
    return out


def render(s):
    from .inventory_view import CSS as INVENTORY_CSS,route_view,inventory_view
    from .journey_view import render_journey,cleanup_view
    h=s['hierarchy']
    src=(h['source_path'] or [s['source']])[-1]
    dst=(h['target_path'] or [s['target']])[-1]
    sub=s['subscription_name']
    ready=s['status']=='READY_FOR_DRY_RUN'
    out=CSS+INVENTORY_CSS+'<div class="operator"><p class="lead"><strong>'+e(sub)+'</strong> · '+e(src)+' → '+e(dst)+'</p>'
    if s['synthetic']:out+='<p class="quiet"><strong>Synthetic demonstration</strong> · No live Azure data.</p>'
    out+='<div class="result-band '+('ready' if ready else '')+'"><strong>'
    if ready:out+='Ready for offline rehearsal only'
    elif s['status']=='DECISION_REQUIRED':out+='Decision required'
    else:out+='On hold · '+e(s['status'].replace('_',' ').lower())
    out+='</strong> · '+str(len(s['operations']))+' proposed operations · No Azure writes'
    if s['root_issues']:
        first=s['root_issues'][0]
        out+='<p>'+e(first['title'])+' · '+e(first['object'])+'</p>'
    if s['raw_blocker_count'] or s['decisions']:
        out+='<a style="display:block;color:inherit" href="#review">See section 04 · '+str(s['raw_blocker_count'])+' blocking checks · '+str(len(s['decisions']))+' decisions</a>'
    out+='</div>'+route_view(s)+inventory_view(s)
    if any(x['before'] or x['incoming'] or x['expected'] for x in s['governance']):out+=table(['Assignment type','Today','Retained','Lost without action','Incoming','Projected total'],
               [(x['kind'],x['before'],x['retained'],x['lost'],x['incoming'],x['expected']) for x in s['governance'] if x['before'] or x['incoming'] or x['expected']])
    losses=sum(x.get('accepted_loss',0) for x in s['governance'])
    if losses:out+='<div class="review-card blocked"><strong>'+str(losses)+' explicitly accepted governance losses.</strong> Review these exceptions and their recorded evidence before any future execution.</div>'
    if s['recorded_decisions']:out+=disclosure('Recorded exceptional choices ('+str(len(s['recorded_decisions']))+')',table(['Action','Object / role','Reviewer','Recorded justification (not proof of authorization)'],[(x['action'],x['role'],x['reviewer'],x['rationale']) for x in s['recorded_decisions']]))
    out+=render_journey(s)
    out+='<h3 id="review" style="scroll-margin-top:145px">04 / '+('Rehearse the move to ' if ready else 'Resolve before moving to ')+e(dst)+'</h3>'
    if ready:
        out+='<p>Check the '+str(len(s['operations']))+' proposed operations for '+e(sub)+' against the saved plan from '+e(s['snapshot_timestamp'])+'.</p>'
        if not s.get('historical'):
            out+='<pre>python3 main.py apply --plan &quot;'+e(s.get('_plan_path','saved-plan.json'))+'&quot; --dry-run</pre>'
    else:
        out+=review_panel(s)
    out+=jump('Issues & preflight','Open checks for '+sub)+cleanup_view(s)
    return out+'</div>'
