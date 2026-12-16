"""Deterministic exception decisions. Text is audit evidence, never interpreted as an action."""
from .focused import norm
from .inventory import prop
from .review import digest
from .conflicts import expand, constraints

OMIT='ACCEPT_SOURCE_POLICY_LOSS'
AUTHORIZE_GRANT='AUTHORIZE_EXISTING_PRIVILEGED_GRANT'
AUTHORIZE_REPLACEMENT='AUTHORIZE_RETAINED_ROLE_REPLACEMENT'
PRESERVE_ADMIN='PRESERVE_OBSERVED_ADMIN_GRANT'
ACCEPT_ADMIN_LOSS='ACCEPT_OBSERVED_ADMIN_GRANT_LOSS'
ACCEPT_ADMIN_INHERIT='ACCEPT_INCOMING_ADMIN_INHERITANCE'

def omit_source(state, question, decision):
    state['omitted'][norm(question['object'])]=decision

def authorize_grant(state, question, decision):
    state['grants'].add(question['candidate']['key'])

def authorize_replacement(state, question, decision):
    state['replacements'].add(question['candidate']['key'])

def admin_preserve(state,question,decision):state['admin_preserve'].add(question['candidate']['key'])
def admin_loss(state,question,decision):state['admin_loss'].add(question['candidate']['key'])
def admin_inherit(state,question,decision):state['admin_inherit'].add(question['candidate']['key'])
from .identity_access import GRANT,NONE,assessment

def decide_identity(state,question,decision):
    state['identity_choices'][norm(question['object'])]=decision['action']

HANDLERS={GRANT:decide_identity,NONE:decide_identity,OMIT:omit_source,AUTHORIZE_GRANT:authorize_grant,AUTHORIZE_REPLACEMENT:authorize_replacement,PRESERVE_ADMIN:admin_preserve,ACCEPT_ADMIN_LOSS:admin_loss,ACCEPT_ADMIN_INHERIT:admin_inherit}


def derive_questions(bundle, result, profile):
    """Offer only typed, evidence-bound alternatives for eligible findings."""
    if bundle['errors'] or bundle['metadata'].get('error_count') or not bundle['metadata'].get('detailed_states'):
        return []
    if any('stale or future dated' in x or 'projection' in x.lower() or 'Topology does not' in x for x in result['blockers']): return []
    d=bundle['analysis']['delta']; future={norm(r['id']) for r in d['policies']['gained']}
    source={norm(r['id']):r for r in d['policies']['lost']}
    recreated={norm(c['object']) for c in result['changes'] if c['kind']=='policies' and c['action']=='RECREATE'}
    aliases={norm(v):norm(k) for k,v in result.get('replacement_assignments',{}).items() if norm(k) in recreated}
    refs={norm(prop(e,'policyAssignmentId')) for part in ('retained','lost','gained') for e in d['exemptions'][part]}
    grouped={}
    for finding in (result['conflicts'].get('destination',{}).get('findings',[]) if profile['allow_explicit_policy_loss'] else []):
        if finding.get('pre_existing') or finding['category']!='DISJOINT_DENY': continue
        ids=[norm(x) for x in finding['assignments']]
        if len(ids)!=2: continue
        for i,k in enumerate(ids):
            original=aliases.get(k)
            if not original or ids[1-i] not in future: continue
            r=source[original]
            # Never offer dropping a whole initiative or an identity-backed policy.
            if r.get('identity') or original in refs or prop(r,'overrides') or prop(r,'resourceSelectors') or prop(r,'notScopes') or prop(r,'definitionVersion'):
                continue
            if prop(r,'assignmentType','Custom') not in ('Custom','NotSpecified',None,''): continue
            rules,unknown=expand([r],bundle['definitions'])
            if unknown or len(rules)!=1 or rules[0]['member'] or rules[0]['effect']!='deny' or not constraints(rules[0]): continue
            grouped.setdefault(original,[]).append(finding)
    questions=[]
    for key in sorted(recreated):
        if key not in source:continue
        row=source[key]
        messages=[m for m in result['blockers'] if m.endswith(row['id']+': Review replacement policy identity access')]
        if len(messages)!=1:continue
        c=assessment(bundle,row)
        if not c or c['missing'] or c['indirect'] or c['unknown_rules']:continue
        scope='/subscriptions/'+result['subscription']
        roles=', '.join(x['name'] for x in c['roles'])
        c.update(role_name=roles or 'No verified automatic grant',original_principal=c['principal'],
                 source_scope=prop(row,'scope'),target_scope=scope,binding_source=row['id'])
        options=[dict(value='PAUSE',label='Keep blocked for access review',effect='Verify external scopes or prepare a narrower role with the security owner.'),
                 dict(value=NONE,label='Recreate without new grants',effect='No RBAC assignment is added. Remediation may fail. Confirm that this is acceptable.')]
        if roles and profile['allow_privileged_grant_decisions']:
            options.append(dict(value=GRANT,label='Propose new access — '+roles,effect='Add these roles on '+scope+' only to the new policy identity. Requires explicit security approval.'))
        questions.append(dict(id='Q-'+digest(['identity-access-v1',key,c])[:16],kind='POLICY_IDENTITY_ACCESS',
            object=row['id'],name=prop(row,'displayName') or row['id'],candidate=c,resolves=messages,
            question='No grant was found in the visible migration scopes. How should the replacement identity be handled?',
            risk=('Remediation may require access. ' if c['requires_remediation_access'] else 'No active Modify or DeployIfNotExists effect was identified. ')+'External scopes and effective access need owner verification. New roles increase privileges.',
            confirm='CONFIRM IDENTITY PLAN',default='PAUSE',options=options))
    for original,findings in sorted(grouped.items()):
        r=source[original]; evidence=sorted(findings,key=lambda f:f['id'])
        questions.append({'id':'Q-'+digest(['source-policy-loss-v1',original,[f['id'] for f in evidence]])[:16], 'kind':'SOURCE_POLICY_CONFLICT', 'object':r['id'], 'name':prop(r,'displayName') or r.get('name') or r['id'].rsplit('/',1)[-1], 'conflicts':evidence, 'resolves':['Exact destination conflict candidate '+f['id']+'; resolve configuration and review fresh plan.' for f in evidence], 'confirm':'ACCEPT LOSS', 'question':'Should the conflicting source Deny assignment be deliberately omitted from the replacement plan?', 'default':'PRESERVE_AND_BLOCK', 'options':[{'value':'PRESERVE_AND_BLOCK','label':'Preserve source policy; keep migration blocked','effect':'No decision is recorded. Resolve destination governance or choose another target, then replan.'},{'value':OMIT,'label':'Accept loss of this source policy; inherit destination policy','effect':'Remove the source replacement assignment and its unused planned dependencies; do not change destination governance. Re-run conflict screening.'}], 'risk':'This is a deliberate governance change, not proof of equivalent protection. Requires governance owner approval; existing resources may become noncompliant and future writes may be denied.'})
    if profile['allow_privileged_grant_decisions']:
        for c in result.get('privileged_candidates',[]):
            questions.append({'id':'Q-'+digest(['privileged-observed-grant-v1',c['key']])[:16], 'kind':'OBSERVED_PRIVILEGED_GRANT', 'object':c['object'], 'name':c['role_name'], 'candidate':c, 'resolves':['Explicit privileged grant decision required: '+c['key']], 'confirm':'AUTHORIZE GRANT','question':'Authorize this exact previously observed broad grant on the pilot?', 'default':'PRESERVE_AND_BLOCK','options':[{'value':'PRESERVE_AND_BLOCK','label':'Do not authorize; keep migration blocked','effect':'No grant is proposed. Security owner must resolve the issue.'},{'value':AUTHORIZE_GRANT,'label':'Authorize exact existing role at the pilot scope','effect':'Compile an exact scoped grant using the existing role and observed principal, or the new policy principal bound to its creating operation. No new role or scope can be entered.'}], 'risk':'Broad permissions may allow significant resource changes. Confirm least privilege and obtain security-owner authorization. This local input is not a CAB approval or proof of effective permissions.'})
    if profile['allow_retained_role_replacement_decisions']:
        for c in result.get('replacement_candidates',[]):
            questions.append({'id':'Q-'+digest(['retained-role-replacement-v1',c['key']])[:16], 'kind':'RETAINED_ROLE_REPLACEMENT','object':c['object'],'name':c['role_name'],'candidate':c,'resolves':['Explicit retained role replacement decision required: '+c['key']],'confirm':'AUTHORIZE REPLACEMENT','question':'Authorize replacing this retained local grant to resolve its invalid future role reference?', 'default':'PRESERVE_AND_BLOCK','options':[{'value':'PRESERVE_AND_BLOCK','label':'Preserve original; block migration','effect':'Prepare a valid role separately and replan.'},{'value':AUTHORIZE_REPLACEMENT,'label':'Replace the exact local grant','effect':'Create an equivalent scoped role/grant, verify live effective access, retire only this original local grant before the move.'}],'risk':'An authorization change is involved. Requires security approval and live propagation verification; no shared scope or broader grant is allowed.'})
    if profile['allow_admin_access_decisions']:
        for c in result.get('admin_candidates',[]):
            outgoing=c['direction']=='outgoing'
            resolves=[x for x in result['blockers'] if c['object'].lower() in x.lower() and ('Privileged administration role requires separate manual preparation' in x if outgoing else x.startswith('Incoming privileged access not present in the observed baseline:'))]
            if not resolves:continue
            options=[{'value':'PRESERVE_AND_BLOCK','label':'Do not authorize; keep migration blocked','effect':'No governance change is accepted.'}]
            if outgoing:
                options.extend([{'value':PRESERVE_ADMIN,'label':'Preserve exact observed grant at subscription scope','effect':'Compile an exact pilot-local grant to the same principal and role, preserving any supported condition verbatim; no shared scope writes. Verify effective access live.'},{'value':ACCEPT_ADMIN_LOSS,'label':'Accept loss of this inherited grant','effect':'Do not create a replacement. The source assignment remains unchanged for siblings.'}])
            else:options.append({'value':ACCEPT_ADMIN_INHERIT,'label':'Accept this specific incoming inherited grant','effect':'Record the expected new inheritance in the approved plan. No RBAC creation or destination modification.'})
            questions.append({'id':'Q-'+digest(['administrative-access-v1',c['key']])[:16],'kind':'OUTGOING_ADMIN_ACCESS' if outgoing else 'INCOMING_ADMIN_ACCESS','object':c['object'],'name':c['role_name'],'candidate':c,'resolves':resolves,'confirm':'AUTHORIZE ACCESS CHANGE','question':'Should this exact administrative grant be preserved or intentionally lost?' if outgoing else 'Is this exact incoming administrative inheritance intended for the pilot?','default':'PRESERVE_AND_BLOCK','options':options,'risk':'Requires security-owner authorization and live verification of effective access (conditions, group membership, PIM and deny assignments). A local decision is not proof of approval or live permissions.'})
    return sorted(questions,key=lambda q:q['id'])


def decision_template(bundle, baseline, questions, profile):
    return {'schema_version':1,'context':{'tenant':baseline['tenant'],'subscription':baseline['subscription'],'source':baseline['source'],'target':baseline['target'],'snapshot_timestamp':bundle['metadata']['timestamp'],'baseline_signature':baseline['baseline_signature'],'profile_fingerprint':digest(profile),'question_fingerprint':digest(questions),'engine_version':'4.20'},'decisions':[]}


def validate_inputs(inputs, template, questions):
    if inputs is None: return template
    if not isinstance(inputs,dict) or set(inputs)!=set(template) or type(inputs.get('schema_version')) is not int or inputs['schema_version']!=1 or inputs.get('context')!=template['context']:
        raise ValueError('Decision inputs do not match this snapshot, destination, profile or question set. Regenerate; no decisions reused across snapshots.')
    rows=inputs.get('decisions'); allowed={q['id']:{o['value'] for o in q['options'] if o['value']!=q['default']} for q in questions}; seen=set(); validated=[]
    if not isinstance(rows,list): raise ValueError('decisions must be a list')
    for row in rows:
        if not isinstance(row,dict) or set(row)!={'question_id','action','reviewer','rationale','acknowledged'}: raise ValueError('Invalid decision fields')
        q=row['question_id']
        if not isinstance(q,str) or q not in allowed or q in seen or not isinstance(row['action'],str) or row['action'] not in allowed[q] or row['acknowledged'] is not True: raise ValueError('Unknown, duplicate or unacknowledged decision: '+str(q))
        if any(not isinstance(row[k],str) or not row[k].strip() or len(row[k])>4000 for k in ('reviewer','rationale')): raise ValueError('Reviewer and reason/change-ticket evidence required')
        seen.add(q); validated.append(dict(row))
    return {**template,'decisions':sorted(validated,key=lambda x:x['question_id'])}


def prompt_inputs(result, input_fn=input, print_fn=print, include_deferred=False):
    """Only ask a question when a supported concrete choice is actually available."""
    inputs={**result['decision_inputs'],'decisions':list(result['decision_inputs']['decisions'])}
    questions=result['questions'] if result['status']=='DECISION_REQUIRED' else result.get('deferred_questions',[]) if include_deferred else []
    if not questions:return inputs
    if result['status']=='BLOCKED':print_fn('Recording eligible governance choices only; unrelated technical blockers remain active.')
    for q in questions:
        print_fn('\n'+q['id']+' — '+q['name']+'\n'+q['object'])
        for f in q.get('conflicts',[]):
            print_fn('  '+f['category']+': '+str(f['evidence'])+'\n  Assignments: '+', '.join(f['assignments']))
        if q.get('candidate'):
            c=q['candidate']; print_fn('  Role: '+c['role_name']+' | Principal: '+str(c['original_principal'])+' ('+str(c.get('principal_type','observed'))+')\n  Current scope: '+str(c['source_scope'])+'\n  Pilot scope: '+str(c['target_scope'])+'\n  Condition: '+str(c.get('condition') or '(none)'))
            if q['kind']=='INCOMING_ADMIN_ACCESS':print_fn('  Assignment remains at: '+c['source_scope']+' | Azure action: NONE (inherit only)')
            if c.get('binding_source'):print_fn('  New identity from: '+c['binding_source'])
        print_fn(q['question']+'\n'+q['risk'])
        print_fn('\n'.join(f'  [{i+1}] '+o['label']+(' (default)' if i==0 else '')+' — '+o['effect'] for i,o in enumerate(q['options'])))
        choice=input_fn('Choice [1]: ').strip()
        if not choice.isdigit() or not 2<=int(choice)<=len(q['options']): continue
        option=q['options'][int(choice)-1]
        reviewer=input_fn('Governance reviewer / approver: ').strip()
        reason=input_fn('Reason and change-ticket evidence: ').strip()
        if not reviewer or not reason: print_fn('Missing evidence; migration remains blocked.'); continue
        if input_fn('Type '+q['confirm']+' to confirm this specific governance change: ').strip()!=q['confirm']: continue
        inputs['decisions'].append({'question_id':q['id'],'action':option['value'],'reviewer':reviewer,'rationale':reason,'acknowledged':True})
    return inputs



def preserve_access_inputs(result, input_fn=input, print_fn=print):
    """One explicit, snapshot-bound review of currently visible exact grants.

    Never accept policy loss, arbitrary roles/scopes, local grant retirement, or
    undisplayed decisions. Technical blockers remain in the rebuilt plan.
    """
    actions={'OUTGOING_ADMIN_ACCESS':PRESERVE_ADMIN,
             'INCOMING_ADMIN_ACCESS':ACCEPT_ADMIN_INHERIT,
             'OBSERVED_PRIVILEGED_GRANT':AUTHORIZE_GRANT}
    import copy
    inputs=copy.deepcopy(result['decision_inputs'])
    if any(d['action'] in (OMIT,ACCEPT_ADMIN_LOSS) for d in inputs['decisions']):
        raise ValueError('Existing loss decisions contradict preserve-access; explicitly reset decisions and review again.')
    selected=[]
    existing={x['question_id'] for x in inputs['decisions']}
    for q in result.get('questions',[])+result.get('deferred_questions',[]):
        action=actions.get(q['kind'])
        if q['id'] not in existing and action and any(o['value']==action for o in q['options']):
            selected.append((q,action))
    if not selected:
        print_fn('No eligible access decisions to record. Other blockers remain unchanged.')
        return inputs
    print_fn('Preserve observed access on the migrating subscription; accept the listed existing destination inheritance only.')
    print_fn('Subscription: '+result['subscription']+' | Destination: '+result['target'])
    for q,action in selected:
        c=q['candidate']; incoming=q['kind']=='INCOMING_ADMIN_ACCESS'
        print_fn('\n'+q['id']+' | '+q['name']+' | '+action)
        print_fn('  Assignment: '+q['object']+'\n  Principal: '+str(c['original_principal'])+' ('+str(c.get('principal_type','observed'))+')')
        print_fn('  Existing scope: '+c['source_scope']+' | Assignment scope after: '+(c['source_scope'] if incoming else c['target_scope']))
        print_fn('  Condition: '+str(c.get('condition') or '(none)')+' | Condition version: '+str(c.get('condition_version') or '(none)'))
        import json
        print_fn('  Observed permission blocks: '+json.dumps(c.get('permissions',[]),ensure_ascii=True))
        if c.get('binding_source'):print_fn('  New identity from: '+c['binding_source'])
        print_fn('  Azure action: '+('NONE; inherit existing assignment' if incoming else 'Propose exact scoped grant; live checks required'))
    print_fn('This records choices for the displayed assignments only. No Azure write, no shared scope expansion, no policy-loss approval, no waiver of technical blockers.')
    reviewer=input_fn('Authorized governance reviewer / approver: ').strip()
    rationale=input_fn('Reason and approved change-ticket evidence: ').strip()
    if not reviewer or not rationale or len(reviewer)>4000 or len(rationale)>4000:
        print_fn('Missing or invalid evidence; no new decisions recorded.');return inputs
    if input_fn('Type PRESERVE OBSERVED ACCESS to confirm the displayed changes: ').strip()!='PRESERVE OBSERVED ACCESS':
        print_fn('Confirmation declined; no new decisions recorded.');return inputs
    inputs['decisions'].extend({'question_id':q['id'],'action':a,'reviewer':reviewer,'rationale':rationale,'acknowledged':True} for q,a in selected)
    return inputs

def render_questions(result):
    from .report import e,raw,table
    import json
    questions=result['questions'] or result.get('deferred_questions',[])
    if not questions:
        if any(x['code']=='POLICY_CONFLICT_CANDIDATE' for x in result.get('blocker_details',{}).get('issues',[])):
            return '<h3>Policy review required</h3><p>Resolve the conflicting rules above with the policy owners and run the plan again. Both policies remain in the proposal.</p>'
        return '<h3>Decisions</h3><p>No actionable question is required. Any remaining blockers need a corrected configuration or new evidence, not an approval checkbox.</p>'
    out=('<p><strong>Technical blockers remain.</strong> You can record these specific governance choices now; this will not authorize migration or clear unrelated blockers.</p>' if result['status']=='BLOCKED' else '')+'<h3>Decisions required ('+str(len(questions))+')</h3><p>Only supported choices are shown. Leave the default to preserve governance and remain blocked. Export choices, then recompile locally. This report never contacts Azure.</p>'
    for i,q in enumerate(questions):
        evidence=q.get('conflicts',q.get('candidate'))
        if q['kind']=='POLICY_IDENTITY_ACCESS':
            c=q['candidate']
            overview=table(['Current identity','Proposed scope','Available remediation roles'],[(c['original_principal'],c['target_scope'],c['role_name'])])
        elif q.get('conflicts'):
            overview=table(['Conflict','Affected assignments','Allowed values / evidence'],[(f['category'],' | '.join(f['assignments']),str(f['evidence'])) for f in q['conflicts']])
        else:
            c=q['candidate'];incoming=q['kind']=='INCOMING_ADMIN_ACCESS'
            overview=table(['Role','Existing assignment scope','Assignment scope if preserved / inherited','Pilot coverage','Azure action','Principal or runtime binding'],[(c['role_name'],c['source_scope'],c['source_scope'] if incoming else c['target_scope'],c['target_scope'],'NONE — inherit existing assignment' if incoming else 'Only if preservation/creation option approved',c['binding_source'] or c['original_principal'])])
        effects=''.join('<p><strong>'+e(o['label'])+':</strong> '+e(o['effect'])+'</p>' for o in q['options'][1:])
        options='<option value="">'+e(q['options'][0]['label'])+'</option>'+''.join('<option value="'+e(o['value'])+'">'+e(o['label'])+'</option>' for o in q['options'][1:])
        out+='<div class="op"><h4>'+e(q['name'])+'</h4><p><code>'+e(q['object'])+'</code></p><p>'+e(q['question'])+' '+e(q['risk'])+'</p>'+overview+raw(evidence)+effects+'<label>Decision <select id="choice'+str(i)+'">'+options+'</select></label><div id="fields'+str(i)+'" hidden><p><label>Governance reviewer <input id="reviewer'+str(i)+'" maxlength="4000"></label></p><p><label>Reason and ticket <textarea id="reason'+str(i)+'" maxlength="4000" rows="3"></textarea></label></p><label><input style="width:auto" id="ack'+str(i)+'" type="checkbox"> I explicitly authorize the selected change and have recorded the approval evidence.</label></div></div>' 
    # Escape script terminators, not only HTML text. No external dependencies.
    payload=json.dumps({'inputs':result['decision_inputs'],'ids':[q['id'] for q in questions]},ensure_ascii=True).replace('<','\\u003c').replace('>','\\u003e').replace('&','\\u0026')
    out+='<button type="button" id="export-resolutions">Export selected decisions</button> <span id="resolution-message" role="status"></span><p>Run <code>python3 main.py resolve --snapshot &lt;original-snapshot&gt; --decisions &lt;downloaded-json&gt;</code> to calculate a new saved plan.</p><script type="application/json" id="resolution-data">'+payload+'</script>'
    out+='''<script>(function(){const data=JSON.parse(document.getElementById('resolution-data').textContent);const get=id=>document.getElementById(id);data.ids.forEach((_,i)=>get('choice'+i).onchange=()=>get('fields'+i).hidden=!get('choice'+i).value);get('export-resolutions').onclick=()=>{const out=JSON.parse(JSON.stringify(data.inputs));for(let i=0;i<data.ids.length;i++){if(!get('choice'+i).value)continue;const reviewer=get('reviewer'+i).value.trim(),rationale=get('reason'+i).value.trim();if(!reviewer||!rationale||!get('ack'+i).checked){get('resolution-message').textContent='Complete reviewer, reason and explicit acknowledgement for selected choice.';return;}out.decisions.push({question_id:data.ids[i],action:get('choice'+i).value,reviewer,rationale,acknowledged:true});}const url=URL.createObjectURL(new Blob([JSON.stringify(out,null,2)],{type:'application/json'}));const a=document.createElement('a');a.href=url;a.download='migration-resolutions.json';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);get('resolution-message').textContent='Exported. Recompile locally to see updated operations.';};})();</script>'''
    return out
