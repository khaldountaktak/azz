"""Human-readable migration narrative derived from the exact candidate plan.
No writes, new decisions, or changes to planner semantics.
"""
from collections import Counter
from .report import e, table
from .identity_access import GRANT,PROPOSE

CSS='''<style>
.operator .journey{margin:14px 0 22px}.operator .journey-stage{display:grid;grid-template-columns:34px minmax(0,1fr);gap:14px;position:relative;padding:0 0 26px}.operator .journey-stage:not(:last-child):before{content:'';position:absolute;left:16px;top:31px;bottom:0;border-left:1px solid #bdcbd9}.operator .journey-stage .step-number{position:relative}.operator .journey-stage h4{font-size:17px;margin:4px 0 5px}.operator .journey-stage .why{color:#52657b;font-size:13px;margin:0 0 10px}.operator .journey-card{border:1px solid #dce3ec;border-radius:8px;padding:12px 14px;margin:8px 0;background:white;overflow-wrap:anywhere}.operator .journey-card h5{font-size:14px;margin:0 0 5px;color:#213247}.operator .journey-card p{font-size:13px;margin:3px 0 6px}.operator .journey-card .small{font-size:12px;color:#52657b}.operator .journey-card .action-title{display:flex;align-items:baseline;gap:8px;flex-wrap:wrap;font-size:14px;font-weight:650}.operator .journey-card .tag{font-size:11px;font-weight:650;text-transform:uppercase;letter-spacing:.04em;color:#3e627d}.operator .journey-card .tag.create{color:#21578e}.operator .journey-card .tag.keep{color:#32604d}.operator .journey-card .tag.review{color:#9a651d}.operator .journey-card details{margin:6px 0}.operator .journey-card summary{font-size:12px}.operator .journey-card ul{margin:6px 0;padding-left:18px;font-size:13px}.operator .journey-card li{padding:3px 0}.operator .journey-action{border-top:1px solid #e8edf2;padding:8px 0}.operator .journey-action:first-child{border-top:0;padding-top:2px}.operator .journey-route{display:grid;grid-template-columns:minmax(0,1fr) 35px minmax(0,1fr);gap:9px;align-items:center;margin:10px 0}.operator .journey-route>div{border:1px solid #c8d6e5;padding:12px;border-radius:7px;overflow-wrap:anywhere}.operator .journey-route .planned{border:2px dashed #769ac9}.operator .journey-route .arrow{text-align:center;border:0;padding:0;color:#315f9d;font-size:20px}.operator .journey-route small{display:block;color:#52657b;margin-top:3px}.operator .journey-warning{border-left:3px solid #b7791f;padding:8px 12px;margin:10px 0;color:#79541c;font-size:13px}.operator .journey .quiet{font-size:13px}.operator .journey-stage .scroll{max-width:100%}@media(max-width:720px){.operator .journey-stage{gap:9px;grid-template-columns:30px minmax(0,1fr)}.operator .journey-stage:before{left:15px}.operator .journey-card{padding:10px}.operator .journey-route{grid-template-columns:1fr}.operator .journey-route .arrow{transform:rotate(90deg)}}
.operator .dep-flow .journey-card{border-left:3px solid #4772aa;margin:0}
.operator .dep-flow .journey-card+.journey-card{margin-top:24px;position:relative}
.operator .dep-flow .journey-card+.journey-card:before{content:'↓';position:absolute;top:-25px;left:15px;color:#4772aa;font-size:17px}
.operator .dep-object{padding:10px;background:#f5f8fc;margin:7px 0;font-size:13px;border-radius:6px}
.operator .dep-flow summary{color:#245894;cursor:pointer}
</style>'''

POLICY_DEPS={'create-policyDefinitions','create-policySetDefinitions','create-policy-definition-version','create-initiative-version'}
ROLE_KINDS={'extend-role-assignable-scopes','create-role-definition','create-role-assignment','retire-role-assignment'}

def fold(title, body):
    return '<details><summary>'+e(title)+'</summary>'+body+'</details>'

def row(tag,title,desc,kind='keep',detail=''):
    return '<div class="journey-action"><div class="action-title"><span class="tag '+e(kind)+'">'+e(tag)+'</span>'+e(title)+'</div><p>'+e(desc)+'</p>'+detail+'</div>'

def limited(rows, limit=5):
    if not rows:return ''
    return ''.join(rows[:limit])+(fold('Show '+str(len(rows)-limit)+' more', ''.join(rows[limit:])) if len(rows)>limit else '')

def card(title,body):return '<div class="journey-card"><h5>'+e(title)+'</h5>'+body+'</div>'

def stage(n,title,why,body):return '<div class="journey-stage"><span class="step-number">'+str(n)+'</span><div><h4>'+e(title)+'</h4><p class="why">'+e(why)+'</p>'+body+'</div></div>'

def op_table(ops):
    return table(['Step','Action','Object','Scope','Details','Depends on'],[(o['id'],o['action'],o['object'],o['scope'],o['detail'],', '.join(o['depends_on']) or '—') for o in ops])

# Each operation appears once, including definitions shared by multiple assignments.
PURPOSE={
    'create-policyDefinitions': 'Make the rule available after the subscription leaves its current parent.',
    'create-policySetDefinitions': 'Group the required rules so an assignment can apply them together.',
    'create-policy-definition-version': 'Restore the rule history needed by version selectors.',
    'create-initiative-version': 'Restore the initiative history before assigning a selected version.',
    'create-policy-assignment': 'Apply the rule locally so coverage can continue after the move.',
    'create-exemption': 'Keep the approved exception linked to the applicable assignment.',
    'extend-role-assignable-scopes': 'Add this subscription to the shared role. Its permissions stay the same. This requires role owner approval and grants no access by itself.',
    'create-role-definition': 'Make the custom permissions available for assignment on this subscription.',
    'create-role-assignment': 'Give the intended principal access at the planned scope.',
    'retire-role-assignment': 'Remove the old local grant only after its replacement is verified and approved.',
}

def dependency_steps(prep):
    if not prep:
        return '<p>No preparation changes in this plan. Check any unresolved items before moving.</p>'
    # Keep the saved order. Only collapse consecutive operations with the
    # same purpose, never move an action ahead of its prerequisites.
    users={o['id']:[] for o in prep}
    if len(users)!=len(prep):
        return '<p class="journey-warning">Duplicate steps prevent reliable ordering. Review the plan before proceeding.</p>'
    seen=set()
    batches=[]
    for o in prep:
        deps=o['depends_on']
        if not set(deps)<=seen:
            return '<p class="journey-warning">The preparation order could not be verified. Review the exact dependencies below.</p>'
        for d in deps:users[d].append(o['id'])
        key=(o['kind'],bool(deps),bool(o.get('principal_binding')),o.get('identity_choice'),str(o.get('identity_type') or 'none').lower())
        if not batches or batches[-1][0]!=key or any(d in batches[-1][1] for d in deps):
            batches.append((key,{}))
        batches[-1][1][o['id']]=o
        seen.add(o['id'])
    refs={o['id']:str(i)+' · '+o['action']+' — '+o['object'] for i,o in enumerate(prep,1)}
    def links(label,ids):
        if not ids:return ''
        return '<p class="small"><strong>'+label+'</strong></p><ul>'+''.join('<li>'+e(refs[d])+'</li>' for d in ids)+'</ul>'
    def explain(o):
        binding=o.get('principal_binding')
        note=('The new managed identity comes from '+refs[binding]+'.') if binding in refs else ''
        if o.get('condition_retained'): note+=' Keep the existing access condition.'
        return ('<div class="dep-object"><strong>'+e(refs[o['id']])+'</strong><p>'+e(o['scope'])+'</p>'+
                ('<p>'+e(note)+'</p>' if note else '')+
                links('Requires',o['depends_on'])+links('Needed next by',users[o['id']])+'</div>')
    positions={o['id']:i for i,o in enumerate(prep,1)}
    byid={o['id']:o for o in prep}
    parts=[]
    for (kind,dependent,bound,choice,identity_type),rows in batches:
        batch=list(rows.values())
        start=positions[batch[0]['id']]
        number='Operation '+str(start) if len(batch)==1 else 'Operations '+str(start)+'–'+str(start+len(batch)-1)
        title=batch[0]['action']
        why=PURPOSE.get(kind,'Review the proposed change and its scope.')
        required=list(dict.fromkeys(d for o in batch for d in o['depends_on']))
        if kind=='create-policy-assignment':
            if not dependent:
                title='Assign existing definitions'
                why='These definitions are already available. No creation is required before assigning them.'
            else:
                title='Assign newly prepared rules'
                why='These assignments use definitions or initiatives prepared earlier in this plan.'
            if identity_type=='systemassigned':
                why+=' Remediation requires access. Azure creates one system-assigned identity per replacement assignment.'
            elif identity_type=='userassigned':
                why+=' Reuse the existing user-assigned identity.'
            else:
                why+=' No new managed identity is planned.'
        if kind=='create-role-assignment':
            if bound:
                title='Grant access to new policy identities'
                why='The policy assignment must create the identity before it can receive this access.'
            else:
                title='Preserve access for existing principals'
                why='The recipients already exist. These grants do not need a new policy identity.'
                if dependent:why+=' First prepare the required role or scope.'
        if choice=='RECREATE_WITHOUT_NEW_GRANTS':
            why+=' No new permissions are planned. Remediation may fail.'
        elif choice in (GRANT,PROPOSE) and kind=='create-role-assignment':
            title='New access for remediation'
            why='These permissions were not observed on the previous identity. Verify least privilege and obtain security approval before granting them.'
        def describe(ids):
            names=['#'+str(positions[d])+' '+byid[d]['object'] for d in ids[:2]]
            return e(', '.join(names)+(' and '+str(len(ids)-2)+' more' if len(ids)>2 else ''))
        next_ids=list(dict.fromkeys(d for o in batch for d in users[o['id']]))
        body='<p>'+e(why)+'</p><p><strong>'+describe(list(rows))+'</strong></p>'
        if required:body+='<p class="small">Requires '+describe(required)+'</p>'
        if next_ids:body+='<p class="small">Needed by '+describe(next_ids)+'</p>'
        body+=fold('View each operation and its scope', ''.join(map(explain,batch)))
        parts.append(card(number+' · '+title,body))
    return '<div class="dep-flow">'+''.join(parts)+'</div>'

def render_journey(s):
    ops=s['operations']; changes=s.get('journey',[]);byid={o['id']:o for o in ops};sub=s['subscription_name'];h=s['hierarchy'];source=h['source_path'][-1] if h['source_path'] else s['source'];target=h['target_path'][-1] if h['target_path'] else s['target'];ready=s['status']=='READY_FOR_DRY_RUN';prep=[o for o in ops if o['phase']=='prepare'];move=[o for o in ops if o['phase']=='move'];post=[o for o in ops if o['phase']=='post-move']
    status='Ready for offline rehearsal only.' if ready else 'On hold. Review the outstanding checks in section 4.'
    out=CSS+'<h3>03 / How will we get there?</h3><p><strong>'+e(status)+'</strong> The proposal moves '+e(sub)+' from '+e(source)+' to '+e(target)+'. No changes have been made in Azure.</p><div class="journey">'
    # Keep/reuse/inherit are explicitly no-write. Pair a reused destination assignment
    # with its source obligation so it is not shown as an additional independent action.
    keep=[x for x in changes if x['action']=='KEEP'];reuse=[x for x in changes if x['action']=='REUSE'];covered={x['replacement_id'] for x in reuse if x['replacement_id']};incoming=[x for x in changes if x['action']=='INHERIT' and x['object_id'].lower().rstrip('/') not in covered]
    counts=Counter(x['kind'] for x in keep);labels={'policies':'policy assignments','roles':'access grants','exemptions':'exemptions'}
    retained=', '.join(str(v)+' '+labels.get(k,k) for k,v in counts.items())
    body=card('Keep what already applies', '<p>'+e(('The plan retains '+retained+'. ') if keep else 'No retained assignments are recorded in the plan. ')+'Keep the assignments classified as unchanged; replacement exceptions appear below.</p>'+ (fold('See retained assignments',table(['Object','Scope'],[(x['name'],x['scope']) for x in keep])) if keep else ''))
    if reuse:
        body+=card('Reuse matching destination governance',limited([row('Reuse',x['name'],'Already covered by '+(x['replacement_name'] or 'a matching assignment')+' at '+(x['replacement_scope'] or 'the destination')+'. No write.',detail=fold('Why this match was selected','<p>'+e(x['reason'])+'</p>')) for x in reuse]))
    if incoming:
        body+=card('Inherit additional destination governance',limited([row('Inherit',x['name'],'The assignment stays at '+x['scope']+' and applies to '+sub+' after the move. No write.',detail=fold('Planning evidence','<p>'+e(x['reason'])+'</p>')) for x in incoming]))
    out+=stage(1,'What stays in place?',str(len(keep))+' retained · '+str(len(reuse))+' covered by existing assignments · '+str(len(incoming))+' newly inherited. These need no write.',fold('Review existing and inherited coverage',body))
    # Link real dependency IDs to the policy assignment they serve. The exact
    # chronological order stays in the detailed plan; grouping is explanatory.
    def ancestors(op):
        found=set();stack=list(op['depends_on'])
        while stack:
            k=stack.pop()
            if k in found or k not in byid:continue
            found.add(k);stack.extend(byid[k]['depends_on'])
        return found
    policies=[o for o in prep if o.get('kind')=='create-policy-assignment'];covered_deps=set();cards=[]
    for o in policies:
        ids=ancestors(o);deps=[x for x in prep if x['id'] in ids and x.get('kind') in POLICY_DEPS];covered_deps.update(x['id'] for x in deps)
        n=Counter(x['action'] for x in deps);origin=next((x for x in changes if x.get('operation')==o['id']),None);scope=o['scope'].replace('Migrating subscription',sub,1);why=('This rule is currently assigned at '+origin['scope']+'. ' if origin else '')+'Create its replacement on '+scope+' so the rule remains applicable after the move.'
        if o.get('selector'):why+=' Keep its existing version selection ('+str(o['selector'])+').'
        if o.get('identity_type') and str(o['identity_type']).lower()!='none':why+=' '+('Create its replacement system-assigned identity' if str(o['identity_type']).lower()=='systemassigned' else 'Preserve its planned managed identity configuration')+'; see the access details for grants.'
        detail=''
        if deps:
            detail='<p class="small">Prepare first: '+e(', '.join(str(v)+' '+{'Create custom policy definition':'policy definition(s)','Create initiative':'initiative(s)','Restore policy version':'policy version(s)','Restore initiative version':'initiative version(s)'}.get(k,k.lower()) for k,v in n.items()))+'.</p>'+fold('See required definitions and versions',op_table(deps))
        cards.append(row('Create',o['object'],why,'create',detail))
    if cards:body=card('Restore missing policy assignments',limited(cards))
    else:body='<p>No policy-assignment creation has been compiled.</p>'
    other=[o for o in prep if o.get('kind') in POLICY_DEPS and o['id'] not in covered_deps or o.get('kind')=='create-exemption']
    if other:body+=card('Other governance preparation',limited([row('Prepare',o['object'],o['action']+' at '+o['scope']+('. '+o['detail'] if o['detail'] else '')+'.','create') for o in other]))
    uncompiled=[x for x in changes if x['kind']=='policies' and x['action'] in ('RECREATE','REMAP','REPLACE') and not x.get('operation')]
    if uncompiled:body+=card('Still to be resolved',limited([row('Pending',x['name'],'A preservation strategy is proposed, but no linked assignment operation is available. See the remaining checks.','review') for x in uncompiled]))
    policy_detail=body
    body='';roles=[o for o in prep if o.get('kind') in ROLE_KINDS];access={x['operation']:x for x in s['access_changes'] if x['operation']!='None — inheritance'};role_rows=[]
    for o in roles:
        ac=access.get(o['id']);binding=o.get('principal_binding');identity=byid.get(binding,{}).get('object') if binding else None
        if o['kind']=='create-role-assignment':
            who='the new managed identity of '+(identity or 'the replacement policy') if binding else ('the same '+str((ac or {}).get('principal_type') or o.get('principal_type') or 'principal').lower() if ac else 'the planned '+str(o.get('principal_type') or 'principal').lower())
            text='Grant this role to '+who+' on '+o['scope'].replace('Migrating subscription',sub,1)+'.'
            if o.get('condition_retained'):text+=' Keep the assignment condition.'
            if ac and ac['action']=='New remediation access':text+=' New access requires security approval.'
            elif ac:text+=' Keep the original grant at '+ac['source_scope']+' through verification. See source cleanup below.'
            if not binding and o.get('detail'):text+=' '+o['detail']
            role_rows.append(row('Grant',o['object'],text,'create',fold('Exact proposed operation',op_table([o]))))
        elif o['kind']=='extend-role-assignable-scopes':
            ext=o.get('scope_extension') or {}
            role_rows.append(row('Extend scope',o['object'],'Keep the existing role and all its permissions. Add only '+sub+' to its assignable scopes, before the move. No new role definition or grant is created by this update. Shared role owner approval is required.','review',fold('Before and after assignable scopes',table(['Before','After'],[(' ; '.join(ext.get('before_scopes',[])),' ; '.join(ext.get('after_scopes',[])))])+op_table([o]))))
        else:role_rows.append(row('Prepare' if o['kind']=='create-role-definition' else 'Retire',o['object'],o['action']+' at '+o['scope']+'.'+(' Only after the verified replacement and required authorization.' if o['kind']=='retire-role-assignment' else ''),'review' if o['kind']=='retire-role-assignment' else 'create',fold('Exact proposed operation',op_table([o]))))
    if role_rows:body+=card('Proposed privileged access changes and other grants',limited(role_rows))
    if not roles:body+='<p>No access-grant write has been compiled.</p>'
    inherited=[x for x in s['access_changes'] if x['operation']=='None — inheritance']
    if inherited:body+=fold('Inherited administrative access (no write)',table(['Role','Assignment stays at','Applies to'],[(x['role'],x['assignment_scope_after'],x['pilot_coverage']) for x in inherited]))
    otherprep=[o for o in prep if o.get('kind') not in POLICY_DEPS|ROLE_KINDS|{'create-policy-assignment','create-exemption'}]
    if otherprep:body+=card('Additional preparation',limited([row('Prepare',o['object'],o['action']+' at '+o['scope']+'.','create',fold('Exact operation',op_table([o]))) for o in otherprep]))
    flow=dependency_steps(prep)
    placement=s.get('definition_placement',[])
    if placement:
        cards=[]
        for x in placement:
            trace=table(['Source','Replacement'],[(x['source'],x['replacement'])])
            if x['consumers']:trace+=table(['Other references'],[(r,) for r in x['consumers']])
            trace+='<ul>'+''.join('<li>'+e(check)+'</li>' for check in x['checks'])+'</ul>'
            cards.append(row(x['strategy'].title(),x['name']+' → '+x['location'],x['reason'],'review',fold('Dependencies and follow-up checks',trace)))
        flow=card('Where will the rules live?', '<p>Sharing a definition does not apply the rule to other subscriptions. Shared changes require owner approval. Follow-up changes are separate from the move.</p>'+limited(cards))+flow
    if uncompiled:flow+='<p class="journey-warning">'+str(len(uncompiled))+' policy changes still need a plan. See the policy details.</p>'
    flow+=fold('Policy coverage and version details',policy_detail)+fold('Access, identities and approvals',body)
    out+=stage(2,'In what order are changes planned?',('The plan proposes '+str(len(prep))+' preparation changes. Numbers follow the saved plan. Arrows show order. “Requires” identifies a dependency.' if prep else 'Review coverage before changing the parent.'),flow)
    body='<div class="journey-route"><div><strong>'+e(source)+'</strong><small>Current parent</small></div><div class="arrow">→</div><div class="planned"><strong>'+e(target)+'</strong><small>Proposed parent</small></div></div><p>Change the parent of '+e(sub)+'. The subscription and its resources are not relocated to another region or recreated.</p>'
    if move:body+=('<p class="quiet">'+'All preparation dependencies must succeed before the parent changes.</p>'+fold('Exact move operation',op_table(move)))
    else:body+='<p class="journey-warning">No move operation compiled.</p>'
    body+='<p class="journey-warning">'+('Ready for offline rehearsal only. Global approval and live preflight are still required.' if ready else 'Do not move: unresolved checks or decisions remain. The candidate plan is not executable.')+'</p>'
    out+=stage(3,'Move the subscription','Only after the preparation and safety gate have passed.',body)
    body='<ul class="checklist"><li>Confirm the new parent and that required policy and role assignments are present.</li><li>Verify actual permissions, policy compliance and workload health.</li><li>Align Terraform/GitOps with the new hierarchy before resuming automation.</li></ul>'
    if post:body+=card('Candidate post-move operations',limited([row('After move',o['object'],o['action']+' at '+o['scope']+'.','create',fold('Exact operation',op_table([o]))) for o in post]))
    out+=stage(4,'Verify the result','Compare the actual Azure state with the expected plan. Live checks are not performed by this read-only release.',body)
    cleanup=s.get('source_cleanup',{})
    if cleanup:
        body=''
        for group in cleanup['groups']:
            keep=group['status']=='KEEP'
            why=' '.join(group['reasons']) if keep else 'No other visible children would remain after the previous step. Verify the group is empty before retiring its assignments and deleting the group.'
            rows=[(x['kind'],x['name'],x['id'],x['replacement'] or 'Verify separately',x['action']) for x in group['items']]
            detail=fold('Review '+str(len(rows))+' observed items',table(['Type','Original','Source ID','Replacement or coverage','Review'],rows)) if rows else ''
            body+=row('Keep' if keep else 'Review after verification',group['name'],why,'keep' if keep else 'review',detail)
        if cleanup['groups']:
            body+=fold('Required checks before any removal','<ol>'+''.join('<li>'+e(x)+'</li>' for x in cleanup['gates'])+'</ol>')
        out+=stage(5,'Source cleanup',cleanup['note'],body)
    exceptions=[x for x in changes if x['action'] in ('ACCEPT_LOSS','NOT_APPLICABLE')]
    if exceptions:out+=card('Exceptions to preservation',limited([row('Exception',x['name'],x['reason'],'review') for x in exceptions]))
    out+='</div>'+fold('View all '+str(len(ops))+' exact candidate operations in execution order',op_table(ops))
    return out
