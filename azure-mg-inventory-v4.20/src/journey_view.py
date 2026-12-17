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

def fold(title, body):
    return '<details><summary>'+e(title)+'</summary>'+body+'</details>'

def row(tag,title,desc,kind='keep',detail=''):
    return '<div class="journey-action"><div class="action-title"><span class="tag '+e(kind)+'">'+e(tag)+'</span>'+e(title)+'</div><p>'+e(desc)+'</p>'+detail+'</div>'

# Labels describe the actual request, independently of its business purpose.
KINDS = {
    'create-policyDefinitions': ('Policy definition', 'Create'),
    'create-policySetDefinitions': ('Initiative', 'Create'),
    'create-policy-definition-version': ('Policy version', 'Publish'),
    'create-initiative-version': ('Initiative version', 'Publish'),
    'create-policy-assignment': ('Policy assignment', 'Assign'),
    'create-role-definition': ('Custom role', 'Create'),
    'extend-role-assignable-scopes': ('Custom role', 'Extend scope'),
    'create-role-assignment': ('Role assignment', 'Grant'),
    'retire-role-assignment': ('Role assignment', 'Retire'),
    'create-exemption': ('Policy exemption', 'Restore'),
    'move-subscription': ('Subscription', 'Move'),
}
TYPES = {'policies':'Policy assignment','roles':'Role assignment','exemptions':'Policy exemption'}
HEADERS = ['Resource type','Name','Operation','Source','Destination']
LAYOUT = """<style>
.operator .sequence{display:grid;grid-template-columns:minmax(0,1fr);gap:12px;margin-bottom:24px}
.operator .migration-operation{display:block;width:100%;box-sizing:border-box;border:1px solid #cbd9e7;border-left:4px solid #39769c;border-radius:9px;padding:14px;background:white;overflow-wrap:break-word;min-width:0;scroll-margin-top:135px}
.operator .migration-operation.move{border-left-color:#008276;background:#effaf7}
.operator .migration-facts{display:grid;grid-template-columns:minmax(0,1.1fr) minmax(0,1.75fr) minmax(0,1fr) minmax(0,1.45fr) minmax(0,1.45fr);gap:12px;font-size:14px}
.operator .migration-facts > div{min-width:0;overflow-wrap:anywhere}.operator .migration-facts b{display:block;font-size:11px;letter-spacing:.06em;text-transform:uppercase;color:#48637c;margin:0 0 4px}
.operator .migration-operation p{font-size:14px;margin:9px 0 0;color:#334f68}
.operator .migration-operation summary{font-size:13px;color:#245894}
.operator .migration-operation details{margin:8px 0 0;padding:0;border:0}
.operator .migration-operation a{color:#155886}
.operator .migration-operation:target{outline:3px solid #37aab9}
@media(max-width:840px){.operator .migration-facts{grid-template-columns:repeat(2,minmax(0,1fr))}.operator .migration-facts div:nth-child(2){grid-column:1/-1;grid-row:1}}
@media(max-width:480px){.operator .migration-facts{grid-template-columns:minmax(0,1fr)}.operator .migration-facts div:nth-child(2){grid-column:auto;grid-row:auto}}
</style>"""


def key(v):
    return str(v or '').rstrip('/').lower()


def owner(rid):
    return key(rid).split('/providers/microsoft.authorization/')[0]


def steps(s):
    import uuid
    from collections import defaultdict
    from .inventory import prop
    from .conflicts import expand
    from .identity_access import REMEDIATION, PASSIVE
    bundle,plan=s.get('_report_context',({},{}))
    raw={o['id']:o for o in plan.get('operations',[])}
    ops=s['operations']
    index={o['id']:o for o in ops}
    names={key(n['id']):n.get('name') for n in bundle.get('topology') or []}
    h=s['hierarchy']
    for side in ('source','target'):
        names.update(zip(map(key,h.get(side+'_ids',[])),h.get(side+'_path',[])))
    sub='/subscriptions/'+key(s['subscription'])
    names[sub]=s['subscription_name']

    def scope(r):
        base=owner(r)
        if base.startswith(sub+'/'):
            return 'Subscription · '+names[sub]+' / '+r[len(sub)+1:len(base)]
        if not base:return 'Azure built-in' if key(r).startswith('/providers/microsoft.authorization/policy') else 'Scope unavailable'
        prefix='MG · ' if '/managementgroups/' in base else 'Subscription · ' if base.startswith('/subscriptions/') else ''
        return prefix+(names.get(base) or base.split('/')[-1])

    origins=defaultdict(list)
    def link(old,new):
        if not isinstance(new,str) or not old or key(new) in ('','/'):return
        if key(old) not in map(key,origins[key(new)]):origins[key(new)].append(old)
    for field in ('source_replacements','replacement_assignments','role_remaps'):
        for old,new in plan.get(field,{}).items():link(old,new)
    for j in s.get('journey',[]):link(j['object_id'],j.get('replacement_id'))
    for role in bundle.get('roles',[]):
        # Same deterministic identifier as compiler.py for cloned custom roles.
        guid=uuid.uuid5(uuid.NAMESPACE_URL,key(role['id'])+'|'+('/subscriptions/'+s['subscription']))
        link(role['id'],sub+'/providers/Microsoft.Authorization/roleDefinitions/'+str(guid))
    placement={key(x['replacement']):x for x in s.get('definition_placement',[])}
    for x in placement.values():link(x['source'],x['replacement'])
    definitions={key(x['id']):x for x in bundle.get('definitions',[]) or []}
    role_defs={key(x['id']).rsplit('/',1)[-1]:x for x in bundle.get('roles',[]) or []}
    observed={}
    for parts in bundle.get('analysis',{}).get('delta',{}).values():
        for part in ('retained','lost','gained'):
            for r in parts.get(part,[]):
                if r.get('id'):observed[key(r['id'])]=r
    for scan in bundle.get('analysis',{}).get('cleanup_inventory',{}).values():
        for r in scan.get('rows',[]):
            if r.get('id'):observed.setdefault(key(r['id']),r)
    policy_principals={}
    for i in bundle.get('identities',[]) or []:
        aid=i.get('assignmentId')
        pid=(i.get('identity') or {}).get('principalId')
        if aid and pid:
            policy_principals[key(pid)]=aid
        for r in i.get('observedRoleAssignments',[]) or []:
            if r.get('id'):observed.setdefault(key(r['id']),r)
    labels={key(x['id']):prop(x,'displayName') or prop(x,'roleName') or x['id'].split('/')[-1]
            for x in (bundle.get('definitions') or [])+(bundle.get('roles') or [])}
    labels.update({rid:prop(r,'displayName') or r.get('name') or rid.rsplit('/',1)[-1]
                   for rid,r in observed.items() if '/policyassignments/' in rid})
    labels.update({key(j['object_id']):j['name'] for j in s.get('journey',[])})
    labels.update({key(o['resource_id']):o['object'] for o in ops})
    def principal_label(pid,kind=None,friendly=None):
        aid=policy_principals.get(key(pid))
        if aid:
            return 'Managed identity of '+labels.get(key(aid),aid.rsplit('/',1)[-1])
        return (kind or 'Principal')+' · '+str(friendly or pid or 'ID unavailable')

    users=defaultdict(list)
    for o in ops:
        if o['kind']!='move-subscription':
            for dep in o['depends_on']:users[dep].append(o['id'])
    seen=set()
    phase=None
    explained=set()
    out=''
    for o in ops:
        k=o['kind']
        oid=o['id']
        rid=o['resource_id']
        request=raw.get(oid,{})
        body=request.get('body') or {}
        props=body.get('properties',{})
        kind,verb=KINDS.get(k,(k,o['action']))
        name=o['object']
        base=key(rid).split('/versions/')[0]
        old=origins[key(rid)] or origins[base]
        place=placement.get(base,{})
        src=', '.join(dict.fromkeys(scope(x) for x in old)) or 'Origin absent from snapshot'
        dest=scope(rid)
        note=[]
        evidence=[]
        field_labels=list(HEADERS)
        field_labels[0]=oid+' · Resource type'
        if o['phase']!=phase:
            phase=o['phase']
            title={'prepare':'Before the move','move':'Change the parent group','post-move':'After the move'}.get(phase,phase)
            out+='<h4>'+e(title)+'</h4>'
        if k=='create-role-definition' and old:
            name=labels.get(key(old[0]),old[0].split('/')[-1])+' → '+name
        if k=='move-subscription':
            name=names[sub]
            src='MG · '+((h['source_path'] or [s['source']])[-1])
            dest='MG · '+((h['target_path'] or [s['target']])[-1])
            note.append('Only the parent of '+name+' changes. Its resources stay in their current regions.')
            if s['status']!='READY_FOR_DRY_RUN':note.append('On hold pending the findings in section 04.')
        elif k=='extend-role-assignable-scopes':
            src=scope(rid)
            dest=scope(sub)
            note.append('Keep '+name+' at '+src+'. Add '+names[sub]+' to its assignable scopes. This grants nobody access.')
            evidence.append(('Current scopes',', '.join((o.get('scope_extension') or {}).get('before_scopes',[]))))
        elif k=='retire-role-assignment':
            original=request.get('rollback',{}).get('body',{}).get('properties',{})
            name=labels.get(key(original.get('roleDefinitionId')),next((index[d]['object'] for d in o['depends_on'] if d in index),name))
            src=scope(rid)
            dest='Removed from '+src
            note.append('Verify replacement access for '+str(original.get('principalId') or 'the original recipient')+' before removal.')
        elif k=='create-role-assignment':
            field_labels[3:] = ['Original grant scope','New grant scope']
            binding=o.get('principal_binding')
            grants=[x for x in old if '/roleassignments/' in key(x)]
            originals=[(x,observed.get(key(x),{})) for x in grants]
            # Use assignment scopes, never the scope of the identity or role definition.
            src=', '.join(dict.fromkeys(scope(prop(r,'scope') or x) for x,r in originals))
            new_access=o.get('identity_choice') in (GRANT,PROPOSE)
            if not src:src='No observed grant' if new_access else 'Original grant not recorded'
            old_recipients=[]
            for x,r in originals:
                pid=prop(r,'principalId')
                if pid:
                    old_recipients.append(principal_label(pid,prop(r,'principalType'),prop(r,'principalName')))
                    evidence.append(('Original grant principal ID',pid))
                evidence.append(('Original grant scope',prop(r,'scope') or owner(x)))
            if old_recipients:
                note.append('Previous recipient · '+', '.join(dict.fromkeys(old_recipients))+'.')
            if binding:
                verb='Grant to new identity' if new_access or not grants else 'Restore grant to new identity'
                binding_op=index.get(binding,{})
                recipient='New managed identity of '+binding_op.get('object',binding)+' ('+binding+')'
                note.append('New recipient · '+recipient+'. Azure returns its principal ID when '+binding+' runs.')
                evidence.append(('Recipient binding',binding+' → identity.principalId'))
            else:
                pid=props.get('principalId')
                known=next((r for _,r in originals if key(prop(r,'principalId'))==key(pid)),{})
                recipient=principal_label(pid,o.get('principal_type'),prop(known,'principalName'))
                verb='Restore grant' if grants else 'Grant'
                note.append('Recipient · '+recipient+'.')
                if pid:evidence.append(('Recipient principal ID',str(pid)))
            role_id=props.get('roleDefinitionId')
            if role_id:
                role=role_defs.get(key(role_id).rsplit('/',1)[-1],{})
                role_type=str(prop(role,'roleType') or (role.get('properties') or {}).get('type') or prop(role,'type') or '').lower()
                role_kind={'builtinrole':'built-in role','customrole':'custom role'}.get(role_type)
                if role_kind:
                    note.append('Uses '+role_kind+' '+name+'.')
                evidence.append(('Role definition ID',role_id))
                if prop(role,'assignableScopes') is not None:evidence.append(('Observed role assignable scopes',', '.join(prop(role,'assignableScopes') or [])))
            if grants:note.append('This operation leaves the original grant(s) in place.')
            if o.get('condition_retained'):note.append('Keep the existing access condition.')
            if new_access:note.append('Additional remediation rights require security approval.')
        elif k=='create-policy-assignment':
            field_labels[3:] = ['Original assignment scope','New assignment scope']
            ref=props.get('policyDefinitionId','')
            if ref:
                policy=labels.get(key(ref),ref.split('/')[-1])
                definition=definitions.get(key(ref),{})
                builtin=str(prop(definition,'policyType') or '').lower()=='builtin'
                initiative='/policysetdefinitions/' in key(ref)
                if builtin:
                    label='initiative' if initiative else 'policy'
                    verb=('Reassign' if old else 'Assign')+' built-in '+label
                    note.append('Reuse Azure built-in '+label+' '+policy+'; the definition already exists and is not recreated.')
                    if old:
                        if phase=='prepare':
                            note.append('Create a subscription assignment to preserve policy coverage when the original assignment no longer applies.')
                        else:
                            note.append('Create the replacement assignment to restore the previous policy coverage.')
                else:
                    if policy!=name:note.append('Applies '+policy+' to '+dest+'.')
                    if not o['depends_on']:note.append('Uses the existing definition at '+scope(ref)+'.')
                evidence.append(('Definition',ref))
            identity=body.get('identity') or {}
            identity_type=key(identity.get('type') or o.get('identity_type'))
            source_assignments=[observed[key(x)] for x in old
                                if '/policyassignments/' in key(x) and key(x) in observed]
            rules,unresolved=expand(source_assignments,bundle.get('definitions') or [])
            effects={r['effect'] for r in rules}
            effect_names={'deployifnotexists':'DeployIfNotExists','modify':'Modify'}
            remediation=', '.join(effect_names[x] for x in sorted(effects & REMEDIATION))
            if identity_type=='systemassigned':
                verb+=' + new system identity'
                if remediation:
                    note.append(remediation+' requires an identity to deploy or modify resources.')
                note.append('Azure creates a new system-assigned identity for this new assignment. A system-assigned identity belongs to one assignment and cannot be transferred.')
                if any(key((r.get('identity') or {}).get('type'))=='systemassigned' for r in source_assignments):
                    note.append('The original identity stays attached to the original assignment while that assignment exists.')
                note.append('The new principal ID is returned at creation; subsequent role grants target that principal.')
                for r in source_assignments:
                    pid=(r.get('identity') or {}).get('principalId')
                    if pid:evidence.append(('Original assignment identity principal ID',pid))
                for rule in rules:
                    if rule['effect'] in REMEDIATION:
                        evidence.append(('Identity required by',labels.get(key(rule['definition']),rule['definition'].rsplit('/',1)[-1])+' · '+effect_names[rule['effect']]))
            elif identity_type=='userassigned':
                note.append('Reuse existing user-assigned identity · '+', '.join(x.split('/')[-1] for x in identity.get('userAssignedIdentities',{}))+'. It is independent of the assignment; its principal ID does not change.')
                evidence.extend(('Reused identity ID',x) for x in identity.get('userAssignedIdentities',{}))
            elif effects and not unresolved and effects<=PASSIVE:
                note.append('No new managed identity: the resolved effects ('+', '.join(sorted(effects))+') do not require remediation by an assignment identity.')
            if o.get('selector'):note.append('Version selector · '+o['selector'])
        elif k=='create-exemption':
            ref=props.get('policyAssignmentId','')
            note.append('Exempts '+dest+' from '+labels.get(key(ref),ref.split('/')[-1])+'.')
            if props.get('expiresOn'):note.append('Expires '+props['expiresOn'])
        elif '/versions/' in key(rid):
            name=labels.get(base,name)+' · '+rid.split('/')[-1]
            evidence.append(('Version',rid.split('/')[-1]))
        elif place:
            verb={'SHARE':'Create shared definition','RELOCATE':'Stage a copy','DUPLICATE':'Copy'}.get(place['strategy'],verb)
            context=(place['strategy'],src,dest,place['reason'])
            if context not in explained:
                out+='<p><strong>'+e(src)+' → '+e(dest)+'</strong> · '+e(place['reason'])+'</p>'
                explained.add(context)
            evidence.append(('Placement rationale',place['reason']))
            if place['strategy']=='SHARE':
                remaining=place.get('consumers') or []
                note.append('Publish a copy at '+dest+'. This creates no assignment and keeps the original definition at '+src+'.')
                if remaining:
                    reference_scopes=list(dict.fromkeys(scope(c) for c in remaining))
                    scope_list=', '.join(reference_scopes[:3])
                    if len(reference_scopes)>3:scope_list+=' and '+str(len(reference_scopes)-3)+' more scopes'
                    note.append(str(len(remaining))+(' remaining reference at ' if len(remaining)==1 else ' remaining references at ')+scope_list+'. Existing assignments stay unchanged in this subscription plan.')
                    direct_reference_ids={key(c) for c,d in (bundle.get('analysis',{}).get('definition_consumers',{}).get('links') or [])
                                          if key(d)==key(place['source'])}
                    # Member policies can have transitive consumers through an initiative.
                    # Only propose replacing assignments that directly reference this definition.
                    direct_assignments=[c for c in remaining if '/policyassignments/' in key(c)
                                        and (k=='create-policySetDefinitions' or key(c) in direct_reference_ids
                                             or key(prop(observed.get(key(c),{}),'policyDefinitionId'))==key(place['source']))]
                    if direct_assignments:
                        note.append('After the move — proposed consolidation (not included in this execution plan): replace the following assignment(s) at their existing scopes to reference '+name+' at '+dest+'.')
                        for c in direct_assignments:
                            assignment_name=labels.get(key(c),c.rsplit('/',1)[-1])
                            evidence.append(('Proposed replacement assignment',assignment_name+' · '+scope(c)+' → '+name+' at '+dest+' · Original ID: '+c))
                        previews=[labels.get(key(c),c.rsplit('/',1)[-1])+' at '+scope(c) for c in direct_assignments[:2]]
                        note.append('; '.join(previews)+(' and '+str(len(direct_assignments)-2)+' more' if len(direct_assignments)>2 else '')+'.')
                        note.append('Keep the same audience, parameters, versions and exemptions. Verify identity permissions and coverage before retiring the old assignment; descendants keep inheriting from their existing scope.')
                    elif k=='create-policySetDefinitions' or not any('/policysetdefinitions/' in key(c) for c in remaining):
                        note.append('To retire the original later, confirm its direct references and verify coverage before switching them.')
                else:
                    note.append('Review remaining references before any source cleanup.')
            if place.get('target_candidate'):note.append('Optional after verification · publish at '+scope(place['target_candidate'])+'.')
            evidence.extend(('Remaining assignment' if '/policyassignments/' in key(c) else 'Remaining initiative',
                             labels.get(key(c),c.rsplit('/',1)[-1])+' · '+scope(c)+' · '+c)
                            for c in place.get('consumers',[]))
            evidence.extend(('Check',c) for c in place.get('checks',[]))
        if k=='create-policySetDefinitions':
            members=props.get('policyDefinitions') or []
            if members:note.append('Groups '+str(len(members))+' rules in '+name+'.')
        if o.get('version') and '/versions/' not in key(rid):note.append('Version · '+str(o['version']))
        if users[oid]:
            consumers=[d+' ('+index[d]['object']+')' for d in users[oid]]
            note.append('Needed by '+', '.join(consumers[:2])+(' and '+str(len(consumers)-2)+' more' if len(consumers)>2 else '')+'.')
            if len(consumers)>2:evidence.extend(('Used by',v) for v in consumers)
        facts=[kind,name,verb,src,dest]
        out+='<article id="step-'+e(oid)+'" class="migration-operation '+e(phase)+'"><div class="migration-facts">'
        out+=''.join('<div><b>'+e(label)+'</b>'+e(value)+'</div>' for label,value in zip(field_labels,facts))+'</div>'
        if note:out+='<p>'+e(' '.join(note))+'</p>'
        deps=o['depends_on']
        if deps:
            links=', '.join('<a href="#step-'+e(d)+'">'+e(d)+'</a>' if d in seen else e(d)+' (missing or out of order)' for d in deps)
            out+=('<p>Requires '+links+'</p>' if len(deps)<=5 else fold('Requires '+str(len(deps))+' operations',links))
        evidence=[('Original ID',x) for x in old]+[('Request target',rid)]+evidence
        out+=fold('Azure identifiers and checks',table(['Field','Value'],evidence))+'</article>'
        seen.add(oid)
    return out


def render_journey(s):
    sub=s['subscription_name']
    ops=s['operations']
    out=CSS+LAYOUT+'<h3>03 / Proposed operations for '+e(sub)+'</h3>'
    changes=s.get('journey',[])
    covered={key(x['replacement_id']) for x in changes if x['action']=='REUSE'}
    unchanged=[]
    pending=[]
    mapped={key(k) for k in s.get('_report_context',({},{}))[1].get('source_replacements',{})}
    for x in changes:
        act=x['action']
        kind=TYPES.get(x['kind'],x['kind'])
        src=x['scope'].replace('Migrating subscription',sub,1)
        if act=='INHERIT' and key(x['object_id']) in covered:continue
        if act in ('KEEP','REUSE','INHERIT'):
            dest=(x.get('replacement_scope') or 'Scope not recorded') if act=='REUSE' else src
            if act=='INHERIT':dest='Applies to '+sub
            unchanged.append((kind,x['name'],act.title(),src,dest))
        elif act in ('ACCEPT_LOSS','NOT_APPLICABLE'):
            out+=row(act.replace('_',' ').title(),kind+' · '+x['name']+' · '+src,x['reason'],'review')
        elif act in ('RECREATE','REMAP','REPLACE') and not x.get('operation'):
            if key(x['object_id']) not in mapped:
                pending.append((kind,x['name'],act.title(),src,x.get('replacement_scope') or 'Unresolved'))
    for x in s.get('definition_placement',[]):
        if x['strategy']=='REUSE':
            unchanged.append(('Initiative' if '/policysetdefinitions/' in key(x['source']) else 'Policy definition',x['name'],'Reuse',owner(x['source']).split('/')[-1],x['location']))
    if unchanged:out+=fold('Already covered or inherited · '+str(len(unchanged))+' entries without a write',table(HEADERS,unchanged))
    if pending:out+='<p class="journey-warning">No linked operation for these proposals</p>'+table(HEADERS,pending)
    counts=Counter(o['phase'] for o in ops)
    out+='<p>'+e(' → '.join(str(counts[k])+' '+v for k,v in [('prepare','before the move'),('move','parent change'),('post-move','after the move')] if counts[k]))+'</p>'
    out+='<div class="sequence">'+steps(s)+'</div>'
    if not any(o['kind']=='move-subscription' for o in ops):
        out+='<p class="journey-warning">The plan contains no parent change for '+e(sub)+' to '+e(s['target'])+'.</p>'
    return out


def cleanup_view(s):
    cleanup=s.get('source_cleanup',{})
    groups=cleanup.get('groups',[])
    if not groups:return ''
    out='<h3>05 / Source cleanup after verification</h3>'
    for g in groups:
        keep=g['status']!='REVIEW_AFTER_MOVE'
        why=' '.join(g['reasons']) or ('Recheck the child inventory for '+g['name']+'.' if keep else
            'No remaining child observed for '+g['name']+'. Confirm it is empty and check all references before requesting removal.')
        rows=[(x['kind'],x['name'],x['action'],g['name'],x['replacement'] or 'No replacement recorded') for x in g['items']]
        detail=fold('Source inventory · '+str(len(rows)),table(HEADERS,rows)) if rows else ''
        out+=row('Keep' if keep else 'Review removal', 'Management group · '+g['name'],why,'keep' if keep else 'review',detail)
    if any(g['status']=='REVIEW_AFTER_MOVE' for g in groups):
        out+=fold('Removal checks · no group deletion scheduled','<ol>'+''.join('<li>'+e(x)+'</li>' for x in cleanup['gates'])+'</ol>')
    return out
