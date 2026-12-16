"""Read-only presentation of the observed hierarchy and endpoint inventories.

Counts are distinct assignment IDs, not an effective-policy/access evaluation.
The target column is the natural inheritance projection, *before* replacement
writes. Definitions count observed catalog references, never the entire catalog.
"""
from collections import Counter, defaultdict
from .focused import MG, norm, within, role_reference_key
from .inventory import prop
from .report import e, table

KINDS = ('policies', 'roles', 'exemptions')
FIELDS = ('policies', 'roles', 'exemptions', 'identities')
AUTH = '/providers/microsoft.authorization/'

CSS = '''<style>
.operator .paths{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px;margin:12px 0}.operator .path-card{border:1px solid #dce3ec;border-radius:8px;padding:12px;min-width:0}.operator .path-card.destination{border:1px dashed #527dab;background:#f7fbff}.operator .path-card p{margin:0}.operator .path-line{line-height:1.75;font-size:13px;overflow-wrap:anywhere}.operator .path-line span{color:#5d7189}.operator .path-card strong{color:#233b56}.operator .hierarchy-figure{margin:14px 0 7px;border:1px solid #e0e6ee;border-radius:10px;padding:8px 10px;background:#fbfcfe}.operator .hierarchy-scroll{overflow:auto}.operator .hierarchy-svg{display:block;width:100%;height:auto;max-width:690px;min-width:490px;margin:auto}.operator .hierarchy-legend{display:flex;flex-wrap:wrap;gap:14px;justify-content:center;align-items:center;font-size:12px;color:#52657b;margin:4px 0 6px}.operator .legend-line{display:inline-block;width:25px;border-top:2px solid #8494a9;vertical-align:middle;margin-right:5px}.operator .legend-line.planned{border-top:2px dashed #2563eb}.operator .inventory-intro{max-width:850px}.operator .inventory-metrics{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px;margin:14px 0}.operator .inventory-metric{border:1px solid #dce3ec;border-radius:8px;padding:12px;min-width:0}.operator .inventory-metric h4{font-size:13px;margin:0 0 8px;min-height:32px}.operator .inventory-numbers{display:flex;gap:10px;justify-content:space-between;align-items:center}.operator .inventory-numbers b{font-size:24px;line-height:1.2;font-variant-numeric:tabular-nums;display:block}.operator .inventory-numbers small{font-size:11px;color:#52657b}.operator .inventory-numbers .arrow{color:#8b9bb1;font-size:15px}.operator .inventory-metric .subnote{font-size:11px;color:#52657b;margin:8px 0 0}.operator .scope-table{font-size:13px;min-width:680px;margin:7px 0}.operator .scope-table th,.operator .scope-table td{padding:9px 7px}.operator .scope-table th{background:#f1f5f9}.operator .scope-table thead th{text-align:center}.operator .scope-table thead th:first-child{text-align:left}.operator .scope-table td:not(:first-child){text-align:center;font-variant-numeric:tabular-nums}.operator .scope-table .target-col{border-left:1px solid #dce3ec}.operator .scope-table .scope-label{font-weight:600;overflow-wrap:anywhere}.operator .scope-table .scope-meta{display:block;font-size:11px;color:#64748b;font-weight:400;margin-top:3px}.operator .scope-table .na{color:#8494a9}.operator .scope-table tr.total td{font-weight:700;background:#f1f5f9}.operator .scope-table .small-sub{font-size:10px;color:#52657b;display:block;white-space:nowrap}.operator .scope-table .source-row td:first-child{border-left:3px solid #b7791f}.operator .scope-table .target-row td:first-child{border-left:3px dashed #2563eb}.operator .inventory-subheading{font-size:16px;margin:20px 0 5px}.operator .workload-band{display:flex;flex-wrap:wrap;gap:14px 24px;padding:10px 12px;border:1px solid #dce3ec;border-radius:8px;margin:12px 0}.operator .workload-band span{font-size:13px;color:#52657b}.operator .workload-band strong{color:#213247}.operator .inventory-fold{border-top:1px solid #dce3ec;padding-top:8px}.operator .inventory-fold table{font-size:13px}.operator .inventory-fold th{background:#f1f5f9}
@media(max-width:720px){.operator .paths{grid-template-columns:1fr}.operator .inventory-metrics{grid-template-columns:repeat(2,minmax(0,1fr))}.operator .hierarchy-figure{padding:6px}.operator .inventory-metric h4{min-height:0}.operator .inventory-numbers b{font-size:21px}}
</style>'''


def name_for(node, fallback):
    return node.get('name') or node.get('displayName') or fallback


def build_hierarchy(bundle):
    a = bundle['analysis']; sub = norm('/subscriptions/' + a['subscription'])
    nodes = {norm(n['id']): n for n in bundle.get('topology') or [] if n.get('id')}
    source, target = norm(MG + a['source']), norm(MG + a['target'])
    def chain(endpoint):
        keys=[]; seen=set(); k=endpoint
        while k in nodes and k not in seen:
            seen.add(k); keys.append(k); k=norm(nodes[k].get('parent'))
        return list(reversed(keys))
    src, dst = chain(source), chain(target)
    common=set(src)&set(dst); focus=set(src+dst)
    member = sub in nodes and norm(nodes[sub].get('parent')) == source
    # Display only evidenced real edges. The ghost is a proposed association,
    # never inserted into topology.json or the planner's state.
    if sub in nodes: focus.add(sub)
    context=[]
    for k in (source, target):
        if k not in nodes: continue
        children=[n for i,n in nodes.items() if norm(n.get('parent')) == k and i not in focus]
        if children:
            context.append({'parent':name_for(nodes[k], k), 'subscriptions':sum(norm(n['id']).startswith('/subscriptions/') for n in children), 'management_groups':sum(norm(n['id']).startswith(norm(MG)+'/') for n in children)})
    real=[]
    for k in src+dst+([sub] if sub in focus else []):
        if any(n['id']==k for n in real):continue
        n=nodes[k]; parent=norm(n.get('parent'))
        real.append(dict(id=k,parent=parent if parent in focus else None,name=name_for(n,k),kind='current' if k==sub else 'source' if k==source else 'target' if k==target else 'shared' if k in common else 'ancestor'))
    if target in nodes and member:
        real.append(dict(id='future-subscription',parent=target,name=name_for(nodes[sub],a['subscription']),kind='planned'))
    root=norm(MG+bundle['metadata']['tenant_id'])
    return dict(source_ids=src,target_ids=dst,source_path=[name_for(nodes[k],k) for k in src],target_path=[name_for(nodes[k],k) for k in dst],common_ancestor=next((name_for(nodes[k],k) for k in reversed(src) if k in common),'Not established'),shared_path=[name_for(nodes[k],k) for k in src if k in common],visible_nodes=len(nodes),focus_nodes=real,context=context,source_reaches_root=bool(src and src[0]==root),target_reaches_root=bool(dst and dst[0]==root),membership_observed=member,subscription_name=name_for(nodes.get(sub,{}),a['subscription']))


def scope_of(row,kind):
    value=prop(row,'scope')
    if value: return norm(value)
    rid=norm(row.get('id'))
    suffix={'policies':'policyassignments/','roles':'roleassignments/','exemptions':'policyexemptions/'}[kind]
    marker=AUTH+suffix
    return (rid.rsplit(marker,1)[0] or '/') if marker in rid else 'unknown-scope'


def definition_key(value):
    # Versioned references share a base definition ID in this presentation.
    v=norm(value)
    return v.split('/versions/',1)[0] if '/versions/' in v else v


def assignment_counts(rows):
    pp=rows['policies']
    return {'policies':None if pp is None else len(pp), 'initiatives':None if pp is None else sum('/policysetdefinitions/' in norm(prop(p,'policyDefinitionId')) for p in pp), 'roles':None if rows['roles'] is None else len(rows['roles']), 'exemptions':None if rows['exemptions'] is None else len(rows['exemptions']), 'identities':None if pp is None else sum(bool((p.get('identity') or {}).get('type')) and str(p['identity']['type']).lower()!='none' for p in pp)}


def build_inventory(bundle,result,hierarchy,compliance=None):
    a=bundle['analysis'];d=a['delta'];sub=norm('/subscriptions/'+a['subscription']);nodes={norm(n['id']):n for n in bundle.get('topology') or [] if n.get('id')}
    def label(scope):
        if scope in nodes:return name_for(nodes[scope],scope)
        if scope=='/':return 'Tenant-wide ARM root (/)'
        if scope==sub:return hierarchy['subscription_name']
        if scope=='unknown-scope':return 'Scope not established'
        if scope.startswith(norm(MG)+'/'):return scope.rsplit('/',1)[-1]+' (not in visible tree)'
        if scope.startswith(sub+'/resourcegroups/'):return scope[len(sub+'/resourcegroups/'):]
        if scope.startswith(sub+'/'):return scope[len(sub)+1:]
        return scope
    states={}
    for side,part in [('source','lost'),('target','gained')]:
        states[side]={k:list({norm(x['id']):x for x in d[k]['retained']+d[k][part] if x.get('id')}.values()) if d[k].get('status')=='observed-projection' else None for k in KINDS}
    byscope={side:defaultdict(lambda:{k:[] for k in KINDS}) for side in states}
    def rows_at(side,scope):
        return {k:None if states[side][k] is None else byscope[side][scope][k] for k in KINDS}
    for side, rows in states.items():
        for k in KINDS:
            for r in rows[k] or []:byscope[side][scope_of(r,k)][k].append(r)
    sources=set(hierarchy['source_ids'])|{sub};targets=set(hierarchy['target_ids'])|{sub}
    all_scopes=set(byscope['source'])|set(byscope['target'])|sources|targets
    local_desc=sorted(k for k in all_scopes if k!=sub and within(k,sub))
    order=(['/'] if '/' in all_scopes else [])+list(dict.fromkeys(hierarchy['source_ids']+hierarchy['target_ids']))
    extras=sorted(all_scopes-set(order)-{sub}-set(local_desc))
    def scoped(scope,side):
        applicable=scope in (sources if side=='source' else targets) or scope in byscope[side] or (scope=='/' and scope in all_scopes) or within(scope,sub)
        return assignment_counts(rows_at(side,scope)) if applicable else None
    def level(scope):
        if scope==sub:return 'Subscription · direct'
        if scope=='/':return 'Tenant-wide scope · observed'
        if scope in sources and scope in targets:return 'Common ancestor'
        if scope in sources:return 'Source branch'
        if scope in targets:return 'Target branch'
        return 'Observed scope · verify path'
    scope_rows=[dict(scope=k,name=label(k),level=level(k),source=scoped(k,'source'),target=scoped(k,'target')) for k in order+extras+[sub]]
    descendant_rows=[dict(scope=k,name=label(k),level='Resource group' if k.startswith(sub+'/resourcegroups/') and k.count('/')==4 else 'Resource / child scope',source=scoped(k,'source'),target=scoped(k,'target')) for k in local_desc]
    if descendant_rows:
        def aggregate(side):
            return {f:None if any(r[side] is None or r[side][f] is None for r in descendant_rows) else sum(r[side][f] for r in descendant_rows) for f in (*FIELDS,'initiatives')}
        scope_rows.append(dict(scope='descendants',name='Resource groups & resources',level=f'{len(descendant_rows)} observed assignment scopes',source=aggregate('source'),target=aggregate('target')))
    total={side:assignment_counts(rows) for side,rows in states.items()}
    # Catalog dependency inventory. Different versions are not separate definitions.
    defs={definition_key(x['id']):x for x in bundle.get('definitions') or [] if x.get('id')}
    roles={role_reference_key(x['id']):x for x in bundle.get('roles') or [] if x.get('id')}
    definition_rows=defaultdict(lambda: {'source':{'definitions':set(),'initiatives':set(),'roles':set()},'target':{'definitions':set(),'initiatives':set(),'roles':set()}})
    unknown_refs={};reference_totals={}
    for side,rows in states.items():
        visited=set();role_refs=set();missing_policy=set();missing_role=set()
        stack=[definition_key(prop(r,'policyDefinitionId')) for r in rows['policies'] or [] if prop(r,'policyDefinitionId')]
        while stack:
            key=stack.pop()
            if key in visited:continue
            visited.add(key); obj=defs.get(key)
            if obj is None:missing_policy.add(key);continue
            category='initiatives' if '/policysetdefinitions/' in key else 'definitions'
            location='Azure built-in catalog' if str(prop(obj,'policyType','')).lower()=='builtin' else label(key.split(AUTH,1)[0] or '/') if AUTH in key else 'Definition scope not established'
            definition_rows[('Policy definition location',location)][side][category].add(key)
            for m in prop(obj,'policyDefinitions',[]) or []:
                if prop(m,'policyDefinitionId'):stack.append(definition_key(prop(m,'policyDefinitionId')))
        for r in rows['roles'] or []:
            key=role_reference_key(prop(r,'roleDefinitionId'))
            if not key:continue
            role_refs.add(key); obj=roles.get(key)
            if obj is None:missing_role.add(key);continue
            scopes=prop(obj,'assignableScopes',[]) or []
            location='Azure built-in roles' if str(prop(obj,'roleType','')).lower()=='builtinrole' else ', '.join(label(norm(k)) for k in sorted(set(scopes),key=norm)) if scopes else 'Assignable scope not established'
            definition_rows[('Role assignable scopes',location)][side]['roles'].add(key)
        unknown_refs[side]={'policy':len(missing_policy),'role':len(missing_role)}
        reference_totals[side]={'definitions':None if rows['policies'] is None else len([k for k in visited if k in defs and '/policysetdefinitions/' not in k]),'initiatives':None if rows['policies'] is None else len([k for k in visited if k in defs and '/policysetdefinitions/' in k]),'roles':None if rows['roles'] is None else len(role_refs-missing_role)}
    dep_rows=[]
    for (typ,place),sides in sorted(definition_rows.items()):
        cats=('roles',) if typ=='Role assignable scopes' else ('definitions','initiatives')
        dep_rows.append(dict(kind=typ,location=place,source={k:None if reference_totals['source'][k] is None else len(sides['source'][k]) for k in cats},target={k:None if reference_totals['target'][k] is None else len(sides['target'][k]) for k in cats}))
    # Names are an optional drilldown only; collapse repeated grants by role name.
    # Full principal IDs, conditions and member bodies remain in Evidence.
    names=[]
    for scope in order+extras+[sub]+local_desc:
        group=defaultdict(Counter)
        for side in ('source','target'):
            for k in KINDS:
                for row in byscope[side][scope][k]:
                    if k=='roles':
                        obj=roles.get(role_reference_key(prop(row,'roleDefinitionId')), {})
                        title=prop(obj,'roleName') or prop(row,'roleDefinitionName') or 'Unresolved role definition'
                        category='RBAC role'
                    else:
                        title=prop(row,'displayName') or row.get('name') or row['id'].rsplit('/',1)[-1]
                        category='Policy exemption' if k=='exemptions' else 'Initiative assignment' if '/policysetdefinitions/' in norm(prop(row,'policyDefinitionId')) else 'Policy assignment'
                    group[(category,title)][side]+=1
        if group:
            names.append({'scope':scope,'name':label(scope),'items':[{'category':c,'name':n,'source':None if states['source'][{'RBAC role':'roles','Policy exemption':'exemptions'}.get(c,'policies')] is None else v['source'],'target':None if states['target'][{'RBAC role':'roles','Policy exemption':'exemptions'}.get(c,'policies')] is None else v['target']} for (c,n),v in sorted(group.items())]})
    # One row per observed scope and one entry per assignment ID. The same
    # assignment is not counted twice simply because both paths inherit it.
    layer_rows=[]
    for scope in order+extras+[sub]+local_desc:
        location=level(scope)
        group=('local' if within(scope,sub) else 'shared' if location in ('Common ancestor','Tenant-wide scope · observed') else 'source' if location=='Source branch' else 'target' if location=='Target branch' else 'unverified')
        entries=[]; counts={}; incomplete=[]
        for kind in KINDS:
            left=rows_at('source',scope)[kind];right=rows_at('target',scope)[kind]
            applicable_left=scope in sources or within(scope,sub) or scope=='/' or bool(left)
            applicable_right=scope in targets or within(scope,sub) or scope=='/' or bool(right)
            incomplete_kind=(left is None and (applicable_left or group=='unverified')) or (right is None and (applicable_right or group=='unverified'))
            if incomplete_kind:incomplete.append(kind)
            l={norm(r['id']):r for r in left or []};r={norm(x['id']):x for x in right or []}
            counts[kind]=len(set(l)|set(r))
            for key in sorted(set(l)|set(r)):
                row=l.get(key) or r[key]; info=[]; members=[]
                presence=('Unverified comparison' if incomplete_kind or group=='unverified' else 'Stays applicable' if key in l and key in r else 'Stops being inherited / applicable' if key in l else 'Newly applicable')
                if kind=='roles':
                    obj=roles.get(role_reference_key(prop(row,'roleDefinitionId')), {})
                    title=prop(obj,'roleName') or prop(row,'roleDefinitionName') or 'Unresolved role definition'
                    typ='Role assignment'; principal=prop(row,'principalName') or prop(row,'principalType') or 'Principal not identified'
                    subtitle=str(principal)
                    info=[('Assigned to',prop(row,'principalName') or prop(row,'principalType') or 'Not reported'),('Principal ID',prop(row,'principalId') or 'Not reported'),('Role type',prop(obj,'roleType') or 'Not resolved'),('Role assignable scopes',', '.join(label(norm(x)) for x in prop(obj,'assignableScopes',[]) or []) or 'Not resolved'),('Condition',prop(row,'condition') or 'None reported')]
                elif kind=='policies':
                    ref=definition_key(prop(row,'policyDefinitionId')); obj=defs.get(ref,{})
                    title=prop(row,'displayName') or row.get('name') or key.rsplit('/',1)[-1]
                    initiative='/policysetdefinitions/' in ref; typ='Initiative' if initiative else 'Policy'
                    member_rows=prop(obj,'policyDefinitions',[]) or []
                    identity=(row.get('identity') or {}).get('type'); has_identity=bool(identity and str(identity).lower()!='none')
                    subtitle=('Initiative (group of policies)' if initiative else 'Policy')+(' · managed identity' if has_identity else '')
                    where='Azure built-in catalog' if str(prop(obj,'policyType','')).lower()=='builtin' else label(ref.split(AUTH,1)[0] or '/') if ref and AUTH in ref else 'Not resolved'
                    info=[('Definition',prop(obj,'displayName') or (ref.rsplit('/',1)[-1] if ref else 'Not resolved')),('Definition location',where),('Version selector',prop(row,'definitionVersion') or 'Not reported'),('Enforcement mode',prop(row,'enforcementMode') or 'Not reported'),('Excluded scopes',len(prop(row,'notScopes',[]) or [])),('Managed identity',identity if has_identity else 'None reported')]
                    for m in member_rows:
                        mid=definition_key(prop(m,'policyDefinitionId')); mo=defs.get(mid,{})
                        members.append(prop(mo,'displayName') or prop(m,'policyDefinitionReferenceId') or mid.rsplit('/',1)[-1] or 'Unresolved member')
                else:
                    title=prop(row,'displayName') or row.get('name') or key.rsplit('/',1)[-1];typ='Policy exemption';subtitle=prop(row,'exemptionCategory') or 'Exemption'
                    info=[('Category',subtitle),('Expires',prop(row,'expiresOn') or 'Not reported'),('Referenced assignment',prop(row,'policyAssignmentId') or 'Not reported')]
                entries.append(dict(id=key,kind=kind,type=typ,name=title,subtitle=subtitle,presence=presence,details=info,members=members))
        # Avoid an invented scope from the union of absent branches. All actual
        # hierarchy nodes are retained, even when no direct assignment is observed.
        layer_rows.append(dict(scope=scope,name=label(scope),group=group,counts=counts,incomplete=incomplete,items=sorted(entries,key=lambda x:(x['kind'],str(x['name']).casefold(),x['id']))))
    resources=bundle.get('resources'); types=Counter();rgs=set()
    if isinstance(resources,list):
        for r in resources:
            rid=norm(r.get('id'));typ=r.get('type') or 'Unknown type';types[typ]+=1
            if rid.startswith(sub+'/resourcegroups/'):rgs.add(rid.split('/')[4])
    comp=(compliance or {}).get('results',{}) if isinstance(compliance,dict) else {}
    return dict(layers=layer_rows,totals=total,scope_rows=scope_rows,descendant_rows=descendant_rows,names_by_scope=names,reference_totals=reference_totals,definition_rows=dep_rows,unknown_references=unknown_refs,workload={'resources':len(resources) if isinstance(resources,list) else None,'observed_resource_groups':len(rgs) if isinstance(resources,list) else None,'resource_types':len(types) if isinstance(resources,list) else None,'noncompliant_resources':comp.get('nonCompliantResources'),'noncompliant_policies':comp.get('nonCompliantPolicies')},candidate_after={k:len(result['expected'][v]) if v in result.get('expected',{}) and states['target'][k] is not None else None for k,v in [('policies','policy_assignment_ids'),('roles','role_assignment_ids'),('exemptions','exemption_ids')]})


def tree_svg(h):
    nodes={n['id']:n for n in h['focus_nodes']}; children=defaultdict(list)
    for n in nodes.values():children[n['parent']].append(n['id'])
    if not nodes:return '<p class="quiet">No verified hierarchy snapshot available. Check topology evidence.</p>'
    positions={};leaf=0;seen=set();maxdepth=0
    def place(k,depth):
        nonlocal leaf,maxdepth
        if k in seen:return
        seen.add(k);maxdepth=max(maxdepth,depth)
        for c in children[k]:place(c,depth+1)
        xs=[positions[c][0] for c in children[k] if c in positions]
        if xs:x=sum(xs)/len(xs)
        else:x=leaf*270+145;leaf+=1
        positions[k]=(x,depth*76+15)
    for r in children[None]:place(r,0)
    if len(positions)!=len(nodes):return '<p class="quiet">Hierarchy links are incomplete or cyclic; no diagram inferred. See topology evidence.</p>'
    width=max(570,leaf*270+20);offset=(width-(leaf*270+20))/2;height=maxdepth*76+78
    parts=[f'<svg class="hierarchy-svg" viewBox="0 0 {width} {height}" role="img" aria-label="Current hierarchy and proposed subscription attachment in dashed blue" xmlns="http://www.w3.org/2000/svg">']
    for n in nodes.values():
        if n['parent'] not in positions:continue
        x,y=positions[n['id']];px,py=positions[n['parent']];x+=offset;px+=offset;dash=' stroke-dasharray="5 5"' if n['kind']=='planned' else '';stroke='#2563eb' if n['kind']=='planned' else '#93a3b8';mid=(py+48+y)/2
        parts.append(f'<path d="M{px} {py+48} V{mid} H{x} V{y}" fill="none" stroke="{stroke}" stroke-width="1.7"{dash}/>')
        if n['kind']=='planned':parts.append(f'<path d="M{x-4} {y-5} L{x} {y} L{x+4} {y-5}" fill="none" stroke="#2563eb" stroke-width="1.5"/>')
    styles={'source':('#fff8eb','#b7791f','CURRENT MG'),'target':('#f0f6ff','#2563eb','TARGET MG'),'current':('#e9f1fb','#315f9d','CURRENT SUBSCRIPTION'),'planned':('#ffffff','#2563eb','PLANNED SUBSCRIPTION'),'shared':('#f0f3f8','#aebccc','COMMON ANCESTOR'),'ancestor':('#ffffff','#aebccc','MANAGEMENT GROUP')}
    for k,n in nodes.items():
        x,y=positions[k];x+=offset;fill,stroke,tag=styles[n['kind']];dash=' stroke-dasharray="5 4"' if n['kind']=='planned' else '';label=str(n['name']);label=label if len(label)<=30 else label[:27]+'...'
        parts.append(f'<g data-node-kind="{n["kind"]}"><title>{e(n["name"])}</title><rect x="{x-123}" y="{y}" width="246" height="48" rx="7" fill="{fill}" stroke="{stroke}" stroke-width="1.4"{dash}/><text x="{x}" y="{y+15}" text-anchor="middle" font-size="9.5" font-weight="600" fill="#52657b">{tag}</text><text x="{x}" y="{y+34}" text-anchor="middle" font-size="13" font-weight="600" fill="#213247">{e(label)}</text></g>')
    return ''.join(parts)+'</svg>'


def route_view(s):
    h=s['hierarchy'];sub=s['subscription_name'];out='<div class="route"><p class="eyebrow">01 / Source and destination</p><div class="paths">'
    shared=h['shared_path'];common_ids=set(h['source_ids'])&set(h['target_ids'])
    if shared:
        prefix='… › ' if not (h['source_reaches_root'] and h['target_reaches_root']) else ''
        out=out.replace('<div class="paths">','<div class="shared-path"><strong>Shared path</strong><br>'+e(prefix+' › '.join(shared))+'</div><div class="paths">')
    for side,klass in [('source',''),('target','destination')]:
        path=h[side+'_path'];ids=h[side+'_ids'];suffix=[name for key,name in zip(ids,path) if key not in common_ids] if shared else path
        full=h[side+'_reaches_root'];title='Source · current' if side=='source' else 'Destination · planned'
        trail=(' <span>›</span> '.join(e(x) for x in suffix) if suffix else ('Currently attached directly below the shared path' if side=='source' else 'Attach directly below the shared path') if shared else e(s[side]))
        out+='<div class="path-card '+klass+'"><p class="eyebrow">'+title+'</p><p class="path-line">'+('… <span>›</span> ' if not full and not shared else '')+trail+' <span>›</span> <strong>'+e(sub)+'</strong></p></div>'
    out+='</div><div class="hierarchy-figure"><div class="hierarchy-scroll">'+tree_svg(h)+'</div><div class="hierarchy-legend"><span><i class="legend-line"></i>Observed parent link</span><span><i class="legend-line planned"></i>Proposed target link</span></div></div>'
    out+='<p class="section-note">Common ancestor: <strong>'+e(h['common_ancestor'])+'</strong> · '+e(h['visible_nodes'])+' visible hierarchy nodes. The dotted subscription is the same subscription at its proposed future location, not a second subscription.</p>'
    if not h['source_reaches_root'] or not h['target_reaches_root']:out+='<p class="quiet">One or both paths start at the highest visible ancestor; the ellipsis marks missing ancestry.</p>'
    if not h['membership_observed']:out+='<p class="quiet">The observed topology does not establish direct source membership. No planned attachment is drawn.</p>'
    if h['context']:out+='<p class="quiet">Other visible direct children (not migrated): '+e('; '.join(f"{x['parent']}: {x['subscriptions']} subscription(s), {x['management_groups']} management group(s)" for x in h['context']))+'.</p>'
    out+='<details><summary>Scope identifiers</summary>'+table(['Item','ID'],[('Source MG',s['source']),('Target MG',s['target']),('Subscription',s['subscription'])])+'</details><button class="jump" type="button" data-jump-tab="Topology">Explore full visible hierarchy</button></div>'
    return out


def fmt(v):return 'Unknown' if v is None else str(v)


def scope_table(rows,total=None):
    header='<div class="scroll"><table class="scope-table"><thead><tr><th rowspan="2">Assignment scope</th><th colspan="4">Current · source</th><th class="target-col" colspan="4">Destination · before changes</th></tr><tr>'
    for side in ('source','target'):
        for i,k in enumerate(('Policies','RBAC','Exempt.','Identity')):header+='<th'+(' class="target-col"' if side=='target' and i==0 else '')+'>'+k+'</th>'
    out=header+'</tr></thead><tbody>'
    for r in rows+([{'name':'Total visible assignments','level':'','source':total['source'],'target':total['target'],'total':True}] if total else []):
        cls='total' if r.get('total') else 'source-row' if r['level']=='Source branch' else 'target-row' if r['level']=='Target branch' else ''
        out+='<tr class="'+cls+'"><td><span class="scope-label">'+e(r['name'])+'</span><span class="scope-meta">'+e(r['level'])+'</span></td>'
        for side in ('source','target'):
            for i,k in enumerate(FIELDS):
                c=r[side];classes=('target-col ' if side=='target' and i==0 else '')+('na' if c is None else '');out+='<td class="'+classes+'">'+('&#8212;' if c is None else e(fmt(c[k])))
                if k=='policies' and c is not None and c['initiatives']:out+='<span class="small-sub">'+e(c['initiatives'])+' init.</span>'
                out+='</td>'
        out+='</tr>'
    return out+'</tbody></table></div>'


def inventory_view(s):
    from .layer_view import render_inventory
    return render_inventory(s)
