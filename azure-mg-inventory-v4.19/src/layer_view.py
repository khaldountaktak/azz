"""Operator-facing inventory: one scope, one observed assignment, progressive disclosure.
No collection or planning logic is performed here.
"""
from collections import defaultdict
from .report import e, table

CSS='''<style>
.operator .layer-intro{max-width:780px}.operator .layer-zone{margin:18px 0}.operator .layer-zone>h4{font-size:15px;margin:0 0 3px}.operator .layer-zone>p{margin:0 0 10px}.operator .layer-branches{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px;align-items:start}.operator .layer-branch{min-width:0;border-top:3px solid #b7791f;padding-top:10px}.operator .layer-branch.target{border-color:#2563eb;border-top-style:dashed}.operator .layer-common{border-left:3px solid #8798ad;padding-left:13px}.operator .layer-local{border-left:3px solid #315f9d;padding-left:13px}.operator .layer-node{border:1px solid #dce3ec;border-radius:8px;background:#fff;margin:7px 0;overflow:hidden}.operator .layer-node>summary{padding:10px 12px;color:#213247;list-style-position:inside;overflow-wrap:anywhere}.operator .layer-node>summary:hover{background:#f5f8fc}.operator .layer-node .layer-name{font-size:14px;font-weight:650}.operator .layer-node .layer-counts{display:block;font-size:12px;color:#52657b;font-weight:400;margin:4px 0 0 17px}.operator .layer-body{padding:0 12px 9px 16px}.operator .layer-cat{border-top:1px solid #e6ebf0;margin:6px 0}.operator .layer-cat>summary{font-size:13px;padding:8px 0}.operator .layer-item{margin:0;border-top:1px solid #edf0f4}.operator .layer-item>summary{font-size:13px;font-weight:500;line-height:1.55;padding:7px 0;color:#213247;overflow-wrap:anywhere}.operator .layer-item small{display:block;color:#52657b;font-size:11px;margin-left:17px}.operator .layer-item-body{padding-left:17px}.operator .layer-item-body table{font-size:12px;margin:4px 0}.operator .layer-item-body td,.operator .layer-item-body th{padding:6px}.operator .layer-item-body td:first-child{width:37%;color:#52657b}.operator .layer-child{margin-left:12px;border-left:1px solid #dce3ec;padding-left:9px}.operator .layer-child>summary{font-size:13px}.operator .layer-note{font-size:12px;color:#52657b}.operator .inventory-glossary{border-top:1px solid #dce3ec;padding-top:8px;margin-top:14px}.operator .layer-item-body ul{max-height:260px;overflow:auto;padding-left:20px;font-size:12px}.operator .layer-delta{font-size:13px;border-left:3px solid #94a3b8;padding:8px 12px;background:#f5f8fc;margin:12px 0}.operator .layer-delta p{margin:3px 0}.operator .layer-branch .layer-name{font-size:13px}@media(max-width:720px){.operator .layer-branches{grid-template-columns:1fr;gap:7px}.operator .layer-child{margin-left:2px}.operator .layer-common,.operator .layer-local{padding-left:8px}.operator .layer-node>summary{padding:9px}.operator .layer-body{padding-left:10px}}
</style>'''
LABELS={'policies':('Policy assignments','policy assignment','policy assignments'),'roles':('Access (RBAC)','role assignment','role assignments'),'exemptions':('Policy exemptions','exemption','exemptions')}

def summary_counts(row):
    parts=[]
    for k,(_,one,many) in LABELS.items():
        n=row['counts'][k]
        if k in row['incomplete']:parts.append(f'{n} observed {many} · incomplete' if n else f'{many.capitalize()} unknown')
        elif n:parts.append(f'{n} {one if n==1 else many}')
    return ' · '.join(parts) or 'No direct assignments observed'

def assignment(item, show_presence=False):
    title=e(item['name']);sub=e(item['subtitle'])
    if show_presence:sub+=' · '+e(item['presence'])
    body=table(['Property','Observed value'],item['details']+[('Assignment ID',item['id'])])
    if item['members']:
        body+='<details><summary>Browse '+str(len(item['members']))+' members in collected definition</summary><p class="layer-note">Catalog members, not a guarantee of effective version or policy evaluation.</p><ul>'+''.join('<li>'+e(x)+'</li>' for x in item['members'])+'</ul></details>'
    return '<details class="layer-item"><summary>'+title+'<small>'+sub+'</small></summary><div class="layer-item-body">'+body+'</div></details>'

def node(row,children=''):
    body='';items=row['items'];expected={'source':'Stops being inherited / applicable','target':'Newly applicable','shared':'Stays applicable','local':'Stays applicable'}.get(row['group']);show_presence=any(x['presence']!=expected for x in items)
    for k,(label,_,__) in LABELS.items():
        subset=[x for x in items if x['kind']==k]
        if not subset and k not in row['incomplete']:continue
        body+='<details class="layer-cat"><summary>'+e(label)+' ('+str(len(subset))+(' observed · incomplete' if k in row['incomplete'] else '')+')</summary>'
        if k in row['incomplete']:body+='<p class="layer-note">Collection incomplete. Missing entries cannot be interpreted as absent.</p>'
        body+=''.join(assignment(x,show_presence) for x in subset)+'</details>'
    if not body:body='<p class="layer-note">No direct policy, role or exemption assignments observed at this level. Inherited assignments are listed at their defining scope.</p>'
    return '<details class="layer-node" data-layer-group="'+e(row['group'])+'" data-layer-scope="'+e(row['scope'])+'"><summary><span class="layer-name">'+e(row['name'])+'</span><span class="layer-counts">'+e(summary_counts(row))+'</span></summary><div class="layer-body">'+body+children+'</div></details>'

# Connected HTML tree, not a second topology dataset. Nodes remain expandable.
TREE_CSS="""<style>
.operator .inventory-tree{overflow-x:auto;padding:6px 6px 15px}.operator .tree-root{min-width:0}.operator .tree-unit{position:relative;min-width:0;flex:1 1 0}.operator .tree-unit>.layer-node{margin:0 auto;width:100%;max-width:530px;box-sizing:border-box}.operator .tree-unit>.layer-node>summary{border-left:3px solid #8798ad}.operator .tree-unit.source>.layer-node>summary{border-left-color:#b7791f}.operator .tree-unit.target>.layer-node>summary{border-left-color:#2563eb}.operator .tree-unit.local>.layer-node>summary{border-left-color:#315f9d}.operator .tree-children{display:flex;position:relative;align-items:flex-start;gap:0;padding-top:24px}.operator .tree-children>.tree-unit{padding:0 7px;box-sizing:border-box}.operator .tree-children:before{content:'';position:absolute;left:50%;height:12px;top:0;border-left:1px solid #aebdcd}.operator .tree-children>.tree-unit:before,.operator .tree-children>.tree-unit:after{content:'';position:absolute;top:-12px;height:12px;width:50%;border-top:1px solid #aebdcd;box-sizing:border-box}.operator .tree-children>.tree-unit:before{right:50%;border-right:1px solid #aebdcd}.operator .tree-children>.tree-unit:after{left:50%}.operator .tree-children>.tree-unit:first-child:before,.operator .tree-children>.tree-unit:last-child:after{border-top:0}.operator .tree-children>.tree-unit:only-child:before,.operator .tree-children>.tree-unit:only-child:after{border-top:0}.operator .tree-children>.tree-unit.ghost:before{border-right:2px dashed #2563eb}.operator .ghost-box{border:2px dashed #769ac9;border-radius:8px;max-width:530px;margin:auto;padding:11px 14px;box-sizing:border-box;color:#24466d;background:white;font-size:13px}.operator .tree-tag{display:block;font-size:11px;color:#52657b;margin-bottom:4px;font-weight:600}.operator .tree-roots{display:flex;align-items:flex-start;gap:16px}.operator .tree-legend{display:flex;gap:20px;flex-wrap:wrap;font-size:12px;color:#52657b;margin:10px 0}.operator .tree-legend span:before{content:'';display:inline-block;width:23px;border-top:1px solid #8798ad;margin-right:6px;vertical-align:middle}.operator .tree-legend .future:before{border-top:2px dashed #2563eb}.operator .tree-legend .source:before{border-top:3px solid #b7791f}.operator .tree-legend .target:before{border-top:3px solid #2563eb}.operator .tree-unit .layer-node>summary{font-size:13px}.operator .tree-context{margin:8px 0}.operator .tree-unit.ghost{padding-top:0}.operator .tree-unit .layer-node{overflow:visible}.operator .tree-unit .layer-item-body{overflow-x:auto}.operator .tree-unit .layer-item-body table{min-width:240px}.operator .tree-unit .layer-body{min-width:0}.operator .inventory-tree.fork .tree-root{min-width:650px}@media(max-width:720px){.operator .inventory-tree.fork .tree-root{min-width:580px}.operator .tree-children>.tree-unit{padding:0 4px}.operator .inventory-tree{padding:4px}.operator .tree-legend{gap:9px}}
</style>"""

def render_inventory(s):
    inv=s['inventory'];layers=inv['layers'];h=s['hierarchy'];by={x['scope']:x for x in layers};sub='/subscriptions/'+s['subscription'].lower();graph={x['id']:x for x in h['focus_nodes'] if x['kind']!='planned'};kids=defaultdict(list);roots=[];placed=set()
    # Real edges come from the verified focus tree. Never connect disconnected paths.
    for key in graph:
        if key not in by:continue
        parent=graph[key].get('parent')
        if parent in graph and parent in by:kids[parent].append(key)
        else:roots.append(key)
    # Local assignment scopes are nested under their nearest observed ancestor.
    # RG placeholders are only grouping labels, not asserted resource inventory.
    virtual={}
    for row in layers:
        key=row['scope']
        if row['group']!='local' or key==sub or key in graph:continue
        prefix=sub+'/resourcegroups/'
        if key.startswith(prefix):
            rg=prefix+key[len(prefix):].split('/',1)[0]
            if rg!=key and rg not in by and rg not in virtual:
                virtual[rg]='Resource group '+rg.rsplit('/',1)[-1];kids[sub].append(rg)
        candidates=[x for x in list(by)+list(virtual) if x!=key and key.startswith(x+'/') and (x==sub or x.startswith(sub+'/'))]
        if candidates:kids[max(candidates,key=len)].append(key)
    ghost='__planned_subscription__';target=h['target_ids'][-1] if h['target_ids'] else None
    if h['membership_observed'] and target in graph:kids[target].append(ghost)
    def draw(key,seen=()):
        if key in seen:return ''
        if key==ghost:return '<div class="tree-unit ghost"><div class="ghost-box"><span class="tree-tag">Proposed attachment</span><strong>'+e(s['subscription_name'])+'</strong><br>Same subscription; no duplicate inventory.</div></div>'
        if key in placed:return ''
        placed.add(key);row=by.get(key);group=row['group'] if row else 'local';body=node(row) if row else '<div class="ghost-box"><strong>'+e(virtual[key])+'</strong><br>Observed child assignment scopes</div>'
        # Branch labels are useful even when the sole shared level is Tenant Root.
        title={'source':'Source branch','target':'Destination branch','shared':'Common ancestor','local':'Current subscription' if key==sub else 'Local scope'}.get(group,'')
        if title:body=body.replace('<span class="layer-name">','<span class="tree-tag">'+title+'</span><span class="layer-name">',1)
        children=''.join(draw(k,seen+(key,)) for k in kids[key]);return '<div class="tree-unit '+e(group)+'">'+body+('<div class="tree-children">'+children+'</div>' if children else '')+'</div>'
    tree=''.join(draw(k) for k in roots);fork=any(len(v)>1 for v in kids.values()) or len(roots)>1
    out=CSS+TREE_CSS+'<div class="layer-inventory"><h3>02 / Governance inventory</h3><p>Explore the hierarchy. Open any box to see the policies and access assigned directly at that level. Shared ancestors appear once.</p><div class="tree-legend"><span>Observed parent link</span><span class="future">Proposed attachment</span><span class="source">Source</span><span class="target">Destination</span></div>'
    if len(roots)>1:out+='<p class="quiet">The visible paths are disconnected; no unverified shared parent is drawn.</p>'
    if fork:out+='<p class="quiet">Scroll sideways on a narrow screen to explore both branches.</p>'
    out+='<div class="inventory-tree '+('fork' if fork else '')+'"><div class="tree-root"><div class="tree-roots">'+tree+'</div></div></div>'
    remaining=[x for x in layers if x['scope'] not in placed]
    if remaining:out+='<details class="tree-context"><summary>Other observed scopes (not connected without evidence)</summary>'+''.join(node(x) for x in remaining)+'</details>'
    if any(x['incomplete'] for x in layers):out+='<p class="quiet">Inventory comparison incomplete: missing entries are not proof of absence.</p>'
    out+='<details class="inventory-glossary"><summary>How to read this inventory</summary><p>Counts are direct observed assignments, not inherited totals or effective access. A policy assignment activates a rule or initiative; a role assignment grants a role to a principal. An exemption excludes an applicable policy in a defined context. A policy identity can deploy or modify resources. Local assignments travel with the subscription; references still need verification.</p></details>'
    return out+'</div>'

def technical_inventory(inv):
    """Optional evidence, no competing top-level headings in the operator view."""
    from .inventory_view import fmt
    r=inv['reference_totals'];w=inv['workload'];out='<p>Definitions are templates referenced by assignments. These are collected catalog references, not the complete catalog or effective versions. Role assignable scopes differ from actual assignment scopes.</p>'
    out+=table(['Referenced object','Current','Destination before replacements'],[(label,fmt(r['source'][k]),fmt(r['target'][k])) for k,label in [('definitions','Policy definitions'),('initiatives','Initiative definitions'),('roles','Role definitions')]])
    out+=table(['Definition / role location','Type','Current','Destination'],[(x['location'],x['kind'],', '.join(k+': '+fmt(v) for k,v in x['source'].items()),', '.join(k+': '+fmt(v) for k,v in x['target'].items())) for x in inv['definition_rows']])
    out+=table(['Unresolved references','Current','Destination'],[(k,inv['unknown_references']['source'][k],inv['unknown_references']['target'][k]) for k in ('policy','role')])
    out+='<p>Observed workload only (not another destination subscription). A parent change does not relocate Azure resources.</p>'+table(['Observed workload metric','Count'],[(k.replace('_',' ').capitalize(),fmt(v)) for k,v in w.items()])
    return out
