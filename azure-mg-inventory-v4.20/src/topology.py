"""Lightweight hierarchy and offline linked explorer; no additional Azure writes."""
import json
from pathlib import Path
from html import escape


def key(v):
    return (v or '').rstrip('/').lower()


def flatten(tree):
    nodes = []
    seen = set()
    def visit(n, parent=None):
        rid = n['id']; k = key(rid)
        if not k or k in seen: raise ValueError('Duplicate or empty topology node ID')
        seen.add(k)
        nodes.append({'id':rid,'parent':parent,'name':n.get('displayName') or n.get('name') or rid,'type':'subscription' if k.startswith('/subscriptions/') else 'management-group'})
        for child in n.get('children') or []: visit(child,rid)
    visit(tree)
    return nodes


def payload(inv, identities):
    a = getattr(inv,'analysis',None) or {}
    return dict(nodes=getattr(inv,'topology',None), source=getattr(inv,'source',''),target=getattr(inv,'target',''),subscription=getattr(inv,'sid',''), delta=a.get('delta',{}), findings=a.get('findings',[]), policies=list(inv.assignments.values()), roles=list(inv.roles.values()), exemptions=list(inv.exemptions.values()), definitions=list(inv.definitions.values()), roleDefinitions=list(inv.role_defs.values()), identities=identities, compliance=inv.compliance, observed=a.get('observed_only',False))


def explorer(data, comparison=False):
    # Escape script delimiters even if user-controlled ARM display names contain HTML.
    encoded=json.dumps(data,ensure_ascii=True).replace('<','\\u003c').replace('>','\\u003e').replace('&','\\u0026')
    template=Path(__file__).with_name('explorer.html').read_text(encoding='utf-8')
    return template.replace('__EXPLORER_DATA__',encoded)


def verified_branch_topology(source, target, subscription_node, tenant, fetch_path):
    """Use ARM expand=path, without recursively reading every MG in the tenant.

    The path is evidence returned by the endpoint, not proof of direct read
    rights on ancestors. Require the tenant root and an independently matching
    direct parent. A truncated, ambiguous or contradictory path fails closed.
    """
    from .request import group_id
    from .focused import MG,norm
    nodes={}
    for mg in (source,target):
        row=fetch_path(mg);p=row.get('properties') or {};details=p.get('details') or {}
        if norm(row.get('id'))!=norm(MG+mg) or norm(p.get('tenantId'))!=norm(tenant):
            raise ValueError('Unexpected management group or tenant in path response')
        path=details.get('path')
        if not isinstance(path,list):raise ValueError('Management group ancestry path missing; supply --topology-root with a visible tree containing both endpoints')
        path=[{'name':group_id(x['name']),'displayName':x.get('displayName') or x['name']} for x in path]
        if path and norm(path[-1]['name'])==norm(mg):path=path[:-1]
        if norm(mg)==norm(tenant):
            if path or (details.get('parent') or {}).get('id'):raise ValueError('Unexpected parent on tenant root')
        else:
            if not path or norm(path[0]['name'])!=norm(tenant) or norm((details.get('parent') or {}).get('id'))!=norm(MG+path[-1]['name']):raise ValueError('Incomplete or inconsistent ancestry path; use --topology-root if root path is not available')
        path.append({'name':mg,'displayName':p.get('displayName') or mg})
        if len(path)>7 or len({norm(x['name']) for x in path})!=len(path):raise ValueError('Invalid ancestry path (cycle or depth)')
        parent=None
        for x in path:
            rid=MG+x['name'];k=norm(rid)
            if k in nodes and norm(nodes[k]['parent'])!=norm(parent):raise ValueError('Source and target paths disagree on parent')
            if k not in nodes:nodes[k]={'id':rid,'parent':parent,'name':x['displayName'],'type':'management-group'}
            parent=rid
    sub=dict(id=subscription_node['id'],parent=nodes[norm(MG+source)]['id'],name=subscription_node.get('displayName') or subscription_node['name'],type='subscription')
    return list(nodes.values())+[sub]


def verified_recursive_topology(source, target, subscription_node, tenant, client, expand_children=True, endpoint_rows=None):
    """Discover both ancestry paths and visible branch descendants.

    Paths (or independently walked parent links) establish inheritance. Children
    outside the pilot are context only. Never infer absence of governance from
    a denied descendant read, and never let a recursive tree override a parent.
    """
    from .focused import MG,norm
    from .request import group_id
    from .diagnostics import AzureError
    endpoint_rows=endpoint_rows or {}; evidence={'ancestor_methods':{},'descendant_reads':[],'warnings':[]}
    def parent_walk(mg):
        visited=set(); chain=[]; cur=mg; first=None
        while True:
            if norm(cur) in visited or len(visited)>=7:raise ValueError('Invalid recursive ancestry (cycle or depth)')
            visited.add(norm(cur))
            # Tenant root is established by its exact tenant ID and the child's
            # observed parent link. No direct read of that restricted root needed.
            if norm(cur)==norm(tenant) and chain:
                chain.append({'name':cur,'displayName':'Tenant root (parent link observed)'})
                break
            row=endpoint_rows.get(norm(cur))
            if row is None:row=client.group(cur,expand=False)
            if norm(row.get('id'))!=norm(MG+cur):raise ValueError('Unexpected management group in recursive ancestry')
            p=row.get('properties') or {}; details=p.get('details') or row.get('details') or {}
            tid=p.get('tenantId') or row.get('tenantId')
            if tid and norm(tid)!=norm(tenant):raise ValueError('Tenant mismatch in recursive ancestry')
            name=p.get('displayName') or row.get('displayName') or cur
            chain.append({'name':cur,'displayName':name})
            parent=(details.get('parent') or {}).get('id') or row.get('parentId') or p.get('parentId')
            if first is None:first={'displayName':name,'parent':{'id':parent} if parent else None}
            if norm(cur)==norm(tenant):
                if parent:raise ValueError('Tenant root has unexpected parent')
                break
            if not isinstance(parent,str) or not norm(parent).startswith(norm(MG)+'/'):raise ValueError('Missing verifiable parent link; use an accessible --topology-root')
            cur=group_id(parent.rsplit('/',1)[-1]);
            if norm(parent)!=norm(MG+cur):raise ValueError('Invalid management group parent link')
        chain.reverse()
        if norm(chain[0]['name'])!=norm(tenant):raise ValueError('Recursive ancestry does not reach tenant root')
        return {'id':MG+mg,'properties':{'tenantId':tenant,'displayName':first['displayName'],'details':{'parent':first['parent'],'path':chain[:-1]}}}
    def fetch(mg):
        try:row=client.management_group_path(mg)
        except (AzureError,AttributeError,RuntimeError,NotImplementedError) as exc:
            evidence['ancestor_methods'][mg]='RECURSIVE_PARENT_LINKS';evidence['warnings'].append('Path endpoint unavailable for '+mg+'; verifying direct parent links instead ('+type(exc).__name__+').');return parent_walk(mg)
        # An absent/truncated path may be replaced by independently verified
        # parent links, but inconsistent returned identity/parent evidence must fail.
        p=row.get('properties') or {};details=p.get('details') or {}
        if norm(row.get('id'))!=norm(MG+mg) or norm(p.get('tenantId'))!=norm(tenant):raise ValueError('Unexpected management group or tenant in path response')
        path=details.get('path')
        if not isinstance(path,list) or (norm(mg)!=norm(tenant) and not path):
            evidence['ancestor_methods'][mg]='RECURSIVE_PARENT_LINKS';return parent_walk(mg)
        if path and norm(path[0]['name'])!=norm(tenant):
            # Some endpoints expose a truncated path. Walk the missing parents,
            # but compare every returned suffix link rather than discard evidence.
            observed=[norm(group_id(x['name'])) for x in path]
            if observed[-1]==norm(mg):observed=observed[:-1]
            if not observed or len(set(observed))!=len(observed) or norm((details.get('parent') or {}).get('id'))!=norm(MG+observed[-1]):raise ValueError('Contradictory partial ancestry path')
            walked=parent_walk(mg);complete=[norm(x['name']) for x in walked['properties']['details']['path']]
            if complete[-len(observed):]!=observed:raise ValueError('Recursive parent links contradict partial ancestry path')
            evidence['ancestor_methods'][mg]='RECURSIVE_PARENT_LINKS';return walked
        evidence['ancestor_methods'][mg]='ARM_EXPAND_PATH';return row
    nodes=verified_branch_topology(source,target,subscription_node,tenant,fetch)
    merged={norm(n['id']):n for n in nodes}
    def is_ancestor(parent,child):
        seen=set();cur=norm(child)
        while cur in merged and cur not in seen:
            if cur==norm(parent):return True
            seen.add(cur);cur=norm(merged[cur].get('parent'))
        return False
    if expand_children:
        roots=list(dict.fromkeys([source,target]))
        paths=[n['id'].rsplit('/',1)[-1] for n in nodes
               if n['type']=='management-group' and norm(n['id'])!=norm(MG+tenant)]
        # Prefer one visible tree. Explicit roots and path-only profiles bypass this.
        read_root=getattr(client,'tenant_hierarchy',None)
        if read_root:
            try:
                tree=read_root(tenant)
            except (AzureError,RuntimeError,NotImplementedError) as exc:
                evidence['tenant_tree']={'status':'UNAVAILABLE','error_type':type(exc).__name__}
                evidence['warnings'].append('Tenant tree unavailable. Showing verified paths and readable branches.')
            else:
                if norm(tree.get('id'))!=norm(MG+tenant):
                    raise ValueError('Unexpected tenant tree root')
                required=set(merged)
                branch=merge_descendant_tree(merged,tree,tenant)
                missing=required-{norm(n['id']) for n in branch}
                evidence['tenant_tree']={'status':'PARTIAL_VISIBLE' if missing else 'VISIBLE_ONLY','nodes':len(branch)}
                if not missing:
                    roots=[]
                else:
                    evidence['warnings'].append('Tenant tree omitted verified nodes. Supplementing with branch reads.')
        # Read overlapping fallback branches only once.
        roots=[r for r in roots if norm(r)!=norm(tenant)]
        roots=[r for r in roots if not any(norm(q)!=norm(r) and is_ancestor(MG+q,MG+r) for q in roots)]
        # If tenant visibility is restricted, try the highest readable
        # ancestor on each path, descending only when necessary.
        if read_root and roots:
            roots=paths
        covered=set()
        for mg in roots:
            if norm(MG+mg) in covered:continue
            try:tree=client.hierarchy(mg)
            except (AzureError,AttributeError,RuntimeError,NotImplementedError) as exc:
                evidence['descendant_reads'].append({'root':mg,'status':'UNAVAILABLE','error_type':type(exc).__name__});evidence['warnings'].append('Descendant context unavailable for '+mg+'; verified ancestry retained. No sibling governance inferred.');continue
            p=tree.get('properties') or {}
            if norm(tree.get('id'))!=norm(MG+mg) or ((tree.get('tenantId') or p.get('tenantId')) and norm(tree.get('tenantId') or p.get('tenantId'))!=norm(tenant)):raise ValueError('Unexpected descendant tree root or tenant')
            known_below={k for k in merged if is_ancestor(MG+mg,k)}
            branch=merge_descendant_tree(merged,tree,tenant)
            missing=known_below-{norm(n['id']) for n in branch}
            if not missing:covered.update(norm(n['id']) for n in branch)
            if missing:evidence['warnings'].append('Recursive tree for '+mg+' omitted previously verified nodes; retained the verified links. Visible context is partial.')
            evidence['descendant_reads'].append({'root':mg,'status':'PARTIAL_VISIBLE' if missing else 'VISIBLE_ONLY','nodes':len(branch),'previously_verified_nodes_omitted':len(missing)})
    evidence['visible_nodes']=len(merged)
    return list(merged.values()),evidence


def merge_descendant_tree(merged, tree, tenant):
    """Merge a recursively collected visible subtree into verified ancestry.
    Any observed disagreement is a hard error, not a missing-read warning.
    """
    import uuid
    from .focused import MG,norm
    from .request import group_id
    root=norm(tree.get('id'))
    if root not in merged or merged[root]['type']!='management-group':raise ValueError('Descendant tree root is not in verified ancestry')
    branch=flatten(tree);branch[0]['parent']=merged[root]['parent']
    branch_index={norm(n['id']):n for n in branch}
    def validate_raw(row,parent,depth):
        k=norm(row.get('id'));node=branch_index[k];p=row.get('properties') or {};details=p.get('details') or row.get('details') or {};tid=row.get('tenantId') or p.get('tenantId')
        if tid and norm(tid)!=norm(tenant):raise ValueError('Descendant tenant mismatch')
        actual_parent=(details.get('parent') or {}).get('id') or row.get('parentId') or p.get('parentId')
        if actual_parent and norm(actual_parent)!=norm(parent):raise ValueError('Descendant parent payload contradicts tree nesting: '+row['id'])
        children=row.get('children') or []
        if not isinstance(children,list):raise ValueError('Invalid descendant children payload')
        if node['type']=='subscription':
            if k!='/subscriptions/'+str(uuid.UUID(k.split('/')[-1])) or children:raise ValueError('Invalid subscription node or subscription with children')
        else:
            if not k.startswith(norm(MG)+'/') or k!=norm(MG+group_id(row['id'].rsplit('/',1)[-1])) or depth>7:raise ValueError('Invalid management group ID or depth in descendant tree')
        for child in children:validate_raw(child,row['id'],depth+1)
    validate_raw(tree,branch[0]['parent'],1)
    for n in branch:
        k=norm(n['id']);par=norm(n.get('parent'))
        if n.get('parent') and par not in merged and par not in branch_index:raise ValueError('Disconnected descendant tree')
        if k in merged and (norm(merged[k].get('parent'))!=par or merged[k]['type']!=n['type']):raise ValueError('Descendant tree contradicts verified topology: '+n['id'])
        merged.setdefault(k,n)
    return branch
