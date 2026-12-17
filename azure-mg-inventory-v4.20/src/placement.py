"""Definition placement. A shared definition never implies a shared assignment."""
from collections import defaultdict
from .focused import MG, norm, within
from .inventory import prop
from .cleanup import branch

AUTH='/providers/microsoft.authorization/'

def consumers(client, inventory, subscription):
    """Read relevant sibling subtrees once. Store only links, never sibling payloads."""
    pending=[child for scan in inventory.values() for child in scan['children']]
    seen=set(inventory)|{norm('/subscriptions/'+subscription)}
    links=set()
    missing=set()
    while pending:
        scope=norm(pending.pop())
        if scope in seen:
            if scope not in inventory and scope!=norm('/subscriptions/'+subscription):missing.add(scope)
            continue
        seen.add(scope)
        try:
            if scope.startswith(norm(MG)+'/') and scope.count('/')==4:
                group=client.group(scope.split('/')[-1],expand=True)
                if norm(group['id'])!=scope or not isinstance(prop(group,'children'),list):raise ValueError()
                pending.extend(norm(c['id']) for c in prop(group,'children'))
            elif not scope.startswith('/subscriptions/') or scope.count('/')!=2:raise ValueError()
            rows=client.policies(scope,descendants=scope.startswith('/subscriptions/'))
            if not isinstance(rows,list):raise ValueError()
            for row in rows:
                rid=norm(row['id'])
                if rid=='/':raise ValueError()
                if not within(rid,scope):continue
                did=norm(prop(row,'policyDefinitionId'))
                if AUTH not in did:raise ValueError()
                links.add((rid,did))
            for initiative in client.custom_definitions(scope,'set-definition'):
                if not within(initiative['id'],scope):continue
                for member in prop(initiative,'policyDefinitions'):
                    did=norm(member['policyDefinitionId'])
                    if AUTH not in did:raise ValueError()
                    links.add((norm(initiative['id']),did))
        except (RuntimeError,ValueError,TypeError,KeyError,AttributeError):
            missing.add(scope)
    return dict(links=[list(x) for x in sorted(links)],missing=sorted(missing))

def analyze(bundle):
    a=bundle['analysis']
    tenant=bundle['metadata']['tenant_id']
    nodes=bundle.get('topology') or []
    path=branch(nodes,a['source'],a['target'],tenant)
    parents={norm(n['id']):norm(n.get('parent')) for n in nodes}
    lca=parents[path[-1]] if path else None
    if lca==norm(MG+tenant):lca=None
    scans=a.get('cleanup_inventory',{})
    evidence=a.get('definition_consumers',{})
    complete=bool(path and 'links' in evidence and evidence.get('missing')==[] and not bundle.get('errors'))
    outgoing=norm('/subscriptions/'+a['subscription'])
    occupied=False
    links=defaultdict(set)
    refs=defaultdict(set)
    def link(row):
        rid=norm(row['id'])
        history=(row.get('_migration_version_evidence') or {}).get('rows') or []
        for version in [row,*((row.get('_migration_analysis_versions') or {}).values()),*history]:
            if not isinstance(version,dict):continue
            for member in prop(version,'policyDefinitions',[]) or []:
                if isinstance(member,dict):links[rid].add(norm(member.get('policyDefinitionId')))
    for row in bundle['definitions']:link(row)
    for rid,did in evidence.get('links',[]):
        if AUTH+'policyassignments/' in rid:refs[did].add(rid)
        else:
            links[rid].add(did)
            refs[did].add(rid)
    for scope in path:
        scan=scans.get(scope,{})
        children=set(scan.get('children',[]))
        observed={k for k,p in parents.items() if p==scope}
        if scan.get('missing')!=[] or outgoing not in children or not observed<=children:complete=False
        occupied=occupied or bool(children-{outgoing})
        for row in scan.get('rows',[]):
            rid=norm(row['id'])
            if AUTH+'policysetdefinitions/' in rid:
                link(row)
            if occupied and AUTH+'policyassignments/' in rid:
                # A surviving assignment is itself a consumer, even with exclusions.
                refs[norm(prop(row,'policyDefinitionId'))].add(rid)
        outgoing=scope
    # A surviving initiative still references its members even without an assignment.
    for initiative,members in links.items():
        owner=initiative.split(AUTH)[0]
        if owner in path and any(set(scans.get(s,{}).get('children',[]))-
                {path[i-1] if i else norm('/subscriptions/'+a['subscription'])}
                for i,s in enumerate(path[:path.index(owner)+1])):
            for member in members:refs[member].add(initiative)
    stack=[(did,r) for did,ids in refs.items() for r in ids]
    while stack:
        key,consumer=stack.pop()
        for member in links[key]:
            if consumer not in refs[member]:
                refs[member].add(consumer)
                stack.append((member,consumer))
    return dict(shared=lca if complete else None,complete=complete,
                refs={k:sorted(v) for k,v in refs.items()},path=path)

def shared_scope(info,did):
    key=norm(did)
    if key.split(AUTH)[0] in info['path'] and info['refs'].get(key):
        return info['shared']
    return None

def describe(bundle,result):
    info=analyze(bundle)
    a=bundle['analysis']
    names={norm(n['id']):n.get('name') or n['id'].split('/')[-1] for n in bundle.get('topology') or []}
    names[norm('/subscriptions/'+a['subscription'])]=names.get(norm('/subscriptions/'+a['subscription'])) or 'Migrating subscription'
    operations={norm(o['resource_id']):o for o in result['operations']}
    mappings=result.get('source_replacements',{})
    rows=[]
    for d in bundle['definitions']:
        key=norm(d['id'])
        if key.split(AUTH)[0] not in info['path']:continue
        dest=mappings.get(key)
        if not dest:continue
        op=operations.get(norm(dest))
        scope=norm(dest).split(AUTH)[0]
        consumers=info['refs'].get(key,[])
        if not op:
            strategy='REUSE'
            why='An equivalent definition is already available on both paths.'
        elif scope==info['shared']:
            strategy='SHARE'
            why='Other consumers remain. Publish the definition at the common parent. Keep assignments limited to their original audiences.'
        elif not info['complete'] or consumers:
            strategy='DUPLICATE'
            why=('Other consumers remain and safe sharing is unavailable.' if consumers else 'Incomplete dependency inventory.')+' Keep the original and prepare a subscription copy.'
        else:
            strategy='RELOCATE'
            why='No remaining consumer was observed. Prepare on the subscription so coverage survives the move. Review the original after verification.'
        steps=[]
        if strategy=='SHARE':
            steps=['Get shared scope owner approval and verify write access before preparation.',
                   'After the move, rebuild dependent initiatives before switching their assignments. Verify parameters, exceptions, identities and effective access for every consumer.',
                   'Retire the original only after a fresh reference scan and rollback window.']
        elif strategy=='RELOCATE':
            steps=['Confirm no remaining references, including historical versions, automation and external dependencies. Archive the original before retirement.']
        rows.append(dict(source=d['id'],name=prop(d,'displayName') or d['id'].split('/')[-1],
                         strategy=strategy,scope=scope,location=names.get(scope,scope.split('/')[-1]),
                         replacement=dest,operation=op['id'] if op else None,consumers=consumers,reason=why,checks=steps))
    return sorted(rows,key=lambda x:(x['operation'] or '',norm(x['source'])))

def valid_shared(op,info):
    """Allow only generated definition IDs at the computed non-root parent."""
    from .review import digest
    kinds={'create-policyDefinitions':'policydefinitions','create-policySetDefinitions':'policysetdefinitions',
           'create-policy-definition-version':'policydefinitions','create-initiative-version':'policysetdefinitions'}
    kind=op.get('kind')
    src=norm(op.get('shared_from'))
    if not info or kind not in kinds or op.get('phase')!='prepare':return False
    scope=shared_scope(info,src)
    if not scope or AUTH+kinds[kind]+'/' not in src:return False
    rid=scope+AUTH+kinds[kind]+'/mig-'+digest(src)[:20]
    if kind.endswith('-version'):rid+='/versions/'+str(prop(op.get('body') or {},'version'))
    return (norm(op['resource_id'])==rid and op.get('owner_approval_required') is True
            and (op.get('rollback') or {}).get('requires_no_consumers') is True)
