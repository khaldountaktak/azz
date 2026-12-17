"""Validate the contract that a future executor must consume. No Azure dispatch."""
from .focused import norm, within, MG

PHASE={'prepare':0,'move':1,'post-move':2}
SUPPORTED={
    'create-policyDefinitions':'policydefinitions',
    'create-policySetDefinitions':'policysetdefinitions',
    'create-policy-definition-version':'policydefinitions',
    'create-initiative-version':'policysetdefinitions',
    'create-policy-assignment':'policyassignments',
    'create-role-definition':'roledefinitions',
    'create-role-assignment':'roleassignments',
    'create-exemption':'policyexemptions',
}


def validate_graph(operations, subscription, source, target, placement=None):
    from .placement import valid_shared
    sub='/subscriptions/'+subscription
    problems=[]; byid={}; resources=set()
    def issue(s): problems.append('Operation graph: '+s)
    for o in operations:
        k=o.get('id'); r=norm(o.get('resource_id'))
        if not isinstance(k,str) or not k or k in byid: issue('duplicate or invalid operation ID '+str(k)); continue
        byid[k]=o
        if not r or r in resources: issue('duplicate or invalid resource ID '+r)
        resources.add(r)
        if o.get('phase') not in PHASE or o.get('method')!=('DELETE' if o.get('kind')=='retire-role-assignment' else 'PUT'): issue('unsupported phase/method '+k)
        kind=o.get('kind')
        if kind=='move-subscription':
            if o.get('phase')!='move' or r!=norm(MG+target+'/subscriptions/'+subscription) or o.get('body') is not None: issue('invalid subscription move '+k)
            if norm((o.get('rollback') or {}).get('resource_id'))!=norm(MG+source+'/subscriptions/'+subscription): issue('wrong rollback parent '+k)
        elif kind=='extend-role-assignable-scopes':
            from .providers.role_extension import valid_update
            if not valid_update(o,sub):issue('unsafe shared role scope extension '+k)
        elif kind=='retire-role-assignment':
            rb=o.get('rollback') or {}
            if o.get('phase')!='prepare' or not within(r,sub) or '/providers/microsoft.authorization/roleassignments/' not in r or o.get('body') is not None or rb.get('method')!='PUT' or rb.get('only_if_deleted_by_run') is not True or rb.get('requires_source_parent') is not True or norm(rb.get('resource_id'))!=r or not isinstance((rb.get('body') or {}).get('properties'),dict): issue('unsafe local retirement '+k)
        elif kind not in SUPPORTED or (not within(r,sub) and not valid_shared(o,placement)) or '/providers/microsoft.authorization/'+SUPPORTED.get(kind,'!')+'/' not in r or o.get('phase')=='move':
            issue('unsupported operation or outside pilot scope '+k)
        elif not isinstance(o.get('body'),dict) or not isinstance(o['body'].get('properties'),dict): issue('missing request body '+k)
        if kind not in ('move-subscription','retire-role-assignment','extend-role-assignable-scopes'):
            rollback=o.get('rollback') or {}
            if rollback.get('method')!='DELETE' or rollback.get('only_if_created_by_run') is not True or norm(rollback.get('resource_id'))!=r: issue('unsafe compensation '+k)
    moves=[o for o in byid.values() if o.get('kind')=='move-subscription']
    if len(moves)!=1: issue('exactly one subscription move required')
    byresource={norm(o['resource_id']):o for o in byid.values() if o.get('resource_id')}
    from .providers.versions import STABLE_VERSION,version_key
    version_ops={}
    for o in byid.values():
        if o.get('kind') in ('create-policy-definition-version','create-initiative-version'):
            r=norm(o['resource_id']);base,sep,v=r.rpartition('/versions/')
            previous=byresource.get(base,{})
            expected_kind='create-policyDefinitions' if o['kind']=='create-policy-definition-version' else 'create-policySetDefinitions'
            if not sep or not STABLE_VERSION.fullmatch(v) or o.get('api_version')!='2025-11-01' or (o.get('body') or {}).get('properties',{}).get('version')!=v or previous.get('kind')!=expected_kind or o.get('phase')!='prepare':issue('invalid version operation '+o['id']);continue
            version_ops.setdefault(base,[]).append((v,o))
    for base,items in version_ops.items():
        previous=byresource[base];pver=(previous.get('body') or {}).get('properties',{}).get('version');required={previous['id']}
        if not isinstance(pver,str) or not STABLE_VERSION.fullmatch(pver):issue('versioned base requires explicit stable version '+previous['id']);continue
        for v,o in sorted(items,key=lambda pair:version_key(pair[0])):
            if version_key(v)<=version_key(pver) or not required.issubset(o.get('depends_on') or []):issue('version sequence dependency missing or invalid '+o['id'])
            pver=v;required.add(o['id'])
    for k,o in byid.items():
        ds=o.get('depends_on')
        if not isinstance(ds,list) or not all(isinstance(d,str) for d in ds) or len(ds)!=len(set(ds)):
            issue('invalid dependency list '+k); continue
        for d in ds:
            if d not in byid or d==k: issue('unknown/self dependency '+k+' -> '+d)
            elif PHASE.get(byid[d].get('phase'),99)>PHASE.get(o.get('phase'),-1): issue('dependency crosses phases backwards '+k+' -> '+d)
        if len(moves)==1 and o.get('phase')=='post-move' and moves[0]['id'] not in ds: issue('post-move request missing move dependency '+k)
        if o.get('phase')=='move' and not {x['id'] for x in byid.values() if x.get('phase')=='prepare'}.issubset(ds): issue('move does not wait for all preparation')
        if o.get('kind')=='retire-role-assignment':
            old=((o.get('rollback') or {}).get('body') or {}).get('properties',{}); scope=norm(o['resource_id']).rsplit('/providers/microsoft.authorization/',1)[0]
            matching=[byid[d] for d in ds if d in byid and byid[d].get('kind')=='create-role-assignment' and norm(byid[d]['resource_id']).rsplit('/providers/microsoft.authorization/',1)[0]==scope and all((byid[d].get('body') or {}).get('properties',{}).get(k)==old.get(k) for k in ('principalId','principalType'))]
            if len(matching)!=1 or old.get('principalType') not in ('User','Group'):issue('retirement needs exact replacement grant dependency '+k)
        def refs(v):
            if isinstance(v,dict):
                if '$operation' in v:
                    dep=v['$operation']; ref=byid.get(dep,{}) if isinstance(dep,str) else {}
                    if dep not in ds or v.get('path')!='identity.principalId' or ref.get('kind')!='create-policy-assignment' or (ref.get('body') or {}).get('identity',{}).get('type')!='SystemAssigned': issue('invalid runtime identity binding '+k)
                    if o.get('kind')!='create-role-assignment': issue('unexpected runtime binding '+k)
                else:
                    for x in v.values(): refs(x)
            elif isinstance(v,list):
                for x in v: refs(x)
        refs(o.get('body'))
        props=(o.get('body') or {}).get('properties',{})
        links=[props.get('policyDefinitionId'),props.get('roleDefinitionId'),props.get('policyAssignmentId')]
        links.extend(x.get('policyDefinitionId') for x in props.get('policyDefinitions',[]) or [] if isinstance(x,dict))
        for link in links:
            dep=byresource.get(norm(link)) if isinstance(link,str) else None
            if isinstance(link,str) and o.get('kind')=='create-role-assignment' and link==props.get('roleDefinitionId'):
                dep=dep or next((x for x in byid.values() if x.get('kind')=='extend-role-assignable-scopes' and norm(x['resource_id']).rsplit('/',1)[-1]==norm(link).rsplit('/',1)[-1]),None)
            if dep and dep['id'] not in ds: issue('reference to planned object without dependency '+k+' -> '+dep['id'])
            for _,version_op in version_ops.get(norm(link),[]) if isinstance(link,str) else []:
                if version_op['id'] not in ds:issue('reference before complete version catalog '+k+' -> '+version_op['id'])
    if problems: return list(dict.fromkeys(problems)),operations
    remaining=dict(byid); done=set(); ordered=[]
    while remaining:
        ready=[o for o in remaining.values() if set(o['depends_on'])<=done]
        if not ready: issue('dependency cycle'); break
        o=min(ready,key=lambda v:(PHASE[v['phase']],v['id']));ordered.append(o);done.add(o['id']);del remaining[o['id']]
    return problems,ordered if not problems else operations
