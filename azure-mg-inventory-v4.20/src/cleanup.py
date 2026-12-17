"""Read-only decommissioning plan. Never emit deletes into the migration graph."""
from .focused import MG, norm, within
from .inventory import prop

TYPES = {
    'policyexemptions': ('Exemption', 'Confirm replacement coverage before removing the old exemption.'),
    'roleassignments': ('RBAC grant', 'Retire the original grant only after verifying replacement access. Keep operator access through teardown.'),
    'policyassignments': ('Policy assignment', 'Retire the assignment after checking exemptions, remediation tasks and managed identity dependencies.'),
    'identitygrant': ('Old identity grant', 'Verify the replacement identity and retire only this obsolete binding. Preserve unrelated subscription access.'),
    'policysetdefinitions': ('Initiative', 'Check all assignment references and archive every version before removal.'),
    'policydefinitions': ('Policy definition', 'Check initiative and assignment references and archive every version before removal.'),
    'roledefinitions': ('Custom role', 'Preserve the role and other scopes. Remove only the obsolete assignable scope after checking all grants.'),
}
GATES = [
    'Verify the actual new parent, policy compliance, effective access, replacement identities and workload health. Finish the rollback window.',
    'Refresh the full child inventory with unrestricted visibility. Stop on any remaining child, failed read or drift.',
    'Check external dependencies including managed identity grants, remediation tasks, custom role scopes, PIM, quotas, inherited access and Terraform ownership.',
    'Archive the source configuration. Obtain separate owner approval for each group. Preserve teardown access until the end.',
    'After the reviewed removals, recheck emptiness and dependencies before deleting the group. Reassess the parent from fresh evidence.',
]

def branch(nodes, source, target, tenant):
    parents={}
    for node in nodes or []:
        key=norm(node['id'])
        parent=norm(node.get('parent'))
        if parents.setdefault(key,parent)!=parent:return []
    root=norm(MG+tenant)
    def path(name):
        key=norm(MG+name)
        chain=[]
        while key in parents and key not in chain and key.startswith(norm(MG)+'/'):
            chain.append(key)
            if key==root:return chain if parents[key]=='/' else []
            key=parents[key]
        return []
    old,new=path(source),path(target)
    return [k for k in old if k not in new and k!=root] if new else []

def collect(client,nodes,source,target,tenant):
    ids={norm(n['id']):n['id'] for n in nodes or []}
    return {k:client.cleanup_catalog(ids[k]) for k in branch(nodes,source,target,tenant)}

def catalog(client,scope):
    mg=scope.rsplit('/',1)[1]
    result={'missing':[], 'rows':[], 'children':[]}
    def children():
        group=client.group(mg,expand=True)
        if norm(group['id'])!=norm(scope):raise ValueError()
        return prop(group,'children')
    reads={'children':children,'policyassignments':lambda:client.policies(scope),
           'policyexemptions':lambda:client.exemptions(scope),'roleassignments':lambda:client.roles(scope),
           'policydefinitions':lambda:client.custom_definitions(scope,'definition'),
           'policysetdefinitions':lambda:client.custom_definitions(scope,'set-definition'),
           'roledefinitions':lambda:client.run(['role','definition','list','--scope',scope,'--custom-role-only','true'])}
    for kind,read in reads.items():
        try:
            rows=read()
            if not isinstance(rows,list):raise ValueError()
            for row in rows:
                rid=norm(row['id'])
                if rid=='/':raise ValueError()
                if kind!='children' and '/providers/microsoft.authorization/'+kind+'/' not in rid:raise ValueError()
                if kind=='children':result['children'].append(rid)
                elif kind=='roledefinitions':
                    if not prop(row,'assignableScopes'):raise ValueError()
                    if norm(scope) in map(norm,prop(row,'assignableScopes')):result['rows'].append(row)
                elif rid.startswith(norm(scope)+'/providers/microsoft.authorization/'+kind+'/'):
                    result['rows'].append(row)
        except (RuntimeError,ValueError,TypeError,KeyError,AttributeError):
            result['missing'].append(kind)
    result['children'].sort()
    result['rows'].sort(key=lambda r:norm(r['id']))
    return result

def plan(bundle,result):
    a=bundle['analysis']
    nodes=bundle.get('topology') or []
    names={norm(n['id']):n.get('name') or n['id'] for n in nodes}
    path=branch(nodes,a['source'],a['target'],bundle['metadata']['tenant_id'])
    sub=norm('/subscriptions/'+a['subscription'])
    outgoing=sub
    groups=[]
    rows={norm(r['id']):r for d in a['delta'].values() for part in ('lost','retained','gained') for r in d[part]}
    rows.update({norm(r['id']):r for r in bundle['definitions']+bundle['roles']})
    roles={norm(r['id']).split('/')[-1]:prop(r,'roleName') for r in bundle['roles']}
    changes={norm(c['object']):c for c in result['changes']}
    for scope in path:
        scan=a.get('cleanup_inventory',{}).get(scope)
        children={norm(n['id']) for n in nodes if norm(n.get('parent'))==scope}
        gaps=[]
        if not scan:gaps.append('Direct inventory unavailable. Collect a fresh plan.')
        else:
            if scan['missing']:gaps.append('Incomplete reads for '+', '.join(scan['missing'])+'.')
            if outgoing not in scan['children'] or not children.issubset(scan['children']):
                gaps.append('Child inventory disagrees with the migration path.')
            children.update(scan['children'])
            observed={norm(r['id']) for r in scan['rows']}
            missing=[k for k in rows if k.startswith(scope+'/providers/microsoft.authorization/')
                     and k not in observed and '/versions/' not in k and '/roledefinitions/' not in k]
            if missing:gaps.append('Direct inventory omitted previously observed source objects. Recollect before cleanup.')
        siblings=sorted(children-{outgoing})
        if siblings:gaps.append('Remaining children include '+', '.join(names.get(k,k) for k in siblings[:4])+'.')
        if groups and groups[-1]['status']=='KEEP':gaps.append('The lower group must stay in place.')
        if result['status']!='READY_FOR_DRY_RUN':gaps.append('Migration checks are outstanding.')
        status='KEEP' if gaps else 'REVIEW_AFTER_MOVE'
        local=dict(rows)
        if scan:local.update({norm(r['id']):r for r in scan['rows']})
        retiring={norm(row['identity']['principalId']) for rid,row in local.items()
                  if rid.startswith(scope+'/providers/microsoft.authorization/policyassignments/')
                  and str((row.get('identity') or {}).get('type')).lower()=='systemassigned'
                  and row['identity'].get('principalId')}
        items=[]
        for rid,row in local.items():
            owner,_,kind=rid.rpartition('/providers/microsoft.authorization/')
            kind=kind.split('/')[0]
            if kind not in TYPES:continue
            if kind=='roledefinitions':
                if scope not in map(norm,prop(row,'assignableScopes') or []):continue
            elif kind=='roleassignments' and within(owner,sub) and norm(prop(row,'principalId')) in retiring:
                kind='identitygrant'
            elif owner!=scope:continue
            label,check=TYPES[kind]
            title=prop(row,'displayName') or prop(row,'roleName') or row.get('name') or rid.split('/')[-1]
            if kind in ('roleassignments','identitygrant'):
                role=prop(row,'roleDefinitionName') or roles.get(norm(prop(row,'roleDefinitionId')).split('/')[-1]) or prop(row,'roleDefinitionId')
                title=f"{role} → {prop(row,'principalId')}"
            replacement=result['source_replacements'].get(rid) or changes.get(rid,{}).get('replacement')
            if kind=='policyassignments':
                pid=(row.get('identity') or {}).get('principalId')
                if pid:
                    check+=' Check principal '+pid+' for external grants. Retire orphan grants separately. Keep shared user-assigned identities.'
            if kind in ('roleassignments','identitygrant') and not replacement:
                check='No replacement linked. Investigate before removing any access.'
            items.append(dict(kind=label,name=title,id=row['id'],replacement=replacement,
                              action=check if not gaps else 'Keep at source.'))
        if not gaps and any(i['kind'] in ('Old identity grant','RBAC grant','Policy assignment','Exemption')
                            and not i['replacement'] for i in items):
            gaps.append('Some assignments lack a verified replacement link. Resolve these before retiring the group.')
            status='KEEP'
            for item in items:
                item['action']='Keep at source.' if item['replacement'] else 'Keep and review the missing replacement.'
        items.sort(key=lambda i:([v[0] for v in TYPES.values()].index(i['kind']),norm(i['id'])))
        groups.append(dict(group_action='KEEP' if gaps else 'DELETE_ONLY_AFTER_REVALIDATION',scope=scope,name=names[scope],status=status,remaining=siblings,
                           reasons=gaps,items=items,after=outgoing))
        outgoing=scope
    return dict(groups=groups,executable=False,gates=GATES,
                note='Review source groups from the bottom up. Shared ancestors and workload resources stay in place. No deletion is authorized or executed.' if groups else
                'Keep the source. It remains on the destination path or a separate source branch could not be verified.')
