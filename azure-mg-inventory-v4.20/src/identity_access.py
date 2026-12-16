"""Read-only, per-migration evidence for replacement system identities."""
import uuid
from .inventory import prop
from .focused import MG,norm,within,index,shared_configuration
from .conflicts import expand
from .providers.rbac import permissions_signature,privilege_facts

NONE='RECREATE_WITHOUT_NEW_GRANTS'
PROPOSE='PROPOSE_DECLARED_REMEDIATION_ROLES'
GRANT='APPROVE_DECLARED_REMEDIATION_ROLES'

def inherited_grants(rows,scopes):
    """Compare exact ancestor observations, independent of CLI display fields."""
    if not isinstance(rows,list):
        raise ValueError('Missing inherited role assignment list')
    found={}
    for row in rows:
        if not isinstance(row,dict) or not prop(row,'scope'):
            raise ValueError('Missing role assignment scope')
        if norm(prop(row,'scope')) not in scopes:continue
        rid=norm(row.get('id'))
        if rid=='/' or not prop(row,'principalId') or not prop(row,'roleDefinitionId'):
            raise ValueError('Incomplete inherited role assignment')
        config=shared_configuration(row,'roles')
        if rid in found and found[rid]!=config:
            raise ValueError('Conflicting inherited role assignment')
        found[rid]=config
    return found


def compare_inheritance(data,scopes):
    # Both endpoint queries explicitly use --include-inherited. Compare before
    # supplementing from ancestor reads so one endpoint cannot mask the other.
    try:
        before=inherited_grants(data.get('source-roles'),scopes)
        after=inherited_grants(data.get('target-roles'),scopes)
    except ValueError as exc:
        return dict(status='INCOMPLETE',reason=str(exc))
    differences=sorted(k for k in before.keys()|after.keys() if before.get(k)!=after.get(k))
    return dict(status='DIFFERENT' if differences else 'AGREE',source_count=len(before),
                target_count=len(after),different_assignment_ids=differences)


def discover(client,topology,data,source,target,sub,tenant):
    # The hierarchy is a flat snapshot. Walk parent IDs, never display names.
    parents={norm(n['id']):norm(n.get('parent')) for n in topology or []}
    def path(name):
        chain=[]
        key=norm(MG+name)
        while key in parents and key not in chain:
            chain.append(key)
            key=parents[key]
        return chain
    paths={side:path(mg) for side,mg in [('source',source),('target',target)]}
    assignments=index(data.get('source-policies',[]))
    retained=index(data.get('target-policies',[]))
    candidates={}
    for key,a in assignments.items():
        identity=a.get('identity') or {}
        if str(identity.get('type')).lower()!='systemassigned' or within(prop(a,'scope'),sub):continue
        if key in retained:continue
        principal=norm(identity.get('principalId'))
        if principal!='/':candidates[key]=principal
    if not candidates:return {}
    missing=[k for k in ('source-roles','source-role-descendants','target-roles') if not isinstance(data.get(k),list)]
    for side,chain in paths.items():
        if not chain or chain[-1]!=norm(MG+tenant) or parents.get(chain[-1])!='/':missing.append(side+' path to tenant root')
    groups={}
    for principal in sorted(set(candidates.values())):
        try:groups[principal]=sorted(set(client.identity_groups(principal)))
        except (RuntimeError,ValueError,TypeError,KeyError,AttributeError):groups[principal]=None
    relevant=set(groups)
    for ids in groups.values():relevant.update(ids or [])
    root=norm(MG+tenant)
    shared=set(paths['source']) & set(paths['target'])
    coverage={}
    if root in shared:
        # The tenant root MG and the global '/' scope are distinct. Neither
        # needs a standalone tenant-wide RBAC query for this migration.
        coverage[root]=compare_inheritance(data,{root,'/'})
        if coverage[root]['status']!='AGREE':
            missing.append('tenant-root inheritance '+coverage[root]['status'].lower())
    # Read each lower ancestor once. Merge exact-scope records only into
    # their own branch. Keep descendant coverage from the subscription --all read.
    for scope in sorted(set(paths['source']+paths['target'])-{root}):
        if scope==norm(MG+target):
            # The target endpoint was already queried with inherited grants.
            if scope in shared:
                coverage[scope]=compare_inheritance(data,{scope})
                if coverage[scope]['status']!='AGREE':missing.append(scope)
            continue
        try:
            rows=client.roles(scope)
            if not isinstance(rows,list):raise ValueError('Invalid role list')
        except (RuntimeError,ValueError) as exc:
            if scope in shared:
                coverage[scope]=compare_inheritance(data,{scope})
                coverage[scope]['direct_read_error']=type(exc).__name__
                if coverage[scope]['status']=='AGREE':continue
            missing.append(scope)
            continue
        for side,chain in paths.items():
            if scope not in chain:continue
            existing=data.get(side+'-roles')
            if not isinstance(existing,list):continue
            known=index(existing)
            for row in rows:
                if norm(prop(row,'scope'))!=scope or norm(prop(row,'principalId')) not in relevant:continue
                key=norm(row.get('id'))
                if key=='/':raise ValueError('Identity grant has no assignment ID')
                if key in known:
                    if shared_configuration(known[key],'roles')!=shared_configuration(row,'roles'):
                        raise ValueError('Conflicting identity grant observations at '+scope)
                else:
                    existing.append(row)
                    known[key]=row
    result={}
    for key,pid in candidates.items():
        memberships=groups[pid]
        gaps=missing+(['Microsoft Graph group membership'] if memberships is None else [])
        links={}
        for side,chain in paths.items():
            rows=[r for k in (side+'-roles','source-role-descendants','source-roles') if isinstance(data.get(k),list) for r in data[k]]
            for rid,r in index(rows).items():
                scope=prop(r,'scope')
                if not scope or not (norm(scope) in chain or scope=='/' or within(scope,sub)):continue
                if norm(prop(r,'principalId')) in (memberships or []):
                    links[rid]=dict(id=rid,scope=scope,group=prop(r,'principalId'),role=prop(r,'roleDefinitionId'))
        result[key]=dict(principal=pid,inherited_checks=coverage,paths=paths,groups=memberships,missing=gaps,
                         indirect=[links[k] for k in sorted(links)])
    return result

def assessment(bundle,assignment):
    a=bundle['analysis']
    scan=a.get('identity_discovery',{}).get(norm(assignment['id']))
    if not scan:return None
    principal=norm((assignment.get('identity') or {}).get('principalId'))
    if principal!=scan['principal']:raise ValueError('Policy identity evidence mismatch')
    rules,unknown=expand([assignment],bundle['definitions'])
    active=[r for r in rules if r['effect'] in ('modify','deployifnotexists')]
    declared=set()
    complete=bool(active) and not unknown
    for rule in active:
        details=rule.get('details')
        ids=details.get('roleDefinitionIds') if isinstance(details,dict) else None
        if not isinstance(ids,list) or not ids or not all(isinstance(x,str) and x for x in ids):
            complete=False
            continue
        declared.update(map(norm,ids))
    # Additional permissions are a separate security change. Only exact,
    # non-administrative global built-ins with verified permission blocks.
    eligible=[]
    for rid in sorted(declared):
        try:guid=str(uuid.UUID(rid.split('/')[-1]))
        except ValueError:continue
        match=[r for r in bundle['roles'] if norm(r['id']).split('/')[-1]==guid]
        if len(match)!=1 or rid!='/providers/microsoft.authorization/roledefinitions/'+guid:continue
        rd=match[0]
        if str(prop(rd,'roleType') or prop(rd,'type')).lower()!='builtinrole':continue
        if prop(rd,'assignableScopes')!=['/'] or not permissions_signature(rd) or privilege_facts(rd)['administrative']:continue
        eligible.append(dict(id=rid,name=prop(rd,'roleName') or guid))
    return dict(scan,requires_remediation_access=bool(active),unknown_rules=len(unknown),
                declared=sorted(declared),roles=eligible if complete and len(eligible)==len(declared) else [])

def comparison(bundle,assignment):
    """Compare role IDs, without claiming equivalent effective permissions."""
    evidence=assessment(bundle,assignment)
    if not evidence:return None
    ids=bundle['analysis']['delta']['roles']
    direct=[r for r in ids['retained']+ids['lost'] if norm(prop(r,'principalId'))==evidence['principal']]
    def key(rid):return norm(rid).rsplit('/',1)[-1]
    names={key(r['id']):prop(r,'roleName') for r in bundle['roles']}
    observed={key(prop(r,'roleDefinitionId')) for r in direct}
    declared={key(rid) for rid in evidence['declared']}
    def label(k):return names.get(k) or k
    return dict(name=prop(assignment,'displayName') or assignment['id'],
                required='Unknown' if evidence['unknown_rules'] else 'Remediation possible' if evidence['requires_remediation_access'] else 'No active remediation effect',
                direct=sorted(label(k) for k in observed),
                absent=sorted(label(k) for k in declared-observed),
                groups=len(evidence['indirect']),missing=evidence['missing'])
