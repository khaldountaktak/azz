"""Exact role-permission comparison; no effective-access claims."""
from ..focused import norm
from ..inventory import prop
from ..review import digest

def permissions_signature(role):
    permissions=prop(role,'permissions',[]) or []
    if not permissions:return None
    keys={'actions','notActions','dataActions','notDataActions'}
    # Azure CLI includes condition:null and conditionVersion:null in ordinary
    # permission blocks. They do not define a condition. Any actual condition
    # on the role definition remains unsupported for semantic reuse/cloning.
    if prop(role,'condition') or prop(role,'conditionVersion'):return None
    for p in permissions:
        if not isinstance(p,dict) or set(p)-keys-{'condition','conditionVersion'} or any(p.get(k) is not None for k in ('condition','conditionVersion')):return None
        if any(not isinstance(p.get(k,[]),list) or not all(isinstance(x,str) for x in p.get(k,[])) for k in keys):return None
    # Preserve separate permission blocks; do not merge exclusions across blocks.
    return digest(sorted([digest({k:sorted(set(x.lower() for x in p.get(k,[]))) for k in keys}) for p in permissions]))

def role_index(roles):return {norm(r['id']).rsplit('/',1)[-1]:r for r in roles}

def compare_grant(a,b,roles):
    if any(prop(a,k)!=prop(b,k) for k in ('condition','conditionVersion','delegatedManagedIdentityResourceId','principalType')) or norm(prop(a,'principalId'))!=norm(prop(b,'principalId')):return 'UNKNOWN'
    x,y=[norm(prop(r,'roleDefinitionId')).rsplit('/',1)[-1] for r in (a,b)]
    if x==y:return 'IDENTICAL_CONFIGURATION'
    if prop(a,'condition') or prop(a,'delegatedManagedIdentityResourceId'):return 'UNKNOWN'
    index=role_index(roles);sa=permissions_signature(index.get(x,{}));sb=permissions_signature(index.get(y,{}))
    return 'EQUIVALENT_PERMISSION_BLOCKS' if sa is not None and sa==sb else 'UNKNOWN'

class RbacProvider:
    kind='roles'
    def candidates(self,source,future,bundle,covers,exrefs=()):
        rows=[]
        for r in future:
            if not covers(r):continue
            relation=compare_grant(source,r,bundle['roles'])
            if relation!='UNKNOWN':rows.append({'strategy':'REUSE','candidate':r['id'],'relation':relation,'priority':0 if relation=='IDENTICAL_CONFIGURATION' else 1})
        return sorted(rows,key=lambda x:(x['priority'],norm(x['candidate'])))


ADMIN_ROLE_NAMES={'owner','user access administrator','role based access control administrator'}
# Representative high-risk control-plane operations. This is intentionally a
# screening subset, not an exhaustive enumeration of Azure permission actions.
ADMIN_ACTIONS=tuple('microsoft.authorization/'+x.lower() for x in (
    'roleAssignments/write','roleAssignments/delete','roleDefinitions/write','roleDefinitions/delete',
    'denyAssignments/write','denyAssignments/delete','elevateAccess/action',
    'roleAssignmentScheduleRequests/write','roleEligibilityScheduleRequests/write',
    'roleAssignmentScheduleRequests/delete','roleEligibilityScheduleRequests/delete'))


def privilege_facts(role):
    """Explain conservative broad/admin screening using separate permission blocks.

    notActions are subtractions within a block, not global denies. This does not
    evaluate PIM, conditions, group membership, deny assignments or other grants.
    """
    from fnmatch import fnmatchcase
    name=str(prop(role,'roleName','')).lower(); broad_patterns=set(); admin=set()
    sensitive={'*','roleassignments','roledefinitions','denyassignments','elevateaccess','roleeligibilityschedulerequests','roleeligibilityschedules','roleassignmentschedules','roleassignmentschedulerequests'}
    for p in prop(role,'permissions',[]) or []:
        actions=[str(x).lower() for x in p.get('actions',[])]; excluded=[str(x).lower() for x in p.get('notActions',[])]
        for action in ADMIN_ACTIONS:
            if any(fnmatchcase(action,v) for v in actions) and not any(fnmatchcase(action,v) for v in excluded):admin.add(action)
        for action in actions:
            parts=action.split('/')
            if action=='*' or '*' in parts[0] or (len(parts)>1 and action.startswith('microsoft.authorization/') and (parts[1] in sensitive or action.startswith('microsoft.authorization/rolemanagement')) and (action.endswith(('/write','/delete','/action')) or '*' in action)):
                broad_patterns.add(action)
    return {'known_administrative_role_name':name in ADMIN_ROLE_NAMES,'broad_action_patterns':sorted(broad_patterns),'sample_admin_actions_not_excluded':sorted(admin),'administrative':name in ADMIN_ROLE_NAMES or bool(admin),'broad_or_administrative':name in ADMIN_ROLE_NAMES or bool(broad_patterns or admin),'limitations':'Conservative control-plane screening subset, not effective permissions; broad wildcard candidates remain flagged even when NotActions subtract some operations.'}


# Public Azure built-in identifiers, independent of tenant. Accept canonical
# CLI/REST shapes and a known built-in GUID when roleType is omitted.
ADMIN_BUILTIN_IDS={'owner':'8e3af657-a8ff-443c-a75c-2fe8c4bcb635','user access administrator':'18d7d88d-d35e-4fb5-a5c3-7773c20a72d9','role based access control administrator':'f58310d9-a9f6-439a-9e8d-f62e7b41a168'}


def admin_eligibility(row,role,subscription_scope,direction):
    from ..focused import within, MG
    import uuid
    name=str(prop(role,'roleName','')).lower();rid=norm(role.get('id')).rsplit('/',1)[-1]
    rt=str(prop(role,'roleType') or prop(role,'type') or '').lower()
    known=ADMIN_BUILTIN_IDS.get(name)==rid
    if name not in ADMIN_ROLE_NAMES or rt=='customrole' or prop(role,'isCustom') is True or (rt!='builtinrole' and not known):return 'Role is not an observed supported built-in administrative role'
    if prop(row,'principalType') not in ('User','Group','ServicePrincipal'):return 'Unsupported or missing principal type'
    if not prop(row,'scope') or not row.get('id'):return 'Missing original assignment ID or scope'
    try:uuid.UUID(prop(row,'principalId'));uuid.UUID(rid)
    except (ValueError,TypeError,AttributeError,KeyError):return 'Invalid or missing principal/role GUID'
    if norm(prop(row,'roleDefinitionId')).rsplit('/',1)[-1]!=rid:return 'Assignment role reference differs from observed role definition'
    condition=prop(row,'condition'); cv=prop(row,'conditionVersion')
    if prop(row,'delegatedManagedIdentityResourceId'):return 'Delegated identity grant requires separate preparation'
    if condition and (not isinstance(condition,str) or cv!='2.0'):return 'Condition must be observed exactly with supported version 2.0'
    if cv and not condition:return 'Condition version present without a condition; verify original payload'
    if '/' not in (prop(role,'assignableScopes') or []):return 'Global role assignable scope was not established'
    if not permissions_signature(role):return 'Role permission blocks missing or unsupported'
    scope=prop(row,'scope')
    if direction=='outgoing' and not (norm(scope).startswith(MG.lower()) and not within(scope,subscription_scope)):return 'Outgoing grant must be inherited from a management group'
    if direction not in ('outgoing','incoming'):return 'Unknown direction'
    return None


def admin_candidate(row,role,subscription_scope,direction):
    """Only exact observed supported built-in grants; no arbitrary role or scope.
    A conditional outgoing grant retains its condition verbatim and still needs
    security review and live verification at the narrowed subscription scope.
    """
    from ..focused import within
    if admin_eligibility(row,role,subscription_scope,direction):return None
    condition=prop(row,'condition');cv=prop(row,'conditionVersion')
    scope=prop(row,'scope');target=scope if within(scope,subscription_scope) else subscription_scope
    return {'key':digest(['admin-access-v1',direction,row['id'],role['id'],scope,target,prop(row,'principalId'),prop(row,'principalType'),permissions_signature(role),condition,cv]),'object':row['id'],'role_id':role['id'],'role_name':prop(role,'roleName'),'source_scope':scope,'target_scope':target,'original_principal':prop(row,'principalId'),'principal_type':prop(row,'principalType'),'binding_source':'','permissions':prop(role,'permissions'),'direction':direction,'condition':condition,'condition_version':cv}


def exact_privileged_candidate(row,role,subscription_scope,direction):
    """Proposal-only support for observed privileged roles, including custom roles.

    This is not authorization. A custom role must be explicitly identified as
    such and its complete permission blocks observed. The compiler separately
    validates availability in both relevant states and never clones privileged
    roles in order to make a grant possible. No admin grant is rebound to a
    different principal automatically.
    """
    built_in=admin_candidate(row,role,subscription_scope,direction)
    if built_in:return built_in,None
    from ..focused import MG,role_reference_key
    import uuid
    rt=str(prop(role,'roleType') or prop(role,'type') or '').lower()
    if rt not in ('customrole','builtinrole') and prop(role,'isCustom') is not True:return None,'Role type is not established by observed evidence'
    if not privilege_facts(role)['broad_or_administrative'] or not permissions_signature(role):return None,'Complete supported privileged permission blocks are required'
    rid=role_reference_key(role.get('id')); principal=prop(row,'principalId');scope=prop(row,'scope');condition=prop(row,'condition');cv=prop(row,'conditionVersion')
    try:uuid.UUID(rid);uuid.UUID(principal)
    except (ValueError,TypeError,AttributeError):return None,'Invalid or missing principal or role GUID'
    if role_reference_key(prop(row,'roleDefinitionId'))!=rid:return None,'Assignment and definition refer to different roles'
    if prop(row,'principalType') not in ('User','Group','ServicePrincipal'):return None,'Unsupported or missing principal type'
    if not scope or not row.get('id') or not norm(scope).startswith(norm(MG)+'/') or '/' in norm(scope)[len(norm(MG))+1:]:return None,'Expected an observed management-group assignment'
    if prop(row,'delegatedManagedIdentityResourceId'):return None,'Delegated identity grant requires a separately verified strategy'
    if condition and (not isinstance(condition,str) or cv!='2.0') or cv and not condition:return None,'Unsupported or incomplete RBAC condition'
    if not prop(role,'assignableScopes') or not isinstance(prop(role,'assignableScopes'),list):return None,'Role assignable scopes are unavailable'
    if direction not in ('outgoing','incoming'):return None,'Unknown direction'
    target=subscription_scope
    return {'key':digest(['exact-access-proposal-v1',direction,row['id'],role['id'],scope,target,principal,prop(row,'principalType'),permissions_signature(role),condition,cv]),'object':row['id'],'role_id':role['id'],'role_name':prop(role,'roleName') or role['id'],'source_scope':scope,'target_scope':target,'original_principal':principal,'principal_type':prop(row,'principalType'),'binding_source':'','permissions':prop(role,'permissions'),'direction':direction,'condition':condition,'condition_version':cv},None
