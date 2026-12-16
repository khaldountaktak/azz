"""Narrow shared-role update contract. No Azure write or scope widening beyond pilot."""
import copy
import re
from ..focused import norm
from ..inventory import prop
from .rbac import permissions_signature
from ..review import digest

_GUID=r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'
_MG=r'/providers/microsoft\.management/managementgroups/[a-z0-9_.()-]{1,90}'
_SUB=r'/subscriptions/'+_GUID
_SCOPE=re.compile(r'(?:'+_MG+'|'+_SUB+r'(?:/resourcegroups/[^/*?#\s]+)?)$',re.I)
_ROLE=re.compile(r'(?:'+_MG+'|'+_SUB+r'(?:/resourcegroups/[^/*?#\s]+)?)/providers/microsoft\.authorization/roledefinitions/'+_GUID+'$',re.I)
_FIELDS={'roleName','description','type','permissions','assignableScopes'}


def payloads(role, sub):
    """Produce PUT bodies, preserving the full observed permission blocks.

    CLI null condition fields are not REST permission fields. Only the supported
    four permission arrays are serialized; a real condition is rejected by signature.
    """
    rt=str(prop(role,'roleType') or (role.get('properties') or {}).get('type') or prop(role,'type') or '').lower()
    if rt!='customrole' or not permissions_signature(role):
        raise ValueError('Scope extension requires a verified custom role and complete supported permission blocks')
    rid=role.get('id'); scopes=prop(role,'assignableScopes'); name=prop(role,'roleName'); desc=prop(role,'description','')
    if not isinstance(rid,str) or not _ROLE.fullmatch(rid):raise ValueError('Scope extension requires a verified scoped role definition ID')
    if not isinstance(name,str) or not name.strip() or desc is not None and not isinstance(desc,str):raise ValueError('Scope extension requires valid role name and description')
    if not isinstance(scopes,list) or not scopes or any(not isinstance(s,str) or not _SCOPE.fullmatch(s) for s in scopes):raise ValueError('Scope extension requires valid observed assignable scopes')
    if len(set(map(norm,scopes)))!=len(scopes) or sum(bool(re.fullmatch(_MG,s,re.I)) for s in scopes)>1:raise ValueError('Scope extension requires unique scopes and at most one management group')
    if not re.fullmatch(_SUB,sub,re.I) or norm(sub) in set(map(norm,scopes)):raise ValueError('Scope extension must add only the previously absent pilot subscription')
    before={'roleName':name,'description':desc or '', 'type':'CustomRole','permissions':[{k:copy.deepcopy(p.get(k,[])) for k in ('actions','notActions','dataActions','notDataActions')} for p in prop(role,'permissions')], 'assignableScopes':copy.deepcopy(scopes)}
    after=copy.deepcopy(before);after['assignableScopes'].append(sub)
    return {'properties':before},{'properties':after}


def valid_update(op,sub):
    """Independent graph check: exact append, same role, guarded restoration."""
    try:
        rb=op['rollback']; before=rb['body']['properties']; after=op['body']['properties']
        if set(op['body'])!={'properties'} or set(rb['body'])!={'properties'} or set(before)!=_FIELDS or set(after)!=_FIELDS:return False
        original={'id':op['resource_id'],'properties':before}
        want_before,want_after=payloads(original,sub)
        return (op['phase']=='prepare' and op['method']=='PUT' and op['api_version']=='2022-04-01' and rb['method']=='PUT' and rb['api_version']=='2022-04-01' and norm(rb['resource_id'])==norm(op['resource_id']) and rb.get('only_if_updated_by_run') is True and rb.get('requires_source_parent') is True and rb.get('requires_fresh_approval') is True and rb.get('requires_no_dependent_grants') is True and rb['body']==want_before and op['body']==want_after and op.get('shared_definition_update') is True and op.get('before_fingerprint')==digest(want_before))
    except (ValueError,TypeError,KeyError,AttributeError):return False
