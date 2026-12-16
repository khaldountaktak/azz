"""Versioned, private migration input contract. No credentials or executable settings."""
import re
import uuid
from .profile import normalize_profile

REQUIRED={'tenant','subscription','source_management_group','target_management_group'}
OPTIONAL={'schema_version','topology_root','workers','profile'}
MG=re.compile(r'[A-Za-z0-9_.()-]{1,90}\Z')

def group_id(value):
    if not isinstance(value,str) or not MG.fullmatch(value) or value.upper().startswith(('EXACT_','YOUR_','REPLACE_','PLACEHOLDER')) or value.upper() in ('SOURCE_MG_ID','TARGET_MG_ID','TOPOLOGY_ROOT'):
        raise ValueError('Expected an actual Management Group ID, not a placeholder or display name')
    return value

def normalize_request(value):
    if not isinstance(value,dict) or not REQUIRED <= set(value) or set(value)-REQUIRED-OPTIONAL:
        raise ValueError('Request requires tenant, subscription, source_management_group, target_management_group; optional topology_root, workers, profile, schema_version')
    if type(value.get('schema_version',1)) is not int or value.get('schema_version',1)!=1:raise ValueError('Unsupported request schema_version')
    def guid(key):
        if not isinstance(value[key],str):raise ValueError(key+' must be a UUID string')
        return str(uuid.UUID(value[key]))
    workers=value.get('workers',4)
    if type(workers) is not int or not 1<=workers<=8:raise ValueError('workers must be an integer from 1 to 8')
    source=group_id(value['source_management_group']);target=group_id(value['target_management_group'])
    root=value.get('topology_root');root=group_id(root) if root is not None else None
    if source.lower()==target.lower():raise ValueError('Subscription is already at the requested destination; no migration is needed')
    profile=normalize_profile(value.get('profile'))
    if profile['allowed_target_management_groups'] and target.lower() not in profile['allowed_target_management_groups']:raise ValueError('Destination excluded by planning profile')
    return dict(schema_version=1,tenant=guid('tenant'),subscription=guid('subscription'),source_management_group=source,target_management_group=target,topology_root=root,workers=workers,profile=profile)
