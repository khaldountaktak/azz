"""Versioned tenant-independent planning constraints. No executable expressions."""
import copy
import re

DEFAULT = {
    'schema_version': 1,
    'max_snapshot_age_hours': 24,
    'max_fresh_age_minutes': 60,
    # Proposal-first: no per-object approval is required to describe an exact grant.
    # The entire plan remains NOT_APPROVED and execution is disabled.
    'review_each_access_change': False,
    'discover_branch_children': True,
    'allow_explicit_policy_loss': False,
    'allow_custom_policy_cloning': True,
    'allow_privileged_grant_decisions': True,
    'allow_admin_access_decisions': True,
    'allow_custom_role_cloning': True,
    'allow_custom_role_scope_extension': True,
    'allow_retained_role_replacement_decisions': True,
    'recreate_lost_policy_assignments': False,
    'allow_cross_id_policy_reuse': True,
    'allow_equivalent_role_reuse': True,
    'allow_equivalent_definition_remap': True,
    'allowed_target_management_groups': [],
}


def normalize_profile(profile=None):
    if profile is None:
        return copy.deepcopy(DEFAULT)
    if not isinstance(profile, dict) or set(profile)-set(DEFAULT):
        raise ValueError('Unknown planning profile field or invalid profile object')
    p = {**copy.deepcopy(DEFAULT), **copy.deepcopy(profile)}
    if type(p['schema_version']) is not int or p['schema_version'] != 1:
        raise ValueError('Unsupported profile schema_version')
    for key, maximum in [('max_snapshot_age_hours', 24), ('max_fresh_age_minutes', 60)]:
        if type(p[key]) is not int or not 1 <= p[key] <= maximum:
            raise ValueError(key+' must be an integer from 1 to '+str(maximum))
    for key in ('recreate_lost_policy_assignments','review_each_access_change','discover_branch_children','allow_explicit_policy_loss','allow_custom_policy_cloning','allow_custom_role_cloning','allow_custom_role_scope_extension','allow_privileged_grant_decisions','allow_admin_access_decisions','allow_retained_role_replacement_decisions','allow_cross_id_policy_reuse','allow_equivalent_role_reuse','allow_equivalent_definition_remap'):
        if type(p[key]) is not bool:
            raise ValueError(key+' must be boolean')
    allowed=p['allowed_target_management_groups']
    if not isinstance(allowed,list) or any(not isinstance(x,str) or not re.fullmatch(r'[A-Za-z0-9_.()-]{1,90}',x) for x in allowed):
        raise ValueError('Target allowlist must contain Management Group IDs')
    p['allowed_target_management_groups']=sorted(set(x.lower() for x in allowed))
    return p
