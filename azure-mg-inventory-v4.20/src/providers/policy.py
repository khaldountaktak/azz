"""Conservative policy normalization; equality is limited to the supported subset.
No general Azure policy equivalence claim, no dynamic expression evaluation.
"""
from ..focused import norm, within, MG
from ..inventory import prop
from ..conflicts import expand, params, resolve, same_assignment_configuration
from ..review import digest

STATELESS={'deny','audit','disabled'}

def versioned(d):
    return bool(prop(d,'version') or prop(d,'versions') or (prop(d,'metadata',{}) or {}).get('version'))

def definition_signature(d):
    # Definition remapping is stronger than assignment equivalence: the full parameter
    # contract and rule must match, without version lifecycle or initiative differences.
    if str(prop(d,'policyType')).lower()!='custom' or versioned(d) or prop(d,'policyDefinitions') is not None:
        return None
    if not prop(d,'mode') or not prop(d,'policyRule'): return None
    return digest([prop(d,'mode'),prop(d,'parameters',{}) or {},prop(d,'policyRule')])

def equivalent_definition(d,catalog,available):
    sig=definition_signature(d)
    if sig is None:return None
    return next((x for x in sorted(catalog,key=lambda x:norm(x['id'])) if norm(x['id'])!=norm(d['id']) and available(x['id']) and definition_signature(x)==sig),None)

def normalized_assignment(a, definitions):
    """Only a resolved single stateless policy, with known applicability fields.
    Deliberately refuse cross-ID comparison for initiatives, selectors, overrides,
    version selectors, identities, or unsupported expression syntax.
    """
    d=next((x for x in definitions if norm(x['id'])==norm(prop(a,'policyDefinitionId'))),None)
    if not d or str(prop(d,'policyType')).lower()!='custom' or versioned(d) or prop(d,'policyDefinitions') is not None: return None
    if a.get('identity') or any(prop(a,k) for k in ('definitionVersion','effectiveDefinitionVersion','resourceSelectors','overrides')):return None
    if prop(a,'assignmentType','Custom') not in ('Custom','NotSpecified',None,''):return None
    if str(prop(d,'mode')).lower() not in ('all','indexed'):return None
    supplied=prop(a,'parameters',{}) or {}; declared={k.lower() for k in (prop(d,'parameters',{}) or {})}
    if not isinstance(supplied,dict) or any(k.lower() not in declared or not isinstance(v,dict) or 'value' not in v for k,v in supplied.items()):return None
    if set(params(d,supplied))!=declared:return None
    try: rule=resolve(prop(d,'policyRule',{}),params(d,supplied))
    except (ValueError,TypeError):return None
    # Restrict to literal supported boolean predicates. Unknown fields/functions
    # are not normalized by guessing. Exact field names and values are retained.
    def predicate(x):
        if not isinstance(x,dict):return False
        if len(x)==1:
            k,v=next(iter(x.items()))
            if k in ('allOf','anyOf'):return isinstance(v,list) and bool(v) and all(predicate(y) for y in v)
            if k=='not':return predicate(v)
        if len(x)!=2 or not isinstance(x.get('field'),str):return False
        k=next((y for y in x if y!='field'),None)
        return k in ('equals','notEquals','in','notIn','exists') and (isinstance(x[k],(str,int,float,bool)) or isinstance(x[k],list) and all(isinstance(z,(str,int,float,bool)) for z in x[k]))
    if set(rule)!={'if','then'} or not predicate(rule['if']) or set(rule['then'])!={'effect'} or str(rule['then']['effect']).lower() not in STATELESS:return None
    return {'mode':prop(d,'mode'),'rule':rule,'enforcement':str(prop(a,'enforcementMode') or 'Default').lower(),'exclusions':sorted(norm(x) for x in prop(a,'notScopes',[]) or [])}

def compare_assignment(a,b,definitions):
    if prop(a,'effectiveDefinitionVersion')!=prop(b,'effectiveDefinitionVersion'):return 'UNKNOWN'
    if same_assignment_configuration(a,b,definitions):return 'IDENTICAL_CONFIGURATION'
    x,y=normalized_assignment(a,definitions),normalized_assignment(b,definitions)
    if x is not None and x==y:return 'EQUIVALENT_SUPPORTED_SUBSET'
    return 'UNKNOWN'

def project_for_pilot(row,bundle,stage):
    """Normalize exclusions only where membership can be established.
    None means excluded or unknown scope; never a reuse candidate.
    """
    a=bundle['analysis'];sub='/subscriptions/'+a['subscription'];parents={norm(n['id']):norm(n.get('parent')) for n in bundle['topology'] or []};anc={norm(sub),norm(MG+bundle['metadata']['tenant_id']),'/'};key=norm(MG+a['source' if stage=='source' else 'target'])
    while key in parents and key not in anc:anc.add(key);key=parents[key]
    exclusions=[]
    for scope in prop(row,'notScopes',[]) or []:
        k=norm(scope)
        if k in anc or within(sub,k):return None
        if within(k,sub):exclusions.append(scope)
        elif k.startswith('/subscriptions/'):continue
        elif k in parents:continue
        else:return None
    return {**row,'notScopes':exclusions}


def compare_projected(a,b,bundle,definitions=None):
    left=project_for_pilot(a,bundle,'source');right=project_for_pilot(b,bundle,'target')
    if left is None or right is None:return 'UNKNOWN'
    return compare_assignment(left,right,bundle['definitions'] if definitions is None else definitions)

class PolicyProvider:
    kind='policies'
    def candidates(self,source,future,bundle,covers,exrefs):
        from ..identity_access import identity_need, idle_identity_issue, remediation_match
        if norm(source['id']) in exrefs:return []
        need=identity_need(source,bundle['definitions'])
        if need=='UNKNOWN':return []
        kind=str((source.get('identity') or {}).get('type','none')).lower()
        if need=='UNNEEDED' and kind!='userassigned' and idle_identity_issue(bundle,source):return []
        result=[]
        for c in future:
            if not covers(c) or norm(c['id']) in exrefs:continue
            if (prop(source,'nonComplianceMessages') or [])!=(prop(c,'nonComplianceMessages') or []):continue
            relation=compare_projected(source,c,bundle)
            if relation=='UNKNOWN' or identity_need(c,bundle['definitions'])!=need:continue
            links={}
            if need=='REQUIRED' or kind=='userassigned':
                if relation!='IDENTICAL_CONFIGURATION':continue
                links=remediation_match(bundle,source,c)
            result.append(dict(strategy='REUSE' if links is not None else 'REVIEW',
                               candidate=c['id'],relation=relation,grant_links=links or {},
                               priority=2 if links is None else int(relation!='IDENTICAL_CONFIGURATION')))
        return sorted(result,key=lambda x:(x['priority'],norm(x['candidate'])))
