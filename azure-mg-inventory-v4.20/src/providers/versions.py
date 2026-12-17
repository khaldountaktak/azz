"""Conservative single-version relocation from complete ARM version evidence.
The clone retains the selector and version, but future updates require GitOps sync.
"""
import re
from ..inventory import prop
from ..focused import norm

STABLE_VERSION=re.compile(r'\d+\.\d+\.\d+\Z')
VERSION=re.compile(r'(\d+)\.(\d+)\.(\d+)(-preview)?\Z')
SELECTOR=re.compile(r'(\d+)\.(\d+|\*)\.(\d+|\*)(-preview)?\Z')

def version_key(version):
    m=VERSION.fullmatch(version)
    if not m:raise ValueError('Unsupported version: '+str(version))
    return tuple(map(int,m.groups()[:3]))

FIELDS={'displayName','description','metadata','parameters','mode','policyRule','policyDefinitions','policyDefinitionGroups','policyType','version','externalEvaluationEnforcementSettings'}
READ_ONLY={'versions','effectiveDefinitionVersion','latestDefinitionVersion'}

def selector_matches(selector,version):
    if selector is None or selector=='':return True
    if not isinstance(selector,str) or not isinstance(version,str) or not VERSION.fullmatch(version):return False
    m=SELECTOR.fullmatch(selector)
    if not m or (m[2]=='*' and m[3]!='*'):return False
    v=VERSION.fullmatch(version)
    # Preview is an explicit channel, not an ordinary numeric patch.
    return m[4]==v[4] and all(x=='*' or x==y for x,y in zip(m.groups()[:3],v.groups()[:3]))

def comparable(row):
    p=row.get('properties')
    if not isinstance(p,dict):raise ValueError('Canonical ARM properties unavailable')
    if set(p)-FIELDS-READ_ONLY:raise ValueError('Unsupported versioned definition properties: '+', '.join(sorted(set(p)-FIELDS-READ_ONLY)))
    # Effective/latest member versions are read-only evidence, never sent in PUT.
    result={k:v for k,v in p.items() if k in FIELDS}
    if 'policyDefinitions' in result:
        result['policyDefinitions']=[{k:v for k,v in m.items() if k not in READ_ONLY} for m in result['policyDefinitions']]
    return result

def compare_version_bodies(base,row,prefix):
    # ARM maintains these audit keys separately on the logical definition
    # and version resources. Keep all author-supplied metadata significant.
    def normalized(item):
        body=comparable(item)
        meta=body.get('metadata')
        if isinstance(meta,dict):
            body['metadata']={k:v for k,v in meta.items() if k not in
                              ('createdBy','createdOn','updatedBy','updatedOn')}
        for field in ('description','metadata','parameters','policyDefinitionGroups','externalEvaluationEnforcementSettings'):
            if body.get(field) is None:body.pop(field,None)
        for field in ('parameters','metadata'):
            if body.get(field)=={}:body.pop(field)
        return body
    a,b=normalized(base),normalized(row)
    changed=sorted(k for k in set(a)|set(b) if k not in a or k not in b or a[k]!=b[k])
    if changed:
        raise ValueError(prefix+'base definition and canonical version payload differ: '+base['id']+' (different fields: '+', '.join(changed)+')')


def verified_single_version(d,selector=None,effective=None):
    e=d.get('_migration_version_evidence') or {}; rows=e.get('rows'); v=prop(d,'version')
    prefix='Version-selected custom definition needs verified version-preserving relocation: '
    if e.get('complete') is not True or not isinstance(rows,list) or len(rows)!=1 or not isinstance(v,str) or not STABLE_VERSION.fullmatch(v):
        raise ValueError(prefix+str(selector or v or d['id'])+'; complete singleton version evidence required (missing or multiple versions)')
    row=rows[0]; expected=norm(d['id']+'/versions/'+v)
    if norm(row.get('id'))!=expected or prop(row,'version')!=v:
        raise ValueError(prefix+'canonical version ID or version number differs: '+d['id'])
    compare_version_bodies(d,row,prefix)
    available=prop(d,'versions')
    if available is not None and available!=[v]:raise ValueError(prefix+'base version catalog differs: '+d['id'])
    if not selector_matches(selector,v) or (effective and effective!=v):raise ValueError(prefix+'selector/effective version does not match '+v)
    return v

# Analysis is deliberately independent of relocation. We can analyze an older
# built-in version without copying it or changing its assignment selector.
def analysis_version_value(row):
    """Recognize explicit built-in preview evidence in both ARM generations.

    Metadata is supplemental, never a substitute for conflicting version numbers.
    Raw API payloads remain intact; no inference from the selector or display name.
    """
    if not isinstance(row,dict):return None
    version=prop(row,'version');metadata=prop(row,'metadata',{}) or {}
    if str(prop(row,'policyType')).lower()!='builtin' or not isinstance(metadata,dict):return version
    legacy=metadata.get('version')
    if version is None and isinstance(legacy,str) and VERSION.fullmatch(legacy):
        version=legacy
    if not isinstance(version,str) or not VERSION.fullmatch(version):return version
    preview=metadata.get('preview')
    explicitly_true=preview is True or (isinstance(preview,str) and preview.strip().lower()=='true')
    explicitly_false=preview is False or (isinstance(preview,str) and preview.strip().lower()=='false')
    legacy_preview=isinstance(legacy,str) and legacy==version.removesuffix('-preview')+'-preview'
    if explicitly_false and (version.endswith('-preview') or legacy_preview):return None
    if STABLE_VERSION.fullmatch(version) and (explicitly_true or legacy_preview):return version+'-preview'
    return version


def reported_version_candidate(selector,effective):
    """Check the selector range without rewriting the version Azure reported."""
    if not isinstance(effective,str) or not VERSION.fullmatch(effective):
        raise ValueError('Unsupported reported effective version: '+repr(effective))
    if selector_matches(selector,effective):return effective
    if (isinstance(selector,str) and selector.endswith('-preview')
            and STABLE_VERSION.fullmatch(effective)
            and selector_matches(selector.removesuffix('-preview'),effective)):
        return effective
    raise ValueError('Reported effective version inconsistent with selector: '+repr(effective)+' / '+repr(selector))


NUMERIC_EFFECTIVE='AZURE_EFFECTIVE_NUMERIC_FOR_PREVIEW_SELECTOR'
PREVIEW_SELECTOR_STABLE_GRADUATION='PREVIEW_SELECTOR_MATCHED_STABLE_VERSION'


def _global_builtin(definition):
    return (str(prop(definition,'policyType')).lower()=='builtin'
            and re.fullmatch(r'/providers/microsoft\.authorization/policy(?:set)?definitions/[^/]+',
                             norm(definition.get('id'))) is not None)


def _numeric_selection(reference,definition,effective):
    """Bind an expanded ARM effective version to one built-in definition.

    A wildcard can survive the end of preview. Select the observed numeric
    version only when Azure supplied it for this reference. Exact preview
    pins and custom policies still require explicit preview evidence.
    """
    selector=prop(reference,'definitionVersion')
    bound=prop(reference,'policyDefinitionId')
    if bound and norm(bound)!=norm(definition.get('id')):
        raise ValueError('Effective version reference ID differs from definition ID')
    allow_numeric=bool(bound and _global_builtin(definition) and '*' in selector)
    preview=effective+'-preview'
    cache=definition.get('_migration_analysis_versions') or {}
    candidates=set()
    current=analysis_version_value(definition)
    bodies={}
    def observe(row,v):
        # Even two rows with the same version are ambiguous if their rules
        # differ. Ignore unrelated metadata and read-only expansion fields.
        fields=('policyRule','mode','parameters','policyDefinitions','externalEvaluationEnforcementSettings')
        body={k:prop(row,k) for k in fields}
        # Empty and omitted parameter maps are equivalent across ARM list/GET.
        # Preserve non-empty parameters and all other semantic fields.
        if body['parameters'] is None or body['parameters']=={}:
            body['parameters']=None
        if isinstance(body['policyDefinitions'],list):
            body['policyDefinitions']=[{k:x for k,x in m.items() if k not in READ_ONLY
                                        and (k!='parameters' or (x is not None and x!={}))}
                                       for m in body['policyDefinitions'] if isinstance(m,dict)]
        if body['policyRule'] is not None or body['policyDefinitions'] is not None:
            if v in bodies and bodies[v]!=body:
                raise ValueError('Conflicting duplicate rule bodies for effective version '+v)
            bodies[v]=body
        candidates.add(v)

    if current in (effective,preview) and prop(definition,'version'):
        observe(definition,current)
    if prop(definition,'version') in (effective,preview) and current is None:
        raise ValueError('Contradictory preview metadata for reported effective version '+effective)
    for v in (effective,preview):
        if v in cache:
            validate_version_payload(definition,cache[v],v)
            observe(cache[v],v)
    catalog=definition.get('_migration_analysis_catalog') or {}
    if catalog.get('complete') is True:
        for row in catalog.get('rows',[]):
            v=analysis_version_value(row)
            if v in (effective,preview):
                validate_version_payload(definition,row,v,require_body=False)
                observe(row,v)
    if len(candidates)>1:
        raise ValueError('Ambiguous effective version '+effective+' has both numeric and preview bodies')
    if preview in candidates or not allow_numeric:
        return preview,'REPORTED_NUMERIC_EFFECTIVE_PREVIEW_BODY_REQUIRED'
    return effective,NUMERIC_EFFECTIVE


def _check_numeric_body(definition,row,version):
    """Only use explicit ARM versions and complete payloads for this path."""
    if (not _global_builtin(definition) or str(prop(row,'policyType')).lower()!='builtin'
            or prop(row,'version')!=version or analysis_version_value(row)!=version):
        raise ValueError('Unverified built-in body for reported effective version '+version)
    if '/policysetdefinitions/' in norm(definition['id']):
        members=prop(row,'policyDefinitions')
        if not isinstance(members,list) or not members or not all(isinstance(m,dict) and m.get('policyDefinitionId') for m in members):
            raise ValueError('Missing initiative members for reported effective version '+version)
    else:
        rule=prop(row,'policyRule')
        if not isinstance(rule,dict) or not isinstance(rule.get('if'),dict) or not isinstance(rule.get('then'),dict) or not rule['then'].get('effect'):
            raise ValueError('Missing policy rule for reported effective version '+version)


def analysis_body(row):
    import copy
    version=analysis_version_value(row)
    if version is None or version==prop(row,'version'):return row
    result=copy.deepcopy(row)
    if 'version' in result or not isinstance(result.get('properties'),dict):result['version']=version
    else:result['properties']['version']=version
    return result

def analysis_version_number(reference, definition):
    if reference.get('_migration_analysis_member_version_error'):
        raise ValueError(reference['_migration_analysis_member_version_error'])
    selected=prop(reference,'definitionVersion'); effective=prop(reference,'effectiveDefinitionVersion'); current=analysis_version_value(definition)
    if not selected and not effective:return current,'CURRENT_CATALOG'
    if selected and (not isinstance(selected,str) or not SELECTOR.fullmatch(selected) or (SELECTOR.fullmatch(selected)[2]=='*' and SELECTOR.fullmatch(selected)[3]!='*')):
        raise ValueError('Unsupported policy version selector: '+repr(selected))
    if effective:
        candidate=reported_version_candidate(selected,effective)
        if not selector_matches(selected,candidate):
            return _numeric_selection(reference,definition,candidate)
        return candidate,'REPORTED_EFFECTIVE'
    if VERSION.fullmatch(selected):return selected,'EXACT_SELECTOR'
    if selector_matches(selected,current) and prop(definition,'version'):
        available=prop(definition,'versions')
        # A current body that matches a wildcard is sufficient only if its
        # reported version inventory does not show a newer compatible version.
        newer=any(isinstance(v,str) and VERSION.fullmatch(v) and (selector_matches(selected,v) or (selected.endswith('-preview') and STABLE_VERSION.fullmatch(v) and selector_matches(selected,v+'-preview'))) and version_key(v)>version_key(current) for v in available) if isinstance(available,list) else False
        if not newer:return current,'CATALOG_MATCHES_SELECTOR'
    evidence=definition.get('_migration_analysis_catalog') or definition.get('_migration_version_evidence') or {}
    if evidence.get('complete') is not True:
        candidate=(definition.get('_migration_analysis_declared_versions') or {}).get(selected)
        if selector_matches(selected,candidate):return candidate,'LATEST_COMPATIBLE_DECLARED_EXACT_BODY'
        raise ValueError('Version catalog unavailable for selector '+selected+' (current '+str(current)+')')
    rows=evidence.get('rows');versions={}
    if not isinstance(rows,list):raise ValueError('Version catalog unavailable for selector '+selected)
    for row in rows:
        version=analysis_version_value(row);validate_version_payload(definition,row,version,require_body=False)
        if selector_matches(selected,version):
            if version in versions and versions[version]!=row:raise ValueError('Conflicting duplicate catalog bodies for selector '+selected+' version '+version)
            versions[version]=row
    if not versions:
        declared=definition.get('_migration_analysis_declared_versions') or {}
        if selected in declared:
            candidate=declared[selected]
            if selector_matches(selected,candidate):return candidate,'LATEST_COMPATIBLE_DECLARED_EXACT_BODY'
        observed=sorted({str(analysis_version_value(row)) for row in rows})
        # A global built-in's wildcard preview channel can graduate to stable.
        # Project from the complete catalog only, without changing its selector.
        # A declared preview version must still be resolved via exact-body reads.
        # Exact pins, custom policies and reported effective versions use their
        # own evidence paths and never use this fallback.
        declared_versions=prop(definition,'versions')
        declared_preview=any(selector_matches(selected,v) for v in declared_versions) if isinstance(declared_versions,list) else False
        if selected.endswith('-preview') and '*' in selected and _global_builtin(definition) and not declared_preview:
            numeric_sel=selected.removesuffix('-preview')
            stable=[v for v in observed if STABLE_VERSION.fullmatch(v) and selector_matches(numeric_sel,v)]
            if stable:
                return max(stable,key=version_key),PREVIEW_SELECTOR_STABLE_GRADUATION
        raise ValueError('No compatible version in catalog for selector '+selected+'; observed versions: '+(', '.join(observed[:12]) or '(none)')+(' ...' if len(observed)>12 else ''))
    # Azure wildcard selectors auto-ingest minor and/or patch updates. This is
    # the projected selection from observed catalog, not proof of live evaluation.
    latest=max(versions,key=version_key)
    declared=prop(definition,'versions')
    if isinstance(declared,list):
        newer=[v for v in declared if isinstance(v,str) and selector_matches(selected,v) and version_key(v)>version_key(latest)]
        if newer:
            candidate=max(newer,key=version_key)
            if (definition.get('_migration_analysis_declared_versions') or {}).get(selected)==candidate:return candidate,'LATEST_COMPATIBLE_DECLARED_EXACT_BODY'
            raise ValueError('Version catalog unavailable for selector '+selected+' (newer explicitly declared version not returned: '+candidate+')')
    return latest,'LATEST_COMPATIBLE_CATALOG'


def validate_version_payload(definition,row,version,require_body=True):
    if not isinstance(version,str) or not VERSION.fullmatch(version) or not isinstance(row,dict):raise ValueError('Unsupported or invalid version catalog entry')
    expected=norm(definition['id']+'/versions/'+version); actual=norm(row.get('id'))
    # Some built-in API responses include a subscription prefix. Only allow
    # that documented representation for a globally identified built-in.
    # Documented GET route uses numeric version path; a built-in preview
    # payload may explicitly report the preview suffix while its ID is numeric.
    # Never infer the preview channel from a stable payload.
    expected_ids={expected}
    if version.endswith('-preview') and str(prop(definition,'policyType')).lower()=='builtin' and str(prop(row,'policyType')).lower()=='builtin' and analysis_version_value(row)==version:
        expected_ids.add(expected.removesuffix('-preview'))
    if actual not in expected_ids:
        builtin_prefix=re.fullmatch(r'/subscriptions/[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}(/providers/microsoft\.authorization/.*)',actual)
        if not (builtin_prefix and expected.startswith('/providers/microsoft.authorization/') and str(prop(definition,'policyType')).lower()=='builtin' and str(prop(row,'policyType')).lower()=='builtin' and builtin_prefix[1] in expected_ids):raise ValueError('Version response ID mismatch: '+actual+' expected '+expected)
    if prop(definition,'policyType') and prop(row,'policyType') and str(prop(definition,'policyType')).lower()!=str(prop(row,'policyType')).lower():raise ValueError('Version payload policy type differs from base definition')
    if analysis_version_value(row)!=version:raise ValueError('Version payload number or preview channel mismatch: '+version)
    if require_body:
        if '/policysetdefinitions/' in norm(definition['id']):
            if not isinstance(prop(row,'policyDefinitions'),list):raise ValueError('Selected initiative version body unavailable: '+version)
        elif not isinstance(prop(row,'policyRule'),dict) or not isinstance(prop(row,'policyRule').get('then'),dict):raise ValueError('Selected policy version body unavailable: '+version)
    return row


def analysis_definition(reference,definition):
    version,origin=analysis_version_number(reference,definition)
    if origin in (NUMERIC_EFFECTIVE,PREVIEW_SELECTOR_STABLE_GRADUATION):
        if version==analysis_version_value(definition) and prop(definition,'version')==version:
            _check_numeric_body(definition,definition,version)
            return analysis_member_overlay(definition),origin
        row=(definition.get('_migration_analysis_versions') or {}).get(version)
        if not row:
            raise ValueError('Missing exact built-in body for selected version '+version+' (selector '+prop(reference,'definitionVersion')+', catalog '+str(prop(definition,'version'))+')')
        validate_version_payload(definition,row,version)
        _check_numeric_body(definition,row,version)
        return {**analysis_member_overlay(row),'id':definition['id']},origin
    if origin=='CURRENT_CATALOG' or (version==analysis_version_value(definition) and origin!='LATEST_COMPATIBLE_DECLARED_EXACT_BODY'):
        return analysis_body(analysis_member_overlay(definition)),origin
    rows=definition.get('_migration_analysis_versions',{})
    row=rows.get(version)
    if not row:
        raise ValueError('Selected version body unavailable: selector='+str(prop(reference,'definitionVersion'))+' effective='+str(prop(reference,'effectiveDefinitionVersion'))+' required='+str(version)+' catalog='+str(prop(definition,'version')))
    validate_version_payload(definition,row,version)
    # Keep logical definition ID for policy comparisons; version body and its
    # original ID stay in private evidence, never sent to compiler as a clone.
    return {**analysis_body(analysis_member_overlay(row)),'id':definition['id']},origin


def analysis_member_overlay(definition):
    """Use independently observed member effective versions only for analysis."""
    evidence=definition.get('_migration_analysis_effective_members') or {}
    failures=definition.get('_migration_analysis_effective_member_failures') or {}
    if not evidence and not failures:return definition
    import copy
    result=copy.deepcopy(definition)
    for member in prop(result,'policyDefinitions',[]) or []:
        reference=member.get('policyDefinitionReferenceId')
        if reference in failures:member['_migration_analysis_member_version_error']=failures[reference]
        effective=evidence.get(reference)
        if effective and not member.get('effectiveDefinitionVersion'):
            reported_version_candidate(member.get('definitionVersion'),effective)
            member['effectiveDefinitionVersion']=effective
    return result


def verified_member_versions(base,expanded,member_failures=None):
    """Accept only effective member evidence on the same definition/body/version.
    Other structural changes are not silently substituted into the baseline.
    """
    if norm(base.get('id'))!=norm(expanded.get('id')) or analysis_version_value(base)!=analysis_version_value(expanded) or not analysis_version_value(base):
        raise ValueError('Expanded initiative identity or version differs from catalog')
    if str(prop(base,'policyType')).lower()!='builtin' or str(prop(expanded,'policyType')).lower()!='builtin':raise ValueError('Only built-in analysis evidence is supported here')
    old=prop(base,'policyDefinitions',[]) or [];new=prop(expanded,'policyDefinitions',[]) or []
    def index(rows):
        out={m.get('policyDefinitionReferenceId'):m for m in rows}
        if None in out or len(out)!=len(rows):raise ValueError('Missing or duplicate member reference ID')
        return out
    x,y=index(old),index(new)
    def semantic(m):return {k:v for k,v in m.items() if k not in READ_ONLY}
    if set(x)!=set(y) or any(semantic(x[k])!=semantic(y[k]) for k in x):raise ValueError('Expanded initiative member configuration differs from catalog')
    # Compare relevant initiative parameter contract too.
    if (prop(base,'parameters',{}) or {})!=(prop(expanded,'parameters',{}) or {}):raise ValueError('Expanded initiative parameters differ from catalog')
    result={}
    for k,m in x.items():
        v=y[k].get('effectiveDefinitionVersion')
        if v:
            try:
                observed=reported_version_candidate(m.get('definitionVersion'),v)
                if m.get('effectiveDefinitionVersion') and reported_version_candidate(m.get('definitionVersion'),m['effectiveDefinitionVersion'])!=observed:raise ValueError('Inconsistent expanded effective version for member '+k)
                result[k]=v
            except ValueError as exc:
                if member_failures is None:raise
                member_failures.append({'member':k,'reason':str(exc)})
    return result


def verified_relocation_catalog(d,selector=None,effective=None):
    """Complete stable custom history, including canonical base/body evidence.

    This is a conservative compilation contract, not live API support proof.
    Preview custom histories, mixed/ambiguous catalogs, more than four versions,
    and effective-version drift are intentionally not migrated by this strategy.
    """
    ev=d.get('_migration_version_evidence') or {};rows=ev.get('rows');current=prop(d,'version')
    if ev.get('complete') is not True or not isinstance(rows,list) or not rows:
        return [(verified_single_version(d,selector,effective),d)]
    if any((prop(x,'metadata',{}) or {}).get('preview') is True for x in [d]+rows if isinstance(x,dict) and isinstance(prop(x,'metadata',{}),dict)):raise ValueError('Custom preview version relocation requires separate live evidence; no stable substitution')
    if len(rows)==1:return [(verified_single_version(d,selector,effective),d)]
    prefix='Version-selected custom definition needs verified version-preserving relocation (multiple versions): '
    if str(prop(d,'policyType')).lower()!='custom' or len(rows)>4 or not isinstance(current,str) or not STABLE_VERSION.fullmatch(current):raise ValueError(prefix+'only complete stable custom catalogs of up to four versions supported')
    values={}
    for row in rows:
        v=prop(row,'version')
        if not isinstance(v,str) or not STABLE_VERSION.fullmatch(v) or v in values:raise ValueError(prefix+'invalid, preview or duplicate version')
        validate_version_payload(d,row,v);comparable(row)
        if str(prop(row,'policyType')).lower()!='custom' or prop(row,'externalEvaluationEnforcementSettings'):raise ValueError(prefix+'unsupported policy type or external evaluation settings')
        values[v]=row
    versions=sorted(values,key=version_key)
    observed=prop(d,'versions')
    if not isinstance(observed,list) or len(observed)!=len(values) or set(observed)!=set(values) or current!=versions[-1]:
        raise ValueError(prefix+'base/latest body or declared version inventory does not match the complete catalog')
    compare_version_bodies(d,values[current],prefix)
    compatible=[v for v in versions if selector_matches(selector,v)]
    if not compatible or (effective and effective!=compatible[-1]):raise ValueError(prefix+'effective version is not the selected version of the preserved catalog')
    return [(v,values[v]) for v in versions]


def with_planned_version(base, version_row):
    """Return a logical base plus its exact planned version bodies.
    Creation order is ascending; this helper models the declared catalog.
    """
    import copy
    version=prop(version_row,'version');rid=base['id']
    if not isinstance(version,str) or not STABLE_VERSION.fullmatch(version):raise ValueError('Invalid planned stable version')
    previous=prop(base,'version')
    if not previous or not STABLE_VERSION.fullmatch(previous) or version_key(version)<=version_key(previous):raise ValueError('Version creation order must be ascending')
    rows=copy.deepcopy(base.get('_migration_analysis_versions') or {})
    if not rows:
        rows[previous]={'id':rid+'/versions/'+previous,'properties':copy.deepcopy(base['properties'])}
    rows[version]=copy.deepcopy(version_row)
    result={'id':rid,'properties':copy.deepcopy(version_row['properties'])}
    result['properties']['versions']=sorted(rows,key=version_key)
    result['_migration_analysis_versions']=rows
    result['_migration_analysis_catalog']={'complete':True,'rows':[rows[v] for v in sorted(rows,key=version_key)]}
    return result
