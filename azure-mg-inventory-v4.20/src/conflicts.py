"""Conservative static screening; never an Azure policy evaluation."""
import re, json, hashlib
from itertools import combinations
from .inventory import prop
from .focused import norm, within, MG

PARAM = re.compile(r"^\[parameters\('([^']+)'\)\]$", re.I)
def resolve(v, params):
    if isinstance(v,str) and v.startswith('['):
        m=PARAM.fullmatch(v)
        if m and m[1].lower() in params: return params[m[1].lower()]
        raise ValueError('Unresolved expression: '+v)
    if isinstance(v,list): return [resolve(x,params) for x in v]
    if isinstance(v,dict): return {k:resolve(x,params) for k,x in v.items()}
    return v

def params(d, supplied):
    out={k.lower():v['defaultValue'] for k,v in (prop(d,'parameters',{}) or {}).items() if 'defaultValue' in v}
    out.update({k.lower():v['value'] for k,v in (supplied or {}).items() if isinstance(v,dict) and 'value' in v})
    return out

EFFECTS={'append','audit','auditifnotexists','deny','denyaction','deployifnotexists','disabled','manual','modify','mutate','addtonetworkgroup'}

def effect_override(assignment, member, initiative, effect, definition, raw_effect):
    """Resolve only global or member-reference policyEffect overrides.
    Location-dependent or overlapping different overrides remain unknown.
    Never mutate the observed assignment or infer applicability from display names.
    """
    overrides=prop(assignment,'overrides') or []
    if not overrides:return effect
    if not isinstance(overrides,list):raise ValueError('Assignment overrides require manual evaluation (invalid array)')
    chosen=[]
    for o in overrides:
        if not isinstance(o,dict) or str(o.get('kind','')).lower()!='policyeffect':raise ValueError('Assignment overrides require manual evaluation (unsupported override kind)')
        selectors=o.get('selectors') or []
        if not isinstance(selectors,list):raise ValueError('Assignment overrides require manual evaluation (invalid selectors)')
        applies=True
        for sel in selectors:
            if not isinstance(sel,dict) or sel.get('kind')!='policyDefinitionReferenceId' or not initiative or not member or set(sel)-{'kind','in','notIn'} or ('in' in sel)==('notIn' in sel):
                raise ValueError('Assignment overrides require manual evaluation (unsupported selector)')
            vals=sel.get('in',sel.get('notIn'))
            if not isinstance(vals,list) or not vals or not all(isinstance(v,str) and v for v in vals):raise ValueError('Assignment overrides require manual evaluation (invalid reference IDs)')
            applies=applies and ((member in vals) if 'in' in sel else (member not in vals))
        if applies:
            v=o.get('value')
            if not isinstance(v,str) or v.lower() not in EFFECTS:raise ValueError('Assignment overrides require manual evaluation (invalid effect)')
            m=PARAM.fullmatch(raw_effect) if isinstance(raw_effect,str) else None
            if m:
                pd=next((x for k,x in (prop(definition,'parameters') or {}).items() if k.lower()==m[1].lower()),{})
                allowed=pd.get('allowedValues')
                if allowed is not None and (not isinstance(allowed,list) or v.lower() not in {str(x).lower() for x in allowed}):raise ValueError('Assignment overrides require manual evaluation (effect not in allowedValues)')
            chosen.append(v.lower())
    if len(set(chosen))>1:raise ValueError('Assignment overrides require manual evaluation (multiple different applicable effects)')
    return chosen[0] if chosen else effect

def expand(rows, definitions):
    ds={norm(d['id']):d for d in definitions}; rules=[]; unknown=[]
    for a in rows:
        aid=a['id']; did=prop(a,'policyDefinitionId'); d=ds.get(norm(did))
        try:
            if not d: raise ValueError('Definition unavailable: '+str(did))
            from .providers.versions import analysis_definition
            d,definition_origin=analysis_definition(a,d)
            ap=params(d,prop(a,'parameters',{})); members=prop(d,'policyDefinitions')
            if members is None: members=[{'policyDefinitionId':did,'parameters':prop(a,'parameters',{})}]; initiative=False
            else: initiative=True
            for m in members:
                try:
                    md=ds.get(norm(m.get('policyDefinitionId'))) if initiative else d
                    if not md: raise ValueError('Member definition unavailable: '+str(m.get('policyDefinitionId')))
                    if initiative: md,member_origin=analysis_definition(m,md)
                    else: member_origin=definition_origin
                    mp=params(md,resolve(m.get('parameters',{}),ap) if initiative else m.get('parameters',{}))
                    rule=prop(md,'policyRule',{}); then=rule.get('then',{}); effect=resolve(then.get('effect'),mp)
                    if not isinstance(effect,str): raise ValueError('Unknown effect (missing or non-string effect expression: '+repr(then.get('effect'))+')')
                    original_effect=effect.lower()
                    effect=effect_override(a,m.get('policyDefinitionReferenceId',''),initiative,effect,md,then.get('effect'))
                    rules.append(dict(assignment=aid,member=m.get('policyDefinitionReferenceId',''),definition=md['id'],scope=prop(a,'scope'),effect=effect.lower(),condition=rule.get('if'),parameters=mp,details=then.get('details'),mode=prop(md,'mode'),enforcement=prop(a,'enforcementMode','Default'),exclusions=prop(a,'notScopes',[]),selectors=prop(a,'resourceSelectors',[]),version=prop(a,'definitionVersion'),member_version=m.get('definitionVersion'),resolved_version=prop(md,'version'),resolved_initiative_version=prop(d,'version') if initiative else None,version_resolution=member_origin,initiative_version_resolution=definition_origin if initiative else None,original_effect=original_effect,override_changed_effect=(original_effect!=effect.lower()),override_evaluated=bool(prop(a,'overrides'))))
                except ValueError as exc: unknown.append(dict(assignment=aid,member=m.get('policyDefinitionReferenceId',''),definition=m.get('policyDefinitionId'),selector=prop(m,'definitionVersion') if initiative else prop(a,'definitionVersion'),effective_version=prop(m,'effectiveDefinitionVersion') if initiative else prop(a,'effectiveDefinitionVersion'),reason=str(exc)))
        except ValueError as exc: unknown.append(dict(assignment=aid,definition=did,selector=prop(a,'definitionVersion'),effective_version=prop(a,'effectiveDefinitionVersion'),reason=str(exc)))
    return rules,unknown

def constraints(r):
    # Normalize simple equivalent allowlists. Preserve other allOf terms as guards.
    c=r['condition']
    if r['effect']!='deny' or not isinstance(c,dict): return None
    def allowlist(term):
        if not isinstance(term,dict): return None
        negated=set(term)=={'not'}
        inner=term['not'] if negated else term
        if not isinstance(inner,dict) or not isinstance(inner.get('field'),str): return None
        many,single=('in','equals') if negated else ('notIn','notEquals')
        if set(inner)=={'field',many}: return inner['field'],inner[many],False
        if set(inner)=={'field',single}: return inner['field'],inner[single],True
    terms=c['allOf'] if set(c)=={'allOf'} else [c]
    if not isinstance(terms,list):return None
    matches=[(term,allowlist(term)) for term in terms]
    # Prefer the original list predicate when a scalar guard also exists.
    options=[(term,item) for term,item in matches if item and not item[2]] or [
        (term,item) for term,item in matches if item]
    if len(options)!=1:return None
    term,(field,raw,single)=options[0]
    try:
        values=resolve(raw,r['parameters'])
        guard=sorted(json.dumps(resolve(x,r['parameters']),sort_keys=True) for x in terms if x is not term)
    except ValueError:return None
    if single:values=[values]
    if not isinstance(values,list) or not all(isinstance(x,str) for x in values):return None
    return field.lower(),set(x.lower() for x in values),guard

def writes(r):
    if r['effect'] not in ('modify','append'): return []
    d=r['details']; ops=d.get('operations',[]) if isinstance(d,dict) else d if isinstance(d,list) else []
    result=[]
    for op in ops:
        try:
            f=resolve(op.get('field'),r['parameters']); v=resolve(op.get('value'),r['parameters'])
            if isinstance(f,str): result.append((f.lower(),op.get('operation','append').lower(),v))
        except ValueError: pass
    return result

def overlap(a,b):
    x,y=a['scope'],b['scope']
    if not x or not y: return True
    if any(within(y,s) for s in a.get('exclusions',[]) or [] if s) or any(within(x,s) for s in b.get('exclusions',[]) or [] if s): return False
    if norm(x).startswith('/subscriptions/') and norm(y).startswith('/subscriptions/'): return within(x,y) or within(y,x)
    return True # MG rows are projected ancestors; applicability still conditional

def scan(rules):
    findings=[]; active=[r for r in rules if r['effect'] in ('deny','modify','append') and str(r['enforcement']).lower()!='donotenforce']
    active.sort(key=lambda r:(r['assignment'].lower(),r['member']))
    for a,b in combinations(active,2):
        if not overlap(a,b): continue
        ca,cb=constraints(a),constraints(b); code=None; evidence={}; severity='HIGH'
        if ca and cb and ca[0]==cb[0] and ca[2]==cb[2] and not ca[1]&cb[1]:
            code='DISJOINT_DENY'; evidence=dict(field=ca[0],allowed_a=sorted(ca[1]),allowed_b=sorted(cb[1]),intersection=[],shared_guards=ca[2])
        else:
            for f,op,v in writes(a):
                for g,oq,w in writes(b):
                    if f==g and (v!=w or (op=='remove')!=(oq=='remove')):
                        code='CONTRADICTORY_WRITE'; evidence=dict(field=f,operation_a=op,value_a=v,operation_b=oq,value_b=w)
        if code:
            ids=sorted([(a['assignment'].lower(),a['member']),(b['assignment'].lower(),b['member'])]); fid=hashlib.sha256(json.dumps([code,ids,evidence],sort_keys=True).encode()).hexdigest()[:16]
            findings.append(dict(id=fid,category=code,severity=severity,assignments=[a['assignment'],b['assignment']],members=[a['member'],b['member']],evidence=evidence,limitations='Potential overlap only. Verify rule conditions, modes, exclusions, selectors, exemptions, versions and resource applicability.',recommendation='Review both policies and agree compatible governance; do not disable or exempt automatically.'))
    groups={}
    for rule in active:
        c=constraints(rule)
        if c and not rule.get('selectors') and not rule.get('exclusions'):
            key=(norm(rule.get('scope')),c[0],tuple(c[2]),str(rule.get('mode')).lower())
            groups.setdefault(key,[]).append((rule,c[1]))
    for key,items in sorted(groups.items()):
        if len(items)<3 or any(not x[1]&y[1] for x,y in combinations(items,2)): continue
        common=set.intersection(*(v for _,v in items))
        if common: continue
        ids=[(r['assignment'].lower(),r['member']) for r,_ in items]
        evidence={'field':key[1],'allowed_sets':sorted([sorted(v) for _,v in items]),'intersection':[],'shared_guards':list(key[2])}
        fid=hashlib.sha256(json.dumps(['MULTI_DENY_EMPTY_INTERSECTION',ids,evidence],sort_keys=True).encode()).hexdigest()[:16]
        findings.append(dict(id=fid,category='MULTI_DENY_EMPTY_INTERSECTION',severity='HIGH',assignments=[r['assignment'] for r,_ in items],members=[r['member'] for r,_ in items],evidence=evidence,limitations='Potential n-way overlap at same projected scope. Resource applicability, exemptions and versions require validation.',recommendation='Resolve the combined restrictions with the governance owner; no automatic removal.'))
    return findings

def same_assignment_configuration(a,b,definitions):
    """Strict same-definition match with parameter defaults resolved, not semantic proof."""
    did=norm(prop(a,'policyDefinitionId'))
    if did!=norm(prop(b,'policyDefinitionId')): return False
    definition=next((x for x in definitions if norm(x['id'])==did),None)
    if definition is None: return False
    if str(prop(a,'enforcementMode') or 'Default').lower()!=str(prop(b,'enforcementMode') or 'Default').lower(): return False
    if sorted(norm(x) for x in prop(a,'notScopes',[]) or [])!=sorted(norm(x) for x in prop(b,'notScopes',[]) or []): return False
    if any((prop(a,k) or [])!=(prop(b,k) or []) for k in ('resourceSelectors','overrides')): return False
    if prop(a,'definitionVersion')!=prop(b,'definitionVersion'): return False
    if (prop(a,'assignmentType') or 'Custom')!=(prop(b,'assignmentType') or 'Custom'): return False
    from .providers.versions import analysis_definition
    try:
        da,_=analysis_definition(a,definition); db,_=analysis_definition(b,definition)
    except ValueError: return False
    if prop(da,'version')!=prop(db,'version'): return False
    definition=da
    declared={k.lower() for k in (prop(definition,'parameters',{}) or {})}
    for r in (a,b):
        supplied=prop(r,'parameters',{}) or {}
        if not isinstance(supplied,dict) or any(k.lower() not in declared or not isinstance(v,dict) or 'value' not in v for k,v in supplied.items()): return False
        if set(params(definition,supplied))!=declared: return False
    return params(definition,prop(a,'parameters',{}))==params(definition,prop(b,'parameters',{}))


def assess(analysis,definitions):
    d=(analysis or {}).get('delta',{}).get('policies',{})
    if d.get('status')!='observed-projection': return dict(status='UNKNOWN',findings=[],unknown=[{'reason':'Policy projection unavailable'}],manual=['Collect complete policy projection.'],equivalence=[])
    retained=d.get('retained',[]); lost=d.get('lost',[]); gained=d.get('gained',[])
    before,ub=expand(retained+lost,definitions); after,ua=expand(retained+gained,definitions); prep,up=expand(retained+lost+gained,definitions)
    f0=scan(before); f1=scan(after); f2=scan(prep); old={f['id'] for f in f0}; future={f['id'] for f in f1}
    for f in f0: f['stage']='CURRENT'
    for f in f1: f['stage']='PROJECTED_EXISTING' if f['id'] in old else 'PROJECTED_NEW'
    for f in f2: f['stage']='HYPOTHETICAL_OVERLAP'
    f2=[f for f in f2 if f['id'] not in old|future]
    # Compare exact configuration candidates, not semantic equivalence.
    eq=[]
    for a in lost:
        for b in retained+gained:
            if same_assignment_configuration(a,b,definitions):
                eq.append(dict(source=a['id'],candidate=b['id'],status='REVIEW_CANDIDATE',reason='Matching definition ID, normalized assignment settings and resolved parameter defaults; verify applicability, resolved versions and exemptions.'))
    return dict(status='SCREENED_WITH_LIMITATIONS',findings=f0+f1+f2,unknown=ub+ua+up,equivalence=eq,manual=['Complex boolean rules, cross-definition semantic equivalence, Modify versus Deny, DINE deployment conflicts and actual resource applicability require manual review.','Hypothetical overlap assumes lost policies are preserved alongside incoming governance; rerun screening on exact proposed replacements before execution.','No findings does not certify absence of conflicts.'])
