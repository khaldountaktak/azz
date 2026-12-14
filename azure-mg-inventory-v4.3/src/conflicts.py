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

def expand(rows, definitions):
    ds={norm(d['id']):d for d in definitions}; rules=[]; unknown=[]
    for a in rows:
        aid=a['id']; did=prop(a,'policyDefinitionId'); d=ds.get(norm(did))
        try:
            if not d: raise ValueError('Definition unavailable: '+str(did))
            ap=params(d,prop(a,'parameters',{})); members=prop(d,'policyDefinitions')
            if members is None: members=[{'policyDefinitionId':did,'parameters':prop(a,'parameters',{})}]; initiative=False
            else: initiative=True
            for m in members:
                try:
                    md=ds.get(norm(m.get('policyDefinitionId')))
                    if not md: raise ValueError('Member definition unavailable')
                    mp=params(md,resolve(m.get('parameters',{}),ap) if initiative else m.get('parameters',{}))
                    rule=prop(md,'policyRule',{}); then=rule.get('then',{}); effect=resolve(then.get('effect'),mp)
                    if not isinstance(effect,str): raise ValueError('Unknown effect')
                    if prop(a,'overrides'): raise ValueError('Assignment overrides require manual evaluation')
                    rules.append(dict(assignment=aid,member=m.get('policyDefinitionReferenceId',''),definition=md['id'],scope=prop(a,'scope'),effect=effect.lower(),condition=rule.get('if'),parameters=mp,details=then.get('details'),mode=prop(md,'mode'),enforcement=prop(a,'enforcementMode','Default'),exclusions=prop(a,'notScopes',[]),selectors=prop(a,'resourceSelectors',[]),version=prop(a,'definitionVersion'),member_version=m.get('definitionVersion'),resolved_version=prop(md,'version')))
                except ValueError as exc: unknown.append(dict(assignment=aid,member=m.get('policyDefinitionReferenceId',''),reason=str(exc)))
        except ValueError as exc: unknown.append(dict(assignment=aid,reason=str(exc)))
    return rules,unknown

def constraints(r):
    # Only the simple deny: field notIn a literal/parameter list. Complex conditions remain unproven.
    c=r['condition']
    if r['effect']!='deny' or not isinstance(c,dict): return None
    guards=[]
    if set(c)=={'allOf'} and isinstance(c['allOf'],list):
        matches=[x for x in c['allOf'] if isinstance(x,dict) and set(x)=={'field','notIn'}]
        if len(matches)!=1: return None
        c=matches[0]; guards=[x for x in r['condition']['allOf'] if x is not c]
    if set(c)!={'field','notIn'}: return None
    try: values=resolve(c['notIn'],r['parameters']); guard=sorted(json.dumps(resolve(x,r['parameters']),sort_keys=True) for x in guards)
    except ValueError: return None
    if not isinstance(c['field'],str) or not isinstance(values,list) or not all(isinstance(x,str) for x in values): return None
    return c['field'].lower(),set(x.lower() for x in values),guard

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
    return findings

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
            if norm(prop(a,'policyDefinitionId'))==norm(prop(b,'policyDefinitionId')) and all(prop(a,k)==prop(b,k) for k in ('parameters','enforcementMode','notScopes','resourceSelectors','overrides','definitionVersion')):
                eq.append(dict(source=a['id'],candidate=b['id'],status='REVIEW_CANDIDATE',reason='Matching definition ID and raw assignment settings; verify applicability, resolved versions and exemptions.'))
    return dict(status='SCREENED_WITH_LIMITATIONS',findings=f0+f1+f2,unknown=ub+ua+up,equivalence=eq,manual=['Complex boolean rules, cross-definition semantic equivalence, Modify versus Deny, DINE deployment conflicts and actual resource applicability require manual review.','Hypothetical overlap assumes lost policies are preserved alongside incoming governance; rerun screening on exact proposed replacements before execution.','No findings does not certify absence of conflicts.'])
