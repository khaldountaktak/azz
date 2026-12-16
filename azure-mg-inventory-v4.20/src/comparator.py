"""Compare observed states, never the projected target union."""
import json
from pathlib import Path
from .report import document, table, raw, e
from .focused import norm


def load(root, name):
    p=Path(root)/name
    return json.loads(p.read_text()) if p.is_file() else None

def canonical(row):
    return {k:v for k,v in row.items() if k not in ('systemData','metadata','createdOn','updatedOn','createdBy','updatedBy','instanceId','etag','timestamp')}

def diff(a,b,key):
    if a is None or b is None: return {'status':'UNKNOWN'}
    def idx(rows):
        result={}
        for r in rows:
            k=key(r)
            if not k or k in result: raise ValueError('Missing or duplicate comparison key: '+str(k))
            result[k]=r
        return result
    x,y=idx(a),idx(b)
    return dict(status='OBSERVED',lost=[x[k] for k in sorted(x.keys()-y.keys())],gained=[y[k] for k in sorted(y.keys()-x.keys())],changed=[{'before':x[k],'after':y[k]} for k in sorted(x.keys()&y.keys()) if canonical(x[k])!=canonical(y[k])],retained_count=len(x.keys()&y.keys()))

def observed(root, kind):
    stem={'policies':'policy','roles':'role','exemptions':'exemption'}[kind]
    a=load(root,'scope-data/source-'+kind+'.json');b=load(root,'scope-data/source-'+stem+'-descendants.json')
    h=load(root,'hierarchy.json')
    if a is None or b is None or not h: return None
    sub=norm(h['subscription']['id'])
    def scope(r): return norm(r.get('scope') or r.get('properties',{}).get('scope') or r['id'].lower().rsplit('/providers/microsoft.authorization/',1)[0])
    def local(r): return scope(r)==sub or scope(r).startswith(sub+'/')
    def ancestor(r): return scope(r)=='/' or scope(r).startswith('/providers/microsoft.management/managementgroups/') and '/' not in scope(r).split('/managementgroups/',1)[1]
    return list({norm(r['id']):r for r in [r for r in a if local(r) or ancestor(r)]+[r for r in b if local(r)]}.values())

def compare(before,after,out):
    m1,m2=[load(x,'metadata.json') for x in (before,after)]
    h1,h2=[load(x,'hierarchy.json') for x in (before,after)]
    if not all((m1,m2,h1,h2)): raise ValueError('Missing metadata or hierarchy')
    if norm(m1['tenant_id'])!=norm(m2['tenant_id']) or norm(h1['subscription']['id'])!=norm(h2['subscription']['id']): raise ValueError('Snapshots must refer to the same tenant and subscription')
    if m1['timestamp']>=m2['timestamp']: raise ValueError('After snapshot must be newer')
    result={k:diff(observed(before,k),observed(after,k),lambda r:norm(r['id'])) for k in ('policies','roles','exemptions')}
    def states(root):
        rows=load(root,'scope-data/policy-states.json')
        if rows is None:return None
        return [{'key':'|'.join(norm(r.get(k)) for k in ('resourceId','policyAssignmentId','policyDefinitionId','policyDefinitionReferenceId','policyAssignmentScope','policyDefinitionAction')), 'state':r.get('complianceState')} for r in rows]
    try: result['compliance_states']=diff(states(before),states(after),lambda r:r['key'])
    except ValueError as exc: result['compliance_states']={'status':'UNKNOWN','reason':str(exc)}
    errors=[load(x,'errors.json') for x in (before,after)]
    destination_matches=norm(h1['target']['id'])==norm(h2['source']['id'])
    status='REVIEW REQUIRED' if any(x is None or x for x in errors) or not destination_matches or any(d['status']=='UNKNOWN' for d in result.values()) else 'OBSERVED COMPARISON ONLY'
    overview='<h3>'+e(status)+'</h3>'+table(['Item','Before','After'],[['Current MG',h1['source']['id'],h2['source']['id']],['Timestamp',m1['timestamp'],m2['timestamp']],['Subscription',h1['subscription']['id'],h2['subscription']['id']]])+'<p>Expected destination observed: '+e(destination_matches)+'. No equivalence or migration approval is inferred. Recreated assignments have new IDs; compliance evaluations may be stale.</p>'
    tabs=[('Overview',overview),*[(k,table(['Status','Lost','Gained','Changed','Retained IDs'],[[d['status'],len(d['lost']) if 'lost' in d else 'Unknown',len(d['gained']) if 'gained' in d else 'Unknown',len(d['changed']) if 'changed' in d else 'Unknown',d.get('retained_count','Unknown')]])+raw(d)) for k,d in result.items()],('Compliance summary',raw([load(x,'scope-data/compliance.json') for x in (before,after)])),('Diagnostics',raw(errors))]
    from .topology import explorer
    topology_before=load(before,'topology.json'); topology_after=load(after,'topology.json')
    if topology_before is not None and topology_after is not None:
        tabs.insert(1,('Observed topology',explorer(dict(nodes=topology_before, actualAfter=topology_after, source=h1['source']['id'].rsplit('/',1)[-1], target=h2['source']['id'].rsplit('/',1)[-1], subscription=h1['subscription']['id'].rsplit('/',1)[-1], observed=False))))
    out.mkdir(parents=True,exist_ok=False)
    (out/'comparison.json').write_text(json.dumps({'status':status,'destination_matches':destination_matches,'delta':result},indent=2))
    document(out/'report.html','Azure governance before / after',tabs)
    return 2 if status=='REVIEW REQUIRED' else 0
