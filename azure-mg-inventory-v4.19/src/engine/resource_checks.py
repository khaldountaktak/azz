"""Limited inventory-aware Deny screening, not actual Azure Policy evaluation."""
from ..focused import norm,within,MG
from ..inventory import prop
from ..conflicts import expand,constraints
from ..review import digest


def screen_resources(bundle, plan):
    resources=bundle.get('resources')
    if resources is None:return {'status':'NOT_COLLECTED','findings':[],'limitations':'No resource inventory in this snapshot; live preflight must validate resource applicability.'}
    a=bundle['analysis'];sub='/subscriptions/'+a['subscription'];d=a['delta'];defs=list(bundle['definitions']);created=[]
    from ..providers.versions import with_planned_version
    planned_defs={}
    for o in plan['operations']:
        if o['kind'] in ('create-policyDefinitions','create-policySetDefinitions'):planned_defs[norm(o['resource_id'])]={'id':o['resource_id'],**o['body']}
        if o['kind'] in ('create-policy-definition-version','create-initiative-version'):
            base=norm(o['resource_id']).rsplit('/versions/',1)[0]
            planned_defs[base]=with_planned_version(planned_defs[base],{'id':o['resource_id'],**o['body']})
        if o['kind']=='create-policy-assignment':created.append({'id':o['resource_id'],'scope':sub,**o['body']})
    defs.extend(planned_defs.values())
    parents={norm(n['id']):norm(n.get('parent')) for n in bundle['topology'] or []}
    def chain(mg):
        anc={norm(sub),norm(MG+bundle['metadata']['tenant_id']),'/'};key=norm(MG+mg)
        while key in parents and key not in anc:anc.add(key);key=parents[key]
        return anc
    old,new=chain(a['source']),chain(a['target']);exrefs={norm(prop(e,'policyAssignmentId')) for part in ('retained','lost','gained') for e in d['exemptions'][part]}
    from ..autoplan import screen_rows
    def rules(rows,anc):
        rows=screen_rows(rows,sub,anc);rr,unknown=expand(rows,defs);out=[]
        byid={norm(r['id']):r for r in rows}
        for r in rr:
            c=constraints(r)
            if not c or c[0] not in ('location','type') or c[2] or str(r.get('mode')).lower()!='all' or r.get('selectors') or r.get('version') or r.get('member_version') or r.get('resolved_version') or norm(r['assignment']) in exrefs or str(r['enforcement']).lower()!='default':continue
            # Only literal, unguarded, All-mode checks. Real built-ins often have
            # guards and are deliberately outside this subset.
            if prop(byid[norm(r['assignment'])],'overrides'):continue
            out.append((r,c))
        return out
    before=rules(d['policies']['retained']+d['policies']['lost'],old);future=rules(d['policies']['retained']+d['policies']['gained']+created,new)
    def violations(rr,resource):
        return [(r,c) for r,c in rr if within(resource['id'],r['scope']) and not any(within(resource['id'],s) for s in r.get('exclusions') or [] if s) and isinstance(resource.get(c[0]),str) and resource[c[0]].lower() not in c[1]]
    findings=[]
    for resource in sorted(resources,key=lambda x:norm(x.get('id'))):
        if not resource.get('id') or not within(resource['id'],sub):continue
        base=violations(before,resource);projected=violations(future,resource);old_fields={c[0] for _,c in base}
        for r,c in projected:
            if c[0] not in old_fields:
                findings.append({'id':digest([norm(resource['id']),norm(r['assignment']),r['member'],c[0]])[:16],'resource':resource['id'],'assignment':r['assignment'],'field':c[0],'observed':resource[c[0]],'allowed':sorted(c[1]),'detail':'Existing resource newly outside a supported projected Deny constraint. Future writes may be blocked; no resource mutation is proposed.'})
    return {'status':'POTENTIAL_NEW_RESTRICTIONS' if findings else 'NO_NEW_SUPPORTED_RESTRICTIONS_FOUND','resource_count':len(resources),'findings':findings,'limitations':'Only unguarded, unversioned All-mode location/type Deny allowlists with no selectors, overrides or observed exemptions. This is not a compliance scan or proof of applicability; other policies, versions and resource types require live review.'}
