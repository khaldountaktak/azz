"""Subscription-focused collection and conservative scope-delta analysis."""
from .inventory import Inventory, prop
from .diagnostics import diagnostic, emit
import json
import re
from collections import Counter

MG = '/providers/Microsoft.Management/managementGroups/'

def norm(value):
    return (value or '').rstrip('/').lower() or '/'

def within(scope, root):
    return norm(scope) == norm(root) or norm(scope).startswith(norm(root).rstrip('/') + '/')

def index(rows):
    return {norm(r['id']): r for r in rows if r.get('id')}

def delta(before, after):
    a, b = index(before), index(after)
    return {k: [store[i] for i in sorted(ids)] for k, store, ids in (
        ('retained', a, a.keys() & b.keys()), ('lost', a, a.keys()-b.keys()),
        ('gained', b, b.keys()-a.keys()))}

def applicable(rows, ancestors, sub=None):
    allowed = {norm(x) for x in ancestors} | {'/'}
    return [r for r in rows if (prop(r,'scope') and norm(prop(r,'scope')) in allowed) or
            (sub and prop(r,'scope') and within(prop(r,'scope'),sub))]

_GUID = r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}"
_ROLE_REF = re.compile(
    r"(?:/subscriptions/" + _GUID + r"|/providers/microsoft\.management/managementgroups/[^/]+)?"
    r"/providers/microsoft\.authorization/roledefinitions/(" + _GUID + r")"
)


def role_reference_key(value):
    """Role GUID within the checked tenant, independent of ARM query-scope prefix.

    Do not strip arbitrary paths or malformed/non-GUID references. Raw IDs remain
    untouched for definition discovery, availability checks and ARM request previews.
    """
    if not isinstance(value, str) or not value:
        return value
    value = norm(value)
    match = _ROLE_REF.fullmatch(value)
    return match.group(1) if match else value


def shared_configuration(row,kind):
    keys={'policies':('policyDefinitionId','parameters','enforcementMode','notScopes','resourceSelectors','overrides','definitionVersion','assignmentType'), 'roles':('scope','roleDefinitionId','principalId','principalType','condition','conditionVersion','delegatedManagedIdentityResourceId'), 'exemptions':('policyAssignmentId','policyDefinitionReferenceIds','expiresOn','exemptionCategory','resourceSelectors')}[kind]
    result={k:prop(row,k) for k in keys}
    for k in ('policyDefinitionId','roleDefinitionId','principalId','policyAssignmentId'):
        if k in result and result[k]: result[k]=norm(result[k])
    if kind=='roles':
        result['roleDefinitionId']=role_reference_key(result['roleDefinitionId'])
        for k in ('scope','delegatedManagedIdentityResourceId'):
            if result[k]: result[k]=norm(result[k])
        if isinstance(result['principalType'],str): result['principalType']=result['principalType'].lower()
    for k in ('notScopes','policyDefinitionReferenceIds'):
        if isinstance(result.get(k),list): result[k]=sorted(norm(x) for x in result[k])
    if kind=='policies': result.update(identity=row.get('identity'),location=row.get('location'))
    return result


class FocusedInventory(Inventory):
    def run_focused(self, source, sid, target, tenant, observed_only=False, topology_root=None):
        self.tenant = tenant
        self.source, self.target, self.sid = source,target,sid
        self.analysis = None
        self.topology = None
        self.warnings.append('Scope projection only: not an effective access or policy evaluation. Resource selectors, exclusions, exemptions, conditions, PIM, deny assignments and group memberships require review.')
        self.milestone('Validate tenant and direct subscription membership', detail=f'{source} -> {target}')
        try:
            if self.client.get_account()['tenantId'].lower()!=tenant.lower(): raise ValueError('Unexpected tenant')
            sub = '/subscriptions/'+sid
            membership = self.client.group(source, expand=True)
            if norm(membership.get('id'))!=norm(MG+source):raise ValueError('Unexpected source MG ID')
            if not any(norm(n.get('id'))==norm(sub) for n in membership.get('children') or []):
                raise ValueError('Subscription is not a visible direct child of source MG')
            if source.lower()==target.lower() and not observed_only: raise ValueError('Source and target must differ unless --observed-only')
            if observed_only and source.lower()!=target.lower(): raise ValueError('--observed-only requires source and target to match')
            # Query accessible endpoints, never require root MG read.
            destination = self.client.group(target)
            if norm(destination['id']) != norm(MG+target):
                raise ValueError('Unexpected target MG ID')
            for node in (membership, destination):
                if node.get('tenantId') and node['tenantId'].lower() != tenant.lower():
                    raise ValueError('Unexpected MG tenant')
            self.milestone('Tenant, source membership and target verified')
            self.nodes = [{'id':MG+source,'name':source}, {'id':MG+target,'name':target},
                          {'id':sub,'name':sid,'displayName':next(n.get('displayName',sid) for n in membership['children'] if norm(n.get('id'))==norm(sub))}]
            self.save('hierarchy.json', {'source':self.nodes[0],'target':self.nodes[1],'subscription':self.nodes[2], 'ancestor_chain_verified':False})
            self.save('subscriptions.json',[self.nodes[-1]])
            if topology_root:
                self.milestone('Discover visible topology')
                from .topology import flatten
                tree = self.collect('topology', self.client.hierarchy, topology_root)
                if tree is not None:
                    try:
                        if norm(tree.get('id')) != norm(MG+topology_root): raise ValueError('Unexpected topology root')
                        if tree.get('tenantId') and norm(tree['tenantId']) != norm(tenant): raise ValueError('Unexpected topology tenant')
                        self.topology = flatten(tree)
                        # The explicit root can sit below common ancestors. Extend
                        # the recursive view upwards when endpoint evidence allows;
                        # never override contradicting parent links.
                        from .profile import normalize_profile
                        if getattr(self,'auto_mode',False) and not observed_only and normalize_profile(getattr(self,'planning_profile',None))['discover_branch_children']:
                            from .topology import verified_recursive_topology,merge_descendant_tree
                            from .diagnostics import AzureError
                            try:
                                ancestry,topology_evidence=verified_recursive_topology(source,target,self.nodes[-1],tenant,self.client,expand_children=False,endpoint_rows={norm(source):membership,norm(target):destination})
                            except (AzureError,AttributeError,RuntimeError,NotImplementedError) as exc:
                                self.warnings.append('Ancestor extension unavailable above explicit topology root; visible root tree and observed inheritance used. '+type(exc).__name__)
                            except ValueError as exc:
                                # Only missing links warrant this fallback. A path
                                # identity/parent contradiction must still block.
                                if 'Missing verifiable parent link' not in str(exc):raise
                                self.warnings.append('Ancestor extension unavailable above explicit topology root; missing parent evidence.')
                            else:
                                merged={norm(n['id']):n for n in ancestry}
                                merge_descendant_tree(merged,tree,tenant)
                                self.topology=list(merged.values());topology_evidence['descendant_reads']=[{'root':topology_root,'status':'VISIBLE_ONLY','nodes':len(flatten(tree))}];topology_evidence['visible_nodes']=len(merged)
                                self.save('hierarchy.json',{'source':self.nodes[0],'target':self.nodes[1],'subscription':self.nodes[2],'ancestor_chain_verified':True,'explicit_topology_root':topology_root,'evidence':topology_evidence})
                                self.warnings.extend(topology_evidence['warnings'])
                        self.save('topology.json', self.topology)
                    except Exception as exc:
                        record = diagnostic('topology-validation', exc)
                        self.errors.append(record); emit(record)
                self.warnings.append('Topology shows visible nodes only; governance is collected only for the pilot and target endpoints.')
            elif not observed_only and getattr(self,'auto_mode',False):
                self.milestone('Discover visible topology')
                from .topology import verified_recursive_topology
                from .profile import normalize_profile
                topology_profile=normalize_profile(getattr(self,'planning_profile',None))
                self.topology,topology_evidence=verified_recursive_topology(source,target,self.nodes[-1],tenant,self.client,expand_children=topology_profile['discover_branch_children'],endpoint_rows={norm(source):membership,norm(target):destination})
                self.save('topology.json',self.topology)
                self.save('hierarchy.json',{'source':self.nodes[0],'target':self.nodes[1],'subscription':self.nodes[2],'ancestor_chain_verified':True,'evidence':topology_evidence})
                self.warnings.extend(topology_evidence['warnings'])
                self.warnings.append('Verified ancestor chains plus visible descendant context where requested. Other subscriptions remain outside the migration write perimeter.')
            self.warnings.append('Inherited assignments are taken from accessible endpoint queries. Absence is not proof of no access.')
            ts = MG+target
            self.milestone('Collect source and target governance')
            tasks = [('source-policies',self.client.policies,(sub,)),('source-policy-descendants',self.client.policies,(sub,True)),('source-roles',self.client.roles,(sub,)),('source-role-descendants',self.client.roles,(sub,True)),('source-exemptions',self.client.exemptions,(sub,)),('source-exemption-descendants',self.client.exemptions,(sub,True)),('target-policies',self.client.policies,(ts,)),('target-roles',self.client.roles,(ts,)),('target-exemptions',self.client.exemptions,(ts,)),('compliance',self.client.run,(['policy','state','summarize','--subscription',sid],))]
            if hasattr(self.client,'resources'):tasks.append(('resources',self.client.resources,(sid,)))
            if self.detailed: tasks.append(('policy-states',self.client.run,(['policy','state','list','--subscription',sid],)))
            data = {}
            for label, rows in self.batch(tasks):
                if rows is not None:
                    data[label]=rows; self.save('scope-data/'+label+'.json',rows)
            identity_discovery={}
            if not observed_only and hasattr(self.client,'identity_groups'):
                from .identity_access import discover
                identity_discovery=discover(self.client,self.topology,data,source,target,sub,tenant)
                if identity_discovery:
                    self.save('scope-data/identity-access.json',identity_discovery)
                    for side in ('source-roles','target-roles'):
                        if side in data:self.save('scope-data/'+side+'.json',data[side])
            if 'compliance' in data: self.compliance.append({'subscription':sid,**data['compliance'].get('results',{})})
            # atScope() and include-inherited return visible ancestor assignments.
            # Descendant queries may also return unrelated rows: keep only this sub.
            self.milestone('Calculate inheritance delta')
            result={}
            new_ids={norm(ts), '/'}
            for kind, store in [('policies',self.assignments),('roles',self.roles),('exemptions',self.exemptions)]:
                def prepare(rows):
                    return [{**r,'scope':prop(r,'scope') or r['id'].rsplit('/providers/',1)[0]} for r in rows] if kind=='exemptions' else rows
                def mg_scope(r):
                    scope=norm(prop(r,'scope'))
                    return bool(prop(r,'scope')) and (scope=='/' or (scope.startswith(MG.lower()) and '/' not in scope[len(MG):]))
                desc={'policies':'policy','roles':'role','exemptions':'exemption'}[kind]
                source_key, target_key, desc_key='source-'+kind,'target-'+kind,'source-'+desc+'-descendants'
                before=list(index([r for r in prepare(data.get(source_key,[])) if mg_scope(r) or (prop(r,'scope') and within(prop(r,'scope'),sub))]+[r for r in prepare(data.get(desc_key,[])) if prop(r,'scope') and within(prop(r,'scope'),sub)]).values())
                target_rows=[r for r in prepare(data.get(target_key,[])) if mg_scope(r)]
                new_ids.update(norm(prop(r,'scope')) for r in target_rows)
                after=before if observed_only else list(index([r for r in before if prop(r,'scope') and within(prop(r,'scope'),sub)]+target_rows).values())
                self.add(store,before+after)
                first,second=index(before),index(after)
                changed=[]; differences=[]; normalized=[]
                for i in sorted(first.keys()&second.keys()):
                    left,right=shared_configuration(first[i],kind),shared_configuration(second[i],kind)
                    if kind=='policies' and prop(first[i],'effectiveDefinitionVersion') and prop(second[i],'effectiveDefinitionVersion'):
                        left['effectiveDefinitionVersion']=prop(first[i],'effectiveDefinitionVersion');right['effectiveDefinitionVersion']=prop(second[i],'effectiveDefinitionVersion')
                    fields=[k for k in sorted(left.keys()|right.keys()) if left.get(k)!=right.get(k)]
                    if fields:
                        changed.append(i)
                        differences.append({'id':i,'fields':fields,'source':{k:left.get(k) for k in fields},'target':{k:right.get(k) for k in fields}})
                    elif kind=='roles':
                        source_ref=prop(first[i],'roleDefinitionId');target_ref=prop(second[i],'roleDefinitionId')
                        if source_ref and target_ref and norm(source_ref)!=norm(target_ref):
                            normalized.append({'id':i,'sourceRoleDefinitionId':source_ref,'targetRoleDefinitionId':target_ref,'roleKey':left['roleDefinitionId']})
                if differences or normalized:
                    detail_path='scope-data/shared-'+kind+'-comparison.json'
                    self.save(detail_path,{'normalizedRoleReferences':normalized,'differences':differences})
                if normalized:
                    self.warnings.append(f'{len(normalized)} shared role assignments have equivalent role GUIDs with different ARM prefixes; raw references retained. See {detail_path}.')
                    self.milestone(f'{len(normalized)} shared role references normalized (same GUID)',detail=detail_path)
                if changed:
                    counts=Counter(k for item in differences for k in item['fields'])
                    summary=', '.join(f'{k}={v}' for k,v in sorted(counts.items()))
                    err=diagnostic('inconsistent-shared-'+kind,ValueError(f'{len(changed)} shared assignment(s) differ at source and target. Differing fields: {summary}. See {detail_path}.'))
                    err['hint']='Inspect field-level comparison in the private snapshot; do not bypass genuine differences.'
                    err['difference_count']=len(changed);err['field_counts']=dict(counts);err['comparison_file']=detail_path
                    self.errors.append(err);emit(err)
                if changed or not all(k in data for k in (source_key,target_key,desc_key)):
                    result[kind]={'status':'unknown','retained':[],'lost':[],'gained':[],'before_count':None,'projected_count':None}
                else:
                    result[kind]=delta(before,after)
                    result[kind].update(status='observed-projection',before_count=len(before),projected_count=len(after))
            if self.topology:
                parents={norm(n['id']):n.get('parent') for n in self.topology}
                cursor=norm(ts); visited=set()
                while cursor in parents and cursor not in visited:
                    visited.add(cursor); new_ids.add(cursor)
                    parent=parents[cursor]
                    if not parent: break
                    cursor=norm(parent)
            for kind,values in result.items():
                self.milestone('Inheritance projection: '+kind,detail=f"{values['status']} | retained={len(values['retained'])} lost={len(values['lost'])} gained={len(values['gained'])}")
            self.resolve_definitions()
            self.collect_version_evidence(result['policies']['lost'])
            self.collect_analysis_versions(result['policies'])
            if not observed_only:
                self.milestone('Search reusable policy definitions')
                self.discover_reuse_catalog(source,target,sub)
            self.resolve_roles()
            findings=[]
            def finding(category, obj, message): findings.append({'category':category,'object':obj,'message':message})
            for a in result['policies']['lost']:
                aid=a['id']; did=prop(a,'policyDefinitionId') or ''
                finding('Lost assignment',aid,'Review whether equivalent target coverage is required; do not blindly copy.')
                for ref in [did]+[r.get('policyDefinitionId','') for r in prop(self.definitions.get(norm(did),{}),'policyDefinitions',[]) or []]:
                    if ref.lower().startswith(MG.lower()) and norm(ref.lower().split('/providers/microsoft.authorization/')[0]) not in {norm(x) for x in new_ids}:
                        finding('Definition scope',ref,'Definition scope not confirmed in visible target ancestry or assignment scopes; verify ancestry before deciding relocation.')
                if a.get('identity'): finding('Policy identity',aid,'A recreated SystemAssigned assignment gets a new principal; validate least-privilege RBAC. UserAssigned identity reuse requires review.')
            for a in result['policies']['gained']:
                finding('New assignment',a['id'],'Review parameters, effect, exclusions and potential deployment/remediation impact.')
            for a in result['roles']['lost']:
                rid=(prop(a,'roleDefinitionId') or '').rsplit('/',1)[-1].lower()
                rd=self.role_defs.get(rid,{})
                scopes=prop(rd,'assignableScopes',[]) or []
                if scopes and not any(norm(s) in {norm(x) for x in new_ids}|{'/'} or within(sub,s) for s in scopes):
                    finding('Role availability',a['id'],'Role assignableScopes not confirmed by observed target scopes; verify ancestry before replacement.')
            lost_ids={norm(a['id']) for a in result['policies']['lost']}
            for e in result['exemptions']['retained']:
                if norm(prop(e,'policyAssignmentId')) in lost_ids: finding('Exemption reference',e['id'],'Exemption references an assignment no longer inherited; review mapping.')
            self.analysis={'observed_only':observed_only,'source':source,'target':target,'subscription':sid,'status':'partial' if self.errors else 'projection-only','delta':result,'findings':findings}
            if identity_discovery:self.analysis['identity_discovery']=identity_discovery
            if getattr(self,'auto_mode',False) and not observed_only and hasattr(self.client,'cleanup_catalog'):
                from .cleanup import collect
                self.milestone('Check outgoing management groups for later cleanup')
                self.analysis['cleanup_inventory']=collect(self.client,self.topology,source,target,tenant)
            if self.analysis.get('cleanup_inventory') and any(norm(r['id']).split('/providers/microsoft.authorization/')[0] in self.analysis['cleanup_inventory'] for r in self.definitions.values()):
                from .placement import consumers
                self.analysis['definition_consumers']=consumers(self.client,self.analysis['cleanup_inventory'],sid)
            self.save('migration-impact.json',self.analysis)
        except Exception as e:
            record=diagnostic('focused-inventory',e,(source,sid,target))
            self.errors.append(record)
            emit(record)
        finally:
            self.finish(source,tenant)



    def collect_version_evidence(self, lost):
        # Only follow the lost custom policy closure; no extra built-in catalog calls.
        from .providers.policy import versioned
        from .inventory import filename
        if not hasattr(self.client,'definition_versions'):return
        queue=[(prop(a,'policyDefinitionId'),bool(prop(a,'definitionVersion'))) for a in lost];seen=set()
        while queue:
            did,selected=queue.pop();k=norm(did);d=self.definitions.get(k)
            if (k,selected) in seen:continue
            if not d and isinstance(did,str) and did.startswith('/'):
                try:
                    d=self.client.get(did)
                    if norm(d.get('id'))!=k:raise ValueError('Unexpected historical member ID')
                    self.definitions[k]=d
                except Exception as exc:
                    self.warnings.append('Historical initiative member unavailable: '+did+' ('+type(exc).__name__+')');continue
            if not d:continue
            seen.add((k,selected))
            for m in prop(d,'policyDefinitions',[]) or []:queue.append((m.get('policyDefinitionId'),bool(m.get('definitionVersion'))))
            if str(prop(d,'policyType')).lower()!='custom' or not (selected or versioned(d)) or '_migration_version_evidence' in d:continue
            try:
                rows=self.client.definition_versions(d['id'])
                if not isinstance(rows,list):raise ValueError('Invalid version list')
                d['_migration_version_evidence']={'complete':True,'rows':sorted(rows,key=lambda x:norm(x.get('id')))}
                for row in rows:
                    for member in prop(row,'policyDefinitions',[]) or []:queue.append((member.get('policyDefinitionId'),bool(member.get('definitionVersion'))))
                self.milestone('Version evidence collected',detail=f'{d["id"]} | {len(rows)} version(s)')
            except Exception as exc:
                d['_migration_version_evidence']={'complete':False,'rows':[]}
                self.warnings.append('Version catalog unavailable for '+d['id']+'; relocation remains blocked: '+type(exc).__name__)
            category='initiatives' if '/policysetdefinitions/' in k else 'custom'
            self.save('policies/'+category+'/'+filename(k),d)

    def collect_analysis_versions(self, partition):
        """Fetch only mismatched version references; deduplicate by definition and version.
        Never replace the base catalog payload (relocation uses separate evidence).
        Read failures leave affected references unresolved and block planning.
        """
        from .providers.versions import analysis_definition,analysis_version_number,validate_version_payload,VERSION,verified_member_versions,analysis_version_value,selector_matches,version_key,NUMERIC_EFFECTIVE,PREVIEW_SELECTOR_STABLE_GRADUATION
        from .inventory import filename
        self.milestone('Resolve selected policy versions for analysis')
        if not hasattr(self.client,'definition_versions'):return
        seen=set(); attempts=set(); failures=[]; resolved_refs=[]; fetched=0; reused=0; expanded_attempts=set(); expanded_evidence=[]; read_evidence=[]
        def version_catalog(d,key):
            cached=d.get('_migration_analysis_catalog') or d.get('_migration_version_evidence')
            if cached and cached.get('complete') is True:return cached
            if key in attempts:raise ValueError('Version catalog read already failed for '+d['id'])
            attempts.add(key)
            try:
                rows=self.client.definition_versions(d['id'])
                if not isinstance(rows,list):raise ValueError('Invalid analysis version list')
                evidence={'complete':True,'rows':sorted(rows,key=lambda x:norm(x.get('id')))}
                d['_migration_analysis_catalog']=evidence
                return evidence
            except Exception:
                d['_migration_analysis_catalog']={'complete':False,'rows':[]};raise
        def exact_body(d,key,v,allow_catalog=True,numeric_effective=False):
            """Only a validated exact body counts, regardless of which API supplied it."""
            errors=[]
            # Numeric GET paths can return an explicitly marked preview. Keep
            # that identity in the cache so other selectors cannot reuse it as GA.
            accepted={v,v+'-preview'} if numeric_effective else {v}
            def validate(row):
                actual=analysis_version_value(row)
                if actual not in accepted:
                    raise ValueError('Selected version '+v+' differs from returned version '+str(actual))
                return validate_version_payload(d,row,actual)
            if hasattr(self.client,'definition_version'):
                try:
                    row=self.client.definition_version(d['id'],v)
                    validate(row)
                    read_evidence.append({'definition':d['id'],'version':v,'source':'EXACT_GET'})
                    return row
                except Exception as exc:
                    errors.append({'source':'EXACT_GET','reason':str(exc)})
            if allow_catalog:
                try:
                    ev=version_catalog(d,key);matches=[x for x in ev['rows'] if analysis_version_value(x) in accepted]
                    if not matches or any(m!=matches[0] for m in matches):raise ValueError('Selected version unavailable or inconsistent in complete version list: '+v)
                    row=validate(matches[0])
                    read_evidence.append({'definition':d['id'],'version':v,'source':'VALIDATED_CATALOG_ROW','prior_failures':errors})
                    return row
                except Exception as exc:
                    errors.append({'source':'VERSION_LIST','reason':str(exc)})
            read_evidence.append({'definition':d['id'],'version':v,'source':'UNAVAILABLE','failures':errors})
            raise ValueError('Selected version '+v+' unavailable: '+'; '.join(x['source']+': '+x['reason'] for x in errors))

        def recover_declared_version(d,key,selected,original_error):
            # Some catalog endpoints omit historical versions even though the base
            # ARM definition advertises them. Never invent a version or
            # use the corresponding stable rule. Fetch the explicitly named body.
            if str(prop(d,'policyType')).lower()!='builtin':raise original_error
            if not any(x in str(original_error) for x in ('No compatible version in catalog','Version catalog unavailable')):raise original_error
            versions=prop(d,'versions')
            if not isinstance(versions,list) or any(not isinstance(item,str) or not VERSION.fullmatch(item) for item in versions):raise original_error
            declared=[v for v in versions if isinstance(v,str) and selector_matches(selected,v)]
            if not declared:raise original_error
            v=max(declared,key=version_key)
            row=exact_body(d,key,v,allow_catalog=False)
            d.setdefault('_migration_analysis_versions',{})[v]=row
            d.setdefault('_migration_analysis_declared_versions',{})[selected]=v
            return v

        queue=[(prop(a,'policyDefinitionId'),a) for part in ('retained','lost','gained') for a in partition[part]]
        # A PUT keeps the selector but cannot carry the source's read-only
        # effective version. Resolve the proposed reference independently.
        def projected(ref):
            selector=prop(ref,'definitionVersion')
            if isinstance(selector,str) and '*' in selector and prop(ref,'effectiveDefinitionVersion'):
                did=prop(ref,'policyDefinitionId')
                queue.append((did,{'policyDefinitionId':did,'definitionVersion':selector}))
        for assignment in partition['lost']:
            projected(assignment)
        while queue:
            did,ref=queue.pop(0);key=norm(did);token=(key,prop(ref,'definitionVersion'),prop(ref,'effectiveDefinitionVersion'),ref.get('_migration_analysis_member_version_error'))
            if token in seen:continue
            seen.add(token)
            try:
                d=self.definitions.get(key)
                if d is None:
                    d=self.client.get(did)
                    if norm(d.get('id'))!=key:raise ValueError('Unexpected base definition ID')
                    self.definitions[key]=d
                try:v,origin=analysis_version_number(ref,d)
                except ValueError:
                    selected=prop(ref,'definitionVersion');effective=prop(ref,'effectiveDefinitionVersion')
                    if not isinstance(selected,str) or '*' not in selected or effective:raise
                    try:version_catalog(d,key)
                    except Exception as exc:
                        read_evidence.append({'definition':did,'selector':selected,'source':'VERSION_LIST_UNAVAILABLE','reason':str(exc)})
                    try:v,origin=analysis_version_number(ref,d)
                    except ValueError as exc:
                        recover_declared_version(d,key,selected,exc)
                        fetched+=1
                        v,origin=analysis_version_number(ref,d)
                if origin!='CURRENT_CATALOG' and (v!=analysis_version_value(d) or origin=='LATEST_COMPATIBLE_DECLARED_EXACT_BODY' or (origin in (NUMERIC_EFFECTIVE,PREVIEW_SELECTOR_STABLE_GRADUATION) and prop(d,'version')!=v)):
                    cache=d.setdefault('_migration_analysis_versions',{})
                    if v not in cache:
                        row=exact_body(d,key,v,numeric_effective=origin==NUMERIC_EFFECTIVE)
                        cache[analysis_version_value(row)]=row
                        fetched+=1
                    else:reused+=1
                # Current built-in initiative catalog reads may lack member effective
                # versions. Request the documented expansion when preview selectors
                # need it; only merge verified same-version member evidence.
                if key not in expanded_attempts and hasattr(self.client,'definition_with_effective_members') and str(prop(d,'policyType')).lower()=='builtin' and '/policysetdefinitions/' in key and any(m.get('definitionVersion') and not m.get('effectiveDefinitionVersion') for m in prop(d,'policyDefinitions',[]) or []):
                    expanded_attempts.add(key)
                    try:
                        observed=self.client.definition_with_effective_members(d['id'])
                        member_failures=[]
                        effective=verified_member_versions(d,observed,member_failures)
                        if effective:d['_migration_analysis_effective_members']=effective
                        if member_failures:d['_migration_analysis_effective_member_failures']={x['member']:x['reason'] for x in member_failures}
                        expanded_evidence.append({'definition':did,'status':'PARTIAL' if member_failures else 'VERIFIED','member_count':len(effective),'member_failures':member_failures})
                    except Exception as exc:
                        expanded_evidence.append({'definition':did,'status':'UNAVAILABLE','reason':str(exc) if isinstance(exc,ValueError) else type(exc).__name__})
                resolved,origin=analysis_definition(ref,d)
                if origin!='CURRENT_CATALOG':resolved_refs.append({'definition':did,'selector':prop(ref,'definitionVersion'),'effective_version_reported':prop(ref,'effectiveDefinitionVersion'),'selected_version':prop(resolved,'version'),'current_catalog_version':prop(d,'version'),'resolution':origin})
                for member in prop(resolved,'policyDefinitions',[]) or []:
                    queue.append((member.get('policyDefinitionId'),member))
                    if str(prop(d,'policyType')).lower()=='custom':projected(member)
            except Exception as exc:
                failures.append({'definition':did,'selector':prop(ref,'definitionVersion'),'effective_version':prop(ref,'effectiveDefinitionVersion'),'reason':str(exc) if isinstance(exc,ValueError) else type(exc).__name__})
        for k,d in self.definitions.items():
            category='initiatives' if '/policysetdefinitions/' in k else 'custom' if prop(d,'policyType')=='Custom' else 'builtin' if prop(d,'policyType')=='BuiltIn' else 'other'
            self.save('policies/'+category+'/'+filename(k),d)
        self.save('scope-data/policy-version-analysis.json',{'selected_bodies_fetched':fetched,'cached_reuses':reused,'unique_references':len(seen),'resolved_version_references':resolved_refs,'unresolved':failures,'expanded_member_version_evidence':expanded_evidence,'version_read_evidence':read_evidence})
        self.milestone('Selected version analysis evidence',detail=f'{fetched} version bodies retrieved | {len(seen)} unique references | {len(failures)} unresolved references')
        if failures:self.warnings.append(f'{len(failures)} version references unresolved; see private policy-version-analysis.json and policy screening. No selector was removed.')

    def discover_reuse_catalog(self, source, target, sub):
        """Optional optimization: find unused equivalent definitions visible to both
        branches. Failure is a warning, not evidence that a definition is absent.
        Never read inaccessible tenant root or sibling subscriptions.
        """
        from .providers.policy import definition_signature
        from .inventory import filename
        if not self.topology or not hasattr(self.client,'custom_definitions'):return
        parents={norm(n['id']):n.get('parent') for n in self.topology}
        def chain(mg):
            c=set();key=norm(MG+mg)
            while key in parents and key not in c:
                c.add(key);key=norm(parents[key])
            return c
        old,new=chain(source),chain(target);common=(old&new)|{norm(sub)}
        wanted={definition_signature(d) for d in self.definitions.values() if norm(d['id']).split('/providers/microsoft.authorization/')[0] in old-new}-{None}
        if not wanted:return
        for scope in sorted(common):
            if scope==norm(MG+getattr(self,'tenant','')):continue # no optional root read
            if not scope.startswith(MG.lower()) and scope!=norm(sub):continue
            try:
                for d in self.client.custom_definitions(scope,'definition') or []:
                    rid=d.get('id');base=norm(rid).split('/providers/microsoft.authorization/')[0]
                    if not rid or base not in common or norm(rid) in self.definitions or definition_signature(d) not in wanted:continue
                    canonical=self.client.get(rid)
                    if definition_signature(canonical) not in wanted or norm(canonical.get('id'))!=norm(rid):continue
                    self.definitions[norm(rid)]=canonical
                    self.save('policies/custom/'+filename(rid),canonical)
            except Exception as exc:self.warnings.append('Optional equivalent-definition catalog unavailable at '+scope+': '+str(exc))
