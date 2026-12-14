"""Subscription-focused collection and conservative scope-delta analysis."""
from .inventory import Inventory, prop
from .diagnostics import diagnostic, emit
import json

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

class FocusedInventory(Inventory):
    def run_focused(self, source, sid, target, tenant, observed_only=False, topology_root=None):
        self.tenant = tenant
        self.source, self.target, self.sid = source,target,sid
        self.analysis = None
        self.topology = None
        self.warnings.append('Scope projection only: not an effective access or policy evaluation. Resource selectors, exclusions, exemptions, conditions, PIM, deny assignments and group memberships require review.')
        try:
            if self.client.get_account()['tenantId'].lower()!=tenant.lower(): raise ValueError('Unexpected tenant')
            sub = '/subscriptions/'+sid
            membership = self.client.group(source, expand=True)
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
            self.nodes = [{'id':MG+source,'name':source}, {'id':MG+target,'name':target},
                          {'id':sub,'name':sid,'displayName':next(n.get('displayName',sid) for n in membership['children'] if norm(n.get('id'))==norm(sub))}]
            self.save('hierarchy.json', {'source':self.nodes[0],'target':self.nodes[1],'subscription':self.nodes[2], 'ancestor_chain_verified':False})
            self.save('subscriptions.json',[self.nodes[-1]])
            if topology_root:
                from .topology import flatten
                tree = self.collect('topology', self.client.hierarchy, topology_root)
                if tree is not None:
                    try:
                        if norm(tree.get('id')) != norm(MG+topology_root): raise ValueError('Unexpected topology root')
                        if tree.get('tenantId') and norm(tree['tenantId']) != norm(tenant): raise ValueError('Unexpected topology tenant')
                        self.topology = flatten(tree)
                        self.save('topology.json', self.topology)
                    except Exception as exc:
                        record = diagnostic('topology-validation', exc)
                        self.errors.append(record); emit(record)
                self.warnings.append('Topology shows visible nodes only; governance is collected only for the pilot and target endpoints.')
            self.warnings.append('Ancestor chains are not enumerated; inherited assignments are taken from accessible endpoint queries. Absence is not proof of no access.')
            ts = MG+target
            tasks = [('source-policies',self.client.policies,(sub,)),('source-policy-descendants',self.client.policies,(sub,True)),('source-roles',self.client.roles,(sub,)),('source-role-descendants',self.client.roles,(sub,True)),('source-exemptions',self.client.exemptions,(sub,)),('source-exemption-descendants',self.client.exemptions,(sub,True)),('target-policies',self.client.policies,(ts,)),('target-roles',self.client.roles,(ts,)),('target-exemptions',self.client.exemptions,(ts,)),('compliance',self.client.run,(['policy','state','summarize','--subscription',sid],))]
            if self.detailed: tasks.append(('policy-states',self.client.run,(['policy','state','list','--subscription',sid],)))
            data = {}
            for label, rows in self.batch(tasks):
                if rows is not None:
                    data[label]=rows; self.save('scope-data/'+label+'.json',rows)
            if 'compliance' in data: self.compliance.append({'subscription':sid,**data['compliance'].get('results',{})})
            # atScope() and include-inherited return visible ancestor assignments.
            # Descendant queries may also return unrelated rows: keep only this sub.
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
                if not all(k in data for k in (source_key,target_key,desc_key)):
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
            self.resolve_definitions(); self.resolve_roles()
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
            self.save('migration-impact.json',self.analysis)
        except Exception as e:
            record=diagnostic('focused-inventory',e,(source,sid,target))
            self.errors.append(record)
            emit(record)
        finally:
            self.finish(source,tenant)


