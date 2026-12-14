"""Subscription-focused collection and conservative scope-delta analysis."""
from .inventory import Inventory, prop
from html import escape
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
    def chain(self, mg):
        chain, seen = [], set()
        while mg:
            if mg.lower() in seen: raise ValueError('Management group parent cycle')
            seen.add(mg.lower())
            node = self.client.group(mg)
            if norm(node['id']) != norm(MG+mg): raise ValueError('Unexpected management group ID')
            chain.append({'id':node['id'],'name':node['name'],'displayName':node.get('displayName')})
            parent = (node.get('details') or {}).get('parent') or {}
            mg = parent.get('name') or (parent.get('id') or '').rstrip('/').split('/')[-1]
        if norm(chain[-1]['id']) != norm(MG+self.tenant):
            raise ValueError('Ancestor chain does not reach expected tenant root')
        return chain

    def run_focused(self, source, sid, target, tenant):
        self.tenant = tenant
        self.source, self.target, self.sid = source,target,sid
        self.analysis = None
        self.warnings.append('Scope projection only: not an effective access or policy evaluation. Resource selectors, exclusions, exemptions, conditions, PIM, deny assignments and group memberships require review.')
        try:
            if self.client.get_account()['tenantId'].lower()!=tenant.lower(): raise ValueError('Unexpected tenant')
            sub = '/subscriptions/'+sid
            membership = self.client.group(source, expand=True)
            if not any(norm(n.get('id'))==norm(sub) for n in membership.get('children') or []):
                raise ValueError('Subscription is not a visible direct child of source MG')
            if source.lower()==target.lower(): raise ValueError('Source and target must differ')
            old, new = self.chain(source), self.chain(target)
            self.nodes = old + [n for n in new if norm(n['id']) not in {norm(x['id']) for x in old}]
            self.nodes.append({'id':sub,'name':sid,'displayName':next(n.get('displayName',sid) for n in membership['children'] if norm(n.get('id'))==norm(sub))})
            self.save('hierarchy.json', {'source_chain':old,'target_chain':new,'subscription':self.nodes[-1]})
            self.save('subscriptions.json',[self.nodes[-1]])
            ts = MG+target
            tasks = [('source-policies',self.client.policies,(sub,)),('source-policy-descendants',self.client.policies,(sub,True)),('source-roles',self.client.roles,(sub,)),('source-role-descendants',self.client.roles,(sub,True)),('source-exemptions',self.client.exemptions,(sub,)),('source-exemption-descendants',self.client.exemptions,(sub,True)),('target-policies',self.client.policies,(ts,)),('target-roles',self.client.roles,(ts,)),('target-exemptions',self.client.exemptions,(ts,)),('compliance',self.client.run,(['policy','state','summarize','--subscription',sid],))]
            if self.detailed: tasks.append(('policy-states',self.client.run,(['policy','state','list','--subscription',sid],)))
            data = {}
            for label, rows in self.batch(tasks):
                if rows is not None:
                    data[label]=rows; self.save('scope-data/'+label+'.json',rows)
            if 'compliance' in data: self.compliance.append({'subscription':sid,**data['compliance'].get('results',{})})
            old_ids=[n['id'] for n in old]; new_ids=[n['id'] for n in new]
            result={}
            for kind, store in [('policies',self.assignments),('roles',self.roles),('exemptions',self.exemptions)]:
                # Exemptions use their resource ID parent as scope if not explicit.
                def prepare(rows):
                    if kind=='exemptions':
                        return [{**r,'scope':prop(r,'scope') or r['id'].rsplit('/providers/',1)[0]} for r in rows]
                    return rows
                desc={'policies':'policy','roles':'role','exemptions':'exemption'}[kind]
                current=list(index(prepare(data.get('source-'+kind,[]))+prepare(data.get('source-'+desc+'-descendants',[]))).values())
                before=applicable(current,old_ids,sub)
                target_rows=applicable(prepare(data.get('target-'+kind,[])),new_ids)
                after=list(index([r for r in before if within(prop(r,'scope'),sub) or norm(prop(r,'scope')) in {norm(x) for x in new_ids}|{'/'}]+target_rows).values())
                self.add(store,before+after)
                result[kind]=delta(before,after)
                result[kind]['before_count']=len(before); result[kind]['projected_count']=len(after)
            self.resolve_definitions(); self.resolve_roles()
            findings=[]
            def finding(category, obj, message): findings.append({'category':category,'object':obj,'message':message})
            for a in result['policies']['lost']:
                aid=a['id']; did=prop(a,'policyDefinitionId') or ''
                finding('Lost assignment',aid,'Review whether equivalent target coverage is required; do not blindly copy.')
                for ref in [did]+[r.get('policyDefinitionId','') for r in prop(self.definitions.get(norm(did),{}),'policyDefinitions',[]) or []]:
                    if ref.lower().startswith(MG.lower()) and norm(ref.lower().split('/providers/microsoft.authorization/')[0]) not in {norm(x) for x in new_ids}:
                        finding('Definition scope',ref,'Not available from the target ancestry; review relocation if reusing the rule.')
                if a.get('identity'): finding('Policy identity',aid,'A recreated SystemAssigned assignment gets a new principal; validate least-privilege RBAC. UserAssigned identity reuse requires review.')
            for a in result['policies']['gained']:
                finding('New assignment',a['id'],'Review parameters, effect, exclusions and potential deployment/remediation impact.')
            for a in result['roles']['lost']:
                rid=(prop(a,'roleDefinitionId') or '').rsplit('/',1)[-1].lower()
                rd=self.role_defs.get(rid,{})
                scopes=prop(rd,'assignableScopes',[]) or []
                if scopes and not any(norm(s) in {norm(x) for x in new_ids}|{'/'} or within(sub,s) for s in scopes):
                    finding('Role availability',a['id'],'Role assignableScopes do not cover target ancestry or subscription; review replacement.')
            lost_ids={norm(a['id']) for a in result['policies']['lost']}
            for e in result['exemptions']['retained']:
                if norm(prop(e,'policyAssignmentId')) in lost_ids: finding('Exemption reference',e['id'],'Exemption references an assignment no longer inherited; review mapping.')
            self.analysis={'source':source,'target':target,'subscription':sid,'status':'partial' if self.errors else 'projection-only','delta':result,'findings':findings}
            self.save('migration-impact.json',self.analysis)
        except Exception as e:
            self.errors.append({'operation':'focused-inventory','error':str(e)})
        finally:
            self.finish(source,tenant)
            self.focused_report()

    def focused_report(self):
        def table(headers, rows):
            return '<table><tr>'+''.join('<th>'+escape(str(x))+'</th>' for x in headers)+'</tr>'+''.join('<tr>'+''.join('<td>'+escape(str(x))+'</td>' for x in r)+'</tr>' for r in rows)+'</table>'
        a=self.analysis
        sections=['<h1>Single subscription migration impact</h1>', '<p>'+escape(f'{self.source} → {self.target} | {self.sid}')+'</p>', '<p>Read-only projection by assignment ID. Lost/gained does not prove a change of effective permissions or rule coverage. No migration executed.</p>']
        if self.errors: sections.append('<h2>PARTIAL / NOT VALIDATED</h2><p>Collection errors prevent reliable conclusions.</p>')
        if a:
            for kind,d in a['delta'].items():
                sections.append('<h2>'+escape(kind.title())+'</h2>'+table(['Before','Projected','Retained','Lost','Gained'],[[d['before_count'],d['projected_count'],len(d['retained']),len(d['lost']),len(d['gained'])]]))
                for status in ('lost','gained','retained'):
                    sections.append('<h3>'+status.title()+'</h3>'+table(['Name / role','Scope','Object ID','Definition / principal'],[(prop(r,'displayName') or prop(r,'roleDefinitionName') or r.get('name',''),prop(r,'scope'),r['id'],prop(r,'policyDefinitionId') or prop(r,'principalId') or prop(r,'policyAssignmentId')) for r in d[status]]))
            sections.append('<h2>Dependency findings</h2>'+table(['Category','Object','Review'],[(f['category'],f['object'],f['message']) for f in a['findings']]))
        sections.append('<h2>Errors</h2>'+table(['Operation','Error'],[(e['operation'],e['error']) for e in self.errors]))
        sections.append('<p><a href="inventory.html">Detailed inventory and baseline compliance</a></p>')
        (self.output/'reports/migration-impact.html').write_text('<!doctype html><meta charset="utf-8"><title>Migration impact</title><style>body{font:15px system-ui;max-width:1250px;margin:30px auto;padding:20px;color:#213247}table{border-collapse:collapse;width:100%;margin-bottom:20px}td,th{padding:9px;border-bottom:1px solid #ddd;text-align:left;overflow-wrap:anywhere;max-width:450px}th{background:#e8eef6}</style>'+''.join(sections),encoding='utf-8')
