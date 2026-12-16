"""Run the actual focused collector, reconciliation, compiler and rehearsal against JSON.
No Azure CLI, network or live write operation is available to this mock adapter.
"""
import argparse
import copy
import json
import os
import sys
from pathlib import Path
from datetime import datetime,timezone
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from src.focused import FocusedInventory,MG,norm
from src.inventory import walk,prop
from src.compiler import read,write,load
from src.plan_report import plan_snapshot
from src.autoplan import rehearse
from src.decisions import AUTHORIZE_GRANT,AUTHORIZE_REPLACEMENT,PRESERVE_ADMIN,ACCEPT_ADMIN_INHERIT

SCENARIOS=('compatible','conflict','versioned','reuse-definition','narrow-grant','missing-owner','retained-dependency','retained-role','diagnostic-rich','v48-resolvable','v48-multiple-versions','v48-location-override','v49-version-mismatch','v49-version-missing','v49-conditional-owner','v410-preview-inheritance','v412-multiversion','v412-cross-branch','v417-root-only','v417-root-only-role-unavailable')
class FixtureAzureClient:
    def __init__(self,data):self.data=copy.deepcopy(data);self.calls=[];self.nodes={norm(n['id']):n for n in walk(self.data['hierarchy'])}
    def get_account(self):return {'tenantId':self.data['tenant']}
    def group(self,mg,expand=False):
        self.calls.append(('group',mg))
        if mg==self.data['tenant']:raise RuntimeError('Synthetic root access denied')
        return copy.deepcopy(self.nodes[norm(MG+mg)])
    def hierarchy(self,mg):
        self.calls.append(('hierarchy',mg));return copy.deepcopy(self.nodes[norm(MG+mg)])
    def management_group_path(self,mg):
        from src.topology import flatten
        self.calls.append(('management_group_path',mg))
        nodes={norm(n['id']):n for n in flatten(self.data['hierarchy'])};key=norm(MG+mg);anc=[];cur=nodes[key].get('parent')
        while cur:
            anc.insert(0,{'name':cur.rsplit('/',1)[-1],'displayName':nodes[norm(cur)]['name']});cur=nodes[norm(cur)].get('parent')
        if mg!=self.data['tenant'] and (not anc or anc[0]['name']!=self.data['tenant']):anc.insert(0,{'name':self.data['tenant'],'displayName':'Synthetic tenant root'})
        parent={'id':MG+anc[-1]['name']} if anc else None
        return {'id':MG+mg,'properties':{'tenantId':self.data['tenant'],'displayName':nodes[key]['name'],'details':{'parent':parent,'path':anc}}}
    def _rows(self,scope,kind):
        self.calls.append((kind,scope));sub='/subscriptions/'+self.data['subscription'];target=MG+self.data['target']
        if norm(scope)==norm(sub):return copy.deepcopy(self.data['source_'+kind])
        if norm(scope)==norm(target):return copy.deepcopy(self.data['target_'+kind])
        raise AssertionError('Unexpected detailed collection scope '+scope)
    def policies(self,scope,descendants=False):return self._rows(scope,'policies')
    def roles(self,scope,descendants=False):return self._rows(scope,'roles')
    def exemptions(self,scope,descendants=False):return self._rows(scope,'exemptions')
    def resources(self,subscription):assert subscription==self.data['subscription'];return copy.deepcopy(self.data['resources'])
    def run(self,args):
        assert args[-1]==self.data['subscription'] and args[:2]==['policy','state']
        return copy.deepcopy(self.data['compliance'] if 'summarize' in args else self.data['policy_states'])
    def catalog(self,kind):return [copy.deepcopy(d) for d in self.data['definitions'] if prop(d,'policyType')=='BuiltIn' and ('/policySetDefinitions/' in d['id'])==(kind=='policySetDefinitions')]
    def get(self,rid):return copy.deepcopy(next(d for d in self.data['definitions'] if norm(d['id'])==norm(rid)))
    def definition_versions(self,rid):
        self.calls.append(('definition_versions',rid));return copy.deepcopy(self.data.get('version_catalogs',{}).get(norm(rid),[]))
    def definition_version(self,rid,version):
        self.calls.append(('definition_version',rid,version))
        return copy.deepcopy(next(d for d in self.data.get('version_catalogs',{}).get(norm(rid),[]) if prop(d,'version')==version))
    def role_definition(self,rid,scope):return copy.deepcopy(next(d for d in self.data['role_definitions'] if norm(d['id']).rsplit('/',1)[-1]==norm(rid).rsplit('/',1)[-1]))
    def custom_definitions(self,scope,kind):return [copy.deepcopy(d) for d in self.data['definitions'] if prop(d,'policyType')=='Custom' and norm(d['id']).split('/providers/microsoft.authorization/')[0]==norm(scope) and '/policydefinitions/' in norm(d['id'])]


def variant(scenario):
    if scenario in ('v417-root-only','v417-root-only-role-unavailable'):
        f=variant('v412-cross-branch')
        alz=f['hierarchy'];independent=next(n for n in alz['children'] if n['name']=='example-independent-branch');alz['children'].remove(independent)
        root=MG+f['tenant'];f['hierarchy']={'id':root,'name':f['tenant'],'displayName':'Synthetic tenant root','tenantId':f['tenant'],'type':'Microsoft.Management/managementGroups','children':[alz,independent]};f['topology_root']=f['tenant']
        # The destination has no ALZ inheritance. The root remains common.
        for kind in ('policies','roles','exemptions'):
            f['target_'+kind]=[r for r in f['target_'+kind] if norm(prop(r,'scope'))!=norm(alz['id'])]
        if scenario=='v417-root-only':
            # Positive fixture: the existing custom role is already tenant-wide.
            # The other fixture preserves the old source-only assignable scope.
            role=next(r for r in f['role_definitions'] if r['roleName']=='Example landing zone contributor');old=role['id'];role['id']=root+'/providers/Microsoft.Authorization/roleDefinitions/'+old.rsplit('/',1)[-1];role['assignableScopes']=[root]
            for k in ('source_roles','target_roles'):
                for r in f[k]:
                    if norm(prop(r,'roleDefinitionId'))==norm(old):r['roleDefinitionId']=role['id']
        f['notes'].append('Only Tenant Root is shared. In the compatible variant the custom role is already defined and assignable at the shared root; the unavailable variant retains its original source-only assignable scope.')
        return f
    if scenario=='v412-multiversion':
        f=variant('v48-resolvable');lock=next(r for r in f['source_policies'] if r['name']=='deploy-resource-locks')
        # Preserve a complete older and newer body for every custom dependency.
        # The active assignment deliberately selects the older minor version.
        lock.update(definitionVersion='1.0.*',effectiveDefinitionVersion='1.0.0')
        for d in f['definitions']:
            key=norm(d['id'])
            if key not in f['version_catalogs']:continue
            old=copy.deepcopy(f['version_catalogs'][key][0]);new=copy.deepcopy(old);new['id']=d['id']+'/versions/1.1.0';new['properties']['version']='1.1.0';new['properties']['description']='Synthetic newer version with updated description'
            for row in (old,new):
                for member in prop(row,'policyDefinitions',[]) or []:member['definitionVersion']='1.0.*';member['effectiveDefinitionVersion']='1.0.0'
            f['version_catalogs'][key]=[old,new];d['properties']=copy.deepcopy(new['properties']);d['properties']['versions']=['1.0.0','1.1.0']
        return f
    if scenario=='v412-cross-branch':
        f=variant('v410-preview-inheritance')
        # Move the destination outside the source Landing Zones branch. The
        # tenant and ALZ are still common; Landing Zones governance is lost.
        lz=next(n for n in walk(f['hierarchy']) if norm(n['id'])==norm(MG+'example-landing-zones'))
        target=next(n for n in lz['children'] if norm(n['id'])==norm(MG+f['target']));lz['children'].remove(target)
        branch={'id':MG+'example-independent-branch','name':'example-independent-branch','displayName':'Independent branch','children':[target]};f['hierarchy']['children'].append(branch)
        for kind in ('policies','roles','exemptions'):
            f['target_'+kind]=[r for r in f['target_'+kind] if norm(prop(r,'scope'))!=norm(lz['id'])]
        return f
    if scenario=='v410-preview-inheritance':
        f=variant('v49-version-mismatch')
        # Mixed stable/preview catalog: preserve explicit preview channel.
        base=next(d for d in f['definitions'] if prop(d,'policyType')=='BuiltIn' and prop(d,'version')=='2.0.0' and norm(d['id']) in f['version_catalogs'])
        rows=f['version_catalogs'][norm(base['id'])]
        for v in ('1.2.0-preview','1.4.0-preview','3.0.0-preview'):
            row=copy.deepcopy(base);row['id']+='/versions/'+v;row['properties']['version']=v;row['properties'].pop('versions',None);rows.append(row)
        base['properties']['versions'] += ['1.2.0-preview','1.4.0-preview','3.0.0-preview']
        for d in f['definitions']:
            for i,m in enumerate(prop(d,'policyDefinitions',[]) or []):
                if norm(m.get('policyDefinitionId'))==norm(base['id']) and m.get('definitionVersion')=='1.*.*':
                    m['definitionVersion']='1.*.*-preview' if i%2==0 else '3.*.*-preview';m.pop('effectiveDefinitionVersion',None)
        # Existing destination Owner grant, same user and role: reuse, no new grant.
        source=next(r for r in f['source_roles'] if r['name']=='source-owner');row=copy.deepcopy(source);row['scope']=MG+f['target'];row['id']=row['scope']+'/providers/Microsoft.Authorization/roleAssignments/17ee63fd-652f-4bb5-baa9-b5dd7927ae21';row['name']='existing-equivalent-owner';f['target_roles'].append(row)
        return f
    if scenario.startswith('v49-'):
        f=variant('v48-resolvable');return version_mismatch_fixture(f,scenario)
    f=read(Path(__file__).parent/'fixtures'/'example-landing-zone.json');src=MG+f['source'];sub='/subscriptions/'+f['subscription'];dst=MG+f['target']
    lock=next(r for r in f['source_policies'] if r['name']=='deploy-resource-locks')
    if scenario=='versioned':lock['definitionVersion']='1.*.*'
    elif scenario=='diagnostic-rich':
        # Reproduce the seven observed categories, not the user's real payload.
        import uuid
        lock['definitionVersion']='1.*.*'
        owner=next(r for r in f['target_roles'] if r['name']=='destination-owner')
        owner['principalId']=str(uuid.uuid5(uuid.NAMESPACE_URL,'example-new-destination-administrator'))
        for side in ('source_policies','target_policies'):
            row=next(r for r in f[side] if r['name']=='tenant-audit-1')
            row['overrides']=[{'kind':'policyEffect','value':'audit','selectors':[{'kind':'policyDefinitionReferenceId','in':['example-member']}]}]
    elif scenario.startswith('v48-'):
        import uuid
        # All GUIDs and resource names are fictional. Model 693 NIST-like members
        # with realistic referenceId selectors, not a copy of the real initiative.
        lock['definitionVersion']='1.*.*';lock['effectiveDefinitionVersion']='1.0.0'
        d=next(x for x in f['definitions'] if norm(x['id'])==norm(prop(lock,'policyDefinitionId')))
        members=prop(d,'policyDefinitions');vdefs=[d]+[next(x for x in f['definitions'] if norm(x['id'])==norm(m['policyDefinitionId'])) for m in members]
        f['version_catalogs']={}
        for m in members:m['definitionVersion']='1.*.*';m['effectiveDefinitionVersion']='1.0.0'
        for x in vdefs:
            x['properties'].update(version='1.0.0',versions=['1.0.0']);v=copy.deepcopy(x);v['id']+='/versions/1.0.0';v['properties'].pop('versions');f['version_catalogs'][norm(x['id'])]=[v]
        if scenario=='v48-multiple-versions':
            v=copy.deepcopy(f['version_catalogs'][norm(d['id'])][0]);v['id']=d['id']+'/versions/1.1.0';v['properties']['version']='1.1.0';f['version_catalogs'][norm(d['id'])].append(v)
        source_owner=next(r for r in f['source_roles'] if r['name']=='source-owner');source_owner['principalType']='User'
        incoming=next(r for r in f['target_roles'] if r['name']=='destination-owner');incoming['principalId']=str(uuid.uuid5(uuid.NAMESPACE_URL,'example-new-rbac-sp'));incoming['principalType']='ServicePrincipal'
        role_id='/providers/Microsoft.Authorization/roleDefinitions/'+str(uuid.uuid5(uuid.NAMESPACE_URL,'example-rbac-admin-role'))
        incoming['roleDefinitionId']=role_id
        f['role_definitions'].append({'id':role_id,'roleName':'Role Based Access Control Administrator','roleType':'BuiltInRole','assignableScopes':['/'],'permissions':[{'actions':['Microsoft.Authorization/roleAssignments/write','Microsoft.Authorization/roleAssignments/delete'],'notActions':[]}]})
        common=next(r for r in f['source_policies'] if r['name']=='tenant-audit-1');member_def=next(x for x in f['definitions'] if norm(x['id'])==norm(prop(common,'policyDefinitionId')))
        mid=member_def['id'];iid='/providers/Microsoft.Authorization/policySetDefinitions/example-audit-initiative'
        f['definitions'].append({'id':iid,'properties':{'displayName':'Example control framework (693 members)','policyType':'BuiltIn','parameters':{},'policyDefinitions':[{'policyDefinitionId':mid,'policyDefinitionReferenceId':f'control-{i:03d}','parameters':{}} for i in range(693)]}})
        for side in ('source_policies','target_policies'):
            row=next(r for r in f[side] if r['name']=='tenant-audit-1');row['policyDefinitionId']=iid;row['displayName']='Example control framework (693 members)';row['overrides']=[{'kind':'policyEffect','value':'disabled','selectors':[{'kind':'policyDefinitionReferenceId','in':['control-000','control-001']}]},{'kind':'policyEffect','value':'audit','selectors':[{'kind':'policyDefinitionReferenceId','notIn':['control-000','control-001']}]}]
            if scenario=='v48-location-override':row['overrides'][0]['selectors'].append({'kind':'resourceLocation','in':['francecentral']})
    elif scenario=='conflict':next(r for r in f['target_policies'] if r['name']=='destination-locations')['parameters']['allowed']['value']=['westeurope']
    elif scenario=='reuse-definition':
        d=copy.deepcopy(next(r for r in f['definitions'] if r['id'].endswith('/example-lock-app-insights')));d['id']=MG+'example-landing-zones/providers/Microsoft.Authorization/policyDefinitions/example-shared-lock';f['definitions'].append(d)
    elif scenario=='narrow-grant':
        r=next(r for r in f['role_definitions'] if r['roleName']=='Example landing zone contributor');r['permissions']=[{'actions':['Microsoft.Insights/components/read'],'notActions':[]}]
    elif scenario=='missing-owner':f['target_roles']=[r for r in f['target_roles'] if r['name']!='destination-owner']
    elif scenario=='retained-dependency':
        r=next(r for r in f['role_definitions'] if r['roleName']=='Example landing zone contributor');r['assignableScopes']=[src];r['permissions']=[{'actions':['Microsoft.Insights/components/read'],'notActions':[]}];g=next(r for r in f['source_roles'] if r['name']=='old-contributor');g['scope']=sub;g['id']=sub+'/providers/Microsoft.Authorization/roleAssignments/'+g['id'].rsplit('/',1)[-1]
    elif scenario=='retained-role':
        import uuid
        r=copy.deepcopy(next(r for r in f['role_definitions'] if r['roleName']=='Example landing zone contributor'));r['id']=src+'/providers/Microsoft.Authorization/roleDefinitions/'+str(uuid.uuid5(uuid.NAMESPACE_URL,'example-source-only-ordinary-role'));r['roleName']='Example source-only reader';r['assignableScopes']=[src];r['permissions']=[{'actions':['Microsoft.Insights/components/read'],'notActions':[]}];f['role_definitions'].append(r)
        g=copy.deepcopy(next(r for r in f['source_roles'] if r['name']=='old-contributor'));g.update(id=sub+'/providers/Microsoft.Authorization/roleAssignments/'+str(uuid.uuid5(uuid.NAMESPACE_URL,'example-source-only-local-grant')),name='local-source-only-grant',scope=sub,roleDefinitionId=r['id'],principalId=str(uuid.uuid5(uuid.NAMESPACE_URL,'example-ordinary-group')),principalType='Group');f['source_roles'].append(g)
        f['target_roles'].append(copy.deepcopy(g))
    return f


def version_mismatch_fixture(f,scenario):
    """Synthetic reproduction of 29 + 16 + 1 version-analysis failures.
    Reuses one old built-in body for 45 members, plus one older standalone body.
    """
    common=next(a for a in f['source_policies'] if a['name']=='tenant-audit-1')
    framework=next(d for d in f['definitions'] if norm(d['id'])==norm(prop(common,'policyDefinitionId')))
    members=prop(framework,'policyDefinitions');base=next(d for d in f['definitions'] if norm(d['id'])==norm(members[0]['policyDefinitionId']))
    base['properties']['version']='2.0.0';base['properties']['versions']=['1.0.1','1.3.0','2.0.0']
    def version_row(version):
        d=copy.deepcopy(base);d['id']+='/versions/'+version;d['properties']['version']=version;d['properties'].pop('versions',None);return d
    f['version_catalogs'][norm(base['id'])]=[version_row(v) for v in ('1.0.1','1.3.0','2.0.0')]
    for member in members[:16]:member['definitionVersion']='1.*.*'
    # Second retained initiative with 29 older member references.
    asc={'id':'/providers/Microsoft.Authorization/policySetDefinitions/example-security-monitoring','properties':{'displayName':'Example security monitoring (29 members)','policyType':'BuiltIn','parameters':{},'policyDefinitions':[{'policyDefinitionId':base['id'],'policyDefinitionReferenceId':f'monitor-{i:02d}','definitionVersion':'1.*.*','effectiveDefinitionVersion':'1.3.0','parameters':{}} for i in range(29)]}}
    f['definitions'].append(asc)
    for side in ('source_policies','target_policies'):
        row=next(r for r in f[side] if r['name']=='alz-audit-1');row['policyDefinitionId']=asc['id'];row['displayName']='Example security monitoring (29 members)'
        row=next(r for r in f[side] if r['name']=='alz-audit-2');row.update(definitionVersion='1.0.*',effectiveDefinitionVersion='1.0.1',displayName='Example virtual network logging')
    if scenario=='v49-version-missing':
        f['version_catalogs'][norm(base['id'])]=[version_row('2.0.0')]
    # Reproduce actual CLI shape (null condition fields inside role permissions).
    for role in f['role_definitions']:
        for p in prop(role,'permissions',[]) or []:p.update(condition=None,conditionVersion=None)
    if scenario=='v49-conditional-owner':
        owner=next(r for r in f['source_roles'] if r['name']=='source-owner')
        owner.update(condition="!(ActionMatches{'Microsoft.Authorization/roleAssignments/write'})",conditionVersion='2.0')
    return f


def run_scenario(scenario,out,authorize_demo=False,auto_topology=False):
    f=variant(scenario);client=FixtureAzureClient(f);inv=FocusedInventory(client,out);inv.auto_mode=True;inv.synthetic_demo=True;inv.warnings.extend(f['notes']);inv.run_focused(f['source'],f['subscription'],f['target'],f['tenant'],topology_root=None if auto_topology else f['topology_root']);
    if inv.errors:raise RuntimeError(str(inv.errors))
    initial=read(out/'saved-plan.json');result=initial;write(out/'initial-plan.json',initial)
    if authorize_demo and initial['status']=='DECISION_REQUIRED':
        inputs=copy.deepcopy(initial['decision_inputs'])
        for q in initial['questions']:
            actions={'OBSERVED_PRIVILEGED_GRANT':AUTHORIZE_GRANT,'RETAINED_ROLE_REPLACEMENT':AUTHORIZE_REPLACEMENT,'OUTGOING_ADMIN_ACCESS':PRESERVE_ADMIN,'INCOMING_ADMIN_ACCESS':ACCEPT_ADMIN_INHERIT} if scenario.startswith(('v48-','v49-','v410-','v412-')) else {'OBSERVED_PRIVILEGED_GRANT':AUTHORIZE_GRANT,'RETAINED_ROLE_REPLACEMENT':AUTHORIZE_REPLACEMENT}
            if q['kind'] in actions:inputs['decisions'].append({'question_id':q['id'],'action':actions[q['kind']],'reviewer':'Synthetic security reviewer','rationale':'Fictional test authorization DEMO-001; never valid in Azure','acknowledged':True})
        if inputs!=initial['decision_inputs']:result=plan_snapshot(out,decisions=inputs)
    rehearsal=None
    if result['status']=='READY_FOR_DRY_RUN':
        rehearsal=rehearse(result,load(out));write(out/'dry-run-result.json',rehearsal)
    return {'scenario':scenario,'initial_status':initial['status'],'initial_questions':initial['questions'],'status':result['status'],'blockers':result['blockers'],'policy_counts':{k:len(load(out)['analysis']['delta']['policies'][k]) for k in ('retained','lost','gained')},'changes':result['changes'],'operations':result['operations'],'rehearsal':rehearsal,'resource_screening':result['resource_screening'],'collector_calls':client.calls,'snapshot':str(out)}


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--scenario',choices=SCENARIOS+('all',),default='compatible');p.add_argument('--authorize-demo-grant',action='store_true',help='Supply a fictional approval for the observed broad grant (synthetic data only)');p.add_argument('--output-dir',type=Path,default=Path('snapshots'));p.add_argument('--auto-topology',action='store_true',help='Use automatic ancestry and recursive branch discovery instead of an explicit topology root');args=p.parse_args();os.umask(0o077)
    if args.output_dir.resolve().is_relative_to(Path.cwd().resolve()) and not args.output_dir.resolve().is_relative_to((Path.cwd()/'snapshots').resolve()):p.error('Use snapshots/ or a directory outside the repository')
    root=args.output_dir/('architecture-demo-'+datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S-%f'));root.mkdir(parents=True,exist_ok=False)
    results=[]
    for scenario in SCENARIOS if args.scenario=='all' else (args.scenario,):
        result=run_scenario(scenario,root/scenario,args.authorize_demo_grant,args.auto_topology);results.append(result);print(scenario,':',result['initial_status'],'->',result['status'],'|',len(result['operations']),'candidate operations |',len(result['blockers']),'blockers');print('Report:',root/scenario/'reports/report.html')
    write(root/'demo-results.json',results);print('Results:',root/'demo-results.json');print('Azure writes: NONE (mock adapter)')
    return 0
if __name__=='__main__':raise SystemExit(main())
