"""Generic topology, reusable inputs, operator plan and complete version histories."""
import contextlib
import copy
import io
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch
from examples.architecture_demo import FixtureAzureClient,run_scenario,variant
from src.request import normalize_request
from src.topology import verified_branch_topology
from src.focused import FocusedInventory,MG,norm
from src.compiler import load,read
from src.autoplan import propose,rehearse
from src.operation_graph import validate_graph
from src.providers.versions import analysis_definition,verified_relocation_catalog,validate_version_payload
from src.inventory import prop
from src.plan_report import plan_snapshot

TENANT='11111111-1111-4111-8111-111111111111'
SID='22222222-2222-4222-8222-222222222222'
REQUEST=dict(tenant=TENANT,subscription=SID,source_management_group='branch-a',target_management_group='branch-b')
SUB={'id':'/subscriptions/'+SID,'name':SID,'displayName':'Synthetic subscription'}

def paths(mapping,tenant=TENANT):
    def fetch(mg):
        names=mapping[mg]
        return {'id':MG+mg,'properties':{'tenantId':tenant,'displayName':mg,'details':{'parent':{'id':MG+names[-1]} if names else None,'path':[{'name':name} for name in names]}}}
    return fetch

class V412Tests(unittest.TestCase):
    def run_demo(self,name,approve=True,auto=True):
        with tempfile.TemporaryDirectory() as t,contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
            path=Path(t)/'scenario';r=run_scenario(name,path,approve,auto);p=read(path/'saved-plan.json');b=load(path)
            return r,p,b,read(path/'operator-plan.json'),(path/'migration-runbook.md').read_text(),(path/'reports/report.html').read_text(),read(path/'migration-request.json')
    def test_request_validation_and_reuse(self):
        v=normalize_request(REQUEST);self.assertEqual(v['workers'],4);self.assertIsNone(v['topology_root']);self.assertEqual(normalize_request(v),v)
        for bad in ({**REQUEST,'credential':'secret'},{**REQUEST,'workers':0},{**REQUEST,'target_management_group':'EXACT_TARGET'},{**REQUEST,'target_management_group':'branch-A'},{**REQUEST,'profile':{'allowed_target_management_groups':['other']}},{**REQUEST,'tenant':'bad'}):self.assertRaises(ValueError,normalize_request,bad)
    def test_paths_sibling_and_cross_branch(self):
        mapping={'branch-a':[TENANT,'landing-a'],'branch-b':[TENANT,'landing-b','workloads']};calls=[];fetch=paths(mapping)
        nodes=verified_branch_topology('branch-a','branch-b',SUB,TENANT,lambda mg:(calls.append(mg) or fetch(mg)))
        self.assertEqual(calls,['branch-a','branch-b']);self.assertEqual(len(nodes),7);self.assertEqual(next(n['parent'] for n in nodes if n['id']==SUB['id']),MG+'branch-a')
    def test_paths_ancestor_descendant_root(self):
        for source,target,mapping in [('parent','child',{'parent':[TENANT],'child':[TENANT,'parent']}),('child','parent',{'parent':[TENANT],'child':[TENANT,'parent']}),(TENANT,'child',{TENANT:[],'child':[TENANT]}),('child',TENANT,{TENANT:[],'child':[TENANT]})]:
            nodes=verified_branch_topology(source,target,SUB,TENANT,paths(mapping));self.assertEqual(len([n for n in nodes if n['parent'] is None]),1);self.assertEqual(nodes[-1]['parent'],MG+source)
    def test_reject_incomplete_and_inconsistent_paths(self):
        for mapping in ({'branch-a':['other'],'branch-b':[TENANT]},{'branch-a':[TENANT,'x','x'],'branch-b':[TENANT]},{'branch-a':[TENANT,'a','x'],'branch-b':[TENANT,'b','x']}):self.assertRaises(ValueError,verified_branch_topology,'branch-a','branch-b',SUB,TENANT,paths(mapping))
        self.assertRaises(ValueError,verified_branch_topology,'branch-a','branch-b',SUB,TENANT,paths({'branch-a':[TENANT],'branch-b':[TENANT]},tenant=SID))
    def test_complete_cross_branch_scenario(self):
        r,p,b,s,md,html,request=self.run_demo('v412-cross-branch');self.assertEqual(p['status'],'READY_FOR_DRY_RUN',p['blockers']);self.assertEqual(p['transition_rehearsal']['status'],'SIMULATED_MATCH');self.assertFalse(any(c[0]=='hierarchy' for c in r['collector_calls']));self.assertTrue(any(c[0]=='management_group_path' for c in r['collector_calls']));self.assertIsNone(request['topology_root']);self.assertEqual(rehearse(p,b)['azure_writes'],0);self.assertEqual(propose(b,profile=p['profile'],decisions=p['decision_inputs']),p)
        self.assertIn('Independent branch',html);self.assertIn('Go/no-go checklist',md);self.assertIn('not ready for live migration',html);self.assertEqual(s['live_execution'],'DISABLED — no Azure writes')
    def test_complete_multiple_version_history_and_graph(self):
        _,p,b,s,md,html,_=self.run_demo('v412-multiversion');self.assertEqual(p['status'],'READY_FOR_DRY_RUN',p['blockers']);self.assertEqual(len(p['operations']),18);self.assertEqual(len(p['version_relocations']),5)
        self.assertEqual(sum(o['kind']=='create-policy-definition-version' for o in p['operations']),4);self.assertEqual(sum(o['kind']=='create-initiative-version' for o in p['operations']),1)
        self.assertTrue(all(v['versions']==['1.0.0','1.1.0'] for v in p['version_relocations'].values()));self.assertEqual(rehearse(p,b)['status'],'DRY_RUN_COMPLETE')
        assign=next(o for o in p['operations'] if o['kind']=='create-policy-assignment' and (o.get('body') or {}).get('identity'));self.assertEqual(assign['body']['properties']['definitionVersion'],'1.0.*')
        ops=copy.deepcopy(p['operations']);bad=next(o for o in ops if o['id']==assign['id']);bad['depends_on'].pop();issues,_=validate_graph(ops,p['subscription'],p['source'],p['target']);self.assertTrue(any('complete version catalog' in x for x in issues));self.assertIn('Restore initiative version',md)
    def test_reject_incomplete_multi_and_effective_drift(self):
        f=variant('v412-multiversion');d=next(x for x in f['definitions'] if norm(x['id']) in f['version_catalogs']);d['_migration_version_evidence']={'complete':True,'rows':copy.deepcopy(f['version_catalogs'][norm(d['id'])])}
        self.assertEqual(len(verified_relocation_catalog(d,'1.0.*','1.0.0')),2)
        self.assertRaises(ValueError,verified_relocation_catalog,d,'1.*.*','1.0.0')
        d['_migration_version_evidence']['rows'][1]['properties']['description']='Contradictory body';self.assertRaises(ValueError,verified_relocation_catalog,d,'1.0.*','1.0.0')
    def test_preview_metadata_requires_exact_proof(self):
        d={'id':'/providers/Microsoft.Authorization/policyDefinitions/example','properties':{'policyType':'BuiltIn','version':'2.0.0','policyRule':{'if':{},'then':{'effect':'audit'}}}}
        row=copy.deepcopy(d);row['id']+='/versions/1.2.0';row['properties'].update(version='1.2.0',metadata={'preview':True});d['_migration_analysis_versions']={'1.2.0-preview':row}
        ref={'definitionVersion':'1.*.*-preview','effectiveDefinitionVersion':'1.2.0'};resolved,origin=analysis_definition(ref,d);self.assertEqual(prop(resolved,'version'),'1.2.0-preview');self.assertIn('PREVIEW_BODY_REQUIRED',origin);self.assertEqual(prop(row,'version'),'1.2.0');row['properties']['metadata']['preview']=False;self.assertRaises(ValueError,analysis_definition,ref,d)
    def test_azure_numeric_effective_version_for_preview_wildcard(self):
        from src.conflicts import expand,scan
        from src.providers.versions import NUMERIC_EFFECTIVE
        did='/providers/Microsoft.Authorization/policyDefinitions/example'
        d={'id':did,'properties':{'policyType':'BuiltIn','version':'8.10.2','policyRule':{'if':{'field':'location','notIn':['eastus']},'then':{'effect':'deny'}}}}
        member={'policyDefinitionId':did,'policyDefinitionReferenceId':'example-member','definitionVersion':'8.10.*-preview','effectiveDefinitionVersion':'8.10.2'}
        initiative={'id':'/providers/Microsoft.Authorization/policySetDefinitions/example','properties':{'policyType':'BuiltIn','version':'1.0.0','policyDefinitions':[member]}}
        assignment={'id':'/retained','scope':'/','policyDefinitionId':initiative['id']}
        other=copy.deepcopy(d);other['id']+='-other';other['properties']['policyRule']['if']['notIn']=['northeurope']
        incoming={'id':'/incoming','scope':'/','policyDefinitionId':other['id']}
        original=copy.deepcopy(member)
        rules,unknown=expand([assignment,incoming],[initiative,d,other])
        self.assertFalse(unknown);self.assertEqual(member,original)
        self.assertEqual(rules[0]['version_resolution'],NUMERIC_EFFECTIVE)
        self.assertEqual(rules[0]['resolved_version'],'8.10.2')
        self.assertEqual(scan(rules)[0]['category'],'DISJOINT_DENY')
        for change in ({'effectiveDefinitionVersion':None},{'effectiveDefinitionVersion':'8.11.0'},{'definitionVersion':'8.10.2-preview'},{'policyDefinitionId':'/other'}):
            self.assertRaises(ValueError,analysis_definition,{**member,**change},d)
        previous=copy.deepcopy(d);previous['id']+='/versions/8.10.2'
        d['properties']['version']='9.0.0'
        d['_migration_analysis_versions']={'8.10.2':previous}
        self.assertEqual(analysis_definition(member,d)[0]['properties']['version'],'8.10.2')
        previous['id']='/wrong/versions/8.10.2'
        self.assertRaises(ValueError,analysis_definition,member,d)

    def test_blocked_operator_plan_does_not_claim_ready(self):
        _,p,b,s,md,html,_=self.run_demo('v49-version-missing',False);self.assertEqual(s['status'],'BLOCKED');self.assertGreater(s['raw_blocker_count'],0);self.assertIn('Stop — unresolved findings',html);self.assertIn('PIM',md);self.assertRaises(ValueError,rehearse,p,b)
    def test_cli_request_full_collection(self):
        import main
        import json
        f=variant('v410-preview-inheritance');request=dict(tenant=f['tenant'],subscription=f['subscription'],source_management_group=f['source'],target_management_group=f['target'])
        with tempfile.TemporaryDirectory() as t,contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
            root=Path(t);inp=root/'request.json';inp.write_text(json.dumps(request));out=root/'runs'
            with patch.object(main,'AzureClient',lambda:FixtureAzureClient(f)),patch('sys.argv',['main.py','plan','--request',str(inp),'--output-dir',str(out),'--non-interactive','--log-level','summary']):rc=main.main()
            self.assertEqual(rc,3);snapshot=next(out.iterdir());self.assertEqual(read(snapshot/'migration-request.json'),normalize_request(request));self.assertTrue((snapshot/'migration-runbook.md').exists());self.assertEqual(read(snapshot/'operator-plan.json')['status'],'DECISION_REQUIRED')


# Legacy compatibility profile: retain the original review-by-object expectations.
from legacy_profile import setUpModule, tearDownModule

if __name__=='__main__':unittest.main()
