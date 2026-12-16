import contextlib,copy,io,tempfile,unittest
from pathlib import Path
from src.autoplan import propose,rehearse
from src.compiler import read,load
from src.decisions import render_questions
from src.providers.versions import selector_matches,analysis_definition,validate_version_payload,verified_single_version
from src.focused import norm
from src.inventory import prop
from examples.architecture_demo import run_scenario
from test_compiler import fixture,policy,definition,NOW
from test_focused import SUB,OLD,NEW,ROOT,DEF,SID,TENANT
from test_autoplan import refresh

class V410Tests(unittest.TestCase):
    def test_preview_channel(self):
        self.assertTrue(selector_matches('1.*.*-preview','1.4.0-preview'))
        self.assertTrue(selector_matches('3.2.*-preview','3.2.9-preview'))
        self.assertFalse(selector_matches('1.*.*','1.4.0-preview'))
        self.assertFalse(selector_matches('1.*.*-preview','1.4.0'))
        self.assertFalse(selector_matches('1.*.0-preview','1.4.0-preview'))
        self.assertFalse(selector_matches('1.*.*-beta','1.4.0-preview'))
    def test_mixed_catalog_and_report(self):
        with tempfile.TemporaryDirectory() as t,contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
            path=Path(t)/'scenario';r=run_scenario('v410-preview-inheritance',path,True);p=read(path/'saved-plan.json');initial=read(path/'initial-plan.json');ev=read(path/'scope-data/policy-version-analysis.json')
            self.assertEqual(p['status'],'READY_FOR_DRY_RUN',p['blockers']);self.assertFalse(ev['unresolved']);self.assertEqual(len(p['operations']),12)
            self.assertTrue(any(x['selected_version']=='1.4.0-preview' for x in ev['resolved_version_references']))
            self.assertTrue(any(x['selected_version']=='3.0.0-preview' for x in ev['resolved_version_references']))
            self.assertFalse(any(q['kind']=='OUTGOING_ADMIN_ACCESS' for q in initial['questions']))
            c=next(x for x in p['changes'] if x['kind']=='roles' and x['action']=='REUSE');self.assertEqual(c['write_intent'],'NO_WRITE');self.assertTrue(norm(c['assignment_scope_after']).endswith('example-workload-target'))
            incoming=next(q['candidate'] for q in initial['questions'] if q['kind']=='INCOMING_ADMIN_ACCESS');self.assertIn('NONE — inherit existing assignment',render_questions(initial));self.assertNotEqual(incoming['source_scope'],incoming['target_scope'])
            self.assertFalse(any((o.get('body') or {}).get('properties',{}).get('principalId')==incoming['original_principal'] for o in p['operations']))
            self.assertEqual(rehearse(p,load(path))['status'],'DRY_RUN_COMPLETE')
    def test_prefer_common_ancestor_to_local_duplicate(self):
        source=policy();ancestor=policy(scope=ROOT,name='ancestor');local=policy(scope=SUB,name='local');b=fixture(lost=[source],definitions=[definition()]);b['analysis']['delta']['policies']['retained']=[ancestor,local];refresh(b);p=propose(b,NOW)
        self.assertEqual(p['status'],'READY_FOR_DRY_RUN',p['blockers']);c=next(x for x in p['changes'] if x['action']=='REUSE');self.assertEqual(c['replacement'],ancestor['id']);self.assertEqual(c['assignment_scope_after'],ROOT);self.assertEqual([o['kind'] for o in p['operations']],['move-subscription'])
    def test_partial_child_grant_does_not_cover_subscription(self):
        rid='/providers/Microsoft.Authorization/roleDefinitions/'+SID;row={'id':OLD+'/providers/Microsoft.Authorization/roleAssignments/source','scope':OLD,'roleDefinitionId':rid,'principalId':TENANT,'principalType':'Group'};rd={'id':rid,'roleName':'Reader example','assignableScopes':['/'],'permissions':[{'actions':['Microsoft.Resources/subscriptions/read']}]};local=copy.deepcopy(row);local['scope']=SUB+'/resourceGroups/example';local['id']=local['scope']+'/providers/Microsoft.Authorization/roleAssignments/local';b=fixture(roles=[rd],role_lost=[row]);b['analysis']['delta']['roles']['retained']=[local];refresh(b);p=propose(b,NOW);self.assertEqual(p['status'],'READY_FOR_DRY_RUN',p['blockers']);self.assertEqual([o['kind'] for o in p['operations']],['create-role-assignment','move-subscription'])
    def test_unknown_preview_body_still_blocked(self):
        d=definition();d['properties']['version']='2.0.0';r=copy.deepcopy(d);r['id']+='/versions/1.1.0-preview';r['properties']['version']='1.1.0-preview';d['_migration_analysis_catalog']={'complete':True,'rows':[r]};ref={'definitionVersion':'1.*.*-preview'}
        self.assertRaises(ValueError,analysis_definition,ref,d)
        d['_migration_analysis_versions']={'1.1.0-preview':r};self.assertEqual(prop(analysis_definition(ref,d)[0],'version'),'1.1.0-preview');r['id']='/wrong/versions/1.1.0-preview';self.assertRaises(ValueError,analysis_definition,ref,d)

# Legacy compatibility profile: retain the original review-by-object expectations.
from legacy_profile import setUpModule, tearDownModule

if __name__=='__main__':unittest.main()
