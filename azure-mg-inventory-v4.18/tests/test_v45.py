import copy
import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from src.autoplan import propose,rehearse
from src.compiler import load,read
from src.providers.policy import compare_assignment,compare_projected
from src.providers.rbac import permissions_signature,compare_grant
from src.operation_graph import validate_graph
from src.engine.transitions import simulate
from src.decisions import AUTHORIZE_REPLACEMENT
from examples.architecture_demo import run_scenario
from test_compiler import fixture, policy, definition, NOW
from test_focused import SUB,OLD,NEW,ROOT,SID,TENANT,DEF

class ReconciliationTests(unittest.TestCase):
    def test_cross_id_custom_equivalence(self):
        a=OLD+'/providers/Microsoft.Authorization/policyDefinitions/old';b=NEW+'/providers/Microsoft.Authorization/policyDefinitions/new'
        d=[definition(a,'Custom'),definition(b,'Custom')];p=propose(fixture(lost=[policy(a)],gained=[policy(b,NEW)],definitions=d),NOW)
        self.assertEqual(p['status'],'READY_FOR_DRY_RUN',p['blockers']);self.assertEqual([o['kind'] for o in p['operations']],['move-subscription']);self.assertEqual(p['strategy_evaluations'][0]['selected']['relation'],'EQUIVALENT_SUPPORTED_SUBSET')
    def test_profile_disables_cross_id_reuse(self):
        a=OLD+'/providers/Microsoft.Authorization/policyDefinitions/old';b=NEW+'/providers/Microsoft.Authorization/policyDefinitions/new';d=[definition(a,'Custom'),definition(b,'Custom')];p=propose(fixture(lost=[policy(a)],gained=[policy(b,NEW)],definitions=d),NOW,profile={'allow_cross_id_policy_reuse':False});self.assertEqual(p['status'],'READY_FOR_DRY_RUN',p['blockers']);self.assertEqual(p['strategy_evaluations'][0]['selected']['strategy'],'RECREATE');self.assertEqual(len(p['operations']),3)
    def test_different_rules_not_equivalent(self):
        a,b=DEF+'a',DEF+'b';d=[definition(a,'Custom'),definition(b,'Custom',['westus'])]
        self.assertEqual(compare_assignment(policy(a),policy(b,NEW),d),'UNKNOWN')
    def test_version_selector_prevents_cross_id_match(self):
        a,b=DEF+'a',DEF+'b';r=policy(a);r['definitionVersion']='1.*.*'
        self.assertEqual(compare_assignment(r,policy(b,NEW),[definition(a,'Custom'),definition(b,'Custom')]),'UNKNOWN')
    def test_selector_prevents_cross_id_match(self):
        a,b=DEF+'a',DEF+'b';r=policy(a);r['resourceSelectors']=[{'name':'loc','selectors':[{'kind':'resourceLocation','in':['eastus']}]}]
        self.assertEqual(compare_assignment(r,policy(b,NEW),[definition(a,'Custom'),definition(b,'Custom')]),'UNKNOWN')
    def test_sibling_exclusions_normalized_but_pilot_not(self):
        r=policy();q=policy(scope=NEW);r['notScopes']=['/subscriptions/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa/resourceGroups/excluded',SUB+'/resourceGroups/keep-out'];q['notScopes']=[SUB+'/resourceGroups/keep-out'];b=fixture(lost=[r],gained=[q],definitions=[definition()]);self.assertEqual(compare_projected(r,q,b),'IDENTICAL_CONFIGURATION');q['notScopes']=[];self.assertEqual(compare_projected(r,q,b),'UNKNOWN')
    def test_equivalent_roles_preserve_permission_blocks(self):
        rd={'id':DEF+'a','permissions':[{'actions':['Microsoft.Storage/*'],'notActions':['Microsoft.Storage/storageAccounts/delete']}]};q=copy.deepcopy(rd);q['id']=DEF+'b';q['permissions'][0]['actions']=['microsoft.storage/*'];self.assertEqual(permissions_signature(rd),permissions_signature(q));q['permissions'][0]['notActions']=[];self.assertNotEqual(permissions_signature(rd),permissions_signature(q))
    def test_resource_inventory_blocks_new_supported_restriction(self):
        p=policy(scope=NEW);b=fixture(gained=[p],definitions=[definition()]);b['resources']=[{'id':SUB+'/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm','location':'westus','type':'Microsoft.Compute/virtualMachines'}];r=propose(b,NOW);self.assertEqual(r['status'],'BLOCKED');self.assertEqual(len(r['resource_screening']['findings']),1)
    def test_resource_exclusion_prevents_false_positive(self):
        p=policy(scope=NEW);p['notScopes']=[SUB+'/resourceGroups/rg'];b=fixture(gained=[p],definitions=[definition()]);b['resources']=[{'id':SUB+'/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm','location':'westus','type':'Microsoft.Compute/virtualMachines'}];r=propose(b,NOW);self.assertFalse(r['resource_screening']['findings']);self.assertEqual(r['status'],'READY_FOR_DRY_RUN',r['blockers'])
    def test_transition_dependency_failure_detected(self):
        d=OLD+'/providers/Microsoft.Authorization/policyDefinitions/test';b=fixture(lost=[policy(d)],definitions=[definition(d,'Custom')]);p=propose(b,NOW);self.assertEqual(p['transition_rehearsal']['status'],'SIMULATED_MATCH');p['operations'][0],p['operations'][1]=p['operations'][1],p['operations'][0];self.assertEqual(simulate(b,p)['status'],'FAILED')
    def test_generated_hierarchies(self):
        import random,uuid
        from test_autoplan import refresh
        rng=random.Random(44)
        for i in range(20):
            b=fixture(lost=[policy()],definitions=[definition()]);root=ROOT;parent=root
            for j in range(rng.randint(1,5)):
                group='/providers/Microsoft.Management/managementGroups/branch-'+str(i)+'-'+str(j);b['topology'].append({'id':group,'parent':parent});parent=group
            next(n for n in b['topology'] if n['id']==OLD)['parent']=parent;refresh(b)
            r=propose(b,NOW);self.assertEqual(r['status'],'READY_FOR_DRY_RUN',r['blockers']);self.assertFalse(validate_graph(r['operations'],SID,'old','new')[0]);self.assertEqual(r['transition_rehearsal']['status'],'SIMULATED_MATCH');self.assertEqual(r,propose(b,NOW));self.assertTrue(all(o['kind']=='move-subscription' or o['resource_id'].lower().startswith(SUB.lower()+'/') for o in r['operations']))

class ArchitectureFixtureTests(unittest.TestCase):
    def run_demo(self,scenario,authorize=True):
        with tempfile.TemporaryDirectory() as t,contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
            path=Path(t)/'scenario';r=run_scenario(scenario,path,authorize);p=read(path/'saved-plan.json');b=load(path)
            self.assertTrue(p['synthetic_demo']);self.assertTrue((path/'reports/report.html').exists());return r,p,b
    def test_compatible_architecture(self):
        r,p,b=self.run_demo('compatible');self.assertEqual(r['initial_status'],'DECISION_REQUIRED');self.assertEqual(r['status'],'READY_FOR_DRY_RUN');self.assertEqual(r['policy_counts'],{'retained':20,'lost':7,'gained':4});self.assertEqual(len(r['operations']),12);self.assertEqual(r['rehearsal']['transition_rehearsal']['final_counts']['policies'],28);self.assertEqual(r['rehearsal']['azure_writes'],0);self.assertFalse(any(c[0]=='group' and c[1]==p['tenant'] for c in r['collector_calls']));self.assertEqual(rehearse(p,b)['status'],'DRY_RUN_COMPLETE')
    def test_compatibility_without_decision_does_not_apply(self):
        r,p,b=self.run_demo('compatible',False);self.assertEqual(r['status'],'DECISION_REQUIRED');self.assertEqual(len(p['questions']),1);self.assertRaises(ValueError,rehearse,p,b)
    def test_conflict_blocks(self):
        r,p,b=self.run_demo('conflict');self.assertEqual(r['status'],'BLOCKED');self.assertEqual(len(p['resource_screening']['findings']),6);self.assertEqual(p['transition_rehearsal']['status'],'NOT_RUN_BLOCKED');self.assertRaises(ValueError,rehearse,p,b)
    def test_realistic_version_guard(self):
        r,p,b=self.run_demo('versioned');self.assertEqual(r['status'],'BLOCKED');self.assertTrue(any('version' in x.lower() for x in p['blockers']));self.assertEqual(p['transition_rehearsal']['status'],'NOT_RUN_BLOCKED')
    def test_shared_definition_reused(self):
        r,p,b=self.run_demo('reuse-definition');self.assertEqual(r['status'],'READY_FOR_DRY_RUN');self.assertEqual(sum(o['kind']=='create-policyDefinitions' for o in p['operations']),3);self.assertTrue(p['definition_remaps']);self.assertEqual(len(p['operations']),11)
    def test_no_prompt_narrow_grant(self):
        r,p,b=self.run_demo('narrow-grant');self.assertEqual(r['initial_status'],'READY_FOR_DRY_RUN');self.assertFalse(r['initial_questions'])
    def test_admin_role_requires_explicit_decision(self):
        r,p,b=self.run_demo('missing-owner');self.assertEqual(r['status'],'DECISION_REQUIRED');self.assertTrue(any(q['kind']=='OUTGOING_ADMIN_ACCESS' for q in p['questions']));self.assertTrue(any('administration' in x for x in p['blockers']));self.assertRaises(ValueError,rehearse,p,b)
    def test_managed_identity_retained_grant_not_retired(self):
        r,p,b=self.run_demo('retained-dependency');self.assertEqual(r['status'],'BLOCKED');self.assertFalse(any(o['kind']=='retire-role-assignment' for o in p['operations']))
    def test_authorized_retained_role_replacement(self):
        r,p,b=self.run_demo('retained-role');self.assertEqual(r['status'],'READY_FOR_DRY_RUN',p['blockers']);self.assertEqual(len(r['initial_questions']),2);self.assertEqual(len(p['retired_roles']),1);retire=next(o for o in p['operations'] if o['kind']=='retire-role-assignment');self.assertTrue(retire['rollback']['only_if_deleted_by_run']);self.assertEqual(retire['method'],'DELETE');self.assertIn(retire['id'],p['operations'][-1]['depends_on']);self.assertEqual(p['transition_rehearsal']['status'],'SIMULATED_MATCH');self.assertFalse(validate_graph(p['operations'],p['subscription'],p['source'],p['target'])[0]);bad=copy.deepcopy(p['operations']);next(o for o in bad if o['kind']=='retire-role-assignment')['depends_on']=[];self.assertTrue(validate_graph(bad,p['subscription'],p['source'],p['target'])[0]);self.assertEqual(rehearse(p,b)['azure_writes'],0)


# Legacy compatibility profile: retain the original review-by-object expectations.
from legacy_profile import setUpModule, tearDownModule

if __name__=='__main__':unittest.main()
