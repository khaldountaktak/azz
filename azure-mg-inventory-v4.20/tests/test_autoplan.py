import copy
import json
import tempfile
import unittest
from datetime import datetime, timezone, timedelta
from pathlib import Path
from src.autoplan import propose,rehearse
from src.compiler import load
from src.focused import FocusedInventory
from src.planner import build_plan
from src.review import enhance
from test_compiler import remediation_definition, fixture, policy, definition, NOW
from test_focused import Fake, SID, TENANT, SUB, OLD, NEW, ROOT, DEF


def refresh(b):
    b['plan']=enhance(build_plan(b['analysis'],b['errors'],b['definitions'],b['roles'],b['identities'],b['topology']),b['analysis'],b['definitions'],b['topology'])
    return b

class AutomaticTests(unittest.TestCase):
    def test_move_only(self):
        b=fixture();p=propose(b,NOW); self.assertEqual(p['status'],'READY_FOR_DRY_RUN',p['blockers']);self.assertEqual([x['kind'] for x in p['operations']],['move-subscription']);self.assertFalse(p['execution_enabled']);self.assertTrue(all(not g['approved'] for g in p['preflight_evidence']));self.assertEqual(rehearse(p,b,now=NOW)['azure_writes'],0)
    def test_reuse_full_pilot(self):
        p=propose(fixture(lost=[policy()],gained=[policy(scope=NEW)],definitions=[definition()]),NOW);self.assertEqual(p['status'],'READY_FOR_DRY_RUN',p['blockers']);self.assertEqual([o['kind'] for o in p['operations']],['move-subscription']);self.assertIn('REUSE',[c['action'] for c in p['changes']])
    def test_recreate_custom(self):
        did=OLD+'/providers/Microsoft.Authorization/policyDefinitions/test';p=propose(fixture(lost=[policy(did)],definitions=[definition(did,'Custom')]),NOW);self.assertEqual(p['status'],'READY_FOR_DRY_RUN',p['blockers']);self.assertEqual([o['kind'] for o in p['operations']],['create-policyDefinitions','create-policy-assignment','move-subscription'])
    def test_conflict_after_recreation(self):
        did=OLD+'/providers/Microsoft.Authorization/policyDefinitions/test';newdid=NEW+'/providers/Microsoft.Authorization/policyDefinitions/test';b=fixture(lost=[policy(did)],gained=[policy(newdid,NEW)],definitions=[definition(did,'Custom',['eastus']),definition(newdid,'Custom',['westus'])]);p=propose(b,NOW);self.assertEqual(p['status'],'DECISION_REQUIRED');self.assertTrue(p['conflicts']['destination']['findings']);self.assertRaises(ValueError,rehearse,p,b,now=NOW)
    def test_existing_conflict_informational(self):
        did=OLD+'/providers/Microsoft.Authorization/policyDefinitions/test';other='/providers/Microsoft.Authorization/policyDefinitions/other';b=fixture(lost=[policy(did)],definitions=[definition(did,'Custom',['eastus']),definition(other,values=['westus'])]);b['analysis']['delta']['policies']['retained']=[policy(other,SUB,'local')];refresh(b);p=propose(b,NOW);self.assertEqual(p['status'],'READY_FOR_DRY_RUN',p['blockers']);self.assertTrue(p['conflicts']['destination']['findings'][0]['pre_existing'])
    def test_whole_pilot_exclusion(self):
        r=policy();r['notScopes']=[SUB];p=propose(fixture(lost=[r],definitions=[definition()]),NOW);self.assertEqual(p['status'],'READY_FOR_DRY_RUN',p['blockers']);self.assertIn('NOT_APPLICABLE',[x['action'] for x in p['changes']]);self.assertEqual(len(p['operations']),1)
    def test_tampering_and_stale(self):
        b=fixture();p=propose(b,NOW);edited=copy.deepcopy(p);edited['operations'][0]['resource_id']='/bad';self.assertRaises(ValueError,rehearse,edited,b,now=NOW);self.assertRaises(ValueError,rehearse,p,b,now=NOW+timedelta(days=2))
    def test_drift(self):
        b=fixture();p=propose(b,NOW);f=copy.deepcopy(b);f['metadata']['timestamp']=(NOW+timedelta(minutes=1)).isoformat();self.assertTrue(rehearse(p,b,f,NOW+timedelta(minutes=2))['fresh_snapshot_matches']);f['topology'][0]['name']='changed';self.assertRaises(ValueError,rehearse,p,b,f,NOW+timedelta(minutes=2))
    def test_source_only_custom_role(self):
        rid=OLD+'/providers/Microsoft.Authorization/roleDefinitions/'+SID;ra={'id':OLD+'/providers/Microsoft.Authorization/roleAssignments/example','scope':OLD,'roleDefinitionId':rid,'principalId':TENANT,'principalType':'Group'};rd={'id':rid,'roleType':'CustomRole','assignableScopes':[OLD],'permissions':[{'actions':['Microsoft.Resources/subscriptions/resourceGroups/read']}]};p=propose(fixture(roles=[rd],role_lost=[ra]),NOW);self.assertEqual(p['status'],'READY_FOR_DRY_RUN',p['blockers']);self.assertEqual([o['kind'] for o in p['operations']],['create-role-definition','create-role-assignment','move-subscription']);self.assertEqual(p['operations'][0]['body']['properties']['assignableScopes'],[SUB]);self.assertEqual(p['operations'][1]['body']['properties']['roleDefinitionId'],p['operations'][0]['resource_id'])
    def test_system_identity_narrow_grant(self):
        r=policy();r.update(identity={'type':'SystemAssigned','principalId':TENANT},location='eastus');roleid='/providers/Microsoft.Authorization/roleDefinitions/'+SID;scope=SUB+'/resourceGroups/test';ra={'id':scope+'/providers/Microsoft.Authorization/roleAssignments/example','scope':scope,'roleDefinitionId':roleid,'principalId':TENANT,'principalType':'ServicePrincipal'};rd={'id':roleid,'roleName':'Locks Contributor','assignableScopes':['/'],'permissions':[{'actions':['Microsoft.Authorization/locks/*']}]};b=fixture(lost=[r],definitions=[remediation_definition(ra['roleDefinitionId'])],roles=[rd],identities=[{'assignmentId':r['id'],'identity':r['identity'],'observedRoleAssignments':[ra]}]);b['analysis']['delta']['roles']['retained']=[ra];refresh(b);p=propose(b,NOW);self.assertEqual(p['status'],'READY_FOR_DRY_RUN',p['blockers']);op=next(o for o in p['operations'] if o['kind']=='create-role-assignment');self.assertTrue(op['resource_id'].startswith(scope+'/'));self.assertEqual(op['body']['properties']['principalId']['path'],'identity.principalId')
    def test_lost_exemption_of_retained_assignment(self):
        r=policy(scope=ROOT);b=fixture(definitions=[definition()]);b['analysis']['delta']['policies']['retained']=[r];ex={'id':OLD+'/providers/Microsoft.Authorization/policyExemptions/example','scope':OLD,'policyAssignmentId':r['id'],'exemptionCategory':'Waiver'};b['analysis']['delta']['exemptions']['lost']=[ex];refresh(b);p=propose(b,NOW);self.assertEqual(p['status'],'READY_FOR_DRY_RUN',p['blockers']);op=next(o for o in p['operations'] if o['kind']=='create-exemption');self.assertEqual(op['phase'],'prepare');self.assertEqual(op['body']['properties']['policyAssignmentId'],r['id'])
    def test_live_report_saved_plan(self):
        class TreeFake(Fake):
            def hierarchy(self,mg):return {'id':ROOT,'children':[{'id':OLD,'children':[{'id':SUB}]},{'id':NEW}]}
            def catalog(self,kind):return [definition()] if kind=='policyDefinitions' else []
        with tempfile.TemporaryDirectory() as t:
            path=Path(t)/'out';inv=FocusedInventory(TreeFake(),path);inv.auto_mode=True;inv.run_focused('old',SID,'new',TENANT,topology_root=TENANT);self.assertFalse(inv.errors,inv.errors);p=json.loads((path/'saved-plan.json').read_text());self.assertEqual(rehearse(p,load(path))['status'],'DRY_RUN_COMPLETE');html=(path/'reports/report.html').read_text();self.assertEqual(html.count('data-tab="t'),4);self.assertNotIn('Export reviewed decisions JSON',html)
    def test_incoming_owner_blocks(self):
        rid='/providers/Microsoft.Authorization/roleDefinitions/'+SID;ra={'id':NEW+'/providers/Microsoft.Authorization/roleAssignments/example','scope':NEW,'roleDefinitionId':rid,'principalId':TENANT,'principalType':'Group'};rd={'id':rid,'roleName':'Owner','assignableScopes':['/'],'permissions':[{'actions':['*']}]};b=fixture(roles=[rd]);b['analysis']['delta']['roles']['gained']=[ra];refresh(b);p=propose(b,NOW);self.assertEqual(p['status'],'BLOCKED');self.assertTrue(any('Incoming privileged' in x for x in p['blockers']))
    def test_guarded_deny(self):
        a=definition(values=['eastus']);did=DEF+'2';b=definition(did,values=['westus']);
        for x in (a,b):
            rule=x['properties']['policyRule'];rule['if']={'allOf':[rule['if'],{'field':'type','notEquals':'Microsoft.Example/foo'}]}
        p=propose(fixture(lost=[policy()],gained=[policy(did,NEW)],definitions=[a,b]),NOW);self.assertEqual(p['status'],'DECISION_REQUIRED');self.assertTrue(p['conflicts']['destination']['findings'])

# Legacy compatibility profile: retain the original review-by-object expectations.
from legacy_profile import setUpModule, tearDownModule

