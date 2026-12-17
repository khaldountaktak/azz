import copy
import json
import tempfile
import unittest
from datetime import datetime, timezone, timedelta
from pathlib import Path
from src.autoplan import propose,rehearse
from src.decisions import OMIT,AUTHORIZE_GRANT,prompt_inputs
from src.operation_graph import validate_graph
from src.profile import normalize_profile
from src.conflicts import expand,scan
from src.plan_report import plan_snapshot
from src.focused import FocusedInventory
from test_compiler import remediation_definition, fixture, policy, definition, NOW
from test_autoplan import refresh
from test_focused import Fake, SID, TENANT, SUB, OLD, NEW, ROOT, DEF, assignment


def conflict_bundle():
    did=OLD+'/providers/Microsoft.Authorization/policyDefinitions/test'
    newdid=NEW+'/providers/Microsoft.Authorization/policyDefinitions/test'
    return fixture(lost=[policy(did)],gained=[policy(newdid,NEW)],definitions=[definition(did,'Custom',['eastus']),definition(newdid,'Custom',['westus'])])


def choose(p,action=OMIT,index=0):
    inputs=copy.deepcopy(p['decision_inputs']);q=p['questions'][index]
    inputs['decisions'].append(dict(question_id=q['id'],action=action,reviewer='test reviewer',rationale='test approved ticket',acknowledged=True))
    return inputs


def broad_grant(scope=OLD,principal=TENANT,name='Broad contributor',admin=False):
    rid='/providers/Microsoft.Authorization/roleDefinitions/'+SID
    ra={'id':scope+'/providers/Microsoft.Authorization/roleAssignments/example','scope':scope,'roleDefinitionId':rid,'principalId':principal,'principalType':'Group'}
    rd={'id':rid,'roleName':name,'assignableScopes':['/'],'permissions':[{'actions':['*'],'notActions':[] if admin else ['Microsoft.Authorization/*/write','Microsoft.Authorization/*/delete','Microsoft.Authorization/elevateAccess/action']}]}
    return ra,rd


class Decisions(unittest.TestCase):
    def test_no_prompt_normal_plan(self):
        p=propose(fixture(lost=[policy()],definitions=[definition()]),NOW);self.assertEqual(p['status'],'READY_FOR_DRY_RUN');self.assertEqual(p['questions'],[])
        self.assertEqual(prompt_inputs(p,lambda _:self.fail('Unexpected prompt')),p['decision_inputs'])
    def test_decline_default(self):
        p=propose(conflict_bundle(),NOW);self.assertEqual(p['status'],'DECISION_REQUIRED')
        self.assertEqual(prompt_inputs(p,lambda _:'',lambda _:None),p['decision_inputs'])
        self.assertRaises(ValueError,rehearse,p,conflict_bundle(),now=NOW)
    def test_loss_changes_actual_operations(self):
        b=conflict_bundle();p=propose(b,NOW);self.assertEqual(p['status'],'DECISION_REQUIRED');self.assertEqual(len(p['questions']),1)
        self.assertIn('create-policyDefinitions',[o['kind'] for o in p['operations']]);inputs=choose(p)
        final=propose(b,NOW,decisions=inputs);self.assertEqual(final['status'],'READY_FOR_DRY_RUN',final['blockers']);self.assertEqual([o['kind'] for o in final['operations']],['move-subscription']);self.assertIn('ACCEPT_LOSS',[c['action'] for c in final['changes']]);self.assertEqual(final['questions'],[]);self.assertEqual(rehearse(final,b,now=NOW)['azure_writes'],0)
        self.assertEqual(final['expected']['policy_assignment_ids'],[b['analysis']['delta']['policies']['gained'][0]['id']])
    def test_typed_cli_choice(self):
        b=conflict_bundle();p=propose(b,NOW);answers=iter(['2','approver','ticket','ACCEPT LOSS']);inputs=prompt_inputs(p,lambda _:next(answers),lambda _:None)
        self.assertEqual(propose(b,NOW,decisions=inputs)['status'],'READY_FOR_DRY_RUN')
    def test_incomplete_cli_choice_stays_blocked(self):
        p=propose(conflict_bundle(),NOW);answers=iter(['2','approver','ticket','no']);self.assertEqual(prompt_inputs(p,lambda _:next(answers),lambda _:None),p['decision_inputs'])
    def test_wrong_action_rejected(self):
        b=conflict_bundle();p=propose(b,NOW);self.assertRaises(ValueError,propose,b,NOW,choose(p,AUTHORIZE_GRANT))
    def test_wrong_context_rejected(self):
        b=conflict_bundle();p=propose(b,NOW);inputs=choose(p);inputs['context']['target']='different';self.assertRaises(ValueError,propose,b,NOW,inputs)
    def test_duplicate_or_unacknowledged_rejected(self):
        b=conflict_bundle();p=propose(b,NOW);inputs=choose(p);inputs['decisions'].append(inputs['decisions'][0]);self.assertRaises(ValueError,propose,b,NOW,inputs)
        inputs=choose(p);inputs['decisions'][0]['acknowledged']=False;self.assertRaises(ValueError,propose,b,NOW,inputs)
    def test_new_snapshot_rejects_old_choice(self):
        b=conflict_bundle();p=propose(b,NOW);b['metadata']['timestamp']=(NOW+timedelta(minutes=1)).isoformat();self.assertRaises(ValueError,propose,b,NOW+timedelta(minutes=2),choose(p))
    def test_profile_disallows_loss(self):
        b=conflict_bundle();p=propose(b,NOW,profile={'allow_explicit_policy_loss':False});self.assertEqual(p['status'],'BLOCKED');self.assertEqual(p['questions'],[])
        self.assertRaises(ValueError,propose,b,NOW,choose(propose(b,NOW)),{'allow_explicit_policy_loss':False})
    def test_exemption_prevents_loss_offer(self):
        b=conflict_bundle();r=b['analysis']['delta']['policies']['lost'][0];ex={'id':OLD+'/providers/Microsoft.Authorization/policyExemptions/example','scope':OLD,'policyAssignmentId':r['id'],'exemptionCategory':'Waiver'};b['analysis']['delta']['exemptions']['lost']=[ex];refresh(b);p=propose(b,NOW);self.assertEqual(p['status'],'BLOCKED');self.assertEqual(p['questions'],[])
    def test_retained_conflict_not_resolvable_by_loss(self):
        b=conflict_bundle();r=b['analysis']['delta']['policies']['lost'].pop();r['scope']=SUB;r['id']=SUB+'/providers/Microsoft.Authorization/policyAssignments/local';r['policyDefinitionId']=DEF;b['definitions'][0]=definition(values=['eastus']);b['analysis']['delta']['policies']['retained']=[r];refresh(b);p=propose(b,NOW);self.assertEqual(p['status'],'BLOCKED');self.assertEqual(p['questions'],[])
    def test_broad_grant_requires_explicit_choice(self):
        ra,rd=broad_grant();b=fixture(roles=[rd],role_lost=[ra]);p=propose(b,NOW);self.assertEqual(p['status'],'DECISION_REQUIRED',p['blockers']);self.assertEqual(p['questions'][0]['kind'],'OBSERVED_PRIVILEGED_GRANT')
        final=propose(b,NOW,choose(p,AUTHORIZE_GRANT));self.assertEqual(final['status'],'READY_FOR_DRY_RUN',final['blockers']);op=next(o for o in final['operations'] if o['kind']=='create-role-assignment');self.assertEqual(op['body']['properties']['principalId'],TENANT);self.assertEqual(op['body']['properties']['roleDefinitionId'],rd['id']);self.assertTrue(op['resource_id'].startswith(SUB+'/'));self.assertEqual(rehearse(final,b,now=NOW)['azure_writes'],0)
    def test_admin_role_is_hard_blocker(self):
        ra,rd=broad_grant(admin=True);p=propose(fixture(roles=[rd],role_lost=[ra]),NOW);self.assertEqual(p['status'],'BLOCKED');self.assertEqual(p['questions'],[])
    def test_privileged_identity_binding(self):
        r=policy();r.update(identity={'type':'SystemAssigned','principalId':TENANT},location='eastus');ra,rd=broad_grant();ra['principalType']='ServicePrincipal';b=fixture(lost=[r],definitions=[remediation_definition(ra['roleDefinitionId'])],roles=[rd],role_lost=[ra],identities=[{'assignmentId':r['id'],'identity':r['identity'],'observedRoleAssignments':[ra]}]);p=propose(b,NOW);self.assertEqual(p['status'],'DECISION_REQUIRED',p['blockers']);final=propose(b,NOW,choose(p,AUTHORIZE_GRANT));self.assertEqual(final['status'],'READY_FOR_DRY_RUN',final['blockers']);op=next(o for o in final['operations'] if o['kind']=='create-role-assignment');ref=op['body']['properties']['principalId'];self.assertEqual(ref['path'],'identity.principalId');self.assertIn(ref['$operation'],op['depends_on'])
    def test_condition_preserved(self):
        ra,rd=broad_grant();rd['permissions']=[{'actions':['Microsoft.Storage/storageAccounts/read'],'dataActions':['Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read']}];ra.update(condition="@Resource[Microsoft.Storage/storageAccounts/blobServices/containers:name] StringEquals 'test'",conditionVersion='2.0');p=propose(fixture(roles=[rd],role_lost=[ra]),NOW);self.assertEqual(p['status'],'READY_FOR_DRY_RUN',p['blockers']);op=next(o for o in p['operations'] if o['kind']=='create-role-assignment');self.assertEqual(op['body']['properties']['condition'],ra['condition']);self.assertEqual(op['body']['properties']['conditionVersion'],'2.0')
    def test_profile_validation_and_cloning(self):
        for p in ({'unknown':True},{'max_snapshot_age_hours':25},{'allow_custom_role_cloning':'yes'},{'allowed_target_management_groups':['*']}):self.assertRaises(ValueError,normalize_profile,p)
        did=OLD+'/providers/Microsoft.Authorization/policyDefinitions/test';p=propose(fixture(lost=[policy(did)],definitions=[definition(did,'Custom')]),NOW,profile={'allow_custom_policy_cloning':False});self.assertEqual(p['status'],'BLOCKED');self.assertTrue(any('forbidden by profile' in x for x in p['blockers']))
    def test_target_allowlist(self):
        p=propose(fixture(),NOW,profile={'allowed_target_management_groups':['elsewhere']});self.assertEqual(p['status'],'BLOCKED');self.assertTrue(any('Destination excluded' in x for x in p['blockers']))
    def test_fresh_must_be_newer_and_detailed(self):
        b=fixture();p=propose(b,NOW);self.assertRaises(ValueError,rehearse,p,b,copy.deepcopy(b),NOW)
        f=copy.deepcopy(b);f['metadata'].update(timestamp=(NOW+timedelta(minutes=1)).isoformat(),detailed_states=False);self.assertRaises(ValueError,rehearse,p,b,f,NOW+timedelta(minutes=2))
    def test_graph_cycle_and_missing_reference(self):
        did=OLD+'/providers/Microsoft.Authorization/policyDefinitions/test';p=propose(fixture(lost=[policy(did)],definitions=[definition(did,'Custom')]),NOW);ops=copy.deepcopy(p['operations']);ops[1]['depends_on']=[];self.assertTrue(validate_graph(ops,SID,'old','new')[0]);ops=copy.deepcopy(p['operations']);ops[0]['depends_on']=[ops[1]['id']];self.assertTrue(validate_graph(ops,SID,'old','new')[0])
    def test_common_ancestor_inconsistency_blocks(self):
        b=fixture(lost=[policy(scope=ROOT)],definitions=[definition()]);p=propose(b,NOW);self.assertEqual(p['status'],'BLOCKED');self.assertTrue(any('Common ancestor assignment' in x for x in p['blockers']))
    def test_multiple_deny_no_intersection(self):
        defs=[definition(DEF+str(i),values=v) for i,v in enumerate([['a','b'],['b','c'],['a','c']])];rows=[policy(x['id'],SUB,str(i)) for i,x in enumerate(defs)];rules,unknown=expand(rows,defs);self.assertFalse(unknown);self.assertIn('MULTI_DENY_EMPTY_INTERSECTION',[f['category'] for f in scan(rules)])
    def test_default_parameter_equivalence(self):
        d=definition();d['properties']['parameters']={'allowed':{'type':'Array','defaultValue':['eastus']}};d['properties']['policyRule']['if']['notIn']="[parameters('allowed')]";a=policy();r=policy(scope=NEW);r['parameters']={'allowed':{'value':['eastus']}};p=propose(fixture(lost=[a],gained=[r],definitions=[d]),NOW);self.assertEqual(p['status'],'READY_FOR_DRY_RUN',p['blockers']);self.assertIn('REUSE',[x['action'] for x in p['changes']])
    def test_report_and_offline_resolution(self):
        class ConflictFake(Fake):
            def hierarchy(self,mg):return {'id':ROOT,'children':[{'id':OLD,'children':[{'id':SUB}]},{'id':NEW}]}
            def policies(self,scope,descendants=False):
                b=conflict_bundle();d=b['analysis']['delta']['policies'];return d['gained'] if scope==NEW else d['lost']
            def catalog(self,kind):return []
            def get(self,rid):return next(d for d in conflict_bundle()['definitions'] if d['id']==rid)
            def custom_definitions(self,scope,kind):return []
        with tempfile.TemporaryDirectory() as t:
            path=Path(t)/'out';inv=FocusedInventory(ConflictFake(),path);inv.auto_mode=True;inv.run_focused('old',SID,'new',TENANT,topology_root=TENANT);self.assertFalse(inv.errors,inv.errors)
            p=json.loads((path/'saved-plan.json').read_text());self.assertEqual(p['status'],'DECISION_REQUIRED',p['blockers']);html=(path/'reports/report.html').read_text();self.assertIn('export-resolutions',html);self.assertEqual(html.count('data-tab="t'),4)
            final=plan_snapshot(path,decisions=choose(p));self.assertEqual(final['status'],'READY_FOR_DRY_RUN',final['blockers']);self.assertEqual(plan_snapshot(path),final)
            reset=plan_snapshot(path,reset=True);self.assertEqual(reset['status'],'DECISION_REQUIRED')

# Legacy compatibility profile: retain the original review-by-object expectations.
from legacy_profile import setUpModule, tearDownModule

