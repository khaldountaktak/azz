"""Default proposal-first mode and recursive topology, without fake approvals."""
import contextlib,copy,io,tempfile,unittest
from pathlib import Path
from examples.architecture_demo import run_scenario,variant,FixtureAzureClient
from src.autoplan import propose,rehearse
from src.compiler import read,load
from src.focused import MG,norm
from src.inventory import prop
from src.topology import verified_recursive_topology
from src.profile import normalize_profile
from src.operation_graph import validate_graph
from test_compiler import fixture,NOW
from test_focused import OLD,NEW,ROOT
from test_autoplan import refresh
from test_decisions_v44 import broad_grant
from test_v412 import TENANT,SID,SUB,paths

class ProposalFirst(unittest.TestCase):
    def demo(self,name,auto=True):
        with tempfile.TemporaryDirectory() as t,contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
            out=Path(t)/'scenario';r=run_scenario(name,out,False,auto);p=read(out/'saved-plan.json');b=load(out)
            return r,p,b,read(out/'operator-plan.json'),(out/'migration-runbook.md').read_text(),(out/'reports/report.html').read_text(),read(out/'hierarchy.json')
    def test_exact_three_proposals_no_individual_authorization(self):
        r,p,b,s,md,html,h=self.demo('v48-resolvable');self.assertEqual(p['status'],'READY_FOR_DRY_RUN',p['blockers']);self.assertEqual(len(p['operations']),13);self.assertEqual(p['questions'],[]);self.assertEqual(p['deferred_questions'],[]);self.assertEqual(p['resolved_decisions'],[]);self.assertFalse(p['execution_enabled']);self.assertTrue(p['approval'].startswith('NOT_APPROVED'));self.assertEqual(len(p['access_proposals']),3)
        roles={x['role_name']:x for x in p['access_proposals']};owner=roles['Owner'];incoming=roles['Role Based Access Control Administrator'];broad=roles['Example landing zone contributor'];byid={o['id']:o for o in p['operations']};sub='/subscriptions/'+p['subscription']
        self.assertEqual(byid[owner['operation_id']]['body']['properties']['principalId'],owner['original_principal']);self.assertTrue(byid[owner['operation_id']]['resource_id'].startswith(sub+'/'));self.assertEqual(byid[owner['operation_id']]['body']['properties']['roleDefinitionId'],owner['role_id']);self.assertEqual(incoming['operation_id'],None);self.assertEqual(incoming['assignment_scope_after'],incoming['source_scope']);self.assertFalse(any((o.get('body') or {}).get('properties',{}).get('principalId')==incoming['original_principal'] for o in p['operations']));ref=byid[broad['operation_id']]['body']['properties']['principalId'];self.assertEqual(ref['path'],'identity.principalId');self.assertIn(ref['$operation'],byid[broad['operation_id']]['depends_on']);self.assertTrue(all(x['approval_state']=='PENDING_WHOLE_PLAN' for x in roles.values()));self.assertEqual(s['recorded_decision_count'],0);self.assertIn('Proposed privileged access changes',md);self.assertNotIn('Explicit privileged grant decision required',md);self.assertNotIn('Privileged administration role requires separate manual preparation',md);self.assertIn('Proposed privileged access changes',html);self.assertEqual(rehearse(p,b)['status'],'DRY_RUN_COMPLETE');self.assertEqual(propose(b),p)
        edited=copy.deepcopy(p);edited['approval']='APPROVED';self.assertRaises(ValueError,rehearse,edited,b)
    def test_existing_ancestor_owner_no_duplicate(self):
        r,p,b,s,md,html,h=self.demo('v410-preview-inheritance');self.assertEqual(p['status'],'READY_FOR_DRY_RUN',p['blockers']);self.assertEqual(len(p['operations']),12);self.assertEqual(len(p['access_proposals']),2);self.assertFalse(any(x['role_name']=='Owner' for x in p['access_proposals']));self.assertTrue(any(x['action']=='REUSE' and x['kind']=='roles' for x in p['changes']));self.assertEqual(p['questions'],[])
    def test_unavailable_versions_remain_blocking(self):
        _,p,b,s,md,_,_=self.demo('v49-version-missing');self.assertEqual(p['status'],'BLOCKED');self.assertEqual(len(p['access_proposals']),3);self.assertTrue(any('Unresolved policy expressions' in x for x in p['blockers']));self.assertFalse(any('Explicit privileged grant decision' in x or 'Privileged administration role requires' in x for x in p['blockers']));self.assertRaises(ValueError,rehearse,p,b)
    def test_conflict_no_policy_loss_default(self):
        _,p,b,*_=self.demo('conflict');self.assertEqual(p['status'],'BLOCKED');self.assertFalse(p['profile']['allow_explicit_policy_loss']);self.assertFalse(any(c['action']=='ACCEPT_LOSS' for c in p['changes']));self.assertFalse(p['questions']);self.assertRaises(ValueError,rehearse,p,b)
    def test_conditional_owner_and_multiversion(self):
        _,p,b,*_=self.demo('v49-conditional-owner');self.assertEqual(p['status'],'READY_FOR_DRY_RUN',p['blockers']);owner=next(x for x in p['access_proposals'] if x['role_name']=='Owner');o=next(x for x in p['operations'] if x['id']==owner['operation_id']);self.assertEqual(o['body']['properties']['condition'],owner['condition']);self.assertEqual(o['body']['properties']['conditionVersion'],'2.0')
        _,p,b,*_=self.demo('v412-multiversion');self.assertEqual(p['status'],'READY_FOR_DRY_RUN',p['blockers']);self.assertEqual(len(p['operations']),18);self.assertEqual(len(p['version_relocations']),5);self.assertFalse(p['questions'])
    def test_unknown_custom_admin_and_profile_constraints(self):
        ra,rd=broad_grant(admin=True);p=propose(fixture(roles=[rd],role_lost=[ra]),NOW);self.assertEqual(p['status'],'BLOCKED');self.assertTrue(any('Cannot propose exact administrative grant' in x for x in p['blockers']));self.assertFalse(p['access_proposals']);self.assertFalse(any(o['kind']=='create-role-assignment' for o in p['operations']))
        ra,rd=broad_grant();p=propose(fixture(roles=[rd],role_lost=[ra]),NOW,profile={'allow_privileged_grant_decisions':False});self.assertEqual(p['status'],'BLOCKED');self.assertFalse(p['access_proposals']);self.assertFalse(any(o['kind']=='create-role-assignment' for o in p['operations']))
    def test_exact_available_custom_admin_and_incoming_broad(self):
        ra,rd=broad_grant(admin=True);rd.update(roleType='CustomRole',assignableScopes=[ROOT]);p=propose(fixture(roles=[rd],role_lost=[ra]),NOW);self.assertEqual(p['status'],'READY_FOR_DRY_RUN',p['blockers']);self.assertEqual(len(p['access_proposals']),1);self.assertEqual(p['access_proposals'][0]['role_name'],rd['roleName']);self.assertFalse(any(o['kind']=='create-role-definition' for o in p['operations']))
        rd['assignableScopes']=[OLD];p=propose(fixture(roles=[rd],role_lost=[ra]),NOW);self.assertEqual(p['status'],'BLOCKED');self.assertTrue(any('verified scoped role definition ID' in x for x in p['blockers']))
        # Same role with a verified scoped definition ID: extend rather than clone.
        rd['id']=OLD+'/providers/Microsoft.Authorization/roleDefinitions/'+rd['id'].rsplit('/',1)[-1];ra['roleDefinitionId']=rd['id'];p=propose(fixture(roles=[rd],role_lost=[ra]),NOW);self.assertEqual(p['status'],'READY_FOR_DRY_RUN',p['blockers']);ext=next(o for o in p['operations'] if o['kind']=='extend-role-assignable-scopes');grant=next(o for o in p['operations'] if o['kind']=='create-role-assignment');self.assertEqual(ext['resource_id'],rd['id']);self.assertEqual(ext['body']['properties']['assignableScopes'],[OLD,'/subscriptions/'+p['subscription']]);self.assertEqual(ext['rollback']['body']['properties']['assignableScopes'],[OLD]);self.assertIn(ext['id'],grant['depends_on']);self.assertEqual(grant['body']['properties']['roleDefinitionId'],rd['id']);self.assertFalse(any(o['kind']=='create-role-definition' for o in p['operations']));self.assertFalse(validate_graph(p['operations'],p['subscription'],p['source'],p['target'])[0]);bad=copy.deepcopy(p['operations']);next(o for o in bad if o['kind']=='extend-role-assignable-scopes')['body']['properties']['assignableScopes'].append(NEW);self.assertTrue(validate_graph(bad,p['subscription'],p['source'],p['target'])[0])
        ra,rd=broad_grant(scope=NEW);rd.update(roleType='CustomRole',assignableScopes=[NEW]);b=fixture(roles=[rd]);b['analysis']['delta']['roles']['gained']=[ra];refresh(b);p=propose(b,NOW);self.assertEqual(p['status'],'READY_FOR_DRY_RUN',p['blockers']);self.assertEqual(p['access_proposals'][0]['action'],'INHERIT_EXISTING_GRANT');self.assertEqual([o['kind'] for o in p['operations']],['move-subscription'])
    def test_explicit_root_extended_above_visible_tree(self):
        _,p,b,s,md,html,h=self.demo('v48-resolvable',False);self.assertEqual(p['status'],'READY_FOR_DRY_RUN',p['blockers']);self.assertTrue(h['ancestor_chain_verified']);self.assertEqual(h['explicit_topology_root'],'example-alz');self.assertEqual(next(n['id'] for n in b['topology'] if not n['parent']),MG+p['tenant']);self.assertTrue(h['evidence']['descendant_reads'])
    def test_recursive_branch_actual_collection(self):
        r,p,b,s,md,html,h=self.demo('v412-cross-branch');self.assertEqual(p['status'],'READY_FOR_DRY_RUN',p['blockers']);self.assertEqual(len(p['operations']),12);self.assertTrue(any(c[0]=='hierarchy' for c in r['collector_calls']));self.assertTrue(h['ancestor_chain_verified']);self.assertEqual(len(h['evidence']['descendant_reads']),2);self.assertTrue(all(x['status']=='VISIBLE_ONLY' for x in h['evidence']['descendant_reads']));self.assertTrue(all(o['kind']=='move-subscription' or norm(o['resource_id']).startswith('/subscriptions/'+p['subscription']+'/') for o in p['operations']));self.assertTrue(s['hierarchy']['common_ancestor']);self.assertEqual(rehearse(p,b)['azure_writes'],0)

class RecursiveTopology(unittest.TestCase):
    def tree(self,name,children=()):return {'id':MG+name,'name':name,'children':list(children)}
    def test_fallback_walk_and_recursive_children(self):
        outer=self
        class Client:
            def __init__(self):self.calls=[]
            def management_group_path(self,mg):raise RuntimeError('path unavailable')
            def group(self,mg,expand=False):
                self.calls.append(('group',mg));parents={'source':'a','target':'b','a':TENANT,'b':TENANT};return {'id':MG+mg,'name':mg,'tenantId':TENANT,'details':{'parent':{'id':MG+parents[mg]}}}
            def hierarchy(self,mg):
                self.calls.append(('hierarchy',mg));return outer.tree(mg,[SUB,outer.tree('nested',[outer.tree('deep')])] if mg=='source' else [outer.tree('other')])
        c=Client();nodes,e=verified_recursive_topology('source','target',SUB,TENANT,c);self.assertNotIn(('group',TENANT),c.calls);self.assertEqual(e['ancestor_methods'],{'source':'RECURSIVE_PARENT_LINKS','target':'RECURSIVE_PARENT_LINKS'});self.assertEqual(next(x['parent'] for x in nodes if x['id']==MG+'deep'),MG+'nested');self.assertEqual(len(nodes),9)
    def test_context_denied_does_not_invent_siblings(self):
        class Client:
            def management_group_path(self,mg):return paths({'source':[TENANT],'target':[TENANT]})(mg)
            def hierarchy(self,mg):raise RuntimeError('denied')
        nodes,e=verified_recursive_topology('source','target',SUB,TENANT,Client());self.assertEqual(len(nodes),4);self.assertTrue(all(x['status']=='UNAVAILABLE' for x in e['descendant_reads']));self.assertTrue(e['warnings'])
    def test_conflicting_parent_and_dedup(self):
        outer=self
        class Client:
            def __init__(self,bad=False):self.calls=[];self.bad=bad
            def management_group_path(self,mg):return paths({'source':[TENANT],'target':[TENANT,'source']})(mg)
            def hierarchy(self,mg):
                self.calls.append(mg);return outer.tree(mg,[outer.tree('target',[SUB]) if self.bad else outer.tree('target'),SUB] if not self.bad else [outer.tree('target',[SUB])])
        c=Client();nodes,e=verified_recursive_topology('source','target',SUB,TENANT,c);self.assertEqual(c.calls,['source']);self.assertEqual(len(nodes),4);self.assertRaises(ValueError,verified_recursive_topology,'source','target',SUB,TENANT,Client(True))
    def test_truncated_ancestry_falls_back_to_parent_links(self):
        class Client:
            def management_group_path(self,mg):return paths({'source':['a'],'target':['b']})(mg)
            def group(self,mg,expand=False):
                parents={'source':'a','target':'b','a':TENANT,'b':TENANT};return {'id':MG+mg,'name':mg,'tenantId':TENANT,'details':{'parent':{'id':MG+parents[mg]}}}
        nodes,e=verified_recursive_topology('source','target',SUB,TENANT,Client(),expand_children=False);self.assertEqual(e['ancestor_methods'],{'source':'RECURSIVE_PARENT_LINKS','target':'RECURSIVE_PARENT_LINKS'});self.assertEqual(len(nodes),6)
    def test_parent_cycle_fails_closed(self):
        class Client:
            def management_group_path(self,mg):raise RuntimeError('unavailable')
            def group(self,mg,expand=False):return {'id':MG+mg,'details':{'parent':{'id':MG+mg}}}
        self.assertRaises(ValueError,verified_recursive_topology,'source','target',SUB,TENANT,Client())

if __name__=='__main__':unittest.main()
