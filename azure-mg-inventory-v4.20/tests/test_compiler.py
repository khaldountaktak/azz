import copy
import json
import tempfile
import unittest
from pathlib import Path
from datetime import datetime, timezone, timedelta
from src.compiler import compile_plan, template, load
from src.planner import build_plan
from src.review import enhance
from src.focused import FocusedInventory, MG
from test_focused import Fake, SID, TENANT, SUB, OLD, NEW, ROOT, DEF, assignment

NOW=datetime(2026,1,1,tzinfo=timezone.utc)

def fixture(lost=None,gained=None,definitions=None,roles=None,role_lost=None,identities=None):
    empty=dict(status='observed-projection',retained=[],lost=[],gained=[],before_count=0,projected_count=0)
    a=dict(subscription=SID,source='old',target='new',observed_only=False,findings=[],delta={k:copy.deepcopy(empty) for k in ('policies','roles','exemptions')})
    a['delta']['policies'].update(lost=lost or [],gained=gained or [])
    a['delta']['roles']['lost']=role_lost or []
    topo=[dict(id=ROOT,parent=None),dict(id=OLD,parent=ROOT),dict(id=NEW,parent=ROOT),dict(id=SUB,parent=OLD)]
    defs=definitions or []; roles=roles or []; identities=identities or []
    plan=enhance(build_plan(a,[],defs,roles,identities,topo),a,defs,topo)
    return dict(analysis=a,metadata=dict(tenant_id=TENANT,timestamp=NOW.isoformat(),detailed_states=True,error_count=0),errors=[],topology=topo,definitions=defs,roles=roles,identities=identities,plan=plan)

def register(b):
    r=template(b['plan'],b['metadata'],b['roles'],b['identities'])
    for x in r['decisions']: x.update(approved=True,reviewer='test reviewer',rationale='test evidence',action='KEEP')
    for x in r['gates']: x.update(approved=True,reviewer='test reviewer',evidence='test ticket')
    return r

def policy(did=DEF,scope=OLD,name='test'):
    r=assignment(scope,name); r['policyDefinitionId']=did; return r

def definition(did=DEF,typ='BuiltIn',values=None):
    return dict(id=did,properties=dict(policyType=typ,mode='All',policyRule={'if':{'field':'location','notIn':values or ['eastus']},'then':{'effect':'deny'}}))

def remediation_definition(role):
    d=definition()
    d['properties']['policyRule']['then']={'effect':'deployIfNotExists','details':{'roleDefinitionIds':[role]}}
    return d

class CompilerTests(unittest.TestCase):
    def runplan(self,b,r):return compile_plan(b,r,now=NOW)
    def test_move_only(self):
        b=fixture(); r=register(b); p=self.runplan(b,r);self.assertEqual(p['status'],'PENDING_OPERATION_APPROVAL',p['blockers']);self.assertEqual([x['kind'] for x in p['operations']],['move-subscription']);self.assertEqual(p,self.runplan(b,r))
    def test_missing_approval(self):
        b=fixture();r=register(b);r['gates'][0]['approved']=False;self.assertEqual(self.runplan(b,r)['status'],'BLOCKED')
    def test_fingerprint_mismatch(self):
        b=fixture();r=register(b);r['plan_fingerprint']='x';self.assertRaises(ValueError,self.runplan,b,r)
    def test_stale(self):
        b=fixture();self.assertEqual(compile_plan(b,register(b),now=NOW+timedelta(days=2))['status'],'BLOCKED')
    def test_clone_custom_definition(self):
        did=OLD+'/providers/Microsoft.Authorization/policyDefinitions/test';b=fixture(lost=[policy(did)],definitions=[definition(did,'Custom')]);r=register(b)
        for x in r['decisions']:
            if x['task']=='Decide equivalent policy coverage':x['action']='RECREATE'
        p=self.runplan(b,r);self.assertEqual(p['status'],'PENDING_OPERATION_APPROVAL',p['blockers']);self.assertEqual([x['kind'] for x in p['operations']],['create-policyDefinitions','create-policy-assignment','move-subscription']);self.assertEqual(p['operations'][1]['depends_on'],['O001']);self.assertTrue(p['operations'][0]['resource_id'].startswith(SUB+'/'))
    def test_exact_conflict(self):
        did=OLD+'/providers/Microsoft.Authorization/policyDefinitions/test';newdid=NEW+'/providers/Microsoft.Authorization/policyDefinitions/test';b=fixture(lost=[policy(did)],gained=[policy(newdid,NEW)],definitions=[definition(did,'Custom',['eastus']),definition(newdid,'Custom',['westus'])]);r=register(b)
        for x in r['decisions']:
            if x['task']=='Decide equivalent policy coverage':x['action']='RECREATE'
        p=self.runplan(b,r);self.assertEqual(p['status'],'BLOCKED');self.assertTrue(p['conflicts']['destination']['findings'])
    def test_reuse_not_arbitrary(self):
        b=fixture(lost=[policy()],definitions=[definition()]);r=register(b)
        for x in r['decisions']:
            if x['task']=='Decide equivalent policy coverage':x.update(action='REUSE',replacement_id='unrelated')
        self.assertEqual(self.runplan(b,r)['status'],'BLOCKED')
    def test_live_and_offline_register_match(self):
        class TreeFake(Fake):
            def hierarchy(self,mg):return {'id':ROOT,'children':[{'id':OLD,'children':[{'id':SUB}]},{'id':NEW}]}
        with tempfile.TemporaryDirectory() as t:
            path=Path(t)/'out'; inv=FocusedInventory(TreeFake(),path); inv.run_focused('old',SID,'new',TENANT,topology_root=TENANT)
            saved=json.loads((path/'migration-decisions.json').read_text()); b=load(path)
            self.assertEqual(saved,template(b['plan'],b['metadata'],b['roles'],b['identities']))
            self.assertIn('Export reviewed decisions JSON',(path/'reports/report.html').read_text())
    def test_identity_new_principal_dependency(self):
        r=policy();r.update(identity={'type':'SystemAssigned','principalId':TENANT},location='eastus');roleid='/providers/Microsoft.Authorization/roleDefinitions/'+SID
        ra={'id':OLD+'/providers/Microsoft.Authorization/roleAssignments/example','scope':OLD,'roleDefinitionId':roleid,'principalId':TENANT,'principalType':'ServicePrincipal'}
        rd={'id':roleid,'roleName':'Specific role','assignableScopes':['/'],'permissions':[{'actions':['Microsoft.Resources/subscriptions/resourceGroups/read']}]}
        b=fixture(lost=[r],definitions=[remediation_definition(ra['roleDefinitionId'])],roles=[rd],role_lost=[ra],identities=[{'assignmentId':r['id'],'identity':r['identity'],'observedRoleAssignments':[ra]}]);reg=register(b)
        for x in reg['decisions']:
            if x['task']=='Decide equivalent policy coverage':x.update(action='RECREATE',role_assignment_ids=[ra['id']])
            if x['task']=='Review lost RBAC':x['action']='RECREATE'
        p=self.runplan(b,reg);self.assertEqual(p['status'],'PENDING_OPERATION_APPROVAL',p['blockers']);rop=next(o for o in p['operations'] if o['kind']=='create-role-assignment');self.assertEqual(rop['body']['properties']['principalId'],{'$operation':'O001','path':'identity.principalId'})
    def test_privileged_role_block(self):
        roleid='/providers/Microsoft.Authorization/roleDefinitions/'+SID;ra={'id':OLD+'/providers/Microsoft.Authorization/roleAssignments/example','scope':OLD,'roleDefinitionId':roleid,'principalId':TENANT,'principalType':'User'};rd={'id':roleid,'roleName':'Owner','assignableScopes':['/'],'permissions':[{'actions':['*']}]};b=fixture(roles=[rd],role_lost=[ra]);r=register(b)
        for x in r['decisions']:
            if x['task']=='Review lost RBAC':x['action']='RECREATE'
        p=self.runplan(b,r);self.assertEqual(p['status'],'BLOCKED');self.assertFalse(any(o['kind']=='create-role-assignment' for o in p['operations']))
    def test_exact_approval_and_drift(self):
        from src.compiler import accept_approval,check_fresh
        b=fixture();p=self.runplan(b,register(b));a=dict(operation_fingerprint=p['operation_fingerprint'],approved=True,reviewer='test',evidence='test ticket');ok=accept_approval(p,a);self.assertEqual(ok['status'],'PENDING_WRITE_RIGHTS_AND_LIVE_PREFLIGHT')
        fresh=copy.deepcopy(b);fresh['metadata']['timestamp']=(NOW+timedelta(minutes=1)).isoformat();self.assertEqual(check_fresh(ok,b,fresh,now=NOW+timedelta(minutes=2))['status'],'PENDING_WRITE_RIGHTS_AND_EXECUTOR')
        fresh['topology'][0]['name']='changed';self.assertEqual(check_fresh(ok,b,fresh,now=NOW+timedelta(minutes=2))['status'],'BLOCKED')
        a['operation_fingerprint']='incorrect';self.assertRaises(ValueError,accept_approval,p,a)
