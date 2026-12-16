import json
import tempfile
import unittest
from pathlib import Path
from src.focused import FocusedInventory, shared_configuration, role_reference_key
from test_focused import Fake, SID, TENANT, SUB, ROOT, NEW

ROLE = 'acdd72a7-3385-48ef-bd42-f606fba81ae7'
OTHER = 'b24988ac-6180-42a0-ab88-20f7382dd24c'
PROVIDER = '/providers/Microsoft.Authorization/roleDefinitions/'


def grant(ref):
    return {'id':ROOT+'/providers/Microsoft.Authorization/roleAssignments/00000000-0000-0000-0000-000000000001', 'scope':ROOT,'roleDefinitionId':ref,'principalId':'33333333-3333-3333-3333-333333333333','principalType':'Group','condition':None,'conditionVersion':None,'delegatedManagedIdentityResourceId':None}

class RoleFake(Fake):
    def __init__(self, change=None): self.change=change or {}
    def roles(self,scope,descendants=False):
        if scope==NEW: return [{**grant(PROVIDER+ROLE),**self.change}]
        if descendants: return []
        return [grant(SUB+PROVIDER+ROLE)]
    def role_definition(self,role_id,scope):
        return {'id':PROVIDER+ROLE,'name':ROLE,'roleName':'Reader','roleType':'BuiltInRole','assignableScopes':['/'],'permissions':[{'actions':['*/read'],'notActions':[],'dataActions':[],'notDataActions':[]}]}

class SharedRoleTests(unittest.TestCase):
    def test_scoped_role_references(self):
        self.assertEqual(role_reference_key(SUB+PROVIDER+ROLE),ROLE)
        self.assertEqual(role_reference_key(ROOT+PROVIDER+ROLE),ROLE)
        self.assertEqual(role_reference_key(PROVIDER+ROLE),ROLE)
        self.assertNotEqual(role_reference_key('/invalid'+PROVIDER+ROLE),ROLE)
    def test_equivalent_role_reference(self):
        self.assertEqual(shared_configuration(grant(SUB+PROVIDER+ROLE),'roles'),shared_configuration(grant(ROOT+PROVIDER+ROLE),'roles'))
    def test_genuine_differences_preserved(self):
        old=grant(SUB+PROVIDER+ROLE)
        for field,value in [('principalId','44444444-4444-4444-4444-444444444444'),('principalType','User'),('roleDefinitionId',PROVIDER+OTHER),('condition','new condition'),('conditionVersion','2.0'),('scope',NEW),('delegatedManagedIdentityResourceId','/subscriptions/other')]:
            with self.subTest(field=field):
                self.assertNotEqual(shared_configuration(old,'roles'),shared_configuration({**old,field:value},'roles'))
    def test_collection_normalizes_and_preserves_raw(self):
        with tempfile.TemporaryDirectory() as t:
            inv=FocusedInventory(RoleFake(),Path(t)/'out');inv.run_focused('old',SID,'new',TENANT)
            self.assertFalse(inv.errors,inv.errors)
            self.assertEqual(len(inv.analysis['delta']['roles']['retained']),1)
            detail=json.loads((inv.output/'scope-data/shared-roles-comparison.json').read_text())
            self.assertEqual(len(detail['normalizedRoleReferences']),1)
            self.assertEqual(detail['differences'],[])
            self.assertEqual(detail['normalizedRoleReferences'][0]['sourceRoleDefinitionId'],SUB+PROVIDER+ROLE)
    def test_collection_still_blocks_real_change(self):
        with tempfile.TemporaryDirectory() as t:
            inv=FocusedInventory(RoleFake({'condition':'new condition'}),Path(t)/'out');inv.run_focused('old',SID,'new',TENANT)
            self.assertEqual(inv.analysis['delta']['roles']['status'],'unknown')
            self.assertEqual(inv.errors[0]['field_counts'],{'condition':1})
            detail=json.loads((inv.output/'scope-data/shared-roles-comparison.json').read_text())
            self.assertEqual(detail['differences'][0]['fields'],['condition'])
