import tempfile
import unittest
from pathlib import Path
from src.inventory import Inventory, filename
from src.azure_client import AzureClient

BASE='/providers/Microsoft.Authorization/'
MG='/providers/Microsoft.Management/managementGroups/example'
D=BASE+'policyDefinitions/example'
I=BASE+'policySetDefinitions/example'
class Fake:
    def get_account(self): return {'tenantId':'tenant'}
    def hierarchy(self, mg): return {'id':MG,'name':'example','children':[]}
    def policies(self, scope): return [{'id':scope+'/assignment/a','scope':scope,'policyDefinitionId':I}]
    def roles(self, scope): return []
    def exemptions(self, scope): return []
    def custom_definitions(self, scope, kind): return []
    def catalog(self, kind):
        return [{'id':I,'properties':{'policyType':'BuiltIn','policyDefinitions':[{'policyDefinitionId':D},{'policyDefinitionId':D.upper()}]}}] if kind=='policySetDefinitions' else [{'id':D,'properties':{'policyType':'BuiltIn'}}]
    def get(self, rid): raise AssertionError('catalog should satisfy references')
class Tests(unittest.TestCase):
    def test_inventory(self):
        with tempfile.TemporaryDirectory() as t:
            inv=Inventory(Fake(),Path(t)/'out'); inv.run('example','tenant')
            self.assertEqual(len(inv.definitions),2); self.assertFalse(inv.errors)
            self.assertTrue((inv.output/'reports/inventory.html').exists())
    def test_wrong_tenant(self):
        with tempfile.TemporaryDirectory() as t:
            inv=Inventory(Fake(),Path(t)/'out'); inv.run('example','wrong')
            self.assertTrue(inv.errors); self.assertFalse(inv.nodes)
    def test_filename(self):
        self.assertNotEqual(filename('/a/foo'),filename('/b/foo'))
        self.assertEqual(filename('/a/foo'),filename('/a/foo'))
    def test_arm_host(self):
        with self.assertRaises(ValueError): AzureClient().rest('https://example.com/')
    def test_partial(self):
        class Broken(Fake):
            def exemptions(self, scope): raise RuntimeError('denied')
        with tempfile.TemporaryDirectory() as t:
            inv=Inventory(Broken(),Path(t)/'out'); inv.run('example','tenant')
            self.assertEqual(len(inv.errors),1); self.assertTrue(inv.definitions)
if __name__=='__main__': unittest.main()
