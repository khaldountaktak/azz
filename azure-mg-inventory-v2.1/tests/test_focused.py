import tempfile
import unittest
from pathlib import Path
from src.focused import FocusedInventory, MG, delta, applicable

TENANT='11111111-1111-1111-1111-111111111111'
SID='22222222-2222-2222-2222-222222222222'
SUB='/subscriptions/'+SID
ROOT=MG+TENANT
OLD=MG+'old'
NEW=MG+'new'
DEF='/providers/Microsoft.Authorization/policyDefinitions/example'

def assignment(scope,name):
    return {'id':scope+'/providers/Microsoft.Authorization/policyAssignments/'+name,'scope':scope,'policyDefinitionId':DEF,'name':name}

class Fake:
    def get_account(self): return {'tenantId':TENANT}
    def group(self,mg,expand=False):
        n={'id':MG+mg,'name':mg,'details':{'parent':None if mg==TENANT else {'name':TENANT}}}
        if expand: n['children']=[{'id':SUB,'name':SID},{'id':'/subscriptions/other','name':'other'}]
        return n
    def policies(self,scope,descendants=False):
        if scope==NEW: return [assignment(ROOT,'common'),assignment(NEW,'new')]
        if scope!=SUB: raise AssertionError('unexpected scope')
        rows=[assignment(ROOT,'common'),assignment(OLD,'old'),assignment(SUB,'direct')]
        if descendants: rows += [assignment(SUB+'/resourceGroups/test','rg'),assignment('/subscriptions/other','unrelated')]
        return rows
    def roles(self,scope,descendants=False): return []
    def exemptions(self,scope,descendants=False): return []
    def run(self,args):
        assert args[-1]==SID
        return {'results':{}} if 'summarize' in args else []
    def catalog(self,kind): return [{'id':DEF,'properties':{'policyType':'BuiltIn'}}] if kind=='policyDefinitions' else []
    def get(self,rid): raise AssertionError('unexpected definition fetch')

class Tests(unittest.TestCase):
    def test_single_subscription(self):
        with tempfile.TemporaryDirectory() as t:
            inv=FocusedInventory(Fake(),Path(t)/'out'); inv.run_focused('old',SID,'new',TENANT)
            self.assertFalse(inv.errors,inv.errors)
            d=inv.analysis['delta']['policies']
            self.assertEqual([x['name'] for x in d['lost']],['old'])
            self.assertEqual([x['name'] for x in d['gained']],['new'])
            self.assertEqual({x['name'] for x in d['retained']},{'common','direct','rg'})
            self.assertTrue((inv.output/'reports/migration-impact.html').exists())
    def test_root_read_denied(self):
        class Limited(Fake):
            def group(self,mg,expand=False):
                if mg==TENANT: raise RuntimeError('AuthorizationFailed')
                return super().group(mg,expand)
        with tempfile.TemporaryDirectory() as t:
            inv=FocusedInventory(Limited(),Path(t)/'out'); inv.run_focused('old',SID,'new',TENANT)
            self.assertFalse(inv.errors,inv.errors)
            self.assertEqual(len(inv.analysis['delta']['policies']['lost']),1)
    def test_wrong_parent(self):
        with tempfile.TemporaryDirectory() as t:
            inv=FocusedInventory(Fake(),Path(t)/'out'); inv.run_focused('old','wrong','new',TENANT)
            self.assertIsNone(inv.analysis); self.assertTrue(inv.errors)
    def test_partial(self):
        class Broken(Fake):
            def policies(self,scope,descendants=False):
                if scope==NEW: raise RuntimeError('denied')
                return super().policies(scope,descendants)
        with tempfile.TemporaryDirectory() as t:
            inv=FocusedInventory(Broken(),Path(t)/'out'); inv.run_focused('old',SID,'new',TENANT)
            self.assertEqual(inv.analysis['status'],'partial')
            self.assertEqual(inv.analysis['delta']['policies']['status'],'unknown')
            self.assertEqual(inv.analysis['delta']['policies']['lost'],[])
    def test_case_insensitive(self):
        self.assertEqual(len(delta([{'id':'/A'}],[{'id':'/a'}])['retained']),1)
    def test_boundary(self):
        self.assertEqual(applicable([assignment(SUB+'extra','x')],[],SUB),[])
