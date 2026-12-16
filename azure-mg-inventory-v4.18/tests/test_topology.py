import json
import tempfile
import unittest
from pathlib import Path
from src.topology import flatten, explorer
from src.focused import FocusedInventory, MG
from test_focused import Fake, SID, TENANT, SUB, OLD, NEW

class TopologyFake(Fake):
    def hierarchy(self, mg):
        assert mg == 'visible-root'
        return {'id':MG+mg,'tenantId':TENANT,'children':[{'id':OLD,'children':[{'id':SUB,'displayName':'Pilot'},{'id':'/subscriptions/other'}]},{'id':NEW}]}

class TopologyTests(unittest.TestCase):
    def test_collection_and_report(self):
        with tempfile.TemporaryDirectory() as t:
            inv=FocusedInventory(TopologyFake(),Path(t)/'out');inv.run_focused('old',SID,'new',TENANT,topology_root='visible-root')
            self.assertFalse(inv.errors)
            nodes=json.loads((inv.output/'topology.json').read_text());self.assertEqual(len(nodes),5)
            self.assertEqual(next(n['parent'] for n in nodes if n['id']==SUB),OLD)
            html=(inv.output/'reports/report.html').read_text();self.assertIn('Interactive topology &amp; dependencies',html);self.assertIn('Simulated move',html)
            self.assertEqual(len(json.loads((inv.output/'subscriptions.json').read_text())),1)
    def test_failure_is_partial(self):
        class Denied(TopologyFake):
            def hierarchy(self,mg): raise RuntimeError('AuthorizationFailed')
        with tempfile.TemporaryDirectory() as t:
            inv=FocusedInventory(Denied(),Path(t)/'out');inv.run_focused('old',SID,'new',TENANT,topology_root='visible-root')
            self.assertTrue(inv.errors);self.assertIsNotNone(inv.analysis);self.assertIsNone(inv.topology)
    def test_duplicate(self):
        with self.assertRaises(ValueError):flatten({'id':'/a','children':[{'id':'/A'}]})
    def test_script_escape(self):
        h=explorer({'nodes':[{'name':'</script><script>alert(1)</script>'}]});self.assertNotIn('<script>alert(1)</script>',h)
