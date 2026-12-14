import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace
from src.comparator import diff, compare
from src.azure_client import AzureClient
from src.diagnostics import AzureError
from test_focused import Fake, SID, TENANT
from src.focused import FocusedInventory

class V3(unittest.TestCase):
    def test_unknown(self): self.assertEqual(diff(None,[],lambda r:r['id'])['status'],'UNKNOWN')
    def test_changed(self): self.assertEqual(len(diff([{'id':'x','v':1}],[{'id':'x','v':2}],lambda r:r['id'])['changed']),1)
    def test_diagnostic(self):
        with patch('subprocess.run',return_value=SimpleNamespace(returncode=1,stdout='',stderr='AuthorizationFailed request-id: abc')):
            with self.assertRaises(AzureError) as ctx: AzureClient().get_account()
        self.assertEqual(ctx.exception.details['returncode'],1)
        self.assertIn('request-id',ctx.exception.details['stderr'])
    def test_report_and_compare(self):
        with tempfile.TemporaryDirectory() as t:
            t=Path(t); a=FocusedInventory(Fake(),t/'before');a.run_focused('old',SID,'new',TENANT)
            b=FocusedInventory(Fake(),t/'after');b.run_focused('old',SID,'new',TENANT)
            self.assertEqual(len(list((a.output/'reports').glob('*.html'))),1)
            self.assertIn('Diagnostics',(a.output/'reports/report.html').read_text())
            self.assertEqual(compare(a.output,b.output,t/'diff'),2)
            self.assertFalse(json.loads((t/'diff/comparison.json').read_text())['destination_matches'])
    def test_actual_target_observation(self):
        with tempfile.TemporaryDirectory() as t:
            inv=FocusedInventory(Fake(),Path(t)/'out');inv.run_focused('new',SID,'new',TENANT,observed_only=True)
            self.assertFalse(inv.errors)
            self.assertTrue(inv.analysis['observed_only'])
