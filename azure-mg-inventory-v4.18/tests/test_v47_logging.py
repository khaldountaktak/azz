import contextlib
import copy
import io
import tempfile
import unittest
from pathlib import Path
from src.guided_log import terminal_issues, PHASES
from src.compiler import read
from src.issue_report import issue_lines
from examples.architecture_demo import run_scenario
from src.inventory import Inventory

class GuidedLoggingTests(unittest.TestCase):
    def test_many_unknown_members_grouped_without_losing_evidence(self):
        with tempfile.TemporaryDirectory() as t,contextlib.redirect_stdout(io.StringIO()):
            p=Path(t)/'scenario';run_scenario('diagnostic-rich',p);plan=read(p/'saved-plan.json')
            item=next(i for i in plan['blocker_details']['issues'] if i['code']=='POLICY_ANALYSIS_INCOMPLETE')
            row=item['evidence']['unknown_expressions'][0]
            item['evidence']['unknown_expressions']=[dict(row,member=f'member-{n:03}') for n in range(500)]
            baseline=copy.deepcopy(plan)
            guided='\n'.join(terminal_issues(plan));trace='\n'.join(terminal_issues(plan,'trace'))
            self.assertIn('500 in 1 group(s)',guided);self.assertNotIn('member-499',guided);self.assertIn('member-499',trace)
            self.assertLess(len(guided.splitlines()),120);self.assertEqual(plan,baseline)
    def test_phase_order_and_full_evidence(self):
        with tempfile.TemporaryDirectory() as t,contextlib.redirect_stdout(io.StringIO()) as out:
            p=Path(t)/'scenario';run_scenario('diagnostic-rich',p)
            output=out.getvalue();titles=[v[0] for v in PHASES.values()];positions=[output.index(x) for x in titles]
            self.assertEqual(positions,sorted(positions));self.assertIn('NOT_RUN_BLOCKED',output)
            self.assertIn('RETAINED_BASELINE',(p/'planning-log.txt').read_text());self.assertEqual(read(p/'saved-plan.json')['status'],'BLOCKED')
    def test_batch_progress_bounded_and_full_events_saved(self):
        with tempfile.TemporaryDirectory() as t,contextlib.redirect_stdout(io.StringIO()) as out:
            inv=Inventory(object(),Path(t)/'test');tasks=[(f'task-{n}',lambda:[],()) for n in range(200)]
            self.assertEqual(len(list(inv.batch(tasks))),200)
            self.assertEqual(sum(e['status']=='OK' for e in inv.collection_events),200)
            self.assertLess(len(out.getvalue().splitlines()),25)
