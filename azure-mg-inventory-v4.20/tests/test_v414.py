"""Operator-first report regression tests: visibility only, never waive a check."""
import contextlib,copy,io,json,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from examples.architecture_demo import run_scenario
from src.compiler import load,read
from src.autoplan import propose,rehearse
from src.operator_view import policy_review,review_panel
from src.operator_plan import operator_summary
from src.plan_report import render_plan_report


def issue(phase,rows):
    return dict(id='B-'+phase,code='POLICY_ANALYSIS_INCOMPLETE',stage=phase,evidence={'unknown_expressions':rows})


def row(assignment='a',member='m',reason='No compatible version',selector='1.*.*',classification='RETAINED_BASELINE'):
    return dict(assignment=assignment,assignment_name='Same display name',member=member,reason=reason,selector=selector,classification=classification)


class OperatorView(unittest.TestCase):
    def test_group_matching_entries_without_waiving_phase_blockers(self):
        rows=[row(member=str(i)) for i in range(693)];v=policy_review([issue('preparation',rows),issue('destination',copy.deepcopy(rows))]);self.assertEqual(len(v['blocker_ids']),2);self.assertEqual(v['distinct_entries'],693);self.assertEqual(v['phase_counts'],{'preparation':693,'destination':693});self.assertEqual(len(v['groups']),1);self.assertEqual(v['groups'][0]['entries'],693)
    def test_distinct_assignments_and_changed_evidence_not_collapsed(self):
        a=row();b=row(assignment='b');c=row(selector='2.*.*');d=row(classification='INCOMING');r=policy_review([issue('preparation',[a,b]),issue('destination',[a,c,d])]);self.assertEqual(r['distinct_entries'],4);self.assertEqual(len(r['groups']),4);self.assertEqual(r['phase_counts'],{'preparation':2,'destination':3})
    def test_missing_diagnostic_evidence_remains_visible(self):
        r=policy_review([issue('preparation',[])]);s={'policy_review':r,'raw_blocker_count':1,'root_issues':[{'code':'POLICY_ANALYSIS_INCOMPLETE'}],'decisions':[]};html=review_panel(s);self.assertIn('Treat this check as unresolved',html);self.assertIn('original phase blockers remain',html)
    def test_escape_policy_display_names(self):
        r=row();r['assignment_name']='<script>alert(1)</script>';v=policy_review([issue('destination',[r])]);html=review_panel({'policy_review':v,'root_issues':[{'code':'POLICY_ANALYSIS_INCOMPLETE'}],'raw_blocker_count':1,'decisions':[]});self.assertIn('&lt;script&gt;',html);self.assertNotIn('<script>',html)
    def test_historical_render_no_saved_plan_change_and_reject_mismatch(self):
        import main
        with tempfile.TemporaryDirectory() as t,contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
            p=Path(t)/'scenario';run_scenario('v49-version-missing',p,False,True);saved=(p/'saved-plan.json').read_bytes();b=load(p);r=read(p/'saved-plan.json');self.assertEqual(r,propose(b));self.assertEqual(r['status'],'BLOCKED');s=operator_summary(b,r);self.assertEqual(s['policy_review']['distinct_entries'],46);self.assertEqual(len(s['policy_review']['blocker_ids']),2)
            with patch('sys.argv',['main.py','report','--snapshot',str(p)]):self.assertEqual(main.main(),0)
            html=(p/'reports/report-v4.20.html').read_text();self.assertIn('Historical saved plan',html);self.assertIn('46 distinct unresolved diagnostic entries',html);self.assertIn('02 / Governance inventory',html);self.assertEqual((p/'saved-plan.json').read_bytes(),saved)
            r['operations']=[];(p/'saved-plan.json').write_text(json.dumps(r))
            with patch('sys.argv',['main.py','report','--snapshot',str(p)]):self.assertEqual(main.main(),2)
    def test_clean_plan_has_readable_source_target_and_unchanged_rehearsal(self):
        with tempfile.TemporaryDirectory() as t,contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
            p=Path(t)/'scenario';run_scenario('v48-resolvable',p,False,True);b=load(p);r=read(p/'saved-plan.json');s=operator_summary(b,r);html=(p/'reports/report.html').read_text();self.assertEqual(r['status'],'READY_FOR_DRY_RUN');self.assertEqual(len(r['operations']),16);self.assertEqual(rehearse(r,b)['status'],'DRY_RUN_COMPLETE');self.assertTrue(s['hierarchy']['shared_path']);self.assertIn('Source · current',html);self.assertIn('Destination · planned',html);self.assertIn('Proposed privileged access changes',html);self.assertIn('No write',html);self.assertNotIn('Historical saved plan',html);self.assertEqual(r,propose(b))
