import contextlib
import copy
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace
from src.autoplan import propose,rehearse
from src.compiler import load,read
from src.issue_report import issue_details,issue_lines
from src.inventory import Inventory
from src.azure_client import AzureClient
from src.providers.rbac import privilege_facts
from examples.architecture_demo import run_scenario
from test_compiler import fixture, NOW
from test_autoplan import refresh
from test_focused import SID,TENANT,NEW


class DiagnosticTests(unittest.TestCase):
    def test_screenshot_like_synthetic_scenario(self):
        with tempfile.TemporaryDirectory() as t,contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
            path=Path(t)/'scenario';r=run_scenario('diagnostic-rich',path,False);p=read(path/'saved-plan.json');b=load(path);d=p['blocker_details']
            self.assertEqual(p['status'],'BLOCKED');self.assertEqual(d['raw_blocker_count'],7,p['blockers']);self.assertEqual(d['root_finding_count'],5);self.assertEqual(d['dependent_finding_count'],2)
            self.assertEqual(sorted(x['message'] for x in d['issues']),sorted(p['blockers']));self.assertEqual(issue_details(b,p),d)
            version=next(x for x in d['issues'] if x['code']=='POLICY_VERSION_RELOCATION');self.assertEqual(version['evidence']['selector'],'1.*.*');self.assertEqual(len(version['evidence']['members']),4);self.assertEqual(len(version['evidence']['observed_identity_grants']),2)
            children=[x for x in d['issues'] if x['code']=='POLICY_IDENTITY_DEPENDENCY'];self.assertEqual(len(children),2);self.assertTrue(all(x['depends_on']==[version['id']] for x in children))
            unknown=[x for x in d['issues'] if x['code']=='POLICY_ANALYSIS_INCOMPLETE'];self.assertEqual({x['stage'] for x in unknown},{'preparation','destination'});self.assertTrue(all(x['evidence']['unknown_expressions'][0]['classification']=='RETAINED_BASELINE' for x in unknown))
            self.assertEqual({x['evidence']['role_name'] for x in d['issues'] if x['category']=='SECURITY_CHANGE'},{'Owner'})
            self.assertTrue(all((path/name).is_file() for name in ('blocker-details.json','collection-log.json','planning-log.txt','reports/report.html')));self.assertRaises(ValueError,rehearse,p,b)
            log=read(path/'collection-log.json');self.assertTrue(any(x.get('items')==27 for x in log['events']));self.assertTrue(any(x['label']=='source-policies' and x['status']=='OK' for x in log['events']))
            html=(path/'reports/report.html').read_text();self.assertEqual(html.count('data-tab="t'),4);self.assertIn('Dependent findings (2)',html);self.assertIn('Complete planning trace',html)
            run=subprocess.run([sys.executable,'main.py','explain','--snapshot',str(path)],capture_output=True,text=True);self.assertEqual(run.returncode,2);self.assertIn('Historical plan',run.stdout);self.assertIn('Version selector: 1.*.*',run.stdout);self.assertIn('RETAINED_BASELINE',run.stdout)
    def test_incoming_authorization_wildcard_detected(self):
        rid='/providers/Microsoft.Authorization/roleDefinitions/'+SID
        ra={'id':NEW+'/providers/Microsoft.Authorization/roleAssignments/example','scope':NEW,'roleDefinitionId':rid,'principalId':TENANT,'principalType':'Group'}
        rd={'id':rid,'roleName':'Custom administration','assignableScopes':['/'],'permissions':[{'actions':['Microsoft.Authorization/*'],'notActions':[]}]}
        b=fixture(roles=[rd]);b['analysis']['delta']['roles']['gained']=[ra];refresh(b);p=propose(b,NOW)
        self.assertEqual(p['status'],'BLOCKED');i=next(x for x in p['blocker_details']['issues'] if x['code']=='INCOMING_PRIVILEGED_ACCESS');self.assertIn('microsoft.authorization/roleassignments/write',i['evidence']['privilege_screening']['sample_admin_actions_not_excluded'])
    def test_not_actions_are_per_block(self):
        rd={'roleName':'Custom broad','permissions':[{'actions':['*'],'notActions':['Microsoft.Authorization/*']}]};facts=privilege_facts(rd);self.assertTrue(facts['broad_or_administrative']);self.assertFalse(facts['administrative'])
        rd['permissions'].append({'actions':['Microsoft.Authorization/roleAssignments/write'],'notActions':[]});self.assertTrue(privilege_facts(rd)['administrative'])
    def test_summary_logs_keep_full_collection_events(self):
        with tempfile.TemporaryDirectory() as t,contextlib.redirect_stdout(io.StringIO()) as out:
            i=Inventory(object(),Path(t)/'out');i.log_level='summary';self.assertEqual(list(i.batch([('example',lambda:[1,2],())])),[('example',[1,2])]);self.assertEqual(out.getvalue(),'');self.assertTrue(any(e.get('items')==2 and e['status']=='OK' for e in i.collection_events))
    def test_cli_retry_events_no_payload_or_env(self):
        c=AzureClient();events=[];c.audit_callback=lambda **event:events.append(event)
        responses=[SimpleNamespace(returncode=1,stdout='',stderr='429 throttled'),SimpleNamespace(returncode=0,stdout='{"token":"fictional-sensitive-value"}',stderr='')]
        with patch('src.azure_client.subprocess.run',side_effect=responses),patch('src.azure_client.time.sleep'):
            self.assertEqual(c.run(['account','show']),{'token':'fictional-sensitive-value'})
        self.assertEqual([x['status'] for x in events],['RETRY','OK']);self.assertNotIn('fictional-sensitive-value',json.dumps(events));self.assertNotIn('stdout',json.dumps(events));self.assertEqual(events[0]['backoff_seconds'],1)
    def test_legacy_or_unknown_blocker_still_visible(self):
        b=fixture();p=propose(b,NOW);p['blockers']=['Unrecognized safety finding'];p['blocker_details']=issue_details(b,p);self.assertEqual(p['blocker_details']['issues'][0]['code'],'OTHER_SAFETY_CHECK');self.assertIn('Unrecognized safety finding','\n'.join(issue_lines(p)))


# Legacy compatibility profile: retain the original review-by-object expectations.
from legacy_profile import setUpModule, tearDownModule

if __name__=='__main__':unittest.main()
