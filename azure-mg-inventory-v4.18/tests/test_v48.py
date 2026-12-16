"""V4.8 regression cases: supported overrides, verified version evidence and typed access choices."""
import contextlib
import copy
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace
from examples.architecture_demo import run_scenario, variant
from src.autoplan import propose, rehearse
from src.compiler import load, read
from src.conflicts import expand
from src.decisions import AUTHORIZE_GRANT, PRESERVE_ADMIN, ACCEPT_ADMIN_LOSS, ACCEPT_ADMIN_INHERIT, prompt_inputs
from src.providers.versions import selector_matches, verified_single_version
from src.providers.rbac import admin_candidate
from src.azure_client import AzureClient
from src.diagnostics import diagnostic
from src.focused import norm


def decisions_for(plan, loss=False):
    actions={'OBSERVED_PRIVILEGED_GRANT':AUTHORIZE_GRANT,'OUTGOING_ADMIN_ACCESS':ACCEPT_ADMIN_LOSS if loss else PRESERVE_ADMIN,'INCOMING_ADMIN_ACCESS':ACCEPT_ADMIN_INHERIT}
    out=copy.deepcopy(plan['decision_inputs'])
    out['decisions']=[{'question_id':q['id'],'action':actions[q['kind']],'reviewer':'Synthetic reviewer','rationale':'Fictional authorization only','acknowledged':True} for q in plan['questions']]
    return out

class V48Tests(unittest.TestCase):
    def demo(self,name,approve=False):
        with tempfile.TemporaryDirectory() as t,contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
            path=Path(t)/'scenario';r=run_scenario(name,path,approve);return r,read(path/'saved-plan.json'),load(path),read(path/'initial-plan.json')
    def test_exact_three_questions_then_rehearse(self):
        r,p,b,initial=self.demo('v48-resolvable',True)
        self.assertEqual(initial['status'],'DECISION_REQUIRED');self.assertEqual({q['kind'] for q in initial['questions']},{'OBSERVED_PRIVILEGED_GRANT','OUTGOING_ADMIN_ACCESS','INCOMING_ADMIN_ACCESS'})
        self.assertEqual(p['status'],'READY_FOR_DRY_RUN',p['blockers']);self.assertEqual(len(p['operations']),13);self.assertEqual(len(p['version_relocations']),5)
        for stage in p['conflicts'].values():self.assertEqual(stage['coverage']['override_evaluated_entries'],693);self.assertEqual(stage['coverage']['override_changed_effect_entries'],2);self.assertEqual(stage['coverage']['unknown_entries'],0)
        self.assertEqual(rehearse(p,b)['azure_writes'],0);self.assertEqual(p['transition_rehearsal']['status'],'SIMULATED_MATCH')
        self.assertEqual(len([o for o in p['operations'] if o['kind']=='create-role-assignment']),3)
        for o in p['operations']:
            if o['kind'] in ('create-policyDefinitions','create-policySetDefinitions'):self.assertEqual(o['body']['properties']['version'],'1.0.0')
        assignment=next(o for o in p['operations'] if o['kind']=='create-policy-assignment' and o['body'].get('identity'))
        self.assertEqual(assignment['body']['properties']['definitionVersion'],'1.*.*')
        initiative=next(o for o in p['operations'] if o['kind']=='create-policySetDefinitions')
        self.assertTrue(all(m['definitionVersion']=='1.*.*' and 'effectiveDefinitionVersion' not in m for m in initiative['body']['properties']['policyDefinitions']))
        incoming=next(q for q in initial['questions'] if q['kind']=='INCOMING_ADMIN_ACCESS')['candidate'];self.assertIn(incoming['object'],p['expected']['role_assignment_ids']);self.assertFalse(any(o.get('body') and o['body']['properties'].get('principalId')==incoming['original_principal'] for o in p['operations']))
    def test_outgoing_loss_has_no_grant(self):
        _,_,b,initial=self.demo('v48-resolvable');outgoing=next(q for q in initial['questions'] if q['kind']=='OUTGOING_ADMIN_ACCESS')['candidate'];p=propose(b,decisions=decisions_for(initial,loss=True))
        self.assertEqual(p['status'],'READY_FOR_DRY_RUN',p['blockers']);self.assertEqual(len(p['operations']),12);self.assertEqual(p['transition_rehearsal']['status'],'SIMULATED_MATCH')
        self.assertTrue(any(c['object']==outgoing['object'] and c['action']=='ACCEPT_LOSS' for c in p['changes']));self.assertFalse(any(o.get('body') and o['body']['properties'].get('principalId')==outgoing['original_principal'] for o in p['operations']))
    def test_reject_unauthorized_or_tampered_choice(self):
        _,_,b,initial=self.demo('v48-resolvable');inputs=decisions_for(initial);inputs['decisions'][0]['acknowledged']=False
        self.assertRaises(ValueError,propose,b,decisions=inputs);inputs=decisions_for(initial);inputs['decisions'][0]['action']='ARBITRARY_OWNER_GRANT';self.assertRaises(ValueError,propose,b,decisions=inputs)
        inputs=decisions_for(initial);inputs['decisions']=[];p=propose(b,decisions=inputs);self.assertEqual(p['status'],'DECISION_REQUIRED');self.assertRaises(ValueError,rehearse,p,b)
    def test_strict_profile_keeps_admin_hard_blockers(self):
        _,_,b,_=self.demo('v48-resolvable');p=propose(b,profile={'allow_admin_access_decisions':False});self.assertEqual(p['status'],'BLOCKED');self.assertEqual(p['questions'],[]);self.assertTrue(any('Incoming privileged access' in x for x in p['blockers']))
    def test_multiple_version_catalog_blocks(self):
        _,p,b,_=self.demo('v48-multiple-versions',True);self.assertEqual(p['status'],'BLOCKED');self.assertTrue(any('multiple versions' in x for x in p['blockers']));self.assertFalse(p['questions']);self.assertRaises(ValueError,rehearse,p,b)
    def test_unsupported_location_selector_blocks(self):
        _,p,_,_=self.demo('v48-location-override',True);self.assertEqual(p['status'],'BLOCKED');self.assertTrue(any('Unresolved policy expressions' in x for x in p['blockers']));self.assertFalse(p['questions'])
    def test_version_evidence_content_mismatch_and_selector(self):
        f=variant('v48-resolvable');d=next(x for x in f['definitions'] if norm(x['id']) in f['version_catalogs']);d['_migration_version_evidence']={'complete':True,'rows':copy.deepcopy(f['version_catalogs'][norm(d['id'])])}
        self.assertEqual(verified_single_version(d,'1.*.*','1.0.0'),'1.0.0');self.assertFalse(selector_matches('1.*.0','1.0.0'));self.assertFalse(selector_matches('2.*.*','1.0.0'))
        self.assertRaises(ValueError,verified_single_version,d,'1.*.*','1.1.0');d['_migration_version_evidence']['rows'][0]['properties']['displayName']='Changed';self.assertRaises(ValueError,verified_single_version,d,'1.*.*')
    def test_override_applies_only_selected_members(self):
        f=variant('v48-resolvable');a=next(x for x in f['source_policies'] if x['name']=='tenant-audit-1');r,u=expand([a],f['definitions']);self.assertEqual(len(r),693);self.assertEqual(u,[]);self.assertEqual(sum(x['effect']=='disabled' for x in r),2);self.assertEqual(sum(x['effect']=='audit' for x in r),691)
        a['overrides'].append({'kind':'policyEffect','value':'deny','selectors':[{'kind':'policyDefinitionReferenceId','in':['control-000']}]});r,u=expand([a],f['definitions']);self.assertEqual(len(u),1);self.assertEqual(u[0]['member'],'control-000');self.assertIn('multiple different',u[0]['reason'])
    def test_prompt_supports_third_option(self):
        _,_,_,initial=self.demo('v48-resolvable');q=next(q for q in initial['questions'] if q['kind']=='OUTGOING_ADMIN_ACCESS');plan={**initial,'questions':[q]};answers=iter(['3','Synthetic reviewer','TEST','AUTHORIZE ACCESS CHANGE']);inputs=prompt_inputs(plan,input_fn=lambda _:next(answers),print_fn=lambda _:None);self.assertEqual(inputs['decisions'][0]['action'],ACCEPT_ADMIN_LOSS)
    def test_proxy_retry_and_hint(self):
        c=AzureClient();ev=[];c.audit_callback=lambda **x:ev.append(x);responses=[SimpleNamespace(returncode=1,stdout='',stderr='Unable to connect to proxy: Tunnel connection failed: 502 Bad Gateway'),SimpleNamespace(returncode=0,stdout='{}',stderr='')]
        with patch('src.azure_client.subprocess.run',side_effect=responses),patch('src.azure_client.time.sleep'):self.assertEqual(c.run(['account','show']),{})
        self.assertEqual([x['status'] for x in ev],['RETRY','OK']);self.assertIn('proxy/VPN',diagnostic('test',RuntimeError('502 Bad Gateway proxy'))['hint'])
    def test_version_pagination(self):
        c=AzureClient();rid='/providers/Microsoft.Management/managementGroups/example/providers/Microsoft.Authorization/policyDefinitions/test';pages=[{'value':[{'id':'one'}],'nextLink':'https://management.azure.com/next'},{'value':[{'id':'two'}]}]
        with patch.object(c,'rest',side_effect=pages) as rest:self.assertEqual(c.definition_versions(rid),[{'id':'one'},{'id':'two'}]);self.assertEqual(rest.call_count,2)


# Legacy compatibility profile: retain the original review-by-object expectations.
from legacy_profile import setUpModule, tearDownModule

if __name__=='__main__':unittest.main()
