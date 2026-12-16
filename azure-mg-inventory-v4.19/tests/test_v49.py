"""Version-selection and administrative access regressions for the live-run symptoms."""
import contextlib
import copy
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from examples.architecture_demo import run_scenario, variant
from src.autoplan import propose, rehearse
from src.compiler import load, read
from src.conflicts import expand
from src.decisions import PRESERVE_ADMIN, ACCEPT_ADMIN_INHERIT, AUTHORIZE_GRANT, prompt_inputs, render_questions
from src.focused import norm
from src.inventory import prop
from src.providers.rbac import permissions_signature, admin_candidate, admin_eligibility
from src.providers.versions import analysis_definition, validate_version_payload
from src.azure_client import AzureClient


class V49Tests(unittest.TestCase):
    def demo(self,name,approve=False):
        with tempfile.TemporaryDirectory() as t,contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
            path=Path(t)/'scenario';r=run_scenario(name,path,approve)
            return r,read(path/'saved-plan.json'),load(path),read(path/'initial-plan.json'),read(path/'scope-data/policy-version-analysis.json')

    def test_exact_46_unresolved_then_selected_versions_resolve(self):
        r,p,b,initial,ev=self.demo('v49-version-mismatch',True)
        self.assertEqual(p['status'],'READY_FOR_DRY_RUN',p['blockers'])
        self.assertEqual(len(p['operations']),13);self.assertEqual(p['transition_rehearsal']['status'],'SIMULATED_MATCH')
        self.assertEqual(ev['selected_bodies_fetched'],2);self.assertFalse(ev['unresolved'])
        self.assertEqual({q['kind'] for q in initial['questions']},{'OUTGOING_ADMIN_ACCESS','INCOMING_ADMIN_ACCESS','OBSERVED_PRIVILEGED_GRANT'})
        self.assertTrue(all(x['coverage']['unknown_entries']==0 for x in p['conflicts'].values()))
        self.assertEqual(rehearse(p,b)['azure_writes'],0)
        for d in b['definitions']:
            d.pop('_migration_analysis_catalog',None);d.pop('_migration_analysis_versions',None)
        without=propose(b)
        self.assertEqual(without['status'],'BLOCKED')
        self.assertEqual([x['coverage']['unknown_entries'] for x in without['conflicts'].values()],[46,46])
        self.assertEqual(len(without['deferred_questions']),3)

    def test_exact_owner_grant_and_inherited_admin_no_new_write(self):
        _,p,b,initial,_=self.demo('v49-version-mismatch',True)
        owner=next(q['candidate'] for q in initial['questions'] if q['kind']=='OUTGOING_ADMIN_ACCESS')
        incoming=next(q['candidate'] for q in initial['questions'] if q['kind']=='INCOMING_ADMIN_ACCESS')
        grant=next(o for o in p['operations'] if (o.get('body') or {}).get('properties',{}).get('principalId')==owner['original_principal'])
        sub='/subscriptions/'+p['subscription'];self.assertEqual(grant['kind'],'create-role-assignment');self.assertTrue(norm(grant['resource_id']).startswith(norm(sub)+'/providers/microsoft.authorization/roleassignments/'))
        self.assertEqual(grant['body']['properties']['roleDefinitionId'],owner['role_id']);self.assertIn(grant['id'],p['operations'][-1]['depends_on'])
        self.assertFalse(any((o.get('body') or {}).get('properties',{}).get('principalId')==incoming['original_principal'] for o in p['operations']))
        self.assertIn(incoming['object'],p['expected']['role_assignment_ids']);self.assertFalse(any(o['method']=='DELETE' for o in p['operations']))
        self.assertEqual({x['action'] for x in p['resolved_decisions']},{PRESERVE_ADMIN,ACCEPT_ADMIN_INHERIT,AUTHORIZE_GRANT})

    def test_record_admin_choices_while_version_blocker_remains(self):
        _,p,b,_,ev=self.demo('v49-version-missing')
        self.assertEqual(p['status'],'BLOCKED');self.assertTrue(ev['unresolved']);self.assertFalse(p['questions'])
        qs=p['deferred_questions'];self.assertEqual({q['kind'] for q in qs},{'OUTGOING_ADMIN_ACCESS','INCOMING_ADMIN_ACCESS','OBSERVED_PRIVILEGED_GRANT'})
        self.assertIn('Technical blockers remain',render_questions(p))
        self.assertEqual(prompt_inputs(p,input_fn=lambda _:self.fail('Unexpected default prompt')),p['decision_inputs'])
        actions={'OUTGOING_ADMIN_ACCESS':PRESERVE_ADMIN,'INCOMING_ADMIN_ACCESS':ACCEPT_ADMIN_INHERIT}
        inputs=copy.deepcopy(p['decision_inputs'])
        for q in qs:
            if q['kind'] in actions:inputs['decisions'].append({'question_id':q['id'],'action':actions[q['kind']],'reviewer':'Synthetic reviewer','rationale':'TEST ONLY','acknowledged':True})
        after=propose(b,decisions=inputs);self.assertEqual(after['status'],'BLOCKED');self.assertEqual(len(after['resolved_decisions']),2)
        self.assertTrue(any('Unresolved policy expressions' in x for x in after['blockers']));self.assertFalse(any('Incoming privileged access' in x for x in after['blockers']))
        self.assertRaises(ValueError,rehearse,after,b)

    def test_condition_preserved_verbatim_for_owner(self):
        _,p,b,initial,_=self.demo('v49-conditional-owner',True)
        self.assertEqual(p['status'],'READY_FOR_DRY_RUN',p['blockers'])
        c=next(q['candidate'] for q in initial['questions'] if q['kind']=='OUTGOING_ADMIN_ACCESS');self.assertTrue(c['condition'])
        o=next(o for o in p['operations'] if (o.get('body') or {}).get('properties',{}).get('principalId')==c['original_principal'])
        self.assertEqual(o['body']['properties']['condition'],c['condition']);self.assertEqual(o['body']['properties']['conditionVersion'],'2.0')
        self.assertIn('effective access',o['precondition'])

    def test_null_role_conditions_cli_shape_not_real_conditions(self):
        f=variant('v49-version-mismatch');row=next(r for r in f['source_roles'] if r['name']=='source-owner');role=next(d for d in f['role_definitions'] if norm(d['id']).rsplit('/',1)[-1]==norm(prop(row,'roleDefinitionId')).rsplit('/',1)[-1]);sub='/subscriptions/'+f['subscription']
        self.assertTrue(permissions_signature(role));self.assertTrue(admin_candidate(row,role,sub,'outgoing'))
        clean=copy.deepcopy(role)
        for p in prop(clean,'permissions'):p.pop('condition');p.pop('conditionVersion')
        self.assertEqual(permissions_signature(role),permissions_signature(clean))
        prop(role,'permissions')[0].update(condition='non-null condition',conditionVersion='2.0')
        self.assertIsNone(permissions_signature(role));self.assertIsNone(admin_candidate(row,role,sub,'outgoing'));self.assertIn('permission blocks',admin_eligibility(row,role,sub,'outgoing'))

    def test_version_evidence_uses_correct_body_not_latest_and_validates_id(self):
        f=variant('v49-version-mismatch');d=next(x for x in f['definitions'] if prop(x,'version')=='2.0.0' and prop(x,'policyType')=='BuiltIn');rows=f['version_catalogs'][norm(d['id'])];d['_migration_analysis_catalog']={'complete':True,'rows':copy.deepcopy(rows)}
        old=copy.deepcopy(next(r for r in rows if prop(r,'version')=='1.3.0'));old['properties']['policyRule']['then']['effect']='deny';d['_migration_analysis_versions']={'1.3.0':old}
        ref={'definitionVersion':'1.*.*'};selected,origin=analysis_definition(ref,d);self.assertEqual(prop(selected,'version'),'1.3.0');self.assertEqual(origin,'LATEST_COMPATIBLE_CATALOG')
        self.assertEqual(prop(selected,'policyRule')['then']['effect'],'deny');self.assertNotEqual(prop(d,'policyRule')['then']['effect'],'deny')
        self.assertRaises(ValueError,analysis_definition,{'definitionVersion':'2.*.*','effectiveDefinitionVersion':'1.3.0'},d)
        a={'id':'/example','scope':'/','policyDefinitionId':d['id'],'definitionVersion':'1.*.*'};rules,unknown=expand([a],[d]);self.assertEqual(unknown,[]);self.assertEqual(rules[0]['effect'],'deny')
        old['id']='/wrong/versions/1.3.0';self.assertRaises(ValueError,validate_version_payload,d,old,'1.3.0')
        self.assertTrue(expand([a],[d])[1]);self.assertFalse(expand([a],[d])[0])

    def test_selected_old_initiative_body_before_member_expansion(self):
        f=variant('v49-version-mismatch');a=copy.deepcopy(next(x for x in f['source_policies'] if x['name']=='tenant-audit-1'));d=next(x for x in f['definitions'] if norm(x['id'])==norm(prop(a,'policyDefinitionId')));d['properties']['version']='2.0.0';old=copy.deepcopy(d);old['id']+='/versions/1.0.0';old['properties']['version']='1.0.0';m=copy.deepcopy(prop(d,'policyDefinitions')[0]);m.pop('definitionVersion',None);old['properties']['policyDefinitions']=[m];d['_migration_analysis_versions']={'1.0.0':old};a.update(definitionVersion='1.*.*',effectiveDefinitionVersion='1.0.0',overrides=[])
        rules,unknown=expand([a],f['definitions']);self.assertFalse(unknown);self.assertEqual(len(rules),1);self.assertEqual(rules[0]['resolved_initiative_version'],'1.0.0')

    def test_exact_version_get_is_read_only(self):
        c=AzureClient();rid='/providers/Microsoft.Authorization/policySetDefinitions/example'
        with patch.object(c,'rest',return_value={}) as rest:
            c.definition_version(rid,'1.2.3');url=rest.call_args.args[0];self.assertIn('/versions/1.2.3?api-version=2025-11-01',url);self.assertIn('EffectiveDefinitionVersion',url)
            self.assertRaises(ValueError,c.definition_version,rid,'1.*.*')


# Legacy compatibility profile: retain the original review-by-object expectations.
from legacy_profile import setUpModule, tearDownModule

if __name__=='__main__':unittest.main()
