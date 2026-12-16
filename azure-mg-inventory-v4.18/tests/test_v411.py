import contextlib,copy,io,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from examples.architecture_demo import run_scenario
from src.autoplan import propose,rehearse
from src.compiler import load,read
from src.decisions import preserve_access_inputs,PRESERVE_ADMIN,ACCEPT_ADMIN_INHERIT,AUTHORIZE_GRANT
from src.providers.versions import analysis_version_number,analysis_definition,validate_version_payload,verified_member_versions
from src.azure_client import AzureClient
from src.diagnostics import AzureError
from src.inventory import prop
from test_compiler import definition

class V411Tests(unittest.TestCase):
    def scenario(self,name):
        with tempfile.TemporaryDirectory() as t,contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
            p=Path(t)/'scenario';run_scenario(name,p,False);return load(p),read(p/'saved-plan.json')
    def approve(self,p):
        answers=iter(['Synthetic approver','TEST ONLY','PRESERVE OBSERVED ACCESS']);logs=[]
        inputs=preserve_access_inputs(p,input_fn=lambda _:next(answers),print_fn=logs.append)
        return inputs,logs
    def test_batch_preservation(self):
        b,p=self.scenario('v49-version-mismatch');inputs,logs=self.approve(p)
        self.assertEqual({d['action'] for d in inputs['decisions']},{PRESERVE_ADMIN,ACCEPT_ADMIN_INHERIT,AUTHORIZE_GRANT})
        self.assertTrue(any('NONE; inherit existing assignment' in line for line in logs))
        p2=propose(b,decisions=inputs);self.assertEqual(p2['status'],'READY_FOR_DRY_RUN',p2['blockers']);self.assertEqual(len(p2['operations']),13)
        self.assertEqual(rehearse(p2,b)['azure_writes'],0)
        incoming=next(q['candidate'] for q in p['questions'] if q['kind']=='INCOMING_ADMIN_ACCESS')
        self.assertFalse(any((o.get('body') or {}).get('properties',{}).get('principalId')==incoming['original_principal'] for o in p2['operations']))
    def test_batch_uses_existing_ancestor(self):
        b,p=self.scenario('v410-preview-inheritance');inputs,_=self.approve(p)
        self.assertEqual({d['action'] for d in inputs['decisions']},{ACCEPT_ADMIN_INHERIT,AUTHORIZE_GRANT})
        p2=propose(b,decisions=inputs);self.assertEqual(p2['status'],'READY_FOR_DRY_RUN');self.assertEqual(len(p2['operations']),12)
    def test_batch_does_not_clear_version_blocker_or_accept_loss(self):
        b,p=self.scenario('v49-version-missing');inputs,_=self.approve(p);p2=propose(b,decisions=inputs)
        self.assertEqual(p2['status'],'BLOCKED');self.assertEqual(len(p2['resolved_decisions']),3);self.assertRaises(ValueError,rehearse,p2,b)
        self.assertTrue(any('Unresolved policy expressions' in s for s in p2['blockers']))
        b,p=self.scenario('conflict');inputs,_=self.approve(p);self.assertFalse(any('LOSS' in d['action'] for d in inputs['decisions']));self.assertEqual(propose(b,decisions=inputs)['status'],'BLOCKED')
    def test_prior_loss_requires_explicit_reset(self):
        _,p=self.scenario('v49-version-mismatch');p['decision_inputs']['decisions']=[{'action':'ACCEPT_OBSERVED_ADMIN_GRANT_LOSS','question_id':'old'}]
        with self.assertRaisesRegex(ValueError,'Existing loss decisions'):preserve_access_inputs(p,input_fn=lambda _:self.fail('No approval expected'),print_fn=lambda _:None)
    def test_declined_batch(self):
        _,p=self.scenario('v49-version-mismatch');answers=iter(['Reviewer','Ticket','NO']);self.assertEqual(preserve_access_inputs(p,input_fn=lambda _:next(answers),print_fn=lambda _:None),p['decision_inputs'])
    def test_duplicate_catalog_and_explicit_preview_numeric_path(self):
        d=definition();d['properties'].update(version='2.0.0',policyType='BuiltIn');d['id']='/providers/Microsoft.Authorization/policyDefinitions/example'
        r=copy.deepcopy(d);r['id']+='/versions/1.1.0';r['properties']['version']='1.1.0-preview';d['_migration_analysis_catalog']={'complete':True,'rows':[r,copy.deepcopy(r)]};d['_migration_analysis_versions']={'1.1.0-preview':r}
        ref={'definitionVersion':'1.*.*-preview'};self.assertEqual(prop(analysis_definition(ref,d)[0],'version'),'1.1.0-preview')
        changed=copy.deepcopy(r);changed['properties']['policyRule']['then']['effect']='audit';d['_migration_analysis_catalog']['rows'][1]=changed
        with self.assertRaisesRegex(ValueError,'Conflicting duplicate'):analysis_version_number(ref,d)
        d['_migration_analysis_catalog']['rows']=[]
        with self.assertRaisesRegex(ValueError,'observed versions:'):analysis_version_number(ref,d)
        stable=copy.deepcopy(r);stable['properties']['version']='1.1.0';self.assertRaises(ValueError,validate_version_payload,d,stable,'1.1.0-preview')
    def test_verified_expanded_members(self):
        d={'id':'/providers/Microsoft.Authorization/policySetDefinitions/example','properties':{'version':'1.0.0','policyType':'BuiltIn','policyDefinitions':[{'policyDefinitionReferenceId':'member','policyDefinitionId':'/example','definitionVersion':'1.*.*-preview'}]}}
        expanded=copy.deepcopy(d);expanded['properties']['policyDefinitions'][0]['effectiveDefinitionVersion']='1.2.0-preview'
        d['_migration_analysis_effective_members']=verified_member_versions(d,expanded)
        self.assertEqual(prop(analysis_definition({},d)[0],'policyDefinitions')[0]['effectiveDefinitionVersion'],'1.2.0-preview');self.assertNotIn('effectiveDefinitionVersion',prop(d,'policyDefinitions')[0])
        expanded['properties']['policyDefinitions'][0]['definitionVersion']='2.*.*';self.assertRaises(ValueError,verified_member_versions,d,expanded)
    def test_expanded_member_evidence_resolves_missing_catalog_preview(self):
        from examples.architecture_demo import variant,FixtureAzureClient
        from src.focused import FocusedInventory,norm
        f=variant('v410-preview-inheritance')
        base=next(d for d in f['definitions'] if prop(d,'policyType')=='BuiltIn' and prop(d,'version')=='2.0.0' and norm(d['id']) in f['version_catalogs'])
        all_rows=copy.deepcopy(f['version_catalogs'][norm(base['id'])]);f['version_catalogs'][norm(base['id'])]=[r for r in all_rows if not prop(r,'version').endswith('-preview')]
        base['properties']['versions']=[v for v in prop(base,'versions') if not v.endswith('-preview')]
        for d in f['definitions']:
            if str(prop(d,'policyType')).lower()=='builtin' and any(str(m.get('definitionVersion','')).endswith('-preview') for m in prop(d,'policyDefinitions',[]) or []):d['properties']['version']='1.0.0'
        class ExpandedClient(FixtureAzureClient):
            def definition_with_effective_members(self,rid):
                d=self.get(rid)
                for m in prop(d,'policyDefinitions',[]) or []:
                    selector=m.get('definitionVersion','')
                    if selector.endswith('-preview'):m['effectiveDefinitionVersion']='1.4.0-preview' if selector.startswith('1.') else '3.0.0-preview'
                return d
            def definition_version(self,rid,version):
                if norm(rid)==norm(base['id']) and version.endswith('-preview'):
                    return copy.deepcopy(next(r for r in all_rows if prop(r,'version')==version))
                return super().definition_version(rid,version)
        with tempfile.TemporaryDirectory() as t,contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
            path=Path(t)/'scenario';inv=FocusedInventory(ExpandedClient(f),path);inv.auto_mode=True;inv.synthetic_demo=True;inv.run_focused(f['source'],f['subscription'],f['target'],f['tenant'],topology_root=f['topology_root'])
            self.assertFalse(inv.errors);ev=read(path/'scope-data/policy-version-analysis.json');self.assertFalse(ev['unresolved']);self.assertTrue(any(x['status']=='VERIFIED' for x in ev['expanded_member_version_evidence']));self.assertTrue(any(x['resolution']=='REPORTED_EFFECTIVE' and x['selected_version'].endswith('-preview') for x in ev['resolved_version_references']))
            p=read(path/'saved-plan.json');inputs,_=self.approve(p);self.assertEqual(propose(load(path),decisions=inputs)['status'],'READY_FOR_DRY_RUN')
    def test_numeric_get_fallback(self):
        c=AzureClient();rid='/providers/Microsoft.Authorization/policyDefinitions/example'
        with patch.object(c,'rest',side_effect=[AzureError('Synthetic 404'),{}]) as rest:
            c.definition_version(rid,'1.2.0-preview');self.assertIn('/versions/1.2.0?api-version=',rest.call_args.args[0]);self.assertEqual(rest.call_count,2)


# Legacy compatibility profile: retain the original review-by-object expectations.
from legacy_profile import setUpModule, tearDownModule

if __name__=='__main__':unittest.main()
