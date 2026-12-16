"""Presentation-only tests: observed scopes, exact paths, projected attachment."""
import contextlib,copy,io,tempfile,unittest
from pathlib import Path
from examples.architecture_demo import run_scenario
from src.compiler import load,read
from src.autoplan import propose,rehearse
from src.focused import MG,norm
from src.inventory_view import build_hierarchy,build_inventory,tree_svg,scope_of
from src.operator_plan import operator_summary
from src.operator_view import render

class ScopeInventory(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory();cls.p=Path(cls.tmp.name)/'sample'
        with contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):run_scenario('v48-resolvable',cls.p,False,True)
        cls.b=load(cls.p);cls.r=read(cls.p/'saved-plan.json')
    @classmethod
    def tearDownClass(cls):cls.tmp.cleanup()
    def test_exact_inventory_counts_vs_plan(self):
        h=build_hierarchy(self.b);v=build_inventory(self.b,self.r,h,read(self.p/'scope-data/compliance.json'))
        self.assertEqual(v['totals']['source']['policies'],27);self.assertEqual(v['totals']['target']['policies'],24)
        self.assertEqual(v['candidate_after']['policies'],28);self.assertEqual(v['totals']['source']['roles'],5);self.assertEqual(v['totals']['target']['roles'],3);self.assertEqual(v['candidate_after']['roles'],6)
        self.assertEqual(v['totals']['source']['identities'],1);self.assertEqual(v['totals']['target']['identities'],0)
        self.assertEqual(v['workload']['resources'],6);self.assertEqual(v['workload']['observed_resource_groups'],1)
        for side in ('source','target'):
            for key in ('policies','roles','exemptions','identities','initiatives'):
                self.assertEqual(sum(row[side][key] for row in v['scope_rows'] if row[side] is not None),v['totals'][side][key])
        old=next(r for r in v['scope_rows'] if r['level']=='Source branch');new=next(r for r in v['scope_rows'] if r['level']=='Target branch')
        self.assertIsNone(old['target']);self.assertIsNone(new['source']);self.assertEqual(old['source']['policies'],7);self.assertEqual(new['target']['policies'],4)
        # Definition and role locations are not assignment scopes.
        self.assertEqual(v['reference_totals']['source']['definitions'],11)
        self.assertTrue(any(x['kind']=='Role assignable scopes' and x['location']=='Example Azure Landing Zone' for x in v['definition_rows']))
        self.assertTrue(any(x['name']=='Workload Source' and any(i['name']=='Owner' for i in x['items']) for x in v['names_by_scope']))
    def test_ghost_uses_verified_parent_and_does_not_change_topology(self):
        b=copy.deepcopy(self.b);old=copy.deepcopy(b['topology']);h=build_hierarchy(b);future=next(x for x in h['focus_nodes'] if x['kind']=='planned');current=next(x for x in h['focus_nodes'] if x['kind']=='current')
        self.assertEqual(future['parent'],norm(MG+b['analysis']['target']));self.assertEqual(current['parent'],norm(MG+b['analysis']['source']));self.assertEqual(future['name'],current['name']);self.assertEqual(b['topology'],old)
        svg=tree_svg(h);self.assertIn('stroke-dasharray="5 5"',svg);self.assertIn('PLANNED SUBSCRIPTION',svg);self.assertIn('CURRENT SUBSCRIPTION',svg);self.assertEqual(len([x for x in h['focus_nodes'] if x['kind']=='shared']),3)
    def test_target_ancestor_and_descendant(self):
        for source,target in [('child','parent'),('parent','child')]:
            b=copy.deepcopy(self.b);root=MG+b['metadata']['tenant_id'];sub='/subscriptions/'+b['analysis']['subscription'];b['analysis'].update(source=source,target=target)
            b['topology']=[dict(id=root,parent=None,name='Root'),dict(id=MG+'parent',parent=root,name='Parent'),dict(id=MG+'child',parent=MG+'parent',name='Child'),dict(id=sub,parent=MG+source,name='Pilot')]
            h=build_hierarchy(b);self.assertEqual(h['common_ancestor'],'Parent');self.assertEqual(next(x for x in h['focus_nodes'] if x['kind']=='planned')['parent'],norm(MG+target));self.assertIn('PLANNED SUBSCRIPTION',tree_svg(h))
    def test_missing_ancestry_and_unknown_inventory_not_zero(self):
        b=copy.deepcopy(self.b);b['topology']=[n for n in b['topology'] if norm(n['id'])!=norm(MG+b['metadata']['tenant_id'])];b['analysis']['delta']['roles']['status']='unknown';h=build_hierarchy(b);v=build_inventory(b,self.r,h)
        self.assertFalse(h['source_reaches_root']);self.assertIsNone(v['totals']['source']['roles']);self.assertIsNone(v['candidate_after']['roles']);self.assertIsNone(v['reference_totals']['target']['roles']);self.assertIsNone(v['workload']['noncompliant_resources'])
        self.assertTrue(any('not in visible tree' in r['name'] for r in v['scope_rows']))
        # Missing current parent cannot be represented as a proven migration.
        sub=norm('/subscriptions/'+b['analysis']['subscription']);next(n for n in b['topology'] if norm(n['id'])==sub)['parent']=MG+'other';h=build_hierarchy(b);self.assertFalse(h['membership_observed']);self.assertFalse(any(n['kind']=='planned' for n in h['focus_nodes']))
    def test_child_scope_aggregation_and_exemption_fallback(self):
        b=copy.deepcopy(self.b);sub='/subscriptions/'+b['analysis']['subscription'];rg=sub+'/resourceGroups/example';res=rg+'/providers/Microsoft.Compute/virtualMachines/example';d=b['analysis']['delta'];role=copy.deepcopy(d['roles']['retained'][0]);role.update(id=rg+'/providers/Microsoft.Authorization/roleAssignments/example',scope=rg);d['roles']['retained'].append(role);ex={'id':res+'/providers/Microsoft.Authorization/policyExemptions/sample','name':'sample'};d['exemptions']['retained'].append(ex)
        self.assertEqual(scope_of(ex,'exemptions'),norm(res));h=build_hierarchy(b);v=build_inventory(b,self.r,h);row=next(r for r in v['scope_rows'] if r['scope']=='descendants');self.assertEqual(row['source']['roles'],1);self.assertEqual(row['target']['exemptions'],1);self.assertEqual(len(v['descendant_rows']),2);self.assertEqual(v['totals']['source']['roles'],6)
    def test_render_escapes_names_and_keeps_engine_unchanged(self):
        b=copy.deepcopy(self.b);b['topology'][0]['name']='<script>bad()</script>';s=operator_summary(b,self.r);html=render(s);self.assertIn('&lt;script&gt;',html);self.assertNotIn('<script>bad()',html);self.assertIn('Proposed attachment',html);self.assertIn('Open any box to see the policies and access',html);self.assertIn('same subscription at its proposed future location',html)
        self.assertEqual(propose(self.b),self.r);self.assertEqual(rehearse(self.r,self.b)['status'],'DRY_RUN_COMPLETE')
