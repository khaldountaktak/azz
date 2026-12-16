"""Presentation regression: single shared scope and assignment, nested exploration."""
import contextlib,copy,io,tempfile,unittest
from pathlib import Path
from examples.architecture_demo import run_scenario
from src.compiler import load,read
from src.autoplan import propose,rehearse
from src.focused import MG,norm
from src.inventory_view import build_hierarchy,build_inventory,route_view
from src.layer_view import render_inventory,technical_inventory
from src.operator_plan import operator_summary,markdown

class LayerInventory(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory();cls.p=Path(cls.tmp.name)/'sample'
        with contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):run_scenario('v48-resolvable',cls.p,False,True)
        cls.b=load(cls.p);cls.r=read(cls.p/'saved-plan.json')
    @classmethod
    def tearDownClass(cls):cls.tmp.cleanup()
    def test_shared_scopes_and_assignments_are_unique(self):
        s=operator_summary(self.b,self.r);layers=s['inventory']['layers'];self.assertEqual(len(layers),len({x['scope'] for x in layers}));shared=[x for x in layers if x['group']=='shared'];self.assertEqual(len(shared),3);self.assertEqual(sum(x['counts']['policies'] for x in shared),19)
        ids=[i['id'] for row in layers for i in row['items']];self.assertEqual(len(ids),len(set(ids)));self.assertEqual(sum(x['counts']['policies'] for x in layers),31)
        html=render_inventory(s);self.assertEqual(html.count('data-layer-group="shared"'),3);self.assertEqual(html.count('data-layer-group="local"'),1);self.assertIn('class="tree-children"',html);self.assertNotIn('What changes when the parent changes?',html);self.assertNotIn('inventory-metric',html)
    def test_exploration_and_evidence_are_separate(self):
        s=operator_summary(self.b,self.r);html=render_inventory(s);self.assertIn('class="layer-cat"',html);self.assertIn('class="layer-item"',html);self.assertIn('Browse 4 members in collected definition',html);self.assertIn('Owner',html);self.assertIn('Principal ID',html);self.assertNotIn('Workload snapshot',html);self.assertNotIn('Referenced definitions</h4>',html);self.assertIn('Observed workload metric',technical_inventory(s['inventory']));self.assertIn('Referenced object',technical_inventory(s['inventory']))
    def test_shared_breadcrumb_once_and_ghost(self):
        s=operator_summary(self.b,self.r);html=route_view(s);paths=html.split('<div class="hierarchy-figure">')[0];self.assertEqual(paths.count('Example Azure Landing Zone'),1);self.assertIn('Shared path',paths);self.assertIn('stroke-dasharray="5 5"',html)
    def test_unknown_stays_unknown(self):
        b=copy.deepcopy(self.b);b['analysis']['delta']['roles']['status']='unknown';s=operator_summary(b,self.r);html=render_inventory(s);self.assertIn('Role assignments unknown',html);self.assertIn('comparison incomplete',html);self.assertIn('Collection incomplete',html)
    def test_resource_child_scope_nested_and_not_duplicated(self):
        b=copy.deepcopy(self.b);sub='/subscriptions/'+b['analysis']['subscription'];rg=sub+'/resourceGroups/sample';res=rg+'/providers/Microsoft.Compute/virtualMachines/example';d=b['analysis']['delta'];role=copy.deepcopy(d['roles']['retained'][0]);role.update(id=rg+'/providers/Microsoft.Authorization/roleAssignments/example',scope=rg);d['roles']['retained'].append(role);d['exemptions']['retained'].append({'id':res+'/providers/Microsoft.Authorization/policyExemptions/sample','name':'sample'});s=operator_summary(b,self.r);html=render_inventory(s);self.assertIn('class="tree-children"',html);self.assertEqual(html.count('data-layer-scope="'+norm(rg)+'"'),1);self.assertEqual(html.count('data-layer-scope="'+norm(res)+'"'),1)
    def test_presentation_leaves_plan_unchanged(self):
        s=operator_summary(self.b,self.r);md=markdown(s);self.assertIn('### Common ancestors',md);self.assertIn('### Source-only branch',md);self.assertNotIn('Current (P/R/E/I)',md);self.assertEqual(propose(self.b),self.r);self.assertEqual(rehearse(self.r,self.b)['status'],'DRY_RUN_COMPLETE')
