import unittest
from src.conflicts import assess, expand
from src.review import enhance, render_graph, render_screen
from src.planner import build_plan


def definition(id='d', effect='deny', condition=None, details=None):
    return {'id':id,'properties':{'mode':'Indexed','parameters':{'regions':{'defaultValue':['a']}},'policyRule':{'if':condition or {'field':'location','notIn':"[parameters('regions')]"},'then':{'effect':effect,'details':details}}}}

def assignment(id, values, did='d', scope='/subscriptions/pilot', **kw):
    return dict(id=id,scope=scope,policyDefinitionId=did,parameters={'regions':{'value':values}},**kw)

def analysis(retained=(),lost=(),gained=()):
    return dict(subscription='pilot',source='old',target='new',findings=[],delta={k:dict(status='observed-projection',retained=list(retained) if k=='policies' else [],lost=list(lost) if k=='policies' else [],gained=list(gained) if k=='policies' else []) for k in ('policies','roles','exemptions')})

class ConflictTests(unittest.TestCase):
    def test_incoming_deny(self):
        x=assess(analysis([assignment('a',['francecentral'])],[],[assignment('b',['westeurope'])]),[definition()]); self.assertEqual(len(x['findings']),1); self.assertEqual(x['findings'][0]['stage'],'PROJECTED_NEW')
    def test_overlap_only(self):
        x=assess(analysis([], [assignment('a',['a'])],[assignment('b',['b'])]),[definition()]); self.assertEqual([f['stage'] for f in x['findings']],['HYPOTHETICAL_OVERLAP'])
    def test_intersection(self):
        x=assess(analysis([assignment('a',['a','b'])],[],[assignment('b',['b'])]),[definition()]); self.assertFalse(x['findings'])
    def test_non_enforced(self):
        x=assess(analysis([assignment('a',['a'],enforcementMode='DoNotEnforce')],[],[assignment('b',['b'])]),[definition()]); self.assertFalse(x['findings'])
    def test_disjoint_resource_groups(self):
        x=assess(analysis([assignment('a',['a'],scope='/subscriptions/pilot/resourceGroups/a')],[],[assignment('b',['b'],scope='/subscriptions/pilot/resourceGroups/b')]),[definition()]); self.assertFalse(x['findings'])
    def test_modify(self):
        a=definition('a','modify',details={'operations':[{'field':"tags['env']",'operation':'addOrReplace','value':'prod'}]}); b=definition('b','modify',details={'operations':[{'field':"tags['env']",'operation':'addOrReplace','value':'test'}]}); x=assess(analysis([assignment('aa',[],did='a')],[],[assignment('bb',[],did='b')]),[a,b]); self.assertEqual(x['findings'][0]['category'],'CONTRADICTORY_WRITE')
    def test_initiative_parameters(self):
        i={'id':'i','properties':{'parameters':{'regions':{'defaultValue':['x']}},'policyDefinitions':[{'policyDefinitionId':'d','policyDefinitionReferenceId':'member','parameters':{'regions':{'value':"[parameters('regions')]"}}}]}}; rules,unknown=expand([assignment('a',['b'],'i')],[i,definition()]); self.assertFalse(unknown); self.assertEqual(rules[0]['parameters']['regions'],['b'])
    def test_unknown_override(self):
        rules,unknown=expand([assignment('a',['a'],overrides=[{}])],[definition()]); self.assertFalse(rules); self.assertTrue(unknown)
    def test_equivalence_candidate(self):
        x=assess(analysis([], [assignment('a',['a'])],[assignment('b',['a'])]),[definition()]); self.assertEqual(x['equivalence'][0]['status'],'REVIEW_CANDIDATE')
    def test_plan_conflict_gate(self):
        a=analysis([assignment('a',['a'])],[],[assignment('b',['b'])]); defs=[definition()]; p=enhance(build_plan(a,[],defs,[],[],[{}]),a,defs,[{}]); self.assertEqual(p['status'],'BLOCKED'); seen=set()
        for s in p['steps']:
            self.assertTrue(set(s['depends_on'])<=seen); seen.add(s['id'])
        self.assertIn('Resolve potential policy conflict',render_graph(p)); self.assertIn('DISJOINT_DENY',render_screen(p['policy_screening']))
