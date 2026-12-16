import unittest
from src.planner import build_plan

class PlannerTests(unittest.TestCase):
    def base(self):
        return dict(subscription='pilot',source='old',target='new',delta={k:dict(status='observed-projection',lost=[],gained=[],retained=[]) for k in ('policies','roles','exemptions')},findings=[])
    def test_order_and_scope(self):
        p=build_plan(self.base(),[],[],[],[],[{}])
        self.assertEqual(p['status'],'REVIEW_REQUIRED')
        seen=set()
        for s in p['steps']:
            self.assertTrue(set(s['depends_on'])<=seen)
            self.assertEqual(s['scope'],'/subscriptions/pilot')
            seen.add(s['id'])
    def test_unknown_blocks(self):
        a=self.base();a['delta']['roles']['status']='unknown'
        self.assertEqual(build_plan(a,[],[],[],[],[{}])['status'],'BLOCKED')
    def test_missing_definition_blocks(self):
        a=self.base();a['delta']['policies']['lost']=[{'id':'a','policyDefinitionId':'missing'}]
        self.assertEqual(build_plan(a,[],[],[],[],[{}])['status'],'BLOCKED')
    def test_partial_blocks(self):
        self.assertEqual(build_plan(self.base(),[{}],[],[],[],[{}])['status'],'BLOCKED')
    def test_observed_only_blocks(self):
        a=self.base();a['observed_only']=True
        self.assertEqual(build_plan(a,[],[],[],[],[{}])['status'],'BLOCKED')
