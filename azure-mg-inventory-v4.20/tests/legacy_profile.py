"""Exercise the explicit opt-in V4.12 review-by-object compatibility mode.
V4.13 default behavior is covered independently in test_v413.py.
"""
from unittest.mock import patch
from src.profile import DEFAULT

def setUpModule():
    global _legacy
    _legacy=patch.dict(DEFAULT,{'recreate_lost_policy_assignments':False,'review_each_access_change':True,'discover_branch_children':False,'allow_explicit_policy_loss':True})
    _legacy.start()

def tearDownModule():
    _legacy.stop()
