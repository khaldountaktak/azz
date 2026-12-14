"""Lightweight hierarchy and offline linked explorer; no additional Azure writes."""
import json
from pathlib import Path
from html import escape


def key(v):
    return (v or '').rstrip('/').lower()


def flatten(tree):
    nodes = []
    seen = set()
    def visit(n, parent=None):
        rid = n['id']; k = key(rid)
        if not k or k in seen: raise ValueError('Duplicate or empty topology node ID')
        seen.add(k)
        nodes.append({'id':rid,'parent':parent,'name':n.get('displayName') or n.get('name') or rid,'type':'subscription' if k.startswith('/subscriptions/') else 'management-group'})
        for child in n.get('children') or []: visit(child,rid)
    visit(tree)
    return nodes


def payload(inv, identities):
    a = getattr(inv,'analysis',None) or {}
    return dict(nodes=getattr(inv,'topology',None), source=getattr(inv,'source',''),target=getattr(inv,'target',''),subscription=getattr(inv,'sid',''), delta=a.get('delta',{}), findings=a.get('findings',[]), policies=list(inv.assignments.values()), roles=list(inv.roles.values()), exemptions=list(inv.exemptions.values()), definitions=list(inv.definitions.values()), roleDefinitions=list(inv.role_defs.values()), identities=identities, compliance=inv.compliance, observed=a.get('observed_only',False))


def explorer(data, comparison=False):
    # Escape script delimiters even if user-controlled ARM display names contain HTML.
    encoded=json.dumps(data,ensure_ascii=True).replace('<','\\u003c').replace('>','\\u003e').replace('&','\\u0026')
    template=Path(__file__).with_name('explorer.html').read_text(encoding='utf-8')
    return template.replace('__EXPLORER_DATA__',encoded)
