import hashlib
import json
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from .report import render
from .diagnostics import diagnostic, emit


def prop(obj, key, default=None):
    return obj.get(key, obj.get('properties', {}).get(key, default))


def filename(rid):
    return re.sub(r'[^a-zA-Z0-9_.-]', '_', rid.rsplit('/', 1)[-1])[:90] + '-' + hashlib.sha256(rid.lower().encode()).hexdigest()[:16] + '.json'


def walk(node):
    yield node
    for child in node.get('children') or []:
        yield from walk(child)


class Inventory:
    def __init__(self, client, output, workers=4, detailed=True):
        self.client, self.output = client, Path(output)
        self.output.mkdir(mode=0o700, parents=True, exist_ok=False)
        self.workers, self.detailed = workers, detailed
        self.errors, self.warnings = [], []
        self.assignments, self.roles, self.exemptions, self.definitions, self.role_defs = {}, {}, {}, {}, {}
        self.nodes, self.compliance = [], []
        self.calls = 0

    def save(self, path, data):
        p = self.output / path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding='utf-8')

    def collect(self, label, fn, *args):
        try:
            return fn(*args)
        except Exception as e:
            record = diagnostic(label, e, args)
            self.errors.append(record)
            emit(record)
            return None

    def batch(self, tasks):
        def execute(task):
            label, fn, args = task
            try:
                return label, fn(*args), None
            except Exception as e:
                return label, None, diagnostic(label, e, args)
        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            for i, (label, value, error) in enumerate(pool.map(execute, tasks), 1):
                if error is not None:
                    self.errors.append(error)
                    emit(error)
                print(f'[{i}/{len(tasks)}] {"ERROR" if error is not None else "OK"} {label}', flush=True)
                yield label, value

    def add(self, store, rows):
        for row in rows or []:
            if row.get('id'):
                store[row['id'].lower()] = row
            else:
                self.errors.append({'operation': 'index', 'error': 'Object missing resource ID'})

    def run(self, mg, tenant):
        try:
            account = self.client.get_account()
            if account['tenantId'].lower() != tenant.lower():
                raise ValueError('Unexpected tenant')
            hierarchy = self.client.hierarchy(mg)
            self.save('hierarchy.json', hierarchy)
            self.nodes = list(walk(hierarchy))
            self.save('subscriptions.json', [n for n in self.nodes if n['id'].lower().startswith('/subscriptions/')])
            for node in self.nodes:
                scope = node['id']
                sub = scope.lower().startswith('/subscriptions/')
                prefix = ('subscriptions/' if sub else 'management-groups/') + filename(scope)[:-5]
                tasks = [('policies', self.client.policies, (scope,)), ('roles', self.client.roles, (scope,)), ('exemptions', self.client.exemptions, (scope,)), ('custom-definitions', self.client.custom_definitions, (scope, 'definition')), ('custom-initiatives', self.client.custom_definitions, (scope, 'set-definition'))]
                if sub:
                    sid = scope.split('/')[2]
                    tasks += [('policies-descendants', self.client.policies, (scope, True)), ('roles-descendants', self.client.roles, (scope, True)), ('exemptions-descendants', self.client.exemptions, (scope, True)), ('compliance', self.client.run, (['policy', 'state', 'summarize', '--subscription', sid],))]
                    if self.detailed:
                        tasks += [('policy-states', self.client.run, (['policy', 'state', 'list', '--subscription', sid],))]
                print('Scope:', node.get('displayName', node['name']), flush=True)
                for label, rows in self.batch(tasks):
                    if rows is None:
                        continue
                    self.save(prefix + '/' + label + '.json', rows)
                    if label.startswith('policies'): self.add(self.assignments, rows)
                    elif label.startswith('roles'): self.add(self.roles, rows)
                    elif label.startswith('exemptions'): self.add(self.exemptions, rows)
                    elif label.startswith('custom-'): self.add(self.definitions, rows)
                    elif label == 'compliance': self.compliance.append({'subscription': node.get('displayName', sid), **rows.get('results', {})})
            self.resolve_definitions()
            self.resolve_roles()
        except Exception as e:
            record = diagnostic('inventory', e)
            self.errors.append(record)
            emit(record)
        finally:
            self.finish(mg, tenant)

    def resolve_definitions(self):
        wanted = {prop(a, 'policyDefinitionId') for a in self.assignments.values()} - {None}
        # Grouped, per-run cache; only referenced built-ins are persisted.
        catalog = {}
        for kind in ('policyDefinitions', 'policySetDefinitions'):
            rows = self.collect('catalog:' + kind, self.client.catalog, kind)
            if rows is not None:
                catalog.update({d['id'].lower(): d for d in rows})
        pending = set(wanted) | {d['id'] for d in self.definitions.values()}
        visited = set()
        while pending:
            current = sorted({rid.lower(): rid for rid in pending if rid.lower() not in visited}.values())
            pending.clear()
            tasks = []
            for rid in current:
                key = rid.lower()
                visited.add(key)
                if key in catalog:
                    self.definitions[key] = catalog[key]
                else:
                    # Retrieve canonical REST shape, including for custom catalog entries.
                    tasks.append((rid, self.client.get, (rid,)))
            for rid, row in self.batch(tasks):
                if row is not None:
                    self.definitions[rid.lower()] = row
            for rid in current:
                obj = self.definitions.get(rid.lower(), {})
                for ref in prop(obj, 'policyDefinitions', []) or []:
                    if ref.get('policyDefinitionId'):
                        pending.add(ref['policyDefinitionId'])
        for rid, row in self.definitions.items():
            category = 'initiatives' if '/policysetdefinitions/' in rid else 'custom' if prop(row, 'policyType') == 'Custom' else 'builtin' if prop(row, 'policyType') == 'BuiltIn' else 'other'
            self.save('policies/' + category + '/' + filename(rid), row)
        self.warnings.append('Definition bodies are current catalog versions, not guaranteed effective pinned versions. Raw assignment and initiative version references are retained.')

    def resolve_roles(self):
        refs = {}
        for r in self.roles.values():
            rid, scope = prop(r, 'roleDefinitionId'), prop(r, 'scope')
            if rid and scope:
                refs.setdefault(rid.rsplit('/', 1)[-1].lower(), (rid, scope))
        for d in self.definitions.values():
            scope = d['id'].split('/providers/Microsoft.Authorization/')[0] or self.nodes[0]['id']
            details = (prop(d, 'policyRule', {}) or {}).get('then', {}).get('details') or {}
            for rid in (details.get('roleDefinitionIds', []) if isinstance(details, dict) else []):
                refs.setdefault(rid.rsplit('/', 1)[-1].lower(), (rid, scope))
        for key, row in self.batch([(key, self.client.role_definition, args) for key, args in sorted(refs.items())]):
            if row is not None:
                self.role_defs[key] = row
                self.save('iam/role-definitions/' + filename(key), row)

    def finish(self, mg, tenant):
        identities = []
        for a in self.assignments.values():
            identity = a.get('identity') or {}
            if not identity: continue
            principals = [identity.get('principalId')] + [v.get('principalId') for v in (identity.get('userAssignedIdentities') or {}).values() if v]
            principals = {p.lower() for p in principals if p}
            roles = [r for r in self.roles.values() if (prop(r, 'principalId') or '').lower() in principals]
            identities.append({'assignmentId': a['id'], 'identity': identity, 'observedRoleAssignments': roles})
        for name, data in [('policies/assignments.json', list(self.assignments.values())), ('policies/exemptions.json', list(self.exemptions.values())), ('iam/role-assignments.json', list(self.roles.values())), ('iam/managed-identities.json', identities), ('errors.json', self.errors)]:
            self.save(name, data)
        self.save('metadata.json', {'schema_version': 1, 'tenant_id': tenant, 'root_management_group': mg, 'timestamp': datetime.now(timezone.utc).isoformat(), 'status': 'partial' if self.errors else 'collected', 'error_count': len(self.errors), 'warnings': self.warnings, 'detailed_states': self.detailed})
        render(self, identities)
