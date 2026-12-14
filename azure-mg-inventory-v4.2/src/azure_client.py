import json
from .diagnostics import AzureError
import os
import subprocess
import time
from urllib.parse import urlsplit


class AzureClient:
    def run(self, args):
        env = dict(os.environ, AZURE_EXTENSION_USE_DYNAMIC_INSTALL='no')
        command = ['az', *args, '--output', 'json', '--only-show-errors']
        history = []
        for attempt in range(3):
            start = time.monotonic()
            try:
                result = subprocess.run(command, capture_output=True, text=True, timeout=300, env=env)
            except (OSError, subprocess.TimeoutExpired) as exc:
                raise AzureError(str(exc), command=command, attempt=attempt+1, elapsed_seconds=round(time.monotonic()-start,3), stdout=str(getattr(exc,'stdout','') or ''), stderr=str(getattr(exc,'stderr','') or ''), previous_attempts=history) from exc
            details = dict(command=command, attempt=attempt+1, elapsed_seconds=round(time.monotonic()-start,3), returncode=result.returncode, stdout=result.stdout, stderr=result.stderr, previous_attempts=list(history))
            if result.returncode == 0:
                try: return json.loads(result.stdout)
                except ValueError as exc: raise AzureError('Invalid JSON response', **details) from exc
            if attempt < 2 and any(x in result.stderr.lower() for x in ('429','throttl','too many requests','503')):
                history.append({k:v for k,v in details.items() if k != 'previous_attempts'})
                time.sleep(2 ** attempt)
                continue
            raise AzureError(result.stderr.strip() or 'Azure CLI failed', **details)

    def get_account(self):
        return self.run(['account', 'show'])

    def hierarchy(self, mg):
        return self.run(['account', 'management-group', 'show', '--name', mg, '--expand', '--recurse', '--no-register'])

    def rest(self, url):
        u = urlsplit(url)
        if u.scheme != 'https' or u.netloc != 'management.azure.com' or u.fragment:
            raise ValueError('Unexpected ARM URL')
        return self.run(['rest', '--method', 'get', '--url', url])

    def get(self, rid, version='2023-04-01'):
        if not rid.startswith('/') or any(c in rid for c in '?#\\'):
            raise ValueError('Invalid ARM ID')
        return self.rest('https://management.azure.com' + rid + '?api-version=' + version)

    def catalog(self, kind):
        if kind not in ('policyDefinitions', 'policySetDefinitions'):
            raise ValueError('Invalid catalog kind')
        url = 'https://management.azure.com/providers/Microsoft.Authorization/' + kind + '?api-version=2023-04-01'
        rows, seen = [], set()
        while url:
            if url in seen:
                raise RuntimeError('Repeated pagination URL')
            seen.add(url)
            page = self.rest(url)
            rows.extend(page['value'])
            url = page.get('nextLink')
        return rows

    def policies(self, scope, descendants=False):
        return self.run(['policy', 'assignment', 'list', '--scope', scope, '--disable-scope-strict-match', 'true', '--filter', 'atScopeAndBelow()' if descendants else 'atScope()'])

    def exemptions(self, scope, descendants=False):
        return self.run(['policy', 'exemption', 'list', '--scope', scope, '--disable-scope-strict-match', 'true', '--filter', 'atScopeAndBelow()' if descendants else 'atScope()'])

    def roles(self, scope, descendants=False):
        args = ['role', 'assignment', 'list', '--fill-principal-name', 'false', '--include-inherited']
        if descendants:
            args += ['--subscription', scope.split('/')[2], '--all']
        else:
            args += ['--scope', scope]
        return self.run(args)

    def role_definition(self, role_id, scope):
        rows = self.run(['role', 'definition', 'list', '--name', role_id.rsplit('/', 1)[-1], '--scope', scope])
        if len(rows) != 1:
            raise RuntimeError('Expected exactly one role definition')
        return rows[0]

    def custom_definitions(self, scope, kind):
        args = ['policy', kind, 'list', '--filter', "policyType eq 'Custom'"]
        if scope.lower().startswith('/subscriptions/'):
            args += ['--subscription', scope.split('/')[2]]
        else:
            args += ['--management-group', scope.rsplit('/', 1)[-1]]
        return self.run(args)

    def group(self, mg, expand=False):
        args=['account','management-group','show','--name',mg,'--no-register']
        if expand: args.append('--expand')
        return self.run(args)
