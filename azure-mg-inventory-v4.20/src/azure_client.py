import json
from .diagnostics import AzureError
import os
import subprocess
import time
from urllib.parse import urlsplit


class AzureClient:
    audit_callback = None

    def _audit(self, args, status, start, attempt, **extra):
        if self.audit_callback:
            # Keep only command category and status; no arguments or raw payloads.
            known={'account','management-group','show','rest','policy','assignment','list','exemption','role','definition','state','summarize','resource','set-definition'}
            label='az '+' '.join(str(x) for x in args[:3] if x in known)
            self.audit_callback(label=label,status=status,elapsed=time.monotonic()-start,attempt=attempt,**extra)

    def run(self, args):
        env = dict(os.environ, AZURE_EXTENSION_USE_DYNAMIC_INSTALL='no')
        command = ['az', *args, '--output', 'json', '--only-show-errors']
        history = []
        for attempt in range(3):
            start = time.monotonic()
            try:
                result = subprocess.run(command, capture_output=True, text=True, timeout=300, env=env)
            except (OSError, subprocess.TimeoutExpired) as exc:
                self._audit(args,'ERROR',start,attempt+1,exception=type(exc).__name__)
                raise AzureError(str(exc), command=command, attempt=attempt+1, elapsed_seconds=round(time.monotonic()-start,3), stdout=str(getattr(exc,'stdout','') or ''), stderr=str(getattr(exc,'stderr','') or ''), previous_attempts=history) from exc
            details = dict(command=command, attempt=attempt+1, elapsed_seconds=round(time.monotonic()-start,3), returncode=result.returncode, stdout=result.stdout, stderr=result.stderr, previous_attempts=list(history))
            if result.returncode == 0:
                try: value=json.loads(result.stdout)
                except ValueError as exc:
                    self._audit(args,'INVALID_JSON',start,attempt+1,returncode=result.returncode)
                    raise AzureError('Invalid JSON response', **details) from exc
                self._audit(args,'OK',start,attempt+1,returncode=result.returncode)
                return value
            if attempt < 2 and any(x in result.stderr.lower() for x in ('429','throttl','too many requests','503','502 bad gateway','502 badgateway','504 gateway','tunnel connection failed')):
                self._audit(args,'RETRY',start,attempt+1,returncode=result.returncode,backoff_seconds=2 ** attempt)
                history.append({k:v for k,v in details.items() if k != 'previous_attempts'})
                time.sleep(2 ** attempt)
                continue
            self._audit(args,'ERROR',start,attempt+1,returncode=result.returncode)
            raise AzureError(result.stderr.strip() or 'Azure CLI failed', **details)

    def get_account(self):
        return self.run(['account', 'show'])

    def tenant_hierarchy(self, tenant):
        """Assemble all pages before linking children. Parents may arrive last."""
        root='/providers/Microsoft.Management/managementGroups/'+tenant
        url='https://management.azure.com'+root+'/descendants?api-version=2020-05-01'
        try:
            rows=self._pages(url)
        except AzureError:
            return self.hierarchy(tenant)
        tree={'id':root,'tenantId':tenant,'name':tenant,'children':[]}
        index={root.lower():tree}
        links=[]
        for item in rows:
            rid=item['id'].rstrip('/')
            key=rid.lower()
            props=item.get('properties') or {}
            parent=((props.get('parent') or {}).get('id') or '').rstrip('/').lower()
            if key in index or not key or key==parent:
                raise ValueError('Duplicate or self-referencing descendant')
            node={'id':rid,'name':item.get('name') or rid.rsplit('/',1)[-1],
                  'displayName':props.get('displayName'),'children':[],
                  'tenantId':props.get('tenantId') or item.get('tenantId')}
            index[key]=node
            links.append((parent,node))
        # A filtered response can omit parents. Try a recursive tree instead
        # of inventing edges or silently treating detached nodes as roots.
        if not rows or any(parent not in index for parent,_ in links):
            return self.hierarchy(tenant)
        for parent,node in links:
            index[parent]['children'].append(node)
        pending=[tree]
        seen=0
        while pending:
            node=pending.pop()
            seen+=1
            pending.extend(node['children'])
        if seen!=len(index):
            raise ValueError('Disconnected cycle in tenant hierarchy')
        return tree

    def hierarchy(self, mg):
        return self.run(['account', 'management-group', 'show', '--name', mg, '--expand', '--recurse', '--no-register'])

    def rest(self, url):
        u = urlsplit(url)
        if u.scheme != 'https' or u.netloc != 'management.azure.com' or u.fragment:
            raise ValueError('Unexpected ARM URL')
        return self.run(['rest', '--method', 'get', '--url', url])

    @staticmethod
    def _api_unavailable(exc):
        # Do not turn authorization errors, throttling or network failures into
        # implicit success via a different endpoint.
        msg=str(exc).lower()
        return any(x in msg for x in ('invalidapiversionparameter','unsupportedapiversion','noregisteredproviderfound','invalid api version','api version is not supported','unsupported api version'))

    def _pages(self,url):
        seen=set();rows=[]
        while url:
            if url in seen:raise ValueError('Repeated pagination URL')
            seen.add(url);page=self.rest(url)
            if not isinstance(page.get('value'),list):raise ValueError('Invalid ARM list')
            rows.extend(page['value']);url=page.get('nextLink')
        return rows

    def get(self, rid, version='2023-04-01'):
        if not rid.startswith('/') or any(c in rid for c in '?#\\'):
            raise ValueError('Invalid ARM ID')
        if version=='2023-04-01' and any(x in rid.lower() for x in ('/policydefinitions/','/policysetdefinitions/')):
            try:return self.rest('https://management.azure.com'+rid+'?api-version=2025-11-01')
            except AzureError as exc:
                if not self._api_unavailable(exc):raise
        return self.rest('https://management.azure.com' + rid + '?api-version=' + version)

    def definition_versions(self, rid):
        url='https://management.azure.com'+rid+'/versions?api-version=2025-11-01'
        if '/policysetdefinitions/' in rid.lower():url+='&$expand=EffectiveDefinitionVersion,LatestDefinitionVersion'
        return self._pages(url)

    def definition_version(self, rid, version):
        from .providers.versions import VERSION,analysis_version_value
        if not isinstance(version,str) or not VERSION.fullmatch(version):raise ValueError('Invalid policy version')
        if not rid.startswith('/') or any(c in rid for c in '?#\\'):raise ValueError('Invalid ARM ID')
        url='https://management.azure.com'+rid+'/versions/'+version+'?api-version=2025-11-01'
        if '/policysetdefinitions/' in rid.lower():url+='&$expand=EffectiveDefinitionVersion,LatestDefinitionVersion'
        if not version.endswith('-preview') or not rid.lower().startswith('/providers/microsoft.authorization/'):return self.rest(url)
        # The documented version path is numeric; the response must still
        # explicitly prove the preview channel. Try the historical suffix path
        # if the numeric route is missing or returns a different channel.
        numeric=url.replace('/versions/'+version+'?', '/versions/'+version.removesuffix('-preview')+'?',1)
        try:
            row=self.rest(numeric)
            if analysis_version_value(row)==version:return row
            reason='Numeric route returned '+str(analysis_version_value(row))
        except AzureError as exc:
            if not any(x in str(exc).lower() for x in ('404','notfound','not found','invalidversion','invalid version')):raise
            reason=str(exc)
        try:return self.rest(url)
        except AzureError as exc:raise ValueError(reason+'; explicit preview route: '+str(exc)) from exc

    def definition_with_effective_members(self,rid):
        if not rid.lower().startswith('/providers/microsoft.authorization/policysetdefinitions/') or any(c in rid for c in '?#\\'):
            raise ValueError('Expected built-in initiative ID')
        return self.rest('https://management.azure.com'+rid+'?api-version=2025-11-01&$expand=EffectiveDefinitionVersion,LatestDefinitionVersion')

    def catalog(self, kind):
        if kind not in ('policyDefinitions', 'policySetDefinitions'):
            raise ValueError('Invalid catalog kind')
        url='https://management.azure.com/providers/Microsoft.Authorization/'+kind+'?api-version='
        try:return self._pages(url+'2025-11-01')
        except AzureError as exc:
            if not self._api_unavailable(exc):raise
            return self._pages(url+'2023-04-01')

    def policies(self, scope, descendants=False):
        if not scope.startswith('/') or any(c in scope for c in '?#\\'):raise ValueError('Invalid policy assignment scope')
        # REST list includes requested effective-version fields. Unfiltered
        # subscription reads include descendants; focused collection filters
        # these to the pilot. atScope() includes ancestors but no descendants.
        url='https://management.azure.com'+scope.rstrip('/')+'/providers/Microsoft.Authorization/policyAssignments?api-version=2025-11-01&$expand=EffectiveDefinitionVersion,LatestDefinitionVersion'
        if not descendants:url+='&$filter=atScope()'
        try:return self._pages(url)
        except AzureError as exc:
            if not self._api_unavailable(exc):raise
            return self.run(['policy', 'assignment', 'list', '--scope', scope, '--disable-scope-strict-match', 'true', '--filter', 'atScopeAndBelow()' if descendants else 'atScope()'])

    def exemptions(self, scope, descendants=False):
        return self.run(['policy', 'exemption', 'list', '--scope', scope, '--disable-scope-strict-match', 'true', '--filter', 'atScopeAndBelow()' if descendants else 'atScope()'])

    def identity_groups(self, principal):
        # Graph expands nested memberships. No directory writes or name lookups.
        import uuid
        path='/v1.0/servicePrincipals/'+str(uuid.UUID(principal))+'/transitiveMemberOf'
        url='https://graph.microsoft.com'+path+'?$select=id'
        groups=set()
        seen=set()
        while url:
            parts=urlsplit(url)
            if (parts.scheme!='https' or parts.netloc!='graph.microsoft.com' or
                    parts.path.lower()!=path.lower() or parts.fragment or url in seen):
                raise ValueError('Unexpected group membership continuation')
            seen.add(url)
            page=self.run(['rest','--method','get','--url',url])
            if not isinstance(page.get('value'),list):raise ValueError('Incomplete group membership')
            for item in page['value']:
                kind=item.get('@odata.type')
                if kind=='#microsoft.graph.group':groups.add(str(uuid.UUID(item['id'])))
                elif kind!='#microsoft.graph.directoryRole':raise ValueError('Unknown membership type')
            url=page.get('@odata.nextLink')
        return sorted(groups)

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

    def cleanup_catalog(self, scope):
        from .cleanup import catalog
        return catalog(self,scope)

    def group(self, mg, expand=False):
        args=['account','management-group','show','--name',mg,'--no-register']
        if expand: args.append('--expand')
        return self.run(args)

    def management_group_path(self, mg):
        from .request import group_id
        return self.rest("https://management.azure.com/providers/Microsoft.Management/managementGroups/"+group_id(mg)+"?api-version=2020-05-01&$expand=path")

    def resources(self, subscription):
        return self.run(['resource','list','--subscription',subscription,'--query','[].{id:id,type:type,location:location}'])
