# Azure Management Group Inventory V1

Generic read-only proof of concept for Azure public cloud. Python 3.9+ and authenticated Azure CLI; no third-party packages. Use an approved repository and read-only identity. Never change CLI login/context during collection. No tenant names, IDs or credentials are bundled.

```sh
python3 main.py inventory --management-group '<MG_ID>' --expected-tenant '<TENANT_GUID>' --workers 4
python3 -m unittest discover -s tests -v
```

Use `--summary-only` to omit detailed policy evaluation records, or `--workers 1` for sequential requests. Default outputs are in ignored `snapshots/` folders. Use only approved local storage; avoid custom output paths inside tracked directories. Check `git status --short --ignored` before pushing. Do not publish snapshots, logs or reports. No Azure write operations, scan triggers or remediations are implemented. Policy Insights read queries may internally use POST.

## Collection

- Recursive hierarchy and scoped subscription inventory; per-scope policy assignments, exemptions and RBAC, including descendant queries at subscription level.
- Paginated built-in policy and initiative catalogs loaded once per run. Only referenced built-ins are saved. Custom lists and individual fallback requests resolve referenced definitions recursively; case-insensitive ID deduplication. No persistent cross-tenant cache.
- Referenced role definitions, policy assignment identities and observed associated RBAC; raw objects preserved.
- Compliance summaries and optional individual evaluation states.
- Offline HTML report and Markdown dependency notes. No external scripts or network requests from report.
- Errors are recorded; exit 2 indicates partial collection. A collected status means requested operations completed, not proof of exhaustive visibility. A process interrupted before finalization may lack metadata.

## Limitations

Azure CLI/API behavior and permissions must be validated in LAB. Catalog entries are current definition bodies, not necessarily pinned effective versions; version references remain in raw assignments. Custom list filters and scope visibility vary; inspect errors. IAM includes policy identities and referenced roles, not all tenant identities/roles, group membership, PIM, deny assignments or effective permissions. User-assigned identities without principal IDs are not independently resolved. No migration execution, diff engine or Terraform reconciliation yet. Report is an inventory aid, not a change approval. Do not run with a privileged identity merely to bypass collection errors.

References: https://learn.microsoft.com/en-us/cli/azure/policy/assignment ; https://learn.microsoft.com/en-us/cli/azure/policy/exemption ; https://learn.microsoft.com/en-us/cli/azure/role/assignment
