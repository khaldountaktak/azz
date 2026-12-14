# Azure subscription migration inventory V2.1

Read-only pre-migration assessment for exactly one existing Azure subscription, its current direct management group and an existing destination management group in the same tenant. No Azure resource changes are implemented.

## Run

Python 3.9+ and Azure CLI, authenticated using an approved read-only identity. Azure public cloud only. From the repository directory:

```bash
python3 main.py inventory \
  --source-management-group 'source-mg-id' \
  --subscription '<subscription-uuid>' \
  --target-management-group 'target-mg-id' \
  --expected-tenant '<tenant-uuid>' \
  --workers 4
```

`--management-group` is an alias for `--source-management-group`. IDs, not display names. `--summary-only` skips individual policy states. The target must already exist and be readable; the source must directly contain the subscription. Other subscriptions are not inventoried (source membership listing may contain their identifiers temporarily in memory). No direct read of the tenant root or ancestor traversal is required. Inherited assignments are queried at the subscription and target MG; results are permission-dependent. No subscription context is switched. Output defaults to ignored `snapshots/` with timestamped directories. `--output-dir` supports an approved location outside the repository. Do not put output inside another Git repository.

Open `reports/migration-impact.html` within the generated snapshot, and follow its link to the detailed V1-style report. `migration-impact.json` contains the projection. `scope-data/` retains raw queries, including broad descendant responses; aggregate inventory and projection filter to the selected subscription and relevant ancestors. Catalog reads may still retrieve hundreds of built-in rules in batches; only referenced rules are saved. `errors.json` and `metadata.json` record collection failures; exit code 2 means partial or failed collection; failed query categories have UNKNOWN deltas. A partial projection must not be used to approve migration.

## Interpretation

Lost, gained and retained compare resource IDs, not semantic equivalence. Subscription-level and descendant assignments are projected to remain; ancestor assignments are projected based on visible inherited assignments returned at each endpoint. No actual target compliance can be inferred before moving. Exemptions are compared by scope and references, not evaluated. Dependency findings flag lost custom policy definitions whose definition scopes are not observed at the target (verify ancestry separately), managed identities, role availability and exemptions referencing lost assignments. Role definition bodies, raw assignment parameters, exclusions, conditions and identities are retained for review. The analysis does not prescribe granting Owner or copying privileged access. A role assignment disappearing does not necessarily mean effective permissions are lost.

Limitations: permission-dependent discovery, eventual consistency, no PIM/group membership/deny assignment resolution, no effective policy version resolution, no resource-level policy applicability simulation, no Terraform state analysis, no cross-scope RBAC outside queried scopes, no automatic equivalence matching or post-move comparator. The inventory can contain sensitive identifiers and configurations. Validate against Azure and the authoritative IaC before changes. This tool is not migration approval.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

Tests use synthetic data only. No Azure connection is required. Never publish snapshots, logs, internal configuration, credentials or reports. Use only transfer channels approved by your employer. A public repo must contain generic source code only.
