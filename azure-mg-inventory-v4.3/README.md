# Azure subscription migration — V4.3

A generic, preservation-first, Terraform-inspired planning tool for moving one subscription between two existing Azure Management Groups in the same tenant. Python 3.9+ and Azure CLI; no third-party Python packages.

**Read-only release.** `plan` queries Azure and saves proposed operations. `apply --dry-run` rebuilds and checks the exact saved plan, then displays its ordered operation previews; it never sends write requests. There is deliberately no write-enabled executor. Actual migration will require a separately implemented and tested executor, approved change, current write identity and live preflight. A clean static plan is not proof of safe execution.

## Quick start

Use an approved internal repository or transfer channel. Authenticate to the intended Azure tenant with the authorized read identity. Run `az account show --query tenantId -o tsv` and confirm the tenant yourself. Obtain actual management group IDs (not display names):

```sh
az account management-group show --name "$PARENT_MG" --expand --no-register --query 'children[].{Name:displayName,ID:name}' -o table
```

Set `TOPOLOGY_ROOT`, `SOURCE_MG`, `TARGET_MG`, `SUB_ID` and `TENANT_ID` in your local shell to verified values. Do not put organizational data or credentials in the repository. The topology root must cover the source, destination and pilot.

```sh
python3 main.py plan \
  --topology-root "$TOPOLOGY_ROOT" \
  --source-management-group "$SOURCE_MG" \
  --subscription "$SUB_ID" \
  --target-management-group "$TARGET_MG" \
  --expected-tenant "$TENANT_ID" \
  --workers 4
```

The terminal prints the exact snapshot and report paths. Inspect the saved plan and open `reports/report.html` in the snapshot. On macOS, use `open` with the printed path. Never select a snapshot from another migration just because it is newest.

```sh
# Set SNAPSHOT to the exact directory printed above.
python3 main.py apply --plan "$SNAPSHOT/saved-plan.json" --dry-run
```

The rehearsal returns a nonzero exit code for a blocked, edited, stale or mismatching plan. It does not run Azure operations, perform live permission checks or test ARM acceptance. For an additional observed drift check, collect a new snapshot with the same plan inputs and supply its exact path:

```sh
python3 main.py apply --plan "$SNAPSHOT/saved-plan.json" --dry-run \
  --fresh-snapshot "$FRESH"
```

The baseline must be no more than 24 hours old; optional fresh snapshot must be no more than one hour old and match the observed governance signature (including topology). This is an offline comparison, not a live check. An original plan can also be regenerated offline with `python3 main.py plan --snapshot "$SNAPSHOT"`; this regenerates its report and replaces the previous saved plan. Use a new snapshot for a new approved change.

## Default planning logic

- KEEP exact visible assignments that remain applicable via common ancestors or at pilot/descendant scopes.
- REUSE only strong configuration matches that cover the pilot, without observed exemption or identity mismatches. Policy reuse is restricted to stateless supported effects and matching definition IDs/raw settings; no proof of semantic equivalence or effective version is implied.
- RECREATE missing policy assignments and custom policy definitions/initiatives at the pilot subscription where the compiler supports them. Preserve relevant exclusions and parameters; skip a lost policy explicitly excluding the entire pilot when no identity/exemption dependency needs preservation. Never edit shared source or destination MG governance.
- Preserve missing ordinary RBAC grants at pilot scope (or their original narrower descendant scope). Reuse exact principal/role/condition matches. Clone supported nonprivileged source-only custom role definitions with subscription-only assignable scope; do not broaden privilege or automatically grant privileged/wildcard roles.
- A recreated SystemAssigned policy identity receives a new principal at future execution time. Plan grants based on observed current grants, not blindly on declared `roleDefinitionIds`. Preserve narrower grant scopes. Do not trigger remediation. User-assigned/mixed identities and unsupported dependencies remain blockers.
- Remap supported lost exemptions to the corresponding replacement or retained assignment. Retained exemptions that would reference a lost assignment require manual preparation and fresh inventory.
- INHERIT incoming target governance. Normal additions are described in the plan; incoming privileged grants not present in the baseline are exceptions requiring investigation.
- Check the exact proposed preparation and destination configurations for conflicting Deny allowed lists and contradictory Modify/Append writes. Simple matching `allOf` guards and scope exclusions are included. Existing unchanged conflict candidates are informational; newly introduced candidates block. This is static screening, not actual Azure policy evaluation. Complex expressions and missing definitions may block even when no conflict has been demonstrated.
- Never infer that a failed query means there is no policy or role. Missing evidence and unresolvable dependencies prevent a clean plan.

## Reports and artifacts

The default prospective `plan` and `inventory` workflows produce one standalone, offline HTML report with four tabs:

1. **Plan**: Terraform-style summary (keep/reuse/recreate/remap/inherit), graphical phases, exact request previews, prerequisites and compensation previews.
2. **Topology**: current and raw projected hierarchy/inheritance; planned replacement operations are in Plan. Other branches are topology-only.
3. **Issues & preflight**: blockers, exact conflict candidates, existing conflict evidence, operational cautions and one final change-level checklist. No per-object approvals.
4. **Evidence**: expandable technical inventory, metadata, diagnostics, baseline, expected state and recovery notes.

`saved-plan.json` contains a deterministic fingerprint, the baseline signature, proposed ARM request bodies and dependencies, expected IDs, blockers, and unverified global preflight requirements. It is an unsigned local plan, not authorization or executable code. Rehearsal reconstructs it from the baseline and compares its contents. No automatic proposal is marked as a human approval.

`READY_FOR_DRY_RUN` means the implemented checks did not block the proposal. `BLOCKED` means investigate the Issues tab; partial request previews may still be present, but must not be executed. `DRY_RUN_COMPLETE` means only that the offline rehearsal succeeded. There is no `READY_TO_EXECUTE` status in V4.3.

Raw inventory, JSON and reports are private local artifacts under `snapshots/` by default, excluded from Git. Outputs include potentially sensitive names, IDs, policies, identities and diagnostics. Do not publish or upload real snapshots or reports to public repositories. Use a controlled company location and approved sharing process. The archive contains only generic source and synthetic tests.

## Compatibility

- `inventory` is a prospective-plan alias when not using `--observed-only`. `plan` explicitly requires topology and detailed compliance collection.
- `inventory --observed-only` with source and target equal captures AFTER state using the legacy technical inventory report.
- `compare --before PATH --after PATH` retains V3 offline snapshot comparison.
- Legacy V4.2 per-object review is available through `review-plan --snapshot PATH`, with the legacy `compile`, `approve`, `preflight` commands. They are read-only and not needed in the new default workflow.

## Required before a real apply

One authorized change-level approval of the complete plan, including incoming restrictions and access, verified policy versions and applicability, actual resource deployment tests, complete visibility of PIM/deny assignments/group access, quotas and reservations, Terraform/GitOps coordination, least-privilege execution rights and a tested write executor. Actual execution will require live tenant/parent, resource existence, permission, plan freshness and drift validation; dependency-aware writes, response-based principal binding, journal, stop/resume and recovery. No real move, automated remediation or rollback is implemented. Shared management groups and other subscriptions must remain unchanged.

For unsupported retained custom role/definition references or privileged grants, resolve with the governance owner, collect a fresh baseline and replan; don't bypass blockers or edit the plan. Definition catalog versions and static screening are not exact Azure evaluation; policy conflicts can also arise through complex rules, deployment dependencies and temporary overlaps. Recreated policies with write effects require particular operational validation.

## Tests

```sh
python3 -m unittest discover -s tests -v
```

The test suite uses synthetic Azure fixtures, including automatic preservation, reuse, custom definitions and roles, scoped identity grants, exemption remapping, new and pre-existing conflict screening, tampered/stale plans and observed drift. No real tenant is required. Live Azure acceptance remains untested.
