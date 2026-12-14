# Azure MG Inventory V4.2

Read-only, single-subscription governance inventory, impact projection and offline snapshot comparison. Python 3.9+ and Azure CLI; no third-party Python dependencies. Use an approved internal transfer channel. Never publish generated snapshots, error diagnostics or reports: these include resource IDs, identity IDs, raw Azure responses and local traceback paths.

## Before migration

```sh
python3 main.py inventory --source-management-group "$SOURCE_MG" \
  --subscription "$SUB_ID" --target-management-group "$TARGET_MG" \
  --expected-tenant "$TENANT_ID" --workers 4
```

Open `snapshots/<timestamp>/reports/report.html`. One self-contained HTML per inventory, with tabs, searchable tables, and expandable JSON. No external JavaScript or network resources. Save the before snapshot path explicitly.

## After an independently authorized move

This tool does not move subscriptions or trigger compliance scans. After the approved move and policy propagation, capture the actual state using the destination as current MG:

```sh
python3 main.py inventory --source-management-group "$TARGET_MG" \
  --subscription "$SUB_ID" --target-management-group "$TARGET_MG" \
  --expected-tenant "$TENANT_ID" --observed-only --workers 4
```

## Offline comparison

```sh
python3 main.py compare --before snapshots/<before> --after snapshots/<after>
```

Open `snapshots/comparison-<timestamp>/report.html`. Compares observed source-side and descendant assignments only, not the combined source/target projection. Requires same tenant/subscription and increasing timestamps. Supports V2.1 snapshots with the same scope-data and metadata shape. Reports lost/gained IDs, changed raw objects (ignores selected top-level volatile metadata), compliance state differences, and destination mismatch. Changes of assignment IDs are not semantic equivalence checks. Missing data is UNKNOWN; duplicate compliance keys are flagged rather than silently overwritten. Comparison is not a migration approval.

## Diagnostics

Errors are printed to stderr with operation, arguments, exception, timestamp, traceback and troubleshooting hint; Azure CLI failures also include command, stdout/stderr, exit code (when available), elapsed time, attempt and prior retry details. `errors.json` and the Diagnostics tab preserve them. Exit code 2 means collection failure/partial data or comparison requiring review. A failed tenant validation is printed before creating any snapshot. Raw outputs can contain sensitive organizational information; do not share unredacted. No credentials are requested or logged by this tool, but Azure responses may contain sensitive fields.

## Limits

No mandatory root MG read. Visible scope projection only: no guarantee of complete access, group memberships, PIM, deny assignments, policy versions, resource selectors, exclusions or policy applicability. No live remediation test. Compliance may be stale; absence is not compliance. The comparator does not yet compare definition bodies or role definitions semantically, or map replaced assignments to equivalent ones. Use full detailed states (default) for comparisons. `--summary-only` skips individual states and yields UNKNOWN for that comparison. Do not execute migrations based solely on this report.

## Tests

```sh
python3 -m unittest discover -s tests
```

## V3.1 — Interactive topology

Add `--topology-root "ACCESSIBLE_ROOT_MG_ID"` to the inventory command. This adds one recursive hierarchy query under the specified management group, without walking up to the tenant root. The hierarchy is saved as `topology.json`; the existing `subscriptions.json` remains pilot-only. All detailed collection remains focused on the pilot and destination.

The unified `reports/report.html` includes an interactive topology and dependency explorer: search, expand/collapse, zoom, drag-to-pan, current and hypothetical views, policy/RBAC/exemption overlays, and click-through evidence for assignments, definitions, initiatives, identities, roles and migration findings. Compliance is observed only. Branches without linked evidence are not treated as having no governance. The simulated move is a browser-only reparenting of the pilot node; it performs no Azure operations. A topology query failure is recorded in diagnostics and does not stop focused collection.

Use the same topology root for both snapshots to obtain an observed topology switch in the offline comparison report. Governance comparison remains in its existing tabs; it does not calculate effective permissions or policy equivalence. The topology is limited to visible nodes, and does not enumerate inaccessible parent branches. All report data is embedded locally, without CDNs.

## V4: review-only migration planner

The inventory command now adds a Migration plan tab and `migration-plan.json`
to the same snapshot. The plan is restricted to the pilot subscription;
management-group-wide changes require separate review. It includes ordered
review tasks and dependencies, policy and RBAC deltas, exemptions, identity
replacement, preflight, validation and rollback. It never writes to Azure.
`REVIEW_REQUIRED` is not approval; `BLOCKED` indicates missing evidence.
The inventory exit code still reflects collection, not plan approval.

To regenerate a plan from an existing V3.1 or V4 snapshot offline:

```sh
python3 main.py plan --snapshot snapshots/BEFORE_TIMESTAMP
```

This produces a separate standalone plan report under snapshots/; the live
inventory still produces one unified report. No credentials or Azure calls
are needed for offline planning. The planner does not establish semantic
policy equivalence, effective permissions, or future compliance; it requires
human decisions and never generates executable write scripts. Do not publish
snapshots or plans. Use an approved transfer channel.

## V4.1: graphical planning and policy conflict screening

The inventory command and read-only permissions are unchanged. The unified report now contains a phase navigation graphic with expandable tasks, prerequisite links, blockers and a separate Policy conflicts & equivalence tab. The offline `plan` command also generates these tabs. No Azure writes are introduced.

New artifacts (keep local and confidential):
- `policy-conflicts.json`: current, projected-existing, projected-new and hypothetical-overlap candidates, unresolved expressions and possible policy reuse candidates.
- `migration-decisions.json`: snapshot-bound draft register; all decisions default to PENDING and approved=false. Proposed action vocabulary: KEEP, REUSE, RECREATE, REMAP, ACCEPT_LOSS, MANUAL, BLOCK. The register is a review worksheet only; this release does not import approvals, validate signed decisions, or compile executable operations.
- `migration-plan.json`: expanded review plan with conflict tasks and blocking conditions.

The analyzer expands initiative members, resolves simple parameter references and checks simple Deny field/notIn lists for empty intersections and Modify/Append writes to the same field with different values. It skips disabled and DoNotEnforce assignments for enforcement screening. It compares raw assignment configurations as possible reuse candidates only. Conditions, exemptions, exclusions, selectors, definition versions, overrides, resource applicability, multi-way intersections, complex boolean expressions and cross-effect interactions are not fully evaluated. A finding is a potential conflict, not a confirmed Azure failure. No findings is not a safety certificate. Hypothetical overlap is a what-if scenario, not the actual proposed replacement state. Review all unsupported patterns and rerun checks against the final approved configuration before execution. Existing resource compliance is not predicted. No automatic exemption, effect change, remediation or RBAC grant is performed.

Visible topology ancestry is now included in the existing dependency checks; inaccessible ancestry still needs review. The planner remains REVIEW_REQUIRED or BLOCKED and cannot approve a migration. Exact executable operation generation and approval validation remain future work.

Microsoft references: https://learn.microsoft.com/en-us/azure/governance/policy/concepts/effects and https://learn.microsoft.com/en-us/azure/governance/policy/concepts/effect-modify


## V4.2: local review, operation compilation and preflight

All commands remain read-only with respect to Azure. `compile`, `approve` and `preflight` are offline and never run an ARM PUT or DELETE. This version prepares an operation contract for a future executor; obtaining write access does NOT enable execution in V4.2.

1. Run `inventory` with `--topology-root` and without `--summary-only`. Capture the exact baseline path (`BEFORE=snapshots/<timestamp>`). Fix collection errors first. You can also regenerate a review report from a compatible snapshot using `plan --snapshot "$BEFORE"`; keep the original snapshot path for compilation.
2. Open `$BEFORE/reports/report.html`, then **Review & approvals**. Governance/application owners review tasks, choose decisions, enter reviewer and evidence, and tick reviewed. Complete the preflight evidence gates (authorization, visibility including PIM/deny, effective versions, workload checks, GitOps, recovery). Lost policy/RBAC choices: REUSE (explicit matching ID), RECREATE, ACCEPT_LOSS. Secondary tasks use KEEP or MANUAL with evidence. Lost exemptions use REMAP/RECREATE or ACCEPT_LOSS. Retained exemptions must still reference a future assignment. Conflicts are dispositions, not a way to override a detected exact conflict. For a recreated system identity, explicitly select observed role assignments. Use approved least privilege. Export the reviewed JSON; optionally import it later to resume. Browser edits are not saved until export. Keep the file in the private baseline directory.
3. Compile from the original baseline:

```sh
python3 main.py compile --snapshot "$BEFORE" --decisions "$BEFORE/migration-decisions-reviewed.json"
```

Open the printed report path. Inspect **Readiness**, **Graphical operation plan**, **Exact conflict screening**, **Expected state**, **Permissions & preflight**, **Validation & recovery**. Each operation records method, ARM ID, API version, request body, prerequisites and proposed compensation. In a system identity grant, `{"$operation":"O001","path":"identity.principalId"}` is a runtime reference, not a literal principal ID. Preparation operations are ordered before the move; post-move exemptions depend on the move. No scripts executing writes are emitted. Review both preparation and destination policy states, including temporary overlap. If blocked, change decisions or arrange authorized manual changes and collect again. The compiler deliberately blocks unresolved expressions and exact-state conflict candidates even when the worksheet is marked reviewed.
4. If `PENDING_OPERATION_APPROVAL`, use the compiled report's **Operation approval** tab to export `operation-approval.json` into the private baseline directory. Then run:

```sh
python3 main.py approve --snapshot "$BEFORE" --decisions "$BEFORE/migration-decisions-reviewed.json" --approval "$BEFORE/operation-approval.json"
```

This reconstructs and verifies the plan and the operation fingerprint. It does not trust an edited compiled plan or authenticate reviewer identity. `PENDING_WRITE_RIGHTS_AND_LIVE_PREFLIGHT` indicates that the supported operations and local approvals are prepared, not that Azure will accept them.
5. Collect a new inventory using the same parameters. Set `FRESH` to its exact snapshot directory. Run:

```sh
python3 main.py preflight --snapshot "$BEFORE" --decisions "$BEFORE/migration-decisions-reviewed.json" --approval "$BEFORE/operation-approval.json" --fresh-snapshot "$FRESH"
```

This checks that visible governance/topology has not drifted. Baseline expires after 24 hours; fresh capture must be newer and less than one hour old. Raw governance comparisons are conservative and may flag harmless changes. Compliance and live effective permissions are not validated by this offline comparison. On match: `PENDING_WRITE_RIGHTS_AND_EXECUTOR`. Every invocation produces a single HTML report for that stage, plus JSON evidence; the original inventory report is not overwritten.

### Supported operation previews and limits

- Move exactly one subscription to an existing same-tenant MG; never detach first, delete the source or change shared MG governance.
- Recreate approved lost policies at subscription scope; clone unavailable custom definitions and initiatives with remapped members. Preserve applicable subscription exclusions and assignment parameters; reject unsupported identity or source-wide exclusion cases. Built-in effective versions and complex applicability require independent evidence; catalog collection is not full exact-version resolution.
- Preview system-assigned identity creation with explicitly selected observed roles, linked to the new principal. Privileged/wildcard roles, delegated/conditional grants, user-assigned/mixed identity recreation and unavailable custom roles require separate manual preparation and fresh collection; no automatic role definition creation or expansion. In particular broad custom roles may be intentionally blocked even when they exclude some authorization operations. Do not copy an old policy principal as a substitute for the new one.
- Reuse only screened matching policy candidates or matching principal/role/conditions for RBAC. These are not proofs of semantic equivalence or applicability. Remap supported lost exemptions; retained obsolete exemptions require manual cleanup before a fresh capture. No automatic exemption to bypass a conflict.
- A blocked plan can contain partial candidate operations for diagnosis; never use them as executable instructions. The compiler validates scope, visible ID collisions, approval completeness and snapshot binding. It does not establish that new IDs are unused in Azure; V5 must recheck each ID and revalidate live permission/parent/conditions before writes. An approval fingerprint is an integrity binding, not a signature or access control. CAB and actual reviewers must authenticate approvals using the organization's process.
- No production claim: tests are mocked. Actual executor, runtime identity binding, live drift and collision checks, effective permission validation, journaling, idempotency, three-way validation and rollback execution are remaining work. `preflight` checks visible governance snapshots only. No `execute` command is implemented. Write rights alone do not make unsupported cases executable.

References: https://learn.microsoft.com/azure/governance/management-groups/overview ; https://learn.microsoft.com/en-us/rest/api/managementgroups/management-group-subscriptions/create ; https://learn.microsoft.com/en-us/rest/api/policy-authorization/policy-assignments/create ; https://learn.microsoft.com/en-us/rest/api/policy-authorization/policy-exemptions/create-or-update
