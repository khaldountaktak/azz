# Azure MG Inventory V3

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
