# Azure subscription migration — V4.20

A generic, preservation-first, Terraform-inspired planning tool for moving **one subscription between two existing Azure Management Groups in the same tenant**. Python 3.10+ and Azure CLI; no third-party Python packages. Reports work offline.

**Read-only release.** `plan` collects and compiles; `resolve` changes the saved plan through validated, typed inputs; `apply --dry-run` verifies and displays the saved operation previews. It never writes to Azure. Actual execution, live permission checking, resource-existence checking, execution journaling, runtime principal binding and rollback execution are future work. A clean static plan is not a guarantee of effective policy or permissions equivalence.

## Source cleanup after a move

A fresh plan also inventories each outgoing management group up to the first shared ancestor. Open **Plan → Source cleanup** or see section 7 of the runbook. The saved plan and operator JSON expose `source_cleanup`. Recollect old snapshots to include the new direct reads.

- Keep the original grants through the move. Check the recipient, role, scope and conditions of each replacement. A grant inherited from a higher group belongs to that group.
- **Keep** protects groups with remaining children or missing evidence. A protected child also protects its ancestors. Shared ancestors and the tenant root never enter the retirement list.
- **Review after verification** is conditional on the lower group being retired first. Visible children alone cannot establish that the group is empty. Follow the checklist before removing anything. Preserve unrelated workloads, shared roles and identities.
- Inspect exact-scope exemptions, grants, assignments, initiatives, definitions and custom role scopes. Check for residual subscription grants to retiring system identities. Inventory cannot prove the absence of external dependencies. Confirm quotas, PIM, external references, automation and live permissions independently.

The review is separate from the migration operation graph. Neither planning nor rehearsal deletes objects. No review status constitutes approval to retire a management group.

## Testing a move under different ancestors

Use a fresh plan for each source and target. The source must be the subscription’s actual direct parent. A saved request reuses the endpoint IDs and refreshes the hierarchy. If the endpoints change, supply the new IDs instead.

```bash
python3 main.py plan --source-management-group "$SOURCE_MG" --subscription "$SUBSCRIPTION_ID" \
  --target-management-group "$TARGET_MG" --expected-tenant "$TENANT_ID" \
  --full-topology --non-interactive
```

For system-assigned policy identities that may need replacement, the collector walks both parent chains by resource ID and stops supplemental RBAC queries before the tenant root. The root stays in the topology. Both endpoints include inherited grants, so the planner compares assignment IDs and configuration at the tenant root and global scope. It can use the same cross-check for an unreadable shared ancestor. Missing or inconsistent endpoint evidence, unreadable branch-specific scopes and unresolved group memberships still block verification. Matching empty lists only describe visible access. A move targeting the root itself still requires its destination read. It combines these results with the subscription and descendant RBAC inventory. It uses Microsoft Graph transitiveMemberOf to check nested group memberships. Group links and incomplete reads require review. Read access to a subscription does not guarantee directory visibility. Keep the snapshot private, including `scope-data/identity-access.json`.

In Issues & preflight, open **Compare policy identity permissions**. Matching role IDs alone cannot prove effective access. External resources, group membership changes, PIM, deny assignments and remediation eligibility require owner verification. The planner first checks retained and incoming coverage. It considers the projected scope, exclusions, parameters, selectors, overrides, versions, noncompliance messages and exemption dependencies. It shares identical planned non-remediating assignments without exemption dependencies. Existing usable definitions and equivalent RBAC grants are reused. Set `recreate_lost_policy_assignments` to true only when independent local assignment ownership is required.

The planner resolves every initiative member before choosing an identity. Modify and DeployIfNotExists require remediation access even if automatic enforcement is paused. Equivalent assignments with matching observed remediation grants can cover the move. A matching rule with uncertain identity equivalence requires review. A new assignment can retain a supported user-assigned identity. A system identity belongs to its assignment and cannot transfer. For non-remediating rules the planner omits an unused system identity after checking its grants. Incomplete evidence or outstanding grants require review. Missing identity configuration on a remediating source is never silently elevated.

For a replacement system identity with complete discovery and no observed grants, the default is to propose all verified, supported built-in remediation roles declared by active Modify or DeployIfNotExists rules (option 3). The proposed grants depend on creation of the assignment and are limited to the migrating subscription. These are **new permissions** pending security approval. No role is added for a policy with no active remediation effect. Missing evidence, indirect access and unsupported roles require review. Set `review_each_access_change` to true for explicit access decisions.

New conflicting restrictions and incompatible writes stop the plan. Review the affected field and assignments, align their configurations with the owners and replan. No policy is silently dropped. Never reuse decisions after a topology change.

## Reading the topology and operation order

Run `python3 main.py plan --request /path/to/migration-request.json --full-topology --non-interactive` to replace a saved subtree limit with tenant discovery for this new snapshot. The collector reads all accessible descendant pages and links children by parent ID. If the tenant read fails, it tries the recursive CLI tree and then readable ancestors. Visibility depends on permissions. Expand all shows the collected nodes. Detailed governance checks remain focused on the migration.

Section 3 follows the saved operation order. Adjacent actions with a shared purpose may appear together. The arrows show sequence and the numbered links show actual prerequisites. Existing definitions and principals can be used without waiting for unrelated rules or identities.

## V4.20 — Use the effective built-in version reported by Azure

An assignment or initiative member can still request `3.*.*-preview` when Azure reports `effectiveDefinitionVersion` as `3.1.1`. The resolver checks the actual built-in definition ID, the numeric range and the matching rule. It uses the current body when the version matches, or requests the exact historical version. It keeps any explicit Preview metadata and preserves the original selector. The resolver applies across initiatives and standalone assignments without matching names or specific version numbers. A numeric response alone does not establish that a definition has left Preview.

Missing bodies, conflicting version evidence and incompatible ranges still block analysis. With no effective version, the resolver still requires compatible selector evidence. Exact Preview pins and custom definition relocation keep their existing restrictions. Every resolved rule still enters the same conflict checks. See **Issues & preflight → Verified numeric versions for Preview selectors** for a breakdown across preparation and destination.

Run `python3 main.py plan --request /path/to/previous/snapshot/migration-request.json --non-interactive` to collect a fresh snapshot. V4.20 uses a new decision context. Older plans can be viewed using `report`. To replan offline without overwriting the original, copy the snapshot to a new private directory and run `python3 main.py plan --snapshot /path/to/copy --reset-decisions --non-interactive`. This uses saved evidence and cannot retrieve missing bodies or refresh an expired snapshot. The version collection log in a copied snapshot describes the original collection.

References: [Azure Policy version lifecycle](https://github.com/Azure/azure-policy/blob/master/built-in-policies/README.md), [initiative member version fields](https://learn.microsoft.com/en-us/rest/api/policy-authorization/policy-set-definitions/list?view=rest-policy-authorization-2025-11-01), [built-in version API](https://learn.microsoft.com/en-us/rest/api/policy-authorization/policy-definition-versions/get-built-in?view=rest-policy-authorization-2025-11-01).

## V4.19 — Resolve effective built-in policy versions, including retained initiatives

The collector now prefers the version-aware ARM API (`2025-11-01`) for policy assignments and definition catalogs, including effective/latest assignment versions and expanded initiative version members. Explicit unsupported API versions can fall back to the older read path; authorization errors are not suppressed. A complete version list can supply a validated exact body when an exact GET fails or returns an unusable payload. Built-in preview evidence may be represented by an explicit suffix or matching preview metadata; numeric effective version reports alone are not proof that a stable body is the selected preview. A preview wildcard may recover an explicitly advertised version omitted by the version-list endpoint only after an exact matching body is verified. Individual invalid effective member references do not discard other verified member evidence. Unverified references still block rehearsal, including retained rules whose interaction with new governance cannot be screened. The report groups repeated diagnostics under one assignment while preserving exact member/phase evidence. No policy exemptions, selector changes, or live writes are generated to silence the warning.

The planning/decision engine is now V4.19; older approvals and saved execution rehearsals are not replayable with this engine. Historical 4.13-engine reports remain available for viewing only. Use a fresh `plan --request <previous-snapshot>/migration-request.json --non-interactive` to retrieve new evidence; historical offline snapshots cannot recover missing API data. For unresolved cases, review the private `scope-data/policy-version-analysis.json` (`unresolved`, `expanded_member_version_evidence`, `version_read_evidence`) and the exact member reason in Issues & preflight. Existing assignments can remain functional when a built-in exits preview, but do not assume the stable rule is the preview version without verified evidence. No live Azure validation is claimed.

## V4.18 — Extend existing custom role scope

The default proposal-first planner keeps or reuses available roles. When an observed custom role is unavailable in the destination, it proposes updating the existing definition: append only the migrating subscription to `assignableScopes`. All original scope entries, permission arrays, role name and role GUID remain unchanged. No target Management Group is added. No automatic cloning fallback for unverifiable extension in this mode. This also preserves retained local grants referencing the source-only definition without deleting/recreating them. Repeated dependencies share one update operation.

The shared update requires whole-plan and shared role owner approval, drift checks and `Microsoft.Authorization/roleDefinitions/write` on every original and added assignable scope. GitOps handoff lists these changes. Rollback restores the exact former scope list only after moving back, removing dependent run-created grants, verifying no other dependent grants/drift, and obtaining fresh approval. No live execution. `allow_custom_role_scope_extension: false` restores the previous planning strategy; the legacy per-object review mode is unchanged.

Demo: `python3 examples/architecture_demo.py --scenario v417-root-only-role-unavailable --auto-topology` now demonstrates the formerly blocked role with the new scope extension.

## Connected governance tree and operator journey

The inventory is a connected, expandable tree based on observed parent links. Shared scopes appear once; the current subscription appears once, with a dashed future attachment at the destination. If only Tenant Root is shared, both full branches are drawn from it. Missing links remain unconnected. Local child assignment scopes appear under the nearest observed scope. The previous gray delta summary is removed. Section 03 narrates the saved candidate plan: keep/reuse/inherit, prepare named policy assignments with their actual dependencies, preserve named roles and identities, move, validate. Exact operations and dependency order are expandable; blocked candidates are not executable. No changes to the underlying planning engine or safety gates. The existing regression suite is retained, with presentation assertions adjusted for the new layout.

Offline demonstrations (fictional data only): `python3 examples/architecture_demo.py --scenario v417-root-only --auto-topology` or `--scenario v417-root-only-role-unavailable` to see the same topology with an unavailable broad custom role. Historical report: `python3 main.py report --snapshot "$SNAPSHOT"`, then open `reports/report-v4.20.html`.

## V4.16 — Explore governance layer by layer

The Plan tab shows shared ancestry once, then the source and destination branch suffixes and the dashed projected subscription attachment. In the inventory, expand an ancestor, a branch level, or the subscription, then a category and an individual assignment. Common scopes and subscription-local assignments are displayed once. Resource group and resource-level assignment scopes are nested under the subscription. Counts refer to distinct observed assignments at each scope, not effective access. Unknown or partially observed inventory is explicitly labeled. The impact sentence describes the observed lost and gained assignment IDs before any replacement writes; the existing candidate operation plan remains in section 03. Initiative membership and identity information are available on demand. Definition locations, role assignable scopes and workload counts are moved to Evidence instead of being independent top-level sections. No new Azure calls or changes to the V4.13 planning engine, blockers, or saved-plan fingerprint. Historical report: `python3 main.py report --snapshot "$SNAPSHOT"`, then open `reports/report-v4.16.html`. The runbook uses the same scope groups.

## V4.15 — Previous inventory layout

The earlier report introduced the focused hierarchy diagram and a current/target assignment matrix. V4.16 replaces the duplicated matrix and endpoint cards with the layer-based inventory.

## V4.14 — Operator-first migration report

The first tab shows the source and destination side by side, shared ancestry, current and planned subscription placement, concise governance impact, the proposed sequence and remaining attention points. Access proposals distinguish new writes from natural inheritance. Exact ARM requests, complete trace, raw IDs and large policy tables are in the other tabs or expandable sections. The two policy-analysis phase blockers are grouped visually when their diagnostic entries coincide; distinct entries and per-phase counts remain visible. No blocker is waived, and no new Azure policy expression or version type is resolved by this presentation release. The planning engine and its plan/decision version remain 4.13 intentionally.

Render a previously generated V4.13-engine snapshot without re-running inventory or changing its saved plan:

```sh
python3 main.py report --snapshot "$SNAPSHOT"
```

Open `$SNAPSHOT/reports/report-v4.20.html`. The historical report checks the saved fingerprint and baseline match and is marked historical, not a fresh safety check or authorization. Existing `plan` and `apply --dry-run` commands are unchanged. Keep all report files private.

## V4.13 — Proposal-first planning and recursive hierarchy (current release)

**Default: build the complete candidate plan before asking for approval.** Exact eligible Owner, broad Contributor and other observed privileged grants appear as proposed subscription-scoped operations; incoming privileged grants appear as existing inheritance with no write. Nothing is implicitly approved. Review the entire plan and obtain security/change authorization plus live effective-access evidence before any future write. The default profile disallows deliberate policy loss. Unknown/unsafe grants and dependency failures remain blockers. Local grant retirement still requires a genuine explicit decision; never auto-delete a grant.

### 1. Prepare a private migration request

Copy `examples/request.example.json` to `config/local-migration.json` (create the `config` directory if needed). Replace the four fictional IDs with the actual tenant, subscription, source management group ID and target management group ID. Optional: worker count and an inline planning profile. Unknown keys and placeholders are rejected. No credential fields, no automatic approvals.

```sh
python3 main.py plan --request config/local-migration.json --non-interactive
```

Without `topology_root`, the collector verifies both ARM `expand=path` chains, with a recursive direct-parent fallback when path evidence is absent or truncated. With discovery enabled, Azure CLI requests the visible tenant hierarchy for the private snapshot. If unavailable or incomplete, the collector requests the source and destination branches. Set discover_branch_children to false for paths only. The Topology tab opens both migration paths and leaves other branches folded. Search opens just the matching path. A supplied `topology_root` remains a recursive tree override; the collector extends it upwards using available ancestry evidence. Verified links cannot be overwritten by contradictory tree data. Unavailable descendant context is recorded as incomplete visibility, not evidence that access is absent. If ancestry cannot be established, provide a verified accessible root tree or correct read permissions. Detailed governance queries remain restricted to the migrating subscription and relevant inherited scopes; unrelated children are topology context only.

### 2. Review the operator plan

Each completed plan creates `migration-runbook.md`, `operator-plan.json`, the four-tab HTML report, the exact `saved-plan.json`, and `migration-request.json`. The first HTML tab explains the natural inheritance changes, what needs a decision, the proposed sequence and the mandatory live checks. Technical payloads and detailed evidence are expandable. A blocked candidate sequence is incomplete and not executable. `migration-request.json` reproduces the inputs for a new collection, **not** any approval; decisions are bound to a snapshot, profile, exact questions and engine version. Run `plan --request <snapshot>/migration-request.json` for a fresh plan, or `plan --snapshot <snapshot>` for offline replanning. Use `--reset-decisions` after changing the engine/profile and review the new questions. Do not copy previous authorizations to fresh snapshots.

### 3. Review proposed access changes

The Plan tab and `migration-runbook.md` contain a **Proposed privileged access changes** section with role, principal or runtime identity, existing and future assignment scope and operation ID. The default profile automatically proposes verified exact grants and expected inheritance. The plan records `PENDING_WHOLE_PLAN`, not an approval or a fabricated reviewer. Whole-plan security/CAB approval, permission propagation, PIM, conditions and effective access are mandatory before future execution. Actual execution remains disabled.

If a team's governance requires individual access review, explicitly set `review_each_access_change: true` in its private JSON profile. In that compatibility mode `resolve --preserve-access` remains available for supported choices. Destructive local grant retirement still has an exceptional typed decision; policy loss is forbidden by default. `allow_admin_access_decisions: false` or `allow_privileged_grant_decisions: false` continue to forbid the relevant proposals. Set `discover_branch_children: false` to limit automatic topology to verified ancestor paths (an explicitly supplied root still requests a recursive tree).

### 4. Version handling

Analysis accepts explicit numeric built-in preview metadata, or a numeric effective-version candidate only when the exact returned version body independently proves preview. Stable and preview channels never silently substitute for one another. Custom stable histories of 1–4 versions are supported as **offline candidate operations** only when the complete version catalog, declared version list, latest canonical body and selected version agree. All historical initiative member dependencies are followed, then definitions and versions are prepared in ascending order, with the original assignment/member selectors intact. A multi-version history creates the oldest base first, then explicit version resources using API `2025-11-01`. The graph validates that every reference waits for the full version history; rehearsal models version bodies in memory. An older observed effective version inconsistent with the projected wildcard selection, missing or conflicting catalog bodies, custom preview relocation, unsupported external evaluation settings and incomplete dependency evidence block. Verify API acceptance and the exact version catalog and effective selection on QUAL before allowing any real write. Live version updates and GitOps synchronization remain external responsibilities.

### 5. Rehearse and hand off

```sh
python3 main.py apply --plan "$SNAPSHOT/saved-plan.json" --dry-run
```

Actual Azure execution is disabled. A successful rehearsal does not certify effective access or Azure Policy behavior. PIM, group membership, deny assignments, locks, quotas/reservations, billing and application health remain mandatory live checks as applicable; no full automation of those services is claimed. Read the capability section of the runbook. All reports, config and evidence are private and ignored by default; do not publish actual snapshots or credential data.

### New synthetic scenarios

```sh
python3 examples/architecture_demo.py --scenario v48-resolvable --auto-topology
python3 examples/architecture_demo.py --scenario v412-multiversion --auto-topology
python3 examples/architecture_demo.py --scenario v412-cross-branch --auto-topology
python3 -m unittest discover -s tests -v
```

No synthetic authorization flag is necessary for routine access proposals. These scenarios exercise exact privileged access preservation, complete stable version history and a move across distinct branches. Historical tests that assert per-object decisions select the explicit legacy compatibility profile; the V4.13 test module exercises the new defaults. The original historical workflow sections below describe the legacy mode, not the current default.

## V4.11 — Preserve observed access together (historical / opt-in legacy mode)

When the intended migration is to retain all observed source privileges on the pilot and accept specific incoming destination inheritance, the interactive command below reviews all currently eligible exact grants together:

```sh
python3 main.py resolve --snapshot "$SNAPSHOT" --preserve-access
```

It displays each assignment, principal (or runtime identity binding), actual current and proposed assignment scope, original condition, permission blocks and the exact action. Supply the actual authorized reviewer and change-ticket evidence, then type `PRESERVE OBSERVED ACCESS` only after reviewing the displayed list. One explicit confirmation records the individual typed inputs in the snapshot; it is not proof of external approval or live permissions. No Azure writes occur. If an earlier decision accepted policy or administrative access loss, use `--reset-decisions` only after explicitly reviewing the implications and reauthorize the new choices. This workflow does not select policy-loss or retained-role retirement decisions, nor silently approve future newly revealed questions. Use a fresh inventory for this release; earlier decision files are version-bound.

Placement invariant: keep common-ancestor governance, reuse equivalent RBAC grants, inherit existing destination assignments in place, and propose missing source assignments only within the migrating subscription (or narrower observed scope). The V4.18 shared custom-role extension is a narrowly scoped exception for a role definition: append only the pilot subscription, with no permission changes. Existing destination subscriptions must not receive new access merely because one pilot moves. A migration of a whole shared Management Group would require separate scope/impact discovery and an authorized shared placement plan, not this single-subscription command.

Version analysis now distinguishes absent compatible versions from contradictory duplicate catalog entries, accepts only byte-identical duplicate entries as one observation, and can request effective member versions from the expanded built-in initiative API when current preview references lack them. It checks same initiative version, member configuration and parameter contract before using that evidence for analysis. Exact preview GETs can try numeric path IDs, but only an explicit matching preview response is accepted. Missing evidence, unsupported selectors and mismatched versions remain blockers. Never substitute a stable version for a preview or remove the selector. See `scope-data/policy-version-analysis.json` for the detailed evidence. V4.11 did not support custom multi-version relocation; V4.13 adds the constrained offline stable-history strategy described above. Live effective-access verification remains outstanding.

## Quick start (real environment)

Use an approved internal repository or transfer channel. Authenticate to the intended Azure tenant with an authorized read identity. Run `az account show --query tenantId -o tsv` and verify the tenant. Obtain actual MG IDs (not their display names):

```sh
az account management-group show --name "$PARENT_MG" --expand --no-register --query 'children[].{Name:displayName,ID:name}' -o table
```

Set `TOPOLOGY_ROOT`, `SOURCE_MG`, `TARGET_MG`, `SUB_ID`, and `TENANT_ID` locally to verified values. If supplied, the topology root must encompass both source and target; it may be below the inaccessible Tenant Root Group. In V4.13 it is optional. Do not put organizational data or credentials in this repository.

```sh
python3 main.py plan \
  --source-management-group "$SOURCE_MG" \
  --subscription "$SUB_ID" \
  --target-management-group "$TARGET_MG" \
  --expected-tenant "$TENANT_ID" \
  --workers 4
```

The terminal prints the exact snapshot and report paths. Set `SNAPSHOT` to the exact path printed, not simply the newest directory. On macOS:

```sh
open "$SNAPSHOT/reports/report.html"
```

No routine approval prompts. If a plan has only supported actionable decisions outstanding, an interactive terminal asks for them. The default is always to retain governance and remain blocked. `--non-interactive` suppresses prompts (also automatic without a TTY). If other hard blockers exist, the CLI does not prompt by default. Eligible administrative choices can still be recorded with `resolve --include-deferred` or the HTML decision export, without waiving technical blockers. Exit codes: `0` = ready for dry-run, `2` = blocked/error, `3` = actionable decisions remain. V4.9 saved plans use schema 3 with updated engine and decision fingerprints. Recollect to obtain new version evidence; regenerate older saved plans and do not mix decisions across engine versions.

## Resolve a real exception

Use the terminal prompt above, or reopen the snapshot offline:

```sh
python3 main.py resolve --snapshot "$SNAPSHOT"
```

Alternatively, in **Issues & preflight**, select only a relevant supported choice, enter reviewer and change-ticket evidence, acknowledge it, and export `migration-resolutions.json`. Place the downloaded JSON in a private location outside the repository or inside the snapshot. Then import it explicitly:

```sh
python3 main.py resolve --snapshot "$SNAPSHOT" --decisions "$DOWNLOADED_DECISIONS"
```

The compiler validates the decision ID, action enum, required evidence, and snapshot/tenant/source/target/subscription/profile fingerprint. Then it rebuilds the operations and runs all checks again. It does not interpret rationale as code or an LLM prompt. No arbitrary ARM command, privilege, role ID, scope or assignment can be provided through a decision. A resolution file is local evidence, not authenticated change approval. Do not reuse decisions from another snapshot or migration. The saved plan embeds the inputs. The same snapshot/profile/input set reconstructs the same plan while fresh.

Supported actionable questions:

| Question | Default | Explicit supported action |
|---|---|---|
| A recreated simple stateless source Deny conflicts with an incoming destination Deny | Preserve source and block | `ACCEPT_SOURCE_POLICY_LOSS`: omit that exact replacement and unused dependencies, keep incoming policy, then re-screen. This is a deliberate governance loss, never automatic. |
| An existing observed broad RBAC grant must be recreated and the existing definition is available before and after the move | Block | `AUTHORIZE_EXISTING_PRIVILEGED_GRANT`: propose the same observed role at pilot/narrower scope, same principal or operation-bound new SystemAssigned principal. Known role administration permissions use the separate administrative decisions below only when eligible. Broad role clones and delegated/unsupported conditions remain hard blockers. |
| A retained local nonprivileged custom-role grant to an ordinary user/group would be invalid after move | Preserve and block | `AUTHORIZE_RETAINED_ROLE_REPLACEMENT`: create an equivalent role/grant, verify live effective access, retire only the exact old local grant, then move. Restore original only with source ancestry and fresh approval. Conditions, identities and delegated/administrative grants are excluded. |

| Eligible observed outgoing built-in administrative grant | Block | `PRESERVE_OBSERVED_ADMIN_GRANT`: propose the same principal and role at subscription scope; or `ACCEPT_OBSERVED_ADMIN_GRANT_LOSS`: omit replacement, preserve the old shared assignment for siblings. |
| Eligible incoming built-in administrative grant | Block | `ACCEPT_INCOMING_ADMIN_INHERITANCE`: record exact expected new inheritance; no write to destination. |

Questions are generated only for implemented alternatives. Inherited target policies are not changed by the tool. A conflict involving retained policy, unproven complex rule, exemption-dependent assignment or shared governance may require an authorized external change or different target; no generic override. Unknown collection/definition/version evidence, unverified scope, unsupported operations and unverified or ineligible privileged access cannot be waved away with a checkbox.

Reopen or regenerate offline with existing decisions:

```sh
python3 main.py plan --snapshot "$SNAPSHOT" --non-interactive
```

Restore default preservation (discard local choices):

```sh
python3 main.py resolve --snapshot "$SNAPSHOT" --reset-decisions --non-interactive
```

## Apply rehearsal

```sh
python3 main.py apply --plan "$SNAPSHOT/saved-plan.json" --dry-run
```

Rebuilds from the original private inventory and embedded profile/decisions; rejects edited, stale or blocked plans. Does not ask further questions and sends no Azure write requests. An optional newer snapshot can detect observed governance drift:

```sh
python3 main.py apply --plan "$SNAPSHOT/saved-plan.json" --fresh-snapshot "$FRESH" --dry-run
```

Collect `FRESH` with the same parameters using `plan --non-interactive`. It must be newer than the baseline, contain detailed states, have no collection errors and match visible governance/topology. Defaults: original baseline <=24 hours; fresh snapshot <=60 minutes. This is not a live check, and unrelated changes within the collected topology can conservatively invalidate a plan. The exact plan fingerprint is local consistency protection, not a cryptographic signature against malicious modification of all files. Use externally authenticated change approvals before future execution.

## Adaptable profiles

Start with `examples/profile.example.json`. Profiles are declarative, versioned and validated; unknown keys are rejected. Use a private `config/local-profile.json` for organization-specific values. Example:

```sh
python3 main.py plan --snapshot "$SNAPSHOT" --profile config/local-profile.json --reset-decisions --non-interactive
```

Or add `--profile config/local-profile.json` to a new live `plan` command. Profile changes require a fresh resolution set (`--reset-decisions` for a reused snapshot). Profiles are saved in the snapshot and embedded into the plan.

| Setting | Default | Purpose |
|---|---|---|
| `schema_version` | 1 | Supported schema |
| `max_snapshot_age_hours` | 24 | Can only tighten, 1–24 |
| `max_fresh_age_minutes` | 60 | Can only tighten, 1–60 |
| `allow_explicit_policy_loss` | true | Whether supported conflict loss choices can be offered; never grants automatic loss |
| `allow_privileged_grant_decisions` | true | Whether exact observed broad-grant choices can be offered; never automatic approval |
| `allow_admin_access_decisions` | true | Whether eligible exact administrative access choices can be offered; false retains hard blockers |
| `allow_custom_policy_cloning` | true | Disable automatic custom definition/initiative clone previews |
| `allow_custom_role_cloning` | true | Disable supported nonprivileged role-definition clone previews |
| `recreate_lost_policy_assignments` | false | Recreate outgoing assignments even when an equivalent assignment is inherited. Disable to enable policy reuse. |
| `allow_cross_id_policy_reuse` | true | Allow exact normalized stateless cross-ID comparison for a supported subset |
| `allow_equivalent_role_reuse` | true | Allow exact permission-block equivalence for eligible roles |
| `allow_equivalent_definition_remap` | true | Reuse an identical unversioned custom definition contract already accessible before and after move |
| `allow_retained_role_replacement_decisions` | true | Offer explicit decision for a narrow supported invalid retained local grant |
| `allowed_target_management_groups` | [] | Optional allowlist of MG IDs; empty means no additional allowlist |

No profile can disable mandatory safety checks, authorize role administration by itself, enable writes, bypass unresolved conflicts or permit edits to shared MGs.

## Default planning logic

1. Verify tenant, source membership and target. Collect accessible topology once; detailed inventory only for the pilot and destination inheritance. No direct read of Tenant Root required. Detect inconsistent shared assignments, invalid ancestry, duplicated IDs and differential visibility at common ancestors.
2. Compare policy/RBAC/exemption assignments by normalized IDs. Keep common inheritance and pilot-local assignments; add new target inheritance. If a lost policy explicitly excludes the entire pilot and has no dependent identity/exemption, omit unnecessary replacement.
3. Recreate only uncovered policy assignments by default. Policy reuse compares parameters, enforcement, exclusions, selectors, overrides and versions. Reuse matching RBAC grants where principal, permissions, scope and conditions agree.
4. Search the visible common-ancestor and pilot custom definition catalogs for an identical unversioned definition contract; remap if one is accessible in both states. Recreate missing supported governance at subscription scope or preserve narrower original descendant RBAC scope. Recursively clone out-of-scope custom policy definitions and initiative members, remap references. Nonprivileged role definitions may be cloned with subscription-only assignable scope. Shared definition proposals require owner approval. Assignments stay local. Version-selected custom relocation requires complete verified version history matching the canonical source body and selector (V4.13 supports up to four stable versions). Other version cases remain blocked; never drop the selector.
5. For recreated SystemAssigned policy identity, compile runtime principal reference and preserve observed grants. With verified empty discovery, propose eligible declared roles as new access pending security approval. Preserve narrower scopes. Ordinary conditional RBAC with version 2.0 and same principal is copied with its condition. Delegated roles and conditional grants to a new identity are blocked. Existing grants to old policy identities may persist; report for separate cleanup review, no automatic revocation.
6. Remap supported lost exemptions, using an after-move phase if required. Retained obsolete exemptions and unsupported references are blockers. Do not automatically widen exemptions, disable security policies, trigger remediation, modify resources or delete shared objects.
7. Screen preparation and expected destination states for conflicting simple Deny allowed lists, multi-rule empty intersections at the same projected scope, contradictory Modify/Append and unresolved expanded parameters. Distinguish existing versus introduced findings. Static candidates are not confirmed conflicts on actual resources. Complex conditions, selectors, exemptions, DINE/Modify interactions and version evaluation still need independent validation.
8. Derive actionable questions only when supported options exist. Recompile from baseline after typed input, then re-screen. A blocked plan can contain partial previews; never apply it.
9. Validate operation dependency DAG: exact one move, scope allowlist, phase ordering, no cycles, no duplicate IDs, planned resource references must depend on their creation, valid runtime principal bindings and compensating deletes limited to objects created by the run. Deterministic operation ordering. Explicitly authorized local-grant retirement is the only supported planned DELETE; it has an exact restore request and requires live proof of equivalent replacement access. Every future write needs live existence and permission validation, idempotency, journal, fresh approval, and verification of actual response.

10. Screen the pilot resource inventory for new restrictions from supported unguarded All-mode location/type Deny allowlists. Not a complete resource policy evaluation. Rehearse all operations in memory, resolve simulated principal references, check scope/dependencies at each step and compare final IDs plus supported source-preservation obligations. Block failed rehearsals. Never use simulated IDs for a real operation.
11. Produce an advisory GitOps handoff with parent change, proposed creations/retirements and reference remaps. No Terraform source/state is read or changed. The actual owner must reconcile the source of truth.

## Reports and artifacts

One HTML file for each prospective migration, with four tabs: Plan (graphical phase flow, expandable operation previews), Topology (current/projected hierarchy and linked evidence), Issues & preflight (blocking issues and only actionable questions), Evidence (raw technical data, profile and decision records, expected state, recovery). Local files under `snapshots/<timestamp>/` include `saved-plan.json`, `migration-resolutions.json`, `migration-profile.json`, `metadata.json`, `migration-impact.json`, `errors.json`, inventory JSON, and `reports/report.html`. Plan JSON is atomically replaced. Preserve the exact approved plan/fingerprint externally under the team's change process. No cloud backend or LLM.

Legacy `inventory`, `review-plan`, `compile`, `approve`, `preflight` and `compare` remain available for earlier workflows. `plan`, `resolve`, and `apply --dry-run` are the recommended V4.5 path. Legacy per-object review cannot enable writes.

## Offline demo and tests

```sh
python3 examples/demo.py --scenario clean
python3 examples/demo.py --scenario conflict
python3 examples/demo.py --scenario broad-grant
python3 -m unittest discover -s tests -v
```

Synthetic examples create private demo snapshots without Azure or credentials. Demo reports are visibly marked and `saved-plan.json` carries `synthetic_demo: true`; they must never serve as real execution evidence. Test the report and `resolve` workflow against the exact printed demo snapshot. Automated tests cover normal planning, prompt-only exceptions, actual operation changes, snapshot/profile binding, role conditions, runtime identity bindings, conflicts, graph validity, permission failures and report generation.

### Architecture-inspired V4.5 fixtures

`examples/fixtures/example-landing-zone.json` is generated by `examples/build_fixture.py` and contains only fictional IDs, names, rules, permissions and resource inventory. It reproduces a 27-assignment baseline (20 retained, 7 source-specific), a four-member custom lock initiative, a system-assigned identity, two observed grants and pilot/sibling exclusions. The target governance and resource states are invented. The sample deployment template is a nonfunctional placeholder, never suitable for Azure deployment. No real tenant snapshot was copied into this repository.

```sh
python3 examples/architecture_demo.py --scenario all --authorize-demo-grant
python3 examples/architecture_demo.py --scenario compatible
python3 examples/architecture_demo.py --scenario conflict
```

The first command supplies fictional test authorization for eligible broad-grant and retained-role decisions. It only operates against the fixture mock adapter, not Azure. Without that flag, any decision remains outstanding. The scenarios cover compatible target, incoming conflicting location restriction, version-selected custom initiative, shared equivalent definition, narrow grant (no prompt), missing Owner grant, retained identity dependency (blocked), and supported retained local grant replacement. The mock adapter passes the JSON through the same focused collector, compiler, report and dry-run code. No network or Azure CLI is used. Each scenario prints its exact snapshot/report path. `demo-results.json` records actual statuses and operations, and ready scenarios include `dry-run-result.json`. Test the CLI against a ready scenario:

```sh
python3 main.py apply --plan "$SNAPSHOT/saved-plan.json" --dry-run
```

The compatible scenario's 12 requests are previews only: three matching source policies reused, four source policies recreated, four custom member definitions and one initiative created, two grants bound to the new simulated principal, then one parent move. Two sibling subscriptions remain untouched. The versioned variant deliberately blocks on a wildcard version selector instead of cloning an unresolved version. Actual policy definitions, Azure API acceptance, deployment templates and effective grants remain to be verified in live preflight.

## Extending the tool

`azure_client.py`/`focused.py`/`inventory.py`: read adapters and snapshot collection. `scope_checks.py`: topology consistency. `conflicts.py`: static policy expansion/screening. `providers/policy.py` and `providers/rbac.py`: conservative comparison adapters. `engine/strategy.py`: provider registry and candidate ranking; `engine/resource_checks.py`: supported resource-aware restriction screening; `engine/transitions.py`: in-memory operation simulation. `autoplan.py`: orchestration, desired coverage and iterative typed decision replay. `compiler.py`: exact typed ARM previews. `decisions.py`: closed action schemas and exception UI/CLI. `profile.py`: site constraints. `operation_graph.py`: graph invariants. `plan_report.py`: presentation. Keep new object types in the compiler and add an explicit validator, dependency edges, compensating operation, conflict checks and tests. Do not add organization-specific branches or arbitrary shell commands.

V4.5 is an incremental reconciliation layer, not a complete provider rewrite or general policy solver. PIM, Deny Assignments, reservations, quotas, general logical equivalence, arbitrary identity dependencies, staged enforcement, shared-scope placement, and Terraform integration are not implemented. Unsupported version-sensitive relocation remains blocked. Only supported local role replacements are compiled; retained invalid policy references and obsolete retained exemptions still block. Future phase must verify actual live effective access before retirement.

Before V5 execution, implement live write permission checks, source/target membership recheck, GET/compare for every candidate ID, freshness/change lock, external approval, write adapter with allowlisted operations, idempotency, retries including principal replication, journal/resume, expected-vs-actual validation and rollback. Verify PIM, Deny Assignments, reservations/quotas, policy versions and effective applicability, application health and Terraform/GitOps reconciliation. Keep source hierarchy intact. This tool is not an authoritative Azure permission evaluator or a replacement for CAB approval.

Microsoft references: [Management group move and custom role constraints](https://learn.microsoft.com/en-us/azure/governance/management-groups/overview), [Policy effect evaluation](https://learn.microsoft.com/en-us/azure/governance/policy/concepts/effects), [RBAC condition REST API](https://learn.microsoft.com/en-us/azure/role-based-access-control/conditions-role-assignments-rest), [RBAC create REST API](https://learn.microsoft.com/en-us/rest/api/authorization/roleassignments/create).

**Keep all real snapshots, reports, plans, decision evidence, credentials and organization-specific profiles out of public repositories.** `.gitignore` is a safeguard, not a security boundary. Do not commit generated data, use an approved transfer channel, and review `git status` before publishing.

### V4.5.1 — Shared RBAC comparison hotfix

Within the already-validated tenant, compare well-formed ARM role-definition references by role GUID instead of their contextual subscription/management-group/tenant prefixes. Raw IDs and separate definition availability checks are retained. The principal, scope, condition, condition version and delegated identity must still match. Genuine discrepancies remain blocking. Field-level diagnostics are written to `scope-data/shared-roles-comparison.json` (or the corresponding policy/exemption file); keep these snapshots private. This hotfix was validated on synthetic fixtures, not a live tenant. Recollect using `plan`; do not reuse a failed V4.5 snapshot.


### V4.6 — Observability and blocker diagnosis

Default terminal logging is verbose. `--log-level summary` reduces terminal output without losing the full local evidence. Collection events include UTC timestamps, elapsed time, completion status, item counts, stage labels and resolved display names when available; Azure CLI attempt events record duration, retry status and backoff (not environment variables, raw stdout or token payloads). The existing raw inventory and errors remain private.

Each plan writes:

- `collection-log.json`: collection timings, attempts/retries and scope projection milestones (for a fresh inventory).
- `planning-log.txt`: ordered strategy trace, candidate requests, dependencies, phase screening and human-readable explanations.
- `blocker-details.json`: deterministic blocker IDs, categories, original messages, observed objects, role names/permissions/assignable scopes/principal IDs, definition versions/member IDs, exact unresolved policy expansion details, suggested next actions, dependency links.
- `reports/report.html`: the same four-tab workflow, with grouped blocker cards and expandable full evidence.

A finding is grouped as dependent only when a uniquely observed lost system-assigned policy identity maps it to an actual parent blocker. No blocker is suppressed. Unsupported expression evidence identifies retained, source-only, incoming and recreated assignments; baseline origin is not proof of safe future interactions. Incoming broad/admin access detection now uses the same conservative permission-pattern screening as replacement grants, including selected administrative wildcard actions and per-block NotActions. This is not a full effective-access evaluation.

Inspect a historical V4.5/V4.5.1 or V4.6 snapshot without calling Azure or refreshing the plan:

```bash
python3 main.py explain --snapshot /path/to/snapshot
```

`explain` intentionally returns the historical plan exit code (2 if blocked, 3 if decisions required), does not modify the snapshot and is not fresh migration validation. To make a new V4.6 plan, run the usual live `plan` command; for offline planning with a previous compatible snapshot use `plan --snapshot /path/to/snapshot --reset-decisions --non-interactive` if the baseline is still fresh. Back up prior plan/decision files before resetting; stale snapshots must be recollected.

The new `diagnostic-rich` synthetic scenario reproduces seven blocker categories seen during testing: version-selected custom initiative, two dependent identity grants, outgoing administrative grant, unresolved preparation and destination policy expansion, incoming administrative grant. Run `python3 examples/architecture_demo.py --scenario diagnostic-rich`. It produces seven raw blockers grouped into five root findings and two dependents. It uses fictional names/IDs only.

At V4.6, version-preserving relocation was unsupported. V4.8 adds a verified singleton subset and exact administrative decisions; policy analysis remains limited, with no approval bypass, Azure writes or automatic remediation. All logs contain potentially sensitive tenant topology, role/principal IDs or policy details: keep them in the approved environment and share only redacted extracts when troubleshooting.


### V4.7 — Guided terminal output

The default `--log-level verbose` explains each actual collection and planning phase before it runs (What / Why), then shows bounded progress, operation previews and grouped blocker summaries. Phase numbering is for orientation; offline replanning omits collection phases and decision replay can repeat planning phases. `--log-level trace` restores member-level terminal output. `--log-level summary` suppresses phase narration. The saved JSON evidence and full `planning-log.txt` are unchanged in completeness; no blocker is waived. `explain --snapshot PATH` also uses the grouped output by default, without modifying the historical plan. Long policy evidence tables are collapsed in the report.

To demonstrate offline, use `python3 examples/architecture_demo.py --scenario diagnostic-rich` or `--scenario compatible --authorize-demo-grant` (fictional authorization only). Then run `python3 main.py explain --snapshot PATH` or `python3 main.py apply --plan PATH/saved-plan.json --dry-run` on a ready plan. V4.7 remains read-only. Replan older snapshots before apply rehearsal because engine version is fingerprinted.


### V4.8 — Supported version relocation, effect overrides and administrative decisions

**Fresh inventory recommended.** The collector reads the complete paginated `/versions` catalog using the ARM read API for lost custom dependencies with a selector or version metadata, and saves the observed evidence beside each definition. In historical V4.8, the planner supported a **singleton** version catalog only: the base definition and the returned canonical version row must match, the selector (including `1.*.*`) and any reported effective version must match, and all member references must remain available or be safely relocated. The explicit `version` and assignment/member selectors are preserved in candidate request bodies, using the version-capable API. Version metadata alone is not evidence. Missing or multiple versions, divergent bodies, unsupported properties or selectors remain blockers. Future GitOps synchronization of new versions is essential; cloned IDs do not inherit updates to the original definition. Live API acceptance, exact created version/body and effective selector resolution must be checked before assignment and move.

The resolver handles global and initiative-member `policyEffect` overrides with `policyDefinitionReferenceId` `in`/`notIn` selectors. Overlapping different effects, location-dependent selectors, definitionVersion overrides and unresolved expressions remain conservative blockers. The plan reports override-evaluated/changed effect counts in each phase and preserves raw definitions/assignments. This is not a full policy evaluator: a matching current catalog version does not prove effective applicability or compatibility of all Azure rules. No NIST or other retained assignment is changed merely to clear the analyzer.

Eligible outgoing Owner, User Access Administrator and Role Based Access Control Administrator built-in grants are now explicit decisions: preserve the exact observed principal/role at pilot scope, or accept loss of the inherited grant. Incoming eligible exact built-in administrative grants can be accepted as intended inheritance, without writing any role or shared object. Custom administrative role clones, delegated identities, administrative grants to replacement managed identities, and unsupported outgoing conditional grants stay blocked. Supported incoming version-2.0 conditions are included as evidence and remain unchanged. The broad Contributor grant to a replacement policy identity still requires separate explicit authorization. All decisions must be backed by security-owner approval and are fingerprinted to the snapshot. No question is offered while unrelated hard blockers remain. `allow_admin_access_decisions=false` in an approved profile disables the new alternatives.

The V4.7 guided logs are retained, with coverage counts, names on candidate operations, bounded proxy-tunnel retry handling and accurate failure summaries. No corporate proxy bypass or credential logging is introduced by this change. Raw collection evidence remains private.

Run the expanded synthetic scenario (693 fictional initiative members, five verified custom definition/initiative versions, outgoing Owner and incoming RBAC administrator):

```sh
python3 examples/architecture_demo.py --scenario v48-resolvable
python3 examples/architecture_demo.py --scenario v48-resolvable --authorize-demo-grant
python3 examples/architecture_demo.py --scenario v48-multiple-versions --authorize-demo-grant
python3 examples/architecture_demo.py --scenario v48-location-override --authorize-demo-grant
python3 -m unittest discover -s tests -q
```

The first scenario should require three security decisions; the second supplies fictional authorization only and rehearses 13 operations (12 if Owner loss is instead explicitly accepted). Multiple versions and location-dependent override variants remain blocked. These are synthetic data and non-executable ARM previews only; no live QUAL test has been performed.

Microsoft references: [Assignment overrides](https://learn.microsoft.com/en-us/azure/governance/policy/concepts/assignment-structure), [Custom definition versions](https://learn.microsoft.com/en-us/azure/governance/policy/concepts/definition-structure), [Policy version REST APIs](https://learn.microsoft.com/en-us/rest/api/policy-authorization/policy-definition-versions), [Initiative version REST APIs](https://learn.microsoft.com/en-us/rest/api/policy-authorization/policy-set-definition-versions).


### V4.9 — Correct selected policy versions and record specific governance intent

Fresh inventory required to collect the new version evidence. The resolver no longer treats a newer catalog definition as the only possible version. It resolves both the initiative body and the individual member body, in this order: reported effective version; exact selector; matching current catalog body; latest compatible stable version from a complete paginated version catalog for a wildcard selector. The last two are projected catalog-based interpretations, not a live effective-version proof. When needed it fetches the exact `/versions/x.y.z` body, validates its ID, type, version and rule or member payload, and caches by base definition ID and version. A fully validated exact list row can be used if the exact GET is unavailable. Unsupported selectors, missing bodies, conflicting version evidence and unavailable catalogs remain blockers. In V4.9, custom relocation required singleton evidence. V4.13 adds the verified stable multi-version subset. No original shared policy or version selector is changed. The `scope-data/policy-version-analysis.json` file records the evidence and its origin; the report gives counts per analysis phase.

V4.9 also accepts the documented Azure CLI representation `condition: null`, `conditionVersion: null` inside role-definition permission blocks. Null metadata is not an RBAC condition. Actual non-null role-definition conditions remain unsupported for equivalence/cloning. For eligible existing built-in administrative assignments, the operator may authorize the exact same role, principal and (if present) unchanged version-2.0 assignment condition at the pilot subscription scope. No shared source or destination assignment is modified. Incoming administration can be recorded as expected inheritance: no role is created for that principal. A future executor must verify effective access, conditions, PIM, deny assignments, propagation and security approval. Administrative decisions are never automatically approved or carried to another snapshot or tenant.

If the plan is blocked by a separate technical issue, eligible security decisions are now exposed in the HTML report and can be recorded locally with:

```sh
python3 main.py resolve --snapshot "$SNAPSHOT" --include-deferred
```

Select **Preserve exact observed grant at subscription scope** for an approved outgoing Owner grant, and **Accept this specific incoming inherited grant** for approved destination RBAC administration. Check the exact role ID, principal ID, current scope and projected scope; record the authorized reviewer and change-ticket rationale. The local input records an operator decision, not a CAB or security-owner approval by itself. A separate broad Contributor grant to a replacement policy Managed Identity may still need authorization. Unsupported or unrelated blockers remain active. `--non-interactive` still prevents prompts, and no real tenant-specific approval or identifier is embedded in the code.

Synthetic reproduction (29 security-monitoring members + 16 control-framework members + one standalone policy selecting older versions, with CLI-shaped permissions):

```sh
python3 examples/architecture_demo.py --scenario v49-version-mismatch
python3 examples/architecture_demo.py --scenario v49-version-mismatch --authorize-demo-grant
python3 examples/architecture_demo.py --scenario v49-version-missing
python3 examples/architecture_demo.py --scenario v49-conditional-owner --authorize-demo-grant
python3 -m unittest discover -s tests -q
```

The first run exposes three eligible decisions, the second rehearses 13 operations after fictional authorizations. Removing the version evidence recreates exactly 46 unresolved entries per phase. The missing-version variant stays blocked even if the eligible administrative decisions are recorded. The conditional Owner variant verifies that the condition is preserved verbatim. All data is fictional; no live Azure execution or approval is simulated as real. The code remains read-only. Keep snapshots, logs, decision files and company identifiers in the approved environment; never put them in a public repo.

References: [Azure policy assignment version selection](https://learn.microsoft.com/en-us/azure/governance/policy/concepts/assignment-structure), [Policy version REST API](https://learn.microsoft.com/en-us/rest/api/policy-authorization/policy-definition-versions/get-built-in?view=rest-policy-authorization-2025-11-01), [Azure CLI role definition shape](https://learn.microsoft.com/en-us/azure/role-based-access-control/role-definitions), [Built-in administrative role IDs](https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles).

### V4.10 — Inheritance-first scope display and preview policy analysis

Existing equivalent assignments remain at their original ancestor scope. The report distinguishes actual assignment placement, pilot coverage and candidate writes. In V4.10 legacy mode incoming administrative inheritance required a specific decision but created no RBAC grant; V4.13 default proposes it for whole-plan review. For analysis only, numeric versions/selectors with the explicit `-preview` suffix are supported as a separate channel; stable versions never match preview selectors or vice versa. Unknown catalog formats and unverified bodies remain blocked. At V4.10, custom preview/multi-version relocation was not enabled. V4.13 supports a verified stable multi-version subset; custom preview relocation remains unsupported. Collect a fresh snapshot; decisions from older engines must be re-reviewed.


## Definition placement and source retirement

Generate a fresh plan to collect references from the outgoing branch. For source-local custom rules, the collector also reads sibling group children, policy assignments and custom initiatives down to subscription scope. The additional evidence stores reference IDs and incomplete scopes. Review the extra read scope and inventory cost when planning a large branch.

The saved plan, runbook and HTML explain each affected definition in `definition_placement`. Existing coverage stays in place. REUSE selects an available equivalent. SHARE proposes a definition at the nearest verified common management group when consumers remain. It requires owner approval and never publishes to Tenant Root. DUPLICATE keeps a subscription copy when sharing is unsafe or visibility is incomplete. RELOCATE prepares a subscription definition when no remaining consumer was observed. This keeps it accessible on both sides of the move.

After verification, review the target catalog candidate if the old group is retiring. Publishing at the destination, switching other consumers, retiring temporary or source definitions and deleting empty groups are separate owner-reviewed follow-ups. No deletion is authorized by a child count. Check historical versions, automation, effective access, quotas and rollback dependencies before any retirement. Regenerate old saved plans before rehearsal.
