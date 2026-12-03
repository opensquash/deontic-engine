# DevSecOps Release Gates Pack

## Overview

`devsecops-release-gates` is an `operational_rule` Domain Pack for CI/CD and release gating (`v1.0.0`) that enforces safe shell execution, deterministic coverage/vulnerability/approval release thresholds, interactive `force_ask` human confirmation on production deployments, and automated `PostToolUse` discharge of rollback contrary-to-duty (CTD) and pipeline-freeze sanction duties `[pack.json:description]`.

| Manifest Field | Value | Source |
|---|---|---|
| `schema_version` | `1.0.0` | `[pack.json:schema_version]` |
| `pack_id` | `devsecops-release-gates` | `[pack.json:pack_id]` |
| `version` | `1.0.0` | `[pack.json:version]` |
| `title` | `DevSecOps Release Gates Pack` | `[pack.json:title]` |
| `provenance_mode` | `operational_rule` | `[pack.json:provenance_mode]` |
| `version_status` | `operational_rule` | `[pack.json:version_status]` |
| `ontology` | `ontology.json` | `[pack.json:ontology]` |
| `atoms` | `atoms.json` (`schema_version: 3.0.0`, `catalog_id: devsecops-release-gates-catalog`) | `[pack.json:atoms]`, `[atoms.json:catalog_id]` |
| `provenance_authority` | `DevSecOps Release Gate Policy` (`version_status: operational_rule`) | `[atoms.json:provenance_authority]` |
| `default_unresolved_policy` | `deny` | `[pack.json:default_unresolved_policy]` |
| `default_hit_policy` | `collect` | `[pack.json:default_hit_policy]` |
| `depends_on` | None declared | `[pack.json]` |

## Interface

### Ontology & Namespace (`ontology.json`)

- **Ontology ID:** `devsecops-release-gates-ontology` (`schema_version: 1.0.0`) `[ontology.json:ontology_id]`
- **Namespace Prefix / IRI:** `devsec` -> `https://example.org/deontic/devsec#` `[ontology.json:namespace_prefix]`, `[ontology.json:namespace_iri]`
- **Source Note:** Generic CI/CD and release gating domain ontology `[ontology.json:source_note]`.

#### Class Hierarchies (`[ontology.json:classes]`)

| Class IRI | Label | `subClassOf` |
|---|---|---|
| `devsec:Action` | Pipeline Action | `[]` (root) |
| `devsec:RunTests` | Run Automated Tests | `["devsec:Action"]` |
| `devsec:DestructiveShell` | Destructive Shell Execution | `["devsec:Action"]` |
| `devsec:ProdDeploy` | Production Deployment | `["devsec:Action"]` |
| `devsec:RollbackDeploy` | Rollback Deployment | `["devsec:Action"]` |
| `devsec:Resource` | Pipeline Resource | `[]` (root) |
| `devsec:WorkspaceCode` | Workspace Source Code | `["devsec:Resource"]` |
| `devsec:SystemPath` | System Filesystem Path | `["devsec:Resource"]` |
| `devsec:ProdEnv` | Production Environment | `["devsec:Resource"]` |

#### Trusted Issuers (`[ontology.json:trusted_issuers]`)

| Issuer Key | DID | Roles |
|---|---|---|
| `devsec:ReleaseApprover` | `did:example:devsec-release-approver` | `["ReleaseManager", "SecurityReviewer"]` |

### Deontic Atoms (`[atoms.json:atoms]`, 9 atoms, `source_doc: DEVSEC-OPS-1`)

None of the atoms in this pack declare `decision_outputs` or `waives_atom_ids`.

| Atom ID | Modality (`Op`) | Actor | Action / Resource Scope | Guards, Predicates, Precedence & Triggers | Source |
|---|---|---|---|---|---|
| `devsec:F-DESTRUCTIVE-CMD` | `PROHIBITED` (`F`) | `AutomationAgent` | `devsec:DestructiveShell` / `devsec:SystemPath` | `sealed: true`; `require_deterministic_facts: true`; `reciprocal_binding`: `binds_requester: true`, `risk_level: high` | `[atoms.json:devsec:F-DESTRUCTIVE-CMD]` |
| `devsec:F-PROD-GATE-FAIL` | `PROHIBITED` (`F`) | `ReleasePipeline` | `devsec:ProdDeploy` / `devsec:ProdEnv` | `sealed: false`; `context_predicates`: `coverage_pct lt 80` (`missing_policy: false`); `reciprocal_binding`: `binds_requester: false`, `risk_level: medium` | `[atoms.json:devsec:F-PROD-GATE-FAIL]` |
| `devsec:P-PROD-DEPLOY` | `PERMITTED` (`P`) | `ReleaseManager` | `devsec:ProdDeploy` / `devsec:ProdEnv` | `verdict_override: force_ask`; `priority_over: ["devsec:F-PROD-GATE-FAIL"]`; `trusted_issuer_role: devsec:ReleaseApprover`; `required_facts: ["change_ticket_verified"]`; `context_predicates`: `coverage_pct gte 80`, `critical_vulns eq 0`, `approvals_count gte 2`; `reciprocal_binding`: `binds_requester: false`, `risk_level: medium` | `[atoms.json:devsec:P-PROD-DEPLOY]` |
| `devsec:P-RUN-TESTS` | `PERMITTED` (`P`) | `AutomationAgent` | `devsec:RunTests` / `devsec:WorkspaceCode` | No extra predicates/facts; `reciprocal_binding`: `binds_requester: false`, `risk_level: none` | `[atoms.json:devsec:P-RUN-TESTS]` |
| `devsec:P-ROLLBACK` | `PERMITTED` (`P`) | `ReleaseResponder` | `devsec:RollbackDeploy` / `devsec:ProdEnv` | No extra predicates/facts; `reciprocal_binding`: `binds_requester: false`, `risk_level: none` | `[atoms.json:devsec:P-ROLLBACK]` |
| `devsec:O-SIGNED-ARTIFACT` | `OBLIGATORY` (`O`) | `ReleasePipeline` | `devsec:ProdDeploy` / `devsec:ProdEnv` | Verify cryptographic artifact provenance signature prior to deployment; `reciprocal_binding`: `binds_requester: false`, `risk_level: medium` | `[atoms.json:devsec:O-SIGNED-ARTIFACT]` |
| `devsec:C-PROD-CHANGE-FREEZE` | `CONDITIONAL` (`C`) | `ReleaseManager` | `devsec:ProdDeploy` / `devsec:ProdEnv` | `required_facts: ["change_ticket_verified"]`; `reciprocal_binding`: `binds_requester: false`, `risk_level: medium` | `[atoms.json:devsec:C-PROD-CHANGE-FREEZE]` |
| `devsec:CTD-ROLLBACK` | `CONTRARY_TO_DUTY` (`CTD`) | `ReleaseResponder` | Triggered on violation | `ctd_on_violation_of: ["devsec:F-DESTRUCTIVE-CMD", "devsec:F-PROD-GATE-FAIL"]`; `reciprocal_binding`: `binds_requester: true`, `risk_level: high` | `[atoms.json:devsec:CTD-ROLLBACK]` |
| `devsec:S-FREEZE-PIPELINE` | `SANCTION` (`S`) | `SecurityReviewer` | Triggered on violation | `ctd_on_violation_of: ["devsec:F-DESTRUCTIVE-CMD", "devsec:F-PROD-GATE-FAIL"]`; `reciprocal_binding`: `binds_requester: true`, `risk_level: high` | `[atoms.json:devsec:S-FREEZE-PIPELINE]` |

### Tool Mappings (`[pack.json:tool_mappings]`, 4 rules)

| `rule_id` | `tool_name` | `action_class` | `default_resource_class` | `arg_patterns` |
|---|---|---|---|---|
| `safe-test-cmd` | `run_command` | `devsec:RunTests` | `devsec:WorkspaceCode` | `CommandLine` matches `^(?:bun\|npm\|pytest\|cargo)\s+test\b` |
| `destructive-rm` | `run_command` | `devsec:DestructiveShell` | `devsec:SystemPath` | `CommandLine` matches `(?:^\|\s)rm\s+-rf\b` |
| `rollback-tool` | `rollback_deployment` | `devsec:RollbackDeploy` | `devsec:ProdEnv` | None |
| `deploy-prod-tool` | `deploy_prod` | `devsec:ProdDeploy` | `devsec:ProdEnv` | None |

### Discharge Matchers (`[pack.json:discharge_matchers]`, 1 matcher)

| `matcher_id` | `tool_name` | `require_no_error` | `discharges_atom_ids` | Behavior |
|---|---|---|---|---|
| `dm-rollback-ctd` | `rollback_deployment` | `true` | `["devsec:CTD-ROLLBACK", "devsec:S-FREEZE-PIPELINE"]` | Discharges rollback CTD and pipeline freeze sanction when `rollback_deployment` succeeds without error `[pack.json:discharge_matchers]`. |

## Invariants

- **Unoverridable Sealed Prohibition (`INV-03`, `INV-06`):** `devsec:F-DESTRUCTIVE-CMD` is marked `sealed: true` and `require_deterministic_facts: true`, preventing any intra-pack or overlay `priority_over` rule or advisory probe from bypassing the `rm -rf` ban `[atoms.json:devsec:F-DESTRUCTIVE-CMD]`.
- **Scoped Intra-Pack Precedence (`INV-02`):** Only `devsec:P-PROD-DEPLOY` declares `priority_over` (`["devsec:F-PROD-GATE-FAIL"]`), targeting a non-sealed prohibition (`sealed: false`) and requiring a `devsec:ReleaseApprover` credential, the `change_ticket_verified` fact (note: `require_deterministic_facts` is not set on this atom), and all three numeric thresholds (`coverage_pct >= 80`, `critical_vulns == 0`, `approvals_count >= 2`) while enforcing `verdict_override: force_ask` `[atoms.json:devsec:P-PROD-DEPLOY]`, `[atoms.json:devsec:F-PROD-GATE-FAIL]`.
- **Fail-Closed Unresolved Policy & Collect Hit Policy:** Unresolved facts or guards default to `deny`, and `default_hit_policy` is `collect` `[pack.json:default_unresolved_policy]`, `[pack.json:default_hit_policy]`.
- **CTD & Sanction Violation Escalation with Verified Discharge:** Violations of `devsec:F-DESTRUCTIVE-CMD` or `devsec:F-PROD-GATE-FAIL` activate both `devsec:CTD-ROLLBACK` and `devsec:S-FREEZE-PIPELINE` (scoped explicitly to `devsec:*` prohibitions so stacking with other domain packs does not cross-fire on unrelated denials); both are discharged only by an error-free `rollback_deployment` call matching `dm-rollback-ctd` `[atoms.json:devsec:CTD-ROLLBACK]`, `[atoms.json:devsec:S-FREEZE-PIPELINE]`, `[pack.json:discharge_matchers]`.
- **Non-Quarantined Provenance (`INV-01`):** Manifest, catalog root, and all 9 atoms declare `provenance_mode: operational_rule`; manifest, `provenance_authority`, and all 9 atoms declare `version_status: operational_rule` `[pack.json:provenance_mode,version_status]`, `[atoms.json:provenance_mode,provenance_authority]`.

## Side Effects

None (declarative JSON policy pack; read-only input to the Deontic Decision Engine).

## Verification

Run from the repository root:

```bash
bun run src/adapters/cli.ts validate-pack --pack ./packs/devsecops-release-gates --strict-completeness
bun run src/adapters/cli.ts verify-invariant --pack ./packs/devsecops-release-gates
bun test
```
