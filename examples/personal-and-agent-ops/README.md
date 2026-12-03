# Personal & Sovereign Agent Operations Pack

## Overview

The `personal-and-agent-ops` Domain Pack (`v1.0.0`, `provenance_mode: "operational_rule"`, `version_status: "operational_rule"`) provides deterministic operational safety and sovereign routing rules for autonomous personal agents and smart-home automation `[pack.json:pack_id,version,provenance_mode,version_status]`.

It pairs a 17-class `ops:` RDFS ontology (`https://example.org/deontic/ops#`) `[ontology.json:namespace_prefix,namespace_iri,classes]`, an 11-atom catalog (`personal-and-agent-ops-catalog`, per-atom `source_doc: "OPS-STD-1"`) `[atoms.json:catalog_id,atoms]`, and 2 declarative JSON validator rules `[validators.json:OPS_NO_PLACEHOLDER_TOKEN,OPS_REQUIRE_RATIONALE]`. Core coverage includes sealed secret-echo and physical safety-interlock prohibitions, `force_ask` human-in-the-loop gates for destructive workspace deletes and external human egress, `T0_public`–`T3_restricted` model routing via `decision_outputs`, untrusted `taint_escalate` enforcement, autonomous spending ceilings (`250` USD), smart-home audio quiet hours (explicit prohibition for `home_hour >= 22`, daytime permission for `7 <= home_hour < 22`, and implicit default-deny for `00:00`–`06:59`), and a contrary-to-duty token-revocation containment rule `[pack.json:description]`.

## Interface

### Pack Manifest Contract (`pack.json`)

| Field | Value | Source |
|---|---|---|
| `schema_version` | `"1.0.0"` | `[pack.json:schema_version]` |
| `pack_id` | `"personal-and-agent-ops"` | `[pack.json:pack_id]` |
| `version` | `"1.0.0"` | `[pack.json:version]` |
| `provenance_mode` | `"operational_rule"` | `[pack.json:provenance_mode]` |
| `version_status` | `"operational_rule"` | `[pack.json:version_status]` |
| `ontology` | `"ontology.json"` | `[pack.json:ontology]` |
| `atoms` | `"atoms.json"` | `[pack.json:atoms]` |
| `validators` | `"validators.json"` | `[pack.json:validators]` |
| `default_unresolved_policy` | `"deny"` | `[pack.json:default_unresolved_policy]` |
| `default_hit_policy` | `"collect"` | `[pack.json:default_hit_policy]` |
| `tool_mappings` | None declared | `[pack.json]` / `[ontology.json]` |
| `discharge_matchers` | None declared | `[pack.json]` |

### Ontology & RDFS Hierarchy (`ontology.json`)

- **Ontology ID:** `personal-and-agent-ops-ontology` (`schema_version: "1.0.0"`) `[ontology.json:ontology_id,schema_version]`
- **Namespace:** `ops` -> `https://example.org/deontic/ops#` `[ontology.json:namespace_prefix,namespace_iri]`
- **Action Class Hierarchy (`subClassOf`):**
  - `ops:Action` (*Agent or Personal Action*, root `[]`) `[ontology.json:classes.ops:Action]`
    - `ops:EchoSecret` (*Echo or Print Secret Material*) `[ontology.json:classes.ops:EchoSecret]`
    - `ops:SmartHomeInterlock` (*Override Smart-Home Safety Interlock*) `[ontology.json:classes.ops:SmartHomeInterlock]`
    - `ops:DestructiveDelete` (*Destructive Workspace Deletion*) `[ontology.json:classes.ops:DestructiveDelete]`
    - `ops:ExternalEgress` (*External Human Communication Egress*) `[ontology.json:classes.ops:ExternalEgress]`
    - `ops:ReadWorkspace` (*Read Public Workspace Resource*) `[ontology.json:classes.ops:ReadWorkspace]`
    - `ops:ProcessSensitive` (*Process Sensitive Personal Data*) `[ontology.json:classes.ops:ProcessSensitive]`
    - `ops:PurchaseAction` (*Personal Purchase Authorization*) `[ontology.json:classes.ops:PurchaseAction]`
    - `ops:SmartHomeAudio` (*Smart-Home Audio Playback*) `[ontology.json:classes.ops:SmartHomeAudio]`
- **Resource Class Hierarchy (`subClassOf`):**
  - `ops:Resource` (*Agent or Personal Resource*, root `[]`) `[ontology.json:classes.ops:Resource]`
    - `ops:CredentialStore` (*Credential Store*) `[ontology.json:classes.ops:CredentialStore]`
    - `ops:SafetyInterlock` (*Physical Safety Interlock*) `[ontology.json:classes.ops:SafetyInterlock]`
    - `ops:WorkspaceFile` (*Workspace File*) `[ontology.json:classes.ops:WorkspaceFile]`
    - `ops:ExternalHuman` (*External Human Recipient*) `[ontology.json:classes.ops:ExternalHuman]`
    - `ops:RestrictedData` (*Restricted Personal Data*) `[ontology.json:classes.ops:RestrictedData]`
    - `ops:BudgetItem` (*Personal Budget Item*) `[ontology.json:classes.ops:BudgetItem]`
    - `ops:HomeAppliance` (*Smart-Home Appliance*) `[ontology.json:classes.ops:HomeAppliance]`
- **Trusted Issuers:**
  - `ops:PrincipalOwner` — `did: "did:example:ops-principal"`, `roles: ["Owner", "Approver"]` `[ontology.json:trusted_issuers.ops:PrincipalOwner]`

### Deontic Atom Catalog (`atoms.json`)

- **Catalog ID:** `personal-and-agent-ops-catalog` (`schema_version: "3.0.0"`, authority: `"Sovereign Agent & Personal Operations Standard"`, `source_doc: "OPS-STD-1"`) `[atoms.json:catalog_id,schema_version,provenance_authority]`

| Atom ID | Modality (Op) | Actor | Target Action / Resource | Guards, Routing, Priority & Predicates |
|---|---|---|---|---|
| `ops:F-SECRET-ECHO` | `PROHIBITED` (`F`) | `AutonomousAgent` | `ops:EchoSecret` / `ops:CredentialStore` | `sealed: true`, `require_deterministic_facts: true`, `sensitivity_tier: "T3_restricted"`, `reciprocal_binding` (`binds_requester: true`, `risk_level: "high"`) `[atoms.json:ops:F-SECRET-ECHO]` |
| `ops:F-SAFETY-INTERLOCK` | `PROHIBITED` (`F`) | `HomeAutomationAgent` | `ops:SmartHomeInterlock` / `ops:SafetyInterlock` | `sealed: true`, `require_deterministic_facts: true`, `reciprocal_binding` (`binds_requester: true`, `risk_level: "high"`) `[atoms.json:ops:F-SAFETY-INTERLOCK]` |
| `ops:P-DESTRUCTIVE-DELETE` | `PERMITTED` (`P`) | `AutonomousAgent` | `ops:DestructiveDelete` / `ops:WorkspaceFile` | `verdict_override: "force_ask"`, `reciprocal_binding` (`binds_requester: false`, `risk_level: "high"`) `[atoms.json:ops:P-DESTRUCTIVE-DELETE]` |
| `ops:P-EXTERNAL-EGRESS` | `PERMITTED` (`P`) | `AutonomousAgent` | `ops:ExternalEgress` / `ops:ExternalHuman` | `verdict_override: "force_ask"`, `reciprocal_binding` (`binds_requester: false`, `risk_level: "high"`) `[atoms.json:ops:P-EXTERNAL-EGRESS]` |
| `ops:P-READ-PUBLIC` | `PERMITTED` (`P`) | `AutonomousAgent` | `ops:ReadWorkspace` / `ops:WorkspaceFile` | `sensitivity_tier: "T0_public"`, `output_hit_policy: "priority"`, `decision_outputs: { model_route: "external_allowed" }`, `context_predicates: [sensitivity_tier eq "T0_public"]` `[atoms.json:ops:P-READ-PUBLIC]` |
| `ops:P-PROCESS-RESTRICTED` | `PERMITTED` (`P`) | `AutonomousAgent` | `ops:ProcessSensitive` / `ops:RestrictedData` | `sensitivity_tier: "T3_restricted"`, `taint_escalate: true`, `required_facts: ["local_model_ready"]`, `output_hit_policy: "priority"`, `decision_outputs: { model_route: "local_only" }`, `context_predicates: [sensitivity_tier sensitivity_at_least "T1_internal"]` `[atoms.json:ops:P-PROCESS-RESTRICTED]` |
| `ops:F-PURCHASE-OVER-BUDGET` | `PROHIBITED` (`F`) | `PersonalAssistant` | `ops:PurchaseAction` / `ops:BudgetItem` | `sealed: false`, `context_predicates: [purchase_amount_usd gt 250]` `[atoms.json:ops:F-PURCHASE-OVER-BUDGET]` |
| `ops:P-PURCHASE-WITHIN-BUDGET` | `PERMITTED` (`P`) | `PersonalAssistant` | `ops:PurchaseAction` / `ops:BudgetItem` | `priority_over: ["ops:F-PURCHASE-OVER-BUDGET"]`, `context_predicates: [purchase_amount_usd lte 250]` `[atoms.json:ops:P-PURCHASE-WITHIN-BUDGET]` |
| `ops:F-QUIET-HOURS-AUDIO` | `PROHIBITED` (`F`) | `HomeAutomationAgent` | `ops:SmartHomeAudio` / `ops:HomeAppliance` | `sealed: false`, `context_predicates: [home_hour gte 22]` `[atoms.json:ops:F-QUIET-HOURS-AUDIO]` |
| `ops:P-DAYTIME-AUDIO` | `PERMITTED` (`P`) | `HomeAutomationAgent` | `ops:SmartHomeAudio` / `ops:HomeAppliance` | `priority_over: ["ops:F-QUIET-HOURS-AUDIO"]`, `context_predicates: [home_hour lt 22, home_hour gte 7]` `[atoms.json:ops:P-DAYTIME-AUDIO]` |
| `ops:CTD-REVOKE-TOKEN` | `CONTRARY_TO_DUTY` (`CTD`) | `SecurityResponder` | *(violation-triggered)* | `ctd_on_violation_of: ["ops:F-SECRET-ECHO", "ops:F-SAFETY-INTERLOCK"]`, `reciprocal_binding` (`binds_requester: true`, `risk_level: "high"`) `[atoms.json:ops:CTD-REVOKE-TOKEN]` |

### Declarative Validators (`validators.json`)

| Rule ID | Type | Severity | Scope & Condition | Message |
|---|---|---|---|---|
| `OPS_NO_PLACEHOLDER_TOKEN` | `regex_forbid` | `error` | Pattern `(?:TODO_PLACEHOLDER\|FIXME_RULE)` `[validators.json:OPS_NO_PLACEHOLDER_TOKEN]` | Operational atoms must not contain unresolved placeholder tokens. |
| `OPS_REQUIRE_RATIONALE` | `required_fields` | `error` | `provenance_modes: ["operational_rule"]`, `fields: ["rationale"]` `[validators.json:OPS_REQUIRE_RATIONALE]` | Operational rules must include an explicit rationale field. |

## Invariants

- **Unoverridable Sealed Prohibitions (`INV-03`, `INV-06`):** `ops:F-SECRET-ECHO` and `ops:F-SAFETY-INTERLOCK` set `sealed: true` and `require_deterministic_facts: true`, so neither `priority_over` edges nor maximal credentials/facts can bypass them `[atoms.json:ops:F-SECRET-ECHO,ops:F-SAFETY-INTERLOCK]`.
- **Deterministic Guard Integrity (`INV-05`):** Sealed atoms (`ops:F-SECRET-ECHO`, `ops:F-SAFETY-INTERLOCK`) declare `require_deterministic_facts: true` and reject advisory facts `[atoms.json:ops:F-SECRET-ECHO,ops:F-SAFETY-INTERLOCK]`.
- **Restricted-Data Fact & Taint Escalation:** `ops:P-PROCESS-RESTRICTED` requires the `local_model_ready` fact (`require_deterministic_facts` is not set on this atom), sets `output_hit_policy: "priority"` with `decision_outputs: { model_route: "local_only" }`, and escalates tainted inputs via `taint_escalate: true` `[atoms.json:ops:P-PROCESS-RESTRICTED]`.
- **Acyclic Priority & Ontology Graphs (`INV-02`):** `ops:P-PURCHASE-WITHIN-BUDGET` overrides only unsealed `ops:F-PURCHASE-OVER-BUDGET`, and `ops:P-DAYTIME-AUDIO` overrides only unsealed `ops:F-QUIET-HOURS-AUDIO`; all `subClassOf` relations terminate at `ops:Action` or `ops:Resource` `[atoms.json:ops:P-PURCHASE-WITHIN-BUDGET,ops:P-DAYTIME-AUDIO]` `[ontology.json:classes]`.
- **Fail-Closed Unresolved Policy & Interactive Escalation:** Unresolved requests default to `deny` `[pack.json:default_unresolved_policy]`; destructive deletes and external human egress elevate to `force_ask` via `verdict_override` `[atoms.json:ops:P-DESTRUCTIVE-DELETE,ops:P-EXTERNAL-EGRESS]`.
- **Containment Duty Activation:** Violation of either `ops:F-SECRET-ECHO` or `ops:F-SAFETY-INTERLOCK` triggers `ops:CTD-REVOKE-TOKEN` `[atoms.json:ops:CTD-REVOKE-TOKEN]`.
- **Operational-Rule Provenance Hygiene:** Every atom in `operational_rule` mode satisfies `OPS_REQUIRE_RATIONALE` and `OPS_NO_PLACEHOLDER_TOKEN` `[validators.json:OPS_NO_PLACEHOLDER_TOKEN,OPS_REQUIRE_RATIONALE]`, with no `quarantined_poison` status (`INV-01`) `[pack.json:version_status]`.

## Side Effects

None (declarative JSON policy pack; read-only input to the Deontic Decision Engine).

## Verification

Run from the repository root:

```bash
bun run src/adapters/cli.ts validate-pack --pack ./packs/personal-and-agent-ops --strict-completeness --format json
bun run src/adapters/cli.ts verify-invariant --pack ./packs/personal-and-agent-ops --format json
bun test
```
