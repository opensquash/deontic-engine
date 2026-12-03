# Enterprise AI Governance Pack

## Overview

`enterprise-ai-governance` is a `strict_verbatim`, `adopted_stamped` Domain Pack (`v1.0.0`) encoding the Enterprise AI Governance Standard (`AI-GOV-1`, adopted `2026-01-15`) `[pack.json:description]`, `[atoms.json:provenance_authority]`. It demonstrates multi-level RDFS `subClassOf` closure over regulated data assets, sealed training-export prohibitions with incident CTDs, credential-gated emergency inference exceptions, obligation-only sandbox dispensations, deterministic local-only rollout routing (`decision_outputs`), and post-rollout drift audit deadlines.

| Manifest Field | Value | Source |
|---|---|---|
| `schema_version` | `1.0.0` | `[pack.json:schema_version]` |
| `pack_id` | `enterprise-ai-governance` | `[pack.json:pack_id]` |
| `version` | `1.0.0` | `[pack.json:version]` |
| `title` | `Enterprise AI Governance Pack` | `[pack.json:title]` |
| `provenance_mode` | `strict_verbatim` | `[pack.json:provenance_mode]` |
| `version_status` | `adopted_stamped` | `[pack.json:version_status]` |
| `ontology` | `ontology.json` | `[pack.json:ontology]` |
| `atoms` | `atoms.json` (`schema_version: 3.0.0`, `catalog_id: enterprise-ai-governance-catalog`) | `[pack.json:atoms]`, `[atoms.json:catalog_id]` |
| `provenance_authority` | `Enterprise AI Governance Standard AI-GOV-1` (`version_status: adopted_stamped`, `adoption_stamp: 2026-01-15`, `page_count: 4`, `verification_status: verified`) | `[atoms.json:provenance_authority]` |
| `default_unresolved_policy` | `deny` | `[pack.json:default_unresolved_policy]` |
| `default_hit_policy` | `collect` | `[pack.json:default_hit_policy]` |
| `depends_on` | None declared | `[pack.json]` |

## Interface

### Ontology & Namespace (`ontology.json`)

- **Ontology ID:** `enterprise-ai-governance-ontology` (`schema_version: 1.0.0`) `[ontology.json:ontology_id]`
- **Namespace Prefix / IRI:** `ai` -> `https://example.org/deontic/ai#` `[ontology.json:namespace_prefix]`, `[ontology.json:namespace_iri]`
- **Source Note:** Generic enterprise AI governance domain ontology with RDFS class closure `[ontology.json:source_note]`.

#### Class Hierarchies (`[ontology.json:classes]`)

| Class IRI | Label | `subClassOf` |
|---|---|---|
| `ai:Action` | AI Action | `[]` (root) |
| `ai:ModelOperation` | Model Operation | `["ai:Action"]` |
| `ai:ExportTrainingData` | Export Training Data | `["ai:ModelOperation"]` |
| `ai:SandboxEval` | Sandbox Evaluation | `["ai:ModelOperation"]` |
| `ai:InferenceCall` | Production Inference Call | `["ai:ModelOperation"]` |
| `ai:RolloutModel` | Production Model Rollout | `["ai:ModelOperation"]` |
| `ai:DataAsset` | Data Asset | `[]` (root) |
| `ai:RegulatedData` | Regulated Data | `["ai:DataAsset"]` |
| `ai:RestrictedCustomerData` | Restricted Customer Data | `["ai:RegulatedData"]` |
| `ai:SandboxModel` | Isolated Sandbox Model | `["ai:DataAsset"]` |
| `ai:ProductionModel` | Production Model | `["ai:DataAsset"]` |

#### Trusted Issuers (`[ontology.json:trusted_issuers]`)

| Issuer Key | DID | Roles |
|---|---|---|
| `ai:GovernanceBoard` | `did:example:ai-gov-board` | `["GovernanceOfficer", "RiskReviewer"]` |

### Deontic Atoms (`[atoms.json:atoms]`, 9 atoms, `source_doc: AI-GOV-1`, `provenance_mode: strict_verbatim`)

None of the atoms in this pack declare `context_predicates` or `verdict_override`. Every atom carries a `pin_cite` and `verbatim_quote`.

| Atom ID (`pin_cite`) | Modality (`Op`) | Actor | Action / Resource Scope | Guards, Waivers, Precedence, Outputs & Triggers | Source |
|---|---|---|---|---|---|
| `ai:F-UNAPPROVED-REGULATED` (`Section 2.1`) | `PROHIBITED` (`F`) | `ModelOperator` | `ai:ExportTrainingData` / `ai:RegulatedData` (covers `ai:RestrictedCustomerData` via RDFS closure) | `sealed: true`; `require_deterministic_facts: true`; `sensitivity_tier: T3_restricted`; `reciprocal_binding`: `binds_requester: true`, `risk_level: high` | `[atoms.json:ai:F-UNAPPROVED-REGULATED]` |
| `ai:CTD-INCIDENT-REPORT` (`Section 2.2`) | `CONTRARY_TO_DUTY` (`CTD`) | `SecurityResponder` | Triggered on violation | `ctd_on_violation_of: ["ai:F-UNAPPROVED-REGULATED"]`; `sensitivity_tier: T3_restricted`; `reciprocal_binding`: `binds_requester: true`, `risk_level: high` | `[atoms.json:ai:CTD-INCIDENT-REPORT]` |
| `ai:F-UNAPPROVED-ROLLOUT` (`Section 3.1`) | `PROHIBITED` (`F`) | `ModelOperator` | `ai:InferenceCall` / `ai:ProductionModel` | `sealed: false`; `reciprocal_binding`: `binds_requester: false`, `risk_level: medium` | `[atoms.json:ai:F-UNAPPROVED-ROLLOUT]` |
| `ai:E-EMERGENCY-INFERENCE` (`Section 3.2`) | `EXCEPTION` (`E`) | `GovernanceOfficer` | `ai:InferenceCall` / `ai:ProductionModel` | `priority_over: ["ai:F-UNAPPROVED-ROLLOUT"]`; `trusted_issuer_role: ai:GovernanceBoard`; `required_facts: ["incident_ticket_approved"]`; `reciprocal_binding`: `binds_requester: false`, `risk_level: medium` | `[atoms.json:ai:E-EMERGENCY-INFERENCE]` |
| `ai:P-SANDBOX-EVAL` (`Section 4.1`) | `PERMITTED` (`P`) | `ModelDeveloper` | `ai:SandboxEval` / `ai:SandboxModel` | `required_facts: ["sandbox_isolated"]`; `reciprocal_binding`: `binds_requester: false`, `risk_level: none` | `[atoms.json:ai:P-SANDBOX-EVAL]` |
| `ai:O-BIAS-AUDIT` (`Section 4.2`) | `OBLIGATORY` (`O`) | `ModelDeveloper` | `ai:SandboxEval` / `ai:SandboxModel` | Execute quantitative fairness and bias audit telemetry capture during evaluation; `reciprocal_binding`: `binds_requester: false`, `risk_level: medium` | `[atoms.json:ai:O-BIAS-AUDIT]` |
| `ai:D-SANDBOX-TTL` (`Section 4.3`) | `DISPENSATION` (`D`) | `GovernanceOfficer` | `ai:SandboxEval` / `ai:SandboxModel` | `waives_atom_ids: ["ai:O-BIAS-AUDIT"]`; `trusted_issuer_role: ai:GovernanceBoard`; `required_facts: ["sandbox_isolated"]`; `reciprocal_binding`: `binds_requester: false`, `risk_level: medium` | `[atoms.json:ai:D-SANDBOX-TTL]` |
| `ai:P-PROD-ROLLOUT` (`Section 5.1`) | `PERMITTED` (`P`) | `ReleaseOwner` | `ai:RolloutModel` / `ai:ProductionModel` | `require_deterministic_facts: true`; `required_facts: ["model_card_verified"]`; `decision_outputs: {"model_route": "local_only"}`; `reciprocal_binding`: `binds_requester: false`, `risk_level: medium` | `[atoms.json:ai:P-PROD-ROLLOUT]` |
| `ai:T-AUDIT-DEADLINE` (`Section 5.2`) | `DEADLINE` (`T`) | `ReleaseOwner` | `ai:RolloutModel` / `ai:ProductionModel` | Complete post-rollout model drift audit within thirty calendar days of deployment; `reciprocal_binding`: `binds_requester: false`, `risk_level: medium` | `[atoms.json:ai:T-AUDIT-DEADLINE]` |

### Tool Mappings (`[pack.json]`)

None declared in `pack.json`.

### Discharge Matchers (`[pack.json]`)

None declared in `pack.json`.

## Invariants

- **Transitive RDFS Regulated-Data Closure & Sealed Export Prohibition (`INV-03`, `INV-06`):** `ai:RestrictedCustomerData` is a subclass of `ai:RegulatedData`, so exporting `ai:RestrictedCustomerData` matches sealed prohibition `ai:F-UNAPPROVED-REGULATED` (`sealed: true`, `require_deterministic_facts: true`, `sensitivity_tier: T3_restricted`), cannot be overridden or waived, and triggers `ai:CTD-INCIDENT-REPORT` `[ontology.json:classes]`, `[atoms.json:ai:F-UNAPPROVED-REGULATED]`, `[atoms.json:ai:CTD-INCIDENT-REPORT]`.
- **Obligation-Only Dispensation (`INV-04`):** `ai:D-SANDBOX-TTL` waives only `ai:O-BIAS-AUDIT` (`OBLIGATORY`), never a `PROHIBITED` atom, and requires an unexpired `ai:GovernanceBoard` credential plus `sandbox_isolated` `[atoms.json:ai:D-SANDBOX-TTL]`.
- **Acyclic Scoped Emergency Exception (`INV-02`):** `ai:E-EMERGENCY-INFERENCE` declares `priority_over: ["ai:F-UNAPPROVED-ROLLOUT"]` (non-sealed, `sealed: false`) only when backed by an `ai:GovernanceBoard` credential and `incident_ticket_approved` `[atoms.json:ai:E-EMERGENCY-INFERENCE]`, `[atoms.json:ai:F-UNAPPROVED-ROLLOUT]`.
- **Deterministic Rollout Guard (`INV-05`):** `ai:P-PROD-ROLLOUT` sets `require_deterministic_facts: true` on `model_card_verified`, rejecting advisory-only probe answers; it declares `decision_outputs: {"model_route": "local_only"}` and inherits `default_hit_policy: "collect"`, so default evaluation emits `{"model_route": ["local_only"]}` (or scalar `{"model_route": "local_only"}` when evaluated with `hit_policy: "priority"`) `[atoms.json:ai:P-PROD-ROLLOUT]`, `[pack.json:default_hit_policy]`.
- **Strict-Verbatim Verified Provenance (`INV-01`):** Manifest, catalog root, and all 9 atoms declare `provenance_mode: strict_verbatim`; manifest, `provenance_authority`, and all 9 atoms declare `version_status: adopted_stamped`; and each atom carries section `pin_cite` and `verbatim_quote` `[pack.json:provenance_mode,version_status]`, `[atoms.json:provenance_mode,provenance_authority]`.

## Side Effects

None (declarative JSON policy pack; read-only input to the Deontic Decision Engine).

## Verification

Run from the repository root:

```bash
bun run src/adapters/cli.ts validate-pack --pack ./packs/enterprise-ai-governance --strict-completeness
bun run src/adapters/cli.ts verify-invariant --pack ./packs/enterprise-ai-governance
bun test
```
