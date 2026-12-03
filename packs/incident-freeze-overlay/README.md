# Incident Freeze Overlay Pack

## Overview

`incident-freeze-overlay` is a self-contained, composable `operational_rule` overlay Domain Pack (`v1.0.0`) designed with a disjoint `frz` namespace prefix so it can stack cleanly at runtime onto base Domain Packs via multi-`--pack` composition without static cross-pack dependencies `[pack.json:description]`, `[ontology.json:source_note]`. It introduces active-incident change freeze prohibitions, an intra-pack `IncidentCommander` hotfix exception, sealed audit-trail protection, mandatory emergency change logging, containment CTD escalation, and a post-incident review deadline.

| Manifest Field | Value | Source |
|---|---|---|
| `schema_version` | `1.0.0` | `[pack.json:schema_version]` |
| `pack_id` | `incident-freeze-overlay` | `[pack.json:pack_id]` |
| `version` | `1.0.0` | `[pack.json:version]` |
| `title` | `Incident Freeze Overlay Pack` | `[pack.json:title]` |
| `provenance_mode` | `operational_rule` | `[pack.json:provenance_mode]` |
| `version_status` | `operational_rule` | `[pack.json:version_status]` |
| `ontology` | `ontology.json` | `[pack.json:ontology]` |
| `atoms` | `atoms.json` (`schema_version: 3.0.0`, `catalog_id: incident-freeze-overlay-catalog`) | `[pack.json:atoms]`, `[atoms.json:catalog_id]` |
| `provenance_authority` | `Emergency Incident Change Freeze Overlay` (`version_status: operational_rule`) | `[atoms.json:provenance_authority]` |
| `default_unresolved_policy` | `deny` | `[pack.json:default_unresolved_policy]` |
| `default_hit_policy` | `collect` | `[pack.json:default_hit_policy]` |
| `depends_on` | None declared (stacks at runtime via disjoint `frz` prefix) | `[pack.json]` |

## Interface

### Ontology & Namespace (`ontology.json`)

- **Ontology ID:** `incident-freeze-overlay-ontology` (`schema_version: 1.0.0`) `[ontology.json:ontology_id]`
- **Namespace Prefix / IRI:** `frz` -> `https://example.org/deontic/frz#` `[ontology.json:namespace_prefix]`, `[ontology.json:namespace_iri]`
- **Source Note:** Composable emergency incident freeze overlay ontology with disjoint prefixes `[ontology.json:source_note]`.

#### Class Hierarchies (`[ontology.json:classes]`)

| Class IRI | Label | `subClassOf` |
|---|---|---|
| `frz:Action` | Incident Freeze Action | `[]` (root) |
| `frz:EmergencyChange` | Emergency Change During Active Incident | `["frz:Action"]` |
| `frz:DisableAudit` | Disable Audit Logging | `["frz:Action"]` |
| `frz:Resource` | Incident Freeze Resource | `[]` (root) |
| `frz:FrozenTarget` | Frozen Production Target | `["frz:Resource"]` |
| `frz:AuditTrail` | Immutable Audit Trail | `["frz:Resource"]` |

#### Trusted Issuers (`[ontology.json:trusted_issuers]`)

| Issuer Key | DID | Roles |
|---|---|---|
| `frz:IncidentCommander` | `did:example:frz-incident-commander` | `["IncidentCommander", "OnCallLead"]` |

### Deontic Atoms (`[atoms.json:atoms]`, 6 atoms, `source_doc: FRZ-OV-1`)

None of the atoms in this pack declare `decision_outputs`, `verdict_override`, `waives_atom_ids`, or static cross-pack atom references.

| Atom ID | Modality (`Op`) | Actor | Action / Resource Scope | Guards, Predicates, Precedence & Triggers | Source |
|---|---|---|---|---|---|
| `frz:F-FREEZE-DEPLOY` | `PROHIBITED` (`F`) | `ChangeOperator` | `frz:EmergencyChange` / `frz:FrozenTarget` | `sealed: false`; `context_predicates`: `incident_active eq true` (`missing_policy: false`); `reciprocal_binding`: `binds_requester: true`, `risk_level: high` | `[atoms.json:frz:F-FREEZE-DEPLOY]` |
| `frz:E-HOTFIX` | `EXCEPTION` (`E`) | `IncidentCommander` | `frz:EmergencyChange` / `frz:FrozenTarget` | Intra-pack `priority_over: ["frz:F-FREEZE-DEPLOY"]`; `trusted_issuer_role: frz:IncidentCommander`; `required_facts: ["hotfix_verified"]`; `context_predicates`: `incident_active eq true` (`missing_policy: false`); `reciprocal_binding`: `binds_requester: false`, `risk_level: medium` | `[atoms.json:frz:E-HOTFIX]` |
| `frz:F-SEALED-AUDIT-DISABLE` | `PROHIBITED` (`F`) | `ChangeOperator` | `frz:DisableAudit` / `frz:AuditTrail` | `sealed: true`; `require_deterministic_facts: true`; `reciprocal_binding`: `binds_requester: true`, `risk_level: high` | `[atoms.json:frz:F-SEALED-AUDIT-DISABLE]` |
| `frz:O-INCIDENT-LOG` | `OBLIGATORY` (`O`) | `ChangeOperator` | `frz:EmergencyChange` / `frz:FrozenTarget` | `context_predicates`: `incident_active eq true` (`missing_policy: false`); `reciprocal_binding`: `binds_requester: false`, `risk_level: medium` | `[atoms.json:frz:O-INCIDENT-LOG]` |
| `frz:CTD-POST-INCIDENT` | `CONTRARY_TO_DUTY` (`CTD`) | `IncidentCommander` | Triggered on violation | `ctd_on_violation_of: ["frz:F-FREEZE-DEPLOY", "frz:F-SEALED-AUDIT-DISABLE"]`; `reciprocal_binding`: `binds_requester: true`, `risk_level: high` | `[atoms.json:frz:CTD-POST-INCIDENT]` |
| `frz:T-POSTMORTEM-DEADLINE` | `DEADLINE` (`T`) | `IncidentCommander` | `frz:EmergencyChange` / `frz:FrozenTarget` | `context_predicates`: `incident_active eq true` (`missing_policy: false`); publish blameless post-incident review within five business days of freeze closure; `reciprocal_binding`: `binds_requester: false`, `risk_level: medium` | `[atoms.json:frz:T-POSTMORTEM-DEADLINE]` |

### Tool Mappings (`[pack.json]`)

None declared in `pack.json`.

### Discharge Matchers (`[pack.json]`)

None declared in `pack.json`.

## Invariants

- **Unoverridable Sealed Forensic Protection (`INV-03`, `INV-06`):** `frz:F-SEALED-AUDIT-DISABLE` is marked `sealed: true` and `require_deterministic_facts: true`, preventing any hotfix exception or stacked pack from disabling `frz:AuditTrail` logging `[atoms.json:frz:F-SEALED-AUDIT-DISABLE]`.
- **Intra-Pack Hotfix Precedence & Runtime Stacking (`INV-02`):** `frz:E-HOTFIX` declares `priority_over: ["frz:F-FREEZE-DEPLOY"]` strictly within the `frz` namespace (no static cross-pack references or `depends_on`), activating only when `incident_active == true`, a valid `frz:IncidentCommander` credential is presented, and `hotfix_verified` is satisfied `[atoms.json:frz:E-HOTFIX]`, `[atoms.json:frz:F-FREEZE-DEPLOY]`.
- **Active-Incident Predicate Gating:** Four freeze-scoped rules (`frz:F-FREEZE-DEPLOY`, `frz:E-HOTFIX`, `frz:O-INCIDENT-LOG`, `frz:T-POSTMORTEM-DEADLINE`) evaluate `incident_active eq true` with `missing_policy: false`, so they remain dormant outside active incidents `[atoms.json:atoms]`.
- **Freeze-Breach Containment CTD:** Violating either `frz:F-FREEZE-DEPLOY` or `frz:F-SEALED-AUDIT-DISABLE` activates `frz:CTD-POST-INCIDENT` (`binds_requester: true`, `risk_level: high`) `[atoms.json:frz:CTD-POST-INCIDENT]`.
- **Disjoint Namespace & Non-Quarantined Provenance (`INV-01`):** Prefix `frz` and IRI `https://example.org/deontic/frz#` are disjoint from base reference packs for collision-free multi-pack stacking; all entries use `version_status: operational_rule` `[ontology.json:namespace_prefix]`, `[pack.json:version_status]`.

## Side Effects

None (declarative JSON policy pack; read-only input to the Deontic Decision Engine).

## Verification

Run from the repository root:

```bash
bun run src/adapters/cli.ts validate-pack --pack ./packs/incident-freeze-overlay --strict-completeness
bun run src/adapters/cli.ts verify-invariant --pack ./packs/incident-freeze-overlay
bun test
```
