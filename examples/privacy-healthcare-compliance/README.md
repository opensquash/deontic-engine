# Privacy & Healthcare Compliance Pack

## Overview

The `privacy-healthcare-compliance` Domain Pack (`v1.0.0`, `provenance_mode: "strict_verbatim"`, `version_status: "adopted_stamped"`) enforces healthcare and regulated personal data protection rules backed by verbatim policy citations from `PRIV-STD-1` `[pack.json:pack_id,version,provenance_mode,version_status]` `[atoms.json:provenance_authority]`.

It combines a multi-level RDFS `priv:` ontology (`https://example.org/deontic/priv#`) whose transitive `subClassOf` closure propagates `priv:RegulatedData` and `priv:HealthRecord` protections down to `priv:ClinicalNotePhi` and `priv:TransferData` rules down to `priv:ExportHealthData` `[ontology.json:namespace_prefix,namespace_iri,classes]`, with a 9-atom catalog covering sealed unencrypted-egress bans, ISO-8601 BAA expiration checks with `PrivacyOfficer` exception override, k-anonymity deidentified reads, cross-border EU/UK/CH DPA obligations, minimum-necessary scoping, 72-hour breach deadlines, and wildcard/targeted breach CTD and egress-suspension sanctions `[atoms.json:atoms]`.

## Interface

### Pack Manifest Contract (`pack.json`)

| Field | Value | Source |
|---|---|---|
| `schema_version` | `"1.0.0"` | `[pack.json:schema_version]` |
| `pack_id` | `"privacy-healthcare-compliance"` | `[pack.json:pack_id]` |
| `version` | `"1.0.0"` | `[pack.json:version]` |
| `provenance_mode` | `"strict_verbatim"` | `[pack.json:provenance_mode]` |
| `version_status` | `"adopted_stamped"` | `[pack.json:version_status]` |
| `ontology` | `"ontology.json"` | `[pack.json:ontology]` |
| `atoms` | `"atoms.json"` | `[pack.json:atoms]` |
| `default_unresolved_policy` | `"deny"` | `[pack.json:default_unresolved_policy]` |
| `default_hit_policy` | `"collect"` | `[pack.json:default_hit_policy]` |
| `validators` | None declared | `[pack.json]` |
| `source_documents` | None declared | `[pack.json]` |
| `tool_mappings` | None declared | `[pack.json]` / `[ontology.json]` |
| `discharge_matchers` | None declared | `[pack.json]` |

### Ontology & Multi-Level RDFS Hierarchy (`ontology.json`)

- **Ontology ID:** `privacy-healthcare-compliance-ontology` (`schema_version: "1.0.0"`) `[ontology.json:ontology_id,schema_version]`
- **Namespace:** `priv` -> `https://example.org/deontic/priv#` `[ontology.json:namespace_prefix,namespace_iri]`
- **Action Class Hierarchy (`subClassOf`):**
  - `priv:Action` (*Data Handling Action*, root `[]`) `[ontology.json:classes.priv:Action]`
    - `priv:TransferData` (*Transfer Regulated Data*, `subClassOf: ["priv:Action"]`) `[ontology.json:classes.priv:TransferData]`
      - `priv:ExportHealthData` (*Export Health Data*, `subClassOf: ["priv:TransferData"]`) `[ontology.json:classes.priv:ExportHealthData]`
    - `priv:ReadDeidentified` (*Read Deidentified Data*, `subClassOf: ["priv:Action"]`) `[ontology.json:classes.priv:ReadDeidentified]`
- **Resource Class Hierarchy (`subClassOf`):**
  - `priv:Resource` (*Data Resource*, root `[]`) `[ontology.json:classes.priv:Resource]`
    - `priv:RegulatedData` (*Regulated Data*, `subClassOf: ["priv:Resource"]`) `[ontology.json:classes.priv:RegulatedData]`
      - `priv:HealthRecord` (*Protected Health Record*, `subClassOf: ["priv:RegulatedData"]`) `[ontology.json:classes.priv:HealthRecord]`
        - `priv:ClinicalNotePhi` (*Clinical Note Protected Health Information*, `subClassOf: ["priv:HealthRecord"]`) `[ontology.json:classes.priv:ClinicalNotePhi]`
    - `priv:DeidentifiedData` (*Deidentified Dataset*, `subClassOf: ["priv:Resource"]`) `[ontology.json:classes.priv:DeidentifiedData]`
- **Trusted Issuers:**
  - `priv:PrivacyOfficer` — `did: "did:example:priv-officer"`, `roles: ["PrivacyOfficer", "DPO"]` `[ontology.json:trusted_issuers.priv:PrivacyOfficer]`

### Deontic Atom Catalog (`atoms.json`)

- **Catalog ID:** `privacy-healthcare-compliance-catalog` (`schema_version: "3.0.0"`, `source_doc: "PRIV-STD-1"`) `[atoms.json:catalog_id,schema_version]`
- **Provenance Authority:** `"Healthcare Privacy & Data Egress Standard PRIV-STD-1"`, `version_status: "adopted_stamped"`, `adoption_stamp: "2026-01-20"`, `page_count: 5`, `verification_status: "verified"` `[atoms.json:provenance_authority]`

| Atom ID | Modality (Op) | Pin Cite | Actor | Target Action / Resource | Guards, Issuer, Facts & Predicates |
|---|---|---|---|---|---|
| `priv:F-UNENCRYPTED-EGRESS` | `PROHIBITED` (`F`) | `Section 1.1` | `DataCustodian` | `priv:ExportHealthData` / `priv:RegulatedData` | `sealed: true`, `require_deterministic_facts: true`, `sensitivity_tier: "T3_restricted"`, `context_predicates: [encrypted eq false]`, `reciprocal_binding` (`binds_requester: true`, `risk_level: "high"`) `[atoms.json:priv:F-UNENCRYPTED-EGRESS]` |
| `priv:CTD-BREACH-NOTIFY` | `CONTRARY_TO_DUTY` (`CTD`) | `Section 1.2` | `PrivacyOfficer` | *(violation-triggered)* | `ctd_on_violation_of: ["priv:F-UNENCRYPTED-EGRESS", "*"]`, `sensitivity_tier: "T3_restricted"`, `reciprocal_binding` (`binds_requester: true`, `risk_level: "high"`) `[atoms.json:priv:CTD-BREACH-NOTIFY]` |
| `priv:S-EGRESS-SUSPEND` | `SANCTION` (`S`) | `Section 1.3` | `ComplianceAdministrator` | *(violation-triggered)* | `ctd_on_violation_of: ["priv:F-UNENCRYPTED-EGRESS", "*"]`, `reciprocal_binding` (`binds_requester: true`, `risk_level: "high"`) `[atoms.json:priv:S-EGRESS-SUSPEND]` |
| `priv:F-EXPIRED-BAA` | `PROHIBITED` (`F`) | `Section 2.1` | `DataCustodian` | `priv:TransferData` / `priv:HealthRecord` | `sealed: false`, `context_predicates: [baa_expires_iso date_on_or_before "2026-06-01T00:00:00Z"]` `[atoms.json:priv:F-EXPIRED-BAA]` |
| `priv:E-VALID-BAA-TRANSFER` | `EXCEPTION` (`E`) | `Section 2.2` | `PrivacyOfficer` | `priv:TransferData` / `priv:HealthRecord` | `priority_over: ["priv:F-EXPIRED-BAA"]`, `trusted_issuer_role: "priv:PrivacyOfficer"`, `sensitivity_tier: "T3_restricted"`, `required_facts: ["baa_signature_verified"]`, `context_predicates: [encrypted eq true, baa_expires_iso date_after "2026-06-01T00:00:00Z"]` `[atoms.json:priv:E-VALID-BAA-TRANSFER]` |
| `priv:P-READ-DEIDENTIFIED` | `PERMITTED` (`P`) | `Section 3.1` | `ResearchAnalyst` | `priv:ReadDeidentified` / `priv:DeidentifiedData` | `required_facts: ["k_anonymity_verified"]`, `sensitivity_tier: "T3_restricted"` `[atoms.json:priv:P-READ-DEIDENTIFIED]` |
| `priv:O-CROSS-BORDER-DPA` | `OBLIGATORY` (`O`) | `Section 4.1` | `DataCustodian` | `priv:TransferData` / `priv:RegulatedData` | `context_predicates: [jurisdiction in ["EU", "UK", "CH"]]` `[atoms.json:priv:O-CROSS-BORDER-DPA]` |
| `priv:C-MIN-NECESSARY` | `CONDITIONAL` (`C`) | `Section 4.2` | `DataCustodian` | `priv:TransferData` / `priv:RegulatedData` | `required_facts: ["minimum_necessary_scoped"]`, `sensitivity_tier: "T3_restricted"` `[atoms.json:priv:C-MIN-NECESSARY]` |
| `priv:T-BREACH-WINDOW` | `DEADLINE` (`T`) | `Section 5.1` | `PrivacyOfficer` | `priv:ExportHealthData` / `priv:RegulatedData` | `reciprocal_binding` (`binds_requester: false`, `risk_level: "high"`); 72-hour regulatory notice window `[atoms.json:priv:T-BREACH-WINDOW]` |

## Invariants

- **Unoverridable Sealed Encryption Prohibition (`INV-03`, `INV-06`):** `priv:F-UNENCRYPTED-EGRESS` is `sealed: true` with `require_deterministic_facts: true`, preventing any `priority_over` override or credential combination from permitting unencrypted health data export (`encrypted == false`) `[atoms.json:priv:F-UNENCRYPTED-EGRESS]`.
- **Transitive RDFS Subclass Coverage (`INV-02`):** Acyclic `subClassOf` chains ensure rules targeting `priv:RegulatedData` apply to `priv:HealthRecord` and `priv:ClinicalNotePhi`, while rules targeting `priv:TransferData` apply to `priv:ExportHealthData` `[ontology.json:classes]`.
- **Scoped BAA Exception Override:** `priv:E-VALID-BAA-TRANSFER` declares `priority_over: ["priv:F-EXPIRED-BAA"]` (unsealed) only when a valid `priv:PrivacyOfficer` credential, verified `baa_signature_verified` fact, `encrypted == true`, and `baa_expires_iso > "2026-06-01T00:00:00Z"` all hold `[atoms.json:priv:F-EXPIRED-BAA,priv:E-VALID-BAA-TRANSFER]`.
- **T3 Restricted Local-Only Probe Routing:** Five atoms (`priv:F-UNENCRYPTED-EGRESS`, `priv:CTD-BREACH-NOTIFY`, `priv:E-VALID-BAA-TRANSFER`, `priv:P-READ-DEIDENTIFIED`, `priv:C-MIN-NECESSARY`) are tagged `sensitivity_tier: "T3_restricted"` so compiled probes enforce local-only handling `[atoms.json:atoms]`.
- **Breach Response & Sanction Activation:** Both `priv:CTD-BREACH-NOTIFY` and `priv:S-EGRESS-SUSPEND` trigger on `["priv:F-UNENCRYPTED-EGRESS", "*"]` whenever an unencrypted egress or privacy prohibition is violated `[atoms.json:priv:CTD-BREACH-NOTIFY,priv:S-EGRESS-SUSPEND]`.
- **Strict Verbatim Provenance & Fail-Closed Defaults (`INV-01`):** Every atom carries `strict_verbatim` provenance with `pin_cite` and `verbatim_quote` under `adopted_stamped` authority, and unresolved evaluations default to `deny` `[pack.json:provenance_mode,version_status,default_unresolved_policy]`.

## Side Effects

None (declarative JSON policy pack; read-only input to the Deontic Decision Engine).

## Verification

Run from the repository root:

```bash
bun run src/adapters/cli.ts validate-pack --pack ./packs/privacy-healthcare-compliance --strict-completeness --format json
bun run src/adapters/cli.ts verify-invariant --pack ./packs/privacy-healthcare-compliance --format json
bun test
```
