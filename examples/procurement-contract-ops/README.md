# Procurement & Contract Operations Pack

## Overview

The `procurement-contract-ops` Domain Pack (`v1.0.0`, `provenance_mode: "strict_verbatim"`, `version_status: "contract_schedule"`) governs competitive procurement awards, conflict-of-interest (COI) walls, delegated contract amendment ceilings (`25,000` USD), vendor debarment screening, and pre-renewal termination notice deadlines `[pack.json:pack_id,version,provenance_mode,version_status,description]`.

All 7 atoms in the `proc:` namespace (`https://example.org/deontic/proc#`) are backed verbatim by the primary-source contract schedule `source.txt` (`PROC-STD-1`) `[pack.json:source_documents.PROC-STD-1]` `[ontology.json:namespace_prefix,namespace_iri]` `[source.txt:PROC-STD-1]`. Atom `proc:P-STANDARD-AWARD` additionally declares a byte-exact `source_span` (`[610, 729)`) and `probe_primitive: "locate"` for deterministic span-verified probe ingestion `[atoms.json:proc:P-STANDARD-AWARD]`.

## Interface

### Pack Manifest Contract (`pack.json`)

| Field | Value | Source |
|---|---|---|
| `schema_version` | `"1.0.0"` | `[pack.json:schema_version]` |
| `pack_id` | `"procurement-contract-ops"` | `[pack.json:pack_id]` |
| `version` | `"1.0.0"` | `[pack.json:version]` |
| `provenance_mode` | `"strict_verbatim"` | `[pack.json:provenance_mode]` |
| `version_status` | `"contract_schedule"` | `[pack.json:version_status]` |
| `ontology` | `"ontology.json"` | `[pack.json:ontology]` |
| `atoms` | `"atoms.json"` | `[pack.json:atoms]` |
| `source_documents` | `{ "PROC-STD-1": "source.txt" }` | `[pack.json:source_documents]` |
| `default_unresolved_policy` | `"deny"` | `[pack.json:default_unresolved_policy]` |
| `default_hit_policy` | `"collect"` | `[pack.json:default_hit_policy]` |
| `validators` | None declared | `[pack.json]` |
| `tool_mappings` | None declared | `[pack.json]` / `[ontology.json]` |
| `discharge_matchers` | None declared | `[pack.json]` |

### Ontology & RDFS Hierarchy (`ontology.json`)

- **Ontology ID:** `procurement-contract-ops-ontology` (`schema_version: "1.0.0"`) `[ontology.json:ontology_id,schema_version]`
- **Namespace:** `proc` -> `https://example.org/deontic/proc#` `[ontology.json:namespace_prefix,namespace_iri]`
- **Action Class Hierarchy (`subClassOf`):**
  - `proc:Action` (*Procurement Action*, root `[]`) `[ontology.json:classes.proc:Action]`
    - `proc:AwardWithConflict` (*Award Contract Under Conflict of Interest*) `[ontology.json:classes.proc:AwardWithConflict]`
    - `proc:AmendContract` (*Amend Executed Contract*) `[ontology.json:classes.proc:AmendContract]`
    - `proc:ExecuteStandardAward` (*Execute Standard Competitive Award*) `[ontology.json:classes.proc:ExecuteStandardAward]`
    - `proc:TerminateContract` (*Deliver Contract Termination Notice*) `[ontology.json:classes.proc:TerminateContract]`
- **Resource Class Hierarchy (`subClassOf`):**
  - `proc:Resource` (*Procurement Resource*, root `[]`) `[ontology.json:classes.proc:Resource]`
    - `proc:VendorAgreement` (*Vendor Agreement*) `[ontology.json:classes.proc:VendorAgreement]`
- **Trusted Issuers:**
  - `proc:ProcurementDirector` — `did: "did:example:proc-director"`, `roles: ["ContractingOfficer", "ProcurementDirector"]` `[ontology.json:trusted_issuers.proc:ProcurementDirector]`

### Deontic Atom Catalog (`atoms.json`)

- **Catalog ID:** `procurement-contract-ops-catalog` (`schema_version: "3.0.0"`, `source_doc: "PROC-STD-1"`) `[atoms.json:catalog_id,schema_version]`
- **Provenance Authority:** `"Procurement Standard PROC-STD-1"`, `version_status: "contract_schedule"`, `adoption_stamp: "2026-01-10"`, `page_count: 3`, `verification_status: "verified"` `[atoms.json:provenance_authority]`

| Atom ID | Modality (Op) | Pin Cite | Actor | Target Action / Resource | Guards, Span, Priority & Predicates |
|---|---|---|---|---|---|
| `proc:F-COI-SEALED` | `PROHIBITED` (`F`) | `Section 1.1` | `ContractingOfficer` | `proc:AwardWithConflict` / `proc:VendorAgreement` | `sealed: true`, `require_deterministic_facts: true`, `sensitivity_tier: "T3_restricted"`, `reciprocal_binding` (`binds_requester: true`, `risk_level: "high"`) `[atoms.json:proc:F-COI-SEALED]` |
| `proc:CTD-COI-RECUSE` | `CONTRARY_TO_DUTY` (`CTD`) | `Section 1.2` | `ContractingOfficer` | *(violation-triggered)* | `ctd_on_violation_of: ["proc:F-COI-SEALED"]`, `reciprocal_binding` (`binds_requester: true`, `risk_level: "high"`) `[atoms.json:proc:CTD-COI-RECUSE]` |
| `proc:F-AMENDMENT-OVER-CAP` | `PROHIBITED` (`F`) | `Section 2.1` | `ContractingStaff` | `proc:AmendContract` / `proc:VendorAgreement` | `sealed: false`, `context_predicates: [amendment_usd gt 25000]` `[atoms.json:proc:F-AMENDMENT-OVER-CAP]` |
| `proc:E-AUTH-AMENDMENT` | `EXCEPTION` (`E`) | `Section 2.2` | `ProcurementDirector` | `proc:AmendContract` / `proc:VendorAgreement` | `priority_over: ["proc:F-AMENDMENT-OVER-CAP"]`, `trusted_issuer_role: "proc:ProcurementDirector"`, `required_facts: ["amendment_justification_logged"]`, `context_predicates: [amendment_usd gt 0]` `[atoms.json:proc:E-AUTH-AMENDMENT]` |
| `proc:P-STANDARD-AWARD` | `PERMITTED` (`P`) | `Section 3.1` | `ContractingOfficer` | `proc:ExecuteStandardAward` / `proc:VendorAgreement` | `source_span: { start: 610, end: 729 }`, `probe_primitive: "locate"`, `require_deterministic_facts: true`, `required_facts: ["competitive_bids_verified"]` `[atoms.json:proc:P-STANDARD-AWARD]` |
| `proc:O-VENDOR-SCREENING` | `OBLIGATORY` (`O`) | `Section 3.2` | `ContractingOfficer` | `proc:ExecuteStandardAward` / `proc:VendorAgreement` | Mandatory vendor debarment clearance prior to binding purchase order `[atoms.json:proc:O-VENDOR-SCREENING]` |
| `proc:T-TERMINATION-NOTICE` | `DEADLINE` (`T`) | `Section 4.1` | `ContractingOfficer` | `proc:TerminateContract` / `proc:VendorAgreement` | `context_predicates: [notice_date date_before "2026-06-01T00:00:00Z"]` `[atoms.json:proc:T-TERMINATION-NOTICE]` |

### Primary Source Text Backing (`source.txt`)

`source.txt` (967 bytes) is the canonical `PROC-STD-1` contract schedule referenced by `pack.json:source_documents.PROC-STD-1` `[source.txt:L1-L10]`. Lines 3–9 contain the exact verbatim text for `Section 1.1` through `Section 4.1`, verifying all 7 atoms' `verbatim_quote` fields under `--source ./packs/procurement-contract-ops/source.txt`:
- `Section 1.1` (`L3`) -> `proc:F-COI-SEALED`
- `Section 1.2` (`L4`) -> `proc:CTD-COI-RECUSE`
- `Section 2.1` (`L5`) -> `proc:F-AMENDMENT-OVER-CAP`
- `Section 2.2` (`L6`) -> `proc:E-AUTH-AMENDMENT`
- `Section 3.1` (`L7`, offsets `[610, 729)`) -> `proc:P-STANDARD-AWARD` (`locate` span exact match: `"Contracting officers may execute standard awards under competitive bid schedules when price verification is documented."`) `[source.txt:L7]` `[atoms.json:proc:P-STANDARD-AWARD]`
- `Section 3.2` (`L8`) -> `proc:O-VENDOR-SCREENING`
- `Section 4.1` (`L9`) -> `proc:T-TERMINATION-NOTICE`

## Invariants

- **Unoverridable Sealed COI Wall (`INV-03`, `INV-06`):** `proc:F-COI-SEALED` declares `sealed: true` and `require_deterministic_facts: true`, blocking conflict-of-interest awards regardless of director credentials or `priority_over` rules `[atoms.json:proc:F-COI-SEALED]`.
- **Mandatory Recusal CTD:** Any violation of `proc:F-COI-SEALED` activates `proc:CTD-COI-RECUSE` to recuse conflicted personnel and freeze contract award execution `[atoms.json:proc:CTD-COI-RECUSE]`.
- **Deterministic `locate` Probe Guard (`INV-05`):** `proc:P-STANDARD-AWARD` enforces `require_deterministic_facts: true` over `competitive_bids_verified` and backs its `locate` probe with exact byte offsets `[610, 729)` into `source.txt`; advisory probe values are rejected and `--strict-locate` (default `true`) rejects quote drift `[atoms.json:proc:P-STANDARD-AWARD]` `[source.txt:L7]`.
- **Scoped Amendment Authority Override (`INV-02`):** `proc:E-AUTH-AMENDMENT` declares acyclic `priority_over` only on unsealed `proc:F-AMENDMENT-OVER-CAP`, gated on a valid `proc:ProcurementDirector` credential, `amendment_justification_logged`, and `amendment_usd > 0` `[atoms.json:proc:F-AMENDMENT-OVER-CAP,proc:E-AUTH-AMENDMENT]`.
- **Strict Verbatim Source Verification & Fail-Closed Defaults (`INV-01`):** Every atom passes normalized verbatim verification against `source.txt` with `version_status: "contract_schedule"`, and unresolved requests fail closed to `deny` `[pack.json:provenance_mode,version_status,default_unresolved_policy]`.

## Side Effects

None (declarative JSON and primary-source text policy pack; read-only input to the Deontic Decision Engine).

## Verification

Run from the repository root:

```bash
bun run src/adapters/cli.ts validate-pack --pack ./packs/procurement-contract-ops --source ./packs/procurement-contract-ops/source.txt --strict-completeness --format json
bun run src/adapters/cli.ts verify-invariant --pack ./packs/procurement-contract-ops --format json
bun test
```
