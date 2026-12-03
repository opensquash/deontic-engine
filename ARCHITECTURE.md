# Architecture

`deontic-engine` separates **pure deterministic policy computation** from **host runtime adapters** so the core engine executes identically in Node 22+, Bun, Deno, browsers, and edge Workers without runtime dependencies or platform APIs.

```text
+-------------------------------------------------------------------+
|  src/adapters/ (Node / Bun runtime I/O)                           |
|  - cli.ts         (6 canonical verbs: init/check/eval/what-if/    |
|                    serve/demo)                                    |
|  - pack-fs.ts     (confined JSON + YAML pack loader)              |
|  - hooks.ts       (PreToolUse / PostToolUse / Stop + HMAC state)  |
|  - mcp-server.ts  (stdio NDJSON + loopback HTTP with Origin 403)  |
|  - demo.ts        (30-second offline 4-beat showcase)             |
+-------------------------------------------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
|  src/core/ (Pure Universal ESM — ZERO node:*, fs, process, net)   |
|  - index.ts       (createEngine, evaluate, whatIf, receipts)      |
|  - evaluator.ts   (verdict lattice, pinned provenance, sticky     |
|                    taint, hardened shadow mode)                   |
|  - composer.ts    (multi-pack merge, canonical tool matching,     |
|                    dispatcher unwrapping, toolMatched/argMatched) |
|  - shell-norm.ts  (deterministic argv tokenizer & risk classifier)|
|  - whatif.ts      (bounded counterfactual search + oracle guard)  |
|  - invariant.ts   (INV-01..06 soundness invariants)               |
|  - audit.ts       (AUD-01..06 posture & enforcement hygiene)      |
|  - yaml-dsl.ts    (StrictYAML-like YAML 1.2 parser + DSL)         |
|  - receipt.ts     (RFC 8785 JCS + salted T2/T3 + WebCrypto sigs)  |
|  - probes.ts      (offline span verification & pin enforcement)   |
|  - turtle.ts      (W3C Rei/OWL RDF Turtle export)                 |
|  - regex-safety.ts(ReDoS static analyzer)                         |
|  - sha256.ts      (pure TS sync SHA-256/HMAC + WebCrypto helpers) |
+-------------------------------------------------------------------+
```

## Evaluation Pipeline

1. **Tool Canonicalization & Dispatcher Unwrapping (`composer.ts`):**
   - Strips configured namespace prefixes (`mcp__`, `default_api:`, etc.) and matches case-insensitively.
   - Generic dispatchers (`call_mcp_tool`, `run_command`, `bash`, `sh`, `exec`, `eval`, plus pack-defined `dispatcher_tools`) recursively unwrap up to depth 4 and are never eligible for unmapped `allow`.
   - `toolMatched && !argMatched` fails closed (`deny`), preventing confused-deputy bypasses under `--unmapped-tool-policy allow`.
   - Shell commands matched by `shell_match` are tokenized deterministically by `shell-norm.ts` (unwrapping `env`, `sudo`, `xargs`, `sh -c`, etc. and failing closed on `opaque_indirection`).
2. **Core Deontic Evaluation (`evaluator.ts`):**
   - Evaluates RDFS class hierarchy closure (`ontology.ts`), context predicates (`predicates.ts`), and host-pinned world facts (`TrustedDocumentPin[]`).
   - Enforces the strict total-order verdict lattice: `deny > unresolved > force_ask > ask > allow`.
   - Rejects advisory or unpinned facts on `require_deterministic_facts: true` / `sealed: true` atoms.
   - Propagates sticky `taint: "untrusted"` to escalate `taint_escalate: true` rules.
   - Activates `CONTRARY_TO_DUTY` and `SANCTION` obligations whenever referenced `PROHIBITED` atoms trigger.
3. **Verifiable Decision Receipts (`receipt.ts`):**
   - Canonicalizes receipts via RFC 8785 JSON Canonicalization Scheme (JCS).
   - Auto-classifies secret-shaped arguments (`token`, `password`, `secret`, `api_key`, etc.) as `T3_restricted` and commits T2/T3 values using salted or HMAC-SHA256 commitments (never storing raw secrets).
   - Supports optional WebCrypto Ed25519 or HMAC-SHA256 signing and `prev_receipt_hash` chaining.
4. **Stateful Hooks & Fail-Closed `Stop` (`hooks.ts`):**
   - Stores per-conversation armed/discharged CTD state in a hash-chained JSON file (with optional HMAC-SHA256 authentication via `DEONTIC_STATE_KEY_FILE`).
   - Blocks `Stop` whenever CTD/SANCTION duties remain undischarged, state integrity fails, or `maxContinues` is exhausted (explicit CLI `--stop-fail-open` required to override).

## Clean v1.1 Extension Seams

To keep v1.0 strictly zero-network in core while enabling future extensions without breaking types, the root export defines stable contracts for:

- `ProbeSpec`, `ProbeBundle`, `IngestedFact`, `IngestedFactsResult`, `TrustedDocumentPin` — external probe runners and document verifiers.
- `WhatIfResult`, `WhatIfOptions` — operator remediation tooling and diagnostic sinks (`onOperatorDiagnostic`).
- `DecisionReceipt`, `CreateReceiptOptions` — external KMS/HSM signers and OTel exporters (`receipt.otel_attributes`).
