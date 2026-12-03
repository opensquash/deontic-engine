# Changelog

All notable changes to `deontic-engine` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-03

### Added
- **Universal Pure-ESM Core (`dist/core/**`)** with zero runtime dependencies and zero `node:*` / `fs` / `process` / network imports, supporting Node 22+, Bun, Deno, and edge Workers.
- **Four Subpath Exports:** `"."`, `"./pack"`, `"./probes"`, and `"./rdf"`, plus compiled `dist/cli.js` with 6 canonical verbs (`init`, `check`, `eval`, `what-if`, `serve <hook|mcp>`, `demo`).
- **Deterministic Shell Normalizer (`src/core/shell-norm.ts`)** replacing brittle destructive-command regexes with argv tokenization, wrapper unwrapping, and fail-closed `opaque_indirection` detection.
- **StrictYAML-like YAML 1.2 Policy DSL (`src/core/yaml-dsl.ts`)** compiling concise policy packs while rejecting anchors, aliases, tags, merge keys, multi-doc markers, duplicate keys, YAML 1.1 implicit booleans, and resource-abuse limits.
- **RFC 8785 JCS Decision Receipts (`src/core/receipt.ts`)** with auto-classified salted/HMAC T2/T3 redaction commitments, optional WebCrypto Ed25519/HMAC signing, hash chaining, and OpenTelemetry attributes.
- **New `AUD-06_ENFORCEMENT_HYGIENE` Audit Check** catching multi-pack wildcard CTDs, missing `--available-tools` discharge matchers, and guardless rules lacking `unconditional: true` + `unconditional_justification`.
- **Hardened Flagship & Example Packs:** `packs/devsecops-release-gates` (with executable `devsec:O-SIGNED-ARTIFACT` guards and `shell_match`), `packs/incident-freeze-overlay`, and four CI-verified cross-industry packs under `examples/`.
- **Offline 30-Second Demo (`deontic demo`)** demonstrating denial, operator `what-if`, sealed `rm -fr /` CTD arming + `Stop` lock, rollback discharge, and signed receipt chain verification.
- **Confined MCP Server (`deontic serve mcp`)** supporting stdio NDJSON and loopback HTTP (`127.0.0.1:31346`) with strict `Origin`/`Host` `403` checks and `server.json` parity.

### Security
- **Confused-Deputy & Dispatcher Protection:** Canonical tool-name matching, `toolMatched && !argMatched -> deny` even under `--unmapped-tool-policy allow`, and bounded recursive unwrapping of generic MCP/shell dispatchers.
- **Host-Pinned Provenance & Sticky Taint:** Core enforcement of `extraction === "byte_verified" && trust === "trusted_pinned"` against host `TrustedDocumentPin[]`, clamping of unquoted `locate` probes and untrusted hand-built facts, and sticky `taint: "untrusted"` escalation.
- **Fail-Closed `Stop` & Hardened `--shadow`:** Hash-chained and optionally HMAC-authenticated CTD state failing closed on tamper or `maxContinues` exhaustion; `--shadow` retains `sealed: true` enforcement and CTD arming unless explicit CLI `--allow-shadow-sealed` is supplied; zero environment-variable security bypasses.
- **Oracle-Safe `what-if`:** `expose_what_if: false` default in hook/MCP adapters with flip-target/threshold suppression on `request_trust === "untrusted"`.
