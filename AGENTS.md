# deontic-engine — Agent Instructions

Deterministic, zero-runtime-dependency policy evaluation, counterfactual recovery, provenance gating, and Contrary-to-Duty (CTD) obligation engine for Node 22+, Bun, Deno, and edge Workers.

## Verdict Lattice (Strict Total Order)

`deny > unresolved > force_ask > ask > allow`

- `deny`: Hard stop. Never bypass a `PROHIBITED` verdict or override `sealed: true`.
- `unresolved`: Fail closed (`deny` by default). Do not guess missing facts; request verified facts or run operator `what-if`.
- `force_ask`: Always stop for explicit human confirmation.
- `ask`: Prompt for confirmation unless explicitly pre-approved.
- `allow`: Proceed while discharging any `issued_obligations` and honoring `decision_outputs`.

## Core Safety & Purity Boundaries

1. **Zero runtime dependencies & pure core:** `src/core/**` MUST NOT import `node:*`, `fs`, `process`, `Buffer`, `Bun`, `Deno`, or network modules. All runtime I/O lives in `src/adapters/**`.
2. **Host-pinned provenance:** `require_deterministic_facts: true` and `sealed: true` require `extraction: "byte_verified"` AND `trust: "trusted_pinned"` verified against host `TrustedDocumentPin[]`. Sticky `taint: "untrusted"` escalates tainted actions.
3. **No env-var security bypasses:** `--allow-shadow-sealed` and `--stop-fail-open` are CLI-only flags; never read environment variables to relax security invariants.
4. **Confused-deputy & shell safety:** `toolMatched && !argMatched` ALWAYS returns `deny`. Destructive commands are classified by deterministic `src/core/shell-norm.ts`, not ad-hoc regexes.
5. **Oracle-safe `what-if`:** `expose_what_if` defaults `false` in hook/MCP adapters; untrusted requests never receive flip targets or thresholds.
6. **Fail-closed `Stop`:** Integrity-protected CTD state blocks `Stop` when duties remain undischarged or state is tampered/exhausted.

## Build, Verify & Test Commands

```bash
bun run build        # Compile universal ESM + .d.ts into dist/
bun run typecheck    # Strict TypeScript check
bun test             # Run full test suite (hygiene, security regressions, YAML DSL, receipts, Node/Bun/Deno)
bun run demo         # Run 30-second offline demo (also: node dist/cli.js demo)
node dist/cli.js check packs/devsecops-release-gates packs/incident-freeze-overlay
```

## Key Layout

- `src/core/` — Pure universal ESM engine (`"."`, `"./pack"`, `"./probes"`, `"./rdf"`)
- `src/adapters/` — CLI (`src/cli.ts`), pack loader, stateful hooks, loopback MCP server, offline demo
- `packs/` — Flagship DevSecOps & incident-freeze packs
- `examples/` — Cross-industry CI-verified packs (AI governance, privacy, procurement, agent ops)
- `adapters/antigravity/` — Optional host adapter manifests (disabled by default)
