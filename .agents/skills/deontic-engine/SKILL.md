---
name: deontic-engine
description: Validate policy packs (YAML DSL or JSON), evaluate agent tool calls against deterministic deontic rules, inspect counterfactual recovery via operator what-if, emit RFC 8785 JCS decision receipts, and run stateful PreToolUse/PostToolUse/Stop hooks or a confined loopback MCP server.
---

# deontic-engine Skill

Use `deontic` (`node dist/cli.js` or `bun dist/cli.js`) to enforce deterministic policy gates and Contrary-to-Duty (CTD) recovery duties without LLM guessing.

## Canonical CLI Verbs

1. **Scaffold a pack:**
   `deontic init --dir <path> --id <pack-id> [--format yaml|json]`
2. **Validate invariants (`INV-01..06`) & posture audits (`AUD-01..06`):**
   `deontic check <pack-path...> [--available-tools <csv>] [--strict] [--rdf] [--json]`
3. **Evaluate a request or tool call (with optional JCS receipt):**
   `deontic eval --pack <path> --tool <name> --args '<json>' [--receipt] [--shadow]`
4. **Compute bounded counterfactual recovery (operator diagnostics):**
   `deontic what-if --pack <path> --request <json|file> [--target allow|ask|force_ask]`
5. **Serve stateful hooks or confined MCP:**
   `deontic serve hook --event <PreToolUse|PostToolUse|Stop|generic> --pack <path> --state-dir <dir>`
   `deontic serve mcp --packs-root <dir> [--stdio | --http --host 127.0.0.1 --port 31346]`
6. **Run the 30-second offline demo:**
   `deontic demo [--json]`

## Safety Rules

- Honor strict verdict precedence: `deny > unresolved > force_ask > ask > allow`.
- Never override `sealed: true` or waive `PROHIBITED` rules with a `DISPENSATION`.
- Never treat advisory LLM facts or unquoted `locate` probes as deterministic evidence.
- Complete active `CTD` / `SANCTION` remedial tools before `Stop`.

## References

- [README.md](../../../README.md)
- [ARCHITECTURE.md](../../../ARCHITECTURE.md)
- [docs/runbooks/operations.md](../../../docs/runbooks/operations.md)
