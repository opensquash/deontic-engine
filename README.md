# deontic-engine

**Deterministic policy evaluation, bounded counterfactual recovery (`what-if`), host-pinned provenance, shell normalization, RFC 8785 JCS receipts, and stateful Contrary-to-Duty (CTD) obligations — in zero-dependency pure TypeScript/ESM.**

Runs anywhere JavaScript runs: **Node 22+**, **Bun**, **Deno**, and **edge Workers** — with zero runtime dependencies, zero network imports in core, and sub-millisecond in-process evaluation.

> Part of the [opensquash](https://github.com/opensquash) open-source toolkit (`v1.0.0`, **Apache-2.0**; showcase page at `squash.tools/work` pending DNS cutover).

---

## 30-Second Offline Demo (Zero API Keys, Zero Network)

```bash
bun install && bun run demo
# or under Node 22+ after building:
node dist/cli.js demo
```

What you'll see in four deterministic beats:
1. **`deploy_prod` denied** (`unresolved -> deny`) because `artifact_signature_verified`, `change_ticket_verified`, and a `ReleaseApprover` credential are missing.
2. **Operator `what-if`** computes the exact minimal change set to reach `force_ask`.
3. **`rm -fr /`** is classified as `destructive` by `shell-norm.ts` (never ad-hoc regex), hits an unoverridable `sealed: true` prohibition (`what-if satisfiable: false`), arms rollback CTD duties, and locks the integrity-protected `Stop` gate.
4. **`PostToolUse` `rollback_deployment`** discharges all CTD duties, unlocks `Stop`, and emits a WebCrypto-signed, hash-chained **RFC 8785 JCS Decision Receipt** with salted HMAC redaction commitments on secret-shaped T3 args.

---

## Why `deontic-engine`?

| Differentiator | What it solves |
|---|---|
| **Strict verdict lattice + `sealed: true` floor** | `deny > unresolved > force_ask > ask > allow`. Unoverridable base prohibitions cannot be waived by exceptions or dispensations. |
| **Stateful Contrary-to-Duty (CTD) & fail-closed `Stop`** | Violations arm mandatory remediation duties (`CTD` / `SANCTION`) in hash-chained / HMAC-verified hook state; `Stop` blocks until remedial tools succeed cleanly. |
| **Host-pinned provenance + sticky `taint: "untrusted"`** | Advisory LLM assertions and unquoted `locate` probes are clamped at core evaluation time; `sealed` / `require_deterministic_facts` require `byte_verified` + `trusted_pinned` matching host `TrustedDocumentPin[]`. |
| **Zero-dep universal ESM + terse StrictYAML-like DSL** | Embeds directly in Node 22+, Bun, Deno, or edge Workers with no Go/Rust sidecar, plus a safe YAML 1.2 DSL (`<=45` lines for 10 rules) and verifiable RFC 8785 JCS Decision Receipts. |

---

## Terse YAML 1.2 Policy DSL Example

```yaml
pack: release-guard
version: 1.0.0
namespace: rel
tools:
  run_command:
    - id: safe-test
      action: rel:RunTests
      resource: rel:Workspace
      shell_risk: [safe_test, safe_readonly]
    - id: destructive-shell
      action: rel:DestructiveShell
      resource: rel:SystemPath
      shell_risk: [destructive, opaque_indirection]
  rollback_deployment:
    action: rel:Rollback
    resource: rel:ProdEnv
discharge:
  - id: dm-rollback
    tool: rollback_deployment
    atoms: [rel:CTD-ROLLBACK]
rules:
  - id: rel:F-DESTRUCTIVE
    modality: PROHIBITED
    action: rel:DestructiveShell
    resource: rel:SystemPath
    sealed: true
    deterministic: true
    unconditional: true
    justification: Unconditionally blocks destructive or opaque shell commands.
  - id: rel:P-SAFE-TEST
    modality: PERMITTED
    action: rel:RunTests
    resource: rel:Workspace
    unconditional: true
    justification: Allows shell-norm verified safe workspace commands.
  - id: rel:CTD-ROLLBACK
    modality: CONTRARY_TO_DUTY
    on_violation: [rel:F-DESTRUCTIVE]
    state: Execute rollback_deployment before stopping.
```

The built-in StrictYAML-like YAML 1.2 parser rejects anchors (`&`), aliases (`*`), tags (`!`), merge keys (`<<`), multi-document markers (`---`), duplicate keys, YAML 1.1 `yes`/`no`/`on`/`off` booleans, payloads `>256 KiB`, nesting depth `>16`, and `>2,000` keys.

---

## Library Usage (Universal Pure ESM)

```ts
import { createEngine, createDecisionReceipt } from "deontic-engine";
import { compileYamlPack } from "deontic-engine/pack";

const pack = compileYamlPack(yamlSource);
const engine = createEngine(pack);

const result = engine.evaluateTool("run_command", { CommandLine: "rm -fr /" });
// result.verdict === "deny", result.sealed_blocked === true

const receipt = await createDecisionReceipt({
  result,
  subject: "ReleaseAgent",
  tool: "run_command",
  args: { CommandLine: "rm -fr /", api_token: "secret-value" },
  prev_receipt_hash: null,
});
```

### Subpath Exports

- `deontic-engine` — Core evaluator, composer, `whatIf`, `shell-norm`, RFC 8785 JCS receipts, and `createEngine`.
- `deontic-engine/pack` — Pure YAML 1.2 DSL compiler, embedded JSON Schema validator, linter, `INV-01..06`, `AUD-01..06`, and `checkPacks`.
- `deontic-engine/probes` — Pure offline 4-primitive probe compiler & host-pinned fact ingestion (`compileProbes`, `ingestProbes`).
- `deontic-engine/rdf` — Policy graph Turtle export (`exportReiTurtle`).

---

## CLI (6 Canonical Verbs)

```bash
deontic init --dir ./my-pack --id my-pack [--format yaml|json]
deontic check packs/devsecops-release-gates packs/incident-freeze-overlay [--available-tools run_command,rollback_deployment]
deontic eval --pack packs/devsecops-release-gates --tool run_command --args '{"CommandLine":"bun test"}' [--receipt] [--shadow]
deontic what-if --pack packs/devsecops-release-gates --request ./req.json --target force_ask
deontic serve hook --event PreToolUse --pack packs/devsecops-release-gates --state-dir /tmp/deontic-state
deontic serve mcp --packs-root packs [--stdio | --http --host 127.0.0.1 --port 31346]
deontic demo [--json]
```

---

## Runtime Matrix

| Runtime | Core (`src/core/**` / `dist/core/**`) | CLI / Hooks / MCP (`dist/cli.js`) |
|---|---|---|
| **Node 22+** | Pure ESM + WebCrypto (zero `node:*`) | Native `node dist/cli.js` |
| **Bun 1.4+** | Pure ESM + WebCrypto | Native `bun dist/cli.js` |
| **Deno 2+** | Pure ESM + WebCrypto | Pure exports supported |
| **Edge Workers / Browser** | Pure ESM + WebCrypto | Embed core subpaths directly |

---

## Agent Host, Hook, MCP & ACP Portability

`deontic-engine` separates its **pure ESM core** (`src/core/**` -> `dist/core/**`) from host adapters so any coding agent, extension, or ACP-compatible client can enforce identical deterministic rules:

| Integration Surface | Entrypoint / Manifest | Notes |
|---|---|---|
| **Generic JSON / ACP Tool Gate** | `deontic serve hook --event generic --pack <path>` | Stdin/stdout JSON evaluation for Agent Client Protocol (ACP) bridges, OpenCode, Cursor, or custom runners |
| **Lifecycle Hooks (Claude Code / Antigravity)** | `deontic serve hook --event PreToolUse\|PostToolUse\|Stop --pack <path> --state-dir <dir>` | Hash-chained (optional HMAC) state directory; fails closed on `Stop` until `CTD` remedial tools succeed |
| **Model Context Protocol (MCP)** | `deontic serve mcp --packs-root packs [--stdio \| --http --host 127.0.0.1 --port 31346]` | Confined loopback HTTP (`Origin`/`Host` 403 allowlist) or stdio transport with `server.json` parity |
| **Claude Code Plugin / Skill** | `.claude-plugin/{plugin.json,marketplace.json}` + `.agents/skills/deontic-engine/SKILL.md` | Exposes the canonical skill manifest for `/plugin` installs |
| **Antigravity Host Adapter** | `adapters/antigravity/{plugin.json,hooks.json,mcp_config.json}` | Opt-in reference manifests (disabled by default; configure `--state-dir` before enabling) |
| **Universal ESM Library** | `import { createEngine } from "deontic-engine"` | Embeds directly in Node 22+, Bun, Deno, browsers, and edge Workers with zero `node:*` imports |

---

## Security & Hygiene Guarantees

- **Zero runtime dependencies** (`dependencies` absent; only `typescript` and `@types/bun` in `devDependencies`).
- **Confused-deputy defense:** `toolMatched && !argMatched` always fails closed (`deny`), even under `--unmapped-tool-policy allow`; generic dispatchers (`call_mcp_tool`, `bash`, `sh`, `exec`, `eval`, `run_command`) recursively unwrap up to depth 4 and are never eligible for unmapped `allow`.
- **Hardened `--shadow` & fail-closed `Stop`:** `--shadow` still enforces `sealed: true` blocks and arms CTD unless explicit CLI `--allow-shadow-sealed` is passed; `Stop` fails closed on undischarged CTD, tampered state, or `maxContinues` exhaustion unless explicit CLI `--stop-fail-open` is passed. **Zero environment-variable security overrides exist.**
- **Oracle-safe `what-if`:** `expose_what_if` defaults `false` in hook/MCP adapters and suppresses flip targets/thresholds on `request_trust === "untrusted"`.
- **Confined MCP HTTP:** Loopback-only (`127.0.0.1`) by default with strict `Origin` / `Host` allowlisting (`403` on untrusted origins) and `server.json` parity.

---

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md) — Core purity boundary, evaluation pipeline, and v1.1 extension seams
- [docs/runbooks/operations.md](docs/runbooks/operations.md) — Shadow rollout, Stop recovery, key rotation, and MCP hosting
- [packs/README.md](packs/README.md) — Flagship packs (`devsecops-release-gates`, `incident-freeze-overlay`)
- [examples/embedded-agent-monitor-gates/MEMO.md](examples/embedded-agent-monitor-gates/MEMO.md) — Embedded agent monitoring replay pack & field forensics note (`replay.ts`)
- [adapters/antigravity/README.md](adapters/antigravity/README.md) — Optional Antigravity host manifests (disabled by default)
- [SECURITY.md](SECURITY.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [CHANGELOG.md](CHANGELOG.md)
