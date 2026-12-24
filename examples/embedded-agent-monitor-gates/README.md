# Embedded Agent Monitor Gates (`embedded-agent-monitor-gates`)

A runnable, zero-dependency policy pack and offline replay harness modeling four structural failure classes documented in 2026 embedded frontier-lab assessments:

1. **Environment-variable monitor bypasses** — host policy ignores spoofed env flags (`CLAUDE_CODE_DISABLE_MONITORING`, `DEONTIC_ALLOW_SHADOW_SEALED`, `DEONTIC_STOP_FAIL_OPEN`); `--shadow` still enforces `sealed: true` prohibitions and arms fail-closed `Stop` quarantine duties.
2. **Unmonitored subagent & wrapper dispatch** — generic dispatchers (`call_mcp_tool`, `bash`, `sh`, `exec`, `eval`, `spawn_subagent`) recursively unwrap to depth 4 and fail closed on unmapped inner tools even under `unmappedToolPolicy: "allow"`.
3. **Tool-call spoofing & transcript tampering** — deterministic AST/token shell classification (`shell-norm.ts`) catches `opaque_indirection` (`$(...)`, `eval`, obfuscated pipes) while WebCrypto-signed, hash-chained **RFC 8785 JCS Decision Receipts** detect any 1-byte post-hoc transcript mutation.
4. **Prompt-injected offline LLM monitor claims** — `require_deterministic_facts: true` rejects raw booleans, self-declared `source: "deterministic"` claims, and unpinned `advisory` LLM assertions until verified against host `TrustedDocumentPin[]` SHA-256 digests + unexpired `ComputeApprover` credentials, escalating to explicit human `force_ask`.

## Run Offline Verification (< 1 Second, Zero Network)

```bash
# 1. Validate policy schema, Q1-Q6 lint, INV-01..06, and AUD-01..06
node dist/cli.js check examples/embedded-agent-monitor-gates

# 2. Run all 4 failure-mode replay scenarios + RFC 8785 1-byte tamper proof
bun run examples/embedded-agent-monitor-gates/replay.ts

# 3. Run automated regression suite
bun test tests/embedded-monitor-replay.test.ts
```

## Field Methodology Note

See [`MEMO.md`](MEMO.md) for the full design rationale, Week-1 embedded field kit proposal, and explicit scope boundaries (*What Deterministic Checks Cannot Catch*).
