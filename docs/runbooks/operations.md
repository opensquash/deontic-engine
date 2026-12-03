# Operations Runbook

## 1. Safe Shadow Rollout (`--shadow`)

When introducing a new policy pack to an existing agent workflow, start in shadow mode:

```bash
node dist/cli.js serve hook \
  --event PreToolUse \
  --pack packs/devsecops-release-gates \
  --state-dir /var/lib/deontic/state \
  --audit-log /var/log/deontic/audit.ndjson \
  --shadow
```

- By default, `--shadow` **still enforces `sealed: true` blocks** and **arms CTD duties**, while logging non-sealed denials as shadowed decisions and redacting T2/T3 arguments.
- Only if you explicitly accept unblocked sealed commands during an isolated dry-run, pass the CLI-only flag `--allow-shadow-sealed`. Environment variables cannot enable this flag.
- Always verify that `--config-path` (if used) is owned by the operator and not writable by the agent user (`0644` / `0444`).

## 2. Fail-Closed `Stop` & CTD Recovery

`deontic serve hook --event Stop` refuses session termination (`{"decision":"continue",...}`) when:

1. One or more `CONTRARY_TO_DUTY` / `SANCTION` obligations remain undischarged;
2. The persisted state file fails SHA-256 hash-chain or HMAC verification; or
3. `maxContinues` is reached while duties remain pending.

**Recovery procedure:**
1. Inspect the structured JSON diagnostic written to `stderr` (`event: "stop_state_integrity_failure"` or `"stop_max_continues_exhausted"`).
2. Execute the required remedial tool (for example `rollback_deployment`) cleanly so `PostToolUse` discharges the duty.
3. For manual operator override during incident triage, invoke `Stop` once with explicit CLI `--stop-fail-open` and archive the state file for post-incident review.

## 3. State HMAC & Receipt Signing Key Rotation

- **Hook State Integrity (`DEONTIC_STATE_KEY_FILE`):** Mount a `>= 16`-byte random key file with `0400` permissions. Rotate between sessions when zero active CTD duties are open; rotating mid-session invalidates existing state HMACs and fails `Stop` closed by design.
- **JCS Decision Receipts (`DEONTIC_RECEIPT_KEY_FILE`):** Pass a key file with `--receipt` to sign receipts via WebCrypto HMAC-SHA256 or Ed25519. Verify archived chains offline using `verifyReceiptChain()`.

## 4. Loopback MCP Server & Container Deployment

Start locally on loopback:

```bash
node dist/cli.js serve mcp --packs-root packs --http --host 127.0.0.1 --port 31346
```

Verify health and origin protection:

```bash
curl -fsS http://127.0.0.1:31346/healthz
# Untrusted Origin must return HTTP 403:
curl -s -o /dev/null -w '%{http_code}\n' -X POST http://127.0.0.1:31346/mcp \
  -H 'Origin: https://evil.example' -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"ping"}'
```

For containerized operation, use `docker compose up -d` with the provided `compose.yaml` (binds strictly to `127.0.0.1:31346`, `read_only: true`, `cap_drop: [ALL]`, non-root UID `1000`).
