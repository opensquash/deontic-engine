# Optional Antigravity Host Adapter

`deontic-engine` is host-agnostic and runs standalone on Node 22+, Bun, Deno, and edge Workers.
The manifests in this directory (`plugin.json`, `hooks.json`, `mcp_config.json`) are **disabled by default** and provided as an opt-in reference for Antigravity host integration.

Before enabling:

1. Build universal artifacts: `bun run build`
2. Verify target policy packs: `node dist/cli.js check packs/devsecops-release-gates`
3. Configure an explicit `--state-dir` (and optional `DEONTIC_STATE_KEY_FILE` for HMAC state verification) before enabling `PreToolUse` / `PostToolUse` / `Stop` hooks.
