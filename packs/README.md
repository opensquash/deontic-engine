# Flagship Policy Packs

`packs/` holds the two production-hardened flagship packs shipped with `deontic-engine`:

1. [`devsecops-release-gates/`](devsecops-release-gates/README.md) — Deterministic shell normalization (`shell_match`), numeric CI/CD release gates, executable artifact signature verification (`devsec:O-SIGNED-ARTIFACT`), human `force_ask` production promotion, and stateful rollback CTD discharge (`rollback_deployment`).
2. [`incident-freeze-overlay/`](incident-freeze-overlay/README.md) — Composable emergency change-freeze overlay with `IncidentCommander` hotfix exception, unoverridable `sealed: true` audit-trail protection, incident logging obligation, and postmortem deadline.

Additional cross-industry reference packs live under [`../examples/`](../examples/README.md).

Verify every flagship pack:

```bash
node dist/cli.js check packs/devsecops-release-gates packs/incident-freeze-overlay
```
