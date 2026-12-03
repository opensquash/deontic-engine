# Contributing to `deontic-engine`

Thank you for contributing to `deontic-engine`.

## Developer Certificate of Origin (DCO)

Every commit must include a `Signed-off-by` trailer certifying the [Developer Certificate of Origin](https://developercertificate.org/). Use:

```bash
git commit -s -m "feat: describe your change"
```

## Engineering Boundaries

1. **Zero runtime dependencies:** Do not add packages under `"dependencies"` in `package.json`.
2. **Pure core purity:** `src/core/**` must not import `node:*`, `fs`, `process`, `Buffer`, `Bun`, `Deno`, or network primitives. Keep all filesystem, CLI, process, and HTTP logic in `src/adapters/**`.
3. **No env-var security overrides:** Any flag that weakens a security invariant must be an explicit CLI argument, never an environment variable.
4. **Cross-runtime verification:** Changes must pass `bun run build`, `bun run typecheck`, `bun test`, and `node dist/cli.js demo`.

## Verification Checklist Before Opening a PR

```bash
bun run build
bun run typecheck
bun test
bun run demo
node dist/cli.js demo
node dist/cli.js check packs/devsecops-release-gates packs/incident-freeze-overlay
for ex in examples/*; do node dist/cli.js check "$ex"; done
```

## License

Contributions are licensed under the [Apache License 2.0](LICENSE).
