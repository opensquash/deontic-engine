FROM docker.io/oven/bun:1.4-slim@sha256:cb3bbbb08e13a4a2ff400f24c7a2a1d5efa83f6ef8544d52d95a519631e2fc61 AS builder

WORKDIR /build

COPY package.json bun.lock bunfig.toml tsconfig.json tsconfig.build.json ./
COPY src/ ./src/
COPY scripts/ ./scripts/
COPY schemas/ ./schemas/

RUN bun install --frozen-lockfile && bun run build

FROM docker.io/oven/bun:1.4-slim@sha256:cb3bbbb08e13a4a2ff400f24c7a2a1d5efa83f6ef8544d52d95a519631e2fc61

LABEL org.opencontainers.image.title="deontic-engine" \
      org.opencontainers.image.description="Deterministic zero-dependency policy engine with counterfactual what-if recovery, pinned provenance, shell normalization, RFC 8785 JCS receipts, and stateful Contrary-to-Duty hooks." \
      org.opencontainers.image.source="https://github.com/opensquash/deontic-engine" \
      org.opencontainers.image.licenses="Apache-2.0"

WORKDIR /app

COPY --from=builder /build/dist/ ./dist/
COPY package.json bunfig.toml LICENSE ./
COPY packs/ ./packs/
COPY examples/ ./examples/
COPY schemas/ ./schemas/
COPY scripts/healthcheck.ts ./scripts/healthcheck.ts

RUN mkdir -p /data && chown -R 1000:1000 /app /data

USER 1000:1000

ENV DEONTIC_MCP_HOST=127.0.0.1 \
    DEONTIC_MCP_PORT=31346 \
    DEONTIC_STATE_DIR=/data

EXPOSE 31346

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["bun", "run", "scripts/healthcheck.ts", "--url", "http://127.0.0.1:31346/healthz"]

ENTRYPOINT ["bun", "dist/cli.js"]
CMD ["serve", "mcp", "--packs-root", "/app/packs", "--http", "--host", "127.0.0.1", "--port", "31346"]
