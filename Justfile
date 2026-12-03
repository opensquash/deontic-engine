set shell := ["bash", "-euo", "pipefail", "-c"]

default:
    @just --list

build:
    bun run build

test:
    bun test

typecheck:
    bun run typecheck

check:
    node dist/cli.js check packs/devsecops-release-gates packs/incident-freeze-overlay

demo:
    bun run demo
