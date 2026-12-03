#!/usr/bin/env bun
import { chmodSync, existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";

const ROOT = resolve(import.meta.dir, "..");
const DIST = resolve(ROOT, "dist");

if (existsSync(DIST)) {
  rmSync(DIST, { recursive: true, force: true });
}

const tscBin = resolve(ROOT, "node_modules", ".bin", "tsc");
const cmd = existsSync(tscBin)
  ? [tscBin, "-p", resolve(ROOT, "tsconfig.build.json")]
  : ["bun", "x", "--bun", "--no-install", "tsc", "-p", resolve(ROOT, "tsconfig.build.json")];

const proc = Bun.spawnSync(cmd, {
  cwd: ROOT,
  stdout: "inherit",
  stderr: "inherit",
});

if (proc.exitCode !== 0) {
  process.exit(proc.exitCode ?? 1);
}

const cliPath = resolve(DIST, "cli.js");
const bundleRes = await Bun.build({
  entrypoints: [resolve(ROOT, "src/cli.ts")],
  outdir: DIST,
  naming: "cli.js",
  target: "node",
  format: "esm",
  minify: true,
});
if (!bundleRes.success) {
  for (const log of bundleRes.logs) {
    console.error(log);
  }
  process.exit(1);
}
if (!existsSync(cliPath)) {
  console.error(`Build failed: missing ${cliPath}`);
  process.exit(1);
}

const rawCli = readFileSync(cliPath, "utf8");
const withoutShebang = rawCli.replace(/^#!.*\n/, "");
writeFileSync(cliPath, `#!/usr/bin/env node\n${withoutShebang}`, "utf8");
chmodSync(cliPath, 0o755);

for (const rel of [
  "core/index.js",
  "core/index.d.ts",
  "core/pack.js",
  "core/pack.d.ts",
  "core/probes.js",
  "core/probes.d.ts",
  "core/turtle.js",
  "core/turtle.d.ts",
  "cli.js",
]) {
  const full = resolve(DIST, rel);
  if (!existsSync(full)) {
    console.error(`Build failed: expected artifact missing: dist/${rel}`);
    process.exit(1);
  }
}

console.log("Built dist/ universal ESM + .d.ts artifacts.");
