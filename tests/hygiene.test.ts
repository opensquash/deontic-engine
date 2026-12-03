import { describe, expect, test } from "bun:test";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, resolve } from "node:path";

const REPO_ROOT = resolve(import.meta.dir, "..");

function walkFiles(dir: string, ignoreDirs = new Set(["node_modules", ".git", "dist"])): string[] {
  const out: string[] = [];
  if (!existsSync(dir)) return out;
  for (const entry of readdirSync(dir)) {
    if (ignoreDirs.has(entry)) continue;
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) {
      out.push(...walkFiles(full, ignoreDirs));
    } else if (st.isFile()) {
      out.push(full);
    }
  }
  return out;
}

describe("HYG-00..08 Repository Purity, Packaging & Hygiene", () => {
  test("HYG-00: package.json has zero runtime deps, permitted devDeps only, Apache-2.0, and 4 subpath exports", () => {
    const pkg = JSON.parse(readFileSync(join(REPO_ROOT, "package.json"), "utf8")) as Record<string, unknown>;
    expect(pkg.name).toBe("deontic-engine");
    expect(pkg.version).toBe("1.0.0");
    expect(pkg.license).toBe("Apache-2.0");
    expect(pkg.type).toBe("module");

    // Zero runtime dependencies
    const deps = pkg.dependencies as Record<string, string> | undefined;
    expect(deps === undefined || Object.keys(deps).length === 0).toBe(true);

    // Permitted devDependencies only: typescript, @types/bun
    const devDeps = Object.keys((pkg.devDependencies as Record<string, string>) ?? {}).sort();
    expect(devDeps).toEqual(["@types/bun", "typescript"]);

    // 4 canonical subpath exports
    const exportsField = pkg.exports as Record<string, unknown>;
    expect(Object.keys(exportsField).sort()).toEqual([".", "./pack", "./probes", "./rdf"]);

    // Apache-2.0 LICENSE present
    const licenseText = readFileSync(join(REPO_ROOT, "LICENSE"), "utf8");
    expect(licenseText).toContain("Apache License");
    expect(licenseText).toContain("Version 2.0, January 2004");
  });

  test("HYG-01: legacy cut artifacts are deleted and Antigravity manifests are relocated opt-in", () => {
    const allFiles = walkFiles(REPO_ROOT).map((f) => relative(REPO_ROOT, f));
    for (const forbidden of ["v2-compat.ts", "atomizer.baml", "2026-11-23_DRIFT_REPORT.md"]) {
      expect(allFiles.some((f) => f.endsWith(forbidden))).toBe(false);
    }

    const plugin = JSON.parse(
      readFileSync(join(REPO_ROOT, "adapters/antigravity/plugin.json"), "utf8"),
    ) as Record<string, unknown>;
    expect(plugin.disabled).toBe(true);

    const hooks = JSON.parse(
      readFileSync(join(REPO_ROOT, "adapters/antigravity/hooks.json"), "utf8"),
    ) as Record<string, unknown>;
    expect(hooks.enabled).toBe(false);

    const mcpText = readFileSync(join(REPO_ROOT, "adapters/antigravity/mcp_config.json"), "utf8");
    expect(mcpText).not.toContain("serverUrl");
    expect(mcpText).not.toContain("autoApprove");
  });

  test("HYG-02: AGENTS.md and SKILL.md stay strictly <= 60 lines", () => {
    const agentsLines = readFileSync(join(REPO_ROOT, "AGENTS.md"), "utf8").trimEnd().split("\n").length;
    const skillLines = readFileSync(
      join(REPO_ROOT, ".agents/skills/deontic-engine/SKILL.md"),
      "utf8",
    )
      .trimEnd()
      .split("\n").length;

    expect(agentsLines).toBeLessThanOrEqual(60);
    expect(skillLines).toBeLessThanOrEqual(60);
  });

  test("HYG-05: optional external HYGIENE_PATTERNS_FILE scan finds zero private leaks", () => {
    const patternsFile = process.env.HYGIENE_PATTERNS_FILE;
    if (!patternsFile || !existsSync(patternsFile)) {
      return;
    }
    const rawPatterns = readFileSync(patternsFile, "utf8")
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0 && !l.startsWith("#"));
    const regexes = rawPatterns.map((p) => new RegExp(p, "i"));

    const files = walkFiles(REPO_ROOT);
    const hits: string[] = [];
    for (const file of files) {
      const text = readFileSync(file, "utf8");
      for (const re of regexes) {
        if (re.test(text)) {
          hits.push(relative(REPO_ROOT, file));
          break;
        }
      }
    }
    expect(hits).toEqual([]);
  });

  test("HYG-06: zero dynamic code execution or outbound network imports across src/**", () => {
    const srcFiles = walkFiles(join(REPO_ROOT, "src")).filter((f) => f.endsWith(".ts"));
    expect(srcFiles.length).toBeGreaterThan(10);

    const forbiddenDynamic = [
      /\beval\s*\(/,
      /\bnew\s+Function\s*\(/,
      /\bimport\s*\(/,
    ];
    const forbiddenOutboundNet = [
      /\bfetch\s*\(/,
      /\bXMLHttpRequest\b/,
      /\bWebSocket\b/,
      /from\s+["']node:(?:https|net|tls|dgram|dns)["']/,
      /from\s+["'](?:https|net|tls|dgram|dns)["']/,
    ];

    for (const file of srcFiles) {
      const rel = relative(REPO_ROOT, file);
      const text = readFileSync(file, "utf8");
      for (const pat of forbiddenDynamic) {
        expect(pat.test(text), `Dynamic code pattern ${pat} found in ${rel}`).toBe(false);
      }
      for (const pat of forbiddenOutboundNet) {
        expect(pat.test(text), `Outbound network pattern ${pat} found in ${rel}`).toBe(false);
      }
      // node:http is strictly limited to loopback server in src/adapters/mcp-server.ts
      if (rel !== "src/adapters/mcp-server.ts") {
        expect(
          /from\s+["'](?:node:)?http["']/.test(text),
          `Unexpected http import in ${rel}`,
        ).toBe(false);
      }
    }
  });

  test("HYG-07: zero node:*/fs/process/Buffer/Bun/Deno imports or globals inside src/core/** and dist/core/**", () => {
    const coreSrc = walkFiles(join(REPO_ROOT, "src/core")).filter((f) => f.endsWith(".ts"));
    const coreDist = existsSync(join(REPO_ROOT, "dist/core"))
      ? walkFiles(join(REPO_ROOT, "dist/core"), new Set()).filter((f) => f.endsWith(".js"))
      : [];

    expect(coreSrc.length).toBeGreaterThan(10);

    const forbiddenPatterns: Array<{ name: string; re: RegExp }> = [
      { name: "node:* import", re: /from\s+["']node:[^"']+["']/ },
      { name: "bare node builtin import", re: /from\s+["'](?:fs|path|os|crypto|http|https|net|child_process|url|stream|buffer|util)["']/ },
      { name: "process global", re: /\bprocess\.(?:env|argv|cwd|exit|stdout|stderr|stdin|platform)\b/ },
      { name: "Buffer global", re: /\bBuffer\.(?:from|alloc|isBuffer|concat)\b/ },
      { name: "Bun global", re: /\bBun\./ },
      { name: "Deno global", re: /\bDeno\./ },
    ];

    for (const file of [...coreSrc, ...coreDist]) {
      const rel = relative(REPO_ROOT, file);
      const text = readFileSync(file, "utf8");
      for (const { name, re } of forbiddenPatterns) {
        expect(re.test(text), `Purity violation (${name}) in ${rel}`).toBe(false);
      }
    }
  });

  test("HYG-08: zero environment-variable security overrides exist in src/**", () => {
    const srcFiles = walkFiles(join(REPO_ROOT, "src")).filter((f) => f.endsWith(".ts"));
    const forbiddenEnvBypass = [
      /DEONTIC_ALLOW_SHADOW_SEALED/,
      /DEONTIC_STOP_FAIL_OPEN/,
      /ALLOW_SHADOW_SEALED/,
      /STOP_FAIL_OPEN/,
    ];
    for (const file of srcFiles) {
      const rel = relative(REPO_ROOT, file);
      const text = readFileSync(file, "utf8");
      for (const pat of forbiddenEnvBypass) {
        expect(pat.test(text), `Forbidden env-var bypass ${pat} found in ${rel}`).toBe(false);
      }
    }
  });
});
