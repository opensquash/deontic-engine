import { describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import {
  MCP_SERVER_INFO,
  createMcpHttpServer,
  processMcpJsonRpcObject,
} from "../src/adapters/mcp-server.js";
import { loadPackFromPath } from "../src/adapters/pack-fs.js";
import { composePacks } from "../src/core/index.js";
import { exportReiTurtle } from "../src/core/turtle.js";

const REPO_ROOT = resolve(import.meta.dir, "..");
const CLI_DIST = resolve(REPO_ROOT, "dist/cli.js");
const PACKS_ROOT = resolve(REPO_ROOT, "packs");
const DEVSEC_DIR = resolve(PACKS_ROOT, "devsecops-release-gates");

describe("Universal Runtime Compatibility (Bun, Node 22, Deno), RDF Export & Confined MCP", () => {
  test("compiled dist/ exports ('.', './pack', './probes', './rdf') execute cleanly under Node 22", () => {
    const script = `
      import * as root from "./dist/core/index.js";
      import * as pack from "./dist/core/pack.js";
      import * as probes from "./dist/core/probes.js";
      import * as rdf from "./dist/core/turtle.js";

      const p = pack.compileYamlPack(\`pack: node-smoke
version: 1.0.0
namespace: ns
rules:
  - id: ns:P-OK
    modality: PERMITTED
    action: ns:Run
    resource: ns:Box
    unconditional: true
    justification: Node ESM smoke test.
\`);
      const check = pack.checkPacks([p]);
      if (!check.passed) throw new Error("checkPacks failed");
      const eng = root.createEngine(p);
      const res = eng.evaluate({ subject: "S", action: "ns:Run", resource: "ns:Box" });
      if (res.execution_decision !== "allow") throw new Error("expected allow");
      const ttl = rdf.exportReiTurtle(eng.stack);
      if (!ttl.includes("@prefix ns:")) throw new Error("missing rdf prefix");
      if (typeof probes.ingestProbes !== "function") throw new Error("missing probes export");
      const receipt = await root.createDecisionReceipt({
        result: res,
        subject: "S",
        args: { secret_token: "top-secret" },
        prev_receipt_hash: null,
      });
      const v = await root.verifyDecisionReceipt(receipt);
      if (!v.valid) throw new Error("receipt verification failed");
      console.log(JSON.stringify({ ok: true, hash: receipt.receipt_hash.slice(0, 12) }));
    `;
    const proc = spawnSync("node", ["--input-type=module", "-e", script], {
      cwd: REPO_ROOT,
      encoding: "utf8",
    });
    expect(proc.status, `Node stderr: ${proc.stderr}`).toBe(0);
    expect(JSON.parse(proc.stdout.trim()).ok).toBe(true);
  });

  test("compiled dist/ pure core exports execute cleanly under Deno (when installed)", () => {
    const which = spawnSync("which", ["deno"], { encoding: "utf8" });
    if (which.status !== 0) return;

    const script = `
      import * as root from "./dist/core/index.js";
      import * as pack from "./dist/core/pack.js";
      import * as probes from "./dist/core/probes.js";
      import * as rdf from "./dist/core/turtle.js";

      const p = pack.compileYamlPack(\`pack: deno-smoke
version: 1.0.0
namespace: dn
rules:
  - id: dn:F-SEALED
    modality: PROHIBITED
    action: dn:Nuke
    resource: dn:Prod
    sealed: true
    unconditional: true
    justification: Deno sealed prohibition smoke test.
\`);
      const eng = root.createEngine(p);
      const res = eng.evaluate({ subject: "Agent", action: "dn:Nuke", resource: "dn:Prod" });
      if (res.execution_decision !== "deny" || !res.sealed_blocked) throw new Error("expected sealed deny");
      const ttl = rdf.exportReiTurtle(eng.stack);
      if (!ttl.includes("@prefix dn:")) throw new Error("missing turtle prefix");
      if (typeof probes.compileProbes !== "function") throw new Error("missing compileProbes");
      console.log(JSON.stringify({ ok: true, sealed: res.sealed_blocked }));
    `;
    const proc = spawnSync("deno", ["eval", script], {
      cwd: REPO_ROOT,
      encoding: "utf8",
    });
    expect(proc.status, `Deno stderr: ${proc.stderr}`).toBe(0);
    expect(JSON.parse(proc.stdout.trim()).ok).toBe(true);
  });

  test("dist/cli.js 6 verbs (init, check, eval, what-if, demo) run cleanly under both bun and node", () => {
    const tmp = mkdtempSync(join(tmpdir(), "deontic-cli-"));
    try {
      for (const runtime of ["bun", "node"]) {
        const initDir = join(tmp, `pack-${runtime}`);
        const initProc = spawnSync(
          runtime,
          [CLI_DIST, "init", "--dir", initDir, "--id", `smoke-${runtime}`, "--format", "yaml"],
          { cwd: REPO_ROOT, encoding: "utf8" },
        );
        expect(initProc.status, `${runtime} init stderr: ${initProc.stderr}`).toBe(0);

        const checkProc = spawnSync(runtime, [CLI_DIST, "check", initDir, "--json"], {
          cwd: REPO_ROOT,
          encoding: "utf8",
        });
        expect(checkProc.status, `${runtime} check stderr: ${checkProc.stderr}`).toBe(0);
        expect(JSON.parse(checkProc.stdout).passed).toBe(true);

        const evalProc = spawnSync(
          runtime,
          [
            CLI_DIST,
            "eval",
            "--pack",
            DEVSEC_DIR,
            "--tool",
            "run_command",
            "--args",
            '{"CommandLine":"rm -fr /"}',
            "--receipt",
          ],
          { cwd: REPO_ROOT, encoding: "utf8" },
        );
        expect(evalProc.status, `${runtime} eval stderr: ${evalProc.stderr}`).toBe(0);
        const evalJson = JSON.parse(evalProc.stdout);
        expect(evalJson.execution_decision).toBe("deny");
        expect(evalJson.receipt.receipt_hash).toHaveLength(64);

        const whatIfProc = spawnSync(
          runtime,
          [
            CLI_DIST,
            "what-if",
            "--pack",
            DEVSEC_DIR,
            "--request",
            JSON.stringify({
              subject: "ReleaseAgent",
              action: "devsec:ProdDeploy",
              resource: "devsec:ProdEnv",
              context: {
                coverage_pct: 90,
                critical_vulns: 0,
                approvals_count: 2,
                artifact_digest: "sha256:abc",
              },
            }),
            "--target",
            "force_ask",
            "--max-changes",
            "4",
          ],
          { cwd: REPO_ROOT, encoding: "utf8" },
        );
        expect(whatIfProc.status, `${runtime} what-if stderr: ${whatIfProc.stderr}`).toBe(0);
        expect(JSON.parse(whatIfProc.stdout).satisfiable).toBe(true);

        const demoProc = spawnSync(runtime, [CLI_DIST, "demo", "--json"], {
          cwd: REPO_ROOT,
          encoding: "utf8",
        });
        expect(demoProc.status, `${runtime} demo stderr: ${demoProc.stderr}`).toBe(0);
        expect(JSON.parse(demoProc.stdout).beat4_ctd_discharge_and_receipts.receipt_chain_valid).toBe(
          true,
        );
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  test("./rdf Turtle export produces valid W3C Rei/OWL Turtle for flagship packs", () => {
    const devsec = loadPackFromPath(DEVSEC_DIR);
    const kb = composePacks([devsec]);
    const composedTtl = exportReiTurtle(kb);

    expect(composedTtl).toContain("@prefix deontic:");
    expect(composedTtl).toContain("@prefix devsec:");
    expect(composedTtl).toContain("devsec:F-DESTRUCTIVE-CMD");
    expect(composedTtl).toContain("devsec:O-SIGNED-ARTIFACT");
    expect(composedTtl).toContain("devsec:CTD-ROLLBACK");
  });

  test("serve mcp loopback 127.0.0.1 enforces strict Origin 403, serves /healthz + JSON-RPC, and matches server.json parity", async () => {
    const serverJson = JSON.parse(
      readFileSync(join(REPO_ROOT, "server.json"), "utf8"),
    ) as {
      name: string;
      version: string;
      packages: Array<{ identifier: string; version: string; transport: { type: string } }>;
      remotes: Array<{ type: string; url: string }>;
    };
    const pkgJson = JSON.parse(readFileSync(join(REPO_ROOT, "package.json"), "utf8")) as {
      name: string;
      version: string;
    };
    expect(serverJson.version).toBe(MCP_SERVER_INFO.version);
    expect(serverJson.version).toBe(pkgJson.version);
    expect(serverJson.packages[0]?.identifier).toBe(pkgJson.name);
    expect(serverJson.packages[0]?.version).toBe(pkgJson.version);
    expect(serverJson.remotes[0]?.url).toBe("http://127.0.0.1:31346/mcp");

    // 2. Reject non-loopback host via runMcpCli without --allow-non-loopback
    const nonLoopbackProc = spawnSync(
      "node",
      [CLI_DIST, "serve", "mcp", "--packs-root", PACKS_ROOT, "--http", "--host", "0.0.0.0", "--port", "0"],
      { cwd: REPO_ROOT, encoding: "utf8" },
    );
    expect(nonLoopbackProc.status).not.toBe(0);

    // 3. Start loopback HTTP server on ephemeral port 0
    const mcpCfg = {
      packsRoot: PACKS_ROOT,
      exposeWhatIf: false,
      transport: "http" as const,
      host: "127.0.0.1",
      port: 0,
      allowNonLoopback: false,
    };
    const srv = createMcpHttpServer(mcpCfg);
    await new Promise<void>((res, rej) => {
      srv.once("error", rej);
      srv.listen(0, "127.0.0.1", () => res());
    });

    try {
      const addr = srv.address();
      expect(addr && typeof addr === "object").toBe(true);
      const port = (addr as { port: number }).port;
      expect(port).toBeGreaterThan(0);

      const hz = await fetch(`http://127.0.0.1:${port}/healthz`);
      expect(hz.status).toBe(200);
      const hzJson = (await hz.json()) as {
        ok: boolean;
        service: string;
        version: string;
      };
      expect(hzJson.ok).toBe(true);
      expect(hzJson.service).toBe(MCP_SERVER_INFO.name);
      expect(hzJson.version).toBe(MCP_SERVER_INFO.version);

      // Untrusted Origin MUST return HTTP 403
      const evilOrigin = await fetch(`http://127.0.0.1:${port}/mcp`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: "https://evil.example",
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
      });
      expect(evilOrigin.status).toBe(403);

      // Loopback Origin succeeds with initialize + deontic_list_packs
      const initResp = await fetch(`http://127.0.0.1:${port}/mcp`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: `http://127.0.0.1:${port}`,
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "initialize" }),
      });
      expect(initResp.status).toBe(200);
      const initBody = (await initResp.json()) as {
        result: { serverInfo: { name: string; version: string } };
      };
      expect(initBody.result.serverInfo).toEqual(MCP_SERVER_INFO);

      const listPacksResp = await fetch(`http://127.0.0.1:${port}/mcp`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 3,
          method: "tools/call",
          params: { name: "deontic_list_packs", arguments: {} },
        }),
      });
      expect(listPacksResp.status).toBe(200);
      const lpBody = (await listPacksResp.json()) as {
        result: { content: Array<{ text: string }> };
      };
      const packsList = JSON.parse(lpBody.result.content[0]!.text) as {
        packs: Array<{ pack_id: string }>;
      };
      expect(packsList.packs.map((p) => p.pack_id).sort()).toEqual([
        "devsecops-release-gates",
        "incident-freeze-overlay",
      ]);

      // Direct JSON-RPC dispatch parity
      const toolsResp = processMcpJsonRpcObject({ jsonrpc: "2.0", id: 4, method: "tools/list" }, mcpCfg);
      const tools = (toolsResp?.result as { tools: Array<{ name: string }> }).tools.map(
        (t) => t.name,
      );
      expect(tools).toContain("deontic_evaluate");
      expect(tools).toContain("deontic_what_if");
      expect(tools).toContain("deontic_validate_pack");
    } finally {
      await new Promise<void>((res) => srv.close(() => res()));
    }
  });
});
