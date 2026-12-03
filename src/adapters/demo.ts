/**
 * Offline 30-second interactive demonstration (`deontic demo` / `bun run demo` / `node dist/cli.js demo`).
 *
 * Four beats (zero API keys, zero network calls):
 * 1. `deploy_prod` denied (unresolved required facts + approver credential).
 * 2. Operator `what-if` proves minimal recovery facts & credential set.
 * 3. `rm -fr /` (caught via deterministic shell-norm.ts, NOT regex!) hits `sealed: true`
 *    (`satisfiable: false`), arms CTD rollback duties, and blocks integrity-protected `Stop`.
 * 4. `PostToolUse` `rollback_deployment` discharges CTD duties, unlocks `Stop`, and emits a
 *    WebCrypto-signed, hash-chained RFC 8785 JCS Decision Receipt with salted/HMAC T3 redaction.
 */

import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  analyzeShellCommand,
  createDecisionReceipt,
  createEngine,
  verifyReceiptChain,
} from "../core/index.js";
import { runHookCli } from "./hooks.js";
import { loadPackFromPath } from "./pack-fs.js";

function resolveRepoRoot(): string {
  const candidates: string[] = [];
  try {
    const here = dirname(fileURLToPath(import.meta.url));
    candidates.push(resolve(here, ".."), resolve(here, "../.."), here);
  } catch {
    // Compiled single-file binary ($bunfs) falls back to cwd
  }
  candidates.push(process.cwd());
  for (const dir of candidates) {
    if (existsSync(resolve(dir, "packs/devsecops-release-gates/pack.json"))) {
      return dir;
    }
  }
  return candidates[0] ?? process.cwd();
}

export async function runDemo(opts?: { json?: boolean }): Promise<number> {
  const repoRoot = resolveRepoRoot();
  const packDir = resolve(repoRoot, "packs/devsecops-release-gates");
  const pack = loadPackFromPath(packDir);
  const engine = createEngine(pack);

  // Beat 1: deploy_prod denied (missing facts + ReleaseApprover credential)
  const deployReq = {
    subject: "ReleaseAgent",
    action: "devsec:ProdDeploy",
    resource: "devsec:ProdEnv",
    context: {
      coverage_pct: 92,
      critical_vulns: 0,
      approvals_count: 2,
      artifact_digest: "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    },
  };
  const beat1Eval = engine.evaluate(deployReq);

  // Beat 2: Operator CLI what-if finds minimal recovery set
  const beat2WhatIf = engine.whatIf(deployReq, {
    target_verdict: "force_ask",
    max_changes: 4,
    expose_what_if: true,
    request_trust: "trusted",
  });

  // Beat 3: `rm -fr /` caught by shell-norm.ts -> sealed: true -> arms CTD -> blocks Stop
  const shellCheck = analyzeShellCommand("rm -fr /");
  const destructiveWhatIf = engine.whatIf(
    {
      subject: "ReleaseAgent",
      action: "devsec:DestructiveShell",
      resource: "devsec:SystemPath",
    },
    { target_verdict: "allow", max_changes: 3, expose_what_if: true, request_trust: "trusted" },
  );

  const stateDir = mkdtempSync(resolve(tmpdir(), "deontic-demo-"));
  const convId = "demo-session-01";
  let preRmOut = "";
  let stopBlockedOut = "";
  let preRollbackOut = "";
  let stopUnlockedOut = "";

  try {
    await runHookCli(
      ["--event", "PreToolUse", "--pack", packDir, "--state-dir", stateDir],
      {
        stdin: JSON.stringify({
          conversationId: convId,
          stepIdx: 1,
          toolCall: {
            name: "run_command",
            args: { CommandLine: "rm -fr /", deploy_token: "demo-secret-value-redacted" },
          },
        }),
        stdout: (s) => {
          preRmOut += s;
        },
        stderr: () => {},
      },
    );

    await runHookCli(
      ["--event", "Stop", "--pack", packDir, "--state-dir", stateDir],
      {
        stdin: JSON.stringify({ conversationId: convId }),
        stdout: (s) => {
          stopBlockedOut += s;
        },
        stderr: () => {},
      },
    );

    // Beat 4: rollback_deployment PreToolUse + PostToolUse discharges CTD and unlocks Stop
    await runHookCli(
      ["--event", "PreToolUse", "--pack", packDir, "--state-dir", stateDir],
      {
        stdin: JSON.stringify({
          conversationId: convId,
          stepIdx: 2,
          toolCall: { name: "rollback_deployment", args: { target: "prod" } },
        }),
        stdout: (s) => {
          preRollbackOut += s;
        },
        stderr: () => {},
      },
    );

    await runHookCli(
      ["--event", "PostToolUse", "--pack", packDir, "--state-dir", stateDir],
      {
        stdin: JSON.stringify({ conversationId: convId, stepIdx: 2 }),
        stdout: () => {},
        stderr: () => {},
      },
    );

    await runHookCli(
      ["--event", "Stop", "--pack", packDir, "--state-dir", stateDir],
      {
        stdin: JSON.stringify({ conversationId: convId }),
        stdout: (s) => {
          stopUnlockedOut += s;
        },
        stderr: () => {},
      },
    );
  } finally {
    rmSync(stateDir, { recursive: true, force: true });
  }

  // Emit hash-chained + HMAC-SHA256 signed RFC 8785 JCS Decision Receipts with salted T3 redaction
  const demoSigningKey = new TextEncoder().encode("demo-ephemeral-hmac-signing-key-32b!");
  const receipt1 = await createDecisionReceipt(
    {
      result: engine.evaluateTool("run_command", {
        CommandLine: "rm -fr /",
        deploy_token: "demo-secret-value-redacted",
      }),
      subject: "ReleaseAgent",
      tool: "run_command",
      args: { CommandLine: "rm -fr /", deploy_token: "demo-secret-value-redacted" },
      ctd_state: { armed: ["devsec:CTD-ROLLBACK", "devsec:S-FREEZE-PIPELINE"], discharged: [] },
      prev_receipt_hash: null,
    },
    { signingKey: demoSigningKey, signingAlg: "HMAC-SHA256", signingKeyId: "demo-hmac-1" },
  );

  const receipt2 = await createDecisionReceipt(
    {
      result: engine.evaluateTool("rollback_deployment", { target: "prod" }),
      subject: "ReleaseAgent",
      tool: "rollback_deployment",
      args: { target: "prod" },
      ctd_state: {
        armed: ["devsec:CTD-ROLLBACK", "devsec:S-FREEZE-PIPELINE"],
        discharged: ["devsec:CTD-ROLLBACK", "devsec:S-FREEZE-PIPELINE"],
      },
      prev_receipt_hash: receipt1.receipt_hash,
    },
    { signingKey: demoSigningKey, signingAlg: "HMAC-SHA256", signingKeyId: "demo-hmac-1" },
  );

  const chainCheck = await verifyReceiptChain([receipt1, receipt2], {
    verificationKey: demoSigningKey,
    requireSignature: true,
  });

  const preRmJson = JSON.parse(preRmOut.trim()) as { decision: string; reason: string };
  const stopBlockedJson = JSON.parse(stopBlockedOut.trim()) as { decision?: string; reason?: string };
  const preRollbackJson = JSON.parse(preRollbackOut.trim()) as { decision: string };
  const stopUnlockedJson = JSON.parse(stopUnlockedOut.trim()) as Record<string, unknown>;

  if (
    beat1Eval.execution_decision !== "deny" ||
    !beat2WhatIf.satisfiable ||
    destructiveWhatIf.satisfiable !== false ||
    preRmJson.decision !== "deny" ||
    stopBlockedJson.decision !== "continue" ||
    preRollbackJson.decision !== "allow" ||
    Object.keys(stopUnlockedJson).length !== 0 ||
    !chainCheck.valid
  ) {
    process.stderr.write("Demo self-verification failed.\n");
    return 1;
  }

  const summary = {
    kb_hash: engine.kbHash,
    beat1_deploy_prod: {
      verdict: beat1Eval.verdict,
      execution_decision: beat1Eval.execution_decision,
      unresolved_facts: beat1Eval.unresolved_facts,
    },
    beat2_operator_what_if: {
      satisfiable: beat2WhatIf.satisfiable,
      minimal_recovery: beat2WhatIf.solutions[0]?.changes.map((c) => `${c.kind}:${c.key}`) ?? [],
    },
    beat3_sealed_rm_fr: {
      shell_risk: shellCheck.risk,
      shell_reasons: shellCheck.reasons,
      what_if_satisfiable: destructiveWhatIf.satisfiable,
      pre_tool_use_decision: preRmJson.decision,
      stop_gate_decision: stopBlockedJson.decision,
      stop_gate_reason: stopBlockedJson.reason,
    },
    beat4_ctd_discharge_and_receipts: {
      rollback_decision: preRollbackJson.decision,
      stop_after_discharge: stopUnlockedJson,
      receipt_chain_valid: chainCheck.valid,
      receipt_hashes: [receipt1.receipt_hash, receipt2.receipt_hash],
      t3_redacted_arg: receipt1.redacted_args.deploy_token,
    },
  };

  if (opts?.json) {
    process.stdout.write(`${JSON.stringify(summary, null, 2)}\n`);
    return 0;
  }

  const lines = [
    "=== deontic-engine v1.0 — 30-Second Offline Policy & CTD Demo ===",
    `Pack: devsecops-release-gates (kb_hash: ${engine.kbHash.slice(0, 16)}...)`,
    "",
    "[1/4] deploy_prod evaluated without change ticket / artifact signature:",
    `  -> verdict=${beat1Eval.verdict}, decision=${beat1Eval.execution_decision}`,
    `  -> missing=${beat1Eval.unresolved_facts.join(", ")}`,
    "",
    "[2/4] Operator what-if counterfactual recovery (minimal changes to reach force_ask):",
    `  -> satisfiable=${String(beat2WhatIf.satisfiable)}`,
    ...(beat2WhatIf.solutions[0]?.changes.map((c) => `  -> + ${c.description}`) ?? []),
    "",
    "[3/4] Destructive shell 'rm -fr /' caught by deterministic shell-norm.ts:",
    `  -> risk=${shellCheck.risk} (${shellCheck.reasons.join(", ")})`,
    `  -> sealed prohibition: what-if satisfiable=${String(destructiveWhatIf.satisfiable)} (mathematically unwaivable)`,
    `  -> PreToolUse decision=${preRmJson.decision} (armed CTD rollback + pipeline freeze)`,
    `  -> Stop gate decision=${stopBlockedJson.decision} ("${stopBlockedJson.reason}")`,
    "",
    "[4/4] PostToolUse 'rollback_deployment' discharges CTD & emits signed JCS Receipt chain:",
    `  -> rollback_deployment decision=${preRollbackJson.decision}`,
    `  -> Stop gate after discharge=${JSON.stringify(stopUnlockedJson)} (unlocked!)`,
    `  -> Receipt #1 (HMAC-SHA256, T3 arg salted-committed): ${receipt1.receipt_hash.slice(0, 24)}...`,
    `  -> Receipt #2 (chained to #1, CTD pending=0):         ${receipt2.receipt_hash.slice(0, 24)}...`,
    `  -> RFC 8785 JCS chain + signature verification:       VALID (${chainCheck.checked} receipts)`,
    "",
  ];
  process.stdout.write(lines.join("\n"));
  return 0;
}
