/**
 * Canonical 6-verb CLI for `deontic-engine` v1.0 (`deontic`):
 *   init | check | eval | what-if | serve <hook|mcp> | demo
 */

import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  auditRules,
  composePacks,
  createDecisionReceipt,
  evaluateDeonticRequest,
  evaluateToolCall,
  explainResult,
  parseAuditCheckToken,
  solveWhatIf,
  VALID_AUDIT_PROFILES,
  VALID_PROVENANCE_MODES,
  validatePackOrCatalog,
  verifyStackInvariants,
  type AuditCheckId,
  type AuditProfile,
  type EvaluateRequest,
  type HitPolicy,
  type ProvenanceMode,
  type RequestTrust,
  type TrustedDocumentPin,
  type UnmappedToolPolicy,
  type UnresolvedPolicy,
} from "../core/index.js";
import { exportReiTurtle } from "../core/turtle.js";
import { runDemo } from "./demo.js";
import { runHookCli } from "./hooks.js";
import { runMcpCli } from "./mcp-server.js";
import { initPack, loadPackFromPath } from "./pack-fs.js";

const VERSION = "1.0.0";

function writeStdout(text: string): void {
  process.stdout.write(text.endsWith("\n") ? text : `${text}\n`);
}

function writeStderr(text: string): void {
  process.stderr.write(text.endsWith("\n") ? text : `${text}\n`);
}

function printUsage(): void {
  writeStdout(
    [
      `deontic-engine v${VERSION} — Deterministic Policy, What-If Recovery, Provenance & CTD Engine`,
      "",
      "Usage:",
      "  deontic init --dir <path> --id <pack-id> [--format yaml|json] [--mode operational_rule|strict_verbatim] [--prefix <ns>]",
      "  deontic check <pack-path...> [--available-tools <t1,t2>] [--profile soundness|posture|all] [--strict] [--rdf] [--json]",
      "  deontic eval --pack <path> (--request <json|file> | --tool <name> [--args <json|file>]) [options]",
      "  deontic what-if --pack <path> --request <json|file> [--target allow|ask|force_ask] [--max-changes <n>]",
      "  deontic serve hook --event <PreToolUse|PostToolUse|Stop|generic> --pack <path> [options]",
      "  deontic serve mcp --packs-root <dir> [--stdio | --http --host 127.0.0.1 --port 31346] [options]",
      "  deontic demo [--json]",
    ].join("\n"),
  );
}

interface ParsedArgs {
  flags: Map<string, string[]>;
  booleans: Set<string>;
  positionals: string[];
}

function parseSimpleArgs(
  argv: readonly string[],
  booleanFlags: ReadonlySet<string>,
): { parsed?: ParsedArgs; error?: string } {
  const flags = new Map<string, string[]>();
  const booleans = new Set<string>();
  const positionals: string[] = [];

  for (let i = 0; i < argv.length; i++) {
    const tok = argv[i]!;
    if (tok === "-h" || tok === "--help") {
      booleans.add("help");
      continue;
    }
    if (tok === "-v" || tok === "--version") {
      booleans.add("version");
      continue;
    }
    if (!tok.startsWith("--")) {
      positionals.push(tok);
      continue;
    }
    const eqIdx = tok.indexOf("=");
    if (eqIdx > 2) {
      const name = tok.slice(2, eqIdx);
      const val = tok.slice(eqIdx + 1);
      const list = flags.get(name) ?? [];
      list.push(val);
      flags.set(name, list);
      continue;
    }
    const name = tok.slice(2);
    if (booleanFlags.has(name)) {
      booleans.add(name);
      continue;
    }
    const next = argv[i + 1];
    if (next === undefined || next.startsWith("--")) {
      return { error: `Flag '--${name}' requires a value.` };
    }
    i += 1;
    const list = flags.get(name) ?? [];
    list.push(next);
    flags.set(name, list);
  }

  return { parsed: { flags, booleans, positionals } };
}

function readJsonArg(raw: string, label: string): Record<string, unknown> {
  const trimmed = raw.trim();
  let text = trimmed;
  if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) {
    const abs = resolve(trimmed);
    if (!existsSync(abs)) {
      throw new Error(`${label} file not found: '${trimmed}'.`);
    }
    text = readFileSync(abs, "utf8");
  }
  const parsed = JSON.parse(text) as unknown;
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(`${label} must be a JSON object.`);
  }
  return parsed as Record<string, unknown>;
}

function collectPackRefs(parsed: ParsedArgs): string[] {
  const refs: string[] = [];
  for (const p of parsed.flags.get("pack") ?? []) {
    if (p.trim()) refs.push(p.trim());
  }
  for (const csv of parsed.flags.get("packs") ?? []) {
    for (const part of csv.split(",")) {
      if (part.trim()) refs.push(part.trim());
    }
  }
  for (const pos of parsed.positionals) {
    if (pos.trim()) refs.push(pos.trim());
  }
  return refs;
}

export async function runCli(argv: string[]): Promise<number> {
  if (argv.length === 0 || argv[0] === "-h" || argv[0] === "--help") {
    printUsage();
    return 0;
  }
  if (argv[0] === "-v" || argv[0] === "--version") {
    writeStdout(VERSION);
    return 0;
  }

  const verb = argv[0]!;
  const rest = argv.slice(1);

  try {
    switch (verb) {
      case "init": {
        const res = parseSimpleArgs(rest, new Set(["json"]));
        if (res.error || !res.parsed) {
          writeStderr(res.error ?? "Invalid arguments.");
          return 2;
        }
        if (res.parsed.booleans.has("help")) {
          writeStdout(
            "Usage: deontic init --dir <path> --id <pack-id> [--format yaml|json] [--mode operational_rule|strict_verbatim] [--prefix <ns>] [--title <title>]",
          );
          return 0;
        }
        const targetDir = res.parsed.flags.get("dir")?.[0] ?? res.parsed.positionals[0];
        const packId = res.parsed.flags.get("id")?.[0] ?? res.parsed.flags.get("pack-id")?.[0];
        if (!targetDir || !packId) {
          writeStderr("init requires --dir <path> and --id <pack-id>.");
          return 2;
        }
        const rawMode = res.parsed.flags.get("mode")?.[0] ?? "operational_rule";
        if (!VALID_PROVENANCE_MODES.has(rawMode as ProvenanceMode)) {
          writeStderr(`Invalid --mode '${rawMode}': expected operational_rule or strict_verbatim.`);
          return 2;
        }
        const rawFmt = res.parsed.flags.get("format")?.[0] ?? "yaml";
        if (rawFmt !== "yaml" && rawFmt !== "json") {
          writeStderr(`Invalid --format '${rawFmt}': expected yaml or json.`);
          return 2;
        }
        const created = initPack({
          targetDir,
          packId,
          mode: rawMode as ProvenanceMode,
          prefix: res.parsed.flags.get("prefix")?.[0],
          title: res.parsed.flags.get("title")?.[0],
          format: rawFmt,
        });
        writeStdout(JSON.stringify(created, null, 2));
        return 0;
      }

      case "check": {
        const res = parseSimpleArgs(rest, new Set(["strict", "json", "rdf"]));
        if (res.error || !res.parsed) {
          writeStderr(res.error ?? "Invalid arguments.");
          return 2;
        }
        if (res.parsed.booleans.has("help")) {
          writeStdout(
            "Usage: deontic check <pack-path...> [--available-tools <t1,t2>] [--profile soundness|posture|all] [--check AUD-01,AUD-06] [--strict] [--rdf] [--json]",
          );
          return 0;
        }
        const packRefs = collectPackRefs(res.parsed);
        if (packRefs.length === 0) {
          writeStderr("check requires at least one pack directory or policy.yaml path.");
          return 2;
        }

        const loaded = packRefs.map((p) => loadPackFromPath(p));
        const lint = validatePackOrCatalog(loaded, {
          strictCompleteness: res.parsed.booleans.has("strict"),
        });
        const stack = composePacks(loaded);
        const invariants = verifyStackInvariants(stack);

        const rawProfile = res.parsed.flags.get("profile")?.[0];
        let profile: AuditProfile = "all";
        if (rawProfile) {
          if (!VALID_AUDIT_PROFILES.has(rawProfile as AuditProfile)) {
            writeStderr(`Invalid --profile '${rawProfile}': expected soundness, posture, or all.`);
            return 2;
          }
          profile = rawProfile as AuditProfile;
        }

        let checks: AuditCheckId[] | undefined;
        const rawChecks = res.parsed.flags.get("check") ?? [];
        if (rawChecks.length > 0) {
          checks = [];
          for (const csv of rawChecks) {
            for (const tok of csv.split(",")) {
              const id = parseAuditCheckToken(tok);
              if (!id) {
                writeStderr(`Unknown audit check '${tok}'.`);
                return 2;
              }
              checks.push(id);
            }
          }
        }

        const rawAvail = res.parsed.flags.get("available-tools") ?? [];
        const availableTools =
          rawAvail.length > 0
            ? rawAvail.flatMap((csv) => csv.split(",").map((s) => s.trim()).filter(Boolean))
            : undefined;

        const audit = auditRules(stack, {
          profile,
          checks,
          available_tools: availableTools,
        });

        const passed = lint.passed && invariants.passed && audit.passed;

        if (res.parsed.booleans.has("rdf")) {
          const ttl = exportReiTurtle(stack);
          writeStdout(ttl);
          return passed ? 0 : 1;
        }

        const report = {
          passed,
          kb_hash: stack.kb_hash,
          packs: stack.pack_order,
          atom_count: stack.atoms.length,
          lint: {
            passed: lint.passed,
            errors: lint.errors,
            warnings: lint.warnings,
          },
          invariants: {
            passed: invariants.passed,
            checks: invariants.checks.map((c) => ({
              id: c.id,
              passed: c.passed,
              checked_count: c.checked_count,
              details: c.details,
            })),
          },
          audit: {
            passed: audit.passed,
            checks_run: audit.checks_run,
            errors: audit.errors,
            warnings: audit.warnings,
          },
        };

        if (res.parsed.booleans.has("json")) {
          writeStdout(JSON.stringify(report, null, 2));
        } else {
          writeStdout(
            `${passed ? "PASS" : "FAIL"} ${stack.pack_order.join("+")} (atoms=${stack.atoms.length}, kb_hash=${stack.kb_hash.slice(0, 16)}..., lint_err=${lint.errors.length}, inv_err=${invariants.errors.length}, audit_err=${audit.errors.length}, audit_warn=${audit.warnings.length})`,
          );
          for (const e of [...lint.errors, ...invariants.errors, ...audit.errors]) {
            writeStderr(`  ERROR [${e.code}] ${e.atom_id ? `(${e.atom_id}) ` : ""}${e.message}`);
          }
        }
        return passed ? 0 : 1;
      }

      case "eval": {
        const res = parseSimpleArgs(
          rest,
          new Set(["shadow", "allow-shadow-sealed", "receipt", "explain", "json"]),
        );
        if (res.error || !res.parsed) {
          writeStderr(res.error ?? "Invalid arguments.");
          return 2;
        }
        if (res.parsed.booleans.has("help")) {
          writeStdout(
            "Usage: deontic eval --pack <path> (--request <json|file> | --tool <name> [--args <json|file>]) [--unmapped-tool-policy deny|ask|allow] [--shadow] [--allow-shadow-sealed] [--trusted-pin <sha256>] [--receipt] [--explain]",
          );
          return 0;
        }
        const packRefs = collectPackRefs(res.parsed);
        if (packRefs.length === 0) {
          writeStderr("eval requires --pack <path>.");
          return 2;
        }
        const stack = composePacks(packRefs.map((p) => loadPackFromPath(p)));
        const unresolvedRaw = res.parsed.flags.get("unresolved-policy")?.[0];
        const unresolvedPolicy: UnresolvedPolicy | undefined =
          unresolvedRaw === "force_ask" ? "force_ask" : unresolvedRaw === "deny" ? "deny" : undefined;
        const hitRaw = res.parsed.flags.get("hit-policy")?.[0];
        const hitPolicy: HitPolicy | undefined =
          hitRaw === "priority" ? "priority" : hitRaw === "collect" ? "collect" : undefined;
        const unmappedRaw = res.parsed.flags.get("unmapped-tool-policy")?.[0] ?? "deny";
        if (unmappedRaw !== "deny" && unmappedRaw !== "ask" && unmappedRaw !== "allow") {
          writeStderr(`Invalid --unmapped-tool-policy '${unmappedRaw}'.`);
          return 2;
        }
        const trustedPins: TrustedDocumentPin[] = (res.parsed.flags.get("trusted-pin") ?? []).map(
          (sha256) => ({ sha256 }),
        );
        const trustRaw = res.parsed.flags.get("request-trust")?.[0];
        const requestTrust: RequestTrust = trustRaw === "untrusted" ? "untrusted" : "trusted";

        const toolName = res.parsed.flags.get("tool")?.[0];
        const requestRaw = res.parsed.flags.get("request")?.[0];
        if (!toolName && !requestRaw) {
          writeStderr("eval requires either --request <json|file> or --tool <name>.");
          return 2;
        }

        const evalOpts = {
          unresolved_policy: unresolvedPolicy,
          hit_policy: hitPolicy,
          unmappedToolPolicy: unmappedRaw as UnmappedToolPolicy,
          shadow: res.parsed.booleans.has("shadow"),
          allowShadowSealed: res.parsed.booleans.has("allow-shadow-sealed"),
          trustedPins,
          requestTrust,
        };

        let result;
        let receiptArgs: Record<string, unknown> | undefined;
        if (toolName) {
          const argsRaw = res.parsed.flags.get("args")?.[0];
          const toolArgs = argsRaw ? readJsonArg(argsRaw, "--args") : {};
          receiptArgs = toolArgs;
          result = evaluateToolCall(toolName, toolArgs, stack, evalOpts);
        } else {
          const reqObj = readJsonArg(requestRaw!, "--request") as unknown as EvaluateRequest;
          receiptArgs = reqObj.context;
          result = evaluateDeonticRequest(reqObj, stack, evalOpts);
        }

        const out: Record<string, unknown> = { ...result };
        if (res.parsed.booleans.has("explain")) {
          out.explain = explainResult(result, stack, { request_trust: requestTrust });
        }
        if (res.parsed.booleans.has("receipt")) {
          out.receipt = await createDecisionReceipt({
            result,
            tool: toolName,
            args: receiptArgs,
          });
        }
        writeStdout(JSON.stringify(out, null, 2));
        return 0;
      }

      case "what-if": {
        const res = parseSimpleArgs(rest, new Set(["json"]));
        if (res.error || !res.parsed) {
          writeStderr(res.error ?? "Invalid arguments.");
          return 2;
        }
        if (res.parsed.booleans.has("help")) {
          writeStdout(
            "Usage: deontic what-if --pack <path> --request <json|file> [--target allow|ask|force_ask] [--max-changes <n>] [--max-evals <n>]",
          );
          return 0;
        }
        const packRefs = collectPackRefs(res.parsed);
        const requestRaw = res.parsed.flags.get("request")?.[0];
        if (packRefs.length === 0 || !requestRaw) {
          writeStderr("what-if requires --pack <path> and --request <json|file>.");
          return 2;
        }
        const stack = composePacks(packRefs.map((p) => loadPackFromPath(p)));
        const reqObj = readJsonArg(requestRaw, "--request") as unknown as EvaluateRequest;
        const targetRaw = res.parsed.flags.get("target")?.[0] ?? "allow";
        if (targetRaw !== "allow" && targetRaw !== "ask" && targetRaw !== "force_ask") {
          writeStderr(`Invalid --target '${targetRaw}'.`);
          return 2;
        }
        const maxChangesRaw = res.parsed.flags.get("max-changes")?.[0];
        const maxEvalsRaw = res.parsed.flags.get("max-evals")?.[0];
        const trustRaw = res.parsed.flags.get("request-trust")?.[0];
        const trustedPins: TrustedDocumentPin[] = (res.parsed.flags.get("trusted-pin") ?? []).map(
          (sha256) => ({ sha256 }),
        );

        const wfResult = solveWhatIf(reqObj, stack, {
          target_verdict: targetRaw,
          max_changes: maxChangesRaw ? Number(maxChangesRaw) : undefined,
          max_evals: maxEvalsRaw ? Number(maxEvalsRaw) : undefined,
          trustedPins,
          expose_what_if: true,
          request_trust: trustRaw === "untrusted" ? "untrusted" : "trusted",
        });
        writeStdout(JSON.stringify(wfResult, null, 2));
        return 0;
      }

      case "serve": {
        const mode = rest[0];
        if (mode === "hook") {
          return await runHookCli(rest.slice(1));
        }
        if (mode === "mcp") {
          return await runMcpCli(rest.slice(1));
        }
        writeStderr("Usage: deontic serve <hook|mcp> [options]");
        return 2;
      }

      case "demo": {
        const res = parseSimpleArgs(rest, new Set(["json"]));
        if (res.error || !res.parsed) {
          writeStderr(res.error ?? "Invalid arguments.");
          return 2;
        }
        return await runDemo({ json: res.parsed.booleans.has("json") });
      }

      default:
        writeStderr(`Unknown command '${verb}'. Expected one of: init, check, eval, what-if, serve, demo.`);
        return 2;
    }
  } catch (err) {
    writeStderr(err instanceof Error ? err.message : String(err));
    return 1;
  }
}
