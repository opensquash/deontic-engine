/**
 * Confined MCP Server (`deontic serve mcp`) supporting both:
 * - Default `stdio` NDJSON JSON-RPC 2.0 transport (4 MiB frame cap, 0 filesystem writes)
 * - Loopback HTTP JSON-RPC 2.0 transport (`--http`, bound strictly to 127.0.0.1 / ::1 with
 *   strict `Origin` and `Host` validation returning HTTP 403 on cross-origin/DNS-rebinding).
 *
 * Security defaults:
 * - `expose_what_if: false` by default (suppresses counterfactual flip targets & thresholds on
 *   agent/untrusted callers unless started with explicit `--expose-what-if`).
 * - Confines all pack references under `--packs-root` (symlink & traversal protected).
 */

import { existsSync, realpathSync, statSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { resolve } from "node:path";
import {
  auditRules,
  composePacks,
  CompositionError,
  evaluateDeonticRequest,
  explainResult,
  FORBIDDEN_PATH_SEGMENTS,
  solveWhatIf,
  VALID_AUDIT_PROFILES,
  validatePackOrCatalog,
  verifyStackInvariants,
  type AuditProfile,
  type AuditReport,
  type ComposedKnowledgeBase,
  type EvaluateRequest,
  type HitPolicy,
  type InvariantReport,
  type JsonRpcResponse,
  type LoadedPack,
  type RequestTrust,
  type UnresolvedPolicy,
} from "../core/index.js";
import { listPacksInRoot, loadPackFromPath, PackLoadError } from "./pack-fs.js";

export const MAX_NDJSON_FRAME_BYTES = 4 * 1024 * 1024; // 4 MiB
export const MAX_PACK_FILE_BYTES = 10 * 1024 * 1024; // 10 MiB
const MAX_AUDIT_PACKS = 32;
const MAX_AUDIT_FINDINGS = 500;
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);

export interface McpServerConfig {
  packsRoot: string;
  unresolvedPolicy?: UnresolvedPolicy;
  exposeWhatIf: boolean;
  transport: "stdio" | "http";
  host: string;
  port: number;
  allowNonLoopback: boolean;
}

export interface McpToolDefinition {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
}

export const MCP_SERVER_INFO = {
  name: "deontic-engine",
  version: "1.0.0",
} as const;

export const MCP_TOOL_DEFINITIONS: readonly McpToolDefinition[] = [
  {
    name: "deontic_list_packs",
    description: "List all valid Domain Packs confined under the configured packs root.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: "deontic_validate_pack",
    description:
      "Validate one or more confined Domain Packs (schema, Q1-Q6 linting, composition, INV-01..06, and AUD-01..06 rule audit).",
    inputSchema: {
      type: "object",
      properties: {
        pack: { type: "string", minLength: 1 },
        packs: { type: "array", items: { type: "string", minLength: 1 }, minItems: 1 },
        strict_completeness: { type: "boolean" },
        include_audit: { type: "boolean" },
        audit_profile: { type: "string", enum: ["soundness", "posture", "all"] },
        audit_max_findings: { type: "integer", minimum: 1, maximum: 500 },
        available_tools: { type: "array", items: { type: "string", minLength: 1 } },
      },
      additionalProperties: false,
    },
  },
  {
    name: "deontic_evaluate",
    description:
      "Deterministically evaluate an EvaluateRequest against one or more confined Domain Packs and return verdict, decision_outputs, kb_hash, and explain report.",
    inputSchema: {
      type: "object",
      required: ["request"],
      properties: {
        pack: { type: "string", minLength: 1 },
        packs: { type: "array", items: { type: "string", minLength: 1 }, minItems: 1 },
        request: { type: "object" },
        unresolved_policy: { type: "string", enum: ["deny", "force_ask"] },
        hit_policy: { type: "string", enum: ["priority", "collect"] },
        include_quotes: { type: "boolean" },
        request_trust: { type: "string", enum: ["trusted", "untrusted"] },
      },
      additionalProperties: false,
    },
  },
  {
    name: "deontic_what_if",
    description:
      "Run bounded inclusion-minimal counterfactual what-if search (suppressed by default unless server enables --expose-what-if and request is trusted).",
    inputSchema: {
      type: "object",
      required: ["request"],
      properties: {
        pack: { type: "string", minLength: 1 },
        packs: { type: "array", items: { type: "string", minLength: 1 }, minItems: 1 },
        request: { type: "object" },
        target: { type: "string", enum: ["allow", "ask", "force_ask"] },
        target_verdict: { type: "string", enum: ["allow", "ask", "force_ask"] },
        max_changes: { type: "integer", minimum: 1, maximum: 5 },
        max_evals: { type: "integer", minimum: 1, maximum: 4096 },
        max_solutions: { type: "integer", minimum: 1, maximum: 100 },
        unresolved_policy: { type: "string", enum: ["deny", "force_ask"] },
        request_trust: { type: "string", enum: ["trusted", "untrusted"] },
      },
      additionalProperties: false,
    },
  },
];

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function hasForbiddenKeysRecursive(value: unknown, depth = 0): boolean {
  if (depth > 64) return true;
  if (value === null || typeof value !== "object") return false;
  if (Array.isArray(value)) {
    return value.some((item) => hasForbiddenKeysRecursive(item, depth + 1));
  }
  const obj = value as Record<string, unknown>;
  for (const key of Object.getOwnPropertyNames(obj)) {
    if (FORBIDDEN_PATH_SEGMENTS.has(key)) return true;
    if (hasForbiddenKeysRecursive(obj[key], depth + 1)) return true;
  }
  return false;
}

function makeToolError(code: string, message: string, details?: unknown) {
  return {
    content: [
      {
        type: "text" as const,
        text: JSON.stringify({
          error: code,
          message,
          ...(details !== undefined ? { details } : {}),
        }),
      },
    ],
    isError: true as const,
  };
}

function makeToolSuccess(payload: unknown) {
  return {
    content: [
      {
        type: "text" as const,
        text: JSON.stringify(payload),
      },
    ],
    isError: false as const,
  };
}

function parsePackRefs(args: Record<string, unknown>): { refs?: string[]; error?: string } {
  const hasSingle = Object.hasOwn(args, "pack") && args.pack !== undefined;
  const hasMulti = Object.hasOwn(args, "packs") && args.packs !== undefined;
  if (!hasSingle && !hasMulti) return { error: "Either 'pack' or 'packs' argument is required." };
  if (hasSingle && hasMulti) return { error: "Specify either 'pack' or 'packs', not both." };

  const rawList: unknown[] = hasSingle
    ? [args.pack]
    : Array.isArray(args.packs)
      ? args.packs
      : [];
  if (rawList.length === 0) return { error: "'packs' must be a non-empty array of pack paths." };

  const refs: string[] = [];
  for (let i = 0; i < rawList.length; i++) {
    const item = rawList[i];
    if (typeof item !== "string" || item.trim().length === 0) {
      return { error: `Pack reference at index ${i} must be a non-empty string.` };
    }
    const trimmed = item.trim();
    if (trimmed.includes("\0")) return { error: "Null byte forbidden in pack reference." };
    if (trimmed === "~" || trimmed.startsWith("~/") || trimmed.startsWith("~\\")) {
      return { error: `Tilde (~/) escape forbidden in pack reference: '${trimmed}'.` };
    }
    if (trimmed.split(/[\\/]/).includes("..")) {
      return { error: `Parent traversal ('..') forbidden in pack reference: '${trimmed}'.` };
    }
    refs.push(trimmed);
  }
  return { refs };
}

function loadConfinedPacks(
  refs: readonly string[],
  realPacksRoot: string,
): { packs?: LoadedPack[]; errorResult?: ReturnType<typeof makeToolError> } {
  const loaded: LoadedPack[] = [];
  for (const ref of refs) {
    try {
      loaded.push(
        loadPackFromPath(ref, {
          confinementRoot: realPacksRoot,
          maxFileBytes: MAX_PACK_FILE_BYTES,
        }),
      );
    } catch (err) {
      if (err instanceof PackLoadError) {
        return { errorResult: makeToolError(err.code, err.message, err.details) };
      }
      return {
        errorResult: makeToolError("PACK_LOAD_FAILED", err instanceof Error ? err.message : String(err)),
      };
    }
  }
  return { packs: loaded };
}

function loadConfinedStack(
  refs: readonly string[],
  realPacksRoot: string,
): { stack?: ComposedKnowledgeBase; errorResult?: ReturnType<typeof makeToolError> } {
  const { packs, errorResult } = loadConfinedPacks(refs, realPacksRoot);
  if (errorResult || !packs) return { errorResult };
  try {
    return { stack: composePacks(packs) };
  } catch (err) {
    if (err instanceof CompositionError) {
      return { errorResult: makeToolError(err.code, err.message, err.issues) };
    }
    return {
      errorResult: makeToolError("COMPOSITION_FAILED", err instanceof Error ? err.message : String(err)),
    };
  }
}

function handleToolCall(
  toolName: string,
  args: Record<string, unknown>,
  config: McpServerConfig,
): ReturnType<typeof makeToolSuccess> | ReturnType<typeof makeToolError> {
  switch (toolName) {
    case "deontic_list_packs": {
      const packs = listPacksInRoot(config.packsRoot, { maxFileBytes: MAX_PACK_FILE_BYTES });
      return makeToolSuccess({ packs_root_confined: true, packs });
    }

    case "deontic_validate_pack": {
      const parsedRefs = parsePackRefs(args);
      if (parsedRefs.error || !parsedRefs.refs) {
        return makeToolError("INVALID_ARGUMENTS", parsedRefs.error ?? "Invalid pack arguments.");
      }
      if (args.include_audit !== undefined && typeof args.include_audit !== "boolean") {
        return makeToolError("INVALID_ARGUMENTS", "'include_audit' must be a boolean.");
      }
      const includeAudit = args.include_audit !== false;

      let auditProfile: AuditProfile | undefined;
      if (args.audit_profile !== undefined) {
        if (typeof args.audit_profile !== "string" || !VALID_AUDIT_PROFILES.has(args.audit_profile as AuditProfile)) {
          return makeToolError("INVALID_ARGUMENTS", "'audit_profile' must be 'soundness', 'posture', or 'all'.");
        }
        auditProfile = args.audit_profile as AuditProfile;
      }

      let auditMaxFindings: number | undefined;
      if (args.audit_max_findings !== undefined) {
        if (
          typeof args.audit_max_findings !== "number" ||
          !Number.isInteger(args.audit_max_findings) ||
          args.audit_max_findings < 1 ||
          args.audit_max_findings > MAX_AUDIT_FINDINGS
        ) {
          return makeToolError(
            "INVALID_ARGUMENTS",
            `'audit_max_findings' must be an integer between 1 and ${MAX_AUDIT_FINDINGS}.`,
          );
        }
        auditMaxFindings = args.audit_max_findings;
      }

      const availableTools = Array.isArray(args.available_tools)
        ? args.available_tools.filter((t): t is string => typeof t === "string")
        : undefined;

      if (includeAudit && parsedRefs.refs.length > MAX_AUDIT_PACKS) {
        return makeToolError(
          "INVALID_ARGUMENTS",
          `'packs' exceeds maximum of ${MAX_AUDIT_PACKS} packs when include_audit is enabled.`,
        );
      }

      const { packs, errorResult } = loadConfinedPacks(parsedRefs.refs, config.packsRoot);
      if (errorResult || !packs) return errorResult ?? makeToolError("PACK_LOAD_FAILED", "Failed to load packs.");

      const report = validatePackOrCatalog(packs, { strictCompleteness: args.strict_completeness === true });
      let invariants: InvariantReport | undefined;
      let audit: AuditReport | undefined;
      try {
        const stack = composePacks(packs);
        invariants = verifyStackInvariants(stack);
        if (includeAudit) {
          audit = auditRules(stack, {
            profile: auditProfile,
            max_findings: auditMaxFindings,
            available_tools: availableTools,
          });
        }
      } catch {
        invariants = undefined;
        audit = undefined;
      }

      return makeToolSuccess({
        ...report,
        ...(invariants ? { invariants } : {}),
        ...(audit ? { audit } : {}),
      });
    }

    case "deontic_evaluate": {
      if (!isPlainObject(args.request)) {
        return makeToolError("INVALID_ARGUMENTS", "'request' must be a JSON object.");
      }
      const parsedRefs = parsePackRefs(args);
      if (parsedRefs.error || !parsedRefs.refs) {
        return makeToolError("INVALID_ARGUMENTS", parsedRefs.error ?? "Invalid pack arguments.");
      }

      let unresolvedPolicy: UnresolvedPolicy | undefined = config.unresolvedPolicy;
      if (args.unresolved_policy !== undefined) {
        if (args.unresolved_policy !== "deny" && args.unresolved_policy !== "force_ask") {
          return makeToolError("INVALID_ARGUMENTS", "unresolved_policy must be 'deny' or 'force_ask'.");
        }
        unresolvedPolicy = args.unresolved_policy;
      }

      let hitPolicy: HitPolicy | undefined;
      if (args.hit_policy !== undefined) {
        if (args.hit_policy !== "priority" && args.hit_policy !== "collect") {
          return makeToolError("INVALID_ARGUMENTS", "hit_policy must be 'priority' or 'collect'.");
        }
        hitPolicy = args.hit_policy;
      }

      const { stack, errorResult } = loadConfinedStack(parsedRefs.refs, config.packsRoot);
      if (errorResult || !stack) return errorResult ?? makeToolError("COMPOSITION_FAILED", "Failed to compose packs.");

      const req = args.request as unknown as EvaluateRequest;
      const effectiveTrust: RequestTrust =
        !config.exposeWhatIf || args.request_trust === "untrusted"
          ? "untrusted"
          : (args.request_trust === "trusted" ? "trusted" : "untrusted");

      const result = evaluateDeonticRequest(req, stack, {
        unresolved_policy: unresolvedPolicy,
        hit_policy: hitPolicy,
        requestTrust: effectiveTrust,
      });
      const explain = explainResult(result, stack, {
        include_quotes: args.include_quotes === true && effectiveTrust === "trusted",
        request_trust: effectiveTrust,
      });

      return makeToolSuccess({ ...result, explain });
    }

    case "deontic_what_if": {
      if (!isPlainObject(args.request)) {
        return makeToolError("INVALID_ARGUMENTS", "'request' must be a JSON object.");
      }
      const parsedRefs = parsePackRefs(args);
      if (parsedRefs.error || !parsedRefs.refs) {
        return makeToolError("INVALID_ARGUMENTS", parsedRefs.error ?? "Invalid pack arguments.");
      }

      const rawTarget = args.target_verdict ?? args.target;
      let targetVerdict: "allow" | "ask" | "force_ask" | undefined;
      if (rawTarget !== undefined) {
        if (rawTarget !== "allow" && rawTarget !== "ask" && rawTarget !== "force_ask") {
          return makeToolError("INVALID_ARGUMENTS", "target / target_verdict must be 'allow', 'ask', or 'force_ask'.");
        }
        targetVerdict = rawTarget;
      }

      let unresolvedPolicy: UnresolvedPolicy | undefined = config.unresolvedPolicy;
      if (args.unresolved_policy !== undefined) {
        if (args.unresolved_policy !== "deny" && args.unresolved_policy !== "force_ask") {
          return makeToolError("INVALID_ARGUMENTS", "unresolved_policy must be 'deny' or 'force_ask'.");
        }
        unresolvedPolicy = args.unresolved_policy;
      }

      const parseBoundedInt = (raw: unknown, name: string, min: number, max: number) => {
        if (raw === undefined) return {};
        if (typeof raw !== "number" || !Number.isInteger(raw) || raw < min || raw > max) {
          return { error: `'${name}' must be an integer between ${min} and ${max}.` };
        }
        return { value: raw };
      };
      const mc = parseBoundedInt(args.max_changes, "max_changes", 1, 5);
      const me = parseBoundedInt(args.max_evals, "max_evals", 1, 4096);
      const ms = parseBoundedInt(args.max_solutions, "max_solutions", 1, 100);
      if (mc.error || me.error || ms.error) {
        return makeToolError("INVALID_ARGUMENTS", mc.error ?? me.error ?? ms.error ?? "Invalid what-if bounds.");
      }

      const { stack, errorResult } = loadConfinedStack(parsedRefs.refs, config.packsRoot);
      if (errorResult || !stack) return errorResult ?? makeToolError("COMPOSITION_FAILED", "Failed to compose packs.");

      const req = args.request as unknown as EvaluateRequest;
      const reqTrust: RequestTrust =
        args.request_trust === "untrusted" || !config.exposeWhatIf ? "untrusted" : "trusted";

      const whatIfRes = solveWhatIf(req, stack, {
        target_verdict: targetVerdict,
        max_changes: mc.value,
        max_evals: me.value,
        max_solutions: ms.value,
        unresolved_policy: unresolvedPolicy,
        expose_what_if: config.exposeWhatIf,
        request_trust: reqTrust,
      });

      return makeToolSuccess(whatIfRes);
    }

    default:
      return makeToolError("UNKNOWN_TOOL", `Unknown MCP tool '${toolName}'.`);
  }
}

export function processMcpJsonRpcObject(
  parsed: unknown,
  config: McpServerConfig,
): JsonRpcResponse | null {
  if (!isPlainObject(parsed)) {
    return {
      jsonrpc: "2.0",
      id: null,
      error: { code: -32600, message: "Invalid Request: expected JSON object." },
    };
  }

  const hasId = Object.hasOwn(parsed, "id") && parsed.id !== undefined;
  const rawId = hasId ? parsed.id : null;
  const msgId: string | number | null =
    typeof rawId === "string" || typeof rawId === "number" || rawId === null ? rawId : null;

  if (hasForbiddenKeysRecursive(parsed)) {
    if (!hasId) return null;
    return {
      jsonrpc: "2.0",
      id: msgId,
      error: { code: -32600, message: "Invalid Request: forbidden prototype key." },
    };
  }

  if (parsed.jsonrpc !== "2.0" || typeof parsed.method !== "string" || parsed.method.length === 0) {
    return {
      jsonrpc: "2.0",
      id: hasId ? msgId : null,
      error: { code: -32600, message: "Invalid Request: expected jsonrpc '2.0' and string method." },
    };
  }

  if (!hasId) {
    // JSON-RPC notification — no response emitted
    return null;
  }

  const method = parsed.method;
  const params = parsed.params;

  switch (method) {
    case "initialize": {
      const protocolVersion =
        isPlainObject(params) &&
        typeof params.protocolVersion === "string" &&
        params.protocolVersion.trim().length > 0
          ? params.protocolVersion.trim()
          : "2024-11-05";
      return {
        jsonrpc: "2.0",
        id: msgId,
        result: {
          protocolVersion,
          capabilities: { tools: {} },
          serverInfo: MCP_SERVER_INFO,
        },
      };
    }

    case "ping":
      return { jsonrpc: "2.0", id: msgId, result: {} };

    case "tools/list":
      return {
        jsonrpc: "2.0",
        id: msgId,
        result: { tools: MCP_TOOL_DEFINITIONS },
      };

    case "tools/call": {
      if (!isPlainObject(params) || typeof params.name !== "string" || params.name.trim().length === 0) {
        return {
          jsonrpc: "2.0",
          id: msgId,
          error: { code: -32602, message: "Invalid params: tools/call requires 'name'." },
        };
      }
      const toolName = params.name.trim();
      let toolArgs: Record<string, unknown> = {};
      if (params.arguments !== undefined) {
        if (!isPlainObject(params.arguments)) {
          return {
            jsonrpc: "2.0",
            id: msgId,
            result: makeToolError("INVALID_ARGUMENTS", "tools/call 'arguments' must be a JSON object."),
          };
        }
        toolArgs = params.arguments;
      }
      let toolResult: ReturnType<typeof makeToolSuccess> | ReturnType<typeof makeToolError>;
      try {
        toolResult = handleToolCall(toolName, toolArgs, config);
      } catch (err) {
        if (err instanceof PackLoadError) {
          toolResult = makeToolError(err.code, err.message, err.details);
        } else if (err instanceof CompositionError) {
          toolResult = makeToolError(err.code, err.message, err.issues);
        } else {
          toolResult = makeToolError(
            "TOOL_EXECUTION_ERROR",
            err instanceof Error ? err.message : String(err),
          );
        }
      }
      return { jsonrpc: "2.0", id: msgId, result: toolResult };
    }

    default:
      return {
        jsonrpc: "2.0",
        id: msgId,
        error: { code: -32601, message: `Method not found: ${method}` },
      };
  }
}

export function isAllowedLoopbackOrigin(originHeader: string): boolean {
  try {
    const u = new URL(originHeader.trim());
    if (u.protocol !== "http:" && u.protocol !== "https:") return false;
    return LOOPBACK_HOSTS.has(u.hostname.toLowerCase());
  } catch {
    return false;
  }
}

export function isAllowedLoopbackHostHeader(hostHeader: string): boolean {
  const raw = hostHeader.trim().toLowerCase();
  if (raw.startsWith("[::1]")) {
    return raw === "[::1]" || /^\[::1\]:\d+$/.test(raw);
  }
  const hostOnly = raw.split(":")[0] ?? "";
  return hostOnly === "127.0.0.1" || hostOnly === "localhost";
}

/**
 * Create a loopback HTTP MCP server with strict Origin/Host 403 enforcement (Node 22+, Bun, Deno).
 */
export function createMcpHttpServer(config: McpServerConfig): Server {
  return createServer((req: IncomingMessage, res: ServerResponse) => {
    const sendJson = (status: number, body: unknown): void => {
      const payload = JSON.stringify(body);
      res.writeHead(status, {
        "Content-Type": "application/json; charset=utf-8",
        "Content-Length": Buffer.byteLength(payload, "utf8"),
        "X-Content-Type-Options": "nosniff",
      });
      res.end(payload);
    };

    // Strict DNS-rebinding & CSRF protection: reject non-loopback Origin or Host headers with 403
    const originHeader = req.headers.origin;
    if (typeof originHeader === "string" && originHeader.trim().length > 0) {
      if (!isAllowedLoopbackOrigin(originHeader)) {
        sendJson(403, {
          error: "FORBIDDEN_ORIGIN",
          message: `Origin '${originHeader}' is forbidden; only loopback origins are accepted.`,
        });
        return;
      }
    }

    const hostHeader = req.headers.host;
    if (typeof hostHeader === "string" && hostHeader.trim().length > 0 && !config.allowNonLoopback) {
      if (!isAllowedLoopbackHostHeader(hostHeader)) {
        sendJson(403, {
          error: "FORBIDDEN_HOST",
          message: `Host '${hostHeader}' is forbidden on loopback-confined MCP server.`,
        });
        return;
      }
    }

    const urlPath = (req.url ?? "/").split("?")[0];

    if (req.method === "GET" && urlPath === "/healthz") {
      sendJson(200, {
        ok: true,
        service: MCP_SERVER_INFO.name,
        version: MCP_SERVER_INFO.version,
        transport: "streamable-http",
      });
      return;
    }

    if (req.method !== "POST" || (urlPath !== "/mcp" && urlPath !== "/")) {
      sendJson(404, { error: "NOT_FOUND", message: "Use POST /mcp or GET /healthz." });
      return;
    }

    const chunks: Buffer[] = [];
    let byteCount = 0;
    let oversized = false;

    req.on("data", (chunk: Buffer | string) => {
      if (oversized) return;
      const buf = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
      byteCount += buf.length;
      if (byteCount > MAX_NDJSON_FRAME_BYTES) {
        oversized = true;
        sendJson(413, {
          jsonrpc: "2.0",
          id: null,
          error: { code: -32600, message: `Request body exceeds ${MAX_NDJSON_FRAME_BYTES} byte limit.` },
        });
        req.destroy();
        return;
      }
      chunks.push(buf);
    });

    req.on("end", () => {
      if (oversized) return;
      const rawBody = Buffer.concat(chunks, byteCount).toString("utf8").trim();
      let parsed: unknown;
      try {
        parsed = JSON.parse(rawBody);
      } catch {
        sendJson(400, {
          jsonrpc: "2.0",
          id: null,
          error: { code: -32700, message: "Parse error" },
        });
        return;
      }
      const rpcResp = processMcpJsonRpcObject(parsed, config);
      if (rpcResp === null) {
        res.writeHead(202);
        res.end();
        return;
      }
      sendJson(200, rpcResp);
    });
  });
}

function parseMcpStartupConfig(argv: readonly string[]): {
  config?: McpServerConfig;
  help?: boolean;
  error?: string;
} {
  let cliPacksRoot: string | undefined;
  let cliUnresolved: string | undefined;
  let exposeWhatIf = false;
  let transport: "stdio" | "http" = "stdio";
  let cliHost: string | undefined;
  let cliPort: string | undefined;
  let allowNonLoopback = false;
  let help = false;

  for (let i = 0; i < argv.length; i++) {
    const tok = argv[i]!;
    if (tok === "-h" || tok === "--help") {
      help = true;
      continue;
    }
    if (tok === "--http") {
      transport = "http";
      continue;
    }
    if (tok === "--stdio") {
      transport = "stdio";
      continue;
    }
    if (tok === "--expose-what-if") {
      exposeWhatIf = true;
      continue;
    }
    if (tok === "--allow-non-loopback") {
      allowNonLoopback = true;
      continue;
    }
    if (!tok.startsWith("--")) {
      return { error: `Unexpected positional argument '${tok}'.` };
    }
    const eqIdx = tok.indexOf("=");
    let flagName: string;
    let flagVal: string;
    if (eqIdx > 2) {
      flagName = tok.slice(2, eqIdx);
      flagVal = tok.slice(eqIdx + 1);
    } else {
      flagName = tok.slice(2);
      const next = argv[i + 1];
      if (next === undefined || next.startsWith("--")) {
        return { error: `Flag '--${flagName}' requires a value.` };
      }
      i += 1;
      flagVal = next;
    }

    switch (flagName) {
      case "packs-root":
        cliPacksRoot = flagVal.trim();
        break;
      case "unresolved-policy":
        cliUnresolved = flagVal.trim();
        break;
      case "transport":
        if (flagVal !== "stdio" && flagVal !== "http") {
          return { error: `Invalid --transport '${flagVal}': expected 'stdio' or 'http'.` };
        }
        transport = flagVal;
        break;
      case "host":
        cliHost = flagVal.trim();
        break;
      case "port":
        cliPort = flagVal.trim();
        break;
      default:
        return { error: `Unknown flag '--${flagName}'.` };
    }
  }

  if (help) return { help: true };

  const rawRoot = cliPacksRoot || process.env.DEONTIC_PACKS_ROOT?.trim() || "";
  if (rawRoot.length === 0) {
    return { error: "Missing required --packs-root flag or DEONTIC_PACKS_ROOT environment variable." };
  }

  const rawUnresolved = cliUnresolved ?? process.env.DEONTIC_UNRESOLVED_POLICY?.trim();
  let unresolvedPolicy: UnresolvedPolicy | undefined;
  if (rawUnresolved !== undefined && rawUnresolved.length > 0) {
    if (rawUnresolved !== "deny" && rawUnresolved !== "force_ask") {
      return { error: `Invalid --unresolved-policy '${rawUnresolved}': expected 'deny' or 'force_ask'.` };
    }
    unresolvedPolicy = rawUnresolved;
  }

  const host = cliHost || process.env.DEONTIC_MCP_HOST?.trim() || "127.0.0.1";
  if (transport === "http" && !allowNonLoopback && !LOOPBACK_HOSTS.has(host.toLowerCase())) {
    return {
      error: `Refusing non-loopback --host '${host}' without explicit --allow-non-loopback (default is 127.0.0.1).`,
    };
  }

  const rawPort = cliPort || process.env.DEONTIC_MCP_PORT?.trim() || "31346";
  const port = Number(rawPort);
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    return { error: `Invalid --port '${rawPort}': expected integer in [0, 65535].` };
  }

  const absRoot = resolve(rawRoot);
  if (!existsSync(absRoot) || !statSync(absRoot).isDirectory()) {
    return { error: `Configured --packs-root is not an existing directory: '${absRoot}'.` };
  }
  const realPacksRoot = realpathSync(absRoot);

  return {
    config: {
      packsRoot: realPacksRoot,
      unresolvedPolicy,
      exposeWhatIf,
      transport,
      host,
      port,
      allowNonLoopback,
    },
  };
}

export async function runMcpCli(argv: string[]): Promise<number> {
  const parsed = parseMcpStartupConfig(argv);
  if (parsed.help) {
    process.stderr.write(
      [
        "Usage: deontic serve mcp --packs-root <dir> [options]",
        "",
        "Options:",
        "  --packs-root <dir>           Confined packs directory (or DEONTIC_PACKS_ROOT)",
        "  --stdio                      Stdio NDJSON JSON-RPC 2.0 transport (default)",
        "  --http                       Loopback HTTP JSON-RPC 2.0 transport (POST /mcp, GET /healthz)",
        "  --host <addr>                HTTP bind host (default 127.0.0.1; loopback-only by default)",
        "  --port <n>                   HTTP port (default 31346)",
        "  --unresolved-policy <pol>    deny | force_ask",
        "  --expose-what-if             Opt-in to expose counterfactual flip targets (default false)",
      ].join("\n") + "\n",
    );
    return 0;
  }

  if (parsed.error || !parsed.config) {
    process.stderr.write(`${parsed.error ?? "Invalid MCP server configuration."}\n`);
    return 1;
  }

  const config = parsed.config;

  if (config.transport === "http") {
    const server = createMcpHttpServer(config);
    await new Promise<void>((resolveListen, rejectListen) => {
      server.once("error", rejectListen);
      server.listen(config.port, config.host, () => {
        const addr = server.address();
        const boundPort = typeof addr === "object" && addr ? addr.port : config.port;
        process.stderr.write(
          `deontic-engine MCP HTTP listening on http://${config.host}:${boundPort}/mcp (packs-root confined)\n`,
        );
        resolveListen();
      });
    });

    await new Promise<void>((resolveClose) => {
      const shutdown = () => {
        server.close(() => resolveClose());
      };
      process.once("SIGINT", shutdown);
      process.once("SIGTERM", shutdown);
    });
    return 0;
  }

  // Default stdio NDJSON framing
  const emitResponse = (resp: JsonRpcResponse): void => {
    process.stdout.write(`${JSON.stringify(resp)}\n`);
  };

  let chunks: Buffer[] = [];
  let byteCount = 0;
  let frameOversized = false;

  const processFrame = (line: string): void => {
    const trimmed = line.trim();
    if (trimmed.length === 0) return;
    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(trimmed);
    } catch {
      emitResponse({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } });
      return;
    }
    const resp = processMcpJsonRpcObject(parsedJson, config);
    if (resp) emitResponse(resp);
  };

  for await (const rawChunk of process.stdin) {
    const buf: Buffer = typeof rawChunk === "string" ? Buffer.from(rawChunk, "utf8") : (rawChunk as Buffer);
    let offset = 0;
    while (offset < buf.length) {
      const nlIdx = buf.indexOf(0x0a, offset);
      if (nlIdx === -1) {
        const slice = buf.subarray(offset);
        if (!frameOversized) {
          byteCount += slice.length;
          if (byteCount > MAX_NDJSON_FRAME_BYTES) {
            frameOversized = true;
            chunks = [];
          } else {
            chunks.push(slice);
          }
        }
        break;
      }
      const slice = buf.subarray(offset, nlIdx);
      if (frameOversized || byteCount + slice.length > MAX_NDJSON_FRAME_BYTES) {
        emitResponse({
          jsonrpc: "2.0",
          id: null,
          error: { code: -32600, message: `Invalid Request: NDJSON frame exceeds ${MAX_NDJSON_FRAME_BYTES} byte limit.` },
        });
      } else {
        if (slice.length > 0) chunks.push(slice);
        const lineBuf = chunks.length === 1 ? chunks[0]! : Buffer.concat(chunks, byteCount + slice.length);
        processFrame(lineBuf.toString("utf8"));
      }
      chunks = [];
      byteCount = 0;
      frameOversized = false;
      offset = nlIdx + 1;
    }
  }

  if (frameOversized) {
    emitResponse({
      jsonrpc: "2.0",
      id: null,
      error: { code: -32600, message: `Invalid Request: NDJSON frame exceeds ${MAX_NDJSON_FRAME_BYTES} byte limit.` },
    });
  } else if (byteCount > 0) {
    const lineBuf = chunks.length === 1 ? chunks[0]! : Buffer.concat(chunks, byteCount);
    processFrame(lineBuf.toString("utf8"));
  }

  return 0;
}
