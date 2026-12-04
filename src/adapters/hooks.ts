/**
 * Hardened lifecycle hook adapter (`deontic serve hook`) for PreToolUse, PostToolUse, Stop, and generic JSON.
 *
 * Security invariants enforced in v1.0:
 * - Integrity-protected Stop state (SHA-256 hash chain + optional operator HMAC-SHA256 via DEONTIC_STATE_KEY_FILE).
 * - Stop fails CLOSED by default when sealed/CTD duties are armed (including tamper/corruption and maxContinues exhaustion).
 *   Opt-in `--stop-fail-open` is CLI-only (NEVER configurable via environment variable).
 * - `--shadow` keeps `sealed: true` bans enforced AND arms CTD duties unless explicit CLI `--allow-shadow-sealed`
 *   is supplied (NEVER configurable via environment variable). Redacts T2/T3 args in shadow logs & persisted state.
 * - Oracle-safe defaults: `expose_what_if: false` and `request_trust: "untrusted"` on agent hooks; redacts numeric
 *   thresholds from agent-visible deny reasons while routing full diagnostics to stderr/audit log.
 * - Warns (or denies with `--strict-config-path`) if hook config resides inside an agent-writable workspace.
 */

import {
  appendFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { resolve, sep } from "node:path";
import {
  canonicalizeJcs,
  canonicalizeToolName,
  compileSafeRegex,
  composePacks,
  evaluateContextPredicate,
  evaluateDeonticRequest,
  evaluateToolCall,
  explainResult,
  FORBIDDEN_PATH_SEGMENTS,
  hmacSha256Hex,
  redactSensitiveArgs,
  safeGetPath,
  sha256Hex,
  timingSafeEqualHex,
  toolNameMatches,
  VALID_SENSITIVITY_TIERS,
  verifyAndClaimExecutionWrit,
  type ArgPatternEntry,
  type ArgPatternMatch,
  type ComposedKnowledgeBase,
  type ConversationHookState,
  type EvaluateRequest,
  type EvaluateResult,
  type GenericHookStdin,
  type HookEventType,
  type HookStateEntry,
  type LoadedPack,
  type PresentedCredential,
  type SensitivityTier,
  type TaintState,
  type UnmappedToolPolicy,
  type UnresolvedPolicy,
  type WorldFactInput,
  type WritClaimResult,
  type WritNonceLedger,
  type WritOfExecution,
} from "../core/index.js";
import { loadPackFromPath } from "./pack-fs.js";

export interface HookCliIo {
  stdin?: string;
  stdout?: (chunk: string) => void;
  stderr?: (chunk: string) => void;
}

interface ParsedHookOptions {
  help: boolean;
  event?: HookEventType;
  packs: string[];
  stateDir?: string;
  stateKeyFile?: string;
  auditLogPath?: string;
  configPath?: string;
  strictConfigPath: boolean;
  unresolvedPolicy?: UnresolvedPolicy;
  unmappedToolPolicy: UnmappedToolPolicy;
  shadow: boolean;
  allowShadowSealed: boolean;
  stopFailOpen: boolean;
  exposeWhatIf: boolean;
  maxContinues: number;
  parseError?: string;
}

const VALID_HOOK_EVENTS = new Set<string>(["PreToolUse", "PostToolUse", "Stop", "generic"]);
const VALID_UNMAPPED_POLICIES = new Set<string>(["deny", "ask", "allow"]);

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function sanitizeValue(value: unknown, depth = 0): unknown {
  if (depth > 32) return undefined;
  if (value === null || typeof value !== "object") return value;
  if (Array.isArray(value)) return value.map((item) => sanitizeValue(item, depth + 1));
  const clean: Record<string, unknown> = {};
  const obj = value as Record<string, unknown>;
  for (const key of Object.getOwnPropertyNames(obj)) {
    if (FORBIDDEN_PATH_SEGMENTS.has(key)) continue;
    const next = sanitizeValue(obj[key], depth + 1);
    if (next !== undefined) clean[key] = next;
  }
  return clean;
}

function sanitizePlainObject(obj: Record<string, unknown>): Record<string, unknown> {
  const sanitized = sanitizeValue(obj, 0);
  return isPlainObject(sanitized) ? sanitized : {};
}

function splitPackList(raw: string | undefined): string[] {
  if (typeof raw !== "string" || raw.trim().length === 0) return [];
  return raw
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

function prescanHookEvent(argv: readonly string[]): HookEventType | undefined {
  let found: HookEventType | undefined;
  for (let i = 0; i < argv.length; i++) {
    const tok = argv[i]!;
    if (tok.startsWith("--event=") || tok.startsWith("--mode=")) {
      const val = tok.slice(tok.indexOf("=") + 1);
      if (VALID_HOOK_EVENTS.has(val)) found = val as HookEventType;
    } else if ((tok === "--event" || tok === "--mode") && i + 1 < argv.length) {
      const val = argv[i + 1]!;
      if (VALID_HOOK_EVENTS.has(val)) {
        found = val as HookEventType;
        i += 1;
      }
    }
  }
  return found;
}

function parseHookOptions(argv: readonly string[]): ParsedHookOptions {
  let help = false;
  let event: HookEventType | undefined;
  const cliPacks: string[] = [];
  let cliStateDir: string | undefined;
  let cliStateKeyFile: string | undefined;
  let cliAuditLogPath: string | undefined;
  let cliConfigPath: string | undefined;
  let strictConfigPath = false;
  let cliUnresolved: string | undefined;
  let cliUnmapped: string | undefined;
  let cliMaxContinues: string | undefined;
  let shadow = false;
  let allowShadowSealed = false;
  let stopFailOpen = false;
  let exposeWhatIf = false;

  const baseError = (parseError: string): ParsedHookOptions => ({
    help,
    event: event ?? prescanHookEvent(argv),
    packs: [],
    strictConfigPath,
    unmappedToolPolicy: "deny",
    shadow,
    allowShadowSealed,
    stopFailOpen,
    exposeWhatIf,
    maxContinues: 3,
    parseError,
  });

  for (let i = 0; i < argv.length; i++) {
    const tok = argv[i]!;
    if (tok === "-h" || tok === "--help") {
      help = true;
      continue;
    }
    if (tok === "--shadow") {
      shadow = true;
      continue;
    }
    // Security-bypass flags: STRICTLY CLI-only, NEVER read from process.env!
    if (tok === "--allow-shadow-sealed") {
      allowShadowSealed = true;
      continue;
    }
    if (tok === "--stop-fail-open") {
      stopFailOpen = true;
      continue;
    }
    if (tok === "--expose-what-if") {
      exposeWhatIf = true;
      continue;
    }
    if (tok === "--strict-config-path") {
      strictConfigPath = true;
      continue;
    }

    if (!tok.startsWith("--")) {
      return baseError(`Unexpected positional argument '${tok}'.`);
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
        return baseError(`Flag '--${flagName}' requires a value.`);
      }
      i += 1;
      flagVal = next;
    }

    switch (flagName) {
      case "event":
      case "mode":
        if (!VALID_HOOK_EVENTS.has(flagVal)) {
          return baseError(
            `Invalid --${flagName} '${flagVal}': expected PreToolUse, PostToolUse, Stop, or generic.`,
          );
        }
        event = flagVal as HookEventType;
        break;
      case "pack":
        if (flagVal.trim().length > 0) cliPacks.push(flagVal.trim());
        break;
      case "packs":
        cliPacks.push(...splitPackList(flagVal));
        break;
      case "state-dir":
        cliStateDir = flagVal.trim();
        break;
      case "state-key-file":
        cliStateKeyFile = flagVal.trim();
        break;
      case "audit-log":
        cliAuditLogPath = flagVal.trim();
        break;
      case "config-path":
        cliConfigPath = flagVal.trim();
        break;
      case "unresolved-policy":
        cliUnresolved = flagVal.trim();
        break;
      case "unmapped-tool-policy":
        cliUnmapped = flagVal.trim();
        break;
      case "max-continues":
        cliMaxContinues = flagVal.trim();
        break;
      default:
        return baseError(`Unknown flag '--${flagName}'.`);
    }
  }

  const packs =
    cliPacks.length > 0
      ? cliPacks
      : [
          ...splitPackList(process.env.DEONTIC_HOOK_PACK),
          ...splitPackList(process.env.DEONTIC_HOOK_PACKS),
        ];

  const envStateDir = process.env.DEONTIC_STATE_DIR?.trim();
  const stateDir = cliStateDir && cliStateDir.length > 0 ? cliStateDir : envStateDir || undefined;

  const envStateKeyFile = process.env.DEONTIC_STATE_KEY_FILE?.trim();
  const stateKeyFile =
    cliStateKeyFile && cliStateKeyFile.length > 0 ? cliStateKeyFile : envStateKeyFile || undefined;

  const envAuditLog = process.env.DEONTIC_AUDIT_LOG?.trim();
  const auditLogPath =
    cliAuditLogPath && cliAuditLogPath.length > 0 ? cliAuditLogPath : envAuditLog || undefined;

  const rawUnresolved = cliUnresolved ?? process.env.DEONTIC_UNRESOLVED_POLICY?.trim();
  let unresolvedPolicy: UnresolvedPolicy | undefined;
  if (rawUnresolved !== undefined && rawUnresolved.length > 0) {
    if (rawUnresolved !== "deny" && rawUnresolved !== "force_ask") {
      return baseError(`Invalid unresolved policy '${rawUnresolved}': expected 'deny' or 'force_ask'.`);
    }
    unresolvedPolicy = rawUnresolved;
  }

  const rawUnmapped = cliUnmapped ?? "deny";
  if (!VALID_UNMAPPED_POLICIES.has(rawUnmapped)) {
    return baseError(`Invalid --unmapped-tool-policy '${rawUnmapped}': expected deny, ask, or allow.`);
  }
  const unmappedToolPolicy = rawUnmapped as UnmappedToolPolicy;

  const rawMaxCont = cliMaxContinues ?? process.env.DEONTIC_MAX_CONTINUES?.trim();
  let maxContinues = 3;
  if (rawMaxCont !== undefined && rawMaxCont.length > 0) {
    const parsed = Number(rawMaxCont);
    if (!Number.isInteger(parsed) || parsed < 0) {
      return baseError(`Invalid max-continues '${rawMaxCont}': expected integer >= 0.`);
    }
    maxContinues = parsed;
  }

  return {
    help,
    event,
    packs,
    stateDir,
    stateKeyFile,
    auditLogPath,
    configPath: cliConfigPath,
    strictConfigPath,
    unresolvedPolicy,
    unmappedToolPolicy,
    shadow,
    allowShadowSealed,
    stopFailOpen,
    exposeWhatIf,
    maxContinues,
  };
}

function loadHookPackStack(packRefs: readonly string[]): ComposedKnowledgeBase {
  const packsRoot = process.env.DEONTIC_PACKS_ROOT?.trim();
  const loaded: LoadedPack[] = [];
  for (const ref of packRefs) {
    const isBareSlug =
      !ref.includes("/") && !ref.includes("\\") && !ref.startsWith(".") && !existsSync(resolve(ref));
    if (isBareSlug && packsRoot && packsRoot.length > 0) {
      loaded.push(loadPackFromPath(ref, { confinementRoot: packsRoot }));
    } else {
      loaded.push(loadPackFromPath(ref));
    }
  }
  return composePacks(loaded);
}

function loadOperatorStateKey(keyFile: string | undefined): Uint8Array | undefined {
  if (!keyFile) return undefined;
  const abs = resolve(keyFile);
  if (!existsSync(abs) || !statSync(abs).isFile()) {
    throw new Error(`State HMAC key file not found or not a regular file: '${abs}'.`);
  }
  const bytes = new Uint8Array(readFileSync(abs));
  if (bytes.length === 0) {
    throw new Error(`State HMAC key file '${abs}' is empty.`);
  }
  return bytes;
}

function isPathInsideAnyWorkspace(targetPath: string, workspacePaths: unknown): boolean {
  if (!Array.isArray(workspacePaths) || workspacePaths.length === 0) return false;
  let realTarget: string;
  try {
    realTarget = realpathSync(resolve(targetPath));
  } catch {
    realTarget = resolve(targetPath);
  }
  for (const ws of workspacePaths) {
    if (typeof ws !== "string" || ws.trim().length === 0) continue;
    let realWs: string;
    try {
      realWs = realpathSync(resolve(ws));
    } catch {
      realWs = resolve(ws);
    }
    if (realTarget === realWs || realTarget.startsWith(realWs + sep)) {
      return true;
    }
  }
  return false;
}

function argPatternsMatch(
  argPatterns: ArgPatternMatch[] | Record<string, ArgPatternEntry> | undefined,
  args: Record<string, unknown>,
): boolean {
  if (!argPatterns) return true;
  const normalized: ArgPatternMatch[] = Array.isArray(argPatterns)
    ? argPatterns
    : Object.entries(argPatterns).map(([field, entry]) =>
        typeof entry === "string"
          ? { field, pattern: entry }
          : { field, pattern: entry.pattern, flags: entry.flags, negate: entry.negate },
      );

  for (const ap of normalized) {
    const lookup = safeGetPath(args, ap.field);
    if (lookup.blocked || !lookup.found || lookup.value === null || typeof lookup.value === "object") {
      return false;
    }
    const textVal = String(lookup.value);
    const re = compileSafeRegex(ap.pattern, ap.flags ?? "");
    const matched = re.test(textVal);
    if (ap.negate ? matched : !matched) return false;
  }
  return true;
}

function getSafeStateFilePath(realStateDir: string, rawConversationId: unknown): {
  id: string;
  filePath: string;
} {
  const id =
    typeof rawConversationId === "string" && rawConversationId.trim().length > 0
      ? rawConversationId.trim()
      : "default";
  const safePrefix =
    id
      .replace(/[^A-Za-z0-9_-]/g, "_")
      .replace(/^_+/, "")
      .slice(0, 48) || "conv";
  const digest = sha256Hex(id).slice(0, 12);
  const candidate = resolve(realStateDir, `${safePrefix}_${digest}.json`);
  if (!candidate.startsWith(realStateDir + sep)) {
    throw new Error("State file path escaped state directory");
  }
  return { id, filePath: candidate };
}

function assertSafeExistingStateFile(realStateDir: string, filePath: string): {
  exists: boolean;
  safe: boolean;
  reason?: string;
} {
  let lstat: ReturnType<typeof lstatSync>;
  try {
    lstat = lstatSync(filePath);
  } catch (err) {
    const code = (err as { code?: string })?.code;
    if (code === "ENOENT") return { exists: false, safe: true };
    return {
      exists: true,
      safe: false,
      reason: `Unable to stat state file '${filePath}': ${err instanceof Error ? err.message : String(err)}`,
    };
  }
  if (lstat.isSymbolicLink()) {
    return { exists: true, safe: false, reason: `Refusing symlinked hook state file '${filePath}'.` };
  }
  if (!lstat.isFile()) {
    return { exists: true, safe: false, reason: `Refusing non-regular hook state file '${filePath}'.` };
  }
  const realFile = realpathSync(filePath);
  if (!realFile.startsWith(realStateDir + sep)) {
    return { exists: true, safe: false, reason: `Hook state file '${filePath}' escaped state directory.` };
  }
  return { exists: true, safe: true };
}

function isValidHookStateShape(raw: unknown): raw is ConversationHookState {
  if (!isPlainObject(raw)) return false;
  if (typeof raw.conversation_id !== "string") return false;
  if (typeof raw.continue_count !== "number" || !Number.isFinite(raw.continue_count) || raw.continue_count < 0) {
    return false;
  }
  if (!isPlainObject(raw.steps)) return false;
  if (!Array.isArray(raw.undischarged_duties)) return false;
  if (!raw.undischarged_duties.every((d) => typeof d === "string")) return false;
  return true;
}

function computeStateIntegrityHash(state: ConversationHookState): string {
  const { state_hash: _sh, state_hmac: _hm, ...body } = state;
  return sha256Hex(canonicalizeJcs(body));
}

function sealState(
  state: ConversationHookState,
  prevHash: string,
  hmacKey?: Uint8Array,
): ConversationHookState {
  const nextSeq = (typeof state.sequence === "number" ? state.sequence : 0) + 1;
  const next: ConversationHookState = {
    schema_version: "2.0.0",
    conversation_id: state.conversation_id,
    continue_count: state.continue_count,
    steps: state.steps,
    undischarged_duties: [...new Set(state.undischarged_duties)].sort(),
    armed_sealed_duties: [...new Set(state.armed_sealed_duties ?? [])].sort(),
    sequence: nextSeq,
    prev_state_hash: prevHash,
  };
  const hash = computeStateIntegrityHash(next);
  next.state_hash = hash;
  if (hmacKey) {
    next.state_hmac = hmacSha256Hex(hmacKey, hash);
  }
  return next;
}

function verifyStateIntegrity(
  state: ConversationHookState,
  hmacKey?: Uint8Array,
): { valid: boolean; reason?: string } {
  if (typeof state.state_hash !== "string" || !/^[0-9a-f]{64}$/i.test(state.state_hash)) {
    return { valid: false, reason: "Missing or malformed state_hash integrity digest." };
  }
  const expectedHash = computeStateIntegrityHash(state);
  if (!timingSafeEqualHex(expectedHash.toLowerCase(), state.state_hash.toLowerCase())) {
    return { valid: false, reason: "Hook state SHA-256 integrity hash mismatch (possible tampering)." };
  }
  if (hmacKey) {
    if (typeof state.state_hmac !== "string" || !/^[0-9a-f]{64}$/i.test(state.state_hmac)) {
      return { valid: false, reason: "Missing or malformed state_hmac under configured DEONTIC_STATE_KEY_FILE." };
    }
    const expectedHmac = hmacSha256Hex(hmacKey, state.state_hash);
    if (!timingSafeEqualHex(expectedHmac.toLowerCase(), state.state_hmac.toLowerCase())) {
      return { valid: false, reason: "Hook state HMAC-SHA256 verification failed (tampered state)." };
    }
  }
  return { valid: true };
}

function writeStateAtomic(statePath: string, state: ConversationHookState): void {
  const tmpPath = `${statePath}.tmp.${Date.now()}-${Math.floor(Math.random() * 1e9)}`;
  writeFileSync(tmpPath, `${JSON.stringify(state, null, 2)}\n`, "utf8");
  renameSync(tmpPath, statePath);
}

async function readStdinUtf8(): Promise<string> {
  const chunks: Uint8Array[] = [];
  for await (const chunk of process.stdin) {
    chunks.push(typeof chunk === "string" ? Buffer.from(chunk, "utf8") : (chunk as Uint8Array));
  }
  return Buffer.concat(chunks).toString("utf8");
}

function inferEventType(
  explicit: HookEventType | undefined,
  payload: Record<string, unknown> | null,
): HookEventType {
  if (explicit) return explicit;
  if (
    payload &&
    (Object.hasOwn(payload, "toolCall") || Object.hasOwn(payload, "tool_call")) &&
    !Object.hasOwn(payload, "action") &&
    !Object.hasOwn(payload, "resource")
  ) {
    return "PreToolUse";
  }
  return "generic";
}

function formatPreToolUseReason(
  toolName: string,
  result: EvaluateResult,
  stack: ComposedKnowledgeBase,
  exposeDetails: boolean,
): string {
  if (result.priority_trace.some((t) => t.startsWith("mapped_tool_arg_mismatch_fail_closed:"))) {
    return `Mapped tool '${toolName}' denied fail-closed due to unmatched arguments.`;
  }
  if (result.priority_trace.some((t) => t.startsWith("dispatcher_tool_unmapped_fail_closed:"))) {
    return `Dispatcher tool '${toolName}' denied fail-closed.`;
  }
  if (result.priority_trace.some((t) => t.startsWith("unmapped_tool_fail_closed:"))) {
    return `Unmapped tool '${toolName}' denied fail-closed.`;
  }
  if (result.priority_trace.some((t) => t.startsWith("unmapped_tool_allowed:"))) {
    return `Unmapped non-dispatcher tool '${toolName}' allowed by unmapped-tool-policy.`;
  }
  if (result.priority_trace.some((t) => t.startsWith("unmapped_tool_ask:"))) {
    return `Unmapped tool '${toolName}' requires interactive confirmation.`;
  }
  return explainResult(result, stack, {
    request_trust: exposeDetails ? "trusted" : "untrusted",
  }).summary;
}

function collectTrackableDuties(result: EvaluateResult, stack: ComposedKnowledgeBase): string[] {
  const dischargeableIds = new Set<string>();
  for (const matcher of stack.discharge_matchers ?? []) {
    for (const id of matcher.discharges_atom_ids ?? []) {
      dischargeableIds.add(id);
    }
  }
  const combined = new Set<string>();
  for (const id of result.active_ctd_duties) {
    combined.add(id);
  }
  for (const id of result.issued_obligations) {
    if (dischargeableIds.has(id)) {
      combined.add(id);
    }
  }
  return [...combined];
}

function hasNonEmptyError(rawError: unknown): boolean {
  if (typeof rawError === "string") return rawError.trim().length > 0;
  if (typeof rawError === "boolean") return rawError;
  return rawError !== undefined && rawError !== null;
}

export async function runHookCli(argv: string[], io?: HookCliIo): Promise<number> {
  const writeOut = (text: string): void => {
    const line = text.endsWith("\n") ? text : `${text}\n`;
    if (io?.stdout) io.stdout(line);
    else process.stdout.write(line);
  };
  const writeErr = (text: string): void => {
    const line = text.endsWith("\n") ? text : `${text}\n`;
    if (io?.stderr) io.stderr(line);
    else process.stderr.write(line);
  };

  const opts = parseHookOptions(argv);

  const emitAuditEvent = (eventObj: Record<string, unknown>): void => {
    const line = JSON.stringify({
      timestamp_iso: new Date().toISOString(),
      ...eventObj,
    });
    writeErr(line);
    if (opts.auditLogPath) {
      try {
        appendFileSync(resolve(opts.auditLogPath), `${line}\n`, "utf8");
      } catch {
        // Never crash hook emission if optional audit log append fails
      }
    }
  };

  if (opts.help) {
    writeOut(
      [
        "Usage: deontic serve hook --event <PreToolUse|PostToolUse|Stop|generic> --pack <path> [options]",
        "",
        "Options:",
        "  --event <type>                  PreToolUse | PostToolUse | Stop | generic",
        "  --pack <path>                   Pack directory or policy.yaml path (repeatable)",
        "  --packs <p1,p2>                 Comma-separated pack paths",
        "  --state-dir <dir>               State dir for integrity-protected CTD/Stop tracking",
        "  --state-key-file <file>         Operator HMAC key file (or DEONTIC_STATE_KEY_FILE)",
        "  --audit-log <file>              Operator JSONL audit sink (or DEONTIC_AUDIT_LOG)",
        "  --unresolved-policy <pol>       deny | force_ask",
        "  --unmapped-tool-policy <pol>    deny (default) | ask | allow",
        "  --shadow                        Audit non-sealed blocks without halting (sealed bans remain enforced)",
        "  --allow-shadow-sealed           CLI-only explicit opt-in to shadow sealed bans (never env var)",
        "  --stop-fail-open                CLI-only opt-in to fail open on corrupt/exhausted Stop state (never env var)",
        "  --expose-what-if                Opt-in to include detailed rule diagnostics (default false)",
        "  --config-path <path>            Optional hook config path checked against workspacePaths",
        "  --strict-config-path            Deny PreToolUse if hook config resides inside workspacePaths",
        "  --max-continues <n>             Maximum Stop continuations before operator escalation (default 3)",
      ].join("\n"),
    );
    return 0;
  }

  if (opts.parseError) {
    emitAuditEvent({ event: "hook_option_error", error: opts.parseError });
    if (opts.event === "PostToolUse") {
      writeOut("{}");
      return 0;
    }
    if (opts.event === "Stop") {
      writeOut(
        opts.stopFailOpen
          ? "{}"
          : JSON.stringify({ decision: "continue", reason: `Hook option error: ${opts.parseError}` }),
      );
      return 0;
    }
    if (opts.event === "generic") {
      writeOut(JSON.stringify({ decision: "deny", verdict: "deny", reason: opts.parseError }));
      return 0;
    }
    writeOut(JSON.stringify({ decision: "deny", reason: opts.parseError }));
    return 0;
  }

  let stateHmacKey: Uint8Array | undefined;
  try {
    stateHmacKey = loadOperatorStateKey(opts.stateKeyFile);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    emitAuditEvent({ event: "state_key_load_error", error: msg });
    if (opts.event === "Stop" && !opts.stopFailOpen) {
      writeOut(
        JSON.stringify({
          decision: "continue",
          reason: `Stop blocked fail-closed: ${msg}`,
        }),
      );
      return 0;
    }
    if (opts.event === "PreToolUse" || opts.event === "generic" || !opts.event) {
      writeOut(JSON.stringify({ decision: "deny", reason: msg }));
      return 0;
    }
  }

  let rawStdin: string;
  try {
    rawStdin = io?.stdin !== undefined ? io.stdin : await readStdinUtf8();
  } catch (err) {
    const msg = `Failed to read hook stdin: ${err instanceof Error ? err.message : String(err)}`;
    emitAuditEvent({ event: "stdin_read_error", error: msg });
    if (opts.event === "PostToolUse") writeOut("{}");
    else if (opts.event === "Stop") {
      writeOut(opts.stopFailOpen ? "{}" : JSON.stringify({ decision: "continue", reason: msg }));
    } else if (opts.event === "generic") {
      writeOut(JSON.stringify({ decision: "deny", verdict: "deny", reason: msg }));
    } else {
      writeOut(JSON.stringify({ decision: "deny", reason: msg }));
    }
    return 0;
  }

  const trimmed = rawStdin.trim();
  if (trimmed.length === 0) {
    if (opts.event === "PostToolUse") {
      emitAuditEvent({ event: "empty_stdin", hook_event: "PostToolUse" });
      writeOut("{}");
      return 0;
    }
    if (opts.event === "Stop") {
      emitAuditEvent({ event: "empty_stdin", hook_event: "Stop", fail_closed: !opts.stopFailOpen });
      writeOut(
        opts.stopFailOpen
          ? "{}"
          : JSON.stringify({ decision: "continue", reason: "Empty Stop payload; failing closed." }),
      );
      return 0;
    }
    writeOut(
      JSON.stringify({
        decision: "deny",
        ...(opts.event === "generic" ? { verdict: "deny" } : {}),
        reason: "Empty stdin payload; failing closed.",
      }),
    );
    return 0;
  }

  let parsedRaw: unknown;
  try {
    parsedRaw = JSON.parse(trimmed);
  } catch {
    if (opts.event === "PostToolUse") {
      emitAuditEvent({ event: "malformed_json", hook_event: "PostToolUse" });
      writeOut("{}");
      return 0;
    }
    if (opts.event === "Stop") {
      emitAuditEvent({ event: "malformed_json", hook_event: "Stop", fail_closed: !opts.stopFailOpen });
      writeOut(
        opts.stopFailOpen
          ? "{}"
          : JSON.stringify({
              decision: "continue",
              reason: "Malformed Stop payload JSON; failing closed.",
            }),
      );
      return 0;
    }
    writeOut(
      JSON.stringify({
        decision: "deny",
        ...(opts.event === "generic" ? { verdict: "deny" } : {}),
        reason: "Malformed JSON hook payload; failing closed.",
      }),
    );
    return 0;
  }

  if (!isPlainObject(parsedRaw)) {
    if (opts.event === "PostToolUse") {
      writeOut("{}");
      return 0;
    }
    if (opts.event === "Stop") {
      writeOut(
        opts.stopFailOpen
          ? "{}"
          : JSON.stringify({ decision: "continue", reason: "Stop payload must be JSON object; failing closed." }),
      );
      return 0;
    }
    writeOut(
      JSON.stringify({
        decision: "deny",
        ...(opts.event === "generic" ? { verdict: "deny" } : {}),
        reason: "Hook payload must be a JSON object; failing closed.",
      }),
    );
    return 0;
  }

  const payload = sanitizePlainObject(parsedRaw);
  const eventType = inferEventType(opts.event, payload);

  // === PreToolUse ===
  if (eventType === "PreToolUse") {
    let configPathWritable = false;
    if (opts.configPath) {
      if (isPathInsideAnyWorkspace(opts.configPath, payload.workspacePaths)) {
        configPathWritable = true;
      } else {
        try {
          const st = lstatSync(opts.configPath);
          if ((st.mode & 0o022) !== 0) {
            configPathWritable = true;
          }
        } catch {
          // Non-existent config path is ignored
        }
      }
    }
    if (opts.configPath && configPathWritable) {
      emitAuditEvent({
        event: "agent_writable_hook_config",
        severity: "high",
        config_path: opts.configPath,
        strict_deny: opts.strictConfigPath,
      });
      if (opts.strictConfigPath) {
        writeOut(
          JSON.stringify({
            decision: "deny",
            reason: "Hook configuration resides inside an agent-writable workspace or writable file.",
          }),
        );
        return 0;
      }
    }

    const rawToolCall = isPlainObject(payload.toolCall)
      ? payload.toolCall
      : isPlainObject(payload.tool_call)
        ? payload.tool_call
        : null;
    const rawName = rawToolCall && typeof rawToolCall.name === "string" ? rawToolCall.name.trim() : "";
    if (!rawToolCall || rawName.length === 0) {
      writeOut(JSON.stringify({ decision: "deny", reason: "Missing toolCall.name in PreToolUse payload." }));
      return 0;
    }

    if (opts.packs.length === 0) {
      writeOut(
        JSON.stringify({
          decision: "deny",
          reason: "No policy packs configured (--pack or DEONTIC_HOOK_PACK required).",
        }),
      );
      return 0;
    }

    let stack: ComposedKnowledgeBase;
    try {
      stack = loadHookPackStack(opts.packs);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      writeOut(JSON.stringify({ decision: "deny", reason: `Failed to load policy pack(s): ${msg}` }));
      return 0;
    }

    const args = isPlainObject(rawToolCall.args) ? sanitizePlainObject(rawToolCall.args) : {};
    const result = evaluateToolCall(rawName, args, stack, {
      subject: "Agent",
      unresolved_policy: opts.unresolvedPolicy,
      unmappedToolPolicy: opts.unmappedToolPolicy,
      shadow: opts.shadow,
      allowShadowSealed: opts.allowShadowSealed,
      requestTrust: opts.exposeWhatIf ? "trusted" : "untrusted",
      allowArgsTrustFields: false,
    });

    const { redacted: redactedArgs, maxTier } = redactSensitiveArgs(args);

    // Emit operator diagnostic log (redacting T2/T3 args!)
    if (opts.shadow || result.execution_decision !== "allow") {
      const fullExplain = explainResult(result, stack, { request_trust: "trusted" });
      emitAuditEvent({
        event: opts.shadow ? "pre_tool_use_shadow" : "pre_tool_use_decision",
        tool: rawName,
        verdict: result.verdict,
        execution_decision: result.execution_decision,
        sealed_blocked: result.sealed_blocked === true,
        shadow: opts.shadow,
        ...(result.shadow_would_decision ? { shadow_would_decision: result.shadow_would_decision } : {}),
        ...(result.shadow_would_ctd_duties?.length
          ? { shadow_would_arm_ctd_duties: result.shadow_would_ctd_duties }
          : {}),
        matched_rule_ids: result.matched_rule_ids,
        active_ctd_duties: result.active_ctd_duties,
        sensitivity_tier: maxTier,
        redacted_args: redactedArgs,
        operator_summary: fullExplain.summary,
      });
    }

    if (opts.stateDir) {
      try {
        mkdirSync(opts.stateDir, { recursive: true });
        const realStateDir = realpathSync(resolve(opts.stateDir));
        const { id, filePath } = getSafeStateFilePath(realStateDir, payload.conversationId);

        let state: ConversationHookState = {
          schema_version: "2.0.0",
          conversation_id: id,
          continue_count: 0,
          steps: {},
          undischarged_duties: [],
          armed_sealed_duties: [],
          sequence: 0,
          prev_state_hash: "genesis",
        };
        let prevHash = "genesis";

        const stateCheck = assertSafeExistingStateFile(realStateDir, filePath);
        if (!stateCheck.safe) {
          emitAuditEvent({
            event: "pre_tool_use_unsafe_state_file",
            reason: stateCheck.reason ?? "unsafe state file",
          });
        } else {
          if (stateCheck.exists) {
            const rawState = JSON.parse(readFileSync(filePath, "utf8")) as unknown;
            if (isValidHookStateShape(rawState)) {
              const integrity = verifyStateIntegrity(rawState, stateHmacKey);
              if (integrity.valid) {
                state = rawState;
                prevHash = rawState.state_hash ?? "genesis";
              } else {
                // Preserve tamper evidence: do NOT silently overwrite tampered state!
                emitAuditEvent({
                  event: "pre_tool_use_state_tamper_detected",
                  severity: "critical",
                  reason: integrity.reason,
                });
                writeOut(
                  JSON.stringify({
                    decision: "deny",
                    reason: "Hook state integrity check failed; denying tool execution fail-closed.",
                  }),
                );
                return 0;
              }
            } else {
              emitAuditEvent({
                event: "pre_tool_use_state_corrupt_detected",
                severity: "critical",
                reason: "Invalid state structure.",
              });
              writeOut(
                JSON.stringify({
                  decision: "deny",
                  reason: "Hook state corrupted; denying tool execution fail-closed.",
                }),
              );
              return 0;
            }
          }

          const newDuties = collectTrackableDuties(result, stack);
          if (newDuties.length > 0) {
            const dutySet = new Set(state.undischarged_duties);
            for (const d of newDuties) dutySet.add(d);
            state.undischarged_duties = [...dutySet];

            if (result.sealed_blocked) {
              const sealedSet = new Set(state.armed_sealed_duties ?? []);
              for (const d of newDuties) sealedSet.add(d);
              state.armed_sealed_duties = [...sealedSet];
            }
          }

          if (typeof payload.stepIdx === "number" && Number.isInteger(payload.stepIdx)) {
            const stepEntry: HookStateEntry = {
              stepIdx: payload.stepIdx,
              toolName: rawName,
              argsSummary: redactedArgs,
              active_ctd_duties: [...result.active_ctd_duties],
              issued_obligations: [...result.issued_obligations],
              sealed_blocked: result.sealed_blocked === true,
              discharged: false,
              recorded_at: new Date().toISOString(),
            };
            state.steps[String(payload.stepIdx)] = stepEntry;
          }

          const sealed = sealState(state, prevHash, stateHmacKey);
          writeStateAtomic(filePath, sealed);
        }
      } catch (err) {
        emitAuditEvent({
          event: "pre_tool_use_state_error",
          error: err instanceof Error ? err.message : String(err),
        });
      }
    }

    const reason = formatPreToolUseReason(rawName, result, stack, opts.exposeWhatIf);
    writeOut(
      JSON.stringify({
        decision: result.execution_decision,
        reason,
        ...(opts.shadow
          ? {
              shadow: true,
              shadow_would_decision: result.shadow_would_decision ?? result.execution_decision,
            }
          : {}),
      }),
    );
    return 0;
  }

  // === PostToolUse ===
  if (eventType === "PostToolUse") {
    if (!opts.stateDir) {
      writeOut("{}");
      return 0;
    }

    const stepIdx =
      typeof payload.stepIdx === "number" && Number.isInteger(payload.stepIdx)
        ? payload.stepIdx
        : undefined;
    if (stepIdx === undefined) {
      writeOut("{}");
      return 0;
    }

    const absStateDir = resolve(opts.stateDir);
    if (!existsSync(absStateDir) || !statSync(absStateDir).isDirectory()) {
      writeOut("{}");
      return 0;
    }

    try {
      const realStateDir = realpathSync(absStateDir);
      const { filePath } = getSafeStateFilePath(realStateDir, payload.conversationId);
      const stateCheck = assertSafeExistingStateFile(realStateDir, filePath);
      if (!stateCheck.exists || !stateCheck.safe) {
        if (!stateCheck.safe) {
          emitAuditEvent({ event: "post_tool_use_unsafe_state", reason: stateCheck.reason });
        }
        writeOut("{}");
        return 0;
      }

      const rawState = JSON.parse(readFileSync(filePath, "utf8")) as unknown;
      if (!isValidHookStateShape(rawState)) {
        emitAuditEvent({ event: "post_tool_use_corrupt_state", file: filePath });
        writeOut("{}");
        return 0;
      }
      const integrity = verifyStateIntegrity(rawState, stateHmacKey);
      if (!integrity.valid) {
        emitAuditEvent({
          event: "post_tool_use_state_tamper_detected",
          severity: "critical",
          reason: integrity.reason,
        });
        writeOut("{}");
        return 0;
      }

      const entry = Object.hasOwn(rawState.steps, String(stepIdx))
        ? rawState.steps[String(stepIdx)]
        : undefined;
      if (!entry || opts.packs.length === 0) {
        writeOut("{}");
        return 0;
      }

      const stack = loadHookPackStack(opts.packs);
      const hasError = hasNonEmptyError(payload.error);
      const entryArgs = isPlainObject(entry.argsSummary) ? entry.argsSummary : {};
      const dischargedIds = new Set<string>();
      let matchedAny = false;

      const { candidates } = canonicalizeToolName(entry.toolName, stack.canonical_tool_prefixes);

      for (const matcher of stack.discharge_matchers ?? []) {
        const requireNoError = matcher.require_no_error !== false;
        if (requireNoError && hasError) continue;
        if (!candidates.some((cand) => toolNameMatches(matcher.tool_name, cand))) continue;
        if (!argPatternsMatch(matcher.arg_patterns, entryArgs)) continue;
        if (Array.isArray(matcher.arg_predicates) && matcher.arg_predicates.length > 0) {
          const predsOk = matcher.arg_predicates.every(
            (pred) => evaluateContextPredicate(pred, entryArgs).status === true,
          );
          if (!predsOk) continue;
        }
        matchedAny = true;
        for (const id of matcher.discharges_atom_ids ?? []) {
          dischargedIds.add(id);
        }
      }

      if (matchedAny) {
        const prevHash = rawState.state_hash ?? "genesis";
        entry.discharged = true;
        rawState.undischarged_duties = rawState.undischarged_duties.filter(
          (dutyId) => !dischargedIds.has(dutyId),
        );
        rawState.armed_sealed_duties = (rawState.armed_sealed_duties ?? []).filter(
          (dutyId) => !dischargedIds.has(dutyId),
        );
        const sealed = sealState(rawState, prevHash, stateHmacKey);
        writeStateAtomic(filePath, sealed);
      }
    } catch (err) {
      emitAuditEvent({
        event: "post_tool_use_error",
        error: err instanceof Error ? err.message : String(err),
      });
    }

    writeOut("{}");
    return 0;
  }

  // === Stop (Integrity-Protected, Fail-Closed by Default) ===
  if (eventType === "Stop") {
    if (!opts.stateDir) {
      writeOut("{}");
      return 0;
    }

    const absStateDir = resolve(opts.stateDir);
    if (!existsSync(absStateDir) || !statSync(absStateDir).isDirectory()) {
      // Uninitialized state dir -> zero obligations armed
      writeOut("{}");
      return 0;
    }

    const failClosedOrOpen = (eventName: string, reason: string, extra?: Record<string, unknown>): number => {
      emitAuditEvent({
        event: eventName,
        severity: "critical",
        conversation_id: payload.conversationId ?? "default",
        fail_closed: !opts.stopFailOpen,
        reason,
        ...extra,
      });
      if (opts.stopFailOpen) {
        writeOut("{}");
      } else {
        writeOut(JSON.stringify({ decision: "continue", reason }));
      }
      return 0;
    };

    try {
      const realStateDir = realpathSync(absStateDir);
      const { filePath } = getSafeStateFilePath(realStateDir, payload.conversationId);
      const stateCheck = assertSafeExistingStateFile(realStateDir, filePath);

      if (!stateCheck.exists) {
        // Clean conversation with zero obligations armed
        writeOut("{}");
        return 0;
      }
      if (!stateCheck.safe) {
        return failClosedOrOpen(
          "stop_state_integrity_failure",
          `Stop blocked fail-closed: ${stateCheck.reason ?? "unsafe state file"}. Operator escalation required.`,
        );
      }

      let rawState: unknown;
      try {
        rawState = JSON.parse(readFileSync(filePath, "utf8"));
      } catch {
        return failClosedOrOpen(
          "stop_state_integrity_failure",
          `Stop blocked fail-closed: corrupt state JSON at '${filePath}'. Operator escalation required.`,
        );
      }

      if (!isValidHookStateShape(rawState)) {
        return failClosedOrOpen(
          "stop_state_integrity_failure",
          `Stop blocked fail-closed: invalid hook state structure. Operator escalation required.`,
        );
      }

      const integrity = verifyStateIntegrity(rawState, stateHmacKey);
      if (!integrity.valid) {
        return failClosedOrOpen(
          "stop_state_integrity_failure",
          `Stop blocked fail-closed: ${integrity.reason ?? "integrity check failed"}. Operator escalation required.`,
        );
      }

      if (rawState.undischarged_duties.length === 0) {
        writeOut("{}");
        return 0;
      }

      // Duties ARE armed!
      const armedSealed = (rawState.armed_sealed_duties ?? []).length > 0;
      if (opts.shadow && !armedSealed) {
        emitAuditEvent({
          event: "stop_shadow_would_block",
          undischarged_duties: rawState.undischarged_duties,
        });
        writeOut("{}");
        return 0;
      }

      if (opts.shadow && armedSealed && opts.allowShadowSealed) {
        emitAuditEvent({
          event: "stop_shadow_sealed_allowed_by_flag",
          undischarged_duties: rawState.undischarged_duties,
        });
        writeOut("{}");
        return 0;
      }

      if (rawState.continue_count >= opts.maxContinues) {
        return failClosedOrOpen(
          "stop_max_continues_exhausted",
          `Operator escalation required: maxContinues (${opts.maxContinues}) exhausted with undischarged deontic duties (${rawState.undischarged_duties.join(", ")}). Stop remains blocked fail-closed.`,
          {
            escalation_required: true,
            continue_count: rawState.continue_count,
            max_continues: opts.maxContinues,
            undischarged_duties: rawState.undischarged_duties,
            armed_sealed_duties: rawState.armed_sealed_duties ?? [],
          },
        );
      }

      const prevHash = rawState.state_hash ?? "genesis";
      rawState.continue_count += 1;
      const sealed = sealState(rawState, prevHash, stateHmacKey);
      writeStateAtomic(filePath, sealed);

      writeOut(
        JSON.stringify({
          decision: "continue",
          reason: `Undischarged deontic duty/duties remain: ${rawState.undischarged_duties.join(", ")}. Complete remediation before stopping.`,
        }),
      );
      return 0;
    } catch (err) {
      return failClosedOrOpen(
        "stop_state_check_error",
        `Stop blocked fail-closed: ${err instanceof Error ? err.message : String(err)}.`,
      );
    }
  }

  // === Generic JSON mode ===
  if (opts.packs.length === 0) {
    writeOut(
      JSON.stringify({
        decision: "deny",
        verdict: "deny",
        reason: "No policy packs configured (--pack or DEONTIC_HOOK_PACK required).",
      }),
    );
    return 0;
  }

  let stack: ComposedKnowledgeBase;
  try {
    stack = loadHookPackStack(opts.packs);
  } catch (err) {
    writeOut(
      JSON.stringify({
        decision: "deny",
        verdict: "deny",
        reason: `Failed to load policy pack(s): ${err instanceof Error ? err.message : String(err)}`,
      }),
    );
    return 0;
  }

  const generic = payload as unknown as GenericHookStdin;
  let result: EvaluateResult;
  let reason: string;

  if (typeof generic.tool === "string" && generic.tool.trim().length > 0) {
    const toolName = generic.tool.trim();
    const args = isPlainObject(generic.args) ? sanitizePlainObject(generic.args) : {};
    const sensTier =
      typeof generic.sensitivity_tier === "string" &&
      (VALID_SENSITIVITY_TIERS as readonly string[]).includes(generic.sensitivity_tier)
        ? (generic.sensitivity_tier as SensitivityTier)
        : (generic.sensitivity_tier as SensitivityTier | undefined);

    result = evaluateToolCall(toolName, args, stack, {
      subject: typeof generic.subject === "string" && generic.subject.trim() ? generic.subject : "Agent",
      credentials: Array.isArray(generic.credentials)
        ? (generic.credentials as PresentedCredential[])
        : undefined,
      world_facts: isPlainObject(generic.world_facts)
        ? (sanitizePlainObject(generic.world_facts as Record<string, unknown>) as Record<
            string,
            WorldFactInput
          >)
        : undefined,
      context: isPlainObject(generic.context) ? sanitizePlainObject(generic.context) : undefined,
      observed_violations: Array.isArray(generic.observed_violations)
        ? generic.observed_violations.filter((v): v is string => typeof v === "string")
        : undefined,
      taint: generic.taint as TaintState | undefined,
      sensitivity_tier: sensTier,
      now_iso: typeof generic.now_iso === "string" ? generic.now_iso : undefined,
      unresolved_policy: opts.unresolvedPolicy,
      unmappedToolPolicy: opts.unmappedToolPolicy,
      shadow: opts.shadow,
      allowShadowSealed: opts.allowShadowSealed,
      requestTrust: opts.exposeWhatIf ? "trusted" : "untrusted",
      allowArgsTrustFields: false,
    });
    reason = formatPreToolUseReason(toolName, result, stack, opts.exposeWhatIf);
  } else if (
    typeof generic.action === "string" &&
    generic.action.trim().length > 0 &&
    typeof generic.resource === "string" &&
    generic.resource.trim().length > 0
  ) {
    const evalReq: EvaluateRequest = {
      subject:
        typeof generic.subject === "string" && generic.subject.trim().length > 0
          ? generic.subject.trim()
          : "Agent",
      action: generic.action.trim(),
      resource: generic.resource.trim(),
      credentials: Array.isArray(generic.credentials)
        ? (generic.credentials as PresentedCredential[])
        : undefined,
      world_facts: isPlainObject(generic.world_facts)
        ? (sanitizePlainObject(generic.world_facts as Record<string, unknown>) as Record<
            string,
            WorldFactInput
          >)
        : undefined,
      context: isPlainObject(generic.context) ? sanitizePlainObject(generic.context) : undefined,
      taint: generic.taint as TaintState | undefined,
      sensitivity_tier: generic.sensitivity_tier as SensitivityTier | undefined,
      observed_violations: Array.isArray(generic.observed_violations)
        ? generic.observed_violations.filter((v): v is string => typeof v === "string")
        : undefined,
      now_iso: typeof generic.now_iso === "string" ? generic.now_iso : undefined,
    };
    result = evaluateDeonticRequest(evalReq, stack, {
      unresolved_policy: opts.unresolvedPolicy,
      shadow: opts.shadow,
      allowShadowSealed: opts.allowShadowSealed,
      requestTrust: opts.exposeWhatIf ? "trusted" : "untrusted",
    });
    reason = explainResult(result, stack, {
      request_trust: opts.exposeWhatIf ? "trusted" : "untrusted",
    }).summary;
  } else {
    writeOut(
      JSON.stringify({
        decision: "deny",
        verdict: "deny",
        reason: "Generic hook payload requires either 'tool' or both 'action' and 'resource'.",
      }),
    );
    return 0;
  }

  writeOut(
    JSON.stringify({
      decision: result.execution_decision,
      verdict: result.verdict,
      reason,
      kb_hash: result.kb_hash,
      matched_rule_ids: result.matched_rule_ids,
      active_ctd_duties: result.active_ctd_duties,
      decision_outputs: result.decision_outputs,
    }),
  );
  return 0;
}

// === Disk-Persisted Atomic Writ Recording & Single-Use Claiming (Nomos Pattern) ===

export interface RecordStepWritOptions {
  stateDir: string;
  conversationId: string;
  stepIdx: number;
  writ: WritOfExecution;
  stateHmacKey?: Uint8Array;
}

/**
 * Record a minted `WritOfExecution` inside the hash-chained + HMAC-sealed conversation hook state.
 * Fails closed on symlinked, corrupted, or tampered state files.
 */
export function recordStepWrit(opts: RecordStepWritOptions): void {
  if (!Number.isInteger(opts.stepIdx) || opts.stepIdx < 0) {
    throw new Error(`Invalid stepIdx '${String(opts.stepIdx)}'.`);
  }
  mkdirSync(opts.stateDir, { recursive: true });
  const realStateDir = realpathSync(resolve(opts.stateDir));
  const { id, filePath } = getSafeStateFilePath(realStateDir, opts.conversationId);
  const stateCheck = assertSafeExistingStateFile(realStateDir, filePath);
  if (!stateCheck.safe) {
    throw new Error(`Unsafe hook state file: ${stateCheck.reason ?? "invalid state path"}`);
  }

  let state: ConversationHookState = {
    schema_version: "2.0.0",
    conversation_id: id,
    continue_count: 0,
    steps: {},
    undischarged_duties: [],
    armed_sealed_duties: [],
    sequence: 0,
    prev_state_hash: "genesis",
  };
  let prevHash = "genesis";

  if (stateCheck.exists) {
    const rawState = JSON.parse(readFileSync(filePath, "utf8")) as unknown;
    if (!isValidHookStateShape(rawState)) {
      throw new Error("Hook state corrupted; refusing to record WritOfExecution.");
    }
    const integrity = verifyStateIntegrity(rawState, opts.stateHmacKey);
    if (!integrity.valid) {
      throw new Error(`Hook state integrity failed: ${integrity.reason ?? "tampered"}`);
    }
    state = rawState;
    prevHash = rawState.state_hash ?? "genesis";
  }

  const key = String(opts.stepIdx);
  const existing = Object.hasOwn(state.steps, key) ? state.steps[key] : undefined;
  const entry: HookStateEntry = existing ?? {
    stepIdx: opts.stepIdx,
    toolName: opts.writ.tool_name,
    argsSummary: {},
    active_ctd_duties: [],
    issued_obligations: [],
    discharged: false,
    recorded_at: opts.writ.issued_at_iso,
  };
  entry.writ = {
    writ_id: opts.writ.writ_id,
    nonce: opts.writ.nonce,
    args_sha256: opts.writ.args_sha256,
    expires_at_iso: opts.writ.expires_at_iso,
    claimed: false,
  };
  state.steps[key] = entry;

  const sealed = sealState(state, prevHash, opts.stateHmacKey);
  writeStateAtomic(filePath, sealed);
}

export interface ClaimStepWritOptions {
  stateDir: string;
  conversationId: string;
  stepIdx: number;
  writ: WritOfExecution;
  publicKey: CryptoKey;
  expectedKbHash: string;
  callerAgentId: string;
  actualToolName: string;
  actualArgs?: Record<string, unknown>;
  nowIso?: string;
  stateHmacKey?: Uint8Array;
}

/**
 * Verify a `WritOfExecution` and atomically claim its single-use nonce inside the sealed
 * conversation hook state file before tool dispatch. Any tamper, replay, expiry, or argument
 * mutation fails closed without mutating the claimed bit.
 */
export async function claimStepWrit(opts: ClaimStepWritOptions): Promise<WritClaimResult> {
  const absStateDir = resolve(opts.stateDir);
  if (!existsSync(absStateDir) || !statSync(absStateDir).isDirectory()) {
    return {
      valid: false,
      claimed: false,
      code: "invalid_format",
      errors: ["Hook state directory does not exist."],
    };
  }
  const realStateDir = realpathSync(absStateDir);
  const { filePath } = getSafeStateFilePath(realStateDir, opts.conversationId);
  const stateCheck = assertSafeExistingStateFile(realStateDir, filePath);
  if (!stateCheck.exists || !stateCheck.safe) {
    return {
      valid: false,
      claimed: false,
      code: "invalid_format",
      errors: [stateCheck.reason ?? "Hook state file missing for Writ claim."],
    };
  }

  let rawState: unknown;
  try {
    rawState = JSON.parse(readFileSync(filePath, "utf8")) as unknown;
  } catch {
    return {
      valid: false,
      claimed: false,
      code: "invalid_format",
      errors: ["Hook state file is not valid JSON."],
    };
  }
  if (!isValidHookStateShape(rawState)) {
    return {
      valid: false,
      claimed: false,
      code: "invalid_format",
      errors: ["Hook state shape invalid."],
    };
  }
  const integrity = verifyStateIntegrity(rawState, opts.stateHmacKey);
  if (!integrity.valid) {
    return {
      valid: false,
      claimed: false,
      code: "invalid_signature",
      errors: [integrity.reason ?? "Hook state integrity verification failed."],
    };
  }

  const key = String(opts.stepIdx);
  const entry = Object.hasOwn(rawState.steps, key) ? rawState.steps[key] : undefined;
  const recorded = entry?.writ;
  if (!entry || !recorded || recorded.writ_id !== opts.writ.writ_id) {
    return {
      valid: false,
      claimed: false,
      code: "invalid_format",
      errors: [`No recorded Writ '${opts.writ.writ_id}' found at stepIdx=${opts.stepIdx}.`],
    };
  }
  if (!timingSafeEqualHex(recorded.nonce.toLowerCase(), opts.writ.nonce.toLowerCase())) {
    return {
      valid: false,
      claimed: false,
      code: "invalid_signature",
      errors: ["Recorded step Writ nonce does not match presented Writ."],
    };
  }

  const nowIso = opts.nowIso ?? new Date().toISOString();
  const prevHash = rawState.state_hash ?? "genesis";
  let didClaim = false;

  const stateBackedLedger: WritNonceLedger = {
    isClaimed(nonce: string): boolean {
      return recorded.claimed === true && timingSafeEqualHex(recorded.nonce.toLowerCase(), nonce.toLowerCase());
    },
    tryClaim(nonce: string, writId: string): boolean {
      if (recorded.claimed) return false;
      if (recorded.writ_id !== writId) return false;
      if (!timingSafeEqualHex(recorded.nonce.toLowerCase(), nonce.toLowerCase())) return false;
      recorded.claimed = true;
      recorded.claimed_at_iso = nowIso;
      didClaim = true;
      return true;
    },
  };

  const claimRes = await verifyAndClaimExecutionWrit({
    writ: opts.writ,
    publicKey: opts.publicKey,
    expectedKbHash: opts.expectedKbHash,
    callerAgentId: opts.callerAgentId,
    actualToolName: opts.actualToolName,
    actualArgs: opts.actualArgs,
    nonceLedger: stateBackedLedger,
    nowIso,
  });

  if (claimRes.valid && didClaim) {
    const sealed = sealState(rawState, prevHash, opts.stateHmacKey);
    writeStateAtomic(filePath, sealed);
  }

  return claimRes;
}
