/**
 * Single-Use Nonced `WritOfExecution` & Dual-Signed `ExecutionObservationReceipt`
 * (Nomos pattern, ported to zero-dependency universal ESM WebCrypto).
 *
 * Pure core module: zero node:* / fs / process / Buffer / Bun / Deno APIs.
 *
 * Security invariants:
 * - Writs can only be minted for `allow` (or explicitly operator-approved `ask`/`force_ask`).
 * - Writs bind `kb_hash`, `intent_hash`, `tool_name`, `args_sha256`, `target_agent_id`,
 *   risk-scaled TTL, and a 256-bit random single-use `nonce`, signed via WebCrypto Ed25519.
 * - Any replay, expiry, policy hash drift, agent mismatch, or argument mutation fails closed.
 * - Executor-signed `ExecutionObservationReceipt`s promote into host-verified
 *   `TrustedDocumentPin` + `StructuredFactValue` (`byte_verified` + `trusted_pinned`)
 *   so agents can never self-certify `tests_passed` or `backup_verified` world facts.
 */

import { isValidSensitivityTier, parseStrictIso8601Ms } from "./predicates.js";
import { canonicalizeJcs } from "./receipt.js";
import {
  randomSaltHex,
  sha256Hex,
  timingSafeEqualHex,
  webCryptoSignEd25519Hex,
  webCryptoVerifyEd25519Hex,
} from "./sha256.js";
import type {
  ComposedKnowledgeBase,
  EvaluateResult,
  ExecutionObservationReceipt,
  ExecutionVerificationStage,
  SensitivityTier,
  StructuredFactValue,
  TrustedDocumentPin,
  WritOfExecution,
} from "./types.js";

/** Risk-scaled maximum Writ TTL ceilings in seconds (Nomos `_TTL_BY_RISK` aligned to T0-T3). */
export const WRIT_TTL_SECONDS_BY_TIER: Readonly<Record<SensitivityTier, number>> = Object.freeze({
  T0_public: 300,
  T1_internal: 120,
  T2_personal: 60,
  T3_restricted: 30,
});

const HEX64_RE = /^[0-9a-f]{64}$/i;

export function computeArgsSha256(args: Record<string, unknown> | undefined): string {
  return sha256Hex(canonicalizeJcs(args ?? {}));
}

/**
 * Compute canonical tool-call context hash (`sha256(toolName + ":" + canonicalJcs(args))`).
 */
export function computeToolContextHash(
  toolName: string,
  args: Record<string, unknown> | undefined,
): string {
  return sha256Hex(`${toolName}:${canonicalizeJcs(args ?? {})}`);
}

export function computeIntentHash(intent: {
  subject: string;
  action: string;
  resource: string;
}): string {
  return sha256Hex(
    canonicalizeJcs({
      subject: intent.subject,
      action: intent.action,
      resource: intent.resource,
    }),
  );
}

function assertEd25519Key(key: unknown, role: "signing" | "verification"): CryptoKey {
  if (typeof CryptoKey === "undefined" || !(key instanceof CryptoKey)) {
    throw new Error(`Ed25519 ${role} requires a WebCrypto CryptoKey.`);
  }
  if (key.algorithm.name !== "Ed25519") {
    throw new Error(`Expected Ed25519 CryptoKey, received '${key.algorithm.name}'.`);
  }
  return key;
}

export interface CreateExecutionWritInput {
  result: EvaluateResult;
  tool_name: string;
  args?: Record<string, unknown>;
  subject?: string;
  action?: string;
  resource?: string;
  target_agent_id: string;
  decision_receipt_hash: string;
  sensitivity_tier?: SensitivityTier;
  issued_at_iso?: string;
}

export interface CreateExecutionWritOptions {
  signingKey: CryptoKey;
  signingKeyId?: string;
  /** Required to mint a Writ for `ask` or `force_ask` decisions after human confirmation. */
  operatorApproved?: boolean;
  /** Optional custom TTL in seconds (clamped/validated strictly <= tier ceiling). */
  ttlSeconds?: number;
}

function buildCanonicalWritBody(
  writ: Omit<WritOfExecution, "writ_hash" | "signature">,
): string {
  return canonicalizeJcs(writ);
}

/**
 * Mint a single-use, Ed25519-signed `WritOfExecution` bound to policy `kb_hash`, tool args,
 * caller identity, and risk-scaled expiry. Refuses fail-closed on `deny`, `unresolved`, or
 * unapproved `ask`/`force_ask`.
 */
export async function createExecutionWrit(
  input: CreateExecutionWritInput,
  opts: CreateExecutionWritOptions,
): Promise<WritOfExecution> {
  const res = input.result;
  if (res.execution_decision === "allow") {
    // Permitted without interactive approval.
  } else if (
    (res.execution_decision === "ask" || res.execution_decision === "force_ask") &&
    opts.operatorApproved === true
  ) {
    // Permitted after explicit operator approval.
  } else {
    throw new Error(
      `Cannot mint WritOfExecution for execution_decision '${res.execution_decision}' (operatorApproved=${String(opts.operatorApproved === true)}).`,
    );
  }

  const signingKey = assertEd25519Key(opts.signingKey, "signing");
  if (!input.tool_name || !input.tool_name.trim()) {
    throw new Error("WritOfExecution requires a non-empty tool_name.");
  }
  if (!input.target_agent_id || !input.target_agent_id.trim()) {
    throw new Error("WritOfExecution requires a non-empty target_agent_id.");
  }
  if (!HEX64_RE.test(input.decision_receipt_hash)) {
    throw new Error("WritOfExecution requires a 64-hex decision_receipt_hash.");
  }

  const tier: SensitivityTier =
    input.sensitivity_tier && isValidSensitivityTier(input.sensitivity_tier)
      ? input.sensitivity_tier
      : "T0_public";
  const maxTtl = WRIT_TTL_SECONDS_BY_TIER[tier];
  const ttlSeconds = opts.ttlSeconds ?? maxTtl;
  if (!Number.isFinite(ttlSeconds) || ttlSeconds <= 0 || ttlSeconds > maxTtl) {
    throw new Error(
      `Writ TTL ${String(ttlSeconds)}s is out of bounds for ${tier} (must be in (0, ${maxTtl}]s).`,
    );
  }

  const issuedIso = input.issued_at_iso ?? new Date().toISOString();
  const issuedMs = parseStrictIso8601Ms(issuedIso);
  if (issuedMs === null) {
    throw new Error(`Invalid issued_at_iso '${issuedIso}'.`);
  }
  const expiresIso = new Date(issuedMs + Math.round(ttlSeconds * 1000)).toISOString();

  const subject = input.subject ?? res.evaluation_meta?.subject ?? "Agent";
  const action = input.action ?? res.evaluation_meta?.action ?? input.tool_name;
  const resource = input.resource ?? res.evaluation_meta?.resource ?? "Tool";

  const body: Omit<WritOfExecution, "writ_hash" | "signature"> = {
    writ_version: "1.0.0",
    writ_id: `writ-${issuedMs.toString(16)}-${randomSaltHex(8)}`,
    kb_hash: res.kb_hash,
    intent_hash: computeIntentHash({ subject, action, resource }),
    tool_name: input.tool_name,
    args_sha256: computeArgsSha256(input.args),
    target_agent_id: input.target_agent_id,
    sensitivity_tier: tier,
    issued_at_iso: issuedIso,
    expires_at_iso: expiresIso,
    max_executions: 1,
    nonce: randomSaltHex(32),
    decision_receipt_hash: input.decision_receipt_hash.toLowerCase(),
  };

  const writHash = sha256Hex(buildCanonicalWritBody(body));
  const sigHex = await webCryptoSignEd25519Hex(signingKey, writHash);

  return {
    ...body,
    writ_hash: writHash,
    signature: {
      alg: "Ed25519",
      ...(opts.signingKeyId ? { key_id: opts.signingKeyId } : {}),
      value_hex: sigHex,
    },
  };
}

/**
 * Single-use nonce ledger contract. Implementations MUST atomically return `true`
 * on the first claim of `nonce` and `false` on any subsequent attempt.
 */
export interface WritNonceLedger {
  tryClaim(nonce: string, writId: string, expiresAtMs: number, nowMs: number): boolean;
  isClaimed(nonce: string): boolean;
}

export class InMemoryWritNonceLedger implements WritNonceLedger {
  private readonly claimed = new Map<string, { writId: string; expiresAtMs: number }>();

  tryClaim(nonce: string, writId: string, expiresAtMs: number, _nowMs: number): boolean {
    if (this.claimed.has(nonce)) {
      return false;
    }
    this.claimed.set(nonce, { writId, expiresAtMs });
    return true;
  }

  isClaimed(nonce: string): boolean {
    return this.claimed.has(nonce);
  }

  get size(): number {
    return this.claimed.size;
  }
}

export interface VerifyAndClaimWritInput {
  writ: WritOfExecution;
  publicKey: CryptoKey;
  expectedKbHash: string;
  callerAgentId: string;
  actualToolName: string;
  actualArgs?: Record<string, unknown>;
  nonceLedger: WritNonceLedger;
  nowIso?: string;
}

export type WritClaimFailureCode =
  | "invalid_format"
  | "hash_mismatch"
  | "invalid_signature"
  | "not_yet_valid"
  | "expired"
  | "kb_hash_mismatch"
  | "agent_mismatch"
  | "tool_mismatch"
  | "args_mismatch"
  | "nonce_replay";

export interface WritClaimResult {
  valid: boolean;
  claimed: boolean;
  code?: WritClaimFailureCode;
  errors: string[];
}

/**
 * Verify Ed25519 signature, integrity hash, policy `kb_hash`, caller identity,
 * exact tool & canonical argument hash, time window, and atomically claim the single-use nonce.
 */
export async function verifyAndClaimExecutionWrit(
  input: VerifyAndClaimWritInput,
): Promise<WritClaimResult> {
  const errors: string[] = [];
  const { writ } = input;

  if (
    !writ ||
    writ.writ_version !== "1.0.0" ||
    writ.max_executions !== 1 ||
    !HEX64_RE.test(writ.nonce) ||
    !HEX64_RE.test(writ.writ_hash) ||
    !HEX64_RE.test(writ.args_sha256)
  ) {
    return {
      valid: false,
      claimed: false,
      code: "invalid_format",
      errors: ["Malformed WritOfExecution structure, version, max_executions, or digest fields."],
    };
  }

  const { writ_hash, signature, ...body } = writ;
  const expectedWritHash = sha256Hex(buildCanonicalWritBody(body));
  if (!timingSafeEqualHex(expectedWritHash.toLowerCase(), writ_hash.toLowerCase())) {
    return {
      valid: false,
      claimed: false,
      code: "hash_mismatch",
      errors: ["WritOfExecution JCS integrity hash mismatch."],
    };
  }

  if (!signature || signature.alg !== "Ed25519") {
    return {
      valid: false,
      claimed: false,
      code: "invalid_signature",
      errors: ["WritOfExecution requires an Ed25519 signature."],
    };
  }

  let publicKey: CryptoKey;
  try {
    publicKey = assertEd25519Key(input.publicKey, "verification");
  } catch (err) {
    return {
      valid: false,
      claimed: false,
      code: "invalid_signature",
      errors: [err instanceof Error ? err.message : String(err)],
    };
  }

  const sigValid = await webCryptoVerifyEd25519Hex(publicKey, writ_hash, signature.value_hex);
  if (!sigValid) {
    return {
      valid: false,
      claimed: false,
      code: "invalid_signature",
      errors: ["WritOfExecution Ed25519 signature verification failed."],
    };
  }

  const nowIso = input.nowIso ?? new Date().toISOString();
  const nowMs = parseStrictIso8601Ms(nowIso);
  const issuedMs = parseStrictIso8601Ms(writ.issued_at_iso);
  const expiresMs = parseStrictIso8601Ms(writ.expires_at_iso);
  if (nowMs === null || issuedMs === null || expiresMs === null || expiresMs <= issuedMs) {
    return {
      valid: false,
      claimed: false,
      code: "invalid_format",
      errors: ["Invalid or inverted WritOfExecution ISO-8601 timestamps."],
    };
  }
  if (nowMs < issuedMs) {
    return {
      valid: false,
      claimed: false,
      code: "not_yet_valid",
      errors: [`WritOfExecution is not yet valid (issued_at=${writ.issued_at_iso}, now=${nowIso}).`],
    };
  }
  if (nowMs > expiresMs) {
    return {
      valid: false,
      claimed: false,
      code: "expired",
      errors: [`WritOfExecution expired at ${writ.expires_at_iso} (now=${nowIso}).`],
    };
  }

  if (!timingSafeEqualHex(writ.kb_hash.toLowerCase(), input.expectedKbHash.toLowerCase())) {
    return {
      valid: false,
      claimed: false,
      code: "kb_hash_mismatch",
      errors: ["WritOfExecution kb_hash does not match active ComposedKnowledgeBase."],
    };
  }

  if (writ.target_agent_id !== input.callerAgentId) {
    return {
      valid: false,
      claimed: false,
      code: "agent_mismatch",
      errors: [
        `WritOfExecution bound to agent '${writ.target_agent_id}', caller is '${input.callerAgentId}'.`,
      ],
    };
  }

  if (writ.tool_name !== input.actualToolName) {
    return {
      valid: false,
      claimed: false,
      code: "tool_mismatch",
      errors: [
        `WritOfExecution bound to tool '${writ.tool_name}', actual tool is '${input.actualToolName}'.`,
      ],
    };
  }

  const actualArgsHash = computeArgsSha256(input.actualArgs);
  if (!timingSafeEqualHex(writ.args_sha256.toLowerCase(), actualArgsHash.toLowerCase())) {
    return {
      valid: false,
      claimed: false,
      code: "args_mismatch",
      errors: ["WritOfExecution args_sha256 mismatch (TOCTOU argument tampering detected)."],
    };
  }

  const claimed = input.nonceLedger.tryClaim(writ.nonce, writ.writ_id, expiresMs, nowMs);
  if (!claimed) {
    return {
      valid: false,
      claimed: false,
      code: "nonce_replay",
      errors: [`WritOfExecution nonce already claimed (replay rejected for ${writ.writ_id}).`],
    };
  }

  return {
    valid: true,
    claimed: true,
    errors,
  };
}

// === Dual-Signed ExecutionObservationReceipt -> Host-Verified TrustedDocumentPin + Fact ===

export interface CreateExecutionObservationInput {
  writ_id: string;
  decision_receipt_hash: string;
  executor_id: string;
  tool_name: string;
  args?: Record<string, unknown>;
  args_sha256?: string;
  success: boolean;
  exit_code: number | null;
  stdout?: string | Uint8Array;
  stderr?: string | Uint8Array;
  stdout_sha256?: string;
  stderr_sha256?: string;
  verification_stage: ExecutionVerificationStage;
  executed_at_iso?: string;
  prev_receipt_hash?: string | null;
}

export interface CreateExecutionObservationOptions {
  executorSigningKey: CryptoKey;
  executorKeyId?: string;
}

function buildCanonicalObservationBody(
  obs: Omit<ExecutionObservationReceipt, "obs_hash" | "signature">,
): string {
  return canonicalizeJcs(obs);
}

/**
 * Create an executor-signed `ExecutionObservationReceipt` certifying execution outcome
 * (including failures and blocked stages) via Ed25519.
 */
export async function createExecutionObservationReceipt(
  input: CreateExecutionObservationInput,
  opts: CreateExecutionObservationOptions,
): Promise<ExecutionObservationReceipt> {
  const signingKey = assertEd25519Key(opts.executorSigningKey, "signing");
  if (!input.writ_id.trim()) {
    throw new Error("ExecutionObservationReceipt requires a non-empty writ_id.");
  }
  if (!input.executor_id.trim()) {
    throw new Error("ExecutionObservationReceipt requires a non-empty executor_id.");
  }
  if (!HEX64_RE.test(input.decision_receipt_hash)) {
    throw new Error("ExecutionObservationReceipt requires a 64-hex decision_receipt_hash.");
  }

  const argsSha = input.args_sha256 ?? computeArgsSha256(input.args);
  const stdoutSha = input.stdout_sha256 ?? sha256Hex(input.stdout ?? "");
  const stderrSha = input.stderr_sha256 ?? sha256Hex(input.stderr ?? "");
  if (!HEX64_RE.test(argsSha) || !HEX64_RE.test(stdoutSha) || !HEX64_RE.test(stderrSha)) {
    throw new Error("ExecutionObservationReceipt digest fields must be valid 64-hex SHA-256 values.");
  }

  const executedIso = input.executed_at_iso ?? new Date().toISOString();
  if (parseStrictIso8601Ms(executedIso) === null) {
    throw new Error(`Invalid executed_at_iso '${executedIso}'.`);
  }

  const body: Omit<ExecutionObservationReceipt, "obs_hash" | "signature"> = {
    obs_version: "1.0.0",
    writ_id: input.writ_id,
    decision_receipt_hash: input.decision_receipt_hash.toLowerCase(),
    executor_id: input.executor_id,
    tool_name: input.tool_name,
    args_sha256: argsSha.toLowerCase(),
    success: input.success === true,
    exit_code: input.exit_code,
    stdout_sha256: stdoutSha.toLowerCase(),
    stderr_sha256: stderrSha.toLowerCase(),
    verification_stage: input.verification_stage,
    executed_at_iso: executedIso,
    prev_receipt_hash: input.prev_receipt_hash ?? null,
  };

  const obsHash = sha256Hex(buildCanonicalObservationBody(body));
  const sigHex = await webCryptoSignEd25519Hex(signingKey, obsHash);

  return {
    ...body,
    obs_hash: obsHash,
    signature: {
      alg: "Ed25519",
      ...(opts.executorKeyId ? { key_id: opts.executorKeyId } : {}),
      value_hex: sigHex,
    },
  };
}

export interface TrustedExecutorKey {
  executor_id: string;
  key_id?: string;
  publicKey: CryptoKey;
  revoked?: boolean;
}

export interface VerifyExecutionObservationOptions {
  trustedExecutors: readonly TrustedExecutorKey[];
  /** Optional ComposedKnowledgeBase whose `ontology.trusted_issuers` must authorize `executor_id`. */
  stack?: ComposedKnowledgeBase;
  requireOntologyIssuer?: boolean;
  expectedWritId?: string;
  expectedDecisionReceiptHash?: string;
  expectedPrevReceiptHash?: string | null;
  expectedToolName?: string;
  expectedArgsSha256?: string;
}

export interface PromotedExecutionEvidence {
  valid: boolean;
  trustedPin?: TrustedDocumentPin;
  fact?: StructuredFactValue;
  errors: string[];
}

/**
 * Host-side verifier for executor-signed `ExecutionObservationReceipt`s.
 * Verifies executor identity, optional `ontology.trusted_issuers` membership, canonical JCS hash,
 * and Ed25519 signature, then promotes verified execution evidence into a `TrustedDocumentPin`
 * and `StructuredFactValue` (`byte_verified` + `trusted_pinned` + `clean`) accepted by `sealed` /
 * `require_deterministic_facts` guards in `evaluateDeonticRequest()`.
 */
export async function verifyAndPromoteExecutionObservation(
  obs: ExecutionObservationReceipt,
  opts: VerifyExecutionObservationOptions,
): Promise<PromotedExecutionEvidence> {
  const errors: string[] = [];

  if (!obs || obs.obs_version !== "1.0.0" || !HEX64_RE.test(obs.obs_hash)) {
    return {
      valid: false,
      errors: ["Malformed ExecutionObservationReceipt version or obs_hash."],
    };
  }

  if (!obs.signature || obs.signature.alg !== "Ed25519") {
    return {
      valid: false,
      errors: ["ExecutionObservationReceipt must carry an Ed25519 signature."],
    };
  }

  if (opts.requireOntologyIssuer && opts.stack) {
    const trustedIssuers = opts.stack.ontology.trusted_issuers ?? {};
    if (!Object.hasOwn(trustedIssuers, obs.executor_id)) {
      return {
        valid: false,
        errors: [
          `Executor '${obs.executor_id}' is not registered in ontology.trusted_issuers.`,
        ],
      };
    }
  }

  const matchedKey = opts.trustedExecutors.find(
    (entry) =>
      entry.executor_id === obs.executor_id &&
      (entry.key_id === undefined || entry.key_id === obs.signature.key_id),
  );
  if (!matchedKey) {
    return {
      valid: false,
      errors: [`Untrusted or unknown executor '${obs.executor_id}' (key_id=${String(obs.signature.key_id ?? "none")}).`],
    };
  }
  if (matchedKey.revoked) {
    return {
      valid: false,
      errors: [`Executor key for '${obs.executor_id}' has been revoked.`],
    };
  }

  const { obs_hash, signature, ...body } = obs;
  const expectedHash = sha256Hex(buildCanonicalObservationBody(body));
  if (!timingSafeEqualHex(expectedHash.toLowerCase(), obs_hash.toLowerCase())) {
    errors.push("ExecutionObservationReceipt JCS content hash mismatch (possible tampering).");
  }

  let sigValid = false;
  try {
    const pubKey = assertEd25519Key(matchedKey.publicKey, "verification");
    sigValid = await webCryptoVerifyEd25519Hex(pubKey, obs_hash, signature.value_hex);
  } catch (err) {
    errors.push(err instanceof Error ? err.message : String(err));
  }
  if (!sigValid) {
    errors.push("ExecutionObservationReceipt Ed25519 signature verification failed.");
  }

  if (opts.expectedWritId !== undefined && obs.writ_id !== opts.expectedWritId) {
    errors.push(`Observation writ_id '${obs.writ_id}' does not match expected '${opts.expectedWritId}'.`);
  }
  if (
    opts.expectedDecisionReceiptHash !== undefined &&
    !timingSafeEqualHex(
      obs.decision_receipt_hash.toLowerCase(),
      opts.expectedDecisionReceiptHash.toLowerCase(),
    )
  ) {
    errors.push("Observation decision_receipt_hash mismatch.");
  }
  if (
    Object.hasOwn(opts, "expectedPrevReceiptHash") &&
    obs.prev_receipt_hash !== opts.expectedPrevReceiptHash
  ) {
    errors.push("Observation prev_receipt_hash chain mismatch.");
  }
  if (opts.expectedToolName !== undefined && obs.tool_name !== opts.expectedToolName) {
    errors.push(`Observation tool_name '${obs.tool_name}' does not match expected '${opts.expectedToolName}'.`);
  }
  if (
    opts.expectedArgsSha256 !== undefined &&
    !timingSafeEqualHex(obs.args_sha256.toLowerCase(), opts.expectedArgsSha256.toLowerCase())
  ) {
    errors.push("Observation args_sha256 mismatch.");
  }

  if (errors.length > 0) {
    return { valid: false, errors };
  }

  const docId = `exec:${obs.writ_id}`;
  const normalizedHash = obs.obs_hash.toLowerCase();
  const trustedPin: TrustedDocumentPin = {
    doc_id: docId,
    sha256: normalizedHash,
    label: `executor:${obs.executor_id}`,
  };

  const factValue =
    obs.success === true && obs.exit_code === 0 && obs.verification_stage === "passed";
  const fact: StructuredFactValue = {
    value: factValue,
    source: "deterministic",
    extraction: "byte_verified",
    trust: "trusted_pinned",
    taint: "clean",
    pin_sha256: normalizedHash,
    probe_id: docId,
  };

  return {
    valid: true,
    trustedPin,
    fact,
    errors: [],
  };
}
