/**
 * Pre-Parse Ed25519 Policy Pack Verification (`yaml-sigil-rs` pattern),
 * Monotonic Anti-Regression Rollover Check (`APF` `FileCounterStore` contract),
 * and Last-Known-Good `PolicyHolder` (`APF` `EvaluatorSender` pattern).
 *
 * Pure core module: zero node:* / fs / process / Buffer / Bun / Deno APIs.
 *
 * Security invariants:
 * - Raw policy bytes (`Uint8Array`) are hashed and verified against a detached Ed25519
 *   `PackSignatureEnvelope` strictly BEFORE `parseStrictYaml()` or `JSON.parse()` interprets them.
 * - Unknown or revoked `key_id`s, expired or future `not_before`/`expires_at` windows,
 *   rollback revisions (`rev < high_water_mark`), and same-revision hash substitutions
 *   (`rev === high_water_mark && payload_sha256 !== accepted_digest`) all fail closed.
 * - `PolicyHolder` fails closed on cold start and retains the last-known-good
 *   `ComposedKnowledgeBase` on hot-reload failure while emitting an `operator_critical` event.
 */

import { composePacks } from "./composer.js";
import { verifyStackInvariants } from "./invariant.js";
import { parseStrictIso8601Ms } from "./predicates.js";
import { canonicalizeJcs } from "./receipt.js";
import {
  sha256Hex,
  timingSafeEqualHex,
  webCryptoSignEd25519Hex,
  webCryptoVerifyEd25519Hex,
} from "./sha256.js";
import type {
  ComposedKnowledgeBase,
  LoadedPack,
  PackSignatureEnvelope,
  PolicyCounterState,
  TrustedPackKey,
} from "./types.js";

const HEX64_RE = /^[0-9a-f]{64}$/i;

export type PackPayloadInput =
  | { kind: "single"; rawBytes: Uint8Array }
  | { kind: "members"; members: Readonly<Record<string, Uint8Array>> };

export function computePackPayloadDigest(payload: PackPayloadInput): {
  payload_sha256: string;
  members?: Record<string, string>;
} {
  if (payload.kind === "single") {
    return { payload_sha256: sha256Hex(payload.rawBytes) };
  }
  const memberDigests: Record<string, string> = {};
  for (const relPath of Object.keys(payload.members).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))) {
    memberDigests[relPath] = sha256Hex(payload.members[relPath]!);
  }
  return {
    payload_sha256: sha256Hex(canonicalizeJcs(memberDigests)),
    members: memberDigests,
  };
}

function buildCanonicalEnvelopeBody(
  env: Omit<PackSignatureEnvelope, "envelope_hash" | "sig_hex">,
): string {
  return canonicalizeJcs(env);
}

function assertEd25519CryptoKey(key: unknown, label: string): CryptoKey {
  if (typeof CryptoKey === "undefined" || !(key instanceof CryptoKey)) {
    throw new Error(`${label} requires a WebCrypto Ed25519 CryptoKey.`);
  }
  if (key.algorithm.name !== "Ed25519") {
    throw new Error(`${label} expected Ed25519 CryptoKey, received '${key.algorithm.name}'.`);
  }
  return key;
}

export interface SignPackPayloadInput {
  pack_id: string;
  key_id: string;
  policy_revision: number;
  not_before_iso: string;
  expires_at_iso: string;
  payload: PackPayloadInput;
}

/**
 * Create a detached Ed25519 `PackSignatureEnvelope` over raw policy bytes (single YAML file)
 * or raw multi-file pack members.
 */
export async function signPackPayloadBytes(
  input: SignPackPayloadInput,
  signingKey: CryptoKey,
): Promise<PackSignatureEnvelope> {
  const priv = assertEd25519CryptoKey(signingKey, "Pack signing");
  if (!input.pack_id.trim()) {
    throw new Error("Pack signature requires a non-empty pack_id.");
  }
  if (!input.key_id.trim()) {
    throw new Error("Pack signature requires a non-empty key_id.");
  }
  if (!Number.isSafeInteger(input.policy_revision) || input.policy_revision < 1) {
    throw new Error("Pack policy_revision must be a positive safe integer >= 1.");
  }

  const notBeforeMs = parseStrictIso8601Ms(input.not_before_iso);
  const expiresMs = parseStrictIso8601Ms(input.expires_at_iso);
  if (notBeforeMs === null || expiresMs === null || expiresMs <= notBeforeMs) {
    throw new Error("Pack signature requires valid ISO-8601 not_before_iso < expires_at_iso.");
  }

  const { payload_sha256, members } = computePackPayloadDigest(input.payload);
  const body: Omit<PackSignatureEnvelope, "envelope_hash" | "sig_hex"> = {
    schema_version: "1.0.0",
    pack_id: input.pack_id,
    key_id: input.key_id,
    alg: "Ed25519",
    policy_revision: input.policy_revision,
    not_before_iso: input.not_before_iso,
    expires_at_iso: input.expires_at_iso,
    payload_sha256,
    ...(members ? { members } : {}),
  };

  const envelopeHash = sha256Hex(buildCanonicalEnvelopeBody(body));
  const sigHex = await webCryptoSignEd25519Hex(priv, envelopeHash);

  return {
    ...body,
    envelope_hash: envelopeHash,
    sig_hex: sigHex,
  };
}

export type PackVerifyErrorCode =
  | "INVALID_ENVELOPE"
  | "UNKNOWN_KEY_ID"
  | "REVOKED_KEY"
  | "INVALID_SIGNATURE"
  | "NOT_YET_VALID"
  | "EXPIRED"
  | "PAYLOAD_DIGEST_MISMATCH"
  | "MEMBER_SET_MISMATCH"
  | "POLICY_ROLLBACK_REJECTED"
  | "SAME_REVISION_HASH_SUBSTITUTION";

export interface VerifyPackBytesOptions {
  trustedKeys: readonly TrustedPackKey[];
  nowIso?: string;
  currentCounter?: PolicyCounterState | null;
  expectedPackId?: string;
}

export interface VerifyPackBytesResult {
  valid: boolean;
  code?: PackVerifyErrorCode;
  payload_sha256?: string;
  policy_revision?: number;
  nextCounter?: PolicyCounterState;
  idempotentSameRevision?: boolean;
  errors: string[];
}

/**
 * Pure monotonic anti-regression check (`APF` `FileCounterStore` semantics).
 */
export function checkPolicyCounterRollover(
  incoming: PolicyCounterState,
  current: PolicyCounterState | null | undefined,
): {
  allowed: boolean;
  code?: "POLICY_ROLLBACK_REJECTED" | "SAME_REVISION_HASH_SUBSTITUTION";
  idempotentSameRevision: boolean;
  error?: string;
} {
  if (!current) {
    return { allowed: true, idempotentSameRevision: false };
  }
  if (incoming.revision < current.revision) {
    return {
      allowed: false,
      code: "POLICY_ROLLBACK_REJECTED",
      idempotentSameRevision: false,
      error: `Policy rollback rejected: incoming revision ${incoming.revision} < accepted high-water mark ${current.revision}.`,
    };
  }
  if (incoming.revision === current.revision) {
    if (!timingSafeEqualHex(incoming.payload_sha256.toLowerCase(), current.payload_sha256.toLowerCase())) {
      return {
        allowed: false,
        code: "SAME_REVISION_HASH_SUBSTITUTION",
        idempotentSameRevision: false,
        error: `Same-revision hash substitution rejected at revision ${incoming.revision}.`,
      };
    }
    return { allowed: true, idempotentSameRevision: true };
  }
  return { allowed: true, idempotentSameRevision: false };
}

/**
 * Cryptographically verify raw pack bytes against a detached Ed25519 `PackSignatureEnvelope`
 * strictly BEFORE any YAML or JSON parser touches the policy payload.
 */
export async function verifyPackBytesBeforeParse(
  payload: PackPayloadInput,
  envelope: PackSignatureEnvelope,
  opts: VerifyPackBytesOptions,
): Promise<VerifyPackBytesResult> {
  if (
    !envelope ||
    envelope.schema_version !== "1.0.0" ||
    envelope.alg !== "Ed25519" ||
    typeof envelope.key_id !== "string" ||
    !envelope.key_id.trim() ||
    typeof envelope.pack_id !== "string" ||
    !envelope.pack_id.trim() ||
    !Number.isSafeInteger(envelope.policy_revision) ||
    envelope.policy_revision < 1 ||
    !HEX64_RE.test(envelope.payload_sha256) ||
    !HEX64_RE.test(envelope.envelope_hash)
  ) {
    return {
      valid: false,
      code: "INVALID_ENVELOPE",
      errors: ["Malformed PackSignatureEnvelope metadata, revision, or digest fields."],
    };
  }

  if (opts.expectedPackId && envelope.pack_id !== opts.expectedPackId) {
    return {
      valid: false,
      code: "INVALID_ENVELOPE",
      errors: [`Envelope pack_id '${envelope.pack_id}' does not match expected '${opts.expectedPackId}'.`],
    };
  }

  const keyEntry = opts.trustedKeys.find((k) => k.key_id === envelope.key_id);
  if (!keyEntry) {
    return {
      valid: false,
      code: "UNKNOWN_KEY_ID",
      errors: [`Unknown pack signing key_id '${envelope.key_id}'.`],
    };
  }
  if (keyEntry.revoked) {
    return {
      valid: false,
      code: "REVOKED_KEY",
      errors: [`Pack signing key_id '${envelope.key_id}' is revoked.`],
    };
  }

  const { envelope_hash, sig_hex, ...body } = envelope;
  const expectedEnvelopeHash = sha256Hex(buildCanonicalEnvelopeBody(body));
  if (!timingSafeEqualHex(expectedEnvelopeHash.toLowerCase(), envelope_hash.toLowerCase())) {
    return {
      valid: false,
      code: "INVALID_SIGNATURE",
      errors: ["PackSignatureEnvelope canonical hash mismatch (envelope tampered)."],
    };
  }

  let sigValid = false;
  try {
    const pub = assertEd25519CryptoKey(keyEntry.publicKey, "Pack verification");
    sigValid = await webCryptoVerifyEd25519Hex(pub, envelope_hash, sig_hex);
  } catch (err) {
    return {
      valid: false,
      code: "INVALID_SIGNATURE",
      errors: [err instanceof Error ? err.message : String(err)],
    };
  }
  if (!sigValid) {
    return {
      valid: false,
      code: "INVALID_SIGNATURE",
      errors: ["PackSignatureEnvelope Ed25519 signature verification failed."],
    };
  }

  const nowIso = opts.nowIso ?? new Date().toISOString();
  const nowMs = parseStrictIso8601Ms(nowIso);
  const notBeforeMs = parseStrictIso8601Ms(envelope.not_before_iso);
  const expiresMs = parseStrictIso8601Ms(envelope.expires_at_iso);
  if (nowMs === null || notBeforeMs === null || expiresMs === null || expiresMs <= notBeforeMs) {
    return {
      valid: false,
      code: "INVALID_ENVELOPE",
      errors: ["Invalid or inverted pack signature validity window timestamps."],
    };
  }
  if (nowMs < notBeforeMs) {
    return {
      valid: false,
      code: "NOT_YET_VALID",
      errors: [`Pack signature is not valid until ${envelope.not_before_iso} (now=${nowIso}).`],
    };
  }
  if (nowMs > expiresMs) {
    return {
      valid: false,
      code: "EXPIRED",
      errors: [`Pack signature expired at ${envelope.expires_at_iso} (now=${nowIso}).`],
    };
  }

  // Verify raw payload bytes (and exact member set for multi-file packs)
  const computed = computePackPayloadDigest(payload);
  if (payload.kind === "members") {
    if (!envelope.members || typeof envelope.members !== "object" || Array.isArray(envelope.members)) {
      return {
        valid: false,
        code: "MEMBER_SET_MISMATCH",
        errors: ["Multi-file pack verification requires envelope.members manifest."],
      };
    }
    const envKeys = Object.keys(envelope.members).sort();
    const actualKeys = Object.keys(computed.members ?? {}).sort();
    if (envKeys.length !== actualKeys.length || envKeys.some((k, i) => k !== actualKeys[i])) {
      return {
        valid: false,
        code: "MEMBER_SET_MISMATCH",
        errors: ["Multi-file pack member set does not match signed envelope.members."],
      };
    }
    for (const k of envKeys) {
      const expectedDigest = envelope.members[k] ?? "";
      const actualDigest = computed.members?.[k] ?? "";
      if (!timingSafeEqualHex(expectedDigest.toLowerCase(), actualDigest.toLowerCase())) {
        return {
          valid: false,
          code: "PAYLOAD_DIGEST_MISMATCH",
          errors: [`Raw byte SHA-256 mismatch for pack member '${k}'.`],
        };
      }
    }
  } else if (envelope.members !== undefined) {
    return {
      valid: false,
      code: "MEMBER_SET_MISMATCH",
      errors: ["Single-file payload supplied against a multi-file member signature envelope."],
    };
  }

  if (!timingSafeEqualHex(computed.payload_sha256.toLowerCase(), envelope.payload_sha256.toLowerCase())) {
    return {
      valid: false,
      code: "PAYLOAD_DIGEST_MISMATCH",
      errors: ["Raw policy payload SHA-256 does not match signed envelope payload_sha256."],
    };
  }

  const incomingCounter: PolicyCounterState = {
    revision: envelope.policy_revision,
    payload_sha256: computed.payload_sha256.toLowerCase(),
  };
  const rollover = checkPolicyCounterRollover(incomingCounter, opts.currentCounter);
  if (!rollover.allowed) {
    return {
      valid: false,
      code: rollover.code,
      errors: [rollover.error ?? "Policy anti-regression check failed."],
    };
  }

  return {
    valid: true,
    payload_sha256: computed.payload_sha256.toLowerCase(),
    policy_revision: envelope.policy_revision,
    nextCounter: incomingCounter,
    idempotentSameRevision: rollover.idempotentSameRevision,
    errors: [],
  };
}

// === Last-Known-Good PolicyHolder (APF EvaluatorSender Pattern) ===

export interface ActivePolicySnapshot {
  packs: LoadedPack[];
  stack: ComposedKnowledgeBase;
  revision?: number;
  loaded_at_iso: string;
}

export interface PolicyReloadFailureEvent {
  severity: "operator_critical";
  cold_start: boolean;
  retained_kb_hash: string | null;
  error: string;
  timestamp_iso: string;
}

export interface PolicyReloadResult {
  ok: boolean;
  retained: boolean;
  active_kb_hash: string;
  revision?: number;
  error?: string;
}

export interface PolicyHolderOptions {
  onReloadFailure?: (event: PolicyReloadFailureEvent) => void;
}

/**
 * Runtime policy holder that swaps the active `ComposedKnowledgeBase` strictly when
 * loading, composition, and `INV-01..06` invariants all pass.
 * - Cold start failure fails closed (throws).
 * - Hot reload failure retains the last-known-good `ComposedKnowledgeBase` and emits
 *   an `operator_critical` event.
 */
export class PolicyHolder {
  private active: ActivePolicySnapshot | null = null;
  private readonly onReloadFailure?: (event: PolicyReloadFailureEvent) => void;

  constructor(opts?: PolicyHolderOptions) {
    this.onReloadFailure = opts?.onReloadFailure;
  }

  get current(): ActivePolicySnapshot | null {
    return this.active;
  }

  getActiveStack(): ComposedKnowledgeBase {
    if (!this.active) {
      throw new Error("PolicyHolder has no loaded ComposedKnowledgeBase (cold start not completed).");
    }
    return this.active.stack;
  }

  async reload(
    loader: () =>
      | Promise<{ packs: LoadedPack[]; stack?: ComposedKnowledgeBase; revision?: number }>
      | { packs: LoadedPack[]; stack?: ComposedKnowledgeBase; revision?: number },
  ): Promise<PolicyReloadResult> {
    try {
      const loaded = await loader();
      const stack = loaded.stack ?? composePacks([...loaded.packs]);
      const inv = verifyStackInvariants(stack);
      if (!inv.passed) {
        const failedIds = inv.checks.filter((c) => !c.passed).map((c) => c.id);
        throw new Error(`Policy invariant verification failed: ${failedIds.join(", ")}`);
      }
      this.active = {
        packs: [...loaded.packs],
        stack,
        revision: loaded.revision,
        loaded_at_iso: new Date().toISOString(),
      };
      return {
        ok: true,
        retained: false,
        active_kb_hash: stack.kb_hash,
        revision: loaded.revision,
      };
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      const coldStart = this.active === null;
      this.onReloadFailure?.({
        severity: "operator_critical",
        cold_start: coldStart,
        retained_kb_hash: this.active?.stack.kb_hash ?? null,
        error: message,
        timestamp_iso: new Date().toISOString(),
      });
      if (coldStart) {
        throw new Error(`Cold-start policy load failed closed: ${message}`);
      }
      return {
        ok: false,
        retained: true,
        active_kb_hash: this.active!.stack.kb_hash,
        revision: this.active!.revision,
        error: message,
      };
    }
  }
}
