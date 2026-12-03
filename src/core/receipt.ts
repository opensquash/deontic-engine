/**
 * RFC 8785 (JCS) Canonical Decision Receipts with salted/HMAC T2/T3 redaction commitments,
 * optional WebCrypto Ed25519/HMAC-SHA256 signing and SHA-256 hash chaining, and OTel attributes.
 *
 * Security properties:
 * - Unsigned/unchained receipts are content-addressed and reproducible (NOT tamper-evident alone).
 * - Hash-chained and/or WebCrypto-signed receipts provide tamper-evident, verifiable audit trails.
 * - T2_personal and T3_restricted values (and untagged secret-shaped fields) are NEVER stored in
 *   plaintext and NEVER unkeyed-hashed directly; they emit HMAC-SHA256 commitments over a 128-bit
 *   random per-receipt salt or an operator-supplied HMAC key.
 */

import { FORBIDDEN_PATH_SEGMENTS, isValidSensitivityTier, maxSensitivityTier } from "./predicates.js";
import {
  hmacSha256Hex,
  randomSaltHex,
  sha256Hex,
  timingSafeEqualHex,
  webCryptoHmacSha256Hex,
  webCryptoSignEd25519Hex,
  webCryptoVerifyEd25519Hex,
  webCryptoVerifyHmacSha256Hex,
} from "./sha256.js";
import type {
  DecisionReceipt,
  EvaluateResult,
  RedactedCommitment,
  SensitivityTier,
} from "./types.js";

const SECRET_FIELD_NAME_RE =
  /(?:secret|password|passwd|pwd|token|api[_-]?key|access[_-]?key|auth(?:orization)?|credential|private[_-]?key|cookie|bearer|session[_-]?id|ssn|credit[_-]?card)/i;

const PERSONAL_FIELD_NAME_RE =
  /(?:email|phone|address|birth|dob|patient|mrn|health|personal|user[_-]?id|full[_-]?name)/i;

/**
 * RFC 8785 (JSON Canonicalization Scheme — JCS) deterministic serializer.
 * Sorts object keys by UTF-16 code unit order (`a < b ? -1 : a > b ? 1 : 0`)
 * and serializes primitives per ECMAScript JSON rules.
 */
export function canonicalizeJcs(value: unknown): string {
  if (value === null || value === undefined) {
    return "null";
  }
  const t = typeof value;
  if (t === "boolean") {
    return value ? "true" : "false";
  }
  if (t === "number") {
    const num = value as number;
    if (!Number.isFinite(num)) {
      throw new Error("RFC 8785 JCS forbids NaN and Infinity.");
    }
    return Object.is(num, -0) ? "0" : JSON.stringify(num);
  }
  if (t === "string") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => (item === undefined ? "null" : canonicalizeJcs(item))).join(",")}]`;
  }
  if (t === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj)
      .filter((k) => obj[k] !== undefined)
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const pairs = keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJcs(obj[k])}`);
    return `{${pairs.join(",")}}`;
  }
  return JSON.stringify(String(value));
}

export function inferFieldSensitivityTier(
  fieldName: string,
  explicitTier?: SensitivityTier,
  fieldTiers?: Readonly<Record<string, SensitivityTier>>,
): SensitivityTier {
  const candidates: SensitivityTier[] = [];
  if (explicitTier && isValidSensitivityTier(explicitTier)) {
    candidates.push(explicitTier);
  }
  if (fieldTiers && Object.hasOwn(fieldTiers, fieldName)) {
    const ft = fieldTiers[fieldName];
    if (ft && isValidSensitivityTier(ft)) {
      candidates.push(ft);
    }
  }
  if (SECRET_FIELD_NAME_RE.test(fieldName)) {
    candidates.push("T3_restricted");
  } else if (PERSONAL_FIELD_NAME_RE.test(fieldName)) {
    candidates.push("T2_personal");
  }
  return candidates.length > 0 ? maxSensitivityTier(candidates) : "T0_public";
}

export interface RedactArgsOptions {
  sensitivityTier?: SensitivityTier;
  fieldTiers?: Readonly<Record<string, SensitivityTier>>;
  hmacKey?: Uint8Array | string;
  keyId?: string;
  saltHex?: string;
}

export function createRedactionCommitment(
  value: unknown,
  tier: "T2_personal" | "T3_restricted",
  opts?: { hmacKey?: Uint8Array | string; keyId?: string; saltHex?: string },
): RedactedCommitment {
  const canonicalVal = canonicalizeJcs(value);
  if (opts?.hmacKey !== undefined) {
    const commitment = hmacSha256Hex(opts.hmacKey, canonicalVal);
    return {
      redacted: true,
      sensitivity_tier: tier,
      commitment_alg: "hmac-sha256",
      ...(opts.keyId ? { key_id: opts.keyId } : {}),
      commitment,
    };
  }
  const saltHex = opts?.saltHex ?? randomSaltHex(16);
  const commitment = hmacSha256Hex(saltHex, canonicalVal);
  return {
    redacted: true,
    sensitivity_tier: tier,
    commitment_alg: "hmac-sha256",
    salt_hex: saltHex,
    commitment,
  };
}

export function verifyRedactionCommitment(
  entry: RedactedCommitment,
  candidateValue: unknown,
  hmacKey?: Uint8Array | string,
): boolean {
  if (!entry || entry.redacted !== true || entry.commitment_alg !== "hmac-sha256") {
    return false;
  }
  const canonicalVal = canonicalizeJcs(candidateValue);
  const key = hmacKey ?? entry.salt_hex;
  if (key === undefined) {
    return false;
  }
  const expected = hmacSha256Hex(key, canonicalVal);
  return timingSafeEqualHex(expected.toLowerCase(), entry.commitment.toLowerCase());
}

export function redactSensitiveArgs(
  args: Record<string, unknown> | undefined,
  opts?: RedactArgsOptions,
): { redacted: Record<string, unknown>; maxTier: SensitivityTier } {
  const out: Record<string, unknown> = {};
  let maxTier: SensitivityTier = opts?.sensitivityTier ?? "T0_public";
  if (!args || typeof args !== "object" || Array.isArray(args)) {
    return { redacted: out, maxTier };
  }

  const walk = (
    src: Record<string, unknown>,
    parentPath: string,
    inheritedTier: SensitivityTier,
  ): Record<string, unknown> => {
    const target: Record<string, unknown> = {};
    for (const key of Object.keys(src).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))) {
      if (FORBIDDEN_PATH_SEGMENTS.has(key)) continue;
      const fullPath = parentPath ? `${parentPath}.${key}` : key;
      const val = src[key];
      const fieldTier = inferFieldSensitivityTier(
        fullPath,
        inferFieldSensitivityTier(key, inheritedTier, opts?.fieldTiers),
        opts?.fieldTiers,
      );
      maxTier = maxSensitivityTier([maxTier, fieldTier]);

      if (fieldTier === "T2_personal" || fieldTier === "T3_restricted") {
        target[key] = createRedactionCommitment(val, fieldTier, {
          hmacKey: opts?.hmacKey,
          keyId: opts?.keyId,
          saltHex: opts?.saltHex ? `${opts.saltHex}:${fullPath}` : undefined,
        });
      } else if (val !== null && typeof val === "object" && !Array.isArray(val)) {
        target[key] = walk(val as Record<string, unknown>, fullPath, fieldTier);
      } else {
        target[key] = val;
      }
    }
    return target;
  };

  return {
    redacted: walk(args, "", maxTier),
    maxTier,
  };
}

export interface CreateReceiptInput {
  result: EvaluateResult;
  subject?: string;
  action?: string;
  resource?: string;
  tool?: string;
  args?: Record<string, unknown>;
  timestamp_iso?: string;
  sensitivity_tier?: SensitivityTier;
  field_tiers?: Readonly<Record<string, SensitivityTier>>;
  ctd_state?: {
    armed?: string[];
    discharged?: string[];
  };
  prev_receipt_hash?: string | null;
}

export interface CreateReceiptOptions {
  /** Key used to commit T2/T3 redacted fields (defaults to random 128-bit per-field salt). */
  commitmentHmacKey?: Uint8Array | string;
  commitmentKeyId?: string;
  /** Optional WebCrypto signing key (HMAC-SHA256 or Ed25519) or raw HMAC secret for tamper-evidence. */
  signingKey?: CryptoKey | Uint8Array | string;
  signingAlg?: "HMAC-SHA256" | "Ed25519";
  signingKeyId?: string;
}

function buildCanonicalReceiptBody(receipt: Omit<DecisionReceipt, "receipt_hash" | "signature" | "integrity_mode" | "otel_attributes">): string {
  return canonicalizeJcs(receipt);
}

/**
 * Create an RFC 8785 JCS content-addressed Decision Receipt, optionally hash-chained and WebCrypto-signed.
 */
export async function createDecisionReceipt(
  input: CreateReceiptInput,
  opts?: CreateReceiptOptions,
): Promise<DecisionReceipt> {
  const res = input.result;
  const timestampIso = input.timestamp_iso ?? new Date().toISOString();
  const baseTier = input.sensitivity_tier ?? "T0_public";
  const { redacted, maxTier } = redactSensitiveArgs(input.args, {
    sensitivityTier: baseTier,
    fieldTiers: input.field_tiers,
    hmacKey: opts?.commitmentHmacKey,
    keyId: opts?.commitmentKeyId,
  });

  const armed = [...new Set(input.ctd_state?.armed ?? res.active_ctd_duties ?? [])].sort();
  const discharged = [...new Set(input.ctd_state?.discharged ?? [])].sort();
  const pendingCount = armed.filter((id) => !discharged.includes(id)).length;
  const prevHash = input.prev_receipt_hash ?? null;

  const coreBody = {
    receipt_version: "1.0.0" as const,
    kb_hash: res.kb_hash,
    timestamp_iso: timestampIso,
    subject: input.subject ?? res.evaluation_meta?.subject ?? "Agent",
    ...(input.action ?? res.evaluation_meta?.action
      ? { action: input.action ?? res.evaluation_meta?.action }
      : {}),
    ...(input.resource ?? res.evaluation_meta?.resource
      ? { resource: input.resource ?? res.evaluation_meta?.resource }
      : {}),
    ...(input.tool ? { tool: input.tool } : {}),
    verdict: res.verdict,
    execution_decision: res.execution_decision,
    matched_rule_ids: [...(res.matched_rule_ids ?? [])].sort(),
    blocking_atom_ids: [...(res.blocking_atom_ids ?? [])].sort(),
    issued_obligations: [...(res.issued_obligations ?? [])].sort(),
    active_ctd_duties: [...(res.active_ctd_duties ?? [])].sort(),
    ctd_state: {
      armed,
      discharged,
      pending_count: pendingCount,
    },
    sensitivity_tier: maxTier,
    shadow: res.shadow === true,
    redacted_args: redacted,
    prev_receipt_hash: prevHash,
  };

  const canonical = buildCanonicalReceiptBody(coreBody);
  const receiptHash = sha256Hex(canonical);

  let integrityMode: DecisionReceipt["integrity_mode"] =
    prevHash !== null ? "chained" : "content_addressed";
  let signature: DecisionReceipt["signature"];

  if (opts?.signingKey !== undefined) {
    const alg =
      opts.signingAlg ??
      (typeof CryptoKey !== "undefined" &&
      opts.signingKey instanceof CryptoKey &&
      opts.signingKey.algorithm.name === "Ed25519"
        ? "Ed25519"
        : "HMAC-SHA256");

    if (alg === "Ed25519") {
      if (typeof CryptoKey === "undefined" || !(opts.signingKey instanceof CryptoKey)) {
        throw new Error("Ed25519 receipt signing requires a WebCrypto CryptoKey.");
      }
      const sigHex = await webCryptoSignEd25519Hex(opts.signingKey, receiptHash);
      signature = {
        alg: "Ed25519",
        ...(opts.signingKeyId ? { key_id: opts.signingKeyId } : {}),
        value_hex: sigHex,
      };
      integrityMode = "signed_ed25519";
    } else {
      const sigHex = await webCryptoHmacSha256Hex(opts.signingKey, receiptHash);
      signature = {
        alg: "HMAC-SHA256",
        ...(opts.signingKeyId ? { key_id: opts.signingKeyId } : {}),
        value_hex: sigHex,
      };
      integrityMode = "signed_hmac";
    }
  }

  const otelAttributes: Record<string, string | number | boolean> = {
    "deontic.receipt_version": "1.0.0",
    "deontic.kb_hash": res.kb_hash,
    "deontic.receipt_hash": receiptHash,
    "deontic.verdict": res.verdict,
    "deontic.execution_decision": res.execution_decision,
    "deontic.sensitivity_tier": maxTier,
    "deontic.shadow": res.shadow === true,
    "deontic.sealed_blocked": res.sealed_blocked === true,
    "deontic.ctd_pending_count": pendingCount,
    "deontic.integrity_mode": integrityMode,
  };

  return {
    ...coreBody,
    receipt_hash: receiptHash,
    integrity_mode: integrityMode,
    ...(signature ? { signature } : {}),
    otel_attributes: otelAttributes,
  };
}

export interface VerifyReceiptOptions {
  expectedPrevHash?: string | null;
  verificationKey?: CryptoKey | Uint8Array | string;
  requireSignature?: boolean;
}

export interface ReceiptVerificationResult {
  valid: boolean;
  hash_valid: boolean;
  chain_valid: boolean;
  signature_valid: boolean | null;
  errors: string[];
}

export async function verifyDecisionReceipt(
  receipt: DecisionReceipt,
  opts?: VerifyReceiptOptions,
): Promise<ReceiptVerificationResult> {
  const errors: string[] = [];
  const {
    receipt_hash,
    signature,
    integrity_mode: _mode,
    otel_attributes: _otel,
    ...coreBody
  } = receipt;

  const expectedHash = sha256Hex(buildCanonicalReceiptBody(coreBody));
  const hashValid =
    typeof receipt_hash === "string" &&
    timingSafeEqualHex(expectedHash.toLowerCase(), receipt_hash.toLowerCase());
  if (!hashValid) {
    errors.push("Receipt JCS content hash mismatch (receipt payload was tampered or corrupted).");
  }

  let chainValid = true;
  if (opts && Object.hasOwn(opts, "expectedPrevHash")) {
    if (receipt.prev_receipt_hash !== opts.expectedPrevHash) {
      chainValid = false;
      errors.push(
        `Receipt hash chain broken: expected prev_receipt_hash '${String(opts.expectedPrevHash)}', found '${String(receipt.prev_receipt_hash)}'.`,
      );
    }
  }

  let signatureValid: boolean | null = null;
  if (signature !== undefined) {
    if (!opts?.verificationKey) {
      signatureValid = false;
      errors.push("Receipt is signed, but no verificationKey was provided.");
    } else if (signature.alg === "Ed25519") {
      if (typeof CryptoKey === "undefined" || !(opts.verificationKey instanceof CryptoKey)) {
        signatureValid = false;
        errors.push("Ed25519 signature verification requires a WebCrypto public CryptoKey.");
      } else {
        signatureValid = await webCryptoVerifyEd25519Hex(
          opts.verificationKey,
          receipt_hash,
          signature.value_hex,
        );
        if (!signatureValid) {
          errors.push("Ed25519 receipt signature verification failed.");
        }
      }
    } else if (signature.alg === "HMAC-SHA256") {
      signatureValid = await webCryptoVerifyHmacSha256Hex(
        opts.verificationKey,
        receipt_hash,
        signature.value_hex,
      );
      if (!signatureValid) {
        errors.push("HMAC-SHA256 receipt signature verification failed.");
      }
    } else {
      signatureValid = false;
      errors.push(`Unsupported receipt signature algorithm '${String(signature.alg)}'.`);
    }
  } else if (opts?.requireSignature) {
    signatureValid = false;
    errors.push("Unsigned receipt rejected because requireSignature is true.");
  }

  return {
    valid: hashValid && chainValid && signatureValid !== false && errors.length === 0,
    hash_valid: hashValid,
    chain_valid: chainValid,
    signature_valid: signatureValid,
    errors,
  };
}

export async function verifyReceiptChain(
  receipts: readonly DecisionReceipt[],
  opts?: Omit<VerifyReceiptOptions, "expectedPrevHash">,
): Promise<{ valid: boolean; checked: number; errors: string[] }> {
  const errors: string[] = [];
  let expectedPrev: string | null = null;

  for (let i = 0; i < receipts.length; i++) {
    const r = receipts[i]!;
    const check = await verifyDecisionReceipt(r, {
      ...opts,
      expectedPrevHash: expectedPrev,
    });
    if (!check.valid) {
      for (const err of check.errors) {
        errors.push(`receipt[${i}]: ${err}`);
      }
    }
    expectedPrev = r.receipt_hash;
  }

  return {
    valid: errors.length === 0,
    checked: receipts.length,
    errors,
  };
}
