import { describe, expect, test } from "bun:test";
import { resolve } from "node:path";
import {
  canonicalizeJcs,
  createDecisionReceipt,
  createEngine,
  inferFieldSensitivityTier,
  verifyDecisionReceipt,
  verifyReceiptChain,
  verifyRedactionCommitment,
} from "../src/core/index.js";
import type { RedactedCommitment } from "../src/core/types.js";
import { loadPackFromPath } from "../src/adapters/pack-fs.js";

const DEVSEC_PACK = resolve(import.meta.dir, "../packs/devsecops-release-gates");

describe("RFC 8785 JCS Decision Receipts & Salted/HMAC T2/T3 Redaction", () => {
  test("canonicalizeJcs produces deterministic RFC 8785 key order and handles -0", () => {
    const a = canonicalizeJcs({ z: 1, a: -0, m: { b: true, a: "hi" } });
    const b = canonicalizeJcs({ m: { a: "hi", b: true }, a: 0, z: 1 });
    expect(a).toBe(b);
    expect(a).toBe('{"a":0,"m":{"a":"hi","b":true},"z":1}');
  });

  test("auto-classifies secret-shaped args as T3_restricted and emits salted commitments without raw secrets", async () => {
    expect(inferFieldSensitivityTier("api_token")).toBe("T3_restricted");
    expect(inferFieldSensitivityTier("db_password")).toBe("T3_restricted");
    expect(inferFieldSensitivityTier("authorization")).toBe("T3_restricted");
    expect(inferFieldSensitivityTier("user_email")).toBe("T2_personal");
    expect(inferFieldSensitivityTier("CommandLine")).toBe("T0_public");

    const engine = createEngine(loadPackFromPath(DEVSEC_PACK));
    const evalRes = engine.evaluateTool("run_command", { CommandLine: "bun test" });

    const r1 = await createDecisionReceipt({
      result: evalRes,
      subject: "AgentA",
      tool: "run_command",
      args: { CommandLine: "bun test", api_token: "1234", user_email: "alice@example.org" },
      prev_receipt_hash: null,
    });

    const r2 = await createDecisionReceipt({
      result: evalRes,
      subject: "AgentA",
      tool: "run_command",
      args: { CommandLine: "bun test", api_token: "1234", user_email: "alice@example.org" },
      prev_receipt_hash: null,
    });

    // Raw secrets & PII must NEVER appear in serialized receipt
    const json1 = JSON.stringify(r1);
    expect(json1).not.toContain("1234");
    expect(json1).not.toContain("alice@example.org");
    expect(r1.redacted_args.CommandLine).toBe("bun test");

    // Identical low-entropy values under distinct random salts produce distinct commitments
    const c1 = r1.redacted_args.api_token as RedactedCommitment;
    const c2 = r2.redacted_args.api_token as RedactedCommitment;
    expect(c1.redacted).toBe(true);
    expect(c1.commitment_alg).toBe("hmac-sha256");
    expect(c1.salt_hex).toBeDefined();
    expect(c1.commitment).not.toBe(c2.commitment);

    // Verification succeeds for true value, fails for wrong value
    expect(verifyRedactionCommitment(c1, "1234")).toBe(true);
    expect(verifyRedactionCommitment(c1, "9999")).toBe(false);
  });

  test("HMAC-SHA256 redaction commitment works with operator commitmentHmacKey", async () => {
    const engine = createEngine(loadPackFromPath(DEVSEC_PACK));
    const evalRes = engine.evaluateTool("run_command", { CommandLine: "bun test" });
    const commitmentHmacKey = new TextEncoder().encode("operator-commitment-secret-32bytes");

    const r = await createDecisionReceipt(
      {
        result: evalRes,
        subject: "AgentB",
        tool: "run_command",
        args: { secret_pin: "4242" },
        prev_receipt_hash: null,
      },
      { commitmentHmacKey, commitmentKeyId: "comm-k1" },
    );

    const comm = r.redacted_args.secret_pin as RedactedCommitment;
    expect(comm.commitment_alg).toBe("hmac-sha256");
    expect(comm.key_id).toBe("comm-k1");
    expect(verifyRedactionCommitment(comm, "4242", commitmentHmacKey)).toBe(true);
    expect(verifyRedactionCommitment(comm, "0000", commitmentHmacKey)).toBe(false);
    expect(
      verifyRedactionCommitment(
        comm,
        "4242",
        new TextEncoder().encode("wrong-key-32bytes-wrong-key-32by"),
      ),
    ).toBe(false);
  });

  test("WebCrypto HMAC-SHA256 and Ed25519 signing + hash chaining detect tampering", async () => {
    const engine = createEngine(loadPackFromPath(DEVSEC_PACK));
    const res1 = engine.evaluateTool("run_command", { CommandLine: "rm -fr /" });
    const res2 = engine.evaluateTool("rollback_deployment", { target: "prod" });

    // 1. HMAC-SHA256 chain
    const hmacKey = new TextEncoder().encode("test-hmac-signing-key-at-least-32-bytes!");
    const h1 = await createDecisionReceipt(
      {
        result: res1,
        subject: "Agent",
        tool: "run_command",
        args: { CommandLine: "rm -fr /" },
        prev_receipt_hash: null,
      },
      { signingKey: hmacKey, signingAlg: "HMAC-SHA256", signingKeyId: "hmac-k1" },
    );
    const h2 = await createDecisionReceipt(
      {
        result: res2,
        subject: "Agent",
        tool: "rollback_deployment",
        args: { target: "prod" },
        prev_receipt_hash: h1.receipt_hash,
      },
      { signingKey: hmacKey, signingAlg: "HMAC-SHA256", signingKeyId: "hmac-k1" },
    );

    const chainOk = await verifyReceiptChain([h1, h2], {
      verificationKey: hmacKey,
      requireSignature: true,
    });
    expect(chainOk.valid).toBe(true);
    expect(chainOk.checked).toBe(2);

    // Tamper with verdict -> hash + signature verification must fail
    const tampered = { ...h1, verdict: "allow" as const };
    const tamperRes = await verifyDecisionReceipt(tampered, {
      verificationKey: hmacKey,
      requireSignature: true,
    });
    expect(tamperRes.valid).toBe(false);

    // Broken chain link -> verifyReceiptChain must fail
    const brokenChain = await verifyReceiptChain(
      [h1, { ...h2, prev_receipt_hash: "0".repeat(64) }],
      { verificationKey: hmacKey },
    );
    expect(brokenChain.valid).toBe(false);

    // 2. Ed25519 asymmetric signing via WebCrypto
    const keyPair = (await crypto.subtle.generateKey(
      { name: "Ed25519" } as AlgorithmIdentifier,
      true,
      ["sign", "verify"],
    )) as CryptoKeyPair;

    const edReceipt = await createDecisionReceipt(
      {
        result: res1,
        subject: "Agent",
        tool: "run_command",
        args: { CommandLine: "rm -fr /" },
        prev_receipt_hash: null,
      },
      { signingKey: keyPair.privateKey, signingAlg: "Ed25519", signingKeyId: "ed25519-k1" },
    );

    expect(edReceipt.signature?.alg).toBe("Ed25519");
    const edVerify = await verifyDecisionReceipt(edReceipt, {
      verificationKey: keyPair.publicKey,
      requireSignature: true,
    });
    expect(edVerify.valid).toBe(true);

    // OTel attributes on receipt
    expect(edReceipt.otel_attributes["deontic.verdict"]).toBe("deny");
    expect(edReceipt.otel_attributes["deontic.execution_decision"]).toBe("deny");
    expect(edReceipt.otel_attributes["deontic.receipt_hash"]).toBe(edReceipt.receipt_hash);
  });
});
