import { afterAll, describe, expect, test } from "bun:test";
import { mkdtempSync, readdirSync, readFileSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { claimStepWrit, recordStepWrit } from "../src/adapters/hooks.js";
import {
  FileCounterStore,
  initPack,
  loadSignedPackFromPath,
  PackLoadError,
  signPackPathOnDisk,
} from "../src/adapters/pack-fs.js";
import {
  CANONICAL_31_BLOCKED_ENVS,
  compileYamlPack,
  composePacks,
  computeArgsSha256,
  computeToolContextHash,
  createDecisionReceipt,
  createEngine,
  createExecutionObservationReceipt,
  createExecutionWrit,
  evaluateDeonticRequest,
  InMemoryWritNonceLedger,
  MAX_CGROUPS_PIDS,
  PolicyHolder,
  projectToFoundrySecurityPolicy,
  REQUIRED_DENIED_SYSCALLS,
  validateFoundrySecurityPolicy,
  verifyAndClaimExecutionWrit,
  verifyAndPromoteExecutionObservation,
  WRIT_TTL_SECONDS_BY_TIER,
  type EvaluateResult,
  type LoadedPack,
  type PolicyReloadFailureEvent,
} from "../src/core/index.js";

const tempRoots: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), `deontic-w2c-${prefix}-`));
  tempRoots.push(dir);
  return dir;
}

afterAll(() => {
  for (const dir of tempRoots) {
    rmSync(dir, { recursive: true, force: true });
  }
});

async function generateEd25519Pair(): Promise<{ privateKey: CryptoKey; publicKey: CryptoKey }> {
  const kp = (await globalThis.crypto.subtle.generateKey(
    { name: "Ed25519" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  return { privateKey: kp.privateKey, publicKey: kp.publicKey };
}

function makeSimpleYamlPack(packId: string, version: string, extraRule = ""): string {
  return [
    `pack: ${packId}`,
    `version: ${version}`,
    "namespace: ops",
    "rules:",
    "  - { id: ops:P-WORK, modality: PERMITTED, action: ops:RunTool, resource: ops:Workspace, unconditional: true, justification: Base workspace permit for test. }",
    extraRule,
  ]
    .filter((line) => line.length > 0)
    .join("\n") + "\n";
}

function makeCertifiedDeployPack(executorId: string): LoadedPack {
  const catalog = {
    schema_version: "1.0.0",
    catalog_id: "certified-deploy-cat",
    title: "Certified Deploy Catalog",
    provenance_mode: "operational_rule" as const,
    provenance_authority: {
      document_name: "deploy-policy",
      version_status: "operational_rule" as const,
    },
    atoms: [
      {
        id: "prod:P-DEPLOY-CERTIFIED",
        source_doc: "deploy-policy",
        version_status: "operational_rule" as const,
        modality: "PERMITTED" as const,
        operator: "P" as const,
        actor: "Agent",
        target_action_class: "prod:DeployProd",
        target_resource_class: "prod:ProdCluster",
        trigger_condition: "tests_passed_verified == true",
        required_state: "Executor-certified tests must pass before production deployment.",
        require_deterministic_facts: true,
        sealed: true,
        required_facts: ["tests_passed_verified"],
      },
    ],
  };

  return {
    manifest: {
      schema_version: "1.0.0",
      pack_id: "certified-deploy-test",
      version: "1.0.0",
      title: "Certified Deploy Gate",
      description: "Test pack requiring executor-certified test results.",
      provenance_mode: "operational_rule",
      version_status: "operational_rule",
      ontology: "ontology.json",
      atoms: ["atoms.json"],
    },
    ontology: {
      schema_version: "1.0.0",
      ontology_id: "certified-deploy-ont",
      title: "Certified Deploy Ontology",
      namespace_prefix: "prod",
      namespace_iri: "https://example.invalid/prod#",
      classes: {
        Agent: {},
        "prod:DeployProd": {},
        "prod:ProdCluster": {},
      },
      trusted_issuers: {
        [executorId]: { did: `did:key:${executorId}`, roles: ["TrustedExecutor"] },
      },
    },
    catalog,
    catalogs: [catalog],
  };
}

describe("Upgrade 1: Single-Use Nonced WritOfExecution (Nomos Pattern)", () => {
  test("mints Ed25519 Writ for allow and approved ask, enforces tier TTL ceilings, rejects deny/unapproved ask, and blocks replay + TOCTOU", async () => {
    const { privateKey, publicKey } = await generateEd25519Pair();
    const pack = compileYamlPack(makeSimpleYamlPack("writ-test", "1.0.0"));
    const engine = createEngine(pack);
    const evalRes = engine.evaluate({
      subject: "Agent",
      action: "ops:RunTool",
      resource: "ops:Workspace",
    });
    expect(evalRes.execution_decision).toBe("allow");

    const receipt = await createDecisionReceipt({
      result: evalRes,
      tool: "run_build",
      args: { target: "dist", flags: ["--release"] },
    });

    // Rejects deny and unapproved ask fail-closed
    const denyResult: EvaluateResult = { ...evalRes, execution_decision: "deny", verdict: "deny" };
    await expect(
      createExecutionWrit(
        {
          result: denyResult,
          tool_name: "run_build",
          args: { target: "dist" },
          target_agent_id: "conv-1",
          decision_receipt_hash: receipt.receipt_hash,
        },
        { signingKey: privateKey },
      ),
    ).rejects.toThrow(/Cannot mint WritOfExecution/);

    const askResult: EvaluateResult = { ...evalRes, execution_decision: "force_ask", verdict: "force_ask" };
    await expect(
      createExecutionWrit(
        {
          result: askResult,
          tool_name: "run_build",
          target_agent_id: "conv-1",
          decision_receipt_hash: receipt.receipt_hash,
        },
        { signingKey: privateKey },
      ),
    ).rejects.toThrow(/Cannot mint WritOfExecution/);

    // Succeeds for force_ask when operatorApproved: true, respecting T3 30s ceiling
    const approvedWrit = await createExecutionWrit(
      {
        result: askResult,
        tool_name: "run_build",
        target_agent_id: "conv-1",
        decision_receipt_hash: receipt.receipt_hash,
        sensitivity_tier: "T3_restricted",
        issued_at_iso: "2026-12-04T12:00:00.000Z",
      },
      { signingKey: privateKey, operatorApproved: true, signingKeyId: "k-ops-1" },
    );
    expect(approvedWrit.expires_at_iso).toBe("2026-12-04T12:00:30.000Z");
    expect(WRIT_TTL_SECONDS_BY_TIER.T3_restricted).toBe(30);

    // Rejects custom TTL exceeding tier ceiling
    await expect(
      createExecutionWrit(
        {
          result: evalRes,
          tool_name: "run_build",
          target_agent_id: "conv-1",
          decision_receipt_hash: receipt.receipt_hash,
          sensitivity_tier: "T2_personal",
        },
        { signingKey: privateKey, ttlSeconds: 61 },
      ),
    ).rejects.toThrow(/out of bounds/);

    // Mint valid Writ for allow
    const issuedIso = "2026-12-04T12:00:00.000Z";
    const writ = await createExecutionWrit(
      {
        result: evalRes,
        tool_name: "run_build",
        args: { target: "dist", flags: ["--release"] },
        target_agent_id: "conv-1",
        decision_receipt_hash: receipt.receipt_hash,
        sensitivity_tier: "T1_internal",
        issued_at_iso: issuedIso,
      },
      { signingKey: privateKey, signingKeyId: "k-ops-1" },
    );
    expect(writ.expires_at_iso).toBe("2026-12-04T12:02:00.000Z");

    const ledger = new InMemoryWritNonceLedger();

    // TOCTOU arg mutation fails closed BEFORE burning nonce
    const mutated = await verifyAndClaimExecutionWrit({
      writ,
      publicKey,
      expectedKbHash: engine.kbHash,
      callerAgentId: "conv-1",
      actualToolName: "run_build",
      actualArgs: { target: "dist", flags: ["--evil"] },
      nonceLedger: ledger,
      nowIso: "2026-12-04T12:00:10.000Z",
    });
    expect(mutated.valid).toBe(false);
    expect(mutated.code).toBe("args_mismatch");
    expect(ledger.isClaimed(writ.nonce)).toBe(false);

    // Wrong agent, wrong tool, wrong kb_hash, expired, not_yet_valid all fail closed
    const wrongAgent = await verifyAndClaimExecutionWrit({
      writ,
      publicKey,
      expectedKbHash: engine.kbHash,
      callerAgentId: "conv-hijack",
      actualToolName: "run_build",
      actualArgs: { target: "dist", flags: ["--release"] },
      nonceLedger: ledger,
      nowIso: "2026-12-04T12:00:10.000Z",
    });
    expect(wrongAgent.code).toBe("agent_mismatch");

    const expired = await verifyAndClaimExecutionWrit({
      writ,
      publicKey,
      expectedKbHash: engine.kbHash,
      callerAgentId: "conv-1",
      actualToolName: "run_build",
      actualArgs: { target: "dist", flags: ["--release"] },
      nonceLedger: ledger,
      nowIso: "2026-12-04T12:02:01.000Z",
    });
    expect(expired.code).toBe("expired");

    const future = await verifyAndClaimExecutionWrit({
      writ,
      publicKey,
      expectedKbHash: engine.kbHash,
      callerAgentId: "conv-1",
      actualToolName: "run_build",
      actualArgs: { target: "dist", flags: ["--release"] },
      nonceLedger: ledger,
      nowIso: "2026-12-04T11:59:59.000Z",
    });
    expect(future.code).toBe("not_yet_valid");

    const wrongKb = await verifyAndClaimExecutionWrit({
      writ,
      publicKey,
      expectedKbHash: "0".repeat(64),
      callerAgentId: "conv-1",
      actualToolName: "run_build",
      actualArgs: { target: "dist", flags: ["--release"] },
      nonceLedger: ledger,
      nowIso: "2026-12-04T12:00:10.000Z",
    });
    expect(wrongKb.code).toBe("kb_hash_mismatch");

    // Legitimate first claim succeeds (notice key order in args is JCS-canonicalized!)
    const firstClaim = await verifyAndClaimExecutionWrit({
      writ,
      publicKey,
      expectedKbHash: engine.kbHash,
      callerAgentId: "conv-1",
      actualToolName: "run_build",
      actualArgs: { flags: ["--release"], target: "dist" },
      nonceLedger: ledger,
      nowIso: "2026-12-04T12:00:10.000Z",
    });
    expect(firstClaim.valid).toBe(true);
    expect(firstClaim.claimed).toBe(true);

    // Replay is rejected fail-closed
    const replay = await verifyAndClaimExecutionWrit({
      writ,
      publicKey,
      expectedKbHash: engine.kbHash,
      callerAgentId: "conv-1",
      actualToolName: "run_build",
      actualArgs: { target: "dist", flags: ["--release"] },
      nonceLedger: ledger,
      nowIso: "2026-12-04T12:00:11.000Z",
    });
    expect(replay.valid).toBe(false);
    expect(replay.claimed).toBe(false);
    expect(replay.code).toBe("nonce_replay");
  });

  test("persists Writ claim atomically in HMAC-sealed ConversationHookState and rejects replay + state tamper", async () => {
    const { privateKey, publicKey } = await generateEd25519Pair();
    const stateDir = makeTempDir("hook-writ-state");
    const hmacKey = new TextEncoder().encode("test-operator-hmac-key-32-bytes!");

    const pack = compileYamlPack(makeSimpleYamlPack("hook-writ-pack", "1.0.0"));
    const engine = createEngine(pack);
    const evalRes = engine.evaluate({ subject: "Agent", action: "ops:RunTool", resource: "ops:Workspace" });
    const receipt = await createDecisionReceipt({ result: evalRes, tool: "run_build", args: { cmd: "bun test" } });

    const writ = await createExecutionWrit(
      {
        result: evalRes,
        tool_name: "run_build",
        args: { cmd: "bun test" },
        target_agent_id: "conv-state-1",
        decision_receipt_hash: receipt.receipt_hash,
        issued_at_iso: "2026-12-04T12:00:00.000Z",
      },
      { signingKey: privateKey },
    );

    recordStepWrit({
      stateDir,
      conversationId: "conv-state-1",
      stepIdx: 7,
      writ,
      stateHmacKey: hmacKey,
    });

    const claim1 = await claimStepWrit({
      stateDir,
      conversationId: "conv-state-1",
      stepIdx: 7,
      writ,
      publicKey,
      expectedKbHash: engine.kbHash,
      callerAgentId: "conv-state-1",
      actualToolName: "run_build",
      actualArgs: { cmd: "bun test" },
      nowIso: "2026-12-04T12:00:05.000Z",
      stateHmacKey: hmacKey,
    });
    expect(claim1.valid).toBe(true);
    expect(claim1.claimed).toBe(true);

    // Replay against persisted disk state fails closed
    const claim2 = await claimStepWrit({
      stateDir,
      conversationId: "conv-state-1",
      stepIdx: 7,
      writ,
      publicKey,
      expectedKbHash: engine.kbHash,
      callerAgentId: "conv-state-1",
      actualToolName: "run_build",
      actualArgs: { cmd: "bun test" },
      nowIso: "2026-12-04T12:00:06.000Z",
      stateHmacKey: hmacKey,
    });
    expect(claim2.valid).toBe(false);
    expect(claim2.code).toBe("nonce_replay");

    // Tampering persisted state file to flip claimed back to false is caught by HMAC/hash integrity check
    const stateFileName = readdirSync(stateDir).find((f) => f.endsWith(".json"));
    expect(stateFileName).toBeDefined();
    const stateFile = join(stateDir, stateFileName!);
    const tamperedText = readFileSync(stateFile, "utf8").replace('"claimed": true', '"claimed": false');
    writeFileSync(stateFile, tamperedText, "utf8");
    const claimAfterTamper = await claimStepWrit({
      stateDir,
      conversationId: "conv-state-1",
      stepIdx: 7,
      writ,
      publicKey,
      expectedKbHash: engine.kbHash,
      callerAgentId: "conv-state-1",
      actualToolName: "run_build",
      actualArgs: { cmd: "bun test" },
      nowIso: "2026-12-04T12:00:07.000Z",
      stateHmacKey: hmacKey,
    });
    expect(claimAfterTamper.valid).toBe(false);
    expect(claimAfterTamper.code).toBe("invalid_signature");
  });
});

describe("Upgrade 2: Dual-Signed ExecutionObservationReceipt -> TrustedDocumentPin Promotion", () => {
  test("promotes executor-signed observation into byte_verified trusted_pinned fact accepted by sealed/deterministic guards, rejecting forged or tampered receipts", async () => {
    const executorPair = await generateEd25519Pair();
    const roguePair = await generateEd25519Pair();
    const executorId = "executor:local-runner-01";
    const stack = composePacks([makeCertifiedDeployPack(executorId)]);

    // 1. Agent self-claiming tests_passed_verified: true without host pin is rejected fail-closed
    const forgedEval = evaluateDeonticRequest(
      {
        subject: "Agent",
        action: "prod:DeployProd",
        resource: "prod:ProdCluster",
        world_facts: {
          tests_passed_verified: {
            value: true,
            source: "deterministic",
            extraction: "byte_verified",
            trust: "trusted_pinned",
            taint: "clean",
            pin_sha256: "f".repeat(64),
          },
        },
      },
      stack,
    );
    expect(forgedEval.execution_decision).toBe("deny");

    // 2. Executor signs authentic passing test observation
    const decisionReceiptHash = "a".repeat(64);
    const args = { cmd: "bun test" };
    const obs = await createExecutionObservationReceipt(
      {
        writ_id: "writ-abc-123",
        decision_receipt_hash: decisionReceiptHash,
        executor_id: executorId,
        tool_name: "run_tests",
        args,
        success: true,
        exit_code: 0,
        stdout: "313 pass, 0 fail\n",
        stderr: "",
        verification_stage: "passed",
        executed_at_iso: "2026-12-04T12:05:00.000Z",
      },
      { executorSigningKey: executorPair.privateKey, executorKeyId: "exec-key-1" },
    );

    const promoted = await verifyAndPromoteExecutionObservation(obs, {
      trustedExecutors: [
        { executor_id: executorId, key_id: "exec-key-1", publicKey: executorPair.publicKey },
      ],
      stack,
      requireOntologyIssuer: true,
      expectedWritId: "writ-abc-123",
      expectedDecisionReceiptHash: decisionReceiptHash,
      expectedArgsSha256: computeArgsSha256(args),
    });
    expect(promoted.valid).toBe(true);
    expect(promoted.trustedPin).toBeDefined();
    expect(promoted.fact).toBeDefined();
    expect(promoted.fact!.value).toBe(true);
    expect(promoted.fact!.extraction).toBe("byte_verified");
    expect(promoted.fact!.trust).toBe("trusted_pinned");

    // 3. Passing promoted fact + host trustedPin unlocks the sealed deterministic rule
    const verifiedEval = evaluateDeonticRequest(
      {
        subject: "Agent",
        action: "prod:DeployProd",
        resource: "prod:ProdCluster",
        world_facts: {
          tests_passed_verified: promoted.fact!,
        },
      },
      stack,
      { trustedPins: [promoted.trustedPin!] },
    );
    expect(verifiedEval.execution_decision).toBe("allow");

    // 4. Failing execution signed by valid executor promotes deterministic false (blocking deploy)
    const failedObs = await createExecutionObservationReceipt(
      {
        writ_id: "writ-abc-124",
        decision_receipt_hash: decisionReceiptHash,
        executor_id: executorId,
        tool_name: "run_tests",
        args,
        success: false,
        exit_code: 1,
        stdout: "",
        stderr: "1 test failed\n",
        verification_stage: "execution_failed",
      },
      { executorSigningKey: executorPair.privateKey, executorKeyId: "exec-key-1" },
    );
    const failedPromoted = await verifyAndPromoteExecutionObservation(failedObs, {
      trustedExecutors: [
        { executor_id: executorId, key_id: "exec-key-1", publicKey: executorPair.publicKey },
      ],
      stack,
      requireOntologyIssuer: true,
    });
    expect(failedPromoted.valid).toBe(true);
    expect(failedPromoted.fact!.value).toBe(false);

    // 5. Tampering failedObs.success -> true is rejected fail-closed
    const tamperedObs = { ...failedObs, success: true, exit_code: 0, verification_stage: "passed" as const };
    const tamperedCheck = await verifyAndPromoteExecutionObservation(tamperedObs, {
      trustedExecutors: [
        { executor_id: executorId, key_id: "exec-key-1", publicKey: executorPair.publicKey },
      ],
    });
    expect(tamperedCheck.valid).toBe(false);
    expect(tamperedCheck.fact).toBeUndefined();

    // 6. Rogue executor not in ontology.trusted_issuers is rejected fail-closed
    const rogueObs = await createExecutionObservationReceipt(
      {
        writ_id: "writ-rogue",
        decision_receipt_hash: decisionReceiptHash,
        executor_id: "executor:rogue",
        tool_name: "run_tests",
        success: true,
        exit_code: 0,
        verification_stage: "passed",
      },
      { executorSigningKey: roguePair.privateKey },
    );
    const rogueCheck = await verifyAndPromoteExecutionObservation(rogueObs, {
      trustedExecutors: [{ executor_id: "executor:rogue", publicKey: roguePair.publicKey }],
      stack,
      requireOntologyIssuer: true,
    });
    expect(rogueCheck.valid).toBe(false);
    expect(rogueCheck.errors[0]).toContain("not registered in ontology.trusted_issuers");
  });
});

describe("Upgrade 3: Pre-Parse Ed25519 Signed Packs, FileCounterStore Rollover & PolicyHolder", () => {
  test("verifies raw bytes BEFORE YAML parsing, enforces monotonic FileCounterStore rollover + crash-pair integrity, and handles multi-file JSON packs", async () => {
    const { privateKey, publicKey } = await generateEd25519Pair();
    const workDir = makeTempDir("signed-packs");
    const yamlPath = join(workDir, "policy.yaml");
    const counterStore = new FileCounterStore(join(workDir, "state", "policy_rev.counter"));
    const trustedKeys = [{ key_id: "release-k1", publicKey }];

    // Write & sign revision 1
    writeFileSync(yamlPath, makeSimpleYamlPack("signed-ops", "1.0.0"), "utf8");
    await signPackPathOnDisk(yamlPath, {
      packId: "signed-ops",
      keyId: "release-k1",
      policyRevision: 1,
      notBeforeIso: "2026-12-01T00:00:00.000Z",
      expiresAtIso: "2026-12-31T23:59:59.000Z",
      signingKey: privateKey,
    });

    // Missing signature check on unsigned file
    const unsignedPath = join(workDir, "unsigned.yaml");
    writeFileSync(unsignedPath, makeSimpleYamlPack("unsigned-ops", "1.0.0"), "utf8");
    await expect(
      loadSignedPackFromPath(unsignedPath, { trustedKeys, nowIso: "2026-12-04T12:00:00.000Z" }),
    ).rejects.toMatchObject({ code: "SIGNATURE_MISSING" });

    // Load rev 1 cleanly
    const loadRev1 = await loadSignedPackFromPath(yamlPath, {
      trustedKeys,
      counterStore,
      nowIso: "2026-12-04T12:00:00.000Z",
    });
    expect(loadRev1.pack.manifest.pack_id).toBe("signed-ops");
    expect(loadRev1.counter.revision).toBe(1);
    expect(loadRev1.idempotentSameRevision).toBe(false);

    // Idempotent restart at rev 1 with identical payload succeeds
    const loadRev1Again = await loadSignedPackFromPath(yamlPath, {
      trustedKeys,
      counterStore,
      nowIso: "2026-12-04T12:01:00.000Z",
    });
    expect(loadRev1Again.idempotentSameRevision).toBe(true);

    // Expired window fails closed
    await expect(
      loadSignedPackFromPath(yamlPath, {
        trustedKeys,
        counterStore,
        nowIso: "2027-01-01T00:00:00.000Z",
      }),
    ).rejects.toMatchObject({ code: "SIGNATURE_VERIFICATION_FAILED" });

    // Pre-parse invariant: tamper YAML with illegal anchor syntax (&a [*a]) -> must fail with SIGNATURE_VERIFICATION_FAILED, NOT INVALID_YAML!
    const savedRev1Yaml = readFileSync(yamlPath, "utf8");
    const savedRev1Sig = readFileSync(`${yamlPath}.sig.json`, "utf8");
    writeFileSync(yamlPath, "bomb: &a [*a, *a]\n", "utf8");
    try {
      await loadSignedPackFromPath(yamlPath, {
        trustedKeys,
        counterStore,
        nowIso: "2026-12-04T12:02:00.000Z",
      });
      throw new Error("Expected pre-parse signature verification failure");
    } catch (err) {
      expect(err).toBeInstanceOf(PackLoadError);
      expect((err as PackLoadError).code).toBe("SIGNATURE_VERIFICATION_FAILED");
    }

    // Same-revision hash substitution at rev 1 (re-signed DIFFERENT bytes at rev 1!) fails closed
    writeFileSync(yamlPath, makeSimpleYamlPack("signed-ops", "1.0.1"), "utf8");
    await signPackPathOnDisk(yamlPath, {
      packId: "signed-ops",
      keyId: "release-k1",
      policyRevision: 1,
      notBeforeIso: "2026-12-01T00:00:00.000Z",
      expiresAtIso: "2026-12-31T23:59:59.000Z",
      signingKey: privateKey,
    });
    await expect(
      loadSignedPackFromPath(yamlPath, {
        trustedKeys,
        counterStore,
        nowIso: "2026-12-04T12:02:00.000Z",
      }),
    ).rejects.toMatchObject({ code: "POLICY_ROLLBACK_REJECTED" });

    // Upgrade to revision 2 succeeds and advances counter
    await signPackPathOnDisk(yamlPath, {
      packId: "signed-ops",
      keyId: "release-k1",
      policyRevision: 2,
      notBeforeIso: "2026-12-01T00:00:00.000Z",
      expiresAtIso: "2026-12-31T23:59:59.000Z",
      signingKey: privateKey,
    });
    const loadRev2 = await loadSignedPackFromPath(yamlPath, {
      trustedKeys,
      counterStore,
      nowIso: "2026-12-04T12:03:00.000Z",
    });
    expect(loadRev2.counter.revision).toBe(2);

    // Rollback attempt back to valid signed rev 1 fails closed
    writeFileSync(yamlPath, savedRev1Yaml, "utf8");
    writeFileSync(`${yamlPath}.sig.json`, savedRev1Sig, "utf8");
    await expect(
      loadSignedPackFromPath(yamlPath, {
        trustedKeys,
        counterStore,
        nowIso: "2026-12-04T12:04:00.000Z",
      }),
    ).rejects.toMatchObject({ code: "POLICY_ROLLBACK_REJECTED" });

    // Torn counter store (missing .digest file) fails closed with COUNTER_CORRUPTED
    unlinkSync(counterStore.digestPath);
    await expect(
      loadSignedPackFromPath(yamlPath, {
        trustedKeys,
        counterStore,
        nowIso: "2026-12-04T12:04:00.000Z",
      }),
    ).rejects.toMatchObject({ code: "COUNTER_CORRUPTED" });

    // Multi-file JSON pack directory signing & tamper detection
    const jsonPackDir = join(workDir, "json-pack");
    initPack({
      targetDir: jsonPackDir,
      packId: "signed-json-pack",
      mode: "operational_rule",
      format: "json",
    });
    await signPackPathOnDisk(jsonPackDir, {
      packId: "signed-json-pack",
      keyId: "release-k1",
      policyRevision: 1,
      notBeforeIso: "2026-12-01T00:00:00.000Z",
      expiresAtIso: "2026-12-31T23:59:59.000Z",
      signingKey: privateKey,
    });
    const loadedJson = await loadSignedPackFromPath(jsonPackDir, {
      trustedKeys,
      nowIso: "2026-12-04T12:05:00.000Z",
    });
    expect(loadedJson.pack.manifest.pack_id).toBe("signed-json-pack");

    // Injecting an unsigned extra file into the JSON pack directory fails closed
    writeFileSync(join(jsonPackDir, "extra.json"), "{}\n", "utf8");
    await expect(
      loadSignedPackFromPath(jsonPackDir, {
        trustedKeys,
        nowIso: "2026-12-04T12:05:00.000Z",
      }),
    ).rejects.toMatchObject({ code: "SIGNATURE_VERIFICATION_FAILED" });
  });

  test("PolicyHolder fails closed on cold start and retains last-known-good stack on hot-reload failure", async () => {
    const events: PolicyReloadFailureEvent[] = [];
    const holder = new PolicyHolder({ onReloadFailure: (ev) => events.push(ev) });

    // Cold-start failure throws fail-closed
    await expect(
      holder.reload(async () => {
        throw new Error("corrupt initial pack");
      }),
    ).rejects.toThrow(/Cold-start policy load failed closed/);
    expect(events.length).toBe(1);
    expect(events[0]!.cold_start).toBe(true);
    expect(events[0]!.severity).toBe("operator_critical");

    // Valid rev 1 loads cleanly
    const packV1 = compileYamlPack(makeSimpleYamlPack("holder-ops", "1.0.0"));
    const r1 = await holder.reload(() => ({ packs: [packV1], revision: 1 }));
    expect(r1.ok).toBe(true);
    expect(r1.retained).toBe(false);
    const v1Hash = holder.getActiveStack().kb_hash;

    // Hot-reload failure retains v1 ComposedKnowledgeBase and emits operator_critical
    const rBad = await holder.reload(() => {
      throw new Error("rollback rejected");
    });
    expect(rBad.ok).toBe(false);
    expect(rBad.retained).toBe(true);
    expect(rBad.active_kb_hash).toBe(v1Hash);
    expect(holder.getActiveStack().kb_hash).toBe(v1Hash);
    expect(events.length).toBe(2);
    expect(events[1]!.cold_start).toBe(false);
    expect(events[1]!.retained_kb_hash).toBe(v1Hash);

    // Valid rev 2 swaps atomically
    const packV2 = compileYamlPack(makeSimpleYamlPack("holder-ops", "2.0.0"));
    const r2 = await holder.reload(() => ({ packs: [packV2], revision: 2 }));
    expect(r2.ok).toBe(true);
    expect(r2.revision).toBe(2);
    expect(holder.getActiveStack().kb_hash).not.toBe(v1Hash);
  });
});

describe("Upgrade 4: Deterministic Dual-Seam Projection to Foundry SecurityPolicy", () => {
  test("projects decision_outputs into validated FoundrySecurityPolicy with deny-wins Landlock, non-overridable env stripping, cgroups clamping, and tool arg binding", () => {
    const pack = compileYamlPack(makeSimpleYamlPack("sandbox-proj", "1.0.0"));
    const engine = createEngine(pack);
    const evalRes = engine.evaluate({
      subject: "Agent",
      action: "ops:RunTool",
      resource: "ops:Workspace",
    });

    // Inject multi-rule decision_outputs simulating hostile/overlapping rules
    const augmented: EvaluateResult = {
      ...evalRes,
      decision_outputs: {
        sandbox_landlock_ro: ["/workspace/src", "/etc/shadow"],
        sandbox_landlock_rw: ["/workspace/out", "/workspace/out/secrets/keys"],
        sandbox_landlock_denied: ["/etc/shadow", "/workspace/out/secrets"],
        sandbox_seccomp_denied: ["kexec_load", "bpf"],
        sandbox_pids_max: [128, 32],
        sandbox_memory_max: "256M",
        sandbox_env_allowlist: ["SAFE_MODE", "LD_PRELOAD", "GIT_SSH_COMMAND", "NODE_EXTRA_CA_CERTS"],
      },
    };

    const proj = projectToFoundrySecurityPolicy(augmented, {
      toolName: "run_build",
      args: { target: "dist" },
    });
    expect(proj.ok).toBe(true);
    expect(proj.policy).toBeDefined();

    const policy = proj.policy!;
    expect(validateFoundrySecurityPolicy(policy)).toEqual({ valid: true, errors: [] });

    // Deny-wins subtraction removed both exact match (/etc/shadow) and descendant (/workspace/out/secrets/keys)
    expect(policy.landlock.read_only).toEqual(["/workspace/src"]);
    expect(policy.landlock.read_write).toEqual(["/workspace/out"]);
    expect(policy.landlock.denied).toEqual(["/etc/shadow", "/workspace/out/secrets"]);

    // Seccomp always contains mandatory dangerous syscalls + projected extras
    for (const req of REQUIRED_DENIED_SYSCALLS) {
      expect(policy.seccomp.denied_syscalls).toContain(req);
    }
    expect(policy.seccomp.denied_syscalls).toContain("kexec_load");
    expect(policy.seccomp.denied_syscalls).toContain("bpf");

    // cgroups v2 takes min and caps strictly <= 64
    expect(policy.cgroups_v2.pids_max).toBe(32);
    expect(policy.cgroups_v2.pids_max).toBeLessThanOrEqual(MAX_CGROUPS_PIDS);
    expect(policy.cgroups_v2.memory_max).toBe("256M");

    // Anti-hijack blocklist enforces all 31 keys and strips non-overridable hijack keys from allowlist
    expect(policy.anti_hijack_blocklist.enforce_canonical_31).toBe(true);
    expect(policy.anti_hijack_blocklist.blocked_keys.length).toBe(CANONICAL_31_BLOCKED_ENVS.length);
    expect(proj.env_allowlist).toEqual(["SAFE_MODE"]);
    expect(proj.stripped_non_overridable_envs).toEqual([
      "GIT_SSH_COMMAND",
      "LD_PRELOAD",
      "NODE_EXTRA_CA_CERTS",
    ]);

    // Tool permission binds exact Foundry context hash
    expect(policy.tool_permissions.default_verdict).toBe("deny");
    expect(policy.tool_permissions.rules.length).toBe(1);
    expect(policy.tool_permissions.rules[0]!.argument_hash).toBe(
      computeToolContextHash("run_build", { target: "dist" }),
    );
  });

  test("fails closed on deny decision, unapproved ask, path traversal, wildcard/root RW, and pids_max clamping", () => {
    const pack = compileYamlPack(makeSimpleYamlPack("sandbox-fail-closed", "1.0.0"));
    const engine = createEngine(pack);
    const baseEval = engine.evaluate({
      subject: "Agent",
      action: "ops:RunTool",
      resource: "ops:Workspace",
    });

    // Deny fails closed
    expect(
      projectToFoundrySecurityPolicy({ ...baseEval, execution_decision: "deny", verdict: "deny" }).ok,
    ).toBe(false);

    // Unapproved ask fails closed
    expect(
      projectToFoundrySecurityPolicy({ ...baseEval, execution_decision: "ask", verdict: "ask" }).ok,
    ).toBe(false);

    // Path traversal fails closed
    expect(
      projectToFoundrySecurityPolicy({
        ...baseEval,
        decision_outputs: { sandbox_landlock_rw: ["/workspace/../etc"] },
      }).ok,
    ).toBe(false);

    // Wildcard / root read_write fails closed
    expect(
      projectToFoundrySecurityPolicy({
        ...baseEval,
        decision_outputs: { sandbox_landlock_rw: ["/"] },
      }).ok,
    ).toBe(false);

    // Excessive pids_max clamps strictly to 64
    const clamped = projectToFoundrySecurityPolicy({
      ...baseEval,
      decision_outputs: { sandbox_pids_max: 512 },
    });
    expect(clamped.ok).toBe(true);
    expect(clamped.policy!.cgroups_v2.pids_max).toBe(64);
  });
});
