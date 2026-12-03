import { describe, expect, test } from "bun:test";
import { resolve } from "node:path";
import {
  composePacks,
  createEngine,
  evaluateDeonticRequest,
  sha256Hex,
} from "../src/core/index.js";
import { checkPacks } from "../src/core/pack.js";
import { compileProbes, ingestProbes } from "../src/core/probes.js";
import { loadPackFromPath } from "../src/adapters/pack-fs.js";

const REPO_ROOT = resolve(import.meta.dir, "..");

describe("Core Deontic Semantics, Invariants, RDFS & Cross-Industry Examples", () => {
  test("verdict precedence, sealed unoverridability, and obligation-only dispensation", () => {
    const aiPack = loadPackFromPath(resolve(REPO_ROOT, "examples/enterprise-ai-governance"));
    const kb = composePacks([aiPack]);

    // 1. Sealed T3 regulated data export cannot be overridden even with GovernanceBoard credential
    const sealedExport = evaluateDeonticRequest(
      {
        subject: "ModelOperator",
        action: "ai:ExportTrainingData",
        resource: "ai:RegulatedData",
        credentials: [
          {
            issuer: "ai:GovernanceBoard",
            role: "GovernanceOfficer",
            claim: "export_override",
            expires_at: "2099-01-01T00:00:00Z",
          },
        ],
      },
      kb,
      { now_iso: "2026-06-01T00:00:00Z" },
    );
    expect(sealedExport.verdict).toBe("deny");
    expect(sealedExport.sealed_blocked).toBe(true);
    expect(sealedExport.active_ctd_duties).toContain("ai:CTD-INCIDENT-REPORT");

    // 2. Dispensation waives OBLIGATORY ai:O-BIAS-AUDIT when unexpired GovernanceBoard credential is presented
    const waivedSandbox = evaluateDeonticRequest(
      {
        subject: "ModelDeveloper",
        action: "ai:SandboxEval",
        resource: "ai:SandboxModel",
        world_facts: { sandbox_isolated: true },
        credentials: [
          {
            issuer: "ai:GovernanceBoard",
            role: "GovernanceOfficer",
            claim: "sandbox_waiver",
            expires_at: "2099-01-01T00:00:00Z",
          },
        ],
      },
      kb,
      { now_iso: "2026-06-01T00:00:00Z" },
    );
    expect(waivedSandbox.verdict).toBe("allow");
    expect(
      waivedSandbox.waived_by_dispensation.some((entry) => entry.startsWith("ai:O-BIAS-AUDIT")),
    ).toBe(true);
    expect(waivedSandbox.issued_obligations).not.toContain("ai:O-BIAS-AUDIT");

    // 3. Expired credential fails to activate exception ai:E-EMERGENCY-INFERENCE
    const expiredCred = evaluateDeonticRequest(
      {
        subject: "ModelOperator",
        action: "ai:InferenceCall",
        resource: "ai:ProductionModel",
        world_facts: { incident_ticket_approved: true },
        credentials: [
          {
            issuer: "ai:GovernanceBoard",
            role: "GovernanceOfficer",
            claim: "emergency_inference",
            expires_at: "2020-01-01T00:00:00Z",
          },
        ],
      },
      kb,
      { now_iso: "2026-06-01T00:00:00Z" },
    );
    expect(expiredCred.verdict).toBe("deny");
  });

  test("procurement-contract-ops primary-source verbatim locate span verifies against host TrustedDocumentPin", () => {
    const procPack = loadPackFromPath(resolve(REPO_ROOT, "examples/procurement-contract-ops"));
    const sourceText = procPack.source_texts?.["PROC-STD-1"]!;
    expect(sourceText).toBeTruthy();

    const procKb = composePacks([procPack]);
    const awardAtom = procPack.catalog!.atoms.find((a) => a.id === "proc:P-STANDARD-AWARD")!;
    const slice = sourceText.slice(awardAtom.source_span!.start, awardAtom.source_span!.end);
    expect(slice).toBe(awardAtom.verbatim_quote ?? "");

    const bundle = compileProbes(procKb);
    const locateProbe = bundle.probes.find(
      (p) => p.atom_id === "proc:P-STANDARD-AWARD" && p.fact_key === "competitive_bids_verified",
    )!;
    expect(locateProbe).toBeDefined();

    const pinSha = sha256Hex(sourceText);
    const ingested = ingestProbes(
      bundle,
      {
        kb_hash: procKb.kb_hash,
        answers: {
          [locateProbe.probe_id]: {
            primitive: "locate",
            start: awardAtom.source_span!.start,
            end: awardAtom.source_span!.end,
            extracted_text: awardAtom.verbatim_quote!,
          },
        },
      },
      {
        source_text: sourceText,
        trustedPins: [{ doc_id: "PROC-STD-1", sha256: pinSha }],
      },
    );

    expect(ingested.world_facts.competitive_bids_verified?.extraction).toBe("byte_verified");
    expect(ingested.world_facts.competitive_bids_verified?.trust).toBe("trusted_pinned");

    const engine = createEngine(procPack, {
      trustedPins: [{ doc_id: "PROC-STD-1", sha256: pinSha }],
    });
    const res = engine.evaluate({
      subject: "ContractingOfficer",
      action: "proc:ExecuteStandardAward",
      resource: "proc:VendorAgreement",
      world_facts: ingested.world_facts,
    });
    expect(res.verdict).toBe("allow");
    expect(res.issued_obligations).toContain("proc:O-VENDOR-SCREENING");
  });

  test("privacy-healthcare-compliance RDFS hierarchy, date predicates, and scoped CTD work cleanly", () => {
    const privPack = loadPackFromPath(resolve(REPO_ROOT, "examples/privacy-healthcare-compliance"));
    const engine = createEngine(privPack);

    const unencrypted = engine.evaluate({
      subject: "DataCustodian",
      action: "priv:ExportHealthData",
      resource: "priv:HealthRecord", // subclass of priv:RegulatedData!
      context: { encrypted: false },
    });
    expect(unencrypted.verdict).toBe("deny");
    expect(unencrypted.sealed_blocked).toBe(true);
    expect([...unencrypted.active_ctd_duties].sort()).toEqual([
      "priv:CTD-BREACH-NOTIFY",
      "priv:S-EGRESS-SUSPEND",
    ]);
  });

  test("personal-and-agent-ops sensitivity model_route, validators.json, and multi-pack composition with freeze overlay", () => {
    const opsPack = loadPackFromPath(resolve(REPO_ROOT, "examples/personal-and-agent-ops"));
    const devsecPack = loadPackFromPath(resolve(REPO_ROOT, "packs/devsecops-release-gates"));
    const freezePack = loadPackFromPath(resolve(REPO_ROOT, "packs/incident-freeze-overlay"));

    const composedCheck = checkPacks([devsecPack, freezePack]);
    expect(composedCheck.passed).toBe(true);
    expect(composedCheck.invariants?.errors).toEqual([]);

    const opsEngine = createEngine(opsPack);
    const pubRead = opsEngine.evaluate({
      subject: "Agent",
      action: "ops:ReadWorkspace",
      resource: "ops:WorkspaceFile",
      context: { sensitivity_tier: "T0_public" },
    });
    expect(pubRead.verdict).toBe("allow");
    expect(pubRead.decision_outputs.model_route).toBe("external_allowed");

    const overBudget = opsEngine.evaluate({
      subject: "PersonalAssistant",
      action: "ops:PurchaseAction",
      resource: "ops:BudgetItem",
      context: { purchase_amount_usd: 500 },
    });
    expect(overBudget.verdict).toBe("deny");
  });
});
