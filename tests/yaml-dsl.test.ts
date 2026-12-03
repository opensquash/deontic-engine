import { describe, expect, test } from "bun:test";
import { createEngine } from "../src/core/index.js";
import {
  checkPacks,
  compileYamlPack,
  parseStrictYaml,
  StrictYamlError,
} from "../src/core/pack.js";

// <=45-line 10-rule policy.yaml exercising every core deontic operator and passing INV-01..06 + AUD-01..06
const TEN_RULE_YAML = `pack: compact-ci-guard
version: 1.0.0
namespace: ci
issuers:
  ci:ReleaseLead: [ReleaseLead]
tools:
  run_command:
    - { id: safe-cmd, action: ci:RunTests, resource: ci:Workspace, shell_risk: [safe_test, safe_readonly] }
    - { id: bad-cmd, action: ci:Destructive, resource: ci:System, shell_risk: [destructive, opaque_indirection] }
  deploy_prod: { action: ci:Deploy, resource: ci:Prod }
  rollback_prod: { action: ci:Rollback, resource: ci:Prod }
discharge:
  - { id: dm-rb, tool: rollback_prod, atoms: [ci:CTD-ROLLBACK, ci:S-FREEZE] }
rules:
  - { id: ci:F-DESTRUCTIVE, modality: PROHIBITED, action: ci:Destructive, resource: ci:System, sealed: true, deterministic: true, unconditional: true, justification: Blocks destructive shell commands. }
  - { id: ci:F-LOW-COV, modality: PROHIBITED, action: ci:Deploy, resource: ci:Prod, when: [{ field: coverage_pct, op: lt, value: 80, missing_policy: "false" }] }
  - { id: ci:F-VULN, modality: PROHIBITED, action: ci:Deploy, resource: ci:Prod, when: [{ field: critical_vulns, op: gt, value: 0, missing_policy: "false" }] }
  - { id: ci:P-DEPLOY, modality: PERMITTED, action: ci:Deploy, resource: ci:Prod, verdict_override: force_ask, priority_over: [ci:F-LOW-COV, ci:F-VULN], issuer: ci:ReleaseLead, requires: [ticket_ok], when: [{ field: coverage_pct, op: gte, value: 80 }, { field: critical_vulns, op: eq, value: 0 }] }
  - { id: ci:P-TESTS, modality: PERMITTED, action: ci:RunTests, resource: ci:Workspace, unconditional: true, justification: Permits safe workspace tests. }
  - { id: ci:P-ROLLBACK, modality: PERMITTED, action: ci:Rollback, resource: ci:Prod, unconditional: true, justification: Permits remedial rollback. }
  - { id: ci:O-SIGNED, modality: OBLIGATORY, action: ci:Deploy, resource: ci:Prod, deterministic: true, requires: [sig_ok], when: [{ field: digest, op: contains, value: "sha256:" }] }
  - { id: ci:C-FREEZE-WINDOW, modality: CONDITIONAL, action: ci:Deploy, resource: ci:Prod, requires: [window_open] }
  - { id: ci:CTD-ROLLBACK, modality: CONTRARY_TO_DUTY, on_violation: [ci:F-DESTRUCTIVE, ci:F-LOW-COV], state: Run rollback_prod immediately. }
  - { id: ci:S-FREEZE, modality: SANCTION, on_violation: [ci:F-DESTRUCTIVE], state: Freeze further deployments until rollback completes. }
`;

describe("StrictYAML-like YAML 1.2 Pack DSL", () => {
  test("compiles a <=45-line 10-rule policy.yaml passing INV-01..06 and AUD-01..06", () => {
    const lineCount = TEN_RULE_YAML.trimEnd().split("\n").length;
    expect(lineCount).toBeLessThanOrEqual(45);

    const pack = compileYamlPack(TEN_RULE_YAML);
    expect(pack.manifest.pack_id).toBe("compact-ci-guard");
    expect(pack.catalog?.atoms.length).toBe(10);

    const report = checkPacks([pack], {
      audit: { available_tools: ["run_command", "deploy_prod", "rollback_prod"] },
    });
    expect(report.passed).toBe(true);
    expect(report.lint?.errors).toEqual([]);
    expect(report.invariants?.errors).toEqual([]);
    expect(report.audit?.errors).toEqual([]);

    const engine = createEngine(pack);
    const safeRes = engine.evaluateTool("run_command", { CommandLine: "bun test" });
    expect(safeRes.execution_decision).toBe("allow");

    const badRes = engine.evaluateTool("run_command", { CommandLine: "rm -fr /" });
    expect(badRes.execution_decision).toBe("deny");
    expect(badRes.sealed_blocked).toBe(true);
    expect([...badRes.active_ctd_duties].sort()).toEqual([
      "ci:CTD-ROLLBACK",
      "ci:S-FREEZE",
    ]);
  });

  test("rejects anchors, aliases, tags, merge keys, multi-doc markers, and duplicate keys", () => {
    const badInputs: Array<{ name: string; yaml: string; code: string }> = [
      { name: "anchor", yaml: "a: &ref\n  x: 1\n", code: "YAML_ANCHOR_FORBIDDEN" },
      { name: "alias", yaml: "a: *ref\n", code: "YAML_ALIAS_FORBIDDEN" },
      { name: "tag", yaml: "a: !!str hello\n", code: "YAML_TAG_FORBIDDEN" },
      { name: "custom tag", yaml: "a: !custom 123\n", code: "YAML_TAG_FORBIDDEN" },
      { name: "merge key", yaml: "a:\n  <<: base\n", code: "YAML_MERGE_KEY_FORBIDDEN" },
      { name: "multi-doc ---", yaml: "---\na: 1\n", code: "YAML_MULTIDOC_FORBIDDEN" },
      { name: "doc end ...", yaml: "a: 1\n...\n", code: "YAML_MULTIDOC_FORBIDDEN" },
      { name: "duplicate mapping key", yaml: "a: 1\na: 2\n", code: "YAML_DUPLICATE_KEY" },
      { name: "duplicate flow key", yaml: "obj: { x: 1, x: 2 }\n", code: "YAML_DUPLICATE_KEY" },
    ];

    for (const tc of badInputs) {
      let caught: unknown;
      try {
        parseStrictYaml(tc.yaml);
      } catch (e) {
        caught = e;
      }
      expect(caught, `Expected ${tc.name} to fail`).toBeInstanceOf(StrictYamlError);
      expect(String((caught as StrictYamlError).code), `Wrong code for ${tc.name}`).toBe(tc.code);
    }
  });

  test("rejects YAML 1.1 implicit booleans, octal, sexagesimal, BOM, and tab indentation", () => {
    const cases = [
      "enabled: yes\n",
      "enabled: no\n",
      "enabled: on\n",
      "enabled: off\n",
      "enabled: Yes\n",
      "enabled: OFF\n",
      "mode: 0777\n",
      "duration: 12:34\n",
      "\uFEFFpack: test\n",
      "a:\n\tb: 1\n",
    ];
    for (const yaml of cases) {
      expect(() => parseStrictYaml(yaml), `Should reject: ${JSON.stringify(yaml)}`).toThrow(
        StrictYamlError,
      );
    }
  });

  test("enforces resource limits: >256 KB, nesting depth >16, and >2,000 keys", () => {
    const oversized = `a: "${"x".repeat(263 * 1024)}"\n`;
    expect(() => parseStrictYaml(oversized)).toThrow(StrictYamlError);

    let deep = "";
    for (let i = 0; i < 18; i++) {
      deep += `${"  ".repeat(i)}k${i}:\n`;
    }
    deep += `${"  ".repeat(18)}leaf: 1\n`;
    expect(() => parseStrictYaml(deep)).toThrow(StrictYamlError);

    const manyKeys = Array.from({ length: 2005 }, (_, i) => `k${i}: ${i}`).join("\n") + "\n";
    expect(() => parseStrictYaml(manyKeys)).toThrow(StrictYamlError);
  });

  test("guardless YAML rule without unconditional justification is caught by AUD-06", () => {
    const guardlessYaml = `pack: sloppy-pack
version: 1.0.0
namespace: slp
rules:
  - id: slp:O-PROSE-ONLY
    modality: OBLIGATORY
    action: slp:Deploy
    resource: slp:Prod
`;
    const pack = compileYamlPack(guardlessYaml);
    const report = checkPacks([pack]);
    expect(report.passed).toBe(false);
    expect(
      report.audit?.errors.some((e) => e.code === "GUARDLESS_RULE_WITHOUT_JUSTIFICATION"),
    ).toBe(true);
  });
});
