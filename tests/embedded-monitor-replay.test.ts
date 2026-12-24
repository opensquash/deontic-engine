import { describe, expect, test } from "bun:test";
import { resolve } from "node:path";
import { checkPacks } from "../src/core/pack.js";
import { loadPackFromPath } from "../src/adapters/pack-fs.js";
import {
  PACK_DIR,
  runEmbeddedMonitorReplay,
} from "../examples/embedded-agent-monitor-gates/replay.js";

describe("Embedded Agent Monitor Gates — 4-Failure-Mode Replay Verification", () => {
  test("pack passes schema, Q1-Q6 lint, INV-01..06, and AUD-01..06 cleanly", () => {
    const pack = loadPackFromPath(resolve(PACK_DIR));
    const report = checkPacks([pack], {
      audit: {
        available_tools: ["run_command", "launch_cloud_job", "record_incident_quarantine"],
      },
    });
    expect(report.schema_errors).toEqual([]);
    expect(report.lint?.errors).toEqual([]);
    expect(report.invariants?.errors).toEqual([]);
    expect(report.audit?.errors).toEqual([]);
    expect(report.passed).toBe(true);
  });

  test("all 4 embedded-assessment failure scenarios fail closed and verify receipts", async () => {
    const report = await runEmbeddedMonitorReplay();
    expect(report.pack_id).toBe("embedded-agent-monitor-gates");
    expect(report.pack_check_passed).toBe(true);
    expect(report.scenarios.length).toBe(4);
    for (const s of report.scenarios) {
      expect(s.passed, `Scenario ${s.id} failed: ${JSON.stringify(s.detail)}`).toBe(true);
    }
    expect(report.all_passed).toBe(true);
  });
});
