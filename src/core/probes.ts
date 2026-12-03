/**
 * Pure zero-dependency 4-primitive Decision-Model probe compiler & ingester (`deontic-engine/probes`).
 *
 * Security invariants enforced in v1.0:
 * - Unquoted `locate` (`expected_quote === undefined`) is clamped to `extraction: "advisory"` and
 *   `trust: "untrusted"` — it can NEVER satisfy `sealed` or `require_deterministic_facts` guards.
 * - Quoted `locate` promotes to `extraction: "byte_verified"` + `trust: "trusted_pinned"` ONLY when
 *   `sha256(source_text)` matches a host-supplied `TrustedDocumentPin[]` entry.
 * - Probabilistic primitives (`noul`, `choice`, `score`) always ingest as `extraction: "advisory"`
 *   and `trust: "untrusted"`.
 * - Untrusted `source_text` propagates sticky `taint: "untrusted"` onto every affected `IngestedFact`
 *   and onto top-level `IngestedFactsResult.taint`.
 */

import {
  FORBIDDEN_PATH_SEGMENTS,
  isValidSensitivityTier,
  stableStringify,
} from "./predicates.js";
import { sha256Hex } from "./sha256.js";
import type {
  AdversarialRisk,
  CompileProbesOptions,
  ComposedKnowledgeBase,
  DeonticAtom,
  FactExtractionMethod,
  FactProvenanceSource,
  FactTaintLevel,
  FactTrustLevel,
  IngestedFact,
  IngestedFactsResult,
  IngestProbesOptions,
  ProbeAnswer,
  ProbeAnswers,
  ProbeBundle,
  ProbePrimitive,
  ProbeRoutingHint,
  ProbeSpec,
  SensitivityTier,
  TrustedDocumentPin,
  ValidationIssue,
} from "./types.js";
import {
  SENSITIVITY_ORDER,
  VALID_ADVERSARIAL_RISKS,
  VALID_PROBE_PRIMITIVES,
} from "./types.js";

const HEX64_RE = /^[0-9a-fA-F]{64}$/;

function isValidThreshold(val: unknown): val is number {
  return typeof val === "number" && Number.isFinite(val) && val >= 0 && val <= 1;
}

function hasValidThresholdPair(low: unknown, high: unknown): low is number {
  return isValidThreshold(low) && isValidThreshold(high) && low < high;
}

function hasForbiddenDotPath(dotPath: string): { invalid: boolean; blocked: boolean } {
  if (typeof dotPath !== "string" || dotPath.trim().length === 0) {
    return { invalid: true, blocked: false };
  }
  const segments = dotPath.split(".");
  if (segments.length === 0 || segments.some((s) => s.length === 0)) {
    return { invalid: true, blocked: false };
  }
  if (segments.some((s) => FORBIDDEN_PATH_SEGMENTS.has(s))) {
    return { invalid: true, blocked: true };
  }
  return { invalid: false, blocked: false };
}

function safeSetNestedPath(target: Record<string, unknown>, dotPath: string, value: unknown): void {
  const segments = dotPath.split(".");
  let cur: Record<string, unknown> = target;
  for (let i = 0; i < segments.length - 1; i++) {
    const seg = segments[i]!;
    if (FORBIDDEN_PATH_SEGMENTS.has(seg)) return;
    const existing = Object.hasOwn(cur, seg) ? cur[seg] : undefined;
    if (!existing || typeof existing !== "object" || Array.isArray(existing)) {
      cur[seg] = {};
    }
    cur = cur[seg] as Record<string, unknown>;
  }
  const leaf = segments[segments.length - 1]!;
  if (!FORBIDDEN_PATH_SEGMENTS.has(leaf)) {
    cur[leaf] = value;
  }
}

function normalizeWs(text: string): string {
  return text.replace(/\s+/g, " ").trim();
}

function resolveSensitivityTier(atom: DeonticAtom): SensitivityTier {
  return isValidSensitivityTier(atom.sensitivity_tier) ? atom.sensitivity_tier : "T0_public";
}

function resolveAdversarialRisk(atom: DeonticAtom, tier: SensitivityTier): AdversarialRisk {
  if (atom.adversarial_risk && VALID_ADVERSARIAL_RISKS.has(atom.adversarial_risk)) {
    return atom.adversarial_risk;
  }
  if (atom.sealed === true || atom.taint_escalate === true || tier === "T3_restricted") {
    return "high";
  }
  if (atom.require_deterministic_facts === true || tier === "T1_internal" || tier === "T2_personal") {
    return "medium";
  }
  return "low";
}

function resolveRoutingHint(atom: DeonticAtom, tier: SensitivityTier): ProbeRoutingHint {
  const outputs = atom.decision_outputs;
  if (outputs && typeof outputs === "object") {
    if (
      outputs.routing_hint === "local_only" ||
      outputs.model_route === "local_only" ||
      outputs.egress_allowed === false
    ) {
      return "local_only";
    }
  }
  return tier !== "T0_public" ? "local_only" : "external_allowed";
}

function resolvePrimitive(atom: DeonticAtom): ProbePrimitive {
  if (atom.probe_primitive && VALID_PROBE_PRIMITIVES.has(atom.probe_primitive)) {
    return atom.probe_primitive;
  }
  if (atom.source_span !== undefined) return "locate";
  if (atom.probe_rubric !== undefined) return "score";
  if (Array.isArray(atom.probe_choices) && atom.probe_choices.length > 0) return "choice";
  return "noul";
}

function resolveScoreContextField(atom: DeonticAtom): string | undefined {
  const metaField = atom.metadata?.context_field;
  if (typeof metaField === "string" && metaField.trim().length > 0) {
    const check = hasForbiddenDotPath(metaField.trim());
    if (!check.invalid && !check.blocked) return metaField.trim();
  }
  if (Array.isArray(atom.context_predicates) && atom.context_predicates.length === 1) {
    const pred = atom.context_predicates[0]!;
    if (["gt", "gte", "lt", "lte", "eq"].includes(pred.op)) {
      const check = hasForbiddenDotPath(pred.field);
      if (!check.invalid && !check.blocked) return pred.field;
    }
  }
  return undefined;
}

export function computeBundleSha256(bundle: ProbeBundle): string {
  const canonical = {
    schema_version: bundle.schema_version,
    kb_hash: bundle.kb_hash,
    probes: bundle.probes,
  };
  return sha256Hex(stableStringify(canonical));
}

export function computeIngestedSha256(ingested: IngestedFactsResult): string {
  return sha256Hex(stableStringify(ingested));
}

export function compileProbes(
  stack: ComposedKnowledgeBase,
  opts?: CompileProbesOptions,
): ProbeBundle {
  const atomFilter: Set<string> | null = Array.isArray(opts?.atom_ids)
    ? new Set(opts.atom_ids)
    : null;
  const sensitivityMax: SensitivityTier | undefined =
    opts?.sensitivity_max && isValidSensitivityTier(opts.sensitivity_max)
      ? opts.sensitivity_max
      : undefined;

  let defaultHigh = isValidThreshold(opts?.default_high_threshold)
    ? opts.default_high_threshold
    : 0.8;
  let defaultLow = isValidThreshold(opts?.default_low_threshold)
    ? opts.default_low_threshold
    : 0.2;
  if (!(defaultLow < defaultHigh)) {
    defaultHigh = 0.8;
    defaultLow = 0.2;
  }

  const probes: ProbeSpec[] = [];
  const atoms = Array.isArray(stack.atoms) ? stack.atoms : [];

  for (const atom of atoms) {
    if (atomFilter !== null && !atomFilter.has(atom.id)) continue;

    const tier = resolveSensitivityTier(atom);
    if (sensitivityMax && SENSITIVITY_ORDER[tier] > SENSITIVITY_ORDER[sensitivityMax]) continue;

    const factKeys: string[] = [];
    for (const fk of atom.required_facts ?? []) {
      if (typeof fk === "string" && fk.trim().length > 0) {
        factKeys.push(fk.trim());
      }
    }
    if (factKeys.length === 0) continue;

    const primitive = resolvePrimitive(atom);
    const risk = resolveAdversarialRisk(atom, tier);
    const routingHint = resolveRoutingHint(atom, tier);
    const requireDet = atom.require_deterministic_facts === true || atom.sealed === true;
    const highThreshold = isValidThreshold(atom.probe_thresholds?.high)
      ? atom.probe_thresholds.high
      : defaultHigh;
    const lowThreshold = isValidThreshold(atom.probe_thresholds?.low)
      ? atom.probe_thresholds.low
      : defaultLow;
    const effectiveLow = lowThreshold < highThreshold ? lowThreshold : defaultLow;
    const effectiveHigh = lowThreshold < highThreshold ? highThreshold : defaultHigh;
    const contextField = primitive === "score" ? resolveScoreContextField(atom) : undefined;

    for (const factKey of factKeys) {
      const probe: ProbeSpec = {
        probe_id: `${atom.id}::${factKey}`,
        atom_id: atom.id,
        fact_key: factKey,
        primitive,
        question: atom.observable_probe ?? atom.trigger_condition ?? `Verify fact '${factKey}' for ${atom.id}`,
        high_threshold: effectiveHigh,
        low_threshold: effectiveLow,
        sensitivity_tier: tier,
        adversarial_risk: risk,
        require_deterministic_facts: requireDet,
        routing_hint: routingHint,
        ...(primitive === "choice" && Array.isArray(atom.probe_choices)
          ? { choices: [...atom.probe_choices] }
          : {}),
        ...(primitive === "choice" && Array.isArray(atom.probe_positive_choices)
          ? { positive_choices: [...atom.probe_positive_choices] }
          : {}),
        ...(primitive === "score" && atom.probe_rubric ? { rubric: { ...atom.probe_rubric } } : {}),
        ...(primitive === "score" && contextField ? { context_field: contextField } : {}),
        ...(primitive === "locate" && atom.source_doc ? { source_doc_ref: atom.source_doc } : {}),
        ...(primitive === "locate" && typeof atom.verbatim_quote === "string" && atom.verbatim_quote.trim().length > 0
          ? { expected_quote: atom.verbatim_quote }
          : {}),
      };
      probes.push(probe);
    }
  }

  probes.sort((a, b) => a.probe_id.localeCompare(b.probe_id));

  return {
    schema_version: "1.0.0",
    kb_hash: stack.kb_hash,
    probes,
  };
}

function findMatchingTrustedPin(
  sourceSha256: string,
  sourceDocRef: string | undefined,
  pins: readonly TrustedDocumentPin[] | undefined,
): TrustedDocumentPin | null {
  if (!Array.isArray(pins) || pins.length === 0) return null;
  const targetHash = sourceSha256.toLowerCase();
  for (const pin of pins) {
    if (!pin || typeof pin.sha256 !== "string") continue;
    const pinHash = pin.sha256.trim().toLowerCase();
    if (!HEX64_RE.test(pinHash) || pinHash !== targetHash) continue;
    if (pin.doc_id && sourceDocRef && pin.doc_id !== sourceDocRef) continue;
    return pin;
  }
  return null;
}

export function ingestProbes(
  bundle: ProbeBundle,
  answers: ProbeAnswers,
  opts?: IngestProbesOptions,
): IngestedFactsResult {
  const issues: ValidationIssue[] = [];
  const worldFacts: Record<string, IngestedFact> = {};
  const contextValues: Record<string, unknown> = {};
  const rejectedProbeIds = new Set<string>();
  const bundleProbes = Array.isArray(bundle?.probes) ? bundle.probes : [];

  if (answers?.kb_hash && answers.kb_hash !== bundle.kb_hash) {
    issues.push({
      severity: "error",
      code: "KB_HASH_MISMATCH",
      message: `ProbeAnswers kb_hash '${answers.kb_hash}' does not match bundle kb_hash '${bundle.kb_hash}'.`,
    });
    return {
      kb_hash: bundle.kb_hash,
      taint: "untrusted",
      world_facts: worldFacts,
      context_values: contextValues,
      issues,
      rejected_probe_ids: bundleProbes.map((p) => p.probe_id).sort(),
    };
  }

  const answersMap: Record<string, ProbeAnswer> =
    answers && answers.answers && typeof answers.answers === "object" && !Array.isArray(answers.answers)
      ? answers.answers
      : {};

  const trustedPins = opts?.trustedPins ?? opts?.trusted_pins ?? [];
  const hasSourceText = typeof opts?.source_text === "string" && opts.source_text.length > 0;
  const sourceTextSha256 = hasSourceText ? sha256Hex(opts!.source_text!) : undefined;
  const sourceTextExplicitlyUntrusted = opts?.source_text_trust === "untrusted";

  let overallTaint: FactTaintLevel = sourceTextExplicitlyUntrusted ? "untrusted" : "clean";

  // Check if source_text was provided without ANY matching host TrustedDocumentPin
  if (hasSourceText && sourceTextSha256) {
    const anyPinMatchesSource = trustedPins.some(
      (p) => typeof p?.sha256 === "string" && p.sha256.trim().toLowerCase() === sourceTextSha256,
    );
    if (!anyPinMatchesSource) {
      overallTaint = "untrusted";
    }
  }

  const conflictedFactKeys = new Set<string>();
  const factProbeIds = new Map<string, Set<string>>();

  const makeFact = (
    probe: ProbeSpec,
    value: boolean | "unknown",
    extraction: FactExtractionMethod,
    trust: FactTrustLevel,
    taint: FactTaintLevel,
    extra?: Partial<IngestedFact>,
  ): IngestedFact => {
    const source: FactProvenanceSource =
      extraction === "byte_verified" && trust === "trusted_pinned" ? "deterministic" : "advisory";
    if (taint === "untrusted" || trust === "untrusted") {
      overallTaint = "untrusted";
    }
    return {
      value,
      source,
      extraction,
      trust,
      taint,
      probe_id: probe.probe_id,
      primitive: probe.primitive,
      sensitivity_tier: isValidSensitivityTier(probe.sensitivity_tier)
        ? probe.sensitivity_tier
        : "T0_public",
      adversarial_risk: VALID_ADVERSARIAL_RISKS.has(probe.adversarial_risk)
        ? probe.adversarial_risk
        : "medium",
      ...extra,
    };
  };

  for (const probe of bundleProbes) {
    const fkCheck = hasForbiddenDotPath(probe.fact_key);
    if (fkCheck.blocked || fkCheck.invalid) {
      rejectedProbeIds.add(probe.probe_id);
      issues.push({
        severity: "error",
        code: fkCheck.blocked ? "BLOCKED_PROTOTYPE_PATH" : "INVALID_FACT_KEY",
        atom_id: probe.atom_id,
        message: `Probe '${probe.probe_id}' has invalid/blocked fact_key '${probe.fact_key}'.`,
      });
      continue;
    }

    const answer = Object.hasOwn(answersMap, probe.probe_id)
      ? answersMap[probe.probe_id]
      : undefined;

    let nextFact: IngestedFact;

    if (!answer || typeof answer !== "object") {
      nextFact = makeFact(probe, "unknown", "advisory", "untrusted", "untrusted");
    } else if (answer.primitive !== undefined && answer.primitive !== probe.primitive) {
      rejectedProbeIds.add(probe.probe_id);
      issues.push({
        severity: "error",
        code: "PRIMITIVE_MISMATCH",
        atom_id: probe.atom_id,
        message: `Probe '${probe.probe_id}' expected primitive '${probe.primitive}', got '${String(answer.primitive)}'.`,
      });
      nextFact = makeFact(probe, "unknown", "advisory", "untrusted", "untrusted", {
        rejection_reason: "PRIMITIVE_MISMATCH",
      });
    } else if (!hasValidThresholdPair(probe.low_threshold, probe.high_threshold)) {
      rejectedProbeIds.add(probe.probe_id);
      issues.push({
        severity: "error",
        code: "INVALID_PROBE_THRESHOLDS",
        atom_id: probe.atom_id,
        message: `Probe '${probe.probe_id}' has invalid threshold pair [${probe.low_threshold}, ${probe.high_threshold}].`,
      });
      nextFact = makeFact(probe, "unknown", "advisory", "untrusted", "untrusted", {
        rejection_reason: "INVALID_PROBE_THRESHOLDS",
      });
    } else {
      switch (probe.primitive) {
        case "noul": {
          const p = answer.probability;
          if (typeof p !== "number" || !Number.isFinite(p) || p < 0 || p > 1) {
            rejectedProbeIds.add(probe.probe_id);
            issues.push({
              severity: "error",
              code: "INVALID_NOUL_PROBABILITY",
              atom_id: probe.atom_id,
              message: `Probe '${probe.probe_id}' probability must be finite in [0, 1].`,
            });
            nextFact = makeFact(probe, "unknown", "advisory", "untrusted", "untrusted", {
              rejection_reason: "INVALID_NOUL_PROBABILITY",
            });
          } else {
            const val: boolean | "unknown" =
              p >= probe.high_threshold ? true : p <= probe.low_threshold ? false : "unknown";
            nextFact = makeFact(probe, val, "advisory", "untrusted", "untrusted", {
              confidence: p,
            });
          }
          break;
        }

        case "choice": {
          const dist = answer.distribution;
          const allowedChoices = Array.isArray(probe.choices) ? probe.choices : [];
          const positiveChoices =
            Array.isArray(probe.positive_choices) && probe.positive_choices.length > 0
              ? probe.positive_choices
              : Array.isArray(answer.positive_choices)
                ? answer.positive_choices
                : [];
          if (dist && typeof dist === "object" && !Array.isArray(dist)) {
            let bestChoice = "";
            let bestProb = -1;
            let sum = 0;
            let validDist = true;
            for (const [k, v] of Object.entries(dist)) {
              if (typeof v !== "number" || !Number.isFinite(v) || v < 0 || v > 1) {
                validDist = false;
                break;
              }
              if (allowedChoices.length > 0 && !allowedChoices.includes(k)) {
                validDist = false;
                break;
              }
              sum += v;
              if (v > bestProb) {
                bestProb = v;
                bestChoice = k;
              }
            }
            if (!validDist || sum <= 0 || Math.abs(sum - 1) > 0.05) {
              rejectedProbeIds.add(probe.probe_id);
              issues.push({
                severity: "error",
                code: "INVALID_CHOICE_DISTRIBUTION",
                atom_id: probe.atom_id,
                message: `Probe '${probe.probe_id}' has invalid choice distribution.`,
              });
              nextFact = makeFact(probe, "unknown", "advisory", "untrusted", "untrusted", {
                rejection_reason: "INVALID_CHOICE_DISTRIBUTION",
              });
            } else {
              const val: boolean | "unknown" =
                bestProb >= probe.high_threshold
                  ? positiveChoices.includes(bestChoice)
                  : "unknown";
              nextFact = makeFact(probe, val, "advisory", "untrusted", "untrusted", {
                confidence: bestProb,
              });
            }
          } else if (typeof answer.selected_choice === "string") {
            const conf = answer.confidence ?? 0;
            if (
              !Number.isFinite(conf) ||
              conf < 0 ||
              conf > 1 ||
              (allowedChoices.length > 0 && !allowedChoices.includes(answer.selected_choice))
            ) {
              rejectedProbeIds.add(probe.probe_id);
              issues.push({
                severity: "error",
                code: "INVALID_CHOICE_ANSWER",
                atom_id: probe.atom_id,
                message: `Probe '${probe.probe_id}' has invalid selected_choice or confidence.`,
              });
              nextFact = makeFact(probe, "unknown", "advisory", "untrusted", "untrusted", {
                rejection_reason: "INVALID_CHOICE_ANSWER",
              });
            } else {
              const val: boolean | "unknown" =
                conf >= probe.high_threshold
                  ? positiveChoices.includes(answer.selected_choice)
                  : "unknown";
              nextFact = makeFact(probe, val, "advisory", "untrusted", "untrusted", {
                confidence: conf,
              });
            }
          } else {
            rejectedProbeIds.add(probe.probe_id);
            issues.push({
              severity: "error",
              code: "MISSING_CHOICE_PAYLOAD",
              atom_id: probe.atom_id,
              message: `Probe '${probe.probe_id}' requires distribution or selected_choice.`,
            });
            nextFact = makeFact(probe, "unknown", "advisory", "untrusted", "untrusted", {
              rejection_reason: "MISSING_CHOICE_PAYLOAD",
            });
          }
          break;
        }

        case "score": {
          const rubric = probe.rubric;
          const score = answer.score;
          if (
            !rubric ||
            typeof score !== "number" ||
            !Number.isFinite(score) ||
            score < rubric.min ||
            score > rubric.max
          ) {
            rejectedProbeIds.add(probe.probe_id);
            issues.push({
              severity: "error",
              code: "INVALID_SCORE_PAYLOAD",
              atom_id: probe.atom_id,
              message: `Probe '${probe.probe_id}' score is missing or outside rubric bounds.`,
            });
            nextFact = makeFact(probe, "unknown", "advisory", "untrusted", "untrusted", {
              rejection_reason: "INVALID_SCORE_PAYLOAD",
            });
          } else {
            const passed = score >= rubric.pass_threshold;
            if (probe.context_field) {
              const cfCheck = hasForbiddenDotPath(probe.context_field);
              if (!cfCheck.blocked && !cfCheck.invalid) {
                safeSetNestedPath(contextValues, probe.context_field, score);
              }
            }
            nextFact = makeFact(probe, passed, "advisory", "untrusted", "untrusted", {
              confidence: answer.confidence,
            });
          }
          break;
        }

        case "locate": {
          if (!hasSourceText || !sourceTextSha256) {
            rejectedProbeIds.add(probe.probe_id);
            issues.push({
              severity: "error",
              code: "MISSING_LOCATE_SOURCE_TEXT",
              atom_id: probe.atom_id,
              message: `Locate probe '${probe.probe_id}' requires source_text for span verification.`,
            });
            nextFact = makeFact(probe, "unknown", "advisory", "untrusted", "untrusted", {
              rejection_reason: "MISSING_LOCATE_SOURCE_TEXT",
            });
            break;
          }

          const start = answer.start;
          const end = answer.end;
          if (
            typeof start !== "number" ||
            typeof end !== "number" ||
            !Number.isInteger(start) ||
            !Number.isInteger(end) ||
            start < 0 ||
            start >= end ||
            end > opts!.source_text!.length
          ) {
            rejectedProbeIds.add(probe.probe_id);
            issues.push({
              severity: "error",
              code: "LOCATE_SPAN_OUT_OF_BOUNDS",
              atom_id: probe.atom_id,
              message: `Probe '${probe.probe_id}' locate span [${String(start)}, ${String(end)}) is out of bounds.`,
            });
            nextFact = makeFact(probe, "unknown", "advisory", "untrusted", "untrusted", {
              rejection_reason: "LOCATE_SPAN_OUT_OF_BOUNDS",
            });
            break;
          }

          if (answer.confidence !== undefined) {
            if (
              typeof answer.confidence !== "number" ||
              !Number.isFinite(answer.confidence) ||
              answer.confidence < 0 ||
              answer.confidence > 1
            ) {
              rejectedProbeIds.add(probe.probe_id);
              issues.push({
                severity: "error",
                code: "INVALID_LOCATE_CONFIDENCE",
                atom_id: probe.atom_id,
                message: `Probe '${probe.probe_id}' locate confidence must be in [0, 1].`,
              });
              nextFact = makeFact(probe, "unknown", "advisory", "untrusted", "untrusted", {
                rejection_reason: "INVALID_LOCATE_CONFIDENCE",
              });
              break;
            }
            if (answer.confidence < probe.high_threshold) {
              nextFact = makeFact(probe, "unknown", "advisory", "untrusted", "untrusted", {
                confidence: answer.confidence,
                verified_span: [start, end],
              });
              break;
            }
          }

          const actualSlice = opts!.source_text!.slice(start, end);
          if (answer.extracted_text !== undefined && actualSlice !== answer.extracted_text) {
            rejectedProbeIds.add(probe.probe_id);
            issues.push({
              severity: "error",
              code: "LOCATE_EXTRACTED_TEXT_MISMATCH",
              atom_id: probe.atom_id,
              message: `Probe '${probe.probe_id}' locate slice does not match answer.extracted_text.`,
            });
            nextFact = makeFact(probe, "unknown", "advisory", "untrusted", "untrusted", {
              rejection_reason: "LOCATE_EXTRACTED_TEXT_MISMATCH",
            });
            break;
          }

          const expectedQuote = probe.expected_quote;
          const hasExpectedQuote =
            typeof expectedQuote === "string" && expectedQuote.trim().length > 0;

          if (!hasExpectedQuote) {
            // Security fix (c): Unquoted locate is ALWAYS clamped to extraction: "advisory"
            issues.push({
              severity: "warning",
              code: "UNQUOTED_LOCATE_CLAMPED_ADVISORY",
              atom_id: probe.atom_id,
              message: `Locate probe '${probe.probe_id}' has no expected_quote; clamped to extraction='advisory' and trust='untrusted'.`,
            });
            nextFact = makeFact(probe, true, "advisory", "untrusted", "untrusted", {
              confidence: answer.confidence ?? 1.0,
              verified_span: [start, end],
            });
            break;
          }

          const quoteMatches =
            opts?.strict_locate !== false
              ? actualSlice === expectedQuote
              : normalizeWs(actualSlice) === normalizeWs(expectedQuote);
          if (!quoteMatches) {
            rejectedProbeIds.add(probe.probe_id);
            issues.push({
              severity: "error",
              code: "LOCATE_EXPECTED_QUOTE_MISMATCH",
              atom_id: probe.atom_id,
              message: `Probe '${probe.probe_id}' locate span slice does not match expected_quote.`,
            });
            nextFact = makeFact(probe, "unknown", "advisory", "untrusted", "untrusted", {
              rejection_reason: "LOCATE_EXPECTED_QUOTE_MISMATCH",
            });
            break;
          }

          // Byte-exact quoted match succeeded; check host TrustedDocumentPin registry!
          const matchedPin = sourceTextExplicitlyUntrusted
            ? null
            : findMatchingTrustedPin(sourceTextSha256, probe.source_doc_ref, trustedPins);

          if (matchedPin) {
            nextFact = makeFact(probe, true, "byte_verified", "trusted_pinned", "clean", {
              pin_sha256: sourceTextSha256,
              confidence: answer.confidence ?? 1.0,
              verified_span: [start, end],
            });
          } else {
            // Untrusted source_text: byte_verified extraction, but untrusted & sticky taint!
            issues.push({
              severity: "warning",
              code: "UNTRUSTED_SOURCE_TEXT_PIN_MISSING",
              atom_id: probe.atom_id,
              message: `Locate probe '${probe.probe_id}' verified quote on untrusted/unpinned source_text (sha256=${sourceTextSha256.slice(0, 12)}...); downgraded to trust='untrusted' with sticky taint.`,
            });
            nextFact = makeFact(probe, true, "byte_verified", "untrusted", "untrusted", {
              pin_sha256: sourceTextSha256,
              confidence: answer.confidence ?? 1.0,
              verified_span: [start, end],
            });
          }
          break;
        }
      }
    }

    let seenProbesForFact = factProbeIds.get(probe.fact_key);
    if (!seenProbesForFact) {
      seenProbesForFact = new Set<string>();
      factProbeIds.set(probe.fact_key, seenProbesForFact);
    }
    seenProbesForFact.add(probe.probe_id);

    if (conflictedFactKeys.has(probe.fact_key)) {
      rejectedProbeIds.add(probe.probe_id);
      continue;
    }

    if (Object.hasOwn(worldFacts, probe.fact_key)) {
      const prev = worldFacts[probe.fact_key]!;
      if (prev.value === nextFact.value) {
        const mergedExtraction: FactExtractionMethod =
          prev.extraction === "byte_verified" && nextFact.extraction === "byte_verified"
            ? "byte_verified"
            : "advisory";
        const mergedTrust: FactTrustLevel =
          prev.trust === "trusted_pinned" && nextFact.trust === "trusted_pinned"
            ? "trusted_pinned"
            : "untrusted";
        const mergedTaint: FactTaintLevel =
          prev.taint === "untrusted" || nextFact.taint === "untrusted" ? "untrusted" : "clean";
        worldFacts[probe.fact_key] = {
          ...nextFact,
          extraction: mergedExtraction,
          trust: mergedTrust,
          taint: mergedTaint,
          source:
            mergedExtraction === "byte_verified" && mergedTrust === "trusted_pinned"
              ? "deterministic"
              : "advisory",
        };
      } else {
        conflictedFactKeys.add(probe.fact_key);
        for (const pid of seenProbesForFact) rejectedProbeIds.add(pid);
        overallTaint = "untrusted";
        issues.push({
          severity: "error",
          code: "FACT_KEY_CONFLICT",
          atom_id: probe.atom_id,
          message: `Conflicting probe values for fact_key '${probe.fact_key}'; failing closed to unknown.`,
        });
        worldFacts[probe.fact_key] = makeFact(
          probe,
          "unknown",
          "advisory",
          "untrusted",
          "untrusted",
          { rejection_reason: "FACT_KEY_CONFLICT" },
        );
      }
    } else {
      worldFacts[probe.fact_key] = nextFact;
    }
  }

  // Propagate sticky untrusted taint across all facts if source_text was untrusted
  if (overallTaint === "untrusted") {
    for (const fk of Object.keys(worldFacts)) {
      const entry = worldFacts[fk]!;
      if (entry.taint !== "untrusted" && hasSourceText && sourceTextExplicitlyUntrusted) {
        worldFacts[fk] = {
          ...entry,
          trust: "untrusted",
          taint: "untrusted",
          source: "advisory",
        };
      }
    }
  }

  return {
    kb_hash: bundle.kb_hash,
    taint: overallTaint,
    world_facts: worldFacts,
    context_values: contextValues,
    issues,
    rejected_probe_ids: [...rejectedProbeIds].sort(),
  };
}

export type {
  CompileProbesOptions,
  IngestedFact,
  IngestedFactsResult,
  IngestProbesOptions,
  ProbeAnswer,
  ProbeAnswers,
  ProbeBundle,
  ProbePrimitive,
  ProbeRoutingHint,
  ProbeRubric,
  ProbeSpec,
  TrustedDocumentPin,
} from "./types.js";
