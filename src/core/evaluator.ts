import {
  computeSuperClasses,
  detectOntologyCycles,
  detectPriorityCycles,
  hasPriorityOver,
} from "./ontology.js";
import {
  FORBIDDEN_PATH_SEGMENTS,
  evaluateAtomPredicates,
  extractTaintTags,
  isRequestTainted,
  isValidSensitivityTier,
  maxSensitivityTier,
  parseStrictIso8601,
  type PredicateFallbackTopLevel,
  stableStringify,
} from "./predicates.js";
import type {
  ComposedKnowledgeBase,
  DeonticAtom,
  DeonticVerdict,
  DomainOntology,
  EvaluateOptions,
  EvaluateRequest,
  EvaluateResult,
  EvaluationContextMeta,
  ExecutionDecision,
  HitPolicy,
  PresentedCredential,
  RequestTrust,
  SensitivityTier,
  StructuredFactValue,
  TrustedDocumentPin,
  UnresolvedPolicy,
} from "./types.js";
import { VERDICT_RANK } from "./types.js";

const HEX64_RE = /^[0-9a-fA-F]{64}$/;

export function elevateVerdict(a: DeonticVerdict, b: DeonticVerdict): DeonticVerdict {
  return VERDICT_RANK[b] > VERDICT_RANK[a] ? b : a;
}

export function resolveExecutionDecision(
  verdict: DeonticVerdict,
  unresolvedPolicy: UnresolvedPolicy,
): ExecutionDecision {
  switch (verdict) {
    case "deny":
      return "deny";
    case "unresolved":
      return unresolvedPolicy === "force_ask" ? "force_ask" : "deny";
    case "force_ask":
      return "force_ask";
    case "ask":
      return "ask";
    case "allow":
      return "allow";
  }
}

export function buildTrustedPinSet(pins?: readonly TrustedDocumentPin[]): ReadonlySet<string> {
  const out = new Set<string>();
  if (!Array.isArray(pins)) return out;
  for (const pin of pins) {
    if (pin && typeof pin.sha256 === "string") {
      const norm = pin.sha256.trim().toLowerCase();
      if (HEX64_RE.test(norm)) {
        out.add(norm);
      }
    }
  }
  return out;
}

export interface EvaluatedFactResult {
  value: boolean | "unknown";
  rejectedReason?: string;
  untrustedTaint: boolean;
}

/**
 * Core deterministic provenance verifier.
 * Enforces that ANY fact satisfying `require_deterministic_facts: true` or `sealed: true`
 * carries `extraction === "byte_verified" && trust === "trusted_pinned"` with a `pin_sha256`
 * present in the host-supplied `TrustedDocumentPin[]` registry.
 */
export function evaluateWorldFactForAtom(
  raw: unknown,
  requireDeterministic: boolean,
  trustedPinSet: ReadonlySet<string>,
): EvaluatedFactResult {
  if (raw === undefined || raw === null) {
    return { value: "unknown", untrustedTaint: false };
  }

  if (raw === true || raw === false || raw === "unknown") {
    if (requireDeterministic) {
      return {
        value: "unknown",
        rejectedReason: "unpinned_primitive_fact",
        untrustedTaint: true,
      };
    }
    return { value: raw, untrustedTaint: false };
  }

  if (typeof raw === "object" && !Array.isArray(raw)) {
    const factObj = raw as StructuredFactValue;
    const rawVal = Object.hasOwn(factObj, "value") ? factObj.value : undefined;
    const parsedVal: boolean | "unknown" =
      rawVal === true || rawVal === false || rawVal === "unknown" ? rawVal : "unknown";
    const untrustedTaint = factObj.taint === "untrusted" || factObj.trust === "untrusted";

    if (requireDeterministic) {
      const hasByteVerified =
        Object.hasOwn(factObj, "extraction") && factObj.extraction === "byte_verified";
      const hasTrustedPinned =
        Object.hasOwn(factObj, "trust") && factObj.trust === "trusted_pinned";
      const rawPin =
        Object.hasOwn(factObj, "pin_sha256") && typeof factObj.pin_sha256 === "string"
          ? factObj.pin_sha256.trim().toLowerCase()
          : "";
      const hasValidHostPin = rawPin.length === 64 && trustedPinSet.has(rawPin);

      if (!hasByteVerified || !hasTrustedPinned || !hasValidHostPin) {
        return {
          value: "unknown",
          rejectedReason: !hasByteVerified
            ? "extraction_not_byte_verified"
            : !hasTrustedPinned
              ? "trust_not_trusted_pinned"
              : "pin_sha256_not_in_host_registry",
          untrustedTaint: true,
        };
      }
    }

    return { value: parsedVal, untrustedTaint };
  }

  return { value: "unknown", untrustedTaint: true };
}

export function hasUntrustedWorldFacts(worldFacts: Record<string, unknown> | undefined): string[] {
  const taintedKeys: string[] = [];
  if (!worldFacts || typeof worldFacts !== "object" || Array.isArray(worldFacts)) {
    return taintedKeys;
  }
  for (const key of Object.keys(worldFacts)) {
    if (FORBIDDEN_PATH_SEGMENTS.has(key)) continue;
    const raw = worldFacts[key];
    if (raw && typeof raw === "object" && !Array.isArray(raw)) {
      const obj = raw as StructuredFactValue;
      if (obj.taint === "untrusted" || obj.trust === "untrusted") {
        taintedKeys.push(key);
      }
    }
  }
  return taintedKeys;
}

function getOntologyFromStack(stack: ComposedKnowledgeBase): DomainOntology {
  if (stack.ontology && typeof stack.ontology === "object") {
    return stack.ontology;
  }
  return {
    schema_version: "3.0.0",
    ontology_id: "composed",
    title: "Composed Ontology",
    namespace_prefix: stack.namespace_prefixes?.[0]?.prefix ?? "core",
    namespace_iri: stack.namespace_prefixes?.[0]?.iri ?? "urn:deontic:core#",
    classes: stack.merged_classes ?? {},
    trusted_issuers: stack.merged_trusted_issuers ?? {},
  };
}

function filterTrustedCredentials(
  credentials: PresentedCredential[] | undefined,
  ontology: DomainOntology,
  nowMs: number,
): {
  trustedCreds: PresentedCredential[];
  rejectedCreds: Array<{ issuer: string; role: string; reason: string }>;
} {
  const trustedCreds: PresentedCredential[] = [];
  const rejectedCreds: Array<{ issuer: string; role: string; reason: string }> = [];
  if (!Array.isArray(credentials) || credentials.length === 0) {
    return { trustedCreds, rejectedCreds };
  }

  const trustedIssuers = ontology.trusted_issuers ?? {};
  const trustedEntries = Object.entries(trustedIssuers);

  for (const rawCred of credentials) {
    if (
      !rawCred ||
      typeof rawCred !== "object" ||
      typeof rawCred.issuer !== "string" ||
      rawCred.issuer.trim() === "" ||
      typeof rawCred.role !== "string" ||
      rawCred.role.trim() === ""
    ) {
      const maybeObj = rawCred as unknown as Record<string, unknown> | null | undefined;
      rejectedCreds.push({
        issuer: String(maybeObj?.issuer ?? ""),
        role: String(maybeObj?.role ?? ""),
        reason: "malformed_credential",
      });
      continue;
    }

    if (Object.hasOwn(rawCred, "expires_at") && rawCred.expires_at !== undefined) {
      const expMs = parseStrictIso8601(rawCred.expires_at);
      if (expMs === null) {
        rejectedCreds.push({
          issuer: rawCred.issuer,
          role: rawCred.role,
          reason: "malformed_expires_at",
        });
        continue;
      }
      if (expMs <= nowMs) {
        rejectedCreds.push({
          issuer: rawCred.issuer,
          role: rawCred.role,
          reason: "expired",
        });
        continue;
      }
    }

    const matchedIssuer = trustedEntries.find(
      ([key, def]) =>
        (key === rawCred.issuer || def.did === rawCred.issuer) &&
        Array.isArray(def.roles) &&
        def.roles.includes(rawCred.role),
    );
    if (!matchedIssuer) {
      rejectedCreds.push({
        issuer: rawCred.issuer,
        role: rawCred.role,
        reason: "untrusted_issuer_or_unauthorized_role",
      });
      continue;
    }

    trustedCreds.push(rawCred);
  }

  return { trustedCreds, rejectedCreds };
}

function hasTrustedCredentialForRole(
  role: string | undefined,
  trustedCreds: PresentedCredential[],
  ontology: DomainOntology,
): boolean {
  if (!role) return true;
  const issuers = ontology.trusted_issuers ?? {};
  const namedIssuer = Object.hasOwn(issuers, role) ? issuers[role] : undefined;
  if (namedIssuer) {
    return trustedCreds.some(
      (cred) =>
        (cred.issuer === role || cred.issuer === namedIssuer.did) &&
        Array.isArray(namedIssuer.roles) &&
        namedIssuer.roles.includes(cred.role),
    );
  }
  return trustedCreds.some((cred) => cred.role === role);
}

function atomMatchesScope(
  atom: DeonticAtom,
  actionClasses: Set<string>,
  resourceClasses: Set<string>,
): boolean {
  if (!atom.target_action_class && !atom.target_resource_class) return false;
  const actionOk = !atom.target_action_class || actionClasses.has(atom.target_action_class);
  const resourceOk = !atom.target_resource_class || resourceClasses.has(atom.target_resource_class);
  return actionOk && resourceOk;
}

interface ConditionEvalResult {
  status: "satisfied" | "unsatisfied" | "unresolved";
  missing: string[];
  triggeredUntrustedTaint: boolean;
}

function evaluateAtomConditions(
  atom: DeonticAtom,
  worldFacts: Record<string, unknown>,
  context: Record<string, unknown>,
  fallbackTopLevel: PredicateFallbackTopLevel,
  trustedPinSet: ReadonlySet<string>,
  rejectedAdvisoryFacts: Set<string>,
  priorityTrace: string[],
): ConditionEvalResult {
  const predResult = evaluateAtomPredicates(atom.context_predicates, context, fallbackTopLevel);
  if (predResult.status === "unsatisfied") {
    return { status: "unsatisfied", missing: [], triggeredUntrustedTaint: false };
  }

  const requireDeterministic = atom.require_deterministic_facts === true || atom.sealed === true;
  const missing: string[] = [...predResult.missing];
  let explicitlyFalse = false;
  let triggeredUntrustedTaint = false;

  for (const factKey of atom.required_facts ?? []) {
    const raw = Object.hasOwn(worldFacts, factKey) ? worldFacts[factKey] : undefined;
    const evaluated = evaluateWorldFactForAtom(raw, requireDeterministic, trustedPinSet);

    if (evaluated.untrustedTaint) {
      triggeredUntrustedTaint = true;
    }
    if (evaluated.rejectedReason) {
      rejectedAdvisoryFacts.add(factKey);
      priorityTrace.push(`advisory_fact_rejected:${atom.id}:${factKey}:${evaluated.rejectedReason}`);
    }

    if (evaluated.value === false) {
      explicitlyFalse = true;
    } else if (evaluated.value !== true) {
      missing.push(factKey);
    }
  }

  if (explicitlyFalse) {
    return { status: "unsatisfied", missing: [], triggeredUntrustedTaint };
  }
  if (missing.length > 0) {
    return { status: "unresolved", missing, triggeredUntrustedTaint };
  }
  return { status: "satisfied", missing: [], triggeredUntrustedTaint };
}

export function reduceDecisionOutputs(
  contributingAtoms: DeonticAtom[],
  priorityMap: Map<string, string[]>,
  defaultHitPolicy: HitPolicy,
  priorityTrace: string[],
  unresolvedFacts: Set<string>,
): { decisionOutputs: Record<string, unknown>; conflicted: boolean } {
  const dedupedAtoms: DeonticAtom[] = [];
  const seenAtomIds = new Set<string>();
  for (const atom of contributingAtoms) {
    if (!seenAtomIds.has(atom.id)) {
      seenAtomIds.add(atom.id);
      dedupedAtoms.push(atom);
    }
  }

  const keySet = new Set<string>();
  for (const atom of dedupedAtoms) {
    if (atom.decision_outputs && typeof atom.decision_outputs === "object") {
      for (const k of Object.keys(atom.decision_outputs)) {
        if (FORBIDDEN_PATH_SEGMENTS.has(k)) continue;
        keySet.add(k);
      }
    }
  }

  const sortedKeys = [...keySet].sort();
  const decisionOutputs: Record<string, unknown> = {};
  let conflicted = false;

  for (const k of sortedKeys) {
    const entries: Array<{ atom: DeonticAtom; value: unknown; policy: HitPolicy }> = [];
    for (const atom of dedupedAtoms) {
      if (atom.decision_outputs && Object.hasOwn(atom.decision_outputs, k)) {
        const val = atom.decision_outputs[k];
        if (val !== undefined) {
          const policy = atom.output_hit_policy ?? defaultHitPolicy;
          entries.push({ atom, value: val, policy });
        }
      }
    }
    if (entries.length === 0) continue;

    const effectivePolicy: HitPolicy = entries.some((e) => e.policy === "priority")
      ? "priority"
      : "collect";

    if (effectivePolicy === "collect") {
      const sortedEntries = [...entries].sort((a, b) => a.atom.id.localeCompare(b.atom.id));
      const collected: unknown[] = [];
      const seenValues = new Set<string>();
      for (const entry of sortedEntries) {
        const items = Array.isArray(entry.value) ? entry.value : [entry.value];
        for (const item of items) {
          const sig = stableStringify(item);
          if (!seenValues.has(sig)) {
            seenValues.add(sig);
            collected.push(item);
          }
        }
      }
      Object.defineProperty(decisionOutputs, k, {
        value: collected,
        enumerable: true,
        configurable: true,
        writable: true,
      });
    } else {
      const maximal = entries.filter(
        (e1) =>
          !entries.some(
            (e2) => e2.atom.id !== e1.atom.id && hasPriorityOver(e2.atom.id, e1.atom.id, priorityMap),
          ),
      );
      const uniqueMap = new Map<string, unknown>();
      for (const m of maximal) {
        const sig = stableStringify(m.value);
        if (!uniqueMap.has(sig)) {
          uniqueMap.set(sig, m.value);
        }
      }
      if (uniqueMap.size === 1) {
        const firstVal = uniqueMap.values().next().value;
        Object.defineProperty(decisionOutputs, k, {
          value: firstVal,
          enumerable: true,
          configurable: true,
          writable: true,
        });
        const winnerIds = maximal.map((m) => m.atom.id).sort().join(",");
        priorityTrace.push(`decision_output_priority:${k}=${winnerIds}`);
      } else {
        conflicted = true;
        const conflictingIds = maximal.map((m) => m.atom.id).sort().join("<>");
        priorityTrace.push(`priority_output_conflict:${k}:${conflictingIds}`);
        unresolvedFacts.add(`priority_output_conflict:${k}`);
      }
    }
  }

  return { decisionOutputs, conflicted };
}

export function evaluateDeonticRequest(
  req: EvaluateRequest,
  stack: ComposedKnowledgeBase,
  opts?: EvaluateOptions,
): EvaluateResult {
  const kbHash = typeof stack.kb_hash === "string" ? stack.kb_hash : "";
  const rawUnresolvedPolicy = opts?.unresolved_policy ?? stack.default_unresolved_policy ?? "deny";
  const unresolvedPolicy: UnresolvedPolicy =
    rawUnresolvedPolicy === "force_ask" ? "force_ask" : "deny";

  const rawHitPolicy = opts?.hit_policy ?? opts?.default_hit_policy ?? stack.default_hit_policy ?? "collect";
  const defaultHitPolicy: HitPolicy = rawHitPolicy === "priority" ? "priority" : "collect";
  const trustedPinSet = buildTrustedPinSet(opts?.trustedPins ?? opts?.trusted_pins);

  const ontology = getOntologyFromStack(stack);
  const atoms = Array.isArray(stack.atoms) ? stack.atoms : [];

  const failClosed = (
    traceEntries: string[],
    metaOverrides?: Partial<EvaluationContextMeta>,
  ): EvaluateResult => ({
    verdict: "deny",
    execution_decision: "deny",
    matched_rule_ids: [],
    priority_trace: traceEntries,
    issued_obligations: [],
    waived_by_dispensation: [],
    active_ctd_duties: [],
    unresolved_facts: [],
    rejected_advisory_facts: [],
    decision_outputs: {},
    kb_hash: kbHash,
    taint_escalated: false,
    blocking_atom_ids: [],
    sealed_blocked: false,
    sealed_atom_ids: [],
    rejected_permissions: [],
    applied_overrides: [],
    evaluation_meta: {
      subject: typeof req?.subject === "string" ? req.subject : "",
      action: typeof req?.action === "string" ? req.action.trim() : "",
      resource: typeof req?.resource === "string" ? req.resource.trim() : "",
      action_classes: [],
      resource_classes: [],
      rejected_credentials: [],
      overridden_prohibitions: [],
      blocked_permissions: [],
      taint_escalations: [],
      tainted: false,
      request_trust: opts?.requestTrust ?? opts?.request_trust ?? "trusted",
      ...metaOverrides,
    },
  });

  // Phase 1: Fail-Closed Structural & Temporal Pre-Checks
  for (const m of stack.manifests ?? []) {
    if (m.version_status === "quarantined_poison") {
      return failClosed([`quarantined_poison_fail_closed:manifest:${m.pack_id ?? "unknown"}`]);
    }
  }
  for (const p of stack.packs ?? []) {
    if (p.version_status === "quarantined_poison") {
      return failClosed([`quarantined_poison_fail_closed:pack:${p.pack_id}`]);
    }
  }
  for (const pa of stack.provenance_authorities ?? []) {
    if (pa.version_status === "quarantined_poison") {
      return failClosed([`quarantined_poison_fail_closed:authority:${pa.document_name}`]);
    }
  }
  if (stack.catalog?.provenance_authority?.version_status === "quarantined_poison") {
    return failClosed([
      `quarantined_poison_fail_closed:authority:${stack.catalog.provenance_authority.document_name}`,
    ]);
  }
  for (const atom of atoms) {
    if (atom.version_status === "quarantined_poison") {
      return failClosed([`quarantined_poison_fail_closed:atom:${atom.id}`]);
    }
  }

  const classCycles = detectOntologyCycles(ontology);
  const priorityCycles = detectPriorityCycles(atoms);
  if (classCycles.length > 0 || priorityCycles.length > 0) {
    const cycleTrace: string[] = [];
    for (const c of classCycles) cycleTrace.push(`ontology_cycle_fail_closed:${c.join("->")}`);
    for (const c of priorityCycles) cycleTrace.push(`priority_cycle_fail_closed:${c.join("->")}`);
    return failClosed(cycleTrace);
  }

  let safeNowMs = Date.now();
  const hasReqNow = Object.hasOwn(req, "now_iso") && req.now_iso !== undefined;
  const hasOptsNow = opts !== undefined && Object.hasOwn(opts, "now_iso") && opts.now_iso !== undefined;
  if (hasOptsNow) {
    const parsedOptsNow = parseStrictIso8601(opts?.now_iso);
    if (parsedOptsNow === null) {
      return failClosed(["invalid_now_iso_fail_closed"]);
    }
    safeNowMs = parsedOptsNow;
  }
  if (hasReqNow) {
    const parsedReqNow = parseStrictIso8601(req.now_iso);
    if (parsedReqNow === null) {
      return failClosed(["invalid_now_iso_fail_closed"]);
    }
    safeNowMs = parsedReqNow;
  }

  // Phase 2: Trusted-Issuer Credential Filtering
  const { trustedCreds, rejectedCreds } = filterTrustedCredentials(
    req.credentials,
    ontology,
    safeNowMs,
  );

  // Phase 3: RDFS Closure & Context Normalization + Sticky Taint Propagation
  if (
    typeof req.action !== "string" ||
    req.action.trim() === "" ||
    typeof req.resource !== "string" ||
    req.resource.trim() === ""
  ) {
    return failClosed(["missing_action_or_resource_fail_closed"], {
      rejected_credentials: rejectedCreds,
    });
  }

  const normalizedAction = req.action.trim();
  const normalizedResource = req.resource.trim();
  const worldFacts: Record<string, unknown> =
    req.world_facts && typeof req.world_facts === "object" && !Array.isArray(req.world_facts)
      ? req.world_facts
      : {};
  const contextObj: Record<string, unknown> =
    req.context && typeof req.context === "object" && !Array.isArray(req.context)
      ? req.context
      : {};

  const hasTopTaint = Object.hasOwn(req, "taint") && req.taint !== undefined;
  const hasTopContextTaint =
    Object.hasOwn(req, "context_taint") && req.context_taint !== undefined;
  const hasTopTaintedInputs =
    Object.hasOwn(req, "tainted_inputs") && req.tainted_inputs !== undefined;
  const hasTopSensitivity =
    Object.hasOwn(req, "sensitivity_tier") && req.sensitivity_tier !== undefined;
  const hasCtxTaint = Object.hasOwn(contextObj, "taint") && contextObj.taint !== undefined;
  const hasCtxContextTaint =
    Object.hasOwn(contextObj, "context_taint") && contextObj.context_taint !== undefined;
  const hasCtxTaintedInputs =
    Object.hasOwn(contextObj, "tainted_inputs") && contextObj.tainted_inputs !== undefined;
  const hasCtxSensitivity =
    Object.hasOwn(contextObj, "sensitivity_tier") && contextObj.sensitivity_tier !== undefined;

  const allTaintSignals: unknown[] = [];
  if (hasTopTaint) allTaintSignals.push(req.taint);
  if (hasTopContextTaint) allTaintSignals.push(req.context_taint);
  if (hasTopTaintedInputs) allTaintSignals.push(req.tainted_inputs);
  if (hasCtxTaint) allTaintSignals.push(contextObj.taint);
  if (hasCtxContextTaint) allTaintSignals.push(contextObj.context_taint);
  if (hasCtxTaintedInputs) allTaintSignals.push(contextObj.tainted_inputs);

  let hasMalformedTaint = false;
  const allValidNonCleanTags: string[] = [];
  for (const sig of allTaintSignals) {
    const tags = extractTaintTags(sig);
    if (tags === null) {
      hasMalformedTaint = true;
    } else if (tags.length > 0) {
      allValidNonCleanTags.push(...tags);
    }
  }

  // Sticky taint from any untrusted/tainted world_facts entries
  const untrustedFactKeys = hasUntrustedWorldFacts(worldFacts);
  for (const fk of untrustedFactKeys) {
    allValidNonCleanTags.push(`fact:${fk}`);
  }

  const uniqueTaintTags = [...new Set(allValidNonCleanTags)];
  let tainted = isRequestTainted(req) || untrustedFactKeys.length > 0;

  const effectiveContext: Record<string, unknown> = { ...contextObj };
  let fallbackTaint: unknown;
  let fallbackContextTaint: unknown;
  let fallbackTaintedInputs: unknown;

  if (tainted || hasMalformedTaint || uniqueTaintTags.length > 0) {
    tainted = true;
    const mergedTaintedInputs = [...new Set([...uniqueTaintTags, "untrusted"])];
    effectiveContext.taint = "untrusted";
    effectiveContext.context_taint = "untrusted";
    effectiveContext.tainted_inputs = mergedTaintedInputs;
    fallbackTaint = "untrusted";
    fallbackContextTaint = "untrusted";
    fallbackTaintedInputs = mergedTaintedInputs;
  } else {
    if (hasTopTaint) {
      effectiveContext.taint = req.taint;
    } else if (!hasCtxTaint && hasTopContextTaint) {
      effectiveContext.taint = req.context_taint;
    }
    if (hasTopContextTaint) {
      effectiveContext.context_taint = req.context_taint;
    }
    if (hasTopTaintedInputs) {
      effectiveContext.tainted_inputs = req.tainted_inputs;
    }
    fallbackTaint = hasTopTaint
      ? req.taint
      : hasCtxTaint
        ? contextObj.taint
        : hasTopContextTaint
          ? req.context_taint
          : undefined;
    fallbackContextTaint = hasTopContextTaint
      ? req.context_taint
      : hasCtxContextTaint
        ? contextObj.context_taint
        : undefined;
    fallbackTaintedInputs = hasTopTaintedInputs
      ? req.tainted_inputs
      : hasCtxTaintedInputs
        ? contextObj.tainted_inputs
        : undefined;
  }

  let sensitivityTier: SensitivityTier | undefined;
  let effectiveSensitivityValue: unknown;
  if (hasTopSensitivity && !isValidSensitivityTier(req.sensitivity_tier)) {
    sensitivityTier = undefined;
    effectiveSensitivityValue = req.sensitivity_tier;
    effectiveContext.sensitivity_tier = req.sensitivity_tier;
  } else {
    const validTiers: SensitivityTier[] = [];
    if (hasTopSensitivity && isValidSensitivityTier(req.sensitivity_tier)) {
      validTiers.push(req.sensitivity_tier);
    }
    if (hasCtxSensitivity && isValidSensitivityTier(contextObj.sensitivity_tier)) {
      validTiers.push(contextObj.sensitivity_tier);
    }
    if (validTiers.length > 0) {
      sensitivityTier = maxSensitivityTier(validTiers);
      effectiveSensitivityValue = sensitivityTier;
      effectiveContext.sensitivity_tier = sensitivityTier;
    } else if (hasCtxSensitivity) {
      sensitivityTier = undefined;
      effectiveSensitivityValue = contextObj.sensitivity_tier;
    }
  }

  const fallbackTopLevel: PredicateFallbackTopLevel = {
    taint: fallbackTaint,
    context_taint: fallbackContextTaint,
    tainted_inputs: fallbackTaintedInputs,
    sensitivity_tier: effectiveSensitivityValue,
  };

  const actionClasses = computeSuperClasses(normalizedAction, ontology);
  const resourceClasses = computeSuperClasses(normalizedResource, ontology);

  const priorityMap = new Map<string, string[]>();
  for (const atom of atoms) {
    priorityMap.set(atom.id, Array.isArray(atom.priority_over) ? atom.priority_over : []);
  }

  // Phase 4: Atom Scope Matching, Condition Evaluation & Modality Bucketing
  const priorityTrace: string[] = [];
  const activeProhibitions: DeonticAtom[] = [];
  const activePermissions: DeonticAtom[] = [];
  const activeObligations: DeonticAtom[] = [];
  const activeDispensations: DeonticAtom[] = [];
  const matchedIds = new Set<string>();
  const unresolvedFacts = new Set<string>();
  const rejectedAdvisoryFacts = new Set<string>();

  for (const atom of atoms) {
    if (atom.modality === "CONTRARY_TO_DUTY" || atom.modality === "SANCTION") {
      continue;
    }
    if (!atomMatchesScope(atom, actionClasses, resourceClasses)) {
      continue;
    }

    const cond = evaluateAtomConditions(
      atom,
      worldFacts,
      effectiveContext,
      fallbackTopLevel,
      trustedPinSet,
      rejectedAdvisoryFacts,
      priorityTrace,
    );
    if (cond.triggeredUntrustedTaint) {
      tainted = true;
    }
    const credOk = hasTrustedCredentialForRole(atom.trusted_issuer_role, trustedCreds, ontology);

    if (atom.modality === "PROHIBITED") {
      if (cond.status === "satisfied") {
        activeProhibitions.push(atom);
        matchedIds.add(atom.id);
      } else if (cond.status === "unresolved") {
        for (const f of cond.missing) unresolvedFacts.add(f);
        matchedIds.add(atom.id);
      }
    } else if (atom.modality === "PERMITTED" || atom.modality === "EXCEPTION") {
      if (!credOk) {
        if (atom.trusted_issuer_role) {
          priorityTrace.push(
            `credential_rejected_or_missing:${atom.id}:requires_${atom.trusted_issuer_role}`,
          );
        }
        continue;
      }
      if (cond.status === "satisfied") {
        activePermissions.push(atom);
        matchedIds.add(atom.id);
      } else if (cond.status === "unresolved") {
        for (const f of cond.missing) unresolvedFacts.add(f);
        matchedIds.add(atom.id);
      }
    } else if (
      atom.modality === "OBLIGATORY" ||
      atom.modality === "CONDITIONAL" ||
      atom.modality === "DEADLINE"
    ) {
      if (cond.status === "satisfied") {
        activeObligations.push(atom);
        matchedIds.add(atom.id);
      } else if (cond.status === "unresolved") {
        for (const f of cond.missing) unresolvedFacts.add(f);
        matchedIds.add(atom.id);
      }
    } else if (atom.modality === "DISPENSATION") {
      if (!credOk) {
        if (atom.trusted_issuer_role) {
          priorityTrace.push(
            `dispensation_credential_missing:${atom.id}:requires_${atom.trusted_issuer_role}`,
          );
        }
        continue;
      }
      if (cond.status === "satisfied") {
        activeDispensations.push(atom);
        matchedIds.add(atom.id);
      } else if (cond.status === "unresolved") {
        for (const f of cond.missing) unresolvedFacts.add(f);
      }
    }
  }

  // Phase 5: Precedence Resolution & Base Verdict
  let verdict: DeonticVerdict = "deny";
  const winningPermissions: DeonticAtom[] = [];
  const rawObservedViolations = Array.isArray(req.observed_violations)
    ? req.observed_violations.filter((v): v is string => typeof v === "string" && v.length > 0)
    : [];
  const breachedPrimaryIds = new Set<string>(rawObservedViolations);
  const overriddenProhibitions: string[] = [];
  const blockedPermissions: string[] = [];
  const blockingAtomIds: string[] = [];
  const rejectedPermissions: Array<{ atom_id: string; reason: string }> = [];
  const appliedOverrides: string[] = [];
  const sealedAtomIds: string[] = [];

  if (activeProhibitions.length > 0) {
    const sealedProhs = activeProhibitions.filter((p) => p.sealed === true);
    for (const p of sealedProhs) {
      sealedAtomIds.push(p.id);
      priorityTrace.push(`sealed_prohibition_unoverridable:${p.id}`);
    }

    const overridingPerms =
      sealedProhs.length > 0
        ? []
        : activePermissions.filter((perm) =>
            activeProhibitions.every((proh) => hasPriorityOver(perm.id, proh.id, priorityMap)),
          );

    const reverseBlockedPerms = new Set<string>();
    for (const perm of activePermissions) {
      for (const proh of activeProhibitions) {
        if (hasPriorityOver(proh.id, perm.id, priorityMap)) {
          priorityTrace.push(`prohibition_blocks_permission:${proh.id}>${perm.id}`);
          reverseBlockedPerms.add(perm.id);
          blockedPermissions.push(perm.id);
        }
      }
    }

    if (overridingPerms.length > 0 && unresolvedFacts.size === 0) {
      verdict = "allow";
      winningPermissions.push(...overridingPerms);
      for (const perm of overridingPerms) {
        for (const proh of activeProhibitions) {
          priorityTrace.push(`rule_priority:${perm.id}>${proh.id}`);
          overriddenProhibitions.push(proh.id);
          appliedOverrides.push(`${perm.id}>${proh.id}`);
        }
      }
      const winningIds = new Set(overridingPerms.map((p) => p.id));
      for (const perm of activePermissions) {
        if (!winningIds.has(perm.id)) {
          blockedPermissions.push(perm.id);
          rejectedPermissions.push({
            atom_id: perm.id,
            reason: reverseBlockedPerms.has(perm.id)
              ? "blocked_by_reverse_priority"
              : "insufficient_priority_over_all_prohibitions",
          });
        }
      }
    } else if (overridingPerms.length > 0 && unresolvedFacts.size > 0) {
      verdict = "unresolved";
      priorityTrace.push("override_blocked_by_unresolved_facts");
    } else {
      verdict = "deny";
      if (activePermissions.length > 0) {
        let hasEqualPriorityConflict = false;
        for (const perm of activePermissions) {
          blockedPermissions.push(perm.id);
          let permReason = "equal_priority_conflict_fail_closed";
          if (sealedProhs.length > 0) {
            permReason = "blocked_by_sealed_prohibition";
          } else if (reverseBlockedPerms.has(perm.id)) {
            permReason = "blocked_by_reverse_priority";
          } else {
            hasEqualPriorityConflict = true;
          }
          rejectedPermissions.push({ atom_id: perm.id, reason: permReason });
        }
        if (hasEqualPriorityConflict) {
          priorityTrace.push("equal_priority_conflict_fail_closed");
        }
      }
      for (const proh of activeProhibitions) {
        priorityTrace.push(`prohibition_active:${proh.id}`);
        breachedPrimaryIds.add(proh.id);
        blockingAtomIds.push(proh.id);
      }
    }
  } else if (unresolvedFacts.size > 0) {
    verdict = "unresolved";
    priorityTrace.push("missing_required_facts_unresolved_fail_closed");
  } else if (activePermissions.length > 0) {
    verdict = "allow";
    winningPermissions.push(...activePermissions);
    for (const perm of activePermissions) {
      priorityTrace.push(`permission_granted:${perm.id}`);
    }
  } else {
    verdict = "deny";
    priorityTrace.push("default_deny_explicit_perm_implicit_proh");
  }

  // Phase 6: Obligations & Obligation-Only DISPENSATION Waivers
  const issuedSet = new Set<string>();
  if (winningPermissions.length > 0 && verdict === "allow") {
    for (const perm of winningPermissions) {
      for (const provId of perm.provisions ?? []) {
        issuedSet.add(provId);
      }
    }
  }
  for (const ob of activeObligations) {
    issuedSet.add(ob.id);
    for (const provId of ob.provisions ?? []) {
      issuedSet.add(provId);
    }
  }

  const prohibitedAtomIds = new Set(
    atoms.filter((a) => a.modality === "PROHIBITED").map((a) => a.id),
  );
  const waivedAtomIds = new Set<string>();
  const waivedSet = new Set<string>();

  for (const disp of activeDispensations) {
    for (const targetId of disp.waives_atom_ids ?? []) {
      if (prohibitedAtomIds.has(targetId)) {
        priorityTrace.push(`dispensation_cannot_waive_prohibition:${disp.id}->${targetId}`);
        continue;
      }
      if (issuedSet.has(targetId)) {
        issuedSet.delete(targetId);
        waivedAtomIds.add(targetId);
        waivedSet.add(`${targetId}(waived_by:${disp.id})`);
        priorityTrace.push(`dispensation_waived:${disp.id}->${targetId}`);
      }
    }
  }

  const remainingActiveObligations = activeObligations.filter((ob) => !waivedAtomIds.has(ob.id));

  // Phase 7: CONTRARY_TO_DUTY (CTD) & SANCTION Activation
  const activeCtdSet = new Set<string>();
  const activatedCtdAtoms: DeonticAtom[] = [];

  for (const atom of atoms) {
    if (atom.modality !== "CONTRARY_TO_DUTY" && atom.modality !== "SANCTION") {
      continue;
    }
    const triggers = atom.ctd_on_violation_of ?? [];
    if (triggers.length === 0) continue;

    const fired = triggers.some((vId) =>
      vId === "*" ? breachedPrimaryIds.size > 0 : breachedPrimaryIds.has(vId),
    );
    if (!fired) continue;

    const hasConds =
      (atom.required_facts && atom.required_facts.length > 0) ||
      (atom.context_predicates && atom.context_predicates.length > 0);
    if (hasConds) {
      const cond = evaluateAtomConditions(
        atom,
        worldFacts,
        effectiveContext,
        fallbackTopLevel,
        trustedPinSet,
        rejectedAdvisoryFacts,
        priorityTrace,
      );
      if (cond.triggeredUntrustedTaint) {
        tainted = true;
      }
      if (cond.status === "unsatisfied") {
        continue;
      }
      if (cond.status === "unresolved") {
        for (const f of cond.missing) unresolvedFacts.add(f);
        verdict = elevateVerdict(verdict, "unresolved");
        matchedIds.add(atom.id);
        continue;
      }
    }

    activeCtdSet.add(atom.id);
    activatedCtdAtoms.push(atom);
    matchedIds.add(atom.id);
    priorityTrace.push(`ctd_remedial_activated:${atom.id}`);
  }

  // Phase 8: verdict_override & taint_escalate Escalation
  const taintEscalations: string[] = [];
  if (verdict === "allow" || verdict === "ask" || verdict === "force_ask") {
    for (const atom of [
      ...winningPermissions,
      ...remainingActiveObligations,
      ...activatedCtdAtoms,
    ]) {
      if (atom.verdict_override === "ask") {
        verdict = elevateVerdict(verdict, "ask");
        priorityTrace.push(`verdict_override:${atom.id}->ask`);
      } else if (atom.verdict_override === "force_ask") {
        verdict = elevateVerdict(verdict, "force_ask");
        priorityTrace.push(`verdict_override:${atom.id}->force_ask`);
      }
      if (atom.taint_escalate === true && tainted) {
        verdict = elevateVerdict(verdict, "force_ask");
        taintEscalations.push(atom.id);
        priorityTrace.push(`taint_escalated:${atom.id}->force_ask`);
      }
    }
  }

  // Phase 9: Structured decision_outputs Reduction
  const allowsPermissionOutputs =
    verdict === "allow" || verdict === "ask" || verdict === "force_ask";
  const baseContributingAtoms = allowsPermissionOutputs
    ? [...winningPermissions, ...remainingActiveObligations, ...activatedCtdAtoms]
    : [...activeProhibitions, ...remainingActiveObligations, ...activatedCtdAtoms];

  const firstPassUnresolved = new Set<string>();
  const { decisionOutputs: rawDecisionOutputs, conflicted } = reduceDecisionOutputs(
    baseContributingAtoms,
    priorityMap,
    defaultHitPolicy,
    priorityTrace,
    firstPassUnresolved,
  );
  for (const item of firstPassUnresolved) {
    unresolvedFacts.add(item);
  }
  if (conflicted) {
    verdict = elevateVerdict(verdict, "unresolved");
  }

  let decisionOutputs = rawDecisionOutputs;
  const finalAllowsPermissionOutputs =
    verdict === "allow" || verdict === "ask" || verdict === "force_ask";
  if (!finalAllowsPermissionOutputs && allowsPermissionOutputs) {
    const nonPermAtoms = baseContributingAtoms.filter(
      (atom) => atom.modality !== "PERMITTED" && atom.modality !== "EXCEPTION",
    );
    if (nonPermAtoms.length === 0) {
      decisionOutputs = {};
    } else {
      const reReduceTrace: string[] = [];
      const reReduceUnresolved = new Set<string>();
      const reReduced = reduceDecisionOutputs(
        nonPermAtoms,
        priorityMap,
        defaultHitPolicy,
        reReduceTrace,
        reReduceUnresolved,
      );
      for (const item of reReduceUnresolved) {
        unresolvedFacts.add(item);
      }
      for (const entry of reReduceTrace) {
        if (!priorityTrace.includes(entry)) {
          priorityTrace.push(entry);
        }
      }
      decisionOutputs = {};
      for (const [k, v] of Object.entries(reReduced.decisionOutputs)) {
        if (
          !firstPassUnresolved.has(`priority_output_conflict:${k}`) &&
          !reReduceUnresolved.has(`priority_output_conflict:${k}`)
        ) {
          decisionOutputs[k] = v;
        }
      }
    }
  }

  // Phase 10: Final Result Assembly + Shadow Mode Enforcement
  const rawExecutionDecision = resolveExecutionDecision(verdict, unresolvedPolicy);
  const uniqueSealedIds = [...new Set(sealedAtomIds)].sort();
  const sealedBlocked = uniqueSealedIds.length > 0 && verdict === "deny";
  const uniqueTaintEscalations = [...new Set(taintEscalations)].sort();
  const computedCtd = [...activeCtdSet].sort();

  const explicitTrust = opts?.requestTrust ?? opts?.request_trust;
  const derivedRequestTrust: RequestTrust =
    explicitTrust === "untrusted" || tainted ? "untrusted" : (explicitTrust ?? "trusted");

  let executionDecision = rawExecutionDecision;
  let activeCtdDuties = computedCtd;
  let shadowFlag: boolean | undefined;
  let shadowWouldDecision: ExecutionDecision | undefined;
  let shadowWouldCtdDuties: string[] | undefined;

  if (opts?.shadow === true) {
    shadowFlag = true;
    shadowWouldDecision = rawExecutionDecision;
    shadowWouldCtdDuties = computedCtd;

    if (sealedBlocked && opts.allowShadowSealed !== true) {
      // Sealed prohibitions stay enforced AND arm CTD duties even in shadow mode
      priorityTrace.push("shadow_sealed_enforced");
    } else {
      executionDecision = "allow";
      activeCtdDuties = [];
      priorityTrace.push(
        sealedBlocked
          ? "shadow_sealed_allowed_by_explicit_flag"
          : `shadow_non_sealed_observed:${rawExecutionDecision}`,
      );
    }
  }

  return {
    verdict,
    execution_decision: executionDecision,
    matched_rule_ids: [...matchedIds].sort(),
    priority_trace: priorityTrace,
    issued_obligations: [...issuedSet].sort(),
    waived_by_dispensation: [...waivedSet].sort(),
    active_ctd_duties: activeCtdDuties,
    unresolved_facts: [...unresolvedFacts].sort(),
    rejected_advisory_facts: [...rejectedAdvisoryFacts].sort(),
    decision_outputs: decisionOutputs,
    kb_hash: kbHash,
    taint_escalated: uniqueTaintEscalations.length > 0,
    blocking_atom_ids: [...new Set(blockingAtomIds)].sort(),
    sealed_blocked: sealedBlocked,
    sealed_atom_ids: uniqueSealedIds,
    ...(shadowFlag !== undefined ? { shadow: shadowFlag } : {}),
    ...(shadowWouldDecision !== undefined ? { shadow_would_decision: shadowWouldDecision } : {}),
    ...(shadowWouldCtdDuties !== undefined ? { shadow_would_ctd_duties: shadowWouldCtdDuties } : {}),
    rejected_permissions: rejectedPermissions,
    applied_overrides: [...new Set(appliedOverrides)].sort(),
    evaluation_meta: {
      subject: typeof req.subject === "string" ? req.subject : "",
      action: normalizedAction,
      resource: normalizedResource,
      action_classes: [...actionClasses].sort(),
      resource_classes: [...resourceClasses].sort(),
      rejected_credentials: rejectedCreds,
      overridden_prohibitions: [...new Set(overriddenProhibitions)].sort(),
      blocked_permissions: [...new Set(blockedPermissions)].sort(),
      taint_escalations: uniqueTaintEscalations,
      tainted,
      request_trust: derivedRequestTrust,
    },
  };
}
