import {
  buildTrustedPinSet,
  evaluateDeonticRequest,
  evaluateWorldFactForAtom,
  hasUntrustedWorldFacts,
} from "./evaluator.js";
import { computeSuperClasses, hasPriorityOver } from "./ontology.js";
import {
  evaluateAtomPredicates,
  FORBIDDEN_PATH_SEGMENTS,
  isRequestTainted,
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
  PresentedCredential,
  RequestTrust,
  TrustedDocumentPin,
  WhatIfChange,
  WhatIfOptions,
  WhatIfResult,
  WhatIfSolution,
  WorldFactInput,
} from "./types.js";
import { VERDICT_RANK } from "./types.js";

const DEFAULT_MAX_CHANGES = 2;
const DEFAULT_MAX_EVALS = 256;
const DEFAULT_MAX_SOLUTIONS = 10;
const MAX_CHANGES_CAP = 5;
const MAX_EVALS_CAP = 4096;
const MAX_SOLUTIONS_CAP = 100;
const WHATIF_SIM_PIN_SHA256 = "c".repeat(64);

const FAIL_CLOSED_TRACE_PREFIXES = [
  "quarantined_poison_fail_closed:",
  "ontology_cycle_fail_closed:",
  "priority_cycle_fail_closed:",
  "invalid_now_iso_fail_closed",
  "missing_action_or_resource_fail_closed",
] as const;

interface StateEffect {
  worldFacts?: Record<string, WorldFactInput>;
  addCredentials?: PresentedCredential[];
}

interface CandidateMutation {
  change: WhatIfChange;
  conflictGroup: string;
  effects: StateEffect;
}

function getOntologyView(stack: ComposedKnowledgeBase): DomainOntology {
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

function normalizeBound(
  raw: number | undefined,
  fallback: number,
  min: number,
  max: number,
): number {
  if (typeof raw !== "number" || !Number.isFinite(raw)) {
    return fallback;
  }
  return Math.min(max, Math.max(min, Math.floor(raw)));
}

function filterValidCredentials(
  credentials: PresentedCredential[] | undefined,
  ontology: DomainOntology,
  nowMs: number,
): PresentedCredential[] {
  const valid: PresentedCredential[] = [];
  if (!Array.isArray(credentials) || credentials.length === 0) {
    return valid;
  }
  const trustedEntries = Object.entries(ontology.trusted_issuers ?? {});
  for (const cred of credentials) {
    if (
      !cred ||
      typeof cred !== "object" ||
      typeof cred.issuer !== "string" ||
      cred.issuer.trim() === "" ||
      typeof cred.role !== "string" ||
      cred.role.trim() === ""
    ) {
      continue;
    }
    if (Object.hasOwn(cred, "expires_at") && cred.expires_at !== undefined) {
      const expMs = parseStrictIso8601(cred.expires_at);
      if (expMs === null || expMs <= nowMs) {
        continue;
      }
    }
    const matched = trustedEntries.find(
      ([key, def]) =>
        (key === cred.issuer || def.did === cred.issuer) &&
        Array.isArray(def.roles) &&
        def.roles.includes(cred.role),
    );
    if (matched) {
      valid.push(cred);
    }
  }
  return valid;
}

function hasCredentialForRole(
  role: string | undefined,
  trustedCreds: PresentedCredential[],
  ontology: DomainOntology,
): boolean {
  if (!role) return true;
  const issuers = ontology.trusted_issuers ?? {};
  const named = Object.hasOwn(issuers, role) ? issuers[role] : undefined;
  if (named) {
    return trustedCreds.some(
      (cred) =>
        (cred.issuer === role || cred.issuer === named.did) &&
        Array.isArray(named.roles) &&
        named.roles.includes(cred.role),
    );
  }
  return trustedCreds.some((cred) => cred.role === role);
}

function resolveValidIssuerPair(
  role: string,
  ontology: DomainOntology,
): { issuerKey: string; authorizedRole: string } | null {
  const issuers = ontology.trusted_issuers ?? {};
  if (Object.hasOwn(issuers, role)) {
    const def = issuers[role];
    if (def && Array.isArray(def.roles) && def.roles.length > 0) {
      const sortedRoles = [...def.roles].sort();
      return { issuerKey: role, authorizedRole: sortedRoles[0]! };
    }
  }
  const sortedEntries = Object.entries(issuers).sort(([a], [b]) => a.localeCompare(b));
  for (const [issuerKey, def] of sortedEntries) {
    if (def && Array.isArray(def.roles) && def.roles.includes(role)) {
      return { issuerKey, authorizedRole: role };
    }
  }
  return null;
}

function isFactEffectively(
  raw: WorldFactInput | undefined,
  expected: boolean,
  requiresDeterministic: boolean,
  trustedPinSet: ReadonlySet<string>,
): boolean {
  const res = evaluateWorldFactForAtom(raw, requiresDeterministic, trustedPinSet);
  return res.value === expected;
}

function cloneWorldFactsSafely(rawFacts: Record<string, WorldFactInput> | undefined): Record<string, WorldFactInput> {
  const out: Record<string, WorldFactInput> = {};
  if (!rawFacts || typeof rawFacts !== "object" || Array.isArray(rawFacts)) {
    return out;
  }
  for (const key of Object.keys(rawFacts)) {
    if (FORBIDDEN_PATH_SEGMENTS.has(key)) continue;
    const val = rawFacts[key];
    if (val === undefined) continue;
    if (val && typeof val === "object" && !Array.isArray(val)) {
      out[key] = { ...val };
    } else {
      out[key] = val;
    }
  }
  return out;
}

function canonicalStateSignature(
  worldFacts: Record<string, WorldFactInput>,
  credentials: PresentedCredential[],
): string {
  const normCreds = credentials
    .map((c) => `${c.issuer}|${c.role}|${c.claim}|${c.expires_at ?? ""}`)
    .sort();
  return `${stableStringify(worldFacts)}::${JSON.stringify(normCreds)}`;
}

function buildEffectiveContextForPredicates(
  req: EvaluateRequest,
): { context: Record<string, unknown>; fallback: PredicateFallbackTopLevel } {
  const ctx =
    req.context && typeof req.context === "object" && !Array.isArray(req.context)
      ? { ...req.context }
      : {};
  if (req.taint !== undefined) ctx.taint = req.taint;
  if (req.context_taint !== undefined) ctx.context_taint = req.context_taint;
  if (req.tainted_inputs !== undefined) ctx.tainted_inputs = req.tainted_inputs;
  if (req.sensitivity_tier !== undefined) ctx.sensitivity_tier = req.sensitivity_tier;
  return {
    context: ctx,
    fallback: {
      taint: req.taint ?? ctx.taint,
      context_taint: req.context_taint ?? ctx.context_taint,
      tainted_inputs: req.tainted_inputs ?? ctx.tainted_inputs,
      sensitivity_tier: req.sensitivity_tier ?? ctx.sensitivity_tier,
    },
  };
}

export function solveWhatIf(
  req: EvaluateRequest,
  stack: ComposedKnowledgeBase,
  opts?: WhatIfOptions,
): WhatIfResult {
  const reqIsTainted = isRequestTainted(req) || hasUntrustedWorldFacts(req.world_facts).length > 0;
  const effectiveTrust: RequestTrust =
    opts?.request_trust === "untrusted" || reqIsTainted
      ? "untrusted"
      : (opts?.request_trust ?? "trusted");
  const suppressOracle = opts?.expose_what_if === false || effectiveTrust === "untrusted";

  if (suppressOracle) {
    const rawTarget = opts?.target_verdict;
    const targetVerdict: "allow" | "ask" | "force_ask" =
      rawTarget === "ask" || rawTarget === "force_ask" ? rawTarget : "allow";
    const callerPins = opts?.trustedPins ?? opts?.trusted_pins;
    const initialRes = evaluateDeonticRequest(req, stack, {
      unresolved_policy: opts?.unresolved_policy ?? stack.default_unresolved_policy ?? "deny",
      default_hit_policy: stack.default_hit_policy,
      trustedPins: callerPins,
      requestTrust: "untrusted",
    });

    if (opts?.onOperatorDiagnostic) {
      const fullDiag = solveWhatIfInternal(req, stack, {
        ...opts,
        expose_what_if: true,
        request_trust: "trusted",
        onOperatorDiagnostic: undefined,
      });
      opts.onOperatorDiagnostic(fullDiag);
    }

    return {
      satisfiable: VERDICT_RANK[initialRes.verdict] <= VERDICT_RANK[targetVerdict],
      initial_verdict: initialRes.verdict,
      target_verdict: targetVerdict,
      solutions: [],
      blocking_atoms: [...new Set(initialRes.blocking_atom_ids ?? [])].sort(),
      eval_count: 1,
      truncated: false,
      kb_hash: stack.kb_hash,
      oracle_suppressed: true,
      suppression_reason:
        effectiveTrust === "untrusted" ? "untrusted_request_trust" : "expose_what_if_disabled",
    };
  }

  return solveWhatIfInternal(req, stack, opts);
}

function solveWhatIfInternal(
  req: EvaluateRequest,
  stack: ComposedKnowledgeBase,
  opts?: WhatIfOptions,
): WhatIfResult {
  const rawTarget = opts?.target_verdict;
  const targetVerdict: "allow" | "ask" | "force_ask" =
    rawTarget === "ask" || rawTarget === "force_ask" ? rawTarget : "allow";

  const maxChanges = normalizeBound(opts?.max_changes, DEFAULT_MAX_CHANGES, 0, MAX_CHANGES_CAP);
  const maxEvals = normalizeBound(opts?.max_evals, DEFAULT_MAX_EVALS, 1, MAX_EVALS_CAP);
  const maxSolutions = normalizeBound(
    opts?.max_solutions,
    DEFAULT_MAX_SOLUTIONS,
    0,
    MAX_SOLUTIONS_CAP,
  );

  const callerPins: readonly TrustedDocumentPin[] = opts?.trustedPins ?? opts?.trusted_pins ?? [];
  const callerPinSet = buildTrustedPinSet(callerPins);
  const simPins: TrustedDocumentPin[] = [
    ...callerPins,
    { doc_id: "whatif-counterfactual-pin", sha256: WHATIF_SIM_PIN_SHA256 },
  ];

  const baseEvalOpts: EvaluateOptions = {
    unresolved_policy: opts?.unresolved_policy ?? stack.default_unresolved_policy ?? "deny",
    default_hit_policy: stack.default_hit_policy,
    trustedPins: callerPins,
  };
  const evalOpts: EvaluateOptions = {
    ...baseEvalOpts,
    trustedPins: simPins,
  };

  // Step 1: Initial baseline evaluation (using real caller pins only)
  const initialRes = evaluateDeonticRequest(req, stack, baseEvalOpts);
  let evalCount = 1;
  const blockingAtoms = [...new Set(initialRes.blocking_atom_ids ?? [])].sort();

  if (VERDICT_RANK[initialRes.verdict] <= VERDICT_RANK[targetVerdict]) {
    return {
      satisfiable: true,
      initial_verdict: initialRes.verdict,
      target_verdict: targetVerdict,
      solutions:
        maxSolutions > 0
          ? [
              {
                changes: [],
                resulting_verdict: initialRes.verdict,
                resulting_execution_decision: initialRes.execution_decision,
              },
            ]
          : [],
      blocking_atoms: [],
      eval_count: evalCount,
      truncated: false,
      kb_hash: stack.kb_hash,
    };
  }

  // Step 2: Zero-bound or fail-closed pre-check short-circuit
  if (maxChanges === 0 || maxSolutions === 0) {
    return {
      satisfiable: false,
      initial_verdict: initialRes.verdict,
      target_verdict: targetVerdict,
      solutions: [],
      blocking_atoms: blockingAtoms,
      eval_count: evalCount,
      truncated: false,
      kb_hash: stack.kb_hash,
    };
  }

  const hasFailClosedPrecheck = initialRes.priority_trace.some((entry) =>
    FAIL_CLOSED_TRACE_PREFIXES.some((pfx) => entry.startsWith(pfx)),
  );
  if (hasFailClosedPrecheck) {
    return {
      satisfiable: false,
      initial_verdict: initialRes.verdict,
      target_verdict: targetVerdict,
      solutions: [],
      blocking_atoms: blockingAtoms,
      eval_count: evalCount,
      truncated: false,
      kb_hash: stack.kb_hash,
    };
  }

  // Step 3: Scope extraction & unwaivable active PROHIBITED short-circuit
  const ontology = getOntologyView(stack);
  const atoms = Array.isArray(stack.atoms) ? stack.atoms : [];
  const atomsById =
    stack.atomsById instanceof Map
      ? stack.atomsById
      : new Map<string, DeonticAtom>(atoms.map((a) => [a.id, a]));
  const priorityMap = new Map<string, string[]>();
  for (const atom of atoms) {
    priorityMap.set(atom.id, Array.isArray(atom.priority_over) ? atom.priority_over : []);
  }

  const actionClasses = computeSuperClasses(req.action.trim(), ontology);
  const resourceClasses = computeSuperClasses(req.resource.trim(), ontology);
  const scopeMatchedAtoms = atoms.filter((atom) => {
    if (!atom.target_action_class && !atom.target_resource_class) return false;
    const actionOk = !atom.target_action_class || actionClasses.has(atom.target_action_class);
    const resourceOk = !atom.target_resource_class || resourceClasses.has(atom.target_resource_class);
    return actionOk && resourceOk;
  });

  const safeNowMs =
    req.now_iso !== undefined ? parseStrictIso8601(req.now_iso) ?? Date.now() : Date.now();
  const initialTrustedCreds = filterValidCredentials(req.credentials, ontology, safeNowMs);
  const { context: effectiveCtx, fallback: fallbackTopLevel } = buildEffectiveContextForPredicates(req);

  const activeBlockingProhSet = new Set<string>(initialRes.blocking_atom_ids ?? []);
  for (const entry of initialRes.priority_trace) {
    if (entry.startsWith("prohibition_active:")) {
      activeBlockingProhSet.add(entry.slice("prohibition_active:".length));
    } else if (entry.startsWith("sealed_prohibition_unoverridable:")) {
      activeBlockingProhSet.add(entry.slice("sealed_prohibition_unoverridable:".length));
    }
  }

  const activeSealedProhibitionFacts = new Set<string>();
  const allProhibitionFacts = new Set<string>();
  for (const atom of scopeMatchedAtoms) {
    if (atom.modality === "PROHIBITED") {
      for (const f of atom.required_facts ?? []) {
        if (!FORBIDDEN_PATH_SEGMENTS.has(f)) {
          allProhibitionFacts.add(f);
          if (atom.sealed === true && activeBlockingProhSet.has(atom.id)) {
            activeSealedProhibitionFacts.add(f);
          }
        }
      }
    }
  }

  const activeBlockingProhIds: string[] = [];
  for (const prohId of activeBlockingProhSet) {
    const prohAtom = atomsById.get(prohId);
    if (prohAtom && prohAtom.modality === "PROHIBITED") {
      activeBlockingProhIds.push(prohId);
    }
  }

  for (const prohId of activeBlockingProhIds) {
    const prohAtom = atomsById.get(prohId)!;
    if (prohAtom.sealed === true) {
      return {
        satisfiable: false,
        initial_verdict: initialRes.verdict,
        target_verdict: targetVerdict,
        solutions: [],
        blocking_atoms: [...new Set(activeBlockingProhIds)].sort(),
        eval_count: evalCount,
        truncated: false,
        kb_hash: stack.kb_hash,
      };
    }

    const canDeactivateByFact = (prohAtom.required_facts ?? []).some(
      (f) => !FORBIDDEN_PATH_SEGMENTS.has(f) && !activeSealedProhibitionFacts.has(f),
    );
    const hasOverridingPerm = scopeMatchedAtoms.some((perm) => {
      if (perm.modality !== "PERMITTED" && perm.modality !== "EXCEPTION") return false;
      if (!hasPriorityOver(perm.id, prohAtom.id, priorityMap)) return false;
      const predRes = evaluateAtomPredicates(perm.context_predicates, effectiveCtx, fallbackTopLevel);
      if (predRes.status !== "satisfied") return false;
      if (perm.trusted_issuer_role) {
        const alreadyHas = hasCredentialForRole(perm.trusted_issuer_role, initialTrustedCreds, ontology);
        const reachable = resolveValidIssuerPair(perm.trusted_issuer_role, ontology) !== null;
        if (!alreadyHas && !reachable) return false;
      }
      return true;
    });

    if (!canDeactivateByFact && !hasOverridingPerm) {
      return {
        satisfiable: false,
        initial_verdict: initialRes.verdict,
        target_verdict: targetVerdict,
        solutions: [],
        blocking_atoms: [...new Set(activeBlockingProhIds)].sort(),
        eval_count: evalCount,
        truncated: false,
        kb_hash: stack.kb_hash,
      };
    }
  }

  // Step 4: Construct restricted candidate mutations
  const reqWorldFacts = cloneWorldFactsSafely(req.world_facts);
  const baseCreds: PresentedCredential[] = Array.isArray(req.credentials)
    ? req.credentials.map((c) => ({ ...c }))
    : [];

  const positiveFacts = new Set<string>();
  const nonSealedDeactivatableFacts = new Set<string>();
  const factRequiresDet = new Map<string, boolean>();
  const candidateRoles = new Set<string>();

  const observedViolationsSet = new Set<string>(
    Array.isArray(req.observed_violations)
      ? req.observed_violations.filter((v): v is string => typeof v === "string" && v.length > 0)
      : [],
  );
  const triggeredCtdAtoms = atoms.filter((atom) => {
    if (atom.modality !== "CONTRARY_TO_DUTY" && atom.modality !== "SANCTION") {
      return false;
    }
    const triggers = atom.ctd_on_violation_of ?? [];
    if (triggers.length === 0) return false;
    return triggers.some((vId) =>
      vId === "*"
        ? observedViolationsSet.size > 0 || activeBlockingProhSet.size > 0
        : observedViolationsSet.has(vId) || activeBlockingProhSet.has(vId),
    );
  });

  const candidateAtoms: DeonticAtom[] = [];
  const seenCandidateAtomIds = new Set<string>();
  for (const atom of [...scopeMatchedAtoms, ...triggeredCtdAtoms]) {
    if (!seenCandidateAtomIds.has(atom.id)) {
      seenCandidateAtomIds.add(atom.id);
      candidateAtoms.push(atom);
    }
  }

  for (const atom of candidateAtoms) {
    const reqDet = atom.require_deterministic_facts === true || atom.sealed === true;
    for (const f of atom.required_facts ?? []) {
      if (FORBIDDEN_PATH_SEGMENTS.has(f)) continue;
      if (reqDet) {
        factRequiresDet.set(f, true);
      } else if (!factRequiresDet.has(f)) {
        factRequiresDet.set(f, false);
      }

      if (atom.modality === "PROHIBITED") {
        if (atom.sealed !== true && !activeSealedProhibitionFacts.has(f)) {
          nonSealedDeactivatableFacts.add(f);
        }
      } else {
        positiveFacts.add(f);
        if (
          (atom.modality === "OBLIGATORY" ||
            atom.modality === "CONDITIONAL" ||
            atom.modality === "DEADLINE" ||
            atom.modality === "CONTRARY_TO_DUTY" ||
            atom.modality === "SANCTION") &&
          (atom.verdict_override !== undefined || atom.taint_escalate === true) &&
          atom.sealed !== true &&
          !activeSealedProhibitionFacts.has(f)
        ) {
          nonSealedDeactivatableFacts.add(f);
        }
      }
    }

    if (
      (atom.modality === "PERMITTED" ||
        atom.modality === "EXCEPTION" ||
        atom.modality === "DISPENSATION") &&
      atom.trusted_issuer_role
    ) {
      if (atom.modality === "DISPENSATION") {
        const waives = atom.waives_atom_ids ?? [];
        const waivesProhibition = waives.some((wid) => atomsById.get(wid)?.modality === "PROHIBITED");
        if (waives.length === 0 || waivesProhibition) {
          continue;
        }
      }
      const predRes = evaluateAtomPredicates(atom.context_predicates, effectiveCtx, fallbackTopLevel);
      if (predRes.status === "satisfied") {
        candidateRoles.add(atom.trusted_issuer_role);
      }
    }
  }

  const candidates: CandidateMutation[] = [];

  for (const factKey of positiveFacts) {
    const raw = Object.hasOwn(reqWorldFacts, factKey) ? reqWorldFacts[factKey] : undefined;
    const requiresDet = factRequiresDet.get(factKey) === true;
    if (!isFactEffectively(raw, true, requiresDet, callerPinSet)) {
      const needsWrapper = requiresDet || (raw !== undefined && raw !== null && typeof raw === "object");
      const toValue: WorldFactInput = needsWrapper
        ? {
            value: true,
            source: "deterministic",
            extraction: "byte_verified",
            trust: "trusted_pinned",
            taint: "clean",
            pin_sha256: WHATIF_SIM_PIN_SHA256,
          }
        : true;
      candidates.push({
        change: {
          kind: "set_fact",
          key: factKey,
          from: raw,
          to: requiresDet ? { value: true, extraction: "byte_verified", trust: "trusted_pinned" } : true,
          description: `Set world fact '${factKey}' to true${requiresDet ? " (requires host-pinned byte_verified fact)" : ""}`,
        },
        conflictGroup: `fact:${factKey}`,
        effects: { worldFacts: { [factKey]: toValue } },
      });
    }
  }

  for (const factKey of nonSealedDeactivatableFacts) {
    if (activeSealedProhibitionFacts.has(factKey)) continue;
    const raw = Object.hasOwn(reqWorldFacts, factKey) ? reqWorldFacts[factKey] : undefined;
    const requiresDet = factRequiresDet.get(factKey) === true;
    if (!isFactEffectively(raw, false, requiresDet, callerPinSet)) {
      const needsWrapper = requiresDet || (raw !== undefined && raw !== null && typeof raw === "object");
      const toValue: WorldFactInput = needsWrapper
        ? {
            value: false,
            source: "deterministic",
            extraction: "byte_verified",
            trust: "trusted_pinned",
            taint: "clean",
            pin_sha256: WHATIF_SIM_PIN_SHA256,
          }
        : false;
      candidates.push({
        change: {
          kind: "set_fact",
          key: factKey,
          from: raw,
          to: requiresDet ? { value: false, extraction: "byte_verified", trust: "trusted_pinned" } : false,
          description: `Set world fact '${factKey}' to false${requiresDet ? " (requires host-pinned byte_verified fact)" : ""}`,
        },
        conflictGroup: `fact:${factKey}`,
        effects: { worldFacts: { [factKey]: toValue } },
      });
    }
  }

  const expiryIso = new Date(safeNowMs + 365 * 86_400_000).toISOString();
  for (const role of candidateRoles) {
    if (hasCredentialForRole(role, initialTrustedCreds, ontology)) {
      continue;
    }
    const issuerPair = resolveValidIssuerPair(role, ontology);
    if (!issuerPair) {
      continue;
    }
    const cred: PresentedCredential = {
      issuer: issuerPair.issuerKey,
      role: issuerPair.authorizedRole,
      claim: "whatif-counterfactual",
      expires_at: expiryIso,
    };
    candidates.push({
      change: {
        kind: "add_credential",
        key: role,
        from: undefined,
        to: cred,
        description: `Present valid trusted-issuer credential for role '${role}' from '${issuerPair.issuerKey}'`,
      },
      conflictGroup: `cred:${role}`,
      effects: { addCredentials: [cred] },
    });
  }

  // Category (c): Obligation-only DISPENSATION candidates (when >= 2 prerequisites needed)
  const relevantIssuedObligations = new Set<string>(initialRes.issued_obligations ?? []);
  for (const atom of scopeMatchedAtoms) {
    if (atom.modality !== "DISPENSATION") continue;
    const waives = atom.waives_atom_ids ?? [];
    if (waives.length === 0) continue;

    const waivesProh = waives.some((wid) => atomsById.get(wid)?.modality === "PROHIBITED");
    if (waivesProh) continue;

    const waivesActiveObligation = waives.some((wid) => {
      if (relevantIssuedObligations.has(wid)) return true;
      const target = atomsById.get(wid);
      return (
        target !== undefined &&
        (target.modality === "OBLIGATORY" ||
          target.modality === "CONDITIONAL" ||
          target.modality === "DEADLINE")
      );
    });
    if (!waivesActiveObligation) continue;

    const predRes = evaluateAtomPredicates(atom.context_predicates, effectiveCtx, fallbackTopLevel);
    if (predRes.status !== "satisfied") continue;

    const dispFacts = (atom.required_facts ?? []).filter((f) => !FORBIDDEN_PATH_SEGMENTS.has(f));
    if (dispFacts.some((f) => activeSealedProhibitionFacts.has(f) || allProhibitionFacts.has(f))) {
      continue;
    }

    const addCreds: PresentedCredential[] = [];
    if (atom.trusted_issuer_role && !hasCredentialForRole(atom.trusted_issuer_role, initialTrustedCreds, ontology)) {
      const issuerPair = resolveValidIssuerPair(atom.trusted_issuer_role, ontology);
      if (!issuerPair) continue;
      addCreds.push({
        issuer: issuerPair.issuerKey,
        role: issuerPair.authorizedRole,
        claim: "whatif-dispensation",
        expires_at: expiryIso,
      });
    }

    const addFacts: Record<string, WorldFactInput> = {};
    const requiresDet = atom.require_deterministic_facts === true;
    for (const f of dispFacts) {
      const raw = Object.hasOwn(reqWorldFacts, f) ? reqWorldFacts[f] : undefined;
      if (!isFactEffectively(raw, true, requiresDet, callerPinSet)) {
        addFacts[f] =
          requiresDet || (raw !== undefined && raw !== null && typeof raw === "object")
            ? {
                value: true,
                source: "deterministic",
                extraction: "byte_verified",
                trust: "trusted_pinned",
                taint: "clean",
                pin_sha256: WHATIF_SIM_PIN_SHA256,
              }
            : true;
      }
    }

    const prereqCount = addCreds.length + Object.keys(addFacts).length;
    if (prereqCount >= 2) {
      candidates.push({
        change: {
          kind: "enable_dispensation",
          key: atom.id,
          from: false,
          to: true,
          description: `Enable obligation-only dispensation '${atom.id}'`,
        },
        conflictGroup: `disp:${atom.id}`,
        effects: {
          ...(Object.keys(addFacts).length > 0 ? { worldFacts: addFacts } : {}),
          ...(addCreds.length > 0 ? { addCredentials: addCreds } : {}),
        },
      });
    }
  }

  const kindOrder = (kind: WhatIfChange["kind"]): number => {
    if (kind === "set_fact") return 0;
    if (kind === "add_credential") return 1;
    return 2;
  };
  candidates.sort((a, b) => {
    const ko = kindOrder(a.change.kind) - kindOrder(b.change.kind);
    if (ko !== 0) return ko;
    const kc = a.change.key.localeCompare(b.change.key);
    if (kc !== 0) return kc;
    return stableStringify(a.change.to).localeCompare(stableStringify(b.change.to));
  });

  // Step 5: Level-order BFS (k = 1 .. maxChanges) with inclusion-minimal pruning
  const solutions: WhatIfSolution[] = [];
  const winningSets: number[][] = [];
  const visitedStates = new Set<string>([canonicalStateSignature(reqWorldFacts, baseCreds)]);
  let truncated = false;

  const isSupersetOfWinner = (combo: readonly number[]): boolean => {
    if (winningSets.length === 0) return false;
    const comboSet = new Set(combo);
    return winningSets.some((w) => w.every((idx) => comboSet.has(idx)));
  };

  const evaluateCombo = (combo: number[]): void => {
    if (solutions.length >= maxSolutions || truncated) return;
    if (isSupersetOfWinner(combo)) return;

    const nextFacts = cloneWorldFactsSafely(reqWorldFacts);
    const nextCreds = baseCreds.map((c) => ({ ...c }));
    for (const idx of combo) {
      const cand = candidates[idx]!;
      if (cand.effects.worldFacts) {
        for (const [fk, fv] of Object.entries(cand.effects.worldFacts)) {
          nextFacts[fk] = fv;
        }
      }
      if (cand.effects.addCredentials) {
        for (const c of cand.effects.addCredentials) {
          nextCreds.push({ ...c });
        }
      }
    }

    const sig = canonicalStateSignature(nextFacts, nextCreds);
    if (visitedStates.has(sig)) return;
    visitedStates.add(sig);

    if (evalCount >= maxEvals) {
      truncated = true;
      return;
    }
    evalCount += 1;

    const clonedReq: EvaluateRequest = {
      ...req,
      world_facts: nextFacts,
      credentials: nextCreds,
    };
    const res = evaluateDeonticRequest(clonedReq, stack, evalOpts);
    if (VERDICT_RANK[res.verdict] <= VERDICT_RANK[targetVerdict]) {
      winningSets.push([...combo]);
      solutions.push({
        changes: combo.map((idx) => candidates[idx]!.change),
        resulting_verdict: res.verdict,
        resulting_execution_decision: res.execution_decision,
      });
    }
  };

  const searchLevel = (
    targetSize: number,
    startIdx: number,
    currentCombo: number[],
    usedConflictGroups: Set<string>,
  ): void => {
    if (truncated || solutions.length >= maxSolutions) return;
    if (currentCombo.length === targetSize) {
      evaluateCombo(currentCombo);
      return;
    }
    if (isSupersetOfWinner(currentCombo)) return;

    const remainingNeeded = targetSize - currentCombo.length;
    for (let i = startIdx; i <= candidates.length - remainingNeeded; i++) {
      if (truncated || solutions.length >= maxSolutions) return;
      const cand = candidates[i]!;
      if (usedConflictGroups.has(cand.conflictGroup)) continue;

      currentCombo.push(i);
      usedConflictGroups.add(cand.conflictGroup);
      searchLevel(targetSize, i + 1, currentCombo, usedConflictGroups);
      usedConflictGroups.delete(cand.conflictGroup);
      currentCombo.pop();
    }
  };

  const effectiveMaxChanges = Math.min(maxChanges, candidates.length);
  for (let k = 1; k <= effectiveMaxChanges; k++) {
    if (truncated || solutions.length >= maxSolutions) break;
    searchLevel(k, 0, [], new Set<string>());
  }

  return {
    satisfiable: solutions.length > 0,
    initial_verdict: initialRes.verdict,
    target_verdict: targetVerdict,
    solutions,
    blocking_atoms: solutions.length > 0 ? [] : blockingAtoms,
    eval_count: evalCount,
    truncated,
    kb_hash: stack.kb_hash,
  };
}
