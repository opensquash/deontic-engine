import { composePacks, computeKbHash } from "./composer.js";
import {
  detectOntologyCycles,
  detectPriorityCycles,
  hasPriorityOver,
} from "./ontology.js";
import { FORBIDDEN_PATH_SEGMENTS, stableStringify } from "./predicates.js";
import type {
  AtomCatalog,
  AuthorityAsymmetry,
  ComposedKnowledgeBase,
  DeclarativeValidatorRule,
  DeonticAtom,
  DeonticModality,
  DomainOntology,
  HitPolicy,
  LoadedPack,
  ProvenanceMode,
  ValidationIssue,
  ValidationOptions,
  ValidationReport,
  ValidationResult,
} from "./types.js";
import {
  CompositionError,
  MODALITY_TO_OPERATOR,
  VALID_MODALITIES,
  VALID_PROVENANCE_MODES,
  VALID_RISK_LEVELS,
  VALID_VERSION_STATUSES,
} from "./types.js";
import { runDeclarativeValidators } from "./validators.js";

const PROBE_REQUIRED_MODALITIES: ReadonlySet<DeonticModality> = new Set<DeonticModality>([
  "OBLIGATORY",
  "PROHIBITED",
  "CONDITIONAL",
  "DEADLINE",
  "CONTRARY_TO_DUTY",
]);

function stripPdfPageHeadersInternal(input: string): string {
  return input.replace(/\f[\s\S]{0,400}?\b\d+\s+of\s+\d+\b/g, " ");
}

export function normalizeWhitespace(input: string): string {
  return input
    .replace(/[\u2018\u2019]/g, "'")
    .replace(/[\u201C\u201D]/g, '"')
    .replace(/[\u2013\u2014]/g, "-")
    .replace(/\s+/g, " ")
    .trim();
}

export function normalizeSourceTextForVerbatim(input: string): string {
  return normalizeWhitespace(stripPdfPageHeadersInternal(input));
}

function canonicalStateKey(raw: string): string {
  return raw
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, " ")
    .trim();
}

function createEmptyModalityCounts(): Record<DeonticModality, number> {
  return {
    OBLIGATORY: 0,
    PROHIBITED: 0,
    PERMITTED: 0,
    CONDITIONAL: 0,
    EXCEPTION: 0,
    DISPENSATION: 0,
    SANCTION: 0,
    DEADLINE: 0,
    CONTRARY_TO_DUTY: 0,
  };
}

function dedupeIssues(issues: ValidationIssue[]): ValidationIssue[] {
  const seen = new Set<string>();
  const out: ValidationIssue[] = [];
  for (const issue of issues) {
    const key = `${issue.severity}\0${issue.code}\0${issue.atom_id ?? ""}\0${issue.pack_id ?? ""}\0${issue.message}`;
    if (!seen.has(key)) {
      seen.add(key);
      out.push(issue);
    }
  }
  return out;
}

function isValidReciprocalBinding(rb: unknown): boolean {
  if (!rb || typeof rb !== "object" || Array.isArray(rb)) return false;
  const obj = rb as Record<string, unknown>;
  return (
    typeof obj.binds_requester === "boolean" &&
    typeof obj.risk_level === "string" &&
    VALID_RISK_LEVELS.has(obj.risk_level as never)
  );
}

function buildAtomGuardSignature(atom: DeonticAtom): string | null {
  const hasPreds = Array.isArray(atom.context_predicates) && atom.context_predicates.length > 0;
  const hasFacts = Array.isArray(atom.required_facts) && atom.required_facts.length > 0;
  if (!hasPreds && !hasFacts) return null;
  return stableStringify({
    cp: atom.context_predicates ?? [],
    rf: atom.required_facts ?? [],
  });
}

function runQ3CoherenceChecks(
  atoms: readonly DeonticAtom[],
  priorityMap: Map<string, string[]>,
  defaultHitPolicy: HitPolicy,
  errors: ValidationIssue[],
  warnings: ValidationIssue[],
  packId?: string,
): void {
  const buckets = new Map<string, DeonticAtom[]>();
  for (const atom of atoms) {
    if (!atom.target_action_class && !atom.target_resource_class) {
      continue;
    }
    const scopeKey = `${atom.target_action_class ?? "*"}::${atom.target_resource_class ?? "*"}`;
    const list = buckets.get(scopeKey);
    if (list) {
      list.push(atom);
    } else {
      buckets.set(scopeKey, [atom]);
    }
  }

  for (const [scopeKey, group] of buckets.entries()) {
    const perms = group.filter(
      (a) => a.modality === "PERMITTED" || a.modality === "EXCEPTION",
    );
    const prohs = group.filter((a) => a.modality === "PROHIBITED");

    for (const p of perms) {
      for (const f of prohs) {
        if (
          !hasPriorityOver(p.id, f.id, priorityMap) &&
          !hasPriorityOver(f.id, p.id, priorityMap)
        ) {
          errors.push({
            severity: "error",
            code: "Q3_UNORDERED_CONTRADICTION",
            atom_id: p.id,
            pack_id: packId,
            message: `Unordered modality contradiction in scope '${scopeKey}': '${p.id}' (${p.modality}) and '${f.id}' (PROHIBITED) lack priority_over ordering.`,
          });
        }
      }
    }

    const nonDisp = group.filter((a) => a.modality !== "DISPENSATION");
    for (let i = 0; i < nonDisp.length; i++) {
      const a = nonDisp[i]!;
      const outputsA = a.decision_outputs;
      if (!outputsA || typeof outputsA !== "object") continue;

      for (let j = i + 1; j < nonDisp.length; j++) {
        const b = nonDisp[j]!;
        const outputsB = b.decision_outputs;
        if (!outputsB || typeof outputsB !== "object") continue;

        const polA = a.output_hit_policy ?? defaultHitPolicy;
        const polB = b.output_hit_policy ?? defaultHitPolicy;
        if (polA !== "priority" && polB !== "priority") continue;

        if (hasPriorityOver(a.id, b.id, priorityMap) || hasPriorityOver(b.id, a.id, priorityMap)) {
          continue;
        }

        const guardA = buildAtomGuardSignature(a);
        const guardB = buildAtomGuardSignature(b);
        if (guardA !== null && guardB !== null && guardA !== guardB) {
          continue;
        }

        for (const k of Object.keys(outputsA)) {
          if (!Object.hasOwn(outputsB, k)) continue;
          const valA = outputsA[k];
          const valB = outputsB[k];
          if (valA === undefined || valB === undefined) continue;
          if (stableStringify(valA) !== stableStringify(valB)) {
            warnings.push({
              severity: "warning",
              code: "Q3_DECISION_OUTPUT_PRIORITY_CONFLICT",
              atom_id: a.id,
              pack_id: packId,
              message: `Incomparable decision_outputs['${k}'] under 'priority' policy between '${a.id}' and '${b.id}' in scope '${scopeKey}'.`,
            });
          }
        }
      }
    }
  }
}

interface InternalLintOptions extends ValidationOptions {
  packId?: string;
  packProvenanceMode?: ProvenanceMode;
  packVersionStatus?: string;
  defaultHitPolicy?: HitPolicy;
  stackAtomsById?: Map<string, DeonticAtom>;
  stackPriorityMap?: Map<string, string[]>;
  isMultiPackMember?: boolean;
  skipDeclarativeValidators?: boolean;
}

function lintCatalogCore(
  catalog: AtomCatalog,
  sourceTexts: Record<string, string>,
  options?: InternalLintOptions,
): ValidationResult {
  const errors: ValidationIssue[] = [];
  const warnings: ValidationIssue[] = [];
  const modalityCounts = createEmptyModalityCounts();
  let highReciprocalCount = 0;
  const externalRefSet = new Set<string>();
  const packId = options?.packId;

  if (options?.packVersionStatus === "quarantined_poison") {
    errors.push({
      severity: "error",
      code: "QUARANTINED_SOURCE",
      pack_id: packId,
      message: `Pack '${packId ?? "unknown"}' is marked quarantined_poison.`,
    });
  }

  const atoms = Array.isArray(catalog?.atoms) ? catalog.atoms : [];
  if (atoms.length === 0) {
    errors.push({
      severity: "error",
      code: "EMPTY_CATALOG",
      pack_id: packId,
      message: "Catalog contains zero atoms.",
    });
    return {
      passed: false,
      atom_count: 0,
      modality_counts: modalityCounts,
      high_reciprocal_count: 0,
      unresolved_external_refs: [],
      errors,
      warnings,
    };
  }

  const catStatus = catalog.provenance_authority?.version_status;
  if (!catStatus || !VALID_VERSION_STATUSES.has(catStatus)) {
    errors.push({
      severity: "error",
      code: "INVALID_CATALOG_VERSION_STATUS",
      pack_id: packId,
      message: `Catalog '${catalog.catalog_id ?? ""}' has invalid or missing provenance_authority.version_status '${String(catStatus)}'.`,
    });
  } else if (catStatus === "quarantined_poison") {
    errors.push({
      severity: "error",
      code: "QUARANTINED_SOURCE",
      pack_id: packId,
      message: `Catalog '${catalog.catalog_id ?? ""}' provenance_authority is marked quarantined_poison.`,
    });
  }

  const localAtomIds = new Set<string>();
  const localAtomsById = new Map<string, DeonticAtom>();
  for (const atom of atoms) {
    if (typeof atom.id === "string" && atom.id.trim().length > 0) {
      if (!localAtomsById.has(atom.id)) {
        localAtomsById.set(atom.id, atom);
      }
    }
  }

  const refAtomsById = options?.stackAtomsById ?? localAtomsById;
  const priorityMap = options?.stackPriorityMap ?? new Map<string, string[]>();
  if (!options?.stackPriorityMap) {
    for (const atom of atoms) {
      if (typeof atom.id === "string" && atom.id.length > 0) {
        priorityMap.set(atom.id, Array.isArray(atom.priority_over) ? atom.priority_over : []);
      }
    }
  }

  const seenStateKeys = new Map<string, string>();
  const normalizedSourceCache = new Map<string, string>();
  const getNormalizedSource = (key: string): string | undefined => {
    const raw = Object.hasOwn(sourceTexts, key) ? sourceTexts[key] : undefined;
    if (typeof raw !== "string") return undefined;
    let cached = normalizedSourceCache.get(key);
    if (cached === undefined) {
      cached = normalizeSourceTextForVerbatim(raw);
      normalizedSourceCache.set(key, cached);
    }
    return cached;
  };

  for (const atom of atoms) {
    const atomId = typeof atom.id === "string" ? atom.id : "";
    if (atomId.trim().length === 0) {
      errors.push({
        severity: "error",
        code: "DUPLICATE_OR_MISSING_ID",
        pack_id: packId,
        message: "Atom is missing a non-empty 'id'.",
      });
    } else if (FORBIDDEN_PATH_SEGMENTS.has(atomId)) {
      errors.push({
        severity: "error",
        code: "FORBIDDEN_IDENTIFIER_KEY",
        atom_id: atomId,
        pack_id: packId,
        message: `Forbidden prototype key as atom id '${atomId}'.`,
      });
    } else if (localAtomIds.has(atomId)) {
      errors.push({
        severity: "error",
        code: "DUPLICATE_OR_MISSING_ID",
        atom_id: atomId,
        pack_id: packId,
        message: `Duplicate atom id '${atomId}' within catalog.`,
      });
    } else {
      localAtomIds.add(atomId);
    }

    if (!VALID_VERSION_STATUSES.has(atom.version_status)) {
      errors.push({
        severity: "error",
        code: "INVALID_ATOM_VERSION_STATUS",
        atom_id: atomId || undefined,
        pack_id: packId,
        message: `Atom '${atomId}' has invalid version_status '${String(atom.version_status)}'.`,
      });
    } else if (atom.version_status === "quarantined_poison") {
      errors.push({
        severity: "error",
        code: "QUARANTINED_SOURCE",
        atom_id: atomId || undefined,
        pack_id: packId,
        message: `Atom '${atomId}' is marked quarantined_poison.`,
      });
    }

    const effectiveMode =
      atom.provenance_mode ??
      catalog.provenance_mode ??
      options?.packProvenanceMode ??
      options?.provenanceMode ??
      "strict_verbatim";

    if (!VALID_PROVENANCE_MODES.has(effectiveMode)) {
      errors.push({
        severity: "error",
        code: "INVALID_PROVENANCE_MODE",
        atom_id: atomId || undefined,
        pack_id: packId,
        message: `Atom '${atomId}' has invalid provenance_mode '${String(effectiveMode)}'.`,
      });
    }

    if (typeof atom.actor !== "string" || atom.actor.trim().length === 0) {
      errors.push({
        severity: "error",
        code: "MISSING_ACTOR",
        atom_id: atomId || undefined,
        pack_id: packId,
        message: `Atom '${atomId}' is missing a non-empty 'actor'.`,
      });
    }

    if (VALID_MODALITIES.has(atom.modality)) {
      modalityCounts[atom.modality] += 1;
    }

    if (effectiveMode === "strict_verbatim") {
      if (typeof atom.source_doc !== "string" || atom.source_doc.trim().length === 0) {
        errors.push({
          severity: "error",
          code: "MISSING_SOURCE_DOC",
          atom_id: atomId || undefined,
          pack_id: packId,
          message: `Atom '${atomId}' (strict_verbatim) is missing 'source_doc'.`,
        });
      }
      if (typeof atom.required_state !== "string" || atom.required_state.trim().length === 0) {
        errors.push({
          severity: "error",
          code: "MISSING_REQUIRED_STATE",
          atom_id: atomId || undefined,
          pack_id: packId,
          message: `Atom '${atomId}' (strict_verbatim) is missing 'required_state'.`,
        });
      }
      if (typeof atom.pin_cite !== "string" || atom.pin_cite.trim().length === 0) {
        errors.push({
          severity: "error",
          code: "MISSING_PIN_CITE",
          atom_id: atomId || undefined,
          pack_id: packId,
          message: `Atom '${atomId}' (strict_verbatim) is missing 'pin_cite'.`,
        });
      }
      if (typeof atom.verbatim_quote !== "string" || atom.verbatim_quote.trim().length < 15) {
        errors.push({
          severity: "error",
          code: "MISSING_VERBATIM_QUOTE",
          atom_id: atomId || undefined,
          pack_id: packId,
          message: `Atom '${atomId}' (strict_verbatim) requires 'verbatim_quote' of at least 15 characters.`,
        });
      }
      if (
        PROBE_REQUIRED_MODALITIES.has(atom.modality) &&
        (typeof atom.observable_probe !== "string" || atom.observable_probe.trim().length < 12)
      ) {
        errors.push({
          severity: "error",
          code: "MISSING_OBSERVABLE_PROBE",
          atom_id: atomId || undefined,
          pack_id: packId,
          message: `Atom '${atomId}' (${atom.modality}) requires 'observable_probe' of at least 12 characters.`,
        });
      }
      if (!isValidReciprocalBinding(atom.reciprocal_binding)) {
        errors.push({
          severity: "error",
          code: "INVALID_RECIPROCAL_BINDING",
          atom_id: atomId || undefined,
          pack_id: packId,
          message: `Atom '${atomId}' (strict_verbatim) requires valid 'reciprocal_binding'.`,
        });
      }
    } else if (effectiveMode === "operational_rule") {
      const hasState = typeof atom.required_state === "string" && atom.required_state.trim().length > 0;
      const hasRat = typeof atom.rationale === "string" && atom.rationale.trim().length > 0;
      if (!hasState && !hasRat) {
        errors.push({
          severity: "error",
          code: "MISSING_RATIONALE_OR_STATE",
          atom_id: atomId || undefined,
          pack_id: packId,
          message: `Atom '${atomId}' (operational_rule) requires 'required_state' or 'rationale'.`,
        });
      }
      if (
        PROBE_REQUIRED_MODALITIES.has(atom.modality) &&
        (typeof atom.observable_probe !== "string" || atom.observable_probe.trim().length < 12)
      ) {
        errors.push({
          severity: "error",
          code: "MISSING_OBSERVABLE_PROBE",
          atom_id: atomId || undefined,
          pack_id: packId,
          message: `Atom '${atomId}' (${atom.modality}) requires 'observable_probe' of at least 12 characters.`,
        });
      }
      if (atom.reciprocal_binding !== undefined && !isValidReciprocalBinding(atom.reciprocal_binding)) {
        errors.push({
          severity: "error",
          code: "INVALID_RECIPROCAL_BINDING",
          atom_id: atomId || undefined,
          pack_id: packId,
          message: `Atom '${atomId}' has invalid 'reciprocal_binding'.`,
        });
      }
    }

    if (typeof atom.observable_probe === "string" && atom.observable_probe.includes("[REVIEW:")) {
      warnings.push({
        severity: "warning",
        code: "UNBOUND_PROBE",
        atom_id: atomId || undefined,
        pack_id: packId,
        message: `Atom '${atomId}' observable_probe contains unresolved '[REVIEW:' marker.`,
      });
    }

    if (atom.reciprocal_binding?.risk_level === "high") {
      highReciprocalCount += 1;
    }

    const srcNorm =
      (typeof atom.source_doc === "string" ? getNormalizedSource(atom.source_doc) : undefined) ??
      getNormalizedSource("*");
    if (
      srcNorm !== undefined &&
      typeof atom.verbatim_quote === "string" &&
      atom.verbatim_quote.trim().length > 0
    ) {
      const normQuote = normalizeWhitespace(atom.verbatim_quote);
      if (!srcNorm.includes(normQuote)) {
        errors.push({
          severity: "error",
          code: "VERBATIM_MISMATCH",
          atom_id: atomId || undefined,
          pack_id: packId,
          message: `Atom '${atomId}' verbatim_quote was not found in normalized source text '${atom.source_doc}'.`,
        });
      }
    }

    // Q2: Self-referential loop
    const normTrigger = canonicalStateKey(atom.trigger_condition ?? "");
    const normState = canonicalStateKey(atom.required_state ?? "");
    if (normTrigger.length >= 12 && normState.length >= 12 && normTrigger === normState) {
      errors.push({
        severity: "error",
        code: "Q2_SELF_REFERENTIAL_LOOP",
        atom_id: atomId || undefined,
        pack_id: packId,
        message: `Atom '${atomId}' has self-referential trigger_condition identical to required_state.`,
      });
    }

    // Q4: Modality / Operator alignment
    if (!VALID_MODALITIES.has(atom.modality) || MODALITY_TO_OPERATOR[atom.modality] !== atom.operator) {
      errors.push({
        severity: "error",
        code: "Q4_OPERATOR_MISMATCH",
        atom_id: atomId || undefined,
        pack_id: packId,
        message: `Atom '${atomId}' modality '${String(atom.modality)}' does not match operator '${String(atom.operator)}'.`,
      });
    }

    if (atom.modality === "PERMITTED") {
      const textToInspect = atom.verbatim_quote ?? atom.rationale ?? "";
      if (/\b(?:shall\s+not|must\s+not|prohibited|not\s+permitted)\b/i.test(textToInspect)) {
        warnings.push({
          severity: "warning",
          code: "Q4_MODAL_CUE_MISMATCH",
          atom_id: atomId || undefined,
          pack_id: packId,
          message: `PERMITTED atom '${atomId}' contains prohibitive modal cue language.`,
        });
      }
    }

    // Q4: Referential integrity
    for (const refId of atom.internal_atom_refs ?? []) {
      if (!refAtomsById.has(refId)) {
        errors.push({
          severity: "error",
          code: "UNRESOLVED_INTERNAL_REF",
          atom_id: atomId || undefined,
          pack_id: packId,
          message: `Atom '${atomId}' references missing internal_atom_ref '${refId}'.`,
        });
      }
    }

    for (const targetId of atom.priority_over ?? []) {
      const target = refAtomsById.get(targetId);
      if (!target) {
        errors.push({
          severity: "error",
          code: "UNRESOLVED_PRIORITY_TARGET",
          atom_id: atomId || undefined,
          pack_id: packId,
          message: `Atom '${atomId}' references missing priority_over target '${targetId}'.`,
        });
      } else if (target.modality === "PROHIBITED" && target.sealed === true) {
        errors.push({
          severity: "error",
          code: "SEALED_PROHIBITION_OVERRIDE_FORBIDDEN",
          atom_id: atomId || undefined,
          pack_id: packId,
          message: `Atom '${atomId}' cannot declare priority_over sealed prohibition '${targetId}'.`,
        });
      }
    }

    if ((atom.waives_atom_ids?.length ?? 0) > 0 && atom.modality !== "DISPENSATION") {
      errors.push({
        severity: "error",
        code: "INVALID_WAIVER_MODALITY",
        atom_id: atomId || undefined,
        pack_id: packId,
        message: `Atom '${atomId}' declares waives_atom_ids with non-DISPENSATION modality '${atom.modality}'.`,
      });
    }
    for (const waivedId of atom.waives_atom_ids ?? []) {
      const target = refAtomsById.get(waivedId);
      if (!target) {
        errors.push({
          severity: "error",
          code: "UNRESOLVED_WAIVER_TARGET",
          atom_id: atomId || undefined,
          pack_id: packId,
          message: `Atom '${atomId}' waives missing target '${waivedId}'.`,
        });
      } else if (target.modality === "PROHIBITED") {
        errors.push({
          severity: "error",
          code: "DISPENSATION_CANNOT_WAIVE_PROHIBITION",
          atom_id: atomId || undefined,
          pack_id: packId,
          message: `Dispensation '${atomId}' cannot waive PROHIBITED atom '${waivedId}'.`,
        });
      }
    }

    for (const ctdTarget of atom.ctd_on_violation_of ?? []) {
      if (ctdTarget !== "*" && !refAtomsById.has(ctdTarget)) {
        errors.push({
          severity: "error",
          code: "UNRESOLVED_CTD_TARGET",
          atom_id: atomId || undefined,
          pack_id: packId,
          message: `Atom '${atomId}' references missing ctd_on_violation_of target '${ctdTarget}'.`,
        });
      }
    }

    for (const extRef of atom.external_doc_refs ?? []) {
      if (typeof extRef === "string" && extRef.trim().length > 0) {
        externalRefSet.add(extRef.trim());
      }
    }

    // Q5: Precondition minimalism
    if (
      (atom.priority_over?.length ?? 0) > 0 &&
      /\b(?:unless|except\s+when|without\s+consent|not\s+complied)\b/i.test(atom.trigger_condition ?? "")
    ) {
      warnings.push({
        severity: "warning",
        code: "Q5_REDUNDANT_EXCEPTION_PRECONDITION",
        atom_id: atomId || undefined,
        pack_id: packId,
        message: `Atom '${atomId}' combines priority_over with redundant exception phrasing in trigger_condition.`,
      });
    }

    // Q6: Duplicate state proliferation
    if (normState.length >= 18) {
      const prevAtomId = seenStateKeys.get(normState);
      if (prevAtomId !== undefined && prevAtomId !== atomId) {
        warnings.push({
          severity: "warning",
          code: "Q6_DUPLICATE_STATE_PROLIFERATION",
          atom_id: atomId || undefined,
          pack_id: packId,
          message: `Atom '${atomId}' duplicates required_state of '${prevAtomId}'.`,
        });
      } else if (prevAtomId === undefined) {
        seenStateKeys.set(normState, atomId);
      }
    }
  }

  // Q1: Completeness
  if (modalityCounts.PROHIBITED === 0) {
    const issue: ValidationIssue = {
      severity:
        !options?.isMultiPackMember && options?.strictCompleteness ? "error" : "warning",
      code: "Q1_NO_BASE_PROHIBITION",
      pack_id: packId,
      message: "No PROHIBITED base rules defined in catalog.",
    };
    if (issue.severity === "error") {
      errors.push(issue);
    } else {
      warnings.push(issue);
    }
  }

  // Q2: Cycles
  const prioCycles = detectPriorityCycles(atoms);
  for (const cycle of prioCycles) {
    errors.push({
      severity: "error",
      code: "Q2_PRIORITY_CYCLE",
      pack_id: packId,
      message: `Priority cycle detected: ${cycle.join(" -> ")}`,
    });
  }

  if (options?.ontology) {
    const ontCycles = detectOntologyCycles(options.ontology);
    for (const cycle of ontCycles) {
      errors.push({
        severity: "error",
        code: "Q2_ONTOLOGY_SUBCLASS_CYCLE",
        pack_id: packId,
        message: `Ontology subClassOf cycle detected: ${cycle.join(" -> ")}`,
      });
    }
  }

  // Q3: Semantic coherence
  runQ3CoherenceChecks(
    atoms,
    priorityMap,
    options?.defaultHitPolicy ?? "collect",
    errors,
    warnings,
    packId,
  );

  if (externalRefSet.size > 0) {
    warnings.push({
      severity: "warning",
      code: "EXTERNAL_CROSS_REFS_UNRESOLVED",
      pack_id: packId,
      message: `Catalog contains ${externalRefSet.size} unresolved external_doc_refs: ${[...externalRefSet].sort().join(", ")}`,
    });
  }

  // Declarative validators
  if (!options?.skipDeclarativeValidators && options?.validators && options.validators.length > 0) {
    const valIssues = runDeclarativeValidators(catalog, options.validators, {
      packId,
      defaultProvenanceMode: options?.packProvenanceMode ?? options?.provenanceMode,
    });
    for (const vi of valIssues) {
      if (vi.severity === "error") {
        errors.push(vi);
      } else {
        warnings.push(vi);
      }
    }
  }

  const dedupErrors = dedupeIssues(errors);
  const dedupWarnings = dedupeIssues(warnings);

  return {
    passed: dedupErrors.length === 0,
    atom_count: atoms.length,
    modality_counts: modalityCounts,
    high_reciprocal_count: highReciprocalCount,
    unresolved_external_refs: [...externalRefSet].sort(),
    errors: dedupErrors,
    warnings: dedupWarnings,
  };
}

export function validateCatalog(
  catalog: AtomCatalog,
  sourceText?: string,
  options?: ValidationOptions,
): ValidationResult {
  const sourceTexts: Record<string, string> = { ...(options?.sourceTexts ?? {}) };
  if (typeof sourceText === "string") {
    sourceTexts["*"] = sourceText;
  }
  return lintCatalogCore(catalog, sourceTexts, options);
}

function getPackCatalogsInternal(pack: LoadedPack): AtomCatalog[] {
  if (Array.isArray(pack.catalogs) && pack.catalogs.length > 0) {
    return pack.catalogs;
  }
  if (pack.catalog) {
    return [pack.catalog];
  }
  return [];
}

function mergePackCatalogs(pack: LoadedPack): AtomCatalog {
  const catalogs = getPackCatalogsInternal(pack);
  if (catalogs.length === 1) {
    return catalogs[0]!;
  }
  const mergedAtoms: DeonticAtom[] = [];
  for (const cat of catalogs) {
    if (Array.isArray(cat.atoms)) {
      mergedAtoms.push(...cat.atoms);
    }
  }
  const baseAuthority = catalogs[0]?.provenance_authority ?? {
    document_name: pack.manifest.title ?? pack.manifest.pack_id,
    version_status: pack.manifest.version_status,
  };
  return {
    schema_version: catalogs[0]?.schema_version ?? "3.0.0",
    catalog_id: pack.manifest.pack_id,
    title: pack.manifest.title ?? pack.manifest.pack_id,
    provenance_mode: pack.manifest.provenance_mode,
    provenance_authority: baseAuthority,
    atoms: mergedAtoms,
  };
}

function isComposedKnowledgeBaseInput(input: unknown): input is ComposedKnowledgeBase {
  return (
    Boolean(input) &&
    typeof input === "object" &&
    "pack_order" in (input as object) &&
    "kb_hash" in (input as object) &&
    "atoms" in (input as object)
  );
}

function isLoadedPackInput(input: unknown): input is LoadedPack {
  return (
    Boolean(input) &&
    typeof input === "object" &&
    "manifest" in (input as object) &&
    "ontology" in (input as object)
  );
}

export function validatePackOrCatalog(
  input: LoadedPack | LoadedPack[] | ComposedKnowledgeBase | AtomCatalog,
  opts?: ValidationOptions & { strictAtomRefs?: boolean },
): ValidationReport {
  if (!Array.isArray(input) && !isComposedKnowledgeBaseInput(input) && !isLoadedPackInput(input)) {
    const res = lintCatalogCore(input, opts?.sourceTexts ?? {}, opts);
    return { ...res };
  }

  if (isComposedKnowledgeBaseInput(input)) {
    const sourceTexts: Record<string, string> = {
      ...(input.source_texts ?? {}),
      ...(opts?.sourceTexts ?? {}),
    };
    const stackAtomsById =
      input.atomsById instanceof Map
        ? input.atomsById
        : new Map<string, DeonticAtom>(input.atoms.map((a) => [a.id, a]));
    const stackPriorityMap = new Map<string, string[]>();
    for (const atom of input.atoms) {
      stackPriorityMap.set(atom.id, Array.isArray(atom.priority_over) ? atom.priority_over : []);
    }
    const allValidators: DeclarativeValidatorRule[] = [
      ...(input.validators ?? []),
      ...(opts?.validators ?? []),
    ];
    const res = lintCatalogCore(input.catalog, sourceTexts, {
      ...opts,
      ontology: opts?.ontology ?? input.ontology,
      defaultHitPolicy: input.default_hit_policy,
      stackAtomsById,
      stackPriorityMap,
      validators: allValidators,
    });
    return {
      ...res,
      kb_hash: input.kb_hash,
    };
  }

  const packs: LoadedPack[] = Array.isArray(input) ? input : [input];
  if (packs.length === 0) {
    return {
      passed: false,
      atom_count: 0,
      modality_counts: createEmptyModalityCounts(),
      high_reciprocal_count: 0,
      unresolved_external_refs: [],
      errors: [
        {
          severity: "error",
          code: "EMPTY_PACK_STACK",
          message: "Pack stack must contain at least one pack.",
        },
      ],
      warnings: [],
    };
  }

  const allStackAtoms: DeonticAtom[] = [];
  const stackAtomsById = new Map<string, DeonticAtom>();
  const stackPriorityMap = new Map<string, string[]>();
  const mergedSourceTexts: Record<string, string> = {};
  const allValidators: DeclarativeValidatorRule[] = [];
  let defaultHitPolicy: HitPolicy = "collect";

  for (const pack of packs) {
    if (pack.manifest?.default_hit_policy) {
      defaultHitPolicy = pack.manifest.default_hit_policy;
    }
    if (pack.source_texts) {
      for (const [k, v] of Object.entries(pack.source_texts)) {
        if (!FORBIDDEN_PATH_SEGMENTS.has(k)) {
          mergedSourceTexts[k] = v;
        }
      }
    }
    for (const v of pack.validators ?? []) {
      allValidators.push(v);
    }
    for (const cat of getPackCatalogsInternal(pack)) {
      for (const atom of cat.atoms ?? []) {
        allStackAtoms.push(atom);
        if (typeof atom.id === "string" && atom.id.length > 0 && !stackAtomsById.has(atom.id)) {
          stackAtomsById.set(atom.id, atom);
          stackPriorityMap.set(atom.id, Array.isArray(atom.priority_over) ? atom.priority_over : []);
        }
      }
    }
  }
  if (opts?.sourceTexts) {
    for (const [k, v] of Object.entries(opts.sourceTexts)) {
      if (!FORBIDDEN_PATH_SEGMENTS.has(k)) {
        mergedSourceTexts[k] = v;
      }
    }
  }
  for (const v of opts?.validators ?? []) {
    allValidators.push(v);
  }

  const allErrors: ValidationIssue[] = [];
  const allWarnings: ValidationIssue[] = [];
  const packResults: Array<{ pack_id: string; result: ValidationResult }> = [];
  const combinedModalityCounts = createEmptyModalityCounts();
  let combinedHighReciprocal = 0;
  const combinedExternalRefs = new Set<string>();
  const isMultiPack = packs.length > 1;

  for (const pack of packs) {
    const packId = pack.manifest?.pack_id ?? "unknown";
    const packCatalog = mergePackCatalogs(pack);
    const packSourceTexts = {
      ...mergedSourceTexts,
      ...(pack.source_texts ?? {}),
      ...(opts?.sourceTexts ?? {}),
    };
    const packRes = lintCatalogCore(packCatalog, packSourceTexts, {
      ...opts,
      packId,
      packProvenanceMode: pack.manifest?.provenance_mode,
      packVersionStatus: pack.manifest?.version_status,
      ontology: pack.ontology ?? opts?.ontology,
      defaultHitPolicy: pack.manifest?.default_hit_policy ?? defaultHitPolicy,
      stackAtomsById,
      stackPriorityMap,
      isMultiPackMember: isMultiPack,
      skipDeclarativeValidators: true,
    });
    packResults.push({ pack_id: packId, result: packRes });
    allErrors.push(...packRes.errors);
    allWarnings.push(...packRes.warnings);
    for (const mod of VALID_MODALITIES) {
      combinedModalityCounts[mod] += packRes.modality_counts[mod];
    }
    combinedHighReciprocal += packRes.high_reciprocal_count;
    for (const ext of packRes.unresolved_external_refs) {
      combinedExternalRefs.add(ext);
    }
  }

  let composedKb: ComposedKnowledgeBase | undefined;
  try {
    composedKb = composePacks(packs, { strictAtomRefs: opts?.strictAtomRefs });
  } catch (err) {
    if (err instanceof CompositionError) {
      for (const issue of err.issues) {
        if (issue.severity === "error") {
          allErrors.push(issue);
        } else {
          allWarnings.push(issue);
        }
      }
      if (err.issues.length === 0) {
        allErrors.push({
          severity: "error",
          code: err.code,
          message: err.message,
        });
      }
    } else {
      allErrors.push({
        severity: "error",
        code: "PACK_VALIDATION_FAILED",
        message: err instanceof Error ? err.message : String(err),
      });
    }
  }

  if (isMultiPack) {
    if (combinedModalityCounts.PROHIBITED === 0) {
      const q1Issue: ValidationIssue = {
        severity: opts?.strictCompleteness ? "error" : "warning",
        code: "Q1_NO_BASE_PROHIBITION",
        message: "No PROHIBITED base rules defined across composed pack stack.",
      };
      if (q1Issue.severity === "error") {
        allErrors.push(q1Issue);
      } else {
        allWarnings.push(q1Issue);
      }
    }
    runQ3CoherenceChecks(
      composedKb ? composedKb.atoms : allStackAtoms,
      stackPriorityMap,
      composedKb?.default_hit_policy ?? defaultHitPolicy,
      allErrors,
      allWarnings,
    );
  }

  if (allValidators.length > 0) {
    const mergedCat: AtomCatalog = composedKb
      ? composedKb.catalog
      : {
          schema_version: "3.0.0",
          catalog_id: packs.map((p) => p.manifest?.pack_id ?? "pack").join("+"),
          title: packs.map((p) => p.manifest?.title ?? "pack").join(" + "),
          provenance_mode: packs[0]?.manifest?.provenance_mode,
          provenance_authority: {
            document_name: packs[0]?.manifest?.title ?? "Pack Stack",
            version_status: packs[0]?.manifest?.version_status ?? "active_standard",
          },
          atoms: allStackAtoms,
        };
    const valIssues = runDeclarativeValidators(mergedCat, allValidators, {
      defaultProvenanceMode: opts?.provenanceMode ?? packs[0]?.manifest?.provenance_mode,
    });
    for (const vi of valIssues) {
      if (vi.severity === "error") {
        allErrors.push(vi);
      } else {
        allWarnings.push(vi);
      }
    }
  }

  const dedupErrors = dedupeIssues(allErrors);
  const dedupWarnings = dedupeIssues(allWarnings);
  const kbHash = composedKb?.kb_hash ?? computeKbHash(packs);

  return {
    passed: dedupErrors.length === 0,
    atom_count: allStackAtoms.length,
    modality_counts: combinedModalityCounts,
    high_reciprocal_count: combinedHighReciprocal,
    unresolved_external_refs: [...combinedExternalRefs].sort(),
    errors: dedupErrors,
    warnings: dedupWarnings,
    pack_results: packResults,
    kb_hash: kbHash,
  };
}

function escapeMdCell(raw: string): string {
  return raw.replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
}

function atomDiffKey(atom: DeonticAtom): string {
  if (typeof atom.verbatim_quote === "string" && atom.verbatim_quote.trim().length > 0) {
    return `q:${normalizeWhitespace(atom.verbatim_quote)}`;
  }
  return `op:${atom.id}::${canonicalStateKey(atom.required_state || atom.rationale || "")}`;
}

export function diffCatalogVersions(base: AtomCatalog, target: AtomCatalog): string {
  const baseAtoms = Array.isArray(base?.atoms) ? base.atoms : [];
  const targetAtoms = Array.isArray(target?.atoms) ? target.atoms : [];

  const baseBuckets = new Map<string, DeonticAtom[]>();
  for (const atom of baseAtoms) {
    const key = atomDiffKey(atom);
    const list = baseBuckets.get(key);
    if (list) list.push(atom);
    else baseBuckets.set(key, [atom]);
  }

  const retained: Array<{ base: DeonticAtom; target: DeonticAtom }> = [];
  const added: DeonticAtom[] = [];

  for (const tAtom of targetAtoms) {
    const key = atomDiffKey(tAtom);
    const bucket = baseBuckets.get(key);
    if (bucket && bucket.length > 0) {
      const bAtom = bucket.shift()!;
      retained.push({ base: bAtom, target: tAtom });
    } else {
      added.push(tAtom);
    }
  }

  const removed: DeonticAtom[] = [];
  for (const bucket of baseBuckets.values()) {
    removed.push(...bucket);
  }

  const baseDoc = base.provenance_authority?.document_name ?? base.title ?? base.catalog_id ?? "base";
  const baseVer = base.provenance_authority?.version_status ?? "unknown";
  const targetDoc =
    target.provenance_authority?.document_name ?? target.title ?? target.catalog_id ?? "target";
  const targetVer = target.provenance_authority?.version_status ?? "unknown";

  const lines: string[] = [
    "# Catalog Version Diff",
    "",
    `- **Base:** ${baseDoc} (\`${baseVer}\`, ${baseAtoms.length} atoms)`,
    `- **Target:** ${targetDoc} (\`${targetVer}\`, ${targetAtoms.length} atoms)`,
    `- **Summary:** ${retained.length} retained, ${added.length} added, ${removed.length} removed`,
    "",
    "## Added Norms",
    "",
  ];

  if (added.length === 0) {
    lines.push("_No added norms._", "");
  } else {
    lines.push("| ID | Modality | Op | Pin | Actor | Summary |", "|---|---|---|---|---|---|");
    for (const a of added) {
      const summary = escapeMdCell((a.verbatim_quote ?? a.rationale ?? a.required_state ?? "").slice(0, 120));
      lines.push(
        `| ${escapeMdCell(a.id)} | ${a.modality} | ${a.operator} | ${escapeMdCell(a.pin_cite ?? "—")} | ${escapeMdCell(a.actor)} | ${summary} |`,
      );
    }
    lines.push("");
  }

  lines.push("## Removed Norms", "");
  if (removed.length === 0) {
    lines.push("_No removed norms._", "");
  } else {
    lines.push("| ID | Modality | Op | Pin | Actor | Summary |", "|---|---|---|---|---|---|");
    for (const a of removed) {
      const summary = escapeMdCell((a.verbatim_quote ?? a.rationale ?? a.required_state ?? "").slice(0, 120));
      lines.push(
        `| ${escapeMdCell(a.id)} | ${a.modality} | ${a.operator} | ${escapeMdCell(a.pin_cite ?? "—")} | ${escapeMdCell(a.actor)} | ${summary} |`,
      );
    }
    lines.push("");
  }

  return `${lines.join("\n")}\n`;
}

export function renderMatrix(
  input: AtomCatalog | LoadedPack | ComposedKnowledgeBase,
  opts?: { format?: "markdown" | "json" },
): string {
  let title = "Compliance Matrix";
  let sourceName = "Unknown Source";
  let versionStatus = "unknown";
  let adoptionStamp: string | undefined;
  let verificationStatus: string | undefined;
  let atoms: DeonticAtom[] = [];
  let asymmetries: AuthorityAsymmetry[] = [];
  let kbHash: string | undefined;

  if (isComposedKnowledgeBaseInput(input)) {
    title = input.catalog?.title ?? input.pack_order.join(" + ");
    sourceName = input.catalog?.provenance_authority?.document_name ?? title;
    versionStatus = input.catalog?.provenance_authority?.version_status ?? "active_standard";
    adoptionStamp = input.catalog?.provenance_authority?.adoption_stamp;
    verificationStatus = input.catalog?.provenance_authority?.verification_status;
    atoms = input.atoms;
    asymmetries = input.catalog?.authority_asymmetries ?? [];
    kbHash = input.kb_hash;
  } else if (isLoadedPackInput(input)) {
    const mergedCat = mergePackCatalogs(input);
    title = input.manifest.title ?? mergedCat.title;
    sourceName = mergedCat.provenance_authority?.document_name ?? title;
    versionStatus = mergedCat.provenance_authority?.version_status ?? input.manifest.version_status;
    adoptionStamp = mergedCat.provenance_authority?.adoption_stamp;
    verificationStatus = mergedCat.provenance_authority?.verification_status;
    atoms = mergedCat.atoms;
    asymmetries = mergedCat.authority_asymmetries ?? [];
    kbHash = computeKbHash([input]);
  } else {
    title = input.title ?? input.catalog_id;
    sourceName = input.provenance_authority?.document_name ?? title;
    versionStatus = input.provenance_authority?.version_status ?? "unknown";
    adoptionStamp = input.provenance_authority?.adoption_stamp;
    verificationStatus = input.provenance_authority?.verification_status;
    atoms = Array.isArray(input.atoms) ? input.atoms : [];
    asymmetries = input.authority_asymmetries ?? [];
  }

  const highReciprocalCount = atoms.filter((a) => a.reciprocal_binding?.risk_level === "high").length;
  const actorMap = new Map<string, DeonticAtom[]>();
  for (const atom of atoms) {
    const actor = atom.actor || "Unspecified";
    const group = actorMap.get(actor);
    if (group) group.push(atom);
    else actorMap.set(actor, [atom]);
  }

  const sortedActors = [...actorMap.keys()].sort();

  if (opts?.format === "json") {
    const actorsObj = Object.create(null) as Record<string, DeonticAtom[]>;
    for (const actor of sortedActors) {
      Object.defineProperty(actorsObj, actor, {
        value: actorMap.get(actor)!,
        enumerable: true,
        configurable: true,
        writable: true,
      });
    }
    return JSON.stringify(
      {
        title,
        source_name: sourceName,
        version_status: versionStatus,
        adoption_stamp: adoptionStamp,
        verification_status: verificationStatus,
        kb_hash: kbHash,
        atom_count: atoms.length,
        high_reciprocal_count: highReciprocalCount,
        actors: actorsObj,
        atoms,
        authority_asymmetries: asymmetries,
      },
      null,
      2,
    );
  }

  const lines: string[] = [
    `# Deontic Compliance Matrix: ${title}`,
    "",
    `- **Source:** ${sourceName} (\`${versionStatus}\`)`,
    ...(adoptionStamp ? [`- **Adoption Stamp:** ${adoptionStamp}`] : []),
    ...(verificationStatus ? [`- **Verification Status:** ${verificationStatus}`] : []),
    ...(kbHash ? [`- **KB Hash:** \`${kbHash}\``] : []),
    `- **Total Atoms:** ${atoms.length} (High Reciprocal Risk: ${highReciprocalCount})`,
    "",
  ];

  for (const actor of sortedActors) {
    lines.push(`## Actor: ${actor}`, "");
    lines.push(
      "| ID | Op | Pin | Concrete Required State | Observable Proof Probe | Reciprocal Risk |",
      "|---|---|---|---|---|---|",
    );
    for (const a of actorMap.get(actor)!) {
      const risk = a.reciprocal_binding?.risk_level ?? "none";
      const probe = a.observable_probe ?? a.check_probe ?? "—";
      lines.push(
        `| ${escapeMdCell(a.id)} | ${a.operator} | ${escapeMdCell(a.pin_cite ?? "—")} | ${escapeMdCell(a.required_state || a.rationale || "")} | ${escapeMdCell(probe)} | ${risk} |`,
      );
    }
    lines.push("");
  }

  if (asymmetries.length > 0) {
    lines.push("## Authority Asymmetries", "");
    for (const asym of asymmetries) {
      lines.push(`- **${asym.id} (${asym.title}):** ${asym.analysis}`);
    }
    lines.push("");
  }

  return `${lines.join("\n")}\n`;
}

export const renderComplianceMatrix = renderMatrix;
