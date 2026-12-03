import {
  buildTrustedPinSet,
  evaluateDeonticRequest,
  evaluateWorldFactForAtom,
  reduceDecisionOutputs,
} from "./evaluator.js";
import {
  collectTransitivePriorityTargets,
  compileSafeRegex,
  detectOntologyCycles,
  detectPriorityCycles,
  isRegexSafe,
} from "./ontology.js";
import {
  evaluateAtomPredicates,
  evaluateContextPredicate,
  extractTaintTags,
  FORBIDDEN_PATH_SEGMENTS,
  isValidSensitivityTier,
  maxSensitivityTier,
  safeGetPath,
  TRUST_SENSITIVE_CONTEXT_KEYS,
} from "./predicates.js";
import { sha256Hex } from "./sha256.js";
import { analyzeShellCommand, type ShellAnalysisResult } from "./shell-norm.js";
import type {
  ArgPatternEntry,
  ArgPatternMatch,
  AtomCatalog,
  CanonicalKbInput,
  ComposeOptions,
  ComposedKnowledgeBase,
  DeclarativeValidatorRule,
  DeonticAtom,
  DeonticVerdict,
  DischargeMatcher,
  DomainOntology,
  EvaluateRequest,
  EvaluateResult,
  ExecutionDecision,
  HitPolicy,
  LoadedPack,
  MergedDomainOntology,
  NormalizedPackMeta,
  OntologyClassDef,
  PackManifest,
  ProvenanceAuthority,
  ProvenanceMode,
  SensitivityTier,
  TaintState,
  ToolEvalOptions,
  ToolMappingRule,
  TrustedIssuerDef,
  UnmappedToolPolicy,
  UnresolvedPolicy,
  ValidationIssue,
  WorldFactInput,
} from "./types.js";
import {
  CompositionError,
  DEFAULT_DISPATCHER_TOOLS,
  EXECUTION_DECISION_RANK,
  VALID_PROVENANCE_MODES,
  VALID_VERSION_STATUSES,
  VERDICT_RANK,
} from "./types.js";

const RESERVED_NAMESPACE_IRIS: Readonly<Record<string, string>> = {
  rdf: "http://www.w3.org/1999/02/22-rdf-syntax-ns#",
  rdfs: "http://www.w3.org/2000/01/rdf-schema#",
  xsd: "http://www.w3.org/2001/XMLSchema#",
  deontic: "http://www.cs.umbc.edu/~lkagal1/rei/ontologies/ReiDeontic.owl#",
  constraint: "http://www.cs.umbc.edu/~lkagal1/rei/ontologies/ReiConstraint.owl#",
  metapolicy: "http://www.cs.umbc.edu/~lkagal1/rei/ontologies/ReiMetaPolicy.owl#",
  policy: "http://www.cs.umbc.edu/~lkagal1/rei/ontologies/ReiPolicy.owl#",
  entity: "http://www.cs.umbc.edu/~lkagal1/rei/ontologies/ReiEntity.owl#",
  action: "http://www.cs.umbc.edu/~lkagal1/rei/ontologies/ReiAction.owl#",
};

const NAMESPACE_PREFIX_RE = /^[A-Za-z][A-Za-z0-9_-]*$/;

const VOLATILE_HASH_KEYS: ReadonlySet<string> = new Set([
  "generated_at",
  "baseDir",
  "base_dir",
  "packDir",
  "pack_dir",
  "manifestPath",
  "manifest_path",
  "filePath",
  "file_path",
  "sourcePath",
  "source_path",
  "resolvedPath",
  "resolved_path",
  "loaded_from",
  "kb_hash",
]);

function canonicalizeValue(value: unknown): string {
  if (value === undefined || value === null || typeof value === "boolean" || typeof value === "string") {
    return JSON.stringify(value === undefined ? null : value);
  }
  if (typeof value === "number") {
    return Number.isFinite(value) ? JSON.stringify(value) : "null";
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => (v === undefined ? "null" : canonicalizeValue(v))).join(",")}]`;
  }
  if (typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj)
      .filter((k) => !VOLATILE_HASH_KEYS.has(k) && obj[k] !== undefined)
      .sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalizeValue(obj[k])}`).join(",")}}`;
  }
  return "null";
}

function isComposedKbLike(input: unknown): input is ComposedKnowledgeBase {
  return (
    Boolean(input) &&
    typeof input === "object" &&
    "pack_order" in (input as object) &&
    "ontology" in (input as object) &&
    "atoms" in (input as object)
  );
}

export function computeKbHash(
  input: CanonicalKbInput | ComposedKnowledgeBase | LoadedPack[] | { catalog: AtomCatalog; ontology: DomainOntology },
): string {
  let payload: unknown = input;

  if (isComposedKbLike(input)) {
    payload = {
      pack_order: input.pack_order,
      packs: input.packs.map((p) => ({
        pack_id: p.pack_id,
        version: p.version,
        title: p.title,
        provenance_mode: p.provenance_mode,
        version_status: p.version_status,
        default_unresolved_policy: p.default_unresolved_policy,
        default_hit_policy: p.default_hit_policy,
        depends_on: p.depends_on,
        source_documents: p.source_documents,
      })),
      ontology: input.ontology,
      atoms: input.atoms,
      validators: input.validators,
      tool_mappings: input.tool_mappings,
      discharge_matchers: input.discharge_matchers,
      policies: {
        default_unresolved_policy: input.default_unresolved_policy,
        default_hit_policy: input.default_hit_policy,
      },
    };
  } else if (Array.isArray(input)) {
    payload = input.map((pack) => ({
      pack_id: pack.manifest.pack_id,
      version: pack.manifest.version,
      title: pack.manifest.title,
      provenance_mode: pack.manifest.provenance_mode,
      version_status: pack.manifest.version_status,
      ontology: pack.ontology,
      catalogs: getPackCatalogs(pack),
      validators: pack.validators ?? [],
      tool_mappings: pack.tool_mappings ?? [],
      discharge_matchers: pack.discharge_matchers ?? [],
    }));
  }

  const canonicalJson = canonicalizeValue(payload);
  return sha256Hex(canonicalJson);
}

function getPackCatalogs(pack: LoadedPack): AtomCatalog[] {
  if (Array.isArray(pack.catalogs) && pack.catalogs.length > 0) {
    return pack.catalogs;
  }
  if (pack.catalog) {
    return [pack.catalog];
  }
  return [];
}

function normalizeToolMappings(raw: unknown): ToolMappingRule[] {
  if (Array.isArray(raw)) {
    return raw as ToolMappingRule[];
  }
  if (raw && typeof raw === "object") {
    const obj = raw as Record<string, { action_class: string; default_resource_class: string }>;
    const rules: ToolMappingRule[] = [];
    for (const toolName of Object.keys(obj).sort()) {
      const def = obj[toolName];
      if (def && typeof def === "object") {
        rules.push({
          rule_id: `legacy:${toolName}`,
          tool_name: toolName,
          action_class: def.action_class,
          default_resource_class: def.default_resource_class,
        });
      }
    }
    return rules;
  }
  return [];
}

function isValidIri(iri: string): boolean {
  if (typeof iri !== "string" || iri.length === 0) return false;
  for (let i = 0; i < iri.length; i++) {
    const code = iri.charCodeAt(i);
    if (code <= 0x1f || code === 0x20 || iri[i] === "<" || iri[i] === ">" || iri[i] === '"') {
      return false;
    }
  }
  return !/\s/.test(iri);
}

const TRUST_ARG_KEYS = TRUST_SENSITIVE_CONTEXT_KEYS;

function validateArgPatterns(
  argPatterns: ArgPatternMatch[] | Record<string, ArgPatternEntry> | undefined,
  packId: string,
  pushError: (code: string, message: string, packId?: string, atomId?: string) => void,
): void {
  if (Array.isArray(argPatterns)) {
    for (const ap of argPatterns) {
      const pat = ap && typeof ap === "object" ? ap.pattern : "";
      const flags = ap && typeof ap === "object" ? ap.flags ?? "" : "";
      const field = ap && typeof ap === "object" ? ap.field ?? "unknown" : "unknown";
      const res = isRegexSafe(pat, flags);
      if (!res.safe) {
        pushError(
          "UNSAFE_REGEX_PATTERN",
          `Unsafe arg_pattern regex for field '${field}' (${res.reason ?? "invalid"}).`,
          packId,
        );
      }
    }
  } else if (argPatterns && typeof argPatterns === "object") {
    for (const [field, entry] of Object.entries(argPatterns)) {
      const pat =
        typeof entry === "string"
          ? entry
          : entry && typeof entry === "object"
            ? entry.pattern
            : "";
      const flags =
        typeof entry === "string"
          ? ""
          : entry && typeof entry === "object"
            ? entry.flags ?? ""
            : "";
      const res = isRegexSafe(pat, flags);
      if (!res.safe) {
        pushError(
          "UNSAFE_REGEX_PATTERN",
          `Unsafe arg_pattern regex for field '${field}' (${res.reason ?? "invalid"}).`,
          packId,
        );
      }
    }
  }
}

export function composePacks(
  packs: readonly LoadedPack[],
  opts?: ComposeOptions,
): ComposedKnowledgeBase {
  if (!Array.isArray(packs) || packs.length === 0) {
    throw new CompositionError("EMPTY_PACK_STACK", "Pack stack must contain at least one pack.");
  }

  const issues: ValidationIssue[] = [];
  const pushError = (code: string, message: string, packId?: string, atomId?: string): void => {
    issues.push({
      severity: "error",
      code,
      pack_id: packId,
      atom_id: atomId,
      message,
    });
  };

  const seenPackIds = new Set<string>();
  const prefixToIri = new Map<string, { iri: string; packId: string }>();
  const mergedIssuers = new Map<string, TrustedIssuerDef>();
  const didToIssuerKey = new Map<string, string>();
  const mergedClasses = new Map<string, OntologyClassDef>();

  const atomById = new Map<string, DeonticAtom>();
  const atomPackMap = new Map<string, string>();
  const atomOrigin: Record<string, { pack_id: string; provenance_mode: ProvenanceMode }> = {};
  const atomProvenanceMap: Record<string, ProvenanceMode> = {};
  const mergedAtoms: DeonticAtom[] = [];

  const allManifests: PackManifest[] = [];
  const allPackMetas: NormalizedPackMeta[] = [];
  const allOntologies: DomainOntology[] = [];
  const allCatalogs: AtomCatalog[] = [];
  const allAuthorities: ProvenanceAuthority[] = [];
  const allValidators: DeclarativeValidatorRule[] = [];
  const allToolMappings: ToolMappingRule[] = [];
  const allDischargeMatchers: DischargeMatcher[] = [];
  const mergedSourceTexts: Record<string, string> = {};

  let defaultUnresolvedPolicy: UnresolvedPolicy = "deny";
  let defaultHitPolicy: HitPolicy = "collect";

  for (const pack of packs) {
    const manifest = pack.manifest;
    const packId = manifest?.pack_id ?? "";

    if (typeof packId !== "string" || packId.trim().length === 0) {
      pushError("INVALID_MANIFEST", "Pack manifest is missing a non-empty pack_id.");
      continue;
    }
    if (FORBIDDEN_PATH_SEGMENTS.has(packId)) {
      pushError("FORBIDDEN_IDENTIFIER_KEY", `Forbidden prototype key as pack_id: ${packId}`, packId);
      continue;
    }
    if (seenPackIds.has(packId)) {
      pushError("DUPLICATE_PACK_ID", `Duplicate pack_id in stack: ${packId}`, packId);
    }
    seenPackIds.add(packId);

    for (const depId of manifest.depends_on ?? []) {
      if (!seenPackIds.has(depId) || depId === packId) {
        pushError(
          "MISSING_PACK_DEPENDENCY",
          `Pack '${packId}' depends on '${depId}', which must appear earlier in the pack stack.`,
          packId,
        );
      }
    }

    if (!VALID_PROVENANCE_MODES.has(manifest.provenance_mode)) {
      pushError("INVALID_MANIFEST", `Invalid provenance_mode on pack '${packId}'.`, packId);
    }
    if (!VALID_VERSION_STATUSES.has(manifest.version_status)) {
      pushError("INVALID_MANIFEST", `Invalid version_status on pack '${packId}'.`, packId);
    }
    if (manifest.version_status === "quarantined_poison") {
      pushError("QUARANTINED_SOURCE", `Pack '${packId}' is marked quarantined_poison.`, packId);
    }

    if (manifest.default_unresolved_policy) {
      defaultUnresolvedPolicy = manifest.default_unresolved_policy;
    }
    if (manifest.default_hit_policy) {
      defaultHitPolicy = manifest.default_hit_policy;
    }

    allManifests.push(manifest);
    allPackMetas.push({
      pack_id: packId,
      version: manifest.version,
      title: manifest.title,
      provenance_mode: manifest.provenance_mode,
      version_status: manifest.version_status,
      default_unresolved_policy: manifest.default_unresolved_policy,
      default_hit_policy: manifest.default_hit_policy,
      depends_on: manifest.depends_on,
      source_documents: manifest.source_documents,
    });

    // Ontology validation & merge
    const ont = pack.ontology;
    allOntologies.push(ont);

    if (!ont || typeof ont.namespace_prefix !== "string") {
      pushError(
        "INVALID_NAMESPACE",
        `Invalid namespace prefix or IRI in pack '${packId}'.`,
        packId,
      );
    } else if (FORBIDDEN_PATH_SEGMENTS.has(ont.namespace_prefix)) {
      pushError(
        "FORBIDDEN_IDENTIFIER_KEY",
        `Forbidden prototype key as namespace_prefix: ${ont.namespace_prefix}`,
        packId,
      );
    } else if (!NAMESPACE_PREFIX_RE.test(ont.namespace_prefix) || !isValidIri(ont.namespace_iri)) {
      pushError(
        "INVALID_NAMESPACE",
        `Invalid namespace prefix or IRI in pack '${packId}'.`,
        packId,
      );
    } else {
      const reservedIri = Object.hasOwn(RESERVED_NAMESPACE_IRIS, ont.namespace_prefix)
        ? RESERVED_NAMESPACE_IRIS[ont.namespace_prefix]
        : undefined;
      if (reservedIri && reservedIri !== ont.namespace_iri) {
        pushError(
          "NAMESPACE_IRI_CONFLICT",
          `Reserved namespace prefix '${ont.namespace_prefix}' cannot be bound to '${ont.namespace_iri}'.`,
          packId,
        );
      } else {
        const existingNs = prefixToIri.get(ont.namespace_prefix);
        if (existingNs && existingNs.iri !== ont.namespace_iri) {
          pushError(
            "NAMESPACE_IRI_CONFLICT",
            `Namespace prefix '${ont.namespace_prefix}' conflicts between '${existingNs.packId}' (${existingNs.iri}) and '${packId}' (${ont.namespace_iri}).`,
            packId,
          );
        } else if (!existingNs) {
          prefixToIri.set(ont.namespace_prefix, { iri: ont.namespace_iri, packId });
        }
      }
    }

    // Trusted issuers merge
    const issuerEntries = Object.entries(
      (ont?.trusted_issuers ?? {}) as Record<string, TrustedIssuerDef>,
    );
    for (const [issuerKey, def] of issuerEntries) {
      if (FORBIDDEN_PATH_SEGMENTS.has(issuerKey)) {
        pushError(
          "FORBIDDEN_IDENTIFIER_KEY",
          `Forbidden prototype key as trusted_issuer: ${issuerKey}`,
          packId,
        );
        continue;
      }
      if (!def || typeof def.did !== "string" || def.did.trim() === "" || !Array.isArray(def.roles) || def.roles.length === 0) {
        pushError(
          "TRUSTED_ISSUER_CONFLICT",
          `Malformed trusted_issuer definition for '${issuerKey}' in pack '${packId}'.`,
          packId,
        );
        continue;
      }
      const existingDidKey = didToIssuerKey.get(def.did);
      if (existingDidKey && existingDidKey !== issuerKey) {
        pushError(
          "TRUSTED_ISSUER_CONFLICT",
          `Trusted issuer DID '${def.did}' conflicts across keys '${existingDidKey}' and '${issuerKey}'.`,
          packId,
        );
        continue;
      }
      const sortedRoles = [...new Set(def.roles)].sort();
      const existingIssuer = mergedIssuers.get(issuerKey);
      if (existingIssuer) {
        const sameDid = existingIssuer.did === def.did;
        const sameRoles =
          existingIssuer.roles.length === sortedRoles.length &&
          existingIssuer.roles.every((r, idx) => r === sortedRoles[idx]);
        if (!sameDid || !sameRoles) {
          pushError(
            "TRUSTED_ISSUER_CONFLICT",
            `Trusted issuer '${issuerKey}' has conflicting DID or role set across packs.`,
            packId,
          );
        }
      } else {
        mergedIssuers.set(issuerKey, { did: def.did, roles: sortedRoles });
        didToIssuerKey.set(def.did, issuerKey);
      }
    }

    // Classes merge
    const classEntries = Object.entries(
      (ont?.classes ?? {}) as Record<string, OntologyClassDef>,
    );
    for (const [classId, def] of classEntries) {
      if (FORBIDDEN_PATH_SEGMENTS.has(classId)) {
        pushError(
          "FORBIDDEN_IDENTIFIER_KEY",
          `Forbidden prototype key as ontology class: ${classId}`,
          packId,
        );
        continue;
      }
      const normParents = [...new Set(def?.subClassOf ?? [])].sort();
      const existingCls = mergedClasses.get(classId);
      if (existingCls) {
        const existingParents = [...new Set(existingCls.subClassOf ?? [])].sort();
        const sameParents =
          existingParents.length === normParents.length &&
          existingParents.every((p, idx) => p === normParents[idx]);
        if (!sameParents) {
          pushError(
            "INCOMPATIBLE_CLASS_DEFINITION",
            `Ontology class '${classId}' has incompatible subClassOf definitions across packs.`,
            packId,
          );
        } else if (!existingCls.label && def?.label) {
          existingCls.label = def.label;
        }
      } else {
        mergedClasses.set(classId, {
          ...(def?.label ? { label: def.label } : {}),
          subClassOf: normParents,
        });
      }
    }

    // Catalogs & Atoms
    const catalogs = getPackCatalogs(pack);
    if (catalogs.length === 0) {
      pushError("INVALID_MANIFEST", `Pack '${packId}' contains no atom catalogs.`, packId);
    }

    let totalPackAtoms = 0;
    const localAtomIds = new Set<string>();
    for (const cat of catalogs) {
      allCatalogs.push(cat);
      if (cat.provenance_authority) {
        allAuthorities.push(cat.provenance_authority);
        if (cat.provenance_authority.version_status === "quarantined_poison") {
          pushError(
            "QUARANTINED_SOURCE",
            `Catalog '${cat.catalog_id}' provenance_authority is marked quarantined_poison.`,
            packId,
          );
        }
      }
      if (!Array.isArray(cat.atoms)) continue;

      for (const atom of cat.atoms) {
        totalPackAtoms++;
        if (!atom.id || typeof atom.id !== "string" || atom.id.trim().length === 0) {
          pushError("INVALID_ATOM_ID", `Atom in pack '${packId}' has empty id.`, packId);
          continue;
        }
        if (FORBIDDEN_PATH_SEGMENTS.has(atom.id)) {
          pushError(
            "FORBIDDEN_IDENTIFIER_KEY",
            `Forbidden prototype key as atom id: ${atom.id}`,
            packId,
            atom.id,
          );
          continue;
        }
        if (atom.version_status === "quarantined_poison") {
          pushError(
            "QUARANTINED_SOURCE",
            `Atom '${atom.id}' in pack '${packId}' is marked quarantined_poison.`,
            packId,
            atom.id,
          );
        }
        if (localAtomIds.has(atom.id)) {
          pushError(
            "DUPLICATE_ATOM_ID",
            `Duplicate atom id '${atom.id}' within pack '${packId}'.`,
            packId,
            atom.id,
          );
          continue;
        }
        if (atomById.has(atom.id)) {
          pushError(
            "CROSS_PACK_DUPLICATE_ATOM_ID",
            `Bare duplicate atom ID '${atom.id}' across packs is forbidden; use distinct IDs and explicit priority_over.`,
            packId,
            atom.id,
          );
          continue;
        }

        localAtomIds.add(atom.id);
        const resolvedProv = atom.provenance_mode ?? cat.provenance_mode ?? manifest.provenance_mode;
        const normalizedAtom: DeonticAtom = {
          ...atom,
          provenance_mode: resolvedProv,
        };
        atomById.set(atom.id, normalizedAtom);
        atomPackMap.set(atom.id, packId);
        atomOrigin[atom.id] = { pack_id: packId, provenance_mode: resolvedProv };
        atomProvenanceMap[atom.id] = resolvedProv;
        mergedAtoms.push(normalizedAtom);
      }
    }

    if (totalPackAtoms === 0) {
      pushError("INVALID_MANIFEST", `Pack '${packId}' has zero atoms.`, packId);
    }

    // Validators & Regex checks
    const packValidators = pack.validators ?? [];
    for (const v of packValidators) {
      allValidators.push(v);
      if (v.type === "regex_forbid" || v.type === "regex_require") {
        const res = isRegexSafe(v.pattern, v.flags ?? "");
        if (!res.safe) {
          pushError(
            "UNSAFE_REGEX_PATTERN",
            `Unsafe validator regex in '${v.id}' (${res.reason ?? "invalid"}): ${v.pattern}`,
            packId,
          );
        }
      }
    }

    // Tool Mappings & Regex checks
    const packTools = [
      ...normalizeToolMappings(ont?.tool_mappings),
      ...normalizeToolMappings(pack.tool_mappings),
    ];
    for (const rule of packTools) {
      allToolMappings.push(rule);
      if (rule.tool_name_regex) {
        const res = isRegexSafe(rule.tool_name_regex, "");
        if (!res.safe) {
          pushError(
            "UNSAFE_REGEX_PATTERN",
            `Unsafe tool_name_regex in rule '${rule.rule_id ?? rule.tool_name}' (${res.reason ?? "invalid"}).`,
            packId,
          );
        }
      }
      validateArgPatterns(rule.arg_patterns, packId, pushError);
    }

    // Discharge matchers & Regex checks
    for (const dm of pack.discharge_matchers ?? []) {
      allDischargeMatchers.push(dm);
      validateArgPatterns(dm.arg_patterns, packId, pushError);
    }

    if (pack.source_texts) {
      for (const [docKey, txt] of Object.entries(pack.source_texts as Record<string, string>)) {
        if (FORBIDDEN_PATH_SEGMENTS.has(docKey)) continue;
        mergedSourceTexts[docKey] = txt;
      }
    }
  }

  // Cross-pack reference integrity, sealed prohibitions, waivers & CTD targets
  const priorityMap = new Map<string, string[]>();
  for (const atom of mergedAtoms) {
    priorityMap.set(atom.id, atom.priority_over ?? []);
  }

  for (const atom of mergedAtoms) {
    const ownerPack = atomPackMap.get(atom.id);

    for (const targetId of atom.priority_over ?? []) {
      const target = atomById.get(targetId);
      if (!target) {
        pushError(
          "UNRESOLVED_PRIORITY_TARGET",
          `Atom '${atom.id}' references missing priority_over target '${targetId}'.`,
          ownerPack,
          atom.id,
        );
      } else if (target.modality === "PROHIBITED" && target.sealed === true) {
        pushError(
          "SEALED_PROHIBITION_OVERRIDE_FORBIDDEN",
          `Atom '${atom.id}' cannot declare priority_over sealed prohibition '${targetId}'.`,
          ownerPack,
          atom.id,
        );
      }
    }

    if ((atom.waives_atom_ids?.length ?? 0) > 0 && atom.modality !== "DISPENSATION") {
      pushError(
        "INVALID_WAIVER_MODALITY",
        `Atom '${atom.id}' has waives_atom_ids but modality is '${atom.modality}' (must be DISPENSATION).`,
        ownerPack,
        atom.id,
      );
    }
    for (const targetId of atom.waives_atom_ids ?? []) {
      const target = atomById.get(targetId);
      if (!target) {
        pushError(
          "UNRESOLVED_WAIVER_TARGET",
          `Dispensation '${atom.id}' references missing target '${targetId}'.`,
          ownerPack,
          atom.id,
        );
      } else if (target.modality === "PROHIBITED") {
        pushError(
          "DISPENSATION_CANNOT_WAIVE_PROHIBITION",
          `Dispensation '${atom.id}' cannot waive PROHIBITED atom '${targetId}'.`,
          ownerPack,
          atom.id,
        );
      }
    }

    for (const targetId of atom.ctd_on_violation_of ?? []) {
      if (targetId !== "*" && !atomById.has(targetId)) {
        pushError(
          "UNRESOLVED_CTD_TARGET",
          `CTD atom '${atom.id}' references missing ctd_on_violation_of target '${targetId}'.`,
          ownerPack,
          atom.id,
        );
      }
    }

    if (opts?.strictAtomRefs) {
      for (const refId of atom.internal_atom_refs ?? []) {
        if (!atomById.has(refId)) {
          pushError(
            "UNRESOLVED_PRIORITY_TARGET",
            `Atom '${atom.id}' references missing internal_atom_ref '${refId}'.`,
            ownerPack,
            atom.id,
          );
        }
      }
    }

    // Defense-in-depth: transitive sealed prohibition bypass check
    if (atom.modality === "PERMITTED" || atom.modality === "EXCEPTION") {
      const reachable = collectTransitivePriorityTargets(atom.id, priorityMap);
      for (const targetId of reachable) {
        const t = atomById.get(targetId);
        if (t && t.modality === "PROHIBITED" && t.sealed === true) {
          pushError(
            "SEALED_PROHIBITION_OVERRIDE_FORBIDDEN",
            `Atom '${atom.id}' transitively overrides sealed prohibition '${targetId}'.`,
            ownerPack,
            atom.id,
          );
        }
      }
    }
  }

  // Combined graph cycle detection
  const mergedClassesObj: Record<string, OntologyClassDef> = Object.fromEntries(mergedClasses.entries());
  const mergedIssuersObj: Record<string, TrustedIssuerDef> = Object.fromEntries(mergedIssuers.entries());

  const ontCycles = detectOntologyCycles(mergedClassesObj);
  for (const cycle of ontCycles) {
    pushError("Q2_ONTOLOGY_SUBCLASS_CYCLE", `Ontology subClassOf cycle detected: ${cycle.join(" -> ")}`);
  }

  const prioCycles = detectPriorityCycles(mergedAtoms);
  for (const cycle of prioCycles) {
    pushError("Q2_PRIORITY_CYCLE", `Atom priority_over cycle detected: ${cycle.join(" -> ")}`);
  }

  const firstError = issues.find((i) => i.severity === "error");
  if (firstError) {
    throw new CompositionError(
      firstError.code as CompositionError["code"],
      issues.map((i) => `[${i.code}] ${i.message}`).join("; "),
      issues,
    );
  }

  const namespacePrefixesObj: Record<string, string> = {};
  const namespacePrefixesArr: Array<{ prefix: string; iri: string }> = [];
  for (const [prefix, info] of prefixToIri.entries()) {
    namespacePrefixesObj[prefix] = info.iri;
    namespacePrefixesArr.push({ prefix, iri: info.iri });
  }

  const baseOntology = allOntologies[0]!;
  const mergedOntology: MergedDomainOntology = {
    schema_version: baseOntology.schema_version ?? "3.0.0",
    ontology_id: allOntologies.map((o) => o.ontology_id).join("+"),
    title: allOntologies.map((o) => o.title).join(" + "),
    namespace_prefix: baseOntology.namespace_prefix,
    namespace_iri: baseOntology.namespace_iri,
    namespace_prefixes: namespacePrefixesObj,
    classes: mergedClassesObj,
    trusted_issuers: mergedIssuersObj,
  };

  const baseAuthority: ProvenanceAuthority = allAuthorities[0] ?? {
    document_name: allPackMetas.map((p) => p.title).join(" + "),
    version_status: allPackMetas[0]!.version_status,
  };

  const mergedAsymmetries = allCatalogs.flatMap((c) =>
    Array.isArray(c.authority_asymmetries) ? c.authority_asymmetries : [],
  );

  const mergedCatalog: AtomCatalog = {
    schema_version: allCatalogs[0]?.schema_version ?? "3.0.0",
    catalog_id: allPackMetas.map((p) => p.pack_id).join("+"),
    title: allPackMetas.map((p) => p.title).join(" + "),
    provenance_mode: allPackMetas[0]!.provenance_mode,
    provenance_authority: baseAuthority,
    atoms: mergedAtoms,
    ...(mergedAsymmetries.length > 0 ? { authority_asymmetries: mergedAsymmetries } : {}),
  };

  const packOrder = allPackMetas.map((p) => p.pack_id);
  const dispatcherTools = [
    ...new Set(
      [
        ...DEFAULT_DISPATCHER_TOOLS,
        ...allManifests.flatMap((m) => (Array.isArray(m.dispatcher_tools) ? m.dispatcher_tools : [])),
      ]
        .map((t) => String(t).trim().toLowerCase())
        .filter((t) => t.length > 0),
    ),
  ].sort();
  const canonicalToolPrefixes = [
    ...new Set(
      allManifests
        .flatMap((m) => (Array.isArray(m.canonical_tool_prefixes) ? m.canonical_tool_prefixes : []))
        .map((p) => String(p).trim().toLowerCase())
        .filter((p) => p.length > 0),
    ),
  ].sort();

  const stackWithoutHash: Omit<ComposedKnowledgeBase, "kb_hash"> & { kb_hash: string } = {
    packs: allPackMetas,
    pack_order: packOrder,
    manifests: allManifests,
    ontologies: allOntologies,
    ontology: mergedOntology,
    catalog: mergedCatalog,
    catalogs: allCatalogs,
    merged_classes: mergedClassesObj,
    merged_trusted_issuers: mergedIssuersObj,
    atoms: mergedAtoms,
    atomsById: atomById,
    atomPackMap,
    atom_pack_map: Object.fromEntries(atomPackMap.entries()),
    atom_provenance_map: atomProvenanceMap,
    atom_origin: atomOrigin,
    provenance_authorities: allAuthorities,
    validators: allValidators,
    tool_mappings: allToolMappings,
    discharge_matchers: allDischargeMatchers,
    dispatcher_tools: dispatcherTools,
    canonical_tool_prefixes: canonicalToolPrefixes,
    namespace_prefixes: namespacePrefixesArr,
    source_texts: mergedSourceTexts,
    default_unresolved_policy: defaultUnresolvedPolicy,
    default_hit_policy: defaultHitPolicy,
    kb_hash: "",
  };

  stackWithoutHash.kb_hash = computeKbHash(stackWithoutHash);
  return stackWithoutHash;
}

export function composeSingleCatalog(
  catalog: AtomCatalog,
  ontology: DomainOntology,
  opts?: {
    pack_id?: string;
    provenance_mode?: ProvenanceMode;
    validators?: DeclarativeValidatorRule[];
    tool_mappings?: ToolMappingRule[];
    discharge_matchers?: DischargeMatcher[];
    dispatcher_tools?: string[];
    canonical_tool_prefixes?: string[];
    default_unresolved_policy?: UnresolvedPolicy;
    default_hit_policy?: HitPolicy;
    strictAtomRefs?: boolean;
  },
): ComposedKnowledgeBase {
  const packId = opts?.pack_id ?? catalog.catalog_id ?? "single-catalog";
  const provMode = opts?.provenance_mode ?? catalog.provenance_mode ?? "operational_rule";
  const manifest: PackManifest = {
    schema_version: "3.0.0",
    pack_id: packId,
    version: "1.0.0",
    title: catalog.title ?? packId,
    description: `Single catalog wrapper for ${packId}`,
    provenance_mode: provMode,
    version_status: catalog.provenance_authority?.version_status ?? "active_standard",
    ontology: "ontology.json",
    atoms: "atoms.json",
    dispatcher_tools: opts?.dispatcher_tools,
    canonical_tool_prefixes: opts?.canonical_tool_prefixes,
    default_unresolved_policy: opts?.default_unresolved_policy,
    default_hit_policy: opts?.default_hit_policy,
  };
  return composePacks(
    [
      {
        manifest,
        ontology,
        catalogs: [catalog],
        validators: opts?.validators,
        tool_mappings: opts?.tool_mappings,
        discharge_matchers: opts?.discharge_matchers,
      },
    ],
    { strictAtomRefs: opts?.strictAtomRefs },
  );
}

const MAX_DISPATCHER_UNWRAP_DEPTH = 4;

/**
 * Canonicalize tool names before matching: trim, lowercase, and strip MCP/server prefixes
 * (such as `mcp__server__tool`, `server:tool`, `server/tool`, or pack-configured prefixes).
 */
export function canonicalizeToolName(
  rawToolName: string,
  configuredPrefixes?: readonly string[],
): { canonical: string; leaf: string; candidates: string[] } {
  const canonical = typeof rawToolName === "string" ? rawToolName.trim().toLowerCase() : "";
  const candidates = new Set<string>();
  if (canonical.length > 0) {
    candidates.add(canonical);
  }

  let leaf = canonical;
  // Strip configured prefixes
  if (Array.isArray(configuredPrefixes)) {
    for (const rawPfx of configuredPrefixes) {
      const pfx = rawPfx.trim().toLowerCase();
      if (pfx.length > 0 && canonical.startsWith(pfx) && canonical.length > pfx.length) {
        const stripped = canonical.slice(pfx.length);
        candidates.add(stripped);
        leaf = stripped;
      }
    }
  }

  // Standard MCP/server prefix forms: mcp__server__tool, server:tool, server/tool, mcp_server_tool
  const dunderMatch = /^mcp__[a-z0-9._-]+__(.+)$/.exec(canonical);
  if (dunderMatch?.[1]) {
    candidates.add(dunderMatch[1]);
    leaf = dunderMatch[1];
  }
  const colonIdx = leaf.lastIndexOf(":");
  if (colonIdx >= 0 && colonIdx < leaf.length - 1) {
    const afterColon = leaf.slice(colonIdx + 1);
    candidates.add(afterColon);
    leaf = afterColon;
  }
  const slashIdx = leaf.lastIndexOf("/");
  if (slashIdx >= 0 && slashIdx < leaf.length - 1) {
    const afterSlash = leaf.slice(slashIdx + 1);
    candidates.add(afterSlash);
    leaf = afterSlash;
  }
  const dotPrefixMatch = /^(?:mcp|tools|default_api)\.(.+)$/.exec(leaf);
  if (dotPrefixMatch?.[1]) {
    candidates.add(dotPrefixMatch[1]);
    leaf = dotPrefixMatch[1];
  }

  return { canonical, leaf, candidates: [...candidates] };
}

export function toolNameMatches(pattern: string, toolName: string): boolean {
  if (typeof pattern !== "string" || typeof toolName !== "string") return false;
  const normPat = pattern.trim().toLowerCase();
  const normTool = toolName.trim().toLowerCase();
  if (normPat === normTool || normPat === "*") return true;
  if (!normPat.includes("*")) return false;

  let pIdx = 0;
  let tIdx = 0;
  let starIdx = -1;
  let matchIdx = 0;

  while (tIdx < normTool.length) {
    if (pIdx < normPat.length && normPat[pIdx] === "*") {
      while (pIdx < normPat.length && normPat[pIdx] === "*") {
        pIdx++;
      }
      starIdx = pIdx - 1;
      matchIdx = tIdx;
    } else if (pIdx < normPat.length && normPat[pIdx] === normTool[tIdx]) {
      pIdx++;
      tIdx++;
    } else if (starIdx !== -1) {
      pIdx = starIdx + 1;
      matchIdx++;
      tIdx = matchIdx;
    } else {
      return false;
    }
  }

  while (pIdx < normPat.length && normPat[pIdx] === "*") {
    pIdx++;
  }
  return pIdx === normPat.length;
}

function isAtomSatisfiedForSubRequest(
  atom: DeonticAtom,
  evalReq: EvaluateRequest,
  trustedPinSet: ReadonlySet<string>,
): boolean {
  const predStatus = evaluateAtomPredicates(
    atom.context_predicates,
    evalReq.context,
    {
      taint: evalReq.taint,
      context_taint: evalReq.context_taint,
      tainted_inputs: evalReq.tainted_inputs,
      sensitivity_tier: evalReq.sensitivity_tier,
    },
  ).status;
  if (predStatus !== "satisfied") return false;
  const requireDet = atom.require_deterministic_facts === true || atom.sealed === true;
  const wf = evalReq.world_facts ?? {};
  for (const factKey of atom.required_facts ?? []) {
    const raw = Object.hasOwn(wf, factKey) ? wf[factKey] : undefined;
    const evaluated = evaluateWorldFactForAtom(raw, requireDet, trustedPinSet);
    if (evaluated.value !== true) return false;
  }
  return true;
}

function argPatternsMatch(
  argPatterns: ArgPatternMatch[] | Record<string, ArgPatternEntry> | undefined,
  args: Record<string, unknown>,
): boolean {
  if (!argPatterns) return true;
  const normalized: ArgPatternMatch[] = Array.isArray(argPatterns)
    ? argPatterns
    : Object.entries(argPatterns).map(([field, entry]) =>
        typeof entry === "string"
          ? { field, pattern: entry }
          : { field, pattern: entry.pattern, flags: entry.flags, negate: entry.negate },
      );

  for (const ap of normalized) {
    const lookup = safeGetPath(args, ap.field);
    if (lookup.blocked || !lookup.found || lookup.value === null || typeof lookup.value === "object") {
      return false;
    }
    const textVal = String(lookup.value);
    const re = compileSafeRegex(ap.pattern, ap.flags ?? "");
    const matched = re.test(textVal);
    if (ap.negate ? matched : !matched) {
      return false;
    }
  }
  return true;
}

function sanitizeContextValue(val: unknown): unknown {
  if (val === null || typeof val !== "object") {
    return val;
  }
  if (Array.isArray(val)) {
    return val.map((item) => sanitizeContextValue(item));
  }
  const clean: Record<string, unknown> = {};
  for (const key of Object.keys(val)) {
    if (FORBIDDEN_PATH_SEGMENTS.has(key)) continue;
    clean[key] = sanitizeContextValue((val as Record<string, unknown>)[key]);
  }
  return clean;
}

function extractDispatcherInnerCall(
  canonicalName: string,
  safeArgs: Record<string, unknown>,
): { innerTool: string; innerArgs: Record<string, unknown> } | null {
  // Structured MCP/generic tool dispatcher (e.g., call_mcp_tool({ ToolName, Arguments }))
  const rawInnerName =
    (typeof safeArgs.ToolName === "string" && safeArgs.ToolName.trim()) ||
    (typeof safeArgs.tool_name === "string" && safeArgs.tool_name.trim()) ||
    (typeof safeArgs.tool === "string" && safeArgs.tool.trim()) ||
    (typeof safeArgs.name === "string" && safeArgs.name.trim()) ||
    "";

  if (rawInnerName.length > 0) {
    const rawServer =
      (typeof safeArgs.ServerName === "string" && safeArgs.ServerName.trim()) ||
      (typeof safeArgs.server_name === "string" && safeArgs.server_name.trim()) ||
      (typeof safeArgs.server === "string" && safeArgs.server.trim()) ||
      "";
    const fullInnerName = rawServer ? `${rawServer}:${rawInnerName}` : rawInnerName;
    const rawArgsCandidate =
      safeArgs.Arguments ?? safeArgs.arguments ?? safeArgs.args ?? safeArgs.input ?? {};
    const innerArgs =
      rawArgsCandidate && typeof rawArgsCandidate === "object" && !Array.isArray(rawArgsCandidate)
        ? (rawArgsCandidate as Record<string, unknown>)
        : {};
    return { innerTool: fullInnerName, innerArgs };
  }

  // Shell dispatchers (bash, sh, exec, eval) -> unwrap to run_command with normalized CommandLine
  if (
    canonicalName === "bash" ||
    canonicalName === "sh" ||
    canonicalName === "exec" ||
    canonicalName === "eval"
  ) {
    const rawCmd =
      (typeof safeArgs.CommandLine === "string" && safeArgs.CommandLine) ||
      (typeof safeArgs.command === "string" && safeArgs.command) ||
      (typeof safeArgs.cmd === "string" && safeArgs.cmd) ||
      (typeof safeArgs.script === "string" && safeArgs.script) ||
      (typeof safeArgs.code === "string" && safeArgs.code) ||
      "";
    if (rawCmd.trim().length > 0) {
      const normalizedCmd =
        canonicalName === "eval" ? `eval ${rawCmd}` : rawCmd;
      return {
        innerTool: "run_command",
        innerArgs: {
          ...safeArgs,
          CommandLine: normalizedCmd,
        },
      };
    }
  }

  return null;
}

function makeUnmappedResult(
  verdict: DeonticVerdict,
  executionDecision: ExecutionDecision,
  traceEntry: string,
  kbHash: string,
): EvaluateResult {
  return {
    verdict,
    execution_decision: executionDecision,
    matched_rule_ids: [],
    priority_trace: [traceEntry],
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
  };
}

export function evaluateToolCall(
  toolName: string,
  args: Record<string, unknown>,
  stack: ComposedKnowledgeBase,
  opts?: ToolEvalOptions,
): EvaluateResult {
  const depth = opts?._dispatchDepth ?? 0;
  if (depth > MAX_DISPATCHER_UNWRAP_DEPTH) {
    return makeUnmappedResult(
      "deny",
      "deny",
      `dispatcher_depth_exceeded_fail_closed:${toolName}`,
      stack.kb_hash,
    );
  }

  const safeArgs =
    args && typeof args === "object" && !Array.isArray(args)
      ? (sanitizeContextValue(args) as Record<string, unknown>)
      : {};

  const { canonical, leaf, candidates } = canonicalizeToolName(
    toolName,
    stack.canonical_tool_prefixes,
  );

  const dispatcherSet = new Set<string>(
    [
      ...DEFAULT_DISPATCHER_TOOLS,
      ...(stack.dispatcher_tools ?? []),
      ...(opts?.dispatcherTools ?? []),
    ].map((t) => t.trim().toLowerCase()),
  );
  const isDispatcher = candidates.some((c) => dispatcherSet.has(c));

  let anyToolNameMatched = false;
  const matchedEntries: Array<{ rule: ToolMappingRule; shellAnalysis?: ShellAnalysisResult }> = [];

  for (const rule of stack.tool_mappings ?? []) {
    const nameMatch = rule.tool_name_regex
      ? candidates.some((cand) => compileSafeRegex(rule.tool_name_regex!, "i").test(cand))
      : candidates.some((cand) => toolNameMatches(rule.tool_name, cand));
    if (!nameMatch) continue;

    anyToolNameMatched = true;

    let shellAnalysis: ShellAnalysisResult | undefined;
    if (rule.shell_match) {
      const lookup = safeGetPath(safeArgs, rule.shell_match.field);
      const fallbackCmd =
        !lookup.found && rule.shell_match.field === "CommandLine"
          ? safeGetPath(safeArgs, "command").found
            ? safeGetPath(safeArgs, "command")
            : safeGetPath(safeArgs, "cmd")
          : lookup;
      if (
        fallbackCmd.blocked ||
        !fallbackCmd.found ||
        typeof fallbackCmd.value !== "string"
      ) {
        continue;
      }
      shellAnalysis = analyzeShellCommand(fallbackCmd.value);
      const allowedRisks = Array.isArray(rule.shell_match.risk)
        ? rule.shell_match.risk
        : [rule.shell_match.risk];
      if (!allowedRisks.includes(shellAnalysis.risk)) {
        continue;
      }
    }

    if (!argPatternsMatch(rule.arg_patterns, safeArgs)) continue;

    if (Array.isArray(rule.arg_predicates) && rule.arg_predicates.length > 0) {
      const allTrue = rule.arg_predicates.every(
        (pred) => evaluateContextPredicate(pred, safeArgs).status === true,
      );
      if (!allTrue) continue;
    }

    matchedEntries.push({ rule, shellAnalysis });
  }

  if (matchedEntries.length === 0) {
    // 1. Confused-deputy fix: toolMatched && !argMatched ALWAYS fails closed (`deny`),
    // even under `--unmapped-tool-policy allow`.
    if (anyToolNameMatched) {
      return makeUnmappedResult(
        "deny",
        "deny",
        `mapped_tool_arg_mismatch_fail_closed:${canonical || toolName}`,
        stack.kb_hash,
      );
    }

    // 2. Dispatcher unwrapping: NEVER eligible for unmapped `allow`.
    if (isDispatcher) {
      const inner = extractDispatcherInnerCall(leaf || canonical, safeArgs);
      if (inner && inner.innerTool.trim().toLowerCase() !== canonical) {
        const innerResult = evaluateToolCall(inner.innerTool, inner.innerArgs, stack, {
          ...opts,
          // Unmapped targets reached via a dispatcher NEVER receive unmapped `allow`
          unmappedToolPolicy: "deny",
          unmapped_tool_policy: "deny",
          _dispatchDepth: depth + 1,
        });
        return {
          ...innerResult,
          priority_trace: [
            `dispatcher_unwrapped:${canonical}->${inner.innerTool}`,
            ...innerResult.priority_trace,
          ],
        };
      }
      return makeUnmappedResult(
        "deny",
        "deny",
        `dispatcher_tool_unmapped_fail_closed:${canonical || toolName}`,
        stack.kb_hash,
      );
    }

    // 3. Genuine non-dispatcher unmapped tool: apply configured unmappedToolPolicy (default "deny")
    const unmappedPolicy: UnmappedToolPolicy =
      opts?.unmappedToolPolicy ?? opts?.unmapped_tool_policy ?? "deny";
    if (unmappedPolicy === "allow") {
      return makeUnmappedResult(
        "allow",
        "allow",
        `unmapped_tool_allowed:${canonical || toolName}`,
        stack.kb_hash,
      );
    }
    if (unmappedPolicy === "ask") {
      return makeUnmappedResult(
        "ask",
        "ask",
        `unmapped_tool_ask:${canonical || toolName}`,
        stack.kb_hash,
      );
    }
    return makeUnmappedResult(
      "deny",
      "deny",
      `unmapped_tool_fail_closed:${canonical || toolName}`,
      stack.kb_hash,
    );
  }

  const allowTrustFromArgs = opts?.allowArgsTrustFields === true;
  const trustedPinSet = buildTrustedPinSet(opts?.trustedPins ?? opts?.trusted_pins);
  const subResults: Array<{
    rule: ToolMappingRule;
    resource: string;
    evalReq: EvaluateRequest;
    result: EvaluateResult;
  }> = [];

  for (const { rule, shellAnalysis } of matchedEntries) {
    let resource = rule.default_resource_class;
    const rcArgPath = rule.resource_class_from_arg ?? rule.resource_class_arg;
    if (opts?.resource_class_override) {
      resource = opts.resource_class_override;
    } else if (rcArgPath) {
      const rcLookup = safeGetPath(safeArgs, rcArgPath);
      if (!rcLookup.blocked && rcLookup.found && typeof rcLookup.value === "string" && rcLookup.value.trim()) {
        resource = rcLookup.value.trim();
      }
    }

    let subject = opts?.subject ?? "Agent";
    if (rule.subject_arg) {
      const subjLookup = safeGetPath(safeArgs, rule.subject_arg);
      if (!subjLookup.blocked && subjLookup.found && typeof subjLookup.value === "string" && subjLookup.value.trim()) {
        subject = subjLookup.value.trim();
      }
    }

    const reqContext: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(safeArgs)) {
      if (!allowTrustFromArgs && TRUST_ARG_KEYS.has(k)) continue;
      reqContext[k] = v;
    }
    if (shellAnalysis) {
      reqContext.shell_analysis = {
        risk: shellAnalysis.risk,
        destructive: shellAnalysis.destructive,
        opaque_indirection: shellAnalysis.opaque_indirection,
        reasons: shellAnalysis.reasons,
      };
    }
    if (rule.context_extract) {
      for (const [targetKey, sourcePath] of Object.entries(rule.context_extract)) {
        if (FORBIDDEN_PATH_SEGMENTS.has(targetKey)) continue;
        if (!allowTrustFromArgs && TRUST_ARG_KEYS.has(targetKey)) continue;
        const extracted = safeGetPath(safeArgs, sourcePath);
        if (!extracted.blocked && extracted.found) {
          reqContext[targetKey] = extracted.value;
        }
      }
    }
    const argsTrustTaint =
      allowTrustFromArgs && Object.hasOwn(reqContext, "taint") ? reqContext.taint : undefined;
    const argsTrustCtxTaint =
      allowTrustFromArgs && Object.hasOwn(reqContext, "context_taint")
        ? reqContext.context_taint
        : undefined;
    const argsTrustTaintedInputs =
      allowTrustFromArgs && Object.hasOwn(reqContext, "tainted_inputs")
        ? reqContext.tainted_inputs
        : undefined;
    const argsTrustSensitivity =
      allowTrustFromArgs && Object.hasOwn(reqContext, "sensitivity_tier")
        ? reqContext.sensitivity_tier
        : undefined;

    Object.assign(reqContext, rule.static_context ?? {}, rule.inject_context ?? {}, opts?.context ?? {});

    // Prevent self-attestation via untrusted args.world_facts unless explicitly opted in
    const worldFacts: Record<string, WorldFactInput> = {
      ...(rule.inject_facts ?? {}),
    };
    if (allowTrustFromArgs) {
      if (rule.world_facts_extract) {
        for (const [factKey, sourcePath] of Object.entries(rule.world_facts_extract)) {
          if (FORBIDDEN_PATH_SEGMENTS.has(factKey)) continue;
          const extracted = safeGetPath(safeArgs, sourcePath);
          if (!extracted.blocked && extracted.found && typeof extracted.value === "boolean") {
            worldFacts[factKey] = extracted.value;
          }
        }
      }
      if (
        safeArgs.world_facts &&
        typeof safeArgs.world_facts === "object" &&
        !Array.isArray(safeArgs.world_facts)
      ) {
        for (const [k, v] of Object.entries(safeArgs.world_facts as Record<string, unknown>)) {
          if (FORBIDDEN_PATH_SEGMENTS.has(k)) continue;
          if (v === true || v === false || v === "unknown") {
            worldFacts[k] = v;
          }
        }
      }
    }
    if (opts?.world_facts) {
      Object.assign(worldFacts, opts.world_facts);
    }

    const taintCandidates: Array<{ kind: "taint" | "context_taint" | "tainted_inputs"; value: unknown }> = [];
    const pushTaintCandidate = (
      kind: "taint" | "context_taint" | "tainted_inputs",
      val: unknown,
    ): void => {
      if (val !== undefined) taintCandidates.push({ kind, value: val });
    };
    const readOwn = (obj: Record<string, unknown> | undefined, key: string): unknown =>
      obj && typeof obj === "object" && !Array.isArray(obj) && Object.hasOwn(obj, key)
        ? obj[key]
        : undefined;

    pushTaintCandidate("taint", opts?.taint);
    pushTaintCandidate("context_taint", opts?.context_taint);
    pushTaintCandidate("tainted_inputs", opts?.tainted_inputs);
    pushTaintCandidate("taint", readOwn(opts?.context, "taint"));
    pushTaintCandidate("context_taint", readOwn(opts?.context, "context_taint"));
    pushTaintCandidate("tainted_inputs", readOwn(opts?.context, "tainted_inputs"));
    pushTaintCandidate("taint", readOwn(rule.static_context, "taint"));
    pushTaintCandidate("context_taint", readOwn(rule.static_context, "context_taint"));
    pushTaintCandidate("tainted_inputs", readOwn(rule.static_context, "tainted_inputs"));
    pushTaintCandidate("taint", readOwn(rule.inject_context, "taint"));
    pushTaintCandidate("context_taint", readOwn(rule.inject_context, "context_taint"));
    pushTaintCandidate("tainted_inputs", readOwn(rule.inject_context, "tainted_inputs"));
    if (rule.taint_from_arg) {
      const taintLookup = safeGetPath(safeArgs, rule.taint_from_arg);
      if (!taintLookup.blocked && taintLookup.found) {
        pushTaintCandidate("taint", taintLookup.value);
      }
    }
    if (allowTrustFromArgs) {
      pushTaintCandidate("taint", argsTrustTaint);
      pushTaintCandidate("context_taint", argsTrustCtxTaint);
      pushTaintCandidate("tainted_inputs", argsTrustTaintedInputs);
    }

    let hasMalformedTaint = false;
    const mergedTaintTags = new Set<string>();
    let hasCleanTaint = false;
    let hasCleanContextTaint = false;
    let hasCleanTaintedInputs = false;

    for (const { kind, value } of taintCandidates) {
      const tags = extractTaintTags(value);
      if (tags === null) {
        hasMalformedTaint = true;
      } else if (tags.length > 0) {
        for (const tag of tags) mergedTaintTags.add(tag);
      } else {
        if (kind === "taint") hasCleanTaint = true;
        else if (kind === "context_taint") hasCleanContextTaint = true;
        else hasCleanTaintedInputs = true;
      }
    }

    let taint: TaintState | undefined = undefined;
    let contextTaint: "clean" | "untrusted" | undefined = undefined;
    let taintedInputs: string[] | undefined = undefined;

    if (mergedTaintTags.size > 0 || hasMalformedTaint) {
      taint = "untrusted";
      contextTaint = "untrusted";
      taintedInputs = [...new Set([...mergedTaintTags, "untrusted"])];
      reqContext.taint = "untrusted";
      reqContext.context_taint = "untrusted";
      reqContext.tainted_inputs = taintedInputs;
    } else {
      if (hasCleanTaint || hasCleanContextTaint) {
        taint = "clean";
        if (hasCleanTaint) reqContext.taint = "clean";
      }
      if (hasCleanContextTaint) {
        contextTaint = "clean";
        reqContext.context_taint = "clean";
      }
      if (hasCleanTaintedInputs) {
        taintedInputs = [];
        reqContext.tainted_inputs = [];
      }
    }

    const rawTierCandidates: unknown[] = [
      opts?.sensitivity_tier,
      readOwn(opts?.context, "sensitivity_tier"),
      rule.sensitivity_tier,
      readOwn(rule.static_context, "sensitivity_tier"),
      readOwn(rule.inject_context, "sensitivity_tier"),
      allowTrustFromArgs ? argsTrustSensitivity : undefined,
    ];
    const invalidCallerTier =
      (opts?.sensitivity_tier !== undefined && !isValidSensitivityTier(opts.sensitivity_tier)
        ? opts.sensitivity_tier
        : undefined) ??
      (readOwn(opts?.context, "sensitivity_tier") !== undefined &&
      !isValidSensitivityTier(readOwn(opts?.context, "sensitivity_tier"))
        ? readOwn(opts?.context, "sensitivity_tier")
        : undefined);
    const validTiers = rawTierCandidates.filter((t): t is SensitivityTier => isValidSensitivityTier(t));
    const sensitivityTier: SensitivityTier | undefined =
      invalidCallerTier !== undefined
        ? (invalidCallerTier as SensitivityTier)
        : validTiers.length > 0
          ? maxSensitivityTier(validTiers)
          : undefined;
    if (sensitivityTier !== undefined) {
      reqContext.sensitivity_tier = sensitivityTier;
    }

    const evalReq: EvaluateRequest = {
      subject,
      action: rule.action_class,
      resource,
      credentials: opts?.credentials,
      world_facts: worldFacts,
      context: reqContext,
      taint,
      context_taint: contextTaint,
      tainted_inputs: taintedInputs,
      sensitivity_tier: sensitivityTier,
      observed_violations: opts?.observed_violations,
      now_iso: opts?.now_iso,
    };

    subResults.push({
      rule,
      resource,
      evalReq,
      result: evaluateDeonticRequest(evalReq, stack, opts),
    });
  }

  let worstVerdict: DeonticVerdict = "allow";
  let worstExecutionDecision: ExecutionDecision = "allow";
  let worstShadowWouldDecision: ExecutionDecision = "allow";
  let anyShadow = false;
  let anySealedBlocked = false;
  const sealedAtomIds = new Set<string>();
  const shadowWouldCtd = new Set<string>();
  const matchedIds = new Set<string>();
  const issuedObligations = new Set<string>();
  const waivedByDispensation = new Set<string>();
  const activeCtdDuties = new Set<string>();
  const unresolvedFacts = new Set<string>();
  const rejectedAdvisoryFacts = new Set<string>();
  const blockingAtomIds = new Set<string>();
  const appliedOverrides = new Set<string>();
  const rejectedPermSeen = new Set<string>();
  const rejectedPermissions: Array<{ atom_id: string; reason: string }> = [];
  const priorityTrace: string[] = [];
  let taintEscalated = false;

  const atomsById = stack.atomsById;
  const contributingAtomMap = new Map<string, DeonticAtom>();

  for (const { rule, resource, evalReq, result } of subResults) {
    if (VERDICT_RANK[result.verdict] > VERDICT_RANK[worstVerdict]) {
      worstVerdict = result.verdict;
    }
    if (EXECUTION_DECISION_RANK[result.execution_decision] > EXECUTION_DECISION_RANK[worstExecutionDecision]) {
      worstExecutionDecision = result.execution_decision;
    }
    if (result.shadow) {
      anyShadow = true;
      if (
        result.shadow_would_decision &&
        EXECUTION_DECISION_RANK[result.shadow_would_decision] >
          EXECUTION_DECISION_RANK[worstShadowWouldDecision]
      ) {
        worstShadowWouldDecision = result.shadow_would_decision;
      }
      for (const c of result.shadow_would_ctd_duties ?? []) shadowWouldCtd.add(c);
    }
    if (result.sealed_blocked) anySealedBlocked = true;
    for (const sId of result.sealed_atom_ids ?? []) sealedAtomIds.add(sId);

    priorityTrace.push(
      `tool_rule_match:${rule.rule_id ?? rule.tool_name}:${rule.action_class}->${resource}`,
      ...result.priority_trace,
    );
    for (const id of result.matched_rule_ids) matchedIds.add(id);
    for (const id of result.issued_obligations) issuedObligations.add(id);
    for (const id of result.waived_by_dispensation) waivedByDispensation.add(id);
    for (const id of result.active_ctd_duties) activeCtdDuties.add(id);
    for (const f of result.unresolved_facts) unresolvedFacts.add(f);
    for (const f of result.rejected_advisory_facts) rejectedAdvisoryFacts.add(f);
    for (const id of result.blocking_atom_ids ?? []) blockingAtomIds.add(id);
    for (const o of result.applied_overrides ?? []) appliedOverrides.add(o);
    for (const rp of result.rejected_permissions ?? []) {
      const key = `${rp.atom_id}\0${rp.reason}`;
      if (!rejectedPermSeen.has(key)) {
        rejectedPermSeen.add(key);
        rejectedPermissions.push(rp);
      }
    }
    if (result.taint_escalated) taintEscalated = true;

    const blockedSet = new Set(result.evaluation_meta?.blocked_permissions ?? []);
    const overriddenSet = new Set(result.evaluation_meta?.overridden_prohibitions ?? []);
    const waivedIds = new Set(
      result.waived_by_dispensation.map((w) => {
        const idx = w.indexOf("(waived_by:");
        return idx > 0 ? w.slice(0, idx) : w;
      }),
    );
    const issuedSet = new Set(result.issued_obligations);
    const activeCtdSet = new Set(result.active_ctd_duties);
    const blockingSet = new Set(result.blocking_atom_ids ?? []);
    const subAllowsPerm =
      result.verdict === "allow" || result.verdict === "ask" || result.verdict === "force_ask";
    const hasOverrideBlockedUnresolved = result.priority_trace.includes(
      "override_blocked_by_unresolved_facts",
    );

    for (const id of result.matched_rule_ids) {
      if (blockedSet.has(id) || overriddenSet.has(id) || waivedIds.has(id)) continue;
      const atom = atomsById.get(id);
      if (!atom || atom.modality === "DISPENSATION") continue;

      let genuinelyActive = false;
      if (atom.modality === "PERMITTED" || atom.modality === "EXCEPTION") {
        genuinelyActive = subAllowsPerm;
      } else if (
        atom.modality === "OBLIGATORY" ||
        atom.modality === "CONDITIONAL" ||
        atom.modality === "DEADLINE"
      ) {
        genuinelyActive = issuedSet.has(id);
      } else if (atom.modality === "CONTRARY_TO_DUTY" || atom.modality === "SANCTION") {
        genuinelyActive = activeCtdSet.has(id);
      } else if (atom.modality === "PROHIBITED") {
        if (result.verdict === "deny") {
          genuinelyActive = blockingSet.has(id);
        } else if (result.verdict === "unresolved" && hasOverrideBlockedUnresolved) {
          genuinelyActive = isAtomSatisfiedForSubRequest(atom, evalReq, trustedPinSet);
        }
      }

      if (genuinelyActive) {
        contributingAtomMap.set(atom.id, atom);
      }
    }
  }

  if (worstVerdict === "deny" || worstVerdict === "unresolved") {
    for (const [id, atom] of contributingAtomMap.entries()) {
      if (atom.modality === "PERMITTED" || atom.modality === "EXCEPTION") {
        contributingAtomMap.delete(id);
      }
    }
  }

  const priorityMap = new Map<string, string[]>();
  for (const atom of stack.atoms) {
    priorityMap.set(atom.id, atom.priority_over ?? []);
  }
  const defaultHitPolicy: HitPolicy =
    opts?.hit_policy ?? opts?.default_hit_policy ?? stack.default_hit_policy ?? "collect";

  const firstPassUnresolved = new Set<string>();
  const firstPass = reduceDecisionOutputs(
    [...contributingAtomMap.values()],
    priorityMap,
    defaultHitPolicy,
    priorityTrace,
    firstPassUnresolved,
  );
  for (const item of firstPassUnresolved) {
    unresolvedFacts.add(item);
  }
  let rawOutputs = firstPass.decisionOutputs;
  if (firstPass.conflicted) {
    if (VERDICT_RANK["unresolved"] > VERDICT_RANK[worstVerdict]) {
      worstVerdict = "unresolved";
      const unresolvedPolicy = opts?.unresolved_policy ?? stack.default_unresolved_policy ?? "deny";
      const execForUnresolved: ExecutionDecision = unresolvedPolicy === "force_ask" ? "force_ask" : "deny";
      if (!anyShadow && EXECUTION_DECISION_RANK[execForUnresolved] > EXECUTION_DECISION_RANK[worstExecutionDecision]) {
        worstExecutionDecision = execForUnresolved;
      }
    }

    let strippedPermission = false;
    for (const [id, atom] of contributingAtomMap.entries()) {
      if (atom.modality === "PERMITTED" || atom.modality === "EXCEPTION") {
        contributingAtomMap.delete(id);
        strippedPermission = true;
      }
    }
    if (strippedPermission) {
      if (contributingAtomMap.size === 0) {
        rawOutputs = {};
      } else {
        const reReducedTrace: string[] = [];
        const reReduceUnresolved = new Set<string>();
        const reReduced = reduceDecisionOutputs(
          [...contributingAtomMap.values()],
          priorityMap,
          defaultHitPolicy,
          reReducedTrace,
          reReduceUnresolved,
        );
        for (const item of reReduceUnresolved) {
          unresolvedFacts.add(item);
        }
        for (const entry of reReducedTrace) {
          if (!priorityTrace.includes(entry)) {
            priorityTrace.push(entry);
          }
        }
        rawOutputs = reReduced.decisionOutputs;
      }
    }
  }
  const decisionOutputs: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(rawOutputs)) {
    if (!unresolvedFacts.has(`priority_output_conflict:${k}`)) {
      decisionOutputs[k] = v;
    }
  }

  return {
    verdict: worstVerdict,
    execution_decision: worstExecutionDecision,
    matched_rule_ids: [...matchedIds].sort(),
    priority_trace: priorityTrace,
    issued_obligations: [...issuedObligations].sort(),
    waived_by_dispensation: [...waivedByDispensation].sort(),
    active_ctd_duties: [...activeCtdDuties].sort(),
    unresolved_facts: [...unresolvedFacts].sort(),
    rejected_advisory_facts: [...rejectedAdvisoryFacts].sort(),
    decision_outputs: decisionOutputs,
    kb_hash: stack.kb_hash,
    taint_escalated: taintEscalated,
    blocking_atom_ids: [...blockingAtomIds].sort(),
    sealed_blocked: anySealedBlocked,
    sealed_atom_ids: [...sealedAtomIds].sort(),
    ...(anyShadow
      ? {
          shadow: true,
          shadow_would_decision: worstShadowWouldDecision,
          shadow_would_ctd_duties: [...shadowWouldCtd].sort(),
        }
      : {}),
    rejected_permissions: rejectedPermissions,
    applied_overrides: [...appliedOverrides].sort(),
    evaluation_meta:
      subResults.length === 1 ? subResults[0]!.result.evaluation_meta : undefined,
  };
}
