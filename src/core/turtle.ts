import { composePacks, composeSingleCatalog } from "./composer.js";
import { FORBIDDEN_PATH_SEGMENTS } from "./predicates.js";
import type {
  AtomCatalog,
  ComposedKnowledgeBase,
  DeonticAtom,
  DeonticModality,
  DomainOntology,
  LoadedPack,
} from "./types.js";
import { CompositionError } from "./types.js";

export const STANDARD_REI_PREFIXES: ReadonlyArray<readonly [string, string]> = [
  ["deontic", "http://www.cs.umbc.edu/~lkagal1/rei/ontologies/ReiDeontic.owl#"],
  ["constraint", "http://www.cs.umbc.edu/~lkagal1/rei/ontologies/ReiConstraint.owl#"],
  ["metapolicy", "http://www.cs.umbc.edu/~lkagal1/rei/ontologies/ReiMetaPolicy.owl#"],
  ["policy", "http://www.cs.umbc.edu/~lkagal1/rei/ontologies/ReiPolicy.owl#"],
  ["entity", "http://www.cs.umbc.edu/~lkagal1/rei/ontologies/ReiEntity.owl#"],
  ["action", "http://www.cs.umbc.edu/~lkagal1/rei/ontologies/ReiAction.owl#"],
  ["rdf", "http://www.w3.org/1999/02/22-rdf-syntax-ns#"],
  ["rdfs", "http://www.w3.org/2000/01/rdf-schema#"],
  ["xsd", "http://www.w3.org/2001/XMLSchema#"],
];

const STANDARD_PREFIX_MAP: ReadonlyMap<string, string> = new Map(STANDARD_REI_PREFIXES);
const TURTLE_PREFIX_RE = /^[A-Za-z][A-Za-z0-9_-]*$/;
const IRI_SCHEME_RE = /^[A-Za-z][A-Za-z0-9+.-]*:/;

export function isValidTurtlePrefix(prefix: string): boolean {
  if (typeof prefix !== "string" || prefix.length === 0) return false;
  if (FORBIDDEN_PATH_SEGMENTS.has(prefix)) return false;
  return TURTLE_PREFIX_RE.test(prefix);
}

export function isValidTurtleIri(iri: string): boolean {
  if (typeof iri !== "string" || iri.length === 0) return false;
  if (!IRI_SCHEME_RE.test(iri)) return false;
  for (let i = 0; i < iri.length; i++) {
    const code = iri.charCodeAt(i);
    if (code <= 0x20 || code === 0x7f) return false;
    const ch = iri[i];
    if (
      ch === "<" ||
      ch === ">" ||
      ch === '"' ||
      ch === "{" ||
      ch === "}" ||
      ch === "|" ||
      ch === "^" ||
      ch === "`" ||
      ch === "\\"
    ) {
      return false;
    }
  }
  return true;
}

export function escapeTurtleString(raw: string): string {
  const s = typeof raw === "string" ? raw : String(raw ?? "");
  let escaped = s
    .replace(/\\/g, "\\\\")
    .replace(/"/g, '\\"')
    .replace(/\r/g, "\\r")
    .replace(/\n/g, "\\n")
    .replace(/\t/g, "\\t")
    .replace(/\x08/g, "\\b")
    .replace(/\f/g, "\\f");

  let out = "";
  for (let i = 0; i < escaped.length; i++) {
    const code = escaped.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      out += `\\u${code.toString(16).padStart(4, "0")}`;
    } else {
      out += escaped[i];
    }
  }
  return out;
}

export function toSafeLocalName(raw: string): string {
  const s = typeof raw === "string" ? raw : "";
  const colonIdx = s.indexOf(":");
  const stripped = colonIdx >= 0 ? s.slice(colonIdx + 1) : s;
  const cleaned = stripped.replace(/[^A-Za-z0-9_-]/g, "_").replace(/^[_-]+/, "");
  return cleaned.length > 0 ? cleaned : "Unnamed";
}

export function toPrefixedCurie(
  raw: string,
  fallbackPrefix: string,
  declaredPrefixes: ReadonlySet<string>,
): string {
  const s = typeof raw === "string" ? raw : "";
  const colonIdx = s.indexOf(":");
  if (colonIdx > 0) {
    const pfx = s.slice(0, colonIdx);
    const local = s.slice(colonIdx + 1);
    if (declaredPrefixes.has(pfx)) {
      return `${pfx}:${toSafeLocalName(local)}`;
    }
  }
  return `${fallbackPrefix}:${toSafeLocalName(s)}`;
}

function getReiModalityClass(modality: DeonticModality, atomPrefix: string): string {
  switch (modality) {
    case "PERMITTED":
      return "deontic:Permission";
    case "PROHIBITED":
      return "deontic:Prohibition";
    case "OBLIGATORY":
      return "deontic:Obligation";
    case "DISPENSATION":
      return "deontic:Dispensation";
    case "CONDITIONAL":
      return `${atomPrefix}:ConditionalObligation`;
    case "EXCEPTION":
      return `${atomPrefix}:ExceptionGate`;
    case "SANCTION":
      return `${atomPrefix}:SanctionRule`;
    case "DEADLINE":
      return `${atomPrefix}:DeadlineObligation`;
    case "CONTRARY_TO_DUTY":
      return `${atomPrefix}:ContraryToDutyObligation`;
  }
}

function isComposedKb(
  input: ComposedKnowledgeBase | LoadedPack | { catalog: AtomCatalog; ontology: DomainOntology },
): input is ComposedKnowledgeBase {
  return "pack_order" in input && "kb_hash" in input && "atoms" in input;
}

function isLoadedPack(
  input: ComposedKnowledgeBase | LoadedPack | { catalog: AtomCatalog; ontology: DomainOntology },
): input is LoadedPack {
  return "manifest" in input && "ontology" in input;
}

function normalizeToStack(
  input: ComposedKnowledgeBase | LoadedPack | { catalog: AtomCatalog; ontology: DomainOntology },
): ComposedKnowledgeBase {
  if (isComposedKb(input)) {
    return input;
  }
  if (isLoadedPack(input)) {
    return composePacks([input]);
  }
  return composeSingleCatalog(input.catalog, input.ontology);
}

function collectValidatedPackPrefixes(
  stack: ComposedKnowledgeBase,
): Array<{ prefix: string; iri: string }> {
  const candidates: Array<{ prefix: string; iri: string }> = [];

  if (Array.isArray(stack.namespace_prefixes) && stack.namespace_prefixes.length > 0) {
    for (const entry of stack.namespace_prefixes) {
      candidates.push({ prefix: entry.prefix, iri: entry.iri });
    }
  } else if (stack.ontology?.namespace_prefixes && Object.keys(stack.ontology.namespace_prefixes).length > 0) {
    for (const [prefix, iri] of Object.entries(stack.ontology.namespace_prefixes)) {
      candidates.push({ prefix, iri });
    }
  } else if (stack.ontology?.namespace_prefix || stack.ontology?.namespace_iri) {
    candidates.push({
      prefix: stack.ontology.namespace_prefix,
      iri: stack.ontology.namespace_iri,
    });
  }

  if (candidates.length === 0) {
    throw new CompositionError(
      "INVALID_NAMESPACE",
      "At least one namespace prefix and IRI are required for Turtle export.",
    );
  }

  const seen = new Map<string, string>();
  const deduped: Array<{ prefix: string; iri: string }> = [];

  for (const { prefix, iri } of candidates) {
    if (!isValidTurtlePrefix(prefix)) {
      throw new CompositionError(
        "INVALID_NAMESPACE",
        `Invalid Turtle namespace prefix '${String(prefix)}'.`,
      );
    }
    if (!isValidTurtleIri(iri)) {
      throw new CompositionError(
        "INVALID_NAMESPACE",
        `Invalid Turtle namespace IRI '${String(iri)}' for prefix '${prefix}'.`,
      );
    }
    const stdIri = STANDARD_PREFIX_MAP.get(prefix);
    if (stdIri !== undefined && stdIri !== iri) {
      throw new CompositionError(
        "NAMESPACE_IRI_CONFLICT",
        `Standard Rei prefix '${prefix}' cannot be rebound from '${stdIri}' to '${iri}'.`,
      );
    }
    const prevIri = seen.get(prefix);
    if (prevIri !== undefined) {
      if (prevIri !== iri) {
        throw new CompositionError(
          "NAMESPACE_IRI_CONFLICT",
          `Conflicting IRIs for namespace prefix '${prefix}': '${prevIri}' vs '${iri}'.`,
        );
      }
      continue;
    }
    seen.set(prefix, iri);
    deduped.push({ prefix, iri });
  }

  return deduped;
}

export function exportReiTurtle(
  input: ComposedKnowledgeBase | LoadedPack | { catalog: AtomCatalog; ontology: DomainOntology },
): string {
  const stack = normalizeToStack(input);
  const packPrefixes = collectValidatedPackPrefixes(stack);
  const primaryPrefix = packPrefixes[0]!.prefix;

  const declaredPrefixes = new Set<string>([
    ...STANDARD_REI_PREFIXES.map(([p]) => p),
    ...packPrefixes.map((p) => p.prefix),
  ]);

  const packPrefixById = new Map<string, string>();
  const packList = stack.packs ?? [];
  const ontList = stack.ontologies ?? [];
  for (let i = 0; i < Math.min(packList.length, ontList.length); i++) {
    const pid = packList[i]?.pack_id;
    const pfx = ontList[i]?.namespace_prefix;
    if (pid && pfx && declaredPrefixes.has(pfx)) {
      packPrefixById.set(pid, pfx);
    }
  }

  const getAtomOwnerPrefix = (atomId: string, fallback = primaryPrefix): string => {
    const packId =
      (stack.atomPackMap instanceof Map ? stack.atomPackMap.get(atomId) : undefined) ??
      (stack.atom_pack_map && Object.hasOwn(stack.atom_pack_map, atomId)
        ? stack.atom_pack_map[atomId]
        : undefined) ??
      (stack.atom_origin && Object.hasOwn(stack.atom_origin, atomId)
        ? stack.atom_origin[atomId]?.pack_id
        : undefined);
    if (packId) {
      const pfx = packPrefixById.get(packId);
      if (pfx) return pfx;
    }
    const colonIdx = atomId.indexOf(":");
    if (colonIdx > 0) {
      const pfx = atomId.slice(0, colonIdx);
      if (declaredPrefixes.has(pfx)) return pfx;
    }
    return fallback;
  };

  const lines: string[] = [];

  // 1. @prefix declarations
  for (const [prefix, iri] of STANDARD_REI_PREFIXES) {
    lines.push(`@prefix ${prefix}: <${iri}> .`);
  }
  for (const { prefix, iri } of packPrefixes) {
    if (!STANDARD_PREFIX_MAP.has(prefix)) {
      lines.push(`@prefix ${prefix}: <${iri}> .`);
    }
  }
  lines.push("");

  // 2. Header comments
  lines.push("# Generated by deontic-engine-kit (AgenticRei / Rei-OWL portable export)");
  lines.push(`# KB-SHA256: ${String(stack.kb_hash ?? "").replace(/[\r\n]/g, "")}`);
  lines.push("");

  // 3. Domain Class Hierarchy
  const mergedClasses = stack.merged_classes ?? stack.ontology?.classes ?? {};
  const sortedClassKeys = Object.keys(mergedClasses)
    .filter((k) => !FORBIDDEN_PATH_SEGMENTS.has(k))
    .sort();
  if (sortedClassKeys.length > 0) {
    lines.push("# === Domain Class Hierarchy ===");
    for (const cls of sortedClassKeys) {
      const def = mergedClasses[cls];
      if (!def) continue;
      const clsTerm = toPrefixedCurie(cls, primaryPrefix, declaredPrefixes);
      lines.push(`${clsTerm} a rdfs:Class ;`);
      lines.push(`  rdfs:label "${escapeTurtleString(def.label ?? cls)}" .`);
      for (const parent of def.subClassOf ?? []) {
        const parentTerm = toPrefixedCurie(parent, primaryPrefix, declaredPrefixes);
        lines.push(`${clsTerm} rdfs:subClassOf ${parentTerm} .`);
      }
    }
    lines.push("");
  }

  // 4. Named Trusted Credential Issuers
  const mergedIssuers = stack.merged_trusted_issuers ?? stack.ontology?.trusted_issuers ?? {};
  const sortedIssuerKeys = Object.keys(mergedIssuers)
    .filter((k) => !FORBIDDEN_PATH_SEGMENTS.has(k))
    .sort();
  if (sortedIssuerKeys.length > 0) {
    lines.push("# === Trusted Credential Issuers ===");
    for (const issuerKey of sortedIssuerKeys) {
      const def = mergedIssuers[issuerKey];
      if (!def) continue;
      const issuerTerm = toPrefixedCurie(issuerKey, primaryPrefix, declaredPrefixes);
      lines.push(`${issuerTerm} a entity:Agent ;`);
      lines.push(`  ${primaryPrefix}:issuerDID "${escapeTurtleString(def.did)}" .`);
    }
    lines.push("");
  }

  // 5. Deontic Policy Norms
  const ruleTerms: string[] = [];
  const priorityTriples: string[] = [];
  const atoms = Array.isArray(stack.atoms) ? stack.atoms : [];

  lines.push("# === Deontic Policy Norms ===");
  for (const atom of atoms) {
    const atomPrefix = getAtomOwnerPrefix(atom.id, primaryPrefix);
    const term = toPrefixedCurie(atom.id, atomPrefix, declaredPrefixes);
    ruleTerms.push(term);

    const reiClass = getReiModalityClass(atom.modality, atomPrefix);
    const labelText = atom.required_state || atom.rationale || atom.id;
    const commentText =
      atom.pin_cite && atom.verbatim_quote
        ? `[${atom.pin_cite}] ${atom.verbatim_quote}`
        : atom.rationale ?? atom.required_state ?? atom.id;

    const props: string[] = [
      `  a ${reiClass}`,
      `  deontic:actor ${atomPrefix}:${toSafeLocalName(atom.actor)}`,
      `  rdfs:label "${escapeTurtleString(labelText)}"`,
      `  rdfs:comment "${escapeTurtleString(commentText)}"`,
    ];

    if (atom.target_action_class) {
      props.push(
        `  deontic:action ${toPrefixedCurie(atom.target_action_class, atomPrefix, declaredPrefixes)}`,
      );
    }
    if (atom.target_resource_class) {
      props.push(
        `  ${atomPrefix}:targetResource ${toPrefixedCurie(atom.target_resource_class, atomPrefix, declaredPrefixes)}`,
      );
    }
    if (atom.trusted_issuer_role) {
      props.push(
        `  ${atomPrefix}:trustedIssuer ${toPrefixedCurie(atom.trusted_issuer_role, atomPrefix, declaredPrefixes)}`,
      );
    }
    if (atom.sealed === true) {
      props.push(`  ${atomPrefix}:sealed "true"^^xsd:boolean`);
    }
    for (const provId of atom.provisions ?? []) {
      const provTerm = toPrefixedCurie(
        provId,
        getAtomOwnerPrefix(provId, atomPrefix),
        declaredPrefixes,
      );
      props.push(`  deontic:provision ${provTerm}`);
    }
    for (const waivedId of atom.waives_atom_ids ?? []) {
      const waivedTerm = toPrefixedCurie(
        waivedId,
        getAtomOwnerPrefix(waivedId, atomPrefix),
        declaredPrefixes,
      );
      props.push(`  ${atomPrefix}:waivesObligation ${waivedTerm}`);
    }
    for (const violId of atom.ctd_on_violation_of ?? []) {
      if (violId === "*") {
        props.push(`  ${atomPrefix}:remedialForViolation ${atomPrefix}:AnyPrimaryNormViolation`);
      } else {
        const violTerm = toPrefixedCurie(
          violId,
          getAtomOwnerPrefix(violId, atomPrefix),
          declaredPrefixes,
        );
        props.push(`  ${atomPrefix}:remedialForViolation ${violTerm}`);
      }
    }

    lines.push(`${term}`);
    for (let i = 0; i < props.length; i++) {
      const sep = i === props.length - 1 ? " ." : " ;";
      lines.push(`${props[i]}${sep}`);
    }
    lines.push("");

    for (const lesserId of atom.priority_over ?? []) {
      const lesserTerm = toPrefixedCurie(
        lesserId,
        getAtomOwnerPrefix(lesserId, atomPrefix),
        declaredPrefixes,
      );
      const pName = `${atomPrefix}:Priority_${toSafeLocalName(atom.id)}_Over_${toSafeLocalName(lesserId)}`;
      priorityTriples.push(
        `${pName} a metapolicy:RulePriority ;\n  metapolicy:greaterPriority ${term} ;\n  metapolicy:lesserPriority ${lesserTerm} .`,
      );
    }
  }

  // 6. Meta-Policy RulePriority Relations
  if (priorityTriples.length > 0) {
    lines.push("# === Meta-Policy Rule Priorities ===");
    lines.push(...priorityTriples, "");
  }

  // 7. Policy Container
  const policyLocal = toSafeLocalName(
    stack.catalog?.catalog_id || stack.pack_order.join("_") || "DeonticPolicy",
  );
  lines.push("# === Policy Container ===");
  lines.push(`${primaryPrefix}:${policyLocal} a policy:Policy ;`);
  for (const rt of ruleTerms) {
    lines.push(`  policy:grants ${rt} ;`);
  }
  lines.push(`  ${primaryPrefix}:kbHash "${escapeTurtleString(stack.kb_hash)}" ;`);
  lines.push("  policy:defaultBehavior metapolicy:ExplicitPermImplicitProh .");
  lines.push("");

  return lines.join("\n");
}
