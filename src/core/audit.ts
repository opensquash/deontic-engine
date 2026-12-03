import {
  collectTransitivePriorityTargets,
  compileSafeRegex,
  computeSuperClasses,
} from "./ontology.js";
import {
  TRUST_SENSITIVE_CONTEXT_KEYS,
  synthesizeContextForPredicates,
} from "./predicates.js";
import type {
  AuditCheckId,
  AuditIssue,
  AuditOptions,
  AuditProfile,
  AuditReport,
  ComposedKnowledgeBase,
  DeonticAtom,
  DeonticModality,
  DomainOntology,
  ToolMappingRule,
} from "./types.js";
import { VALID_AUDIT_CHECK_IDS, VALID_AUDIT_PROFILES } from "./types.js";

export const SOUNDNESS_AUDIT_CHECKS: readonly AuditCheckId[] = [
  "AUD-01_RDFS_UNORDERED_CONFLICT",
  "AUD-02_DEAD_OR_UNDECLARED_RULE",
  "AUD-03_UNREACHABLE_EDGE_OR_DISCHARGE",
];

export const POSTURE_AUDIT_CHECKS: readonly AuditCheckId[] = [
  "AUD-04_DETERMINISTIC_GUARD_AND_PROBE_GAP",
  "AUD-05_TOOL_MAPPING_COVERAGE",
  "AUD-06_ENFORCEMENT_HYGIENE",
];

const AUDIT_CHECK_SHORTHAND = new Map<string, AuditCheckId>([
  ["AUD-01", "AUD-01_RDFS_UNORDERED_CONFLICT"],
  ["AUD-02", "AUD-02_DEAD_OR_UNDECLARED_RULE"],
  ["AUD-03", "AUD-03_UNREACHABLE_EDGE_OR_DISCHARGE"],
  ["AUD-04", "AUD-04_DETERMINISTIC_GUARD_AND_PROBE_GAP"],
  ["AUD-05", "AUD-05_TOOL_MAPPING_COVERAGE"],
  ["AUD-06", "AUD-06_ENFORCEMENT_HYGIENE"],
]);

const VALID_CHECK_SET = new Set<string>(VALID_AUDIT_CHECK_IDS);

const CREDENTIAL_MODALITIES: ReadonlySet<DeonticModality> = new Set<DeonticModality>([
  "PERMITTED",
  "EXCEPTION",
  "DISPENSATION",
]);

const OBLIGATION_MODALITIES: ReadonlySet<DeonticModality> = new Set<DeonticModality>([
  "OBLIGATORY",
  "CONDITIONAL",
  "DEADLINE",
]);

const DUTY_DISCHARGE_MODALITIES: ReadonlySet<DeonticModality> = new Set<DeonticModality>([
  "CONTRARY_TO_DUTY",
  "SANCTION",
  "OBLIGATORY",
  "CONDITIONAL",
  "DEADLINE",
]);

const NON_VIOLATABLE_MODALITIES: ReadonlySet<DeonticModality> = new Set<DeonticModality>([
  "PERMITTED",
  "EXCEPTION",
  "DISPENSATION",
]);

const VERDICT_PRODUCING_MODALITIES: ReadonlySet<DeonticModality> = new Set<DeonticModality>([
  "PERMITTED",
  "EXCEPTION",
  "PROHIBITED",
]);

export function parseAuditCheckToken(raw: string): AuditCheckId | null {
  const trimmed = raw.trim();
  if (VALID_CHECK_SET.has(trimmed)) {
    return trimmed as AuditCheckId;
  }
  const upper = trimmed.toUpperCase();
  const mapped = AUDIT_CHECK_SHORTHAND.get(upper);
  if (mapped !== undefined) {
    return mapped;
  }
  return null;
}

function resolveChecks(opts?: AuditOptions): AuditCheckId[] {
  if (Array.isArray(opts?.checks) && opts.checks.length > 0) {
    const out: AuditCheckId[] = [];
    const seen = new Set<AuditCheckId>();
    for (const raw of opts.checks) {
      const resolved = parseAuditCheckToken(String(raw));
      if (!resolved) {
        throw new Error(`Unknown audit check ID '${String(raw)}'.`);
      }
      if (!seen.has(resolved)) {
        seen.add(resolved);
        out.push(resolved);
      }
    }
    return out;
  }

  const profile: AuditProfile = opts?.profile ?? "all";
  if (!VALID_AUDIT_PROFILES.has(profile)) {
    throw new Error(`Invalid audit profile '${String(profile)}'. Expected 'soundness', 'posture', or 'all'.`);
  }
  if (profile === "soundness") return [...SOUNDNESS_AUDIT_CHECKS];
  if (profile === "posture") return [...POSTURE_AUDIT_CHECKS];
  return [...VALID_AUDIT_CHECK_IDS];
}

function clampInt(val: number | undefined, fallback: number, min: number, max: number): number {
  if (typeof val !== "number" || !Number.isFinite(val)) return fallback;
  const floored = Math.floor(val);
  return Math.max(min, Math.min(max, floored));
}

function countTrailingZeros32(word: number): number {
  if (word === 0) return 32;
  const isolated = (word & -word) >>> 0;
  return 31 - Math.clz32(isolated);
}

interface ClassUniverseIndex {
  universe: string[];
  indexByClass: Map<string, number>;
  useBitsets: boolean;
  words: number;
  descBitsets: Map<string, Uint32Array>;
  descSets: Map<string, Set<string>>;
  superSets: Map<string, Set<string>>;
}

function buildClassUniverseIndex(
  classes: DomainOntology["classes"],
  atoms: readonly DeonticAtom[],
  toolMappings: readonly ToolMappingRule[],
): ClassUniverseIndex {
  const allNames = new Set<string>();
  for (const [cls, def] of Object.entries(classes)) {
    allNames.add(cls);
    for (const parent of def?.subClassOf ?? []) {
      if (typeof parent === "string" && parent.length > 0) {
        allNames.add(parent);
      }
    }
  }
  for (const atom of atoms) {
    if (atom.target_action_class) allNames.add(atom.target_action_class);
    if (atom.target_resource_class) allNames.add(atom.target_resource_class);
  }
  for (const rule of toolMappings) {
    if (rule.action_class) allNames.add(rule.action_class);
    if (rule.default_resource_class) allNames.add(rule.default_resource_class);
  }

  const universe = [...allNames].sort((a, b) => a.localeCompare(b));
  const indexByClass = new Map<string, number>();
  for (let i = 0; i < universe.length; i++) {
    indexByClass.set(universe[i]!, i);
  }

  const useBitsets = universe.length <= 16_384;
  const words = Math.ceil(universe.length / 32);
  const descBitsets = new Map<string, Uint32Array>();
  const descSets = new Map<string, Set<string>>();
  const superSets = new Map<string, Set<string>>();

  for (const cls of universe) {
    const supers = computeSuperClasses(cls, classes);
    superSets.set(cls, supers);
    const clsIdx = indexByClass.get(cls)!;
    for (const anc of supers) {
      if (useBitsets) {
        let bs = descBitsets.get(anc);
        if (!bs) {
          bs = new Uint32Array(words);
          descBitsets.set(anc, bs);
        }
        bs[clsIdx >>> 5] = (bs[clsIdx >>> 5]! | (1 << (clsIdx & 31))) >>> 0;
      } else {
        let s = descSets.get(anc);
        if (!s) {
          s = new Set<string>();
          descSets.set(anc, s);
        }
        s.add(cls);
      }
    }
  }

  return {
    universe,
    indexByClass,
    useBitsets,
    words,
    descBitsets,
    descSets,
    superSets,
  };
}

function normalizeAxis(cls: string | undefined): string | undefined {
  return typeof cls === "string" && cls.length > 0 ? cls : undefined;
}

function intersectClassAxis(
  rawC1: string | undefined,
  rawC2: string | undefined,
  idx: ClassUniverseIndex,
): { intersects: boolean; witness?: string } {
  const c1 = normalizeAxis(rawC1);
  const c2 = normalizeAxis(rawC2);
  if (c1 === undefined && c2 === undefined) {
    return { intersects: true, witness: "*" };
  }
  if (c1 === undefined) {
    return { intersects: true, witness: c2! };
  }
  if (c2 === undefined) {
    return { intersects: true, witness: c1 };
  }
  if (c1 === c2) {
    return { intersects: true, witness: c1 };
  }
  if (idx.useBitsets) {
    const b1 = idx.descBitsets.get(c1);
    const b2 = idx.descBitsets.get(c2);
    if (!b1 || !b2) return { intersects: false };
    for (let w = 0; w < idx.words; w++) {
      const both = (b1[w]! & b2[w]!) >>> 0;
      if (both !== 0) {
        const bit = countTrailingZeros32(both);
        const clsIdx = (w << 5) + bit;
        return { intersects: true, witness: idx.universe[clsIdx] };
      }
    }
    return { intersects: false };
  }
  const s1 = idx.descSets.get(c1);
  const s2 = idx.descSets.get(c2);
  if (!s1 || !s2) return { intersects: false };
  const [smaller, larger] = s1.size <= s2.size ? [s1, s2] : [s2, s1];
  let best: string | undefined;
  for (const item of smaller) {
    if (larger.has(item)) {
      if (best === undefined || item.localeCompare(best) < 0) {
        best = item;
      }
    }
  }
  return best !== undefined ? { intersects: true, witness: best } : { intersects: false };
}

function scopesIntersect(
  a: DeonticAtom,
  b: DeonticAtom,
  idx: ClassUniverseIndex,
): { intersects: boolean; actionWitness?: string; resourceWitness?: string } {
  const aAct = normalizeAxis(a.target_action_class);
  const aRes = normalizeAxis(a.target_resource_class);
  const bAct = normalizeAxis(b.target_action_class);
  const bRes = normalizeAxis(b.target_resource_class);
  if ((!aAct && !aRes) || (!bAct && !bRes)) {
    return { intersects: false };
  }
  const act = intersectClassAxis(aAct, bAct, idx);
  if (!act.intersects) return { intersects: false };
  const res = intersectClassAxis(aRes, bRes, idx);
  if (!res.intersects) return { intersects: false };
  return { intersects: true, actionWitness: act.witness, resourceWitness: res.witness };
}

/** Returns true when `broader`'s RDFS scope subsumes `narrower`'s entire RDFS scope. */
function subsumesScope(broader: DeonticAtom, narrower: DeonticAtom, idx: ClassUniverseIndex): boolean {
  const axisSubsumes = (rawBroad: string | undefined, rawNarrow: string | undefined): boolean => {
    const broadCls = normalizeAxis(rawBroad);
    const narrowCls = normalizeAxis(rawNarrow);
    if (broadCls === undefined) return true;
    if (narrowCls === undefined) return false;
    const supers = idx.superSets.get(narrowCls);
    return supers ? supers.has(broadCls) : broadCls === narrowCls;
  };
  return (
    axisSubsumes(broader.target_action_class, narrower.target_action_class) &&
    axisSubsumes(broader.target_resource_class, narrower.target_resource_class)
  );
}

function hasArgGuards(rule: ToolMappingRule): boolean {
  const hasPreds = Array.isArray(rule.arg_predicates) && rule.arg_predicates.length > 0;
  const hasPatterns =
    Array.isArray(rule.arg_patterns)
      ? rule.arg_patterns.length > 0
      : rule.arg_patterns !== undefined &&
        typeof rule.arg_patterns === "object" &&
        Object.keys(rule.arg_patterns).length > 0;
  return hasPreds || hasPatterns;
}

function globMatchesToolName(pattern: string, toolName: string): boolean {
  if (pattern === "*" || pattern === toolName) return true;
  if (!pattern.includes("*")) return false;
  let p = 0;
  let t = 0;
  let star = -1;
  let match = 0;
  while (t < toolName.length) {
    if (p < pattern.length && pattern[p] === "*") {
      while (p < pattern.length && pattern[p] === "*") {
        p += 1;
      }
      star = p - 1;
      match = t;
    } else if (p < pattern.length && pattern[p] === toolName[t]) {
      p += 1;
      t += 1;
    } else if (star !== -1) {
      p = star + 1;
      match += 1;
      t = match;
    } else {
      return false;
    }
  }
  while (p < pattern.length && pattern[p] === "*") p += 1;
  return p === pattern.length;
}

const MAX_REGEX_WITNESSES = 16;

function pickCharClassSample(classBody: string): string {
  const negated = classBody.startsWith("^");
  const body = negated ? classBody.slice(1) : classBody;
  if (!negated) {
    for (let i = 0; i < body.length; i++) {
      const ch = body[i]!;
      if (ch === "\\" && i + 1 < body.length) {
        const next = body[i + 1]!;
        if (next === "d") return "0";
        if (next === "w") return "a";
        if (next === "s") return " ";
        if (next === "D" || next === "S") return "a";
        if (next === "W") return "-";
        return next;
      }
      if (ch !== "-") return ch;
    }
    return body.includes("-") ? "-" : "a";
  }
  const excluded = new Set<string>();
  const addRange = (lo: number, hi: number): void => {
    for (let c = lo; c <= hi && c <= lo + 128; c++) {
      excluded.add(String.fromCharCode(c));
    }
  };
  for (let i = 0; i < body.length; i++) {
    const ch = body[i]!;
    if (ch === "\\" && i + 1 < body.length) {
      const esc = body[i + 1]!;
      if (esc === "d") {
        addRange(48, 57);
      } else if (esc === "w") {
        addRange(48, 57);
        addRange(65, 90);
        addRange(97, 122);
        excluded.add("_");
      } else if (esc === "s") {
        excluded.add(" ");
        excluded.add("\t");
        excluded.add("\n");
      } else {
        excluded.add(esc);
      }
      i += 1;
      continue;
    }
    if (i + 2 < body.length && body[i + 1] === "-") {
      addRange(ch.charCodeAt(0), body[i + 2]!.charCodeAt(0));
      i += 2;
      continue;
    }
    excluded.add(ch);
  }
  for (const candidate of ["x", "a", "0", "_", "-", "A", "!"]) {
    if (!excluded.has(candidate)) return candidate;
  }
  return "x";
}

function findMatchingBracket(pattern: string, openIdx: number): number {
  // Match ECMAScript RegExp character-class parsing (aligned with ontology.ts):
  // the first unescaped ']' closes the class (so `[]` is empty and `[^]` matches any char).
  let i = openIdx + 1;
  while (i < pattern.length) {
    if (pattern[i] === "\\") {
      i += 2;
      continue;
    }
    if (pattern[i] === "]") return i;
    i += 1;
  }
  return pattern.length - 1;
}

function findMatchingParen(pattern: string, openIdx: number): number {
  let depth = 1;
  let i = openIdx + 1;
  while (i < pattern.length && depth > 0) {
    const ch = pattern[i]!;
    if (ch === "\\") {
      i += 2;
      continue;
    }
    if (ch === "[") {
      i = findMatchingBracket(pattern, i) + 1;
      continue;
    }
    if (ch === "(") depth += 1;
    else if (ch === ")") {
      depth -= 1;
      if (depth === 0) return i;
    }
    i += 1;
  }
  return pattern.length - 1;
}

function extractRegexWitnesses(pattern: string, compiled: RegExp): string[] {
  const combine = (left: string[], right: string[]): string[] => {
    const out: string[] = [];
    const seen = new Set<string>();
    for (const l of left) {
      for (const r of right) {
        const s = l + r;
        if (!seen.has(s)) {
          seen.add(s);
          out.push(s);
          if (out.length >= MAX_REGEX_WITNESSES) return out;
        }
      }
    }
    return out;
  };

  const parseAlt = (start: number, end: number, depth: number): string[] => {
    if (depth > 12) return [""];
    const branches: Array<[number, number]> = [];
    let segStart = start;
    let parenDepth = 0;
    let i = start;
    while (i < end) {
      const ch = pattern[i]!;
      if (ch === "\\") {
        i += 2;
        continue;
      }
      if (ch === "[") {
        i = Math.min(end, findMatchingBracket(pattern, i) + 1);
        continue;
      }
      if (ch === "(") parenDepth += 1;
      else if (ch === ")" && parenDepth > 0) parenDepth -= 1;
      else if (ch === "|" && parenDepth === 0) {
        branches.push([segStart, i]);
        segStart = i + 1;
      }
      i += 1;
    }
    branches.push([segStart, end]);

    const out: string[] = [];
    const seen = new Set<string>();
    for (const [bStart, bEnd] of branches) {
      for (const w of parseSeq(bStart, bEnd, depth)) {
        if (!seen.has(w)) {
          seen.add(w);
          out.push(w);
          if (out.length >= MAX_REGEX_WITNESSES) return out;
        }
      }
    }
    return out;
  };

  const parseSeq = (start: number, end: number, depth: number): string[] => {
    let acc: string[] = [""];
    let i = start;
    while (i < end) {
      const ch = pattern[i]!;
      let atomWitnesses: string[] = [""];
      let nextIdx = i + 1;

      if (ch === "^" || ch === "$") {
        i = nextIdx;
        continue;
      } else if (ch === "\\") {
        if (i + 1 < end) {
          const esc = pattern[i + 1]!;
          nextIdx = i + 2;
          if (esc === "b" || esc === "B") {
            atomWitnesses = [""];
          } else if (esc === "d") {
            atomWitnesses = ["0"];
          } else if (esc === "w" || esc === "D" || esc === "S") {
            atomWitnesses = ["a"];
          } else if (esc === "W") {
            atomWitnesses = ["-"];
          } else if (esc === "s") {
            atomWitnesses = [" "];
          } else {
            atomWitnesses = [esc];
          }
        }
      } else if (ch === "[") {
        const closeIdx = Math.min(end - 1, findMatchingBracket(pattern, i));
        const body = pattern.slice(i + 1, closeIdx);
        // Empty `[]` matches no characters in ECMAScript; `[^]` matches any character.
        atomWitnesses = body.length === 0 ? [] : [pickCharClassSample(body)];
        nextIdx = closeIdx + 1;
      } else if (ch === "(") {
        const closeIdx = Math.min(end - 1, findMatchingParen(pattern, i));
        let innerStart = i + 1;
        let isLookaround = false;
        if (pattern[innerStart] === "?") {
          const marker = pattern.slice(innerStart, Math.min(closeIdx, innerStart + 3));
          if (marker.startsWith("?:")) {
            innerStart += 2;
          } else if (
            marker.startsWith("?=") ||
            marker.startsWith("?!") ||
            marker.startsWith("?<=") ||
            marker.startsWith("?<!")
          ) {
            isLookaround = true;
          } else if (pattern[innerStart + 1] === "<") {
            const nameEnd = pattern.indexOf(">", innerStart + 2);
            if (nameEnd !== -1 && nameEnd < closeIdx) innerStart = nameEnd + 1;
          }
        }
        atomWitnesses = isLookaround ? [""] : parseAlt(innerStart, closeIdx, depth + 1);
        nextIdx = closeIdx + 1;
      } else if (ch === ".") {
        atomWitnesses = ["x"];
      } else {
        atomWitnesses = [ch];
      }

      // Check quantifier immediately following atom
      if (nextIdx < end) {
        const q = pattern[nextIdx]!;
        if (q === "*" || q === "?") {
          nextIdx += 1;
          if (nextIdx < end && pattern[nextIdx] === "?") nextIdx += 1;
          atomWitnesses = atomWitnesses.includes("")
            ? atomWitnesses.slice(0, MAX_REGEX_WITNESSES)
            : [...atomWitnesses.slice(0, MAX_REGEX_WITNESSES - 1), ""];
        } else if (q === "+") {
          nextIdx += 1;
          if (nextIdx < end && pattern[nextIdx] === "?") nextIdx += 1;
        } else if (q === "{") {
          const braceClose = pattern.indexOf("}", nextIdx + 1);
          if (braceClose !== -1 && braceClose < end) {
            const inner = pattern.slice(nextIdx + 1, braceClose);
            const mMatch = /^(\d+)(?:,(\d*))?$/.exec(inner);
            if (mMatch) {
              const minRep = Math.min(Number(mMatch[1]!), 64);
              const maxRepRaw =
                mMatch[2] === undefined
                  ? minRep
                  : mMatch[2] === ""
                    ? Math.max(minRep, 1)
                    : Number(mMatch[2]);
              if (minRep === 0 && maxRepRaw === 0) {
                atomWitnesses = [""];
              } else if (minRep === 0 && maxRepRaw > 0) {
                atomWitnesses = atomWitnesses.includes("")
                  ? atomWitnesses.slice(0, MAX_REGEX_WITNESSES)
                  : [...atomWitnesses.slice(0, MAX_REGEX_WITNESSES - 1), ""];
              } else {
                atomWitnesses = atomWitnesses.map((w) => w.repeat(minRep));
              }
              nextIdx = braceClose + 1;
              if (nextIdx < end && pattern[nextIdx] === "?") nextIdx += 1;
            }
          }
        }
      }

      acc = combine(acc, atomWitnesses);
      i = nextIdx;
    }
    return acc;
  };

  const rawCandidates = parseAlt(0, pattern.length, 0);
  const verified: string[] = [];
  const seen = new Set<string>();
  for (const w of rawCandidates) {
    if (!seen.has(w) && compiled.test(w)) {
      seen.add(w);
      verified.push(w);
    }
  }
  return verified;
}

interface CompiledRegexWitnesses {
  compiled: RegExp;
  witnesses: string[];
}

interface ToolSurfaceCache {
  regexEntries: Map<string, CompiledRegexWitnesses | null>;
  pairOverlap: Map<string, boolean>;
}

function createToolSurfaceCache(): ToolSurfaceCache {
  return {
    regexEntries: new Map(),
    pairOverlap: new Map(),
  };
}

function getCompiledRegexWitnesses(
  pattern: string,
  cache: ToolSurfaceCache,
): CompiledRegexWitnesses | null {
  if (cache.regexEntries.has(pattern)) {
    return cache.regexEntries.get(pattern) ?? null;
  }
  try {
    const compiled = compileSafeRegex(pattern);
    const witnesses = extractRegexWitnesses(pattern, compiled);
    const entry: CompiledRegexWitnesses = { compiled, witnesses };
    cache.regexEntries.set(pattern, entry);
    return entry;
  } catch {
    cache.regexEntries.set(pattern, null);
    return null;
  }
}

function regexOverlapsGlobSurface(
  regexPattern: string,
  globSurface: string,
  cache: ToolSurfaceCache,
): boolean {
  const entry = getCompiledRegexWitnesses(regexPattern, cache);
  if (!entry) return false;
  const { compiled, witnesses } = entry;
  if (globSurface === "*") {
    return true;
  }
  if (!globSurface.includes("*")) {
    return compiled.test(globSurface);
  }
  // 1. Check concrete regex witnesses directly against the glob pattern.
  if (witnesses.some((w) => globMatchesToolName(globSurface, w))) {
    return true;
  }
  // 2. Substitute bounded regex witnesses into glob wildcards literally (avoid `$` interpolation).
  for (const w of witnesses.slice(0, 4)) {
    const spliced = globSurface.replace(/\*/g, () => w);
    if (compiled.test(spliced) && globMatchesToolName(globSurface, spliced)) {
      return true;
    }
  }
  // 3. Also probe representative glob expansions against the compiled regex.
  const samples = [
    globSurface.replace(/\*/g, ""),
    globSurface.replace(/\*/g, "x"),
    globSurface.replace(/\*/g, "0"),
    globSurface.replace(/\*/g, "a"),
    globSurface.replace(/\*/g, "prod"),
  ];
  return samples.some((s) => compiled.test(s));
}

function regexesOverlap(re1: string, re2: string, cache: ToolSurfaceCache): boolean {
  const e1 = getCompiledRegexWitnesses(re1, cache);
  if (!e1) return false;
  if (re1 === re2) return true;
  const e2 = getCompiledRegexWitnesses(re2, cache);
  if (!e2) return false;
  if (e1.witnesses.some((w) => e2.compiled.test(w))) return true;
  if (e2.witnesses.some((w) => e1.compiled.test(w))) return true;
  // Cross-concatenate bounded witnesses to catch prefix/suffix overlaps (e.g., ^deploy_.*$ vs ^.*_prod$).
  const head1 = e1.witnesses.slice(0, 4);
  const head2 = e2.witnesses.slice(0, 4);
  for (const a of head1) {
    for (const b of head2) {
      const ab = a + b;
      if (e1.compiled.test(ab) && e2.compiled.test(ab)) return true;
      const ba = b + a;
      if (e1.compiled.test(ba) && e2.compiled.test(ba)) return true;
    }
  }
  return false;
}

function toolSurfacesOverlap(
  r1: ToolMappingRule,
  r2: ToolMappingRule,
  cache: ToolSurfaceCache,
): boolean {
  const re1 =
    typeof r1.tool_name_regex === "string" && r1.tool_name_regex.length > 0
      ? r1.tool_name_regex
      : undefined;
  const re2 =
    typeof r2.tool_name_regex === "string" && r2.tool_name_regex.length > 0
      ? r2.tool_name_regex
      : undefined;

  // Match evaluateToolCall precedence (composer.ts:986-988): when tool_name_regex is set,
  // tool_name is ignored at runtime and must never be used to claim wildcard overlap.
  if (re1 !== undefined && re2 !== undefined) {
    return regexesOverlap(re1, re2, cache);
  }
  if (re1 !== undefined) {
    return regexOverlapsGlobSurface(re1, r2.tool_name, cache);
  }
  if (re2 !== undefined) {
    return regexOverlapsGlobSurface(re2, r1.tool_name, cache);
  }

  if (r1.tool_name === r2.tool_name) return true;
  if (r1.tool_name === "*" || r2.tool_name === "*") return true;
  if (!r2.tool_name.includes("*") && globMatchesToolName(r1.tool_name, r2.tool_name)) return true;
  if (!r1.tool_name.includes("*") && globMatchesToolName(r2.tool_name, r1.tool_name)) return true;
  if (r1.tool_name.includes("*") && r2.tool_name.includes("*")) {
    const p1 = r1.tool_name.slice(0, r1.tool_name.indexOf("*"));
    const p2 = r2.tool_name.slice(0, r2.tool_name.indexOf("*"));
    const s1 = r1.tool_name.slice(r1.tool_name.lastIndexOf("*") + 1);
    const s2 = r2.tool_name.slice(r2.tool_name.lastIndexOf("*") + 1);
    if ((p1.startsWith(p2) || p2.startsWith(p1)) && (s1.endsWith(s2) || s2.endsWith(s1))) {
      return true;
    }
  }
  return false;
}

function isIssuerRoleDeclared(roleRef: string, issuers: DomainOntology["trusted_issuers"]): boolean {
  if (Object.hasOwn(issuers, roleRef)) return true;
  for (const def of Object.values(issuers)) {
    if (Array.isArray(def.roles) && def.roles.includes(roleRef)) {
      return true;
    }
  }
  return false;
}

function isValidProbeThresholdPair(low: number, high: number): boolean {
  return (
    Number.isFinite(low) &&
    Number.isFinite(high) &&
    low >= 0 &&
    low <= 1 &&
    high >= 0 &&
    high <= 1 &&
    low < high
  );
}

export function auditRules(
  stack: ComposedKnowledgeBase,
  opts?: AuditOptions,
): AuditReport {
  const checksRun = resolveChecks(opts);
  const checkSet = new Set<AuditCheckId>(checksRun);
  const maxFindings = clampInt(opts?.max_findings, 500, 1, 5000);
  const maxPairChecks = clampInt(opts?.max_pair_checks, 50_000, 1, 250_000);

  const kbHash = typeof stack.kb_hash === "string" ? stack.kb_hash : "";
  const atoms = Array.isArray(stack.atoms) ? stack.atoms : [];
  const sortedAtoms = [...atoms].sort((a, b) => a.id.localeCompare(b.id));
  const atomsById =
    stack.atomsById instanceof Map
      ? stack.atomsById
      : new Map<string, DeonticAtom>(sortedAtoms.map((a) => [a.id, a]));
  const classes = stack.ontology?.classes ?? stack.merged_classes ?? {};
  const issuers = stack.ontology?.trusted_issuers ?? stack.merged_trusted_issuers ?? {};
  const toolMappings = Array.isArray(stack.tool_mappings) ? stack.tool_mappings : [];
  const dischargeMatchers = Array.isArray(stack.discharge_matchers) ? stack.discharge_matchers : [];
  const atomPackMap = stack.atom_pack_map ?? {};

  const errors: AuditIssue[] = [];
  const warnings: AuditIssue[] = [];
  let truncated = false;
  let pairChecks = 0;

  const totalFindings = (): number => errors.length + warnings.length;
  const pushFinding = (issue: AuditIssue): boolean => {
    if (totalFindings() >= maxFindings) {
      truncated = true;
      return false;
    }
    if (issue.severity === "error") errors.push(issue);
    else warnings.push(issue);
    return true;
  };
  const consumePairBudget = (): boolean => {
    pairChecks += 1;
    if (pairChecks > maxPairChecks) {
      truncated = true;
      return false;
    }
    return true;
  };

  // Precompute unified RDFS index and transitive priority closures once upfront
  const classIdx = buildClassUniverseIndex(classes, sortedAtoms, toolMappings);
  const priorityMap = new Map<string, string[]>();
  for (const a of sortedAtoms) {
    if (Array.isArray(a.priority_over) && a.priority_over.length > 0) {
      priorityMap.set(a.id, a.priority_over);
    }
  }
  const priorityReachable = new Map<string, Set<string>>();
  for (const a of sortedAtoms) {
    if (priorityMap.has(a.id)) {
      priorityReachable.set(a.id, collectTransitivePriorityTargets(a.id, priorityMap));
    }
  }
  const priorityAncestors = new Map<string, Set<string>>();
  for (const [srcId, dstSet] of priorityReachable.entries()) {
    for (const dstId of dstSet) {
      let ancSet = priorityAncestors.get(dstId);
      if (!ancSet) {
        ancSet = new Set<string>();
        priorityAncestors.set(dstId, ancSet);
      }
      ancSet.add(srcId);
    }
  }
  const hasTransitivePriority = (src: string, dst: string): boolean =>
    priorityReachable.get(src)?.has(dst) === true;

  const surfaceCache = createToolSurfaceCache();
  const toolSurfacesOverlapByIndex = (idx1: number, idx2: number): boolean => {
    if (idx1 === idx2) return true;
    const lo = idx1 < idx2 ? idx1 : idx2;
    const hi = idx1 < idx2 ? idx2 : idx1;
    const key = `${lo}:${hi}`;
    const cached = surfaceCache.pairOverlap.get(key);
    if (cached !== undefined) return cached;
    const ov = toolSurfacesOverlap(toolMappings[lo]!, toolMappings[hi]!, surfaceCache);
    surfaceCache.pairOverlap.set(key, ov);
    return ov;
  };

  // === AUD-01: RDFS-Aware Unordered Conflict ===
  if (checkSet.has("AUD-01_RDFS_UNORDERED_CONFLICT") && !truncated) {
    const perms = sortedAtoms.filter(
      (a) =>
        (a.modality === "PERMITTED" || a.modality === "EXCEPTION") &&
        (normalizeAxis(a.target_action_class) !== undefined ||
          normalizeAxis(a.target_resource_class) !== undefined),
    );
    const prohs = sortedAtoms.filter(
      (a) =>
        a.modality === "PROHIBITED" &&
        (normalizeAxis(a.target_action_class) !== undefined ||
          normalizeAxis(a.target_resource_class) !== undefined),
    );

    outerAud01: for (const p of perms) {
      for (const f of prohs) {
        if (!consumePairBudget()) break outerAud01;
        if (hasTransitivePriority(p.id, f.id) || hasTransitivePriority(f.id, p.id)) {
          continue;
        }
        const scopeHit = scopesIntersect(p, f, classIdx);
        if (!scopeHit.intersects) continue;

        const jointPreds = [
          ...(Array.isArray(p.context_predicates) ? p.context_predicates : []),
          ...(Array.isArray(f.context_predicates) ? f.context_predicates : []),
        ];
        const synth = synthesizeContextForPredicates(jointPreds);
        if (!synth.ok && synth.algebraically_disjoint) {
          // Provably mutually exclusive context predicates; cannot co-fire at runtime.
          continue;
        }

        if (f.sealed === true) {
          // Sealed prohibitions cannot be overridden by priority_over (INV-03).
          // Only warn when an unconditional sealed prohibition subsumes the permission's entire scope.
          if (
            synth.ok &&
            (f.context_predicates?.length ?? 0) === 0 &&
            (f.required_facts?.length ?? 0) === 0 &&
            subsumesScope(f, p, classIdx)
          ) {
            if (
              !pushFinding({
                check_id: "AUD-01_RDFS_UNORDERED_CONFLICT",
                severity: "warning",
                code: "PERMISSION_SHADOWED_BY_SEALED_PROHIBITION",
                atom_id: p.id,
                related_atom_id: f.id,
                pack_id: atomPackMap[p.id],
                witness: { action: scopeHit.actionWitness, resource: scopeHit.resourceWitness },
                message: `Permission '${p.id}' is unconditionally shadowed across its scope by sealed prohibition '${f.id}'.`,
              })
            ) {
              break outerAud01;
            }
          }
          continue;
        }

        const pAct = normalizeAxis(p.target_action_class);
        const fAct = normalizeAxis(f.target_action_class);
        const pRes = normalizeAxis(p.target_resource_class);
        const fRes = normalizeAxis(f.target_resource_class);
        const isRdfsOrWildcardInherited =
          pAct !== fAct || pRes !== fRes || pAct === undefined || pRes === undefined;

        if (!synth.ok) {
          if (
            !pushFinding({
              check_id: "AUD-01_RDFS_UNORDERED_CONFLICT",
              severity: "warning",
              code: "AUD_01_UNVERIFIED_PREDICATE_OVERLAP",
              atom_id: p.id,
              related_atom_id: f.id,
              pack_id: atomPackMap[p.id],
              witness: { action: scopeHit.actionWitness, resource: scopeHit.resourceWitness },
              message: `Unordered ${isRdfsOrWildcardInherited ? "RDFS/wildcard " : ""}overlap between '${p.id}' (${p.modality}) and '${f.id}' (PROHIBITED); joint predicates could neither be witnessed nor proven disjoint.`,
            })
          ) {
            break outerAud01;
          }
          continue;
        }

        if (
          !pushFinding({
            check_id: "AUD-01_RDFS_UNORDERED_CONFLICT",
            severity: "error",
            code: "AUD_01_RDFS_UNORDERED_CONFLICT",
            atom_id: p.id,
            related_atom_id: f.id,
            pack_id: atomPackMap[p.id],
            witness: { action: scopeHit.actionWitness, resource: scopeHit.resourceWitness },
            message: `Unordered ${isRdfsOrWildcardInherited ? "RDFS/wildcard " : ""}conflict between '${p.id}' (${p.modality}) and '${f.id}' (PROHIBITED) at witness (${scopeHit.actionWitness ?? "*"}, ${scopeHit.resourceWitness ?? "*"}).`,
          })
        ) {
          break outerAud01;
        }
      }
    }
  }

  // === AUD-02: Dead or Undeclared Rules ===
  if (checkSet.has("AUD-02_DEAD_OR_UNDECLARED_RULE") && !truncated) {
    const hasDeclaredClasses = Object.keys(classes).length > 0;

    if (hasDeclaredClasses) {
      for (const cls of Object.keys(classes).sort((a, b) => a.localeCompare(b))) {
        const def = classes[cls];
        for (const parent of def?.subClassOf ?? []) {
          if (!Object.hasOwn(classes, parent)) {
            if (
              !pushFinding({
                check_id: "AUD-02_DEAD_OR_UNDECLARED_RULE",
                severity: "warning",
                code: "DANGLING_SUBCLASS_PARENT",
                witness: { action: cls },
                message: `Ontology class '${cls}' declares subClassOf parent '${parent}' which is not defined in ontology.classes.`,
              })
            ) {
              break;
            }
          }
        }
        if (truncated) break;
      }
    }

    for (const atom of sortedAtoms) {
      if (truncated) break;
      const packId = atomPackMap[atom.id];

      if (Array.isArray(atom.context_predicates) && atom.context_predicates.length > 0) {
        const synth = synthesizeContextForPredicates(atom.context_predicates);
        if (!synth.ok) {
          const provenUnsat = synth.algebraically_disjoint === true || synth.invalid_predicate === true;
          if (
            !pushFinding({
              check_id: "AUD-02_DEAD_OR_UNDECLARED_RULE",
              severity: provenUnsat ? "error" : "warning",
              code: provenUnsat
                ? "UNSATISFIABLE_CONTEXT_PREDICATES"
                : "UNVERIFIED_CONTEXT_PREDICATES",
              atom_id: atom.id,
              pack_id: packId,
              message: provenUnsat
                ? `Atom '${atom.id}' has unsatisfiable or invalid context_predicates and can never activate.`
                : `Atom '${atom.id}' context_predicates could not be witnessed by the bounded solver (not proven algebraically unsatisfiable).`,
            })
          ) {
            break;
          }
        }
      }

      if (
        atom.modality !== "CONTRARY_TO_DUTY" &&
        atom.modality !== "SANCTION" &&
        normalizeAxis(atom.target_action_class) === undefined &&
        normalizeAxis(atom.target_resource_class) === undefined
      ) {
        if (
          !pushFinding({
            check_id: "AUD-02_DEAD_OR_UNDECLARED_RULE",
            severity: "error",
            code: "UNSCOPED_DEAD_ATOM",
            atom_id: atom.id,
            pack_id: packId,
            message: `Atom '${atom.id}' (${atom.modality}) declares neither target_action_class nor target_resource_class and never matches requests.`,
          })
        ) {
          break;
        }
      }

      if (hasDeclaredClasses) {
        if (atom.target_action_class && !Object.hasOwn(classes, atom.target_action_class)) {
          if (
            !pushFinding({
              check_id: "AUD-02_DEAD_OR_UNDECLARED_RULE",
              severity: "warning",
              code: "UNDECLARED_ONTOLOGY_CLASS",
              atom_id: atom.id,
              pack_id: packId,
              witness: { action: atom.target_action_class },
              message: `Atom '${atom.id}' references undeclared target_action_class '${atom.target_action_class}'.`,
            })
          ) {
            break;
          }
        }
        if (atom.target_resource_class && !Object.hasOwn(classes, atom.target_resource_class)) {
          if (
            !pushFinding({
              check_id: "AUD-02_DEAD_OR_UNDECLARED_RULE",
              severity: "warning",
              code: "UNDECLARED_ONTOLOGY_CLASS",
              atom_id: atom.id,
              pack_id: packId,
              witness: { resource: atom.target_resource_class },
              message: `Atom '${atom.id}' references undeclared target_resource_class '${atom.target_resource_class}'.`,
            })
          ) {
            break;
          }
        }
      }

      if (typeof atom.trusted_issuer_role === "string" && atom.trusted_issuer_role.length > 0) {
        if (!CREDENTIAL_MODALITIES.has(atom.modality)) {
          if (
            !pushFinding({
              check_id: "AUD-02_DEAD_OR_UNDECLARED_RULE",
              severity: "warning",
              code: "IGNORED_TRUSTED_ISSUER_ROLE",
              atom_id: atom.id,
              pack_id: packId,
              message: `Atom '${atom.id}' (${atom.modality}) declares trusted_issuer_role which is only enforced on PERMITTED, EXCEPTION, and DISPENSATION atoms.`,
            })
          ) {
            break;
          }
        }
        if (!isIssuerRoleDeclared(atom.trusted_issuer_role, issuers)) {
          if (
            !pushFinding({
              check_id: "AUD-02_DEAD_OR_UNDECLARED_RULE",
              severity: "warning",
              code: "UNDECLARED_TRUSTED_ISSUER_ROLE",
              atom_id: atom.id,
              pack_id: packId,
              message: `Atom '${atom.id}' references trusted_issuer_role '${atom.trusted_issuer_role}' not declared in ontology.trusted_issuers.`,
            })
          ) {
            break;
          }
        }
      }
    }
  }

  // === AUD-03: Unreachable Edges, Provisions-Aware Waivers, CTD & Discharge Wiring ===
  if (checkSet.has("AUD-03_UNREACHABLE_EDGE_OR_DISCHARGE") && !truncated) {
    const provisionProviders = new Map<string, DeonticAtom[]>();
    for (const atom of sortedAtoms) {
      for (const prov of atom.provisions ?? []) {
        const list = provisionProviders.get(prov);
        if (list) list.push(atom);
        else provisionProviders.set(prov, [atom]);
      }
    }

    // Track atoms co-reachable via overlapping tool mapping surfaces with shared decision_outputs keys
    const atomToRuleIndices = new Map<string, number[]>();
    for (let ruleIdx = 0; ruleIdx < toolMappings.length; ruleIdx++) {
      const rule = toolMappings[ruleIdx]!;
      const ruleActSupers = classIdx.superSets.get(rule.action_class) ?? new Set([rule.action_class]);
      const ruleResSupers =
        classIdx.superSets.get(rule.default_resource_class) ?? new Set([rule.default_resource_class]);
      for (const atom of sortedAtoms) {
        const atomAct = normalizeAxis(atom.target_action_class);
        const atomRes = normalizeAxis(atom.target_resource_class);
        if (!atomAct && !atomRes) continue;
        const actOk = !atomAct || ruleActSupers.has(atomAct);
        const resOk = !atomRes || ruleResSupers.has(atomRes);
        if (actOk && resOk) {
          const list = atomToRuleIndices.get(atom.id);
          if (list) list.push(ruleIdx);
          else atomToRuleIndices.set(atom.id, [ruleIdx]);
        }
      }
    }

    const shareCoMappedOutputKey = (a: DeonticAtom, b: DeonticAtom): boolean => {
      if (!a.decision_outputs || !b.decision_outputs) return false;
      const keysA = Object.keys(a.decision_outputs);
      if (!keysA.some((k) => Object.hasOwn(b.decision_outputs!, k))) return false;
      const rulesA = atomToRuleIndices.get(a.id);
      const rulesB = atomToRuleIndices.get(b.id);
      if (!rulesA || !rulesB) return false;
      if (rulesA.length === 1 && rulesB.length === 1) {
        if (rulesA[0] === rulesB[0]) return true;
      } else {
        const setB = new Set(rulesB);
        for (const idxA of rulesA) {
          if (setB.has(idxA)) return true;
        }
      }
      for (const idxA of rulesA) {
        for (const idxB of rulesB) {
          if (!consumePairBudget()) return false;
          if (toolSurfacesOverlapByIndex(idxA, idxB)) return true;
        }
      }
      return false;
    };

    const isCtdOrSanction = (a: DeonticAtom): boolean =>
      a.modality === "CONTRARY_TO_DUTY" || a.modality === "SANCTION";

    for (const atom of sortedAtoms) {
      if (truncated) break;
      const packId = atomPackMap[atom.id];

      // 1. priority_over scope reachability (class scope only; exempt direct & transitive CTD/SANCTION,
      // symmetric transitive bridges across ancestors/descendants & co-mapped outputs)
      for (const targetId of atom.priority_over ?? []) {
        if (truncated) break;
        const target = atomsById.get(targetId);
        if (!target) continue;
        // CONTRARY_TO_DUTY / SANCTION activate via ctd_on_violation_of & observed_violations,
        // bypassing action/resource scope matching in evaluator.ts, and compete in decision_outputs priority reduction.
        if (isCtdOrSanction(atom) || isCtdOrSanction(target)) continue;
        if (scopesIntersect(atom, target, classIdx).intersects) continue;

        const srcAtoms: DeonticAtom[] = [atom];
        let hasCtdEndpoint = false;
        for (const ancId of priorityAncestors.get(atom.id) ?? []) {
          const anc = atomsById.get(ancId);
          if (!anc) continue;
          if (isCtdOrSanction(anc)) {
            hasCtdEndpoint = true;
            break;
          }
          srcAtoms.push(anc);
        }
        if (hasCtdEndpoint) continue;

        const dstAtoms: DeonticAtom[] = [target];
        for (const descId of priorityReachable.get(target.id) ?? []) {
          const desc = atomsById.get(descId);
          if (!desc) continue;
          if (isCtdOrSanction(desc)) {
            hasCtdEndpoint = true;
            break;
          }
          dstAtoms.push(desc);
        }
        if (hasCtdEndpoint) continue;

        let isReachable = false;
        outerBridge: for (const src of srcAtoms) {
          for (const dst of dstAtoms) {
            if (src === atom && dst === target) continue;
            if (!consumePairBudget()) break outerBridge;
            if (scopesIntersect(src, dst, classIdx).intersects) {
              isReachable = true;
              break outerBridge;
            }
          }
        }
        if (truncated) break;

        if (!isReachable) {
          const srcWithOut = srcAtoms.filter((a) => a.decision_outputs !== undefined);
          const dstWithOut = dstAtoms.filter((b) => b.decision_outputs !== undefined);
          outerCoMap: for (const src of srcWithOut) {
            for (const dst of dstWithOut) {
              if (shareCoMappedOutputKey(src, dst)) {
                isReachable = true;
                break outerCoMap;
              }
              if (truncated) break outerCoMap;
            }
          }
        }
        if (truncated) break;

        if (!isReachable) {
          if (
            !pushFinding({
              check_id: "AUD-03_UNREACHABLE_EDGE_OR_DISCHARGE",
              severity: "warning",
              code: "UNREACHABLE_PRIORITY_OVER_SCOPE",
              atom_id: atom.id,
              related_atom_id: target.id,
              pack_id: packId,
              message: `Atom '${atom.id}' declares priority_over '${target.id}' across disjoint RDFS action/resource scopes.`,
            })
          ) {
            break;
          }
        }
      }
      if (truncated) break;

      // 2. DISPENSATION waives_atom_ids modality & scope reachability (including provisions)
      if (atom.modality === "DISPENSATION") {
        for (const waivedId of atom.waives_atom_ids ?? []) {
          const target = atomsById.get(waivedId);
          const providers = provisionProviders.get(waivedId) ?? [];
          if (target && target.modality !== "PROHIBITED" && !OBLIGATION_MODALITIES.has(target.modality) && providers.length === 0) {
            if (
              !pushFinding({
                check_id: "AUD-03_UNREACHABLE_EDGE_OR_DISCHARGE",
                severity: "warning",
                code: "WAIVER_NON_OBLIGATION_TARGET",
                atom_id: atom.id,
                related_atom_id: target.id,
                pack_id: packId,
                message: `Dispensation '${atom.id}' waives '${target.id}' (${target.modality}), which is not an obligation or declared provision.`,
              })
            ) {
              break;
            }
          }
          const candidateScopes: DeonticAtom[] = [];
          if (target) candidateScopes.push(target);
          candidateScopes.push(...providers);
          if (
            candidateScopes.length > 0 &&
            !candidateScopes.some((cand) => scopesIntersect(atom, cand, classIdx).intersects)
          ) {
            if (
              !pushFinding({
                check_id: "AUD-03_UNREACHABLE_EDGE_OR_DISCHARGE",
                severity: "warning",
                code: "UNREACHABLE_DISPENSATION_SCOPE",
                atom_id: atom.id,
                related_atom_id: waivedId,
                pack_id: packId,
                message: `Dispensation '${atom.id}' waives '${waivedId}' across disjoint RDFS scopes.`,
              })
            ) {
              break;
            }
          }
        }
      }
      if (truncated) break;

      // 3. ctd_on_violation_of checks
      if (atom.modality === "CONTRARY_TO_DUTY" || atom.modality === "SANCTION") {
        if (!Array.isArray(atom.ctd_on_violation_of) || atom.ctd_on_violation_of.length === 0) {
          if (
            !pushFinding({
              check_id: "AUD-03_UNREACHABLE_EDGE_OR_DISCHARGE",
              severity: "warning",
              code: "INERT_CTD_EMPTY_TARGETS",
              atom_id: atom.id,
              pack_id: packId,
              message: `Atom '${atom.id}' (${atom.modality}) declares empty ctd_on_violation_of and can never trigger.`,
            })
          ) {
            break;
          }
        } else {
          for (const ctdTarget of atom.ctd_on_violation_of) {
            if (ctdTarget === "*") continue;
            const target = atomsById.get(ctdTarget);
            if (target && NON_VIOLATABLE_MODALITIES.has(target.modality)) {
              if (
                !pushFinding({
                  check_id: "AUD-03_UNREACHABLE_EDGE_OR_DISCHARGE",
                  severity: "warning",
                  code: "CTD_NON_VIOLATABLE_TARGET",
                  atom_id: atom.id,
                  related_atom_id: target.id,
                  pack_id: packId,
                  message: `Atom '${atom.id}' (${atom.modality}) watches '${target.id}' (${target.modality}), which does not produce runtime violations.`,
                })
              ) {
                break;
              }
            }
          }
        }
      } else if (Array.isArray(atom.ctd_on_violation_of) && atom.ctd_on_violation_of.length > 0) {
        if (
          !pushFinding({
            check_id: "AUD-03_UNREACHABLE_EDGE_OR_DISCHARGE",
            severity: "warning",
            code: "IGNORED_CTD_TARGETS_ON_MODALITY",
            atom_id: atom.id,
            pack_id: packId,
            message: `Atom '${atom.id}' (${atom.modality}) declares ctd_on_violation_of which is ignored on non-CTD/non-SANCTION atoms.`,
          })
        ) {
          break;
        }
      }
    }

    // 4. discharge_matchers wiring, overbroad wildcard & predicate satisfiability
    for (const dm of dischargeMatchers) {
      if (truncated) break;
      for (const did of dm.discharges_atom_ids ?? []) {
        const target = atomsById.get(did);
        const isProvision = provisionProviders.has(did);
        if ((!target || !DUTY_DISCHARGE_MODALITIES.has(target.modality)) && !isProvision) {
          if (
            !pushFinding({
              check_id: "AUD-03_UNREACHABLE_EDGE_OR_DISCHARGE",
              severity: "error",
              code: "DANGLING_DISCHARGE_TARGET",
              related_atom_id: did,
              message: `Discharge matcher '${dm.matcher_id}' references '${did}' which is neither a duty atom nor a declared provision.`,
            })
          ) {
            break;
          }
        }
      }
      if (truncated) break;

      const dmHasPreds = Array.isArray(dm.arg_predicates) && dm.arg_predicates.length > 0;
      const dmHasPatterns =
        Array.isArray(dm.arg_patterns)
          ? dm.arg_patterns.length > 0
          : dm.arg_patterns !== undefined &&
            typeof dm.arg_patterns === "object" &&
            Object.keys(dm.arg_patterns).length > 0;
      if (dm.tool_name === "*" && !dmHasPreds && !dmHasPatterns) {
        if (
          !pushFinding({
            check_id: "AUD-03_UNREACHABLE_EDGE_OR_DISCHARGE",
            severity: "warning",
            code: "OVERBROAD_DISCHARGE_MATCHER",
            message: `Discharge matcher '${dm.matcher_id}' uses wildcard tool_name '*' without arg_predicates or arg_patterns.`,
          })
        ) {
          break;
        }
      }
      if (dmHasPreds) {
        const synth = synthesizeContextForPredicates(dm.arg_predicates);
        if (!synth.ok) {
          const provenUnsat = synth.algebraically_disjoint === true || synth.invalid_predicate === true;
          if (
            !pushFinding({
              check_id: "AUD-03_UNREACHABLE_EDGE_OR_DISCHARGE",
              severity: provenUnsat ? "error" : "warning",
              code: provenUnsat
                ? "UNSATISFIABLE_DISCHARGE_PREDICATES"
                : "UNVERIFIED_DISCHARGE_PREDICATES",
              message: provenUnsat
                ? `Discharge matcher '${dm.matcher_id}' has unsatisfiable or invalid arg_predicates and can never discharge duties.`
                : `Discharge matcher '${dm.matcher_id}' arg_predicates could not be witnessed by the bounded solver (not proven algebraically unsatisfiable).`,
            })
          ) {
            break;
          }
        }
      }
    }
  }

  // === AUD-04: Deterministic Guard & Probe Configuration Integrity ===
  if (checkSet.has("AUD-04_DETERMINISTIC_GUARD_AND_PROBE_GAP") && !truncated) {
    const deterministicallyInjectedFacts = new Set<string>();
    for (const rule of toolMappings) {
      if (!rule.inject_facts || typeof rule.inject_facts !== "object") continue;
      for (const [k, v] of Object.entries(rule.inject_facts)) {
        if (typeof v === "boolean") {
          deterministicallyInjectedFacts.add(k);
        } else if (v && typeof v === "object" && v.source === "deterministic") {
          deterministicallyInjectedFacts.add(k);
        }
      }
    }

    for (const atom of sortedAtoms) {
      if (truncated) break;
      const packId = atomPackMap[atom.id];
      const effectiveDet = atom.require_deterministic_facts === true || atom.sealed === true;
      const reqFacts = Array.isArray(atom.required_facts) ? atom.required_facts : [];

      // (a) Sensitive or force_ask rule accepting advisory facts
      if (
        (atom.sensitivity_tier === "T2_personal" ||
          atom.sensitivity_tier === "T3_restricted" ||
          atom.verdict_override === "force_ask") &&
        reqFacts.length > 0 &&
        !effectiveDet
      ) {
        if (
          !pushFinding({
            check_id: "AUD-04_DETERMINISTIC_GUARD_AND_PROBE_GAP",
            severity: "warning",
            code: "ADVISORY_FACT_ACCEPTED_ON_SENSITIVE_RULE",
            atom_id: atom.id,
            pack_id: packId,
            message: `Sensitive/force_ask atom '${atom.id}' requires fact(s) without require_deterministic_facts: true (advisory probe answers are accepted).`,
          })
        ) {
          break;
        }
      }

      // (b) Explicit probabilistic probe configured on deterministic-only guard (no Catch-22 on default noul or valid locate)
      const isLocateAtom =
        atom.probe_primitive === "locate" ||
        (atom.probe_primitive === undefined && atom.source_span !== undefined);
      const hasExplicitProbabilisticProbe =
        !isLocateAtom &&
        (atom.probe_primitive === "noul" ||
          atom.probe_primitive === "choice" ||
          atom.probe_primitive === "score" ||
          (Array.isArray(atom.probe_choices) && atom.probe_choices.length > 0) ||
          atom.probe_rubric !== undefined ||
          atom.probe_thresholds !== undefined);

      if (
        effectiveDet &&
        reqFacts.length > 0 &&
        hasExplicitProbabilisticProbe &&
        reqFacts.some((fk) => !deterministicallyInjectedFacts.has(fk))
      ) {
        if (
          !pushFinding({
            check_id: "AUD-04_DETERMINISTIC_GUARD_AND_PROBE_GAP",
            severity: "warning",
            code: "DETERMINISTIC_GUARD_CONFLICTS_WITH_EXPLICIT_PROBE",
            atom_id: atom.id,
            pack_id: packId,
            message: `Atom '${atom.id}' enforces deterministic facts but explicitly configures a probabilistic probe that ingests as 'advisory'.`,
          })
        ) {
          break;
        }
      }

      // (c) Locate without expected_quote (both strict_verbatim and operational_rule) & invalid probe configs
      if (isLocateAtom && (typeof atom.verbatim_quote !== "string" || atom.verbatim_quote.trim().length === 0)) {
        if (
          !pushFinding({
            check_id: "AUD-04_DETERMINISTIC_GUARD_AND_PROBE_GAP",
            severity: "error",
            code: "LOCATE_WITHOUT_EXPECTED_QUOTE",
            atom_id: atom.id,
            pack_id: packId,
            message: `Locate atom '${atom.id}' is missing verbatim_quote (expected_quote would be undefined, permitting arbitrary spans to verify as deterministic).`,
          })
        ) {
          break;
        }
      }

      if (atom.source_span !== undefined) {
        const { start, end } = atom.source_span;
        if (
          typeof start !== "number" ||
          typeof end !== "number" ||
          !Number.isInteger(start) ||
          !Number.isInteger(end) ||
          start < 0 ||
          start >= end
        ) {
          if (
            !pushFinding({
              check_id: "AUD-04_DETERMINISTIC_GUARD_AND_PROBE_GAP",
              severity: "error",
              code: "INVALID_SOURCE_SPAN",
              atom_id: atom.id,
              pack_id: packId,
              message: `Atom '${atom.id}' declares invalid source_span offsets (requires integer 0 <= start < end).`,
            })
          ) {
            break;
          }
        }
      }

      if (atom.probe_thresholds !== undefined) {
        const low = atom.probe_thresholds.low ?? 0.2;
        const high = atom.probe_thresholds.high ?? 0.8;
        if (!isValidProbeThresholdPair(low, high)) {
          if (
            !pushFinding({
              check_id: "AUD-04_DETERMINISTIC_GUARD_AND_PROBE_GAP",
              severity: "error",
              code: "INVALID_PROBE_THRESHOLDS",
              atom_id: atom.id,
              pack_id: packId,
              message: `Atom '${atom.id}' declares invalid probe_thresholds (requires finite 0 <= low < high <= 1).`,
            })
          ) {
            break;
          }
        }
      }

      if (atom.probe_rubric !== undefined) {
        const r = atom.probe_rubric;
        if (
          typeof r.min !== "number" ||
          !Number.isFinite(r.min) ||
          typeof r.max !== "number" ||
          !Number.isFinite(r.max) ||
          r.min >= r.max ||
          typeof r.pass_threshold !== "number" ||
          !Number.isFinite(r.pass_threshold) ||
          r.pass_threshold < r.min ||
          r.pass_threshold > r.max
        ) {
          if (
            !pushFinding({
              check_id: "AUD-04_DETERMINISTIC_GUARD_AND_PROBE_GAP",
              severity: "error",
              code: "INVALID_SCORE_RUBRIC",
              atom_id: atom.id,
              pack_id: packId,
              message: `Atom '${atom.id}' declares invalid probe_rubric (requires finite min < max and min <= pass_threshold <= max).`,
            })
          ) {
            break;
          }
        }
      }

      if (
        Array.isArray(atom.probe_positive_choices) &&
        Array.isArray(atom.probe_choices) &&
        atom.probe_choices.length > 0 &&
        atom.probe_positive_choices.some((c) => !atom.probe_choices!.includes(c))
      ) {
        if (
          !pushFinding({
            check_id: "AUD-04_DETERMINISTIC_GUARD_AND_PROBE_GAP",
            severity: "error",
            code: "INVALID_POSITIVE_CHOICES",
            atom_id: atom.id,
            pack_id: packId,
            message: `Atom '${atom.id}' declares probe_positive_choices containing choice(s) not listed in probe_choices.`,
          })
        ) {
          break;
        }
      }
    }
  }

  // === AUD-05: Tool-Mapping Coverage & Worst-Case Fan-Out Collisions ===
  if (checkSet.has("AUD-05_TOOL_MAPPING_COVERAGE") && !truncated) {
    const hasDeclaredClasses = Object.keys(classes).length > 0;
    const verdictAtoms = sortedAtoms.filter(
      (a) =>
        VERDICT_PRODUCING_MODALITIES.has(a.modality) &&
        (normalizeAxis(a.target_action_class) !== undefined ||
          normalizeAxis(a.target_resource_class) !== undefined),
    );

    for (let i = 0; i < toolMappings.length; i++) {
      if (truncated) break;
      const rule = toolMappings[i]!;
      const ruleLabel = rule.rule_id ?? `${rule.tool_name}#${i}`;

      if (hasDeclaredClasses) {
        if (!Object.hasOwn(classes, rule.action_class)) {
          if (
            !pushFinding({
              check_id: "AUD-05_TOOL_MAPPING_COVERAGE",
              severity: "warning",
              code: "UNDECLARED_TOOL_MAPPING_CLASS",
              witness: { action: rule.action_class },
              message: `Tool mapping '${ruleLabel}' references undeclared action_class '${rule.action_class}'.`,
            })
          ) {
            break;
          }
        }
        if (!Object.hasOwn(classes, rule.default_resource_class)) {
          if (
            !pushFinding({
              check_id: "AUD-05_TOOL_MAPPING_COVERAGE",
              severity: "warning",
              code: "UNDECLARED_TOOL_MAPPING_CLASS",
              witness: { resource: rule.default_resource_class },
              message: `Tool mapping '${ruleLabel}' references undeclared default_resource_class '${rule.default_resource_class}'.`,
            })
          ) {
            break;
          }
        }
      }

      const actSupers = classIdx.superSets.get(rule.action_class) ?? new Set([rule.action_class]);
      const resSupers =
        classIdx.superSets.get(rule.default_resource_class) ?? new Set([rule.default_resource_class]);
      const hasDynamicResArg = Boolean(rule.resource_class_from_arg || rule.resource_class_arg);

      const hasVerdictMatch = verdictAtoms.some((atom) => {
        const atomAct = normalizeAxis(atom.target_action_class);
        const atomRes = normalizeAxis(atom.target_resource_class);
        const actOk = !atomAct || actSupers.has(atomAct);
        if (!actOk) return false;
        if (!atomRes) return true;
        if (resSupers.has(atomRes)) return true;
        if (hasDynamicResArg) {
          // Dynamic arg may specialize default_resource_class to a subclass covered by atom
          return intersectClassAxis(rule.default_resource_class, atomRes, classIdx).intersects;
        }
        return false;
      });

      if (!hasVerdictMatch) {
        if (
          !pushFinding({
            check_id: "AUD-05_TOOL_MAPPING_COVERAGE",
            severity: "warning",
            code: "TOOL_MAPPING_NO_VERDICT_RULE_DEFAULT_DENY",
            witness: { action: rule.action_class, resource: rule.default_resource_class },
            message: `Tool mapping '${ruleLabel}' (${rule.tool_name}) matches zero PERMITTED/EXCEPTION/PROHIBITED atoms and will fail closed to default_deny.`,
          })
        ) {
          break;
        }
      }

      if (Array.isArray(rule.arg_predicates) && rule.arg_predicates.length > 0) {
        const synth = synthesizeContextForPredicates(rule.arg_predicates);
        if (!synth.ok) {
          const provenUnsat = synth.algebraically_disjoint === true || synth.invalid_predicate === true;
          if (
            !pushFinding({
              check_id: "AUD-05_TOOL_MAPPING_COVERAGE",
              severity: provenUnsat ? "error" : "warning",
              code: provenUnsat
                ? "UNSATISFIABLE_TOOL_MAPPING_PREDICATES"
                : "UNVERIFIED_TOOL_MAPPING_PREDICATES",
              message: provenUnsat
                ? `Tool mapping '${ruleLabel}' (${rule.tool_name}) has unsatisfiable or invalid arg_predicates and can never match.`
                : `Tool mapping '${ruleLabel}' (${rule.tool_name}) arg_predicates could not be witnessed by the bounded solver (not proven algebraically unsatisfiable).`,
            })
          ) {
            break;
          }
        }
      }

      for (const k of Object.keys(rule.context_extract ?? {})) {
        const topSeg = k.split(".")[0] ?? k;
        if (TRUST_SENSITIVE_CONTEXT_KEYS.has(topSeg) || TRUST_SENSITIVE_CONTEXT_KEYS.has(k)) {
          if (
            !pushFinding({
              check_id: "AUD-05_TOOL_MAPPING_COVERAGE",
              severity: "warning",
              code: "TRUST_SENSITIVE_TOOL_EXTRACT",
              witness: { field: k },
              message: `Tool mapping '${ruleLabel}' context_extract targets trust-sensitive key '${k}' which is stripped when allowArgsTrustFields is false.`,
            })
          ) {
            break;
          }
        }
      }
      if (truncated) break;

      // evaluateToolCall ignores ALL world_facts_extract mappings when allowArgsTrustFields is false.
      for (const fk of Object.keys(rule.world_facts_extract ?? {})) {
        if (
          !pushFinding({
            check_id: "AUD-05_TOOL_MAPPING_COVERAGE",
            severity: "warning",
            code: "TRUST_SENSITIVE_TOOL_EXTRACT",
            witness: { field: fk },
            message: `Tool mapping '${ruleLabel}' world_facts_extract targets fact '${fk}' which is stripped when allowArgsTrustFields is false.`,
          })
        ) {
          break;
        }
      }
    }

    // Pairwise unguarded-vs-guarded worst-case fan-out co-fire detection
    if (!truncated) {
      outerToolPairs: for (let i = 0; i < toolMappings.length; i++) {
        const r1 = toolMappings[i]!;
        const g1 = hasArgGuards(r1);
        for (let j = i + 1; j < toolMappings.length; j++) {
          if (!consumePairBudget()) break outerToolPairs;
          const r2 = toolMappings[j]!;
          const g2 = hasArgGuards(r2);
          if (g1 === g2) continue;
          if (!toolSurfacesOverlapByIndex(i, j)) continue;
          const unguarded = g1 ? r2 : r1;
          const guarded = g1 ? r1 : r2;
          const unguardedId = unguarded.rule_id ?? unguarded.tool_name;
          const guardedId = guarded.rule_id ?? guarded.tool_name;
          if (
            !pushFinding({
              check_id: "AUD-05_TOOL_MAPPING_COVERAGE",
              severity: "warning",
              code: "UNGUARDED_TOOL_MAPPING_COFIRE",
              message: `Unguarded tool mapping '${unguardedId}' co-fires alongside guarded mapping '${guardedId}' under worst-case multi-rule fan-out aggregation.`,
            })
          ) {
            break outerToolPairs;
          }
        }
      }
    }
  }

  // === AUD-06: Enforcement Hygiene (Wildcard Multi-Pack CTD, Available-Tools Matchers, Guardless Rules) ===
  if (checkSet.has("AUD-06_ENFORCEMENT_HYGIENE") && !truncated) {
    const isMultiPack = Array.isArray(stack.packs) && stack.packs.length > 1;
    const dischargeMatchers = Array.isArray(stack.discharge_matchers) ? stack.discharge_matchers : [];

    // 1. Wildcard multi-pack CTD detection
    for (const atom of sortedAtoms) {
      if (truncated) break;
      if (atom.modality !== "CONTRARY_TO_DUTY" && atom.modality !== "SANCTION") continue;
      const triggers = Array.isArray(atom.ctd_on_violation_of) ? atom.ctd_on_violation_of : [];
      if (triggers.includes("*")) {
        const packId = atomPackMap[atom.id];
        if (
          !pushFinding({
            check_id: "AUD-06_ENFORCEMENT_HYGIENE",
            severity: isMultiPack ? "error" : "warning",
            code: isMultiPack ? "WILDCARD_MULTIPACK_CTD" : "WILDCARD_CTD_TARGET",
            atom_id: atom.id,
            pack_id: packId,
            message: isMultiPack
              ? `Atom '${atom.id}' uses wildcard '*' in ctd_on_violation_of across a multi-pack stack (${stack.packs.length} packs); enumerate explicit violation atom IDs.`
              : `Atom '${atom.id}' uses wildcard '*' in ctd_on_violation_of; prefer enumerating explicit violation atom IDs to prevent unintended multi-pack cross-activation.`,
          })
        ) {
          break;
        }
      }
    }

    // 2. Missing --available-tools discharge matcher check
    if (!truncated && Array.isArray(opts?.available_tools)) {
      const canonicalAvailable = opts.available_tools
        .filter((t): t is string => typeof t === "string" && t.trim().length > 0)
        .map((t) => t.trim().toLowerCase());

      const globMatch = (pattern: string, target: string): boolean => {
        const p = pattern.trim().toLowerCase();
        const t = target.trim().toLowerCase();
        if (p === "*" || p === t) return true;
        if (!p.includes("*")) return false;
        let pi = 0;
        let ti = 0;
        let star = -1;
        let match = 0;
        while (ti < t.length) {
          if (pi < p.length && p[pi] === "*") {
            while (pi < p.length && p[pi] === "*") pi++;
            star = pi - 1;
            match = ti;
          } else if (pi < p.length && p[pi] === t[ti]) {
            pi++;
            ti++;
          } else if (star !== -1) {
            pi = star + 1;
            match++;
            ti = match;
          } else {
            return false;
          }
        }
        while (pi < p.length && p[pi] === "*") pi++;
        return pi === p.length;
      };

      for (const matcher of dischargeMatchers) {
        if (truncated) break;
        const matchedTool = canonicalAvailable.some((avail) => {
          if (globMatch(matcher.tool_name, avail)) return true;
          // Also allow leaf name match if available tool uses MCP prefix (server:tool / mcp__srv__tool)
          const leaf = avail.replace(/^mcp__[^_]+__/i, "").split(/[:/]/).pop() ?? avail;
          return globMatch(matcher.tool_name, leaf);
        });
        if (!matchedTool) {
          if (
            !pushFinding({
              check_id: "AUD-06_ENFORCEMENT_HYGIENE",
              severity: "error",
              code: "MISSING_AVAILABLE_TOOL_DISCHARGE_MATCHER",
              atom_id: matcher.discharges_atom_ids?.[0],
              message: `Discharge matcher '${matcher.matcher_id}' references tool '${matcher.tool_name}', which is not present in --available-tools (${canonicalAvailable.join(", ") || "none"}); armed CTD/obligations could deadlock Stop.`,
            })
          ) {
            break;
          }
        }
      }
    }

    // 3. Guardless rules/obligations lacking both required_facts and context_predicates
    if (!truncated) {
      for (const atom of sortedAtoms) {
        if (truncated) break;
        if (atom.modality === "CONTRARY_TO_DUTY" || atom.modality === "SANCTION") continue;

        const hasFacts = Array.isArray(atom.required_facts) && atom.required_facts.length > 0;
        const hasPreds = Array.isArray(atom.context_predicates) && atom.context_predicates.length > 0;
        if (hasFacts || hasPreds) continue;

        const packId = atomPackMap[atom.id];
        const hasJustifiedUnconditional =
          atom.unconditional === true &&
          typeof atom.unconditional_justification === "string" &&
          atom.unconditional_justification.trim().length > 0;

        if (hasJustifiedUnconditional) {
          if (
            !pushFinding({
              check_id: "AUD-06_ENFORCEMENT_HYGIENE",
              severity: "warning",
              code: "UNCONDITIONAL_RULE_JUSTIFIED",
              atom_id: atom.id,
              pack_id: packId,
              message: `Atom '${atom.id}' (${atom.modality}) has no required_facts or context_predicates; explicitly allowed via unconditional: true ("${atom.unconditional_justification!.trim()}").`,
            })
          ) {
            break;
          }
        } else {
          if (
            !pushFinding({
              check_id: "AUD-06_ENFORCEMENT_HYGIENE",
              severity: "error",
              code: "GUARDLESS_RULE_WITHOUT_JUSTIFICATION",
              atom_id: atom.id,
              pack_id: packId,
              message: `Atom '${atom.id}' (${atom.modality}) lacks both required_facts and context_predicates; add executable guards or declare unconditional: true with non-empty unconditional_justification.`,
            })
          ) {
            break;
          }
        }
      }
    }
  }

  return {
    schema_version: "1.1.0",
    kb_hash: kbHash,
    passed: errors.length === 0,
    truncated,
    checks_run: checksRun,
    atom_count: sortedAtoms.length,
    errors,
    warnings,
  };
}
