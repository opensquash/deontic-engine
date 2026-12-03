import type {
  AtomCatalog,
  DeonticAtom,
  DomainOntology,
  OntologyClassDef,
} from "./types.js";

export type { RegexSafetyOptions, RegexSafetyResult } from "./regex-safety.js";
export { compileSafeRegex, isRegexSafe } from "./regex-safety.js";

function extractClassesRecord(
  ontologyOrClasses: DomainOntology | Record<string, OntologyClassDef>,
): Record<string, OntologyClassDef> {
  if (
    ontologyOrClasses &&
    typeof ontologyOrClasses === "object" &&
    "classes" in ontologyOrClasses &&
    ontologyOrClasses.classes &&
    typeof ontologyOrClasses.classes === "object"
  ) {
    return ontologyOrClasses.classes as Record<string, OntologyClassDef>;
  }
  return (ontologyOrClasses as Record<string, OntologyClassDef>) ?? {};
}

/**
 * Transitive RDFS subClassOf closure using O(V + E) BFS.
 * Always terminates even on cyclic graphs.
 */
export function computeSuperClasses(
  classId: string,
  ontologyOrClasses: DomainOntology | Record<string, OntologyClassDef>,
): Set<string> {
  if (typeof classId !== "string" || classId.length === 0) {
    return new Set<string>();
  }
  const classes = extractClassesRecord(ontologyOrClasses);
  const result = new Set<string>([classId]);
  const queue: string[] = [classId];
  let head = 0;

  while (head < queue.length) {
    const cur = queue[head++]!;
    const def = Object.hasOwn(classes, cur) ? classes[cur] : undefined;
    const parents = Array.isArray(def?.subClassOf) ? def.subClassOf : [];
    for (const parent of parents) {
      if (typeof parent === "string" && parent.length > 0 && !result.has(parent)) {
        result.add(parent);
        queue.push(parent);
      }
    }
  }
  return result;
}

/**
 * Deterministic 3-color DFS cycle detection over directed adjacency graph.
 * Detects self-loops and multi-node cycles; ignores diamond DAGs and dangling edges.
 */
export function findGraphCycles(
  adjacency: Map<string, string[]> | Record<string, string[]>,
): string[][] {
  const adj = new Map<string, string[]>();
  if (adjacency instanceof Map) {
    for (const [k, v] of adjacency.entries()) {
      adj.set(k, Array.isArray(v) ? v : []);
    }
  } else if (adjacency && typeof adjacency === "object") {
    for (const k of Object.keys(adjacency)) {
      const v = adjacency[k];
      adj.set(k, Array.isArray(v) ? v : []);
    }
  }

  const WHITE = 0;
  const GRAY = 1;
  const BLACK = 2;
  const color = new Map<string, number>();
  const stack: string[] = [];
  const cycles: string[][] = [];

  const dfs = (node: string): void => {
    color.set(node, GRAY);
    stack.push(node);
    const neighbors = adj.get(node) ?? [];
    for (const next of neighbors) {
      const c = color.get(next) ?? WHITE;
      if (c === GRAY) {
        const idx = stack.indexOf(next);
        if (idx >= 0) {
          cycles.push([...stack.slice(idx), next]);
        }
      } else if (c === WHITE) {
        dfs(next);
      }
    }
    stack.pop();
    color.set(node, BLACK);
  };

  const sortedNodes = [...adj.keys()].sort();
  for (const node of sortedNodes) {
    if ((color.get(node) ?? WHITE) === WHITE) {
      dfs(node);
    }
  }
  return cycles;
}

export function detectOntologyCycles(
  ontologyOrClasses: DomainOntology | Record<string, OntologyClassDef>,
): string[][] {
  const classes = extractClassesRecord(ontologyOrClasses);
  const adj = new Map<string, string[]>();
  for (const cls of Object.keys(classes)) {
    const def = classes[cls];
    adj.set(cls, Array.isArray(def?.subClassOf) ? def.subClassOf : []);
  }
  return findGraphCycles(adj);
}

export function detectPriorityCycles(
  atomsOrCatalog: DeonticAtom[] | AtomCatalog,
): string[][] {
  const atoms = Array.isArray(atomsOrCatalog)
    ? atomsOrCatalog
    : Array.isArray(atomsOrCatalog?.atoms)
      ? atomsOrCatalog.atoms
      : [];
  const adj = new Map<string, string[]>();
  for (const atom of atoms) {
    adj.set(atom.id, Array.isArray(atom.priority_over) ? atom.priority_over : []);
  }
  return findGraphCycles(adj);
}

export function hasPriorityOver(
  higherId: string,
  lowerId: string,
  priorityMap: Map<string, string[]>,
): boolean {
  if (higherId === lowerId) return false;
  const visited = new Set<string>();
  const queue: string[] = [...(priorityMap.get(higherId) ?? [])];
  let head = 0;

  while (head < queue.length) {
    const cur = queue[head++]!;
    if (cur === lowerId) return true;
    if (visited.has(cur)) continue;
    visited.add(cur);
    for (const next of priorityMap.get(cur) ?? []) {
      if (!visited.has(next)) {
        queue.push(next);
      }
    }
  }
  return false;
}

export function collectTransitivePriorityTargets(
  startId: string,
  priorityMap: Map<string, string[]>,
): Set<string> {
  const reachable = new Set<string>();
  const queue: string[] = [...(priorityMap.get(startId) ?? [])];
  let head = 0;

  while (head < queue.length) {
    const cur = queue[head++]!;
    if (reachable.has(cur)) continue;
    reachable.add(cur);
    for (const next of priorityMap.get(cur) ?? []) {
      if (!reachable.has(next)) {
        queue.push(next);
      }
    }
  }
  return reachable;
}

