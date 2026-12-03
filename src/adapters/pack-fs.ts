/**
 * Node 22+ / Bun / Deno confined filesystem pack loader & scaffolder.
 * Supports both JSON pack directories (pack.json + ontology.json + atoms.json)
 * and single-file StrictYAML policy packs (policy.yaml / *.yaml / *.yml).
 */

import {
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  realpathSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { basename, dirname, extname, isAbsolute, relative, resolve, sep } from "node:path";
import {
  composePacks,
  FORBIDDEN_PATH_SEGMENTS,
  type AtomCatalog,
  type ComposedKnowledgeBase,
  type DeclarativeValidatorRule,
  type DomainOntology,
  type InitPackOptions,
  type InitPackResult,
  type LoadedPack,
  type PackLoadOptions,
  type PackManifest,
  type ProvenanceMode,
  type ScanLexicon,
  type SchemaValidationError,
  type ToolMappingRule,
  type VersionStatus,
} from "../core/index.js";
import {
  compileYamlPack,
  scaffoldPackFiles,
  StrictYamlError,
  validateAgainstSchema,
} from "../core/pack.js";

export const DEFAULT_MAX_FILE_BYTES = 10 * 1024 * 1024; // 10 MiB

export type PackLoadErrorCode =
  | "CONFINEMENT_ESCAPE"
  | "FILE_TOO_LARGE"
  | "PACK_NOT_FOUND"
  | "INVALID_JSON"
  | "INVALID_YAML"
  | "SCHEMA_VALIDATION_FAILED";

export class PackLoadError extends Error {
  readonly code: PackLoadErrorCode;
  readonly details?: SchemaValidationError[];

  constructor(code: PackLoadErrorCode, message: string, details?: SchemaValidationError[]) {
    super(message);
    this.name = "PackLoadError";
    this.code = code;
    this.details = details;
  }
}

export interface PackListEntry {
  pack_id: string;
  version: string;
  title: string;
  description: string;
  provenance_mode: ProvenanceMode;
  version_status: VersionStatus;
  relative_path: string;
  atom_count: number;
  format: "json" | "yaml";
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function assertNoForbiddenKeys(value: unknown, path = "$"): void {
  if (value === null || typeof value !== "object") return;
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      assertNoForbiddenKeys(value[i], `${path}[${i}]`);
    }
    return;
  }
  const obj = value as Record<string, unknown>;
  for (const key of Object.getOwnPropertyNames(obj)) {
    if (FORBIDDEN_PATH_SEGMENTS.has(key)) {
      throw new PackLoadError(
        "SCHEMA_VALIDATION_FAILED",
        `Forbidden prototype key '${key}' at ${path}.${key}.`,
        [{ path: `${path}.${key}`, message: `Forbidden key '${key}'`, keyword: "forbiddenKey" }],
      );
    }
    assertNoForbiddenKeys(obj[key], `${path}.${key}`);
  }
}

export function assertSafeRelativeRef(rawRef: unknown, fieldLabel: string): string {
  if (typeof rawRef !== "string" || rawRef.trim().length === 0) {
    throw new PackLoadError(
      "CONFINEMENT_ESCAPE",
      `Path for '${fieldLabel}' must be a non-empty relative path.`,
    );
  }
  if (rawRef.includes("\0")) {
    throw new PackLoadError("CONFINEMENT_ESCAPE", `Null byte forbidden in path for '${fieldLabel}'.`);
  }
  if (rawRef === "~" || rawRef.startsWith("~/") || rawRef.startsWith("~\\")) {
    throw new PackLoadError(
      "CONFINEMENT_ESCAPE",
      `Tilde (~/) escape forbidden for '${fieldLabel}': '${rawRef}'.`,
    );
  }
  if (
    isAbsolute(rawRef) ||
    rawRef.startsWith("/") ||
    rawRef.startsWith("\\") ||
    /^[A-Za-z]:/.test(rawRef)
  ) {
    throw new PackLoadError(
      "CONFINEMENT_ESCAPE",
      `Absolute path forbidden for '${fieldLabel}': '${rawRef}'.`,
    );
  }
  if (rawRef.split(/[\\/]/).includes("..")) {
    throw new PackLoadError(
      "CONFINEMENT_ESCAPE",
      `Parent traversal ('..') forbidden for '${fieldLabel}': '${rawRef}'.`,
    );
  }
  return rawRef;
}

function isPathContained(realRoot: string, realTarget: string): boolean {
  const rel = relative(realRoot, realTarget);
  if (rel === "" || rel === ".") return true;
  if (rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel)) return false;
  return true;
}

export function assertContainedRealPath(
  realRoot: string,
  candidatePath: string,
  label: string,
): string {
  let realTarget: string;
  try {
    realTarget = realpathSync(candidatePath);
  } catch {
    throw new PackLoadError("PACK_NOT_FOUND", `Path not found for '${label}': '${candidatePath}'.`);
  }
  if (!isPathContained(realRoot, realTarget)) {
    throw new PackLoadError(
      "CONFINEMENT_ESCAPE",
      `Path '${label}' escapes confinement root via symlink or traversal.`,
    );
  }
  return realTarget;
}

function readConfinedUtf8(
  targetPath: string,
  realPackDir: string,
  realConfinementRoot: string | undefined,
  maxFileBytes: number,
  label: string,
): { text: string; realPath: string } {
  if (!existsSync(targetPath)) {
    try {
      const lst = lstatSync(targetPath);
      if (lst.isSymbolicLink()) {
        throw new PackLoadError(
          "CONFINEMENT_ESCAPE",
          `Dangling or unresolvable symlink for '${label}': '${targetPath}'.`,
        );
      }
    } catch (err) {
      if (err instanceof PackLoadError) throw err;
    }
    throw new PackLoadError("PACK_NOT_FOUND", `Missing file for '${label}': '${targetPath}'.`);
  }

  const realPath = assertContainedRealPath(realPackDir, targetPath, label);
  if (realConfinementRoot) {
    assertContainedRealPath(realConfinementRoot, realPath, label);
  }

  const st = statSync(realPath);
  if (!st.isFile()) {
    throw new PackLoadError("PACK_NOT_FOUND", `Path for '${label}' is not a regular file: '${targetPath}'.`);
  }
  if (st.size > maxFileBytes) {
    throw new PackLoadError(
      "FILE_TOO_LARGE",
      `File '${label}' (${st.size} bytes) exceeds maximum limit of ${maxFileBytes} bytes.`,
    );
  }
  return { text: readFileSync(realPath, "utf8"), realPath };
}

function readConfinedJson(
  targetPath: string,
  realPackDir: string,
  realConfinementRoot: string | undefined,
  maxFileBytes: number,
  label: string,
): unknown {
  const { text } = readConfinedUtf8(targetPath, realPackDir, realConfinementRoot, maxFileBytes, label);
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (err) {
    throw new PackLoadError(
      "INVALID_JSON",
      `Invalid JSON in '${label}': ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  assertNoForbiddenKeys(parsed);
  return parsed;
}

export function loadPackFromPath(packPath: string, opts?: PackLoadOptions): LoadedPack {
  const maxFileBytes = opts?.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;
  let realConfinementRoot: string | undefined;
  let resolvedInput: string;

  if (opts?.confinementRoot) {
    if (!existsSync(opts.confinementRoot) || !statSync(opts.confinementRoot).isDirectory()) {
      throw new PackLoadError(
        "PACK_NOT_FOUND",
        `Confinement root does not exist or is not a directory: '${opts.confinementRoot}'.`,
      );
    }
    realConfinementRoot = realpathSync(opts.confinementRoot);
    if (isAbsolute(packPath)) {
      resolvedInput = resolve(packPath);
    } else {
      assertSafeRelativeRef(packPath, "packPath");
      resolvedInput = resolve(realConfinementRoot, packPath);
    }
    assertContainedRealPath(realConfinementRoot, resolvedInput, "packPath");
  } else {
    resolvedInput = resolve(packPath);
  }

  if (!existsSync(resolvedInput)) {
    throw new PackLoadError("PACK_NOT_FOUND", `Pack path not found: '${packPath}'.`);
  }

  const realInput = realpathSync(resolvedInput);
  if (realConfinementRoot) {
    assertContainedRealPath(realConfinementRoot, realInput, "packPath");
  }

  const st = statSync(realInput);
  // Single-file YAML pack (.yaml / .yml)
  if (st.isFile() && (extname(realInput).toLowerCase() === ".yaml" || extname(realInput).toLowerCase() === ".yml")) {
    if (st.size > maxFileBytes) {
      throw new PackLoadError("FILE_TOO_LARGE", `YAML file exceeds ${maxFileBytes} bytes.`);
    }
    const yamlText = readFileSync(realInput, "utf8");
    try {
      const pack = compileYamlPack(yamlText);
      return {
        ...pack,
        pack_dir: dirname(realInput),
        manifest_path: realInput,
      };
    } catch (err) {
      if (err instanceof StrictYamlError) {
        throw new PackLoadError("INVALID_YAML", `${err.code}: ${err.message}`);
      }
      throw err;
    }
  }

  // Directory containing policy.yaml (without pack.json)
  if (st.isDirectory()) {
    const packJsonPath = resolve(realInput, "pack.json");
    const policyYamlPath = resolve(realInput, "policy.yaml");
    if (!existsSync(packJsonPath) && existsSync(policyYamlPath)) {
      return loadPackFromPath(policyYamlPath, opts);
    }
  }

  // Standard JSON pack directory or pack.json file
  const realPackDir = st.isDirectory() ? realInput : realpathSync(dirname(realInput));
  const manifestPath = st.isDirectory() ? resolve(realPackDir, "pack.json") : realInput;
  if (realConfinementRoot) {
    assertContainedRealPath(realConfinementRoot, realPackDir, "pack_dir");
  }

  const rawManifest = readConfinedJson(
    manifestPath,
    realPackDir,
    realConfinementRoot,
    maxFileBytes,
    "pack.json",
  );
  const manifestCheck = validateAgainstSchema("pack", rawManifest);
  if (!manifestCheck.valid) {
    throw new PackLoadError(
      "SCHEMA_VALIDATION_FAILED",
      `pack.json failed schema validation: ${manifestCheck.errors.map((e) => `${e.path}: ${e.message}`).join("; ")}`,
      manifestCheck.errors,
    );
  }
  const manifest = rawManifest as PackManifest;

  const ontRel = assertSafeRelativeRef(manifest.ontology, "manifest.ontology");
  const rawOntology = readConfinedJson(
    resolve(realPackDir, ontRel),
    realPackDir,
    realConfinementRoot,
    maxFileBytes,
    ontRel,
  );
  const ontCheck = validateAgainstSchema("ontology", rawOntology);
  if (!ontCheck.valid) {
    throw new PackLoadError(
      "SCHEMA_VALIDATION_FAILED",
      `Ontology '${ontRel}' failed schema validation: ${ontCheck.errors.map((e) => `${e.path}: ${e.message}`).join("; ")}`,
      ontCheck.errors,
    );
  }
  const ontology = rawOntology as DomainOntology;

  const atomRefs = Array.isArray(manifest.atoms) ? manifest.atoms : [manifest.atoms];
  const catalogs: AtomCatalog[] = [];
  for (const rawRef of atomRefs) {
    const atomRel = assertSafeRelativeRef(rawRef, "manifest.atoms");
    const rawCat = readConfinedJson(
      resolve(realPackDir, atomRel),
      realPackDir,
      realConfinementRoot,
      maxFileBytes,
      atomRel,
    );
    const catCheck = validateAgainstSchema("atoms", rawCat);
    if (!catCheck.valid) {
      throw new PackLoadError(
        "SCHEMA_VALIDATION_FAILED",
        `Atoms catalog '${atomRel}' failed schema validation: ${catCheck.errors.map((e) => `${e.path}: ${e.message}`).join("; ")}`,
        catCheck.errors,
      );
    }
    catalogs.push(rawCat as AtomCatalog);
  }

  let validators: DeclarativeValidatorRule[] | undefined;
  if (typeof manifest.validators === "string") {
    const valRel = assertSafeRelativeRef(manifest.validators, "manifest.validators");
    const rawVal = readConfinedJson(
      resolve(realPackDir, valRel),
      realPackDir,
      realConfinementRoot,
      maxFileBytes,
      valRel,
    );
    if (Array.isArray(rawVal)) {
      validators = rawVal as DeclarativeValidatorRule[];
    } else if (isPlainObject(rawVal) && Array.isArray(rawVal.rules)) {
      validators = rawVal.rules as DeclarativeValidatorRule[];
    } else {
      throw new PackLoadError(
        "SCHEMA_VALIDATION_FAILED",
        `Validators file '${valRel}' must be a JSON array or object with 'rules' array.`,
      );
    }
  } else if (Array.isArray(manifest.validators)) {
    validators = manifest.validators;
  }

  let toolMappings: ToolMappingRule[] | undefined;
  if (typeof manifest.tool_mappings === "string") {
    const tmRel = assertSafeRelativeRef(manifest.tool_mappings, "manifest.tool_mappings");
    const rawTm = readConfinedJson(
      resolve(realPackDir, tmRel),
      realPackDir,
      realConfinementRoot,
      maxFileBytes,
      tmRel,
    );
    if (Array.isArray(rawTm)) {
      toolMappings = rawTm as ToolMappingRule[];
    } else if (isPlainObject(rawTm) && Array.isArray(rawTm.tool_mappings)) {
      toolMappings = rawTm.tool_mappings as ToolMappingRule[];
    }
  } else if (Array.isArray(manifest.tool_mappings)) {
    toolMappings = manifest.tool_mappings;
  }

  let lexicon: ScanLexicon | undefined;
  if (typeof manifest.lexicon === "string") {
    const lexRel = assertSafeRelativeRef(manifest.lexicon, "manifest.lexicon");
    lexicon = readConfinedJson(
      resolve(realPackDir, lexRel),
      realPackDir,
      realConfinementRoot,
      maxFileBytes,
      lexRel,
    ) as ScanLexicon;
  } else if (isPlainObject(manifest.lexicon)) {
    lexicon = manifest.lexicon as ScanLexicon;
  }

  const sourceTexts: Record<string, string> = {};
  if (manifest.source_documents && isPlainObject(manifest.source_documents)) {
    for (const [docId, rawDocRel] of Object.entries(manifest.source_documents)) {
      const docRel = assertSafeRelativeRef(rawDocRel, `source_documents.${docId}`);
      const { text } = readConfinedUtf8(
        resolve(realPackDir, docRel),
        realPackDir,
        realConfinementRoot,
        maxFileBytes,
        docRel,
      );
      sourceTexts[docId] = text;
    }
  }

  return {
    manifest,
    ontology,
    catalogs,
    catalog: catalogs[0],
    validators,
    tool_mappings: toolMappings,
    discharge_matchers: manifest.discharge_matchers,
    lexicon,
    source_texts: Object.keys(sourceTexts).length > 0 ? sourceTexts : undefined,
    pack_dir: realPackDir,
    manifest_path: manifestPath,
  };
}

export const loadPackFromDir = loadPackFromPath;

export function loadPackStackFromPaths(
  packPaths: readonly string[],
  opts?: PackLoadOptions,
): { packs: LoadedPack[]; stack: ComposedKnowledgeBase } {
  const packs = packPaths.map((p) => loadPackFromPath(p, opts));
  const stack = composePacks(packs);
  return { packs, stack };
}

export function listPacksInRoot(
  rootDir: string,
  opts?: { maxFileBytes?: number },
): PackListEntry[] {
  const absRoot = resolve(rootDir);
  if (!existsSync(absRoot) || !statSync(absRoot).isDirectory()) {
    throw new PackLoadError("PACK_NOT_FOUND", `Packs root directory not found: '${rootDir}'.`);
  }
  const realRoot = realpathSync(absRoot);
  const results: PackListEntry[] = [];
  const entries = readdirSync(realRoot, { withFileTypes: true }).sort((a, b) =>
    a.name.localeCompare(b.name),
  );

  for (const entry of entries) {
    const candidate = resolve(realRoot, entry.name);
    let lst: ReturnType<typeof lstatSync>;
    try {
      lst = lstatSync(candidate);
    } catch {
      continue;
    }
    if (lst.isSymbolicLink()) continue;

    if (entry.isDirectory()) {
      const hasJson = existsSync(resolve(candidate, "pack.json"));
      const hasYaml = existsSync(resolve(candidate, "policy.yaml"));
      if (!hasJson && !hasYaml) continue;
      try {
        const pack = loadPackFromPath(entry.name, {
          confinementRoot: realRoot,
          maxFileBytes: opts?.maxFileBytes,
        });
        const atomCount = (pack.catalogs ?? (pack.catalog ? [pack.catalog] : [])).reduce(
          (sum, c) => sum + c.atoms.length,
          0,
        );
        results.push({
          pack_id: pack.manifest.pack_id,
          version: pack.manifest.version,
          title: pack.manifest.title,
          description: pack.manifest.description,
          provenance_mode: pack.manifest.provenance_mode,
          version_status: pack.manifest.version_status,
          relative_path: entry.name,
          atom_count: atomCount,
          format: hasJson ? "json" : "yaml",
        });
      } catch {
        continue;
      }
    } else if (
      entry.isFile() &&
      (entry.name.endsWith(".yaml") || entry.name.endsWith(".yml"))
    ) {
      try {
        const pack = loadPackFromPath(entry.name, {
          confinementRoot: realRoot,
          maxFileBytes: opts?.maxFileBytes,
        });
        const atomCount = (pack.catalogs ?? (pack.catalog ? [pack.catalog] : [])).reduce(
          (sum, c) => sum + c.atoms.length,
          0,
        );
        results.push({
          pack_id: pack.manifest.pack_id,
          version: pack.manifest.version,
          title: pack.manifest.title,
          description: pack.manifest.description,
          provenance_mode: pack.manifest.provenance_mode,
          version_status: pack.manifest.version_status,
          relative_path: basename(candidate),
          atom_count: atomCount,
          format: "yaml",
        });
      } catch {
        continue;
      }
    }
  }

  return results;
}

export function initPack(opts: InitPackOptions): InitPackResult {
  const absDir = resolve(opts.targetDir);
  if (existsSync(absDir)) {
    const lst = lstatSync(absDir);
    if (lst.isSymbolicLink() || !lst.isDirectory()) {
      throw new Error(`Target path '${absDir}' exists and is not a regular directory.`);
    }
    if (readdirSync(absDir).length > 0) {
      throw new Error(`Target directory '${absDir}' already exists and is non-empty.`);
    }
  } else {
    mkdirSync(absDir, { recursive: true });
  }

  const files = scaffoldPackFiles({
    packId: opts.packId,
    mode: opts.mode,
    prefix: opts.prefix,
    title: opts.title,
    format: opts.format ?? "yaml",
  });

  const created: string[] = [];
  for (const [rel, content] of Object.entries(files)) {
    const dst = resolve(absDir, rel);
    writeFileSync(dst, content, "utf8");
    created.push(rel);
  }

  return {
    packDir: absDir,
    filesCreated: created.sort(),
    packId: opts.packId,
    mode: opts.mode,
  };
}
