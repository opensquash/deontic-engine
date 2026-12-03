/**
 * Zero-dependency StrictYAML-like YAML 1.2 pack DSL parser & compiler.
 *
 * Security boundaries (fail-closed):
 * - Hard input limits: max 256 KiB (262,144 bytes), max nesting depth 16, max 2,000 keys.
 * - Rejects UTF-8 BOM, NUL bytes, lone surrogates, anchors (&), aliases (*), tags (!),
 *   merge keys (<<), multi-document streams (--- / ...), duplicate mapping keys,
 *   prototype keys (__proto__/constructor/prototype), YAML 1.1 implicit booleans
 *   (yes/no/on/off), and octal/sexagesimal unquoted numbers.
 */

import { FORBIDDEN_PATH_SEGMENTS } from "./predicates.js";
import type {
  AtomCatalog,
  ContextPredicate,
  DeonticAtom,
  DeonticModality,
  DischargeMatcher,
  DomainOntology,
  HitPolicy,
  LoadedPack,
  PackManifest,
  PredicateOp,
  ProvenanceMode,
  SensitivityTier,
  ToolMappingRule,
  TrustedIssuerDef,
  UnresolvedPolicy,
  VersionStatus,
} from "./types.js";
import { MODALITY_TO_OPERATOR, VALID_MODALITIES, VALID_PREDICATE_OPS, VALID_PROVENANCE_MODES } from "./types.js";
import type { ShellRiskClass } from "./shell-norm.js";

export const YAML_MAX_BYTES = 256 * 1024; // 256 KiB
export const YAML_MAX_DEPTH = 16;
export const YAML_MAX_KEYS = 2_000;

export type StrictYamlErrorCode =
  | "YAML_SIZE_LIMIT_EXCEEDED"
  | "YAML_DEPTH_LIMIT_EXCEEDED"
  | "YAML_KEY_LIMIT_EXCEEDED"
  | "YAML_INVALID_ENCODING"
  | "YAML_TAB_INDENT_FORBIDDEN"
  | "YAML_ANCHOR_FORBIDDEN"
  | "YAML_ALIAS_FORBIDDEN"
  | "YAML_TAG_FORBIDDEN"
  | "YAML_MERGE_KEY_FORBIDDEN"
  | "YAML_MULTIDOC_FORBIDDEN"
  | "YAML_DUPLICATE_KEY"
  | "YAML_FORBIDDEN_KEY"
  | "YAML_11_BOOLEAN_FORBIDDEN"
  | "YAML_UNSUPPORTED_NUMBER_LITERAL"
  | "YAML_SYNTAX_ERROR"
  | "YAML_PACK_SCHEMA_ERROR";

export class StrictYamlError extends Error {
  readonly code: StrictYamlErrorCode;
  readonly line?: number;

  constructor(code: StrictYamlErrorCode, message: string, line?: number) {
    super(line !== undefined ? `Line ${line}: ${message}` : message);
    this.name = "StrictYamlError";
    this.code = code;
    this.line = line;
  }
}

const YAML11_BOOL_RE = /^(?:y|n|yes|no|on|off)$/i;
const OCTAL_NUM_RE = /^[+-]?(?:0o[0-7]+|0[0-7]+)$/i;
const HEX_NUM_RE = /^[+-]?0x[0-9a-f]+$/i;
const SEXAGESIMAL_RE = /^[+-]?\d+(?::[0-5]?\d)+(?:\.\d+)?$/;
const JSON_NUM_RE = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?$/;

interface ParseState {
  lines: Array<{ num: number; indent: number; text: string }>;
  pos: number;
  keyCount: number;
}

function assertValidUtf8Text(raw: string): void {
  if (typeof raw !== "string") {
    throw new StrictYamlError("YAML_INVALID_ENCODING", "YAML input must be a string.");
  }
  if (raw.charCodeAt(0) === 0xfeff) {
    throw new StrictYamlError("YAML_INVALID_ENCODING", "UTF-8 BOM is forbidden in strict YAML.");
  }
  const byteLen = new TextEncoder().encode(raw).byteLength;
  if (byteLen > YAML_MAX_BYTES) {
    throw new StrictYamlError(
      "YAML_SIZE_LIMIT_EXCEEDED",
      `YAML input (${byteLen} bytes) exceeds maximum limit of ${YAML_MAX_BYTES} bytes.`,
    );
  }
  for (let i = 0; i < raw.length; i++) {
    const code = raw.charCodeAt(i);
    if (code === 0) {
      throw new StrictYamlError("YAML_INVALID_ENCODING", "NUL byte forbidden in strict YAML.");
    }
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = raw.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        i++;
      } else {
        throw new StrictYamlError("YAML_INVALID_ENCODING", "Invalid lone UTF-16 surrogate in YAML input.");
      }
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      throw new StrictYamlError("YAML_INVALID_ENCODING", "Invalid lone UTF-16 surrogate in YAML input.");
    }
  }
}

function stripUnquotedComment(line: string): string {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i]!;
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
    } else if (ch === '"' && !inSingle) {
      if (inDouble && line[i - 1] === "\\") continue;
      inDouble = !inDouble;
    } else if (ch === "#" && !inSingle && !inDouble) {
      if (i === 0 || line[i - 1] === " " || line[i - 1] === "\t") {
        return line.slice(0, i).trimEnd();
      }
    }
  }
  return line.trimEnd();
}

function assertNotForbiddenTokenPrefix(raw: string, lineNum: number): void {
  const t = raw.trim();
  if (t.length === 0) return;
  if (t.startsWith("&")) {
    throw new StrictYamlError("YAML_ANCHOR_FORBIDDEN", `YAML anchor '${t}' is forbidden.`, lineNum);
  }
  if (t.startsWith("*")) {
    throw new StrictYamlError("YAML_ALIAS_FORBIDDEN", `YAML alias '${t}' is forbidden.`, lineNum);
  }
  if (t.startsWith("!")) {
    throw new StrictYamlError("YAML_TAG_FORBIDDEN", `YAML tag '${t}' is forbidden.`, lineNum);
  }
}

function checkKeyAllowed(key: string, lineNum: number, state: ParseState): void {
  if (key === "<<") {
    throw new StrictYamlError("YAML_MERGE_KEY_FORBIDDEN", "YAML merge key '<<' is forbidden.", lineNum);
  }
  if (FORBIDDEN_PATH_SEGMENTS.has(key)) {
    throw new StrictYamlError("YAML_FORBIDDEN_KEY", `Prototype key '${key}' is forbidden.`, lineNum);
  }
  state.keyCount++;
  if (state.keyCount > YAML_MAX_KEYS) {
    throw new StrictYamlError(
      "YAML_KEY_LIMIT_EXCEEDED",
      `YAML exceeds maximum key count of ${YAML_MAX_KEYS}.`,
      lineNum,
    );
  }
}

function parseQuotedString(raw: string, lineNum: number): string {
  if (raw.startsWith('"')) {
    if (!raw.endsWith('"') || raw.length < 2) {
      throw new StrictYamlError("YAML_SYNTAX_ERROR", "Unterminated double-quoted string.", lineNum);
    }
    try {
      const parsed = JSON.parse(raw);
      if (typeof parsed !== "string") {
        throw new Error("not string");
      }
      return parsed;
    } catch {
      throw new StrictYamlError("YAML_SYNTAX_ERROR", `Invalid double-quoted string ${raw}.`, lineNum);
    }
  }
  if (raw.startsWith("'")) {
    if (!raw.endsWith("'") || raw.length < 2) {
      throw new StrictYamlError("YAML_SYNTAX_ERROR", "Unterminated single-quoted string.", lineNum);
    }
    return raw.slice(1, -1).replace(/''/g, "'");
  }
  throw new StrictYamlError("YAML_SYNTAX_ERROR", `Expected quoted string, got '${raw}'.`, lineNum);
}

function findUnquotedColon(text: string): number {
  let inSingle = false;
  let inDouble = false;
  let braceDepth = 0;
  let bracketDepth = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
    } else if (ch === '"' && !inSingle) {
      if (!(inDouble && text[i - 1] === "\\")) inDouble = !inDouble;
    } else if (!inSingle && !inDouble) {
      if (ch === "{") braceDepth++;
      else if (ch === "}") braceDepth--;
      else if (ch === "[") bracketDepth++;
      else if (ch === "]") bracketDepth--;
      else if (ch === ":" && braceDepth === 0 && bracketDepth === 0) {
        const next = text[i + 1];
        if (next === undefined || next === " " || next === "\t") {
          return i;
        }
      }
    }
  }
  return -1;
}

function splitFlowTopLevel(inner: string, lineNum: number): string[] {
  const parts: string[] = [];
  let cur = "";
  let inSingle = false;
  let inDouble = false;
  let braceDepth = 0;
  let bracketDepth = 0;

  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i]!;
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      cur += ch;
    } else if (ch === '"' && !inSingle) {
      if (!(inDouble && inner[i - 1] === "\\")) inDouble = !inDouble;
      cur += ch;
    } else if (!inSingle && !inDouble) {
      if (ch === "{") {
        braceDepth++;
        cur += ch;
      } else if (ch === "}") {
        braceDepth--;
        if (braceDepth < 0) {
          throw new StrictYamlError("YAML_SYNTAX_ERROR", "Unbalanced '}' in flow collection.", lineNum);
        }
        cur += ch;
      } else if (ch === "[") {
        bracketDepth++;
        cur += ch;
      } else if (ch === "]") {
        bracketDepth--;
        if (bracketDepth < 0) {
          throw new StrictYamlError("YAML_SYNTAX_ERROR", "Unbalanced ']' in flow collection.", lineNum);
        }
        cur += ch;
      } else if (ch === "," && braceDepth === 0 && bracketDepth === 0) {
        parts.push(cur.trim());
        cur = "";
      } else {
        cur += ch;
      }
    } else {
      cur += ch;
    }
  }

  if (inSingle || inDouble || braceDepth !== 0 || bracketDepth !== 0) {
    throw new StrictYamlError("YAML_SYNTAX_ERROR", "Unterminated quote or flow collection.", lineNum);
  }
  if (cur.trim().length > 0) {
    parts.push(cur.trim());
  }
  return parts;
}

function parseInlineValue(raw: string, lineNum: number, depth: number, state: ParseState): unknown {
  if (depth > YAML_MAX_DEPTH) {
    throw new StrictYamlError(
      "YAML_DEPTH_LIMIT_EXCEEDED",
      `YAML nesting depth exceeds maximum of ${YAML_MAX_DEPTH}.`,
      lineNum,
    );
  }

  const trimmed = raw.trim();
  if (trimmed.length === 0) return null;

  assertNotForbiddenTokenPrefix(trimmed, lineNum);

  if (trimmed.startsWith('"') || trimmed.startsWith("'")) {
    return parseQuotedString(trimmed, lineNum);
  }

  // Flow sequence [...]
  if (trimmed.startsWith("[")) {
    if (!trimmed.endsWith("]")) {
      throw new StrictYamlError("YAML_SYNTAX_ERROR", "Unterminated flow sequence '['.", lineNum);
    }
    if (depth + 1 > YAML_MAX_DEPTH) {
      throw new StrictYamlError(
        "YAML_DEPTH_LIMIT_EXCEEDED",
        `YAML nesting depth exceeds maximum of ${YAML_MAX_DEPTH}.`,
        lineNum,
      );
    }
    const inner = trimmed.slice(1, -1).trim();
    if (inner.length === 0) return [];
    const items = splitFlowTopLevel(inner, lineNum);
    return items.map((item) => parseInlineValue(item, lineNum, depth + 1, state));
  }

  // Flow mapping {...}
  if (trimmed.startsWith("{")) {
    if (!trimmed.endsWith("}")) {
      throw new StrictYamlError("YAML_SYNTAX_ERROR", "Unterminated flow mapping '{'.", lineNum);
    }
    if (depth + 1 > YAML_MAX_DEPTH) {
      throw new StrictYamlError(
        "YAML_DEPTH_LIMIT_EXCEEDED",
        `YAML nesting depth exceeds maximum of ${YAML_MAX_DEPTH}.`,
        lineNum,
      );
    }
    const inner = trimmed.slice(1, -1).trim();
    const out: Record<string, unknown> = {};
    if (inner.length === 0) return out;
    const pairs = splitFlowTopLevel(inner, lineNum);
    for (const pair of pairs) {
      const colonIdx = findUnquotedColon(pair);
      if (colonIdx < 0) {
        throw new StrictYamlError("YAML_SYNTAX_ERROR", `Expected 'key: value' in flow mapping, got '${pair}'.`, lineNum);
      }
      const rawKey = pair.slice(0, colonIdx).trim();
      const rawVal = pair.slice(colonIdx + 1).trim();
      assertNotForbiddenTokenPrefix(rawKey, lineNum);
      const key =
        rawKey.startsWith('"') || rawKey.startsWith("'")
          ? parseQuotedString(rawKey, lineNum)
          : rawKey;
      if (key.length === 0) {
        throw new StrictYamlError("YAML_SYNTAX_ERROR", "Empty key in flow mapping.", lineNum);
      }
      checkKeyAllowed(key, lineNum, state);
      if (Object.hasOwn(out, key)) {
        throw new StrictYamlError("YAML_DUPLICATE_KEY", `Duplicate mapping key '${key}'.`, lineNum);
      }
      out[key] = parseInlineValue(rawVal, lineNum, depth + 1, state);
    }
    return out;
  }

  // Reject unquoted inline anchor/alias/tag prefixes embedded after space
  if (/(?:^|\s)[&*!]\S/.test(trimmed)) {
    const ch = trimmed.match(/(?:^|\s)([&*!])\S/)?.[1];
    if (ch === "&") throw new StrictYamlError("YAML_ANCHOR_FORBIDDEN", "YAML anchors are forbidden.", lineNum);
    if (ch === "*") throw new StrictYamlError("YAML_ALIAS_FORBIDDEN", "YAML aliases are forbidden.", lineNum);
    if (ch === "!") throw new StrictYamlError("YAML_TAG_FORBIDDEN", "YAML tags are forbidden.", lineNum);
  }

  // YAML 1.2 core scalars ONLY
  if (trimmed === "null" || trimmed === "~") return null;
  if (trimmed === "true") return true;
  if (trimmed === "false") return false;
  if (trimmed === "True" || trimmed === "TRUE" || trimmed === "False" || trimmed === "FALSE") {
    throw new StrictYamlError(
      "YAML_11_BOOLEAN_FORBIDDEN",
      `Use lowercase YAML 1.2 boolean 'true'/'false' (or quote '${trimmed}' as string).`,
      lineNum,
    );
  }
  if (YAML11_BOOL_RE.test(trimmed)) {
    throw new StrictYamlError(
      "YAML_11_BOOLEAN_FORBIDDEN",
      `YAML 1.1 implicit boolean '${trimmed}' is forbidden; use true/false or quote as string.`,
      lineNum,
    );
  }
  if (OCTAL_NUM_RE.test(trimmed) || HEX_NUM_RE.test(trimmed) || SEXAGESIMAL_RE.test(trimmed)) {
    throw new StrictYamlError(
      "YAML_UNSUPPORTED_NUMBER_LITERAL",
      `Unsupported YAML number literal '${trimmed}'; use base-10 JSON numbers or quote as string.`,
      lineNum,
    );
  }
  if (JSON_NUM_RE.test(trimmed)) {
    const num = Number(trimmed);
    if (!Number.isFinite(num)) {
      throw new StrictYamlError("YAML_UNSUPPORTED_NUMBER_LITERAL", `Non-finite number '${trimmed}'.`, lineNum);
    }
    return num;
  }

  return trimmed;
}

function parseBlock(state: ParseState, minIndent: number, depth: number): unknown {
  if (depth > YAML_MAX_DEPTH) {
    const curLine = state.lines[state.pos]?.num;
    throw new StrictYamlError(
      "YAML_DEPTH_LIMIT_EXCEEDED",
      `YAML nesting depth exceeds maximum of ${YAML_MAX_DEPTH}.`,
      curLine,
    );
  }
  if (state.pos >= state.lines.length) {
    return null;
  }
  const first = state.lines[state.pos]!;
  if (first.indent < minIndent) {
    return null;
  }

  if (first.text === "-" || first.text.startsWith("- ")) {
    return parseBlockSequence(state, first.indent, depth);
  }
  if (findUnquotedColon(first.text) >= 0) {
    return parseBlockMapping(state, first.indent, depth);
  }
  state.pos++;
  return parseInlineValue(first.text, first.num, depth, state);
}

function parseBlockSequence(state: ParseState, seqIndent: number, depth: number): unknown[] {
  const arr: unknown[] = [];
  while (state.pos < state.lines.length) {
    const line = state.lines[state.pos]!;
    if (line.indent < seqIndent) break;
    if (line.indent > seqIndent) {
      throw new StrictYamlError("YAML_SYNTAX_ERROR", "Unexpected indentation inside sequence.", line.num);
    }
    if (!(line.text === "-" || line.text.startsWith("- "))) {
      break;
    }

    const rest = line.text === "-" ? "" : line.text.slice(2).trim();
    state.pos++;

    if (rest.length === 0) {
      if (state.pos < state.lines.length && state.lines[state.pos]!.indent > seqIndent) {
        arr.push(parseBlock(state, seqIndent + 1, depth + 1));
      } else {
        arr.push(null);
      }
      continue;
    }

    assertNotForbiddenTokenPrefix(rest, line.num);

    // Inline mapping item starting on the `- ` line (e.g., `- id: F-1` followed by indented keys)
    if (!rest.startsWith("{") && !rest.startsWith("[") && findUnquotedColon(rest) >= 0) {
      if (depth + 1 > YAML_MAX_DEPTH) {
        throw new StrictYamlError(
          "YAML_DEPTH_LIMIT_EXCEEDED",
          `YAML nesting depth exceeds maximum of ${YAML_MAX_DEPTH}.`,
          line.num,
        );
      }
      const itemIndent = seqIndent + 2;
      const obj: Record<string, unknown> = {};
      const colonIdx = findUnquotedColon(rest);
      const rawKey = rest.slice(0, colonIdx).trim();
      const rawVal = rest.slice(colonIdx + 1).trim();
      assertNotForbiddenTokenPrefix(rawKey, line.num);
      const key =
        rawKey.startsWith('"') || rawKey.startsWith("'")
          ? parseQuotedString(rawKey, line.num)
          : rawKey;
      checkKeyAllowed(key, line.num, state);

      if (rawVal.length > 0) {
        obj[key] = parseInlineValue(rawVal, line.num, depth + 2, state);
      } else if (state.pos < state.lines.length && state.lines[state.pos]!.indent > itemIndent) {
        obj[key] = parseBlock(state, itemIndent + 1, depth + 2);
      } else {
        obj[key] = null;
      }

      // Consume sibling keys indented at >= itemIndent
      if (state.pos < state.lines.length && state.lines[state.pos]!.indent >= itemIndent) {
        const siblingIndent = state.lines[state.pos]!.indent;
        const siblings = parseBlockMapping(state, siblingIndent, depth + 1, obj);
        arr.push(siblings);
      } else {
        arr.push(obj);
      }
      continue;
    }

    arr.push(parseInlineValue(rest, line.num, depth + 1, state));
  }
  return arr;
}

function parseBlockMapping(
  state: ParseState,
  mapIndent: number,
  depth: number,
  seedObj?: Record<string, unknown>,
): Record<string, unknown> {
  const obj: Record<string, unknown> = seedObj ?? {};

  while (state.pos < state.lines.length) {
    const line = state.lines[state.pos]!;
    if (line.indent < mapIndent) break;
    if (line.indent > mapIndent) {
      throw new StrictYamlError("YAML_SYNTAX_ERROR", "Unexpected indentation inside mapping.", line.num);
    }
    if (line.text === "-" || line.text.startsWith("- ")) {
      break;
    }

    const colonIdx = findUnquotedColon(line.text);
    if (colonIdx < 0) {
      throw new StrictYamlError(
        "YAML_SYNTAX_ERROR",
        `Expected 'key: value' mapping entry, got '${line.text}'.`,
        line.num,
      );
    }

    const rawKey = line.text.slice(0, colonIdx).trim();
    const rawVal = line.text.slice(colonIdx + 1).trim();
    assertNotForbiddenTokenPrefix(rawKey, line.num);
    const key =
      rawKey.startsWith('"') || rawKey.startsWith("'")
        ? parseQuotedString(rawKey, line.num)
        : rawKey;
    if (key.length === 0) {
      throw new StrictYamlError("YAML_SYNTAX_ERROR", "Empty mapping key is forbidden.", line.num);
    }
    checkKeyAllowed(key, line.num, state);

    if (Object.hasOwn(obj, key)) {
      throw new StrictYamlError("YAML_DUPLICATE_KEY", `Duplicate mapping key '${key}'.`, line.num);
    }

    state.pos++;

    if (rawVal.length > 0) {
      if (rawVal === "|" || rawVal === ">" || rawVal === "|-" || rawVal === ">-") {
        throw new StrictYamlError(
          "YAML_SYNTAX_ERROR",
          "Block scalar indicators ('|', '>') are not enabled in strict JSON-typed YAML subset; use a quoted string.",
          line.num,
        );
      }
      obj[key] = parseInlineValue(rawVal, line.num, depth + 1, state);
    } else if (state.pos < state.lines.length && state.lines[state.pos]!.indent > mapIndent) {
      obj[key] = parseBlock(state, mapIndent + 1, depth + 1);
    } else {
      obj[key] = null;
    }
  }

  return obj;
}

/**
 * Parse a StrictYAML-like YAML 1.2 document into JSON-typed values.
 */
export function parseStrictYaml(input: string): unknown {
  assertValidUtf8Text(input);

  const rawLines = input.split(/\r?\n/);
  const lines: ParseState["lines"] = [];

  for (let i = 0; i < rawLines.length; i++) {
    const lineNum = i + 1;
    const rawLine = rawLines[i]!;
    const stripped = stripUnquotedComment(rawLine);
    if (stripped.trim().length === 0) continue;

    // Reject document markers `---` and `...`
    const trimmed = stripped.trim();
    if (trimmed === "---" || trimmed.startsWith("--- ") || trimmed === "..." || trimmed.startsWith("... ")) {
      throw new StrictYamlError(
        "YAML_MULTIDOC_FORBIDDEN",
        `Multi-document stream marker '${trimmed.slice(0, 3)}' is forbidden.`,
        lineNum,
      );
    }

    // Count leading spaces, rejecting tab indentation
    let indent = 0;
    while (indent < stripped.length) {
      const ch = stripped[indent]!;
      if (ch === " ") indent++;
      else if (ch === "\t") {
        throw new StrictYamlError(
          "YAML_TAB_INDENT_FORBIDDEN",
          "Tab indentation is forbidden in strict YAML; use spaces.",
          lineNum,
        );
      } else {
        break;
      }
    }

    lines.push({
      num: lineNum,
      indent,
      text: stripped.slice(indent),
    });
  }

  if (lines.length === 0) {
    throw new StrictYamlError("YAML_SYNTAX_ERROR", "Empty YAML document.");
  }

  const state: ParseState = { lines, pos: 0, keyCount: 0 };
  const result = parseBlock(state, 0, 1);
  if (state.pos < state.lines.length) {
    throw new StrictYamlError(
      "YAML_SYNTAX_ERROR",
      `Unexpected trailing YAML content '${state.lines[state.pos]!.text}'.`,
      state.lines[state.pos]!.num,
    );
  }
  return result;
}

// === Terse Policy YAML DSL -> LoadedPack Compiler ===

function qualify(ns: string, id: string): string {
  const trimmed = id.trim();
  if (trimmed === "*" || trimmed.includes(":")) return trimmed;
  return `${ns}:${trimmed}`;
}

function parseShorthandPredicate(raw: unknown): ContextPredicate {
  if (raw && typeof raw === "object" && !Array.isArray(raw)) {
    const o = raw as Record<string, unknown>;
    if (
      typeof o.field !== "string" ||
      typeof o.op !== "string" ||
      !VALID_PREDICATE_OPS.has(o.op as PredicateOp) ||
      !Object.hasOwn(o, "value")
    ) {
      throw new StrictYamlError("YAML_PACK_SCHEMA_ERROR", "Invalid predicate object in 'when'.");
    }
    return {
      field: o.field,
      op: o.op as PredicateOp,
      value: o.value,
      ...(o.missing_policy === "false" || o.missing_policy === "unresolved"
        ? { missing_policy: o.missing_policy }
        : {}),
    };
  }

  if (typeof raw !== "string") {
    throw new StrictYamlError("YAML_PACK_SCHEMA_ERROR", "'when' entry must be a predicate string or object.");
  }

  let expr = raw.trim();
  let missingPolicy: "false" | "unresolved" | undefined;
  if (expr.endsWith("?false")) {
    missingPolicy = "false";
    expr = expr.slice(0, -"?false".length).trim();
  }

  const match =
    /^([A-Za-z0-9_.-]+)\s+(==|!=|>=|<=|>|<|in|contains|date_before|date_after|date_on_or_before|date_on_or_after|taint_includes|sensitivity_at_least)\s+(.+)$/.exec(
      expr,
    );
  if (!match) {
    throw new StrictYamlError(
      "YAML_PACK_SCHEMA_ERROR",
      `Invalid shorthand predicate '${raw}'. Expected '<field> <op> <value>'.`,
    );
  }

  const field = match[1]!;
  const opToken = match[2]!;
  const rawVal = match[3]!.trim();

  const opMap: Record<string, PredicateOp> = {
    "==": "eq",
    "!=": "neq",
    ">": "gt",
    ">=": "gte",
    "<": "lt",
    "<=": "lte",
    in: "in",
    contains: "contains",
    date_before: "date_before",
    date_after: "date_after",
    date_on_or_before: "date_on_or_before",
    date_on_or_after: "date_on_or_after",
    taint_includes: "taint_includes",
    sensitivity_at_least: "sensitivity_at_least",
  };
  let op = opMap[opToken]!;

  // Auto-upgrade `>= T1_internal` to `sensitivity_at_least`
  if (op === "gte" && /^T[0-3]_(?:public|internal|personal|restricted)$/.test(rawVal)) {
    op = "sensitivity_at_least";
  }

  const dummyState: ParseState = { lines: [], pos: 0, keyCount: 0 };
  const val = parseInlineValue(rawVal, 0, 1, dummyState);

  return {
    field,
    op,
    value: val,
    ...(missingPolicy ? { missing_policy: missingPolicy } : {}),
  };
}

function asStringList(val: unknown): string[] {
  if (val === undefined || val === null) return [];
  if (typeof val === "string") return [val];
  if (Array.isArray(val) && val.every((x) => typeof x === "string")) return val as string[];
  throw new StrictYamlError("YAML_PACK_SCHEMA_ERROR", "Expected string or array of strings.");
}

/**
 * Compile a terse StrictYAML policy document (`policy.yaml`) into a full `LoadedPack`.
 */
export function compileYamlPack(yamlText: string): LoadedPack {
  const parsed = parseStrictYaml(yamlText);
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new StrictYamlError("YAML_PACK_SCHEMA_ERROR", "Top-level YAML policy must be a mapping.");
  }
  const doc = parsed as Record<string, unknown>;

  const packId = typeof doc.pack === "string" ? doc.pack.trim() : "";
  if (!/^[a-z0-9][a-z0-9-]*$/.test(packId)) {
    throw new StrictYamlError(
      "YAML_PACK_SCHEMA_ERROR",
      "Top-level 'pack' must be a kebab-case slug (e.g. 'release-gates').",
    );
  }
  const ns = typeof doc.namespace === "string" && doc.namespace.trim() ? doc.namespace.trim() : packId.split("-")[0]!;
  if (!/^[A-Za-z][A-Za-z0-9_-]*$/.test(ns)) {
    throw new StrictYamlError("YAML_PACK_SCHEMA_ERROR", `Invalid namespace '${ns}'.`);
  }

  const version = typeof doc.version === "string" && doc.version.trim() ? doc.version.trim() : "1.0.0";
  const title = typeof doc.title === "string" && doc.title.trim() ? doc.title.trim() : packId;
  const description =
    typeof doc.description === "string" && doc.description.trim()
      ? doc.description.trim()
      : `Compiled YAML policy pack ${packId}`;
  const rawMode = typeof doc.mode === "string" ? doc.mode : "operational_rule";
  if (!VALID_PROVENANCE_MODES.has(rawMode as ProvenanceMode)) {
    throw new StrictYamlError("YAML_PACK_SCHEMA_ERROR", `Invalid mode '${rawMode}'.`);
  }
  const provenanceMode = rawMode as ProvenanceMode;
  const versionStatus: VersionStatus =
    typeof doc.version_status === "string"
      ? (doc.version_status as VersionStatus)
      : provenanceMode === "strict_verbatim"
        ? "adopted_stamped"
        : "operational_rule";
  const unresolvedPolicy: UnresolvedPolicy =
    doc.unresolved === "force_ask" ? "force_ask" : "deny";
  const hitPolicy: HitPolicy = doc.hit_policy === "priority" ? "priority" : "collect";

  const classes: DomainOntology["classes"] = {
    [`${ns}:Action`]: { label: `${ns} Action`, subClassOf: [] },
    [`${ns}:Resource`]: { label: `${ns} Resource`, subClassOf: [] },
  };
  if (doc.classes && typeof doc.classes === "object" && !Array.isArray(doc.classes)) {
    for (const [k, v] of Object.entries(doc.classes as Record<string, unknown>)) {
      const qk = qualify(ns, k);
      const parents = asStringList(v).map((p) => qualify(ns, p));
      classes[qk] = { label: k, subClassOf: parents };
    }
  }

  const trustedIssuers: Record<string, TrustedIssuerDef> = {};
  const rawRoles = doc.roles ?? doc.issuers;
  if (rawRoles && typeof rawRoles === "object" && !Array.isArray(rawRoles)) {
    for (const [roleKey, roleVals] of Object.entries(rawRoles as Record<string, unknown>)) {
      const qRole = qualify(ns, roleKey);
      const roleList = asStringList(roleVals);
      if (roleList.length === 0) {
        throw new StrictYamlError("YAML_PACK_SCHEMA_ERROR", `Role '${roleKey}' must specify at least one role name.`);
      }
      trustedIssuers[qRole] = {
        did: `did:example:${ns}-${roleKey.toLowerCase().replace(/[^a-z0-9-]/g, "-")}`,
        roles: roleList,
      };
    }
  }

  const ensureClass = (cls: string, parent: string): string => {
    const q = qualify(ns, cls);
    if (!Object.hasOwn(classes, q)) {
      classes[q] = { label: cls, subClassOf: [parent] };
    }
    return q;
  };

  const toolMappings: ToolMappingRule[] = [];
  if (doc.tools && typeof doc.tools === "object" && !Array.isArray(doc.tools)) {
    for (const [toolName, rawMap] of Object.entries(doc.tools as Record<string, unknown>)) {
      const list = Array.isArray(rawMap) ? rawMap : [rawMap];
      for (let i = 0; i < list.length; i++) {
        const entry = list[i];
        if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
          throw new StrictYamlError("YAML_PACK_SCHEMA_ERROR", `Tool mapping for '${toolName}' must be an object.`);
        }
        const m = entry as Record<string, unknown>;
        if (typeof m.action !== "string" || typeof m.resource !== "string") {
          throw new StrictYamlError(
            "YAML_PACK_SCHEMA_ERROR",
            `Tool mapping '${toolName}' requires string 'action' and 'resource'.`,
          );
        }
        const actionClass = ensureClass(m.action, `${ns}:Action`);
        const resourceClass = ensureClass(m.resource, `${ns}:Resource`);
        const rule: ToolMappingRule = {
          rule_id: typeof m.rule_id === "string" ? m.rule_id : `${toolName}#${i}`,
          tool_name: toolName,
          action_class: actionClass,
          default_resource_class: resourceClass,
        };
        if (typeof m.shell === "string") {
          const riskMap: Record<string, ShellRiskClass[]> = {
            destructive_or_opaque: ["destructive", "opaque_indirection"],
            destructive: ["destructive"],
            opaque_indirection: ["opaque_indirection"],
            safe: ["safe_test", "safe_readonly"],
            safe_test: ["safe_test"],
            safe_readonly: ["safe_readonly"],
          };
          const mappedRisks = riskMap[m.shell];
          if (!mappedRisks) {
            throw new StrictYamlError("YAML_PACK_SCHEMA_ERROR", `Unknown shell risk selector '${m.shell}'.`);
          }
          rule.shell_match = {
            field: typeof m.shell_field === "string" ? m.shell_field : "CommandLine",
            risk: mappedRisks,
          };
        } else if (m.shell_risk !== undefined) {
          const validRisks = new Set<ShellRiskClass>([
            "destructive",
            "opaque_indirection",
            "safe_test",
            "safe_readonly",
            "unclassified",
          ]);
          const riskList = asStringList(m.shell_risk) as ShellRiskClass[];
          for (const rk of riskList) {
            if (!validRisks.has(rk)) {
              throw new StrictYamlError("YAML_PACK_SCHEMA_ERROR", `Unknown shell_risk value '${rk}'.`);
            }
          }
          if (riskList.length > 0) {
            rule.shell_match = {
              field: typeof m.shell_field === "string" ? m.shell_field : "CommandLine",
              risk: riskList,
            };
          }
        }
        if (m.when !== undefined) {
          const preds = Array.isArray(m.when) ? m.when : [m.when];
          rule.arg_predicates = preds.map((p) => parseShorthandPredicate(p));
        }
        if (typeof m.pattern === "string" && typeof m.field === "string") {
          rule.arg_patterns = [{ field: m.field, pattern: m.pattern }];
        }
        toolMappings.push(rule);
      }
    }
  }

  const dischargeMatchers: DischargeMatcher[] = [];
  if (Array.isArray(doc.discharge)) {
    let idx = 0;
    for (const item of doc.discharge) {
      if (!item || typeof item !== "object" || Array.isArray(item)) continue;
      const d = item as Record<string, unknown>;
      const toolName = typeof d.tool === "string" ? d.tool.trim() : typeof d.tool_name === "string" ? d.tool_name.trim() : "";
      const atomIds = asStringList(d.atoms ?? d.discharges_atom_ids).map((id) => qualify(ns, id));
      if (!toolName || atomIds.length === 0) continue;
      dischargeMatchers.push({
        matcher_id: typeof d.id === "string" && d.id.trim() ? d.id.trim() : `dm-${toolName}-${idx++}`,
        tool_name: toolName,
        discharges_atom_ids: atomIds,
        require_no_error: d.require_no_error !== false,
      });
    }
  } else if (doc.discharge && typeof doc.discharge === "object") {
    let idx = 0;
    for (const [toolName, targets] of Object.entries(doc.discharge as Record<string, unknown>)) {
      const atomIds = asStringList(targets).map((id) => qualify(ns, id));
      if (atomIds.length === 0) continue;
      dischargeMatchers.push({
        matcher_id: `dm-${toolName}-${idx++}`,
        tool_name: toolName,
        discharges_atom_ids: atomIds,
        require_no_error: true,
      });
    }
  }

  if (!Array.isArray(doc.rules) || doc.rules.length === 0) {
    throw new StrictYamlError("YAML_PACK_SCHEMA_ERROR", "YAML policy must define a non-empty 'rules' list.");
  }

  const atoms: DeonticAtom[] = [];
  for (let i = 0; i < doc.rules.length; i++) {
    const rawRule = doc.rules[i];
    if (!rawRule || typeof rawRule !== "object" || Array.isArray(rawRule)) {
      throw new StrictYamlError("YAML_PACK_SCHEMA_ERROR", `rules[${i}] must be a mapping.`);
    }
    const r = rawRule as Record<string, unknown>;
    if (typeof r.id !== "string" || r.id.trim().length === 0) {
      throw new StrictYamlError("YAML_PACK_SCHEMA_ERROR", `rules[${i}] missing string 'id'.`);
    }
    const rawMod = typeof r.modality === "string" ? r.modality.toUpperCase() : "";
    if (!VALID_MODALITIES.has(rawMod as DeonticModality)) {
      throw new StrictYamlError("YAML_PACK_SCHEMA_ERROR", `rules[${i}] has invalid modality '${String(r.modality)}'.`);
    }
    const modality = rawMod as DeonticModality;
    const atomId = qualify(ns, r.id);

    const atom: DeonticAtom = {
      id: atomId,
      source_doc: typeof r.source_doc === "string" ? r.source_doc : `${packId.toUpperCase()}-YAML`,
      version_status: versionStatus,
      provenance_mode: provenanceMode,
      modality,
      operator: MODALITY_TO_OPERATOR[modality],
      actor: typeof r.actor === "string" && r.actor.trim() ? r.actor.trim() : "Agent",
      trigger_condition:
        typeof r.trigger === "string"
          ? r.trigger
          : `Rule ${atomId} (${modality})`,
      required_state:
        typeof r.state === "string"
          ? r.state
          : typeof r.justification === "string"
            ? r.justification
            : `Enforce ${atomId}`,
      rationale: typeof r.rationale === "string" ? r.rationale : `YAML policy rule ${atomId}`,
      observable_probe:
        typeof r.probe === "string" && r.probe.trim().length >= 12
          ? r.probe.trim()
          : typeof r.observable_probe === "string" && r.observable_probe.trim().length >= 12
            ? r.observable_probe.trim()
            : `Verify deterministic policy rule ${atomId} (${modality}).`,
    };

    if (typeof r.action === "string") {
      atom.target_action_class = ensureClass(r.action, `${ns}:Action`);
    }
    if (typeof r.resource === "string") {
      atom.target_resource_class = ensureClass(r.resource, `${ns}:Resource`);
    }
    if (typeof r.quote === "string") {
      atom.verbatim_quote = r.quote;
    }
    if (typeof r.pin_cite === "string") {
      atom.pin_cite = r.pin_cite;
    }
    if (r.sealed === true) {
      atom.sealed = true;
      atom.require_deterministic_facts = true;
    }
    if (r.deterministic === true || r.require_deterministic_facts === true) {
      atom.require_deterministic_facts = true;
    }
    if (r.unconditional === true) {
      atom.unconditional = true;
    }
    if (typeof r.justification === "string" && r.justification.trim().length > 0) {
      atom.unconditional_justification = r.justification.trim();
    } else if (
      typeof r.unconditional_justification === "string" &&
      r.unconditional_justification.trim().length > 0
    ) {
      atom.unconditional_justification = r.unconditional_justification.trim();
    }
    const rawIssuerRole =
      typeof r.role === "string" && r.role.trim()
        ? r.role
        : typeof r.issuer === "string" && r.issuer.trim()
          ? r.issuer
          : typeof r.trusted_issuer_role === "string" && r.trusted_issuer_role.trim()
            ? r.trusted_issuer_role
            : undefined;
    if (rawIssuerRole) {
      const qRole = qualify(ns, rawIssuerRole);
      atom.trusted_issuer_role = qRole;
      if (!Object.hasOwn(trustedIssuers, qRole)) {
        trustedIssuers[qRole] = {
          did: `did:example:${ns}-${rawIssuerRole.toLowerCase().replace(/[^a-z0-9-]/g, "-")}`,
          roles: [rawIssuerRole.trim()],
        };
      }
    }
    if (r.require !== undefined || r.requires !== undefined || r.required_facts !== undefined) {
      atom.required_facts = asStringList(r.require ?? r.requires ?? r.required_facts);
    }
    if (r.when !== undefined) {
      const preds = Array.isArray(r.when) ? r.when : [r.when];
      atom.context_predicates = preds.map((p) => parseShorthandPredicate(p));
    }
    if (r.over !== undefined || r.priority_over !== undefined) {
      atom.priority_over = asStringList(r.over ?? r.priority_over).map((id) => qualify(ns, id));
    }
    if (r.waives !== undefined || r.waives_atom_ids !== undefined) {
      atom.waives_atom_ids = asStringList(r.waives ?? r.waives_atom_ids).map((id) => qualify(ns, id));
    }
    if (r.on_violation !== undefined || r.ctd_on_violation_of !== undefined) {
      atom.ctd_on_violation_of = asStringList(r.on_violation ?? r.ctd_on_violation_of).map((id) =>
        qualify(ns, id),
      );
    }
    const rawOverride = r.override ?? r.verdict_override;
    if (rawOverride === "ask" || rawOverride === "force_ask") {
      atom.verdict_override = rawOverride;
    }
    if (typeof r.tier === "string") {
      atom.sensitivity_tier = r.tier as SensitivityTier;
    }
    if (r.taint_escalate === true) {
      atom.taint_escalate = true;
    }
    if (r.outputs && typeof r.outputs === "object" && !Array.isArray(r.outputs)) {
      atom.decision_outputs = r.outputs as Record<string, unknown>;
    }

    atoms.push(atom);
  }

  const manifest: PackManifest = {
    schema_version: "1.0.0",
    pack_id: packId,
    version,
    title,
    description,
    provenance_mode: provenanceMode,
    version_status: versionStatus,
    ontology: "ontology.json",
    atoms: "atoms.json",
    tool_mappings: toolMappings,
    discharge_matchers: dischargeMatchers,
    ...(doc.dispatcher_tools !== undefined ? { dispatcher_tools: asStringList(doc.dispatcher_tools) } : {}),
    ...(doc.canonical_tool_prefixes !== undefined
      ? { canonical_tool_prefixes: asStringList(doc.canonical_tool_prefixes) }
      : {}),
    default_unresolved_policy: unresolvedPolicy,
    default_hit_policy: hitPolicy,
  };

  const ontology: DomainOntology = {
    schema_version: "1.0.0",
    ontology_id: `${packId}-ontology`,
    title: `${title} Ontology`,
    namespace_prefix: ns,
    namespace_iri:
      typeof doc.namespace_iri === "string" && doc.namespace_iri.trim()
        ? doc.namespace_iri.trim()
        : `https://example.org/deontic/${ns}#`,
    classes,
    trusted_issuers: trustedIssuers,
  };

  const catalog: AtomCatalog = {
    schema_version: "3.0.0",
    catalog_id: `${packId}-catalog`,
    title: `${title} Catalog`,
    provenance_mode: provenanceMode,
    provenance_authority: {
      document_name: title,
      version_status: versionStatus,
    },
    atoms,
  };

  return {
    manifest,
    ontology,
    catalogs: [catalog],
    catalog,
    tool_mappings: toolMappings,
    discharge_matchers: dischargeMatchers,
  };
}
