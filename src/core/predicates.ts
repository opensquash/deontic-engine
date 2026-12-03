import type {
  ContextPredicate,
  EvaluateRequest,
  PredicateEvalStatus,
  SensitivityTier,
} from "./types.js";
import {
  SENSITIVITY_ORDER,
  VALID_SENSITIVITY_TIERS,
} from "./types.js";

export interface PathLookupResult {
  found: boolean;
  blocked: boolean;
  value: unknown;
}

export interface PredicateEvalDetail {
  predicate: ContextPredicate;
  status: PredicateEvalStatus;
  reason?: string;
}

export interface AtomPredicatesResult {
  status: "satisfied" | "unsatisfied" | "unresolved";
  missing: string[];
  reasons: string[];
  details: PredicateEvalDetail[];
}

export const FORBIDDEN_PATH_SEGMENTS: ReadonlySet<string> = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

export const TRUST_SENSITIVE_CONTEXT_KEYS: ReadonlySet<string> = new Set([
  "sensitivity_tier",
  "taint",
  "tainted_inputs",
  "context_taint",
  "world_facts",
  "credentials",
  "observed_violations",
  "now_iso",
]);

const ARRAY_INDEX_RE = /^(?:0|[1-9]\d*)$/;
const ISO_DATE_ONLY_RE = /^(\d{4})-(\d{2})-(\d{2})$/;
const ISO_DATETIME_TZ_RE =
  /^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(?:[Zz]|([+-])(\d{2}):(\d{2}))$/;

function isLeapYear(year: number): boolean {
  return (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
}

function daysInMonth(year: number, month: number): number {
  const days = [31, isLeapYear(year) ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  return days[month - 1] ?? 0;
}

/**
 * Deterministic prototype-pollution-safe dot-path lookup.
 * Scans all path segments upfront for __proto__ / constructor / prototype.
 * Never traverses prototype chains.
 */
export function safeGetPath(obj: unknown, dotPath: string): PathLookupResult {
  if (typeof dotPath !== "string" || dotPath.length === 0) {
    return { found: false, blocked: false, value: undefined };
  }
  const segments = dotPath.split(".");
  if (segments.length === 0 || segments.some((s) => s.length === 0)) {
    return { found: false, blocked: false, value: undefined };
  }
  for (const seg of segments) {
    if (FORBIDDEN_PATH_SEGMENTS.has(seg)) {
      return { found: false, blocked: true, value: undefined };
    }
  }

  let cur: unknown = obj;
  for (const seg of segments) {
    if (cur === null || typeof cur !== "object") {
      return { found: false, blocked: false, value: undefined };
    }
    if (Array.isArray(cur)) {
      if (!ARRAY_INDEX_RE.test(seg) || !Object.hasOwn(cur, seg)) {
        return { found: false, blocked: false, value: undefined };
      }
      cur = cur[Number(seg)];
    } else {
      if (!Object.hasOwn(cur, seg)) {
        return { found: false, blocked: false, value: undefined };
      }
      cur = (cur as Record<string, unknown>)[seg];
    }
  }

  if (cur === undefined) {
    return { found: false, blocked: false, value: undefined };
  }
  return { found: true, blocked: false, value: cur };
}

function utcMsWithExactYear(
  year: number,
  monthIndex: number,
  day: number,
  hour = 0,
  minute = 0,
  second = 0,
  ms = 0,
): number {
  if (year >= 0 && year < 100) {
    const d = new Date(0);
    d.setUTCFullYear(year, monthIndex, day);
    d.setUTCHours(hour, minute, second, ms);
    return d.getTime();
  }
  return Date.UTC(year, monthIndex, day, hour, minute, second, ms);
}

/**
 * Strict RFC-3339 / ISO-8601 date parser with zero calendar rollover.
 * Accepts ONLY:
 *   - YYYY-MM-DD (interpreted as T00:00:00.000Z)
 *   - YYYY-MM-DDTHH:mm:ss(.fractional)?(Z|±HH:MM)
 * Naive datetimes without timezone offset return null.
 */
export function parseStrictIso8601(raw: unknown): number | null {
  if (typeof raw !== "string") return null;
  const s = raw.trim();
  if (s.length === 0) return null;

  const dateOnlyMatch = ISO_DATE_ONLY_RE.exec(s);
  if (dateOnlyMatch) {
    const year = Number(dateOnlyMatch[1]);
    const month = Number(dateOnlyMatch[2]);
    const day = Number(dateOnlyMatch[3]);
    if (month < 1 || month > 12) return null;
    const maxDay = daysInMonth(year, month);
    if (day < 1 || day > maxDay) return null;
    const ms = utcMsWithExactYear(year, month - 1, day, 0, 0, 0, 0);
    return Number.isFinite(ms) ? ms : null;
  }

  const dtMatch = ISO_DATETIME_TZ_RE.exec(s);
  if (!dtMatch) return null;

  const year = Number(dtMatch[1]);
  const month = Number(dtMatch[2]);
  const day = Number(dtMatch[3]);
  const hour = Number(dtMatch[4]);
  const minute = Number(dtMatch[5]);
  const second = Number(dtMatch[6]);
  const frac = dtMatch[7] ?? "";
  const tzSign = dtMatch[8];
  const tzHourStr = dtMatch[9];
  const tzMinStr = dtMatch[10];

  if (month < 1 || month > 12) return null;
  const maxDay = daysInMonth(year, month);
  if (day < 1 || day > maxDay) return null;
  if (hour < 0 || hour > 23) return null;
  if (minute < 0 || minute > 59) return null;
  if (second < 0 || second > 59) return null;

  const subMs = frac.length > 0 ? Number((frac + "000").slice(0, 3)) : 0;

  let offsetMs = 0;
  if (tzSign !== undefined && tzHourStr !== undefined && tzMinStr !== undefined) {
    const tzHour = Number(tzHourStr);
    const tzMin = Number(tzMinStr);
    if (tzHour < 0 || tzHour > 23 || tzMin < 0 || tzMin > 59) return null;
    const signMult = tzSign === "+" ? 1 : -1;
    offsetMs = signMult * (tzHour * 60 + tzMin) * 60_000;
  }

  const epochMs = utcMsWithExactYear(year, month - 1, day, hour, minute, second, subMs) - offsetMs;
  return Number.isFinite(epochMs) ? epochMs : null;
}

export const parseStrictIso8601Ms = parseStrictIso8601;

export function isValidIso8601(raw: unknown): boolean {
  return parseStrictIso8601(raw) !== null;
}

export function isValidSensitivityTier(val: unknown): val is SensitivityTier {
  return typeof val === "string" && (VALID_SENSITIVITY_TIERS as readonly string[]).includes(val);
}

export function compareSensitivity(a: SensitivityTier, b: SensitivityTier): number {
  return SENSITIVITY_ORDER[a] - SENSITIVITY_ORDER[b];
}

export function maxSensitivityTier(tiers: SensitivityTier[]): SensitivityTier {
  let max: SensitivityTier = "T0_public";
  for (const tier of tiers) {
    if (SENSITIVITY_ORDER[tier] > SENSITIVITY_ORDER[max]) {
      max = tier;
    }
  }
  return max;
}

/**
 * Extracts normalized non-clean taint tags.
 * Returns null if raw is malformed (non-string, non-boolean, non-string[]).
 */
export function extractTaintTags(raw: unknown): string[] | null {
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (trimmed === "" || trimmed === "clean") return [];
    return [trimmed];
  }
  if (typeof raw === "boolean") {
    return raw ? ["untrusted"] : [];
  }
  if (Array.isArray(raw)) {
    const tags: string[] = [];
    for (const item of raw) {
      if (typeof item !== "string") return null;
      const trimmed = item.trim();
      if (trimmed !== "" && trimmed !== "clean") {
        tags.push(trimmed);
      }
    }
    return tags;
  }
  return null;
}

export function isRequestTainted(
  req: Pick<EvaluateRequest, "taint" | "context_taint" | "tainted_inputs" | "context">,
): boolean {
  if (Object.hasOwn(req, "taint") && req.taint !== undefined) {
    const tags = extractTaintTags(req.taint);
    if (tags === null || tags.length > 0) return true;
  }
  if (Object.hasOwn(req, "context_taint") && req.context_taint !== undefined) {
    const tags = extractTaintTags(req.context_taint);
    if (tags === null || tags.length > 0) return true;
  }
  if (Object.hasOwn(req, "tainted_inputs") && req.tainted_inputs !== undefined) {
    const tags = extractTaintTags(req.tainted_inputs);
    if (tags === null || tags.length > 0) return true;
  }
  if (req.context && typeof req.context === "object" && !Array.isArray(req.context)) {
    if (Object.hasOwn(req.context, "taint") && req.context.taint !== undefined) {
      const tags = extractTaintTags(req.context.taint);
      if (tags === null || tags.length > 0) return true;
    }
    if (Object.hasOwn(req.context, "context_taint") && req.context.context_taint !== undefined) {
      const tags = extractTaintTags(req.context.context_taint);
      if (tags === null || tags.length > 0) return true;
    }
    if (Object.hasOwn(req.context, "tainted_inputs") && req.context.tainted_inputs !== undefined) {
      const tags = extractTaintTags(req.context.tainted_inputs);
      if (tags === null || tags.length > 0) return true;
    }
  }
  return false;
}

function isScalarPrimitive(val: unknown): val is string | number | boolean | null {
  if (val === null) return true;
  if (typeof val === "string" || typeof val === "boolean") return true;
  if (typeof val === "number") return Number.isFinite(val);
  return false;
}

function isFiniteNumber(val: unknown): val is number {
  return typeof val === "number" && Number.isFinite(val);
}

/**
 * Deterministic JSON serialization with sorted keys and undefined-property omission.
 */
export function stableStringify(value: unknown): string {
  if (value === undefined) return "null";
  if (value === null || typeof value === "boolean" || typeof value === "string") {
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    return Number.isFinite(value) ? JSON.stringify(value) : "null";
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => (item === undefined ? "null" : stableStringify(item))).join(",")}]`;
  }
  if (typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj)
      .filter((k) => obj[k] !== undefined)
      .sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${stableStringify(obj[k])}`).join(",")}}`;
  }
  return "null";
}

export interface PredicateFallbackTopLevel {
  taint?: unknown;
  context_taint?: unknown;
  tainted_inputs?: unknown;
  sensitivity_tier?: unknown;
}

function isNonCleanTaintSignal(raw: unknown): boolean {
  if (raw === undefined) return false;
  const tags = extractTaintTags(raw);
  return tags === null || tags.length > 0;
}

export function evaluateContextPredicate(
  predicate: ContextPredicate,
  context: Record<string, unknown> | undefined,
  fallbackTopLevel?: PredicateFallbackTopLevel,
): PredicateEvalDetail {
  const safeContext =
    context && typeof context === "object" && !Array.isArray(context) ? context : {};

  let lookup = safeGetPath(safeContext, predicate.field);

  if (!lookup.blocked) {
    if (
      predicate.field === "sensitivity_tier" &&
      fallbackTopLevel?.sensitivity_tier !== undefined
    ) {
      const topTier = fallbackTopLevel.sensitivity_tier;
      if (!isValidSensitivityTier(topTier)) {
        lookup = { found: true, blocked: false, value: topTier };
      } else if (lookup.found && isValidSensitivityTier(lookup.value)) {
        lookup = {
          found: true,
          blocked: false,
          value: maxSensitivityTier([topTier, lookup.value]),
        };
      } else {
        lookup = { found: true, blocked: false, value: topTier };
      }
    } else if (
      predicate.field === "taint" ||
      predicate.field === "context_taint" ||
      predicate.field === "tainted_inputs"
    ) {
      const authTaint = fallbackTopLevel?.taint;
      const authCtxTaint = fallbackTopLevel?.context_taint;
      const authInputs = fallbackTopLevel?.tainted_inputs;
      const ctxTaint = Object.hasOwn(safeContext, "taint") ? safeContext.taint : undefined;
      const ctxContextTaint = Object.hasOwn(safeContext, "context_taint")
        ? safeContext.context_taint
        : undefined;
      const ctxInputs = Object.hasOwn(safeContext, "tainted_inputs")
        ? safeContext.tainted_inputs
        : undefined;
      const allCandidates = [
        authTaint,
        authCtxTaint,
        authInputs,
        ctxTaint,
        ctxContextTaint,
        ctxInputs,
      ];

      if (predicate.op === "taint_includes") {
        let malformedCandidate: unknown = undefined;
        let hasMalformed = false;
        const merged: string[] = [];
        let hasAnyDefined = false;

        for (const candidate of allCandidates) {
          if (candidate === undefined) continue;
          hasAnyDefined = true;
          const tags = extractTaintTags(candidate);
          if (tags === null) {
            if (!hasMalformed) {
              hasMalformed = true;
              malformedCandidate = candidate;
            }
          } else {
            merged.push(...tags);
          }
        }

        if (hasMalformed) {
          lookup = { found: true, blocked: false, value: malformedCandidate };
        } else if (hasAnyDefined) {
          lookup = { found: true, blocked: false, value: [...new Set(merged)] };
        }
      } else if (predicate.field === "taint" || predicate.field === "context_taint") {
        if (allCandidates.some(isNonCleanTaintSignal)) {
          lookup = { found: true, blocked: false, value: "untrusted" };
        } else {
          const chosen =
            predicate.field === "taint"
              ? authTaint !== undefined
                ? authTaint
                : ctxTaint
              : authCtxTaint !== undefined
                ? authCtxTaint
                : ctxContextTaint;
          if (chosen !== undefined) {
            lookup = { found: true, blocked: false, value: chosen };
          }
        }
      } else {
        if (allCandidates.some(isNonCleanTaintSignal)) {
          const mergedTags: string[] = [];
          for (const candidate of allCandidates) {
            if (candidate === undefined) continue;
            const tags = extractTaintTags(candidate);
            if (tags !== null && tags.length > 0) {
              mergedTags.push(...tags);
            }
          }
          lookup = {
            found: true,
            blocked: false,
            value:
              mergedTags.length > 0 ? [...new Set([...mergedTags, "untrusted"])] : ["untrusted"],
          };
        } else {
          const chosen = authInputs !== undefined ? authInputs : ctxInputs;
          if (chosen !== undefined) {
            lookup = { found: true, blocked: false, value: chosen };
          }
        }
      }
    }
  }

  if (lookup.blocked) {
    return {
      predicate,
      status: "unknown",
      reason: `blocked_prototype_path:${predicate.field}`,
    };
  }

  if (!lookup.found) {
    if (predicate.missing_policy === "false") {
      return { predicate, status: false, reason: "missing_field_policy_false" };
    }
    return { predicate, status: "unknown", reason: "missing_field_unresolved" };
  }

  const actual = lookup.value;
  const expected = predicate.value;

  if (actual === null && predicate.op !== "eq" && predicate.op !== "neq" && predicate.op !== "in") {
    if (predicate.missing_policy === "false") {
      return { predicate, status: false, reason: "null_field_policy_false" };
    }
    return { predicate, status: "unknown", reason: "null_field_unresolved" };
  }

  switch (predicate.op) {
    case "eq": {
      if (!isScalarPrimitive(actual) || !isScalarPrimitive(expected)) {
        return { predicate, status: "unknown", reason: "non_scalar_eq" };
      }
      return { predicate, status: actual === expected };
    }
    case "neq": {
      if (!isScalarPrimitive(actual) || !isScalarPrimitive(expected)) {
        return { predicate, status: "unknown", reason: "non_scalar_neq" };
      }
      return { predicate, status: actual !== expected };
    }
    case "gt":
    case "gte":
    case "lt":
    case "lte": {
      if (!isFiniteNumber(actual) || !isFiniteNumber(expected)) {
        return { predicate, status: "unknown", reason: `non_numeric_${predicate.op}` };
      }
      if (predicate.op === "gt") return { predicate, status: actual > expected };
      if (predicate.op === "gte") return { predicate, status: actual >= expected };
      if (predicate.op === "lt") return { predicate, status: actual < expected };
      return { predicate, status: actual <= expected };
    }
    case "in": {
      if (!isScalarPrimitive(actual) || !Array.isArray(expected)) {
        return { predicate, status: "unknown", reason: "invalid_in_operands" };
      }
      return { predicate, status: expected.includes(actual) };
    }
    case "contains": {
      if (typeof actual === "string") {
        if (typeof expected !== "string") {
          return { predicate, status: "unknown", reason: "invalid_string_contains_expected" };
        }
        return { predicate, status: actual.includes(expected) };
      }
      if (Array.isArray(actual)) {
        if (!isScalarPrimitive(expected)) {
          return { predicate, status: "unknown", reason: "invalid_array_contains_expected" };
        }
        return { predicate, status: actual.includes(expected) };
      }
      return { predicate, status: "unknown", reason: "invalid_contains_actual" };
    }
    case "date_before":
    case "date_after":
    case "date_on_or_before":
    case "date_on_or_after": {
      const actualMs = parseStrictIso8601(actual);
      const expectedMs = parseStrictIso8601(expected);
      if (actualMs === null || expectedMs === null) {
        return { predicate, status: "unknown", reason: `invalid_iso8601_${predicate.op}` };
      }
      if (predicate.op === "date_before") return { predicate, status: actualMs < expectedMs };
      if (predicate.op === "date_after") return { predicate, status: actualMs > expectedMs };
      if (predicate.op === "date_on_or_before") return { predicate, status: actualMs <= expectedMs };
      return { predicate, status: actualMs >= expectedMs };
    }
    case "taint_includes": {
      const tags = extractTaintTags(actual);
      if (tags === null) {
        return { predicate, status: "unknown", reason: "invalid_taint_actual" };
      }
      if (typeof expected === "string") {
        return { predicate, status: tags.includes(expected) };
      }
      if (Array.isArray(expected) && expected.every((v) => typeof v === "string")) {
        return { predicate, status: expected.some((v) => tags.includes(v)) };
      }
      return { predicate, status: "unknown", reason: "invalid_taint_expected" };
    }
    case "sensitivity_at_least": {
      if (!isValidSensitivityTier(actual) || !isValidSensitivityTier(expected)) {
        return { predicate, status: "unknown", reason: "invalid_sensitivity_tier" };
      }
      return { predicate, status: SENSITIVITY_ORDER[actual] >= SENSITIVITY_ORDER[expected] };
    }
    default:
      return { predicate, status: "unknown", reason: "unknown_predicate_op" };
  }
}

export function evaluateAtomPredicates(
  predicates: ContextPredicate[] | undefined,
  context: Record<string, unknown> | undefined,
  fallbackTopLevel?: PredicateFallbackTopLevel,
): AtomPredicatesResult {
  if (!Array.isArray(predicates) || predicates.length === 0) {
    return { status: "satisfied", missing: [], reasons: [], details: [] };
  }
  const missing: string[] = [];
  const reasons: string[] = [];
  const details: PredicateEvalDetail[] = [];
  let explicitlyFalse = false;

  for (const pred of predicates) {
    const detail = evaluateContextPredicate(pred, context, fallbackTopLevel);
    details.push(detail);
    if (detail.status === false) {
      explicitlyFalse = true;
    } else if (detail.status === "unknown") {
      missing.push(`context:${pred.field}`);
      if (detail.reason) {
        reasons.push(detail.reason);
      }
    }
  }

  if (explicitlyFalse) {
    return { status: "unsatisfied", missing: [], reasons, details };
  }
  if (missing.length > 0) {
    return { status: "unresolved", missing, reasons, details };
  }
  return { status: "satisfied", missing: [], reasons, details };
}

export interface PredicateSynthesisResult {
  ok: boolean;
  context: Record<string, unknown>;
  reason?: string;
  algebraically_disjoint?: boolean;
  invalid_predicate?: boolean;
}

export interface AlgebraicDisjointnessResult {
  disjoint: boolean;
  field?: string;
  reason?: string;
}

const ARRAY_INDEX_SEGMENT_RE = /^(?:0|[1-9]\d*)$/;
const MAX_ISO_YEAR4_MS = Date.UTC(9999, 11, 31, 23, 59, 59, 999);
// Date.UTC maps years 0-99 to 1900-1999; use the exact-year helper so year 0000 is the true floor.
const MIN_ISO_YEAR4_MS = utcMsWithExactYear(0, 0, 1, 0, 0, 0, 0);
/** Hard cap on synthesized array indices; prevents sparse-array OOM from paths like `items.50000000`. */
export const MAX_SYNTH_ARRAY_INDEX = 1024;

function assignPathInto(
  target: Record<string, unknown>,
  field: string,
  value: unknown,
): boolean {
  const parts = field.split(".");
  if (
    parts.length === 0 ||
    parts.some((p) => p.length === 0 || FORBIDDEN_PATH_SEGMENTS.has(p))
  ) {
    return false;
  }
  let cur: Record<string, unknown> | unknown[] = target;
  for (let i = 0; i < parts.length - 1; i++) {
    const seg = parts[i]!;
    const nextSeg = parts[i + 1]!;
    const nextWantsArray = ARRAY_INDEX_SEGMENT_RE.test(nextSeg);
    if (Array.isArray(cur)) {
      const idx = Number(seg);
      if (!Number.isInteger(idx) || idx < 0 || idx > MAX_SYNTH_ARRAY_INDEX) return false;
      const existing = cur[idx];
      if (nextWantsArray) {
        if (!Array.isArray(existing)) {
          cur[idx] = [];
          if (existing !== undefined && !cur.includes(existing)) {
            cur.push(existing);
          }
        }
      } else if (!existing || typeof existing !== "object" || Array.isArray(existing)) {
        cur[idx] = {};
        if (existing !== undefined && !cur.includes(existing)) {
          cur.push(existing);
        }
      }
      cur = cur[idx] as Record<string, unknown> | unknown[];
    } else {
      const existing = Object.hasOwn(cur, seg) ? cur[seg] : undefined;
      if (nextWantsArray) {
        if (!Array.isArray(existing)) cur[seg] = [];
      } else if (!existing || typeof existing !== "object" || Array.isArray(existing)) {
        cur[seg] = {};
      }
      cur = cur[seg] as Record<string, unknown> | unknown[];
    }
  }
  const leaf = parts[parts.length - 1]!;
  if (Array.isArray(cur)) {
    const idx = Number(leaf);
    if (!Number.isInteger(idx) || idx < 0 || idx > MAX_SYNTH_ARRAY_INDEX) return false;
    const displaced = cur[idx];
    cur[idx] = value;
    if (displaced !== undefined && displaced !== value && !cur.includes(displaced)) {
      cur.push(displaced);
    }
  } else {
    cur[leaf] = value;
  }
  return true;
}

function safeIsoFromMs(ms: number): string | null {
  if (!Number.isFinite(ms) || ms < MIN_ISO_YEAR4_MS || ms > MAX_ISO_YEAR4_MS) {
    return null;
  }
  const iso = new Date(ms).toISOString();
  return parseStrictIso8601(iso) !== null ? iso : null;
}

function analyzeFieldPredicatesAlgebraic(
  field: string,
  fieldPreds: readonly ContextPredicate[],
): {
  disjoint: boolean;
  reason?: string;
  hasNumeric: boolean;
  numLow: number;
  numLowInc: boolean;
  numHigh: number;
  numHighInc: boolean;
  hasDate: boolean;
  dateLow: number;
  dateLowInc: boolean;
  dateHigh: number;
  dateHighInc: boolean;
  hasSensitivity: boolean;
  minSensitivityOrder: number;
  eqValues: unknown[];
  neqValues: unknown[];
  inSets: unknown[][];
  taintTags: string[];
  containsItems: unknown[];
  invalidReason?: string;
} {
  let hasNumeric = false;
  let numLow = -Infinity;
  let numLowInc = false;
  let numHigh = Infinity;
  let numHighInc = false;

  let hasDate = false;
  let dateLow = -Infinity;
  let dateLowInc = false;
  let dateHigh = Infinity;
  let dateHighInc = false;

  let hasSensitivity = false;
  let minSensitivityOrder = -1;
  const eqValues: unknown[] = [];
  const neqValues: unknown[] = [];
  const inSets: unknown[][] = [];
  const taintTags: string[] = [];
  const containsItems: unknown[] = [];
  let invalidReason: string | undefined;

  const isMatchableTaintTag = (v: unknown): v is string =>
    typeof v === "string" && v.length > 0 && v === v.trim() && v !== "clean";

  for (const pred of fieldPreds) {
    switch (pred.op) {
      case "eq":
        if (!isScalarPrimitive(pred.value)) {
          invalidReason ??= `Non-scalar 'eq' operand on ${field}`;
          break;
        }
        eqValues.push(pred.value);
        break;
      case "neq":
        if (!isScalarPrimitive(pred.value)) {
          invalidReason ??= `Non-scalar 'neq' operand on ${field}`;
          break;
        }
        neqValues.push(pred.value);
        break;
      case "in": {
        if (!Array.isArray(pred.value)) {
          invalidReason ??= `Non-array 'in' operand on ${field}`;
          break;
        }
        if (pred.value.length === 0) {
          return {
            disjoint: true,
            reason: `Empty 'in' value array on ${field}`,
            hasNumeric,
            numLow,
            numLowInc,
            numHigh,
            numHighInc,
            hasDate,
            dateLow,
            dateLowInc,
            dateHigh,
            dateHighInc,
            hasSensitivity,
            minSensitivityOrder,
            eqValues,
            neqValues,
            inSets,
            taintTags,
            containsItems,
          };
        }
        const scalarItems = pred.value.filter((v) => isScalarPrimitive(v));
        if (scalarItems.length === 0) {
          invalidReason ??= `Non-scalar-only 'in' operand on ${field}`;
          break;
        }
        inSets.push(scalarItems);
        break;
      }
      case "gt":
      case "gte":
      case "lt":
      case "lte": {
        if (typeof pred.value !== "number" || !Number.isFinite(pred.value)) {
          invalidReason ??= `Non-numeric bound on ${field}`;
          break;
        }
        hasNumeric = true;
        const v = pred.value;
        if (pred.op === "gt") {
          if (v > numLow || (v === numLow && numLowInc)) {
            numLow = v;
            numLowInc = false;
          }
        } else if (pred.op === "gte") {
          if (v > numLow) {
            numLow = v;
            numLowInc = true;
          }
        } else if (pred.op === "lt") {
          if (v < numHigh || (v === numHigh && numHighInc)) {
            numHigh = v;
            numHighInc = false;
          }
        } else {
          if (v < numHigh) {
            numHigh = v;
            numHighInc = true;
          }
        }
        break;
      }
      case "date_before":
      case "date_on_or_before":
      case "date_after":
      case "date_on_or_after": {
        const ms = parseStrictIso8601(pred.value);
        if (ms === null) {
          invalidReason ??= `Invalid date on ${field}`;
          break;
        }
        hasDate = true;
        if (pred.op === "date_after") {
          if (ms > dateLow || (ms === dateLow && dateLowInc)) {
            dateLow = ms;
            dateLowInc = false;
          }
        } else if (pred.op === "date_on_or_after") {
          if (ms > dateLow) {
            dateLow = ms;
            dateLowInc = true;
          }
        } else if (pred.op === "date_before") {
          if (ms < dateHigh || (ms === dateHigh && dateHighInc)) {
            dateHigh = ms;
            dateHighInc = false;
          }
        } else {
          if (ms < dateHigh) {
            dateHigh = ms;
            dateHighInc = true;
          }
        }
        break;
      }
      case "taint_includes":
        if (typeof pred.value === "string") {
          if (isMatchableTaintTag(pred.value)) {
            taintTags.push(pred.value);
          } else {
            invalidReason ??= `Unmatchable 'taint_includes' tag on ${field}`;
          }
        } else if (Array.isArray(pred.value) && pred.value.every((v) => typeof v === "string")) {
          // extractTaintTags trims and drops empty/"clean" tags, so only exact trimmed tags can match.
          const validTag = pred.value.find((v) => isMatchableTaintTag(v));
          if (validTag !== undefined) {
            taintTags.push(validTag);
          } else {
            invalidReason ??= `Unmatchable 'taint_includes' array on ${field}`;
          }
        } else {
          invalidReason ??= `Invalid 'taint_includes' operand on ${field}`;
        }
        break;
      case "contains":
        if (!isScalarPrimitive(pred.value)) {
          invalidReason ??= `Non-scalar 'contains' operand on ${field}`;
          break;
        }
        containsItems.push(pred.value);
        break;
      case "sensitivity_at_least":
        if (!isValidSensitivityTier(pred.value)) {
          invalidReason ??= `Invalid sensitivity tier on ${field}`;
          break;
        }
        hasSensitivity = true;
        if (SENSITIVITY_ORDER[pred.value] > minSensitivityOrder) {
          minSensitivityOrder = SENSITIVITY_ORDER[pred.value];
        }
        break;
      default:
        invalidReason ??= `Unsupported predicate op: ${String(pred.op)}`;
        break;
    }
  }

  // Exact algebraic disjointness proofs
  if (hasNumeric && (numLow > numHigh || (numLow === numHigh && (!numLowInc || !numHighInc)))) {
    return {
      disjoint: true,
      reason: `Unsatisfiable numeric range on ${field}`,
      hasNumeric,
      numLow,
      numLowInc,
      numHigh,
      numHighInc,
      hasDate,
      dateLow,
      dateLowInc,
      dateHigh,
      dateHighInc,
      hasSensitivity,
      minSensitivityOrder,
      eqValues,
      neqValues,
      inSets,
      taintTags,
      containsItems,
    };
  }
  if (hasDate && (dateLow > dateHigh || (dateLow === dateHigh && (!dateLowInc || !dateHighInc)))) {
    return {
      disjoint: true,
      reason: `Unsatisfiable date range on ${field}`,
      hasNumeric,
      numLow,
      numLowInc,
      numHigh,
      numHighInc,
      hasDate,
      dateLow,
      dateLowInc,
      dateHigh,
      dateHighInc,
      hasSensitivity,
      minSensitivityOrder,
      eqValues,
      neqValues,
      inSets,
      taintTags,
      containsItems,
    };
  }

  const fitsNumeric = (v: unknown): boolean => {
    if (!hasNumeric) return true;
    if (typeof v !== "number" || !Number.isFinite(v)) return false;
    if (numLowInc ? v < numLow : v <= numLow) return false;
    if (numHighInc ? v > numHigh : v >= numHigh) return false;
    return true;
  };
  const fitsDate = (v: unknown): boolean => {
    if (!hasDate) return true;
    const ms = parseStrictIso8601(v);
    if (ms === null) return false;
    if (dateLowInc ? ms < dateLow : ms <= dateLow) return false;
    if (dateHighInc ? ms > dateHigh : ms >= dateHigh) return false;
    return true;
  };
  const fitsSensitivity = (v: unknown): boolean => {
    if (!hasSensitivity) return true;
    if (!isValidSensitivityTier(v)) return false;
    return SENSITIVITY_ORDER[v] >= minSensitivityOrder;
  };

  if (eqValues.length > 0) {
    const first = eqValues[0];
    for (let i = 1; i < eqValues.length; i++) {
      if (eqValues[i] !== first) {
        return {
          disjoint: true,
          reason: `Contradictory equality constraints on ${field}`,
          hasNumeric,
          numLow,
          numLowInc,
          numHigh,
          numHighInc,
          hasDate,
          dateLow,
          dateLowInc,
          dateHigh,
          dateHighInc,
          hasSensitivity,
          minSensitivityOrder,
          eqValues,
          neqValues,
          inSets,
          taintTags,
          containsItems,
        };
      }
    }
    if (
      neqValues.includes(first) ||
      inSets.some((arr) => !arr.includes(first)) ||
      !fitsNumeric(first) ||
      !fitsDate(first) ||
      !fitsSensitivity(first)
    ) {
      return {
        disjoint: true,
        reason: `Equality value conflicts with other constraints on ${field}`,
        hasNumeric,
        numLow,
        numLowInc,
        numHigh,
        numHighInc,
        hasDate,
        dateLow,
        dateLowInc,
        dateHigh,
        dateHighInc,
        hasSensitivity,
        minSensitivityOrder,
        eqValues,
        neqValues,
        inSets,
        taintTags,
        containsItems,
      };
    }
  }

  if (inSets.length > 0) {
    const surviving = inSets[0]!.filter(
      (v) =>
        inSets.every((arr) => arr.includes(v)) &&
        !neqValues.includes(v) &&
        fitsNumeric(v) &&
        fitsDate(v) &&
        fitsSensitivity(v),
    );
    if (surviving.length === 0) {
      return {
        disjoint: true,
        reason: `Empty feasible set across 'in' constraints on ${field}`,
        hasNumeric,
        numLow,
        numLowInc,
        numHigh,
        numHighInc,
        hasDate,
        dateLow,
        dateLowInc,
        dateHigh,
        dateHighInc,
        hasSensitivity,
        minSensitivityOrder,
        eqValues,
        neqValues,
        inSets,
        taintTags,
        containsItems,
      };
    }
  }

  if (hasSensitivity) {
    const feasibleTiers = VALID_SENSITIVITY_TIERS.filter(
      (t) => SENSITIVITY_ORDER[t] >= minSensitivityOrder && !neqValues.includes(t),
    );
    if (feasibleTiers.length === 0) {
      return {
        disjoint: true,
        reason: `No feasible sensitivity tier remains on ${field}`,
        hasNumeric,
        numLow,
        numLowInc,
        numHigh,
        numHighInc,
        hasDate,
        dateLow,
        dateLowInc,
        dateHigh,
        dateHighInc,
        hasSensitivity,
        minSensitivityOrder,
        eqValues,
        neqValues,
        inSets,
        taintTags,
        containsItems,
      };
    }
  }

  return {
    disjoint: false,
    ...(invalidReason !== undefined ? { invalidReason } : {}),
    hasNumeric,
    numLow,
    numLowInc,
    numHigh,
    numHighInc,
    hasDate,
    dateLow,
    dateLowInc,
    dateHigh,
    dateHighInc,
    hasSensitivity,
    minSensitivityOrder,
    eqValues,
    neqValues,
    inSets,
    taintTags,
    containsItems,
  };
}

export function arePredicatesAlgebraicallyDisjoint(
  predicates: ContextPredicate[] | undefined,
): AlgebraicDisjointnessResult {
  if (!Array.isArray(predicates) || predicates.length === 0) {
    return { disjoint: false };
  }
  const byField = new Map<string, ContextPredicate[]>();
  for (const pred of predicates) {
    if (typeof pred.field !== "string" || pred.field.length === 0) continue;
    const list = byField.get(pred.field);
    if (list) list.push(pred);
    else byField.set(pred.field, [pred]);
  }
  for (const [field, fieldPreds] of byField.entries()) {
    const analysis = analyzeFieldPredicatesAlgebraic(field, fieldPreds);
    if (analysis.disjoint) {
      return { disjoint: true, field, reason: analysis.reason };
    }
  }
  return { disjoint: false };
}

export function synthesizeContextForPredicates(
  predicates: ContextPredicate[] | undefined,
): PredicateSynthesisResult {
  const ctx: Record<string, unknown> = {};
  if (!Array.isArray(predicates) || predicates.length === 0) {
    return { ok: true, context: ctx };
  }

  let firstBlockedFieldError: string | undefined;
  const byField = new Map<string, ContextPredicate[]>();
  for (const pred of predicates) {
    if (typeof pred.field !== "string" || pred.field.length === 0) {
      firstBlockedFieldError ??= "Empty predicate field";
      continue;
    }
    const parts = pred.field.split(".");
    if (parts.some((p) => p.length === 0 || FORBIDDEN_PATH_SEGMENTS.has(p))) {
      firstBlockedFieldError ??= `Blocked path: ${pred.field}`;
      continue;
    }
    const list = byField.get(pred.field);
    if (list) list.push(pred);
    else byField.set(pred.field, [pred]);
  }

  // Sort parent paths before child paths (shorter segment count first) so array/object parents never clobber children.
  const sortedFields = [...byField.entries()].sort((a, b) => {
    const depthDiff = a[0].split(".").length - b[0].split(".").length;
    return depthDiff !== 0 ? depthDiff : a[0].localeCompare(b[0]);
  });

  // Full algebraic pre-pass across all fields so an earlier invalid/unwitnessed field never masks
  // a provably disjoint contradiction on a later field.
  const analyses = new Map<string, ReturnType<typeof analyzeFieldPredicatesAlgebraic>>();
  let firstInvalidReason: string | undefined;
  for (const [field, fieldPreds] of sortedFields) {
    const analysis = analyzeFieldPredicatesAlgebraic(field, fieldPreds);
    if (analysis.disjoint) {
      return {
        ok: false,
        context: ctx,
        reason: analysis.reason ?? `Unsatisfiable predicates on '${field}'`,
        algebraically_disjoint: true,
      };
    }
    if (analysis.invalidReason !== undefined) {
      firstInvalidReason ??= analysis.invalidReason;
    }
    analyses.set(field, analysis);
  }

  if (firstBlockedFieldError !== undefined) {
    return {
      ok: false,
      context: ctx,
      reason: firstBlockedFieldError,
      invalid_predicate: true,
    };
  }
  if (firstInvalidReason !== undefined) {
    return {
      ok: false,
      context: ctx,
      reason: firstInvalidReason,
      invalid_predicate: true,
    };
  }

  for (const [field, fieldPreds] of sortedFields) {
    const analysis = analyses.get(field)!;

    const candidates: unknown[] = [];
    for (const v of analysis.eqValues) candidates.push(v);
    for (const arr of analysis.inSets) {
      for (const v of arr) candidates.push(v);
    }

    if (analysis.hasNumeric) {
      const { numLow, numLowInc, numHigh, numHighInc } = analysis;
      const maxOffsets = fieldPreds.length + 2;
      const pushFinite = (val: number): void => {
        if (Number.isFinite(val)) candidates.push(val);
      };
      if (numLow !== -Infinity && numHigh !== Infinity) {
        if (numLowInc) pushFinite(numLow);
        if (numHighInc) pushFinite(numHigh);
        // Overflow-safe midpoint & interior interpolation across full [-MAX_VALUE, +MAX_VALUE] range
        const span = numHigh - numLow;
        const mid = Number.isFinite(span) ? numLow + span / 2 : numLow / 2 + numHigh / 2;
        pushFinite(mid);
        for (let step = 1; step <= maxOffsets; step++) {
          const t = step / (maxOffsets + 1);
          const frac = Number.isFinite(span)
            ? numLow + span * t
            : numLow * (1 - t) + numHigh * t;
          pushFinite(frac);
          const intCand = Math.floor(numLow) + step;
          if (intCand > numLow && intCand < numHigh) pushFinite(intCand);
        }
      } else if (numLow !== -Infinity) {
        if (numLowInc) pushFinite(numLow);
        const ulpBase = Math.max(1, Math.abs(numLow) * 1e-12);
        for (let step = 1; step <= maxOffsets; step++) {
          pushFinite(numLow + step);
          pushFinite(numLow + ulpBase * step);
        }
        pushFinite(numLow + 0.5);
        pushFinite(numLow * 1.0001 + 1);
        pushFinite(Number.MAX_VALUE);
      } else if (numHigh !== Infinity) {
        if (numHighInc) pushFinite(numHigh);
        const ulpBase = Math.max(1, Math.abs(numHigh) * 1e-12);
        for (let step = 1; step <= maxOffsets; step++) {
          pushFinite(numHigh - step);
          pushFinite(numHigh - ulpBase * step);
        }
        pushFinite(numHigh - 0.5);
        pushFinite(numHigh * 0.9999 - 1);
        pushFinite(-Number.MAX_VALUE);
      }
    }

    if (analysis.hasDate) {
      const { dateLow, dateLowInc, dateHigh, dateHighInc } = analysis;
      const maxOffsets = fieldPreds.length + 2;
      const pushDate = (ms: number): void => {
        const iso = safeIsoFromMs(ms);
        if (iso !== null) candidates.push(iso);
      };
      if (dateLow !== -Infinity && dateHigh !== Infinity) {
        if (dateLowInc) pushDate(dateLow);
        if (dateHighInc) pushDate(dateHigh);
        const mid = Math.floor(dateLow + (dateHigh - dateLow) / 2);
        pushDate(mid);
        for (let step = 1; step <= maxOffsets; step++) {
          const interp = Math.floor(dateLow + ((dateHigh - dateLow) * step) / (maxOffsets + 1));
          pushDate(interp);
        }
      } else if (dateLow !== -Infinity) {
        if (dateLowInc) pushDate(dateLow);
        pushDate(dateLow + 86_400_000);
        for (let step = 1; step <= maxOffsets; step++) {
          pushDate(dateLow + step * 1000);
        }
        // Sub-second steps for timestamps close to 9999-12-31T23:59:59.999Z
        pushDate(dateLow + 500);
        pushDate(dateLow + 1);
      } else if (dateHigh !== Infinity) {
        if (dateHighInc) pushDate(dateHigh);
        pushDate(dateHigh - 86_400_000);
        for (let step = 1; step <= maxOffsets; step++) {
          pushDate(dateHigh - step * 1000);
        }
        pushDate(dateHigh - 500);
        pushDate(dateHigh - 1);
      }
    }

    if (analysis.hasSensitivity) {
      for (let idx = VALID_SENSITIVITY_TIERS.length - 1; idx >= 0; idx--) {
        candidates.push(VALID_SENSITIVITY_TIERS[idx]!);
      }
    }

    if (analysis.taintTags.length > 0) {
      const uniqueTags = [...new Set(analysis.taintTags)];
      candidates.push(uniqueTags);
      if (uniqueTags.length === 1) {
        candidates.push(uniqueTags[0]);
      }
    }

    if (analysis.containsItems.length > 0) {
      const hasNumericChild = sortedFields.some(([otherField]) => {
        if (!otherField.startsWith(`${field}.`)) return false;
        const remainder = otherField.slice(field.length + 1).split(".")[0] ?? "";
        return ARRAY_INDEX_SEGMENT_RE.test(remainder);
      });
      if (!hasNumericChild && analysis.containsItems.every((v) => typeof v === "string")) {
        const strs = analysis.containsItems as string[];
        const joinedSpace = strs.join(" ");
        const joinedTight = strs.join("");
        candidates.push(joinedSpace, joinedTight);
        for (let k = 0; k < fieldPreds.length + 2; k++) {
          candidates.push(`${joinedSpace}_synth_${k}`);
          candidates.push(`_synth_${k}_${joinedSpace}`);
        }
      }
      candidates.push([...analysis.containsItems]);
    }

    // Taint-specific clean candidates (needed for e.g. taint neq "untrusted" + taint neq false)
    if (field === "taint" || field === "context_taint" || field === "tainted_inputs") {
      candidates.push("clean", "", []);
    }

    // Fallback sentinels for neq-only or general exclusions
    candidates.push("invalid_sentinel", "other_sentinel");
    for (let k = 0; k < fieldPreds.length + 2; k++) {
      candidates.push(`__synth_sentinel_${k}__`);
      candidates.push(k);
    }
    candidates.push(-1, true, false);

    let chosen: unknown = undefined;
    let found = false;
    for (const cand of candidates) {
      const testCtx: Record<string, unknown> = {};
      if (!assignPathInto(testCtx, field, cand)) {
        return { ok: false, context: ctx, reason: `Blocked path: ${field}` };
      }
      if (evaluateAtomPredicates(fieldPreds, testCtx).status === "satisfied") {
        chosen = cand;
        found = true;
        break;
      }
    }

    if (!found) {
      return {
        ok: false,
        context: ctx,
        reason: `Unsatisfiable or conflicting predicates on '${field}'`,
      };
    }

    if (!assignPathInto(ctx, field, chosen)) {
      return { ok: false, context: ctx, reason: `Blocked path: ${field}` };
    }
  }

  const selfCheck = evaluateAtomPredicates(predicates, ctx);
  if (selfCheck.status !== "satisfied") {
    return {
      ok: false,
      context: ctx,
      reason: `Context predicates did not self-satisfy (status=${selfCheck.status})`,
    };
  }

  return { ok: true, context: ctx };
}
