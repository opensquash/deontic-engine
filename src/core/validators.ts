import { compileSafeRegex, isRegexSafe } from "./ontology.js";
import { FORBIDDEN_PATH_SEGMENTS, safeGetPath, stableStringify } from "./predicates.js";
import type {
  AtomCatalog,
  DeclarativeValidatorRule,
  DeonticAtom,
  ProvenanceMode,
  ValidationIssue,
  ValidationSeverity,
} from "./types.js";
import { VALID_MODALITIES, VALID_PROVENANCE_MODES } from "./types.js";

export interface DeclarativeValidatorOptions {
  packId?: string;
  defaultProvenanceMode?: ProvenanceMode;
}

const DEFAULT_ATOM_TEXT_FIELDS: readonly string[] = [
  "id",
  "source_doc",
  "pin_cite",
  "actor",
  "trigger_condition",
  "required_state",
  "verbatim_quote",
  "rationale",
  "observable_probe",
  "check_probe",
  "version_delta_note",
  "reciprocal_binding.note",
  "target_action_class",
  "target_resource_class",
  "trusted_issuer_role",
  "required_facts",
  "external_doc_refs",
  "internal_atom_refs",
];

function hasForbiddenPathSegment(dotPath: string): boolean {
  if (typeof dotPath !== "string" || dotPath.trim().length === 0) {
    return true;
  }
  const segments = dotPath.split(".");
  if (segments.length === 0 || segments.some((s) => s.length === 0)) {
    return true;
  }
  return segments.some((s) => FORBIDDEN_PATH_SEGMENTS.has(s));
}

function isEmptyOrBlockedPath(dotPath: unknown): { invalid: boolean; blocked: boolean } {
  if (typeof dotPath !== "string" || dotPath.trim().length === 0) {
    return { invalid: true, blocked: false };
  }
  const segments = dotPath.split(".");
  if (segments.length === 0 || segments.some((s) => s.length === 0)) {
    return { invalid: true, blocked: false };
  }
  if (segments.some((s) => FORBIDDEN_PATH_SEGMENTS.has(s))) {
    return { invalid: true, blocked: true };
  }
  return { invalid: false, blocked: false };
}

function extractTextValues(val: unknown): string[] {
  if (val === null || val === undefined) {
    return [];
  }
  if (typeof val === "string") {
    return [val];
  }
  if (typeof val === "number" || typeof val === "boolean") {
    return [String(val)];
  }
  if (Array.isArray(val)) {
    const out: string[] = [];
    for (const item of val) {
      out.push(...extractTextValues(item));
    }
    return out;
  }
  if (typeof val === "object") {
    return [stableStringify(val)];
  }
  return [];
}

function isFieldPresent(val: unknown): boolean {
  if (val === undefined || val === null) {
    return false;
  }
  if (typeof val === "string") {
    return val.trim().length > 0;
  }
  if (Array.isArray(val)) {
    return val.length > 0;
  }
  if (typeof val === "boolean" || typeof val === "number") {
    return true;
  }
  if (typeof val === "object") {
    return Object.keys(val).length > 0;
  }
  return false;
}

function valuesEqual(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (typeof a === "object" && a !== null && typeof b === "object" && b !== null) {
    return stableStringify(a) === stableStringify(b);
  }
  return false;
}

function checkRuleIntegrity(
  rule: DeclarativeValidatorRule,
  packId?: string,
): { valid: boolean; issues: ValidationIssue[] } {
  const issues: ValidationIssue[] = [];
  const emitInvalid = (code: string, message: string): void => {
    issues.push({
      severity: "error",
      code,
      pack_id: packId,
      message,
    });
  };

  if (!rule || typeof rule !== "object" || Array.isArray(rule)) {
    emitInvalid("INVALID_VALIDATOR_RULE", "Declarative validator rule must be a plain object.");
    return { valid: false, issues };
  }

  const ruleObj = rule as unknown as Record<string, unknown>;
  const ruleId = typeof ruleObj.id === "string" ? ruleObj.id.trim() : "";
  if (ruleId.length === 0) {
    emitInvalid("INVALID_VALIDATOR_RULE", "Declarative validator rule is missing a non-empty 'id'.");
    return { valid: false, issues };
  }
  if (FORBIDDEN_PATH_SEGMENTS.has(ruleId)) {
    emitInvalid("FORBIDDEN_IDENTIFIER_KEY", `Forbidden prototype key as validator rule id '${ruleId}'.`);
    return { valid: false, issues };
  }

  if (
    ruleObj.severity !== undefined &&
    ruleObj.severity !== "error" &&
    ruleObj.severity !== "warning"
  ) {
    emitInvalid(
      "INVALID_VALIDATOR_RULE",
      `Validator '${ruleId}' has invalid severity '${String(ruleObj.severity)}'.`,
    );
  }

  if (typeof ruleObj.message !== "string" || ruleObj.message.trim().length === 0) {
    emitInvalid("INVALID_VALIDATOR_RULE", `Validator '${ruleId}' is missing a non-empty 'message'.`);
  }

  if (ruleObj.modalities !== undefined) {
    if (
      !Array.isArray(ruleObj.modalities) ||
      ruleObj.modalities.some((m) => typeof m !== "string" || !VALID_MODALITIES.has(m as never))
    ) {
      emitInvalid("INVALID_VALIDATOR_RULE", `Validator '${ruleId}' has invalid 'modalities' filter.`);
    }
  }

  if (ruleObj.provenance_modes !== undefined) {
    if (
      !Array.isArray(ruleObj.provenance_modes) ||
      ruleObj.provenance_modes.some(
        (pm) => typeof pm !== "string" || !VALID_PROVENANCE_MODES.has(pm as never),
      )
    ) {
      emitInvalid(
        "INVALID_VALIDATOR_RULE",
        `Validator '${ruleId}' has invalid 'provenance_modes' filter.`,
      );
    }
  }

  const validateFieldsArray = (rawFields: unknown, requireNonEmpty: boolean): void => {
    if (rawFields === undefined) {
      if (requireNonEmpty) {
        emitInvalid(
          "INVALID_VALIDATOR_RULE",
          `Validator '${ruleId}' requires a non-empty 'fields' array.`,
        );
      }
      return;
    }
    if (!Array.isArray(rawFields) || (requireNonEmpty && rawFields.length === 0)) {
      emitInvalid(
        "INVALID_VALIDATOR_RULE",
        `Validator '${ruleId}' requires a non-empty 'fields' array.`,
      );
      return;
    }
    for (const f of rawFields) {
      const check = isEmptyOrBlockedPath(f);
      if (check.blocked) {
        emitInvalid(
          "BLOCKED_PROTOTYPE_PATH",
          `Validator '${ruleId}' references blocked prototype path '${String(f)}'.`,
        );
      } else if (check.invalid) {
        emitInvalid(
          "INVALID_VALIDATOR_RULE",
          `Validator '${ruleId}' has empty or invalid field path '${String(f)}'.`,
        );
      }
    }
  };

  switch (ruleObj.type) {
    case "regex_forbid": {
      const pat = typeof ruleObj.pattern === "string" ? ruleObj.pattern : "";
      const flags = typeof ruleObj.flags === "string" ? ruleObj.flags : "";
      if (typeof ruleObj.pattern !== "string") {
        emitInvalid("UNSAFE_REGEX_PATTERN", `Validator '${ruleId}' is missing string 'pattern'.`);
      } else {
        const safety = isRegexSafe(pat, flags);
        if (!safety.safe) {
          emitInvalid(
            "UNSAFE_REGEX_PATTERN",
            `Validator '${ruleId}' has unsafe or invalid regex pattern (${safety.reason ?? "invalid"}): ${pat}`,
          );
        }
      }
      if (ruleObj.flags !== undefined && typeof ruleObj.flags !== "string") {
        emitInvalid("UNSAFE_REGEX_PATTERN", `Validator '${ruleId}' flags must be a string.`);
      }
      validateFieldsArray(ruleObj.fields, false);
      break;
    }
    case "regex_require": {
      validateFieldsArray(ruleObj.fields, true);
      const pat = typeof ruleObj.pattern === "string" ? ruleObj.pattern : "";
      const flags = typeof ruleObj.flags === "string" ? ruleObj.flags : "";
      if (typeof ruleObj.pattern !== "string") {
        emitInvalid("UNSAFE_REGEX_PATTERN", `Validator '${ruleId}' is missing string 'pattern'.`);
      } else {
        const safety = isRegexSafe(pat, flags);
        if (!safety.safe) {
          emitInvalid(
            "UNSAFE_REGEX_PATTERN",
            `Validator '${ruleId}' has unsafe or invalid regex pattern (${safety.reason ?? "invalid"}): ${pat}`,
          );
        }
      }
      if (ruleObj.flags !== undefined && typeof ruleObj.flags !== "string") {
        emitInvalid("UNSAFE_REGEX_PATTERN", `Validator '${ruleId}' flags must be a string.`);
      }
      break;
    }
    case "required_fields": {
      validateFieldsArray(ruleObj.fields, true);
      break;
    }
    case "forbidden_values": {
      const check = isEmptyOrBlockedPath(ruleObj.field);
      if (check.blocked) {
        emitInvalid(
          "BLOCKED_PROTOTYPE_PATH",
          `Validator '${ruleId}' references blocked prototype path '${String(ruleObj.field)}'.`,
        );
      } else if (check.invalid) {
        emitInvalid(
          "INVALID_VALIDATOR_RULE",
          `Validator '${ruleId}' requires a non-empty string 'field'.`,
        );
      }
      if (!Array.isArray(ruleObj.values)) {
        emitInvalid(
          "INVALID_VALIDATOR_RULE",
          `Validator '${ruleId}' requires a 'values' array.`,
        );
      }
      break;
    }
    default: {
      emitInvalid(
        "INVALID_VALIDATOR_RULE",
        `Validator '${ruleId}' has unsupported rule type '${String(ruleObj.type)}'.`,
      );
      break;
    }
  }

  return { valid: issues.length === 0, issues };
}

export function validateDeclarativeRuleDefs(
  rules: readonly DeclarativeValidatorRule[],
  packId?: string,
): ValidationIssue[] {
  if (!Array.isArray(rules)) {
    return [
      {
        severity: "error",
        code: "INVALID_VALIDATOR_RULE",
        pack_id: packId,
        message: "Declarative validators must be an array.",
      },
    ];
  }
  const issues: ValidationIssue[] = [];
  for (const rule of rules) {
    const res = checkRuleIntegrity(rule, packId);
    issues.push(...res.issues);
  }
  return issues;
}

function collectCatalogHeaderEntries(catalog: AtomCatalog): Array<{ label: string; value: unknown }> {
  const entries: Array<{ label: string; value: unknown }> = [
    { label: "catalog.catalog_id", value: catalog.catalog_id },
    { label: "catalog.title", value: catalog.title },
    { label: "catalog.provenance_authority.document_name", value: catalog.provenance_authority?.document_name },
    { label: "catalog.provenance_authority.adoption_stamp", value: catalog.provenance_authority?.adoption_stamp },
    { label: "catalog.provenance_authority.verification_status", value: catalog.provenance_authority?.verification_status },
  ];
  if (Array.isArray(catalog.authority_asymmetries)) {
    for (let i = 0; i < catalog.authority_asymmetries.length; i++) {
      const asym = catalog.authority_asymmetries[i];
      if (!asym || typeof asym !== "object") continue;
      entries.push(
        { label: `catalog.authority_asymmetries.${i}.id`, value: asym.id },
        { label: `catalog.authority_asymmetries.${i}.title`, value: asym.title },
        { label: `catalog.authority_asymmetries.${i}.analysis`, value: asym.analysis },
      );
    }
  }
  return entries;
}

function atomMatchesRuleFilters(
  atom: DeonticAtom,
  rule: DeclarativeValidatorRule,
  catalog: AtomCatalog,
  defaultProvenanceMode?: ProvenanceMode,
): boolean {
  if (Array.isArray(rule.modalities) && rule.modalities.length > 0) {
    if (!rule.modalities.includes(atom.modality)) {
      return false;
    }
  }
  if (Array.isArray(rule.provenance_modes) && rule.provenance_modes.length > 0) {
    const effProv = atom.provenance_mode ?? catalog.provenance_mode ?? defaultProvenanceMode;
    if (!effProv || !rule.provenance_modes.includes(effProv)) {
      return false;
    }
  }
  return true;
}

export function runDeclarativeValidators(
  catalog: AtomCatalog,
  rules: readonly DeclarativeValidatorRule[],
  opts?: DeclarativeValidatorOptions,
): ValidationIssue[] {
  if (!Array.isArray(rules) || rules.length === 0) {
    return [];
  }

  const issues: ValidationIssue[] = [];
  const atoms = Array.isArray(catalog?.atoms) ? catalog.atoms : [];
  const packId = opts?.packId;

  for (const rule of rules) {
    const integrity = checkRuleIntegrity(rule, packId);
    if (!integrity.valid) {
      issues.push(...integrity.issues);
      continue;
    }

    const severity: ValidationSeverity = rule.severity === "warning" ? "warning" : "error";

    if (rule.type === "regex_forbid") {
      const re = compileSafeRegex(rule.pattern, rule.flags ?? "");
      const hasExplicitFields = Array.isArray(rule.fields) && rule.fields.length > 0;
      const targetFields = hasExplicitFields ? rule.fields! : DEFAULT_ATOM_TEXT_FIELDS;

      const hasModalityFilter = Array.isArray(rule.modalities) && rule.modalities.length > 0;
      const hasProvFilter = Array.isArray(rule.provenance_modes) && rule.provenance_modes.length > 0;

      if (!hasExplicitFields && !hasModalityFilter && !hasProvFilter && catalog) {
        for (const hdr of collectCatalogHeaderEntries(catalog)) {
          const texts = extractTextValues(hdr.value);
          if (texts.some((t) => re.test(t))) {
            issues.push({
              severity,
              code: rule.id,
              pack_id: packId,
              message: `${rule.message} (field: ${hdr.label})`,
            });
          }
        }
      }

      for (const atom of atoms) {
        if (!atomMatchesRuleFilters(atom, rule, catalog, opts?.defaultProvenanceMode)) {
          continue;
        }
        const matchedFields: string[] = [];
        for (const field of targetFields) {
          if (hasForbiddenPathSegment(field)) continue;
          const lookup = safeGetPath(atom, field);
          if (!lookup.found || lookup.blocked) continue;
          const texts = extractTextValues(lookup.value);
          if (texts.some((t) => re.test(t))) {
            matchedFields.push(field);
          }
        }
        if (!hasExplicitFields && atom.metadata && typeof atom.metadata === "object") {
          const metaTexts = extractTextValues(atom.metadata);
          if (metaTexts.some((t) => re.test(t))) {
            matchedFields.push("metadata");
          }
        }
        if (matchedFields.length > 0) {
          issues.push({
            severity,
            code: rule.id,
            atom_id: atom.id,
            pack_id: packId,
            message: `${rule.message} (field: ${matchedFields.join(", ")})`,
          });
        }
      }
      continue;
    }

    if (rule.type === "regex_require") {
      const re = compileSafeRegex(rule.pattern, rule.flags ?? "");
      const fields = rule.fields ?? [];
      for (const atom of atoms) {
        if (!atomMatchesRuleFilters(atom, rule, catalog, opts?.defaultProvenanceMode)) {
          continue;
        }
        const failingFields: string[] = [];
        for (const field of fields) {
          const lookup = safeGetPath(atom, field);
          if (!lookup.found || lookup.blocked) {
            failingFields.push(field);
            continue;
          }
          const texts = extractTextValues(lookup.value);
          if (texts.length === 0 || !texts.every((t) => re.test(t))) {
            failingFields.push(field);
          }
        }
        if (failingFields.length > 0) {
          issues.push({
            severity,
            code: rule.id,
            atom_id: atom.id,
            pack_id: packId,
            message: `${rule.message} (field: ${failingFields.join(", ")})`,
          });
        }
      }
      continue;
    }

    if (rule.type === "required_fields") {
      for (const atom of atoms) {
        if (!atomMatchesRuleFilters(atom, rule, catalog, opts?.defaultProvenanceMode)) {
          continue;
        }
        const missingFields: string[] = [];
        for (const field of rule.fields) {
          const lookup = safeGetPath(atom, field);
          if (!lookup.found || lookup.blocked || !isFieldPresent(lookup.value)) {
            missingFields.push(field);
          }
        }
        if (missingFields.length > 0) {
          issues.push({
            severity,
            code: rule.id,
            atom_id: atom.id,
            pack_id: packId,
            message: `${rule.message} (missing: ${missingFields.join(", ")})`,
          });
        }
      }
      continue;
    }

    if (rule.type === "forbidden_values") {
      for (const atom of atoms) {
        if (!atomMatchesRuleFilters(atom, rule, catalog, opts?.defaultProvenanceMode)) {
          continue;
        }
        const lookup = safeGetPath(atom, rule.field);
        if (!lookup.found || lookup.blocked) continue;
        const val = lookup.value;
        const matched =
          rule.values.some((fv: unknown) => valuesEqual(val, fv)) ||
          (Array.isArray(val) &&
            rule.values.some(
              (fv: unknown) => !Array.isArray(fv) && val.some((el: unknown) => valuesEqual(el, fv)),
            ));
        if (matched) {
          issues.push({
            severity,
            code: rule.id,
            atom_id: atom.id,
            pack_id: packId,
            message: `${rule.message} (field: ${rule.field})`,
          });
        }
      }
    }
  }

  return issues;
}
