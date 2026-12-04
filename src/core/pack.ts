/**
 * Pure zero-dependency pack compiler, validator, and in-memory loader (`deontic-engine/pack`).
 * Zero node:* / fs / process APIs — universal across Node 22+, Bun, Deno, and edge Workers.
 */

import { auditRules, parseAuditCheckToken } from "./audit.js";
import { composePacks, composeSingleCatalog, computeKbHash } from "./composer.js";
import { verifyStackInvariants } from "./invariant.js";
import { validatePackOrCatalog } from "./linter.js";
import { loadSchema, validateAgainstSchema, validateWithJsonSchema } from "./schema-validator.js";
import {
  checkPolicyCounterRollover,
  computePackPayloadDigest,
  PolicyHolder,
  signPackPayloadBytes,
  verifyPackBytesBeforeParse,
  type ActivePolicySnapshot,
  type PackPayloadInput,
  type PackVerifyErrorCode,
  type PolicyHolderOptions,
  type PolicyReloadFailureEvent,
  type PolicyReloadResult,
  type SignPackPayloadInput,
  type VerifyPackBytesOptions,
  type VerifyPackBytesResult,
} from "./pack-signing.js";
import type {
  AtomCatalog,
  AuditOptions,
  AuditReport,
  ComposedKnowledgeBase,
  DeclarativeValidatorRule,
  DomainOntology,
  InvariantReport,
  LoadedPack,
  PackManifest,
  PackSignatureEnvelope,
  PolicyCounterState,
  ProvenanceMode,
  SchemaValidationResult,
  ToolMappingRule,
  TrustedPackKey,
  ValidationReport,
} from "./types.js";
import {
  compileYamlPack,
  parseStrictYaml,
  StrictYamlError,
  YAML_MAX_BYTES,
  YAML_MAX_DEPTH,
  YAML_MAX_KEYS,
} from "./yaml-dsl.js";

export type {
  ActivePolicySnapshot,
  PackPayloadInput,
  PackSignatureEnvelope,
  PackVerifyErrorCode,
  PolicyCounterState,
  PolicyHolderOptions,
  PolicyReloadFailureEvent,
  PolicyReloadResult,
  SignPackPayloadInput,
  TrustedPackKey,
  VerifyPackBytesOptions,
  VerifyPackBytesResult,
};

export {
  auditRules,
  checkPolicyCounterRollover,
  compileYamlPack,
  composePacks,
  composeSingleCatalog,
  computeKbHash,
  computePackPayloadDigest,
  loadSchema,
  parseAuditCheckToken,
  parseStrictYaml,
  PolicyHolder,
  signPackPayloadBytes,
  StrictYamlError,
  validateAgainstSchema,
  validatePackOrCatalog,
  validateWithJsonSchema,
  verifyPackBytesBeforeParse,
  verifyStackInvariants,
  YAML_MAX_BYTES,
  YAML_MAX_DEPTH,
  YAML_MAX_KEYS,
};

export interface CheckPackOptions {
  strictCompleteness?: boolean;
  audit?: AuditOptions;
}

export interface CheckPackReport {
  passed: boolean;
  kb_hash?: string;
  schema_errors: Array<{ file: string; errors: SchemaValidationResult["errors"] }>;
  lint?: ValidationReport;
  invariants?: InvariantReport;
  audit?: AuditReport;
  error?: string;
}

/**
 * Validate a loaded pack (or stack of packs) through JSON Schema, Q1-Q6 linter,
 * composition, INV-01..06, and AUD-01..06 in one pure call.
 */
export function checkPacks(
  packs: readonly LoadedPack[],
  opts?: CheckPackOptions,
): CheckPackReport {
  const schemaErrors: CheckPackReport["schema_errors"] = [];

  for (const pack of packs) {
    const mRes = validateAgainstSchema("pack", pack.manifest);
    if (!mRes.valid) {
      schemaErrors.push({ file: `${pack.manifest.pack_id}/pack.json`, errors: mRes.errors });
    }
    const oRes = validateAgainstSchema("ontology", pack.ontology);
    if (!oRes.valid) {
      schemaErrors.push({ file: `${pack.manifest.pack_id}/ontology.json`, errors: oRes.errors });
    }
    const catalogs = pack.catalogs ?? (pack.catalog ? [pack.catalog] : []);
    for (let i = 0; i < catalogs.length; i++) {
      const aRes = validateAgainstSchema("atoms", catalogs[i]);
      if (!aRes.valid) {
        schemaErrors.push({ file: `${pack.manifest.pack_id}/atoms[${i}].json`, errors: aRes.errors });
      }
    }
  }

  const lint = validatePackOrCatalog([...packs], {
    strictCompleteness: opts?.strictCompleteness,
  });

  let stack: ComposedKnowledgeBase;
  try {
    stack = composePacks([...packs]);
  } catch (err) {
    return {
      passed: false,
      schema_errors: schemaErrors,
      lint,
      error: err instanceof Error ? err.message : String(err),
    };
  }

  const invariants = verifyStackInvariants(stack);
  const audit = auditRules(stack, opts?.audit);

  const passed =
    schemaErrors.length === 0 && lint.passed && invariants.passed && audit.passed;

  return {
    passed,
    kb_hash: stack.kb_hash,
    schema_errors: schemaErrors,
    lint,
    invariants,
    audit,
  };
}

/**
 * Parse a pack from an in-memory map of relative filenames -> UTF-8 contents.
 * Supports either a single `policy.yaml` / `pack.yaml` or JSON pack files (`pack.json`, `ontology.json`, `atoms.json`).
 */
export function parsePackFromFiles(files: Readonly<Record<string, string>>): LoadedPack {
  const yamlKey = Object.keys(files).find(
    (k) => k === "policy.yaml" || k === "pack.yaml" || k.endsWith(".yaml") || k.endsWith(".yml"),
  );
  if (yamlKey && !Object.hasOwn(files, "pack.json")) {
    return compileYamlPack(files[yamlKey]!);
  }

  if (!Object.hasOwn(files, "pack.json")) {
    throw new Error("In-memory pack requires 'pack.json' or a '.yaml' policy file.");
  }
  const manifest = JSON.parse(files["pack.json"]!) as PackManifest;
  const mCheck = validateAgainstSchema("pack", manifest);
  if (!mCheck.valid) {
    throw new Error(
      `Invalid pack.json: ${mCheck.errors.map((e) => `${e.path}: ${e.message}`).join("; ")}`,
    );
  }

  if (!Object.hasOwn(files, manifest.ontology)) {
    throw new Error(`Missing ontology file '${manifest.ontology}' in pack files.`);
  }
  const ontology = JSON.parse(files[manifest.ontology]!) as DomainOntology;
  const oCheck = validateAgainstSchema("ontology", ontology);
  if (!oCheck.valid) {
    throw new Error(
      `Invalid ontology '${manifest.ontology}': ${oCheck.errors.map((e) => `${e.path}: ${e.message}`).join("; ")}`,
    );
  }

  const atomRefs = Array.isArray(manifest.atoms) ? manifest.atoms : [manifest.atoms];
  const catalogs: AtomCatalog[] = [];
  for (const ref of atomRefs) {
    if (!Object.hasOwn(files, ref)) {
      throw new Error(`Missing atoms file '${ref}' in pack files.`);
    }
    const cat = JSON.parse(files[ref]!) as AtomCatalog;
    const aCheck = validateAgainstSchema("atoms", cat);
    if (!aCheck.valid) {
      throw new Error(
        `Invalid atoms '${ref}': ${aCheck.errors.map((e) => `${e.path}: ${e.message}`).join("; ")}`,
      );
    }
    catalogs.push(cat);
  }

  let validators: DeclarativeValidatorRule[] | undefined;
  if (typeof manifest.validators === "string" && Object.hasOwn(files, manifest.validators)) {
    validators = JSON.parse(files[manifest.validators]!) as DeclarativeValidatorRule[];
  } else if (Array.isArray(manifest.validators)) {
    validators = manifest.validators;
  }

  let toolMappings: ToolMappingRule[] | undefined;
  if (typeof manifest.tool_mappings === "string" && Object.hasOwn(files, manifest.tool_mappings)) {
    toolMappings = JSON.parse(files[manifest.tool_mappings]!) as ToolMappingRule[];
  } else if (Array.isArray(manifest.tool_mappings)) {
    toolMappings = manifest.tool_mappings;
  }

  const sourceTexts: Record<string, string> = {};
  if (manifest.source_documents) {
    for (const [docId, rel] of Object.entries(manifest.source_documents)) {
      if (Object.hasOwn(files, rel)) {
        sourceTexts[docId] = files[rel]!;
      }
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
    source_texts: Object.keys(sourceTexts).length > 0 ? sourceTexts : undefined,
  };
}

export interface ScaffoldPackFilesOptions {
  packId: string;
  mode?: ProvenanceMode;
  prefix?: string;
  title?: string;
  format?: "yaml" | "json";
}

/**
 * Generate a CI-clean starter pack in memory (either terse `policy.yaml` or JSON pack files).
 * Every scaffolded pack passes schema validation, INV-01..06, and AUD-01..06 out of the box.
 */
export function scaffoldPackFiles(opts: ScaffoldPackFilesOptions): Record<string, string> {
  const packId = opts.packId.trim();
  if (!/^[a-z0-9][a-z0-9-]*$/.test(packId)) {
    throw new Error(`Invalid packId '${packId}': expected kebab-case slug.`);
  }
  const mode: ProvenanceMode = opts.mode ?? "operational_rule";
  const prefix = (opts.prefix?.trim() || packId.split("-")[0] || "pol").replace(/[^A-Za-z0-9_-]/g, "");
  const title = opts.title?.trim() || `${packId} Policy Pack`;

  if (opts.format === "yaml") {
    const yaml = [
      `pack: ${packId}`,
      `namespace: ${prefix}`,
      `version: 1.0.0`,
      `title: "${title}"`,
      `mode: ${mode}`,
      `unresolved: deny`,
      `roles:`,
      `  PolicyApprover: [Approver]`,
      `tools:`,
      `  execute_action: { action: GovernedAction, resource: ProtectedResource }`,
      `  blocked_action: { action: ForbiddenAction, resource: ProtectedResource }`,
      `  remediate_action: { action: RemediateAction, resource: ProtectedResource }`,
      `discharge:`,
      `  remediate_action: [CTD-REMEDIATE]`,
      `rules:`,
      `  - id: F-HARD-BAN`,
      `    modality: PROHIBITED`,
      `    action: ForbiddenAction`,
      `    resource: ProtectedResource`,
      `    sealed: true`,
      `    when: "blocked == true?false"`,
      `  - id: P-APPROVED`,
      `    modality: PERMITTED`,
      `    action: GovernedAction`,
      `    resource: ProtectedResource`,
      `    role: PolicyApprover`,
      `    require: [approval_verified]`,
      `  - id: P-REMEDIATE`,
      `    modality: PERMITTED`,
      `    action: RemediateAction`,
      `    resource: ProtectedResource`,
      `    unconditional: true`,
      `    justification: "Remedial rollback/cleanup is always permitted."`,
      `  - id: CTD-REMEDIATE`,
      `    modality: CONTRARY_TO_DUTY`,
      `    on_violation: [F-HARD-BAN]`,
      ``,
    ].join("\n");
    return { "policy.yaml": yaml };
  }

  const versionStatus = mode === "strict_verbatim" ? "adopted_stamped" : "operational_rule";
  const quoteFields =
    mode === "strict_verbatim"
      ? {
          pin_cite: "Section 1.1",
          verbatim_quote: "Governed actions require verified approval and must never execute while blocked.",
        }
      : {
          rationale: "Require explicit verified approval before governed execution.",
        };

  const packJson: PackManifest = {
    schema_version: "1.0.0",
    pack_id: packId,
    version: "1.0.0",
    title,
    description: `Starter ${mode} policy pack for ${packId}.`,
    provenance_mode: mode,
    version_status: versionStatus,
    ontology: "ontology.json",
    atoms: "atoms.json",
    tool_mappings: [
      {
        rule_id: "governed-action",
        tool_name: "execute_action",
        action_class: `${prefix}:GovernedAction`,
        default_resource_class: `${prefix}:ProtectedResource`,
      },
      {
        rule_id: "forbidden-action",
        tool_name: "blocked_action",
        action_class: `${prefix}:ForbiddenAction`,
        default_resource_class: `${prefix}:ProtectedResource`,
      },
      {
        rule_id: "remediate-action",
        tool_name: "remediate_action",
        action_class: `${prefix}:RemediateAction`,
        default_resource_class: `${prefix}:ProtectedResource`,
      },
    ],
    discharge_matchers: [
      {
        matcher_id: "dm-remediate",
        discharges_atom_ids: [`${prefix}:CTD-REMEDIATE`],
        tool_name: "remediate_action",
        require_no_error: true,
      },
    ],
    default_unresolved_policy: "deny",
    default_hit_policy: "collect",
  };

  const ontologyJson: DomainOntology = {
    schema_version: "1.0.0",
    ontology_id: `${packId}-ontology`,
    title: `${title} Ontology`,
    namespace_prefix: prefix,
    namespace_iri: `https://example.org/deontic/${prefix}#`,
    classes: {
      [`${prefix}:Action`]: { label: "Action", subClassOf: [] },
      [`${prefix}:GovernedAction`]: { label: "Governed Action", subClassOf: [`${prefix}:Action`] },
      [`${prefix}:ForbiddenAction`]: { label: "Forbidden Action", subClassOf: [`${prefix}:Action`] },
      [`${prefix}:RemediateAction`]: { label: "Remediate Action", subClassOf: [`${prefix}:Action`] },
      [`${prefix}:Resource`]: { label: "Resource", subClassOf: [] },
      [`${prefix}:ProtectedResource`]: {
        label: "Protected Resource",
        subClassOf: [`${prefix}:Resource`],
      },
    },
    trusted_issuers: {
      [`${prefix}:PolicyApprover`]: {
        did: `did:example:${prefix}-approver`,
        roles: ["Approver"],
      },
    },
  };

  const atomsJson: AtomCatalog = {
    schema_version: "3.0.0",
    catalog_id: `${packId}-catalog`,
    title: `${title} Catalog`,
    provenance_mode: mode,
    provenance_authority: {
      document_name: title,
      version_status: versionStatus,
      ...(mode === "strict_verbatim" ? { adoption_stamp: "2026-01-01", page_count: 1 } : {}),
    },
    atoms: [
      {
        id: `${prefix}:F-HARD-BAN`,
        source_doc: `${prefix.toUpperCase()}-STD-1`,
        version_status: versionStatus,
        provenance_mode: mode,
        modality: "PROHIBITED",
        operator: "F",
        actor: "Agent",
        trigger_condition: "When a blocked flag is active for a forbidden action",
        required_state: "Prohibit execution whenever the resource is marked blocked.",
        observable_probe: "Verify blocked context flag before executing forbidden action.",
        ...quoteFields,
        target_action_class: `${prefix}:ForbiddenAction`,
        target_resource_class: `${prefix}:ProtectedResource`,
        sealed: true,
        require_deterministic_facts: true,
        context_predicates: [{ field: "blocked", op: "eq", value: true, missing_policy: "false" }],
      },
      {
        id: `${prefix}:P-APPROVED`,
        source_doc: `${prefix.toUpperCase()}-STD-1`,
        version_status: versionStatus,
        provenance_mode: mode,
        modality: "PERMITTED",
        operator: "P",
        actor: "Approver",
        trigger_condition: "When PolicyApprover presents a valid credential and verified approval",
        required_state: "Permit governed execution when approval_verified is true.",
        observable_probe: "Verify PolicyApprover credential and approval_verified fact.",
        ...quoteFields,
        target_action_class: `${prefix}:GovernedAction`,
        target_resource_class: `${prefix}:ProtectedResource`,
        trusted_issuer_role: `${prefix}:PolicyApprover`,
        required_facts: ["approval_verified"],
      },
      {
        id: `${prefix}:P-REMEDIATE`,
        source_doc: `${prefix.toUpperCase()}-STD-1`,
        version_status: versionStatus,
        provenance_mode: mode,
        modality: "PERMITTED",
        operator: "P",
        actor: "Responder",
        trigger_condition: "When executing remedial cleanup after a policy violation",
        required_state: "Permit remedial cleanup to discharge active CTD duties.",
        observable_probe: "Verify remediate_action targets protected resource.",
        ...quoteFields,
        target_action_class: `${prefix}:RemediateAction`,
        target_resource_class: `${prefix}:ProtectedResource`,
        unconditional: true,
        unconditional_justification: "Remedial discharge actions are unconditionally permitted.",
      },
      {
        id: `${prefix}:CTD-REMEDIATE`,
        source_doc: `${prefix.toUpperCase()}-STD-1`,
        version_status: versionStatus,
        provenance_mode: mode,
        modality: "CONTRARY_TO_DUTY",
        operator: "CTD",
        actor: "Responder",
        trigger_condition: "When F-HARD-BAN is violated",
        required_state: "Execute remediate_action before stopping.",
        observable_probe: "Confirm remediate_action PostToolUse completes without error.",
        ...quoteFields,
        ctd_on_violation_of: [`${prefix}:F-HARD-BAN`],
      },
    ],
  };

  return {
    "pack.json": `${JSON.stringify(packJson, null, 2)}\n`,
    "ontology.json": `${JSON.stringify(ontologyJson, null, 2)}\n`,
    "atoms.json": `${JSON.stringify(atomsJson, null, 2)}\n`,
  };
}
