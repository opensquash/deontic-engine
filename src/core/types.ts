import type { ShellRiskClass } from "./shell-norm.js";

// === Deontic Modalities & Operators ===

export type DeonticModality =
  | "OBLIGATORY"
  | "PROHIBITED"
  | "PERMITTED"
  | "CONDITIONAL"
  | "EXCEPTION"
  | "DISPENSATION"
  | "SANCTION"
  | "DEADLINE"
  | "CONTRARY_TO_DUTY";

export type DeonticOperator = "O" | "F" | "P" | "C" | "E" | "D" | "S" | "T" | "CTD";

export const MODALITY_TO_OPERATOR: Readonly<Record<DeonticModality, DeonticOperator>> = {
  OBLIGATORY: "O",
  PROHIBITED: "F",
  PERMITTED: "P",
  CONDITIONAL: "C",
  EXCEPTION: "E",
  DISPENSATION: "D",
  SANCTION: "S",
  DEADLINE: "T",
  CONTRARY_TO_DUTY: "CTD",
} as const;

export const VALID_MODALITIES: ReadonlySet<DeonticModality> = new Set<DeonticModality>([
  "OBLIGATORY",
  "PROHIBITED",
  "PERMITTED",
  "CONDITIONAL",
  "EXCEPTION",
  "DISPENSATION",
  "SANCTION",
  "DEADLINE",
  "CONTRARY_TO_DUTY",
]);

// === Provenance & Version Status ===

export type ProvenanceMode = "strict_verbatim" | "operational_rule";

export const VALID_PROVENANCE_MODES: ReadonlySet<ProvenanceMode> = new Set<ProvenanceMode>([
  "strict_verbatim",
  "operational_rule",
]);

export type VersionStatus =
  | "adopted_stamped"
  | "draft_attachment"
  | "contract_schedule"
  | "executive_statement"
  | "synthetic_test"
  | "quarantined_poison"
  | "operational_rule"
  | "active_standard";

export const VALID_VERSION_STATUSES: ReadonlySet<VersionStatus> = new Set<VersionStatus>([
  "adopted_stamped",
  "draft_attachment",
  "contract_schedule",
  "executive_statement",
  "synthetic_test",
  "quarantined_poison",
  "operational_rule",
  "active_standard",
]);

// === Sensitivity, Risk & Reciprocal Binding ===

export type SensitivityTier =
  | "T0_public"
  | "T1_internal"
  | "T2_personal"
  | "T3_restricted";

export const VALID_SENSITIVITY_TIERS: readonly SensitivityTier[] = [
  "T0_public",
  "T1_internal",
  "T2_personal",
  "T3_restricted",
] as const;

export const SENSITIVITY_ORDER: Readonly<Record<SensitivityTier, number>> = {
  T0_public: 0,
  T1_internal: 1,
  T2_personal: 2,
  T3_restricted: 3,
} as const;

export type AdversarialRisk = "low" | "medium" | "high";

export const VALID_ADVERSARIAL_RISKS: ReadonlySet<AdversarialRisk> = new Set<AdversarialRisk>([
  "low",
  "medium",
  "high",
]);

export type ReciprocalRiskLevel = "none" | "medium" | "high";

export const VALID_RISK_LEVELS: ReadonlySet<ReciprocalRiskLevel> = new Set<ReciprocalRiskLevel>([
  "none",
  "medium",
  "high",
]);

export interface ReciprocalBinding {
  binds_requester: boolean;
  risk_level: ReciprocalRiskLevel;
  note: string;
}

// === Verdict Lattice & Policies ===

export type DeonticVerdict = "allow" | "ask" | "force_ask" | "unresolved" | "deny";
export type EvaluateVerdict = DeonticVerdict;
export type ExecutionDecision = "allow" | "ask" | "force_ask" | "deny";
export type UnresolvedPolicy = "deny" | "force_ask";
export type UnmappedToolPolicy = "deny" | "ask" | "allow";
export type RequestTrust = "trusted" | "untrusted";
export type HitPolicy = "priority" | "collect";

/**
 * Total-order precedence lattice:
 *   deny (4) > unresolved (3) > force_ask (2) > ask (1) > allow (0)
 * Higher rank wins under worst-case aggregation.
 */
export const VERDICT_RANK: Readonly<Record<DeonticVerdict, number>> = {
  allow: 0,
  ask: 1,
  force_ask: 2,
  unresolved: 3,
  deny: 4,
} as const;

export const EXECUTION_DECISION_RANK: Readonly<Record<ExecutionDecision, number>> = {
  allow: 0,
  ask: 1,
  force_ask: 2,
  deny: 3,
} as const;

export const DEFAULT_DISPATCHER_TOOLS: readonly string[] = [
  "call_mcp_tool",
  "run_command",
  "bash",
  "sh",
  "exec",
  "eval",
] as const;

// === Declarative Context Predicates (Zero eval) ===

export type PredicateOp =
  | "eq"
  | "neq"
  | "gt"
  | "gte"
  | "lt"
  | "lte"
  | "in"
  | "contains"
  | "date_before"
  | "date_after"
  | "date_on_or_before"
  | "date_on_or_after"
  | "taint_includes"
  | "sensitivity_at_least";

export const VALID_PREDICATE_OPS: ReadonlySet<PredicateOp> = new Set<PredicateOp>([
  "eq",
  "neq",
  "gt",
  "gte",
  "lt",
  "lte",
  "in",
  "contains",
  "date_before",
  "date_after",
  "date_on_or_before",
  "date_on_or_after",
  "taint_includes",
  "sensitivity_at_least",
]);

export interface ContextPredicate {
  /** Dot-path into request.context (e.g. "deploy.env", "budget.amount"). */
  field: string;
  op: PredicateOp;
  value: unknown;
  /** Default "unresolved" (fail-closed) when field is absent/undefined/null. */
  missing_policy?: "unresolved" | "false";
}

export type PredicateEvalStatus = boolean | "unknown";

export type TaintState = "clean" | "untrusted" | boolean | string[];

// === Argument-Aware Tool Mapping & PostToolUse Discharge Matchers ===

export interface ArgPatternMatch {
  field: string;
  pattern: string;
  flags?: string;
  negate?: boolean;
}

export type ArgPatternEntry = string | { pattern: string; flags?: string; negate?: boolean };

export interface ShellMatchRule {
  field: string;
  risk: ShellRiskClass | ShellRiskClass[];
}

export interface ToolMappingRule {
  rule_id?: string;
  /** Exact tool name, simple glob (e.g., "fs_*", "*"), or matched via tool_name_regex. */
  tool_name: string;
  /** Optional ReDoS-safe regex matched against canonical toolName. */
  tool_name_regex?: string;
  action_class: string;
  default_resource_class: string;
  /** Optional dot-path in tool args to dynamically override resource_class. */
  resource_class_from_arg?: string;
  /** Alias for resource_class_from_arg. */
  resource_class_arg?: string;
  /** Optional dot-path in tool args to dynamically override subject. */
  subject_arg?: string;
  /** Typed predicates over tool args; ALL must evaluate to true for rule to match. */
  arg_predicates?: ContextPredicate[];
  /** ReDoS-safe regex matchers over tool args; ALL must match for rule to match. */
  arg_patterns?: ArgPatternMatch[] | Record<string, ArgPatternEntry>;
  /** Deterministic shell/argv tokenizer matcher (preferred over shell regexes). */
  shell_match?: ShellMatchRule;
  /** Maps target context key -> dot-path in tool args. */
  context_extract?: Record<string, string>;
  /** Literal context fields injected into synthesized EvaluateRequest.context. */
  static_context?: Record<string, unknown>;
  /** Alias for static_context. */
  inject_context?: Record<string, unknown>;
  /** Maps world_facts key -> dot-path in tool args (strict boolean only when explicitly opted in). */
  world_facts_extract?: Record<string, string>;
  /** Static facts injected by the rule (overridden by caller opts.world_facts). */
  inject_facts?: Record<string, WorldFactInput>;
  sensitivity_tier?: SensitivityTier;
  taint_from_arg?: string;
  description?: string;
}

export interface DischargeMatcher {
  matcher_id: string;
  /** Atom IDs (CTD or obligation) discharged when PostToolUse succeeds for a matching call. */
  discharges_atom_ids: string[];
  /** Exact tool name or simple glob matched against PreToolUse recorded toolName. */
  tool_name: string;
  arg_predicates?: ContextPredicate[];
  arg_patterns?: ArgPatternMatch[] | Record<string, ArgPatternEntry>;
  /** Default true: PostToolUse must have absent/empty error field. */
  require_no_error?: boolean;
  description?: string;
}

// === Declarative-Only JSON Validators (Zero eval / Zero dynamic imports) ===

export type ValidationSeverity = "error" | "warning";

export type DeclarativeValidatorRuleType =
  | "regex_forbid"
  | "regex_require"
  | "required_fields"
  | "forbidden_values";

export interface DeclarativeValidatorBase {
  id: string;
  type: DeclarativeValidatorRuleType;
  severity?: ValidationSeverity;
  message: string;
  modalities?: DeonticModality[];
  provenance_modes?: ProvenanceMode[];
}

export interface RegexForbidValidatorRule extends DeclarativeValidatorBase {
  type: "regex_forbid";
  pattern: string;
  flags?: string;
  fields?: string[];
}

export interface RegexRequireValidatorRule extends DeclarativeValidatorBase {
  type: "regex_require";
  pattern: string;
  flags?: string;
  fields?: string[];
}

export interface RequiredFieldsValidatorRule extends DeclarativeValidatorBase {
  type: "required_fields";
  fields: string[];
}

export interface ForbiddenValuesValidatorRule extends DeclarativeValidatorBase {
  type: "forbidden_values";
  field: string;
  values: unknown[];
}

export type DeclarativeValidatorRule =
  | RegexForbidValidatorRule
  | RegexRequireValidatorRule
  | RequiredFieldsValidatorRule
  | ForbiddenValuesValidatorRule;

// === Unified Provenance Vocabulary & 4-Primitive Probe Contract (v1.0 -> v1.1 Seam) ===

export type ProbePrimitive = "noul" | "choice" | "score" | "locate";
export type ProbeRoutingHint = "local_only" | "external_allowed";
export type FactProvenanceSource = "deterministic" | "advisory";
export type FactExtractionMethod = "byte_verified" | "advisory";
export type FactTrustLevel = "trusted_pinned" | "untrusted";
export type FactTaintLevel = "clean" | "untrusted";

/**
 * Host/operator-supplied immutable document trust pin for deterministic guard verification.
 */
export interface TrustedDocumentPin {
  /** Optional document identifier matching atom.source_doc / probe.source_doc_ref. */
  doc_id?: string;
  /** 64-character lowercase hex SHA-256 of canonical trusted document bytes. */
  sha256: string;
  label?: string;
}

export const VALID_PROBE_PRIMITIVES: ReadonlySet<ProbePrimitive> = new Set<ProbePrimitive>([
  "noul",
  "choice",
  "score",
  "locate",
]);

export interface ProbeRubric {
  min: number;
  max: number;
  pass_threshold: number;
  scale_labels?: Record<string, string>;
}

export interface ProbeSpec {
  probe_id: string;
  atom_id: string;
  fact_key: string;
  primitive: ProbePrimitive;
  question: string;
  high_threshold: number;
  low_threshold: number;
  sensitivity_tier: SensitivityTier;
  adversarial_risk: AdversarialRisk;
  require_deterministic_facts: boolean;
  routing_hint: ProbeRoutingHint;
  choices?: string[];
  positive_choices?: string[];
  rubric?: ProbeRubric;
  source_doc_ref?: string;
  expected_quote?: string;
  context_field?: string;
}

export interface ProbeBundle {
  schema_version: string;
  kb_hash: string;
  generated_at?: string;
  probes: ProbeSpec[];
}

export interface ProbeAnswer {
  primitive?: ProbePrimitive;
  /** Defaults to "advisory" unless byte-exact quoted locate verifies against a trusted pin. */
  source?: FactProvenanceSource;
  /** For primitive === "noul": probability in [0, 1]. */
  probability?: number;
  /** For primitive === "choice": class probability distribution. */
  distribution?: Record<string, number>;
  selected_choice?: string;
  confidence?: number;
  positive_choices?: string[];
  /** For primitive === "score": numeric rubric score. */
  score?: number;
  /** For primitive === "locate": 0-based [start, end) character offsets in source text. */
  start?: number;
  end?: number;
  extracted_text?: string;
  rationale?: string;
}

export interface ProbeAnswers {
  schema_version?: string;
  kb_hash?: string;
  answers: Record<string, ProbeAnswer>;
}

export interface StructuredFactValue {
  value: boolean | "unknown";
  /** Legacy provenance tag; core deterministic guards enforce extraction + trust + pin_sha256. */
  source?: FactProvenanceSource;
  extraction?: FactExtractionMethod;
  trust?: FactTrustLevel;
  taint?: FactTaintLevel;
  pin_sha256?: string;
  probe_id?: string;
  primitive?: ProbePrimitive;
  sensitivity_tier?: SensitivityTier;
  adversarial_risk?: AdversarialRisk;
  confidence?: number;
  verified_span?: [number, number];
}

export type FactValue = StructuredFactValue;
export type WorldFactInput = boolean | "unknown" | StructuredFactValue;
export type FactInput = WorldFactInput;

export interface IngestedFact extends StructuredFactValue {
  source: FactProvenanceSource;
  extraction: FactExtractionMethod;
  trust: FactTrustLevel;
  taint: FactTaintLevel;
  pin_sha256?: string;
  probe_id: string;
  primitive: ProbePrimitive;
  sensitivity_tier: SensitivityTier;
  adversarial_risk: AdversarialRisk;
  rejection_reason?: string;
}

export interface IngestedFactsResult {
  kb_hash: string;
  taint: FactTaintLevel;
  world_facts: Record<string, IngestedFact>;
  context_values: Record<string, unknown>;
  issues: ValidationIssue[];
  rejected_probe_ids: string[];
}

// === Atoms, Ontologies, Pack Manifests & Composed Knowledge Base ===

export interface SourceSpan {
  start: number;
  end: number;
}

export interface DeonticAtom {
  id: string;
  source_doc: string;
  version_status: VersionStatus;
  provenance_mode?: ProvenanceMode;
  pin_cite?: string;
  modality: DeonticModality;
  operator: DeonticOperator;
  actor: string;
  trigger_condition: string;
  required_state: string;
  verbatim_quote?: string;
  rationale?: string;
  observable_probe?: string;
  check_probe?: string;
  reciprocal_binding?: ReciprocalBinding;
  version_delta_note?: string;
  source_span?: SourceSpan;
  // RDFS scope & runtime evaluation guards
  target_action_class?: string;
  target_resource_class?: string;
  required_facts?: string[];
  context_predicates?: ContextPredicate[];
  /** Explicit opt-in for guardless rules (AUD-06 requires non-empty unconditional_justification). */
  unconditional?: boolean;
  unconditional_justification?: string;
  /** When true (or when sealed === true), only host-pinned byte_verified facts satisfy required_facts. */
  require_deterministic_facts?: boolean;
  /** Valid on PROHIBITED/guard rules: prevents downstream override or weakening. */
  sealed?: boolean;
  trusted_issuer_role?: string;
  // Graph & relational edges
  priority_over?: string[];
  provisions?: string[];
  waives_atom_ids?: string[];
  ctd_on_violation_of?: string[];
  internal_atom_refs?: string[];
  external_doc_refs?: string[];
  // Verdict elevation, taint, sensitivity & structured outputs
  verdict_override?: "ask" | "force_ask";
  sensitivity_tier?: SensitivityTier;
  adversarial_risk?: AdversarialRisk;
  taint_escalate?: boolean;
  decision_outputs?: Record<string, unknown>;
  output_hit_policy?: HitPolicy;
  // Optional probe compiler hints
  probe_primitive?: ProbePrimitive;
  probe_choices?: string[];
  probe_positive_choices?: string[];
  probe_rubric?: ProbeRubric;
  probe_thresholds?: { high?: number; low?: number };
  metadata?: Record<string, unknown>;
}

export interface ProvenanceAuthority {
  document_name: string;
  version_status: VersionStatus;
  adoption_stamp?: string;
  page_count?: number;
  verification_status?: string;
}

export interface AuthorityAsymmetry {
  id: string;
  title: string;
  permitted_atom_ids: string[];
  obligatory_atom_ids: string[];
  analysis: string;
}

export interface AtomCatalog {
  schema_version: string;
  catalog_id: string;
  title: string;
  provenance_mode?: ProvenanceMode;
  provenance_authority: ProvenanceAuthority;
  generated_at?: string;
  atoms: DeonticAtom[];
  authority_asymmetries?: AuthorityAsymmetry[];
}

export interface OntologyClassDef {
  label?: string;
  subClassOf?: string[];
}

export interface TrustedIssuerDef {
  did: string;
  roles: string[];
}

export interface DomainOntology {
  schema_version: string;
  ontology_id: string;
  title: string;
  namespace_prefix: string;
  namespace_iri: string;
  source_note?: string;
  classes: Record<string, OntologyClassDef>;
  trusted_issuers: Record<string, TrustedIssuerDef>;
  tool_mappings?: ToolMappingRule[];
}

export interface MergedDomainOntology extends DomainOntology {
  namespace_prefixes: Record<string, string>;
}

export interface ScanLexicon {
  schema_version?: string;
  actor_patterns?: Array<{ actor: string; pattern: string; flags?: string }>;
  modality_cues?: Partial<Record<DeonticModality, string[]>>;
  default_actor?: string;
}

export interface PackManifest {
  schema_version: string;
  pack_id: string;
  version: string;
  title: string;
  description: string;
  provenance_mode: ProvenanceMode;
  version_status: VersionStatus;
  ontology: string;
  atoms: string | string[];
  validators?: string | DeclarativeValidatorRule[];
  lexicon?: string | ScanLexicon;
  tool_mappings?: string | ToolMappingRule[];
  discharge_matchers?: DischargeMatcher[];
  /** Additional dispatcher tool names that cannot bypass via unmapped-tool-policy allow. */
  dispatcher_tools?: string[];
  /** Optional MCP/server prefixes to strip during tool name canonicalization. */
  canonical_tool_prefixes?: string[];
  default_unresolved_policy?: UnresolvedPolicy;
  default_hit_policy?: HitPolicy;
  depends_on?: string[];
  source_documents?: Record<string, string>;
}

export interface NormalizedPackMeta {
  pack_id: string;
  version: string;
  title: string;
  provenance_mode: ProvenanceMode;
  version_status: VersionStatus;
  default_unresolved_policy?: UnresolvedPolicy;
  default_hit_policy?: HitPolicy;
  depends_on?: string[];
  source_documents?: Record<string, string>;
}

export interface LoadedPack {
  manifest: PackManifest;
  ontology: DomainOntology;
  catalogs?: AtomCatalog[];
  catalog?: AtomCatalog;
  validators?: DeclarativeValidatorRule[];
  tool_mappings?: ToolMappingRule[];
  discharge_matchers?: DischargeMatcher[];
  lexicon?: ScanLexicon;
  source_texts?: Record<string, string>;
  /** Transient filesystem metadata; stripped before computing kb_hash. */
  pack_dir?: string;
  manifest_path?: string;
}

export interface ComposeOptions {
  /** If true, reject missing internal_atom_refs during composition (default false; linter Q4 checks this). */
  strictAtomRefs?: boolean;
}

export type CompositionErrorCode =
  | "EMPTY_STACK"
  | "EMPTY_PACK_STACK"
  | "DUPLICATE_PACK_ID"
  | "MISSING_DEPENDENCY"
  | "MISSING_PACK_DEPENDENCY"
  | "QUARANTINED_SOURCE"
  | "PACK_VALIDATION_FAILED"
  | "FORBIDDEN_IDENTIFIER_KEY"
  | "INVALID_MANIFEST"
  | "INVALID_ATOM_ID"
  | "DUPLICATE_ATOM_ID"
  | "CROSS_PACK_DUPLICATE_ATOM_ID"
  | "INVALID_NAMESPACE"
  | "NAMESPACE_IRI_CONFLICT"
  | "TRUSTED_ISSUER_CONFLICT"
  | "INCOMPATIBLE_CLASS_DEFINITION"
  | "UNRESOLVED_PRIORITY_TARGET"
  | "UNRESOLVED_WAIVER_TARGET"
  | "UNRESOLVED_CTD_TARGET"
  | "INVALID_WAIVER_MODALITY"
  | "SEALED_PROHIBITION_OVERRIDE_FORBIDDEN"
  | "DISPENSATION_CANNOT_WAIVE_PROHIBITION"
  | "PRIORITY_CYCLE"
  | "Q2_PRIORITY_CYCLE"
  | "ONTOLOGY_CYCLE"
  | "Q2_ONTOLOGY_SUBCLASS_CYCLE"
  | "UNSAFE_REGEX_PATTERN"
  | "UNSAFE_TOOL_MAPPING_REGEX";

export class CompositionError extends Error {
  readonly code: CompositionErrorCode;
  readonly details: ValidationIssue[];
  readonly issues: ValidationIssue[];

  constructor(code: CompositionErrorCode, message: string, details: ValidationIssue[] = []) {
    super(message);
    this.name = "CompositionError";
    this.code = code;
    this.details = details;
    this.issues = details;
  }
}

export interface CanonicalKbInput {
  pack_order?: string[];
  packs?: NormalizedPackMeta[];
  manifests?: PackManifest[];
  ontologies?: DomainOntology[];
  ontology?: DomainOntology;
  catalogs?: AtomCatalog[];
  catalog?: AtomCatalog;
  atoms?: DeonticAtom[];
  validators?: DeclarativeValidatorRule[];
  tool_mappings?: ToolMappingRule[];
  discharge_matchers?: DischargeMatcher[];
  dispatcher_tools?: string[];
  canonical_tool_prefixes?: string[];
  policies?: {
    default_unresolved_policy?: UnresolvedPolicy;
    default_hit_policy?: HitPolicy;
  };
  default_unresolved_policy?: UnresolvedPolicy;
  default_hit_policy?: HitPolicy;
  kb_hash?: string;
}

export interface ComposedKnowledgeBase {
  packs: NormalizedPackMeta[];
  pack_order: string[];
  manifests: PackManifest[];
  ontologies: DomainOntology[];
  ontology: MergedDomainOntology;
  catalog: AtomCatalog;
  catalogs: AtomCatalog[];
  merged_classes: Record<string, OntologyClassDef>;
  merged_trusted_issuers: Record<string, TrustedIssuerDef>;
  atoms: DeonticAtom[];
  atomsById: Map<string, DeonticAtom>;
  atomPackMap: Map<string, string>;
  atom_pack_map: Record<string, string>;
  atom_provenance_map: Record<string, ProvenanceMode>;
  atom_origin: Record<string, { pack_id: string; provenance_mode: ProvenanceMode }>;
  provenance_authorities?: ProvenanceAuthority[];
  validators: DeclarativeValidatorRule[];
  tool_mappings: ToolMappingRule[];
  discharge_matchers: DischargeMatcher[];
  dispatcher_tools: string[];
  canonical_tool_prefixes: string[];
  namespace_prefixes: Array<{ prefix: string; iri: string }>;
  source_texts: Record<string, string>;
  default_unresolved_policy: UnresolvedPolicy;
  default_hit_policy: HitPolicy;
  kb_hash: string;
}

// === Evaluation, Validation, Invariants & Explain Contracts ===

export interface PresentedCredential {
  issuer: string;
  role: string;
  claim: string;
  expires_at?: string;
}

export interface EvaluateRequest {
  subject: string;
  action: string;
  resource: string;
  credentials?: PresentedCredential[];
  world_facts?: Record<string, WorldFactInput>;
  context?: Record<string, unknown>;
  taint?: TaintState;
  context_taint?: "clean" | "untrusted";
  tainted_inputs?: string[];
  sensitivity_tier?: SensitivityTier;
  observed_violations?: string[];
  now_iso?: string;
}

export interface EvaluateOptions {
  unresolved_policy?: UnresolvedPolicy;
  default_hit_policy?: HitPolicy;
  hit_policy?: HitPolicy;
  now_iso?: string;
  /** Host/operator-supplied document pins required to satisfy require_deterministic_facts or sealed guards. */
  trustedPins?: readonly TrustedDocumentPin[];
  /** Alias for trustedPins. */
  trusted_pins?: readonly TrustedDocumentPin[];
  /** Shadow audit mode: non-sealed blocks log without halting; sealed bans remain enforced unless allowShadowSealed is true. */
  shadow?: boolean;
  /** Explicit opt-in to shadow even sealed: true bans (never driven by environment variables). */
  allowShadowSealed?: boolean;
  /** Request trust posture; derived fail-closed to "untrusted" if request or facts are tainted. */
  requestTrust?: RequestTrust;
  request_trust?: RequestTrust;
}

export interface ToolEvalOptions extends EvaluateOptions {
  subject?: string;
  credentials?: PresentedCredential[];
  world_facts?: Record<string, WorldFactInput>;
  observed_violations?: string[];
  now_iso?: string;
  context?: Record<string, unknown>;
  taint?: TaintState;
  context_taint?: "clean" | "untrusted";
  tainted_inputs?: string[];
  sensitivity_tier?: SensitivityTier;
  resource_class_override?: string;
  allowArgsTrustFields?: boolean;
  /** Behavior for genuinely unmapped non-dispatcher tools (default "deny"). */
  unmappedToolPolicy?: UnmappedToolPolicy;
  unmapped_tool_policy?: UnmappedToolPolicy;
  /** Optional additional dispatcher tool names merged with pack + default dispatcher_tools. */
  dispatcherTools?: readonly string[];
  /** Internal recursion counter for bounded dispatcher unwrapping. */
  _dispatchDepth?: number;
}

export interface EvaluationContextMeta {
  subject: string;
  action: string;
  resource: string;
  action_classes: string[];
  resource_classes: string[];
  rejected_credentials: Array<{ issuer: string; role: string; reason: string }>;
  overridden_prohibitions: string[];
  blocked_permissions: string[];
  taint_escalations: string[];
  tainted: boolean;
  request_trust?: RequestTrust;
}

export interface EvaluateResult {
  verdict: DeonticVerdict;
  execution_decision: ExecutionDecision;
  matched_rule_ids: string[];
  priority_trace: string[];
  issued_obligations: string[];
  waived_by_dispensation: string[];
  active_ctd_duties: string[];
  unresolved_facts: string[];
  rejected_advisory_facts: string[];
  decision_outputs: Record<string, unknown>;
  kb_hash: string;
  taint_escalated?: boolean;
  blocking_atom_ids?: string[];
  sealed_blocked?: boolean;
  sealed_atom_ids?: string[];
  shadow?: boolean;
  shadow_would_decision?: ExecutionDecision;
  shadow_would_ctd_duties?: string[];
  rejected_permissions?: Array<{ atom_id: string; reason: string }>;
  applied_overrides?: string[];
  evaluation_meta?: EvaluationContextMeta;
}

export interface ValidationIssue {
  severity: ValidationSeverity;
  code: string;
  atom_id?: string;
  pack_id?: string;
  message: string;
}

export interface ValidationOptions {
  strictCompleteness?: boolean;
  ontology?: DomainOntology;
  provenanceMode?: ProvenanceMode;
  validators?: DeclarativeValidatorRule[];
  sourceTexts?: Record<string, string>;
}

export interface ValidationResult {
  passed: boolean;
  atom_count: number;
  modality_counts: Record<DeonticModality, number>;
  high_reciprocal_count: number;
  unresolved_external_refs: string[];
  errors: ValidationIssue[];
  warnings: ValidationIssue[];
}

export interface ValidationReport extends ValidationResult {
  pack_results?: Array<{ pack_id: string; result: ValidationResult }>;
  kb_hash?: string;
  audit?: AuditReport;
}

export type AuditCheckId =
  | "AUD-01_RDFS_UNORDERED_CONFLICT"
  | "AUD-02_DEAD_OR_UNDECLARED_RULE"
  | "AUD-03_UNREACHABLE_EDGE_OR_DISCHARGE"
  | "AUD-04_DETERMINISTIC_GUARD_AND_PROBE_GAP"
  | "AUD-05_TOOL_MAPPING_COVERAGE"
  | "AUD-06_ENFORCEMENT_HYGIENE";

export type AuditProfile = "soundness" | "posture" | "all";

export const VALID_AUDIT_CHECK_IDS: readonly AuditCheckId[] = [
  "AUD-01_RDFS_UNORDERED_CONFLICT",
  "AUD-02_DEAD_OR_UNDECLARED_RULE",
  "AUD-03_UNREACHABLE_EDGE_OR_DISCHARGE",
  "AUD-04_DETERMINISTIC_GUARD_AND_PROBE_GAP",
  "AUD-05_TOOL_MAPPING_COVERAGE",
  "AUD-06_ENFORCEMENT_HYGIENE",
];

export const VALID_AUDIT_PROFILES: ReadonlySet<AuditProfile> = new Set<AuditProfile>([
  "soundness",
  "posture",
  "all",
]);

export interface AuditIssue extends ValidationIssue {
  check_id: AuditCheckId;
  related_atom_id?: string;
  witness?: { action?: string; resource?: string; field?: string };
}

export interface AuditOptions {
  checks?: AuditCheckId[];
  profile?: AuditProfile;
  max_findings?: number;
  max_pair_checks?: number;
  /** Optional list of runtime-registered tool names verified by AUD-06 against discharge_matchers. */
  available_tools?: readonly string[];
}

export interface AuditReport {
  schema_version: "1.1.0";
  kb_hash: string;
  passed: boolean;
  truncated: boolean;
  checks_run: AuditCheckId[];
  atom_count: number;
  errors: AuditIssue[];
  warnings: AuditIssue[];
}

export type InvariantId =
  | "INV-01_NO_QUARANTINED_SOURCE"
  | "INV-02_ACYCLIC_GRAPHS"
  | "INV-03_SEALED_PROHIBITIONS_UNOVERRIDABLE"
  | "INV-04_NO_PROHIBITION_DISPENSATION"
  | "INV-05_DETERMINISTIC_GUARD_INTEGRITY"
  | "INV-06_CONSTRUCTIVE_SEALED_BYPASS";

export interface InvariantCheck {
  id: InvariantId | string;
  name: string;
  passed: boolean;
  checked_count: number;
  details: string[];
  violating_atom_ids?: string[];
}

export interface InvariantReport {
  passed: boolean;
  kb_hash: string;
  checks: InvariantCheck[];
  errors: ValidationIssue[];
  warnings: ValidationIssue[];
}

export interface ExplainOptions {
  include_quotes?: boolean;
  /** When "untrusted", redacts numeric thresholds and internal predicate values from explanation text. */
  request_trust?: RequestTrust;
}

export interface ExplainStep {
  phase:
    | "precheck"
    | "scope"
    | "credentials"
    | "predicates"
    | "advisory_guard"
    | "precedence"
    | "obligations"
    | "dispensation"
    | "ctd"
    | "taint"
    | "outputs"
    | "verdict";
  atom_id?: string;
  status: "applied" | "skipped" | "rejected" | "blocked" | "info";
  summary: string;
}

export interface ExplainMatchedRule {
  id: string;
  pack_id?: string;
  modality: DeonticModality;
  operator: DeonticOperator;
  actor: string;
  required_state: string;
  citation: string;
  sealed: boolean;
  require_deterministic_facts: boolean;
  reciprocal_binding?: ReciprocalBinding;
  quote?: string;
}

export interface ExplainReport {
  verdict: DeonticVerdict;
  execution_decision: ExecutionDecision;
  kb_hash: string;
  summary: string;
  scope?: {
    subject: string;
    action: string;
    resource: string;
    action_superclasses: string[];
    resource_superclasses: string[];
  };
  matched_rules: ExplainMatchedRule[];
  priority_overrides: string[];
  blocked_permissions: string[];
  rejected_permissions: Array<{ atom_id: string; reason: string }>;
  rejected_credentials: string[];
  active_prohibitions: string[];
  issued_obligations: Array<{ id: string; required_state?: string; citation?: string }>;
  waived_by_dispensation: Array<{ obligation_id: string; dispensation_id: string; citation?: string }>;
  active_ctd_duties: Array<{ id: string; modality: DeonticModality; required_state?: string; citation?: string }>;
  unresolved_facts: string[];
  rejected_advisory_facts: string[];
  taint_escalations: string[];
  decision_outputs: Record<string, unknown>;
  priority_trace: string[];
  steps: ExplainStep[];
  markdown: string;
  text: string;
}

// === Bounded What-If & Probes ===

export type WhatIfChangeKind = "set_fact" | "add_credential" | "enable_dispensation";

export interface WhatIfChange {
  kind: WhatIfChangeKind;
  key: string;
  from?: unknown;
  to: unknown;
  description: string;
}

export interface WhatIfSolution {
  changes: WhatIfChange[];
  resulting_verdict: DeonticVerdict;
  resulting_execution_decision: ExecutionDecision;
}

export interface WhatIfOptions {
  target_verdict?: "allow" | "ask" | "force_ask";
  max_changes?: number;
  max_evals?: number;
  max_solutions?: number;
  unresolved_policy?: UnresolvedPolicy;
  trustedPins?: readonly TrustedDocumentPin[];
  trusted_pins?: readonly TrustedDocumentPin[];
  /** Controls whether counterfactual flip targets are exposed (defaults to false in hook/MCP adapters). */
  expose_what_if?: boolean;
  /** Derived fail-closed to "untrusted" when input is tainted; suppresses flip targets & thresholds. */
  request_trust?: RequestTrust;
  /** Optional operator-only audit callback receiving the unsuppressed diagnostic result. */
  onOperatorDiagnostic?: (diagnostic: WhatIfResult) => void;
}

export interface WhatIfResult {
  satisfiable: boolean;
  initial_verdict: DeonticVerdict;
  target_verdict: "allow" | "ask" | "force_ask";
  solutions: WhatIfSolution[];
  blocking_atoms: string[];
  eval_count: number;
  truncated: boolean;
  kb_hash: string;
  oracle_suppressed?: boolean;
  suppression_reason?: string;
}

export interface CompileProbesOptions {
  atom_ids?: string[];
  sensitivity_max?: SensitivityTier;
  default_high_threshold?: number;
  default_low_threshold?: number;
}

export interface IngestProbesOptions {
  source_text?: string;
  strict_locate?: boolean;
  /** Host/operator-supplied trusted document pins required for byte_verified + trusted_pinned promotion. */
  trusted_pins?: readonly TrustedDocumentPin[];
  trustedPins?: readonly TrustedDocumentPin[];
  /** Explicit trust tag for source_text; defaults to pinned-match check (untrusted if no pin matches). */
  source_text_trust?: FactTrustLevel;
}

// === JSON Schemas, Pack Loader & Scaffolder ===

export type SchemaName = "pack" | "atoms" | "ontology" | "probe-bundle";

export interface SchemaValidationError {
  path: string;
  message: string;
  keyword?: string;
}

export interface SchemaValidationResult {
  valid: boolean;
  errors: SchemaValidationError[];
}

export interface PackLoadOptions {
  confinementRoot?: string;
  maxFileBytes?: number;
}

export interface InitPackOptions {
  targetDir: string;
  packId: string;
  mode: ProvenanceMode;
  prefix?: string;
  title?: string;
  format?: "yaml" | "json";
}

export interface InitPackResult {
  packDir: string;
  filesCreated: string[];
  packId: string;
  mode: ProvenanceMode;
}

export interface ScanInput {
  text: string;
  docId: string;
  versionStatus?: VersionStatus;
  adoptionStamp?: string;
  lexicon?: ScanLexicon;
}

// === Decision Receipts (RFC 8785 JCS + Salted/HMAC Commitments + Optional Signing) ===

export interface RedactedCommitment {
  redacted: true;
  sensitivity_tier: "T2_personal" | "T3_restricted";
  commitment_alg: "hmac-sha256";
  salt_hex?: string;
  key_id?: string;
  commitment: string;
}

export interface ReceiptSignature {
  alg: "HMAC-SHA256" | "Ed25519";
  key_id?: string;
  value_hex: string;
}

export interface DecisionReceipt {
  receipt_version: "1.0.0";
  kb_hash: string;
  timestamp_iso: string;
  subject: string;
  action?: string;
  resource?: string;
  tool?: string;
  verdict: DeonticVerdict;
  execution_decision: ExecutionDecision;
  matched_rule_ids: string[];
  blocking_atom_ids: string[];
  issued_obligations: string[];
  active_ctd_duties: string[];
  ctd_state: {
    armed: string[];
    discharged: string[];
    pending_count: number;
  };
  sensitivity_tier: SensitivityTier;
  shadow: boolean;
  redacted_args: Record<string, unknown>;
  prev_receipt_hash: string | null;
  receipt_hash: string;
  integrity_mode: "content_addressed" | "chained" | "signed_hmac" | "signed_ed25519";
  signature?: ReceiptSignature;
  otel_attributes: Record<string, string | number | boolean>;
}

// === Lifecycle Hooks & Confined MCP Server ===

export type HookEventType = "PreToolUse" | "PostToolUse" | "Stop" | "generic";
export type HookDecision = ExecutionDecision | "continue";

export interface PreToolUseStdin {
  toolCall?: { name?: string; args?: Record<string, unknown> };
  tool_call?: { name?: string; args?: Record<string, unknown> };
  stepIdx?: number;
  conversationId?: string;
  workspacePaths?: string[];
  transcriptPath?: string;
  artifactDirectoryPath?: string;
  modelName?: string;
}

export interface PreToolUseStdout {
  decision: ExecutionDecision;
  reason: string;
  shadow?: boolean;
  shadow_would_decision?: ExecutionDecision;
}

export interface PostToolUseStdin {
  stepIdx?: number;
  error?: string;
  conversationId?: string;
}

export type PostToolUseStdout = Record<string, never>;

export interface StopStdin {
  executionNum?: number;
  terminationReason?: string;
  error?: string;
  fullyIdle?: boolean;
  conversationId?: string;
}

export type StopStdout = { decision: "continue"; reason: string } | Record<string, never>;

export interface GenericHookStdin {
  tool?: string;
  action?: string;
  resource?: string;
  subject?: string;
  args?: Record<string, unknown>;
  context?: Record<string, unknown>;
  world_facts?: Record<string, WorldFactInput>;
  credentials?: PresentedCredential[];
  observed_violations?: string[];
  taint?: TaintState;
  sensitivity_tier?: SensitivityTier;
  now_iso?: string;
}

export interface HookStateWritRecord {
  writ_id: string;
  nonce: string;
  args_sha256: string;
  expires_at_iso: string;
  claimed: boolean;
  claimed_at_iso?: string;
}

export interface HookStateEntry {
  stepIdx: number;
  toolName: string;
  argsSummary: Record<string, unknown>;
  active_ctd_duties: string[];
  issued_obligations: string[];
  sealed_blocked?: boolean;
  discharged: boolean;
  recorded_at: string;
  writ?: HookStateWritRecord;
}

export interface ConversationHookState {
  schema_version?: "2.0.0";
  conversation_id: string;
  continue_count: number;
  steps: Record<string, HookStateEntry>;
  undischarged_duties: string[];
  armed_sealed_duties?: string[];
  sequence?: number;
  prev_state_hash?: string;
  state_hash?: string;
  state_hmac?: string;
}

// === Single-Use Nonced WritOfExecution & Dual-Signed ExecutionObservationReceipt (Nomos Pattern) ===

export interface WritOfExecution {
  writ_version: "1.0.0";
  writ_id: string;
  kb_hash: string;
  intent_hash: string;
  tool_name: string;
  args_sha256: string;
  target_agent_id: string;
  sensitivity_tier: SensitivityTier;
  issued_at_iso: string;
  expires_at_iso: string;
  max_executions: 1;
  nonce: string;
  decision_receipt_hash: string;
  writ_hash: string;
  signature: ReceiptSignature;
}

export type ExecutionVerificationStage =
  | "passed"
  | "nonce_rejected"
  | "sandbox_denied"
  | "execution_failed"
  | "timeout";

export interface ExecutionObservationReceipt {
  obs_version: "1.0.0";
  writ_id: string;
  decision_receipt_hash: string;
  executor_id: string;
  tool_name: string;
  args_sha256: string;
  success: boolean;
  exit_code: number | null;
  stdout_sha256: string;
  stderr_sha256: string;
  verification_stage: ExecutionVerificationStage;
  executed_at_iso: string;
  prev_receipt_hash: string | null;
  obs_hash: string;
  signature: ReceiptSignature;
}

// === Pre-Parse Ed25519 Signed Policy Packs & Anti-Regression Counter (yaml-sigil-rs / APF Pattern) ===

export interface PackSignatureEnvelope {
  schema_version: "1.0.0";
  pack_id: string;
  key_id: string;
  alg: "Ed25519";
  policy_revision: number;
  not_before_iso: string;
  expires_at_iso: string;
  payload_sha256: string;
  /** Optional relative-path -> raw-byte SHA-256 map for multi-file directory packs. */
  members?: Record<string, string>;
  envelope_hash: string;
  sig_hex: string;
}

export interface TrustedPackKey {
  key_id: string;
  publicKey: CryptoKey;
  revoked?: boolean;
}

export interface PolicyCounterState {
  revision: number;
  payload_sha256: string;
}

// === Dual-Seam Sandbox Projection Contract (APF -> Foundry SecurityPolicy Parity) ===

export interface FoundryLandlockPolicy {
  read_only: string[];
  read_write: string[];
  denied: string[];
}

export interface FoundrySeccompPolicy {
  default_action: "SCMP_ACT_ALLOW" | "SCMP_ACT_ERRNO" | "SCMP_ACT_KILL" | "SCMP_ACT_TRAP";
  allowed_syscalls?: string[];
  denied_syscalls: string[];
}

export interface FoundryCgroupsV2Policy {
  memory_max: string;
  pids_max: number;
  cpu_max?: string;
  cpu_weight?: number;
}

export interface FoundryAntiHijackPolicy {
  enforce_canonical_31: boolean;
  blocked_keys: string[];
}

export type FoundryPermissionVerdict = "allow" | "deny" | "judge" | "prompt";

export interface FoundryToolPermissionRule {
  tool_name: string;
  argument_hash: string;
  verdict: FoundryPermissionVerdict;
  reason?: string;
  created_at?: string;
}

export interface FoundryToolPermissionsPolicy {
  default_verdict: FoundryPermissionVerdict;
  rules: FoundryToolPermissionRule[];
}

export interface FoundrySecurityPolicy {
  $schema?: string;
  id: string;
  name: string;
  version: string;
  description?: string;
  landlock: FoundryLandlockPolicy;
  seccomp: FoundrySeccompPolicy;
  cgroups_v2: FoundryCgroupsV2Policy;
  anti_hijack_blocklist: FoundryAntiHijackPolicy;
  tool_permissions: FoundryToolPermissionsPolicy;
}

export type McpToolName =
  | "deontic_evaluate"
  | "deontic_what_if"
  | "deontic_list_packs"
  | "deontic_validate_pack";

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcError {
  code: number;
  message: string;
  data?: unknown;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: JsonRpcError;
}

// === High-Level Engine Options ===

export interface EngineOptions {
  shadow?: boolean;
  allowShadowSealed?: boolean;
  unmappedToolPolicy?: UnmappedToolPolicy;
  unresolvedPolicy?: UnresolvedPolicy;
  hitPolicy?: HitPolicy;
  exposeWhatIf?: boolean;
  requestTrust?: RequestTrust;
  trustedPins?: readonly TrustedDocumentPin[];
  dispatcherTools?: readonly string[];
  receiptSigningKey?: CryptoKey;
  receiptSigningAlg?: "HMAC-SHA256" | "Ed25519";
  receiptHmacKey?: Uint8Array | string;
  receiptKeyId?: string;
}
