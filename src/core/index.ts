/**
 * `deontic-engine` — Zero-dependency universal ESM core policy, counterfactual recovery (what-if),
 * provenance firewall, and stateful Contrary-to-Duty (CTD) rollback runtime.
 *
 * Pure library surface (zero node:* / fs / process APIs): runs identically in
 * Node 22+, Bun, Deno, and edge Workers.
 *
 * Subpath exports:
 * - `deontic-engine`        (this module): core engine, evaluator, composer, invariants, AUD-01..06, what-if, receipts, shell-norm, YAML DSL
 * - `deontic-engine/pack`   : strict YAML 1.2 pack compiler, embedded schema validator, in-memory pack loader & scaffolder
 * - `deontic-engine/probes` : 4-primitive Decision-Model probe compiler & TrustedDocumentPin ingester
 * - `deontic-engine/rdf`    : W3C Rei / OWL Turtle export
 */

import { auditRules, parseAuditCheckToken, POSTURE_AUDIT_CHECKS, SOUNDNESS_AUDIT_CHECKS } from "./audit.js";
import {
  canonicalizeToolName,
  composePacks,
  composeSingleCatalog,
  computeKbHash,
  evaluateToolCall,
  toolNameMatches,
} from "./composer.js";
import {
  buildTrustedPinSet,
  elevateVerdict,
  evaluateDeonticRequest,
  evaluateWorldFactForAtom,
  hasUntrustedWorldFacts,
  reduceDecisionOutputs,
  resolveExecutionDecision,
} from "./evaluator.js";
import { explainResult } from "./explain.js";
import { verifyStackInvariants } from "./invariant.js";
import {
  createDecisionReceipt,
  type CreateReceiptInput,
  type CreateReceiptOptions,
  verifyDecisionReceipt,
  verifyReceiptChain,
} from "./receipt.js";
import type {
  AuditOptions,
  AuditReport,
  ComposedKnowledgeBase,
  DecisionReceipt,
  EngineOptions,
  EvaluateOptions,
  EvaluateRequest,
  EvaluateResult,
  ExplainOptions,
  ExplainReport,
  InvariantReport,
  LoadedPack,
  ToolEvalOptions,
  WhatIfOptions,
  WhatIfResult,
} from "./types.js";
import { solveWhatIf } from "./whatif.js";

/**
 * Convenience alias for `evaluateDeonticRequest`.
 */
export function evaluate(
  req: EvaluateRequest,
  stack: ComposedKnowledgeBase,
  opts?: EvaluateOptions,
): EvaluateResult {
  return evaluateDeonticRequest(req, stack, opts);
}

export interface DeonticEngine {
  readonly stack: ComposedKnowledgeBase;
  readonly kbHash: string;
  readonly options: Readonly<EngineOptions>;
  evaluate(req: EvaluateRequest, opts?: EvaluateOptions): EvaluateResult;
  evaluateTool(toolName: string, args: Record<string, unknown>, opts?: ToolEvalOptions): EvaluateResult;
  whatIf(req: EvaluateRequest, opts?: WhatIfOptions): WhatIfResult;
  explain(result: EvaluateResult, opts?: ExplainOptions): ExplainReport;
  createReceipt(
    input: CreateReceiptInput,
    opts?: CreateReceiptOptions,
  ): Promise<DecisionReceipt>;
  verifyInvariants(): InvariantReport;
  audit(opts?: AuditOptions): AuditReport;
}

/**
 * Create a reusable policy engine instance bound to a composed knowledge base (or array of packs)
 * with typed library options (`shadow`, `allowShadowSealed`, `unmappedToolPolicy`, `exposeWhatIf`,
 * `trustedPins`, `receiptSigningKey`, etc.).
 */
export function createEngine(
  packsOrStack: ComposedKnowledgeBase | LoadedPack | readonly LoadedPack[],
  options: EngineOptions = {},
): DeonticEngine {
  const stack: ComposedKnowledgeBase = Array.isArray(packsOrStack)
    ? composePacks([...packsOrStack])
    : "kb_hash" in packsOrStack && "atomsById" in packsOrStack
      ? (packsOrStack as ComposedKnowledgeBase)
      : composePacks([packsOrStack as LoadedPack]);

  const frozenOptions: Readonly<EngineOptions> = Object.freeze({ ...options });

  return {
    stack,
    kbHash: stack.kb_hash,
    options: frozenOptions,

    evaluate(req: EvaluateRequest, opts?: EvaluateOptions): EvaluateResult {
      return evaluateDeonticRequest(req, stack, {
        unresolved_policy: frozenOptions.unresolvedPolicy,
        hit_policy: frozenOptions.hitPolicy,
        shadow: frozenOptions.shadow,
        allowShadowSealed: frozenOptions.allowShadowSealed,
        requestTrust: frozenOptions.requestTrust,
        trustedPins: frozenOptions.trustedPins,
        ...opts,
      });
    },

    evaluateTool(
      toolName: string,
      args: Record<string, unknown>,
      opts?: ToolEvalOptions,
    ): EvaluateResult {
      return evaluateToolCall(toolName, args, stack, {
        unresolved_policy: frozenOptions.unresolvedPolicy,
        hit_policy: frozenOptions.hitPolicy,
        shadow: frozenOptions.shadow,
        allowShadowSealed: frozenOptions.allowShadowSealed,
        unmappedToolPolicy: frozenOptions.unmappedToolPolicy,
        requestTrust: frozenOptions.requestTrust,
        trustedPins: frozenOptions.trustedPins,
        dispatcherTools: frozenOptions.dispatcherTools,
        ...opts,
      });
    },

    whatIf(req: EvaluateRequest, opts?: WhatIfOptions): WhatIfResult {
      return solveWhatIf(req, stack, {
        unresolved_policy: frozenOptions.unresolvedPolicy,
        trustedPins: frozenOptions.trustedPins,
        expose_what_if: frozenOptions.exposeWhatIf,
        request_trust: frozenOptions.requestTrust,
        ...opts,
      });
    },

    explain(result: EvaluateResult, opts?: ExplainOptions): ExplainReport {
      return explainResult(result, stack, {
        request_trust: frozenOptions.requestTrust,
        ...opts,
      });
    },

    createReceipt(
      input: CreateReceiptInput,
      opts?: CreateReceiptOptions,
    ): Promise<DecisionReceipt> {
      return createDecisionReceipt(input, {
        commitmentHmacKey: frozenOptions.receiptHmacKey,
        commitmentKeyId: frozenOptions.receiptKeyId,
        signingKey: frozenOptions.receiptSigningKey ?? frozenOptions.receiptHmacKey,
        signingAlg: frozenOptions.receiptSigningAlg,
        signingKeyId: frozenOptions.receiptKeyId,
        ...opts,
      });
    },

    verifyInvariants(): InvariantReport {
      return verifyStackInvariants(stack);
    },

    audit(opts?: AuditOptions): AuditReport {
      return auditRules(stack, opts);
    },
  };
}

// === Types & Constants (types.ts — includes stable v1.0 -> v1.1 seam interfaces) ===
export type {
  AdversarialRisk,
  ArgPatternEntry,
  ArgPatternMatch,
  AtomCatalog,
  AuditCheckId,
  AuditIssue,
  AuditOptions,
  AuditProfile,
  AuditReport,
  AuthorityAsymmetry,
  CanonicalKbInput,
  CompileProbesOptions,
  ComposeOptions,
  ComposedKnowledgeBase,
  CompositionErrorCode,
  ContextPredicate,
  ConversationHookState,
  DecisionReceipt,
  DeclarativeValidatorBase,
  DeclarativeValidatorRule,
  DeclarativeValidatorRuleType,
  DeonticAtom,
  DeonticModality,
  DeonticOperator,
  DeonticVerdict,
  DischargeMatcher,
  DomainOntology,
  EngineOptions,
  EvaluateOptions,
  EvaluateRequest,
  EvaluateResult,
  EvaluateVerdict,
  EvaluationContextMeta,
  ExecutionDecision,
  ExplainMatchedRule,
  ExplainOptions,
  ExplainReport,
  ExplainStep,
  FactExtractionMethod,
  FactInput,
  FactProvenanceSource,
  FactTaintLevel,
  FactTrustLevel,
  FactValue,
  ForbiddenValuesValidatorRule,
  GenericHookStdin,
  HitPolicy,
  HookDecision,
  HookEventType,
  HookStateEntry,
  IngestedFact,
  IngestedFactsResult,
  IngestProbesOptions,
  InitPackOptions,
  InitPackResult,
  InvariantCheck,
  InvariantId,
  InvariantReport,
  JsonRpcError,
  JsonRpcRequest,
  JsonRpcResponse,
  LoadedPack,
  McpToolName,
  MergedDomainOntology,
  NormalizedPackMeta,
  OntologyClassDef,
  PackLoadOptions,
  PackManifest,
  PostToolUseStdin,
  PostToolUseStdout,
  PredicateEvalStatus,
  PredicateOp,
  PresentedCredential,
  PreToolUseStdin,
  PreToolUseStdout,
  ProbeAnswer,
  ProbeAnswers,
  ProbeBundle,
  ProbePrimitive,
  ProbeRoutingHint,
  ProbeRubric,
  ProbeSpec,
  ProvenanceAuthority,
  ProvenanceMode,
  ReceiptSignature,
  ReciprocalBinding,
  ReciprocalRiskLevel,
  RedactedCommitment,
  RegexForbidValidatorRule,
  RegexRequireValidatorRule,
  RequestTrust,
  RequiredFieldsValidatorRule,
  ScanInput,
  ScanLexicon,
  SchemaName,
  SchemaValidationError,
  SchemaValidationResult,
  SensitivityTier,
  ShellMatchRule,
  SourceSpan,
  StopStdin,
  StopStdout,
  StructuredFactValue,
  TaintState,
  ToolEvalOptions,
  ToolMappingRule,
  TrustedDocumentPin,
  TrustedIssuerDef,
  UnmappedToolPolicy,
  UnresolvedPolicy,
  ValidationIssue,
  ValidationOptions,
  ValidationReport,
  ValidationResult,
  ValidationSeverity,
  VersionStatus,
  WhatIfChange,
  WhatIfChangeKind,
  WhatIfOptions,
  WhatIfResult,
  WhatIfSolution,
  WorldFactInput,
} from "./types.js";

export {
  CompositionError,
  DEFAULT_DISPATCHER_TOOLS,
  EXECUTION_DECISION_RANK,
  MODALITY_TO_OPERATOR,
  SENSITIVITY_ORDER,
  VALID_ADVERSARIAL_RISKS,
  VALID_AUDIT_CHECK_IDS,
  VALID_AUDIT_PROFILES,
  VALID_MODALITIES,
  VALID_PREDICATE_OPS,
  VALID_PROBE_PRIMITIVES,
  VALID_PROVENANCE_MODES,
  VALID_RISK_LEVELS,
  VALID_SENSITIVITY_TIERS,
  VALID_VERSION_STATUSES,
  VERDICT_RANK,
} from "./types.js";

// === Predicates ===
export type {
  AlgebraicDisjointnessResult,
  AtomPredicatesResult,
  PathLookupResult,
  PredicateEvalDetail,
  PredicateFallbackTopLevel,
  PredicateSynthesisResult,
} from "./predicates.js";

export {
  arePredicatesAlgebraicallyDisjoint,
  compareSensitivity,
  evaluateAtomPredicates,
  evaluateContextPredicate,
  extractTaintTags,
  FORBIDDEN_PATH_SEGMENTS,
  isRequestTainted,
  isValidIso8601,
  isValidSensitivityTier,
  MAX_SYNTH_ARRAY_INDEX,
  maxSensitivityTier,
  parseStrictIso8601,
  parseStrictIso8601Ms,
  safeGetPath,
  stableStringify,
  synthesizeContextForPredicates,
  TRUST_SENSITIVE_CONTEXT_KEYS,
} from "./predicates.js";

// === Ontology & Modularized ReDoS Safety ===
export type { RegexSafetyOptions, RegexSafetyResult } from "./regex-safety.js";

export {
  collectTransitivePriorityTargets,
  compileSafeRegex,
  computeSuperClasses,
  detectOntologyCycles,
  detectPriorityCycles,
  findGraphCycles,
  hasPriorityOver,
  isRegexSafe,
} from "./ontology.js";

// === Evaluator, Composer, Invariant, Audit, Explain & What-If ===
export {
  auditRules,
  buildTrustedPinSet,
  canonicalizeToolName,
  composePacks,
  composeSingleCatalog,
  computeKbHash,
  elevateVerdict,
  evaluateDeonticRequest,
  evaluateToolCall,
  evaluateWorldFactForAtom,
  explainResult,
  hasUntrustedWorldFacts,
  parseAuditCheckToken,
  POSTURE_AUDIT_CHECKS,
  reduceDecisionOutputs,
  resolveExecutionDecision,
  solveWhatIf,
  SOUNDNESS_AUDIT_CHECKS,
  toolNameMatches,
  verifyStackInvariants,
};

// === Validators & Linter ===
export type { DeclarativeValidatorOptions } from "./validators.js";
export { runDeclarativeValidators, validateDeclarativeRuleDefs } from "./validators.js";
export {
  diffCatalogVersions,
  normalizeSourceTextForVerbatim,
  normalizeWhitespace,
  renderComplianceMatrix,
  renderMatrix,
  validateCatalog,
  validatePackOrCatalog,
} from "./linter.js";

// === Deterministic Shell Normalizer ===
export type {
  NormalizedShellCommand,
  ShellAnalysisResult,
  ShellRiskClass,
} from "./shell-norm.js";
export { analyzeShellCommand } from "./shell-norm.js";

// === RFC 8785 JCS Decision Receipts ===
export type {
  CreateReceiptInput,
  CreateReceiptOptions,
  ReceiptVerificationResult,
  RedactArgsOptions,
  VerifyReceiptOptions,
} from "./receipt.js";
export {
  canonicalizeJcs,
  createDecisionReceipt,
  createRedactionCommitment,
  inferFieldSensitivityTier,
  redactSensitiveArgs,
  verifyDecisionReceipt,
  verifyReceiptChain,
  verifyRedactionCommitment,
} from "./receipt.js";

// === StrictYAML-like YAML 1.2 Pack DSL ===
export type { StrictYamlErrorCode } from "./yaml-dsl.js";
export {
  compileYamlPack,
  parseStrictYaml,
  StrictYamlError,
  YAML_MAX_BYTES,
  YAML_MAX_DEPTH,
  YAML_MAX_KEYS,
} from "./yaml-dsl.js";

// === Pure SHA-256 / HMAC-SHA256 ===
export {
  bytesToHex,
  hexToBytes,
  hmacSha256Bytes,
  hmacSha256Hex,
  randomSaltHex,
  sha256Bytes,
  sha256Hex,
  timingSafeEqualHex,
} from "./sha256.js";

// === Single-Use Nonced Execution Writs & Dual-Signed Execution Observations (Nomos Pattern) ===
export type {
  ExecutionObservationReceipt,
  ExecutionVerificationStage,
  HookStateWritRecord,
  WritOfExecution,
} from "./types.js";
export type {
  CreateExecutionObservationInput,
  CreateExecutionObservationOptions,
  CreateExecutionWritInput,
  CreateExecutionWritOptions,
  PromotedExecutionEvidence,
  TrustedExecutorKey,
  VerifyAndClaimWritInput,
  VerifyExecutionObservationOptions,
  WritClaimFailureCode,
  WritClaimResult,
  WritNonceLedger,
} from "./writ.js";
export {
  computeArgsSha256,
  computeIntentHash,
  computeToolContextHash,
  createExecutionObservationReceipt,
  createExecutionWrit,
  InMemoryWritNonceLedger,
  verifyAndClaimExecutionWrit,
  verifyAndPromoteExecutionObservation,
  WRIT_TTL_SECONDS_BY_TIER,
} from "./writ.js";

// === Pre-Parse Ed25519 Signed Policy Packs, Anti-Regression Rollover & PolicyHolder ===
export type {
  PackSignatureEnvelope,
  PolicyCounterState,
  TrustedPackKey,
} from "./types.js";
export type {
  ActivePolicySnapshot,
  PackPayloadInput,
  PackVerifyErrorCode,
  PolicyHolderOptions,
  PolicyReloadFailureEvent,
  PolicyReloadResult,
  SignPackPayloadInput,
  VerifyPackBytesOptions,
  VerifyPackBytesResult,
} from "./pack-signing.js";
export {
  checkPolicyCounterRollover,
  computePackPayloadDigest,
  PolicyHolder,
  signPackPayloadBytes,
  verifyPackBytesBeforeParse,
} from "./pack-signing.js";

// === Deterministic Dual-Seam Foundry SecurityPolicy Projection (APF Pattern) ===
export type {
  FoundryAntiHijackPolicy,
  FoundryCgroupsV2Policy,
  FoundryLandlockPolicy,
  FoundryPermissionVerdict,
  FoundrySeccompPolicy,
  FoundrySecurityPolicy,
  FoundryToolPermissionRule,
  FoundryToolPermissionsPolicy,
} from "./types.js";
export type {
  PolicyValidationResult,
  ProjectSandboxOptions,
  ProjectSandboxResult,
} from "./sandbox-projection.js";
export {
  CANONICAL_31_BLOCKED_ENVS,
  MAX_CGROUPS_PIDS,
  NON_OVERRIDABLE_ENV_KEYS,
  projectToFoundrySecurityPolicy,
  REQUIRED_DENIED_SYSCALLS,
  SANDBOX_DECISION_OUTPUT_KEYS,
  validateFoundrySecurityPolicy,
} from "./sandbox-projection.js";
