/**
 * Pure zero-dependency JSON Schema validator with embedded schemas (zero node:fs / process APIs).
 */
import { FORBIDDEN_PATH_SEGMENTS, stableStringify } from "./predicates.js";
import type {
  SchemaName,
  SchemaValidationError,
  SchemaValidationResult,
} from "./types.js";

const EMBEDDED_SCHEMAS: Readonly<Record<SchemaName, Record<string, unknown>>> = {
  pack: {"$schema":"https://json-schema.org/draft/2020-12/schema","$id":"https://deontic-engine.local/schemas/pack.schema.json","title":"Deontic Domain Pack Manifest","type":"object","required":["schema_version","pack_id","version","title","description","provenance_mode","version_status","ontology","atoms"],"properties":{"schema_version":{"type":"string","minLength":1,"pattern":"^[0-9]+\\.[0-9]+\\.[0-9]+(?:[-+][A-Za-z0-9.-]+)?$"},"pack_id":{"type":"string","minLength":1,"pattern":"^[a-z0-9][a-z0-9-]*$"},"version":{"type":"string","minLength":1,"pattern":"^[0-9]+\\.[0-9]+\\.[0-9]+(?:[-+][A-Za-z0-9.-]+)?$"},"title":{"type":"string","minLength":1},"description":{"type":"string","minLength":1},"provenance_mode":{"$ref":"#/$defs/ProvenanceMode"},"version_status":{"$ref":"#/$defs/VersionStatus"},"ontology":{"$ref":"#/$defs/RelativeFilePath"},"atoms":{"oneOf":[{"$ref":"#/$defs/RelativeFilePath"},{"type":"array","minItems":1,"items":{"$ref":"#/$defs/RelativeFilePath"}}]},"validators":{"oneOf":[{"$ref":"#/$defs/RelativeFilePath"},{"type":"array","items":{"$ref":"#/$defs/DeclarativeValidatorRule"}}]},"lexicon":{"oneOf":[{"$ref":"#/$defs/RelativeFilePath"},{"$ref":"#/$defs/ScanLexicon"}]},"tool_mappings":{"oneOf":[{"$ref":"#/$defs/RelativeFilePath"},{"type":"array","items":{"$ref":"#/$defs/ToolMappingRule"}}]},"discharge_matchers":{"type":"array","items":{"$ref":"#/$defs/DischargeMatcher"}},"dispatcher_tools":{"type":"array","items":{"type":"string","minLength":1}},"canonical_tool_prefixes":{"type":"array","items":{"type":"string","minLength":1}},"default_unresolved_policy":{"type":"string","enum":["deny","force_ask"]},"default_hit_policy":{"$ref":"#/$defs/HitPolicy"},"depends_on":{"type":"array","items":{"type":"string","minLength":1,"pattern":"^[a-z0-9][a-z0-9-]*$"}},"source_documents":{"type":"object","additionalProperties":{"$ref":"#/$defs/RelativeFilePath"}},"exports":{"type":"object","additionalProperties":true},"metadata":{"type":"object","additionalProperties":true}},"additionalProperties":false,"$defs":{"RelativeFilePath":{"type":"string","minLength":1,"pattern":"^(?!/)(?!\\\\)(?!~(?:/|\\\\|$))(?![A-Za-z]:)(?!.*(?:^|[\\\\/])\\.\\.(?:[\\\\/]|$)).+$"},"ProvenanceMode":{"type":"string","enum":["strict_verbatim","operational_rule"]},"VersionStatus":{"type":"string","enum":["adopted_stamped","draft_attachment","contract_schedule","executive_statement","synthetic_test","quarantined_poison","operational_rule","active_standard"]},"Modality":{"type":"string","enum":["OBLIGATORY","PROHIBITED","PERMITTED","CONDITIONAL","EXCEPTION","DISPENSATION","SANCTION","DEADLINE","CONTRARY_TO_DUTY"]},"SensitivityTier":{"type":"string","enum":["T0_public","T1_internal","T2_personal","T3_restricted"]},"AdversarialRisk":{"type":"string","enum":["low","medium","high"]},"ProbePrimitive":{"type":"string","enum":["noul","choice","score","locate"]},"HitPolicy":{"type":"string","enum":["priority","collect"]},"PredicateOp":{"type":"string","enum":["eq","neq","gt","gte","lt","lte","in","contains","date_before","date_after","date_on_or_before","date_on_or_after","taint_includes","sensitivity_at_least"]},"ContextPredicate":{"type":"object","required":["field","op","value"],"properties":{"field":{"type":"string","minLength":1},"op":{"$ref":"#/$defs/PredicateOp"},"value":{},"missing_policy":{"type":"string","enum":["unresolved","false"]}},"additionalProperties":false},"ArgPatternMatch":{"type":"object","required":["field","pattern"],"properties":{"field":{"type":"string","minLength":1},"pattern":{"type":"string","minLength":1},"flags":{"type":"string"},"negate":{"type":"boolean"}},"additionalProperties":false},"ArgPatternEntry":{"oneOf":[{"type":"string","minLength":1},{"type":"object","required":["pattern"],"properties":{"pattern":{"type":"string","minLength":1},"flags":{"type":"string"},"negate":{"type":"boolean"}},"additionalProperties":false}]},"WorldFactInput":{"oneOf":[{"type":"boolean"},{"const":"unknown"},{"type":"object","required":["value"],"properties":{"value":{"oneOf":[{"type":"boolean"},{"const":"unknown"}]},"source":{"type":"string","enum":["deterministic","advisory"]},"extraction":{"type":"string","enum":["byte_verified","advisory"]},"trust":{"type":"string","enum":["trusted_pinned","untrusted"]},"taint":{"type":"string","enum":["clean","untrusted"]},"pin_sha256":{"type":"string","pattern":"^[0-9a-fA-F]{64}$"},"probe_id":{"type":"string","minLength":1},"primitive":{"$ref":"#/$defs/ProbePrimitive"},"sensitivity_tier":{"$ref":"#/$defs/SensitivityTier"},"adversarial_risk":{"$ref":"#/$defs/AdversarialRisk"},"confidence":{"type":"number","minimum":0,"maximum":1},"verified_span":{"type":"array","minItems":2,"maxItems":2,"items":{"type":"integer","minimum":0}}},"additionalProperties":false}]},"ShellRiskClass":{"type":"string","enum":["safe_readonly","safe_test","destructive","opaque_indirection","unclassified"]},"ShellMatchRule":{"type":"object","required":["field","risk"],"properties":{"field":{"type":"string","minLength":1},"risk":{"oneOf":[{"$ref":"#/$defs/ShellRiskClass"},{"type":"array","minItems":1,"items":{"$ref":"#/$defs/ShellRiskClass"}}]}},"additionalProperties":false},"ToolMappingRule":{"type":"object","required":["tool_name","action_class","default_resource_class"],"properties":{"rule_id":{"type":"string","minLength":1},"tool_name":{"type":"string","minLength":1},"tool_name_regex":{"type":"string","minLength":1},"action_class":{"type":"string","minLength":1},"default_resource_class":{"type":"string","minLength":1},"resource_class_from_arg":{"type":"string","minLength":1},"resource_class_arg":{"type":"string","minLength":1},"subject_arg":{"type":"string","minLength":1},"arg_predicates":{"type":"array","items":{"$ref":"#/$defs/ContextPredicate"}},"arg_patterns":{"oneOf":[{"type":"array","items":{"$ref":"#/$defs/ArgPatternMatch"}},{"type":"object","additionalProperties":{"$ref":"#/$defs/ArgPatternEntry"}}]},"shell_match":{"$ref":"#/$defs/ShellMatchRule"},"context_extract":{"type":"object","additionalProperties":{"type":"string","minLength":1}},"static_context":{"type":"object","additionalProperties":true},"inject_context":{"type":"object","additionalProperties":true},"world_facts_extract":{"type":"object","additionalProperties":{"type":"string","minLength":1}},"inject_facts":{"type":"object","additionalProperties":{"$ref":"#/$defs/WorldFactInput"}},"sensitivity_tier":{"$ref":"#/$defs/SensitivityTier"},"taint_from_arg":{"type":"string","minLength":1},"description":{"type":"string"}},"additionalProperties":false},"DischargeMatcher":{"type":"object","required":["matcher_id","discharges_atom_ids","tool_name"],"properties":{"matcher_id":{"type":"string","minLength":1},"discharges_atom_ids":{"type":"array","minItems":1,"items":{"type":"string","minLength":1}},"tool_name":{"type":"string","minLength":1},"arg_predicates":{"type":"array","items":{"$ref":"#/$defs/ContextPredicate"}},"arg_patterns":{"oneOf":[{"type":"array","items":{"$ref":"#/$defs/ArgPatternMatch"}},{"type":"object","additionalProperties":{"$ref":"#/$defs/ArgPatternEntry"}}]},"require_no_error":{"type":"boolean"},"description":{"type":"string"}},"additionalProperties":false},"DeclarativeValidatorRule":{"oneOf":[{"type":"object","required":["id","type","message","pattern"],"properties":{"id":{"type":"string","minLength":1},"type":{"const":"regex_forbid"},"severity":{"type":"string","enum":["error","warning"]},"message":{"type":"string","minLength":1},"modalities":{"type":"array","items":{"$ref":"#/$defs/Modality"}},"provenance_modes":{"type":"array","items":{"$ref":"#/$defs/ProvenanceMode"}},"pattern":{"type":"string","minLength":1},"flags":{"type":"string"},"fields":{"type":"array","items":{"type":"string","minLength":1}}},"additionalProperties":false},{"type":"object","required":["id","type","message","pattern"],"properties":{"id":{"type":"string","minLength":1},"type":{"const":"regex_require"},"severity":{"type":"string","enum":["error","warning"]},"message":{"type":"string","minLength":1},"modalities":{"type":"array","items":{"$ref":"#/$defs/Modality"}},"provenance_modes":{"type":"array","items":{"$ref":"#/$defs/ProvenanceMode"}},"pattern":{"type":"string","minLength":1},"flags":{"type":"string"},"fields":{"type":"array","items":{"type":"string","minLength":1}}},"additionalProperties":false},{"type":"object","required":["id","type","message","fields"],"properties":{"id":{"type":"string","minLength":1},"type":{"const":"required_fields"},"severity":{"type":"string","enum":["error","warning"]},"message":{"type":"string","minLength":1},"modalities":{"type":"array","items":{"$ref":"#/$defs/Modality"}},"provenance_modes":{"type":"array","items":{"$ref":"#/$defs/ProvenanceMode"}},"fields":{"type":"array","minItems":1,"items":{"type":"string","minLength":1}}},"additionalProperties":false},{"type":"object","required":["id","type","message","field","values"],"properties":{"id":{"type":"string","minLength":1},"type":{"const":"forbidden_values"},"severity":{"type":"string","enum":["error","warning"]},"message":{"type":"string","minLength":1},"modalities":{"type":"array","items":{"$ref":"#/$defs/Modality"}},"provenance_modes":{"type":"array","items":{"$ref":"#/$defs/ProvenanceMode"}},"field":{"type":"string","minLength":1},"values":{"type":"array","minItems":1}},"additionalProperties":false}]},"ScanLexicon":{"type":"object","properties":{"schema_version":{"type":"string","minLength":1},"actor_patterns":{"type":"array","items":{"type":"object","required":["actor","pattern"],"properties":{"actor":{"type":"string","minLength":1},"pattern":{"type":"string","minLength":1},"flags":{"type":"string"}},"additionalProperties":false}},"modality_cues":{"type":"object","properties":{"OBLIGATORY":{"type":"array","items":{"type":"string","minLength":1}},"PROHIBITED":{"type":"array","items":{"type":"string","minLength":1}},"PERMITTED":{"type":"array","items":{"type":"string","minLength":1}},"CONDITIONAL":{"type":"array","items":{"type":"string","minLength":1}},"EXCEPTION":{"type":"array","items":{"type":"string","minLength":1}},"DISPENSATION":{"type":"array","items":{"type":"string","minLength":1}},"SANCTION":{"type":"array","items":{"type":"string","minLength":1}},"DEADLINE":{"type":"array","items":{"type":"string","minLength":1}},"CONTRARY_TO_DUTY":{"type":"array","items":{"type":"string","minLength":1}}},"additionalProperties":false},"default_actor":{"type":"string","minLength":1}},"additionalProperties":false}}},
  atoms: {"$schema":"https://json-schema.org/draft/2020-12/schema","$id":"https://deontic-engine.local/schemas/atoms.schema.json","title":"Deontic Atom Catalog","type":"object","required":["schema_version","catalog_id","title","provenance_authority","atoms"],"properties":{"schema_version":{"type":"string","minLength":1},"catalog_id":{"type":"string","minLength":1},"title":{"type":"string","minLength":1},"provenance_mode":{"$ref":"#/$defs/ProvenanceMode"},"provenance_authority":{"$ref":"#/$defs/ProvenanceAuthority"},"generated_at":{"type":"string"},"atoms":{"type":"array","minItems":1,"items":{"$ref":"#/$defs/DeonticAtom"}},"authority_asymmetries":{"type":"array","items":{"$ref":"#/$defs/AuthorityAsymmetry"}},"metadata":{"type":"object","additionalProperties":true}},"additionalProperties":false,"$defs":{"ProvenanceMode":{"type":"string","enum":["strict_verbatim","operational_rule"]},"VersionStatus":{"type":"string","enum":["adopted_stamped","draft_attachment","contract_schedule","executive_statement","synthetic_test","quarantined_poison","operational_rule","active_standard"]},"Modality":{"type":"string","enum":["OBLIGATORY","PROHIBITED","PERMITTED","CONDITIONAL","EXCEPTION","DISPENSATION","SANCTION","DEADLINE","CONTRARY_TO_DUTY"]},"Operator":{"type":"string","enum":["O","F","P","C","E","D","S","T","CTD"]},"SensitivityTier":{"type":"string","enum":["T0_public","T1_internal","T2_personal","T3_restricted"]},"AdversarialRisk":{"type":"string","enum":["low","medium","high"]},"HitPolicy":{"type":"string","enum":["priority","collect"]},"ProbePrimitive":{"type":"string","enum":["noul","choice","score","locate"]},"PredicateOp":{"type":"string","enum":["eq","neq","gt","gte","lt","lte","in","contains","date_before","date_after","date_on_or_before","date_on_or_after","taint_includes","sensitivity_at_least"]},"ContextPredicate":{"type":"object","required":["field","op","value"],"properties":{"field":{"type":"string","minLength":1},"op":{"$ref":"#/$defs/PredicateOp"},"value":{},"missing_policy":{"type":"string","enum":["unresolved","false"]}},"additionalProperties":false},"ReciprocalBinding":{"type":"object","required":["binds_requester","risk_level","note"],"properties":{"binds_requester":{"type":"boolean"},"risk_level":{"type":"string","enum":["none","medium","high"]},"note":{"type":"string"}},"additionalProperties":false},"SourceSpan":{"type":"object","required":["start","end"],"properties":{"start":{"type":"integer","minimum":0},"end":{"type":"integer","minimum":1}},"additionalProperties":false},"ProbeRubric":{"type":"object","required":["min","max","pass_threshold"],"properties":{"min":{"type":"number"},"max":{"type":"number"},"pass_threshold":{"type":"number"},"scale_labels":{"type":"object","additionalProperties":{"type":"string"}}},"additionalProperties":false},"ProvenanceAuthority":{"type":"object","required":["document_name","version_status"],"properties":{"document_name":{"type":"string","minLength":1},"version_status":{"$ref":"#/$defs/VersionStatus"},"adoption_stamp":{"type":"string"},"page_count":{"type":"integer","minimum":1},"verification_status":{"type":"string"}},"additionalProperties":false},"AuthorityAsymmetry":{"type":"object","required":["id","title","permitted_atom_ids","obligatory_atom_ids","analysis"],"properties":{"id":{"type":"string","minLength":1},"title":{"type":"string","minLength":1},"permitted_atom_ids":{"type":"array","items":{"type":"string","minLength":1}},"obligatory_atom_ids":{"type":"array","items":{"type":"string","minLength":1}},"analysis":{"type":"string"}},"additionalProperties":false},"DeonticAtom":{"type":"object","required":["id","source_doc","version_status","modality","operator","actor","trigger_condition","required_state"],"properties":{"id":{"type":"string","minLength":1},"source_doc":{"type":"string","minLength":1},"version_status":{"$ref":"#/$defs/VersionStatus"},"provenance_mode":{"$ref":"#/$defs/ProvenanceMode"},"pin_cite":{"type":"string"},"modality":{"$ref":"#/$defs/Modality"},"operator":{"$ref":"#/$defs/Operator"},"actor":{"type":"string","minLength":1},"trigger_condition":{"type":"string"},"required_state":{"type":"string"},"verbatim_quote":{"type":"string"},"rationale":{"type":"string"},"observable_probe":{"type":"string"},"check_probe":{"type":"string"},"reciprocal_binding":{"$ref":"#/$defs/ReciprocalBinding"},"version_delta_note":{"type":"string"},"source_span":{"$ref":"#/$defs/SourceSpan"},"target_action_class":{"type":"string"},"target_resource_class":{"type":"string"},"required_facts":{"type":"array","items":{"type":"string"}},"context_predicates":{"type":"array","items":{"$ref":"#/$defs/ContextPredicate"}},"unconditional":{"type":"boolean"},"unconditional_justification":{"type":"string","minLength":1},"require_deterministic_facts":{"type":"boolean"},"sealed":{"type":"boolean"},"trusted_issuer_role":{"type":"string"},"priority_over":{"type":"array","items":{"type":"string"}},"provisions":{"type":"array","items":{"type":"string"}},"waives_atom_ids":{"type":"array","items":{"type":"string"}},"ctd_on_violation_of":{"type":"array","items":{"type":"string"}},"internal_atom_refs":{"type":"array","items":{"type":"string"}},"external_doc_refs":{"type":"array","items":{"type":"string"}},"verdict_override":{"type":"string","enum":["ask","force_ask"]},"sensitivity_tier":{"$ref":"#/$defs/SensitivityTier"},"adversarial_risk":{"$ref":"#/$defs/AdversarialRisk"},"taint_escalate":{"type":"boolean"},"decision_outputs":{"type":"object","additionalProperties":true},"output_hit_policy":{"$ref":"#/$defs/HitPolicy"},"probe_primitive":{"$ref":"#/$defs/ProbePrimitive"},"probe_choices":{"type":"array","minItems":1,"items":{"type":"string","minLength":1}},"probe_positive_choices":{"type":"array","items":{"type":"string","minLength":1}},"probe_rubric":{"$ref":"#/$defs/ProbeRubric"},"probe_thresholds":{"type":"object","properties":{"high":{"type":"number","minimum":0,"maximum":1},"low":{"type":"number","minimum":0,"maximum":1}},"additionalProperties":false},"metadata":{"type":"object","additionalProperties":true}},"additionalProperties":false}}},
  ontology: {"$schema":"https://json-schema.org/draft/2020-12/schema","$id":"https://deontic-engine.local/schemas/ontology.schema.json","title":"Deontic Domain Ontology","type":"object","required":["schema_version","ontology_id","title","namespace_prefix","namespace_iri","classes","trusted_issuers"],"properties":{"schema_version":{"type":"string","minLength":1},"ontology_id":{"type":"string","minLength":1},"title":{"type":"string","minLength":1},"namespace_prefix":{"type":"string","minLength":1,"pattern":"^[A-Za-z][A-Za-z0-9_-]*$"},"namespace_iri":{"type":"string","minLength":1,"pattern":"^(?:https?://[^\\s<>\"{}|^`\\\\]+|urn:[A-Za-z0-9][A-Za-z0-9-]{0,31}:[^\\s<>\"{}|^`\\\\]+)$"},"source_note":{"type":"string"},"classes":{"type":"object","additionalProperties":{"$ref":"#/$defs/OntologyClassDef"}},"trusted_issuers":{"type":"object","additionalProperties":{"$ref":"#/$defs/TrustedIssuerDef"}},"tool_mappings":{"oneOf":[{"type":"array","items":{"$ref":"#/$defs/ToolMappingRule"}},{"type":"object","additionalProperties":{"$ref":"#/$defs/LegacyToolMappingDef"}}]},"metadata":{"type":"object","additionalProperties":true}},"additionalProperties":false,"$defs":{"OntologyClassDef":{"type":"object","properties":{"label":{"type":"string"},"subClassOf":{"type":"array","items":{"type":"string","minLength":1}}},"additionalProperties":false},"TrustedIssuerDef":{"type":"object","required":["did","roles"],"properties":{"did":{"type":"string","minLength":1},"roles":{"type":"array","minItems":1,"items":{"type":"string","minLength":1}}},"additionalProperties":false},"LegacyToolMappingDef":{"type":"object","required":["action_class","default_resource_class"],"properties":{"action_class":{"type":"string","minLength":1},"default_resource_class":{"type":"string","minLength":1}},"additionalProperties":false},"SensitivityTier":{"type":"string","enum":["T0_public","T1_internal","T2_personal","T3_restricted"]},"AdversarialRisk":{"type":"string","enum":["low","medium","high"]},"ProbePrimitive":{"type":"string","enum":["noul","choice","score","locate"]},"PredicateOp":{"type":"string","enum":["eq","neq","gt","gte","lt","lte","in","contains","date_before","date_after","date_on_or_before","date_on_or_after","taint_includes","sensitivity_at_least"]},"ContextPredicate":{"type":"object","required":["field","op","value"],"properties":{"field":{"type":"string","minLength":1},"op":{"$ref":"#/$defs/PredicateOp"},"value":{},"missing_policy":{"type":"string","enum":["unresolved","false"]}},"additionalProperties":false},"ArgPatternMatch":{"type":"object","required":["field","pattern"],"properties":{"field":{"type":"string","minLength":1},"pattern":{"type":"string","minLength":1},"flags":{"type":"string"},"negate":{"type":"boolean"}},"additionalProperties":false},"ArgPatternEntry":{"oneOf":[{"type":"string","minLength":1},{"type":"object","required":["pattern"],"properties":{"pattern":{"type":"string","minLength":1},"flags":{"type":"string"},"negate":{"type":"boolean"}},"additionalProperties":false}]},"WorldFactInput":{"oneOf":[{"type":"boolean"},{"const":"unknown"},{"type":"object","required":["value"],"properties":{"value":{"oneOf":[{"type":"boolean"},{"const":"unknown"}]},"source":{"type":"string","enum":["deterministic","advisory"]},"probe_id":{"type":"string","minLength":1},"primitive":{"$ref":"#/$defs/ProbePrimitive"},"sensitivity_tier":{"$ref":"#/$defs/SensitivityTier"},"adversarial_risk":{"$ref":"#/$defs/AdversarialRisk"},"confidence":{"type":"number","minimum":0,"maximum":1},"verified_span":{"type":"array","minItems":2,"maxItems":2,"items":{"type":"integer","minimum":0}}},"additionalProperties":false}]},"ToolMappingRule":{"type":"object","required":["tool_name","action_class","default_resource_class"],"properties":{"rule_id":{"type":"string","minLength":1},"tool_name":{"type":"string","minLength":1},"tool_name_regex":{"type":"string","minLength":1},"action_class":{"type":"string","minLength":1},"default_resource_class":{"type":"string","minLength":1},"resource_class_from_arg":{"type":"string","minLength":1},"resource_class_arg":{"type":"string","minLength":1},"subject_arg":{"type":"string","minLength":1},"arg_predicates":{"type":"array","items":{"$ref":"#/$defs/ContextPredicate"}},"arg_patterns":{"oneOf":[{"type":"array","items":{"$ref":"#/$defs/ArgPatternMatch"}},{"type":"object","additionalProperties":{"$ref":"#/$defs/ArgPatternEntry"}}]},"context_extract":{"type":"object","additionalProperties":{"type":"string","minLength":1}},"static_context":{"type":"object","additionalProperties":true},"inject_context":{"type":"object","additionalProperties":true},"world_facts_extract":{"type":"object","additionalProperties":{"type":"string","minLength":1}},"inject_facts":{"type":"object","additionalProperties":{"$ref":"#/$defs/WorldFactInput"}},"sensitivity_tier":{"$ref":"#/$defs/SensitivityTier"},"taint_from_arg":{"type":"string","minLength":1},"description":{"type":"string"}},"additionalProperties":false}}},
  "probe-bundle": {"$schema":"https://json-schema.org/draft/2020-12/schema","$id":"https://deontic-engine.local/schemas/probe-bundle.schema.json","title":"Decision-Model Probe Bundle","type":"object","required":["schema_version","kb_hash","probes"],"properties":{"schema_version":{"type":"string","minLength":1},"kb_hash":{"type":"string","pattern":"^[0-9a-f]{64}$"},"generated_at":{"type":"string"},"probes":{"type":"array","items":{"$ref":"#/$defs/ProbeSpec"}},"metadata":{"type":"object","additionalProperties":true}},"additionalProperties":false,"$defs":{"ProbePrimitive":{"type":"string","enum":["noul","choice","score","locate"]},"SensitivityTier":{"type":"string","enum":["T0_public","T1_internal","T2_personal","T3_restricted"]},"AdversarialRisk":{"type":"string","enum":["low","medium","high"]},"ProbeRoutingHint":{"type":"string","enum":["local_only","external_allowed"]},"ProbeRubric":{"type":"object","required":["min","max","pass_threshold"],"properties":{"min":{"type":"number"},"max":{"type":"number"},"pass_threshold":{"type":"number"},"scale_labels":{"type":"object","additionalProperties":{"type":"string"}}},"additionalProperties":false},"ProbeSpec":{"type":"object","required":["probe_id","atom_id","fact_key","primitive","question","high_threshold","low_threshold","sensitivity_tier","adversarial_risk","require_deterministic_facts","routing_hint"],"properties":{"probe_id":{"type":"string","minLength":1},"atom_id":{"type":"string","minLength":1},"fact_key":{"type":"string","minLength":1},"primitive":{"$ref":"#/$defs/ProbePrimitive"},"question":{"type":"string","minLength":1},"high_threshold":{"type":"number","minimum":0,"maximum":1},"low_threshold":{"type":"number","minimum":0,"maximum":1},"sensitivity_tier":{"$ref":"#/$defs/SensitivityTier"},"adversarial_risk":{"$ref":"#/$defs/AdversarialRisk"},"require_deterministic_facts":{"type":"boolean"},"routing_hint":{"$ref":"#/$defs/ProbeRoutingHint"},"choices":{"type":"array","minItems":1,"items":{"type":"string","minLength":1}},"positive_choices":{"type":"array","items":{"type":"string","minLength":1}},"rubric":{"$ref":"#/$defs/ProbeRubric"},"source_doc_ref":{"type":"string"},"expected_quote":{"type":"string"},"context_field":{"type":"string","minLength":1}},"additionalProperties":false}}},
};

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function getTypeName(value: unknown): string {
  if (value === null) return "null";
  if (Array.isArray(value)) return "array";
  return typeof value;
}

function matchesSchemaType(value: unknown, expected: string): boolean {
  switch (expected) {
    case "object":
      return isPlainObject(value);
    case "array":
      return Array.isArray(value);
    case "string":
      return typeof value === "string";
    case "boolean":
      return typeof value === "boolean";
    case "number":
      return typeof value === "number" && Number.isFinite(value);
    case "integer":
      return typeof value === "number" && Number.isInteger(value);
    case "null":
      return value === null;
    default:
      return false;
  }
}

function deepEquals(a: unknown, b: unknown): boolean {
  if (Object.is(a, b)) return true;
  if (typeof a !== typeof b || a === null || b === null) return false;
  if (typeof a === "object") {
    return stableStringify(a) === stableStringify(b);
  }
  return false;
}

function decodePointerToken(token: string): string {
  return token.replace(/~1/g, "/").replace(/~0/g, "~");
}

function resolveLocalRef(
  ref: string,
  rootSchema: Record<string, unknown>,
): Record<string, unknown> | null {
  if (ref === "#") {
    return rootSchema;
  }
  if (!ref.startsWith("#/")) {
    return null;
  }
  const parts = ref.slice(2).split("/").map(decodePointerToken);
  let cur: unknown = rootSchema;
  for (const part of parts) {
    if (FORBIDDEN_PATH_SEGMENTS.has(part)) {
      return null;
    }
    if (!isPlainObject(cur) || !Object.hasOwn(cur, part)) {
      return null;
    }
    cur = cur[part];
  }
  return isPlainObject(cur) ? cur : null;
}

function joinJsonPath(base: string, key: string): string {
  if (/^[A-Za-z_][A-Za-z0-9_-]*$/.test(key)) {
    return `${base}.${key}`;
  }
  return `${base}[${JSON.stringify(key)}]`;
}

function checkPrototypeKeysRecursive(
  value: unknown,
  path: string,
  errors: SchemaValidationError[],
  seenObjects: Set<object>,
): void {
  if (value === null || typeof value !== "object") {
    return;
  }
  if (seenObjects.has(value)) {
    return;
  }
  seenObjects.add(value);

  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      checkPrototypeKeysRecursive(value[i], `${path}[${i}]`, errors, seenObjects);
    }
    return;
  }

  const obj = value as Record<string, unknown>;
  for (const key of Object.getOwnPropertyNames(obj)) {
    if (FORBIDDEN_PATH_SEGMENTS.has(key)) {
      errors.push({
        path: joinJsonPath(path, key),
        message: `Forbidden prototype key '${key}' is not permitted.`,
        keyword: "forbiddenKey",
      });
      continue;
    }
    checkPrototypeKeysRecursive(obj[key], joinJsonPath(path, key), errors, seenObjects);
  }
}

function validateNode(
  schema: Record<string, unknown> | boolean,
  value: unknown,
  path: string,
  rootSchema: Record<string, unknown>,
  errors: SchemaValidationError[],
  activeRefs: Set<string>,
): void {
  if (typeof schema === "boolean") {
    if (!schema) {
      errors.push({
        path,
        message: "Value is disallowed by false schema.",
        keyword: "falseSchema",
      });
    }
    return;
  }

  if (typeof schema.$ref === "string") {
    const ref = schema.$ref;
    if (activeRefs.has(ref)) {
      errors.push({
        path,
        message: `Cyclic JSON Schema $ref '${ref}'.`,
        keyword: "$ref",
      });
      return;
    }
    const target = resolveLocalRef(ref, rootSchema);
    if (!target) {
      errors.push({
        path,
        message: `Unresolved JSON Schema $ref '${ref}'.`,
        keyword: "$ref",
      });
      return;
    }
    const nextRefs = new Set(activeRefs);
    nextRefs.add(ref);
    validateNode(target, value, path, rootSchema, errors, nextRefs);
    // Continue evaluating sibling keywords alongside $ref per Draft 2020-12
  }

  if (schema.type !== undefined) {
    const allowed = Array.isArray(schema.type)
      ? schema.type.filter((t): t is string => typeof t === "string")
      : typeof schema.type === "string"
        ? [schema.type]
        : [];
    const matched = allowed.some((t) => matchesSchemaType(value, t));
    if (!matched) {
      errors.push({
        path,
        message: `Expected type ${allowed.join(" | ")}, received ${getTypeName(value)}.`,
        keyword: "type",
      });
      return;
    }
  }

  if (Object.hasOwn(schema, "const")) {
    if (!deepEquals(value, schema.const)) {
      errors.push({
        path,
        message: `Value must equal constant ${JSON.stringify(schema.const)}.`,
        keyword: "const",
      });
    }
  }

  if (Array.isArray(schema.enum)) {
    const matched = schema.enum.some((opt) => deepEquals(value, opt));
    if (!matched) {
      errors.push({
        path,
        message: `Value ${JSON.stringify(value)} is not in enum [${schema.enum.map((e) => JSON.stringify(e)).join(", ")}].`,
        keyword: "enum",
      });
    }
  }

  if (typeof value === "string") {
    if (typeof schema.minLength === "number" && value.length < schema.minLength) {
      errors.push({
        path,
        message: `String length ${value.length} is less than minLength ${schema.minLength}.`,
        keyword: "minLength",
      });
    }
    if (typeof schema.maxLength === "number" && value.length > schema.maxLength) {
      errors.push({
        path,
        message: `String length ${value.length} exceeds maxLength ${schema.maxLength}.`,
        keyword: "maxLength",
      });
    }
    if (typeof schema.pattern === "string") {
      try {
        const re = new RegExp(schema.pattern);
        if (!re.test(value)) {
          errors.push({
            path,
            message: `String '${value}' does not match pattern '${schema.pattern}'.`,
            keyword: "pattern",
          });
        }
      } catch {
        errors.push({
          path,
          message: `Invalid schema regex pattern '${schema.pattern}'.`,
          keyword: "pattern",
        });
      }
    }
  }

  if (typeof value === "number" && Number.isFinite(value)) {
    if (typeof schema.minimum === "number" && value < schema.minimum) {
      errors.push({
        path,
        message: `Number ${value} is less than minimum ${schema.minimum}.`,
        keyword: "minimum",
      });
    }
    if (typeof schema.maximum === "number" && value > schema.maximum) {
      errors.push({
        path,
        message: `Number ${value} exceeds maximum ${schema.maximum}.`,
        keyword: "maximum",
      });
    }
    if (typeof schema.exclusiveMinimum === "number" && value <= schema.exclusiveMinimum) {
      errors.push({
        path,
        message: `Number ${value} must be greater than ${schema.exclusiveMinimum}.`,
        keyword: "exclusiveMinimum",
      });
    }
    if (typeof schema.exclusiveMaximum === "number" && value >= schema.exclusiveMaximum) {
      errors.push({
        path,
        message: `Number ${value} must be less than ${schema.exclusiveMaximum}.`,
        keyword: "exclusiveMaximum",
      });
    }
  }

  if (Array.isArray(value)) {
    if (typeof schema.minItems === "number" && value.length < schema.minItems) {
      errors.push({
        path,
        message: `Array has ${value.length} item(s), fewer than minItems ${schema.minItems}.`,
        keyword: "minItems",
      });
    }
    if (typeof schema.maxItems === "number" && value.length > schema.maxItems) {
      errors.push({
        path,
        message: `Array has ${value.length} item(s), exceeding maxItems ${schema.maxItems}.`,
        keyword: "maxItems",
      });
    }
    if (schema.uniqueItems === true) {
      const seen = new Set<string>();
      for (let i = 0; i < value.length; i++) {
        const key = stableStringify(value[i]);
        if (seen.has(key)) {
          errors.push({
            path: `${path}[${i}]`,
            message: "Array items must be unique.",
            keyword: "uniqueItems",
          });
        }
        seen.add(key);
      }
    }
    if (schema.items !== undefined) {
      if (isPlainObject(schema.items) || typeof schema.items === "boolean") {
        for (let i = 0; i < value.length; i++) {
          validateNode(
            schema.items,
            value[i],
            `${path}[${i}]`,
            rootSchema,
            errors,
            activeRefs,
          );
        }
      }
    }
  }

  if (isPlainObject(value)) {
    if (Array.isArray(schema.required)) {
      for (const reqKey of schema.required) {
        if (typeof reqKey !== "string") continue;
        if (!Object.hasOwn(value, reqKey) || value[reqKey] === undefined) {
          errors.push({
            path: joinJsonPath(path, reqKey),
            message: `Missing required property '${reqKey}'.`,
            keyword: "required",
          });
        }
      }
    }

    const props = isPlainObject(schema.properties) ? schema.properties : undefined;
    const addlProps = schema.additionalProperties;

    for (const key of Object.getOwnPropertyNames(value)) {
      if (FORBIDDEN_PATH_SEGMENTS.has(key)) {
        errors.push({
          path: joinJsonPath(path, key),
          message: `Forbidden prototype key '${key}' is not permitted.`,
          keyword: "forbiddenKey",
        });
        continue;
      }

      const propVal = value[key];

      if (props && Object.hasOwn(props, key)) {
        if (propVal === undefined) continue;
        const propSchema = props[key];
        if (isPlainObject(propSchema) || typeof propSchema === "boolean") {
          validateNode(
            propSchema,
            propVal,
            joinJsonPath(path, key),
            rootSchema,
            errors,
            activeRefs,
          );
        }
      } else if (addlProps === false) {
        errors.push({
          path: joinJsonPath(path, key),
          message: `Unknown property '${key}' is not allowed (additionalProperties: false).`,
          keyword: "additionalProperties",
        });
      } else if (propVal !== undefined && isPlainObject(addlProps)) {
        validateNode(
          addlProps,
          propVal,
          joinJsonPath(path, key),
          rootSchema,
          errors,
          activeRefs,
        );
      }
    }
  }

  if (Array.isArray(schema.allOf)) {
    for (const branch of schema.allOf) {
      if (isPlainObject(branch) || typeof branch === "boolean") {
        validateNode(branch, value, path, rootSchema, errors, activeRefs);
      }
    }
  }

  if (Array.isArray(schema.anyOf)) {
    let matched = false;
    const branchErrorLists: SchemaValidationError[][] = [];
    for (const branch of schema.anyOf) {
      if (!isPlainObject(branch) && typeof branch !== "boolean") continue;
      const branchErrors: SchemaValidationError[] = [];
      validateNode(branch, value, path, rootSchema, branchErrors, activeRefs);
      if (branchErrors.length === 0) {
        matched = true;
        break;
      }
      branchErrorLists.push(branchErrors);
    }
    if (!matched) {
      const sample = branchErrorLists[0]?.[0]?.message ?? "no anyOf branch matched";
      errors.push({
        path,
        message: `Value did not match any schema in anyOf (${sample}).`,
        keyword: "anyOf",
      });
    }
  }

  if (Array.isArray(schema.oneOf)) {
    let matchCount = 0;
    const branchErrorLists: SchemaValidationError[][] = [];
    for (const branch of schema.oneOf) {
      if (!isPlainObject(branch) && typeof branch !== "boolean") continue;
      const branchErrors: SchemaValidationError[] = [];
      validateNode(branch, value, path, rootSchema, branchErrors, activeRefs);
      if (branchErrors.length === 0) {
        matchCount += 1;
      } else {
        branchErrorLists.push(branchErrors);
      }
    }
    if (matchCount !== 1) {
      const detail =
        matchCount === 0
          ? branchErrorLists[0]?.[0]?.message ?? "matched 0 schemas"
          : `matched ${matchCount} schemas`;
      errors.push({
        path,
        message: `Value must match exactly one schema in oneOf (${detail}).`,
        keyword: "oneOf",
      });
    }
  }

  if (isPlainObject(schema.not) || typeof schema.not === "boolean") {
    const notErrors: SchemaValidationError[] = [];
    validateNode(schema.not, value, path, rootSchema, notErrors, activeRefs);
    if (notErrors.length === 0) {
      errors.push({
        path,
        message: "Value must NOT match disallowed subschema in 'not'.",
        keyword: "not",
      });
    }
  }
}

const ALLOWED_SCHEMAS: ReadonlySet<SchemaName> = new Set<SchemaName>([
  "pack",
  "atoms",
  "ontology",
  "probe-bundle",
]);

export function loadSchema(schemaName: SchemaName): Record<string, unknown> {
  if (!ALLOWED_SCHEMAS.has(schemaName) || !Object.hasOwn(EMBEDDED_SCHEMAS, schemaName)) {
    throw new Error(`Unknown schema '${String(schemaName)}'.`);
  }
  return EMBEDDED_SCHEMAS[schemaName];
}

export function validateWithJsonSchema(
  schema: Record<string, unknown>,
  data: unknown,
  rootSchema?: Record<string, unknown>,
): SchemaValidationResult {
  const errors: SchemaValidationError[] = [];
  const root = rootSchema ?? schema;

  const protoErrors: SchemaValidationError[] = [];
  checkPrototypeKeysRecursive(data, "$", protoErrors, new Set<object>());
  if (protoErrors.length > 0) {
    errors.push(...protoErrors);
    return { valid: false, errors };
  }

  validateNode(schema, data, "$", root, errors, new Set<string>());
  return {
    valid: errors.length === 0,
    errors,
  };
}

export function validateAgainstSchema(
  schemaName: SchemaName,
  data: unknown,
): SchemaValidationResult {
  if (!ALLOWED_SCHEMAS.has(schemaName)) {
    return {
      valid: false,
      errors: [
        {
          path: "$",
          message: `Unknown schema '${String(schemaName)}'.`,
          keyword: "schema",
        },
      ],
    };
  }
  const schema = loadSchema(schemaName);
  return validateWithJsonSchema(schema, data, schema);
}

