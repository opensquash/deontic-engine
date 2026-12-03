import { stableStringify } from "./predicates.js";
import type {
  ComposedKnowledgeBase,
  DeonticAtom,
  EvaluateResult,
  ExplainMatchedRule,
  ExplainOptions,
  ExplainReport,
  ExplainStep,
} from "./types.js";

function formatCitation(atom: DeonticAtom): string {
  if (atom.pin_cite && atom.pin_cite.trim().length > 0) {
    return atom.pin_cite.trim();
  }
  if (atom.rationale && atom.rationale.trim().length > 0) {
    return atom.rationale.trim();
  }
  return atom.source_doc || "(no citation)";
}

function getAtomPackId(id: string, stack: ComposedKnowledgeBase): string | undefined {
  if (stack.atomPackMap && stack.atomPackMap.has(id)) {
    return stack.atomPackMap.get(id);
  }
  if (stack.atom_pack_map && Object.hasOwn(stack.atom_pack_map, id)) {
    return stack.atom_pack_map[id];
  }
  if (stack.atom_origin && Object.hasOwn(stack.atom_origin, id)) {
    return stack.atom_origin[id]?.pack_id;
  }
  return undefined;
}

export function explainResult(
  result: EvaluateResult,
  stack: ComposedKnowledgeBase,
  opts?: ExplainOptions,
): ExplainReport {
  const atoms = Array.isArray(stack.atoms) ? stack.atoms : [];
  const atomMap = stack.atomsById instanceof Map
    ? stack.atomsById
    : new Map<string, DeonticAtom>(atoms.map((a) => [a.id, a]));

  const includeQuotes = opts?.include_quotes === true;
  const trace = Array.isArray(result.priority_trace) ? result.priority_trace : [];
  const meta = result.evaluation_meta;

  const uniqueMatchedIds = [
    ...new Set(Array.isArray(result.matched_rule_ids) ? result.matched_rule_ids : []),
  ];
  const matchedRules: ExplainMatchedRule[] = uniqueMatchedIds.map((id) => {
    const atom = atomMap.get(id);
    if (!atom) {
      return {
        id,
        modality: "OBLIGATORY",
        operator: "O",
        actor: "unknown",
        required_state: "(not in stack)",
        citation: "(missing atom)",
        sealed: false,
        require_deterministic_facts: false,
      };
    }
    const base: ExplainMatchedRule = {
      id: atom.id,
      pack_id: getAtomPackId(atom.id, stack),
      modality: atom.modality,
      operator: atom.operator,
      actor: atom.actor,
      required_state: atom.required_state,
      citation: formatCitation(atom),
      sealed: atom.sealed === true,
      require_deterministic_facts: atom.require_deterministic_facts === true || atom.sealed === true,
      reciprocal_binding: atom.reciprocal_binding,
    };
    if (includeQuotes && atom.verbatim_quote) {
      const q = atom.verbatim_quote.trim();
      base.quote = q.length > 240 ? `${q.slice(0, 237)}...` : q;
    }
    return base;
  });

  const priorityOverrideSet = new Set<string>();
  for (const entry of trace) {
    if (entry.startsWith("rule_priority:")) {
      priorityOverrideSet.add(entry.slice("rule_priority:".length));
    }
  }
  const priorityOverrides = [...priorityOverrideSet];

  const blockedSet = new Set<string>(meta?.blocked_permissions ?? []);
  for (const entry of trace) {
    if (entry.startsWith("prohibition_blocks_permission:")) {
      blockedSet.add(entry.slice("prohibition_blocks_permission:".length));
    } else if (entry === "equal_priority_conflict_fail_closed") {
      blockedSet.add(entry);
    } else if (entry.startsWith("sealed_prohibition_unoverridable:")) {
      blockedSet.add(entry);
    }
  }
  const blockedPermissions = [...blockedSet];

  const rejectedCredSet = new Set<string>();
  for (const rc of meta?.rejected_credentials ?? []) {
    rejectedCredSet.add(`${rc.issuer} (${rc.role}): ${rc.reason}`);
  }
  for (const entry of trace) {
    if (
      entry.startsWith("credential_rejected_or_missing:") ||
      entry.startsWith("dispensation_credential_missing:")
    ) {
      rejectedCredSet.add(entry);
    }
  }
  const rejectedCredentials = [...rejectedCredSet];

  const activeProhibitionSet = new Set<string>();
  for (const entry of trace) {
    if (entry.startsWith("prohibition_active:")) {
      activeProhibitionSet.add(entry.slice("prohibition_active:".length));
    }
  }
  const activeProhibitions = [...activeProhibitionSet];

  const taintSet = new Set<string>(meta?.taint_escalations ?? []);
  for (const entry of trace) {
    if (entry.startsWith("taint_escalated:")) {
      taintSet.add(entry.slice("taint_escalated:".length));
    }
  }
  const taintEscalations = [...taintSet];

  const uniqueIssuedIds = [
    ...new Set(Array.isArray(result.issued_obligations) ? result.issued_obligations : []),
  ];
  const issuedObligations = uniqueIssuedIds.map((id) => {
    const atom = atomMap.get(id);
    return {
      id,
      required_state: atom?.required_state,
      citation: atom ? formatCitation(atom) : undefined,
    };
  });

  const uniqueWaivedEntries = [
    ...new Set(Array.isArray(result.waived_by_dispensation) ? result.waived_by_dispensation : []),
  ];
  const waivedByDispensation = uniqueWaivedEntries.map((entry) => {
    const marker = "(waived_by:";
    const idx = entry.indexOf(marker);
    if (idx > 0 && entry.endsWith(")")) {
      const obId = entry.slice(0, idx);
      const dispId = entry.slice(idx + marker.length, -1);
      const dispAtom = atomMap.get(dispId);
      return {
        obligation_id: obId,
        dispensation_id: dispId,
        citation: dispAtom ? formatCitation(dispAtom) : undefined,
      };
    }
    return {
      obligation_id: entry,
      dispensation_id: "unknown",
    };
  });

  const uniqueCtdIds = [
    ...new Set(Array.isArray(result.active_ctd_duties) ? result.active_ctd_duties : []),
  ];
  const activeCtdDuties = uniqueCtdIds.map((id) => {
    const atom = atomMap.get(id);
    return {
      id,
      modality: atom?.modality ?? "CONTRARY_TO_DUTY",
      required_state: atom?.required_state,
      citation: atom ? formatCitation(atom) : undefined,
    };
  });

  const rejectedPermSeen = new Set<string>();
  const rejectedPermissions: Array<{ atom_id: string; reason: string }> = [];
  for (const rp of Array.isArray(result.rejected_permissions) ? result.rejected_permissions : []) {
    if (!rp || typeof rp.atom_id !== "string" || typeof rp.reason !== "string") continue;
    const key = `${rp.atom_id}\0${rp.reason}`;
    if (!rejectedPermSeen.has(key)) {
      rejectedPermSeen.add(key);
      rejectedPermissions.push(rp);
    }
  }
  const unresolvedFacts = [
    ...new Set(Array.isArray(result.unresolved_facts) ? result.unresolved_facts : []),
  ];
  const rejectedAdvisoryFacts = [
    ...new Set(Array.isArray(result.rejected_advisory_facts) ? result.rejected_advisory_facts : []),
  ];

  // Build ExplainStep trace
  const steps: ExplainStep[] = [];
  const precheckMarker = trace.find(
    (t) =>
      t.startsWith("quarantined_poison_fail_closed") ||
      t.startsWith("ontology_cycle_fail_closed") ||
      t.startsWith("priority_cycle_fail_closed") ||
      t === "invalid_now_iso_fail_closed" ||
      t === "missing_action_or_resource_fail_closed",
  );
  if (precheckMarker) {
    steps.push({ phase: "precheck", status: "blocked", summary: precheckMarker });
  }
  if (meta) {
    steps.push({
      phase: "scope",
      status: "info",
      summary: `subject=${meta.subject} action=${meta.action} (${meta.action_classes.join(", ")}) resource=${meta.resource} (${meta.resource_classes.join(", ")})`,
    });
  }
  for (const rc of rejectedCredentials) {
    steps.push({ phase: "credentials", status: "rejected", summary: rc });
  }
  for (const af of rejectedAdvisoryFacts) {
    steps.push({
      phase: "advisory_guard",
      status: "rejected",
      summary: `Advisory probe rejected on deterministic guard fact: ${af}`,
    });
  }
  for (const po of priorityOverrides) {
    steps.push({ phase: "precedence", status: "applied", summary: `Priority override: ${po}` });
  }
  for (const ap of activeProhibitions) {
    steps.push({
      phase: "precedence",
      atom_id: ap,
      status: "blocked",
      summary: `Active prohibition: ${ap}`,
    });
  }
  for (const ob of issuedObligations) {
    steps.push({
      phase: "obligations",
      atom_id: ob.id,
      status: "applied",
      summary: `Issued obligation: ${ob.id}`,
    });
  }
  for (const w of waivedByDispensation) {
    steps.push({
      phase: "dispensation",
      atom_id: w.dispensation_id,
      status: "applied",
      summary: `${w.obligation_id} waived by ${w.dispensation_id}`,
    });
  }
  for (const ctd of activeCtdDuties) {
    steps.push({
      phase: "ctd",
      atom_id: ctd.id,
      status: "applied",
      summary: `Activated ${ctd.modality}: ${ctd.id}`,
    });
  }
  for (const te of taintEscalations) {
    steps.push({ phase: "taint", status: "applied", summary: `Taint escalation: ${te}` });
  }
  steps.push({
    phase: "verdict",
    status: result.verdict === "allow" ? "applied" : "blocked",
    summary: `verdict=${result.verdict}, execution_decision=${result.execution_decision}`,
  });

  // Concise single-sentence summary
  let summary = "";
  if (precheckMarker) {
    summary = `Request failed closed (${result.execution_decision}) during pre-checks due to ${precheckMarker}.`;
  } else if (result.verdict === "deny") {
    if (activeProhibitions.length > 0) {
      summary = `Request denied (${result.execution_decision}) by active prohibition(s): ${activeProhibitions.join(", ")}.`;
    } else if (trace.includes("default_deny_explicit_perm_implicit_proh")) {
      summary = `Request denied (${result.execution_decision}) under default-deny because no matching permission with valid credentials applied.`;
    } else {
      summary = `Request denied (${result.execution_decision}) after precedence resolution.`;
    }
  } else if (result.verdict === "unresolved") {
    const parts: string[] = [];
    if (unresolvedFacts.length > 0) {
      parts.push(`unresolved facts [${unresolvedFacts.join(", ")}]`);
    }
    if (rejectedAdvisoryFacts.length > 0) {
      parts.push(`rejected advisory facts [${rejectedAdvisoryFacts.join(", ")}]`);
    }
    summary = `Request is unresolved (execution_decision=${result.execution_decision}) due to ${parts.join(" and ") || "missing facts"}.`;
  } else if (result.verdict === "force_ask") {
    const reasons: string[] = [];
    if (taintEscalations.length > 0) {
      reasons.push(`taint escalation (${taintEscalations.join(", ")})`);
    }
    if (trace.some((t) => t.startsWith("verdict_override:"))) {
      reasons.push("force_ask verdict override");
    }
    summary = `Request requires forced interactive confirmation (force_ask) due to ${reasons.join(" and ") || "policy escalation"}.`;
  } else if (result.verdict === "ask") {
    summary = `Request requires interactive confirmation (ask) under matched policy rules.`;
  } else {
    const rejectedPermIds = new Set(rejectedPermissions.map((rp) => rp.atom_id));
    const winningPerms = matchedRules
      .filter(
        (r) =>
          (r.modality === "PERMITTED" || r.modality === "EXCEPTION") &&
          !rejectedPermIds.has(r.id),
      )
      .map((r) => r.id);
    const details: string[] = [];
    if (priorityOverrides.length > 0) {
      details.push(`overrides [${priorityOverrides.join(", ")}]`);
    }
    if (issuedObligations.length > 0) {
      details.push(`${issuedObligations.length} obligation(s)`);
    }
    if (waivedByDispensation.length > 0) {
      details.push(`${waivedByDispensation.length} dispensation waiver(s)`);
    }
    if (activeCtdDuties.length > 0) {
      details.push(`${activeCtdDuties.length} active CTD duty/duties`);
    }
    summary = `Request allowed via [${winningPerms.join(", ") || "permission"}]${details.length > 0 ? ` with ${details.join(", ")}` : ""}.`;
  }

  // Concise Markdown formatter (omit empty optional subsections)
  const mdLines: string[] = [
    "## Deontic Evaluation Proof Trace",
    "",
    `- **Verdict:** \`${result.verdict}\` (Execution Decision: \`${result.execution_decision}\`)`,
    `- **KB Hash:** \`${result.kb_hash}\``,
    `- **Summary:** ${summary}`,
  ];

  if (meta) {
    mdLines.push(
      "",
      "### Scope",
      `- **Subject:** \`${meta.subject}\``,
      `- **Action:** \`${meta.action}\` (classes: ${meta.action_classes.join(", ")})`,
      `- **Resource:** \`${meta.resource}\` (classes: ${meta.resource_classes.join(", ")})`,
    );
  }

  if (matchedRules.length > 0) {
    mdLines.push("", "### Matched Rules");
    for (const r of matchedRules) {
      const tags = [
        r.pack_id ? `pack=${r.pack_id}` : undefined,
        r.sealed ? "sealed" : undefined,
        r.require_deterministic_facts ? "deterministic_only" : undefined,
      ]
        .filter(Boolean)
        .join(", ");
      mdLines.push(
        `- \`${r.id}\` [${r.modality}/${r.operator}] (${r.actor}): ${r.required_state} — _${r.citation}_${tags ? ` (${tags})` : ""}`,
      );
      if (r.quote) {
        mdLines.push(`  > "${r.quote}"`);
      }
    }
  }

  if (priorityOverrides.length > 0 || blockedPermissions.length > 0 || activeProhibitions.length > 0) {
    mdLines.push("", "### Priority & Conflict Resolution");
    for (const ap of activeProhibitions) mdLines.push(`- Active prohibition: \`${ap}\``);
    for (const po of priorityOverrides) mdLines.push(`- Override applied: \`${po}\``);
    for (const bp of blockedPermissions) mdLines.push(`- Blocked/Conflict: \`${bp}\``);
  }

  if (rejectedCredentials.length > 0 || unresolvedFacts.length > 0 || rejectedAdvisoryFacts.length > 0 || taintEscalations.length > 0) {
    mdLines.push("", "### Credentials & Fact Guards");
    for (const rc of rejectedCredentials) mdLines.push(`- Credential issue: ${rc}`);
    for (const uf of unresolvedFacts) mdLines.push(`- Unresolved fact: \`${uf}\``);
    for (const af of rejectedAdvisoryFacts) mdLines.push(`- Rejected advisory fact: \`${af}\``);
    for (const te of taintEscalations) mdLines.push(`- Taint escalation: \`${te}\``);
  }

  if (issuedObligations.length > 0 || waivedByDispensation.length > 0 || activeCtdDuties.length > 0) {
    mdLines.push("", "### Obligations, Dispensations & CTDs");
    for (const ob of issuedObligations) {
      mdLines.push(`- Obligation \`${ob.id}\`${ob.required_state ? `: ${ob.required_state}` : ""}`);
    }
    for (const w of waivedByDispensation) {
      mdLines.push(`- Dispensation \`${w.dispensation_id}\` waived \`${w.obligation_id}\``);
    }
    for (const ctd of activeCtdDuties) {
      mdLines.push(`- CTD \`${ctd.id}\` [${ctd.modality}]${ctd.required_state ? `: ${ctd.required_state}` : ""}`);
    }
  }

  if (Object.keys(result.decision_outputs ?? {}).length > 0) {
    mdLines.push("", "### Decision Outputs", "```json", stableStringify(result.decision_outputs), "```");
  }

  // Concise plain-text formatter
  const txtLines: string[] = [
    "DEONTIC EVALUATION PROOF TRACE",
    `Verdict: ${result.verdict} (Execution Decision: ${result.execution_decision})`,
    `KB Hash: ${result.kb_hash}`,
    `Summary: ${summary}`,
  ];
  if (meta) {
    txtLines.push(
      `Scope: subject=${meta.subject}, action=${meta.action} [${meta.action_classes.join(", ")}], resource=${meta.resource} [${meta.resource_classes.join(", ")}]`,
    );
  }
  if (matchedRules.length > 0) {
    txtLines.push("Matched Rules:");
    for (const r of matchedRules) {
      txtLines.push(`  - ${r.id} [${r.modality}/${r.operator}] ${r.required_state} (${r.citation})`);
    }
  }
  if (activeProhibitions.length > 0) {
    txtLines.push(`Active Prohibitions: ${activeProhibitions.join(", ")}`);
  }
  if (priorityOverrides.length > 0) {
    txtLines.push(`Priority Overrides: ${priorityOverrides.join(", ")}`);
  }
  if (blockedPermissions.length > 0) {
    txtLines.push(`Blocked Permissions: ${blockedPermissions.join(", ")}`);
  }
  if (rejectedCredentials.length > 0) {
    txtLines.push(`Rejected Credentials: ${rejectedCredentials.join("; ")}`);
  }
  if (unresolvedFacts.length > 0) {
    txtLines.push(`Unresolved Facts: ${unresolvedFacts.join(", ")}`);
  }
  if (rejectedAdvisoryFacts.length > 0) {
    txtLines.push(`Rejected Advisory Facts: ${rejectedAdvisoryFacts.join(", ")}`);
  }
  if (issuedObligations.length > 0) {
    txtLines.push(`Issued Obligations: ${issuedObligations.map((o) => o.id).join(", ")}`);
  }
  if (waivedByDispensation.length > 0) {
    txtLines.push(
      `Waived by Dispensation: ${waivedByDispensation.map((w) => `${w.obligation_id} by ${w.dispensation_id}`).join(", ")}`,
    );
  }
  if (activeCtdDuties.length > 0) {
    txtLines.push(`Active CTD Duties: ${activeCtdDuties.map((c) => c.id).join(", ")}`);
  }
  if (Object.keys(result.decision_outputs ?? {}).length > 0) {
    txtLines.push(`Decision Outputs: ${stableStringify(result.decision_outputs)}`);
  }

  const isUntrusted =
    opts?.request_trust === "untrusted" || result.evaluation_meta?.request_trust === "untrusted";

  if (isUntrusted) {
    const ruleIds = (
      result.blocking_atom_ids && result.blocking_atom_ids.length > 0
        ? result.blocking_atom_ids
        : uniqueMatchedIds
    ).join(", ");
    const genericSummary = ruleIds
      ? `Decision ${result.execution_decision} (verdict: ${result.verdict}) governed by rule(s): ${ruleIds}.`
      : `Decision ${result.execution_decision} (verdict: ${result.verdict}).`;
    return {
      verdict: result.verdict,
      execution_decision: result.execution_decision,
      kb_hash: result.kb_hash,
      summary: genericSummary,
      matched_rules: matchedRules.map((r) => ({
        ...r,
        required_state: "[redacted for untrusted request]",
        citation: "[redacted]",
        quote: undefined,
      })),
      priority_overrides: [],
      blocked_permissions: [],
      rejected_permissions: [],
      rejected_credentials: [],
      active_prohibitions: activeProhibitions,
      issued_obligations: issuedObligations.map((o) => ({ id: o.id })),
      waived_by_dispensation: [],
      active_ctd_duties: activeCtdDuties.map((c) => ({ id: c.id, modality: c.modality })),
      unresolved_facts: [],
      rejected_advisory_facts: [],
      taint_escalations: taintEscalations,
      decision_outputs: result.decision_outputs ?? {},
      priority_trace: [],
      steps: [],
      markdown: `## Deontic Decision\n\n- Verdict: \`${result.verdict}\`\n- Execution Decision: \`${result.execution_decision}\`\n- Rules: ${ruleIds || "none"}\n`,
      text: genericSummary,
    };
  }

  return {
    verdict: result.verdict,
    execution_decision: result.execution_decision,
    kb_hash: result.kb_hash,
    summary,
    scope: meta
      ? {
          subject: meta.subject,
          action: meta.action,
          resource: meta.resource,
          action_superclasses: meta.action_classes,
          resource_superclasses: meta.resource_classes,
        }
      : undefined,
    matched_rules: matchedRules,
    priority_overrides: priorityOverrides,
    blocked_permissions: blockedPermissions,
    rejected_permissions: rejectedPermissions,
    rejected_credentials: rejectedCredentials,
    active_prohibitions: activeProhibitions,
    issued_obligations: issuedObligations,
    waived_by_dispensation: waivedByDispensation,
    active_ctd_duties: activeCtdDuties,
    unresolved_facts: unresolvedFacts,
    rejected_advisory_facts: rejectedAdvisoryFacts,
    taint_escalations: taintEscalations,
    decision_outputs: result.decision_outputs ?? {},
    priority_trace: trace,
    steps,
    markdown: mdLines.join("\n"),
    text: txtLines.join("\n"),
  };
}
