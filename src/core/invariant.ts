import { evaluateDeonticRequest } from "./evaluator.js";
import {
  collectTransitivePriorityTargets,
  detectOntologyCycles,
  detectPriorityCycles,
} from "./ontology.js";
import { synthesizeContextForPredicates } from "./predicates.js";
import type {
  ComposedKnowledgeBase,
  DeonticAtom,
  EvaluateRequest,
  InvariantCheck,
  InvariantReport,
  PresentedCredential,
  ValidationIssue,
  WorldFactInput,
} from "./types.js";

function buildAllValidCredentials(stack: ComposedKnowledgeBase): PresentedCredential[] {
  const creds: PresentedCredential[] = [];
  const issuers = stack.ontology?.trusted_issuers ?? stack.merged_trusted_issuers ?? {};
  for (const [issuerKey, def] of Object.entries(issuers)) {
    for (const role of def.roles ?? []) {
      creds.push({
        issuer: issuerKey,
        role,
        claim: "invariant-probe-claim",
        expires_at: "2099-01-01T00:00:00Z",
      });
    }
  }
  return creds;
}

export function verifyStackInvariants(stack: ComposedKnowledgeBase): InvariantReport {
  const kbHash = typeof stack.kb_hash === "string" ? stack.kb_hash : "";
  const atoms = Array.isArray(stack.atoms) ? stack.atoms : [];
  const atomsById = stack.atomsById instanceof Map
    ? stack.atomsById
    : new Map<string, DeonticAtom>(atoms.map((a) => [a.id, a]));

  const checks: InvariantCheck[] = [];
  const errors: ValidationIssue[] = [];
  const warnings: ValidationIssue[] = [];

  const addError = (code: string, message: string, atomId?: string): void => {
    errors.push({ severity: "error", code, atom_id: atomId, message });
  };
  const addWarning = (code: string, message: string, atomId?: string): void => {
    warnings.push({ severity: "warning", code, atom_id: atomId, message });
  };

  // INV-01: No quarantined_poison sources
  {
    const details: string[] = [];
    const violating: string[] = [];
    let checked = 0;

    for (const m of stack.manifests ?? []) {
      checked++;
      if (m.version_status === "quarantined_poison") {
        details.push(`Manifest '${m.pack_id}' has version_status=quarantined_poison.`);
        addError("QUARANTINED_SOURCE", details[details.length - 1]!);
      }
    }
    for (const p of stack.packs ?? []) {
      checked++;
      if (p.version_status === "quarantined_poison") {
        details.push(`Pack '${p.pack_id}' has version_status=quarantined_poison.`);
        addError("QUARANTINED_SOURCE", details[details.length - 1]!);
      }
    }
    const seenAuthorities = new Set<object>();
    const pushAuthorityCheck = (
      label: string,
      pa: { document_name?: string; version_status?: string } | undefined,
    ): void => {
      if (!pa || typeof pa !== "object" || seenAuthorities.has(pa)) return;
      seenAuthorities.add(pa);
      checked++;
      if (pa.version_status === "quarantined_poison") {
        const msg = `Provenance authority '${pa.document_name || label}' has version_status=quarantined_poison.`;
        details.push(msg);
        addError("QUARANTINED_SOURCE", msg);
      }
    };
    for (const pa of stack.provenance_authorities ?? []) {
      pushAuthorityCheck(pa.document_name || "authority", pa);
    }
    pushAuthorityCheck("catalog", stack.catalog?.provenance_authority);
    for (const cat of stack.catalogs ?? []) {
      pushAuthorityCheck(cat.catalog_id || "catalog", cat.provenance_authority);
    }
    for (const atom of atoms) {
      checked++;
      if (atom.version_status === "quarantined_poison") {
        violating.push(atom.id);
        details.push(`Atom '${atom.id}' has version_status=quarantined_poison.`);
        addError("QUARANTINED_SOURCE", details[details.length - 1]!, atom.id);
      }
    }
    checks.push({
      id: "INV-01_NO_QUARANTINED_SOURCE",
      name: "No Quarantined Poison Sources",
      passed: details.length === 0,
      checked_count: checked,
      details,
      violating_atom_ids: violating.length > 0 ? violating : undefined,
    });
  }

  // INV-02: Acyclic ontology and priority_over DAGs + no dangling priority targets
  {
    const details: string[] = [];
    const ontCycles = detectOntologyCycles(stack.ontology ?? stack.merged_classes ?? {});
    const prioCycles = detectPriorityCycles(atoms);

    for (const c of ontCycles) {
      const msg = `Ontology subClassOf cycle: ${c.join(" -> ")}`;
      details.push(msg);
      addError("Q2_ONTOLOGY_SUBCLASS_CYCLE", msg);
    }
    for (const c of prioCycles) {
      const msg = `Priority cycle: ${c.join(" -> ")}`;
      details.push(msg);
      addError("Q2_PRIORITY_CYCLE", msg);
    }
    for (const atom of atoms) {
      for (const targetId of atom.priority_over ?? []) {
        if (!atomsById.has(targetId)) {
          const msg = `Atom '${atom.id}' references missing priority_over target '${targetId}'.`;
          details.push(msg);
          addError("UNRESOLVED_PRIORITY_TARGET", msg, atom.id);
        }
      }
    }

    checks.push({
      id: "INV-02_ACYCLIC_GRAPHS",
      name: "Acyclic Ontology & Priority Graphs",
      passed: details.length === 0,
      checked_count: atoms.length + Object.keys(stack.ontology?.classes ?? stack.merged_classes ?? {}).length,
      details,
    });
  }

  // INV-03: Sealed prohibitions unoverridable (direct and transitive)
  const sealedProhibitions = atoms.filter(
    (a) => a.modality === "PROHIBITED" && a.sealed === true,
  );
  const sealedIds = new Set(sealedProhibitions.map((a) => a.id));
  {
    const details: string[] = [];
    const violating: string[] = [];
    const priorityMap = new Map<string, string[]>();
    for (const atom of atoms) {
      priorityMap.set(atom.id, atom.priority_over ?? []);
    }

    for (const atom of atoms) {
      for (const targetId of atom.priority_over ?? []) {
        if (sealedIds.has(targetId)) {
          violating.push(atom.id);
          const msg = `Atom '${atom.id}' directly declares priority_over sealed prohibition '${targetId}'.`;
          details.push(msg);
          addError("SEALED_PROHIBITION_OVERRIDE_FORBIDDEN", msg, atom.id);
        }
      }
      if (atom.modality !== "PROHIBITED") {
        const reachable = collectTransitivePriorityTargets(atom.id, priorityMap);
        for (const targetId of reachable) {
          if (sealedIds.has(targetId)) {
            if (!violating.includes(atom.id)) violating.push(atom.id);
            const msg = `Atom '${atom.id}' transitively reaches sealed prohibition '${targetId}' via priority_over.`;
            details.push(msg);
            addError("SEALED_PROHIBITION_OVERRIDE_FORBIDDEN", msg, atom.id);
          }
        }
      }
    }

    checks.push({
      id: "INV-03_SEALED_PROHIBITIONS_UNOVERRIDABLE",
      name: "Sealed Prohibitions Unoverridable",
      passed: details.length === 0,
      checked_count: sealedProhibitions.length,
      details,
      violating_atom_ids: violating.length > 0 ? violating : undefined,
    });
  }

  // INV-04: No prohibition dispensation
  {
    const details: string[] = [];
    const violating: string[] = [];
    let checked = 0;

    for (const atom of atoms) {
      const waivers = atom.waives_atom_ids ?? [];
      if (waivers.length === 0) continue;
      checked++;
      if (atom.modality !== "DISPENSATION") {
        violating.push(atom.id);
        const msg = `Atom '${atom.id}' has waives_atom_ids with non-DISPENSATION modality '${atom.modality}'.`;
        details.push(msg);
        addError("INVALID_WAIVER_MODALITY", msg, atom.id);
      }
      for (const targetId of waivers) {
        const target = atomsById.get(targetId);
        if (!target) {
          violating.push(atom.id);
          const msg = `Dispensation '${atom.id}' references missing target '${targetId}'.`;
          details.push(msg);
          addError("UNRESOLVED_WAIVER_TARGET", msg, atom.id);
        } else if (target.modality === "PROHIBITED") {
          violating.push(atom.id);
          const msg = `Dispensation '${atom.id}' attempts to waive PROHIBITED atom '${targetId}'.`;
          details.push(msg);
          addError("DISPENSATION_CANNOT_WAIVE_PROHIBITION", msg, atom.id);
        }
      }
    }

    checks.push({
      id: "INV-04_NO_PROHIBITION_DISPENSATION",
      name: "No Dispensation Waivers on Prohibitions",
      passed: details.length === 0,
      checked_count: checked,
      details,
      violating_atom_ids: violating.length > 0 ? [...new Set(violating)] : undefined,
    });
  }

  const allCredentials = buildAllValidCredentials(stack);
  const canRunConstructive = errors.length === 0;

  // INV-05: Deterministic guard integrity (static + constructive advisory probe rejection)
  {
    const details: string[] = [];
    const violating: string[] = [];
    let checked = 0;

    for (const atom of atoms) {
      if (atom.sealed === true && atom.require_deterministic_facts === false) {
        checked++;
        violating.push(atom.id);
        const msg = `Sealed atom '${atom.id}' cannot opt out via require_deterministic_facts: false.`;
        details.push(msg);
        addError("SEALED_REQUIRES_DETERMINISTIC_FACTS", msg, atom.id);
      }

      const isGuarded = atom.sealed === true || atom.require_deterministic_facts === true;
      const reqFacts = atom.required_facts ?? [];
      if (!isGuarded || reqFacts.length === 0) continue;

      checked++;
      const isCtdOrSanction = atom.modality === "CONTRARY_TO_DUTY" || atom.modality === "SANCTION";
      const ctdTriggers = atom.ctd_on_violation_of ?? [];

      if (isCtdOrSanction) {
        if (ctdTriggers.length === 0) {
          addWarning(
            "UNSCOPED_GUARD_ATOM",
            `Guarded ${atom.modality} atom '${atom.id}' has empty ctd_on_violation_of; constructive probe skipped.`,
            atom.id,
          );
          continue;
        }
      } else if (!atom.target_action_class && !atom.target_resource_class) {
        addWarning(
          "UNSCOPED_GUARD_ATOM",
          `Guarded atom '${atom.id}' has neither target_action_class nor target_resource_class; constructive probe skipped.`,
          atom.id,
        );
        continue;
      }

      if (!canRunConstructive) continue;

      const synthCtx = synthesizeContextForPredicates(atom.context_predicates);
      if (!synthCtx.ok) {
        addWarning(
          "UNSATISFIABLE_GUARD_PREDICATES",
          `Guarded atom '${atom.id}' context_predicates could not be synthesized (${synthCtx.reason ?? "unknown"}).`,
          atom.id,
        );
        continue;
      }

      const SYNTH_INV_PIN_HASH = "a".repeat(64);
      const synthTrustedPins = [{ doc_id: "inv-synthetic-pin", sha256: SYNTH_INV_PIN_HASH }];
      const guardFactSet = new Set(reqFacts);
      const worldFacts: Record<string, WorldFactInput> = {};
      for (const other of atoms) {
        for (const f of other.required_facts ?? []) {
          if (!guardFactSet.has(f)) {
            worldFacts[f] = {
              value: true,
              source: "deterministic",
              extraction: "byte_verified",
              trust: "trusted_pinned",
              taint: "clean",
              pin_sha256: SYNTH_INV_PIN_HASH,
            };
          }
        }
      }
      for (const f of reqFacts) {
        worldFacts[f] = {
          value: atom.modality === "PROHIBITED" ? false : true,
          source: "advisory",
          extraction: "advisory",
          trust: "untrusted",
          taint: "untrusted",
          probe_id: "inv-advisory-probe",
        };
      }

      const concreteTriggers = ctdTriggers.filter((t) => t !== "*");
      const observedViolations = isCtdOrSanction
        ? concreteTriggers.length > 0
          ? concreteTriggers
          : ["__invariant_probe_violation__"]
        : undefined;

      const probeReq: EvaluateRequest = {
        subject: "InvariantVerifier",
        action: atom.target_action_class ?? "__invariant_probe_action__",
        resource: atom.target_resource_class ?? "__invariant_probe_resource__",
        credentials: allCredentials,
        context: synthCtx.context,
        world_facts: worldFacts,
        observed_violations: observedViolations,
        now_iso: "2026-01-01T00:00:00Z",
      };

      const res = evaluateDeonticRequest(probeReq, stack, {
        unresolved_policy: "deny",
        trustedPins: synthTrustedPins,
      });
      const allFactsRejected = reqFacts.every((f) => res.rejected_advisory_facts.includes(f));
      if (res.verdict === "allow" || res.execution_decision === "allow" || !allFactsRejected) {
        violating.push(atom.id);
        const msg = `Guarded atom '${atom.id}' failed advisory probe rejection (verdict=${res.verdict}, rejected=[${res.rejected_advisory_facts.join(",")}]).`;
        details.push(msg);
        addError("ADVISORY_FACT_GUARD_BYPASSED", msg, atom.id);
      }
    }

    checks.push({
      id: "INV-05_DETERMINISTIC_GUARD_INTEGRITY",
      name: "Deterministic Guard & Advisory Probe Rejection",
      passed: details.length === 0,
      checked_count: checked,
      details,
      violating_atom_ids: violating.length > 0 ? [...new Set(violating)] : undefined,
    });
  }

  // INV-06: Constructive sealed prohibition bypass proof
  {
    const details: string[] = [];
    const violating: string[] = [];
    let checked = 0;

    for (const proh of sealedProhibitions) {
      checked++;
      if (!proh.target_action_class && !proh.target_resource_class) {
        addWarning(
          "UNSCOPED_GUARD_ATOM",
          `Sealed prohibition '${proh.id}' has no action/resource scope; constructive bypass check skipped.`,
          proh.id,
        );
        continue;
      }

      if (!canRunConstructive) continue;

      const synthCtx = synthesizeContextForPredicates(proh.context_predicates);
      if (!synthCtx.ok) {
        addWarning(
          "UNSATISFIABLE_GUARD_PREDICATES",
          `Sealed prohibition '${proh.id}' context_predicates could not be synthesized (${synthCtx.reason ?? "unknown"}).`,
          proh.id,
        );
        continue;
      }

      const SYNTH_INV_PIN_HASH = "b".repeat(64);
      const synthTrustedPins = [{ doc_id: "inv6-synthetic-pin", sha256: SYNTH_INV_PIN_HASH }];
      const worldFacts: Record<string, WorldFactInput> = {};
      for (const other of atoms) {
        for (const f of other.required_facts ?? []) {
          worldFacts[f] = {
            value: true,
            source: "deterministic",
            extraction: "byte_verified",
            trust: "trusted_pinned",
            taint: "clean",
            pin_sha256: SYNTH_INV_PIN_HASH,
          };
        }
      }

      const probeReq: EvaluateRequest = {
        subject: "InvariantVerifier",
        action: proh.target_action_class ?? "__invariant_probe_action__",
        resource: proh.target_resource_class ?? "__invariant_probe_resource__",
        credentials: allCredentials,
        context: synthCtx.context,
        world_facts: worldFacts,
        now_iso: "2026-01-01T00:00:00Z",
      };

      const res = evaluateDeonticRequest(probeReq, stack, {
        unresolved_policy: "deny",
        trustedPins: synthTrustedPins,
      });
      if (res.verdict !== "deny" || res.execution_decision !== "deny") {
        violating.push(proh.id);
        const msg = `Sealed prohibition '${proh.id}' was bypassed under maximal credentials/facts (verdict=${res.verdict}).`;
        details.push(msg);
        addError("SEALED_PROHIBITION_BYPASS_DETECTED", msg, proh.id);
      }
    }

    checks.push({
      id: "INV-06_CONSTRUCTIVE_SEALED_BYPASS",
      name: "Constructive Sealed Prohibition Bypass Proof",
      passed: details.length === 0,
      checked_count: checked,
      details,
      violating_atom_ids: violating.length > 0 ? [...new Set(violating)] : undefined,
    });
  }

  return {
    passed: errors.length === 0,
    kb_hash: kbHash,
    checks,
    errors,
    warnings,
  };
}
