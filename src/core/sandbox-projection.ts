/**
 * Deterministic Dual-Seam Sandbox Projection (`APF` pattern -> `foundry` `SecurityPolicy`).
 *
 * Projects `deontic-engine` `EvaluateResult.decision_outputs` deterministically into a
 * Foundry-compatible `SecurityPolicy` (`Landlock`, `Seccomp`, `cgroups_v2`,
 * `CANONICAL_31_BLOCKED_ENVS`, and `NON_OVERRIDABLE_ENV_KEYS`), eliminating policy-vs-sandbox drift.
 *
 * Pure core module: zero node:* / fs / process / Buffer / Bun / Deno APIs.
 */

import type {
  EvaluateResult,
  FoundrySecurityPolicy,
  FoundryToolPermissionRule,
} from "./types.js";
import { computeToolContextHash } from "./writ.js";

/** Canonical 31-key anti-hijack environment blocklist for kernel-sandboxed tool execution. */
export const CANONICAL_31_BLOCKED_ENVS = [
  "LD_PRELOAD",
  "LD_LIBRARY_PATH",
  "LD_AUDIT",
  "PYTHONPATH",
  "PYTHONSTARTUP",
  "PYTHONHOME",
  "NODE_OPTIONS",
  "NODE_PATH",
  "DYLD_INSERT_LIBRARIES",
  "DYLD_LIBRARY_PATH",
  "DYLD_FRAMEWORK_PATH",
  "JAVA_TOOL_OPTIONS",
  "_JAVA_OPTIONS",
  "GOPATH",
  "CDPATH",
  "TERMINFO",
  "RUBYOPT",
  "RUBYLIB",
  "GEM_HOME",
  "PERL5LIB",
  "PERLLIB",
  "PERL5OPT",
  "GLOBIGNORE",
  "TMPDIR",
  "PATH",
  "SHELL",
  "BASH_ENV",
  "ENV",
  "PROMPT_COMMAND",
  "IFS",
  "TERMCAP",
] as const;

/** High-risk dynamic linker, preload, and shell-injection env keys that cannot be allowlisted. */
export const NON_OVERRIDABLE_ENV_KEYS = [
  "LD_PRELOAD",
  "LD_LIBRARY_PATH",
  "LD_AUDIT",
  "DYLD_INSERT_LIBRARIES",
  "DYLD_LIBRARY_PATH",
  "DYLD_FRAMEWORK_PATH",
  "NODE_OPTIONS",
  "PYTHONPATH",
  "PYTHONSTARTUP",
  "BASH_ENV",
  "ENV",
  "PROMPT_COMMAND",
  "GIT_SSH_COMMAND",
  "NODE_EXTRA_CA_CERTS",
] as const;

export const REQUIRED_DENIED_SYSCALLS = [
  "ptrace",
  "process_vm_readv",
  "reboot",
] as const;

export const MAX_CGROUPS_PIDS = 64;

export const SANDBOX_DECISION_OUTPUT_KEYS = Object.freeze({
  LANDLOCK_RO: "sandbox_landlock_ro",
  LANDLOCK_RW: "sandbox_landlock_rw",
  LANDLOCK_DENIED: "sandbox_landlock_denied",
  SECCOMP_DENIED: "sandbox_seccomp_denied",
  PIDS_MAX: "sandbox_pids_max",
  MEMORY_MAX: "sandbox_memory_max",
  ENV_ALLOWLIST: "sandbox_env_allowlist",
});

const NON_OVERRIDABLE_SET = new Set<string>(NON_OVERRIDABLE_ENV_KEYS);
const MEMORY_MAX_RE = /^[1-9][0-9]*(?:[KMGTP]i?B?|[KMGTP])?$/i;
const SYSCALL_NAME_RE = /^[a-z][a-z0-9_]{0,63}$/;
const ENV_KEY_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

function flattenStringValues(
  raw: unknown,
  fieldName: string,
  errors: string[],
): string[] {
  if (raw === undefined || raw === null) return [];
  const out: string[] = [];
  const visit = (item: unknown): void => {
    if (typeof item === "string") {
      const trimmed = item.trim();
      if (!trimmed) {
        errors.push(`${fieldName} contains an empty string entry.`);
        return;
      }
      if (trimmed.includes("\0")) {
        errors.push(`${fieldName} contains a NUL byte.`);
        return;
      }
      out.push(trimmed);
    } else if (Array.isArray(item)) {
      for (const child of item) visit(child);
    } else {
      errors.push(`${fieldName} must be a string or array of strings.`);
    }
  };
  visit(raw);
  return out;
}

function normalizePathList(
  raw: unknown,
  fieldName: string,
  allowRootOrWildcard: boolean,
  errors: string[],
): string[] {
  const entries = flattenStringValues(raw, fieldName, errors);
  const clean = new Set<string>();
  for (const p of entries) {
    if (/(?:^|\/)\.\.(?:\/|$)/.test(p)) {
      errors.push(`${fieldName} contains forbidden '..' path traversal segment: '${p}'.`);
      continue;
    }
    const normalized = p.length > 1 ? p.replace(/\/+$/, "") : p;
    if (!allowRootOrWildcard && (normalized === "/" || normalized === "*")) {
      errors.push(`${fieldName} forbids wildcard or root path '${normalized}'.`);
      continue;
    }
    clean.add(normalized);
  }
  return [...clean].sort();
}

function isPathCoveredByDenied(candidate: string, deniedPaths: readonly string[]): boolean {
  for (const denied of deniedPaths) {
    if (candidate === denied) return true;
    if (denied !== "/" && candidate.startsWith(`${denied}/`)) return true;
  }
  return false;
}

function resolvePidsMax(raw: unknown, errors: string[]): number {
  if (raw === undefined || raw === null) return MAX_CGROUPS_PIDS;
  const nums: number[] = [];
  const visit = (item: unknown): void => {
    if (typeof item === "number") {
      if (!Number.isFinite(item) || !Number.isInteger(item) || item < 1) {
        errors.push(`sandbox_pids_max must be a positive integer (received ${String(item)}).`);
        return;
      }
      nums.push(item);
    } else if (Array.isArray(item)) {
      for (const child of item) visit(child);
    } else {
      errors.push("sandbox_pids_max must be a positive integer or array of positive integers.");
    }
  };
  visit(raw);
  if (nums.length === 0) return MAX_CGROUPS_PIDS;
  // Most restrictive (minimum) across collected rules, capped strictly at MAX_CGROUPS_PIDS (64).
  return Math.min(Math.min(...nums), MAX_CGROUPS_PIDS);
}

function resolveMemoryMax(raw: unknown, defaultMemoryMax: string, errors: string[]): string {
  if (raw === undefined || raw === null) return defaultMemoryMax;
  const candidate = Array.isArray(raw) ? raw[raw.length - 1] : raw;
  if (typeof candidate !== "string" || !MEMORY_MAX_RE.test(candidate.trim())) {
    errors.push(`sandbox_memory_max must be a valid cgroups memory size (received '${String(candidate)}').`);
    return defaultMemoryMax;
  }
  return candidate.trim();
}

export interface PolicyValidationResult {
  valid: boolean;
  errors: string[];
}

/**
 * Validate a projected `FoundrySecurityPolicy` against strict kernel sandboxing invariants
 * (Landlock path arrays, Seccomp dangerous-syscall denials, cgroups v2 pids_max <= 64,
 * and canonical 31-key anti-hijack env enforcement).
 */
export function validateFoundrySecurityPolicy(
  policy: FoundrySecurityPolicy,
): PolicyValidationResult {
  const errors: string[] = [];

  if (typeof policy.cgroups_v2?.pids_max !== "number" || !Number.isInteger(policy.cgroups_v2.pids_max)) {
    errors.push("cgroups_v2.pids_max must be a defined integer");
  } else if (policy.cgroups_v2.pids_max > MAX_CGROUPS_PIDS) {
    errors.push(`cgroups_v2.pids_max (${policy.cgroups_v2.pids_max}) exceeds strict limit of ${MAX_CGROUPS_PIDS}`);
  } else if (policy.cgroups_v2.pids_max < 1) {
    errors.push("cgroups_v2.pids_max must be at least 1");
  }

  if (!policy.anti_hijack_blocklist?.enforce_canonical_31) {
    errors.push("anti_hijack_blocklist.enforce_canonical_31 must be true");
  }
  const blockedSet = new Set(policy.anti_hijack_blocklist?.blocked_keys ?? []);
  for (const key of CANONICAL_31_BLOCKED_ENVS) {
    if (!blockedSet.has(key)) {
      errors.push(`anti_hijack_blocklist missing canonical key: ${key}`);
    }
  }

  if (!Array.isArray(policy.landlock?.read_only)) {
    errors.push("landlock.read_only must be an array of paths");
  }
  if (!Array.isArray(policy.landlock?.read_write)) {
    errors.push("landlock.read_write must be an array of paths");
  }
  if (!Array.isArray(policy.landlock?.denied)) {
    errors.push("landlock.denied must be an array of paths");
  }

  if (!Array.isArray(policy.seccomp?.denied_syscalls)) {
    errors.push("seccomp.denied_syscalls must be an array of syscall names");
  } else {
    const deniedSet = new Set(policy.seccomp.denied_syscalls);
    for (const req of REQUIRED_DENIED_SYSCALLS) {
      if (!deniedSet.has(req)) {
        errors.push(`seccomp.denied_syscalls must deny dangerous syscall: ${req}`);
      }
    }
  }

  return {
    valid: errors.length === 0,
    errors,
  };
}

export interface ProjectSandboxOptions {
  /** Required to project an executable policy for `ask` / `force_ask` decisions after confirmation. */
  operatorApproved?: boolean;
  policyId?: string;
  policyName?: string;
  policyVersion?: string;
  defaultMemoryMax?: string;
  baselineLandlockDenied?: readonly string[];
  extraDeniedSyscalls?: readonly string[];
  toolName?: string;
  args?: Record<string, unknown>;
  createdAtIso?: string;
}

export interface ProjectSandboxResult {
  ok: boolean;
  policy?: FoundrySecurityPolicy;
  env_allowlist: string[];
  stripped_non_overridable_envs: string[];
  errors: string[];
}

/**
 * Project a `deontic-engine` `EvaluateResult` deterministically into a Foundry `SecurityPolicy`.
 * Fails closed on `deny`/`unresolved`/unapproved `ask`, strips non-overridable hijack env keys,
 * applies deny-wins Landlock path subtraction, enforces mandatory Seccomp/cgroups/31-env invariants,
 * and validates the final policy before returning.
 */
export function projectToFoundrySecurityPolicy(
  evalResult: EvaluateResult,
  opts: ProjectSandboxOptions = {},
): ProjectSandboxResult {
  const errors: string[] = [];

  if (evalResult.execution_decision === "allow") {
    // Allowed directly.
  } else if (
    (evalResult.execution_decision === "ask" || evalResult.execution_decision === "force_ask") &&
    opts.operatorApproved === true
  ) {
    // Allowed post-confirmation.
  } else {
    return {
      ok: false,
      env_allowlist: [],
      stripped_non_overridable_envs: [],
      errors: [
        `Refusing to project SecurityPolicy for execution_decision '${evalResult.execution_decision}' (operatorApproved=${String(opts.operatorApproved === true)}).`,
      ],
    };
  }

  const outputs = evalResult.decision_outputs ?? {};

  const deniedRaw = [
    ...(opts.baselineLandlockDenied ?? []),
    ...flattenStringValues(
      outputs[SANDBOX_DECISION_OUTPUT_KEYS.LANDLOCK_DENIED],
      SANDBOX_DECISION_OUTPUT_KEYS.LANDLOCK_DENIED,
      errors,
    ),
  ];
  const landlockDenied = normalizePathList(
    deniedRaw,
    SANDBOX_DECISION_OUTPUT_KEYS.LANDLOCK_DENIED,
    true,
    errors,
  );

  const rawRo = normalizePathList(
    outputs[SANDBOX_DECISION_OUTPUT_KEYS.LANDLOCK_RO],
    SANDBOX_DECISION_OUTPUT_KEYS.LANDLOCK_RO,
    false,
    errors,
  );
  const rawRw = normalizePathList(
    outputs[SANDBOX_DECISION_OUTPUT_KEYS.LANDLOCK_RW],
    SANDBOX_DECISION_OUTPUT_KEYS.LANDLOCK_RW,
    false,
    errors,
  );

  // Deny-wins subtraction: denied paths (and their descendants) are never granted RO or RW.
  const landlockRo = rawRo.filter((p) => !isPathCoveredByDenied(p, landlockDenied));
  const landlockRw = rawRw.filter((p) => !isPathCoveredByDenied(p, landlockDenied));

  // Seccomp union with mandatory dangerous syscalls
  const seccompDeniedSet = new Set<string>(REQUIRED_DENIED_SYSCALLS);
  const extraSyscalls = [
    ...(opts.extraDeniedSyscalls ?? []),
    ...flattenStringValues(
      outputs[SANDBOX_DECISION_OUTPUT_KEYS.SECCOMP_DENIED],
      SANDBOX_DECISION_OUTPUT_KEYS.SECCOMP_DENIED,
      errors,
    ),
  ];
  for (const sc of extraSyscalls) {
    if (!SYSCALL_NAME_RE.test(sc)) {
      errors.push(`Invalid syscall name in sandbox_seccomp_denied: '${sc}'.`);
      continue;
    }
    seccompDeniedSet.add(sc);
  }

  // cgroups v2 invariants
  const pidsMax = resolvePidsMax(outputs[SANDBOX_DECISION_OUTPUT_KEYS.PIDS_MAX], errors);
  const memoryMax = resolveMemoryMax(
    outputs[SANDBOX_DECISION_OUTPUT_KEYS.MEMORY_MAX],
    opts.defaultMemoryMax ?? "512M",
    errors,
  );

  // Environment allowlist filtering against NON_OVERRIDABLE_ENV_KEYS
  const rawEnvAllow = flattenStringValues(
    outputs[SANDBOX_DECISION_OUTPUT_KEYS.ENV_ALLOWLIST],
    SANDBOX_DECISION_OUTPUT_KEYS.ENV_ALLOWLIST,
    errors,
  );
  const envAllowSet = new Set<string>();
  const strippedNonOverridable = new Set<string>();
  for (const envKey of rawEnvAllow) {
    if (!ENV_KEY_RE.test(envKey)) {
      errors.push(`Invalid environment variable key in sandbox_env_allowlist: '${envKey}'.`);
      continue;
    }
    const upper = envKey.toUpperCase();
    if (NON_OVERRIDABLE_SET.has(envKey) || NON_OVERRIDABLE_SET.has(upper)) {
      strippedNonOverridable.add(envKey);
      continue;
    }
    envAllowSet.add(envKey);
  }

  if (errors.length > 0) {
    return {
      ok: false,
      env_allowlist: [],
      stripped_non_overridable_envs: [...strippedNonOverridable].sort(),
      errors,
    };
  }

  const toolRules: FoundryToolPermissionRule[] = [];
  if (opts.toolName && opts.toolName.trim()) {
    toolRules.push({
      tool_name: opts.toolName.trim(),
      argument_hash: computeToolContextHash(opts.toolName.trim(), opts.args),
      verdict: "allow",
      reason: `Projected from deontic-engine kb_hash=${evalResult.kb_hash}`,
      ...(opts.createdAtIso ? { created_at: opts.createdAtIso } : {}),
    });
  }

  const policy: FoundrySecurityPolicy = {
    id: opts.policyId ?? `deontic-projected-${evalResult.kb_hash.slice(0, 12)}`,
    name: opts.policyName ?? "Deontic Projected Sandbox Policy",
    version: opts.policyVersion ?? "1.0.0",
    description: `Deterministic dual-seam projection from kb_hash=${evalResult.kb_hash}`,
    landlock: {
      read_only: landlockRo,
      read_write: landlockRw,
      denied: landlockDenied,
    },
    seccomp: {
      default_action: "SCMP_ACT_ALLOW",
      denied_syscalls: [...seccompDeniedSet].sort(),
    },
    cgroups_v2: {
      memory_max: memoryMax,
      pids_max: pidsMax,
    },
    anti_hijack_blocklist: {
      enforce_canonical_31: true,
      blocked_keys: [...CANONICAL_31_BLOCKED_ENVS],
    },
    tool_permissions: {
      default_verdict: "deny",
      rules: toolRules,
    },
  };

  const validation = validateFoundrySecurityPolicy(policy);
  if (!validation.valid) {
    return {
      ok: false,
      env_allowlist: [],
      stripped_non_overridable_envs: [...strippedNonOverridable].sort(),
      errors: validation.errors,
    };
  }

  return {
    ok: true,
    policy,
    env_allowlist: [...envAllowSet].sort(),
    stripped_non_overridable_envs: [...strippedNonOverridable].sort(),
    errors: [],
  };
}
