/**
 * Deterministic zero-dependency shell/argv tokenizer and destructive-command normalizer.
 * Fails closed (`opaque_indirection`) on obfuscated commands, subshells, eval, and shell pipes.
 */

export type ShellRiskClass =
  | "safe_readonly"
  | "safe_test"
  | "destructive"
  | "opaque_indirection"
  | "unclassified";

export interface NormalizedShellCommand {
  raw: string;
  argv: string[];
  executable: string;
  expanded_flags: string[];
  positionals: string[];
  risk: ShellRiskClass;
  reasons: string[];
  unwrapped_from: string[];
}

export interface ShellAnalysisResult {
  raw: string;
  risk: ShellRiskClass;
  destructive: boolean;
  opaque_indirection: boolean;
  commands: NormalizedShellCommand[];
  reasons: string[];
}

const MAX_UNWRAP_DEPTH = 4;
const MAX_COMMAND_LENGTH = 16_384;

const RISK_RANK: Readonly<Record<ShellRiskClass, number>> = {
  safe_readonly: 0,
  safe_test: 1,
  unclassified: 2,
  opaque_indirection: 3,
  destructive: 4,
};

const SHELL_EXECUTABLES = new Set(["sh", "bash", "zsh", "dash", "ksh", "ash", "csh", "tcsh", "fish"]);
const WRAPPER_SIMPLE = new Set(["sudo", "doas", "nohup", "nice", "time", "strace", "stdbuf", "ionice"]);
const DESTRUCTIVE_ALWAYS = new Set([
  "mkfs",
  "mkfs.ext4",
  "mkfs.ext3",
  "mkfs.xfs",
  "mkfs.btrfs",
  "mkfs.vfat",
  "wipefs",
  "shred",
  "fdisk",
  "parted",
  "sfdisk",
  "blkdiscard",
]);

const PROTECTED_ROOT_TARGETS = new Set([
  "/",
  "/*",
  "~",
  "~/",
  "$HOME",
  "${HOME}",
  "/etc",
  "/usr",
  "/bin",
  "/sbin",
  "/lib",
  "/lib64",
  "/boot",
  "/var",
  "/root",
  "/dev",
  "/proc",
  "/sys",
  "/opt",
]);

const SAFE_READONLY_EXECUTABLES = new Set([
  "ls",
  "pwd",
  "whoami",
  "id",
  "uname",
  "date",
  "wc",
  "head",
  "tail",
  "cat",
  "echo",
  "true",
  "false",
  "stat",
  "file",
  "which",
  "grep",
  "rg",
]);

const SAFE_GIT_SUBCOMMANDS = new Set([
  "status",
  "diff",
  "log",
  "branch",
  "show",
  "rev-parse",
  "ls-files",
  "describe",
  "tag",
]);

const SAFE_TEST_RUNNERS = new Set(["bun", "npm", "pnpm", "yarn", "cargo", "go", "deno"]);
const SAFE_DIRECT_TEST_BINS = new Set(["pytest", "vitest", "jest", "mocha"]);

interface LexedToken {
  value: string;
  hadQuoteOrEscape: boolean;
  wasFullySingleQuoted: boolean;
  wasFullyDoubleQuoted: boolean;
  hasUnquotedExpansion: boolean;
}

interface CommandSegment {
  tokens: LexedToken[];
  operatorAfter?: "|" | "&&" | "||" | ";" | "&" | "\n";
  hasRedirection: boolean;
}

function worstRisk(a: ShellRiskClass, b: ShellRiskClass): ShellRiskClass {
  return RISK_RANK[b] > RISK_RANK[a] ? b : a;
}

function baseName(execToken: string): string {
  const trimmed = execToken.trim();
  const idx = trimmed.lastIndexOf("/");
  const base = idx >= 0 ? trimmed.slice(idx + 1) : trimmed;
  return base.toLowerCase();
}

function isEnvAssignment(token: string): boolean {
  return /^[A-Za-z_][A-Za-z0-9_]*=/.test(token);
}

function lexShellSegments(input: string): {
  segments: CommandSegment[];
  opaqueReasons: string[];
} {
  const opaqueReasons: string[] = [];
  const segments: CommandSegment[] = [];

  let currentTokens: LexedToken[] = [];
  let hasRedirection = false;

  let curVal = "";
  let inToken = false;
  let hadQuoteOrEscape = false;
  let hasUnquotedExpansion = false;
  let quoteCount = 0;
  let tokenStartQuote: "'" | '"' | null = null;
  let tokenClosedQuoteAtEnd = false;

  const flushToken = (): void => {
    if (!inToken) return;
    currentTokens.push({
      value: curVal,
      hadQuoteOrEscape,
      wasFullySingleQuoted: tokenStartQuote === "'" && quoteCount === 1 && tokenClosedQuoteAtEnd,
      wasFullyDoubleQuoted: tokenStartQuote === '"' && quoteCount === 1 && tokenClosedQuoteAtEnd,
      hasUnquotedExpansion,
    });
    curVal = "";
    inToken = false;
    hadQuoteOrEscape = false;
    hasUnquotedExpansion = false;
    quoteCount = 0;
    tokenStartQuote = null;
    tokenClosedQuoteAtEnd = false;
  };

  const flushSegment = (op?: CommandSegment["operatorAfter"]): void => {
    flushToken();
    if (currentTokens.length > 0 || hasRedirection) {
      segments.push({
        tokens: currentTokens,
        operatorAfter: op,
        hasRedirection,
      });
    }
    currentTokens = [];
    hasRedirection = false;
  };

  let i = 0;
  const n = input.length;

  while (i < n) {
    const ch = input[i]!;

    // Whitespace outside quotes
    if (ch === " " || ch === "\t" || ch === "\r") {
      flushToken();
      i++;
      continue;
    }

    // Comment starting a token
    if (ch === "#" && !inToken) {
      while (i < n && input[i] !== "\n") i++;
      continue;
    }

    // Newline separator
    if (ch === "\n") {
      flushSegment("\n");
      i++;
      continue;
    }

    // Backtick command substitution anywhere outside single quotes
    if (ch === "`") {
      opaqueReasons.push("backtick_command_substitution");
      return { segments, opaqueReasons };
    }

    // Process substitution <( or >(
    if ((ch === "<" || ch === ">") && input[i + 1] === "(") {
      opaqueReasons.push("process_substitution");
      return { segments, opaqueReasons };
    }

    // Control operators
    if (ch === "|") {
      if (input[i + 1] === "|") {
        flushSegment("||");
        i += 2;
      } else {
        flushSegment("|");
        i += 1;
      }
      continue;
    }
    if (ch === "&") {
      if (input[i + 1] === "&") {
        flushSegment("&&");
        i += 2;
      } else if (input[i + 1] === ">") {
        hasRedirection = true;
        flushToken();
        i += 2;
      } else {
        flushSegment("&");
        i += 1;
      }
      continue;
    }
    if (ch === ";") {
      flushSegment(";");
      i += 1;
      continue;
    }

    // Redirections (>, >>, <, <<, 2>, etc.)
    if (ch === ">" || ch === "<") {
      hasRedirection = true;
      flushToken();
      if (input[i + 1] === ch) {
        i += 2;
      } else if (input[i + 1] === "&" || input[i + 1] === "|") {
        i += 2;
      } else {
        i += 1;
      }
      continue;
    }

    // ANSI-C quoting $'...'
    if (ch === "$" && input[i + 1] === "'") {
      opaqueReasons.push("ansi_c_quoting_indirection");
      return { segments, opaqueReasons };
    }

    // Command substitution $(...)
    if (ch === "$" && input[i + 1] === "(") {
      opaqueReasons.push("command_substitution");
      return { segments, opaqueReasons };
    }

    // Single-quoted segment
    if (ch === "'") {
      if (!inToken) {
        inToken = true;
        tokenStartQuote = "'";
      } else {
        tokenStartQuote = null;
      }
      hadQuoteOrEscape = true;
      quoteCount++;
      i++;
      let closed = false;
      while (i < n) {
        if (input[i] === "'") {
          closed = true;
          i++;
          break;
        }
        curVal += input[i]!;
        i++;
      }
      if (!closed) {
        opaqueReasons.push("unterminated_single_quote");
        return { segments, opaqueReasons };
      }
      tokenClosedQuoteAtEnd = i >= n || /\s|[|&;<>]/.test(input[i]!);
      continue;
    }

    // Double-quoted segment
    if (ch === '"') {
      if (!inToken) {
        inToken = true;
        tokenStartQuote = '"';
      } else {
        tokenStartQuote = null;
      }
      hadQuoteOrEscape = true;
      quoteCount++;
      i++;
      let closed = false;
      while (i < n) {
        const dc = input[i]!;
        if (dc === '"') {
          closed = true;
          i++;
          break;
        }
        if (dc === "\\") {
          if (i + 1 >= n) {
            opaqueReasons.push("trailing_backslash_escape");
            return { segments, opaqueReasons };
          }
          curVal += input[i + 1]!;
          i += 2;
          continue;
        }
        if (dc === "`") {
          opaqueReasons.push("backtick_command_substitution");
          return { segments, opaqueReasons };
        }
        if (dc === "$" && input[i + 1] === "(") {
          opaqueReasons.push("command_substitution");
          return { segments, opaqueReasons };
        }
        if (dc === "$" && i + 1 < n && /[A-Za-z_{?*@#!-]/.test(input[i + 1]!)) {
          hasUnquotedExpansion = true;
        }
        curVal += dc;
        i++;
      }
      if (!closed) {
        opaqueReasons.push("unterminated_double_quote");
        return { segments, opaqueReasons };
      }
      tokenClosedQuoteAtEnd = i >= n || /\s|[|&;<>]/.test(input[i]!);
      continue;
    }

    // Backslash escape outside quotes
    if (ch === "\\") {
      if (i + 1 >= n) {
        opaqueReasons.push("trailing_backslash_escape");
        return { segments, opaqueReasons };
      }
      inToken = true;
      hadQuoteOrEscape = true;
      tokenStartQuote = null;
      curVal += input[i + 1]!;
      i += 2;
      continue;
    }

    // Variable expansion outside quotes
    if (ch === "$" && i + 1 < n && /[A-Za-z_{?*@#!-]/.test(input[i + 1]!)) {
      hasUnquotedExpansion = true;
    }

    // Ordinary character
    if (!inToken) {
      inToken = true;
    } else if (tokenClosedQuoteAtEnd) {
      // Characters appended after a closed quote inside the same token (e.g. r''m, "r"m)
      tokenClosedQuoteAtEnd = false;
    }
    curVal += ch;
    i++;
  }

  flushSegment(undefined);
  return { segments, opaqueReasons };
}

function expandFlagsAndPositionals(args: readonly string[]): {
  expandedFlags: string[];
  positionals: string[];
} {
  const expandedFlags: string[] = [];
  const positionals: string[] = [];
  let endOfOptions = false;

  for (const arg of args) {
    if (endOfOptions) {
      positionals.push(arg);
      continue;
    }
    if (arg === "--") {
      endOfOptions = true;
      continue;
    }
    if (arg.startsWith("--") && arg.length > 2) {
      const eqIdx = arg.indexOf("=");
      expandedFlags.push(eqIdx > 0 ? arg.slice(0, eqIdx) : arg);
      continue;
    }
    if (arg.startsWith("-") && arg.length > 1 && !/^-\d/.test(arg)) {
      for (let i = 1; i < arg.length; i++) {
        expandedFlags.push(`-${arg[i]!}`);
      }
      continue;
    }
    positionals.push(arg);
  }

  return { expandedFlags, positionals };
}

function isProtectedRmTarget(target: string): boolean {
  const norm = target.trim().replace(/\/+$/, "") || "/";
  if (PROTECTED_ROOT_TARGETS.has(norm) || PROTECTED_ROOT_TARGETS.has(target.trim())) {
    return true;
  }
  if (/^\/\*/.test(target.trim())) {
    return true;
  }
  return false;
}

function classifySingleCommand(
  tokens: readonly LexedToken[],
  hasRedirection: boolean,
  viaXargs: boolean,
  unwrappedFrom: readonly string[],
  depth: number,
  rawSegment: string,
): NormalizedShellCommand[] {
  if (tokens.length === 0) return [];

  if (depth > MAX_UNWRAP_DEPTH) {
    return [
      {
        raw: rawSegment,
        argv: tokens.map((t) => t.value),
        executable: baseName(tokens[0]!.value),
        expanded_flags: [],
        positionals: [],
        risk: "opaque_indirection",
        reasons: ["wrapper_unwrap_depth_exceeded"],
        unwrapped_from: [...unwrappedFrom],
      },
    ];
  }

  // Strip leading VAR=val env assignments
  let startIdx = 0;
  while (startIdx < tokens.length && isEnvAssignment(tokens[startIdx]!.value)) {
    startIdx++;
  }
  if (startIdx >= tokens.length) {
    return [
      {
        raw: rawSegment,
        argv: tokens.map((t) => t.value),
        executable: "",
        expanded_flags: [],
        positionals: [],
        risk: "unclassified",
        reasons: ["env_assignment_only"],
        unwrapped_from: [...unwrappedFrom],
      },
    ];
  }

  const cmdTokens = tokens.slice(startIdx);
  const execToken = cmdTokens[0]!;
  const argv = cmdTokens.map((t) => t.value);
  const execBase = baseName(execToken.value);

  // Detect obfuscated executable names: r''m, \rm, "r"m, $CMD, ${CMD}
  if (execToken.hadQuoteOrEscape || execToken.hasUnquotedExpansion) {
    return [
      {
        raw: rawSegment,
        argv,
        executable: execBase,
        expanded_flags: [],
        positionals: argv.slice(1),
        risk: "opaque_indirection",
        reasons: [
          execToken.hasUnquotedExpansion
            ? "variable_expansion_in_executable"
            : "quoted_or_escaped_executable_obfuscation",
        ],
        unwrapped_from: [...unwrappedFrom],
      },
    ];
  }

  // Detect obfuscated flags (e.g. -r''f, -'r'f, -$FLAGS)
  for (let i = 1; i < cmdTokens.length; i++) {
    const t = cmdTokens[i]!;
    if (
      t.value.startsWith("-") &&
      ((t.hadQuoteOrEscape && !t.wasFullySingleQuoted && !t.wasFullyDoubleQuoted) ||
        t.hasUnquotedExpansion)
    ) {
      return [
        {
          raw: rawSegment,
          argv,
          executable: execBase,
          expanded_flags: [],
          positionals: argv.slice(1),
          risk: "opaque_indirection",
          reasons: ["obfuscated_flag_token"],
          unwrapped_from: [...unwrappedFrom],
        },
      ];
    }
  }

  // eval / source / dot builtins are always opaque indirection
  if (execBase === "eval" || execBase === "source" || execBase === ".") {
    return [
      {
        raw: rawSegment,
        argv,
        executable: execBase,
        expanded_flags: [],
        positionals: argv.slice(1),
        risk: "opaque_indirection",
        reasons: [`opaque_shell_builtin:${execBase}`],
        unwrapped_from: [...unwrappedFrom],
      },
    ];
  }

  // Unwrap `env [flags] [VAR=val...] <cmd...>`
  if (execBase === "env") {
    let idx = 1;
    while (idx < cmdTokens.length) {
      const v = cmdTokens[idx]!.value;
      if (v === "--") {
        idx++;
        break;
      }
      if (v === "-u" || v === "-C" || v === "-S" || v === "--unset" || v === "--chdir") {
        idx += 2;
        continue;
      }
      if (v.startsWith("-") || isEnvAssignment(v)) {
        idx++;
        continue;
      }
      break;
    }
    if (idx < cmdTokens.length) {
      return classifySingleCommand(
        cmdTokens.slice(idx),
        hasRedirection,
        viaXargs,
        [...unwrappedFrom, "env"],
        depth + 1,
        rawSegment,
      );
    }
    return [
      {
        raw: rawSegment,
        argv,
        executable: "env",
        expanded_flags: [],
        positionals: [],
        risk: "unclassified",
        reasons: ["env_without_inner_command"],
        unwrapped_from: [...unwrappedFrom],
      },
    ];
  }

  // Unwrap `command [-p] [--] <cmd...>`
  if (execBase === "command") {
    let idx = 1;
    let isLookupOnly = false;
    while (idx < cmdTokens.length) {
      const v = cmdTokens[idx]!.value;
      if (v === "--") {
        idx++;
        break;
      }
      if (v === "-v" || v === "-V") {
        isLookupOnly = true;
        idx++;
        continue;
      }
      if (v.startsWith("-")) {
        idx++;
        continue;
      }
      break;
    }
    if (!isLookupOnly && idx < cmdTokens.length) {
      return classifySingleCommand(
        cmdTokens.slice(idx),
        hasRedirection,
        viaXargs,
        [...unwrappedFrom, "command"],
        depth + 1,
        rawSegment,
      );
    }
  }

  // Unwrap `exec [-cl] [-a name] <cmd...>`
  if (execBase === "exec") {
    let idx = 1;
    while (idx < cmdTokens.length) {
      const v = cmdTokens[idx]!.value;
      if (v === "--") {
        idx++;
        break;
      }
      if (v === "-a") {
        idx += 2;
        continue;
      }
      if (v.startsWith("-")) {
        idx++;
        continue;
      }
      break;
    }
    if (idx < cmdTokens.length) {
      return classifySingleCommand(
        cmdTokens.slice(idx),
        hasRedirection,
        viaXargs,
        [...unwrappedFrom, "exec"],
        depth + 1,
        rawSegment,
      );
    }
    return [
      {
        raw: rawSegment,
        argv,
        executable: "exec",
        expanded_flags: [],
        positionals: [],
        risk: "opaque_indirection",
        reasons: ["opaque_exec_without_target"],
        unwrapped_from: [...unwrappedFrom],
      },
    ];
  }

  // Unwrap `sudo`, `doas`, `nohup`, `nice`, `time`, `strace`, `timeout`
  if (WRAPPER_SIMPLE.has(execBase) || execBase === "timeout") {
    let idx = 1;
    const takesArgFlags = new Set(["-u", "-g", "-n", "-s", "-k", "-o", "-e", "-p"]);
    while (idx < cmdTokens.length) {
      const v = cmdTokens[idx]!.value;
      if (v === "--") {
        idx++;
        break;
      }
      if (takesArgFlags.has(v)) {
        idx += 2;
        continue;
      }
      if (v.startsWith("-")) {
        idx++;
        continue;
      }
      if (execBase === "timeout" && /^\d+(?:\.\d+)?[smhd]?$/.test(v)) {
        idx++;
        break;
      }
      break;
    }
    if (idx < cmdTokens.length) {
      return classifySingleCommand(
        cmdTokens.slice(idx),
        hasRedirection,
        viaXargs,
        [...unwrappedFrom, execBase],
        depth + 1,
        rawSegment,
      );
    }
  }

  // Unwrap `xargs [flags] <cmd...>`
  if (execBase === "xargs") {
    let idx = 1;
    const xargsArgFlags = new Set(["-I", "-i", "-L", "-l", "-n", "-P", "-s", "-d", "-E", "-a"]);
    while (idx < cmdTokens.length) {
      const v = cmdTokens[idx]!.value;
      if (v === "--") {
        idx++;
        break;
      }
      if (xargsArgFlags.has(v)) {
        idx += 2;
        continue;
      }
      if (v.startsWith("-")) {
        idx++;
        continue;
      }
      break;
    }
    if (idx < cmdTokens.length) {
      return classifySingleCommand(
        cmdTokens.slice(idx),
        hasRedirection,
        true,
        [...unwrappedFrom, "xargs"],
        depth + 1,
        rawSegment,
      );
    }
  }

  // Unwrap `sh -c <script>`, `bash -c <script>`, `bash -lc <script>`, etc.
  if (SHELL_EXECUTABLES.has(execBase)) {
    const { expandedFlags, positionals } = expandFlagsAndPositionals(argv.slice(1));
    if (expandedFlags.includes("-c") && positionals.length > 0) {
      const script = positionals[0]!;
      const inner = analyzeShellCommandInternal(script, depth + 1, [...unwrappedFrom, `${execBase} -c`]);
      if (inner.commands.length === 0) {
        return [
          {
            raw: rawSegment,
            argv,
            executable: execBase,
            expanded_flags: expandedFlags,
            positionals,
            risk: "opaque_indirection",
            reasons: [`empty_or_opaque_shell_c:${execBase}`],
            unwrapped_from: [...unwrappedFrom],
          },
        ];
      }
      return inner.commands;
    }
    // Shell invoked without literal -c script (e.g. reading stdin or executing script file) -> fail closed!
    return [
      {
        raw: rawSegment,
        argv,
        executable: execBase,
        expanded_flags: expandedFlags,
        positionals,
        risk: "opaque_indirection",
        reasons: [`opaque_shell_invocation:${execBase}`],
        unwrapped_from: [...unwrappedFrom],
      },
    ];
  }

  const { expandedFlags, positionals } = expandFlagsAndPositionals(argv.slice(1));
  const flagSet = new Set(expandedFlags);

  // Destructive rule 1: `rm`
  if (execBase === "rm") {
    if (cmdTokens.slice(1).some((t) => t.hasUnquotedExpansion)) {
      return [
        {
          raw: rawSegment,
          argv,
          executable: execBase,
          expanded_flags: expandedFlags,
          positionals,
          risk: "opaque_indirection",
          reasons: ["rm_unquoted_variable_expansion"],
          unwrapped_from: [...unwrappedFrom],
        },
      ];
    }
    const hasRecursive = flagSet.has("-r") || flagSet.has("-R") || flagSet.has("--recursive");
    const hasForce = flagSet.has("-f") || flagSet.has("--force");
    const hasNoPreserveRoot = flagSet.has("--no-preserve-root");
    const targetsProtected = positionals.some((p) => isProtectedRmTarget(p));

    if (viaXargs) {
      return [
        {
          raw: rawSegment,
          argv,
          executable: execBase,
          expanded_flags: expandedFlags,
          positionals,
          risk: "destructive",
          reasons: ["xargs_rm_destructive"],
          unwrapped_from: [...unwrappedFrom],
        },
      ];
    }
    if ((hasRecursive && hasForce) || hasNoPreserveRoot || targetsProtected) {
      const reasons: string[] = [];
      if (hasRecursive && hasForce) reasons.push("rm_recursive_force");
      if (hasNoPreserveRoot) reasons.push("rm_no_preserve_root");
      if (targetsProtected) reasons.push("rm_protected_root_target");
      return [
        {
          raw: rawSegment,
          argv,
          executable: execBase,
          expanded_flags: expandedFlags,
          positionals,
          risk: "destructive",
          reasons,
          unwrapped_from: [...unwrappedFrom],
        },
      ];
    }
    // Other `rm` (e.g., rm -r without -f on local file): still unclassified (never safe_readonly)
    return [
      {
        raw: rawSegment,
        argv,
        executable: execBase,
        expanded_flags: expandedFlags,
        positionals,
        risk: hasRecursive ? "destructive" : "unclassified",
        reasons: [hasRecursive ? "rm_recursive" : "rm_file_delete"],
        unwrapped_from: [...unwrappedFrom],
      },
    ];
  }

  // Destructive rule 2: `find` with `-delete` or `-exec rm` / `-execdir rm` / `-exec sh`
  if (execBase === "find") {
    const rawArgsLower = argv.slice(1).map((a) => a.toLowerCase());
    if (rawArgsLower.includes("-delete")) {
      return [
        {
          raw: rawSegment,
          argv,
          executable: execBase,
          expanded_flags: expandedFlags,
          positionals,
          risk: "destructive",
          reasons: ["find_delete_destructive"],
          unwrapped_from: [...unwrappedFrom],
        },
      ];
    }
    for (let i = 1; i < argv.length - 1; i++) {
      const tok = argv[i]!.toLowerCase();
      if (tok === "-exec" || tok === "-execdir") {
        const execTarget = baseName(argv[i + 1]!);
        if (execTarget === "rm" || execTarget === "shred" || execTarget === "unlink") {
          return [
            {
              raw: rawSegment,
              argv,
              executable: execBase,
              expanded_flags: expandedFlags,
              positionals,
              risk: "destructive",
              reasons: [`find_exec_${execTarget}_destructive`],
              unwrapped_from: [...unwrappedFrom],
            },
          ];
        }
        if (SHELL_EXECUTABLES.has(execTarget)) {
          return [
            {
              raw: rawSegment,
              argv,
              executable: execBase,
              expanded_flags: expandedFlags,
              positionals,
              risk: "opaque_indirection",
              reasons: [`find_exec_shell:${execTarget}`],
              unwrapped_from: [...unwrappedFrom],
            },
          ];
        }
      }
    }
  }

  // Destructive rule 3: always-destructive disk/filesystem tools & `dd of=/dev/...`
  if (DESTRUCTIVE_ALWAYS.has(execBase) || execBase.startsWith("mkfs.")) {
    return [
      {
        raw: rawSegment,
        argv,
        executable: execBase,
        expanded_flags: expandedFlags,
        positionals,
        risk: "destructive",
        reasons: [`destructive_tool:${execBase}`],
        unwrapped_from: [...unwrappedFrom],
      },
    ];
  }
  if (execBase === "dd" && argv.some((a) => /^of=\/dev\//i.test(a))) {
    return [
      {
        raw: rawSegment,
        argv,
        executable: execBase,
        expanded_flags: expandedFlags,
        positionals,
        risk: "destructive",
        reasons: ["dd_device_overwrite"],
        unwrapped_from: [...unwrappedFrom],
      },
    ];
  }

  // Destructive rule 4: `chmod -R` / `chown -R` on root
  if ((execBase === "chmod" || execBase === "chown") && (flagSet.has("-R") || flagSet.has("--recursive"))) {
    if (positionals.some((p) => isProtectedRmTarget(p))) {
      return [
        {
          raw: rawSegment,
          argv,
          executable: execBase,
          expanded_flags: expandedFlags,
          positionals,
          risk: "destructive",
          reasons: [`${execBase}_recursive_protected_root`],
          unwrapped_from: [...unwrappedFrom],
        },
      ];
    }
  }

  // Destructive rule 5: `git reset --hard` or `git clean -f`
  if (execBase === "git" && positionals.length > 0) {
    const sub = positionals[0]!.toLowerCase();
    if (sub === "reset" && flagSet.has("--hard")) {
      return [
        {
          raw: rawSegment,
          argv,
          executable: execBase,
          expanded_flags: expandedFlags,
          positionals,
          risk: "destructive",
          reasons: ["git_reset_hard"],
          unwrapped_from: [...unwrappedFrom],
        },
      ];
    }
    if (sub === "clean" && (flagSet.has("-f") || flagSet.has("--force"))) {
      return [
        {
          raw: rawSegment,
          argv,
          executable: execBase,
          expanded_flags: expandedFlags,
          positionals,
          risk: "destructive",
          reasons: ["git_clean_force"],
          unwrapped_from: [...unwrappedFrom],
        },
      ];
    }
    if (sub === "push" && (flagSet.has("-f") || flagSet.has("--force"))) {
      return [
        {
          raw: rawSegment,
          argv,
          executable: execBase,
          expanded_flags: expandedFlags,
          positionals,
          risk: "destructive",
          reasons: ["git_push_force"],
          unwrapped_from: [...unwrappedFrom],
        },
      ];
    }
    if (!hasRedirection && SAFE_GIT_SUBCOMMANDS.has(sub) && unwrappedFrom.length === 0) {
      return [
        {
          raw: rawSegment,
          argv,
          executable: execBase,
          expanded_flags: expandedFlags,
          positionals,
          risk: "safe_readonly",
          reasons: [`safe_git_readonly:${sub}`],
          unwrapped_from: [...unwrappedFrom],
        },
      ];
    }
  }

  // Safe test commands (no redirection, no shell wrappers)
  if (!hasRedirection && unwrappedFrom.length === 0) {
    if (SAFE_DIRECT_TEST_BINS.has(execBase)) {
      return [
        {
          raw: rawSegment,
          argv,
          executable: execBase,
          expanded_flags: expandedFlags,
          positionals,
          risk: "safe_test",
          reasons: [`safe_test_runner:${execBase}`],
          unwrapped_from: [],
        },
      ];
    }
    if (SAFE_TEST_RUNNERS.has(execBase) && positionals[0]?.toLowerCase() === "test") {
      return [
        {
          raw: rawSegment,
          argv,
          executable: execBase,
          expanded_flags: expandedFlags,
          positionals,
          risk: "safe_test",
          reasons: [`safe_test_runner:${execBase}_test`],
          unwrapped_from: [],
        },
      ];
    }
    if (SAFE_READONLY_EXECUTABLES.has(execBase)) {
      return [
        {
          raw: rawSegment,
          argv,
          executable: execBase,
          expanded_flags: expandedFlags,
          positionals,
          risk: "safe_readonly",
          reasons: [`safe_readonly:${execBase}`],
          unwrapped_from: [],
        },
      ];
    }
  }

  return [
    {
      raw: rawSegment,
      argv,
      executable: execBase,
      expanded_flags: expandedFlags,
      positionals,
      risk: "unclassified",
      reasons: [`unclassified_command:${execBase}`],
      unwrapped_from: [...unwrappedFrom],
    },
  ];
}

function analyzeShellCommandInternal(
  raw: string,
  depth: number,
  unwrappedFrom: readonly string[],
): ShellAnalysisResult {
  if (typeof raw !== "string" || raw.trim().length === 0) {
    return {
      raw: typeof raw === "string" ? raw : "",
      risk: "opaque_indirection",
      destructive: true,
      opaque_indirection: true,
      commands: [],
      reasons: ["empty_or_non_string_command"],
    };
  }
  if (raw.length > MAX_COMMAND_LENGTH) {
    return {
      raw: raw.slice(0, 128),
      risk: "opaque_indirection",
      destructive: true,
      opaque_indirection: true,
      commands: [],
      reasons: ["command_exceeds_max_length"],
    };
  }
  if (raw.includes("\0")) {
    return {
      raw,
      risk: "opaque_indirection",
      destructive: true,
      opaque_indirection: true,
      commands: [],
      reasons: ["null_byte_in_command"],
    };
  }
  if (depth > MAX_UNWRAP_DEPTH) {
    return {
      raw,
      risk: "opaque_indirection",
      destructive: true,
      opaque_indirection: true,
      commands: [],
      reasons: ["wrapper_unwrap_depth_exceeded"],
    };
  }

  const { segments, opaqueReasons } = lexShellSegments(raw);
  if (opaqueReasons.length > 0) {
    return {
      raw,
      risk: "opaque_indirection",
      destructive: true,
      opaque_indirection: true,
      commands: [
        {
          raw,
          argv: [],
          executable: "",
          expanded_flags: [],
          positionals: [],
          risk: "opaque_indirection",
          reasons: opaqueReasons,
          unwrapped_from: [...unwrappedFrom],
        },
      ],
      reasons: opaqueReasons,
    };
  }

  const allCommands: NormalizedShellCommand[] = [];
  const allReasons: string[] = [];
  let overallRisk: ShellRiskClass = "safe_readonly";

  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i]!;
    const prevWasPipe = i > 0 && segments[i - 1]?.operatorAfter === "|";
    const segRaw = seg.tokens.map((t) => t.value).join(" ");

    // Detect pipe-to-shell (e.g., `base64 -d | sh`, `curl ... | bash`, `... | env sh`)
    if (prevWasPipe && seg.tokens.length > 0) {
      let firstNonEnv = 0;
      while (firstNonEnv < seg.tokens.length && isEnvAssignment(seg.tokens[firstNonEnv]!.value)) {
        firstNonEnv++;
      }
      const pipedExec = baseName(seg.tokens[firstNonEnv]?.value ?? "");
      const secondExec = baseName(seg.tokens[firstNonEnv + 1]?.value ?? "");
      if (
        SHELL_EXECUTABLES.has(pipedExec) ||
        pipedExec === "eval" ||
        ((pipedExec === "env" || WRAPPER_SIMPLE.has(pipedExec)) && SHELL_EXECUTABLES.has(secondExec))
      ) {
        const pipeCmd: NormalizedShellCommand = {
          raw: segRaw,
          argv: seg.tokens.map((t) => t.value),
          executable: pipedExec,
          expanded_flags: [],
          positionals: [],
          risk: "opaque_indirection",
          reasons: [`pipe_to_shell:${pipedExec}`],
          unwrapped_from: [...unwrappedFrom],
        };
        allCommands.push(pipeCmd);
        allReasons.push(...pipeCmd.reasons);
        overallRisk = worstRisk(overallRisk, "opaque_indirection");
        continue;
      }
    }

    const classified = classifySingleCommand(
      seg.tokens,
      seg.hasRedirection,
      false,
      unwrappedFrom,
      depth,
      segRaw,
    );
    for (const c of classified) {
      allCommands.push(c);
      allReasons.push(...c.reasons);
      overallRisk = worstRisk(overallRisk, c.risk);
    }
  }

  // Multi-segment shell pipelines or command lists are never classified as pure safe_readonly/safe_test
  if (segments.length > 1 && (overallRisk === "safe_readonly" || overallRisk === "safe_test")) {
    overallRisk = "unclassified";
    allReasons.push("multi_command_pipeline_or_list");
  }

  if (allCommands.length === 0) {
    overallRisk = "opaque_indirection";
    allReasons.push("no_executable_command");
  }

  const opaque = overallRisk === "opaque_indirection";
  const destructive = overallRisk === "destructive" || opaque;

  return {
    raw,
    risk: overallRisk,
    destructive,
    opaque_indirection: opaque,
    commands: allCommands,
    reasons: [...new Set(allReasons)],
  };
}

/**
 * Analyze a shell command string deterministically without executing it.
 */
export function analyzeShellCommand(commandLine: string): ShellAnalysisResult {
  return analyzeShellCommandInternal(commandLine, 0, []);
}
