# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `1.0.x` | Yes |

## Reporting a Vulnerability

Please report security vulnerabilities privately rather than opening a public GitHub issue:

- **GitHub Security Advisories:** Use the **Report a vulnerability** button under the repository's **Security** tab (`https://github.com/opensquash/deontic-engine/security/advisories/new`).

Include a minimal reproduction (policy pack snippet, input payload, CLI flags or API call, and expected vs. observed verdict). We aim to acknowledge reports within 72 hours and provide a remediation timeline within 7 days.

## Threat Model & Security Invariants

`deontic-engine` treats tool arguments, external text, and untrusted agent inputs as adversarial:

- **Fail-closed default:** Unmapped tools, argument mismatches on mapped tools, opaque shell indirection, tampered hook state, and expired or unpinned deterministic facts fail closed (`deny`).
- **Zero env-var bypasses:** Security-relaxing overrides (`--allow-shadow-sealed`, `--stop-fail-open`) are CLI-only flags and cannot be triggered via environment variables or agent-controlled tool arguments.
- **No dynamic code or outbound network in core:** `src/core/**` contains zero `eval`, `new Function`, dynamic `import()`, or network clients.
- **Loopback-only MCP HTTP:** `deontic serve mcp --http` binds to `127.0.0.1` by default and rejects non-loopback `Origin` and `Host` headers with HTTP `403`.
