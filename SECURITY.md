# Security Policy

## Supported Versions

| Version | Status |
| :--- | :--- |
| `0.3.x` | Experimental (active fixes; adds ANSI/bidi concealment stripping) |
| `0.2.x` | Superseded by `0.3.0` (lacks ANSI/bidi concealment stripping) |
| `0.1.0` | Unsupported — superseded by `0.2.0` (known bypasses fixed in `0.2.0`) |

## Reporting a Vulnerability

Report security bugs, bypasses, parser differentials, path-jail escapes, SQL AST bypasses, SSRF bypasses, HITL replay/swap flaws, or redaction gaps privately — do not open a public issue.

- **Contact:** Open a [GitHub Private Security Advisory](https://github.com/mahimurrahman/capbolt/security/advisories/new).

**What to include:**

- Affected `capbolt` version and `rustc --version`.
- Minimal `policy.yaml`, `capbolt.lock` (if relevant), and exact JSON-RPC frame or attack payload.
- Expected default-deny behavior vs. observed behavior.

We aim to acknowledge reports within 48 hours and add a failing regression test in `tests/security_fixes.rs` or `tests/adversarial.rs` before publishing a fix.

## Threat Model & Known Limits

**In scope:**

- Prompt-injected or misbehaving agents attempting unauthorized calls, smuggling, traversal, SQL injection, SSRF, or unapproved `argv` over `stdio` MCP.
- Compromised upstream servers mutating schemas (`capbolt.lock`), injecting ANSI/bidi concealment characters, or leaking known secret patterns in outputs.
- Post-execution tampering with `audit.jsonl` (detected by `capbolt audit verify`).

**Out of scope / Operator responsibilities:**

- **Approval directory isolation:** Keep `CAPBOLT_APPROVAL_DIR` (default `~/.capbolt`) outside agent-writable paths so the agent cannot approve its own requests.
- **Database least privilege:** `sql_read_only` is defense-in-depth; always connect upstream with a **read-only database user**.
- **Network layer:** SSRF checks do not stop DNS rebinding or TLS/network MITM after URL parsing.
- **Host compromise:** Root/admin access with write permission to the binary, `policy.yaml`, `capbolt.lock`, or `KILL_SWITCH`.
- **Non-`stdio` transports:** Remote HTTP/SSE MCP transports are not supported.
