# Security Policy

## Supported Versions

| Version | Status |
| :--- | :--- |
| `0.2.x` | Experimental (active fixes) |
| `0.1.0` | Unsupported — superseded by `0.2.0` (known bypasses fixed in `0.2.0`) |

## Reporting a Vulnerability

If you discover a security vulnerability, policy bypass, parser differential, path-jail escape, SQL AST bypass, SSRF bypass, HITL replay/swap flaw, or secret redaction gap in **capbolt**, please report it privately rather than opening a public GitHub issue.

- **Contact:** Open a [GitHub Private Security Advisory](https://github.com/mahimurrahman/capbolt/security/advisories/new) on this repository.
- **What to include:**
  - Affected `capbolt` version and Rust toolchain version (`rustc --version`).
  - Minimal `policy.yaml`, `capbolt.lock` (if applicable), and the exact JSON-RPC frame or attack input.
  - Expected default-deny behavior vs. observed behavior.

We aim to acknowledge reports within 48 hours and add a failing regression test in `tests/security_fixes.rs` or `tests/adversarial.rs` before publishing a fix.

## Threat Model & Known Limits

**In scope:**
- Prompt-injected or misbehaving agents attempting unauthorized tool calls, parameter smuggling, path traversal, SQL injection, SSRF, or unauthorized `argv` execution over `stdio` MCP.
- Malicious or compromised upstream MCP servers performing schema mutations (`capbolt.lock`) or leaking known secret patterns in tool outputs.
- Post-execution tampering with local `audit.jsonl` logs (detected by `capbolt audit verify`).

**Out of scope / Operator responsibilities:**
- **Approval directory isolation:** Keep `CAPBOLT_APPROVAL_DIR` (default `~/.capbolt`) where the agent process cannot write. An agent with shell access to that directory can approve its own requests.
- **Database least privilege:** Layer 3 SQL AST validation is defense-in-depth; always connect upstream with a read-only database user.
- **Network layer:** Layer 3 SSRF checks do not prevent DNS rebinding or TLS/network MITM after URL validation.
- **Host compromise:** Root/admin compromise of the host OS with write access to the `capbolt` binary, `policy.yaml`, `capbolt.lock`, or `KILL_SWITCH`.
- **Non-`stdio` transports:** Remote HTTP/SSE MCP transports are not supported.
