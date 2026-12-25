# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `1.x` | Yes |

## Reporting a Vulnerability

If you discover a security vulnerability, policy bypass, parser differential, path-jail escape, SQL AST bypass, SSRF bypass, HITL replay/swap flaw, or secret redaction gap in **capbolt**, please report it privately rather than opening a public GitHub issue.

- **Contact:** Open a [GitHub Private Security Advisory](https://github.com/mahimurrahman/capbolt/security/advisories/new) on this repository.
- **What to include:**
  - Affected `capbolt` version and Rust toolchain version (`rustc --version`).
  - Minimal `policy.yaml`, `capbolt.lock` (if applicable), and the exact JSON-RPC frame or attack input.
  - Expected fail-closed behavior vs. observed behavior.

We aim to acknowledge reports within 48 hours and coordinate a fix + regression test in `tests/adversarial.rs` before public disclosure.

## Threat Model & Security Boundaries

**In scope:**
- Compromised or prompt-injected AI agents attempting unauthorized tool calls, parameter smuggling, path traversal, SQL injection, SSRF, or shell injection over `stdio` MCP.
- Malicious or compromised upstream MCP servers performing schema rug pulls (OWASP MCP03) or leaking secrets in tool outputs (OWASP MCP01).
- Tampering with local `audit.jsonl` logs after execution (detected by `capbolt audit verify`).

**Out of scope:**
- Local root compromise of the host OS where an attacker already has full write access to the `capbolt` binary, policy file, and `~/.capbolt/KILL_SWITCH`.
- Network-level MITM against remote HTTPS endpoints after an allowlisted domain passes Layer 3 SSRF validation.
