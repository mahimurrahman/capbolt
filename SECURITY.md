# Security Policy

## Supported Versions

| Version | Status |
| :--- | :--- |
| `1.x` | Supported (stable release; security fixes & updates) |
| `0.x` | Unsupported — superseded by `1.0.0` (upgrade for Ed25519 signing, `env_allowlist`, `stderr` isolation, paginated lockfile verification, and `doctor`) |

## Reporting a Vulnerability

Report security bugs, bypasses, parser differentials, path-jail escapes, SQL AST bypasses, SSRF bypasses, HITL replay/swap flaws, signature verification flaws, or redaction gaps privately — do not open a public issue.

- **Contact:** Open a [GitHub Private Security Advisory](https://github.com/mahimurrahman/capbolt/security/advisories/new).

**What to include:**

- Affected `capbolt` version (and SDK version if Python/TypeScript/WASM) and `rustc --version`.
- Minimal `policy.yaml`, `capbolt.lock` (if relevant), and exact JSON-RPC frame or attack payload.
- Expected default-deny behavior vs. observed behavior.

We aim to acknowledge reports within 48 hours and add a failing regression test in `tests/security_fixes.rs`, `tests/adversarial.rs`, or `tests/conformance/vectors.json` before publishing a fix.

## Security Guarantees in `v1.0.0`

- **Ed25519 Audit Receipt Verification:** Each `audit.jsonl` line carries a SHA-256 hash chain (`entry_hash`) plus a detached Ed25519 `signature` and `signer_key_id` over `entry_hash`. Generate keys with `capbolt keygen` (`ed25519.key` written atomically with Unix `0600` mode, `ed25519.pub` for offline verification) or override with `CAPBOLT_SIGNING_KEY`. Verify both chain integrity and authenticity offline with `capbolt audit verify audit.jsonl --pubkey ed25519.pub`.
- **Child Environment Isolation (`env_allowlist`):** Upstream MCP subprocesses launch after `cmd.env_clear()`, receiving only safe OS runtime defaults (`SAFE_DEFAULT_ENV_VARS`) plus keys explicitly listed in `policy.yaml`'s `env_allowlist`. Secrets such as `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `AWS_*`, `GITHUB_TOKEN`, `DATABASE_URL`, and `CAPBOLT_SIGNING_KEY` are stripped by default.
- **Upstream `stderr` Isolation:** Upstream `stderr` is piped through a bounded thread that strips ANSI/bidi concealment chars, neutralizes spoofed banners, redacts secrets, and prefixes every line with `[upstream stderr] ` so a malicious server cannot spoof HITL prompts or exfiltrate secrets through terminal output.

## Threat Model & Known Limits

**In scope:**

- Prompt-injected or misbehaving agents attempting unauthorized calls, smuggling, traversal, SQL injection, SSRF, or unapproved `argv` over `stdio` MCP.
- Compromised upstream servers mutating tool schemas (including paginated `tools/list` pages), leaking secrets via `env` or `stderr`, spoofing banners, or injecting ANSI/bidi concealment characters.
- Post-execution tampering or forged appends on `audit.jsonl` (detected by `capbolt audit verify --pubkey`).

**Out of scope / Operator responsibilities:**

- **Approval & signing key directory isolation:** Keep `CAPBOLT_APPROVAL_DIR` (default `~/.capbolt`) and Ed25519 private keys outside agent-writable paths so an agent with shell access cannot approve its own requests or forge signed audit receipts.
- **OS/container sandboxing:** CapBolt does not replace OS-level isolation (`bwrap`, `sandbox-exec`, seccomp, or containers) for upstream MCP servers.
- **Database least privilege:** `sql_read_only` is defense-in-depth; always connect upstream with a **read-only database user**.
- **Network layer:** SSRF checks do not stop DNS rebinding or TLS/network MITM after URL parsing.
- **Host compromise:** Root/admin access with write permission to the binary, `policy.yaml`, `capbolt.lock`, `KILL_SWITCH`, or `ed25519.key`.
- **Non-`stdio` transports & DLP:** Remote HTTP/SSE MCP transports are not supported, and secret redaction is pattern-based (not DLP-complete or natural-language prompt-injection detection).
