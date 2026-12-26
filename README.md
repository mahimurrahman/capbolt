# capbolt

[![CI](https://github.com/mahimurrahman/capbolt/actions/workflows/ci.yml/badge.svg)](https://github.com/mahimurrahman/capbolt/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Rust 1.89+](https://img.shields.io/badge/rust-1.89%2B-orange.svg)](https://www.rust-lang.org)
[![Status: Experimental](https://img.shields.io/badge/status-experimental%20(v0.2.0)-8A5A00.svg)](#status--known-limits)

**Experimental (`v0.2.0`) deterministic `stdio` security proxy for Model Context Protocol (MCP) in pure safe Rust.**

> **A changed MCP tool never runs.** When a lockfile is configured, `capbolt` verifies tool definitions from a filtered `tools/list` response matched by JSON-RPC `id`, quarantines any tool whose description, schema, or annotations mutated, clears verified state on `notifications/tools/list_changed`, and denies any tool call that has not been verified first.

`capbolt` sits on `stdio` between an MCP client (Claude Desktop, Claude Code, Cursor, VS Code, or a custom runtime) and an upstream MCP server. Every frame walks 7 deterministic layers with `#![forbid(unsafe_code)]`, zero LLM-in-the-loop dependencies, and default-deny YAML policies.

---

## Status & Known Limits

**Status: Experimental (pre-1.0).** Do not rely on `capbolt` as your only security boundary.

1. **Approval store location:** Two-process HITL (`capbolt proxy` + `capbolt approve`) stores pending/decision files under `CAPBOLT_APPROVAL_DIR` (defaults to `CAPBOLT_HOME` / `~/.capbolt`). **An agent with local shell write access to that directory can approve its own requests.** Keep `CAPBOLT_APPROVAL_DIR` outside directories the agent can write to.
2. **SQL AST validation is defense-in-depth:** `sql_read_only` uses a strict allowlist of pure functions (`ALLOWED_SQL_FUNCTIONS`), rejects schema-qualified names, and rejects table-valued functions in `FROM`. Always connect the upstream database with a **read-only database user**.
3. **Exact `allowed_argv` command guard only:** `command_guard` rejects free-form command strings and matches only exact `allowed_argv` string arrays (no `/` or `\` in `argv[0]`). If a tool requires free-form commands, do not enable `command_guard` on it.
4. **Transport & network scope:** `stdio` transport only (no HTTP/SSE server). SSRF checks validate URL syntax, scheme (`https`), domain allowlist, and literal IPs; they do not prevent DNS rebinding or network MITM after URL parsing.
5. **Pattern-based redaction:** Secret scrubbing handles configured patterns (AWS, GitHub, Stripe, OpenAI/Anthropic, Slack, JWT, PEM keys, Bearer tokens, DB URIs) and is not DLP-complete for arbitrary custom formats.
6. **Legacy `v0.1.0` fixes:** In the initial `v0.1.0` release, notification-before-`tools/list` framing, two-process CLI approvals, free-form command guard, and SQL `FROM`/denylist checks had bypasses. All four are fixed with regression tests in `v0.2.0` (`tests/security_fixes.rs`).

---

## OWASP MCP Top 10 (Partial Mitigation)

| OWASP MCP Risk | Partial Mitigation in `capbolt` | Layer | Key Limit / Prerequisite |
| :--- | :--- | :---: | :--- |
| **MCP01** Token & Secret Exposure | Two-stage SIMD `aho-corasick` + ASCII DFA scrubbing known credential patterns in upstream outputs and audit logs | L5 | Pattern-based only; custom secrets may pass through |
| **MCP02** Privilege & Scope Creep | Default-deny YAML RBAC/ABAC with out-of-band `--role` / `CAPBOLT_ROLE` | L2 | Only protects tools routed through this proxy |
| **MCP03** Tool Poisoning & Rug Pulls | RFC 8785 canonical SHA-256 `capbolt.lock` pinning + filtered `tools/list` verification + `list_changed` invalidation | L2, L7 | Requires accurate initial pinning via `capbolt lock` |
| **MCP05** Command Injection & Path Traversal | Anchored path jail (`soft-canonicalize`), strict SQL function allowlist (no `FROM` table functions), SSRF URL guard, exact `allowed_argv` command guard | L3 | SQL needs a read-only DB user; SSRF does not stop DNS rebinding |
| **MCP06** Indirect Prompt Injection | Raw tool name & canonical JSON HITL approval bound to SHA-256 + single-use atomic consumption across two processes | L4 | `CAPBOLT_APPROVAL_DIR` must not be writable by the agent |
| **MCP08** Lack of Audit & Telemetry | Non-blocking bounded `mpsc` append-only `audit.jsonl` with SHA-256 hash chain and `capbolt audit verify` | L6 | Local tampering by a host root attacker can rewrite the whole file |
| **MCP10** Context Oversharing | Prunes unauthorized tools from `tools/list` responses and emits uniform denial messages | L1, L2 | Only covers `tools/list` and `tools/call` frames |

---

## Architecture

```mermaid
flowchart LR
    Client["MCP Client<br/>(Claude / Cursor / VS Code)"] <-->|JSON-RPC stdio| L7

    subgraph Capbolt["capbolt (concurrent bidirectional stdio proxy)"]
        L1["L1: Admission<br/>256 KiB cap · Depth ≤ 32<br/>Dup-key & NUL scanner"]
        L2["L2: Access & Pinning<br/>YAML RBAC · tools/list filter<br/>SHA-256 lockfile · Kill switch"]
        L3["L3: Input Hardening<br/>Path jail · SQL allowlist<br/>SSRF guard · Exact argv"]
        L4["L4: Two-Process HITL<br/>Raw payload on stderr<br/>SHA-256 single-use decision"]
        L5["L5: Secret Redaction<br/>Aho-Corasick + ASCII DFA"]
        L6["L6: Audit Chain<br/>Non-blocking mpsc<br/>SHA-256 audit.jsonl"]
        L7["L7: Bidirectional Loop<br/>id-matched replies · notifications<br/>server-to-client requests"]
    end

    L7 <-->|Filtered JSON-RPC| Upstream["Upstream MCP Server"]
```

---

## Quickstart

### 1. Build & Run the Zero-API-Key Showcase

```bash
cargo build --release
./target/release/capbolt demo
```

### 2. Pin Your Upstream MCP Server's Tools (`capbolt.lock`)

```bash
./target/release/capbolt lock --out capbolt.lock -- npx -y @modelcontextprotocol/server-filesystem /srv/workspace
```

`capbolt lock` skips server-initiated notifications/log frames emitted before the `tools/list` reply and matches the response by JSON-RPC `id`.

### 3. Run the Concurrent `stdio` Proxy

```bash
CAPBOLT_APPROVAL_DIR=/path/outside-agent-write-access \
./target/release/capbolt proxy \
  --policy examples/policy.yaml \
  --role analyst \
  --lock capbolt.lock \
  --audit audit.jsonl \
  -- npx -y @modelcontextprotocol/server-filesystem /srv/workspace
```

### 4. Approve a Pending Two-Process HITL Call

When a tool requires approval, the proxy persists the challenge under `CAPBOLT_APPROVAL_DIR/approvals/pending/<id>.json`, prints the raw tool name and canonical JSON args to `stderr`, and waits up to `hitl_ttl_seconds`. Approve from a separate terminal:

```bash
CAPBOLT_APPROVAL_DIR=/path/outside-agent-write-access capbolt approve chg-xxxxxxxxxxxx
```

### 5. Wrap / Unwrap Client Configs, Kill Switch & Audit Verify

```bash
capbolt init --client claude-desktop --policy examples/policy.yaml --role analyst
capbolt unwrap --client claude-desktop

capbolt kill --on
capbolt kill --off

capbolt audit verify audit.jsonl
```

---

## Local Verification & Generated Facts

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
python3 scripts/check-docs-symbols.py
cargo test --all-targets
cargo build --release
./target/release/capbolt demo
./target/release/capbolt bench --iterations 500
```

Live machine-readable metadata (`version`, test count, measured benchmarks, known limits, layers, CLI commands) is generated by CI into [`site/facts.json`](site/facts.json) and consumed directly by the website.

---

## Documentation

- **[Human Handbook (`guideline/human.md`)](guideline/human.md):** Operator playbooks, two-process HITL, kill switch, and audit verification.
- **[AI Agent Specification (`guideline/agent.md`)](guideline/agent.md):** Verified module map (checked in CI by `scripts/check-docs-symbols.py`), CLI reference, invariants, and YAML schema.
- **[Contributing (`CONTRIBUTING.md`)](CONTRIBUTING.md)** and **[Security Policy (`SECURITY.md`)](SECURITY.md)**.
- Legacy Python `ToolGate-MCP` prototype is archived on branch [`archive/legacy-toolgate-python`](https://github.com/mahimurrahman/capbolt/tree/archive/legacy-toolgate-python).

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
