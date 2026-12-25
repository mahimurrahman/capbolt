# capbolt

[![CI](https://github.com/mahimurrahman/capbolt/actions/workflows/ci.yml/badge.svg)](https://github.com/mahimurrahman/capbolt/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Rust 1.89+](https://img.shields.io/badge/rust-1.89%2B-orange.svg)](https://www.rust-lang.org)

**Small, deterministic, fail-closed runtime security proxy for Model Context Protocol (MCP) in pure safe Rust.**

`capbolt` sits transparently on `stdio` between any MCP client (Claude Desktop, Claude Code, Cursor, VS Code, or custom agent runtimes) and any upstream MCP server. Every JSON-RPC 2.0 frame passes through **7 deterministic security layers** in **~130 microseconds** (`p50` live `stdio` loopback; **~62 µs** gate-only)—with `#![forbid(unsafe_code)]`, zero LLM-in-the-loop dependencies, zero web dashboards, and fail-closed enforcement everywhere.

---

## Why capbolt?

As AI agents become more autonomous, asking the LLM itself to police its own tool calls is fundamentally unsafe. Production agent deployments need a tiny, auditable, out-of-band enforcement boundary—like `sudo` or `iptables`—between model reasoning and irreversible side effects.

- **Pure Safe Rust (Edition 2024):** `#![forbid(unsafe_code)]` across the entire crate; uses pure-Rust `serde-saphyr` for YAML parsing (no `unsafe-libyaml`).
- **Fail-Closed Everywhere:** Missing policy, malformed JSON, duplicate JSON keys, unpinned or mutated tool definitions, unparseable SQL, or an active kill switch immediately deny the call.
- **Anti-Enumeration Uniform Errors:** Denied tool calls return only `"Tool call denied by capbolt policy (ref: <audit_id>)"` to the model—never leaking denied paths, internal rule names, or secret regexes.
- **Strict `stdio` Discipline:** `stdout` is strictly reserved for JSON-RPC 2.0 frames; all logs, warnings, and HITL prompts go to `stderr`.
- **Single Static Binary:** ~7.2 MB stripped release binary with zero runtime dependencies.

---

## 7-Layer Security Architecture

```mermaid
flowchart LR
    Client["MCP Client<br/>(Claude / Cursor / VS Code)"] -->|JSON-RPC stdio| L1

    subgraph Capbolt["capbolt Deterministic Security Gate"]
        L1["Layer 1: Admission<br/>256 KiB cap · Depth ≤ 32<br/>Dup-key & NUL scanner"]
        L2["Layer 2: Access & Pinning<br/>YAML RBAC/ABAC · tools/list pruning<br/>SHA-256 lockfile · Kill switch"]
        L3["Layer 3: Input Hardening<br/>Path jail · Read-only SQL AST<br/>SSRF allowlist · Command guard"]
        L4["Layer 4: Crypto HITL<br/>Raw payload display<br/>SHA-256 bound single-use nonce"]
        L5["Layer 5: Secret Redaction<br/>SIMD Aho-Corasick prefilter<br/>ASCII DFA bidirectional scrub"]
        L6["Layer 6: Audit Chain<br/>Non-blocking mpsc writer<br/>SHA-256 chained audit.jsonl"]
        L7["Layer 7: Stdio Proxy<br/>Child lifecycle & clean teardown"]

        L1 --> L2 --> L3 --> L4 --> L7
        L7 --> L5
        L2 -.-> L6
        L3 -.-> L6
        L4 -.-> L6
        L5 -.-> L6
    end

    L7 -->|Filtered JSON-RPC| Upstream["Upstream MCP Server"]
    Upstream -->|Tool Output| L5
    L5 -->|Redacted JSON-RPC| Client
```

---

## OWASP MCP Top 10 Coverage

| OWASP MCP Risk | capbolt Mitigation | Layer |
| :--- | :--- | :---: |
| **MCP01** Token & Secret Exposure | Two-stage SIMD `aho-corasick` + `.unicode(false)` ASCII DFA scrubbing AWS, GitHub, Stripe, OpenAI/Anthropic, Slack, JWT, PEM private keys, Bearer tokens, and DB URIs from both upstream outputs and audit logs | Layer 5 |
| **MCP02** Privilege & Scope Creep | Out-of-band `--role` / `CAPBOLT_ROLE` fail-closed YAML RBAC/ABAC (`guest`, `analyst`, `admin`, custom roles); role is never supplied by the LLM | Layer 2 |
| **MCP03** Tool Poisoning & Rug Pulls | RFC 8785 canonical SHA-256 pins of `(name, description, inputSchema, annotations)` in `capbolt.lock`; immediate quarantine on any description mutation or flipped `readOnlyHint`/`destructiveHint` | Layer 2 |
| **MCP05** Command Injection & Path Traversal | `soft-canonicalize` anchored path jail (blocks `../`, symlink escapes, NUL bytes, NTFS ADS, `.env`/`.ssh`/`.aws`/`.kube`); `sqlparser` read-only AST (blocks multi-statement escapes, writable CTEs, dangerous DB functions); SSRF private-IP/metadata guard; shell metacharacter & binary allowlist guard | Layer 3 |
| **MCP06** Indirect Prompt Injection | Raw tool name & canonical JSON payload HITL bound to `sha256(tool || ":" || sha256(jcs(args)) || ":" || role || ":" || expires_at || ":" || nonce)` with atomic single-use consumption (`AtomicBool::compare_exchange`) | Layer 4 |
| **MCP08** Lack of Audit & Telemetry | Non-blocking `mpsc` append-only `audit.jsonl` chaining `prev_hash + ":" + jcs(record_without_hash)` with `capbolt audit verify` exact-line tamper detection | Layer 6 |
| **MCP10** Context Oversharing | Prunes unauthorized tools from `tools/list` responses before they ever enter agent context; uniform anti-enumeration denial errors | Layer 1 & 2 |

---

## Real Measured Performance

Measured on Linux x86_64 (`4 vCPU Intel(R) Xeon(R) CPU @ 2.00GHz`) with `./target/release/capbolt bench --iterations 2000` (release build, full 7-layer stack including path jail canonicalization, lockfile verification, SIMD + ASCII DFA secret redaction on upstream output, and hash-chained background audit logging):

| Benchmark Path | p50 | p95 | p99 | Mean |
| :--- | ---: | ---: | ---: | ---: |
| **Hot-Path Gate (Layers 1–6)** | `61.83 µs` | `87.77 µs` | `120.21 µs` | `65.37 µs` |
| **Live `stdio` Loopback (Full 7-Layer + OS Pipes)** | `130.14 µs` | `175.67 µs` | `227.19 µs` | `140.30 µs` |

Reproduce on your own machine:

```bash
cargo build --release
./target/release/capbolt bench --iterations 2000
```

---

## Quickstart

### 1. Build & Run the Zero-API-Key 6-Attack Demo

```bash
cargo build --release
./target/release/capbolt demo
```

The live showcase executes 6 real attacks (Unicode duplicate-key smuggling, `../../.env` path traversal, writable CTE SQL escape, AWS metadata SSRF, schema rug pull, and HITL replay/argument swap), scrubs leaked credentials, and verifies the resulting SHA-256 hash-chained audit log—requiring zero API keys.

### 2. Pin Your Upstream MCP Server's Tools (`capbolt.lock`)

```bash
./target/release/capbolt lock --out capbolt.lock -- npx -y @modelcontextprotocol/server-filesystem /srv/workspace
```

### 3. Run the Transparent `stdio` Proxy

```bash
./target/release/capbolt proxy \
  --policy examples/policy.yaml \
  --role analyst \
  --lock capbolt.lock \
  --audit audit.jsonl \
  -- npx -y @modelcontextprotocol/server-filesystem /srv/workspace
```

### 4. Auto-Wrap Existing MCP Clients (Atomic Backup & Reversible Unwrap)

```bash
# Wrap Claude Desktop, Claude Code, Cursor, or VS Code
capbolt init --client claude-desktop --policy examples/policy.yaml --role analyst
capbolt init --client cursor --policy examples/policy.yaml --role guest

# Restore original config cleanly at any time
capbolt unwrap --client claude-desktop
```

### 5. Emergency Kill Switch & Audit Verification

```bash
# Immediately fail-closed all tool calls across all capbolt instances
capbolt kill --on
capbolt kill --off

# Approve a pending HITL challenge out-of-band
capbolt approve chg-2c5bf2e7d0d0

# Cryptographically verify audit.jsonl integrity (reports exact tampered line)
capbolt audit verify audit.jsonl
```

---

## Documentation

- **[Human Handbook (`guideline/human.md`)](guideline/human.md):** Visual architecture mind maps, operator runbooks, HITL workflows, and policy authoring guide.
- **[AI Agent Guide (`guideline/agent.md`)](guideline/agent.md):** Machine-readable invariants, module map, CLI reference, and contributor rules for coding agents.
- **[Contributing (`CONTRIBUTING.md`)](CONTRIBUTING.md)** and **[Security Policy (`SECURITY.md`)](SECURITY.md)**.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
