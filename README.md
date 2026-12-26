# capbolt

[![CI](https://github.com/mahimurrahman/capbolt/actions/workflows/ci.yml/badge.svg)](https://github.com/mahimurrahman/capbolt/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Rust 1.89+](https://img.shields.io/badge/rust-1.89%2B-orange.svg)](https://www.rust-lang.org)
[![Status: Experimental v0.3.0](https://img.shields.io/badge/status-experimental%20(v0.3.0)-8A5A00.svg)](#owasp-mcp-top-10--known-limits)
[![Website](https://img.shields.io/badge/website-capbolt--web.vercel.app-1846b8.svg)](https://capbolt-web.vercel.app)

> **A changed MCP tool never runs.**  
> Deterministic `stdio` security proxy for MCP in pure safe Rust (`#![forbid(unsafe_code)]`, default-deny YAML, zero LLM calls).

**[capbolt-web.vercel.app](https://capbolt-web.vercel.app)** — Live interactive replay, client setup switcher, and `policy.yaml` builder.

```mermaid
flowchart LR
    Client["MCP Client<br/>Claude · Cursor · VS Code"] <-->|"JSON-RPC<br/>stdio"| L1
    subgraph CapBolt["CapBolt L1–L7 (safe Rust)"]
        L1["L1 Admission<br/>256 KiB · Depth ≤ 32<br/>Dup-key & NUL scan"] --> L2["L2 Access & Pin<br/>YAML RBAC · Lockfile<br/>list_changed · Kill switch"]
        L2 --> L3["L3 Input Guards<br/>Path jail · SQL allowlist<br/>SSRF · Exact argv"]
        L3 --> L4["L4 Two-Process HITL<br/>SHA-256 single-use<br/>ANSI/bidi-clean stderr"]
        L4 --> L56["L5–L6 Out & Audit<br/>Secret & bidi scrub<br/>SHA-256 audit.jsonl"]
    end
    L56 <-->|"L7 filtered<br/>id-matched"| Upstream["Upstream<br/>MCP Server"]
```

## Quickstart

**1. Build & run demo**

```bash
cargo build --release
./target/release/capbolt demo
```

**2. Pin upstream tools** (skips early notifications; matches `tools/list` by `id`)

```bash
./target/release/capbolt lock --out capbolt.lock -- npx -y @modelcontextprotocol/server-filesystem /srv/workspace
```

**3. Proxy on `stdio`** (keep `CAPBOLT_APPROVAL_DIR` outside agent-writable paths)

```bash
CAPBOLT_APPROVAL_DIR=/secure/approvals \
./target/release/capbolt proxy \
  --policy examples/policy.yaml \
  --role analyst \
  --lock capbolt.lock \
  --audit audit.jsonl \
  -- npx -y @modelcontextprotocol/server-filesystem /srv/workspace
```

**Approve · wrap client · kill switch · verify**

```bash
CAPBOLT_APPROVAL_DIR=/secure/approvals capbolt approve chg-xxxxxxxxxxxx
capbolt init --client claude-desktop --policy examples/policy.yaml --role analyst   # or claude-code, cursor, vscode
capbolt unwrap --client claude-desktop
capbolt kill --on && capbolt audit verify audit.jsonl && capbolt kill --off
```

## OWASP MCP Top 10 & Known Limits

| Risk | Partial Mitigation | Layer | Key Limit |
| :--- | :--- | :---: | :--- |
| **MCP01** Secret Exposure | Aho-Corasick + DFA secret redaction; ANSI/bidi stripping | L5 | Pattern-based only; not DLP-complete |
| **MCP02** Scope Creep | Default-deny YAML RBAC (`--role` / `CAPBOLT_ROLE`) | L2 | Proxied tools only |
| **MCP03** Rug Pulls | RFC 8785 SHA-256 `capbolt.lock` + filtered `tools/list` + `list_changed` reset | L2, L7 | Trusts initial `capbolt lock` |
| **MCP05** Injection / Traversal | Path jail, SQL allowlist, SSRF guard, exact `allowed_argv` | L3 | Needs **read-only DB user**; no DNS-rebind stop; no free-form commands |
| **MCP06** Prompt Injection | Two-process SHA-256 single-use HITL; ANSI/bidi-clean `stderr` | L4 | `CAPBOLT_APPROVAL_DIR` must not be agent-writable |
| **MCP08** Missing Audit | Bounded `mpsc` SHA-256 hash-chained `audit.jsonl` + `audit verify` | L6 | Host root can rewrite file |
| **MCP10** Context Bloat | Prunes denied tools from `tools/list`; uniform deny errors | L1, L2 | `tools/list` & `tools/call` only |

> **Experimental (pre-1.0, `v0.3.0`)** · `stdio` only (no HTTP/SSE) · Not your sole boundary. `v0.1.0` bypasses fixed in `v0.2.0` (`tests/security_fixes.rs`); `v0.3.0` adds ANSI/bidi stripping, bounded reads, dup-`id` & strict YAML guards, and MCP 2025 lockfile fields.

## Verify Locally

```bash
cargo fmt --all -- --check && cargo clippy --all-targets -- -D warnings
python3 scripts/check-docs-symbols.py && cargo test --all-targets
./target/release/capbolt bench --iterations 500
```

## Links

- **Website:** [capbolt-web.vercel.app](https://capbolt-web.vercel.app) · **Releases:** [v0.3.0](https://github.com/mahimurrahman/capbolt/releases/tag/v0.3.0)
- **Docs:** [Human Handbook](guideline/human.md) · [Agent Spec](guideline/agent.md) · [Security Policy](SECURITY.md) · [Contributing](CONTRIBUTING.md)
- **Data:** [`site/facts.json`](site/facts.json) · **Archive:** [Legacy Python `ToolGate-MCP`](https://github.com/mahimurrahman/capbolt/tree/archive/legacy-toolgate-python) · **License:** [Apache-2.0](LICENSE)
