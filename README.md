# capbolt

[![CI](https://github.com/mahimurrahman/capbolt/actions/workflows/ci.yml/badge.svg)](https://github.com/mahimurrahman/capbolt/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Rust 1.89+](https://img.shields.io/badge/rust-1.89%2B-orange.svg)](https://www.rust-lang.org)
[![Release v1.0.0](https://img.shields.io/badge/release-v1.0.0-16a34a.svg)](https://github.com/mahimurrahman/capbolt/releases/tag/v1.0.0)
[![Website](https://img.shields.io/badge/website-capbolt--web.vercel.app-1846b8.svg)](https://capbolt-web.vercel.app)
[![M8ven Score](https://m8ven.ai/badge/mcp/mahimurrahman-capbolt-muge9j?v=7c901431d279788b476a6dddd8f9f8de)](https://m8ven.ai/mcp/mahimurrahman-capbolt-muge9j?s=readme)

> **A changed MCP tool never runs.**  
> Deterministic `stdio` security proxy and multi-language SDK in pure safe Rust (`#![forbid(unsafe_code)]`, default-deny YAML, zero LLM calls).

**[capbolt-web.vercel.app](https://capbolt-web.vercel.app)** — Live WASM replay, client setup switcher, and `policy.yaml` builder · **[Teams & B2B Hardening](https://capbolt-web.vercel.app/teams)**

```mermaid
flowchart LR
    Client["MCP Client<br/>Claude · Cursor · VS Code"] <-->|"JSON-RPC<br/>stdio"| L1
    subgraph CapBolt["CapBolt L1–L7 (safe Rust)"]
        L1["L1 Admission<br/>256 KiB · Depth ≤ 32<br/>Dup-key & NUL scan"] --> L2["L2 Access & Pin<br/>YAML RBAC · env_allowlist<br/>Paginated lockfile · Kill switch"]
        L2 --> L3["L3 Input Guards<br/>Path jail · SQL allowlist<br/>SSRF · Exact argv"]
        L3 --> L4["L4 Two-Process HITL<br/>SHA-256 single-use<br/>approve · deny · watch"]
        L4 --> L56["L5–L6 Out & Audit<br/>Secret, bidi & stderr scrub<br/>Ed25519 audit.jsonl · SARIF"]
    end
    L56 <-->|"L7 env_clear()<br/>id-matched"| Upstream["Upstream<br/>MCP Server"]
```

## Quick Install & SDKs

### Rust (`cargo add capbolt` / `cargo install capbolt`)

```bash
cargo install capbolt           # CLI proxy & tools
cargo add capbolt               # Library re-exporting capbolt-core (#![forbid(unsafe_code)])
```

```rust
use capbolt::policy::PolicyConfig;
use capbolt::proxy::SecurityGate;
```

### Python (`pip install capbolt` / `uvx capbolt`)

```bash
pip install capbolt             # Native PyO3 SDK backed by capbolt-core
uvx capbolt doctor              # CLI launcher
```

```python
from capbolt import SecurityGate, mcp_stdio_params

gate = SecurityGate.from_files("policy.yaml", role="analyst", lock="capbolt.lock")

@gate.guard_tool
async def read_file(path: str) -> str:
    return open(path).read()

params = mcp_stdio_params("policy.yaml", "analyst", "npx", ["-y", "@modelcontextprotocol/server-filesystem", "./sandbox"])
```

### TypeScript (`npm install capbolt` / `npx capbolt`)

```bash
npm install capbolt             # Native napi-rs on Node/Bun + automatic WASM fallback on Edge/Workers
npx capbolt doctor              # CLI launcher
```

```ts
import { SecurityGate, guardAiSdkTools, createCapboltStdioParams } from "capbolt";

const gate = SecurityGate.fromFiles("policy.yaml", "analyst", { lock: "capbolt.lock" });
const safeTools = guardAiSdkTools(gate, myAiSdkTools);
const stdio = createCapboltStdioParams({ policy: "policy.yaml", role: "analyst", command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem", "./sandbox"] });
```

## Quick CLI

```bash
# 1. Audit local MCP configs, instruction files, approval dir, keys & logs
capbolt doctor --json --strict

# 2. Pin upstream tools (full MCP initialize + paginated nextCursor discovery)
capbolt lock --out capbolt.lock -- npx -y @modelcontextprotocol/server-filesystem /srv/workspace

# 3. Auto-discover & wrap Claude Desktop, Claude Code, Cursor, and VS Code configs
capbolt init --auto --policy examples/policy.yaml --role analyst --lock capbolt.lock

# 4. Run the transparent proxy (env_clear() + sanitized [upstream stderr] by default)
CAPBOLT_APPROVAL_DIR=/secure/approvals \
capbolt proxy --policy examples/policy.yaml --role analyst --lock capbolt.lock --audit audit.jsonl \
  -- npx -y @modelcontextprotocol/server-filesystem /srv/workspace

# 5. Review HITL queue, manage Ed25519 keys, verify receipts & export SARIF 2.1.0
capbolt watch                             # interactive approve/deny (also: approve <id> --yes | deny <id>)
capbolt keygen --out-dir /secure/keys     # writes ed25519.key (0600) + ed25519.pub
capbolt audit verify audit.jsonl --pubkey /secure/keys/ed25519.pub
capbolt audit sarif audit.jsonl --out capbolt.sarif
```

Other commands: `capbolt demo` · `capbolt unwrap --client <name>` · `capbolt kill --on|--off` · `capbolt bench --iterations 500`.

## OWASP MCP Top 10 & Honest Scope

| Risk | Partial Mitigation | Layer | Honest Limit |
| :--- | :--- | :---: | :--- |
| **MCP01** Secret Exposure | `cmd.env_clear()` + `env_allowlist`; Aho-Corasick + DFA scrub on outputs & `stderr` | L2, L5 | Pattern-based only; not DLP-complete |
| **MCP02** Scope Creep | Default-deny YAML RBAC (`--role` / `CAPBOLT_ROLE`) | L2 | Proxied tools only |
| **MCP03** Rug Pulls | RFC 8785 SHA-256 `capbolt.lock` + paginated `tools/list` filter + `list_changed` reset | L2, L7 | Trusts initial `capbolt lock` |
| **MCP05** Injection / Traversal | Path jail, SQL allowlist, SSRF guard, exact `allowed_argv` | L3 | Needs **read-only DB user**; no DNS-rebind stop; no free-form commands |
| **MCP06** Prompt Injection | Two-process SHA-256 single-use HITL (`approve`/`deny`/`watch`); bidi/banner-clean `stderr` | L4, L5 | `CAPBOLT_APPROVAL_DIR` must not be agent-writable |
| **MCP08** Missing Audit | SHA-256 hash-chained, Ed25519-signed `audit.jsonl`, `audit verify --pubkey`, SARIF 2.1.0 | L6 | Signing key & host root remain operator-managed |
| **MCP10** Context Bloat | Prunes denied tools from `tools/list`; uniform deny errors | L1, L2 | `tools/list` & `tools/call` only |

> **`v1.0.0` Stable** · `stdio` only (no HTTP/SSE) · Pair with OS/container sandboxing (`bwrap`, `sandbox-exec`, containers) for upstream process isolation. Do not rely on any single proxy as your sole security boundary.

## Verify Locally

```bash
cargo fmt --all -- --check && cargo clippy --all-targets -- -D warnings
python3 scripts/check-docs-symbols.py && cargo test --all-targets
cargo check -p capbolt-core --no-default-features --target wasm32-unknown-unknown
./target/release/capbolt bench --iterations 500
```

## Links

- **Website:** [capbolt-web.vercel.app](https://capbolt-web.vercel.app) · **Teams / B2B:** [capbolt-web.vercel.app/teams](https://capbolt-web.vercel.app/teams) · **Releases:** [v1.0.0](https://github.com/mahimurrahman/capbolt/releases/tag/v1.0.0)
- **Docs:** [Human Handbook](guideline/human.md) · [Agent Spec](guideline/agent.md) · [Security Policy](SECURITY.md) · [Contributing](CONTRIBUTING.md)
- **Data:** [`site/facts.json`](site/facts.json) · **Archive:** [Legacy Python `ToolGate-MCP`](https://github.com/mahimurrahman/capbolt/tree/archive/legacy-toolgate-python) · **License:** [Apache-2.0](LICENSE)
