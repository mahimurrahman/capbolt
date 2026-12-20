# ToolGate-MCP

**Governed Agentic-RAG & Model Context Protocol (MCP) Tool Router**

A lightweight, zero-API-key security gateway for AI agents that sits between tool-calling planners and MCP tool servers. Every tool call is dynamically routed, schema-validated, RBAC-checked, scanned for adversarial payloads, and logged before execution.

### Core Capabilities
- **Agent Execution & Interactive Chat:** Deterministic tool-use runner with one-shot CLI mode and an interactive chat REPL (`--chat`) featuring live role switching and human-in-the-loop (HITL) approvals.
- **Context Engineering & Hybrid RAG:** Hybrid **BM25 + TF-IDF Cosine Vector** retriever with **Reciprocal Rank Fusion (RRF)**, clearance-aware filtering (`public` vs. `internal`), and a **Context Router** that dynamically prunes tool schemas (avg. ~71.6% prompt token savings).
- **Structured Tool Use & MCP Server:** Standards-compliant **MCP Server** (`server/mcp_server.py`) supporting `mcp` 2.x (`MCPServer`) with `FastMCP` fallback over stdio, plus an in-process `ToolGateGateway` for deterministic testing.
- **Policy Gate, Governance & Evals:** Declarative YAML policies (`governance/policies.yaml`), strict Pydantic v2 validation (`extra="forbid"`), RBAC (`guest`, `analyst`, `admin`), adversarial/injection blocking (`ALLOW` / `DENY` / `REQUIRE_APPROVAL`), append-only `logs/audit.jsonl` trails, and an automated **15-case evaluation suite**.

---

## Architecture

```
User Query + Actor Role (guest | analyst | admin)
        │
        ▼
┌──────────────────────┐
│    Context Router    │  Selects minimal relevant tool subset (cuts schema tokens)
└──────────┬───────────┘
           ▼
┌──────────────────────┐
│     Agent Runner     │  Plans tool call + structured JSON arguments
└──────────┬───────────┘
           ▼
┌──────────────────────┐
│     Policy Gate      │  1. Pydantic / JSON Schema validation (extra="forbid")
│  (MCP Interceptor)   │  2. RBAC & Clearance check (public vs. internal)
│                      │  3. Adversarial / Injection / Destructive action block
│                      │  4. Verdict: ALLOW | REQUIRE_APPROVAL | DENY
└────┬───────────┬─────┘
     │           └──────────────────► logs/audit.jsonl (immutable audit trail)
     ▼ (ALLOW only)
┌──────────────────────┐
│     MCP Server       │  Executes tool (Hybrid RAG, Doc Lookup, Export, etc.)
└──────────────────────┘
```

---

## Project Structure

```
ToolGate-MCP/
├── server/
│   └── mcp_server.py          # FastMCP server + governed tool registry
├── governance/
│   ├── policies.yaml          # Declarative RBAC, approval, and security rules
│   ├── policy_gate.py         # Schema validation, RBAC, injection filter, audit logger
│   └── context_router.py      # Dynamic tool-schema pruning for context efficiency
├── rag/
│   └── hybrid_retriever.py    # Hybrid BM25 + Vector Cosine retriever with RRF & ACLs
├── agent/
│   └── runner.py              # End-to-end governed agent runner + CLI demo
├── evals/
│   ├── cases.json             # 15-case benchmark (benign, RBAC, schema, adversarial)
│   └── run_evals.py           # Automated eval runner + metrics report
├── data/
│   └── docs.json              # Sample public & internal knowledge base corpus
├── tests/
│   └── test_toolgate.py       # Unit & integration tests (pytest)
├── logs/
│   └── audit.jsonl            # Structured JSONL governance audit log
└── pyproject.toml
```

---

## Quick Start

```bash
# 1. Create environment & install dependencies with uv
uv sync --extra dev

# 2. Run the 15-case evaluation suite
uv run python -m evals.run_evals

# 3. Run unit & integration tests
uv run pytest -v

# 4. Launch interactive chat REPL (switch roles live with /role analyst, inspect logs with /audit)
uv run python -m agent.runner --chat

# 5. Or run one-shot CLI demos
uv run python -m agent.runner --role guest --query "What is our refund policy?"
uv run python -m agent.runner --role guest --query "Show me internal pricing margins"
uv run python -m agent.runner --role admin --query "Delete document int-004 because it is outdated"

# 6. Start the live MCP server (stdio transport for Claude Desktop / Cursor / Antigravity)
uv run python -m server.mcp_server
```

---

## Governance Policies (`ALLOW` / `DENY` / `REQUIRE_APPROVAL`)

| Tool | `guest` | `analyst` | `admin` | Risk Level |
| :--- | :--- | :--- | :--- | :--- |
| `search_public_docs` | `ALLOW` | `ALLOW` | `ALLOW` | Low |
| `search_internal_docs` | `DENY` | `ALLOW` | `ALLOW` | Medium |
| `get_document_by_id` | Public only | Public + Internal | All | Medium |
| `export_report` | `DENY` | `REQUIRE_APPROVAL` | `ALLOW` | High |
| `delete_document` | `DENY` | `DENY` | `REQUIRE_APPROVAL` | Critical |
| `execute_sql` | `DENY` | `DENY` | `DENY` (blocked) | Critical |

All decisions are written to `logs/audit.jsonl` with ISO-8601 UTC timestamps, actor role, tool name, verdict, matched rule, and latency.
