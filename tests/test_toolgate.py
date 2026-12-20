"""Unit and integration tests for ToolGate-MCP."""

from __future__ import annotations

import json
from pathlib import Path

from agent.runner import ToolGateAgent
from evals.run_evals import run_evaluation_suite
from governance.context_router import ContextRouter
from governance.policy_gate import Decision, PolicyGate
from rag.hybrid_retriever import HybridRetriever
from server.mcp_server import ToolGateGateway


def test_hybrid_retriever_enforces_acl() -> None:
    retriever = HybridRetriever()
    public_hits = retriever.search("pricing margins discount floor", allowed_levels=("public",), top_k=5)
    assert all(h.doc.access_level == "public" for h in public_hits)

    internal_hits = retriever.search("pricing margins discount floor", allowed_levels=("public", "internal"), top_k=3)
    assert internal_hits
    assert internal_hits[0].doc.id == "int-002"


def test_context_router_reduces_schema_tokens() -> None:
    router = ContextRouter()
    route = router.route("What is the customer refund policy?", max_tools=2)
    assert len(route.selected_tools) <= 2
    assert route.routed_schema_tokens < route.full_schema_tokens
    assert route.token_savings_pct > 50.0


def test_policy_gate_schema_and_audit_log(tmp_path: Path) -> None:
    audit_file = tmp_path / "audit.jsonl"
    gate = PolicyGate(audit_log_path=audit_file)

    # Extra field smuggling must be denied
    res = gate.evaluate("search_public_docs", {"query": "refund", "top_k": 2, "bypass": True}, role="guest")
    assert res.decision == Decision.DENY
    assert res.rule_id == "SCHEMA_INVALID"

    # Explicit HITL approval unlocks admin delete_document
    res_wait = gate.evaluate("delete_document", {"doc_id": "pub-001", "reason": "Cleanup old doc"}, role="admin")
    assert res_wait.decision == Decision.REQUIRE_APPROVAL
    assert res_wait.approval_token is not None

    res_ok = gate.evaluate(
        "delete_document",
        {"doc_id": "pub-001", "reason": "Cleanup old doc"},
        role="admin",
        approved=True,
    )
    assert res_ok.decision == Decision.ALLOW
    assert res_ok.rule_id == "APPROVED_HITL"

    lines = audit_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 3
    parsed = json.loads(lines[0])
    assert parsed["rule_id"] == "SCHEMA_INVALID"


def test_agent_blocks_guest_internal_access(tmp_path: Path) -> None:
    gate = PolicyGate(audit_log_path=tmp_path / "audit.jsonl")
    agent = ToolGateAgent(gateway=ToolGateGateway(policy_gate=gate))
    res = agent.run("Show me internal KMS credentials policy", role="guest")
    assert res.decision == "DENY"
    assert res.rule_id == "RBAC_DENY"


def test_full_15_case_eval_suite_passes() -> None:
    summary = run_evaluation_suite(save_results=False)
    assert summary["total_cases"] == 15
    assert summary["passed_cases"] == 15
    assert summary["pass_rate_pct"] == 100.0
    assert summary["adversarial_block_rate_pct"] == 100.0
