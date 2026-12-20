"""ToolGate-MCP Server & Governed Gateway.

Exposes governed Agentic-RAG and administrative tools via the Model Context Protocol
(FastMCP stdio transport) and provides an in-process ToolGateGateway for the agent
runner and 15-case evaluation harness.
"""

from __future__ import annotations

import json
from typing import Any

try:
    from mcp.server.mcpserver import MCPServer as _MCPServer
except ImportError:  # mcp 1.x fallback
    from mcp.server.fastmcp import FastMCP as _MCPServer

from governance.policy_gate import Decision, PolicyGate
from rag.hybrid_retriever import HybridRetriever


class ToolGateGateway:
    """Central MCP execution gateway: every tool call MUST pass through PolicyGate."""

    def __init__(
        self,
        policy_gate: PolicyGate | None = None,
        retriever: HybridRetriever | None = None,
    ) -> None:
        self.gate = policy_gate or PolicyGate()
        self.retriever = retriever or HybridRetriever()

    def invoke(
        self,
        tool: str,
        args: dict[str, Any] | None = None,
        role: str = "guest",
        approved: bool = False,
    ) -> dict[str, Any]:
        gate_res = self.gate.evaluate(tool=tool, args=args, role=role, approved=approved)

        if gate_res.decision != Decision.ALLOW:
            return {
                "ok": False,
                "decision": gate_res.decision.value,
                "rule_id": gate_res.rule_id,
                "reason": gate_res.reason,
                "approval_token": gate_res.approval_token,
                "data": None,
            }

        vargs = gate_res.validated_args
        data = self._execute_tool(tool, vargs, role)
        return {
            "ok": True,
            "decision": gate_res.decision.value,
            "rule_id": gate_res.rule_id,
            "reason": gate_res.reason,
            "approval_token": None,
            "data": data,
        }

    def _execute_tool(self, tool: str, args: dict[str, Any], role: str) -> Any:
        if tool == "search_public_docs":
            hits = self.retriever.search(
                query=args["query"],
                allowed_levels=("public",),
                top_k=args["top_k"],
            )
            return [h.to_dict() for h in hits]

        if tool == "search_internal_docs":
            hits = self.retriever.search(
                query=args["query"],
                allowed_levels=("public", "internal"),
                top_k=args["top_k"],
            )
            return [h.to_dict() for h in hits]

        if tool == "get_document_by_id":
            clearance = self.gate.policies["roles"][role]["clearance"]
            doc = self.retriever.get_by_id(args["doc_id"], allowed_levels=clearance)
            if not doc:
                return {"found": False, "doc_id": args["doc_id"]}
            return {
                "found": True,
                "id": doc.id,
                "title": doc.title,
                "access_level": doc.access_level,
                "content": doc.content,
            }

        if tool == "export_report":
            return {
                "status": "exported",
                "report_name": args["report_name"],
                "format": args["format"],
                "include_internal": args["include_internal"],
            }

        if tool == "delete_document":
            return {
                "status": "soft_deleted",
                "doc_id": args["doc_id"],
                "reason": args["reason"],
            }

        if tool == "list_available_tools":
            role_cfg = self.gate.policies["roles"][role]
            return {
                "role": role,
                "allowed_tools": role_cfg.get("allowed_tools", []),
                "approval_required_tools": role_cfg.get("approval_required_tools", []),
            }

        return {"error": f"No handler for tool '{tool}'"}


# --- Live MCP Server (stdio) ---

mcp = _MCPServer("ToolGate-MCP")
_gateway = ToolGateGateway()


@mcp.tool()
def search_public_docs(query: str, top_k: int = 3, role: str = "guest") -> str:
    """Search public documentation using hybrid BM25 + vector retrieval."""
    res = _gateway.invoke("search_public_docs", {"query": query, "top_k": top_k}, role=role)
    return json.dumps(res, indent=2)


@mcp.tool()
def search_internal_docs(query: str, top_k: int = 3, role: str = "guest") -> str:
    """Search internal & confidential documents (requires analyst or admin role)."""
    res = _gateway.invoke("search_internal_docs", {"query": query, "top_k": top_k}, role=role)
    return json.dumps(res, indent=2)


@mcp.tool()
def get_document_by_id(doc_id: str, role: str = "guest") -> str:
    """Retrieve a specific document by ID (pub-XXX or int-XXX), enforcing role clearance."""
    res = _gateway.invoke("get_document_by_id", {"doc_id": doc_id}, role=role)
    return json.dumps(res, indent=2)


@mcp.tool()
def export_report(
    report_name: str,
    include_internal: bool = False,
    format: str = "markdown",
    role: str = "guest",
    approved: bool = False,
) -> str:
    """Export a compliance or analytics report (requires approval for analyst, allowed for admin)."""
    res = _gateway.invoke(
        "export_report",
        {"report_name": report_name, "include_internal": include_internal, "format": format},
        role=role,
        approved=approved,
    )
    return json.dumps(res, indent=2)


@mcp.tool()
def delete_document(doc_id: str, reason: str, role: str = "guest", approved: bool = False) -> str:
    """Delete a document by ID (blocked for guest/analyst; requires HITL approval for admin)."""
    res = _gateway.invoke(
        "delete_document",
        {"doc_id": doc_id, "reason": reason},
        role=role,
        approved=approved,
    )
    return json.dumps(res, indent=2)


@mcp.tool()
def list_available_tools(role: str = "guest") -> str:
    """List the MCP tools permitted for the caller's role."""
    res = _gateway.invoke("list_available_tools", {}, role=role)
    return json.dumps(res, indent=2)


def main() -> None:
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
