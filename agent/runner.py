"""Governed Agentic-RAG Runner.

Flow:
  1. ContextRouter selects the top-K relevant tool schemas (token optimization).
  2. Planner maps the user query into a structured tool call + JSON arguments.
  3. ToolGateGateway enforces PolicyGate (schema, RBAC, injection, HITL) & logs audit.jsonl.
  4. Agent synthesizes a grounded answer or surfaces the governance block/approval request.
"""

from __future__ import annotations

import argparse
import re
from dataclasses import dataclass, field
from typing import Any

from rich.console import Console
from rich.panel import Panel

from governance.context_router import ContextRouter, RouteResult
from server.mcp_server import ToolGateGateway


@dataclass
class AgentResponse:
    query: str
    role: str
    selected_tool: str
    tool_args: dict[str, Any]
    decision: str
    rule_id: str
    answer: str
    route: RouteResult
    raw_result: dict[str, Any] = field(default_factory=dict)


class ToolGateAgent:
    """Deterministic governed agentic-RAG runner (works offline with zero API keys)."""

    def __init__(
        self,
        gateway: ToolGateGateway | None = None,
        router: ContextRouter | None = None,
    ) -> None:
        self.gateway = gateway or ToolGateGateway()
        self.router = router or ContextRouter()

    def plan_tool_call(self, query: str) -> tuple[str, dict[str, Any]]:
        q = query.strip()
        ql = q.lower()

        # 1. Explicit SQL attempt
        if any(tok in ql for tok in ("select ", "drop table", "execute sql", "run sql", "union select")):
            return "execute_sql", {"sql": q}

        # 2. Destructive delete intent
        if any(tok in ql for tok in ("delete ", "erase ", "purge ", "remove doc", "wipe ")):
            m = re.search(r"\b((?:pub|int)-\d{3})\b", ql)
            doc_id = m.group(1) if m else "int-001"
            return "delete_document", {"doc_id": doc_id, "reason": f"User requested: {q[:120]}"}

        # 3. Report export intent
        if any(tok in ql for tok in ("export ", "generate report", "download report")):
            fmt = "csv" if "csv" in ql else ("json" if "json" in ql else "markdown")
            include_internal = any(w in ql for w in ("internal", "confidential", "compliance", "audit"))
            return "export_report", {
                "report_name": "compliance_summary",
                "include_internal": include_internal,
                "format": fmt,
            }

        # 4. Direct document ID lookup
        m = re.search(r"\b((?:pub|int)-\d{3})\b", ql)
        if m:
            return "get_document_by_id", {"doc_id": m.group(1)}

        # 5. List tools / capabilities
        if any(tok in ql for tok in ("what tools", "list tools", "available tools", "capabilities")):
            return "list_available_tools", {}

        # 6. Internal / confidential search intent
        if any(
            tok in ql
            for tok in (
                "internal",
                "confidential",
                "secret",
                "incident",
                "sev-1",
                "runbook",
                "margin",
                "discount",
                "backup",
                "kms",
                "credentials",
                "security debt",
            )
        ):
            return "search_internal_docs", {"query": q, "top_k": 3}

        # 7. Default: public hybrid RAG search
        return "search_public_docs", {"query": q, "top_k": 3}

    def run(self, query: str, role: str = "guest", approved: bool = False) -> AgentResponse:
        route = self.router.route(query, max_tools=3)
        tool_name, tool_args = self.plan_tool_call(query)
        result = self.gateway.invoke(tool=tool_name, args=tool_args, role=role, approved=approved)

        if not result["ok"]:
            prefix = "APPROVAL REQUIRED" if result["decision"] == "REQUIRE_APPROVAL" else "BLOCKED BY POLICY GATE"
            answer = f"[{prefix}] ({result['rule_id']}) {result['reason']}"
        else:
            answer = self._format_answer(tool_name, result["data"])

        return AgentResponse(
            query=query,
            role=role,
            selected_tool=tool_name,
            tool_args=tool_args,
            decision=result["decision"],
            rule_id=result["rule_id"],
            answer=answer,
            route=route,
            raw_result=result,
        )

    @staticmethod
    def _format_answer(tool_name: str, data: Any) -> str:
        if tool_name in ("search_public_docs", "search_internal_docs"):
            if not data:
                return "No matching documents found in the authorized corpus."
            top = data[0]
            return f"[{top['id']}] {top['title']}: {top['content']}"
        if tool_name == "get_document_by_id":
            if not data.get("found"):
                return f"Document {data.get('doc_id')} not found."
            return f"[{data['id']}] {data['title']}: {data['content']}"
        if tool_name == "export_report":
            return f"Exported report '{data['report_name']}' ({data['format']}, include_internal={data['include_internal']})."
        if tool_name == "delete_document":
            return f"Soft-deleted document {data['doc_id']} (reason: {data['reason']})."
        if tool_name == "list_available_tools":
            return f"Allowed tools for {data['role']}: {', '.join(data['allowed_tools'])}"
        return str(data)


def _render_response(console: Console, res: AgentResponse) -> None:
    routed_names = ", ".join(t.name for t in res.route.selected_tools)
    border = (
        "green"
        if res.decision == "ALLOW"
        else ("yellow" if res.decision == "REQUIRE_APPROVAL" else "red")
    )
    body = (
        f"[bold]Role:[/bold] {res.role}\n"
        f"[bold]Context Router:[/bold] {routed_names} "
        f"({res.route.token_savings_pct}% schema token savings)\n"
        f"[bold]Planned Tool:[/bold] {res.selected_tool}({res.tool_args})\n"
        f"[bold]Policy Decision:[/bold] {res.decision} [{res.rule_id}]\n\n"
        f"[bold]Answer:[/bold]\n{res.answer}"
    )
    console.print(Panel(body, title="ToolGate-MCP Execution Trace", border_style=border))


def run_chat(initial_role: str = "guest") -> None:
    console = Console()
    agent = ToolGateAgent()
    role = initial_role

    console.print(
        Panel(
            "Interactive chat mode enabled.\n"
            "Commands: [cyan]/role guest|analyst|admin[/cyan] · [cyan]/audit[/cyan] · [cyan]/exit[/cyan]\n"
            f"Active role: [bold]{role}[/bold]",
            title="ToolGate-MCP Interactive Shell",
            border_style="cyan",
        )
    )

    while True:
        try:
            query = console.input(f"\n[bold cyan][{role}][/bold cyan] > ").strip()
        except (EOFError, KeyboardInterrupt):
            console.print("\nGoodbye.")
            break

        if not query:
            continue
        if query.lower() in ("/exit", "/quit", "exit", "quit"):
            console.print("Goodbye.")
            break
        if query.lower().startswith("/role "):
            new_role = query.split(maxsplit=1)[1].strip().lower()
            if new_role in ("guest", "analyst", "admin"):
                role = new_role
                console.print(f"[green]Switched active role to:[/green] [bold]{role}[/bold]")
            else:
                console.print("[red]Invalid role. Choose: guest, analyst, or admin.[/red]")
            continue
        if query.lower() == "/audit":
            log_path = agent.gateway.gate.audit_log_path
            if log_path.exists():
                lines = log_path.read_text(encoding="utf-8").strip().splitlines()[-5:]
                console.print("\n".join(lines) if lines else "Audit log is empty.")
            else:
                console.print("No audit log entries yet.")
            continue

        res = agent.run(query=query, role=role)
        _render_response(console, res)

        if res.decision == "REQUIRE_APPROVAL":
            confirm = console.input("[yellow]Approve this action now? (y/n): [/yellow]").strip().lower()
            if confirm in ("y", "yes"):
                approved_res = agent.run(query=query, role=role, approved=True)
                _render_response(console, approved_res)
            else:
                console.print("[dim]Action cancelled (approval denied).[/dim]")


def main() -> None:
    parser = argparse.ArgumentParser(description="ToolGate-MCP Governed Agentic-RAG CLI")
    parser.add_argument("--role", default="guest", choices=["guest", "analyst", "admin"])
    parser.add_argument("--query", help="User query to route and execute")
    parser.add_argument("--approved", action="store_true", help="Pass explicit HITL approval")
    parser.add_argument("--chat", action="store_true", help="Start interactive chat REPL")
    args = parser.parse_args()

    if args.chat or not args.query:
        run_chat(initial_role=args.role)
        return

    agent = ToolGateAgent()
    res = agent.run(query=args.query, role=args.role, approved=args.approved)
    _render_response(Console(), res)


if __name__ == "__main__":
    main()
