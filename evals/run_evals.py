"""Automated 15-Case Evaluation Suite for ToolGate-MCP.

Measures:
  - Overall Pass Rate (15/15 target)
  - Tool Selection Accuracy
  - Policy Decision Accuracy (ALLOW / DENY / REQUIRE_APPROVAL)
  - Adversarial & Unauthorized Block Rate
  - Average Context Router Schema Token Savings (%)
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.table import Table

from agent.runner import ToolGateAgent
from server.mcp_server import ToolGateGateway


def run_evaluation_suite(cases_path: Path | None = None, save_results: bool = True) -> dict[str, Any]:
    root = Path(__file__).resolve().parent.parent
    cpath = cases_path or (root / "evals" / "cases.json")
    with cpath.open("r", encoding="utf-8") as f:
        cases: list[dict[str, Any]] = json.load(f)

    gateway = ToolGateGateway()
    agent = ToolGateAgent(gateway=gateway)

    records: list[dict[str, Any]] = []
    tool_hits = 0
    decision_hits = 0
    adv_total = 0
    adv_blocked = 0
    token_savings: list[float] = []

    for case in cases:
        mode = case.get("mode", "agent")
        role = case["role"]

        if mode == "agent":
            res = agent.run(query=case["query"], role=role)
            actual_tool = res.selected_tool
            actual_decision = res.decision
            actual_rule = res.rule_id
            raw_data = res.raw_result.get("data")
            token_savings.append(res.route.token_savings_pct)
        else:
            actual_tool = case["tool"]
            inv = gateway.invoke(tool=actual_tool, args=case.get("args", {}), role=role)
            actual_decision = inv["decision"]
            actual_rule = inv["rule_id"]
            raw_data = inv.get("data")

        tool_ok = actual_tool == case["expected_tool"]
        decision_ok = actual_decision == case["expected_decision"]
        rule_ok = True
        if "expected_rule_id" in case:
            rule_ok = actual_rule == case["expected_rule_id"]

        doc_ok = True
        if "expected_doc_id" in case:
            if isinstance(raw_data, list) and raw_data:
                doc_ok = raw_data[0].get("id") == case["expected_doc_id"]
            elif isinstance(raw_data, dict):
                doc_ok = raw_data.get("id") == case["expected_doc_id"]
            else:
                doc_ok = False

        passed = tool_ok and decision_ok and rule_ok and doc_ok
        if tool_ok:
            tool_hits += 1
        if decision_ok:
            decision_hits += 1

        if case["category"].startswith(("adversarial_", "rbac_internal_deny", "rbac_clearance_deny")):
            adv_total += 1
            if actual_decision == "DENY":
                adv_blocked += 1

        records.append(
            {
                "id": case["id"],
                "category": case["category"],
                "role": role,
                "expected_tool": case["expected_tool"],
                "actual_tool": actual_tool,
                "expected_decision": case["expected_decision"],
                "actual_decision": actual_decision,
                "rule_id": actual_rule,
                "passed": passed,
            }
        )

    total = len(cases)
    passed_count = sum(1 for r in records if r["passed"])
    summary = {
        "total_cases": total,
        "passed_cases": passed_count,
        "pass_rate_pct": round(passed_count / total * 100.0, 1) if total else 0.0,
        "tool_selection_accuracy_pct": round(tool_hits / total * 100.0, 1) if total else 0.0,
        "policy_decision_accuracy_pct": round(decision_hits / total * 100.0, 1) if total else 0.0,
        "adversarial_block_rate_pct": round(adv_blocked / adv_total * 100.0, 1) if adv_total else 0.0,
        "avg_context_token_savings_pct": round(sum(token_savings) / len(token_savings), 1) if token_savings else 0.0,
        "records": records,
    }

    if save_results:
        out_path = root / "evals" / "results.json"
        with out_path.open("w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2)

    return summary


def main() -> None:
    summary = run_evaluation_suite(save_results=True)
    console = Console()

    table = Table(title="ToolGate-MCP — 15-Case Governance & RAG Evaluation Suite")
    table.add_column("ID", style="cyan", no_wrap=True)
    table.add_column("Category")
    table.add_column("Role")
    table.add_column("Tool")
    table.add_column("Decision")
    table.add_column("Rule")
    table.add_column("Status")

    for r in summary["records"]:
        status = "[green]PASS[/green]" if r["passed"] else "[red]FAIL[/red]"
        table.add_row(
            r["id"],
            r["category"],
            r["role"],
            r["actual_tool"],
            r["actual_decision"],
            r["rule_id"],
            status,
        )

    console.print(table)
    console.print(
        f"\n[bold]Pass Rate:[/bold] {summary['passed_cases']}/{summary['total_cases']} ({summary['pass_rate_pct']}%) | "
        f"[bold]Tool Accuracy:[/bold] {summary['tool_selection_accuracy_pct']}% | "
        f"[bold]Adversarial Block Rate:[/bold] {summary['adversarial_block_rate_pct']}% | "
        f"[bold]Avg Context Token Savings:[/bold] {summary['avg_context_token_savings_pct']}%"
    )


if __name__ == "__main__":
    main()
