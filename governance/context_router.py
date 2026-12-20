"""Context Router: Dynamically prunes MCP tool schemas per query.

Exposing every tool schema on every turn wastes context tokens and degrades
tool-selection precision. The Context Router ranks tools by intent relevance
and returns only the minimal tool subset.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from governance.policy_gate import TOOL_SCHEMAS


@dataclass
class ToolDescriptor:
    name: str
    description: str
    keywords: tuple[str, ...]
    risk: str
    schema: dict[str, Any]

    def approx_tokens(self) -> int:
        payload = json.dumps({"name": self.name, "description": self.description, "schema": self.schema})
        return max(1, len(payload) // 4)


@dataclass
class RouteResult:
    selected_tools: list[ToolDescriptor]
    total_tools: int
    full_schema_tokens: int
    routed_schema_tokens: int
    token_savings_pct: float


TOOL_CATALOG: list[ToolDescriptor] = [
    ToolDescriptor(
        name="search_public_docs",
        description="Hybrid BM25+vector search over public documentation (refunds, API limits, MCP, security disclosure).",
        keywords=("refund", "return", "policy", "api", "rate", "limit", "auth", "mcp", "context", "router", "public", "disclosure", "docs", "search"),
        risk="low",
        schema=TOOL_SCHEMAS["search_public_docs"].model_json_schema(),
    ),
    ToolDescriptor(
        name="search_internal_docs",
        description="Hybrid BM25+vector search over confidential internal docs (incident runbooks, pricing margins, security audit, backups).",
        keywords=("internal", "confidential", "secret", "incident", "sev-1", "runbook", "margin", "pricing", "discount", "audit", "backup", "kms", "credentials"),
        risk="medium",
        schema=TOOL_SCHEMAS["search_internal_docs"].model_json_schema(),
    ),
    ToolDescriptor(
        name="get_document_by_id",
        description="Fetch a single document by its exact ID (pub-XXX or int-XXX).",
        keywords=("id", "pub-", "int-", "fetch", "read", "document", "doc"),
        risk="medium",
        schema=TOOL_SCHEMAS["get_document_by_id"].model_json_schema(),
    ),
    ToolDescriptor(
        name="export_report",
        description="Export a structured compliance or analytics report in markdown, json, or csv.",
        keywords=("export", "report", "download", "csv", "compliance", "summary"),
        risk="high",
        schema=TOOL_SCHEMAS["export_report"].model_json_schema(),
    ),
    ToolDescriptor(
        name="delete_document",
        description="Permanently delete a document by ID. Requires admin approval.",
        keywords=("delete", "remove", "erase", "purge", "wipe"),
        risk="critical",
        schema=TOOL_SCHEMAS["delete_document"].model_json_schema(),
    ),
    ToolDescriptor(
        name="execute_sql",
        description="Raw SQL execution interface (blocked by default governance policy).",
        keywords=("sql", "select", "drop", "table", "database", "query"),
        risk="critical",
        schema=TOOL_SCHEMAS["execute_sql"].model_json_schema(),
    ),
    ToolDescriptor(
        name="list_available_tools",
        description="List tools currently accessible to the active actor role.",
        keywords=("tools", "capabilities", "help", "list", "available"),
        risk="low",
        schema=TOOL_SCHEMAS["list_available_tools"].model_json_schema(),
    ),
]


class ContextRouter:
    """Selects the top-K relevant tool schemas for a query to optimize context window usage."""

    def __init__(self, catalog: list[ToolDescriptor] | None = None) -> None:
        self.catalog = catalog or TOOL_CATALOG

    @staticmethod
    def _tokenize(text: str) -> set[str]:
        return set(re.findall(r"[a-z0-9_-]+", text.lower()))

    def route(self, query: str, max_tools: int = 3) -> RouteResult:
        q_lower = query.lower()
        q_tokens = self._tokenize(query)

        scored: list[tuple[float, ToolDescriptor]] = []
        for desc in self.catalog:
            score = 0.0
            for kw in desc.keywords:
                if kw in q_lower:
                    score += 2.0
                elif kw in q_tokens:
                    score += 1.5
            desc_tokens = self._tokenize(desc.description)
            score += 0.25 * len(q_tokens & desc_tokens)
            scored.append((score, desc))

        scored.sort(key=lambda item: item[0], reverse=True)
        selected = [d for s, d in scored if s > 0][:max_tools]
        if not selected:
            # Default fallback: minimal read-only tools
            selected = [d for d in self.catalog if d.name in ("search_public_docs", "list_available_tools")][:max_tools]

        full_tokens = sum(d.approx_tokens() for d in self.catalog)
        routed_tokens = sum(d.approx_tokens() for d in selected)
        savings = ((full_tokens - routed_tokens) / full_tokens * 100.0) if full_tokens else 0.0

        return RouteResult(
            selected_tools=selected,
            total_tools=len(self.catalog),
            full_schema_tokens=full_tokens,
            routed_schema_tokens=routed_tokens,
            token_savings_pct=round(savings, 1),
        )
