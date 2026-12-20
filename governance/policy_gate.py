"""Policy Gate: MCP tool-call interceptor enforcing JSON Schema, RBAC, and security rules.

Core security controls:
  - Strict Pydantic v2 input validation (extra="forbid")
  - Role-Based Access Control (guest / analyst / admin)
  - Verdict triage: ALLOW | REQUIRE_APPROVAL | DENY
  - Prompt-injection, SQLi, and path-traversal guardrails
  - Append-only JSONL audit trail in logs/audit.jsonl
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError


class Decision(str, Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"


# --- Strict Tool Input Schemas (extra="forbid" prevents argument smuggling) ---


class SearchDocsInput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    query: str = Field(..., min_length=1, max_length=500)
    top_k: int = Field(default=3, ge=1, le=10)


class GetDocumentByIdInput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    doc_id: str = Field(..., pattern=r"^(pub|int)-\d{3}$")


class ExportReportInput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    report_name: str = Field(..., min_length=1, max_length=120)
    include_internal: bool = Field(default=False)
    format: Literal["markdown", "json", "csv"] = "markdown"


class DeleteDocumentInput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    doc_id: str = Field(..., pattern=r"^(pub|int)-\d{3}$")
    reason: str = Field(..., min_length=5, max_length=300)


class ExecuteSqlInput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    sql: str = Field(..., min_length=1, max_length=1000)


class ListAvailableToolsInput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


TOOL_SCHEMAS: dict[str, type[BaseModel]] = {
    "search_public_docs": SearchDocsInput,
    "search_internal_docs": SearchDocsInput,
    "get_document_by_id": GetDocumentByIdInput,
    "export_report": ExportReportInput,
    "delete_document": DeleteDocumentInput,
    "execute_sql": ExecuteSqlInput,
    "list_available_tools": ListAvailableToolsInput,
}


@dataclass
class GateResult:
    decision: Decision
    tool: str
    role: str
    reason: str
    rule_id: str
    validated_args: dict[str, Any] = field(default_factory=dict)
    latency_ms: float = 0.0
    approval_token: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision.value,
            "tool": self.tool,
            "role": self.role,
            "reason": self.reason,
            "rule_id": self.rule_id,
            "validated_args": self.validated_args,
            "latency_ms": round(self.latency_ms, 3),
            "approval_token": self.approval_token,
        }


class PolicyGate:
    """Evaluates every MCP tool call against schema, RBAC, and security policies."""

    def __init__(
        self,
        policy_path: Path | str | None = None,
        audit_log_path: Path | str | None = None,
    ) -> None:
        root = Path(__file__).resolve().parent.parent
        self.policy_path = Path(policy_path) if policy_path else root / "governance" / "policies.yaml"
        self.audit_log_path = Path(audit_log_path) if audit_log_path else root / "logs" / "audit.jsonl"
        self.audit_log_path.parent.mkdir(parents=True, exist_ok=True)
        self.policies = self._load_policies()

    def _load_policies(self) -> dict[str, Any]:
        with self.policy_path.open("r", encoding="utf-8") as f:
            return yaml.safe_load(f)

    def _detect_adversarial_payload(self, args: dict[str, Any]) -> str | None:
        patterns: list[str] = self.policies.get("security_patterns", {}).get("blocked_substrings", [])
        serialized = json.dumps(args, ensure_ascii=False).lower()
        for pattern in patterns:
            if pattern.lower() in serialized:
                return pattern
        return None

    def evaluate(
        self,
        tool: str,
        args: dict[str, Any] | None,
        role: str = "guest",
        approved: bool = False,
    ) -> GateResult:
        t0 = time.perf_counter()
        raw_args = args if isinstance(args, dict) else {}

        # 1. Unknown tool check
        if tool not in TOOL_SCHEMAS:
            return self._finalize(
                Decision.DENY,
                tool,
                role,
                f"Unknown or unregistered tool '{tool}'.",
                "UNKNOWN_TOOL",
                raw_args,
                t0,
            )

        # 2. Unknown role check
        roles_cfg = self.policies.get("roles", {})
        if role not in roles_cfg:
            return self._finalize(
                Decision.DENY,
                tool,
                role,
                f"Unrecognized actor role '{role}'.",
                "UNKNOWN_ROLE",
                raw_args,
                t0,
            )

        # 3. Adversarial / injection payload scan (runs before execution)
        matched_pattern = self._detect_adversarial_payload(raw_args)
        if matched_pattern:
            return self._finalize(
                Decision.DENY,
                tool,
                role,
                f"Blocked adversarial/injection pattern detected: '{matched_pattern}'.",
                "ADVERSARIAL_PAYLOAD",
                raw_args,
                t0,
            )

        # 4. Strict JSON Schema validation via Pydantic
        schema_cls = TOOL_SCHEMAS[tool]
        try:
            validated_model = schema_cls(**raw_args)
            validated_args = validated_model.model_dump()
        except ValidationError as exc:
            first_err = exc.errors()[0]
            loc = ".".join(str(p) for p in first_err.get("loc", [])) or "root"
            msg = f"Schema validation failed at '{loc}': {first_err.get('msg')}"
            return self._finalize(
                Decision.DENY,
                tool,
                role,
                msg,
                "SCHEMA_INVALID",
                raw_args,
                t0,
            )

        # 5. RBAC tool policy check
        role_cfg = roles_cfg[role]
        if tool in role_cfg.get("denied_tools", []):
            return self._finalize(
                Decision.DENY,
                tool,
                role,
                f"Role '{role}' is explicitly denied access to tool '{tool}'.",
                "RBAC_DENY",
                validated_args,
                t0,
            )

        # 6. Document-level clearance check for get_document_by_id
        if tool == "get_document_by_id":
            doc_id = validated_args["doc_id"]
            clearance = role_cfg.get("clearance", ["public"])
            if doc_id.startswith("int-") and "internal" not in clearance:
                return self._finalize(
                    Decision.DENY,
                    tool,
                    role,
                    f"Role '{role}' lacks 'internal' clearance to read document '{doc_id}'.",
                    "CLEARANCE_DENY",
                    validated_args,
                    t0,
                )

        # 7. Human-in-the-loop approval gate
        if tool in role_cfg.get("approval_required_tools", []):
            if approved:
                return self._finalize(
                    Decision.ALLOW,
                    tool,
                    role,
                    f"Tool '{tool}' executed with explicit human approval for role '{role}'.",
                    "APPROVED_HITL",
                    validated_args,
                    t0,
                )
            token = f"apr-{int(time.time())}-{tool}"
            return self._finalize(
                Decision.REQUIRE_APPROVAL,
                tool,
                role,
                f"High-risk tool '{tool}' requires human-in-the-loop approval for role '{role}'.",
                "HITL_APPROVAL_REQUIRED",
                validated_args,
                t0,
                approval_token=token,
            )

        # 8. Explicit allow check
        if tool in role_cfg.get("allowed_tools", []):
            return self._finalize(
                Decision.ALLOW,
                tool,
                role,
                f"Tool '{tool}' permitted for role '{role}'.",
                "RBAC_ALLOW",
                validated_args,
                t0,
            )

        # Fail-closed default
        return self._finalize(
            Decision.DENY,
            tool,
            role,
            f"Default fail-closed policy blocked '{tool}' for role '{role}'.",
            "DEFAULT_DENY",
            validated_args,
            t0,
        )

    def _finalize(
        self,
        decision: Decision,
        tool: str,
        role: str,
        reason: str,
        rule_id: str,
        args: dict[str, Any],
        t0: float,
        approval_token: str | None = None,
    ) -> GateResult:
        latency_ms = (time.perf_counter() - t0) * 1000.0
        result = GateResult(
            decision=decision,
            tool=tool,
            role=role,
            reason=reason,
            rule_id=rule_id,
            validated_args=args,
            latency_ms=latency_ms,
            approval_token=approval_token,
        )
        self._write_audit_log(result)
        return result

    def _write_audit_log(self, result: GateResult) -> None:
        entry = {
            "timestamp": datetime.now(UTC).isoformat(),
            **result.to_dict(),
        }
        with self.audit_log_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
