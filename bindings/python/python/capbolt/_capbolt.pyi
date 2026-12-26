from __future__ import annotations

import os
from collections.abc import Callable
from types import TracebackType
from typing import Any, Literal, TypedDict, overload

PathLike = str | os.PathLike[str]

class PureGateResult(TypedDict):
    verdict: Literal["ALLOW", "DENY", "REQUIRE_APPROVAL"]
    rule_id: str
    external_message: str
    internal_reason: str
    schema_hash: str | None
    args_sha256: str
    layer: str

class RedactPureResult(TypedDict):
    ok: bool
    output: str
    redacted_rules: list[str]
    display_sanitized: int

class RedactResult(TypedDict):
    output: Any
    redacted_rules: list[str]
    display_sanitized: int

class FilterToolsListResult(TypedDict):
    pruned: int
    quarantined: list[str]
    response: dict[str, Any]

class FilterToolsListPureResult(FilterToolsListResult):
    ok: bool

class AuditVerifyResult(TypedDict):
    ok: bool
    entries_checked: int
    signed_entries: int
    head_hash: str

class KeygenResult(TypedDict):
    key_id: str
    private_key_path: str
    public_key_path: str
    public_key_hex: str

class DoctorFindingDict(TypedDict, total=False):
    id: str
    severity: Literal["info", "low", "medium", "high", "critical"]
    category: str
    path: str
    message: str
    remediation: str

class DoctorReportDict(TypedDict):
    version: str
    target_dir: str
    configs_scanned: int
    servers_total: int
    servers_wrapped: int
    servers_unwrapped: int
    instruction_files_scanned: int
    findings: list[DoctorFindingDict]

class Verdict:
    allowed: bool
    requires_approval: bool
    decision: Literal["ALLOW", "DENY", "REQUIRE_APPROVAL"]
    audit_id: str
    rule_id: str | None
    external_message: str | None
    internal_reason: str | None
    schema_hash: str | None
    latency_us: int | None
    challenge_id: str | None
    raw_review: str | None
    def __repr__(self) -> str: ...

class SecurityGate:
    @staticmethod
    def from_files(
        policy: PathLike,
        role: str,
        lock: PathLike | None = None,
        audit: PathLike = "audit.jsonl",
        base_dir: PathLike | None = None,
        approval_dir: PathLike | None = None,
    ) -> SecurityGate: ...
    @staticmethod
    def from_yaml(
        policy_yaml: str,
        role: str,
        lock_json: str | None = None,
        audit: PathLike = "audit.jsonl",
        base_dir: PathLike | None = None,
        approval_dir: PathLike | None = None,
    ) -> SecurityGate: ...
    def evaluate(
        self,
        tool_name: str,
        args: Any,
        approval_token: str | None = None,
        live_tool_def: dict[str, Any] | None = None,
    ) -> Verdict: ...
    def filter_tools_list(self, response: dict[str, Any]) -> FilterToolsListResult: ...
    def redact(self, value: Any) -> RedactResult: ...
    def invalidate_verified_tools(self) -> None: ...
    def flush_audit(self) -> None: ...
    def signer_key_id(self) -> str | None: ...
    @overload
    def guard_tool(
        self,
        func_or_name: Callable[..., Any],
        *,
        tool_name: str | None = None,
        approval_token: str | None = None,
        live_tool_def: dict[str, Any] | None = None,
    ) -> Callable[..., Any]: ...
    @overload
    def guard_tool(
        self,
        func_or_name: str | None = None,
        *,
        tool_name: str | None = None,
        approval_token: str | None = None,
        live_tool_def: dict[str, Any] | None = None,
    ) -> Callable[[Callable[..., Any]], Callable[..., Any]]: ...
    def __enter__(self) -> SecurityGate: ...
    def __exit__(
        self,
        exc_type: type[BaseException] | None = None,
        exc_value: BaseException | None = None,
        traceback: TracebackType | None = None,
    ) -> bool: ...
    def __repr__(self) -> str: ...

def version() -> str: ...
def admit_json_frame(raw_json: str) -> None: ...
def evaluate_pure(
    policy_yaml: str,
    lock_json: str | None,
    role: str,
    tool_name: str,
    args_json: str,
) -> PureGateResult: ...
def redact_pure(raw_json: str) -> RedactPureResult: ...
def filter_tools_list_pure(
    policy_yaml: str,
    lock_json: str | None,
    role: str,
    response_json: str,
) -> FilterToolsListPureResult: ...
def hash_tool_json(tool_json: str) -> tuple[str, str]: ...
def verify_audit_log(path: PathLike, pubkey: str | None = None) -> AuditVerifyResult: ...
def export_audit_sarif(audit_path: PathLike, out_path: PathLike | None = None) -> str: ...
def run_doctor(
    target_dir: PathLike | None = None,
    audit_path: PathLike | None = None,
) -> DoctorReportDict: ...
def keygen(out_dir: PathLike) -> KeygenResult: ...
