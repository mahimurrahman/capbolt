"""CapBolt Python SDK — native Rust-backed deterministic MCP security engine."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, overload

from ._capbolt import (
    SecurityGate,
    Verdict,
    admit_json_frame,
    evaluate_pure,
    export_audit_sarif,
    filter_tools_list_pure,
    hash_tool_json,
    keygen,
    redact_pure,
    run_doctor,
    verify_audit_log,
    version,
)
from ._guard import _guard_tool_dispatch
from .mcp_helper import mcp_stdio_params

__version__ = version()


@overload
def guard_tool(
    gate: SecurityGate,
    func_or_name: Callable[..., Any],
    *,
    tool_name: str | None = None,
    approval_token: str | None = None,
    live_tool_def: dict[str, Any] | None = None,
) -> Callable[..., Any]: ...


@overload
def guard_tool(
    gate: SecurityGate,
    func_or_name: str | None = None,
    *,
    tool_name: str | None = None,
    approval_token: str | None = None,
    live_tool_def: dict[str, Any] | None = None,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]: ...


def guard_tool(
    gate: SecurityGate,
    func_or_name: Callable[..., Any] | str | None = None,
    *,
    tool_name: str | None = None,
    approval_token: str | None = None,
    live_tool_def: dict[str, Any] | None = None,
) -> Any:
    """Decorate a sync or async function with CapBolt authorization and secret redaction.

    Raises ``PermissionError`` when the gate denies the call or requires HITL approval,
    and scrubs returned values with ``gate.redact`` before returning them to the caller.
    """
    return _guard_tool_dispatch(
        gate,
        func_or_name=func_or_name,
        tool_name=tool_name,
        approval_token=approval_token,
        live_tool_def=live_tool_def,
    )


__all__ = [
    "SecurityGate",
    "Verdict",
    "__version__",
    "admit_json_frame",
    "evaluate_pure",
    "export_audit_sarif",
    "filter_tools_list_pure",
    "guard_tool",
    "hash_tool_json",
    "keygen",
    "mcp_stdio_params",
    "redact_pure",
    "run_doctor",
    "verify_audit_log",
    "version",
]
