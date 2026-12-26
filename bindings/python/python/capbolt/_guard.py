"""Internal decorator helpers for sync and async tool guarding."""

from __future__ import annotations

import functools
import inspect
from collections.abc import Callable
from typing import Any, TypeVar

F = TypeVar("F", bound=Callable[..., Any])


def _extract_args(fn: Callable[..., Any], call_args: tuple[Any, ...], call_kwargs: dict[str, Any]) -> dict[str, Any]:
    sig = inspect.signature(fn)
    bound = sig.bind(*call_args, **call_kwargs)
    bound.apply_defaults()
    return dict(bound.arguments)


def _deny_message(verdict: Any) -> str:
    return verdict.external_message or f"Access denied by CapBolt policy (audit ref: {verdict.audit_id})."


def _wrap_callable(
    gate: Any,
    fn: F,
    *,
    tool_name: str | None = None,
    approval_token: str | None = None,
    live_tool_def: dict[str, Any] | None = None,
) -> F:
    resolved_name = tool_name if tool_name is not None else getattr(fn, "__name__", "")
    if not resolved_name:
        raise ValueError("tool_name must be provided for anonymous callables")

    if inspect.iscoroutinefunction(fn):
        @functools.wraps(fn)
        async def async_wrapper(*call_args: Any, **call_kwargs: Any) -> Any:
            args_dict = _extract_args(fn, call_args, call_kwargs)
            verdict = gate.evaluate(
                resolved_name,
                args_dict,
                approval_token=approval_token,
                live_tool_def=live_tool_def,
            )
            if not verdict.allowed:
                raise PermissionError(_deny_message(verdict))
            result = await fn(*call_args, **call_kwargs)
            return gate.redact(result)["output"]

        return async_wrapper  # type: ignore[return-value]

    @functools.wraps(fn)
    def sync_wrapper(*call_args: Any, **call_kwargs: Any) -> Any:
        args_dict = _extract_args(fn, call_args, call_kwargs)
        verdict = gate.evaluate(
            resolved_name,
            args_dict,
            approval_token=approval_token,
            live_tool_def=live_tool_def,
        )
        if not verdict.allowed:
            raise PermissionError(_deny_message(verdict))
        result = fn(*call_args, **call_kwargs)
        return gate.redact(result)["output"]

    return sync_wrapper  # type: ignore[return-value]


def _guard_tool_dispatch(
    gate: Any,
    func_or_name: Any = None,
    tool_name: str | None = None,
    approval_token: str | None = None,
    live_tool_def: dict[str, Any] | None = None,
) -> Any:
    if callable(func_or_name):
        return _wrap_callable(
            gate,
            func_or_name,
            tool_name=tool_name,
            approval_token=approval_token,
            live_tool_def=live_tool_def,
        )
    if isinstance(func_or_name, str):
        if tool_name is not None:
            raise ValueError("specify tool name either positionally or via tool_name=, not both")
        resolved_name: str | None = func_or_name
    elif func_or_name is None:
        resolved_name = tool_name
    else:
        raise TypeError("func_or_name must be a callable, tool name string, or None")

    def decorator(fn: F) -> F:
        return _wrap_callable(
            gate,
            fn,
            tool_name=resolved_name,
            approval_token=approval_token,
            live_tool_def=live_tool_def,
        )

    return decorator
