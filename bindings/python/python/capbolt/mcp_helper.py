"""Helpers for launching CapBolt with the official Python MCP SDK."""

from __future__ import annotations

import os
from collections.abc import Sequence
from typing import Any

from ._cli import find_capbolt_binary

PathStr = str | os.PathLike[str]


def mcp_stdio_params(
    policy: PathStr,
    role: str,
    command: str,
    args: Sequence[str] = (),
    lock: PathStr | None = None,
    audit: PathStr | None = None,
    approval_dir: PathStr | None = None,
) -> dict[str, Any]:
    """Build keyword arguments compatible with ``mcp.StdioServerParameters(**params)``.

    Wraps the upstream MCP server command behind ``capbolt proxy`` while preserving
    strict ``stdio`` separation and explicit out-of-band role assignment.
    """
    capbolt_cmd = find_capbolt_binary() or "capbolt"
    cli_args: list[str] = [
        "proxy",
        "--policy",
        os.fspath(policy),
        "--role",
        role,
    ]
    if lock is not None:
        cli_args.extend(["--lock", os.fspath(lock)])
    if audit is not None:
        cli_args.extend(["--audit", os.fspath(audit)])
    cli_args.extend(["--", command, *[str(a) for a in args]])

    env: dict[str, str] | None = None
    if approval_dir is not None:
        env = {"CAPBOLT_APPROVAL_DIR": os.fspath(approval_dir)}

    return {
        "command": capbolt_cmd,
        "args": cli_args,
        "env": env,
    }
