# capbolt

Deterministic, default-deny MCP security proxy and native Rust-backed Python SDK.

Built on `capbolt-core` (`#![forbid(unsafe_code)]`) with PyO3 (`abi3-py310`).

## Quick Start

```python
import capbolt

gate = capbolt.SecurityGate.from_files(
    policy="policy.yaml",
    role="analyst",
    lock="capbolt.lock",
    audit="audit.jsonl",
)

@gate.guard_tool
def read_file(path: str) -> str:
    with open(path, "r", encoding="utf-8") as f:
        return f.read()
```

For `mcp` client integrations:

```python
from mcp import StdioServerParameters
from capbolt.mcp_helper import mcp_stdio_params

params = StdioServerParameters(
    **mcp_stdio_params(
        policy="policy.yaml",
        role="guest",
        command="npx",
        args=("-y", "@modelcontextprotocol/server-filesystem", "./sandbox"),
        lock="capbolt.lock",
        audit="audit.jsonl",
    )
)
```
