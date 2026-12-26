# capbolt — Human Operator Handbook

> **Status: Experimental (`v0.2.0`).** Do not rely on `capbolt` as your only security boundary.

This handbook explains how `capbolt` protects `stdio` MCP tools, how two-process approvals work, and what limits you should plan around.

## Request Lifecycle

Every JSON-RPC 2.0 frame moves through the concurrent bidirectional proxy (`src/proxy.rs`). Responses are matched by JSON-RPC `id`, notifications are forwarded cleanly, and `notifications/tools/list_changed` clears the verified tool cache until a fresh filtered `tools/list` completes.

```mermaid
flowchart TD
    Start["Incoming Client JSON-RPC Frame"] --> L1{"L1: Valid size, depth ≤ 32,<br/>no NULs, no duplicate keys?"}
    L1 -- No --> Deny["Return uniform error:<br/>Tool call denied by capbolt policy (ref: id)"]
    L1 -- Yes --> KS{"L2: KILL_SWITCH absent & readable?"}
    KS -- No --> Deny
    KS -- Yes --> Lock{"L2: Tool verified from filtered tools/list<br/>& matches capbolt.lock SHA-256?"}
    Lock -- No --> Deny
    Lock -- Yes --> RBAC{"L2: Role allows tool?"}
    RBAC -- No --> Deny
    RBAC -- Yes --> L3{"L3: Path jail, SQL allowlist,<br/>SSRF guard, exact argv pass?"}
    L3 -- No --> Deny
    L3 -- Yes --> HITL{"L4: require_approval?"}
    HITL -- Yes --> Wait["Persist challenge in CAPBOLT_APPROVAL_DIR,<br/>print raw payload to stderr & wait up to TTL"]
    Wait --> Dec{"Valid unexpired single-use<br/>SHA-256 decision?"}
    Dec -- No --> Deny
    Dec -- Yes --> Exec["L7: Forward to Upstream MCP Server"]
    HITL -- No --> Exec
    Exec --> L5["L5: Redact known secret patterns"]
    L5 --> L6["L6: Append SHA-256 record to audit.jsonl"]
    L6 --> Return["Return matched JSON-RPC response"]
```

## Operator Playbooks

### 1. Pin Upstream Tools Safely

```bash
capbolt lock --out capbolt.lock -- npx -y @modelcontextprotocol/server-filesystem ./sandbox
```

`capbolt lock` skips early notifications or log frames emitted before the `tools/list` reply and matches by JSON-RPC `id`.

### 2. Configure Exact `allowed_argv` and Read-Only SQL

- **`command_guard`:** Only exact argument arrays (`allowed_argv`) are accepted. Free-form command strings are rejected. Binaries may not contain `/` or `\`.
- **`sql_read_only`:** Only single-statement read-only queries using functions in `ALLOWED_SQL_FUNCTIONS` are permitted; table-valued functions in `FROM` (like `pg_ls_dir`) and sequence/mutating functions (like `setval`, `nextval`) are blocked. **Always connect upstream with a read-only database user.**

### 3. Two-Process HITL Approvals

Set `CAPBOLT_APPROVAL_DIR` to a directory that the **agent process cannot write to** (otherwise an agent with shell access could approve its own requests):

```bash
# Terminal 1 (proxy)
CAPBOLT_APPROVAL_DIR=/secure/approvals capbolt proxy \
  --policy examples/policy.yaml \
  --role analyst \
  --lock capbolt.lock \
  -- <upstream>

# Terminal 2 (human operator approves exact raw payload)
CAPBOLT_APPROVAL_DIR=/secure/approvals capbolt approve chg-xxxxxxxxxxxx
```

Approvals are written atomically (`0600` on Unix), bound to `sha256(tool_name || ":" || sha256(jcs(args)) || ":" || role || ":" || expires_at || ":" || nonce)`, and consumed once via atomic rename-and-remove. Replay, expiry, and argument swaps are denied.

### 4. Emergency Kill Switch & Audit Verification

```bash
capbolt kill --on
capbolt audit verify audit.jsonl
capbolt kill --off
```

## Known Limits

- Experimental pre-1.0 software.
- Keep `CAPBOLT_APPROVAL_DIR` outside agent-writable directories.
- SQL AST filtering does not replace a read-only database user.
- `stdio` transport only (no HTTP/SSE).
- SSRF checks do not stop DNS rebinding after URL parsing.
- Secret redaction is pattern-based, not DLP-complete.
