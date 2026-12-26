# capbolt — Human Operator Handbook

> **Experimental (`v0.3.0`).** Do not rely on `capbolt` as your sole security boundary.  
> Interactive attack replay, client setup switcher & `policy.yaml` builder: **[capbolt-web.vercel.app](https://capbolt-web.vercel.app)**.

## Request Lifecycle

Every JSON-RPC 2.0 frame crosses the concurrent bidirectional proxy (`src/proxy.rs`). Replies match by `id`; `notifications/tools/list_changed` clears verified state until a fresh filtered `tools/list` finishes.

```mermaid
flowchart TD
    In["Client JSON-RPC Frame"] --> L1{"L1: ≤ 256 KiB, depth ≤ 32,<br/>no NULs or dup keys?"}
    L1 -- No --> Deny["Uniform error:<br/>Tool call denied by capbolt policy (ref: id)"]
    L1 -- Yes --> KS{"L2: KILL_SWITCH<br/>absent & readable?"}
    KS -- No --> Deny
    KS -- Yes --> Lock{"L2: Verified via tools/list<br/>& raw SHA-256 matches lock?"}
    Lock -- No --> Deny
    Lock -- Yes --> RBAC{"L2: Role allows tool?"}
    RBAC -- No --> Deny
    RBAC -- Yes --> L3{"L3: Path, SQL allowlist,<br/>SSRF & exact argv pass?"}
    L3 -- No --> Deny
    L3 -- Yes --> HITL{"L4: require_approval?"}
    HITL -- Yes --> Wait["Write pending file in CAPBOLT_APPROVAL_DIR;<br/>print ANSI/bidi-clean payload to stderr"]
    Wait --> Dec{"Valid single-use<br/>SHA-256 decision?"}
    Dec -- No --> Deny
    Dec -- Yes --> Up["L7: Forward to Upstream MCP"]
    HITL -- No --> Up
    Up --> L5["L5: Scrub secrets & ANSI/bidi chars"]
    L5 --> L6["L6: Append SHA-256 audit.jsonl"]
    L6 --> Out["Return id-matched response"]
```

## Operator Playbooks

### 1. Pin Upstream Tools

```bash
capbolt lock --out capbolt.lock -- npx -y @modelcontextprotocol/server-filesystem ./sandbox
```

Skips early server notifications/logs and matches the `tools/list` reply by `id`. Tool definitions (including optional `title`, `outputSchema`, `icons`, `execution`, `_meta`) are hashed **raw** (un-sanitized) so inserting hidden bidi or ANSI characters triggers quarantine.

### 2. Exact `allowed_argv` & Read-Only SQL

- **`command_guard`:** Exact `allowed_argv` string arrays only; free-form command strings and `/` or `\` in `argv[0]` are rejected.
- **`sql_read_only`:** Single-statement read-only queries using `ALLOWED_SQL_FUNCTIONS` only; `FROM` table functions (e.g., `pg_ls_dir`), `EXPLAIN ANALYZE`, nested `FOR UPDATE` / `SELECT INTO`, and mutating/sequence calls (`setval`, `nextval`) are blocked. **Always connect upstream with a read-only database user.**

### 3. Two-Process HITL Approvals

Point `CAPBOLT_APPROVAL_DIR` at a directory the **agent process cannot write to** (otherwise an agent with shell access can approve its own requests):

```bash
# Terminal 1 (proxy)
CAPBOLT_APPROVAL_DIR=/secure/approvals capbolt proxy \
  --policy examples/policy.yaml --role analyst --lock capbolt.lock -- <upstream>

# Terminal 2 (human operator approves exact raw payload)
CAPBOLT_APPROVAL_DIR=/secure/approvals capbolt approve chg-xxxxxxxxxxxx
```

- Display output on `stderr` strips ANSI CSI/OSC escapes, Unicode bidi overrides/isolates, and Unicode tag chars to stop concealed-argument tricks.
- Files are written atomically (`0600` on Unix), bound to `sha256(tool_name || ":" || sha256(jcs(args)) || ":" || role || ":" || expires_at || ":" || nonce)`, and consumed once via atomic rename-and-remove.

### 4. Kill Switch & Audit Verification

```bash
capbolt kill --on
capbolt audit verify audit.jsonl
capbolt kill --off
```

## Known Limits

- Experimental pre-1.0 software (`v0.3.0`).
- Isolate `CAPBOLT_APPROVAL_DIR` from agent write access.
- SQL AST filtering requires a read-only database user.
- Exact `allowed_argv` arrays only (no free-form shell strings).
- `stdio` only (no HTTP/SSE); SSRF checks do not block DNS rebinding.
- Secret redaction is pattern-based, not DLP-complete.
