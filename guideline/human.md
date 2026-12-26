# capbolt — Human Operator Handbook

> **`v1.0.0` Stable.** Deterministic `stdio` MCP security proxy in pure safe Rust. Pair with OS/container sandboxing (`bwrap`, `sandbox-exec`, containers) and never rely on a single proxy as your sole security boundary.  
> Interactive WASM replay, client setup switcher & `policy.yaml` builder: **[capbolt-web.vercel.app](https://capbolt-web.vercel.app)** · Teams hardening: **[capbolt-web.vercel.app/teams](https://capbolt-web.vercel.app/teams)**.

## Request Lifecycle

Every JSON-RPC 2.0 frame crosses the concurrent bidirectional proxy (`crates/capbolt-core/src/proxy.rs`). Replies match by `id`; `notifications/tools/list_changed` clears verified state until a fresh filtered `tools/list` completes (including `nextCursor` continuation pages).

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
    HITL -- Yes --> Wait["Write pending file in CAPBOLT_APPROVAL_DIR;<br/>approve / deny / watch"]
    Wait --> Dec{"Valid single-use<br/>SHA-256 decision?"}
    Dec -- No --> Deny
    Dec -- Yes --> Up["L7: Forward to Upstream MCP<br/>(env_clear + piped stderr)"]
    HITL -- No --> Up
    Up --> L5["L5: Scrub secrets, ANSI/bidi & spoofed banners"]
    L5 --> L6["L6: Append SHA-256 + Ed25519 audit.jsonl"]
    L6 --> Out["Return id-matched response"]
```

## Operator Playbooks

### 1. Audit Posture Offline (`doctor`)

```bash
capbolt doctor                         # human-readable posture scan
capbolt doctor --dir . --audit audit.jsonl --json --strict
capbolt doctor --sarif > doctor.sarif  # CI / GitHub Code Scanning
```

Scans MCP client configs for unwrapped servers and plaintext secrets, checks instruction files for hidden Unicode/bidi characters, checks `CAPBOLT_APPROVAL_DIR` isolation and permissions, checks kill-switch state and Ed25519 keys, and verifies `audit.jsonl` if passed. `--strict` exits non-zero on high or critical findings.

### 2. Auto-Wrap Clients (`init --auto`)

```bash
capbolt init --auto --policy policy.yaml --role analyst --lock capbolt.lock --audit audit.jsonl
capbolt unwrap --client claude-desktop # restore original config backup
```

Discovers existing configs for Claude Desktop, Claude Code (including `projects.<path>.mcpServers`), Cursor, and VS Code, writes atomic backups, and rewrites entries with absolute `capbolt`, policy, lockfile, and audit paths.

### 3. Pin Upstream Tools (`lock` Handshake)

```bash
capbolt lock --out capbolt.lock -- npx -y @modelcontextprotocol/server-filesystem ./sandbox
```

Performs the full MCP handshake (`initialize` → `notifications/initialized` → paginated `tools/list` via `nextCursor`, capped at 64 pages with cycle detection and timeout; falls back cleanly if an upstream errors on `initialize`). Tool definitions — including optional `title`, `outputSchema`, `icons`, `execution`, and `_meta` — are hashed **raw** (un-sanitized) so hidden bidi or ANSI mutations trigger quarantine, including on continuation pages.

### 4. Isolate Environment & Upstream `stderr` (`env_allowlist`)

By default, upstream subprocesses start with `cmd.env_clear()` and receive only safe OS runtime variables (`PATH`, `HOME`, `LANG`, `TMPDIR`, etc.). Secrets like `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `AWS_*`, `GITHUB_TOKEN`, `DATABASE_URL`, and `CAPBOLT_SIGNING_KEY` are stripped unless explicitly allowlisted in `policy.yaml`:

```yaml
env_allowlist:
  - DATABASE_URL
```

Upstream `stderr` is piped through a bounded sanitizer that removes ANSI/bidi escapes, neutralizes spoofed banners, redacts secrets, and prefixes every line with `[upstream stderr] `.

### 5. Exact `allowed_argv` & Read-Only SQL

- **`command_guard`:** Exact `allowed_argv` string arrays only; free-form command strings and `/` or `\` in `argv[0]` are rejected.
- **`sql_read_only`:** Single-statement read-only queries using `ALLOWED_SQL_FUNCTIONS` only; `FROM` table functions (e.g., `pg_ls_dir`), `EXPLAIN ANALYZE`, nested `FOR UPDATE` / `SELECT INTO`, and mutating/sequence calls (`setval`, `nextval`) are blocked. **Always connect upstream with a read-only database user.**

### 6. Two-Process HITL Approvals (`approve`, `deny`, `watch`)

Point `CAPBOLT_APPROVAL_DIR` at a directory the **agent process cannot write to**:

```bash
# Terminal 1 (proxy)
CAPBOLT_APPROVAL_DIR=/secure/approvals capbolt proxy \
  --policy examples/policy.yaml --role analyst --lock capbolt.lock -- <upstream>

# Terminal 2 (interactive queue)
CAPBOLT_APPROVAL_DIR=/secure/approvals capbolt watch
CAPBOLT_APPROVAL_DIR=/secure/approvals capbolt watch --once

# Or targeted commands
CAPBOLT_APPROVAL_DIR=/secure/approvals capbolt approve chg-xxxxxxxxxxxx         # interactive TTY confirmation
CAPBOLT_APPROVAL_DIR=/secure/approvals capbolt approve chg-xxxxxxxxxxxx --yes   # required for non-TTY stdin
CAPBOLT_APPROVAL_DIR=/secure/approvals capbolt deny chg-xxxxxxxxxxxx
```

Files are written atomically (`0600` on Unix), bound to `sha256(tool_name || ":" || sha256(jcs(args)) || ":" || role || ":" || expires_at || ":" || nonce)`, reviewed with ANSI/bidi-sanitized raw output, and consumed once.

### 7. Ed25519 Signed Audit Receipts, SARIF 2.1.0 & Kill Switch

```bash
capbolt keygen --out-dir /secure/keys                         # ed25519.key (0600) + ed25519.pub
CAPBOLT_SIGNING_KEY=/secure/keys/ed25519.key capbolt proxy --policy policy.yaml --audit audit.jsonl -- <upstream>
capbolt audit verify audit.jsonl --pubkey /secure/keys/ed25519.pub
capbolt audit sarif audit.jsonl --out capbolt.sarif
capbolt kill --on && capbolt kill --off
```

Every `audit.jsonl` line links into the SHA-256 hash chain and carries `signer_key_id` + detached Ed25519 `signature`. `audit sarif` exports `DENY`, `QUARANTINE`, and `REQUIRE_APPROVAL` events as SARIF 2.1.0 JSON for GitHub Security or SIEM ingestion.

## Honest Limits

- `stdio` transport only (no HTTP/SSE server).
- OS/container sandboxing (`bwrap`, `sandbox-exec`, seccomp, containers) is operator-managed.
- Isolate `CAPBOLT_APPROVAL_DIR` and `ed25519.key` from agent write access.
- SQL AST filtering requires a **read-only database user**.
- Exact `allowed_argv` arrays only; SSRF checks do not block DNS rebinding or TLS MITM.
- Secret redaction is pattern-based, not DLP-complete.
