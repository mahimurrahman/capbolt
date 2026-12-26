# capbolt — AI Agent Engineering & Operations Guide

This file is a machine-readable specification for AI coding agents operating on `capbolt` (`v0.2.0`, experimental).
Every function, struct, enum, and constant listed in Section 2 is checked against `src/` in CI by `scripts/check-docs-symbols.py`.

## 1. Hard Invariants

1. **`#![forbid(unsafe_code)]`**: Must remain at the top of `src/lib.rs` and `src/main.rs`. Do not add `unsafe` blocks or C-backed YAML parsers (`serde_yaml` / `unsafe-libyaml`). Use `serde-saphyr`.
2. **Default-Deny Semantics**: Ambiguous, malformed, unconfigured, unverified, or unreadable states MUST return `Deny` / `Err`. Never run a pinned tool that was not verified from a filtered `tools/list` response.
3. **Anti-Enumeration Uniform Error**: External errors returned to the MCP client on denied `tools/call` frames MUST match:
   `"Tool call denied by capbolt policy (ref: <audit_id>)"`
   Do not leak denied paths, rule names, role names, SQL parse errors, or secret regexes in client-facing error strings.
4. **Strict `stdio` Channel Separation**:
   - `stdout` during `capbolt proxy`: ONLY valid newline-delimited JSON-RPC 2.0 frames.
   - `stderr`: Diagnostics, redaction notices, lockfile quarantine notices, and raw HITL challenge prompts.
5. **Approval Store Isolation**: Two-process HITL approval files are stored under `CAPBOLT_APPROVAL_DIR` (defaults to `CAPBOLT_HOME` / `~/.capbolt`). Document clearly that this directory must not be writable by the agent process.
6. **Zero Bloat Scope**: Do not add web UIs, HTTP servers, SQLite, OpenTelemetry, or external LLM calls to the core binary.

## 2. Source Code Map

| File | Layer / Role | Key Entry Points |
| :--- | :--- | :--- |
| `src/lib.rs` | Crate root | `admission`, `audit`, `bench`, `clients`, `demo`, `hardening`, `hitl`, `lockfile`, `policy`, `proxy`, `redactor` |
| `src/main.rs` | CLI dispatcher (`clap`) | `Cli`, `Commands`, `AuditAction`, `dispatch`, `generate_lockfile` |
| `src/admission.rs` | L1 — Admission | `MAX_FRAME_BYTES`, `MAX_JSON_DEPTH`, `AdmissionError`, `admit_frame`, `uniform_deny_message`, `canonicalize_jcs`, `sha256_hex` |
| `src/policy.rs` | L2 — Policy & Kill Switch | `PolicyDecision`, `PolicyConfig`, `RolePolicy`, `ToolHardeningRule`, `CommandGuardConfig`, `PolicyConfig::from_yaml_str`, `PolicyConfig::evaluate_access`, `PolicyConfig::prune_tools_list`, `capbolt_home_dir`, `capbolt_approval_dir`, `check_kill_switch` |
| `src/lockfile.rs` | L2 — Schema Pinning | `Lockfile`, `LockfileError`, `hash_tool_definition`, `Lockfile::pin_tools`, `Lockfile::verify_tool`, `Lockfile::verify_digest`, `read_tools_list_response` |
| `src/hardening.rs` | L3 — Input Hardening | `HardeningError`, `ALLOWED_SQL_FUNCTIONS`, `validate_tool_args`, `validate_path_jail`, `validate_sql_read_only`, `validate_ssrf_url`, `validate_command_argv` |
| `src/hitl.rs` | L4 — Two-Process HITL | `ApprovalChallenge`, `ApprovalDecisionRecord`, `ApprovalGrant`, `HitlError`, `HitlManager::create_challenge`, `HitlManager::approve`, `HitlManager::verify_and_consume`, `verify_binding`, `PendingApprovalStore::save_pending`, `PendingApprovalStore::approve_id_in_dir`, `PendingApprovalStore::take_decision` |
| `src/redactor.rs` | L5 — Secret Redaction | `REDACTED`, `SecretRedactor`, `SecretRedactor::redact_str`, `SecretRedactor::redact_json_in_place` |
| `src/audit.rs` | L6 — Hash-Chained Audit | `GENESIS_HASH`, `AuditEventInput`, `AuditRecord`, `AuditWriter::spawn`, `AuditWriter::log_non_blocking`, `AuditWriter::flush`, `AuditVerifyReport`, `AuditVerifyError`, `verify_audit_log` |
| `src/proxy.rs` | L7 — Concurrent `stdio` Proxy | `GateVerdict`, `SecurityGate`, `SecurityGate::filter_tools_list_response`, `SecurityGate::invalidate_verified_tools`, `SecurityGate::evaluate_tool_call`, `SecurityGate::redact_upstream_response`, `run_stdio_proxy`, `proxy_loop`, `wait_for_two_process_approval` |
| `src/clients.rs` | Client Config Wrapper | `McpClient`, `wrap_client_config`, `unwrap_client_config` |
| `src/demo.rs` | Showcase & Mock Server | `mock_tools`, `run_embedded_mock_server`, `run_demo` |
| `src/bench.rs` | Latency Harness | `BenchStats`, `run_benchmark` |

## 3. Exact CLI Reference

```bash
capbolt proxy --policy <POLICY> [--role <ROLE>] [--lock <LOCK>] [--audit <AUDIT>] [--base-dir <DIR>] -- <UPSTREAM>...
capbolt demo
capbolt init --client <claude-desktop|claude-code|cursor|vscode> --policy <POLICY> [--role <ROLE>] [--config <PATH>]
capbolt unwrap --client <claude-desktop|claude-code|cursor|vscode> [--config <PATH>]
capbolt lock [--out <PATH>] -- <UPSTREAM>...
capbolt approve <CHALLENGE_ID>
capbolt kill --on | --off
capbolt audit verify <PATH>
capbolt bench [--iterations <N>]
```

## 4. Verification Commands

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
python3 scripts/check-docs-symbols.py
cargo test --all-targets
cargo build --release
./target/release/capbolt demo
./target/release/capbolt bench --iterations 500
```

## 5. Policy YAML Schema Reference

Canonical template: `examples/policy.yaml` (parsed by `PolicyConfig` in `src/policy.rs`):

- `version`: string (e.g., `"1.0"`)
- `default_decision`: `"deny"` (enforced)
- `hitl_ttl_seconds`: integer seconds (default `120`)
- `roles.<role>`:
  - `allowed_tools`: `[string]`
  - `require_approval`: `[string]`
  - `denied_tools`: `[string]`
- `tools.<tool_name>`:
  - `path_jail`: `{ arg: string, root: string }`
  - `sql_read_only`: `{ arg: string }` (strict `ALLOWED_SQL_FUNCTIONS` allowlist, no `FROM` table functions; always use a read-only database user)
  - `ssrf_guard`: `{ arg: string, allowed_domains: [string] }`
  - `command_guard`: `{ arg: string, allowed_argv: [[string, ...]] }` (exact argument arrays only; free-form command strings are rejected)
