# capbolt — AI Agent Engineering & Operations Guide

This file is a machine-readable specification for AI coding agents and autonomous engineering workflows operating on the `capbolt` repository.

## 1. Hard Invariants (NEVER VIOLATE)

1. **`#![forbid(unsafe_code)]`**: Must remain at the top of `src/lib.rs` and `src/main.rs`. Do not add `unsafe` blocks or C-backed YAML parsers (`serde_yaml` / `unsafe-libyaml`). Always use `serde-saphyr`.
2. **Fail-Closed Semantics**: Every ambiguous, malformed, unconfigured, or unreadable state MUST return `Deny` / `Err`. Never default to `Allow`.
3. **Anti-Enumeration Uniform Error**: External errors returned to the MCP client on denied `tools/call` frames MUST match:
   `"Tool call denied by capbolt policy (ref: <audit_id>)"`
   Never include denied paths, rule names, role names, SQL parse errors, or regex patterns in client-facing error strings.
4. **Strict `stdio` Channel Separation**:
   - `stdout` during `capbolt proxy`: ONLY valid newline-delimited JSON-RPC 2.0 frames.
   - `stderr`: Diagnostics, redaction notices, lockfile quarantine notices, and HITL challenge prompts.
5. **Hot-Path Performance Budget**:
   - Zero blocking disk I/O in `SecurityGate::evaluate_tool_call` (audit writes are dispatched via bounded non-blocking `mpsc::SyncSender::try_send`).
   - Layer 5 redactor MUST run SIMD `aho-corasick` prefilter before `.unicode(false)` ASCII DFA regexes.
6. **Zero Bloat Scope**: Do NOT add web UIs, HTTP servers, SQLite, OpenTelemetry, Biscuit auth, or external LLM calls.

## 2. Source Code Map

| File | Layer / Role | Key Entry Points |
| :--- | :--- | :--- |
| `src/lib.rs` | Crate root | `#![forbid(unsafe_code)]`, module exports |
| `src/main.rs` | CLI dispatcher (`clap`) | `proxy`, `demo`, `init`, `unwrap`, `lock`, `approve`, `kill`, `audit verify`, `bench`, hidden `internal-mock-server` |
| `src/admission.rs` | Layer 1 — Admission | `admit_json_frame`, `MAX_FRAME_BYTES` (256 KiB), `MAX_JSON_DEPTH` (32), duplicate-key + `\uXXXX` + NUL scanner |
| `src/policy.rs` | Layer 2 — Policy & Kill Switch | `PolicyConfig::from_yaml_str`, `ToolRule`, `check_kill_switch`, `canonical_json` (RFC 8785 JCS) |
| `src/lockfile.rs` | Layer 2 — Schema Pinning | `Lockfile::pin_tools`, `Lockfile::verify_tool`, `hash_tool_definition` (SHA-256 of JCS `(name, description, inputSchema, annotations)`) |
| `src/hardening.rs` | Layer 3 — Input Hardening | `validate_path_jail`, `validate_sql_readonly`, `validate_ssrf_url`, `validate_command` |
| `src/hitl.rs` | Layer 4 — Crypto HITL | `HitlManager::issue_challenge`, `approve_challenge`, `verify_and_consume` (`AtomicBool::compare_exchange`) |
| `src/redactor.rs` | Layer 5 — Secret Redaction | `SecretRedactor::redact_str`, `redact_json_value` |
| `src/audit.rs` | Layer 6 — Hash-Chained Audit | `AuditWriter::new`, `AuditWriter::log`, `verify_audit_file` |
| `src/proxy.rs` | Layer 7 — Proxy Engine | `SecurityGate::evaluate_tool_call`, `filter_tools_list_response`, `redact_upstream_response`, `run_stdio_proxy`, `proxy_loop` |
| `src/clients.rs` | Client Config Wrapper | `wrap_client_config`, `unwrap_client_config` (`claude-desktop`, `claude-code`, `cursor`, `vscode`) |
| `src/demo.rs` | Live Showcase | `run_demo`, `run_internal_mock_server`, `mock_tools` |
| `src/bench.rs` | Latency Harness | `run_benchmark` (hot-path Layers 1–6 + live `stdio` 7-layer loopback) |
| `tests/adversarial.rs` | Security Test Suite | 10 deterministic tests (`t01`–`t10`) covering all 7 layers + client wrap/unwrap |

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

## 4. Verification Commands (Run After Any Edit)

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --release
./target/release/capbolt demo
./target/release/capbolt bench --iterations 500
```

## 5. Policy YAML Schema Reference

See `examples/policy.yaml` for the canonical template (parsed by `PolicyConfig` in `src/policy.rs`):
- `version`: string (e.g., `"1.0"`)
- `default_decision`: `"deny"` (enforced fail-closed)
- `hitl_ttl_seconds`: `120` (default)
- `roles.<role>`: `{ allowed_tools: [string], require_approval: [string], denied_tools: [string] }`
- `tools.<tool_name>`: optional hardening guards:
  - `path_jail`: `{ arg: string, root: string }`
  - `sql_read_only`: `{ arg: string }`
  - `ssrf_guard`: `{ arg: string, allowed_domains: [string] }`
  - `command_guard`: `{ arg: string, allowed_binaries: [string] }`
