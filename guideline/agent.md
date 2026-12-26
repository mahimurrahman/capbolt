# capbolt — AI Agent Engineering & Operations Guide

Machine-readable specification for AI coding agents working on `capbolt` (`v1.0.0`, stable).  
Every symbol in Section 2 is verified against source files in CI by `scripts/check-docs-symbols.py`.

## 1. Hard Invariants

1. **`#![forbid(unsafe_code)]`**: Required at the top of `crates/capbolt-core/src/lib.rs`, `src/lib.rs`, and `src/main.rs`. Use pure-Rust deps (`serde-saphyr`, `ed25519-dalek`), never C-backed YAML/TLS parsers.
2. **Default-Deny Semantics**: Ambiguous, malformed, unknown-field (`#[serde(deny_unknown_fields)]`), unverified, page-2 mutated, duplicate in-flight `id`, non-TTY approval without `--yes`, or unreadable states MUST return `Deny` / `Err`. Bounded line reads (`read_bounded_line`) must precede JSON parsing.
3. **Anti-Enumeration Uniform Error**: Client-facing denials on `tools/call` MUST match:
   `"Tool call denied by capbolt policy (ref: <audit_id>)"`
   Never leak paths, rule names, roles, SQL errors, or secret patterns to the client.
4. **Strict `stdio`, Child Env & Display Sanitization**:
   - `stdout` during `capbolt proxy`: ONLY valid newline-delimited JSON-RPC 2.0 frames (strip `_capbolt_approval` / `_meta.capbolt_approval` before forwarding upstream).
   - Child processes: `apply_child_env_isolation` calls `env_clear()`, forwarding only `SAFE_DEFAULT_ENV_VARS` plus explicit `env_allowlist` keys.
   - `stderr`: Upstream child `stderr` passes through `sanitize_upstream_stderr_line` (bounded, ANSI/bidi stripped, `neutralize_spoofed_banners`, redacted, prefixed `[upstream stderr] `). HITL prompts use `format_raw_review` via `sanitize_display_text`.
   - L5 scrubs upstream outputs with `sanitize_json_display_in_place` + secret redaction; `capbolt.lock` still hashes the **raw** un-sanitized definition (including optional `title`, `outputSchema`, `icons`, `execution`, `_meta`).
5. **Approval & Signing Key Isolation**: Two-process HITL files and default Ed25519 keys live under `CAPBOLT_APPROVAL_DIR` (defaults to `CAPBOLT_HOME` / `~/.capbolt`), written atomically with Unix `0o600` mode. Must not be writable by the agent process. Override signer via `CAPBOLT_SIGNING_KEY`.
6. **Workspace Boundaries & Zero Bloat**:
   - Core Rust workspace: `.`, `crates/capbolt-core` (`default = ["os"]`; compiles cleanly with `--no-default-features --target wasm32-unknown-unknown`), `crates/capbolt-wasm` (web ESM bundle emitted to `site/wasm/`).
   - Standalone SDK bindings (separate `[workspace]` roots so root `Cargo.lock` stays minimal): `bindings/python` (PyO3/maturin) and `bindings/node` + `bindings/typescript` (`napi-rs` + WASM fallback).
   - No web UIs, HTTP servers, SQLite, OpenTelemetry, or external LLM calls in the core binary.

## 2. Source Code Map

| File | Layer / Role | Key Entry Points |
| :--- | :--- | :--- |
| `src/lib.rs` | Root crate re-export | `capbolt_core` |
| `src/main.rs` | CLI dispatcher (`clap`) | `Cli`, `Commands`, `AuditAction`, `dispatch`, `run_watch` |
| `crates/capbolt-core/src/lib.rs` | Core crate root | `admission`, `hardening`, `lockfile`, `policy`, `pure_eval`, `redactor`, `audit`, `bench`, `clients`, `demo`, `doctor`, `hitl`, `proxy`, `signing` |
| `crates/capbolt-core/src/admission.rs` | L1 — Admission | `MAX_FRAME_BYTES`, `MAX_JSON_DEPTH`, `AdmissionError`, `read_bounded_line`, `admit_frame`, `uniform_deny_message`, `canonicalize_jcs`, `sha256_hex` |
| `crates/capbolt-core/src/policy.rs` | L2 — Policy, Env & Kill Switch | `PolicyDecision`, `PolicyConfig`, `env_allowlist`, `RolePolicy`, `ToolHardeningRule`, `CommandGuardConfig`, `PolicyConfig::from_yaml_str`, `PolicyConfig::evaluate_access`, `PolicyConfig::prune_tools_list`, `SAFE_DEFAULT_ENV_VARS`, `apply_child_env_isolation`, `capbolt_home_dir`, `capbolt_approval_dir`, `check_kill_switch` |
| `crates/capbolt-core/src/lockfile.rs` | L2 — Schema Pinning & Handshake | `Lockfile`, `LockfileError`, `hash_tool_definition`, `Lockfile::pin_tool`, `Lockfile::pin_tools`, `Lockfile::verify_tool`, `Lockfile::verify_digest`, `Lockfile::from_json_str`, `read_tools_list_response`, `probe_upstream_tools` |
| `crates/capbolt-core/src/hardening.rs` | L3 — Input Hardening | `HardeningError`, `ALLOWED_SQL_FUNCTIONS`, `validate_tool_args`, `validate_tool_args_lexical`, `validate_path_jail`, `validate_path_jail_lexical`, `validate_sql_read_only`, `validate_ssrf_url`, `validate_command_argv` |
| `crates/capbolt-core/src/hitl.rs` | L4 — Two-Process HITL | `ApprovalChallenge`, `ApprovalChallenge::format_raw_review`, `ApprovalDecisionRecord`, `ApprovalGrant`, `HitlError`, `HitlManager::create_challenge`, `HitlManager::approve`, `HitlManager::verify_and_consume`, `verify_binding`, `PendingApprovalStore::save_pending`, `PendingApprovalStore::load_pending`, `PendingApprovalStore::list_pending`, `PendingApprovalStore::approve_id_in_dir`, `PendingApprovalStore::deny_id_in_dir`, `PendingApprovalStore::take_decision` |
| `crates/capbolt-core/src/redactor.rs` | L5 — Secret, Display & stderr Scrub | `REDACTED`, `SecretRedactor`, `SecretRedactor::redact_str`, `SecretRedactor::redact_json_in_place`, `sanitize_display_text`, `sanitize_json_display_in_place`, `count_display_anomalies`, `neutralize_spoofed_banners`, `sanitize_upstream_stderr_line` |
| `crates/capbolt-core/src/audit.rs` | L6 — Signed Audit Chain & SARIF | `GENESIS_HASH`, `AuditEventInput`, `AuditRecord`, `AuditRecord::signer_key_id`, `AuditRecord::signature`, `AuditWriter::spawn`, `AuditWriter::spawn_with_signer`, `AuditWriter::log_non_blocking`, `AuditWriter::flush`, `AuditVerifyReport`, `AuditVerifyReport::signed_entries`, `AuditVerifyError`, `verify_audit_log`, `verify_audit_log_with_key`, `export_audit_sarif` |
| `crates/capbolt-core/src/signing.rs` | L6 — Ed25519 Keypair & Signatures | `AuditSigner`, `PRIVATE_KEY_FILENAME`, `PUBLIC_KEY_FILENAME`, `compute_key_id`, `key_id_from_pubkey_hex`, `load_pubkey_hex`, `verify_entry_signature` |
| `crates/capbolt-core/src/proxy.rs` | L7 — Concurrent `stdio` Proxy | `GateVerdict`, `SecurityGate`, `SecurityGate::new_with_approval_dir`, `SecurityGate::signer_key_id`, `SecurityGate::filter_tools_list_response`, `SecurityGate::filter_tools_list_response_page`, `SecurityGate::invalidate_verified_tools`, `SecurityGate::evaluate_tool_call`, `SecurityGate::redact_upstream_response`, `run_stdio_proxy`, `proxy_loop`, `wait_for_two_process_approval` |
| `crates/capbolt-core/src/pure_eval.rs` | Pure WASM/SDK Evaluators | `PureGateResult`, `RedactResult`, `FilterToolsListResult`, `evaluate_pure_gate`, `redact_and_sanitize_json`, `check_raw_frame`, `hash_tool_json`, `filter_tools_list_pure` |
| `crates/capbolt-core/src/doctor.rs` | Offline Posture Scanner | `Severity`, `DoctorFinding`, `DoctorOptions`, `DoctorReport`, `doctor_has_high_or_critical`, `run_doctor`, `render_doctor_human`, `render_doctor_json`, `render_doctor_sarif` |
| `crates/capbolt-core/src/clients.rs` | Client Config Wrapper | `McpClient`, `McpClient::display_name`, `resolve_capbolt_bin`, `absolutize_path`, `discover_client_configs`, `wrap_client_config`, `wrap_client_config_with_options`, `is_capbolt_command`, `unwrap_client_config` |
| `crates/capbolt-core/src/demo.rs` | Showcase & Mock Server | `mock_tools`, `run_embedded_mock_server`, `run_demo` |
| `crates/capbolt-core/src/bench.rs` | Latency Harness | `BenchStats`, `run_benchmark` |
| `crates/capbolt-wasm/src/lib.rs` | WASM Bindings (`wasm-bindgen`) | `evaluate_tool_call`, `redact_json`, `filter_tools_list`, `hash_tool`, `version` |

Note: `crates/capbolt-wasm/src/lib.rs` also exports the WASM wrapper around `check_raw_frame` for raw JSON frame admission checks.

## 3. Exact CLI Reference

```bash
capbolt proxy --policy <POLICY> [--role <ROLE>] [--lock <LOCK>] [--audit <AUDIT>] [--base-dir <DIR>] -- <UPSTREAM>...
capbolt demo
capbolt doctor [--dir <DIR>] [--audit <AUDIT>] [--json] [--sarif] [--strict]
capbolt init (--client <claude-desktop|claude-code|cursor|vscode> | --auto) --policy <POLICY> [--role <ROLE>] [--lock <LOCK>] [--audit <AUDIT>] [--config <PATH>]
capbolt unwrap --client <claude-desktop|claude-code|cursor|vscode> [--config <PATH>]
capbolt lock [--out <PATH>] -- <UPSTREAM>...
capbolt approve <CHALLENGE_ID> [--yes]
capbolt deny <CHALLENGE_ID>
capbolt watch [--once]
capbolt keygen [--out-dir <DIR>]
capbolt kill --on | --off
capbolt audit verify <PATH> [--pubkey <PATH_OR_HEX>]
capbolt audit sarif <PATH> [--out <OUT>]
capbolt bench [--iterations <N>]
```

## 4. Verification Commands

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
python3 scripts/check-docs-symbols.py
cargo test --all-targets
cargo check -p capbolt-core --no-default-features --target wasm32-unknown-unknown
cargo build --release
./target/release/capbolt demo
./target/release/capbolt doctor --json
./target/release/capbolt bench --iterations 500
```

Cross-language conformance vectors live in `tests/conformance/vectors.json` (53 vectors: 8 `admission`, 34 `evaluate`, 9 `redact`, 2 `tools_list`), exercised by `tests/conformance.rs`, `bindings/python/tests/test_conformance.py`, and `bindings/typescript/tests/conformance.test.mjs`.

## 5. Policy YAML Schema Reference

Canonical template: `examples/policy.yaml` (strict `#[serde(deny_unknown_fields)]` parsing via `PolicyConfig` in `crates/capbolt-core/src/policy.rs`):

- `version`: string (e.g., `"1.0"`)
- `default_decision`: `"deny"` (enforced)
- `hitl_ttl_seconds`: integer seconds (default `120`)
- `env_allowlist`: `[string]` (extra env var names forwarded beyond `SAFE_DEFAULT_ENV_VARS`; default `[]`)
- `roles.<role>`: `allowed_tools: [string]`, `require_approval: [string]`, `denied_tools: [string]`
- `tools.<tool_name>.path_jail`: `{ arg: string, root: string }`
- `tools.<tool_name>.sql_read_only`: `{ arg: string }` (`ALLOWED_SQL_FUNCTIONS` allowlist; blocks `FROM` table functions, `EXPLAIN ANALYZE`, nested `FOR UPDATE` / `SELECT INTO`; always pair with a read-only DB user)
- `tools.<tool_name>.ssrf_guard`: `{ arg: string, allowed_domains: [string] }`
- `tools.<tool_name>.command_guard`: `{ arg: string, allowed_argv: [[string, ...]] }` (exact arrays only; free-form strings rejected)
