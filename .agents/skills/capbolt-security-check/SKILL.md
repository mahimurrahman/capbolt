---
name: capbolt-security-check
description: >-
  Runs CapBolt's MCP Rust proxy security and regression checklist before
  merging or tagging a release. Use when modifying src/*.rs, examples/policy.yaml,
  tests/, or preparing a new CapBolt release.
---

# CapBolt Security Checklist

Verify every invariant below whenever changing `capbolt` core code, policy parsing, or release automation:

## Protocol & Proxy (`src/admission.rs`, `src/proxy.rs`, `src/lockfile.rs`)
1. **Bounded framing:** All line reads from client/upstream use `read_bounded_line` capped at `MAX_FRAME_BYTES + 2` before JSON parsing (no unbounded `read_until(b'\n')`).
2. **Duplicate in-flight `id` guard:** Reject duplicate JSON-RPC request IDs while pending so a second request cannot overwrite `tools/list` tracking.
3. **Filtered `tools/list` invariant:** Pinned tools never run until verified from a filtered `tools/list` response; `notifications/tools/list_changed` clears the verified cache.
4. **Raw lockfile hashing:** Hash raw un-sanitized tool definitions (including optional MCP 2025 fields `title`, `outputSchema`, `icons`, `execution`, `_meta`) before any display sanitization so adding hidden bidi/ANSI characters triggers `SCHEMA_RUG_PULL`.
5. **Clean EOF shutdown:** Drop `upstream_in` after client EOF and in-flight HITL waits drain so child processes exit cleanly without deadlocking `join()`.
6. **Strip internal metadata:** Remove `_capbolt_approval` and `_meta.capbolt_approval` before forwarding `tools/call` upstream.
7. **Linear UTF-8 scanning:** Validate at most 4 bytes per non-ASCII rune in `RawJsonScanner::scan_string`.

## Hardening, HITL & Redaction (`src/hardening.rs`, `src/hitl.rs`, `src/redactor.rs`, `src/policy.rs`)
1. **SQL AST allowlist:** Permit only unqualified functions in `ALLOWED_SQL_FUNCTIONS`, block table-valued functions in `FROM`, reject `EXPLAIN ANALYZE`, and check `FOR UPDATE`/`SELECT INTO` inside nested queries via `Visitor`.
2. **Exact-argv command guard:** Accept exact `allowed_argv` string arrays only (no free-form strings, no `/` or `\` in `argv[0]`).
3. **Strict policy parsing:** Keep `#[serde(deny_unknown_fields)]` on policy structs so YAML typos fail loudly instead of silently dropping rules.
4. **ANSI/bidi/tag sanitizer:** Apply `sanitize_display_text` to HITL `stderr` review banners and `sanitize_json_display_in_place` before secret redaction on upstream outputs.
5. **Case-insensitive secret prefilter:** Keep `AhoCorasickBuilder::new().ascii_case_insensitive(true)` aligned with regex flags (`(?i)`, `\s+`).
6. **Private atomic HITL writes:** Write pending/decision files via `OpenOptionsExt::mode(0o600)` + `create_new(true)` + atomic rename inside a `0o700` directory; consume decisions once via rename-and-remove.

## Verification Steps
Run all of these inside `capbolt`:
```bash
cargo fmt --all -- --check
RUSTFLAGS="-D warnings" cargo clippy --all-targets -- -D warnings
python3 scripts/check-docs-symbols.py
cargo test --all-targets
cargo build --release
./target/release/capbolt demo
./target/release/capbolt bench --iterations 500
```
Confirm zero `unsafe` blocks exist in `src/` (only `#![forbid(unsafe_code)]`).
