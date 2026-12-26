# Contributing to capbolt

Thank you for contributing to **capbolt**. Every change must preserve our core design contract: **small, deterministic, fail-closed, auditable, and zero-bloat**.

## Workspace Layout

- `crates/capbolt-core/` — Pure safe-Rust security engine (`#![forbid(unsafe_code)]`; `--no-default-features` compiles for `wasm32-unknown-unknown`).
- `crates/capbolt-wasm/` — `wasm-bindgen` evaluator bundle emitting web ESM assets to `site/wasm/`.
- `src/` — Root `capbolt` crate (`lib.rs` re-exporting `capbolt_core::*`) and CLI binary (`main.rs`).
- `bindings/python/` — Standalone PyO3/maturin native Python SDK (`capbolt`).
- `bindings/node/` & `bindings/typescript/` — Standalone `napi-rs` native addon + zero-dependency dual-backend ESM TypeScript SDK (`capbolt`).
- `tests/` — Integration tests (`adversarial.rs`, `security_fixes.rs`, `conformance.rs`) and shared cross-language vectors (`tests/conformance/vectors.json`).

## Non-Negotiable Engineering Invariants

1. **Zero `unsafe` Code:** `#![forbid(unsafe_code)]` is enforced across `crates/capbolt-core/src/lib.rs`, `src/lib.rs`, and `src/main.rs`. Do not introduce `unsafe` dependencies when a safe Rust alternative exists (e.g., `serde-saphyr` instead of C-backed `unsafe-libyaml`, `ed25519-dalek` instead of OpenSSL).
2. **Default-Deny Semantics:** Any parse error, missing file, unknown role, unverified/mutated tool schema, unallowlisted SQL function, non-exact `argv`, non-TTY HITL approval without `--yes`, or unreadable kill switch must deny the request.
3. **Anti-Enumeration Uniform Errors:** Denied `tools/call` responses returned to the AI model must emit only `"Tool call denied by capbolt policy (ref: <audit_id>)"`. Diagnostic details belong exclusively in the local audit log and sanitized `stderr`.
4. **Strict `stdio` Discipline:** During `capbolt proxy`, `stdout` is reserved exclusively for JSON-RPC 2.0 frames. Route all logs, warnings, `[upstream stderr]` lines, and HITL prompts to `stderr`.
5. **Verified Docs & Shared Vectors:** Any symbol cited in `guideline/agent.md` must pass `python3 scripts/check-docs-symbols.py`. Pure evaluator changes must keep all vectors in `tests/conformance/vectors.json` passing across Rust, Python, Node native, and WASM.
6. **Zero Feature Bloat:** Do not add web dashboards, Streamable HTTP servers, SQLite databases, OpenTelemetry exporters, or LLM-in-the-loop guardrails to the core binary.

## Local Development Workflow

```bash
# 1. Core Rust workspace checks
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
python3 scripts/check-docs-symbols.py
cargo test --all-targets
cargo check -p capbolt-core --no-default-features --target wasm32-unknown-unknown

# 2. Build release binary & smoke-test CLI
cargo build --release
./target/release/capbolt demo
./target/release/capbolt doctor --json
./target/release/capbolt bench --iterations 500

# 3. Python SDK conformance (bindings/python)
maturin develop --manifest-path bindings/python/Cargo.toml
pytest bindings/python/tests -v

# 4. Node native + WASM TypeScript SDK conformance (bindings/node & bindings/typescript)
cargo build --release --manifest-path bindings/node/Cargo.toml
wasm-bindgen --target nodejs --out-dir bindings/typescript/wasm target/wasm32-unknown-unknown/release/capbolt_wasm.wasm
node --test bindings/typescript/tests/conformance.test.mjs
```

## Adding Security Tests

Every bug fix or new guard in Layers 1–7 must include a deterministic regression test in `tests/security_fixes.rs` or `tests/adversarial.rs` (and, for pure L1/L2/L3/L5 changes, a vector in `tests/conformance/vectors.json`) proving:

- The attack payload is blocked fail-closed.
- The external error returned to the agent matches the uniform anti-enumeration format.
- The audit log records the event without leaking raw secrets and passes `capbolt audit verify`.

## Pull Request Checklist

- [ ] `cargo fmt --all -- --check` passes cleanly.
- [ ] `cargo clippy --all-targets -- -D warnings` passes with zero warnings.
- [ ] `python3 scripts/check-docs-symbols.py` exits `0`.
- [ ] `cargo test --all-targets` passes 100% (plus Python & TypeScript conformance suites if pure evaluators or SDKs changed).
- [ ] `cargo check -p capbolt-core --no-default-features --target wasm32-unknown-unknown` passes cleanly.
- [ ] `./target/release/capbolt demo` and `./target/release/capbolt doctor --json` exit with status `0`.
- [ ] Documentation (`README.md`, `guideline/agent.md`, `guideline/human.md`) is updated if CLI flags, policy schema, or security layers changed.
