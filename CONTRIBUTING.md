# Contributing to capbolt

Thank you for your interest in contributing to **capbolt**. Every change must preserve our core design contract: **small, deterministic, fail-closed, auditable, and zero-bloat**.

## Non-Negotiable Engineering Invariants

Before opening a pull request, verify that your change satisfies all six invariants:

1. **Zero `unsafe` Code:** `#![forbid(unsafe_code)]` is enforced at the crate root (`src/lib.rs` and `src/main.rs`). Do not introduce `unsafe` dependencies when a safe Rust alternative exists (for example, we use `serde-saphyr` rather than C-backed `unsafe-libyaml`).
2. **Fail-Closed Everywhere:** Any parse error, missing file, unknown role, unpinned or mutated tool schema, malformed SQL AST, or unreadable kill switch must deny the request immediately.
3. **Anti-Enumeration Uniform Errors:** Denied `tools/call` responses returned to the AI model must emit only `"Tool call denied by capbolt policy (ref: <audit_id>)"`. Diagnostic details belong exclusively in the local audit log and `stderr`.
4. **Strict `stdio` Discipline:** During `capbolt proxy`, `stdout` is reserved exclusively for JSON-RPC 2.0 frames. Route all logs, warnings, and HITL prompts to `stderr`.
5. **Sub-Millisecond Hot Path:** Keep blocking disk I/O out of the request path, keep SIMD `aho-corasick` prefiltering ahead of `.unicode(false)` ASCII regexes, and enqueue audit records non-blockingly over the bounded `mpsc` channel.
6. **Zero Feature Bloat:** Do not add web dashboards, Streamable HTTP servers, SQLite databases, OpenTelemetry exporters, or LLM-in-the-loop guardrails to the core binary.

## Local Development Workflow

```bash
# 1. Check formatting
cargo fmt --all -- --check

# 2. Run strict lints
cargo clippy --all-targets -- -D warnings

# 3. Run all unit and adversarial security tests
cargo test --all-targets

# 4. Build release binary and verify live demo + benchmark
cargo build --release
./target/release/capbolt demo
./target/release/capbolt bench --iterations 500
```

## Adding Security Tests

Every bug fix or new guard in Layers 1–6 must include a deterministic regression test in `tests/adversarial.rs` that proves:

- The attack payload is blocked fail-closed.
- The external error returned to the agent matches the uniform anti-enumeration format.
- The audit log records the event without leaking raw secrets and passes `capbolt audit verify`.

## Pull Request Checklist

- [ ] `cargo fmt --all -- --check` passes cleanly.
- [ ] `cargo clippy --all-targets -- -D warnings` passes with zero warnings.
- [ ] `cargo test --all-targets` passes 100%.
- [ ] `./target/release/capbolt demo` exits with status `0`.
- [ ] Documentation (`README.md`, `guideline/agent.md`, `guideline/human.md`) is updated if CLI flags, policy schema, or security layers changed.
