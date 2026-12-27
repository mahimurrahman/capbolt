## Summary
<!-- What changed and why? -->

## Security & Scope Impact
- [ ] Preserves `#![forbid(unsafe_code)]` (no `unsafe` blocks)
- [ ] Does not weaken L1–L7 guardrails, `deny_unknown_fields`, or fail-closed defaults
- [ ] Any new or changed symbols cited in `guideline/agent.md` are updated

## Verification
- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --all-targets -- -D warnings`
- [ ] `python3 scripts/check-docs-symbols.py`
- [ ] `cargo test --all-targets`
- [ ] `cargo check -p capbolt-core --no-default-features --target wasm32-unknown-unknown`
