#![forbid(unsafe_code)]

//! `capbolt` — Deterministic, default-deny MCP `stdio` security proxy.
//!
//! Every `stdio` JSON-RPC 2.0 frame passes through 7 deterministic layers implemented
//! in [`capbolt_core`]:
//! 1. Admission & anti-enumeration (`admission`)
//! 2. Access, RBAC/ABAC policy gate & SHA-256 lockfile pinning (`policy`, `lockfile`)
//! 3. Input hardening: path jail, SQL allowlist AST, SSRF guard, exact-argv command guard (`hardening`)
//! 4. Cryptographically bound two-process single-use HITL approvals (`hitl`)
//! 5. Bidirectional SIMD Aho-Corasick + ASCII DFA secret redaction (`redactor`)
//! 6. Ed25519-signed hash-chained append-only JSONL audit telemetry & SARIF 2.1.0 export (`audit`, `signing`)
//! 7. Concurrent bidirectional `stdio` subprocess proxy + kill switch (`proxy`)

pub use capbolt_core::*;
