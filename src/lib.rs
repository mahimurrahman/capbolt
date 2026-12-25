#![forbid(unsafe_code)]

//! `capbolt` — Small, deterministic, fail-closed MCP runtime security proxy.
//!
//! Every `stdio` JSON-RPC 2.0 frame passes through 7 deterministic layers:
//! 1. Admission & anti-enumeration (`admission`)
//! 2. Access, RBAC/ABAC policy gate & SHA-256 lockfile pinning (`policy`, `lockfile`)
//! 3. Input hardening: path jail, SQL read-only AST, SSRF guard, command guard (`hardening`)
//! 4. Cryptographically bound single-use HITL approvals (`hitl`)
//! 5. Bidirectional SIMD Aho-Corasick + ASCII DFA secret redaction (`redactor`)
//! 6. Hash-chained append-only JSONL audit telemetry (`audit`)
//! 7. Transparent `stdio` subprocess proxy + kill switch (`proxy`)

pub mod admission;
pub mod audit;
pub mod bench;
pub mod clients;
pub mod demo;
pub mod hardening;
pub mod hitl;
pub mod lockfile;
pub mod policy;
pub mod proxy;
pub mod redactor;
