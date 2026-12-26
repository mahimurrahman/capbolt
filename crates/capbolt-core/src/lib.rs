#![forbid(unsafe_code)]

//! `capbolt-core` — Deterministic, default-deny MCP security engine in safe Rust.
//!
//! With `--no-default-features`, this crate compiles cleanly for `wasm32-unknown-unknown`
//! exposing the pure evaluators (`admission`, `policy`, `lockfile`, `hardening`, `redactor`,
//! and `pure_eval`) with zero OS dependencies.

pub mod admission;
pub mod hardening;
pub mod lockfile;
pub mod policy;
pub mod pure_eval;
pub mod redactor;

#[cfg(feature = "os")]
pub mod audit;
#[cfg(feature = "os")]
pub mod bench;
#[cfg(feature = "os")]
pub mod clients;
#[cfg(feature = "os")]
pub mod demo;
#[cfg(feature = "os")]
pub mod doctor;
#[cfg(feature = "os")]
pub mod hitl;
#[cfg(feature = "os")]
pub mod proxy;
#[cfg(feature = "os")]
pub mod signing;
