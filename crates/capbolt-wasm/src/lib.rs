//! WebAssembly bindings exposing CapBolt's real Rust L1/L2/L3/L4/L5 evaluators.

use capbolt_core::pure_eval::{
    check_raw_frame, evaluate_pure_gate, filter_tools_list_pure, hash_tool_json,
    redact_and_sanitize_json,
};
use serde_json::json;
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
pub fn evaluate_tool_call(
    policy_yaml: &str,
    lock_json: &str,
    role: &str,
    tool_name: &str,
    args_json: &str,
) -> String {
    let lock_opt = if lock_json.trim().is_empty() {
        None
    } else {
        Some(lock_json)
    };
    let res = evaluate_pure_gate(policy_yaml, lock_opt, role, tool_name, args_json);
    serde_json::to_string(&res).unwrap_or_else(|e| {
        json!({
            "verdict": "DENY",
            "rule_id": "SERIALIZE_ERROR",
            "external_message": "Tool call denied by capbolt policy (ref: cb-eval)",
            "internal_reason": e.to_string(),
            "schema_hash": null,
            "args_sha256": "",
            "layer": "L1_ADMISSION"
        })
        .to_string()
    })
}

#[wasm_bindgen]
pub fn redact_json(raw_json: &str) -> String {
    match redact_and_sanitize_json(raw_json) {
        Ok(res) => serde_json::to_string(&res).unwrap_or_else(|e| {
            json!({
                "ok": false,
                "output": "",
                "redacted_rules": [],
                "display_sanitized": 0,
                "error": e.to_string()
            })
            .to_string()
        }),
        Err(err) => json!({
            "ok": false,
            "output": "",
            "redacted_rules": [],
            "display_sanitized": 0,
            "error": err
        })
        .to_string(),
    }
}

#[wasm_bindgen]
pub fn admit_json_frame(raw_json: &str) -> String {
    match check_raw_frame(raw_json) {
        Ok(()) => json!({ "ok": true, "error": null }).to_string(),
        Err(err) => json!({ "ok": false, "error": err }).to_string(),
    }
}

#[wasm_bindgen]
pub fn filter_tools_list(
    policy_yaml: &str,
    lock_json: &str,
    role: &str,
    response_json: &str,
) -> String {
    let lock_opt = if lock_json.trim().is_empty() {
        None
    } else {
        Some(lock_json)
    };
    match filter_tools_list_pure(policy_yaml, lock_opt, role, response_json) {
        Ok(res) => serde_json::to_string(&res).unwrap_or_else(|e| {
            json!({
                "ok": false,
                "pruned": 0,
                "quarantined": [],
                "response": null,
                "error": e.to_string()
            })
            .to_string()
        }),
        Err(err) => json!({
            "ok": false,
            "pruned": 0,
            "quarantined": [],
            "response": null,
            "error": err
        })
        .to_string(),
    }
}

#[wasm_bindgen]
pub fn hash_tool(tool_json: &str) -> String {
    match hash_tool_json(tool_json) {
        Ok((name, sha256)) => json!({
            "ok": true,
            "name": name,
            "sha256": sha256,
            "error": null
        })
        .to_string(),
        Err(err) => json!({
            "ok": false,
            "name": null,
            "sha256": null,
            "error": err
        })
        .to_string(),
    }
}

#[wasm_bindgen]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}
