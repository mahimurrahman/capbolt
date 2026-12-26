//! Pure, Zero-OS Deterministic Evaluators (shared by WASM, Python, TypeScript, and CLI tests).
//!
//! Compiles cleanly with `--no-default-features` on `wasm32-unknown-unknown` using the exact same
//! Layer 1 (`admission`), Layer 2 (`policy`, `lockfile`), Layer 3 (`hardening`), and Layer 5
//! (`redactor`) engines as the native `stdio` proxy.

use crate::admission::{admit_frame, canonicalize_jcs, sha256_hex, uniform_deny_message};
use crate::hardening::validate_tool_args_lexical;
use crate::lockfile::{Lockfile, hash_tool_definition};
use crate::policy::{PolicyConfig, PolicyDecision};
use crate::redactor::{SecretRedactor, sanitize_json_display_in_place};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const PURE_EVAL_AUDIT_REF: &str = "cb-eval";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PureGateResult {
    pub verdict: String,
    pub rule_id: String,
    pub external_message: String,
    pub internal_reason: String,
    pub schema_hash: Option<String>,
    pub args_sha256: String,
    pub layer: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactResult {
    pub ok: bool,
    pub output: String,
    pub redacted_rules: Vec<String>,
    pub display_sanitized: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FilterToolsListResult {
    pub ok: bool,
    pub pruned: usize,
    pub quarantined: Vec<String>,
    pub response: Value,
}

/// Evaluate a tool call purely in memory through Layers 1, 2 (lockfile pin + RBAC), 3 (lexical hardening),
/// and 4 (`REQUIRE_APPROVAL` verdict) without filesystem, clock, or subprocess access.
pub fn evaluate_pure_gate(
    policy_yaml: &str,
    lock_json: Option<&str>,
    role: &str,
    tool_name: &str,
    args_json: &str,
) -> PureGateResult {
    let raw_sha = sha256_hex(args_json);

    // Layer 1: Admission & duplicate-key / null-byte / depth / size guard
    let args_val = match admit_frame(args_json.as_bytes()) {
        Ok(v) => v,
        Err(err) => {
            return PureGateResult {
                verdict: "DENY".to_string(),
                rule_id: "ADMISSION_DENY".to_string(),
                external_message: uniform_deny_message(PURE_EVAL_AUDIT_REF),
                internal_reason: err.to_string(),
                schema_hash: None,
                args_sha256: raw_sha,
                layer: "L1_ADMISSION".to_string(),
            };
        }
    };

    let args_sha256 = sha256_hex(&canonicalize_jcs(&args_val));

    // Layer 2: Policy YAML parse (strict deny_unknown_fields + fail-closed default)
    let policy = match PolicyConfig::from_yaml_str(policy_yaml) {
        Ok(p) => p,
        Err(err) => {
            return PureGateResult {
                verdict: "DENY".to_string(),
                rule_id: "POLICY_PARSE_ERROR".to_string(),
                external_message: uniform_deny_message(PURE_EVAL_AUDIT_REF),
                internal_reason: err,
                schema_hash: None,
                args_sha256,
                layer: "L2_POLICY".to_string(),
            };
        }
    };

    // Layer 2: Optional lockfile pin check
    let schema_hash = match lock_json.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw_lock) => match Lockfile::from_json_str(raw_lock) {
            Ok(lf) => match lf.pins.get(tool_name) {
                Some(pin) => Some(pin.clone()),
                None => {
                    return PureGateResult {
                        verdict: "DENY".to_string(),
                        rule_id: "SCHEMA_RUG_PULL".to_string(),
                        external_message: uniform_deny_message(PURE_EVAL_AUDIT_REF),
                        internal_reason: format!(
                            "tool '{tool_name}' is not pinned in capbolt.lock"
                        ),
                        schema_hash: None,
                        args_sha256,
                        layer: "L2_LOCKFILE".to_string(),
                    };
                }
            },
            Err(err) => {
                return PureGateResult {
                    verdict: "DENY".to_string(),
                    rule_id: "LOCKFILE_PARSE_ERROR".to_string(),
                    external_message: uniform_deny_message(PURE_EVAL_AUDIT_REF),
                    internal_reason: err.to_string(),
                    schema_hash: None,
                    args_sha256,
                    layer: "L2_LOCKFILE".to_string(),
                };
            }
        },
        None => None,
    };

    // Layer 2: RBAC evaluation
    let outcome = policy.evaluate_access(role, tool_name);
    if outcome.decision == PolicyDecision::Deny {
        return PureGateResult {
            verdict: "DENY".to_string(),
            rule_id: outcome.rule_id.to_string(),
            external_message: uniform_deny_message(PURE_EVAL_AUDIT_REF),
            internal_reason: outcome.internal_reason,
            schema_hash,
            args_sha256,
            layer: "L2_POLICY".to_string(),
        };
    }

    // Layer 3: Input hardening (lexical path jail, SQL AST allowlist, SSRF guard, exact-argv)
    if let Some(rule) = policy.tools.get(tool_name)
        && let Err(err) = validate_tool_args_lexical(rule, &args_val)
    {
        return PureGateResult {
            verdict: "DENY".to_string(),
            rule_id: "INPUT_HARDENING_DENY".to_string(),
            external_message: uniform_deny_message(PURE_EVAL_AUDIT_REF),
            internal_reason: err.to_string(),
            schema_hash,
            args_sha256,
            layer: "L3_HARDENING".to_string(),
        };
    }

    // Layer 4: HITL requirement verdict
    if outcome.decision == PolicyDecision::RequireApproval {
        return PureGateResult {
            verdict: "REQUIRE_APPROVAL".to_string(),
            rule_id: "HITL_REQUIRED".to_string(),
            external_message: String::new(),
            internal_reason: outcome.internal_reason,
            schema_hash,
            args_sha256,
            layer: "L4_HITL".to_string(),
        };
    }

    PureGateResult {
        verdict: "ALLOW".to_string(),
        rule_id: outcome.rule_id.to_string(),
        external_message: String::new(),
        internal_reason: outcome.internal_reason,
        schema_hash,
        args_sha256,
        layer: "L2_POLICY".to_string(),
    }
}

/// Sanitize ANSI/Unicode bidi/tag chars BEFORE running Layer 5 Aho-Corasick + ASCII DFA secret redaction.
pub fn redact_and_sanitize_json(raw_json: &str) -> Result<RedactResult, String> {
    let mut val: Value =
        serde_json::from_str(raw_json).map_err(|e| format!("invalid JSON: {e}"))?;
    let display_sanitized = sanitize_json_display_in_place(&mut val);
    let redactor = SecretRedactor::new();
    let redacted_rules = redactor
        .redact_json_in_place(&mut val)
        .into_iter()
        .map(String::from)
        .collect();
    let output = serde_json::to_string(&val).map_err(|e| e.to_string())?;
    Ok(RedactResult {
        ok: true,
        output,
        redacted_rules,
        display_sanitized,
    })
}

/// Run Layer 1 frame admission checks (`admit_frame`) on a raw JSON string.
pub fn check_raw_frame(raw: &str) -> Result<(), String> {
    admit_frame(raw.as_bytes())
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// Compute `(name, sha256-jcs)` for a raw JSON tool definition string.
pub fn hash_tool_json(tool_json: &str) -> Result<(String, String), String> {
    let val: Value = serde_json::from_str(tool_json).map_err(|e| format!("invalid JSON: {e}"))?;
    hash_tool_definition(&val).map_err(|e| e.to_string())
}

pub(crate) struct FilteredToolsOutcome {
    pub pruned: usize,
    pub quarantined: Vec<String>,
    #[cfg_attr(not(feature = "os"), allow(dead_code))]
    pub verified_entries: Vec<(String, String)>,
    #[cfg_attr(not(feature = "os"), allow(dead_code))]
    pub failed_entries: Vec<(String, String)>,
}

/// Shared helper filtering a `tools/list` response in place: hashes raw tool definitions,
/// quarantines mutated/unpinned tools against `lockfile`, and prunes unauthorized tools for `role`.
pub(crate) fn filter_tools_array_in_place(
    policy: &PolicyConfig,
    lockfile: Option<&Lockfile>,
    role: &str,
    response: &mut Value,
) -> FilteredToolsOutcome {
    let mut quarantined: Vec<String> = Vec::new();
    let mut verified_entries: Vec<(String, String)> = Vec::new();
    let mut failed_entries: Vec<(String, String)> = Vec::new();

    if let Some(tools_arr) = response
        .get_mut("result")
        .and_then(|r| r.get_mut("tools"))
        .and_then(Value::as_array_mut)
    {
        tools_arr.retain(|tool| {
            let Ok((name, digest)) = hash_tool_definition(tool) else {
                return false;
            };
            if let Some(lf) = lockfile
                && lf.verify_tool(tool).is_err()
            {
                failed_entries.push((name.clone(), digest));
                quarantined.push(name);
                return false;
            }
            verified_entries.push((name, digest));
            true
        });
    }

    let pruned = policy.prune_tools_list(role, response);
    FilteredToolsOutcome {
        pruned,
        quarantined,
        verified_entries,
        failed_entries,
    }
}

/// Filter a `tools/list` JSON-RPC response purely in memory against `policy_yaml` and optional `lock_json`.
pub fn filter_tools_list_pure(
    policy_yaml: &str,
    lock_json: Option<&str>,
    role: &str,
    response_json: &str,
) -> Result<FilterToolsListResult, String> {
    let policy = PolicyConfig::from_yaml_str(policy_yaml)?;
    let lockfile = match lock_json.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => Some(Lockfile::from_json_str(raw).map_err(|e| e.to_string())?),
        None => None,
    };
    let mut response: Value =
        serde_json::from_str(response_json).map_err(|e| format!("invalid JSON: {e}"))?;
    let outcome = filter_tools_array_in_place(&policy, lockfile.as_ref(), role, &mut response);
    Ok(FilterToolsListResult {
        ok: true,
        pruned: outcome.pruned,
        quarantined: outcome.quarantined,
        response,
    })
}
