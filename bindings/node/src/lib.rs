//! Native Node.js (`napi-rs`) bindings for `capbolt-core`.

use capbolt_core::audit::{export_audit_sarif as core_export_sarif, verify_audit_log_with_key};
use capbolt_core::doctor::{
    DoctorOptions, doctor_has_high_or_critical, run_doctor as core_run_doctor,
};
use capbolt_core::lockfile::Lockfile;
use capbolt_core::policy::{PolicyConfig, capbolt_approval_dir, capbolt_home_dir};
use capbolt_core::proxy::{GateVerdict, SecurityGate};
use capbolt_core::pure_eval::{
    check_raw_frame, evaluate_pure_gate, filter_tools_list_pure as core_filter_tools_list_pure,
    hash_tool_json as core_hash_tool_json, redact_and_sanitize_json,
};
use capbolt_core::redactor::sanitize_json_display_in_place;
use capbolt_core::signing::{AuditSigner, load_pubkey_hex};
use napi::bindgen_prelude::{Error, Result};
use napi_derive::napi;
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

fn to_napi_err(msg: impl Into<String>) -> Error {
    Error::from_reason(msg.into())
}

fn opt_non_empty(val: Option<String>) -> Option<String> {
    val.and_then(|s| {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    })
}

#[napi(object)]
pub struct NativeVerdict {
    pub allowed: bool,
    pub requires_approval: bool,
    pub decision: String,
    pub audit_id: String,
    pub rule_id: String,
    pub external_message: String,
    pub internal_reason: String,
    pub schema_hash: Option<String>,
    pub latency_us: f64,
    pub challenge_id: Option<String>,
    pub raw_review: Option<String>,
}

#[napi(object)]
pub struct NativePureGateResult {
    pub verdict: String,
    pub rule_id: String,
    pub external_message: String,
    pub internal_reason: String,
    pub schema_hash: Option<String>,
    pub args_sha256: String,
    pub layer: String,
}

#[napi(object)]
pub struct NativeRedactResult {
    pub output: String,
    pub redacted_rules: Vec<String>,
    pub display_sanitized: u32,
}

#[napi(object)]
pub struct NativeFilterToolsListResult {
    pub pruned: u32,
    pub quarantined: Vec<String>,
    pub response_json: String,
}

#[napi(object)]
pub struct NativeAuditVerifyReport {
    pub entries_checked: f64,
    pub signed_entries: f64,
    pub head_hash: String,
}

#[napi(object)]
pub struct NativeKeypair {
    pub key_id: String,
    pub private_key_path: String,
    pub public_key_path: String,
    pub public_key_hex: String,
}

#[napi]
pub struct NativeGate {
    inner: SecurityGate,
}

#[napi]
impl NativeGate {
    #[napi(factory)]
    pub fn from_files(
        policy: String,
        role: String,
        lock: Option<String>,
        audit: Option<String>,
        base_dir: Option<String>,
        approval_dir: Option<String>,
    ) -> Result<Self> {
        let policy_cfg = PolicyConfig::load_from_path(Path::new(&policy)).map_err(to_napi_err)?;
        let lockfile = match opt_non_empty(lock) {
            Some(lp) => {
                Some(Lockfile::load(Path::new(&lp)).map_err(|e| to_napi_err(e.to_string()))?)
            }
            None => None,
        };
        let base = resolve_base_dir(base_dir)?;
        let audit_path =
            PathBuf::from(opt_non_empty(audit).unwrap_or_else(|| "audit.jsonl".into()));
        let approval = opt_non_empty(approval_dir)
            .map(PathBuf::from)
            .unwrap_or_else(capbolt_approval_dir);
        let gate = SecurityGate::new_with_approval_dir(
            policy_cfg,
            role,
            base,
            capbolt_home_dir(),
            approval,
            lockfile,
            audit_path,
        )
        .map_err(to_napi_err)?;
        Ok(Self { inner: gate })
    }

    #[napi(factory)]
    pub fn from_yaml(
        policy_yaml: String,
        role: String,
        lock_json: Option<String>,
        audit: Option<String>,
        base_dir: Option<String>,
        approval_dir: Option<String>,
    ) -> Result<Self> {
        let policy_cfg = PolicyConfig::from_yaml_str(&policy_yaml).map_err(to_napi_err)?;
        let lockfile = match opt_non_empty(lock_json) {
            Some(raw) => {
                Some(Lockfile::from_json_str(&raw).map_err(|e| to_napi_err(e.to_string()))?)
            }
            None => None,
        };
        let base = resolve_base_dir(base_dir)?;
        let audit_path =
            PathBuf::from(opt_non_empty(audit).unwrap_or_else(|| "audit.jsonl".into()));
        let approval = opt_non_empty(approval_dir)
            .map(PathBuf::from)
            .unwrap_or_else(capbolt_approval_dir);
        let gate = SecurityGate::new_with_approval_dir(
            policy_cfg,
            role,
            base,
            capbolt_home_dir(),
            approval,
            lockfile,
            audit_path,
        )
        .map_err(to_napi_err)?;
        Ok(Self { inner: gate })
    }

    #[napi]
    pub fn evaluate(
        &self,
        tool_name: String,
        args_json: String,
        approval_token: Option<String>,
        live_tool_def_json: Option<String>,
    ) -> Result<NativeVerdict> {
        let t0 = Instant::now();
        let args: Value = serde_json::from_str(&args_json)
            .map_err(|e| to_napi_err(format!("invalid args JSON: {e}")))?;
        let live_def: Option<Value> = match opt_non_empty(live_tool_def_json) {
            Some(raw) => Some(
                serde_json::from_str(&raw)
                    .map_err(|e| to_napi_err(format!("invalid liveToolDef JSON: {e}")))?,
            ),
            None => None,
        };
        let token = opt_non_empty(approval_token);
        let verdict =
            self.inner
                .evaluate_tool_call(&tool_name, &args, token.as_deref(), live_def.as_ref());
        let fallback_latency = t0.elapsed().as_micros() as f64;

        Ok(match verdict {
            GateVerdict::Allow {
                audit_id,
                schema_hash,
                latency_us,
            } => NativeVerdict {
                allowed: true,
                requires_approval: false,
                decision: "ALLOW".to_string(),
                audit_id,
                rule_id: "ALLOW".to_string(),
                external_message: String::new(),
                internal_reason: "permitted by capbolt gate".to_string(),
                schema_hash,
                latency_us: latency_us as f64,
                challenge_id: None,
                raw_review: None,
            },
            GateVerdict::Deny {
                audit_id,
                rule_id,
                external_message,
                internal_reason,
            } => NativeVerdict {
                allowed: false,
                requires_approval: false,
                decision: "DENY".to_string(),
                audit_id,
                rule_id: rule_id.to_string(),
                external_message,
                internal_reason,
                schema_hash: None,
                latency_us: fallback_latency,
                challenge_id: None,
                raw_review: None,
            },
            GateVerdict::RequireApproval {
                audit_id,
                challenge,
            } => {
                let raw_review = challenge.format_raw_review();
                let challenge_id = challenge.challenge_id.clone();
                NativeVerdict {
                    allowed: false,
                    requires_approval: true,
                    decision: "REQUIRE_APPROVAL".to_string(),
                    audit_id: audit_id.clone(),
                    rule_id: "HITL_REQUIRED".to_string(),
                    external_message: format!(
                        "Tool call requires human approval (ref: {audit_id})"
                    ),
                    internal_reason: format!("paused for HITL challenge '{challenge_id}'"),
                    schema_hash: None,
                    latency_us: fallback_latency,
                    challenge_id: Some(challenge_id),
                    raw_review: Some(raw_review),
                }
            }
        })
    }

    #[napi]
    pub fn filter_tools_list(
        &self,
        response_json: String,
        is_paginated: Option<bool>,
    ) -> Result<NativeFilterToolsListResult> {
        let mut response: Value = serde_json::from_str(&response_json)
            .map_err(|e| to_napi_err(format!("invalid tools/list JSON: {e}")))?;
        let (pruned, quarantined) = self
            .inner
            .filter_tools_list_response_page(&mut response, is_paginated.unwrap_or(false));
        let out_json = serde_json::to_string(&response).map_err(|e| to_napi_err(e.to_string()))?;
        Ok(NativeFilterToolsListResult {
            pruned: pruned as u32,
            quarantined,
            response_json: out_json,
        })
    }

    #[napi]
    pub fn redact(&self, raw_json: String) -> Result<NativeRedactResult> {
        let mut val: Value = serde_json::from_str(&raw_json)
            .map_err(|e| to_napi_err(format!("invalid JSON: {e}")))?;
        let display_sanitized = sanitize_json_display_in_place(&mut val);
        let redacted_rules = self
            .inner
            .redactor
            .redact_json_in_place(&mut val)
            .into_iter()
            .map(String::from)
            .collect();
        let output = serde_json::to_string(&val).map_err(|e| to_napi_err(e.to_string()))?;
        Ok(NativeRedactResult {
            output,
            redacted_rules,
            display_sanitized: display_sanitized as u32,
        })
    }

    #[napi]
    pub fn invalidate_verified_tools(&self) {
        self.inner.invalidate_verified_tools();
    }

    #[napi]
    pub fn flush_audit(&self) {
        self.inner.audit.flush();
    }

    #[napi]
    pub fn signer_key_id(&self) -> Option<String> {
        self.inner.signer_key_id.clone()
    }
}

fn resolve_base_dir(base_dir: Option<String>) -> Result<PathBuf> {
    if let Some(dir) = opt_non_empty(base_dir) {
        return Ok(PathBuf::from(dir));
    }
    std::env::current_dir().map_err(|e| to_napi_err(format!("failed to resolve cwd: {e}")))
}

#[napi]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

#[napi]
pub fn admit_json_frame(raw_json: String) -> Result<()> {
    check_raw_frame(&raw_json).map_err(to_napi_err)
}

#[napi]
pub fn evaluate_pure(
    policy_yaml: String,
    lock_json: Option<String>,
    role: String,
    tool_name: String,
    args_json: String,
) -> NativePureGateResult {
    let lock_opt = opt_non_empty(lock_json);
    let res = evaluate_pure_gate(
        &policy_yaml,
        lock_opt.as_deref(),
        &role,
        &tool_name,
        &args_json,
    );
    NativePureGateResult {
        verdict: res.verdict,
        rule_id: res.rule_id,
        external_message: res.external_message,
        internal_reason: res.internal_reason,
        schema_hash: res.schema_hash,
        args_sha256: res.args_sha256,
        layer: res.layer,
    }
}

#[napi]
pub fn redact_pure(raw_json: String) -> Result<NativeRedactResult> {
    let res = redact_and_sanitize_json(&raw_json).map_err(to_napi_err)?;
    Ok(NativeRedactResult {
        output: res.output,
        redacted_rules: res.redacted_rules,
        display_sanitized: res.display_sanitized as u32,
    })
}

#[napi]
pub fn filter_tools_list_pure(
    policy_yaml: String,
    lock_json: Option<String>,
    role: String,
    response_json: String,
) -> Result<NativeFilterToolsListResult> {
    let lock_opt = opt_non_empty(lock_json);
    let res = core_filter_tools_list_pure(&policy_yaml, lock_opt.as_deref(), &role, &response_json)
        .map_err(to_napi_err)?;
    let out_json = serde_json::to_string(&res.response).map_err(|e| to_napi_err(e.to_string()))?;
    Ok(NativeFilterToolsListResult {
        pruned: res.pruned as u32,
        quarantined: res.quarantined,
        response_json: out_json,
    })
}

#[napi]
pub fn hash_tool_json(tool_json: String) -> Result<Vec<String>> {
    let (name, sha256) = core_hash_tool_json(&tool_json).map_err(to_napi_err)?;
    Ok(vec![name, sha256])
}

#[napi]
pub fn verify_audit_log(path: String, pubkey: Option<String>) -> Result<NativeAuditVerifyReport> {
    let pubkey_hex = match opt_non_empty(pubkey) {
        Some(pk) => Some(load_pubkey_hex(&pk).map_err(to_napi_err)?),
        None => None,
    };
    let report = verify_audit_log_with_key(Path::new(&path), pubkey_hex.as_deref())
        .map_err(|e| to_napi_err(e.to_string()))?;
    Ok(NativeAuditVerifyReport {
        entries_checked: report.entries_checked as f64,
        signed_entries: report.signed_entries as f64,
        head_hash: report.head_hash,
    })
}

#[napi]
pub fn export_audit_sarif(audit_path: String, out_path: Option<String>) -> Result<String> {
    let sarif = core_export_sarif(Path::new(&audit_path)).map_err(to_napi_err)?;
    let pretty = serde_json::to_string_pretty(&sarif).map_err(|e| to_napi_err(e.to_string()))?;
    if let Some(out) = opt_non_empty(out_path) {
        let p = Path::new(&out);
        if let Some(parent) = p.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| to_napi_err(e.to_string()))?;
        }
        fs::write(p, format!("{pretty}\n")).map_err(|e| to_napi_err(e.to_string()))?;
    }
    Ok(pretty)
}

#[napi]
pub fn run_doctor(
    target_dir: Option<String>,
    audit_path: Option<String>,
    capbolt_home: Option<String>,
    approval_dir: Option<String>,
    scan_client_configs: Option<bool>,
) -> Result<String> {
    let dir = match opt_non_empty(target_dir) {
        Some(d) => PathBuf::from(d),
        None => std::env::current_dir().map_err(|e| to_napi_err(e.to_string()))?,
    };
    let home = opt_non_empty(capbolt_home)
        .map(PathBuf::from)
        .unwrap_or_else(capbolt_home_dir);
    let approval = opt_non_empty(approval_dir)
        .map(PathBuf::from)
        .unwrap_or_else(capbolt_approval_dir);
    let opts = DoctorOptions {
        target_dir: dir,
        audit_path: opt_non_empty(audit_path).map(PathBuf::from),
        capbolt_home: home,
        approval_dir: approval,
        client_configs: match scan_client_configs {
            Some(false) => Some(Vec::new()),
            _ => None,
        },
    };
    let report = core_run_doctor(&opts);
    let has_high_or_critical = doctor_has_high_or_critical(&report);
    let mut val = serde_json::to_value(&report).map_err(|e| to_napi_err(e.to_string()))?;
    if let Some(obj) = val.as_object_mut() {
        obj.insert(
            "has_high_or_critical".to_string(),
            json!(has_high_or_critical),
        );
    }
    serde_json::to_string(&val).map_err(|e| to_napi_err(e.to_string()))
}

#[napi]
pub fn keygen(out_dir: Option<String>) -> Result<NativeKeypair> {
    let keys_dir = opt_non_empty(out_dir)
        .map(PathBuf::from)
        .unwrap_or_else(|| capbolt_approval_dir().join("keys"));
    let signer = AuditSigner::generate().map_err(to_napi_err)?;
    let (priv_path, pub_path) = signer.save_keypair(&keys_dir).map_err(to_napi_err)?;
    Ok(NativeKeypair {
        key_id: signer.key_id,
        private_key_path: priv_path.display().to_string(),
        public_key_path: pub_path.display().to_string(),
        public_key_hex: signer.public_key_hex,
    })
}
