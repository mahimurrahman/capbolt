//! Offline Security Posture & Config Scanner (`capbolt doctor`).
//!
//! Runs completely offline in <1s with zero network calls:
//! - Audits MCP client configs (`claude-desktop`, `claude-code` including nested
//!   `projects.<path>.mcpServers`, `cursor`, `vscode`) for unwrapped servers and
//!   plaintext secrets inside `env`, `args`, or `headers`.
//! - Scans local agent instruction files (`CLAUDE.md`, `AGENTS.md`, `.cursorrules`,
//!   `SKILL.md`, `.github/copilot-instructions.md`) for hidden ANSI escapes or
//!   Unicode bidi/tag concealment characters.
//! - Verifies `CAPBOLT_APPROVAL_DIR` isolation and Unix `0700` permissions.
//! - Checks `KILL_SWITCH` status, Ed25519 signing keypair presence/permissions,
//!   and `audit.jsonl` hash-chain integrity when present.

use crate::audit::verify_audit_log_with_key;
use crate::clients::{McpClient, absolutize_path, discover_client_configs, is_capbolt_command};
use crate::policy::check_kill_switch;
use crate::redactor::{SecretRedactor, count_display_anomalies};
use crate::signing::{PRIVATE_KEY_FILENAME, PUBLIC_KEY_FILENAME, key_id_from_pubkey_hex};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

const MAX_INSTRUCTION_FILE_BYTES: u64 = 2 * 1024 * 1024;
const INSTRUCTION_FILES: &[&str] = &[
    "CLAUDE.md",
    "AGENTS.md",
    ".cursorrules",
    "SKILL.md",
    ".github/copilot-instructions.md",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub fn sarif_level(self) -> &'static str {
        match self {
            Self::Critical | Self::High => "error",
            Self::Medium => "warning",
            Self::Low | Self::Info => "note",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorFinding {
    pub id: String,
    pub severity: Severity,
    pub category: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub message: String,
    pub remediation: String,
}

#[derive(Debug, Clone)]
pub struct DoctorOptions {
    pub target_dir: PathBuf,
    pub audit_path: Option<PathBuf>,
    pub capbolt_home: PathBuf,
    pub approval_dir: PathBuf,
    /// Optional explicit client configs for isolated testing (`None` => auto-discover defaults).
    pub client_configs: Option<Vec<(McpClient, PathBuf)>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorReport {
    pub version: String,
    pub target_dir: String,
    pub configs_scanned: usize,
    pub servers_total: usize,
    pub servers_wrapped: usize,
    pub servers_unwrapped: usize,
    pub instruction_files_scanned: usize,
    pub findings: Vec<DoctorFinding>,
}

/// Returns `true` if any finding has `High` or `Critical` severity (used by `--strict`).
pub fn doctor_has_high_or_critical(report: &DoctorReport) -> bool {
    report
        .findings
        .iter()
        .any(|f| matches!(f.severity, Severity::High | Severity::Critical))
}

/// Run all offline CapBolt security posture checks.
pub fn run_doctor(opts: &DoctorOptions) -> DoctorReport {
    let redactor = SecretRedactor::new();
    let mut findings: Vec<DoctorFinding> = Vec::new();
    let mut configs_scanned = 0usize;
    let mut servers_total = 0usize;
    let mut servers_wrapped = 0usize;
    let mut servers_unwrapped = 0usize;

    let configs = opts
        .client_configs
        .clone()
        .unwrap_or_else(discover_client_configs);

    for (client, cfg_path) in configs {
        if !cfg_path.is_file() {
            continue;
        }
        configs_scanned += 1;
        scan_client_config(
            client,
            &cfg_path,
            &redactor,
            &mut servers_total,
            &mut servers_wrapped,
            &mut servers_unwrapped,
            &mut findings,
        );
    }

    let instruction_files_scanned = scan_instruction_files(&opts.target_dir, &mut findings);
    check_approval_dir(&opts.approval_dir, &opts.target_dir, &mut findings);
    check_kill_switch_status(&opts.capbolt_home, &mut findings);
    let pubkey_hex = check_signing_keys(&opts.approval_dir, &mut findings);

    let audit_candidate = opts.audit_path.clone().or_else(|| {
        let p = opts.target_dir.join("audit.jsonl");
        if p.is_file() { Some(p) } else { None }
    });
    if let Some(audit_path) = audit_candidate {
        check_audit_log(
            &audit_path,
            opts.audit_path.is_some(),
            pubkey_hex.as_deref(),
            &mut findings,
        );
    }

    DoctorReport {
        version: env!("CARGO_PKG_VERSION").to_string(),
        target_dir: opts.target_dir.display().to_string(),
        configs_scanned,
        servers_total,
        servers_wrapped,
        servers_unwrapped,
        instruction_files_scanned,
        findings,
    }
}

fn scan_client_config(
    client: McpClient,
    cfg_path: &Path,
    redactor: &SecretRedactor,
    servers_total: &mut usize,
    servers_wrapped: &mut usize,
    servers_unwrapped: &mut usize,
    findings: &mut Vec<DoctorFinding>,
) {
    let raw = match fs::read_to_string(cfg_path) {
        Ok(s) => s,
        Err(err) => {
            findings.push(DoctorFinding {
                id: "CLIENT_CONFIG_UNREADABLE".to_string(),
                severity: Severity::Medium,
                category: "client-config".to_string(),
                path: Some(cfg_path.display().to_string()),
                message: format!("Failed to read {} config: {err}", client.display_name()),
                remediation: "Check file permissions on the MCP client config.".to_string(),
            });
            return;
        }
    };
    let root: Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(err) => {
            findings.push(DoctorFinding {
                id: "CLIENT_CONFIG_INVALID_JSON".to_string(),
                severity: Severity::Medium,
                category: "client-config".to_string(),
                path: Some(cfg_path.display().to_string()),
                message: format!("Invalid JSON in {} config: {err}", client.display_name()),
                remediation: "Fix JSON syntax before running `capbolt init`.".to_string(),
            });
            return;
        }
    };

    let key = client.servers_key();
    if let Some(servers) = root.get(key).and_then(Value::as_object) {
        scan_servers_map(
            client,
            cfg_path,
            key,
            servers,
            redactor,
            servers_total,
            servers_wrapped,
            servers_unwrapped,
            findings,
        );
    }

    if client == McpClient::ClaudeCode
        && let Some(projects) = root.get("projects").and_then(Value::as_object)
    {
        for (proj_name, proj_val) in projects {
            if let Some(servers) = proj_val.get("mcpServers").and_then(Value::as_object) {
                let scope = format!("projects.{proj_name}.mcpServers");
                scan_servers_map(
                    client,
                    cfg_path,
                    &scope,
                    servers,
                    redactor,
                    servers_total,
                    servers_wrapped,
                    servers_unwrapped,
                    findings,
                );
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_servers_map(
    client: McpClient,
    cfg_path: &Path,
    scope: &str,
    servers: &serde_json::Map<String, Value>,
    redactor: &SecretRedactor,
    servers_total: &mut usize,
    servers_wrapped: &mut usize,
    servers_unwrapped: &mut usize,
    findings: &mut Vec<DoctorFinding>,
) {
    for (srv_name, entry) in servers {
        let Some(obj) = entry.as_object() else {
            continue;
        };
        if let Some(cmd) = obj.get("command").and_then(Value::as_str) {
            *servers_total += 1;
            if is_capbolt_command(cmd, "capbolt") {
                *servers_wrapped += 1;
            } else {
                *servers_unwrapped += 1;
                findings.push(DoctorFinding {
                    id: "UNWRAPPED_MCP_SERVER".to_string(),
                    severity: Severity::Medium,
                    category: "client-config".to_string(),
                    path: Some(cfg_path.display().to_string()),
                    message: format!(
                        "{} server '{scope}.{srv_name}' runs directly without CapBolt proxy.",
                        client.display_name()
                    ),
                    remediation: format!(
                        "Run `capbolt init --client {} --policy /abs/path/policy.yaml` (or `--auto`).",
                        client.display_name()
                    ),
                });
            }
        }

        // Scan env, args, and headers for plaintext credentials (never print the raw secret!)
        for field in ["env", "args", "headers"] {
            if let Some(val) = obj.get(field) {
                scan_value_for_secrets(
                    val,
                    &format!("{scope}.{srv_name}.{field}"),
                    cfg_path,
                    redactor,
                    findings,
                );
            }
        }
    }
}

fn scan_value_for_secrets(
    value: &Value,
    label: &str,
    cfg_path: &Path,
    redactor: &SecretRedactor,
    findings: &mut Vec<DoctorFinding>,
) {
    match value {
        Value::String(s) => {
            let (_, hits) = redactor.redact_str(s);
            if !hits.is_empty() {
                findings.push(DoctorFinding {
                    id: "PLAINTEXT_SECRET_IN_CONFIG".to_string(),
                    severity: Severity::High,
                    category: "secret-exposure".to_string(),
                    path: Some(cfg_path.display().to_string()),
                    message: format!(
                        "Plaintext credential detected at '{label}' (matched: {}).",
                        hits.join(", ")
                    ),
                    remediation: "Move secrets into an OS keychain or scoped runtime env var listed in `env_allowlist`.".to_string(),
                });
            }
        }
        Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                scan_value_for_secrets(
                    item,
                    &format!("{label}[{idx}]"),
                    cfg_path,
                    redactor,
                    findings,
                );
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                scan_value_for_secrets(v, &format!("{label}.{k}"), cfg_path, redactor, findings);
            }
        }
        _ => {}
    }
}

fn scan_instruction_files(target_dir: &Path, findings: &mut Vec<DoctorFinding>) -> usize {
    let mut scanned = 0usize;
    for rel in INSTRUCTION_FILES {
        let path = target_dir.join(rel);
        if !path.is_file() {
            continue;
        }
        scanned += 1;
        let Ok(file) = fs::File::open(&path) else {
            continue;
        };
        let mut buf = Vec::new();
        if file
            .take(MAX_INSTRUCTION_FILE_BYTES)
            .read_to_end(&mut buf)
            .is_err()
        {
            continue;
        }
        let text = String::from_utf8_lossy(&buf);
        let (ansi, bidi, tags) = count_display_anomalies(&text);
        if ansi > 0 || bidi > 0 || tags > 0 {
            findings.push(DoctorFinding {
                id: "HIDDEN_INSTRUCTION_CHARS".to_string(),
                severity: Severity::High,
                category: "prompt-injection".to_string(),
                path: Some(path.display().to_string()),
                message: format!(
                    "Hidden concealment characters found in '{rel}' (ansi={ansi}, bidi={bidi}, unicode_tags={tags})."
                ),
                remediation: "Inspect and remove hidden ANSI/bidi/Unicode tag characters from this instruction file.".to_string(),
            });
        }
    }
    scanned
}

fn check_approval_dir(approval_dir: &Path, target_dir: &Path, findings: &mut Vec<DoctorFinding>) {
    let abs_approval = absolutize_path(approval_dir);
    let abs_target = absolutize_path(target_dir);

    if abs_approval == abs_target || abs_approval.starts_with(&abs_target) {
        findings.push(DoctorFinding {
            id: "APPROVAL_DIR_IN_WORKSPACE".to_string(),
            severity: Severity::High,
            category: "hitl-isolation".to_string(),
            path: Some(abs_approval.display().to_string()),
            message: "CAPBOLT_APPROVAL_DIR lies inside the target workspace directory.".to_string(),
            remediation:
                "Place CAPBOLT_APPROVAL_DIR outside any directory writable by the agent process."
                    .to_string(),
        });
    }

    #[cfg(unix)]
    if approval_dir.exists() {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(approval_dir) {
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                findings.push(DoctorFinding {
                    id: "APPROVAL_DIR_PERMISSIONS".to_string(),
                    severity: Severity::High,
                    category: "hitl-isolation".to_string(),
                    path: Some(approval_dir.display().to_string()),
                    message: format!(
                        "Approval directory permissions {mode:o} allow group/world access (expected 700)."
                    ),
                    remediation: format!("Run `chmod 700 '{}'`.", approval_dir.display()),
                });
            }
        }
    }
}

fn check_kill_switch_status(capbolt_home: &Path, findings: &mut Vec<DoctorFinding>) {
    match check_kill_switch(capbolt_home) {
        Ok(()) => findings.push(DoctorFinding {
            id: "KILL_SWITCH_INACTIVE".to_string(),
            severity: Severity::Info,
            category: "kill-switch".to_string(),
            path: Some(capbolt_home.join("KILL_SWITCH").display().to_string()),
            message: "Emergency KILL_SWITCH is inactive (normal operation).".to_string(),
            remediation: "Run `capbolt kill --on` to halt all tool calls immediately.".to_string(),
        }),
        Err(reason) => findings.push(DoctorFinding {
            id: "KILL_SWITCH_ACTIVE".to_string(),
            severity: Severity::Medium,
            category: "kill-switch".to_string(),
            path: Some(capbolt_home.join("KILL_SWITCH").display().to_string()),
            message: reason,
            remediation: "Run `capbolt kill --off` when ready to resume tool calls.".to_string(),
        }),
    }
}

fn check_signing_keys(approval_dir: &Path, findings: &mut Vec<DoctorFinding>) -> Option<String> {
    let keys_dir = approval_dir.join("keys");
    let priv_path = keys_dir.join(PRIVATE_KEY_FILENAME);
    let pub_path = keys_dir.join(PUBLIC_KEY_FILENAME);

    if !priv_path.is_file() {
        findings.push(DoctorFinding {
            id: "SIGNING_KEY_NOT_INITIALIZED".to_string(),
            severity: Severity::Info,
            category: "audit-signing".to_string(),
            path: Some(keys_dir.display().to_string()),
            message: "No Ed25519 signing keypair found yet (auto-generated on first proxy run)."
                .to_string(),
            remediation: "Optionally run `capbolt keygen` to pre-generate the keypair.".to_string(),
        });
        return None;
    }

    #[cfg(unix)]
    if let Ok(meta) = fs::metadata(&priv_path) {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            findings.push(DoctorFinding {
                id: "SIGNING_KEY_PERMISSIONS".to_string(),
                severity: Severity::High,
                category: "audit-signing".to_string(),
                path: Some(priv_path.display().to_string()),
                message: format!(
                    "Ed25519 private key permissions {mode:o} allow group/world access (expected 600)."
                ),
                remediation: format!("Run `chmod 600 '{}'`.", priv_path.display()),
            });
        }
    }

    let pub_hex = fs::read_to_string(&pub_path)
        .ok()
        .map(|s| s.trim().to_string());
    let key_id_note = pub_hex
        .as_deref()
        .and_then(|pk| key_id_from_pubkey_hex(pk).ok())
        .map(|kid| format!(" (key_id={kid})"))
        .unwrap_or_default();

    findings.push(DoctorFinding {
        id: "SIGNING_KEY_PRESENT".to_string(),
        severity: Severity::Info,
        category: "audit-signing".to_string(),
        path: Some(priv_path.display().to_string()),
        message: format!("Ed25519 audit signing keypair configured{key_id_note}."),
        remediation: "Back up ed25519.pub separately for offline log verification.".to_string(),
    });
    pub_hex
}

fn check_audit_log(
    audit_path: &Path,
    explicit: bool,
    local_pubkey_hex: Option<&str>,
    findings: &mut Vec<DoctorFinding>,
) {
    // Only enforce local signature match when the first signed record shares our local key_id
    // (or when --audit was explicitly paired with a matching key).
    let verify_key = local_pubkey_hex.filter(|pk| {
        let Ok(local_kid) = key_id_from_pubkey_hex(pk) else {
            return false;
        };
        let Ok(raw) = fs::read_to_string(audit_path) else {
            return false;
        };
        let first_line = raw.lines().find(|l| !l.trim().is_empty());
        match first_line.and_then(|l| serde_json::from_str::<Value>(l).ok()) {
            Some(v) => v.get("signer_key_id").and_then(Value::as_str) == Some(local_kid.as_str()),
            None => explicit,
        }
    });

    match verify_audit_log_with_key(audit_path, verify_key) {
        Ok(report) => {
            findings.push(DoctorFinding {
                id: "AUDIT_LOG_VALID".to_string(),
                severity: Severity::Info,
                category: "audit-integrity".to_string(),
                path: Some(audit_path.display().to_string()),
                message: format!(
                    "Audit log verified ({} entries, {} signed, head={}...).",
                    report.entries_checked,
                    report.signed_entries,
                    &report.head_hash[..16]
                ),
                remediation: "Keep auditing regularly with `capbolt audit verify`.".to_string(),
            });
        }
        Err(err) => {
            findings.push(DoctorFinding {
                id: "AUDIT_LOG_TAMPERED".to_string(),
                severity: Severity::Critical,
                category: "audit-integrity".to_string(),
                path: Some(audit_path.display().to_string()),
                message: format!("Audit log verification FAILED — {err}"),
                remediation:
                    "Treat this audit log as compromised and investigate the tampered line."
                        .to_string(),
            });
        }
    }
}

/// Render a human-readable posture report.
pub fn render_doctor_human(report: &DoctorReport) -> String {
    let mut out = String::new();
    out.push_str(&format!("=== capbolt doctor v{} ===\n", report.version));
    out.push_str(&format!(
        "Target dir: {} | Configs: {} | Servers: {} total ({} wrapped, {} unwrapped) | Instructions scanned: {}\n\n",
        report.target_dir,
        report.configs_scanned,
        report.servers_total,
        report.servers_wrapped,
        report.servers_unwrapped,
        report.instruction_files_scanned
    ));
    for f in &report.findings {
        let loc = f.path.as_deref().unwrap_or("-");
        out.push_str(&format!(
            "[{}] {} ({}): {} [{loc}]\n",
            f.severity.as_str().to_uppercase(),
            f.id,
            f.category,
            f.message
        ));
    }
    out
}

/// Render the doctor report as pretty JSON.
pub fn render_doctor_json(report: &DoctorReport) -> Result<String, String> {
    serde_json::to_string_pretty(report).map_err(|e| e.to_string())
}

/// Render the doctor report as SARIF 2.1.0 JSON (emitting non-Info findings as results).
pub fn render_doctor_sarif(report: &DoctorReport) -> Result<String, String> {
    let mut rule_ids: BTreeSet<String> = BTreeSet::new();
    let mut results: Vec<Value> = Vec::new();
    for f in &report.findings {
        if f.severity == Severity::Info {
            continue;
        }
        rule_ids.insert(f.id.clone());
        let uri = f.path.clone().unwrap_or_else(|| report.target_dir.clone());
        results.push(json!({
            "ruleId": f.id,
            "level": f.severity.sarif_level(),
            "message": { "text": format!("{} Remediation: {}", f.message, f.remediation) },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": uri }
                }
            }],
            "properties": {
                "severity": f.severity.as_str(),
                "category": f.category
            }
        }));
    }
    let rules: Vec<Value> = rule_ids
        .into_iter()
        .map(|id| {
            json!({
                "id": id,
                "shortDescription": { "text": format!("CapBolt doctor check {id}") }
            })
        })
        .collect();
    let sarif = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "capbolt-doctor",
                    "version": report.version,
                    "informationUri": "https://github.com/mahimurrahman/capbolt",
                    "rules": rules
                }
            },
            "results": results
        }]
    });
    serde_json::to_string_pretty(&sarif).map_err(|e| e.to_string())
}
