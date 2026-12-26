//! Layer 6 — Tamper-Evident Hash-Chained Audit Telemetry (OWASP MCP08).
//!
//! - Non-blocking bounded `sync_channel` enqueue on the hot path (zero blocking disk I/O).
//! - Dedicated background writer thread appends JSONL entries where:
//!   `entry_hash = sha256(prev_hash + ":" + jcs(record_without_hash))`
//! - `verify_audit_log` detects any 1-byte edit, deletion, insertion, or reorder and
//!   reports the exact corrupted 1-indexed line number.

use crate::admission::{canonicalize_jcs, sha256_hex};
use crate::lockfile::constant_time_eq;
use crate::redactor::SecretRedactor;
use crate::signing::{AuditSigner, key_id_from_pubkey_hex, verify_entry_signature};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::thread::{self, JoinHandle};

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const CHANNEL_CAPACITY: usize = 4096;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEventInput {
    pub audit_id: String,
    pub role: String,
    pub tool: String,
    pub verdict: String,
    pub rule_id: String,
    pub reason: String,
    pub args_sha256: String,
    pub redacted_args: Value,
    pub latency_us: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditRecord {
    pub seq: u64,
    pub timestamp: String,
    pub audit_id: String,
    pub role: String,
    pub tool: String,
    pub verdict: String,
    pub rule_id: String,
    pub reason: String,
    pub args_sha256: String,
    pub redacted_args: Value,
    pub latency_us: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema_hash: Option<String>,
    pub prev_hash: String,
    pub entry_hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signer_key_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

enum AuditCommand {
    Record(Box<AuditEventInput>),
    Flush(mpsc::Sender<()>),
    Shutdown,
}

/// Non-blocking handle to the background hash-chained audit log writer.
pub struct AuditWriter {
    tx: SyncSender<AuditCommand>,
    dropped: Arc<AtomicU64>,
    worker: Option<JoinHandle<()>>,
    log_path: PathBuf,
}

impl AuditWriter {
    /// Start an unsigned background audit writer appending to `log_path`.
    pub fn spawn(log_path: PathBuf) -> Result<Self, String> {
        Self::spawn_with_signer(log_path, None)
    }

    /// Start a background audit writer appending to `log_path`, optionally signing every
    /// `entry_hash` with an Ed25519 [`AuditSigner`].
    pub fn spawn_with_signer(
        log_path: PathBuf,
        signer: Option<AuditSigner>,
    ) -> Result<Self, String> {
        if let Some(parent) = log_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| format!("failed to create audit dir: {e}"))?;
        }

        let (tx, rx) = mpsc::sync_channel::<AuditCommand>(CHANNEL_CAPACITY);
        let dropped = Arc::new(AtomicU64::new(0));
        let path_for_thread = log_path.clone();

        let worker = thread::Builder::new()
            .name("capbolt-audit-writer".to_string())
            .spawn(move || {
                let redactor = SecretRedactor::new();
                let (mut seq, mut prev_hash) = read_tail_state(&path_for_thread);

                let Ok(mut file) = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&path_for_thread)
                else {
                    eprintln!(
                        "capbolt: failed to open audit log '{}'",
                        path_for_thread.display()
                    );
                    return;
                };

                while let Ok(cmd) = rx.recv() {
                    match cmd {
                        AuditCommand::Record(mut ev) => {
                            // Bidirectional secret redaction before persistence (OWASP MCP01)
                            redactor.redact_json_in_place(&mut ev.redacted_args);
                            let (clean_reason, _) = redactor.redact_str(&ev.reason);
                            ev.reason = clean_reason.into_owned();

                            let record =
                                build_chained_record(seq, &prev_hash, *ev, signer.as_ref());
                            if let Ok(line) = serde_json::to_string(&record)
                                && writeln!(file, "{line}").is_ok()
                            {
                                let _ = file.flush();
                                prev_hash = record.entry_hash;
                                seq += 1;
                            }
                        }
                        AuditCommand::Flush(ack) => {
                            let _ = file.flush();
                            let _ = ack.send(());
                        }
                        AuditCommand::Shutdown => {
                            let _ = file.flush();
                            break;
                        }
                    }
                }
            })
            .map_err(|e| format!("failed to spawn audit writer thread: {e}"))?;

        Ok(Self {
            tx,
            dropped,
            worker: Some(worker),
            log_path,
        })
    }

    /// Non-blocking enqueue onto the bounded channel (never stalls the hot path).
    pub fn log_non_blocking(&self, event: AuditEventInput) {
        if self
            .tx
            .try_send(AuditCommand::Record(Box::new(event)))
            .is_err()
        {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    pub fn log_path(&self) -> &Path {
        &self.log_path
    }

    /// Wait until all queued audit entries are flushed to disk.
    pub fn flush(&self) {
        let (ack_tx, ack_rx) = mpsc::channel();
        if self.tx.send(AuditCommand::Flush(ack_tx)).is_ok() {
            let _ = ack_rx.recv();
        }
    }
}

impl Drop for AuditWriter {
    fn drop(&mut self) {
        let _ = self.tx.send(AuditCommand::Shutdown);
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

fn read_tail_state(path: &Path) -> (u64, String) {
    let Ok(file) = fs::File::open(path) else {
        return (0, GENESIS_HASH.to_string());
    };
    let reader = BufReader::new(file);
    let mut last_line: Option<String> = None;
    for line in reader.lines().map_while(Result::ok) {
        if !line.trim().is_empty() {
            last_line = Some(line);
        }
    }
    if let Some(raw) = last_line
        && let Ok(rec) = serde_json::from_str::<AuditRecord>(&raw)
    {
        return (rec.seq + 1, rec.entry_hash);
    }
    (0, GENESIS_HASH.to_string())
}

fn compute_record_hash(prev_hash: &str, record_without_hash: &Value) -> String {
    let jcs = canonicalize_jcs(record_without_hash);
    sha256_hex(&format!("{prev_hash}:{jcs}"))
}

fn build_chained_record(
    seq: u64,
    prev_hash: &str,
    ev: AuditEventInput,
    signer: Option<&AuditSigner>,
) -> AuditRecord {
    let mut record = AuditRecord {
        seq,
        timestamp: Utc::now().to_rfc3339(),
        audit_id: ev.audit_id,
        role: ev.role,
        tool: ev.tool,
        verdict: ev.verdict,
        rule_id: ev.rule_id,
        reason: ev.reason,
        args_sha256: ev.args_sha256,
        redacted_args: ev.redacted_args,
        latency_us: ev.latency_us,
        schema_hash: ev.schema_hash,
        prev_hash: prev_hash.to_string(),
        entry_hash: String::new(),
        signer_key_id: None,
        signature: None,
    };

    let mut val = serde_json::to_value(&record).expect("AuditRecord serializes to JSON");
    if let Some(obj) = val.as_object_mut() {
        obj.remove("entry_hash");
        obj.remove("signer_key_id");
        obj.remove("signature");
    }
    record.entry_hash = compute_record_hash(prev_hash, &val);
    if let Some(s) = signer {
        record.signer_key_id = Some(s.key_id.clone());
        record.signature = Some(s.sign_entry_hash(&record.entry_hash));
    }
    record
}

#[derive(Debug, Clone)]
pub struct AuditVerifyReport {
    pub entries_checked: u64,
    pub signed_entries: u64,
    pub head_hash: String,
}

#[derive(Debug, Clone)]
pub struct AuditVerifyError {
    pub line: usize,
    pub message: String,
}

impl std::fmt::Display for AuditVerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

/// Verify hash-chain integrity of an append-only `audit.jsonl` file from genesis to head.
pub fn verify_audit_log(path: &Path) -> Result<AuditVerifyReport, AuditVerifyError> {
    verify_audit_log_with_key(path, None)
}

/// Verify hash-chain integrity AND, when `pubkey_hex` is supplied, require valid Ed25519
/// signatures matching that public key on every entry.
pub fn verify_audit_log_with_key(
    path: &Path,
    pubkey_hex: Option<&str>,
) -> Result<AuditVerifyReport, AuditVerifyError> {
    let expected_key_id = match pubkey_hex {
        Some(pk) => Some(key_id_from_pubkey_hex(pk).map_err(|msg| AuditVerifyError {
            line: 0,
            message: msg,
        })?),
        None => None,
    };

    let content = fs::read_to_string(path).map_err(|e| AuditVerifyError {
        line: 0,
        message: format!("failed to read audit log '{}': {e}", path.display()),
    })?;

    let mut expected_prev = GENESIS_HASH.to_string();
    let mut expected_seq: u64 = 0;
    let mut checked: u64 = 0;
    let mut signed_entries: u64 = 0;

    for (idx, raw_line) in content.lines().enumerate() {
        let lineno = idx + 1;
        if raw_line.trim().is_empty() {
            continue;
        }
        let mut parsed: Value = serde_json::from_str(raw_line).map_err(|e| AuditVerifyError {
            line: lineno,
            message: format!("invalid JSON: {e}"),
        })?;

        let obj = parsed.as_object_mut().ok_or_else(|| AuditVerifyError {
            line: lineno,
            message: "audit entry is not a JSON object".to_string(),
        })?;

        let seq = obj
            .get("seq")
            .and_then(Value::as_u64)
            .ok_or_else(|| AuditVerifyError {
                line: lineno,
                message: "missing integer 'seq'".to_string(),
            })?;
        if seq != expected_seq {
            return Err(AuditVerifyError {
                line: lineno,
                message: format!("sequence mismatch (expected {expected_seq}, got {seq})"),
            });
        }

        let prev_hash = obj
            .get("prev_hash")
            .and_then(Value::as_str)
            .ok_or_else(|| AuditVerifyError {
                line: lineno,
                message: "missing string 'prev_hash'".to_string(),
            })?
            .to_string();

        if !constant_time_eq(prev_hash.as_bytes(), expected_prev.as_bytes()) {
            return Err(AuditVerifyError {
                line: lineno,
                message: format!(
                    "prev_hash mismatch (expected {}..., got {}...)",
                    &expected_prev[..12],
                    &prev_hash[..prev_hash.len().min(12)]
                ),
            });
        }

        let stored_hash = obj
            .remove("entry_hash")
            .and_then(|v| v.as_str().map(String::from))
            .ok_or_else(|| AuditVerifyError {
                line: lineno,
                message: "missing string 'entry_hash'".to_string(),
            })?;

        // Exclude detached Ed25519 signature fields so the SHA-256 chain stays cleanly layered
        let stored_key_id = obj
            .remove("signer_key_id")
            .and_then(|v| v.as_str().map(String::from));
        let stored_sig = obj
            .remove("signature")
            .and_then(|v| v.as_str().map(String::from));

        let recomputed = compute_record_hash(&prev_hash, &parsed);
        if !constant_time_eq(stored_hash.as_bytes(), recomputed.as_bytes()) {
            return Err(AuditVerifyError {
                line: lineno,
                message: format!(
                    "entry_hash mismatch (stored {}..., recomputed {}...)",
                    &stored_hash[..stored_hash.len().min(12)],
                    &recomputed[..12]
                ),
            });
        }

        if let Some(pk) = pubkey_hex {
            let sig = stored_sig.as_deref().ok_or_else(|| AuditVerifyError {
                line: lineno,
                message: "missing Ed25519 'signature' field".to_string(),
            })?;
            if let Some(expected_kid) = expected_key_id.as_deref()
                && let Some(actual_kid) = stored_key_id.as_deref()
                && actual_kid != expected_kid
            {
                return Err(AuditVerifyError {
                    line: lineno,
                    message: format!(
                        "signer_key_id mismatch (expected '{expected_kid}', got '{actual_kid}')"
                    ),
                });
            }
            verify_entry_signature(pk, &stored_hash, sig).map_err(|msg| AuditVerifyError {
                line: lineno,
                message: msg,
            })?;
            signed_entries += 1;
        } else if stored_sig.is_some() {
            signed_entries += 1;
        }

        expected_prev = stored_hash;
        expected_seq += 1;
        checked += 1;
    }

    Ok(AuditVerifyReport {
        entries_checked: checked,
        signed_entries,
        head_hash: expected_prev,
    })
}

/// Export `DENY`, `QUARANTINE`, and `REQUIRE_APPROVAL` entries from `audit.jsonl` as SARIF 2.1.0 JSON.
pub fn export_audit_sarif(path: &Path) -> Result<Value, String> {
    let content = fs::read_to_string(path)
        .map_err(|e| format!("failed to read audit log '{}': {e}", path.display()))?;

    let mut rule_ids: BTreeSet<String> = BTreeSet::new();
    let mut results: Vec<Value> = Vec::new();
    let uri = path.display().to_string();

    for (idx, raw_line) in content.lines().enumerate() {
        let lineno = idx + 1;
        if raw_line.trim().is_empty() {
            continue;
        }
        let rec: AuditRecord = serde_json::from_str(raw_line)
            .map_err(|e| format!("invalid audit JSON at line {lineno}: {e}"))?;

        let level = match rec.verdict.as_str() {
            "DENY" | "QUARANTINE" => "error",
            "REQUIRE_APPROVAL" => "warning",
            _ => continue,
        };

        rule_ids.insert(rec.rule_id.clone());
        let mut props = serde_json::Map::new();
        props.insert("audit_id".to_string(), json!(rec.audit_id));
        props.insert("seq".to_string(), json!(rec.seq));
        props.insert("timestamp".to_string(), json!(rec.timestamp));
        props.insert("role".to_string(), json!(rec.role));
        props.insert("tool".to_string(), json!(rec.tool));
        props.insert("verdict".to_string(), json!(rec.verdict));
        props.insert("args_sha256".to_string(), json!(rec.args_sha256));
        props.insert("entry_hash".to_string(), json!(rec.entry_hash));
        if let Some(kid) = rec.signer_key_id {
            props.insert("signer_key_id".to_string(), json!(kid));
        }

        results.push(json!({
            "ruleId": rec.rule_id,
            "level": level,
            "message": {
                "text": format!("[{}] {} on tool '{}' (role '{}'): {}", rec.verdict, rec.rule_id, rec.tool, rec.role, rec.reason)
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": uri },
                    "region": { "startLine": lineno }
                }
            }],
            "properties": Value::Object(props)
        }));
    }

    let rules: Vec<Value> = rule_ids
        .into_iter()
        .map(|id| {
            json!({
                "id": id,
                "shortDescription": { "text": format!("CapBolt runtime security rule {id}") }
            })
        })
        .collect();

    Ok(json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "capbolt",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/mahimurrahman/capbolt",
                    "rules": rules
                }
            },
            "results": results
        }]
    }))
}
