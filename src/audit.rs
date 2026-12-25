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
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;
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
    /// Start a background audit writer appending to `log_path`.
    pub fn spawn(log_path: PathBuf) -> Result<Self, String> {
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

                            let record = build_chained_record(seq, &prev_hash, *ev);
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

fn build_chained_record(seq: u64, prev_hash: &str, ev: AuditEventInput) -> AuditRecord {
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
    };

    let mut val = serde_json::to_value(&record).expect("AuditRecord serializes to JSON");
    if let Some(obj) = val.as_object_mut() {
        obj.remove("entry_hash");
    }
    record.entry_hash = compute_record_hash(prev_hash, &val);
    record
}

#[derive(Debug, Clone)]
pub struct AuditVerifyReport {
    pub entries_checked: u64,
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
    let content = fs::read_to_string(path).map_err(|e| AuditVerifyError {
        line: 0,
        message: format!("failed to read audit log '{}': {e}", path.display()),
    })?;

    let mut expected_prev = GENESIS_HASH.to_string();
    let mut expected_seq: u64 = 0;
    let mut checked: u64 = 0;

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

        expected_prev = stored_hash;
        expected_seq += 1;
        checked += 1;
    }

    Ok(AuditVerifyReport {
        entries_checked: checked,
        head_hash: expected_prev,
    })
}
