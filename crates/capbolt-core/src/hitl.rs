//! Layer 4 — Cryptographically Bound Human-in-the-Loop (HITL) Approvals.
//!
//! Every approval binds cryptographically to:
//!   `sha256(tool_name || ":" || sha256(jcs(args)) || ":" || role || ":" || expires_at || ":" || nonce)`
//! and enforces single-use consumption via `AtomicBool::compare_exchange` in memory and
//! atomic rename-and-remove for two-process approvals (`capbolt proxy` + `capbolt approve`).
//!
//! Security boundary note: keep `CAPBOLT_APPROVAL_DIR` (default: `CAPBOLT_HOME` / `~/.capbolt`)
//! outside directories the agent process can write to. An agent with shell write access to
//! the approval directory can approve its own requests.

use crate::admission::{canonicalize_jcs, sha256_hex};
use crate::lockfile::constant_time_eq;
use crate::redactor::sanitize_display_text;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalChallenge {
    pub challenge_id: String,
    pub tool_name: String,
    pub role: String,
    pub canonical_args: String,
    pub args_sha256: String,
    pub expires_at: u64,
    pub nonce: String,
    pub binding_hash: String,
}

impl ApprovalChallenge {
    /// Render the exact raw tool name and canonical JSON payload for human inspection.
    /// Never uses an AI-generated summary. Strips ANSI escapes and Unicode bidi/tag
    /// concealment characters so attackers cannot hide arguments from human reviewers.
    pub fn format_raw_review(&self) -> String {
        format!(
            "=== CAPBOLT HITL APPROVAL REQUIRED ===\n\
             Challenge ID : {}\n\
             Role         : {}\n\
             Raw Tool     : {}\n\
             Raw JSON Args: {}\n\
             Args SHA-256 : {}\n\
             Expires At   : {} (unix)\n\
             Nonce        : {}\n\
             Binding Hash : {}",
            sanitize_display_text(&self.challenge_id),
            sanitize_display_text(&self.role),
            sanitize_display_text(&self.tool_name),
            sanitize_display_text(&self.canonical_args),
            self.args_sha256,
            self.expires_at,
            self.nonce,
            self.binding_hash
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalDecisionRecord {
    pub decision: String,
    pub challenge_id: String,
    pub nonce: String,
    pub expires_at: u64,
    pub binding_hash: String,
    pub token: String,
}

#[derive(Debug, Clone)]
pub struct ApprovalGrant {
    pub challenge_id: String,
    pub tool_name: String,
    pub role: String,
    pub args_sha256: String,
    pub expires_at: u64,
    pub nonce: String,
    pub binding_hash: String,
    consumed: Arc<AtomicBool>,
}

impl ApprovalGrant {
    pub fn token(&self) -> String {
        format!(
            "cb1.{}.{}.{}.{}",
            self.challenge_id, self.nonce, self.expires_at, self.binding_hash
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HitlError {
    ChallengeNotFound(String),
    Expired,
    ReplayDetected,
    BindingMismatch,
    MalformedToken,
}

impl fmt::Display for HitlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ChallengeNotFound(id) => write!(f, "unknown HITL challenge '{id}'"),
            Self::Expired => write!(f, "HITL approval token has expired"),
            Self::ReplayDetected => {
                write!(f, "HITL approval token already consumed (replay blocked)")
            }
            Self::BindingMismatch => write!(
                f,
                "HITL cryptographic binding mismatch (argument swap, wrong tool/role, or forged token)"
            ),
            Self::MalformedToken => write!(f, "malformed HITL approval token"),
        }
    }
}

impl std::error::Error for HitlError {}

/// Compute the exact SHA-256 HITL binding digest specified by Layer 4:
/// `sha256(tool_name || ":" || sha256(jcs(args)) || ":" || role || ":" || expires_at || ":" || nonce)`
pub fn compute_hitl_binding(
    tool_name: &str,
    args_sha256: &str,
    role: &str,
    expires_at: u64,
    nonce: &str,
) -> String {
    let preimage = format!("{tool_name}:{args_sha256}:{role}:{expires_at}:{nonce}");
    sha256_hex(&preimage)
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Default)]
pub struct HitlManager {
    ttl_seconds: u64,
    pending: Mutex<HashMap<String, ApprovalChallenge>>,
    grants: Mutex<HashMap<String, ApprovalGrant>>,
}

impl HitlManager {
    pub fn new(ttl_seconds: u64) -> Self {
        Self {
            ttl_seconds: ttl_seconds.max(1),
            pending: Mutex::new(HashMap::new()),
            grants: Mutex::new(HashMap::new()),
        }
    }

    /// Create a new raw-payload HITL challenge bound to exact canonical arguments.
    pub fn create_challenge(
        &self,
        tool_name: &str,
        args: &Value,
        role: &str,
        now_secs: Option<u64>,
    ) -> ApprovalChallenge {
        let now = now_secs.unwrap_or_else(now_unix_secs);
        let expires_at = now.saturating_add(self.ttl_seconds);
        let canonical_args = canonicalize_jcs(args);
        let args_sha256 = sha256_hex(&canonical_args);
        let nonce = Uuid::new_v4().simple().to_string();
        let challenge_id = format!("chg-{}", &Uuid::new_v4().simple().to_string()[..12]);
        let binding_hash = compute_hitl_binding(tool_name, &args_sha256, role, expires_at, &nonce);

        let challenge = ApprovalChallenge {
            challenge_id: challenge_id.clone(),
            tool_name: tool_name.to_string(),
            role: role.to_string(),
            canonical_args,
            args_sha256,
            expires_at,
            nonce,
            binding_hash,
        };

        if let Ok(mut pending) = self.pending.lock() {
            pending.insert(challenge_id, challenge.clone());
        }
        challenge
    }

    /// Approve a pending challenge in memory, returning a single-use cryptographically bound grant.
    pub fn approve(
        &self,
        challenge_id: &str,
        now_secs: Option<u64>,
    ) -> Result<ApprovalGrant, HitlError> {
        let now = now_secs.unwrap_or_else(now_unix_secs);
        let challenge = {
            let mut pending = self
                .pending
                .lock()
                .map_err(|_| HitlError::ChallengeNotFound(challenge_id.to_string()))?;
            pending
                .remove(challenge_id)
                .ok_or_else(|| HitlError::ChallengeNotFound(challenge_id.to_string()))?
        };

        if now > challenge.expires_at {
            return Err(HitlError::Expired);
        }

        let grant = ApprovalGrant {
            challenge_id: challenge.challenge_id,
            tool_name: challenge.tool_name,
            role: challenge.role,
            args_sha256: challenge.args_sha256,
            expires_at: challenge.expires_at,
            nonce: challenge.nonce,
            binding_hash: challenge.binding_hash,
            consumed: Arc::new(AtomicBool::new(false)),
        };

        if let Ok(mut grants) = self.grants.lock() {
            grants.insert(grant.token(), grant.clone());
        }
        Ok(grant)
    }

    /// Verify cryptographic binding, expiry, and atomically consume the single-use grant.
    pub fn verify_and_consume(
        &self,
        token: &str,
        tool_name: &str,
        args: &Value,
        role: &str,
        now_secs: Option<u64>,
    ) -> Result<(), HitlError> {
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 5 || parts[0] != "cb1" {
            return Err(HitlError::MalformedToken);
        }
        let nonce = parts[2];
        let expires_at: u64 = parts[3].parse().map_err(|_| HitlError::MalformedToken)?;
        let provided_hash = parts[4];

        let grant = {
            let grants = self.grants.lock().map_err(|_| HitlError::MalformedToken)?;
            grants
                .get(token)
                .cloned()
                .ok_or(HitlError::BindingMismatch)?
        };

        verify_binding(
            tool_name,
            args,
            role,
            expires_at,
            nonce,
            provided_hash,
            &grant.binding_hash,
        )?;

        let now = now_secs.unwrap_or_else(now_unix_secs);
        if now > expires_at {
            return Err(HitlError::Expired);
        }

        grant
            .consumed
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| HitlError::ReplayDetected)?;

        Ok(())
    }
}

/// Verify cryptographic binding in constant time against live `(tool_name, args, role, expires_at, nonce)`.
pub fn verify_binding(
    tool_name: &str,
    args: &Value,
    role: &str,
    expires_at: u64,
    nonce: &str,
    provided_hash: &str,
    stored_hash: &str,
) -> Result<(), HitlError> {
    let canonical = canonicalize_jcs(args);
    let args_sha256 = sha256_hex(&canonical);
    let expected_binding = compute_hitl_binding(tool_name, &args_sha256, role, expires_at, nonce);

    if !constant_time_eq(expected_binding.as_bytes(), provided_hash.as_bytes())
        || !constant_time_eq(expected_binding.as_bytes(), stored_hash.as_bytes())
    {
        return Err(HitlError::BindingMismatch);
    }
    Ok(())
}

/// Validate a challenge ID contains only safe characters (no path traversal).
fn is_safe_challenge_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| format!("failed to create '{}': {e}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("failed to set 0700 permissions on '{}': {e}", dir.display()))?;
    }
    Ok(())
}

fn atomic_write_private(target: &Path, content: &str) -> Result<(), String> {
    let suffix = &Uuid::new_v4().simple().to_string()[..8];
    let tmp = target.with_extension(format!("tmp.{}.{suffix}", std::process::id()));
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let write_res = (|| -> Result<(), String> {
        let mut file = opts
            .open(&tmp)
            .map_err(|e| format!("failed to create '{}': {e}", tmp.display()))?;
        file.write_all(content.as_bytes())
            .map_err(|e| format!("failed to write '{}': {e}", tmp.display()))
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    fs::rename(&tmp, target).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("failed to atomically replace '{}': {e}", target.display())
    })
}

/// Out-of-band file-backed approval store for two-process `capbolt proxy` + `capbolt approve`.
///
/// Uses atomic per-challenge JSON files under:
/// - `<approval_dir>/approvals/pending/<challenge_id>.json`
/// - `<approval_dir>/approvals/decisions/<challenge_id>.json`
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct PendingApprovalStore;

impl PendingApprovalStore {
    fn pending_dir(approval_dir: &Path) -> PathBuf {
        approval_dir.join("approvals").join("pending")
    }

    fn decisions_dir(approval_dir: &Path) -> PathBuf {
        approval_dir.join("approvals").join("decisions")
    }

    /// Persist a pending challenge atomically so a separate `capbolt approve` process can read it.
    pub fn save_pending(approval_dir: &Path, challenge: &ApprovalChallenge) -> Result<(), String> {
        if !is_safe_challenge_id(&challenge.challenge_id) {
            return Err("invalid challenge ID".into());
        }
        let dir = Self::pending_dir(approval_dir);
        ensure_private_dir(&dir)?;
        let path = dir.join(format!("{}.json", challenge.challenge_id));
        let body = serde_json::to_string_pretty(challenge).map_err(|e| e.to_string())?;
        atomic_write_private(&path, &format!("{body}\n"))
    }

    /// Remove a pending challenge file (e.g. on timeout or shutdown).
    pub fn remove_pending(approval_dir: &Path, challenge_id: &str) {
        if !is_safe_challenge_id(challenge_id) {
            return;
        }
        let path = Self::pending_dir(approval_dir).join(format!("{challenge_id}.json"));
        let _ = fs::remove_file(path);
    }

    /// Load a single pending challenge without modifying it (used by `capbolt approve` review prompt).
    pub fn load_pending(
        approval_dir: &Path,
        challenge_id: &str,
    ) -> Result<ApprovalChallenge, HitlError> {
        if !is_safe_challenge_id(challenge_id) {
            return Err(HitlError::ChallengeNotFound(challenge_id.to_string()));
        }
        let pending_path = Self::pending_dir(approval_dir).join(format!("{challenge_id}.json"));
        let raw = fs::read_to_string(&pending_path)
            .map_err(|_| HitlError::ChallengeNotFound(challenge_id.to_string()))?;
        let challenge: ApprovalChallenge = serde_json::from_str(&raw)
            .map_err(|_| HitlError::ChallengeNotFound(challenge_id.to_string()))?;
        if now_unix_secs() > challenge.expires_at {
            let _ = fs::remove_file(&pending_path);
            return Err(HitlError::Expired);
        }
        Ok(challenge)
    }

    /// List all non-expired pending HITL challenges sorted by expiration ascending.
    pub fn list_pending(approval_dir: &Path) -> Vec<ApprovalChallenge> {
        let dir = Self::pending_dir(approval_dir);
        let Ok(entries) = fs::read_dir(&dir) else {
            return Vec::new();
        };
        let now = now_unix_secs();
        let mut out = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let Ok(raw) = fs::read_to_string(&path) else {
                continue;
            };
            let Ok(challenge) = serde_json::from_str::<ApprovalChallenge>(&raw) else {
                continue;
            };
            if now > challenge.expires_at {
                let _ = fs::remove_file(&path);
                continue;
            }
            out.push(challenge);
        }
        out.sort_by_key(|c| (c.expires_at, c.challenge_id.clone()));
        out
    }

    /// Approve a pending challenge from disk in a separate process (`capbolt approve <id>`).
    ///
    /// Removes the pending file after writing the decision atomically, preventing re-approval.
    pub fn approve_id_in_dir(approval_dir: &Path, challenge_id: &str) -> Result<String, HitlError> {
        let challenge = Self::load_pending(approval_dir, challenge_id)?;
        let pending_path = Self::pending_dir(approval_dir).join(format!("{challenge_id}.json"));

        let token = format!(
            "cb1.{}.{}.{}.{}",
            challenge.challenge_id, challenge.nonce, challenge.expires_at, challenge.binding_hash
        );
        let record = ApprovalDecisionRecord {
            decision: "approve".to_string(),
            challenge_id: challenge.challenge_id.clone(),
            nonce: challenge.nonce,
            expires_at: challenge.expires_at,
            binding_hash: challenge.binding_hash,
            token: token.clone(),
        };

        let dec_dir = Self::decisions_dir(approval_dir);
        ensure_private_dir(&dec_dir)
            .map_err(|_| HitlError::ChallengeNotFound(challenge_id.to_string()))?;
        let dec_path = dec_dir.join(format!("{challenge_id}.json"));
        let body = serde_json::to_string_pretty(&record)
            .map_err(|_| HitlError::ChallengeNotFound(challenge_id.to_string()))?;
        atomic_write_private(&dec_path, &format!("{body}\n"))
            .map_err(|_| HitlError::ChallengeNotFound(challenge_id.to_string()))?;

        let _ = fs::remove_file(&pending_path);
        Ok(token)
    }

    /// Explicitly deny a pending challenge from disk (`capbolt deny <id>`) so the waiting
    /// proxy immediately rejects the call with `-32003` instead of hanging until TTL expiry.
    pub fn deny_id_in_dir(approval_dir: &Path, challenge_id: &str) -> Result<(), HitlError> {
        let challenge = Self::load_pending(approval_dir, challenge_id)?;
        let pending_path = Self::pending_dir(approval_dir).join(format!("{challenge_id}.json"));

        let record = ApprovalDecisionRecord {
            decision: "deny".to_string(),
            challenge_id: challenge.challenge_id,
            nonce: challenge.nonce,
            expires_at: challenge.expires_at,
            binding_hash: challenge.binding_hash,
            token: String::new(),
        };

        let dec_dir = Self::decisions_dir(approval_dir);
        ensure_private_dir(&dec_dir)
            .map_err(|_| HitlError::ChallengeNotFound(challenge_id.to_string()))?;
        let dec_path = dec_dir.join(format!("{challenge_id}.json"));
        let body = serde_json::to_string_pretty(&record)
            .map_err(|_| HitlError::ChallengeNotFound(challenge_id.to_string()))?;
        atomic_write_private(&dec_path, &format!("{body}\n"))
            .map_err(|_| HitlError::ChallengeNotFound(challenge_id.to_string()))?;

        let _ = fs::remove_file(&pending_path);
        Ok(())
    }

    /// Atomically claim and consume a decision file written by `capbolt approve <id>` or `deny <id>`.
    pub fn take_decision(
        approval_dir: &Path,
        challenge_id: &str,
    ) -> Option<ApprovalDecisionRecord> {
        if !is_safe_challenge_id(challenge_id) {
            return None;
        }
        let dec_path = Self::decisions_dir(approval_dir).join(format!("{challenge_id}.json"));
        let claimed = dec_path.with_extension("claimed");
        if fs::rename(&dec_path, &claimed).is_err() {
            return None;
        }
        let raw = fs::read_to_string(&claimed).ok();
        let _ = fs::remove_file(&claimed);
        raw.and_then(|s| serde_json::from_str(&s).ok())
    }
}
