//! Layer 4 — Cryptographically Bound Human-in-the-Loop (HITL) Approvals.
//!
//! Every approval binds cryptographically to:
//!   `sha256(tool_name || ":" || sha256(jcs(args)) || ":" || role || ":" || expires_at || ":" || nonce)`
//! and enforces atomic single-use consumption via `AtomicBool::compare_exchange`.

use crate::admission::{canonicalize_jcs, sha256_hex};
use crate::lockfile::constant_time_eq;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::path::Path;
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
    /// Never uses an AI-generated summary.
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
            self.challenge_id,
            self.role,
            self.tool_name,
            self.canonical_args,
            self.args_sha256,
            self.expires_at,
            self.nonce,
            self.binding_hash
        )
    }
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

    /// Approve a pending challenge, returning a single-use cryptographically bound grant.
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

        // Recompute expected cryptographic binding from live `(tool_name, args, role, expires_at, nonce)`
        let canonical = canonicalize_jcs(args);
        let args_sha256 = sha256_hex(&canonical);
        let expected_binding =
            compute_hitl_binding(tool_name, &args_sha256, role, expires_at, nonce);

        if !constant_time_eq(expected_binding.as_bytes(), provided_hash.as_bytes())
            || !constant_time_eq(expected_binding.as_bytes(), grant.binding_hash.as_bytes())
        {
            return Err(HitlError::BindingMismatch);
        }

        let now = now_secs.unwrap_or_else(now_unix_secs);
        if now > expires_at {
            return Err(HitlError::Expired);
        }

        // Atomic single-use consumption via compare_exchange (prevents concurrent & sequential replay)
        grant
            .consumed
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| HitlError::ReplayDetected)?;

        Ok(())
    }
}

/// Out-of-band file-backed approval store for `capbolt approve <id>`.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct PendingApprovalStore {
    pub pending: HashMap<String, ApprovalChallenge>,
    pub approved_tokens: HashMap<String, String>,
}

impl PendingApprovalStore {
    pub fn load(capbolt_home: &Path) -> Self {
        let path = capbolt_home.join("approvals.json");
        fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, capbolt_home: &Path) -> Result<(), String> {
        fs::create_dir_all(capbolt_home).map_err(|e| e.to_string())?;
        let path = capbolt_home.join("approvals.json");
        let body = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        fs::write(path, format!("{body}\n")).map_err(|e| e.to_string())
    }

    pub fn approve_id(&mut self, challenge_id: &str) -> Result<String, HitlError> {
        let challenge = self
            .pending
            .remove(challenge_id)
            .ok_or_else(|| HitlError::ChallengeNotFound(challenge_id.to_string()))?;
        if now_unix_secs() > challenge.expires_at {
            return Err(HitlError::Expired);
        }
        let token = format!(
            "cb1.{}.{}.{}.{}",
            challenge.challenge_id, challenge.nonce, challenge.expires_at, challenge.binding_hash
        );
        self.approved_tokens
            .insert(challenge.challenge_id, token.clone());
        Ok(token)
    }
}
