//! Layer 6 — Ed25519 Signed Audit Receipts & Keypair Management.
//!
//! Uses pure-Rust `ed25519-dalek` and `getrandom` (CSPRNG) to sign every audit log entry's
//! `entry_hash` ASCII bytes without pulling in OpenSSL or C dependencies.
//!
//! Key storage layout (under `<approval_dir>/keys/`):
//! - `ed25519.key` — 32-byte seed encoded as 64 lowercase hex chars (`0o600` on Unix)
//! - `ed25519.pub` — 32-byte Ed25519 verifying key encoded as 64 lowercase hex chars
//!
//! Override via `CAPBOLT_SIGNING_KEY` (either a path to a key file or a 64-char hex seed).

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

pub const PRIVATE_KEY_FILENAME: &str = "ed25519.key";
pub const PUBLIC_KEY_FILENAME: &str = "ed25519.pub";

/// Ed25519 signer bound to a deterministic 16-hex-char `key_id` (prefix of SHA-256 of pubkey bytes).
#[derive(Clone)]
pub struct AuditSigner {
    signing_key: SigningKey,
    pub key_id: String,
    pub public_key_hex: String,
}

impl std::fmt::Debug for AuditSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditSigner")
            .field("key_id", &self.key_id)
            .field("public_key_hex", &self.public_key_hex)
            .finish_non_exhaustive()
    }
}

impl AuditSigner {
    /// Generate a fresh Ed25519 keypair from OS CSPRNG bytes.
    pub fn generate() -> Result<Self, String> {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|e| format!("CSPRNG failure generating key: {e}"))?;
        Ok(Self::from_seed_bytes(seed))
    }

    /// Construct a signer from raw 32-byte seed material.
    pub fn from_seed_bytes(seed: [u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(&seed);
        let verifying_key = signing_key.verifying_key();
        let pub_bytes = verifying_key.to_bytes();
        let public_key_hex = hex::encode(pub_bytes);
        let key_id = compute_key_id(&pub_bytes);
        Self {
            signing_key,
            key_id,
            public_key_hex,
        }
    }

    /// Construct a signer from a 64-character hex-encoded 32-byte seed.
    pub fn from_seed_hex(hex_str: &str) -> Result<Self, String> {
        let trimmed = hex_str.trim();
        let bytes = hex::decode(trimmed)
            .map_err(|e| format!("invalid hex in Ed25519 private seed: {e}"))?;
        let seed: [u8; 32] = bytes.try_into().map_err(|_| {
            "Ed25519 private seed must be exactly 32 bytes (64 hex chars)".to_string()
        })?;
        Ok(Self::from_seed_bytes(seed))
    }

    /// Return the 64-char hex-encoded 32-byte private seed (used only for private `0o600` persistence).
    fn seed_hex(&self) -> String {
        hex::encode(self.signing_key.to_bytes())
    }

    /// Sign an audit `entry_hash` ASCII string and return a 128-char lowercase hex Ed25519 signature.
    pub fn sign_entry_hash(&self, entry_hash: &str) -> String {
        let sig: Signature = self.signing_key.sign(entry_hash.as_bytes());
        hex::encode(sig.to_bytes())
    }

    /// Persist `ed25519.key` (`0o600` atomic write) and `ed25519.pub` under `keys_dir` (`0o700`).
    pub fn save_keypair(&self, keys_dir: &Path) -> Result<(PathBuf, PathBuf), String> {
        fs::create_dir_all(keys_dir)
            .map_err(|e| format!("failed to create keys dir '{}': {e}", keys_dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(keys_dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
                format!(
                    "failed to set 0700 permissions on '{}': {e}",
                    keys_dir.display()
                )
            })?;
        }

        let priv_path = keys_dir.join(PRIVATE_KEY_FILENAME);
        let pub_path = keys_dir.join(PUBLIC_KEY_FILENAME);

        atomic_write_file(&priv_path, &format!("{}\n", self.seed_hex()), true)?;
        atomic_write_file(&pub_path, &format!("{}\n", self.public_key_hex), false)?;

        Ok((priv_path, pub_path))
    }

    /// Load an Ed25519 signer from a seed hex file.
    pub fn load_from_key_file(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read signing key '{}': {e}", path.display()))?;
        Self::from_seed_hex(&raw)
    }

    /// Load signer from `CAPBOLT_SIGNING_KEY` (file path or 64-char hex seed) if set,
    /// otherwise load or auto-generate `<approval_dir>/keys/ed25519.{key,pub}`.
    pub fn load_or_create_in_dir(approval_dir: &Path) -> Result<Self, String> {
        if let Ok(custom) = std::env::var("CAPBOLT_SIGNING_KEY")
            && !custom.trim().is_empty()
        {
            let trimmed = custom.trim();
            let as_path = Path::new(trimmed);
            if as_path.is_file() {
                return Self::load_from_key_file(as_path);
            }
            if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Self::from_seed_hex(trimmed);
            }
            return Err(format!(
                "CAPBOLT_SIGNING_KEY must be an existing key file path or 64 hex chars (got '{}')",
                if trimmed.len() > 16 {
                    "<redacted>"
                } else {
                    trimmed
                }
            ));
        }

        let keys_dir = approval_dir.join("keys");
        let priv_path = keys_dir.join(PRIVATE_KEY_FILENAME);
        let pub_path = keys_dir.join(PUBLIC_KEY_FILENAME);

        if priv_path.is_file() {
            let signer = Self::load_from_key_file(&priv_path)?;
            if !pub_path.is_file() {
                let _ =
                    atomic_write_file(&pub_path, &format!("{}\n", signer.public_key_hex), false);
            }
            return Ok(signer);
        }

        let signer = Self::generate()?;
        signer.save_keypair(&keys_dir)?;
        Ok(signer)
    }
}

/// First 16 lowercase hex chars of SHA-256 over the raw 32-byte Ed25519 public key.
pub fn compute_key_id(pubkey_bytes: &[u8; 32]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(pubkey_bytes);
    hex::encode(hasher.finalize())[..16].to_string()
}

/// Derive `key_id` from a 64-char hex-encoded Ed25519 public key.
pub fn key_id_from_pubkey_hex(pubkey_hex: &str) -> Result<String, String> {
    let bytes = decode_pubkey_bytes(pubkey_hex)?;
    Ok(compute_key_id(&bytes))
}

/// Resolve a `--pubkey` CLI argument (either a path to `ed25519.pub` or raw 64-char hex).
pub fn load_pubkey_hex(path_or_hex: &str) -> Result<String, String> {
    let trimmed = path_or_hex.trim();
    let p = Path::new(trimmed);
    let candidate = if p.is_file() {
        fs::read_to_string(p)
            .map_err(|e| format!("failed to read public key '{}': {e}", p.display()))?
    } else {
        trimmed.to_string()
    };
    let clean = candidate.trim().to_lowercase();
    let _ = decode_pubkey_bytes(&clean)?;
    Ok(clean)
}

/// Verify an Ed25519 signature over `entry_hash` ASCII bytes using a hex-encoded public key.
pub fn verify_entry_signature(
    pubkey_hex: &str,
    entry_hash: &str,
    signature_hex: &str,
) -> Result<(), String> {
    let pub_bytes = decode_pubkey_bytes(pubkey_hex)?;
    let verifying_key = VerifyingKey::from_bytes(&pub_bytes)
        .map_err(|e| format!("invalid Ed25519 public key: {e}"))?;
    let sig_vec = hex::decode(signature_hex.trim())
        .map_err(|e| format!("invalid hex in Ed25519 signature: {e}"))?;
    let sig_bytes: [u8; 64] = sig_vec
        .try_into()
        .map_err(|_| "Ed25519 signature must be exactly 64 bytes (128 hex chars)".to_string())?;
    let sig = Signature::from_bytes(&sig_bytes);
    verifying_key
        .verify(entry_hash.as_bytes(), &sig)
        .map_err(|_| "Ed25519 signature verification failed".to_string())
}

fn decode_pubkey_bytes(pubkey_hex: &str) -> Result<[u8; 32], String> {
    let vec = hex::decode(pubkey_hex.trim())
        .map_err(|e| format!("invalid hex in Ed25519 public key: {e}"))?;
    vec.try_into()
        .map_err(|_| "Ed25519 public key must be exactly 32 bytes (64 hex chars)".to_string())
}

fn atomic_write_file(target: &Path, content: &str, private: bool) -> Result<(), String> {
    let suffix = {
        let mut r = [0u8; 4];
        let _ = getrandom::fill(&mut r);
        hex::encode(r)
    };
    let tmp = target.with_extension(format!("tmp.{}.{suffix}", std::process::id()));
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(if private { 0o600 } else { 0o644 });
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
    #[cfg(not(unix))]
    let _ = private;
    fs::rename(&tmp, target).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("failed to atomically replace '{}': {e}", target.display())
    })
}
