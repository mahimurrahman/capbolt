//! Layer 2 — Fail-Closed YAML RBAC/ABAC Policy Engine, `tools/list` Pruning & Kill Switch.
//!
//! Uses `serde-saphyr` (100% safe Rust YAML parser; never `serde_yaml` / `unsafe-libyaml`).
//! Unknown roles, unknown tools, missing/corrupted policy files, or an active/unreadable
//! `~/.capbolt/KILL_SWITCH` always fail closed (`Decision::Deny`).

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
#[cfg(feature = "os")]
use std::fs;
#[cfg(feature = "os")]
use std::io::ErrorKind;
#[cfg(feature = "os")]
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PolicyDecision {
    Allow,
    Deny,
    RequireApproval,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    #[serde(default = "default_version")]
    pub version: String,
    #[serde(default = "default_decision")]
    pub default_decision: String,
    #[serde(default = "default_hitl_ttl")]
    pub hitl_ttl_seconds: u64,
    #[serde(default)]
    pub roles: BTreeMap<String, RolePolicy>,
    #[serde(default)]
    pub tools: BTreeMap<String, ToolHardeningRule>,
    /// Additional environment variable names forwarded to upstream MCP child processes.
    /// Everything outside `SAFE_DEFAULT_ENV_VARS` and this list is stripped via `env_clear()`.
    #[serde(default)]
    pub env_allowlist: Vec<String>,
}

fn default_version() -> String {
    "1.0".to_string()
}

fn default_decision() -> String {
    "deny".to_string()
}

fn default_hitl_ttl() -> u64 {
    120
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RolePolicy {
    #[serde(default)]
    pub allowed_tools: Vec<String>,
    #[serde(default)]
    pub require_approval: Vec<String>,
    #[serde(default)]
    pub denied_tools: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolHardeningRule {
    pub path_jail: Option<PathJailConfig>,
    pub sql_read_only: Option<SqlReadOnlyConfig>,
    pub ssrf_guard: Option<SsrfGuardConfig>,
    pub command_guard: Option<CommandGuardConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathJailConfig {
    pub arg: String,
    pub root: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SqlReadOnlyConfig {
    pub arg: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SsrfGuardConfig {
    pub arg: String,
    #[serde(default)]
    pub allowed_domains: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandGuardConfig {
    pub arg: String,
    #[serde(default)]
    pub allowed_argv: Vec<Vec<String>>,
}

/// Policy evaluation result (internal detail kept strictly for stderr/audit, never returned to agent).
#[derive(Debug, Clone)]
pub struct PolicyOutcome {
    pub decision: PolicyDecision,
    pub rule_id: &'static str,
    pub internal_reason: String,
}

impl PolicyConfig {
    /// Load and validate YAML policy strictly using `serde-saphyr` (fail-closed on any error).
    #[cfg(feature = "os")]
    pub fn load_from_path(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read policy '{}': {e}", path.display()))?;
        Self::from_yaml_str(&raw)
    }

    /// Parse YAML string via `serde-saphyr` and enforce non-empty roles & fail-closed default.
    pub fn from_yaml_str(yaml: &str) -> Result<Self, String> {
        let cfg: Self = serde_saphyr::from_str(yaml)
            .map_err(|e| format!("policy YAML parse error (fail-closed): {e}"))?;
        if cfg.roles.is_empty() {
            return Err("policy YAML must define at least one role".to_string());
        }
        if cfg.default_decision.to_lowercase() != "deny" {
            return Err(format!(
                "default_decision must be 'deny' (fail-closed), got '{}'",
                cfg.default_decision
            ));
        }
        Ok(cfg)
    }

    /// Evaluate RBAC access for `(role, tool)` — strictly fail-closed.
    pub fn evaluate_access(&self, role: &str, tool: &str) -> PolicyOutcome {
        let Some(role_cfg) = self.roles.get(role) else {
            return PolicyOutcome {
                decision: PolicyDecision::Deny,
                rule_id: "UNKNOWN_ROLE",
                internal_reason: format!("unrecognized role '{role}'"),
            };
        };

        if role_cfg.denied_tools.iter().any(|t| t == tool) {
            return PolicyOutcome {
                decision: PolicyDecision::Deny,
                rule_id: "RBAC_DENY",
                internal_reason: format!("role '{role}' explicitly denied tool '{tool}'"),
            };
        }

        if role_cfg.require_approval.iter().any(|t| t == tool) {
            return PolicyOutcome {
                decision: PolicyDecision::RequireApproval,
                rule_id: "HITL_REQUIRED",
                internal_reason: format!("tool '{tool}' requires HITL approval for role '{role}'"),
            };
        }

        if role_cfg.allowed_tools.iter().any(|t| t == tool) {
            return PolicyOutcome {
                decision: PolicyDecision::Allow,
                rule_id: "RBAC_ALLOW",
                internal_reason: format!("tool '{tool}' permitted for role '{role}'"),
            };
        }

        PolicyOutcome {
            decision: PolicyDecision::Deny,
            rule_id: "DEFAULT_DENY",
            internal_reason: format!("tool '{tool}' not allowlisted for role '{role}'"),
        }
    }

    /// Return the set of tools visible to `role` (allowed + require_approval minus denied).
    pub fn visible_tools_for_role(&self, role: &str) -> HashSet<String> {
        let Some(role_cfg) = self.roles.get(role) else {
            return HashSet::new();
        };
        let denied: HashSet<&str> = role_cfg.denied_tools.iter().map(String::as_str).collect();
        role_cfg
            .allowed_tools
            .iter()
            .chain(role_cfg.require_approval.iter())
            .filter(|t| !denied.contains(t.as_str()))
            .cloned()
            .collect()
    }

    /// Prune unauthorized tools from a `tools/list` JSON-RPC response before it enters agent context.
    /// Returns the number of tools removed (OWASP MCP10 defense).
    pub fn prune_tools_list(&self, role: &str, response: &mut Value) -> usize {
        let visible = self.visible_tools_for_role(role);
        let Some(tools_arr) = response
            .get_mut("result")
            .and_then(|r| r.get_mut("tools"))
            .and_then(Value::as_array_mut)
        else {
            return 0;
        };

        let before = tools_arr.len();
        tools_arr.retain(|tool| {
            tool.get("name")
                .and_then(Value::as_str)
                .is_some_and(|name| visible.contains(name))
        });
        before.saturating_sub(tools_arr.len())
    }
}

/// Safe OS runtime environment variables forwarded to upstream MCP child processes by default.
///
/// Secret-bearing variables (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `AWS_*`, `GITHUB_TOKEN`,
/// `GH_TOKEN`, `DATABASE_URL`, `CAPBOLT_SIGNING_KEY`, etc.) are stripped unless explicitly
/// allowlisted via `policy.env_allowlist`.
pub const SAFE_DEFAULT_ENV_VARS: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "TMPDIR",
    "TMP",
    "TEMP",
    "XDG_RUNTIME_DIR",
    "XDG_CACHE_HOME",
    "XDG_CONFIG_HOME",
    "SystemRoot",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "HOMEDRIVE",
    "HOMEPATH",
    "NVM_DIR",
    "NPM_CONFIG_CACHE",
    "UV_CACHE_DIR",
    "CARGO_HOME",
    "RUSTUP_HOME",
];

/// Clear the child process environment and forward only `SAFE_DEFAULT_ENV_VARS` plus any keys
/// explicitly listed in `allowlist`.
#[cfg(feature = "os")]
pub fn apply_child_env_isolation(cmd: &mut std::process::Command, allowlist: &[String]) {
    cmd.env_clear();
    for key in SAFE_DEFAULT_ENV_VARS {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
    for key in allowlist {
        let trimmed = key.trim();
        if !trimmed.is_empty()
            && let Some(val) = std::env::var_os(trimmed)
        {
            cmd.env(trimmed, val);
        }
    }
}

/// Resolve the capbolt state directory (`CAPBOLT_HOME` or `~/.capbolt`).
#[cfg(feature = "os")]
pub fn capbolt_home_dir() -> PathBuf {
    if let Ok(custom) = std::env::var("CAPBOLT_HOME")
        && !custom.trim().is_empty()
    {
        return PathBuf::from(custom);
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".capbolt");
    }
    if let Ok(profile) = std::env::var("USERPROFILE") {
        return PathBuf::from(profile).join(".capbolt");
    }
    PathBuf::from(".capbolt")
}

/// Resolve the HITL approval directory (`CAPBOLT_APPROVAL_DIR`, defaulting to `capbolt_home_dir()`).
///
/// Operators should place this directory where the agent process cannot write to it.
#[cfg(feature = "os")]
pub fn capbolt_approval_dir() -> PathBuf {
    if let Ok(custom) = std::env::var("CAPBOLT_APPROVAL_DIR")
        && !custom.trim().is_empty()
    {
        return PathBuf::from(custom);
    }
    capbolt_home_dir()
}

/// Fail-closed emergency kill-switch check (`<capbolt_home>/KILL_SWITCH`).
///
/// - If the file does NOT exist (`NotFound`), returns `Ok(())`.
/// - If the file EXISTS, OR if checking metadata fails (e.g., permission denied), returns `Err`.
#[cfg(feature = "os")]
pub fn check_kill_switch(capbolt_home: &Path) -> Result<(), String> {
    let ks_path = capbolt_home.join("KILL_SWITCH");
    match fs::symlink_metadata(&ks_path) {
        Ok(_) => Err(format!(
            "emergency kill switch active at '{}'",
            ks_path.display()
        )),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!(
            "kill switch state unreadable at '{}' (fail-closed): {e}",
            ks_path.display()
        )),
    }
}
