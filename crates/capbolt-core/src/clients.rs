//! Atomic Backup + Wrap/Unwrap for MCP Client Configs
//! (Claude Desktop, Claude Code, Cursor, VS Code).

use clap::ValueEnum;
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum McpClient {
    ClaudeDesktop,
    ClaudeCode,
    Cursor,
    Vscode,
}

impl McpClient {
    pub fn default_config_path(self) -> PathBuf {
        let home = std::env::var("HOME")
            .or_else(|_| std::env::var("USERPROFILE"))
            .unwrap_or_else(|_| ".".to_string());
        let h = PathBuf::from(home);
        match self {
            Self::ClaudeDesktop => {
                if cfg!(target_os = "macos") {
                    h.join("Library/Application Support/Claude/claude_desktop_config.json")
                } else if cfg!(target_os = "windows") {
                    h.join("AppData/Roaming/Claude/claude_desktop_config.json")
                } else {
                    h.join(".config/Claude/claude_desktop_config.json")
                }
            }
            Self::ClaudeCode => h.join(".claude.json"),
            Self::Cursor => h.join(".cursor/mcp.json"),
            Self::Vscode => PathBuf::from(".vscode/mcp.json"),
        }
    }

    pub fn servers_key(self) -> &'static str {
        match self {
            Self::Vscode => "servers",
            Self::ClaudeDesktop | Self::ClaudeCode | Self::Cursor => "mcpServers",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::ClaudeDesktop => "claude-desktop",
            Self::ClaudeCode => "claude-code",
            Self::Cursor => "cursor",
            Self::Vscode => "vscode",
        }
    }
}

/// Resolve the absolute path to the currently executing `capbolt` binary, falling back to `"capbolt"`.
pub fn resolve_capbolt_bin() -> String {
    std::env::current_exe()
        .ok()
        .and_then(|p| fs::canonicalize(&p).ok().or(Some(p)))
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "capbolt".to_string())
}

/// Convert a relative or unnormalized path into an absolute path without requiring the file to exist.
pub fn absolutize_path(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    let mut normalized = PathBuf::new();
    for comp in joined.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}

/// Auto-discover existing MCP client config files at their platform default locations.
pub fn discover_client_configs() -> Vec<(McpClient, PathBuf)> {
    let mut found = Vec::new();
    for client in [
        McpClient::ClaudeDesktop,
        McpClient::ClaudeCode,
        McpClient::Cursor,
        McpClient::Vscode,
    ] {
        let p = client.default_config_path();
        if p.is_file() {
            found.push((client, p));
        }
    }
    found
}

/// Atomically write bytes to `target` using a sibling temp file + `fs::rename`.
fn atomic_write(target: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = target.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| format!("failed to create config dir: {e}"))?;
    }
    let tmp = target.with_extension("capbolt.tmp");
    fs::write(&tmp, content).map_err(|e| format!("failed to write temp config: {e}"))?;
    fs::rename(&tmp, target).map_err(|e| format!("failed to atomically replace config: {e}"))
}

/// Atomically back up the MCP client config (`<config>.capbolt.bak`) and wrap all
/// `stdio` server entries with `capbolt proxy --policy <policy> --role <role> -- <orig_cmd...>`.
pub fn wrap_client_config(
    client: McpClient,
    config_path: &Path,
    policy_path: &Path,
    role: &str,
    capbolt_bin: &str,
) -> Result<usize, String> {
    wrap_client_config_with_options(
        client,
        config_path,
        policy_path,
        role,
        capbolt_bin,
        None,
        None,
    )
}

/// Atomically back up the MCP client config and wrap all `stdio` server entries (including
/// nested `projects.<path>.mcpServers` for Claude Code) with optional `--lock` and `--audit`.
pub fn wrap_client_config_with_options(
    client: McpClient,
    config_path: &Path,
    policy_path: &Path,
    role: &str,
    capbolt_bin: &str,
    lock_path: Option<&Path>,
    audit_path: Option<&Path>,
) -> Result<usize, String> {
    let raw = fs::read_to_string(config_path)
        .map_err(|e| format!("failed to read '{}': {e}", config_path.display()))?;
    let backup_path = config_path.with_extension("capbolt.bak");
    if !backup_path.exists() {
        atomic_write(&backup_path, &raw)?;
    }

    let mut root: Value = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid JSON in '{}': {e}", config_path.display()))?;

    let key = client.servers_key();
    let mut found_any_map = false;
    let mut wrapped_count = 0usize;

    if let Some(servers) = root.get_mut(key).and_then(Value::as_object_mut) {
        found_any_map = true;
        wrapped_count += wrap_servers_map(
            servers,
            policy_path,
            role,
            capbolt_bin,
            lock_path,
            audit_path,
        );
    }

    // Claude Code (~/.claude.json) stores per-workspace servers under projects.<path>.mcpServers
    if client == McpClient::ClaudeCode
        && let Some(projects) = root.get_mut("projects").and_then(Value::as_object_mut)
    {
        for proj_val in projects.values_mut() {
            if let Some(servers) = proj_val
                .get_mut("mcpServers")
                .and_then(Value::as_object_mut)
            {
                found_any_map = true;
                wrapped_count += wrap_servers_map(
                    servers,
                    policy_path,
                    role,
                    capbolt_bin,
                    lock_path,
                    audit_path,
                );
            }
        }
    }

    if !found_any_map {
        return Err(format!(
            "config '{}' missing '{key}' object",
            config_path.display()
        ));
    }

    let updated = serde_json::to_string_pretty(&root).map_err(|e| e.to_string())?;
    atomic_write(config_path, &format!("{updated}\n"))?;
    Ok(wrapped_count)
}

fn wrap_servers_map(
    servers: &mut serde_json::Map<String, Value>,
    policy_path: &Path,
    role: &str,
    capbolt_bin: &str,
    lock_path: Option<&Path>,
    audit_path: Option<&Path>,
) -> usize {
    let mut wrapped_count = 0usize;
    for entry in servers.values_mut() {
        let Some(obj) = entry.as_object_mut() else {
            continue;
        };
        let Some(orig_cmd) = obj.get("command").and_then(Value::as_str).map(String::from) else {
            continue;
        };
        if is_capbolt_command(&orig_cmd, capbolt_bin) {
            continue; // Already wrapped
        }
        let orig_args: Vec<String> = obj
            .get("args")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();

        let mut new_args = vec![
            "proxy".to_string(),
            "--policy".to_string(),
            policy_path.display().to_string(),
            "--role".to_string(),
            role.to_string(),
        ];
        if let Some(lp) = lock_path {
            new_args.push("--lock".to_string());
            new_args.push(lp.display().to_string());
        }
        if let Some(ap) = audit_path {
            new_args.push("--audit".to_string());
            new_args.push(ap.display().to_string());
        }
        new_args.push("--".to_string());
        new_args.push(orig_cmd);
        new_args.extend(orig_args);

        obj.insert("command".to_string(), json!(capbolt_bin));
        obj.insert("args".to_string(), json!(new_args));
        wrapped_count += 1;
    }
    wrapped_count
}

pub fn is_capbolt_command(cmd: &str, capbolt_bin: &str) -> bool {
    cmd == capbolt_bin
        || cmd == "capbolt"
        || cmd == "capbolt.exe"
        || cmd.ends_with("/capbolt")
        || cmd.ends_with("/capbolt.exe")
        || cmd.ends_with("\\capbolt")
        || cmd.ends_with("\\capbolt.exe")
}

/// Unwrap all `capbolt proxy ... -- <orig_cmd...>` entries in an MCP client config,
/// restoring original commands and args atomically.
pub fn unwrap_client_config(client: McpClient, config_path: &Path) -> Result<usize, String> {
    let raw = fs::read_to_string(config_path)
        .map_err(|e| format!("failed to read '{}': {e}", config_path.display()))?;
    let mut root: Value = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid JSON in '{}': {e}", config_path.display()))?;

    let key = client.servers_key();
    let mut found_any_map = false;
    let mut unwrapped_count = 0usize;

    if let Some(servers) = root.get_mut(key).and_then(Value::as_object_mut) {
        found_any_map = true;
        unwrapped_count += unwrap_servers_map(servers);
    }

    if client == McpClient::ClaudeCode
        && let Some(projects) = root.get_mut("projects").and_then(Value::as_object_mut)
    {
        for proj_val in projects.values_mut() {
            if let Some(servers) = proj_val
                .get_mut("mcpServers")
                .and_then(Value::as_object_mut)
            {
                found_any_map = true;
                unwrapped_count += unwrap_servers_map(servers);
            }
        }
    }

    if !found_any_map {
        return Err(format!(
            "config '{}' missing '{key}' object",
            config_path.display()
        ));
    }

    let updated = serde_json::to_string_pretty(&root).map_err(|e| e.to_string())?;
    atomic_write(config_path, &format!("{updated}\n"))?;
    Ok(unwrapped_count)
}

fn unwrap_servers_map(servers: &mut serde_json::Map<String, Value>) -> usize {
    let mut unwrapped_count = 0usize;
    for entry in servers.values_mut() {
        let Some(obj) = entry.as_object_mut() else {
            continue;
        };
        let Some(cmd) = obj.get("command").and_then(Value::as_str) else {
            continue;
        };
        if !is_capbolt_command(cmd, "capbolt") {
            continue;
        }
        let args: Vec<String> = obj
            .get("args")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();

        if let Some(sep_pos) = args.iter().position(|a| a == "--")
            && sep_pos + 1 < args.len()
        {
            let orig_cmd = args[sep_pos + 1].clone();
            let orig_args = args[sep_pos + 2..].to_vec();
            obj.insert("command".to_string(), json!(orig_cmd));
            obj.insert("args".to_string(), json!(orig_args));
            unwrapped_count += 1;
        }
    }
    unwrapped_count
}
