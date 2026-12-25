#![forbid(unsafe_code)]

//! `capbolt` CLI — Small, deterministic, fail-closed MCP runtime security proxy.

use capbolt::audit::verify_audit_log;
use capbolt::bench::run_benchmark;
use capbolt::clients::{McpClient, unwrap_client_config, wrap_client_config};
use capbolt::demo::{run_demo, run_embedded_mock_server};
use capbolt::hitl::PendingApprovalStore;
use capbolt::lockfile::Lockfile;
use capbolt::policy::{PolicyConfig, capbolt_home_dir, check_kill_switch};
use capbolt::proxy::{SecurityGate, run_stdio_proxy};
use clap::{Parser, Subcommand};
use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};

#[derive(Parser)]
#[command(
    name = "capbolt",
    version,
    about = "Small, deterministic, fail-closed MCP runtime security proxy in Rust"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run the transparent 7-layer stdio MCP security proxy
    Proxy {
        /// Path to declarative YAML policy file
        #[arg(long)]
        policy: PathBuf,
        /// Out-of-band actor role (never supplied by LLM)
        #[arg(long, env = "CAPBOLT_ROLE", default_value = "guest")]
        role: String,
        /// Optional path to SHA-256 tool schema lockfile (`capbolt.lock`)
        #[arg(long)]
        lock: Option<PathBuf>,
        /// Path to hash-chained JSONL audit log
        #[arg(long, env = "CAPBOLT_AUDIT_LOG", default_value = "audit.jsonl")]
        audit: PathBuf,
        /// Working base directory for relative path_jail roots
        #[arg(long)]
        base_dir: Option<PathBuf>,
        /// Upstream MCP server command and arguments (after `--`)
        #[arg(last = true, required = true)]
        upstream: Vec<String>,
    },

    /// Run the zero-API-key 6-attack live showcase
    Demo,

    /// Atomically back up and wrap an MCP client config (Claude Desktop, Claude Code, Cursor, VS Code)
    Init {
        #[arg(long, value_enum)]
        client: McpClient,
        #[arg(long)]
        policy: PathBuf,
        #[arg(long, default_value = "guest")]
        role: String,
        /// Override default client config path
        #[arg(long)]
        config: Option<PathBuf>,
    },

    /// Unwrap a previously wrapped MCP client config back to its original commands
    Unwrap {
        #[arg(long, value_enum)]
        client: McpClient,
        /// Override default client config path
        #[arg(long)]
        config: Option<PathBuf>,
    },

    /// Probe an upstream MCP server's `tools/list` and write SHA-256 pins to `capbolt.lock`
    Lock {
        #[arg(long, default_value = "capbolt.lock")]
        out: PathBuf,
        /// Upstream MCP server command and arguments (after `--`)
        #[arg(last = true, required = true)]
        upstream: Vec<String>,
    },

    /// Approve a pending out-of-band HITL challenge ID
    Approve {
        /// Pending challenge ID (e.g. chg-xxxxxxxxxxxx)
        challenge_id: String,
    },

    /// Manage the emergency fail-closed kill switch (~/.capbolt/KILL_SWITCH)
    Kill {
        /// Activate kill switch (blocks all tool calls immediately)
        #[arg(long)]
        on: bool,
        /// Deactivate kill switch
        #[arg(long)]
        off: bool,
    },

    /// Audit log verification commands
    Audit {
        #[command(subcommand)]
        action: AuditAction,
    },

    /// Run live stdio loopback & hot-path p50/p95/p99 latency benchmark
    Bench {
        #[arg(long, default_value_t = 500)]
        iterations: usize,
    },

    /// Hidden embedded mock MCP server used by `demo` and `bench`
    #[command(hide = true)]
    InternalMockServer,
}

#[derive(Subcommand)]
enum AuditAction {
    /// Cryptographically verify a hash-chained `audit.jsonl` file
    Verify {
        /// Path to the audit JSONL file
        path: PathBuf,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match dispatch(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("capbolt error: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn dispatch(cli: Cli) -> Result<(), String> {
    match cli.command {
        Commands::Proxy {
            policy,
            role,
            lock,
            audit,
            base_dir,
            upstream,
        } => {
            let policy_cfg = PolicyConfig::load_from_path(&policy)?;
            let lockfile = match lock {
                Some(ref lp) => Some(Lockfile::load(lp).map_err(|e| e.to_string())?),
                None => None,
            };
            let base = base_dir
                .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
            let gate =
                SecurityGate::new(policy_cfg, role, base, capbolt_home_dir(), lockfile, audit)?;
            run_stdio_proxy(&gate, &upstream)
        }

        Commands::Demo => run_demo(),

        Commands::Init {
            client,
            policy,
            role,
            config,
        } => {
            let cfg_path = config.unwrap_or_else(|| client.default_config_path());
            let count = wrap_client_config(client, &cfg_path, &policy, &role, "capbolt")?;
            println!(
                "Wrapped {count} MCP server(s) in '{}' (atomic backup saved).",
                cfg_path.display()
            );
            Ok(())
        }

        Commands::Unwrap { client, config } => {
            let cfg_path = config.unwrap_or_else(|| client.default_config_path());
            let count = unwrap_client_config(client, &cfg_path)?;
            println!(
                "Unwrapped {count} MCP server(s) in '{}'.",
                cfg_path.display()
            );
            Ok(())
        }

        Commands::Lock { out, upstream } => generate_lockfile(&out, &upstream),

        Commands::Approve { challenge_id } => {
            let home = capbolt_home_dir();
            let mut store = PendingApprovalStore::load(&home);
            let token = store.approve_id(&challenge_id).map_err(|e| e.to_string())?;
            store.save(&home)?;
            println!("Approved challenge '{challenge_id}'. Single-use token:\n{token}");
            Ok(())
        }

        Commands::Kill { on, off } => {
            let home = capbolt_home_dir();
            let ks = home.join("KILL_SWITCH");
            if on && off {
                return Err("cannot specify both --on and --off".into());
            }
            if on {
                fs::create_dir_all(&home).map_err(|e| e.to_string())?;
                fs::write(&ks, "ACTIVE\n").map_err(|e| e.to_string())?;
                println!(
                    "KILL_SWITCH ACTIVATED at '{}'. All MCP tool calls will fail closed.",
                    ks.display()
                );
            } else if off {
                if ks.exists() {
                    fs::remove_file(&ks).map_err(|e| e.to_string())?;
                }
                println!("KILL_SWITCH deactivated.");
            } else {
                match check_kill_switch(&home) {
                    Ok(()) => println!("KILL_SWITCH status: INACTIVE"),
                    Err(msg) => println!("KILL_SWITCH status: ACTIVE ({msg})"),
                }
            }
            Ok(())
        }

        Commands::Audit { action } => match action {
            AuditAction::Verify { path } => match verify_audit_log(&path) {
                Ok(report) => {
                    println!(
                        "OK: audit chain valid ({} entries, head={}...)",
                        report.entries_checked,
                        &report.head_hash[..16]
                    );
                    Ok(())
                }
                Err(err) => Err(format!("AUDIT CHAIN TAMPERED — {err}")),
            },
        },

        Commands::Bench { iterations } => run_benchmark(iterations),

        Commands::InternalMockServer => run_embedded_mock_server(),
    }
}

fn generate_lockfile(out_path: &std::path::Path, upstream: &[String]) -> Result<(), String> {
    if upstream.is_empty() {
        return Err("upstream command cannot be empty".into());
    }
    let mut child = Command::new(&upstream[0])
        .args(&upstream[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("failed to spawn upstream '{}': {e}", upstream[0]))?;

    let mut stdin = child.stdin.take().ok_or("missing upstream stdin")?;
    let mut stdout = BufReader::new(child.stdout.take().ok_or("missing upstream stdout")?);

    let req = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} });
    writeln!(stdin, "{req}").map_err(|e| e.to_string())?;
    stdin.flush().map_err(|e| e.to_string())?;

    let mut line = String::new();
    stdout.read_line(&mut line).map_err(|e| e.to_string())?;
    let _ = child.kill();
    let _ = child.wait();

    let resp: Value = serde_json::from_str(line.trim())
        .map_err(|e| format!("invalid tools/list JSON from upstream: {e}"))?;
    let tools = resp
        .pointer("/result/tools")
        .and_then(Value::as_array)
        .ok_or("upstream tools/list response missing result.tools array")?;

    let mut lockfile = Lockfile::new();
    lockfile.pin_tools(tools).map_err(|e| e.to_string())?;
    lockfile.save(out_path).map_err(|e| e.to_string())?;
    println!(
        "Pinned {} tool(s) to '{}'.",
        lockfile.pins.len(),
        out_path.display()
    );
    Ok(())
}
