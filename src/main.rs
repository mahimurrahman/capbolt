#![forbid(unsafe_code)]

//! `capbolt` CLI — Small, deterministic, fail-closed MCP runtime security proxy.

use capbolt::audit::{export_audit_sarif, verify_audit_log_with_key};
use capbolt::bench::run_benchmark;
use capbolt::clients::{
    McpClient, absolutize_path, discover_client_configs, resolve_capbolt_bin, unwrap_client_config,
    wrap_client_config_with_options,
};
use capbolt::demo::{run_demo, run_embedded_mock_server};
use capbolt::doctor::{
    DoctorOptions, doctor_has_high_or_critical, render_doctor_human, render_doctor_json,
    render_doctor_sarif, run_doctor,
};
use capbolt::hitl::PendingApprovalStore;
use capbolt::lockfile::{Lockfile, probe_upstream_tools};
use capbolt::policy::{PolicyConfig, capbolt_approval_dir, capbolt_home_dir, check_kill_switch};
use capbolt::proxy::{SecurityGate, run_stdio_proxy};
use capbolt::redactor::sanitize_display_text;
use capbolt::signing::{AuditSigner, load_pubkey_hex};
use clap::{Parser, Subcommand};
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

#[derive(Parser)]
#[command(
    name = "capbolt",
    version,
    about = "Deterministic, default-deny MCP stdio security proxy in safe Rust"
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

    /// Scan MCP client configs, instruction files, HITL dir, keys, and audit logs offline
    Doctor {
        /// Target workspace directory to scan (defaults to current directory)
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Optional path to audit.jsonl to verify
        #[arg(long)]
        audit: Option<PathBuf>,
        /// Output report as JSON
        #[arg(long)]
        json: bool,
        /// Output non-info findings as SARIF 2.1.0 JSON
        #[arg(long)]
        sarif: bool,
        /// Exit non-zero if any high or critical finding is present
        #[arg(long)]
        strict: bool,
    },

    /// Atomically back up and wrap MCP client configs with absolute CapBolt/policy paths
    Init {
        /// Target MCP client (omit when using --auto)
        #[arg(long, value_enum)]
        client: Option<McpClient>,
        /// Auto-discover all existing MCP client configs on this machine
        #[arg(long)]
        auto: bool,
        #[arg(long)]
        policy: PathBuf,
        #[arg(long, default_value = "guest")]
        role: String,
        /// Optional path to `capbolt.lock` to wire into wrapped entries
        #[arg(long)]
        lock: Option<PathBuf>,
        /// Optional path to `audit.jsonl` to wire into wrapped entries
        #[arg(long)]
        audit: Option<PathBuf>,
        /// Override default client config path (single --client mode only)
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

    /// Probe an upstream MCP server (`initialize` + paginated `tools/list`) and write `capbolt.lock`
    Lock {
        #[arg(long, default_value = "capbolt.lock")]
        out: PathBuf,
        /// Print sanitized tool definitions and hashes and confirm before writing the lockfile
        #[arg(long)]
        review: bool,
        /// Skip interactive confirmation prompt when using --review (required for non-interactive stdin)
        #[arg(long)]
        yes: bool,
        /// Upstream MCP server command and arguments (after `--`)
        #[arg(last = true, required = true)]
        upstream: Vec<String>,
    },

    /// Approve a pending out-of-band HITL challenge ID
    Approve {
        /// Pending challenge ID (e.g. chg-xxxxxxxxxxxx)
        challenge_id: String,
        /// Skip interactive confirmation prompt (required for non-interactive stdin)
        #[arg(long)]
        yes: bool,
    },

    /// Explicitly deny a pending out-of-band HITL challenge ID
    Deny {
        /// Pending challenge ID (e.g. chg-xxxxxxxxxxxx)
        challenge_id: String,
    },

    /// List and interactively approve/deny pending HITL challenges
    Watch {
        /// Print pending challenges once and exit
        #[arg(long)]
        once: bool,
    },

    /// Generate an Ed25519 audit signing keypair (`ed25519.key` 0600 + `ed25519.pub`)
    Keygen {
        /// Output directory (defaults to `<approval_dir>/keys`)
        #[arg(long)]
        out_dir: Option<PathBuf>,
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

    /// Audit log verification and SARIF export commands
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
    /// Cryptographically verify a hash-chained (and optionally Ed25519-signed) `audit.jsonl` file
    Verify {
        /// Path to the audit JSONL file
        path: PathBuf,
        /// Optional path to `ed25519.pub` or raw 64-char hex public key
        #[arg(long)]
        pubkey: Option<String>,
    },
    /// Export DENY/QUARANTINE/REQUIRE_APPROVAL audit entries as SARIF 2.1.0 JSON
    Sarif {
        /// Path to the audit JSONL file
        path: PathBuf,
        /// Optional output file path (defaults to stdout)
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match dispatch(cli) {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("capbolt error: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn dispatch(cli: Cli) -> Result<ExitCode, String> {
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
            let gate = SecurityGate::new_with_approval_dir(
                policy_cfg,
                role,
                base,
                capbolt_home_dir(),
                capbolt_approval_dir(),
                lockfile,
                audit,
            )?;
            run_stdio_proxy(&gate, &upstream)?;
            Ok(ExitCode::SUCCESS)
        }

        Commands::Demo => {
            run_demo()?;
            Ok(ExitCode::SUCCESS)
        }

        Commands::Doctor {
            dir,
            audit,
            json,
            sarif,
            strict,
        } => {
            let target_dir = dir
                .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
            let opts = DoctorOptions {
                target_dir,
                audit_path: audit,
                capbolt_home: capbolt_home_dir(),
                approval_dir: capbolt_approval_dir(),
                client_configs: None,
            };
            let report = run_doctor(&opts);
            if sarif {
                println!("{}", render_doctor_sarif(&report)?);
            } else if json {
                println!("{}", render_doctor_json(&report)?);
            } else {
                print!("{}", render_doctor_human(&report));
            }
            if strict && doctor_has_high_or_critical(&report) {
                Ok(ExitCode::FAILURE)
            } else {
                Ok(ExitCode::SUCCESS)
            }
        }

        Commands::Init {
            client,
            auto,
            policy,
            role,
            lock,
            audit,
            config,
        } => {
            let capbolt_bin = resolve_capbolt_bin();
            let abs_policy = absolutize_path(&policy);
            let abs_lock = lock.as_deref().map(absolutize_path);
            let abs_audit = audit.as_deref().map(absolutize_path);

            if auto {
                if config.is_some() {
                    return Err("--config cannot be combined with --auto".into());
                }
                let discovered = discover_client_configs();
                if discovered.is_empty() {
                    println!("No existing MCP client config files discovered.");
                    return Ok(ExitCode::SUCCESS);
                }
                let mut total = 0usize;
                for (cli_kind, cfg_path) in discovered {
                    let count = wrap_client_config_with_options(
                        cli_kind,
                        &cfg_path,
                        &abs_policy,
                        &role,
                        &capbolt_bin,
                        abs_lock.as_deref(),
                        abs_audit.as_deref(),
                    )?;
                    total += count;
                    println!(
                        "Wrapped {count} {} server(s) in '{}' (using '{}').",
                        cli_kind.display_name(),
                        cfg_path.display(),
                        capbolt_bin
                    );
                }
                println!("Total wrapped MCP server(s): {total}.");
                return Ok(ExitCode::SUCCESS);
            }

            let Some(cli_kind) = client else {
                return Err("specify either --client <CLIENT> or --auto".into());
            };
            let cfg_path = config.unwrap_or_else(|| cli_kind.default_config_path());
            let count = wrap_client_config_with_options(
                cli_kind,
                &cfg_path,
                &abs_policy,
                &role,
                &capbolt_bin,
                abs_lock.as_deref(),
                abs_audit.as_deref(),
            )?;
            println!(
                "Wrapped {count} MCP server(s) in '{}' (atomic backup saved, bin='{}').",
                cfg_path.display(),
                capbolt_bin
            );
            Ok(ExitCode::SUCCESS)
        }

        Commands::Unwrap { client, config } => {
            let cfg_path = config.unwrap_or_else(|| client.default_config_path());
            let count = unwrap_client_config(client, &cfg_path)?;
            println!(
                "Unwrapped {count} MCP server(s) in '{}'.",
                cfg_path.display()
            );
            Ok(ExitCode::SUCCESS)
        }

        Commands::Lock {
            out,
            review,
            yes,
            upstream,
        } => {
            let tools = probe_upstream_tools(&upstream, Duration::from_secs(15))?;
            let mut lockfile = Lockfile::new();
            lockfile.pin_tools(&tools).map_err(|e| e.to_string())?;

            if review {
                println!(
                    "Discovered {} tool(s) (sanitized for terminal review):",
                    tools.len()
                );
                for tool in &tools {
                    let name = tool
                        .get("name")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("<unnamed>");
                    let desc = tool
                        .get("description")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("");
                    let sha = lockfile
                        .pins
                        .get(name)
                        .map(String::as_str)
                        .unwrap_or("<unpinned>");
                    let pretty =
                        serde_json::to_string_pretty(tool).unwrap_or_else(|_| tool.to_string());
                    println!(
                        "\n--- {} (sha256: {}) ---",
                        sanitize_display_text(name),
                        sha
                    );
                    if !desc.is_empty() {
                        println!("description: {}", sanitize_display_text(desc));
                    }
                    println!("{}", sanitize_display_text(&pretty));
                }
                println!();

                if !yes {
                    if !io::stdin().is_terminal() {
                        return Err(
                            "non-interactive stdin with --review requires --yes to write lockfile"
                                .into(),
                        );
                    }
                    print!(
                        "Pin these {} tool(s) to '{}'? [y/N]: ",
                        lockfile.pins.len(),
                        out.display()
                    );
                    io::stdout().flush().map_err(|e| e.to_string())?;
                    let mut reply = String::new();
                    io::stdin()
                        .read_line(&mut reply)
                        .map_err(|e| e.to_string())?;
                    let ans = reply.trim().to_ascii_lowercase();
                    if ans != "y" && ans != "yes" {
                        println!("Aborted; lockfile '{}' was not written.", out.display());
                        return Ok(ExitCode::FAILURE);
                    }
                }
            }

            lockfile.save(&out).map_err(|e| e.to_string())?;
            println!(
                "Pinned {} tool(s) to '{}'.",
                lockfile.pins.len(),
                out.display()
            );
            Ok(ExitCode::SUCCESS)
        }

        Commands::Approve { challenge_id, yes } => {
            let approval_dir = capbolt_approval_dir();
            let challenge = PendingApprovalStore::load_pending(&approval_dir, &challenge_id)
                .map_err(|e| e.to_string())?;
            println!("{}", challenge.format_raw_review());
            if !yes {
                if !io::stdin().is_terminal() {
                    return Err(format!(
                        "non-interactive stdin requires --yes to approve challenge '{challenge_id}'"
                    ));
                }
                print!("Approve this call? [y/N]: ");
                io::stdout().flush().map_err(|e| e.to_string())?;
                let mut reply = String::new();
                io::stdin()
                    .read_line(&mut reply)
                    .map_err(|e| e.to_string())?;
                let ans = reply.trim().to_ascii_lowercase();
                if ans != "y" && ans != "yes" {
                    println!("Aborted; challenge '{challenge_id}' left untouched.");
                    return Ok(ExitCode::FAILURE);
                }
            }
            let token = PendingApprovalStore::approve_id_in_dir(&approval_dir, &challenge_id)
                .map_err(|e| e.to_string())?;
            println!("Approved challenge '{challenge_id}'. Single-use token:\n{token}");
            Ok(ExitCode::SUCCESS)
        }

        Commands::Deny { challenge_id } => {
            let approval_dir = capbolt_approval_dir();
            PendingApprovalStore::deny_id_in_dir(&approval_dir, &challenge_id)
                .map_err(|e| e.to_string())?;
            println!("Denied challenge '{challenge_id}'.");
            Ok(ExitCode::SUCCESS)
        }

        Commands::Watch { once } => {
            run_watch(once)?;
            Ok(ExitCode::SUCCESS)
        }

        Commands::Keygen { out_dir } => {
            let keys_dir = out_dir.unwrap_or_else(|| capbolt_approval_dir().join("keys"));
            let signer = AuditSigner::generate()?;
            let (priv_path, pub_path) = signer.save_keypair(&keys_dir)?;
            println!(
                "Generated Ed25519 signing keypair:\n  key_id : {}\n  private: {} (0600)\n  public : {}\n  pubkey : {}",
                signer.key_id,
                priv_path.display(),
                pub_path.display(),
                signer.public_key_hex
            );
            Ok(ExitCode::SUCCESS)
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
            Ok(ExitCode::SUCCESS)
        }

        Commands::Audit { action } => match action {
            AuditAction::Verify { path, pubkey } => {
                let pubkey_hex = match pubkey.as_deref() {
                    Some(pk) => Some(load_pubkey_hex(pk)?),
                    None => None,
                };
                match verify_audit_log_with_key(&path, pubkey_hex.as_deref()) {
                    Ok(report) => {
                        println!(
                            "OK: audit chain valid ({} entries, {} signed, head={}...)",
                            report.entries_checked,
                            report.signed_entries,
                            &report.head_hash[..16]
                        );
                        Ok(ExitCode::SUCCESS)
                    }
                    Err(err) => Err(format!("AUDIT CHAIN TAMPERED — {err}")),
                }
            }
            AuditAction::Sarif { path, out } => {
                let sarif = export_audit_sarif(&path)?;
                let pretty = serde_json::to_string_pretty(&sarif).map_err(|e| e.to_string())?;
                if let Some(out_path) = out {
                    if let Some(parent) = out_path.parent()
                        && !parent.as_os_str().is_empty()
                    {
                        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                    }
                    fs::write(&out_path, format!("{pretty}\n")).map_err(|e| e.to_string())?;
                    println!("Wrote SARIF 2.1.0 report to '{}'.", out_path.display());
                } else {
                    println!("{pretty}");
                }
                Ok(ExitCode::SUCCESS)
            }
        },

        Commands::Bench { iterations } => {
            run_benchmark(iterations)?;
            Ok(ExitCode::SUCCESS)
        }

        Commands::InternalMockServer => {
            run_embedded_mock_server()?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn run_watch(once: bool) -> Result<(), String> {
    let approval_dir = capbolt_approval_dir();
    let print_pending = |items: &[capbolt::hitl::ApprovalChallenge]| {
        if items.is_empty() {
            println!("No pending HITL challenges.");
            return;
        }
        println!("=== Pending HITL Challenges ({}) ===", items.len());
        for c in items {
            let now = capbolt::hitl::now_unix_secs();
            let rem = c.expires_at.saturating_sub(now);
            println!(
                "- {} | role={} | tool={} | expires_in={}s\n  args: {}\n  sha256: {}",
                sanitize_display_text(&c.challenge_id),
                sanitize_display_text(&c.role),
                sanitize_display_text(&c.tool_name),
                rem,
                sanitize_display_text(&c.canonical_args),
                c.args_sha256
            );
        }
    };

    if once {
        let items = PendingApprovalStore::list_pending(&approval_dir);
        print_pending(&items);
        return Ok(());
    }

    let stdin = io::stdin();
    let mut line = String::new();
    loop {
        let items = PendingApprovalStore::list_pending(&approval_dir);
        print_pending(&items);
        print!("Action [a [id] | d [id] | r | q]: ");
        io::stdout().flush().map_err(|e| e.to_string())?;
        line.clear();
        let n = stdin.read_line(&mut line).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        let mut parts = line.split_whitespace();
        let Some(cmd) = parts.next() else {
            continue;
        };
        match cmd.to_ascii_lowercase().as_str() {
            "q" | "quit" | "exit" => break,
            "r" | "refresh" => continue,
            "a" | "approve" => {
                let target = parts
                    .next()
                    .map(String::from)
                    .or_else(|| items.first().map(|c| c.challenge_id.clone()));
                if let Some(id) = target {
                    match PendingApprovalStore::approve_id_in_dir(&approval_dir, &id) {
                        Ok(_) => println!("Approved '{id}'."),
                        Err(err) => println!("Approve failed for '{id}': {err}"),
                    }
                } else {
                    println!("No pending challenge to approve.");
                }
            }
            "d" | "deny" => {
                let target = parts
                    .next()
                    .map(String::from)
                    .or_else(|| items.first().map(|c| c.challenge_id.clone()));
                if let Some(id) = target {
                    match PendingApprovalStore::deny_id_in_dir(&approval_dir, &id) {
                        Ok(()) => println!("Denied '{id}'."),
                        Err(err) => println!("Deny failed for '{id}': {err}"),
                    }
                } else {
                    println!("No pending challenge to deny.");
                }
            }
            other => println!("Unknown command '{other}'."),
        }
    }
    Ok(())
}
