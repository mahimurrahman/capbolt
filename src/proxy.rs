//! Layer 7 — 7-Layer Deterministic Security Gate & Transparent `stdio` MCP Subprocess Proxy.
//!
//! Strict `stdio` discipline:
//! - `stdout` carries ONLY JSON-RPC 2.0 frames.
//! - All diagnostics, warnings, and HITL banners go exclusively to `stderr`.
//! - Clean child teardown on EOF, SIGINT, or SIGTERM.

use crate::admission::{admit_frame, canonicalize_jcs, sha256_hex, uniform_deny_message};
use crate::audit::{AuditEventInput, AuditWriter};
use crate::hardening::validate_tool_args;
use crate::hitl::{ApprovalChallenge, HitlManager};
use crate::lockfile::Lockfile;
use crate::policy::{PolicyConfig, PolicyDecision, check_kill_switch};
use crate::redactor::SecretRedactor;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use uuid::Uuid;

/// Decision returned by `SecurityGate::evaluate_tool_call`.
#[derive(Debug, Clone)]
pub enum GateVerdict {
    Allow {
        audit_id: String,
        schema_hash: Option<String>,
        latency_us: u64,
    },
    Deny {
        audit_id: String,
        rule_id: &'static str,
        external_message: String,
        internal_reason: String,
    },
    RequireApproval {
        audit_id: String,
        challenge: ApprovalChallenge,
    },
}

/// Core 7-layer deterministic security gate (zero external LLM calls, zero blocking disk I/O on hot path).
pub struct SecurityGate {
    pub policy: PolicyConfig,
    pub role: String,
    pub base_dir: PathBuf,
    pub capbolt_home: PathBuf,
    pub lockfile: Option<Lockfile>,
    pub live_tool_hashes: Mutex<HashMap<String, String>>,
    pub hitl: HitlManager,
    pub redactor: SecretRedactor,
    pub audit: AuditWriter,
    pub quiet_stderr: bool,
}

impl SecurityGate {
    pub fn new(
        policy: PolicyConfig,
        role: String,
        base_dir: PathBuf,
        capbolt_home: PathBuf,
        lockfile: Option<Lockfile>,
        audit_log_path: PathBuf,
    ) -> Result<Self, String> {
        let ttl = policy.hitl_ttl_seconds;
        let audit = AuditWriter::spawn(audit_log_path)?;
        Ok(Self {
            policy,
            role,
            base_dir,
            capbolt_home,
            lockfile,
            live_tool_hashes: Mutex::new(HashMap::new()),
            hitl: HitlManager::new(ttl),
            redactor: SecretRedactor::new(),
            audit,
            quiet_stderr: false,
        })
    }

    /// Process a `tools/list` response from upstream: verify/quarantine mutated tools against
    /// `capbolt.lock` (OWASP MCP03) and prune denied tools for the active role (OWASP MCP10).
    pub fn filter_tools_list_response(&self, response: &mut Value) -> (usize, Vec<String>) {
        let mut quarantined: Vec<String> = Vec::new();

        if let Some(tools_arr) = response
            .get_mut("result")
            .and_then(|r| r.get_mut("tools"))
            .and_then(Value::as_array_mut)
        {
            let mut live_map = self.live_tool_hashes.lock().ok();
            tools_arr.retain(|tool| {
                let Ok((name, digest)) = crate::lockfile::hash_tool_definition(tool) else {
                    return false;
                };
                if let Some(ref mut map) = live_map {
                    map.insert(name.clone(), digest.clone());
                }
                if let Some(ref lf) = self.lockfile
                    && let Err(err) = lf.verify_tool(tool)
                {
                    let audit_id = short_audit_id();
                    self.audit.log_non_blocking(AuditEventInput {
                        audit_id,
                        role: self.role.clone(),
                        tool: name.clone(),
                        verdict: "QUARANTINE".to_string(),
                        rule_id: "SCHEMA_RUG_PULL".to_string(),
                        reason: err.to_string(),
                        args_sha256: sha256_hex("{}"),
                        redacted_args: json!({}),
                        latency_us: 0,
                        schema_hash: Some(digest),
                    });
                    quarantined.push(name);
                    return false;
                }
                true
            });
        }

        let pruned = self.policy.prune_tools_list(&self.role, response);
        (pruned, quarantined)
    }

    /// Evaluate a `tools/call` request through Layers 2, 3, and 4, and enqueue Layer 6 audit telemetry.
    pub fn evaluate_tool_call(
        &self,
        tool_name: &str,
        args: &Value,
        approval_token: Option<&str>,
        live_tool_def: Option<&Value>,
    ) -> GateVerdict {
        let t0 = Instant::now();
        let audit_id = short_audit_id();
        let args_sha256 = sha256_hex(&canonicalize_jcs(args));

        // 1. Emergency Kill Switch check (fail-closed if present OR unreadable)
        if let Err(reason) = check_kill_switch(&self.capbolt_home) {
            return self.deny(
                &audit_id,
                tool_name,
                args,
                &args_sha256,
                "KILL_SWITCH_ACTIVE",
                reason,
                None,
                t0,
            );
        }

        // 2. Lockfile schema pinning / rug-pull verification (OWASP MCP03)
        let mut verified_schema_hash: Option<String> = None;
        if let Some(ref lf) = self.lockfile {
            if let Some(def) = live_tool_def {
                match lf.verify_tool(def) {
                    Ok(digest) => verified_schema_hash = Some(digest),
                    Err(err) => {
                        return self.deny(
                            &audit_id,
                            tool_name,
                            args,
                            &args_sha256,
                            "SCHEMA_RUG_PULL",
                            err.to_string(),
                            None,
                            t0,
                        );
                    }
                }
            } else if let Ok(live_map) = self.live_tool_hashes.lock()
                && let Some(observed) = live_map.get(tool_name)
            {
                if let Err(err) = lf.verify_digest(tool_name, observed) {
                    return self.deny(
                        &audit_id,
                        tool_name,
                        args,
                        &args_sha256,
                        "SCHEMA_RUG_PULL",
                        err.to_string(),
                        Some(observed.clone()),
                        t0,
                    );
                }
                verified_schema_hash = Some(observed.clone());
            } else if !lf.pins.contains_key(tool_name) {
                return self.deny(
                    &audit_id,
                    tool_name,
                    args,
                    &args_sha256,
                    "UNPINNED_TOOL",
                    format!("tool '{tool_name}' is not pinned in capbolt.lock"),
                    None,
                    t0,
                );
            } else {
                verified_schema_hash = lf.pins.get(tool_name).cloned();
            }
        }

        // 3. RBAC / ABAC Policy Gate (fail-closed)
        let outcome = self.policy.evaluate_access(&self.role, tool_name);
        if outcome.decision == PolicyDecision::Deny {
            return self.deny(
                &audit_id,
                tool_name,
                args,
                &args_sha256,
                outcome.rule_id,
                outcome.internal_reason,
                verified_schema_hash,
                t0,
            );
        }

        // 4. Layer 3 Input Hardening (Path Jail, SQL Read-Only AST, SSRF Guard, Command Guard)
        if let Some(rule) = self.policy.tools.get(tool_name)
            && let Err(err) = validate_tool_args(rule, args, &self.base_dir)
        {
            return self.deny(
                &audit_id,
                tool_name,
                args,
                &args_sha256,
                "INPUT_HARDENING_DENY",
                err.to_string(),
                verified_schema_hash,
                t0,
            );
        }

        // 5. Layer 4 Cryptographically Bound HITL Gate
        if outcome.decision == PolicyDecision::RequireApproval {
            if let Some(token) = approval_token {
                match self
                    .hitl
                    .verify_and_consume(token, tool_name, args, &self.role, None)
                {
                    Ok(()) => {
                        let latency_us = t0.elapsed().as_micros() as u64;
                        self.audit.log_non_blocking(AuditEventInput {
                            audit_id: audit_id.clone(),
                            role: self.role.clone(),
                            tool: tool_name.to_string(),
                            verdict: "APPROVED".to_string(),
                            rule_id: "HITL_APPROVED".to_string(),
                            reason: "cryptographically bound single-use HITL approval verified"
                                .to_string(),
                            args_sha256,
                            redacted_args: args.clone(),
                            latency_us,
                            schema_hash: verified_schema_hash.clone(),
                        });
                        return GateVerdict::Allow {
                            audit_id,
                            schema_hash: verified_schema_hash,
                            latency_us,
                        };
                    }
                    Err(err) => {
                        return self.deny(
                            &audit_id,
                            tool_name,
                            args,
                            &args_sha256,
                            "HITL_VERIFY_FAIL",
                            err.to_string(),
                            verified_schema_hash,
                            t0,
                        );
                    }
                }
            }

            let challenge = self
                .hitl
                .create_challenge(tool_name, args, &self.role, None);
            let latency_us = t0.elapsed().as_micros() as u64;
            self.audit.log_non_blocking(AuditEventInput {
                audit_id: audit_id.clone(),
                role: self.role.clone(),
                tool: tool_name.to_string(),
                verdict: "REQUIRE_APPROVAL".to_string(),
                rule_id: "HITL_REQUIRED".to_string(),
                reason: format!("paused for HITL challenge '{}'", challenge.challenge_id),
                args_sha256,
                redacted_args: args.clone(),
                latency_us,
                schema_hash: verified_schema_hash,
            });
            return GateVerdict::RequireApproval {
                audit_id,
                challenge,
            };
        }

        // Allowed!
        let latency_us = t0.elapsed().as_micros() as u64;
        self.audit.log_non_blocking(AuditEventInput {
            audit_id: audit_id.clone(),
            role: self.role.clone(),
            tool: tool_name.to_string(),
            verdict: "ALLOW".to_string(),
            rule_id: outcome.rule_id.to_string(),
            reason: outcome.internal_reason,
            args_sha256,
            redacted_args: args.clone(),
            latency_us,
            schema_hash: verified_schema_hash.clone(),
        });

        GateVerdict::Allow {
            audit_id,
            schema_hash: verified_schema_hash,
            latency_us,
        }
    }

    /// Layer 5: Scrub secrets from an upstream JSON-RPC response before returning to the agent.
    pub fn redact_upstream_response(&self, response: &mut Value) -> Vec<&'static str> {
        self.redactor.redact_json_in_place(response)
    }

    #[allow(clippy::too_many_arguments)]
    fn deny(
        &self,
        audit_id: &str,
        tool_name: &str,
        args: &Value,
        args_sha256: &str,
        rule_id: &'static str,
        internal_reason: String,
        schema_hash: Option<String>,
        t0: Instant,
    ) -> GateVerdict {
        let latency_us = t0.elapsed().as_micros() as u64;
        self.audit.log_non_blocking(AuditEventInput {
            audit_id: audit_id.to_string(),
            role: self.role.clone(),
            tool: tool_name.to_string(),
            verdict: "DENY".to_string(),
            rule_id: rule_id.to_string(),
            reason: internal_reason.clone(),
            args_sha256: args_sha256.to_string(),
            redacted_args: args.clone(),
            latency_us,
            schema_hash,
        });
        GateVerdict::Deny {
            audit_id: audit_id.to_string(),
            rule_id,
            external_message: uniform_deny_message(audit_id),
            internal_reason,
        }
    }
}

pub fn short_audit_id() -> String {
    format!("cb-{}", &Uuid::new_v4().simple().to_string()[..12])
}

/// Build a JSON-RPC 2.0 error response using the uniform anti-enumeration message.
pub fn jsonrpc_deny_response(id: Value, audit_id: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": -32003,
            "message": uniform_deny_message(audit_id)
        }
    })
}

/// Run the transparent `stdio` subprocess proxy (Layer 7).
///
/// Spawns `upstream_cmd[0]` with `upstream_cmd[1..]` and proxies newline-delimited JSON-RPC 2.0
/// frames through Layers 1–6. Never writes non-JSON-RPC output to `stdout`.
pub fn run_stdio_proxy(gate: &SecurityGate, upstream_cmd: &[String]) -> Result<(), String> {
    if upstream_cmd.is_empty() {
        return Err("upstream command cannot be empty".to_string());
    }

    let mut child = Command::new(&upstream_cmd[0])
        .args(&upstream_cmd[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("failed to spawn upstream '{}': {e}", upstream_cmd[0]))?;

    let shutdown_flag = Arc::new(AtomicBool::new(false));
    let flag_for_signal = Arc::clone(&shutdown_flag);
    let _ = ctrlc::set_handler(move || {
        flag_for_signal.store(true, Ordering::SeqCst);
    });

    let child_stdin = child
        .stdin
        .take()
        .ok_or_else(|| "failed to open upstream stdin".to_string())?;
    let child_stdout = child
        .stdout
        .take()
        .ok_or_else(|| "failed to open upstream stdout".to_string())?;

    let stdin = io::stdin();
    let stdout = io::stdout();

    let res = proxy_loop(
        gate,
        BufReader::new(stdin.lock()),
        BufWriter::new(stdout.lock()),
        BufWriter::new(child_stdin),
        BufReader::new(child_stdout),
        &shutdown_flag,
    );

    teardown_child(&mut child);
    gate.audit.flush();
    res
}

/// Generic stdio proxy loop (also used directly by `demo`, `bench`, and integration tests).
pub fn proxy_loop<R1, W1, W2, R2>(
    gate: &SecurityGate,
    mut client_in: R1,
    mut client_out: W1,
    mut upstream_in: W2,
    mut upstream_out: R2,
    shutdown: &AtomicBool,
) -> Result<(), String>
where
    R1: BufRead,
    W1: Write,
    W2: Write,
    R2: BufRead,
{
    let mut line_buf = Vec::new();
    let mut up_buf = String::new();

    while !shutdown.load(Ordering::SeqCst) {
        line_buf.clear();
        let bytes_read = client_in
            .read_until(b'\n', &mut line_buf)
            .map_err(|e| format!("client stdin read error: {e}"))?;
        if bytes_read == 0 {
            break; // EOF -> clean teardown
        }

        // Trim trailing CR/LF
        while matches!(line_buf.last(), Some(b'\n' | b'\r')) {
            line_buf.pop();
        }
        if line_buf.is_empty() {
            continue;
        }

        // Layer 1: Admission & Anti-Enumeration
        let frame = match admit_frame(&line_buf) {
            Ok(v) => v,
            Err(err) => {
                let audit_id = short_audit_id();
                eprintln!("capbolt: admission denied ({audit_id}): {err}");
                gate.audit.log_non_blocking(AuditEventInput {
                    audit_id: audit_id.clone(),
                    role: gate.role.clone(),
                    tool: "_admission".to_string(),
                    verdict: "DENY".to_string(),
                    rule_id: "ADMISSION_DENY".to_string(),
                    reason: err.to_string(),
                    args_sha256: sha256_hex(""),
                    redacted_args: json!({}),
                    latency_us: 0,
                    schema_hash: None,
                });
                let resp = jsonrpc_deny_response(Value::Null, &audit_id);
                write_json_line(&mut client_out, &resp)?;
                continue;
            }
        };

        let id = frame.get("id").cloned().unwrap_or(Value::Null);
        let is_notification = frame.get("id").is_none();
        let method = frame.get("method").and_then(Value::as_str).unwrap_or("");

        // Intercept `tools/call` through Layers 2, 3, 4
        if method == "tools/call" {
            let params = frame.get("params").cloned().unwrap_or_else(|| json!({}));
            let tool_name = params
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let approval_token = params
                .get("_capbolt_approval")
                .and_then(Value::as_str)
                .or_else(|| {
                    params
                        .get("_meta")
                        .and_then(|m| m.get("capbolt_approval"))
                        .and_then(Value::as_str)
                });

            match gate.evaluate_tool_call(&tool_name, &args, approval_token, None) {
                GateVerdict::Allow { .. } => {}
                GateVerdict::Deny {
                    audit_id,
                    internal_reason,
                    ..
                } => {
                    eprintln!("capbolt: denied '{tool_name}' ({audit_id}): {internal_reason}");
                    let resp = jsonrpc_deny_response(id, &audit_id);
                    write_json_line(&mut client_out, &resp)?;
                    continue;
                }
                GateVerdict::RequireApproval {
                    audit_id,
                    challenge,
                } => {
                    eprintln!("{}", challenge.format_raw_review());
                    let resp = jsonrpc_deny_response(id, &audit_id);
                    write_json_line(&mut client_out, &resp)?;
                    continue;
                }
            }
        }

        // Forward clean JSON-RPC frame to upstream child
        write_json_line(&mut upstream_in, &frame)?;

        if is_notification {
            continue;
        }

        // Read response frame from upstream
        up_buf.clear();
        let up_read = upstream_out
            .read_line(&mut up_buf)
            .map_err(|e| format!("upstream stdout read error: {e}"))?;
        if up_read == 0 {
            break;
        }

        let mut up_frame: Value = match admit_frame(up_buf.trim_end().as_bytes()) {
            Ok(v) => v,
            Err(err) => {
                let audit_id = short_audit_id();
                eprintln!("capbolt: upstream frame rejected ({audit_id}): {err}");
                let resp = jsonrpc_deny_response(id, &audit_id);
                write_json_line(&mut client_out, &resp)?;
                continue;
            }
        };

        // Layer 2: Prune & verify `tools/list` responses
        if method == "tools/list" {
            let (pruned, quarantined) = gate.filter_tools_list_response(&mut up_frame);
            if (pruned > 0 || !quarantined.is_empty()) && !gate.quiet_stderr {
                eprintln!(
                    "capbolt: tools/list filtered (pruned={pruned}, quarantined={})",
                    quarantined.len()
                );
            }
        }

        // Layer 5: Bidirectional secret redaction on upstream outputs
        let redacted_types = gate.redact_upstream_response(&mut up_frame);
        if !redacted_types.is_empty() && !gate.quiet_stderr {
            eprintln!(
                "capbolt: redacted secrets from upstream output: {}",
                redacted_types.join(", ")
            );
        }

        write_json_line(&mut client_out, &up_frame)?;
    }

    Ok(())
}

fn write_json_line<W: Write>(writer: &mut W, value: &Value) -> Result<(), String> {
    let serialized = serde_json::to_string(value).map_err(|e| e.to_string())?;
    writeln!(writer, "{serialized}").map_err(|e| e.to_string())?;
    writer.flush().map_err(|e| e.to_string())
}

fn teardown_child(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}
