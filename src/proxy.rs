//! Layer 7 — 7-Layer Deterministic Security Gate & Concurrent `stdio` MCP Subprocess Proxy.
//!
//! Strict `stdio` discipline:
//! - `stdout` carries ONLY JSON-RPC 2.0 frames.
//! - All diagnostics, warnings, and HITL banners go exclusively to `stderr`.
//! - Concurrent bidirectional reading matches replies by JSON-RPC `id`, forwards
//!   server notifications, and relays server-to-client requests/replies without deadlock.
//! - Clean child teardown on EOF, SIGINT, or SIGTERM.

use crate::admission::{
    MAX_FRAME_BYTES, admit_frame, canonicalize_jcs, read_bounded_line, sha256_hex,
    uniform_deny_message,
};
use crate::audit::{AuditEventInput, AuditWriter};
use crate::hardening::validate_tool_args;
use crate::hitl::{
    ApprovalChallenge, HitlManager, PendingApprovalStore, now_unix_secs, verify_binding,
};
use crate::lockfile::Lockfile;
use crate::policy::{PolicyConfig, PolicyDecision, check_kill_switch};
use crate::redactor::{SecretRedactor, sanitize_json_display_in_place};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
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
    pub approval_dir: PathBuf,
    pub lockfile: Option<Lockfile>,
    pub live_tool_hashes: Mutex<HashMap<String, String>>,
    pub verified_tools: Mutex<HashSet<String>>,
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
        let approval_dir = capbolt_home.clone();
        let audit = AuditWriter::spawn(audit_log_path)?;
        Ok(Self {
            policy,
            role,
            base_dir,
            capbolt_home,
            approval_dir,
            lockfile,
            live_tool_hashes: Mutex::new(HashMap::new()),
            verified_tools: Mutex::new(HashSet::new()),
            hitl: HitlManager::new(ttl),
            redactor: SecretRedactor::new(),
            audit,
            quiet_stderr: false,
        })
    }

    /// Override the directory used for two-process HITL approval files.
    pub fn set_approval_dir(&mut self, dir: PathBuf) {
        self.approval_dir = dir;
    }

    /// Invalidate all previously verified tool definitions (e.g., on `notifications/tools/list_changed`).
    pub fn invalidate_verified_tools(&self) {
        if let Ok(mut live) = self.live_tool_hashes.lock() {
            live.clear();
        }
        if let Ok(mut verified) = self.verified_tools.lock() {
            verified.clear();
        }
    }

    /// Process a `tools/list` response from upstream: verify/quarantine mutated tools against
    /// `capbolt.lock` (OWASP MCP03) and prune denied tools for the active role (OWASP MCP10).
    ///
    /// Replaces the verified tool set atomically so only tools verified in this filtered list
    /// can be invoked when a lockfile is configured.
    pub fn filter_tools_list_response(&self, response: &mut Value) -> (usize, Vec<String>) {
        let mut quarantined: Vec<String> = Vec::new();
        let mut next_live: HashMap<String, String> = HashMap::new();
        let mut next_verified: HashSet<String> = HashSet::new();

        if let Some(tools_arr) = response
            .get_mut("result")
            .and_then(|r| r.get_mut("tools"))
            .and_then(Value::as_array_mut)
        {
            tools_arr.retain(|tool| {
                let Ok((name, digest)) = crate::lockfile::hash_tool_definition(tool) else {
                    return false;
                };
                next_live.insert(name.clone(), digest.clone());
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
                next_verified.insert(name);
                true
            });
        }

        if let Ok(mut live_map) = self.live_tool_hashes.lock() {
            *live_map = next_live;
        }
        if let Ok(mut verified_set) = self.verified_tools.lock() {
            *verified_set = next_verified;
        }

        let pruned = self.policy.prune_tools_list(&self.role, response);
        (pruned, quarantined)
    }

    /// Re-verify that a tool is still approved against `capbolt.lock` and the latest filtered `tools/list`.
    fn verify_lock_state(&self, tool_name: &str) -> Result<Option<String>, (&'static str, String)> {
        let Some(ref lf) = self.lockfile else {
            return Ok(None);
        };
        let observed = self
            .live_tool_hashes
            .lock()
            .ok()
            .and_then(|m| m.get(tool_name).cloned());
        if let Some(digest) = observed {
            if let Err(err) = lf.verify_digest(tool_name, &digest) {
                return Err(("SCHEMA_RUG_PULL", err.to_string()));
            }
            let is_verified = self
                .verified_tools
                .lock()
                .ok()
                .is_some_and(|s| s.contains(tool_name));
            if !is_verified {
                return Err((
                    "TOOL_NOT_VERIFIED",
                    format!(
                        "tool '{tool_name}' was not verified in a filtered tools/list response"
                    ),
                ));
            }
            return Ok(Some(digest));
        }

        Err((
            "TOOL_NOT_VERIFIED",
            format!("tool '{tool_name}' has not been verified from a filtered tools/list response"),
        ))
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
        //    When no inline `live_tool_def` is supplied, require the tool to have been
        //    verified in a filtered `tools/list` response first (never run unverified tools).
        let verified_schema_hash: Option<String> = if let Some(ref lf) = self.lockfile {
            if let Some(def) = live_tool_def {
                match lf.verify_tool(def) {
                    Ok(digest) => Some(digest),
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
            } else {
                match self.verify_lock_state(tool_name) {
                    Ok(h) => h,
                    Err((rule_id, reason)) => {
                        return self.deny(
                            &audit_id,
                            tool_name,
                            args,
                            &args_sha256,
                            rule_id,
                            reason,
                            None,
                            t0,
                        );
                    }
                }
            }
        } else {
            None
        };

        // 3. RBAC / ABAC Policy Gate (default-deny)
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

        // 4. Layer 3 Input Hardening (Path Jail, SQL Read-Only AST, SSRF Guard, Exact-Argv Command Guard)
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

    /// Layer 5: Strip ANSI/Unicode bidi/tag concealment characters and scrub secrets from an
    /// upstream JSON-RPC response before returning to the agent.
    ///
    /// Display sanitization runs BEFORE secret redaction so secrets split by hidden bidi/tag
    /// characters are reassembled and scrubbed.
    pub fn redact_upstream_response(&self, response: &mut Value) -> Vec<&'static str> {
        let _ = sanitize_json_display_in_place(response);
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

fn id_key(id: &Value) -> String {
    serde_json::to_string(id).unwrap_or_default()
}

struct ProxyState {
    pending_client_reqs: HashMap<String, String>,
    pending_server_reqs: HashSet<String>,
    client_eof: bool,
    upstream_eof: bool,
    active_hitl_waits: usize,
}

/// Run the transparent `stdio` subprocess proxy (Layer 7).
///
/// Spawns `upstream_cmd[0]` with `upstream_cmd[1..]` and proxies newline-delimited JSON-RPC 2.0
/// frames concurrently through Layers 1–6. Never writes non-JSON-RPC output to `stdout`.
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

    let res = proxy_loop(
        gate,
        BufReader::new(io::stdin()),
        BufWriter::new(io::stdout()),
        BufWriter::new(child_stdin),
        BufReader::new(child_stdout),
        &shutdown_flag,
    );

    teardown_child(&mut child);
    gate.audit.flush();
    res
}

/// Concurrent bidirectional stdio proxy loop (matches responses by `id`, forwards server
/// notifications and server-to-client requests without deadlock, and supports two-process HITL).
pub fn proxy_loop<R1, W1, W2, R2>(
    gate: &SecurityGate,
    mut client_in: R1,
    client_out: W1,
    upstream_in: W2,
    mut upstream_out: R2,
    shutdown: &AtomicBool,
) -> Result<(), String>
where
    R1: BufRead + Send,
    W1: Write + Send,
    W2: Write + Send,
    R2: BufRead + Send,
{
    let state = Mutex::new(ProxyState {
        pending_client_reqs: HashMap::new(),
        pending_server_reqs: HashSet::new(),
        client_eof: false,
        upstream_eof: false,
        active_hitl_waits: 0,
    });
    let cv = Condvar::new();
    let client_out = Mutex::new(client_out);
    let upstream_in = Mutex::new(Some(upstream_in));

    std::thread::scope(|scope| -> Result<(), String> {
        // Upstream reader thread: processes server notifications, server requests, and matched replies.
        let up_handle = scope.spawn(|| -> Result<(), String> {
            let mut up_buf = Vec::new();
            loop {
                if shutdown.load(Ordering::SeqCst) {
                    break;
                }
                match read_bounded_line(&mut upstream_out, &mut up_buf, MAX_FRAME_BYTES) {
                    Ok(Some(_)) => {}
                    Ok(None) => break,
                    Err(err) => {
                        let audit_id = short_audit_id();
                        if !gate.quiet_stderr {
                            eprintln!("capbolt: upstream frame rejected ({audit_id}): {err}");
                        }
                        gate.audit.log_non_blocking(AuditEventInput {
                            audit_id,
                            role: gate.role.clone(),
                            tool: "_upstream_admission".to_string(),
                            verdict: "DENY".to_string(),
                            rule_id: "ADMISSION_DENY".to_string(),
                            reason: err,
                            args_sha256: sha256_hex(""),
                            redacted_args: json!({}),
                            latency_us: 0,
                            schema_hash: None,
                        });
                        continue;
                    }
                }
                if up_buf.is_empty() {
                    continue;
                }

                let mut up_frame = match admit_frame(&up_buf) {
                    Ok(v) => v,
                    Err(err) => {
                        let audit_id = short_audit_id();
                        if !gate.quiet_stderr {
                            eprintln!("capbolt: upstream frame rejected ({audit_id}): {err}");
                        }
                        gate.audit.log_non_blocking(AuditEventInput {
                            audit_id,
                            role: gate.role.clone(),
                            tool: "_upstream_admission".to_string(),
                            verdict: "DENY".to_string(),
                            rule_id: "ADMISSION_DENY".to_string(),
                            reason: err.to_string(),
                            args_sha256: sha256_hex(""),
                            redacted_args: json!({}),
                            latency_us: 0,
                            schema_hash: None,
                        });
                        continue;
                    }
                };

                let has_method = up_frame.get("method").is_some();
                let method = up_frame.get("method").and_then(Value::as_str).unwrap_or("");
                let maybe_id = up_frame.get("id").cloned();

                if has_method {
                    if let Some(id) = maybe_id {
                        // Server-to-client request (e.g., sampling/createMessage)
                        let key = id_key(&id);
                        if let Ok(mut st) = state.lock() {
                            st.pending_server_reqs.insert(key);
                        }
                    } else if method == "notifications/tools/list_changed" {
                        // Invalidate verified tools until a fresh filtered tools/list completes
                        gate.invalidate_verified_tools();
                        if !gate.quiet_stderr {
                            eprintln!(
                                "capbolt: tools/list_changed received; cleared verified tool cache"
                            );
                        }
                    }
                    let redacted = gate.redact_upstream_response(&mut up_frame);
                    if !redacted.is_empty() && !gate.quiet_stderr {
                        eprintln!(
                            "capbolt: redacted secrets from upstream frame: {}",
                            redacted.join(", ")
                        );
                    }
                    let mut out = client_out.lock().map_err(|_| "client_out lock poisoned")?;
                    write_json_line(&mut *out, &up_frame)?;
                    continue;
                }

                // Response frame (no method): MUST match a pending client request id
                let Some(id) = maybe_id else {
                    if !gate.quiet_stderr {
                        eprintln!("capbolt: dropped upstream response missing id");
                    }
                    continue;
                };
                let key = id_key(&id);
                let matched_method = state
                    .lock()
                    .ok()
                    .and_then(|mut st| st.pending_client_reqs.remove(&key));

                let Some(req_method) = matched_method else {
                    if !gate.quiet_stderr {
                        eprintln!("capbolt: dropped unmatched upstream response id={key}");
                    }
                    continue;
                };

                if req_method == "tools/list" {
                    let (pruned, quarantined) = gate.filter_tools_list_response(&mut up_frame);
                    if (pruned > 0 || !quarantined.is_empty()) && !gate.quiet_stderr {
                        eprintln!(
                            "capbolt: tools/list filtered (pruned={pruned}, quarantined={})",
                            quarantined.len()
                        );
                    }
                }

                let redacted_types = gate.redact_upstream_response(&mut up_frame);
                if !redacted_types.is_empty() && !gate.quiet_stderr {
                    eprintln!(
                        "capbolt: redacted secrets from upstream output: {}",
                        redacted_types.join(", ")
                    );
                }

                {
                    let mut out = client_out.lock().map_err(|_| "client_out lock poisoned")?;
                    write_json_line(&mut *out, &up_frame)?;
                }
                cv.notify_all();
            }

            if let Ok(mut st) = state.lock() {
                st.upstream_eof = true;
            }
            cv.notify_all();
            Ok(())
        });

        // Client reader loop (runs on the scope's calling thread)
        let mut line_buf = Vec::new();
        while !shutdown.load(Ordering::SeqCst) {
            match read_bounded_line(&mut client_in, &mut line_buf, MAX_FRAME_BYTES) {
                Ok(Some(_)) => {}
                Ok(None) => break,
                Err(err) => {
                    let audit_id = short_audit_id();
                    if !gate.quiet_stderr {
                        eprintln!("capbolt: admission denied ({audit_id}): {err}");
                    }
                    gate.audit.log_non_blocking(AuditEventInput {
                        audit_id: audit_id.clone(),
                        role: gate.role.clone(),
                        tool: "_admission".to_string(),
                        verdict: "DENY".to_string(),
                        rule_id: "ADMISSION_DENY".to_string(),
                        reason: err,
                        args_sha256: sha256_hex(""),
                        redacted_args: json!({}),
                        latency_us: 0,
                        schema_hash: None,
                    });
                    let mut out = client_out.lock().map_err(|_| "client_out lock poisoned")?;
                    write_json_line(&mut *out, &jsonrpc_deny_response(Value::Null, &audit_id))?;
                    continue;
                }
            }
            if line_buf.is_empty() {
                continue;
            }

            let mut frame = match admit_frame(&line_buf) {
                Ok(v) => v,
                Err(err) => {
                    let audit_id = short_audit_id();
                    if !gate.quiet_stderr {
                        eprintln!("capbolt: admission denied ({audit_id}): {err}");
                    }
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
                    let mut out = client_out.lock().map_err(|_| "client_out lock poisoned")?;
                    write_json_line(&mut *out, &jsonrpc_deny_response(Value::Null, &audit_id))?;
                    continue;
                }
            };

            let has_method = frame.get("method").is_some();
            let maybe_id = frame.get("id").cloned();
            let id_or_null = maybe_id.clone().unwrap_or(Value::Null);

            // Client response to a server-initiated request (e.g., sampling/createMessage reply)
            if !has_method {
                if let Some(id) = maybe_id {
                    let key = id_key(&id);
                    let matched = state
                        .lock()
                        .ok()
                        .is_some_and(|mut st| st.pending_server_reqs.remove(&key));
                    if matched {
                        let mut up_opt = upstream_in
                            .lock()
                            .map_err(|_| "upstream_in lock poisoned")?;
                        if let Some(ref mut up) = *up_opt {
                            write_json_line(up, &frame)?;
                        }
                    } else if !gate.quiet_stderr {
                        eprintln!("capbolt: dropped unmatched client response id={key}");
                    }
                }
                continue;
            }

            let method = frame
                .get("method")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();

            // Reject duplicate in-flight client request IDs (prevents tools/list -> ping overwrite bypass)
            if let Some(ref id) = maybe_id {
                let key = id_key(id);
                let duplicate = state
                    .lock()
                    .map_err(|_| "proxy state lock poisoned")?
                    .pending_client_reqs
                    .contains_key(&key);
                if duplicate {
                    let audit_id = short_audit_id();
                    if !gate.quiet_stderr {
                        eprintln!(
                            "capbolt: denied duplicate in-flight request id={key} ({audit_id})"
                        );
                    }
                    gate.audit.log_non_blocking(AuditEventInput {
                        audit_id: audit_id.clone(),
                        role: gate.role.clone(),
                        tool: method.to_string(),
                        verdict: "DENY".to_string(),
                        rule_id: "DUPLICATE_REQUEST_ID".to_string(),
                        reason: format!("duplicate in-flight JSON-RPC id={key}"),
                        args_sha256: sha256_hex(""),
                        redacted_args: json!({}),
                        latency_us: 0,
                        schema_hash: None,
                    });
                    let mut out = client_out.lock().map_err(|_| "client_out lock poisoned")?;
                    write_json_line(&mut *out, &jsonrpc_deny_response(id_or_null, &audit_id))?;
                    continue;
                }
            }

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
                    })
                    .map(String::from);

                // Never leak internal approval tokens upstream
                strip_approval_tokens(&mut frame);

                match gate.evaluate_tool_call(&tool_name, &args, approval_token.as_deref(), None) {
                    GateVerdict::Allow { .. } => {}
                    GateVerdict::Deny {
                        audit_id,
                        internal_reason,
                        ..
                    } => {
                        if !gate.quiet_stderr {
                            eprintln!(
                                "capbolt: denied '{tool_name}' ({audit_id}): {internal_reason}"
                            );
                        }
                        if maybe_id.is_some() {
                            let mut out =
                                client_out.lock().map_err(|_| "client_out lock poisoned")?;
                            write_json_line(
                                &mut *out,
                                &jsonrpc_deny_response(id_or_null, &audit_id),
                            )?;
                        }
                        continue;
                    }
                    GateVerdict::RequireApproval {
                        audit_id,
                        challenge,
                    } => {
                        if let Err(err) =
                            PendingApprovalStore::save_pending(&gate.approval_dir, &challenge)
                        {
                            if !gate.quiet_stderr {
                                eprintln!(
                                    "capbolt: failed to persist HITL challenge ({audit_id}): {err}"
                                );
                            }
                            if maybe_id.is_some() {
                                let mut out =
                                    client_out.lock().map_err(|_| "client_out lock poisoned")?;
                                write_json_line(
                                    &mut *out,
                                    &jsonrpc_deny_response(id_or_null, &audit_id),
                                )?;
                            }
                            continue;
                        }

                        {
                            let stderr = io::stderr();
                            let mut err_lock = stderr.lock();
                            let _ = writeln!(err_lock, "{}", challenge.format_raw_review());
                            let _ = err_lock.flush();
                        }

                        if let Ok(mut st) = state.lock() {
                            if let Some(ref id) = maybe_id {
                                st.pending_client_reqs
                                    .insert(id_key(id), "tools/call".to_string());
                            }
                            st.active_hitl_waits += 1;
                        }

                        let frame_cloned = frame.clone();
                        let state_ref = &state;
                        let cv_ref = &cv;
                        let client_out_ref = &client_out;
                        let upstream_in_ref = &upstream_in;

                        scope.spawn(move || {
                            let approved = wait_for_two_process_approval(
                                gate, &challenge, &tool_name, &args, shutdown,
                            );
                            match approved {
                                Ok(schema_hash) => {
                                    let args_sha256 = sha256_hex(&canonicalize_jcs(&args));
                                    gate.audit.log_non_blocking(AuditEventInput {
                                        audit_id: audit_id.clone(),
                                        role: gate.role.clone(),
                                        tool: tool_name.clone(),
                                        verdict: "APPROVED".to_string(),
                                        rule_id: "HITL_APPROVED".to_string(),
                                        reason: format!(
                                            "two-process HITL approval verified for '{}'",
                                            challenge.challenge_id
                                        ),
                                        args_sha256,
                                        redacted_args: args.clone(),
                                        latency_us: 0,
                                        schema_hash,
                                    });
                                    if let Ok(mut up_opt) = upstream_in_ref.lock()
                                        && let Some(ref mut up) = *up_opt
                                    {
                                        let _ = write_json_line(up, &frame_cloned);
                                    }
                                }
                                Err(reason) => {
                                    if let Some(ref id) = maybe_id
                                        && let Ok(mut st) = state_ref.lock()
                                    {
                                        st.pending_client_reqs.remove(&id_key(id));
                                    }
                                    PendingApprovalStore::remove_pending(
                                        &gate.approval_dir,
                                        &challenge.challenge_id,
                                    );
                                    let args_sha256 = sha256_hex(&canonicalize_jcs(&args));
                                    gate.audit.log_non_blocking(AuditEventInput {
                                        audit_id: audit_id.clone(),
                                        role: gate.role.clone(),
                                        tool: tool_name.clone(),
                                        verdict: "DENY".to_string(),
                                        rule_id: "HITL_VERIFY_FAIL".to_string(),
                                        reason,
                                        args_sha256,
                                        redacted_args: args.clone(),
                                        latency_us: 0,
                                        schema_hash: None,
                                    });
                                    if maybe_id.is_some()
                                        && let Ok(mut out) = client_out_ref.lock()
                                    {
                                        let _ = write_json_line(
                                            &mut *out,
                                            &jsonrpc_deny_response(id_or_null, &audit_id),
                                        );
                                    }
                                }
                            }
                            if let Ok(mut st) = state_ref.lock() {
                                st.active_hitl_waits = st.active_hitl_waits.saturating_sub(1);
                            }
                            cv_ref.notify_all();
                        });
                        continue;
                    }
                }
            }

            // Register pending client request BEFORE writing upstream so fast replies cannot race
            if let Some(id) = maybe_id {
                let mut st = state.lock().map_err(|_| "proxy state lock poisoned")?;
                st.pending_client_reqs
                    .insert(id_key(&id), method.to_string());
            }

            let mut up_opt = upstream_in
                .lock()
                .map_err(|_| "upstream_in lock poisoned")?;
            if let Some(ref mut up) = *up_opt {
                write_json_line(up, &frame)?;
            }
        }

        // Wait for any in-flight HITL approvals before closing upstream stdin
        {
            let mut st = state.lock().map_err(|_| "proxy state lock poisoned")?;
            st.client_eof = true;
            while !shutdown.load(Ordering::SeqCst) && st.active_hitl_waits > 0 {
                let (next, _) = cv
                    .wait_timeout(st, Duration::from_millis(100))
                    .map_err(|_| "condvar poisoned")?;
                st = next;
            }
        }

        // Close upstream stdin pipe so child flushes remaining replies and exits cleanly
        if let Ok(mut up_opt) = upstream_in.lock() {
            *up_opt = None;
        }

        let _ = up_handle.join();
        Ok(())
    })
}

fn wait_for_two_process_approval(
    gate: &SecurityGate,
    challenge: &ApprovalChallenge,
    tool_name: &str,
    args: &Value,
    shutdown: &AtomicBool,
) -> Result<Option<String>, String> {
    loop {
        if shutdown.load(Ordering::SeqCst) {
            return Err("proxy shutting down before HITL approval".to_string());
        }
        if let Err(msg) = check_kill_switch(&gate.capbolt_home) {
            return Err(format!("kill switch activated during HITL wait: {msg}"));
        }
        if now_unix_secs() > challenge.expires_at {
            return Err(format!(
                "HITL challenge '{}' expired waiting for approval",
                challenge.challenge_id
            ));
        }

        if let Some(record) =
            PendingApprovalStore::take_decision(&gate.approval_dir, &challenge.challenge_id)
        {
            if record.decision != "approve" {
                return Err("HITL challenge explicitly denied".to_string());
            }
            if record.challenge_id != challenge.challenge_id || record.nonce != challenge.nonce {
                return Err("HITL decision metadata mismatch".to_string());
            }
            if now_unix_secs() > record.expires_at {
                return Err("HITL decision expired".to_string());
            }
            verify_binding(
                tool_name,
                args,
                &gate.role,
                record.expires_at,
                &record.nonce,
                &record.binding_hash,
                &challenge.binding_hash,
            )
            .map_err(|e| e.to_string())?;

            // Re-check lockfile state in case tools/list_changed fired while waiting
            let schema_hash = gate.verify_lock_state(tool_name).map_err(|(_, r)| r)?;
            // Re-check Layer 3 hardening (e.g., symlink swap TOCTOU during human pause)
            if let Some(rule) = gate.policy.tools.get(tool_name) {
                validate_tool_args(rule, args, &gate.base_dir).map_err(|e| e.to_string())?;
            }
            return Ok(schema_hash);
        }

        std::thread::sleep(Duration::from_millis(50));
    }
}

fn strip_approval_tokens(frame: &mut Value) {
    if let Some(params) = frame.get_mut("params").and_then(Value::as_object_mut) {
        params.remove("_capbolt_approval");
        if let Some(meta) = params.get_mut("_meta").and_then(Value::as_object_mut) {
            meta.remove("capbolt_approval");
        }
    }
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
