//! Layer 2 — Cryptographic Tool Schema Pinning (`capbolt.lock` / OWASP MCP03 Defense).
//!
//! Pins SHA-256 of RFC 8785 canonical `(name, description, inputSchema, annotations)`.
//! Any mid-session mutation to a tool's description, JSON input schema, or flipped
//! `readOnlyHint`/`destructiveHint` annotation triggers synchronous quarantine.

use crate::admission::{canonicalize_jcs, sha256_hex};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::fmt;
#[cfg(feature = "os")]
use std::fs;
#[cfg(feature = "os")]
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Lockfile {
    pub version: String,
    pub algorithm: String,
    pub pins: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockfileError {
    UnpinnedTool {
        tool: String,
    },
    SchemaMutation {
        tool: String,
        expected: String,
        observed: String,
    },
    InvalidToolDefinition(String),
    IoError(String),
}

impl fmt::Display for LockfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnpinnedTool { tool } => {
                write!(f, "tool '{tool}' is not pinned in capbolt.lock")
            }
            Self::SchemaMutation {
                tool,
                expected,
                observed,
            } => write!(
                f,
                "rug-pull mutation detected for '{tool}' (expected {}, observed {})",
                &expected[..expected.len().min(12)],
                &observed[..observed.len().min(12)]
            ),
            Self::InvalidToolDefinition(msg) => write!(f, "invalid tool definition: {msg}"),
            Self::IoError(msg) => write!(f, "lockfile I/O error: {msg}"),
        }
    }
}

impl std::error::Error for LockfileError {}

/// Compute deterministic SHA-256 of RFC 8785 canonical `(name, description, inputSchema, annotations)`.
pub fn hash_tool_definition(tool: &Value) -> Result<(String, String), LockfileError> {
    let obj = tool.as_object().ok_or_else(|| {
        LockfileError::InvalidToolDefinition("tool entry is not an object".into())
    })?;
    let name = obj
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| LockfileError::InvalidToolDefinition("tool missing string 'name'".into()))?;

    let mut canonical_obj = Map::new();
    canonical_obj.insert("name".to_string(), Value::String(name.to_string()));
    canonical_obj.insert(
        "description".to_string(),
        obj.get("description").cloned().unwrap_or(Value::Null),
    );
    canonical_obj.insert(
        "inputSchema".to_string(),
        obj.get("inputSchema").cloned().unwrap_or(Value::Null),
    );
    canonical_obj.insert(
        "annotations".to_string(),
        obj.get("annotations").cloned().unwrap_or(Value::Null),
    );
    // Include MCP 2025 metadata fields when present so mutations are caught while keeping
    // digests backward-compatible for tool definitions that omit them.
    for extra in ["title", "outputSchema", "icons", "execution", "_meta"] {
        if let Some(val) = obj.get(extra) {
            canonical_obj.insert(extra.to_string(), val.clone());
        }
    }

    let jcs = canonicalize_jcs(&Value::Object(canonical_obj));
    Ok((name.to_string(), sha256_hex(&jcs)))
}

impl Default for Lockfile {
    fn default() -> Self {
        Self::new()
    }
}

impl Lockfile {
    pub fn new() -> Self {
        Self {
            version: "1.0".to_string(),
            algorithm: "sha256-jcs".to_string(),
            pins: BTreeMap::new(),
        }
    }

    /// Pin a single tool definition and return its SHA-256 digest.
    pub fn pin_tool(&mut self, tool: &Value) -> Result<String, LockfileError> {
        let (name, digest) = hash_tool_definition(tool)?;
        self.pins.insert(name, digest.clone());
        Ok(digest)
    }

    /// Pin all tools from an MCP `tools/list` array.
    pub fn pin_tools(&mut self, tools: &[Value]) -> Result<(), LockfileError> {
        for tool in tools {
            self.pin_tool(tool)?;
        }
        Ok(())
    }

    /// Verify a live tool definition against its pinned SHA-256 digest (constant-time byte compare).
    pub fn verify_tool(&self, tool: &Value) -> Result<String, LockfileError> {
        let (name, observed) = hash_tool_definition(tool)?;
        let expected = self
            .pins
            .get(&name)
            .ok_or_else(|| LockfileError::UnpinnedTool { tool: name.clone() })?;

        if !constant_time_eq(expected.as_bytes(), observed.as_bytes()) {
            return Err(LockfileError::SchemaMutation {
                tool: name,
                expected: expected.clone(),
                observed,
            });
        }
        Ok(observed)
    }

    /// Verify a tool by name against an already-known live digest.
    pub fn verify_digest(
        &self,
        tool_name: &str,
        observed_digest: &str,
    ) -> Result<(), LockfileError> {
        let expected = self
            .pins
            .get(tool_name)
            .ok_or_else(|| LockfileError::UnpinnedTool {
                tool: tool_name.to_string(),
            })?;
        if !constant_time_eq(expected.as_bytes(), observed_digest.as_bytes()) {
            return Err(LockfileError::SchemaMutation {
                tool: tool_name.to_string(),
                expected: expected.clone(),
                observed: observed_digest.to_string(),
            });
        }
        Ok(())
    }

    pub fn from_json_str(raw: &str) -> Result<Self, LockfileError> {
        let lf: Self =
            serde_json::from_str(raw).map_err(|e| LockfileError::IoError(e.to_string()))?;
        for (tool, digest) in &lf.pins {
            if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(LockfileError::InvalidToolDefinition(format!(
                    "corrupted SHA-256 pin for tool '{tool}'"
                )));
            }
        }
        Ok(lf)
    }

    #[cfg(feature = "os")]
    pub fn load(path: &Path) -> Result<Self, LockfileError> {
        let raw = fs::read_to_string(path).map_err(|e| LockfileError::IoError(e.to_string()))?;
        Self::from_json_str(&raw)
    }

    #[cfg(feature = "os")]
    pub fn save(&self, path: &Path) -> Result<(), LockfileError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| LockfileError::IoError(e.to_string()))?;
        }
        let content = serde_json::to_string_pretty(self)
            .map_err(|e| LockfileError::IoError(e.to_string()))?;
        let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
        fs::write(&tmp, format!("{content}\n"))
            .map_err(|e| LockfileError::IoError(e.to_string()))?;
        fs::rename(&tmp, path).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            LockfileError::IoError(e.to_string())
        })
    }
}

pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Read frames from an upstream MCP server until a JSON-RPC response matching `expected_id` arrives.
///
/// Safely skips server-initiated notifications or log messages emitted before `tools/list`.
#[cfg(feature = "os")]
pub fn read_tools_list_response<R: std::io::BufRead>(
    reader: &mut R,
    expected_id: &Value,
) -> Result<Value, String> {
    const MAX_SKIPPED_FRAMES: usize = 1024;
    let mut buf = Vec::new();

    for _ in 0..MAX_SKIPPED_FRAMES {
        let Some(_) = crate::admission::read_bounded_line(
            reader,
            &mut buf,
            crate::admission::MAX_FRAME_BYTES,
        )
        .map_err(|e| format!("failed reading tools/list from upstream: {e}"))?
        else {
            return Err("upstream closed stdout before returning tools/list response".into());
        };
        if buf.is_empty() {
            continue;
        }
        let frame = crate::admission::admit_frame(&buf)
            .map_err(|e| format!("invalid JSON-RPC frame from upstream: {e}"))?;
        // Skip notifications (no id) and server-initiated requests (has method)
        if frame.get("method").is_some() {
            continue;
        }
        if frame.get("id") == Some(expected_id) {
            return Ok(frame);
        }
    }

    Err(format!(
        "exceeded {MAX_SKIPPED_FRAMES} frames without receiving tools/list response for id={expected_id}"
    ))
}

#[cfg(feature = "os")]
const MAX_LOCK_PAGES: usize = 64;

/// Probe an upstream MCP server via full `initialize` -> `notifications/initialized` ->
/// paginated `tools/list` (`nextCursor` loop, max 64 pages, cycle guard) with a hard timeout
/// and default child environment isolation.
///
/// Falls back gracefully to `tools/list` if a minimal server rejects `initialize` with a
/// JSON-RPC error response.
#[cfg(feature = "os")]
pub fn probe_upstream_tools(
    upstream: &[String],
    timeout: std::time::Duration,
) -> Result<Vec<Value>, String> {
    use serde_json::json;
    use std::collections::HashSet;
    use std::io::{BufReader, Read, Write};
    use std::process::{Command, Stdio};
    use std::sync::mpsc;
    use std::thread;
    use std::time::Instant;

    if upstream.is_empty() {
        return Err("upstream command cannot be empty".into());
    }

    let mut cmd = Command::new(&upstream[0]);
    cmd.args(&upstream[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    crate::policy::apply_child_env_isolation(&mut cmd, &[]);

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn upstream '{}': {e}", upstream[0]))?;

    let mut stdin = child.stdin.take().ok_or("missing upstream stdin")?;
    let stdout = child.stdout.take().ok_or("missing upstream stdout")?;
    let stderr = child.stderr.take().ok_or("missing upstream stderr")?;

    // Drain stderr on a background thread so a noisy upstream server cannot deadlock on a full pipe.
    let stderr_handle = thread::Builder::new()
        .name("capbolt-lock-stderr-drain".to_string())
        .spawn(move || {
            let mut reader = stderr;
            let mut sink = [0u8; 4096];
            while let Ok(n) = reader.read(&mut sink) {
                if n == 0 {
                    break;
                }
            }
        })
        .ok();

    let (tx, rx) = mpsc::channel::<Result<Value, String>>();
    let stdout_handle = thread::Builder::new()
        .name("capbolt-lock-stdout-reader".to_string())
        .spawn(move || {
            let mut reader = BufReader::new(stdout);
            let mut buf = Vec::new();
            loop {
                match crate::admission::read_bounded_line(
                    &mut reader,
                    &mut buf,
                    crate::admission::MAX_FRAME_BYTES,
                ) {
                    Ok(Some(_)) => {
                        if buf.is_empty() {
                            continue;
                        }
                        match crate::admission::admit_frame(&buf) {
                            Ok(frame) => {
                                if tx.send(Ok(frame)).is_err() {
                                    break;
                                }
                            }
                            Err(err) => {
                                let _ = tx.send(Err(format!(
                                    "invalid JSON-RPC frame from upstream: {err}"
                                )));
                                break;
                            }
                        }
                    }
                    Ok(None) => break,
                    Err(err) => {
                        let _ = tx.send(Err(format!(
                            "failed reading tools/list from upstream: {err}"
                        )));
                        break;
                    }
                }
            }
        })
        .map_err(|e| format!("failed to spawn lock reader thread: {e}"))?;

    let deadline = Instant::now() + timeout;

    let probe_res = (|| -> Result<Vec<Value>, String> {
        let send_frame = |stdin: &mut std::process::ChildStdin,
                          val: &Value|
         -> Result<(), String> {
            let line = serde_json::to_string(val).map_err(|e| e.to_string())?;
            writeln!(stdin, "{line}").map_err(|e| format!("failed writing to upstream: {e}"))?;
            stdin
                .flush()
                .map_err(|e| format!("failed flushing upstream stdin: {e}"))
        };

        let wait_for_id = |expected_id: &Value| -> Result<Value, String> {
            const MAX_SKIPPED_FRAMES: usize = 1024;
            for _ in 0..MAX_SKIPPED_FRAMES {
                let now = Instant::now();
                if now >= deadline {
                    return Err(format!(
                        "timed out after {}s waiting for upstream response to id={expected_id}",
                        timeout.as_secs()
                    ));
                }
                let remaining = deadline.saturating_duration_since(now);
                let frame = match rx.recv_timeout(remaining) {
                    Ok(res) => res?,
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        return Err(format!(
                            "timed out after {}s waiting for upstream response to id={expected_id}",
                            timeout.as_secs()
                        ));
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        return Err(format!(
                            "upstream closed stdout before returning response for id={expected_id}"
                        ));
                    }
                };
                if frame.get("method").is_some() {
                    continue;
                }
                if frame.get("id") == Some(expected_id) {
                    return Ok(frame);
                }
            }
            Err(format!(
                "exceeded {MAX_SKIPPED_FRAMES} frames without receiving response for id={expected_id}"
            ))
        };

        // 1. Send MCP initialize handshake
        let init_id = json!(1);
        let init_req = json!({
            "jsonrpc": "2.0",
            "id": init_id,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {
                    "name": "capbolt",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }
        });
        send_frame(&mut stdin, &init_req)?;
        let init_resp = wait_for_id(&init_id)?;
        if init_resp.get("error").is_none() {
            let initialized = json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized",
                "params": {}
            });
            send_frame(&mut stdin, &initialized)?;
        }

        // 2. Paginated tools/list loop with cycle detection
        let mut all_tools: Vec<Value> = Vec::new();
        let mut seen_cursors: HashSet<String> = HashSet::new();
        let mut cursor: Option<String> = None;

        for page in 0..MAX_LOCK_PAGES {
            let req_id = json!((page as u64) + 2);
            let params = match &cursor {
                Some(c) => json!({ "cursor": c }),
                None => json!({}),
            };
            let req = json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "tools/list",
                "params": params
            });
            send_frame(&mut stdin, &req)?;
            let resp = wait_for_id(&req_id)?;
            if let Some(err) = resp.get("error") {
                return Err(format!("upstream tools/list returned error: {err}"));
            }
            let tools = resp
                .pointer("/result/tools")
                .and_then(Value::as_array)
                .ok_or("upstream tools/list response missing result.tools array")?;
            all_tools.extend(tools.iter().cloned());

            match resp.pointer("/result/nextCursor").and_then(Value::as_str) {
                Some(next) if !next.is_empty() => {
                    if !seen_cursors.insert(next.to_string()) {
                        return Err(format!(
                            "cycle detected in tools/list pagination at cursor '{next}'"
                        ));
                    }
                    cursor = Some(next.to_string());
                }
                _ => return Ok(all_tools),
            }
        }

        Err(format!(
            "exceeded maximum of {MAX_LOCK_PAGES} tools/list pagination pages"
        ))
    })();

    drop(stdin);
    let _ = child.kill();
    let _ = child.wait();
    let _ = stdout_handle.join();
    if let Some(h) = stderr_handle {
        let _ = h.join();
    }

    probe_res
}
