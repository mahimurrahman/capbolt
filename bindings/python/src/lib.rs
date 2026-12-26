//! Native Python bindings (`capbolt._capbolt`) for `capbolt-core`.

use capbolt_core::audit::{
    export_audit_sarif as core_export_audit_sarif, verify_audit_log_with_key,
};
use capbolt_core::doctor::{DoctorOptions, run_doctor as core_run_doctor};
use capbolt_core::lockfile::Lockfile;
use capbolt_core::policy::{PolicyConfig, capbolt_approval_dir, capbolt_home_dir};
use capbolt_core::proxy::{GateVerdict, SecurityGate as CoreSecurityGate};
use capbolt_core::pure_eval::{
    check_raw_frame, evaluate_pure_gate, filter_tools_list_pure as core_filter_tools_list_pure,
    hash_tool_json as core_hash_tool_json, redact_and_sanitize_json,
};
use capbolt_core::redactor::sanitize_json_display_in_place;
use capbolt_core::signing::{AuditSigner, load_pubkey_hex};
use pyo3::exceptions::{PyOSError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyDict, PyFloat, PyInt, PyList, PyString, PyTuple};
use serde_json::{Map, Number, Value};
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;

const MAX_PY_JSON_DEPTH: usize = 64;

fn py_to_json_value(obj: &Bound<'_, PyAny>, depth: usize) -> PyResult<Value> {
    if depth > MAX_PY_JSON_DEPTH {
        return Err(PyValueError::new_err(format!(
            "nesting depth exceeds maximum allowed ({MAX_PY_JSON_DEPTH})"
        )));
    }
    if obj.is_none() {
        return Ok(Value::Null);
    }
    // Check bool before int because bool subclasses int in Python.
    if obj.is_instance_of::<PyBool>() {
        return Ok(Value::Bool(obj.extract::<bool>()?));
    }
    if obj.is_instance_of::<PyInt>() {
        if let Ok(i) = obj.extract::<i64>() {
            return Ok(Value::Number(i.into()));
        }
        if let Ok(u) = obj.extract::<u64>() {
            return Ok(Value::Number(u.into()));
        }
        return Err(PyValueError::new_err(
            "integer value exceeds JSON 64-bit signed/unsigned range",
        ));
    }
    if obj.is_instance_of::<PyFloat>() {
        let f = obj.extract::<f64>()?;
        return Number::from_f64(f)
            .map(Value::Number)
            .ok_or_else(|| PyValueError::new_err("NaN and Infinity are not valid JSON numbers"));
    }
    if obj.is_instance_of::<PyString>() {
        return Ok(Value::String(obj.extract::<String>()?));
    }
    if let Ok(dict) = obj.cast::<PyDict>() {
        let mut map = Map::with_capacity(dict.len());
        for (k, v) in dict.iter() {
            let key = k
                .extract::<String>()
                .map_err(|_| PyTypeError::new_err("JSON object keys must be strings"))?;
            map.insert(key, py_to_json_value(&v, depth + 1)?);
        }
        return Ok(Value::Object(map));
    }
    if let Ok(list) = obj.cast::<PyList>() {
        let mut out = Vec::with_capacity(list.len());
        for item in list.iter() {
            out.push(py_to_json_value(&item, depth + 1)?);
        }
        return Ok(Value::Array(out));
    }
    if let Ok(tuple) = obj.cast::<PyTuple>() {
        let mut out = Vec::with_capacity(tuple.len());
        for item in tuple.iter() {
            out.push(py_to_json_value(&item, depth + 1)?);
        }
        return Ok(Value::Array(out));
    }

    let type_name = obj.get_type().name()?.to_string();
    Err(PyTypeError::new_err(format!(
        "value of type '{type_name}' is not JSON-serializable"
    )))
}

fn json_value_to_py(py: Python<'_>, value: &Value) -> PyResult<Py<PyAny>> {
    match value {
        Value::Null => Ok(py.None()),
        Value::Bool(b) => Ok(PyBool::new(py, *b).to_owned().into_any().unbind()),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(i.into_pyobject(py)?.into_any().unbind())
            } else if let Some(u) = n.as_u64() {
                Ok(u.into_pyobject(py)?.into_any().unbind())
            } else if let Some(f) = n.as_f64() {
                Ok(f.into_pyobject(py)?.into_any().unbind())
            } else {
                Err(PyValueError::new_err("unsupported JSON number"))
            }
        }
        Value::String(s) => Ok(s.into_pyobject(py)?.into_any().unbind()),
        Value::Array(arr) => {
            let items = arr
                .iter()
                .map(|v| json_value_to_py(py, v))
                .collect::<PyResult<Vec<_>>>()?;
            Ok(PyList::new(py, items)?.into_any().unbind())
        }
        Value::Object(map) => {
            let dict = PyDict::new(py);
            for (k, v) in map {
                dict.set_item(k, json_value_to_py(py, v)?)?;
            }
            Ok(dict.into_any().unbind())
        }
    }
}

fn lock_gate<'a>(
    inner: &'a Mutex<CoreSecurityGate>,
) -> PyResult<std::sync::MutexGuard<'a, CoreSecurityGate>> {
    inner
        .lock()
        .map_err(|_| PyValueError::new_err("SecurityGate internal mutex poisoned"))
}

/// Decision returned by `SecurityGate.evaluate`.
#[pyclass(frozen, from_py_object)]
#[derive(Clone, Debug)]
pub struct Verdict {
    #[pyo3(get)]
    pub allowed: bool,
    #[pyo3(get)]
    pub requires_approval: bool,
    #[pyo3(get)]
    pub decision: String,
    #[pyo3(get)]
    pub audit_id: String,
    #[pyo3(get)]
    pub rule_id: Option<String>,
    #[pyo3(get)]
    pub external_message: Option<String>,
    #[pyo3(get)]
    pub internal_reason: Option<String>,
    #[pyo3(get)]
    pub schema_hash: Option<String>,
    #[pyo3(get)]
    pub latency_us: Option<u64>,
    #[pyo3(get)]
    pub challenge_id: Option<String>,
    #[pyo3(get)]
    pub raw_review: Option<String>,
}

impl Verdict {
    fn from_gate_verdict(gv: GateVerdict) -> Self {
        match gv {
            GateVerdict::Allow {
                audit_id,
                schema_hash,
                latency_us,
            } => Self {
                allowed: true,
                requires_approval: false,
                decision: "ALLOW".to_string(),
                audit_id,
                rule_id: None,
                external_message: None,
                internal_reason: None,
                schema_hash,
                latency_us: Some(latency_us),
                challenge_id: None,
                raw_review: None,
            },
            GateVerdict::Deny {
                audit_id,
                rule_id,
                external_message,
                internal_reason,
            } => Self {
                allowed: false,
                requires_approval: false,
                decision: "DENY".to_string(),
                audit_id,
                rule_id: Some(rule_id.to_string()),
                external_message: Some(external_message),
                internal_reason: Some(internal_reason),
                schema_hash: None,
                latency_us: None,
                challenge_id: None,
                raw_review: None,
            },
            GateVerdict::RequireApproval {
                audit_id,
                challenge,
            } => {
                let raw_review = challenge.format_raw_review();
                let external_message =
                    format!("Tool call requires approval by capbolt policy (ref: {audit_id})");
                Self {
                    allowed: false,
                    requires_approval: true,
                    decision: "REQUIRE_APPROVAL".to_string(),
                    audit_id,
                    rule_id: Some("HITL_REQUIRED".to_string()),
                    external_message: Some(external_message),
                    internal_reason: None,
                    schema_hash: None,
                    latency_us: None,
                    challenge_id: Some(challenge.challenge_id),
                    raw_review: Some(raw_review),
                }
            }
        }
    }
}

#[pymethods]
impl Verdict {
    fn __repr__(&self) -> String {
        format!(
            "Verdict(decision={:?}, allowed={}, requires_approval={}, audit_id={:?}, rule_id={:?})",
            self.decision, self.allowed, self.requires_approval, self.audit_id, self.rule_id
        )
    }
}

/// Thread-safe handle to CapBolt's 7-layer deterministic Rust security gate.
#[pyclass(frozen)]
pub struct SecurityGate {
    inner: Mutex<CoreSecurityGate>,
}

impl SecurityGate {
    fn build(
        policy: PolicyConfig,
        role: String,
        lockfile: Option<Lockfile>,
        audit: PathBuf,
        base_dir: Option<PathBuf>,
        approval_dir: Option<PathBuf>,
    ) -> PyResult<Self> {
        let resolved_base = base_dir
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
        let capbolt_home = capbolt_home_dir();
        let resolved_approval = approval_dir.unwrap_or_else(capbolt_approval_dir);
        let gate = CoreSecurityGate::new_with_approval_dir(
            policy,
            role,
            resolved_base,
            capbolt_home,
            resolved_approval,
            lockfile,
            audit,
        )
        .map_err(PyValueError::new_err)?;
        Ok(Self {
            inner: Mutex::new(gate),
        })
    }
}

#[pymethods]
impl SecurityGate {
    /// Construct a `SecurityGate` from a YAML policy file and optional `capbolt.lock` path.
    #[staticmethod]
    #[pyo3(signature = (policy, role, lock=None, audit=PathBuf::from("audit.jsonl"), base_dir=None, approval_dir=None))]
    fn from_files(
        policy: PathBuf,
        role: String,
        lock: Option<PathBuf>,
        audit: PathBuf,
        base_dir: Option<PathBuf>,
        approval_dir: Option<PathBuf>,
    ) -> PyResult<Self> {
        let parsed_policy = PolicyConfig::load_from_path(&policy).map_err(PyValueError::new_err)?;
        let parsed_lock = match lock {
            Some(path) => {
                Some(Lockfile::load(&path).map_err(|e| PyValueError::new_err(e.to_string()))?)
            }
            None => None,
        };
        Self::build(
            parsed_policy,
            role,
            parsed_lock,
            audit,
            base_dir,
            approval_dir,
        )
    }

    /// Construct a `SecurityGate` from inline YAML policy text and optional lockfile JSON.
    #[staticmethod]
    #[pyo3(signature = (policy_yaml, role, lock_json=None, audit=PathBuf::from("audit.jsonl"), base_dir=None, approval_dir=None))]
    fn from_yaml(
        policy_yaml: &str,
        role: String,
        lock_json: Option<&str>,
        audit: PathBuf,
        base_dir: Option<PathBuf>,
        approval_dir: Option<PathBuf>,
    ) -> PyResult<Self> {
        let parsed_policy =
            PolicyConfig::from_yaml_str(policy_yaml).map_err(PyValueError::new_err)?;
        let parsed_lock = match lock_json.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => Some(
                Lockfile::from_json_str(raw).map_err(|e| PyValueError::new_err(e.to_string()))?,
            ),
            None => None,
        };
        Self::build(
            parsed_policy,
            role,
            parsed_lock,
            audit,
            base_dir,
            approval_dir,
        )
    }

    /// Evaluate a tool call through Layers 2, 3, and 4 and enqueue Layer 6 audit telemetry.
    #[pyo3(signature = (tool_name, args, approval_token=None, live_tool_def=None))]
    fn evaluate(
        &self,
        py: Python<'_>,
        tool_name: &str,
        args: &Bound<'_, PyAny>,
        approval_token: Option<&str>,
        live_tool_def: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Verdict> {
        let args_val = py_to_json_value(args, 0)?;
        let tool_def_val = match live_tool_def {
            Some(def) => Some(py_to_json_value(def, 0)?),
            None => None,
        };
        let gv =
            py.detach(|| -> PyResult<GateVerdict> {
                let gate = lock_gate(&self.inner)?;
                Ok(gate.evaluate_tool_call(
                    tool_name,
                    &args_val,
                    approval_token,
                    tool_def_val.as_ref(),
                ))
            })?;
        Ok(Verdict::from_gate_verdict(gv))
    }

    /// Filter an MCP `tools/list` response, updating the gate's verified tool cache.
    fn filter_tools_list(
        &self,
        py: Python<'_>,
        response: &Bound<'_, PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let mut resp_val = py_to_json_value(response, 0)?;
        let (pruned, quarantined) = py.detach(|| -> PyResult<(usize, Vec<String>)> {
            let gate = lock_gate(&self.inner)?;
            Ok(gate.filter_tools_list_response(&mut resp_val))
        })?;
        let out = PyDict::new(py);
        out.set_item("pruned", pruned)?;
        out.set_item("quarantined", quarantined)?;
        out.set_item("response", json_value_to_py(py, &resp_val)?)?;
        Ok(out.into_any().unbind())
    }

    /// Strip ANSI/Unicode bidi/tag concealment characters and scrub secrets from `value`.
    fn redact(&self, py: Python<'_>, value: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let mut val = py_to_json_value(value, 0)?;
        let (redacted_rules, display_sanitized) =
            py.detach(|| -> PyResult<(Vec<String>, usize)> {
                let gate = lock_gate(&self.inner)?;
                let sanitized = sanitize_json_display_in_place(&mut val);
                let rules = gate
                    .redactor
                    .redact_json_in_place(&mut val)
                    .into_iter()
                    .map(String::from)
                    .collect();
                Ok((rules, sanitized))
            })?;
        let out = PyDict::new(py);
        out.set_item("output", json_value_to_py(py, &val)?)?;
        out.set_item("redacted_rules", redacted_rules)?;
        out.set_item("display_sanitized", display_sanitized)?;
        Ok(out.into_any().unbind())
    }

    /// Clear previously verified tool definitions from the gate cache.
    fn invalidate_verified_tools(&self, py: Python<'_>) -> PyResult<()> {
        py.detach(|| -> PyResult<()> {
            let gate = lock_gate(&self.inner)?;
            gate.invalidate_verified_tools();
            Ok(())
        })
    }

    /// Block until all queued audit entries are flushed to disk.
    fn flush_audit(&self, py: Python<'_>) -> PyResult<()> {
        py.detach(|| -> PyResult<()> {
            let gate = lock_gate(&self.inner)?;
            gate.audit.flush();
            Ok(())
        })
    }

    /// Return the active Ed25519 audit signer key ID, if configured.
    fn signer_key_id(&self, py: Python<'_>) -> PyResult<Option<String>> {
        py.detach(|| -> PyResult<Option<String>> {
            let gate = lock_gate(&self.inner)?;
            Ok(gate.signer_key_id.clone())
        })
    }

    /// Decorate a sync or async tool function with CapBolt authorization and secret redaction.
    #[pyo3(signature = (func_or_name=None, *, tool_name=None, approval_token=None, live_tool_def=None))]
    fn guard_tool(
        slf: Py<Self>,
        py: Python<'_>,
        func_or_name: Option<Bound<'_, PyAny>>,
        tool_name: Option<String>,
        approval_token: Option<String>,
        live_tool_def: Option<Bound<'_, PyAny>>,
    ) -> PyResult<Py<PyAny>> {
        let guard_mod = py.import("capbolt._guard")?;
        let helper = guard_mod.getattr("_guard_tool_dispatch")?;
        let res = helper.call1((slf, func_or_name, tool_name, approval_token, live_tool_def))?;
        Ok(res.unbind())
    }

    fn __enter__(slf: Py<Self>) -> Py<Self> {
        slf
    }

    #[pyo3(signature = (_exc_type=None, _exc_value=None, _traceback=None))]
    fn __exit__(
        &self,
        py: Python<'_>,
        _exc_type: Option<&Bound<'_, PyAny>>,
        _exc_value: Option<&Bound<'_, PyAny>>,
        _traceback: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<bool> {
        self.flush_audit(py)?;
        Ok(false)
    }

    fn __repr__(&self) -> String {
        match self.inner.lock() {
            Ok(gate) => format!(
                "SecurityGate(role={:?}, signer_key_id={:?})",
                gate.role, gate.signer_key_id
            ),
            Err(_) => "SecurityGate(<poisoned>)".to_string(),
        }
    }
}

/// Return the CapBolt package version (`"1.0.0"`).
#[pyfunction]
fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Run Layer 1 frame admission checks on a raw JSON string; raises `ValueError` on deny.
#[pyfunction]
fn admit_json_frame(raw_json: &str) -> PyResult<()> {
    check_raw_frame(raw_json).map_err(PyValueError::new_err)
}

/// Evaluate a tool call purely in memory through Layers 1-4 with zero OS side effects.
#[pyfunction]
#[pyo3(signature = (policy_yaml, lock_json, role, tool_name, args_json))]
fn evaluate_pure(
    py: Python<'_>,
    policy_yaml: &str,
    lock_json: Option<&str>,
    role: &str,
    tool_name: &str,
    args_json: &str,
) -> PyResult<Py<PyAny>> {
    let res = evaluate_pure_gate(policy_yaml, lock_json, role, tool_name, args_json);
    let out = PyDict::new(py);
    out.set_item("verdict", res.verdict)?;
    out.set_item("rule_id", res.rule_id)?;
    out.set_item("external_message", res.external_message)?;
    out.set_item("internal_reason", res.internal_reason)?;
    out.set_item("schema_hash", res.schema_hash)?;
    out.set_item("args_sha256", res.args_sha256)?;
    out.set_item("layer", res.layer)?;
    Ok(out.into_any().unbind())
}

/// Sanitize display concealment characters and redact secrets from a raw JSON string.
#[pyfunction]
fn redact_pure(py: Python<'_>, raw_json: &str) -> PyResult<Py<PyAny>> {
    let res = redact_and_sanitize_json(raw_json).map_err(PyValueError::new_err)?;
    let out = PyDict::new(py);
    out.set_item("ok", res.ok)?;
    out.set_item("output", res.output)?;
    out.set_item("redacted_rules", res.redacted_rules)?;
    out.set_item("display_sanitized", res.display_sanitized)?;
    Ok(out.into_any().unbind())
}

/// Filter a `tools/list` JSON-RPC response string purely in memory.
#[pyfunction]
#[pyo3(signature = (policy_yaml, lock_json, role, response_json))]
fn filter_tools_list_pure(
    py: Python<'_>,
    policy_yaml: &str,
    lock_json: Option<&str>,
    role: &str,
    response_json: &str,
) -> PyResult<Py<PyAny>> {
    let res = core_filter_tools_list_pure(policy_yaml, lock_json, role, response_json)
        .map_err(PyValueError::new_err)?;
    let out = PyDict::new(py);
    out.set_item("ok", res.ok)?;
    out.set_item("pruned", res.pruned)?;
    out.set_item("quarantined", res.quarantined)?;
    out.set_item("response", json_value_to_py(py, &res.response)?)?;
    Ok(out.into_any().unbind())
}

/// Compute `(name, sha256_jcs)` for a raw JSON tool definition string.
#[pyfunction]
fn hash_tool_json(tool_json: &str) -> PyResult<(String, String)> {
    core_hash_tool_json(tool_json).map_err(PyValueError::new_err)
}

/// Verify hash-chain integrity (and optional Ed25519 signatures) of an `audit.jsonl` file.
#[pyfunction]
#[pyo3(signature = (path, pubkey=None))]
fn verify_audit_log(py: Python<'_>, path: PathBuf, pubkey: Option<&str>) -> PyResult<Py<PyAny>> {
    let pk_hex = match pubkey.map(str::trim).filter(|s| !s.is_empty()) {
        Some(arg) => Some(load_pubkey_hex(arg).map_err(PyValueError::new_err)?),
        None => None,
    };
    let report = verify_audit_log_with_key(&path, pk_hex.as_deref())
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    let out = PyDict::new(py);
    out.set_item("ok", true)?;
    out.set_item("entries_checked", report.entries_checked)?;
    out.set_item("signed_entries", report.signed_entries)?;
    out.set_item("head_hash", report.head_hash)?;
    Ok(out.into_any().unbind())
}

/// Export `DENY`, `QUARANTINE`, and `REQUIRE_APPROVAL` entries from `audit.jsonl` as SARIF 2.1.0.
#[pyfunction]
#[pyo3(signature = (audit_path, out_path=None))]
fn export_audit_sarif(audit_path: PathBuf, out_path: Option<PathBuf>) -> PyResult<String> {
    let sarif = core_export_audit_sarif(&audit_path).map_err(PyValueError::new_err)?;
    let rendered =
        serde_json::to_string_pretty(&sarif).map_err(|e| PyValueError::new_err(e.to_string()))?;
    if let Some(dest) = out_path {
        if let Some(parent) = dest.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| PyOSError::new_err(e.to_string()))?;
        }
        fs::write(&dest, format!("{rendered}\n")).map_err(|e| PyOSError::new_err(e.to_string()))?;
    }
    Ok(rendered)
}

/// Run CapBolt's offline posture & config scanner and return the report dict.
#[pyfunction]
#[pyo3(signature = (target_dir=None, audit_path=None))]
fn run_doctor(
    py: Python<'_>,
    target_dir: Option<PathBuf>,
    audit_path: Option<PathBuf>,
) -> PyResult<Py<PyAny>> {
    let resolved_dir = target_dir
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let opts = DoctorOptions {
        target_dir: resolved_dir,
        audit_path,
        capbolt_home: capbolt_home_dir(),
        approval_dir: capbolt_approval_dir(),
        client_configs: None,
    };
    let report = core_run_doctor(&opts);
    let val = serde_json::to_value(&report).map_err(|e| PyValueError::new_err(e.to_string()))?;
    json_value_to_py(py, &val)
}

/// Generate a fresh Ed25519 audit signing keypair in `out_dir`.
#[pyfunction]
fn keygen(py: Python<'_>, out_dir: PathBuf) -> PyResult<Py<PyAny>> {
    let signer = AuditSigner::generate().map_err(PyValueError::new_err)?;
    let (priv_path, pub_path) = signer.save_keypair(&out_dir).map_err(PyOSError::new_err)?;
    let out = PyDict::new(py);
    out.set_item("key_id", signer.key_id)?;
    out.set_item("private_key_path", priv_path.to_string_lossy().into_owned())?;
    out.set_item("public_key_path", pub_path.to_string_lossy().into_owned())?;
    out.set_item("public_key_hex", signer.public_key_hex)?;
    Ok(out.into_any().unbind())
}

#[pymodule]
fn _capbolt(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Verdict>()?;
    m.add_class::<SecurityGate>()?;
    m.add_function(wrap_pyfunction!(version, m)?)?;
    m.add_function(wrap_pyfunction!(admit_json_frame, m)?)?;
    m.add_function(wrap_pyfunction!(evaluate_pure, m)?)?;
    m.add_function(wrap_pyfunction!(redact_pure, m)?)?;
    m.add_function(wrap_pyfunction!(filter_tools_list_pure, m)?)?;
    m.add_function(wrap_pyfunction!(hash_tool_json, m)?)?;
    m.add_function(wrap_pyfunction!(verify_audit_log, m)?)?;
    m.add_function(wrap_pyfunction!(export_audit_sarif, m)?)?;
    m.add_function(wrap_pyfunction!(run_doctor, m)?)?;
    m.add_function(wrap_pyfunction!(keygen, m)?)?;
    Ok(())
}
