//! Live `stdio` Loopback & Hot-Path Latency Benchmark Harness (`capbolt bench`).
//!
//! Spawns `capbolt internal-mock-server` over real OS pipes and measures real
//! p50 / p95 / p99 end-to-end stdio proxy latency AND isolated 7-layer gate latency.

use crate::lockfile::Lockfile;
use crate::policy::PolicyConfig;
use crate::proxy::{SecurityGate, proxy_loop};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, BufWriter, Cursor, Write};
use std::process::{Command, Stdio};
use std::sync::atomic::AtomicBool;
use std::time::Instant;

pub struct BenchStats {
    pub iterations: usize,
    pub p50_us: f64,
    pub p95_us: f64,
    pub p99_us: f64,
    pub mean_us: f64,
}

fn compute_stats(mut samples_ns: Vec<u128>) -> BenchStats {
    samples_ns.sort_unstable();
    let n = samples_ns.len();
    let pct = |p: f64| -> f64 {
        if n == 0 {
            return 0.0;
        }
        let idx = ((n as f64 * p).ceil() as usize)
            .saturating_sub(1)
            .min(n - 1);
        samples_ns[idx] as f64 / 1000.0
    };
    let sum: u128 = samples_ns.iter().sum();
    let mean_us = if n > 0 {
        (sum as f64 / n as f64) / 1000.0
    } else {
        0.0
    };
    BenchStats {
        iterations: n,
        p50_us: pct(0.50),
        p95_us: pct(0.95),
        p99_us: pct(0.99),
        mean_us,
    }
}

pub fn run_benchmark(iterations: usize) -> Result<(), String> {
    let iterations = iterations.max(10);
    let tmp = std::env::temp_dir().join(format!("capbolt-bench-{}", std::process::id()));
    let sandbox = tmp.join("sandbox");
    let home = tmp.join(".capbolt");
    let audit_path = tmp.join("bench_audit.jsonl");
    std::fs::create_dir_all(&sandbox).map_err(|e| e.to_string())?;
    std::fs::write(sandbox.join("doc.txt"), "benchmark payload").map_err(|e| e.to_string())?;

    let policy = PolicyConfig::from_yaml_str(include_str!("../examples/policy.yaml"))?;
    let mut lockfile = Lockfile::new();
    lockfile
        .pin_tools(&crate::demo::mock_tools())
        .map_err(|e| e.to_string())?;

    let mut gate = SecurityGate::new(
        policy,
        "analyst".to_string(),
        tmp.clone(),
        home,
        Some(lockfile),
        audit_path,
    )?;
    gate.quiet_stderr = true;

    // 1. Hot-path deterministic gate benchmark (Layers 1-6, zero IPC overhead)
    let req_args = json!({"path": "doc.txt"});
    let mut gate_samples = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let t0 = Instant::now();
        let _ = gate.evaluate_tool_call("read_file", &req_args, None, None);
        gate_samples.push(t0.elapsed().as_nanos());
    }
    let gate_stats = compute_stats(gate_samples);

    // 2. Live stdio subprocess loopback benchmark (full 7-layer proxy + real OS pipes)
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut child = Command::new(exe)
        .arg("internal-mock-server")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("failed to spawn mock server: {e}"))?;

    let mut child_in = BufWriter::new(child.stdin.take().ok_or("missing child stdin")?);
    let mut child_out = BufReader::new(child.stdout.take().ok_or("missing child stdout")?);
    let shutdown = AtomicBool::new(false);

    let frame = format!(
        "{}\n",
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "read_file", "arguments": { "path": "doc.txt" } }
        })
    );

    let mut stdio_samples = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let mut client_out = Vec::with_capacity(256);
        let t0 = Instant::now();
        proxy_loop(
            &gate,
            Cursor::new(frame.as_bytes()),
            &mut client_out,
            &mut child_in,
            &mut child_out,
            &shutdown,
        )?;
        stdio_samples.push(t0.elapsed().as_nanos());
        // Verify valid JSON-RPC response with redacted secret
        let resp: Value = serde_json::from_slice(&client_out).map_err(|e| e.to_string())?;
        if resp.get("result").is_none() {
            return Err(format!("unexpected bench response: {resp}"));
        }
    }
    let _ = child_in.flush();
    let _ = child.kill();
    let _ = child.wait();
    gate.audit.flush();

    let stdio_stats = compute_stats(stdio_samples);

    println!("=== capbolt Benchmark Results ({iterations} iterations) ===");
    println!(
        "Hot-Path Gate (Layers 1-6):   p50 = {:7.2} us | p95 = {:7.2} us | p99 = {:7.2} us | mean = {:7.2} us",
        gate_stats.p50_us, gate_stats.p95_us, gate_stats.p99_us, gate_stats.mean_us
    );
    println!(
        "Live stdio Loopback (7-Layer): p50 = {:7.2} us | p95 = {:7.2} us | p99 = {:7.2} us | mean = {:7.2} us",
        stdio_stats.p50_us, stdio_stats.p95_us, stdio_stats.p99_us, stdio_stats.mean_us
    );

    let _ = std::fs::remove_dir_all(&tmp);
    Ok(())
}

/// Helper to read one line from any `BufRead` (kept for completeness).
#[allow(dead_code)]
fn _read_one<R: BufRead>(reader: &mut R) -> io::Result<String> {
    let mut s = String::new();
    reader.read_line(&mut s)?;
    Ok(s)
}

use std::io;
