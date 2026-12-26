#!/usr/bin/env python3
"""Generate site/facts.json from Cargo.toml, src/, tests/, and measured benchmark output."""

import argparse
import datetime
import json
import os
import platform
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read_cargo_meta() -> dict:
    with open(os.path.join(ROOT, "Cargo.toml"), "r", encoding="utf-8") as f:
        text = f.read()

    def get(key: str) -> str:
        m = re.search(rf'^{key}\s*=\s*"([^"]+)"', text, re.M)
        if not m:
            raise RuntimeError(f"missing {key} in Cargo.toml")
        return m.group(1)

    return {
        "name": get("name"),
        "version": get("version"),
        "edition": get("edition"),
        "rust_version": get("rust-version"),
        "license": get("license"),
        "repository": get("repository"),
    }


def list_tests() -> list[dict]:
    tests = []
    tests_dir = os.path.join(ROOT, "tests")
    for fname in sorted(os.listdir(tests_dir)):
        if not fname.endswith(".rs"):
            continue
        path = os.path.join(tests_dir, fname)
        with open(path, "r", encoding="utf-8") as f:
            txt = f.read()
        for m in re.finditer(r"#\[test\]\s+fn\s+([A-Za-z0-9_]+)\s*\(", txt):
            tests.append({"file": f"tests/{fname}", "name": m.group(1)})
    return tests


def parse_bench(bench_text: str) -> dict:
    hot = re.search(
        r"Hot-Path Gate \(Layers 1-6\):\s*p50\s*=\s*([0-9.]+)\s*us\s*\|\s*p95\s*=\s*([0-9.]+)\s*us\s*\|\s*p99\s*=\s*([0-9.]+)\s*us\s*\|\s*mean\s*=\s*([0-9.]+)\s*us",
        bench_text,
    )
    stdio = re.search(
        r"Live stdio Loopback \(7-Layer\):\s*mean\s*=\s*([0-9.]+)\s*us/req",
        bench_text,
    )
    iters = re.search(r"Benchmark Results \((\d+) iterations\)", bench_text)
    if not hot or not stdio:
        return {}
    return {
        "iterations": int(iters.group(1)) if iters else None,
        "os": platform.system(),
        "arch": platform.machine(),
        "hot_path_gate_us": {
            "p50": float(hot.group(1)),
            "p95": float(hot.group(2)),
            "p99": float(hot.group(3)),
            "mean": float(hot.group(4)),
        },
        "stdio_loopback_mean_us": float(stdio.group(1)),
    }


def git_sha() -> str:
    try:
        return (
            subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT)
            .decode("utf-8")
            .strip()
        )
    except Exception:
        return "unknown"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--bench-file", default="")
    parser.add_argument("--out", default=os.path.join(ROOT, "site", "facts.json"))
    args = parser.parse_args()

    meta = read_cargo_meta()
    tag = f"v{meta['version']}"
    tests = list_tests()

    bench = {}
    if args.bench_file and os.path.isfile(args.bench_file):
        with open(args.bench_file, "r", encoding="utf-8") as f:
            bench = parse_bench(f.read())

    bin_path = os.path.join(ROOT, "target", "release", "capbolt")
    binary_bytes = os.path.getsize(bin_path) if os.path.isfile(bin_path) else None

    facts = {
        "schema_version": 1,
        "name": meta["name"],
        "version": meta["version"],
        "tag": tag,
        "status": "experimental",
        "headline_claim": "A changed MCP tool never runs.",
        "license": meta["license"],
        "edition": meta["edition"],
        "rust_version": meta["rust_version"],
        "repository": meta["repository"],
        "source_commit": git_sha(),
        "generated_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "release_url": f"{meta['repository']}/releases/tag/{tag}",
        "download_base_url": f"{meta['repository']}/releases/download/{tag}",
        "binary_bytes": binary_bytes,
        "unsafe_code": "forbidden (#![forbid(unsafe_code)])",
        "test_count": len(tests),
        "tests": tests,
        "benchmarks": bench,
        "known_limits": [
            "Experimental pre-1.0 software; do not rely on CapBolt as your only security boundary.",
            "Two-process HITL approval files live under CAPBOLT_APPROVAL_DIR (default ~/.capbolt); keep that directory outside agent-writable paths so an agent with shell access cannot approve itself.",
            "SQL AST validation is defense-in-depth with an allowlist of pure functions and no FROM table functions; always connect upstream with a read-only database user.",
            "command_guard accepts exact allowed_argv arrays only; free-form command strings are rejected.",
            "stdio transport only (no HTTP/SSE server), and SSRF URL checks do not prevent DNS rebinding or network MITM after validation.",
            "Legacy v0.1.0 had bypasses in notification-before-tools/list framing, two-process CLI approvals, free-form command guard, and SQL FROM/denylist checks; fixed with regression tests in v0.2.0.",
        ],
        "protects": [
            "Prevents a tool modified after lockfile pinning from being shown or run once verified via a filtered tools/list response.",
            "Rejects duplicate JSON keys (including \\uXXXX escapes), raw or escaped NUL bytes, nesting depth > 32, and frames > 256 KiB.",
            "Enforces default-deny YAML RBAC/ABAC roles supplied out-of-band (--role / CAPBOLT_ROLE) and prunes denied tools from tools/list.",
            "Supports two-process HITL approvals (capbolt proxy + capbolt approve) bound to SHA-256 of canonical args with single-use consumption.",
            "Blocks path traversal, symlinks escaping the jail root, NTFS ADS syntax, and sensitive path segments (.env, .ssh, .aws, .kube).",
            "Scrubs known secret patterns (AWS, GitHub, Stripe, OpenAI/Anthropic, Slack, JWT, PEM keys, Bearer tokens, DB URIs) from outputs and audit logs.",
            "Produces SHA-256 hash-chained audit.jsonl with exact-line tamper verification via capbolt audit verify.",
        ],
        "does_not_protect": [
            "Does not isolate an agent that can write directly to CAPBOLT_APPROVAL_DIR, policy.yaml, capbolt.lock, or the capbolt binary.",
            "Does not replace a read-only database role or OS/container sandboxing for upstream MCP servers.",
            "Does not proxy remote HTTP/SSE MCP transports.",
            "Does not prevent DNS rebinding or TLS/network attacks after an allowed HTTPS domain passes Layer 3 URL parsing.",
            "Does not guarantee DLP completeness for arbitrary custom secret formats outside the configured regex rules.",
        ],
        "layers": [
            {"id": "L1", "name": "Admission", "module": "src/admission.rs", "summary": "256 KiB cap, JSON depth ≤ 32, raw and \\u0000 NUL rejection, raw-byte duplicate-key scanner."},
            {"id": "L2", "name": "Access & Schema Pinning", "module": "src/policy.rs, src/lockfile.rs", "summary": "Default-deny YAML RBAC/ABAC, tools/list pruning, RFC 8785 SHA-256 lockfile, notifications/tools/list_changed invalidation, kill switch."},
            {"id": "L3", "name": "Input Hardening", "module": "src/hardening.rs", "summary": "Anchored path jail, read-only SQL AST with strict function allowlist and no FROM table functions, SSRF allowlist, exact allowed_argv command guard."},
            {"id": "L4", "name": "Cryptographic HITL", "module": "src/hitl.rs", "summary": "Raw tool and canonical JSON review on stderr, atomic two-process pending/decision files, SHA-256 binding, single-use consumption."},
            {"id": "L5", "name": "Secret Redaction", "module": "src/redactor.rs", "summary": "SIMD aho-corasick prefilter + ASCII DFA regexes scrubbing outputs and audit records."},
            {"id": "L6", "name": "Audit Chain", "module": "src/audit.rs", "summary": "Non-blocking bounded mpsc writer producing SHA-256 hash-chained audit.jsonl with capbolt audit verify."},
            {"id": "L7", "name": "Concurrent stdio Proxy", "module": "src/proxy.rs", "summary": "Bidirectional id-matched JSON-RPC proxy handling notifications and server-to-client requests without deadlock."},
        ],
        "cli_commands": [
            "capbolt proxy --policy <POLICY> [--role <ROLE>] [--lock <LOCK>] [--audit <AUDIT>] [--base-dir <DIR>] -- <UPSTREAM>...",
            "capbolt demo",
            "capbolt init --client <claude-desktop|claude-code|cursor|vscode> --policy <POLICY> [--role <ROLE>] [--config <PATH>]",
            "capbolt unwrap --client <claude-desktop|claude-code|cursor|vscode> [--config <PATH>]",
            "capbolt lock [--out <PATH>] -- <UPSTREAM>...",
            "capbolt approve <CHALLENGE_ID>",
            "capbolt kill --on | --off",
            "capbolt audit verify <PATH>",
            "capbolt bench [--iterations <N>]",
        ],
    }

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(facts, f, indent=2)
        f.write("\n")

    print(f"Wrote {args.out} (version={facts['version']}, tests={facts['test_count']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
