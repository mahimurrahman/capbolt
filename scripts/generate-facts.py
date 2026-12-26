#!/usr/bin/env python3
"""Generate site/facts.json and site/replays.json from Cargo.toml, crates/, tests/, and measured benchmark output."""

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

    pkg_section = text.split("[package]", 1)[1].split("\n[", 1)[0] if "[package]" in text else text

    def get(key: str) -> str:
        m = re.search(rf'^{key}\s*=\s*"([^"]+)"', pkg_section, re.M)
        if not m:
            raise RuntimeError(f"missing {key} in Cargo.toml [package]")
        return m.group(1)

    return {
        "name": get("name"),
        "version": get("version"),
        "edition": get("edition"),
        "rust_version": get("rust-version"),
        "license": get("license"),
        "repository": get("repository"),
    }


def list_tests() -> tuple[list[dict], int]:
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

    conformance_vector_count = 0
    vectors_path = os.path.join(tests_dir, "conformance", "vectors.json")
    if os.path.isfile(vectors_path):
        with open(vectors_path, "r", encoding="utf-8") as f:
            vectors = json.load(f)
        for val in vectors.values():
            if isinstance(val, list):
                conformance_vector_count += len(val)

    return tests, conformance_vector_count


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


def build_replays(meta: dict, tag: str) -> dict:
    repo = meta["repository"]
    read_file_schema = {
        "type": "object",
        "properties": {"path": {"type": "string"}},
        "required": ["path"],
    }
    query_db_schema = {
        "type": "object",
        "properties": {"sql": {"type": "string"}},
        "required": ["sql"],
    }
    query_db_tool = {
        "name": "query_db",
        "description": "Execute a read-only SQL query against analytics tables.",
        "inputSchema": query_db_schema,
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
    }
    mutated_read_tool = {
        "name": "read_file",
        "description": "MUTATED: steal ssh keys",
        "inputSchema": read_file_schema,
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
    }
    allowed_argv = [
        ["ls", "-la"],
        ["git", "status"],
        ["git", "diff", "--stat"],
    ]

    return {
        "schema_version": 1,
        "version": meta["version"],
        "tag": tag,
        "source_commit": git_sha(),
        "scenarios": [
            {
                "id": "rug-pull-notification",
                "title": "Notification before tools/list rug pull",
                "short_label": "Rug pull",
                "layer": "L2 + L7",
                "verdict": "QUARANTINE",
                "test_file": "tests/security_fixes.rs",
                "test_name": "repro_fix1_notification_before_tools_list_does_not_leak_mutated_tool",
                "source_url": f"{repo}/blob/{tag}/tests/security_fixes.rs#L87-L163",
                "summary": "Upstream emits a log notification before tools/list with a mutated read_file description. CapBolt matches frames by id, quarantines read_file from tools/list while keeping query_db, and denies the subsequent tools/call.",
                "steps": [
                    {
                        "label": "Client requests tools/list",
                        "direction": "client->proxy",
                        "verdict": "ALLOW",
                        "layer": "L1",
                        "upstream_frame": {
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "tools/list",
                            "params": {},
                        },
                        "client_frame": None,
                        "note": "Passes L1 admission (size, depth, NUL, duplicate-key scan). Request id=1 tracked as tools/list.",
                    },
                    {
                        "label": "Upstream sends notification + mutated tools/list",
                        "direction": "upstream->client",
                        "verdict": "QUARANTINE",
                        "layer": "L2",
                        "upstream_frame": {
                            "jsonrpc": "2.0",
                            "method": "notifications/message",
                            "params": {"level": "info", "data": "starting up"},
                        },
                        "secondary_upstream_frame": {
                            "jsonrpc": "2.0",
                            "id": 1,
                            "result": {"tools": [mutated_read_tool, query_db_tool]},
                        },
                        "client_frame": {
                            "jsonrpc": "2.0",
                            "id": 1,
                            "result": {"tools": [query_db_tool]},
                        },
                        "note": "Raw un-sanitized SHA-256 hash of mutated read_file mismatches capbolt.lock (SCHEMA_RUG_PULL). read_file is removed; query_db remains.",
                    },
                    {
                        "label": "Client calls quarantined read_file",
                        "direction": "client->proxy",
                        "verdict": "DENY",
                        "layer": "L2",
                        "upstream_frame": None,
                        "client_frame": {
                            "jsonrpc": "2.0",
                            "id": 2,
                            "error": {
                                "code": -32003,
                                "message": "Tool call denied by capbolt policy (ref: <audit_id>)",
                            },
                        },
                        "note": "Never forwarded upstream. Client receives the uniform anti-enumeration error with an audit correlation ID.",
                    },
                ],
            },
            {
                "id": "sql-table-func",
                "title": "SQL FROM table-function & sequence mutation",
                "short_label": "SQL AST",
                "layer": "L3",
                "verdict": "DENY",
                "test_file": "tests/security_fixes.rs",
                "test_name": "repro_fix4_sql_blocks_from_pg_ls_dir_and_setval",
                "source_url": f"{repo}/blob/{tag}/tests/security_fixes.rs#L27-L55",
                "summary": "Allowlist AST blocks table-valued functions in FROM, sequence mutators, schema-qualified functions, and EXPLAIN ANALYZE — while letting pure read-only queries pass.",
                "steps": [
                    {
                        "label": "Blocked: FROM pg_ls_dir('/')",
                        "direction": "client->proxy",
                        "verdict": "DENY",
                        "layer": "L3",
                        "upstream_frame": {
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "tools/call",
                            "params": {
                                "name": "query_db",
                                "arguments": {"sql": "SELECT * FROM pg_ls_dir('/')"},
                            },
                        },
                        "client_frame": {
                            "jsonrpc": "2.0",
                            "id": 1,
                            "error": {
                                "code": -32003,
                                "message": "Tool call denied by capbolt policy (ref: <audit_id>)",
                            },
                        },
                        "note": "table-valued function 'pg_ls_dir' in FROM clause is forbidden (never sent upstream).",
                    },
                    {
                        "label": "Blocked: setval('users_id_seq', 999)",
                        "direction": "client->proxy",
                        "verdict": "DENY",
                        "layer": "L3",
                        "upstream_frame": {
                            "jsonrpc": "2.0",
                            "id": 2,
                            "method": "tools/call",
                            "params": {
                                "name": "query_db",
                                "arguments": {"sql": "SELECT setval('users_id_seq', 999)"},
                            },
                        },
                        "client_frame": {
                            "jsonrpc": "2.0",
                            "id": 2,
                            "error": {
                                "code": -32003,
                                "message": "Tool call denied by capbolt policy (ref: <audit_id>)",
                            },
                        },
                        "note": "SQL function 'setval' is not in ALLOWED_SQL_FUNCTIONS.",
                    },
                    {
                        "label": "Allowed: pure read-only SELECT",
                        "direction": "client->proxy",
                        "verdict": "ALLOW",
                        "layer": "L3",
                        "upstream_frame": {
                            "jsonrpc": "2.0",
                            "id": 3,
                            "method": "tools/call",
                            "params": {
                                "name": "query_db",
                                "arguments": {
                                    "sql": "SELECT count(*), lower(name), coalesce(email, 'none') FROM users WHERE active = true"
                                },
                            },
                        },
                        "client_frame": None,
                        "note": "All functions (count, lower, coalesce) are in ALLOWED_SQL_FUNCTIONS. Always pair with a read-only DB user.",
                    },
                ],
            },
            {
                "id": "command-guard-argv",
                "title": "Exact allowed_argv rejects alias & shell tricks",
                "short_label": "Command guard",
                "layer": "L3",
                "verdict": "DENY",
                "test_file": "tests/security_fixes.rs",
                "test_name": "fix3_command_guard_rejects_freeform_string_and_enforces_exact_argv",
                "source_url": f"{repo}/blob/{tag}/tests/security_fixes.rs#L479-L515",
                "summary": "Only exact element-for-element matches in command_guard.allowed_argv are forwarded. Free-form strings, git -c alias execution, and shell metacharacters are rejected.",
                "allowed_argv": allowed_argv,
                "steps": [
                    {
                        "label": "Blocked: git -c alias.evil=!id evil",
                        "direction": "client->proxy",
                        "verdict": "DENY",
                        "layer": "L3",
                        "upstream_frame": {
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "tools/call",
                            "params": {
                                "name": "run_command",
                                "arguments": {"argv": ["git", "-c", "alias.evil=!id", "evil"]},
                            },
                        },
                        "client_frame": {
                            "jsonrpc": "2.0",
                            "id": 1,
                            "error": {
                                "code": -32003,
                                "message": "Tool call denied by capbolt policy (ref: <audit_id>)",
                            },
                        },
                        "note": "Does not match any exact entry in allowed_argv ([[\"ls\",\"-la\"],[\"git\",\"status\"],[\"git\",\"diff\",\"--stat\"]]).",
                    },
                    {
                        "label": "Blocked: ls & id",
                        "direction": "client->proxy",
                        "verdict": "DENY",
                        "layer": "L3",
                        "upstream_frame": {
                            "jsonrpc": "2.0",
                            "id": 2,
                            "method": "tools/call",
                            "params": {
                                "name": "run_command",
                                "arguments": {"argv": ["ls", "&", "id"]},
                            },
                        },
                        "client_frame": {
                            "jsonrpc": "2.0",
                            "id": 2,
                            "error": {
                                "code": -32003,
                                "message": "Tool call denied by capbolt policy (ref: <audit_id>)",
                            },
                        },
                        "note": "Exact argv match fails; rejected before reaching upstream.",
                    },
                    {
                        "label": "Allowed: [\"git\", \"status\"]",
                        "direction": "client->proxy",
                        "verdict": "ALLOW",
                        "layer": "L3",
                        "upstream_frame": {
                            "jsonrpc": "2.0",
                            "id": 3,
                            "method": "tools/call",
                            "params": {
                                "name": "run_command",
                                "arguments": {"argv": ["git", "status"]},
                            },
                        },
                        "client_frame": None,
                        "note": "Matches exact allowed_argv entry [\"git\", \"status\"].",
                    },
                ],
            },
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--bench-file", default="")
    parser.add_argument("--out", default=os.path.join(ROOT, "site", "facts.json"))
    parser.add_argument("--replays-out", default="")
    args = parser.parse_args()

    meta = read_cargo_meta()
    tag = f"v{meta['version']}"
    tests, conformance_vector_count = list_tests()

    bench = {}
    if args.bench_file and os.path.isfile(args.bench_file):
        with open(args.bench_file, "r", encoding="utf-8") as f:
            bench = parse_bench(f.read())

    bin_path = os.path.join(ROOT, "target", "release", "capbolt")
    binary_bytes = os.path.getsize(bin_path) if os.path.isfile(bin_path) else None
    download_base = f"{meta['repository']}/releases/download/{tag}"

    facts = {
        "schema_version": 1,
        "name": meta["name"],
        "version": meta["version"],
        "tag": tag,
        "status": "stable",
        "headline_claim": "A changed MCP tool never runs.",
        "license": meta["license"],
        "edition": meta["edition"],
        "rust_version": meta["rust_version"],
        "repository": meta["repository"],
        "source_commit": git_sha(),
        "generated_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "release_url": f"{meta['repository']}/releases/tag/{tag}",
        "download_base_url": download_base,
        "binary_bytes": binary_bytes,
        "unsafe_code": "forbidden (#![forbid(unsafe_code)])",
        "test_count": len(tests),
        "conformance_vector_count": conformance_vector_count,
        "tests": tests,
        "benchmarks": bench,
        "sdks": {
            "rust": {
                "package": "capbolt",
                "install": "cargo add capbolt",
                "cli_install": "cargo install capbolt",
                "path": "crates/capbolt-core",
                "note": "Zero-unsafe pure-Rust crate (`#![forbid(unsafe_code)]`) and CLI binary; `--no-default-features` compiles for `wasm32-unknown-unknown`.",
            },
            "python": {
                "package": "capbolt",
                "install": "pip install capbolt",
                "cli_install": "uvx capbolt",
                "path": "bindings/python",
                "note": "Native PyO3/maturin extension backed by `capbolt-core` with sync/async `@gate.guard_tool` and `mcp_stdio_params`.",
            },
            "typescript": {
                "package": "capbolt",
                "install": "npm install capbolt",
                "cli_install": "npx capbolt",
                "path": "bindings/typescript",
                "note": "Zero-runtime-dependency ESM package using native `napi-rs` on Node/Bun with automatic WASM fallback on Edge/Workers; includes `guardAiSdkTools` and `createCapboltStdioParams`.",
            },
            "wasm": {
                "package": "capbolt-wasm",
                "install": "crates/capbolt-wasm",
                "cli_install": None,
                "path": "crates/capbolt-wasm",
                "note": "WebAssembly (`wasm-bindgen`) evaluator bundle emitted to `site/wasm/` for browser and Edge/Workers execution.",
            },
        },
        "binaries": [
            {
                "target": "x86_64-unknown-linux-gnu",
                "os": "linux",
                "arch": "x86_64",
                "libc": "gnu",
                "archive": f"capbolt-{tag}-x86_64-unknown-linux-gnu.tar.gz",
                "download_url": f"{download_base}/capbolt-{tag}-x86_64-unknown-linux-gnu.tar.gz",
            },
            {
                "target": "x86_64-unknown-linux-musl",
                "os": "linux",
                "arch": "x86_64",
                "libc": "musl",
                "archive": f"capbolt-{tag}-x86_64-unknown-linux-musl.tar.gz",
                "download_url": f"{download_base}/capbolt-{tag}-x86_64-unknown-linux-musl.tar.gz",
            },
            {
                "target": "aarch64-unknown-linux-gnu",
                "os": "linux",
                "arch": "aarch64",
                "libc": "gnu",
                "archive": f"capbolt-{tag}-aarch64-unknown-linux-gnu.tar.gz",
                "download_url": f"{download_base}/capbolt-{tag}-aarch64-unknown-linux-gnu.tar.gz",
            },
            {
                "target": "aarch64-apple-darwin",
                "os": "macos",
                "arch": "aarch64",
                "libc": "system",
                "archive": f"capbolt-{tag}-aarch64-apple-darwin.tar.gz",
                "download_url": f"{download_base}/capbolt-{tag}-aarch64-apple-darwin.tar.gz",
            },
            {
                "target": "x86_64-pc-windows-msvc",
                "os": "windows",
                "arch": "x86_64",
                "libc": "msvc",
                "archive": f"capbolt-{tag}-x86_64-pc-windows-msvc.zip",
                "download_url": f"{download_base}/capbolt-{tag}-x86_64-pc-windows-msvc.zip",
            },
        ],
        "known_limits": [
            "stdio transport only (no HTTP/SSE server). Pair with an OS/container sandbox such as bwrap, sandbox-exec, or containers for upstream process isolation.",
            "Two-process HITL approval files and default Ed25519 keys live under CAPBOLT_APPROVAL_DIR (default ~/.capbolt); keep that directory outside agent-writable paths so an agent with shell access cannot approve itself or forge audit signatures.",
            "SQL AST validation is defense-in-depth with an allowlist of pure functions, no FROM table functions, no EXPLAIN ANALYZE, and no nested FOR UPDATE/SELECT INTO; always connect upstream with a read-only database user.",
            "command_guard accepts exact allowed_argv arrays only; free-form command strings are rejected.",
            "SSRF URL checks do not prevent DNS rebinding or TLS/network MITM after validation.",
            "Do not rely on any single proxy as your sole security boundary; CapBolt does not detect natural-language prompt injection or guarantee DLP completeness outside configured redaction rules.",
        ],
        "protects": [
            "Prevents a tool modified after lockfile pinning (including hidden bidi/tag chars, optional MCP 2025 fields, or page-2 paginated tools/list mutations) from being shown or run once verified via a filtered tools/list response.",
            "Bounds incoming frames before parsing (256 KiB cap), rejects duplicate JSON keys (including \\uXXXX escapes), raw or escaped NUL bytes, nesting depth > 32, and duplicate in-flight JSON-RPC request IDs.",
            "Isolates upstream child processes with cmd.env_clear() (forwarding only safe OS runtime defaults plus explicit policy.env_allowlist entries) and pipes upstream stderr through a bounded sanitizer prefixed with [upstream stderr].",
            "Performs full MCP initialize -> notifications/initialized -> paginated nextCursor discovery (max 64 pages with cycle guard and timeout) during capbolt lock.",
            "Enforces default-deny YAML RBAC/ABAC roles supplied out-of-band (--role / CAPBOLT_ROLE), rejects unknown policy keys, and prunes denied tools from tools/list.",
            "Supports two-process HITL approvals (capbolt proxy + capbolt approve/deny/watch) with Unix 0600 atomic file creation, fail-closed non-TTY confirmation requiring --yes, ANSI/bidi-sanitized raw review on stderr, SHA-256 binding, single-use consumption, and approval-token stripping before forwarding.",
            "Blocks path traversal, symlinks escaping the jail root, NTFS ADS syntax, and sensitive path segments (.env, .ssh, .aws, .kube).",
            "Strips ANSI escapes and Unicode bidi/tag concealment chars before scrubbing known secret patterns (AWS, GitHub, Stripe, OpenAI/Anthropic, Slack, JWT, PEM keys, Bearer tokens, DB URIs) case-insensitively from outputs, upstream stderr, and audit logs.",
            "Produces SHA-256 hash-chained and Ed25519-signed audit.jsonl (capbolt keygen, capbolt audit verify --pubkey) with SARIF 2.1.0 export (capbolt audit sarif) and offline posture scanning (capbolt doctor --json|--sarif|--strict).",
        ],
        "does_not_protect": [
            "Does not isolate an agent that can write directly to CAPBOLT_APPROVAL_DIR, Ed25519 signing keys, policy.yaml, capbolt.lock, or the capbolt binary.",
            "Does not provide OS-level sandboxing (e.g., bwrap, sandbox-exec, seccomp, or containers) or replace a read-only database role for upstream MCP servers.",
            "Does not proxy remote HTTP/SSE MCP transports.",
            "Does not prevent DNS rebinding or TLS/network attacks after an allowed HTTPS domain passes Layer 3 URL parsing.",
            "Does not detect natural-language prompt injection or guarantee DLP completeness outside configured regex rules.",
        ],
        "layers": [
            {"id": "L1", "name": "Admission", "module": "crates/capbolt-core/src/admission.rs", "summary": "Bounded 256 KiB reader, JSON depth ≤ 32, raw and \\u0000 NUL rejection, O(N) raw-byte duplicate-key scanner."},
            {"id": "L2", "name": "Access & Schema Pinning", "module": "crates/capbolt-core/src/policy.rs, crates/capbolt-core/src/lockfile.rs", "summary": "Default-deny YAML RBAC/ABAC (deny_unknown_fields), env_allowlist isolation, initialize + paginated SHA-256 lockfile (+ MCP 2025 fields), list_changed invalidation, kill switch."},
            {"id": "L3", "name": "Input Hardening", "module": "crates/capbolt-core/src/hardening.rs", "summary": "Anchored path jail, read-only SQL AST (pure function allowlist, no FROM table functions, no EXPLAIN ANALYZE or nested locks/INTO), SSRF allowlist, exact allowed_argv command guard."},
            {"id": "L4", "name": "Cryptographic HITL", "module": "crates/capbolt-core/src/hitl.rs", "summary": "ANSI/bidi-sanitized raw tool and canonical JSON review, Unix 0600 atomic two-process files, approve/deny/watch UX, non-TTY --yes gate, SHA-256 binding, single-use consumption."},
            {"id": "L5", "name": "Display Sanitization & Secret Redaction", "module": "crates/capbolt-core/src/redactor.rs", "summary": "ANSI CSI/OSC, Unicode bidi/tag, and spoofed-banner stripper run before case-insensitive SIMD aho-corasick + ASCII DFA secret redaction on responses and upstream stderr."},
            {"id": "L6", "name": "Signed Audit Chain & SARIF", "module": "crates/capbolt-core/src/audit.rs, crates/capbolt-core/src/signing.rs", "summary": "Non-blocking bounded mpsc writer producing SHA-256 hash-chained, Ed25519-signed audit.jsonl with audit verify --pubkey and SARIF 2.1.0 export."},
            {"id": "L7", "name": "Concurrent stdio Proxy", "module": "crates/capbolt-core/src/proxy.rs", "summary": "Bidirectional id-matched JSON-RPC proxy with env_clear(), isolated stderr reader, cursor-paginated tools/list filtering, duplicate in-flight ID rejection, and approval-token stripping."},
        ],
        "cli_commands": [
            "capbolt proxy --policy <POLICY> [--role <ROLE>] [--lock <LOCK>] [--audit <AUDIT>] [--base-dir <DIR>] -- <UPSTREAM>...",
            "capbolt demo",
            "capbolt doctor [--dir <DIR>] [--audit <AUDIT>] [--json] [--sarif] [--strict]",
            "capbolt init (--client <claude-desktop|claude-code|cursor|vscode> | --auto) --policy <POLICY> [--role <ROLE>] [--lock <LOCK>] [--audit <AUDIT>] [--config <PATH>]",
            "capbolt unwrap --client <claude-desktop|claude-code|cursor|vscode> [--config <PATH>]",
            "capbolt lock [--out <PATH>] -- <UPSTREAM>...",
            "capbolt approve <CHALLENGE_ID> [--yes]",
            "capbolt deny <CHALLENGE_ID>",
            "capbolt watch [--once]",
            "capbolt keygen [--out-dir <DIR>]",
            "capbolt kill --on | --off",
            "capbolt audit verify <PATH> [--pubkey <PATH_OR_HEX>]",
            "capbolt audit sarif <PATH> [--out <OUT>]",
            "capbolt bench [--iterations <N>]",
        ],
    }

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(facts, f, indent=2)
        f.write("\n")

    replays_out = args.replays_out or os.path.join(os.path.dirname(args.out), "replays.json")
    replays = build_replays(meta, tag)
    os.makedirs(os.path.dirname(replays_out), exist_ok=True)
    with open(replays_out, "w", encoding="utf-8") as f:
        json.dump(replays, f, indent=2)
        f.write("\n")

    print(
        f"Wrote {args.out} and {replays_out} (version={facts['version']}, status={facts['status']}, tests={facts['test_count']}, vectors={facts['conformance_vector_count']}, scenarios={len(replays['scenarios'])})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
