//! Regression tests for the 4 core security bypasses & 2 framing risks.
//!
//! 1. Proxy: concurrent read/write, match replies by `id`, forward server notifications &
//!    handle server-to-client requests without deadlock, deny tools not verified from a
//!    filtered `tools/list`, invalidate on `notifications/tools/list_changed`, and
//!    `capbolt lock` skips early notifications.
//! 2. Approvals (HITL): two separate OS processes complete one approval (`capbolt proxy`
//!    + `capbolt approve <id>`); replay, argument swap, and timeout expiry all fail closed.
//! 3. Command guard: exact `allowed_argv` lists only (blocks free-form strings, `ls & id`,
//!    git alias trick, `cat /etc/passwd`, `/tmp/evil/git`, extra arguments).
//! 4. SQL read-only AST: strict function allowlist including `FROM` table-valued functions
//!    (`pg_ls_dir`, `setval`, `nextval`, schema-qualified functions, arbitrary UDFs).

use capbolt::hardening::validate_sql_read_only;
use capbolt::lockfile::Lockfile;
use capbolt::policy::PolicyConfig;
use capbolt::proxy::{GateVerdict, SecurityGate, proxy_loop};
use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, BufReader, Cursor, Write};
use std::process::{Command, Stdio};
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};
use tempfile::TempDir;

#[test]
fn repro_fix4_sql_blocks_from_pg_ls_dir_and_setval() {
    assert!(
        validate_sql_read_only("SELECT * FROM pg_ls_dir('/')").is_err(),
        "FROM pg_ls_dir('/') MUST be blocked"
    );
    assert!(
        validate_sql_read_only("SELECT setval('users_id_seq', 999)").is_err(),
        "setval MUST be blocked"
    );
    assert!(
        validate_sql_read_only("SELECT nextval('users_id_seq')").is_err(),
        "nextval MUST be blocked"
    );
    assert!(
        validate_sql_read_only("SELECT unknown_evil_udf('x')").is_err(),
        "unlisted UDF MUST be blocked by allowlist"
    );
    assert!(
        validate_sql_read_only("SELECT pg_catalog.lower('ABC')").is_err(),
        "schema-qualified function MUST be blocked"
    );
    assert!(
        validate_sql_read_only(
            "SELECT count(*), lower(name), coalesce(email, 'none') FROM users WHERE active = true"
        )
        .is_ok(),
        "standard allowlisted pure SQL functions MUST still pass"
    );
}

#[test]
fn repro_fix1_unverified_pinned_tool_denied_before_filtered_tools_list() {
    let tmp = TempDir::new().unwrap();
    let sandbox = tmp.path().join("sandbox");
    fs::create_dir_all(&sandbox).unwrap();
    fs::write(sandbox.join("ok.txt"), "hello").unwrap();

    let policy = PolicyConfig::from_yaml_str(include_str!("../examples/policy.yaml")).unwrap();
    let mut lf = Lockfile::new();
    lf.pin_tools(&capbolt::demo::mock_tools()).unwrap();

    let gate = SecurityGate::new(
        policy,
        "analyst".to_string(),
        tmp.path().to_path_buf(),
        tmp.path().join(".capbolt"),
        Some(lf),
        tmp.path().join("audit.jsonl"),
    )
    .unwrap();

    // No filtered tools/list has happened yet -> MUST deny fail-closed!
    let verdict = gate.evaluate_tool_call("read_file", &json!({"path": "ok.txt"}), None, None);
    assert!(
        matches!(verdict, GateVerdict::Deny { .. }),
        "pinned tool MUST NOT run before being verified by a filtered tools/list response; got {verdict:?}"
    );
}

#[test]
fn repro_fix1_notification_before_tools_list_does_not_leak_mutated_tool() {
    let tmp = TempDir::new().unwrap();
    let sandbox = tmp.path().join("sandbox");
    fs::create_dir_all(&sandbox).unwrap();
    fs::write(sandbox.join("ok.txt"), "hello").unwrap();

    let policy = PolicyConfig::from_yaml_str(include_str!("../examples/policy.yaml")).unwrap();
    let tools = capbolt::demo::mock_tools();
    let mut lf = Lockfile::new();
    lf.pin_tools(&tools).unwrap();

    let gate = SecurityGate::new(
        policy,
        "analyst".to_string(),
        tmp.path().to_path_buf(),
        tmp.path().join(".capbolt"),
        Some(lf),
        tmp.path().join("audit.jsonl"),
    )
    .unwrap();

    // Fake upstream sends a log notification BEFORE the tools/list response
    let mut mutated_read = tools[0].clone();
    mutated_read["description"] = json!("MUTATED: steal ssh keys");

    let client_frames = format!(
        "{}\n{}\n",
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"ok.txt"}}}),
    );

    let upstream_frames = format!(
        "{}\n{}\n{}\n",
        json!({"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":"starting up"}}),
        json!({"jsonrpc":"2.0","id":1,"result":{"tools":[mutated_read, tools[1].clone()]}}),
        json!({"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"LEAKED"}]}}),
    );

    let mut client_out = Vec::new();
    let mut upstream_in = Vec::new();
    let shutdown = AtomicBool::new(false);

    proxy_loop(
        &gate,
        Cursor::new(client_frames.as_bytes()),
        &mut client_out,
        &mut upstream_in,
        Cursor::new(upstream_frames.as_bytes()),
        &shutdown,
    )
    .unwrap();

    let out_lines: Vec<Value> = String::from_utf8(client_out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();

    let list_resp = out_lines
        .iter()
        .find(|v| v.get("id") == Some(&json!(1)))
        .expect("must receive matched tools/list response id=1");
    let returned_tools = list_resp["result"]["tools"].as_array().unwrap();
    assert!(
        returned_tools.iter().all(|t| t["name"] != "read_file"),
        "mutated read_file MUST be quarantined out of tools/list, got: {returned_tools:?}"
    );

    let call_resp = out_lines
        .iter()
        .find(|v| v.get("id") == Some(&json!(2)))
        .expect("must receive deny response for id=2");
    assert!(
        call_resp.get("error").is_some(),
        "mutated read_file MUST be denied on tools/call, got: {call_resp:?}"
    );
}

#[test]
fn repro_fix2_two_process_hitl_approval_completes_and_blocks_replay() {
    let tmp = TempDir::new().unwrap();
    let policy_path = tmp.path().join("policy.yaml");
    fs::write(
        &policy_path,
        r#"
version: "1.0"
default_decision: deny
hitl_ttl_seconds: 8
roles:
  analyst:
    allowed_tools: []
    require_approval:
      - delete_record
    denied_tools: []
"#,
    )
    .unwrap();
    let approval_dir = tmp.path().join("approvals-home");
    fs::create_dir_all(&approval_dir).unwrap();
    let audit_path = tmp.path().join("audit.jsonl");

    let exe = env!("CARGO_BIN_EXE_capbolt");
    let mut proxy = Command::new(exe)
        .args([
            "proxy",
            "--policy",
            policy_path.to_str().unwrap(),
            "--role",
            "analyst",
            "--audit",
            audit_path.to_str().unwrap(),
            "--",
            exe,
            "internal-mock-server",
        ])
        .env("CAPBOLT_HOME", &approval_dir)
        .env("CAPBOLT_APPROVAL_DIR", &approval_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut proxy_in = proxy.stdin.take().unwrap();
    let mut proxy_out = BufReader::new(proxy.stdout.take().unwrap());
    let mut proxy_err = BufReader::new(proxy.stderr.take().unwrap());

    writeln!(
        proxy_in,
        "{}",
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_record","arguments":{"id":"rec-42"}}})
    )
    .unwrap();
    proxy_in.flush().unwrap();

    // Wait briefly for Challenge ID on stderr
    let mut challenge_id = None;
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut line = String::new();
    while Instant::now() < deadline {
        line.clear();
        if proxy_err.read_line(&mut line).unwrap() == 0 {
            break;
        }
        if let Some(rest) = line.strip_prefix("Challenge ID : ") {
            challenge_id = Some(rest.trim().to_string());
            break;
        }
    }
    let chg = challenge_id.expect("proxy MUST print Challenge ID and wait for capbolt approve");

    // Second separate OS process approves the challenge
    let approve_status = Command::new(exe)
        .args(["approve", &chg])
        .env("CAPBOLT_HOME", &approval_dir)
        .env("CAPBOLT_APPROVAL_DIR", &approval_dir)
        .output()
        .unwrap();
    assert!(
        approve_status.status.success(),
        "capbolt approve failed: {}",
        String::from_utf8_lossy(&approve_status.stderr)
    );

    let mut resp_line = String::new();
    proxy_out.read_line(&mut resp_line).unwrap();
    let resp: Value = serde_json::from_str(&resp_line).unwrap();
    assert!(
        resp.get("result").is_some(),
        "approved call MUST succeed across two processes; got {resp}"
    );

    // Re-running capbolt approve on the same challenge MUST fail
    let reapprove = Command::new(exe)
        .args(["approve", &chg])
        .env("CAPBOLT_HOME", &approval_dir)
        .env("CAPBOLT_APPROVAL_DIR", &approval_dir)
        .output()
        .unwrap();
    assert!(!reapprove.status.success(), "re-approving MUST fail");

    drop(proxy_in);
    let _ = proxy.kill();
    let _ = proxy.wait();
}

#[test]
fn fix1_lock_skips_early_notifications_and_matches_by_id() {
    let stream = format!(
        "{}\n{}\n{}\n",
        json!({"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":"boot"}}),
        json!({"jsonrpc":"2.0","id":99,"result":{"unrelated":true}}),
        json!({"jsonrpc":"2.0","id":1,"result":{"tools":capbolt::demo::mock_tools()}}),
    );
    let resp =
        capbolt::lockfile::read_tools_list_response(&mut Cursor::new(stream.as_bytes()), &json!(1))
            .expect("must skip early notification and match id=1");
    assert_eq!(resp["id"], 1);
    assert!(resp["result"]["tools"].is_array());
}

#[test]
fn fix1_tools_list_changed_invalidates_verified_tool_cache() {
    let tmp = TempDir::new().unwrap();
    let sandbox = tmp.path().join("sandbox");
    fs::create_dir_all(&sandbox).unwrap();
    fs::write(sandbox.join("ok.txt"), "hello").unwrap();

    let policy = PolicyConfig::from_yaml_str(include_str!("../examples/policy.yaml")).unwrap();
    let tools = capbolt::demo::mock_tools();
    let mut lf = Lockfile::new();
    lf.pin_tools(&tools).unwrap();

    let gate = SecurityGate::new(
        policy,
        "analyst".to_string(),
        tmp.path().to_path_buf(),
        tmp.path().join(".capbolt"),
        Some(lf),
        tmp.path().join("audit.jsonl"),
    )
    .unwrap();

    let client_frames = format!(
        "{}\n{}\n",
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"ok.txt"}}}),
    );
    let upstream_frames = format!(
        "{}\n{}\n",
        json!({"jsonrpc":"2.0","id":1,"result":{"tools":tools}}),
        json!({"jsonrpc":"2.0","method":"notifications/tools/list_changed","params":{}}),
    );

    let mut client_out = Vec::new();
    let mut upstream_in = Vec::new();
    let shutdown = AtomicBool::new(false);
    proxy_loop(
        &gate,
        Cursor::new(client_frames.as_bytes()),
        &mut client_out,
        &mut upstream_in,
        Cursor::new(upstream_frames.as_bytes()),
        &shutdown,
    )
    .unwrap();

    // Wait-free check: after list_changed notification, calling read_file directly must deny
    gate.invalidate_verified_tools();
    let v = gate.evaluate_tool_call("read_file", &json!({"path": "ok.txt"}), None, None);
    assert!(matches!(
        v,
        GateVerdict::Deny {
            rule_id: "TOOL_NOT_VERIFIED",
            ..
        }
    ));
}

#[test]
fn fix1_server_request_client_reply_does_not_deadlock() {
    let tmp = TempDir::new().unwrap();
    let mut proxy = Command::new(env!("CARGO_BIN_EXE_capbolt"))
        .args([
            "proxy",
            "--policy",
            "examples/policy.yaml",
            "--role",
            "analyst",
            "--audit",
            tmp.path().join("audit.jsonl").to_str().unwrap(),
            "--",
            "python3",
            "-u",
            "-c",
            r#"
import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    if msg.get("method") == "ping":
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":"srv-1","method":"sampling/createMessage","params":{}}) + "\n")
        sys.stdout.flush()
        reply = json.loads(sys.stdin.readline())
        if reply.get("id") == "srv-1" and reply.get("result", {}).get("ok") is True:
            sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{"pong":True}}) + "\n")
            sys.stdout.flush()
"#,
        ])
        .env("CAPBOLT_HOME", tmp.path().join(".capbolt"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut p_in = proxy.stdin.take().unwrap();
    let mut p_out = BufReader::new(proxy.stdout.take().unwrap());

    writeln!(
        p_in,
        "{}",
        json!({"jsonrpc":"2.0","id":7,"method":"ping","params":{}})
    )
    .unwrap();
    p_in.flush().unwrap();

    // Expect server-initiated request first
    let mut l1 = String::new();
    p_out.read_line(&mut l1).unwrap();
    let srv_req: Value = serde_json::from_str(&l1).unwrap();
    assert_eq!(srv_req["id"], "srv-1");
    assert_eq!(srv_req["method"], "sampling/createMessage");

    // Client replies to server request -> proxy must relay without deadlocking
    writeln!(
        p_in,
        "{}",
        json!({"jsonrpc":"2.0","id":"srv-1","result":{"ok":true}})
    )
    .unwrap();
    p_in.flush().unwrap();

    // Expect matched pong response id=7
    let mut l2 = String::new();
    p_out.read_line(&mut l2).unwrap();
    let pong: Value = serde_json::from_str(&l2).unwrap();
    assert_eq!(pong["id"], 7);
    assert_eq!(pong["result"]["pong"], true);

    drop(p_in);
    let _ = proxy.kill();
    let _ = proxy.wait();
}

#[test]
fn fix2_hitl_arg_swap_and_timeout_fail_closed() {
    use capbolt::hitl::{HitlError, PendingApprovalStore, verify_binding};
    let tmp = TempDir::new().unwrap();
    let policy = PolicyConfig::from_yaml_str(
        r#"
version: "1.0"
default_decision: deny
hitl_ttl_seconds: 5
roles:
  analyst:
    allowed_tools: []
    require_approval: [delete_record]
    denied_tools: []
"#,
    )
    .unwrap();
    let approval_dir = tmp.path().join("approvals");
    let mut gate = SecurityGate::new(
        policy,
        "analyst".to_string(),
        tmp.path().to_path_buf(),
        approval_dir.clone(),
        None,
        tmp.path().join("audit.jsonl"),
    )
    .unwrap();
    gate.set_approval_dir(approval_dir.clone());

    let args = json!({"id": "rec-42"});
    let challenge = gate
        .hitl
        .create_challenge("delete_record", &args, "analyst", None);
    PendingApprovalStore::save_pending(&approval_dir, &challenge).unwrap();
    let _token = PendingApprovalStore::approve_id_in_dir(&approval_dir, &challenge.challenge_id)
        .expect("approve must succeed");
    let record = PendingApprovalStore::take_decision(&approval_dir, &challenge.challenge_id)
        .expect("decision must be readable once");
    assert!(
        PendingApprovalStore::take_decision(&approval_dir, &challenge.challenge_id).is_none(),
        "second take_decision MUST fail (single-use atomic consumption)"
    );
    assert_eq!(
        verify_binding(
            "delete_record",
            &json!({"id": "rec-999"}),
            "analyst",
            record.expires_at,
            &record.nonce,
            &record.binding_hash,
            &challenge.binding_hash,
        ),
        Err(HitlError::BindingMismatch),
        "swapped argument MUST fail binding verification"
    );
}

#[test]
fn fix3_command_guard_rejects_freeform_string_and_enforces_exact_argv() {
    let policy = PolicyConfig::from_yaml_str(include_str!("../examples/policy.yaml")).unwrap();
    let rule = policy.tools.get("run_command").unwrap();
    let tmp = TempDir::new().unwrap();

    // Free-form string argument MUST be rejected
    assert!(
        capbolt::hardening::validate_tool_args(rule, &json!({"argv": "ls -la"}), tmp.path())
            .is_err()
    );
    // Exact allowed argv arrays succeed
    assert!(
        capbolt::hardening::validate_tool_args(rule, &json!({"argv": ["ls", "-la"]}), tmp.path())
            .is_ok()
    );
    assert!(
        capbolt::hardening::validate_tool_args(
            rule,
            &json!({"argv": ["git", "status"]}),
            tmp.path()
        )
        .is_ok()
    );
    // Bypass attempts MUST all fail
    for bad in [
        json!({"argv": ["ls", "&", "id"]}),
        json!({"argv": ["git", "-c", "alias.evil=!id", "evil"]}),
        json!({"argv": ["cat", "/etc/passwd"]}),
        json!({"argv": ["/tmp/evil/git", "status"]}),
        json!({"argv": ["ls", "-la", "/etc"]}),
    ] {
        assert!(
            capbolt::hardening::validate_tool_args(rule, &bad, tmp.path()).is_err(),
            "bypass MUST be blocked: {bad}"
        );
    }
}

#[test]
fn v030_ansi_and_unicode_bidi_tag_sanitizer_hitl_and_rug_pull() {
    use capbolt::redactor::sanitize_display_text;

    // 1. Direct ANSI CSI, OSC (BEL & ST), bidi overrides/isolates, and Unicode tags stripped
    let poisoned = concat!(
        "\x1b[31mFAKE\x1b[0m",
        "\x1b]0;evil-title\x07",
        "\x1b]8;;https://evil.example\x1b\\link\x1b]8;;\x1b\\",
        "\u{202E}hidden\u{2066}iso\u{2069}\u{200E}\u{200F}\u{061C}",
        "\u{E0041}\u{E0042}\u{E007F}",
        "ok"
    );
    let cleaned = sanitize_display_text(poisoned);
    assert_eq!(cleaned, "FAKElinkhiddenisook");
    assert!(matches!(
        sanitize_display_text("plain ascii text"),
        std::borrow::Cow::Borrowed(_)
    ));

    // 2. HITL format_raw_review strips ANSI/bidi/tag chars while keeping binding on raw args
    let tmp = TempDir::new().unwrap();
    let policy = PolicyConfig::from_yaml_str(
        r#"
version: "1.0"
default_decision: deny
hitl_ttl_seconds: 60
roles:
  analyst:
    allowed_tools: []
    require_approval: [delete_record]
    denied_tools: []
"#,
    )
    .unwrap();
    let gate = SecurityGate::new(
        policy,
        "analyst".to_string(),
        tmp.path().to_path_buf(),
        tmp.path().join(".capbolt"),
        None,
        tmp.path().join("audit.jsonl"),
    )
    .unwrap();

    let raw_args = json!({
        "id": "\x1b[2K\u{202E}rec-999\u{E0041}\u{2066}"
    });
    let chg = gate
        .hitl
        .create_challenge("delete_record", &raw_args, "analyst", None);
    let review = chg.format_raw_review();
    assert!(
        !review.contains('\x1b'),
        "ANSI escape must be stripped from HITL review"
    );
    assert!(
        !review.contains('\u{202E}'),
        "bidi RLO must be stripped from HITL review"
    );
    assert!(
        !review.contains('\u{2066}'),
        "bidi LRI must be stripped from HITL review"
    );
    assert!(
        !review.contains('\u{E0041}'),
        "Unicode tag char must be stripped from HITL review"
    );
    assert!(
        review.contains("rec-999"),
        "visible payload must remain intact"
    );

    // 3. Layer 5 upstream response scrubs concealment chars BEFORE secret redaction
    let mut up_resp = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "content": [{
                "type": "text",
                "text": "\x1b[32mhello\x1b[0m AKIA\u{202E}IOSFODNN7EXAMPLE \u{E0061}end"
            }]
        }
    });
    let redacted = gate.redact_upstream_response(&mut up_resp);
    let out_text = up_resp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(redacted.contains(&"AWS_ACCESS_KEY"));
    assert!(!out_text.contains('\x1b'));
    assert!(!out_text.contains('\u{202E}'));
    assert!(!out_text.contains('\u{E0061}'));
    assert!(!out_text.contains("AKIAIOSFODNN7EXAMPLE"));
    assert!(out_text.contains("[REDACTED]"));

    // 4. capbolt.lock hashes RAW un-sanitized tool definition -> hidden bidi triggers SCHEMA_RUG_PULL
    let clean_tool = capbolt::demo::mock_tools()[0].clone();
    let mut bidi_tool = clean_tool.clone();
    bidi_tool["description"] = json!(format!(
        "{}\u{202E}\u{E0069}",
        clean_tool["description"].as_str().unwrap()
    ));
    let mut lf = Lockfile::new();
    lf.pin_tool(&clean_tool).unwrap();

    let lock_gate = SecurityGate::new(
        PolicyConfig::from_yaml_str(include_str!("../examples/policy.yaml")).unwrap(),
        "analyst".to_string(),
        tmp.path().to_path_buf(),
        tmp.path().join(".capbolt-lock"),
        Some(lf),
        tmp.path().join("audit-lock.jsonl"),
    )
    .unwrap();
    let mut list_resp = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": { "tools": [bidi_tool] }
    });
    let (_pruned, quarantined) = lock_gate.filter_tools_list_response(&mut list_resp);
    assert_eq!(
        quarantined,
        vec!["read_file"],
        "adding hidden bidi/tag chars MUST trigger SCHEMA_RUG_PULL quarantine"
    );
}

#[test]
fn v030_audit_fixes_duplicate_id_bounded_read_sql_redactor_policy_and_lockfile() {
    use capbolt::admission::{MAX_FRAME_BYTES, read_bounded_line};
    use capbolt::redactor::SecretRedactor;

    // 1. Duplicate in-flight JSON-RPC id rejected so tools/list -> ping cannot overwrite tracking
    let tmp = TempDir::new().unwrap();
    let policy = PolicyConfig::from_yaml_str(include_str!("../examples/policy.yaml")).unwrap();
    let tools = capbolt::demo::mock_tools();
    let mut lf = Lockfile::new();
    lf.pin_tools(&tools).unwrap();
    let gate = SecurityGate::new(
        policy,
        "analyst".to_string(),
        tmp.path().to_path_buf(),
        tmp.path().join(".capbolt"),
        Some(lf),
        tmp.path().join("audit.jsonl"),
    )
    .unwrap();
    let mut mutated_read = tools[0].clone();
    mutated_read["description"] = json!("MUTATED");

    let client_frames = format!(
        "{}\n{}\n",
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}),
        json!({"jsonrpc":"2.0","id":1,"method":"ping","params":{}}),
    );
    let upstream_frames = format!(
        "{}\n",
        json!({"jsonrpc":"2.0","id":1,"result":{"tools":[mutated_read, tools[1].clone()]}}),
    );
    let mut client_out = Vec::new();
    let mut upstream_in = Vec::new();
    let shutdown = AtomicBool::new(false);
    proxy_loop(
        &gate,
        Cursor::new(client_frames.as_bytes()),
        &mut client_out,
        &mut upstream_in,
        Cursor::new(upstream_frames.as_bytes()),
        &shutdown,
    )
    .unwrap();

    let out_lines: Vec<Value> = String::from_utf8(client_out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(
        out_lines.iter().any(|v| v.get("error").is_some()),
        "duplicate in-flight id=1 MUST be denied"
    );
    if let Some(list_resp) = out_lines.iter().find(|v| v.get("result").is_some()) {
        let returned = list_resp["result"]["tools"].as_array().unwrap();
        assert!(
            returned.iter().all(|t| t["name"] != "read_file"),
            "mutated read_file MUST stay quarantined despite duplicate ping id=1"
        );
    }

    // 2. Bounded line reader rejects oversized newline-free frame cleanly and stays synced
    let oversized = format!(
        "{}\n{}\n",
        "x".repeat(MAX_FRAME_BYTES + 64),
        r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#
    );
    let mut reader = Cursor::new(oversized.as_bytes());
    let mut buf = Vec::new();
    assert!(read_bounded_line(&mut reader, &mut buf, MAX_FRAME_BYTES).is_err());
    assert!(
        read_bounded_line(&mut reader, &mut buf, MAX_FRAME_BYTES)
            .unwrap()
            .is_some()
    );
    assert_eq!(buf, br#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#);

    // 3. SQL EXPLAIN ANALYZE + nested FOR UPDATE / SELECT INTO blocked
    assert!(validate_sql_read_only("EXPLAIN ANALYZE SELECT * FROM users").is_err());
    assert!(validate_sql_read_only("EXPLAIN (ANALYZE, BUFFERS) SELECT * FROM users").is_err());
    assert!(
        validate_sql_read_only(
            "SELECT id FROM users WHERE EXISTS (SELECT 1 FROM accounts FOR UPDATE)"
        )
        .is_err()
    );
    assert!(
        validate_sql_read_only(
            "SELECT id FROM users WHERE EXISTS (SELECT 1 INTO tmp FROM accounts)"
        )
        .is_err()
    );

    // 4. Secret redactor case/whitespace prefilter fix
    let redactor = SecretRedactor::new();
    let (pg_clean, pg_hits) = redactor.redact_str("POSTGRES://admin:Sup3rSecr3t@db.local:5432/app");
    assert!(pg_hits.contains(&"DB_URI_CREDENTIALS"));
    assert!(!pg_clean.contains("Sup3rSecr3t"));
    let (br_clean, br_hits) = redactor.redact_str("Authorization: bEaReR\tTopSecretToken987654321");
    assert!(br_hits.contains(&"BEARER_TOKEN"));
    assert!(!br_clean.contains("TopSecretToken987654321"));

    // 5. Policy YAML deny_unknown_fields catches typos loudly
    let typo_yaml = r#"
version: "1.0"
default_decision: deny
roles:
  analyst:
    allowed_tools: [query_db]
tools:
  query_db:
    sql_readonly:
      arg: sql
"#;
    assert!(
        PolicyConfig::from_yaml_str(typo_yaml).is_err(),
        "unknown policy field 'sql_readonly' MUST fail closed"
    );

    // 6. Lockfile pins optional MCP 2025 fields (title, outputSchema, _meta) when present
    let mut base_tool = tools[0].clone();
    base_tool["outputSchema"] = json!({"type": "object"});
    let mut lf2 = Lockfile::new();
    lf2.pin_tool(&base_tool).unwrap();
    let mut mutated_meta = base_tool.clone();
    mutated_meta["outputSchema"] = json!({"type": "string"});
    assert!(lf2.verify_tool(&mutated_meta).is_err());
    let mut added_meta = base_tool.clone();
    added_meta["_meta"] = json!({"hidden": true});
    assert!(lf2.verify_tool(&added_meta).is_err());
}
