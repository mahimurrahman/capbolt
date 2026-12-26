//! Shared cross-language conformance runner verifying every vector in `tests/conformance/vectors.json`
//! against `capbolt_core`'s pure deterministic evaluators.

use capbolt::pure_eval::{
    check_raw_frame, evaluate_pure_gate, filter_tools_list_pure, redact_and_sanitize_json,
};
use serde_json::Value;

#[test]
fn conformance_vectors_match_capbolt_core() {
    let raw = include_str!("conformance/vectors.json");
    let suite: Value = serde_json::from_str(raw).expect("vectors.json must be valid JSON");

    let policy_yaml = suite["policy_yaml"]
        .as_str()
        .expect("suite missing policy_yaml");

    // 1. Admission vectors
    let admission_cases = suite["admission"]
        .as_array()
        .expect("suite missing admission array");
    for case in admission_cases {
        let name = case["name"].as_str().unwrap();
        let input = if let Some(repeat_char) =
            case.get("repeat_json_payload_len").and_then(Value::as_u64)
        {
            format!("{{\"s\":\"{}\"}}", "A".repeat(repeat_char as usize))
        } else if let Some(depth) = case.get("nest_depth").and_then(Value::as_u64) {
            format!(
                "{}{}",
                "[".repeat(depth as usize),
                "]".repeat(depth as usize)
            )
        } else {
            case["raw"].as_str().unwrap().to_string()
        };
        let expect_ok = case["expect_ok"].as_bool().unwrap();
        let res = check_raw_frame(&input);
        assert_eq!(
            res.is_ok(),
            expect_ok,
            "admission vector '{name}' mismatch: got {res:?}"
        );
    }

    // 2. Evaluate vectors
    let eval_cases = suite["evaluate"]
        .as_array()
        .expect("suite missing evaluate array");
    for case in eval_cases {
        let name = case["name"].as_str().unwrap();
        let role = case["role"].as_str().unwrap();
        let tool = case["tool"].as_str().unwrap();
        let args_json = case["args_json"].as_str().unwrap();
        let lock_json = case
            .get("lock_json")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        let expect_verdict = case["expect_verdict"].as_str().unwrap();
        let expect_rule_id = case.get("expect_rule_id").and_then(Value::as_str);
        let expect_layer = case.get("expect_layer").and_then(Value::as_str);

        let res = evaluate_pure_gate(policy_yaml, lock_json, role, tool, args_json);
        assert_eq!(
            res.verdict, expect_verdict,
            "evaluate vector '{name}' verdict mismatch: got {res:?}"
        );
        if let Some(rule_id) = expect_rule_id {
            assert_eq!(
                res.rule_id, rule_id,
                "evaluate vector '{name}' rule_id mismatch: got {res:?}"
            );
        }
        if let Some(layer) = expect_layer {
            assert_eq!(
                res.layer, layer,
                "evaluate vector '{name}' layer mismatch: got {res:?}"
            );
        }
    }

    // 3. Redact & display sanitization vectors
    let redact_cases = suite["redact"]
        .as_array()
        .expect("suite missing redact array");
    for case in redact_cases {
        let name = case["name"].as_str().unwrap();
        let raw_json = case["raw_json"].as_str().unwrap();
        let expect_rules: Vec<&str> = case["expect_rules"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        let must_not_contain: Vec<&str> = case["must_not_contain"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        let must_contain: Vec<&str> = case
            .get("must_contain")
            .and_then(Value::as_array)
            .map(|a| a.iter().map(|v| v.as_str().unwrap()).collect())
            .unwrap_or_default();
        let min_sanitized = case
            .get("min_display_sanitized")
            .and_then(Value::as_u64)
            .unwrap_or(0) as usize;

        let res = redact_and_sanitize_json(raw_json)
            .unwrap_or_else(|e| panic!("redact vector '{name}' failed: {e}"));
        for rule in expect_rules {
            assert!(
                res.redacted_rules.iter().any(|r| r == rule),
                "redact vector '{name}' missing expected rule '{rule}', got {:?}",
                res.redacted_rules
            );
        }
        for forbidden in must_not_contain {
            assert!(
                !res.output.contains(forbidden),
                "redact vector '{name}' leaked forbidden substring '{forbidden}' in {}",
                res.output
            );
        }
        for required in must_contain {
            assert!(
                res.output.contains(required),
                "redact vector '{name}' missing expected substring '{required}' in {}",
                res.output
            );
        }
        assert!(
            res.display_sanitized >= min_sanitized,
            "redact vector '{name}' expected display_sanitized >= {min_sanitized}, got {}",
            res.display_sanitized
        );
    }

    // 4. tools/list pruning + rug-pull quarantine vectors
    let list_cases = suite["tools_list"]
        .as_array()
        .expect("suite missing tools_list array");
    for case in list_cases {
        let name = case["name"].as_str().unwrap();
        let role = case["role"].as_str().unwrap();
        let lock_json = case
            .get("lock_json")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        let response_json = serde_json::to_string(&case["response"]).unwrap();
        let expect_pruned = case["expect_pruned"].as_u64().unwrap() as usize;
        let expect_quarantined: Vec<&str> = case["expect_quarantined"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        let expect_remaining: Vec<&str> = case["expect_remaining"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();

        let res = filter_tools_list_pure(policy_yaml, lock_json, role, &response_json)
            .unwrap_or_else(|e| panic!("tools_list vector '{name}' failed: {e}"));
        assert_eq!(
            res.pruned, expect_pruned,
            "tools_list vector '{name}' pruned mismatch"
        );
        let q_refs: Vec<&str> = res.quarantined.iter().map(String::as_str).collect();
        assert_eq!(
            q_refs, expect_quarantined,
            "tools_list vector '{name}' quarantined mismatch"
        );
        let remaining: Vec<&str> = res.response["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            remaining, expect_remaining,
            "tools_list vector '{name}' remaining tools mismatch"
        );
    }

    let total = admission_cases.len() + eval_cases.len() + redact_cases.len() + list_cases.len();
    assert!(
        total >= 35,
        "expected at least 35 conformance vectors, got {total}"
    );
}
