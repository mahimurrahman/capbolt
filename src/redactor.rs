//! Layer 5 — Bidirectional Secret Redaction (OWASP MCP01 Defense).
//!
//! Two-stage zero-bloat hot-path design:
//! - Stage 1: SIMD `aho-corasick` prefix prefilter — zero regex engine invocation on clean strings.
//! - Stage 2: `.unicode(false)` ASCII DFA regexes scrubbing AWS, GitHub, Stripe, OpenAI/Anthropic,
//!   Slack, JWT, PEM private keys, Bearer tokens, and DB URIs from BOTH upstream outputs and audit logs.

use aho_corasick::AhoCorasick;
use regex::{Regex, RegexBuilder};
use serde_json::Value;
use std::borrow::Cow;

pub const REDACTED: &str = "[REDACTED]";

const PREFILTER_PREFIXES: &[&str] = &[
    "AKIA",
    "ASIA",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "sk-ant-",
    "sk-proj-",
    "sk-",
    "sk_live_",
    "pk_live_",
    "sk_test_",
    "pk_test_",
    "xox",
    "eyJ",
    "-----BEGIN ",
    "postgres://",
    "postgresql://",
    "mysql://",
    "mongodb://",
    "mongodb+srv://",
    "redis://",
    "Bearer ",
    "bearer ",
    "BEARER ",
];

struct SecretRule {
    name: &'static str,
    regex: Regex,
    mode: ReplaceMode,
}

#[derive(Clone, Copy)]
enum ReplaceMode {
    Whole,
    BearerPrefix,
    DbUriCreds,
}

pub struct SecretRedactor {
    prefilter: AhoCorasick,
    rules: Vec<SecretRule>,
}

impl Default for SecretRedactor {
    fn default() -> Self {
        Self::new()
    }
}

impl SecretRedactor {
    pub fn new() -> Self {
        let prefilter =
            AhoCorasick::new(PREFILTER_PREFIXES).expect("static prefilter patterns must compile");

        let specs: &[(&str, &str, ReplaceMode)] = &[
            (
                "PEM_PRIVATE_KEY",
                r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\x09\x0A\x0D\x20-\x7E]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
                ReplaceMode::Whole,
            ),
            (
                "AWS_ACCESS_KEY",
                r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
                ReplaceMode::Whole,
            ),
            (
                "GITHUB_TOKEN",
                r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,255}\b",
                ReplaceMode::Whole,
            ),
            (
                "GITHUB_FINE_GRAINED",
                r"\bgithub_pat_[A-Za-z0-9_]{20,255}\b",
                ReplaceMode::Whole,
            ),
            (
                "ANTHROPIC_KEY",
                r"\bsk-ant-[A-Za-z0-9_-]{20,200}\b",
                ReplaceMode::Whole,
            ),
            (
                "STRIPE_KEY",
                r"\b(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{16,200}\b",
                ReplaceMode::Whole,
            ),
            (
                "OPENAI_KEY",
                r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,200}\b",
                ReplaceMode::Whole,
            ),
            (
                "SLACK_TOKEN",
                r"\bxox[baprs]-[0-9A-Za-z-]{10,200}\b",
                ReplaceMode::Whole,
            ),
            (
                "JWT_TOKEN",
                r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
                ReplaceMode::Whole,
            ),
            (
                "BEARER_TOKEN",
                r"(?i)\b(Bearer\s+)[A-Za-z0-9._~+/=-]{12,}",
                ReplaceMode::BearerPrefix,
            ),
            (
                "DB_URI_CREDENTIALS",
                r"(?i)\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[\x21-\x2E\x30-\x39\x3B-\x3F\x41-\x7E]+:)([\x21-\x3F\x41-\x7E]+)(@)",
                ReplaceMode::DbUriCreds,
            ),
        ];

        let rules = specs
            .iter()
            .map(|&(name, pat, mode)| {
                let regex = RegexBuilder::new(pat)
                    .unicode(false)
                    .build()
                    .expect("static ASCII DFA regex must compile");
                SecretRule { name, regex, mode }
            })
            .collect();

        Self { prefilter, rules }
    }

    /// Scrub secrets from a string. Returns `(scrubbed, matched_rule_names)`.
    /// Fast path: returns `Cow::Borrowed(input)` immediately when Aho-Corasick finds no prefix.
    pub fn redact_str<'a>(&self, input: &'a str) -> (Cow<'a, str>, Vec<&'static str>) {
        if self.prefilter.find(input).is_none() {
            return (Cow::Borrowed(input), Vec::new());
        }

        let mut current = Cow::Borrowed(input);
        let mut hits: Vec<&'static str> = Vec::new();

        for rule in &self.rules {
            if !rule.regex.is_match(&current) {
                continue;
            }
            let replaced = match rule.mode {
                ReplaceMode::Whole => rule.regex.replace_all(&current, REDACTED),
                ReplaceMode::BearerPrefix => {
                    rule.regex.replace_all(&current, format!("$1{REDACTED}"))
                }
                ReplaceMode::DbUriCreds => {
                    rule.regex.replace_all(&current, format!("$1{REDACTED}$3"))
                }
            };
            if let Cow::Owned(owned) = replaced {
                current = Cow::Owned(owned);
                hits.push(rule.name);
            }
        }

        (current, hits)
    }

    /// Recursively scrub secrets from a JSON `Value` in place, returning matched rule names.
    pub fn redact_json_in_place(&self, value: &mut Value) -> Vec<&'static str> {
        let mut hits: Vec<&'static str> = Vec::new();
        self.walk_json(value, &mut hits);
        hits.sort_unstable();
        hits.dedup();
        hits
    }

    fn walk_json(&self, value: &mut Value, hits: &mut Vec<&'static str>) {
        match value {
            Value::String(s) => {
                let (scrubbed, matched) = self.redact_str(s);
                if !matched.is_empty() {
                    *s = scrubbed.into_owned();
                    hits.extend(matched);
                }
            }
            Value::Array(items) => {
                for item in items {
                    self.walk_json(item, hits);
                }
            }
            Value::Object(map) => {
                for v in map.values_mut() {
                    self.walk_json(v, hits);
                }
            }
            _ => {}
        }
    }
}
