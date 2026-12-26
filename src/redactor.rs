//! Layer 5 — Bidirectional Secret Redaction (OWASP MCP01 Defense).
//!
//! Two-stage zero-bloat hot-path design:
//! - Stage 1: SIMD `aho-corasick` prefix prefilter — zero regex engine invocation on clean strings.
//! - Stage 2: `.unicode(false)` ASCII DFA regexes scrubbing AWS, GitHub, Stripe, OpenAI/Anthropic,
//!   Slack, JWT, PEM private keys, Bearer tokens, and DB URIs from BOTH upstream outputs and audit logs.

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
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
    "bearer",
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
        let prefilter = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(PREFILTER_PREFIXES)
            .expect("static prefilter patterns must compile");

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

/// Returns true if `ch` is a Unicode bidi override/isolate/mark or tag character
/// commonly abused to hide prompt injections or disguise HITL arguments.
#[inline]
fn is_concealment_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

/// Deterministically strip ANSI escape sequences (CSI, OSC, DCS/PM/APC, stray ESC)
/// and Unicode bidi/tag concealment characters from display text.
///
/// Fast path: returns `Cow::Borrowed(input)` with zero allocation when no escape or
/// concealment character is present.
pub fn sanitize_display_text(input: &str) -> Cow<'_, str> {
    if !input
        .chars()
        .any(|c| matches!(c, '\x1b' | '\u{009B}' | '\u{009D}') || is_concealment_char(c))
    {
        return Cow::Borrowed(input);
    }

    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if is_concealment_char(ch) {
            continue;
        }
        if ch == '\x1b' {
            match chars.peek().copied() {
                // CSI: ESC [ <param/intermediate 0x20..=0x3F>* <final 0x40..=0x7E>
                Some('[') => {
                    chars.next();
                    for c in chars.by_ref() {
                        if ('\x40'..='\x7e').contains(&c) {
                            break;
                        }
                    }
                }
                // OSC: ESC ] ... (BEL | ST)
                // DCS/PM/APC: ESC P / ^ / _ ... ST
                Some(']' | 'P' | '^' | '_') => {
                    let is_osc = chars.next() == Some(']');
                    while let Some(c) = chars.next() {
                        if is_osc && c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                // Strip bare ESC without swallowing unrelated printable text
                _ => {}
            }
            continue;
        }
        // 8-bit C1 CSI (U+009B)
        if ch == '\u{009B}' {
            for c in chars.by_ref() {
                if ('\x40'..='\x7e').contains(&c) {
                    break;
                }
            }
            continue;
        }
        // 8-bit C1 OSC (U+009D)
        if ch == '\u{009D}' {
            for c in chars.by_ref() {
                if c == '\x07' || c == '\u{009C}' {
                    break;
                }
            }
            continue;
        }
        out.push(ch);
    }

    Cow::Owned(out)
}

/// Recursively strip ANSI escapes and Unicode bidi/tag concealment characters from all
/// string values in a JSON `Value` in place. Returns the number of strings modified.
pub fn sanitize_json_display_in_place(value: &mut Value) -> usize {
    match value {
        Value::String(s) => {
            if let Cow::Owned(cleaned) = sanitize_display_text(s) {
                *s = cleaned;
                1
            } else {
                0
            }
        }
        Value::Array(items) => items.iter_mut().map(sanitize_json_display_in_place).sum(),
        Value::Object(map) => map.values_mut().map(sanitize_json_display_in_place).sum(),
        _ => 0,
    }
}
