//! Layer 1 — Admission Control, Raw-Byte Duplicate-Key Scanner & RFC 8785 JCS.
//!
//! Enforces strict pre-deserialization invariants on every JSON-RPC 2.0 frame:
//! - Frame size cap: 256 KiB (`MAX_FRAME_BYTES`)
//! - JSON nesting depth cap: 32 (`MAX_JSON_DEPTH`)
//! - Zero raw or `\u0000`-escaped null bytes
//! - Single-pass raw-byte JSON scanner rejecting duplicate object keys
//!   (including `\uXXXX`-escaped key equivalents) before `serde_json` parses.

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fmt;

/// Maximum permitted raw JSON-RPC frame size (256 KiB).
pub const MAX_FRAME_BYTES: usize = 256 * 1024;

/// Maximum permitted JSON container nesting depth.
pub const MAX_JSON_DEPTH: usize = 32;

/// Admission failure reason (internal diagnostics only — never leaked to the agent).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdmissionError {
    FrameTooLarge { size: usize, limit: usize },
    NullByteDetected,
    DepthExceeded { limit: usize },
    DuplicateObjectKey { key: String },
    MalformedJson(String),
}

impl fmt::Display for AdmissionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FrameTooLarge { size, limit } => {
                write!(f, "frame size {size} exceeds limit {limit} bytes")
            }
            Self::NullByteDetected => write!(f, "null byte detected in JSON frame"),
            Self::DepthExceeded { limit } => {
                write!(f, "JSON nesting depth exceeds maximum of {limit}")
            }
            Self::DuplicateObjectKey { key } => {
                write!(f, "duplicate JSON object key detected: '{key}'")
            }
            Self::MalformedJson(msg) => write!(f, "malformed JSON: {msg}"),
        }
    }
}

impl std::error::Error for AdmissionError {}

/// Uniform anti-enumeration denial message returned to the AI agent.
pub fn uniform_deny_message(audit_id: &str) -> String {
    format!("Tool call denied by capbolt policy (ref: {audit_id})")
}

/// Validate a raw JSON-RPC frame (size, null bytes, depth, duplicate keys) and parse it.
pub fn admit_frame(raw: &[u8]) -> Result<Value, AdmissionError> {
    if raw.len() > MAX_FRAME_BYTES {
        return Err(AdmissionError::FrameTooLarge {
            size: raw.len(),
            limit: MAX_FRAME_BYTES,
        });
    }
    if raw.contains(&0u8) {
        return Err(AdmissionError::NullByteDetected);
    }

    let mut scanner = RawJsonScanner::new(raw);
    scanner.scan_document()?;

    serde_json::from_slice(raw).map_err(|e| AdmissionError::MalformedJson(e.to_string()))
}

/// Read a single newline-delimited frame capped at `max_bytes` before parsing.
///
/// Returns:
/// - `Ok(Some(bytes_read))` when a line (possibly empty after trimming CR/LF) was read within cap.
/// - `Ok(None)` on clean EOF with no bytes read.
/// - `Err(AdmissionError::FrameTooLarge { .. })` after draining through the next newline so the
///   stream stays synchronized without buffering unbounded memory.
pub fn read_bounded_line<R: std::io::BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> Result<Option<usize>, String> {
    use std::io::{BufRead, Read};

    buf.clear();
    let limit = (max_bytes as u64).saturating_add(2);
    let n = (&mut *reader)
        .take(limit)
        .read_until(b'\n', buf)
        .map_err(|e| format!("frame read error: {e}"))?;
    if n == 0 {
        return Ok(None);
    }

    let ended_with_nl = buf.ends_with(b"\n");
    if !ended_with_nl && buf.len() as u64 >= limit {
        // Drain strictly through the next newline without consuming bytes from the following frame
        loop {
            let avail = reader
                .fill_buf()
                .map_err(|e| format!("frame drain error: {e}"))?;
            if avail.is_empty() {
                break;
            }
            if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
                reader.consume(pos + 1);
                break;
            }
            let len = avail.len();
            reader.consume(len);
        }
        buf.clear();
        return Err(AdmissionError::FrameTooLarge {
            size: max_bytes + 1,
            limit: max_bytes,
        }
        .to_string());
    }

    while matches!(buf.last(), Some(b'\n' | b'\r')) {
        buf.pop();
    }
    Ok(Some(n))
}

struct RawJsonScanner<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> RawJsonScanner<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            pos: 0,
            depth: 0,
        }
    }

    fn scan_document(&mut self) -> Result<(), AdmissionError> {
        self.skip_ws();
        self.scan_value()?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(AdmissionError::MalformedJson(
                "trailing bytes after JSON value".to_string(),
            ));
        }
        Ok(())
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn scan_value(&mut self) -> Result<(), AdmissionError> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.scan_object(),
            Some(b'[') => self.scan_array(),
            Some(b'"') => {
                let _ = self.scan_string()?;
                Ok(())
            }
            Some(b't') => self.expect_literal(b"true"),
            Some(b'f') => self.expect_literal(b"false"),
            Some(b'n') => self.expect_literal(b"null"),
            Some(b'-' | b'0'..=b'9') => self.scan_number(),
            Some(other) => Err(AdmissionError::MalformedJson(format!(
                "unexpected byte 0x{other:02x} at offset {}",
                self.pos
            ))),
            None => Err(AdmissionError::MalformedJson(
                "unexpected end of JSON input".to_string(),
            )),
        }
    }

    fn scan_object(&mut self) -> Result<(), AdmissionError> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(AdmissionError::DepthExceeded {
                limit: MAX_JSON_DEPTH,
            });
        }
        self.pos += 1; // '{'
        self.skip_ws();

        let mut seen_keys: HashSet<String> = HashSet::new();

        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(());
        }

        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(AdmissionError::MalformedJson(format!(
                    "expected string key at offset {}",
                    self.pos
                )));
            }
            let key = self.scan_string()?;
            if !seen_keys.insert(key.clone()) {
                return Err(AdmissionError::DuplicateObjectKey { key });
            }

            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(AdmissionError::MalformedJson(format!(
                    "expected ':' after key at offset {}",
                    self.pos
                )));
            }
            self.pos += 1;

            self.scan_value()?;
            self.skip_ws();

            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(());
                }
                _ => {
                    return Err(AdmissionError::MalformedJson(format!(
                        "expected ',' or '}}' at offset {}",
                        self.pos
                    )));
                }
            }
        }
    }

    fn scan_array(&mut self) -> Result<(), AdmissionError> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(AdmissionError::DepthExceeded {
                limit: MAX_JSON_DEPTH,
            });
        }
        self.pos += 1; // '['
        self.skip_ws();

        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(());
        }

        loop {
            self.scan_value()?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(());
                }
                _ => {
                    return Err(AdmissionError::MalformedJson(format!(
                        "expected ',' or ']' at offset {}",
                        self.pos
                    )));
                }
            }
        }
    }

    fn scan_string(&mut self) -> Result<String, AdmissionError> {
        self.pos += 1; // opening '"'
        let mut out = String::new();
        while let Some(&b) = self.bytes.get(self.pos) {
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = *self.bytes.get(self.pos).ok_or_else(|| {
                        AdmissionError::MalformedJson("unterminated escape sequence".to_string())
                    })?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code_unit = self.read_hex4()?;
                            if code_unit == 0 {
                                return Err(AdmissionError::NullByteDetected);
                            }
                            if (0xD800..=0xDBFF).contains(&code_unit) {
                                // High surrogate: must be followed by \uXXXX low surrogate
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err(AdmissionError::MalformedJson(
                                        "unpaired high surrogate in JSON string".to_string(),
                                    ));
                                }
                                self.pos += 2;
                                let low = self.read_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(AdmissionError::MalformedJson(
                                        "invalid low surrogate in JSON string".to_string(),
                                    ));
                                }
                                let cp = 0x10000
                                    + (((u32::from(code_unit) - 0xD800) << 10)
                                        | (u32::from(low) - 0xDC00));
                                let ch = char::from_u32(cp).ok_or_else(|| {
                                    AdmissionError::MalformedJson(
                                        "invalid Unicode scalar".to_string(),
                                    )
                                })?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code_unit) {
                                return Err(AdmissionError::MalformedJson(
                                    "unexpected low surrogate in JSON string".to_string(),
                                ));
                            } else {
                                let ch = char::from_u32(u32::from(code_unit)).ok_or_else(|| {
                                    AdmissionError::MalformedJson(
                                        "invalid Unicode code point".to_string(),
                                    )
                                })?;
                                out.push(ch);
                            }
                        }
                        _ => {
                            return Err(AdmissionError::MalformedJson(format!(
                                "invalid escape '\\{}'",
                                esc as char
                            )));
                        }
                    }
                }
                0x00..=0x1F => {
                    return Err(AdmissionError::MalformedJson(
                        "unescaped control character in JSON string".to_string(),
                    ));
                }
                _ => {
                    // Decode valid UTF-8 scalar starting at self.pos without rescanning the tail
                    let end = (self.pos + 4).min(self.bytes.len());
                    let slice = &self.bytes[self.pos..end];
                    let ch = match std::str::from_utf8(slice) {
                        Ok(s) => s.chars().next(),
                        Err(e) if e.valid_up_to() > 0 => {
                            std::str::from_utf8(&slice[..e.valid_up_to()])
                                .ok()
                                .and_then(|s| s.chars().next())
                        }
                        Err(_) => {
                            return Err(AdmissionError::MalformedJson(
                                "invalid UTF-8 in JSON string".to_string(),
                            ));
                        }
                    }
                    .ok_or_else(|| {
                        AdmissionError::MalformedJson("unexpected EOF in string".to_string())
                    })?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(AdmissionError::MalformedJson(
            "unterminated JSON string".to_string(),
        ))
    }

    fn read_hex4(&mut self) -> Result<u16, AdmissionError> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| AdmissionError::MalformedJson("truncated \\uXXXX escape".to_string()))?;
        self.pos += 4;
        let hex_str = std::str::from_utf8(slice).map_err(|_| {
            AdmissionError::MalformedJson("non-ASCII bytes in \\uXXXX escape".to_string())
        })?;
        u16::from_str_radix(hex_str, 16)
            .map_err(|_| AdmissionError::MalformedJson(format!("invalid hex escape '{hex_str}'")))
    }

    fn expect_literal(&mut self, lit: &[u8]) -> Result<(), AdmissionError> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(AdmissionError::MalformedJson(format!(
                "invalid JSON literal at offset {}",
                self.pos
            )))
        }
    }

    fn scan_number(&mut self) -> Result<(), AdmissionError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => {
                return Err(AdmissionError::MalformedJson(format!(
                    "invalid number at offset {start}"
                )));
            }
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(AdmissionError::MalformedJson(format!(
                    "missing fractional digits at offset {}",
                    self.pos
                )));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(AdmissionError::MalformedJson(format!(
                    "missing exponent digits at offset {}",
                    self.pos
                )));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        Ok(())
    }
}

/// Deterministic RFC 8785 (JCS) canonical JSON serialization for cryptographic hashing.
///
/// Object keys are sorted lexicographically by UTF-16 code units per RFC 8785 Section 3.2.3.
pub fn canonicalize_jcs(value: &Value) -> String {
    let mut out = String::new();
    write_jcs(value, &mut out);
    out
}

fn write_jcs(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                out.push_str(&u.to_string());
            } else if let Some(f) = n.as_f64() {
                if f == 0.0 {
                    out.push('0');
                } else {
                    out.push_str(&serde_json::to_string(&f).unwrap_or_else(|_| n.to_string()));
                }
            } else {
                out.push_str(&n.to_string());
            }
        }
        Value::String(s) => {
            out.push_str(&serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string()));
        }
        Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_jcs(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            for (idx, (k, v)) in entries.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).unwrap_or_else(|_| "\"\"".to_string()));
                out.push(':');
                write_jcs(v, out);
            }
            out.push('}');
        }
    }
}

/// Lowercase hex SHA-256 digest of a UTF-8 string.
pub fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}
