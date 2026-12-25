//! Layer 3 — Input Hardening (Path Jail, SQL Read-Only AST, SSRF Guard, Command Guard).
//!
//! All checks are 100% deterministic, local, and fail-closed.

use crate::policy::ToolHardeningRule;
use serde_json::Value;
use soft_canonicalize::anchored_canonicalize;
use sqlparser::ast::{
    Expr, Function, Query, SelectItem, SetExpr, Statement, TableFactor, Visit, Visitor,
};
use sqlparser::dialect::GenericDialect;
use sqlparser::parser::Parser;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::ControlFlow;
use std::path::{Component, Path, PathBuf};
use url::Url;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HardeningError {
    PathJailViolation(String),
    SqlViolation(String),
    SsrfViolation(String),
    CommandViolation(String),
}

impl fmt::Display for HardeningError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PathJailViolation(m) => write!(f, "path jail violation: {m}"),
            Self::SqlViolation(m) => write!(f, "SQL read-only violation: {m}"),
            Self::SsrfViolation(m) => write!(f, "SSRF/domain violation: {m}"),
            Self::CommandViolation(m) => write!(f, "command guard violation: {m}"),
        }
    }
}

impl std::error::Error for HardeningError {}

/// Sensitive path segments blocked even if placed inside an allowed root.
const SENSITIVE_SEGMENTS: &[&str] = &[".env", ".ssh", ".aws", ".kube", "id_rsa", "id_ed25519"];

/// Dangerous SQL functions blocked even inside SELECT statements.
const DANGEROUS_SQL_FUNCTIONS: &[&str] = &[
    "pg_backup_start",
    "pg_backup_stop",
    "pg_start_backup",
    "pg_stop_backup",
    "pg_read_file",
    "pg_read_binary_file",
    "pg_ls_dir",
    "pg_stat_file",
    "pg_execute_server_program",
    "pg_sleep",
    "lo_import",
    "lo_export",
    "lo_get",
    "lo_put",
    "dblink",
    "dblink_exec",
    "dblink_connect",
    "load_file",
    "query_to_xml",
    "xp_cmdshell",
    "sys_exec",
    "sys_eval",
];

/// Evaluate all configured Layer 3 hardening rules for a tool's arguments.
pub fn validate_tool_args(
    rule: &ToolHardeningRule,
    args: &Value,
    base_dir: &Path,
) -> Result<(), HardeningError> {
    if let Some(pj) = &rule.path_jail {
        let raw_path = args.get(&pj.arg).and_then(Value::as_str).ok_or_else(|| {
            HardeningError::PathJailViolation(format!("missing string argument '{}'", pj.arg))
        })?;
        let root = resolve_root(base_dir, &pj.root);
        validate_path_jail(raw_path, &root)?;
    }

    if let Some(sql_cfg) = &rule.sql_read_only {
        let raw_sql = args
            .get(&sql_cfg.arg)
            .and_then(Value::as_str)
            .ok_or_else(|| {
                HardeningError::SqlViolation(format!("missing string argument '{}'", sql_cfg.arg))
            })?;
        validate_sql_read_only(raw_sql)?;
    }

    if let Some(ssrf) = &rule.ssrf_guard {
        let raw_url = args.get(&ssrf.arg).and_then(Value::as_str).ok_or_else(|| {
            HardeningError::SsrfViolation(format!("missing string argument '{}'", ssrf.arg))
        })?;
        validate_ssrf_url(raw_url, &ssrf.allowed_domains)?;
    }

    if let Some(cmd) = &rule.command_guard {
        let raw_cmd = args.get(&cmd.arg).and_then(Value::as_str).ok_or_else(|| {
            HardeningError::CommandViolation(format!("missing string argument '{}'", cmd.arg))
        })?;
        validate_command(raw_cmd, &cmd.allowed_binaries)?;
    }

    Ok(())
}

fn resolve_root(base_dir: &Path, root: &str) -> PathBuf {
    let p = Path::new(root);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        base_dir.join(p)
    }
}

/// Path Jail using `soft-canonicalize` (`anchored` feature).
///
/// Blocks: `..` traversal, symlinks escaping root, null bytes, NTFS ADS (`:stream`),
/// and `.env` / `.ssh` / `.aws` / `.kube` reads.
pub fn validate_path_jail(raw_path: &str, root: &Path) -> Result<PathBuf, HardeningError> {
    if raw_path.is_empty() {
        return Err(HardeningError::PathJailViolation("empty path".into()));
    }
    if raw_path.contains('\0') {
        return Err(HardeningError::PathJailViolation(
            "null byte in path".into(),
        ));
    }

    // Block NTFS Alternate Data Streams (any colon outside a leading Windows drive prefix)
    let without_drive = if raw_path.len() >= 2
        && raw_path.as_bytes()[0].is_ascii_alphabetic()
        && raw_path.as_bytes()[1] == b':'
    {
        &raw_path[2..]
    } else {
        raw_path
    };
    if without_drive.contains(':') {
        return Err(HardeningError::PathJailViolation(
            "NTFS alternate data stream syntax ':' is forbidden".into(),
        ));
    }

    // Reject explicit parent-dir traversal segments up front
    let candidate_path = Path::new(raw_path);
    for comp in candidate_path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(HardeningError::PathJailViolation(
                "parent directory traversal '..' is forbidden".into(),
            ));
        }
    }

    // Reject sensitive files/directories by component name
    check_sensitive_components(candidate_path)?;

    // Canonicalize anchor root (fail closed if unreadable/invalid)
    let canonical_root = soft_canonicalize::soft_canonicalize(root).map_err(|e| {
        HardeningError::PathJailViolation(format!("root canonicalization failed: {e}"))
    })?;

    // If raw_path is absolute, verify it starts inside canonical_root before anchoring;
    // if relative, resolve inside canonical_root and check symlink targets via soft_canonicalize.
    let target_to_check = if candidate_path.is_absolute() {
        soft_canonicalize::soft_canonicalize(candidate_path).map_err(|e| {
            HardeningError::PathJailViolation(format!("path canonicalization failed: {e}"))
        })?
    } else {
        // First check real symlink destination using soft_canonicalize on joined path
        let real_resolved =
            soft_canonicalize::soft_canonicalize(canonical_root.join(candidate_path)).map_err(
                |e| HardeningError::PathJailViolation(format!("symlink resolution failed: {e}")),
            )?;
        if !real_resolved.starts_with(&canonical_root) {
            return Err(HardeningError::PathJailViolation(
                "symlink or path escapes jail root".into(),
            ));
        }
        // Also enforce anchored_canonicalize from soft-canonicalize (anchored feature)
        anchored_canonicalize(&canonical_root, candidate_path).map_err(|e| {
            HardeningError::PathJailViolation(format!("anchored canonicalization failed: {e}"))
        })?
    };

    if !target_to_check.starts_with(&canonical_root) {
        return Err(HardeningError::PathJailViolation(
            "resolved path escapes jail root".into(),
        ));
    }

    // Re-check resolved path components against sensitive patterns (catches symlink -> .env)
    check_sensitive_components(&target_to_check)?;

    Ok(target_to_check)
}

fn check_sensitive_components(path: &Path) -> Result<(), HardeningError> {
    for comp in path.components() {
        if let Component::Normal(os) = comp {
            let lower = os.to_string_lossy().to_lowercase();
            for &sens in SENSITIVE_SEGMENTS {
                if lower == sens || lower.starts_with(&format!("{sens}.")) {
                    return Err(HardeningError::PathJailViolation(format!(
                        "access to sensitive path component '{lower}' is forbidden"
                    )));
                }
            }
        }
    }
    Ok(())
}

/// SQL Read-Only AST validator using `sqlparser`.
///
/// Permits ONLY single-statement pure `SELECT` / `WITH` / `EXPLAIN` (wrapping pure query).
/// Blocks multi-statement escapes, writable CTEs (`WITH d AS (DELETE ...) SELECT`),
/// `SELECT ... INTO`, and dangerous functions (`pg_backup_start`, `pg_read_file`, `lo_import`, etc.).
pub fn validate_sql_read_only(sql: &str) -> Result<(), HardeningError> {
    let trimmed = sql.trim();
    if trimmed.is_empty() {
        return Err(HardeningError::SqlViolation("empty SQL query".into()));
    }

    let dialect = GenericDialect {};
    let statements = Parser::parse_sql(&dialect, trimmed)
        .map_err(|e| HardeningError::SqlViolation(format!("unparseable SQL (fail-closed): {e}")))?;

    if statements.len() != 1 {
        return Err(HardeningError::SqlViolation(format!(
            "multi-statement SQL is forbidden (found {} statements)",
            statements.len()
        )));
    }

    match &statements[0] {
        Statement::Query(query) => validate_query_ast(query),
        Statement::Explain { statement, .. } => match statement.as_ref() {
            Statement::Query(query) => validate_query_ast(query),
            other => Err(HardeningError::SqlViolation(format!(
                "EXPLAIN on non-SELECT statement is forbidden: {other}"
            ))),
        },
        other => Err(HardeningError::SqlViolation(format!(
            "non-read-only SQL statement is forbidden: {other}"
        ))),
    }
}

fn validate_query_ast(query: &Query) -> Result<(), HardeningError> {
    // Reject FOR UPDATE / FOR SHARE locking clauses if present
    if !query.locks.is_empty() {
        return Err(HardeningError::SqlViolation(
            "locking clauses (FOR UPDATE/SHARE) are forbidden in read-only mode".into(),
        ));
    }

    // Validate CTEs (block writable CTEs like `WITH d AS (DELETE ...) SELECT`)
    if let Some(with) = &query.with {
        for cte in &with.cte_tables {
            validate_query_ast(&cte.query)?;
        }
    }

    validate_set_expr(&query.body)?;

    // Walk entire AST to catch dangerous functions anywhere in expressions, projections, filters, or CTEs
    let mut visitor = DangerousSqlVisitor { violation: None };
    let _ = query.visit(&mut visitor);
    if let Some(err) = visitor.violation {
        return Err(HardeningError::SqlViolation(err));
    }
    Ok(())
}

fn validate_set_expr(expr: &SetExpr) -> Result<(), HardeningError> {
    match expr {
        SetExpr::Select(select) => {
            if select.into.is_some() {
                return Err(HardeningError::SqlViolation(
                    "SELECT INTO is forbidden in read-only mode".into(),
                ));
            }
            for item in &select.projection {
                if let SelectItem::UnnamedExpr(Expr::Subquery(sq))
                | SelectItem::ExprWithAlias {
                    expr: Expr::Subquery(sq),
                    ..
                } = item
                {
                    validate_query_ast(sq)?;
                }
            }
            for tbl in &select.from {
                validate_table_factor(&tbl.relation)?;
                for join in &tbl.joins {
                    validate_table_factor(&join.relation)?;
                }
            }
            Ok(())
        }
        SetExpr::Query(q) => validate_query_ast(q),
        SetExpr::SetOperation { left, right, .. } => {
            validate_set_expr(left)?;
            validate_set_expr(right)
        }
        SetExpr::Values(_) | SetExpr::Table(_) => Ok(()),
        other => Err(HardeningError::SqlViolation(format!(
            "non-SELECT set expression is forbidden (writable CTE / DML): {other}"
        ))),
    }
}

fn validate_table_factor(factor: &TableFactor) -> Result<(), HardeningError> {
    match factor {
        TableFactor::Derived { subquery, .. } => validate_query_ast(subquery),
        TableFactor::NestedJoin {
            table_with_joins, ..
        } => {
            validate_table_factor(&table_with_joins.relation)?;
            for join in &table_with_joins.joins {
                validate_table_factor(&join.relation)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

struct DangerousSqlVisitor {
    violation: Option<String>,
}

impl Visitor for DangerousSqlVisitor {
    type Break = ();

    fn pre_visit_expr(&mut self, expr: &Expr) -> ControlFlow<Self::Break> {
        if let Expr::Function(func) = expr {
            self.check_function(func);
            if self.violation.is_some() {
                return ControlFlow::Break(());
            }
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_statement(&mut self, stmt: &Statement) -> ControlFlow<Self::Break> {
        if !matches!(stmt, Statement::Query(_)) {
            self.violation = Some(format!("nested non-SELECT statement forbidden: {stmt}"));
            return ControlFlow::Break(());
        }
        ControlFlow::Continue(())
    }
}

impl DangerousSqlVisitor {
    fn check_function(&mut self, func: &Function) {
        let full_name = func.name.to_string().to_lowercase();
        let base_name = full_name.rsplit('.').next().unwrap_or(&full_name);
        if DANGEROUS_SQL_FUNCTIONS.contains(&base_name) {
            self.violation = Some(format!("dangerous SQL function '{base_name}' is forbidden"));
        }
    }
}

/// SSRF & Domain Allowlist guard.
///
/// Enforces `https://`, blocks embedded credentials, loopback (`127.0.0.1`, `::1`, `localhost`),
/// cloud metadata (`169.254.169.254`), RFC1918 private ranges, IPv6 ULA/link-local, and
/// any domain not explicitly listed in `allowed_domains`.
pub fn validate_ssrf_url(raw_url: &str, allowed_domains: &[String]) -> Result<Url, HardeningError> {
    if raw_url.contains('\0')
        || raw_url
            .chars()
            .any(|c| matches!(c, '\r' | '\n' | ';' | '`' | '|' | '&' | '$'))
    {
        return Err(HardeningError::SsrfViolation(
            "URL contains forbidden control or shell characters".into(),
        ));
    }

    let parsed = Url::parse(raw_url)
        .map_err(|e| HardeningError::SsrfViolation(format!("invalid URL: {e}")))?;

    if parsed.scheme() != "https" {
        return Err(HardeningError::SsrfViolation(format!(
            "only https URLs are allowed (got '{}')",
            parsed.scheme()
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(HardeningError::SsrfViolation(
            "embedded credentials in URL are forbidden".into(),
        ));
    }

    let host_str = parsed
        .host_str()
        .ok_or_else(|| HardeningError::SsrfViolation("URL missing host".into()))?
        .trim_end_matches('.')
        .to_lowercase();

    if host_str == "localhost" || host_str.ends_with(".localhost") || host_str.ends_with(".local") {
        return Err(HardeningError::SsrfViolation(format!(
            "loopback/local host '{host_str}' is forbidden"
        )));
    }

    // Strip IPv6 brackets if present and check IP literals
    let ip_candidate = host_str.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = ip_candidate.parse::<IpAddr>()
        && is_forbidden_ip(ip)
    {
        return Err(HardeningError::SsrfViolation(format!(
            "private/loopback/metadata IP '{ip}' is forbidden"
        )));
    }

    if allowed_domains.is_empty() {
        return Err(HardeningError::SsrfViolation(
            "no allowed_domains configured (fail-closed)".into(),
        ));
    }

    let domain_ok = allowed_domains.iter().any(|allowed| {
        let d = allowed.trim_end_matches('.').to_lowercase();
        host_str == d || host_str.ends_with(&format!(".{d}"))
    });
    if !domain_ok {
        return Err(HardeningError::SsrfViolation(format!(
            "host '{host_str}' is not in allowed_domains"
        )));
    }

    Ok(parsed)
}

fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4),
        IpAddr::V6(v6) => is_forbidden_ipv6(v6),
    }
}

fn is_forbidden_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    ip.is_loopback()          // 127.0.0.0/8
        || ip.is_private()    // 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
        || ip.is_link_local() // 169.254.0.0/16 (AWS/GCP/Azure metadata 169.254.169.254)
        || ip.is_unspecified() // 0.0.0.0
        || ip.is_broadcast()
        || ip.is_multicast()
        || a == 0             // 0.0.0.0/8
        || (a == 100 && (64..=127).contains(&b)) // CGNAT 100.64.0.0/10
}

fn is_forbidden_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_forbidden_ipv4(v4);
    }
    let segs = ip.segments();
    ip.is_loopback()           // ::1
        || ip.is_unspecified() // ::
        || ip.is_multicast()
        || (segs[0] & 0xfe00) == 0xfc00 // Unique local fc00::/7
        || (segs[0] & 0xffc0) == 0xfe80 // Link-local fe80::/10
}

/// Command Guard: blocks shell metacharacters and enforces binary allowlist.
pub fn validate_command(raw_cmd: &str, allowed_binaries: &[String]) -> Result<(), HardeningError> {
    let trimmed = raw_cmd.trim();
    if trimmed.is_empty() {
        return Err(HardeningError::CommandViolation("empty command".into()));
    }

    const FORBIDDEN_SUBSTRS: &[&str] =
        &[";", "&&", "||", "|", "`", "$(", ">", "<", "\n", "\r", "\0"];
    for &tok in FORBIDDEN_SUBSTRS {
        if trimmed.contains(tok) {
            return Err(HardeningError::CommandViolation(format!(
                "forbidden shell metacharacter '{tok}' detected"
            )));
        }
    }

    let first_token = trimmed
        .split_whitespace()
        .next()
        .ok_or_else(|| HardeningError::CommandViolation("missing command binary".into()))?;
    let binary = Path::new(first_token)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(first_token);

    if !allowed_binaries.iter().any(|b| b == binary) {
        return Err(HardeningError::CommandViolation(format!(
            "binary '{binary}' is not in allowed_binaries"
        )));
    }

    Ok(())
}
