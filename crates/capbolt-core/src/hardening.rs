//! Layer 3 — Input Hardening (Path Jail, SQL Read-Only AST, SSRF Guard, Exact-Argv Command Guard).
//!
//! All checks are 100% deterministic and local. AST/pattern checks are defense-in-depth:
//! - For `sql_read_only`, always connect the upstream MCP server with a read-only database user.
//! - For `command_guard`, only exact `allowed_argv` arrays are permitted (no free-form strings).

use crate::policy::ToolHardeningRule;
use serde_json::Value;
#[cfg(feature = "os")]
use soft_canonicalize::anchored_canonicalize;
use sqlparser::ast::{
    Expr, Function, Query, SelectItem, SetExpr, Statement, TableFactor, Visit, Visitor,
};
use sqlparser::dialect::GenericDialect;
use sqlparser::parser::Parser;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::ControlFlow;
#[cfg(feature = "os")]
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

/// Strict allowlist of pure, side-effect-free SQL scalar/aggregate functions.
///
/// Any function NOT in this list (including `pg_ls_dir`, `setval`, `nextval`, `currval`,
/// `pg_read_file`, `dblink`, `lo_import`, custom UDFs, etc.) is rejected by default.
/// Schema-qualified function calls (e.g., `pg_catalog.lower`) are also rejected.
pub const ALLOWED_SQL_FUNCTIONS: &[&str] = &[
    "abs",
    "avg",
    "btrim",
    "ceil",
    "ceiling",
    "char_length",
    "character_length",
    "coalesce",
    "concat",
    "concat_ws",
    "count",
    "current_date",
    "current_timestamp",
    "date_part",
    "date_trunc",
    "extract",
    "floor",
    "greatest",
    "initcap",
    "json_agg",
    "json_build_object",
    "jsonb_agg",
    "jsonb_build_object",
    "least",
    "left",
    "length",
    "lower",
    "lpad",
    "ltrim",
    "max",
    "md5",
    "min",
    "mod",
    "now",
    "nullif",
    "octet_length",
    "position",
    "replace",
    "reverse",
    "right",
    "round",
    "rpad",
    "rtrim",
    "split_part",
    "sqrt",
    "stddev",
    "stddev_pop",
    "stddev_samp",
    "strpos",
    "substr",
    "substring",
    "sum",
    "to_char",
    "trim",
    "trunc",
    "upper",
    "var_pop",
    "var_samp",
    "variance",
];

/// Evaluate all configured Layer 3 hardening rules for a tool's arguments (OS mode with symlink resolution).
#[cfg(feature = "os")]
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

    validate_non_path_tool_args(rule, args)
}

/// Evaluate all configured Layer 3 hardening rules lexically (zero filesystem I/O, `wasm32`-safe).
pub fn validate_tool_args_lexical(
    rule: &ToolHardeningRule,
    args: &Value,
) -> Result<(), HardeningError> {
    if let Some(pj) = &rule.path_jail {
        let raw_path = args.get(&pj.arg).and_then(Value::as_str).ok_or_else(|| {
            HardeningError::PathJailViolation(format!("missing string argument '{}'", pj.arg))
        })?;
        validate_path_jail_lexical(raw_path, &pj.root)?;
    }

    validate_non_path_tool_args(rule, args)
}

fn validate_non_path_tool_args(
    rule: &ToolHardeningRule,
    args: &Value,
) -> Result<(), HardeningError> {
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
        let raw_val = args.get(&cmd.arg).ok_or_else(|| {
            HardeningError::CommandViolation(format!("missing argv array argument '{}'", cmd.arg))
        })?;
        let arr = raw_val.as_array().ok_or_else(|| {
            HardeningError::CommandViolation(format!(
                "argument '{}' must be an array of strings (free-form command strings are rejected)",
                cmd.arg
            ))
        })?;
        let mut argv = Vec::with_capacity(arr.len());
        for item in arr {
            let s = item.as_str().ok_or_else(|| {
                HardeningError::CommandViolation(format!(
                    "argument '{}' must contain only strings",
                    cmd.arg
                ))
            })?;
            argv.push(s.to_string());
        }
        validate_command_argv(&argv, &cmd.allowed_argv)?;
    }

    Ok(())
}

#[cfg(feature = "os")]
fn resolve_root(base_dir: &Path, root: &str) -> PathBuf {
    let p = Path::new(root);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        base_dir.join(p)
    }
}

/// Pure lexical Path Jail validator (zero filesystem I/O, `wasm32`-safe).
///
/// Blocks empty paths, null bytes, NTFS ADS (`:stream`), `..` parent traversal (both `/` and `\`),
/// sensitive path segments (`.env`, `.ssh`, `.aws`, `.kube`, `id_rsa`, `id_ed25519`), and
/// absolute paths escaping `root`.
pub fn validate_path_jail_lexical(raw_path: &str, root: &str) -> Result<(), HardeningError> {
    if raw_path.is_empty() {
        return Err(HardeningError::PathJailViolation("empty path".into()));
    }
    if raw_path.contains('\0') {
        return Err(HardeningError::PathJailViolation(
            "null byte in path".into(),
        ));
    }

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

    // Split on both '/' and '\' so Windows traversal works on every platform/WASM target
    for seg in without_drive.split(['/', '\\']) {
        if seg == ".." {
            return Err(HardeningError::PathJailViolation(
                "parent directory traversal '..' is forbidden".into(),
            ));
        }
        if !seg.is_empty() {
            check_sensitive_segment(seg)?;
        }
    }

    let is_abs = raw_path.starts_with('/')
        || raw_path.starts_with('\\')
        || (raw_path.len() >= 2
            && raw_path.as_bytes()[0].is_ascii_alphabetic()
            && raw_path.as_bytes()[1] == b':');
    if is_abs {
        let norm_root: Vec<&str> = root
            .split(['/', '\\'])
            .filter(|s| !s.is_empty() && *s != ".")
            .collect();
        let norm_path: Vec<&str> = raw_path
            .split(['/', '\\'])
            .filter(|s| !s.is_empty() && *s != ".")
            .collect();
        if norm_root.is_empty()
            || norm_path.len() < norm_root.len()
            || norm_path[..norm_root.len()] != norm_root[..]
        {
            return Err(HardeningError::PathJailViolation(
                "absolute path escapes jail root".into(),
            ));
        }
    }

    Ok(())
}

/// Path Jail using `soft-canonicalize` (`anchored` feature).
///
/// Blocks: `..` traversal, symlinks escaping root, null bytes, NTFS ADS (`:stream`),
/// and `.env` / `.ssh` / `.aws` / `.kube` reads.
#[cfg(feature = "os")]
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
        let real_resolved =
            soft_canonicalize::soft_canonicalize(canonical_root.join(candidate_path)).map_err(
                |e| HardeningError::PathJailViolation(format!("symlink resolution failed: {e}")),
            )?;
        if !real_resolved.starts_with(&canonical_root) {
            return Err(HardeningError::PathJailViolation(
                "symlink or path escapes jail root".into(),
            ));
        }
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

fn check_sensitive_segment(segment: &str) -> Result<(), HardeningError> {
    let lower = segment.to_lowercase();
    for &sens in SENSITIVE_SEGMENTS {
        if lower == sens || lower.starts_with(&format!("{sens}.")) {
            return Err(HardeningError::PathJailViolation(format!(
                "access to sensitive path component '{lower}' is forbidden"
            )));
        }
    }
    Ok(())
}

#[cfg(feature = "os")]
fn check_sensitive_components(path: &Path) -> Result<(), HardeningError> {
    for comp in path.components() {
        if let Component::Normal(os) = comp {
            check_sensitive_segment(&os.to_string_lossy())?;
        }
    }
    Ok(())
}

/// SQL Read-Only AST validator using `sqlparser`.
///
/// Permits ONLY single-statement pure `SELECT` / `WITH` / `EXPLAIN` (wrapping pure query).
/// Uses a strict allowlist (`ALLOWED_SQL_FUNCTIONS`) for all function calls, rejects
/// schema-qualified function names, and blocks all table-valued functions in `FROM`
/// (such as `FROM pg_ls_dir('/')` or `FROM dblink(...)`).
///
/// Defense-in-depth note: always connect the upstream database with a read-only DB user.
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
        Statement::Explain {
            analyze,
            options,
            statement,
            ..
        } => {
            let has_analyze_opt = options.as_ref().is_some_and(|opts| {
                opts.iter()
                    .any(|o| o.name.value.eq_ignore_ascii_case("analyze"))
            });
            if *analyze || has_analyze_opt {
                return Err(HardeningError::SqlViolation(
                    "EXPLAIN ANALYZE is forbidden in read-only mode".into(),
                ));
            }
            match statement.as_ref() {
                Statement::Query(query) => validate_query_ast(query),
                other => Err(HardeningError::SqlViolation(format!(
                    "EXPLAIN on non-SELECT statement is forbidden: {other}"
                ))),
            }
        }
        other => Err(HardeningError::SqlViolation(format!(
            "non-read-only SQL statement is forbidden: {other}"
        ))),
    }
}

fn validate_query_ast(query: &Query) -> Result<(), HardeningError> {
    if !query.locks.is_empty() {
        return Err(HardeningError::SqlViolation(
            "locking clauses (FOR UPDATE/SHARE) are forbidden in read-only mode".into(),
        ));
    }

    if let Some(with) = &query.with {
        for cte in &with.cte_tables {
            validate_query_ast(&cte.query)?;
        }
    }

    validate_set_expr(&query.body)?;

    let mut visitor = SqlAllowlistVisitor { violation: None };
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
        TableFactor::Table { name, args, .. } => {
            if args.is_some() {
                return Err(HardeningError::SqlViolation(format!(
                    "table-valued function '{name}' in FROM clause is forbidden"
                )));
            }
            Ok(())
        }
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
        TableFactor::Function { name, .. } => Err(HardeningError::SqlViolation(format!(
            "table-valued function '{name}' in FROM clause is forbidden"
        ))),
        TableFactor::TableFunction { .. } => Err(HardeningError::SqlViolation(
            "table-valued function in FROM clause is forbidden".into(),
        )),
        TableFactor::JsonTable { .. }
        | TableFactor::OpenJsonTable { .. }
        | TableFactor::XmlTable { .. } => Err(HardeningError::SqlViolation(
            "structured table-valued function in FROM clause is forbidden".into(),
        )),
        other => Err(HardeningError::SqlViolation(format!(
            "unsupported table factor in FROM clause is forbidden (fail-closed): {other}"
        ))),
    }
}

struct SqlAllowlistVisitor {
    violation: Option<String>,
}

impl Visitor for SqlAllowlistVisitor {
    type Break = ();

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<Self::Break> {
        if !query.locks.is_empty() {
            self.violation =
                Some("locking clauses (FOR UPDATE/SHARE) are forbidden in read-only mode".into());
            return ControlFlow::Break(());
        }
        if !matches!(
            query.body.as_ref(),
            SetExpr::Select(_)
                | SetExpr::Query(_)
                | SetExpr::SetOperation { .. }
                | SetExpr::Values(_)
                | SetExpr::Table(_)
        ) {
            self.violation = Some(format!(
                "non-SELECT set expression is forbidden (writable CTE / DML): {}",
                query.body
            ));
            return ControlFlow::Break(());
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_select(&mut self, select: &sqlparser::ast::Select) -> ControlFlow<Self::Break> {
        if select.into.is_some() {
            self.violation = Some("SELECT INTO is forbidden in read-only mode".into());
            return ControlFlow::Break(());
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expr: &Expr) -> ControlFlow<Self::Break> {
        if let Expr::Function(func) = expr {
            self.check_function(func);
            if self.violation.is_some() {
                return ControlFlow::Break(());
            }
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_table_factor(&mut self, factor: &TableFactor) -> ControlFlow<Self::Break> {
        if let Err(HardeningError::SqlViolation(msg)) = validate_table_factor(factor) {
            self.violation = Some(msg);
            return ControlFlow::Break(());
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

impl SqlAllowlistVisitor {
    fn check_function(&mut self, func: &Function) {
        if func.name.0.len() != 1 {
            self.violation = Some(format!(
                "schema-qualified SQL function '{}' is forbidden",
                func.name
            ));
            return;
        }
        let base_name = func.name.to_string().to_lowercase();
        let trimmed = base_name.trim_matches('"');
        if !ALLOWED_SQL_FUNCTIONS.contains(&trimmed) {
            self.violation = Some(format!(
                "SQL function '{trimmed}' is not in ALLOWED_SQL_FUNCTIONS"
            ));
        }
    }
}

/// SSRF & Domain Allowlist guard.
///
/// Enforces `https://`, blocks embedded credentials, loopback (`127.0.0.1`, `::1`, `localhost`),
/// cloud metadata (`169.254.169.254`), RFC1918 private ranges, IPv6 ULA/link-local, and
/// any domain not explicitly listed in `allowed_domains`.
///
/// Note: does not prevent DNS rebinding or network MITM after URL validation.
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
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || a == 0
        || (a == 100 && (64..=127).contains(&b))
}

fn is_forbidden_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_forbidden_ipv4(v4);
    }
    let segs = ip.segments();
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (segs[0] & 0xfe00) == 0xfc00
        || (segs[0] & 0xffc0) == 0xfe80
}

/// Exact-argv Command Guard: rejects free-form command strings and permits ONLY exact
/// element-for-element matches against `allowed_argv`.
///
/// Binary names (`argv[0]`) may not contain path separators (`/` or `\`).
pub fn validate_command_argv(
    argv: &[String],
    allowed_argv: &[Vec<String>],
) -> Result<(), HardeningError> {
    if argv.is_empty() {
        return Err(HardeningError::CommandViolation("empty argv array".into()));
    }
    if allowed_argv.is_empty() {
        return Err(HardeningError::CommandViolation(
            "no allowed_argv entries configured (fail-closed)".into(),
        ));
    }

    let binary = &argv[0];
    if binary.is_empty() || binary.contains('/') || binary.contains('\\') {
        return Err(HardeningError::CommandViolation(
            "binary name must not be empty or contain path separators".into(),
        ));
    }

    for part in argv {
        if part.chars().any(|c| matches!(c, '\0' | '\r' | '\n')) {
            return Err(HardeningError::CommandViolation(
                "control character forbidden in argv element".into(),
            ));
        }
    }

    let matched = allowed_argv.iter().any(|allowed| {
        !allowed.is_empty()
            && !allowed[0].contains('/')
            && !allowed[0].contains('\\')
            && allowed == argv
    });

    if !matched {
        return Err(HardeningError::CommandViolation(format!(
            "argv for '{binary}' does not match any exact allowed_argv entry"
        )));
    }

    Ok(())
}
