//! Wire exchange parsing, physical request parameter extraction, and error-oracle helpers.

use std::collections::BTreeMap;

use holmes_kernel::{
    CaseState, CaseStore, EndpointObservation, FiveDimOperationKey, normalize_web_origin_url,
};
use serde_json::Value;
use url::Url;

use super::{ExercisedWireAxis, ParsedWireExchange};

pub(super) fn push_unique_axis(out: &mut Vec<ExercisedWireAxis>, candidate: ExercisedWireAxis) {
    if !out.contains(&candidate) {
        out.push(candidate);
    }
}

pub(super) fn load_wire_exchange(
    store: &CaseStore,
    state: &CaseState,
    in_session: bool,
    obs: &EndpointObservation,
    fallback_art_hash: Option<String>,
) -> ParsedWireExchange {
    let art_hash = obs.artifact_hash.clone().or(fallback_art_hash);
    let op_key = FiveDimOperationKey::from_observation(obs, state.credential_epoch);
    let op_surface = op_key.surface_label();
    let default_url = format!(
        "{}{}",
        normalize_web_origin_url(&obs.origin).unwrap_or_else(|| obs.origin.trim().to_string()),
        obs.path
    );

    let mut url = default_url;
    let mut req_headers: BTreeMap<String, String> = BTreeMap::new();
    for h in &obs.req_header_names {
        req_headers.insert(h.trim().to_ascii_lowercase(), String::new());
    }
    let mut req_body = String::new();
    let mut req_content_type: Option<String> = None;
    let mut resp_headers: BTreeMap<String, String> = BTreeMap::new();
    let mut resp_set_cookies: Vec<String> = Vec::new();
    let mut resp_body = String::new();

    if let Some(ref h) = art_hash
        && let Ok(bytes) = store.read_artifact(h)
        && let Ok(val) = serde_json::from_slice::<Value>(&bytes)
    {
        if let Some(req_obj) = val.get("request").and_then(Value::as_object) {
            if let Some(u) = req_obj
                .get("url")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                url = u.to_string();
            }
            if let Some(hm) = req_obj.get("headers").and_then(Value::as_object) {
                for (k, v) in hm {
                    let kl = k.trim().to_ascii_lowercase();
                    let vs = v.as_str().unwrap_or("").to_string();
                    if kl == "content-type" && !vs.trim().is_empty() {
                        req_content_type = Some(
                            vs.split(';')
                                .next()
                                .unwrap_or(&vs)
                                .trim()
                                .to_ascii_lowercase(),
                        );
                    }
                    req_headers.insert(kl, vs);
                }
            }
            if let Some(b) = req_obj
                .get("body")
                .and_then(Value::as_str)
                .or_else(|| req_obj.get("body_preview").and_then(Value::as_str))
            {
                req_body = b.to_string();
            }
        }
        if let Some(resp_obj) = val.get("response").and_then(Value::as_object) {
            if let Some(hm) = resp_obj.get("headers").and_then(Value::as_object) {
                for (k, v) in hm {
                    resp_headers.insert(
                        k.trim().to_ascii_lowercase(),
                        v.as_str().unwrap_or("").to_string(),
                    );
                }
            }
            if let Some(arr) = resp_obj.get("set_cookies").and_then(Value::as_array) {
                for sc in arr {
                    if let Some(s) = sc.as_str() {
                        resp_set_cookies.push(s.to_string());
                    }
                }
            }
            let is_bin = resp_obj
                .get("is_binary")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !is_bin
                && let Some(b) = resp_obj
                    .get("body")
                    .and_then(Value::as_str)
                    .or_else(|| resp_obj.get("body_preview").and_then(Value::as_str))
            {
                resp_body = b.to_string();
            }
        }
    }

    ParsedWireExchange {
        in_session,
        obs: obs.clone(),
        op_key,
        op_surface,
        artifact_hash: art_hash,
        url,
        req_headers,
        req_body,
        req_content_type,
        resp_headers,
        resp_set_cookies,
        resp_body,
    }
}

pub(super) fn extract_request_kv_pairs(url_raw: &str, req_body: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Ok(parsed) = Url::parse(url_raw) {
        for (qk, qv) in parsed.query_pairs() {
            if out.len() >= 128 {
                break;
            }
            out.push((qk.into_owned(), qv.into_owned()));
        }
    }
    let trimmed = req_body.trim();
    if (trimmed.starts_with('{') || trimmed.starts_with('['))
        && trimmed.len() <= 256 * 1024
        && let Ok(val) = serde_json::from_str::<Value>(trimmed)
    {
        fn walk_kv(
            val: &Value,
            prefix: Option<&str>,
            depth: usize,
            out: &mut Vec<(String, String)>,
        ) {
            if depth > 6 || out.len() >= 128 {
                return;
            }
            match val {
                Value::Object(map) => {
                    for (k, v) in map {
                        match v {
                            Value::String(s) => out.push((k.clone(), s.clone())),
                            Value::Number(n) => out.push((k.clone(), n.to_string())),
                            Value::Object(_) | Value::Array(_) => {
                                walk_kv(v, Some(k), depth + 1, out);
                            }
                            _ => {}
                        }
                    }
                }
                Value::Array(arr) => {
                    for item in arr.iter().take(16) {
                        match item {
                            Value::String(s) => {
                                out.push((prefix.unwrap_or("item").to_string(), s.clone()))
                            }
                            Value::Number(n) => {
                                out.push((prefix.unwrap_or("item").to_string(), n.to_string()))
                            }
                            Value::Object(_) => walk_kv(item, prefix, depth + 1, out),
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
        walk_kv(&val, None, 0, &mut out);
    } else if !trimmed.is_empty() && trimmed.contains('=') && !trimmed.contains('\n') {
        for (fk, fv) in url::form_urlencoded::parse(trimmed.as_bytes()).take(64) {
            out.push((fk.into_owned(), fv.into_owned()));
        }
    }
    out
}

pub(super) fn is_override_or_spoof_header(hk_lc: &str) -> bool {
    matches!(
        hk_lc,
        "origin"
            | "x-forwarded-for"
            | "x-real-ip"
            | "x-client-ip"
            | "true-client-ip"
            | "cf-connecting-ip"
            | "x-forwarded-host"
            | "x-forwarded-proto"
            | "x-original-url"
            | "x-rewrite-url"
            | "x-http-method-override"
            | "x-method-override"
            | "x-custom-ip-authorization"
    )
}

/// 0-token signature matcher for SQL / Postgres / MySQL / SQLite / Oracle / MSSQL / Mongo / ORM
/// and backend exception stack traces in non-static `on_wire` responses.
pub fn detect_error_oracle_signature(resp_body: &str) -> Option<&'static str> {
    if resp_body.is_empty() {
        return None;
    }
    let sample = &resp_body[..resp_body.floor_char_boundary(resp_body.len().min(65_536))];
    let lc = sample.to_ascii_lowercase();

    let patterns: &[(&str, &'static str)] = &[
        ("you have an error in your sql syntax", "mysql_sql_syntax"),
        (
            "check the manual that corresponds to your mysql",
            "mysql_sql_syntax",
        ),
        (
            "check the manual that corresponds to your mariadb",
            "mariadb_sql_syntax",
        ),
        ("pg::syntaxerror", "postgres_sql_error"),
        ("psqlexception", "postgres_sql_error"),
        ("syntax error at or near", "postgres_sql_error"),
        (
            "unterminated quoted string at or near",
            "postgres_sql_error",
        ),
        ("invalid input syntax for type", "postgres_sql_error"),
        ("sqlite_error", "sqlite_sql_error"),
        ("sqlite3.operationalerror", "sqlite_sql_error"),
        ("ora-00933", "oracle_sql_error"),
        ("ora-01756", "oracle_sql_error"),
        ("ora-00904", "oracle_sql_error"),
        ("quoted string not properly terminated", "oracle_sql_error"),
        (
            "unclosed quotation mark after the character string",
            "mssql_sql_error",
        ),
        (
            "microsoft ole db provider for sql server",
            "mssql_sql_error",
        ),
        ("sqlclient.sqlexception", "mssql_sql_error"),
        ("mongoservererror", "mongodb_error"),
        ("mongoerror:", "mongodb_error"),
        ("org.hibernate.exception", "java_orm_sql_error"),
        ("jdbcexceptionreporter", "java_orm_sql_error"),
        ("badsqlgrammarexception", "java_orm_sql_error"),
        ("org.apache.ibatis.exceptions", "mybatis_sql_error"),
        ("mybatissystemexception", "mybatis_sql_error"),
        ("sequelizedatabaseerror", "sequelize_sql_error"),
        ("prismaclientknownrequesterror", "prisma_orm_error"),
        ("prismaclientvalidationerror", "prisma_orm_error"),
        ("queryfailederror:", "typeorm_sql_error"),
        ("django.db.utils.programmingerror", "django_sql_error"),
        ("django.db.utils.operationalerror", "django_sql_error"),
        ("sqlalchemy.exc.", "sqlalchemy_sql_error"),
        ("sqlstate[", "sqlstate_sql_error"),
        ("pdoexception", "php_pdo_sql_error"),
        ("illuminate\\database\\queryexception", "laravel_sql_error"),
        ("activerecord::statementinvalid", "rails_sql_error"),
        ("traceback (most recent call last):", "python_traceback"),
        ("exception in thread \"", "java_stacktrace"),
        ("fatal error: uncaught ", "php_fatal_stacktrace"),
        ("system.nullreferenceexception:", "dotnet_stacktrace"),
    ];
    for &(needle, sig) in patterns {
        if lc.contains(needle) {
            return Some(sig);
        }
    }
    if (sample.contains("\n\tat ") || sample.contains("\r\n\tat ")) && sample.contains(".java:") {
        return Some("java_stacktrace");
    }
    if sample.contains("goroutine ") && (sample.contains("panic:") || sample.contains(".go:")) {
        return Some("go_panic_stacktrace");
    }
    if (sample.contains("ReferenceError:")
        || sample.contains("TypeError:")
        || sample.contains("SyntaxError:"))
        && sample.contains("\n    at ")
    {
        return Some("node_stacktrace");
    }
    None
}
