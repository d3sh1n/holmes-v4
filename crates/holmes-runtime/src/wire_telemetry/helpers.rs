//! Wire exchange parsing, payload flavor classification, and error-oracle helpers.

use std::collections::{BTreeMap, BTreeSet};

use holmes_kernel::{
    CaseState, CaseStore, EndpointObservation, FiveDimOperationKey, RequiredAxis,
    normalize_web_origin_url,
};
use serde_json::Value;
use url::Url;

use super::{ExercisedWireAxis, InjectionPayloadFlavor, ParsedWireExchange};

pub(super) fn clip_str(s: &str, max_bytes: usize) -> String {
    let trimmed = s.trim();
    if trimmed.len() <= max_bytes {
        trimmed.to_string()
    } else {
        trimmed[..trimmed.floor_char_boundary(max_bytes)].to_string()
    }
}

fn required_axis_slug(axis: RequiredAxis) -> &'static str {
    match axis {
        RequiredAxis::AuthzCrossRole => "authz_cross_role",
        RequiredAxis::ParamErrorOracle => "param_error_oracle",
        RequiredAxis::InputInjectionOrTraversal => "input_injection_or_traversal",
        RequiredAxis::OutboundUrlFetch => "outbound_url_fetch",
        RequiredAxis::MassAssignmentEcho => "mass_assignment_echo",
        RequiredAxis::NumericSignBoundary => "numeric_sign_boundary",
        RequiredAxis::TokenOrCryptoIntegrity => "token_or_crypto_integrity",
    }
}

pub(super) fn format_axes_bracket_tag(axes: &BTreeSet<RequiredAxis>) -> String {
    if axes.is_empty() {
        return String::new();
    }
    let joined: Vec<&'static str> = axes.iter().copied().map(required_axis_slug).collect();
    format!("axes:{}", joined.join(","))
}

pub(super) fn build_footprint_reason(axes_tag: &str, summary: &str) -> String {
    let clean_sum = summary
        .trim()
        .strip_prefix("[kernel-footprint]")
        .map(str::trim)
        .unwrap_or_else(|| summary.trim());
    let full = if axes_tag.is_empty() {
        format!("[kernel-footprint] {clean_sum}")
    } else {
        format!("[kernel-footprint {axes_tag}] {clean_sum}")
    };
    clip_str(&full, holmes_kernel::MAX_SUMMARY_BYTES)
}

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

pub(super) fn collect_json_object_keys(val: &Value, depth: usize, out: &mut BTreeSet<String>) {
    if depth > 4 || out.len() >= 128 {
        return;
    }
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                out.insert(k.trim().to_ascii_lowercase());
                collect_json_object_keys(v, depth + 1, out);
            }
        }
        Value::Array(arr) => {
            for item in arr.iter().take(4) {
                collect_json_object_keys(item, depth + 1, out);
            }
        }
        _ => {}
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

pub(super) fn is_numeric_sign_or_zero_probe(key_lc: &str, raw_val: &str) -> bool {
    let vt = raw_val.trim();
    let Ok(num) = vt.parse::<f64>() else {
        return false;
    };
    if !num.is_finite() || num < 0.0 {
        return true;
    }
    if num == 0.0 {
        return [
            "amount", "price", "qty", "quantity", "count", "fee", "rate", "discount", "balance",
            "credit", "points", "quota", "total", "refund", "transfer", "withdraw", "pay", "num",
        ]
        .iter()
        .any(|kw| key_lc.contains(kw));
    }
    false
}

pub(super) fn looks_like_outbound_url_value(
    key_lc: &str,
    raw_val: &str,
    internal_candidates: &BTreeSet<String>,
) -> bool {
    let vt = raw_val.trim();
    if vt.is_empty() || vt.len() > 1024 {
        return false;
    }
    let v_lc = vt.to_ascii_lowercase();
    let is_url_scheme = v_lc.starts_with("http://")
        || v_lc.starts_with("https://")
        || v_lc.starts_with("file://")
        || v_lc.starts_with("gopher://")
        || v_lc.starts_with("dict://");
    if is_url_scheme {
        let key_is_url_sink = [
            "url", "uri", "avatar", "webhook", "callback", "fetch", "import", "proxy", "endpoint",
            "target", "dest", "redirect", "src", "image", "icon", "link",
        ]
        .iter()
        .any(|kw| key_lc.contains(kw));
        let targets_internal = v_lc.contains("127.0.0.1")
            || v_lc.contains("localhost")
            || v_lc.contains("169.254.169.254")
            || v_lc.contains(".internal")
            || v_lc.contains(".local")
            || internal_candidates
                .iter()
                .any(|c| vt.eq_ignore_ascii_case(c));
        return key_is_url_sink || targets_internal;
    }
    false
}

pub(super) fn response_looks_like_ssrf_leak(resp_body: &str) -> bool {
    let lc = resp_body.to_ascii_lowercase();
    lc.contains("ami-id")
        || lc.contains("instance-id")
        || lc.contains("iam/security-credentials")
        || lc.contains("computeMetadata")
        || lc.contains("root:x:0:0:")
}

pub(super) fn classify_injection_or_traversal_payload(
    raw_val: &str,
) -> BTreeSet<InjectionPayloadFlavor> {
    let mut out = BTreeSet::new();
    let vt = raw_val.trim();
    if vt.is_empty() {
        return out;
    }
    let lc = vt.to_ascii_lowercase();
    if vt.contains('\'')
        || lc.contains(" or 1=1")
        || lc.contains(" and 1=1")
        || lc.contains(" and 1=2")
        || lc.contains("union select")
        || lc.contains("pg_sleep(")
        || lc.contains("sleep(")
        || lc.contains("waitfor delay")
    {
        out.insert(InjectionPayloadFlavor::Sql);
    }
    if vt.contains("../")
        || vt.contains("..\\")
        || lc.contains("%2e%2e")
        || lc.contains("/etc/passwd")
        || lc.contains("win.ini")
    {
        out.insert(InjectionPayloadFlavor::PathTraversal);
    }
    if lc.contains("<script")
        || lc.contains("onerror=")
        || lc.contains("onload=")
        || lc.contains("javascript:")
        || lc.contains("<svg")
    {
        out.insert(InjectionPayloadFlavor::Xss);
    }
    if vt.contains("$(")
        || vt.contains('`')
        || lc.contains(";id")
        || lc.contains("|id")
        || lc.contains("&&id")
        || lc.contains(";whoami")
        || lc.contains("|whoami")
    {
        out.insert(InjectionPayloadFlavor::Cmdi);
    }
    out
}

pub(super) fn response_manifests_injection_flavor(
    flavor: InjectionPayloadFlavor,
    payload: &str,
    resp_body: &str,
    has_error_oracle: bool,
) -> bool {
    let lc = resp_body.to_ascii_lowercase();
    match flavor {
        InjectionPayloadFlavor::Sql => has_error_oracle,
        InjectionPayloadFlavor::PathTraversal => {
            lc.contains("root:x:0:0:")
                || lc.contains("[extensions]")
                || lc.contains("-----begin rsa private key-----")
        }
        InjectionPayloadFlavor::Xss => {
            let p_trim = payload.trim();
            p_trim.len() >= 6
                && (p_trim.contains('<') || p_trim.contains('>'))
                && resp_body.contains(p_trim)
        }
        InjectionPayloadFlavor::Cmdi => lc.contains("uid=") && lc.contains("gid="),
    }
}

pub(super) fn is_privileged_mass_assignment_key(key_lc: &str) -> bool {
    matches!(
        key_lc,
        "role"
            | "roles"
            | "is_admin"
            | "isadmin"
            | "admin"
            | "is_superuser"
            | "superuser"
            | "is_staff"
            | "permissions"
            | "privilege"
            | "privileges"
            | "role_id"
            | "roleid"
            | "access_level"
            | "tier"
            | "balance"
            | "credit"
            | "credits"
            | "verified"
            | "is_verified"
            | "approved"
    )
}

pub(super) fn is_state_or_ownership_echo_key(key_lc: &str) -> bool {
    is_privileged_mass_assignment_key(key_lc)
        || matches!(
            key_lc,
            "owner"
                | "owner_id"
                | "ownerid"
                | "user_id"
                | "userid"
                | "tenant_id"
                | "tenantid"
                | "org_id"
                | "orgid"
                | "status"
                | "state"
                | "discount_rate"
                | "fee_rate"
        )
}

pub(super) fn response_reflects_privileged_key_acceptance(
    req_body: &str,
    resp_body: &str,
    key: &str,
) -> bool {
    let Ok(req_json) = serde_json::from_str::<Value>(req_body.trim()) else {
        return false;
    };
    let Ok(resp_json) = serde_json::from_str::<Value>(resp_body.trim()) else {
        return false;
    };
    let Some(sent_val) = req_json.get(key) else {
        return false;
    };
    fn find_matching_kv(val: &Value, key: &str, expected: &Value, depth: usize) -> bool {
        if depth > 4 {
            return false;
        }
        let Some(map) = val.as_object() else {
            return false;
        };
        if let Some(got) = map.get(key)
            && got == expected
        {
            return true;
        }
        map.values()
            .any(|sub| find_matching_kv(sub, key, expected, depth + 1))
    }
    find_matching_kv(&resp_json, key, sent_val, 0)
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
