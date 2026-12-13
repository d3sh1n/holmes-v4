use super::FrontendApiContract;
use crate::tools::clip_utf8_bytes;
use holmes_kernel::endpoint_path_template;
use holmes_runtime::RuntimeBroker;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn load_http_artifact_body(
    broker: &RuntimeBroker,
    artifact_hash: &str,
    max_bytes: usize,
) -> Option<String> {
    let raw = broker.store().read_artifact(artifact_hash).ok()?;
    let val: Value = serde_json::from_slice(&raw).ok()?;
    let body = val.pointer("/response/body")?.as_str()?;
    Some(clip_utf8_bytes(body, max_bytes))
}

pub(super) fn normalize_discovered_route(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 240 {
        return None;
    }
    // Strip leading template base URL interpolation `${API_URL}/v1/...` -> `/v1/...`
    let after_base = if let Some(rest) = trimmed.strip_prefix("${") {
        let close = rest.find('}')?;
        &rest[close + 1..]
    } else if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        // Handle literal URL paths like `http://127.0.0.1:3333/v1/projects/${id}`
        let scheme_end = trimmed.find("://")? + 3;
        let slash = trimmed[scheme_end..].find('/')?;
        &trimmed[scheme_end + slash..]
    } else {
        trimmed
    };
    let no_query = after_base
        .split(['?', '#'])
        .next()
        .unwrap_or(after_base)
        .trim();
    if !no_query.starts_with('/') || no_query.starts_with("//") || no_query.len() < 2 {
        return None;
    }
    // Replace `${expr}` interpolations with `{id}` so template routes match on-wire paths.
    let mut normalized = String::with_capacity(no_query.len());
    let mut cursor = 0usize;
    while cursor < no_query.len() {
        if no_query[cursor..].starts_with("${") {
            if let Some(end) = no_query[cursor + 2..].find('}') {
                normalized.push_str("{id}");
                cursor += 2 + end + 1;
                continue;
            }
            return None;
        }
        let ch = no_query[cursor..].chars().next()?;
        if ch.is_whitespace() || matches!(ch, '"' | '\'' | '`' | '<' | '>' | '\\') {
            return None;
        }
        normalized.push(ch);
        cursor += ch.len_utf8();
    }
    let clean = if normalized.len() > 1 {
        normalized.trim_end_matches('/').to_string()
    } else {
        normalized
    };
    if clean.len() < 2
        || clean.len() > 200
        || holmes_kernel::is_static_asset_path(&clean)
        || clean.ends_with(".map")
        || clean.starts_with("/_next/")
    {
        return None;
    }
    Some(clean)
}

pub(super) fn harvest_payload_hints(
    window: &str,
    body_keys: &mut BTreeSet<String>,
    enum_hints: &mut BTreeSet<String>,
) {
    const SKIP_KEYS: &[&str] = &[
        "method",
        "headers",
        "credentials",
        "mode",
        "cache",
        "signal",
        "redirect",
        "referrer",
        "body",
        "json",
        "params",
        "data",
        "timeout",
        "url",
        "path",
        "endpoint",
        "Authorization",
        "authorization",
        "Accept",
        "accept",
        "return",
        "const",
        "let",
        "var",
        "true",
        "false",
        "null",
        "undefined",
        "await",
        "async",
        "function",
        "try",
        "catch",
        "if",
        "else",
        "new",
        "typeof",
        "void",
        "JSON",
        "stringify",
        "console",
        "error",
        "window",
        "localStorage",
    ];
    let Some(obj_start) = window.find('{') else {
        return;
    };
    let slice = &window[obj_start..];
    // Find balanced first object or cap at slice end.
    let mut depth = 0i32;
    let mut obj_end = slice.len();
    for (idx, ch) in slice.char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth <= 0 {
                    obj_end = idx + 1;
                    break;
                }
            }
            _ => {}
        }
    }
    let obj = &slice[..obj_end];
    let enum_re = regex::Regex::new(
        r#"["']?([a-zA-Z_][a-zA-Z0-9_]{1,32})["']?\s*:\s*["']([a-zA-Z0-9_.\-]{1,32})["']"#,
    )
    .unwrap();
    let key_re =
        regex::Regex::new(r#"(?:[{,]\s*)["']?([a-zA-Z_][a-zA-Z0-9_]{1,32})["']?\s*(?::|,|\})"#)
            .unwrap();
    for cap in enum_re.captures_iter(obj) {
        if let (Some(k), Some(v)) = (
            cap.get(1).map(|m| m.as_str()),
            cap.get(2).map(|m| m.as_str()),
        ) && !SKIP_KEYS.contains(&k)
            && !v.starts_with("application/")
            && !v.starts_with("text/")
            && !v.eq_ignore_ascii_case("GET")
            && !v.eq_ignore_ascii_case("POST")
            && !v.eq_ignore_ascii_case("PUT")
            && !v.eq_ignore_ascii_case("PATCH")
            && !v.eq_ignore_ascii_case("DELETE")
        {
            if body_keys.len() < 16 {
                body_keys.insert(k.to_string());
            }
            if enum_hints.len() < 12 {
                enum_hints.insert(format!("{k}=\"{v}\""));
            }
        }
    }
    for cap in key_re.captures_iter(obj) {
        if let Some(k) = cap.get(1).map(|m| m.as_str())
            && !SKIP_KEYS.contains(&k)
            && body_keys.len() < 16
        {
            body_keys.insert(k.to_string());
        }
    }
}

/// Extract declared API base origins (`BASE_URL`, `VITE_API_BASE`, `NEXT_PUBLIC_API_URL`,
/// `baseURL: "https://..."`, etc.) from JS/SourceMap text for context-aware origin binding (`#87`).
pub(crate) fn extract_declared_api_base_origins(
    corpus: &str,
) -> (BTreeMap<String, String>, Vec<String>) {
    let assign_re = regex::Regex::new(
        r#"(?i)\b([a-zA-Z0-9_$]*(?:BASE_?URL|API_?(?:URL|BASE|HOST|ORIGIN|ROOT|ENDPOINT)|BACKEND_?(?:URL|HOST|ORIGIN)|SERVER_?URL)[a-zA-Z0-9_$]*)\s*[:=]\s*["'`](https?://[^/"'`\s]+(?:/[^"'`\s]*)?)["'`]"#,
    )
    .unwrap();
    let prop_re = regex::Regex::new(
        r#"(?i)\b(?:baseURL|baseUrl|apiBase|apiUrl|apiOrigin|backendUrl)\s*:\s*["'`](https?://[^/"'`\s]+(?:/[^"'`\s]*)?)["'`]"#,
    )
    .unwrap();

    let mut var_map = BTreeMap::new();
    let mut unique_origins = Vec::new();
    let mut push_orig = |raw_u: &str, var_name: Option<&str>| {
        if let Some(norm) = holmes_kernel::normalize_web_origin_url(raw_u) {
            if let Some(vn) = var_name {
                var_map.insert(vn.to_string(), norm.clone());
            }
            if !unique_origins.contains(&norm) && unique_origins.len() < 8 {
                unique_origins.push(norm);
            }
        }
    };
    for cap in assign_re.captures_iter(corpus) {
        if let (Some(v), Some(u)) = (cap.get(1), cap.get(2)) {
            push_orig(u.as_str(), Some(v.as_str()));
        }
    }
    for cap in prop_re.captures_iter(corpus) {
        if let Some(u) = cap.get(1) {
            push_orig(u.as_str(), None);
        }
    }
    (var_map, unique_origins)
}

/// Extract bounded call-site context windows around `fetch(`, `axios`, `.get/.post/.put/.patch/.delete(`,
/// `baseURL`, and `/api/` / `/v1/` anchors so the Worker LLM can inspect unconventional wrappers
/// directly from `web_surface_probe` without extra LLM calls (`#87` Item 4.3).
pub(crate) fn extract_api_anchor_windows(corpus: &str) -> Vec<Value> {
    let anchor_re = regex::Regex::new(
        r#"(?i)(?:\b(?:fetch|axios|apiFetch|useSWRMutation|useMutation|baseURL)\b|\b[A-Z0-9_]*(?:API_BASE|API_URL|BACKEND_URL)[A-Z0-9_]*\b|\.(?:get|post|put|patch|delete|request)\s*\(\s*["'`]|["'`]/(?:api|v1|v2|v3|graphql)/)"#,
    )
    .unwrap();
    let mut windows = Vec::new();
    let mut next_min_pos = 0usize;
    let mut total_bytes = 0usize;

    for m in anchor_re.find_iter(corpus) {
        if windows.len() >= 24 || total_bytes >= 4096 {
            break;
        }
        if m.start() < next_min_pos {
            continue;
        }
        let mut start = m.start().saturating_sub(60);
        while start > 0 && !corpus.is_char_boundary(start) {
            start -= 1;
        }
        let mut end = (m.end() + 180).min(corpus.len());
        while end > m.end() && !corpus.is_char_boundary(end) {
            end -= 1;
        }
        let raw_win = &corpus[start..end];
        if raw_win.contains("sourceMappingURL=data:") || raw_win.contains("node_modules/") {
            continue;
        }
        let compact: String = raw_win.split_whitespace().collect::<Vec<_>>().join(" ");
        let clipped = clip_utf8_bytes(&compact, 240);
        if clipped.len() < 8 {
            continue;
        }
        total_bytes += clipped.len();
        next_min_pos = end;
        windows.push(json!({
            "anchor": m.as_str(),
            "snippet": clipped,
        }));
    }
    windows
}

/// Positive HTTP-client wrapper identifier matcher (`v4.2.2` `P4.1` — zero negative blacklists):
/// Returns `true` strictly for known HTTP client callees (`fetcher`, `apiFetch`, `axios`,
/// `request`, `ky`, `got`, `superagent`, `$http`, `httpClient`, `apiClient`) or client instances
/// whose terminal identifier ends with `Api`, `Client` (excluding React Query cache `queryClient`),
/// `Http`, or `Fetcher`.
pub(crate) fn is_positive_http_client_identifier(raw_ident: &str) -> bool {
    let trimmed = raw_ident
        .trim()
        .trim_end_matches('.')
        .rsplit('.')
        .next()
        .unwrap_or("")
        .trim();
    if trimmed.is_empty() {
        return false;
    }
    let lc = trimmed.to_ascii_lowercase();
    if lc == "fetch" || lc == "queryclient" {
        return false;
    }
    if matches!(
        lc.as_str(),
        "fetcher"
            | "apifetch"
            | "axios"
            | "request"
            | "ky"
            | "got"
            | "superagent"
            | "$http"
            | "http"
            | "api"
            | "httpclient"
            | "apiclient"
            | "restclient"
            | "fetchclient"
    ) {
        return true;
    }
    trimmed.ends_with("Api")
        || trimmed.ends_with("API")
        || trimmed.ends_with("Client")
        || trimmed.ends_with("Http")
        || trimmed.ends_with("HTTP")
        || trimmed.ends_with("Fetcher")
        || lc.ends_with("_api")
        || lc.ends_with("_client")
        || lc.ends_with("_http")
        || lc.ends_with("_fetcher")
}

/// Deterministically extract concrete `(HTTP method, normalized route, target_origin, body_keys, enum_hints)`
/// API contracts from frontend JS bundles and decoded inline SourceMaps (`#85`, `#87`).
pub(crate) fn extract_frontend_api_contracts(corpus: &str) -> Vec<FrontendApiContract> {
    let (var_origins, global_base_origins) = extract_declared_api_base_origins(corpus);
    let local_base_re = regex::Regex::new(
        r#"(?i)\b(?:baseURL|baseUrl|apiBase|apiUrl|BASE_URL|API_URL)\s*[:=]\s*["'`](https?://[^/"'`\s]+)"#,
    )
    .unwrap();

    // 1. `<receiver>.get/.post/.put/.patch/.delete("/route" | `/route/${id}` | "/route/".concat(id))`
    let helper_re = regex::Regex::new(
        r#"(?i)([a-zA-Z_$][a-zA-Z0-9_$.]{0,48})\s*\.\s*(get|post|put|patch|delete)\s*\(\s*["'`]((?:/|\$\{[^}`"'\s]{1,40}\}/|https?://[^/"'`\s]+/)[^"'`\s?#]{1,180})["'`](\s*\.concat\s*\([^)]{1,80}\))?"#,
    )
    .unwrap();
    // 2. `fetch/fetcher/apiFetch/request/*Client/*Fetcher("/route", { ... })` and 1-arg default `GET` (`v4.2.3` `P1.8`)
    let fetch_re = regex::Regex::new(
        r#"(?i)\b([a-zA-Z_$][a-zA-Z0-9_$]{0,40})\s*\(\s*["'`]((?:/|\$\{[^}`"'\s]{1,40}\}/|https?://[^/"'`\s]+/)[^"'`\s?#]{1,180})["'`]\s*,\s*\{"#,
    )
    .unwrap();
    let fetch_1arg_re = regex::Regex::new(
        r#"(?i)\b([a-zA-Z_$][a-zA-Z0-9_$]{0,40})\s*\(\s*["'`]((?:/|\$\{[^}`"'\s]{1,40}\}/|https?://[^/"'`\s]+/)[^"'`\s?#]{1,180})["'`]\s*\)"#,
    )
    .unwrap();
    let method_prop_re =
        regex::Regex::new(r#"(?i)\bmethod\s*:\s*["'`](GET|POST|PUT|PATCH|DELETE)["'`]"#).unwrap();
    // 3. Config object `{ method: "DELETE", url: "/v1/projects/${id}" }` and reversed order
    let obj_m_u_re = regex::Regex::new(
        r#"(?i)\bmethod\s*:\s*["'`](GET|POST|PUT|PATCH|DELETE)["'`][^}]{0,200}?\b(?:url|path|endpoint)\s*:\s*["'`]((?:/|\$\{[^}`"'\s]{1,40}\}/|https?://[^/"'`\s]+/)[^"'`\s?#]{1,180})["'`]"#,
    )
    .unwrap();
    let obj_u_m_re = regex::Regex::new(
        r#"(?i)\b(?:url|path|endpoint)\s*:\s*["'`]((?:/|\$\{[^}`"'\s]{1,40}\}/|https?://[^/"'`\s]+/)[^"'`\s?#]{1,180})["'`][^}]{0,200}?\bmethod\s*:\s*["'`](GET|POST|PUT|PATCH|DELETE)["'`]"#,
    )
    .unwrap();
    // 4. Callback/hook style (React SWR `useSWRMutation` / `useProjectMutation` / React-Query)
    let callback_re = regex::Regex::new(
        r#"(?i)["'`]((?:/|\$\{[^}`"'\s]{1,40}\}/|https?://[^/"'`\s]+/)[^"'`\s?#]{1,180})["'`](\s*\.concat\s*\([^)]{1,80}\))?\s*,\s*([a-zA-Z0-9_$.]{1,40})\.(get|post|put|patch|delete)\b"#,
    )
    .unwrap();

    let infer_origin = |match_start: usize,
                        route_raw: &str,
                        norm_path: &str,
                        uses_client_wrapper: bool|
     -> Option<String> {
        let trimmed = route_raw.trim();
        if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            return holmes_kernel::normalize_web_origin_url(trimmed);
        }
        if let Some(rest) = trimmed.strip_prefix("${")
            && let Some(close) = rest.find('}')
        {
            let expr = rest[..close].trim();
            let ident = expr.rsplit('.').next().unwrap_or(expr);
            if let Some(orig) = var_origins.get(ident) {
                return Some(orig.clone());
            }
        }
        if norm_path.starts_with("/_next/") || norm_path.starts_with("/__nextjs") {
            return None;
        }
        if !uses_client_wrapper {
            return None;
        }
        let mut ctx_start = match_start.saturating_sub(320);
        while ctx_start > 0 && !corpus.is_char_boundary(ctx_start) {
            ctx_start -= 1;
        }
        let mut ctx_end = (match_start + 320).min(corpus.len());
        while ctx_end > match_start && !corpus.is_char_boundary(ctx_end) {
            ctx_end -= 1;
        }
        if let Some(cap) = local_base_re.captures(&corpus[ctx_start..ctx_end])
            && let Some(m) = cap.get(1)
            && let Some(norm) = holmes_kernel::normalize_web_origin_url(m.as_str())
        {
            return Some(norm);
        }
        if global_base_origins.len() == 1 {
            return Some(global_base_origins[0].clone());
        }
        None
    };

    let mut merged: BTreeMap<(String, String, Option<String>), FrontendApiContract> =
        BTreeMap::new();
    let mut record = |match_start: usize,
                      method_raw: &str,
                      route_raw: &str,
                      tail_window: &str,
                      uses_client_wrapper: bool| {
        let method = method_raw.to_ascii_uppercase();
        if !matches!(method.as_str(), "GET" | "POST" | "PUT" | "PATCH" | "DELETE") {
            return;
        }
        let Some(path) = normalize_discovered_route(route_raw) else {
            return;
        };
        let target_origin = infer_origin(match_start, route_raw, &path, uses_client_wrapper);
        let template = endpoint_path_template(&path);
        let key = (method.clone(), template, target_origin.clone());
        if merged.len() >= 128 && !merged.contains_key(&key) {
            return;
        }
        let entry = merged.entry(key).or_insert_with(|| FrontendApiContract {
            method: method.clone(),
            path,
            target_origin,
            uses_client_wrapper,
            body_keys: BTreeSet::new(),
            enum_hints: BTreeSet::new(),
        });
        entry.uses_client_wrapper |= uses_client_wrapper;
        if matches!(method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE") {
            harvest_payload_hints(tail_window, &mut entry.body_keys, &mut entry.enum_hints);
        }
    };

    let safe_tail = |start: usize, max_len: usize| -> &str {
        let end = (start + max_len).min(corpus.len());
        let mut clamped = end;
        while clamped > start && !corpus.is_char_boundary(clamped) {
            clamped -= 1;
        }
        &corpus[start..clamped]
    };

    for cap in helper_re.captures_iter(corpus) {
        if let (Some(full), Some(recv), Some(m), Some(r)) =
            (cap.get(0), cap.get(1), cap.get(2), cap.get(3))
        {
            let route = if cap.get(4).is_some() && r.as_str().ends_with('/') {
                format!("{}{{id}}", r.as_str())
            } else {
                r.as_str().to_string()
            };
            let is_wrapper = is_positive_http_client_identifier(recv.as_str());
            record(
                full.start(),
                m.as_str(),
                &route,
                safe_tail(full.end(), 360),
                is_wrapper,
            );
        }
    }
    for cap in fetch_re.captures_iter(corpus) {
        if let (Some(full), Some(callee), Some(r)) = (cap.get(0), cap.get(1), cap.get(2)) {
            let callee_str = callee.as_str();
            let is_fetch_or_wrapper = callee_str.eq_ignore_ascii_case("fetch")
                || is_positive_http_client_identifier(callee_str);
            if !is_fetch_or_wrapper {
                continue;
            }
            let raw_window = safe_tail(full.end().saturating_sub(1), 420);
            let mut depth = 0i32;
            let mut obj_end = raw_window.len();
            for (i, ch) in raw_window.char_indices() {
                if ch == '{' {
                    depth += 1;
                } else if ch == '}' {
                    depth -= 1;
                    if depth <= 0 {
                        obj_end = i + 1;
                        break;
                    }
                }
            }
            let opt_window = &raw_window[..obj_end];
            let m_str = method_prop_re
                .captures(opt_window)
                .and_then(|mc| mc.get(1).map(|m| m.as_str()))
                .unwrap_or("GET");
            let is_wrapper = is_positive_http_client_identifier(callee_str);
            record(full.start(), m_str, r.as_str(), opt_window, is_wrapper);
        }
    }
    for cap in fetch_1arg_re.captures_iter(corpus) {
        if let (Some(full), Some(callee), Some(r)) = (cap.get(0), cap.get(1), cap.get(2)) {
            let callee_str = callee.as_str();
            let is_fetch_or_wrapper = callee_str.eq_ignore_ascii_case("fetch")
                || is_positive_http_client_identifier(callee_str);
            if !is_fetch_or_wrapper {
                continue;
            }
            let is_wrapper = is_positive_http_client_identifier(callee_str);
            record(
                full.start(),
                "GET",
                r.as_str(),
                safe_tail(full.end(), 120),
                is_wrapper,
            );
        }
    }
    for cap in obj_m_u_re.captures_iter(corpus) {
        if let (Some(full), Some(m), Some(r)) = (cap.get(0), cap.get(1), cap.get(2)) {
            record(
                full.start(),
                m.as_str(),
                r.as_str(),
                safe_tail(full.start(), 360),
                true,
            );
        }
    }
    for cap in obj_u_m_re.captures_iter(corpus) {
        if let (Some(full), Some(r), Some(m)) = (cap.get(0), cap.get(1), cap.get(2)) {
            record(
                full.start(),
                m.as_str(),
                r.as_str(),
                safe_tail(full.start(), 360),
                true,
            );
        }
    }
    for cap in callback_re.captures_iter(corpus) {
        if let (Some(full), Some(r), Some(recv), Some(m)) =
            (cap.get(0), cap.get(1), cap.get(3), cap.get(4))
        {
            let route = if cap.get(2).is_some() && r.as_str().ends_with('/') {
                format!("{}{{id}}", r.as_str())
            } else {
                r.as_str().to_string()
            };
            let is_wrapper = is_positive_http_client_identifier(recv.as_str());
            record(
                full.start(),
                m.as_str(),
                &route,
                safe_tail(full.end(), 240),
                is_wrapper,
            );
        }
    }

    let mut out: Vec<FrontendApiContract> = merged.into_values().collect();
    out.sort_by(|a, b| {
        let rank = |m: &str| match m {
            "DELETE" => 0u8,
            "PATCH" | "PUT" => 1,
            "POST" => 2,
            _ => 3,
        };
        rank(&a.method)
            .cmp(&rank(&b.method))
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.target_origin.cmp(&b.target_origin))
    });
    out
}

pub(super) fn is_already_api_prefixed_route(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.starts_with("/api/")
        || lower == "/api"
        || lower.starts_with("/v1/")
        || lower == "/v1"
        || lower.starts_with("/v2/")
        || lower == "/v2"
        || lower.starts_with("/v3/")
        || lower == "/v3"
        || lower.starts_with("/auth/")
        || lower == "/auth"
        || lower.starts_with("/oauth/")
        || lower.starts_with("/sso/")
        || lower.starts_with("/webhooks/")
        || lower.starts_with("/_next/")
}

/// Expand prefix-less frontend business contracts (e.g. `DELETE /projects/{id}`) with detected
/// frontend API base prefixes (e.g. `/v1` -> `DELETE /v1/projects/{id}`), **appending** prefixed
/// variants while retaining original root-mounted routes such as `/graphql`, `/ws`, `/rpc` (`#86`, `#89`).
pub(crate) fn expand_contracts_with_api_prefixes(
    contracts: Vec<FrontendApiContract>,
    prefixes: &[String],
) -> Vec<FrontendApiContract> {
    if prefixes.is_empty() {
        return contracts;
    }
    let mut merged: BTreeMap<(String, String, Option<String>), FrontendApiContract> =
        BTreeMap::new();
    for c in &contracts {
        let orig_key = (
            c.method.clone(),
            endpoint_path_template(&c.path),
            c.target_origin.clone(),
        );
        if merged.len() < 192 || merged.contains_key(&orig_key) {
            let entry = merged.entry(orig_key).or_insert_with(|| c.clone());
            for k in &c.body_keys {
                entry.body_keys.insert(k.clone());
            }
            for h in &c.enum_hints {
                entry.enum_hints.insert(h.clone());
            }
        }
        if !c.uses_client_wrapper || is_already_api_prefixed_route(&c.path) {
            continue;
        }
        for prefix in prefixes {
            let joined = format!("{prefix}{}", c.path);
            let tmpl = endpoint_path_template(&joined);
            let key = (c.method.clone(), tmpl, c.target_origin.clone());
            if merged.len() >= 192 && !merged.contains_key(&key) {
                continue;
            }
            let entry = merged.entry(key).or_insert_with(|| FrontendApiContract {
                method: c.method.clone(),
                path: joined,
                target_origin: c.target_origin.clone(),
                uses_client_wrapper: true,
                body_keys: BTreeSet::new(),
                enum_hints: BTreeSet::new(),
            });
            for k in &c.body_keys {
                entry.body_keys.insert(k.clone());
            }
            for h in &c.enum_hints {
                entry.enum_hints.insert(h.clone());
            }
        }
    }
    let mut out: Vec<FrontendApiContract> = merged.into_values().collect();
    out.sort_by(|a, b| {
        let rank = |m: &str| match m {
            "DELETE" => 0u8,
            "PATCH" | "PUT" => 1,
            "POST" => 2,
            _ => 3,
        };
        rank(&a.method)
            .cmp(&rank(&b.method))
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.target_origin.cmp(&b.target_origin))
    });
    out
}

/// Extract Rule-7 anonymous public callsites (`fetch(...)` / `axios.<method>(...)`) targeting
/// discovered `/api/...` routes whose call options snippet contains no `Authorization`, `token`,
/// or `credentials: 'include'` / `withCredentials: true` markers.
pub(crate) fn extract_anonymous_public_js_callsites(corpus: &str) -> BTreeSet<String> {
    let call_re = regex::Regex::new(
        r#"(?i)\b(?:fetch|axios\.(?:get|post|put|patch|delete|request))\s*\(\s*["'`]((?:/|\$\{[^}`"'\s]{1,40}\}/|https?://[^/"'`\s]+/)[^"'`\s?#)]{1,180})["'`]"#,
    )
    .unwrap();
    let creds_include_re = regex::Regex::new(
        r#"(?i)\bcredentials\s*:\s*["'`](?:include|same-origin)["'`]|\bwithCredentials\s*:\s*(?:true|!0)\b"#,
    )
    .unwrap();
    let auth_token_re = regex::Regex::new(
        r#"(?i)\b(?:authorization|bearer|x-auth-token|x-api-key|api[_-]?key|access[_-]?token|id[_-]?token|auth[_-]?token|csrf[_-]?token|jwt|token|cookie)\b"#,
    )
    .unwrap();

    let extract_call_tail_after_url = |open_paren_pos: usize, after_url_pos: usize| -> &str {
        let max_end = (after_url_pos + 420).min(corpus.len());
        let bytes = corpus.as_bytes();
        let mut depth: i32 = 0;
        let mut i = open_paren_pos;
        let mut in_quote: Option<u8> = None;
        let mut escaped = false;
        let mut close_pos = max_end;
        while i < max_end {
            let b = bytes[i];
            if let Some(q) = in_quote {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == q {
                    in_quote = None;
                }
            } else {
                match b {
                    b'\'' | b'"' | b'`' => in_quote = Some(b),
                    b'(' => depth += 1,
                    b')' => {
                        depth -= 1;
                        if depth <= 0 {
                            close_pos = i;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            i += 1;
        }
        let mut end = close_pos.max(after_url_pos).min(corpus.len());
        while end > after_url_pos && !corpus.is_char_boundary(end) {
            end -= 1;
        }
        &corpus[after_url_pos..end]
    };

    let mut anon_routes = BTreeSet::new();
    let mut credentialed_routes = BTreeSet::new();

    for cap in call_re.captures_iter(corpus) {
        let (Some(full), Some(route_m)) = (cap.get(0), cap.get(1)) else {
            continue;
        };
        let Some(norm_path) = normalize_discovered_route(route_m.as_str()) else {
            continue;
        };
        if holmes_kernel::is_static_asset_path(&norm_path) {
            continue;
        }
        let path_lc = norm_path.to_ascii_lowercase();
        let is_api_surface = path_lc == "/api"
            || path_lc.starts_with("/api/")
            || path_lc.starts_with("/graphql")
            || path_lc.starts_with("/v1/")
            || path_lc.starts_with("/v2/")
            || path_lc.starts_with("/v3/");
        if !is_api_surface {
            continue;
        }
        let Some(rel_paren) = full.as_str().find('(') else {
            continue;
        };
        let open_paren_pos = full.start() + rel_paren;
        let options_tail = extract_call_tail_after_url(open_paren_pos, full.end());
        let attaches_creds =
            creds_include_re.is_match(options_tail) || auth_token_re.is_match(options_tail);
        let tmpl = endpoint_path_template(&norm_path);
        if attaches_creds {
            credentialed_routes.insert(tmpl);
        } else if anon_routes.len() < 256 {
            anon_routes.insert(tmpl);
        }
    }

    anon_routes
        .difference(&credentialed_routes)
        .cloned()
        .collect()
}

fn unescape_html_entities_and_slashes(raw: &str) -> String {
    raw.replace("&quot;", "\"")
        .replace("&#34;", "\"")
        .replace("&#x22;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
        .replace("\\u002F", "/")
        .replace("\\u002f", "/")
        .replace("\\/", "/")
}

/// Bounded decoding of HTML-embedded JSON scripts, `<form action="...">`, and `data-*="..."`
/// configuration payloads (`v4.3` §3.2).
pub(in crate::tools) fn extract_unescaped_html_embedded_configs(
    html: &str,
    max_bytes: usize,
) -> String {
    let scan_slice = crate::tools::clip_utf8_bytes(html, 2 * 1024 * 1024);
    let json_script_re = regex::Regex::new(
        r#"(?is)<script[^>]+type\s*=\s*["']application/(?:ld\+)?json["'][^>]*>(.*?)</script>"#,
    )
    .unwrap();
    let form_action_re =
        regex::Regex::new(r#"(?i)<form[^>]+action\s*=\s*["']([^"'\s<>]{1,512})["']"#).unwrap();
    let data_attr_re =
        regex::Regex::new(r#"(?i)\bdata-[a-zA-Z0-9_\-]{2,48}\s*=\s*["']([^"']{2,8192})["']"#)
            .unwrap();

    let mut out = String::new();
    for cap in json_script_re.captures_iter(&scan_slice) {
        if out.len() >= max_bytes {
            break;
        }
        if let Some(m) = cap.get(1) {
            let decoded = unescape_html_entities_and_slashes(m.as_str());
            let remain = max_bytes.saturating_sub(out.len());
            out.push('\n');
            out.push_str(&crate::tools::clip_utf8_bytes(&decoded, remain));
        }
    }
    for cap in form_action_re.captures_iter(&scan_slice) {
        if out.len() >= max_bytes {
            break;
        }
        if let Some(m) = cap.get(1) {
            let decoded = unescape_html_entities_and_slashes(m.as_str());
            out.push_str(&format!("\n\"action\": \"{decoded}\""));
        }
    }
    for cap in data_attr_re.captures_iter(&scan_slice) {
        if out.len() >= max_bytes {
            break;
        }
        if let Some(m) = cap.get(1) {
            let raw_val = m.as_str();
            if raw_val.contains('/')
                || raw_val.contains("&quot;")
                || raw_val.contains("&#34;")
                || raw_val.starts_with('{')
            {
                let decoded = unescape_html_entities_and_slashes(raw_val);
                let remain = max_bytes.saturating_sub(out.len());
                out.push('\n');
                out.push_str(&crate::tools::clip_utf8_bytes(&decoded, remain));
            }
        }
    }
    out
}

fn is_disqualified_structural_candidate(path: &str) -> bool {
    if !path.starts_with('/') || path.starts_with("//") || path.len() < 2 || path.len() > 200 {
        return true;
    }
    if path
        .chars()
        .any(|c| c.is_whitespace() || matches!(c, '<' | '>' | '"' | '\'' | '`' | '\\'))
    {
        return true;
    }
    let path_only = path.split(['?', '#']).next().unwrap_or(path);
    if holmes_kernel::is_static_asset_path(path_only) {
        return true;
    }
    let lc = path_only.to_ascii_lowercase();
    if [
        "/_next/static/",
        "/static/",
        "/assets/",
        "/dist/",
        "/node_modules/",
        "/cdn-cgi/",
        "/i18n/",
        "/locales/",
        "/text/html",
        "/application/json",
        "/text/plain",
    ]
    .iter()
    .any(|p| lc.starts_with(p))
    {
        return true;
    }
    if matches!(
        lc.rsplit('/').next().unwrap_or(""),
        "manifest.json" | "package.json" | "tsconfig.json" | "robots.txt" | "sitemap.xml"
    ) {
        return true;
    }
    // Reject pure numeric/date paths like `/2026/12/11`.
    if path_only
        .split('/')
        .filter(|s| !s.is_empty())
        .all(|s| s.chars().all(|c| c.is_ascii_digit()))
    {
        return true;
    }
    // Leave bare placeholder templates (e.g. `/.../_endpoint_`) to `bind_placeholder_url_templates`.
    if path_only.contains("_endpoint_") || path_only.contains("__endpoint__") {
        return true;
    }
    false
}

fn normalize_same_origin_candidate_path(raw: &str, origin_str: &str) -> Option<String> {
    let trimmed = raw.trim();
    let rel = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        let u = url::Url::parse(trimmed).ok()?;
        let u_orig = match u.port() {
            Some(p) => format!("{}://{}:{}", u.scheme(), u.host_str()?, p),
            None => format!("{}://{}", u.scheme(), u.host_str()?),
        };
        if !u_orig.eq_ignore_ascii_case(origin_str) {
            return None;
        }
        match u.query() {
            Some(q) if !q.is_empty() => format!("{}?{q}", u.path()),
            _ => u.path().to_string(),
        }
    } else if trimmed.starts_with('/') && !trimmed.starts_with("//") {
        trimmed.split('#').next().unwrap_or(trimmed).to_string()
    } else {
        return None;
    };
    let path_only = rel.split('?').next().unwrap_or(&rel);
    let norm = normalize_discovered_route(path_only)?;
    if is_disqualified_structural_candidate(&norm) {
        return None;
    }
    Some(norm)
}

/// Framework-agnostic structural business route extraction (`v4.3` §3.2, zero vendor terms,
/// linear-time `regex` crate only, bounded by `max_routes` and wall-clock `deadline`).
pub(in crate::tools) fn extract_structural_app_routes(
    corpus: &str,
    origin_str: &str,
    max_routes: usize,
    deadline: std::time::Instant,
) -> Vec<String> {
    if max_routes == 0 || std::time::Instant::now() >= deadline {
        return Vec::new();
    }
    let bounded = crate::tools::clip_utf8_bytes(corpus, 4 * 1024 * 1024);

    // Criterion (a): JSON/JS routing property key right-hand side (`tier = 0`).
    let kv_route_re = regex::Regex::new(
        r#"(?i)\b(?:url|endpoint|action|actionUrl|serviceUrl|apiUrl|baseUrl|baseEndpoint|contentUrl|submitUrl|href|path)\s*[:=]\s*["']((?:https?://[^"'\s<>]{3,120})?/[a-zA-Z0-9_.\-/{}:?&=;%]{2,180})["']"#,
    )
    .unwrap();
    // Criterion (b): Quoted same-origin path carrying query-string key=value (`tier = 1`).
    let query_route_re = regex::Regex::new(
        r#"["']((?:https?://[^"'\s<>]{3,120})?/[a-zA-Z0-9_.\-/]{2,140}\?[a-zA-Z0-9_\-]{1,40}=[^"'\s<>]{0,100})["']"#,
    )
    .unwrap();
    // Criterion (c1): Standard dynamic handler extensions & generic protocol segments (`tier = 1`).
    let handler_ext_or_proto_re = regex::Regex::new(
        r#"["']((?:https?://[^"'\s<>]{3,120})?/(?:[a-zA-Z0-9_.\-]+/)*(?:(?:graphql|rpc|rest|servlet)(?:/[a-zA-Z0-9_.\-/{}:]{0,120})?|[a-zA-Z0-9_\-]{2,64}\.(?:do|action|json|php|jsp|ashx|svc)))["']"#,
    )
    .unwrap();
    // Criterion (c2): Unconfirmed multi-segment `PascalCase-PascalCase` action shape heuristic (`tier = 2`).
    let pascal_action_shape_re = regex::Regex::new(
        r#"["']((?:https?://[^"'\s<>]{3,120})?/(?:[a-zA-Z0-9_.\-]+/)+[A-Z][a-zA-Z0-9]{1,32}-[A-Z][a-zA-Z0-9_]{1,40}(?:\?[^"'\s<>]{1,100})?)["']"#,
    )
    .unwrap();

    let mut best_tier: std::collections::BTreeMap<String, u8> = std::collections::BTreeMap::new();
    let mut insert_cand = |raw: &str, tier: u8| {
        if let Some(norm) = normalize_same_origin_candidate_path(raw, origin_str) {
            best_tier
                .entry(norm)
                .and_modify(|prev| *prev = (*prev).min(tier))
                .or_insert(tier);
        }
    };

    for cap in kv_route_re.captures_iter(&bounded) {
        if std::time::Instant::now() >= deadline {
            break;
        }
        if let Some(m) = cap.get(1) {
            insert_cand(m.as_str(), 0);
        }
    }
    if std::time::Instant::now() < deadline {
        for cap in query_route_re.captures_iter(&bounded) {
            if std::time::Instant::now() >= deadline {
                break;
            }
            if let Some(m) = cap.get(1) {
                insert_cand(m.as_str(), 1);
            }
        }
    }
    if std::time::Instant::now() < deadline {
        for cap in handler_ext_or_proto_re.captures_iter(&bounded) {
            if std::time::Instant::now() >= deadline {
                break;
            }
            if let Some(m) = cap.get(1) {
                insert_cand(m.as_str(), 1);
            }
        }
    }
    if std::time::Instant::now() < deadline {
        for cap in pascal_action_shape_re.captures_iter(&bounded) {
            if std::time::Instant::now() >= deadline {
                break;
            }
            if let Some(m) = cap.get(1) {
                insert_cand(m.as_str(), 2);
            }
        }
    }

    let mut ranked: Vec<(u8, String)> = best_tier.into_iter().map(|(p, t)| (t, p)).collect();
    ranked.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    ranked
        .into_iter()
        .take(max_routes)
        .map(|(_, p)| p)
        .collect()
}

/// Generic single-placeholder URL template binder (`v4.3` §3.2):
/// Detects same-origin path templates containing `_<ident>_`, `__<ident>__`, `{<ident>}`, or `:<ident>`
/// and binds string literals passed to `.replace("<placeholder>", "<Literal>")` or any helper whose
/// identifier contains `endpoint | url | route | path | action` (zero vendor function names).
pub(in crate::tools) fn bind_placeholder_url_templates(
    corpus: &str,
    origin_str: &str,
    max_bound: usize,
    deadline: std::time::Instant,
) -> (Vec<String>, Vec<String>) {
    if max_bound == 0 || std::time::Instant::now() >= deadline {
        return (Vec::new(), Vec::new());
    }
    let bounded = crate::tools::clip_utf8_bytes(corpus, 4 * 1024 * 1024);

    let tpl_re = regex::Regex::new(
        r#"["']((?:https?://[^"'\s<>]{3,120})?/[a-zA-Z0-9_.\-/]{1,140}/(__[a-zA-Z][a-zA-Z0-9_]{1,24}__|_[a-zA-Z][a-zA-Z0-9_]{1,24}_|\{[a-zA-Z][a-zA-Z0-9_]{1,24}\}|:[a-zA-Z][a-zA-Z0-9_]{1,24})(?:/[a-zA-Z0-9_.\-/]{0,60})?)["']"#,
    )
    .unwrap();

    let mut templates: Vec<(String, String)> = Vec::new();
    let mut seen_tpl = BTreeSet::new();
    for cap in tpl_re.captures_iter(&bounded) {
        if std::time::Instant::now() >= deadline {
            break;
        }
        let (Some(raw_m), Some(ph_m)) = (cap.get(1), cap.get(2)) else {
            continue;
        };
        let ph = ph_m.as_str();
        // Skip generic `{id}` / `:id` object-ID slots (those are concrete route parameters, not endpoint name templates).
        let bare_ph = ph.trim_matches(['_', '{', '}', ':']).to_ascii_lowercase();
        if matches!(bare_ph.as_str(), "id" | "uuid" | "slug" | "key" | "token") {
            continue;
        }
        let raw_s = raw_m.as_str();
        let path_part = if raw_s.starts_with("http://") || raw_s.starts_with("https://") {
            let Ok(u) = url::Url::parse(raw_s) else {
                continue;
            };
            let u_orig = match u.port() {
                Some(p) => format!("{}://{}:{}", u.scheme(), u.host_str().unwrap_or(""), p),
                None => format!("{}://{}", u.scheme(), u.host_str().unwrap_or("")),
            };
            if !u_orig.eq_ignore_ascii_case(origin_str) {
                continue;
            }
            u.path().to_string()
        } else {
            raw_s.to_string()
        };
        if seen_tpl.insert(path_part.clone()) && templates.len() < 8 {
            templates.push((path_part, ph.to_string()));
        }
    }

    if templates.is_empty() {
        return (Vec::new(), Vec::new());
    }

    let replace_call_re = regex::Regex::new(
        r#"\.replace\s*\(\s*["']([_{}:a-zA-Z0-9]{3,32})["']\s*,\s*["']([a-zA-Z0-9_.\-/]{2,64})["']\s*\)"#,
    )
    .unwrap();
    let helper_call_re = regex::Regex::new(
        r#"(?i)\b[a-zA-Z0-9_$]*(?:endpoint|url|route|path|action)[a-zA-Z0-9_$]*\s*\(\s*["']([a-zA-Z][a-zA-Z0-9_.\-/]{2,64})["']\s*[,)]"#,
    )
    .unwrap();

    let mut bound_routes: BTreeSet<String> = BTreeSet::new();
    for cap in replace_call_re.captures_iter(&bounded) {
        if std::time::Instant::now() >= deadline || bound_routes.len() >= max_bound {
            break;
        }
        if let (Some(ph_m), Some(val_m)) = (cap.get(1), cap.get(2)) {
            let ph_arg = ph_m.as_str();
            let val = val_m.as_str().trim_start_matches('/');
            for (tpl, ph) in &templates {
                if ph == ph_arg {
                    let concrete = tpl.replacen(ph, val, 1);
                    if let Some(norm) = normalize_same_origin_candidate_path(&concrete, origin_str)
                        && bound_routes.len() < max_bound
                    {
                        bound_routes.insert(norm);
                    }
                }
            }
        }
    }

    if std::time::Instant::now() < deadline && bound_routes.len() < max_bound {
        for cap in helper_call_re.captures_iter(&bounded) {
            if std::time::Instant::now() >= deadline || bound_routes.len() >= max_bound {
                break;
            }
            if let Some(val_m) = cap.get(1) {
                let val = val_m.as_str();
                // Skip full URLs or static filenames passed to generic URL helpers.
                if val.starts_with("http://")
                    || val.starts_with("https://")
                    || val.starts_with('/')
                    || holmes_kernel::is_static_asset_path(val)
                {
                    continue;
                }
                for (tpl, ph) in &templates {
                    let concrete = tpl.replacen(ph, val, 1);
                    if let Some(norm) = normalize_same_origin_candidate_path(&concrete, origin_str)
                        && bound_routes.len() < max_bound
                    {
                        bound_routes.insert(norm);
                    }
                }
            }
        }
    }

    let detected_tpl_list: Vec<String> = templates.into_iter().map(|(t, _)| t).collect();
    (detected_tpl_list, bound_routes.into_iter().collect())
}
