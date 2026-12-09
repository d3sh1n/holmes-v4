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

/// Deterministically extract concrete `(HTTP method, normalized route, target_origin, body_keys, enum_hints)`
/// API contracts from frontend JS bundles and decoded inline SourceMaps (`#85`, `#87`).
pub(crate) fn extract_frontend_api_contracts(corpus: &str) -> Vec<FrontendApiContract> {
    let (var_origins, global_base_origins) = extract_declared_api_base_origins(corpus);
    let local_base_re = regex::Regex::new(
        r#"(?i)\b(?:baseURL|baseUrl|apiBase|apiUrl|BASE_URL|API_URL)\s*[:=]\s*["'`](https?://[^/"'`\s]+)"#,
    )
    .unwrap();

    // 1. `.get/.post/.put/.patch/.delete("/route" | `/route/${id}` | "/route/".concat(id))`
    let helper_re = regex::Regex::new(
        r#"(?i)\.(get|post|put|patch|delete)\s*\(\s*["'`]((?:/|\$\{[^}`"'\s]{1,40}\}/|https?://[^/"'`\s]+/)[^"'`\s?#]{1,180})["'`](\s*\.concat\s*\([^)]{1,80}\))?"#,
    )
    .unwrap();
    // 2. `fetch/fetcher/apiFetch/request("/route", { ... method: "POST" ... })`
    let fetch_re = regex::Regex::new(
        r#"(?i)\b(fetch|fetcher|apiFetch|request)\s*\(\s*["'`]((?:/|\$\{[^}`"'\s]{1,40}\}/|https?://[^/"'`\s]+/)[^"'`\s?#]{1,180})["'`]\s*,\s*\{"#,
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
        r#"(?i)["'`]((?:/|\$\{[^}`"'\s]{1,40}\}/|https?://[^/"'`\s]+/)[^"'`\s?#]{1,180})["'`](\s*\.concat\s*\([^)]{1,80}\))?\s*,\s*[a-zA-Z0-9_$.]{1,40}\.(get|post|put|patch|delete)\b"#,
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
            body_keys: BTreeSet::new(),
            enum_hints: BTreeSet::new(),
        });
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
        if let (Some(full), Some(m), Some(r)) = (cap.get(0), cap.get(1), cap.get(2)) {
            let route = if cap.get(3).is_some() && r.as_str().ends_with('/') {
                format!("{}{{id}}", r.as_str())
            } else {
                r.as_str().to_string()
            };
            record(
                full.start(),
                m.as_str(),
                &route,
                safe_tail(full.end(), 360),
                true,
            );
        }
    }
    for cap in fetch_re.captures_iter(corpus) {
        if let (Some(full), Some(callee), Some(r)) = (cap.get(0), cap.get(1), cap.get(2)) {
            let opt_window = safe_tail(full.end().saturating_sub(1), 420);
            if let Some(mcap) = method_prop_re.captures(opt_window)
                && let Some(m) = mcap.get(1)
            {
                // Native `fetch("/...")` hits same-origin in the browser; `fetcher`/`apiFetch`/`request`
                // are configured HTTP client wrappers (`#89.5d`).
                let is_wrapper = !callee.as_str().eq_ignore_ascii_case("fetch");
                record(full.start(), m.as_str(), r.as_str(), opt_window, is_wrapper);
            }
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
        if let (Some(full), Some(r), Some(m)) = (cap.get(0), cap.get(1), cap.get(3)) {
            let route = if cap.get(2).is_some() && r.as_str().ends_with('/') {
                format!("{}{{id}}", r.as_str())
            } else {
                r.as_str().to_string()
            };
            record(
                full.start(),
                m.as_str(),
                &route,
                safe_tail(full.end(), 240),
                true,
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
        if is_already_api_prefixed_route(&c.path) {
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
