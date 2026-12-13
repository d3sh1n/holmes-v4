use super::InlineSourceMapExtraction;
use super::probe::same_origin_str;
use crate::tools::clip_utf8_bytes;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn decode_base64_bounded(input: &str, max_out_bytes: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity((input.len() / 4 * 3).min(max_out_bytes));
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for b in input.bytes() {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => break,
            b' ' | b'\t' | b'\r' | b'\n' => continue,
            _ => return None,
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            if out.len() >= max_out_bytes {
                break;
            }
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

/// Detect and bounded-decode inline base64 SourceMaps embedded in JS bundles
/// (e.g. Next.js / Webpack dev `eval(...//# sourceMappingURL=data:application/json;...base64,...)`).
/// Vendor `node_modules/` / `webpack/` modules never consume the non-vendor `app_maps_scanned` quota (`#87`).
pub(crate) fn extract_inline_sourcemap_sources(
    js_body: &str,
    remaining_budget: &mut usize,
) -> InlineSourceMapExtraction {
    const MARKER: &str = "sourceMappingURL=data:application/json";
    const MAX_APP_MAPS_PER_BUNDLE: usize = 256;
    const MAX_TOTAL_MAPS_VISITED: usize = 4096;
    const MAX_SINGLE_MAP_DECODE_BYTES: usize = 192 * 1024;

    let mut result = InlineSourceMapExtraction::default();
    let mut app_maps_scanned = 0usize;
    let mut total_visited = 0usize;
    let mut search_from = 0usize;
    let mut seen_names: BTreeSet<String> = BTreeSet::new();

    while app_maps_scanned < MAX_APP_MAPS_PER_BUNDLE
        && total_visited < MAX_TOTAL_MAPS_VISITED
        && *remaining_budget > 0
        && search_from < js_body.len()
    {
        let Some(rel) = js_body[search_from..].find(MARKER) else {
            break;
        };
        let marker_pos = search_from + rel;
        let marker_end = marker_pos + MARKER.len();
        let header_end = (marker_end + 80).min(js_body.len());
        let mut header_slice_end = header_end;
        while header_slice_end > marker_end && !js_body.is_char_boundary(header_slice_end) {
            header_slice_end -= 1;
        }
        let Some(b64_rel) = js_body[marker_end..header_slice_end].find("base64,") else {
            search_from = marker_end;
            continue;
        };
        let b64_start = marker_end + b64_rel + "base64,".len();
        let b64_len = js_body.as_bytes()[b64_start..]
            .iter()
            .take_while(|b| {
                b.is_ascii_alphanumeric() || matches!(**b, b'+' | b'/' | b'=' | b'-' | b'_')
            })
            .count();
        search_from = b64_start + b64_len;
        if b64_len < 16 {
            continue;
        }
        total_visited += 1;

        // Fast skip for Webpack `eval-source-map` vendor lines tagged with `sourceURL=...node_modules/`
        // right after the base64 payload so vendor modules cost zero base64 decode / JSON parse budget.
        let mut tail_end = (search_from + 240).min(js_body.len());
        while tail_end > search_from && !js_body.is_char_boundary(tail_end) {
            tail_end -= 1;
        }
        let tail_hint = js_body[search_from..tail_end].to_ascii_lowercase();
        if tail_hint.contains("sourceurl=")
            && (tail_hint.contains("node_modules/")
                || tail_hint.contains("webpack/runtime/")
                || tail_hint.contains("next/dist/"))
        {
            continue;
        }

        let b64_str = &js_body[b64_start..b64_start + b64_len];
        let Some(decoded) = decode_base64_bounded(b64_str, MAX_SINGLE_MAP_DECODE_BYTES) else {
            continue;
        };
        let Ok(map_json) = serde_json::from_slice::<Value>(&decoded) else {
            continue;
        };
        let sources = map_json
            .get("sources")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let contents = map_json
            .get("sourcesContent")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut had_app_source = false;
        for (i, content_val) in contents.iter().enumerate() {
            if *remaining_budget == 0 {
                break;
            }
            let src_name = sources
                .get(i)
                .and_then(Value::as_str)
                .unwrap_or("inline-source");
            let lower_name = src_name.to_ascii_lowercase();
            if lower_name.contains("node_modules/")
                || lower_name.contains("webpack/")
                || lower_name.contains("next/dist/")
            {
                continue;
            }
            had_app_source = true;
            if seen_names.insert(src_name.to_string()) && result.source_names.len() < 24 {
                result.source_names.push(clip_utf8_bytes(src_name, 120));
            }
            if let Some(src_text) = content_val.as_str() {
                let take = clip_utf8_bytes(src_text, (*remaining_budget).min(24 * 1024));
                if !take.is_empty() {
                    *remaining_budget = remaining_budget.saturating_sub(take.len());
                    result.sources_text.push('\n');
                    result.sources_text.push_str(&take);
                }
            }
        }
        if had_app_source {
            app_maps_scanned += 1;
            result.map_count += 1;
        }
    }
    result
}

/// Parse an external `.js.map` JSON payload, skipping `node_modules/`, `webpack/`, and `next/dist/`
/// vendor entries and extracting bounded `sourcesContent` + `source_names` (`WP9` `B4` / `14.3`).
pub(crate) fn extract_external_sourcemap_sources(
    map_json_text: &str,
    remaining_budget: &mut usize,
) -> (bool, InlineSourceMapExtraction) {
    let trimmed = map_json_text.trim_start();
    if !trimmed.starts_with('{') {
        return (false, InlineSourceMapExtraction::default());
    }
    let Ok(map_json) = serde_json::from_str::<Value>(trimmed) else {
        return (false, InlineSourceMapExtraction::default());
    };
    let Some(sources) = map_json.get("sources").and_then(Value::as_array) else {
        return (false, InlineSourceMapExtraction::default());
    };
    let contents = map_json
        .get("sourcesContent")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut result = InlineSourceMapExtraction::default();
    let mut seen_names: BTreeSet<String> = BTreeSet::new();
    let mut had_app_source = false;

    for (i, src_val) in sources.iter().enumerate() {
        let src_name = src_val.as_str().unwrap_or("external-source");
        let lower_name = src_name.to_ascii_lowercase();
        if lower_name.contains("node_modules/")
            || lower_name.contains("/.pnpm/")
            || lower_name.contains("webpack/")
            || lower_name.contains("next/dist/")
        {
            continue;
        }
        had_app_source = true;
        if seen_names.insert(src_name.to_string()) && result.source_names.len() < 48 {
            result.source_names.push(clip_utf8_bytes(src_name, 120));
        }
        if *remaining_budget > 0
            && let Some(src_text) = contents.get(i).and_then(Value::as_str)
        {
            let take = clip_utf8_bytes(src_text, (*remaining_budget).min(128 * 1024));
            if !take.is_empty() {
                *remaining_budget = remaining_budget.saturating_sub(take.len());
                result.sources_text.push('\n');
                result.sources_text.push_str(&take);
            }
        }
    }
    if had_app_source {
        result.map_count = 1;
    }
    (true, result)
}

/// Resolve an external `.js.map` URL from a bundle's trailing `sourceMappingURL=` directive
/// (restricted to same-origin non-`data:` URLs), falling back to `<clean_js_url>.map`.
pub(crate) fn resolve_external_sourcemap_url(js_url: &str, js_body: &str) -> String {
    let clean_js = js_url.split('?').next().unwrap_or(js_url);
    let default_map = format!("{clean_js}.map");
    let tail_start = js_body.len().saturating_sub(1024);
    let mut safe_start = tail_start;
    while safe_start < js_body.len() && !js_body.is_char_boundary(safe_start) {
        safe_start += 1;
    }
    let tail = &js_body[safe_start..];
    if let Some(idx) = tail.rfind("sourceMappingURL=") {
        let after = &tail[idx + "sourceMappingURL=".len()..];
        let raw_ref = after
            .lines()
            .next()
            .unwrap_or("")
            .trim()
            .trim_end_matches("*/")
            .trim();
        if !raw_ref.is_empty()
            && !raw_ref.to_ascii_lowercase().starts_with("data:")
            && let Ok(base_u) = url::Url::parse(js_url)
            && let Ok(joined) = base_u.join(raw_ref)
            && same_origin_str(&base_u).eq_ignore_ascii_case(&same_origin_str(&joined))
        {
            return joined.to_string();
        }
    }
    default_map
}

/// Strip bulky Webpack `node_modules/` eval lines and `/*! ./node_modules/... */` blocks from a
/// monolithic JS bundle so vendor dependencies do not consume regex / anchor-window budgets (`#87`).
pub(crate) fn strip_webpack_vendor_eval_lines(js_body: &str) -> String {
    if !js_body.contains("node_modules/") {
        return js_body.to_string();
    }
    let mut out = String::with_capacity(js_body.len().min(512 * 1024));
    let mut skip_next_eval = false;
    for line in js_body.lines() {
        let trimmed = line.trim_start();
        if (trimmed.starts_with("/*! ./node_modules/")
            || trimmed.starts_with("\"./node_modules/")
            || trimmed.starts_with("'./node_modules/"))
            && !trimmed.contains("fetch(")
        {
            skip_next_eval = true;
            continue;
        }
        if skip_next_eval {
            if trimmed.starts_with("eval(") || trimmed.starts_with("/***/") {
                if trimmed.starts_with("eval(") {
                    skip_next_eval = false;
                }
                continue;
            }
            skip_next_eval = false;
        }
        if trimmed.starts_with("eval(")
            && (line.contains("webpack-internal:///./node_modules/")
                || line.contains("webpack:///./node_modules/"))
        {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// Pure runtime/vendor JS shells that carry no business API routes and should not
/// consume `web_surface_probe` script budgets (`#86`).
pub(crate) fn is_runtime_shell_script(url: &str) -> bool {
    let base = url
        .split(['?', '#'])
        .next()
        .unwrap_or(url)
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    base.starts_with("polyfills")
        || base.starts_with("react-refresh")
        || base.starts_with("framework")
        || base.starts_with("chunk-vendors")
        || base.starts_with("vendors~")
        || base.starts_with("vendor.")
        || base.starts_with("vendor-")
        || base.starts_with("dll.")
        || base.starts_with("runtime-dom")
}

/// Manifest / loader scripts fetched first in Hop 1 solely to unlock 2nd-hop chunk discovery.
/// Intentionally specific so business chunks like `shipping-manifest.js` or `runtime-config.js`
/// are never filtered out.
pub(super) fn is_manifest_script(url: &str) -> bool {
    let base = url
        .split(['?', '#'])
        .next()
        .unwrap_or(url)
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    base.contains("_buildmanifest")
        || base.contains("_ssgmanifest")
        || base.contains("_devpagesmanifest")
        || base.contains("_devmiddlewaremanifest")
        || base.contains("asset-manifest")
        || base.starts_with("webpack")
        || base == "runtime.js"
        || base.starts_with("runtime.")
        || base.starts_with("runtime~")
        || base.starts_with("runtime-main")
        || base == "manifest.js"
        || base.starts_with("manifest.")
        || base.starts_with("manifest-")
}

pub(in crate::tools) fn chunk_security_priority_score(url: &str) -> i32 {
    let lc = url.to_ascii_lowercase();
    let mut score = 0i32;
    for kw in [
        "auth", "login", "signup", "register", "join", "invite", "reset", "password", "sso",
        "oauth",
    ] {
        if lc.contains(kw) {
            score += 50;
        }
    }
    for kw in [
        "setting",
        "project",
        "org",
        "team",
        "user",
        "admin",
        "role",
        "permission",
        "billing",
        "payment",
        "upgrade",
        "key",
        "token",
        "cart",
        "basket",
        "checkout",
        "coupon",
        "voucher",
        "price",
        "pricing",
        "quota",
        "discount",
        "wallet",
        "balance",
        "datalayer",
        "endpoint",
    ] {
        if lc.contains(kw) {
            score += 40;
        }
    }
    for kw in [
        "dataset",
        "order",
        "account",
        "profile",
        "address",
        "member",
        "staff",
        "employee",
        "service",
        "store",
        "client",
        "request",
        "api",
        "template",
        "prompt",
        "radar",
        "evaluation",
        "checklist",
        "export",
        "import",
        "upload",
        "webhook",
        "file",
    ] {
        if lc.contains(kw) {
            score += 30;
        }
    }
    for low in [
        "thank-you",
        "maintenance",
        "not-found",
        "404",
        "500",
        "error",
        "privacy",
        "terms",
        "about",
        "ext-all",
        "ext-base",
        "ext-overrides",
        "jquery",
        "lodash",
        "moment",
        "swiper",
        "lazysizes",
        "aos",
        "three",
        "echarts",
        "chart",
        "gtm",
        "analytics",
        "dwanalytics",
        "pixel",
        "polyfill",
        "shims",
    ] {
        if lc.contains(low) {
            score -= 30;
        }
    }
    score
}

pub(super) fn parse_js_object_kv(body: &str) -> BTreeMap<String, String> {
    let kv_re = regex::Regex::new(
        r#"["']?([a-zA-Z0-9_\-]{1,48})["']?\s*:\s*["']([a-zA-Z0-9_.\-/]{1,80})["']"#,
    )
    .unwrap();
    let mut out = BTreeMap::new();
    for cap in kv_re.captures_iter(body) {
        if let (Some(k), Some(v)) = (cap.get(1), cap.get(2)) {
            out.insert(k.as_str().to_string(), v.as_str().to_string());
        }
        if out.len() >= 256 {
            break;
        }
    }
    out
}

/// 2nd-hop dynamic chunk URL discovery & assembly across Next.js (dev/prod), Webpack 4/5,
/// and Vite/Rollup ESM bundles (`#86`). Strictly same-origin and filtered against runtime shells.
pub(crate) fn discover_dynamic_frontend_chunks(
    base_url: &url::Url,
    origin_str: &str,
    hop1_bodies: &[(String, String)],
    dev_pages_manifest_json: Option<&str>,
    already_fetched: &BTreeSet<String>,
) -> Vec<String> {
    let mut candidates: BTreeSet<String> = BTreeSet::new();
    let mut push_candidate = |candidate_url: url::Url| {
        if same_origin_str(&candidate_url) != origin_str {
            return;
        }
        let s = candidate_url.to_string();
        if already_fetched.contains(&s) || is_runtime_shell_script(&s) || is_manifest_script(&s) {
            return;
        }
        let path_no_q = s.split(['?', '#']).next().unwrap_or("");
        if !path_no_q.ends_with(".js") && !path_no_q.ends_with(".mjs") {
            return;
        }
        candidates.insert(s);
    };

    // 1. Next.js dev mode: `/_next/static/development/_devPagesManifest.json` -> page chunks
    if let Some(manifest_raw) = dev_pages_manifest_json
        && let Ok(val) = serde_json::from_str::<Value>(manifest_raw)
        && let Some(pages) = val.get("pages").and_then(Value::as_array)
    {
        for p in pages {
            let Some(route) = p.as_str() else {
                continue;
            };
            if route == "/"
                || route.starts_with("/_")
                || route.starts_with("/api/")
                || route == "/api"
            {
                continue;
            }
            let encoded = route.replace('[', "%5B").replace(']', "%5D");
            let chunk_path = format!("/_next/static/chunks/pages{encoded}.js");
            if let Ok(u) = base_url.join(&chunk_path) {
                push_candidate(u);
            }
        }
    }

    let next_chunk_re = regex::Regex::new(
        r#"["'`](/?(?:_next/)?static/chunks/(?:pages/)?[a-zA-Z0-9_./\-%\[\]]+\.js)["'`]"#,
    )
    .unwrap();
    let wp_public_path_re =
        regex::Regex::new(r#"\.p\s*=\s*["']((?:/|https?://[^"'\s]+/)[^"'\s]{0,100})["']"#).unwrap();
    // Use `[^{}]+` instead of `{1,6000}` so the NFA compiles in ~1 KB (avoiding `CompiledTooBig`),
    // and bound matched map sizes to <=16 KiB in Rust below.
    let wp_dual_map_re = regex::Regex::new(
        r#"(?:["']([a-zA-Z0-9_./\-]{0,40})["']\s*\+\s*)?\(?\{([^{}]+)\}\s*\[[a-zA-Z_$][a-zA-Z0-9_$]*\](?:\s*\|\|\s*[a-zA-Z_$][a-zA-Z0-9_$]*)?\)?\s*\+\s*["']([.\-_][^"']{0,12})["']\s*\+\s*\{([^{}]+)\}\s*\[[a-zA-Z_$][a-zA-Z0-9_$]*\]\s*\+\s*["']([^"']{0,24}\.js)["']"#,
    )
    .unwrap();
    let wp_id_hash_map_re = regex::Regex::new(
        r#"["']([a-zA-Z0-9_./\-]{0,40})["']\s*\+\s*[a-zA-Z_$][a-zA-Z0-9_$]*\s*\+\s*["']([.\-_][^"']{0,12})["']\s*\+\s*\{([^{}]+)\}\s*\[[a-zA-Z_$][a-zA-Z0-9_$]*\]\s*\+\s*["']([^"']{0,24}\.js)["']"#,
    )
    .unwrap();
    let wp_single_map_re = regex::Regex::new(
        r#"["']([a-zA-Z0-9_./\-]{0,40})["']\s*\+\s*\{([^{}]+)\}\s*\[[a-zA-Z_$][a-zA-Z0-9_$]*\]\s*\+\s*["']([^"']{0,24}\.js)["']"#,
    )
    .unwrap();
    let wp_explicit_chunk_re =
        regex::Regex::new(r#"["']((?:/|\./)?(?:static/js|js)/[a-zA-Z0-9_.\-/]+\.js)["']"#).unwrap();
    let vite_import_re = regex::Regex::new(
        r#"\bimport\s*\(\s*["'](\.{1,2}/[^"'\s#]{1,180}\.m?js(?:\?[^"'\s#]*)?)["']\s*\)"#,
    )
    .unwrap();
    let esm_static_or_reexport_re = regex::Regex::new(
        r#"(?m)(?:^|[;{}\n])\s*(?:import|export)\s+(?:[^"'\n;]{0,160}?\s+from\s+)?["'](\.{1,2}/[^"'\s#]{1,180}\.m?js(?:\?[^"'\s#]*)?)["']"#,
    )
    .unwrap();
    let vite_asset_re =
        regex::Regex::new(r#"["']((?:\.{1,2}/|/)?assets/[a-zA-Z0-9_.\-/]+\.m?js)["']"#).unwrap();

    for (script_url_str, raw_body) in hop1_bodies {
        let script_url = url::Url::parse(script_url_str).unwrap_or_else(|_| base_url.clone());
        // Unescape Next.js `_buildManifest.js` `\u002F` / `\/` slashes so paths parse directly.
        let unescaped = raw_body
            .replace("\\u002F", "/")
            .replace("\\u002f", "/")
            .replace("\\/", "/");

        // 2. Next.js prod `_buildManifest.js` & inline `/_next/static/chunks/...` refs
        for cap in next_chunk_re.captures_iter(&unescaped) {
            if let Some(rel) = cap.get(1).map(|m| m.as_str()) {
                let trimmed = rel
                    .trim_start_matches('/')
                    .replace('[', "%5B")
                    .replace(']', "%5D");
                let full_path = if trimmed.starts_with("_next/") {
                    format!("/{trimmed}")
                } else {
                    format!("/_next/{trimmed}")
                };
                if let Ok(u) = base_url.join(&full_path) {
                    push_candidate(u);
                }
            }
        }

        // 3. Webpack 4/5 `publicPath` + chunk maps
        let public_base = wp_public_path_re
            .captures(&unescaped)
            .and_then(|c| c.get(1))
            .and_then(|m| base_url.join(m.as_str()).ok())
            .unwrap_or_else(|| base_url.clone());
        for cap in wp_dual_map_re.captures_iter(&unescaped) {
            if let (Some(m1), Some(sep), Some(m2), Some(suffix)) =
                (cap.get(2), cap.get(3), cap.get(4), cap.get(5))
                && m1.as_str().len() <= 16_384
                && m2.as_str().len() <= 16_384
            {
                let prefix = cap.get(1).map(|m| m.as_str()).unwrap_or("");
                let names = parse_js_object_kv(m1.as_str());
                let hashes = parse_js_object_kv(m2.as_str());
                for (id, hash) in &hashes {
                    let name = names.get(id).map(String::as_str).unwrap_or(id.as_str());
                    let rel = format!("{prefix}{name}{}{hash}{}", sep.as_str(), suffix.as_str());
                    if let Ok(u) = public_base.join(&rel) {
                        push_candidate(u);
                    }
                }
            }
        }
        for cap in wp_id_hash_map_re.captures_iter(&unescaped) {
            if let (Some(prefix), Some(sep), Some(m1), Some(suffix)) =
                (cap.get(1), cap.get(2), cap.get(3), cap.get(4))
                && m1.as_str().len() <= 16_384
            {
                for (id, hash) in parse_js_object_kv(m1.as_str()) {
                    let rel = format!(
                        "{}{id}{}{hash}{}",
                        prefix.as_str(),
                        sep.as_str(),
                        suffix.as_str()
                    );
                    if let Ok(u) = public_base.join(&rel) {
                        push_candidate(u);
                    }
                }
            }
        }
        for cap in wp_single_map_re.captures_iter(&unescaped) {
            if let (Some(prefix), Some(m1), Some(suffix)) = (cap.get(1), cap.get(2), cap.get(3))
                && m1.as_str().len() <= 16_384
            {
                let p = prefix.as_str();
                // Skip separator fragments from dual/id-hash expressions like `"." + {0:"aa11"}[e] + ".chunk.js"`.
                if p == "." || p == "-" || p == "_" || (p.starts_with('.') && !p.starts_with("./"))
                {
                    continue;
                }
                for val in parse_js_object_kv(m1.as_str()).values() {
                    let rel = format!("{p}{val}{}", suffix.as_str());
                    if let Ok(u) = public_base.join(&rel) {
                        push_candidate(u);
                    }
                }
            }
        }
        for cap in wp_explicit_chunk_re.captures_iter(&unescaped) {
            if let Some(rel) = cap.get(1).map(|m| m.as_str())
                && let Ok(u) = public_base.join(rel)
            {
                push_candidate(u);
            }
        }

        // 4. Native ES Modules (`import ... from "./..."`, `export ... from "./..."`) & Vite dynamic `import("./...")`
        for cap in esm_static_or_reexport_re.captures_iter(&unescaped) {
            if let Some(rel) = cap.get(1).map(|m| m.as_str())
                && let Ok(u) = script_url.join(rel)
            {
                push_candidate(u);
            }
        }
        for cap in vite_import_re.captures_iter(&unescaped) {
            if let Some(rel) = cap.get(1).map(|m| m.as_str())
                && let Ok(u) = script_url.join(rel)
            {
                push_candidate(u);
            }
        }
        for cap in vite_asset_re.captures_iter(&unescaped) {
            if let Some(rel) = cap.get(1).map(|m| m.as_str())
                && let Ok(u) = script_url.join(rel)
            {
                push_candidate(u);
            }
        }
    }

    let mut ranked: Vec<(i32, String)> = candidates
        .into_iter()
        .map(|u| (chunk_security_priority_score(&u), u))
        .collect();
    ranked.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    ranked.into_iter().take(64).map(|(_, u)| u).collect()
}

/// Detect versioned/API base prefixes configured in frontend HTTP wrappers (`#86`),
/// e.g. `` `${BASE_URL}/v1${path}` ``, `BASE_URL + "/api/v1"`, or `baseURL: "/api/v1"`.
pub(crate) fn extract_api_base_prefixes(corpus: &str) -> Vec<String> {
    let tpl_re = regex::Regex::new(
        r#"(?i)\$\{[a-zA-Z0-9_.]*(?:BASE|API|HOST|ORIGIN|BACKEND|SERVER)[a-zA-Z0-9_.]*\}(/(?:api(?:/v\d+)?|v\d+))\$\{"#,
    )
    .unwrap();
    let prop_re = regex::Regex::new(
        r#"(?i)\b(?:base_?url|api_?(?:base|url|prefix|root))\s*(?:[:=]|\+)\s*["'`](?:https?://[^/"'`\s]+)?(/(?:api(?:/v\d+)?|v\d+))/?["'`]"#,
    )
    .unwrap();
    let concat_re = regex::Regex::new(
        r#"(?i)\b(?:BASE_URL|API_URL|API_BASE)\s*\+\s*["'`](/(?:api(?:/v\d+)?|v\d+))/?["'`]"#,
    )
    .unwrap();
    let concat_call_re = regex::Regex::new(
        r#"(?i)\.concat\s*\(\s*[a-zA-Z0-9_.]*(?:BASE|API|HOST|ORIGIN|BACKEND|SERVER)[a-zA-Z0-9_.]*\s*,\s*["'`](/(?:api(?:/v\d+)?|v\d+))/?["'`]"#,
    )
    .unwrap();

    let mut prefixes = BTreeSet::new();
    for re in [&tpl_re, &prop_re, &concat_re, &concat_call_re] {
        for cap in re.captures_iter(corpus) {
            if let Some(p) = cap.get(1).map(|m| m.as_str().trim_end_matches('/'))
                && !p.is_empty()
                && prefixes.len() < 3
            {
                prefixes.insert(p.to_string());
            }
        }
    }
    prefixes.into_iter().collect()
}
