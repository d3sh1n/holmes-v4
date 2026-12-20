use super::bundle_scan::{
    discover_dynamic_frontend_chunks, extract_api_base_prefixes,
    extract_external_sourcemap_sources, extract_inline_sourcemap_sources, is_manifest_script,
    is_runtime_shell_script, resolve_external_sourcemap_url, strip_webpack_vendor_eval_lines,
};
use super::traffic_search::{
    bind_placeholder_url_templates, expand_contracts_with_api_prefixes,
    extract_anonymous_public_js_callsites, extract_api_anchor_windows,
    extract_declared_api_base_origins, extract_frontend_api_contracts,
    extract_structural_app_routes, extract_unescaped_html_embedded_configs,
    is_already_api_prefixed_route, load_http_artifact_body, normalize_discovered_route,
};
use crate::tools::browser_auth::{apply_auth_profile_for_url, list_auth_profile_names};
use crate::tools::{ToolContext, clip_utf8_bytes, now_ms, opt_str, req_str};
use holmes_kernel::{
    EndpointCoverageNode, EndpointObservation, EndpointSignal, Event, TargetSpec,
    endpoint_path_template,
};
use holmes_runtime::{HttpProbeRequest, RuntimeBroker};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

/// Veteran 1-call Web/SPA Triage: Soft-404 canary baseline, WAF/stack fingerprint,
/// exposed `.js.map` SourceMap detection, and JS bundle API/secret extraction.
pub(in crate::tools) async fn execute_web_surface_probe(
    broker: &RuntimeBroker,
    ctx: &ToolContext,
    args: &Value,
) -> std::result::Result<Value, String> {
    let raw_origin = req_str(args, "origin")?;
    let normalized = if raw_origin.starts_with("http://") || raw_origin.starts_with("https://") {
        raw_origin
    } else {
        format!("https://{}", raw_origin.trim_start_matches('/'))
    };
    let base_url = url::Url::parse(&normalized).map_err(|e| format!("invalid origin URL: {e}"))?;
    let origin_str = match base_url.port() {
        Some(p) => format!(
            "{}://{}:{}",
            base_url.scheme(),
            base_url.host_str().unwrap_or(""),
            p
        ),
        None => format!(
            "{}://{}",
            base_url.scheme(),
            base_url.host_str().unwrap_or("")
        ),
    };
    let probe_role = opt_str(args, "auth_profile");
    let mut base_headers = BTreeMap::new();
    if let Some(prof) = &probe_role {
        apply_auth_profile_for_url(broker, prof, &origin_str, &mut base_headers)?;
    }
    let max_scripts = args
        .get("max_scripts")
        .and_then(Value::as_u64)
        .unwrap_or(6)
        .clamp(1, 12) as usize;
    let max_dynamic_chunks = args
        .get("max_dynamic_chunks")
        .and_then(Value::as_u64)
        .unwrap_or(12)
        .clamp(0, 24) as usize;

    // 1. Fetch `/` (follow in-scope redirects to catch SSO portals).
    let root_res = broker
        .http_request(
            ctx.actor,
            &ctx.actor_id,
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin_str}/"),
                headers: base_headers.clone(),
                body: None,
                timeout_secs: Some(15),
                intent_id: ctx.active_intent_id.clone(),
                session_slot: None,
                follow_redirects: true,
                auth_role: probe_role.clone(),
                suppress_ambient_headers: std::collections::BTreeSet::new(),
            },
        )
        .await
        .map_err(|e| e.to_string())?;

    // 2. Fetch random canary paths to fingerprint SPA Soft-404 catch-all behavior!
    let canary_slug = &Uuid::new_v4().simple().to_string()[..8];
    let canary_web = broker
        .http_request(
            ctx.actor,
            &ctx.actor_id,
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin_str}/holmes-canary-404-{canary_slug}"),
                headers: base_headers.clone(),
                body: None,
                timeout_secs: Some(10),
                intent_id: ctx.active_intent_id.clone(),
                session_slot: None,
                follow_redirects: false,
                auth_role: probe_role.clone(),
                suppress_ambient_headers: std::collections::BTreeSet::new(),
            },
        )
        .await
        .ok();
    let canary_api = broker
        .http_request(
            ctx.actor,
            &ctx.actor_id,
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin_str}/api/holmes-canary-404-{canary_slug}"),
                headers: base_headers.clone(),
                body: None,
                timeout_secs: Some(10),
                intent_id: ctx.active_intent_id.clone(),
                session_slot: None,
                follow_redirects: false,
                auth_role: probe_role.clone(),
                suppress_ambient_headers: std::collections::BTreeSet::new(),
            },
        )
        .await
        .ok();

    let spa_catch_all_200 = canary_web.as_ref().is_some_and(|c| {
        c.status == 200
            && (c.soft_404_hint.is_some()
                || root_res.body_len.abs_diff(c.body_len) <= (root_res.body_len / 5).max(128))
    });
    // Auto-calibrate clean HTTP 404 canary skeleton on `origin_str` (`v4.2.2` `P2.1` & `P4.1`).
    if let Some(c404) = canary_api
        .as_ref()
        .filter(|c| c.status == 404)
        .or_else(|| canary_web.as_ref().filter(|c| c.status == 404))
    {
        let _ = broker.store().calibrate_origin_baseline(
            ctx.actor,
            &ctx.actor_id,
            &origin_str,
            404,
            c404.body_len as u64,
            None,
            Some("auto-calibrated 404 canary skeleton".into()),
        );
    }

    // 3. Extract tech stack, SSO redirect hints, and `<script src="...">` bundles.
    let mut tech_stack = BTreeSet::new();
    for (hk, hv) in &root_res.headers {
        let kl = hk.to_ascii_lowercase();
        if matches!(
            kl.as_str(),
            "server" | "x-powered-by" | "via" | "x-aspnet-version"
        ) && !hv.trim().is_empty()
        {
            tech_stack.insert(format!("{hk}: {}", hv.lines().next().unwrap_or("")));
        }
    }
    for ck in &root_res.set_cookies {
        let cl = ck.to_ascii_lowercase();
        if cl.contains("shiro") {
            tech_stack.insert("Apache Shiro (check RememberMe key)".into());
        } else if cl.contains("jsessionid") {
            tech_stack.insert("Java Servlet / Spring".into());
        } else if cl.contains("phpsessid") {
            tech_stack.insert("PHP".into());
        } else if cl.contains("laravel") {
            tech_stack.insert("Laravel".into());
        }
    }

    let script_re =
        regex::Regex::new(r#"(?i)<script[^>]+src=["']([^"']+\.m?js(?:\?[^"']*)?)["']"#).unwrap();
    let route_re = regex::Regex::new(
        r#"["'`](/(?:api|v1|v2|v3|admin|manage|internal|graphql|oauth|sso|auth|user|users|account|accounts|order|orders|project|projects|org|orgs|organization|organizations|team|teams|dataset|datasets|billing|subscription|subscriptions|invite|invites|join|reset-password|run|runs|template|templates|radar|radars|webhook|webhooks|key|keys|token|tokens|export|import|upload|download|file|files|actuator|swagger|openapi|system|tenant|tenants|role|roles|config|debug)(?:[a-zA-Z0-9_./{}\-:]|\$\{[^}`"'\s]{1,40}\})*)["'`]"#,
    )
    .unwrap();
    let url_re =
        regex::Regex::new(r#"https?://[a-zA-Z0-9.-]+(?::\d+)?(?:/[a-zA-Z0-9_./-]*)?"#).unwrap();
    let signer_re = regex::Regex::new(
        r#"(?i)\b(x-sign|x-signature|x-token|x-access-token|x-csrf-token|appsecret|appkey|secretkey|jsencrypt|cryptojs|hmacsha256)\b"#,
    )
    .unwrap();
    let secret_re = regex::Regex::new(
        r#"(?:AKIA[0-9A-Z]{16}|LTAI[a-zA-Z0-9]{12,24}|eyJ[a-zA-Z0-9_-]{20,}\.[a-zA-Z0-9_-]{20,}\.[a-zA-Z0-9_-]{10,})"#,
    )
    .unwrap();

    const MAX_BUNDLE_SCAN_BYTES: usize = 5 * 1024 * 1024;
    const MAX_TOTAL_CORPUS_BYTES: usize = 6 * 1024 * 1024;
    const MAX_INLINE_SOURCEMAP_BUDGET: usize = 512 * 1024;
    const MAX_SINGLE_EXTERNAL_SOURCEMAP_BYTES: usize = 4 * 1024 * 1024;
    const MAX_TOTAL_EXTERNAL_SOURCEMAP_BYTES: usize = 8 * 1024 * 1024;
    const MAX_EXTERNAL_SOURCEMAP_TEXT_BUDGET: usize = 2 * 1024 * 1024;

    let root_html = load_http_artifact_body(broker, &root_res.artifact_hash, MAX_BUNDLE_SCAN_BYTES)
        .unwrap_or_else(|| root_res.body_preview.clone());
    let mut combined_corpus = root_html.clone();
    let unescaped_html_cfg = extract_unescaped_html_embedded_configs(&root_html, 512 * 1024);
    if !unescaped_html_cfg.is_empty() && combined_corpus.len() < MAX_TOTAL_CORPUS_BYTES {
        let remain = MAX_TOTAL_CORPUS_BYTES - combined_corpus.len();
        combined_corpus.push('\n');
        combined_corpus.push_str(&clip_utf8_bytes(&unescaped_html_cfg, remain));
    }
    let mut manifest_script_urls = Vec::new();
    let mut app_script_urls = Vec::new();
    let mut skipped_runtime_shells = Vec::new();
    let effective_base = root_res
        .final_url
        .as_deref()
        .and_then(|u| url::Url::parse(u).ok())
        .unwrap_or_else(|| base_url.clone());

    let mut has_next_dev_assets = root_html.contains("/_next/static/development/");
    for cap in script_re.captures_iter(&root_html) {
        if let Some(src) = cap.get(1).map(|m| m.as_str())
            && let Ok(joined) = effective_base.join(src)
        {
            let u = joined.to_string();
            if u.contains("/_next/static/development/") {
                has_next_dev_assets = true;
            }
            if is_runtime_shell_script(&u) {
                if !skipped_runtime_shells.contains(&u) {
                    skipped_runtime_shells.push(u);
                }
                continue;
            }
            if is_manifest_script(&u) {
                if !manifest_script_urls.contains(&u) {
                    manifest_script_urls.push(u);
                }
            } else if !app_script_urls.contains(&u) {
                app_script_urls.push(u);
            }
        }
    }

    // Prioritize manifest/runtime scripts first (for 2nd-hop chunk discovery) without letting
    // them starve entry app bundles.
    let mut hop1_urls: Vec<String> = Vec::new();
    for u in manifest_script_urls.into_iter().take(4) {
        hop1_urls.push(u);
    }
    for u in app_script_urls.into_iter().take(max_scripts) {
        if !hop1_urls.contains(&u) {
            hop1_urls.push(u);
        }
    }

    let mut inspected_scripts = Vec::new();
    let mut hop1_bodies: Vec<(String, String)> = Vec::new();
    let mut exposed_sourcemaps = Vec::new();
    let mut artifact_hashes = vec![root_res.artifact_hash.clone()];
    let mut inline_sourcemap_budget = MAX_INLINE_SOURCEMAP_BUDGET;
    let mut external_sourcemap_bytes_used = 0usize;
    let mut external_sourcemap_text_budget = MAX_EXTERNAL_SOURCEMAP_TEXT_BUDGET;
    let mut external_sourcemap_corpora: Vec<(String, String)> = Vec::new();
    let mut waf_halted = root_res.waf_warning.is_some() || root_res.status == 429;
    let mut external_map_probes = 0usize;

    for js_url in &hop1_urls {
        if waf_halted {
            break;
        }
        let Some((js_headers, js_role)) =
            subresource_fetch_auth(broker, js_url, &origin_str, &base_headers, &probe_role)
        else {
            continue;
        };
        if let Ok(js_res) = broker
            .http_request(
                ctx.actor,
                &ctx.actor_id,
                HttpProbeRequest {
                    method: "GET".into(),
                    url: js_url.clone(),
                    headers: js_headers,
                    body: None,
                    timeout_secs: Some(15),
                    intent_id: ctx.active_intent_id.clone(),
                    session_slot: None,
                    follow_redirects: false,
                    auth_role: js_role,
                    suppress_ambient_headers: std::collections::BTreeSet::new(),
                },
            )
            .await
        {
            if js_res.waf_warning.is_some() || js_res.status == 429 {
                waf_halted = true;
                break;
            }
            if js_res.status == 200 && js_res.soft_404_hint.is_none() {
                inspected_scripts.push(js_url.clone());
                artifact_hashes.push(js_res.artifact_hash.clone());
                let js_body =
                    load_http_artifact_body(broker, &js_res.artifact_hash, MAX_BUNDLE_SCAN_BYTES)
                        .unwrap_or_else(|| js_res.body_preview.clone());
                let non_vendor_js = strip_webpack_vendor_eval_lines(&js_body);
                if combined_corpus.len() < MAX_TOTAL_CORPUS_BYTES {
                    let remain = MAX_TOTAL_CORPUS_BYTES - combined_corpus.len();
                    combined_corpus.push('\n');
                    combined_corpus.push_str(&clip_utf8_bytes(&non_vendor_js, remain));
                }

                if inline_sourcemap_budget > 0 {
                    let inline_maps =
                        extract_inline_sourcemap_sources(&js_body, &mut inline_sourcemap_budget);
                    if !inline_maps.sources_text.is_empty() {
                        combined_corpus.push('\n');
                        combined_corpus.push_str(&inline_maps.sources_text);
                    }
                    if inline_maps.map_count > 0 && exposed_sourcemaps.len() < 12 {
                        exposed_sourcemaps.push(json!({
                            "map_url": format!("{js_url}#inline-sourcemap"),
                            "inline_maps": inline_maps.map_count,
                            "extracted_source_files": inline_maps.source_names,
                            "artifact_hash": js_res.artifact_hash,
                        }));
                    }
                }
                hop1_bodies.push((js_url.clone(), non_vendor_js));

                // Check `.map` SourceMap exposure on up to 4 primary non-manifest app bundles
                // (`<= 4 MiB` per map, `<= 8 MiB` total external `.js.map` read ceiling).
                if !is_manifest_script(js_url)
                    && external_map_probes < 4
                    && external_sourcemap_bytes_used < MAX_TOTAL_EXTERNAL_SOURCEMAP_BYTES
                {
                    external_map_probes += 1;
                    let map_url = resolve_external_sourcemap_url(js_url, &js_body);
                    if let Some((map_headers, map_role)) = subresource_fetch_auth(
                        broker,
                        &map_url,
                        &origin_str,
                        &base_headers,
                        &probe_role,
                    ) && let Ok(map_res) = broker
                        .http_request(
                            ctx.actor,
                            &ctx.actor_id,
                            HttpProbeRequest {
                                method: "GET".into(),
                                url: map_url.clone(),
                                headers: map_headers,
                                body: None,
                                timeout_secs: Some(10),
                                intent_id: ctx.active_intent_id.clone(),
                                session_slot: None,
                                follow_redirects: false,
                                auth_role: map_role,
                                suppress_ambient_headers: std::collections::BTreeSet::new(),
                            },
                        )
                        .await
                        && map_res.status == 200
                        && map_res.soft_404_hint.is_none()
                        && map_res.body_len <= MAX_SINGLE_EXTERNAL_SOURCEMAP_BYTES
                        && external_sourcemap_bytes_used.saturating_add(map_res.body_len)
                            <= MAX_TOTAL_EXTERNAL_SOURCEMAP_BYTES
                        && map_res.body_preview.trim_start().starts_with('{')
                        && let Some(map_body) = load_http_artifact_body(
                            broker,
                            &map_res.artifact_hash,
                            MAX_SINGLE_EXTERNAL_SOURCEMAP_BYTES,
                        )
                    {
                        let (valid_sm, ext_sm) = extract_external_sourcemap_sources(
                            &map_body,
                            &mut external_sourcemap_text_budget,
                        );
                        if valid_sm {
                            external_sourcemap_bytes_used =
                                external_sourcemap_bytes_used.saturating_add(map_res.body_len);
                            artifact_hashes.push(map_res.artifact_hash.clone());
                            exposed_sourcemaps.push(json!({
                                "map_url": map_url,
                                "bytes": map_res.body_len,
                                "extracted_source_files": ext_sm.source_names,
                                "artifact_hash": map_res.artifact_hash,
                            }));
                            if !ext_sm.sources_text.is_empty() {
                                external_sourcemap_corpora
                                    .push((map_res.artifact_hash.clone(), ext_sm.sources_text));
                            }
                        }
                    }
                }
            }
        }
    }

    // 2nd-hop dynamic chunk discovery & bounded fetch (#86):
    // Dynamically reads Next.js `_devPagesManifest.json` / `_buildManifest.js`, Webpack chunk
    // hash tables, and Vite ESM imports, joins same-origin URLs, and fetches highest-value
    // business chunks through RuntimeBroker (respecting Scope, deny_rules, rate limit, and WAF).
    let mut dev_pages_manifest_body: Option<String> = None;
    if has_next_dev_assets && !waf_halted && max_dynamic_chunks > 0 {
        let dev_manifest_url =
            format!("{origin_str}/_next/static/development/_devPagesManifest.json");
        if let Ok(m_res) = broker
            .http_request(
                ctx.actor,
                &ctx.actor_id,
                HttpProbeRequest {
                    method: "GET".into(),
                    url: dev_manifest_url,
                    headers: base_headers.clone(),
                    body: None,
                    timeout_secs: Some(10),
                    intent_id: ctx.active_intent_id.clone(),
                    session_slot: None,
                    follow_redirects: false,
                    auth_role: probe_role.clone(),
                    suppress_ambient_headers: std::collections::BTreeSet::new(),
                },
            )
            .await
        {
            if m_res.waf_warning.is_some() || m_res.status == 429 {
                waf_halted = true;
            } else if m_res.status == 200 && m_res.soft_404_hint.is_none() {
                artifact_hashes.push(m_res.artifact_hash.clone());
                let body = load_http_artifact_body(broker, &m_res.artifact_hash, 128 * 1024)
                    .unwrap_or_else(|| m_res.body_preview.clone());
                dev_pages_manifest_body = Some(body);
            }
        }
    }

    let already_fetched: BTreeSet<String> = inspected_scripts.iter().cloned().collect();
    let mut discovered_dynamic_chunks = discover_dynamic_frontend_chunks(
        &effective_base,
        &origin_str,
        &hop1_bodies,
        dev_pages_manifest_body.as_deref(),
        &already_fetched,
    );
    let mut inspected_dynamic_chunks = Vec::new();
    let mut hop2_bodies: Vec<(String, String)> = Vec::new();
    for chunk_url in discovered_dynamic_chunks.iter().take(max_dynamic_chunks) {
        if waf_halted {
            break;
        }
        let Some((ch_headers, ch_role)) =
            subresource_fetch_auth(broker, chunk_url, &origin_str, &base_headers, &probe_role)
        else {
            continue;
        };
        if let Ok(ch_res) = broker
            .http_request(
                ctx.actor,
                &ctx.actor_id,
                HttpProbeRequest {
                    method: "GET".into(),
                    url: chunk_url.clone(),
                    headers: ch_headers,
                    body: None,
                    timeout_secs: Some(15),
                    intent_id: ctx.active_intent_id.clone(),
                    session_slot: None,
                    follow_redirects: false,
                    auth_role: ch_role,
                    suppress_ambient_headers: std::collections::BTreeSet::new(),
                },
            )
            .await
        {
            if ch_res.waf_warning.is_some() || ch_res.status == 429 {
                waf_halted = true;
                break;
            }
            if ch_res.status == 200 && ch_res.soft_404_hint.is_none() {
                inspected_dynamic_chunks.push(chunk_url.clone());
                artifact_hashes.push(ch_res.artifact_hash.clone());
                let ch_body =
                    load_http_artifact_body(broker, &ch_res.artifact_hash, MAX_BUNDLE_SCAN_BYTES)
                        .unwrap_or_else(|| ch_res.body_preview.clone());
                let non_vendor_ch = strip_webpack_vendor_eval_lines(&ch_body);
                if combined_corpus.len() < MAX_TOTAL_CORPUS_BYTES {
                    let remain = MAX_TOTAL_CORPUS_BYTES - combined_corpus.len();
                    combined_corpus.push('\n');
                    combined_corpus.push_str(&clip_utf8_bytes(&non_vendor_ch, remain));
                }
                if inline_sourcemap_budget > 0 {
                    let inline_maps =
                        extract_inline_sourcemap_sources(&ch_body, &mut inline_sourcemap_budget);
                    if !inline_maps.sources_text.is_empty() {
                        combined_corpus.push('\n');
                        combined_corpus.push_str(&inline_maps.sources_text);
                    }
                    if inline_maps.map_count > 0 && exposed_sourcemaps.len() < 12 {
                        exposed_sourcemaps.push(json!({
                            "map_url": format!("{chunk_url}#inline-sourcemap"),
                            "inline_maps": inline_maps.map_count,
                            "extracted_source_files": inline_maps.source_names,
                            "artifact_hash": ch_res.artifact_hash,
                        }));
                    }
                }
                hop2_bodies.push((chunk_url.clone(), non_vendor_ch));
            }
        }
    }

    // Bounded Hop-3 ESM follow-through (`v4.3` §3.1): penetrates thin entry shells
    // (`app.js -> core/ComponentRegistry.js -> services/DataLayer.js`) strictly within
    // the remaining `max_dynamic_chunks` ceiling.
    if !waf_halted && !hop2_bodies.is_empty() && inspected_dynamic_chunks.len() < max_dynamic_chunks
    {
        let mut already_fetched_hop3 = already_fetched.clone();
        already_fetched_hop3.extend(inspected_dynamic_chunks.iter().cloned());
        let hop3_chunks = discover_dynamic_frontend_chunks(
            &effective_base,
            &origin_str,
            &hop2_bodies,
            None,
            &already_fetched_hop3,
        );
        let hop3_quota = max_dynamic_chunks - inspected_dynamic_chunks.len();
        for chunk_url in hop3_chunks.iter().take(hop3_quota) {
            if waf_halted {
                break;
            }
            if !discovered_dynamic_chunks.contains(chunk_url) {
                discovered_dynamic_chunks.push(chunk_url.clone());
            }
            let Some((ch_headers, ch_role)) =
                subresource_fetch_auth(broker, chunk_url, &origin_str, &base_headers, &probe_role)
            else {
                continue;
            };
            if let Ok(ch_res) = broker
                .http_request(
                    ctx.actor,
                    &ctx.actor_id,
                    HttpProbeRequest {
                        method: "GET".into(),
                        url: chunk_url.clone(),
                        headers: ch_headers,
                        body: None,
                        timeout_secs: Some(15),
                        intent_id: ctx.active_intent_id.clone(),
                        session_slot: None,
                        follow_redirects: false,
                        auth_role: ch_role,
                        suppress_ambient_headers: std::collections::BTreeSet::new(),
                    },
                )
                .await
            {
                if ch_res.waf_warning.is_some() || ch_res.status == 429 {
                    waf_halted = true;
                    break;
                }
                if ch_res.status == 200 && ch_res.soft_404_hint.is_none() {
                    inspected_dynamic_chunks.push(chunk_url.clone());
                    artifact_hashes.push(ch_res.artifact_hash.clone());
                    let ch_body = load_http_artifact_body(
                        broker,
                        &ch_res.artifact_hash,
                        MAX_BUNDLE_SCAN_BYTES,
                    )
                    .unwrap_or_else(|| ch_res.body_preview.clone());
                    let non_vendor_ch = strip_webpack_vendor_eval_lines(&ch_body);
                    if combined_corpus.len() < MAX_TOTAL_CORPUS_BYTES {
                        let remain = MAX_TOTAL_CORPUS_BYTES - combined_corpus.len();
                        combined_corpus.push('\n');
                        combined_corpus.push_str(&clip_utf8_bytes(&non_vendor_ch, remain));
                    }
                    if inline_sourcemap_budget > 0 {
                        let inline_maps = extract_inline_sourcemap_sources(
                            &ch_body,
                            &mut inline_sourcemap_budget,
                        );
                        if !inline_maps.sources_text.is_empty() {
                            combined_corpus.push('\n');
                            combined_corpus.push_str(&inline_maps.sources_text);
                        }
                        if inline_maps.map_count > 0 && exposed_sourcemaps.len() < 12 {
                            exposed_sourcemaps.push(json!({
                                "map_url": format!("{chunk_url}#inline-sourcemap"),
                                "inline_maps": inline_maps.map_count,
                                "extracted_source_files": inline_maps.source_names,
                                "artifact_hash": ch_res.artifact_hash,
                            }));
                        }
                    }
                }
            }
        }
    }

    let mut api_routes = BTreeSet::new();
    for cap in route_re.captures_iter(&combined_corpus) {
        if let Some(raw) = cap.get(1).map(|m| m.as_str())
            && let Some(norm) = normalize_discovered_route(raw)
            && api_routes.len() < 160
        {
            api_routes.insert(norm);
        }
    }
    let static_deadline = std::time::Instant::now() + std::time::Duration::from_millis(200);
    let structural_routes =
        extract_structural_app_routes(&combined_corpus, &origin_str, 40, static_deadline);
    let (detected_url_templates, template_bound_routes) =
        bind_placeholder_url_templates(&combined_corpus, &origin_str, 24, static_deadline);
    for r in structural_routes.iter().chain(template_bound_routes.iter()) {
        if api_routes.len() < 192 {
            api_routes.insert(r.clone());
        }
    }

    // Harvest concrete HTTP verb + route + body parameter / enum hints + call-site target origin
    // from JS & SourceMap call sites, and append detected frontend API base prefixes (`#85`, `#86`, `#87`, `#89`).
    let mut detected_api_prefixes = extract_api_base_prefixes(&combined_corpus);
    let (_, mut declared_base_origins) = extract_declared_api_base_origins(&combined_corpus);
    for (_, sm_text) in &external_sourcemap_corpora {
        for p in extract_api_base_prefixes(sm_text) {
            if !detected_api_prefixes.contains(&p) {
                detected_api_prefixes.push(p);
            }
        }
        let (_, sm_bases) = extract_declared_api_base_origins(sm_text);
        for b in sm_bases {
            if !declared_base_origins.contains(&b) {
                declared_base_origins.push(b);
            }
        }
    }
    let raw_contracts = extract_frontend_api_contracts(&combined_corpus);
    let has_positive_client_wrapper = raw_contracts.iter().any(|c| c.uses_client_wrapper);
    let mut api_contracts =
        expand_contracts_with_api_prefixes(raw_contracts, &detected_api_prefixes);
    if !detected_api_prefixes.is_empty() && has_positive_client_wrapper {
        let base_routes: Vec<String> = api_routes.iter().cloned().collect();
        for r in base_routes {
            if !is_already_api_prefixed_route(&r) {
                for prefix in &detected_api_prefixes {
                    if api_routes.len() < 192 {
                        api_routes.insert(format!("{prefix}{r}"));
                    }
                }
            }
        }
    }
    for c in &api_contracts {
        if api_routes.len() < 192 {
            api_routes.insert(c.path.clone());
        }
    }
    let api_call_anchor_windows = extract_api_anchor_windows(&combined_corpus);

    let base_host = base_url.host_str().unwrap_or("");
    let is_ip_host = base_host.parse::<std::net::IpAddr>().is_ok();
    let root_domain: String = if is_ip_host {
        base_host.to_string()
    } else {
        let parts: Vec<&str> = base_host.split('.').collect();
        if parts.len() >= 2 {
            parts[parts.len() - 2..].join(".")
        } else {
            base_host.to_string()
        }
    };
    let dot_root_domain = format!(".{root_domain}");
    let mut related_origins = BTreeSet::new();
    for m in url_re.find_iter(&combined_corpus) {
        if let Ok(u) = url::Url::parse(m.as_str())
            && let Some(h) = u.host_str()
            && !root_domain.is_empty()
            && (if is_ip_host {
                h == root_domain
            } else {
                h == root_domain || h.ends_with(&dot_root_domain)
            })
            && related_origins.len() < 30
        {
            let orig = match u.port() {
                Some(p) => format!("{}://{}:{}", u.scheme(), h, p),
                None => format!("{}://{}", u.scheme(), h),
            };
            related_origins.insert(orig);
        }
    }

    let is_html_spa_origin = spa_catch_all_200
        || has_next_dev_assets
        || !hop1_urls.is_empty()
        || root_res.headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("content-type") && v.to_ascii_lowercase().contains("text/html")
        });
    let is_loopback_host = |h: &str| -> bool {
        matches!(
            h.trim()
                .trim_matches(['[', ']'])
                .to_ascii_lowercase()
                .as_str(),
            "localhost" | "127.0.0.1" | "::1"
        )
    };
    let state_snapshot = broker.store().read_arc().ok();
    let resolve_in_scope_canonical_origin = |candidate: &str| -> Option<String> {
        let norm_cand = holmes_kernel::normalize_web_origin_url(candidate)
            .unwrap_or_else(|| candidate.trim().trim_end_matches('/').to_string());
        if norm_cand.eq_ignore_ascii_case(&origin_str) {
            return Some(origin_str.clone());
        }
        let state = state_snapshot.as_ref()?;
        for t in state.targets.values() {
            if let TargetSpec::WebOrigin { origin, .. } = t {
                let norm_target = holmes_kernel::normalize_web_origin_url(origin)
                    .unwrap_or_else(|| origin.trim_end_matches('/').to_string());
                if norm_target.eq_ignore_ascii_case(&norm_cand) {
                    return Some(norm_target);
                }
            }
        }
        let Ok(cu) = url::Url::parse(&norm_cand) else {
            return None;
        };
        let ch = cu.host_str()?;
        let cp = cu.port_or_known_default();
        if is_loopback_host(ch) {
            for t in state.targets.values() {
                if let TargetSpec::WebOrigin { origin, .. } = t {
                    let norm_target = holmes_kernel::normalize_web_origin_url(origin)
                        .unwrap_or_else(|| origin.trim_end_matches('/').to_string());
                    if let Ok(tu) = url::Url::parse(&norm_target)
                        && let Some(th) = tu.host_str()
                        && is_loopback_host(th)
                        && tu.scheme().eq_ignore_ascii_case(cu.scheme())
                        && tu.port_or_known_default() == cp
                    {
                        return Some(norm_target);
                    }
                }
            }
        }
        state.is_network_in_scope(ch, cp).then_some(norm_cand)
    };
    let mut in_scope_declared_set: BTreeSet<String> = BTreeSet::new();
    for o in &declared_base_origins {
        if let Some(canon) = resolve_in_scope_canonical_origin(o)
            && !canon.eq_ignore_ascii_case(&origin_str)
        {
            in_scope_declared_set.insert(canon);
        }
    }
    let in_scope_declared_bases: Vec<String> = in_scope_declared_set.into_iter().collect();

    // Detect sibling JSON/API WebOrigin(s) in `state.targets` when probing an HTML SPA (`v4.2.3` `P1.8`):
    let sibling_api_origins: Vec<String> =
        if is_html_spa_origin && let Some(ref st) = state_snapshot {
            let mut sibs = BTreeSet::new();
            for t in st.targets.values() {
                if let TargetSpec::WebOrigin { origin, .. } = t {
                    let norm_target = holmes_kernel::normalize_web_origin_url(origin)
                        .unwrap_or_else(|| origin.trim_end_matches('/').to_string());
                    if norm_target.eq_ignore_ascii_case(&origin_str) {
                        continue;
                    }
                    let has_json_or_auth_signal = st.obs_by_artifact.values().any(|obs| {
                        obs.origin.eq_ignore_ascii_case(&norm_target)
                            && (obs
                                .content_type
                                .as_deref()
                                .is_some_and(|ct| ct.to_ascii_lowercase().contains("json"))
                                || matches!(
                                    obs.signal,
                                    EndpointSignal::AuthWall
                                        | EndpointSignal::Allowed
                                        | EndpointSignal::ClientError
                                ))
                    }) || st.penetration_ledger.values().any(|rec| {
                        rec.key.origin.eq_ignore_ascii_case(&norm_target)
                            && matches!(
                                rec.depth,
                                holmes_kernel::PenetrationDepth::HandlerReached
                                    | holmes_kernel::PenetrationDepth::Evaluated
                            )
                    });
                    if has_json_or_auth_signal {
                        sibs.insert(norm_target);
                    }
                }
            }
            sibs.into_iter().collect()
        } else {
            Vec::new()
        };

    let is_banned = |target_origin: &str, route: &str| -> bool {
        let Some(state) = state_snapshot.as_ref() else {
            return false;
        };
        url::Url::parse(target_origin)
            .ok()
            .and_then(|u| u.host_str().map(ToOwned::to_owned))
            .is_some_and(|host| state.policy.denied_by(&host, route).is_some())
    };

    let eff_probe_attempt_id = broker.resolve_effective_attempt_id(ctx.active_intent_id.as_deref());
    let mut discovered: Vec<EndpointObservation> = Vec::new();
    let mut seen_obs: BTreeSet<(String, String, String)> = BTreeSet::new();
    let mut push_discovered = |target_origin: &str, method: &str, route: &str| {
        if discovered.len() >= 320
            || !route.starts_with('/')
            || route.chars().any(char::is_whitespace)
            || holmes_kernel::is_static_asset_path(route)
            || is_banned(target_origin, route)
        {
            return;
        }
        let template = endpoint_path_template(route);
        if !seen_obs.insert((
            target_origin.to_string(),
            method.to_string(),
            template.clone(),
        )) {
            return;
        }
        let proto_spec = state_snapshot
            .as_ref()
            .and_then(|st| st.origin_protocol_extractors.get(target_origin));
        let observation = EndpointObservation {
            method: method.into(),
            origin: target_origin.into(),
            path: route.into(),
            path_template: template,
            operation: EndpointObservation::extract_operation_with_spec(
                method, route, None, None, proto_spec,
            ),
            role: "none".into(),
            vector: String::new(),
            status: None,
            signal: EndpointSignal::Discovered,
            content_type: None,
            body_len: 0,
            actor: ctx.actor,
            execution_id: None,
            artifact_hash: None,
            intent_id: ctx.active_intent_id.clone(),
            on_wire: false,
            observed_at_ms: now_ms(),
            req_header_names: BTreeSet::new(),
            req_body_keys: BTreeSet::new(),
            response_envelope_deny_hint: false,
            envelope_verdict: None,
            business_code: None,
            attempt_id: eff_probe_attempt_id.clone(),
            explicit_ban_signature: false,
        };
        if observation.validate().is_ok() {
            discovered.push(observation);
        }
    };

    // Declaration-first origin binding (`#87` Item 4.1, `#89.5d`):
    // - Contracts bound via explicit URL, `${BASE_URL}`, or HTTP client wrapper (`axios`/`fetcher`/`apiFetch`)
    //   register ONLY to that target origin (when in scope);
    // - Bare browser `fetch("/...")` and frontend-local routes (`target_origin == None`) stay on `origin_str`
    //   instead of being hijacked onto an external API host!
    let contract_templates: BTreeSet<String> = api_contracts
        .iter()
        .map(|c| endpoint_path_template(&c.path))
        .collect();
    let mut pending_sibling_routes: Vec<(String, String, String)> = Vec::new();
    for contract in &api_contracts {
        let resolved_contract_orig = contract
            .target_origin
            .as_deref()
            .and_then(&resolve_in_scope_canonical_origin);
        let dest_orig: &str = resolved_contract_orig
            .as_deref()
            .or_else(|| {
                (contract.uses_client_wrapper && in_scope_declared_bases.len() == 1)
                    .then(|| in_scope_declared_bases[0].as_str())
            })
            .unwrap_or(origin_str.as_str());
        push_discovered(dest_orig, &contract.method, &contract.path);
        let is_fe_local =
            contract.path.starts_with("/_next/") || contract.path.starts_with("/__nextjs");
        let matches_api_prefix = !is_fe_local
            && (detected_api_prefixes
                .iter()
                .any(|p| contract.path == *p || contract.path.starts_with(&format!("{p}/")))
                || contract.path.starts_with("/v1/")
                || contract.path.starts_with("/v2/")
                || contract.path.starts_with("/api/"));
        if dest_orig == origin_str
            && in_scope_declared_bases.is_empty()
            && sibling_api_origins.len() == 1
            && !is_fe_local
            && (contract.uses_client_wrapper || matches_api_prefix)
        {
            pending_sibling_routes.push((
                sibling_api_origins[0].clone(),
                contract.method.clone(),
                contract.path.clone(),
            ));
        }
    }
    for route in &api_routes {
        let tmpl = endpoint_path_template(route);
        if contract_templates.contains(&tmpl) {
            continue;
        }
        let is_fe_local = route.starts_with("/_next/") || route.starts_with("/__nextjs");
        let matches_api_prefix = !is_fe_local
            && ((!detected_api_prefixes.is_empty()
                && detected_api_prefixes
                    .iter()
                    .any(|p| route == p || route.starts_with(&format!("{p}/"))))
                || route.starts_with("/v1/")
                || route.starts_with("/v2/")
                || route.starts_with("/api/"));
        let route_dest = if matches_api_prefix && in_scope_declared_bases.len() == 1 {
            in_scope_declared_bases[0].as_str()
        } else if matches_api_prefix
            && in_scope_declared_bases.is_empty()
            && sibling_api_origins.len() == 1
        {
            sibling_api_origins[0].as_str()
        } else {
            origin_str.as_str()
        };
        push_discovered(route_dest, EndpointCoverageNode::DISCOVERED_METHOD, route);
    }
    let mut sibling_projected_unconfirmed: Vec<EndpointObservation> = Vec::new();
    for (sib_orig, method, path) in pending_sibling_routes {
        if !is_banned(&sib_orig, &path) {
            let template = endpoint_path_template(&path);
            if seen_obs.insert((sib_orig.clone(), method.clone(), template.clone())) {
                let proto_spec = state_snapshot
                    .as_ref()
                    .and_then(|st| st.origin_protocol_extractors.get(&sib_orig));
                let observation = EndpointObservation {
                    method: method.clone(),
                    origin: sib_orig,
                    path: path.clone(),
                    path_template: template,
                    operation: EndpointObservation::extract_operation_with_spec(
                        &method, &path, None, None, proto_spec,
                    ),
                    role: "none".into(),
                    vector: String::new(),
                    status: None,
                    signal: EndpointSignal::Discovered,
                    content_type: None,
                    body_len: 0,
                    actor: ctx.actor,
                    execution_id: None,
                    artifact_hash: None,
                    intent_id: ctx.active_intent_id.clone(),
                    on_wire: false,
                    observed_at_ms: now_ms(),
                    req_header_names: BTreeSet::new(),
                    req_body_keys: BTreeSet::new(),
                    response_envelope_deny_hint: false,
                    envelope_verdict: None,
                    business_code: None,
                    attempt_id: eff_probe_attempt_id.clone(),
                    explicit_ban_signature: false,
                };
                if observation.validate().is_ok() {
                    sibling_projected_unconfirmed.push(observation);
                }
            }
        }
    }
    if !discovered.is_empty() || !sibling_projected_unconfirmed.is_empty() {
        // Canary-differential positive `StaticConfirmed` promotion (`v4.2.2` `P4.1` + `v4.3` §3.3 — ZERO deletions):
        // 1. Preflight probes carry origin-scoped `auth_profile` headers;
        // 2. 100% ZERO deletions: every non-differing, write-method, wildcard, or unprobed candidate stays
        //    in `source: "discovered"` (`StaticUnconfirmed`), never dropping Express/Fastify/Gin/Koa routes
        //    whose `OPTIONS` returns 404;
        // 3. `source: "static_confirmed"` promotion is strictly restricted to concrete read-only `"GET"`
        //    candidates on non-catch-all-200 origins showing positive non-404 / non-authwall handler differences,
        //    never polluting `unprobed_write_endpoints` or blocking `E8`.
        const MAX_CANARY_DIFF_CHECKS: usize = 12;
        let mut static_confirmed_obs: Vec<EndpointObservation> = Vec::new();
        let mut static_unconfirmed_obs: Vec<EndpointObservation> = Vec::new();
        type CanaryShape = (u16, bool, u64);
        type OriginCanaryEntry = (Option<CanaryShape>, BTreeMap<String, String>);
        if !waf_halted {
            let mut origin_canaries: BTreeMap<String, OriginCanaryEntry> = BTreeMap::new();
            let mut checks_used = 0usize;
            for obs in discovered {
                let is_concrete_get = obs.method.eq_ignore_ascii_case("GET");
                let on_spa_catch_all =
                    obs.origin.eq_ignore_ascii_case(&origin_str) && spa_catch_all_200;
                if !is_concrete_get || on_spa_catch_all || checks_used >= MAX_CANARY_DIFF_CHECKS {
                    static_unconfirmed_obs.push(obs);
                    continue;
                }
                let (get_canary_opt, orig_headers) = if let Some(cached) =
                    origin_canaries.get(&obs.origin)
                {
                    cached.clone()
                } else {
                    let mut hdrs = BTreeMap::new();
                    if obs.origin.eq_ignore_ascii_case(&origin_str) {
                        hdrs = base_headers.clone();
                    } else if let Some(prof) = &probe_role {
                        let _ = apply_auth_profile_for_url(broker, prof, &obs.origin, &mut hdrs);
                    }
                    let canary_url = format!("{}/__holmes_canary_{canary_slug}", obs.origin);
                    let get_c = broker
                        .preflight_canary_probe_with_headers(ctx.actor, "GET", &canary_url, &hdrs)
                        .await
                        .ok();
                    if let Some((404, _, c_len)) = get_c {
                        let _ = broker.store().calibrate_origin_baseline(
                            ctx.actor,
                            &ctx.actor_id,
                            &obs.origin,
                            404,
                            c_len,
                            None,
                            Some("auto-calibrated 404 canary skeleton".into()),
                        );
                    }
                    let entry = (get_c, hdrs);
                    origin_canaries.insert(obs.origin.clone(), entry.clone());
                    entry
                };
                let Some((c_st, _c_allow, c_len)) = get_canary_opt else {
                    static_unconfirmed_obs.push(obs);
                    continue;
                };
                let concrete_path: String = obs
                    .path
                    .split('/')
                    .map(|seg| {
                        if (seg.starts_with('{') && seg.ends_with('}')) || seg.starts_with(':') {
                            "00000000-0000-0000-0000-000000000000"
                        } else {
                            seg
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("/");
                let probe_url = format!("{}{}", obs.origin, concrete_path);
                checks_used += 1;
                let differs_positively = match broker
                    .preflight_canary_probe_with_headers(
                        ctx.actor,
                        "GET",
                        &probe_url,
                        &orig_headers,
                    )
                    .await
                {
                    Ok((st_code, _has_allow, b_len)) => {
                        let is_non_authwall_handler_status =
                            matches!(st_code, 200..=299 | 400 | 422);
                        let c_is_catch_all_200 = (200..300).contains(&c_st);
                        is_non_authwall_handler_status
                            && !c_is_catch_all_200
                            && (st_code != c_st || b_len.abs_diff(c_len) > (c_len / 5).max(64))
                    }
                    Err(_) => false,
                };
                if differs_positively {
                    static_confirmed_obs.push(obs);
                } else {
                    static_unconfirmed_obs.push(obs);
                }
            }
        } else {
            static_unconfirmed_obs = discovered;
        }
        if !static_confirmed_obs.is_empty() {
            let _ = broker.store().append_latest(
                ctx.actor,
                &ctx.actor_id,
                Event::EndpointsObserved {
                    observations: static_confirmed_obs,
                    source: "static_confirmed".into(),
                },
            );
        }
        static_unconfirmed_obs.extend(sibling_projected_unconfirmed);
        if !static_unconfirmed_obs.is_empty() {
            let _ = broker.store().append_latest(
                ctx.actor,
                &ctx.actor_id,
                Event::EndpointsObserved {
                    observations: static_unconfirmed_obs,
                    source: "discovered".into(),
                },
            );
        }
    }

    // Record external `.js.map` `sourcesContent` endpoints strictly under `provenance = "greybox_sourcemap"`
    // (`on_wire = false`, closed-whitelist atom sanitized) so unverified SourceMap routes enter
    // `raw_static_candidates_count` without inflating `penetration_ledger` (`WP9` `B4` / `14.3`).
    if !external_sourcemap_corpora.is_empty() {
        let is_valid_route_atom = |r: &str| -> bool {
            !r.is_empty()
                && r.len() <= 160
                && r.starts_with('/')
                && !r.contains("..")
                && r.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(
                            b,
                            b'.' | b'_' | b'~' | b':' | b'/' | b'{' | b'}' | b'[' | b']' | b'-'
                        )
                })
        };
        let sanitize_body_key_atom = |raw: &str| -> Option<String> {
            let t = raw.trim();
            (!t.is_empty()
                && t.len() <= 48
                && t.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')))
            .then(|| t.to_string())
        };
        let active_att_id = holmes_runtime::current_active_attempt_id();
        let mut greybox_sm_obs: Vec<EndpointObservation> = Vec::new();
        let mut seen_sm_obs: BTreeSet<(String, String, String)> = BTreeSet::new();

        for (map_art_hash, sm_text) in &external_sourcemap_corpora {
            let sm_raw_contracts = extract_frontend_api_contracts(sm_text);
            let sm_contracts =
                expand_contracts_with_api_prefixes(sm_raw_contracts, &detected_api_prefixes);
            let mut sm_contract_templates: BTreeSet<String> = BTreeSet::new();

            for c in sm_contracts {
                let m_up = c.method.trim().to_ascii_uppercase();
                if !matches!(
                    m_up.as_str(),
                    "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS" | "*"
                ) {
                    continue;
                }
                let Some(clean_route) = normalize_discovered_route(&c.path)
                    .or_else(|| is_valid_route_atom(&c.path).then(|| c.path.clone()))
                else {
                    continue;
                };
                if !is_valid_route_atom(&clean_route)
                    || holmes_kernel::is_static_asset_path(&clean_route)
                {
                    continue;
                }
                let resolved_orig = c
                    .target_origin
                    .as_deref()
                    .and_then(&resolve_in_scope_canonical_origin);
                let dest_orig: &str = resolved_orig
                    .as_deref()
                    .or_else(|| {
                        (c.uses_client_wrapper && in_scope_declared_bases.len() == 1)
                            .then(|| in_scope_declared_bases[0].as_str())
                    })
                    .unwrap_or(origin_str.as_str());
                if is_banned(dest_orig, &clean_route) {
                    continue;
                }
                let template = endpoint_path_template(&clean_route);
                if !is_valid_route_atom(&template) {
                    continue;
                }
                sm_contract_templates.insert(template.clone());
                if api_routes.len() < 192 {
                    api_routes.insert(clean_route.clone());
                }
                if !api_contracts
                    .iter()
                    .any(|ex| ex.method == m_up && ex.path == clean_route)
                    && api_contracts.len() < 128
                {
                    let mut c_copy = c.clone();
                    c_copy.method = m_up.clone();
                    c_copy.path = clean_route.clone();
                    api_contracts.push(c_copy);
                }
                if greybox_sm_obs.len() >= 320
                    || !seen_sm_obs.insert((dest_orig.to_string(), m_up.clone(), template.clone()))
                {
                    continue;
                }
                let mut clean_keys = BTreeSet::new();
                for bk in &c.body_keys {
                    if clean_keys.len() >= 12 {
                        break;
                    }
                    if let Some(atom) = sanitize_body_key_atom(bk) {
                        clean_keys.insert(atom);
                    }
                }
                let sm_proto_spec = state_snapshot
                    .as_ref()
                    .and_then(|st| st.origin_protocol_extractors.get(dest_orig));
                let obs = EndpointObservation {
                    method: m_up.clone(),
                    origin: dest_orig.to_string(),
                    path: clean_route.clone(),
                    path_template: template,
                    operation: EndpointObservation::extract_operation_with_spec(
                        &m_up,
                        &clean_route,
                        None,
                        None,
                        sm_proto_spec,
                    ),
                    role: "none".into(),
                    vector: String::new(),
                    status: None,
                    signal: EndpointSignal::Discovered,
                    content_type: None,
                    body_len: 0,
                    actor: ctx.actor,
                    execution_id: None,
                    artifact_hash: Some(map_art_hash.clone()),
                    intent_id: ctx.active_intent_id.clone(),
                    on_wire: false,
                    observed_at_ms: now_ms(),
                    req_header_names: BTreeSet::new(),
                    req_body_keys: clean_keys,
                    response_envelope_deny_hint: false,
                    envelope_verdict: None,
                    business_code: None,
                    attempt_id: active_att_id.clone(),
                    explicit_ban_signature: false,
                };
                if obs.validate().is_ok() {
                    greybox_sm_obs.push(obs);
                }
            }

            let sm_deadline = std::time::Instant::now() + std::time::Duration::from_millis(120);
            let mut sm_routes: BTreeSet<String> = BTreeSet::new();
            for cap in route_re.captures_iter(sm_text) {
                if let Some(raw) = cap.get(1).map(|m| m.as_str())
                    && let Some(norm) = normalize_discovered_route(raw)
                    && is_valid_route_atom(&norm)
                    && sm_routes.len() < 160
                {
                    sm_routes.insert(norm);
                }
            }
            for sr in extract_structural_app_routes(sm_text, &origin_str, 40, sm_deadline) {
                if is_valid_route_atom(&sr) && sm_routes.len() < 192 {
                    sm_routes.insert(sr);
                }
            }
            let (_, sm_tmpl_routes) =
                bind_placeholder_url_templates(sm_text, &origin_str, 24, sm_deadline);
            for tr in sm_tmpl_routes {
                if is_valid_route_atom(&tr) && sm_routes.len() < 192 {
                    sm_routes.insert(tr);
                }
            }
            for r in sm_routes {
                if holmes_kernel::is_static_asset_path(&r) {
                    continue;
                }
                let template = endpoint_path_template(&r);
                if !is_valid_route_atom(&template) || sm_contract_templates.contains(&template) {
                    continue;
                }
                let is_fe_local = r.starts_with("/_next/") || r.starts_with("/__nextjs");
                let matches_api_prefix = !is_fe_local
                    && ((!detected_api_prefixes.is_empty()
                        && detected_api_prefixes
                            .iter()
                            .any(|p| r == *p || r.starts_with(&format!("{p}/"))))
                        || r.starts_with("/v1/")
                        || r.starts_with("/v2/")
                        || r.starts_with("/api/"));
                let route_dest = if matches_api_prefix && in_scope_declared_bases.len() == 1 {
                    in_scope_declared_bases[0].as_str()
                } else if matches_api_prefix
                    && in_scope_declared_bases.is_empty()
                    && sibling_api_origins.len() == 1
                {
                    sibling_api_origins[0].as_str()
                } else {
                    origin_str.as_str()
                };
                if is_banned(route_dest, &r) {
                    continue;
                }
                if api_routes.len() < 192 {
                    api_routes.insert(r.clone());
                }
                let disc_m = EndpointCoverageNode::DISCOVERED_METHOD.to_string();
                if greybox_sm_obs.len() >= 320
                    || !seen_sm_obs.insert((
                        route_dest.to_string(),
                        disc_m.clone(),
                        template.clone(),
                    ))
                {
                    continue;
                }
                let obs = EndpointObservation {
                    method: disc_m,
                    origin: route_dest.to_string(),
                    path: r,
                    path_template: template,
                    operation: EndpointObservation::DEFAULT_OPERATION.into(),
                    role: "none".into(),
                    vector: String::new(),
                    status: None,
                    signal: EndpointSignal::Discovered,
                    content_type: None,
                    body_len: 0,
                    actor: ctx.actor,
                    execution_id: None,
                    artifact_hash: Some(map_art_hash.clone()),
                    intent_id: ctx.active_intent_id.clone(),
                    on_wire: false,
                    observed_at_ms: now_ms(),
                    req_header_names: BTreeSet::new(),
                    req_body_keys: BTreeSet::new(),
                    response_envelope_deny_hint: false,
                    envelope_verdict: None,
                    business_code: None,
                    attempt_id: active_att_id.clone(),
                    explicit_ban_signature: false,
                };
                if obs.validate().is_ok() {
                    greybox_sm_obs.push(obs);
                }
            }
        }

        for chunk in greybox_sm_obs.chunks(400) {
            let _ = broker.store().append_latest(
                ctx.actor,
                &ctx.actor_id,
                Event::EndpointsObserved {
                    observations: chunk.to_vec(),
                    source: "greybox_sourcemap".into(),
                },
            );
        }
    }

    let anon_callsites: BTreeSet<String> = extract_anonymous_public_js_callsites(&combined_corpus)
        .into_iter()
        .filter(|route| !is_banned(&origin_str, route))
        .collect();
    if !anon_callsites.is_empty() {
        let existing_anon = broker
            .store()
            .read_arc()
            .ok()
            .map(|s| s.fixture_bag.anonymous_public_callsites.clone())
            .unwrap_or_default();
        let delta_anon: BTreeSet<String> =
            anon_callsites.difference(&existing_anon).cloned().collect();
        if !delta_anon.is_empty() {
            let _ = broker.store().record_anonymous_public_callsites(
                ctx.actor,
                &ctx.actor_id,
                delta_anon,
            );
        }
    }

    let mut auth_and_signing_hints = BTreeSet::new();
    for cap in signer_re.captures_iter(&combined_corpus) {
        if let Some(m) = cap.get(1) {
            auth_and_signing_hints.insert(m.as_str().to_string());
        }
    }

    let mut potential_secrets = BTreeSet::new();
    for m in secret_re.find_iter(&combined_corpus) {
        if potential_secrets.len() < 15 {
            potential_secrets.insert(m.as_str().chars().take(80).collect::<String>());
        }
    }

    let extracted_api_contracts_json: Vec<Value> = api_contracts
        .iter()
        .take(64)
        .map(|c| {
            let resolved_origin = c
                .target_origin
                .as_deref()
                .and_then(&resolve_in_scope_canonical_origin)
                .unwrap_or_else(|| origin_str.clone());
            json!({
                "method": c.method,
                "path": c.path,
                "path_template": endpoint_path_template(&c.path),
                "target_origin": resolved_origin,
                "body_keys": c.body_keys,
                "enum_hints": c.enum_hints,
            })
        })
        .collect();

    // Optional gated CORS origin-reflection baseline probe via `RuntimeBroker` (`#84` Step 3):
    // strictly traverses Risk Gate #1 (Scope, deny_rules, rate_limit_ms, and EgressProxy/upstream_proxy).
    let cors_baseline = if args
        .get("check_cors")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        let canary_origin = "https://cors-canary.holmes.invalid";
        let mut cors_headers = base_headers.clone();
        cors_headers.insert("Origin".into(), canary_origin.into());
        match broker
            .http_request(
                ctx.actor,
                &ctx.actor_id,
                HttpProbeRequest {
                    method: "GET".into(),
                    url: format!("{origin_str}/"),
                    headers: cors_headers,
                    body: None,
                    timeout_secs: Some(10),
                    intent_id: ctx.active_intent_id.clone(),
                    session_slot: None,
                    follow_redirects: false,
                    auth_role: probe_role.clone(),
                    suppress_ambient_headers: std::collections::BTreeSet::new(),
                },
            )
            .await
        {
            Ok(cors_res) => {
                artifact_hashes.push(cors_res.artifact_hash.clone());
                let acao = cors_res
                    .headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("access-control-allow-origin"))
                    .map(|(_, v)| v.trim().to_string());
                let acac = cors_res
                    .headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("access-control-allow-credentials"))
                    .map(|(_, v)| v.trim().to_string());
                let credentialed_reflection = acao
                    .as_deref()
                    .is_some_and(|v| v.eq_ignore_ascii_case(canary_origin))
                    && acac
                        .as_deref()
                        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
                Some(json!({
                    "probed_origin_header": canary_origin,
                    "access_control_allow_origin": acao,
                    "access_control_allow_credentials": acac,
                    "credentialed_origin_reflection": credentialed_reflection,
                    "recommended_granularity": if credentialed_reflection { Some("origin_config") } else { None },
                    "recommended_root_cause_key": if credentialed_reflection {
                        Some(format!("origin://{origin_str}#cors-credentialed-reflection"))
                    } else {
                        None
                    },
                    "artifact_hash": cors_res.artifact_hash,
                }))
            }
            Err(err) => Some(json!({ "error": err.to_string() })),
        }
    } else {
        None
    };

    let mut report = json!({
        "origin": origin_str,
        "root_status": root_res.status,
        "final_url": root_res.final_url,
        "redirect_location": root_res.redirect_location,
        "waf_warning": root_res.waf_warning,
        "waf_halted": waf_halted,
        "spa_catch_all_200": spa_catch_all_200,
        "soft_404_baseline": {
            "web_canary_status": canary_web.as_ref().map(|c| c.status),
            "web_canary_len": canary_web.as_ref().map(|c| c.body_len),
            "api_canary_status": canary_api.as_ref().map(|c| c.status),
            "api_canary_len": canary_api.as_ref().map(|c| c.body_len),
            "guidance": if spa_catch_all_200 {
                "CRITICAL: Frontend SPA catch-all returns HTTP 200 HTML shell on random paths! Ignore HTML 200 responses near canary length; only trust JSON/API responses or distinct status/body."
            } else {
                "Random canary did NOT return a catch-all 200 HTML shell."
            }
        },
        "tech_stack": tech_stack,
        "inspected_js_bundles": inspected_scripts,
        "skipped_runtime_shells": skipped_runtime_shells,
        "discovered_dynamic_chunks": discovered_dynamic_chunks,
        "inspected_dynamic_chunks": inspected_dynamic_chunks,
        "detected_api_prefixes": detected_api_prefixes,
        "detected_url_templates": detected_url_templates,
        "template_bound_routes": template_bound_routes,
        "declared_api_base_origins": declared_base_origins,
        "exposed_sourcemaps": exposed_sourcemaps,
        "extracted_api_routes": api_routes,
        "extracted_api_contracts": extracted_api_contracts_json,
        "api_call_anchor_windows": api_call_anchor_windows,
        "related_in_domain_origins": related_origins,
        "auth_and_signing_hints": auth_and_signing_hints,
        "potential_hardcoded_secrets": potential_secrets,
        "available_auth_profiles": list_auth_profile_names(broker),
        "evidence_artifact_hashes": artifact_hashes,
    });
    if let Some(cb) = cors_baseline
        && let Value::Object(ref mut map) = report
    {
        map.insert("cors_baseline".into(), cb);
    }

    if let Ok(bytes) = serde_json::to_vec_pretty(&report)
        && let Ok(meta) = broker.store().store_artifact(
            ctx.actor,
            &ctx.actor_id,
            "application/json",
            format!("web_surface_probe {origin_str}"),
            &bytes,
        )
        && let Value::Object(mut map) = report
    {
        map.insert("summary_artifact_hash".into(), Value::String(meta.hash));
        return Ok(Value::Object(map));
    }

    Ok(report)
}

pub(super) fn same_origin_str(u: &url::Url) -> String {
    match u.port() {
        Some(p) => format!("{}://{}:{}", u.scheme(), u.host_str().unwrap_or(""), p),
        None => format!("{}://{}", u.scheme(), u.host_str().unwrap_or("")),
    }
}

/// Gate and scope-bind subresource (`<script>`, `.js.map`, dynamic chunk) fetches during
/// `web_surface_probe`:
/// - Returns `None` for invalid or out-of-scope third-party CDN URLs so we never waste requests
///   or pollute `events.jsonl` with `Origin-Pinning` / `OutOfScope` denials.
/// - Preserves `base_headers` + `probe_role` only on the primary probed origin (or another
///   in-scope origin explicitly permitted by `apply_auth_profile_for_url`); other in-scope CDN
///   origins are fetched anonymously (`BTreeMap::new(), None`).
fn subresource_fetch_auth(
    broker: &RuntimeBroker,
    target_url: &str,
    primary_origin: &str,
    base_headers: &BTreeMap<String, String>,
    probe_role: &Option<String>,
) -> Option<(BTreeMap<String, String>, Option<String>)> {
    let parsed = url::Url::parse(target_url).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    let host = parsed.host_str()?;
    let port = parsed.port_or_known_default();
    if let Ok(st) = broker.store().read_arc()
        && !st.is_network_in_scope(host, port)
    {
        return None;
    }
    let target_orig = same_origin_str(&parsed);
    if target_orig.eq_ignore_ascii_case(primary_origin) {
        return Some((base_headers.clone(), probe_role.clone()));
    }
    if let Some(prof) = probe_role {
        let mut cross_headers = BTreeMap::new();
        if apply_auth_profile_for_url(broker, prof, target_url, &mut cross_headers).is_ok() {
            return Some((cross_headers, Some(prof.clone())));
        }
    }
    Some((BTreeMap::new(), None))
}
