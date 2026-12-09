use super::bundle_scan::{
    discover_dynamic_frontend_chunks, extract_api_base_prefixes, extract_inline_sourcemap_sources,
    is_manifest_script, is_runtime_shell_script, strip_webpack_vendor_eval_lines,
};
use super::traffic_search::{
    expand_contracts_with_api_prefixes, extract_anonymous_public_js_callsites,
    extract_api_anchor_windows, extract_declared_api_base_origins, extract_frontend_api_contracts,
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
            },
        )
        .await
        .ok();

    let spa_catch_all_200 = canary_web.as_ref().is_some_and(|c| {
        c.status == 200
            && (c.soft_404_hint.is_some()
                || root_res.body_len.abs_diff(c.body_len) <= (root_res.body_len / 5).max(128))
    });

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
        regex::Regex::new(r#"(?i)<script[^>]+src=["']([^"']+\.js(?:\?[^"']*)?)["']"#).unwrap();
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

    let mut combined_corpus =
        load_http_artifact_body(broker, &root_res.artifact_hash, MAX_BUNDLE_SCAN_BYTES)
            .unwrap_or_else(|| root_res.body_preview.clone());
    let mut manifest_script_urls = Vec::new();
    let mut app_script_urls = Vec::new();
    let mut skipped_runtime_shells = Vec::new();
    let effective_base = root_res
        .final_url
        .as_deref()
        .and_then(|u| url::Url::parse(u).ok())
        .unwrap_or_else(|| base_url.clone());

    let mut has_next_dev_assets = combined_corpus.contains("/_next/static/development/");
    for cap in script_re.captures_iter(&combined_corpus) {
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
    let mut waf_halted = root_res.waf_warning.is_some() || root_res.status == 429;
    let mut external_map_probes = 0usize;

    for js_url in &hop1_urls {
        if waf_halted {
            break;
        }
        if let Ok(js_res) = broker
            .http_request(
                ctx.actor,
                &ctx.actor_id,
                HttpProbeRequest {
                    method: "GET".into(),
                    url: js_url.clone(),
                    headers: base_headers.clone(),
                    body: None,
                    timeout_secs: Some(15),
                    intent_id: ctx.active_intent_id.clone(),
                    session_slot: None,
                    follow_redirects: false,
                    auth_role: probe_role.clone(),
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

                // Check `.map` SourceMap exposure on up to 2 primary non-manifest app bundles.
                if !is_manifest_script(js_url) && external_map_probes < 2 {
                    external_map_probes += 1;
                    let clean_js = js_url.split('?').next().unwrap_or(js_url);
                    let map_url = format!("{clean_js}.map");
                    if let Ok(map_res) = broker
                        .http_request(
                            ctx.actor,
                            &ctx.actor_id,
                            HttpProbeRequest {
                                method: "GET".into(),
                                url: map_url.clone(),
                                headers: base_headers.clone(),
                                body: None,
                                timeout_secs: Some(10),
                                intent_id: ctx.active_intent_id.clone(),
                                session_slot: None,
                                follow_redirects: false,
                                auth_role: probe_role.clone(),
                            },
                        )
                        .await
                        && map_res.status == 200
                        && map_res.soft_404_hint.is_none()
                        && map_res.body_preview.trim_start().starts_with('{')
                        && map_res.body_preview.contains("\"sources\"")
                    {
                        exposed_sourcemaps.push(json!({
                            "map_url": map_url,
                            "bytes": map_res.body_len,
                            "artifact_hash": map_res.artifact_hash,
                        }));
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
    let discovered_dynamic_chunks = discover_dynamic_frontend_chunks(
        &effective_base,
        &origin_str,
        &hop1_bodies,
        dev_pages_manifest_body.as_deref(),
        &already_fetched,
    );
    let mut inspected_dynamic_chunks = Vec::new();
    for chunk_url in discovered_dynamic_chunks.iter().take(max_dynamic_chunks) {
        if waf_halted {
            break;
        }
        if let Ok(ch_res) = broker
            .http_request(
                ctx.actor,
                &ctx.actor_id,
                HttpProbeRequest {
                    method: "GET".into(),
                    url: chunk_url.clone(),
                    headers: base_headers.clone(),
                    body: None,
                    timeout_secs: Some(15),
                    intent_id: ctx.active_intent_id.clone(),
                    session_slot: None,
                    follow_redirects: false,
                    auth_role: probe_role.clone(),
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

    // Harvest concrete HTTP verb + route + body parameter / enum hints + call-site target origin
    // from JS & SourceMap call sites, and append detected frontend API base prefixes (`#85`, `#86`, `#87`, `#89`).
    let detected_api_prefixes = extract_api_base_prefixes(&combined_corpus);
    let (_, declared_base_origins) = extract_declared_api_base_origins(&combined_corpus);
    let raw_contracts = extract_frontend_api_contracts(&combined_corpus);
    let api_contracts = expand_contracts_with_api_prefixes(raw_contracts, &detected_api_prefixes);
    if !detected_api_prefixes.is_empty() {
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

    let state_snapshot = broker.store().read_arc().ok();
    let is_in_scope_origin = |candidate: &str| -> bool {
        if candidate.eq_ignore_ascii_case(&origin_str) {
            return true;
        }
        let Some(state) = state_snapshot.as_ref() else {
            return false;
        };
        if state.targets.values().any(|t| match t {
            TargetSpec::WebOrigin { origin, .. } => holmes_kernel::normalize_web_origin_url(origin)
                .as_deref()
                .unwrap_or_else(|| origin.trim_end_matches('/'))
                .eq_ignore_ascii_case(candidate),
            _ => false,
        }) {
            return true;
        }
        if let Ok(u) = url::Url::parse(candidate)
            && let Some(h) = u.host_str()
        {
            return state.is_network_in_scope(h, u.port_or_known_default());
        }
        false
    };
    let in_scope_declared_bases: Vec<String> = declared_base_origins
        .iter()
        .filter(|o| is_in_scope_origin(o))
        .cloned()
        .collect();

    let is_banned = |target_origin: &str, route: &str| -> bool {
        let Some(state) = state_snapshot.as_ref() else {
            return false;
        };
        url::Url::parse(target_origin)
            .ok()
            .and_then(|u| u.host_str().map(ToOwned::to_owned))
            .is_some_and(|host| state.policy.denied_by(&host, route).is_some())
    };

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
        let observation = EndpointObservation {
            method: method.into(),
            origin: target_origin.into(),
            path: route.into(),
            path_template: template,
            operation: EndpointObservation::extract_operation(method, route, None),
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
    for contract in &api_contracts {
        let dest_orig = contract
            .target_origin
            .as_deref()
            .filter(|o| is_in_scope_origin(o))
            .unwrap_or(origin_str.as_str());
        push_discovered(dest_orig, &contract.method, &contract.path);
    }
    for route in &api_routes {
        let tmpl = endpoint_path_template(route);
        if contract_templates.contains(&tmpl) {
            continue;
        }
        let is_fe_local = route.starts_with("/_next/") || route.starts_with("/__nextjs");
        let matches_api_prefix = !is_fe_local
            && !detected_api_prefixes.is_empty()
            && detected_api_prefixes
                .iter()
                .any(|p| route == p || route.starts_with(&format!("{p}/")));
        let route_dest = if matches_api_prefix && in_scope_declared_bases.len() == 1 {
            in_scope_declared_bases[0].as_str()
        } else {
            origin_str.as_str()
        };
        push_discovered(route_dest, EndpointCoverageNode::DISCOVERED_METHOD, route);
    }
    if !discovered.is_empty() {
        let _ = broker.store().append_latest(
            ctx.actor,
            &ctx.actor_id,
            Event::EndpointsObserved {
                observations: discovered,
                source: "discovered".into(),
            },
        );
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
                .filter(|o| is_in_scope_origin(o))
                .unwrap_or(origin_str.as_str());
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
