//! Frontend SPA, Webpack/Vite chunk, and SourceMap API contract extraction (`web_surface_probe`).

use super::browser_auth::{apply_auth_profile_for_url, list_auth_profile_names};
use super::{ToolContext, clip_utf8_bytes, now_ms, opt_str, req_str};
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
pub(super) async fn execute_web_surface_probe(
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FrontendApiContract {
    pub method: String,
    pub path: String,
    pub target_origin: Option<String>,
    pub body_keys: BTreeSet<String>,
    pub enum_hints: BTreeSet<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct InlineSourceMapExtraction {
    pub map_count: usize,
    pub source_names: Vec<String>,
    pub sources_text: String,
}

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

pub(super) fn chunk_security_priority_score(url: &str) -> i32 {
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
    ] {
        if lc.contains(kw) {
            score += 40;
        }
    }
    for kw in [
        "dataset",
        "order",
        "account",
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
    ] {
        if lc.contains(low) {
            score -= 20;
        }
    }
    score
}

pub(super) fn same_origin_str(u: &url::Url) -> String {
    match u.port() {
        Some(p) => format!("{}://{}:{}", u.scheme(), u.host_str().unwrap_or(""), p),
        None => format!("{}://{}", u.scheme(), u.host_str().unwrap_or("")),
    }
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
        if !s.split(['?', '#']).next().unwrap_or("").ends_with(".js") {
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
    let vite_import_re =
        regex::Regex::new(r#"\bimport\s*\(\s*["'](\.{1,2}/[^"'\s?#]{1,180}\.js)["']\s*\)"#)
            .unwrap();
    let vite_asset_re =
        regex::Regex::new(r#"["']((?:\.{1,2}/|/)?assets/[a-zA-Z0-9_.\-/]+\.js)["']"#).unwrap();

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

        // 4. Vite / Rollup ESM `import("./chunks/...")` & `assets/*.js`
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
