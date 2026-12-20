//! External ASM Sync, Spatial Intel Engines, and Native SPA JS Chunk Harvester (`v4.6.7`).
//!
//! Absorbs three high-value patterns learned from ARTEX:
//! 1. **Native SPA Static JS Chunk Harvester** (inspired by ARTEX `api-recon/harvest_static.py`):
//!    parses entry HTML `<script>` refs + Webpack `__webpack_require__.u` chunk maps + Vite
//!    `__vite__mapDeps`, iteratively fetches lazy chunks under strict size/SSRF bounds, and
//!    extracts API endpoints & frontend routes.
//! 2. **ScopeSentry MCP Sync Client** (inspired by ARTEX `server/sync_scopesentry.go`):
//!    calls ScopeSentry's Streamable HTTP MCP endpoint (`list_projects_data`, `list_tasks`,
//!    `get_project`, `list_assets`) and ingests subdomains/services/apps through Holmes's
//!    Asset Intercept Gate.
//! 3. **FOFA & Hunter Spatial Intel Read-Only Adapters**:
//!    queries configured spatial search engines by domain/ICP/title/icon-hash and normalizes
//!    observations into `NormalizedObservation` / `AssetInventory` through the Asset Gate.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

use base64::Engine as _;
use holmes_kernel::{
    AssetConfidence, AssetKind, AssetLifecycle, AssetSource, AttributionEvidence,
    BatchUpsertOutcome, DiscoveryStore, DnsFacts, FofaConfig, HunterConfig, LivenessFacts,
    NormalizedObservation, ScopeSentryConfig, TargetSpec, UpstreamProxyConfig, evaluate_asset_gate,
    load_asset_gate_config, new_asset_record, normalize_and_cap_discovered_endpoints,
    normalize_discovered_endpoint_path, unix_millis,
};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;

use crate::broker::RuntimeBroker;
use crate::discovery::{
    discovery_ip_is_public, discovery_seeds_allow_host, normalize_discovery_host,
};
use crate::discovery_pipeline::approximate_root_domain;
use crate::{Result, RuntimeError};

const EXT_UA: &str = "Holmes-Discovery/4.6.7";
const MAX_SPA_CHUNKS_PER_SITE: usize = 36;
const MAX_SPA_CHUNK_BYTES: usize = 1_500_000;
const MAX_SPA_ROUNDS: usize = 3;
const SCOPESENTRY_SYNC_CAP_PER_TYPE: usize = 5_000;

fn build_http_client(
    timeout_ms: u64,
    proxy_cfg: Option<&UpstreamProxyConfig>,
    insecure_tls: bool,
) -> Result<reqwest::Client> {
    let mut b = reqwest::Client::builder()
        .timeout(Duration::from_millis(timeout_ms.clamp(3_000, 90_000)))
        .user_agent(EXT_UA)
        .danger_accept_invalid_certs(insecure_tls);
    if let Some(cfg) = proxy_cfg
        && cfg.enabled
    {
        let proxy = RuntimeBroker::build_reqwest_proxy_from_config(cfg)?;
        b = b.proxy(proxy);
    }
    Ok(b.build()?)
}

fn build_no_redirect_http_client(
    timeout_ms: u64,
    proxy_cfg: Option<&UpstreamProxyConfig>,
) -> Result<reqwest::Client> {
    let mut b = reqwest::Client::builder()
        .timeout(Duration::from_millis(timeout_ms.clamp(2_000, 30_000)))
        .user_agent(EXT_UA)
        .redirect(reqwest::redirect::Policy::none());
    if let Some(cfg) = proxy_cfg
        && cfg.enabled
    {
        let proxy = RuntimeBroker::build_reqwest_proxy_from_config(cfg)?;
        b = b.proxy(proxy);
    }
    Ok(b.build()?)
}

// =========================================================================
// 1. Native SPA Static JS Chunk Harvester (Webpack + Vite manifest parser)
// =========================================================================

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SpaHarvestSiteResult {
    pub origin: String,
    pub host: String,
    pub scripts_fetched: usize,
    pub api_endpoints: Vec<String>,
    pub frontend_routes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sourcemap_urls: Vec<String>,
}

fn matched_js_object_block(text: &str, end_brace_byte_idx: usize) -> &str {
    let bytes = text.as_bytes();
    if end_brace_byte_idx >= bytes.len() || bytes[end_brace_byte_idx] != b'}' {
        return "";
    }
    let mut depth: i32 = 0;
    let mut j = end_brace_byte_idx;
    loop {
        match bytes[j] {
            b'}' => depth += 1,
            b'{' => {
                depth -= 1;
                if depth == 0 {
                    return &text[j..=end_brace_byte_idx];
                }
            }
            _ => {}
        }
        if j == 0 {
            break;
        }
        j -= 1;
    }
    ""
}

/// Extract Webpack & Vite lazy chunk URLs from JS bundle text.
pub fn parse_spa_chunk_urls(base_origin: &str, js_text: &str) -> Vec<String> {
    let Ok(origin_url) = Url::parse(base_origin) else {
        return Vec::new();
    };
    let origin_str = origin_url.origin().ascii_serialization();
    let mut out = BTreeSet::new();

    let pub_re = Regex::new(r#"(?:\.p|publicPath)\s*=\s*["']([^"']*)["']"#).unwrap();
    let mut pub_paths: Vec<String> = pub_re
        .captures_iter(js_text)
        .filter_map(|c| c.get(1).map(|m| m.as_str().to_string()))
        .collect();
    if pub_paths.is_empty() {
        pub_paths.push("/assets/".to_string());
        pub_paths.push("/".to_string());
    }

    // Webpack pattern: `{12:"ab12cd34",...}[e]+".js"`
    let wp_tail_re = Regex::new(r#"\}\[[A-Za-z_$][A-Za-z0-9_$]*\]\s*\+\s*["']\.js["']"#).unwrap();
    let pair_re =
        Regex::new(r#"["']?([A-Za-z0-9_-]{1,32})["']?\s*:\s*["']([0-9a-fA-F]{6,20})["']"#).unwrap();
    for m in wp_tail_re.find_iter(js_text) {
        let block = matched_js_object_block(js_text, m.start());
        if block.is_empty() {
            continue;
        }
        for cap in pair_re.captures_iter(block).take(MAX_SPA_CHUNKS_PER_SITE) {
            let cid = &cap[1];
            let hash = &cap[2];
            for pp in &pub_paths {
                let candidate = if pp.starts_with("http://") || pp.starts_with("https://") {
                    let prefix = pp.trim_end_matches('/');
                    format!("{prefix}/{cid}.{hash}.js")
                } else {
                    let prefix = if pp.starts_with('/') {
                        pp.trim_end_matches('/').to_string()
                    } else {
                        format!("/{}", pp.trim_end_matches('/'))
                    };
                    format!("{origin_str}{prefix}/{cid}.{hash}.js")
                };
                if Url::parse(&candidate)
                    .ok()
                    .is_some_and(|u| u.origin().ascii_serialization() == origin_str)
                {
                    out.insert(candidate);
                }
            }
        }
    }

    // Vite pattern: `"assets/chunk-abc123.js"` or `"/static/js/chunk.js"`
    let vite_re = Regex::new(r#"["'](/?(?:assets|static|js)/[A-Za-z0-9_./-]+\.js)["']"#).unwrap();
    for cap in vite_re.captures_iter(js_text).take(MAX_SPA_CHUNKS_PER_SITE) {
        let rel = &cap[1];
        if let Ok(joined) = origin_url.join(rel)
            && joined.origin().ascii_serialization() == origin_str
        {
            out.insert(joined.to_string());
        }
    }

    out.into_iter().take(MAX_SPA_CHUNKS_PER_SITE).collect()
}

/// Extract high-signal API endpoints and frontend routes from JS source text.
pub fn extract_js_api_endpoints_and_routes(js_text: &str) -> (Vec<String>, Vec<String>) {
    let quoted_re =
        Regex::new(r#"["'`](/(?:[A-Za-z0-9_.\-{}$:]+/)+[A-Za-z0-9_.\-{}$:]*)["'`]"#).unwrap();
    let api_hint = Regex::new(
        r"(?i)^/(?:api|apis|rest|service|services|gateway|graphql|gql|v\d+|web|admin|backend|open|auth|oauth|sso|rpc|internal|mgmt|console)\b",
    )
    .unwrap();
    let asset_ext = Regex::new(
        r"(?i)\.(?:js|mjs|cjs|css|scss|less|png|jpe?g|svg|gif|woff2?|ttf|eot|ico|map|mp4|webm|webp|pdf|zip)(\?|$)",
    )
    .unwrap();
    let route_re =
        Regex::new(r#"(?:path|to|redirect|href)\s*:\s*["'](/[A-Za-z0-9_\-/:]{2,120})["']"#)
            .unwrap();

    let mut apis = BTreeSet::new();
    let mut routes = BTreeSet::new();

    for cap in quoted_re.captures_iter(js_text) {
        let p = cap[1].trim();
        if p.len() < 4 || p.len() > 160 || p.starts_with("//") || asset_ext.is_match(p) {
            continue;
        }
        if api_hint.is_match(p)
            && let Some(norm) = normalize_discovered_endpoint_path(p)
        {
            apis.insert(norm);
            if apis.len() >= 512 {
                break;
            }
        }
    }

    for cap in route_re.captures_iter(js_text) {
        let r = cap[1].trim();
        if r.len() >= 2 && !asset_ext.is_match(r) && !api_hint.is_match(r) {
            routes.insert(r.to_string());
            if routes.len() >= 64 {
                break;
            }
        }
    }

    (
        normalize_and_cap_discovered_endpoints(apis),
        routes.into_iter().collect(),
    )
}

async fn host_resolves_exclusively_public(host: &str) -> bool {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return discovery_ip_is_public(ip);
    }
    let Ok(Ok(addrs)) =
        tokio::time::timeout(Duration::from_secs(4), tokio::net::lookup_host((host, 443))).await
    else {
        return false;
    };
    let mut saw_any = false;
    for a in addrs {
        saw_any = true;
        if !discovery_ip_is_public(a.ip()) {
            return false;
        }
    }
    saw_any
}

/// Fetch bounded response text while safely following up to `2` **same-host** HTTP redirects
/// (never crossing to another host or private IP). Returns `(final_url, body)`.
async fn fetch_bounded_text_same_host(
    client: &reqwest::Client,
    start_url: &Url,
    max_bytes: usize,
) -> Option<(Url, String)> {
    let orig_host = start_url.host_str()?.to_ascii_lowercase();
    let mut current = start_url.clone();
    for _hop in 0..=2 {
        let resp = client.get(current.as_str()).send().await.ok()?;
        let status = resp.status();
        if status.is_redirection() {
            let loc = resp
                .headers()
                .get(reqwest::header::LOCATION)?
                .to_str()
                .ok()?;
            let next = current.join(loc.trim()).ok()?;
            if !matches!(next.scheme(), "http" | "https") {
                return None;
            }
            let next_host = next.host_str()?.to_ascii_lowercase();
            if next_host != orig_host {
                return None;
            }
            current = next;
            continue;
        }
        if !status.is_success() {
            return None;
        }
        let bytes = resp.bytes().await.ok()?;
        let slice = if bytes.len() > max_bytes {
            &bytes[..max_bytes]
        } else {
            &bytes
        };
        return Some((current, String::from_utf8_lossy(slice).into_owned()));
    }
    None
}

async fn fetch_bounded_text(
    client: &reqwest::Client,
    url: &str,
    max_bytes: usize,
) -> Option<String> {
    let parsed = Url::parse(url).ok()?;
    fetch_bounded_text_same_host(client, &parsed, max_bytes)
        .await
        .map(|(_, body)| body)
}

/// Harvest static Webpack/Vite lazy JS bundles, normalized API endpoints, and verified `.js.map`
/// SourceMap exposures from verified public origins (supporting up to 2 safe same-host redirects).
pub async fn harvest_spa_static_endpoints(
    origins: &[String],
    timeout_ms: u64,
    proxy_cfg: Option<&UpstreamProxyConfig>,
) -> Vec<SpaHarvestSiteResult> {
    let Ok(client) = build_no_redirect_http_client(timeout_ms, proxy_cfg) else {
        return Vec::new();
    };
    let script_re =
        Regex::new(r#"(?i)<(?:script|link)[^>]+(?:src|href)=["']([^"']+\.js(?:\?[^"']*)?)["']"#)
            .unwrap();
    let sourcemap_re = Regex::new(r#"(?m)//[#@]\s*sourceMappingURL\s*=\s*([^\s'"]+)"#).unwrap();
    let mut results = Vec::new();

    for raw_origin in origins.iter().take(24) {
        let Ok(base_url) = Url::parse(raw_origin) else {
            continue;
        };
        if !matches!(base_url.scheme(), "http" | "https") {
            continue;
        }
        let Some(host) = base_url.host_str().map(str::to_ascii_lowercase) else {
            continue;
        };
        if !host_resolves_exclusively_public(&host).await {
            continue;
        }
        let origin_str = base_url.origin().ascii_serialization();
        let Some((final_url, html)) =
            fetch_bounded_text_same_host(&client, &base_url, 512_000).await
        else {
            continue;
        };

        let mut seen_urls = BTreeSet::new();
        let mut queue: Vec<String> = Vec::new();
        let mut checked_script_hosts: BTreeMap<String, bool> = BTreeMap::new();
        checked_script_hosts.insert(host.clone(), true);

        const SKIP_ANALYTICS_HOSTS: &[&str] = &[
            "google-analytics.com",
            "googletagmanager.com",
            "hm.baidu.com",
            "clarity.ms",
            "hotjar.com",
            "doubleclick.net",
            "facebook.net",
        ];

        for cap in script_re.captures_iter(&html) {
            let Ok(joined) = final_url.join(&cap[1]) else {
                continue;
            };
            if !matches!(joined.scheme(), "http" | "https") {
                continue;
            }
            let Some(shost) = joined.host_str().map(str::to_ascii_lowercase) else {
                continue;
            };
            if SKIP_ANALYTICS_HOSTS
                .iter()
                .any(|s| shost == *s || shost.ends_with(&format!(".{s}")))
            {
                continue;
            }
            let is_public = if let Some(&cached) = checked_script_hosts.get(&shost) {
                cached
            } else {
                let ok = host_resolves_exclusively_public(&shost).await;
                checked_script_hosts.insert(shost.clone(), ok);
                ok
            };
            if is_public && seen_urls.insert(joined.to_string()) {
                queue.push(joined.to_string());
                if queue.len() >= MAX_SPA_CHUNKS_PER_SITE {
                    break;
                }
            }
        }

        let mut apis = BTreeSet::new();
        let mut routes = BTreeSet::new();
        let mut sourcemap_candidates: Vec<String> = Vec::new();
        let (html_apis, html_routes) = extract_js_api_endpoints_and_routes(&html);
        for ep in html_apis {
            apis.insert(ep);
        }
        for rt in html_routes {
            if routes.len() < 64 {
                routes.insert(rt);
            }
        }
        let mut scripts_fetched = 0usize;

        for _round in 0..MAX_SPA_ROUNDS {
            if queue.is_empty() || scripts_fetched >= MAX_SPA_CHUNKS_PER_SITE {
                break;
            }
            let batch = std::mem::take(&mut queue);
            for script_url in batch {
                if scripts_fetched >= MAX_SPA_CHUNKS_PER_SITE {
                    break;
                }
                let Some(js_text) =
                    fetch_bounded_text(&client, &script_url, MAX_SPA_CHUNK_BYTES).await
                else {
                    continue;
                };
                if js_text.trim_start().starts_with('<') {
                    continue; // HTML fallback 404 page
                }
                scripts_fetched += 1;
                if sourcemap_candidates.len() < 3 {
                    let tail = if js_text.len() > 2048 {
                        let mut idx = js_text.len() - 2048;
                        while idx < js_text.len() && !js_text.is_char_boundary(idx) {
                            idx += 1;
                        }
                        &js_text[idx..]
                    } else {
                        &js_text
                    };
                    if let Some(cap) = sourcemap_re.captures(tail)
                        && let Some(raw_map) = cap.get(1).map(|m| m.as_str().trim())
                        && !raw_map.starts_with("data:")
                        && let Ok(script_parsed) = Url::parse(&script_url)
                        && let Ok(map_url) = script_parsed.join(raw_map)
                        && map_url.path().ends_with(".map")
                    {
                        let s = map_url.to_string();
                        if !sourcemap_candidates.contains(&s) {
                            sourcemap_candidates.push(s);
                        }
                    }
                }
                let (a, r) = extract_js_api_endpoints_and_routes(&js_text);
                for ep in a {
                    if apis.len() < 512 {
                        apis.insert(ep);
                    }
                }
                for rt in r {
                    if routes.len() < 64 {
                        routes.insert(rt);
                    }
                }
                let chunk_base = Url::parse(&script_url)
                    .map(|u| u.origin().ascii_serialization())
                    .unwrap_or_else(|_| origin_str.clone());
                for chunk_url in parse_spa_chunk_urls(&chunk_base, &js_text) {
                    if seen_urls.len() < MAX_SPA_CHUNKS_PER_SITE * 2
                        && seen_urls.insert(chunk_url.clone())
                    {
                        queue.push(chunk_url);
                    }
                }
            }
        }

        // Verify up to 2 candidate `.js.map` URLs with a tiny prefix read (confirming real JSON
        // `"sources"` / `"mappings"` so HTML soft-404s never cause false positives).
        let mut verified_sourcemaps = Vec::new();
        for map_u in sourcemap_candidates.into_iter().take(2) {
            if let Ok(parsed_m) = Url::parse(&map_u)
                && let Some(mhost) = parsed_m.host_str().map(str::to_ascii_lowercase)
                && host_resolves_exclusively_public(&mhost).await
                && let Some(snippet) = fetch_bounded_text(&client, &map_u, 16_384).await
            {
                let t = snippet.trim_start();
                if t.starts_with('{')
                    && (snippet.contains("\"mappings\"") || snippet.contains("\"sources\""))
                {
                    verified_sourcemaps.push(map_u);
                }
            }
        }

        let final_apis = normalize_and_cap_discovered_endpoints(apis);
        if scripts_fetched > 0 || !final_apis.is_empty() || !verified_sourcemaps.is_empty() {
            results.push(SpaHarvestSiteResult {
                origin: origin_str,
                host,
                scripts_fetched,
                api_endpoints: final_apis,
                frontend_routes: routes.into_iter().collect(),
                sourcemap_urls: verified_sourcemaps,
            });
        }
    }

    results
}

#[derive(Clone, Debug, Default)]
pub struct RedTeamVerifyLeadsResult {
    /// Cloud storage bucket hosts verified to return anonymous `<ListBucketResult` / `<Contents>` XML.
    pub public_listable_buckets: Vec<String>,
    /// Verified high-value metadata endpoints `(host, path, tag)` such as OIDC / OpenAPI / robots.txt.
    pub metadata_hits: Vec<(String, String, &'static str)>,
}

/// Lightweight P0 read-only verification pass (0 LLM tokens, `Policy::none()`, public-IP gated):
/// 1. Verifies whether HTTP 200 cloud storage buckets genuinely expose anonymous XML `ListBucketResult`.
/// 2. Checks top alive non-bucket web portals for verified OpenAPI/Swagger, OIDC discovery, and `robots.txt`
///    (strictly validating JSON/text signatures so SPA HTML soft-404s never create false positives).
pub async fn probe_public_bucket_and_metadata_leads(
    bucket_200_origins: &[String],
    portal_origins: &[String],
    timeout_ms: u64,
    proxy_cfg: Option<&UpstreamProxyConfig>,
) -> RedTeamVerifyLeadsResult {
    let mut out = RedTeamVerifyLeadsResult::default();
    let Ok(client) = build_no_redirect_http_client(timeout_ms.min(4_500), proxy_cfg) else {
        return out;
    };

    for raw_u in bucket_200_origins.iter().take(16) {
        let Ok(parsed) = Url::parse(raw_u) else {
            continue;
        };
        let Some(host) = parsed.host_str().map(str::to_ascii_lowercase) else {
            continue;
        };
        if !host_resolves_exclusively_public(&host).await {
            continue;
        }
        if let Some(body) = fetch_bounded_text(&client, parsed.as_str(), 12_288).await
            && (body.contains("<ListBucketResult") || body.contains("<Contents>"))
            && !out.public_listable_buckets.contains(&host)
        {
            out.public_listable_buckets.push(host);
        }
    }

    const META_PROBES: &[(&str, &str)] = &[
        ("/.well-known/openid-configuration", "oidc_discovered"),
        ("/swagger.json", "openapi_exposed"),
        ("/v3/api-docs", "openapi_exposed"),
        ("/openapi.json", "openapi_exposed"),
        ("/robots.txt", "robots_exposed"),
    ];
    for raw_u in portal_origins.iter().take(12) {
        let Ok(parsed) = Url::parse(raw_u) else {
            continue;
        };
        let Some(host) = parsed.host_str().map(str::to_ascii_lowercase) else {
            continue;
        };
        if !host_resolves_exclusively_public(&host).await {
            continue;
        }
        let origin = parsed.origin().ascii_serialization();
        for &(path, tag) in META_PROBES {
            let probe_url = format!("{origin}{path}");
            let Ok(resp) = client.get(&probe_url).send().await else {
                continue;
            };
            if resp.status().as_u16() != 200 {
                continue;
            }
            let Ok(bytes) = resp.bytes().await else {
                continue;
            };
            let slice = &bytes[..bytes.len().min(16_384)];
            let body = String::from_utf8_lossy(slice);
            let trimmed = body.trim_start();
            if trimmed.starts_with("<!")
                || trimmed.starts_with("<html")
                || trimmed.starts_with("<HTML")
            {
                continue;
            }
            let verified = match tag {
                "oidc_discovered" => {
                    trimmed.starts_with('{')
                        && body.contains("\"issuer\"")
                        && (body.contains("\"authorization_endpoint\"")
                            || body.contains("\"jwks_uri\""))
                }
                "openapi_exposed" => {
                    trimmed.starts_with('{')
                        && (body.contains("\"openapi\"") || body.contains("\"swagger\""))
                        && body.contains("\"paths\"")
                }
                "robots_exposed" => {
                    let lc = body.to_ascii_lowercase();
                    lc.contains("user-agent:") && lc.contains("disallow:")
                }
                _ => false,
            };
            if verified {
                out.metadata_hits
                    .push((host.clone(), path.to_string(), tag));
                if tag == "openapi_exposed" {
                    break;
                }
            }
        }
    }

    out
}

// =========================================================================
// 2. ScopeSentry Streamable HTTP MCP Sync Client (ARTEX sync_scopesentry.go)
// =========================================================================

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScopeSentryStatusView {
    pub configured: bool,
    pub enabled: bool,
    pub reachable: bool,
    pub url: String,
    pub tools: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ScopeSentrySyncReport {
    pub synced: BTreeMap<String, usize>,
    pub blocked_by_gate: usize,
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
    pub batch_outcome: BatchUpsertOutcome,
}

async fn scopesentry_mcp_rpc(
    cfg: &ScopeSentryConfig,
    method: &str,
    params: Value,
    proxy_cfg: Option<&UpstreamProxyConfig>,
) -> Result<Value> {
    if cfg.url.trim().is_empty() {
        return Err(RuntimeError::Denied(
            "ScopeSentry URL is not configured".to_string(),
        ));
    }
    let client = build_http_client(45_000, proxy_cfg, cfg.insecure_tls)?;
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    });
    let mut req = client
        .post(cfg.url.trim())
        .header("Accept", "application/json, text/event-stream")
        .header("Content-Type", "application/json");
    if !cfg.api_key.trim().is_empty() {
        req = req.header("X-API-Key", cfg.api_key.trim());
    }
    let resp = req.json(&body).send().await?;
    if !resp.status().is_success() {
        let code = resp.status();
        let text = resp.text().await.unwrap_or_default();
        let preview: String = text.chars().take(240).collect();
        return Err(RuntimeError::Http(format!(
            "ScopeSentry MCP HTTP {code}: {preview}"
        )));
    }
    let raw = resp.text().await?;
    // Handle both direct JSON and SSE `data: {...}` framing from Streamable HTTP MCP servers.
    let json_text = if raw.trim_start().starts_with('{') {
        raw.trim().to_string()
    } else {
        raw.lines()
            .filter_map(|l| l.trim().strip_prefix("data:"))
            .map(str::trim)
            .rfind(|d| d.starts_with('{'))
            .unwrap_or(raw.trim())
            .to_string()
    };
    let parsed: Value = serde_json::from_str(&json_text)
        .map_err(|e| RuntimeError::Http(format!("invalid ScopeSentry MCP JSON: {e}")))?;
    if let Some(err) = parsed.get("error") {
        return Err(RuntimeError::Http(format!("ScopeSentry MCP error: {err}")));
    }
    Ok(parsed.get("result").cloned().unwrap_or(Value::Null))
}

async fn scopesentry_call_tool(
    cfg: &ScopeSentryConfig,
    tool_name: &str,
    arguments: Value,
    proxy_cfg: Option<&UpstreamProxyConfig>,
) -> Result<Value> {
    let result = scopesentry_mcp_rpc(
        cfg,
        "tools/call",
        json!({ "name": tool_name, "arguments": arguments }),
        proxy_cfg,
    )
    .await?;
    // Standard MCP tools/call returns `{ content: [{ type: "text", text: "<json>" }] }`.
    if let Some(text) = result
        .get("content")
        .and_then(Value::as_array)
        .and_then(|arr| {
            arr.iter()
                .find_map(|item| item.get("text").and_then(Value::as_str))
        })
    {
        return serde_json::from_str(text).or_else(|_| Ok(Value::String(text.to_string())));
    }
    Ok(result)
}

pub async fn scopesentry_test_status(
    cfg: &ScopeSentryConfig,
    proxy_cfg: Option<&UpstreamProxyConfig>,
) -> ScopeSentryStatusView {
    let configured = !cfg.url.trim().is_empty() && !cfg.api_key.trim().is_empty();
    let mut view = ScopeSentryStatusView {
        configured,
        enabled: cfg.enabled,
        reachable: false,
        url: cfg.url.clone(),
        tools: Vec::new(),
        error: None,
    };
    if !configured {
        return view;
    }
    match scopesentry_mcp_rpc(cfg, "tools/list", json!({}), proxy_cfg).await {
        Ok(res) => {
            view.reachable = true;
            if let Some(arr) = res.get("tools").and_then(Value::as_array) {
                view.tools = arr
                    .iter()
                    .filter_map(|t| t.get("name").and_then(Value::as_str).map(ToOwned::to_owned))
                    .collect();
            }
        }
        Err(e) => {
            view.error = Some(e.to_string());
        }
    }
    view
}

pub async fn scopesentry_list_projects(
    cfg: &ScopeSentryConfig,
    page: u32,
    size: u32,
    search: Option<&str>,
    proxy_cfg: Option<&UpstreamProxyConfig>,
) -> Result<Value> {
    let mut args = json!({
        "pageIndex": page.max(1),
        "pageSize": size.clamp(1, 100),
    });
    if let Some(q) = search.map(str::trim).filter(|s| !s.is_empty()) {
        args["search"] = Value::String(q.to_string());
    }
    let raw = scopesentry_call_tool(cfg, "list_projects_data", args, proxy_cfg).await?;
    let projects = raw
        .get("result")
        .and_then(|r| r.get("All"))
        .cloned()
        .unwrap_or_else(|| json!([]));
    let tag = raw.get("tag").cloned().unwrap_or_else(|| json!({}));
    Ok(json!({ "projects": projects, "tag": tag }))
}

pub async fn scopesentry_list_tasks(
    cfg: &ScopeSentryConfig,
    page: u32,
    size: u32,
    search: Option<&str>,
    proxy_cfg: Option<&UpstreamProxyConfig>,
) -> Result<Value> {
    let mut args = json!({
        "pageIndex": page.max(1),
        "pageSize": size.clamp(1, 100),
    });
    if let Some(q) = search.map(str::trim).filter(|s| !s.is_empty()) {
        args["search"] = Value::String(q.to_string());
    }
    let raw = scopesentry_call_tool(cfg, "list_tasks", args, proxy_cfg).await?;
    let tasks = raw.get("list").cloned().unwrap_or_else(|| json!([]));
    Ok(json!({ "tasks": tasks }))
}

/// Pull ScopeSentry project/task assets via MCP and ingest them into Holmes `AssetInventory`,
/// strictly enforcing Holmes's Asset Intercept Gate.
#[allow(clippy::too_many_arguments)]
pub async fn scopesentry_sync_into_program(
    platform_root: &Path,
    store: &DiscoveryStore,
    program_id: &str,
    cfg: &ScopeSentryConfig,
    dimension: &str,
    targets: &[String],
    asset_types: &[String],
    page_size: usize,
    proxy_cfg: Option<&UpstreamProxyConfig>,
) -> Result<ScopeSentrySyncReport> {
    if dimension != "project" && dimension != "task" {
        return Err(RuntimeError::Denied(
            "ScopeSentry sync dimension must be 'project' or 'task'".into(),
        ));
    }
    if targets.is_empty() {
        return Err(RuntimeError::Denied(
            "ScopeSentry sync targets cannot be empty".into(),
        ));
    }
    let types: Vec<String> = if asset_types.is_empty() {
        vec!["subdomain".into(), "service".into()]
    } else {
        asset_types.to_vec()
    };
    let page_size = page_size.clamp(10, 500);
    let gate_cfg = load_asset_gate_config(platform_root).unwrap_or_default();
    let now = unix_millis();

    let mut report = ScopeSentrySyncReport::default();
    let mut records = Vec::new();

    for target in targets {
        let filter = if dimension == "project" {
            json!({ "project": [target] })
        } else {
            json!({ "task": [target] })
        };

        for at in &types {
            let ss_type = match at.as_str() {
                "subdomain" => "subdomain",
                "service" => "asset",
                other => {
                    report.warnings.push(format!(
                        "skipped unsupported ScopeSentry asset_type '{other}'"
                    ));
                    continue;
                }
            };

            let mut collected = Vec::new();
            for page in 1..=200usize {
                let args = json!({
                    "asset_type": ss_type,
                    "pageIndex": page,
                    "pageSize": page_size,
                    "filter": filter,
                });
                let res = match scopesentry_call_tool(cfg, "list_assets", args, proxy_cfg).await {
                    Ok(v) => v,
                    Err(e) => {
                        report
                            .errors
                            .push(format!("{at}({target}) page {page} failed: {e}"));
                        break;
                    }
                };
                let items = res
                    .get("list")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                if items.is_empty() {
                    break;
                }
                let got_len = items.len();
                collected.extend(items);
                if collected.len() >= SCOPESENTRY_SYNC_CAP_PER_TYPE {
                    collected.truncate(SCOPESENTRY_SYNC_CAP_PER_TYPE);
                    report.warnings.push(format!(
                        "{at}({target}) hit cap {SCOPESENTRY_SYNC_CAP_PER_TYPE} and was truncated"
                    ));
                    break;
                }
                if got_len < page_size {
                    break;
                }
            }

            for item in collected {
                match at.as_str() {
                    "subdomain" => {
                        let Some(host_raw) = item.get("host").and_then(Value::as_str) else {
                            continue;
                        };
                        let Ok(host) = normalize_discovery_host(host_raw) else {
                            continue;
                        };
                        let ips: Vec<String> = item
                            .get("ip")
                            .and_then(Value::as_array)
                            .map(|a| {
                                a.iter()
                                    .filter_map(Value::as_str)
                                    .filter(|s| s.parse::<IpAddr>().is_ok())
                                    .map(ToOwned::to_owned)
                                    .collect()
                            })
                            .unwrap_or_default();
                        let gate = evaluate_asset_gate(
                            &gate_cfg.rules,
                            &[],
                            AssetKind::Subdomain,
                            &host,
                            &ips,
                            None,
                        );
                        if !gate.allowed {
                            report.blocked_by_gate += 1;
                            continue;
                        }
                        if let Ok(mut rec) = new_asset_record(
                            program_id,
                            AssetKind::Subdomain,
                            &host,
                            AssetConfidence::Medium,
                        ) {
                            rec.root_domain = approximate_root_domain(&host);
                            rec.lifecycle = AssetLifecycle::Verifying;
                            rec.dns.ips = ips;
                            rec.sources.push(AssetSource {
                                source: "scopesentry".into(),
                                detail: format!("{dimension}:{target}"),
                                url: Some(cfg.url.clone()),
                            });
                            rec.last_seen_ms = now;
                            records.push(rec);
                            *report.synced.entry("subdomain".into()).or_default() += 1;
                        }
                    }
                    "service" => {
                        let raw_url = item
                            .get("url")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .unwrap_or("");
                        let domain_raw = item
                            .get("domain")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .unwrap_or("");
                        let ip_raw = item
                            .get("ip")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .unwrap_or("");
                        let port = item
                            .get("port")
                            .and_then(|p| {
                                p.as_u64()
                                    .or_else(|| p.as_str().and_then(|s| s.parse::<u64>().ok()))
                            })
                            .and_then(|p| u16::try_from(p).ok());

                        let (kind, val, ips) = if !domain_raw.is_empty()
                            && let Ok(h) = normalize_discovery_host(domain_raw)
                        {
                            let v_ips = if ip_raw.parse::<IpAddr>().is_ok() {
                                vec![ip_raw.to_string()]
                            } else {
                                Vec::new()
                            };
                            (AssetKind::Subdomain, h, v_ips)
                        } else if !raw_url.is_empty()
                            && let Ok(u) = Url::parse(raw_url)
                            && let Some(h) = u.host_str()
                        {
                            if h.parse::<IpAddr>().is_ok() {
                                (AssetKind::Ip, h.to_string(), vec![h.to_string()])
                            } else if let Ok(nh) = normalize_discovery_host(h) {
                                (AssetKind::Subdomain, nh, Vec::new())
                            } else {
                                continue;
                            }
                        } else if ip_raw.parse::<IpAddr>().is_ok() {
                            (AssetKind::Ip, ip_raw.to_string(), vec![ip_raw.to_string()])
                        } else {
                            continue;
                        };

                        let url_opt = (!raw_url.is_empty()).then_some(raw_url);
                        let gate =
                            evaluate_asset_gate(&gate_cfg.rules, &[], kind, &val, &ips, url_opt);
                        if !gate.allowed {
                            report.blocked_by_gate += 1;
                            continue;
                        }
                        if let Ok(mut rec) =
                            new_asset_record(program_id, kind, &val, AssetConfidence::Medium)
                        {
                            if matches!(kind, AssetKind::Subdomain | AssetKind::Domain) {
                                rec.root_domain = approximate_root_domain(&val);
                            }
                            rec.lifecycle = AssetLifecycle::Verifying;
                            rec.dns.ips = ips;
                            if let Some(p) = port {
                                rec.open_ports.push(p);
                            }
                            if let Some(u) = url_opt {
                                let status =
                                    item.get("status").and_then(Value::as_u64).map(|s| s as u16);
                                rec.liveness = LivenessFacts {
                                    probed: true,
                                    alive: status
                                        .map(|s| s < 400 || matches!(s, 401 | 403 | 405))
                                        .unwrap_or(true),
                                    status,
                                    title: item
                                        .get("title")
                                        .and_then(Value::as_str)
                                        .map(|s| s.trim().chars().take(200).collect())
                                        .filter(|s: &String| !s.is_empty()),
                                    url: Some(u.to_string()),
                                    checked_at_ms: now,
                                    ..Default::default()
                                };
                            }
                            if let Some(prods) = item.get("products").and_then(Value::as_array) {
                                rec.tech = prods
                                    .iter()
                                    .filter_map(Value::as_str)
                                    .take(24)
                                    .map(ToOwned::to_owned)
                                    .collect();
                            }
                            if let Some(icon) = item
                                .get("icon")
                                .and_then(Value::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                            {
                                rec.favicon_mmh3 = Some(icon.to_string());
                            }
                            rec.sources.push(AssetSource {
                                source: "scopesentry".into(),
                                detail: format!("{dimension}:{target}"),
                                url: Some(cfg.url.clone()),
                            });
                            rec.last_seen_ms = now;
                            records.push(rec);
                            *report.synced.entry("service".into()).or_default() += 1;
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    report.batch_outcome = store
        .upsert_assets_batch(program_id, records, None)
        .map_err(|e| RuntimeError::Denied(e.to_string()))?;
    Ok(report)
}

// =========================================================================
// 3. FOFA & Hunter Read-Only Spatial Intel Adapters
// =========================================================================

/// Query FOFA read-only API (`/api/v1/search/all`) and normalize matching rows into observations.
pub async fn fofa_search_assets(
    cfg: &FofaConfig,
    query: &str,
    proxy_cfg: Option<&UpstreamProxyConfig>,
) -> Result<Vec<NormalizedObservation>> {
    if !cfg.enabled || cfg.api_key.trim().is_empty() {
        return Err(RuntimeError::Denied(
            "FOFA source is not enabled or missing API key".into(),
        ));
    }
    let client = build_http_client(30_000, proxy_cfg, false)?;
    let qbase64 = base64::engine::general_purpose::STANDARD.encode(query.trim().as_bytes());
    let base = cfg.base_url.trim().trim_end_matches('/');
    let mut url = Url::parse(&format!("{base}/api/v1/search/all"))
        .map_err(|e| RuntimeError::Http(format!("invalid FOFA base_url: {e}")))?;
    {
        let mut qp = url.query_pairs_mut();
        if !cfg.email.trim().is_empty() {
            qp.append_pair("email", cfg.email.trim());
        }
        qp.append_pair("key", cfg.api_key.trim());
        qp.append_pair("qbase64", &qbase64);
        qp.append_pair("size", &cfg.max_results.clamp(1, 500).to_string());
        qp.append_pair(
            "fields",
            "host,ip,port,protocol,domain,title,server,icp,fid",
        );
    }
    let resp = client.get(url).send().await?;
    if !resp.status().is_success() {
        return Err(RuntimeError::Http(format!(
            "FOFA API returned HTTP {}",
            resp.status()
        )));
    }
    let v: Value = resp.json().await?;
    if v.get("error").and_then(Value::as_bool).unwrap_or(false) {
        let msg = v
            .get("errmsg")
            .and_then(Value::as_str)
            .unwrap_or("unknown FOFA error");
        return Err(RuntimeError::Http(format!("FOFA API error: {msg}")));
    }
    let now = unix_millis();
    let mut out = Vec::new();
    let Some(rows) = v.get("results").and_then(Value::as_array) else {
        return Ok(out);
    };
    for row in rows {
        let Some(arr) = row.as_array() else {
            continue;
        };
        let get_str = |idx: usize| -> String {
            arr.get(idx)
                .and_then(|x| {
                    x.as_str()
                        .map(ToOwned::to_owned)
                        .or_else(|| Some(x.to_string()))
                })
                .unwrap_or_default()
                .trim()
                .trim_matches('"')
                .to_string()
        };
        let host_col = get_str(0);
        let ip_col = get_str(1);
        let port = get_str(2).parse::<u16>().ok();
        let proto = get_str(3);
        let domain_col = get_str(4);
        let title = get_str(5);
        let server = get_str(6);
        let icp = get_str(7);
        let fid = get_str(8);

        let url_candidate = if host_col.starts_with("http://") || host_col.starts_with("https://") {
            Some(host_col.clone())
        } else if proto == "http" || proto == "https" {
            Some(format!("{proto}://{host_col}"))
        } else {
            None
        };
        let bare_host = url_candidate
            .as_deref()
            .and_then(|u| Url::parse(u).ok())
            .and_then(|u| u.host_str().map(ToOwned::to_owned))
            .unwrap_or_else(|| host_col.split(':').next().unwrap_or(&host_col).to_string());

        let (kind, value) = if let Ok(h) = normalize_discovery_host(&bare_host) {
            (AssetKind::Subdomain, h)
        } else if ip_col.parse::<IpAddr>().is_ok() {
            (AssetKind::Ip, ip_col.clone())
        } else {
            continue;
        };

        let mut dns = DnsFacts::default();
        if let Ok(ip) = ip_col.parse::<IpAddr>()
            && discovery_ip_is_public(ip)
        {
            dns.ips.push(ip.to_string());
        }
        let liveness = if let Some(u) = url_candidate {
            LivenessFacts {
                probed: true,
                alive: true,
                status: None,
                title: (!title.is_empty()).then_some(title.chars().take(200).collect()),
                url: Some(u),
                server: (!server.is_empty()).then_some(server.chars().take(120).collect()),
                redirect_location: None,
                checked_at_ms: now,
            }
        } else {
            LivenessFacts::default()
        };
        let (attr_kind, attr_summary) = if !icp.is_empty() {
            (
                Some("icp".to_string()),
                Some(format!("FOFA ICP attribution: {icp}")),
            )
        } else {
            (None, None)
        };
        let raw_sha256 = blake3::hash(row.to_string().as_bytes())
            .to_hex()
            .to_string();
        out.push(NormalizedObservation {
            source_tool: "fofa".into(),
            kind,
            value: value.clone(),
            root_domain: (!domain_col.is_empty())
                .then_some(domain_col.to_ascii_lowercase())
                .or_else(|| approximate_root_domain(&value)),
            dns,
            liveness,
            tech: Vec::new(),
            waf_or_cdn: None,
            tls_org: None,
            tls_sans: Vec::new(),
            open_ports: port.into_iter().collect(),
            favicon_mmh3: (!fid.is_empty()).then_some(fid),
            discovered_endpoints: Vec::new(),
            tags: Vec::new(),
            attribution_kind: attr_kind,
            attribution_summary: attr_summary,
            raw_sha256,
            observed_at_ms: now,
        });
    }
    Ok(out)
}

/// Query Qianxin Hunter (鹰图) read-only API (`/openApi/search`) and normalize rows.
pub async fn hunter_search_assets(
    cfg: &HunterConfig,
    query: &str,
    proxy_cfg: Option<&UpstreamProxyConfig>,
) -> Result<Vec<NormalizedObservation>> {
    if !cfg.enabled || cfg.api_key.trim().is_empty() {
        return Err(RuntimeError::Denied(
            "Hunter source is not enabled or missing API key".into(),
        ));
    }
    let client = build_http_client(30_000, proxy_cfg, false)?;
    let search_b64 = base64::engine::general_purpose::URL_SAFE.encode(query.trim().as_bytes());
    let base = cfg.base_url.trim().trim_end_matches('/');
    let mut url = Url::parse(&format!("{base}/openApi/search"))
        .map_err(|e| RuntimeError::Http(format!("invalid Hunter base_url: {e}")))?;
    {
        let mut qp = url.query_pairs_mut();
        qp.append_pair("api-key", cfg.api_key.trim());
        qp.append_pair("search", &search_b64);
        qp.append_pair("page", "1");
        qp.append_pair("page_size", &cfg.max_results.clamp(1, 100).to_string());
    }
    let resp = client.get(url).send().await?;
    if !resp.status().is_success() {
        return Err(RuntimeError::Http(format!(
            "Hunter API returned HTTP {}",
            resp.status()
        )));
    }
    let v: Value = resp.json().await?;
    let code = v.get("code").and_then(Value::as_i64).unwrap_or(0);
    if code != 200 {
        let msg = v
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("unknown Hunter error");
        return Err(RuntimeError::Http(format!(
            "Hunter API error (code {code}): {msg}"
        )));
    }
    let now = unix_millis();
    let mut out = Vec::new();
    let Some(rows) = v
        .get("data")
        .and_then(|d| d.get("arr"))
        .and_then(Value::as_array)
    else {
        return Ok(out);
    };
    for row in rows {
        let raw_url = row.get("url").and_then(Value::as_str).unwrap_or("").trim();
        let domain_raw = row
            .get("domain")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let ip_raw = row.get("ip").and_then(Value::as_str).unwrap_or("").trim();
        let port = row
            .get("port")
            .and_then(Value::as_u64)
            .and_then(|p| u16::try_from(p).ok());
        let status = row
            .get("status_code")
            .and_then(Value::as_u64)
            .and_then(|s| u16::try_from(s).ok());
        let title = row
            .get("web_title")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let icp = row
            .get("number")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let company = row
            .get("company")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();

        let (kind, value) = if !domain_raw.is_empty()
            && let Ok(h) = normalize_discovery_host(domain_raw)
        {
            (AssetKind::Subdomain, h)
        } else if ip_raw.parse::<IpAddr>().is_ok() {
            (AssetKind::Ip, ip_raw.to_string())
        } else {
            continue;
        };

        let mut dns = DnsFacts::default();
        if let Ok(ip) = ip_raw.parse::<IpAddr>()
            && discovery_ip_is_public(ip)
        {
            dns.ips.push(ip.to_string());
        }
        let tech: Vec<String> = row
            .get("component")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|c| c.get("name").and_then(Value::as_str).map(ToOwned::to_owned))
                    .take(24)
                    .collect()
            })
            .unwrap_or_default();
        let liveness = if !raw_url.is_empty() {
            LivenessFacts {
                probed: true,
                alive: status
                    .map(|s| s < 400 || matches!(s, 401 | 403 | 405))
                    .unwrap_or(true),
                status,
                title: (!title.is_empty()).then_some(title.chars().take(200).collect()),
                url: Some(raw_url.to_string()),
                server: None,
                redirect_location: None,
                checked_at_ms: now,
            }
        } else {
            LivenessFacts::default()
        };
        let (attr_kind, attr_summary) = if !icp.is_empty() {
            (
                Some("icp".to_string()),
                Some(format!(
                    "Hunter ICP: {icp}{}",
                    if company.is_empty() {
                        String::new()
                    } else {
                        format!(" ({company})")
                    }
                )),
            )
        } else {
            (None, None)
        };
        let raw_sha256 = blake3::hash(row.to_string().as_bytes())
            .to_hex()
            .to_string();
        out.push(NormalizedObservation {
            source_tool: "hunter".into(),
            kind,
            value: value.clone(),
            root_domain: approximate_root_domain(&value),
            dns,
            liveness,
            tech,
            waf_or_cdn: None,
            tls_org: None,
            tls_sans: Vec::new(),
            open_ports: port.into_iter().collect(),
            favicon_mmh3: None,
            discovered_endpoints: Vec::new(),
            tags: Vec::new(),
            attribution_kind: attr_kind,
            attribution_summary: attr_summary,
            raw_sha256,
            observed_at_ms: now,
        });
    }
    Ok(out)
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ExternalIntelImportReport {
    pub source: String,
    pub query: String,
    pub fetched: usize,
    pub blocked_by_gate: usize,
    pub batch_outcome: BatchUpsertOutcome,
}

/// Run a FOFA or Hunter query and ingest matching assets directly into `AssetInventory`,
/// enforcing both `AssetGateConfig` and seed exclusions.
#[allow(clippy::too_many_arguments)]
pub async fn import_external_intel_into_program(
    platform_root: &Path,
    store: &DiscoveryStore,
    program_id: &str,
    seeds: &[TargetSpec],
    source: &str,
    query: &str,
    proxy_cfg: Option<&UpstreamProxyConfig>,
) -> Result<ExternalIntelImportReport> {
    let ext_cfg = holmes_kernel::load_external_sources_config(platform_root)
        .map_err(|e| RuntimeError::Denied(e.to_string()))?;
    let obs = match source.trim().to_ascii_lowercase().as_str() {
        "fofa" => fofa_search_assets(&ext_cfg.fofa, query, proxy_cfg).await?,
        "hunter" => hunter_search_assets(&ext_cfg.hunter, query, proxy_cfg).await?,
        other => {
            return Err(RuntimeError::Denied(format!(
                "unsupported external intel source '{other}' (expected 'fofa' or 'hunter')"
            )));
        }
    };
    let gate_cfg = load_asset_gate_config(platform_root).unwrap_or_default();
    let mut blocked_by_gate = 0usize;
    let mut records = Vec::new();
    let fetched = obs.len();

    for item in obs {
        if matches!(item.kind, AssetKind::Domain | AssetKind::Subdomain)
            && !seeds.is_empty()
            && !discovery_seeds_allow_host(seeds, &item.value)
        {
            continue;
        }
        let gate = evaluate_asset_gate(
            &gate_cfg.rules,
            &[],
            item.kind,
            &item.value,
            &item.dns.ips,
            item.liveness.url.as_deref(),
        );
        if !gate.allowed {
            blocked_by_gate += 1;
            continue;
        }
        let det = item
            .attribution_kind
            .as_deref()
            .is_some_and(holmes_kernel::is_deterministic_attribution_kind);
        let conf = if det {
            AssetConfidence::High
        } else {
            AssetConfidence::Medium
        };
        if let Ok(mut rec) = new_asset_record(program_id, item.kind, &item.value, conf) {
            rec.root_domain = item.root_domain;
            rec.lifecycle = if det {
                AssetLifecycle::Verified
            } else {
                AssetLifecycle::Verifying
            };
            rec.sources.push(AssetSource {
                source: item.source_tool.clone(),
                detail: format!("query:{query}"),
                url: None,
            });
            if let (Some(ak), Some(asum)) = (item.attribution_kind, item.attribution_summary) {
                let mut hashes = BTreeSet::new();
                if item.raw_sha256.len() == 64 {
                    hashes.insert(item.raw_sha256);
                }
                rec.attribution.push(AttributionEvidence {
                    kind: ak,
                    summary: asum,
                    source_url: None,
                    artifact_hashes: hashes,
                });
            }
            rec.dns = item.dns;
            rec.liveness = item.liveness;
            rec.tech = item.tech;
            rec.open_ports = item.open_ports;
            rec.favicon_mmh3 = item.favicon_mmh3;
            rec.last_seen_ms = item.observed_at_ms;
            records.push(rec);
        }
    }

    let batch_outcome = store
        .upsert_assets_batch(program_id, records, None)
        .map_err(|e| RuntimeError::Denied(e.to_string()))?;
    Ok(ExternalIntelImportReport {
        source: source.to_string(),
        query: query.to_string(),
        fetched,
        blocked_by_gate,
        batch_outcome,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn spa_chunk_parser_and_endpoint_extractor_find_webpack_vite_and_apis() {
        let js = r#"
            __webpack_require__.p = "/static/";
            var u = function(e){return {12:"a1b2c3d4",45:"deadbeef"}[e]+".js"};
            var v = ["assets/admin-9988aa.js"];
            const r = [{path:"/dashboard", redirect:"/orders"}];
            fetch("/api/v1/users/list");
            axios.post("/graphql/query");
            const img = "/assets/logo.png";
        "#;
        let chunks = parse_spa_chunk_urls("https://app.example.com", js);
        assert!(chunks.contains(&"https://app.example.com/static/12.a1b2c3d4.js".to_string()));
        assert!(chunks.contains(&"https://app.example.com/assets/admin-9988aa.js".to_string()));

        let (apis, routes) = extract_js_api_endpoints_and_routes(js);
        assert!(apis.contains(&"/api/v1/users/list".to_string()));
        assert!(apis.contains(&"/graphql/query".to_string()));
        assert!(!apis.iter().any(|p| p.ends_with(".png")));
        assert!(routes.contains(&"/dashboard".to_string()));
    }

    #[tokio::test]
    async fn scopesentry_sync_ingests_assets_and_enforces_asset_gate() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            for _ in 0..4 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = if req.contains("tools/list") {
                    json!({
                        "jsonrpc": "2.0", "id": 1,
                        "result": {"tools": [{"name": "list_assets"}, {"name": "list_projects_data"}]}
                    })
                    .to_string()
                } else {
                    let payload = json!({
                        "list": [
                            {"host": "api.acme.example", "ip": ["93.184.216.34"]},
                            {"host": "blocked.agency.gov.cn", "ip": ["93.184.216.35"]}
                        ]
                    })
                    .to_string();
                    json!({
                        "jsonrpc": "2.0", "id": 1,
                        "result": {"content": [{"type": "text", "text": payload}]}
                    })
                    .to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let store = DiscoveryStore::new(tmp.path());
        let cfg = ScopeSentryConfig {
            enabled: true,
            url: format!("http://{addr}/mcp"),
            api_key: "ssk_test".into(),
            insecure_tls: false,
        };
        let status = scopesentry_test_status(&cfg, None).await;
        assert!(status.reachable);
        assert!(status.tools.contains(&"list_assets".to_string()));

        let rep = scopesentry_sync_into_program(
            tmp.path(),
            &store,
            "prog-1",
            &cfg,
            "project",
            &["proj-oid-1".into()],
            &["subdomain".into()],
            100,
            None,
        )
        .await
        .unwrap();
        assert_eq!(rep.synced.get("subdomain").copied(), Some(1));
        assert_eq!(rep.blocked_by_gate, 1);
        let inv = store.load_inventory("prog-1").unwrap();
        assert_eq!(inv.assets.len(), 1);
        assert_eq!(
            inv.assets.values().next().unwrap().value,
            "api.acme.example"
        );
        srv.abort();
    }

    #[tokio::test]
    async fn fofa_and_hunter_adapters_parse_and_normalize_assets() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = if req.contains("/api/v1/search/all") {
                    json!({
                        "error": false,
                        "results": [
                            ["https://portal.acme.example", "93.184.216.34", "443", "https", "acme.example", "Acme Portal", "nginx", "ICP-12345", "11223344"]
                        ]
                    })
                    .to_string()
                } else {
                    json!({
                        "code": 200,
                        "data": {
                            "arr": [{
                                "url": "https://admin.acme.example:8443",
                                "domain": "admin.acme.example",
                                "ip": "93.184.216.34",
                                "port": 8443,
                                "status_code": 200,
                                "web_title": "Admin",
                                "number": "ICP-67890",
                                "company": "Acme Ltd",
                                "component": [{"name": "Vue"}]
                            }]
                        }
                    })
                    .to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let fofa_cfg = FofaConfig {
            enabled: true,
            email: "ops@acme.example".into(),
            api_key: "key".into(),
            base_url: format!("http://{addr}"),
            max_results: 50,
        };
        let fofa_obs = fofa_search_assets(&fofa_cfg, "domain=\"acme.example\"", None)
            .await
            .unwrap();
        assert_eq!(fofa_obs.len(), 1);
        assert_eq!(fofa_obs[0].value, "portal.acme.example");
        assert_eq!(fofa_obs[0].favicon_mmh3.as_deref(), Some("11223344"));
        assert_eq!(fofa_obs[0].attribution_kind.as_deref(), Some("icp"));

        let hunter_cfg = HunterConfig {
            enabled: true,
            api_key: "key".into(),
            base_url: format!("http://{addr}"),
            max_results: 50,
        };
        let hunter_obs = hunter_search_assets(&hunter_cfg, "domain=\"acme.example\"", None)
            .await
            .unwrap();
        assert_eq!(hunter_obs.len(), 1);
        assert_eq!(hunter_obs[0].value, "admin.acme.example");
        assert_eq!(hunter_obs[0].open_ports, vec![8443]);
        assert_eq!(hunter_obs[0].tech, vec!["Vue"]);
        srv.abort();
    }
}
