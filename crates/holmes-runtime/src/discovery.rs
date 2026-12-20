//! Deterministic discovery sources for the independent Asset Discovery subsystem.
//!
//! These helpers are **not** Case tools and do not touch CaseState / Risk Gate / Scope:
//! they are narrow, read-only source adapters used by `DiscoveryAgent` under
//! `DiscoveryPolicy`. Every adapter is bounded (timeout + response size + result count),
//! honors optional global `UpstreamProxyConfig`, and refuses private/non-public destinations.

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use holmes_kernel::{
    AssetKind, DnsFacts, LivenessFacts, TargetSpec, UpstreamProxyConfig, normalize_asset_value,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

use crate::broker::{RuntimeBroker, is_forbidden_non_public_ip};
use crate::{Result, RuntimeError, now_ms};

const MAX_CT_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const MAX_ALT_SOURCE_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_RDAP_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const MAX_DOH_RESPONSE_BYTES: usize = 512 * 1024;
const MAX_LIVENESS_BYTES: usize = 64 * 1024;
const MAX_RDAP_REDIRECTS: usize = 3;
const MAX_BATCH_DNS_HOSTS: usize = 50;
const MAX_BATCH_HTTP_URLS: usize = 20;
const DISCOVERY_UA: &str = "Holmes-Discovery/0.2 (asset inventory)";

/// Information extracted from an RDAP domain lookup.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RdapOrgInfo {
    pub domain: String,
    #[serde(default)]
    pub org_names: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub registrant_orgs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub registrar_names: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub final_url: Option<String>,
    #[serde(default)]
    pub summary: String,
}

/// Multi-source passive subdomain enumeration result.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SubdomainEnumResult {
    pub domain: String,
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default)]
    pub sources_used: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_errors: Vec<String>,
}

/// Per-host result item from [`discovery_dns_lookup_batch`].
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BatchDnsItem {
    pub host: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<DnsFacts>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Per-URL result item from [`discovery_http_probe_batch`].
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BatchHttpProbeItem {
    pub url: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub liveness: Option<LivenessFacts>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Normalize + validate a discovery hostname (multi-label, lowercase, no scheme/path, no IP literals).
pub fn normalize_discovery_host(raw: &str) -> Result<String> {
    let host = normalize_asset_value(AssetKind::Domain, raw)?;
    let blocked_suffixes = [
        ".localhost",
        ".local",
        ".internal",
        ".localdomain",
        ".home.arpa",
    ];
    if host == "localhost"
        || host.ends_with(".localhost")
        || blocked_suffixes.iter().any(|suffix| host.ends_with(suffix))
    {
        return Err(RuntimeError::Denied(format!(
            "discovery host '{host}' is a local/internal name"
        )));
    }
    Ok(host)
}

fn host_matches_rule(host_lc: &str, rule: &str) -> bool {
    let norm = rule.trim().trim_end_matches('.').to_ascii_lowercase();
    if norm.is_empty() {
        return false;
    }
    if let Some(base) = norm.strip_prefix("*.") {
        host_lc == base || host_lc.ends_with(&format!(".{base}"))
    } else {
        host_lc == norm
    }
}

/// True when the discovery run's seed snapshot authorizes working with `host`:
/// - Explicit `exclude_hosts` on any `DomainWildcard` seed ALWAYS take precedence (even if an
///   `Organization` seed is also present in the same run).
/// - `DomainWildcard` seeds allow hosts matching the wildcard;
/// - `Organization` seeds authorize discovery across candidate public domains (attribution
///   evidence is still required before any asset becomes Verified).
pub fn discovery_seeds_allow_host(seeds: &[TargetSpec], host: &str) -> bool {
    let Ok(host_lc) = normalize_discovery_host(host) else {
        return false;
    };
    for seed in seeds {
        if let TargetSpec::DomainWildcard { exclude_hosts, .. } = seed
            && exclude_hosts
                .iter()
                .any(|ex| host_matches_rule(&host_lc, ex))
        {
            return false;
        }
    }
    for seed in seeds {
        match seed {
            TargetSpec::DomainWildcard { pattern, .. } => {
                if host_matches_rule(&host_lc, pattern) {
                    return true;
                }
            }
            TargetSpec::Organization { .. } => return true,
            _ => {}
        }
    }
    false
}

/// True only for a public IP address (no loopback/private/link-local/metadata/reserved).
pub fn discovery_ip_is_public(ip: IpAddr) -> bool {
    !is_forbidden_non_public_ip(ip)
}

/// True when `host` is a reserved documentation/test domain (RFC 2606 / RFC 6761) where live
/// external pre-seeding should be skipped so unit tests remain fast and offline.
pub fn is_reserved_test_domain(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    h == "example"
        || h == "example.com"
        || h == "example.net"
        || h == "example.org"
        || h.ends_with(".example")
        || h.ends_with(".example.com")
        || h.ends_with(".example.net")
        || h.ends_with(".example.org")
        || h == "test"
        || h.ends_with(".test")
        || h == "invalid"
        || h.ends_with(".invalid")
        || h == "localhost"
        || h.ends_with(".localhost")
}

async fn read_limited(mut resp: reqwest::Response, max_bytes: usize) -> Result<Vec<u8>> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        return Err(RuntimeError::Denied(format!(
            "discovery source response exceeds {max_bytes} bytes"
        )));
    }
    let mut out: Vec<u8> = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(RuntimeError::Denied(format!(
                "discovery source response exceeds {max_bytes} bytes"
            )));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// Read at most `max_bytes` from `resp`, stopping cleanly once the prefix cap is reached
/// instead of failing on large HTML homepages.
async fn read_prefix(mut resp: reqwest::Response, max_bytes: usize) -> Result<Vec<u8>> {
    let mut out: Vec<u8> = Vec::with_capacity(max_bytes.min(16 * 1024));
    while out.len() < max_bytes {
        let Some(chunk) = resp.chunk().await? else {
            break;
        };
        let remaining = max_bytes - out.len();
        if chunk.len() <= remaining {
            out.extend_from_slice(&chunk);
        } else {
            out.extend_from_slice(&chunk[..remaining]);
            break;
        }
    }
    Ok(out)
}

fn apply_optional_proxy(
    mut builder: reqwest::ClientBuilder,
    proxy_cfg: Option<&UpstreamProxyConfig>,
) -> Result<reqwest::ClientBuilder> {
    if let Some(cfg) = proxy_cfg
        && cfg.enabled
    {
        let px = RuntimeBroker::build_reqwest_proxy_from_config(cfg)?;
        builder = builder.proxy(px);
    }
    Ok(builder)
}

fn discovery_client_with_proxy(
    timeout_ms: u64,
    proxy_cfg: Option<&UpstreamProxyConfig>,
) -> Result<reqwest::Client> {
    let builder = reqwest::Client::builder()
        .timeout(Duration::from_millis(timeout_ms.clamp(500, 120_000)))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(DISCOVERY_UA);
    let builder = apply_optional_proxy(builder, proxy_cfg)?;
    Ok(builder.build()?)
}

/// Resolve A/AAAA records using the host resolver under a bounded timeout.
/// The returned IPs are sorted and deduplicated (capped at 32).
pub async fn discovery_dns_lookup(host: &str, timeout_ms: u64) -> Result<DnsFacts> {
    let host = normalize_discovery_host(host)?;
    let lookup = tokio::time::timeout(
        Duration::from_millis(timeout_ms.clamp(500, 60_000)),
        tokio::net::lookup_host((host.as_str(), 443)),
    )
    .await
    .map_err(|_| RuntimeError::Http(format!("DNS lookup timed out for {host}")))??;
    let mut ips: BTreeSet<String> = BTreeSet::new();
    for addr in lookup {
        ips.insert(addr.ip().to_string());
        if ips.len() >= 32 {
            break;
        }
    }
    if ips.is_empty() {
        return Err(RuntimeError::Denied(format!(
            "no DNS answer for discovery host '{host}'"
        )));
    }
    Ok(DnsFacts {
        ips: ips.into_iter().collect(),
        cname: None,
        txt: Vec::new(),
        ns: Vec::new(),
        mx: Vec::new(),
    })
}

async fn query_doh_type(
    client: &reqwest::Client,
    host: &str,
    rr_type: &str,
    expected_code: u64,
) -> Vec<String> {
    let endpoints = [
        format!("https://dns.alidns.com/resolve?name={host}&type={rr_type}"),
        format!("https://cloudflare-dns.com/dns-query?name={host}&type={rr_type}"),
    ];
    for ep in endpoints {
        let Ok(resp) = client
            .get(&ep)
            .header(reqwest::header::ACCEPT, "application/dns-json")
            .send()
            .await
        else {
            continue;
        };
        if !resp.status().is_success() {
            continue;
        }
        let Ok(body) = read_limited(resp, MAX_DOH_RESPONSE_BYTES).await else {
            continue;
        };
        let Ok(val) = serde_json::from_slice::<serde_json::Value>(&body) else {
            continue;
        };
        let mut out = BTreeSet::new();
        if let Some(answers) = val.get("Answer").and_then(serde_json::Value::as_array) {
            for ans in answers {
                let rtype = ans.get("type").and_then(serde_json::Value::as_u64);
                if rtype != Some(expected_code) {
                    continue;
                }
                if let Some(data) = ans.get("data").and_then(serde_json::Value::as_str) {
                    let cleaned = data
                        .trim()
                        .trim_matches('"')
                        .trim_end_matches('.')
                        .to_string();
                    if !cleaned.is_empty() && cleaned.len() <= 512 {
                        out.insert(cleaned);
                    }
                }
                if out.len() >= 32 {
                    break;
                }
            }
        }
        return out.into_iter().collect();
    }
    Vec::new()
}

/// Query DNS-over-HTTPS (`CNAME`, `TXT`, `NS`, `MX`) for attribution and cross-domain clues
/// (SPF `include:`, verification TXT records, shared nameservers/MX).
pub async fn discovery_doh_records(
    host: &str,
    timeout_ms: u64,
    proxy_cfg: Option<&UpstreamProxyConfig>,
) -> Result<DnsFacts> {
    let host = normalize_discovery_host(host)?;
    let client = discovery_client_with_proxy(timeout_ms.clamp(1_000, 30_000), proxy_cfg)?;
    let (cnames, txt, ns, mx) = tokio::join!(
        query_doh_type(&client, &host, "CNAME", 5),
        query_doh_type(&client, &host, "TXT", 16),
        query_doh_type(&client, &host, "NS", 2),
        query_doh_type(&client, &host, "MX", 15),
    );
    Ok(DnsFacts {
        ips: Vec::new(),
        cname: cnames.into_iter().next().map(|s| s.to_ascii_lowercase()),
        txt,
        ns: ns.into_iter().map(|s| s.to_ascii_lowercase()).collect(),
        mx: mx.into_iter().map(|s| s.to_ascii_lowercase()).collect(),
    })
}

/// Bounded-concurrency batch DNS lookup (up to 50 hosts, concurrency 8), optionally enriching
/// with DoH `CNAME`/`TXT`/`NS`/`MX` records.
pub async fn discovery_dns_lookup_batch(
    hosts: &[String],
    include_doh_records: bool,
    timeout_ms: u64,
    proxy_cfg: Option<&UpstreamProxyConfig>,
) -> Vec<BatchDnsItem> {
    let sem = Arc::new(Semaphore::new(8));
    let mut handles = Vec::new();
    let proxy_owned = proxy_cfg.cloned();
    for raw in hosts.iter().take(MAX_BATCH_DNS_HOSTS) {
        let host = raw.clone();
        let sem = Arc::clone(&sem);
        let proxy = proxy_owned.clone();
        handles.push(tokio::spawn(async move {
            let _permit = sem.acquire_owned().await;
            let host_norm = match normalize_discovery_host(&host) {
                Ok(h) => h,
                Err(e) => {
                    return BatchDnsItem {
                        host,
                        ok: false,
                        dns: None,
                        error: Some(e.to_string()),
                    };
                }
            };
            let base = discovery_dns_lookup(&host_norm, timeout_ms).await;
            let doh = if include_doh_records {
                discovery_doh_records(&host_norm, timeout_ms, proxy.as_ref())
                    .await
                    .ok()
            } else {
                None
            };
            match (base, doh) {
                (Ok(mut facts), Some(extra)) => {
                    facts.cname = facts.cname.or(extra.cname);
                    facts.txt = extra.txt;
                    facts.ns = extra.ns;
                    facts.mx = extra.mx;
                    BatchDnsItem {
                        host: host_norm,
                        ok: true,
                        dns: Some(facts),
                        error: None,
                    }
                }
                (Ok(facts), None) => BatchDnsItem {
                    host: host_norm,
                    ok: true,
                    dns: Some(facts),
                    error: None,
                },
                (Err(_), Some(extra)) if !extra.is_empty() => BatchDnsItem {
                    host: host_norm,
                    ok: true,
                    dns: Some(extra),
                    error: None,
                },
                (Err(err), _) => BatchDnsItem {
                    host: host_norm,
                    ok: false,
                    dns: None,
                    error: Some(err.to_string()),
                },
            }
        }));
    }
    let mut out = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(item) = h.await {
            out.push(item);
        }
    }
    out
}

/// Query Certificate Transparency logs (crt.sh) for subdomains of `domain`.
/// Returns canonical lowercase unique hostnames (without a leading `*.`), capped at `limit`.
pub async fn discovery_ct_search(
    domain: &str,
    limit: usize,
    timeout_ms: u64,
) -> Result<Vec<String>> {
    discovery_ct_search_with_proxy(domain, limit, timeout_ms, None).await
}

pub async fn discovery_ct_search_with_proxy(
    domain: &str,
    limit: usize,
    timeout_ms: u64,
    proxy_cfg: Option<&UpstreamProxyConfig>,
) -> Result<Vec<String>> {
    let root = normalize_discovery_host(domain)?;
    let cap = limit.clamp(1, 2_000);
    let mut query_url = url::Url::parse("https://crt.sh/")
        .map_err(|e| RuntimeError::Denied(format!("crt.sh URL error: {e}")))?;
    query_url
        .query_pairs_mut()
        .append_pair("q", &format!("%.{root}"))
        .append_pair("output", "json");
    let client = discovery_client_with_proxy(timeout_ms, proxy_cfg)?;
    let resp = client
        .get(query_url)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await?;
    if !resp.status().is_success() {
        return Err(RuntimeError::Http(format!(
            "crt.sh returned HTTP {}",
            resp.status()
        )));
    }
    let body = read_limited(resp, MAX_CT_RESPONSE_BYTES).await?;
    let rows: serde_json::Value = serde_json::from_slice(&body)?;
    let Some(arr) = rows.as_array() else {
        return Err(RuntimeError::Denied(
            "crt.sh returned a non-array JSON body".into(),
        ));
    };
    let mut out: BTreeSet<String> = BTreeSet::new();
    for row in arr {
        for field in ["name_value", "common_name"] {
            let Some(raw) = row.get(field).and_then(serde_json::Value::as_str) else {
                continue;
            };
            for line in raw.split(['\n', '\r']) {
                let candidate = line.trim().trim_start_matches("*.").to_ascii_lowercase();
                if candidate.is_empty() || candidate.len() > 253 {
                    continue;
                }
                if !(candidate == root || candidate.ends_with(&format!(".{root}"))) {
                    continue;
                }
                if normalize_discovery_host(&candidate).is_ok() {
                    out.insert(candidate);
                    if out.len() >= cap {
                        return Ok(out.into_iter().collect());
                    }
                }
            }
        }
    }
    Ok(out.into_iter().collect())
}

fn push_matching_subdomain(root: &str, raw: &str, cap: usize, out: &mut BTreeSet<String>) {
    if out.len() >= cap {
        return;
    }
    let candidate = raw
        .trim()
        .trim_start_matches("*.")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if candidate.is_empty() || candidate.len() > 253 {
        return;
    }
    if !(candidate == root || candidate.ends_with(&format!(".{root}"))) {
        return;
    }
    if normalize_discovery_host(&candidate).is_ok() {
        out.insert(candidate);
    }
}

async fn query_hackertarget_subdomains(
    client: &reqwest::Client,
    root: &str,
    cap: usize,
) -> Result<Vec<String>> {
    let url = format!("https://api.hackertarget.com/hostsearch/?q={root}");
    let resp = client.get(&url).send().await?;
    if !resp.status().is_success() {
        return Err(RuntimeError::Http(format!(
            "hackertarget returned HTTP {}",
            resp.status()
        )));
    }
    let body = read_limited(resp, MAX_ALT_SOURCE_RESPONSE_BYTES).await?;
    let text = String::from_utf8_lossy(&body);
    if text.contains("API count exceeded") || text.starts_with("error ") {
        return Err(RuntimeError::Http(format!(
            "hackertarget error: {}",
            text.chars().take(120).collect::<String>()
        )));
    }
    let mut out = BTreeSet::new();
    for line in text.lines() {
        if let Some((host, _ip)) = line.split_once(',') {
            push_matching_subdomain(root, host, cap, &mut out);
        }
    }
    Ok(out.into_iter().collect())
}

async fn query_otx_subdomains(
    client: &reqwest::Client,
    root: &str,
    cap: usize,
) -> Result<Vec<String>> {
    let url = format!("https://otx.alienvault.com/api/v1/indicators/domain/{root}/passive_dns");
    let resp = client
        .get(&url)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await?;
    if !resp.status().is_success() {
        return Err(RuntimeError::Http(format!(
            "otx returned HTTP {}",
            resp.status()
        )));
    }
    let body = read_limited(resp, MAX_ALT_SOURCE_RESPONSE_BYTES).await?;
    let val: serde_json::Value = serde_json::from_slice(&body)?;
    let mut out = BTreeSet::new();
    if let Some(arr) = val.get("passive_dns").and_then(serde_json::Value::as_array) {
        for item in arr {
            if let Some(h) = item.get("hostname").and_then(serde_json::Value::as_str) {
                push_matching_subdomain(root, h, cap, &mut out);
            }
        }
    }
    Ok(out.into_iter().collect())
}

async fn query_urlscan_subdomains(
    client: &reqwest::Client,
    root: &str,
    cap: usize,
) -> Result<Vec<String>> {
    let mut query_url = url::Url::parse("https://urlscan.io/api/v1/search/")
        .map_err(|e| RuntimeError::Denied(format!("urlscan URL error: {e}")))?;
    query_url
        .query_pairs_mut()
        .append_pair("q", &format!("domain:{root}"))
        .append_pair("size", "100");
    let resp = client
        .get(query_url)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await?;
    if !resp.status().is_success() {
        return Err(RuntimeError::Http(format!(
            "urlscan returned HTTP {}",
            resp.status()
        )));
    }
    let body = read_limited(resp, MAX_ALT_SOURCE_RESPONSE_BYTES).await?;
    let val: serde_json::Value = serde_json::from_slice(&body)?;
    let mut out = BTreeSet::new();
    if let Some(arr) = val.get("results").and_then(serde_json::Value::as_array) {
        for item in arr {
            for ptr in [item.pointer("/page/domain"), item.pointer("/task/domain")] {
                if let Some(h) = ptr.and_then(serde_json::Value::as_str) {
                    push_matching_subdomain(root, h, cap, &mut out);
                }
            }
        }
    }
    Ok(out.into_iter().collect())
}

/// Multi-source passive subdomain enumeration (`crt.sh` + optional HackerTarget / OTX / URLScan).
pub async fn discovery_subdomain_enum(
    domain: &str,
    limit: usize,
    timeout_ms: u64,
    allow_ct: bool,
    allow_alt_sources: bool,
    proxy_cfg: Option<&UpstreamProxyConfig>,
) -> Result<SubdomainEnumResult> {
    let root = normalize_discovery_host(domain)?;
    let cap = limit.clamp(1, 2_000);
    let mut merged = BTreeSet::new();
    let mut sources_used = Vec::new();
    let mut source_errors = Vec::new();

    let per_source_timeout = timeout_ms.clamp(2_000, 30_000);
    let client = discovery_client_with_proxy(per_source_timeout, proxy_cfg)?;

    let ct_fut = async {
        if allow_ct {
            Some(discovery_ct_search_with_proxy(&root, cap, per_source_timeout, proxy_cfg).await)
        } else {
            None
        }
    };
    let ht_fut = async {
        if allow_alt_sources {
            Some(query_hackertarget_subdomains(&client, &root, cap).await)
        } else {
            None
        }
    };
    let otx_fut = async {
        if allow_alt_sources {
            Some(query_otx_subdomains(&client, &root, cap).await)
        } else {
            None
        }
    };
    let us_fut = async {
        if allow_alt_sources {
            Some(query_urlscan_subdomains(&client, &root, cap).await)
        } else {
            None
        }
    };

    let (ct_res, ht_res, otx_res, us_res) = tokio::join!(ct_fut, ht_fut, otx_fut, us_fut);

    for (name, opt_res) in [
        ("crt.sh", ct_res),
        ("hackertarget", ht_res),
        ("otx", otx_res),
        ("urlscan", us_res),
    ] {
        let Some(res) = opt_res else {
            continue;
        };
        match res {
            Ok(hosts) => {
                sources_used.push(name.to_string());
                for h in hosts {
                    if merged.len() >= cap {
                        break;
                    }
                    merged.insert(h);
                }
            }
            Err(err) => {
                source_errors.push(format!("{name}: {err}"));
            }
        }
    }

    if sources_used.is_empty() && !source_errors.is_empty() {
        return Err(RuntimeError::Http(format!(
            "all passive subdomain sources failed for {root}: {}",
            source_errors.join("; ")
        )));
    }

    Ok(SubdomainEnumResult {
        domain: root,
        hosts: merged.into_iter().collect(),
        sources_used,
        source_errors,
    })
}

fn collect_vcard_strings(value: &serde_json::Value, out: &mut BTreeSet<String>) {
    match value {
        serde_json::Value::Array(items) => {
            if items.len() >= 4
                && let Some(kind) = items.first().and_then(serde_json::Value::as_str)
                && matches!(kind, "org" | "fn" | "title")
            {
                match items.get(3) {
                    Some(serde_json::Value::String(s)) => {
                        let t = s.trim();
                        if !t.is_empty() && t.len() <= 200 {
                            out.insert(t.to_string());
                        }
                    }
                    Some(serde_json::Value::Array(inner)) => {
                        for part in inner {
                            if let Some(s) = part.as_str() {
                                let t = s.trim();
                                if !t.is_empty() && t.len() <= 200 {
                                    out.insert(t.to_string());
                                }
                            }
                        }
                    }
                    _ => {}
                }
                return;
            }
            for item in items {
                collect_vcard_strings(item, out);
            }
        }
        serde_json::Value::Object(map) => {
            for v in map.values() {
                collect_vcard_strings(v, out);
            }
        }
        _ => {}
    }
}

fn parse_rdap_entities(
    json: &serde_json::Value,
    registrant_orgs: &mut BTreeSet<String>,
    registrar_names: &mut BTreeSet<String>,
    other_orgs: &mut BTreeSet<String>,
) {
    let Some(entities) = json.get("entities").and_then(serde_json::Value::as_array) else {
        return;
    };
    for ent in entities {
        let roles: Vec<String> = ent
            .get("roles")
            .and_then(serde_json::Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(serde_json::Value::as_str)
                    .map(|s| s.trim().to_ascii_lowercase())
                    .collect()
            })
            .unwrap_or_default();
        let mut names = BTreeSet::new();
        if let Some(vcard) = ent.get("vcardArray") {
            collect_vcard_strings(vcard, &mut names);
        }
        if roles.iter().any(|r| r == "registrant") {
            registrant_orgs.extend(names);
        } else if roles.iter().any(|r| r == "registrar") {
            registrar_names.extend(names);
        } else if !roles.iter().any(|r| r == "abuse") {
            other_orgs.extend(names);
        }
        // Recurse into nested entities (e.g. abuse/registrant nested under registrar).
        parse_rdap_entities(ent, registrant_orgs, registrar_names, other_orgs);
    }
}

async fn build_pinned_client_for_url(
    parsed: &url::Url,
    timeout: Duration,
    proxy_cfg: Option<&UpstreamProxyConfig>,
    allow_loopback_for_test: bool,
) -> Result<reqwest::Client> {
    if parsed.username() != "" || parsed.password().is_some() {
        return Err(RuntimeError::Denied(
            "discovery URL must not contain userinfo".into(),
        ));
    }
    let Some(host_raw) = parsed.host_str() else {
        return Err(RuntimeError::Denied("discovery URL has no host".into()));
    };
    let host = host_raw.trim_matches(['[', ']']).to_ascii_lowercase();
    let port = parsed.port_or_known_default().unwrap_or(443);

    let mut builder = reqwest::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(DISCOVERY_UA);

    if let Ok(ip) = host.parse::<IpAddr>() {
        if !allow_loopback_for_test && !discovery_ip_is_public(ip) {
            return Err(RuntimeError::Denied(format!(
                "discovery target IP '{ip}' is not public"
            )));
        }
        builder = apply_optional_proxy(builder, proxy_cfg)?;
        return Ok(builder.build()?);
    }

    let host_norm = normalize_discovery_host(&host)?;
    let proxy_enabled = proxy_cfg.is_some_and(|c| c.enabled);
    if proxy_enabled {
        builder = apply_optional_proxy(builder, proxy_cfg)?;
        return Ok(builder.build()?);
    }

    let addrs: Vec<SocketAddr> =
        tokio::time::timeout(timeout, tokio::net::lookup_host((host_norm.as_str(), port)))
            .await
            .map_err(|_| RuntimeError::Http(format!("DNS lookup timed out for host {host_norm}")))?
            .map_err(RuntimeError::from)?
            .collect();
    if addrs.is_empty() {
        return Err(RuntimeError::Denied(format!(
            "discovery host '{host_norm}' has no DNS answer"
        )));
    }
    if !allow_loopback_for_test && addrs.iter().any(|a| !discovery_ip_is_public(a.ip())) {
        return Err(RuntimeError::Denied(format!(
            "discovery host '{host_norm}' resolves to a non-public address"
        )));
    }
    builder = builder.resolve_to_addrs(&host_norm, &addrs);
    Ok(builder.build()?)
}

/// RDAP domain lookup through `rdap.org`, following up to 3 HTTPS redirects safely with
/// per-hop public-IP checks and extracting registrant vs registrar jCard org entities.
pub async fn discovery_rdap_lookup(domain: &str, timeout_ms: u64) -> Result<RdapOrgInfo> {
    discovery_rdap_lookup_with_proxy(domain, timeout_ms, None).await
}

pub async fn discovery_rdap_lookup_with_proxy(
    domain: &str,
    timeout_ms: u64,
    proxy_cfg: Option<&UpstreamProxyConfig>,
) -> Result<RdapOrgInfo> {
    let root = normalize_discovery_host(domain)?;
    let start_url = format!("https://rdap.org/domain/{root}");
    discovery_rdap_lookup_url(&root, &start_url, timeout_ms, proxy_cfg, false).await
}

async fn discovery_rdap_lookup_url(
    root: &str,
    start_url: &str,
    timeout_ms: u64,
    proxy_cfg: Option<&UpstreamProxyConfig>,
    allow_loopback_for_test: bool,
) -> Result<RdapOrgInfo> {
    let timeout = Duration::from_millis(timeout_ms.clamp(500, 120_000));
    let mut current_url = url::Url::parse(start_url)
        .map_err(|e| RuntimeError::Denied(format!("invalid RDAP URL '{start_url}': {e}")))?;

    for hop in 0..=MAX_RDAP_REDIRECTS {
        let scheme_ok = if allow_loopback_for_test {
            matches!(current_url.scheme(), "http" | "https")
        } else {
            current_url.scheme() == "https"
        };
        if !scheme_ok {
            return Err(RuntimeError::Denied(format!(
                "RDAP lookup refused non-HTTPS URL '{}'",
                current_url.as_str()
            )));
        }
        let client =
            build_pinned_client_for_url(&current_url, timeout, proxy_cfg, allow_loopback_for_test)
                .await?;
        let resp = client
            .get(current_url.as_str())
            .header(
                reqwest::header::ACCEPT,
                "application/rdap+json, application/json",
            )
            .send()
            .await?;

        if resp.status().is_redirection() {
            if hop >= MAX_RDAP_REDIRECTS {
                return Err(RuntimeError::Http(format!(
                    "RDAP lookup exceeded {MAX_RDAP_REDIRECTS} redirects for {root}"
                )));
            }
            let loc = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| {
                    RuntimeError::Http(format!("RDAP redirect missing Location header for {root}"))
                })?;
            current_url = current_url.join(loc).map_err(|e| {
                RuntimeError::Denied(format!("invalid RDAP redirect Location '{loc}': {e}"))
            })?;
            continue;
        }

        if !resp.status().is_success() {
            return Err(RuntimeError::Http(format!(
                "RDAP lookup returned HTTP {} for {root}",
                resp.status()
            )));
        }
        let body = read_limited(resp, MAX_RDAP_RESPONSE_BYTES).await?;
        let json: serde_json::Value = serde_json::from_slice(&body)?;
        let mut registrant_orgs = BTreeSet::new();
        let mut registrar_names = BTreeSet::new();
        let mut other_orgs = BTreeSet::new();
        parse_rdap_entities(
            &json,
            &mut registrant_orgs,
            &mut registrar_names,
            &mut other_orgs,
        );
        if registrant_orgs.is_empty() && registrar_names.is_empty() && other_orgs.is_empty() {
            collect_vcard_strings(&json, &mut other_orgs);
        }

        let registrant_vec: Vec<String> = registrant_orgs.into_iter().take(16).collect();
        let registrar_vec: Vec<String> = registrar_names.into_iter().take(8).collect();
        let mut combined: Vec<String> = registrant_vec.clone();
        for o in other_orgs {
            if !combined.contains(&o) && combined.len() < 16 {
                combined.push(o);
            }
        }

        let summary = if !registrant_vec.is_empty() {
            if registrar_vec.is_empty() {
                format!("RDAP registrant for {root}: {}", registrant_vec.join(" | "))
            } else {
                format!(
                    "RDAP registrant for {root}: {} (registrar: {})",
                    registrant_vec.join(" | "),
                    registrar_vec.join(" | ")
                )
            }
        } else if !combined.is_empty() {
            format!("RDAP entities for {root}: {}", combined.join(" | "))
        } else if !registrar_vec.is_empty() {
            format!(
                "RDAP record for {root}: registrant redacted; registrar only ({})",
                registrar_vec.join(" | ")
            )
        } else {
            format!("RDAP record for {root}: no org/fn entities present")
        };

        return Ok(RdapOrgInfo {
            domain: root.to_string(),
            org_names: combined,
            registrant_orgs: registrant_vec,
            registrar_names: registrar_vec,
            final_url: Some(current_url.to_string()),
            summary,
        });
    }
    Err(RuntimeError::Http(format!("RDAP lookup failed for {root}")))
}

fn find_ascii_case_insensitive(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window.eq_ignore_ascii_case(needle))
}

fn extract_html_title(body: &[u8]) -> Option<String> {
    let start = find_ascii_case_insensitive(body, b"<title")?;
    let tag_end = body[start..].iter().position(|b| *b == b'>')? + start + 1;
    let close = find_ascii_case_insensitive(&body[tag_end..], b"</title")? + tag_end;
    if close <= tag_end {
        return None;
    }
    let raw = String::from_utf8_lossy(&body[tag_end..close]);
    let title: String = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if title.is_empty() {
        None
    } else {
        Some(title.chars().take(200).collect())
    }
}

/// Read-only HTTP liveness probe (GET only, up to 2 safe same-host redirects, 64 KiB prefix cap, public IP pinning).
pub async fn discovery_http_probe(url: &str, timeout_ms: u64) -> Result<LivenessFacts> {
    discovery_http_probe_with_proxy(url, timeout_ms, None).await
}

pub async fn discovery_http_probe_with_proxy(
    url: &str,
    timeout_ms: u64,
    proxy_cfg: Option<&UpstreamProxyConfig>,
) -> Result<LivenessFacts> {
    discovery_http_probe_inner(url, timeout_ms, proxy_cfg, false).await
}

async fn discovery_http_probe_inner(
    url: &str,
    timeout_ms: u64,
    proxy_cfg: Option<&UpstreamProxyConfig>,
    allow_loopback_for_test: bool,
) -> Result<LivenessFacts> {
    let mut current = url::Url::parse(url)
        .map_err(|_| RuntimeError::Denied(format!("invalid discovery probe URL '{url}'")))?;
    if !matches!(current.scheme(), "http" | "https")
        || current.username() != ""
        || current.password().is_some()
    {
        return Err(RuntimeError::Denied(
            "discovery probe URL must be a bare http(s) URL".into(),
        ));
    }
    let orig_host = current
        .host_str()
        .map(|h| h.to_ascii_lowercase())
        .ok_or_else(|| RuntimeError::Denied("discovery probe URL has no host".into()))?;
    let timeout = Duration::from_millis(timeout_ms.clamp(500, 60_000));

    for hop in 0..=2usize {
        let client =
            build_pinned_client_for_url(&current, timeout, proxy_cfg, allow_loopback_for_test)
                .await?;
        let resp = client.get(current.as_str()).send().await?;
        let status = resp.status().as_u16();
        let redirect_location = resp
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().chars().take(300).collect::<String>())
            .filter(|s| !s.is_empty());

        if matches!(status, 301 | 302 | 303 | 307 | 308)
            && hop < 2
            && let Some(ref loc) = redirect_location
            && let Ok(next_url) = current.join(loc)
            && matches!(next_url.scheme(), "http" | "https")
            && next_url.username().is_empty()
            && next_url.password().is_none()
            && next_url
                .host_str()
                .is_some_and(|h| h.eq_ignore_ascii_case(&orig_host))
        {
            current = next_url;
            continue;
        }

        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        let server = resp
            .headers()
            .get(reqwest::header::SERVER)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().chars().take(120).collect::<String>())
            .filter(|s| !s.is_empty());
        let title = if content_type.contains("text/html")
            || content_type.contains("application/xhtml")
            || content_type.is_empty()
        {
            let body = read_prefix(resp, MAX_LIVENESS_BYTES)
                .await
                .unwrap_or_default();
            extract_html_title(&body)
        } else {
            None
        };
        let alive =
            holmes_kernel::is_http_status_alive(Some(status), title.is_some() || server.is_some());
        return Ok(LivenessFacts {
            probed: true,
            alive,
            status: Some(status),
            title,
            url: Some(current.to_string()),
            server,
            redirect_location,
            checked_at_ms: now_ms(),
        });
    }
    Err(RuntimeError::Http(
        "exceeded same-host redirect limit".into(),
    ))
}

/// Bounded-concurrency batch HTTP liveness probe (up to 20 URLs, concurrency 6).
pub async fn discovery_http_probe_batch(
    urls: &[String],
    timeout_ms: u64,
    proxy_cfg: Option<&UpstreamProxyConfig>,
) -> Vec<BatchHttpProbeItem> {
    let sem = Arc::new(Semaphore::new(6));
    let mut handles = Vec::new();
    let proxy_owned = proxy_cfg.cloned();
    for raw in urls.iter().take(MAX_BATCH_HTTP_URLS) {
        let target_url = raw.clone();
        let sem = Arc::clone(&sem);
        let proxy = proxy_owned.clone();
        handles.push(tokio::spawn(async move {
            let _permit = sem.acquire_owned().await;
            match discovery_http_probe_with_proxy(&target_url, timeout_ms, proxy.as_ref()).await {
                Ok(liveness) => BatchHttpProbeItem {
                    url: target_url,
                    ok: true,
                    liveness: Some(liveness),
                    error: None,
                },
                Err(err) => BatchHttpProbeItem {
                    url: target_url,
                    ok: false,
                    liveness: None,
                    error: Some(err.to_string()),
                },
            }
        }));
    }
    let mut out = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(item) = h.await {
            out.push(item);
        }
    }
    out
}

/// Extract a host from a URL asset value (for DNS enrichment / scope checks).
pub fn url_asset_host(value: &str) -> Option<String> {
    let parsed = url::Url::parse(value).ok()?;
    parsed
        .host_str()
        .map(|h| h.trim_matches(['[', ']']).to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn seed_scope_matching_and_host_normalization() {
        let wildcard = TargetSpec::DomainWildcard {
            pattern: "*.acme.example".into(),
            exclude_hosts: vec!["secret.acme.example".into()],
            notes: None,
        };
        assert!(discovery_seeds_allow_host(
            std::slice::from_ref(&wildcard),
            "api.acme.example"
        ));
        assert!(discovery_seeds_allow_host(
            std::slice::from_ref(&wildcard),
            "acme.example"
        ));
        assert!(!discovery_seeds_allow_host(
            std::slice::from_ref(&wildcard),
            "secret.acme.example"
        ));
        assert!(!discovery_seeds_allow_host(
            std::slice::from_ref(&wildcard),
            "other.example"
        ));

        let org = TargetSpec::Organization {
            id: "org-1".into(),
            name: "Acme".into(),
            aliases: vec![],
            icp_or_asn: None,
            notes: None,
        };
        assert!(discovery_seeds_allow_host(
            std::slice::from_ref(&org),
            "candidate.example"
        ));
        // Sibling wildcard exclude_hosts still blocks excluded hosts even when an Organization
        // seed is present in the same run.
        let combined = vec![org.clone(), wildcard];
        assert!(!discovery_seeds_allow_host(
            &combined,
            "secret.acme.example"
        ));
        assert!(discovery_seeds_allow_host(&combined, "api.acme.example"));

        assert!(normalize_discovery_host(" localhost ").is_err());
        assert!(normalize_discovery_host("svc.internal").is_err());
        assert!(normalize_discovery_host("127.0.0.1").is_err());
        assert!(normalize_discovery_host("API.ACME.EXAMPLE.").unwrap() == "api.acme.example");
    }

    #[test]
    fn public_ip_check_rejects_private_ranges() {
        assert!(discovery_ip_is_public("93.184.216.34".parse().unwrap()));
        assert!(!discovery_ip_is_public("127.0.0.1".parse().unwrap()));
        assert!(!discovery_ip_is_public("10.0.0.1".parse().unwrap()));
        assert!(!discovery_ip_is_public("169.254.169.254".parse().unwrap()));
    }

    #[tokio::test]
    async fn rdap_redirect_parses_string_and_array_vcards_and_separates_registrar() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("GET /bootstrap/") {
                    let resp = format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://{addr}/authoritative/example.com\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    sock.write_all(resp.as_bytes()).await.unwrap();
                } else {
                    let body = serde_json::json!({
                        "ldhName": "EXAMPLE.COM",
                        "entities": [
                            {
                                "roles": ["registrar"],
                                "vcardArray": ["vcard", [
                                    ["fn", {}, "text", "Registrar Corp"]
                                ]]
                            },
                            {
                                "roles": ["registrant"],
                                "vcardArray": ["vcard", [
                                    ["fn", {}, "text", "Acme Holdings Ltd"],
                                    ["org", {}, "text", ["Acme Group", "Security Unit"]]
                                ]]
                            }
                        ]
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/rdap+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    sock.write_all(resp.as_bytes()).await.unwrap();
                }
            }
        });

        let start_url = format!("http://{addr}/bootstrap/example.com");
        let info = discovery_rdap_lookup_url("example.com", &start_url, 5_000, None, true)
            .await
            .unwrap();
        assert!(info.registrant_orgs.contains(&"Acme Holdings Ltd".into()));
        assert!(info.registrant_orgs.contains(&"Acme Group".into()));
        assert_eq!(info.registrar_names, vec!["Registrar Corp".to_string()]);
        assert!(info.org_names.contains(&"Acme Holdings Ltd".into()));
        assert!(!info.org_names.contains(&"Registrar Corp".into()));
        assert!(info.summary.contains("Acme Holdings Ltd"));
        assert!(info.summary.contains("Registrar Corp"));

        // Production mode (allow_loopback_for_test = false) rejects non-HTTPS / loopback URLs.
        let blocked =
            discovery_rdap_lookup_url("example.com", &start_url, 5_000, None, false).await;
        assert!(blocked.is_err());

        server.abort();
    }

    #[tokio::test]
    async fn http_probe_extracts_title_from_large_html_over_64kib() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let padding = "x".repeat(90 * 1024);
            let body = format!(
                "<!doctype html><html><head><title>Large Portal Home</title></head><body>{padding}</body></html>"
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nServer: demo-edge\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        });

        let url = format!("http://{addr}/");
        let facts = discovery_http_probe_inner(&url, 5_000, None, true)
            .await
            .unwrap();
        assert!(facts.probed);
        assert!(facts.alive);
        assert_eq!(facts.status, Some(200));
        assert_eq!(facts.title.as_deref(), Some("Large Portal Home"));
        assert_eq!(facts.server.as_deref(), Some("demo-edge"));

        server.abort();
    }
}
