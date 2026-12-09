//! `web_fetch` (`#90`): retrieve one public technical page as Markdown over the
//! strict-public transport in [`crate::web_intel`].
//!
//! Rules, in order: policy opt-in, outbound leak guard, in-scope targets are diverted to
//! `http_request`, host allowlist (citations or `fetch_allowed_hosts`), per-Case budget.
//! Same-host redirects are followed with a fresh address check per hop. A cross-host
//! redirect is never followed; when its target passes the checks it is recorded as a
//! one-hop permission for the model's next call, and a URL gained that way never grants
//! another hop.

use std::time::{Duration, Instant};

use holmes_kernel::{
    ActorRole, CaseState, DenialKind, ExecutionStatus, WEB_FETCH_TOOL, WEB_INTEL_FETCH_MEDIA_TYPE,
    WebIntelUsage,
};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::broker::RuntimeBroker;
use crate::web_intel::{
    IntelBudgetKind, IntelBudgetLease, MAX_INTEL_FETCH_BYTES, clip_bytes, read_capped,
};
use crate::{Result, RuntimeError, now_ms};
use holmes_kernel::{MAX_INTEL_URL_BYTES, canonical_intel_url};

/// Largest inline excerpt returned to the model; the artifact holds the full text.
pub const MAX_INTEL_INLINE_BYTES: usize = 12 * 1024;
/// Same-host redirect hops `web_fetch` follows on its own.
pub const MAX_INTEL_REDIRECT_HOPS: usize = 3;
/// `web_fetch` page cache: entry count and time-to-live.
pub const MAX_INTEL_CACHE_ENTRIES: usize = 64;
pub const INTEL_CACHE_TTL: Duration = Duration::from_secs(15 * 60);
const INTEL_ACCEPT: &str = "text/markdown,text/html,application/xhtml+xml;q=0.9,*/*;q=0.5";

#[derive(Clone, Debug)]
pub struct WebFetchRequest {
    pub url: String,
    pub focus_topic: Option<String>,
    pub intent_id: Option<String>,
}

/// A redirect to another host. `web_fetch` returns it instead of following it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CrossHostRedirect {
    pub status: u16,
    pub location: String,
    /// The location passed every check and was granted for one follow-up `web_fetch`.
    pub location_allowed: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WebFetchResponse {
    /// Requested URL after normalization (`http` upgraded to `https`, fragment dropped).
    pub url: String,
    pub final_url: String,
    pub status: u16,
    pub content_type: String,
    /// Inline excerpt; `artifact_hash` holds the complete text.
    pub markdown: String,
    pub truncated: bool,
    pub total_bytes: usize,
    pub artifact_hash: Option<String>,
    pub cached: bool,
    /// True when `focus_topic` selected the excerpt; false when it matched nothing.
    pub focused: bool,
    pub cross_host_redirect: Option<CrossHostRedirect>,
}

/// One page as retrieved from the network, kept for the Case-scoped cache.
#[derive(Clone, Debug)]
pub struct FetchedPage {
    pub final_url: String,
    pub status: u16,
    pub content_type: String,
    pub full_markdown: String,
    pub on_wire_truncated: bool,
    pub artifact_hash: String,
}

#[derive(Clone, Debug)]
pub struct CachedWebFetch {
    /// Cache key: the normalized request URL.
    pub key: String,
    at: Instant,
    pub page: FetchedPage,
}

enum FetchOutcome {
    Page {
        final_url: Url,
        status: u16,
        content_type: String,
        body: String,
        on_wire_truncated: bool,
    },
    Redirect {
        status: u16,
        current: Url,
        next: Url,
        location_allowed: bool,
    },
}

fn host_of(url: &Url) -> String {
    url.host_str()
        .unwrap_or("")
        .trim_matches(['[', ']'])
        .to_string()
}

/// Parse and normalize a `web_fetch` URL: `http` is upgraded to `https` unless `keep_scheme`
/// (test seam), the fragment is dropped, URLs that carry credentials or exceed the length
/// cap are refused.
pub fn normalize_intel_url(raw: &str, keep_scheme: bool) -> Result<Url> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_INTEL_URL_BYTES {
        return Err(RuntimeError::Denied(
            "web_fetch URL is empty or longer than 2048 bytes".into(),
        ));
    }
    if !keep_scheme {
        let key = canonical_intel_url(trimmed).ok_or_else(|| {
            RuntimeError::Denied(format!(
                "web_fetch accepts plain http(s) URLs without embedded credentials only: '{}'",
                clip_bytes(trimmed, 200)
            ))
        })?;
        return Url::parse(&key).map_err(|_| RuntimeError::Denied("invalid web_fetch URL".into()));
    }
    let mut url = Url::parse(trimmed)
        .map_err(|_| RuntimeError::Denied(format!("invalid web_fetch URL '{trimmed}'")))?;
    match url.scheme() {
        "https" | "http" => {}
        _ => {
            return Err(RuntimeError::Denied(
                "web_fetch supports http(s) URLs only".into(),
            ));
        }
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(RuntimeError::Denied(
            "web_fetch refuses URLs that carry credentials".into(),
        ));
    }
    if url.host_str().is_none_or(str::is_empty) {
        return Err(RuntimeError::Denied("web_fetch URL has no host".into()));
    }
    url.set_fragment(None);
    Ok(url)
}

/// Pick the excerpt for `focus_topic`: every paragraph containing one of its words, with
/// one paragraph of context on each side. Falls back to the head of the page.
fn focus_excerpt(markdown: &str, topic: Option<&str>) -> (String, bool) {
    let topic = topic.map(str::trim).filter(|t| !t.is_empty());
    let paragraphs: Vec<&str> = markdown.split("\n\n").collect();
    let mut picked = vec![false; paragraphs.len()];
    let mut focused = false;
    if let Some(topic) = topic {
        let words: Vec<String> = topic
            .to_ascii_lowercase()
            .split(|c: char| !c.is_alphanumeric() && c != '-' && c != '_')
            .filter(|w| w.chars().count() >= 3)
            .map(str::to_string)
            .collect();
        for (idx, paragraph) in paragraphs.iter().enumerate() {
            let lower = paragraph.to_ascii_lowercase();
            if words.iter().any(|w| lower.contains(w.as_str())) {
                focused = true;
                let from = idx.saturating_sub(1);
                let to = (idx + 1).min(paragraphs.len() - 1);
                for slot in picked.iter_mut().take(to + 1).skip(from) {
                    *slot = true;
                }
            }
        }
    }
    let text = if focused {
        paragraphs
            .iter()
            .zip(&picked)
            .filter(|(_, keep)| **keep)
            .map(|(paragraph, _)| *paragraph)
            .collect::<Vec<_>>()
            .join("\n\n")
    } else {
        markdown.to_string()
    };
    (clip_bytes(&text, MAX_INTEL_INLINE_BYTES), focused)
}

/// HTML to compact Markdown; active and embedded content is dropped before conversion.
pub fn html_to_markdown(html: &str) -> String {
    htmd::HtmlToMarkdown::builder()
        .skip_tags(vec![
            "script", "style", "noscript", "svg", "iframe", "object", "embed", "template",
        ])
        .build()
        .convert(html)
        .unwrap_or_default()
}

fn content_kind(content_type: &str) -> &'static str {
    let mime = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match mime.as_str() {
        "text/html" | "application/xhtml+xml" | "" => "html",
        "text/markdown" | "text/x-markdown" | "text/plain" => "text",
        "application/json"
        | "application/xml"
        | "text/xml"
        | "text/yaml"
        | "application/yaml"
        | "application/octet-stream" => "text",
        _ => "binary",
    }
}

impl RuntimeBroker {
    /// Retrieve one public technical page as Markdown (`#90`). Every refusal is recorded
    /// on the ledger as a `Denied` execution before any network I/O happens.
    pub async fn web_fetch(
        &self,
        actor: ActorRole,
        actor_id: &str,
        req: WebFetchRequest,
    ) -> Result<WebFetchResponse> {
        let state = self.ensure_runnable(actor)?;
        let exec_id = format!("exec-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
        let started = now_ms();
        let preview = clip_bytes(req.url.trim(), 400);

        let (url, _lease) = match self.web_fetch_admission(&state, &req) {
            Ok(admitted) => admitted,
            Err((target, denial_kind, reason)) => {
                self.record_intel_execution(
                    actor,
                    actor_id,
                    &exec_id,
                    started,
                    WEB_FETCH_TOOL,
                    target,
                    &preview,
                    ExecutionStatus::Denied,
                    None,
                    &[],
                    req.intent_id.clone(),
                    Some(reason.clone()),
                    None,
                    Some(denial_kind),
                );
                return Err(RuntimeError::Denied(reason));
            }
        };
        let host = host_of(&url);

        if let Some(cached) = self.cached_web_fetch(url.as_str()).await
            && let Some(artifact) = self
                .store()
                .read_arc()
                .ok()
                .and_then(|s| s.artifacts.get(&cached.page.artifact_hash).cloned())
        {
            let (markdown, focused) =
                focus_excerpt(&cached.page.full_markdown, req.focus_topic.as_deref());
            self.record_intel_execution(
                actor,
                actor_id,
                &exec_id,
                started,
                WEB_FETCH_TOOL,
                Some(host),
                &preview,
                ExecutionStatus::Succeeded,
                Some(&artifact),
                &[],
                req.intent_id.clone(),
                None,
                Some(WebIntelUsage::default()),
                None,
            );
            return Ok(WebFetchResponse {
                url: url.to_string(),
                final_url: cached.page.final_url,
                status: cached.page.status,
                content_type: cached.page.content_type,
                truncated: cached.page.on_wire_truncated
                    || cached.page.full_markdown.len() > MAX_INTEL_INLINE_BYTES,
                total_bytes: cached.page.full_markdown.len(),
                artifact_hash: Some(cached.page.artifact_hash),
                cached: true,
                focused,
                markdown,
                cross_host_redirect: None,
            });
        }

        match self.web_fetch_once(&state, &url).await {
            Ok(FetchOutcome::Redirect {
                status,
                current,
                next,
                location_allowed,
            }) => {
                let allowed_note = if location_allowed {
                    "allowed; the location was granted for one follow-up"
                } else {
                    "not allowed: the location failed the public-address or leak checks, or this URL was itself reached through a redirect"
                };
                let note = format!(
                    "# Cross-host redirect\n\n`{}` answered `{status}` and points at another host, so it was not followed.\n\nLocation: {}\n\nFollow-up `web_fetch` on that location: {allowed_note}.\n",
                    clip_bytes(current.as_str(), 300),
                    clip_bytes(next.as_str(), 300)
                );
                let meta = self.store().store_artifact(
                    ActorRole::Runtime,
                    "web-fetch",
                    WEB_INTEL_FETCH_MEDIA_TYPE,
                    clip_bytes(&format!("web_fetch redirect {}", next.as_str()), 250),
                    note.as_bytes(),
                )?;
                let usage = WebIntelUsage {
                    derived_allowed_urls: if location_allowed {
                        vec![next.to_string()]
                    } else {
                        Vec::new()
                    },
                    ..Default::default()
                };
                let from = host_of(&current);
                self.record_intel_execution(
                    actor,
                    actor_id,
                    &exec_id,
                    started,
                    WEB_FETCH_TOOL,
                    Some(from),
                    &preview,
                    ExecutionStatus::Succeeded,
                    Some(&meta),
                    &[],
                    req.intent_id.clone(),
                    None,
                    Some(usage),
                    None,
                );
                Ok(WebFetchResponse {
                    url: req.url.trim().to_string(),
                    final_url: current.to_string(),
                    status,
                    content_type: String::new(),
                    truncated: false,
                    total_bytes: note.len(),
                    artifact_hash: Some(meta.hash),
                    cached: false,
                    focused: false,
                    markdown: note,
                    cross_host_redirect: Some(CrossHostRedirect {
                        status,
                        location: next.to_string(),
                        location_allowed,
                    }),
                })
            }
            Ok(FetchOutcome::Page {
                final_url,
                status,
                content_type,
                body,
                on_wire_truncated,
            }) => {
                let final_host = host_of(&final_url);
                let failed = |reason: String| {
                    self.record_intel_execution(
                        actor,
                        actor_id,
                        &exec_id,
                        started,
                        WEB_FETCH_TOOL,
                        Some(final_host.clone()),
                        &preview,
                        ExecutionStatus::Failed,
                        None,
                        &[],
                        req.intent_id.clone(),
                        Some(reason.clone()),
                        None,
                        None,
                    );
                    RuntimeError::Denied(reason)
                };
                if !(200..=299).contains(&status) {
                    return Err(failed(format!("HTTP {status} from {final_url}")));
                }
                if content_kind(&content_type) == "binary" {
                    return Err(failed(format!(
                        "web_fetch does not read '{content_type}' content (HTML, Markdown, text and JSON only)"
                    )));
                }
                let full_markdown = if content_kind(&content_type) == "html" {
                    html_to_markdown(&body)
                } else {
                    body
                };
                let meta = self.store().store_artifact(
                    ActorRole::Runtime,
                    "web-fetch",
                    WEB_INTEL_FETCH_MEDIA_TYPE,
                    clip_bytes(&format!("web_fetch {final_url}"), 250),
                    full_markdown.as_bytes(),
                )?;
                let page = FetchedPage {
                    final_url: final_url.to_string(),
                    status,
                    content_type: content_type.clone(),
                    full_markdown,
                    on_wire_truncated,
                    artifact_hash: meta.hash.clone(),
                };
                self.cache_web_fetch(url.to_string(), &page).await;
                let (markdown, focused) =
                    focus_excerpt(&page.full_markdown, req.focus_topic.as_deref());
                self.record_intel_execution(
                    actor,
                    actor_id,
                    &exec_id,
                    started,
                    WEB_FETCH_TOOL,
                    Some(host),
                    &preview,
                    ExecutionStatus::Succeeded,
                    Some(&meta),
                    &[],
                    req.intent_id.clone(),
                    None,
                    Some(WebIntelUsage::default()),
                    None,
                );
                Ok(WebFetchResponse {
                    url: url.to_string(),
                    final_url: page.final_url,
                    status,
                    content_type: page.content_type,
                    truncated: page.on_wire_truncated || page.full_markdown.len() > markdown.len(),
                    total_bytes: page.full_markdown.len(),
                    artifact_hash: Some(meta.hash),
                    cached: false,
                    focused,
                    markdown,
                    cross_host_redirect: None,
                })
            }
            Err((denial_kind, error)) => {
                let status = if matches!(error, RuntimeError::Denied(_)) {
                    ExecutionStatus::Denied
                } else {
                    ExecutionStatus::Failed
                };
                self.record_intel_execution(
                    actor,
                    actor_id,
                    &exec_id,
                    started,
                    WEB_FETCH_TOOL,
                    Some(host),
                    &preview,
                    status,
                    None,
                    &[],
                    req.intent_id.clone(),
                    Some(error.to_string()),
                    None,
                    denial_kind,
                );
                Err(error)
            }
        }
    }

    /// Policy opt-in, target diversion, leak guard, host allowlist and budget. An in-scope
    /// target is told apart first, because the model can act on that refusal (`http_request`).
    /// `Err` carries the ledger target (when the host is already known) and the refusal
    /// reason.
    fn web_fetch_admission(
        &self,
        state: &CaseState,
        req: &WebFetchRequest,
    ) -> std::result::Result<(Url, IntelBudgetLease), (Option<String>, DenialKind, String)> {
        if !state.policy.web_intel.enabled {
            return Err((
                None,
                DenialKind::RiskGateDenied,
                "web_intel is disabled by Case policy; the Operator must enable BoundaryPolicy.web_intel first".into(),
            ));
        }
        let parsed = Url::parse(req.url.trim()).map_err(|_| {
            (
                None,
                DenialKind::RiskGateDenied,
                format!(
                    "invalid web_fetch URL '{}'",
                    clip_bytes(req.url.trim(), 200)
                ),
            )
        })?;
        let host = host_of(&parsed);
        let test_routed = self.web_intel_test_endpoint_for(&host).is_some()
            || self.web_intel_test_lookup(&host).is_some();
        let url = normalize_intel_url(req.url.as_str(), test_routed).map_err(|e| {
            (
                Some(host.clone()),
                DenialKind::RiskGateDenied,
                e.to_string(),
            )
        })?;
        if state.is_network_in_scope(&host, url.port_or_known_default())
            || state.is_network_in_scope(&host, None)
        {
            return Err((
                Some(host),
                DenialKind::RiskGateDenied,
                "that URL is an in-scope target; use http_request so the exchange lands on the endpoint ledger".into(),
            ));
        }
        if let Err(reason) = self.intel_guard_check(
            state,
            &[
                ("url", req.url.as_str()),
                ("focus_topic", req.focus_topic.as_deref().unwrap_or("")),
            ],
        ) {
            return Err((Some(host), DenialKind::RiskGateDenied, reason));
        }
        if let Some(rule) = state.policy.denied_by(&host, url.path()) {
            return Err((
                Some(host),
                DenialKind::HardDenyRule,
                crate::broker::operator_ban_error(rule).to_string(),
            ));
        }
        if let Some(hold) = state.policy.held_by(&host, url.path()) {
            return Err((
                Some(host),
                DenialKind::PendingChatHold,
                crate::broker::pending_chat_hold_error(hold).to_string(),
            ));
        }
        let permission_key = canonical_intel_url(url.as_str()).unwrap_or_else(|| url.to_string());
        let allowlisted = state.allowed_intel_fetch_urls.contains(&permission_key)
            || state.policy.web_intel.fetch_host_allowed(
                &host,
                state.policy.denied_by(&host, url.path()).is_some()
                    || state.policy.held_by(&host, url.path()).is_some(),
            );
        if !allowlisted {
            return Err((
                Some(host.clone()),
                DenialKind::RiskGateDenied,
                format!(
                    "host '{host}' is neither a citation of an earlier web_search nor on web_intel.fetch_allowed_hosts"
                ),
            ));
        }
        let (_fresh, lease) = self
            .try_reserve_intel_budget(IntelBudgetKind::Fetch)
            .map_err(|reason| (Some(host), DenialKind::RiskGateDenied, reason))?;
        Ok((url, lease))
    }

    /// Perform the request, following same-host redirects only.
    async fn web_fetch_once(
        &self,
        state: &CaseState,
        url: &Url,
    ) -> std::result::Result<FetchOutcome, (Option<DenialKind>, RuntimeError)> {
        let map_rt = |err: RuntimeError| -> (Option<DenialKind>, RuntimeError) {
            let kind = matches!(err, RuntimeError::Denied(_)).then_some(DenialKind::RiskGateDenied);
            (kind, err)
        };
        // A URL that was itself granted by a redirect never grants another hop, whatever
        // same-host redirects happen in between.
        let grants_hop = !state.is_derived_intel_url(url.as_str());
        let mut current = url.clone();
        let mut hops = 0usize;
        loop {
            let host = host_of(&current);
            let port = current.port_or_known_default().unwrap_or(443);
            let (request_url, addrs) = self
                .strict_target(&current, &host, port)
                .await
                .map_err(map_rt)?;
            let client = self
                .pinned_client(request_url.host_str().unwrap_or(&host), addrs.as_deref())
                .map_err(map_rt)?;
            let response = client
                .get(request_url)
                .header(reqwest::header::ACCEPT, INTEL_ACCEPT)
                .header(reqwest::header::ACCEPT_LANGUAGE, "en-US,en;q=0.9")
                .send()
                .await
                .map_err(|e| (None, RuntimeError::from(e)))?;
            let status = response.status().as_u16();
            if !(300..=399).contains(&status) {
                let content_type = response
                    .headers()
                    .get(reqwest::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("text/html")
                    .to_string();
                let (bytes, on_wire_truncated) = read_capped(response, MAX_INTEL_FETCH_BYTES)
                    .await
                    .map_err(map_rt)?;
                return Ok(FetchOutcome::Page {
                    final_url: current,
                    status,
                    content_type,
                    body: String::from_utf8_lossy(&bytes).into_owned(),
                    on_wire_truncated,
                });
            }
            hops += 1;
            if hops > MAX_INTEL_REDIRECT_HOPS {
                return Err((
                    Some(DenialKind::RiskGateDenied),
                    RuntimeError::Denied(format!(
                        "web_fetch gave up after {MAX_INTEL_REDIRECT_HOPS} redirect hops"
                    )),
                ));
            }
            let Some(location) = response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
            else {
                return Err((
                    Some(DenialKind::RiskGateDenied),
                    RuntimeError::Denied(format!(
                        "HTTP {status} without a Location header from {current}"
                    )),
                ));
            };
            let next = current.join(&location).map_err(|_| {
                (
                    Some(DenialKind::RiskGateDenied),
                    RuntimeError::Denied("invalid redirect location".into()),
                )
            })?;
            let next_host = host_of(&next);
            let test_routed = self.web_intel_test_endpoint_for(&next_host).is_some()
                || self.web_intel_test_lookup(&next_host).is_some();
            let next = normalize_intel_url(next.as_str(), test_routed).map_err(map_rt)?;
            let same_host = next_host.eq_ignore_ascii_case(&host)
                && next.scheme() == current.scheme()
                && next.port_or_known_default() == current.port_or_known_default();
            if same_host {
                if let Some(rule) = state.policy.denied_by(&host, next.path()) {
                    return Err((
                        Some(DenialKind::HardDenyRule),
                        RuntimeError::Denied(format!(
                            "redirect target is blocked by operator ban '{}'",
                            rule.label
                        )),
                    ));
                }
                if let Some(hold) = state.policy.held_by(&host, next.path()) {
                    return Err((
                        Some(DenialKind::PendingChatHold),
                        crate::broker::pending_chat_hold_error(hold),
                    ));
                }
                current = next;
                continue;
            }
            let location_allowed =
                grants_hop && self.cross_host_location_allowed(state, &next).await;
            return Ok(FetchOutcome::Redirect {
                status,
                current,
                next,
                location_allowed,
            });
        }
    }

    /// A cross-host redirect target is granted when it is not an in-scope target, carries no
    /// Case data, and is either on the host allowlist or resolves to public addresses only.
    async fn cross_host_location_allowed(&self, state: &CaseState, next: &Url) -> bool {
        let host = host_of(next);
        if host.is_empty() {
            return false;
        }
        if state.is_network_in_scope(&host, next.port_or_known_default())
            || state.is_network_in_scope(&host, None)
        {
            return false;
        }
        if self
            .intel_guard_check(state, &[("url", next.as_str())])
            .is_err()
        {
            return false;
        }
        let banned_or_held = state.policy.denied_by(&host, next.path()).is_some()
            || state.policy.held_by(&host, next.path()).is_some();
        if banned_or_held {
            return false;
        }
        if state
            .policy
            .web_intel
            .fetch_host_allowed(&host, banned_or_held)
        {
            return true;
        }
        if self.web_intel_test_endpoint_for(&host).is_some() {
            return true;
        }
        self.resolve_strict_public_addrs(&host, next.port_or_known_default().unwrap_or(443))
            .await
            .is_ok()
    }

    async fn cached_web_fetch(&self, key: &str) -> Option<CachedWebFetch> {
        let mut cache = self.web_fetch_cache().lock().await;
        let now = Instant::now();
        cache.retain(|entry| now.duration_since(entry.at) < INTEL_CACHE_TTL);
        cache.iter().find(|entry| entry.key == key).cloned()
    }

    async fn cache_web_fetch(&self, key: String, page: &FetchedPage) {
        let mut cache = self.web_fetch_cache().lock().await;
        let now = Instant::now();
        cache.retain(|entry| now.duration_since(entry.at) < INTEL_CACHE_TTL && entry.key != key);
        while cache.len() >= MAX_INTEL_CACHE_ENTRIES {
            cache.remove(0);
        }
        cache.push(CachedWebFetch {
            key,
            at: now,
            page: page.clone(),
        });
    }
}
