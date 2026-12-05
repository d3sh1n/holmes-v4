//! Per-slot bounded network capture ring (`#93`) powering `browser_sitemap`,
//! `browser_network_dump`, `browser_replay`, and `browser_request_dual`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;

use crate::{Result, RuntimeError};

/// Maximum exchanges retained per browser slot.
pub const MAX_SLOT_NETWORK_EXCHANGES: usize = 256;
/// Maximum response body preview stored in memory per exchange (`128 KiB`).
pub const MAX_CAPTURED_RESPONSE_BODY_BYTES: usize = 128 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CapturedNetworkExchange {
    pub id: String,
    pub cdp_request_id: String,
    pub method: String,
    pub url: String,
    pub request_headers: BTreeMap<String, String>,
    pub request_body: Option<String>,
    pub status: Option<u16>,
    pub response_headers: BTreeMap<String, String>,
    pub mime_type: Option<String>,
    pub response_body: Option<String>,
    pub resource_type: String,
    pub timestamp_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked_reason: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct ReplayOverrides {
    pub method: Option<String>,
    pub url: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    pub body: Option<String>,
    pub find: Option<String>,
    pub replace_with: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ResolvedReplaySpec {
    pub resolved_event_id: String,
    pub method: String,
    pub url: String,
    pub headers: BTreeMap<String, String>,
    pub body: Option<String>,
}

pub struct NetworkCaptureRing {
    capacity: usize,
    next_seq: u64,
    entries: VecDeque<CapturedNetworkExchange>,
}

impl Default for NetworkCaptureRing {
    fn default() -> Self {
        Self::new(MAX_SLOT_NETWORK_EXCHANGES)
    }
}

impl NetworkCaptureRing {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(16),
            next_seq: 1,
            entries: VecDeque::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_request(
        &mut self,
        cdp_request_id: &str,
        method: &str,
        url: &str,
        request_headers: BTreeMap<String, String>,
        request_body: Option<String>,
        resource_type: &str,
        timestamp_ms: u64,
    ) -> String {
        if let Some(existing) = self
            .entries
            .iter_mut()
            .rev()
            .find(|e| e.cdp_request_id == cdp_request_id && e.status.is_none())
        {
            existing.method = method.to_ascii_uppercase();
            existing.url = url.to_string();
            for (k, v) in request_headers {
                existing.request_headers.insert(k, v);
            }
            if request_body.is_some() {
                existing.request_body = request_body;
            }
            return existing.id.clone();
        }

        let id = format!("ev-{:04}", self.next_seq);
        self.next_seq += 1;
        if self.entries.len() >= self.capacity {
            self.entries.pop_front();
        }
        self.entries.push_back(CapturedNetworkExchange {
            id: id.clone(),
            cdp_request_id: cdp_request_id.to_string(),
            method: method.trim().to_ascii_uppercase(),
            url: url.to_string(),
            request_headers,
            request_body,
            status: None,
            response_headers: BTreeMap::new(),
            mime_type: None,
            response_body: None,
            resource_type: resource_type.to_string(),
            timestamp_ms,
            blocked_reason: None,
        });
        id
    }

    pub fn record_blocked(
        &mut self,
        cdp_request_id: &str,
        method: &str,
        url: &str,
        reason: &str,
        timestamp_ms: u64,
    ) {
        if let Some(existing) = self
            .entries
            .iter_mut()
            .rev()
            .find(|e| e.cdp_request_id == cdp_request_id)
        {
            existing.blocked_reason = Some(reason.to_string());
            return;
        }
        let id = format!("ev-{:04}", self.next_seq);
        self.next_seq += 1;
        if self.entries.len() >= self.capacity {
            self.entries.pop_front();
        }
        self.entries.push_back(CapturedNetworkExchange {
            id,
            cdp_request_id: cdp_request_id.to_string(),
            method: method.trim().to_ascii_uppercase(),
            url: url.to_string(),
            request_headers: BTreeMap::new(),
            request_body: None,
            status: None,
            response_headers: BTreeMap::new(),
            mime_type: None,
            response_body: None,
            resource_type: "Blocked".into(),
            timestamp_ms,
            blocked_reason: Some(reason.to_string()),
        });
    }

    pub fn record_response(
        &mut self,
        cdp_request_id: &str,
        status: u16,
        response_headers: BTreeMap<String, String>,
        mime_type: Option<String>,
    ) {
        if let Some(entry) = self
            .entries
            .iter_mut()
            .rev()
            .find(|e| e.cdp_request_id == cdp_request_id)
        {
            entry.status = Some(status);
            entry.response_headers = response_headers;
            entry.mime_type = mime_type;
        }
    }

    pub fn attach_response_body(&mut self, cdp_request_id: &str, body: String) {
        if let Some(entry) = self
            .entries
            .iter_mut()
            .rev()
            .find(|e| e.cdp_request_id == cdp_request_id)
        {
            let clipped = if body.len() > MAX_CAPTURED_RESPONSE_BODY_BYTES {
                let mut end = MAX_CAPTURED_RESPONSE_BODY_BYTES;
                while end > 0 && !body.is_char_boundary(end) {
                    end -= 1;
                }
                body[..end].to_string()
            } else {
                body
            };
            entry.response_body = Some(clipped);
        }
    }

    pub fn entries(&self) -> &VecDeque<CapturedNetworkExchange> {
        &self.entries
    }

    /// Build a compact SPA sitemap grouping origins, document routes, and API endpoints.
    pub fn build_sitemap(&self) -> Value {
        let mut origins = BTreeSet::new();
        let mut pages = BTreeSet::new();
        let mut endpoints: BTreeMap<(String, String), (Option<u16>, usize)> = BTreeMap::new();

        for ex in &self.entries {
            if ex.blocked_reason.is_some() {
                continue;
            }
            let Ok(parsed) = Url::parse(&ex.url) else {
                continue;
            };
            if !matches!(parsed.scheme(), "http" | "https") {
                continue;
            }
            if let Some(host) = parsed.host_str() {
                let origin = match parsed.port() {
                    Some(p) => format!("{}://{host}:{p}", parsed.scheme()),
                    None => format!("{}://{host}", parsed.scheme()),
                };
                origins.insert(origin);
            }
            let path_and_query = match parsed.query() {
                Some(q) if !q.is_empty() => format!("{}?{q}", parsed.path()),
                _ => parsed.path().to_string(),
            };
            if ex.resource_type.eq_ignore_ascii_case("Document") {
                pages.insert(ex.url.clone());
            }
            let key = (ex.method.clone(), path_and_query);
            let slot = endpoints.entry(key).or_insert((ex.status, 0));
            if ex.status.is_some() {
                slot.0 = ex.status;
            }
            slot.1 += 1;
        }

        let endpoint_list: Vec<Value> = endpoints
            .into_iter()
            .map(|((method, path), (status, count))| {
                json!({
                    "method": method,
                    "path": path,
                    "status": status,
                    "count": count,
                })
            })
            .collect();

        json!({
            "ok": true,
            "origins": origins.into_iter().collect::<Vec<_>>(),
            "pages": pages.into_iter().collect::<Vec<_>>(),
            "endpoints": endpoint_list,
            "total_captured": self.entries.len(),
        })
    }

    /// Filter captured exchanges for `browser_network_dump`.
    pub fn dump(
        &self,
        contains: Option<&str>,
        method: Option<&str>,
        status: Option<u16>,
        limit: usize,
    ) -> Value {
        let needle = contains.map(str::trim).filter(|s| !s.is_empty());
        let method_filter = method
            .map(|m| m.trim().to_ascii_uppercase())
            .filter(|m| !m.is_empty());
        let cap = limit.clamp(1, MAX_SLOT_NETWORK_EXCHANGES);

        let mut matched: Vec<&CapturedNetworkExchange> = self
            .entries
            .iter()
            .filter(|ex| {
                if let Some(ref mf) = method_filter
                    && &ex.method != mf
                {
                    return false;
                }
                if let Some(st) = status
                    && ex.status != Some(st)
                {
                    return false;
                }
                if let Some(sub) = needle {
                    let sub_lc = sub.to_ascii_lowercase();
                    let in_url = ex.url.to_ascii_lowercase().contains(&sub_lc);
                    let in_req = ex
                        .request_body
                        .as_deref()
                        .is_some_and(|b| b.to_ascii_lowercase().contains(&sub_lc));
                    let in_resp = ex
                        .response_body
                        .as_deref()
                        .is_some_and(|b| b.to_ascii_lowercase().contains(&sub_lc));
                    if !in_url && !in_req && !in_resp {
                        return false;
                    }
                }
                true
            })
            .collect();

        let total_matches = matched.len();
        if matched.len() > cap {
            matched = matched.split_off(matched.len() - cap);
        }

        let hits: Vec<Value> = matched
            .into_iter()
            .map(|ex| {
                let resp_preview = ex.response_body.as_deref().map(|b| {
                    if b.len() > 2048 {
                        let mut end = 2048;
                        while end > 0 && !b.is_char_boundary(end) {
                            end -= 1;
                        }
                        format!("{}…", &b[..end])
                    } else {
                        b.to_string()
                    }
                });
                json!({
                    "id": ex.id,
                    "method": ex.method,
                    "url": ex.url,
                    "status": ex.status,
                    "mime_type": ex.mime_type,
                    "resource_type": ex.resource_type,
                    "request_headers": ex.request_headers,
                    "request_body": ex.request_body,
                    "response_headers": ex.response_headers,
                    "response_body_preview": resp_preview,
                    "blocked_reason": ex.blocked_reason,
                    "timestamp_ms": ex.timestamp_ms,
                })
            })
            .collect();

        json!({
            "ok": true,
            "total": total_matches,
            "hits": hits,
        })
    }

    /// Resolve a captured event by exact ID or unique prefix and apply replay mutations.
    pub fn resolve_for_replay(
        &self,
        event_id: &str,
        overrides: &ReplayOverrides,
    ) -> Result<ResolvedReplaySpec> {
        let needle = event_id.trim();
        if needle.is_empty() {
            return Err(RuntimeError::Denied(
                "browser_replay requires a non-empty `event_id`".into(),
            ));
        }

        let found = if let Some(exact) = self.entries.iter().rev().find(|e| e.id == needle) {
            exact
        } else {
            let matches: Vec<&CapturedNetworkExchange> = self
                .entries
                .iter()
                .filter(|e| e.id.starts_with(needle) || e.cdp_request_id == needle)
                .collect();
            match matches.as_slice() {
                [single] => *single,
                [] => {
                    return Err(RuntimeError::Denied(format!(
                        "captured network event '{needle}' not found in browser slot ring"
                    )));
                }
                _ => {
                    return Err(RuntimeError::Denied(format!(
                        "event_id prefix '{needle}' is ambiguous ({} matches); specify full id",
                        matches.len()
                    )));
                }
            }
        };

        let mut method = overrides
            .method
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&found.method)
            .to_ascii_uppercase();
        let mut url = overrides
            .url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&found.url)
            .to_string();
        let mut headers = found.request_headers.clone();
        for (k, v) in &overrides.headers {
            headers.insert(k.clone(), v.clone());
        }
        let mut body = match &overrides.body {
            Some(b) => Some(b.clone()),
            None => found.request_body.clone(),
        };

        if let Some(ref pat) = overrides.find
            && !pat.is_empty()
        {
            let rep = overrides.replace_with.as_deref().unwrap_or("");
            url = url.replace(pat, rep);
            method = method.replace(pat, rep).to_ascii_uppercase();
            if let Some(ref mut b) = body {
                *b = b.replace(pat, rep);
            }
            let mut mutated_headers = BTreeMap::new();
            for (hk, hv) in headers {
                mutated_headers.insert(hk, hv.replace(pat, rep));
            }
            headers = mutated_headers;
        }

        // Strip hop-by-hop / stale framing headers that reqwest recomputes.
        headers.retain(|k, _| {
            !matches!(
                k.to_ascii_lowercase().as_str(),
                "content-length" | "host" | "connection" | "transfer-encoding"
            )
        });

        Ok(ResolvedReplaySpec {
            resolved_event_id: found.id.clone(),
            method,
            url,
            headers,
            body,
        })
    }
}
