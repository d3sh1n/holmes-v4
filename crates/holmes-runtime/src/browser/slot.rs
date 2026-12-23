//! Isolated `BrowserContext` slot (`#93`): CDP `Fetch` protocol & Scope/ban interceptor,
//! `#89` Origin-Pinned credential injection, embedded JS reverse-engineering hooks, JEV indexed
//! DOM snapshotter, JS dialog capture, and zero-latency Vault session bridge.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use base64::Engine as _;
use holmes_kernel::{ActorRole, CaseState, CaseStore, DenialKind, Primitive};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;

use crate::browser::cdp::CdpClient;
use crate::browser::network::{
    CapturedNetworkExchange, NetworkCaptureRing, ReplayOverrides, ResolvedReplaySpec,
};
use crate::browser_bundle::{
    HOOK_CRYPTO_LOG_JS, HOOK_FETCH_LOG_JS, HOOK_XHR_LOG_JS, JEV_SNAPSHOT_JS,
};
use crate::vault::{
    ensure_case_vault_synced, extract_profile_headers, find_vault_profile_by_name,
    normalize_origin_entry, persist_case_vault_and_projection, profile_allows_target_origin,
};
use crate::{Result, RuntimeError, now_ms};

const STEALTH_JS: &str = r#"(() => {
  try {
    Object.defineProperty(navigator, 'webdriver', { get: () => false, configurable: true });
    window.chrome = window.chrome || { runtime: {} };
  } catch (_) {}
})();"#;

const MAX_DIALOG_LOG_ENTRIES: usize = 64;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CapturedJsDialog {
    pub dialog_type: String,
    pub message: String,
    pub default_prompt: String,
    pub url: String,
    pub timestamp_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BrowserSlotSummary {
    pub slot: String,
    pub url: String,
    pub title: String,
    pub viewport_width: u32,
    pub viewport_height: u32,
    pub dialogs_count: usize,
    pub network_count: usize,
    pub pinned_origins: Vec<String>,
    pub last_blocked_reason: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BrowserScreenshotPayload {
    pub slot: String,
    pub url: String,
    pub title: String,
    pub mime_type: String,
    pub data_base64: String,
    pub viewport_width: u32,
    pub viewport_height: u32,
    pub dialogs: Vec<CapturedJsDialog>,
    pub network_count: usize,
    pub last_blocked_reason: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct BrowserActionRequest {
    pub action_id: Option<String>,
    pub kind: Option<String>,
    pub selector: Option<String>,
    pub text: Option<String>,
    pub key: Option<String>,
    pub url: Option<String>,
    pub x: Option<f64>,
    pub y: Option<f64>,
    #[serde(default)]
    pub submit: bool,
    #[serde(default = "default_observe_true")]
    pub observe: bool,
    pub wait_ms: Option<u64>,
}

fn default_observe_true() -> bool {
    true
}

#[derive(Clone, Debug)]
struct CachedJevAction {
    id: String,
    kind: String,
    node: Option<u64>,
    label: String,
    rect_center: Option<(f64, f64)>,
    value: Option<String>,
    delta: Option<f64>,
}

pub struct BrowserSlot {
    name: String,
    cdp: CdpClient,
    store: CaseStore,
    browser_context_id: Option<String>,
    target_id: String,
    session_id: String,
    viewport_width: u32,
    viewport_height: u32,
    current_url: Arc<RwLock<String>>,
    current_title: Arc<RwLock<String>>,
    /// Map of `normalized_origin` -> headers injected ONLY when request URL's Web Origin matches (`#89`).
    origin_pinned_headers: Arc<RwLock<BTreeMap<String, BTreeMap<String, String>>>>,
    active_auth_profile: Arc<RwLock<Option<String>>>,
    network_ring: Arc<Mutex<NetworkCaptureRing>>,
    dialog_log: Arc<Mutex<Vec<CapturedJsDialog>>>,
    last_blocked: Arc<Mutex<Option<(DenialKind, String)>>>,
    jev_actions: Mutex<Vec<CachedJevAction>>,
    listener_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    fetch_interception_active: Arc<std::sync::atomic::AtomicBool>,
    ephemeral_poc: Arc<RwLock<Option<Arc<crate::broker::EphemeralPocRegistry>>>>,
    closed: std::sync::atomic::AtomicBool,
}

impl BrowserSlot {
    pub async fn create_isolated(
        name: String,
        cdp: CdpClient,
        store: CaseStore,
        egress_proxy_url: &str,
        initial_origin_headers: BTreeMap<String, BTreeMap<String, String>>,
    ) -> Result<Self> {
        let ctx_res = cdp
            .call(
                "Target.createBrowserContext",
                json!({
                    "disposeOnDetach": true,
                    "proxyServer": egress_proxy_url,
                    "proxyBypassList": "<-loopback>",
                }),
                None,
            )
            .await?;
        let browser_context_id = ctx_res
            .get("browserContextId")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                RuntimeError::Sandbox(
                    "Target.createBrowserContext did not return browserContextId".into(),
                )
            })?
            .to_string();

        // Hard-block all file downloads to host disk!
        let _ = cdp
            .call(
                "Browser.setDownloadBehavior",
                json!({
                    "behavior": "deny",
                    "browserContextId": browser_context_id,
                }),
                None,
            )
            .await?;

        let target_res = cdp
            .call(
                "Target.createTarget",
                json!({
                    "url": "about:blank",
                    "browserContextId": browser_context_id,
                    "width": 1280,
                    "height": 800,
                }),
                None,
            )
            .await?;
        let target_id = target_res
            .get("targetId")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                RuntimeError::Sandbox("Target.createTarget did not return targetId".into())
            })?
            .to_string();

        let attach_res = cdp
            .call(
                "Target.attachToTarget",
                json!({
                    "targetId": target_id,
                    "flatten": true,
                }),
                None,
            )
            .await?;
        let session_id = attach_res
            .get("sessionId")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                RuntimeError::Sandbox("Target.attachToTarget did not return sessionId".into())
            })?
            .to_string();

        Self::init_attached_slot(
            name,
            cdp,
            store,
            Some(browser_context_id),
            target_id,
            session_id,
            initial_origin_headers,
        )
        .await
    }

    pub async fn attach_or_create_on_external(
        name: String,
        cdp: CdpClient,
        store: CaseStore,
        egress_proxy_url: &str,
    ) -> Result<Self> {
        // Prefer isolating inside a fresh BrowserContext on the attached browser; if unsupported,
        // attach to an existing page target while still installing Fetch + download hard-blocks.
        if let Ok(slot) = Self::create_isolated(
            name.clone(),
            cdp.clone(),
            store.clone(),
            egress_proxy_url,
            BTreeMap::new(),
        )
        .await
        {
            return Ok(slot);
        }

        let _ = cdp
            .call(
                "Browser.setDownloadBehavior",
                json!({ "behavior": "deny" }),
                None,
            )
            .await;

        let targets = cdp.call("Target.getTargets", json!({}), None).await?;
        let existing_page = targets
            .get("targetInfos")
            .and_then(Value::as_array)
            .and_then(|arr| {
                arr.iter().find(|t| {
                    t.get("type").and_then(Value::as_str) == Some("page")
                        && t.get("targetId").and_then(Value::as_str).is_some()
                })
            })
            .and_then(|t| t.get("targetId").and_then(Value::as_str))
            .map(ToOwned::to_owned);

        let target_id = match existing_page {
            Some(tid) => tid,
            None => {
                let created = cdp
                    .call("Target.createTarget", json!({ "url": "about:blank" }), None)
                    .await?;
                created
                    .get("targetId")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        RuntimeError::Sandbox("Target.createTarget missing targetId".into())
                    })?
                    .to_string()
            }
        };

        let attach_res = cdp
            .call(
                "Target.attachToTarget",
                json!({ "targetId": target_id, "flatten": true }),
                None,
            )
            .await?;
        let session_id = attach_res
            .get("sessionId")
            .and_then(Value::as_str)
            .ok_or_else(|| RuntimeError::Sandbox("Target.attachToTarget missing sessionId".into()))?
            .to_string();

        Self::init_attached_slot(
            name,
            cdp,
            store,
            None,
            target_id,
            session_id,
            BTreeMap::new(),
        )
        .await
    }

    async fn init_attached_slot(
        name: String,
        cdp: CdpClient,
        store: CaseStore,
        browser_context_id: Option<String>,
        target_id: String,
        session_id: String,
        initial_origin_headers: BTreeMap<String, BTreeMap<String, String>>,
    ) -> Result<Self> {
        let current_url = Arc::new(RwLock::new("about:blank".to_string()));
        let current_title = Arc::new(RwLock::new(String::new()));
        let origin_pinned_headers = Arc::new(RwLock::new(initial_origin_headers));
        let network_ring = Arc::new(Mutex::new(NetworkCaptureRing::default()));
        let dialog_log = Arc::new(Mutex::new(Vec::new()));
        let last_blocked = Arc::new(Mutex::new(None));
        let fetch_interception_active = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ephemeral_poc: Arc<RwLock<Option<Arc<crate::broker::EphemeralPocRegistry>>>> =
            Arc::new(RwLock::new(None));

        // Subscribe BEFORE enabling CDP domains so zero initial events are missed.
        let mut events_rx = cdp.subscribe_events();
        let sid_clone = session_id.clone();
        let cdp_for_loop = cdp.clone();
        let store_for_loop = store.clone();
        let url_state = Arc::clone(&current_url);
        let pinned_hdrs = Arc::clone(&origin_pinned_headers);
        let ring_state = Arc::clone(&network_ring);
        let dialog_state = Arc::clone(&dialog_log);
        let blocked_state = Arc::clone(&last_blocked);
        let fetch_active_loop = Arc::clone(&fetch_interception_active);
        let ephemeral_poc_loop = Arc::clone(&ephemeral_poc);

        let listener_handle = tokio::spawn(async move {
            loop {
                let ev = match events_rx.recv().await {
                    Ok(ev) => ev,
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                };
                let (ev_sid, method, params) = ev;
                if ev_sid.as_deref() != Some(sid_clone.as_str()) {
                    continue;
                }

                match method.as_str() {
                    "Fetch.requestPaused" => {
                        handle_fetch_paused(
                            &cdp_for_loop,
                            &sid_clone,
                            &store_for_loop,
                            &pinned_hdrs,
                            &ring_state,
                            &blocked_state,
                            &fetch_active_loop,
                            &ephemeral_poc_loop,
                            &params,
                        );
                    }
                    "Page.javascriptDialogOpening" => {
                        let dialog = CapturedJsDialog {
                            dialog_type: params
                                .get("type")
                                .and_then(Value::as_str)
                                .unwrap_or("alert")
                                .to_string(),
                            message: params
                                .get("message")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string(),
                            default_prompt: params
                                .get("defaultPrompt")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string(),
                            url: params
                                .get("url")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string(),
                            timestamp_ms: now_ms(),
                        };
                        {
                            let mut dguard = dialog_state.lock().unwrap_or_else(|e| e.into_inner());
                            if dguard.len() >= MAX_DIALOG_LOG_ENTRIES {
                                dguard.remove(0);
                            }
                            dguard.push(dialog);
                        }
                        // Auto-dismiss / accept immediately so `alert()` / `confirm()` never blocks!
                        cdp_for_loop.send_detached(
                            "Page.handleJavaScriptDialog",
                            json!({ "accept": true }),
                            Some(&sid_clone),
                        );
                    }
                    "Network.requestWillBeSent" => {
                        let req_id = params
                            .get("requestId")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        if let Some(req_obj) = params.get("request") {
                            let req_url = req_obj.get("url").and_then(Value::as_str).unwrap_or("");
                            let req_method = req_obj
                                .get("method")
                                .and_then(Value::as_str)
                                .unwrap_or("GET");
                            let req_body = req_obj
                                .get("postData")
                                .and_then(Value::as_str)
                                .map(ToOwned::to_owned);
                            let hdrs = json_headers_to_btreemap(req_obj.get("headers"));
                            let rtype = params
                                .get("type")
                                .and_then(Value::as_str)
                                .unwrap_or("Other");
                            if !req_id.is_empty() && !req_url.is_empty() {
                                ring_state
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .record_request(
                                        req_id,
                                        req_method,
                                        req_url,
                                        hdrs,
                                        req_body,
                                        rtype,
                                        now_ms(),
                                    );
                            }
                        }
                    }
                    "Network.responseReceived" => {
                        let req_id = params
                            .get("requestId")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        if let Some(resp_obj) = params.get("response") {
                            let status = resp_obj
                                .get("status")
                                .and_then(Value::as_u64)
                                .unwrap_or(200) as u16;
                            let hdrs = json_headers_to_btreemap(resp_obj.get("headers"));
                            let mime = resp_obj
                                .get("mimeType")
                                .and_then(Value::as_str)
                                .map(ToOwned::to_owned);
                            if !req_id.is_empty() {
                                ring_state
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .record_response(req_id, status, hdrs, mime);
                            }
                        }
                    }
                    "Network.loadingFinished" => {
                        if let Some(req_id) = params
                            .get("requestId")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                        {
                            let req_id_owned = req_id.to_string();
                            let cdp_body = cdp_for_loop.clone();
                            let sid_body = sid_clone.clone();
                            let ring_body = Arc::clone(&ring_state);
                            tokio::spawn(async move {
                                if let Ok(res) = cdp_body
                                    .call_with_timeout(
                                        "Network.getResponseBody",
                                        json!({ "requestId": req_id_owned }),
                                        Some(&sid_body),
                                        Duration::from_secs(3),
                                    )
                                    .await
                                    && let Some(raw_body) = res.get("body").and_then(Value::as_str)
                                {
                                    let is_b64 = res
                                        .get("base64Encoded")
                                        .and_then(Value::as_bool)
                                        .unwrap_or(false);
                                    let decoded = if is_b64 {
                                        base64::engine::general_purpose::STANDARD
                                            .decode(raw_body)
                                            .ok()
                                            .and_then(|b| String::from_utf8(b).ok())
                                    } else {
                                        Some(raw_body.to_string())
                                    };
                                    if let Some(text) = decoded {
                                        ring_body
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner())
                                            .attach_response_body(&req_id_owned, text);
                                    }
                                }
                            });
                        }
                    }
                    "Page.frameNavigated" => {
                        if params.pointer("/frame/parentId").is_none()
                            && let Some(u) = params.pointer("/frame/url").and_then(Value::as_str)
                            && let Ok(mut w) = url_state.write()
                        {
                            *w = u.to_string();
                        }
                    }
                    _ => {}
                }
            }
        });

        // Enable core CDP domains & request-stage Fetch interception.
        let sid = Some(session_id.as_str());
        cdp.call("Page.enable", json!({}), sid).await?;
        cdp.call("Runtime.enable", json!({}), sid).await?;
        cdp.call("Network.enable", json!({}), sid).await?;
        let _ = cdp
            .call(
                "Emulation.setDeviceMetricsOverride",
                json!({
                    "width": 1280,
                    "height": 800,
                    "deviceScaleFactor": 1,
                    "mobile": false,
                }),
                sid,
            )
            .await;
        cdp.call(
            "Fetch.enable",
            json!({
                "patterns": [{ "urlPattern": "*", "requestStage": "Request" }]
            }),
            sid,
        )
        .await?;
        fetch_interception_active.store(true, std::sync::atomic::Ordering::Release);

        // Pre-inject stealth shim + reverse-engineering hooks (`crypto_log`, `xhr_log`, `fetch_log`).
        for script in [
            STEALTH_JS,
            HOOK_CRYPTO_LOG_JS,
            HOOK_XHR_LOG_JS,
            HOOK_FETCH_LOG_JS,
        ] {
            cdp.call(
                "Page.addScriptToEvaluateOnNewDocument",
                json!({ "source": script }),
                sid,
            )
            .await?;
        }

        Ok(Self {
            name,
            cdp,
            store,
            browser_context_id,
            target_id,
            session_id,
            viewport_width: 1280,
            viewport_height: 800,
            current_url,
            current_title,
            origin_pinned_headers,
            active_auth_profile: Arc::new(RwLock::new(None)),
            network_ring,
            dialog_log,
            last_blocked,
            jev_actions: Mutex::new(Vec::new()),
            listener_task: Mutex::new(Some(listener_handle)),
            fetch_interception_active,
            ephemeral_poc,
            closed: std::sync::atomic::AtomicBool::new(false),
        })
    }

    pub fn bind_ephemeral_poc_registry(&self, reg: Arc<crate::broker::EphemeralPocRegistry>) {
        if let Ok(mut g) = self.ephemeral_poc.write() {
            *g = Some(reg);
        }
    }

    pub fn has_fetch_interception_active(&self) -> bool {
        self.is_alive()
            && self
                .fetch_interception_active
                .load(std::sync::atomic::Ordering::Acquire)
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub fn is_alive(&self) -> bool {
        !self.closed.load(std::sync::atomic::Ordering::Acquire) && self.cdp.is_alive()
    }

    /// Pin origin-scoped headers (e.g. from `auth_role` / `auth_profile` or explicit `headers`)
    /// strictly to `target_url`'s normalized Web Origin (`#89`).
    pub fn pin_headers_for_origin(&self, target_url: &str, headers: BTreeMap<String, String>) {
        if headers.is_empty() {
            return;
        }
        let Some(norm_origin) = normalize_origin_entry(target_url) else {
            return;
        };
        if let Ok(mut guard) = self.origin_pinned_headers.write() {
            let entry = guard.entry(norm_origin).or_default();
            for (k, v) in headers {
                let ck: String = k
                    .chars()
                    .filter(|c| !matches!(c, '\r' | '\n' | '\0'))
                    .collect();
                let cv: String = v
                    .chars()
                    .filter(|c| !matches!(c, '\r' | '\n' | '\0'))
                    .collect();
                if !ck.trim().is_empty() && !cv.trim().is_empty() {
                    entry.insert(ck, cv);
                }
            }
        }
    }

    /// Pin an existing Case Vault `auth_role` onto `target_url`'s Web Origin after validating
    /// `profile_allows_target_origin` (`#89` + `#95`).
    pub fn apply_vault_auth_role(&self, auth_role: &str, target_url: &str) -> Result<()> {
        let role = auth_role.trim();
        if role.is_empty() || matches!(role.to_ascii_lowercase().as_str(), "none" | "anon") {
            return Ok(());
        }
        let state = self.store.read_arc()?;
        let entries = ensure_case_vault_synced(&self.store)?;
        let Some(prof) = find_vault_profile_by_name(&entries, role) else {
            let available: Vec<String> = entries
                .iter()
                .filter_map(|e| {
                    e.get("role")
                        .or_else(|| e.get("id"))
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty() && !s.starts_with('_'))
                        .map(ToOwned::to_owned)
                })
                .collect();
            let hint = if role.starts_with("prim-") {
                format!(
                    " (pass a Vault profile name rather than a primitive ID; available vault roles: [{}])",
                    available.join(", ")
                )
            } else if !available.is_empty() {
                format!(" (available vault roles: [{}])", available.join(", "))
            } else {
                String::new()
            };
            return Err(RuntimeError::Denied(format!(
                "auth_profile '{role}' not found in Case vault{hint}"
            )));
        };
        let canonical_role = prof
            .get("role")
            .or_else(|| prof.get("id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(role)
            .to_string();
        profile_allows_target_origin(prof, target_url, &state).map_err(RuntimeError::Denied)?;
        let hdrs = extract_profile_headers(prof);
        self.pin_headers_for_origin(target_url, hdrs);
        if let Ok(mut guard) = self.active_auth_profile.write() {
            *guard = Some(canonical_role);
        }
        Ok(())
    }

    pub fn active_auth_profile(&self) -> Option<String> {
        self.active_auth_profile.read().ok().and_then(|g| g.clone())
    }

    pub fn has_inflight_ledger_bodies(&self, now_ms: u64) -> bool {
        self.network_ring
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .has_inflight_ledger_bodies(now_ms)
    }

    pub fn drain_ready_for_wire_ledger(
        &self,
        now_ms: u64,
        force_flush: bool,
    ) -> Vec<(CapturedNetworkExchange, bool)> {
        self.network_ring
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain_ready_for_wire_ledger(now_ms, force_flush)
    }

    pub fn drain_ready_for_body_harvest(
        &self,
        now_ms: u64,
        force_flush: bool,
    ) -> Vec<CapturedNetworkExchange> {
        self.network_ring
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain_ready_for_body_harvest(now_ms, force_flush)
    }

    pub fn dialogs(&self) -> Vec<CapturedJsDialog> {
        self.dialog_log
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn last_blocked(&self) -> Option<String> {
        self.last_blocked
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|(_, reason)| reason.clone())
    }

    pub fn last_blocked_denial_kind(&self) -> Option<DenialKind> {
        self.last_blocked
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|(kind, _)| *kind)
    }

    pub fn clear_last_blocked(&self) {
        *self.last_blocked.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    pub fn build_sitemap(&self) -> Value {
        self.network_ring
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .build_sitemap()
    }

    pub fn dump_network(
        &self,
        contains: Option<&str>,
        method: Option<&str>,
        status: Option<u16>,
        limit: usize,
    ) -> Value {
        self.network_ring
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .dump(contains, method, status, limit)
    }

    pub fn resolve_replay(
        &self,
        event_id: &str,
        overrides: &ReplayOverrides,
    ) -> Result<ResolvedReplaySpec> {
        self.network_ring
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .resolve_for_replay(event_id, overrides)
    }

    pub async fn summary(&self) -> BrowserSlotSummary {
        let _ = self.refresh_url_and_title().await;
        let url = self
            .current_url
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        let title = self
            .current_title
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        let dialogs_count = self
            .dialog_log
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len();
        let network_count = self
            .network_ring
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len();
        let pinned_origins = self
            .origin_pinned_headers
            .read()
            .map(|g| g.keys().cloned().collect())
            .unwrap_or_default();
        BrowserSlotSummary {
            slot: self.name.clone(),
            url,
            title,
            viewport_width: self.viewport_width,
            viewport_height: self.viewport_height,
            dialogs_count,
            network_count,
            pinned_origins,
            last_blocked_reason: self.last_blocked(),
        }
    }

    /// Best-effort pre-seed of any `Cookie` header pinned on `target_url`'s origin into the
    /// Chromium `BrowserContext` cookie jar (`Network.setCookies`), ensuring both `document.cookie`
    /// and subsequent `sync_slot_to_vault()` reads see the full pinned session material.
    async fn seed_pinned_cookies_into_jar(&self, target_url: &str) {
        let Some(norm_origin) = normalize_origin_entry(target_url) else {
            return;
        };
        let raw_cookie = self.origin_pinned_headers.read().ok().and_then(|g| {
            g.get(&norm_origin).and_then(|hdrs| {
                hdrs.iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("cookie"))
                    .map(|(_, v)| v.clone())
            })
        });
        let Some(cookie_hdr) = raw_cookie else {
            return;
        };
        let mut cdp_cookies = Vec::new();
        for part in cookie_hdr.split(';') {
            let Some((k, v)) = part.trim().split_once('=') else {
                continue;
            };
            let ck = k.trim();
            let cv = v.trim();
            if ck.is_empty() || cv.is_empty() {
                continue;
            }
            cdp_cookies.push(json!({
                "url": target_url,
                "name": ck,
                "value": cv,
            }));
        }
        if cdp_cookies.is_empty() {
            return;
        }
        let _ = self
            .cdp
            .call_with_timeout(
                "Network.setCookies",
                json!({ "cookies": cdp_cookies }),
                Some(&self.session_id),
                Duration::from_millis(800),
            )
            .await;
    }

    /// Navigate to `url` and wait up to `wait_ms` for document readiness.
    pub async fn navigate(&self, url: &str, wait_ms: u64) -> Result<Value> {
        self.clear_last_blocked();
        let trimmed = url.trim();
        self.seed_pinned_cookies_into_jar(trimmed).await;
        let mut partial_load_timeout = false;
        let nav_res = match self
            .cdp
            .call_with_timeout(
                "Page.navigate",
                json!({ "url": trimmed }),
                Some(&self.session_id),
                Duration::from_secs(10),
            )
            .await
        {
            Ok(res) => res,
            Err(err) => {
                let err_msg = err.to_string();
                if err_msg.contains("timed out") {
                    let _ = self
                        .cdp
                        .call_with_timeout(
                            "Page.stopLoading",
                            json!({}),
                            Some(&self.session_id),
                            Duration::from_millis(500),
                        )
                        .await;
                    let (cur_u, _) = self.refresh_url_and_title().await;
                    let committed = (cur_u.starts_with("http://") || cur_u.starts_with("https://"))
                        && !cur_u.starts_with("chrome-error://");
                    if committed {
                        partial_load_timeout = true;
                        json!({})
                    } else {
                        return Err(RuntimeError::Http(format!(
                            "browser navigation to '{trimmed}' timed out after 10s (target host unreachable, firewalled, or stalled before document commit)"
                        )));
                    }
                } else {
                    return Err(err);
                }
            }
        };

        if let Some(err_txt) = nav_res
            .get("errorText")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            if err_txt.contains("ERR_BLOCKED_BY_CLIENT")
                || err_txt.contains("ERR_TUNNEL_CONNECTION_FAILED")
                || self.last_blocked().is_some()
            {
                let reason = self
                    .last_blocked()
                    .unwrap_or_else(|| format!("navigation blocked ({err_txt})"));
                return Err(RuntimeError::Denied(format!(
                    "browser navigation to '{trimmed}' blocked by Holmes boundary policy: {reason}"
                )));
            }
            return Err(RuntimeError::Http(format!(
                "browser navigation to '{trimmed}' failed: {err_txt}"
            )));
        }

        if !partial_load_timeout {
            self.wait_for_ready(wait_ms.clamp(50, 12_000)).await;
        }
        let (final_url, title) = self.refresh_url_and_title().await;

        // Also detect EgressProxy HTML block page if rendered over plain HTTP.
        if let Ok(dom) = self.outer_html().await
            && dom.contains("blocked by Holmes boundary policy")
        {
            return Err(RuntimeError::Denied(
                "browser navigation or redirect blocked by Holmes boundary policy".into(),
            ));
        }

        let mut out = json!({
            "ok": true,
            "slot": self.name,
            "url": final_url,
            "title": title,
            "dialogs": self.dialogs(),
        });
        if partial_load_timeout && let Some(obj) = out.as_object_mut() {
            obj.insert("partial_load_timeout".into(), json!(true));
        }
        Ok(out)
    }

    async fn wait_for_ready(&self, wait_ms: u64) {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(wait_ms);
        let first_pause = Duration::from_millis(wait_ms.min(180));
        tokio::time::sleep(first_pause).await;
        while tokio::time::Instant::now() < deadline {
            if let Ok(val) = self.eval_raw("document.readyState", false).await
                && matches!(val.as_str(), Some("complete" | "interactive"))
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
    }

    async fn refresh_url_and_title(&self) -> (String, String) {
        if let Ok(val) = self
            .eval_raw(
                "({ url: String(location.href || ''), title: String(document.title || '') })",
                false,
            )
            .await
            && let Some(obj) = val.as_object()
        {
            let u = obj
                .get("url")
                .and_then(Value::as_str)
                .unwrap_or("about:blank")
                .to_string();
            let t = obj
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if let Ok(mut wu) = self.current_url.write() {
                *wu = u.clone();
            }
            if let Ok(mut wt) = self.current_title.write() {
                *wt = t.clone();
            }
            return (u, t);
        }
        let u = self
            .current_url
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| "about:blank".into());
        let t = self
            .current_title
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        (u, t)
    }

    /// Return full rendered `document.documentElement.outerHTML`.
    pub async fn outer_html(&self) -> Result<String> {
        let val = self
            .eval_raw(
                "document.documentElement ? document.documentElement.outerHTML : ''",
                false,
            )
            .await?;
        Ok(val.as_str().unwrap_or("").to_string())
    }

    /// Execute JEV indexed DOM snapshot (`e1..eN`) and cache live node/rect metadata for `browser_action`.
    pub async fn snapshot_actions(&self) -> Result<Value> {
        let mut snap = self.eval_raw(JEV_SNAPSHOT_JS, true).await?;
        if snap.is_null() {
            let (u, t) = self.refresh_url_and_title().await;
            snap = json!({
                "url": u,
                "title": t,
                "w": self.viewport_width,
                "h": self.viewport_height,
                "text": "",
                "actions": [],
            });
        }

        let mut cached = Vec::new();
        if let Some(arr) = snap.get("actions").and_then(Value::as_array) {
            for item in arr {
                let id = item
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                if id.is_empty() {
                    continue;
                }
                let kind = item
                    .get("kind")
                    .and_then(Value::as_str)
                    .unwrap_or("click")
                    .to_string();
                let node = item.get("node").and_then(Value::as_u64);
                let label = item
                    .get("label")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let rect_center = item.get("rect").and_then(|r| {
                    let x = r.get("x")?.as_f64()?;
                    let y = r.get("y")?.as_f64()?;
                    let w = r.get("w")?.as_f64()?;
                    let h = r.get("h")?.as_f64()?;
                    Some((x + w / 2.0, y + h / 2.0))
                });
                let value = item
                    .get("value")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                let delta = item.get("delta").and_then(Value::as_f64);
                cached.push(CachedJevAction {
                    id,
                    kind,
                    node,
                    label,
                    rect_center,
                    value,
                    delta,
                });
            }
        }
        *self.jev_actions.lock().unwrap_or_else(|e| e.into_inner()) = cached;

        // Strip bulky internal `marker` / `page_key` / `guards` arrays before returning to LLM context.
        if let Some(obj) = snap.as_object_mut() {
            obj.remove("marker");
            obj.remove("page_key");
            obj.remove("guards");
            obj.insert("ok".into(), json!(true));
            obj.insert("slot".into(), json!(self.name));
            obj.insert("dialogs".into(), json!(self.dialogs()));
        }
        Ok(snap)
    }

    /// Perform an interactive UI action (`action_id` from JEV, CSS `selector`, `(x, y)` coordinates,
    /// `fill`/`type`, `press`, `reload`, `goto`, `wait`) and optionally return fresh `next` snapshot.
    pub async fn perform_action(&self, req: BrowserActionRequest) -> Result<Value> {
        let explicit_kind = req
            .kind
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());

        if explicit_kind.as_deref() == Some("goto")
            || (explicit_kind.is_none()
                && req.action_id.is_none()
                && req.url.as_deref().is_some_and(|u| !u.trim().is_empty()))
        {
            let target = req.url.as_deref().unwrap_or("about:blank");
            return self.navigate(target, req.wait_ms.unwrap_or(800)).await;
        }

        if explicit_kind.as_deref() == Some("reload") {
            self.cdp
                .call("Page.reload", json!({}), Some(&self.session_id))
                .await?;
            self.wait_for_ready(req.wait_ms.unwrap_or(500)).await;
            let (u, t) = self.refresh_url_and_title().await;
            return Ok(
                json!({ "ok": true, "slot": self.name, "kind": "reload", "url": u, "title": t }),
            );
        }

        if explicit_kind.as_deref() == Some("wait") || req.action_id.as_deref() == Some("wait") {
            tokio::time::sleep(Duration::from_millis(
                req.wait_ms.unwrap_or(500).min(10_000),
            ))
            .await;
            let next = if req.observe {
                self.snapshot_actions().await.ok()
            } else {
                None
            };
            return Ok(json!({ "ok": true, "slot": self.name, "kind": "wait", "next": next }));
        }

        if explicit_kind.as_deref() == Some("click_xy") || (req.x.is_some() && req.y.is_some()) {
            let x = req
                .x
                .unwrap_or(0.0)
                .clamp(0.0, f64::from(self.viewport_width));
            let y = req
                .y
                .unwrap_or(0.0)
                .clamp(0.0, f64::from(self.viewport_height));
            self.dispatch_mouse_click(x, y).await?;
            // Ensure element under `(x, y)` receives DOM focus + click even in headless/synthetic scenes.
            let _ = self
                .eval_raw(
                    &format!(
                        "(() => {{ const el = document.elementFromPoint({x}, {y}); if (el) {{ if (el.focus) el.focus(); return el.tagName; }} return null; }})()"
                    ),
                    false,
                )
                .await;
            tokio::time::sleep(Duration::from_millis(req.wait_ms.unwrap_or(150).min(3_000))).await;
            let (u, t) = self.refresh_url_and_title().await;
            return Ok(json!({
                "ok": true,
                "slot": self.name,
                "kind": "click_xy",
                "x": x,
                "y": y,
                "url": u,
                "title": t,
            }));
        }

        if explicit_kind.as_deref() == Some("press")
            || (req.action_id.is_none()
                && req.selector.is_none()
                && req.key.as_deref().is_some_and(|k| !k.trim().is_empty()))
        {
            let key = req.key.as_deref().unwrap_or("Enter").trim();
            self.dispatch_key_press(key).await?;
            tokio::time::sleep(Duration::from_millis(req.wait_ms.unwrap_or(120).min(3_000))).await;
            let (u, t) = self.refresh_url_and_title().await;
            return Ok(json!({
                "ok": true,
                "slot": self.name,
                "kind": "press",
                "key": key,
                "url": u,
                "title": t,
            }));
        }

        if explicit_kind.as_deref() == Some("type")
            && req.selector.is_none()
            && req.action_id.is_none()
        {
            let txt = req.text.as_deref().unwrap_or("");
            self.cdp
                .call(
                    "Input.insertText",
                    json!({ "text": txt }),
                    Some(&self.session_id),
                )
                .await?;
            if req.submit {
                self.dispatch_key_press("Enter").await?;
            }
            let (u, t) = self.refresh_url_and_title().await;
            return Ok(json!({
                "ok": true,
                "slot": self.name,
                "kind": "type",
                "url": u,
                "title": t,
            }));
        }

        // Resolve JEV `action_id` (`e1..eN`, `scroll_down`, `scroll_up`) if supplied.
        if let Some(ref aid) = req
            .action_id
            .as_ref()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        {
            let mut cached_opt = self
                .jev_actions
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .find(|a| &a.id == aid)
                .cloned();
            if cached_opt.is_none() {
                let _ = self.snapshot_actions().await;
                cached_opt = self
                    .jev_actions
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .iter()
                    .find(|a| &a.id == aid)
                    .cloned();
            }
            let Some(act) = cached_opt else {
                return Err(RuntimeError::Denied(format!(
                    "unknown JEV `action_id` '{aid}' — call `browser_snapshot_actions` first to inspect current IDs"
                )));
            };

            let eff_kind = explicit_kind.as_deref().unwrap_or(act.kind.as_str());
            match eff_kind {
                "scroll" => {
                    let dy = act.delta.unwrap_or(560.0);
                    let _ = self
                        .eval_raw(&format!("window.scrollBy(0, {dy})"), false)
                        .await?;
                }
                "fill" | "type" => {
                    let fill_val = req.text.as_deref().unwrap_or("");
                    if let Some(node_id) = act.node {
                        let js = build_jev_node_fill_js(node_id, fill_val);
                        let res = self.eval_raw(&js, false).await?;
                        if res.get("ok").and_then(Value::as_bool) != Some(true) {
                            return Err(RuntimeError::Sandbox(format!(
                                "JEV node fill failed for '{aid}': {res}"
                            )));
                        }
                    } else if let Some((cx, cy)) = act.rect_center {
                        self.dispatch_mouse_click(cx, cy).await?;
                        self.cdp
                            .call(
                                "Input.insertText",
                                json!({ "text": fill_val }),
                                Some(&self.session_id),
                            )
                            .await?;
                    }
                    if req.submit {
                        self.dispatch_key_press("Enter").await?;
                    }
                }
                "select" => {
                    let sel_val = req.text.as_deref().or(act.value.as_deref()).unwrap_or("");
                    if let Some(node_id) = act.node {
                        let js = build_jev_node_select_js(node_id, sel_val);
                        let _ = self.eval_raw(&js, false).await?;
                    }
                }
                _ => {
                    // `click`: resolve fresh node center or fall back to cached rect center + DOM `.click()`.
                    if let Some(node_id) = act.node {
                        let js = build_jev_node_click_js(node_id);
                        let click_meta = self.eval_raw(&js, false).await?;
                        if let (Some(cx), Some(cy)) = (
                            click_meta.get("x").and_then(Value::as_f64),
                            click_meta.get("y").and_then(Value::as_f64),
                        ) && click_meta.get("clicked_dom").and_then(Value::as_bool) != Some(true)
                        {
                            self.dispatch_mouse_click(cx, cy).await?;
                        }
                    } else if let Some((cx, cy)) = act.rect_center {
                        self.dispatch_mouse_click(cx, cy).await?;
                    }
                }
            }

            tokio::time::sleep(Duration::from_millis(req.wait_ms.unwrap_or(180).min(5_000))).await;
            let next = if req.observe {
                self.snapshot_actions().await.ok()
            } else {
                None
            };
            let (u, t) = self.refresh_url_and_title().await;
            return Ok(json!({
                "ok": true,
                "slot": self.name,
                "action_id": aid,
                "kind": eff_kind,
                "label": act.label,
                "url": u,
                "title": t,
                "dialogs": self.dialogs(),
                "next": next,
            }));
        }

        // CSS `selector`-driven `click` or `fill` (used by `BrowserCheck` steps and direct `browser_action`).
        if let Some(sel) = req
            .selector
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let eff_kind = explicit_kind.as_deref().unwrap_or(if req.text.is_some() {
                "fill"
            } else {
                "click"
            });
            let sel_json = serde_json::to_string(sel)?;
            if matches!(eff_kind, "fill" | "type") {
                let val_json = serde_json::to_string(req.text.as_deref().unwrap_or(""))?;
                let js = format!(
                    "(() => {{ const el = document.querySelector({sel_json}); if (!el) return {{ ok: false, error: 'selector not found' }}; el.focus(); const proto = el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype; const desc = Object.getOwnPropertyDescriptor(proto, 'value'); if (desc && desc.set) desc.set.call(el, {val_json}); else el.value = {val_json}; el.dispatchEvent(new Event('input', {{ bubbles: true }})); el.dispatchEvent(new Event('change', {{ bubbles: true }})); return {{ ok: true }}; }})()"
                );
                let out = self.eval_raw(&js, false).await?;
                if out.get("ok").and_then(Value::as_bool) != Some(true) {
                    return Err(RuntimeError::Sandbox(format!(
                        "selector '{sel}' fill failed: {out}"
                    )));
                }
                if req.submit {
                    self.dispatch_key_press("Enter").await?;
                }
            } else {
                let js = format!(
                    "(() => {{ const el = document.querySelector({sel_json}); if (!el) return {{ ok: false, error: 'selector not found' }}; if (el.scrollIntoView) el.scrollIntoView({{ block: 'center' }}); if (el.focus) el.focus(); el.click(); return {{ ok: true }}; }})()"
                );
                let out = self.eval_raw(&js, false).await?;
                if out.get("ok").and_then(Value::as_bool) != Some(true) {
                    return Err(RuntimeError::Sandbox(format!(
                        "selector '{sel}' click failed: {out}"
                    )));
                }
            }
            tokio::time::sleep(Duration::from_millis(req.wait_ms.unwrap_or(180).min(5_000))).await;
            let next = if req.observe {
                self.snapshot_actions().await.ok()
            } else {
                None
            };
            let (u, t) = self.refresh_url_and_title().await;
            return Ok(json!({
                "ok": true,
                "slot": self.name,
                "selector": sel,
                "kind": eff_kind,
                "url": u,
                "title": t,
                "dialogs": self.dialogs(),
                "next": next,
            }));
        }

        Err(RuntimeError::Denied(
            "browser_action requires `action_id`, `selector`, `(x, y)`, `key`, or `url`".into(),
        ))
    }

    async fn dispatch_mouse_click(&self, x: f64, y: f64) -> Result<()> {
        let sid = Some(self.session_id.as_str());
        let _ = self
            .cdp
            .call(
                "Input.dispatchMouseEvent",
                json!({ "type": "mouseMoved", "x": x, "y": y }),
                sid,
            )
            .await;
        self.cdp
            .call(
                "Input.dispatchMouseEvent",
                json!({
                    "type": "mousePressed",
                    "x": x,
                    "y": y,
                    "button": "left",
                    "clickCount": 1,
                }),
                sid,
            )
            .await?;
        self.cdp
            .call(
                "Input.dispatchMouseEvent",
                json!({
                    "type": "mouseReleased",
                    "x": x,
                    "y": y,
                    "button": "left",
                    "clickCount": 1,
                }),
                sid,
            )
            .await?;
        Ok(())
    }

    async fn dispatch_key_press(&self, key: &str) -> Result<()> {
        let (code, vk) = match key {
            "Enter" => ("Enter", 13),
            "Tab" => ("Tab", 9),
            "Escape" => ("Escape", 27),
            "Backspace" => ("Backspace", 8),
            "ArrowDown" => ("ArrowDown", 40),
            "ArrowUp" => ("ArrowUp", 38),
            "ArrowLeft" => ("ArrowLeft", 37),
            "ArrowRight" => ("ArrowRight", 39),
            " " | "Space" => ("Space", 32),
            other => (other, 0),
        };
        let sid = Some(self.session_id.as_str());
        self.cdp
            .call(
                "Input.dispatchKeyEvent",
                json!({
                    "type": "keyDown",
                    "key": key,
                    "code": code,
                    "windowsVirtualKeyCode": vk,
                    "nativeVirtualKeyCode": vk,
                }),
                sid,
            )
            .await?;
        self.cdp
            .call(
                "Input.dispatchKeyEvent",
                json!({
                    "type": "keyUp",
                    "key": key,
                    "code": code,
                    "windowsVirtualKeyCode": vk,
                    "nativeVirtualKeyCode": vk,
                }),
                sid,
            )
            .await?;
        Ok(())
    }

    /// Evaluate JavaScript in the page context (or dump JS reverse-engineering hooks when `dump_hooks == true`).
    pub async fn eval_js(&self, expression: Option<&str>, dump_hooks: bool) -> Result<Value> {
        let expr = match expression.map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) => s,
            None if dump_hooks => {
                "typeof window.__hookDump === 'function' ? window.__hookDump() : '[]'"
            }
            None => {
                return Err(RuntimeError::Denied(
                    "browser_eval requires non-empty `js` / `expression` or `dump_hooks=true`"
                        .into(),
                ));
            }
        };
        let val = match self.eval_raw(expr, true).await {
            Ok(v) => v,
            Err(RuntimeError::Sandbox(ref msg)) if needs_async_iife_wrap(msg) => {
                let wrapped = wrap_js_in_async_iife(expr);
                match self.eval_raw(&wrapped, true).await {
                    Ok(v) => v,
                    Err(RuntimeError::Sandbox(ref msg2))
                        if !looks_like_statement_block(expr)
                            && msg2.contains("SyntaxError") =>
                    {
                        let stmt_wrapped = format!("(async () => {{\n{expr}\n}})()");
                        self.eval_raw(&stmt_wrapped, true).await?
                    }
                    Err(e) => return Err(e),
                }
            }
            Err(e) => return Err(e),
        };
        let hooks = if dump_hooks && expression.is_some() {
            self.eval_raw(
                "typeof window.__hookDump === 'function' ? window.__hookDump() : '[]'",
                false,
            )
            .await
            .ok()
        } else {
            None
        };
        Ok(json!({
            "ok": true,
            "slot": self.name,
            "result": val,
            "hooks": hooks,
            "dialogs": self.dialogs(),
        }))
    }

    async fn eval_raw(&self, expression: &str, await_promise: bool) -> Result<Value> {
        let res = self
            .cdp
            .call(
                "Runtime.evaluate",
                json!({
                    "expression": expression,
                    "returnByValue": true,
                    "awaitPromise": await_promise,
                }),
                Some(&self.session_id),
            )
            .await?;
        if let Some(exc) = res.get("exceptionDetails") {
            let desc = exc
                .pointer("/exception/description")
                .or_else(|| exc.get("text"))
                .and_then(Value::as_str)
                .unwrap_or("JavaScript evaluation exception");
            return Err(RuntimeError::Sandbox(format!(
                "JS evaluation error: {desc}"
            )));
        }
        Ok(res.pointer("/result/value").cloned().unwrap_or(Value::Null))
    }

    /// Inject cookies into the isolated `BrowserContext`, validating every cookie's domain/URL against Case Scope.
    pub async fn set_cookies(&self, cookies: &[Value]) -> Result<Value> {
        let state = self.store.read_arc()?;
        let fallback_url = self
            .current_url
            .read()
            .ok()
            .map(|g| g.clone())
            .unwrap_or_default();
        let mut sanitized = Vec::with_capacity(cookies.len());

        for c in cookies {
            let Some(obj) = c.as_object() else {
                continue;
            };
            let name = obj
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| RuntimeError::Denied("cookie is missing `name`".into()))?;
            let value = obj
                .get("value")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();

            let mut entry = serde_json::Map::new();
            entry.insert("name".into(), json!(name));
            entry.insert("value".into(), json!(value));

            if let Some(u) = obj
                .get("url")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let parsed = Url::parse(u)
                    .map_err(|e| RuntimeError::Denied(format!("invalid cookie url '{u}': {e}")))?;
                let host = parsed.host_str().unwrap_or("");
                if !state.is_network_in_scope(host, parsed.port_or_known_default()) {
                    return Err(RuntimeError::Denied(format!(
                        "cookie url '{u}' is outside authorized Case Scope"
                    )));
                }
                entry.insert("url".into(), json!(u));
            } else if let Some(dom) = obj
                .get("domain")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let clean_dom = dom.trim_start_matches('.');
                if !is_cookie_domain_in_scope(&state, clean_dom) {
                    return Err(RuntimeError::Denied(format!(
                        "cookie domain '{dom}' is outside authorized Case Scope"
                    )));
                }
                entry.insert("domain".into(), json!(dom));
                entry.insert(
                    "path".into(),
                    json!(obj.get("path").and_then(Value::as_str).unwrap_or("/")),
                );
            } else if fallback_url.starts_with("http://") || fallback_url.starts_with("https://") {
                entry.insert("url".into(), json!(fallback_url));
            } else {
                return Err(RuntimeError::Denied(
                    "cookie requires `url` or `domain` when slot is on about:blank".into(),
                ));
            }

            for opt_bool in ["secure", "httpOnly"] {
                if let Some(b) = obj.get(opt_bool).and_then(Value::as_bool) {
                    entry.insert(opt_bool.into(), json!(b));
                }
            }
            if let Some(ss) = obj.get("sameSite").and_then(Value::as_str) {
                entry.insert("sameSite".into(), json!(ss));
            }
            sanitized.push(Value::Object(entry));
        }

        self.cdp
            .call(
                "Network.setCookies",
                json!({ "cookies": sanitized }),
                Some(&self.session_id),
            )
            .await?;

        Ok(json!({
            "ok": true,
            "slot": self.name,
            "count": sanitized.len(),
        }))
    }

    /// Return all cookies currently stored in this slot's isolated `BrowserContext`.
    pub async fn get_cookies(&self) -> Result<Vec<Value>> {
        let sid = Some(self.session_id.as_str());
        if let Ok(res) = self.cdp.call("Network.getCookies", json!({}), sid).await
            && let Some(arr) = res.get("cookies").and_then(Value::as_array)
        {
            return Ok(arr.clone());
        }
        let mut storage_params = serde_json::Map::new();
        if let Some(ref cid) = self.browser_context_id {
            storage_params.insert("browserContextId".into(), json!(cid));
        }
        let res = self
            .cdp
            .call("Storage.getCookies", Value::Object(storage_params), sid)
            .await?;
        Ok(res
            .get("cookies")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default())
    }

    /// Capture a live PNG screenshot of the slot viewport for the Web Console Live Takeover panel.
    pub async fn capture_screenshot(&self) -> Result<BrowserScreenshotPayload> {
        let (url, title) = self.refresh_url_and_title().await;
        let res = self
            .cdp
            .call(
                "Page.captureScreenshot",
                json!({ "format": "png" }),
                Some(&self.session_id),
            )
            .await?;
        let data_b64 = res
            .get("data")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let network_count = self
            .network_ring
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len();
        Ok(BrowserScreenshotPayload {
            slot: self.name.clone(),
            url,
            title,
            mime_type: "image/png".into(),
            data_base64: data_b64,
            viewport_width: self.viewport_width,
            viewport_height: self.viewport_height,
            dialogs: self.dialogs(),
            network_count,
            last_blocked_reason: self.last_blocked(),
        })
    }

    /// Extract in-scope cookies + `localStorage` auth tokens from this slot, merge into
    /// `<case_dir>/vault/auth_profiles.json` (+ redacted `workspace/auth_profiles.json`), and
    /// upsert a `verified: true` `auth_session` primitive on `CaseStore`!
    pub async fn sync_slot_to_vault(
        &self,
        actor: ActorRole,
        actor_id: &str,
        evidence_hashes: &BTreeSet<String>,
        force_verified_session: bool,
    ) -> Result<Option<String>> {
        let state = self.store.read_arc()?;
        let cookies = self.get_cookies().await.unwrap_or_default();
        let (page_url, _) = self.refresh_url_and_title().await;

        let page_origin = normalize_origin_entry(&page_url);
        let page_parsed = Url::parse(&page_url).ok();
        let page_host = page_parsed
            .as_ref()
            .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()));

        // Group in-scope cookies by concrete normalized Web Origin, honoring RFC 6265 parent-domain
        // SSO cookies (leading `.` or `hostOnly == false`) across all matching in-scope subdomains.
        let mut cookies_by_origin: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut captured_cookie_domains: BTreeSet<String> = BTreeSet::new();
        let mut has_auth_signal = force_verified_session;

        for c in &cookies {
            let Some(cname) = c
                .get("name")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let Some(cval) = c
                .get("value")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let raw_dom_orig = c.get("domain").and_then(Value::as_str).unwrap_or("").trim();
            let is_domain_cookie = raw_dom_orig.starts_with('.')
                || c.get("hostOnly").and_then(Value::as_bool) == Some(false);
            let raw_dom = raw_dom_orig.trim_start_matches('.').to_ascii_lowercase();
            let secure = c.get("secure").and_then(Value::as_bool).unwrap_or(false);

            let resolved_origins = resolve_all_in_scope_origins_for_cookie_domain(
                &state,
                &raw_dom,
                is_domain_cookie,
                secure,
                page_origin.as_deref(),
                page_host.as_deref(),
            );
            if resolved_origins.is_empty() {
                continue;
            }
            let auth_like = is_auth_like_cookie(cname, cval, &page_url);
            if auth_like {
                has_auth_signal = true;
            }
            if is_domain_cookie
                && (auth_like || force_verified_session)
                && let Some(norm_cd) = crate::vault::normalize_cookie_domain(&raw_dom)
            {
                captured_cookie_domains.insert(norm_cd);
            }
            let pair = format!("{cname}={cval}");
            for origin in resolved_origins {
                let list = cookies_by_origin.entry(origin).or_default();
                if !list.contains(&pair) {
                    list.push(pair.clone());
                }
            }
        }

        // Read `localStorage` auth tokens from the active page if its origin is in Case Scope.
        let mut bearer_by_origin: BTreeMap<String, String> = BTreeMap::new();
        if let (Some(orig), Some(parsed)) = (page_origin.as_ref(), page_parsed.as_ref())
            && let Some(h) = parsed.host_str()
            && state.is_network_in_scope(h, parsed.port_or_known_default())
            && let Ok(ls_val) = self
                .eval_raw(
                    "(() => { try { const out = {}; for (let i = 0; i < localStorage.length; i++) { const k = localStorage.key(i); if (k) out[k] = localStorage.getItem(k); } return out; } catch (_) { return {}; } })()",
                    false,
                )
                .await
            && let Some(ls_map) = ls_val.as_object()
        {
            for (k, v) in ls_map {
                let Some(vs) = v
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && s.len() <= 4096)
                else {
                    continue;
                };
                let kl = k.to_ascii_lowercase();
                if !kl.contains("csrf")
                    && !kl.contains("xsrf")
                    && !bearer_by_origin.contains_key(orig)
                    && (kl == "token"
                        || kl == "jwt"
                        || kl == "access_token"
                        || kl == "id_token"
                        || kl == "authorization"
                        || kl == "ssosessionid"
                        || kl.ends_with("_token")
                        || kl.ends_with("authtoken"))
                {
                    bearer_by_origin.insert(orig.clone(), vs.to_string());
                    has_auth_signal = true;
                }
            }
        }

        if cookies_by_origin.is_empty() && bearer_by_origin.is_empty() {
            return Ok(None);
        }

        let pinned_role = self.active_auth_profile();
        sync_browser_captures_to_case_vault_with_domains(
            &self.store,
            &self.name,
            actor,
            actor_id,
            pinned_role.as_deref(),
            &page_url,
            page_origin.as_deref(),
            &cookies_by_origin,
            &bearer_by_origin,
            has_auth_signal,
            evidence_hashes,
            &captured_cookie_domains,
        )
    }

    pub async fn close(&self) -> Result<()> {
        if self.closed.swap(true, std::sync::atomic::Ordering::AcqRel) {
            return Ok(());
        }
        if let Some(h) = self
            .listener_task
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            h.abort();
        }
        let _ = self
            .cdp
            .call_with_timeout(
                "Target.closeTarget",
                json!({ "targetId": self.target_id }),
                None,
                Duration::from_millis(500),
            )
            .await;
        if let Some(ref cid) = self.browser_context_id {
            let _ = self
                .cdp
                .call_with_timeout(
                    "Target.disposeBrowserContext",
                    json!({ "browserContextId": cid }),
                    None,
                    Duration::from_millis(500),
                )
                .await;
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_fetch_paused(
    cdp: &CdpClient,
    session_id: &str,
    store: &CaseStore,
    origin_pinned_headers: &RwLock<BTreeMap<String, BTreeMap<String, String>>>,
    network_ring: &Mutex<NetworkCaptureRing>,
    last_blocked: &Mutex<Option<(DenialKind, String)>>,
    fetch_interception_active: &std::sync::atomic::AtomicBool,
    ephemeral_poc: &RwLock<Option<Arc<crate::broker::EphemeralPocRegistry>>>,
    params: &Value,
) {
    let Some(request_id) = params.get("requestId").and_then(Value::as_str) else {
        return;
    };
    let req_obj = params.get("request").cloned().unwrap_or_else(|| json!({}));
    let req_url = req_obj
        .get("url")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let req_method = req_obj
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or("GET");

    if req_url == "about:blank" {
        cdp.send_detached(
            "Fetch.continueRequest",
            json!({ "requestId": request_id }),
            Some(session_id),
        );
        return;
    }

    let fail_req = |kind: DenialKind, reason: String| {
        network_ring
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record_blocked(request_id, req_method, req_url, &reason, now_ms());
        *last_blocked.lock().unwrap_or_else(|e| e.into_inner()) = Some((kind, reason));
        cdp.send_detached(
            "Fetch.failRequest",
            json!({
                "requestId": request_id,
                "errorReason": "BlockedByClient",
            }),
            Some(session_id),
        );
    };

    let Ok(parsed) = Url::parse(req_url) else {
        fail_req(
            DenialKind::RiskGateDenied,
            format!("malformed URL '{req_url}'"),
        );
        return;
    };

    let scheme = parsed.scheme();
    // Hard-block all non-HTTP(S) / non-in-scope-WS protocols (`file://`, `ftp://`, `chrome://`, `chrome-extension://`, `view-source:`, `data:`, etc.)!
    if !matches!(scheme, "http" | "https" | "ws" | "wss") {
        fail_req(
            DenialKind::RiskGateDenied,
            format!("protocol '{scheme}://' is hard-blocked"),
        );
        return;
    }

    let Some(host) = parsed.host_str() else {
        fail_req(DenialKind::RiskGateDenied, "missing URL host".into());
        return;
    };
    let port = parsed.port_or_known_default();
    let eff_port = port.unwrap_or(if scheme == "https" { 443 } else { 80 });
    if let Err(err) = crate::oob_daemon::check_not_self_oob_target(host, eff_port, &[]) {
        fail_req(DenialKind::RiskGateDenied, err.to_string());
        return;
    }

    let Ok(state) = store.read_arc() else {
        fail_req(
            DenialKind::RiskGateDenied,
            "failed to read Case state".into(),
        );
        return;
    };

    if let Some(rule) = state.policy.denied_by(host, parsed.path()) {
        fail_req(
            DenialKind::HardDenyRule,
            format!("denied by operator ban rule '{}'", rule.id),
        );
        return;
    }
    if let Some(hold) = state.policy.held_by(host, parsed.path()) {
        fail_req(
            DenialKind::PendingChatHold,
            crate::broker::pending_chat_hold_error(hold).to_string(),
        );
        return;
    }
    if !state.is_network_in_scope(host, port) {
        let fetch_on = fetch_interception_active.load(std::sync::atomic::Ordering::Acquire);
        let allowed_ephemeral = fetch_on
            && ephemeral_poc
                .read()
                .ok()
                .and_then(|g| g.clone())
                .is_some_and(|reg| reg.allows_browser_url(&parsed, true));
        if !allowed_ephemeral {
            fail_req(
                DenialKind::OutOfScope,
                format!("host '{host}' is outside authorized Case Scope"),
            );
            return;
        }
    }

    // Record outgoing request in ring even when the browser doesn't emit a separate Network event.
    let existing_hdrs = json_headers_to_btreemap(req_obj.get("headers"));
    let post_data = req_obj
        .get("postData")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let rtype = params
        .get("resourceType")
        .and_then(Value::as_str)
        .unwrap_or("Other");

    // `#89` Strictly Origin-Scoped Header Injection: NEVER inject onto cross-origin subresources or redirects!
    let mut injected_any = false;
    let mut final_headers = existing_hdrs.clone();
    if matches!(scheme, "http" | "https")
        && let Some(req_origin) = normalize_origin_entry(req_url)
        && let Ok(pguard) = origin_pinned_headers.read()
        && let Some(pinned_map) = pguard.get(&req_origin)
    {
        for (pk, pv) in pinned_map {
            let has_key = final_headers.keys().any(|ek| ek.eq_ignore_ascii_case(pk));
            if !has_key {
                final_headers.insert(pk.clone(), pv.clone());
                injected_any = true;
            } else if pk.eq_ignore_ascii_case("Cookie") {
                // Merge non-overlapping cookies for the pinned origin.
                if let Some(existing_key) = final_headers
                    .keys()
                    .find(|ek| ek.eq_ignore_ascii_case("Cookie"))
                    .cloned()
                    && let Some(cur_val) = final_headers.get_mut(&existing_key)
                    && !cur_val.contains(pv.as_str())
                {
                    cur_val.push_str("; ");
                    cur_val.push_str(pv);
                    injected_any = true;
                }
            }
        }
    }

    network_ring
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .record_request(
            request_id,
            req_method,
            req_url,
            final_headers.clone(),
            post_data,
            rtype,
            now_ms(),
        );

    if injected_any {
        let cdp_hdrs: Vec<Value> = final_headers
            .into_iter()
            .map(|(name, value)| json!({ "name": name, "value": value }))
            .collect();
        cdp.send_detached(
            "Fetch.continueRequest",
            json!({
                "requestId": request_id,
                "headers": cdp_hdrs,
            }),
            Some(session_id),
        );
    } else {
        cdp.send_detached(
            "Fetch.continueRequest",
            json!({ "requestId": request_id }),
            Some(session_id),
        );
    }
}

fn json_headers_to_btreemap(val: Option<&Value>) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    match val {
        Some(Value::Object(obj)) => {
            for (k, v) in obj {
                if let Some(s) = v.as_str() {
                    map.insert(k.clone(), s.to_string());
                }
            }
        }
        Some(Value::Array(arr)) => {
            for item in arr {
                if let (Some(k), Some(v)) = (
                    item.get("name").and_then(Value::as_str),
                    item.get("value").and_then(Value::as_str),
                ) {
                    map.insert(k.to_string(), v.to_string());
                }
            }
        }
        _ => {}
    }
    map
}

fn is_cookie_domain_in_scope(state: &CaseState, clean_dom: &str) -> bool {
    if clean_dom.is_empty() {
        return false;
    }
    for port in [None, Some(80), Some(443)] {
        if state.is_network_in_scope(clean_dom, port) {
            return true;
        }
    }
    for t in state.targets.values() {
        if let Some(h) = t.primary_host() {
            let h_lc = h.to_ascii_lowercase();
            let d_lc = clean_dom.to_ascii_lowercase();
            if h_lc == d_lc || h_lc.ends_with(&format!(".{d_lc}")) {
                return true;
            }
        }
    }
    false
}

fn resolve_all_in_scope_origins_for_cookie_domain(
    state: &CaseState,
    clean_dom: &str,
    is_domain_cookie: bool,
    secure: bool,
    page_origin: Option<&str>,
    page_host: Option<&str>,
) -> Vec<String> {
    if clean_dom.is_empty() {
        return Vec::new();
    }
    if !is_domain_cookie {
        return resolve_in_scope_origin_for_cookie_domain(
            state,
            clean_dom,
            secure,
            page_origin,
            page_host,
        )
        .into_iter()
        .collect();
    }
    let mut matched = Vec::new();
    let suffix = format!(".{clean_dom}");
    let mut push_if_match = |orig: &str| {
        let Some(norm) = normalize_origin_entry(orig) else {
            return;
        };
        if let Ok(parsed) = Url::parse(&norm)
            && (!secure || parsed.scheme().eq_ignore_ascii_case("https"))
            && let Some(h) = parsed.host_str()
        {
            let h_lc = h.to_ascii_lowercase();
            if (h_lc == clean_dom || h_lc.ends_with(&suffix))
                && state.is_network_in_scope(&h_lc, parsed.port_or_known_default())
                && !matched.contains(&norm)
            {
                matched.push(norm);
            }
        }
    };
    if let (Some(orig), Some(_)) = (page_origin, page_host) {
        push_if_match(orig);
    }
    for t in state.targets.values() {
        if let holmes_kernel::TargetSpec::WebOrigin { origin, .. } = t {
            push_if_match(origin);
        }
    }
    if matched.is_empty()
        && let Some(fallback) = resolve_in_scope_origin_for_cookie_domain(
            state,
            clean_dom,
            secure,
            page_origin,
            page_host,
        )
    {
        matched.push(fallback);
    }
    matched
}

fn resolve_in_scope_origin_for_cookie_domain(
    state: &CaseState,
    clean_dom: &str,
    secure: bool,
    page_origin: Option<&str>,
    page_host: Option<&str>,
) -> Option<String> {
    if clean_dom.is_empty() {
        return None;
    }
    if let (Some(orig), Some(ph)) = (page_origin, page_host)
        && (ph == clean_dom || ph.ends_with(&format!(".{clean_dom}")))
        && let Ok(parsed) = Url::parse(orig)
        && state.is_network_in_scope(ph, parsed.port_or_known_default())
    {
        return Some(orig.to_string());
    }
    for t in state.targets.values() {
        if let holmes_kernel::TargetSpec::WebOrigin { origin, .. } = t
            && let Some(norm) = normalize_origin_entry(origin)
            && let Ok(parsed) = Url::parse(&norm)
            && let Some(th) = parsed.host_str()
        {
            let th_lc = th.to_ascii_lowercase();
            if th_lc == clean_dom || th_lc.ends_with(&format!(".{clean_dom}")) {
                return Some(norm);
            }
        }
    }
    let default_scheme = if secure { "https" } else { "http" };
    let candidate = format!("{default_scheme}://{clean_dom}");
    let parsed = Url::parse(&candidate).ok()?;
    state
        .is_network_in_scope(clean_dom, parsed.port_or_known_default())
        .then_some(candidate)
}

fn is_auth_like_cookie(name: &str, value: &str, page_url: &str) -> bool {
    let lc = name.to_ascii_lowercase();
    if matches!(
        lc.as_str(),
        "_ga"
            | "_gid"
            | "_gat"
            | "csrftoken"
            | "xsrf-token"
            | "_csrf"
            | "lang"
            | "locale"
            | "theme"
    ) {
        return false;
    }
    if value.split('.').count() == 3 && value.starts_with("eyJ") {
        return true;
    }
    let url_lc = page_url.to_ascii_lowercase();
    let on_blank_or_login = url_lc.is_empty()
        || url_lc == "about:blank"
        || url_lc.ends_with("/login")
        || url_lc.contains("/signin");
    if [
        "sess", "sid", "token", "jwt", "sso", "auth", "ticket", "remember",
    ]
    .iter()
    .any(|k| lc.contains(k))
    {
        // Even on post-login SPA pages whose URL stays `/`, explicit `sid`/`token`/`auth` cookies
        // set by login XHR (e.g. `holmes_sid=sid_alice_777`) represent real sessions!
        return !on_blank_or_login || value.len() >= 8;
    }
    false
}

fn build_jev_node_fill_js(node_id: u64, text: &str) -> String {
    let text_json = serde_json::to_string(text).unwrap_or_else(|_| "\"\"".into());
    format!(
        r#"(() => {{
  const el = window.__jevFast && window.__jevFast.nodes && window.__jevFast.nodes.get({node_id});
  if (!el || !el.isConnected) return {{ ok: false, error: 'stale JEV node' }};
  if (el.scrollIntoView) el.scrollIntoView({{ block: 'center' }});
  if (el.focus) el.focus();
  if (el.isContentEditable) {{
    el.innerText = {text_json};
  }} else {{
    const proto = el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
    const desc = Object.getOwnPropertyDescriptor(proto, 'value');
    if (desc && desc.set) desc.set.call(el, {text_json});
    else el.value = {text_json};
  }}
  el.dispatchEvent(new Event('input', {{ bubbles: true }}));
  el.dispatchEvent(new Event('change', {{ bubbles: true }}));
  return {{ ok: true }};
}})()"#
    )
}

fn build_jev_node_select_js(node_id: u64, value: &str) -> String {
    let val_json = serde_json::to_string(value).unwrap_or_else(|_| "\"\"".into());
    format!(
        r#"(() => {{
  const el = window.__jevFast && window.__jevFast.nodes && window.__jevFast.nodes.get({node_id});
  if (!el || !el.isConnected) return {{ ok: false }};
  el.value = {val_json};
  el.dispatchEvent(new Event('input', {{ bubbles: true }}));
  el.dispatchEvent(new Event('change', {{ bubbles: true }}));
  return {{ ok: true }};
}})()"#
    )
}

fn build_jev_node_click_js(node_id: u64) -> String {
    format!(
        r#"(() => {{
  const el = window.__jevFast && window.__jevFast.nodes && window.__jevFast.nodes.get({node_id});
  if (!el || !el.isConnected) return {{ ok: false, error: 'stale JEV node' }};
  if (el.scrollIntoView) el.scrollIntoView({{ block: 'center' }});
  const r = el.getBoundingClientRect();
  if (el.focus) el.focus();
  el.click();
  return {{ ok: true, clicked_dom: true, x: r.x + r.width / 2, y: r.y + r.height / 2 }};
}})()"#
    )
}

fn origin_to_deterministic_slug(origin: &str) -> String {
    let mut out = String::with_capacity(origin.len());
    let mut last_underscore = true;
    for c in origin.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
            last_underscore = false;
        } else if !last_underscore {
            out.push('_');
            last_underscore = true;
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        "origin".to_string()
    } else {
        trimmed.to_string()
    }
}

fn is_tracking_noise_cookie_name(name: &str) -> bool {
    let lc = name.trim().to_ascii_lowercase();
    lc.starts_with("_ga")
        || lc.starts_with("_gid")
        || lc.starts_with("_gat")
        || lc == "_fbp"
        || lc.starts_with("_gcl")
        || lc.starts_with("utm_")
        || lc.starts_with("_hj")
}

fn normalize_auth_material_fingerprint(
    cookie_str: Option<&str>,
    bearer_raw: Option<&str>,
    page_url: &str,
) -> (Option<String>, BTreeSet<String>) {
    let norm_bearer = bearer_raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            s.strip_prefix("Bearer ")
                .or_else(|| s.strip_prefix("bearer "))
                .unwrap_or(s)
                .trim()
                .to_string()
        })
        .filter(|s| !s.is_empty());

    let mut auth_like = BTreeSet::new();
    let mut non_tracking = BTreeSet::new();
    if let Some(raw) = cookie_str {
        for part in raw.split(';') {
            let trimmed = part.trim();
            let Some((k, v)) = trimmed.split_once('=') else {
                continue;
            };
            let ck = k.trim();
            let cv = v.trim();
            if ck.is_empty() || cv.is_empty() {
                continue;
            }
            let pair = format!("{ck}={cv}");
            if is_auth_like_cookie(ck, cv, page_url) {
                auth_like.insert(pair.clone());
            }
            if !is_tracking_noise_cookie_name(ck) {
                non_tracking.insert(pair);
            }
        }
    }
    let chosen_cookies = if !auth_like.is_empty() {
        auth_like
    } else if norm_bearer.is_none() {
        non_tracking
    } else {
        BTreeSet::new()
    };
    (norm_bearer, chosen_cookies)
}

fn merge_cookie_header_strings(existing: Option<&str>, incoming: &str) -> String {
    let mut ordered_names: Vec<String> = Vec::new();
    let mut values: BTreeMap<String, String> = BTreeMap::new();
    let mut ingest = |raw: &str| {
        for part in raw.split(';') {
            let trimmed = part.trim();
            let Some((k, v)) = trimmed.split_once('=') else {
                continue;
            };
            let ck = k.trim();
            let cv = v.trim();
            if ck.is_empty() || cv.is_empty() {
                continue;
            }
            if !values.contains_key(ck) {
                ordered_names.push(ck.to_string());
            }
            values.insert(ck.to_string(), cv.to_string());
        }
    };
    if let Some(ex) = existing.map(str::trim).filter(|s| !s.is_empty()) {
        ingest(ex);
    }
    ingest(incoming);
    ordered_names
        .into_iter()
        .filter_map(|name| values.remove(&name).map(|val| format!("{name}={val}")))
        .collect::<Vec<_>>()
        .join("; ")
}

fn is_default_worker_browser_slot(clean_slot: &str) -> bool {
    clean_slot == "worker"
        || clean_slot.starts_with("worker_")
        || clean_slot.starts_with("worker-")
}

fn is_secondary_worker_browser_slot(clean_slot: &str) -> bool {
    is_default_worker_browser_slot(clean_slot)
        && (clean_slot.ends_with("-b") || clean_slot.ends_with("_b"))
}

/// Deterministic 3-layer browser-to-Vault synchronization (`D0` / `Wave 0 C2` / `v4.6.9`):
/// 1. When `pinned_role` references an existing Case Vault profile, refreshes its credentials
///    in-place while preserving 100% of existing metadata (`id`, `role`, `role_tier`,
///    `tenant_hint`, `allowed_origins`, `notes`) — minting ZERO `browser_worker-*` clones and
///    ZERO new `auth_session` primitives (`credential_epoch` stays invariant).
/// 2. When `pinned_role` is `None`, deduplicates against existing active profiles on
///    `primary_origin` by normalized auth material (`Authorization` / auth-significant cookies).
/// 3. For genuinely new browser-captured sessions, unifies default `worker-*` slots into
///    `browser_auto_<primary_origin_slug>` (and authenticated `-b` secondary slots into
///    `browser_auto_b_<primary_origin_slug>`), skipping unauthenticated anonymous worker-slot
///    cookie jars (`!has_auth_signal`) so pre-login tracking/CSRF tabs never pollute the Vault.
#[allow(clippy::too_many_arguments)]
pub fn sync_browser_captures_to_case_vault(
    store: &CaseStore,
    slot_name: &str,
    actor: ActorRole,
    actor_id: &str,
    pinned_role: Option<&str>,
    page_url: &str,
    page_origin: Option<&str>,
    cookies_by_origin: &BTreeMap<String, Vec<String>>,
    bearer_by_origin: &BTreeMap<String, String>,
    has_auth_signal: bool,
    evidence_hashes: &BTreeSet<String>,
) -> Result<Option<String>> {
    sync_browser_captures_to_case_vault_with_domains(
        store,
        slot_name,
        actor,
        actor_id,
        pinned_role,
        page_url,
        page_origin,
        cookies_by_origin,
        bearer_by_origin,
        has_auth_signal,
        evidence_hashes,
        &BTreeSet::new(),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn sync_browser_captures_to_case_vault_with_domains(
    store: &CaseStore,
    slot_name: &str,
    actor: ActorRole,
    actor_id: &str,
    pinned_role: Option<&str>,
    page_url: &str,
    page_origin: Option<&str>,
    cookies_by_origin: &BTreeMap<String, Vec<String>>,
    bearer_by_origin: &BTreeMap<String, String>,
    has_auth_signal: bool,
    evidence_hashes: &BTreeSet<String>,
    captured_cookie_domains: &BTreeSet<String>,
) -> Result<Option<String>> {
    if cookies_by_origin.is_empty() && bearer_by_origin.is_empty() {
        return Ok(None);
    }
    let state = store.read_arc()?;

    let clean_slot: String = slot_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-') {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    let clean_slot = if clean_slot.is_empty() {
        "operator".to_string()
    } else {
        clean_slot
    };

    let mut all_origins: BTreeSet<String> = cookies_by_origin.keys().cloned().collect();
    all_origins.extend(bearer_by_origin.keys().cloned());

    // `N-D` + `N-3`: Prefer `page_origin` deterministically whenever it belongs to `all_origins`
    // or matches an in-focus registered `WebOrigin` target; otherwise fall back to the first
    // in-focus origin in `all_origins` (then BTree-first), so leaving a tab on a 3rd-party IdP/logout
    // page never misnames `browser_auto_<slug>`.
    let page_origin_is_owned = page_origin.is_some_and(|po| {
        all_origins.contains(po)
            || (!state.is_target_str_out_of_focus(po)
                && state.targets.values().any(|t| {
                    matches!(
                        t,
                        holmes_kernel::TargetSpec::WebOrigin { origin, .. }
                            if normalize_origin_entry(origin).as_deref() == Some(po)
                    )
                }))
    });
    let primary_origin = if page_origin_is_owned {
        page_origin.unwrap().to_string()
    } else {
        all_origins
            .iter()
            .find(|orig| !state.is_target_str_out_of_focus(orig))
            .or_else(|| all_origins.iter().next())
            .cloned()
            .unwrap()
    };

    let existing_entries = ensure_case_vault_synced(store)?;

    // Layer 1 (`N-B`, `N-C`): Pinned existing Vault role -> full-entry in-place refresh, zero new primitive!
    if let Some(pinned) = pinned_role
        .map(str::trim)
        .filter(|r| !r.is_empty() && !matches!(r.to_ascii_lowercase().as_str(), "none" | "anon"))
        && let Some(prev_val) = find_vault_profile_by_name(&existing_entries, pinned)
        && let Some(prev_obj) = prev_val.as_object()
    {
        let mut updated_obj = prev_obj.clone();
        let existing_id = updated_obj
            .get("id")
            .and_then(Value::as_str)
            .or_else(|| updated_obj.get("role").and_then(Value::as_str))
            .unwrap_or(pinned)
            .to_string();
        let prev_allowed: Vec<String> = updated_obj
            .get("allowed_origins")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .filter_map(normalize_origin_entry)
                    .collect()
            })
            .unwrap_or_default();
        let refresh_origin = if prev_allowed.is_empty() || prev_allowed.contains(&primary_origin) {
            Some(primary_origin.clone())
        } else {
            prev_allowed
                .iter()
                .find(|ao| all_origins.contains(*ao))
                .cloned()
        };
        let Some(ref_orig) = refresh_origin else {
            return Ok(Some(existing_id));
        };

        let cookie_str = cookies_by_origin.get(&ref_orig).map(|v| v.join("; "));
        let bearer_raw = bearer_by_origin.get(&ref_orig).cloned();
        if cookie_str.is_none() && bearer_raw.is_none() {
            return Ok(Some(existing_id));
        }

        let mut hdr_map = updated_obj
            .get("headers")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        if let Some(ref cs) = cookie_str
            && !cs.is_empty()
        {
            let existing_cookie = hdr_map
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("cookie"))
                .and_then(|(_, v)| v.as_str())
                .map(ToOwned::to_owned)
                .or_else(|| {
                    updated_obj
                        .get("cookies")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned)
                })
                .or_else(|| {
                    if updated_obj
                        .get("header_name")
                        .and_then(Value::as_str)
                        .is_some_and(|hn| hn.eq_ignore_ascii_case("cookie"))
                    {
                        updated_obj
                            .get("header_value")
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned)
                    } else {
                        None
                    }
                });
            let merged_cs = merge_cookie_header_strings(existing_cookie.as_deref(), cs);
            updated_obj.insert("cookies".into(), json!(merged_cs));
            let cookie_hdr_key = hdr_map
                .keys()
                .find(|k| k.eq_ignore_ascii_case("cookie"))
                .cloned()
                .unwrap_or_else(|| "Cookie".to_string());
            hdr_map.insert(cookie_hdr_key, json!(merged_cs));
            if updated_obj
                .get("header_name")
                .and_then(Value::as_str)
                .is_some_and(|hn| hn.eq_ignore_ascii_case("cookie"))
            {
                updated_obj.insert("header_value".into(), json!(merged_cs));
            }
        }
        if let Some(ref tok) = bearer_raw {
            let auth_val = if tok.starts_with("Bearer ") || tok.starts_with("bearer ") {
                tok.clone()
            } else {
                format!("Bearer {tok}")
            };
            updated_obj.insert("bearer".into(), json!(tok));
            hdr_map.insert("Authorization".into(), json!(auth_val.clone()));
            if updated_obj
                .get("header_name")
                .and_then(Value::as_str)
                .is_some_and(|hn| hn.eq_ignore_ascii_case("authorization"))
            {
                updated_obj.insert("header_value".into(), json!(auth_val));
            }
        }
        if !hdr_map.is_empty() {
            updated_obj.insert("headers".into(), Value::Object(hdr_map));
        }
        updated_obj.insert("status".into(), json!("active"));
        if has_auth_signal {
            updated_obj.insert("verified".into(), json!(true));
        }
        if !captured_cookie_domains.is_empty() {
            let mut merged_domains: Vec<String> = updated_obj
                .get("cookie_domains")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(ToOwned::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            for cd in captured_cookie_domains {
                if !merged_domains.contains(cd) {
                    merged_domains.push(cd.clone());
                }
            }
            updated_obj.insert(
                "cookie_domains".into(),
                Value::Array(merged_domains.into_iter().map(Value::String).collect()),
            );
        }
        let recomputed_ts = crate::vault_structure::describe_vault_entry_structure(&updated_obj);
        updated_obj.insert("token_structure".into(), Value::String(recomputed_ts));

        let raw_json = serde_json::to_string(&Value::Array(vec![Value::Object(updated_obj)]))?;
        persist_case_vault_and_projection(store, &raw_json, false)?;
        return Ok(Some(existing_id));
    }

    // Layer 2: Unpinned slot -> deduplicate against existing active profiles on `primary_origin`.
    let primary_cookie_str = cookies_by_origin.get(&primary_origin).map(|v| v.join("; "));
    let primary_bearer_raw = bearer_by_origin.get(&primary_origin).cloned();
    let (inc_bearer, inc_cookies) = normalize_auth_material_fingerprint(
        primary_cookie_str.as_deref(),
        primary_bearer_raw.as_deref(),
        page_url,
    );
    if inc_bearer.is_some() || !inc_cookies.is_empty() {
        let already_in_vault = existing_entries.iter().any(|entry| {
            let Some(obj) = entry.as_object() else {
                return false;
            };
            if obj
                .get("status")
                .and_then(Value::as_str)
                .is_some_and(|st| st.eq_ignore_ascii_case("expired"))
            {
                return false;
            }
            let allowed: Vec<String> = obj
                .get("allowed_origins")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .filter_map(normalize_origin_entry)
                        .collect()
                })
                .unwrap_or_default();
            if !allowed.is_empty() && !allowed.contains(&primary_origin) {
                return false;
            }
            let hdrs = extract_profile_headers(entry);
            let ex_cookie = hdrs
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("cookie"))
                .map(|(_, v)| v.as_str())
                .or_else(|| obj.get("cookies").and_then(Value::as_str));
            let ex_auth = hdrs
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                .map(|(_, v)| v.as_str())
                .or_else(|| obj.get("bearer").and_then(Value::as_str));
            let (ex_bearer, ex_cookies) =
                normalize_auth_material_fingerprint(ex_cookie, ex_auth, page_url);
            match (&inc_bearer, &ex_bearer) {
                (Some(ib), Some(eb)) => {
                    ib == eb && (inc_cookies.is_empty() || inc_cookies == ex_cookies)
                }
                (None, None) => !inc_cookies.is_empty() && inc_cookies == ex_cookies,
                _ => false,
            }
        });
        if already_in_vault {
            return Ok(None);
        }
    }

    // Layer 3: Genuinely new browser session -> deterministic origin-scoped naming for `worker-*` slots.
    let is_worker_slot = is_default_worker_browser_slot(&clean_slot);
    let is_secondary_worker_slot = is_secondary_worker_browser_slot(&clean_slot);
    // Never pollute `vault/auth_profiles.json` with unauthenticated anonymous cookies (`csrfToken` /
    // tracking IDs) from ephemeral worker slots (including `-b` secondary slots) when no real auth
    // signal was captured (`v4.6.9`).
    if is_worker_slot && !has_auth_signal {
        return Ok(None);
    }
    let primary_origin_slug = origin_to_deterministic_slug(&primary_origin);
    let primary_profile_id = if is_secondary_worker_slot {
        format!("browser_auto_b_{primary_origin_slug}")
    } else if is_worker_slot {
        format!("browser_auto_{primary_origin_slug}")
    } else {
        format!("browser_{clean_slot}")
    };

    let mut vault_entries = Vec::new();
    let origins_to_emit: BTreeSet<String> = if all_origins.contains(&primary_origin) {
        all_origins.clone()
    } else {
        let mut s = all_origins.clone();
        s.insert(primary_origin.clone());
        s
    };

    let cookie_domains_vec: Vec<Value> = captured_cookie_domains
        .iter()
        .cloned()
        .map(Value::String)
        .collect();

    for orig in &origins_to_emit {
        let cookie_str = cookies_by_origin.get(orig).map(|v| v.join("; "));
        let bearer_raw = bearer_by_origin.get(orig).cloned();
        if cookie_str.is_none() && bearer_raw.is_none() {
            continue;
        }
        let is_primary = orig == &primary_origin;
        let slug = origin_to_deterministic_slug(orig);
        let prof_id = if is_primary {
            primary_profile_id.clone()
        } else if is_secondary_worker_slot {
            format!("browser_auto_b_{slug}")
        } else if is_worker_slot {
            format!("browser_auto_{slug}")
        } else {
            format!("browser_{clean_slot}_{slug}")
        };

        let mut hdr_map = serde_json::Map::new();
        if let Some(ref cs) = cookie_str
            && !cs.is_empty()
        {
            hdr_map.insert("Cookie".into(), json!(cs));
        }
        if let Some(ref tok) = bearer_raw {
            let auth_val = if tok.starts_with("Bearer ") || tok.starts_with("bearer ") {
                tok.clone()
            } else {
                format!("Bearer {tok}")
            };
            hdr_map.insert("Authorization".into(), json!(auth_val));
        }

        let mut entry = json!({
            "id": prof_id,
            "role": prof_id,
            "allowed_origins": [orig],
            "cookies": cookie_str,
            "bearer": bearer_raw,
            "headers": hdr_map,
            "status": "active",
            "verified": has_auth_signal,
            "notes": format!("Synced from native CDP browser slot '{slot_name}'"),
        });
        if !cookie_domains_vec.is_empty()
            && let Some(m) = entry.as_object_mut()
        {
            m.insert("cookie_domains".into(), Value::Array(cookie_domains_vec.clone()));
        }
        vault_entries.push(entry);
    }

    if vault_entries.is_empty() {
        return Ok(None);
    }

    let raw_json = serde_json::to_string(&Value::Array(vault_entries))?;
    persist_case_vault_and_projection(store, &raw_json, false)?;

    // Mint `verified: true` `auth_session` primitive ONLY when genuine session/JWT material exists (#35.2).
    if has_auth_signal {
        let mut hashes = evidence_hashes.clone();
        if hashes.is_empty()
            && let Ok(meta) = store.store_artifact(
                ActorRole::Runtime,
                "browser-vault-sync",
                "application/json",
                format!("browser_session_sync:{slot_name}"),
                serde_json::to_vec_pretty(&json!({
                    "slot": slot_name,
                    "profile": primary_profile_id,
                    "origin": primary_origin,
                    "synced_at_ms": now_ms(),
                }))?
                .as_slice(),
            )
        {
            hashes.insert(meta.hash);
        }

        if !hashes.is_empty() {
            let auth_fp_12hex = {
                let mut fp_hasher = blake3::Hasher::new();
                fp_hasher.update(b"holmes-browser-auth-fp:v1:");
                if let Some(ref b) = inc_bearer {
                    fp_hasher.update(b"bearer:");
                    fp_hasher.update(b.as_bytes());
                }
                fp_hasher.update(b"|cookies:");
                for kv in &inc_cookies {
                    fp_hasher.update(kv.as_bytes());
                    fp_hasher.update(b";");
                }
                fp_hasher.finalize().to_hex()[..12].to_string()
            };
            let fp_cond = format!("auth_fp:{auth_fp_12hex}");
            // `M2`: Identity follows the Vault profile! An unpinned default `worker-*` slot
            // refreshes `browser_auto_<primary_origin_slug>` in place, so its corresponding
            // `prim-browser-session-auto-<primary_origin_slug>` primitive updates `auth_fp:<12hex>`
            // in place on cookie/JWT/CSRF rotation rather than minting `-fp-*` clones that would
            // falsely trigger `origin_has_multi_role_capability` on a single-account target.
            let prim_id = if is_secondary_worker_slot {
                format!("prim-browser-session-auto-b-{primary_origin_slug}")
            } else if is_worker_slot {
                format!("prim-browser-session-auto-{primary_origin_slug}")
            } else {
                format!("prim-browser-session-{clean_slot}")
            };
            let prim_target = if is_worker_slot {
                primary_origin.clone()
            } else if all_origins.len() > 1 {
                "*".to_string()
            } else {
                primary_origin.clone()
            };
            let _ = store.record_primitive(
                actor,
                actor_id,
                Primitive {
                    id: prim_id,
                    kind: "auth_session".into(),
                    target: prim_target,
                    summary: format!(
                        "Verified browser session synced from slot `{slot_name}` into Vault role `{primary_profile_id}` pinned to `{primary_origin}`."
                    ),
                    conditions: vec![fp_cond],
                    artifact_hashes: hashes,
                    reusable_tool_id: None,
                    verified: true,
                    recorded_at_revision: 0,
                    ..Primitive::default()
                },
            );
        }
    }

    Ok(Some(primary_profile_id))
}

pub(crate) fn needs_async_iife_wrap(err_msg: &str) -> bool {
    err_msg.contains("await is only valid in async functions")
        || err_msg.contains("Illegal return statement")
}

pub(crate) fn looks_like_statement_block(expr: &str) -> bool {
    let trimmed = expr.trim();
    trimmed.contains(';')
        || trimmed.starts_with("return ")
        || trimmed.starts_with("return\t")
        || trimmed.starts_with("return\n")
        || trimmed.starts_with("return;")
        || trimmed.contains(" return ")
        || trimmed.contains("\nreturn ")
        || trimmed.contains("{return ")
        || trimmed.contains(";return ")
        || trimmed.starts_with("const ")
        || trimmed.starts_with("let ")
        || trimmed.starts_with("var ")
}

pub(crate) fn wrap_js_in_async_iife(expr: &str) -> String {
    if looks_like_statement_block(expr) {
        format!("(async () => {{\n{expr}\n}})()")
    } else {
        format!("(async () => (\n{expr}\n))()")
    }
}
