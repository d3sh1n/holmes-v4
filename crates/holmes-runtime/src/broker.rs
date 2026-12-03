//! Unified `RuntimeBroker`: the single execution gateway used by `holmes-agent`
//! and `holmes-server`. Automatically captures immutable BLAKE3 artifacts,
//! enforces Risk Gate #1 (`BoundaryPolicy` + `ApprovalHub`), serializes
//! stateful target slots, enforces per-host rate limits, supports Gen-4 tool
//! crystallization, and runs multi-domain Truth Gate #2 verifications.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::stream::{FuturesUnordered, StreamExt};
use holmes_kernel::{
    ActorRole, ApprovalDecision, ApprovalRequest, ApprovalStatus, ArtifactMeta,
    CaseOperationalState, CaseState, CaseStore, CrystallizedTool, EndpointObservation,
    EndpointSignal, Event, ExecutionRecord, ExecutionStatus, FindingStatus, RiskActionClass,
    RiskTier, SandboxMode, TargetSpec, VerificationOutcome, VerificationReceipt, VerificationSpec,
    endpoint_path_template, endpoint_vector,
};
use regex::Regex;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use url::Url;
use uuid::Uuid;

use crate::approval::ApprovalHub;
use crate::proxy::EgressProxy;
use crate::sandbox::{
    CommandSpec, DockerSandbox, LocalWorkspaceSandbox, open_nofollow_read, resolve_jailed_path,
    write_nofollow_file,
};
use crate::{Result, RuntimeError, RuntimeEvent, now_ms};

const DEFAULT_APPROVAL_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_READ_BYTES: usize = 512 * 1024;
const MAX_HTTP_CAPTURE_BYTES: usize = 2 * 1024 * 1024;
/// Bounded streaming capture allowance for `GET *.js`/`*.mjs` frontend bundles so modern
/// Webpack/Next.js dev bundles (where `node_modules/` precedes app modules) are not truncated
/// right before `./pages/` and `./utils/` (`#86`, `#87`), while all other HTTP responses stay at 2 MiB.
const MAX_JS_BUNDLE_CAPTURE_BYTES: usize = 8 * 1024 * 1024;
const MAX_SEARCH_FILE_BYTES: u64 = 2 * 1024 * 1024;
const MAX_REDIRECT_HOPS: usize = 5;
const MAX_SEARCH_HITS_PER_LINE: usize = 6;
const SEARCH_SNIPPET_RADIUS_CHARS: usize = 120;
/// Requests one `http_batch` call may carry, and how many may be in flight at once.
pub const MAX_HTTP_BATCH_ITEMS: usize = 64;
pub const MAX_HTTP_BATCH_CONCURRENCY: usize = 8;
/// Receipt lines one script execution may contribute to the endpoint ledger.
const MAX_SCRIPT_RECEIPTS_PER_EXEC: usize = 500;
/// Bytes of one script's receipt file read per harvest.
const MAX_SCRIPT_RECEIPT_BYTES: u64 = 1024 * 1024;
/// Workspace file `tools/holmes_http.py` appends one JSON line per request to.
pub const SCRIPT_RECEIPTS_ENV: &str = "HOLMES_HTTP_RECEIPTS";
/// Media type of harvested script receipts: self-reported evidence, never proof.
pub const SCRIPT_RECEIPT_MEDIA_TYPE: &str = "application/vnd.holmes.script-receipt+jsonl";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ShellExecRequest {
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub stdin: Option<String>,
    #[serde(default = "default_shell_timeout")]
    pub timeout_secs: u64,
    #[serde(default = "default_shell_risk")]
    pub action_class: RiskActionClass,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub intent_id: Option<String>,
    #[serde(default)]
    pub session_slot: Option<String>,
}

fn default_shell_timeout() -> u64 {
    60
}

fn default_shell_risk() -> RiskActionClass {
    RiskActionClass::LocalAnalysis
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ShellExecResponse {
    pub execution_id: String,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub stdout_preview: String,
    pub stderr_preview: String,
    pub artifact_hash: String,
    pub duration_ms: u64,
    /// Requests a script self-reported through `tools/holmes_http.py` that the broker
    /// folded into the endpoint ledger as self-reported evidence.
    #[serde(default)]
    pub receipts_harvested: usize,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct HttpProbeRequest {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    #[serde(default)]
    pub intent_id: Option<String>,
    #[serde(default)]
    pub session_slot: Option<String>,
    /// When true, safely follow up to 5 HTTP 3xx redirects while re-checking Case
    /// network scope on EVERY hop (blocks out-of-scope redirect escapes).
    #[serde(default)]
    pub follow_redirects: bool,
    /// Identity the request runs as, for the endpoint coverage ledger: a credential-vault
    /// profile (`user_a`, ...), `none`, or `verifier`. Purely descriptive: credentials
    /// still come from `headers`.
    #[serde(default)]
    pub auth_role: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HttpProbeResponse {
    pub execution_id: String,
    pub status: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub final_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_location: Option<String>,
    pub headers: BTreeMap<String, String>,
    /// All `Set-Cookie` headers preserved verbatim in order (never collapsed by map keys).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub set_cookies: Vec<String>,
    #[serde(default)]
    pub is_binary: bool,
    pub body_preview: String,
    pub body_len: usize,
    pub artifact_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waf_warning: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub soft_404_hint: Option<String>,
}

/// One request's outcome inside an `http_batch`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HttpBatchItemOutcome {
    pub index: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub method: String,
    pub url: String,
    pub role: String,
    pub status: Option<u16>,
    pub signal: EndpointSignal,
    pub body_len: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct HttpBatchResponse {
    /// In request order.
    pub outcomes: Vec<HttpBatchItemOutcome>,
    pub sent: usize,
    /// Set when the batch stopped early (WAF / rate limit); later items were not sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped_early: Option<String>,
    pub duration_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileSearchHit {
    pub path: String,
    pub line: usize,
    pub text: String,
}

#[derive(Clone)]
pub struct RuntimeBroker {
    store: CaseStore,
    approvals: ApprovalHub,
    events: broadcast::Sender<RuntimeEvent>,
    http_client: reqwest::Client,
    host_last_req: Arc<Mutex<HashMap<String, Instant>>>,
    slot_locks: Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
    slot_cookies: Arc<Mutex<HashMap<String, BTreeMap<String, String>>>>,
    sms_real_phone_dispatches: Arc<Mutex<HashSet<String>>>,
    dns_overrides: Arc<Mutex<HashMap<String, Vec<IpAddr>>>>,
    fs_write_lock: Arc<Mutex<()>>,
    proxy: Arc<tokio::sync::Mutex<Option<EgressProxy>>>,
    approval_timeout: Duration,
}

impl RuntimeBroker {
    pub fn new(
        store: CaseStore,
        approvals: ApprovalHub,
        events: broadcast::Sender<RuntimeEvent>,
    ) -> Result<Self> {
        let http_client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .danger_accept_invalid_certs(true)
            .no_proxy()
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(30))
            .build()?;
        if store
            .workspace_dir()
            .parent()
            .is_some_and(|d| d.join("events.jsonl").is_file())
        {
            let _ = LocalWorkspaceSandbox::new(store.workspace_dir()).prepare();
        }
        let persisted_sms = load_persisted_sms_dispatches(store.directory());
        Ok(Self {
            store,
            approvals,
            events,
            http_client,
            host_last_req: Arc::new(Mutex::new(HashMap::new())),
            slot_locks: Arc::new(Mutex::new(HashMap::new())),
            slot_cookies: Arc::new(Mutex::new(HashMap::new())),
            sms_real_phone_dispatches: Arc::new(Mutex::new(persisted_sms)),
            dns_overrides: Arc::new(Mutex::new(HashMap::new())),
            fs_write_lock: Arc::new(Mutex::new(())),
            proxy: Arc::new(tokio::sync::Mutex::new(None)),
            approval_timeout: DEFAULT_APPROVAL_TIMEOUT,
        })
    }

    pub fn with_approval_timeout(mut self, timeout: Duration) -> Self {
        self.approval_timeout = timeout;
        self
    }

    /// Inject deterministic hostname -> IP resolution overrides (used by loopback security tests).
    pub fn set_dns_override(&self, host: &str, ips: Vec<IpAddr>) {
        if let Ok(mut g) = self.dns_overrides.lock() {
            g.insert(
                host.trim().trim_matches(['[', ']']).to_ascii_lowercase(),
                ips,
            );
        }
    }

    /// Validate an effective HTTP/HTTPS URL against Case Scope, operator bans, and DNS/private-IP
    /// SSRF guards (used by MCP `browser_replay` preflight as well as native runtime gates).
    pub async fn validate_effective_url_target(
        &self,
        state: &CaseState,
        url_str: &str,
    ) -> Result<Url> {
        let parsed = Url::parse(url_str.trim())
            .map_err(|e| RuntimeError::Denied(format!("invalid URL '{url_str}': {e}")))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(RuntimeError::Denied(
                "only http/https URLs are supported".into(),
            ));
        }
        let host = parsed
            .host_str()
            .ok_or_else(|| RuntimeError::Denied("URL is missing host".into()))?;
        let port = parsed.port_or_known_default();
        if let Some(rule) = state.policy.denied_by(host, parsed.path()) {
            return Err(operator_ban_error(rule));
        }
        if !state.is_network_in_scope(host, port) {
            return Err(RuntimeError::Denied(format!(
                "target '{host}' is outside authorized Case Scope"
            )));
        }
        let has_up = Self::effective_upstream_proxy_checked(state)?.is_some();
        let target_port = port.unwrap_or(if parsed.scheme() == "https" { 443 } else { 80 });
        let _ = resolve_and_validate_target_addrs(
            state,
            host,
            target_port,
            &self.dns_overrides,
            has_up,
        )
        .await?;
        Ok(parsed)
    }

    pub fn store(&self) -> &CaseStore {
        &self.store
    }

    pub fn approvals(&self) -> &ApprovalHub {
        &self.approvals
    }

    pub fn events(&self) -> &broadcast::Sender<RuntimeEvent> {
        &self.events
    }

    pub fn subscribe(&self) -> broadcast::Receiver<RuntimeEvent> {
        self.events.subscribe()
    }

    /// Fail-closed validation of `CaseState.policy.upstream_proxy` or `HOLMES_UPSTREAM_PROXY`.
    /// Never silently drops a malformed or unsupported proxy URL back to direct egress.
    pub fn effective_upstream_proxy_checked(state: &CaseState) -> Result<Option<String>> {
        let candidate = state.policy.normalized_upstream_proxy().or_else(|| {
            std::env::var("HOLMES_UPSTREAM_PROXY")
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|s| !s.is_empty())
                .map(|raw| {
                    if raw.contains("://") {
                        raw.trim_end_matches('/').to_string()
                    } else {
                        format!("http://{}", raw.trim_end_matches('/'))
                    }
                })
        });
        let Some(raw) = candidate else {
            return Ok(None);
        };
        let parsed = Url::parse(&raw).map_err(|e| {
            RuntimeError::Denied(format!(
                "invalid upstream proxy '{raw}' (fail-closed, refusing direct egress): {e}"
            ))
        })?;
        if !matches!(parsed.scheme(), "http" | "https" | "socks5" | "socks5h")
            || parsed.host_str().is_none()
        {
            return Err(RuntimeError::Denied(format!(
                "unsupported upstream proxy '{raw}' (expected http://, https://, socks5://, or socks5h:// with host)"
            )));
        }
        Ok(Some(raw))
    }

    /// Resolve effective upstream proxy (`CaseState.policy.upstream_proxy` or `HOLMES_UPSTREAM_PROXY` env).
    pub fn effective_upstream_proxy(state: &CaseState) -> Option<String> {
        Self::effective_upstream_proxy_checked(state).ok().flatten()
    }

    /// Ensure per-intent isolated directory `workspace/intents/<safe_intent_id>` exists on disk
    /// (ARTEX-style per-intent scratch isolation so concurrent workers never collide or touch `/tmp`).
    pub fn ensure_intent_workspace(&self, intent_id: &str) -> String {
        let safe_id: String = intent_id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                    c
                } else {
                    '-'
                }
            })
            .take(64)
            .collect();
        let rel = format!(
            "intents/{}",
            if safe_id.is_empty() {
                "default"
            } else {
                &safe_id
            }
        );
        let full = self.store.workspace_dir().join(&rel);
        let _ = fs::create_dir_all(&full);
        rel
    }

    /// Start (or reuse) the Case's transparent `EgressProxy`.
    /// Uses loopback-only bind for `LocalWorkspace` and authenticated bridge bind for networked Docker sandboxes.
    pub async fn ensure_proxy(&self) -> Result<String> {
        let mut guard = self.proxy.lock().await;
        if let Some(existing) = guard.as_ref()
            && existing.is_alive()
        {
            return Ok(existing.proxy_url());
        }
        let allow_docker_bridge = self.store.read_arc().ok().is_some_and(|s| {
            matches!(
                s.policy.sandbox,
                SandboxMode::Docker {
                    network_enabled: true,
                    ..
                }
            )
        });
        let proxy = EgressProxy::start_with_shared(
            self.store.clone(),
            self.approvals.clone(),
            self.events.clone(),
            allow_docker_bridge,
            Arc::clone(&self.host_last_req),
            Arc::clone(&self.sms_real_phone_dispatches),
            Arc::clone(&self.dns_overrides),
        )
        .await?;
        let url = proxy.proxy_url();
        *guard = Some(proxy);
        Ok(url)
    }

    pub async fn proxy_info(&self) -> Option<(String, u16)> {
        let guard = self.proxy.lock().await;
        guard.as_ref().map(|p| (p.proxy_url(), p.addr().port()))
    }

    async fn proxy_full_info(&self) -> Option<(String, u16, Option<String>)> {
        let guard = self.proxy.lock().await;
        guard.as_ref().map(|p| {
            (
                p.proxy_url(),
                p.addr().port(),
                p.auth_token().map(ToOwned::to_owned),
            )
        })
    }

    /// Abort any in-flight EgressProxy client tunnels (e.g. on Pause or new host ban).
    pub async fn abort_proxy_connections(&self) {
        let guard = self.proxy.lock().await;
        if let Some(p) = guard.as_ref() {
            p.abort_active_connections();
        }
    }

    /// Abort active EgressProxy tunnels affected by a newly added `DenyRule` (`#70.1`).
    pub async fn abort_proxy_for_ban(&self, rule: &holmes_kernel::DenyRule) {
        let guard = self.proxy.lock().await;
        if let Some(p) = guard.as_ref() {
            p.abort_connections_matching_ban(rule);
        }
    }

    /// Shut down the Case `EgressProxy` listener and abort all active client/tunnel tasks
    /// (invoked on mission Stop and Case deletion so background tasks never recreate deleted ledgers).
    pub async fn shutdown_proxy(&self) {
        let mut guard = self.proxy.lock().await;
        if let Some(p) = guard.take() {
            p.shutdown();
        }
    }

    pub fn resolve_approval(
        &self,
        expected_revision: u64,
        request_id: &str,
        decision: ApprovalDecision,
        operator_note: Option<String>,
    ) -> Result<Arc<CaseState>> {
        self.approvals.resolve(
            &self.store,
            &self.events,
            expected_revision,
            request_id,
            decision,
            operator_note,
        )
    }

    // -----------------------------------------------------------------------
    // Guardrails: operational state, budget, slot lock, rate limit, risk gate
    // -----------------------------------------------------------------------

    fn ensure_runnable(&self, actor: ActorRole) -> Result<Arc<CaseState>> {
        let state = self.store.read_arc()?;
        let allowed_state =
            actor == ActorRole::Verifier || state.operational_state == CaseOperationalState::Active;
        if !allowed_state {
            return Err(RuntimeError::Denied(format!(
                "Case '{}' is {:?}; execution blocked",
                state.case_id, state.operational_state
            )));
        }
        if actor != ActorRole::Verifier
            && let Some(max) = state.policy.max_executions
            && state.executions.len() as u64 >= max
        {
            return Err(RuntimeError::Denied(format!(
                "Case execution budget ({max}) exhausted; ask operator to raise policy limit"
            )));
        }
        Ok(state)
    }

    fn slot_mutex(&self, key: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut guard = self.slot_locks.lock().unwrap_or_else(|e| e.into_inner());
        Arc::clone(
            guard
                .entry(key.to_string())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        )
    }

    async fn enforce_rate_limit(&self, host: &str, min_interval_ms: Option<u64>) {
        let Some(min_ms) = min_interval_ms.filter(|m| *m > 0) else {
            return;
        };
        let min_dur = Duration::from_millis(min_ms);
        let sleep_for = {
            let mut map = self.host_last_req.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            if let Some(last) = map.get(host) {
                let elapsed = now.saturating_duration_since(*last);
                if elapsed < min_dur {
                    let wait = min_dur - elapsed;
                    map.insert(host.to_string(), now + wait);
                    Some(wait)
                } else {
                    map.insert(host.to_string(), now);
                    None
                }
            } else {
                map.insert(host.to_string(), now);
                None
            }
        };
        if let Some(wait) = sleep_for {
            tokio::time::sleep(wait).await;
        }
    }

    /// Public Risk Gate #1 entry point for out-of-broker network/browser actions
    /// (such as `mcp:chrome-hook:browser_replay` after effective URL resolution).
    pub async fn enforce_external_risk_gate(
        &self,
        state: &CaseState,
        exec_id: &str,
        actor: ActorRole,
        actor_id: &str,
        action_class: RiskActionClass,
        target: Option<String>,
        pattern_key: &str,
        summary: &str,
    ) -> Result<()> {
        self.enforce_risk_gate(
            state,
            exec_id,
            actor,
            actor_id,
            action_class,
            target,
            pattern_key,
            summary,
            false,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn enforce_risk_gate(
        &self,
        state: &CaseState,
        exec_id: &str,
        actor: ActorRole,
        actor_id: &str,
        action_class: RiskActionClass,
        target: Option<String>,
        pattern_key: &str,
        summary: &str,
        verifier_bypass_allowed: bool,
    ) -> Result<()> {
        match state.policy.evaluate_risk(action_class, Some(pattern_key)) {
            RiskTier::Auto => Ok(()),
            RiskTier::Deny => Err(RuntimeError::Denied(format!(
                "action [{action_class:?}] '{summary}' is denied by BoundaryPolicy"
            ))),
            // Independent Verifiers skip interactive approval for idempotent reads ONLY.
            // A verification spec is written by the same model that proposed the finding, so
            // letting it replay state-changing requests would make "verification" an
            // approval-free `DELETE`/`POST`. Non-idempotent replays go through the gate like
            // any other call: the operator sees an approval request, and a replay that nobody
            // approves is recorded as `Inconclusive` (never `Falsified`, never silent).
            RiskTier::Approve if actor == ActorRole::Verifier && verifier_bypass_allowed => Ok(()),
            RiskTier::Approve => {
                let req = ApprovalRequest {
                    id: format!("appr-{}", &Uuid::new_v4().simple().to_string()[..12]),
                    execution_id: exec_id.to_string(),
                    actor,
                    actor_id: actor_id.to_string(),
                    action_class,
                    target,
                    summary: summary.to_string(),
                    details_artifact_hash: None,
                    requested_at_ms: now_ms(),
                    status: ApprovalStatus::Pending,
                    resolved_at_ms: None,
                    operator_note: None,
                };
                match self
                    .approvals
                    .request_and_wait(&self.store, &self.events, req, self.approval_timeout)
                    .await?
                {
                    ApprovalDecision::ApprovedOnce | ApprovalDecision::ApprovedPattern { .. } => {
                        Ok(())
                    }
                    ApprovalDecision::Denied { reason } => {
                        Err(RuntimeError::ApprovalRejected(reason))
                    }
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // 1. Sandbox Shell / Command Execution
    // -----------------------------------------------------------------------

    pub async fn exec_shell(
        &self,
        actor: ActorRole,
        actor_id: &str,
        req: ShellExecRequest,
    ) -> Result<ShellExecResponse> {
        let state = self.ensure_runnable(actor)?;
        let exec_id = format!("exec-{}", &Uuid::new_v4().simple().to_string()[..12]);
        let args_preview = format!("{} {}", req.command, req.args.join(" "))
            .trim()
            .chars()
            .take(400)
            .collect::<String>();

        let _slot_guard = if let Some(slot) = &req.session_slot {
            let lock = self.slot_mutex(&format!(
                "{}:{slot}",
                req.target.as_deref().unwrap_or("local")
            ));
            Some(lock.lock_owned().await)
        } else {
            None
        };

        let full_command_text = format!("{} {}", req.command, req.args.join(" "));
        // Operator bans: stop a banned path typed straight into a command (best effort for
        // free-form shell; proxy-honouring tools are additionally covered by `EgressProxy`).
        let gate_result = match state.policy.deny_rule_mentioned_in(&full_command_text) {
            Some(rule) => Err(operator_ban_error(rule)),
            None => {
                self.enforce_risk_gate(
                    &state,
                    &exec_id,
                    actor,
                    actor_id,
                    req.action_class,
                    req.target.clone(),
                    &args_preview,
                    &args_preview,
                    false,
                )
                .await
            }
        };
        if let Err(err) = gate_result {
            let _ = self.store.record_execution(ExecutionRecord {
                id: exec_id,
                actor,
                actor_id: actor_id.to_string(),
                tool: "shell_exec".into(),
                target: req.target,
                args_preview,
                status: ExecutionStatus::Denied,
                exit_code: None,
                artifact_hashes: BTreeSet::new(),
                started_at_ms: now_ms(),
                finished_at_ms: Some(now_ms()),
                intent_id: req.intent_id,
                error: Some(err.to_string()),
                endpoint: None,
            });
            return Err(err);
        }

        // Re-read fresh Case state after slot-lock and approval wait (#53.6).
        let state = match self.ensure_runnable(actor).and_then(|fresh| {
            if let Some(rule) = fresh.policy.deny_rule_mentioned_in(&full_command_text) {
                Err(operator_ban_error(rule))
            } else {
                Ok(fresh)
            }
        }) {
            Ok(fresh) => fresh,
            Err(err) => {
                let _ = self.store.record_execution(ExecutionRecord {
                    id: exec_id,
                    actor,
                    actor_id: actor_id.to_string(),
                    tool: "shell_exec".into(),
                    target: req.target,
                    args_preview,
                    status: ExecutionStatus::Denied,
                    exit_code: None,
                    artifact_hashes: BTreeSet::new(),
                    started_at_ms: now_ms(),
                    finished_at_ms: Some(now_ms()),
                    intent_id: req.intent_id,
                    error: Some(err.to_string()),
                    endpoint: None,
                });
                return Err(err);
            }
        };

        let started_at_ms = now_ms();
        let _ = self.events.send(RuntimeEvent::ExecutionStarted {
            case_id: state.case_id.clone(),
            execution_id: exec_id.clone(),
            actor_id: actor_id.to_string(),
            tool: "shell_exec".into(),
            target: req.target.clone(),
            args_preview: args_preview.clone(),
        });

        let norm_cwd = req
            .cwd
            .as_deref()
            .map(normalize_workspace_rel_path)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let (exec_cmd, exec_args) = normalize_shell_command_and_args(&req.command, &req.args);
        let mut cmd_spec = CommandSpec {
            command: exec_cmd,
            args: exec_args,
            cwd: norm_cwd.clone(),
            env: req.env.clone(),
            stdin: req.stdin.as_ref().map(|s| s.as_bytes().to_vec()),
            timeout_secs: req.timeout_secs,
        };
        let receipts_rel = req
            .intent_id
            .as_deref()
            .filter(|id| !id.is_empty() && id.len() <= 128)
            .map(intent_receipts_rel_path);
        let receipts_path = receipts_rel
            .as_deref()
            .map(|rel| self.store.workspace_dir().join(rel));
        if let Some(rel) = &receipts_rel {
            let env_receipts_path = match &state.policy.sandbox {
                SandboxMode::LocalWorkspace => self
                    .store
                    .workspace_dir()
                    .join(rel)
                    .to_string_lossy()
                    .into_owned(),
                SandboxMode::Docker { .. } => format!("/workspace/{rel}"),
            };
            cmd_spec
                .env
                .entry(SCRIPT_RECEIPTS_ENV.to_string())
                .or_insert(env_receipts_path);
        }
        let receipts_before = receipts_path
            .as_deref()
            .and_then(|path| fs::metadata(path).ok())
            .map(|meta| meta.len())
            .unwrap_or(0);

        let mut proxy_full = self.proxy_full_info().await;
        if proxy_full.is_none() && matches!(actor, ActorRole::Operator | ActorRole::Verifier) {
            let _ = self.ensure_proxy().await;
            proxy_full = self.proxy_full_info().await;
        }
        let upstream_proxy = Self::effective_upstream_proxy_checked(&state)?;
        let output = match &state.policy.sandbox {
            SandboxMode::LocalWorkspace => {
                LocalWorkspaceSandbox::new(self.store.workspace_dir())
                    .run(
                        &cmd_spec,
                        proxy_full.as_ref().map(|(u, _, _)| u.as_str()),
                        upstream_proxy.as_deref(),
                    )
                    .await?
            }
            SandboxMode::Docker {
                image,
                network_enabled,
            } => {
                let targets: Vec<TargetSpec> = state.targets.values().cloned().collect();
                let p_port = proxy_full.as_ref().map(|(_, port, _)| *port);
                let p_tok = proxy_full.as_ref().and_then(|(_, _, tok)| tok.as_deref());
                DockerSandbox::new(
                    &state.case_id,
                    self.store.workspace_dir(),
                    image,
                    *network_enabled,
                )
                .run(
                    &exec_id,
                    &cmd_spec,
                    &targets,
                    p_port,
                    p_tok,
                    upstream_proxy.as_deref(),
                )
                .await?
            }
        };

        let stdout_text = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr_text = String::from_utf8_lossy(&output.stderr).into_owned();
        let envelope = serde_json::json!({
            "command": req.command,
            "args": req.args,
            "cwd": req.cwd,
            "exit_code": output.exit_code,
            "timed_out": output.timed_out,
            "duration_ms": output.duration_ms,
            "stdout": stdout_text,
            "stderr": stderr_text,
        });
        let art_bytes = serde_json::to_vec_pretty(&envelope)?;
        let receipts_harvested = match (receipts_path.as_deref(), req.intent_id.as_deref()) {
            (Some(path), Some(intent_id)) => self.harvest_script_receipts(
                actor,
                actor_id,
                &state,
                intent_id,
                path,
                receipts_before,
            ),
            _ => 0,
        };
        let meta = self.store.store_artifact(
            ActorRole::Runtime,
            "runtime-broker",
            "application/vnd.holmes.shell+json",
            format!("shell: {}", req.command),
            &art_bytes,
        )?;

        let status = if output.timed_out || output.exit_code != Some(0) {
            ExecutionStatus::Failed
        } else {
            ExecutionStatus::Succeeded
        };
        let updated = self.store.record_execution(ExecutionRecord {
            id: exec_id.clone(),
            actor,
            actor_id: actor_id.to_string(),
            tool: "shell_exec".into(),
            target: req.target,
            args_preview,
            status,
            exit_code: output.exit_code,
            artifact_hashes: [meta.hash.clone()].into(),
            started_at_ms,
            finished_at_ms: Some(now_ms()),
            intent_id: req.intent_id,
            error: output.timed_out.then(|| "command timed out".to_string()),
            endpoint: None,
        })?;

        let _ = self.events.send(RuntimeEvent::ExecutionFinished {
            case_id: updated.case_id.clone(),
            execution_id: exec_id.clone(),
            status,
            exit_code: output.exit_code,
            artifact_hashes: vec![meta.hash.clone()],
            duration_ms: output.duration_ms,
        });
        let _ = self.events.send(RuntimeEvent::CaseUpdated {
            case_id: updated.case_id.clone(),
            revision: updated.revision,
        });

        Ok(ShellExecResponse {
            execution_id: exec_id,
            exit_code: output.exit_code,
            timed_out: output.timed_out,
            stdout_preview: stdout_text.chars().take(8000).collect(),
            stderr_preview: stderr_text.chars().take(4000).collect(),
            artifact_hash: meta.hash,
            duration_ms: output.duration_ms,
            receipts_harvested,
        })
    }

    // -----------------------------------------------------------------------
    // 2. Structured HTTP Probe (with Scope, Rate Limit, Slot Lock & Risk Gate)
    // -----------------------------------------------------------------------

    pub async fn http_request(
        &self,
        actor: ActorRole,
        actor_id: &str,
        req: HttpProbeRequest,
    ) -> Result<HttpProbeResponse> {
        let state = self.ensure_runnable(actor)?;
        let parsed = Url::parse(&req.url)
            .map_err(|e| RuntimeError::Denied(format!("invalid URL '{}': {e}", req.url)))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(RuntimeError::Denied(
                "only http/https URLs are supported".into(),
            ));
        }
        let host = parsed
            .host_str()
            .ok_or_else(|| RuntimeError::Denied("URL is missing host".into()))?
            .to_string();
        let port = parsed.port_or_known_default();
        let method_upper = req.method.to_ascii_uppercase();
        let method = Method::from_bytes(method_upper.as_bytes())
            .map_err(|_| RuntimeError::Denied(format!("invalid HTTP method '{}'", req.method)))?;
        let canonical_req_url = parsed.as_str().to_string();
        let pattern_key = format!("{method_upper} {canonical_req_url}");

        // Operator bans come before scope and risk tiers and bind on every actor, so a
        // `Verifier` replay or the operator's own repeater cannot reach a banned endpoint.
        if let Some(rule) = state.policy.denied_by(&host, parsed.path()) {
            let err = operator_ban_error(rule);
            let denied_id = format!("exec-{}", &Uuid::new_v4().simple().to_string()[..12]);
            let endpoint = denied_observation(
                &denied_id,
                &method_upper,
                &parsed,
                req.auth_role.as_deref(),
                req.body.as_deref(),
                req.intent_id.clone(),
                actor,
            );
            let _ = self.store.record_execution(ExecutionRecord {
                id: denied_id,
                actor,
                actor_id: actor_id.to_string(),
                tool: "http_request".into(),
                target: Some(host),
                args_preview: pattern_key,
                status: ExecutionStatus::Denied,
                exit_code: None,
                artifact_hashes: BTreeSet::new(),
                started_at_ms: now_ms(),
                finished_at_ms: Some(now_ms()),
                intent_id: req.intent_id,
                error: Some(err.to_string()),
                endpoint,
            });
            return Err(err);
        }

        let (in_scope, is_osint, is_sms_endpoint, action_class) = classify_http_action(
            &state,
            &host,
            port,
            parsed.path(),
            parsed.query().unwrap_or(""),
            &method_upper,
        );

        // Real-phone SMS/OTP flood guard: check BEFORE risk gate, commit AFTER risk gate + DNS check,
        // binding on ALL actors (including Verifier) and persisted per Case (#39).
        let pending_sms_key = check_sms_flood_guard(
            self.store.directory(),
            &self.sms_real_phone_dispatches,
            in_scope,
            is_sms_endpoint,
            &parsed,
            req.body.as_deref(),
        )?;

        let exec_id = format!("exec-{}", &Uuid::new_v4().simple().to_string()[..12]);

        let _slot_guard = if let Some(slot) = &req.session_slot {
            let lock = self.slot_mutex(&format!("{host}:{slot}"));
            Some(lock.lock_owned().await)
        } else {
            None
        };

        // Only idempotent non-SMS reads may skip interactive approval when replayed by a Verifier.
        let verifier_bypass_allowed =
            matches!(method_upper.as_str(), "GET" | "HEAD" | "OPTIONS") && !is_sms_endpoint;
        let gate_summary = if actor == ActorRole::Verifier {
            format!("verification replay {pattern_key}")
        } else {
            pattern_key.clone()
        };
        if let Err(err) = self
            .enforce_risk_gate(
                &state,
                &exec_id,
                actor,
                actor_id,
                action_class,
                Some(host.clone()),
                &pattern_key,
                &gate_summary,
                verifier_bypass_allowed,
            )
            .await
        {
            let endpoint = denied_observation(
                &exec_id,
                &method_upper,
                &parsed,
                req.auth_role.as_deref(),
                req.body.as_deref(),
                req.intent_id.clone(),
                actor,
            );
            let _ = self.store.record_execution(ExecutionRecord {
                id: exec_id,
                actor,
                actor_id: actor_id.to_string(),
                tool: "http_request".into(),
                target: Some(host),
                args_preview: pattern_key,
                status: ExecutionStatus::Denied,
                exit_code: None,
                artifact_hashes: BTreeSet::new(),
                started_at_ms: now_ms(),
                finished_at_ms: Some(now_ms()),
                intent_id: req.intent_id,
                error: Some(err.to_string()),
                endpoint,
            });
            return Err(err);
        }

        // Re-read fresh Case state after slot-lock and approval wait (#53.6).
        let state = match self.ensure_runnable(actor).and_then(|fresh| {
            if let Some(rule) = fresh.policy.denied_by(&host, parsed.path()) {
                return Err(operator_ban_error(rule));
            }
            if !fresh.is_network_in_scope(&host, port) && !fresh.policy.is_osint_host(&host) {
                return Err(RuntimeError::Denied(format!(
                    "target '{host}' is no longer in Case Scope"
                )));
            }
            Ok(fresh)
        }) {
            Ok(fresh) => fresh,
            Err(err) => {
                let endpoint = denied_observation(
                    &exec_id,
                    &method_upper,
                    &parsed,
                    req.auth_role.as_deref(),
                    req.body.as_deref(),
                    req.intent_id.clone(),
                    actor,
                );
                let _ = self.store.record_execution(ExecutionRecord {
                    id: exec_id,
                    actor,
                    actor_id: actor_id.to_string(),
                    tool: "http_request".into(),
                    target: Some(host),
                    args_preview: pattern_key,
                    status: ExecutionStatus::Denied,
                    exit_code: None,
                    artifact_hashes: BTreeSet::new(),
                    started_at_ms: now_ms(),
                    finished_at_ms: Some(now_ms()),
                    intent_id: req.intent_id,
                    error: Some(err.to_string()),
                    endpoint,
                });
                return Err(err);
            }
        };

        let is_loopback_literal =
            matches!(host.as_str(), "127.0.0.1" | "localhost" | "::1" | "[::1]");
        let up_proxy_opt = if is_loopback_literal {
            None
        } else {
            Self::effective_upstream_proxy_checked(&state)?
        };

        let initial_port = port.unwrap_or(if parsed.scheme() == "https" { 443 } else { 80 });
        let mut current_pinned_addrs = match resolve_and_validate_target_addrs(
            &state,
            &host,
            initial_port,
            &self.dns_overrides,
            up_proxy_opt.is_some(),
        )
        .await
        {
            Ok(addrs) => addrs,
            Err(RuntimeError::Denied(msg)) => {
                let err = RuntimeError::Denied(msg);
                let endpoint = denied_observation(
                    &exec_id,
                    &method_upper,
                    &parsed,
                    req.auth_role.as_deref(),
                    req.body.as_deref(),
                    req.intent_id.clone(),
                    actor,
                );
                let _ = self.store.record_execution(ExecutionRecord {
                    id: exec_id,
                    actor,
                    actor_id: actor_id.to_string(),
                    tool: "http_request".into(),
                    target: Some(host),
                    args_preview: pattern_key,
                    status: ExecutionStatus::Denied,
                    exit_code: None,
                    artifact_hashes: BTreeSet::new(),
                    started_at_ms: now_ms(),
                    finished_at_ms: Some(now_ms()),
                    intent_id: req.intent_id,
                    error: Some(err.to_string()),
                    endpoint,
                });
                return Err(err);
            }
            Err(err) => {
                let endpoint = transport_error_observation(
                    &exec_id,
                    &method_upper,
                    &parsed,
                    req.auth_role.as_deref(),
                    req.body.as_deref(),
                    req.intent_id.clone(),
                    actor,
                );
                let _ = self.store.record_execution(ExecutionRecord {
                    id: exec_id,
                    actor,
                    actor_id: actor_id.to_string(),
                    tool: "http_request".into(),
                    target: Some(host),
                    args_preview: pattern_key,
                    status: ExecutionStatus::Failed,
                    exit_code: None,
                    artifact_hashes: BTreeSet::new(),
                    started_at_ms: now_ms(),
                    finished_at_ms: Some(now_ms()),
                    intent_id: req.intent_id,
                    error: Some(err.to_string()),
                    endpoint,
                });
                return Err(err);
            }
        };

        if let Some(ref sms_key) = pending_sms_key {
            commit_sms_dispatch(
                self.store.directory(),
                &self.sms_real_phone_dispatches,
                sms_key,
                parsed.path(),
            )?;
        }

        self.enforce_rate_limit(&host, state.policy.rate_limit_ms)
            .await;

        let started_at_ms = now_ms();
        let started_instant = Instant::now();
        let _ = self.events.send(RuntimeEvent::ExecutionStarted {
            case_id: state.case_id.clone(),
            execution_id: exec_id.clone(),
            actor_id: actor_id.to_string(),
            tool: "http_request".into(),
            target: Some(host.clone()),
            args_preview: pattern_key.clone(),
        });

        let mut current_url = parsed.clone();
        let mut current_method = method;
        let mut current_headers = req.headers.clone();
        let mut current_body = req.body.clone();
        let mut hops = 0usize;

        let proxied_client_opt = if let Some(ref up_proxy) = up_proxy_opt {
            let px = reqwest::Proxy::all(up_proxy).map_err(|e| {
                RuntimeError::Denied(format!(
                    "upstream proxy '{up_proxy}' failed to initialize (fail-closed, refusing direct egress): {e}"
                ))
            })?;
            let c = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .danger_accept_invalid_certs(true)
                .proxy(px)
                .connect_timeout(Duration::from_secs(15))
                .timeout(Duration::from_secs(30))
                .build()
                .map_err(|e| {
                    RuntimeError::Denied(format!(
                        "upstream proxy client build failed (fail-closed): {e}"
                    ))
                })?;
            Some(c)
        } else {
            None
        };

        let (
            status_code,
            resp_headers,
            set_cookies,
            resp_bytes,
            total_body_len,
            redirect_location,
            final_url,
        ) = loop {
            let cur_host_str = current_url.host_str().unwrap_or(&host).to_string();
            if let Some(ref slot) = req.session_slot {
                self.inject_slot_cookies(&cur_host_str, slot, &mut current_headers);
            }

            let cur_is_loopback = matches!(
                cur_host_str.as_str(),
                "127.0.0.1" | "localhost" | "::1" | "[::1]"
            );
            let hop_client = if !cur_is_loopback && let Some(ref pc) = proxied_client_opt {
                if !cur_host_str
                    .trim_matches(['[', ']'])
                    .parse::<IpAddr>()
                    .is_ok()
                    && !current_pinned_addrs.is_empty()
                    && let Some(ref up_str) = up_proxy_opt
                    && let Ok(px) = reqwest::Proxy::all(up_str)
                {
                    reqwest::Client::builder()
                        .redirect(reqwest::redirect::Policy::none())
                        .danger_accept_invalid_certs(true)
                        .proxy(px)
                        .resolve_to_addrs(
                            cur_host_str.trim_matches(['[', ']']),
                            &current_pinned_addrs,
                        )
                        .connect_timeout(Duration::from_secs(15))
                        .timeout(Duration::from_secs(30))
                        .build()
                        .map_err(RuntimeError::Http)?
                } else {
                    pc.clone()
                }
            } else if cur_host_str
                .trim_matches(['[', ']'])
                .parse::<IpAddr>()
                .is_ok()
                || current_pinned_addrs.is_empty()
            {
                self.http_client.clone()
            } else {
                reqwest::Client::builder()
                    .redirect(reqwest::redirect::Policy::none())
                    .danger_accept_invalid_certs(true)
                    .no_proxy()
                    .resolve_to_addrs(cur_host_str.trim_matches(['[', ']']), &current_pinned_addrs)
                    .connect_timeout(Duration::from_secs(15))
                    .timeout(Duration::from_secs(30))
                    .build()
                    .map_err(RuntimeError::Http)?
            };

            let mut builder = hop_client.request(current_method.clone(), current_url.as_str());
            if let Some(secs) = req.timeout_secs {
                builder = builder.timeout(Duration::from_secs(secs.clamp(1, 120)));
            }
            for (k, v) in &current_headers {
                builder = builder.header(k.as_str(), v.as_str());
            }
            if let Some(body) = &current_body {
                builder = builder.body(body.clone());
            }

            let resp = match builder.send().await {
                Ok(r) => r,
                Err(e) => {
                    let endpoint = transport_error_observation(
                        &exec_id,
                        current_method.as_str(),
                        &current_url,
                        req.auth_role.as_deref(),
                        current_body.as_deref(),
                        req.intent_id.clone(),
                        actor,
                    );
                    let _ = self.store.record_execution(ExecutionRecord {
                        id: exec_id,
                        actor,
                        actor_id: actor_id.to_string(),
                        tool: "http_request".into(),
                        target: Some(cur_host_str),
                        args_preview: pattern_key,
                        status: ExecutionStatus::Failed,
                        exit_code: None,
                        artifact_hashes: BTreeSet::new(),
                        started_at_ms,
                        finished_at_ms: Some(now_ms()),
                        intent_id: req.intent_id,
                        error: Some(e.to_string()),
                        endpoint,
                    });
                    return Err(RuntimeError::Http(e));
                }
            };
            let status_code = resp.status().as_u16();
            let mut resp_headers: BTreeMap<String, String> = BTreeMap::new();
            let mut set_cookies: Vec<String> = Vec::new();
            let mut location: Option<String> = None;
            for (k, v) in resp.headers().iter() {
                let name = k.as_str().to_string();
                let val = v.to_str().unwrap_or("").to_string();
                if name.eq_ignore_ascii_case("set-cookie") {
                    set_cookies.push(val.clone());
                } else if name.eq_ignore_ascii_case("location") && location.is_none() {
                    location = Some(val.clone());
                }
                resp_headers
                    .entry(name)
                    .and_modify(|existing| {
                        existing.push('\n');
                        existing.push_str(&val);
                    })
                    .or_insert(val);
            }

            if let Some(ref slot) = req.session_slot
                && !set_cookies.is_empty()
            {
                self.store_slot_cookies(&cur_host_str, slot, &set_cookies);
            }

            // Follow redirects only when explicitly requested AND every hop passes full gates (#1, #8).
            if req.follow_redirects
                && matches!(status_code, 301 | 302 | 303 | 307 | 308)
                && hops < MAX_REDIRECT_HOPS
                && let Some(ref loc) = location
                && let Ok(next_url) = current_url.join(loc)
                && matches!(next_url.scheme(), "http" | "https")
                && let Some(next_host_ref) = next_url.host_str()
            {
                let next_host = next_host_ref.to_string();
                let next_port = next_url.port_or_known_default();
                let fresh_state = self.ensure_runnable(actor)?;

                if let Some(rule) = fresh_state.policy.denied_by(&next_host, next_url.path()) {
                    let err = operator_ban_error(rule);
                    let hop_denied_id =
                        format!("exec-{}", &Uuid::new_v4().simple().to_string()[..12]);
                    let endpoint = denied_observation(
                        &hop_denied_id,
                        current_method.as_str(),
                        &next_url,
                        req.auth_role.as_deref(),
                        current_body.as_deref(),
                        req.intent_id.clone(),
                        actor,
                    );
                    let _ = self.store.record_execution(ExecutionRecord {
                        id: hop_denied_id,
                        actor,
                        actor_id: actor_id.to_string(),
                        tool: "http_request".into(),
                        target: Some(next_host),
                        args_preview: format!("{} {}", current_method.as_str(), next_url.as_str()),
                        status: ExecutionStatus::Denied,
                        exit_code: None,
                        artifact_hashes: BTreeSet::new(),
                        started_at_ms: now_ms(),
                        finished_at_ms: Some(now_ms()),
                        intent_id: req.intent_id,
                        error: Some(err.to_string()),
                        endpoint,
                    });
                    return Err(err);
                }

                let mut next_method = current_method.clone();
                let mut next_body = current_body.clone();
                if matches!(status_code, 301 | 302 | 303)
                    && next_method != Method::GET
                    && next_method != Method::HEAD
                {
                    next_method = Method::GET;
                    next_body = None;
                }
                let same_origin = next_url.scheme() == current_url.scheme()
                    && next_url.host_str() == current_url.host_str()
                    && next_url.port_or_known_default() == current_url.port_or_known_default();
                if !same_origin {
                    next_body = None;
                }
                let next_method_upper = next_method.as_str().to_ascii_uppercase();
                let (next_in_scope, next_is_osint, next_is_sms, next_action_class) =
                    classify_http_action(
                        &fresh_state,
                        &next_host,
                        next_port,
                        next_url.path(),
                        next_url.query().unwrap_or(""),
                        &next_method_upper,
                    );

                // Out-of-scope hostname redirects stop cleanly at the 3xx response.
                if next_in_scope || (is_osint && next_is_osint) {
                    // Record intermediate redirect hop observation before advancing (#8).
                    if let Some(hop_obs) = wire_observation(
                        &exec_id,
                        current_method.as_str(),
                        &current_url,
                        req.auth_role.as_deref(),
                        current_body.as_deref(),
                        req.intent_id.clone(),
                        actor,
                        Some(status_code),
                        EndpointSignal::classify(Some(status_code), false, false),
                        resp_headers
                            .iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                            .map(|(_, v)| v.chars().take(128).collect()),
                        0,
                        None,
                    ) {
                        let _ = self.store.append_latest(
                            ActorRole::Runtime,
                            "runtime-broker",
                            Event::EndpointsObserved {
                                observations: vec![hop_obs],
                                source: "redirect-hop".into(),
                            },
                        );
                    }

                    // Drop redirect response stream immediately without buffering unbounded body (#7).
                    drop(resp);

                    let record_hop_denied = |err_msg: String| {
                        let endpoint = denied_observation(
                            &exec_id,
                            &next_method_upper,
                            &next_url,
                            req.auth_role.as_deref(),
                            next_body.as_deref(),
                            req.intent_id.clone(),
                            actor,
                        );
                        let _ = self.store.record_execution(ExecutionRecord {
                            id: exec_id.clone(),
                            actor,
                            actor_id: actor_id.to_string(),
                            tool: "http_request".into(),
                            target: Some(next_host.clone()),
                            args_preview: format!("{next_method_upper} {}", next_url.as_str()),
                            status: ExecutionStatus::Denied,
                            exit_code: None,
                            artifact_hashes: BTreeSet::new(),
                            started_at_ms,
                            finished_at_ms: Some(now_ms()),
                            intent_id: req.intent_id.clone(),
                            error: Some(err_msg),
                            endpoint,
                        });
                    };

                    let hop_sms_key = match check_sms_flood_guard(
                        self.store.directory(),
                        &self.sms_real_phone_dispatches,
                        next_in_scope,
                        next_is_sms,
                        &next_url,
                        next_body.as_deref(),
                    ) {
                        Ok(k) => k,
                        Err(err) => {
                            record_hop_denied(err.to_string());
                            return Err(err);
                        }
                    };

                    let hop_pattern_key = format!("{next_method_upper} {}", next_url.as_str());
                    let hop_verifier_bypass =
                        matches!(next_method_upper.as_str(), "GET" | "HEAD" | "OPTIONS")
                            && !next_is_sms;
                    let hop_summary = format!("redirect hop {hop_pattern_key}");
                    if let Err(err) = self
                        .enforce_risk_gate(
                            &fresh_state,
                            &exec_id,
                            actor,
                            actor_id,
                            next_action_class,
                            Some(next_host.clone()),
                            &hop_pattern_key,
                            &hop_summary,
                            hop_verifier_bypass,
                        )
                        .await
                    {
                        record_hop_denied(err.to_string());
                        return Err(err);
                    }

                    let hop_target_port = next_port.unwrap_or(if next_url.scheme() == "https" {
                        443
                    } else {
                        80
                    });
                    let hop_is_loopback = matches!(
                        next_host.as_str(),
                        "127.0.0.1" | "localhost" | "::1" | "[::1]"
                    );
                    current_pinned_addrs = match resolve_and_validate_target_addrs(
                        &fresh_state,
                        &next_host,
                        hop_target_port,
                        &self.dns_overrides,
                        !hop_is_loopback && proxied_client_opt.is_some(),
                    )
                    .await
                    {
                        Ok(addrs) => addrs,
                        Err(err) => {
                            record_hop_denied(err.to_string());
                            return Err(err);
                        }
                    };

                    if let Some(ref sk) = hop_sms_key
                        && let Err(err) = commit_sms_dispatch(
                            self.store.directory(),
                            &self.sms_real_phone_dispatches,
                            sk,
                            next_url.path(),
                        )
                    {
                        record_hop_denied(err.to_string());
                        return Err(err);
                    }

                    if !same_origin {
                        // Use a strict safe-header allowlist on cross-origin redirects so custom
                        // credentials (`X-Access-Key`, `X-App-Key`, `X-Password`, `Host`, etc.)
                        // are never leaked across origins (`#69.2`).
                        current_headers.retain(|k, _| is_safe_cross_origin_redirect_header(k));
                    }
                    if next_body.is_none() {
                        current_headers.retain(|k, _| {
                            !k.eq_ignore_ascii_case("content-length")
                                && !k.eq_ignore_ascii_case("content-type")
                        });
                    }
                    self.enforce_rate_limit(&next_host, fresh_state.policy.rate_limit_ms)
                        .await;
                    current_method = next_method;
                    current_body = next_body;
                    current_url = next_url;
                    hops += 1;
                    continue;
                }
            }

            let is_js_bundle = current_method == "GET"
                && {
                    let path_lc = current_url.path().to_ascii_lowercase();
                    path_lc.ends_with(".js") || path_lc.ends_with(".mjs")
                }
                && resp_headers.iter().any(|(k, v)| {
                    if !k.eq_ignore_ascii_case("content-type") {
                        return false;
                    }
                    let ct = v.to_ascii_lowercase();
                    ct.contains("javascript")
                        || ct.contains("ecmascript")
                        || ct.starts_with("text/plain")
                });
            let capture_limit = if is_js_bundle {
                MAX_JS_BUNDLE_CAPTURE_BYTES
            } else {
                MAX_HTTP_CAPTURE_BYTES
            };
            let (resp_bytes, total_body_len, _truncated) =
                match read_bounded_response_body(resp, capture_limit).await {
                    Ok(res) => res,
                    Err(e) => {
                        let endpoint = transport_error_observation(
                            &exec_id,
                            current_method.as_str(),
                            &current_url,
                            req.auth_role.as_deref(),
                            current_body.as_deref(),
                            req.intent_id.clone(),
                            actor,
                        );
                        let _ = self.store.record_execution(ExecutionRecord {
                            id: exec_id,
                            actor,
                            actor_id: actor_id.to_string(),
                            tool: "http_request".into(),
                            target: Some(cur_host_str),
                            args_preview: pattern_key,
                            status: ExecutionStatus::Failed,
                            exit_code: None,
                            artifact_hashes: BTreeSet::new(),
                            started_at_ms,
                            finished_at_ms: Some(now_ms()),
                            intent_id: req.intent_id,
                            error: Some(e.to_string()),
                            endpoint,
                        });
                        return Err(RuntimeError::Http(e));
                    }
                };
            let redir = if (300..400).contains(&status_code) {
                location
            } else {
                None
            };
            let final_u = if hops > 0 {
                Some(current_url.to_string())
            } else {
                None
            };
            break (
                status_code,
                resp_headers,
                set_cookies,
                resp_bytes,
                total_body_len,
                redir,
                final_u,
            );
        };

        let body_len = total_body_len;
        let is_binary = detect_binary_response(&resp_headers, &resp_bytes);
        let body_full = if is_binary {
            format!(
                "[BINARY RESPONSE: {} bytes, content-type={}; raw bytes preserved in artifact — use shell_exec/curl to download to workspace for binary analysis]",
                body_len,
                resp_headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                    .map(|(_, v)| v.as_str())
                    .unwrap_or("unknown")
            )
        } else {
            String::from_utf8_lossy(
                &resp_bytes[..resp_bytes.len().min(MAX_JS_BUNDLE_CAPTURE_BYTES)],
            )
            .into_owned()
        };

        let capture = serde_json::json!({
            "request": {
                "method": method_upper,
                "url": req.url,
                "headers": req.headers,
                "body": req.body,
                "follow_redirects": req.follow_redirects,
            },
            "response": {
                "status": status_code,
                "final_url": final_url,
                "redirect_location": redirect_location,
                "headers": resp_headers,
                "set_cookies": set_cookies,
                "is_binary": is_binary,
                "body_len": body_len,
                "body": body_full,
            }
        });
        let meta = self.store.store_artifact(
            ActorRole::Runtime,
            "runtime-broker",
            "application/vnd.holmes.http+json",
            format!("{method_upper} {}", parsed.path()),
            &serde_json::to_vec_pretty(&capture)?,
        )?;

        let body_preview: String = body_full.chars().take(16_000).collect();
        let telemetry = crate::telemetry::harvest_http_telemetry(
            &self.store,
            actor,
            actor_id,
            &method_upper,
            final_url.as_deref().unwrap_or(parsed.as_str()),
            status_code,
            &resp_headers,
            &set_cookies,
            &body_preview,
            Some(&meta.hash),
        );

        // The structured observation rides on the execution record. A ledger append
        // already costs a state clone and an fsync; coverage is not worth a second one.
        let content_type = resp_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            .map(|(_, v)| v.chars().take(128).collect::<String>());
        let endpoint = wire_observation(
            &exec_id,
            &method_upper,
            &parsed,
            req.auth_role.as_deref(),
            req.body.as_deref(),
            req.intent_id.clone(),
            actor,
            Some(status_code),
            EndpointSignal::classify(
                Some(status_code),
                telemetry.waf_warning.is_some(),
                telemetry.soft_404_hint.is_some(),
            ),
            content_type,
            body_len as u64,
            Some(meta.hash.clone()),
        );

        let updated = self.store.record_execution(ExecutionRecord {
            id: exec_id.clone(),
            actor,
            actor_id: actor_id.to_string(),
            tool: "http_request".into(),
            target: Some(host),
            args_preview: pattern_key,
            status: ExecutionStatus::Succeeded,
            exit_code: Some(status_code as i32),
            artifact_hashes: [meta.hash.clone()].into(),
            started_at_ms,
            finished_at_ms: Some(now_ms()),
            intent_id: req.intent_id,
            error: None,
            endpoint,
        })?;

        let _ = self.events.send(RuntimeEvent::TrafficCaptured {
            case_id: updated.case_id.clone(),
            execution_id: exec_id.clone(),
            method: method_upper.clone(),
            url: req.url,
            status: status_code,
            artifact_hash: meta.hash.clone(),
        });
        let _ = self.events.send(RuntimeEvent::ExecutionFinished {
            case_id: updated.case_id.clone(),
            execution_id: exec_id.clone(),
            status: ExecutionStatus::Succeeded,
            exit_code: Some(status_code as i32),
            artifact_hashes: vec![meta.hash.clone()],
            duration_ms: started_instant.elapsed().as_millis() as u64,
        });
        let _ = self.events.send(RuntimeEvent::CaseUpdated {
            case_id: updated.case_id.clone(),
            revision: updated.revision,
        });

        Ok(HttpProbeResponse {
            execution_id: exec_id,
            status: status_code,
            final_url,
            redirect_location,
            headers: resp_headers,
            set_cookies,
            is_binary,
            body_preview,
            body_len,
            artifact_hash: meta.hash,
            waf_warning: telemetry.waf_warning,
            soft_404_hint: telemetry.soft_404_hint,
        })
    }

    /// Run many `http_request`s with bounded concurrency. Every item goes through the
    /// same ban / scope / risk gate, artifact capture, and endpoint observation as a
    /// single `http_request`. Two things a batch will not do: wait on an interactive
    /// approval (a gated item rejects the whole batch up front, naming the item), and
    /// keep firing after the target shows a WAF or rate-limit response.
    pub async fn http_batch(
        &self,
        actor: ActorRole,
        actor_id: &str,
        items: Vec<(Option<String>, HttpProbeRequest)>,
        concurrency: usize,
        stop_on_block: bool,
    ) -> Result<HttpBatchResponse> {
        let started = Instant::now();
        if items.is_empty() {
            return Err(RuntimeError::Denied(
                "http_batch needs at least one request".into(),
            ));
        }
        if items.len() > MAX_HTTP_BATCH_ITEMS {
            return Err(RuntimeError::Denied(format!(
                "http_batch is limited to {MAX_HTTP_BATCH_ITEMS} requests per call (got {})",
                items.len()
            )));
        }
        let state = self.ensure_runnable(actor)?;

        // Fail fast on anything a batch must not do, before the first packet leaves.
        let mut seen = BTreeSet::new();
        let mut planned = Vec::new();
        for (index, (label, item)) in items.into_iter().enumerate() {
            let parsed = Url::parse(&item.url).map_err(|e| {
                RuntimeError::Denied(format!(
                    "http_batch request #{index}: invalid URL '{}': {e}",
                    item.url
                ))
            })?;
            if !matches!(parsed.scheme(), "http" | "https") {
                return Err(RuntimeError::Denied(format!(
                    "http_batch request #{index}: only http/https URLs are supported"
                )));
            }
            let Some(host) = parsed.host_str() else {
                return Err(RuntimeError::Denied(format!(
                    "http_batch request #{index}: URL is missing host"
                )));
            };
            let method_upper = item.method.to_ascii_uppercase();
            Method::from_bytes(method_upper.as_bytes()).map_err(|_| {
                RuntimeError::Denied(format!(
                    "http_batch request #{index}: invalid HTTP method '{}'",
                    item.method
                ))
            })?;
            if let Some(rule) = state.policy.denied_by(host, parsed.path()) {
                let err = operator_ban_error(rule);
                let denied_id = format!("exec-{}", &Uuid::new_v4().simple().to_string()[..12]);
                let endpoint = denied_observation(
                    &denied_id,
                    &method_upper,
                    &parsed,
                    item.auth_role.as_deref(),
                    item.body.as_deref(),
                    item.intent_id.clone(),
                    actor,
                );
                let _ = self.store.record_execution(ExecutionRecord {
                    id: denied_id,
                    actor,
                    actor_id: actor_id.to_string(),
                    tool: "http_batch".into(),
                    target: Some(host.to_string()),
                    args_preview: format!("{method_upper} {}", parsed.as_str()),
                    status: ExecutionStatus::Denied,
                    exit_code: None,
                    artifact_hashes: BTreeSet::new(),
                    started_at_ms: now_ms(),
                    finished_at_ms: Some(now_ms()),
                    intent_id: item.intent_id,
                    error: Some(err.to_string()),
                    endpoint,
                });
                return Err(err);
            }
            let (_in_scope, _is_osint, _is_sms, class) = classify_http_action(
                &state,
                host,
                parsed.port_or_known_default(),
                parsed.path(),
                parsed.query().unwrap_or(""),
                &method_upper,
            );
            let pattern_key = format!("{method_upper} {}", parsed.as_str());
            match state.policy.evaluate_risk(class, Some(&pattern_key)) {
                RiskTier::Auto => {}
                RiskTier::Deny => {
                    return Err(RuntimeError::Denied(format!(
                        "http_batch request #{index} ({pattern_key}) is denied by BoundaryPolicy; nothing in the batch was sent"
                    )));
                }
                RiskTier::Approve => {
                    return Err(RuntimeError::Denied(format!(
                        "http_batch request #{index} ({pattern_key}) needs interactive approval and a batch never waits on approvals; send that request on its own via http_request. Nothing in the batch was sent"
                    )));
                }
            }
            let dedup_key = format!(
                "{method_upper} {} {:?} {:?} {:?}",
                item.url, item.auth_role, item.headers, item.body
            );
            if !seen.insert(dedup_key) {
                continue;
            }
            planned.push((index, label, item, method_upper));
        }
        if planned.is_empty() {
            return Err(RuntimeError::Denied(
                "http_batch: every request was a duplicate".into(),
            ));
        }

        // Bounded concurrency without a semaphore: the in-flight futures are lazy (not
        // spawned), so they only progress while `in_flight` is polled. Refill up to the
        // bound, then always await one completion before refilling again.
        let concurrency = concurrency.clamp(1, MAX_HTTP_BATCH_CONCURRENCY);
        let total = planned.len();
        let mut queue = planned.into_iter();
        let mut in_flight = FuturesUnordered::new();
        let mut outcomes = Vec::new();
        let mut stopped_early: Option<String> = None;
        loop {
            while stopped_early.is_none()
                && in_flight.len() < concurrency
                && let Some((index, label, item, method_upper)) = queue.next()
            {
                let role = endpoint_role(item.auth_role.as_deref(), actor);
                let url = item.url.clone();
                in_flight.push(async move {
                    let result = self.http_request(actor, actor_id, item).await;
                    (index, label, method_upper, url, role, result)
                });
            }
            let Some((index, label, method_upper, url, role, result)) = in_flight.next().await
            else {
                break;
            };
            let outcome = match result {
                Ok(resp) => HttpBatchItemOutcome {
                    index,
                    label,
                    method: method_upper,
                    url,
                    role,
                    status: Some(resp.status),
                    signal: EndpointSignal::classify(
                        Some(resp.status),
                        resp.waf_warning.is_some(),
                        resp.soft_404_hint.is_some(),
                    ),
                    body_len: resp.body_len,
                    artifact_hash: Some(resp.artifact_hash),
                    execution_id: Some(resp.execution_id),
                    error: None,
                },
                Err(err) => HttpBatchItemOutcome {
                    index,
                    label,
                    method: method_upper,
                    url,
                    role,
                    status: None,
                    signal: EndpointSignal::TransportError,
                    body_len: 0,
                    artifact_hash: None,
                    execution_id: None,
                    error: Some(err.to_string()),
                },
            };
            let blocked = outcome.signal == EndpointSignal::WafBlock || outcome.status == Some(429);
            if stop_on_block && stopped_early.is_none() && blocked {
                stopped_early = Some(format!(
                    "request #{index} hit a WAF / rate-limit response (status {:?}); the remaining {} request(s) were not sent",
                    outcome.status,
                    total - outcomes.len() - 1 - in_flight.len()
                ));
            }
            outcomes.push(outcome);
        }
        outcomes.sort_by_key(|o| o.index);
        Ok(HttpBatchResponse {
            sent: outcomes.len(),
            outcomes,
            stopped_early,
            duration_ms: started.elapsed().as_millis() as u64,
        })
    }

    /// Fold the receipt lines a script execution appended into the endpoint ledger.
    ///
    /// A receipt is the script's own claim about what it sent, so it is stored as
    /// evidence under its own media type, marked `on_wire = false`, and never counts
    /// as proof of anything. Out-of-scope hosts and malformed lines are dropped.
    fn harvest_script_receipts(
        &self,
        actor: ActorRole,
        actor_id: &str,
        state: &CaseState,
        intent_id: &str,
        path: &Path,
        from_offset: u64,
    ) -> usize {
        let observations_and_lines = {
            let Ok(meta) = fs::metadata(path) else {
                return 0;
            };
            if meta.len() <= from_offset || meta.len() - from_offset > MAX_SCRIPT_RECEIPT_BYTES {
                return 0;
            }
            let Ok(mut file) = fs::File::open(path) else {
                return 0;
            };
            if file.seek(SeekFrom::Start(from_offset)).is_err() {
                return 0;
            }
            let mut buf = Vec::new();
            if file.read_to_end(&mut buf).is_err() {
                return 0;
            }
            let text = String::from_utf8_lossy(&buf);
            let mut kept = Vec::new();
            for line in text.lines().take(MAX_SCRIPT_RECEIPTS_PER_EXEC) {
                let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
                    continue;
                };
                let (Some(method), Some(url), Some(status)) = (
                    value.get("method").and_then(|v| v.as_str()),
                    value.get("url").and_then(|v| v.as_str()),
                    value.get("status").and_then(|v| v.as_u64()),
                ) else {
                    continue;
                };
                let Ok(parsed) = Url::parse(url.trim()) else {
                    continue;
                };
                let Some(host) = parsed.host_str() else {
                    continue;
                };
                if !matches!(parsed.scheme(), "http" | "https")
                    || !state.is_network_in_scope(host, parsed.port_or_known_default())
                    || state.policy.denied_by(host, parsed.path()).is_some()
                    || value
                        .get("blocked_by_runtime")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false)
                    || status > 599
                {
                    continue;
                }
                let role = value
                    .get("role")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|r| !r.is_empty())
                    .unwrap_or("none");
                let observation = EndpointObservation {
                    method: method.trim().to_ascii_uppercase(),
                    origin: parsed.origin().ascii_serialization(),
                    path: parsed.path().to_string(),
                    path_template: endpoint_path_template(parsed.path()),
                    role: role.chars().take(64).collect(),
                    vector: endpoint_vector(parsed.path(), parsed.query().unwrap_or(""), None),
                    status: Some(status as u16),
                    signal: EndpointSignal::classify(Some(status as u16), false, false),
                    content_type: value
                        .get("content_type")
                        .and_then(|v| v.as_str())
                        .map(|ct| ct.chars().take(128).collect()),
                    body_len: value.get("body_len").and_then(|v| v.as_u64()).unwrap_or(0),
                    actor,
                    execution_id: None,
                    artifact_hash: None,
                    intent_id: Some(intent_id.to_string()),
                    on_wire: false,
                    observed_at_ms: now_ms(),
                };
                if observation.validate().is_err() {
                    continue;
                }
                kept.push((observation, line.to_string()));
            }
            kept
        };
        if observations_and_lines.is_empty() {
            return 0;
        }
        let receipt_bytes = observations_and_lines
            .iter()
            .map(|(_, line)| format!("{line}\n"))
            .collect::<String>()
            .into_bytes();
        let Ok(meta) = self.store.store_artifact(
            actor,
            actor_id,
            SCRIPT_RECEIPT_MEDIA_TYPE,
            format!("script-receipts:{intent_id}"),
            &receipt_bytes,
        ) else {
            return 0;
        };
        let harvested = observations_and_lines.len();
        let observations: Vec<EndpointObservation> = observations_and_lines
            .into_iter()
            .map(|(mut observation, _)| {
                observation.artifact_hash = Some(meta.hash.clone());
                observation
            })
            .collect();
        let _ = self.store.append_latest(
            actor,
            actor_id,
            Event::EndpointsObserved {
                observations,
                source: "script".into(),
            },
        );
        harvested
    }

    // -----------------------------------------------------------------------
    // 3. Workspace & Mounted Repo/Binary File Operations
    // -----------------------------------------------------------------------

    /// Resolve workspace-relative paths, `repo:<id>/<rel>`, `binary:<id>`, or
    /// `artifact:<blake3_hash>` / `artifacts/<blake3_hash>` (fail-closed validated).
    fn resolve_readable_path(&self, state: &CaseState, spec: &str) -> Result<PathBuf> {
        if let Some(raw_hash) = spec
            .strip_prefix("artifact:")
            .or_else(|| spec.strip_prefix("artifacts/"))
        {
            let clean = raw_hash
                .trim()
                .trim_end_matches('.')
                .trim_end_matches('…')
                .to_ascii_lowercase();
            if clean.len() == 64 && clean.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Ok(self.store.artifacts_dir().join(clean));
            }
            if (8..64).contains(&clean.len()) && clean.bytes().all(|b| b.is_ascii_hexdigit()) {
                let mut matches: Vec<&str> = state
                    .artifacts
                    .keys()
                    .filter(|h| h.starts_with(&clean))
                    .map(String::as_str)
                    .collect();
                if matches.len() == 1 {
                    return Ok(self.store.artifacts_dir().join(matches[0]));
                }
                if matches.len() > 1 {
                    return Err(RuntimeError::Denied(format!(
                        "ambiguous artifact hash prefix '{raw_hash}' ({} matches)",
                        matches.len()
                    )));
                }
                // Fallback scan on disk if an artifact was written moments ago.
                matches.clear();
                let mut disk_matches: Vec<String> = Vec::new();
                if let Ok(entries) = fs::read_dir(self.store.artifacts_dir()) {
                    for entry in entries.flatten() {
                        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                        if name.len() == 64
                            && name.bytes().all(|b| b.is_ascii_hexdigit())
                            && name.starts_with(&clean)
                        {
                            disk_matches.push(name);
                        }
                    }
                }
                if disk_matches.len() == 1 {
                    return Ok(self.store.artifacts_dir().join(&disk_matches[0]));
                }
                if disk_matches.len() > 1 {
                    return Err(RuntimeError::Denied(format!(
                        "ambiguous artifact hash prefix '{raw_hash}' ({} matches)",
                        disk_matches.len()
                    )));
                }
                return Err(RuntimeError::Denied(format!(
                    "unknown artifact hash prefix '{raw_hash}'"
                )));
            }
            return Err(RuntimeError::Denied(format!(
                "invalid artifact hash '{raw_hash}'"
            )));
        }
        if let Some(rest) = spec.strip_prefix("repo:") {
            let (repo_id, rel) = rest.split_once('/').unwrap_or((rest, ""));
            let key = format!("repo:{repo_id}");
            let Some(TargetSpec::RepoPath { path, .. }) = state.targets.get(&key) else {
                return Err(RuntimeError::Denied(format!(
                    "unknown repo target '{repo_id}'"
                )));
            };
            let base = PathBuf::from(path);
            return if rel.is_empty() {
                Ok(base)
            } else {
                resolve_jailed_path(&base, rel, false)
            };
        }
        if let Some(bin_id) = spec.strip_prefix("binary:") {
            let key = format!("binary:{bin_id}");
            let Some(TargetSpec::BinaryFile { path, .. }) = state.targets.get(&key) else {
                return Err(RuntimeError::Denied(format!(
                    "unknown binary target '{bin_id}'"
                )));
            };
            return Ok(PathBuf::from(path));
        }
        let norm = normalize_workspace_rel_path(spec);
        if norm.is_empty() {
            LocalWorkspaceSandbox::new(self.store.workspace_dir()).prepare()?;
            return Ok(self.store.workspace_dir());
        }
        let primary = resolve_jailed_path(&self.store.workspace_dir(), norm, true)?;
        if !primary.exists() {
            // Backward-compatible fallback for legacy Cases that wrote into a real nested
            // `workspace/workspace/<norm>` directory before the self-symlink guard.
            let legacy_nested_root = self.store.workspace_dir().join("workspace");
            if fs::symlink_metadata(&legacy_nested_root)
                .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
                && let Ok(fallback) = resolve_jailed_path(&legacy_nested_root, norm, false)
                && fallback.exists()
            {
                return Ok(fallback);
            }
        }
        Ok(primary)
    }

    pub fn fs_read(
        &self,
        path_spec: &str,
        start_line: Option<usize>,
        end_line: Option<usize>,
    ) -> Result<String> {
        let state = self.store.read_arc()?;
        let path = self.resolve_readable_path(&state, path_spec)?;
        let file = open_nofollow_read(&path)?;
        let declared_len = file.metadata().map(|m| m.len() as usize).unwrap_or(0);
        let mut bytes = Vec::with_capacity(declared_len.min(MAX_READ_BYTES + 1).max(256));
        file.take(MAX_READ_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        let was_truncated = bytes.len() > MAX_READ_BYTES || declared_len > MAX_READ_BYTES;
        let total_bytes = declared_len.max(bytes.len());
        let slice = &bytes[..bytes.len().min(MAX_READ_BYTES)];
        let text = String::from_utf8_lossy(slice);
        if start_line.is_none() && end_line.is_none() {
            let mut out = text.into_owned();
            if was_truncated {
                out.push_str(&format!(
                    "\n[TRUNCATED: file is {total_bytes} bytes; read capped at {MAX_READ_BYTES} bytes — use fs_search or shell_exec to inspect later offsets]"
                ));
            }
            return Ok(out);
        }
        let start = start_line.unwrap_or(1).max(1);
        let end = end_line.unwrap_or(usize::MAX);
        let mut out: Vec<String> = text
            .lines()
            .enumerate()
            .filter_map(|(i, line)| {
                let ln = i + 1;
                (ln >= start && ln <= end).then(|| format!("{ln}: {line}"))
            })
            .collect();
        if was_truncated {
            let loaded_lines = text.lines().count();
            if out.is_empty() || end >= loaded_lines {
                out.push(format!(
                    "[TRUNCATED: file is {total_bytes} bytes (only first {MAX_READ_BYTES} bytes / {loaded_lines} lines loaded) — use fs_search or shell_exec for later lines]"
                ));
            }
        }
        Ok(out.join("\n"))
    }

    pub fn fs_write(
        &self,
        actor: ActorRole,
        actor_id: &str,
        rel_path: &str,
        content: &[u8],
    ) -> Result<ArtifactMeta> {
        let _guard = self.fs_write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let sandbox = LocalWorkspaceSandbox::new(self.store.workspace_dir());
        sandbox.prepare()?;
        let norm_rel = normalize_workspace_rel_path(rel_path);
        if norm_rel.is_empty() {
            return Err(RuntimeError::Denied(
                "cannot write directly to workspace root directory".into(),
            ));
        }
        let dest = resolve_jailed_path(sandbox.workspace_dir(), norm_rel, true)?;
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        // Re-verify jailed path after creating intermediate directories to prevent symlink race.
        let verified_dest = resolve_jailed_path(sandbox.workspace_dir(), norm_rel, true)?;
        write_nofollow_file(&verified_dest, content)?;
        let meta = self.store.store_artifact(
            actor,
            actor_id,
            "application/octet-stream",
            format!("workspace:{norm_rel}"),
            content,
        )?;
        Ok(meta)
    }

    /// Concurrency-safe atomic append for shared workspace notes (e.g. `RECON_STATE.md`)
    /// so parallel Swarm Workers and Lead never overwrite each other's findings.
    pub fn fs_append(
        &self,
        actor: ActorRole,
        actor_id: &str,
        rel_path: &str,
        content: &[u8],
    ) -> Result<ArtifactMeta> {
        let _guard = self.fs_write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let sandbox = LocalWorkspaceSandbox::new(self.store.workspace_dir());
        sandbox.prepare()?;
        let norm_rel = normalize_workspace_rel_path(rel_path);
        if norm_rel.is_empty() {
            return Err(RuntimeError::Denied(
                "cannot append directly to workspace root directory".into(),
            ));
        }
        let dest = resolve_jailed_path(sandbox.workspace_dir(), norm_rel, true)?;
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        let dest = resolve_jailed_path(sandbox.workspace_dir(), norm_rel, true)?;
        let is_recon_md = dest
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("RECON_STATE.md"));

        if is_recon_md {
            let existing = open_nofollow_read(&dest)
                .ok()
                .and_then(|mut f| {
                    let mut s = String::new();
                    f.read_to_string(&mut s).ok().map(|_| s)
                })
                .unwrap_or_default();
            let incoming = String::from_utf8_lossy(content);
            let merged = merge_dedup_recon_markdown(&existing, &incoming, 24_000);
            write_nofollow_file(&dest, merged.as_bytes())?;
        } else {
            if let Ok(meta) = fs::symlink_metadata(&dest)
                && meta.file_type().is_symlink()
            {
                return Err(RuntimeError::Denied(format!(
                    "refusing to append to symlink '{}'",
                    dest.display()
                )));
            }
            let needs_leading_newline = fs::metadata(&dest).ok().is_some_and(|m| m.len() > 0)
                && !content.starts_with(b"\n");
            let mut opts = OpenOptions::new();
            opts.create(true).append(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.custom_flags(libc::O_NOFOLLOW);
            }
            let mut file = opts.open(&dest)?;
            if needs_leading_newline {
                file.write_all(b"\n")?;
            }
            file.write_all(content)?;
            file.flush()?;
        }
        let meta = self.store.store_artifact(
            actor,
            actor_id,
            "application/octet-stream",
            format!("workspace-append:{norm_rel}"),
            content,
        )?;
        Ok(meta)
    }

    fn inject_slot_cookies(&self, host: &str, slot: &str, headers: &mut BTreeMap<String, String>) {
        let key = format!("{}:{slot}", host.to_ascii_lowercase());
        let jar = {
            let guard = self.slot_cookies.lock().unwrap_or_else(|e| e.into_inner());
            guard.get(&key).cloned()
        };
        let Some(mut merged) = jar.filter(|m| !m.is_empty()) else {
            return;
        };
        // Explicit caller cookies take precedence on key collisions while inheriting slot cookies.
        let existing_key = headers
            .keys()
            .find(|k| k.eq_ignore_ascii_case("cookie"))
            .cloned();
        if let Some(ref k) = existing_key
            && let Some(raw_existing) = headers.get(k)
        {
            for pair in raw_existing.split(';') {
                if let Some((ck, cv)) = pair.trim().split_once('=')
                    && !ck.trim().is_empty()
                {
                    merged.insert(ck.trim().to_string(), cv.trim().to_string());
                }
            }
            headers.remove(k);
        }
        let cookie_hdr = merged
            .into_iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("; ");
        if !cookie_hdr.is_empty() {
            headers.insert("Cookie".into(), cookie_hdr);
        }
    }

    fn store_slot_cookies(&self, host: &str, slot: &str, set_cookies: &[String]) {
        let key = format!("{}:{slot}", host.to_ascii_lowercase());
        let mut guard = self.slot_cookies.lock().unwrap_or_else(|e| e.into_inner());
        let jar = guard.entry(key).or_default();
        for raw in set_cookies {
            let mut parts = raw.split(';');
            let Some(nv) = parts.next() else {
                continue;
            };
            let Some((ck, cv)) = nv.trim().split_once('=') else {
                continue;
            };
            let ck = ck.trim();
            let cv = cv.trim();
            if ck.is_empty() {
                continue;
            }
            let attrs_lc: Vec<String> = parts.map(|p| p.trim().to_ascii_lowercase()).collect();
            let expired = cv.is_empty()
                || attrs_lc
                    .iter()
                    .any(|a| a == "max-age=0" || a.starts_with("max-age=-"));
            if expired {
                jar.remove(ck);
            } else {
                jar.insert(ck.to_string(), cv.to_string());
            }
        }
    }

    pub fn fs_list(&self, dir_spec: Option<&str>) -> Result<Vec<String>> {
        let state = self.store.read_arc()?;
        let root = match dir_spec.filter(|s| !s.trim().is_empty()) {
            Some(spec) => self.resolve_readable_path(&state, spec)?,
            None => {
                LocalWorkspaceSandbox::new(self.store.workspace_dir()).prepare()?;
                self.store.workspace_dir()
            }
        };
        let mut results = Vec::new();
        collect_paths(&root, &root, &mut results, 500);
        results.sort();
        Ok(results)
    }

    pub fn fs_search(
        &self,
        pattern: &str,
        scope_spec: Option<&str>,
        max_hits: usize,
    ) -> Result<Vec<FileSearchHit>> {
        let re = Regex::new(pattern)?;
        let state = self.store.read_arc()?;
        let root = match scope_spec.filter(|s| !s.trim().is_empty()) {
            Some(spec) => self.resolve_readable_path(&state, spec)?,
            None => self.store.workspace_dir(),
        };
        let cap = max_hits.clamp(1, 200);
        let mut files = Vec::new();
        collect_paths(&root, &root, &mut files, 2000);
        let mut hits = Vec::new();
        for rel in files {
            if hits.len() >= cap {
                break;
            }
            let full = root.join(&rel);
            let Ok(meta) = fs::metadata(&full) else {
                continue;
            };
            if !meta.is_file() || meta.len() > MAX_SEARCH_FILE_BYTES {
                continue;
            }
            let Ok(bytes) = fs::read(&full) else {
                continue;
            };
            if bytes.contains(&0) {
                continue;
            }
            let text = String::from_utf8_lossy(&bytes);
            for (idx, line) in text.lines().enumerate() {
                for m in re.find_iter(line).take(MAX_SEARCH_HITS_PER_LINE) {
                    hits.push(FileSearchHit {
                        path: rel.clone(),
                        line: idx + 1,
                        text: extract_match_window(
                            line,
                            m.start(),
                            m.end(),
                            SEARCH_SNIPPET_RADIUS_CHARS,
                        ),
                    });
                    if hits.len() >= cap {
                        break;
                    }
                }
                if hits.len() >= cap {
                    break;
                }
            }
        }
        Ok(hits)
    }

    // -----------------------------------------------------------------------
    // 4. Gen-4 Tool Crystallization
    // -----------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub fn crystallize_tool(
        &self,
        actor: ActorRole,
        actor_id: &str,
        id: impl Into<String>,
        name: impl Into<String>,
        description: impl Into<String>,
        target: Option<String>,
        rel_entrypoint: &str,
        script_bytes: &[u8],
        usage: impl Into<String>,
    ) -> Result<CrystallizedTool> {
        let sandbox = LocalWorkspaceSandbox::new(self.store.workspace_dir());
        sandbox.prepare()?;
        let ws_root = sandbox.workspace_dir();
        let tools_dir = crate::sandbox::ensure_real_dir_within_workspace(ws_root, "tools")?;
        let _ =
            crate::sandbox::resolve_jailed_path_within(ws_root, &tools_dir, rel_entrypoint, false)?;
        let jailed_rel = format!("tools/{}", rel_entrypoint.trim_start_matches('/'));
        let _dest =
            crate::sandbox::write_jailed_file_at(ws_root, &jailed_rel, script_bytes, 0o700, true)?;
        let meta = self.store.store_artifact(
            actor,
            actor_id,
            "text/plain",
            format!("tool:{rel_entrypoint}"),
            script_bytes,
        )?;
        let tool = CrystallizedTool {
            id: id.into(),
            name: name.into(),
            description: description.into(),
            target,
            entrypoint: rel_entrypoint.to_string(),
            content_hash: meta.hash,
            usage: usage.into(),
            created_by: actor_id.to_string(),
            created_at_ms: now_ms(),
            verified: false,
        };
        let state = self
            .store
            .register_crystallized_tool(actor, actor_id, tool.clone())?;
        let _ = self.events.send(RuntimeEvent::ToolCrystallized {
            case_id: state.case_id.clone(),
            tool: tool.clone(),
        });
        let _ = self.events.send(RuntimeEvent::CaseUpdated {
            case_id: state.case_id.clone(),
            revision: state.revision,
        });
        Ok(tool)
    }

    /// Execute a registered `CrystallizedTool` from `workspace/tools/<entrypoint>` inside the
    /// Case sandbox, capturing stdout/stderr as immutable BLAKE3 artifacts without flooding
    /// the Case ledger with hundreds of individual HTTP requests.
    pub async fn run_crystallized_tool(
        &self,
        actor: ActorRole,
        actor_id: &str,
        tool_id: &str,
        extra_args: Vec<String>,
        stdin: Option<String>,
        timeout_secs: u64,
        action_class: RiskActionClass,
    ) -> Result<ShellExecResponse> {
        self.run_crystallized_tool_with_intent(
            actor,
            actor_id,
            tool_id,
            extra_args,
            stdin,
            timeout_secs,
            action_class,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn run_crystallized_tool_with_intent(
        &self,
        actor: ActorRole,
        actor_id: &str,
        tool_id: &str,
        extra_args: Vec<String>,
        stdin: Option<String>,
        timeout_secs: u64,
        action_class: RiskActionClass,
        intent_id: Option<String>,
    ) -> Result<ShellExecResponse> {
        let state = self.store.read_arc()?;
        let tool = state
            .crystallized_tools
            .get(tool_id)
            .ok_or_else(|| {
                RuntimeError::Denied(format!(
                    "unknown crystallized_tool '{tool_id}' — register it via crystallize_tool first"
                ))
            })?
            .clone();
        let entry_rel = format!("tools/{}", tool.entrypoint.trim_start_matches('/'));
        let lower = tool.entrypoint.to_ascii_lowercase();
        let (command, mut args) = if lower.ends_with(".py") {
            ("python3".to_string(), vec![entry_rel])
        } else if lower.ends_with(".sh") {
            ("bash".to_string(), vec![entry_rel])
        } else if lower.ends_with(".js") || lower.ends_with(".mjs") {
            ("node".to_string(), vec![entry_rel])
        } else {
            (format!("./{entry_rel}"), Vec::new())
        };
        args.extend(extra_args);
        self.exec_shell(
            actor,
            actor_id,
            ShellExecRequest {
                command,
                args,
                cwd: None,
                env: BTreeMap::new(),
                stdin,
                timeout_secs: timeout_secs.clamp(5, 300),
                action_class,
                target: tool.target,
                intent_id,
                session_slot: None,
            },
        )
        .await
    }

    // -----------------------------------------------------------------------
    // 5. Truth Gate #2: Multi-Domain Independent Verification Runner
    // -----------------------------------------------------------------------

    pub async fn run_verification(
        &self,
        verifier_id: &str,
        verifier_model: Option<String>,
        finding_id: &str,
    ) -> Result<VerificationReceipt> {
        self.run_verification_target(verifier_id, verifier_model, finding_id, None)
            .await
    }

    /// Independently replay and verify a child `FindingInstance` (`#84` Truth Gate #2),
    /// escalating parent `severity_candidate` monotonically ONLY if the instance passes
    /// verification and the parent finding is not Operator-Signed.
    pub async fn run_instance_verification(
        &self,
        verifier_id: &str,
        verifier_model: Option<String>,
        finding_id: &str,
        instance_id: &str,
    ) -> Result<VerificationReceipt> {
        self.run_verification_target(verifier_id, verifier_model, finding_id, Some(instance_id))
            .await
    }

    async fn run_verification_target(
        &self,
        verifier_id: &str,
        verifier_model: Option<String>,
        raw_finding_id: &str,
        instance_id: Option<&str>,
    ) -> Result<VerificationReceipt> {
        let state = self.store.read_arc()?;
        let finding = state
            .findings
            .get(raw_finding_id)
            .ok_or_else(|| RuntimeError::Denied(format!("unknown finding '{raw_finding_id}'")))?
            .clone();
        let target_spec: VerificationSpec = match instance_id {
            Some(iid) => {
                let inst = finding
                    .instances
                    .iter()
                    .find(|i| i.id == iid)
                    .ok_or_else(|| {
                        RuntimeError::Denied(format!(
                            "unknown instance '{iid}' on finding '{raw_finding_id}'"
                        ))
                    })?;
                inst.verification.clone().ok_or_else(|| {
                    RuntimeError::Denied(format!(
                        "instance '{iid}' on finding '{raw_finding_id}' has no VerificationSpec"
                    ))
                })?
            }
            None => finding.verification.clone(),
        };
        let spec_hash = target_spec.canonical_hash();
        let finding_id: (&str, Option<&str>) = (raw_finding_id, instance_id);

        let (mut outcome, mut summary, raw_report) = match &target_spec {
            VerificationSpec::HttpReplay {
                method,
                url,
                headers,
                body,
                expect_status,
                expect_body_contains,
                negative_control_url,
                negative_control_method,
                negative_control_headers,
                negative_control_body,
                negative_control_must_not_contain,
                object_id_location,
                sentinel_object_id,
            } => {
                let mut pos = match self
                    .http_request(
                        ActorRole::Verifier,
                        verifier_id,
                        HttpProbeRequest {
                            method: method.clone(),
                            url: url.clone(),
                            headers: headers.clone(),
                            body: body.clone(),
                            timeout_secs: Some(30),
                            intent_id: None,
                            session_slot: None,
                            follow_redirects: false,
                            auth_role: None,
                        },
                    )
                    .await
                {
                    Ok(resp) => resp,
                    Err(RuntimeError::Http(e)) => {
                        let msg = format!(
                            "http_replay transport error for {url} (verify upstream_proxy if behind VPN/Burp): {e}"
                        );
                        return self.record_inconclusive_receipt(
                            verifier_id,
                            verifier_model,
                            finding_id,
                            Some(spec_hash),
                            msg.clone(),
                            serde_json::json!({
                                "kind": "http_replay",
                                "status": "inconclusive",
                                "error": msg,
                            }),
                        );
                    }
                    Err(RuntimeError::Io(e)) => {
                        let msg = format!("http_replay DNS/transport error for {url}: {e}");
                        return self.record_inconclusive_receipt(
                            verifier_id,
                            verifier_model,
                            finding_id,
                            Some(spec_hash),
                            msg.clone(),
                            serde_json::json!({
                                "kind": "http_replay",
                                "status": "inconclusive",
                                "error": msg,
                            }),
                        );
                    }
                    // A replay the runtime refused to send (operator ban, policy, or an
                    // approval nobody granted) proves nothing either way.
                    Err(err) => match verification_not_executed_reason(&err) {
                        Some(why) => {
                            return self.record_inconclusive_receipt(
                                verifier_id,
                                verifier_model,
                                finding_id,
                                Some(spec_hash),
                                format!("verification replay was not executed: {why}"),
                                serde_json::json!({
                                    "kind": "http_replay",
                                    "status": "inconclusive_not_executed",
                                    "reason": why,
                                }),
                            );
                        }
                        None => return Err(err),
                    },
                };
                let mut pos_full_body = self
                    .load_captured_json_str(&pos.artifact_hash, "/response/body")
                    .unwrap_or_else(|| pos.body_preview.clone());

                let had_credential_headers = headers.keys().any(|k| is_credential_header_name(k));
                let mut hit_expired_auth_wall = is_expired_auth_wall_response(
                    pos.status,
                    &pos_full_body,
                    *expect_status,
                    expect_body_contains.as_deref(),
                    had_credential_headers,
                );
                let mut refreshed_profile_used: Option<String> = None;
                if hit_expired_auth_wall {
                    for (prof_name, prof_hdrs) in self.load_workspace_auth_profile_headers() {
                        let merged_hdrs = merge_refreshed_session_headers(headers, &prof_hdrs);
                        if merged_hdrs == *headers {
                            continue;
                        }
                        if let Ok(retry_resp) = self
                            .http_request(
                                ActorRole::Verifier,
                                verifier_id,
                                HttpProbeRequest {
                                    method: method.clone(),
                                    url: url.clone(),
                                    headers: merged_hdrs,
                                    body: body.clone(),
                                    timeout_secs: Some(30),
                                    intent_id: None,
                                    session_slot: None,
                                    follow_redirects: false,
                                    auth_role: None,
                                },
                            )
                            .await
                        {
                            let retry_body = self
                                .load_captured_json_str(&retry_resp.artifact_hash, "/response/body")
                                .unwrap_or_else(|| retry_resp.body_preview.clone());
                            let still_wall = is_expired_auth_wall_response(
                                retry_resp.status,
                                &retry_body,
                                *expect_status,
                                expect_body_contains.as_deref(),
                                true,
                            );
                            pos = retry_resp;
                            pos_full_body = retry_body;
                            hit_expired_auth_wall = still_wall;
                            if !still_wall {
                                refreshed_profile_used = Some(prof_name);
                                break;
                            }
                        }
                    }
                }

                let mut ok = true;
                let mut notes = vec![format!(
                    "positive status={} len={}{}",
                    pos.status,
                    pos.body_len,
                    refreshed_profile_used
                        .as_deref()
                        .map(|p| format!(" (refreshed via auth_profile '{p}')"))
                        .unwrap_or_default()
                )];
                if let Some(want) = expect_status
                    && pos.status != *want
                {
                    ok = false;
                    notes.push(format!("expected status {want}, got {}", pos.status));
                }
                if let Some(needle) = expect_body_contains
                    && !pos_full_body.contains(needle)
                {
                    ok = false;
                    notes.push(format!("positive body missing '{needle}'"));
                }
                if !ok && hit_expired_auth_wall {
                    notes.push(
                        "authentication session expired during replay (got login/401/403 wall); refresh `workspace/auth_profiles.json` and re-verify"
                            .into(),
                    );
                    return self.record_inconclusive_receipt(
                        verifier_id,
                        verifier_model,
                        finding_id,
                        Some(spec_hash),
                        notes.join("; "),
                        serde_json::json!({
                            "kind": "http_replay",
                            "status": "inconclusive_auth_expired",
                            "notes": notes,
                            "artifact": pos.artifact_hash,
                        }),
                    );
                }
                let has_positive_needle = expect_body_contains
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty());
                let has_negative_diff = negative_control_url
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty())
                    && negative_control_must_not_contain
                        .as_deref()
                        .is_some_and(|s| !s.trim().is_empty());
                if ok && !has_positive_needle && !has_negative_diff {
                    ok = false;
                    notes.push(
                        "falsified: vacuous status-only http_replay spec (must assert non-empty expect_body_contains or negative_control differential)"
                            .into(),
                    );
                }

                // Truth Gate #2 (#85 / #87): Gate A for BrokenAccessControl / PrivilegeEscalation
                // when `pos.status >= 400`. Unqualified error responses (e.g. shared downstream SDK
                // 401/500 or router 404/405) are Falsified; error-differential auth-middleware
                // bypasses are allowed ONLY when `negative_control_url` is declared and ALL 4
                // differential assertions hold.
                let is_bac_or_pe = matches!(
                    finding.class,
                    holmes_kernel::FindingClass::BrokenAccessControl
                        | holmes_kernel::FindingClass::PrivilegeEscalation
                );
                let has_declared_neg_url = negative_control_url
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty());
                let is_error_diff_mode = is_bac_or_pe && pos.status >= 400;
                if ok && is_error_diff_mode {
                    if !has_declared_neg_url {
                        ok = false;
                        notes.push(format!(
                            "falsified: {:?} http_replay returned error status {} (must prove 2xx/3xx unauthorized access or supply negative_control_url for business-4xx differential)",
                            finding.class, pos.status
                        ));
                    } else if !(400..500).contains(&pos.status)
                        || matches!(pos.status, 401 | 403 | 404 | 405 | 429)
                    {
                        ok = false;
                        notes.push(format!(
                            "falsified: {:?} http_replay returned error status {} (error-differential proof requires business-layer 4xx positive status excluding 401/403/404/405/429 and 5xx)",
                            finding.class, pos.status
                        ));
                    } else if !has_positive_needle {
                        ok = false;
                        notes.push(format!(
                            "falsified: {:?} http_replay returned error status {} without non-empty expect_body_contains business-error signature",
                            finding.class, pos.status
                        ));
                    }
                }

                // Reflected/HTTP CrossSiteScripting contract: JSON / plain-text responses and
                // HTML/Unicode-escaped reflections (`\u003c`, `&lt;`) are not executable XSS (#40).
                if ok && finding.class == holmes_kernel::FindingClass::CrossSiteScripting {
                    let resp_ct = pos
                        .headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                        .map(|(_, v)| v.to_ascii_lowercase())
                        .unwrap_or_default();
                    let non_renderable_ct = resp_ct.contains("application/json")
                        || resp_ct.contains("problem+json")
                        || resp_ct.contains("text/plain")
                        || resp_ct.contains("text/csv")
                        || resp_ct.contains("application/octet-stream");
                    let has_unescaped_xss_sink = html_has_unescaped_executable_sink(&pos_full_body);
                    let needle_only_escaped = expect_body_contains.as_deref().is_some_and(|n| {
                        let n_lc = n.to_ascii_lowercase();
                        (n_lc.contains("\\u003c") || n_lc.contains("&lt;") || n_lc.contains("%3c"))
                            && !n_lc.contains('<')
                    });
                    let reflection_escaped_around_needle =
                        expect_body_contains.as_deref().is_some_and(|needle| {
                            !needle.trim().is_empty()
                                && !xss_needle_has_unescaped_reflection_context(
                                    &pos_full_body,
                                    needle,
                                )
                        });
                    if non_renderable_ct
                        || needle_only_escaped
                        || !has_unescaped_xss_sink
                        || reflection_escaped_around_needle
                    {
                        ok = false;
                        notes.push(format!(
                            "falsified by CrossSiteScripting contract: content-type='{}', unescaped_sink={has_unescaped_xss_sink}, escaped_reflection={reflection_escaped_around_needle}",
                            if resp_ct.is_empty() { "(none)" } else { &resp_ct }
                        ));
                    }
                }

                let asserts_html = expect_body_contains.as_deref().is_some_and(|n| {
                    let lc = n.to_ascii_lowercase();
                    lc.contains("<script")
                        || lc.contains("onerror=")
                        || lc.contains("onload=")
                        || lc.contains("<svg")
                });
                if ok
                    && !asserts_html
                    && finding.class != holmes_kernel::FindingClass::CrossSiteScripting
                    && let Ok(parsed_pos_url) = Url::parse(url)
                    && let Some(s404) = crate::telemetry::detect_spa_soft_404(
                        pos.status,
                        parsed_pos_url.path(),
                        &pos.headers,
                        &pos_full_body,
                    )
                {
                    ok = false;
                    notes.push(format!("falsified by SPA Soft-404 guard: {s404}"));
                }

                if ok
                    && let Some(neg_url) = negative_control_url
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                {
                    let neg_method = negative_control_method
                        .clone()
                        .unwrap_or_else(|| method.clone());
                    let neg_body = negative_control_body
                        .clone()
                        .or_else(|| if neg_url == url { body.clone() } else { None });
                    let neg = match self
                        .execute_verification_control_probe(
                            verifier_id,
                            HttpProbeRequest {
                                method: neg_method.clone(),
                                url: neg_url.to_string(),
                                headers: negative_control_headers.clone(),
                                body: neg_body,
                                timeout_secs: Some(30),
                                intent_id: None,
                                session_slot: None,
                                follow_redirects: false,
                                auth_role: None,
                            },
                        )
                        .await
                    {
                        Ok(resp) => resp,
                        Err(why) => {
                            return self.record_inconclusive_receipt(
                                verifier_id,
                                verifier_model,
                                finding_id,
                                Some(spec_hash),
                                format!("negative control was not executed: {why}"),
                                serde_json::json!({
                                    "kind": "http_replay",
                                    "status": "inconclusive_not_executed",
                                    "negative_control_status": "not_executed",
                                    "reason": why,
                                    "notes": notes,
                                }),
                            );
                        }
                    };
                    let neg_full_body = self
                        .load_captured_json_str(&neg.artifact_hash, "/response/body")
                        .unwrap_or_else(|| neg.body_preview.clone());
                    notes.push(format!(
                        "negative_control ({neg_method}) status={}",
                        neg.status
                    ));
                    if let Some(forbidden) = negative_control_must_not_contain
                        && neg_full_body.contains(forbidden)
                    {
                        ok = false;
                        notes.push(format!(
                            "negative control unexpectedly contained '{forbidden}'"
                        ));
                    }
                    if ok && is_error_diff_mode {
                        if !matches!(neg.status, 401 | 403) || neg.status == pos.status {
                            ok = false;
                            notes.push(format!(
                                "falsified: error-differential negative control must return auth-denial 401/403 != pos.status ({}), got neg.status={}",
                                pos.status, neg.status
                            ));
                        }
                        if let Some(needle) = expect_body_contains
                            .as_deref()
                            .filter(|s| !s.trim().is_empty())
                            && neg_full_body.contains(needle)
                        {
                            ok = false;
                            notes.push(format!(
                                "falsified: negative control also contained positive business-error needle '{needle}'"
                            ));
                        }
                    }
                } else if ok
                    && is_bac_or_pe
                    && matches!(method.to_ascii_uppercase().as_str(), "GET" | "HEAD")
                    && headers.keys().any(|k| is_credential_header_name(k))
                {
                    let anon_headers: BTreeMap<String, String> = headers
                        .iter()
                        .filter(|(k, _)| !is_credential_header_name(k))
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect();
                    let anon_resp = match self
                        .execute_verification_control_probe(
                            verifier_id,
                            HttpProbeRequest {
                                method: method.clone(),
                                url: url.clone(),
                                headers: anon_headers,
                                body: body.clone(),
                                timeout_secs: Some(20),
                                intent_id: None,
                                session_slot: None,
                                follow_redirects: false,
                                auth_role: None,
                            },
                        )
                        .await
                    {
                        Ok(resp) => resp,
                        Err(why) => {
                            return self.record_inconclusive_receipt(
                                verifier_id,
                                verifier_model,
                                finding_id,
                                Some(spec_hash),
                                format!("unauthenticated baseline control was not executed: {why}"),
                                serde_json::json!({
                                    "kind": "http_replay",
                                    "status": "inconclusive_not_executed",
                                    "anon_baseline_status": "not_executed",
                                    "reason": why,
                                    "notes": notes,
                                }),
                            );
                        }
                    };
                    let anon_body = self
                        .load_captured_json_str(&anon_resp.artifact_hash, "/response/body")
                        .unwrap_or_else(|| anon_resp.body_preview.clone());
                    let same_as_pos = match expect_body_contains
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                    {
                        Some(n) => anon_body.contains(n),
                        None => {
                            anon_body == pos_full_body
                                && anon_body.len().abs_diff(pos_full_body.len()) <= 16
                        }
                    };
                    if (200..300).contains(&anon_resp.status) && same_as_pos {
                        ok = false;
                        notes.push(format!(
                            "falsified: unauthenticated baseline returned matching {} response (len={}; public resource, not BrokenAccessControl)",
                            anon_resp.status,
                            anon_body.len()
                        ));
                    }
                }
                // Truth Gate #2 (#85 / #87): Gate B ignored-object-ID sentinel control for
                // idempotent GET/HEAD BrokenAccessControl (and object-scoped PrivilegeEscalation)
                // claims. Declaration-first: uses `object_id_location` + shape-validated/random
                // `sentinel_object_id` and `expect_body_contains` needle without length-diff bypass;
                // never swallows transport/policy errors as Verified.
                let has_declared_id_slot = object_id_location
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty());
                let gate_b_class_eligible = finding.class
                    == holmes_kernel::FindingClass::BrokenAccessControl
                    || (finding.class == holmes_kernel::FindingClass::PrivilegeEscalation
                        && (is_error_diff_mode || has_declared_id_slot));
                let gate_b_status_eligible = (200..300).contains(&pos.status) || is_error_diff_mode;
                if ok
                    && gate_b_class_eligible
                    && matches!(method.to_ascii_uppercase().as_str(), "GET" | "HEAD")
                    && gate_b_status_eligible
                {
                    let entropy = *Uuid::new_v4().as_bytes();
                    let resolved_sentinel: Option<(String, String, &'static str)> = if let Some(
                        loc,
                    ) =
                        object_id_location
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                    {
                        match holmes_kernel::resolve_url_object_id_slot(url, loc) {
                            Ok((slot, orig_id)) => {
                                let chosen_id = match sentinel_object_id
                                    .as_deref()
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                {
                                    Some(explicit)
                                        if holmes_kernel::sentinel_matches_id_shape(
                                            &orig_id, explicit,
                                        ) =>
                                    {
                                        explicit.to_string()
                                    }
                                    Some(_) => {
                                        notes.push(
                                                "sentinel_object_id did not match original ID shape; substituted shape-preserving random sentinel"
                                                    .into(),
                                            );
                                        holmes_kernel::synthesize_sentinel_for_id(
                                            &orig_id, &entropy,
                                        )
                                    }
                                    None => holmes_kernel::synthesize_sentinel_for_id(
                                        &orig_id, &entropy,
                                    ),
                                };
                                let slot_label = match slot {
                                    holmes_kernel::ResolvedObjectIdSlot::PathSegment(_) => "path",
                                    holmes_kernel::ResolvedObjectIdSlot::QueryParam(_) => "query",
                                };
                                holmes_kernel::rewrite_url_object_id(url, &slot, &chosen_id)
                                    .map(|u| (u, chosen_id, slot_label))
                            }
                            Err(err) => {
                                ok = false;
                                notes.push(format!(
                                    "falsified: invalid declared object_id_location: {err}"
                                ));
                                None
                            }
                        }
                    } else {
                        holmes_kernel::substitute_fallback_random_sentinel_url(url, &entropy)
                            .map(|(u, sid)| (u, sid, "path"))
                    };

                    if ok
                        && let Some((sentinel_url, sentinel_id, slot_label)) = resolved_sentinel
                        && negative_control_url.as_deref() != Some(sentinel_url.as_str())
                    {
                        let sentinel_resp = match self
                            .execute_verification_control_probe(
                                verifier_id,
                                HttpProbeRequest {
                                    method: method.clone(),
                                    url: sentinel_url.clone(),
                                    headers: headers.clone(),
                                    body: body.clone(),
                                    timeout_secs: Some(20),
                                    intent_id: None,
                                    session_slot: None,
                                    follow_redirects: false,
                                    auth_role: None,
                                },
                            )
                            .await
                        {
                            Ok(resp) => resp,
                            Err(why) => {
                                return self.record_inconclusive_receipt(
                                    verifier_id,
                                    verifier_model,
                                    finding_id,
                                    Some(spec_hash),
                                    format!("Gate B sentinel control was not executed: {why}"),
                                    serde_json::json!({
                                        "kind": "http_replay",
                                        "status": "inconclusive_not_executed",
                                        "sentinel_status": "not_executed",
                                        "sentinel_url": sentinel_url,
                                        "reason": why,
                                        "notes": notes,
                                    }),
                                );
                            }
                        };
                        let sentinel_body = self
                            .load_captured_json_str(&sentinel_resp.artifact_hash, "/response/body")
                            .unwrap_or_else(|| sentinel_resp.body_preview.clone());
                        notes.push(format!(
                            "sentinel_control ({slot_label}={sentinel_id}) status={}",
                            sentinel_resp.status
                        ));
                        match expect_body_contains
                            .as_deref()
                            .filter(|s| !s.trim().is_empty())
                        {
                            Some(needle) => {
                                if sentinel_resp.status == pos.status
                                    && sentinel_body.contains(needle)
                                {
                                    ok = false;
                                    notes.push(format!(
                                        "falsified: handler ignored {slot_label} object identifier (non-existent sentinel '{sentinel_id}' returned {} response still containing declared needle, len={})",
                                        sentinel_resp.status,
                                        sentinel_body.len()
                                    ));
                                }
                            }
                            None => {
                                notes.push(
                                    "hint: declare a victim-specific expect_body_contains needle instead of relying on body-length fallback"
                                        .into(),
                                );
                                if sentinel_resp.status == pos.status
                                    && sentinel_body == pos_full_body
                                    && sentinel_body.len().abs_diff(pos_full_body.len()) <= 16
                                {
                                    ok = false;
                                    notes.push(format!(
                                        "falsified: handler ignored {slot_label} object identifier (non-existent sentinel '{sentinel_id}' returned identical {} response, len={})",
                                        sentinel_resp.status,
                                        sentinel_body.len()
                                    ));
                                }
                            }
                        }
                    }
                }
                let verdict = if ok {
                    VerificationOutcome::Verified
                } else {
                    VerificationOutcome::Falsified
                };
                (
                    verdict,
                    notes.join("; "),
                    serde_json::json!({ "kind": "http_replay", "ok": ok, "notes": notes, "artifact": pos.artifact_hash }),
                )
            }

            VerificationSpec::CommandPoC {
                command,
                args,
                cwd,
                expect_exit_code,
                expect_stdout_contains,
                expect_stderr_contains,
                timeout_secs,
                ..
            } => {
                let (exec_cmd, exec_args) = normalize_shell_command_and_args(command, args);
                let norm_cwd = cwd
                    .as_deref()
                    .map(normalize_workspace_rel_path)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned);
                let cmd_action_class = verifier_command_action_class(
                    self.store.workspace_dir().as_path(),
                    command,
                    args,
                );
                let is_local_only_target = finding.target.starts_with("repo:")
                    || finding.target.starts_with("binary:")
                    || finding.target.starts_with("lab:");
                if !is_local_only_target {
                    let _ = self.ensure_proxy().await;
                }
                let poc_started_ms = now_ms();
                let res = match self
                    .exec_shell(
                        ActorRole::Verifier,
                        verifier_id,
                        ShellExecRequest {
                            command: exec_cmd,
                            args: exec_args,
                            cwd: norm_cwd,
                            env: BTreeMap::new(),
                            stdin: None,
                            timeout_secs: *timeout_secs,
                            action_class: cmd_action_class,
                            target: Some(finding.target.clone()),
                            intent_id: None,
                            session_slot: None,
                        },
                    )
                    .await
                {
                    Ok(res) => res,
                    Err(err) => match verification_not_executed_reason(&err) {
                        Some(why) => {
                            return self.record_inconclusive_receipt(
                                verifier_id,
                                verifier_model,
                                finding_id,
                                Some(spec_hash),
                                format!("PoC was not executed: {why}"),
                                serde_json::json!({
                                    "kind": "command_poc",
                                    "status": "inconclusive_not_executed",
                                    "reason": why,
                                }),
                            );
                        }
                        None => return Err(err),
                    },
                };
                let full_stdout = self
                    .load_captured_json_str(&res.artifact_hash, "/stdout")
                    .unwrap_or_else(|| res.stdout_preview.clone());
                let full_stderr = self
                    .load_captured_json_str(&res.artifact_hash, "/stderr")
                    .unwrap_or_else(|| res.stderr_preview.clone());
                let script_invocation_broken = matches!(res.exit_code, Some(2 | 126 | 127))
                    && *expect_exit_code != res.exit_code
                    && (full_stderr.contains("No such file or directory")
                        || full_stderr.contains("can't open file")
                        || full_stderr.contains("SyntaxError")
                        || full_stderr.contains("ModuleNotFoundError")
                        || full_stderr.contains("ImportError")
                        || full_stderr.contains("command not found"));
                let mut ok = !res.timed_out && !script_invocation_broken;
                let mut notes = vec![format!(
                    "exit_code={:?} timed_out={}",
                    res.exit_code, res.timed_out
                )];
                if script_invocation_broken {
                    let err_line = full_stderr
                        .lines()
                        .rfind(|l| !l.trim().is_empty())
                        .unwrap_or("PoC script execution error");
                    notes.push(format!("script invocation error: {err_line}"));
                }
                let has_out_needle = expect_stdout_contains
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty())
                    || expect_stderr_contains
                        .as_deref()
                        .is_some_and(|s| !s.trim().is_empty());
                if ok && !has_out_needle {
                    ok = false;
                    notes.push(
                        "falsified: vacuous command_poc without non-empty expect_stdout_contains or expect_stderr_contains"
                            .into(),
                    );
                }
                let cmd_lc = command.trim().to_ascii_lowercase();
                let full_inline = collect_command_and_referenced_scripts(
                    self.store.workspace_dir().as_path(),
                    command,
                    args,
                );
                let observed_proxy_wire = self.store.read_arc().ok().is_some_and(|after| {
                    after.executions.values().any(|ex| {
                        ex.started_at_ms >= poc_started_ms
                            && matches!(ex.tool.as_str(), "proxy_http" | "proxy_connect")
                            && ex.status == ExecutionStatus::Succeeded
                    })
                });
                let inline_contains_needle = expect_stdout_contains
                    .as_deref()
                    .is_some_and(|n| !n.trim().is_empty() && full_inline.contains(n));
                let inline_prints_literal = {
                    let uncommented: String = full_inline
                        .lines()
                        .map(|l| l.split('#').next().unwrap_or(l))
                        .collect::<Vec<_>>()
                        .join("\n")
                        .to_ascii_lowercase();
                    uncommented.contains("echo ")
                        || uncommented.contains("printf ")
                        || uncommented.contains("print(")
                        || uncommented.contains("sys.stdout.write")
                        || uncommented.contains("console.log(")
                };
                let is_inline_dash_c = args.iter().any(|a| a == "-c") || cmd_lc.contains(" -c ");
                let touches_local_target = (is_local_only_target && !is_inline_dash_c)
                    || ["/targets/", "repo:", "binary:"]
                        .iter()
                        .any(|kw| full_inline.contains(kw));
                let self_echoing = matches!(cmd_lc.as_str(), "echo" | "printf" | "true")
                    || (inline_contains_needle
                        && !observed_proxy_wire
                        && res.receipts_harvested == 0
                        && (!touches_local_target
                            || (!is_local_only_target && inline_prints_literal)));
                if ok && self_echoing {
                    ok = false;
                    notes.push(
                        "falsified: self-echoing command_poc prints its own expected marker without interacting with target"
                            .into(),
                    );
                }
                if let Some(want) = expect_exit_code
                    && res.exit_code != Some(*want)
                {
                    ok = false;
                    notes.push(format!("expected exit {want}, got {:?}", res.exit_code));
                }
                if let Some(needle) = expect_stdout_contains
                    && !full_stdout.contains(needle)
                {
                    ok = false;
                    notes.push(format!("stdout missing '{needle}'"));
                }
                if let Some(needle) = expect_stderr_contains
                    && !full_stderr.contains(needle)
                {
                    ok = false;
                    notes.push(format!("stderr missing '{needle}'"));
                }
                let verdict = if res.timed_out || script_invocation_broken {
                    VerificationOutcome::Inconclusive
                } else if ok {
                    VerificationOutcome::Verified
                } else {
                    VerificationOutcome::Falsified
                };
                (
                    verdict,
                    notes.join("; "),
                    serde_json::json!({ "kind": "command_poc", "ok": ok, "notes": notes, "artifact": res.artifact_hash }),
                )
            }

            VerificationSpec::StaticCodeProof {
                repo_target_id,
                file_path,
                start_line,
                end_line,
                harness_command,
                ..
            } => {
                let excerpt = match self.fs_read(
                    &format!("repo:{repo_target_id}/{file_path}"),
                    Some(*start_line as usize),
                    Some(*end_line as usize),
                ) {
                    Ok(s) => s,
                    Err(err) => match verification_not_executed_reason(&err) {
                        Some(why) => {
                            return self.record_inconclusive_receipt(
                                verifier_id,
                                verifier_model,
                                finding_id,
                                Some(spec_hash),
                                format!("static_code_proof was not executed: {why}"),
                                serde_json::json!({
                                    "kind": "static_code_proof",
                                    "status": "inconclusive_not_executed",
                                    "reason": why,
                                }),
                            );
                        }
                        None => return Err(err),
                    },
                };
                let mut ok = !excerpt.trim().is_empty();
                let mut notes = vec![format!(
                    "verified source slice {file_path}:{start_line}-{end_line} ({} bytes)",
                    excerpt.len()
                )];
                if ok && let Some(cmd_str) = harness_command {
                    let harness_args = vec!["-c".to_string(), cmd_str.clone()];
                    let harness_class = verifier_command_action_class(
                        self.store.workspace_dir().as_path(),
                        "sh",
                        &harness_args,
                    );
                    let res = match self
                        .exec_shell(
                            ActorRole::Verifier,
                            verifier_id,
                            ShellExecRequest {
                                command: "sh".into(),
                                args: harness_args,
                                cwd: None,
                                env: BTreeMap::new(),
                                stdin: None,
                                timeout_secs: 60,
                                action_class: harness_class,
                                target: Some(finding.target.clone()),
                                intent_id: None,
                                session_slot: None,
                            },
                        )
                        .await
                    {
                        Ok(r) => r,
                        Err(err) => match verification_not_executed_reason(&err) {
                            Some(why) => {
                                return self.record_inconclusive_receipt(
                                    verifier_id,
                                    verifier_model,
                                    finding_id,
                                    Some(spec_hash),
                                    format!("static_code_proof harness was not executed: {why}"),
                                    serde_json::json!({
                                        "kind": "static_code_proof",
                                        "status": "inconclusive_not_executed",
                                        "reason": why,
                                    }),
                                );
                            }
                            None => return Err(err),
                        },
                    };
                    if res.exit_code != Some(0) {
                        ok = false;
                        notes.push(format!("harness failed exit={:?}", res.exit_code));
                    } else {
                        notes.push("harness exited 0".into());
                    }
                }
                let verdict = if ok {
                    VerificationOutcome::Verified
                } else {
                    VerificationOutcome::Falsified
                };
                (
                    verdict,
                    notes.join("; "),
                    serde_json::json!({ "kind": "static_code_proof", "ok": ok, "excerpt": excerpt }),
                )
            }

            VerificationSpec::CrashTrace {
                input_artifact_hash,
                runner_command,
                expected_signal_or_sanitizer,
                ..
            } => {
                let seed_bytes = self.store.read_artifact(input_artifact_hash)?;
                let rel_seed = format!("scratch/verify_{}.bin", &input_artifact_hash[..12]);
                if let Err(err) =
                    self.fs_write(ActorRole::Verifier, verifier_id, &rel_seed, &seed_bytes)
                {
                    if let Some(why) = verification_not_executed_reason(&err) {
                        return self.record_inconclusive_receipt(
                            verifier_id,
                            verifier_model,
                            finding_id,
                            Some(spec_hash),
                            format!("crash_trace setup was not executed: {why}"),
                            serde_json::json!({
                                "kind": "crash_trace",
                                "status": "inconclusive_not_executed",
                                "reason": why,
                            }),
                        );
                    }
                    return Err(err);
                }
                let cmd_line = runner_command.replace("{INPUT}", &rel_seed);
                let runner_args = vec!["-c".to_string(), cmd_line];
                let runner_class = verifier_command_action_class(
                    self.store.workspace_dir().as_path(),
                    "sh",
                    &runner_args,
                );
                let res = match self
                    .exec_shell(
                        ActorRole::Verifier,
                        verifier_id,
                        ShellExecRequest {
                            command: "sh".into(),
                            args: runner_args,
                            cwd: None,
                            env: BTreeMap::new(),
                            stdin: None,
                            timeout_secs: 60,
                            action_class: runner_class,
                            target: Some(finding.target.clone()),
                            intent_id: None,
                            session_slot: None,
                        },
                    )
                    .await
                {
                    Ok(r) => r,
                    Err(err) => match verification_not_executed_reason(&err) {
                        Some(why) => {
                            return self.record_inconclusive_receipt(
                                verifier_id,
                                verifier_model,
                                finding_id,
                                Some(spec_hash),
                                format!("crash_trace was not executed: {why}"),
                                serde_json::json!({
                                    "kind": "crash_trace",
                                    "status": "inconclusive_not_executed",
                                    "reason": why,
                                }),
                            );
                        }
                        None => return Err(err),
                    },
                };
                let combined = format!("{}\n{}", res.stdout_preview, res.stderr_preview);
                let matched = combined.contains(expected_signal_or_sanitizer);
                let verdict = if matched {
                    VerificationOutcome::Verified
                } else {
                    VerificationOutcome::Falsified
                };
                (
                    verdict,
                    format!("crash trace match={matched} exit={:?}", res.exit_code),
                    serde_json::json!({ "kind": "crash_trace", "matched": matched, "artifact": res.artifact_hash }),
                )
            }

            VerificationSpec::BrowserCheck {
                start_url,
                expect_dom_or_cookie,
                ..
            } => match self
                .browser_render(ActorRole::Verifier, verifier_id, start_url, 3500)
                .await
            {
                Ok(dom_res) => {
                    let full_dom = self
                        .load_captured_json_str(&dom_res.artifact_hash, "/rendered_dom")
                        .unwrap_or_else(|| dom_res.body_preview.clone());
                    let matched = full_dom.contains(expect_dom_or_cookie);
                    let verdict = if matched {
                        VerificationOutcome::Verified
                    } else {
                        VerificationOutcome::Falsified
                    };
                    (
                        verdict,
                        format!(
                            "headless browser DOM check matched={matched} ({} bytes)",
                            dom_res.body_len
                        ),
                        serde_json::json!({
                            "kind": "browser_check",
                            "matched": matched,
                            "artifact": dom_res.artifact_hash,
                        }),
                    )
                }
                Err(RuntimeError::Sandbox(msg)) if msg.contains("no headless browser binary") => (
                    VerificationOutcome::Inconclusive,
                    format!("headless browser binary not found on host for {start_url}"),
                    serde_json::json!({ "kind": "browser_check", "status": "inconclusive" }),
                ),
                Err(err) => match verification_not_executed_reason(&err) {
                    Some(why) => {
                        return self.record_inconclusive_receipt(
                            verifier_id,
                            verifier_model,
                            finding_id,
                            Some(spec_hash),
                            format!("browser_check was not executed: {why}"),
                            serde_json::json!({
                                "kind": "browser_check",
                                "status": "inconclusive_not_executed",
                                "reason": why,
                            }),
                        );
                    }
                    None => return Err(err),
                },
            },
        };

        // Re-read current finding/instance spec before committing receipt (#47.1 race guard).
        let (finding_id, instance_id) = finding_id;
        if outcome != VerificationOutcome::Inconclusive
            && let Ok(latest) = self.store.read_arc()
            && let Some(cur_finding) = latest.findings.get(finding_id)
        {
            let latest_hash_matches = match instance_id {
                Some(iid) => cur_finding
                    .instances
                    .iter()
                    .find(|i| i.id == iid)
                    .and_then(|i| i.verification.as_ref())
                    .is_some_and(|s| s.canonical_hash() == spec_hash),
                None => cur_finding.verification.canonical_hash() == spec_hash,
            };
            if !latest_hash_matches {
                outcome = VerificationOutcome::Inconclusive;
                summary.push_str(" [inconclusive: verification spec changed concurrently]");
            }
        }

        let artifact_src = match instance_id {
            Some(iid) => format!("verify:{finding_id}:{iid}"),
            None => format!("verify:{finding_id}"),
        };
        let report_meta = self.store.store_artifact(
            ActorRole::Verifier,
            verifier_id,
            "application/json",
            artifact_src,
            &serde_json::to_vec_pretty(&raw_report)?,
        )?;
        let receipt = VerificationReceipt {
            id: format!("ver-{}", &Uuid::new_v4().simple().to_string()[..12]),
            finding_id: finding_id.to_string(),
            verifier_id: verifier_id.to_string(),
            verifier_model,
            verification_hash: Some(spec_hash),
            outcome,
            summary,
            artifact_hashes: [report_meta.hash].into(),
            verified_at_ms: now_ms(),
        };
        let updated = match instance_id {
            Some(iid) => {
                let mut st = self.store.verify_finding_instance(
                    ActorRole::Verifier,
                    verifier_id,
                    finding_id,
                    iid,
                    receipt.clone(),
                )?;
                if receipt.outcome == VerificationOutcome::Verified
                    && let Some(cur_f) = st.findings.get(finding_id)
                    && cur_f.status != FindingStatus::Signed
                    && let Some(cur_inst) = cur_f.instances.iter().find(|i| i.id == iid)
                    && cur_inst.status == holmes_kernel::InstanceVerificationStatus::Verified
                    && let Some(inst_sev) = cur_inst.severity_candidate
                    && inst_sev.severity_rank() > cur_f.severity_candidate.severity_rank()
                {
                    let from_sev = cur_f.severity_candidate;
                    let esc_reason = format!(
                        "Escalated monotonically by independently verified instance '{iid}' at {}",
                        cur_inst.location
                    );
                    if let Ok(esc_st) = self.store.escalate_finding_severity(
                        ActorRole::Verifier,
                        verifier_id,
                        finding_id,
                        iid,
                        from_sev,
                        inst_sev,
                        esc_reason,
                    ) {
                        st = esc_st;
                    }
                }
                st
            }
            None => self
                .store
                .verify_finding(ActorRole::Verifier, verifier_id, receipt.clone())?,
        };
        let new_status = updated
            .findings
            .get(finding_id)
            .map(|f| f.status)
            .unwrap_or(FindingStatus::Candidate);
        let _ = self.events.send(RuntimeEvent::FindingUpdated {
            case_id: updated.case_id.clone(),
            finding_id: finding_id.to_string(),
            status: new_status,
        });
        let _ = self.events.send(RuntimeEvent::CaseUpdated {
            case_id: updated.case_id.clone(),
            revision: updated.revision,
        });
        Ok(receipt)
    }

    fn load_captured_json_str(&self, artifact_hash: &str, pointer: &str) -> Option<String> {
        let bytes = self.store.read_artifact(artifact_hash).ok()?;
        let val: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
        val.pointer(pointer)
            .and_then(serde_json::Value::as_str)
            .map(ToOwned::to_owned)
    }

    fn record_inconclusive_receipt(
        &self,
        verifier_id: &str,
        verifier_model: Option<String>,
        (finding_id, instance_id): (&str, Option<&str>),
        verification_hash: Option<String>,
        summary: String,
        report_json: serde_json::Value,
    ) -> Result<VerificationReceipt> {
        let artifact_src = match instance_id {
            Some(iid) => format!("verify:{finding_id}:{iid}"),
            None => format!("verify:{finding_id}"),
        };
        let report_meta = self.store.store_artifact(
            ActorRole::Verifier,
            verifier_id,
            "application/json",
            artifact_src,
            &serde_json::to_vec_pretty(&report_json)?,
        )?;
        let receipt = VerificationReceipt {
            id: format!("ver-{}", &Uuid::new_v4().simple().to_string()[..12]),
            finding_id: finding_id.to_string(),
            verifier_id: verifier_id.to_string(),
            verifier_model,
            verification_hash,
            outcome: VerificationOutcome::Inconclusive,
            summary,
            artifact_hashes: [report_meta.hash].into(),
            verified_at_ms: now_ms(),
        };
        let updated = match instance_id {
            Some(iid) => self.store.verify_finding_instance(
                ActorRole::Verifier,
                verifier_id,
                finding_id,
                iid,
                receipt.clone(),
            )?,
            None => self
                .store
                .verify_finding(ActorRole::Verifier, verifier_id, receipt.clone())?,
        };
        let _ = self.events.send(RuntimeEvent::CaseUpdated {
            case_id: updated.case_id.clone(),
            revision: updated.revision,
        });
        Ok(receipt)
    }

    fn load_workspace_auth_profile_headers(&self) -> Vec<(String, BTreeMap<String, String>)> {
        let Ok(raw) = self.fs_read("auth_profiles.json", None, None) else {
            return Vec::new();
        };
        let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&raw) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if let Some(arr) = parsed.as_array() {
            for entry in arr {
                let name = entry
                    .get("role")
                    .or_else(|| entry.get("id"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .trim();
                if name.is_empty() {
                    continue;
                }
                let mut hdrs = BTreeMap::new();
                if let (Some(hn), Some(hv)) = (
                    entry.get("header_name").and_then(serde_json::Value::as_str),
                    entry
                        .get("header_value")
                        .and_then(serde_json::Value::as_str),
                ) && !hn.trim().is_empty()
                    && !hv.trim().is_empty()
                {
                    hdrs.insert(hn.to_string(), hv.to_string());
                }
                if let Some(hmap) = entry.get("headers").and_then(serde_json::Value::as_object) {
                    for (k, v) in hmap {
                        if let Some(s) = v.as_str().filter(|s| !s.trim().is_empty()) {
                            hdrs.insert(k.clone(), s.to_string());
                        }
                    }
                }
                if !hdrs.is_empty() {
                    out.push((name.to_string(), hdrs));
                }
            }
        } else if let Some(obj) = parsed.as_object() {
            for (name, val) in obj {
                if name.trim().is_empty() || name.starts_with('_') {
                    continue;
                }
                let mut hdrs = BTreeMap::new();
                if let Some(s) = val.as_str().filter(|s| !s.trim().is_empty()) {
                    hdrs.insert("Cookie".into(), s.to_string());
                } else if let Some(sub) = val.as_object() {
                    for (k, v) in sub {
                        if k.starts_with('_')
                            || k.eq_ignore_ascii_case("notes")
                            || k.eq_ignore_ascii_case("id")
                            || k.eq_ignore_ascii_case("role")
                        {
                            continue;
                        }
                        if let Some(s) = v.as_str().filter(|s| !s.trim().is_empty()) {
                            hdrs.insert(k.clone(), s.to_string());
                        }
                    }
                }
                if !hdrs.is_empty() {
                    out.push((name.clone(), hdrs));
                }
            }
        }
        // Try newest browser-synced sessions first.
        out.reverse();
        out
    }

    /// Render a scope-validated Web/SPA page via local headless Chromium/Chrome (`--headless=new --dump-dom`),
    /// routing all browser navigations & subresources through the Case `EgressProxy` (#29) and resolving
    /// the browser binary strictly from `<platform_root>` (never inside writable `workspace/`, #30).
    pub async fn browser_render(
        &self,
        actor: ActorRole,
        actor_id: &str,
        url_str: &str,
        wait_ms: u64,
    ) -> Result<HttpProbeResponse> {
        let state = self.ensure_runnable(actor)?;
        let parsed = Url::parse(url_str)
            .map_err(|e| RuntimeError::Denied(format!("invalid URL '{url_str}': {e}")))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(RuntimeError::Denied(
                "only http/https URLs are supported".into(),
            ));
        }
        let host = parsed
            .host_str()
            .ok_or_else(|| RuntimeError::Denied("URL is missing host".into()))?
            .to_string();
        let port = parsed.port_or_known_default();
        let canonical_url = parsed.as_str().to_string();
        let pattern_key = format!("BROWSER_RENDER {canonical_url}");
        if let Some(rule) = state.policy.denied_by(&host, parsed.path()) {
            let err = operator_ban_error(rule);
            let denied_id = format!("exec-{}", &Uuid::new_v4().simple().to_string()[..12]);
            let endpoint = denied_observation(&denied_id, "GET", &parsed, None, None, None, actor);
            let _ = self.store.record_execution(ExecutionRecord {
                id: denied_id,
                actor,
                actor_id: actor_id.to_string(),
                tool: "browser_render".into(),
                target: Some(host),
                args_preview: pattern_key,
                status: ExecutionStatus::Denied,
                exit_code: None,
                artifact_hashes: BTreeSet::new(),
                started_at_ms: now_ms(),
                finished_at_ms: Some(now_ms()),
                intent_id: None,
                error: Some(err.to_string()),
                endpoint,
            });
            return Err(err);
        }
        if !state.is_network_in_scope(&host, port) {
            return Err(RuntimeError::Denied(format!(
                "browser_render target '{host}' is out of Case Scope"
            )));
        }
        let has_up = Self::effective_upstream_proxy_checked(&state)?.is_some();
        let target_port = port.unwrap_or(if parsed.scheme() == "https" { 443 } else { 80 });
        let _ = resolve_and_validate_target_addrs(
            &state,
            &host,
            target_port,
            &self.dns_overrides,
            has_up,
        )
        .await?;

        let exec_id = format!("exec-{}", &Uuid::new_v4().simple().to_string()[..12]);
        self.enforce_risk_gate(
            &state,
            &exec_id,
            actor,
            actor_id,
            RiskActionClass::NetworkRead,
            Some(host.clone()),
            &pattern_key,
            &pattern_key,
            true,
        )
        .await?;

        // Re-read fresh Case state after approval wait (#53.6).
        let state = self.ensure_runnable(actor)?;
        if let Some(rule) = state.policy.denied_by(&host, parsed.path()) {
            return Err(operator_ban_error(rule));
        }
        if !state.is_network_in_scope(&host, port) {
            return Err(RuntimeError::Denied(format!(
                "browser_render target '{host}' is no longer in Case Scope"
            )));
        }

        // Resolve browser binary strictly under `<platform_root>` (parent of `<root>/cases/<case>/workspace`),
        // NEVER under the agent-writable `workspace_dir` (#30)!
        let platform_root = self.store.directory().parent().map(Path::to_path_buf);
        let Some(chrome_bin) = locate_headless_browser_binary(platform_root.as_deref()) else {
            return Err(RuntimeError::Sandbox(
                "no headless browser binary (Chrome/Chromium/Brave/Edge) installed on host".into(),
            ));
        };

        // Route headless Chrome through the Case `EgressProxy` (`<-loopback>` disables Chrome's
        // default loopback/link-local bypass) so every redirect hop and subresource is Scope-,
        // DNS-IP-, and operator-ban-checked (#29).
        let egress_proxy_url = self.ensure_proxy().await?;

        let started_at_ms = now_ms();
        let started_inst = Instant::now();
        let budget = wait_ms.clamp(500, 12_000);
        let profile_dir = std::env::temp_dir().join(format!(
            "holmes-headless-{}",
            &Uuid::new_v4().simple().to_string()[..10]
        ));
        let _ = fs::create_dir_all(&profile_dir);

        let no_sandbox_opted_in = std::env::var("HOLMES_CHROME_NO_SANDBOX")
            .ok()
            .is_some_and(|v| {
                matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")
            })
            || {
                #[cfg(unix)]
                {
                    unsafe { libc::geteuid() == 0 }
                }
                #[cfg(not(unix))]
                {
                    false
                }
            };

        let mut cmd = tokio::process::Command::new(&chrome_bin);
        cmd.env_clear()
            .env(
                "PATH",
                std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".into()),
            )
            .env("HOME", &profile_dir)
            .env("TMPDIR", &profile_dir)
            .env("LANG", "C.UTF-8")
            .kill_on_drop(true);
        if let Ok(disp) = std::env::var("DISPLAY") {
            cmd.env("DISPLAY", disp);
        }
        cmd.args([
            "--headless=new",
            "--disable-gpu",
            "--no-first-run",
            "--no-default-browser-check",
            "--ignore-certificate-errors",
            "--disable-extensions",
            &format!("--proxy-server={egress_proxy_url}"),
            "--proxy-bypass-list=<-loopback>",
            &format!("--virtual-time-budget={budget}"),
            &format!("--user-data-dir={}", profile_dir.display()),
        ]);
        if no_sandbox_opted_in {
            cmd.arg("--no-sandbox");
        }
        cmd.args(["--dump-dom", canonical_url.as_str()])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());

        let out_res = tokio::time::timeout(Duration::from_secs(25), cmd.output()).await;
        let _ = fs::remove_dir_all(&profile_dir);

        let output = out_res
            .map_err(|_| RuntimeError::Sandbox("headless browser render timed out".into()))?
            .map_err(RuntimeError::Io)?;
        let dom = String::from_utf8_lossy(&output.stdout).into_owned();
        if dom.contains("blocked by Holmes boundary policy") {
            let err = RuntimeError::Denied(
                "browser_render navigation or redirect blocked by Holmes boundary policy".into(),
            );
            let _ = self.store.record_execution(ExecutionRecord {
                id: exec_id,
                actor,
                actor_id: actor_id.to_string(),
                tool: "browser_render".into(),
                target: Some(host),
                args_preview: pattern_key,
                status: ExecutionStatus::Denied,
                exit_code: output.status.code(),
                artifact_hashes: BTreeSet::new(),
                started_at_ms,
                finished_at_ms: Some(now_ms()),
                intent_id: None,
                error: Some(err.to_string()),
                endpoint: None,
            });
            return Err(err);
        }
        let dom_len = dom.len();
        let capture = serde_json::json!({
            "url": canonical_url,
            "browser": chrome_bin,
            "virtual_time_budget_ms": budget,
            "exit_code": output.status.code(),
            "rendered_dom": dom,
        });
        let meta = self.store.store_artifact(
            ActorRole::Runtime,
            "runtime-broker",
            "application/vnd.holmes.dom+json",
            format!("DOM {url_str}"),
            &serde_json::to_vec_pretty(&capture)?,
        )?;
        let updated = self.store.record_execution(ExecutionRecord {
            id: exec_id.clone(),
            actor,
            actor_id: actor_id.to_string(),
            tool: "browser_render".into(),
            target: Some(host),
            args_preview: pattern_key,
            status: ExecutionStatus::Succeeded,
            exit_code: output.status.code(),
            artifact_hashes: [meta.hash.clone()].into(),
            started_at_ms,
            finished_at_ms: Some(now_ms()),
            intent_id: None,
            error: None,
            endpoint: None,
        })?;
        let _ = self.events.send(RuntimeEvent::ExecutionFinished {
            case_id: updated.case_id.clone(),
            execution_id: exec_id.clone(),
            status: ExecutionStatus::Succeeded,
            exit_code: output.status.code(),
            artifact_hashes: vec![meta.hash.clone()],
            duration_ms: started_inst.elapsed().as_millis() as u64,
        });

        Ok(HttpProbeResponse {
            execution_id: exec_id,
            status: 200,
            final_url: None,
            redirect_location: None,
            headers: BTreeMap::from([("content-type".into(), "text/html".into())]),
            set_cookies: Vec::new(),
            is_binary: false,
            body_preview: dom.chars().take(16_000).collect(),
            body_len: dom_len,
            artifact_hash: meta.hash,
            waf_warning: None,
            soft_404_hint: None,
        })
    }
}

fn locate_headless_browser_binary(hint_dir: Option<&Path>) -> Option<String> {
    crate::browser_bundle::locate_best_browser_binary(hint_dir)
}

fn detect_binary_response(headers: &BTreeMap<String, String>, bytes: &[u8]) -> bool {
    if let Some((_, ct)) = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
    {
        let lower = ct.to_ascii_lowercase();
        if lower.starts_with("image/")
            || lower.starts_with("audio/")
            || lower.starts_with("video/")
            || lower.starts_with("font/")
            || lower.contains("octet-stream")
            || lower.contains("application/pdf")
            || lower.contains("application/zip")
            || lower.contains("application/gzip")
            || lower.contains("application/wasm")
            || lower.contains("application/x-elf")
            || lower.contains("application/x-mach-binary")
        {
            return true;
        }
        if lower.starts_with("text/")
            || lower.contains("json")
            || lower.contains("xml")
            || lower.contains("javascript")
            || lower.contains("html")
        {
            return false;
        }
    }
    let sample = &bytes[..bytes.len().min(4096)];
    if sample.is_empty() {
        return false;
    }
    if sample.contains(&0) {
        return true;
    }
    let non_text = sample
        .iter()
        .filter(|&&b| b < 0x09 || (b > 0x0d && b < 0x20))
        .count();
    non_text * 5 > sample.len()
}

/// Extract a UTF-8 safe snippet centered around byte span `[match_start..match_end]`,
/// ensuring single-line minified JS bundles reveal the actual matched route/token.
fn extract_match_window(
    line: &str,
    match_start: usize,
    match_end: usize,
    radius_chars: usize,
) -> String {
    let before = &line[..match_start.min(line.len())];
    let matched = &line[match_start.min(line.len())..match_end.min(line.len())];
    let after = &line[match_end.min(line.len())..];

    let before_chars: Vec<char> = before.chars().collect();
    let clipped_left = before_chars.len() > radius_chars;
    let left_start = before_chars.len().saturating_sub(radius_chars);
    let left_str: String = before_chars[left_start..].iter().collect();

    let matched_clipped: String = matched.chars().take(radius_chars * 2).collect();

    let mut right_iter = after.chars();
    let right_str: String = right_iter.by_ref().take(radius_chars).collect();
    let clipped_right = right_iter.next().is_some();

    let mut out = String::new();
    if clipped_left {
        out.push('…');
    }
    out.push_str(&left_str);
    out.push_str(&matched_clipped);
    out.push_str(&right_str);
    if clipped_right {
        out.push('…');
    }
    out
}

fn collect_paths(base: &Path, dir: &Path, out: &mut Vec<String>, limit: usize) {
    if out.len() >= limit {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if out.len() >= limit {
            break;
        }
        let path = entry.path();
        let name = entry.file_name();
        if name == ".git"
            || name == "target"
            || name == "node_modules"
            || name == "Library"
            || name == "__pycache__"
            || name == ".pytest_cache"
            || name == ".DS_Store"
        {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_paths(base, &path, out, limit);
        } else if meta.is_file()
            && let Ok(rel) = path.strip_prefix(base)
        {
            out.push(rel.to_string_lossy().into_owned());
        }
    }
}

/// Deduplicates repeated bullet/content lines when concurrent Swarm workers append to
/// `RECON_STATE.md`, while bounding total file size (`max_bytes`) by preserving top headers
/// plus the most recent unique intelligence entries.
fn merge_dedup_recon_markdown(existing: &str, incoming: &str, max_bytes: usize) -> String {
    let mut seen_norm = std::collections::HashSet::<String>::new();
    let mut lines_out = Vec::<String>::new();

    for line in existing.lines().chain(incoming.lines()) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            if lines_out.last().is_some_and(|prev| !prev.trim().is_empty()) {
                lines_out.push(String::new());
            }
            continue;
        }
        if trimmed.starts_with('#') {
            if lines_out.last().map(|s| s.trim()) != Some(trimmed) {
                lines_out.push(line.to_string());
            }
            continue;
        }
        let norm = trimmed.to_ascii_lowercase();
        if seen_norm.insert(norm) {
            lines_out.push(line.to_string());
        }
    }

    let mut joined = lines_out.join("\n");
    if !joined.ends_with('\n') {
        joined.push('\n');
    }
    if joined.len() <= max_bytes {
        return joined;
    }

    let head_count = 16.min(lines_out.len());
    let head_part = lines_out[..head_count].join("\n");
    let budget_tail = max_bytes.saturating_sub(head_part.len() + 64).max(512);
    let mut tail_lines = Vec::new();
    let mut acc = 0usize;
    for l in lines_out[head_count..].iter().rev() {
        if acc + l.len() + 1 > budget_tail {
            break;
        }
        acc += l.len() + 1;
        tail_lines.push(l.as_str());
    }
    tail_lines.reverse();
    format!(
        "{head_part}\n... [compacted older recon lines] ...\n{}\n",
        tail_lines.join("\n")
    )
}

/// Uniform error text for a request/command blocked by an operator deny rule.
/// Identity label used in the endpoint ledger for a request.
pub fn endpoint_role(auth_role: Option<&str>, actor: ActorRole) -> String {
    let explicit = auth_role.map(str::trim).filter(|r| !r.is_empty());
    match explicit {
        Some(role)
            if !matches!(
                role.to_ascii_lowercase().as_str(),
                "none" | "unauth" | "anonymous"
            ) =>
        {
            role.chars().take(64).collect()
        }
        Some(_) => "none".into(),
        None if actor == ActorRole::Verifier => "verifier".into(),
        None => "none".into(),
    }
}

/// Build an on-wire observation. `None` when the result could not be represented
/// (exotic method, over-long path): coverage must never fail the request itself.
#[allow(clippy::too_many_arguments)]
fn wire_observation(
    exec_id: &str,
    method_upper: &str,
    parsed: &Url,
    auth_role: Option<&str>,
    body: Option<&str>,
    intent_id: Option<String>,
    actor: ActorRole,
    status: Option<u16>,
    signal: EndpointSignal,
    content_type: Option<String>,
    body_len: u64,
    artifact_hash: Option<String>,
) -> Option<EndpointObservation> {
    let observation = EndpointObservation {
        method: method_upper.to_string(),
        origin: parsed.origin().ascii_serialization(),
        path: parsed.path().to_string(),
        path_template: endpoint_path_template(parsed.path()),
        role: endpoint_role(auth_role, actor),
        vector: endpoint_vector(parsed.path(), parsed.query().unwrap_or(""), body),
        status,
        signal,
        content_type,
        body_len,
        actor,
        execution_id: Some(exec_id.to_string()),
        artifact_hash,
        intent_id,
        on_wire: true,
        observed_at_ms: now_ms(),
    };
    observation.validate().ok()?;
    Some(observation)
}

fn denied_observation(
    exec_id: &str,
    method_upper: &str,
    parsed: &Url,
    auth_role: Option<&str>,
    body: Option<&str>,
    intent_id: Option<String>,
    actor: ActorRole,
) -> Option<EndpointObservation> {
    let mut obs = wire_observation(
        exec_id,
        method_upper,
        parsed,
        auth_role,
        body,
        intent_id,
        actor,
        None,
        EndpointSignal::Denied,
        None,
        0,
        None,
    )?;
    obs.on_wire = false;
    Some(obs)
}

fn transport_error_observation(
    exec_id: &str,
    method_upper: &str,
    parsed: &Url,
    auth_role: Option<&str>,
    body: Option<&str>,
    intent_id: Option<String>,
    actor: ActorRole,
) -> Option<EndpointObservation> {
    let mut obs = wire_observation(
        exec_id,
        method_upper,
        parsed,
        auth_role,
        body,
        intent_id,
        actor,
        None,
        EndpointSignal::TransportError,
        None,
        0,
        None,
    )?;
    obs.on_wire = false;
    Some(obs)
}

/// Workspace-relative receipt file an intent's scripts append to.
fn intent_receipts_rel_path(intent_id: &str) -> String {
    let safe_id: String = intent_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '-'
            }
        })
        .take(64)
        .collect();
    format!("intents/{safe_id}/.holmes_http_receipts.jsonl")
}

fn operator_ban_error(rule: &holmes_kernel::DenyRule) -> RuntimeError {
    RuntimeError::Denied(format!(
        "blocked by operator ban `{}` ({})",
        rule.label, rule.reason
    ))
}

fn verification_not_executed_reason(err: &RuntimeError) -> Option<String> {
    match err {
        RuntimeError::Denied(msg) => Some(format!("denied by runtime policy: {msg}")),
        RuntimeError::ApprovalRejected(reason) => {
            Some(format!("operator rejected the approval ({reason})"))
        }
        RuntimeError::ApprovalTimedOut(_) => {
            Some("no operator approval arrived before the timeout".to_string())
        }
        _ => None,
    }
}

fn is_compound_shell_command(cmd: &str) -> bool {
    cmd.trim().chars().any(|c| {
        c.is_whitespace()
            || matches!(
                c,
                '|' | '&' | ';' | '>' | '<' | '$' | '`' | '*' | '?' | '(' | ')' | '\'' | '"'
            )
    })
}

fn normalize_shell_command_and_args(command: &str, args: &[String]) -> (String, Vec<String>) {
    if is_compound_shell_command(command) {
        if args.is_empty() {
            (
                "sh".to_string(),
                vec!["-c".to_string(), command.to_string()],
            )
        } else {
            let escaped_args: Vec<String> = args
                .iter()
                .map(|a| format!("'{}'", a.replace('\'', "'\\''")))
                .collect();
            (
                "sh".to_string(),
                vec![
                    "-c".to_string(),
                    format!("{command} {}", escaped_args.join(" ")),
                ],
            )
        }
    } else {
        (command.to_string(), args.to_vec())
    }
}

fn percent_decode_multi(raw: &str) -> String {
    let mut cur = raw.replace('\0', "");
    for _ in 0..3 {
        let bytes = cur.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%'
                && i + 5 < bytes.len()
                && matches!(bytes[i + 1], b'u' | b'U')
                && let (Some(d0), Some(d1), Some(d2), Some(d3)) = (
                    (bytes[i + 2] as char).to_digit(16),
                    (bytes[i + 3] as char).to_digit(16),
                    (bytes[i + 4] as char).to_digit(16),
                    (bytes[i + 5] as char).to_digit(16),
                )
            {
                let cp = (d0 << 12) | (d1 << 8) | (d2 << 4) | d3;
                if cp != 0
                    && let Some(ch) = char::from_u32(cp)
                {
                    let mut ubuf = [0u8; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut ubuf).as_bytes());
                }
                i += 6;
            } else if bytes[i] == b'%'
                && i + 2 < bytes.len()
                && let (Some(hi), Some(lo)) = (
                    (bytes[i + 1] as char).to_digit(16),
                    (bytes[i + 2] as char).to_digit(16),
                )
            {
                let b = ((hi << 4) | lo) as u8;
                if b != 0 {
                    out.push(b);
                }
                i += 3;
            } else {
                out.push(bytes[i]);
                i += 1;
            }
        }
        let next = String::from_utf8_lossy(&out).into_owned();
        if next == cur {
            break;
        }
        cur = next;
    }
    cur
}

pub fn classify_http_action(
    state: &CaseState,
    host: &str,
    port: Option<u16>,
    path: &str,
    query: &str,
    method_upper: &str,
) -> (bool, bool, bool, RiskActionClass) {
    let in_scope = state.is_network_in_scope(host, port);
    let is_osint = !in_scope && state.policy.is_osint_host(host);
    let is_sms = is_sms_dispatch_path(path, query);
    let class = if in_scope {
        if method_upper == "DELETE" {
            RiskActionClass::ExploitDelivery
        } else if is_sms || !matches!(method_upper, "GET" | "HEAD" | "OPTIONS") {
            RiskActionClass::NetworkWrite
        } else {
            RiskActionClass::NetworkRead
        }
    } else if is_osint {
        RiskActionClass::OsintQuery
    } else {
        RiskActionClass::OutOfScopeEgress
    };
    (in_scope, is_osint, is_sms, class)
}

pub(crate) fn is_sms_dispatch_path(path: &str, query: &str) -> bool {
    let decoded_path = holmes_kernel::model::normalize_rule_path(path).to_ascii_lowercase();
    let decoded_query = percent_decode_multi(query).to_ascii_lowercase();
    let direct = [
        "sendcheckcode",
        "loginsendcheckcode",
        "sendsms",
        "sendotp",
        "sendcode",
        "sendverifycode",
        "getverifycode",
        "sendverificationcode",
        "getverificationcode",
        "verificationcode",
        "verify_code",
        "send_sms",
        "send_code",
        "send_otp",
        "smscode",
        "mobilecode",
        "phonecode",
        "/sms/send",
        "/sms/push",
        "/otp/send",
        "/captcha/send",
        "/verify/send",
    ]
    .iter()
    .any(|kw| decoded_path.contains(kw) || decoded_query.contains(kw));
    if direct {
        return true;
    }
    let has_channel = ["sms", "otp", "vcode", "checkcode", "captcha", "verify"]
        .iter()
        .any(|k| decoded_path.contains(k) || decoded_query.contains(k));
    let has_verb = ["send", "dispatch", "request", "trigger", "push"]
        .iter()
        .any(|k| decoded_path.contains(k) || decoded_query.contains(k));
    has_channel && has_verb
}

fn is_synthetic_mobile_number(cand: &str) -> bool {
    matches!(
        cand,
        "13800138000"
            | "13800000000"
            | "13000000000"
            | "13900000000"
            | "11111111111"
            | "12345678901"
            | "10000000000"
    ) || cand.ends_with("00000000")
}

pub(crate) fn extract_real_mobile_number(blob: &str) -> Option<String> {
    let decoded = percent_decode_multi(blob);
    let bytes = decoded.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'1' && i + 1 < bytes.len() && matches!(bytes[i + 1], b'3'..=b'9') {
            // Allow bare boundary OR explicit `+86` / `0086` / `86-` / `86 ` prefix (#39).
            let valid_left_boundary = if i == 0 || !bytes[i - 1].is_ascii_digit() {
                true
            } else if i >= 3 && (&bytes[i - 3..i] == b"+86" || &bytes[i - 3..i] == b" 86") {
                true
            } else if i >= 2
                && &bytes[i - 2..i] == b"86"
                && (i == 2 || !bytes[i - 3].is_ascii_digit())
            {
                true
            } else if i >= 4
                && &bytes[i - 4..i] == b"0086"
                && (i == 4 || !bytes[i - 5].is_ascii_digit())
            {
                true
            } else {
                false
            };
            if valid_left_boundary {
                let mut digits = String::with_capacity(11);
                let mut j = i;
                while j < bytes.len() && digits.len() < 11 {
                    let b = bytes[j];
                    if b.is_ascii_digit() {
                        digits.push(b as char);
                        j += 1;
                    } else if matches!(b, b'-' | b' ')
                        && matches!(digits.len(), 3 | 7)
                        && j + 1 < bytes.len()
                        && bytes[j + 1].is_ascii_digit()
                    {
                        j += 1;
                    } else {
                        break;
                    }
                }
                let valid_right_boundary =
                    digits.len() == 11 && (j == bytes.len() || !bytes[j].is_ascii_digit());
                if valid_right_boundary {
                    if !is_synthetic_mobile_number(&digits) {
                        return Some(digits);
                    }
                    i = j;
                    continue;
                }
            }
        }
        i += 1;
    }
    None
}

fn load_persisted_sms_dispatches(case_dir: &Path) -> HashSet<String> {
    let path = case_dir.join("sms_guard.json");
    fs::read(&path)
        .ok()
        .and_then(|b| serde_json::from_slice::<Vec<String>>(&b).ok())
        .map(|v| v.into_iter().collect())
        .unwrap_or_default()
}

fn canonical_sms_path_key(raw_path: &str) -> String {
    let mut canon = holmes_kernel::model::normalize_rule_path(raw_path);
    loop {
        let mut stripped_any = false;
        for ext in [
            ".json", ".xml", ".html", ".htm", ".do", ".action", ".php", ".jsp", ".aspx",
        ] {
            if let Some(stripped) = canon.strip_suffix(ext)
                && !stripped.is_empty()
            {
                canon = stripped.to_string();
                stripped_any = true;
                break;
            }
        }
        if !stripped_any {
            break;
        }
    }
    endpoint_path_template(&canon).to_ascii_lowercase()
}

pub(crate) fn check_sms_flood_guard(
    case_dir: &Path,
    mem_set: &Mutex<HashSet<String>>,
    in_scope: bool,
    is_sms_endpoint: bool,
    parsed: &Url,
    body: Option<&str>,
) -> Result<Option<String>> {
    if !in_scope || !is_sms_endpoint {
        return Ok(None);
    }
    let inspect_blob = format!(
        "{} {} {}",
        parsed.path(),
        parsed.query().unwrap_or(""),
        body.unwrap_or("")
    );
    let Some(real_phone) = extract_real_mobile_number(&inspect_blob) else {
        return Ok(None);
    };
    let origin_lc = parsed.origin().ascii_serialization().to_ascii_lowercase();
    let path_tpl = canonical_sms_path_key(parsed.path());
    let key = format!("{origin_lc}|{path_tpl}|{real_phone}");
    let already = {
        let mut g = mem_set.lock().unwrap_or_else(|e| e.into_inner());
        for k in load_persisted_sms_dispatches(case_dir) {
            g.insert(k);
        }
        g.contains(&key)
    };
    if already {
        return Err(RuntimeError::Denied(format!(
            "SMS flood guard: real mobile number '{real_phone}' was already contacted on '{}'. Use synthetic non-routable test numbers (e.g. '10000000000' or '13800138000') for rate-limit / branch differential probes so the operator's account/phone is never flooded.",
            parsed.path()
        )));
    }
    Ok(Some(key))
}

pub(crate) fn commit_sms_dispatch(
    case_dir: &Path,
    mem_set: &Mutex<HashSet<String>>,
    key: &str,
    raw_path: &str,
) -> Result<()> {
    let all_keys: Vec<String> = {
        let mut g = mem_set.lock().unwrap_or_else(|e| e.into_inner());
        for k in load_persisted_sms_dispatches(case_dir) {
            g.insert(k);
        }
        if !g.insert(key.to_string()) {
            let phone = key.rsplit('|').next().unwrap_or("unknown");
            return Err(RuntimeError::Denied(format!(
                "SMS flood guard: real mobile number '{phone}' was already contacted on '{raw_path}'."
            )));
        }
        let mut sorted: Vec<String> = g.iter().cloned().collect();
        sorted.sort();
        sorted
    };
    if case_dir.is_dir()
        && let Ok(bytes) = serde_json::to_vec(&all_keys)
    {
        let tmp = case_dir.join(format!(
            ".tmp.sms_guard.{}.json",
            &Uuid::new_v4().simple().to_string()[..8]
        ));
        if fs::write(&tmp, &bytes).is_ok() {
            let _ = fs::rename(&tmp, case_dir.join("sms_guard.json"));
        } else {
            let _ = fs::remove_file(&tmp);
        }
    }
    Ok(())
}

/// Returns `true` when `ip` is loopback, RFC1918 private, link-local (including cloud metadata
/// `169.254.169.254`), CGNAT (`100.64.0.0/10`, including `100.100.100.200`), unspecified,
/// multicast/broadcast, benchmarking/reserved, IPv6 ULA/link-local/loopback, or an IPv4-mapped
/// / NAT64 form of any of those ranges (#1).
pub fn is_forbidden_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_forbidden_v4(mapped);
            }
            let segs = v6.segments();
            // NAT64 well-known prefix 64:ff9b::/96 embeds IPv4 in the final 32 bits.
            if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6].iter().all(|&s| s == 0) {
                let v4 = Ipv4Addr::new(
                    (segs[6] >> 8) as u8,
                    segs[6] as u8,
                    (segs[7] >> 8) as u8,
                    segs[7] as u8,
                );
                return is_forbidden_v4(v4);
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (segs[0] & 0xfe00) == 0xfc00 // fc00::/7 Unique Local
                || (segs[0] & 0xffc0) == 0xfe80 // fe80::/10 Link-Local
                || (segs[0] == 0x2001 && segs[1] == 0x0db8) // documentation
        }
    }
}

fn is_forbidden_v4(v4: Ipv4Addr) -> bool {
    let oct = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_multicast()
        || v4.is_broadcast()
        || oct[0] == 0
        || (oct[0] == 100 && (oct[1] & 0xc0) == 64) // 100.64.0.0/10 CGNAT / Aliyun metadata
        || (oct[0] == 192 && oct[1] == 0 && oct[2] == 0) // 192.0.0.0/24 IETF protocol assignments & Oracle 192.0.0.192 metadata
        || (oct[0] == 198 && matches!(oct[1], 18 | 19)) // 198.18.0.0/15 benchmarking
        || (oct[0] == 192 && oct[1] == 0 && oct[2] == 2)
        || (oct[0] == 198 && oct[1] == 51 && oct[2] == 100)
        || (oct[0] == 203 && oct[1] == 0 && oct[2] == 113)
        || oct[0] >= 240
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        other => other,
    }
}

fn is_non_public_ip_explicitly_authorized(
    state: &CaseState,
    requested_host: &str,
    port: u16,
    resolved_ip: IpAddr,
) -> bool {
    let norm_ip = normalize_ip(resolved_ip);
    let ip_str = norm_ip.to_string();
    let req_host_lc = requested_host
        .trim()
        .trim_matches(['[', ']'])
        .to_ascii_lowercase();
    for target in state.targets.values() {
        match target {
            TargetSpec::Cidr { .. } => {
                if target.matches_network(&ip_str, Some(port)) {
                    return true;
                }
            }
            TargetSpec::WebOrigin { origin, .. } => {
                if let Ok(u) = Url::parse(origin)
                    && let Some(th) = u.host_str()
                {
                    let th_clean = th.trim_matches(['[', ']']);
                    if th_clean.eq_ignore_ascii_case("localhost")
                        && req_host_lc == "localhost"
                        && norm_ip.is_loopback()
                        && target.matches_network("localhost", Some(port))
                    {
                        return true;
                    }
                    if let Ok(declared_ip) = th_clean.parse::<IpAddr>()
                        && req_host_lc == th_clean.to_ascii_lowercase()
                        && normalize_ip(declared_ip) == norm_ip
                        && target.matches_network(th_clean, Some(port))
                    {
                        return true;
                    }
                }
            }
            TargetSpec::HostPort { host: th, .. } => {
                let th_clean = th.trim().trim_matches(['[', ']']);
                if th_clean.eq_ignore_ascii_case("localhost")
                    && req_host_lc == "localhost"
                    && norm_ip.is_loopback()
                    && target.matches_network("localhost", Some(port))
                {
                    return true;
                }
                if let Ok(declared_ip) = th_clean.parse::<IpAddr>()
                    && normalize_ip(declared_ip) == norm_ip
                    && target.matches_network(th_clean, Some(port))
                {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

pub(crate) async fn resolve_and_validate_target_addrs(
    state: &CaseState,
    host: &str,
    port: u16,
    dns_overrides: &Mutex<HashMap<String, Vec<IpAddr>>>,
    has_upstream_proxy: bool,
) -> Result<Vec<SocketAddr>> {
    let clean_host = host.trim().trim_matches(['[', ']']);
    let override_ips = dns_overrides
        .lock()
        .ok()
        .and_then(|g| g.get(&clean_host.to_ascii_lowercase()).cloned());

    if let Some(ips) = override_ips {
        if ips.is_empty() {
            return Err(RuntimeError::Denied(format!(
                "DNS override for '{clean_host}' resolved to zero addresses"
            )));
        }
        for &ip in &ips {
            if is_forbidden_non_public_ip(ip)
                && !is_non_public_ip_explicitly_authorized(state, clean_host, port, ip)
            {
                return Err(RuntimeError::Denied(format!(
                    "DNS SSRF guard: '{clean_host}' resolved to private/loopback/metadata IP {ip}, which is not explicitly authorized in Case Scope"
                )));
            }
        }
        return Ok(ips
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect());
    }

    if let Ok(ip) = clean_host.parse::<IpAddr>() {
        if is_forbidden_non_public_ip(ip)
            && !is_non_public_ip_explicitly_authorized(state, clean_host, port, ip)
        {
            return Err(RuntimeError::Denied(format!(
                "SSRF guard: non-public IP '{ip}' is not explicitly authorized in Case Scope"
            )));
        }
        return Ok(vec![SocketAddr::new(ip, port)]);
    }

    if clean_host.eq_ignore_ascii_case("localhost") {
        let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);
        if !is_non_public_ip_explicitly_authorized(state, clean_host, port, lo) {
            return Err(RuntimeError::Denied(
                "SSRF guard: 'localhost' loopback is not explicitly authorized in Case Scope"
                    .into(),
            ));
        }
        return Ok(vec![SocketAddr::new(lo, port)]);
    }

    let host_lc = clean_host.to_ascii_lowercase();
    let allow_proxy_only_dns = has_upstream_proxy
        && (std::env::var("HOLMES_TRUST_UPSTREAM_PROXY_DNS")
            .ok()
            .is_some_and(|v| matches!(v.trim(), "1" | "true" | "yes"))
            || [
                ".test",
                ".corp",
                ".internal",
                ".local",
                ".lan",
                ".intranet",
                ".svc",
                ".cluster.local",
            ]
            .iter()
            .any(|sfx| host_lc.ends_with(sfx)));
    let lookup_timeout = if has_upstream_proxy {
        Duration::from_secs(3)
    } else {
        Duration::from_secs(8)
    };
    match tokio::time::timeout(lookup_timeout, tokio::net::lookup_host((clean_host, port))).await {
        Ok(Ok(iter)) => {
            let addrs: Vec<SocketAddr> = iter.collect();
            if addrs.is_empty() {
                if allow_proxy_only_dns {
                    return Ok(Vec::new());
                }
                return Err(RuntimeError::Io(std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    format!("DNS resolution returned no addresses for '{clean_host}'"),
                )));
            }
            for addr in &addrs {
                let ip = addr.ip();
                if is_forbidden_non_public_ip(ip)
                    && !is_non_public_ip_explicitly_authorized(state, clean_host, port, ip)
                {
                    return Err(RuntimeError::Denied(format!(
                        "DNS SSRF guard: '{clean_host}' resolved to private/loopback/metadata IP {ip}, which is not explicitly authorized in Case Scope"
                    )));
                }
            }
            Ok(addrs)
        }
        Ok(Err(e)) => {
            if allow_proxy_only_dns {
                Ok(Vec::new())
            } else {
                Err(RuntimeError::Io(e))
            }
        }
        Err(_) => {
            if allow_proxy_only_dns {
                Ok(Vec::new())
            } else {
                Err(RuntimeError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("DNS lookup timed out for '{clean_host}'"),
                )))
            }
        }
    }
}

pub(crate) async fn read_bounded_response_body(
    resp: reqwest::Response,
    max_bytes: usize,
) -> std::result::Result<(Vec<u8>, usize, bool), reqwest::Error> {
    let declared_len = resp.content_length().map(|n| n as usize);
    let init_cap = declared_len.unwrap_or(4096).min(max_bytes).min(65_536);
    let mut buf = Vec::with_capacity(init_cap);
    let mut seen_bytes = 0usize;
    let mut truncated = false;
    let mut stream = resp.bytes_stream();
    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res?;
        seen_bytes = seen_bytes.saturating_add(chunk.len());
        let rem = max_bytes.saturating_sub(buf.len());
        if rem > 0 {
            let take = rem.min(chunk.len());
            buf.extend_from_slice(&chunk[..take]);
        }
        if buf.len() >= max_bytes {
            truncated = true;
            break;
        }
    }
    let total_len = declared_len
        .map(|d| d.max(seen_bytes))
        .unwrap_or(seen_bytes);
    Ok((buf, total_len, truncated))
}

fn is_credential_header_name(name: &str) -> bool {
    let lc = name.trim().to_ascii_lowercase();
    matches!(
        lc.as_str(),
        "authorization" | "proxy-authorization" | "cookie" | "cookie2"
    ) || lc.contains("token")
        || lc.contains("secret")
        || lc.contains("apikey")
        || lc.contains("api-key")
        || lc.contains("api_key")
        || lc.contains("auth")
        || lc.contains("session")
        || lc.contains("jwt")
}

pub(crate) fn is_safe_cross_origin_redirect_header(name: &str) -> bool {
    let lc = name.trim().to_ascii_lowercase();
    if lc.is_empty()
        || matches!(
            lc.as_str(),
            "host"
                | "cookie"
                | "cookie2"
                | "authorization"
                | "proxy-authorization"
                | "origin"
                | "referer"
        )
    {
        return false;
    }
    if matches!(
        lc.as_str(),
        "accept"
            | "accept-encoding"
            | "accept-language"
            | "cache-control"
            | "pragma"
            | "sec-fetch-dest"
            | "sec-fetch-mode"
            | "sec-fetch-site"
            | "sec-fetch-user"
            | "upgrade-insecure-requests"
            | "user-agent"
    ) {
        return true;
    }
    // Preserve custom business/AJAX headers (`X-Tenant-Id`, `X-Requested-With`, `X-Request-Id`, `#76.5`)
    // while stripping any header carrying credential/key/signature tokens (`#69.2`).
    ![
        "key", "token", "secret", "auth", "cookie", "sig", "pass", "pwd", "cred", "session", "jwt",
        "bearer", "csrf", "xsrf",
    ]
    .iter()
    .any(|kw| lc.contains(kw))
}

fn tag_slice_has_executable_sink(raw_tag_lc: &str) -> bool {
    if raw_tag_lc.starts_with("<script")
        || raw_tag_lc.starts_with("<iframe")
        || raw_tag_lc.starts_with("<object")
        || raw_tag_lc.starts_with("<embed")
        || raw_tag_lc.starts_with("<applet")
        || raw_tag_lc.starts_with("<base")
        || raw_tag_lc.contains("javascript:")
        || raw_tag_lc.contains("vbscript:")
        || raw_tag_lc.contains("srcdoc=")
        || (raw_tag_lc.starts_with("<meta")
            && raw_tag_lc.contains("http-equiv")
            && raw_tag_lc.contains("refresh"))
    {
        return true;
    }
    // Match ANY inline DOM event handler `[\s/"']on[a-z]{2,32}\s*=` inside a real raw `<...>` tag (`#64`).
    let bytes = raw_tag_lc.as_bytes();
    let mut i = 1usize;
    while i + 4 < bytes.len() {
        let prev = bytes[i - 1];
        if matches!(prev, b' ' | b'\t' | b'\r' | b'\n' | b'/' | b'"' | b'\'')
            && bytes[i] == b'o'
            && bytes[i + 1] == b'n'
        {
            let mut j = i + 2;
            while j < bytes.len() && bytes[j].is_ascii_lowercase() && (j - (i + 2)) <= 32 {
                j += 1;
            }
            if j >= i + 4 {
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'=' {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

fn html_has_unescaped_executable_sink(body: &str) -> bool {
    let bytes = body.as_bytes();
    let mut i = 0usize;
    while let Some(rel) = bytes[i..].iter().position(|&b| b == b'<') {
        let lt = i + rel;
        if lt + 1 >= bytes.len() {
            break;
        }
        let next = bytes[lt + 1];
        if next.is_ascii_alphabetic() {
            let end_bound = (lt + 8192).min(bytes.len());
            let mut end = bytes[lt..end_bound]
                .iter()
                .position(|&b| b == b'>')
                .map(|p| lt + p + 1)
                .unwrap_or(end_bound);
            while end < bytes.len() && !body.is_char_boundary(end) {
                end += 1;
            }
            let tag_lc = body[lt..end].to_ascii_lowercase();
            if tag_slice_has_executable_sink(&tag_lc) {
                return true;
            }
        }
        i = lt + 1;
    }
    false
}

fn xss_needle_has_unescaped_reflection_context(body: &str, needle: &str) -> bool {
    for (idx, _) in body.match_indices(needle) {
        let mut left = idx.saturating_sub(8192);
        while left > 0 && !body.is_char_boundary(left) {
            left -= 1;
        }
        let mut right = (idx + needle.len() + 8192).min(body.len());
        while right < body.len() && !body.is_char_boundary(right) {
            right += 1;
        }
        let before = &body[left..idx];
        let before_lc = before.to_ascii_lowercase();
        let last_raw_lt = before_lc.rfind('<');
        let last_raw_gt = before_lc.rfind('>');
        let last_esc_lt = ["&lt;", "\\u003c", "%3c"]
            .iter()
            .filter_map(|esc| before_lc.rfind(esc))
            .max();
        let last_esc_gt = ["&gt;", "\\u003e", "%3e"]
            .iter()
            .filter_map(|esc| before_lc.rfind(esc))
            .max();

        // Reject any occurrence sitting inside an HTML-escaped pseudo-tag (`&lt;img src=x onerror=...&gt;`),
        // even when `needle` itself contains `onerror=` without `<` (`#64A`)!
        if let Some(esc_lt) = last_esc_lt {
            let closed_escaped = last_esc_gt.is_some_and(|eg| eg > esc_lt);
            let reopened_raw = last_raw_lt.is_some_and(|rl| rl > esc_lt);
            if !closed_escaped && !reopened_raw {
                continue;
            }
        }

        // Case 1: `needle` contains a raw `<` tag opening directly in `body`.
        if let Some(rel_lt) = needle.find('<') {
            let abs_lt = idx + rel_lt;
            let tag_end_rel = body[abs_lt..right]
                .find('>')
                .map(|p| abs_lt + p + 1)
                .unwrap_or(right);
            let tag_lc = body[abs_lt..tag_end_rel].to_ascii_lowercase();
            if tag_slice_has_executable_sink(&tag_lc) {
                return true;
            }
        }

        // Case 2: `idx` sits inside an open raw `<script...>` block before `</script>`.
        if let Some(sc_pos) = before_lc.rfind("<script") {
            let closed_before = before_lc[sc_pos..].contains("</script");
            if !closed_before {
                return true;
            }
        }

        // Case 3: `idx` sits inside an unclosed raw `<tag ...>` whose full tag carries an executable sink
        // (supports `oninput=`, `<form action=javascript:...>`, and >180-char attribute distances, `#64B`).
        if let Some(raw_lt_rel) = last_raw_lt
            && last_raw_gt.is_none_or(|gt| raw_lt_rel > gt)
        {
            let abs_tag_start = left + raw_lt_rel;
            let after_idx = idx + needle.len();
            let abs_tag_end = body[after_idx..right]
                .find('>')
                .map(|p| after_idx + p + 1)
                .unwrap_or(right);
            let enclosing_tag_lc = body[abs_tag_start..abs_tag_end].to_ascii_lowercase();
            if tag_slice_has_executable_sink(&enclosing_tag_lc) {
                return true;
            }
        }

        // Case 4 (`#76.4`): marker-only `needle` breaks out of an attribute or sits immediately
        // before an injected raw `<tag ...>` carrying an executable sink (e.g.
        // `<input value="xssmark97"><svg onload=alert(1)>` or `MARK<img src=x onerror=...>`).
        let after_idx = idx + needle.len();
        let after_window_end = (after_idx + 256).min(right);
        let after_window = &body[after_idx..after_window_end];
        if let Some(next_lt_rel) = after_window.find('<')
            && next_lt_rel <= 64
        {
            let between_lc = after_window[..next_lt_rel].to_ascii_lowercase();
            if !between_lc.contains("&lt;") && !between_lc.contains("&gt;") {
                let abs_lt = after_idx + next_lt_rel;
                let tag_end = body[abs_lt..right]
                    .find('>')
                    .map(|p| abs_lt + p + 1)
                    .unwrap_or(right);
                let next_tag_lc = body[abs_lt..tag_end].to_ascii_lowercase();
                if tag_slice_has_executable_sink(&next_tag_lc) {
                    return true;
                }
            }
        }

        // Case 5 (`#76.4`): `needle` sits as text inside an unclosed raw container element whose
        // opening tag carries an executable sink (e.g. `<a href="javascript:alert(1)">xssmark</a>`).
        for anc in [
            "<a", "<form", "<svg", "<math", "<details", "<button", "<iframe",
        ] {
            if let Some(anc_rel) = before_lc.rfind(anc) {
                let after_anc = &before_lc[anc_rel + anc.len()..];
                let valid_tag_boundary = after_anc
                    .as_bytes()
                    .first()
                    .is_some_and(|b| b.is_ascii_whitespace() || *b == b'>' || *b == b'/');
                let close_pat = format!("</{}", &anc[1..]);
                if valid_tag_boundary && !after_anc.contains(&close_pat) {
                    let abs_anc = left + anc_rel;
                    let anc_tag_end = body[abs_anc..right]
                        .find('>')
                        .map(|p| abs_anc + p + 1)
                        .unwrap_or(right);
                    let anc_tag_lc = body[abs_anc..anc_tag_end].to_ascii_lowercase();
                    if tag_slice_has_executable_sink(&anc_tag_lc) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn collect_command_and_referenced_scripts(
    workspace_dir: &Path,
    command: &str,
    args: &[String],
) -> String {
    let mut inspect = format!("{command} {}", args.join(" "));
    for tok in std::iter::once(command).chain(args.iter().map(String::as_str)) {
        for cand in tok.split_whitespace() {
            let trimmed = cand.trim_matches(['\'', '"', ';', ')', '(', ',']);
            let norm_rel = normalize_workspace_rel_path(trimmed);
            if !norm_rel.is_empty()
                && !norm_rel.starts_with('-')
                && (norm_rel.ends_with(".py")
                    || norm_rel.ends_with(".sh")
                    || norm_rel.ends_with(".js")
                    || norm_rel.ends_with(".mjs")
                    || norm_rel.contains("tools/")
                    || norm_rel.contains("intents/")
                    || norm_rel.contains("scratch/"))
                && let Ok(p) = crate::sandbox::resolve_jailed_path_within(
                    workspace_dir,
                    workspace_dir,
                    norm_rel,
                    true,
                )
                && let Ok(f) = open_nofollow_read(&p)
            {
                let mut buf = Vec::with_capacity(4096);
                if f.take(65_536).read_to_end(&mut buf).is_ok() {
                    inspect.push('\n');
                    inspect.push_str(&String::from_utf8_lossy(&buf));
                }
            }
        }
    }
    inspect
}

pub(crate) fn verifier_command_action_class(
    workspace_dir: &Path,
    command: &str,
    args: &[String],
) -> RiskActionClass {
    let inspect = collect_command_and_referenced_scripts(workspace_dir, command, args);
    let lc = inspect.to_ascii_lowercase();
    let delete_or_opaque = lc.contains(".delete")
        || lc.contains("getattr(")
        || lc.contains("__getattribute__")
        || lc.contains("eval(")
        || lc.contains("exec(")
        || lc.contains("base64 -d")
        || lc.contains("base64 --decode")
        || lc.contains("| sh")
        || lc.contains("| bash")
        || lc.contains("| zsh")
        || lc.contains("| python")
        || regex::Regex::new(
            r#"(?:-[A-Za-z0-9]*X\s*(?:['"]?(?:DELETE|delete)\b|['"]?\$)|(?i)--(?:request|method)(?:\s+|=)(?:['"]?delete\b|['"]?\$)|(?i)\.request\s*\(\s*(?:['"]delete\b|[a-z_][a-z0-9_]*\s*,)|(?i)\bmethod\s*[:=]\s*(?:['"]delete\b|[a-z_][a-z0-9_]*\b)|(?i)\.open\s*\(\s*['"]delete\b)"#,
        )
        .ok()
        .is_some_and(|re| re.is_match(&inspect));
    if delete_or_opaque {
        return RiskActionClass::ExploitDelivery;
    }
    let has_mutating_http = lc.contains(" --data")
        || lc.contains(" -d ")
        || lc.contains(" -f ")
        || lc.contains(".post")
        || lc.contains(".put")
        || lc.contains(".patch")
        || lc.contains("holmes_post")
        || lc.contains("nc ")
        || lc.contains("ncat ")
        || lc.contains("socat ")
        || lc.contains("socket.")
        || regex::Regex::new(
            r#"(?:-[A-Za-z0-9]*X\s*['"]?(?:POST|PUT|PATCH|post|put|patch)\b|(?i)--(?:request|method)(?:\s+|=)['"]?(?:post|put|patch)\b|(?i)\.request\s*\(\s*['"](?:post|put|patch)\b|(?i)\bmethod\s*[:=]\s*['"](?:post|put|patch)\b|(?i)\.open\s*\(\s*['"](?:post|put|patch)\b)"#,
        )
        .ok()
        .is_some_and(|re| re.is_match(&inspect));
    if has_mutating_http {
        return RiskActionClass::NetworkWrite;
    }
    let has_network_read = lc.contains("http://")
        || lc.contains("https://")
        || lc.contains("curl ")
        || lc.contains("wget ")
        || lc.contains("urllib")
        || lc.contains("requests.")
        || lc.contains("httpx.")
        || lc.contains("holmes_http")
        || lc.contains("holmes_get");
    if has_network_read {
        RiskActionClass::NetworkRead
    } else {
        RiskActionClass::LocalAnalysis
    }
}

fn is_expired_auth_wall_response(
    status: u16,
    body: &str,
    expect_status: Option<u16>,
    expect_body_contains: Option<&str>,
    had_credential_headers: bool,
) -> bool {
    if matches!(expect_status, Some(401 | 403)) {
        return false;
    }
    if let Some(exp) = expect_body_contains
        && (exp.contains("未登录")
            || exp.contains("401")
            || exp.contains("403")
            || exp.to_ascii_lowercase().contains("unauthorized")
            || exp.to_ascii_lowercase().contains("forbidden"))
    {
        return false;
    }
    if status == 401 {
        return true;
    }
    let lc = body
        .chars()
        .take(16_384)
        .collect::<String>()
        .to_ascii_lowercase();
    let has_login_or_expiry_marker = body.contains("用户未登录")
        || body.contains("请先登录")
        || body.contains("登录已过期")
        || body.contains("会话已过期")
        || lc.contains("\"code\":401")
        || lc.contains("\"code\":\"401\"")
        || lc.contains("token expired")
        || lc.contains("invalid token")
        || lc.contains("session expired")
        || lc.contains("please sign in")
        || lc.contains("please log in")
        || (lc.contains("<form") && (lc.contains("password") || lc.contains("login")));
    let _ = had_credential_headers;
    if status == 403 && has_login_or_expiry_marker {
        return true;
    }
    if body.len() <= 512 && has_login_or_expiry_marker {
        return true;
    }
    false
}

fn merge_refreshed_session_headers(
    orig: &BTreeMap<String, String>,
    prof: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut out = orig.clone();
    let mut cookie_sso_sid: Option<String> = None;
    for (pk, pv) in prof {
        if pk.eq_ignore_ascii_case("cookie") {
            for part in pv.split(';') {
                if let Some((ck, cv)) = part.trim().split_once('=')
                    && ck.trim().eq_ignore_ascii_case("ssosessionid")
                    && !cv.trim().is_empty()
                {
                    cookie_sso_sid = Some(cv.trim().to_string());
                }
            }
        }
        if let Some(existing_key) = out.keys().find(|k| k.eq_ignore_ascii_case(pk)).cloned() {
            out.insert(existing_key, pv.clone());
        } else {
            out.insert(pk.clone(), pv.clone());
        }
    }
    if let Some(sid) = cookie_sso_sid
        && let Some(existing_sid_key) = out
            .keys()
            .find(|k| k.eq_ignore_ascii_case("ssosessionid"))
            .cloned()
    {
        out.insert(existing_sid_key, sid);
    }
    out
}

/// Canonical workspace-relative path stripper shared by `RuntimeBroker` and `ToolExecutor`:
/// iteratively peels leading `./` and `workspace/` prefixes so `workspace/./auth_profiles.json`
/// and `./workspace/auth_profiles.json` normalize identically to `auth_profiles.json` (#54.16).
pub fn normalize_workspace_rel_path(spec: &str) -> &str {
    let mut s = spec.trim();
    loop {
        if let Some(rest) = s.strip_prefix("./") {
            s = rest.trim_start_matches('/');
            continue;
        }
        if let Some(rest) = s.strip_prefix("/workspace/") {
            s = rest.trim_start_matches('/');
            continue;
        }
        if s == "."
            || s == "workspace"
            || s == "workspace/"
            || s == "/workspace"
            || s == "/workspace/"
        {
            return "";
        }
        if let Some(rest) = s.strip_prefix("workspace/") {
            s = rest.trim_start_matches('/');
            continue;
        }
        break;
    }
    loop {
        if let Some(rest) = s.strip_suffix("/.") {
            s = rest;
            continue;
        }
        if let Some(rest) = s.strip_suffix('/') {
            s = rest;
            continue;
        }
        break;
    }
    if s == "." { "" } else { s }
}

impl RuntimeBroker {
    /// Execute a Truth Gate #2 control probe (`negative_control`, unauthenticated baseline, or
    /// Gate B sentinel) with 1 retry on transient transport errors and zero silent fail-open (`#87`).
    async fn execute_verification_control_probe(
        &self,
        verifier_id: &str,
        req: HttpProbeRequest,
    ) -> std::result::Result<HttpProbeResponse, String> {
        match self
            .http_request(ActorRole::Verifier, verifier_id, req.clone())
            .await
        {
            Ok(resp) => Ok(resp),
            Err(RuntimeError::Http(_)) | Err(RuntimeError::Io(_)) => {
                match self
                    .http_request(ActorRole::Verifier, verifier_id, req)
                    .await
                {
                    Ok(resp) => Ok(resp),
                    Err(err) => Err(verification_not_executed_reason(&err)
                        .unwrap_or_else(|| format!("transport error after 1 retry: {err}"))),
                }
            }
            Err(err) => {
                Err(verification_not_executed_reason(&err).unwrap_or_else(|| err.to_string()))
            }
        }
    }
}
