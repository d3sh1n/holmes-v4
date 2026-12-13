use crate::Result;
use crate::engine::MissionConfig;
use crate::provider::{ChatRequest, LlmMessage, LlmProvider, LlmResponse, TokenUsage, ToolCall};
use crate::tools::{ToolContext, ToolExecutor};
use async_trait::async_trait;
use holmes_kernel::{
    ActorRole, BoundaryPolicy, CaseStore, ChatRole, Intent, IntentStatus, TargetSpec,
};
use holmes_runtime::{ApprovalHub, RuntimeBroker, RuntimeEvent};
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::broadcast;

pub(super) type ScriptedStep = Box<dyn Fn(&ChatRequest) -> LlmResponse + Send>;

pub(super) struct ScriptedProvider {
    pub(super) name: String,
    pub(super) script: Mutex<VecDeque<ScriptedStep>>,
}

impl ScriptedProvider {
    pub(super) fn new(name: &str, steps: Vec<ScriptedStep>) -> Arc<Self> {
        Arc::new(Self {
            name: name.to_string(),
            script: Mutex::new(steps.into_iter().collect()),
        })
    }
}

#[async_trait]
impl LlmProvider for ScriptedProvider {
    fn provider_name(&self) -> &str {
        &self.name
    }

    async fn complete(&self, request: ChatRequest) -> Result<LlmResponse> {
        let next = self.script.lock().unwrap().pop_front();
        Ok(match next {
            Some(f) => f(&request),
            None => LlmResponse {
                text: "Done.".into(),
                tool_calls: Vec::new(),
                usage: TokenUsage::default(),
                reasoning_exhausted: false,
            },
        })
    }
}

// ---------------------------------------------------------------------------
// Slice P4-S0-ENFORCE: operator bans are enforced where the packets leave
// ---------------------------------------------------------------------------

pub(super) fn ban_chat(id: &str, content: &str, ts: u64) -> holmes_kernel::ChatMessage {
    holmes_kernel::ChatMessage {
        id: id.into(),
        role: ChatRole::Operator,
        content: content.into(),
        steering: true,
        timestamp_ms: ts,
        artifact_hashes: Default::default(),
    }
}

/// Loopback target that counts what actually reaches it.
pub(super) async fn spawn_counting_target() -> (u16, Arc<AtomicUsize>, tokio::task::JoinHandle<()>)
{
    let tgt = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = tgt.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = tgt.accept().await else {
                break;
            };
            let h = Arc::clone(&hits_srv);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    let n = match s.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 16384 {
                        break;
                    }
                }
                h.fetch_add(1, Ordering::SeqCst);
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });
    (port, hits, task)
}

pub(super) fn loopback_origin_target(origin: &str) -> TargetSpec {
    TargetSpec::WebOrigin {
        origin: origin.into(),
        notes: None,
    }
}

// ---------------------------------------------------------------------------
// P4-ENDPOINT-LEDGER / P4-HTTP-BATCH: prompts and tools behind ablation switches
// ---------------------------------------------------------------------------

/// The Worker system prompt exactly as it shipped before Phase 4. The baseline
/// ablation arm must reproduce it byte for byte.
#[allow(dead_code)]
pub(super) fn legacy_worker_system_prompt(
    worker_id: &str,
    intent: &Intent,
    lens_json: &str,
    intent_ws_rel: &str,
    playbook_and_handoff: &str,
    shared_workspace: &str,
    appendix: Option<&str>,
) -> String {
    let mut system = format!(
        "You are Holmes v4 Veteran Specialist `{worker_id}` executing ONLY Intent `{}` ({:?}).\n\
             Field SOP (strictly enforced — zero ceremony, maximum signal):\n\
             1. Focused Mandate, Grounded Code/JS Architecture Modeling & Anti-Archaeology Discipline:\n\
                - Execute ONLY this assigned Intent (`{}`) — NEVER run aimless `ls`/`grep` archaeology across old sibling `intents/*` folders or 10MB raw dumps.\n\
                - When mapping surfaces (`Explore` / `ModuleMap`) or encountering unfamiliar frontend routing/gateways, act like a senior security researcher: follow the entry HTML embedded config/DataLayer -> entry JS `import` graph -> core API client/template wrapper & active business modules (cart/order/account/quota/auth) to uncover REAL endpoint URL assembly, HTTP methods, parameters, and CSRF/signing headers, then persist verified entities/operations/boundaries via `upsert_product_model` (citing non-AuthWall target `artifact_hashes`) BEFORE firing speculative probes (NEVER blind-guess generic `/dist/js/*.js` or `/api/{{id}}` paths!).\n\
                - If you spot clues for out-of-mandate endpoints, pass them via `record_anomaly_lead` or `complete_intent(anomaly_leads=[...])` and stay focused (NEVER propose statistical population census tasks!).\n\
             2. Read-Only Probing vs Destructive Mutation Boundary:\n\
                - Operator 'no insert / no harm' constraints forbid **destructive writes, record deletion, password resets, and account lockouts ONLY**.\n\
                - **Minimal read-only data queries / exports (`pageSize=1` / `limit=1`) ARE REQUIRED** to verify GraphQL/API data exposure, field-level authz, and cross-account IDOR — NEVER self-censor into sending only malformed missing-parameter error packets!\n\
             3. Automated Baseline & Concurrent Enumeration (NEVER click 1-by-1!):\n\
                - Start with `web_surface_probe` AND `shell_exec(command=\"python3\", args=[\"tools/holmes_auto_enum.py\", \"<origin>\", \"--extra\", \"<js_routes>\"])` \
                  when mapping a fresh host (Case `upstream_proxy` is automatically injected into native HTTP, EgressProxy, and Python/curl env vars!).\n\
                - Whenever testing >=5 API routes, GraphQL object/field matrices, or custom target crypto (`httpEncrypt`), \
                  **WRITE AN AUTOMATED PYTHON TOOL** via `crystallize_tool(id=\"...\", entrypoint=\"..._enum.py\", script=\"...\", run_now_args=[...])` using \
                  `ThreadPoolExecutor` + Soft-404 deduplication! Switch strategy after 3 consecutive failures with the same params.\n\
             4. One-Proof-Per-Root-Cause & Zero Negative Findings:\n\
                - Confirm a real live trigger vs SPA Soft-404 (`soft_404_hint`) or WAF block (`waf_warning`), then IMMEDIATELY submit confirmed defects (`critical`..`info`) via `propose_finding`.\n\
                - **One reproducible sample proves the bug** — NEVER run tenant-wide population censuses! NEVER file non-vulnerabilities / enforced controls (`-negative`) via `propose_finding` (use `record_dead_end` or `complete_intent(takeaway=...)` instead).\n\
                - Store any newly acquired login cookies/tokens via `save_auth_profile(role=..., header_name=..., header_value=...)` — NEVER overwrite `auth_profiles.json` with a custom dict!\n\
             5. Bundled Interactive Browser & JS Hooks (`mcp__chrome-hook__*`):\n\
                - Launch isolated Chromium via `mcp__chrome-hook__browser_launch(start_url=\"...\")` (your private slot `{worker_id}`, proxy, and `crypto_log.js`/`xhr_log.js`/`fetch_log.js` hooks preload automatically). Drive UI via `browser_snapshot_actions` -> `browser_action`, dump live crypto keys/XHRs via `browser_eval(dump_hooks=true)`, and close when done.\n\
             6. Workspace Isolation & SMS Safety: Write scratch files ONLY inside `{intent_ws_rel}/` (NEVER `/tmp`, NEVER inline multi-line `bash -c`). Use synthetic numbers (`10000000000`) for OTP rate checks — NEVER flood real phones!\n\
             Focused ScopedContextLens:\n{lens_json}",
        intent.id, intent.kind, intent.id
    );
    // The pre-Phase-4 tail, unchanged.
    if !playbook_and_handoff.is_empty() {
        system.push_str("\n\n");
        system.push_str(playbook_and_handoff);
    }
    if !shared_workspace.is_empty() {
        system.push_str("\n\nShared Workspace State:\n");
        system.push_str(shared_workspace);
    }
    if let Some(extra) = appendix {
        system.push_str("\n\n");
        system.push_str(extra);
    }
    system
}

// ---------------------------------------------------------------------------
// P4-LINEAGE-CAPSULE / P4-STALLGUARD: capsules and 0-token stall breakers
// ---------------------------------------------------------------------------

/// A scripted "model" whose every call runs the same brain.
pub(super) fn recurring(
    brain: Arc<dyn Fn(&ChatRequest) -> LlmResponse + Send + Sync>,
) -> Arc<ScriptedProvider> {
    let steps = (0..600)
        .map(|_| {
            let brain = Arc::clone(&brain);
            Box::new(move |req: &ChatRequest| brain(req))
                as Box<dyn Fn(&ChatRequest) -> LlmResponse + Send>
        })
        .collect();
    ScriptedProvider::new("recurring", steps)
}

pub(super) fn reply(text: &str) -> LlmResponse {
    LlmResponse {
        text: text.into(),
        tool_calls: Vec::new(),
        usage: TokenUsage::default(),
        reasoning_exhausted: false,
    }
}

pub(super) fn one_call(id: &str, name: &str, args: Value) -> LlmResponse {
    LlmResponse {
        text: String::new(),
        tool_calls: vec![ToolCall {
            id: id.into(),
            name: name.into(),
            arguments: args,
        }],
        usage: TokenUsage::default(),
        reasoning_exhausted: false,
    }
}

pub(super) fn is_worker(req: &ChatRequest) -> bool {
    req.system.contains("Veteran Specialist")
}

pub(super) fn assistant_turns(req: &ChatRequest) -> usize {
    req.messages
        .iter()
        .filter(|m| matches!(m, LlmMessage::Assistant { .. }))
        .count()
}

/// The settlement notice when it is the message being answered.
pub(super) fn settlement_notice(req: &ChatRequest) -> Option<String> {
    match req.messages.last() {
        Some(LlmMessage::User { content }) if content.contains("[MANDATORY SETTLEMENT PHASE") => {
            Some(content.clone())
        }
        _ => None,
    }
}

pub(super) async fn wait_until(timeout: Duration, mut cond: impl FnMut() -> bool) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if cond() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    cond()
}

pub(super) fn open_switch_case(dir: &std::path::Path, case_id: &str, origin: &str) -> CaseStore {
    let store = CaseStore::new(dir);
    store
        .open_case(
            case_id,
            "switch test",
            vec![loopback_origin_target(origin)],
            BoundaryPolicy::default(),
        )
        .unwrap();
    store
}

pub(super) fn switched_mission(
    provider: Arc<ScriptedProvider>,
    switches: crate::engine::AblationSwitches,
    max_turns: usize,
) -> MissionConfig {
    let mut cfg = MissionConfig::with_single_provider(provider, "mock");
    cfg.enable_strategist = false;
    cfg.max_worker_turns_per_intent = max_turns;
    cfg.ablation = switches;
    cfg
}

pub(super) fn intent_status_of(store: &CaseStore, id: &str) -> Option<IntentStatus> {
    store.read_arc().ok()?.intents.get(id).map(|i| i.status)
}

// ---------------------------------------------------------------------------
// #90: native web vulnerability-intel retrieval
// ---------------------------------------------------------------------------

/// A loopback Responses API stand-in: answers every `POST /v1/responses` with `reply`
/// (`status` + JSON text) and records `(request line, Authorization, body)` per request.
pub(super) async fn spawn_responses_stand_in(
    status: u16,
    reply: &'static str,
) -> (
    String,
    Arc<Mutex<Vec<(String, String, String)>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let task_requests = Arc::clone(&requests);
    let task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let requests = Arc::clone(&task_requests);
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut buf = [0u8; 8192];
                let head_end = loop {
                    if let Some(at) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        break at + 4;
                    }
                    let Ok(n) = sock.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    raw.extend_from_slice(&buf[..n]);
                };
                let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
                let header = |name: &str| {
                    head.lines()
                        .filter_map(|l| l.split_once(':'))
                        .find(|(k, _)| k.eq_ignore_ascii_case(name))
                        .map(|(_, v)| v.trim().to_string())
                };
                let content_length = header("content-length")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(0);
                while raw.len() < head_end + content_length {
                    let Ok(n) = sock.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    raw.extend_from_slice(&buf[..n]);
                }
                requests.lock().unwrap().push((
                    head.lines().next().unwrap_or("").to_string(),
                    header("authorization").unwrap_or_default(),
                    String::from_utf8_lossy(&raw[head_end..]).into_owned(),
                ));
                let reason = if (200..=299).contains(&status) {
                    "OK"
                } else {
                    "Error"
                };
                let reply = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                    reply.len()
                );
                let _ = sock.write_all(reply.as_bytes()).await;
            });
        }
    });
    (format!("http://127.0.0.1:{port}/v1"), requests, task)
}

/// A Case opted into web intel whose search results must come from `nvd.nist.gov`, with one
/// captured observation to link searches to.
pub(super) fn intel_case(dir: &std::path::Path, enabled: bool) -> (RuntimeBroker, String) {
    let store = CaseStore::new(dir);
    let mut policy = BoundaryPolicy::authorized_assessment_default();
    policy.web_intel.enabled = enabled;
    policy.web_intel.allowed_domains = vec!["nvd.nist.gov".into()];
    store
        .open_case(
            "case-intel",
            "#90 web intel fixture",
            vec![TargetSpec::WebOrigin {
                origin: "https://app.acme-bank.test".into(),
                notes: None,
            }],
            policy,
        )
        .unwrap();
    let evidence = store
        .store_artifact(
            ActorRole::Runtime,
            "http_request",
            "application/json",
            "GET https://app.acme-bank.test/api/config",
            br#"{"version":"2.4.1","internal_note":"acme-bank.test prod"}"#,
        )
        .unwrap()
        .hash;
    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    (
        RuntimeBroker::new(store, ApprovalHub::new(), tx).unwrap(),
        evidence,
    )
}

pub(super) fn worker_ctx() -> ToolContext {
    ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        active_intent_id: Some("intent-90".into()),
        ..Default::default()
    }
}

pub(super) async fn run_tool(executor: &ToolExecutor, tool: &str, args: Value) -> (bool, Value) {
    let out = executor.execute(&worker_ctx(), tool, args).await;
    (
        out.is_error,
        serde_json::from_str::<Value>(&out.content).unwrap_or(json!(out.content)),
    )
}

pub(super) async fn tool_names(executor: &ToolExecutor, role: ActorRole) -> Vec<String> {
    executor
        .definitions_for(role)
        .await
        .into_iter()
        .map(|d| d.name)
        .collect()
}
