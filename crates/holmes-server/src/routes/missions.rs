//! AI Mission start/stop, operator chat, hints, lifecycle control, and Mission Goals.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use holmes_agent::{MissionConfig, MissionEngine, TieredModels, build_provider};
use holmes_kernel::{
    ActorRole, BoundaryPolicy, ChatMessage, ChatRole, CognitionNote, Event, Goal, GoalStatus,
    IntentStatus, MissionMode, NoteKind,
};
use holmes_runtime::RuntimeEvent;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use super::{api_err, edit_policy_with_retry, now_ms};
use crate::{ActiveMissionProfile, AppState};

// ---------------------------------------------------------------------------
// AI Mission Lifecycle, Chat/Steering, Hints, Controls & Approvals
// ---------------------------------------------------------------------------

#[derive(Deserialize, Default)]
pub(super) struct StartMissionReq {
    pub(super) provider_id: Option<String>,
    mission_mode: Option<holmes_kernel::MissionMode>,
    max_concurrent_workers: Option<u32>,
    enable_sandbox_proxy: Option<bool>,
    enable_swarm: Option<bool>,
    enable_strategist: Option<bool>,
    enable_proxy: Option<bool>,
    enable_web_intel: Option<bool>,
}

const DIRECTED_READY_BANNER: &str = "🎯 **[统帅定点攻坚模式已就绪]** 并发 Worker 池与证伪门禁已挂载，已关闭全站自动盲扫与自主扩面。请在下方输入主攻接口/模块指令或添加 Mission Goal。";

const SOLO_READY_BANNER: &str = "🧑‍💻 **[单兵交互联调模式已就绪]** 后台 Worker 池与 Strategist 已物理关闭，Lead 全工具单兵待命，请直接发送调试或验证指令。";

fn record_mission_system_banner(broker: &holmes_runtime::RuntimeBroker, content: &str) {
    let already_last = broker
        .store()
        .read_arc()
        .ok()
        .and_then(|st| st.chat_messages.last().cloned())
        .is_some_and(|m| m.role == ChatRole::System && m.content == content);
    if already_last {
        return;
    }
    let msg = ChatMessage {
        id: format!("msg-{}", &Uuid::new_v4().simple().to_string()[..12]),
        role: ChatRole::System,
        content: content.to_string(),
        steering: false,
        timestamp_ms: now_ms(),
        artifact_hashes: BTreeSet::new(),
    };
    if let Ok(st) = broker
        .store()
        .record_chat(ActorRole::Runtime, "mission-control", msg.clone())
    {
        let _ = broker.events().send(RuntimeEvent::ChatMessage {
            case_id: st.case_id.clone(),
            message: msg,
        });
    }
}

struct StartingCaseGuard {
    set: Arc<tokio::sync::Mutex<std::collections::HashSet<String>>>,
    case_id: String,
}

impl Drop for StartingCaseGuard {
    fn drop(&mut self) {
        if let Ok(mut g) = self.set.try_lock() {
            g.remove(&self.case_id);
        } else {
            let set = Arc::clone(&self.set);
            let cid = self.case_id.clone();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    set.lock().await.remove(&cid);
                });
            }
        }
    }
}

pub(super) async fn start_mission(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<StartMissionReq>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    start_mission_inner(state, id, req).await.map(Json)
}

pub(super) async fn start_mission_inner(
    state: AppState,
    id: String,
    req: StartMissionReq,
) -> std::result::Result<Value, (StatusCode, Json<Value>)> {
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    {
        let mut starting = state.starting_cases.lock().await;
        if !starting.insert(id.clone()) {
            return Err(api_err(
                StatusCode::CONFLICT,
                "Mission start/restart is already in progress for this Case",
            ));
        }
    }
    let _starting_guard = StartingCaseGuard {
        set: Arc::clone(&state.starting_cases),
        case_id: id.clone(),
    };
    let preferred_pid = broker
        .store()
        .read_arc()
        .ok()
        .and_then(|st| st.policy.preferred_provider_id.clone());
    // `#90` / `#107`: resolve provider via `req.provider_id -> policy.preferred_provider_id -> first`,
    // and always pass `backend_from_providers(&list)` so toggling `BoundaryPolicy.web_intel.enabled`
    // mid-mission takes effect immediately on the next LLM turn without restart!
    let (prov_cfg, web_intel) = {
        let list = state.providers.lock().await;
        let chosen = if let Some(pid) = req
            .provider_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            list.iter().find(|p| p.id == pid).cloned()
        } else {
            preferred_pid
                .as_deref()
                .and_then(|pid| list.iter().find(|p| p.id == pid).cloned())
                .or_else(|| list.first().cloned())
        };
        let wi = holmes_agent::backend_from_providers(&list);
        (chosen, wi)
    };
    let prov_cfg = prov_cfg.ok_or_else(|| {
        api_err(
            StatusCode::BAD_REQUEST,
            "No LLM provider configured; add one in System -> LLM Providers first",
        )
    })?;

    let strong_provider =
        build_provider(&prov_cfg).map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    let fast_model = prov_cfg
        .fast_model
        .clone()
        .unwrap_or_else(|| prov_cfg.default_model.clone());

    // Check for zero-restart elastic hot-scaling (`v4.4` `A4`) BEFORE stopping any running mission!
    let pre_policy = broker
        .store()
        .read_arc()
        .map(|s| s.policy.clone())
        .unwrap_or_else(|_| BoundaryPolicy::authorized_assessment_default());
    let req_effective_mode = if let Some(m) = req.mission_mode {
        m
    } else if req.enable_swarm.is_some() || req.enable_strategist.is_some() {
        if req.enable_swarm == Some(false) {
            MissionMode::Solo
        } else if req.enable_strategist == Some(false) {
            MissionMode::Directed
        } else {
            MissionMode::Autonomous
        }
    } else {
        pre_policy.mission_mode
    };
    let req_effective_workers = req
        .max_concurrent_workers
        .unwrap_or(pre_policy.max_concurrent_workers)
        .clamp(1, 16);
    let req_effective_proxy = req
        .enable_sandbox_proxy
        .or(req.enable_proxy)
        .unwrap_or(pre_policy.enable_sandbox_proxy);
    let is_case_active = broker
        .store()
        .read_arc()
        .is_ok_and(|s| s.operational_state == holmes_kernel::CaseOperationalState::Active);

    if is_case_active && req_effective_mode != MissionMode::Solo {
        let hot_scale_handle = {
            let mut guard = state.live_cases.lock().await;
            guard.get_mut(&id).and_then(|live| {
                let handle = live.mission.as_ref()?;
                let prof = live.active_profile.as_mut()?;
                if !handle.is_stopped()
                    && prof.provider_id == prov_cfg.id
                    && prof.model == prov_cfg.default_model
                    && prof.mode == req_effective_mode
                    && prof.sandbox_proxy_enabled == req_effective_proxy
                {
                    prof.worker_count = req_effective_workers;
                    Some(handle.clone())
                } else {
                    None
                }
            })
        };
        if let Some(live_handle) = hot_scale_handle {
            if pre_policy.max_concurrent_workers != req_effective_workers
                && let Ok(updated_st) = edit_policy_with_retry(&broker, |rev| {
                    let latest = broker.store().read_arc()?;
                    let mut next_policy = latest.policy.clone();
                    next_policy.max_concurrent_workers = req_effective_workers;
                    broker.store().update_policy(
                        rev,
                        next_policy,
                        "Live scale Worker pool without restart",
                    )
                })
                .await
            {
                let _ = broker.events().send(RuntimeEvent::CaseUpdated {
                    case_id: updated_st.case_id.clone(),
                    revision: updated_st.revision,
                });
            }
            let _ = live_handle.resize_worker_pool(req_effective_workers as usize);
            return Ok(json!({
                "started": true,
                "hot_scaled": true,
                "worker_count": req_effective_workers
            }));
        }
    }

    // Stop and wait for any previous mission BEFORE mutating policy or launching the new engine (#48.3).
    let prev_handle = {
        let mut guard = state.live_cases.lock().await;
        guard.get_mut(&id).and_then(|live| {
            live.active_profile = None;
            live.mission.take()
        })
    };
    if let Some(old) = prev_handle {
        old.stop_and_wait(Duration::from_secs(3)).await;
    }

    // Auto-resume a Paused/Stopped Case when Operator explicitly clicks Start Mission (#10)!
    if let Ok(st_pre) = broker.store().read_arc() {
        if st_pre.operational_state == holmes_kernel::CaseOperationalState::Paused {
            broker
                .store()
                .append_latest(
                    ActorRole::Operator,
                    "operator",
                    Event::CaseResumed {
                        reason: "Auto-resumed on Start Mission".into(),
                    },
                )
                .map_err(|e| {
                    api_err(
                        StatusCode::CONFLICT,
                        format!("failed to resume Case before mission start: {e}"),
                    )
                })?;
        } else if st_pre.operational_state == holmes_kernel::CaseOperationalState::Stopped {
            broker
                .store()
                .append_latest(
                    ActorRole::Operator,
                    "operator",
                    Event::CaseReopened {
                        reason: "Auto-reopened on Start Mission".into(),
                    },
                )
                .map_err(|e| {
                    api_err(
                        StatusCode::CONFLICT,
                        format!("failed to reopen Case before mission start: {e}"),
                    )
                })?;
        }
    }

    let cur_policy = broker
        .store()
        .read_arc()
        .map(|s| s.policy.clone())
        .unwrap_or_else(|_| BoundaryPolicy::authorized_assessment_default());
    let effective_mode = if let Some(m) = req.mission_mode {
        m
    } else if req.enable_swarm.is_some() || req.enable_strategist.is_some() {
        if req.enable_swarm == Some(false) {
            MissionMode::Solo
        } else if req.enable_strategist == Some(false) {
            MissionMode::Directed
        } else {
            MissionMode::Autonomous
        }
    } else {
        cur_policy.mission_mode
    };
    let effective_workers = req
        .max_concurrent_workers
        .unwrap_or(cur_policy.max_concurrent_workers)
        .clamp(1, 16);
    let effective_proxy = req
        .enable_sandbox_proxy
        .or(req.enable_proxy)
        .unwrap_or(cur_policy.enable_sandbox_proxy);
    let next_pref_pid = Some(prov_cfg.id.clone());

    if cur_policy.mission_mode != effective_mode
        || cur_policy.max_concurrent_workers != effective_workers
        || cur_policy.enable_sandbox_proxy != effective_proxy
        || cur_policy.preferred_provider_id != next_pref_pid
    {
        let pref_for_save = next_pref_pid.clone();
        if let Ok(updated_st) = edit_policy_with_retry(&broker, |rev| {
            let latest = broker.store().read_arc()?;
            let mut next_policy = latest.policy.clone();
            next_policy.mission_mode = effective_mode;
            next_policy.max_concurrent_workers = effective_workers;
            next_policy.enable_sandbox_proxy = effective_proxy;
            next_policy.preferred_provider_id = pref_for_save.clone();
            broker
                .store()
                .update_policy(rev, next_policy, "Sync mission profile on start")
        })
        .await
        {
            let _ = broker.events().send(RuntimeEvent::CaseUpdated {
                case_id: updated_st.case_id.clone(),
                revision: updated_st.revision,
            });
        }
    }

    // Determine kickoff / continuation / 0-token readiness behavior tailored to `effective_mode` (`#107`).
    let mut pending_system_banner: Option<&'static str> = None;
    let (auto_initial_prompt, unanswered_operator_msg) = match broker.store().read_arc() {
        Ok(st) => {
            let has_non_system_chat = st.chat_messages.iter().any(|m| m.role != ChatRole::System);
            if let Some(last) = st.chat_messages.last()
                && last.role == ChatRole::Operator
            {
                (None, Some(last.content.clone()))
            } else {
                match effective_mode {
                    MissionMode::Autonomous => {
                        if !has_non_system_chat {
                            let targets_desc: Vec<String> =
                                st.targets.values().map(|t| t.display_label()).collect();
                            let goals_desc: Vec<String> = st
                                .goals
                                .values()
                                .map(|g| format!("- [{}] (P{}) {}", g.id, g.priority, g.title))
                                .collect();
                            let goals_section = if goals_desc.is_empty() {
                                String::new()
                            } else {
                                format!("\nDeclared Mission Goals:\n{}", goals_desc.join("\n"))
                            };
                            let focus_note = if st.focus_targets.is_empty() {
                                String::new()
                            } else {
                                format!("\nPrimary Focus Targets: {}", st.focus_targets.join(", "))
                            };
                            let swarm_hint = "Swarm workers are already seeded on initial `web_surface_probe` / surface triage — inspect `[LIVE ATTACK GRAPH WAR-BOARD]` first and do NOT duplicate their root scans. Conduct a FULL-SPECTRUM security assessment across ALL vulnerability classes and ALL severity tiers (`critical`, `high`, `medium`, `low`, `info`): unauthenticated config/version/metadata exposure, hardcoded JS keys/secrets & broken client-side crypto, missing CAPTCHA & account/tenant enumeration, session-in-URL & cookie flags, CORS/open-redirect/security-header flaws, linked cloud buckets (`discover_asset`), injection/XSS/SSRF, AND multi-role IDOR/business-logic flaws. Immediately register EVERY reproducible defect via `propose_finding` — NEVER withhold confirmed pre-auth or Medium/Low findings while waiting for login credentials!";
                            let kickoff = format!(
                                "Start full-spectrum security assessment for Case `{}`.\nObjective: {}\nAuthorized Scope: {}{}{}\n{}",
                                st.case_id,
                                st.objective,
                                targets_desc.join(", "),
                                focus_note,
                                goals_section,
                                swarm_hint
                            );
                            (Some(kickoff), None)
                        } else {
                            let resume_msg = format!(
                                "[MISSION RESUMED] AI Mission restarted for Case `{}`. Inspect `[LIVE ATTACK GRAPH WAR-BOARD]` and `RECON_STATE.md` (do NOT repeat completed scans), register any confirmed `[VULN]` / `[LEAK]` not yet in `findings` via `propose_finding`, report live status to the operator, and continue full-spectrum assessment.",
                                st.case_id
                            );
                            (None, Some(resume_msg))
                        }
                    }
                    MissionMode::Directed => {
                        if !has_non_system_chat {
                            if !st.goals.is_empty() || !st.intents.is_empty() {
                                let targets_desc: Vec<String> =
                                    st.targets.values().map(|t| t.display_label()).collect();
                                let goals_desc: Vec<String> = st
                                    .goals
                                    .values()
                                    .map(|g| format!("- [{}] (P{}) {}", g.id, g.priority, g.title))
                                    .collect();
                                let goals_section = if goals_desc.is_empty() {
                                    String::new()
                                } else {
                                    format!("\nDeclared Mission Goals:\n{}", goals_desc.join("\n"))
                                };
                                let intents_desc: Vec<String> = st
                                    .intents
                                    .values()
                                    .take(8)
                                    .map(|i| format!("- [{}] (P{}) {}", i.id, i.priority, i.title))
                                    .collect();
                                let intents_section = if intents_desc.is_empty() {
                                    String::new()
                                } else {
                                    format!(
                                        "\nAssigned Focal Intents:\n{}",
                                        intents_desc.join("\n")
                                    )
                                };
                                let kickoff = format!(
                                    "Start DIRECTED STRIKE assessment for Case `{}`.\nObjective: {}\nAuthorized Scope: {}{}{}\nDecompose and dispatch ONLY the declared Mission Goals and focal intents above for the parallel Worker pool via `upsert_intent` — do NOT initiate unrequested site-wide blind crawling or broad surface expansion.",
                                    st.case_id,
                                    st.objective,
                                    targets_desc.join(", "),
                                    goals_section,
                                    intents_section
                                );
                                (Some(kickoff), None)
                            } else {
                                pending_system_banner = Some(DIRECTED_READY_BANNER);
                                (None, None)
                            }
                        } else {
                            let has_open_directed_work = st.goals.values().any(|g| {
                                matches!(g.status, GoalStatus::Open | GoalStatus::InProgress)
                            }) || st.intents.values().any(|i| {
                                matches!(i.status, IntentStatus::Open | IntentStatus::Claimed)
                            });
                            if has_open_directed_work {
                                let resume_msg = format!(
                                    "[DIRECTED MISSION RESUMED] Directed Strike restarted for Case `{}`. Inspect `[LIVE ATTACK GRAPH WAR-BOARD]`, coordinate ONLY the active Mission Goals and assigned focal intents without site-wide blind crawling, and report concise status to the operator.",
                                    st.case_id
                                );
                                (None, Some(resume_msg))
                            } else {
                                pending_system_banner = Some(DIRECTED_READY_BANNER);
                                (None, None)
                            }
                        }
                    }
                    MissionMode::Solo => {
                        if st.chat_messages.is_empty() || !has_non_system_chat {
                            pending_system_banner = Some(SOLO_READY_BANNER);
                        }
                        (None, None)
                    }
                }
            }
        }
        Err(_) => (None, None),
    };
    if let Some(banner) = pending_system_banner {
        record_mission_system_banner(&broker, banner);
    }

    let active_profile = ActiveMissionProfile {
        provider_id: prov_cfg.id.clone(),
        provider_name: prov_cfg.name.clone(),
        model: prov_cfg.default_model.clone(),
        mode: effective_mode,
        worker_count: if effective_mode == MissionMode::Solo {
            0
        } else {
            effective_workers
        },
        sandbox_proxy_enabled: effective_proxy,
    };

    let config = MissionConfig {
        models: TieredModels {
            strong_provider: Arc::clone(&strong_provider),
            strong_model: prov_cfg.default_model.clone(),
            fast_provider: strong_provider,
            fast_model,
            verifier_model_label: Some(prov_cfg.default_model),
        },
        mission_mode: Some(effective_mode),
        enable_swarm: effective_mode.enables_swarm(),
        enable_strategist: effective_mode.enables_strategist(),
        enable_proxy: effective_proxy,
        strategist_cadence_revisions: 36,
        max_lead_turns_per_message: 40,
        max_worker_turns_per_intent: 20,
        auto_verify_findings: true,
        initial_prompt: auto_initial_prompt,
        system_prompt_appendix: None,
        extra_tools: Vec::new(),
        ablation: holmes_agent::AblationSwitches {
            web_intel: req.enable_web_intel.unwrap_or(true),
            ..holmes_agent::AblationSwitches::all_on()
        },
        web_intel,
        disable_trace_rotation: false,
        workstream_stall_notify_ms: holmes_agent::DEFAULT_WORKSTREAM_STALL_NOTIFY_MS,
    };

    let handle = MissionEngine::start(broker, state.mcp_registry.clone(), config)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    if let Some(existing_msg) = unanswered_operator_msg {
        handle.dispatch_unrecorded(existing_msg).await;
    }

    let mut guard = state.live_cases.lock().await;
    if let Some(live) = guard.get_mut(&id) {
        live.mission = Some(handle);
        live.active_profile = Some(active_profile);
    }
    Ok(json!({ "started": true }))
}

pub(super) async fn stop_mission(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let (handle_opt, broker_opt) = {
        let mut guard = state.live_cases.lock().await;
        match guard.get_mut(&id) {
            Some(live) => {
                live.active_profile = None;
                (live.mission.take(), Some(live.broker.clone()))
            }
            None => (None, None),
        }
    };
    if let Some(handle) = handle_opt {
        handle.stop_and_wait(Duration::from_secs(3)).await;
    }
    if let Some(broker) = broker_opt {
        broker.approvals().cancel_all();
        broker.shutdown_browser().await;
        broker.shutdown_proxy().await;
    }
    let _ = holmes_runtime::DockerSandbox::cleanup_case_containers(&id).await;
    Ok(Json(json!({ "stopped": true })))
}

#[derive(Deserialize)]
pub(super) struct ScaleMissionReq {
    max_concurrent_workers: u32,
}

pub(super) async fn scale_mission(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<ScaleMissionReq>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let target_workers = req.max_concurrent_workers.clamp(1, 16);
    let live_handle_res = {
        let mut guard = state.live_cases.lock().await;
        if let Some(live) = guard.get_mut(&id) {
            if let Some(ref prof) = live.active_profile
                && prof.mode == MissionMode::Solo
                && live.mission.as_ref().is_some_and(|h| !h.is_stopped())
            {
                return Err(api_err(
                    StatusCode::CONFLICT,
                    "Cannot scale Worker pool while mission is running in Solo mode",
                ));
            }
            if let Some(ref handle) = live.mission
                && !handle.is_stopped()
            {
                if let Some(ref mut prof) = live.active_profile {
                    prof.worker_count = target_workers;
                }
                Some(handle.clone())
            } else {
                None
            }
        } else {
            None
        }
    };

    if let Ok(updated_st) = edit_policy_with_retry(&broker, |rev| {
        let latest = broker.store().read_arc()?;
        let mut next_policy = latest.policy.clone();
        next_policy.max_concurrent_workers = target_workers;
        broker
            .store()
            .update_policy(rev, next_policy, "Live scale Worker pool without restart")
    })
    .await
    {
        let _ = broker.events().send(RuntimeEvent::CaseUpdated {
            case_id: updated_st.case_id.clone(),
            revision: updated_st.revision,
        });
    }

    if let Some(handle) = live_handle_res {
        handle
            .resize_worker_pool(target_workers as usize)
            .map_err(|e| api_err(StatusCode::CONFLICT, e.to_string()))?;
        return Ok(Json(json!({
            "scaled": true,
            "live_resized": true,
            "worker_count": target_workers,
            "active_worker_slots": handle.active_worker_ids().len(),
        })));
    }

    Ok(Json(json!({
        "scaled": true,
        "live_resized": false,
        "worker_count": target_workers,
    })))
}

#[derive(Deserialize)]
pub(super) struct ChatReq {
    content: String,
    #[serde(default)]
    steering: bool,
}

pub(super) async fn post_chat(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<ChatReq>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let handle = {
        let guard = state.live_cases.lock().await;
        guard.get(&id).and_then(|l| l.mission.clone())
    };
    if let Some(h) = handle.filter(|m| !m.is_stopped()) {
        if req.steering {
            h.steer(req.content)
                .await
                .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
        } else {
            h.send_chat(req.content)
                .await
                .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
        }
    } else {
        // Persist operator message even before mission starts so it stays on the Case ledger.
        let msg = ChatMessage {
            id: format!("msg-{}", &Uuid::new_v4().simple().to_string()[..12]),
            role: ChatRole::Operator,
            content: req.content,
            steering: req.steering,
            timestamp_ms: now_ms(),
            artifact_hashes: BTreeSet::new(),
        };
        let updated = broker
            .store()
            .record_chat(ActorRole::Operator, "operator", msg.clone())
            .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
        let _ = broker.events().send(RuntimeEvent::ChatMessage {
            case_id: updated.case_id.clone(),
            message: msg,
        });
    }
    // Target-less pause chat ("先停一下") pauses immediately; path-bearing negative chat ("不要碰 /sso/sendSms")
    // registers a `0ms` `PendingChatHold` now, without waiting for the next Lead turn.
    holmes_agent::enforce_hygiene_and_operator_bans_on_open_queue(&broker);
    if let Ok(cur) = broker.store().read_arc() {
        if cur.operational_state == holmes_kernel::CaseOperationalState::Paused {
            broker.abort_proxy_connections().await;
        }
        for hold in &cur.policy.pending_chat_holds {
            if hold.active {
                let proxy_rule = holmes_kernel::DenyRule {
                    id: hold.id.clone(),
                    label: hold.label.clone(),
                    host: hold.host.clone(),
                    path_pattern: hold.path_pattern.clone(),
                    reason: hold.reason.clone(),
                    source: "chat_hold".into(),
                    created_at_ms: hold.created_at_ms,
                    active: true,
                };
                broker.abort_proxy_for_ban(&proxy_rule).await;
            }
        }
    }
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
pub(super) struct HintReq {
    target: Option<String>,
    content: String,
}

pub(super) async fn post_hint(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<HintReq>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let note = CognitionNote {
        id: format!("hint-{}", &Uuid::new_v4().simple().to_string()[..10]),
        kind: NoteKind::OperatorHint,
        target: req.target,
        content: req.content,
        artifact_hashes: BTreeSet::new(),
        calibrated_confirmed: None,
        taint_carrying: false,
        recorded_at_revision: 0,
    };
    let updated = broker
        .store()
        .record_note(ActorRole::Operator, "operator", note)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    let _ = broker.events().send(RuntimeEvent::CaseUpdated {
        case_id: updated.case_id.clone(),
        revision: updated.revision,
    });
    Ok(Json(json!({ "ok": true, "revision": updated.revision })))
}

#[derive(Deserialize)]
pub(super) struct ControlReq {
    action: String,
    reason: String,
}

pub(super) async fn control_case(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<ControlReq>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let cur_state = broker
        .store()
        .read_arc()
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    match req.action.as_str() {
        "pause" => {
            broker.abort_proxy_connections().await;
            if cur_state.operational_state == holmes_kernel::CaseOperationalState::Paused {
                return Ok(Json(json!({
                    "revision": cur_state.revision,
                    "idempotent": true,
                })));
            }
            let updated = broker
                .store()
                .append_latest(
                    ActorRole::Operator,
                    "operator",
                    Event::CasePaused { reason: req.reason },
                )
                .map_err(|e| api_err(StatusCode::CONFLICT, e.to_string()))?;
            let _ = broker.events().send(RuntimeEvent::CaseUpdated {
                case_id: updated.case_id.clone(),
                revision: updated.revision,
            });
            Ok(Json(json!({ "revision": updated.revision })))
        }
        "stop" => {
            // Step 1 (#9): Stop and wait for any live mission handle FIRST.
            let prev_handle = {
                let mut guard = state.live_cases.lock().await;
                guard.get_mut(&id).and_then(|live| {
                    live.active_profile = None;
                    live.mission.take()
                })
            };
            if let Some(old) = prev_handle {
                old.stop_and_wait(Duration::from_secs(3)).await;
            }

            // Step 2 (#9): Durably commit `CaseStopped` to the ledger (or treat already-Stopped as
            // idempotent) BEFORE tearing down approvals, browser, proxy, or containers!
            let post_drain_state = broker
                .store()
                .read_arc()
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            let (final_case_id, final_rev, idempotent) = if post_drain_state.operational_state
                == holmes_kernel::CaseOperationalState::Stopped
            {
                (
                    post_drain_state.case_id.clone(),
                    post_drain_state.revision,
                    true,
                )
            } else {
                let updated = broker
                    .store()
                    .append_latest(
                        ActorRole::Operator,
                        "operator",
                        Event::CaseStopped { reason: req.reason },
                    )
                    .map_err(|e| api_err(StatusCode::CONFLICT, e.to_string()))?;
                (updated.case_id.clone(), updated.revision, false)
            };

            // Step 3 (#9): ONLY AFTER `CaseStopped` is durably on disk, run resource teardown!
            broker.approvals().cancel_all();
            broker.shutdown_browser().await;
            broker.shutdown_proxy().await;
            let _ = holmes_runtime::DockerSandbox::cleanup_case_containers(&id).await;
            let _ = broker.events().send(RuntimeEvent::CaseUpdated {
                case_id: final_case_id,
                revision: final_rev,
            });
            if idempotent {
                Ok(Json(json!({ "revision": final_rev, "idempotent": true })))
            } else {
                Ok(Json(json!({ "revision": final_rev })))
            }
        }
        "resume" | "reopen" => {
            let ev = if req.action == "resume" {
                Event::CaseResumed { reason: req.reason }
            } else {
                Event::CaseReopened { reason: req.reason }
            };
            let updated = broker
                .store()
                .append_latest(ActorRole::Operator, "operator", ev)
                .map_err(|e| api_err(StatusCode::CONFLICT, e.to_string()))?;
            let _ = broker.events().send(RuntimeEvent::CaseUpdated {
                case_id: updated.case_id.clone(),
                revision: updated.revision,
            });
            let handle = {
                let guard = state.live_cases.lock().await;
                guard.get(&id).and_then(|l| l.mission.clone())
            };
            if let Some(h) = handle.filter(|m| !m.is_stopped()) {
                h.notify_resumed().await;
            }
            Ok(Json(json!({ "revision": updated.revision })))
        }
        other => Err(api_err(
            StatusCode::BAD_REQUEST,
            format!("unknown action '{other}'"),
        )),
    }
}

#[derive(Deserialize)]
pub(super) struct UpsertGoalReq {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    parent_id: Option<String>,
    title: String,
    #[serde(default)]
    target: Option<String>,
    #[serde(default = "default_goal_status")]
    status: GoalStatus,
    #[serde(default)]
    assigned_to: Option<String>,
    #[serde(default)]
    priority: i32,
}

fn default_goal_status() -> GoalStatus {
    GoalStatus::Open
}

pub(super) async fn upsert_case_goal(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<UpsertGoalReq>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let goal_id = req
        .id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("goal-{}", &Uuid::new_v4().simple().to_string()[..8]));
    let goal = Goal {
        id: goal_id.clone(),
        parent_id: req.parent_id.filter(|s| !s.trim().is_empty()),
        title: req.title.trim().to_string(),
        target: req.target.filter(|s| !s.trim().is_empty()),
        status: req.status,
        assigned_to: req.assigned_to.filter(|s| !s.trim().is_empty()),
        priority: req.priority,
        created_by_role: Some(ActorRole::Operator),
        updated_at_revision: 0,
    };
    let updated = broker
        .store()
        .upsert_goal(ActorRole::Operator, "operator", goal)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    let _ = broker.events().send(RuntimeEvent::CaseUpdated {
        case_id: updated.case_id.clone(),
        revision: updated.revision,
    });
    let saved = updated.goals.get(&goal_id).cloned();
    Ok(Json(json!({
        "revision": updated.revision,
        "goal": saved,
    })))
}
