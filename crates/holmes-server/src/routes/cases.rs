//! Case lifecycle, Program binding, ledger event/graph queries, and live SSE stream.

use std::collections::BTreeSet;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use holmes_agent::UsageSnapshot;
use holmes_kernel::{
    ActorRole, BoundaryPolicy, CaseStore, EventQuery, Goal, GoalStatus, MissionMode, SandboxMode,
    TargetSpec, WebIntelPolicy, derive_program_seed_from_case,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio_stream::StreamExt;
use tokio_stream::wrappers::BroadcastStream;
use uuid::Uuid;

use super::api_err;
use super::telemetry::{compute_case_telemetry_summary, evict_telemetry_sidecar_cache};
use crate::{AppState, program_name_for_ledger, valid_case_id};

#[derive(Deserialize)]
pub(super) struct BindCaseProgramReq {
    program_id: String,
    #[serde(default)]
    focus_targets: Vec<String>,
}

pub(super) async fn bind_case_program(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<BindCaseProgramReq>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let pstore = state.program_store();
    let prog = pstore
        .load(&req.program_id)
        .map_err(|_| api_err(StatusCode::NOT_FOUND, "target AssetProgram not found"))?;
    let updated = broker
        .store()
        .link_program(
            ActorRole::Operator,
            "operator",
            &req.program_id,
            program_name_for_ledger(&prog.name),
            req.focus_targets,
        )
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    if !updated.policy.isolate_case_scope && !prog.targets.is_empty() {
        let mut inherited = false;
        let mut last_err: Option<String> = None;
        for _ in 0..8 {
            let cur = broker
                .store()
                .read_arc()
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            let missing: Vec<TargetSpec> = prog
                .targets
                .iter()
                .filter(|(k, _)| {
                    !cur.targets.contains_key(*k) && !prog.suppressed_target_keys.contains(*k)
                })
                .map(|(_, t)| t.clone())
                .collect();
            if missing.is_empty() {
                inherited = true;
                break;
            }
            match broker.store().update_targets(
                cur.revision,
                missing,
                Vec::new(),
                format!("Inherited Scope from AssetProgram '{}'", req.program_id),
            ) {
                Ok(_) => {
                    inherited = true;
                    break;
                }
                Err(holmes_kernel::Error::Conflict { .. }) => continue,
                Err(e) => {
                    last_err = Some(e.to_string());
                    break;
                }
            }
        }
        if !inherited {
            return Err(api_err(
                StatusCode::CONFLICT,
                last_err.unwrap_or_else(|| {
                    format!(
                        "failed to inherit Scope from AssetProgram '{}' due to concurrent contention",
                        req.program_id
                    )
                }),
            ));
        }
    }
    if let Ok(latest) = broker.store().read_arc() {
        if !latest.policy.isolate_case_scope
            || holmes_kernel::is_dedicated_isolated_program_id(&req.program_id, &latest.case_id)
        {
            let _ = pstore.sync_from_case(&req.program_id, &latest);
        }
        if !latest.policy.isolate_case_scope
            && !holmes_kernel::is_dedicated_isolated_program_prefix(&req.program_id)
        {
            let _ = state
                .estate_graph()
                .sync_case_state(&req.program_id, &latest);
        }
    }
    Ok(Json(json!({ "ok": true, "program_id": req.program_id })))
}

pub(super) async fn list_cases(State(state): State<AppState>) -> impl IntoResponse {
    let cases: Vec<_> = state
        .list_case_dirs()
        .into_iter()
        .filter_map(|(case_id, dir)| match CaseStore::new(dir).overview() {
            Ok(ov) => Some(ov),
            Err(err) => {
                tracing::warn!(case_id = %case_id, error = %err, "Failed to read Case in list_cases");
                None
            }
        })
        .collect();
    Json(cases)
}

pub(super) async fn delete_case(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    if !valid_case_id(&id) {
        return Err(api_err(StatusCode::BAD_REQUEST, "invalid case_id"));
    }
    let dir = state.root_dir.join(&id);
    if !dir.is_dir() || !dir.join("events.jsonl").is_file() {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    }
    let live_opt = {
        let mut guard = state.live_cases.lock().await;
        guard.remove(&id)
    };
    if let Some(mut live) = live_opt {
        if let Some(handle) = live.mission.take() {
            handle.stop_and_wait(Duration::from_secs(3)).await;
        }
        live.broker.approvals().cancel_all();
        live.broker.shutdown_browser().await;
        live.broker.shutdown_proxy().await;
    }
    let _ = tokio::time::timeout(
        Duration::from_secs(2),
        state.mcp_registry.close_case_chrome_hook_slots(&id, true),
    )
    .await;
    let _ = holmes_runtime::DockerSandbox::cleanup_case_containers(&id).await;
    std::fs::remove_dir_all(&dir)
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    evict_telemetry_sidecar_cache(&dir);
    let _ = state.discovery_store().unlink_case_everywhere(&id);
    let solo_pid = holmes_kernel::derive_isolated_program_id(&id);
    let pstore = state.program_store();
    if !state.root_dir.join(&id).exists() && pstore.exists(&solo_pid) {
        let any_other_mounted = state.list_case_dirs().into_iter().any(|(cid, cdir)| {
            cid != id
                && CaseStore::new(cdir)
                    .read_arc()
                    .ok()
                    .is_some_and(|s| s.program_id.as_deref() == Some(solo_pid.as_str()))
        });
        if !any_other_mounted {
            let _ = pstore.delete(&solo_pid);
        }
    }
    Ok(Json(json!({ "deleted": true, "case_id": id })))
}

#[derive(Deserialize)]
pub(super) struct InitialGoalReq {
    #[serde(default)]
    pub(super) id: Option<String>,
    #[serde(default)]
    pub(super) parent_id: Option<String>,
    pub(super) title: String,
    #[serde(default)]
    pub(super) target: Option<String>,
    #[serde(default)]
    pub(super) priority: i32,
}

#[derive(Deserialize, Default)]
pub(super) struct CreateCaseReq {
    #[serde(default)]
    pub(super) case_id: Option<String>,
    #[serde(default)]
    pub(super) program_id: Option<String>,
    #[serde(default)]
    pub(super) program_name: Option<String>,
    #[serde(default)]
    pub(super) focus_target_keys: Vec<String>,
    #[serde(default)]
    pub(super) objective: String,
    #[serde(default)]
    pub(super) targets: Vec<TargetSpec>,
    #[serde(default)]
    pub(super) sandbox: SandboxMode,
    #[serde(default)]
    pub(super) max_concurrent_workers: Option<u32>,
    #[serde(default)]
    rate_limit_ms: Option<u64>,
    #[serde(default)]
    auto_promote_high_confidence_assets: Option<bool>,
    #[serde(default)]
    osint_allowed_hosts: Option<Vec<String>>,
    /// `#90`: overrides the program's default web-intel policy for this Case.
    #[serde(default)]
    pub(super) web_intel: Option<WebIntelPolicy>,
    /// Overrides the program's default `ignore_risk_approvals` setting for this Case.
    #[serde(default)]
    pub(super) ignore_risk_approvals: Option<bool>,
    #[serde(default)]
    pub(super) mission_mode: Option<MissionMode>,
    #[serde(default)]
    enable_sandbox_proxy: Option<bool>,
    #[serde(default)]
    pub(super) preferred_provider_id: Option<String>,
    #[serde(default)]
    pub(super) isolate_case_scope: Option<bool>,
    #[serde(default)]
    pub(super) initial_goals: Vec<InitialGoalReq>,
}

pub(super) async fn create_case(
    State(state): State<AppState>,
    Json(req): Json<CreateCaseReq>,
) -> std::result::Result<(StatusCode, Json<Value>), (StatusCode, Json<Value>)> {
    let (status, body) = create_case_inner(state, req, None, false).await?;
    Ok((status, Json(body)))
}

pub(super) async fn create_case_inner(
    state: AppState,
    mut req: CreateCaseReq,
    forced_case_id: Option<String>,
    allow_precreated_dir: bool,
) -> std::result::Result<(StatusCode, Value), (StatusCode, Json<Value>)> {
    if !req.targets.is_empty() {
        req.targets = holmes_kernel::expand_target_specs(req.targets)
            .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    }
    let case_id = match forced_case_id.or_else(|| req.case_id.filter(|s| !s.trim().is_empty())) {
        Some(custom) => {
            if !valid_case_id(&custom) {
                return Err(api_err(StatusCode::BAD_REQUEST, "invalid case_id"));
            }
            custom
        }
        None => format!("case-{}", &Uuid::new_v4().simple().to_string()[..10]),
    };
    let dir = state.root_dir.join(&case_id);
    if if allow_precreated_dir {
        dir.join("events.jsonl").exists()
    } else {
        dir.exists()
    } {
        return Err(api_err(StatusCode::CONFLICT, "case_id already exists"));
    }

    let pstore = state.program_store();
    let explicit_prog_id = req
        .program_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    // Resolve AssetProgram & compute merged Scope targets + Case focus_targets (`v4.4 A6` isolation).
    let (
        resolved_prog_id,
        all_targets,
        focus_targets,
        prog_auto_promote,
        prog_osint_hosts,
        prog_web_intel,
        prog_ignore_risk,
        effective_isolate,
    ) = if let Some(pid) = explicit_prog_id {
        if !valid_case_id(&pid) {
            return Err(api_err(StatusCode::BAD_REQUEST, "invalid program_id"));
        }
        let eff_iso = req.isolate_case_scope.unwrap_or(false);
        match pstore.load(&pid) {
            Ok(existing) => {
                if eff_iso {
                    let mut selected: Vec<TargetSpec> = Vec::new();
                    let mut seen_keys: BTreeSet<String> = BTreeSet::new();
                    for (k, t) in &existing.targets {
                        if req.focus_target_keys.iter().any(|fk| fk == k)
                            && seen_keys.insert(k.clone())
                        {
                            selected.push(t.clone());
                        }
                    }
                    for t in &req.targets {
                        let k = t.canonical_key();
                        if seen_keys.insert(k) {
                            selected.push(t.clone());
                        }
                    }
                    if selected.is_empty() && existing.targets.len() == 1 {
                        selected.extend(existing.targets.values().cloned());
                    }
                    if selected.is_empty() {
                        return Err(api_err(
                            StatusCode::BAD_REQUEST,
                            "isolated Case under shared AssetProgram requires at least one selected target or focus_target_key",
                        ));
                    }
                    let focus: Vec<String> =
                        selected.iter().map(TargetSpec::canonical_key).collect();
                    // R2: NEVER mutate `existing.targets` on the parent AssetProgram when creating an isolated child Case!
                    (
                        pid,
                        selected,
                        focus,
                        false,
                        existing.osint_allowed_hosts,
                        existing.web_intel,
                        existing.ignore_risk_approvals,
                        true,
                    )
                } else {
                    let updated_prog = if !req.targets.is_empty() {
                        pstore
                            .update_targets(&pid, req.targets.clone(), Vec::new())
                            .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?
                    } else {
                        existing
                    };
                    let mut focus = req.focus_target_keys;
                    for t in &req.targets {
                        let k = t.canonical_key();
                        if !focus.contains(&k) {
                            focus.push(k);
                        }
                    }
                    (
                        pid,
                        updated_prog.targets.values().cloned().collect::<Vec<_>>(),
                        focus,
                        updated_prog.auto_promote_high_confidence_assets,
                        updated_prog.osint_allowed_hosts,
                        updated_prog.web_intel,
                        updated_prog.ignore_risk_approvals,
                        false,
                    )
                }
            }
            Err(_) => {
                if req.targets.is_empty() {
                    return Err(api_err(
                        StatusCode::BAD_REQUEST,
                        "new AssetProgram requires at least one target",
                    ));
                }
                let pname = req
                    .program_name
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| pid.clone());
                let created = pstore
                    .create_or_update_with_risk(
                        &pid,
                        pname,
                        String::new(),
                        req.targets.clone(),
                        if eff_iso {
                            Some(req.auto_promote_high_confidence_assets.unwrap_or(false))
                        } else {
                            req.auto_promote_high_confidence_assets
                        },
                        req.osint_allowed_hosts.clone(),
                        req.web_intel.clone(),
                        req.ignore_risk_approvals,
                    )
                    .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
                let focus = if !req.focus_target_keys.is_empty() {
                    req.focus_target_keys
                } else {
                    req.targets.iter().map(TargetSpec::canonical_key).collect()
                };
                (
                    pid,
                    created.targets.values().cloned().collect::<Vec<_>>(),
                    focus,
                    created.auto_promote_high_confidence_assets,
                    created.osint_allowed_hosts,
                    created.web_intel,
                    created.ignore_risk_approvals,
                    eff_iso,
                )
            }
        }
    } else {
        if req.targets.is_empty() {
            return Err(api_err(
                StatusCode::BAD_REQUEST,
                "Case requires at least one target or an existing program_id",
            ));
        }
        let all_single_point = req.targets.iter().all(|t| !t.is_broad_estate_target());
        let eff_iso = req.isolate_case_scope.unwrap_or(all_single_point);
        let mut dummy = holmes_kernel::CaseState {
            case_id: case_id.clone(),
            ..Default::default()
        };
        for t in &req.targets {
            dummy.targets.insert(t.canonical_key(), t.clone());
        }
        let (derived_pid, derived_name) = derive_program_seed_from_case(&dummy);
        let pname = req
            .program_name
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(derived_name);
        if eff_iso {
            let solo_pid = holmes_kernel::derive_isolated_program_id(&case_id);
            let prog = pstore
                .create_or_update_with_risk(
                    &solo_pid,
                    pname,
                    String::new(),
                    req.targets.clone(),
                    Some(req.auto_promote_high_confidence_assets.unwrap_or(false)),
                    req.osint_allowed_hosts.clone(),
                    req.web_intel.clone(),
                    req.ignore_risk_approvals,
                )
                .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
            let focus = if !req.focus_target_keys.is_empty() {
                req.focus_target_keys
            } else {
                req.targets.iter().map(TargetSpec::canonical_key).collect()
            };
            (
                solo_pid,
                req.targets.clone(),
                focus,
                prog.auto_promote_high_confidence_assets,
                prog.osint_allowed_hosts,
                prog.web_intel,
                prog.ignore_risk_approvals,
                true,
            )
        } else {
            let prog = match pstore.load(&derived_pid) {
                Ok(_) => pstore
                    .update_targets(&derived_pid, req.targets.clone(), Vec::new())
                    .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?,
                Err(_) => pstore
                    .create_or_update_with_risk(
                        &derived_pid,
                        pname,
                        String::new(),
                        req.targets.clone(),
                        req.auto_promote_high_confidence_assets,
                        req.osint_allowed_hosts.clone(),
                        req.web_intel.clone(),
                        req.ignore_risk_approvals,
                    )
                    .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?,
            };
            let focus = if !req.focus_target_keys.is_empty() {
                req.focus_target_keys
            } else {
                req.targets.iter().map(TargetSpec::canonical_key).collect()
            };
            (
                derived_pid,
                prog.targets.values().cloned().collect::<Vec<_>>(),
                focus,
                prog.auto_promote_high_confidence_assets,
                prog.osint_allowed_hosts,
                prog.web_intel,
                prog.ignore_risk_approvals,
                false,
            )
        }
    };

    let mut policy = BoundaryPolicy {
        sandbox: req.sandbox,
        rate_limit_ms: req.rate_limit_ms,
        auto_promote_high_confidence_assets: if effective_isolate {
            req.auto_promote_high_confidence_assets.unwrap_or(false)
        } else {
            req.auto_promote_high_confidence_assets
                .unwrap_or(prog_auto_promote)
        },
        osint_allowed_hosts: req.osint_allowed_hosts.unwrap_or(prog_osint_hosts),
        web_intel: req.web_intel.unwrap_or(prog_web_intel),
        ignore_risk_approvals: req.ignore_risk_approvals.unwrap_or(prog_ignore_risk),
        isolate_case_scope: effective_isolate,
        ..BoundaryPolicy::authorized_assessment_default()
    };
    if let Some(w) = req.max_concurrent_workers {
        policy.max_concurrent_workers = w;
    }
    if let Some(mode) = req.mission_mode {
        policy.mission_mode = mode;
    }
    if let Some(proxy_on) = req.enable_sandbox_proxy {
        policy.enable_sandbox_proxy = proxy_on;
    }
    if let Some(pid) = req
        .preferred_provider_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        policy.preferred_provider_id = Some(pid);
    }
    let store = CaseStore::new(&dir);
    // The program's display name travels into the Case ledger for the web-intel leak guard (#90).
    let program_name = pstore
        .load(&resolved_prog_id)
        .ok()
        .and_then(|prog| program_name_for_ledger(&prog.name));
    let opened = store
        .open_case_in_program(
            &case_id,
            req.objective,
            all_targets,
            policy,
            Some(resolved_prog_id.clone()),
            program_name,
            focus_targets,
        )
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;

    // Copy shared AssetProgram auth_profiles.json (into externalized `vault/` + redacted projection)
    // & RECON_STATE.md into the new Case workspace ONLY when NOT in isolated scope mode (`#95`, `v4.4 A6`).
    if !effective_isolate {
        for shared_name in ["auth_profiles.json", "RECON_STATE.md"] {
            if let Some(shared_content) = pstore.read_shared_file(&resolved_prog_id, shared_name)
                && !shared_content.trim().is_empty()
            {
                if shared_name == "auth_profiles.json" {
                    let _ = holmes_runtime::persist_case_vault_and_projection(
                        &store,
                        &shared_content,
                        true,
                    );
                } else {
                    let ws = dir.join("workspace");
                    let _ = std::fs::create_dir_all(&ws);
                    let _ = std::fs::write(ws.join(shared_name), shared_content.as_bytes());
                }
            }
        }
    }

    // Automatically link the platform Mind Palace directory so agents can query priors.
    let mp_dir = state.mind_palace_dir();
    let _ = std::fs::create_dir_all(&mp_dir);
    if mp_dir.is_absolute() {
        let _ = store.link_mind_palace(opened.revision, &mp_dir);
    }

    // Record operator-supplied initial Goal tree entries if provided.
    for (idx, g) in req.initial_goals.into_iter().enumerate() {
        if g.title.trim().is_empty() {
            continue;
        }
        let goal_id =
            g.id.filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| format!("goal-{}", idx + 1));
        let goal = Goal {
            id: goal_id,
            parent_id: g.parent_id.filter(|s| !s.trim().is_empty()),
            title: g.title.trim().to_string(),
            target: g.target.filter(|s| !s.trim().is_empty()),
            status: GoalStatus::Open,
            assigned_to: None,
            priority: g.priority,
            created_by_role: Some(ActorRole::Operator),
            updated_at_revision: 0,
        };
        let _ = store.upsert_goal(ActorRole::Operator, "operator", goal);
    }

    if let Ok(latest) = store.read_arc() {
        if !latest.policy.isolate_case_scope
            || holmes_kernel::is_dedicated_isolated_program_id(&resolved_prog_id, &latest.case_id)
        {
            let _ = pstore.sync_from_case(&resolved_prog_id, &latest);
        }
        if !latest.policy.isolate_case_scope
            && !holmes_kernel::is_dedicated_isolated_program_prefix(&resolved_prog_id)
        {
            let _ = state
                .estate_graph()
                .sync_case_state(&resolved_prog_id, &latest);
        }
    }
    let _ = state.ensure_live_broker(&case_id).await;
    Ok((
        StatusCode::CREATED,
        json!({
            "case_id": case_id,
            "program_id": resolved_prog_id,
            "isolate_case_scope": effective_isolate,
            "revision": store.overview().map(|o| o.revision).unwrap_or(1),
        }),
    ))
}

pub(super) async fn get_case(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(dir) = state.case_dir(&id) else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let store = CaseStore::new(dir.clone());
    // Expire any stale pending approvals left behind after a process restart (`#53.11`).
    {
        let guard = state.live_cases.lock().await;
        if let Some(live) = guard.get(&id) {
            let _ = live
                .broker
                .approvals()
                .expire_stale_pending(live.broker.store());
        } else {
            let _ = holmes_runtime::ApprovalHub::new().expire_stale_pending(&store);
        }
    }
    let overview = store
        .overview()
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let case_state = store
        .read_arc()
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let program = if let Some(pid) = case_state.program_id.as_deref() {
        if case_state.policy.isolate_case_scope {
            if holmes_kernel::is_dedicated_isolated_program_id(pid, &case_state.case_id) {
                state.program_store().sync_from_case(pid, &case_state).ok()
            } else {
                None
            }
        } else {
            let _ = state.estate_graph().sync_case_state(pid, &case_state);
            state.program_store().sync_from_case(pid, &case_state).ok()
        }
    } else {
        None
    };
    let stale_references = case_state.stale_references();
    let graph = case_state.attack_graph();
    let (mission_running, token_usage, active_mission, system1_status) = {
        let guard = state.live_cases.lock().await;
        match guard.get(&id) {
            Some(live) => match live.mission.as_ref() {
                Some(m) if !m.is_stopped() => (
                    true,
                    m.usage(),
                    serde_json::to_value(&live.active_profile).unwrap_or(Value::Null),
                    Some(m.system1_status()),
                ),
                Some(m) => (false, m.usage(), Value::Null, Some(m.system1_status())),
                None => (false, UsageSnapshot::default(), Value::Null, None),
            },
            None => (false, UsageSnapshot::default(), Value::Null, None),
        }
    };
    let curator_status = holmes_agent::get_curator_status(&id);
    let spec_repair_status = holmes_agent::get_spec_repair_status(&id);
    let mut masked_state = (*case_state).clone();
    masked_state.policy = masked_state.policy.masked_for_api();
    let effective_global_proxy_masked = state
        .get_global_proxy_config()
        .filter(|c| c.enabled && !c.clean_host().is_empty())
        .and_then(|c| c.to_masked_display_url());
    let telemetry_summary =
        compute_case_telemetry_summary(dir, Arc::clone(&case_state), &overview, &token_usage).await;
    Ok(Json(json!({
        "mission_running": mission_running,
        "active_mission": active_mission,
        "system1_status": system1_status,
        "token_usage": token_usage,
        "telemetry_summary": telemetry_summary,
        "curator_status": curator_status,
        "spec_repair_status": spec_repair_status,
        "risk_coverage_count": case_state.risk_coverage.len(),
        "overview": overview,
        "program": program,
        "state": masked_state,
        "effective_global_proxy_masked": effective_global_proxy_masked,
        "stale_references": stale_references,
        "graph": graph,
    })))
}

#[derive(Deserialize, Default)]
pub(super) struct EventsParams {
    since: Option<u64>,
    before: Option<u64>,
    #[serde(rename = "type")]
    event_type: Option<String>,
    target: Option<String>,
    artifacts: Option<bool>,
    newest: Option<bool>,
    limit: Option<usize>,
}

pub(super) async fn get_case_events(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<EventsParams>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(dir) = state.case_dir(&id) else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let event_types = q.event_type.map(|raw| {
        raw.split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect::<BTreeSet<_>>()
    });
    let page = CaseStore::new(dir)
        .query_events(&EventQuery {
            since_revision: q.since,
            before_revision: q.before,
            event_types: event_types.filter(|s| !s.is_empty()),
            target: q.target,
            actor: None,
            has_artifacts_only: q.artifacts.unwrap_or(false),
            newest_first: q.newest.unwrap_or(true),
            limit: q.limit.unwrap_or(100),
        })
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(serde_json::to_value(page).unwrap_or(Value::Null)))
}

pub(super) async fn get_case_graph(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(dir) = state.case_dir(&id) else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let graph = CaseStore::new(dir)
        .attack_graph()
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(serde_json::to_value(graph).unwrap_or(Value::Null)))
}

// ---------------------------------------------------------------------------
// Live SSE Telemetry Stream
// ---------------------------------------------------------------------------

pub(super) async fn case_stream(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> std::result::Result<
    Sse<impl futures_util::Stream<Item = std::result::Result<SseEvent, Infallible>>>,
    (StatusCode, Json<Value>),
> {
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let rx = broker.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(|item| match item {
        Ok(ev) => serde_json::to_string(&ev)
            .ok()
            .map(|data| Ok(SseEvent::default().data(data))),
        Err(_) => None,
    });
    Ok(Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(15))))
}
