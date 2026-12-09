//! Full `axum` REST + SSE API router and embedded React SPA asset server.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, UNIX_EPOCH};

use axum::extract::{Path, Query, State};
use axum::http::{StatusCode, Uri, header};
use axum::middleware;
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post, put};
use axum::{Json, Router};
use holmes_agent::{
    ChatRequest, LlmMessage, McpServerConfig, MissionConfig, MissionEngine, ProviderConfig,
    ProviderKind, TieredModels, UsageSnapshot, build_provider,
};
use holmes_kernel::{
    ActorRole, ApprovalDecision, AssetProgramOverview, BoundaryPolicy, CaseOverview, CaseState,
    CaseStore, ChatMessage, ChatRole, CognitionNote, DenyRule, EndpointCoverageFilter,
    EpisodicCard, Event, EventQuery, ExecutionStatus, FindingClass, Goal, GoalStatus, IntentStatus,
    MindPalaceKind, MindPalaceSearchQuery, MindPalaceStore, MissionMode, NoteKind, RiskActionClass,
    SandboxMode, TargetSpec, UpstreamProxyConfig, WebIntelPolicy, derive_program_seed_from_case,
    mask_proxy_url_credentials, normalize_deny_rule, sanitize_slug,
};
use holmes_runtime::{
    HttpProbeRequest, RuntimeBroker, RuntimeError, RuntimeEvent, ShellExecRequest,
    TrafficSearchQuery,
};
use rust_embed::RustEmbed;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio_stream::StreamExt;
use tokio_stream::wrappers::BroadcastStream;
use tower::limit::ConcurrencyLimitLayer;
use uuid::Uuid;

use crate::auth::{require_operator_auth, security_headers, verify_host_header};
use crate::{
    ActiveMissionProfile, AppState, VERSION, program_name_for_ledger, report, valid_case_id,
};

#[derive(RustEmbed)]
#[folder = "../../web/dist"]
struct EmbeddedSpa;

pub fn router(state: AppState) -> Router {
    let protected_api = Router::new()
        .route("/overview", get(get_overview))
        .route("/programs", get(list_programs).post(create_program))
        .route(
            "/programs/{program_id}",
            get(get_program).patch(patch_program).delete(delete_program),
        )
        .route("/programs/{program_id}/targets", post(post_program_targets))
        .route(
            "/programs/{program_id}/assets/{asset_id}/decision",
            post(decide_program_asset),
        )
        .route(
            "/programs/{program_id}/shared/file",
            post(write_program_shared_file),
        )
        .route("/programs/{program_id}/report", get(export_program_report))
        .route("/cases", get(list_cases).post(create_case))
        .route("/cases/{id}", get(get_case).delete(delete_case))
        .route("/cases/{id}/program", post(bind_case_program))
        .route("/cases/{id}/events", get(get_case_events))
        .route("/cases/{id}/graph", get(get_case_graph))
        .route("/cases/{id}/endpoints", get(get_case_endpoints))
        .route("/cases/{id}/traffic", get(get_case_traffic))
        .route("/cases/{id}/traffic/import", post(import_case_traffic))
        .route("/cases/{id}/risk-coverage", get(get_case_risk_coverage))
        .route("/cases/{id}/trace", get(get_case_trace))
        .route("/cases/{id}/artifacts/{hash}", get(get_artifact))
        .route("/cases/{id}/workspace", get(list_workspace))
        .route(
            "/cases/{id}/workspace/file",
            get(read_workspace_file).post(write_workspace_file),
        )
        .route("/cases/{id}/shell", post(run_shell))
        .route("/cases/{id}/http", post(run_http_replay))
        .route("/cases/{id}/mission/start", post(start_mission))
        .route("/cases/{id}/mission/stop", post(stop_mission))
        .route("/cases/{id}/chat", post(post_chat))
        .route("/cases/{id}/hint", post(post_hint))
        .route("/cases/{id}/control", post(control_case))
        .route("/cases/{id}/policy", patch(patch_policy).put(patch_policy))
        .route("/cases/{id}/bans", post(add_case_ban))
        .route("/cases/{id}/bans/{rule_id}", delete(lift_case_ban))
        .route("/cases/{id}/targets", post(post_targets))
        .route("/cases/{id}/goals", post(upsert_case_goal))
        .route(
            "/cases/{id}/assets/{asset_id}/decision",
            post(decide_discovered_asset),
        )
        .route("/cases/{id}/approvals/{req_id}", post(resolve_approval))
        .route("/cases/{id}/findings/curate", post(curate_case_findings))
        .route("/cases/{id}/findings/{fid}/verify", post(verify_finding))
        .route("/cases/{id}/findings/{fid}/sign", post(sign_finding))
        .route(
            "/cases/{id}/findings/{fid}/confirm-append",
            post(confirm_finding_append),
        )
        .route(
            "/cases/{id}/findings/{fid}/instances/{inst_id}/verify",
            post(verify_finding_instance),
        )
        .route(
            "/cases/{id}/findings/{fid}/instances/{inst_id}/detach",
            post(detach_finding_instance),
        )
        .route("/cases/{id}/report", get(export_report))
        .route("/cases/{id}/stream", get(case_stream))
        .route("/cases/{id}/browser/slots", get(get_case_browser_slots))
        .route(
            "/cases/{id}/browser/slots/{slot}/screenshot",
            post(post_case_browser_slot_screenshot),
        )
        .route(
            "/cases/{id}/browser/slots/{slot}/interact",
            post(post_case_browser_slot_interact),
        )
        .route("/browser/status", get(get_browser_status))
        .route("/browser/install", post(post_browser_install))
        .route("/findings", get(all_findings))
        .route(
            "/mind-palace",
            get(list_mind_palace).post(publish_mind_palace),
        )
        .route("/mind-palace/{entry_id}/revoke", post(revoke_mind_palace))
        .route(
            "/settings/providers",
            get(list_providers).post(save_provider),
        )
        .route("/settings/providers/test", post(test_provider))
        .route("/settings/providers/{provider_id}", delete(delete_provider))
        .route(
            "/settings/proxy",
            get(get_global_proxy)
                .put(put_global_proxy)
                .post(put_global_proxy),
        )
        .route("/settings/proxy/test", post(test_upstream_proxy))
        .route("/settings/mcp", get(list_mcp).post(add_mcp))
        .route("/settings/mcp/{server_name}", delete(delete_mcp))
        .route("/evolution", get(get_evolution))
        .route("/evolution/tuning", put(put_evolution_tuning))
        .route("/evolution/playbooks/{id}", put(put_evolution_playbook))
        .route("/evolution/operators", post(post_evolution_operator))
        .route("/evolution/operators/{id}", patch(patch_evolution_operator))
        .route("/evolution/snapshot", post(post_evolution_snapshot))
        .fallback(|| async { api_err(StatusCode::NOT_FOUND, "API route not found") })
        .layer(middleware::from_fn_with_state(
            state.clone(),
            require_operator_auth,
        ));

    Router::new()
        .route("/api/health", get(health))
        .nest("/api", protected_api)
        .fallback(serve_spa)
        .layer(ConcurrencyLimitLayer::new(128))
        .layer(middleware::from_fn(security_headers))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            verify_host_header,
        ))
        .with_state(state)
}

async fn health() -> impl IntoResponse {
    Json(json!({ "status": "ok", "version": VERSION }))
}

async fn serve_spa(uri: Uri) -> Response {
    let raw_path = uri.path().trim_start_matches('/');
    let asset_path = if raw_path.is_empty() {
        "index.html"
    } else {
        raw_path
    };
    let file = EmbeddedSpa::get(asset_path).or_else(|| EmbeddedSpa::get("index.html"));
    match file {
        Some(content) => {
            let mime = mime_guess::from_path(if EmbeddedSpa::get(asset_path).is_some() {
                asset_path
            } else {
                "index.html"
            })
            .first_or_octet_stream();
            (
                StatusCode::OK,
                [(header::CONTENT_TYPE, mime.as_ref().to_string())],
                content.data.into_owned(),
            )
                .into_response()
        }
        None => (StatusCode::NOT_FOUND, "SPA bundle not found").into_response(),
    }
}

fn api_err(status: StatusCode, msg: impl Into<String>) -> (StatusCode, Json<Value>) {
    (status, Json(json!({ "error": msg.into() })))
}

// ---------------------------------------------------------------------------
// Global Overview & Case CRUD
// ---------------------------------------------------------------------------

async fn get_overview(State(state): State<AppState>) -> impl IntoResponse {
    state.sync_programs_and_migrate_orphans();
    let mut cases = Vec::new();
    let mut corrupt_cases = Vec::new();
    for (case_id, dir) in state.list_case_dirs() {
        match CaseStore::new(dir).overview() {
            Ok(ov) => cases.push(ov),
            Err(err) => {
                tracing::warn!(case_id = %case_id, error = %err, "Failed to load Case overview");
                corrupt_cases.push(json!({
                    "case_id": case_id,
                    "error": err.to_string(),
                }));
            }
        }
    }
    let active_missions: Vec<String> = {
        let guard = state.live_cases.lock().await;
        guard
            .iter()
            .filter(|&(_id, live)| live.mission.as_ref().is_some_and(|m| !m.is_stopped()))
            .map(|(id, _live)| id.clone())
            .collect()
    };
    let active_set: BTreeSet<String> = active_missions.iter().cloned().collect();
    let programs: Vec<AssetProgramOverview> = state
        .program_store()
        .list()
        .unwrap_or_default()
        .iter()
        .map(|p| {
            let child_cases: Vec<&CaseOverview> = cases
                .iter()
                .filter(|c| c.program_id.as_deref() == Some(p.id.as_str()))
                .collect();
            p.build_overview(&child_cases, &active_set)
        })
        .collect();

    let providers_configured = state.providers.lock().await.len();
    let mcp_servers_connected = state.mcp_registry.server_count().await;
    let browser_rt = holmes_runtime::browser_status(Some(&state.root_dir));
    let bundled_browser_ready =
        browser_rt.ready || state.mcp_registry.has_server("chrome-hook").await;
    let docker_available = std::process::Command::new("docker")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());

    Json(json!({
        "version": VERSION,
        "programs": programs,
        "cases": cases,
        "corrupt_cases": corrupt_cases,
        "active_missions": active_missions,
        "providers_configured": providers_configured,
        "mcp_servers_connected": mcp_servers_connected,
        "bundled_browser_ready": bundled_browser_ready,
        "browser_runtime": browser_rt,
        "docker_available": docker_available,
    }))
}

// ---------------------------------------------------------------------------
// Asset Programs (Top-Level Asset / Target Estate -> Child Cases + Shared Cognition)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct CreateOrPatchProgramReq {
    #[serde(default)]
    id: Option<String>,
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    targets: Vec<TargetSpec>,
    #[serde(default)]
    auto_promote_high_confidence_assets: Option<bool>,
    #[serde(default)]
    osint_allowed_hosts: Option<Vec<String>>,
    /// Default web-intel policy for Cases created under this program (`#90`).
    #[serde(default)]
    web_intel: Option<WebIntelPolicy>,
    /// Default risk-approval bypass inherited by new Cases under this program.
    #[serde(default)]
    ignore_risk_approvals: Option<bool>,
}

async fn list_programs(State(state): State<AppState>) -> impl IntoResponse {
    state.sync_programs_and_migrate_orphans();
    let cases: Vec<CaseOverview> = state
        .list_case_dirs()
        .into_iter()
        .filter_map(|(_, dir)| CaseStore::new(dir).overview().ok())
        .collect();
    let active_set: BTreeSet<String> = {
        let guard = state.live_cases.lock().await;
        guard
            .iter()
            .filter(|&(_id, live)| live.mission.as_ref().is_some_and(|m| !m.is_stopped()))
            .map(|(id, _live)| id.clone())
            .collect()
    };
    let overviews: Vec<AssetProgramOverview> = state
        .program_store()
        .list()
        .unwrap_or_default()
        .iter()
        .map(|p| {
            let children: Vec<&CaseOverview> = cases
                .iter()
                .filter(|c| c.program_id.as_deref() == Some(p.id.as_str()))
                .collect();
            p.build_overview(&children, &active_set)
        })
        .collect();
    Json(json!({ "programs": overviews }))
}

async fn create_program(
    State(state): State<AppState>,
    Json(req): Json<CreateOrPatchProgramReq>,
) -> std::result::Result<(StatusCode, Json<Value>), (StatusCode, Json<Value>)> {
    let explicit_id = req
        .id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let pstore = state.program_store();
    let prog_id = match &explicit_id {
        Some(custom) => custom.clone(),
        None => {
            let base = sanitize_slug(&req.name);
            if base.is_empty() {
                format!("asset-{}", &Uuid::new_v4().simple().to_string()[..8])
            } else if pstore.exists(&base) {
                let prefix: String = base.chars().take(40).collect();
                format!(
                    "{}-{}",
                    prefix.trim_end_matches('-'),
                    &Uuid::new_v4().simple().to_string()[..8]
                )
            } else {
                base
            }
        }
    };
    if !valid_case_id(&prog_id) {
        return Err(api_err(StatusCode::BAD_REQUEST, "invalid program id"));
    }
    let targets = holmes_kernel::expand_target_specs(req.targets)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    if targets.is_empty() {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "AssetProgram requires at least one authorized target",
        ));
    }
    let prog = pstore
        .create_new_with_risk(
            &prog_id,
            req.name,
            req.description,
            targets,
            req.auto_promote_high_confidence_assets,
            req.osint_allowed_hosts,
            req.web_intel,
            req.ignore_risk_approvals,
        )
        .map_err(|e| match e {
            holmes_kernel::Error::Conflict { .. } => api_err(
                StatusCode::CONFLICT,
                format!("AssetProgram '{prog_id}' already exists"),
            ),
            other => api_err(StatusCode::BAD_REQUEST, other.to_string()),
        })?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::to_value(prog).unwrap_or(Value::Null)),
    ))
}

async fn get_program(
    State(state): State<AppState>,
    Path(program_id): Path<String>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    if !valid_case_id(&program_id) {
        return Err(api_err(StatusCode::BAD_REQUEST, "invalid program id"));
    }
    state.sync_programs_and_migrate_orphans();
    let pstore = state.program_store();
    let prog = pstore
        .load(&program_id)
        .map_err(|_| api_err(StatusCode::NOT_FOUND, "asset program not found"))?;
    let mut child_cases = Vec::new();
    let mut findings = Vec::new();
    for (cid, dir) in state.list_case_dirs() {
        let store = CaseStore::new(dir);
        if let Ok(st) = store.read_arc()
            && st.program_id.as_deref() == Some(program_id.as_str())
        {
            if let Ok(ov) = store.overview() {
                child_cases.push(ov);
            }
            for f in st.findings.values() {
                findings.push(json!({ "case_id": cid, "finding": f }));
            }
        }
    }
    let active_set: BTreeSet<String> = {
        let guard = state.live_cases.lock().await;
        guard
            .iter()
            .filter(|&(_id, live)| live.mission.as_ref().is_some_and(|m| !m.is_stopped()))
            .map(|(id, _live)| id.clone())
            .collect()
    };
    let child_refs: Vec<&CaseOverview> = child_cases.iter().collect();
    let overview = prog.build_overview(&child_refs, &active_set);
    let shared_recon = pstore.read_shared_file(&program_id, "RECON_STATE.md");
    let shared_auth = pstore.read_shared_file(&program_id, "auth_profiles.json");
    Ok(Json(json!({
        "overview": overview,
        "program": prog,
        "cases": child_cases,
        "findings": findings,
        "shared_recon": shared_recon,
        "shared_auth_profiles": shared_auth,
    })))
}

async fn patch_program(
    State(state): State<AppState>,
    Path(program_id): Path<String>,
    Json(req): Json<CreateOrPatchProgramReq>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    if !valid_case_id(&program_id) {
        return Err(api_err(StatusCode::BAD_REQUEST, "invalid program id"));
    }
    let pstore = state.program_store();
    let _ = pstore
        .load(&program_id)
        .map_err(|_| api_err(StatusCode::NOT_FOUND, "asset program not found"))?;
    let prog = pstore
        .create_or_update_with_risk(
            &program_id,
            req.name,
            req.description,
            req.targets,
            req.auto_promote_high_confidence_assets,
            req.osint_allowed_hosts,
            req.web_intel,
            req.ignore_risk_approvals,
        )
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    // A rename reaches the linked Cases, whose ledgers carry the names the leak guard refuses.
    state.refresh_program_name(&prog);
    Ok(Json(serde_json::to_value(prog).unwrap_or(Value::Null)))
}

#[derive(Deserialize, Default)]
struct DeleteProgramQuery {
    #[serde(default)]
    delete_cases: bool,
}

async fn delete_program(
    State(state): State<AppState>,
    Path(program_id): Path<String>,
    Query(q): Query<DeleteProgramQuery>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    if !valid_case_id(&program_id) {
        return Err(api_err(StatusCode::BAD_REQUEST, "invalid program id"));
    }
    let child_ids: Vec<(String, std::path::PathBuf)> = state
        .list_case_dirs()
        .into_iter()
        .filter(|(_, dir)| {
            CaseStore::new(dir)
                .read_arc()
                .map(|s| s.program_id.as_deref() == Some(program_id.as_str()))
                .unwrap_or(false)
        })
        .collect();
    if !child_ids.is_empty() && !q.delete_cases {
        return Err(api_err(
            StatusCode::CONFLICT,
            format!(
                "AssetProgram '{program_id}' still has {} mounted Case(s); delete or move them first, or pass ?delete_cases=true",
                child_ids.len()
            ),
        ));
    }
    if q.delete_cases {
        for (cid, dir) in child_ids {
            let live_opt = {
                let mut guard = state.live_cases.lock().await;
                guard.remove(&cid)
            };
            if let Some(mut live) = live_opt {
                if let Some(h) = live.mission.take() {
                    h.stop_and_wait(Duration::from_secs(3)).await;
                }
                live.broker.approvals().cancel_all();
                live.broker.shutdown_browser().await;
                live.broker.shutdown_proxy().await;
            }
            let _ = holmes_runtime::DockerSandbox::cleanup_case_containers(&cid).await;
            let _ = std::fs::remove_dir_all(dir);
        }
    }
    let deleted = state
        .program_store()
        .delete(&program_id)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    if !deleted {
        return Err(api_err(StatusCode::NOT_FOUND, "asset program not found"));
    }
    Ok(Json(json!({ "deleted": true, "program_id": program_id })))
}

#[derive(Deserialize)]
struct ProgramTargetsReq {
    #[serde(default)]
    add: Vec<TargetSpec>,
    #[serde(default)]
    remove_keys: Vec<String>,
}

async fn post_program_targets(
    State(state): State<AppState>,
    Path(program_id): Path<String>,
    Json(req): Json<ProgramTargetsReq>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    if !valid_case_id(&program_id) {
        return Err(api_err(StatusCode::BAD_REQUEST, "invalid program id"));
    }
    let add = if req.add.is_empty() {
        req.add
    } else {
        holmes_kernel::expand_target_specs(req.add)
            .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?
    };
    let remove_keys = req.remove_keys;
    let prog = state
        .program_store()
        .update_targets(&program_id, add.clone(), remove_keys.clone())
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    // Propagate BOTH added and removed Scope targets down to all child Cases of this AssetProgram (#26).
    if !add.is_empty() || !remove_keys.is_empty() {
        for (_, dir) in state.list_case_dirs() {
            let store = CaseStore::new(dir);
            if let Ok(st) = store.read_arc()
                && st.program_id.as_deref() == Some(program_id.as_str())
            {
                let effective_remove: Vec<String> = remove_keys
                    .iter()
                    .filter(|k| st.targets.contains_key(*k))
                    .cloned()
                    .collect();
                // Keep at least one target in the child Case if removing all of them would violate Case invariant.
                let safe_remove = if add.is_empty() && effective_remove.len() >= st.targets.len() {
                    effective_remove
                        .into_iter()
                        .take(st.targets.len().saturating_sub(1))
                        .collect()
                } else {
                    effective_remove
                };
                if !add.is_empty() || !safe_remove.is_empty() {
                    let _ = store.update_targets_latest(
                        add.clone(),
                        safe_remove,
                        format!("Updated in parent AssetProgram '{program_id}' scope"),
                    );
                }
            }
        }
    }
    Ok(Json(serde_json::to_value(prog).unwrap_or(Value::Null)))
}

#[derive(Deserialize)]
struct ProgramAssetDecisionReq {
    approve: bool,
    reason: String,
}

async fn decide_program_asset(
    State(state): State<AppState>,
    Path((program_id, asset_id)): Path<(String, String)>,
    Json(req): Json<ProgramAssetDecisionReq>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    if !valid_case_id(&program_id) {
        return Err(api_err(StatusCode::BAD_REQUEST, "invalid program id"));
    }
    let prog = state
        .program_store()
        .decide_discovered_asset(&program_id, &asset_id, req.approve, &req.reason)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    if let Some(asset) = prog.discovered_assets.get(&asset_id) {
        let target_key = asset.target.canonical_key();
        for (_, dir) in state.list_case_dirs() {
            let store = CaseStore::new(dir);
            if let Ok(st) = store.read_arc()
                && st.program_id.as_deref() == Some(program_id.as_str())
            {
                if req.approve {
                    if st.discovered_assets.contains_key(&asset_id) {
                        let _ = store.decide_discovered_asset_latest(
                            &asset_id,
                            true,
                            req.reason.clone(),
                        );
                    } else {
                        let _ = store.update_targets_latest(
                            vec![asset.target.clone()],
                            Vec::new(),
                            format!("Promoted in parent AssetProgram '{program_id}'"),
                        );
                    }
                    seed_manual_asset_explore_intent(&store, &target_key, &asset.source);
                } else {
                    if st.discovered_assets.contains_key(&asset_id) {
                        let _ = store.decide_discovered_asset_latest(
                            &asset_id,
                            false,
                            req.reason.clone(),
                        );
                    }
                    if let Ok(st_after) = store.read_arc()
                        && st_after.targets.contains_key(&target_key)
                        && st_after.targets.len() > 1
                    {
                        let _ = store.update_targets_latest(
                            Vec::new(),
                            vec![target_key.clone()],
                            format!("Rejected in parent AssetProgram '{program_id}'"),
                        );
                    }
                }
            }
        }
    }
    Ok(Json(serde_json::to_value(prog).unwrap_or(Value::Null)))
}

#[derive(Deserialize)]
struct WriteProgramSharedReq {
    filename: String,
    content: String,
    #[serde(default)]
    replace: bool,
    #[serde(default)]
    base_content: Option<String>,
    #[serde(default)]
    delete_role: Option<String>,
}

async fn write_program_shared_file(
    State(state): State<AppState>,
    Path(program_id): Path<String>,
    Json(req): Json<WriteProgramSharedReq>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    if !valid_case_id(&program_id) {
        return Err(api_err(StatusCode::BAD_REQUEST, "invalid program id"));
    }
    let pstore = state.program_store();
    let existing_prog = pstore.read_shared_file(&program_id, &req.filename);
    let delete_role_clean = req
        .delete_role
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    // Non-destructively merge `auth_profiles.json` (by role `name`) and `RECON_STATE.md` across
    // Program + child Cases unless `replace == true` or `delete_role` was explicitly requested (#4, #66, #67.3).
    let mut final_content = match req.filename.as_str() {
        "auth_profiles.json" => {
            if let Some(role) = delete_role_clean {
                crate::remove_auth_profile_by_role(existing_prog.as_deref(), role)
                    .map_err(|e| api_err(StatusCode::BAD_REQUEST, e))?
            } else if req.replace {
                let parsed = crate::parse_auth_profiles_list(&req.content)
                    .map_err(|e| api_err(StatusCode::BAD_REQUEST, e))?;
                serde_json::to_string_pretty(&parsed)
                    .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?
            } else {
                let mut acc =
                    crate::merge_auth_profiles_json(existing_prog.as_deref(), &req.content)
                        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e))?;
                // Pull in any roles discovered inside child Cases first, then overlay `req.content` on top
                // so operator edits win for edited roles while child Case roles are preserved!
                for (_, dir) in state.list_case_dirs() {
                    let is_child = CaseStore::new(&dir)
                        .read_arc()
                        .ok()
                        .is_some_and(|st| st.program_id.as_deref() == Some(program_id.as_str()));
                    if !is_child {
                        continue;
                    }
                    let child_store = CaseStore::new(&dir);
                    let _ = holmes_runtime::ensure_case_vault_synced(&child_store);
                    if let Some(raw_child) = holmes_runtime::read_vault_file_raw(&dir)
                        && !raw_child.trim().is_empty()
                        && let Ok(with_child) =
                            crate::merge_auth_profiles_json(Some(&raw_child), &acc)
                    {
                        acc = with_child;
                    }
                }
                acc
            }
        }
        "RECON_STATE.md" => {
            if req.replace {
                req.content.clone()
            } else {
                crate::merge_recon_markdown_three_way(
                    req.base_content.as_deref(),
                    existing_prog.as_deref(),
                    &req.content,
                )
            }
        }
        _ => req.content.clone(),
    };

    // Never clobber child Cases' RECON_STATE.md when an operator clicks Save on a blank Program note (#4),
    // UNLESS `base_content` was non-empty (meaning the operator intentionally cleared existing notes, #66)!
    let skip_empty_recon_overwrite = req.filename == "RECON_STATE.md"
        && !req.replace
        && req
            .base_content
            .as_deref()
            .is_none_or(|b| b.trim().is_empty())
        && final_content.trim().is_empty();

    pstore
        .write_shared_file(&program_id, &req.filename, &final_content)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;

    if matches!(
        req.filename.as_str(),
        "auth_profiles.json" | "RECON_STATE.md"
    ) && !skip_empty_recon_overwrite
    {
        let has_creds = req.filename == "auth_profiles.json"
            && crate::parse_auth_profiles_list(&final_content)
                .ok()
                .is_some_and(|v| !v.is_empty());
        let prog_deleted_lines = if req.filename == "RECON_STATE.md" && !req.replace {
            let eff_base = req
                .base_content
                .as_deref()
                .filter(|b| !b.trim().is_empty())
                .or(existing_prog.as_deref());
            crate::compute_recon_deleted_lines(eff_base, &req.content)
        } else {
            std::collections::HashSet::new()
        };
        let mut child_brokers = Vec::new();
        for (cid, dir) in state.list_case_dirs() {
            let matches_prog = CaseStore::new(&dir)
                .read_arc()
                .ok()
                .is_some_and(|st| st.program_id.as_deref() == Some(program_id.as_str()));
            if !matches_prog {
                continue;
            }
            if let Some(broker) = state.ensure_live_broker(&cid).await {
                if req.filename == "RECON_STATE.md" && !req.replace {
                    let cur_case_recon = broker.fs_read("RECON_STATE.md", None, None).ok();
                    let pruned_case = crate::apply_recon_line_deletions(
                        cur_case_recon.as_deref(),
                        &prog_deleted_lines,
                    );
                    let child_base = req
                        .base_content
                        .as_deref()
                        .filter(|b| !b.trim().is_empty())
                        .or(existing_prog.as_deref());
                    final_content = crate::merge_recon_markdown_three_way(
                        child_base,
                        Some(&pruned_case),
                        &final_content,
                    );
                }
                child_brokers.push(broker);
            }
        }
        for broker in child_brokers {
            if req.filename == "auth_profiles.json" {
                if let Some(role) = delete_role_clean {
                    let _ = broker.delete_vault_auth_profile_role(
                        ActorRole::Operator,
                        "operator",
                        role,
                    );
                    continue;
                }
                if let Ok(meta) = broker.write_vault_auth_profiles(
                    ActorRole::Operator,
                    "operator",
                    &final_content,
                    req.replace,
                ) && has_creds
                    && let Ok(updated) = broker.store().record_primitive(
                        ActorRole::Operator,
                        "operator",
                        holmes_kernel::Primitive {
                            id: "prim-vault-auth".into(),
                            kind: "auth_session".into(),
                            target: "*".into(),
                            summary: format!(
                                "Operator supplied shared AssetProgram '{program_id}' credentials in auth_profiles.json"
                            ),
                            conditions: Vec::new(),
                            artifact_hashes: [meta.hash].into(),
                            reusable_tool_id: None,
                            verified: true,
                            recorded_at_revision: 0,
                            ..holmes_kernel::Primitive::default()
                        },
                    ) {
                        let _ = broker.events().send(RuntimeEvent::CaseUpdated {
                            case_id: updated.case_id.clone(),
                            revision: updated.revision,
                        });
                    }
                continue;
            }
            if let Ok(meta) = broker.fs_write(
                ActorRole::Operator,
                "operator",
                &req.filename,
                final_content.as_bytes(),
            ) && has_creds
                && let Ok(updated) = broker.store().record_primitive(
                    ActorRole::Operator,
                    "operator",
                    holmes_kernel::Primitive {
                        id: "prim-vault-auth".into(),
                        kind: "auth_session".into(),
                        target: "*".into(),
                        summary: format!(
                            "Operator supplied shared AssetProgram '{program_id}' credentials in auth_profiles.json"
                        ),
                        conditions: Vec::new(),
                        artifact_hashes: [meta.hash].into(),
                        reusable_tool_id: None,
                        verified: true,
                        recorded_at_revision: 0,
                        ..holmes_kernel::Primitive::default()
                    },
                ) {
                    let _ = broker.events().send(RuntimeEvent::CaseUpdated {
                        case_id: updated.case_id.clone(),
                        revision: updated.revision,
                    });
                }
        }
        if req.filename == "RECON_STATE.md" && !req.replace {
            let _ = pstore.write_shared_file(&program_id, "RECON_STATE.md", &final_content);
        }
    }
    Ok(Json(json!({ "ok": true, "filename": req.filename })))
}

#[derive(Deserialize)]
struct BindCaseProgramReq {
    program_id: String,
    #[serde(default)]
    focus_targets: Vec<String>,
}

async fn bind_case_program(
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
    let _updated = broker
        .store()
        .link_program(
            ActorRole::Operator,
            "operator",
            &req.program_id,
            program_name_for_ledger(&prog.name),
            req.focus_targets,
        )
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    if !prog.targets.is_empty() {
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
        let _ = pstore.sync_from_case(&req.program_id, &latest);
        let _ = state
            .estate_graph()
            .sync_case_state(&req.program_id, &latest);
    }
    Ok(Json(json!({ "ok": true, "program_id": req.program_id })))
}

async fn list_cases(State(state): State<AppState>) -> impl IntoResponse {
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

async fn delete_case(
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
    Ok(Json(json!({ "deleted": true, "case_id": id })))
}

#[derive(Deserialize)]
struct InitialGoalReq {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    parent_id: Option<String>,
    title: String,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    priority: i32,
}

#[derive(Deserialize)]
struct CreateCaseReq {
    #[serde(default)]
    case_id: Option<String>,
    #[serde(default)]
    program_id: Option<String>,
    #[serde(default)]
    program_name: Option<String>,
    #[serde(default)]
    focus_target_keys: Vec<String>,
    objective: String,
    #[serde(default)]
    targets: Vec<TargetSpec>,
    #[serde(default)]
    sandbox: SandboxMode,
    #[serde(default)]
    max_concurrent_workers: Option<u32>,
    #[serde(default)]
    rate_limit_ms: Option<u64>,
    #[serde(default)]
    auto_promote_high_confidence_assets: Option<bool>,
    #[serde(default)]
    osint_allowed_hosts: Option<Vec<String>>,
    /// `#90`: overrides the program's default web-intel policy for this Case.
    #[serde(default)]
    web_intel: Option<WebIntelPolicy>,
    /// Overrides the program's default `ignore_risk_approvals` setting for this Case.
    #[serde(default)]
    ignore_risk_approvals: Option<bool>,
    #[serde(default)]
    mission_mode: Option<MissionMode>,
    #[serde(default)]
    enable_sandbox_proxy: Option<bool>,
    #[serde(default)]
    preferred_provider_id: Option<String>,
    #[serde(default)]
    initial_goals: Vec<InitialGoalReq>,
}

async fn create_case(
    State(state): State<AppState>,
    Json(mut req): Json<CreateCaseReq>,
) -> std::result::Result<(StatusCode, Json<Value>), (StatusCode, Json<Value>)> {
    if !req.targets.is_empty() {
        req.targets = holmes_kernel::expand_target_specs(req.targets)
            .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    }
    let case_id = match req.case_id.filter(|s| !s.trim().is_empty()) {
        Some(custom) => {
            if !valid_case_id(&custom) {
                return Err(api_err(StatusCode::BAD_REQUEST, "invalid case_id"));
            }
            custom
        }
        None => format!("case-{}", &Uuid::new_v4().simple().to_string()[..10]),
    };
    let dir = state.root_dir.join(&case_id);
    if dir.exists() {
        return Err(api_err(StatusCode::CONFLICT, "case_id already exists"));
    }

    let pstore = state.program_store();
    let explicit_prog_id = req
        .program_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    // Resolve AssetProgram & compute merged Scope targets + Case focus_targets.
    let (
        resolved_prog_id,
        all_targets,
        focus_targets,
        prog_auto_promote,
        prog_osint_hosts,
        prog_web_intel,
        prog_ignore_risk,
    ) = if let Some(pid) = explicit_prog_id {
        if !valid_case_id(&pid) {
            return Err(api_err(StatusCode::BAD_REQUEST, "invalid program_id"));
        }
        match pstore.load(&pid) {
            Ok(existing) => {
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
                )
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
                        req.auto_promote_high_confidence_assets,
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
        )
    };

    let mut policy = BoundaryPolicy {
        sandbox: req.sandbox,
        rate_limit_ms: req.rate_limit_ms,
        auto_promote_high_confidence_assets: req
            .auto_promote_high_confidence_assets
            .unwrap_or(prog_auto_promote),
        osint_allowed_hosts: req.osint_allowed_hosts.unwrap_or(prog_osint_hosts),
        web_intel: req.web_intel.unwrap_or(prog_web_intel),
        ignore_risk_approvals: req.ignore_risk_approvals.unwrap_or(prog_ignore_risk),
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
    // & RECON_STATE.md into the new Case workspace if available (`#95` Step 1).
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
        let _ = pstore.sync_from_case(&resolved_prog_id, &latest);
        let _ = state
            .estate_graph()
            .sync_case_state(&resolved_prog_id, &latest);
    }
    let _ = state.ensure_live_broker(&case_id).await;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "case_id": case_id,
            "program_id": resolved_prog_id,
            "revision": store.overview().map(|o| o.revision).unwrap_or(1),
        })),
    ))
}

async fn get_case(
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
        let _ = state.estate_graph().sync_case_state(pid, &case_state);
        state.program_store().sync_from_case(pid, &case_state).ok()
    } else {
        None
    };
    let stale_references = case_state.stale_references();
    let graph = case_state.attack_graph();
    let (mission_running, token_usage, active_mission) = {
        let guard = state.live_cases.lock().await;
        match guard.get(&id) {
            Some(live) => match live.mission.as_ref() {
                Some(m) if !m.is_stopped() => (
                    true,
                    m.usage(),
                    serde_json::to_value(&live.active_profile).unwrap_or(Value::Null),
                ),
                Some(m) => (false, m.usage(), Value::Null),
                None => (false, UsageSnapshot::default(), Value::Null),
            },
            None => (false, UsageSnapshot::default(), Value::Null),
        }
    };
    let curator_status = holmes_agent::get_curator_status(&id);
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
        "token_usage": token_usage,
        "telemetry_summary": telemetry_summary,
        "curator_status": curator_status,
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
struct EventsParams {
    since: Option<u64>,
    before: Option<u64>,
    #[serde(rename = "type")]
    event_type: Option<String>,
    target: Option<String>,
    artifacts: Option<bool>,
    newest: Option<bool>,
    limit: Option<usize>,
}

async fn get_case_events(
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

#[derive(Deserialize)]
struct EndpointsParams {
    origin: Option<String>,
    unprobed: Option<String>,
    unprobed_methods: Option<String>,
    single_role: Option<String>,
    self_reported: Option<String>,
    limit: Option<usize>,
}

/// Accept `1`, `true`, `yes` (case-insensitive) as "on"; anything else is off.
fn flag_on(raw: &Option<String>) -> bool {
    raw.as_deref().is_some_and(|value| {
        matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

/// Paged view of the endpoint coverage ledger: origin + path template -> methods ->
/// vectors -> per-role outcomes. The ledger is not part of the Case payload, so the
/// console reads it from here.
async fn get_case_endpoints(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<EndpointsParams>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(dir) = state.case_dir(&id) else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let view = CaseStore::new(dir)
        .endpoint_coverage_view(&EndpointCoverageFilter {
            origin: q.origin.filter(|s| !s.trim().is_empty()),
            unprobed_only: flag_on(&q.unprobed),
            unprobed_methods_only: flag_on(&q.unprobed_methods),
            single_role_only: flag_on(&q.single_role),
            self_reported_only: flag_on(&q.self_reported),
            limit: q.limit.unwrap_or(100),
        })
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(serde_json::to_value(view).unwrap_or(Value::Null)))
}

async fn get_case_graph(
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

#[derive(Deserialize, Default)]
struct TrafficSearchParams {
    origin: Option<String>,
    path_template: Option<String>,
    method: Option<String>,
    status: Option<u16>,
    role: Option<String>,
    min_resp_len: Option<u64>,
    max_resp_len: Option<u64>,
    header_name: Option<String>,
    param_name: Option<String>,
    body_contains: Option<String>,
    on_wire: Option<String>,
    limit: Option<usize>,
    offset: Option<usize>,
}

fn parse_optional_bool_param(raw: &Option<String>) -> Option<bool> {
    let s = raw.as_deref()?.trim();
    if s.is_empty() {
        return None;
    }
    match s.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

async fn get_case_traffic(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<TrafficSearchParams>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let query = TrafficSearchQuery {
        origin: q.origin.filter(|s| !s.trim().is_empty()),
        path_template: q.path_template.filter(|s| !s.trim().is_empty()),
        method: q.method.filter(|s| !s.trim().is_empty()),
        status: q.status,
        role: q.role.filter(|s| !s.trim().is_empty()),
        min_resp_len: q.min_resp_len,
        max_resp_len: q.max_resp_len,
        header_name: q.header_name.filter(|s| !s.trim().is_empty()),
        param_name: q.param_name.filter(|s| !s.trim().is_empty()),
        body_contains: q.body_contains.filter(|s| !s.trim().is_empty()),
        on_wire: parse_optional_bool_param(&q.on_wire),
        limit: q.limit,
        offset: q.offset.unwrap_or(0),
    };
    let res = tokio::task::spawn_blocking(move || broker.search_traffic(&query))
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(serde_json::to_value(res).unwrap_or(Value::Null)))
}

#[derive(Deserialize)]
struct TrafficImportReq {
    har: Option<Value>,
    #[serde(default)]
    strict: bool,
    source_label: Option<String>,
    #[serde(flatten)]
    extra: serde_json::Map<String, Value>,
}

async fn import_case_traffic(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<TrafficImportReq>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let har_payload = match req.har {
        Some(v) => v,
        None if req.extra.contains_key("log") => Value::Object(req.extra),
        None => {
            return Err(api_err(
                StatusCode::BAD_REQUEST,
                "missing `har` field in request body (expected HAR 1.2 object or entry array)",
            ));
        }
    };
    let strict = req.strict;
    let source_label = req.source_label;
    let report = tokio::task::spawn_blocking(move || {
        broker.import_har_traffic(
            ActorRole::Operator,
            "operator",
            &har_payload,
            strict,
            source_label,
        )
    })
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    .map_err(|e| match e {
        RuntimeError::Denied(msg) => api_err(StatusCode::BAD_REQUEST, msg),
        other => api_err(StatusCode::INTERNAL_SERVER_ERROR, other.to_string()),
    })?;
    Ok(Json(serde_json::to_value(report).unwrap_or(Value::Null)))
}

#[derive(Deserialize, Default)]
struct RiskCoverageParams {
    origin: Option<String>,
}

async fn get_case_risk_coverage(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<RiskCoverageParams>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(dir) = state.case_dir(&id) else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let case_state = CaseStore::new(dir)
        .read_arc()
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let origin_filter = q.origin.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let entries: Vec<_> = case_state
        .risk_coverage
        .values()
        .filter(|e| {
            origin_filter.is_none_or(|want| {
                e.surface_key
                    .to_ascii_lowercase()
                    .contains(&want.to_ascii_lowercase())
            })
        })
        .cloned()
        .collect();
    let summary = holmes_agent::build_risk_coverage_summary_json(&case_state, origin_filter);
    Ok(Json(json!({
        "case_id": case_state.case_id,
        "revision": case_state.revision,
        "risk_coverage_count": entries.len(),
        "entries": entries,
        "summary": summary,
    })))
}

async fn get_artifact(
    State(state): State<AppState>,
    Path((id, hash)): Path<(String, String)>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(dir) = state.case_dir(&id) else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let bytes = CaseStore::new(dir)
        .read_artifact(&hash)
        .map_err(|e| api_err(StatusCode::NOT_FOUND, e.to_string()))?;
    let max_preview = 256 * 1024;
    let truncated = bytes.len() > max_preview;
    // Issue #25.2: when an HTTP or Shell JSON capture exceeds 256 KB, preserve the full structured
    // JSON envelope (method, URL, headers, status, cookies) and clip only the inner body fields so
    // `ArtifactDrawer` keeps structured tabs, Repeater, and Copy-as-cURL working seamlessly!
    let (content, envelope) = if truncated
        && let Ok(mut parsed) = serde_json::from_slice::<Value>(&bytes)
        && parsed.is_object()
    {
        let clip_str = |s: &str, max_chars: usize| -> String {
            let mut out: String = s.chars().take(max_chars).collect();
            if s.chars().count() > max_chars {
                out.push_str("\n...[preview truncated for console drawer]...");
            }
            out
        };
        if let Some(req_obj) = parsed.get_mut("request").and_then(Value::as_object_mut) {
            let mut req_truncated = false;
            for field in ["body", "body_preview"] {
                if let Some(orig) = req_obj
                    .get(field)
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
                {
                    if orig.chars().count() > 32_768 {
                        req_truncated = true;
                    }
                    req_obj.insert(field.into(), Value::String(clip_str(&orig, 32_768)));
                }
            }
            if req_truncated {
                req_obj.insert("drawer_body_truncated".into(), Value::Bool(true));
            }
        }
        if let Some(resp_obj) = parsed.get_mut("response").and_then(Value::as_object_mut) {
            for field in ["body", "body_preview"] {
                if let Some(s) = resp_obj
                    .get(field)
                    .and_then(Value::as_str)
                    .map(|x| clip_str(x, 131_072))
                {
                    resp_obj.insert(field.into(), Value::String(s));
                }
            }
            resp_obj.insert("drawer_body_truncated".into(), Value::Bool(true));
        }
        for top_field in ["stdout", "stderr"] {
            if let Some(s) = parsed
                .get(top_field)
                .and_then(Value::as_str)
                .map(|x| clip_str(x, 98_304))
                && let Some(top) = parsed.as_object_mut()
            {
                top.insert(top_field.into(), Value::String(s));
            }
        }
        let serialized = serde_json::to_string_pretty(&parsed).unwrap_or_else(|_| {
            String::from_utf8_lossy(&bytes[..bytes.len().min(max_preview)]).into_owned()
        });
        (serialized, Some(parsed))
    } else {
        (
            String::from_utf8_lossy(&bytes[..bytes.len().min(max_preview)]).into_owned(),
            None,
        )
    };
    Ok(Json(json!({
        "hash": hash,
        "byte_len": bytes.len(),
        "truncated": truncated,
        "content": content,
        "envelope": envelope,
    })))
}

// ---------------------------------------------------------------------------
// Workspace Files & Direct Sandbox Shell
// ---------------------------------------------------------------------------

#[derive(Deserialize, Default)]
struct PathParam {
    path: Option<String>,
}

async fn list_workspace(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<PathParam>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let files = broker
        .fs_list(q.path.as_deref())
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(json!({ "files": files })))
}

async fn read_workspace_file(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<PathParam>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let path = q
        .path
        .ok_or_else(|| api_err(StatusCode::BAD_REQUEST, "missing path query param"))?;
    let mut byte_len = 0u64;
    let mut truncated = false;
    let mut binary = false;
    if !path.starts_with("artifact:") && !path.starts_with("repo:") && !path.starts_with("binary:")
    {
        let ws_dir = broker.store().workspace_dir();
        let norm_rel = holmes_runtime::normalize_workspace_rel_path(&path);
        if let Ok(real_p) = holmes_runtime::resolve_jailed_path(&ws_dir, norm_rel, true)
            && let Ok(meta) = std::fs::metadata(&real_p)
        {
            byte_len = meta.len();
            truncated = byte_len > 512 * 1024;
            if let Ok(f) = std::fs::File::open(&real_p) {
                use std::io::Read;
                let mut sample = Vec::with_capacity(8192);
                if f.take(65_536).read_to_end(&mut sample).is_ok() {
                    binary = sample.contains(&0) || std::str::from_utf8(&sample).is_err();
                }
            }
        }
    }
    let content = broker
        .fs_read(&path, None, None)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    if byte_len == 0 {
        byte_len = content.len() as u64;
    }
    if content.contains("[TRUNCATED: file is ") {
        truncated = true;
    }
    Ok(Json(json!({
        "path": path,
        "content": content,
        "byte_len": byte_len,
        "truncated": truncated,
        "binary": binary,
    })))
}

#[derive(Deserialize)]
struct WriteWorkspaceFileReq {
    path: String,
    #[serde(default)]
    content: String,
    #[serde(default)]
    append: bool,
    #[serde(default)]
    replace: bool,
    #[serde(default)]
    base_content: Option<String>,
    #[serde(default)]
    delete_role: Option<String>,
}

async fn write_workspace_file(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<WriteWorkspaceFileReq>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let norm_path = holmes_runtime::normalize_workspace_rel_path(&req.path).to_string();
    if !req.append && req.content.contains("[TRUNCATED: file is ") {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "refusing to overwrite workspace file with a 512 KB truncated preview (#65)",
        ));
    }
    if !req.append {
        let ws_dir = broker.store().workspace_dir();
        if let Ok(existing_p) = holmes_runtime::resolve_jailed_path(&ws_dir, &norm_path, true)
            && let Ok(f) = std::fs::File::open(&existing_p)
        {
            use std::io::Read;
            let mut sample = Vec::with_capacity(8192);
            if f.take(65_536).read_to_end(&mut sample).is_ok()
                && (sample.contains(&0) || std::str::from_utf8(&sample).is_err())
            {
                return Err(api_err(
                    StatusCode::BAD_REQUEST,
                    "refusing text editor overwrite on binary workspace file (#65)",
                ));
            }
        }
    }
    let delete_role_clean = req
        .delete_role
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let prog_id_opt = broker
        .store()
        .read_arc()
        .ok()
        .and_then(|s| s.program_id.clone());

    let meta = if req.append {
        broker.fs_append(
            ActorRole::Operator,
            "operator",
            &norm_path,
            req.content.as_bytes(),
        )
    } else if norm_path.eq_ignore_ascii_case("auth_profiles.json")
        && let Some(role) = delete_role_clean
    {
        match broker.delete_vault_auth_profile_role(ActorRole::Operator, "operator", role) {
            Ok(Some(m)) => Ok(m),
            Ok(None) => broker
                .store()
                .store_artifact(
                    ActorRole::Operator,
                    "operator",
                    "application/json",
                    "workspace:auth_profiles.json",
                    b"[]",
                )
                .map_err(holmes_runtime::RuntimeError::from),
            Err(e) => Err(e),
        }
    } else if norm_path.eq_ignore_ascii_case("auth_profiles.json") && !req.replace {
        // Non-destructively merge incoming profiles onto BOTH local Case vault and Program vault (#4, #95).
        let _ = crate::parse_auth_profiles_list(&req.content)
            .map_err(|e| api_err(StatusCode::BAD_REQUEST, e))?;
        let existing_case = broker.read_vault_auth_profiles_raw();
        let existing_prog = prog_id_opt.as_deref().and_then(|pid| {
            state
                .program_store()
                .read_shared_file(pid, "auth_profiles.json")
        });
        let mut base_entries: Vec<Value> = Vec::new();
        for seed in [existing_prog.as_deref(), existing_case.as_deref()]
            .into_iter()
            .flatten()
        {
            if let Ok(val) = serde_json::from_str::<Value>(seed)
                && let Ok(next) = holmes_runtime::merge_vault_profiles(&base_entries, &val, false)
            {
                base_entries = next;
            }
        }
        let incoming_val: Value = serde_json::from_str(req.content.trim())
            .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
        if let Some(arr) = incoming_val.as_array() {
            for item in arr {
                if let Some(obj) = item.as_object() {
                    for sk in ["header_value", "bearer", "cookies", "secret"] {
                        if let Some(raw_sec) = obj.get(sk).and_then(Value::as_str)
                            && !raw_sec.trim().is_empty()
                            && holmes_runtime::vault::is_masked_secret_placeholder(raw_sec)
                        {
                            return Err(api_err(
                                StatusCode::BAD_REQUEST,
                                "凭证值包含脱敏或截断占位符（如 '...' 或 '<redacted>'），请粘贴完整原始凭证 / Credential value contains a redacted or truncated placeholder ('...' or '<redacted>'); paste the full raw credential.",
                            ));
                        }
                    }
                }
            }
        }
        let mut merged_entries =
            holmes_runtime::merge_vault_profiles(&base_entries, &incoming_val, false)
                .map_err(|e| api_err(StatusCode::BAD_REQUEST, e))?;
        // If Operator added/updated a role without explicit `allowed_origins`, ensure any inherited
        // cross-Case `allowed_origins` list also authorizes this Case's concrete WebOrigin targets.
        if let Some(inc_arr) = incoming_val.as_array()
            && let Ok(cur_st) = broker.store().read_arc()
        {
            let case_origins: Vec<String> = cur_st
                .targets
                .values()
                .filter_map(holmes_kernel::canonical_origin_dedup_key)
                .collect();
            if !case_origins.is_empty() {
                for inc_item in inc_arr {
                    let Some(inc_obj) = inc_item.as_object() else {
                        continue;
                    };
                    let has_explicit_ao = inc_obj
                        .get("allowed_origins")
                        .and_then(Value::as_array)
                        .is_some_and(|a| !a.is_empty());
                    if has_explicit_ao {
                        continue;
                    }
                    let Some(inc_role) = ["role", "id", "name"]
                        .into_iter()
                        .find_map(|k| inc_obj.get(k).and_then(Value::as_str))
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    else {
                        continue;
                    };
                    for m_entry in &mut merged_entries {
                        let Some(m_obj) = m_entry.as_object_mut() else {
                            continue;
                        };
                        let matches_role = m_obj
                            .get("role")
                            .and_then(Value::as_str)
                            .is_some_and(|r| r.trim().eq_ignore_ascii_case(inc_role));
                        if matches_role
                            && let Some(ao_arr) =
                                m_obj.get_mut("allowed_origins").and_then(Value::as_array_mut)
                            && !ao_arr.is_empty()
                        {
                            for co in &case_origins {
                                if !ao_arr.iter().any(|x| x.as_str() == Some(co.as_str())) {
                                    ao_arr.push(Value::String(co.clone()));
                                }
                            }
                        }
                    }
                }
            }
        }
        let merged = serde_json::to_string_pretty(&merged_entries)
            .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
        broker.write_vault_auth_profiles(ActorRole::Operator, "operator", &merged, true)
    } else if norm_path.eq_ignore_ascii_case("auth_profiles.json") && req.replace {
        let parsed = crate::parse_auth_profiles_list(&req.content)
            .map_err(|e| api_err(StatusCode::BAD_REQUEST, e))?;
        let normalized = serde_json::to_string_pretty(&parsed)
            .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
        broker.write_vault_auth_profiles(ActorRole::Operator, "operator", &normalized, true)
    } else if norm_path.eq_ignore_ascii_case("RECON_STATE.md") && !req.replace {
        let existing_case = broker.fs_read("RECON_STATE.md", None, None).ok();
        let merged = crate::merge_recon_markdown_three_way(
            req.base_content.as_deref(),
            existing_case.as_deref(),
            &req.content,
        );
        broker.fs_write(
            ActorRole::Operator,
            "operator",
            "RECON_STATE.md",
            merged.as_bytes(),
        )
    } else {
        broker.fs_write(
            ActorRole::Operator,
            "operator",
            &norm_path,
            req.content.as_bytes(),
        )
    }
    .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;

    // Sync shared AssetProgram files non-destructively whenever `auth_profiles.json` or `RECON_STATE.md` is updated!
    if (norm_path.eq_ignore_ascii_case("auth_profiles.json")
        || norm_path.eq_ignore_ascii_case("RECON_STATE.md"))
        && let Ok(st) = broker.store().read_arc()
    {
        let canonical_shared = if norm_path.eq_ignore_ascii_case("auth_profiles.json") {
            "auth_profiles.json"
        } else {
            "RECON_STATE.md"
        };
        let latest_shared_opt = if canonical_shared == "auth_profiles.json" {
            broker
                .read_vault_auth_profiles_raw()
                .or_else(|| Some("[]".to_string()))
        } else {
            broker.fs_read(canonical_shared, None, None).ok()
        };
        if let Some(pid) = st.program_id.as_deref()
            && let Some(latest_txt) = latest_shared_opt
        {
            let pstore = state.program_store();
            if canonical_shared == "auth_profiles.json"
                && let Some(role) = delete_role_clean
            {
                let prev = pstore.read_shared_file(pid, "auth_profiles.json");
                if let Ok(cleaned_prog) = crate::remove_auth_profile_by_role(prev.as_deref(), role)
                {
                    let _ = pstore.write_shared_file(pid, "auth_profiles.json", &cleaned_prog);
                }
                // Also remove the deleted role from sibling Cases in the same Program so `/api/overview`
                // upward merge never resurrects it (#67.3, #95)!
                for (sib_id, sib_dir) in state.list_case_dirs() {
                    if sib_id == id {
                        continue;
                    }
                    let is_sib = CaseStore::new(&sib_dir)
                        .read_arc()
                        .ok()
                        .is_some_and(|s| s.program_id.as_deref() == Some(pid));
                    if !is_sib {
                        continue;
                    }
                    if let Some(sib_broker) = state.ensure_live_broker(&sib_id).await {
                        let _ = sib_broker.delete_vault_auth_profile_role(
                            ActorRole::Operator,
                            "operator",
                            role,
                        );
                    }
                }
            } else {
                let to_sync = if canonical_shared == "auth_profiles.json" {
                    if req.replace {
                        latest_txt
                    } else {
                        let prev = pstore.read_shared_file(pid, "auth_profiles.json");
                        crate::merge_auth_profiles_json(prev.as_deref(), &latest_txt)
                            .unwrap_or(latest_txt)
                    }
                } else {
                    // Case-level RECON_STATE.md edits NEVER clobber sibling Cases' notes in Program-level
                    // RECON_STATE.md, while propagating explicit line deletions (`#65, #66, #80.2`)!
                    let deleted_lines = crate::compute_recon_deleted_lines(
                        req.base_content.as_deref(),
                        &req.content,
                    );
                    if !deleted_lines.is_empty() {
                        for (sib_id, sib_dir) in state.list_case_dirs() {
                            if sib_id == id {
                                continue;
                            }
                            let is_sib = CaseStore::new(&sib_dir)
                                .read_arc()
                                .ok()
                                .is_some_and(|s| s.program_id.as_deref() == Some(pid));
                            if !is_sib {
                                continue;
                            }
                            if let Some(sib_broker) = state.ensure_live_broker(&sib_id).await
                                && let Ok(cur_sib_recon) =
                                    sib_broker.fs_read("RECON_STATE.md", None, None)
                            {
                                let next_sib = crate::apply_recon_line_deletions(
                                    Some(&cur_sib_recon),
                                    &deleted_lines,
                                );
                                if next_sib != cur_sib_recon {
                                    let _ = sib_broker.fs_write(
                                        ActorRole::Operator,
                                        "operator",
                                        "RECON_STATE.md",
                                        next_sib.as_bytes(),
                                    );
                                }
                            }
                        }
                    }
                    let prev = pstore.read_shared_file(pid, "RECON_STATE.md");
                    let pruned_prog =
                        crate::apply_recon_line_deletions(prev.as_deref(), &deleted_lines);
                    crate::merge_recon_markdown_three_way(
                        req.base_content.as_deref(),
                        Some(&pruned_prog),
                        &latest_txt,
                    )
                };
                let _ = pstore.write_shared_file(pid, canonical_shared, &to_sync);
            }
        }
        if canonical_shared == "auth_profiles.json"
            && broker
                .fs_read("auth_profiles.json", None, None)
                .ok()
                .and_then(|s| crate::parse_auth_profiles_list(&s).ok())
                .is_some_and(|v| !v.is_empty())
            && let Ok(updated) = broker.store().record_primitive(
                ActorRole::Operator,
                "operator",
                holmes_kernel::Primitive {
                    id: "prim-vault-auth".into(),
                    kind: "auth_session".into(),
                    target: "*".into(),
                    summary:
                        "Operator supplied multi-role session credentials in auth_profiles.json"
                            .into(),
                    conditions: Vec::new(),
                    artifact_hashes: [meta.hash.clone()].into(),
                    reusable_tool_id: None,
                    verified: true,
                    recorded_at_revision: 0,
                    ..holmes_kernel::Primitive::default()
                },
            )
        {
            let _ = broker.events().send(RuntimeEvent::CaseUpdated {
                case_id: updated.case_id.clone(),
                revision: updated.revision,
            });
        }
    }
    Ok(Json(json!({
        "path": req.path,
        "artifact_hash": meta.hash,
        "bytes": meta.byte_len,
    })))
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct PersistedTraceStats {
    #[serde(default)]
    stats_version: u32,
    #[serde(default)]
    scanned_bytes: u64,
    #[serde(default)]
    first_line_sig: String,
    #[serde(default)]
    llm_calls: u64,
    #[serde(default)]
    llm_errors: u64,
    #[serde(default)]
    read_only_turns: u64,
    #[serde(default)]
    compactions: u64,
    #[serde(default)]
    tool_calls: u64,
    #[serde(default)]
    tool_errors: u64,
    #[serde(default)]
    policy_denials: u64,
    #[serde(default)]
    folded_outputs: u64,
    #[serde(default)]
    total_input_tokens: u64,
    #[serde(default)]
    total_output_tokens: u64,
    #[serde(default)]
    total_cached_input_tokens: u64,
    #[serde(default)]
    by_actor: BTreeMap<String, [u64; 5]>,
}

const TRACE_STATS_SCHEMA_VERSION: u32 = 4;
const V41_BUDGET_TARGET_TOKENS: u64 = 3_700_000;
static TRACE_STATS_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn is_local_read_only_tool(name: &str) -> bool {
    matches!(
        name.trim(),
        "fs_read"
            | "fs_list"
            | "fs_search"
            | "search_traffic"
            | "read_endpoint_coverage"
            | "read_blackboard"
            | "read_scoped_lens"
            | "list_findings_detail"
            | "search_mind_palace"
            | "query_estate_graph"
            | "read_artifact"
    )
}

fn round_pct_1dp(numerator: u64, denominator: u64) -> f64 {
    if denominator == 0 {
        0.0
    } else {
        let clamped = numerator.min(denominator);
        (((clamped as f64) * 1000.0) / (denominator as f64)).round() / 10.0
    }
}

/// True when a `tool_exec` error reflects normal `BoundaryPolicy` / `RiskGate` / `Origin-Pinning` /
/// `Operator ban` / `IntelGuard` enforcement rather than a broken tool or malformed schema (`#94` Item 7).
pub fn is_policy_denial_trace(v: &Value) -> bool {
    let preview = v
        .get("error_preview")
        .and_then(Value::as_str)
        .or_else(|| v.get("error").and_then(Value::as_str))
        .unwrap_or("");
    if preview.is_empty() {
        return false;
    }
    let lc = preview.to_ascii_lowercase();
    lc.contains("boundarypolicy")
        || lc.contains("outside authorized case scope")
        || lc.contains("out-of-scope")
        || lc.contains("out of scope")
        || lc.contains("risk gate")
        || lc.contains("riskgate")
        || lc.contains("denied by operator")
        || lc.contains("approval denied")
        || lc.contains("approval timed out")
        || lc.contains("requires interactive approval")
        || lc.contains("origin-pinning")
        || lc.contains("origin pinning")
        || lc.contains("operator ban")
        || lc.contains("hard ban")
        || lc.contains("banned by operator")
        || lc.contains("blocked by operator")
        || lc.contains("deny rule")
        || lc.contains("intelguard")
        || lc.contains("external intel has been ingested")
        || lc.contains("role permission denied")
        || lc.contains("zero-touch seed guard")
}

impl PersistedTraceStats {
    fn absorb_value(&mut self, v: &Value) {
        let kind = v["kind"].as_str().unwrap_or_default();
        let actor_id = v["actor_id"].as_str().unwrap_or("unknown").to_string();
        match kind {
            "llm_call" => {
                self.llm_calls += 1;
                let inp = v["input_tokens"].as_u64().unwrap_or(0);
                let out = v["output_tokens"].as_u64().unwrap_or(0);
                let cached_inp = v["cached_input_tokens"].as_u64().unwrap_or(0);
                let has_err = v["error"].as_str().is_some();
                self.total_input_tokens += inp;
                self.total_output_tokens += out;
                self.total_cached_input_tokens += cached_inp;
                if v["compacted"].as_bool().unwrap_or(false) {
                    self.compactions += 1;
                }
                if has_err {
                    self.llm_errors += 1;
                } else if let Some(tcs) = v.get("tool_calls").and_then(Value::as_array)
                    && !tcs.is_empty()
                    && tcs
                        .iter()
                        .all(|item| item.as_str().is_some_and(is_local_read_only_tool))
                {
                    self.read_only_turns += 1;
                }
                let e = self.by_actor.entry(actor_id).or_default();
                e[0] += 1;
                e[1] += inp;
                e[2] += out;
                if has_err {
                    e[3] += 1;
                }
                e[4] += cached_inp;
            }
            "tool_exec" => {
                self.tool_calls += 1;
                if v["is_error"].as_bool().unwrap_or(false) {
                    if is_policy_denial_trace(v) {
                        self.policy_denials += 1;
                    } else {
                        self.tool_errors += 1;
                    }
                }
                if v["folded"].as_bool().unwrap_or(false) {
                    self.folded_outputs += 1;
                }
            }
            _ => {}
        }
    }

    fn absorb_line(&mut self, line: &str) {
        for v in holmes_agent::parse_trace_json_line_lossless(line) {
            self.absorb_value(&v);
        }
    }
}

fn read_tail_json_lines(
    path: &std::path::Path,
    max_tail_bytes: u64,
    max_entries: usize,
) -> Vec<Value> {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(mut f) = std::fs::File::open(path) else {
        return Vec::new();
    };
    let Ok(meta) = f.metadata() else {
        return Vec::new();
    };
    let len = meta.len();
    if len == 0 {
        return Vec::new();
    }
    let start = len.saturating_sub(max_tail_bytes);
    if f.seek(SeekFrom::Start(start)).is_err() {
        return Vec::new();
    }
    let mut buf = Vec::with_capacity((len - start) as usize);
    if f.read_to_end(&mut buf).is_err() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&buf);
    let mut lines_iter = text.lines();
    if start > 0 {
        // Drop partial line split across seek boundary.
        let _ = lines_iter.next();
    }
    let mut out = Vec::new();
    for line in lines_iter.filter(|l| !l.trim().is_empty()) {
        for v in holmes_agent::parse_trace_json_line_lossless(line) {
            out.push(v);
        }
    }
    if out.len() > max_entries {
        out.drain(0..out.len() - max_entries);
    }
    out
}

fn sync_persisted_trace_stats(dir: &std::path::Path) -> (bool, PersistedTraceStats) {
    use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};

    let logs_dir = dir.join("logs");
    let trace_path = logs_dir.join("trace.jsonl");
    let rotated_primary = logs_dir.join("trace.1.jsonl");
    let rotated_legacy = logs_dir.join("trace.jsonl.1");
    let rotated_paths = [&rotated_legacy, &rotated_primary];
    let stats_path = logs_dir.join("trace_stats.json");

    let exists = trace_path.is_file() || rotated_primary.is_file() || rotated_legacy.is_file();
    let mut loaded_valid_stats = false;
    let mut stats: PersistedTraceStats = std::fs::read(&stats_path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .filter(|s: &PersistedTraceStats| s.stats_version == TRACE_STATS_SCHEMA_VERSION)
        .inspect(|_| loaded_valid_stats = true)
        .unwrap_or_else(|| PersistedTraceStats {
            stats_version: TRACE_STATS_SCHEMA_VERSION,
            ..PersistedTraceStats::default()
        });

    let mut dirty = !loaded_valid_stats && exists;

    // Cold-start / schema-upgrade backfill across `[trace.jsonl.1, trace.1.jsonl]` in exact order (`#83` v6)
    // when `trace_stats.json` was not yet created on disk or upgraded to a new schema version.
    if !loaded_valid_stats {
        for rot in rotated_paths {
            if let Ok(raw_rot) = std::fs::read_to_string(rot) {
                for line in raw_rot.lines().filter(|l| !l.trim().is_empty()) {
                    stats.absorb_line(line);
                }
            }
        }
    }

    if let Ok(mut tf) = std::fs::File::open(&trace_path)
        && let Ok(meta) = tf.metadata()
    {
        let file_len = meta.len();
        let mut first_buf = String::new();
        let _ = BufReader::new(&tf).read_line(&mut first_buf);
        let cur_sig: String = first_buf.trim().chars().take(96).collect();
        if stats.scanned_bytes > file_len
            || (!stats.first_line_sig.is_empty() && stats.first_line_sig != cur_sig)
        {
            // When `append_case_trace` rotated `trace.jsonl` -> `trace.1.jsonl` (`#79.2`),
            // preserve cumulative `stats.by_actor` and scan the fresh active file from byte 0.
            if !rotated_primary.is_file() && !rotated_legacy.is_file() {
                stats = PersistedTraceStats {
                    stats_version: TRACE_STATS_SCHEMA_VERSION,
                    ..PersistedTraceStats::default()
                };
            } else {
                stats.scanned_bytes = 0;
            }
            dirty = true;
        }
        if stats.first_line_sig != cur_sig {
            stats.first_line_sig = cur_sig;
            dirty = true;
        }

        if file_len > stats.scanned_bytes && tf.seek(SeekFrom::Start(stats.scanned_bytes)).is_ok() {
            let mut delta =
                Vec::with_capacity((file_len - stats.scanned_bytes).min(8 * 1024 * 1024) as usize);
            if tf.read_to_end(&mut delta).is_ok() {
                let text = String::from_utf8_lossy(&delta);
                for line in text.lines().filter(|l| !l.trim().is_empty()) {
                    stats.absorb_line(line);
                }
                stats.scanned_bytes = file_len;
                dirty = true;
            }
        }
    }

    if dirty
        && exists
        && let Ok(encoded) = serde_json::to_vec(&stats)
    {
        let tmp_seq = TRACE_STATS_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = logs_dir.join(format!("trace_stats.json.tmp.{tmp_seq}"));
        if std::fs::write(&tmp_path, encoded).is_ok() {
            let _ = std::fs::rename(&tmp_path, &stats_path);
        }
    }

    (exists, stats)
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct V41TelemetrySummary {
    pub total_tokens: u64,
    pub input_tokens: u64,
    pub cached_input_tokens: u64,
    pub uncached_input_tokens: u64,
    pub output_tokens: u64,
    pub cache_hit_pct: f64,
    pub llm_calls: u64,
    pub read_only_turn_pct: f64,
    pub budget_target_tokens: u64,
    pub unprobed_ops: usize,
    pub outer_gated_ops: usize,
    pub schema_rejected_ops: usize,
    pub handler_evaluated_ops: usize,
    pub blocked_edges_count: usize,
    pub wire_requests_total: u64,
    pub wire_requests_duplicate: u64,
    pub wire_duplicate_pct: f64,
    pub anomaly_leads_total: usize,
    pub anomaly_leads_resolved: usize,
    pub verified_findings_count: usize,
    pub total_findings_count: usize,
    pub goals_total: usize,
    pub goals_closed: usize,
    pub goals_completed: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SidecarFileStamp {
    ledger_revision: u64,
    head_hash: String,
    trace_meta: Option<(u64, u128)>,
    rot_primary_meta: Option<(u64, u128)>,
    rot_legacy_meta: Option<(u64, u128)>,
    trace_stats_meta: Option<(u64, u128)>,
    traffic_meta: Option<(u64, u128)>,
}

#[derive(Clone)]
struct CachedSidecarTelemetry {
    stamp: SidecarFileStamp,
    trace_stats: PersistedTraceStats,
    wire_requests_total: u64,
    wire_requests_duplicate: u64,
}

static TELEMETRY_SIDECAR_CACHE: LazyLock<Mutex<HashMap<PathBuf, CachedSidecarTelemetry>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn evict_telemetry_sidecar_cache(dir: &std::path::Path) {
    if let Ok(mut guard) = TELEMETRY_SIDECAR_CACHE.lock() {
        guard.remove(dir);
    }
}

fn probe_sidecar_stamp(dir: &std::path::Path, state: &CaseState) -> SidecarFileStamp {
    let logs_dir = dir.join("logs");
    let stat = |p: PathBuf| -> Option<(u64, u128)> {
        std::fs::metadata(p).ok().map(|m| {
            let modified_unix_nanos = m
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            (m.len(), modified_unix_nanos)
        })
    };
    SidecarFileStamp {
        ledger_revision: state.revision,
        head_hash: state.head_hash.clone(),
        trace_meta: stat(logs_dir.join("trace.jsonl")),
        rot_primary_meta: stat(logs_dir.join("trace.1.jsonl")),
        rot_legacy_meta: stat(logs_dir.join("trace.jsonl.1")),
        trace_stats_meta: stat(logs_dir.join("trace_stats.json")),
        traffic_meta: stat(logs_dir.join("traffic_index.jsonl")),
    }
}

#[derive(Deserialize)]
struct MinimalTrafficIndexLine {
    exchange_id: String,
    on_wire: bool,
    method: String,
    url: String,
    role: String,
    req_len: u64,
}

fn canonicalize_wire_url(raw: &str) -> String {
    let trimmed = raw.trim();
    url::Url::parse(trimmed)
        .map(|u| u.to_string())
        .unwrap_or_else(|_| trimmed.to_string())
}

fn scan_wire_dedup_stats(dir: &std::path::Path, state: &CaseState) -> (u64, u64) {
    use std::io::{BufRead, BufReader};

    let mut total = 0u64;
    let mut duplicate = 0u64;
    let mut seen: HashSet<(String, String, String, u64)> = HashSet::new();
    let mut covered_exec_ids: HashSet<String> = HashSet::new();

    let index_path = dir.join("logs/traffic_index.jsonl");
    if let Ok(file) = std::fs::File::open(&index_path) {
        let mut lines = BufReader::new(file).lines();
        // Skip first-line `TrafficIndexHeader`.
        let _ = lines.next();
        for line in lines.map_while(Result::ok) {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(entry) = serde_json::from_str::<MinimalTrafficIndexLine>(trimmed) else {
                continue;
            };
            let base_id = entry
                .exchange_id
                .split(':')
                .next()
                .unwrap_or(&entry.exchange_id)
                .to_string();
            covered_exec_ids.insert(base_id);
            if !entry.on_wire {
                continue;
            }
            total += 1;
            let key = (
                entry.method.trim().to_ascii_uppercase(),
                canonicalize_wire_url(&entry.url),
                entry.role.trim().to_ascii_lowercase(),
                entry.req_len,
            );
            if !seen.insert(key) {
                duplicate += 1;
            }
        }
    }

    let store = CaseStore::new(dir);
    for rec in state.executions.values() {
        if covered_exec_ids.contains(&rec.id) || rec.status != ExecutionStatus::Succeeded {
            continue;
        }
        let is_http_tool = matches!(
            rec.tool.as_str(),
            "http_request" | "http_batch" | "browser_render" | "proxy_http"
        );
        let obs_opt = rec.endpoint.as_ref();
        if !is_http_tool && !obs_opt.is_some_and(|o| o.on_wire) {
            continue;
        }
        let fallback_role = obs_opt
            .map(|o| o.role.trim().to_ascii_lowercase())
            .filter(|r| !r.is_empty())
            .unwrap_or_else(|| "none".to_string());

        let mut extracted_from_artifacts = false;
        for hash in &rec.artifact_hashes {
            let Ok(bytes) = store.read_artifact(hash) else {
                continue;
            };
            let Ok(val) = serde_json::from_slice::<Value>(&bytes) else {
                continue;
            };
            if val.get("on_wire").and_then(Value::as_bool) == Some(false) {
                extracted_from_artifacts = true;
                continue;
            }
            let Some(req_obj) = val.get("request").and_then(Value::as_object) else {
                continue;
            };
            let method = req_obj
                .get("method")
                .and_then(Value::as_str)
                .or_else(|| obs_opt.map(|o| o.method.as_str()))
                .unwrap_or("GET")
                .trim()
                .to_ascii_uppercase();
            let raw_url = req_obj
                .get("url")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .or_else(|| obs_opt.map(|o| format!("{}{}", o.origin, o.path)));
            let Some(raw_url) = raw_url else {
                continue;
            };
            let req_len = req_obj
                .get("body")
                .and_then(Value::as_str)
                .or_else(|| req_obj.get("body_preview").and_then(Value::as_str))
                .unwrap_or("")
                .len() as u64;
            let role = req_obj
                .get("auth_profile")
                .and_then(Value::as_str)
                .map(|r| r.trim().to_ascii_lowercase())
                .filter(|r| !r.is_empty())
                .unwrap_or_else(|| fallback_role.clone());
            extracted_from_artifacts = true;
            total += 1;
            if !seen.insert((method, canonicalize_wire_url(&raw_url), role, req_len)) {
                duplicate += 1;
            }
        }

        if !extracted_from_artifacts
            && let Some(obs) = obs_opt
            && obs.on_wire
        {
            let raw_url = rec
                .target
                .as_deref()
                .map(str::trim)
                .filter(|t| t.starts_with("http://") || t.starts_with("https://"))
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| format!("{}{}", obs.origin, obs.path));
            let key = (
                obs.method.trim().to_ascii_uppercase(),
                canonicalize_wire_url(&raw_url),
                fallback_role,
                0u64,
            );
            total += 1;
            if !seen.insert(key) {
                duplicate += 1;
            }
        }
    }

    (total, duplicate)
}

async fn compute_case_telemetry_summary(
    dir: PathBuf,
    case_state: Arc<CaseState>,
    overview: &CaseOverview,
    live_usage: &UsageSnapshot,
) -> V41TelemetrySummary {
    let stamp = probe_sidecar_stamp(&dir, &case_state);
    let cached_opt = TELEMETRY_SIDECAR_CACHE
        .lock()
        .ok()
        .and_then(|g| g.get(&dir).cloned())
        .filter(|entry| entry.stamp == stamp);

    let (trace_stats, wire_requests_total, wire_requests_duplicate) = match cached_opt {
        Some(hit) => (
            hit.trace_stats,
            hit.wire_requests_total,
            hit.wire_requests_duplicate,
        ),
        None => {
            let dir_for_scan = dir.clone();
            let state_for_scan = Arc::clone(&case_state);
            let scanned = tokio::task::spawn_blocking(move || {
                let (_, ts) = sync_persisted_trace_stats(&dir_for_scan);
                let (wt, wd) = scan_wire_dedup_stats(&dir_for_scan, &state_for_scan);
                (ts, wt, wd)
            })
            .await
            .unwrap_or_default();
            if let Ok(mut guard) = TELEMETRY_SIDECAR_CACHE.lock() {
                if guard.len() >= 256 {
                    guard.clear();
                }
                guard.insert(
                    dir,
                    CachedSidecarTelemetry {
                        stamp,
                        trace_stats: scanned.0.clone(),
                        wire_requests_total: scanned.1,
                        wire_requests_duplicate: scanned.2,
                    },
                );
            }
            scanned
        }
    };

    let input_tokens = trace_stats.total_input_tokens.max(live_usage.input_tokens);
    let output_tokens = trace_stats
        .total_output_tokens
        .max(live_usage.output_tokens);
    let cached_input_tokens = trace_stats
        .total_cached_input_tokens
        .max(live_usage.cached_input_tokens)
        .min(input_tokens);
    let uncached_input_tokens = input_tokens.saturating_sub(cached_input_tokens);
    let total_tokens = input_tokens.saturating_add(output_tokens);
    let llm_calls = trace_stats.llm_calls.max(live_usage.llm_calls);
    let cache_hit_pct = round_pct_1dp(cached_input_tokens, input_tokens);
    let read_only_turn_pct = round_pct_1dp(trace_stats.read_only_turns, trace_stats.llm_calls);

    let audit = &overview.completion_audit;
    let blocked_edges_count = case_state
        .blocked_edges
        .values()
        .filter(|e| !e.waived)
        .count();

    let anomaly_leads_total = case_state.anomaly_leads.len();
    let anomaly_leads_resolved = case_state
        .anomaly_leads
        .values()
        .filter(|l| l.resolved)
        .count();

    let goals_total = case_state.goals.len();
    let goals_completed = case_state
        .goals
        .values()
        .filter(|g| g.status == GoalStatus::Completed)
        .count();
    let goals_closed = case_state
        .goals
        .values()
        .filter(|g| matches!(g.status, GoalStatus::Completed | GoalStatus::Abandoned))
        .count();

    V41TelemetrySummary {
        total_tokens,
        input_tokens,
        cached_input_tokens,
        uncached_input_tokens,
        output_tokens,
        cache_hit_pct,
        llm_calls,
        read_only_turn_pct,
        budget_target_tokens: V41_BUDGET_TARGET_TOKENS,
        unprobed_ops: audit.unprobed_operations_count,
        outer_gated_ops: audit.outer_gated_operations_count,
        schema_rejected_ops: audit.schema_rejected_operations_count,
        handler_evaluated_ops: audit.handler_evaluated_operations_count,
        blocked_edges_count,
        wire_requests_total,
        wire_requests_duplicate,
        wire_duplicate_pct: round_pct_1dp(wire_requests_duplicate, wire_requests_total),
        anomaly_leads_total,
        anomaly_leads_resolved,
        verified_findings_count: overview.findings_verified,
        total_findings_count: overview.findings_total,
        goals_total,
        goals_closed,
        goals_completed,
    }
}

async fn get_case_trace(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(dir) = state.case_dir(&id) else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let pstore = state.program_store();
    let payload = tokio::task::spawn_blocking(move || -> Value {
        const TAIL_READ_BYTES: u64 = 512 * 1024;

        let logs_dir = dir.join("logs");
        let trace_path = logs_dir.join("trace.jsonl");
        let rotated_primary = logs_dir.join("trace.1.jsonl");
        let rotated_legacy = logs_dir.join("trace.jsonl.1");
        let (exists, stats) = sync_persisted_trace_stats(&dir);

        let mut recent = read_tail_json_lines(&trace_path, TAIL_READ_BYTES, 150);
        for rot in [&rotated_primary, &rotated_legacy] {
            if recent.len() < 150 && rot.is_file() {
                let needed = 150 - recent.len();
                let mut older = read_tail_json_lines(rot, TAIL_READ_BYTES, needed);
                older.extend(recent);
                recent = older;
            }
        }

        let actors: Vec<Value> = stats
            .by_actor
            .into_iter()
            .map(
                |(
                    actor_id,
                    [
                        calls,
                        input_tokens,
                        output_tokens,
                        errors,
                        cached_input_tokens,
                    ],
                )| {
                    json!({
                        "actor_id": actor_id,
                        "calls": calls,
                        "input_tokens": input_tokens,
                        "output_tokens": output_tokens,
                        "cached_input_tokens": cached_input_tokens,
                        "errors": errors,
                    })
                },
            )
            .collect();

        let prog_id_opt = CaseStore::new(&dir)
            .read_arc()
            .ok()
            .and_then(|s| s.program_id.clone());
        let recon_state = std::fs::read_to_string(dir.join("workspace/RECON_STATE.md"))
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                prog_id_opt
                    .as_deref()
                    .and_then(|pid| pstore.read_shared_file(pid, "RECON_STATE.md"))
            });
        let trace_store = CaseStore::new(&dir);
        let _ = holmes_runtime::ensure_case_vault_synced(&trace_store);
        let auth_profiles = std::fs::read_to_string(dir.join("workspace/auth_profiles.json"))
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                prog_id_opt
                    .as_deref()
                    .and_then(|pid| pstore.read_shared_file(pid, "auth_profiles.json"))
                    .and_then(|raw| {
                        let val: Value = serde_json::from_str(raw.trim()).ok()?;
                        let entries = holmes_runtime::normalize_vault_profiles_json(&val).ok()?;
                        let proj = holmes_runtime::build_redacted_projection_array(&entries);
                        serde_json::to_string_pretty(&proj).ok()
                    })
            });

        let cache_hit_pct =
            round_pct_1dp(stats.total_cached_input_tokens, stats.total_input_tokens);
        let read_only_turn_pct = round_pct_1dp(stats.read_only_turns, stats.llm_calls);

        json!({
            "exists": exists,
            "llm_calls": stats.llm_calls,
            "llm_errors": stats.llm_errors,
            "read_only_turns": stats.read_only_turns,
            "read_only_turn_pct": read_only_turn_pct,
            "compactions": stats.compactions,
            "tool_calls": stats.tool_calls,
            "tool_errors": stats.tool_errors,
            "policy_denials": stats.policy_denials,
            "folded_outputs": stats.folded_outputs,
            "total_input_tokens": stats.total_input_tokens,
            "total_output_tokens": stats.total_output_tokens,
            "total_cached_input_tokens": stats.total_cached_input_tokens,
            "cache_hit_pct": cache_hit_pct,
            "by_actor": actors,
            "recent": recent,
            "recon_state": recon_state,
            "auth_profiles": auth_profiles,
        })
    })
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok(Json(payload))
}

#[derive(Deserialize)]
struct ShellReq {
    command: String,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default = "default_shell_to")]
    timeout_secs: u64,
}

fn default_shell_to() -> u64 {
    60
}

async fn run_shell(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<ShellReq>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let resp = broker
        .exec_shell(
            ActorRole::Operator,
            "operator",
            ShellExecRequest {
                command: req.command,
                args: req.args,
                cwd: req.cwd,
                env: BTreeMap::new(),
                stdin: None,
                timeout_secs: req.timeout_secs,
                action_class: RiskActionClass::LocalAnalysis,
                target: None,
                intent_id: None,
                session_slot: None,
            },
        )
        .await
        .map_err(|e| api_err(StatusCode::CONFLICT, e.to_string()))?;
    Ok(Json(serde_json::to_value(resp).unwrap_or(Value::Null)))
}

#[derive(Deserialize)]
struct HttpReplayReq {
    method: String,
    url: String,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    follow_redirects: bool,
}

async fn run_http_replay(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<HttpReplayReq>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let resp = broker
        .http_request(
            ActorRole::Operator,
            "operator",
            HttpProbeRequest {
                method: req.method,
                url: req.url,
                headers: req.headers,
                body: req.body,
                timeout_secs: Some(30),
                follow_redirects: req.follow_redirects,
                // The operator may have pasted any credential: never pretend it was anonymous.
                auth_role: Some("operator".into()),
                intent_id: None,
                session_slot: None,
            },
        )
        .await
        .map_err(|e| api_err(StatusCode::CONFLICT, e.to_string()))?;
    Ok(Json(serde_json::to_value(resp).unwrap_or(Value::Null)))
}

// ---------------------------------------------------------------------------
// AI Mission Lifecycle, Chat/Steering, Hints, Controls & Approvals
// ---------------------------------------------------------------------------

#[derive(Deserialize, Default)]
struct StartMissionReq {
    provider_id: Option<String>,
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

async fn start_mission(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<StartMissionReq>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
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

    // Auto-resume a Paused/Stopped Case when Operator explicitly clicks Start Mission!
    if let Ok(st_pre) = broker.store().read_arc() {
        if st_pre.operational_state == holmes_kernel::CaseOperationalState::Paused {
            let _ = broker.store().append_latest(
                ActorRole::Operator,
                "operator",
                Event::CaseResumed {
                    reason: "Auto-resumed on Start Mission".into(),
                },
            );
        } else if st_pre.operational_state == holmes_kernel::CaseOperationalState::Stopped {
            let _ = broker.store().append_latest(
                ActorRole::Operator,
                "operator",
                Event::CaseReopened {
                    reason: "Auto-reopened on Start Mission".into(),
                },
            );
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
    Ok(Json(json!({ "started": true })))
}

async fn stop_mission(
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
struct ChatReq {
    content: String,
    #[serde(default)]
    steering: bool,
}

async fn post_chat(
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
    // "不要碰 /sso/sendSms" becomes a hard deny rule now, not at the next Lead turn.
    holmes_agent::enforce_hygiene_and_operator_bans_on_open_queue(&broker);
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
struct HintReq {
    target: Option<String>,
    content: String,
}

async fn post_hint(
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
struct ControlReq {
    action: String,
    reason: String,
}

async fn control_case(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<ControlReq>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let is_pause = req.action == "pause";
    let is_stop = req.action == "stop";
    let is_resume = matches!(req.action.as_str(), "resume" | "reopen");
    let ev = match req.action.as_str() {
        "pause" => Event::CasePaused { reason: req.reason },
        "resume" => Event::CaseResumed { reason: req.reason },
        "stop" => Event::CaseStopped { reason: req.reason },
        "reopen" => Event::CaseReopened { reason: req.reason },
        other => {
            return Err(api_err(
                StatusCode::BAD_REQUEST,
                format!("unknown action '{other}'"),
            ));
        }
    };
    if is_pause {
        broker.abort_proxy_connections().await;
    }
    if is_stop {
        broker.approvals().cancel_all();
        broker.shutdown_browser().await;
        broker.shutdown_proxy().await;
        let _ = holmes_runtime::DockerSandbox::cleanup_case_containers(&id).await;
    }
    let updated = broker
        .store()
        .append_latest(ActorRole::Operator, "operator", ev)
        .map_err(|e| api_err(StatusCode::CONFLICT, e.to_string()))?;
    let _ = broker.events().send(RuntimeEvent::CaseUpdated {
        case_id: updated.case_id.clone(),
        revision: updated.revision,
    });
    if is_resume {
        let handle = {
            let guard = state.live_cases.lock().await;
            guard.get(&id).and_then(|l| l.mission.clone())
        };
        if let Some(h) = handle.filter(|m| !m.is_stopped()) {
            h.notify_resumed().await;
        }
    }
    Ok(Json(json!({ "revision": updated.revision })))
}

/// Operator: ban an endpoint path for every actor (Risk Gate #1 hard deny).
#[derive(Deserialize)]
struct AddBanReq {
    /// Absolute path such as `/sso/sendSms` (also covers `/sso/sendSms/...`); `/admin*` bans a prefix.
    path_pattern: String,
    /// Optional exact host; omit to ban the path on every host.
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    reason: String,
}

/// Read the latest revision and apply a policy edit, retrying on CAS conflicts.
async fn edit_policy_with_retry<F>(
    broker: &holmes_runtime::RuntimeBroker,
    edit: F,
) -> std::result::Result<Arc<holmes_kernel::CaseState>, holmes_kernel::Error>
where
    F: Fn(u64) -> std::result::Result<Arc<holmes_kernel::CaseState>, holmes_kernel::Error>,
{
    let mut last = None;
    for _ in 0..6 {
        let Ok(state) = broker.store().read_arc() else {
            break;
        };
        match edit(state.revision) {
            Ok(updated) => return Ok(updated),
            Err(err @ holmes_kernel::Error::Conflict { .. }) => last = Some(err),
            Err(err) => return Err(err),
        }
    }
    Err(last.unwrap_or_else(|| holmes_kernel::Error::Denied("case is unreadable".into())))
}

async fn add_case_ban(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<AddBanReq>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let raw = req.path_pattern.trim();
    if !raw.starts_with('/') {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "path_pattern must be an absolute path such as /sso/sendSms",
        ));
    }
    let rule = normalize_deny_rule(DenyRule {
        id: String::new(),
        label: String::new(),
        host: req.host.filter(|h| !h.trim().is_empty()),
        path_pattern: raw.to_string(),
        reason: if req.reason.trim().is_empty() {
            "Operator ban issued from the console".to_string()
        } else {
            req.reason.trim().to_string()
        },
        source: "api".into(),
        created_at_ms: now_ms(),
        active: true,
    });
    let label = match &rule.host {
        Some(h) => format!("{h}{}", rule.path_pattern),
        None => rule.path_pattern.clone(),
    };
    let slug = sanitize_slug(&label);
    let rule = DenyRule {
        id: format!("ban-{}", if slug.is_empty() { "all" } else { &slug }),
        label,
        ..rule
    };
    let rule_for_closure = rule.clone();
    let updated = edit_policy_with_retry(&broker, |rev| {
        broker.store().add_deny_rule(rev, rule_for_closure.clone())
    })
    .await
    .map_err(|e| api_err(StatusCode::CONFLICT, e.to_string()))?;
    // Take effect immediately for queued work AND already-open EgressProxy CONNECT tunnels (#70.1)!
    broker.abort_proxy_for_ban(&rule).await;
    holmes_agent::enforce_hygiene_and_operator_bans_on_open_queue(&broker);
    let _ = broker.events().send(RuntimeEvent::CaseUpdated {
        case_id: updated.case_id.clone(),
        revision: updated.revision,
    });
    Ok(Json(json!({ "revision": updated.revision, "rule": rule })))
}

/// Operator: lift a ban. The rule stays on the policy as inactive history.
async fn lift_case_ban(
    State(state): State<AppState>,
    Path((id, rule_id)): Path<(String, String)>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let rid = rule_id.clone();
    let updated = edit_policy_with_retry(&broker, |rev| broker.store().lift_deny_rule(rev, &rid))
        .await
        .map_err(|e| api_err(StatusCode::CONFLICT, e.to_string()))?;
    let _ = broker.events().send(RuntimeEvent::CaseUpdated {
        case_id: updated.case_id.clone(),
        revision: updated.revision,
    });
    Ok(Json(json!({ "revision": updated.revision })))
}

fn core_policy_fields_match(a: &BoundaryPolicy, b: &BoundaryPolicy) -> bool {
    let mut ca = a.clone();
    let mut cb = b.clone();
    ca.deny_rules.clear();
    cb.deny_rules.clear();
    ca.approved_patterns.clear();
    cb.approved_patterns.clear();
    serde_json::to_value(&ca).ok() == serde_json::to_value(&cb).ok()
}

#[derive(Deserialize)]
struct PatchPolicyReq {
    expected_revision: Option<u64>,
    policy: BoundaryPolicy,
    #[serde(default = "default_policy_update_reason")]
    reason: String,
    #[serde(default)]
    replace_approved_patterns: bool,
    #[serde(default)]
    base_policy: Option<BoundaryPolicy>,
}

fn default_policy_update_reason() -> String {
    "Update Case policy".into()
}

async fn patch_policy(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(raw): Json<Value>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let req: PatchPolicyReq = if raw.get("policy").is_some() {
        serde_json::from_value(raw).map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?
    } else {
        let policy: BoundaryPolicy = serde_json::from_value(raw)
            .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
        PatchPolicyReq {
            expected_revision: None,
            policy,
            reason: default_policy_update_reason(),
            replace_approved_patterns: false,
            base_policy: None,
        }
    };
    let latest_initial = broker
        .store()
        .read_arc()
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let expected_revision = req.expected_revision.unwrap_or(latest_initial.revision);
    let had_proxy = latest_initial.policy.normalized_upstream_proxy().is_some();

    // Retry on concurrent revision conflicts ONLY when concurrent events touched non-core fields
    // (e.g. chat/API bans or interactive approvals); if another operator modified core policy
    // settings (rate limit, sandbox, upstream proxy) relative to `base_policy`, return 409 (#72)!
    let req_policy_raw = req.policy;
    let req_baseline_raw = req.base_policy;
    let mut base_policy = req_policy_raw.clone();
    base_policy.restore_masked_proxy_secrets_from(&latest_initial.policy);
    if base_policy.upstream_proxy_config.as_ref().is_some_and(|c| {
        c.enabled
            && (c.password.as_deref() == Some("***")
                || c.custom_auth_header.as_deref() == Some("***"))
    }) {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "代理认证密钥不能为脱敏占位符 '***'，请输入真实密码或认证头后再保存。",
        ));
    }
    let mut baseline = req_baseline_raw.clone();
    if let Some(ref mut orig) = baseline {
        orig.restore_masked_proxy_secrets_from(&latest_initial.policy);
    }
    let reason = req.reason;
    let replace_patterns = req.replace_approved_patterns;
    if let Some(ref orig) = baseline
        && !core_policy_fields_match(&latest_initial.policy, orig)
        && !core_policy_fields_match(&latest_initial.policy, &base_policy)
    {
        return Err(api_err(
            StatusCode::CONFLICT,
            "Policy settings were modified concurrently by another operator; refresh before saving.",
        ));
    }
    let updated = match broker.store().update_policy(
        expected_revision,
        base_policy.clone(),
        reason.clone(),
    ) {
        Ok(st) => st,
        Err(holmes_kernel::Error::Conflict { .. }) => {
            if let Ok(latest) = broker.store().read_arc() {
                let mut retry_orig = req_baseline_raw.clone();
                if let Some(ref mut orig) = retry_orig {
                    orig.restore_masked_proxy_secrets_from(&latest.policy);
                }
                let mut retry_target = req_policy_raw.clone();
                retry_target.restore_masked_proxy_secrets_from(&latest.policy);
                if let Some(ref orig) = retry_orig
                    && !core_policy_fields_match(&latest.policy, orig)
                    && !core_policy_fields_match(&latest.policy, &retry_target)
                {
                    return Err(api_err(
                        StatusCode::CONFLICT,
                        "Policy settings were modified concurrently by another operator; refresh before saving.",
                    ));
                }
            }
            edit_policy_with_retry(&broker, |rev| {
                let latest = broker.store().read_arc()?;
                let mut merged = req_policy_raw.clone();
                merged.restore_masked_proxy_secrets_from(&latest.policy);
                for live_rule in &latest.policy.deny_rules {
                    if let Some(pos) = merged.deny_rules.iter().position(|r| r.id == live_rule.id) {
                        // Preserve newly added active status if timestamps show live_rule is newer.
                        if live_rule.created_at_ms > merged.deny_rules[pos].created_at_ms {
                            merged.deny_rules[pos] = live_rule.clone();
                        }
                    } else {
                        merged.deny_rules.push(live_rule.clone());
                    }
                }
                if !replace_patterns {
                    for pat in &latest.policy.approved_patterns {
                        if holmes_kernel::model::is_valid_http_approval_pattern(pat) {
                            merged.approved_patterns.insert(pat.clone());
                        }
                    }
                }
                broker.store().update_policy(rev, merged, reason.clone())
            })
            .await
            .map_err(|e| api_err(StatusCode::CONFLICT, e.to_string()))?
        }
        Err(other) => return Err(api_err(StatusCode::BAD_REQUEST, other.to_string())),
    };
    broker.refresh_upstream_proxy_cache().await;
    if !had_proxy
        && let Some(up_masked) = updated.policy.masked_upstream_proxy_display()
        && let Some(first_target) = updated.targets.keys().next().cloned()
        && let Ok(art) = broker.store().store_artifact(
            ActorRole::Operator,
            "operator",
            "application/json",
            format!("Upstream proxy receipt: {up_masked}"),
            serde_json::to_string_pretty(&json!({
                "upstream_proxy": up_masked,
                "configured_by": "operator",
            }))
            .unwrap_or_default()
            .as_bytes(),
        )
    {
        let _ = broker.store().record_primitive(
            ActorRole::Operator,
            "operator",
            holmes_kernel::Primitive {
                id: "prim-upstream-proxy-vantage".into(),
                kind: "authorized_network_vantage".into(),
                target: first_target,
                summary: format!("Operator configured upstream proxy {up_masked}"),
                conditions: Vec::new(),
                artifact_hashes: [art.hash].into(),
                reusable_tool_id: None,
                verified: true,
                recorded_at_revision: 0,
                ..holmes_kernel::Primitive::default()
            },
        );
        // Automatically trigger independent verification for any existing Candidate findings!
        let pending_fids: Vec<String> = updated
            .findings
            .values()
            .filter(|f| f.status == holmes_kernel::FindingStatus::Candidate)
            .map(|f| f.id.clone())
            .collect();
        for fid in pending_fids {
            let broker_bg = broker.clone();
            tokio::spawn(async move {
                let vid = format!("verifier-{}", &Uuid::new_v4().simple().to_string()[..10]);
                let _ = broker_bg.run_verification(&vid, None, &fid).await;
            });
        }
    }
    let auto_approved_count = if updated.policy.ignore_risk_approvals {
        broker.approve_all_pending("Auto-approved: operator enabled Ignore Risk mode")
    } else {
        0
    };
    let final_revision = broker
        .store()
        .read_arc()
        .map(|s| s.revision)
        .unwrap_or(updated.revision);
    let _ = broker.events().send(RuntimeEvent::CaseUpdated {
        case_id: updated.case_id.clone(),
        revision: final_revision,
    });
    Ok(Json(json!({
        "revision": final_revision,
        "auto_approved_count": auto_approved_count
    })))
}

#[derive(Deserialize)]
struct PostTargetsReq {
    #[serde(default)]
    expected_revision: u64,
    #[serde(default)]
    add: Vec<TargetSpec>,
    #[serde(default)]
    remove_keys: Vec<String>,
    reason: String,
}

async fn post_targets(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<PostTargetsReq>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let _ = req.expected_revision;
    let add = if req.add.is_empty() {
        req.add
    } else {
        holmes_kernel::expand_target_specs(req.add)
            .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?
    };
    let updated = broker
        .store()
        .update_targets_latest(add, req.remove_keys, req.reason)
        .map_err(|e| api_err(StatusCode::CONFLICT, e.to_string()))?;
    let _ = broker.events().send(RuntimeEvent::CaseUpdated {
        case_id: updated.case_id.clone(),
        revision: updated.revision,
    });
    Ok(Json(json!({ "revision": updated.revision })))
}

#[derive(Deserialize)]
struct UpsertGoalReq {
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

async fn upsert_case_goal(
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

#[derive(Deserialize)]
struct DecideAssetReq {
    #[serde(default)]
    expected_revision: u64,
    approve: bool,
    reason: String,
}

async fn decide_discovered_asset(
    State(state): State<AppState>,
    Path((id, asset_id)): Path<(String, String)>,
    Json(req): Json<DecideAssetReq>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let _ = req.expected_revision;
    let updated = broker
        .store()
        .decide_discovered_asset_latest(&asset_id, req.approve, req.reason)
        .map_err(|e| api_err(StatusCode::CONFLICT, e.to_string()))?;
    if req.approve
        && let Some(asset) = updated.discovered_assets.get(&asset_id)
    {
        seed_manual_asset_explore_intent(
            broker.store(),
            &asset.target.canonical_key(),
            &asset.source,
        );
    }
    let _ = broker.events().send(RuntimeEvent::CaseUpdated {
        case_id: updated.case_id.clone(),
        revision: updated.revision,
    });
    Ok(Json(json!({ "revision": updated.revision })))
}

fn seed_manual_asset_explore_intent(store: &CaseStore, target_key: &str, source: &str) {
    let Ok(st) = store.read_arc() else {
        return;
    };
    let already_queued = st.intents.values().any(|i| {
        i.target.as_deref() == Some(target_key)
            && matches!(
                i.status,
                holmes_kernel::IntentStatus::Open | holmes_kernel::IntentStatus::Claimed
            )
    });
    if !already_queued {
        let _ = store.upsert_intent(
            ActorRole::Operator,
            "operator",
            holmes_kernel::Intent {
                id: format!("int-osint-{}", &Uuid::new_v4().simple().to_string()[..8]),
                title: format!("Probe operator-approved asset {target_key}"),
                description: format!(
                    "Asset `{target_key}` was approved into Scope (`{source}`). Run `web_surface_probe` / surface triage, map exposed APIs & auth boundaries, and append concise findings to `RECON_STATE.md`."
                ),
                kind: holmes_kernel::IntentKind::Explore,
                target: Some(target_key.to_string()),
                priority: 72,
                status: holmes_kernel::IntentStatus::Open,
                ..holmes_kernel::Intent::default()
            },
        );
    }
}

#[derive(Deserialize)]
struct ResolveApprovalReq {
    expected_revision: u64,
    decision: ApprovalDecision,
    #[serde(default)]
    operator_note: Option<String>,
}

async fn resolve_approval(
    State(state): State<AppState>,
    Path((id, req_id)): Path<(String, String)>,
    Json(req): Json<ResolveApprovalReq>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let updated = broker
        .resolve_approval(
            req.expected_revision,
            &req_id,
            req.decision,
            req.operator_note,
        )
        .map_err(|e| api_err(StatusCode::CONFLICT, e.to_string()))?;
    Ok(Json(json!({ "revision": updated.revision })))
}

// ---------------------------------------------------------------------------
// Truth Gate #2: Verify, Sign, Export & Cross-Case Findings
// ---------------------------------------------------------------------------

#[derive(Deserialize, Default)]
struct CurateFindingsReq {
    #[serde(default)]
    provider_id: Option<String>,
    #[serde(default)]
    focus: Option<String>,
    #[serde(default = "default_async_true")]
    async_mode: bool,
}

fn default_async_true() -> bool {
    true
}

async fn curate_case_findings(
    State(state): State<AppState>,
    Path(id): Path<String>,
    body: Option<Json<CurateFindingsReq>>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let req = body.map(|Json(r)| r).unwrap_or_default();
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let prov_cfg = {
        let list = state.providers.lock().await;
        match &req.provider_id {
            Some(pid) => list.iter().find(|p| &p.id == pid).cloned(),
            None => list.first().cloned(),
        }
    }
    .ok_or_else(|| {
        api_err(
            StatusCode::BAD_REQUEST,
            "No LLM provider configured; add one in System -> LLM Providers first",
        )
    })?;
    let provider =
        build_provider(&prov_cfg).map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    let model = prov_cfg.default_model.clone();
    let fast_fallback = prov_cfg
        .fast_model
        .as_deref()
        .map(str::trim)
        .filter(|fm| !fm.is_empty() && *fm != model)
        .map(|fm| (Arc::clone(&provider), fm.to_string()));
    let ver_label = Some(prov_cfg.default_model);

    if req.async_mode {
        if !holmes_agent::try_claim_curator_job(
            &id,
            "已进入 VIP 优先通道，正在启动漏洞编审官 Curator…",
        ) {
            return Ok(Json(json!({
                "dispatched": false,
                "already_running": true,
                "actor": "curator-1",
                "curator_status": holmes_agent::get_curator_status(&id),
            })));
        }
        if let Ok(st) = broker.store().read_arc() {
            let _ = broker.events().send(RuntimeEvent::CaseUpdated {
                case_id: st.case_id.clone(),
                revision: st.revision,
            });
        }
        let focus = req.focus.clone();
        tokio::spawn(async move {
            if let Err(err) = holmes_agent::run_curator_pass_tracked(
                broker.clone(),
                provider,
                model,
                fast_fallback,
                ver_label,
                focus,
                true,
            )
            .await
            {
                let msg = holmes_kernel::ChatMessage {
                    id: format!("msg-{}", &Uuid::new_v4().simple().to_string()[..12]),
                    role: ChatRole::System,
                    content: format!("⚠ Curator error: {err}"),
                    steering: false,
                    timestamp_ms: now_ms(),
                    artifact_hashes: BTreeSet::new(),
                };
                if let Ok(st) =
                    broker
                        .store()
                        .record_chat(ActorRole::Runtime, "curator-runner", msg.clone())
                {
                    let _ = broker.events().send(RuntimeEvent::ChatMessage {
                        case_id: st.case_id.clone(),
                        message: msg,
                    });
                }
            }
        });
        return Ok(Json(json!({
            "dispatched": true,
            "already_running": false,
            "actor": "curator-1",
            "curator_status": holmes_agent::get_curator_status(&id),
        })));
    }

    let summary = holmes_agent::run_curator_pass_tracked(
        broker,
        provider,
        model,
        fast_fallback,
        ver_label,
        req.focus,
        false,
    )
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(serde_json::to_value(summary).unwrap_or(Value::Null)))
}

async fn verify_finding(
    State(state): State<AppState>,
    Path((id, fid)): Path<(String, String)>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let verifier_id = format!("verifier-{}", &Uuid::new_v4().simple().to_string()[..10]);
    let receipt = broker
        .run_verification(&verifier_id, None, &fid)
        .await
        .map_err(|e| api_err(StatusCode::CONFLICT, e.to_string()))?;
    Ok(Json(serde_json::to_value(receipt).unwrap_or(Value::Null)))
}

#[derive(Deserialize)]
struct SignFindingReq {
    #[serde(default)]
    expected_revision: u64,
    approved: bool,
    reason: String,
}

fn truncate_utf8_bytes(raw: &str, max_bytes: usize) -> String {
    if raw.len() <= max_bytes {
        return raw.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    raw[..end].to_string()
}

fn anonymize_url_path_template(raw_url_or_target: &str) -> String {
    let trimmed = raw_url_or_target
        .trim()
        .strip_prefix("origin:")
        .unwrap_or(raw_url_or_target.trim());
    let path = if let Ok(u) = url::Url::parse(trimmed) {
        u.path().to_string()
    } else if trimmed.starts_with('/') {
        trimmed
            .split_whitespace()
            .next()
            .unwrap_or(trimmed)
            .split('?')
            .next()
            .unwrap_or(trimmed)
            .to_string()
    } else if let Some(extracted) = trimmed.split_whitespace().find_map(|tok| {
        let clean = tok.trim_matches(|c: char| {
            matches!(
                c,
                '(' | ')' | '[' | ']' | '<' | '>' | '"' | '\'' | '`' | ',' | ';'
            )
        });
        if clean.starts_with("http://") || clean.starts_with("https://") {
            url::Url::parse(clean).ok().map(|u| u.path().to_string())
        } else if clean.starts_with('/') && clean.len() > 1 {
            Some(clean.split('?').next().unwrap_or(clean).to_string())
        } else {
            None
        }
    }) {
        extracted
    } else {
        return "<target-endpoint>".into();
    };
    let segments: Vec<String> = path
        .split('/')
        .map(|seg| {
            if seg.is_empty() {
                String::new()
            } else if seg.bytes().all(|b| b.is_ascii_digit())
                || (seg.len() >= 16 && seg.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-'))
            {
                "{id}".to_string()
            } else {
                seg.to_string()
            }
        })
        .collect();
    let joined = segments.join("/");
    if joined.is_empty() {
        "/".into()
    } else {
        joined
    }
}

fn mp_email_regex() -> &'static regex::Regex {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(r"(?i)\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b")
            .expect("valid mp_email_regex")
    })
}

fn mp_phone_regex() -> &'static regex::Regex {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(r"(?:\+?86[-\s]?)?1[3-9]\d{9}\b").expect("valid mp_phone_regex")
    })
}

fn scrub_mind_palace_text(
    case_state: &holmes_kernel::CaseState,
    finding_target: &str,
    raw: &str,
) -> String {
    let mut out = report::redact_inline_credentials_in_text(raw);
    out = mp_email_regex()
        .replace_all(&out, "<redacted-email>")
        .into_owned();
    out = mp_phone_regex()
        .replace_all(&out, "<redacted-phone>")
        .into_owned();
    let mut sensitive_terms: Vec<(String, &'static str)> = Vec::new();
    let mut wildcard_roots: Vec<String> = Vec::new();
    let collect_url_terms = |u_str: &str, terms: &mut Vec<(String, &'static str)>| {
        let clean = u_str.trim().strip_prefix("origin:").unwrap_or(u_str.trim());
        if let Ok(u) = url::Url::parse(clean) {
            let origin = u.origin().ascii_serialization();
            if origin != "null" && origin.len() >= 4 {
                terms.push((origin, "<target-origin>"));
            }
            if let Some(h) = u.host_str()
                && h.len() >= 3
            {
                terms.push((h.to_string(), "<target-host>"));
            }
        }
    };
    static IPV4_RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let ipv4_re = IPV4_RE.get_or_init(|| {
        regex::Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").expect("valid ipv4 regex")
    });
    collect_url_terms(finding_target, &mut sensitive_terms);
    for t in case_state.targets.values() {
        match t {
            TargetSpec::WebOrigin { origin, .. } => collect_url_terms(origin, &mut sensitive_terms),
            TargetSpec::DomainWildcard { pattern, .. } => {
                let dom = pattern.trim().trim_start_matches("*.");
                if dom.len() >= 3 {
                    wildcard_roots.push(dom.to_ascii_lowercase());
                    sensitive_terms.push((pattern.trim().to_string(), "<target-wildcard>"));
                    sensitive_terms.push((dom.to_string(), "<target-domain>"));
                }
            }
            TargetSpec::HostPort { host, .. } => {
                if host.trim().len() >= 3 {
                    sensitive_terms.push((host.trim().to_string(), "<target-host>"));
                }
            }
            TargetSpec::Organization { name, aliases, .. } => {
                if name.trim().len() >= 2 {
                    sensitive_terms.push((name.trim().to_string(), "<target-org>"));
                }
                for al in aliases {
                    if al.trim().len() >= 2 {
                        sensitive_terms.push((al.trim().to_string(), "<target-org>"));
                    }
                }
            }
            TargetSpec::Cidr { .. } => {
                // Scrub any IPv4 literal matching this CIDR target (`#80.4`)!
                out = ipv4_re
                    .replace_all(&out, |caps: &regex::Captures<'_>| {
                        let cand = &caps[0];
                        if t.matches_network(cand, None) {
                            "<target-ip>".to_string()
                        } else {
                            cand.to_string()
                        }
                    })
                    .into_owned();
            }
            _ => {}
        }
    }
    // Scrub full subdomains matching `*.root` (`sub1.sub2.root` -> `<target-domain>`) so subdomain labels
    // never leak into Mind Palace (#72)!
    for root in &wildcard_roots {
        let pat = format!(r"(?i)\b(?:[a-z0-9-]+\.)+{}\b", regex::escape(root));
        if let Ok(re) = regex::Regex::new(&pat) {
            out = re.replace_all(&out, "<target-domain>").into_owned();
        }
    }
    // Also scrub any generic `http(s)://<host>[:port]` hostnames (case-insensitive scheme, `#80.4`),
    // advancing strictly along UTF-8 char boundaries so `https://目标站` or trailing `https://` NEVER panics (#61)!
    for scheme_lc in ["https://", "http://"] {
        let mut idx = 0usize;
        while idx < out.len() {
            let Some(rel) = out[idx..].to_ascii_lowercase().find(scheme_lc) else {
                break;
            };
            let h_start = idx + rel + scheme_lc.len();
            if h_start >= out.len() {
                break;
            }
            let rest = &out[h_start..];
            let h_len = rest
                .bytes()
                .take_while(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']')
                })
                .count();
            if h_len > 0 && &rest[..h_len] != "<target-host>" {
                out.replace_range(h_start..h_start + h_len, "<target-host>");
                idx = h_start + "<target-host>".len();
            } else if h_len > 0 {
                idx = h_start + h_len;
            } else {
                let next_char_len = rest.chars().next().map(char::len_utf8).unwrap_or(1);
                idx = h_start + next_char_len;
            }
        }
    }
    sensitive_terms.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
    for (needle, placeholder) in sensitive_terms {
        if needle.is_empty() {
            continue;
        }
        // Case-insensitive replacement on ASCII hostnames; exact replacement on non-ASCII org names.
        if needle.is_ascii() {
            let needle_lc = needle.to_ascii_lowercase();
            let mut cursor = 0usize;
            while cursor <= out.len() {
                let hay_lc = out[cursor..].to_ascii_lowercase();
                let Some(pos) = hay_lc.find(&needle_lc) else {
                    break;
                };
                let abs = cursor + pos;
                let end = abs + needle.len();
                if out.is_char_boundary(abs) && out.is_char_boundary(end) {
                    out.replace_range(abs..end, placeholder);
                    cursor = abs + placeholder.len();
                } else {
                    break;
                }
            }
        } else {
            out = out.replace(&needle, placeholder);
        }
    }
    if out.trim().is_empty() {
        "desensitized pattern".into()
    } else {
        out
    }
}

fn distill_desensitized_verification_hint(
    spec: &holmes_kernel::VerificationSpec,
    case_state: &holmes_kernel::CaseState,
    finding_target: &str,
) -> String {
    match spec {
        holmes_kernel::VerificationSpec::HttpReplay {
            method,
            url,
            expect_status,
            negative_control_url,
            ..
        } => {
            let path_tmpl = anonymize_url_path_template(url);
            let neg = if negative_control_url.is_some() {
                "; includes negative control replay"
            } else {
                ""
            };
            format!(
                "http_replay {} <target-origin>{} -> expect HTTP {:?}{} (credentials & body omitted)",
                method.to_ascii_uppercase(),
                path_tmpl,
                expect_status,
                neg
            )
        }
        holmes_kernel::VerificationSpec::HttpSequence { steps } => {
            let summary_steps: Vec<String> = steps
                .iter()
                .map(|s| {
                    let clean_u = holmes_kernel::sanitize_sequence_template_url(&s.url);
                    let path_tmpl = anonymize_url_path_template(&clean_u);
                    format!(
                        "{} <target-origin>{} -> {:?}",
                        s.method.to_ascii_uppercase(),
                        path_tmpl,
                        s.expect_status
                    )
                })
                .collect();
            format!(
                "http_sequence [{}] (credentials & bodies omitted)",
                summary_steps.join(" ; ")
            )
        }
        holmes_kernel::VerificationSpec::CommandPoC {
            command,
            expect_exit_code,
            ..
        } => {
            let safe_cmd = scrub_mind_palace_text(case_state, finding_target, command);
            format!(
                "command_poc `{safe_cmd}` -> expect exit {:?} (arguments & credentials omitted)",
                expect_exit_code
            )
        }
        holmes_kernel::VerificationSpec::BrowserCheck { start_url, .. } => {
            let path_tmpl = anonymize_url_path_template(start_url);
            format!("browser_check on <target-origin>{path_tmpl} (steps & session omitted)")
        }
        holmes_kernel::VerificationSpec::StaticCodeProof {
            file_path,
            start_line,
            end_line,
            ..
        } => format!("static_code_proof {file_path}:{start_line}-{end_line}"),
        holmes_kernel::VerificationSpec::CrashTrace {
            binary_target_id, ..
        } => format!("crash_trace on binary `{binary_target_id}`"),
    }
}

async fn sign_finding(
    State(state): State<AppState>,
    Path((id, fid)): Path<(String, String)>,
    Json(req): Json<SignFindingReq>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let _ = req.expected_revision;

    // Pre-build desensitized Mind Palace card BEFORE appending `FindingSigned` so any unexpected
    // error happens prior to ledger commit instead of stranding a Signed finding (#61)!
    let pre_card_and_acl: Option<(EpisodicCard, BTreeSet<String>)> = if req.approved
        && let Ok(pre_state) = broker.store().read_arc()
        && let Some(finding) = pre_state.findings.get(&fid)
    {
        let slug = |s: &str| -> String {
            s.chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() {
                        c.to_ascii_lowercase()
                    } else {
                        '-'
                    }
                })
                .take(24)
                .collect()
        };
        let card_id = format!("card-{}-{}", slug(&pre_state.case_id), slug(&finding.id));
        let mut tags = BTreeSet::new();
        tags.insert(format!("{:?}", finding.class).to_ascii_lowercase());
        if let Some(ref cwe) = finding.cwe {
            tags.insert(cwe.to_ascii_lowercase());
        }
        let safe_title = truncate_utf8_bytes(
            &scrub_mind_palace_text(&pre_state, &finding.target, &finding.title),
            240,
        );
        let safe_mech = truncate_utf8_bytes(
            &scrub_mind_palace_text(&pre_state, &finding.target, &finding.summary),
            3800,
        );
        let safe_inv = truncate_utf8_bytes(
            &scrub_mind_palace_text(&pre_state, &finding.target, &finding.impact),
            480,
        );
        let safe_ver_hint = truncate_utf8_bytes(
            &distill_desensitized_verification_hint(
                &finding.verification,
                &pre_state,
                &finding.target,
            ),
            3800,
        );
        let safe_signal = anonymize_url_path_template(&finding.target);
        let mut signals = vec![safe_signal];
        for inst in finding
            .instances
            .iter()
            .filter(|i| i.status == holmes_kernel::InstanceVerificationStatus::Verified)
            .take(7)
        {
            let tmpl = anonymize_url_path_template(&inst.location);
            if !tmpl.is_empty() && !signals.contains(&tmpl) {
                signals.push(tmpl);
            }
        }

        let mut allowed_cases = BTreeSet::new();
        allowed_cases.insert(pre_state.case_id.clone());
        if let Some(ref pid) = pre_state.program_id {
            if let Ok(prog) = state.program_store().load(pid) {
                for sc in prog.source_cases {
                    allowed_cases.insert(sc);
                }
            }
            for (cid, dir) in state.list_case_dirs() {
                if CaseStore::new(dir)
                    .read_arc()
                    .ok()
                    .is_some_and(|s| s.program_id.as_deref() == Some(pid.as_str()))
                {
                    allowed_cases.insert(cid);
                }
            }
        }
        Some((
            EpisodicCard {
                id: card_id,
                title: safe_title,
                class: finding.class,
                mechanism: safe_mech,
                invariant_pattern: safe_inv,
                signals,
                verification_hint: safe_ver_hint,
                tags,
                source_case_id: pre_state.case_id.clone(),
                published_at_ms: now_ms(),
            },
            allowed_cases,
        ))
    } else {
        None
    };

    let updated = broker
        .store()
        .sign_finding_latest(&fid, req.approved, req.reason)
        .map_err(|e| api_err(StatusCode::CONFLICT, e.to_string()))?;

    let mut mp_published = false;
    let mut mp_warning: Option<String> = None;
    if let Some((card, allowed_cases)) = pre_card_and_acl {
        let mp = MindPalaceStore::new(state.mind_palace_dir());
        match mp.publish(MindPalaceKind::EpisodicCard, card, None, allowed_cases, 365) {
            Ok(_) => mp_published = true,
            Err(err) => {
                tracing::warn!(case_id = %updated.case_id, finding_id = %fid, error = %err, "Failed to auto-publish desensitized EpisodicCard on signoff");
                mp_warning = Some(err.to_string());
            }
        }
    }

    let _ = broker.events().send(RuntimeEvent::CaseUpdated {
        case_id: updated.case_id.clone(),
        revision: updated.revision,
    });

    Ok(Json(json!({
        "revision": updated.revision,
        "mind_palace_published": mp_published,
        "mind_palace_warning": mp_warning,
    })))
}

#[derive(Deserialize, Default)]
struct DetachFindingInstanceReq {
    #[serde(default)]
    expected_revision: Option<u64>,
    #[serde(default)]
    new_finding_id: Option<String>,
    #[serde(default)]
    reason: Option<String>,
}

async fn detach_finding_instance(
    State(state): State<AppState>,
    Path((id, fid, inst_id)): Path<(String, String, String)>,
    body: Option<Json<DetachFindingInstanceReq>>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let req = body.map(|Json(r)| r).unwrap_or_default();
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let clean_fid: String = fid
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(64)
        .collect();
    let default_new_id = format!(
        "{}-detached-{}",
        if clean_fid.is_empty() {
            "finding"
        } else {
            &clean_fid
        },
        &Uuid::new_v4().simple().to_string()[..6]
    );
    let new_finding_id = req
        .new_finding_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or(default_new_id);
    let reason = req
        .reason
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("Detached instance `{inst_id}` from `{fid}` by Operator"));

    let updated = broker
        .store()
        .detach_finding_instance(
            req.expected_revision,
            ActorRole::Operator,
            "operator",
            &fid,
            &inst_id,
            &new_finding_id,
            reason,
        )
        .map_err(|e| api_err(StatusCode::CONFLICT, e.to_string()))?;

    let _ = broker.events().send(RuntimeEvent::CaseUpdated {
        case_id: updated.case_id.clone(),
        revision: updated.revision,
    });
    Ok(Json(json!({
        "revision": updated.revision,
        "finding_id": fid,
        "detached_instance_id": inst_id,
        "new_finding_id": new_finding_id,
    })))
}

async fn verify_finding_instance(
    State(state): State<AppState>,
    Path((id, fid, inst_id)): Path<(String, String, String)>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let cur = broker
        .store()
        .read_arc()
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let finding = cur
        .findings
        .get(&fid)
        .ok_or_else(|| api_err(StatusCode::NOT_FOUND, "finding not found"))?;
    if finding.status == holmes_kernel::FindingStatus::Signed {
        return Err(api_err(
            StatusCode::CONFLICT,
            format!(
                "finding `{fid}` is already Operator-Signed and frozen against instance re-verification"
            ),
        ));
    }
    let verifier_id = format!("verifier-{}", &Uuid::new_v4().simple().to_string()[..10]);
    let receipt = broker
        .run_instance_verification(&verifier_id, None, &fid, &inst_id)
        .await
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(serde_json::to_value(receipt).unwrap_or(Value::Null)))
}

#[derive(Deserialize, Default)]
struct ConfirmFindingAppendReq {
    #[serde(default)]
    reason: Option<String>,
}

async fn confirm_finding_append(
    State(state): State<AppState>,
    Path((id, fid)): Path<(String, String)>,
    body: Option<Json<ConfirmFindingAppendReq>>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let req = body.map(|Json(r)| r).unwrap_or_default();
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let cur = broker
        .store()
        .read_arc()
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let cand = cur
        .findings
        .get(&fid)
        .ok_or_else(|| api_err(StatusCode::NOT_FOUND, "finding not found"))?;
    let Some(ref target_signed_id) = cand.appends_to else {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "finding does not have a pending `appends_to` target",
        ));
    };
    let primary = cur.findings.get(target_signed_id).ok_or_else(|| {
        api_err(
            StatusCode::NOT_FOUND,
            format!("target primary finding `{target_signed_id}` not found"),
        )
    })?;
    if primary.status == holmes_kernel::FindingStatus::Signed
        && cand.status != holmes_kernel::FindingStatus::Verified
    {
        return Err(api_err(
            StatusCode::CONFLICT,
            format!(
                "candidate finding `{fid}` must be independently Verified before appending onto Signed finding `{target_signed_id}`"
            ),
        ));
    }
    let reason = req
        .reason
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            format!("Operator confirmed append into Signed root-cause finding `{target_signed_id}`")
        });
    let patch = holmes_kernel::FindingCurationPatch {
        finding_id: fid.clone(),
        merged_into: Some(target_signed_id.clone()),
        archive_reason: Some(reason),
        ..holmes_kernel::FindingCurationPatch::default()
    };
    let updated = broker
        .store()
        .curate_finding_cas(cur.revision, ActorRole::Operator, "operator", patch)
        .map_err(|e| api_err(StatusCode::CONFLICT, e.to_string()))?;
    let _ = broker.events().send(RuntimeEvent::CaseUpdated {
        case_id: updated.case_id.clone(),
        revision: updated.revision,
    });
    Ok(Json(json!({
        "revision": updated.revision,
        "merged_into": target_signed_id,
    })))
}

#[derive(Deserialize, Default)]
struct ReportParams {
    format: Option<String>,
    include_secrets: Option<String>,
    include_rejected: Option<String>,
}

async fn export_report(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<ReportParams>,
) -> Response {
    let Some(dir) = state.case_dir(&id) else {
        return api_err(StatusCode::NOT_FOUND, "case not found").into_response();
    };
    let store = CaseStore::new(dir);
    let Ok(case_state) = store.read_arc() else {
        return api_err(StatusCode::INTERNAL_SERVER_ERROR, "case unreadable").into_response();
    };
    let opts = report::ReportExportOptions {
        include_secrets: flag_on(&q.include_secrets),
        include_rejected: flag_on(&q.include_rejected),
    };
    match q.format.as_deref().unwrap_or("md") {
        "json" => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
            report::json_report_with_store_and_options(&case_state, Some(&store), opts),
        )
            .into_response(),
        "sarif" => (
            StatusCode::OK,
            [(
                header::CONTENT_TYPE,
                "application/sarif+json; charset=utf-8",
            )],
            report::sarif_report_with_store_and_options(&case_state, Some(&store), opts),
        )
            .into_response(),
        _ => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/markdown; charset=utf-8")],
            report::markdown_report_with_options(&case_state, Some(&store), opts),
        )
            .into_response(),
    }
}

async fn export_program_report(
    State(state): State<AppState>,
    Path(program_id): Path<String>,
    Query(q): Query<ReportParams>,
) -> Response {
    if !valid_case_id(&program_id) {
        return api_err(StatusCode::BAD_REQUEST, "invalid program id").into_response();
    }
    state.sync_programs_and_migrate_orphans();
    let Ok(program) = state.program_store().load(&program_id) else {
        return api_err(StatusCode::NOT_FOUND, "asset program not found").into_response();
    };
    let opts = report::ReportExportOptions {
        include_secrets: flag_on(&q.include_secrets),
        include_rejected: flag_on(&q.include_rejected),
    };
    let mut child_cases: Vec<(holmes_kernel::CaseState, CaseStore)> = Vec::new();
    for (_, dir) in state.list_case_dirs() {
        let st_store = CaseStore::new(dir);
        if let Ok(arc_st) = st_store.read_arc()
            && arc_st.program_id.as_deref() == Some(program_id.as_str())
        {
            child_cases.push(((*arc_st).clone(), st_store));
        }
    }
    match q.format.as_deref().unwrap_or("md") {
        "json" => {
            let body = serde_json::to_string_pretty(&json!({
                "schema": "holmes-v4-program-report",
                "secrets_redacted": !opts.include_secrets,
                "rejected_included": opts.include_rejected,
                "program": program,
                "cases": child_cases.iter().map(|(s, st)| json!({
                    "case_id": s.case_id,
                    "objective": s.objective,
                    "findings": s.findings
                        .values()
                        .filter(|f| opts.include_rejected || f.status != holmes_kernel::FindingStatus::Rejected)
                        .map(|f| report::finding_for_json_export_with_store(f, Some(st), opts.include_secrets))
                        .collect::<Vec<_>>(),
                })).collect::<Vec<_>>(),
            }))
            .unwrap_or_else(|_| "{}".into());
            (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
                body,
            )
                .into_response()
        }
        _ => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/markdown; charset=utf-8")],
            report::program_markdown_report_with_options(&program, &child_cases, opts),
        )
            .into_response(),
    }
}

async fn all_findings(State(state): State<AppState>) -> impl IntoResponse {
    let mut list = Vec::new();
    for (case_id, dir) in state.list_case_dirs() {
        if let Ok(st) = CaseStore::new(dir).read_arc() {
            for finding in st
                .findings
                .values()
                .filter(|f| f.status != holmes_kernel::FindingStatus::Rejected)
            {
                list.push(json!({ "case_id": case_id, "finding": finding }));
            }
        }
    }
    Json(list)
}

// ---------------------------------------------------------------------------
// Live SSE Telemetry Stream
// ---------------------------------------------------------------------------

async fn case_stream(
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

// ---------------------------------------------------------------------------
// Mind Palace & System Settings (Providers + MCP)
// ---------------------------------------------------------------------------

#[derive(Deserialize, Default)]
struct MpQuery {
    text: Option<String>,
    tag: Option<String>,
    case_id: Option<String>,
}

async fn list_mind_palace(
    State(state): State<AppState>,
    Query(q): Query<MpQuery>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let mp = MindPalaceStore::new(state.mind_palace_dir());
    let res = mp
        .search_for_case(
            q.case_id.as_deref().unwrap_or("*"),
            &MindPalaceSearchQuery {
                text: q.text,
                tag: q.tag,
                class: None,
                limit: 100,
            },
        )
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(serde_json::to_value(res).unwrap_or(Value::Null)))
}

#[derive(Deserialize)]
struct PublishMpReq {
    id: String,
    title: String,
    class: FindingClass,
    mechanism: String,
    invariant_pattern: String,
    verification_hint: String,
    #[serde(default)]
    tags: BTreeSet<String>,
    #[serde(default)]
    allowed_case_ids: BTreeSet<String>,
    source_case_id: String,
    #[serde(default)]
    program_id: Option<String>,
    #[serde(default = "default_ttl")]
    ttl_days: u64,
}

fn default_ttl() -> u64 {
    90
}

async fn publish_mind_palace(
    State(state): State<AppState>,
    Json(req): Json<PublishMpReq>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let mp = MindPalaceStore::new(state.mind_palace_dir());
    let src_trimmed = req.source_case_id.trim();
    let is_manual_card =
        src_trimmed.is_empty() || matches!(src_trimmed, "manual" | "operator-manual");
    // Scrub inline credentials and enforce UTF-8 byte bounds so long Chinese findings never 400 (#25.15, #51, #61).
    let card_state = (!is_manual_card)
        .then(|| {
            state
                .case_dir(src_trimmed)
                .and_then(|d| CaseStore::new(d).read_arc().ok())
        })
        .flatten();
    let scrub = |txt: &str| -> String {
        match &card_state {
            Some(st) => scrub_mind_palace_text(st, "", txt),
            None => {
                let r = report::redact_inline_credentials_in_text(txt);
                let r = mp_email_regex().replace_all(&r, "<redacted-email>");
                mp_phone_regex()
                    .replace_all(&r, "<redacted-phone>")
                    .into_owned()
            }
        }
    };
    let mut allowed = req.allowed_case_ids;
    if allowed.is_empty() {
        if let Some(explicit_pid) = req
            .program_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if let Ok(prog) = state.program_store().load(explicit_pid) {
                for sc in prog.source_cases {
                    allowed.insert(sc);
                }
            }
            for (cid, dir) in state.list_case_dirs() {
                if CaseStore::new(dir)
                    .read_arc()
                    .ok()
                    .is_some_and(|s| s.program_id.as_deref() == Some(explicit_pid))
                {
                    allowed.insert(cid);
                }
            }
        } else if !is_manual_card {
            allowed.insert(src_trimmed.to_string());
            if let Some(ref st) = card_state
                && let Some(ref pid) = st.program_id
                && let Ok(prog) = state.program_store().load(pid)
            {
                for sc in prog.source_cases {
                    allowed.insert(sc);
                }
            }
        }
        // Manual cards published from the global Mind Palace console (`"manual"` / `"operator-manual"`)
        // without a `program_id` keep `allowed` empty so all Cases can search them (#67.2)!
    }
    let card = EpisodicCard {
        id: req.id,
        title: truncate_utf8_bytes(&scrub(&req.title), 240),
        class: req.class,
        mechanism: truncate_utf8_bytes(&scrub(&req.mechanism), 3800),
        invariant_pattern: truncate_utf8_bytes(&scrub(&req.invariant_pattern), 480),
        signals: Vec::new(),
        verification_hint: truncate_utf8_bytes(&scrub(&req.verification_hint), 3800),
        tags: req.tags,
        source_case_id: req.source_case_id,
        published_at_ms: now_ms(),
    };
    let hit = mp
        .publish(
            MindPalaceKind::EpisodicCard,
            card,
            None,
            allowed,
            req.ttl_days,
        )
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    if let Ok(programs) = state.program_store().list() {
        let ts = now_ms();
        for prog in &programs {
            let _ = state
                .estate_graph()
                .import_legacy_program_and_palace(prog, Some(&mp), ts);
        }
    }
    Ok(Json(serde_json::to_value(hit).unwrap_or(Value::Null)))
}

async fn revoke_mind_palace(
    State(state): State<AppState>,
    Path(entry_id): Path<String>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let mp = MindPalaceStore::new(state.mind_palace_dir());
    let hit = mp
        .revoke(&entry_id)
        .map_err(|e| api_err(StatusCode::NOT_FOUND, e.to_string()))?;
    if let Ok(programs) = state.program_store().list() {
        let ts = now_ms();
        for prog in &programs {
            let _ = state
                .estate_graph()
                .import_legacy_program_and_palace(prog, Some(&mp), ts);
        }
    }
    Ok(Json(serde_json::to_value(hit).unwrap_or(Value::Null)))
}

async fn list_providers(State(state): State<AppState>) -> impl IntoResponse {
    let masked: Vec<ProviderConfig> = state
        .providers
        .lock()
        .await
        .iter()
        .map(ProviderConfig::masked)
        .collect();
    Json(json!({ "providers": masked }))
}

#[derive(Deserialize, Default)]
struct SaveProviderQuery {
    create: Option<String>,
}

fn normalize_provider_base_url(raw: &str) -> String {
    raw.trim().trim_end_matches('/').to_ascii_lowercase()
}

async fn save_provider(
    State(state): State<AppState>,
    Query(q): Query<SaveProviderQuery>,
    Json(raw): Json<Value>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let has_web_intel_field = raw.as_object().is_some_and(|m| m.contains_key("web_intel"));
    let has_max_tokens_field = raw
        .as_object()
        .is_some_and(|m| m.contains_key("max_output_tokens") || m.contains_key("max_tokens"));
    let has_headers_field = raw.as_object().is_some_and(|m| m.contains_key("headers"));
    let mut cfg: ProviderConfig = serde_json::from_value(raw).map_err(|e| {
        api_err(
            StatusCode::BAD_REQUEST,
            format!("invalid provider config: {e}"),
        )
    })?;
    let create_only = flag_on(&q.create);
    let mut list = state.providers.lock().await;
    if let Some(existing) = list.iter_mut().find(|p| p.id == cfg.id) {
        if create_only {
            return Err(api_err(
                StatusCode::CONFLICT,
                format!(
                    "Provider id '{}' already exists; choose a distinct name/id or edit the existing entry",
                    cfg.id
                ),
            ));
        }
        let existing_masked = existing.masked();
        let incoming = cfg.api_key.trim();
        if incoming.is_empty() || incoming == "***" || incoming == existing_masked.api_key {
            cfg.api_key = existing.api_key.clone();
        }
        if !has_web_intel_field {
            cfg.web_intel = existing.web_intel;
        }
        if !has_max_tokens_field {
            cfg.max_output_tokens = existing.max_output_tokens;
        }
        if !has_headers_field {
            cfg.headers = existing.headers.clone();
        } else {
            for (k, v) in &mut cfg.headers {
                if let Some(masked_v) = existing_masked.headers.get(k)
                    && (v == "***" || v == masked_v)
                    && let Some(orig_v) = existing.headers.get(k)
                {
                    *v = orig_v.clone();
                }
            }
        }
        *existing = cfg;
    } else {
        list.push(cfg);
    }
    state
        .save_providers_disk(&list)
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
struct TestProviderReq {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: String,
    kind: ProviderKind,
    base_url: String,
    #[serde(default)]
    api_key: String,
    default_model: String,
    #[serde(default)]
    fast_model: Option<String>,
    #[serde(default)]
    headers: BTreeMap<String, String>,
}

async fn test_provider(
    State(state): State<AppState>,
    Json(req): Json<TestProviderReq>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let mut cfg = ProviderConfig {
        id: req.id.unwrap_or_else(|| "test-unsaved".into()),
        name: if req.name.is_empty() {
            "Test Provider".into()
        } else {
            req.name
        },
        kind: req.kind,
        base_url: req.base_url,
        api_key: req.api_key,
        default_model: req.default_model,
        fast_model: req.fast_model,
        web_intel: None,
        max_output_tokens: None,
        headers: req.headers,
    };
    {
        let list = state.providers.lock().await;
        if let Some(existing) = list.iter().find(|p| p.id == cfg.id) {
            let existing_masked = existing.masked();
            let incoming = cfg.api_key.trim();
            if incoming.is_empty() || incoming == "***" || incoming == existing_masked.api_key {
                // Issue #10.3: refuse to forward stored secret to a different `base_url`!
                if normalize_provider_base_url(&cfg.base_url)
                    != normalize_provider_base_url(&existing.base_url)
                {
                    return Err(api_err(
                        StatusCode::BAD_REQUEST,
                        "Enter the API key explicitly when testing a changed base_url (stored key is bound to its saved endpoint)",
                    ));
                }
                cfg.api_key = existing.api_key.clone();
            }
            if cfg.headers.is_empty() && !existing.headers.is_empty() {
                if normalize_provider_base_url(&cfg.base_url)
                    == normalize_provider_base_url(&existing.base_url)
                {
                    cfg.headers = existing.headers.clone();
                }
            } else if normalize_provider_base_url(&cfg.base_url)
                == normalize_provider_base_url(&existing.base_url)
            {
                for (k, v) in &mut cfg.headers {
                    if let Some(masked_v) = existing_masked.headers.get(k)
                        && (v == "***" || v == masked_v)
                        && let Some(orig_v) = existing.headers.get(k)
                    {
                        *v = orig_v.clone();
                    }
                }
            }
        }
    }
    let provider =
        build_provider(&cfg).map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    let started = std::time::Instant::now();
    let ping_req = ChatRequest {
        model: cfg.default_model.clone(),
        system: "Reply with the single word READY.".into(),
        messages: vec![LlmMessage::User {
            content: "Ping".into(),
        }],
        tools: Vec::new(),
        tool_choice: holmes_agent::provider::ToolChoicePolicy::Auto,
        temperature: Some(0.0),
        max_tokens: Some(24),
    };
    match tokio::time::timeout(Duration::from_secs(15), provider.complete(ping_req)).await {
        Ok(Ok(resp)) => Ok(Json(json!({
            "ok": true,
            "latency_ms": started.elapsed().as_millis() as u64,
            "model": cfg.default_model,
            "reply_preview": resp.text.trim().chars().take(80).collect::<String>(),
        }))),
        Ok(Err(err)) => Ok(Json(json!({
            "ok": false,
            "latency_ms": started.elapsed().as_millis() as u64,
            "model": cfg.default_model,
            "error": err.to_string(),
        }))),
        Err(_) => Ok(Json(json!({
            "ok": false,
            "latency_ms": 15_000,
            "model": cfg.default_model,
            "error": "connection test timed out after 15s",
        }))),
    }
}

async fn delete_provider(
    State(state): State<AppState>,
    Path(provider_id): Path<String>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let mut list = state.providers.lock().await;
    let before = list.len();
    list.retain(|p| p.id != provider_id);
    if list.len() == before {
        return Err(api_err(StatusCode::NOT_FOUND, "provider not found"));
    }
    state
        .save_providers_disk(&list)
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(json!({ "deleted": true })))
}

fn global_proxy_response_payload(cfg: Option<&UpstreamProxyConfig>) -> Value {
    let has_saved_secret = cfg.is_some_and(|c| {
        c.password
            .as_deref()
            .is_some_and(|p| !p.is_empty() && p != "***")
            || c.custom_auth_header
                .as_deref()
                .is_some_and(|h| !h.trim().is_empty() && h.trim() != "***")
    });
    let env_fallback_masked = std::env::var("HOLMES_UPSTREAM_PROXY")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(|s| mask_proxy_url_credentials(&s));
    json!({
        "config": cfg.map(UpstreamProxyConfig::masked_for_api),
        "masked_url": cfg
            .filter(|c| c.enabled && !c.clean_host().is_empty())
            .and_then(UpstreamProxyConfig::to_masked_display_url),
        "has_saved_secret": has_saved_secret,
        "env_fallback_masked": env_fallback_masked,
    })
}

async fn get_global_proxy(State(state): State<AppState>) -> impl IntoResponse {
    let cfg = state.get_global_proxy_config();
    Json(global_proxy_response_payload(cfg.as_ref()))
}

async fn put_global_proxy(
    State(state): State<AppState>,
    Json(raw): Json<Value>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let incoming: Option<UpstreamProxyConfig> = if let Some(inner) = raw.get("config") {
        if inner.is_null() {
            None
        } else {
            Some(
                serde_json::from_value(inner.clone())
                    .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?,
            )
        }
    } else if raw.is_null() {
        None
    } else {
        Some(
            serde_json::from_value(raw)
                .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?,
        )
    };

    let final_cfg = if let Some(mut cfg) = incoming {
        if let Some(prev) = state.get_global_proxy_config() {
            cfg.restore_masked_secrets_from(&prev);
        }
        if cfg.password.as_deref() == Some("***")
            || cfg.custom_auth_header.as_deref() == Some("***")
        {
            return Err(api_err(
                StatusCode::BAD_REQUEST,
                "代理认证密钥不能为脱敏占位符 '***'，请输入真实密码或认证头后再保存。",
            ));
        }
        cfg.validate()
            .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
        Some(cfg)
    } else {
        None
    };

    state
        .save_global_proxy_disk(final_cfg.as_ref())
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let brokers: Vec<RuntimeBroker> = {
        let guard = state.live_cases.lock().await;
        guard.values().map(|lc| lc.broker.clone()).collect()
    };
    for b in brokers {
        b.refresh_upstream_proxy_cache().await;
    }

    Ok(Json(global_proxy_response_payload(final_cfg.as_ref())))
}

#[derive(Deserialize)]
struct TestUpstreamProxyReq {
    #[serde(default)]
    config: Option<UpstreamProxyConfig>,
    #[serde(default)]
    test_url: Option<String>,
    #[serde(default)]
    case_id: Option<String>,
}

fn is_disallowed_unscoped_probe_ip(ip: std::net::IpAddr) -> bool {
    let ip = match ip {
        std::net::IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(std::net::IpAddr::V4)
            .unwrap_or(std::net::IpAddr::V6(v6)),
        other => other,
    };
    match ip {
        std::net::IpAddr::V4(v4) => {
            let oct = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || (oct[0] == 100 && (oct[1] & 0b1100_0000) == 0b0100_0000)
        }
        std::net::IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

fn is_cloud_metadata_probe_ip(ip: std::net::IpAddr) -> bool {
    let ip = match ip {
        std::net::IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(std::net::IpAddr::V4)
            .unwrap_or(std::net::IpAddr::V6(v6)),
        other => other,
    };
    match ip {
        std::net::IpAddr::V4(v4) => {
            v4.octets() == [169, 254, 169, 254] || v4.octets() == [100, 100, 100, 200]
        }
        std::net::IpAddr::V6(v6) => v6.segments() == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254],
    }
}

async fn test_upstream_proxy(
    State(state): State<AppState>,
    Json(req): Json<TestUpstreamProxyReq>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let case_state = req
        .case_id
        .as_deref()
        .and_then(|cid| state.case_dir(cid))
        .and_then(|dir| CaseStore::new(dir).read_arc().ok());

    let mut cfg = if let Some(c) = req.config {
        c
    } else if let Some(ref st) = case_state
        && let Some(c) = st.policy.effective_proxy_config()
    {
        c
    } else if let Some(c) = state.get_global_proxy_config() {
        c
    } else if let Ok(env_raw) = std::env::var("HOLMES_UPSTREAM_PROXY")
        && !env_raw.trim().is_empty()
    {
        UpstreamProxyConfig::parse_smart(&env_raw)
            .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?
    } else {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "未配置可用的上游代理，请先填写代理主机与端口。",
        ));
    };

    if let Some(ref st) = case_state {
        if let Some(ref prev_case_cfg) = st.policy.upstream_proxy_config {
            cfg.restore_masked_secrets_from(prev_case_cfg);
        } else if let Some(prev_derived) = st.policy.effective_proxy_config() {
            cfg.restore_masked_secrets_from(&prev_derived);
        }
    }
    if let Some(prev_global) = state.get_global_proxy_config() {
        cfg.restore_masked_secrets_from(&prev_global);
    }

    if !cfg.enabled || cfg.clean_host().is_empty() {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "请先启用代理并填写代理主机与端口后再执行连通性测试。",
        ));
    }
    if cfg.password.as_deref() == Some("***") || cfg.custom_auth_header.as_deref() == Some("***") {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "未找到已保存的代理密钥，请重新输入真实密码或认证头后再测试。",
        ));
    }
    cfg.validate()
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;

    let target_raw = req
        .test_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("https://example.com");
    let parsed_url = url::Url::parse(target_raw).map_err(|e| {
        api_err(
            StatusCode::BAD_REQUEST,
            format!("测试目标 URL 格式无效: {e}"),
        )
    })?;
    if !matches!(parsed_url.scheme(), "http" | "https") {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "测试目标 URL 仅支持 http:// 或 https://",
        ));
    }
    let Some(target_host) = parsed_url.host_str() else {
        return Err(api_err(StatusCode::BAD_REQUEST, "测试目标 URL 缺少主机名"));
    };
    let target_port =
        parsed_url
            .port_or_known_default()
            .unwrap_or(if parsed_url.scheme() == "https" {
                443
            } else {
                80
            });
    let clean_target = target_host
        .trim()
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if cfg.should_bypass_host(&clean_target) {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            format!(
                "目标主机 '{clean_target}' 命中了当前代理绕过列表 (NO_PROXY / 本地回环默认绕过)，不会经过上游代理；请更换外部或内网测试 URL。"
            ),
        ));
    }

    let in_case_scope = case_state
        .as_ref()
        .is_some_and(|st| st.is_network_in_scope(&clean_target, Some(target_port)));
    if let Ok(lit_ip) = clean_target.parse::<std::net::IpAddr>() {
        if is_cloud_metadata_probe_ip(lit_ip) {
            return Err(api_err(StatusCode::BAD_REQUEST, "禁止探测云厂商元数据地址"));
        }
        if !in_case_scope && is_disallowed_unscoped_probe_ip(lit_ip) {
            return Err(api_err(
                StatusCode::BAD_REQUEST,
                "未绑定授权案件范围时，禁止对本地回环或内网私有 IP 发起探测",
            ));
        }
    } else {
        if !in_case_scope
            && (clean_target == "localhost"
                || clean_target.ends_with(".localhost")
                || clean_target == "metadata.google.internal")
        {
            return Err(api_err(
                StatusCode::BAD_REQUEST,
                "禁止探测本地回环或云元数据主机名",
            ));
        }
        let remote_proxy_dns = cfg.trust_proxy_dns || cfg.normalized_scheme().as_str() == "socks5h";
        if !in_case_scope
            && !remote_proxy_dns
            && let Ok(addrs) = tokio::net::lookup_host((clean_target.as_str(), target_port)).await
        {
            for sa in addrs {
                let ip = sa.ip();
                let is_fake_ip_v4 = matches!(
                    ip,
                    std::net::IpAddr::V4(v4) if v4.octets()[0] == 198 && matches!(v4.octets()[1], 18 | 19)
                );
                if is_fake_ip_v4 {
                    continue;
                }
                if is_cloud_metadata_probe_ip(ip) || is_disallowed_unscoped_probe_ip(ip) {
                    return Err(api_err(
                        StatusCode::BAD_REQUEST,
                        format!(
                            "测试域名 '{clean_target}' 解析到本地/私网地址 {}，未在授权案件范围内已拦截",
                            ip
                        ),
                    ));
                }
            }
        }
    }

    let result = RuntimeBroker::probe_upstream_proxy_connectivity(&cfg, &parsed_url)
        .await
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(result))
}

async fn list_mcp(State(state): State<AppState>) -> impl IntoResponse {
    let mut servers = state.mcp_configs.lock().await.clone();
    for live_cfg in state.mcp_registry.connected_configs().await {
        if !servers.iter().any(|s| s.name == live_cfg.name) {
            servers.insert(0, live_cfg);
        }
    }
    for srv in &mut servers {
        for (ek, ev) in &mut srv.env {
            if crate::report::is_sensitive_header_name(ek) && !ev.is_empty() {
                *ev = "<redacted>".into();
            }
        }
    }
    let tools = state.mcp_registry.all_tools().await;
    Json(json!({ "servers": servers, "tools": tools }))
}

async fn add_mcp(
    State(state): State<AppState>,
    Json(mut cfg): Json<McpServerConfig>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let mut warning: Option<String> = None;
    let connected_tools = if cfg.is_active() {
        match state.mcp_registry.connect_server(&cfg).await {
            Ok(tools) => tools.len(),
            Err(e) if e.to_string().to_ascii_lowercase().contains("timed out") => {
                // Persist slow-initializing `npx`/`uvx` entries as `disabled: true` (`#82.2`)
                // so operators don't lose configuration after a cold package download timeout.
                cfg.disabled = true;
                warning = Some(format!(
                    "Initial MCP handshake timed out; saved server '{}' as disabled so you can retry: {e}",
                    cfg.name
                ));
                0
            }
            Err(e) => return Err(api_err(StatusCode::BAD_REQUEST, e.to_string())),
        }
    } else {
        let _ = state.mcp_registry.remove_server(&cfg.name).await;
        0
    };
    let mut list = state.mcp_configs.lock().await;
    if let Some(existing) = list.iter_mut().find(|c| c.name == cfg.name) {
        *existing = cfg;
    } else {
        list.push(cfg);
    }
    state
        .save_mcp_configs_disk(&list)
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(json!({
        "connected_tools": connected_tools,
        "saved_disabled": warning.is_some(),
        "warning": warning,
    })))
}

async fn delete_mcp(
    State(state): State<AppState>,
    Path(server_name): Path<String>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let _ = state.mcp_registry.remove_server(&server_name).await;
    let mut list = state.mcp_configs.lock().await;
    let before = list.len();
    list.retain(|c| c.name != server_name);
    if list.len() == before {
        return Err(api_err(StatusCode::NOT_FOUND, "mcp server not found"));
    }
    state
        .save_mcp_configs_disk(&list)
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(json!({ "deleted": true })))
}

// ---------------------------------------------------------------------------
// #83 Operator-Curated Platform Evolution Assets (`/api/evolution/*`)
// ---------------------------------------------------------------------------

async fn get_evolution(
    State(state): State<AppState>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let evo = state.evolution_store();
    let snap = evo
        .load_snapshot()
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let nominations = evo
        .list_nominations()
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let audit = evo
        .verify_audit_chain()
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let mut operator_scripts = BTreeMap::new();
    for op in &snap.operators {
        if let Ok(txt) = evo.read_operator_script_plain_text(&op.id) {
            operator_scripts.insert(op.id.clone(), txt);
        }
    }
    let mut nomination_diffs = BTreeMap::new();
    for nom in &nominations {
        let existing = operator_scripts
            .get(&nom.proposed_operator_id)
            .map(String::as_str)
            .unwrap_or("");
        nomination_diffs.insert(
            nom.id.clone(),
            holmes_kernel::compute_plain_text_diff(existing, &nom.script),
        );
    }

    Ok(Json(json!({
        "manifest": snap.manifest,
        "tuning": snap.tuning,
        "playbooks": snap.playbooks,
        "operators": snap.operators,
        "operator_scripts": operator_scripts,
        "nominations": nominations,
        "nomination_diffs": nomination_diffs,
        "audit": audit,
    })))
}

async fn put_evolution_tuning(
    State(state): State<AppState>,
    Json(req): Json<holmes_kernel::EvolutionTuning>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let evo = state.evolution_store();
    let saved = evo
        .save_tuning(ActorRole::Operator, req)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    let snap = evo
        .load_snapshot()
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(json!({
        "ok": true,
        "tuning": saved,
        "manifest": snap.manifest,
    })))
}

#[derive(Deserialize)]
struct PlaybookUpdateReq {
    title: String,
    #[serde(default)]
    priority: i32,
    enabled: bool,
    #[serde(default)]
    triggers: Vec<String>,
    content: String,
}

async fn put_evolution_playbook(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<PlaybookUpdateReq>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let evo = state.evolution_store();
    let spec = holmes_kernel::TacticalPlaybookSpec {
        id,
        title: req.title,
        priority: req.priority,
        enabled: req.enabled,
        triggers: req.triggers,
        content: req.content,
    };
    let saved = evo
        .save_playbook(ActorRole::Operator, spec)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    let snap = evo
        .load_snapshot()
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(json!({
        "ok": true,
        "playbook": saved,
        "manifest": snap.manifest,
    })))
}

#[derive(Deserialize)]
struct CreateEvolutionOperatorReq {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    nomination_id: Option<String>,
    #[serde(default)]
    language: Option<holmes_kernel::GlobalOperatorLanguage>,
    description: String,
    #[serde(default)]
    enforced_action_class: Option<RiskActionClass>,
    #[serde(default)]
    script: Option<String>,
    #[serde(default)]
    source_case_id: Option<String>,
}

async fn post_evolution_operator(
    State(state): State<AppState>,
    Json(req): Json<CreateEvolutionOperatorReq>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let evo = state.evolution_store();
    let (op_id, lang, action_class, script, src_case) = if let Some(ref nom_id) = req
        .nomination_id
        .as_ref()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        let noms = evo
            .list_nominations()
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let found = noms
            .into_iter()
            .find(|n| &n.id == nom_id)
            .ok_or_else(|| api_err(StatusCode::NOT_FOUND, "nomination not found"))?;
        (
            req.id
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(found.proposed_operator_id),
            req.language.unwrap_or(found.language),
            req.enforced_action_class
                .unwrap_or(found.proposed_action_class),
            req.script
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(found.script),
            req.source_case_id.or(Some(found.case_id)),
        )
    } else {
        let id = req
            .id
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| api_err(StatusCode::BAD_REQUEST, "missing operator `id`"))?;
        let language = req
            .language
            .unwrap_or(holmes_kernel::GlobalOperatorLanguage::Python);
        let action_class = req
            .enforced_action_class
            .unwrap_or(RiskActionClass::NetworkRead);
        let script = req
            .script
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| api_err(StatusCode::BAD_REQUEST, "missing operator `script`"))?;
        (id, language, action_class, script, req.source_case_id)
    };

    // Newly registered or promoted global operators ALWAYS default to `enabled: false` until
    // explicitly toggled via `PATCH /api/evolution/operators/{id}`.
    let created = evo
        .register_operator(
            ActorRole::Operator,
            &op_id,
            lang,
            &req.description,
            action_class,
            &script,
            src_case,
            false,
        )
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    let snap = evo
        .load_snapshot()
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(json!({
        "ok": true,
        "operator": created,
        "manifest": snap.manifest,
    })))
}

#[derive(Deserialize)]
struct PatchEvolutionOperatorReq {
    enabled: bool,
}

async fn patch_evolution_operator(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<PatchEvolutionOperatorReq>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let evo = state.evolution_store();
    let updated = evo
        .set_operator_enabled(ActorRole::Operator, &id, req.enabled)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    let snap = evo
        .load_snapshot()
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(json!({
        "ok": true,
        "operator": updated,
        "manifest": snap.manifest,
    })))
}

#[derive(Default, Deserialize)]
struct SnapshotEvolutionReq {
    #[serde(default)]
    note: Option<String>,
}

async fn post_evolution_snapshot(
    State(state): State<AppState>,
    body: Option<Json<SnapshotEvolutionReq>>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let evo = state.evolution_store();
    let note = body.and_then(|Json(r)| r.note);
    let manifest = evo
        .create_generation_snapshot(ActorRole::Operator, note.as_deref())
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(json!({
        "ok": true,
        "generation": format!("gen-{:04}", manifest.active_generation),
        "manifest": manifest,
    })))
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Native Browser Runtime & Live Operator Takeover (`#93`)
// ---------------------------------------------------------------------------

async fn get_browser_status(State(state): State<AppState>) -> impl IntoResponse {
    let report = holmes_runtime::browser_doctor(Some(&state.root_dir));
    let mut out = serde_json::to_value(&report.status).unwrap_or_else(|_| json!({}));
    if let Some(obj) = out.as_object_mut() {
        obj.insert("doctor_ok".into(), json!(report.ok));
        obj.insert("checks".into(), json!(report.checks));
        obj.insert("remediation".into(), json!(report.remediation));
    }
    Json(out)
}

#[derive(Default, Deserialize)]
struct InstallBrowserReq {
    #[serde(default)]
    mirror_base_url: Option<String>,
    #[serde(default)]
    expected_sha256: Option<String>,
    #[serde(default)]
    force: bool,
}

async fn post_browser_install(
    State(state): State<AppState>,
    body: Option<Json<InstallBrowserReq>>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let req = body.map(|Json(r)| r).unwrap_or_default();
    let status = holmes_runtime::browser_install(
        &state.root_dir,
        holmes_runtime::BrowserInstallOptions {
            mirror_base_url: req.mirror_base_url,
            expected_sha256: req.expected_sha256,
            target_platform: None,
            force: req.force,
        },
    )
    .await
    .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(
        serde_json::to_value(status).unwrap_or_else(|_| json!({})),
    ))
}

async fn get_case_browser_slots(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let runtime = holmes_runtime::browser_status(Some(&state.root_dir));
    let slots = broker.browser_manager().list_slots().await;
    Ok(Json(json!({
        "case_id": id,
        "runtime": runtime,
        "slots": slots,
    })))
}

#[derive(Default, Deserialize)]
struct ScreenshotBrowserSlotReq {
    #[serde(default)]
    auto_create: Option<bool>,
}

async fn post_case_browser_slot_screenshot(
    State(state): State<AppState>,
    Path((id, slot_raw)): Path<(String, String)>,
    body: Option<Json<ScreenshotBrowserSlotReq>>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let slot_name = holmes_runtime::sanitize_slot_name(&slot_raw);
    let auto_create = body
        .and_then(|Json(b)| b.auto_create)
        .unwrap_or(slot_name == "operator");

    let slot = match broker.browser_manager().get_slot(&slot_name).await {
        Some(s) => s,
        None if auto_create => {
            let egress = broker
                .ensure_proxy()
                .await
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            broker
                .browser_manager()
                .get_or_create_slot(&slot_name, &egress)
                .await
                .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?
        }
        None => {
            return Err(api_err(
                StatusCode::NOT_FOUND,
                format!("browser slot '{slot_name}' is not open"),
            ));
        }
    };

    let shot = slot
        .capture_screenshot()
        .await
        .map_err(|e| api_err(StatusCode::BAD_GATEWAY, e.to_string()))?;
    let mut val = serde_json::to_value(shot).unwrap_or_else(|_| json!({}));
    if let Some(obj) = val.as_object_mut() {
        obj.insert("ok".into(), json!(true));
    }
    Ok(Json(val))
}

#[derive(Deserialize)]
struct InteractBrowserSlotReq {
    #[serde(alias = "kind")]
    action: String,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    x: Option<f64>,
    #[serde(default)]
    y: Option<f64>,
    #[serde(default)]
    selector: Option<String>,
    #[serde(default)]
    action_id: Option<String>,
    #[serde(default, alias = "value")]
    text: Option<String>,
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    submit: bool,
    #[serde(default)]
    auth_profile: Option<String>,
    #[serde(default)]
    wait_ms: Option<u64>,
    #[serde(default)]
    capture_screenshot: bool,
}

async fn post_case_browser_slot_interact(
    State(state): State<AppState>,
    Path((id, slot_raw)): Path<(String, String)>,
    Json(req): Json<InteractBrowserSlotReq>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let slot_name = holmes_runtime::sanitize_slot_name(&slot_raw);
    let act = req.action.trim().to_ascii_lowercase();

    if act == "close" {
        if let Some(existing) = broker.browser_manager().get_slot(&slot_name).await {
            let _ = existing
                .sync_slot_to_vault(ActorRole::Operator, "operator", &BTreeSet::new(), false)
                .await;
        }
        let closed = broker.browser_manager().close_slot(&slot_name).await;
        return Ok(Json(json!({
            "ok": true,
            "slot": slot_name,
            "action": "close",
            "closed": closed,
        })));
    }

    if act == "sync_vault" {
        let Some(slot) = broker.browser_manager().get_slot(&slot_name).await else {
            return Err(api_err(
                StatusCode::NOT_FOUND,
                format!("browser slot '{slot_name}' is not open"),
            ));
        };
        let synced = slot
            .sync_slot_to_vault(ActorRole::Operator, "operator", &BTreeSet::new(), true)
            .await
            .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
        let cur = broker
            .store()
            .read_arc()
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let _ = broker.events().send(RuntimeEvent::CaseUpdated {
            case_id: cur.case_id.clone(),
            revision: cur.revision,
        });
        return Ok(Json(json!({
            "ok": true,
            "slot": slot_name,
            "action": "sync_vault",
            "synced_profile": synced,
            "revision": cur.revision,
        })));
    }

    let case_state = broker
        .store()
        .read_arc()
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    if act == "goto" {
        let raw_url = req
            .url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| api_err(StatusCode::BAD_REQUEST, "`goto` requires `url`"))?;
        let validated = broker
            .validate_effective_url_target(&case_state, raw_url)
            .await
            .map_err(|e| api_err(StatusCode::FORBIDDEN, e.to_string()))?;
        let egress = broker
            .ensure_proxy()
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let slot = broker
            .browser_manager()
            .get_or_create_slot(&slot_name, &egress)
            .await
            .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
        if let Some(ref prof) = req.auth_profile {
            slot.apply_vault_auth_role(prof, validated.as_str())
                .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
        }
        let nav = slot
            .navigate(validated.as_str(), req.wait_ms.unwrap_or(900))
            .await
            .map_err(|e| api_err(StatusCode::BAD_GATEWAY, e.to_string()))?;
        let shot = if req.capture_screenshot {
            slot.capture_screenshot().await.ok()
        } else {
            None
        };
        return Ok(Json(json!({
            "ok": true,
            "slot": slot_name,
            "action": "goto",
            "result": nav,
            "screenshot": shot,
        })));
    }

    let slot = match broker.browser_manager().get_slot(&slot_name).await {
        Some(s) => s,
        None if slot_name == "operator" => {
            let egress = broker
                .ensure_proxy()
                .await
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            broker
                .browser_manager()
                .get_or_create_slot(&slot_name, &egress)
                .await
                .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?
        }
        None => {
            return Err(api_err(
                StatusCode::NOT_FOUND,
                format!("browser slot '{slot_name}' is not open"),
            ));
        }
    };

    if matches!(
        act.as_str(),
        "click_xy" | "click" | "fill" | "type" | "press" | "reload" | "wait" | "scroll" | "select"
    ) {
        let out = slot
            .perform_action(holmes_runtime::BrowserActionRequest {
                action_id: req.action_id,
                kind: Some(act.clone()),
                selector: req.selector,
                text: req.text,
                key: req.key,
                url: req.url,
                x: req.x,
                y: req.y,
                submit: req.submit,
                observe: false,
                wait_ms: req.wait_ms,
            })
            .await
            .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
        let shot = if req.capture_screenshot {
            slot.capture_screenshot().await.ok()
        } else {
            None
        };
        return Ok(Json(json!({
            "ok": true,
            "slot": slot_name,
            "action": act,
            "result": out,
            "screenshot": shot,
        })));
    }

    Err(api_err(
        StatusCode::BAD_REQUEST,
        format!(
            "unsupported browser interact action '{act}' (expected: goto, click_xy, click, fill, type, press, reload, close, sync_vault)"
        ),
    ))
}
