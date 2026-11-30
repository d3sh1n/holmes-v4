//! Full `axum` REST + SSE API router and embedded React SPA asset server.

use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::http::{StatusCode, Uri, header};
use axum::middleware;
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use holmes_agent::{
    ChatRequest, LlmMessage, McpServerConfig, MissionConfig, MissionEngine, ProviderConfig,
    ProviderKind, TieredModels, UsageSnapshot, build_provider,
};
use holmes_kernel::{
    ActorRole, ApprovalDecision, AssetProgramOverview, BoundaryPolicy, CaseOverview, CaseStore,
    ChatMessage, ChatRole, CognitionNote, DenyRule, EndpointCoverageFilter, EpisodicCard, Event,
    EventQuery, FindingClass, Goal, GoalStatus, MindPalaceKind, MindPalaceSearchQuery,
    MindPalaceStore, NoteKind, RiskActionClass, SandboxMode, TargetSpec,
    derive_program_seed_from_case, normalize_deny_rule, sanitize_slug,
};
use holmes_runtime::{HttpProbeRequest, RuntimeEvent, ShellExecRequest};
use rust_embed::RustEmbed;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio_stream::StreamExt;
use tokio_stream::wrappers::BroadcastStream;
use tower::limit::ConcurrencyLimitLayer;
use uuid::Uuid;

use crate::auth::{require_operator_auth, security_headers, verify_host_header};
use crate::{AppState, VERSION, report, valid_case_id};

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
        .route("/cases/{id}/policy", patch(patch_policy))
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
        .route("/cases/{id}/report", get(export_report))
        .route("/cases/{id}/stream", get(case_stream))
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
        .route("/settings/mcp", get(list_mcp).post(add_mcp))
        .route("/settings/mcp/{server_name}", delete(delete_mcp))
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
            .filter_map(|(id, live)| {
                live.mission
                    .as_ref()
                    .is_some_and(|m| !m.is_stopped())
                    .then(|| id.clone())
            })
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
    let bundled_browser_ready = state.mcp_registry.has_server("chrome-hook").await;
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
            .filter_map(|(id, live)| {
                live.mission
                    .as_ref()
                    .is_some_and(|m| !m.is_stopped())
                    .then(|| id.clone())
            })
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
    let raw_id = req
        .id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| sanitize_slug(&req.name));
    let prog_id = if raw_id.is_empty() {
        format!("asset-{}", &Uuid::new_v4().simple().to_string()[..8])
    } else {
        raw_id
    };
    if !valid_case_id(&prog_id) {
        return Err(api_err(StatusCode::BAD_REQUEST, "invalid program id"));
    }
    let targets: Vec<TargetSpec> = req
        .targets
        .into_iter()
        .map(TargetSpec::normalize_user_input)
        .collect();
    if targets.is_empty() {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "AssetProgram requires at least one authorized target",
        ));
    }
    let prog = state
        .program_store()
        .create_or_update(
            &prog_id,
            req.name,
            req.description,
            targets,
            req.auto_promote_high_confidence_assets,
            req.osint_allowed_hosts,
        )
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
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
            .filter_map(|(id, live)| {
                live.mission
                    .as_ref()
                    .is_some_and(|m| !m.is_stopped())
                    .then(|| id.clone())
            })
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
        .create_or_update(
            &program_id,
            req.name,
            req.description,
            req.targets,
            req.auto_promote_high_confidence_assets,
            req.osint_allowed_hosts,
        )
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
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
            {
                let mut guard = state.live_cases.lock().await;
                if let Some(mut live) = guard.remove(&cid) {
                    if let Some(h) = live.mission.take() {
                        h.stop();
                    }
                    live.broker.approvals().cancel_all();
                }
            }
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
    let add: Vec<TargetSpec> = req
        .add
        .into_iter()
        .map(TargetSpec::normalize_user_input)
        .collect();
    let prog = state
        .program_store()
        .update_targets(&program_id, add.clone(), req.remove_keys)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    // Propagate newly added Scope targets down to all child Cases of this AssetProgram.
    if !add.is_empty() {
        for (_, dir) in state.list_case_dirs() {
            let store = CaseStore::new(dir);
            if let Ok(st) = store.read_arc()
                && st.program_id.as_deref() == Some(program_id.as_str())
            {
                let _ = store.update_targets(
                    st.revision,
                    add.clone(),
                    Vec::new(),
                    format!("Added to parent AssetProgram '{program_id}' scope"),
                );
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
    if req.approve
        && let Some(asset) = prog.discovered_assets.get(&asset_id)
    {
        for (_, dir) in state.list_case_dirs() {
            let store = CaseStore::new(dir);
            if let Ok(st) = store.read_arc()
                && st.program_id.as_deref() == Some(program_id.as_str())
            {
                if st.discovered_assets.contains_key(&asset_id) {
                    let _ = store.decide_discovered_asset(
                        st.revision,
                        &asset_id,
                        true,
                        req.reason.clone(),
                    );
                } else {
                    let _ = store.update_targets(
                        st.revision,
                        vec![asset.target.clone()],
                        Vec::new(),
                        format!("Promoted in parent AssetProgram '{program_id}'"),
                    );
                }
                seed_manual_asset_explore_intent(
                    &store,
                    &asset.target.canonical_key(),
                    &asset.source,
                );
            }
        }
    }
    Ok(Json(serde_json::to_value(prog).unwrap_or(Value::Null)))
}

#[derive(Deserialize)]
struct WriteProgramSharedReq {
    filename: String,
    content: String,
}

async fn write_program_shared_file(
    State(state): State<AppState>,
    Path(program_id): Path<String>,
    Json(req): Json<WriteProgramSharedReq>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    if !valid_case_id(&program_id) {
        return Err(api_err(StatusCode::BAD_REQUEST, "invalid program id"));
    }
    state
        .program_store()
        .write_shared_file(&program_id, &req.filename, &req.content)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    // Mirror shared auth_profiles.json / RECON_STATE.md into child Cases' live brokers AND
    // record `prim-vault-auth` when non-empty credentials arrive so Parked 401/403 Intents
    // across all child Cases under this AssetProgram wake up immediately!
    if matches!(
        req.filename.as_str(),
        "auth_profiles.json" | "RECON_STATE.md"
    ) {
        let has_creds = req.filename == "auth_profiles.json"
            && req.content.trim().len() > 4
            && req.content.trim() != "[]";
        for (cid, dir) in state.list_case_dirs() {
            let matches_prog = CaseStore::new(&dir)
                .read_arc()
                .ok()
                .is_some_and(|st| st.program_id.as_deref() == Some(program_id.as_str()));
            if !matches_prog {
                continue;
            }
            if let Some(broker) = state.ensure_live_broker(&cid).await {
                if let Ok(meta) = broker.fs_write(
                    ActorRole::Operator,
                    "operator",
                    &req.filename,
                    req.content.as_bytes(),
                ) && has_creds
                    && let Ok(st) = broker.store().read_arc()
                    && let Some(first_target) = st.targets.keys().next().cloned()
                {
                    if let Ok(updated) = broker.store().record_primitive(
                        ActorRole::Operator,
                        "operator",
                        holmes_kernel::Primitive {
                            id: "prim-vault-auth".into(),
                            kind: "auth_session".into(),
                            target: first_target,
                            summary: format!(
                                "Operator supplied shared AssetProgram '{program_id}' credentials in auth_profiles.json"
                            ),
                            conditions: Vec::new(),
                            artifact_hashes: [meta.hash].into(),
                            reusable_tool_id: None,
                            verified: true,
                            recorded_at_revision: 0,
                        },
                    ) {
                        let _ = broker.events().send(RuntimeEvent::CaseUpdated {
                            case_id: updated.case_id.clone(),
                            revision: updated.revision,
                        });
                    }
                }
            }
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
    let updated = broker
        .store()
        .link_program(
            ActorRole::Operator,
            "operator",
            &req.program_id,
            req.focus_targets,
        )
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    let missing: Vec<TargetSpec> = prog
        .targets
        .iter()
        .filter(|(k, _)| !updated.targets.contains_key(*k))
        .map(|(_, t)| t.clone())
        .collect();
    if !missing.is_empty() {
        let _ = broker.store().update_targets(
            updated.revision,
            missing,
            Vec::new(),
            format!("Inherited Scope from AssetProgram '{}'", req.program_id),
        );
    }
    if let Ok(latest) = broker.store().read_arc() {
        let _ = pstore.sync_from_case(&req.program_id, &latest);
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
    {
        let mut guard = state.live_cases.lock().await;
        if let Some(mut live) = guard.remove(&id) {
            if let Some(handle) = live.mission.take() {
                handle.stop();
            }
            live.broker.approvals().cancel_all();
        }
    }
    std::fs::remove_dir_all(&dir)
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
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
    #[serde(default)]
    initial_goals: Vec<InitialGoalReq>,
}

async fn create_case(
    State(state): State<AppState>,
    Json(mut req): Json<CreateCaseReq>,
) -> std::result::Result<(StatusCode, Json<Value>), (StatusCode, Json<Value>)> {
    req.targets = req
        .targets
        .into_iter()
        .map(TargetSpec::normalize_user_input)
        .collect();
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
    let (resolved_prog_id, all_targets, focus_targets, prog_auto_promote, prog_osint_hosts) =
        if let Some(pid) = explicit_prog_id {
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
                        .create_or_update(
                            &pid,
                            pname,
                            String::new(),
                            req.targets.clone(),
                            req.auto_promote_high_confidence_assets,
                            req.osint_allowed_hosts.clone(),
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
                    .create_or_update(
                        &derived_pid,
                        pname,
                        String::new(),
                        req.targets.clone(),
                        req.auto_promote_high_confidence_assets,
                        req.osint_allowed_hosts.clone(),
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
            )
        };

    let mut policy = BoundaryPolicy {
        sandbox: req.sandbox,
        rate_limit_ms: req.rate_limit_ms,
        auto_promote_high_confidence_assets: req
            .auto_promote_high_confidence_assets
            .unwrap_or(prog_auto_promote),
        osint_allowed_hosts: req.osint_allowed_hosts.unwrap_or(prog_osint_hosts),
        ..BoundaryPolicy::authorized_assessment_default()
    };
    if let Some(w) = req.max_concurrent_workers {
        policy.max_concurrent_workers = w;
    }
    let store = CaseStore::new(&dir);
    let opened = store
        .open_case_in_program(
            &case_id,
            req.objective,
            all_targets,
            policy,
            Some(resolved_prog_id.clone()),
            focus_targets,
        )
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;

    // Copy shared AssetProgram auth_profiles.json & RECON_STATE.md into the new Case workspace if available.
    for shared_name in ["auth_profiles.json", "RECON_STATE.md"] {
        if let Some(shared_content) = pstore.read_shared_file(&resolved_prog_id, shared_name)
            && !shared_content.trim().is_empty()
        {
            let ws = dir.join("workspace");
            let _ = std::fs::create_dir_all(&ws);
            let _ = std::fs::write(ws.join(shared_name), shared_content.as_bytes());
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
            updated_at_revision: 0,
        };
        let _ = store.upsert_goal(ActorRole::Operator, "operator", goal);
    }

    if let Ok(latest) = store.read_arc() {
        let _ = pstore.sync_from_case(&resolved_prog_id, &latest);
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
    let store = CaseStore::new(dir);
    let overview = store
        .overview()
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let case_state = store
        .read_arc()
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let program = if let Some(pid) = case_state.program_id.as_deref() {
        state.program_store().sync_from_case(pid, &case_state).ok()
    } else {
        None
    };
    let stale_references = case_state.stale_references();
    let graph = case_state.attack_graph();
    let (mission_running, token_usage) = {
        let guard = state.live_cases.lock().await;
        match guard.get(&id).and_then(|l| l.mission.as_ref()) {
            Some(m) => (!m.is_stopped(), m.usage()),
            None => (false, UsageSnapshot::default()),
        }
    };
    let curator_status = holmes_agent::get_curator_status(&id);
    Ok(Json(json!({
        "mission_running": mission_running,
        "token_usage": token_usage,
        "curator_status": curator_status,
        "overview": overview,
        "program": program,
        "state": *case_state,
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
    let content = String::from_utf8_lossy(&bytes[..bytes.len().min(max_preview)]).into_owned();
    Ok(Json(json!({
        "hash": hash,
        "byte_len": bytes.len(),
        "truncated": truncated,
        "content": content,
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
    let content = broker
        .fs_read(&path, None, None)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(json!({ "path": path, "content": content })))
}

#[derive(Deserialize)]
struct WriteWorkspaceFileReq {
    path: String,
    content: String,
    #[serde(default)]
    append: bool,
}

async fn write_workspace_file(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<WriteWorkspaceFileReq>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let meta = if req.append {
        broker.fs_append(
            ActorRole::Operator,
            "operator",
            &req.path,
            req.content.as_bytes(),
        )
    } else {
        broker.fs_write(
            ActorRole::Operator,
            "operator",
            &req.path,
            req.content.as_bytes(),
        )
    }
    .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    // Sync shared AssetProgram files whenever `auth_profiles.json` or `RECON_STATE.md` is updated,
    // AND if `auth_profiles.json` contains active credentials, record an `auth_session` Primitive so
    // Reactive Graph Search immediately wakes any Parked 401/403 Intents and bridges auth Gaps!
    if matches!(req.path.as_str(), "auth_profiles.json" | "RECON_STATE.md")
        && let Ok(st) = broker.store().read_arc()
    {
        if let Some(pid) = st.program_id.as_deref()
            && let Ok(latest_txt) = broker.fs_read(&req.path, None, None)
        {
            let _ = state
                .program_store()
                .write_shared_file(pid, &req.path, &latest_txt);
        }
        if req.path == "auth_profiles.json"
            && req.content.trim().len() > 4
            && req.content.trim() != "[]"
            && let Some(first_target) = st.targets.keys().next().cloned()
        {
            let _ = broker.store().record_primitive(
                ActorRole::Operator,
                "operator",
                holmes_kernel::Primitive {
                    id: "prim-vault-auth".into(),
                    kind: "auth_session".into(),
                    target: first_target,
                    summary:
                        "Operator supplied multi-role session credentials in auth_profiles.json"
                            .into(),
                    conditions: Vec::new(),
                    artifact_hashes: [meta.hash.clone()].into(),
                    reusable_tool_id: None,
                    verified: true,
                    recorded_at_revision: 0,
                },
            );
        }
    }
    Ok(Json(json!({
        "path": req.path,
        "artifact_hash": meta.hash,
        "bytes": meta.byte_len,
    })))
}

async fn get_case_trace(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(dir) = state.case_dir(&id) else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let trace_path = dir.join("logs/trace.jsonl");
    let raw = std::fs::read_to_string(&trace_path).unwrap_or_default();
    let mut llm_calls = 0u64;
    let mut llm_errors = 0u64;
    let mut compactions = 0u64;
    let mut tool_calls = 0u64;
    let mut tool_errors = 0u64;
    let mut folded_outputs = 0u64;
    let mut total_input_tokens = 0u64;
    let mut total_output_tokens = 0u64;
    let mut by_actor: BTreeMap<String, (u64, u64, u64, u64)> = BTreeMap::new();
    let mut entries: Vec<Value> = Vec::new();

    for line in raw.lines().filter(|l| !l.trim().is_empty()) {
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let kind = v["kind"].as_str().unwrap_or_default();
        let actor_id = v["actor_id"].as_str().unwrap_or("unknown").to_string();
        match kind {
            "llm_call" => {
                llm_calls += 1;
                let inp = v["input_tokens"].as_u64().unwrap_or(0);
                let out = v["output_tokens"].as_u64().unwrap_or(0);
                let has_err = v["error"].as_str().is_some();
                total_input_tokens += inp;
                total_output_tokens += out;
                if v["compacted"].as_bool().unwrap_or(false) {
                    compactions += 1;
                }
                if has_err {
                    llm_errors += 1;
                }
                let e = by_actor.entry(actor_id).or_default();
                e.0 += 1;
                e.1 += inp;
                e.2 += out;
                if has_err {
                    e.3 += 1;
                }
            }
            "tool_exec" => {
                tool_calls += 1;
                if v["is_error"].as_bool().unwrap_or(false) {
                    tool_errors += 1;
                }
                if v["folded"].as_bool().unwrap_or(false) {
                    folded_outputs += 1;
                }
            }
            _ => {}
        }
        entries.push(v);
    }

    let start = entries.len().saturating_sub(150);
    let recent: Vec<Value> = entries.drain(start..).collect();
    let actors: Vec<Value> = by_actor
        .into_iter()
        .map(|(actor_id, (calls, input_tokens, output_tokens, errors))| {
            json!({
                "actor_id": actor_id,
                "calls": calls,
                "input_tokens": input_tokens,
                "output_tokens": output_tokens,
                "errors": errors,
            })
        })
        .collect();

    let prog_id_opt = CaseStore::new(&dir)
        .read_arc()
        .ok()
        .and_then(|s| s.program_id.clone());
    let recon_state = std::fs::read_to_string(dir.join("workspace/RECON_STATE.md"))
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            prog_id_opt.as_deref().and_then(|pid| {
                state
                    .program_store()
                    .read_shared_file(pid, "RECON_STATE.md")
            })
        });
    let auth_profiles = std::fs::read_to_string(dir.join("workspace/auth_profiles.json"))
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            prog_id_opt.as_deref().and_then(|pid| {
                state
                    .program_store()
                    .read_shared_file(pid, "auth_profiles.json")
            })
        });

    Ok(Json(json!({
        "exists": trace_path.is_file(),
        "llm_calls": llm_calls,
        "llm_errors": llm_errors,
        "compactions": compactions,
        "tool_calls": tool_calls,
        "tool_errors": tool_errors,
        "folded_outputs": folded_outputs,
        "total_input_tokens": total_input_tokens,
        "total_output_tokens": total_output_tokens,
        "by_actor": actors,
        "recent": recent,
        "recon_state": recon_state,
        "auth_profiles": auth_profiles,
    })))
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
    #[serde(default = "default_true")]
    enable_swarm: bool,
    #[serde(default = "default_true")]
    enable_strategist: bool,
    #[serde(default = "default_true")]
    enable_proxy: bool,
}

fn default_true() -> bool {
    true
}

async fn start_mission(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<StartMissionReq>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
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

    let strong_provider =
        build_provider(&prov_cfg).map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    let fast_model = prov_cfg
        .fast_model
        .clone()
        .unwrap_or_else(|| prov_cfg.default_model.clone());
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

    // Determine whether we should resume an unanswered pre-mission Operator message,
    // synthesize an initial kickoff on a fresh Case, OR send an unrecorded continuation
    // wakeup when restarting an already-started Case so Lead never stays silent!
    let (auto_initial_prompt, unanswered_operator_msg) = match broker.store().read_arc() {
        Ok(st) => {
            if let Some(last) = st.chat_messages.last()
                && last.role == ChatRole::Operator
            {
                (None, Some(last.content.clone()))
            } else if st.chat_messages.is_empty() {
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
                let swarm_hint = if req.enable_swarm {
                    "Swarm workers are already seeded on initial `web_surface_probe` / surface triage — inspect `[LIVE ATTACK GRAPH WAR-BOARD]` first and do NOT duplicate their root scans. Conduct a FULL-SPECTRUM security assessment across ALL vulnerability classes and ALL severity tiers (`critical`, `high`, `medium`, `low`, `info`): unauthenticated config/version/metadata exposure, hardcoded JS keys/secrets & broken client-side crypto, missing CAPTCHA & account/tenant enumeration, session-in-URL & cookie flags, CORS/open-redirect/security-header flaws, linked cloud buckets (`discover_asset`), injection/XSS/SSRF, AND multi-role IDOR/business-logic flaws. Immediately register EVERY reproducible defect via `propose_finding` — NEVER withhold confirmed pre-auth or Medium/Low findings while waiting for login credentials!"
                } else {
                    "Swarm is disabled — execute full-spectrum security testing directly (`web_surface_probe`, OSINT discovery, config/secret/crypto/auth/enumeration/CORS/redirect checks, injection/XSS/SSRF, and `auth_diff_probe`), and immediately register EVERY confirmed `critical`/`high`/`medium`/`low`/`info` defect via `propose_finding`."
                };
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
        Err(_) => (None, None),
    };

    let config = MissionConfig {
        models: TieredModels {
            strong_provider: Arc::clone(&strong_provider),
            strong_model: prov_cfg.default_model.clone(),
            fast_provider: strong_provider,
            fast_model,
            verifier_model_label: Some(prov_cfg.default_model),
        },
        enable_swarm: req.enable_swarm,
        enable_strategist: req.enable_strategist,
        enable_proxy: req.enable_proxy,
        strategist_cadence_revisions: 18,
        max_lead_turns_per_message: 40,
        max_worker_turns_per_intent: 20,
        auto_verify_findings: true,
        initial_prompt: auto_initial_prompt,
        system_prompt_appendix: None,
        extra_tools: Vec::new(),
        ablation: holmes_agent::AblationSwitches::all_on(),
    };

    // Stop any previous mission BEFORE starting the new one so two MissionEngines never overlap.
    {
        let mut guard = state.live_cases.lock().await;
        if let Some(live) = guard.get_mut(&id)
            && let Some(old) = live.mission.take()
        {
            old.stop();
        }
    }

    let handle = MissionEngine::start(broker, state.mcp_registry.clone(), config)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    if let Some(existing_msg) = unanswered_operator_msg {
        handle.dispatch_unrecorded(existing_msg).await;
    }

    let mut guard = state.live_cases.lock().await;
    if let Some(live) = guard.get_mut(&id) {
        live.mission = Some(handle);
    }
    Ok(Json(json!({ "started": true })))
}

async fn stop_mission(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let mut guard = state.live_cases.lock().await;
    if let Some(live) = guard.get_mut(&id) {
        if let Some(handle) = live.mission.take() {
            handle.stop();
        }
        live.broker.approvals().cancel_all();
    }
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
    if is_stop {
        broker.approvals().cancel_all();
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
    // Take effect immediately for queued work instead of waiting for the next Lead turn.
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

#[derive(Deserialize)]
struct PatchPolicyReq {
    expected_revision: u64,
    policy: BoundaryPolicy,
    reason: String,
}

async fn patch_policy(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<PatchPolicyReq>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let had_proxy = broker
        .store()
        .read_arc()
        .ok()
        .and_then(|s| s.policy.normalized_upstream_proxy())
        .is_some();
    let updated = broker
        .store()
        .update_policy(req.expected_revision, req.policy, req.reason)
        .map_err(|e| api_err(StatusCode::CONFLICT, e.to_string()))?;
    if !had_proxy
        && let Some(up) = updated.policy.normalized_upstream_proxy()
        && let Some(first_target) = updated.targets.keys().next().cloned()
        && let Ok(art) = broker.store().store_artifact(
            ActorRole::Operator,
            "operator",
            "application/json",
            format!("Upstream proxy receipt: {up}"),
            serde_json::to_string_pretty(&json!({
                "upstream_proxy": up,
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
                summary: format!("Operator configured upstream proxy {up}"),
                conditions: Vec::new(),
                artifact_hashes: [art.hash].into(),
                reusable_tool_id: None,
                verified: true,
                recorded_at_revision: 0,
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
    let _ = broker.events().send(RuntimeEvent::CaseUpdated {
        case_id: updated.case_id.clone(),
        revision: updated.revision,
    });
    Ok(Json(json!({ "revision": updated.revision })))
}

#[derive(Deserialize)]
struct PostTargetsReq {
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
    let add: Vec<TargetSpec> = req
        .add
        .into_iter()
        .map(TargetSpec::normalize_user_input)
        .collect();
    let updated = broker
        .store()
        .update_targets(req.expected_revision, add, req.remove_keys, req.reason)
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
    let updated = broker
        .store()
        .decide_discovered_asset(req.expected_revision, &asset_id, req.approve, req.reason)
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
    expected_revision: u64,
    approved: bool,
    reason: String,
}

async fn sign_finding(
    State(state): State<AppState>,
    Path((id, fid)): Path<(String, String)>,
    Json(req): Json<SignFindingReq>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let updated = broker
        .store()
        .sign_finding(req.expected_revision, &fid, req.approved, req.reason)
        .map_err(|e| api_err(StatusCode::CONFLICT, e.to_string()))?;

    // Auto-distill operator-approved findings into the platform Mind Palace so cross-Case
    // EpisodicCard priors accumulate organically across SRC engagements!
    if req.approved
        && let Some(finding) = updated.findings.get(&fid)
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
        let card_id = format!("card-{}-{}", slug(&updated.case_id), slug(&finding.id));
        let mut tags = BTreeSet::new();
        tags.insert(format!("{:?}", finding.class).to_ascii_lowercase());
        if let Some(ref cwe) = finding.cwe {
            tags.insert(cwe.to_ascii_lowercase());
        }
        if let Some(ref pid) = updated.program_id {
            tags.insert(pid.clone());
        }
        let ver_hint = serde_json::to_string(&finding.verification)
            .unwrap_or_else(|_| "deterministic VerificationSpec".into());
        let card = EpisodicCard {
            id: card_id,
            title: finding.title.chars().take(240).collect(),
            class: finding.class,
            mechanism: finding.summary.chars().take(4000).collect(),
            invariant_pattern: finding.impact.chars().take(480).collect(),
            signals: vec![finding.target.clone()],
            verification_hint: ver_hint.chars().take(4000).collect(),
            tags,
            source_case_id: updated.case_id.clone(),
            published_at_ms: now_ms(),
        };
        let mp = MindPalaceStore::new(state.mind_palace_dir());
        let _ = mp.publish(
            MindPalaceKind::EpisodicCard,
            card,
            Some(finding.target.clone()),
            BTreeSet::new(),
            365,
        );
    }

    Ok(Json(json!({ "revision": updated.revision })))
}

#[derive(Deserialize, Default)]
struct ReportParams {
    format: Option<String>,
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
    match q.format.as_deref().unwrap_or("md") {
        "json" => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
            report::json_report(&case_state),
        )
            .into_response(),
        "sarif" => (
            StatusCode::OK,
            [(
                header::CONTENT_TYPE,
                "application/sarif+json; charset=utf-8",
            )],
            report::sarif_report(&case_state),
        )
            .into_response(),
        _ => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/markdown; charset=utf-8")],
            report::markdown_report_with_store(&case_state, Some(&store)),
        )
            .into_response(),
    }
}

async fn export_program_report(
    State(state): State<AppState>,
    Path(program_id): Path<String>,
    Query(q): Query<ReportParams>,
) -> Response {
    state.sync_programs_and_migrate_orphans();
    let Ok(program) = state.program_store().load(&program_id) else {
        return api_err(StatusCode::NOT_FOUND, "asset program not found").into_response();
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
                "program": program,
                "cases": child_cases.iter().map(|(s, _)| json!({
                    "case_id": s.case_id,
                    "objective": s.objective,
                    "findings": s.findings.values().collect::<Vec<_>>(),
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
            report::program_markdown_report(&program, &child_cases),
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
    let card = EpisodicCard {
        id: req.id,
        title: req.title,
        class: req.class,
        mechanism: req.mechanism,
        invariant_pattern: req.invariant_pattern,
        signals: Vec::new(),
        verification_hint: req.verification_hint,
        tags: req.tags,
        source_case_id: req.source_case_id,
        published_at_ms: now_ms(),
    };
    let hit = mp
        .publish(
            MindPalaceKind::EpisodicCard,
            card,
            None,
            req.allowed_case_ids,
            req.ttl_days,
        )
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(serde_json::to_value(hit).unwrap_or(Value::Null)))
}

async fn revoke_mind_palace(
    State(state): State<AppState>,
    Path(entry_id): Path<String>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let hit = MindPalaceStore::new(state.mind_palace_dir())
        .revoke(&entry_id)
        .map_err(|e| api_err(StatusCode::NOT_FOUND, e.to_string()))?;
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

async fn save_provider(
    State(state): State<AppState>,
    Json(mut cfg): Json<ProviderConfig>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let mut list = state.providers.lock().await;
    if let Some(existing) = list.iter_mut().find(|p| p.id == cfg.id) {
        let incoming = cfg.api_key.trim();
        if incoming.is_empty() || incoming == "***" || incoming == existing.masked().api_key {
            cfg.api_key = existing.api_key.clone();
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
    };
    {
        let list = state.providers.lock().await;
        if let Some(existing) = list.iter().find(|p| p.id == cfg.id) {
            let incoming = cfg.api_key.trim();
            if incoming.is_empty() || incoming == "***" || incoming == existing.masked().api_key {
                cfg.api_key = existing.api_key.clone();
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

async fn list_mcp(State(state): State<AppState>) -> impl IntoResponse {
    let mut servers = state.mcp_configs.lock().await.clone();
    for live_cfg in state.mcp_registry.connected_configs().await {
        if !servers.iter().any(|s| s.name == live_cfg.name) {
            servers.insert(0, live_cfg);
        }
    }
    let tools = state.mcp_registry.all_tools().await;
    Json(json!({ "servers": servers, "tools": tools }))
}

async fn add_mcp(
    State(state): State<AppState>,
    Json(cfg): Json<McpServerConfig>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let tools = state
        .mcp_registry
        .connect_server(&cfg)
        .await
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    let mut list = state.mcp_configs.lock().await;
    if let Some(existing) = list.iter_mut().find(|c| c.name == cfg.name) {
        *existing = cfg;
    } else {
        list.push(cfg);
    }
    state
        .save_mcp_configs_disk(&list)
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(json!({ "connected_tools": tools.len() })))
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

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
