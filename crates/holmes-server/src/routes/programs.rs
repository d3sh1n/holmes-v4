//! Global overview and `AssetProgram` management routes (`/overview`, `/programs*`).

use std::collections::BTreeSet;
use std::time::Duration;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use holmes_kernel::{
    ActorRole, AssetProgramOverview, CaseOverview, CaseStore, TargetSpec, WebIntelPolicy,
    sanitize_slug,
};
use holmes_runtime::RuntimeEvent;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use super::api_err;
use super::policy_bans::seed_manual_asset_explore_intent;
use crate::{AppState, VERSION, valid_case_id};

// ---------------------------------------------------------------------------
// Global Overview & Case CRUD
// ---------------------------------------------------------------------------

pub(super) async fn get_overview(State(state): State<AppState>) -> impl IntoResponse {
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
pub(super) struct CreateOrPatchProgramReq {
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
    /// When true on program creation and targets contain Organization/DomainWildcard seeds,
    /// immediately launch an asynchronous OSINT Discovery Agent run (partial-success safe).
    #[serde(default)]
    auto_start_discovery: bool,
    #[serde(default)]
    discovery_provider_id: Option<String>,
    #[serde(default)]
    discovery_model: Option<String>,
    #[serde(default)]
    discovery_max_tool_calls: Option<u32>,
    #[serde(default)]
    discovery_auto_scan_verified_live: Option<bool>,
}

pub(super) async fn list_programs(State(state): State<AppState>) -> impl IntoResponse {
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

pub(super) async fn create_program(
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
    let mut body = serde_json::to_value(&prog).unwrap_or(Value::Null);
    if req.auto_start_discovery
        && prog
            .targets
            .values()
            .any(holmes_kernel::is_discovery_seed_target)
    {
        let launch_req = super::discovery::StartDiscoveryReq {
            provider_id: req.discovery_provider_id,
            model: req.discovery_model,
            max_tool_calls: req.discovery_max_tool_calls,
            auto_scan_verified_live: req.discovery_auto_scan_verified_live,
            ..Default::default()
        };
        let launch_val = match super::discovery::start_program_discovery_inner(
            state,
            prog.id.clone(),
            launch_req,
        )
        .await
        {
            Ok(v) => v,
            Err((_, err_json)) => json!({
                "started": false,
                "reason": "launch_error",
                "detail": err_json
                    .0
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("failed to auto-start discovery"),
            }),
        };
        if let Some(obj) = body.as_object_mut() {
            obj.insert("discovery_launch".into(), launch_val);
        }
    }
    Ok((StatusCode::CREATED, Json(body)))
}

pub(super) async fn get_program(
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
            if let Some(idx) =
                holmes_kernel::ProjectionSqliteIndex::open_if_fresh_for_state(&store, &st)
                && let Ok(summary) = idx.query_findings_summary()
            {
                for f in summary.findings {
                    findings.push(json!({ "case_id": cid, "finding": f }));
                }
            } else {
                for f in st.findings.values() {
                    findings.push(json!({ "case_id": cid, "finding": f }));
                }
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

pub(super) async fn patch_program(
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
pub(super) struct DeleteProgramQuery {
    #[serde(default)]
    delete_cases: bool,
}

pub(super) async fn delete_program(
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
    // Cancel any live Discovery Agent runs before removing the program directory so background
    // tasks cannot write state back after deletion.
    super::discovery::cancel_program_discovery_tasks(&state, &program_id).await;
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
pub(super) struct ProgramTargetsReq {
    #[serde(default)]
    add: Vec<TargetSpec>,
    #[serde(default)]
    remove_keys: Vec<String>,
}

pub(super) async fn post_program_targets(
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
                && (!st.policy.isolate_case_scope
                    || holmes_kernel::is_dedicated_isolated_program_id(&program_id, &st.case_id))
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
pub(super) struct ProgramAssetDecisionReq {
    approve: bool,
    reason: String,
}

pub(super) async fn decide_program_asset(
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
                && (!st.policy.isolate_case_scope
                    || holmes_kernel::is_dedicated_isolated_program_id(&program_id, &st.case_id))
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
pub(super) struct WriteProgramSharedReq {
    filename: String,
    content: String,
    #[serde(default)]
    replace: bool,
    #[serde(default)]
    base_content: Option<String>,
    #[serde(default)]
    delete_role: Option<String>,
}

pub(super) async fn write_program_shared_file(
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
                    let is_child = CaseStore::new(&dir).read_arc().ok().is_some_and(|st| {
                        st.program_id.as_deref() == Some(program_id.as_str())
                            && (!st.policy.isolate_case_scope
                                || holmes_kernel::is_dedicated_isolated_program_id(
                                    &program_id,
                                    &st.case_id,
                                ))
                    });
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
        let (prog_deleted_lines, prog_tombstones) = if req.filename == "RECON_STATE.md" {
            let eff_base = if req.replace && req.base_content.is_none() {
                None
            } else {
                req.base_content
                    .as_deref()
                    .filter(|b| !b.trim().is_empty())
                    .or(existing_prog.as_deref())
            };
            let (_, new_tombs) = holmes_kernel::diff_operator_recon_edit(eff_base, &req.content);
            let mut merged_tombs = if req.replace && req.base_content.is_none() {
                std::collections::BTreeSet::new()
            } else {
                pstore
                    .read_shared_file(&program_id, "recon_tombstones.json")
                    .map(|raw| holmes_kernel::parse_tombstones_json_or_lines(&raw))
                    .unwrap_or_default()
            };
            for t in new_tombs {
                if merged_tombs.len() >= holmes_kernel::MAX_RECON_TOMBSTONES {
                    break;
                }
                merged_tombs.insert(t);
            }
            for line in req.content.lines() {
                let tr = line.trim();
                if !tr.is_empty() {
                    merged_tombs.remove(&holmes_kernel::operator_line_tombstone_key(tr));
                }
            }
            if !merged_tombs.is_empty() {
                let _ = pstore.write_shared_file(
                    &program_id,
                    "recon_tombstones.json",
                    &holmes_kernel::serialize_tombstones_capped(&merged_tombs),
                );
            }
            let del_lines = if !req.replace {
                crate::compute_recon_deleted_lines(eff_base, &req.content)
            } else {
                std::collections::HashSet::new()
            };
            (del_lines, merged_tombs)
        } else {
            (
                std::collections::HashSet::new(),
                std::collections::BTreeSet::new(),
            )
        };
        let mut child_brokers = Vec::new();
        for (cid, dir) in state.list_case_dirs() {
            let matches_prog = CaseStore::new(&dir).read_arc().ok().is_some_and(|st| {
                st.program_id.as_deref() == Some(program_id.as_str())
                    && (!st.policy.isolate_case_scope
                        || holmes_kernel::is_dedicated_isolated_program_id(
                            &program_id,
                            &st.case_id,
                        ))
            });
            if !matches_prog {
                continue;
            }
            if let Some(broker) = state.ensure_live_broker(&cid).await {
                if req.filename == "RECON_STATE.md" && !req.replace {
                    let cur_case_recon = broker
                        .fs_read("RECON_STATE.md", None, None)
                        .ok()
                        .map(|raw| holmes_kernel::diff_operator_recon_edit(None, &raw).0);
                    let pruned_case = crate::apply_recon_line_deletions(
                        cur_case_recon.as_deref(),
                        &prog_deleted_lines,
                    );
                    let child_base = req
                        .base_content
                        .as_deref()
                        .filter(|b| !b.trim().is_empty())
                        .or(existing_prog.as_deref())
                        .map(|b| holmes_kernel::diff_operator_recon_edit(None, b).0);
                    final_content = crate::merge_recon_markdown_three_way(
                        child_base.as_deref(),
                        Some(&pruned_case),
                        &final_content,
                    );
                }
                child_brokers.push(broker);
            }
        }
        if req.filename == "RECON_STATE.md" {
            let _ = pstore.write_shared_file(&program_id, "RECON_STATE.md", &final_content);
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
            if req.filename == "RECON_STATE.md" {
                let _ =
                    broker.ingest_operator_recon_edit(None, &final_content, true, &prog_tombstones);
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
