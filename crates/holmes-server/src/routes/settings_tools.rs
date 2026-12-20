//! Settings routes for Local Managed Toolchain, DNS Wordlists, Declared Local CLI Tools,
//! Asset Intercept Gate, and External Discovery Sources (ScopeSentry MCP, FOFA, Hunter).

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use holmes_kernel::{
    AssetGateConfig, DeclaredShellToolsConfig, WordlistTier, load_asset_gate_config,
    load_declared_shell_tools, load_external_sources_config, new_asset_gate_rule_id,
    save_asset_gate_config, save_declared_shell_tools, save_external_sources_config, unix_millis,
};
use holmes_runtime::{
    ALL_MANAGED_DISCOVERY_TOOLS, CORE_DISCOVERY_TOOLS, EXTENDED_DISCOVERY_TOOLS,
    inspect_declared_shell_tools, install_managed_tool, local_toolchain_doctor,
    local_toolchain_status, scopesentry_list_projects, scopesentry_list_tasks,
    scopesentry_test_status, sync_managed_wordlist,
};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use super::api_err;
use crate::{AppState, ToolInstallTask, ToolInstallTaskItem};

const MAX_RETAINED_TOOL_TASKS: usize = 32;

fn new_tool_task_id() -> String {
    format!("tooltask-{}", &Uuid::new_v4().simple().to_string()[..10])
}

async fn prune_old_tool_tasks(state: &AppState) {
    let mut map = state.tool_tasks.lock().await;
    if map.len() <= MAX_RETAINED_TOOL_TASKS {
        return;
    }
    let mut ordered: Vec<(String, u64)> = map
        .iter()
        .filter(|(_, t)| t.status != "running")
        .map(|(id, t)| (id.clone(), t.created_at_ms))
        .collect();
    ordered.sort_by_key(|(_, ts)| *ts);
    let to_drop = map.len().saturating_sub(MAX_RETAINED_TOOL_TASKS);
    for (id, _) in ordered.into_iter().take(to_drop) {
        map.remove(&id);
    }
}

/// GET /api/settings/tools/local
pub(super) async fn get_local_tools_status(State(state): State<AppState>) -> Json<Value> {
    let status = local_toolchain_status(&state.root_dir);
    Json(serde_json::to_value(status).unwrap_or(Value::Null))
}

#[derive(Deserialize, Default)]
pub(super) struct InstallLocalToolsReq {
    #[serde(default)]
    pub tools: Vec<String>,
    #[serde(default)]
    pub github_mirror: Option<String>,
}

/// POST /api/settings/tools/local/install
pub(super) async fn post_install_local_tools(
    State(state): State<AppState>,
    Json(req): Json<InstallLocalToolsReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let requested: Vec<String> = if req.tools.is_empty() {
        CORE_DISCOVERY_TOOLS
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    } else {
        let mut expanded = Vec::new();
        for raw in &req.tools {
            let clean = raw.trim().to_ascii_lowercase();
            match clean.as_str() {
                "all" => {
                    for t in ALL_MANAGED_DISCOVERY_TOOLS {
                        if !expanded.iter().any(|x| x == t) {
                            expanded.push((*t).to_string());
                        }
                    }
                }
                "core" => {
                    for t in CORE_DISCOVERY_TOOLS {
                        if !expanded.iter().any(|x| x == t) {
                            expanded.push((*t).to_string());
                        }
                    }
                }
                "extended" => {
                    for t in EXTENDED_DISCOVERY_TOOLS {
                        if !expanded.iter().any(|x| x == t) {
                            expanded.push((*t).to_string());
                        }
                    }
                }
                name if ALL_MANAGED_DISCOVERY_TOOLS.contains(&name) => {
                    if !expanded.iter().any(|x| x == name) {
                        expanded.push(name.to_string());
                    }
                }
                other => {
                    return Err(api_err(
                        StatusCode::BAD_REQUEST,
                        format!(
                            "unsupported managed tool '{other}'; allowed: {}, core, extended, all",
                            ALL_MANAGED_DISCOVERY_TOOLS.join(", ")
                        ),
                    ));
                }
            }
        }
        expanded
    };

    let task_id = new_tool_task_id();
    let now = unix_millis();
    let task = ToolInstallTask {
        task_id: task_id.clone(),
        kind: "tools_install".into(),
        status: "running".into(),
        items: requested
            .iter()
            .map(|t| ToolInstallTaskItem {
                name: t.clone(),
                status: "pending".into(),
                detail: String::new(),
            })
            .collect(),
        created_at_ms: now,
        updated_at_ms: now,
        error: None,
    };
    state
        .tool_tasks
        .lock()
        .await
        .insert(task_id.clone(), task.clone());
    prune_old_tool_tasks(&state).await;

    let state_bg = state.clone();
    let task_id_bg = task_id.clone();
    let mirror = req.github_mirror.clone();
    let proxy = state.get_global_proxy_config();
    tokio::spawn(async move {
        let mut any_failed = false;
        let mut errors = Vec::new();
        for (idx, tool_name) in requested.iter().enumerate() {
            {
                let mut guard = state_bg.tool_tasks.lock().await;
                if let Some(t) = guard.get_mut(&task_id_bg) {
                    if let Some(item) = t.items.get_mut(idx) {
                        item.status = "running".into();
                        item.detail = "downloading & verifying SHA-256".into();
                    }
                    t.updated_at_ms = unix_millis();
                }
            }
            let res = install_managed_tool(
                &state_bg.root_dir,
                tool_name,
                mirror.as_deref(),
                proxy.as_ref(),
            )
            .await;
            let mut guard = state_bg.tool_tasks.lock().await;
            if let Some(t) = guard.get_mut(&task_id_bg) {
                match res {
                    Ok(st) => {
                        if let Some(item) = t.items.get_mut(idx) {
                            item.status = "completed".into();
                            item.detail = format!(
                                "installed {} ({})",
                                st.detected_version.as_deref().unwrap_or(&st.pinned_version),
                                st.binary_path.as_deref().unwrap_or("ok")
                            );
                        }
                    }
                    Err(err) => {
                        any_failed = true;
                        errors.push(format!("{tool_name}: {err}"));
                        if let Some(item) = t.items.get_mut(idx) {
                            item.status = "failed".into();
                            item.detail = err.to_string();
                        }
                    }
                }
                t.updated_at_ms = unix_millis();
            }
        }
        let mut guard = state_bg.tool_tasks.lock().await;
        if let Some(t) = guard.get_mut(&task_id_bg) {
            t.status = if any_failed {
                "failed".into()
            } else {
                "completed".into()
            };
            if !errors.is_empty() {
                t.error = Some(errors.join("; "));
            }
            t.updated_at_ms = unix_millis();
        }
    });

    Ok(Json(json!({
        "task_id": task_id,
        "status": "running",
        "task": task,
    })))
}

#[derive(Deserialize, Default)]
pub(super) struct SyncWordlistsReq {
    #[serde(default)]
    pub tiers: Vec<WordlistTier>,
    #[serde(default)]
    pub raw_mirror: Option<String>,
}

/// POST /api/settings/tools/local/wordlists/sync
pub(super) async fn post_sync_local_wordlists(
    State(state): State<AppState>,
    Json(req): Json<SyncWordlistsReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let tiers: Vec<WordlistTier> = if req.tiers.is_empty() {
        vec![WordlistTier::Quick, WordlistTier::Standard]
    } else {
        if req.tiers.contains(&WordlistTier::Off) {
            return Err(api_err(
                StatusCode::BAD_REQUEST,
                "wordlist tier 'off' cannot be synced",
            ));
        }
        req.tiers
    };

    let task_id = new_tool_task_id();
    let now = unix_millis();
    let task = ToolInstallTask {
        task_id: task_id.clone(),
        kind: "wordlists_sync".into(),
        status: "running".into(),
        items: tiers
            .iter()
            .map(|t| ToolInstallTaskItem {
                name: t.as_str().to_string(),
                status: "pending".into(),
                detail: String::new(),
            })
            .collect(),
        created_at_ms: now,
        updated_at_ms: now,
        error: None,
    };
    state
        .tool_tasks
        .lock()
        .await
        .insert(task_id.clone(), task.clone());
    prune_old_tool_tasks(&state).await;

    let state_bg = state.clone();
    let task_id_bg = task_id.clone();
    let raw_mirror = req.raw_mirror.clone();
    let proxy = state.get_global_proxy_config();
    tokio::spawn(async move {
        let mut any_failed = false;
        let mut errors = Vec::new();
        for (idx, tier) in tiers.iter().copied().enumerate() {
            {
                let mut guard = state_bg.tool_tasks.lock().await;
                if let Some(t) = guard.get_mut(&task_id_bg) {
                    if let Some(item) = t.items.get_mut(idx) {
                        item.status = "running".into();
                        item.detail = "downloading & sanitizing DNS labels".into();
                    }
                    t.updated_at_ms = unix_millis();
                }
            }
            let res = sync_managed_wordlist(
                &state_bg.root_dir,
                tier,
                raw_mirror.as_deref(),
                proxy.as_ref(),
            )
            .await;
            let mut guard = state_bg.tool_tasks.lock().await;
            if let Some(t) = guard.get_mut(&task_id_bg) {
                match res {
                    Ok(st) => {
                        if let Some(item) = t.items.get_mut(idx) {
                            item.status = "completed".into();
                            item.detail = format!("{} labels ({})", st.line_count, st.filename);
                        }
                    }
                    Err(err) => {
                        any_failed = true;
                        errors.push(format!("{}: {err}", tier.as_str()));
                        if let Some(item) = t.items.get_mut(idx) {
                            item.status = "failed".into();
                            item.detail = err.to_string();
                        }
                    }
                }
                t.updated_at_ms = unix_millis();
            }
        }
        let mut guard = state_bg.tool_tasks.lock().await;
        if let Some(t) = guard.get_mut(&task_id_bg) {
            t.status = if any_failed {
                "failed".into()
            } else {
                "completed".into()
            };
            if !errors.is_empty() {
                t.error = Some(errors.join("; "));
            }
            t.updated_at_ms = unix_millis();
        }
    });

    Ok(Json(json!({
        "task_id": task_id,
        "status": "running",
        "task": task,
    })))
}

/// POST /api/settings/tools/local/doctor
pub(super) async fn post_local_tools_doctor(State(state): State<AppState>) -> Json<Value> {
    let report = local_toolchain_doctor(&state.root_dir).await;
    Json(serde_json::to_value(report).unwrap_or(Value::Null))
}

/// GET /api/settings/tools/tasks/{task_id}
pub(super) async fn get_tool_task(
    State(state): State<AppState>,
    Path(task_id): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let guard = state.tool_tasks.lock().await;
    let Some(task) = guard.get(&task_id) else {
        return Err(api_err(StatusCode::NOT_FOUND, "tool task not found"));
    };
    Ok(Json(serde_json::to_value(task).unwrap_or(Value::Null)))
}

// =========================================================================
// Declared Local Shell CLI Tools (ARTEX kind="shell" zero-schema pattern)
// =========================================================================

/// GET /api/settings/tools/declared
pub(super) async fn get_declared_shell_tools(
    State(state): State<AppState>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let config = load_declared_shell_tools(&state.root_dir)
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let statuses = inspect_declared_shell_tools(&state.root_dir);
    Ok(Json(json!({
        "config": config,
        "statuses": statuses,
    })))
}

/// PUT /api/settings/tools/declared
pub(super) async fn put_declared_shell_tools(
    State(state): State<AppState>,
    Json(cfg): Json<DeclaredShellToolsConfig>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let saved = save_declared_shell_tools(&state.root_dir, cfg)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    let statuses = inspect_declared_shell_tools(&state.root_dir);
    Ok(Json(json!({
        "config": saved,
        "statuses": statuses,
    })))
}

// =========================================================================
// Asset Intercept Gate (Global Blacklist / Whitelist)
// =========================================================================

/// GET /api/settings/asset-gate
pub(super) async fn get_asset_gate(
    State(state): State<AppState>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let cfg = load_asset_gate_config(&state.root_dir)
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(serde_json::to_value(cfg).unwrap_or(Value::Null)))
}

/// PUT /api/settings/asset-gate
pub(super) async fn put_asset_gate(
    State(state): State<AppState>,
    Json(mut cfg): Json<AssetGateConfig>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    for rule in &mut cfg.rules {
        if rule.id.trim().is_empty() {
            rule.id = new_asset_gate_rule_id();
        }
    }
    let saved = save_asset_gate_config(&state.root_dir, cfg)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(serde_json::to_value(saved).unwrap_or(Value::Null)))
}

// =========================================================================
// External Discovery Sources (ScopeSentry MCP, FOFA, Hunter)
// =========================================================================

/// GET /api/settings/discovery-sources
pub(super) async fn get_discovery_sources(
    State(state): State<AppState>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let cfg = load_external_sources_config(&state.root_dir)
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(
        serde_json::to_value(cfg.redacted_view()).unwrap_or(Value::Null),
    ))
}

#[derive(Deserialize, Default)]
pub(super) struct PutDiscoverySourcesReq {
    #[serde(default)]
    pub scopesentry_enabled: Option<bool>,
    #[serde(default)]
    pub scopesentry_url: Option<String>,
    #[serde(default)]
    pub scopesentry_api_key: Option<String>,
    #[serde(default)]
    pub clear_scopesentry_api_key: Option<bool>,
    #[serde(default)]
    pub scopesentry_insecure_tls: Option<bool>,

    #[serde(default)]
    pub fofa_enabled: Option<bool>,
    #[serde(default)]
    pub fofa_email: Option<String>,
    #[serde(default)]
    pub fofa_api_key: Option<String>,
    #[serde(default)]
    pub clear_fofa_api_key: Option<bool>,
    #[serde(default)]
    pub fofa_base_url: Option<String>,
    #[serde(default)]
    pub fofa_max_results: Option<u32>,

    #[serde(default)]
    pub hunter_enabled: Option<bool>,
    #[serde(default)]
    pub hunter_api_key: Option<String>,
    #[serde(default)]
    pub clear_hunter_api_key: Option<bool>,
    #[serde(default)]
    pub hunter_base_url: Option<String>,
    #[serde(default)]
    pub hunter_max_results: Option<u32>,
}

/// PUT /api/settings/discovery-sources
pub(super) async fn put_discovery_sources(
    State(state): State<AppState>,
    Json(req): Json<PutDiscoverySourcesReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let mut cfg = load_external_sources_config(&state.root_dir).unwrap_or_default();

    if let Some(v) = req.scopesentry_enabled {
        cfg.scopesentry.enabled = v;
    }
    if let Some(v) = req.scopesentry_url {
        cfg.scopesentry.url = v.trim().to_string();
    }
    if req.clear_scopesentry_api_key == Some(true) {
        cfg.scopesentry.api_key.clear();
    } else if let Some(k) = req.scopesentry_api_key {
        let trimmed = k.trim();
        if !trimmed.is_empty() && trimmed != "***" {
            cfg.scopesentry.api_key = trimmed.to_string();
        }
    }
    if let Some(v) = req.scopesentry_insecure_tls {
        cfg.scopesentry.insecure_tls = v;
    }

    if let Some(v) = req.fofa_enabled {
        cfg.fofa.enabled = v;
    }
    if let Some(v) = req.fofa_email {
        cfg.fofa.email = v.trim().to_string();
    }
    if req.clear_fofa_api_key == Some(true) {
        cfg.fofa.api_key.clear();
    } else if let Some(k) = req.fofa_api_key {
        let trimmed = k.trim();
        if !trimmed.is_empty() && trimmed != "***" {
            cfg.fofa.api_key = trimmed.to_string();
        }
    }
    if let Some(v) = req.fofa_base_url {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            cfg.fofa.base_url = trimmed.to_string();
        }
    }
    if let Some(v) = req.fofa_max_results {
        cfg.fofa.max_results = v.clamp(1, 1_000);
    }

    if let Some(v) = req.hunter_enabled {
        cfg.hunter.enabled = v;
    }
    if req.clear_hunter_api_key == Some(true) {
        cfg.hunter.api_key.clear();
    } else if let Some(k) = req.hunter_api_key {
        let trimmed = k.trim();
        if !trimmed.is_empty() && trimmed != "***" {
            cfg.hunter.api_key = trimmed.to_string();
        }
    }
    if let Some(v) = req.hunter_base_url {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            cfg.hunter.base_url = trimmed.to_string();
        }
    }
    if let Some(v) = req.hunter_max_results {
        cfg.hunter.max_results = v.clamp(1, 1_000);
    }

    let saved = save_external_sources_config(&state.root_dir, cfg)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(
        serde_json::to_value(saved.redacted_view()).unwrap_or(Value::Null),
    ))
}

#[derive(Deserialize, Default)]
pub(super) struct ScopeSentryBrowseQuery {
    #[serde(default)]
    pub page: Option<u32>,
    #[serde(default)]
    pub size: Option<u32>,
    #[serde(default)]
    pub search: Option<String>,
}

/// GET /api/settings/discovery-sources/scopesentry/status
pub(super) async fn get_scopesentry_status(
    State(state): State<AppState>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let cfg = load_external_sources_config(&state.root_dir)
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let proxy = state.get_global_proxy_config();
    let view = scopesentry_test_status(&cfg.scopesentry, proxy.as_ref()).await;
    Ok(Json(serde_json::to_value(view).unwrap_or(Value::Null)))
}

/// GET /api/settings/discovery-sources/scopesentry/projects
pub(super) async fn get_scopesentry_projects(
    State(state): State<AppState>,
    Query(q): Query<ScopeSentryBrowseQuery>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let cfg = load_external_sources_config(&state.root_dir)
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let proxy = state.get_global_proxy_config();
    let res = scopesentry_list_projects(
        &cfg.scopesentry,
        q.page.unwrap_or(1),
        q.size.unwrap_or(30),
        q.search.as_deref(),
        proxy.as_ref(),
    )
    .await
    .map_err(|e| api_err(StatusCode::BAD_GATEWAY, e.to_string()))?;
    Ok(Json(res))
}

/// GET /api/settings/discovery-sources/scopesentry/tasks
pub(super) async fn get_scopesentry_tasks(
    State(state): State<AppState>,
    Query(q): Query<ScopeSentryBrowseQuery>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let cfg = load_external_sources_config(&state.root_dir)
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let proxy = state.get_global_proxy_config();
    let res = scopesentry_list_tasks(
        &cfg.scopesentry,
        q.page.unwrap_or(1),
        q.size.unwrap_or(30),
        q.search.as_deref(),
        proxy.as_ref(),
    )
    .await
    .map_err(|e| api_err(StatusCode::BAD_GATEWAY, e.to_string()))?;
    Ok(Json(res))
}
