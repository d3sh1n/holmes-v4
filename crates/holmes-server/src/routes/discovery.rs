//! Program-level Asset Discovery routes (independent from the Case testing engine).
//!
//! Endpoints:
//! - `GET    /api/programs/{program_id}/discovery` — inventory + server-side page + runs + stats + schedules + linked case summaries
//! - `GET    /api/programs/{program_id}/discovery/export` — export filtered inventory (`csv` | `json` | `urls` | `hosts` | `endpoints`)
//! - `POST   /api/programs/{program_id}/discovery/start` — start Discovery run (supports 0-token `pipeline_only`)
//! - `POST   /api/programs/{program_id}/discovery/runs/{run_id}/cancel` — request cancellation
//! - `GET    /api/programs/{program_id}/discovery/diff` — high-signal run delta report
//! - `GET    /api/programs/{program_id}/discovery/schedules` — list recurring cron schedules
//! - `POST   /api/programs/{program_id}/discovery/schedules` — create/update cron schedule
//! - `DELETE /api/programs/{program_id}/discovery/schedules/{schedule_id}` — delete cron schedule
//! - `POST   /api/programs/{program_id}/discovery/schedules/{schedule_id}/run-now` — trigger schedule immediately
//! - `POST   /api/programs/{program_id}/discovery/sync/scopesentry` — pull ScopeSentry MCP project/task assets
//! - `POST   /api/programs/{program_id}/discovery/import/intel` — direct FOFA / Hunter query import
//! - `POST   /api/programs/{program_id}/inventory/manual` — manually add an asset (enforces Asset Intercept Gate)
//! - `PATCH  /api/programs/{program_id}/inventory/{asset_id}` — update operator notes, tags, and review flag
//! - `POST   /api/programs/{program_id}/inventory/{asset_id}/decision` — approve / reject / restore / revoke_scope
//! - `POST   /api/programs/{program_id}/inventory/batch-decision` — batch reversible decisions
//! - `POST   /api/programs/{program_id}/inventory/mark-reviewed` — clear review triage flags
//! - `POST   /api/programs/{program_id}/discovery/launch-scan` — approve selected assets, seed PT Case handoff context/endpoints/goals, & launch Case

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use holmes_agent::{
    DiscoveryAgentOptions, DiscoveryTriageOptions, build_provider, discovery_cancel_channel,
    run_discovery_agent, run_discovery_triage_curator,
};
use holmes_kernel::{
    ActorRole, AssetConfidence, AssetKind, AssetLifecycle, AssetRecord, AssetSource,
    AttributionEvidence, CaseStore, CognitionNote, DiscoveryAiMode, DiscoveryPolicy, DiscoveryRun,
    DiscoveryRunProfile, DiscoveryRunStatus, DiscoverySchedule, DiscoveryStore,
    EndpointCoverageNode, ImportedTrafficSummary, InventoryQuery, MAX_IMPORTED_TRAFFIC_ENTRIES,
    MissionMode, NoteKind, OPERATOR_RECON_NOTE_ID, OverlapPolicy, ReconContractFacet, ReviewFlag,
    SandboxMode, TargetSpec, WebIntelPolicy, WordlistTier, asset_priority_score,
    build_recon_contract_note_id, clip_unicode_chars, collapse_single_line_recon,
    evaluate_asset_gate, is_discovery_seed_target, load_asset_gate_config,
    load_external_sources_config, new_asset_record, new_discovery_run_id,
    new_discovery_schedule_id, normalize_web_origin_url, target_spec_for_asset_with_options,
    unix_millis,
};
use holmes_runtime::{
    approximate_root_domain, import_external_intel_into_program, scopesentry_sync_into_program,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::OwnedSemaphorePermit;

use super::api_err;
use super::cases::{CreateCaseReq, InitialGoalReq, create_case_inner};
use super::missions::{StartMissionReq, start_mission_inner};
use crate::scheduler::{
    build_start_req_from_schedule, next_cron_run_ms, on_discovery_run_finished, parse_cron_expr,
};
use crate::{AppState, DiscoveryTaskHandle, DiscoveryTriageJobStatus, valid_case_id};

const MAX_BATCH_DECISION_IDS: usize = 200;
const MAX_LAUNCH_SCAN_ASSETS: usize = 50;

#[derive(Deserialize, Default, Clone)]
pub(crate) struct StartDiscoveryReq {
    #[serde(default)]
    pub provider_id: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    /// Optional subset of the Program's Organization / DomainWildcard target keys.
    #[serde(default)]
    pub seed_target_keys: Option<Vec<String>>,
    #[serde(default)]
    pub max_tool_calls: Option<u32>,
    #[serde(default)]
    pub max_agent_steps: Option<u32>,
    #[serde(default)]
    pub max_assets_per_run: Option<u32>,
    #[serde(default)]
    pub max_subdomains_per_run: Option<u32>,
    #[serde(default)]
    pub allow_http_probe: Option<bool>,
    #[serde(default)]
    pub allow_dns_enum: Option<bool>,
    #[serde(default)]
    pub allow_ct_search: Option<bool>,
    #[serde(default)]
    pub allow_alt_sources: Option<bool>,
    #[serde(default)]
    pub allow_rdap_lookup: Option<bool>,
    #[serde(default)]
    pub allow_mcp_tools: Option<bool>,
    #[serde(default)]
    pub run_profile: Option<DiscoveryRunProfile>,
    #[serde(default)]
    pub wordlist_tier: Option<WordlistTier>,
    #[serde(default)]
    pub ai_mode: Option<DiscoveryAiMode>,
    #[serde(default)]
    pub enable_alterx: Option<bool>,
    #[serde(default)]
    pub enable_tlsx: Option<bool>,
    #[serde(default)]
    pub enable_port_scan: Option<bool>,
    #[serde(default)]
    pub enable_katana: Option<bool>,
    #[serde(default)]
    pub enable_gau: Option<bool>,
    #[serde(default)]
    pub enable_spa_js_harvest: Option<bool>,
    #[serde(default)]
    pub enable_external_intel: Option<bool>,
    #[serde(default)]
    pub max_review_passes: Option<u32>,
    #[serde(default)]
    pub max_pipeline_jobs: Option<u32>,
    #[serde(default)]
    pub local_rate_limit_qps: Option<u32>,
    #[serde(default)]
    pub auto_scan_verified_live: Option<bool>,
    #[serde(default)]
    pub auto_scan_max_assets: Option<u32>,
    #[serde(default)]
    pub schedule_id: Option<String>,
}

#[derive(Deserialize, Default)]
pub(super) struct DiscoveryListQuery {
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub lifecycle: Option<AssetLifecycle>,
    #[serde(default)]
    pub kind: Option<AssetKind>,
    #[serde(default)]
    pub review_flag: Option<ReviewFlag>,
    #[serde(default)]
    pub alive_only: Option<bool>,
    #[serde(default)]
    pub has_endpoints_only: Option<bool>,
    #[serde(default)]
    pub resolved_only: Option<bool>,
    #[serde(default)]
    pub root_domain: Option<String>,
    #[serde(default)]
    pub tag: Option<String>,
    #[serde(default)]
    pub exclude_tag: Option<String>,
    #[serde(default)]
    pub sort_by: Option<String>,
    /// When `true`, omits the full `inventory.assets` map from the response (returning only the
    /// requested `page` + `stats` + `runs`), eliminating multi-megabyte polling overhead.
    #[serde(default)]
    pub compact: Option<bool>,
    #[serde(default)]
    pub page: Option<usize>,
    #[serde(default)]
    pub page_size: Option<usize>,
}

#[derive(Deserialize, Default)]
pub(super) struct DiscoveryExportQuery {
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub lifecycle: Option<AssetLifecycle>,
    #[serde(default)]
    pub kind: Option<AssetKind>,
    #[serde(default)]
    pub review_flag: Option<ReviewFlag>,
    #[serde(default)]
    pub alive_only: Option<bool>,
    #[serde(default)]
    pub has_endpoints_only: Option<bool>,
    #[serde(default)]
    pub resolved_only: Option<bool>,
    #[serde(default)]
    pub root_domain: Option<String>,
    #[serde(default)]
    pub tag: Option<String>,
    #[serde(default)]
    pub exclude_tag: Option<String>,
    #[serde(default)]
    pub sort_by: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct ManualAddAssetReq {
    pub kind: AssetKind,
    pub value: String,
    #[serde(default)]
    pub root_domain: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub auto_approve: Option<bool>,
}

#[derive(Deserialize)]
pub(super) struct ManualBatchAddAssetsReq {
    pub entries: Vec<String>,
    #[serde(default)]
    pub default_kind: Option<AssetKind>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub auto_approve: Option<bool>,
}

#[derive(Deserialize, Default)]
pub(super) struct UpdateAssetMetadataReq {
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub clear_notes: Option<bool>,
    #[serde(default)]
    pub tags: Option<Vec<String>>,
    #[serde(default)]
    pub review_flag: Option<ReviewFlag>,
}

#[derive(Deserialize)]
pub(super) struct InventoryDecisionReq {
    pub decision: String,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub as_wildcard: Option<bool>,
}

#[derive(Deserialize)]
pub(super) struct BatchInventoryDecisionReq {
    pub asset_ids: Vec<String>,
    pub decision: String,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub as_wildcard: Option<bool>,
}

#[derive(Deserialize)]
pub(super) struct MarkReviewedReq {
    pub asset_ids: Vec<String>,
    #[serde(default)]
    pub run_id: Option<String>,
}

#[derive(Deserialize, Default)]
pub(super) struct DiscoveryDiffQuery {
    #[serde(default)]
    pub run_id: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct UpsertScheduleReq {
    #[serde(default)]
    pub id: Option<String>,
    pub name: String,
    #[serde(default)]
    pub enabled: Option<bool>,
    pub cron_expr: String,
    #[serde(default)]
    pub run_profile: Option<DiscoveryRunProfile>,
    #[serde(default)]
    pub wordlist_tier: Option<WordlistTier>,
    #[serde(default)]
    pub ai_mode: Option<DiscoveryAiMode>,
    #[serde(default)]
    pub enable_alterx: Option<bool>,
    #[serde(default)]
    pub enable_tlsx: Option<bool>,
    #[serde(default)]
    pub enable_port_scan: Option<bool>,
    #[serde(default)]
    pub enable_katana: Option<bool>,
    #[serde(default)]
    pub enable_gau: Option<bool>,
    #[serde(default)]
    pub enable_spa_js_harvest: Option<bool>,
    #[serde(default)]
    pub enable_external_intel: Option<bool>,
    #[serde(default)]
    pub seed_target_keys: Option<Vec<String>>,
    #[serde(default)]
    pub overlap_policy: Option<OverlapPolicy>,
    #[serde(default)]
    pub max_consecutive_failures: Option<u32>,
}

#[derive(Deserialize)]
pub(super) struct ScopeSentrySyncReq {
    pub dimension: String,
    pub targets: Vec<String>,
    #[serde(default)]
    pub asset_types: Vec<String>,
    #[serde(default)]
    pub page_size: Option<usize>,
}

#[derive(Deserialize)]
pub(super) struct ExternalIntelImportReq {
    pub source: String,
    pub query: String,
}

#[derive(Deserialize, Default)]
pub(super) struct LaunchDiscoveryScanReq {
    #[serde(default)]
    pub asset_ids: Vec<String>,
    /// Optional Red-Team Triage campaign ID (`DiscoveryTriageReport::recommended_campaigns[].id`).
    /// When supplied, missing `asset_ids`, `objective`, `initial_goals`, `campaign_title`, and
    /// `preconditions` are automatically hydrated from the persisted `triage_report.json` with zero
    /// manual form input.
    #[serde(default)]
    pub campaign_id: Option<String>,
    #[serde(default)]
    pub objective: Option<String>,
    #[serde(default)]
    pub case_id: Option<String>,
    #[serde(default)]
    pub provider_id: Option<String>,
    #[serde(default)]
    pub as_wildcard: Option<bool>,
    #[serde(default)]
    pub auto_start: Option<bool>,
    #[serde(default)]
    pub mission_mode: Option<MissionMode>,
    #[serde(default)]
    pub max_concurrent_workers: Option<u32>,
    #[serde(default)]
    pub isolate_case_scope: Option<bool>,
    #[serde(default)]
    pub ignore_risk_approvals: Option<bool>,
    #[serde(default)]
    pub sandbox: Option<SandboxMode>,
    /// When `true` (default), inject structured Discovery context (`workspace/discovery_handoff.json`,
    /// `CognitionNote`s -> materialized `RECON_STATE.md`, pre-discovered endpoints into the Case
    /// EndpointLedger with `on_wire = false`, and prioritized initial `Goal`s).
    #[serde(default)]
    pub seed_handoff_context: Option<bool>,
    /// Optional explicit initial goals (e.g. campaign `attack_vectors` edited by operator in the
    /// Red-Team AI Board Create Case modal). Merged ahead of auto-generated discovery goals.
    #[serde(default)]
    pub initial_goals: Option<Vec<InitialGoalReq>>,
    /// Optional Red-Team campaign title persisted into `discovery_handoff.json` & `RECON_STATE`.
    #[serde(default)]
    pub campaign_title: Option<String>,
    /// Optional tactical preconditions (e.g. baseline account/token setup) persisted into handoff.
    #[serde(default)]
    pub preconditions: Option<Vec<String>>,
    /// Optional Web Vulnerability Intelligence policy override for the created Case.
    #[serde(default)]
    pub web_intel: Option<WebIntelPolicy>,
}

fn validate_program_id(program_id: &str) -> Result<(), (StatusCode, Json<Value>)> {
    if !valid_case_id(program_id) {
        return Err(api_err(StatusCode::BAD_REQUEST, "invalid program id"));
    }
    Ok(())
}

fn map_discovery_store_err(err: holmes_kernel::Error) -> (StatusCode, Json<Value>) {
    match err {
        holmes_kernel::Error::Denied(msg) if msg.contains("not found") => {
            api_err(StatusCode::NOT_FOUND, msg)
        }
        holmes_kernel::Error::Denied(msg) => api_err(StatusCode::BAD_REQUEST, msg),
        other => api_err(StatusCode::INTERNAL_SERVER_ERROR, other.to_string()),
    }
}

async fn live_run_ids_for_program(state: &AppState, program_id: &str) -> BTreeSet<String> {
    let tasks = state.discovery_tasks.lock().await;
    tasks
        .iter()
        .filter(|(_, h)| h.program_id == program_id)
        .map(|(id, _)| id.clone())
        .collect()
}

/// Cancel all active discovery tasks belonging to `program_id` and wait briefly for them to exit
/// before deleting the program directory or launching a replacement scheduled run.
pub(crate) async fn cancel_program_discovery_tasks(state: &AppState, program_id: &str) {
    let targets: Vec<String> = {
        let tasks = state.discovery_tasks.lock().await;
        let mut ids = Vec::new();
        for (run_id, handle) in tasks.iter() {
            if handle.program_id == program_id {
                let _ = handle.cancel_tx.send(true);
                ids.push(run_id.clone());
            }
        }
        ids
    };
    if targets.is_empty() {
        return;
    }
    for _ in 0..60 {
        let remaining = {
            let tasks = state.discovery_tasks.lock().await;
            targets.iter().any(|id| tasks.contains_key(id))
        };
        if !remaining {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let mut tasks = state.discovery_tasks.lock().await;
    for id in targets {
        tasks.remove(&id);
    }
}

/// GET /api/programs/{program_id}/discovery
pub(super) async fn get_program_discovery(
    State(state): State<AppState>,
    Path(program_id): Path<String>,
    Query(query): Query<DiscoveryListQuery>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    validate_program_id(&program_id)?;
    state
        .program_store()
        .load(&program_id)
        .map_err(|_| api_err(StatusCode::NOT_FOUND, "asset program not found"))?;
    let store = state.discovery_store();
    let live_ids = live_run_ids_for_program(&state, &program_id).await;
    let _ = store.reconcile_stale_runs(
        &program_id,
        &live_ids,
        "Discovery run interrupted (no live agent task)",
    );
    let mut inventory = store
        .load_inventory(&program_id)
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let runs = store
        .list_runs(&program_id)
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let schedules = store.load_schedules(&program_id).unwrap_or_default();

    // Auto-prune ghost `linked_case_ids` referencing deleted Case directories so UI badges never 404.
    let existing_case_ids: BTreeSet<String> = state
        .list_case_dirs()
        .into_iter()
        .map(|(cid, _)| cid)
        .collect();
    let mut had_ghosts = false;
    for asset in inventory.assets.values_mut() {
        let before = asset.linked_case_ids.len();
        asset
            .linked_case_ids
            .retain(|cid| existing_case_ids.contains(cid));
        if asset.linked_case_ids.len() < before {
            had_ghosts = true;
        }
    }
    if had_ghosts {
        let _ = store.prune_missing_linked_cases(&program_id, &existing_case_ids);
    }

    let iq = InventoryQuery {
        q: query.q,
        lifecycle: query.lifecycle,
        kind: query.kind,
        review_flag: query.review_flag,
        alive_only: query.alive_only.unwrap_or(false),
        has_endpoints_only: query.has_endpoints_only.unwrap_or(false),
        resolved_only: query.resolved_only.unwrap_or(false),
        root_domain: query.root_domain,
        tag: query.tag,
        exclude_tag: query.exclude_tag,
        sort_by: query.sort_by,
        page: query.page.unwrap_or(1),
        page_size: query.page_size.unwrap_or(100),
    };
    let page = inventory.query(&iq);
    let stats = inventory.stats();
    let running = runs
        .iter()
        .find(|r| {
            matches!(
                r.status,
                DiscoveryRunStatus::Queued | DiscoveryRunStatus::Running
            )
        })
        .map(|r| r.id.clone());

    // Reverse PT feedback: summarize every active PT Case linked to any asset in this inventory,
    // and build a tiny `asset_id -> linked_case_ids` lookup so compact=true callers (such as the
    // Red-Team AI Board) can show live linked-Case badges on every campaign & shadow pair card.
    let mut linked_ids = BTreeSet::new();
    let mut asset_case_links = BTreeMap::<String, Vec<String>>::new();
    for asset in inventory.assets.values() {
        if !asset.linked_case_ids.is_empty() {
            asset_case_links.insert(
                asset.id.clone(),
                asset.linked_case_ids.iter().cloned().collect(),
            );
            for cid in &asset.linked_case_ids {
                linked_ids.insert(cid.clone());
            }
        }
    }
    for run in &runs {
        if let Some(ref cid) = run.spawned_case_id
            && existing_case_ids.contains(cid)
        {
            linked_ids.insert(cid.clone());
        }
    }
    let mut case_summaries = BTreeMap::<String, Value>::new();
    for cid in linked_ids {
        if let Some(dir) = state.case_dir(&cid)
            && let Ok(ov) = CaseStore::new(dir).overview()
        {
            case_summaries.insert(
                cid,
                json!({
                    "case_id": ov.case_id,
                    "operational_state": ov.operational_state,
                    "execution_phase": ov.execution_phase,
                    "findings_total": ov.findings_total,
                    "findings_verified": ov.findings_verified,
                    "findings_signed": ov.findings_signed,
                    "endpoints_tracked": ov.endpoints_tracked,
                    "endpoints_unprobed": ov.endpoints_unprobed,
                    "goals_count": ov.goals_count,
                    "objective": ov.objective,
                }),
            );
        }
    }

    let inventory_payload = if query.compact == Some(true) {
        json!({
            "program_id": inventory.program_id,
            "updated_at_ms": inventory.updated_at_ms,
            "assets": {},
        })
    } else {
        json!(inventory)
    };

    let runs_payload: Value = if query.compact == Some(true) {
        let compact_runs: Vec<Value> = runs
            .iter()
            .map(|r| {
                let mut val = serde_json::to_value(r).unwrap_or_else(|_| json!({}));
                if let Some(d) = r.diff_summary.as_ref()
                    && let Some(obj) = val.as_object_mut()
                {
                    obj.insert(
                        "diff_summary".into(),
                        json!({
                            "run_id": d.run_id,
                            "baseline_run_id": d.baseline_run_id,
                            "computed_at_ms": d.computed_at_ms,
                            "total_after": d.total_after,
                            "high_signal_changes": d.high_signal_changes,
                            "new_count": d.new_asset_ids.len(),
                            "newly_alive_count": d.newly_alive_ids.len(),
                            "changed_count": d.changed_asset_ids.len(),
                            "went_offline_count": d.went_offline_ids.len(),
                            "promoted_verified_count": d.promoted_verified_ids.len(),
                        }),
                    );
                }
                val
            })
            .collect();
        Value::Array(compact_runs)
    } else {
        json!(runs)
    };

    let triage_report = store.load_triage_report(&program_id).ok().flatten();
    let triage_status = state
        .discovery_triage_jobs
        .lock()
        .await
        .get(&program_id)
        .cloned();

    Ok(Json(json!({
        "program_id": program_id,
        "inventory": inventory_payload,
        "page": page,
        "stats": stats,
        "runs": runs_payload,
        "schedules": schedules,
        "running_run_id": running,
        "case_summaries": case_summaries,
        "asset_case_links": asset_case_links,
        "triage_report": triage_report,
        "triage_status": triage_status,
    })))
}

fn csv_escape_cell(raw: &str) -> String {
    if raw.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", raw.replace('"', "\"\""))
    } else {
        raw.to_string()
    }
}

fn canonical_asset_origin(asset: &AssetRecord) -> Option<String> {
    if let Some(raw_url) = asset.liveness.url.as_deref()
        && let Some(norm) = normalize_web_origin_url(raw_url)
    {
        return Some(norm);
    }
    match asset.kind {
        AssetKind::Url => normalize_web_origin_url(&asset.value),
        AssetKind::Domain | AssetKind::Subdomain => {
            normalize_web_origin_url(&format!("https://{}", asset.value))
        }
        AssetKind::Ip => {
            let port = asset
                .open_ports
                .iter()
                .copied()
                .find(|&p| p == 443 || p == 8443 || p == 80 || p == 8080);
            match port {
                Some(80) => normalize_web_origin_url(&format!("http://{}", asset.value)),
                Some(8080) => normalize_web_origin_url(&format!("http://{}:8080", asset.value)),
                Some(8443) => normalize_web_origin_url(&format!("https://{}:8443", asset.value)),
                _ => normalize_web_origin_url(&format!("https://{}", asset.value)),
            }
        }
    }
}

/// GET /api/programs/{program_id}/discovery/export?format=csv|json|urls|hosts|endpoints&...
pub(super) async fn get_program_discovery_export(
    State(state): State<AppState>,
    Path(program_id): Path<String>,
    Query(query): Query<DiscoveryExportQuery>,
) -> Result<Response, (StatusCode, Json<Value>)> {
    validate_program_id(&program_id)?;
    state
        .program_store()
        .load(&program_id)
        .map_err(|_| api_err(StatusCode::NOT_FOUND, "asset program not found"))?;
    let inventory = state
        .discovery_store()
        .load_inventory(&program_id)
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let mut all_items = Vec::new();
    let mut page_num = 1usize;
    loop {
        let iq = InventoryQuery {
            q: query.q.clone(),
            lifecycle: query.lifecycle,
            kind: query.kind,
            review_flag: query.review_flag,
            alive_only: query.alive_only.unwrap_or(false),
            has_endpoints_only: query.has_endpoints_only.unwrap_or(false),
            resolved_only: query.resolved_only.unwrap_or(false),
            root_domain: query.root_domain.clone(),
            tag: query.tag.clone(),
            exclude_tag: query.exclude_tag.clone(),
            sort_by: query.sort_by.clone(),
            page: page_num,
            page_size: 500,
        };
        let pg = inventory.query(&iq);
        let total_pages = pg.total_pages;
        all_items.extend(pg.items);
        if page_num >= total_pages {
            break;
        }
        page_num += 1;
    }

    let fmt = query
        .format
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("csv")
        .to_ascii_lowercase();

    let (content_type, ext, body) = match fmt.as_str() {
        "json" => {
            let text = serde_json::to_string_pretty(&all_items)
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            ("application/json; charset=utf-8", "json", text)
        }
        "urls" => {
            let mut seen = BTreeSet::new();
            let mut lines = Vec::new();
            for a in &all_items {
                let candidate = a
                    .liveness
                    .url
                    .clone()
                    .or_else(|| (a.kind == AssetKind::Url).then(|| a.value.clone()))
                    .or_else(|| a.liveness.alive.then(|| format!("https://{}", a.value)));
                if let Some(u) = candidate
                    && seen.insert(u.clone())
                {
                    lines.push(u);
                }
            }
            ("text/plain; charset=utf-8", "urls.txt", lines.join("\n"))
        }
        "hosts" => {
            let mut seen = BTreeSet::new();
            let mut lines = Vec::new();
            for a in &all_items {
                if seen.insert(a.value.clone()) {
                    lines.push(a.value.clone());
                }
            }
            ("text/plain; charset=utf-8", "hosts.txt", lines.join("\n"))
        }
        "endpoints" => {
            let mut seen = BTreeSet::new();
            let mut lines = Vec::new();
            for a in &all_items {
                if a.discovered_endpoints.is_empty() {
                    continue;
                }
                let base =
                    canonical_asset_origin(a).unwrap_or_else(|| format!("https://{}", a.value));
                for ep in &a.discovered_endpoints {
                    let full = if ep.starts_with("http://") || ep.starts_with("https://") {
                        ep.clone()
                    } else if ep.starts_with('/') {
                        format!("{base}{ep}")
                    } else {
                        format!("{base}/{ep}")
                    };
                    if seen.insert(full.clone()) {
                        lines.push(full);
                    }
                }
            }
            (
                "text/plain; charset=utf-8",
                "endpoints.txt",
                lines.join("\n"),
            )
        }
        "csv" => {
            let mut out = String::from(
                "id,kind,value,root_domain,lifecycle,priority_score,alive,status,url,title,server,ips,cname,tech,waf_or_cdn,tls_org,open_ports,favicon_mmh3,endpoints_count,tags,notes,linked_cases\n",
            );
            for a in &all_items {
                let ports: Vec<String> = a.open_ports.iter().map(u16::to_string).collect();
                let tags: Vec<&str> = a.tags.iter().map(String::as_str).collect();
                let cases: Vec<&str> = a.linked_case_ids.iter().map(String::as_str).collect();
                let row = [
                    csv_escape_cell(&a.id),
                    csv_escape_cell(a.kind.as_str()),
                    csv_escape_cell(&a.value),
                    csv_escape_cell(a.root_domain.as_deref().unwrap_or("")),
                    csv_escape_cell(a.lifecycle.as_str()),
                    asset_priority_score(a).to_string(),
                    a.liveness.alive.to_string(),
                    a.liveness.status.map(|s| s.to_string()).unwrap_or_default(),
                    csv_escape_cell(a.liveness.url.as_deref().unwrap_or("")),
                    csv_escape_cell(a.liveness.title.as_deref().unwrap_or("")),
                    csv_escape_cell(a.liveness.server.as_deref().unwrap_or("")),
                    csv_escape_cell(&a.dns.ips.join(";")),
                    csv_escape_cell(a.dns.cname.as_deref().unwrap_or("")),
                    csv_escape_cell(&a.tech.join(";")),
                    csv_escape_cell(a.waf_or_cdn.as_deref().unwrap_or("")),
                    csv_escape_cell(a.tls_org.as_deref().unwrap_or("")),
                    csv_escape_cell(&ports.join(";")),
                    csv_escape_cell(a.favicon_mmh3.as_deref().unwrap_or("")),
                    a.discovered_endpoints.len().to_string(),
                    csv_escape_cell(&tags.join(";")),
                    csv_escape_cell(a.notes.as_deref().unwrap_or("")),
                    csv_escape_cell(&cases.join(";")),
                ]
                .join(",");
                out.push_str(&row);
                out.push('\n');
            }
            ("text/csv; charset=utf-8", "csv", out)
        }
        other => {
            return Err(api_err(
                StatusCode::BAD_REQUEST,
                format!(
                    "unsupported export format '{other}'; expected csv, json, urls, hosts, or endpoints"
                ),
            ));
        }
    };

    let filename = format!("{program_id}-assets.{ext}");
    let mut resp = (StatusCode::OK, body).into_response();
    if let Ok(v) = HeaderValue::from_str(content_type) {
        resp.headers_mut().insert(header::CONTENT_TYPE, v);
    }
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\"")) {
        resp.headers_mut().insert(header::CONTENT_DISPOSITION, v);
    }
    Ok(resp)
}

/// POST /api/programs/{program_id}/inventory/manual
pub(super) async fn post_manual_inventory_asset(
    State(state): State<AppState>,
    Path(program_id): Path<String>,
    Json(req): Json<ManualAddAssetReq>,
) -> Result<(StatusCode, Json<Value>), (StatusCode, Json<Value>)> {
    validate_program_id(&program_id)?;
    let pstore = state.program_store();
    pstore
        .load(&program_id)
        .map_err(|_| api_err(StatusCode::NOT_FOUND, "asset program not found"))?;

    let mut rec = new_asset_record(&program_id, req.kind, &req.value, AssetConfidence::High)
        .map_err(map_discovery_store_err)?;

    let gate_cfg = load_asset_gate_config(&state.root_dir).unwrap_or_default();
    let gate_ips: Vec<String> = if rec.kind == AssetKind::Ip {
        vec![rec.value.clone()]
    } else {
        Vec::new()
    };
    let gate_url = (rec.kind == AssetKind::Url).then_some(rec.value.as_str());
    let decision = evaluate_asset_gate(
        &gate_cfg.rules,
        &[],
        rec.kind,
        &rec.value,
        &gate_ips,
        gate_url,
    );
    if !decision.allowed {
        return Err(api_err(
            StatusCode::FORBIDDEN,
            format!(
                "blocked by Asset Intercept Gate: {}",
                decision
                    .reason
                    .unwrap_or_else(|| "asset matches deny rule".into())
            ),
        ));
    }

    let derived_root = req
        .root_domain
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.trim_end_matches('.').to_ascii_lowercase())
        .or_else(|| match rec.kind {
            AssetKind::Domain | AssetKind::Subdomain => approximate_root_domain(&rec.value),
            AssetKind::Url => url::Url::parse(&rec.value)
                .ok()
                .and_then(|u| u.host_str().and_then(approximate_root_domain)),
            AssetKind::Ip => None,
        });
    rec.root_domain = derived_root;
    rec.lifecycle = AssetLifecycle::Verified;
    rec.sources.push(AssetSource {
        source: "operator_manual".into(),
        detail: "Manually added by operator".into(),
        url: None,
    });
    rec.attribution.push(AttributionEvidence {
        kind: "operator".into(),
        summary: "Manually entered into inventory by operator".into(),
        source_url: None,
        artifact_hashes: BTreeSet::new(),
    });
    if let Some(n) = req
        .notes
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        rec.notes = Some(n.to_string());
    }
    for raw_tag in req.tags {
        let t = raw_tag.trim().to_string();
        if !t.is_empty() && t.len() <= 64 && rec.tags.len() < 64 {
            rec.tags.insert(t);
        }
    }

    let store = state.discovery_store();
    let outcome = store.upsert_asset(rec).map_err(map_discovery_store_err)?;
    let mut final_asset = outcome.record;
    let mut updated_program = None;
    if req.auto_approve == Some(true) {
        let target = target_spec_for_asset_with_options(&final_asset, false)
            .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
        updated_program = Some(
            pstore
                .update_targets(&program_id, vec![target], Vec::new())
                .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?,
        );
        final_asset = store
            .approve_asset(&program_id, &final_asset.id)
            .map_err(map_discovery_store_err)?;
    }

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "created": outcome.created,
            "asset": final_asset,
            "program": updated_program,
        })),
    ))
}

fn infer_manual_asset_kind(raw: &str, fallback: Option<AssetKind>) -> AssetKind {
    let t = raw.trim();
    if t.starts_with("http://") || t.starts_with("https://") {
        return AssetKind::Url;
    }
    if t.trim_matches(['[', ']'])
        .parse::<std::net::IpAddr>()
        .is_ok()
    {
        return AssetKind::Ip;
    }
    if let Some(k) = fallback {
        return k;
    }
    let clean = t.trim_end_matches('.').to_ascii_lowercase();
    if approximate_root_domain(&clean).as_deref() == Some(clean.as_str()) {
        AssetKind::Domain
    } else {
        AssetKind::Subdomain
    }
}

/// POST /api/programs/{program_id}/inventory/manual-batch
///
/// Multi-line operator paste import (up to 200 entries per call), auto-detecting `url`/`ip`/`domain`/`subdomain`
/// and enforcing the global Asset Intercept Gate on every entry.
pub(super) async fn post_manual_batch_inventory_assets(
    State(state): State<AppState>,
    Path(program_id): Path<String>,
    Json(req): Json<ManualBatchAddAssetsReq>,
) -> Result<(StatusCode, Json<Value>), (StatusCode, Json<Value>)> {
    validate_program_id(&program_id)?;
    if req.entries.is_empty() || req.entries.len() > 200 {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "entries must contain 1..=200 lines",
        ));
    }
    let pstore = state.program_store();
    pstore
        .load(&program_id)
        .map_err(|_| api_err(StatusCode::NOT_FOUND, "asset program not found"))?;
    let gate_cfg = load_asset_gate_config(&state.root_dir).unwrap_or_default();

    let mut records = Vec::new();
    let mut blocked_by_gate = Vec::new();
    let mut invalid_lines = Vec::new();
    let clean_notes = req
        .notes
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    for raw in &req.entries {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let kind = infer_manual_asset_kind(line, req.default_kind);
        let Ok(mut rec) = new_asset_record(&program_id, kind, line, AssetConfidence::High) else {
            invalid_lines.push(line.to_string());
            continue;
        };
        let gate_ips: Vec<String> = if rec.kind == AssetKind::Ip {
            vec![rec.value.clone()]
        } else {
            Vec::new()
        };
        let gate_url = (rec.kind == AssetKind::Url).then_some(rec.value.as_str());
        let decision = evaluate_asset_gate(
            &gate_cfg.rules,
            &[],
            rec.kind,
            &rec.value,
            &gate_ips,
            gate_url,
        );
        if !decision.allowed {
            blocked_by_gate.push(json!({
                "value": rec.value,
                "reason": decision.reason.unwrap_or_else(|| "blocked by asset gate".into()),
            }));
            continue;
        }
        rec.root_domain = match rec.kind {
            AssetKind::Domain | AssetKind::Subdomain => approximate_root_domain(&rec.value),
            AssetKind::Url => url::Url::parse(&rec.value)
                .ok()
                .and_then(|u| u.host_str().and_then(approximate_root_domain)),
            AssetKind::Ip => None,
        };
        rec.lifecycle = AssetLifecycle::Verified;
        rec.sources.push(AssetSource {
            source: "operator_manual_batch".into(),
            detail: "Bulk manual import by operator".into(),
            url: None,
        });
        rec.attribution.push(AttributionEvidence {
            kind: "operator".into(),
            summary: "Bulk manually entered into inventory by operator".into(),
            source_url: None,
            artifact_hashes: BTreeSet::new(),
        });
        if let Some(ref n) = clean_notes {
            rec.notes = Some(n.clone());
        }
        for raw_tag in &req.tags {
            let t = raw_tag.trim().to_string();
            if !t.is_empty() && t.len() <= 64 && rec.tags.len() < 64 {
                rec.tags.insert(t);
            }
        }
        records.push(rec);
    }

    let store = state.discovery_store();
    let outcome = store
        .upsert_assets_batch(&program_id, records, None)
        .map_err(map_discovery_store_err)?;

    let mut updated_program = None;
    if req.auto_approve == Some(true) {
        let inv = store
            .load_inventory(&program_id)
            .map_err(map_discovery_store_err)?;
        let mut to_approve_ids = Vec::new();
        let mut targets = Vec::new();
        for id in outcome.created_ids.iter().chain(outcome.updated_ids.iter()) {
            if let Some(a) = inv.assets.get(id)
                && !matches!(
                    a.lifecycle,
                    AssetLifecycle::Rejected | AssetLifecycle::Archived
                )
                && let Ok(t) = target_spec_for_asset_with_options(a, false)
            {
                targets.push(t);
                to_approve_ids.push(id.clone());
            }
        }
        if !targets.is_empty() {
            updated_program = pstore.update_targets(&program_id, targets, Vec::new()).ok();
            for aid in to_approve_ids {
                let _ = store.approve_asset(&program_id, &aid);
            }
        }
    }

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "added_count": outcome.created_ids.len(),
            "updated_count": outcome.updated_ids.len(),
            "blocked_by_gate": blocked_by_gate,
            "invalid_lines": invalid_lines,
            "program": updated_program,
        })),
    ))
}

/// POST /api/programs/{program_id}/discovery/import/from-cases
///
/// Reverse PT -> Discovery sync: pulls newly discovered web origins / hosts from child PT Cases
/// under this Program back into the Discovery inventory through the Asset Intercept Gate.
pub(super) async fn post_import_assets_from_cases(
    State(state): State<AppState>,
    Path(program_id): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    validate_program_id(&program_id)?;
    state
        .program_store()
        .load(&program_id)
        .map_err(|_| api_err(StatusCode::NOT_FOUND, "asset program not found"))?;
    let gate_cfg = load_asset_gate_config(&state.root_dir).unwrap_or_default();

    let mut cases_scanned = 0usize;
    let mut blocked_by_gate = 0usize;
    let mut records = Vec::new();

    for (cid, dir) in state.list_case_dirs() {
        let Ok(cstate) = CaseStore::new(dir).read_arc() else {
            continue;
        };
        if cstate.program_id.as_deref() != Some(program_id.as_str()) {
            continue;
        }
        cases_scanned += 1;
        for da in cstate.discovered_assets.values() {
            let (kind, value, open_port) = match &da.target {
                TargetSpec::WebOrigin { origin, .. } => (AssetKind::Url, origin.clone(), None),
                TargetSpec::HostPort { host, port, .. } => {
                    if host.parse::<std::net::IpAddr>().is_ok() {
                        (AssetKind::Ip, host.clone(), *port)
                    } else {
                        (AssetKind::Subdomain, host.clone(), *port)
                    }
                }
                TargetSpec::DomainWildcard { pattern, .. } => (
                    AssetKind::Domain,
                    pattern.trim().trim_start_matches("*.").to_string(),
                    None,
                ),
                _ => continue,
            };
            let Ok(mut rec) = new_asset_record(&program_id, kind, &value, da.confidence) else {
                continue;
            };
            let gate_ips: Vec<String> = if rec.kind == AssetKind::Ip {
                vec![rec.value.clone()]
            } else {
                Vec::new()
            };
            let gate_url = (rec.kind == AssetKind::Url).then_some(rec.value.as_str());
            if !evaluate_asset_gate(
                &gate_cfg.rules,
                &[],
                rec.kind,
                &rec.value,
                &gate_ips,
                gate_url,
            )
            .allowed
            {
                blocked_by_gate += 1;
                continue;
            }
            rec.root_domain = match rec.kind {
                AssetKind::Domain | AssetKind::Subdomain => approximate_root_domain(&rec.value),
                AssetKind::Url => url::Url::parse(&rec.value)
                    .ok()
                    .and_then(|u| u.host_str().and_then(approximate_root_domain)),
                AssetKind::Ip => None,
            };
            if let Some(p) = open_port {
                rec.open_ports.push(p);
            }
            rec.lifecycle = if da.confidence == AssetConfidence::High {
                AssetLifecycle::Verified
            } else {
                AssetLifecycle::Verifying
            };
            rec.sources.push(AssetSource {
                source: format!("pt_case:{cid}"),
                detail: da.source.clone(),
                url: None,
            });
            rec.attribution.push(AttributionEvidence {
                kind: "pt_discovery".into(),
                summary: da.attribution_evidence.clone(),
                source_url: None,
                artifact_hashes: da.artifact_hashes.clone(),
            });
            rec.linked_case_ids.insert(cid.clone());
            rec.tags.insert("from_pt_case".into());
            records.push(rec);
        }
    }

    let store = state.discovery_store();
    let outcome = store
        .upsert_assets_batch(&program_id, records, None)
        .map_err(map_discovery_store_err)?;

    Ok(Json(json!({
        "cases_scanned": cases_scanned,
        "imported_new": outcome.created_ids.len(),
        "updated": outcome.updated_ids.len(),
        "blocked_by_gate": blocked_by_gate,
    })))
}

#[derive(Deserialize, Default)]
pub(super) struct RunDiscoveryTriageReq {
    #[serde(default)]
    provider_id: Option<String>,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    focus_note: Option<String>,
    #[serde(default)]
    auto_annotate: Option<bool>,
    #[serde(default)]
    language: Option<String>,
    /// When `true`, launch triage asynchronously and return `202 Accepted` immediately so
    /// reverse proxies with 60s timeouts never 504 on slow reasoning models. Poll
    /// `GET /api/programs/{id}/discovery` for `triage_status` and `triage_report`.
    #[serde(default)]
    async_mode: Option<bool>,
}

/// POST /api/programs/{program_id}/discovery/triage
///
/// Standalone Red-Team AI Asset Strategist / Curator: analyzes the Program's existing
/// `AssetInventory` in a single compact LLM turn and produces a grounded `DiscoveryTriageReport`
/// (attack-surface clusters, P0/P1/P2 launchable PT campaigns, prod<->shadow pairs, noise/VPC
/// exclusions, expansion leads, and optional batch annotations).
pub(super) async fn post_run_discovery_triage(
    State(state): State<AppState>,
    Path(program_id): Path<String>,
    body: Option<Json<RunDiscoveryTriageReq>>,
) -> Result<(StatusCode, Json<Value>), (StatusCode, Json<Value>)> {
    validate_program_id(&program_id)?;
    let req = body.map(|Json(v)| v).unwrap_or_default();
    let program = state
        .program_store()
        .load(&program_id)
        .map_err(|_| api_err(StatusCode::NOT_FOUND, "asset program not found"))?;

    // Per-program concurrency guard: never double-spend tokens on concurrent triage clicks.
    {
        let jobs = state.discovery_triage_jobs.lock().await;
        if let Some(existing) = jobs.get(&program_id)
            && existing.running
        {
            return Ok((
                StatusCode::OK,
                Json(json!({
                    "started": false,
                    "already_running": true,
                    "triage_status": existing,
                })),
            ));
        }
    }

    let store = state.discovery_store();
    let inv = store
        .load_inventory(&program_id)
        .map_err(map_discovery_store_err)?;
    if inv.assets.is_empty() {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "inventory is empty; run asset discovery or import assets before AI triage",
        ));
    }

    let providers_snapshot: Vec<holmes_agent::ProviderConfig> =
        state.providers.lock().await.clone();
    let provider_cfg = match req.provider_id.as_deref().filter(|s| !s.trim().is_empty()) {
        Some(pid) => providers_snapshot
            .iter()
            .find(|p| p.id == pid)
            .cloned()
            .ok_or_else(|| {
                api_err(
                    StatusCode::BAD_REQUEST,
                    format!("provider '{pid}' is not configured"),
                )
            })?,
        None => providers_snapshot.into_iter().next().ok_or_else(|| {
            api_err(
                StatusCode::BAD_REQUEST,
                "no LLM provider configured in Settings; configure one before running AI triage",
            )
        })?,
    };
    let model = req
        .model
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| {
            let m = provider_cfg.default_model.trim();
            (!m.is_empty()).then(|| m.to_string())
        })
        .ok_or_else(|| {
            api_err(
                StatusCode::BAD_REQUEST,
                "provider has no default_model and no model override was supplied",
            )
        })?;
    let provider = build_provider(&provider_cfg)
        .map_err(|e| api_err(StatusCode::BAD_GATEWAY, format!("provider error: {e}")))?;

    let seeds: Vec<TargetSpec> = program
        .targets
        .values()
        .filter(|t| is_discovery_seed_target(t))
        .cloned()
        .collect();
    let triage_opts = DiscoveryTriageOptions {
        provider,
        model: model.clone(),
        store,
        program_id: program.id.clone(),
        program_name: program.name.clone(),
        program_description: program.description.clone(),
        seeds,
        focus_note: req.focus_note,
        auto_annotate: req.auto_annotate.unwrap_or(true),
        language: req.language,
    };

    // Atomic check-and-set on the per-program lock right before spawning.
    let initial_status = DiscoveryTriageJobStatus {
        running: true,
        started_at_ms: unix_millis(),
        finished_at_ms: None,
        model: Some(model.clone()),
        last_report_id: None,
        last_error: None,
    };
    {
        let mut jobs = state.discovery_triage_jobs.lock().await;
        if let Some(existing) = jobs.get(&program_id)
            && existing.running
        {
            return Ok((
                StatusCode::OK,
                Json(json!({
                    "started": false,
                    "already_running": true,
                    "triage_status": existing,
                })),
            ));
        }
        jobs.insert(program_id.clone(), initial_status.clone());
    }

    // Run on a detached Tokio task so even if an upstream HTTP client/browser drops mid-flight,
    // the triage report still finishes, persists atomically to `triage_report.json`, and updates
    // `discovery_triage_jobs`.
    let jobs_arc = state.discovery_triage_jobs.clone();
    let pid_for_task = program_id.clone();
    let model_for_task = model;
    let handle = tokio::spawn(async move {
        let res = run_discovery_triage_curator(triage_opts).await;
        let finished_at_ms = unix_millis();
        let final_status = {
            let mut jobs = jobs_arc.lock().await;
            let started_at_ms = jobs
                .get(&pid_for_task)
                .map(|s| s.started_at_ms)
                .unwrap_or(finished_at_ms);
            let next = match &res {
                Ok(report) => DiscoveryTriageJobStatus {
                    running: false,
                    started_at_ms,
                    finished_at_ms: Some(finished_at_ms),
                    model: report.model.clone().or(Some(model_for_task)),
                    last_report_id: Some(report.id.clone()),
                    last_error: None,
                },
                Err(err) => DiscoveryTriageJobStatus {
                    running: false,
                    started_at_ms,
                    finished_at_ms: Some(finished_at_ms),
                    model: Some(model_for_task),
                    last_report_id: None,
                    last_error: Some(err.to_string()),
                },
            };
            jobs.insert(pid_for_task, next.clone());
            next
        };
        (res, final_status)
    });

    if req.async_mode == Some(true) {
        return Ok((
            StatusCode::ACCEPTED,
            Json(json!({
                "started": true,
                "already_running": false,
                "triage_status": initial_status,
            })),
        ));
    }

    let (res, final_status) = match handle.await {
        Ok(pair) => pair,
        Err(e) => {
            let mut jobs = state.discovery_triage_jobs.lock().await;
            if let Some(st) = jobs.get_mut(&program_id) {
                st.running = false;
                st.finished_at_ms = Some(unix_millis());
                st.last_error = Some(format!("triage task error: {e}"));
            }
            return Err(api_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("triage task error: {e}"),
            ));
        }
    };
    let report = res.map_err(|e| api_err(StatusCode::BAD_GATEWAY, e.to_string()))?;

    Ok((
        StatusCode::OK,
        Json(json!({
            "started": true,
            "already_running": false,
            "report": report,
            "triage_status": final_status,
        })),
    ))
}

/// PATCH /api/programs/{program_id}/inventory/{asset_id}
pub(super) async fn patch_inventory_asset_metadata(
    State(state): State<AppState>,
    Path((program_id, asset_id)): Path<(String, String)>,
    Json(req): Json<UpdateAssetMetadataReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    validate_program_id(&program_id)?;
    if !valid_case_id(&asset_id) {
        return Err(api_err(StatusCode::BAD_REQUEST, "invalid asset id"));
    }
    state
        .program_store()
        .load(&program_id)
        .map_err(|_| api_err(StatusCode::NOT_FOUND, "asset program not found"))?;
    let notes_update = if req.clear_notes == Some(true) {
        Some(None)
    } else {
        req.notes.map(Some)
    };
    let updated = state
        .discovery_store()
        .update_asset_metadata(
            &program_id,
            &asset_id,
            notes_update,
            req.tags,
            req.review_flag,
        )
        .map_err(map_discovery_store_err)?;
    Ok(Json(json!({ "asset": updated })))
}

fn select_seeds(
    program: &holmes_kernel::AssetProgram,
    requested_keys: Option<&[String]>,
) -> Result<Vec<TargetSpec>, String> {
    let all_seeds: Vec<&TargetSpec> = program
        .targets
        .values()
        .filter(|t| is_discovery_seed_target(t))
        .collect();
    if all_seeds.is_empty() {
        return Err(
            "program has no Organization or DomainWildcard targets to seed discovery".into(),
        );
    }
    let Some(keys) = requested_keys.filter(|keys| !keys.is_empty()) else {
        return Ok(all_seeds.into_iter().cloned().collect());
    };
    let wanted: BTreeSet<&str> = keys.iter().map(String::as_str).collect();
    let seeds: Vec<TargetSpec> = all_seeds
        .into_iter()
        .filter(|t| wanted.contains(t.canonical_key().as_str()))
        .cloned()
        .collect();
    if seeds.is_empty() {
        return Err(
            "none of seed_target_keys matched an Organization/DomainWildcard target".into(),
        );
    }
    Ok(seeds)
}

/// POST /api/programs/{program_id}/discovery/start
///
/// Partial-success safe: an existing Program is never rolled back when no provider is
/// configured. `ai_mode = "pipeline_only"` runs with 0 LLM tokens and requires no provider.
pub(super) async fn post_start_program_discovery(
    State(state): State<AppState>,
    Path(program_id): Path<String>,
    Json(req): Json<StartDiscoveryReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    start_program_discovery_inner(state, program_id, req)
        .await
        .map(Json)
}

pub(super) async fn start_program_discovery_inner(
    state: AppState,
    program_id: String,
    req: StartDiscoveryReq,
) -> Result<Value, (StatusCode, Json<Value>)> {
    start_program_discovery_with_permit(state, program_id, req, None).await
}

pub(crate) type StartDiscoveryFuture = std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<Value, (StatusCode, Json<Value>)>> + Send>,
>;

pub(crate) fn start_program_discovery_with_permit(
    state: AppState,
    program_id: String,
    req: StartDiscoveryReq,
    scheduled_permit: Option<OwnedSemaphorePermit>,
) -> StartDiscoveryFuture {
    Box::pin(async move {
        validate_program_id(&program_id)?;
        let pstore = state.program_store();
        let program = pstore
            .load(&program_id)
            .map_err(|_| api_err(StatusCode::NOT_FOUND, "asset program not found"))?;
        let seeds = select_seeds(&program, req.seed_target_keys.as_deref())
            .map_err(|msg| api_err(StatusCode::BAD_REQUEST, msg))?;

        let mut policy = DiscoveryPolicy::default();
        if let Some(v) = req.max_tool_calls {
            policy.max_tool_calls = v.clamp(1, 200);
        }
        if let Some(v) = req.max_agent_steps {
            policy.max_agent_steps = v.clamp(1, 100);
        }
        if let Some(v) = req.max_assets_per_run {
            policy.max_assets_per_run = v.clamp(1, holmes_kernel::MAX_DISCOVERY_ASSETS as u32);
        }
        if let Some(v) = req.max_subdomains_per_run {
            policy.max_subdomains_per_run = v.clamp(1, 2_000);
        }
        if let Some(v) = req.allow_http_probe {
            policy.allow_http_probe = v;
        }
        if let Some(v) = req.allow_dns_enum {
            policy.allow_dns_enum = v;
        }
        if let Some(v) = req.allow_ct_search {
            policy.allow_ct_search = v;
        }
        if let Some(v) = req.allow_alt_sources {
            policy.allow_alt_sources = v;
        }
        if let Some(v) = req.allow_rdap_lookup {
            policy.allow_rdap_lookup = v;
        }
        if let Some(v) = req.allow_mcp_tools {
            policy.allow_mcp_tools = v;
        }
        if let Some(v) = req.run_profile {
            policy.run_profile = v;
        }
        if let Some(v) = req.wordlist_tier {
            policy.wordlist_tier = v;
        }
        if let Some(v) = req.ai_mode {
            policy.ai_mode = v;
        }
        if let Some(v) = req.enable_alterx {
            policy.enable_alterx = v;
        }
        if let Some(v) = req.enable_tlsx {
            policy.enable_tlsx = v;
        }
        if let Some(v) = req.enable_port_scan {
            policy.enable_port_scan = v;
        }
        if let Some(v) = req.enable_katana {
            policy.enable_katana = v;
        }
        if let Some(v) = req.enable_gau {
            policy.enable_gau = v;
        }
        if let Some(v) = req.enable_spa_js_harvest {
            policy.enable_spa_js_harvest = v;
        }
        if let Some(v) = req.enable_external_intel {
            policy.enable_external_intel = v;
        }
        if let Some(v) = req.max_review_passes {
            policy.max_review_passes = v.clamp(1, 5);
        }
        if let Some(v) = req.max_pipeline_jobs {
            policy.max_pipeline_jobs = v.clamp(1, 10);
        }
        if let Some(v) = req.local_rate_limit_qps {
            policy.local_rate_limit_qps = v.clamp(1, 500);
        }
        if let Some(v) = req.auto_scan_verified_live {
            policy.auto_scan_verified_live = v;
        }
        if let Some(v) = req.auto_scan_max_assets {
            policy.auto_scan_max_assets = v.clamp(1, 25);
        }
        policy
            .validate()
            .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;

        let (provider_opt, provider_id, provider_name, model_opt) = if policy.ai_mode
            == DiscoveryAiMode::PipelineOnly
        {
            (None, None, None, None)
        } else {
            let providers_snapshot: Vec<holmes_agent::ProviderConfig> =
                state.providers.lock().await.clone();
            let provider_cfg = match req.provider_id.as_deref().filter(|s| !s.trim().is_empty()) {
                Some(pid) => providers_snapshot
                    .iter()
                    .find(|p| p.id == pid)
                    .cloned()
                    .ok_or_else(|| {
                        api_err(
                            StatusCode::BAD_REQUEST,
                            format!("provider '{pid}' is not configured"),
                        )
                    })?,
                None => {
                    let Some(first) = providers_snapshot.into_iter().next() else {
                        return Ok(json!({
                            "started": false,
                            "reason": "no_provider",
                            "detail": "configure an LLM provider in Settings before starting discovery (or select ai_mode='pipeline_only' for 0-token local pipeline)",
                        }));
                    };
                    first
                }
            };
            let model = req
                .model
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .or_else(|| {
                    let m = provider_cfg.default_model.trim();
                    (!m.is_empty()).then(|| m.to_string())
                });
            let Some(model) = model else {
                return Ok(json!({
                    "started": false,
                    "reason": "no_model",
                    "detail": "provider has no default_model and no model override was supplied",
                }));
            };
            let provider = match build_provider(&provider_cfg) {
                Ok(p) => p,
                Err(err) => {
                    return Ok(json!({
                        "started": false,
                        "reason": "provider_error",
                        "detail": err.to_string(),
                    }));
                }
            };
            (
                Some(provider),
                Some(provider_cfg.id),
                Some(provider_cfg.name),
                Some(model),
            )
        };

        let store: DiscoveryStore = state.discovery_store();

        // Serialize concurrent start requests through the discovery task registry and heal any
        // zombie Queued/Running records whose backing task no longer exists.
        let mut tasks = state.discovery_tasks.lock().await;
        let live_ids: BTreeSet<String> = tasks
            .iter()
            .filter(|(_, h)| h.program_id == program_id)
            .map(|(id, _)| id.clone())
            .collect();
        let _ = store.reconcile_stale_runs(
            &program_id,
            &live_ids,
            "Discovery run interrupted (no live agent task)",
        );
        if let Ok(runs) = store.list_runs(&program_id)
            && let Some(active) = runs.iter().find(|r| {
                matches!(
                    r.status,
                    DiscoveryRunStatus::Queued | DiscoveryRunStatus::Running
                )
            })
        {
            return Ok(json!({
                "started": false,
                "reason": "already_running",
                "run": active,
            }));
        }

        let run = DiscoveryRun {
            id: new_discovery_run_id(),
            program_id: program_id.clone(),
            status: DiscoveryRunStatus::Queued,
            seeds,
            policy,
            provider_id: provider_id.clone(),
            provider_name,
            model: model_opt.clone(),
            spawned_case_id: None,
            schedule_id: req.schedule_id.clone(),
            diff_summary: None,
            pipeline_stages: Vec::new(),
            candidate_cross_domain_roots: Vec::new(),
            used_tool_calls: 0,
            input_tokens: 0,
            output_tokens: 0,
            summary: String::new(),
            error: None,
            created_at_ms: unix_millis(),
            started_at_ms: None,
            finished_at_ms: None,
            tool_log: Vec::new(),
        };
        store
            .create_run(&run)
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

        let (cancel_tx, cancel_rx) = discovery_cancel_channel();
        let run_id = run.id.clone();
        tasks.insert(
            run_id.clone(),
            DiscoveryTaskHandle {
                program_id: program_id.clone(),
                cancel_tx,
            },
        );
        let opts = DiscoveryAgentOptions {
            provider: provider_opt,
            provider_config_id: provider_id.clone(),
            model: model_opt.unwrap_or_default(),
            store: store.clone(),
            program_id: program_id.clone(),
            program_name: program.name.clone(),
            program_description: program.description.clone(),
            run_id: run_id.clone(),
            mcp: Some(state.mcp_registry.clone()),
            proxy_cfg: state.get_global_proxy_config(),
            platform_root: Some(state.root_dir.clone()),
        };
        let state_bg = state.clone();
        let program_id_bg = program_id.clone();
        let run_id_bg = run_id.clone();
        let provider_id_bg = provider_id;
        let schedule_id_bg = req.schedule_id;
        tokio::spawn(async move {
            let _permit_guard = scheduled_permit;
            let (final_status, final_err) = match run_discovery_agent(opts, cancel_rx).await {
                Ok(finished) => {
                    tracing::info!(
                        run_id = %finished.id,
                        status = ?finished.status,
                        used_tool_calls = finished.used_tool_calls,
                        "Discovery run finished"
                    );
                    if finished.status == DiscoveryRunStatus::Completed
                        && finished.policy.auto_scan_verified_live
                    {
                        maybe_auto_launch_verified_live_scan(
                            &state_bg,
                            &program_id_bg,
                            &finished,
                            provider_id_bg,
                        )
                        .await;
                    }
                    (finished.status, finished.error.clone())
                }
                Err(err) => {
                    tracing::warn!(run_id = %run_id_bg, error = %err, "Discovery run failed");
                    (DiscoveryRunStatus::Failed, Some(err.to_string()))
                }
            };
            state_bg.discovery_tasks.lock().await.remove(&run_id_bg);
            drop(_permit_guard);
            on_discovery_run_finished(
                &state_bg,
                &program_id_bg,
                schedule_id_bg.as_deref(),
                final_status,
                final_err.as_deref(),
            )
            .await;
        });
        drop(tasks);

        Ok(json!({
            "started": true,
            "reason": Value::Null,
            "run": run,
        }))
    })
}

fn auto_scan_priority_rank(asset: &AssetRecord) -> u8 {
    match asset.kind {
        AssetKind::Url => 0,
        AssetKind::Subdomain if asset.liveness.url.is_some() => 1,
        AssetKind::Subdomain => 2,
        AssetKind::Domain => 3,
        AssetKind::Ip => 4,
    }
}

async fn maybe_auto_launch_verified_live_scan(
    state: &AppState,
    program_id: &str,
    finished: &DiscoveryRun,
    provider_id: Option<String>,
) {
    let store = state.discovery_store();
    let Ok(inv) = store.load_inventory(program_id) else {
        return;
    };
    let max_n = finished.policy.auto_scan_max_assets.clamp(1, 25) as usize;
    let mut candidates: Vec<AssetRecord> = inv
        .assets
        .values()
        .filter(|a| {
            matches!(
                a.lifecycle,
                AssetLifecycle::Verified | AssetLifecycle::Approved
            ) && a.liveness.alive
                && (a.has_deterministic_attribution() || a.lifecycle == AssetLifecycle::Approved)
        })
        .cloned()
        .collect();
    if candidates.is_empty() {
        return;
    }
    candidates.sort_by(|a, b| {
        auto_scan_priority_rank(a)
            .cmp(&auto_scan_priority_rank(b))
            .then_with(|| b.last_seen_ms.cmp(&a.last_seen_ms))
    });
    candidates.truncate(max_n);
    let asset_ids: Vec<String> = candidates.into_iter().map(|a| a.id).collect();
    let req = LaunchDiscoveryScanReq {
        asset_ids,
        objective: Some(format!(
            "Auto-launched vulnerability assessment on verified live assets from discovery run {}",
            finished.id
        )),
        provider_id,
        as_wildcard: Some(false),
        auto_start: Some(true),
        seed_handoff_context: Some(true),
        ..Default::default()
    };
    match launch_discovery_scan_inner(state.clone(), program_id.to_string(), req).await {
        Ok(res) => {
            if let Some(cid) = res.get("case_id").and_then(Value::as_str) {
                let cid_owned = cid.to_string();
                let _ = store.update_run(program_id, &finished.id, |r| {
                    r.spawned_case_id = Some(cid_owned);
                    Ok(())
                });
            }
        }
        Err((status, body)) => {
            tracing::warn!(
                program_id = %program_id,
                run_id = %finished.id,
                status = %status,
                body = %body.0,
                "Auto-scan launch after discovery run did not start"
            );
        }
    }
}

/// POST /api/programs/{program_id}/discovery/runs/{run_id}/cancel
pub(super) async fn post_cancel_program_discovery(
    State(state): State<AppState>,
    Path((program_id, run_id)): Path<(String, String)>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    validate_program_id(&program_id)?;
    if !valid_case_id(&run_id) {
        return Err(api_err(StatusCode::BAD_REQUEST, "invalid discovery run id"));
    }
    let store = state.discovery_store();
    let run = store
        .load_run(&program_id, &run_id)
        .map_err(|_| api_err(StatusCode::NOT_FOUND, "discovery run not found"))?;
    if run.status.is_terminal() {
        return Ok(Json(json!({
            "cancel_requested": false,
            "already_terminal": true,
            "run": run,
        })));
    }
    let sender = state
        .discovery_tasks
        .lock()
        .await
        .get(&run_id)
        .map(|h| h.cancel_tx.clone());
    if let Some(tx) = sender {
        let _ = tx.send(true);
        return Ok(Json(json!({
            "cancel_requested": true,
            "already_terminal": false,
            "run_id": run_id,
        })));
    }
    // No live task (e.g. after server restart): deterministically close the run record.
    let cancelled = store
        .update_run(&program_id, &run_id, |r| {
            if !r.status.is_terminal() {
                r.status = DiscoveryRunStatus::Cancelled;
                r.finished_at_ms = Some(unix_millis());
                r.summary = "Cancelled by operator (no live agent task)".into();
            }
            Ok(())
        })
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(json!({
        "cancel_requested": true,
        "already_terminal": false,
        "run": cancelled,
    })))
}

fn candidate_target_keys_for_revoke(asset: &AssetRecord) -> Vec<String> {
    let mut keys = BTreeSet::new();
    if let Ok(t) = target_spec_for_asset_with_options(asset, false) {
        keys.insert(t.canonical_key());
    }
    if let Ok(t) = target_spec_for_asset_with_options(asset, true) {
        keys.insert(t.canonical_key());
    }
    // Also cover HostPort variant if liveness URL changed after original approval.
    if matches!(asset.kind, AssetKind::Domain | AssetKind::Subdomain) {
        keys.insert(
            TargetSpec::HostPort {
                host: asset.value.clone(),
                port: None,
                protocol: None,
            }
            .canonical_key(),
        );
        keys.insert(
            TargetSpec::DomainWildcard {
                pattern: format!("*.{}", asset.value),
                exclude_hosts: Vec::new(),
                notes: None,
            }
            .canonical_key(),
        );
    }
    keys.into_iter().collect()
}

/// POST /api/programs/{program_id}/inventory/{asset_id}/decision
///
/// Reversible operator decisions:
/// - `approve`: projects asset into `AssetProgram.targets` and marks Approved
/// - `reject`: marks Rejected
/// - `restore`: restores a Rejected / Archived asset back into Verified/Verifying review queue
/// - `revoke_scope`: removes projected target from `AssetProgram.targets` and marks Archived
pub(super) async fn post_inventory_asset_decision(
    State(state): State<AppState>,
    Path((program_id, asset_id)): Path<(String, String)>,
    Json(req): Json<InventoryDecisionReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    validate_program_id(&program_id)?;
    if !valid_case_id(&asset_id) {
        return Err(api_err(StatusCode::BAD_REQUEST, "invalid asset id"));
    }
    let pstore = state.program_store();
    let program = pstore
        .load(&program_id)
        .map_err(|_| api_err(StatusCode::NOT_FOUND, "asset program not found"))?;
    let store = state.discovery_store();
    let decision = req.decision.trim().to_ascii_lowercase();
    match decision.as_str() {
        "approve" | "approved" => {
            let inventory = store
                .load_inventory(&program_id)
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            let asset = inventory
                .assets
                .get(&asset_id)
                .cloned()
                .ok_or_else(|| api_err(StatusCode::NOT_FOUND, "discovery asset not found"))?;
            if matches!(
                asset.lifecycle,
                AssetLifecycle::Rejected | AssetLifecycle::Archived
            ) {
                return Err(api_err(
                    StatusCode::CONFLICT,
                    "rejected or archived assets cannot be approved; restore first",
                ));
            }
            let target =
                target_spec_for_asset_with_options(&asset, req.as_wildcard.unwrap_or(false))
                    .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
            let updated_program = pstore
                .update_targets(&program_id, vec![target], Vec::new())
                .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
            let approved = store
                .approve_asset(&program_id, &asset_id)
                .map_err(map_discovery_store_err)?;
            Ok(Json(json!({
                "decision": "approved",
                "asset": approved,
                "program": updated_program,
            })))
        }
        "reject" | "rejected" => {
            let rejected = store
                .reject_asset(&program_id, &asset_id, req.reason.as_deref())
                .map_err(map_discovery_store_err)?;
            Ok(Json(json!({
                "decision": "rejected",
                "asset": rejected,
            })))
        }
        "restore" | "restored" => {
            let restored = store
                .restore_asset(&program_id, &asset_id, req.reason.as_deref())
                .map_err(map_discovery_store_err)?;
            Ok(Json(json!({
                "decision": "restored",
                "asset": restored,
            })))
        }
        "revoke_scope" | "revoke" => {
            let inventory = store
                .load_inventory(&program_id)
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            let asset = inventory
                .assets
                .get(&asset_id)
                .cloned()
                .ok_or_else(|| api_err(StatusCode::NOT_FOUND, "discovery asset not found"))?;
            let candidate_keys = candidate_target_keys_for_revoke(&asset);
            let matching_keys: Vec<String> = candidate_keys
                .into_iter()
                .filter(|k| program.targets.contains_key(k))
                .collect();
            let updated_program =
                if !matching_keys.is_empty() && program.targets.len() > matching_keys.len() {
                    Some(
                        pstore
                            .update_targets(&program_id, Vec::new(), matching_keys)
                            .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?,
                    )
                } else {
                    None
                };
            let revoked = store
                .revoke_scope_asset(&program_id, &asset_id, req.reason.as_deref())
                .map_err(map_discovery_store_err)?;
            Ok(Json(json!({
                "decision": "revoked_scope",
                "asset": revoked,
                "program": updated_program,
            })))
        }
        other => Err(api_err(
            StatusCode::BAD_REQUEST,
            format!(
                "unsupported decision '{other}'; expected 'approve', 'reject', 'restore', or 'revoke_scope'"
            ),
        )),
    }
}

/// POST /api/programs/{program_id}/inventory/batch-decision
pub(super) async fn post_batch_inventory_decision(
    State(state): State<AppState>,
    Path(program_id): Path<String>,
    Json(req): Json<BatchInventoryDecisionReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    validate_program_id(&program_id)?;
    if req.asset_ids.is_empty() || req.asset_ids.len() > MAX_BATCH_DECISION_IDS {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            format!("asset_ids must contain 1..={MAX_BATCH_DECISION_IDS} items"),
        ));
    }
    let pstore = state.program_store();
    let program_snapshot = pstore
        .load(&program_id)
        .map_err(|_| api_err(StatusCode::NOT_FOUND, "asset program not found"))?;
    let store = state.discovery_store();
    let decision = req.decision.trim().to_ascii_lowercase();
    let as_wildcard = req.as_wildcard.unwrap_or(false);

    match decision.as_str() {
        "approve" | "approved" => {
            let inventory = store
                .load_inventory(&program_id)
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            let mut targets_to_add = Vec::new();
            let mut eligible_ids = Vec::new();
            let mut skipped = Vec::new();
            let mut seen = BTreeSet::new();
            for aid in &req.asset_ids {
                if !seen.insert(aid.clone()) {
                    continue;
                }
                if !valid_case_id(aid) {
                    skipped.push(json!({ "asset_id": aid, "reason": "invalid asset id" }));
                    continue;
                }
                let Some(asset) = inventory.assets.get(aid) else {
                    skipped.push(json!({ "asset_id": aid, "reason": "not found" }));
                    continue;
                };
                if matches!(
                    asset.lifecycle,
                    AssetLifecycle::Rejected | AssetLifecycle::Archived
                ) {
                    skipped.push(json!({
                        "asset_id": aid,
                        "reason": "rejected or archived assets cannot be approved"
                    }));
                    continue;
                }
                match target_spec_for_asset_with_options(asset, as_wildcard) {
                    Ok(t) => {
                        targets_to_add.push(t);
                        eligible_ids.push(aid.clone());
                    }
                    Err(e) => {
                        skipped.push(json!({ "asset_id": aid, "reason": e.to_string() }));
                    }
                }
            }
            let program = if !targets_to_add.is_empty() {
                Some(
                    pstore
                        .update_targets(&program_id, targets_to_add, Vec::new())
                        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?,
                )
            } else {
                None
            };
            let mut approved_ids = Vec::new();
            for aid in eligible_ids {
                match store.approve_asset(&program_id, &aid) {
                    Ok(_) => approved_ids.push(aid),
                    Err(e) => skipped.push(json!({ "asset_id": aid, "reason": e.to_string() })),
                }
            }
            Ok(Json(json!({
                "decision": "approved",
                "approved_ids": approved_ids,
                "skipped": skipped,
                "program": program,
            })))
        }
        "reject" | "rejected" => {
            let mut rejected_ids = Vec::new();
            let mut skipped = Vec::new();
            let mut seen = BTreeSet::new();
            for aid in &req.asset_ids {
                if !seen.insert(aid.clone()) {
                    continue;
                }
                if !valid_case_id(aid) {
                    skipped.push(json!({ "asset_id": aid, "reason": "invalid asset id" }));
                    continue;
                }
                match store.reject_asset(&program_id, aid, req.reason.as_deref()) {
                    Ok(_) => rejected_ids.push(aid.clone()),
                    Err(e) => skipped.push(json!({ "asset_id": aid, "reason": e.to_string() })),
                }
            }
            Ok(Json(json!({
                "decision": "rejected",
                "rejected_ids": rejected_ids,
                "skipped": skipped,
            })))
        }
        "restore" | "restored" => {
            let mut restored_ids = Vec::new();
            let mut skipped = Vec::new();
            let mut seen = BTreeSet::new();
            for aid in &req.asset_ids {
                if !seen.insert(aid.clone()) {
                    continue;
                }
                if !valid_case_id(aid) {
                    skipped.push(json!({ "asset_id": aid, "reason": "invalid asset id" }));
                    continue;
                }
                match store.restore_asset(&program_id, aid, req.reason.as_deref()) {
                    Ok(_) => restored_ids.push(aid.clone()),
                    Err(e) => skipped.push(json!({ "asset_id": aid, "reason": e.to_string() })),
                }
            }
            Ok(Json(json!({
                "decision": "restored",
                "restored_ids": restored_ids,
                "skipped": skipped,
            })))
        }
        "revoke_scope" | "revoke" => {
            let inventory = store
                .load_inventory(&program_id)
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            let mut keys_to_remove = BTreeSet::new();
            let mut revoked_ids = Vec::new();
            let mut skipped = Vec::new();
            let mut seen = BTreeSet::new();
            for aid in &req.asset_ids {
                if !seen.insert(aid.clone()) {
                    continue;
                }
                if !valid_case_id(aid) {
                    skipped.push(json!({ "asset_id": aid, "reason": "invalid asset id" }));
                    continue;
                }
                let Some(asset) = inventory.assets.get(aid) else {
                    skipped.push(json!({ "asset_id": aid, "reason": "not found" }));
                    continue;
                };
                for k in candidate_target_keys_for_revoke(asset) {
                    if program_snapshot.targets.contains_key(&k) {
                        keys_to_remove.insert(k);
                    }
                }
                match store.revoke_scope_asset(&program_id, aid, req.reason.as_deref()) {
                    Ok(_) => revoked_ids.push(aid.clone()),
                    Err(e) => skipped.push(json!({ "asset_id": aid, "reason": e.to_string() })),
                }
            }
            let remove_vec: Vec<String> = keys_to_remove.into_iter().collect();
            let updated_program =
                if !remove_vec.is_empty() && program_snapshot.targets.len() > remove_vec.len() {
                    pstore
                        .update_targets(&program_id, Vec::new(), remove_vec)
                        .ok()
                } else {
                    None
                };
            Ok(Json(json!({
                "decision": "revoked_scope",
                "revoked_ids": revoked_ids,
                "skipped": skipped,
                "program": updated_program,
            })))
        }
        other => Err(api_err(
            StatusCode::BAD_REQUEST,
            format!(
                "unsupported decision '{other}'; expected 'approve', 'reject', 'restore', or 'revoke_scope'"
            ),
        )),
    }
}

/// POST /api/programs/{program_id}/inventory/mark-reviewed
pub(super) async fn post_mark_inventory_reviewed(
    State(state): State<AppState>,
    Path(program_id): Path<String>,
    Json(req): Json<MarkReviewedReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    validate_program_id(&program_id)?;
    if req.asset_ids.is_empty() || req.asset_ids.len() > MAX_BATCH_DECISION_IDS {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            format!("asset_ids must contain 1..={MAX_BATCH_DECISION_IDS} items"),
        ));
    }
    state
        .program_store()
        .load(&program_id)
        .map_err(|_| api_err(StatusCode::NOT_FOUND, "asset program not found"))?;
    let count = state
        .discovery_store()
        .mark_assets_reviewed(&program_id, &req.asset_ids, req.run_id.as_deref())
        .map_err(map_discovery_store_err)?;
    Ok(Json(json!({
        "marked_reviewed": count,
    })))
}

/// GET /api/programs/{program_id}/discovery/diff?run_id=...
pub(super) async fn get_program_discovery_diff(
    State(state): State<AppState>,
    Path(program_id): Path<String>,
    Query(q): Query<DiscoveryDiffQuery>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    validate_program_id(&program_id)?;
    state
        .program_store()
        .load(&program_id)
        .map_err(|_| api_err(StatusCode::NOT_FOUND, "asset program not found"))?;
    let store = state.discovery_store();
    let inventory = store
        .load_inventory(&program_id)
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let target_run_id = match q.run_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(rid) => {
            if !valid_case_id(rid) {
                return Err(api_err(StatusCode::BAD_REQUEST, "invalid run_id"));
            }
            Some(rid.to_string())
        }
        None => store
            .list_runs(&program_id)
            .unwrap_or_default()
            .into_iter()
            .find(|r| r.diff_summary.is_some())
            .map(|r| r.id),
    };

    let Some(run_id) = target_run_id else {
        return Ok(Json(json!({
            "program_id": program_id,
            "diff": Value::Null,
        })));
    };

    let diff = store
        .load_run_diff(&program_id, &run_id)
        .map_err(map_discovery_store_err)?
        .or_else(|| {
            store
                .load_run(&program_id, &run_id)
                .ok()
                .and_then(|r| r.diff_summary)
        });

    let Some(diff) = diff else {
        return Ok(Json(json!({
            "program_id": program_id,
            "run_id": run_id,
            "diff": Value::Null,
        })));
    };

    let preview = |ids: &[String]| -> Vec<Value> {
        ids.iter()
            .filter_map(|id| inventory.assets.get(id))
            .map(|a| {
                json!({
                    "id": a.id,
                    "kind": a.kind,
                    "value": a.value,
                    "lifecycle": a.lifecycle,
                    "review_flag": a.review_flag,
                    "alive": a.liveness.alive,
                    "status": a.liveness.status,
                    "title": a.liveness.title,
                    "open_ports": a.open_ports,
                    "discovered_endpoints_count": a.discovered_endpoints.len(),
                })
            })
            .collect()
    };

    Ok(Json(json!({
        "program_id": program_id,
        "run_id": run_id,
        "diff": diff,
        "previews": {
            "new_assets": preview(&diff.new_asset_ids),
            "newly_alive": preview(&diff.newly_alive_ids),
            "changed_assets": preview(&diff.changed_asset_ids),
            "went_offline": preview(&diff.went_offline_ids),
            "promoted_verified": preview(&diff.promoted_verified_ids),
        }
    })))
}

/// GET /api/programs/{program_id}/discovery/schedules
pub(super) async fn get_program_discovery_schedules(
    State(state): State<AppState>,
    Path(program_id): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    validate_program_id(&program_id)?;
    state
        .program_store()
        .load(&program_id)
        .map_err(|_| api_err(StatusCode::NOT_FOUND, "asset program not found"))?;
    let schedules = state
        .discovery_store()
        .load_schedules(&program_id)
        .map_err(map_discovery_store_err)?;
    Ok(Json(json!({ "schedules": schedules })))
}

/// POST /api/programs/{program_id}/discovery/schedules
pub(super) async fn post_upsert_program_discovery_schedule(
    State(state): State<AppState>,
    Path(program_id): Path<String>,
    Json(req): Json<UpsertScheduleReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    validate_program_id(&program_id)?;
    state
        .program_store()
        .load(&program_id)
        .map_err(|_| api_err(StatusCode::NOT_FOUND, "asset program not found"))?;
    parse_cron_expr(&req.cron_expr).map_err(|e| api_err(StatusCode::BAD_REQUEST, e))?;

    let store = state.discovery_store();
    let now = unix_millis();
    let existing = req
        .id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|id| {
            store
                .load_schedules(&program_id)
                .ok()
                .and_then(|list| list.into_iter().find(|s| s.id == id))
        });

    let id = req
        .id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(new_discovery_schedule_id);
    let enabled = req.enabled.unwrap_or(true);
    let next_run_ms = if enabled {
        next_cron_run_ms(&req.cron_expr, now).ok()
    } else {
        None
    };

    let schedule = DiscoverySchedule {
        id,
        program_id: program_id.clone(),
        name: req.name.trim().to_string(),
        enabled,
        cron_expr: req.cron_expr.trim().to_string(),
        run_profile: req.run_profile.unwrap_or(DiscoveryRunProfile::Incremental),
        wordlist_tier: req.wordlist_tier.unwrap_or(WordlistTier::Quick),
        ai_mode: req.ai_mode.unwrap_or(DiscoveryAiMode::AiOnDelta),
        enable_alterx: req.enable_alterx.unwrap_or(true),
        enable_tlsx: req.enable_tlsx.unwrap_or(true),
        enable_port_scan: req.enable_port_scan.unwrap_or(false),
        enable_katana: req.enable_katana.unwrap_or(false),
        enable_gau: req.enable_gau.unwrap_or(false),
        enable_spa_js_harvest: req.enable_spa_js_harvest.unwrap_or(false),
        enable_external_intel: req.enable_external_intel.unwrap_or(false),
        seed_target_keys: req.seed_target_keys.unwrap_or_default(),
        overlap_policy: req.overlap_policy.unwrap_or_default(),
        max_consecutive_failures: req.max_consecutive_failures.unwrap_or(3).clamp(1, 20),
        last_run_id: existing.as_ref().and_then(|s| s.last_run_id.clone()),
        last_triggered_ms: existing.as_ref().and_then(|s| s.last_triggered_ms),
        next_run_ms,
        // Re-enabling a tripped schedule resets its failure counter.
        consecutive_failures: if enabled {
            0
        } else {
            existing
                .as_ref()
                .map(|s| s.consecutive_failures)
                .unwrap_or(0)
        },
        last_error: if enabled {
            None
        } else {
            existing.as_ref().and_then(|s| s.last_error.clone())
        },
        created_at_ms: existing.as_ref().map(|s| s.created_at_ms).unwrap_or(now),
        updated_at_ms: now,
    };

    let saved = store
        .upsert_schedule(schedule)
        .map_err(map_discovery_store_err)?;
    Ok(Json(json!({ "schedule": saved })))
}

/// DELETE /api/programs/{program_id}/discovery/schedules/{schedule_id}
pub(super) async fn delete_program_discovery_schedule(
    State(state): State<AppState>,
    Path((program_id, schedule_id)): Path<(String, String)>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    validate_program_id(&program_id)?;
    if !valid_case_id(&schedule_id) {
        return Err(api_err(StatusCode::BAD_REQUEST, "invalid schedule id"));
    }
    let deleted = state
        .discovery_store()
        .delete_schedule(&program_id, &schedule_id)
        .map_err(map_discovery_store_err)?;
    if !deleted {
        return Err(api_err(StatusCode::NOT_FOUND, "schedule not found"));
    }
    Ok(Json(json!({ "deleted": true, "schedule_id": schedule_id })))
}

/// POST /api/programs/{program_id}/discovery/schedules/{schedule_id}/run-now
pub(super) async fn post_run_program_discovery_schedule_now(
    State(state): State<AppState>,
    Path((program_id, schedule_id)): Path<(String, String)>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    validate_program_id(&program_id)?;
    if !valid_case_id(&schedule_id) {
        return Err(api_err(StatusCode::BAD_REQUEST, "invalid schedule id"));
    }
    let store = state.discovery_store();
    let schedules = store
        .load_schedules(&program_id)
        .map_err(map_discovery_store_err)?;
    let sched = schedules
        .into_iter()
        .find(|s| s.id == schedule_id)
        .ok_or_else(|| api_err(StatusCode::NOT_FOUND, "schedule not found"))?;
    let req = build_start_req_from_schedule(&sched);
    let launched = start_program_discovery_inner(state.clone(), program_id.clone(), req).await?;
    if launched.get("started").and_then(Value::as_bool) == Some(true) {
        let run_id = launched
            .get("run")
            .and_then(|r| r.get("id"))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let now = unix_millis();
        let _ = store.update_schedule_runtime(&program_id, &schedule_id, |s| {
            s.last_triggered_ms = Some(now);
            if let Some(rid) = run_id {
                s.last_run_id = Some(rid);
            }
        });
    }
    Ok(Json(launched))
}

/// POST /api/programs/{program_id}/discovery/sync/scopesentry
pub(super) async fn post_sync_scopesentry_assets(
    State(state): State<AppState>,
    Path(program_id): Path<String>,
    Json(req): Json<ScopeSentrySyncReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    validate_program_id(&program_id)?;
    state
        .program_store()
        .load(&program_id)
        .map_err(|_| api_err(StatusCode::NOT_FOUND, "asset program not found"))?;
    let ext = load_external_sources_config(&state.root_dir)
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    if ext.scopesentry.url.trim().is_empty() || ext.scopesentry.api_key.trim().is_empty() {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "ScopeSentry MCP URL and API key must be configured in Settings first",
        ));
    }
    let store = state.discovery_store();
    let proxy = state.get_global_proxy_config();
    let report = scopesentry_sync_into_program(
        &state.root_dir,
        &store,
        &program_id,
        &ext.scopesentry,
        req.dimension.trim(),
        &req.targets,
        &req.asset_types,
        req.page_size.unwrap_or(100),
        proxy.as_ref(),
    )
    .await
    .map_err(|e| api_err(StatusCode::BAD_GATEWAY, e.to_string()))?;
    let stats = store
        .load_inventory(&program_id)
        .map(|inv| inv.stats())
        .ok();
    Ok(Json(json!({
        "report": report,
        "stats": stats,
    })))
}

/// POST /api/programs/{program_id}/discovery/import/intel
pub(super) async fn post_import_external_intel(
    State(state): State<AppState>,
    Path(program_id): Path<String>,
    Json(req): Json<ExternalIntelImportReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    validate_program_id(&program_id)?;
    let program = state
        .program_store()
        .load(&program_id)
        .map_err(|_| api_err(StatusCode::NOT_FOUND, "asset program not found"))?;
    if req.query.trim().is_empty() {
        return Err(api_err(StatusCode::BAD_REQUEST, "query cannot be empty"));
    }
    let seeds: Vec<TargetSpec> = program
        .targets
        .values()
        .filter(|t| is_discovery_seed_target(t))
        .cloned()
        .collect();
    let store = state.discovery_store();
    let proxy = state.get_global_proxy_config();
    let report = import_external_intel_into_program(
        &state.root_dir,
        &store,
        &program_id,
        &seeds,
        &req.source,
        &req.query,
        proxy.as_ref(),
    )
    .await
    .map_err(|e| api_err(StatusCode::BAD_GATEWAY, e.to_string()))?;
    let stats = store
        .load_inventory(&program_id)
        .map(|inv| inv.stats())
        .ok();
    Ok(Json(json!({
        "report": report,
        "stats": stats,
    })))
}

/// POST /api/programs/{program_id}/discovery/launch-scan
///
/// Approves any selected non-rejected assets into Program Scope (if not yet approved),
/// creates a focused child Case under the Program, links the Case onto those inventory
/// assets, and starts the Case Mission (unless `auto_start == false`).
pub(super) async fn post_launch_discovery_scan(
    State(state): State<AppState>,
    Path(program_id): Path<String>,
    Json(req): Json<LaunchDiscoveryScanReq>,
) -> Result<(StatusCode, Json<Value>), (StatusCode, Json<Value>)> {
    let body = launch_discovery_scan_inner(state, program_id, req).await?;
    Ok((StatusCode::CREATED, Json(body)))
}

fn rank_endpoint_interest(path: &str) -> u8 {
    let lc = path.to_ascii_lowercase();
    if [
        "auth", "login", "oauth", "sso", "token", "session", "admin", "role", "perm", "iam",
        "billing", "pay", "order", "wallet", "account", "user", "member", "tenant", "org",
        "upload", "export", "import", "file", "download", "graphql", "webhook", "proxy", "config",
        "secret", "key", "internal", "debug", "actuator",
    ]
    .iter()
    .any(|kw| lc.contains(kw))
    {
        0
    } else if lc.contains("/api/") || lc.contains("/v1/") || lc.contains("/v2/") {
        1
    } else {
        2
    }
}

fn build_discovery_initial_goals(selected_assets: &[AssetRecord]) -> Vec<InitialGoalReq> {
    let mut goals = Vec::new();
    for (idx, asset) in selected_assets.iter().take(5).enumerate() {
        let mut tags = Vec::new();
        if let Some(code) = asset.liveness.status {
            tags.push(format!("HTTP {code}"));
        }
        if !asset.tech.is_empty() {
            let preview: Vec<&str> = asset.tech.iter().take(3).map(String::as_str).collect();
            tags.push(preview.join("/"));
        }
        if !asset.discovered_endpoints.is_empty() {
            tags.push(format!(
                "{} pre-discovered APIs",
                asset.discovered_endpoints.len()
            ));
        }
        if !asset.open_ports.is_empty() {
            let ports: Vec<String> = asset
                .open_ports
                .iter()
                .take(4)
                .map(u16::to_string)
                .collect();
            tags.push(format!("ports {}", ports.join(",")));
        }
        let meta = if tags.is_empty() {
            String::new()
        } else {
            format!(" [{}]", tags.join(" · "))
        };
        let raw_title = format!("Assess {}{}", asset.value, meta);
        let title = clip_unicode_chars(&raw_title, 200);
        let target = canonical_asset_origin(asset).or_else(|| Some(asset.value.clone()));
        goals.push(InitialGoalReq {
            id: Some(format!("goal-disc-{}", idx + 1)),
            parent_id: None,
            title,
            target,
            priority: 100 - (idx as i32) * 10,
        });
    }
    goals
}

struct DiscoveryHandoffStats {
    endpoints_seeded: usize,
    notes_seeded: usize,
    goals_seeded: usize,
    handoff_file: Option<String>,
}

#[allow(clippy::too_many_arguments)]
fn seed_discovery_handoff_into_case(
    state: &AppState,
    program_id: &str,
    program_name: &str,
    case_id: &str,
    selected_assets: &[AssetRecord],
    goals_seeded: usize,
    campaign_title: Option<&str>,
    preconditions: &[String],
) -> DiscoveryHandoffStats {
    let Some(case_dir) = state.case_dir(case_id) else {
        return DiscoveryHandoffStats {
            endpoints_seeded: 0,
            notes_seeded: 0,
            goals_seeded,
            handoff_file: None,
        };
    };
    let ws_dir = case_dir.join("workspace");
    let _ = std::fs::create_dir_all(&ws_dir);

    // 1. Persist complete machine-readable handoff snapshot (`workspace/discovery_handoff.json`).
    let total_eps: usize = selected_assets
        .iter()
        .map(|a| a.discovered_endpoints.len())
        .sum();
    let handoff_doc = json!({
        "schema": "holmes.discovery_handoff.v1",
        "program_id": program_id,
        "program_name": program_name,
        "case_id": case_id,
        "campaign_title": campaign_title,
        "preconditions": preconditions,
        "handed_off_at_ms": unix_millis(),
        "assets_count": selected_assets.len(),
        "total_discovered_endpoints": total_eps,
        "assets": selected_assets.iter().map(|a| {
            json!({
                "id": a.id,
                "kind": a.kind,
                "value": a.value,
                "origin": canonical_asset_origin(a),
                "root_domain": a.root_domain,
                "lifecycle": a.lifecycle,
                "priority_score": asset_priority_score(a),
                "dns": a.dns,
                "liveness": a.liveness,
                "tech": a.tech,
                "waf_or_cdn": a.waf_or_cdn,
                "tls_org": a.tls_org,
                "tls_sans": a.tls_sans,
                "open_ports": a.open_ports,
                "favicon_mmh3": a.favicon_mmh3,
                "discovered_endpoints": a.discovered_endpoints,
                "tags": a.tags,
                "notes": a.notes,
                "sources": a.sources,
            })
        }).collect::<Vec<_>>(),
    });
    let handoff_path = ws_dir.join("discovery_handoff.json");
    let handoff_written = serde_json::to_vec_pretty(&handoff_doc)
        .ok()
        .and_then(|bytes| std::fs::write(&handoff_path, bytes).ok())
        .is_some();

    let case_store = CaseStore::new(case_dir);

    // 2. Seed structured CognitionNotes (`note-op-recon` + per-origin `note-contract-*`) and
    // re-materialize `workspace/RECON_STATE.md` so Lead & Workers start Turn 0 fully briefed.
    let mut notes: Vec<CognitionNote> = Vec::new();
    let existing_recon = std::fs::read_to_string(ws_dir.join("RECON_STATE.md"))
        .ok()
        .unwrap_or_default();
    let mut op_lines = Vec::new();
    if !existing_recon.trim().is_empty()
        && !existing_recon
            .trim_start()
            .starts_with(holmes_kernel::RECON_VIEW_WATERMARK_PREFIX)
    {
        op_lines.push(clip_unicode_chars(existing_recon.trim(), 1_400));
        op_lines.push(String::new());
    }
    if let Some(title) = campaign_title.map(str::trim).filter(|s| !s.is_empty()) {
        op_lines.push(format!(
            "Red-Team Campaign: {}",
            collapse_single_line_recon(title, 180)
        ));
    }
    if !preconditions.is_empty() {
        let joined = preconditions
            .iter()
            .map(|s| collapse_single_line_recon(s, 140))
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" | ");
        if !joined.is_empty() {
            op_lines.push(format!("Campaign Preconditions: {joined}"));
        }
    }
    op_lines.push(format!(
        "Asset Discovery Handoff ({} selected asset(s), {} pre-discovered API endpoint(s); full dump in workspace/discovery_handoff.json):",
        selected_assets.len(),
        total_eps
    ));
    for asset in selected_assets.iter().take(12) {
        let mut parts = Vec::new();
        if let Some(code) = asset.liveness.status {
            parts.push(format!("HTTP {code}"));
        }
        if let Some(ref title) = asset.liveness.title {
            parts.push(format!("title={}", collapse_single_line_recon(title, 60)));
        }
        if !asset.tech.is_empty() {
            let tech_str: Vec<&str> = asset.tech.iter().take(4).map(String::as_str).collect();
            parts.push(format!("tech=[{}]", tech_str.join(",")));
        }
        if let Some(ref waf) = asset.waf_or_cdn {
            parts.push(format!("edge={waf}"));
        }
        if !asset.open_ports.is_empty() {
            let p: Vec<String> = asset
                .open_ports
                .iter()
                .take(6)
                .map(u16::to_string)
                .collect();
            parts.push(format!("ports=[{}]", p.join(",")));
        }
        if !asset.discovered_endpoints.is_empty() {
            parts.push(format!("apis={}", asset.discovered_endpoints.len()));
        }
        if let Some(ref note) = asset.notes {
            parts.push(format!("note={}", collapse_single_line_recon(note, 80)));
        }
        let target_lbl = canonical_asset_origin(asset).unwrap_or_else(|| asset.value.clone());
        op_lines.push(format!("- {target_lbl} ({})", parts.join(" | ")));
    }
    notes.push(CognitionNote {
        id: OPERATOR_RECON_NOTE_ID.to_string(),
        kind: NoteKind::OperatorHint,
        target: None,
        content: clip_unicode_chars(&op_lines.join("\n"), 3_000),
        artifact_hashes: BTreeSet::new(),
        calibrated_confirmed: None,
        taint_carrying: false,
        recorded_at_revision: 0,
    });

    let mut used_note_ids = BTreeSet::new();
    used_note_ids.insert(OPERATOR_RECON_NOTE_ID.to_string());
    for asset in selected_assets.iter().take(12) {
        if notes.len() >= holmes_kernel::MAX_RECON_NOTES_BATCH_LEN - 2 {
            break;
        }
        let origin = canonical_asset_origin(asset).unwrap_or_else(|| asset.value.clone());
        let edge_id = build_recon_contract_note_id(&origin, ReconContractFacet::EdgeGateway, None);
        if used_note_ids.insert(edge_id.clone()) {
            let mut segs = vec![format!("Discovery profile for {}", asset.value)];
            if let Some(code) = asset.liveness.status {
                segs.push(format!("status={code}"));
            }
            if let Some(ref srv) = asset.liveness.server {
                segs.push(format!("server={srv}"));
            }
            if let Some(ref waf) = asset.waf_or_cdn {
                segs.push(format!("cdn/waf={waf}"));
            }
            if !asset.tech.is_empty() {
                let t: Vec<&str> = asset.tech.iter().take(6).map(String::as_str).collect();
                segs.push(format!("tech={}", t.join("/")));
            }
            if !asset.dns.ips.is_empty() {
                let ips: Vec<&str> = asset.dns.ips.iter().take(4).map(String::as_str).collect();
                segs.push(format!("ips={}", ips.join(",")));
            }
            if let Some(ref cname) = asset.dns.cname {
                segs.push(format!("cname={cname}"));
            }
            if let Some(ref org) = asset.tls_org {
                segs.push(format!("tls_org={org}"));
            }
            if !asset.open_ports.is_empty() {
                let ports: Vec<String> = asset
                    .open_ports
                    .iter()
                    .take(8)
                    .map(u16::to_string)
                    .collect();
                segs.push(format!("ports={}", ports.join(",")));
            }
            if let Some(ref fav) = asset.favicon_mmh3 {
                segs.push(format!("favicon_mmh3={fav}"));
            }
            if !asset.tags.is_empty() {
                let tg: Vec<&str> = asset.tags.iter().take(6).map(String::as_str).collect();
                segs.push(format!("tags={}", tg.join(",")));
            }
            let content = collapse_single_line_recon(&segs.join("; "), 900);
            if !content.is_empty() {
                notes.push(CognitionNote {
                    id: edge_id,
                    kind: NoteKind::Modeling,
                    target: Some(origin.clone()),
                    content,
                    artifact_hashes: BTreeSet::new(),
                    calibrated_confirmed: None,
                    taint_carrying: false,
                    recorded_at_revision: 0,
                });
            }
        }

        if !asset.discovered_endpoints.is_empty()
            && notes.len() < holmes_kernel::MAX_RECON_NOTES_BATCH_LEN
        {
            let api_id =
                build_recon_contract_note_id(&origin, ReconContractFacet::ApiRouting, None);
            if used_note_ids.insert(api_id.clone()) {
                let mut sorted_eps = asset.discovered_endpoints.clone();
                sorted_eps.sort_by(|a, b| {
                    rank_endpoint_interest(a)
                        .cmp(&rank_endpoint_interest(b))
                        .then_with(|| a.cmp(b))
                });
                let preview: Vec<&str> = sorted_eps.iter().take(14).map(String::as_str).collect();
                let more = sorted_eps.len().saturating_sub(preview.len());
                let suffix = if more > 0 {
                    format!(" (+{more} more in workspace/discovery_handoff.json)")
                } else {
                    String::new()
                };
                let raw = format!(
                    "Pre-discovered {} unprobed API/JS route(s) on {}: {}{}",
                    sorted_eps.len(),
                    origin,
                    preview.join(", "),
                    suffix
                );
                let content = collapse_single_line_recon(&raw, 1_100);
                if !content.is_empty() {
                    notes.push(CognitionNote {
                        id: api_id,
                        kind: NoteKind::Modeling,
                        target: Some(origin),
                        content,
                        artifact_hashes: BTreeSet::new(),
                        calibrated_confirmed: None,
                        taint_carrying: false,
                        recorded_at_revision: 0,
                    });
                }
            }
        }
    }

    let notes_seeded = match case_store.record_notes_batch(
        ActorRole::Operator,
        "discovery_handoff",
        notes.clone(),
    ) {
        Ok(latest_state) => {
            let md = latest_state.render_materialized_recon_state_md(&BTreeSet::new());
            let _ = std::fs::write(ws_dir.join("RECON_STATE.md"), md.as_bytes());
            notes.len()
        }
        Err(err) => {
            tracing::warn!(case_id = %case_id, error = %err, "Failed to seed discovery CognitionNotes");
            0
        }
    };

    // 3. Seed pre-discovered SPA/crawl API endpoints into the Case EndpointLedger with
    // `method = DISCOVERED` and `on_wire = false` so they immediately appear as unprobed leads.
    let mut imported: Vec<ImportedTrafficSummary> = Vec::new();
    let mut seen_ep_keys = BTreeSet::new();
    for asset in selected_assets {
        if imported.len() >= MAX_IMPORTED_TRAFFIC_ENTRIES {
            break;
        }
        let Some(origin) = canonical_asset_origin(asset) else {
            continue;
        };
        let mut sorted_eps = asset.discovered_endpoints.clone();
        sorted_eps.sort_by(|a, b| {
            rank_endpoint_interest(a)
                .cmp(&rank_endpoint_interest(b))
                .then_with(|| a.cmp(b))
        });
        for raw_ep in sorted_eps {
            if imported.len() >= MAX_IMPORTED_TRAFFIC_ENTRIES {
                break;
            }
            let (ep_origin, ep_path) =
                if raw_ep.starts_with("http://") || raw_ep.starts_with("https://") {
                    match url::Url::parse(&raw_ep) {
                        Ok(u) => {
                            let Some(o) = normalize_web_origin_url(u.as_str()) else {
                                continue;
                            };
                            (o, u.path().to_string())
                        }
                        Err(_) => continue,
                    }
                } else {
                    let clean = raw_ep.split(['?', '#']).next().unwrap_or(&raw_ep).trim();
                    let p = if clean.starts_with('/') {
                        clean.to_string()
                    } else {
                        format!("/{clean}")
                    };
                    (origin.clone(), p)
                };
            if !ep_path.starts_with('/') || ep_path.len() > 512 {
                continue;
            }
            if !seen_ep_keys.insert((ep_origin.clone(), ep_path.clone())) {
                continue;
            }
            let entry = ImportedTrafficSummary {
                method: EndpointCoverageNode::DISCOVERED_METHOD.to_string(),
                origin: ep_origin,
                path: ep_path,
                path_template: String::new(),
                role: "discovery".into(),
                vector: "asset_discovery".into(),
                status: None,
                content_type: None,
                body_len: 0,
                source_label: Some("asset_discovery".into()),
                artifact_hash: None,
            };
            if entry.validate().is_ok() {
                imported.push(entry);
            }
        }
    }

    let endpoints_seeded = if !imported.is_empty() {
        let count = imported.len();
        match case_store.import_traffic(ActorRole::Operator, "discovery_handoff", imported) {
            Ok(_) => count,
            Err(err) => {
                tracing::warn!(case_id = %case_id, error = %err, "Failed to seed pre-discovered endpoints into Case EndpointLedger");
                0
            }
        }
    } else {
        0
    };

    // Sync updated Case back to Program & EstateGraph when non-isolated.
    if let Ok(latest) = case_store.read_arc()
        && !latest.policy.isolate_case_scope
    {
        let _ = state.program_store().sync_from_case(program_id, &latest);
        let _ = state.estate_graph().sync_case_state(program_id, &latest);
    }

    DiscoveryHandoffStats {
        endpoints_seeded,
        notes_seeded,
        goals_seeded,
        handoff_file: handoff_written.then(|| "discovery_handoff.json".to_string()),
    }
}

async fn launch_discovery_scan_inner(
    state: AppState,
    program_id: String,
    mut req: LaunchDiscoveryScanReq,
) -> Result<Value, (StatusCode, Json<Value>)> {
    validate_program_id(&program_id)?;
    let pstore = state.program_store();
    let program = pstore
        .load(&program_id)
        .map_err(|_| api_err(StatusCode::NOT_FOUND, "asset program not found"))?;
    let store = state.discovery_store();

    // Zero-form campaign hydration: when `campaign_id` is passed, read `triage_report.json` and
    // auto-populate missing targets, objective, attack-vector goals, title, and preconditions.
    if let Some(cid) = req
        .campaign_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let report = store
            .load_triage_report(&program_id)
            .map_err(map_discovery_store_err)?
            .ok_or_else(|| {
                api_err(
                    StatusCode::NOT_FOUND,
                    "no red-team triage report found for this program",
                )
            })?;
        let camp = report
            .recommended_campaigns
            .iter()
            .find(|c| c.id == cid)
            .ok_or_else(|| {
                api_err(
                    StatusCode::NOT_FOUND,
                    format!("recommended campaign '{cid}' not found in latest triage report"),
                )
            })?;
        if req.asset_ids.is_empty() {
            req.asset_ids = camp.asset_ids.clone();
        }
        if req
            .objective
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_none()
        {
            let obj = if !camp.suggested_objective.trim().is_empty() {
                camp.suggested_objective.trim().to_string()
            } else {
                format!("[{}] {}: {}", camp.priority, camp.title, camp.rationale)
            };
            req.objective = Some(obj);
        }
        if req
            .campaign_title
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_none()
        {
            req.campaign_title = Some(format!("[{}] {}", camp.priority, camp.title));
        }
        if req
            .preconditions
            .as_ref()
            .map(|p| p.is_empty())
            .unwrap_or(true)
            && !camp.preconditions.is_empty()
        {
            req.preconditions = Some(camp.preconditions.clone());
        }
        if req
            .initial_goals
            .as_ref()
            .map(|g| g.is_empty())
            .unwrap_or(true)
            && !camp.attack_vectors.is_empty()
        {
            req.initial_goals = Some(
                camp.attack_vectors
                    .iter()
                    .enumerate()
                    .map(|(idx, vec)| InitialGoalReq {
                        id: None,
                        parent_id: None,
                        title: vec.clone(),
                        target: None,
                        priority: (95 - (idx as i32 * 5)).max(50),
                    })
                    .collect(),
            );
        }
    }

    if req.asset_ids.is_empty() || req.asset_ids.len() > MAX_LAUNCH_SCAN_ASSETS {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            format!("asset_ids must contain 1..={MAX_LAUNCH_SCAN_ASSETS} items"),
        ));
    }
    let inventory = store
        .load_inventory(&program_id)
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let as_wildcard = req.as_wildcard.unwrap_or(false);
    let mut targets_to_add = Vec::new();
    let mut focus_keys = Vec::new();
    let mut selected_ids = Vec::new();
    let mut selected_assets = Vec::new();
    let mut seen = BTreeSet::new();
    for aid in &req.asset_ids {
        if !seen.insert(aid.clone()) {
            continue;
        }
        let asset = inventory.assets.get(aid).ok_or_else(|| {
            api_err(
                StatusCode::NOT_FOUND,
                format!("discovery asset '{aid}' not found"),
            )
        })?;
        if matches!(
            asset.lifecycle,
            AssetLifecycle::Rejected | AssetLifecycle::Archived
        ) {
            return Err(api_err(
                StatusCode::CONFLICT,
                format!(
                    "rejected or archived asset '{}' cannot be scanned",
                    asset.value
                ),
            ));
        }
        let target = target_spec_for_asset_with_options(asset, as_wildcard)
            .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
        focus_keys.push(target.canonical_key());
        targets_to_add.push(target);
        selected_ids.push(aid.clone());
        selected_assets.push(asset.clone());
    }
    if selected_ids.is_empty() {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "no valid assets selected for scan launch",
        ));
    }

    // Order selected assets by attack-surface value so top goals & RECON_STATE highlight the
    // richest web portals and API surfaces first.
    selected_assets.sort_by(|a, b| {
        asset_priority_score(b)
            .cmp(&asset_priority_score(a))
            .then_with(|| a.value.cmp(&b.value))
    });

    let _ = pstore
        .update_targets(&program_id, targets_to_add, Vec::new())
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    for aid in &selected_ids {
        let _ = store.approve_asset(&program_id, aid);
    }

    let total_pre_endpoints: usize = selected_assets
        .iter()
        .map(|a| a.discovered_endpoints.len())
        .sum();
    let objective = req
        .objective
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| {
            let preview: Vec<&str> = selected_assets
                .iter()
                .take(5)
                .map(|a| a.value.as_str())
                .collect();
            let suffix = if selected_assets.len() > 5 {
                format!(" (+{} more)", selected_assets.len() - 5)
            } else {
                String::new()
            };
            let ep_hint = if total_pre_endpoints > 0 {
                format!(" ({total_pre_endpoints} pre-discovered API endpoints handed off in RECON_STATE & EndpointLedger)")
            } else {
                String::new()
            };
            format!(
                "Security assessment of {} discovered asset(s) under {}: {}{}{}",
                selected_assets.len(),
                program.name,
                preview.join(", "),
                suffix,
                ep_hint
            )
        });

    let seed_handoff = req.seed_handoff_context.unwrap_or(true);
    let mut initial_goals: Vec<InitialGoalReq> = Vec::new();
    let mut seen_goal_titles: BTreeSet<String> = BTreeSet::new();
    if let Some(custom_goals) = req.initial_goals {
        for (idx, mut g) in custom_goals.into_iter().enumerate() {
            let clean = g.title.trim().to_string();
            if clean.is_empty() || !seen_goal_titles.insert(clean.to_ascii_lowercase()) {
                continue;
            }
            g.title = clip_unicode_chars(&clean, 240);
            if g.priority == 0 {
                g.priority = (95 - (idx as i32 * 5)).max(50);
            }
            initial_goals.push(g);
            if initial_goals.len() >= 8 {
                break;
            }
        }
    }
    if seed_handoff && initial_goals.len() < 8 {
        for g in build_discovery_initial_goals(&selected_assets) {
            if seen_goal_titles.insert(g.title.to_ascii_lowercase()) {
                initial_goals.push(g);
                if initial_goals.len() >= 8 {
                    break;
                }
            }
        }
    }
    let goals_seeded_count = initial_goals.len();
    let clean_preconditions: Vec<String> = req
        .preconditions
        .unwrap_or_default()
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .take(8)
        .collect();
    let campaign_title = req
        .campaign_title
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    let mut case_req = CreateCaseReq::default();
    case_req.case_id = req.case_id;
    case_req.program_id = Some(program_id.clone());
    case_req.focus_target_keys = focus_keys.clone();
    case_req.objective = objective;
    case_req.preferred_provider_id = req.provider_id.clone();
    case_req.mission_mode = req.mission_mode;
    case_req.max_concurrent_workers = req.max_concurrent_workers;
    case_req.isolate_case_scope = req.isolate_case_scope;
    case_req.ignore_risk_approvals = req.ignore_risk_approvals;
    case_req.web_intel = req.web_intel;
    if let Some(sb) = req.sandbox {
        case_req.sandbox = sb;
    }
    case_req.initial_goals = initial_goals;

    let (_status, created_case) = create_case_inner(state.clone(), case_req, None, false).await?;
    let case_id = created_case
        .get("case_id")
        .and_then(Value::as_str)
        .ok_or_else(|| api_err(StatusCode::INTERNAL_SERVER_ERROR, "case_id missing"))?
        .to_string();

    let _ = store.link_asset_case(&program_id, &selected_ids, &case_id);

    let handoff = if seed_handoff {
        seed_discovery_handoff_into_case(
            &state,
            &program_id,
            &program.name,
            &case_id,
            &selected_assets,
            goals_seeded_count,
            campaign_title.as_deref(),
            &clean_preconditions,
        )
    } else {
        DiscoveryHandoffStats {
            endpoints_seeded: 0,
            notes_seeded: 0,
            goals_seeded: 0,
            handoff_file: None,
        }
    };

    let mut mission_started = false;
    let mut mission_error: Option<String> = None;
    if req.auto_start != Some(false) {
        let mut mreq = StartMissionReq::default();
        mreq.provider_id = req.provider_id;
        match start_mission_inner(state, case_id.clone(), mreq).await {
            Ok(_) => mission_started = true,
            Err((_, err_json)) => {
                mission_error = err_json
                    .0
                    .get("error")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
                    .or_else(|| Some(err_json.0.to_string()));
            }
        }
    }

    Ok(json!({
        "case_id": case_id,
        "program_id": program_id,
        "approved_asset_ids": selected_ids,
        "focus_target_keys": focus_keys,
        "mission_started": mission_started,
        "mission_error": mission_error,
        "handoff_summary": {
            "seeded": seed_handoff,
            "assets_count": selected_assets.len(),
            "endpoints_seeded": handoff.endpoints_seeded,
            "notes_seeded": handoff.notes_seeded,
            "goals_seeded": handoff.goals_seeded,
            "handoff_file": handoff.handoff_file,
        },
    }))
}
