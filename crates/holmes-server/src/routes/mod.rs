//! Full `axum` REST + SSE API router and embedded React SPA asset server.

mod browser;
mod cases;
pub(crate) mod discovery;
mod evolution;
mod findings_reports;
mod missions;
mod operator_actions;
mod policy_bans;
mod programs;
mod settings_proxy_mcp;
mod settings_tools;
mod telemetry;
mod traffic;
mod uploads;
mod workspace;

pub use telemetry::{V41TelemetrySummary, is_policy_denial_trace};

use std::sync::Arc;

use axum::extract::DefaultBodyLimit;
use axum::http::{StatusCode, Uri, header};
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post, put};
use axum::{Json, Router};
use rust_embed::RustEmbed;
use serde_json::{Value, json};
use tower::limit::ConcurrencyLimitLayer;

use self::browser::{
    get_browser_status, get_case_browser_slots, post_browser_install,
    post_case_browser_slot_interact, post_case_browser_slot_screenshot,
};
use self::cases::{
    bind_case_program, case_stream, create_case, delete_case, get_case, get_case_events,
    get_case_graph, list_cases,
};
use self::discovery::{
    delete_program_discovery_schedule, get_program_discovery, get_program_discovery_diff,
    get_program_discovery_export, get_program_discovery_schedules, patch_inventory_asset_metadata,
    post_batch_inventory_decision, post_cancel_program_discovery, post_import_assets_from_cases,
    post_import_external_intel, post_inventory_asset_decision, post_launch_discovery_scan,
    post_manual_batch_inventory_assets, post_manual_inventory_asset, post_mark_inventory_reviewed,
    post_run_discovery_triage, post_run_program_discovery_schedule_now,
    post_start_program_discovery, post_sync_scopesentry_assets,
    post_upsert_program_discovery_schedule,
};
use self::evolution::{
    get_evolution, get_evolution_dr_report, get_experience_telemetry, patch_evolution_operator,
    post_evolution_challenger, post_evolution_challenger_promote, post_evolution_operator,
    post_evolution_snapshot, put_evolution_playbook, put_evolution_tuning,
};
use self::findings_reports::{
    all_findings, confirm_finding_append, curate_case_findings, detach_finding_instance,
    export_program_report, export_report, list_mind_palace, publish_mind_palace,
    revoke_mind_palace, sign_finding, verify_finding, verify_finding_instance,
};
use self::missions::{
    control_case, post_chat, post_hint, scale_mission, start_mission, stop_mission,
    upsert_case_goal,
};
use self::operator_actions::{
    decline_operator_action, list_operator_actions, reopen_operator_action,
    reverify_operator_action, submit_operator_action,
};
use self::policy_bans::{
    add_case_ban, confirm_case_hold, decide_discovered_asset, isolate_case_scope, lift_case_ban,
    patch_policy, post_targets, release_case_hold, resolve_approval,
};
use self::programs::{
    create_program, decide_program_asset, delete_program, get_overview, get_program, list_programs,
    patch_program, post_program_targets, write_program_shared_file,
};
use self::settings_proxy_mcp::{
    add_mcp, delete_mcp, delete_provider, get_global_proxy, list_mcp, list_providers,
    put_global_proxy, save_provider, test_provider, test_upstream_proxy,
};
use self::settings_tools::{
    get_asset_gate, get_declared_shell_tools, get_discovery_sources, get_local_tools_status,
    get_scopesentry_projects, get_scopesentry_status, get_scopesentry_tasks, get_tool_task,
    post_install_local_tools, post_local_tools_doctor, post_sync_local_wordlists, put_asset_gate,
    put_declared_shell_tools, put_discovery_sources,
};
use self::telemetry::get_case_trace;
use self::traffic::{
    get_artifact, get_case_endpoints, get_case_risk_coverage, get_case_traffic,
    get_case_whitebox_coverage, import_case_traffic, run_http_replay, run_shell,
};
use self::uploads::{create_case_from_repo_zip, upload_case_repo_zip};
use self::workspace::{list_workspace, read_workspace_file, write_workspace_file};
use crate::auth::{require_operator_auth, security_headers, verify_host_header};
use crate::{AppState, VERSION};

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
            "/programs/{program_id}/discovery",
            get(get_program_discovery),
        )
        .route(
            "/programs/{program_id}/discovery/export",
            get(get_program_discovery_export),
        )
        .route(
            "/programs/{program_id}/discovery/start",
            post(post_start_program_discovery),
        )
        .route(
            "/programs/{program_id}/discovery/launch-scan",
            post(post_launch_discovery_scan),
        )
        .route(
            "/programs/{program_id}/discovery/triage",
            post(post_run_discovery_triage),
        )
        .route(
            "/programs/{program_id}/discovery/runs/{run_id}/cancel",
            post(post_cancel_program_discovery),
        )
        .route(
            "/programs/{program_id}/discovery/diff",
            get(get_program_discovery_diff),
        )
        .route(
            "/programs/{program_id}/discovery/schedules",
            get(get_program_discovery_schedules).post(post_upsert_program_discovery_schedule),
        )
        .route(
            "/programs/{program_id}/discovery/schedules/{schedule_id}",
            delete(delete_program_discovery_schedule),
        )
        .route(
            "/programs/{program_id}/discovery/schedules/{schedule_id}/run-now",
            post(post_run_program_discovery_schedule_now),
        )
        .route(
            "/programs/{program_id}/discovery/sync/scopesentry",
            post(post_sync_scopesentry_assets),
        )
        .route(
            "/programs/{program_id}/discovery/import/intel",
            post(post_import_external_intel),
        )
        .route(
            "/programs/{program_id}/discovery/import/from-cases",
            post(post_import_assets_from_cases),
        )
        .route(
            "/programs/{program_id}/inventory/manual",
            post(post_manual_inventory_asset),
        )
        .route(
            "/programs/{program_id}/inventory/manual-batch",
            post(post_manual_batch_inventory_assets),
        )
        .route(
            "/programs/{program_id}/inventory/batch-decision",
            post(post_batch_inventory_decision),
        )
        .route(
            "/programs/{program_id}/inventory/mark-reviewed",
            post(post_mark_inventory_reviewed),
        )
        .route(
            "/programs/{program_id}/inventory/{asset_id}",
            patch(patch_inventory_asset_metadata),
        )
        .route(
            "/programs/{program_id}/inventory/{asset_id}/decision",
            post(post_inventory_asset_decision),
        )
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
        .route(
            "/cases/from-repo-zip",
            post(create_case_from_repo_zip).layer(DefaultBodyLimit::disable()),
        )
        .route("/cases/{id}", get(get_case).delete(delete_case))
        .route("/cases/{id}/program", post(bind_case_program))
        .route("/cases/{id}/events", get(get_case_events))
        .route("/cases/{id}/graph", get(get_case_graph))
        .route("/cases/{id}/endpoints", get(get_case_endpoints))
        .route("/cases/{id}/traffic", get(get_case_traffic))
        .route("/cases/{id}/traffic/import", post(import_case_traffic))
        .route("/cases/{id}/risk-coverage", get(get_case_risk_coverage))
        .route(
            "/cases/{id}/whitebox-coverage",
            get(get_case_whitebox_coverage),
        )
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
        .route("/cases/{id}/mission/scale", patch(scale_mission))
        .route("/cases/{id}/mission/stop", post(stop_mission))
        .route("/cases/{id}/chat", post(post_chat))
        .route("/cases/{id}/hint", post(post_hint))
        .route("/cases/{id}/control", post(control_case))
        .route("/cases/{id}/policy", patch(patch_policy).put(patch_policy))
        .route("/cases/{id}/scope/isolate", post(isolate_case_scope))
        .route("/cases/{id}/bans", post(add_case_ban))
        .route("/cases/{id}/bans/{rule_id}", delete(lift_case_ban))
        .route(
            "/cases/{id}/holds/{hold_id}/confirm",
            post(confirm_case_hold),
        )
        .route(
            "/cases/{id}/holds/{hold_id}/release",
            post(release_case_hold),
        )
        .route("/cases/{id}/targets", post(post_targets))
        .route(
            "/cases/{id}/targets/upload-repo",
            post(upload_case_repo_zip).layer(DefaultBodyLimit::disable()),
        )
        .route("/cases/{id}/goals", post(upsert_case_goal))
        .route(
            "/cases/{id}/assets/{asset_id}/decision",
            post(decide_discovered_asset),
        )
        .route("/cases/{id}/approvals/{req_id}", post(resolve_approval))
        .route("/cases/{id}/operator-actions", get(list_operator_actions))
        .route(
            "/cases/{id}/operator-actions/{action_id}/submit",
            post(submit_operator_action),
        )
        .route(
            "/cases/{id}/operator-actions/{action_id}/reverify",
            post(reverify_operator_action),
        )
        .route(
            "/cases/{id}/operator-actions/{action_id}/decline",
            post(decline_operator_action),
        )
        .route(
            "/cases/{id}/operator-actions/{action_id}/reopen",
            post(reopen_operator_action),
        )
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
        .route("/settings/tools/local", get(get_local_tools_status))
        .route(
            "/settings/tools/local/install",
            post(post_install_local_tools),
        )
        .route(
            "/settings/tools/local/wordlists/sync",
            post(post_sync_local_wordlists),
        )
        .route(
            "/settings/tools/local/doctor",
            post(post_local_tools_doctor),
        )
        .route("/settings/tools/tasks/{task_id}", get(get_tool_task))
        .route(
            "/settings/tools/declared",
            get(get_declared_shell_tools).put(put_declared_shell_tools),
        )
        .route(
            "/settings/asset-gate",
            get(get_asset_gate).put(put_asset_gate),
        )
        .route(
            "/settings/discovery-sources",
            get(get_discovery_sources).put(put_discovery_sources),
        )
        .route(
            "/settings/discovery-sources/scopesentry/status",
            get(get_scopesentry_status),
        )
        .route(
            "/settings/discovery-sources/scopesentry/projects",
            get(get_scopesentry_projects),
        )
        .route(
            "/settings/discovery-sources/scopesentry/tasks",
            get(get_scopesentry_tasks),
        )
        .route("/evolution", get(get_evolution))
        .route(
            "/evolution/experience-telemetry",
            get(get_experience_telemetry),
        )
        .route("/evolution/dr-report", get(get_evolution_dr_report))
        .route("/evolution/challenger", post(post_evolution_challenger))
        .route(
            "/evolution/challenger/promote",
            post(post_evolution_challenger_promote),
        )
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

pub(super) fn api_err(status: StatusCode, msg: impl Into<String>) -> (StatusCode, Json<Value>) {
    (status, Json(json!({ "error": msg.into() })))
}

/// Accept `1`, `true`, `yes` (case-insensitive) as "on"; anything else is off.
pub(super) fn flag_on(raw: &Option<String>) -> bool {
    raw.as_deref().is_some_and(|value| {
        matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

/// Read the latest revision and apply a policy edit, retrying on CAS conflicts.
pub(super) async fn edit_policy_with_retry<F>(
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

pub(super) fn truncate_utf8_bytes(raw: &str, max_bytes: usize) -> String {
    if raw.len() <= max_bytes {
        return raw.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    raw[..end].to_string()
}

pub(super) fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
