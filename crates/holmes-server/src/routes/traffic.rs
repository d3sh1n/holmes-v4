//! Endpoint ledger, HTTP traffic search/HAR import, risk coverage, artifacts, and manual HTTP/shell probes.

use std::collections::BTreeMap;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use holmes_kernel::{ActorRole, CaseStore, EndpointCoverageFilter, RiskActionClass};
use holmes_runtime::{HttpProbeRequest, RuntimeError, ShellExecRequest, TrafficSearchQuery};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{api_err, flag_on};
use crate::AppState;

#[derive(Deserialize)]
pub(super) struct EndpointsParams {
    origin: Option<String>,
    unprobed: Option<String>,
    unprobed_methods: Option<String>,
    single_role: Option<String>,
    self_reported: Option<String>,
    limit: Option<usize>,
}

/// Paged view of the endpoint coverage ledger: origin + path template -> methods ->
/// vectors -> per-role outcomes. The ledger is not part of the Case payload, so the
/// console reads it from here.
pub(super) async fn get_case_endpoints(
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

#[derive(Deserialize, Default)]
pub(super) struct TrafficSearchParams {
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

pub(super) async fn get_case_traffic(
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
pub(super) struct TrafficImportReq {
    har: Option<Value>,
    #[serde(default)]
    strict: bool,
    source_label: Option<String>,
    #[serde(flatten)]
    extra: serde_json::Map<String, Value>,
}

pub(super) async fn import_case_traffic(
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
pub(super) struct RiskCoverageParams {
    origin: Option<String>,
}

pub(super) async fn get_case_risk_coverage(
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

pub(super) async fn get_case_whitebox_coverage(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let case_state = broker
        .store()
        .read_arc()
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let cov = tokio::task::spawn_blocking(move || broker.compute_whitebox_coverage(&case_state))
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let val = serde_json::to_value(cov)
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(val))
}

pub(super) async fn get_artifact(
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

#[derive(Deserialize)]
pub(super) struct ShellReq {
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

pub(super) async fn run_shell(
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
pub(super) struct HttpReplayReq {
    method: String,
    url: String,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    follow_redirects: bool,
}

pub(super) async fn run_http_replay(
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
                suppress_ambient_headers: std::collections::BTreeSet::new(),
            },
        )
        .await
        .map_err(|e| api_err(StatusCode::CONFLICT, e.to_string()))?;
    Ok(Json(serde_json::to_value(resp).unwrap_or(Value::Null)))
}
