//! Native CDP browser runtime status/install and live Case browser slot takeover routes.

use std::collections::BTreeSet;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use holmes_kernel::ActorRole;
use holmes_runtime::RuntimeEvent;
use serde::Deserialize;
use serde_json::{Value, json};

use super::api_err;
use crate::AppState;

// ---------------------------------------------------------------------------
// Native Browser Runtime & Live Operator Takeover (`#93`)
// ---------------------------------------------------------------------------

pub(super) async fn get_browser_status(State(state): State<AppState>) -> impl IntoResponse {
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
pub(super) struct InstallBrowserReq {
    #[serde(default)]
    mirror_base_url: Option<String>,
    #[serde(default)]
    expected_sha256: Option<String>,
    #[serde(default)]
    force: bool,
}

pub(super) async fn post_browser_install(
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

pub(super) async fn get_case_browser_slots(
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
pub(super) struct ScreenshotBrowserSlotReq {
    #[serde(default)]
    auto_create: Option<bool>,
}

pub(super) async fn post_case_browser_slot_screenshot(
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
pub(super) struct InteractBrowserSlotReq {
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

pub(super) async fn post_case_browser_slot_interact(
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
