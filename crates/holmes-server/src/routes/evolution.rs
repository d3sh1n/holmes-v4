//! Operator-curated Platform Evolution tuning, playbooks, custom operators, and snapshots.

use std::collections::BTreeMap;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use holmes_kernel::{ActorRole, RiskActionClass};
use serde::Deserialize;
use serde_json::{Value, json};

use super::api_err;
use crate::AppState;

// ---------------------------------------------------------------------------
// #83 Operator-Curated Platform Evolution Assets (`/api/evolution/*`)
// ---------------------------------------------------------------------------

pub(super) async fn get_evolution(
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

pub(super) async fn put_evolution_tuning(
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
pub(super) struct PlaybookUpdateReq {
    title: String,
    #[serde(default)]
    priority: i32,
    enabled: bool,
    #[serde(default)]
    triggers: Vec<String>,
    content: String,
}

pub(super) async fn put_evolution_playbook(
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
pub(super) struct CreateEvolutionOperatorReq {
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

pub(super) async fn post_evolution_operator(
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
pub(super) struct PatchEvolutionOperatorReq {
    enabled: bool,
}

pub(super) async fn patch_evolution_operator(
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
pub(super) struct SnapshotEvolutionReq {
    #[serde(default)]
    note: Option<String>,
}

pub(super) async fn post_evolution_snapshot(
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
