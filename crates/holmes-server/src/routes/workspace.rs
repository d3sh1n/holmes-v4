//! Case workspace file listing, read, and credential/recon synchronization writes.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use holmes_kernel::{ActorRole, CaseStore};
use holmes_runtime::RuntimeEvent;
use serde::Deserialize;
use serde_json::{Value, json};

use super::api_err;
use crate::AppState;

// ---------------------------------------------------------------------------
// Workspace Files & Direct Sandbox Shell
// ---------------------------------------------------------------------------

#[derive(Deserialize, Default)]
pub(super) struct PathParam {
    path: Option<String>,
}

pub(super) async fn list_workspace(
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

pub(super) async fn read_workspace_file(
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
pub(super) struct WriteWorkspaceFileReq {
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

pub(super) async fn write_workspace_file(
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
    let pre_ws_state = broker.store().read_arc().ok();
    let is_shared_prog_isolated = pre_ws_state.as_ref().is_some_and(|s| {
        s.policy.isolate_case_scope
            && s.program_id.as_deref().is_some_and(|pid| {
                !holmes_kernel::is_dedicated_isolated_program_id(pid, &s.case_id)
            })
    });
    let prog_id_opt = pre_ws_state.and_then(|s| s.program_id.clone());

    let mut newly_deleted_recon_tombstones = std::collections::BTreeSet::new();
    let meta = if req.append {
        broker.fs_append(
            ActorRole::Operator,
            "operator",
            &norm_path,
            req.content.as_bytes(),
        )
    } else if norm_path.eq_ignore_ascii_case("RECON_STATE.md") {
        let shared_tombs = if is_shared_prog_isolated {
            std::collections::BTreeSet::new()
        } else {
            prog_id_opt
                .as_deref()
                .and_then(|pid| state.program_store().read_shared_file(pid, "recon_tombstones.json"))
                .map(|raw| holmes_kernel::parse_tombstones_json_or_lines(&raw))
                .unwrap_or_default()
        };
        match broker.ingest_operator_recon_edit(
            req.base_content.as_deref(),
            &req.content,
            req.replace,
            &shared_tombs,
        ) {
            Ok((m, tombs)) => {
                newly_deleted_recon_tombstones = tombs;
                Ok(m)
            }
            Err(e) => Err(e),
        }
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
        let existing_prog = if is_shared_prog_isolated {
            None
        } else {
            prog_id_opt.as_deref().and_then(|pid| {
                state
                    .program_store()
                    .read_shared_file(pid, "auth_profiles.json")
            })
        };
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
            && (!st.policy.isolate_case_scope
                || holmes_kernel::is_dedicated_isolated_program_id(pid, &st.case_id))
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
                // Also remove the deleted role from non-isolated sibling Cases in the same Program (#67.3, #95, A6)!
                for (sib_id, sib_dir) in state.list_case_dirs() {
                    if sib_id == id {
                        continue;
                    }
                    let is_sib = CaseStore::new(&sib_dir).read_arc().ok().is_some_and(|s| {
                        s.program_id.as_deref() == Some(pid) && !s.policy.isolate_case_scope
                    });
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
                    // RECON_STATE.md, while propagating explicit machine-ID & line tombstones (`#65, #66, #80.2, A7`)!
                    let deleted_lines = crate::compute_recon_deleted_lines(
                        req.base_content.as_deref(),
                        &req.content,
                    );
                    let mut all_shared_tombs = pstore
                        .read_shared_file(pid, "recon_tombstones.json")
                        .map(|raw| holmes_kernel::parse_tombstones_json_or_lines(&raw))
                        .unwrap_or_default();
                    for t in &newly_deleted_recon_tombstones {
                        if all_shared_tombs.len() >= holmes_kernel::MAX_RECON_TOMBSTONES {
                            break;
                        }
                        all_shared_tombs.insert(t.clone());
                    }
                    if !all_shared_tombs.is_empty() {
                        let _ = pstore.write_shared_file(
                            pid,
                            "recon_tombstones.json",
                            &holmes_kernel::serialize_tombstones_capped(&all_shared_tombs),
                        );
                    }
                    if !newly_deleted_recon_tombstones.is_empty() || !deleted_lines.is_empty() {
                        for (sib_id, sib_dir) in state.list_case_dirs() {
                            if sib_id == id {
                                continue;
                            }
                            let is_sib =
                                CaseStore::new(&sib_dir).read_arc().ok().is_some_and(|s| {
                                    s.program_id.as_deref() == Some(pid)
                                        && !s.policy.isolate_case_scope
                                });
                            if !is_sib {
                                continue;
                            }
                            if let Some(sib_broker) = state.ensure_live_broker(&sib_id).await {
                                let _ = sib_broker.apply_recon_tombstones_and_sync(
                                    &newly_deleted_recon_tombstones,
                                );
                            }
                        }
                    }
                    let clean_case_op =
                        holmes_kernel::diff_operator_recon_edit(None, &latest_txt).0;
                    let clean_base_op = req
                        .base_content
                        .as_deref()
                        .map(|b| holmes_kernel::diff_operator_recon_edit(None, b).0);
                    let prev = pstore.read_shared_file(pid, "RECON_STATE.md");
                    let pruned_prog =
                        crate::apply_recon_line_deletions(prev.as_deref(), &deleted_lines);
                    crate::merge_recon_markdown_three_way(
                        clean_base_op.as_deref(),
                        Some(&pruned_prog),
                        &clean_case_op,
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
