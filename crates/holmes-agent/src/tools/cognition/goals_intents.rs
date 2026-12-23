use super::coverage_view::{check_closed_surface_intent_guard, normalize_risk_area};
use super::hygiene::{
    detect_retest_promote_churn_intent, detect_semantic_duplicate_intent,
    find_coalescable_active_intent, is_census_or_sweep_intent, zero_touch_seed_prune_violation,
};
use super::settlement::candidate_surface_keys_for_intent;
use crate::tools::policy_intel::{
    hard_ban_reason_in_text, pending_hold_reason_in_text, violates_operator_ban_directives,
};
use crate::tools::{
    ToolContext, ToolExecutor, clip_utf8_bytes, now_ms, opt_str, opt_str_set, req_str,
    resolve_artifact_hashes, sanitize_slug_id,
};
use holmes_kernel::{
    ActorRole, AssetConfidence, AssetPromotionStatus, CaseStore, DiscoveredAsset, Goal, GoalStatus,
    Intent, IntentAffinity, IntentKind, IntentStatus, TargetSpec,
};
use holmes_runtime::RuntimeEvent;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use uuid::Uuid;

impl ToolExecutor {
    pub(super) fn execute_goals_intents_cognition_tool(
        &self,
        ctx: &ToolContext,
        store: &CaseStore,
        tool_name: &str,
        args: Value,
    ) -> std::result::Result<(Value, Option<String>), String> {
        match tool_name {
            "upsert_goal" => {
                let goal_id = req_str(&args, "id")?;
                let cur_state_arc = store.read_arc().ok();
                let existing = cur_state_arc
                    .as_ref()
                    .and_then(|s| s.goals.get(&goal_id).cloned());
                let status = args
                    .get("status")
                    .cloned()
                    .and_then(|v| serde_json::from_value::<GoalStatus>(v).ok())
                    .or_else(|| existing.as_ref().map(|g| g.status))
                    .unwrap_or(GoalStatus::Open);
                let title = match opt_str(&args, "title").filter(|s| !s.trim().is_empty()) {
                    Some(t) => t,
                    None => existing.as_ref().map(|g| g.title.clone()).ok_or_else(|| {
                        "missing string argument 'title' for new goal".to_string()
                    })?,
                };
                let target = opt_str(&args, "target")
                    .or_else(|| existing.as_ref().and_then(|g| g.target.clone()));
                // `v4.6.8` Scoped Whitebox Coverage Completion Gate: prevent premature closure
                // of repository/whitebox goals while high-risk sinks or controllers remain unread.
                if status == GoalStatus::Completed
                    && ctx.actor != ActorRole::Operator
                    && let Some(ref st) = cur_state_arc
                    && st.has_repo_target()
                {
                    validate_whitebox_goal_completion_gate(
                        &self.broker,
                        st,
                        &goal_id,
                        &title,
                        target.as_deref(),
                    )?;
                }
                let goal = Goal {
                    id: goal_id,
                    parent_id: opt_str(&args, "parent_id")
                        .or_else(|| existing.as_ref().and_then(|g| g.parent_id.clone())),
                    title,
                    target,
                    status,
                    assigned_to: opt_str(&args, "assigned_to")
                        .or_else(|| existing.as_ref().and_then(|g| g.assigned_to.clone())),
                    priority: args
                        .get("priority")
                        .and_then(Value::as_i64)
                        .map(|p| p as i32)
                        .or_else(|| existing.as_ref().map(|g| g.priority))
                        .unwrap_or(0),
                    created_by_role: existing
                        .as_ref()
                        .and_then(|g| g.created_by_role)
                        .or(Some(ctx.actor)),
                    updated_at_revision: 0,
                };
                let state = store
                    .upsert_goal(ctx.actor, &ctx.actor_id, goal)
                    .map_err(|e| e.to_string())?;
                let _ = self.broker.events().send(RuntimeEvent::CaseUpdated {
                    case_id: state.case_id.clone(),
                    revision: state.revision,
                });
                Ok((json!({ "revision": state.revision }), None))
            }

            "discover_asset" => {
                let source_target_key = req_str(&args, "source_target_key")?;
                let value = req_str(&args, "value")?.trim().to_string();
                let kind_hint = opt_str(&args, "kind").map(|s| s.to_ascii_lowercase());
                let exclude_hosts: Vec<String> = args
                    .get("exclude_hosts")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect()
                    })
                    .unwrap_or_default();
                let target = parse_discovered_target(&value, kind_hint.as_deref(), exclude_hosts)?;
                let confidence = args
                    .get("confidence")
                    .cloned()
                    .and_then(|v| serde_json::from_value::<AssetConfidence>(v).ok())
                    .unwrap_or(AssetConfidence::Medium);
                let source = req_str(&args, "source")?;
                let attribution_evidence = req_str(&args, "attribution_evidence")?;
                let cur_state = store.read_arc().unwrap_or_default();
                let artifact_hashes =
                    resolve_artifact_hashes(&cur_state, opt_str_set(&args, "artifact_hashes"));
                let asset_id = opt_str(&args, "id").unwrap_or_else(|| {
                    format!("asset-{}", &Uuid::new_v4().simple().to_string()[..10])
                });
                let asset = DiscoveredAsset {
                    id: asset_id.clone(),
                    source_target_key,
                    target: target.clone(),
                    confidence,
                    attribution_evidence,
                    source: source.clone(),
                    artifact_hashes,
                    status: AssetPromotionStatus::Pending,
                    discovered_by: ctx.actor_id.clone(),
                    discovered_at_revision: 0,
                    decision_reason: None,
                };
                let state = store
                    .record_discovered_asset(ctx.actor, &ctx.actor_id, asset)
                    .map_err(|e| e.to_string())?;
                let _ = self.broker.events().send(RuntimeEvent::CaseUpdated {
                    case_id: state.case_id.clone(),
                    revision: state.revision,
                });
                let stored = state.discovered_assets.get(&asset_id);
                let status = stored
                    .map(|a| a.status)
                    .unwrap_or(AssetPromotionStatus::Pending);
                let decision_reason = stored.and_then(|a| a.decision_reason.clone());
                let target_key = target.canonical_key();

                // Automatically spawn an Explore intent for newly promoted network assets so Swarm
                // workers immediately enumerate endpoints & business logic on discovered SRC domains!
                if status == AssetPromotionStatus::Promoted {
                    let already_queued = state.intents.values().any(|i| {
                        i.target.as_deref() == Some(target_key.as_str())
                            && matches!(i.status, IntentStatus::Open | IntentStatus::Claimed)
                    });
                    if !already_queued {
                        let _ = store.upsert_intent(
                            ActorRole::Runtime,
                            "osint-promoter",
                            Intent {
                                id: format!(
                                    "int-osint-{}",
                                    &Uuid::new_v4().simple().to_string()[..8]
                                ),
                                title: format!("Full-spectrum security audit of {target_key}"),
                                description: format!(
                                    "Asset `{target_key}` was promoted via OSINT (`{source}`). Conduct a full-spectrum audit across ALL severity tiers (config/info/SourceMap leaks, hardcoded JS secrets/ciphers, auth/enumeration/session flaws, CORS/open-redirect, injection/XSS/SSRF, and access-control/business logic); immediately submit EVERY confirmed defect via `propose_finding` and append takeaways to `RECON_STATE.md`."
                                ),
                                kind: IntentKind::Explore,
                                affinity: IntentAffinity::Stateless,
                                target: Some(target_key.clone()),
                                priority: 70,
                                status: IntentStatus::Open,
                                source_primitive_ids: BTreeSet::new(),
                                fills_gap_ids: BTreeSet::new(),
                                hypothesis_id: None,
                                claimed_by: None,
                                lease_expires_at_ms: None,
                                merged_into: None,
                                prune_reason: None,
                                updated_at_revision: 0,
                                ..Intent::default()
                            },
                        );
                    }
                }

                Ok((
                    json!({
                        "asset_id": asset_id,
                        "target_key": target_key,
                        "status": status,
                        "promoted_to_scope": status == AssetPromotionStatus::Promoted,
                        "decision_reason": decision_reason,
                        "revision": state.revision,
                    }),
                    None,
                ))
            }

            "upsert_intent" => {
                if ctx.actor == ActorRole::Worker {
                    return Err(
                        "Single-Planner Authority: Workers cannot spawn or mutate Intents via `upsert_intent`. Finish your current Intent and append `[LEAD-FOR-PLANNER] <1-line clue>` to `RECON_STATE.md` (`mode=\"append\"`) so Strategist/Lead schedules follow-up work!"
                            .into(),
                    );
                }
                let explicit_status = args
                    .get("status")
                    .cloned()
                    .and_then(|v| serde_json::from_value::<IntentStatus>(v).ok());
                let intent_id = req_str(&args, "id")?;
                let cur_state_opt = store.read_arc().ok();
                let existing = cur_state_opt
                    .as_ref()
                    .and_then(|s| s.intents.get(&intent_id).cloned());
                let raw_desc_opt = opt_str(&args, "description").filter(|s| !s.trim().is_empty());
                let title = opt_str(&args, "title")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .or_else(|| existing.as_ref().map(|e| e.title.clone()))
                    .unwrap_or_else(|| {
                        synthesize_intent_title(&intent_id, raw_desc_opt.as_deref())
                    });
                let description = raw_desc_opt
                    .or_else(|| existing.as_ref().map(|e| e.description.clone()))
                    .unwrap_or_else(|| title.clone());
                let kind = args
                    .get("kind")
                    .cloned()
                    .and_then(|v| serde_json::from_value::<IntentKind>(v).ok())
                    .or_else(|| existing.as_ref().map(|e| e.kind))
                    .unwrap_or(IntentKind::Explore);
                let mut status = explicit_status
                    .or_else(|| existing.as_ref().map(|e| e.status))
                    .unwrap_or(IntentStatus::Open);
                if let Some(ref ex) = existing
                    && matches!(
                        ex.status,
                        IntentStatus::Completed | IntentStatus::Pruned | IntentStatus::Merged
                    )
                    && status == IntentStatus::Open
                    && matches!(ctx.actor, ActorRole::Worker | ActorRole::Strategist)
                {
                    return Err(format!(
                        "{:?} cannot reopen terminal {:?} intent '{}' back to Open; spawn a delta-backed follow-up intent or ask Lead/Operator",
                        ctx.actor, ex.status, ex.id
                    ));
                }
                let merged_into = opt_str(&args, "merged_into")
                    .or_else(|| existing.as_ref().and_then(|e| e.merged_into.clone()));
                let prune_reason = opt_str(&args, "prune_reason")
                    .or_else(|| existing.as_ref().and_then(|e| e.prune_reason.clone()));
                let domain_cell = opt_str(&args, "domain_cell")
                    .map(|s| clip_utf8_bytes(s.trim(), 128))
                    .filter(|s| !s.is_empty())
                    .or_else(|| existing.as_ref().and_then(|e| e.domain_cell.clone()));
                let risk_area = match opt_str(&args, "risk_area").filter(|s| !s.trim().is_empty()) {
                    Some(raw_ra) => Some(normalize_risk_area(&raw_ra)?),
                    None => existing.as_ref().and_then(|e| e.risk_area.clone()),
                };
                if status == IntentStatus::Merged {
                    let valid_non_pruned_merge = merged_into.as_deref().is_some_and(|mid| {
                        let mid_trim = mid.trim();
                        !mid_trim.is_empty()
                            && mid_trim != intent_id
                            && cur_state_opt
                                .as_ref()
                                .and_then(|st| st.intents.get(mid_trim))
                                .is_some_and(|t| t.status != IntentStatus::Pruned)
                    });
                    if !valid_non_pruned_merge {
                        return Err(
                            "status='merged' requires a non-empty `merged_into` referencing an existing non-self, non-Pruned intent on the blackboard"
                                .into(),
                        );
                    }
                }
                if self.ablation.falsification_gate {
                    if ctx.actor != ActorRole::Runtime
                        && (matches!(
                            explicit_status,
                            Some(IntentStatus::Completed | IntentStatus::Exhausted)
                        ) || (existing.is_none()
                            && matches!(status, IntentStatus::Completed | IntentStatus::Exhausted)))
                    {
                        return Err(
                            "falsification_gate forbids setting terminal status completed/exhausted via upsert_intent; execute probes and call complete_intent with a structured verdict"
                                .into(),
                        );
                    }
                    if status == IntentStatus::Merged {
                        let valid_merge = merged_into.as_deref().is_some_and(|mid| {
                            mid != intent_id
                                && cur_state_opt
                                    .as_ref()
                                    .and_then(|st| st.intents.get(mid))
                                    .is_some_and(|t| {
                                        matches!(
                                            t.status,
                                            IntentStatus::Open | IntentStatus::Claimed
                                        )
                                    })
                        });
                        if !valid_merge {
                            return Err(
                                "falsification_gate requires status='merged' to set `merged_into` referencing an existing Open or Claimed intent"
                                    .into(),
                            );
                        }
                    }
                    if status == IntentStatus::Pruned {
                        if prune_reason
                            .as_deref()
                            .is_none_or(|pr| pr.trim().is_empty())
                        {
                            return Err(
                                "falsification_gate requires a non-empty `prune_reason` when setting status='pruned'"
                                    .into(),
                            );
                        }
                        match ctx.actor {
                            ActorRole::Operator | ActorRole::Lead | ActorRole::Runtime => {}
                            ActorRole::Strategist => {
                                let Some(ref ex) = existing else {
                                    return Err(
                                        "Strategist cannot create a brand-new intent directly in status='pruned'"
                                            .into(),
                                    );
                                };
                                if !matches!(
                                    ex.status,
                                    IntentStatus::Open
                                        | IntentStatus::Parked
                                        | IntentStatus::HoldDeferred
                                ) {
                                    return Err(format!(
                                        "Strategist may only prune `Open`, `Parked`, or `HoldDeferred` intents (intent '{}' has status {:?})",
                                        ex.id, ex.status
                                    ));
                                }
                                if ex.attempt_count > 0 {
                                    return Err(format!(
                                        "Strategist may only prune unattempted intents (`attempt_count == 0`); intent '{}' has attempt_count={}",
                                        ex.id, ex.attempt_count
                                    ));
                                }
                                if ex.id.starts_with("int-seed-") {
                                    return Err(format!(
                                        "Strategist cannot prune seed intent '{}'",
                                        ex.id
                                    ));
                                }
                                if cur_state_opt
                                    .as_ref()
                                    .is_some_and(|st| st.is_p0_command_or_verified_goal(ex))
                                {
                                    return Err(format!(
                                        "Strategist cannot prune Operator/Lead P0 intent '{}'",
                                        ex.id
                                    ));
                                }
                            }
                            _ => {
                                return Err(
                                    "falsification_gate allows status='pruned' only for Operator, Lead, Runtime, or Strategist (on unattempted non-seed non-P0 Open intents)"
                                        .into(),
                                );
                            }
                        }
                    }
                }
                let affinity = existing
                    .as_ref()
                    .map(|e| e.affinity.clone())
                    .unwrap_or(IntentAffinity::Stateless);
                let mut resolved_target = opt_str(&args, "target")
                    .or_else(|| existing.as_ref().and_then(|e| e.target.clone()));
                let mut normalized_target_from: Option<String> = None;
                if let Some(ref st) = cur_state_opt
                    && st.is_pure_whitebox()
                    && status == IntentStatus::Open
                    && ctx.actor != ActorRole::Operator
                    && let Some(raw_t) = resolved_target.clone()
                {
                    let t_trim = raw_t.trim();
                    let t_lc = t_trim.to_ascii_lowercase();
                    let has_placeholder = (t_lc.starts_with("http://")
                        || t_lc.starts_with("https://"))
                        && (t_trim.contains('<')
                            || t_trim.contains('>')
                            || t_lc.contains("replace-deployed-host")
                            || t_lc.contains("unbound-origin")
                            || t_lc.contains("cms-host"));
                    if has_placeholder
                        || t_lc.starts_with("http://")
                        || t_lc.starts_with("https://")
                    {
                        return Err(format!(
                            "PureWhitebox `upsert_intent` rejected network/placeholder target '{t_trim}'. Anchor every intent to an authorized `repo:<repo_id>[/rel_path]` (or `binary:<id>`) target."
                        ));
                    }
                    let atoms = holmes_kernel::projection::split_target_spec_atoms(t_trim);
                    let has_repo_atom = atoms
                        .iter()
                        .any(|a| a.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("repo:")));
                    if has_repo_atom {
                        let mut cleaned_repos: Vec<String> = Vec::new();
                        for atom in atoms {
                            if !atom
                                .get(..5)
                                .is_some_and(|p| p.eq_ignore_ascii_case("repo:"))
                            {
                                continue;
                            }
                            let Some((rid, rel)) =
                                holmes_kernel::projection::parse_repo_target_atom(atom)
                            else {
                                let valid: Vec<String> = st
                                    .targets
                                    .keys()
                                    .filter(|k| k.starts_with("repo:"))
                                    .cloned()
                                    .collect();
                                return Err(format!(
                                    "PureWhitebox `upsert_intent` rejected invalid repository target '{t_trim}'. Authorized repo targets: [{}].",
                                    valid.join(", ")
                                ));
                            };
                            let repo_key = format!("repo:{rid}");
                            if !st.targets.contains_key(&repo_key) {
                                let valid: Vec<String> = st
                                    .targets
                                    .keys()
                                    .filter(|k| k.starts_with("repo:"))
                                    .cloned()
                                    .collect();
                                return Err(format!(
                                    "PureWhitebox `upsert_intent` rejected unknown repository target '{t_trim}'. Authorized repo targets: [{}].",
                                    valid.join(", ")
                                ));
                            }
                            let clean_rel = rel
                                .split_once('{')
                                .map(|(before, _)| before.trim_end_matches('/'))
                                .unwrap_or(rel);
                            let canonical = if clean_rel.is_empty() {
                                repo_key
                            } else {
                                format!("{repo_key}/{clean_rel}")
                            };
                            if !cleaned_repos.contains(&canonical) {
                                cleaned_repos.push(canonical);
                            }
                        }
                        if !cleaned_repos.is_empty() {
                            let joined = cleaned_repos.join(", ");
                            if joined != t_trim {
                                normalized_target_from = Some(t_trim.to_string());
                                resolved_target = Some(joined);
                            }
                        }
                    } else if !t_trim.is_empty()
                        && t_trim != "*"
                        && !t_lc.starts_with("binary:")
                        && !t_lc.starts_with("container:")
                    {
                        let valid: Vec<String> = st
                            .targets
                            .keys()
                            .filter(|k| {
                                k.starts_with("repo:")
                                    || k.starts_with("binary:")
                                    || k.starts_with("container:")
                            })
                            .cloned()
                            .collect();
                        return Err(format!(
                            "PureWhitebox `upsert_intent` rejected unanchored target '{t_trim}'. Anchor every intent to an authorized `repo:<repo_id>[/rel_path]` (or `binary:<id>`) target: [{}].",
                            valid.join(", ")
                        ));
                    }
                }
                let resolved_source_primitive_ids = if args.get("source_primitive_ids").is_some() {
                    opt_str_set(&args, "source_primitive_ids")
                } else {
                    existing
                        .as_ref()
                        .map(|e| e.source_primitive_ids.clone())
                        .unwrap_or_default()
                };

                let text_mutated = existing.is_none()
                    || args.get("title").is_some()
                    || args.get("description").is_some();
                let explicit_delta = opt_str(&args, "delta")
                    .map(|d| d.trim().to_ascii_lowercase())
                    .filter(|d| !d.is_empty());
                let explicit_delta_reason = opt_str(&args, "delta_reason")
                    .map(|d| d.trim().to_string())
                    .filter(|d| !d.is_empty());
                if status == IntentStatus::Open {
                    // `v4.6.8` Whitebox Slice Sizing Guard: reject packing >= 5 distinct
                    // `*Controller` / `.vue` files into a single `repo:*` intent.
                    if ctx.actor != ActorRole::Operator
                        && !intent_id.starts_with("int-seed-")
                        && resolved_target
                            .as_deref()
                            .is_some_and(|t| t.trim().starts_with("repo:"))
                    {
                        let packed = collect_explicit_whitebox_slice_files(
                            resolved_target.as_deref().unwrap_or(""),
                            &title,
                            &description,
                        );
                        if packed.len() >= 5 {
                            let sample: Vec<&str> =
                                packed.iter().take(6).map(String::as_str).collect();
                            return Err(format!(
                                "Whitebox Slice Sizing Guard rejected '{intent_id}': packs {} distinct Controller/Vue targets ([{}]) into a single `repo:*` intent (cap is <= 4 per intent). Split into focused <= 4-file intents so Workers can audit every method deeply without turn exhaustion.",
                                packed.len(),
                                sample.join(", ")
                            ));
                        }
                    }
                    if text_mutated
                        && super::hygiene::contains_hard_captcha_solver_library(&format!(
                            "{title} {description}"
                        ))
                    {
                        return Err(self.reject_prohibited_captcha_solver(
                            ctx,
                            resolved_target.as_deref(),
                            "upsert_intent",
                        ));
                    }
                    if ctx.actor != ActorRole::Operator
                        && let Some(ref st) = cur_state_opt
                        && let Some(ban_reason) =
                            violates_operator_ban_directives(st, &intent_id, &title, &description)
                                .or_else(|| {
                                    hard_ban_reason_in_text(
                                        st,
                                        &format!(
                                            "{intent_id} {title} {}",
                                            resolved_target.clone().unwrap_or_default()
                                        ),
                                    )
                                })
                                .or_else(|| {
                                    pending_hold_reason_in_text(
                                        st,
                                        &format!(
                                            "{intent_id} {title} {}",
                                            resolved_target.clone().unwrap_or_default()
                                        ),
                                        resolved_target.as_deref(),
                                    )
                                })
                    {
                        return Err(ban_reason);
                    }
                    if ctx.actor == ActorRole::Strategist
                        && text_mutated
                        && let Some(reason) =
                            detect_retest_promote_churn_intent(&intent_id, &title, &description)
                    {
                        return Err(reason);
                    }
                    if ctx.actor == ActorRole::Strategist
                        && existing.is_none()
                        && matches!(
                            kind,
                            IntentKind::DeepDive | IntentKind::DeepStrike | IntentKind::Chain
                        )
                        && let Some(sizing_err) =
                            detect_omnibus_exploitation_intent(&title, &description)
                    {
                        return Err(sizing_err);
                    }
                    if ctx.actor == ActorRole::Strategist
                        && existing.is_none()
                        && let Some(ref st) = cur_state_opt
                    {
                        // 1. Backlog Starvation Drain Guard (`R4.1`): block fresh Strategist pile-on
                        //    when older unattempted business intents are starving in the queue.
                        if crate::graph::triggers::has_starved_claimable_intent(st, now_ms())
                            && resolved_source_primitive_ids.is_empty()
                            && !matches!(
                                explicit_delta.as_deref(),
                                Some("operator" | "new_primitive")
                            )
                        {
                            return Err(
                                "Backlog drain guard: claimable queue already has starved unattempted business intents; reprioritize/merge existing intents or return 0 new intents until Workers drain the backlog."
                                    .into(),
                            );
                        }
                        // 2. Same-Key Active Intent Coalescing (`R3.3` Step 2): merge duplicate queued
                        //    route-level intents sharing `(canonical_target_atoms, kind, risk_area, source_primitive_ids)`
                        //    into the existing active intent instead of enqueuing a clone.
                        if let Some(existing_active_id) = find_coalescable_active_intent(
                            st,
                            &intent_id,
                            kind,
                            resolved_target.as_deref(),
                            risk_area.as_deref(),
                            &resolved_source_primitive_ids,
                            explicit_delta.as_deref(),
                        ) {
                            let existing_prio = st
                                .intents
                                .get(&existing_active_id)
                                .map(|i| i.priority)
                                .unwrap_or(50);
                            return Ok((
                                json!({
                                    "revision": st.revision,
                                    "deduplicated": true,
                                    "merged_into_existing_intent_id": existing_active_id,
                                    "effective_priority": existing_prio,
                                }),
                                None,
                            ));
                        }
                        // 3. Evidenced Closed-Surface Guard (`R3.3` Step 3): reject re-testing route
                        //    cells that already have evidenced negative/reported risk conclusions when
                        //    neither kernel state nor `delta` supplies a post-closure change reason.
                        if (self.ablation.risk_coverage_ledger || self.ablation.falsification_gate)
                            && let Some(closed_err) = check_closed_surface_intent_guard(
                                st,
                                kind,
                                resolved_target.as_deref(),
                                risk_area.as_deref(),
                                &title,
                                &resolved_source_primitive_ids,
                                explicit_delta.as_deref(),
                                explicit_delta_reason.as_deref(),
                            )
                        {
                            return Err(closed_err);
                        }
                    }
                    if let Some(ref st) = cur_state_opt
                        && let Some(dup_reason) = detect_semantic_duplicate_intent(
                            st,
                            ctx.actor,
                            &intent_id,
                            kind,
                            resolved_target.as_deref(),
                            &title,
                            &description,
                            &resolved_source_primitive_ids,
                        )
                    {
                        return Err(dup_reason);
                    }
                }

                // Zero-Touch Seed Guard (`#91` Item 5): non-Operator actors cannot prune an untouched
                // initial seed or root `Explore` intent before any on-wire execution or same-target
                // DeadEnd evidence exists (unless explicitly covered by an Operator hard ban, or
                // Strategist pruning its own redundant unattempted non-seed non-P0 Open intent).
                let strategist_non_seed_prune = ctx.actor == ActorRole::Strategist
                    && existing.as_ref().is_some_and(|ex| {
                        ex.status == IntentStatus::Open
                            && ex.attempt_count == 0
                            && !ex.id.starts_with("int-seed-")
                            && !ex.id.starts_with("int-origin-baseline-")
                            && cur_state_opt
                                .as_ref()
                                .is_none_or(|st| !st.is_p0_command_or_verified_goal(ex))
                    });
                if status == IntentStatus::Pruned
                    && ctx.actor != ActorRole::Operator
                    && !strategist_non_seed_prune
                    && let Some(ref st) = cur_state_opt
                    && let Some(ref ex) = existing
                    && let Some(refuse_msg) = zero_touch_seed_prune_violation(
                        st,
                        ex,
                        &title,
                        &description,
                        resolved_target.as_deref(),
                    )
                {
                    return Err(refuse_msg);
                }

                let parent_intent_id = if self.ablation.lineage_capsule
                    || self.ablation.falsification_gate
                {
                    match opt_str(&args, "parent_intent_id") {
                        Some(parent) => {
                            if cur_state_opt
                                .as_ref()
                                .is_none_or(|st| !st.intents.contains_key(&parent))
                            {
                                return Err(format!(
                                    "parent_intent_id '{parent}' is not an intent on this Case's blackboard"
                                ));
                            }
                            Some(parent)
                        }
                        None if existing.is_none() && self.ablation.lineage_capsule => {
                            auto_link_parent(
                                cur_state_opt.as_deref(),
                                &intent_id,
                                &title,
                                &description,
                            )
                        }
                        None => existing.as_ref().and_then(|e| e.parent_intent_id.clone()),
                    }
                } else {
                    None
                };
                let seam_depth: u8 = if let Some(ref pid) = parent_intent_id
                    && let Some(parent) = cur_state_opt.as_ref().and_then(|st| st.intents.get(pid))
                {
                    parent.seam_depth.saturating_add(1)
                } else {
                    existing.as_ref().map(|e| e.seam_depth).unwrap_or(0)
                };
                if self.ablation.falsification_gate
                    && existing.is_none()
                    && status == IntentStatus::Open
                {
                    let tuning = self.effective_tuning();
                    if seam_depth > tuning.max_seam_depth {
                        return Err(format!(
                            "seam_depth exceeds max_seam_depth ({}); consolidate into a hypothesis or escalate to Operator",
                            tuning.max_seam_depth
                        ));
                    }
                    // Covered-Parent Subset Continuation Guard (`R3.3` Step 5): block Strategist
                    // continuations (`seam_depth >= 1`) when the target route already has 0 unprobed
                    // methods / single-role gaps / follow-ups and no new Primitive or delta applies.
                    if ctx.actor == ActorRole::Strategist
                        && seam_depth >= 1
                        && let Some(ref st) = cur_state_opt
                        && let Some(ref pid) = parent_intent_id
                        && let Some(parent) = st.intents.get(pid)
                        && let Some(rem) =
                            st.unclosed_surface_items_for_target(resolved_target.as_deref())
                        && rem.is_empty()
                    {
                        let parent_rev = parent.updated_at_revision;
                        let has_new_verified_prim = st.primitives.values().any(|p| {
                            !p.invalidated
                                && p.verified
                                && (p.recorded_at_revision > parent_rev
                                    || (!parent.source_primitive_ids.contains(&p.id)
                                        && resolved_source_primitive_ids.contains(&p.id)))
                        });
                        let has_allowed_continuation_delta = matches!(
                            explicit_delta.as_deref(),
                            Some(
                                "new_primitive"
                                    | "new_mechanism"
                                    | "new_role"
                                    | "state_change"
                                    | "operator"
                            )
                        );
                        if !has_new_verified_prim && !has_allowed_continuation_delta {
                            return Err(format!(
                                "Continuation blocked: parent intent '{}' surface ({:?}) already has 0 unprobed methods, single-role gaps, or open follow-ups, and no new verified Primitive or `delta` (`new_primitive | new_mechanism | new_role | state_change`) was supplied.",
                                pid, resolved_target
                            ));
                        }
                    }
                    if let Some(ref st) = cur_state_opt {
                        let mounts_verified_bypass =
                            resolved_source_primitive_ids.iter().any(|pid| {
                                st.primitives
                                    .get(pid)
                                    .is_some_and(|p| p.verified && !p.invalidated)
                            });
                        if !mounts_verified_bypass {
                            for surf_key in candidate_surface_keys_for_intent(
                                st,
                                resolved_target.as_deref(),
                                &title,
                            ) {
                                if st.opaque_pivot_count_for_surface(&surf_key)
                                    >= tuning.max_opaque_pivots_per_surface
                                {
                                    let now = holmes_kernel::unix_millis();
                                    let def_id = format!(
                                        "def-opaque-{}",
                                        sanitize_slug_id(&surf_key, "surf")
                                    );
                                    let deferral = holmes_kernel::DeferredDirection {
                                        id: def_id,
                                        workstream: clip_utf8_bytes(
                                            &format!("Opaque surface retry cap on {surf_key}"),
                                            240,
                                        ),
                                        kind: holmes_kernel::DeferralKind::Deferred,
                                        reason: clip_utf8_bytes(
                                            &format!(
                                                "Surface '{surf_key}' reached max_opaque_pivots_per_surface ({}); external prerequisite or operator guidance needed before spawning another retry.",
                                                tuning.max_opaque_pivots_per_surface
                                            ),
                                            480,
                                        ),
                                        affected_scope: clip_utf8_bytes(&surf_key, 480),
                                        related_intent_ids: vec![intent_id.clone()],
                                        actor: ActorRole::Runtime,
                                        created_at_ms: now,
                                        updated_at_ms: now,
                                        resolved: false,
                                    };
                                    let _ = store.record_deferred_direction(
                                        ActorRole::Runtime,
                                        "convergence-guard",
                                        deferral,
                                    );
                                    return Err(format!(
                                        "surface '{surf_key}' reached max_opaque_pivots_per_surface ({}); recorded DeferredDirection instead of spawning a 3rd blind retry intent",
                                        tuning.max_opaque_pivots_per_surface
                                    ));
                                }
                            }
                        }
                    }
                }
                if let Some(ref ex) = existing
                    && let Some(ref st) = cur_state_opt
                    && matches!(ctx.actor, ActorRole::Strategist | ActorRole::Lead)
                    && matches!(
                        status,
                        IntentStatus::Pruned
                            | IntentStatus::HoldDeferred
                            | IntentStatus::Parked
                            | IntentStatus::Merged
                    )
                    && st.is_protected_active_perimeter_rescue_intent(ex)
                {
                    return Err(format!(
                        "Perimeter Sovereignty Guard: {:?} cannot transition active PerimeterCircuitBreaker intent '{}' to {:?} while its target Origin remains Blocked/Diagnosing",
                        ctx.actor, ex.id, status
                    ));
                }
                if let Some(ref ex) = existing
                    && ex.status == IntentStatus::Claimed
                    && ex.claimed_by.as_deref() != Some(ctx.actor_id.as_str())
                    && ex.lease_expires_at_ms.unwrap_or(0) > now_ms()
                    && ctx.actor != ActorRole::Operator
                {
                    if status == IntentStatus::Open {
                        // Conservatively preserve the active Worker's `Claimed` lease when Strategist/Lead
                        // updates priority/description while still passing `status: "open"` (`#91` Item 7.4).
                        status = IntentStatus::Claimed;
                    } else if !matches!(
                        status,
                        IntentStatus::Claimed | IntentStatus::Pruned | IntentStatus::Merged
                    ) {
                        return Err(format!(
                            "intent '{intent_id}' is actively claimed by '{}' — cannot revoke active lease via `upsert_intent` (omit `status` to update priority/description in place).",
                            ex.claimed_by.as_deref().unwrap_or("worker")
                        ));
                    }
                }
                let (claimed_by, lease_expires_at_ms) = if status == IntentStatus::Claimed {
                    existing
                        .as_ref()
                        .map(|e| (e.claimed_by.clone(), e.lease_expires_at_ms))
                        .unwrap_or((None, None))
                } else {
                    (None, None)
                };
                let goal_id = opt_str(&args, "goal_id")
                    .or_else(|| existing.as_ref().and_then(|e| e.goal_id.clone()));
                let raw_prio = args
                    .get("priority")
                    .and_then(Value::as_i64)
                    .map(|n| n as i32)
                    .or_else(|| existing.as_ref().map(|e| e.priority))
                    .unwrap_or(50);
                // Strict Operator P0 Preemption (`v4.2.3` `P1.5`): ONLY direct `Operator`-created
                // intents reside in Band 0 (`260..=300`), and non-Operator callers (`Lead` /
                // `Strategist` / `Worker`) are uniformly clamped into Band 3 (`120..=160`) or
                // Band 4 (`80..=115`) via `clamp_campaign_intent_priority`.
                let existing_op_floor = existing
                    .as_ref()
                    .filter(|e| {
                        ctx.actor != ActorRole::Operator
                            && (e.created_by_role == Some(ActorRole::Operator)
                                || (e.created_by_role.is_none() && e.priority >= 260))
                    })
                    .map(|e| e.priority);
                let mut kind = kind;
                let mut clamped_ungrounded_attack = false;
                let resolved_ev_hashes = if args.get("evidence_artifact_hashes").is_some() {
                    let raw_ev = opt_str_set(&args, "evidence_artifact_hashes");
                    match cur_state_opt.as_deref() {
                        Some(st) => resolve_artifact_hashes(st, raw_ev),
                        None => raw_ev,
                    }
                } else {
                    existing
                        .as_ref()
                        .map(|e| e.evidence_artifact_hashes.clone())
                        .unwrap_or_default()
                };
                if ctx.actor != ActorRole::Operator
                    && existing_op_floor.is_none()
                    && matches!(
                        kind,
                        IntentKind::DeepDive
                            | IntentKind::DeepStrike
                            | IntentKind::Chain
                            | IntentKind::ProbeSynthesis
                    )
                    && let Some(ref st) = cur_state_opt
                    && let Some(norm_orig) =
                        st.resolve_target_in_scope_web_origin(resolved_target.as_deref())
                    && st.is_target_surface_starved(resolved_target.as_deref())
                {
                    let has_mission_recon_or_wire_context = st.intents.values().any(|i| {
                        matches!(
                            i.system1_origin,
                            Some(
                                holmes_kernel::System1IntentOrigin::Tier0SeedRecon
                                    | holmes_kernel::System1IntentOrigin::EpochSurfaceRecon
                            )
                        )
                    }) || st
                        .obs_by_artifact
                        .values()
                        .any(|o| o.origin.eq_ignore_ascii_case(&norm_orig))
                        || st
                            .endpoints
                            .values()
                            .any(|n| n.origins.iter().any(|o| o.eq_ignore_ascii_case(&norm_orig)));
                    if has_mission_recon_or_wire_context
                        && !intent_has_grounded_route_or_evidence_on_origin(
                            store,
                            st,
                            &norm_orig,
                            resolved_target.as_deref(),
                            &title,
                            &description,
                            &resolved_ev_hashes,
                        )
                    {
                        kind = IntentKind::ModuleMap;
                        clamped_ungrounded_attack = true;
                    }
                }
                let effective_prio = if let Some(floor) = existing_op_floor {
                    raw_prio.max(floor)
                } else if ctx.actor == ActorRole::Operator {
                    holmes_kernel::clamp_campaign_role_intent_priority(
                        ctx.actor,
                        kind,
                        raw_prio.max(260),
                    )
                } else {
                    holmes_kernel::clamp_campaign_role_intent_priority(ctx.actor, kind, raw_prio)
                };
                let is_census = ctx.actor != ActorRole::Operator
                    && existing_op_floor.is_none()
                    && is_census_or_sweep_intent(kind, &intent_id, &title, &description);
                let mut effective_prio = if is_census {
                    effective_prio.min(25)
                } else {
                    effective_prio
                };
                // #100 Item 7.1: Spill > 4KB `Intent.description` losslessly to
                // `workspace/intents/<sanitized_intent_id>/brief.md` via `broker.fs_write`!
                let mut description = description;
                let mut spilled_brief_path: Option<String> = None;
                let mut spilled_brief_hash: Option<String> = None;
                if description.len() > holmes_kernel::MAX_TEXT_BYTES {
                    let intent_ws_rel = self.broker.ensure_intent_workspace(&intent_id);
                    let brief_rel = format!("{intent_ws_rel}/brief.md");
                    let meta = self
                        .broker
                        .fs_write(ctx.actor, &ctx.actor_id, &brief_rel, description.as_bytes())
                        .map_err(|e| {
                            format!(
                                "failed to spill oversized intent description to '{brief_rel}': {e}"
                            )
                        })?;
                    let suffix =
                        format!("\n\n[Full brief spilled to {brief_rel} — read via fs_read]");
                    let max_prefix = holmes_kernel::MAX_TEXT_BYTES.saturating_sub(suffix.len());
                    let mut cut = max_prefix.min(description.len());
                    while cut > 0 && !description.is_char_boundary(cut) {
                        cut -= 1;
                    }
                    description = format!("{}{suffix}", description[..cut].trim_end());
                    spilled_brief_path = Some(brief_rel);
                    spilled_brief_hash = Some(meta.hash);
                }
                let mut intent = Intent {
                    id: intent_id,
                    title,
                    description,
                    kind,
                    affinity,
                    target: resolved_target,
                    domain_cell,
                    risk_area,
                    tactical_phase: existing
                        .as_ref()
                        .map(|e| e.tactical_phase)
                        .unwrap_or_default(),
                    seam_depth,
                    fast_settlement_only: existing.as_ref().is_some_and(|e| e.fast_settlement_only),
                    goal_id,
                    priority: effective_prio,
                    status,
                    depends_on_intent_ids: if args.get("depends_on_intent_ids").is_some() {
                        opt_str_set(&args, "depends_on_intent_ids")
                    } else {
                        existing
                            .as_ref()
                            .map(|e| e.depends_on_intent_ids.clone())
                            .unwrap_or_default()
                    },
                    required_capabilities: {
                        let mut caps = if args.get("required_capabilities").is_some() {
                            opt_str_set(&args, "required_capabilities")
                        } else {
                            existing
                                .as_ref()
                                .map(|e| e.required_capabilities.clone())
                                .unwrap_or_default()
                        };
                        if ctx.actor != ActorRole::Operator
                            && cur_state_opt
                                .as_ref()
                                .is_some_and(|st| st.has_repo_target())
                        {
                            caps.retain(|cap| {
                                !holmes_kernel::CaseState::is_builtin_whitebox_capability(cap)
                            });
                        }
                        caps
                    },
                    source_primitive_ids: resolved_source_primitive_ids,
                    fills_gap_ids: if args.get("fills_gap_ids").is_some() {
                        opt_str_set(&args, "fills_gap_ids")
                    } else {
                        existing
                            .as_ref()
                            .map(|e| e.fills_gap_ids.clone())
                            .unwrap_or_default()
                    },
                    hypothesis_id: opt_str(&args, "hypothesis_id")
                        .or_else(|| existing.as_ref().and_then(|e| e.hypothesis_id.clone())),
                    claimed_by,
                    lease_expires_at_ms,
                    merged_into,
                    parent_intent_id,
                    prune_reason,
                    outcome_summary: opt_str(&args, "outcome_summary")
                        .or_else(|| existing.as_ref().and_then(|e| e.outcome_summary.clone())),
                    settlement_verdict: existing
                        .as_ref()
                        .and_then(|e| e.settlement_verdict.clone()),
                    parked_by_guard: existing
                        .as_ref()
                        .is_some_and(|e| e.parked_by_guard && status == IntentStatus::Parked),
                    deferred_by_focus: if status == IntentStatus::HoldDeferred {
                        existing.as_ref().is_some_and(|e| e.deferred_by_focus)
                    } else {
                        false
                    },
                    hold_reason: if status == IntentStatus::HoldDeferred {
                        opt_str(&args, "hold_reason")
                            .map(|s| clip_utf8_bytes(s.trim(), 480))
                            .filter(|s| !s.is_empty())
                            .or_else(|| existing.as_ref().and_then(|e| e.hold_reason.clone()))
                    } else {
                        None
                    },
                    // Preserve engine-attached capsule on existing intent; caller never forges one.
                    lineage_capsule_hash: existing
                        .as_ref()
                        .and_then(|e| e.lineage_capsule_hash.clone()),
                    evidence_artifact_hashes: resolved_ev_hashes,
                    attempt_count: existing.as_ref().map(|e| e.attempt_count).unwrap_or(0),
                    panic_count: existing.as_ref().map(|e| e.panic_count).unwrap_or(0),
                    escalation_tier: args
                        .get("escalation_tier")
                        .and_then(Value::as_u64)
                        .map(|n| n.min(2) as u8)
                        .or_else(|| existing.as_ref().map(|e| e.escalation_tier))
                        .unwrap_or(0),
                    surface_profile: args
                        .get("surface_profile")
                        .cloned()
                        .and_then(|v| serde_json::from_value(v).ok())
                        .or_else(|| existing.as_ref().map(|e| e.surface_profile))
                        .unwrap_or_default(),
                    setup_chain: if args.get("setup_chain").is_some() {
                        args.get("setup_chain")
                            .and_then(Value::as_array)
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|v| v.as_str().map(str::trim))
                                    .filter(|s| !s.is_empty())
                                    .map(ToOwned::to_owned)
                                    .collect()
                            })
                            .unwrap_or_default()
                    } else {
                        existing
                            .as_ref()
                            .map(|e| e.setup_chain.clone())
                            .unwrap_or_default()
                    },
                    created_at_ms: existing.as_ref().map(|e| e.created_at_ms).unwrap_or(0),
                    updated_at_revision: 0,
                    mutates_shared_session: args
                        .get("mutates_shared_session")
                        .and_then(Value::as_bool)
                        .or_else(|| existing.as_ref().map(|e| e.mutates_shared_session))
                        .unwrap_or(false),
                    created_by_role: existing
                        .as_ref()
                        .and_then(|e| e.created_by_role)
                        .or(Some(ctx.actor)),
                    // `v4.2.3` `P1.5` (`ZCode` Round-3 Item #1): ALL tool-driven intent creations
                    // force `system1_origin = None` regardless of `ctx.actor`.
                    system1_origin: existing.as_ref().and_then(|e| e.system1_origin),
                    prerequisite_plan_id: opt_str(&args, "prerequisite_plan_id")
                        .or_else(|| {
                            existing
                                .as_ref()
                                .and_then(|e| e.prerequisite_plan_id.clone())
                        })
                        .filter(|pid| {
                            cur_state_opt
                                .as_ref()
                                .is_none_or(|st| st.crystallized_wire_plans.contains_key(pid))
                        }),
                    prerequisites: args
                        .get("prerequisites")
                        .and_then(|v| serde_json::from_value(v.clone()).ok())
                        .or_else(|| existing.as_ref().map(|e| e.prerequisites.clone()))
                        .unwrap_or_default(),
                    expected_yields: args
                        .get("expected_yields")
                        .and_then(|v| serde_json::from_value(v.clone()).ok())
                        .or_else(|| existing.as_ref().map(|e| e.expected_yields.clone()))
                        .unwrap_or_default(),
                    active_attempt_id: None,
                };
                if let Some(ref st) = cur_state_opt {
                    intent.tactical_phase = st.derive_tactical_phase(&intent);
                    if existing_op_floor.is_none() && !is_census {
                        intent.priority = raw_prio;
                        intent.priority = st.clamp_campaign_intent_priority(ctx.actor, &intent);
                        effective_prio = intent.priority;
                    }
                }
                let explicit_lead_ids = opt_str_set(&args, "resolves_anomaly_lead_ids");
                let mut state = store
                    .upsert_intent(ctx.actor, &ctx.actor_id, intent.clone())
                    .map_err(|e| e.to_string())?;
                let linked_anomaly_lead_ids = link_anomaly_leads_for_upserted_intent(
                    store,
                    ctx,
                    &mut state,
                    &intent,
                    &explicit_lead_ids,
                );
                let mut out_obj =
                    json!({ "revision": state.revision, "effective_priority": effective_prio });
                if !linked_anomaly_lead_ids.is_empty() {
                    out_obj["linked_anomaly_lead_ids"] = json!(linked_anomaly_lead_ids);
                }
                if clamped_ungrounded_attack {
                    out_obj["clamped_ungrounded_attack_to_module_map"] = Value::Bool(true);
                    out_obj["clamp_note"] = Value::String(
                        "Target WebOrigin is still surface-starved (< 3 substantive business operations) and this intent cited neither an observed ledger route nor substantive target-sourced evidence; clamped to `module_map` so surface reconnaissance runs before speculative exploitation.".into()
                    );
                }
                if let Some(p) = spilled_brief_path {
                    out_obj["spilled_brief_path"] = Value::String(p);
                }
                if let Some(h) = spilled_brief_hash {
                    out_obj["spilled_brief_artifact_hash"] = Value::String(h);
                }
                if let Some(orig_t) = normalized_target_from {
                    out_obj["normalized_target_from"] = Value::String(orig_t);
                    out_obj["target"] = json!(intent.target);
                }
                if ctx.actor != ActorRole::Operator
                    && cur_state_opt
                        .as_ref()
                        .is_some_and(|st| st.has_repo_target())
                    && args.get("required_capabilities").is_some()
                {
                    let stripped: Vec<String> = opt_str_set(&args, "required_capabilities")
                        .into_iter()
                        .filter(|cap| holmes_kernel::CaseState::is_builtin_whitebox_capability(cap))
                        .collect();
                    if !stripped.is_empty() {
                        out_obj["stripped_builtin_capabilities"] = json!(stripped);
                    }
                }
                Ok((out_obj, None))
            }

            "govern_existing_intent" => {
                if !matches!(
                    ctx.actor,
                    ActorRole::Strategist
                        | ActorRole::Lead
                        | ActorRole::Operator
                        | ActorRole::Runtime
                ) {
                    return Err(
                        "only Strategist, Lead, or Operator may invoke `govern_existing_intent`"
                            .into(),
                    );
                }
                let intent_id = req_str(&args, "id")?;
                let cur_state = store.read_arc().map_err(|e| e.to_string())?;
                let Some(ex) = cur_state.intents.get(&intent_id).cloned() else {
                    return Err(format!(
                        "`govern_existing_intent` only updates existing intents on the blackboard (`remaining_new_intent_slots == 0`); intent '{intent_id}' does not exist"
                    ));
                };
                let explicit_status = match args.get("status") {
                    Some(v) if !v.is_null() => Some(
                        serde_json::from_value::<IntentStatus>(v.clone()).map_err(|e| {
                            format!(
                                "invalid `status` ({e}); allowed: open, parked, hold_deferred, pruned, merged"
                            )
                        })?,
                    ),
                    _ => None,
                };
                if matches!(
                    explicit_status,
                    Some(IntentStatus::Completed | IntentStatus::Exhausted | IntentStatus::Claimed)
                ) {
                    return Err(
                        "`govern_existing_intent` cannot set `completed`, `exhausted`, or `claimed`; allowed statuses: open, parked, hold_deferred, pruned, merged"
                            .into(),
                    );
                }
                let mut status = explicit_status.unwrap_or(ex.status);
                if matches!(ctx.actor, ActorRole::Strategist | ActorRole::Lead)
                    && matches!(
                        status,
                        IntentStatus::Pruned
                            | IntentStatus::HoldDeferred
                            | IntentStatus::Parked
                            | IntentStatus::Merged
                    )
                    && cur_state.is_protected_active_perimeter_rescue_intent(&ex)
                {
                    return Err(format!(
                        "Perimeter Sovereignty Guard: {:?} cannot transition active PerimeterCircuitBreaker intent '{}' to {:?} while its target Origin remains Blocked/Diagnosing",
                        ctx.actor, ex.id, status
                    ));
                }
                if matches!(
                    ex.status,
                    IntentStatus::Completed | IntentStatus::Pruned | IntentStatus::Merged
                ) && status == IntentStatus::Open
                    && ctx.actor == ActorRole::Strategist
                {
                    return Err(format!(
                        "Strategist cannot reopen terminal {:?} intent '{}' back to Open",
                        ex.status, ex.id
                    ));
                }
                let merged_into = opt_str(&args, "merged_into")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .or_else(|| ex.merged_into.clone());
                let prune_reason = opt_str(&args, "prune_reason")
                    .or_else(|| opt_str(&args, "reason"))
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .or_else(|| ex.prune_reason.clone());
                if status == IntentStatus::Merged {
                    let Some(ref mid) = merged_into else {
                        return Err(
                            "`govern_existing_intent` with status='merged' requires a non-empty `merged_into` intent ID"
                                .into(),
                        );
                    };
                    if mid == &intent_id {
                        return Err(
                            "`govern_existing_intent` cannot merge an intent into itself (`merged_into == id`)"
                                .into(),
                        );
                    }
                    let Some(target_int) = cur_state.intents.get(mid) else {
                        return Err(format!(
                            "`merged_into` target intent '{mid}' does not exist on the blackboard"
                        ));
                    };
                    if target_int.status == IntentStatus::Pruned {
                        return Err(format!(
                            "`merged_into` target intent '{mid}' is Pruned and cannot receive merged work"
                        ));
                    }
                    if self.ablation.falsification_gate
                        && !matches!(
                            target_int.status,
                            IntentStatus::Open | IntentStatus::Claimed
                        )
                    {
                        return Err(format!(
                            "falsification_gate requires `merged_into` target intent '{mid}' to be `Open` or `Claimed` (found {:?})",
                            target_int.status
                        ));
                    }
                }
                if status == IntentStatus::Pruned {
                    if prune_reason
                        .as_deref()
                        .is_none_or(|pr| pr.trim().is_empty())
                    {
                        return Err(
                            "`govern_existing_intent` requires a non-empty `prune_reason` when setting status='pruned'"
                                .into(),
                        );
                    }
                    if ctx.actor == ActorRole::Strategist {
                        if !matches!(
                            ex.status,
                            IntentStatus::Open
                                | IntentStatus::Parked
                                | IntentStatus::HoldDeferred
                        ) {
                            return Err(format!(
                                "Strategist may only prune `Open`, `Parked`, or `HoldDeferred` intents (intent '{}' has status {:?})",
                                ex.id, ex.status
                            ));
                        }
                        if ex.attempt_count > 0 {
                            return Err(format!(
                                "Strategist may only prune unattempted intents (`attempt_count == 0`); intent '{}' has attempt_count={}",
                                ex.id, ex.attempt_count
                            ));
                        }
                        if ex.id.starts_with("int-seed-")
                            || ex.id.starts_with("int-origin-baseline-")
                        {
                            return Err(format!("Strategist cannot prune seed intent '{}'", ex.id));
                        }
                        if cur_state.is_p0_command_or_verified_goal(&ex) {
                            return Err(format!(
                                "Strategist cannot prune Operator/Lead P0 intent '{}'",
                                ex.id
                            ));
                        }
                    } else if ctx.actor != ActorRole::Operator
                        && let Some(refuse_msg) = zero_touch_seed_prune_violation(
                            &cur_state,
                            &ex,
                            &ex.title,
                            &ex.description,
                            ex.target.as_deref(),
                        )
                    {
                        return Err(refuse_msg);
                    }
                }
                if ex.status == IntentStatus::Claimed
                    && ex.claimed_by.as_deref() != Some(ctx.actor_id.as_str())
                    && ex.lease_expires_at_ms.unwrap_or(0) > now_ms()
                    && ctx.actor != ActorRole::Operator
                {
                    if status == IntentStatus::Open {
                        status = IntentStatus::Claimed;
                    } else if !matches!(
                        status,
                        IntentStatus::Claimed | IntentStatus::Pruned | IntentStatus::Merged
                    ) {
                        return Err(format!(
                            "intent '{intent_id}' is actively claimed by '{}' — cannot revoke active lease via `govern_existing_intent`",
                            ex.claimed_by.as_deref().unwrap_or("worker")
                        ));
                    }
                }
                let (claimed_by, lease_expires_at_ms) = if status == IntentStatus::Claimed {
                    (ex.claimed_by.clone(), ex.lease_expires_at_ms)
                } else {
                    (None, None)
                };
                let raw_prio = args
                    .get("priority")
                    .and_then(Value::as_i64)
                    .map(|n| n as i32)
                    .unwrap_or(ex.priority);
                let existing_op_floor = (ctx.actor != ActorRole::Operator
                    && (ex.created_by_role == Some(ActorRole::Operator)
                        || (ex.created_by_role.is_none() && ex.priority >= 260)))
                    .then_some(ex.priority);
                let mut updated = ex.clone();
                updated.status = status;
                updated.claimed_by = claimed_by;
                updated.lease_expires_at_ms = lease_expires_at_ms;
                updated.merged_into = merged_into;
                updated.prune_reason = prune_reason;
                if status == IntentStatus::Open {
                    updated.settlement_verdict = None;
                }
                if status == IntentStatus::HoldDeferred {
                    updated.hold_reason = opt_str(&args, "hold_reason")
                        .map(|s| clip_utf8_bytes(s.trim(), 480))
                        .filter(|s| !s.is_empty())
                        .or(ex.hold_reason.clone());
                } else {
                    updated.deferred_by_focus = false;
                    updated.hold_reason = None;
                }
                if args.get("depends_on_intent_ids").is_some() {
                    updated.depends_on_intent_ids = opt_str_set(&args, "depends_on_intent_ids");
                }
                if let Some(esc) = args.get("escalation_tier").and_then(Value::as_u64) {
                    updated.escalation_tier = esc.min(2) as u8;
                }
                updated.priority = if let Some(floor) = existing_op_floor {
                    raw_prio.max(floor)
                } else {
                    cur_state.clamp_campaign_intent_priority(
                        ctx.actor,
                        &Intent {
                            priority: raw_prio,
                            ..updated.clone()
                        },
                    )
                };
                let effective_prio = updated.priority;
                let explicit_lead_ids = opt_str_set(&args, "resolves_anomaly_lead_ids");
                let mut state = store
                    .upsert_intent(ctx.actor, &ctx.actor_id, updated.clone())
                    .map_err(|e| e.to_string())?;
                let linked_anomaly_lead_ids = link_anomaly_leads_for_upserted_intent(
                    store,
                    ctx,
                    &mut state,
                    &updated,
                    &explicit_lead_ids,
                );
                let mut out_obj = json!({
                    "revision": state.revision,
                    "governed_intent_id": updated.id,
                    "status": updated.status,
                    "effective_priority": effective_prio,
                });
                if let Some(ref mid) = updated.merged_into {
                    out_obj["merged_into"] = Value::String(mid.clone());
                }
                if !linked_anomaly_lead_ids.is_empty() {
                    out_obj["linked_anomaly_lead_ids"] = json!(linked_anomaly_lead_ids);
                }
                Ok((out_obj, None))
            }

            "set_focus_targets" => {
                if !matches!(
                    ctx.actor,
                    ActorRole::Lead | ActorRole::Operator | ActorRole::Runtime
                ) {
                    return Err(
                        "only Lead or Operator may update Case focus_targets via `set_focus_targets`"
                            .into(),
                    );
                }
                let reason = clip_utf8_bytes(&req_str(&args, "reason")?, 480);
                let raw_targets: Vec<String> = args
                    .get("targets")
                    .and_then(Value::as_array)
                    .ok_or_else(|| "missing array argument 'targets'".to_string())?
                    .iter()
                    .filter_map(Value::as_str)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();

                let cur_state = store.read_arc().map_err(|e| e.to_string())?;
                for ft in &raw_targets {
                    if !cur_state.is_focus_target_within_scope(ft) {
                        return Err(format!(
                            "focus target '{ft}' is outside authorized Case Scope (set_focus_targets can ONLY narrow/re-focus within already-authorized Case targets: {:?})",
                            cur_state.targets.keys().collect::<Vec<_>>()
                        ));
                    }
                }

                let pre_focus_deferred_ids: BTreeSet<String> = cur_state
                    .intents
                    .values()
                    .filter(|i| i.status == IntentStatus::HoldDeferred && i.deferred_by_focus)
                    .map(|i| i.id.clone())
                    .collect();

                let mut state = store
                    .update_focus_targets(ctx.actor, &ctx.actor_id, raw_targets, &reason)
                    .map_err(|e| e.to_string())?;
                let reopened_intent_ids: Vec<String> = pre_focus_deferred_ids
                    .into_iter()
                    .filter(|id| {
                        state
                            .intents
                            .get(id)
                            .is_some_and(|i| i.status == IntentStatus::Open)
                    })
                    .collect();

                let pause_out_of_focus = args
                    .get("pause_out_of_focus_intents")
                    .and_then(Value::as_bool)
                    .unwrap_or(!state.focus_targets.is_empty());

                let mut deferred_intent_ids = Vec::new();
                let mut deferred_scopes = BTreeSet::new();
                if pause_out_of_focus && !state.focus_targets.is_empty() {
                    let out_of_focus_open: Vec<Intent> = state
                        .intents
                        .values()
                        .filter(|i| {
                            i.status == IntentStatus::Open && state.is_intent_out_of_focus(i)
                        })
                        .cloned()
                        .collect();
                    for mut intent in out_of_focus_open {
                        if let Some(ref t) = intent.target {
                            deferred_scopes.insert(t.clone());
                        }
                        intent.status = IntentStatus::HoldDeferred;
                        intent.claimed_by = None;
                        intent.lease_expires_at_ms = None;
                        intent.deferred_by_focus = true;
                        intent.prune_reason = None;
                        intent.hold_reason = Some(clip_utf8_bytes(
                            &format!(
                                "Deferred by set_focus_targets ({}): outside active focus [{}]",
                                reason,
                                state.focus_targets.join(", ")
                            ),
                            480,
                        ));
                        if let Ok(next_st) =
                            store.upsert_intent(ctx.actor, &ctx.actor_id, intent.clone())
                        {
                            deferred_intent_ids.push(intent.id);
                            state = next_st;
                        }
                    }
                }

                let mut recorded_deferral_id: Option<String> = None;
                if !deferred_intent_ids.is_empty() {
                    let now = holmes_kernel::unix_millis();
                    let def_id = format!(
                        "def-focus-{}",
                        sanitize_slug_id(&state.focus_targets.join("-"), "scope")
                    );
                    let affected_scope = if deferred_scopes.is_empty() {
                        format!("{} intent(s) outside focus", deferred_intent_ids.len())
                    } else {
                        clip_utf8_bytes(
                            &deferred_scopes.into_iter().collect::<Vec<_>>().join(", "),
                            480,
                        )
                    };
                    let deferral = holmes_kernel::DeferredDirection {
                        id: def_id.clone(),
                        workstream: clip_utf8_bytes(
                            &format!(
                                "Out-of-focus target intents (focused onto [{}])",
                                state.focus_targets.join(", ")
                            ),
                            240,
                        ),
                        kind: holmes_kernel::DeferralKind::Deprioritized,
                        reason: reason.clone(),
                        affected_scope,
                        related_intent_ids: deferred_intent_ids.clone(),
                        actor: ctx.actor,
                        created_at_ms: now,
                        updated_at_ms: now,
                        resolved: false,
                    };
                    if let Ok(next_st) =
                        store.record_deferred_direction(ctx.actor, &ctx.actor_id, deferral)
                    {
                        recorded_deferral_id = Some(def_id);
                        state = next_st;
                    }
                }

                let _ = self.broker.events().send(RuntimeEvent::CaseUpdated {
                    case_id: state.case_id.clone(),
                    revision: state.revision,
                });
                Ok((
                    json!({
                        "revision": state.revision,
                        "focus_targets": state.focus_targets,
                        "pause_out_of_focus_intents": pause_out_of_focus,
                        "deferred_intents": deferred_intent_ids,
                        "reopened_intents": reopened_intent_ids,
                        "deferral_id": recorded_deferral_id,
                    }),
                    None,
                ))
            }

            other => Err(format!("unknown goals/intents tool '{other}'")),
        }
    }
}

pub(super) fn parse_discovered_target(
    raw: &str,
    kind_hint: Option<&str>,
    exclude_hosts: Vec<String>,
) -> std::result::Result<TargetSpec, String> {
    let val = raw.trim();
    if val.is_empty() {
        return Err("discovered asset value cannot be empty".into());
    }
    let kind = match kind_hint {
        Some(k) => k,
        None if val.starts_with("http://") || val.starts_with("https://") => "web_origin",
        None if val.starts_with("*.") => "domain_wildcard",
        None if val.contains('/') => "cidr",
        None => "host_port",
    };
    let target = match kind {
        "web_origin" => {
            let normalized = if val.starts_with("http://") || val.starts_with("https://") {
                val.trim_end_matches('/').to_string()
            } else {
                format!("https://{}", val.trim_end_matches('/'))
            };
            // Strip any accidental path/query down to pure origin so validation succeeds cleanly.
            let parsed = reqwest::Url::parse(&normalized)
                .map_err(|e| format!("invalid web_origin '{val}': {e}"))?;
            let host = parsed
                .host_str()
                .ok_or_else(|| format!("missing host in web_origin '{val}'"))?;
            let origin = match parsed.port() {
                Some(p) => format!("{}://{host}:{p}", parsed.scheme()),
                None => format!("{}://{host}", parsed.scheme()),
            };
            TargetSpec::WebOrigin {
                origin,
                notes: None,
            }
        }
        "domain_wildcard" => {
            let pattern = if val.starts_with("*.") {
                val.to_ascii_lowercase()
            } else {
                format!("*.{}", val.trim_start_matches('.').to_ascii_lowercase())
            };
            TargetSpec::DomainWildcard {
                pattern,
                exclude_hosts,
                notes: None,
            }
        }
        "cidr" => TargetSpec::Cidr {
            cidr: val.to_string(),
            notes: None,
        },
        "host_port" => {
            if let Some(rest) = val.strip_prefix('[')
                && let Some(end) = rest.find(']')
            {
                let host = rest[..end].to_string();
                let port = rest[end + 1..]
                    .strip_prefix(':')
                    .and_then(|p| p.parse::<u16>().ok());
                TargetSpec::HostPort {
                    host,
                    port,
                    protocol: None,
                }
            } else if let Some((h, p)) = val.rsplit_once(':')
                && !h.contains(':')
                && let Ok(port) = p.parse::<u16>()
            {
                TargetSpec::HostPort {
                    host: h.to_string(),
                    port: Some(port),
                    protocol: None,
                }
            } else {
                TargetSpec::HostPort {
                    host: val.to_string(),
                    port: None,
                    protocol: None,
                }
            }
        }
        other => {
            return Err(format!(
                "unsupported discovered asset kind '{other}' (allowed: web_origin, domain_wildcard, host_port, cidr)"
            ));
        }
    };
    target.validate().map_err(|e| e.to_string())?;
    Ok(target)
}

/// The first finished intent that a new intent's handoff names by id. Planners are
/// told to dispatch continuations for `Exhausted` intents and routinely quote the id
/// in the description; linking it here means the capsule follows even when the model
/// forgets `parent_intent_id`.
pub(super) fn auto_link_parent(
    state: Option<&holmes_kernel::CaseState>,
    intent_id: &str,
    title: &str,
    description: &str,
) -> Option<String> {
    let state = state?;
    let hay = format!("{title} {description}");
    hay.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_')))
        .filter(|token| token.len() >= 6 && *token != intent_id)
        .find_map(|token| {
            state.intents.get(token).and_then(|target| {
                matches!(
                    target.status,
                    IntentStatus::Exhausted
                        | IntentStatus::Completed
                        | IntentStatus::Pruned
                        | IntentStatus::Merged
                )
                .then(|| token.to_string())
            })
        })
}

pub(super) fn synthesize_intent_title(intent_id: &str, description: Option<&str>) -> String {
    if let Some(desc) = description {
        let mut candidate = desc.trim();
        // If description starts with a `[Section Header]` tag, strip the bracket tag to surface the real mandate.
        if let Some(rest) = candidate.strip_prefix('[')
            && let Some((_, after_bracket)) = rest.split_once(']')
        {
            let trimmed_after = after_bracket.trim();
            if !trimmed_after.is_empty() {
                candidate = trimmed_after;
            }
        }
        let first_clause = candidate
            .split(['\n', '\r', '|', '。', '；'])
            .map(str::trim)
            .find(|s| !s.is_empty())
            .unwrap_or(candidate);
        let first_sentence = first_clause
            .split(". ")
            .map(str::trim)
            .find(|s| !s.is_empty())
            .unwrap_or(first_clause);
        let clipped = clip_utf8_bytes(first_sentence.trim(), 96)
            .trim()
            .to_string();
        if !clipped.is_empty() {
            return clipped;
        }
    }
    let from_id = intent_id
        .trim()
        .trim_start_matches("int-")
        .trim_start_matches("intent-")
        .replace(['-', '_'], " ");
    let clean = clip_utf8_bytes(from_id.trim(), 96).trim().to_string();
    if clean.is_empty() {
        clip_utf8_bytes(intent_id.trim(), 96)
    } else {
        clean
    }
}

fn intent_has_grounded_route_or_evidence_on_origin(
    store: &holmes_kernel::CaseStore,
    state: &holmes_kernel::CaseState,
    norm_orig: &str,
    target: Option<&str>,
    title: &str,
    description: &str,
    resolved_ev_hashes: &BTreeSet<String>,
) -> bool {
    if resolved_ev_hashes.iter().any(|h| {
        super::blackboard::is_target_sourced_substantive_evidence(
            store,
            state,
            h,
            holmes_kernel::ProductModelEntryKind::Operation,
        )
    }) {
        return true;
    }

    let mut candidate_templates: BTreeSet<String> = BTreeSet::new();
    let mut collect_paths_from = |text: &str| {
        for raw_tok in text.split(|c: char| {
            c.is_whitespace()
                || matches!(
                    c,
                    '|' | ',' | ';' | '(' | ')' | '[' | ']' | '\'' | '"' | '`' | '<' | '>'
                )
        }) {
            let tok = raw_tok.trim_end_matches(['.', ',', ':', '!', '?']);
            let path_opt = if tok.starts_with("http://") || tok.starts_with("https://") {
                tok.find("://")
                    .and_then(|idx| tok[idx + 3..].find('/').map(|p| &tok[idx + 3 + p..]))
            } else if tok.starts_with('/') && !tok.starts_with("//") {
                Some(tok)
            } else {
                None
            };
            if let Some(p) = path_opt {
                let path_only = p
                    .split(['?', '#'])
                    .next()
                    .unwrap_or(p)
                    .trim_end_matches('/');
                if path_only.len() > 1 {
                    candidate_templates.insert(
                        holmes_kernel::endpoint_path_template(path_only).to_ascii_lowercase(),
                    );
                }
            }
        }
    };
    if let Some(t) = target {
        collect_paths_from(t);
    }
    collect_paths_from(title);
    collect_paths_from(description);

    if candidate_templates.is_empty() {
        return false;
    }

    let known_on_ledger = state.endpoints.values().any(|node| {
        let on_orig = node.origins.iter().any(|o| {
            holmes_kernel::normalize_web_origin_url(o)
                .unwrap_or_else(|| o.trim_end_matches('/').to_string())
                .eq_ignore_ascii_case(norm_orig)
        });
        on_orig
            && node.path_template != "/"
            && candidate_templates.contains(&node.path_template.to_ascii_lowercase())
    });
    if known_on_ledger {
        return true;
    }

    state.obs_by_artifact.values().any(|obs| {
        obs.origin.eq_ignore_ascii_case(norm_orig)
            && obs.path_template != "/"
            && candidate_templates.contains(&obs.path_template.to_ascii_lowercase())
    })
}

fn extract_origin_and_templates_from_text(text: &str) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut origins = BTreeSet::new();
    let mut templates = BTreeSet::new();
    for o in holmes_kernel::extract_target_web_origins(text) {
        origins.insert(o.to_ascii_lowercase());
    }
    for tok in text.split_whitespace() {
        let clean = tok.trim_matches(|c: char| {
            matches!(
                c,
                '`' | '\'' | '"' | '(' | ')' | '[' | ']' | '<' | '>' | ',' | ';'
            )
        });
        let lc = clean.to_ascii_lowercase();
        if lc.starts_with("http://") || lc.starts_with("https://") {
            let after_scheme = clean
                .find("://")
                .map(|idx| &clean[idx + 3..])
                .unwrap_or(clean);
            let raw_path = match after_scheme.find('/') {
                Some(slash) => after_scheme[slash..]
                    .split(['?', '#'])
                    .next()
                    .unwrap_or("/"),
                None => "",
            };
            if !raw_path.is_empty() && raw_path != "/" {
                templates
                    .insert(holmes_kernel::endpoint_path_template(raw_path).to_ascii_lowercase());
            }
        } else if clean.starts_with('/') && clean.len() > 1 {
            let path_only = clean.split(['?', '#']).next().unwrap_or(clean);
            if path_only.len() > 1 {
                templates
                    .insert(holmes_kernel::endpoint_path_template(path_only).to_ascii_lowercase());
            }
        }
    }
    (origins, templates)
}

fn intent_target_matches_lead_surface(intent: &Intent, lead_surface_key: &str) -> bool {
    let (lead_origins, lead_templates) = extract_origin_and_templates_from_text(lead_surface_key);
    if lead_origins.is_empty() || lead_templates.is_empty() {
        return false;
    }
    let mut intent_origins = BTreeSet::new();
    let mut intent_templates = BTreeSet::new();
    for src in [
        intent.target.as_deref().unwrap_or(""),
        intent.domain_cell.as_deref().unwrap_or(""),
        intent.title.as_str(),
    ] {
        let (o, t) = extract_origin_and_templates_from_text(src);
        intent_origins.extend(o);
        intent_templates.extend(t);
    }
    !lead_origins.is_disjoint(&intent_origins) && !lead_templates.is_disjoint(&intent_templates)
}

fn link_anomaly_leads_for_upserted_intent(
    store: &CaseStore,
    ctx: &ToolContext,
    state: &mut std::sync::Arc<holmes_kernel::CaseState>,
    intent: &Intent,
    explicit_lead_ids: &BTreeSet<String>,
) -> Vec<String> {
    if matches!(
        intent.status,
        IntentStatus::Pruned
            | IntentStatus::Merged
            | IntentStatus::Completed
            | IntentStatus::Exhausted
    ) {
        return Vec::new();
    }
    let mut to_link: Vec<holmes_kernel::AnomalyLead> = Vec::new();
    for lid in explicit_lead_ids {
        if let Some(lead) = state.anomaly_leads.get(lid)
            && !lead.resolved
            && lead.spawned_intent_id.as_deref() != Some(intent.id.as_str())
        {
            let mut updated = lead.clone();
            updated.spawned_intent_id = Some(intent.id.clone());
            to_link.push(updated);
        }
    }

    // `R2` + Safeguard #6: Strict automatic binding ONLY for deep investigation kinds
    // (`DeepStrike | DeepDive | Verify | Chain | ProbeSynthesis` — NEVER `ModuleMap | Explore`)
    // AND ONLY when both intent `risk_area` and `infer_lead_risk_area(lead)` normalize to the
    // exact same non-empty canonical risk area (`holmes_kernel::normalize_risk_area`).
    if matches!(
        intent.kind,
        IntentKind::DeepStrike
            | IntentKind::DeepDive
            | IntentKind::Verify
            | IntentKind::Chain
            | IntentKind::ProbeSynthesis
    ) && let Some(intent_ra) = intent
        .risk_area
        .as_deref()
        .and_then(holmes_kernel::normalize_risk_area)
    {
        for lead in state.anomaly_leads.values() {
            if lead.resolved || to_link.iter().any(|l| l.id == lead.id) {
                continue;
            }
            let lead_unclaimed_or_stale = match lead.spawned_intent_id.as_deref() {
                None => true,
                Some(sid) => state
                    .intents
                    .get(sid)
                    .is_none_or(|ex| ex.status == IntentStatus::Pruned),
            };
            if !lead_unclaimed_or_stale {
                continue;
            }
            let lead_ra = holmes_kernel::normalize_risk_area(
                crate::graph::triggers::infer_lead_risk_area(lead),
            );
            if lead_ra == Some(intent_ra)
                && intent_target_matches_lead_surface(intent, &lead.surface_key)
            {
                let mut updated = lead.clone();
                updated.spawned_intent_id = Some(intent.id.clone());
                to_link.push(updated);
            }
        }
    }

    let mut linked_ids = Vec::new();
    for updated in to_link {
        let lid = updated.id.clone();
        if let Ok(new_st) = store.record_anomaly_lead(ctx.actor, &ctx.actor_id, updated) {
            *state = new_st;
            linked_ids.push(lid);
        }
    }
    linked_ids
}

/// Rejects overly coarse "omnibus" Strategist exploitation intents (`>= 4` distinct `/api/<module>`
/// resource collections or `>= 4` slash/comma-listed collection nouns in `title`) so Workers do not
/// exhaust their turn budget on read-list checks before reaching write-body mass-assignment / mutations (`VC4.1`).
pub(crate) fn detect_omnibus_exploitation_intent(title: &str, description: &str) -> Option<String> {
    const IGNORED_META_MODULES: &[&str] = &[
        "auth",
        "login",
        "signin",
        "signup",
        "register",
        "refresh",
        "logout",
        "config",
        "health",
        "status",
        "ping",
        "user",
        "me",
        "endpoints",
        "v1",
        "v2",
        "v3",
    ];
    let combined = format!("{title} {description}").to_ascii_lowercase();
    let mut distinct_modules = BTreeSet::new();
    let mut rest = combined.as_str();
    while let Some(pos) = rest.find("/api/") {
        let after = &rest[pos + 5..];
        let mut segs = after.split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-');
        if let Some(first) = segs.next().filter(|s| !s.is_empty()) {
            let candidate = if matches!(first, "v1" | "v2" | "v3") {
                segs.next().unwrap_or("")
            } else {
                first
            };
            if candidate.len() >= 3 && !IGNORED_META_MODULES.contains(&candidate) {
                distinct_modules.insert(candidate.to_string());
            }
        }
        rest = after;
    }
    if distinct_modules.len() >= 4 {
        return Some(format!(
            "Intent sizing guard: exploitation intent bundles {} distinct API resource modules ({:?}) into one turn budget. Split into focused intents covering <= 2 resource modules each, and separate Read/Delete Object IDOR (`GET`/`DELETE /:id`) from Write-Body Ownership / Mass-Assignment (`POST`/`PUT`/`PATCH` body `user`/`userId`/`owner`/`orgId`/`role` injection).",
            distinct_modules.len(),
            distinct_modules
        ));
    }

    // Also check `title` for `A/B/C/D/E` or `A、B、C、D、E` collection lists (`>= 4` list separators
    // outside `http(s)://...` URLs and `/path/subpath` tokens).
    let stripped_tokens: Vec<&str> = title
        .split_whitespace()
        .filter(|tok| {
            let t =
                tok.trim_matches(|c: char| matches!(c, '(' | ')' | '[' | ']' | '`' | '"' | '\''));
            !t.starts_with("http://") && !t.starts_with("https://") && !t.starts_with('/')
        })
        .collect();
    let non_url_title = stripped_tokens.join(" ");
    let slash_seps = non_url_title.chars().filter(|c| *c == '/').count();
    let cjk_list_seps = non_url_title.chars().filter(|c| *c == '、').count();
    if slash_seps >= 4 || cjk_list_seps >= 4 {
        return Some(
            "Intent sizing guard: exploitation intent title packs >= 5 slash/list-separated targets into a single worker turn budget. Split into focused intents covering <= 2 resource modules each, and separate Read/Delete Object IDOR from Write-Body Ownership / Mass-Assignment (`POST`/`PUT`/`PATCH` body `user`/`userId`/`owner`/`orgId`/`role` injection)."
                .into(),
        );
    }
    None
}

fn validate_whitebox_goal_completion_gate(
    broker: &holmes_runtime::RuntimeBroker,
    state: &holmes_kernel::CaseState,
    goal_id: &str,
    title: &str,
    target: Option<&str>,
) -> std::result::Result<(), String> {
    let target_trim = target.map(str::trim).unwrap_or("");
    let text_lc = format!("{goal_id} {title}").to_ascii_lowercase();
    let is_http_target = target_trim.starts_with("http://") || target_trim.starts_with("https://");
    let mentions_whitebox_domain = target_trim.starts_with("repo:")
        || text_lc.contains("repo:")
        || text_lc.contains("source")
        || text_lc.contains("whitebox")
        || text_lc.contains("sink")
        || text_lc.contains("controller")
        || text_lc.contains("xss")
        || text_lc.contains("render")
        || text_lc.contains("injection")
        || text_lc.contains("upload")
        || text_lc.contains("authz")
        || text_lc.contains("rbac")
        || text_lc.contains("matrix")
        || text_lc.contains(".vue")
        || text_lc.contains(".php");
    if is_http_target && !mentions_whitebox_domain {
        return Ok(());
    }

    let scoped_repo_id = target_trim
        .strip_prefix("repo:")
        .map(|rest| rest.split('/').next().unwrap_or(rest).trim().to_string())
        .filter(|s| !s.is_empty());

    let cov = broker.compute_whitebox_coverage(state);
    let matching_repos: Vec<&holmes_runtime::whitebox_seed::WhiteboxRepoCoverage> = cov
        .repos
        .iter()
        .filter(|r| {
            scoped_repo_id
                .as_deref()
                .is_none_or(|want| r.repo_id == want)
        })
        .collect();
    if matching_repos.is_empty() {
        return Ok(());
    }

    let mut sink_classes: BTreeSet<&'static str> = BTreeSet::new();
    if text_lc.contains("xss")
        || text_lc.contains("render")
        || text_lc.contains("dom")
        || text_lc.contains("v-html")
    {
        sink_classes.insert("xss_dom");
    }
    if text_lc.contains("sql") {
        sink_classes.insert("sql");
    }
    if text_lc.contains("upload")
        || text_lc.contains("import")
        || text_lc.contains("excel")
        || text_lc.contains("zip")
    {
        sink_classes.insert("file_upload");
    }
    if text_lc.contains("path") || text_lc.contains("lfi") || text_lc.contains("traversal") {
        sink_classes.insert("path_traversal");
    }
    if text_lc.contains("ssrf") || text_lc.contains("xxe") || text_lc.contains("xml") {
        sink_classes.insert("ssrf");
    }
    if text_lc.contains("cmd") || text_lc.contains("rce") || text_lc.contains("command") {
        sink_classes.insert("command");
    }
    if text_lc.contains("deser") || text_lc.contains("unserialize") {
        sink_classes.insert("deserialization");
    }
    if text_lc.contains("eval") {
        sink_classes.insert("raw_eval");
    }
    if text_lc.contains("injection") || text_lc.contains("file") || text_lc.contains("sink") {
        for cls in [
            "sql",
            "file_upload",
            "path_traversal",
            "ssrf",
            "command",
            "deserialization",
            "raw_eval",
        ] {
            sink_classes.insert(cls);
        }
    }

    if !sink_classes.is_empty() {
        let mut total_sinks = 0usize;
        let mut inspected_sinks = 0usize;
        let mut unread_sample: Vec<String> = Vec::new();
        for repo_cov in &matching_repos {
            let mut repo_has_gap = false;
            for &cls in &sink_classes {
                if let Some(&(done, tot)) = repo_cov.sinks_by_class.get(cls) {
                    total_sinks += tot;
                    inspected_sinks += done;
                    if done < tot {
                        repo_has_gap = true;
                    }
                }
            }
            if repo_has_gap && unread_sample.len() < 8 {
                if let Ok(prof) = broker.build_or_load_whitebox_profile(state, &repo_cov.repo_id) {
                    let read_set: BTreeSet<&str> = cov
                        .inspected_files_by_repo
                        .get(&repo_cov.repo_id)
                        .map(|v| v.iter().map(String::as_str).collect())
                        .unwrap_or_default();
                    for &cls in &sink_classes {
                        if let Some(files) = prof.sink_files_by_class.get(cls) {
                            for f in files {
                                if !read_set.contains(f.as_str()) {
                                    let item = format!("repo:{}/{} ({cls})", repo_cov.repo_id, f);
                                    if !unread_sample.contains(&item) && unread_sample.len() < 8 {
                                        unread_sample.push(item);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        if total_sinks > 0 && inspected_sinks < total_sinks {
            return Err(format!(
                "Whitebox Coverage Gate rejected `upsert_goal(id=\"{goal_id}\", status=\"completed\")`: matching sink files are only {inspected_sinks}/{total_sinks} inspected (100% required). Audit unread sink files first: [{}].",
                unread_sample.join(", ")
            ));
        }
    }

    let checks_controllers = scoped_repo_id.is_some()
        || text_lc.contains("authz")
        || text_lc.contains("rbac")
        || text_lc.contains("controller")
        || text_lc.contains("backend")
        || text_lc.contains("admin")
        || text_lc.contains("idor")
        || text_lc.contains("bola")
        || text_lc.contains("access")
        || text_lc.contains("matrix")
        || sink_classes.is_empty();
    if checks_controllers {
        let mut ctrl_total = 0usize;
        let mut ctrl_inspected = 0usize;
        let mut unread_ctrls: Vec<String> = Vec::new();
        for repo_cov in &matching_repos {
            ctrl_total += repo_cov.controllers_total;
            ctrl_inspected += repo_cov.controllers_inspected;
            for c in &repo_cov.uninspected_controllers_sample {
                if unread_ctrls.len() < 8 {
                    unread_ctrls.push(format!("repo:{}/{}", repo_cov.repo_id, c));
                }
            }
        }
        if ctrl_total > 0 && ctrl_inspected.saturating_mul(100) < ctrl_total.saturating_mul(90) {
            return Err(format!(
                "Whitebox Coverage Gate rejected `upsert_goal(id=\"{goal_id}\", status=\"completed\")`: controller coverage is {ctrl_inspected}/{ctrl_total} (< 90% required). Inspect remaining controllers first: [{}].",
                unread_ctrls.join(", ")
            ));
        }
    }

    Ok(())
}

fn collect_explicit_whitebox_slice_files(
    target: &str,
    title: &str,
    description: &str,
) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let combined = format!("{target} {title} {description}");
    for raw_tok in combined.split(|c: char| {
        c.is_whitespace() || matches!(c, ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}' | '`' | '"' | '\'' | '|')
    }) {
        let tok = raw_tok.trim().trim_end_matches(['.', ':']);
        if tok.is_empty() {
            continue;
        }
        let base = tok.rsplit('/').next().unwrap_or(tok);
        let base_lc = base.to_ascii_lowercase();
        let is_ctrl = base_lc.ends_with("controller.php")
            || base_lc.ends_with("controller.ts")
            || base_lc.ends_with("controller.js")
            || (base_lc.ends_with("controller") && base.len() > "controller".len());
        let is_vue = base_lc.ends_with(".vue");
        if is_ctrl || is_vue {
            out.insert(base.to_string());
        }
    }
    out
}
