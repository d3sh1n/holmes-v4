use super::coverage_view::{check_closed_surface_intent_guard, normalize_risk_area};
use super::hygiene::{
    detect_retest_promote_churn_intent, detect_semantic_duplicate_intent,
    find_coalescable_active_intent, is_census_or_sweep_intent, is_prohibited_captcha_solver_text,
    zero_touch_seed_prune_violation,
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
                let existing = store
                    .read_arc()
                    .ok()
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
                let goal = Goal {
                    id: goal_id,
                    parent_id: opt_str(&args, "parent_id")
                        .or_else(|| existing.as_ref().and_then(|g| g.parent_id.clone())),
                    title,
                    target: opt_str(&args, "target")
                        .or_else(|| existing.as_ref().and_then(|g| g.target.clone())),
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
                                if ex.status != IntentStatus::Open {
                                    return Err(format!(
                                        "Strategist may only prune `Open` intents (intent '{}' has status {:?})",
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
                let resolved_target = opt_str(&args, "target")
                    .or_else(|| existing.as_ref().and_then(|e| e.target.clone()));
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
                    if text_mutated
                        && is_prohibited_captcha_solver_text(&format!("{title} {description}"))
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
                        for surf_key in candidate_surface_keys_for_intent(
                            st,
                            resolved_target.as_deref(),
                            &title,
                        ) {
                            if st.opaque_pivot_count_for_surface(&surf_key)
                                >= tuning.max_opaque_pivots_per_surface
                            {
                                let now = holmes_kernel::unix_millis();
                                let def_id =
                                    format!("def-opaque-{}", sanitize_slug_id(&surf_key, "surf"));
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
                // Operator / Lead P0 Preemption (`R3.6`): intents dispatched by `Lead` on behalf of
                // the Operator jump straight to the front of the Swarm queue (`>= 400`), and non-Operator
                // actors (`Strategist`) can NEVER demote an existing `>= 400` Lead/Operator intent!
                let existing_p0_floor = existing
                    .as_ref()
                    .filter(|e| e.priority >= 400 && ctx.actor != ActorRole::Operator)
                    .map(|e| e.priority);
                let effective_prio = if let Some(floor) = existing_p0_floor {
                    raw_prio.max(floor)
                } else if ctx.actor == ActorRole::Lead
                    && matches!(status, IntentStatus::Open | IntentStatus::Claimed)
                {
                    raw_prio.max(400)
                } else if self.ablation.tactical_priority && ctx.actor == ActorRole::Strategist {
                    let is_op_or_lead_goal = goal_id.as_deref().is_some_and(|gid| {
                        cur_state_opt
                            .as_ref()
                            .is_some_and(|st| st.is_operator_or_lead_goal(gid))
                    });
                    if is_op_or_lead_goal {
                        raw_prio
                    } else {
                        raw_prio.clamp(40, 110)
                    }
                } else {
                    raw_prio
                };
                let effective_prio = if !matches!(ctx.actor, ActorRole::Operator | ActorRole::Lead)
                    && existing_p0_floor.is_none()
                    && is_census_or_sweep_intent(&intent_id, &title, &description)
                {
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
                    required_capabilities: if args.get("required_capabilities").is_some() {
                        opt_str_set(&args, "required_capabilities")
                    } else {
                        existing
                            .as_ref()
                            .map(|e| e.required_capabilities.clone())
                            .unwrap_or_default()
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
                };
                if let Some(ref st) = cur_state_opt {
                    intent.tactical_phase = st.derive_tactical_phase(&intent);
                }
                let state = store
                    .upsert_intent(ctx.actor, &ctx.actor_id, intent)
                    .map_err(|e| e.to_string())?;
                let mut out_obj =
                    json!({ "revision": state.revision, "effective_priority": effective_prio });
                if let Some(p) = spilled_brief_path {
                    out_obj["spilled_brief_path"] = Value::String(p);
                }
                if let Some(h) = spilled_brief_hash {
                    out_obj["spilled_brief_artifact_hash"] = Value::String(h);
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
