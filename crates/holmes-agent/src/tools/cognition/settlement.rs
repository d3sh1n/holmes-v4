use super::MAX_MANUAL_LEADS_PER_MODULE_MAP;
use super::coverage_view::{normalize_risk_area, resolve_or_canonicalize_risk_surface_key};
use super::hygiene::{
    auto_prune_open_intents_for_dead_end, extract_concrete_dead_end_paths,
    is_prohibited_captcha_solver_text, structured_dead_end_signature,
};
use crate::tools::{
    ToolContext, ToolExecutor, clip_utf8_bytes, intent_should_settle_as_hold_deferred, now_ms,
    opt_str, opt_str_set, opt_str_vec, req_str, resolve_artifact_hashes,
    resolve_single_artifact_hash, sanitize_slug_id, target_or_active_intent_under_pending_hold,
};
use holmes_kernel::{
    ActorRole, AnomalyLead, AnomalyLeadKind, BlockedEdge, CaseState, CaseStore, DeadEnd,
    EndpointSignal, Event, FindingStatus, FiveDimOperationKey, Gap, GapStatus, IntentKind,
    IntentStatus, OpaqueBlockerKind, PenetrationDepth, RequiredAxis, RiskCoverageEntry,
    RiskCoverageOutcome, SurfaceProfile, endpoint_path_template,
};
use holmes_runtime::RuntimeEvent;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

fn infer_opaque_blocker_from_state(
    state: &CaseState,
    hashes: &BTreeSet<String>,
    blocker_hint: Option<&str>,
) -> OpaqueBlockerKind {
    if let Some(raw) = blocker_hint.map(str::trim).filter(|s| !s.is_empty()) {
        let norm = normalize_opaque_blocker_spelling(raw);
        if let Ok(parsed) = serde_json::from_value::<OpaqueBlockerKind>(Value::String(norm)) {
            return parsed;
        }
        let lc = raw.to_ascii_lowercase();
        if lc.contains("csrf") || lc.contains("sign") {
            return OpaqueBlockerKind::CsrfOrSignature;
        }
        if lc.contains("401") || lc.contains("auth") || lc.contains("token") {
            return OpaqueBlockerKind::Auth401Expired;
        }
        if lc.contains("302") || lc.contains("redirect") || lc.contains("login") {
            return OpaqueBlockerKind::Redirect3xxLogin;
        }
        if lc.contains("waf") || lc.contains("429") || lc.contains("rate") {
            return OpaqueBlockerKind::WafOrRateLimit;
        }
        if lc.contains("encrypt") || lc.contains("cipher") {
            return OpaqueBlockerKind::EncryptedPayload;
        }
    }
    for h in hashes {
        if let Some(obs) = state.resolve_observation_by_artifact(h) {
            if obs.signal == EndpointSignal::WafBlock || obs.status == Some(429) {
                return OpaqueBlockerKind::WafOrRateLimit;
            }
            if obs.signal == EndpointSignal::Soft404 || state.is_obs_origin_fault(&obs) {
                return OpaqueBlockerKind::Soft404OrFault;
            }
            if obs.status == Some(401) {
                return OpaqueBlockerKind::Auth401Expired;
            }
            if obs.status.is_some_and(|s| (300..400).contains(&s)) {
                return OpaqueBlockerKind::Redirect3xxLogin;
            }
        }
    }
    OpaqueBlockerKind::MissingOwnerControl
}

fn blocker_looks_like_capability_tag(raw: &str) -> bool {
    let lc = raw.trim().to_ascii_lowercase();
    if lc.is_empty() {
        return false;
    }
    let norm = normalize_opaque_blocker_spelling(&lc);
    if serde_json::from_value::<OpaqueBlockerKind>(Value::String(norm)).is_ok() {
        return false;
    }
    [
        "auth_session",
        "session",
        "credential",
        "cookie",
        "token",
        "signer",
        "request_signer",
        "ssrf",
        "vpn",
        "proxy",
        "contract",
        "fixture",
        "admin",
        "mfa",
        "otp",
    ]
    .iter()
    .any(|kw| lc.contains(kw))
        || lc
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ':'))
}

impl ToolExecutor {
    pub(super) fn execute_settlement_cognition_tool(
        &self,
        ctx: &ToolContext,
        store: &CaseStore,
        tool_name: &str,
        args: Value,
    ) -> std::result::Result<(Value, Option<String>), String> {
        match tool_name {
            "record_anomaly_lead" => {
                let raw_surface = opt_str(&args, "surface_key")
                    .or_else(|| opt_str(&args, "target"))
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        "missing string argument 'surface_key' (or 'target')".to_string()
                    })?;
                let summary = req_str(&args, "summary")?;
                if is_prohibited_captcha_solver_text(&format!("{raw_surface} {summary}")) {
                    return Err(self.reject_prohibited_captcha_solver(
                        ctx,
                        Some(&raw_surface),
                        "record_anomaly_lead",
                    ));
                }
                let cur_state = store.read_arc().map_err(|e| e.to_string())?;
                let active_iid = opt_str(&args, "intent_id")
                    .or_else(|| ctx.active_intent_id.clone())
                    .filter(|s| !s.trim().is_empty());
                let intent_lead_prefix = active_iid.as_deref().map(|iid| {
                    let slug: String = sanitize_slug_id(iid, "int").chars().take(48).collect();
                    format!("lead-{slug}-")
                });
                if let Some(ref iid) = active_iid
                    && let Some(active_intent) = cur_state.intents.get(iid)
                    && active_intent.kind == IntentKind::ModuleMap
                    && let Some(ref pfx) = intent_lead_prefix
                {
                    let existing_count = cur_state
                        .anomaly_leads
                        .values()
                        .filter(|l| l.id.starts_with(pfx.as_str()))
                        .count();
                    if existing_count >= MAX_MANUAL_LEADS_PER_MODULE_MAP {
                        return Err(format!(
                            "Stage-1 ModuleMap intent '{iid}' has already registered the maximum of {MAX_MANUAL_LEADS_PER_MODULE_MAP} manual anomaly leads. Consolidate remaining clues or settle via `complete_intent(disposition=\"lead_escalated\")`."
                        ));
                    }
                }
                let kind: AnomalyLeadKind = match args.get("kind").cloned() {
                    Some(v) if !v.is_null() => serde_json::from_value(v).map_err(|e| {
                        format!(
                            "invalid `kind` ({e}); allowed: error_oracle_fast_verify, cross_role_business_leak, auth_5xx_vs_anon_4xx, state_transition_anomaly, capability_unlock, hypothesis_driven, cross_module_dataflow"
                        )
                    })?,
                    _ => AnomalyLeadKind::HypothesisDriven,
                };
                let suggested_profile: SurfaceProfile = match args.get("suggested_profile").cloned()
                {
                    Some(v) if !v.is_null() => serde_json::from_value(v).map_err(|e| {
                        format!(
                            "invalid `suggested_profile` ({e}); allowed: http_core, browser_dom, script_crypto"
                        )
                    })?,
                    _ => SurfaceProfile::HttpCore,
                };
                let mut raw_hashes = opt_str_set(&args, "evidence_hashes");
                raw_hashes.extend(opt_str_set(&args, "artifact_hashes"));
                let mut evidence_artifact_hashes: BTreeSet<String> =
                    resolve_artifact_hashes(&cur_state, raw_hashes)
                        .into_iter()
                        .filter(|h| h.len() == 64 && cur_state.artifacts.contains_key(h))
                        .take(holmes_kernel::MAX_ARTIFACT_REFS)
                        .collect();
                let footprint = active_iid
                    .as_deref()
                    .and_then(|iid| self.broker.extract_session_wire_footprint(iid).ok())
                    .unwrap_or_default();
                if evidence_artifact_hashes.is_empty() {
                    for h in &footprint.wire_artifact_hashes {
                        if h.len() == 64 && cur_state.artifacts.contains_key(h) {
                            evidence_artifact_hashes.insert(h.clone());
                            if evidence_artifact_hashes.len() >= 4 {
                                break;
                            }
                        }
                    }
                }
                let setup_chain: Vec<String> = footprint
                    .setup_chain
                    .into_iter()
                    .filter(|s| !s.trim().is_empty() && s.len() <= 128)
                    .take(holmes_kernel::MAX_ARTIFACT_REFS)
                    .collect();
                let active_role = footprint
                    .active_role
                    .filter(|r| !r.trim().is_empty() && r.len() <= 64);
                let response_skeleton_hash = evidence_artifact_hashes
                    .iter()
                    .find_map(|h| {
                        cur_state.resolve_observation_by_artifact(h).map(|obs| {
                            clip_utf8_bytes(
                                &format!(
                                    "{}:{}:{}",
                                    obs.status.unwrap_or(0),
                                    obs.body_len / 64,
                                    obs.method
                                ),
                                128,
                            )
                        })
                    })
                    .unwrap_or_default();
                let root_cause_prefix = opt_str(&args, "root_cause_prefix")
                    .map(|s| clip_utf8_bytes(s.trim(), 256))
                    .unwrap_or_default();
                let lead_id = if let Some(ref pfx) = intent_lead_prefix {
                    format!("{pfx}{}", &Uuid::new_v4().simple().to_string()[..8])
                } else {
                    opt_str(&args, "id")
                        .map(|raw| sanitize_slug_id(&raw, "lead"))
                        .unwrap_or_else(|| {
                            format!("lead-{}", &Uuid::new_v4().simple().to_string()[..10])
                        })
                };
                let surface_key = clip_utf8_bytes(&raw_surface, 512);
                let lead = AnomalyLead {
                    id: lead_id.clone(),
                    kind,
                    surface_key: surface_key.clone(),
                    summary: clip_utf8_bytes(&summary, holmes_kernel::MAX_TEXT_BYTES),
                    setup_chain: setup_chain.clone(),
                    active_role: active_role.clone(),
                    evidence_artifact_hashes,
                    response_skeleton_hash,
                    root_cause_prefix,
                    suggested_profile,
                    observed_status: args
                        .get("observed_status")
                        .and_then(Value::as_u64)
                        .and_then(|n| u16::try_from(n).ok()),
                    risk_area: opt_str(&args, "risk_area").map(|ra| {
                        holmes_kernel::normalize_risk_area(&ra)
                            .map(ToOwned::to_owned)
                            .unwrap_or_else(|| clip_utf8_bytes(ra.trim(), 64))
                    }),
                    resolved: false,
                    recorded_at_revision: 0,
                };
                let state = store
                    .record_anomaly_lead(ctx.actor, &ctx.actor_id, lead)
                    .map_err(|e| e.to_string())?;
                Ok((
                    json!({
                        "lead_id": lead_id,
                        "surface_key": surface_key,
                        "kind": kind,
                        "suggested_profile": suggested_profile,
                        "setup_chain": setup_chain,
                        "active_role": active_role,
                        "revision": state.revision,
                    }),
                    None,
                ))
            }

            "record_risk_coverage" => {
                let raw_surface_key = req_str(&args, "surface_key")?.trim().to_string();
                let raw_area = req_str(&args, "risk_area")?;
                let risk_area = normalize_risk_area(&raw_area)?;
                let outcome: RiskCoverageOutcome = serde_json::from_value(
                    args.get("outcome")
                        .cloned()
                        .ok_or("record_risk_coverage requires `outcome`")?,
                )
                .map_err(|e| {
                    format!(
                        "invalid `outcome` ({e}); allowed: no_issue_observed, ruled_out, not_applicable, needs_follow_up, reported"
                    )
                })?;
                let reason = clip_utf8_bytes(&opt_str(&args, "reason").unwrap_or_default(), 500);
                let cur_state = store.read_arc().map_err(|e| e.to_string())?;
                let raw_hashes = opt_str_set(&args, "artifact_hashes");
                let resolved_hashes: BTreeSet<String> =
                    resolve_artifact_hashes(&cur_state, raw_hashes)
                        .into_iter()
                        .filter(|h| cur_state.artifacts.contains_key(h))
                        .collect();
                let surface_key = resolve_or_canonicalize_risk_surface_key(
                    &cur_state,
                    &raw_surface_key,
                    &resolved_hashes,
                )?;
                let finding_id = opt_str(&args, "finding_id").filter(|s| !s.trim().is_empty());
                let owner_control_artifact_hash = opt_str(&args, "owner_control_artifact_hash")
                    .map(|raw| resolve_single_artifact_hash(&cur_state, &raw))
                    .filter(|s| !s.is_empty());
                let readback_artifact_hash = opt_str(&args, "readback_artifact_hash")
                    .map(|raw| resolve_single_artifact_hash(&cur_state, &raw))
                    .filter(|s| !s.is_empty());
                let inferred_guard_mechanism = opt_str(&args, "inferred_guard_mechanism")
                    .map(|s| clip_utf8_bytes(s.trim(), 256))
                    .filter(|s| !s.is_empty());
                let entry = RiskCoverageEntry {
                    surface_key: surface_key.clone(),
                    risk_area: risk_area.clone(),
                    outcome,
                    reason,
                    artifact_hashes: resolved_hashes,
                    finding_id,
                    owner_control_artifact_hash,
                    readback_artifact_hash,
                    inferred_guard_mechanism,
                    recorded_by: ctx.actor_id.clone(),
                    updated_at_revision: 0,
                };
                if self.ablation.falsification_gate
                    && matches!(
                        outcome,
                        RiskCoverageOutcome::NoIssueObserved | RiskCoverageOutcome::RuledOut
                    )
                {
                    cur_state
                        .validate_risk_coverage_wire_evidence(&entry)
                        .map_err(|e| e.to_string())?;
                }
                let canonical_key = entry.canonical_key();
                let state = store
                    .record_risk_coverage(ctx.actor, &ctx.actor_id, entry.clone())
                    .map_err(|e| e.to_string())?;
                let _ = self.broker.events().send(RuntimeEvent::CaseUpdated {
                    case_id: state.case_id.clone(),
                    revision: state.revision,
                });
                Ok((
                    json!({
                        "revision": state.revision,
                        "key": canonical_key,
                        "surface_key": surface_key,
                        "risk_area": risk_area,
                        "outcome": outcome,
                    }),
                    None,
                ))
            }

            "complete_intent" => {
                let intent_id = opt_str(&args, "intent_id")
                    .or_else(|| opt_str(&args, "id"))
                    .or_else(|| ctx.active_intent_id.clone())
                    .ok_or_else(|| "missing intent_id".to_string())?;
                let top_summary = opt_str(&args, "summary")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                let blocker_cap =
                    opt_str(&args, "blocker_capability").or_else(|| opt_str(&args, "blocker"));
                let mut art_hashes = opt_str_set(&args, "artifact_hashes");
                art_hashes.extend(opt_str_set(&args, "evidence_hashes"));

                let mut cur_state = store.read_arc().map_err(|e| e.to_string())?;
                let Some(cur_intent_init) = cur_state.intents.get(&intent_id).cloned() else {
                    return Err(format!("unknown intent '{intent_id}'"));
                };
                if ctx.actor == ActorRole::Worker {
                    let is_active_self =
                        ctx.active_intent_id.as_deref() == Some(intent_id.as_str());
                    let holds_live_lease = cur_intent_init.status == IntentStatus::Claimed
                        && cur_intent_init.claimed_by.as_deref() == Some(ctx.actor_id.as_str())
                        && cur_intent_init.lease_expires_at_ms.unwrap_or(0) > now_ms();
                    if !is_active_self && !holds_live_lease {
                        return Err(format!(
                            "Worker '{}' may only call `complete_intent` on its own actively claimed intent (got '{intent_id}')",
                            ctx.actor_id
                        ));
                    }
                }
                if cur_intent_init.status == IntentStatus::Claimed
                    && cur_intent_init.claimed_by.as_deref() != Some(ctx.actor_id.as_str())
                    && cur_intent_init.lease_expires_at_ms.unwrap_or(0) > now_ms()
                {
                    return Err(format!(
                        "intent '{intent_id}' is actively claimed by '{}' — do not close another worker's active lease",
                        cur_intent_init.claimed_by.as_deref().unwrap_or("worker")
                    ));
                }
                let target_str = cur_intent_init
                    .target
                    .clone()
                    .or_else(|| cur_state.targets.keys().next().cloned())
                    .unwrap_or_else(|| "unknown".into());
                let resolved_art_hashes = resolve_artifact_hashes(&cur_state, art_hashes);

                // Transient PendingChatHold override: if this intent experienced typed
                // `DenialKind::PendingChatHold` with 0 non-denied on-wire Succeeded HTTP probes
                // and 0 proposed findings (or its own target is currently held), defer it cleanly
                // into `IntentStatus::HoldDeferred` rather than `Completed` / `Exhausted`!
                if intent_should_settle_as_hold_deferred(
                    &cur_state,
                    &cur_intent_init,
                    &ctx.actor_id,
                    None,
                    None,
                ) {
                    let hold_msg =
                        "Deferred by transient PendingChatHold; auto-reopens if hold is released";
                    let mut settled_rev = 0u64;
                    let mut settled = false;
                    for _ in 0..8 {
                        let latest = store.read_arc().map_err(|e| e.to_string())?;
                        let Some(mut cur_intent) = latest.intents.get(&intent_id).cloned() else {
                            return Err(format!("unknown intent '{intent_id}'"));
                        };
                        if cur_intent.status == IntentStatus::Claimed
                            && cur_intent.claimed_by.as_deref() != Some(ctx.actor_id.as_str())
                            && cur_intent.lease_expires_at_ms.unwrap_or(0) > now_ms()
                        {
                            return Err(format!(
                                "intent '{intent_id}' was reclaimed by '{}' before settlement",
                                cur_intent.claimed_by.as_deref().unwrap_or("worker")
                            ));
                        }
                        let was_claimed_by_self = cur_intent.status == IntentStatus::Claimed
                            && cur_intent.claimed_by.as_deref() == Some(ctx.actor_id.as_str());
                        cur_intent.status = IntentStatus::HoldDeferred;
                        cur_intent.deferred_by_focus = false;
                        cur_intent.hold_reason = Some(hold_msg.into());
                        cur_intent.parked_by_guard = false;
                        cur_intent.fast_settlement_only = false;
                        cur_intent.claimed_by = None;
                        cur_intent.lease_expires_at_ms = None;
                        if let Some(ref sum) = top_summary {
                            cur_intent.outcome_summary = Some(clip_utf8_bytes(sum, 480));
                        }
                        for h in &resolved_art_hashes {
                            if latest.artifacts.contains_key(h) {
                                cur_intent.evidence_artifact_hashes.insert(h.clone());
                            }
                        }
                        if was_claimed_by_self {
                            let target_next = cur_intent.clone();
                            match store.settle_claimed_intent_cas(
                                &ctx.actor_id,
                                &intent_id,
                                |next| {
                                    *next = target_next.clone();
                                },
                            ) {
                                Ok(Some(st)) => {
                                    settled_rev = st.revision;
                                    settled = true;
                                    break;
                                }
                                Ok(None) => {
                                    return Err(format!(
                                        "intent '{intent_id}' is no longer claimed by '{}'",
                                        ctx.actor_id
                                    ));
                                }
                                Err(holmes_kernel::Error::Conflict { .. }) => continue,
                                Err(e) => return Err(e.to_string()),
                            }
                        } else {
                            match store.append_event(
                                latest.revision,
                                ctx.actor,
                                &ctx.actor_id,
                                Event::IntentUpserted { intent: cur_intent },
                            ) {
                                Ok(st) => {
                                    settled_rev = st.revision;
                                    settled = true;
                                    break;
                                }
                                Err(holmes_kernel::Error::Conflict { .. }) => continue,
                                Err(e) => return Err(e.to_string()),
                            }
                        }
                    }
                    if !settled {
                        return Err(format!(
                            "failed to settle intent '{intent_id}' due to concurrent ledger contention"
                        ));
                    }
                    return Ok((
                        json!({
                            "intent_id": intent_id,
                            "outcome": "hold_deferred",
                            "status": "hold_deferred",
                            "revision": settled_rev,
                        }),
                        None,
                    ));
                }

                let merge_domain_cell = opt_str(&args, "domain_cell")
                    .or_else(|| {
                        args.get("verdict")
                            .and_then(|v| v.get("domain_cell"))
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned)
                    })
                    .map(|s| clip_utf8_bytes(s.trim(), 128))
                    .filter(|s| !s.is_empty());
                let merge_risk_area = match opt_str(&args, "risk_area")
                    .or_else(|| {
                        args.get("verdict")
                            .and_then(|v| v.get("risk_area"))
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned)
                    })
                    .filter(|s| !s.trim().is_empty())
                {
                    Some(raw_ra) => Some(normalize_risk_area(&raw_ra)?),
                    None => None,
                };

                let explicit_verdict_opt = args.get("verdict").filter(|v| !v.is_null()).cloned();
                let has_flat_disposition = args
                    .get("disposition")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.trim().is_empty());

                if self.ablation.falsification_gate
                    || explicit_verdict_opt.is_some()
                    || has_flat_disposition
                {
                    let tuning = self.effective_tuning();
                    let mut validation_intent = cur_intent_init.clone();
                    if let Some(ref dc) = merge_domain_cell {
                        validation_intent.domain_cell = Some(dc.clone());
                    }
                    if let Some(ref ra) = merge_risk_area {
                        validation_intent.risk_area = Some(ra.clone());
                    }
                    for h in &resolved_art_hashes {
                        if cur_state.artifacts.contains_key(h) {
                            validation_intent.evidence_artifact_hashes.insert(h.clone());
                        }
                    }
                    validation_intent.tactical_phase =
                        cur_state.derive_tactical_phase(&validation_intent);

                    let (
                        verdict,
                        resolved_surfaces,
                        auto_downgraded,
                        mode2_disposition,
                        footprint,
                        all_valid_hashes,
                        effective_touched_ops,
                    ) = if let Some(raw_verdict_val) = explicit_verdict_opt {
                        // Mode 1: Explicit `verdict` object — preserve 100% strict validation
                        // (`is_error = true` on `validate_settlement_verdict` failure, Self-Check #12).
                        let resolved_verdict_val = resolve_verdict_json_with_fallbacks(
                            &cur_state,
                            raw_verdict_val,
                            &resolved_art_hashes,
                        );
                        let v: holmes_kernel::SettlementVerdict =
                            parse_settlement_verdict_value(resolved_verdict_val)?;
                        let surfaces = cur_state
                            .validate_settlement_verdict(
                                ctx.actor,
                                &validation_intent,
                                &v,
                                tuning.max_open_seams_per_verdict,
                            )
                            .map_err(|e| e.to_string())?;
                        let footprint = self
                            .broker
                            .apply_session_wire_footprint(ctx.actor, &ctx.actor_id, &intent_id)
                            .unwrap_or_default();
                        cur_state = store.read_arc().map_err(|e| e.to_string())?;

                        let verdict_hashes = collect_verdict_artifact_hashes(&v);
                        let mut all_valid_hashes: BTreeSet<String> = resolved_art_hashes
                            .iter()
                            .chain(verdict_hashes.iter())
                            .chain(footprint.wire_artifact_hashes.iter())
                            .chain(cur_intent_init.evidence_artifact_hashes.iter())
                            .filter(|h| {
                                h.len() == 64
                                    && (cur_state.artifacts.contains_key(*h)
                                        || cur_state.resolve_observation_by_artifact(h).is_some())
                            })
                            .cloned()
                            .collect();
                        let mut effective_touched_ops: BTreeSet<FiveDimOperationKey> =
                            footprint.touched_operations.clone();
                        for h in resolved_art_hashes
                            .iter()
                            .chain(verdict_hashes.iter())
                            .chain(footprint.wire_artifact_hashes.iter())
                        {
                            if let Some(obs) = cur_state.resolve_observation_by_artifact(h)
                                && obs.on_wire
                            {
                                effective_touched_ops.insert(
                                    FiveDimOperationKey::from_observation(
                                        &obs,
                                        cur_state.credential_epoch,
                                    ),
                                );
                                if h.len() == 64 {
                                    all_valid_hashes.insert(h.clone());
                                }
                            }
                        }
                        self.apply_explicit_intent_closures(
                            ctx,
                            store,
                            &args,
                            &intent_id,
                            &target_str,
                            top_summary.as_deref(),
                            &footprint,
                            &all_valid_hashes,
                            &effective_touched_ops,
                        )?;
                        cur_state = store.read_arc().map_err(|e| e.to_string())?;
                        (
                            v,
                            surfaces,
                            false,
                            None,
                            footprint,
                            all_valid_hashes,
                            effective_touched_ops,
                        )
                    } else {
                        // Mode 2: Flat `disposition` (or legacy top-level `outcome` without `verdict`).
                        let footprint = self
                            .broker
                            .apply_session_wire_footprint(ctx.actor, &ctx.actor_id, &intent_id)
                            .unwrap_or_default();
                        cur_state = store.read_arc().map_err(|e| e.to_string())?;

                        let mut all_valid_hashes: BTreeSet<String> = resolved_art_hashes
                            .iter()
                            .filter(|h| {
                                h.len() == 64
                                    && (cur_state.artifacts.contains_key(*h)
                                        || cur_state.resolve_observation_by_artifact(h).is_some())
                            })
                            .cloned()
                            .collect();
                        for h in &footprint.wire_artifact_hashes {
                            if h.len() == 64
                                && (cur_state.artifacts.contains_key(h)
                                    || cur_state.resolve_observation_by_artifact(h).is_some())
                            {
                                all_valid_hashes.insert(h.clone());
                            }
                        }
                        for h in &cur_intent_init.evidence_artifact_hashes {
                            if h.len() == 64
                                && (cur_state.artifacts.contains_key(h)
                                    || cur_state.resolve_observation_by_artifact(h).is_some())
                            {
                                all_valid_hashes.insert(h.clone());
                            }
                        }
                        let mut effective_touched_ops: BTreeSet<FiveDimOperationKey> =
                            footprint.touched_operations.clone();
                        for h in resolved_art_hashes
                            .iter()
                            .chain(footprint.wire_artifact_hashes.iter())
                        {
                            if let Some(obs) = cur_state.resolve_observation_by_artifact(h)
                                && obs.on_wire
                            {
                                effective_touched_ops.insert(
                                    FiveDimOperationKey::from_observation(
                                        &obs,
                                        cur_state.credential_epoch,
                                    ),
                                );
                            }
                        }
                        for h in &all_valid_hashes {
                            if cur_state.artifacts.contains_key(h) {
                                validation_intent.evidence_artifact_hashes.insert(h.clone());
                            }
                        }
                        validation_intent.tactical_phase =
                            cur_state.derive_tactical_phase(&validation_intent);

                        self.apply_explicit_intent_closures(
                            ctx,
                            store,
                            &args,
                            &intent_id,
                            &target_str,
                            top_summary.as_deref(),
                            &footprint,
                            &all_valid_hashes,
                            &effective_touched_ops,
                        )?;
                        cur_state = store.read_arc().map_err(|e| e.to_string())?;

                        let raw_disp = opt_str(&args, "disposition")
                            .map(|s| s.trim().to_ascii_lowercase())
                            .filter(|s| !s.is_empty());
                        let raw_outcome = opt_str(&args, "outcome")
                            .map(|s| s.trim().to_ascii_lowercase())
                            .filter(|s| !s.is_empty());

                        if raw_disp.is_none() {
                            let Some(ref out_s) = raw_outcome else {
                                return Err(
                                    "complete_intent requires `disposition` (`recon_mapped | finding_logged | defended | business_rule_verified | lead_escalated | blocked`)"
                                        .into(),
                                );
                            };
                            if out_s == "completed"
                                && !ctx.in_settlement_phase
                                && all_valid_hashes.is_empty()
                            {
                                return Err(
                                    "falsification_gate requires `complete_intent` to supply `disposition` with on-wire probe evidence (cannot close an untouched intent as `completed`)"
                                        .into(),
                                );
                            }
                        }

                        let session_finding_ids: BTreeSet<String> = cur_state
                            .findings
                            .values()
                            .filter(|f| {
                                f.status != FindingStatus::Rejected
                                    && (f.proposed_by == ctx.actor_id
                                        || (!all_valid_hashes.is_empty()
                                            && !f.artifact_hashes.is_disjoint(&all_valid_hashes)))
                            })
                            .map(|f| f.id.clone())
                            .collect();

                        let eff_disp = match raw_disp.as_deref() {
                            Some(
                                d @ ("recon_mapped"
                                | "finding_logged"
                                | "defended"
                                | "business_rule_verified"
                                | "lead_escalated"
                                | "blocked"),
                            ) => d.to_string(),
                            Some(other) => {
                                return Err(format!(
                                    "invalid `disposition` '{other}'; allowed: recon_mapped, finding_logged, defended, business_rule_verified, lead_escalated, blocked"
                                ));
                            }
                            None => match raw_outcome.as_deref() {
                                Some("parked" | "dead_end") => "blocked".to_string(),
                                Some("escalate") => "lead_escalated".to_string(),
                                Some("completed") => {
                                    if !session_finding_ids.is_empty() {
                                        "finding_logged".to_string()
                                    } else if matches!(
                                        cur_intent_init.kind,
                                        IntentKind::Explore | IntentKind::ModuleMap
                                    ) {
                                        "recon_mapped".to_string()
                                    } else {
                                        "defended".to_string()
                                    }
                                }
                                Some(other) => {
                                    return Err(format!("invalid `outcome` '{other}'"));
                                }
                                None => "blocked".to_string(),
                            },
                        };

                        if raw_outcome.as_deref() == Some("dead_end") {
                            let norm_tgt = holmes_kernel::normalize_web_origin_url(&target_str)
                                .unwrap_or_else(|| target_str.clone());
                            let under_hold = target_or_active_intent_under_pending_hold(
                                &cur_state,
                                Some(intent_id.as_str()),
                                &target_str,
                                &norm_tgt,
                                &format!("intent:{intent_id}"),
                                top_summary.as_deref().unwrap_or(""),
                                &all_valid_hashes,
                            );
                            let has_non_opaque =
                                all_valid_hashes.iter().any(|h| {
                                    cur_state.resolve_observation_by_artifact(h).is_some_and(
                                        |obs| !cur_state.is_obs_default_outer_gate_block(&obs),
                                    )
                                });
                            if has_non_opaque && !under_hold {
                                let _ = store.record_dead_end(
                                    ctx.actor,
                                    &ctx.actor_id,
                                    DeadEnd {
                                        fingerprint: format!("intent:{intent_id}"),
                                        target: target_str.clone(),
                                        reason: clip_utf8_bytes(
                                            top_summary.as_deref().unwrap_or("Dead end"),
                                            240,
                                        ),
                                        artifact_hashes: all_valid_hashes
                                            .iter()
                                            .filter(|h| cur_state.artifacts.contains_key(*h))
                                            .take(holmes_kernel::MAX_ARTIFACT_REFS)
                                            .cloned()
                                            .collect(),
                                        recorded_at_revision: 0,
                                    },
                                );
                                cur_state = store.read_arc().map_err(|e| e.to_string())?;
                            }
                        }

                        let summary_text = top_summary
                            .clone()
                            .filter(|s| !s.trim().is_empty())
                            .unwrap_or_else(|| format!("Settled {intent_id} ({eff_disp})"));
                        let capped_hashes: BTreeSet<String> = all_valid_hashes
                            .iter()
                            .filter(|h| cur_state.artifacts.contains_key(*h))
                            .take(holmes_kernel::MAX_ARTIFACT_REFS)
                            .cloned()
                            .collect();
                        let is_recon_intent = matches!(
                            cur_intent_init.kind,
                            IntentKind::Explore | IntentKind::ModuleMap
                        );
                        let build_fallback_verdict =
                            |st: &CaseState, blocker_override: Option<OpaqueBlockerKind>| {
                                if is_recon_intent && !capped_hashes.is_empty() {
                                    holmes_kernel::SettlementVerdict::ReconMapped {
                                        summary: clip_utf8_bytes(&summary_text, 500),
                                        surface_artifact_hashes: capped_hashes.clone(),
                                    }
                                } else {
                                    let mut blk = blocker_override.unwrap_or_else(|| {
                                        infer_opaque_blocker_from_state(
                                            st,
                                            &all_valid_hashes,
                                            blocker_cap.as_deref(),
                                        )
                                    });
                                    if blk.is_transient() {
                                        blk = OpaqueBlockerKind::Soft404OrFault;
                                    }
                                    holmes_kernel::SettlementVerdict::Opaque {
                                        blocker: blk,
                                        pivot_plan: clip_utf8_bytes(&summary_text, 500),
                                        raw_hashes: capped_hashes.clone(),
                                    }
                                }
                            };

                        let mut downgraded = false;
                        let chosen_verdict = match eff_disp.as_str() {
                            "finding_logged" => {
                                if session_finding_ids.is_empty() {
                                    if !ctx.in_settlement_phase {
                                        return Err(
                                            "disposition='finding_logged' requires registering at least one Finding via `propose_finding` first."
                                                .into(),
                                        );
                                    }
                                    downgraded = true;
                                    build_fallback_verdict(&cur_state, None)
                                } else {
                                    let mut ev = capped_hashes.clone();
                                    for fid in &session_finding_ids {
                                        if let Some(f) = cur_state.findings.get(fid) {
                                            for fh in &f.artifact_hashes {
                                                if ev.len() < holmes_kernel::MAX_ARTIFACT_REFS {
                                                    ev.insert(fh.clone());
                                                }
                                            }
                                        }
                                    }
                                    holmes_kernel::SettlementVerdict::Broken {
                                        finding_ids: session_finding_ids
                                            .iter()
                                            .take(32)
                                            .cloned()
                                            .collect(),
                                        evidence_hashes: ev,
                                    }
                                }
                            }

                            "recon_mapped" | "lead_escalated" => {
                                if !session_finding_ids.is_empty() && !is_recon_intent {
                                    let mut ev = capped_hashes.clone();
                                    for fid in &session_finding_ids {
                                        if let Some(f) = cur_state.findings.get(fid) {
                                            for fh in &f.artifact_hashes {
                                                if ev.len() < holmes_kernel::MAX_ARTIFACT_REFS {
                                                    ev.insert(fh.clone());
                                                }
                                            }
                                        }
                                    }
                                    holmes_kernel::SettlementVerdict::Broken {
                                        finding_ids: session_finding_ids
                                            .iter()
                                            .take(32)
                                            .cloned()
                                            .collect(),
                                        evidence_hashes: ev,
                                    }
                                } else if is_recon_intent {
                                    holmes_kernel::SettlementVerdict::ReconMapped {
                                        summary: clip_utf8_bytes(&summary_text, 500),
                                        surface_artifact_hashes: capped_hashes.clone(),
                                    }
                                } else {
                                    build_fallback_verdict(&cur_state, None)
                                }
                            }

                            "defended" | "business_rule_verified" => {
                                let on_wire_hashes: BTreeSet<String> = all_valid_hashes
                                    .iter()
                                    .filter(|h| {
                                        cur_state
                                            .resolve_observation_by_artifact(h)
                                            .is_some_and(|o| o.on_wire)
                                    })
                                    .cloned()
                                    .collect();
                                if eff_disp == "business_rule_verified"
                                    && on_wire_hashes.is_empty()
                                    && !ctx.in_settlement_phase
                                {
                                    return Err(
                                        "disposition='business_rule_verified' requires at least 1 on-wire `evidence_hashes` artifact."
                                            .into(),
                                    );
                                }

                                // Collect missing symmetric headers/body keys from session footprint + state observations.
                                let mut missing_sym: BTreeSet<String> = BTreeSet::new();
                                for hdrs in footprint.missing_symmetric_headers_by_op.values() {
                                    for h in hdrs {
                                        missing_sym.insert(h.clone());
                                    }
                                }
                                for keys in footprint.missing_symmetric_body_keys_by_op.values() {
                                    for k in keys {
                                        missing_sym.insert(k.clone());
                                    }
                                }

                                let mut guard_hashes: BTreeSet<String> = BTreeSet::new();
                                for gh_set in footprint.guard_deny_by_op.values() {
                                    for gh in gh_set {
                                        if cur_state.artifacts.contains_key(gh)
                                            || cur_state
                                                .resolve_observation_by_artifact(gh)
                                                .is_some()
                                        {
                                            guard_hashes.insert(gh.clone());
                                        }
                                    }
                                }
                                let mut owner_hash_opt: Option<String> = footprint
                                    .owner_control_by_op
                                    .values()
                                    .find(|h| {
                                        cur_state.artifacts.contains_key(*h)
                                            || cur_state
                                                .resolve_observation_by_artifact(h)
                                                .is_some()
                                    })
                                    .cloned();

                                // Pair observations directly from `cur_state` when `guard_hashes` or `owner_hash_opt`
                                // spans exchanges captured outside `footprint.guard_deny_by_op`.
                                for h in &on_wire_hashes {
                                    if let Some(obs) = cur_state.resolve_observation_by_artifact(h)
                                    {
                                        let is_guard_deny = !cur_state
                                            .is_obs_default_business_success(&obs)
                                            && !cur_state.is_obs_default_outer_gate_block(&obs);
                                        if is_guard_deny {
                                            guard_hashes.insert(h.clone());
                                            // Check Case-wide owner 2xx baseline parity on same (origin, path_template, method).
                                            let g_orig = holmes_kernel::normalize_web_origin_url(
                                                &obs.origin,
                                            )
                                            .unwrap_or_else(|| obs.origin.trim().to_string());
                                            let g_hdrs: BTreeSet<String> = obs
                                                .req_header_names
                                                .iter()
                                                .map(|x| x.trim().to_ascii_lowercase())
                                                .collect();
                                            for rec in cur_state.executions.values().rev() {
                                                let Some(ref o_obs) = rec.endpoint else {
                                                    continue;
                                                };
                                                let o_orig =
                                                    holmes_kernel::normalize_web_origin_url(
                                                        &o_obs.origin,
                                                    )
                                                    .unwrap_or_else(|| {
                                                        o_obs.origin.trim().to_string()
                                                    });
                                                if o_orig == g_orig
                                                    && o_obs.path_template == obs.path_template
                                                    && o_obs
                                                        .method
                                                        .eq_ignore_ascii_case(&obs.method)
                                                    && !o_obs.role.eq_ignore_ascii_case(&obs.role)
                                                    && cur_state
                                                        .is_obs_strict_physical_business_success(
                                                            o_obs,
                                                        )
                                                {
                                                    if owner_hash_opt.is_none() {
                                                        owner_hash_opt = o_obs
                                                            .artifact_hash
                                                            .clone()
                                                            .or_else(|| {
                                                                rec.artifact_hashes
                                                                    .iter()
                                                                    .next()
                                                                    .cloned()
                                                            });
                                                    }
                                                    for mh in o_obs
                                                        .non_credential_custom_headers()
                                                        .difference(&g_hdrs)
                                                    {
                                                        missing_sym.insert(mh.clone());
                                                    }
                                                    for mk in o_obs
                                                        .req_body_keys
                                                        .difference(&obs.req_body_keys)
                                                    {
                                                        missing_sym.insert(mk.clone());
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }

                                if guard_hashes.is_empty() && eff_disp == "business_rule_verified" {
                                    for h in on_wire_hashes.iter().take(16) {
                                        guard_hashes.insert(h.clone());
                                    }
                                }

                                if !missing_sym.is_empty() {
                                    let missing_vec: Vec<String> =
                                        missing_sym.into_iter().collect();
                                    if eff_disp == "defended" && !ctx.in_settlement_phase {
                                        let first_nudge = self
                                            .anti_masking_nudged_intents
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner())
                                            .insert(intent_id.clone());
                                        if first_nudge {
                                            return Err(format!(
                                                "Anti-masking check: owner 2xx baseline carried headers/keys {:?} omitted in cross-role probe. Replay 1 symmetric request with matching headers/keys, or settle with disposition='blocked'.",
                                                missing_vec
                                            ));
                                        }
                                    }
                                    downgraded = true;
                                    build_fallback_verdict(
                                        &cur_state,
                                        Some(OpaqueBlockerKind::CsrfOrSignature),
                                    )
                                } else {
                                    let cand_narrowed =
                                        holmes_kernel::SettlementVerdict::Narrowed {
                                            inferred_guard_mechanism: clip_utf8_bytes(
                                                &summary_text,
                                                500,
                                            ),
                                            open_seams: Vec::new(),
                                            guard_evidence_hashes: guard_hashes
                                                .into_iter()
                                                .take(holmes_kernel::MAX_ARTIFACT_REFS)
                                                .collect(),
                                            owner_control_artifact_hash: owner_hash_opt,
                                            canary_artifact_hash: None,
                                            readback_artifact_hash: None,
                                            charter_ref: None,
                                        };
                                    match cur_state.validate_settlement_verdict(
                                        ctx.actor,
                                        &validation_intent,
                                        &cand_narrowed,
                                        tuning.max_open_seams_per_verdict,
                                    ) {
                                        Ok(_) => cand_narrowed,
                                        Err(err) => {
                                            let err_s = err.to_string();
                                            let is_sym_parity_err = err_s.contains(
                                                "omitted custom/anti-CSRF request headers",
                                            ) || err_s
                                                .contains("omitted top-level JSON body keys")
                                                || err_s.contains("omitted Content-Type header");
                                            if is_sym_parity_err
                                                && eff_disp == "defended"
                                                && !ctx.in_settlement_phase
                                            {
                                                let first_nudge = self
                                                    .anti_masking_nudged_intents
                                                    .lock()
                                                    .unwrap_or_else(|e| e.into_inner())
                                                    .insert(intent_id.clone());
                                                if first_nudge {
                                                    return Err(format!(
                                                        "Anti-masking check: {err_s} Replay 1 symmetric request with matching headers/keys, or settle with disposition='blocked'."
                                                    ));
                                                }
                                            }
                                            downgraded = true;
                                            let blk = if is_sym_parity_err {
                                                Some(OpaqueBlockerKind::CsrfOrSignature)
                                            } else {
                                                None
                                            };
                                            build_fallback_verdict(&cur_state, blk)
                                        }
                                    }
                                }
                            }

                            _ => {
                                // `"blocked"` (and legacy `"parked"` / `"dead_end"`):
                                let use_gate_blocked = raw_outcome.as_deref() == Some("parked")
                                    || blocker_cap
                                        .as_deref()
                                        .is_some_and(blocker_looks_like_capability_tag);
                                if use_gate_blocked {
                                    let cap_clean = blocker_cap
                                        .clone()
                                        .map(|c| clip_utf8_bytes(c.trim(), 128))
                                        .filter(|c| !c.is_empty());
                                    if let Some(ref cap) = cap_clean
                                        && !target_str.is_empty()
                                        && target_str != "unknown"
                                    {
                                        let _ = store.upsert_blocked_edge(
                                            ctx.actor,
                                            &ctx.actor_id,
                                            BlockedEdge {
                                                surface_key: clip_utf8_bytes(&target_str, 512),
                                                required_capability: cap.clone(),
                                                reason: clip_utf8_bytes(&summary_text, 500),
                                                credential_epoch: cur_state.credential_epoch,
                                                waived: false,
                                            },
                                        );
                                        cur_state = store.read_arc().map_err(|e| e.to_string())?;
                                    }
                                    holmes_kernel::SettlementVerdict::GateBlocked {
                                        blocker_capability: cap_clean,
                                        reason: clip_utf8_bytes(&summary_text, 500),
                                    }
                                } else {
                                    build_fallback_verdict(&cur_state, None)
                                }
                            }
                        };

                        match cur_state.validate_settlement_verdict(
                            ctx.actor,
                            &validation_intent,
                            &chosen_verdict,
                            tuning.max_open_seams_per_verdict,
                        ) {
                            Ok(surfaces) => (
                                chosen_verdict,
                                surfaces,
                                downgraded,
                                Some(eff_disp),
                                footprint,
                                all_valid_hashes,
                                effective_touched_ops,
                            ),
                            Err(_) => {
                                let safe_opaque = holmes_kernel::SettlementVerdict::Opaque {
                                    blocker: OpaqueBlockerKind::UnknownDialect,
                                    pivot_plan: clip_utf8_bytes(&summary_text, 500),
                                    raw_hashes: BTreeSet::new(),
                                };
                                (
                                    safe_opaque,
                                    Vec::new(),
                                    true,
                                    Some(eff_disp),
                                    footprint,
                                    all_valid_hashes,
                                    effective_touched_ops,
                                )
                            }
                        }
                    };

                    if let holmes_kernel::SettlementVerdict::GateBlocked {
                        ref blocker_capability,
                        ref reason,
                        ..
                    } = verdict
                    {
                        let eff_cap = blocker_capability
                            .clone()
                            .or_else(|| blocker_cap.clone())
                            .filter(|c| !c.trim().is_empty());
                        if let Some(ref cap) = eff_cap {
                            let gap_id = format!(
                                "gap-{}-{}",
                                intent_id
                                    .chars()
                                    .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                                    .take(18)
                                    .collect::<String>(),
                                cap.chars()
                                    .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                                    .take(14)
                                    .collect::<String>()
                                    .to_ascii_lowercase()
                            );
                            let _ = store.upsert_gap(
                                ctx.actor,
                                &ctx.actor_id,
                                Gap {
                                    id: gap_id,
                                    target: target_str.clone(),
                                    target_invariant_id: None,
                                    description: clip_utf8_bytes(reason, 4000),
                                    required_capability: cap.clone(),
                                    status: GapStatus::Open,
                                    bridged_by_primitive_ids: BTreeSet::new(),
                                    updated_at_revision: 0,
                                },
                            );
                        }
                    }

                    let eff_risk_area = merge_risk_area
                        .clone()
                        .or_else(|| cur_intent_init.risk_area.clone());

                    // 1-Shot Mandatory Physical Axis Reminder (`B1`):
                    if !ctx.in_settlement_phase
                        && !matches!(
                            verdict,
                            holmes_kernel::SettlementVerdict::Broken { .. }
                                | holmes_kernel::SettlementVerdict::Opaque { .. }
                                | holmes_kernel::SettlementVerdict::GateBlocked { .. }
                        )
                    {
                        let latest_check = store.read_arc().map_err(|e| e.to_string())?;
                        let has_intent_finding = latest_check.findings.values().any(|f| {
                            f.status != FindingStatus::Rejected
                                && ((!all_valid_hashes.is_empty()
                                    && (!f.artifact_hashes.is_disjoint(&all_valid_hashes)
                                        || f.instances.iter().any(|inst| {
                                            !inst.artifact_hashes.is_disjoint(&all_valid_hashes)
                                        })))
                                    || (f.proposed_by == ctx.actor_id
                                        && f.proposed_at_revision
                                            >= cur_intent_init.updated_at_revision))
                        });
                        if !has_intent_finding {
                            let mut narrowed_idor_closed_surfaces: BTreeSet<String> =
                                BTreeSet::new();
                            if let holmes_kernel::SettlementVerdict::Narrowed {
                                ref inferred_guard_mechanism,
                                ref guard_evidence_hashes,
                                ref owner_control_artifact_hash,
                                ref readback_artifact_hash,
                                ..
                            } = verdict
                                && self.ablation.risk_coverage_ledger
                                && eff_risk_area.as_deref() == Some("idor_bac")
                            {
                                for rc in build_validated_narrowed_risk_entries(
                                    &latest_check,
                                    &ctx.actor_id,
                                    "idor_bac",
                                    inferred_guard_mechanism,
                                    guard_evidence_hashes,
                                    owner_control_artifact_hash,
                                    readback_artifact_hash,
                                    &footprint.owner_control_by_op,
                                ) {
                                    narrowed_idor_closed_surfaces.insert(rc.surface_key);
                                }
                            }
                            let mut unclosed_summary: Vec<String> = Vec::new();
                            for op_key in &effective_touched_ops {
                                if let Some(rec) = latest_check.penetration_ledger.get(op_key)
                                    && rec.depth == PenetrationDepth::HandlerReached
                                {
                                    let missing: Vec<RequiredAxis> = rec
                                        .required_axes
                                        .difference(&rec.evaluated_axes)
                                        .copied()
                                        .filter(|ax| {
                                            !(*ax == RequiredAxis::AuthzCrossRole
                                                && narrowed_idor_closed_surfaces
                                                    .contains(&op_key.surface_label()))
                                        })
                                        .collect();
                                    if !missing.is_empty() {
                                        unclosed_summary.push(format!(
                                            "{} (missing {:?})",
                                            op_key.surface_label(),
                                            missing
                                        ));
                                    }
                                }
                            }
                            if !unclosed_summary.is_empty()
                                && self
                                    .mandatory_axis_nudged_intents
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .insert(intent_id.clone())
                            {
                                return Err(format!(
                                    "Mandatory physical axis reminder (1-shot): touched operation(s) {:?} reached handler but still have unclosed mandatory physical axes. Run the cross-role probe and pass `verified_surface_coverages` / `satisfied_axes`, or pass `not_applicable_axes` with rationale in `summary` if structurally single-principal/public.",
                                    unclosed_summary
                                ));
                            }
                        }
                    }

                    let mut settled_rev = 0u64;
                    let mut settled = false;
                    let mut outcome_label = "completed";
                    for _ in 0..8 {
                        let latest = store.read_arc().map_err(|e| e.to_string())?;
                        let Some(mut cur_intent) = latest.intents.get(&intent_id).cloned() else {
                            return Err(format!("unknown intent '{intent_id}'"));
                        };
                        if cur_intent.status == IntentStatus::Claimed
                            && cur_intent.claimed_by.as_deref() != Some(ctx.actor_id.as_str())
                            && cur_intent.lease_expires_at_ms.unwrap_or(0) > now_ms()
                        {
                            return Err(format!(
                                "intent '{intent_id}' was reclaimed by '{}' before settlement",
                                cur_intent.claimed_by.as_deref().unwrap_or("worker")
                            ));
                        }
                        let was_claimed_by_self = cur_intent.status == IntentStatus::Claimed
                            && cur_intent.claimed_by.as_deref() == Some(ctx.actor_id.as_str());
                        if let Some(ref dc) = merge_domain_cell {
                            cur_intent.domain_cell = Some(dc.clone());
                        }
                        if let Some(ref ra) = merge_risk_area {
                            cur_intent.risk_area = Some(ra.clone());
                        }
                        cur_intent.parked_by_guard = false;
                        cur_intent.fast_settlement_only = false;
                        for h in &resolved_art_hashes {
                            if latest.artifacts.contains_key(h) {
                                cur_intent.evidence_artifact_hashes.insert(h.clone());
                            }
                        }
                        cur_intent.claimed_by = None;
                        cur_intent.lease_expires_at_ms = None;

                        match verdict {
                            holmes_kernel::SettlementVerdict::ReconMapped {
                                ref summary, ..
                            } => {
                                outcome_label = "recon_mapped";
                                cur_intent.status = IntentStatus::Completed;
                                let eff_sum = top_summary
                                    .as_deref()
                                    .filter(|s| !s.is_empty())
                                    .unwrap_or(summary.as_str());
                                cur_intent.outcome_summary = Some(clip_utf8_bytes(eff_sum, 480));
                            }
                            holmes_kernel::SettlementVerdict::Broken {
                                ref finding_ids, ..
                            } => {
                                outcome_label = "broken";
                                cur_intent.status = IntentStatus::Completed;
                                let joined = finding_ids
                                    .iter()
                                    .map(String::as_str)
                                    .collect::<Vec<_>>()
                                    .join(", ");
                                let eff_sum = top_summary.clone().unwrap_or_else(|| {
                                    format!("Confirmed broken invariant(s): {joined}")
                                });
                                cur_intent.outcome_summary = Some(clip_utf8_bytes(&eff_sum, 480));
                            }
                            holmes_kernel::SettlementVerdict::Narrowed {
                                ref inferred_guard_mechanism,
                                ref open_seams,
                                ref guard_evidence_hashes,
                                ref owner_control_artifact_hash,
                                ref readback_artifact_hash,
                                ..
                            } => {
                                outcome_label = "narrowed";
                                cur_intent.status = IntentStatus::Completed;
                                for h in guard_evidence_hashes.iter() {
                                    if latest.artifacts.contains_key(h) {
                                        cur_intent.evidence_artifact_hashes.insert(h.clone());
                                    }
                                }
                                if let Some(h) = owner_control_artifact_hash.as_ref()
                                    && latest.artifacts.contains_key(h)
                                {
                                    cur_intent.evidence_artifact_hashes.insert(h.clone());
                                }
                                if let Some(h) = readback_artifact_hash.as_ref()
                                    && latest.artifacts.contains_key(h)
                                {
                                    cur_intent.evidence_artifact_hashes.insert(h.clone());
                                }
                                let seams_vec: Vec<&str> =
                                    open_seams.iter().map(String::as_str).collect();
                                let eff_sum = top_summary.clone().unwrap_or_else(|| {
                                    if seams_vec.is_empty() {
                                        inferred_guard_mechanism.clone()
                                    } else {
                                        format!(
                                            "{inferred_guard_mechanism} (open_seams: {})",
                                            seams_vec.join("; ")
                                        )
                                    }
                                });
                                cur_intent.outcome_summary = Some(clip_utf8_bytes(&eff_sum, 480));
                            }
                            holmes_kernel::SettlementVerdict::Opaque {
                                ref blocker,
                                ref pivot_plan,
                                ref raw_hashes,
                                ..
                            } => {
                                outcome_label = "opaque";
                                for h in raw_hashes.iter() {
                                    if latest.artifacts.contains_key(h) {
                                        cur_intent.evidence_artifact_hashes.insert(h.clone());
                                    }
                                }
                                if blocker.is_transient() && cur_intent.attempt_count < 2 {
                                    cur_intent.status = IntentStatus::Open;
                                    cur_intent.attempt_count =
                                        cur_intent.attempt_count.saturating_add(1);
                                    cur_intent.escalation_tier = cur_intent.escalation_tier.max(1);
                                    cur_intent.outcome_summary = Some(clip_utf8_bytes(
                                        &format!("[TRANSIENT OPAQUE {:?}] {}", blocker, pivot_plan),
                                        480,
                                    ));
                                } else {
                                    cur_intent.status = IntentStatus::Exhausted;
                                    cur_intent.attempt_count =
                                        cur_intent.attempt_count.saturating_add(1);
                                    cur_intent.outcome_summary = Some(clip_utf8_bytes(
                                        &format!("[OPAQUE {:?}] {}", blocker, pivot_plan),
                                        480,
                                    ));
                                }
                            }
                            holmes_kernel::SettlementVerdict::GateBlocked {
                                ref blocker_capability,
                                ref reason,
                                ..
                            } => {
                                outcome_label = "gate_blocked";
                                cur_intent.status = IntentStatus::Parked;
                                cur_intent.outcome_summary = Some(clip_utf8_bytes(reason, 480));
                                let eff_cap = blocker_capability
                                    .clone()
                                    .or_else(|| blocker_cap.clone())
                                    .filter(|c| !c.trim().is_empty());
                                if let Some(cap) = eff_cap {
                                    let gap_id = format!(
                                        "gap-{}-{}",
                                        intent_id
                                            .chars()
                                            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                                            .take(18)
                                            .collect::<String>(),
                                        cap.chars()
                                            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                                            .take(14)
                                            .collect::<String>()
                                            .to_ascii_lowercase()
                                    );
                                    cur_intent.required_capabilities.insert(cap);
                                    cur_intent.fills_gap_ids.insert(gap_id);
                                }
                            }
                        }
                        cur_intent.settlement_verdict = Some(verdict.clone());
                        cur_intent.tactical_phase = latest.derive_tactical_phase(&cur_intent);

                        if was_claimed_by_self {
                            let target_next = cur_intent.clone();
                            match store.settle_claimed_intent_cas(
                                &ctx.actor_id,
                                &intent_id,
                                |next| {
                                    *next = target_next.clone();
                                },
                            ) {
                                Ok(Some(st)) => {
                                    settled_rev = st.revision;
                                    settled = true;
                                    break;
                                }
                                Ok(None) => {
                                    return Err(format!(
                                        "intent '{intent_id}' is no longer claimed by '{}'",
                                        ctx.actor_id
                                    ));
                                }
                                Err(holmes_kernel::Error::Conflict { .. }) => continue,
                                Err(e) => return Err(e.to_string()),
                            }
                        } else {
                            match store.append_event(
                                latest.revision,
                                ctx.actor,
                                &ctx.actor_id,
                                Event::IntentUpserted { intent: cur_intent },
                            ) {
                                Ok(st) => {
                                    settled_rev = st.revision;
                                    settled = true;
                                    break;
                                }
                                Err(holmes_kernel::Error::Conflict { .. }) => continue,
                                Err(e) => return Err(e.to_string()),
                            }
                        }
                    }
                    if !settled {
                        return Err(format!(
                            "failed to settle intent '{intent_id}' due to concurrent ledger contention"
                        ));
                    }

                    // Post-settlement ledger projections (`Narrowed` RiskCoverageEntry & `Opaque` DeferredDirection).
                    if let holmes_kernel::SettlementVerdict::Narrowed {
                        ref inferred_guard_mechanism,
                        ref guard_evidence_hashes,
                        ref owner_control_artifact_hash,
                        ref readback_artifact_hash,
                        ..
                    } = verdict
                        && self.ablation.risk_coverage_ledger
                        && let Some(ra) = eff_risk_area
                    {
                        let latest_state = store.read_arc().map_err(|e| e.to_string())?;
                        for rc_entry in build_validated_narrowed_risk_entries(
                            &latest_state,
                            &ctx.actor_id,
                            &ra,
                            inferred_guard_mechanism,
                            guard_evidence_hashes,
                            owner_control_artifact_hash,
                            readback_artifact_hash,
                            &footprint.owner_control_by_op,
                        ) {
                            if let Ok(st_rc) =
                                store.record_risk_coverage(ctx.actor, &ctx.actor_id, rc_entry)
                            {
                                settled_rev = st_rc.revision;
                            }
                        }
                    }

                    if let holmes_kernel::SettlementVerdict::Opaque {
                        ref blocker,
                        ref pivot_plan,
                        ..
                    } = verdict
                        && !blocker.is_transient()
                    {
                        let mut surf_candidates: Vec<String> = resolved_surfaces
                            .iter()
                            .map(|(orig, path_tmpl, _)| format!("{orig}{path_tmpl}"))
                            .collect();
                        if let Some(ref tgt) = cur_intent_init.target
                            && !tgt.trim().is_empty()
                            && !surf_candidates.contains(&tgt.trim().to_string())
                        {
                            surf_candidates.push(tgt.trim().to_string());
                        }
                        for surf_key in surf_candidates {
                            let prev_count = cur_state.opaque_pivot_count_for_surface(&surf_key);
                            if prev_count.saturating_add(1) >= tuning.max_opaque_pivots_per_surface
                            {
                                let now = holmes_kernel::unix_millis();
                                let def_id =
                                    format!("def-opaque-{}", sanitize_slug_id(&surf_key, "surf"));
                                let deferral = holmes_kernel::DeferredDirection {
                                    id: def_id,
                                    workstream: clip_utf8_bytes(
                                        &format!("External/opaque blocker on {surf_key}"),
                                        240,
                                    ),
                                    kind: holmes_kernel::DeferralKind::Deferred,
                                    reason: clip_utf8_bytes(
                                        &format!(
                                            "Surface '{surf_key}' accumulated >= {} Opaque settlements ({:?}: {}).",
                                            tuning.max_opaque_pivots_per_surface,
                                            blocker,
                                            pivot_plan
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
                                if let Ok(st_def) = store.record_deferred_direction(
                                    ActorRole::Runtime,
                                    "opaque-blocker-guard",
                                    deferral,
                                ) {
                                    settled_rev = st_def.revision;
                                }
                                break;
                            }
                        }
                    }

                    let mut res_obj = json!({
                        "intent_id": intent_id,
                        "outcome": outcome_label,
                        "revision": settled_rev,
                    });
                    if let Some(disp) = mode2_disposition {
                        res_obj["disposition"] = Value::String(disp);
                        res_obj["auto_downgraded"] = Value::Bool(auto_downgraded);
                    }
                    return Ok((res_obj, None));
                }

                let outcome = req_str(&args, "outcome")?;
                let summary = req_str(&args, "summary")?;

                match outcome.as_str() {
                    "parked" => {
                        if let Some(ref cap) = blocker_cap
                            && !cap.trim().is_empty()
                        {
                            let gap_id = format!(
                                "gap-{}-{}",
                                intent_id
                                    .chars()
                                    .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                                    .take(18)
                                    .collect::<String>(),
                                cap.chars()
                                    .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                                    .take(14)
                                    .collect::<String>()
                                    .to_ascii_lowercase()
                            );
                            let _ = store.upsert_gap(
                                ctx.actor,
                                &ctx.actor_id,
                                Gap {
                                    id: gap_id,
                                    target: target_str.clone(),
                                    target_invariant_id: None,
                                    description: summary.clone(),
                                    required_capability: cap.clone(),
                                    status: GapStatus::Open,
                                    bridged_by_primitive_ids: BTreeSet::new(),
                                    updated_at_revision: 0,
                                },
                            );
                        }
                    }
                    "dead_end" => {
                        let norm_tgt = holmes_kernel::normalize_web_origin_url(&target_str)
                            .unwrap_or_else(|| target_str.clone());
                        if !target_or_active_intent_under_pending_hold(
                            &cur_state,
                            Some(intent_id.as_str()),
                            &target_str,
                            &norm_tgt,
                            &format!("intent:{intent_id}"),
                            &summary,
                            &resolved_art_hashes,
                        ) {
                            let _ = store.record_dead_end(
                                ctx.actor,
                                &ctx.actor_id,
                                DeadEnd {
                                    fingerprint: format!("intent:{intent_id}"),
                                    target: target_str.clone(),
                                    reason: summary.chars().take(240).collect(),
                                    artifact_hashes: resolved_art_hashes.clone(),
                                    recorded_at_revision: 0,
                                },
                            );
                        }
                    }
                    _ => {}
                }

                // Settle with CAS retry so concurrent non-conflicting events don't fail,
                // while a reclaimed lease by another worker is NEVER clobbered (#55.8).
                let mut settled_rev = 0u64;
                let mut settled = false;
                for _ in 0..8 {
                    let latest = store.read_arc().map_err(|e| e.to_string())?;
                    let Some(mut cur_intent) = latest.intents.get(&intent_id).cloned() else {
                        return Err(format!("unknown intent '{intent_id}'"));
                    };
                    if cur_intent.status == IntentStatus::Claimed
                        && cur_intent.claimed_by.as_deref() != Some(ctx.actor_id.as_str())
                        && cur_intent.lease_expires_at_ms.unwrap_or(0) > now_ms()
                    {
                        return Err(format!(
                            "intent '{intent_id}' was reclaimed by '{}' before settlement",
                            cur_intent.claimed_by.as_deref().unwrap_or("worker")
                        ));
                    }
                    let was_claimed_by_self = cur_intent.status == IntentStatus::Claimed
                        && cur_intent.claimed_by.as_deref() == Some(ctx.actor_id.as_str());
                    cur_intent.outcome_summary = Some(summary.chars().take(480).collect());
                    cur_intent.parked_by_guard = false;
                    for h in &resolved_art_hashes {
                        if latest.artifacts.contains_key(h) {
                            cur_intent.evidence_artifact_hashes.insert(h.clone());
                        }
                    }
                    cur_intent.claimed_by = None;
                    cur_intent.lease_expires_at_ms = None;
                    match outcome.as_str() {
                        "parked" => {
                            cur_intent.status = IntentStatus::Parked;
                            if let Some(ref cap) = blocker_cap
                                && !cap.trim().is_empty()
                            {
                                cur_intent.required_capabilities.insert(cap.clone());
                                let gap_id = format!(
                                    "gap-{}-{}",
                                    intent_id
                                        .chars()
                                        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                                        .take(18)
                                        .collect::<String>(),
                                    cap.chars()
                                        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                                        .take(14)
                                        .collect::<String>()
                                        .to_ascii_lowercase()
                                );
                                cur_intent.fills_gap_ids.insert(gap_id);
                            }
                        }
                        "escalate" => {
                            let cp: String = summary.chars().take(420).collect();
                            if cur_intent.escalation_tier < 2 {
                                cur_intent.status = IntentStatus::Open;
                                cur_intent.escalation_tier = 2;
                                cur_intent.attempt_count =
                                    cur_intent.attempt_count.saturating_add(1);
                                cur_intent.outcome_summary =
                                    Some(format!("[ESCALATED TO TIER-2] {cp}"));
                            } else {
                                cur_intent.status = IntentStatus::Exhausted;
                                cur_intent.attempt_count =
                                    cur_intent.attempt_count.saturating_add(1);
                                cur_intent.outcome_summary =
                                    Some(format!("[TIER-2 CHECKPOINT] {cp}"));
                            }
                        }
                        _ => {
                            cur_intent.status = IntentStatus::Completed;
                        }
                    }
                    if was_claimed_by_self {
                        let target_next = cur_intent.clone();
                        match store.settle_claimed_intent_cas(&ctx.actor_id, &intent_id, |next| {
                            *next = target_next.clone();
                        }) {
                            Ok(Some(st)) => {
                                settled_rev = st.revision;
                                settled = true;
                                break;
                            }
                            Ok(None) => {
                                return Err(format!(
                                    "intent '{intent_id}' is no longer claimed by '{}'",
                                    ctx.actor_id
                                ));
                            }
                            Err(holmes_kernel::Error::Conflict { .. }) => continue,
                            Err(e) => return Err(e.to_string()),
                        }
                    } else {
                        match store.append_event(
                            latest.revision,
                            ctx.actor,
                            &ctx.actor_id,
                            Event::IntentUpserted { intent: cur_intent },
                        ) {
                            Ok(st) => {
                                settled_rev = st.revision;
                                settled = true;
                                break;
                            }
                            Err(holmes_kernel::Error::Conflict { .. }) => continue,
                            Err(e) => return Err(e.to_string()),
                        }
                    }
                }
                if !settled {
                    return Err(format!(
                        "failed to settle intent '{intent_id}' due to concurrent ledger contention"
                    ));
                }
                Ok((
                    json!({
                        "intent_id": intent_id,
                        "outcome": outcome,
                        "revision": settled_rev,
                    }),
                    None,
                ))
            }

            "record_dead_end" => {
                let cur_state = store.read_arc().map_err(|e| e.to_string())?;
                let raw_hashes = opt_str_set(&args, "artifact_hashes");
                let resolved_hashes = resolve_artifact_hashes(&cur_state, raw_hashes);
                let raw_fp = clip_utf8_bytes(&req_str(&args, "fingerprint")?, 250);
                let raw_target = clip_utf8_bytes(&req_str(&args, "target")?, 250);
                let reason = clip_utf8_bytes(&req_str(&args, "reason")?, 500);
                let norm_target = holmes_kernel::normalize_web_origin_url(&raw_target)
                    .unwrap_or_else(|| raw_target.clone());
                if target_or_active_intent_under_pending_hold(
                    &cur_state,
                    ctx.active_intent_id.as_deref(),
                    &raw_target,
                    &norm_target,
                    &raw_fp,
                    &reason,
                    &resolved_hashes,
                ) {
                    return Err(
                        "Target is under a transient PendingChatHold (awaiting confirm_ban or release_hold), NOT a permanent technical DeadEnd. Pivot to unaffected routes or settle this intent so it enters HoldDeferred."
                            .into(),
                    );
                }
                let incoming_sig = structured_dead_end_signature(
                    &norm_target,
                    &raw_fp,
                    &reason,
                    &cur_state,
                    &resolved_hashes,
                );
                if let Some(existing_de) = cur_state.dead_ends.values().find(|d| {
                    d.fingerprint.eq_ignore_ascii_case(&raw_fp)
                        || (incoming_sig.is_some()
                            && structured_dead_end_signature(
                                &holmes_kernel::normalize_web_origin_url(&d.target)
                                    .unwrap_or_else(|| d.target.clone()),
                                &d.fingerprint,
                                &d.reason,
                                &cur_state,
                                &d.artifact_hashes,
                            ) == incoming_sig)
                }) {
                    let existing_fp = existing_de.fingerprint.clone();
                    let mut merged_arts = existing_de.artifact_hashes.clone();
                    let prev_len = merged_arts.len();
                    merged_arts.extend(resolved_hashes);
                    let final_rev = if merged_arts.len() > prev_len {
                        let mut updated_de = existing_de.clone();
                        updated_de.artifact_hashes = merged_arts;
                        store
                            .record_dead_end(ctx.actor, &ctx.actor_id, updated_de)
                            .map(|s| s.revision)
                            .unwrap_or(cur_state.revision)
                    } else {
                        cur_state.revision
                    };
                    return Ok((
                        json!({
                            "revision": final_rev,
                            "deduplicated": true,
                            "existing_fingerprint": existing_fp,
                            "auto_pruned_intents": Vec::<String>::new(),
                        }),
                        None,
                    ));
                }
                let de = DeadEnd {
                    fingerprint: raw_fp,
                    target: norm_target,
                    reason,
                    artifact_hashes: resolved_hashes,
                    recorded_at_revision: 0,
                };
                let state = store
                    .record_dead_end(ctx.actor, &ctx.actor_id, de.clone())
                    .map_err(|e| e.to_string())?;
                let pruned_intents = auto_prune_open_intents_for_dead_end(
                    store,
                    &de,
                    self.ablation.falsification_gate,
                );
                let final_rev = store
                    .read_arc()
                    .map(|s| s.revision)
                    .unwrap_or(state.revision);
                Ok((
                    json!({
                        "revision": final_rev,
                        "auto_pruned_intents": pruned_intents,
                    }),
                    None,
                ))
            }

            other => Err(format!("unknown settlement tool '{other}'")),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_explicit_intent_closures(
        &self,
        ctx: &ToolContext,
        store: &CaseStore,
        args: &Value,
        intent_id: &str,
        target_str: &str,
        top_summary: Option<&str>,
        footprint: &holmes_runtime::SessionWireFootprint,
        all_valid_hashes: &BTreeSet<String>,
        effective_touched_ops: &BTreeSet<FiveDimOperationKey>,
    ) -> std::result::Result<(), String> {
        let mut cur_state = store.read_arc().map_err(|e| e.to_string())?;
        let reason_txt = clip_utf8_bytes(
            top_summary.unwrap_or("Verified risk area during complete_intent"),
            500,
        );

        let mut has_explicit_surface_coverages = false;
        if let Some(raw_vsc) = args
            .get("verified_surface_coverages")
            .filter(|v| !v.is_null())
        {
            let Some(items) = raw_vsc.as_array() else {
                if !ctx.in_settlement_phase {
                    return Err(
                        "`verified_surface_coverages` must be an array of `{\"surface_key\", \"risk_area\", \"evidence_hashes\"}` objects"
                            .into(),
                    );
                }
                return Ok(());
            };
            has_explicit_surface_coverages = !items.is_empty();
            for (idx, item) in items.iter().enumerate() {
                if !item.is_object() {
                    if !ctx.in_settlement_phase {
                        return Err(format!(
                            "verified_surface_coverages[{idx}] must be an object with `surface_key`, `risk_area`, and `evidence_hashes`"
                        ));
                    }
                    continue;
                }
                let Some(raw_sk) = opt_str(item, "surface_key")
                    .or_else(|| opt_str(item, "target"))
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                else {
                    if !ctx.in_settlement_phase {
                        return Err(format!(
                            "verified_surface_coverages[{idx}] requires non-empty `surface_key`"
                        ));
                    }
                    continue;
                };
                let Some(raw_ra) = opt_str(item, "risk_area")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                else {
                    if !ctx.in_settlement_phase {
                        return Err(format!(
                            "verified_surface_coverages[{idx}] requires non-empty `risk_area`"
                        ));
                    }
                    continue;
                };
                let norm_ra = match normalize_risk_area(&raw_ra) {
                    Ok(ra) => ra,
                    Err(e) => {
                        if !ctx.in_settlement_phase {
                            return Err(format!("verified_surface_coverages[{idx}]: {e}"));
                        }
                        continue;
                    }
                };
                let mut raw_item_hashes = opt_str_set(item, "evidence_hashes");
                raw_item_hashes.extend(opt_str_set(item, "artifact_hashes"));
                let mut item_hashes: BTreeSet<String> =
                    resolve_artifact_hashes(&cur_state, raw_item_hashes)
                        .into_iter()
                        .filter(|h| cur_state.artifacts.contains_key(h))
                        .collect();
                if item_hashes.is_empty() {
                    for h in all_valid_hashes {
                        if cur_state.artifacts.contains_key(h)
                            && let Some(obs) = cur_state.resolve_observation_by_artifact(h)
                            && obs.on_wire
                            && observation_matches_surface_key(&cur_state, &obs, &raw_sk)
                        {
                            item_hashes.insert(h.clone());
                        }
                    }
                }
                let sk = match resolve_or_canonicalize_risk_surface_key(
                    &cur_state,
                    &raw_sk,
                    &item_hashes,
                ) {
                    Ok(s) => s,
                    Err(e) => {
                        if !ctx.in_settlement_phase {
                            return Err(format!("verified_surface_coverages[{idx}]: {e}"));
                        }
                        continue;
                    }
                };
                if item_hashes.is_empty() {
                    for h in all_valid_hashes {
                        if cur_state.artifacts.contains_key(h)
                            && let Some(obs) = cur_state.resolve_observation_by_artifact(h)
                            && obs.on_wire
                            && observation_matches_surface_key(&cur_state, &obs, &sk)
                        {
                            item_hashes.insert(h.clone());
                        }
                    }
                }
                let owner_ctrl = if norm_ra == "idor_bac" {
                    opt_str(item, "owner_control_artifact_hash")
                        .map(|r| resolve_single_artifact_hash(&cur_state, &r))
                        .filter(|h| cur_state.artifacts.contains_key(h))
                        .or_else(|| footprint.owner_control_by_op.get(&sk).cloned())
                        .or_else(|| footprint.owner_control_by_op.get(&raw_sk).cloned())
                        .or_else(|| {
                            item_hashes.iter().find_map(|h| {
                                let obs = cur_state.resolve_observation_by_artifact(h)?;
                                let op_lbl = FiveDimOperationKey::from_observation(
                                    &obs,
                                    cur_state.credential_epoch,
                                )
                                .surface_label();
                                footprint.owner_control_by_op.get(&op_lbl).cloned()
                            })
                        })
                        .filter(|h| cur_state.artifacts.contains_key(h))
                } else {
                    None
                };
                let readback_h = opt_str(item, "readback_artifact_hash")
                    .map(|r| resolve_single_artifact_hash(&cur_state, &r))
                    .filter(|h| cur_state.artifacts.contains_key(h));
                let entry = RiskCoverageEntry {
                    surface_key: sk,
                    risk_area: norm_ra,
                    outcome: RiskCoverageOutcome::NoIssueObserved,
                    reason: reason_txt.clone(),
                    artifact_hashes: item_hashes
                        .into_iter()
                        .take(holmes_kernel::MAX_ARTIFACT_REFS)
                        .collect(),
                    finding_id: None,
                    owner_control_artifact_hash: owner_ctrl,
                    readback_artifact_hash: readback_h,
                    inferred_guard_mechanism: None,
                    recorded_by: ctx.actor_id.clone(),
                    updated_at_revision: 0,
                };
                if let Err(e) = entry
                    .validate()
                    .and_then(|()| cur_state.validate_risk_coverage_wire_evidence(&entry))
                {
                    if !ctx.in_settlement_phase {
                        return Err(format!(
                            "verified_surface_coverages[{idx}] (`{}` / `{}`) failed wire-evidence validation: {e}",
                            entry.surface_key, entry.risk_area
                        ));
                    }
                    continue;
                }
                match store.record_risk_coverage(ctx.actor, &ctx.actor_id, entry) {
                    Ok(st) => cur_state = st,
                    Err(e) if !ctx.in_settlement_phase => return Err(e.to_string()),
                    Err(_) => {}
                }
            }
        }

        let verified_areas = opt_str_vec(args, "verified_risk_areas");
        if !verified_areas.is_empty() && !has_explicit_surface_coverages {
            let mut cand_surfaces: BTreeSet<String> = BTreeSet::new();
            for op_key in effective_touched_ops {
                let sk = op_key.surface_label();
                if !sk.is_empty() && !sk.contains('#') {
                    cand_surfaces.insert(clip_utf8_bytes(&sk, 256));
                }
            }
            for h in all_valid_hashes {
                if let Some(obs) = cur_state.resolve_observation_by_artifact(h)
                    && obs.on_wire
                {
                    let sk =
                        FiveDimOperationKey::from_observation(&obs, cur_state.credential_epoch)
                            .surface_label();
                    if !sk.is_empty() && !sk.contains('#') {
                        cand_surfaces.insert(clip_utf8_bytes(&sk, 256));
                    }
                }
            }
            if cand_surfaces.is_empty()
                && !all_valid_hashes.is_empty()
                && let Ok(sk) = resolve_or_canonicalize_risk_surface_key(
                    &cur_state,
                    target_str,
                    all_valid_hashes,
                )
            {
                cand_surfaces.insert(sk);
            }
            if cand_surfaces.len() > 1 {
                if !ctx.in_settlement_phase {
                    return Err(format!(
                        "complete_intent touched {} distinct operation surfaces ({:?}); flat `verified_risk_areas` is forbidden across multiple surfaces to prevent Cartesian false-closure. Pass `verified_surface_coverages: [{{\"surface_key\": \"...\", \"risk_area\": \"...\", \"evidence_hashes\": [\"...\"]}}]` pairing each surface with its specific wire evidence.",
                        cand_surfaces.len(),
                        cand_surfaces
                    ));
                }
            } else if let Some(sk) = cand_surfaces.iter().next() {
                for raw_ra in verified_areas {
                    let Some(norm_ra) = holmes_kernel::normalize_risk_area(&raw_ra) else {
                        continue;
                    };
                    let owner_ctrl = if norm_ra == "idor_bac" {
                        footprint.owner_control_by_op.get(sk).cloned()
                    } else {
                        None
                    };
                    let entry = RiskCoverageEntry {
                        surface_key: sk.clone(),
                        risk_area: norm_ra.to_string(),
                        outcome: RiskCoverageOutcome::NoIssueObserved,
                        reason: reason_txt.clone(),
                        artifact_hashes: all_valid_hashes
                            .iter()
                            .filter(|h| cur_state.artifacts.contains_key(*h))
                            .take(holmes_kernel::MAX_ARTIFACT_REFS)
                            .cloned()
                            .collect(),
                        finding_id: None,
                        owner_control_artifact_hash: owner_ctrl,
                        readback_artifact_hash: None,
                        inferred_guard_mechanism: None,
                        recorded_by: ctx.actor_id.clone(),
                        updated_at_revision: 0,
                    };
                    if entry.validate().is_ok()
                        && cur_state
                            .validate_risk_coverage_wire_evidence(&entry)
                            .is_ok()
                        && let Ok(st) = store.record_risk_coverage(ctx.actor, &ctx.actor_id, entry)
                    {
                        cur_state = st;
                    }
                }
            }
        }

        // Physically fold `ParamErrorOracle` for any non-outer-gate `on_wire` artifact explicitly
        // cited in `complete_intent` (e.g. cross-intent `guard_evidence_hashes` / `evidence_hashes`
        // captured prior to `autochain` claim) provided no unhandled error oracle fired on that op.
        cur_state = store.read_arc().map_err(|e| e.to_string())?;
        for op_key in effective_touched_ops {
            let already_has_param_oracle = cur_state
                .penetration_ledger
                .get(op_key)
                .is_some_and(|rec| rec.evaluated_axes.contains(&RequiredAxis::ParamErrorOracle));
            if already_has_param_oracle {
                continue;
            }
            let op_surface = op_key.surface_label();
            if footprint
                .error_oracles
                .iter()
                .any(|eo| eo.surface_key == op_surface)
            {
                continue;
            }
            let mut op_clean_hashes: BTreeSet<String> = BTreeSet::new();
            let mut saw_inline_oracle = false;
            for h in all_valid_hashes {
                if !cur_state.artifacts.contains_key(h) {
                    continue;
                }
                if let Some(obs) = cur_state.resolve_observation_by_artifact(h)
                    && obs.on_wire
                    && !cur_state.is_obs_default_outer_gate_block(&obs)
                {
                    let obs_key =
                        FiveDimOperationKey::from_observation(&obs, cur_state.credential_epoch);
                    if obs_key.origin.eq_ignore_ascii_case(&op_key.origin)
                        && obs_key.path_template == op_key.path_template
                        && obs_key.method.eq_ignore_ascii_case(&op_key.method)
                        && obs_key.operation == op_key.operation
                    {
                        if let Ok(bytes) = store.read_artifact(h)
                            && let Ok(val) = serde_json::from_slice::<Value>(&bytes)
                            && let Some(rb) = val
                                .pointer("/response/body")
                                .and_then(Value::as_str)
                                .or_else(|| {
                                    val.pointer("/response/body_preview")
                                        .and_then(Value::as_str)
                                })
                            && holmes_runtime::detect_error_oracle_signature(rb).is_some()
                        {
                            saw_inline_oracle = true;
                            break;
                        }
                        if op_clean_hashes.len() < 8 {
                            op_clean_hashes.insert(h.clone());
                        }
                    }
                }
            }
            if !saw_inline_oracle
                && !op_clean_hashes.is_empty()
                && let Ok(st) = store.record_operation_axes_evaluated(
                    ctx.actor,
                    &ctx.actor_id,
                    op_key.clone(),
                    BTreeSet::from([RequiredAxis::ParamErrorOracle]),
                    op_clean_hashes,
                )
            {
                cur_state = st;
            }
        }

        let raw_satisfied = opt_str_vec(args, "satisfied_axes");
        let raw_na = opt_str_vec(args, "not_applicable_axes");
        if !raw_satisfied.is_empty() || !raw_na.is_empty() {
            let mut satisfied_axes: BTreeSet<RequiredAxis> = BTreeSet::new();
            for raw in raw_satisfied {
                let norm = raw.trim().to_ascii_lowercase().replace('-', "_");
                match serde_json::from_value::<RequiredAxis>(Value::String(norm)) {
                    Ok(ax) => {
                        satisfied_axes.insert(ax);
                    }
                    Err(e) => {
                        if !ctx.in_settlement_phase {
                            return Err(format!("invalid axis '{}' in `satisfied_axes`: {e}", raw));
                        }
                    }
                }
            }
            let mut not_applicable_axes: BTreeSet<RequiredAxis> = BTreeSet::new();
            for raw in raw_na {
                let norm = raw.trim().to_ascii_lowercase().replace('-', "_");
                match serde_json::from_value::<RequiredAxis>(Value::String(norm)) {
                    Ok(ax) => {
                        not_applicable_axes.insert(ax);
                    }
                    Err(e) => {
                        if !ctx.in_settlement_phase {
                            return Err(format!(
                                "invalid axis '{}' in `not_applicable_axes`: {e}",
                                raw
                            ));
                        }
                    }
                }
            }
            if !not_applicable_axes.is_empty() && top_summary.is_none() && !ctx.in_settlement_phase
            {
                return Err(
                    "`not_applicable_axes` requires a non-empty rationale in `summary` explaining why the mandatory axis is structurally not applicable."
                        .into(),
                );
            }
            cur_state = store.read_arc().map_err(|e| e.to_string())?;
            let has_cross_role_wire_axis = footprint
                .exercised_axes
                .iter()
                .any(|e| matches!(e, holmes_runtime::ExercisedWireAxis::CrossRoleReplay { .. }));
            for op_key in effective_touched_ops {
                let mut op_hashes: BTreeSet<String> = BTreeSet::new();
                let mut obs_roles: BTreeSet<String> = BTreeSet::new();
                for h in all_valid_hashes {
                    if !cur_state.artifacts.contains_key(h) {
                        continue;
                    }
                    if let Some(obs) = cur_state.resolve_observation_by_artifact(h)
                        && obs.on_wire
                        && !cur_state.is_obs_default_outer_gate_block(&obs)
                    {
                        let obs_key =
                            FiveDimOperationKey::from_observation(&obs, cur_state.credential_epoch);
                        if obs_key.origin.eq_ignore_ascii_case(&op_key.origin)
                            && obs_key.path_template == op_key.path_template
                            && obs_key.method.eq_ignore_ascii_case(&op_key.method)
                            && obs_key.operation == op_key.operation
                        {
                            obs_roles.insert(obs.role.trim().to_ascii_lowercase());
                            if op_hashes.len() < holmes_kernel::MAX_ARTIFACT_REFS {
                                op_hashes.insert(h.clone());
                            }
                        }
                    }
                }
                if op_hashes.is_empty() {
                    for ex in cur_state.executions.values().rev() {
                        if ex.intent_id.as_deref() != Some(intent_id) {
                            continue;
                        }
                        let Some(ref obs) = ex.endpoint else {
                            continue;
                        };
                        if !obs.on_wire || cur_state.is_obs_default_outer_gate_block(obs) {
                            continue;
                        }
                        let obs_key =
                            FiveDimOperationKey::from_observation(obs, cur_state.credential_epoch);
                        if obs_key.origin.eq_ignore_ascii_case(&op_key.origin)
                            && obs_key.path_template == op_key.path_template
                            && obs_key.method.eq_ignore_ascii_case(&op_key.method)
                            && obs_key.operation == op_key.operation
                        {
                            obs_roles.insert(obs.role.trim().to_ascii_lowercase());
                            if let Some(ref ah) = obs.artifact_hash
                                && cur_state.artifacts.contains_key(ah)
                                && op_hashes.len() < holmes_kernel::MAX_ARTIFACT_REFS
                            {
                                op_hashes.insert(ah.clone());
                            } else {
                                for ah in &ex.artifact_hashes {
                                    if cur_state.artifacts.contains_key(ah)
                                        && op_hashes.len() < holmes_kernel::MAX_ARTIFACT_REFS
                                    {
                                        op_hashes.insert(ah.clone());
                                    }
                                }
                            }
                        }
                    }
                }
                if op_hashes.is_empty() {
                    continue;
                }
                let mut axes_to_mark: BTreeSet<RequiredAxis> = BTreeSet::new();
                for ax in &satisfied_axes {
                    if *ax == RequiredAxis::AuthzCrossRole {
                        let ledger_multi_role = cur_state
                            .penetration_ledger
                            .get(op_key)
                            .is_some_and(|rec| rec.roles_probed.len() >= 2);
                        if !ledger_multi_role && obs_roles.len() < 2 && !has_cross_role_wire_axis {
                            if !ctx.in_settlement_phase {
                                return Err(format!(
                                    "cannot mark `authz_cross_role` in `satisfied_axes` on `{}`: fewer than 2 distinct roles were probed on-wire for this operation. Run a cross-role probe (e.g. `auth_diff_probe` or `http_request` with a second `auth_profile` / `'none'`), or pass `not_applicable_axes: [\"authz_cross_role\"]` with rationale in `summary`.",
                                    op_key.surface_label()
                                ));
                            }
                            continue;
                        }
                    }
                    axes_to_mark.insert(*ax);
                }
                if top_summary.is_some() {
                    for ax in &not_applicable_axes {
                        axes_to_mark.insert(*ax);
                    }
                }
                if !axes_to_mark.is_empty() {
                    match store.record_operation_axes_evaluated(
                        ctx.actor,
                        &ctx.actor_id,
                        op_key.clone(),
                        axes_to_mark,
                        op_hashes,
                    ) {
                        Ok(st) => cur_state = st,
                        Err(e) if !ctx.in_settlement_phase => return Err(e.to_string()),
                        Err(_) => {}
                    }
                }
            }
        }

        Ok(())
    }
}

fn collect_verdict_artifact_hashes(verdict: &holmes_kernel::SettlementVerdict) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    match verdict {
        holmes_kernel::SettlementVerdict::ReconMapped {
            surface_artifact_hashes,
            ..
        } => {
            out.extend(surface_artifact_hashes.iter().cloned());
        }
        holmes_kernel::SettlementVerdict::Broken {
            evidence_hashes, ..
        } => {
            out.extend(evidence_hashes.iter().cloned());
        }
        holmes_kernel::SettlementVerdict::Narrowed {
            guard_evidence_hashes,
            owner_control_artifact_hash,
            canary_artifact_hash,
            readback_artifact_hash,
            ..
        } => {
            out.extend(guard_evidence_hashes.iter().cloned());
            if let Some(h) = owner_control_artifact_hash {
                out.insert(h.clone());
            }
            if let Some(h) = canary_artifact_hash {
                out.insert(h.clone());
            }
            if let Some(h) = readback_artifact_hash {
                out.insert(h.clone());
            }
        }
        holmes_kernel::SettlementVerdict::Opaque { raw_hashes, .. } => {
            out.extend(raw_hashes.iter().cloned());
        }
        holmes_kernel::SettlementVerdict::GateBlocked { .. } => {}
    }
    out
}

fn observation_matches_surface_key(
    state: &CaseState,
    obs: &holmes_kernel::EndpointObservation,
    sk: &str,
) -> bool {
    let sk_trimmed = sk.trim();
    if sk_trimmed.is_empty() {
        return false;
    }
    if let Some((_, bracket_rest)) = sk_trimmed.rsplit_once('[')
        && let Some((op_part, _)) = bracket_rest.split_once(']')
    {
        let explicit_op = op_part.trim();
        if !explicit_op.is_empty()
            && explicit_op != "*"
            && !obs.operation.eq_ignore_ascii_case(explicit_op)
        {
            return false;
        }
    }
    let obs_op_label =
        FiveDimOperationKey::from_observation(obs, state.credential_epoch).surface_label();
    if obs_op_label.eq_ignore_ascii_case(sk_trimmed) {
        return true;
    }
    let obs_orig = holmes_kernel::normalize_web_origin_url(&obs.origin)
        .unwrap_or_else(|| obs.origin.trim().to_string());
    let obs_route = format!("{obs_orig}{}", obs.path_template);
    let obs_method_route = format!("{} {obs_route}", obs.method.to_ascii_uppercase());
    if obs_method_route.eq_ignore_ascii_case(sk_trimmed) {
        return true;
    }
    if !sk_trimmed.contains(' ') && obs_route.eq_ignore_ascii_case(sk_trimmed) {
        return true;
    }
    if let Some(sk_canon) = state.canonicalize_surface_spec(sk_trimmed, None) {
        if obs_method_route.eq_ignore_ascii_case(&sk_canon)
            || obs_op_label.eq_ignore_ascii_case(&sk_canon)
            || (!sk_canon.contains(' ') && obs_route.eq_ignore_ascii_case(&sk_canon))
        {
            return true;
        }
        if let Some(obs_canon) = state.canonicalize_surface_spec(&obs_op_label, None)
            && obs_canon.eq_ignore_ascii_case(&sk_canon)
        {
            return true;
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn build_validated_narrowed_risk_entries(
    state: &CaseState,
    actor_id: &str,
    risk_area: &str,
    inferred_guard_mechanism: &str,
    guard_evidence_hashes: &BTreeSet<String>,
    owner_control_artifact_hash: &Option<String>,
    readback_artifact_hash: &Option<String>,
    footprint_owner_by_op: &BTreeMap<String, String>,
) -> Vec<RiskCoverageEntry> {
    let mut hashes_by_surface: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut route_by_surface: BTreeMap<String, (String, String, String)> = BTreeMap::new();
    for h in guard_evidence_hashes {
        if !state.artifacts.contains_key(h) {
            continue;
        }
        if let Some(obs) = state.resolve_observation_by_artifact(h)
            && obs.on_wire
            && !state.is_obs_default_outer_gate_block(&obs)
        {
            let op_k = FiveDimOperationKey::from_observation(&obs, state.credential_epoch);
            let sk = clip_utf8_bytes(&op_k.surface_label(), 256);
            if !sk.is_empty() && !sk.contains('#') {
                hashes_by_surface
                    .entry(sk.clone())
                    .or_default()
                    .insert(h.clone());
                route_by_surface.entry(sk).or_insert((
                    op_k.origin,
                    op_k.path_template,
                    op_k.method,
                ));
            }
        }
    }
    let owner_candidate = owner_control_artifact_hash
        .as_ref()
        .filter(|h| state.artifacts.contains_key(*h))
        .cloned();
    let readback_h = readback_artifact_hash
        .as_ref()
        .filter(|h| state.artifacts.contains_key(*h))
        .cloned();
    let mut out = Vec::new();
    for (sk, mut art_set) in hashes_by_surface {
        let mut surface_owner_h: Option<String> = None;
        if let Some((s_orig, s_tmpl, s_meth)) = route_by_surface.get(&sk) {
            if let Some(ref oh) = owner_candidate
                && let Some(o_obs) = state.resolve_observation_by_artifact(oh)
            {
                let o_orig = holmes_kernel::normalize_web_origin_url(&o_obs.origin)
                    .unwrap_or_else(|| o_obs.origin.trim().to_string());
                if o_orig.eq_ignore_ascii_case(s_orig)
                    && o_obs.path_template == *s_tmpl
                    && o_obs.method.eq_ignore_ascii_case(s_meth)
                {
                    surface_owner_h = Some(oh.clone());
                }
            }
            if surface_owner_h.is_none()
                && let Some(fp_oh) = footprint_owner_by_op.get(&sk)
                && state.artifacts.contains_key(fp_oh)
            {
                surface_owner_h = Some(fp_oh.clone());
            }
        }
        if let Some(ref oh) = surface_owner_h
            && art_set.len() < holmes_kernel::MAX_ARTIFACT_REFS
        {
            art_set.insert(oh.clone());
        }
        let rc_entry = RiskCoverageEntry {
            surface_key: sk,
            risk_area: risk_area.to_string(),
            outcome: RiskCoverageOutcome::NoIssueObserved,
            reason: clip_utf8_bytes(inferred_guard_mechanism, 500),
            artifact_hashes: art_set
                .into_iter()
                .take(holmes_kernel::MAX_ARTIFACT_REFS)
                .collect(),
            finding_id: None,
            owner_control_artifact_hash: surface_owner_h,
            readback_artifact_hash: readback_h.clone(),
            inferred_guard_mechanism: Some(clip_utf8_bytes(inferred_guard_mechanism, 256)),
            recorded_by: actor_id.to_string(),
            updated_at_revision: 0,
        };
        if rc_entry.validate().is_ok()
            && state
                .validate_risk_coverage_wire_evidence(&rc_entry)
                .is_ok()
        {
            out.push(rc_entry);
        }
    }
    out
}

pub(super) fn normalize_opaque_blocker_spelling(raw: &str) -> String {
    let norm = raw.trim().to_ascii_lowercase().replace('-', "_");
    match norm.as_str() {
        "auth_401_expired" | "auth401expired" => "auth401_expired".into(),
        "redirect_3xx_login" | "redirect3xxlogin" => "redirect3xx_login".into(),
        "soft_404_or_fault" | "soft404orfault" | "soft_404" | "soft404" => {
            "soft404_or_fault".into()
        }
        "waf" | "rate_limit" | "ratelimit" | "waf_block" => "waf_or_rate_limit".into(),
        "csrf" | "signature" => "csrf_or_signature".into(),
        "timeout" | "transport_error" => "transport_timeout".into(),
        _ => norm,
    }
}

pub(super) fn resolve_verdict_json_artifact_hashes(
    state: &holmes_kernel::CaseState,
    mut val: Value,
) -> Value {
    if let Some(obj) = val.as_object_mut() {
        if let Some(kind_slot) = obj.get_mut("kind")
            && let Some(ks) = kind_slot.as_str()
        {
            *kind_slot = Value::String(ks.trim().to_ascii_lowercase().replace('-', "_"));
        }
        if let Some(blocker_slot) = obj.get_mut("blocker")
            && let Some(bs) = blocker_slot.as_str()
        {
            *blocker_slot = Value::String(normalize_opaque_blocker_spelling(bs));
        }
        let keys: Vec<String> = obj.keys().cloned().collect();
        for key in keys {
            if key.ends_with("_hashes") {
                if let Some(arr) = obj.get_mut(&key).and_then(Value::as_array_mut) {
                    for item in arr.iter_mut() {
                        if let Some(s) = item.as_str() {
                            *item = Value::String(resolve_single_artifact_hash(state, s));
                        }
                    }
                }
            } else if key.ends_with("_hash")
                && let Some(slot) = obj.get_mut(&key)
                && let Some(s) = slot.as_str()
            {
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    *slot = Value::Null;
                } else {
                    *slot = Value::String(resolve_single_artifact_hash(state, trimmed));
                }
            }
        }
    }
    val
}

pub(super) fn resolve_verdict_json_with_fallbacks(
    state: &holmes_kernel::CaseState,
    raw_val: Value,
    top_level_resolved_hashes: &BTreeSet<String>,
) -> Value {
    let mut val = resolve_verdict_json_artifact_hashes(state, raw_val);
    let Some(obj) = val.as_object_mut() else {
        return val;
    };
    let kind = obj
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    if kind == "broken" {
        // Redirect any Curator-merged secondary finding IDs (`status == Rejected` with `merged_into`)
        // to their live active primary so concurrent E4 curation never breaks Worker settlement (#108).
        let mut canonical_fids = Vec::new();
        if let Some(farr) = obj.get("finding_ids").and_then(Value::as_array) {
            for item in farr {
                if let Some(fid) = item.as_str() {
                    let mut cur = fid;
                    let mut resolved = fid.to_string();
                    for _ in 0..4 {
                        let Some(f) = state.findings.get(cur) else {
                            break;
                        };
                        if f.status != FindingStatus::Rejected {
                            resolved = f.id.clone();
                            break;
                        }
                        let Some(next_id) =
                            f.signoff.as_ref().and_then(|s| s.merged_into.as_deref())
                        else {
                            break;
                        };
                        cur = next_id;
                    }
                    if !canonical_fids.contains(&resolved) {
                        canonical_fids.push(resolved);
                    }
                }
            }
        }
        if !canonical_fids.is_empty() {
            obj.insert("finding_ids".into(), json!(canonical_fids));
        }

        let needs_ev_fallback = obj
            .get("evidence_hashes")
            .and_then(Value::as_array)
            .is_none_or(Vec::is_empty);
        if needs_ev_fallback {
            let mut fallback: Vec<String> = top_level_resolved_hashes.iter().cloned().collect();
            if fallback.is_empty() {
                for fid in &canonical_fids {
                    if let Some(f) = state.findings.get(fid) {
                        for h in &f.artifact_hashes {
                            if fallback.len() < 32 && !fallback.contains(h) {
                                fallback.push(h.clone());
                            }
                        }
                        for inst in &f.instances {
                            for h in &inst.artifact_hashes {
                                if fallback.len() < 32 && !fallback.contains(h) {
                                    fallback.push(h.clone());
                                }
                            }
                        }
                    }
                }
            }
            if !fallback.is_empty() {
                obj.insert("evidence_hashes".into(), json!(fallback));
            }
        }
    } else if kind == "recon_mapped" {
        let needs_surf_fallback = obj
            .get("surface_artifact_hashes")
            .and_then(Value::as_array)
            .is_none_or(Vec::is_empty);
        if needs_surf_fallback && !top_level_resolved_hashes.is_empty() {
            let surf: Vec<String> = top_level_resolved_hashes.iter().cloned().collect();
            obj.insert("surface_artifact_hashes".into(), json!(surf));
        }
    }
    val
}

pub(super) fn parse_settlement_verdict_value(
    val: Value,
) -> std::result::Result<holmes_kernel::SettlementVerdict, String> {
    match serde_json::from_value::<holmes_kernel::SettlementVerdict>(val.clone()) {
        Ok(v) => Ok(v),
        Err(first_err) => {
            if let Value::Object(mut map) = val
                && (map.remove("domain_cell").is_some() || map.remove("risk_area").is_some())
                && let Ok(v) =
                    serde_json::from_value::<holmes_kernel::SettlementVerdict>(Value::Object(map))
            {
                return Ok(v);
            }
            Err(format!(
                "invalid `verdict` payload for `complete_intent`: {first_err} (expected object with `kind` in [recon_mapped, broken, narrowed, opaque, gate_blocked])"
            ))
        }
    }
}

pub(super) fn candidate_surface_keys_for_intent(
    state: &CaseState,
    target: Option<&str>,
    title: &str,
) -> Vec<String> {
    let mut keys = Vec::new();
    let mut push_unique = |s: String| {
        let t = s.trim().to_string();
        if !t.is_empty() && !keys.contains(&t) {
            keys.push(t);
        }
    };
    let raw_tgt = target.map(str::trim).unwrap_or("");
    let tgt_paths = extract_concrete_dead_end_paths(raw_tgt);
    let title_paths = extract_concrete_dead_end_paths(title);
    let origins = {
        let mut origs = holmes_kernel::extract_target_web_origins(raw_tgt);
        if origs.is_empty() {
            origs = holmes_kernel::extract_target_web_origins(title);
        }
        if origs.is_empty()
            && state.targets.len() == 1
            && let Some((_, spec)) = state.targets.iter().next()
            && let Some(dedup) = holmes_kernel::canonical_origin_dedup_key(spec)
        {
            origs.insert(dedup);
        }
        origs
    };

    if !raw_tgt.is_empty() && (!tgt_paths.is_empty() || title_paths.is_empty()) {
        push_unique(raw_tgt.to_string());
    }
    for p in tgt_paths.iter().chain(title_paths.iter()) {
        let tmpl = endpoint_path_template(p);
        for orig in &origins {
            push_unique(format!("{orig}{tmpl}"));
            if tmpl != *p {
                push_unique(format!("{orig}{p}"));
            }
        }
    }
    keys
}

pub(super) fn extract_explicit_http_methods(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for tok in text.split(|c: char| !c.is_ascii_alphabetic()) {
        let up = tok.to_ascii_uppercase();
        if matches!(
            up.as_str(),
            "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
        ) {
            out.insert(up);
        }
    }
    out
}
