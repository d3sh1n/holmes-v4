use super::MAX_MANUAL_LEADS_PER_MODULE_MAP;
use super::coverage_view::{normalize_risk_area, resolve_or_canonicalize_risk_surface_key};
use super::hygiene::{
    auto_prune_open_intents_for_dead_end, contains_hard_captcha_solver_library,
    extract_concrete_dead_end_paths, structured_dead_end_signature,
};
use crate::tools::{
    ToolContext, ToolExecutor, clip_utf8_bytes, intent_should_settle_as_hold_deferred, now_ms,
    opt_str, opt_str_set, opt_str_vec, req_str, resolve_artifact_hashes,
    resolve_single_artifact_hash, sanitize_slug_id, target_or_active_intent_under_pending_hold,
};
use holmes_kernel::{
    ActorRole, AnomalyLead, AnomalyLeadKind, AttemptOutcome, AttemptSettlementCommit, BlockedEdge,
    CaseState, CaseStore, DeadEnd, EndpointSignal, Event, EvidenceLink, EvidenceRelation,
    EvidenceSubject, FindingStatus, FiveDimOperationKey, Gap, GapStatus, Intent, IntentKind,
    IntentStatus, OpaqueBlockerKind, PenetrationDepth, RequiredAxis, RiskCoverageEntry,
    RiskCoverageOutcome, SurfaceProfile, endpoint_path_template,
};
use holmes_runtime::RuntimeEvent;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

#[derive(Default, Clone)]
pub(super) struct SettlementStagedEffects {
    pub risk_coverage: Vec<RiskCoverageEntry>,
    pub axes_evaluated: Vec<(
        FiveDimOperationKey,
        BTreeSet<RequiredAxis>,
        BTreeSet<String>,
    )>,
    pub dead_ends: Vec<DeadEnd>,
    pub gaps: Vec<Gap>,
    pub deferred_directions: Vec<holmes_kernel::DeferredDirection>,
    pub blocked_edges: Vec<BlockedEdge>,
    pub anomaly_leads: Vec<AnomalyLead>,
    pub recon_notes: Vec<holmes_kernel::CognitionNote>,
    pub recon_archive_lines: Vec<String>,
    pub recon_is_tainted: bool,
    pub warnings: Vec<String>,
}

impl SettlementStagedEffects {
    pub fn push_axes(
        &mut self,
        op_key: FiveDimOperationKey,
        axes: BTreeSet<RequiredAxis>,
        ev_hashes: BTreeSet<String>,
    ) {
        if axes.is_empty() || ev_hashes.is_empty() {
            return;
        }
        if let Some(existing) = self
            .axes_evaluated
            .iter_mut()
            .find(|(k, _, _)| *k == op_key)
        {
            existing.1.extend(axes);
            for h in ev_hashes {
                if existing.2.len() < holmes_kernel::MAX_ARTIFACT_REFS {
                    existing.2.insert(h);
                }
            }
        } else if self.axes_evaluated.len() < 128 {
            self.axes_evaluated.push((
                op_key,
                axes,
                ev_hashes
                    .into_iter()
                    .take(holmes_kernel::MAX_ARTIFACT_REFS)
                    .collect(),
            ));
        }
    }

    pub fn staged_axes_for(&self, op_key: &FiveDimOperationKey) -> BTreeSet<RequiredAxis> {
        self.axes_evaluated
            .iter()
            .find(|(k, _, _)| k == op_key)
            .map(|(_, axes, _)| axes.clone())
            .unwrap_or_default()
    }

    pub fn push_risk_coverage(&mut self, entry: RiskCoverageEntry) {
        let key = entry.canonical_key();
        if let Some(slot) = self
            .risk_coverage
            .iter_mut()
            .find(|e| e.canonical_key() == key)
        {
            *slot = entry;
        } else if self.risk_coverage.len() < 128 {
            self.risk_coverage.push(entry);
        }
    }
}

fn collect_footprint_satisfied_axes(
    state: &CaseState,
    footprint: &holmes_runtime::SessionWireFootprint,
    staged: &mut SettlementStagedEffects,
) {
    for (op_key, axes) in &footprint.satisfied_required_axes {
        if axes.is_empty() || !state.is_business_operation_eligible_for_axes(op_key) {
            continue;
        }
        let already_evaluated = state
            .penetration_ledger
            .get(op_key)
            .is_some_and(|rec| axes.is_subset(&rec.evaluated_axes));
        if already_evaluated {
            continue;
        }
        let op_hashes: BTreeSet<String> = footprint
            .wire_artifact_hashes
            .iter()
            .filter(|h| {
                state.artifacts.contains_key(*h)
                    && state.resolve_observation_by_artifact(h).is_some_and(|obs| {
                        obs.on_wire
                            && !state.is_obs_default_outer_gate_block(&obs)
                            && FiveDimOperationKey::from_observation(&obs, state.credential_epoch)
                                == *op_key
                    })
            })
            .take(8)
            .cloned()
            .collect();
        if !op_hashes.is_empty() {
            staged.push_axes(op_key.clone(), axes.clone(), op_hashes);
        }
    }
}

fn resolve_execution_id_for_artifact(state: &CaseState, artifact_hash: &str) -> String {
    if let Some(obs) = state.resolve_observation_by_artifact(artifact_hash)
        && let Some(eid) = obs.execution_id
        && !eid.trim().is_empty()
    {
        return eid;
    }
    if let Some(ex) = state
        .executions
        .values()
        .rev()
        .find(|ex| ex.artifact_hashes.contains(artifact_hash))
    {
        return ex.id.clone();
    }
    "exec-settlement".to_string()
}

pub(crate) fn derive_settlement_evidence_links(
    state: &CaseState,
    attempt_id: &str,
    verdict: Option<&holmes_kernel::SettlementVerdict>,
    risk_coverage: &[RiskCoverageEntry],
    fallback_surface: &str,
    fallback_risk_area: Option<&str>,
) -> Vec<EvidenceLink> {
    let mut links: Vec<EvidenceLink> = Vec::new();
    let mut seen: BTreeSet<(String, EvidenceRelation, EvidenceSubject)> = BTreeSet::new();
    let mut push_link = |hash: &str, relation: EvidenceRelation, subject: EvidenceSubject| {
        if links.len() >= 128 || hash.len() != 64 || !state.artifacts.contains_key(hash) {
            return;
        }
        if !seen.insert((hash.to_string(), relation, subject.clone())) {
            return;
        }
        let link = EvidenceLink {
            attempt_id: attempt_id.to_string(),
            execution_id: resolve_execution_id_for_artifact(state, hash),
            artifact_hash: hash.to_string(),
            relation,
            subject,
            note: None,
        };
        if link.validate().is_ok() {
            links.push(link);
        }
    };

    for cov in risk_coverage {
        let cell_key = clip_utf8_bytes(&cov.canonical_key(), 380);
        let subj = EvidenceSubject::CoverageCell { key: cell_key };
        if let Some(ref oh) = cov.owner_control_artifact_hash {
            push_link(oh, EvidenceRelation::OwnerBaseline, subj.clone());
        }
        if let Some(ref rh) = cov.readback_artifact_hash {
            push_link(rh, EvidenceRelation::Readback, subj);
        }
    }

    match verdict {
        Some(holmes_kernel::SettlementVerdict::Broken {
            finding_ids,
            evidence_hashes,
        }) => {
            for fid in finding_ids.iter().take(16) {
                let subj = EvidenceSubject::Finding { id: fid.clone() };
                for eh in evidence_hashes.iter().take(16) {
                    push_link(eh, EvidenceRelation::Supporting, subj.clone());
                }
            }
        }
        Some(holmes_kernel::SettlementVerdict::Narrowed {
            guard_evidence_hashes,
            owner_control_artifact_hash,
            readback_artifact_hash,
            ..
        }) => {
            let cell_keys: Vec<String> = if !risk_coverage.is_empty() {
                risk_coverage
                    .iter()
                    .take(8)
                    .map(|c| clip_utf8_bytes(&c.canonical_key(), 380))
                    .collect()
            } else {
                vec![clip_utf8_bytes(
                    &format!(
                        "{}::{}",
                        clip_utf8_bytes(fallback_surface, 240),
                        fallback_risk_area.unwrap_or("general")
                    ),
                    380,
                )]
            };
            for ck in cell_keys {
                let subj = EvidenceSubject::CoverageCell { key: ck };
                for gh in guard_evidence_hashes.iter().take(16) {
                    push_link(gh, EvidenceRelation::NegativeControl, subj.clone());
                }
                if let Some(oh) = owner_control_artifact_hash {
                    push_link(oh, EvidenceRelation::OwnerBaseline, subj.clone());
                }
                if let Some(rh) = readback_artifact_hash {
                    push_link(rh, EvidenceRelation::Readback, subj);
                }
            }
        }
        _ => {}
    }

    links
}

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

struct DeferredPostSettlement {
    parent_intent: holmes_kernel::Intent,
    active_attempt_id: Option<String>,
    verdict: Option<holmes_kernel::SettlementVerdict>,
    args: Value,
}

impl ToolExecutor {
    pub(super) async fn execute_settlement_cognition_tool(
        &self,
        ctx: &ToolContext,
        store: &CaseStore,
        tool_name: &str,
        args: Value,
    ) -> std::result::Result<(Value, Option<String>), String> {
        let mut deferred_post = None;
        let (mut res_obj, finding_id) = self.execute_settlement_cognition_tool_sync(
            ctx,
            store,
            tool_name,
            args,
            &mut deferred_post,
        )?;
        if let Some(post) = deferred_post {
            let (spawned_seams, mc_summary) =
                Box::pin(self.post_settlement_materialize_seams_and_e25_micro_critic(
                    ctx,
                    store,
                    &post.parent_intent,
                    post.active_attempt_id.as_deref(),
                    post.verdict.as_ref(),
                    &post.args,
                ))
                .await;
            if !spawned_seams.is_empty() {
                res_obj["spawned_seam_intent_ids"] = json!(spawned_seams);
            }
            if let Some(mc) = mc_summary {
                res_obj["e2_5_micro_critic"] = mc;
            }
        }
        Ok((res_obj, finding_id))
    }

    fn execute_settlement_cognition_tool_sync(
        &self,
        ctx: &ToolContext,
        store: &CaseStore,
        tool_name: &str,
        args: Value,
        deferred_post: &mut Option<DeferredPostSettlement>,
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
                if contains_hard_captcha_solver_library(&format!("{raw_surface} {summary}")) {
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
                    spawned_intent_id: None,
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

            "dismiss_anomaly_lead" => {
                let lead_id = opt_str(&args, "lead_id")
                    .or_else(|| opt_str(&args, "id"))
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "missing string argument 'lead_id'".to_string())?;
                let reason = req_str(&args, "reason")?;
                let clean_reason = clip_utf8_bytes(reason.trim(), 240);
                if clean_reason.is_empty() {
                    return Err("`dismiss_anomaly_lead` requires a non-empty `reason`".into());
                }
                let cur_state = store.read_arc().map_err(|e| e.to_string())?;
                let Some(mut lead) = cur_state.anomaly_leads.get(&lead_id).cloned() else {
                    return Err(format!(
                        "AnomalyLead '{lead_id}' does not exist on this Case's blackboard"
                    ));
                };
                let mut raw_hashes = opt_str_set(&args, "evidence_hashes");
                raw_hashes.extend(opt_str_set(&args, "artifact_hashes"));
                for h in resolve_artifact_hashes(&cur_state, raw_hashes) {
                    if h.len() == 64
                        && cur_state.artifacts.contains_key(&h)
                        && lead.evidence_artifact_hashes.len() < holmes_kernel::MAX_ARTIFACT_REFS
                    {
                        lead.evidence_artifact_hashes.insert(h);
                    }
                }
                lead.resolved = true;
                let suffix = format!(" [DISMISSED: {clean_reason}]");
                let max_prefix = holmes_kernel::MAX_SUMMARY_BYTES.saturating_sub(suffix.len());
                lead.summary = format!("{}{suffix}", clip_utf8_bytes(&lead.summary, max_prefix));
                let state = store
                    .record_anomaly_lead(ctx.actor, &ctx.actor_id, lead)
                    .map_err(|e| e.to_string())?;
                Ok((
                    json!({
                        "lead_id": lead_id,
                        "resolved": true,
                        "dismiss_reason": clean_reason,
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

                let cur_state = store.read_arc().map_err(|e| e.to_string())?;
                let Some(cur_intent_init) = cur_state.intents.get(&intent_id).cloned() else {
                    return Err(format!("unknown intent '{intent_id}'"));
                };
                let caller_active_aid = holmes_runtime::current_active_attempt_id();
                if ctx.actor == ActorRole::Worker {
                    if cur_intent_init.status == IntentStatus::Claimed
                        && cur_intent_init.claimed_by.as_deref() != Some(ctx.actor_id.as_str())
                    {
                        return Err(format!(
                            "intent '{intent_id}' is claimed by '{}' — fenced out before settlement",
                            cur_intent_init.claimed_by.as_deref().unwrap_or("worker")
                        ));
                    }
                    if let Some(ref live_aid) = cur_intent_init.active_attempt_id {
                        if let Some(ref caid) = caller_active_aid
                            && caid != live_aid
                        {
                            return Err(format!(
                                "fenced out: intent '{intent_id}' active_attempt_id '{live_aid}' supersedes attempt '{caid}'"
                            ));
                        }
                        if caller_active_aid.is_none()
                            && cur_state
                                .attempts
                                .get(live_aid)
                                .is_some_and(|a| a.worker_id != ctx.actor_id)
                        {
                            return Err(format!(
                                "fenced out: intent '{intent_id}' active_attempt_id '{live_aid}' belongs to another worker"
                            ));
                        }
                    }
                    if cur_intent_init.status != IntentStatus::Claimed
                        && (caller_active_aid.is_some()
                            || cur_state.attempts_by_intent.contains_key(&intent_id)
                            || cur_intent_init.attempt_count > 0
                            || matches!(
                                cur_intent_init.status,
                                IntentStatus::Completed
                                    | IntentStatus::Exhausted
                                    | IntentStatus::Pruned
                                    | IntentStatus::Merged
                            ))
                    {
                        return Err(format!(
                            "fenced out: intent '{intent_id}' (status={:?}) is no longer claimed by '{}'",
                            cur_intent_init.status, ctx.actor_id
                        ));
                    }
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
                } else if cur_intent_init.status == IntentStatus::Claimed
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
                let active_attempt_id: Option<String> = (ctx.actor == ActorRole::Worker)
                    .then(|| {
                        caller_active_aid.or_else(|| cur_intent_init.active_attempt_id.clone())
                    })
                    .flatten();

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
                    let (settled_rev, _, _, _) = self.commit_or_fallback_settlement(
                        ctx,
                        store,
                        &intent_id,
                        &cur_intent_init,
                        active_attempt_id.as_deref(),
                        None,
                        &target_str,
                        None,
                        SettlementStagedEffects::default(),
                        |latest, cur_intent| {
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
                            AttemptOutcome::Parked
                        },
                    )?;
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

                    let mut staged = SettlementStagedEffects::default();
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
                            .extract_session_wire_footprint(&intent_id)
                            .unwrap_or_default();
                        collect_footprint_satisfied_axes(&cur_state, &footprint, &mut staged);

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
                        self.stage_explicit_intent_closures(
                            ctx,
                            store,
                            &cur_state,
                            &args,
                            &intent_id,
                            &target_str,
                            top_summary.as_deref(),
                            &footprint,
                            &all_valid_hashes,
                            &effective_touched_ops,
                            &mut staged,
                        )?;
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
                            .extract_session_wire_footprint(&intent_id)
                            .unwrap_or_default();
                        collect_footprint_satisfied_axes(&cur_state, &footprint, &mut staged);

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

                        self.stage_explicit_intent_closures(
                            ctx,
                            store,
                            &cur_state,
                            &args,
                            &intent_id,
                            &target_str,
                            top_summary.as_deref(),
                            &footprint,
                            &all_valid_hashes,
                            &effective_touched_ops,
                            &mut staged,
                        )?;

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
                                            && !f.artifact_hashes.is_disjoint(&all_valid_hashes))
                                        || f.instances.iter().any(|inst| {
                                            inst.proposed_by == ctx.actor_id
                                                || (!all_valid_hashes.is_empty()
                                                    && !inst
                                                        .artifact_hashes
                                                        .is_disjoint(&all_valid_hashes))
                                        }))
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
                                let de = DeadEnd {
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
                                };
                                if de.validate().is_ok() && staged.dead_ends.len() < 64 {
                                    staged.dead_ends.push(de);
                                }
                            }
                        }

                        let mut cur_state = cur_state.clone();
                        let mut all_valid_hashes = all_valid_hashes;
                        let summary_text = top_summary
                            .clone()
                            .filter(|s| !s.trim().is_empty())
                            .unwrap_or_else(|| format!("Settled {intent_id} ({eff_disp})"));
                        let mut capped_hashes: BTreeSet<String> = all_valid_hashes
                            .iter()
                            .filter(|h| cur_state.artifacts.contains_key(*h))
                            .take(holmes_kernel::MAX_ARTIFACT_REFS)
                            .cloned()
                            .collect();
                        let is_recon_intent = matches!(
                            cur_intent_init.kind,
                            IntentKind::Explore | IntentKind::ModuleMap
                        );
                        let is_whitebox_repo_intent = cur_intent_init
                            .target
                            .as_deref()
                            .is_some_and(|t| t.trim().starts_with("repo:"))
                            || cur_state.is_pure_whitebox();
                        if is_whitebox_repo_intent
                            && capped_hashes.is_empty()
                            && let Ok(Some(meta)) =
                                self.broker.materialize_recent_repo_code_slice_artifact(
                                    ctx.actor,
                                    &ctx.actor_id,
                                    cur_intent_init.target.as_deref(),
                                    &format!("settlement-slice:{intent_id}"),
                                )
                        {
                            all_valid_hashes.insert(meta.hash.clone());
                            capped_hashes.insert(meta.hash);
                            if let Ok(refreshed) = store.read_arc() {
                                cur_state = refreshed;
                            }
                        }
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
                                            for inst in &f.instances {
                                                if inst.proposed_by == ctx.actor_id
                                                    || !inst
                                                        .artifact_hashes
                                                        .is_disjoint(&all_valid_hashes)
                                                {
                                                    for ih in &inst.artifact_hashes {
                                                        if ev.len()
                                                            < holmes_kernel::MAX_ARTIFACT_REFS
                                                        {
                                                            ev.insert(ih.clone());
                                                        }
                                                    }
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
                                            for inst in &f.instances {
                                                if inst.proposed_by == ctx.actor_id
                                                    || !inst
                                                        .artifact_hashes
                                                        .is_disjoint(&all_valid_hashes)
                                                {
                                                    for ih in &inst.artifact_hashes {
                                                        if ev.len()
                                                            < holmes_kernel::MAX_ARTIFACT_REFS
                                                        {
                                                            ev.insert(ih.clone());
                                                        }
                                                    }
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
                                if is_whitebox_repo_intent && on_wire_hashes.is_empty() {
                                    if is_recon_intent {
                                        holmes_kernel::SettlementVerdict::ReconMapped {
                                            summary: clip_utf8_bytes(&summary_text, 500),
                                            surface_artifact_hashes: capped_hashes.clone(),
                                        }
                                    } else {
                                        holmes_kernel::SettlementVerdict::Opaque {
                                            blocker: OpaqueBlockerKind::UnknownDialect,
                                            pivot_plan: clip_utf8_bytes(&summary_text, 500),
                                            raw_hashes: capped_hashes.clone(),
                                        }
                                    }
                                } else {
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
                                        let edge = BlockedEdge {
                                            surface_key: clip_utf8_bytes(&target_str, 512),
                                            required_capability: cap.clone(),
                                            reason: clip_utf8_bytes(&summary_text, 500),
                                            credential_epoch: cur_state.credential_epoch,
                                            waived: false,
                                        };
                                        if edge.validate().is_ok()
                                            && staged.blocked_edges.len() < 64
                                        {
                                            staged.blocked_edges.push(edge);
                                        }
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
                            let gap = Gap {
                                id: gap_id,
                                target: target_str.clone(),
                                target_invariant_id: None,
                                description: clip_utf8_bytes(reason, 4000),
                                required_capability: cap.clone(),
                                status: GapStatus::Open,
                                bridged_by_primitive_ids: BTreeSet::new(),
                                updated_at_revision: 0,
                            };
                            if gap.validate().is_ok() && staged.gaps.len() < 64 {
                                staged.gaps.push(gap);
                            }
                        }
                    }

                    let eff_risk_area = merge_risk_area
                        .clone()
                        .or_else(|| cur_intent_init.risk_area.clone());

                    // Auto-derive pure physical wire facts (`ParamErrorOracle` & exact same-object
                    // `AuthzCrossRole` denial pairs) BEFORE evaluating the 1-shot axis reminder (`v4.2.2` `P2.1`).
                    for (op_k, axes, hashes) in self.collect_auto_derived_physical_axes_for_intent(
                        store,
                        &cur_state,
                        &intent_id,
                        &footprint,
                        &all_valid_hashes,
                        &effective_touched_ops,
                    ) {
                        staged.push_axes(op_k, axes, hashes);
                    }

                    // 1-Shot Mandatory Physical Axis Reminder (`B1` / `P2.1`):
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
                            let paired_write_readback_surfaces: BTreeSet<String> =
                                collect_registered_write_readback_pair_surfaces(
                                    &latest_check,
                                    &all_valid_hashes,
                                )
                                .map(|(w_sk, r_sk, _)| [w_sk, r_sk].into_iter().collect())
                                .unwrap_or_default();
                            let mut unclosed_summary: Vec<String> = Vec::new();
                            for op_key in &effective_touched_ops {
                                if let Some(rec) = latest_check.penetration_ledger.get(op_key)
                                    && rec.depth == PenetrationDepth::HandlerReached
                                {
                                    let mut evaluated_union = rec.evaluated_axes.clone();
                                    evaluated_union.extend(staged.staged_axes_for(op_key));
                                    let op_lbl = op_key.surface_label();
                                    let missing: Vec<RequiredAxis> = rec
                                        .required_axes
                                        .difference(&evaluated_union)
                                        .copied()
                                        .filter(|ax| {
                                            !(*ax == RequiredAxis::AuthzCrossRole
                                                && (narrowed_idor_closed_surfaces
                                                    .contains(&op_lbl)
                                                    || paired_write_readback_surfaces
                                                        .contains(&op_lbl)))
                                        })
                                        .collect();
                                    if !missing.is_empty() {
                                        unclosed_summary
                                            .push(format!("{} (missing {:?})", op_lbl, missing));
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
                                    "Mandatory physical axis reminder (1-shot): touched operation(s) {:?} reached handler but still have unclosed mandatory physical axes. Execute a symmetric cross-role probe on the exact same concrete resource ID (paired wire evidence closes `authz_cross_role` automatically), or pass `not_applicable_axes: [\"authz_cross_role\"]` with rationale in `summary` if structurally public/single-principal.",
                                    unclosed_summary
                                ));
                            }
                        }
                    }

                    // Stage inline `anomaly_leads`, `Narrowed` risk coverage, `Opaque` deferrals, and Step 4 recon notes.
                    self.stage_step2_settlement_anomaly_leads(
                        &cur_state,
                        &args,
                        &intent_id,
                        &footprint,
                        &all_valid_hashes,
                        &mut staged,
                    );
                    if let holmes_kernel::SettlementVerdict::Narrowed {
                        ref inferred_guard_mechanism,
                        ref guard_evidence_hashes,
                        ref owner_control_artifact_hash,
                        ref readback_artifact_hash,
                        ..
                    } = verdict
                        && self.ablation.risk_coverage_ledger
                        && let Some(ref ra) = eff_risk_area
                    {
                        for rc_entry in build_validated_narrowed_risk_entries(
                            &cur_state,
                            &ctx.actor_id,
                            ra,
                            inferred_guard_mechanism,
                            guard_evidence_hashes,
                            owner_control_artifact_hash,
                            readback_artifact_hash,
                            &footprint.owner_control_by_op,
                        ) {
                            staged.push_risk_coverage(rc_entry);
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
                                if deferral.validate().is_ok()
                                    && staged.deferred_directions.len() < 32
                                {
                                    staged.deferred_directions.push(deferral);
                                }
                                break;
                            }
                        }
                    }

                    let outcome_label = match verdict {
                        holmes_kernel::SettlementVerdict::ReconMapped { .. } => "recon_mapped",
                        holmes_kernel::SettlementVerdict::Broken { .. } => "broken",
                        holmes_kernel::SettlementVerdict::Narrowed { .. } => "narrowed",
                        holmes_kernel::SettlementVerdict::Opaque { .. } => "opaque",
                        holmes_kernel::SettlementVerdict::GateBlocked { .. } => "gate_blocked",
                    };
                    let planned_summary_fallback = top_summary.clone().or_else(|| match &verdict {
                        holmes_kernel::SettlementVerdict::ReconMapped { summary, .. } => {
                            Some(summary.clone())
                        }
                        holmes_kernel::SettlementVerdict::Broken { finding_ids, .. } => {
                            let joined = finding_ids
                                .iter()
                                .map(String::as_str)
                                .collect::<Vec<_>>()
                                .join(", ");
                            Some(format!("Confirmed broken invariant(s): {joined}"))
                        }
                        holmes_kernel::SettlementVerdict::Narrowed {
                            inferred_guard_mechanism,
                            ..
                        } => Some(inferred_guard_mechanism.clone()),
                        holmes_kernel::SettlementVerdict::Opaque { pivot_plan, .. } => {
                            Some(pivot_plan.clone())
                        }
                        holmes_kernel::SettlementVerdict::GateBlocked { reason, .. } => {
                            Some(reason.clone())
                        }
                    });
                    self.stage_step4_settlement_recon_memory(
                        ctx,
                        &cur_state,
                        &args,
                        &intent_id,
                        &target_str,
                        merge_domain_cell
                            .as_deref()
                            .or(cur_intent_init.domain_cell.as_deref()),
                        planned_summary_fallback.as_deref(),
                        &all_valid_hashes,
                        &mut staged,
                    );

                    let verdict_for_commit = verdict.clone();
                    let (settled_rev, inline_lead_ids, persisted_note_ids, settlement_warnings) =
                        self.commit_or_fallback_settlement(
                            ctx,
                            store,
                            &intent_id,
                            &cur_intent_init,
                            active_attempt_id.as_deref(),
                            Some(&verdict_for_commit),
                            &target_str,
                            eff_risk_area.as_deref(),
                            staged,
                            |latest, cur_intent| {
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

                                let att_outcome = match verdict {
                                    holmes_kernel::SettlementVerdict::ReconMapped {
                                        ref summary,
                                        ..
                                    } => {
                                        cur_intent.status = IntentStatus::Completed;
                                        let eff_sum = top_summary
                                            .as_deref()
                                            .filter(|s| !s.is_empty())
                                            .unwrap_or(summary.as_str());
                                        cur_intent.outcome_summary =
                                            Some(clip_utf8_bytes(eff_sum, 480));
                                        AttemptOutcome::Completed
                                    }
                                    holmes_kernel::SettlementVerdict::Broken {
                                        ref finding_ids,
                                        ..
                                    } => {
                                        cur_intent.status = IntentStatus::Completed;
                                        let joined = finding_ids
                                            .iter()
                                            .map(String::as_str)
                                            .collect::<Vec<_>>()
                                            .join(", ");
                                        let eff_sum = top_summary.clone().unwrap_or_else(|| {
                                            format!("Confirmed broken invariant(s): {joined}")
                                        });
                                        cur_intent.outcome_summary =
                                            Some(clip_utf8_bytes(&eff_sum, 480));
                                        AttemptOutcome::Completed
                                    }
                                    holmes_kernel::SettlementVerdict::Narrowed {
                                        ref inferred_guard_mechanism,
                                        ref open_seams,
                                        ref guard_evidence_hashes,
                                        ref owner_control_artifact_hash,
                                        ref readback_artifact_hash,
                                        ..
                                    } => {
                                        cur_intent.status = IntentStatus::Completed;
                                        for h in guard_evidence_hashes.iter() {
                                            if latest.artifacts.contains_key(h) {
                                                cur_intent
                                                    .evidence_artifact_hashes
                                                    .insert(h.clone());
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
                                        cur_intent.outcome_summary =
                                            Some(clip_utf8_bytes(&eff_sum, 480));
                                        AttemptOutcome::Completed
                                    }
                                    holmes_kernel::SettlementVerdict::Opaque {
                                        ref blocker,
                                        ref pivot_plan,
                                        ref raw_hashes,
                                        ..
                                    } => {
                                        for h in raw_hashes.iter() {
                                            if latest.artifacts.contains_key(h) {
                                                cur_intent
                                                    .evidence_artifact_hashes
                                                    .insert(h.clone());
                                            }
                                        }
                                        if blocker.is_transient() && cur_intent.attempt_count < 2 {
                                            cur_intent.status = IntentStatus::Open;
                                            cur_intent.attempt_count =
                                                cur_intent.attempt_count.saturating_add(1);
                                            cur_intent.escalation_tier =
                                                cur_intent.escalation_tier.max(1);
                                            cur_intent.outcome_summary = Some(clip_utf8_bytes(
                                                &format!(
                                                    "[TRANSIENT OPAQUE {:?}] {}",
                                                    blocker, pivot_plan
                                                ),
                                                480,
                                            ));
                                            AttemptOutcome::Escalated
                                        } else {
                                            cur_intent.status = IntentStatus::Exhausted;
                                            cur_intent.attempt_count =
                                                cur_intent.attempt_count.saturating_add(1);
                                            cur_intent.outcome_summary = Some(clip_utf8_bytes(
                                                &format!("[OPAQUE {:?}] {}", blocker, pivot_plan),
                                                480,
                                            ));
                                            AttemptOutcome::Exhausted
                                        }
                                    }
                                    holmes_kernel::SettlementVerdict::GateBlocked {
                                        ref blocker_capability,
                                        ref reason,
                                        ..
                                    } => {
                                        cur_intent.status = IntentStatus::Parked;
                                        cur_intent.outcome_summary =
                                            Some(clip_utf8_bytes(reason, 480));
                                        let eff_cap = blocker_capability
                                            .clone()
                                            .or_else(|| blocker_cap.clone())
                                            .filter(|c| !c.trim().is_empty());
                                        if let Some(cap) = eff_cap {
                                            let gap_id =
                                                format!(
                                                    "gap-{}-{}",
                                                    intent_id
                                                        .chars()
                                                        .filter(|c| c.is_ascii_alphanumeric()
                                                            || *c == '-')
                                                        .take(18)
                                                        .collect::<String>(),
                                                    cap.chars()
                                                        .filter(|c| c.is_ascii_alphanumeric()
                                                            || *c == '-')
                                                        .take(14)
                                                        .collect::<String>()
                                                        .to_ascii_lowercase()
                                                );
                                            cur_intent.required_capabilities.insert(cap);
                                            cur_intent.fills_gap_ids.insert(gap_id);
                                        }
                                        AttemptOutcome::Parked
                                    }
                                };
                                cur_intent.settlement_verdict = Some(verdict.clone());
                                cur_intent.tactical_phase =
                                    latest.derive_tactical_phase(cur_intent);
                                att_outcome
                            },
                        )?;

                    let mut res_obj = json!({
                        "intent_id": intent_id,
                        "outcome": outcome_label,
                        "revision": settled_rev,
                    });
                    if !inline_lead_ids.is_empty() {
                        res_obj["recorded_anomaly_lead_ids"] = json!(inline_lead_ids);
                    }
                    if !persisted_note_ids.is_empty() {
                        res_obj["recorded_recon_note_ids"] = json!(persisted_note_ids);
                    }
                    if !settlement_warnings.is_empty() {
                        res_obj["warnings"] = json!(settlement_warnings);
                    }
                    if let Some(disp) = mode2_disposition {
                        res_obj["disposition"] = Value::String(disp);
                        res_obj["auto_downgraded"] = Value::Bool(auto_downgraded);
                    }
                    *deferred_post = Some(DeferredPostSettlement {
                        parent_intent: cur_intent_init,
                        active_attempt_id,
                        verdict: Some(verdict),
                        args,
                    });
                    return Ok((res_obj, None));
                }

                let outcome = req_str(&args, "outcome")?;
                let summary = req_str(&args, "summary")?;
                let mut staged = SettlementStagedEffects::default();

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
                            let gap = Gap {
                                id: gap_id,
                                target: target_str.clone(),
                                target_invariant_id: None,
                                description: summary.clone(),
                                required_capability: cap.clone(),
                                status: GapStatus::Open,
                                bridged_by_primitive_ids: BTreeSet::new(),
                                updated_at_revision: 0,
                            };
                            if gap.validate().is_ok() {
                                staged.gaps.push(gap);
                            }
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
                            let de = DeadEnd {
                                fingerprint: format!("intent:{intent_id}"),
                                target: target_str.clone(),
                                reason: summary.chars().take(240).collect(),
                                artifact_hashes: resolved_art_hashes
                                    .iter()
                                    .filter(|h| cur_state.artifacts.contains_key(*h))
                                    .take(holmes_kernel::MAX_ARTIFACT_REFS)
                                    .cloned()
                                    .collect(),
                                recorded_at_revision: 0,
                            };
                            if de.validate().is_ok() {
                                staged.dead_ends.push(de);
                            }
                        }
                    }
                    _ => {}
                }

                let empty_fp = holmes_runtime::SessionWireFootprint::default();
                self.stage_step2_settlement_anomaly_leads(
                    &cur_state,
                    &args,
                    &intent_id,
                    &empty_fp,
                    &resolved_art_hashes,
                    &mut staged,
                );
                if outcome != "escalate" {
                    self.stage_step4_settlement_recon_memory(
                        ctx,
                        &cur_state,
                        &args,
                        &intent_id,
                        &target_str,
                        cur_intent_init.domain_cell.as_deref(),
                        Some(summary.as_str()),
                        &resolved_art_hashes,
                        &mut staged,
                    );
                }

                let (settled_rev, inline_lead_ids, persisted_note_ids, settlement_warnings) = self
                    .commit_or_fallback_settlement(
                        ctx,
                        store,
                        &intent_id,
                        &cur_intent_init,
                        active_attempt_id.as_deref(),
                        None,
                        &target_str,
                        cur_intent_init.risk_area.as_deref(),
                        staged,
                        |latest, cur_intent| {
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
                                    AttemptOutcome::Parked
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
                                        AttemptOutcome::Escalated
                                    } else {
                                        cur_intent.status = IntentStatus::Exhausted;
                                        cur_intent.attempt_count =
                                            cur_intent.attempt_count.saturating_add(1);
                                        cur_intent.outcome_summary =
                                            Some(format!("[TIER-2 CHECKPOINT] {cp}"));
                                        AttemptOutcome::Exhausted
                                    }
                                }
                                _ => {
                                    cur_intent.status = IntentStatus::Completed;
                                    AttemptOutcome::Completed
                                }
                            }
                        },
                    )?;
                let mut res_obj = json!({
                    "intent_id": intent_id,
                    "outcome": outcome,
                    "revision": settled_rev,
                });
                if !inline_lead_ids.is_empty() {
                    res_obj["recorded_anomaly_lead_ids"] = json!(inline_lead_ids);
                }
                if !persisted_note_ids.is_empty() {
                    res_obj["recorded_recon_note_ids"] = json!(persisted_note_ids);
                }
                if !settlement_warnings.is_empty() {
                    res_obj["warnings"] = json!(settlement_warnings);
                }
                if outcome != "escalate" {
                    *deferred_post = Some(DeferredPostSettlement {
                        parent_intent: cur_intent_init,
                        active_attempt_id,
                        verdict: None,
                        args,
                    });
                }
                Ok((res_obj, None))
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

    /// Commit staged `complete_intent` side effects either:
    /// 1. Atomically in ONE single `Event::AttemptSettlementCommitted` ledger commit via
    ///    `store.commit_attempt_settlement_cas` when `ctx.actor == ActorRole::Worker` and an
    ///    active `attempt_id` exists (`WP4`), guaranteeing ZERO partial mutations on a lost lease; or
    /// 2. Via the lease-fenced fallback path (standalone unit tests without `AttemptStarted` or
    ///    `Lead`/`Operator`), executing the lease-fenced `Intent` CAS transition FIRST before
    ///    flushing staged side effects so a lost lease still writes ZERO partial coverage/leads/notes!
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn commit_or_fallback_settlement<F>(
        &self,
        ctx: &ToolContext,
        store: &CaseStore,
        intent_id: &str,
        cur_intent_init: &Intent,
        active_attempt_id: Option<&str>,
        verdict: Option<&holmes_kernel::SettlementVerdict>,
        fallback_surface: &str,
        fallback_risk_area: Option<&str>,
        mut staged: SettlementStagedEffects,
        mut mutate_intent: F,
    ) -> std::result::Result<(u64, Vec<String>, Vec<String>, Vec<String>), String>
    where
        F: FnMut(&CaseState, &mut Intent) -> AttemptOutcome,
    {
        if ctx.actor == ActorRole::Worker
            && let Some(aid) = active_attempt_id
        {
            let mut recorded_lead_ids = Vec::new();
            let mut recorded_note_ids = Vec::new();
            let cas_res =
                store.commit_attempt_settlement_cas(ctx.actor, &ctx.actor_id, |live_state| {
                    let mut cur_intent = live_state.intents.get(intent_id)?.clone();
                    if cur_intent.status != IntentStatus::Claimed
                        || cur_intent.claimed_by.as_deref() != Some(ctx.actor_id.as_str())
                    {
                        return None;
                    }
                    if let Some(ref live_aid) = cur_intent.active_attempt_id
                        && live_aid != aid
                    {
                        return None;
                    }
                    let attempt_outcome = mutate_intent(live_state, &mut cur_intent);
                    let risk_coverage: Vec<RiskCoverageEntry> = staged
                        .risk_coverage
                        .iter()
                        .filter(|rc| {
                            rc.validate().is_ok()
                                && live_state.validate_risk_coverage_wire_evidence(rc).is_ok()
                                && !(matches!(
                                    rc.outcome,
                                    RiskCoverageOutcome::NoIssueObserved
                                        | RiskCoverageOutcome::RuledOut
                                ) && live_state.has_active_finding_covering_risk_surface(
                                    &rc.surface_key,
                                    &rc.risk_area,
                                ))
                        })
                        .cloned()
                        .collect();
                    let axes_evaluated: Vec<(
                        FiveDimOperationKey,
                        BTreeSet<RequiredAxis>,
                        BTreeSet<String>,
                    )> = staged
                        .axes_evaluated
                        .iter()
                        .filter_map(|(op_k, axes, ev_set)| {
                            if axes.is_empty()
                                || !live_state.is_business_operation_eligible_for_axes(op_k)
                            {
                                return None;
                            }
                            let valid_ev: BTreeSet<String> = ev_set
                                .iter()
                                .filter(|h| live_state.artifacts.contains_key(*h))
                                .cloned()
                                .collect();
                            (!valid_ev.is_empty()).then(|| (op_k.clone(), axes.clone(), valid_ev))
                        })
                        .collect();
                    let anomaly_leads: Vec<AnomalyLead> = staged
                        .anomaly_leads
                        .iter()
                        .filter(|lead| {
                            lead.validate().is_ok()
                                && lead.evidence_artifact_hashes.iter().all(|h| {
                                    live_state.artifacts.contains_key(h)
                                        || live_state.resolve_observation_by_artifact(h).is_some()
                                })
                        })
                        .cloned()
                        .collect();
                    let recon_notes: Vec<holmes_kernel::CognitionNote> = staged
                        .recon_notes
                        .iter()
                        .filter(|n| {
                            !n.id.trim().is_empty()
                                && !n.content.trim().is_empty()
                                && n.artifact_hashes
                                    .iter()
                                    .all(|h| live_state.artifacts.contains_key(h))
                        })
                        .cloned()
                        .collect();
                    recorded_lead_ids = anomaly_leads.iter().map(|l| l.id.clone()).collect();
                    recorded_note_ids = recon_notes.iter().map(|n| n.id.clone()).collect();
                    let evidence_links = derive_settlement_evidence_links(
                        live_state,
                        aid,
                        verdict,
                        &risk_coverage,
                        fallback_surface,
                        fallback_risk_area,
                    );
                    let (usage, prev_tools) =
                        crate::lineage::current_active_attempt_metrics().unwrap_or_default();
                    let tool_call_count = prev_tools.max(1);
                    Some(AttemptSettlementCommit {
                        attempt_id: aid.to_string(),
                        intent_id: intent_id.to_string(),
                        lease_owner: ctx.actor_id.clone(),
                        intent_after: cur_intent,
                        attempt_outcome,
                        usage,
                        tool_call_count,
                        capsule_hash: None,
                        risk_coverage,
                        axes_evaluated,
                        dead_ends: staged.dead_ends.clone(),
                        gaps: staged.gaps.clone(),
                        deferred_directions: staged.deferred_directions.clone(),
                        blocked_edges: staged.blocked_edges.clone(),
                        anomaly_leads,
                        recon_notes,
                        evidence_links,
                    })
                });
            let updated_state = match cas_res {
                Ok(Some(st)) => st,
                Ok(None) => {
                    return Err(format!(
                        "intent '{intent_id}' is no longer claimed by '{}' (fenced out)",
                        ctx.actor_id
                    ));
                }
                Err(e) => return Err(e.to_string()),
            };
            if !staged.recon_archive_lines.is_empty() {
                let _ = self.broker.append_recon_archive_entry(
                    ctx.actor,
                    &ctx.actor_id,
                    Some(intent_id),
                    staged.recon_is_tainted,
                    "complete_intent",
                    &staged.recon_archive_lines.join("\n"),
                );
            }
            if !recorded_note_ids.is_empty()
                && let Err(e) = self
                    .broker
                    .sync_materialized_recon_state_md(&BTreeSet::new())
            {
                staged
                    .warnings
                    .push(format!("materialized RECON_STATE.md refresh warning: {e}"));
            }
            return Ok((
                updated_state.revision,
                recorded_lead_ids,
                recorded_note_ids,
                staged.warnings,
            ));
        }

        // Fallback path (standalone unit tests without `AttemptStarted` or `Lead`/`Operator`):
        // Execute the lease-fenced `Intent` CAS transition FIRST so a lost lease writes ZERO side effects!
        let mut settled_rev = 0u64;
        let mut settled = false;
        for _ in 0..8 {
            let latest = store.read_arc().map_err(|e| e.to_string())?;
            let Some(mut cur_intent) = latest.intents.get(intent_id).cloned() else {
                return Err(format!("unknown intent '{intent_id}'"));
            };
            if ctx.actor == ActorRole::Worker {
                if cur_intent.status == IntentStatus::Claimed
                    && cur_intent.claimed_by.as_deref() != Some(ctx.actor_id.as_str())
                {
                    return Err(format!(
                        "intent '{intent_id}' was reclaimed by '{}' before settlement",
                        cur_intent.claimed_by.as_deref().unwrap_or("worker")
                    ));
                }
                if cur_intent.active_attempt_id.is_some() {
                    return Err(format!(
                        "fenced out: intent '{intent_id}' is owned by active_attempt_id '{}'",
                        cur_intent.active_attempt_id.as_deref().unwrap_or("")
                    ));
                }
                if cur_intent.status != IntentStatus::Claimed
                    && (cur_intent_init.status == IntentStatus::Claimed
                        || cur_intent.attempt_count > 0
                        || latest.attempts_by_intent.contains_key(intent_id)
                        || matches!(
                            cur_intent.status,
                            IntentStatus::Completed
                                | IntentStatus::Exhausted
                                | IntentStatus::Pruned
                                | IntentStatus::Merged
                        ))
                {
                    return Err(format!(
                        "intent '{intent_id}' is no longer claimed by '{}'",
                        ctx.actor_id
                    ));
                }
            } else if cur_intent.status == IntentStatus::Claimed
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
            let _ = mutate_intent(&latest, &mut cur_intent);
            if was_claimed_by_self {
                let target_next = cur_intent.clone();
                match store.settle_claimed_intent_cas(&ctx.actor_id, intent_id, |next| {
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

        for de in staged.dead_ends {
            if let Ok(st) = store.record_dead_end(ctx.actor, &ctx.actor_id, de) {
                settled_rev = st.revision;
            }
        }
        for edge in staged.blocked_edges {
            if let Ok(st) = store.upsert_blocked_edge(ctx.actor, &ctx.actor_id, edge) {
                settled_rev = st.revision;
            }
        }
        for gap in staged.gaps {
            if let Ok(st) = store.upsert_gap(ctx.actor, &ctx.actor_id, gap) {
                settled_rev = st.revision;
            }
        }
        for (op_key, axes, ev_hashes) in staged.axes_evaluated {
            if let Ok(st) = store.record_operation_axes_evaluated(
                ctx.actor,
                &ctx.actor_id,
                op_key,
                axes,
                ev_hashes,
            ) {
                settled_rev = st.revision;
            }
        }
        for rc in staged.risk_coverage {
            if let Ok(st) = store.record_risk_coverage(ctx.actor, &ctx.actor_id, rc) {
                settled_rev = st.revision;
            }
        }
        for def in staged.deferred_directions {
            if let Ok(st) =
                store.record_deferred_direction(ActorRole::Runtime, "opaque-blocker-guard", def)
            {
                settled_rev = st.revision;
            }
        }
        let mut recorded_lead_ids = Vec::new();
        for (idx, lead) in staged.anomaly_leads.into_iter().enumerate() {
            let lid = lead.id.clone();
            match store.record_anomaly_lead(ctx.actor, &ctx.actor_id, lead) {
                Ok(st) => {
                    settled_rev = st.revision;
                    recorded_lead_ids.push(lid);
                }
                Err(e) => staged
                    .warnings
                    .push(format!("anomaly_leads[{idx}] skipped: {e}")),
            }
        }
        if !staged.recon_archive_lines.is_empty() {
            let _ = self.broker.append_recon_archive_entry(
                ctx.actor,
                &ctx.actor_id,
                Some(intent_id),
                staged.recon_is_tainted,
                "complete_intent",
                &staged.recon_archive_lines.join("\n"),
            );
        }
        let mut recorded_note_ids = Vec::new();
        if !staged.recon_notes.is_empty() {
            let ids: Vec<String> = staged.recon_notes.iter().map(|n| n.id.clone()).collect();
            match store.record_notes_batch(ctx.actor, &ctx.actor_id, staged.recon_notes) {
                Ok(st) => {
                    settled_rev = st.revision;
                    recorded_note_ids = ids;
                }
                Err(e) => staged.warnings.push(format!(
                    "failed to record settlement recon notes batch: {e}"
                )),
            }
            if let Err(e) = self
                .broker
                .sync_materialized_recon_state_md(&BTreeSet::new())
            {
                staged
                    .warnings
                    .push(format!("materialized RECON_STATE.md refresh warning: {e}"));
            }
        }

        Ok((
            settled_rev,
            recorded_lead_ids,
            recorded_note_ids,
            staged.warnings,
        ))
    }

    /// `v4.4` `A5` Step 2: Pure staging of inline `anomaly_leads` (`<= 3`) using `lead-settle-<12hex>`.
    fn stage_step2_settlement_anomaly_leads(
        &self,
        cur_state: &CaseState,
        args: &Value,
        intent_id: &str,
        footprint: &holmes_runtime::SessionWireFootprint,
        all_valid_hashes: &BTreeSet<String>,
        staged: &mut SettlementStagedEffects,
    ) {
        let Some(raw_leads) = args.get("anomaly_leads").filter(|v| !v.is_null()) else {
            return;
        };
        let Some(arr) = raw_leads.as_array() else {
            staged
                .warnings
                .push("ignored `anomaly_leads`: expected JSON array".into());
            return;
        };
        let setup_chain: Vec<String> = footprint
            .setup_chain
            .iter()
            .filter(|s| !s.trim().is_empty())
            .take(16)
            .map(|s| clip_utf8_bytes(s, 120))
            .collect();

        for (idx, item) in arr.iter().take(3).enumerate() {
            let Some(obj) = item.as_object() else {
                staged
                    .warnings
                    .push(format!("ignored anomaly_leads[{idx}]: expected object"));
                continue;
            };
            let raw_surf = obj
                .get("surface_key")
                .or_else(|| obj.get("surface"))
                .or_else(|| obj.get("target"))
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            let raw_sum = obj
                .get("summary")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            if raw_surf.is_empty() || raw_sum.is_empty() {
                staged.warnings.push(format!(
                    "ignored anomaly_leads[{idx}]: `surface_key` and `summary` must be non-empty"
                ));
                continue;
            }
            if contains_hard_captcha_solver_library(&format!("{raw_surf} {raw_sum}")) {
                staged.warnings.push(format!(
                    "ignored anomaly_leads[{idx}]: blocked by Anti-CAPTCHA gate"
                ));
                continue;
            }
            let kind: AnomalyLeadKind = obj
                .get("kind")
                .cloned()
                .and_then(|v| serde_json::from_value(v).ok())
                .unwrap_or(AnomalyLeadKind::HypothesisDriven);
            let active_role = obj
                .get("active_role")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| clip_utf8_bytes(s, 64));
            let mut ev_hashes: BTreeSet<String> = obj
                .get("evidence_hashes")
                .or_else(|| obj.get("artifact_hashes"))
                .and_then(Value::as_array)
                .map(|a| {
                    let raw: BTreeSet<String> = a
                        .iter()
                        .filter_map(Value::as_str)
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect();
                    resolve_artifact_hashes(cur_state, raw)
                })
                .unwrap_or_default()
                .into_iter()
                .filter(|h| h.len() == 64 && cur_state.artifacts.contains_key(h))
                .take(holmes_kernel::MAX_ARTIFACT_REFS)
                .collect();
            if ev_hashes.is_empty() {
                for h in all_valid_hashes {
                    if cur_state.artifacts.contains_key(h) {
                        ev_hashes.insert(h.clone());
                        if ev_hashes.len() >= 4 {
                            break;
                        }
                    }
                }
            }
            let norm_surface =
                resolve_or_canonicalize_risk_surface_key(cur_state, raw_surf, &ev_hashes)
                    .unwrap_or_else(|_| clip_utf8_bytes(raw_surf, 512));
            let lead_id = obj
                .get("id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| sanitize_slug_id(s, "lead"))
                .unwrap_or_else(|| {
                    let seed = format!(
                        "{intent_id}|{kind:?}|{}|{}",
                        norm_surface.to_ascii_lowercase(),
                        active_role.as_deref().unwrap_or("").to_ascii_lowercase()
                    );
                    let h = blake3::hash(seed.as_bytes()).to_hex();
                    format!("lead-settle-{}", &h[..12])
                });
            let risk_area = obj
                .get("risk_area")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|ra| {
                    holmes_kernel::normalize_risk_area(ra)
                        .map(ToOwned::to_owned)
                        .unwrap_or_else(|| clip_utf8_bytes(ra, 64))
                });
            let rcp = format!(
                "{}#{}",
                clip_utf8_bytes(&norm_surface, 180),
                risk_area.as_deref().unwrap_or("hypothesis")
            );
            let lead = AnomalyLead {
                id: lead_id,
                kind,
                surface_key: clip_utf8_bytes(&norm_surface, 512),
                summary: clip_utf8_bytes(raw_sum, holmes_kernel::MAX_TEXT_BYTES),
                setup_chain: setup_chain.clone(),
                active_role,
                evidence_artifact_hashes: ev_hashes,
                response_skeleton_hash: String::new(),
                root_cause_prefix: clip_utf8_bytes(&rcp, 256),
                suggested_profile: SurfaceProfile::HttpCore,
                observed_status: None,
                risk_area,
                spawned_intent_id: None,
                resolved: false,
                recorded_at_revision: 0,
            };
            if let Err(e) = lead.validate() {
                staged
                    .warnings
                    .push(format!("anomaly_leads[{idx}] skipped: {e}"));
            } else if let Some(slot) = staged.anomaly_leads.iter_mut().find(|l| l.id == lead.id) {
                *slot = lead;
            } else if staged.anomaly_leads.len() < 64 {
                staged.anomaly_leads.push(lead);
            }
        }
    }

    /// `v4.4` `A5 + A7` Step 4: Pure staging of settlement recon notes (`note-takeaway-<intent_id>`,
    /// optional `note-contract-*`, optional `note-env-*`) and cold WAL archive lines.
    #[allow(clippy::too_many_arguments)]
    fn stage_step4_settlement_recon_memory(
        &self,
        ctx: &ToolContext,
        cur_state: &CaseState,
        args: &Value,
        intent_id: &str,
        target_str: &str,
        domain_cell_hint: Option<&str>,
        summary_fallback: Option<&str>,
        evidence_hashes: &BTreeSet<String>,
        staged: &mut SettlementStagedEffects,
    ) {
        let is_tainted = cur_state.intel_tainted_actors.contains(&ctx.actor_id)
            || cur_state.intel_tainted_intents.contains(intent_id);
        staged.recon_is_tainted = is_tainted;
        let settled_intent = cur_state.intents.get(intent_id);
        let eff_target = settled_intent
            .and_then(|i| i.target.as_deref())
            .filter(|t| !t.trim().is_empty())
            .unwrap_or(target_str);
        let origin_for_keys = holmes_kernel::normalize_web_origin_url(eff_target)
            .or_else(|| {
                holmes_kernel::extract_target_web_origins(eff_target)
                    .into_iter()
                    .next()
            })
            .or_else(|| {
                cur_state
                    .targets
                    .values()
                    .find_map(holmes_kernel::canonical_origin_dedup_key)
            })
            .unwrap_or_else(|| eff_target.trim().to_string());
        let module_hint = domain_cell_hint.or(Some(eff_target));
        let art_refs: BTreeSet<String> = evidence_hashes
            .iter()
            .filter(|h| h.len() == 64 && cur_state.artifacts.contains_key(*h))
            .take(8)
            .cloned()
            .collect();

        // 1. Settled takeaway (`note-takeaway-<intent_id>`, `<= 360` Unicode chars).
        let raw_takeaway = opt_str(args, "takeaway")
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                summary_fallback
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
            })
            .or_else(|| {
                settled_intent
                    .and_then(|i| i.outcome_summary.as_deref())
                    .map(ToOwned::to_owned)
            });
        if let Some(tk) = raw_takeaway {
            let scrubbed = self.broker.scrub_recon_text(&tk);
            let body = holmes_kernel::collapse_single_line_recon(
                &scrubbed,
                holmes_kernel::MAX_WORKER_TAKEAWAY_CHARS,
            );
            if !body.is_empty() {
                let nid = holmes_kernel::build_settled_takeaway_note_id(intent_id);
                let labeled = if eff_target.trim().is_empty() || body.contains(eff_target.trim()) {
                    format!("[{intent_id}] {body}")
                } else {
                    format!("[{intent_id} @ {}] {body}", eff_target.trim())
                };
                let clipped = holmes_kernel::clip_unicode_chars(
                    &labeled,
                    holmes_kernel::MAX_WORKER_TAKEAWAY_CHARS,
                );
                staged
                    .recon_archive_lines
                    .push(format!("[TAKEAWAY] {clipped}"));
                staged.recon_notes.push(holmes_kernel::CognitionNote {
                    id: nid,
                    kind: holmes_kernel::NoteKind::Modeling,
                    target: (!eff_target.trim().is_empty()).then(|| eff_target.trim().to_string()),
                    content: clipped,
                    artifact_hashes: art_refs.clone(),
                    calibrated_confirmed: None,
                    taint_carrying: is_tainted,
                    recorded_at_revision: 0,
                });
            }
        }

        // 2. Architectural contracts (`note-contract-<origin>-<facet>[-<mod>]`, `<= 4` items, `<= 320` chars).
        if let Some(rc_val) = args.get("recon_contracts").filter(|v| !v.is_null()) {
            let items: Vec<&Value> = match rc_val {
                Value::Array(arr) => arr.iter().take(4).collect(),
                obj @ Value::Object(_) => vec![obj],
                _ => {
                    staged
                        .warnings
                        .push("ignored `recon_contracts`: expected array or object".into());
                    Vec::new()
                }
            };
            for item in items {
                let Some(obj) = item.as_object() else {
                    continue;
                };
                let raw_facet = obj
                    .get("facet")
                    .or_else(|| obj.get("kind"))
                    .and_then(Value::as_str)
                    .unwrap_or("api_routing");
                let raw_sum = obj
                    .get("summary")
                    .or_else(|| obj.get("content"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if raw_sum.trim().is_empty() {
                    continue;
                }
                let facet = holmes_kernel::ReconContractFacet::parse_lenient(raw_facet);
                let scrubbed = self.broker.scrub_recon_text(raw_sum);
                let body = holmes_kernel::collapse_single_line_recon(
                    &format!("[{}] {}", facet.as_slug(), scrubbed),
                    holmes_kernel::MAX_WORKER_CONTRACT_CHARS,
                );
                if body.is_empty() {
                    continue;
                }
                let cid = holmes_kernel::build_recon_contract_note_id(
                    &origin_for_keys,
                    facet,
                    module_hint,
                );
                staged
                    .recon_archive_lines
                    .push(format!("[CONTRACT:{cid}] {body}"));
                if let Some(existing_slot) = staged.recon_notes.iter_mut().find(|n| n.id == cid) {
                    existing_slot.content = body;
                } else {
                    staged.recon_notes.push(holmes_kernel::CognitionNote {
                        id: cid,
                        kind: holmes_kernel::NoteKind::Modeling,
                        target: Some(origin_for_keys.clone()),
                        content: body,
                        artifact_hashes: art_refs.clone(),
                        calibrated_confirmed: None,
                        taint_carrying: is_tainted,
                        recorded_at_revision: 0,
                    });
                }
            }
        }

        // 3. Live environment / session status (`note-env-<origin>[-role-<role>]`, `<= 200` chars; lenient `S4`).
        if let Some(env_val) = args.get("env_status").filter(|v| !v.is_null()) {
            let (raw_env_text, role_hint) = match env_val {
                Value::String(s) => (s.as_str(), opt_str(args, "env_role")),
                Value::Object(map) => (
                    map.get("summary")
                        .or_else(|| map.get("status"))
                        .or_else(|| map.get("content"))
                        .and_then(Value::as_str)
                        .unwrap_or(""),
                    map.get("role")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned),
                ),
                _ => {
                    staged
                        .warnings
                        .push("ignored `env_status`: expected string or object".into());
                    ("", None)
                }
            };
            if !raw_env_text.trim().is_empty() {
                let verified_role = role_hint
                    .as_deref()
                    .and_then(|rh| self.resolve_verified_case_vault_role(cur_state, rh));
                let scrubbed = self.broker.scrub_recon_text(raw_env_text);
                let body = holmes_kernel::collapse_single_line_recon(
                    &scrubbed,
                    holmes_kernel::MAX_WORKER_ENV_CHARS,
                );
                if !body.is_empty() {
                    let eid = holmes_kernel::build_recon_env_note_id(
                        &origin_for_keys,
                        verified_role.as_deref(),
                    );
                    staged
                        .recon_archive_lines
                        .push(format!("[ENV:{eid}] {body}"));
                    if let Some(existing_slot) = staged.recon_notes.iter_mut().find(|n| n.id == eid)
                    {
                        existing_slot.content = body;
                    } else {
                        staged.recon_notes.push(holmes_kernel::CognitionNote {
                            id: eid,
                            kind: holmes_kernel::NoteKind::Modeling,
                            target: Some(origin_for_keys.clone()),
                            content: body,
                            artifact_hashes: art_refs,
                            calibrated_confirmed: None,
                            taint_carrying: is_tainted,
                            recorded_at_revision: 0,
                        });
                    }
                }
            }
        }
        if staged.recon_notes.len() > holmes_kernel::MAX_RECON_NOTES_BATCH_LEN {
            staged
                .recon_notes
                .truncate(holmes_kernel::MAX_RECON_NOTES_BATCH_LEN);
        }
    }

    fn resolve_verified_case_vault_role(
        &self,
        state: &CaseState,
        candidate_role: &str,
    ) -> Option<String> {
        let trimmed = candidate_role.trim();
        if trimmed.is_empty() {
            return None;
        }
        if let Some(raw_vault) = self.broker.read_vault_auth_profiles_raw()
            && let Ok(Value::Array(arr)) = serde_json::from_str::<Value>(&raw_vault)
        {
            for item in arr {
                if let Some(r) = item
                    .get("role")
                    .or_else(|| item.get("id"))
                    .and_then(Value::as_str)
                    && r.trim().eq_ignore_ascii_case(trimmed)
                {
                    return Some(r.trim().to_string());
                }
            }
        }
        for node in state.endpoints.values() {
            for mc in node.methods.values() {
                for vc in mc.vectors.values() {
                    for r in vc.roles.keys() {
                        if r.eq_ignore_ascii_case(trimmed) {
                            return Some(r.clone());
                        }
                    }
                }
            }
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn stage_explicit_intent_closures(
        &self,
        ctx: &ToolContext,
        store: &CaseStore,
        cur_state: &CaseState,
        args: &Value,
        intent_id: &str,
        target_str: &str,
        top_summary: Option<&str>,
        footprint: &holmes_runtime::SessionWireFootprint,
        all_valid_hashes: &BTreeSet<String>,
        effective_touched_ops: &BTreeSet<FiveDimOperationKey>,
        staged: &mut SettlementStagedEffects,
    ) -> std::result::Result<(), String> {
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
                    resolve_artifact_hashes(cur_state, raw_item_hashes)
                        .into_iter()
                        .filter(|h| cur_state.artifacts.contains_key(h))
                        .collect();
                if item_hashes.is_empty() {
                    for h in all_valid_hashes {
                        if cur_state.artifacts.contains_key(h)
                            && let Some(obs) = cur_state.resolve_observation_by_artifact(h)
                            && obs.on_wire
                            && observation_matches_surface_key(cur_state, &obs, &raw_sk)
                        {
                            item_hashes.insert(h.clone());
                        }
                    }
                }
                let sk = match resolve_or_canonicalize_risk_surface_key(
                    cur_state,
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
                            && observation_matches_surface_key(cur_state, &obs, &sk)
                        {
                            item_hashes.insert(h.clone());
                        }
                    }
                }
                let owner_ctrl = if norm_ra == "idor_bac" {
                    opt_str(item, "owner_control_artifact_hash")
                        .map(|r| resolve_single_artifact_hash(cur_state, &r))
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
                    .map(|r| resolve_single_artifact_hash(cur_state, &r))
                    .filter(|h| cur_state.artifacts.contains_key(h));
                let item_outcome = item
                    .get("outcome")
                    .cloned()
                    .and_then(|v| serde_json::from_value::<RiskCoverageOutcome>(v).ok())
                    .unwrap_or(RiskCoverageOutcome::NoIssueObserved);
                if matches!(
                    item_outcome,
                    RiskCoverageOutcome::NoIssueObserved | RiskCoverageOutcome::RuledOut
                ) && cur_state.has_active_finding_covering_risk_surface(&sk, &norm_ra)
                {
                    continue;
                }
                let entry = RiskCoverageEntry {
                    surface_key: sk,
                    risk_area: norm_ra,
                    outcome: item_outcome,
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
                staged.push_risk_coverage(entry);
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
                    cur_state,
                    target_str,
                    all_valid_hashes,
                )
            {
                cand_surfaces.insert(sk);
            }
            let registered_pair = if cand_surfaces.len() > 1 {
                collect_registered_write_readback_pair_surfaces(cur_state, all_valid_hashes).filter(
                    |(w_sk, r_sk, _)| {
                        cand_surfaces
                            .iter()
                            .all(|s| s.eq_ignore_ascii_case(w_sk) || s.eq_ignore_ascii_case(r_sk))
                    },
                )
            } else {
                None
            };
            if cand_surfaces.len() > 1 && registered_pair.is_none() {
                if !ctx.in_settlement_phase {
                    return Err(format!(
                        "complete_intent touched {} distinct operation surfaces ({:?}); flat `verified_risk_areas` is forbidden across multiple surfaces to prevent Cartesian false-closure. Pass `verified_surface_coverages: [{{\"surface_key\": \"...\", \"risk_area\": \"...\", \"evidence_hashes\": [\"...\"]}}]` pairing each surface with its specific wire evidence.",
                        cand_surfaces.len(),
                        cand_surfaces
                    ));
                }
            } else if let Some((sk, paired_readback_h)) = registered_pair
                .map(|(w_sk, _, rb_h)| (w_sk, Some(rb_h)))
                .or_else(|| cand_surfaces.iter().next().cloned().map(|s| (s, None)))
            {
                for raw_ra in verified_areas {
                    let Some(norm_ra) = holmes_kernel::normalize_risk_area(&raw_ra) else {
                        continue;
                    };
                    if cur_state.has_active_finding_covering_risk_surface(&sk, norm_ra) {
                        continue;
                    }
                    let owner_ctrl = if norm_ra == "idor_bac" {
                        footprint
                            .owner_control_by_op
                            .get(&sk)
                            .cloned()
                            .or_else(|| paired_readback_h.clone())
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
                        readback_artifact_hash: paired_readback_h.clone(),
                        inferred_guard_mechanism: None,
                        recorded_by: ctx.actor_id.clone(),
                        updated_at_revision: 0,
                    };
                    if entry.validate().is_ok()
                        && cur_state
                            .validate_risk_coverage_wire_evidence(&entry)
                            .is_ok()
                    {
                        staged.push_risk_coverage(entry);
                    }
                }
            }
        }

        // Stage pure physical wire facts (`ParamErrorOracle` & exact same-object
        // `AuthzCrossRole` denial pairs) before checking `operation_axes` / `satisfied_axes`.
        for (op_k, axes, hashes) in self.collect_auto_derived_physical_axes_for_intent(
            store,
            cur_state,
            intent_id,
            footprint,
            all_valid_hashes,
            effective_touched_ops,
        ) {
            staged.push_axes(op_k, axes, hashes);
        }

        let raw_op_axes = args
            .get("operation_axes")
            .and_then(Value::as_array)
            .cloned();
        if let Some(op_items) = raw_op_axes {
            for (idx, item) in op_items.iter().enumerate() {
                let Some(raw_sk) = opt_str(item, "surface_key").filter(|s| !s.trim().is_empty())
                else {
                    if !ctx.in_settlement_phase {
                        return Err(format!(
                            "operation_axes[{idx}] requires non-empty `surface_key`"
                        ));
                    }
                    continue;
                };
                let matched_ops: Vec<FiveDimOperationKey> = effective_touched_ops
                    .iter()
                    .chain(cur_state.penetration_ledger.keys())
                    .filter(|k| {
                        k.credential_epoch == cur_state.credential_epoch
                            && (k.surface_label().eq_ignore_ascii_case(raw_sk.trim())
                                || format!("{} {}{}", k.method, k.origin, k.path_template)
                                    .eq_ignore_ascii_case(raw_sk.trim()))
                    })
                    .cloned()
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                let mut item_sat = BTreeSet::new();
                for raw in opt_str_vec(item, "satisfied_axes") {
                    let norm = raw.trim().to_ascii_lowercase().replace('-', "_");
                    match serde_json::from_value::<RequiredAxis>(Value::String(norm)) {
                        Ok(ax) => {
                            item_sat.insert(ax);
                        }
                        Err(e) if !ctx.in_settlement_phase => {
                            return Err(format!(
                                "invalid axis '{}' in operation_axes[{idx}].satisfied_axes: {e}",
                                raw
                            ));
                        }
                        Err(_) => {}
                    }
                }
                let mut item_na = BTreeSet::new();
                for raw in opt_str_vec(item, "not_applicable_axes") {
                    let norm = raw.trim().to_ascii_lowercase().replace('-', "_");
                    match serde_json::from_value::<RequiredAxis>(Value::String(norm)) {
                        Ok(ax) => {
                            item_na.insert(ax);
                        }
                        Err(e) if !ctx.in_settlement_phase => {
                            return Err(format!(
                                "invalid axis '{}' in operation_axes[{idx}].not_applicable_axes: {e}",
                                raw
                            ));
                        }
                        Err(_) => {}
                    }
                }
                if !item_na.is_empty() && top_summary.is_none() && !ctx.in_settlement_phase {
                    return Err(
                        "`operation_axes.not_applicable_axes` requires a non-empty rationale in `summary`."
                            .into(),
                    );
                }
                let item_ev =
                    resolve_artifact_hashes(cur_state, opt_str_set(item, "evidence_hashes"));
                for op_key in matched_ops {
                    if !cur_state.is_business_operation_eligible_for_axes(&op_key) {
                        continue;
                    }
                    let mut op_hashes = collect_operation_bound_hashes(
                        cur_state,
                        &op_key,
                        if item_ev.is_empty() {
                            all_valid_hashes
                        } else {
                            &item_ev
                        },
                        intent_id,
                    );
                    if op_hashes.is_empty() && !item_ev.is_empty() {
                        op_hashes = collect_operation_bound_hashes(
                            cur_state,
                            &op_key,
                            all_valid_hashes,
                            intent_id,
                        );
                    }
                    if op_hashes.is_empty() {
                        continue;
                    }
                    let mut axes_to_mark = BTreeSet::new();
                    for ax in &item_sat {
                        if *ax == RequiredAxis::AuthzCrossRole
                            && !operation_satisfies_physical_cross_role_evidence(
                                cur_state, &op_key, &op_hashes,
                            )
                        {
                            if !ctx.in_settlement_phase {
                                return Err(format!(
                                    "cannot mark `authz_cross_role` in `operation_axes[{idx}]` on `{}`: requires same-object cross-role denial pair on this operation (or active `idor_bac` Finding), or pass `not_applicable_axes: [\"authz_cross_role\"]` with rationale in `summary`.",
                                    op_key.surface_label()
                                ));
                            }
                            continue;
                        }
                        axes_to_mark.insert(*ax);
                    }
                    if top_summary.is_some() {
                        axes_to_mark.extend(item_na.iter().copied());
                    }
                    if !axes_to_mark.is_empty() {
                        staged.push_axes(op_key, axes_to_mark, op_hashes);
                    }
                }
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
            for op_key in effective_touched_ops {
                if !cur_state.is_business_operation_eligible_for_axes(op_key) {
                    continue;
                }
                let op_hashes =
                    collect_operation_bound_hashes(cur_state, op_key, all_valid_hashes, intent_id);
                if op_hashes.is_empty() {
                    continue;
                }
                let mut axes_to_mark: BTreeSet<RequiredAxis> = BTreeSet::new();
                for ax in &satisfied_axes {
                    if *ax == RequiredAxis::AuthzCrossRole
                        && !operation_satisfies_physical_cross_role_evidence(
                            cur_state, op_key, &op_hashes,
                        )
                    {
                        if !ctx.in_settlement_phase {
                            return Err(format!(
                                "cannot mark `authz_cross_role` in `satisfied_axes` on `{}`: fewer than 2 distinct roles were probed on-wire for this operation (no intent-wide broadcast across unprobed sibling routes). Run a cross-role probe on this operation, or pass `not_applicable_axes: [\"authz_cross_role\"]` with rationale in `summary`.",
                                op_key.surface_label()
                            ));
                        }
                        continue;
                    }
                    axes_to_mark.insert(*ax);
                }
                if top_summary.is_some() {
                    for ax in &not_applicable_axes {
                        axes_to_mark.insert(*ax);
                    }
                }
                if !axes_to_mark.is_empty() {
                    staged.push_axes(op_key.clone(), axes_to_mark, op_hashes);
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

fn collect_operation_bound_hashes(
    cur_state: &CaseState,
    op_key: &FiveDimOperationKey,
    candidate_hashes: &BTreeSet<String>,
    intent_id: &str,
) -> BTreeSet<String> {
    let mut op_hashes: BTreeSet<String> = BTreeSet::new();
    for h in candidate_hashes {
        if !cur_state.artifacts.contains_key(h) {
            continue;
        }
        if let Some(obs) = cur_state.resolve_observation_by_artifact(h)
            && obs.on_wire
            && !cur_state.is_obs_default_outer_gate_block(&obs)
        {
            let obs_key = FiveDimOperationKey::from_observation(&obs, cur_state.credential_epoch);
            if obs_key.origin.eq_ignore_ascii_case(&op_key.origin)
                && obs_key.path_template == op_key.path_template
                && obs_key.method.eq_ignore_ascii_case(&op_key.method)
                && obs_key.operation == op_key.operation
                && op_hashes.len() < holmes_kernel::MAX_ARTIFACT_REFS
            {
                op_hashes.insert(h.clone());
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
            let obs_key = FiveDimOperationKey::from_observation(obs, cur_state.credential_epoch);
            if obs_key.origin.eq_ignore_ascii_case(&op_key.origin)
                && obs_key.path_template == op_key.path_template
                && obs_key.method.eq_ignore_ascii_case(&op_key.method)
                && obs_key.operation == op_key.operation
            {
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
    op_hashes
}

fn operation_satisfies_physical_cross_role_evidence(
    cur_state: &CaseState,
    op_key: &FiveDimOperationKey,
    op_hashes: &BTreeSet<String>,
) -> bool {
    if cur_state.known_auth_roles_count_for_origin(&op_key.origin) < 2 {
        return true;
    }
    if cur_state.has_active_finding_covering_risk_surface(&op_key.surface_label(), "idor_bac") {
        return true;
    }
    if cur_state
        .penetration_ledger
        .get(op_key)
        .is_some_and(|rec| rec.roles_probed.len() >= 2)
    {
        return true;
    }
    let mut obs_roles = BTreeSet::new();
    for h in op_hashes {
        if let Some(obs) = cur_state.resolve_observation_by_artifact(h) {
            obs_roles.insert(obs.role.trim().to_ascii_lowercase());
        }
    }
    obs_roles.len() >= 2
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
                if (o_orig.eq_ignore_ascii_case(s_orig)
                    && o_obs.path_template == *s_tmpl
                    && o_obs.method.eq_ignore_ascii_case(s_meth))
                    || art_set.iter().any(|gh| {
                        state
                            .resolve_observation_by_artifact(gh)
                            .is_some_and(|g_obs| {
                                state.is_registered_cross_endpoint_write_readback_pair(
                                    &g_obs, &o_obs,
                                ) || state.is_registered_cross_endpoint_write_readback_pair(
                                    &o_obs, &g_obs,
                                )
                            })
                    })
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
        if state.has_active_finding_covering_risk_surface(&sk, risk_area) {
            continue;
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

fn collect_registered_write_readback_pair_surfaces(
    state: &CaseState,
    hashes: &BTreeSet<String>,
) -> Option<(String, String, String)> {
    let obs_list: Vec<(String, holmes_kernel::EndpointObservation)> = hashes
        .iter()
        .filter(|h| state.artifacts.contains_key(*h))
        .filter_map(|h| {
            let obs = state.resolve_observation_by_artifact(h)?;
            obs.on_wire.then(|| (h.clone(), obs))
        })
        .collect();
    for (w_h, w_obs) in &obs_list {
        for (r_h, r_obs) in &obs_list {
            if w_h == r_h {
                continue;
            }
            if state.is_registered_cross_endpoint_write_readback_pair(w_obs, r_obs) {
                let w_sk = clip_utf8_bytes(
                    &FiveDimOperationKey::from_observation(w_obs, state.credential_epoch)
                        .surface_label(),
                    256,
                );
                let r_sk = clip_utf8_bytes(
                    &FiveDimOperationKey::from_observation(r_obs, state.credential_epoch)
                        .surface_label(),
                    256,
                );
                if !w_sk.is_empty()
                    && !r_sk.is_empty()
                    && !w_sk.contains('#')
                    && !r_sk.contains('#')
                {
                    return Some((w_sk, r_sk, r_h.clone()));
                }
            }
        }
    }
    None
}

fn sanitize_browser_actor_prefix(raw: &str) -> String {
    raw.trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect::<String>()
        .trim_matches('-')
        .to_string()
}

impl ToolExecutor {
    /// `v4.5` Wave 2: Bounded pre-teardown `open_seams` follow-up `Intent` materialization
    /// (`seam_depth < 3`, max 2 children per Attempt, deduplicated across `args["open_seams"]` and
    /// `SettlementVerdict::Narrowed.open_seams`, carrying sticky worker affinity & warm browser-slot
    /// handoff) AND live `PendingMicroCritic` `E2.5` pre-settlement falsification audit.
    async fn post_settlement_materialize_seams_and_e25_micro_critic(
        &self,
        ctx: &ToolContext,
        store: &holmes_kernel::CaseStore,
        parent_intent: &holmes_kernel::Intent,
        active_attempt_id: Option<&str>,
        verdict_opt: Option<&holmes_kernel::SettlementVerdict>,
        args: &Value,
    ) -> (Vec<String>, Option<Value>) {
        let mut spawned_seams = Vec::new();
        // 1. Bounded `open_seams` materialization (`seam_depth < 3`, max 2 children) collected from
        //    BOTH `args.get("open_seams")` and `SettlementVerdict::Narrowed { open_seams, .. }`.
        if parent_intent.seam_depth < 3
            && let Ok(cur_state) = store.read_arc()
        {
            let mut candidate_specs: Vec<holmes_kernel::OpenSeamSpec> = Vec::new();
            if let Some(raw_seams) = args.get("open_seams").and_then(Value::as_array) {
                for item in raw_seams {
                    if let Some(spec) =
                        serde_json::from_value::<holmes_kernel::OpenSeamSpec>(item.clone())
                            .ok()
                            .or_else(|| {
                                item.as_str().map(|s| holmes_kernel::OpenSeamSpec {
                                    title: clip_utf8_bytes(s.trim(), 160),
                                    target: parent_intent.target.clone().unwrap_or_default(),
                                    hypothesis_mechanism: None,
                                    prerequisite_plan_id: parent_intent
                                        .prerequisite_plan_id
                                        .clone(),
                                    priority: 60,
                                })
                            })
                    {
                        candidate_specs.push(spec);
                    }
                }
            }
            if let Some(holmes_kernel::SettlementVerdict::Narrowed { open_seams, .. }) = verdict_opt
            {
                for raw_s in open_seams {
                    let trimmed = raw_s.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let parsed = serde_json::from_str::<holmes_kernel::OpenSeamSpec>(trimmed)
                        .unwrap_or_else(|_| holmes_kernel::OpenSeamSpec {
                            title: clip_utf8_bytes(trimmed, 160),
                            target: parent_intent.target.clone().unwrap_or_default(),
                            hypothesis_mechanism: None,
                            prerequisite_plan_id: parent_intent.prerequisite_plan_id.clone(),
                            priority: 60,
                        });
                    candidate_specs.push(parsed);
                }
            }
            let mut seen_seam_keys: BTreeSet<(String, String)> = BTreeSet::new();
            for spec in candidate_specs {
                if spawned_seams.len() >= 2 {
                    break;
                }
                let title = clip_utf8_bytes(spec.title.trim(), 160);
                let raw_target = if spec.target.trim().is_empty() {
                    parent_intent.target.clone().unwrap_or_default()
                } else {
                    spec.target.clone()
                };
                let target = clip_utf8_bytes(raw_target.trim(), 320);
                if title.is_empty() || target.is_empty() {
                    continue;
                }
                let dedup_key = (target.to_ascii_lowercase(), title.to_ascii_lowercase());
                if !seen_seam_keys.insert(dedup_key) {
                    continue;
                }
                let already_exists = cur_state.intents.values().any(|ex| {
                    ex.status != IntentStatus::Pruned
                        && ex.target.as_deref() == Some(target.as_str())
                        && ex.title.eq_ignore_ascii_case(&title)
                });
                if already_exists {
                    continue;
                }
                let hex8 = &Uuid::new_v4().simple().to_string()[..8];
                let seam_id = format!("int-seam-d{}-{hex8}", parent_intent.seam_depth + 1);
                let desc = match spec.hypothesis_mechanism.as_deref().map(str::trim) {
                    Some(mech) if !mech.is_empty() => format!(
                        "Follow-up seam spawned from `{}` (depth {}): {}",
                        parent_intent.id,
                        parent_intent.seam_depth + 1,
                        clip_utf8_bytes(mech, 600)
                    ),
                    _ => format!(
                        "Follow-up seam spawned from `{}` (depth {}): {title}",
                        parent_intent.id,
                        parent_intent.seam_depth + 1
                    ),
                };
                let affinity = if ctx.actor == ActorRole::Worker && !ctx.actor_id.trim().is_empty()
                {
                    holmes_kernel::IntentAffinity::Sticky {
                        worker_id: ctx.actor_id.clone(),
                    }
                } else {
                    holmes_kernel::IntentAffinity::Stateless
                };
                let mut child = holmes_kernel::Intent {
                    id: seam_id.clone(),
                    title,
                    description: desc,
                    kind: parent_intent.kind,
                    target: Some(target),
                    priority: i32::from(spec.priority.clamp(10, 95)),
                    status: IntentStatus::Open,
                    affinity,
                    parent_intent_id: Some(parent_intent.id.clone()),
                    goal_id: parent_intent.goal_id.clone(),
                    domain_cell: parent_intent.domain_cell.clone(),
                    risk_area: parent_intent.risk_area.clone(),
                    seam_depth: parent_intent.seam_depth + 1,
                    surface_profile: parent_intent.surface_profile,
                    prerequisite_plan_id: spec
                        .prerequisite_plan_id
                        .or_else(|| parent_intent.prerequisite_plan_id.clone())
                        .filter(|pid| cur_state.crystallized_wire_plans.contains_key(pid)),
                    ..holmes_kernel::Intent::default()
                };
                child.tactical_phase = cur_state.derive_tactical_phase(&child);
                if store.upsert_intent(ctx.actor, &ctx.actor_id, child).is_ok() {
                    spawned_seams.push(seam_id);
                }
            }
        }

        // Warm browser-slot handoff vs immediate slot release (`v4.5` Wave 2):
        // - If `spawned_seams.is_empty()`, close actor browser slots immediately -> `browser_slot_released = true`.
        // - If `!spawned_seams.is_empty()`, check whether the worker holds a live browser slot:
        //   if no active slot exists, `browser_slot_released = true`; if a live slot exists, keep it
        //   warm for sticky seam handoff without calling `close_actor_slots` (`browser_slot_released = false`).
        let browser_slot_released =
            if ctx.actor == ActorRole::Worker && !ctx.actor_id.trim().is_empty() {
                if spawned_seams.is_empty() {
                    self.broker
                        .browser_manager()
                        .close_actor_slots(&ctx.actor_id)
                        .await;
                    if let Ok(st) = store.read_arc() {
                        self.mcp
                            .close_actor_chrome_hook_slots(&st.case_id, &ctx.actor_id)
                            .await;
                    }
                    true
                } else {
                    let pfx = sanitize_browser_actor_prefix(&ctx.actor_id);
                    let live_slots = self.broker.browser_manager().list_slots().await;
                    let has_warm_slot = live_slots
                        .iter()
                        .any(|s| s.slot == pfx || s.slot.starts_with(&format!("{pfx}-")));
                    !has_warm_slot
                }
            } else {
                true
            };

        // 2. Persisted `PendingMicroCritic` (`E2.5` pre-settlement semantic/wire falsification check).
        let Some(
            verdict @ holmes_kernel::SettlementVerdict::Narrowed {
                guard_evidence_hashes,
                owner_control_artifact_hash,
                readback_artifact_hash,
                ..
            },
        ) = verdict_opt
        else {
            return (spawned_seams, None);
        };

        let now = holmes_kernel::unix_millis();
        let att_id = active_attempt_id.unwrap_or("att-standalone").to_string();
        let hex8 = &Uuid::new_v4().simple().to_string()[..8];
        let mc_id = format!("mc-{hex8}");
        let mut ev_set = guard_evidence_hashes.clone();
        if let Some(oh) = owner_control_artifact_hash {
            ev_set.insert(oh.clone());
        }
        if let Some(rh) = readback_artifact_hash {
            ev_set.insert(rh.clone());
        }
        let mut mc_rec = holmes_kernel::PendingMicroCritic {
            id: mc_id.clone(),
            intent_id: parent_intent.id.clone(),
            attempt_id: att_id.clone(),
            worker_id: ctx.actor_id.clone(),
            proposed_verdict: verdict.clone(),
            evidence_artifact_hashes: ev_set,
            created_at_ms: now,
            deadline_at_ms: now.saturating_add(15_000),
            browser_slot_released,
            consecutive_failure_count: 0,
            status: holmes_kernel::MicroCriticStatus::Pending,
            resolution_note: None,
        };
        let _ = store.upsert_pending_micro_critic(
            ActorRole::Runtime,
            "e2.5-micro-critic",
            mc_rec.clone(),
        );

        // Deterministic E2.5 wire-consistency audit (0-token fast path):
        // Checks whether `Narrowed` has a clean 2xx owner baseline paired with a genuine denial / non-leak guard,
        // AND overturns when all `guard_evidence_hashes` returned HTTP 2xx without `response_envelope_deny_hint`
        // and without `readback_artifact_hash`.
        let mut overturned_reason: Option<String> = None;
        if let Ok(latest) = store.read_arc() {
            let has_denial_or_readback_guard = guard_evidence_hashes.iter().any(|h| {
                latest
                    .resolve_observation_by_artifact(h)
                    .is_some_and(|obs| {
                        obs.status.is_some_and(|s| matches!(s, 400..=499))
                            || obs.response_envelope_deny_hint
                            || readback_artifact_hash.is_some()
                    })
            });
            let all_guard_2xx_without_deny_or_readback = !guard_evidence_hashes.is_empty()
                && readback_artifact_hash.is_none()
                && guard_evidence_hashes.iter().all(|h| {
                    latest
                        .resolve_observation_by_artifact(h)
                        .is_some_and(|obs| {
                            obs.status.is_some_and(|s| (200..300).contains(&s))
                                && !obs.response_envelope_deny_hint
                        })
                });
            let owner_is_2xx = owner_control_artifact_hash
                .as_ref()
                .and_then(|oh| latest.resolve_observation_by_artifact(oh))
                .is_some_and(|obs| obs.status.is_some_and(|s| (200..300).contains(&s)));
            if owner_control_artifact_hash.is_none() && !has_denial_or_readback_guard {
                overturned_reason = Some(
                    "E2.5 Micro-Critic: Narrowed verdict lacked both a 2xx owner baseline and a 4xx/business-deny/readback guard observation; flagged for follow-up review."
                        .into(),
                );
            } else if owner_control_artifact_hash.is_some() && !owner_is_2xx {
                overturned_reason = Some(
                    "E2.5 Micro-Critic: cited owner_control_artifact_hash did not return HTTP 2xx; flagged for follow-up review."
                        .into(),
                );
            } else if all_guard_2xx_without_deny_or_readback {
                overturned_reason = Some(
                    "E2.5 Micro-Critic: all guard_evidence_hashes returned HTTP 2xx without response_envelope_deny_hint or readback_artifact_hash; flagged for follow-up verification."
                        .into(),
                );
            }
        }
        let mut reprobe_intent_id: Option<String> = None;
        if let Some(reason) = overturned_reason {
            mc_rec.status = holmes_kernel::MicroCriticStatus::Overturned;
            mc_rec.resolution_note = Some(reason.clone());
            let _ = store.upsert_pending_micro_critic(
                ActorRole::Runtime,
                "e2.5-micro-critic",
                mc_rec.clone(),
            );
            if let Ok(latest) = store.read_arc() {
                crate::graph::reactor::critic::record_false_narrowed_experience_telemetry_for_attempt(
                    &self.broker,
                    &latest,
                    &parent_intent.id,
                    Some(&att_id),
                );
                let already_has_reprobe = latest.intents.values().any(|ex| {
                    ex.status != IntentStatus::Pruned
                        && ex.id.starts_with("int-e25-reprobe-")
                        && ex.parent_intent_id.as_deref() == Some(parent_intent.id.as_str())
                });
                if parent_intent.seam_depth < 3 && !already_has_reprobe {
                    let rhex = &Uuid::new_v4().simple().to_string()[..8];
                    let rid = format!("int-e25-reprobe-{rhex}");
                    let mut reprobe = holmes_kernel::Intent {
                        id: rid.clone(),
                        title: clip_utf8_bytes(
                            &format!(
                                "E2.5 Re-Verify overturned Narrowed guard on {}",
                                parent_intent.title
                            ),
                            160,
                        ),
                        description: clip_utf8_bytes(
                            &format!(
                                "E2.5 Micro-Critic (`{}`) overturned Narrowed verdict on `{}`: {reason}",
                                mc_rec.id, parent_intent.id
                            ),
                            1200,
                        ),
                        kind: holmes_kernel::IntentKind::Verify,
                        target: parent_intent.target.clone(),
                        goal_id: parent_intent.goal_id.clone(),
                        domain_cell: parent_intent.domain_cell.clone(),
                        risk_area: parent_intent.risk_area.clone(),
                        hypothesis_id: parent_intent.hypothesis_id.clone(),
                        parent_intent_id: Some(parent_intent.id.clone()),
                        seam_depth: parent_intent.seam_depth + 1,
                        priority: 135,
                        status: IntentStatus::Open,
                        escalation_tier: 2,
                        surface_profile: parent_intent.surface_profile,
                        prerequisite_plan_id: parent_intent.prerequisite_plan_id.clone(),
                        evidence_artifact_hashes: mc_rec.evidence_artifact_hashes.clone(),
                        ..holmes_kernel::Intent::default()
                    };
                    reprobe.tactical_phase = latest.derive_tactical_phase(&reprobe);
                    if let Ok(st_rep) =
                        store.upsert_intent(ActorRole::Runtime, "e2.5-micro-critic", reprobe)
                    {
                        reprobe_intent_id = Some(rid);
                        let _ =
                            self.broker
                                .events()
                                .send(holmes_runtime::RuntimeEvent::CaseUpdated {
                                    case_id: st_rep.case_id.clone(),
                                    revision: st_rep.revision,
                                });
                    }
                }
            }
        } else {
            mc_rec.status = holmes_kernel::MicroCriticStatus::Approved;
            mc_rec.resolution_note = Some(
                "E2.5 Micro-Critic verified paired control/guard wire evidence prior to E8.".into(),
            );
            let _ = store.upsert_pending_micro_critic(
                ActorRole::Runtime,
                "e2.5-micro-critic",
                mc_rec.clone(),
            );
        }
        let mut summary_json = json!({
            "micro_critic_id": mc_rec.id,
            "status": mc_rec.status,
            "browser_slot_released": mc_rec.browser_slot_released,
            "note": mc_rec.resolution_note,
        });
        if let Some(rid) = reprobe_intent_id {
            summary_json["reprobe_intent_id"] = Value::String(rid);
        }
        (spawned_seams, Some(summary_json))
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
