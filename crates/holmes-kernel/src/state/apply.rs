use std::collections::{BTreeMap, BTreeSet};

use super::leads::clip_utf8_state;
use super::{CaseState, MAX_CASE_PROGRAM_NAMES};
use crate::attempt::{
    Attempt, AttributionConfidence, EvidenceLink, EvidenceRelation, EvidenceSubject,
};
use crate::cognition::{
    Gap, GapStatus, HypothesisStatus, Intent, IntentAffinity, IntentKind, IntentStatus, NoteKind,
    RequirementSource, SettlementVerdict, SurfaceProfile, TacticalPhase, VersionedObject,
    capability_matches,
};
use crate::events::{Event, LedgerEntry};
use crate::operator_action::{
    MAX_ACTIVE_OPERATOR_ACTIONS_PER_CASE, MAX_OPERATOR_ACTION_VERIFY_HISTORY, OperatorActionKind,
    OperatorActionStatus, OperatorActionVerificationAttempt, canonical_operator_action_id,
    canonicalize_operator_action_dedup_key,
};
use crate::model::{
    ActorRole, ApprovalDecision, ApprovalStatus, AssetConfidence, AssetPromotionStatus,
    CalibrationSource, CaseOperationalState, EndpointCoverageNode, EndpointObservation,
    EndpointSignal, EnvelopeVerdict, ExecutionStatus, Finding, FindingGranularity, FindingInstance,
    FindingSignoff, FindingStatus, FiveDimOperationKey, InstanceVerificationStatus,
    MAX_ENDPOINT_NODES, MAX_ENDPOINT_OBSERVATIONS_PER_EVENT, MAX_FINDING_INSTANCES,
    MAX_IMPORTED_TRAFFIC_ENTRIES, MAX_INSTANCE_ARTIFACTS, MAX_OPERATION_VECTORS_PER_METHOD,
    MAX_RISK_COVERAGE_ENTRIES, OPERATION_VECTOR_OVERFLOW_KEY, OperationPenetrationRecord,
    OriginFaultSignature, RequiredAxis, RiskCoverageEntry, RiskCoverageOutcome, SeverityCandidate,
    TargetSpec, VerificationOutcome, canonical_origin_dedup_key, canonical_path_variants,
    derive_physical_required_axes, extract_single_finding_origin, host_matches_domain_rule,
    is_broad_root_ban_prefix, is_static_asset_path, is_valid_http_approval_pattern,
    normalize_deny_rule, normalize_pending_chat_hold, normalize_rule_host, normalize_rule_path,
    normalize_web_origin_url, normalized_mention_haystacks, path_pattern_matches,
    upsert_target_deduping_origin, validate_root_cause_key, validate_single_deny_rule,
    validate_single_pending_chat_hold,
};
use crate::{
    Error, MAX_CASE_FINDINGS, MAX_CASE_TARGETS, MAX_SUMMARY_BYTES, MAX_TEXT_BYTES, Result, ensure,
    valid_hash, valid_id, valid_text,
};

/// Program display names recorded when a Case is opened (`#90`): the name travels with the id.
fn program_names_from(
    program_id: Option<&str>,
    program_name: Option<&str>,
) -> Result<BTreeSet<String>> {
    match (program_id, program_name) {
        (Some(_), Some(name)) => {
            ensure(valid_text(name, MAX_TEXT_BYTES), "program_name is invalid")?;
            Ok([name.trim().to_string()].into())
        }
        (None, Some(_)) => Err(Error::Denied("program_name requires program_id".into())),
        _ => Ok(BTreeSet::new()),
    }
}

impl CaseState {
    pub(super) fn apply_inner(
        &mut self,
        entry: &LedgerEntry,
        is_replay: bool,
        raw_line: Option<&str>,
    ) -> Result<()> {
        ensure(
            entry.revision == self.revision + 1,
            format!(
                "non-monotonic revision: expected {}, got {}",
                self.revision + 1,
                entry.revision
            ),
        )?;
        ensure(
            entry.prev_hash == self.head_hash,
            "ledger hash chain mismatch",
        )?;

        if !is_replay && matches!(entry.event, Event::Unknown) {
            return Err(Error::Denied(
                "Event::Unknown is strictly forbidden on live CaseState::apply; allowed only during historical ledger replay".into(),
            ));
        }

        if !self.initialized {
            match &entry.event {
                Event::CaseOpened { .. } => {}
                _ => return Err(Error::NotInitialized),
            }
        } else {
            if matches!(entry.event, Event::CaseOpened { .. }) {
                return Err(Error::Denied("Case has already been opened".into()));
            }
            let operator_admin_on_stopped = entry.actor == ActorRole::Operator
                && matches!(
                    entry.event,
                    Event::CaseReopened { .. }
                        | Event::FocusTargetsUpdated { .. }
                        | Event::TargetsUpdated { .. }
                        | Event::AssetDecisionRecorded { .. }
                        | Event::PolicyUpdated { .. }
                        | Event::FindingSigned { .. }
                        | Event::FindingCurated { .. }
                        | Event::FindingInstanceDetached { .. }
                        | Event::RiskCoverageRecorded { .. }
                        | Event::TrafficImported { .. }
                        | Event::OriginBaselineCalibrated { .. }
                        | Event::OriginEnvelopeCalibrated { .. }
                        | Event::PendingChatHoldUpserted { .. }
                        | Event::PendingChatHoldConfirmed { .. }
                        | Event::PendingChatHoldReleased { .. }
                        | Event::DirectionDeferred { .. }
                        | Event::AnomalyLeadRecorded { .. }
                        | Event::DomainFixturesUpdated { .. }
                        | Event::BlockedEdgeUpserted { .. }
                        | Event::OperationAxesEvaluated { .. }
                        | Event::EvidenceLinked { .. }
                        | Event::AttemptSettlementCommitted { .. }
                        | Event::OobCanaryRegistered { .. }
                        | Event::OperatorActionUpserted { .. }
                        | Event::OperatorActionSubmitted { .. }
                        | Event::OperatorActionClosed { .. }
                        | Event::OperatorActionReopened { .. }
                        | Event::CognitionNoteRecorded { .. }
                        | Event::ChatMessageRecorded { .. }
                );
            let opact_verifier_on_stopped = entry.actor == ActorRole::Runtime
                && (matches!(
                    entry.event,
                    Event::OperatorActionVerifyStarted { .. }
                        | Event::OperatorActionVerifyResult { .. }
                ) || (entry.actor_id == "opact-verifier"
                    && matches!(
                        entry.event,
                        Event::ArtifactRegistered { .. }
                            | Event::PrimitiveRecorded { .. }
                            | Event::CapabilityContractBound { .. }
                            | Event::CognitionNoteRecorded { .. }
                            | Event::DomainFixturesUpdated { .. }
                            | Event::ChatMessageRecorded { .. }
                    )));
            // A program rename reaches stopped Cases as well: its name is leak-guard data.
            let program_relink_on_stopped =
                matches!(entry.actor, ActorRole::Operator | ActorRole::Runtime)
                    && matches!(entry.event, Event::ProgramLinked { .. });
            if self.operational_state == CaseOperationalState::Stopped
                && !operator_admin_on_stopped
                && !opact_verifier_on_stopped
                && !program_relink_on_stopped
                && !is_replay
            {
                return Err(Error::Denied(
                    "Case is stopped; reopen before recording new events".into(),
                ));
            }
        }

        match &entry.event {
            Event::CaseOpened {
                case_id,
                objective,
                targets,
                policy,
                program_id,
                program_name,
                focus_targets,
            } => {
                ensure(valid_id(case_id), "case_id is invalid")?;
                if let Some(pid) = program_id {
                    ensure(valid_id(pid), "program_id is invalid")?;
                }
                ensure(
                    valid_text(objective, MAX_TEXT_BYTES),
                    "objective is invalid",
                )?;
                ensure(
                    !targets.is_empty() && targets.len() <= MAX_CASE_TARGETS,
                    "Case requires between 1 and 256 targets",
                )?;
                let opening_names =
                    program_names_from(program_id.as_deref(), program_name.as_deref())?;
                let effective_policy = if is_replay {
                    policy.normalize_for_replay()
                } else {
                    policy.validate()?;
                    policy.clone()
                };
                let mut map = BTreeMap::new();
                for raw_target in targets {
                    let target = if is_replay {
                        raw_target.normalize_for_replay()
                    } else {
                        raw_target.validate()?;
                        raw_target.clone()
                    };
                    upsert_target_deduping_origin(&mut map, target);
                }
                self.initialized = true;
                self.case_id = case_id.clone();
                self.program_id = program_id.clone();
                self.program_names = opening_names;
                self.focus_targets = focus_targets.clone();
                self.objective = objective.clone();
                self.targets = map;
                self.policy = effective_policy;
                self.operational_state = CaseOperationalState::Active;
                if !is_replay && !self.policy.origin_session_peers.is_empty() {
                    self.validate_origin_session_peers(&self.policy)?;
                }
            }

            Event::ProgramLinked {
                program_id,
                program_name,
                focus_targets,
            } => {
                ensure(
                    matches!(entry.actor, ActorRole::Operator | ActorRole::Runtime),
                    "only Operator or Runtime may bind Case to an AssetProgram",
                )?;
                ensure(valid_id(program_id), "program_id is invalid")?;
                if let Some(name) = program_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|name| !name.is_empty())
                {
                    ensure(valid_text(name, MAX_TEXT_BYTES), "program_name is invalid")?;
                    if self.program_names.len() >= MAX_CASE_PROGRAM_NAMES {
                        self.program_names.clear();
                    }
                    self.program_names.insert(name.to_string());
                }
                self.program_id = Some(program_id.clone());
                if !focus_targets.is_empty() {
                    self.focus_targets = focus_targets.clone();
                }
            }

            Event::FocusTargetsUpdated {
                focus_targets,
                reason,
            } => {
                ensure(
                    matches!(entry.actor, ActorRole::Operator | ActorRole::Lead),
                    "only Operator or Lead may update Case focus_targets",
                )?;
                if !is_replay {
                    ensure(valid_text(reason, MAX_SUMMARY_BYTES), "reason is required")?;
                    ensure(
                        focus_targets.len() <= MAX_CASE_TARGETS,
                        "focus_targets exceeds 256 limit",
                    )?;
                }
                let mut cleaned = Vec::new();
                let mut seen_lc = BTreeSet::new();
                for raw_ft in focus_targets {
                    let ft = raw_ft.trim();
                    if ft.is_empty() {
                        continue;
                    }
                    if !is_replay {
                        ensure(valid_text(ft, 512), "focus_targets entry is invalid")?;
                        ensure(
                            self.is_focus_target_within_scope(ft),
                            format!(
                                "focus target '{ft}' is outside authorized Case Scope (set_focus_targets can only narrow within existing Case targets)"
                            ),
                        )?;
                    }
                    if seen_lc.insert(ft.to_ascii_lowercase()) {
                        cleaned.push(ft.to_string());
                    }
                }
                self.focus_targets = cleaned;
                self.prune_out_of_scope_origin_session_peers();
                let reopen_ids: Vec<String> = self
                    .intents
                    .values()
                    .filter(|i| {
                        i.status == IntentStatus::HoldDeferred
                            && i.deferred_by_focus
                            && !self.is_intent_out_of_focus(i)
                            && !self.is_intent_target_denied_by_policy(i)
                    })
                    .map(|i| i.id.clone())
                    .collect();
                for id in reopen_ids {
                    if let Some(intent) = self.intents.get_mut(&id) {
                        intent.status = IntentStatus::Open;
                        intent.deferred_by_focus = false;
                        intent.hold_reason = None;
                        intent.updated_at_revision = entry.revision;
                    }
                }
                for def in self.deferred_directions.values_mut() {
                    if !def.resolved
                        && def.id.starts_with("def-focus-")
                        && ((!def.related_intent_ids.is_empty()
                            && def.related_intent_ids.iter().all(|rid| {
                                self.intents
                                    .get(rid)
                                    .is_none_or(|i| i.status != IntentStatus::HoldDeferred)
                            }))
                            || (def.related_intent_ids.is_empty() && self.focus_targets.is_empty()))
                    {
                        def.resolved = true;
                        def.updated_at_ms = entry.timestamp_ms;
                    }
                }
            }

            Event::TargetsUpdated {
                add,
                remove_keys,
                reason,
            } => {
                ensure(
                    entry.actor == ActorRole::Operator,
                    "only Operator may modify Case target scope",
                )?;
                let (next, next_suppressed) =
                    self.compute_targets_update(add, remove_keys, reason, is_replay)?;
                self.targets = next;
                self.suppressed_target_keys = next_suppressed;
                self.prune_out_of_scope_origin_session_peers();
            }

            Event::AssetDiscovered { asset } => {
                let mut stored = asset.clone();
                if is_replay {
                    stored.target = stored.target.normalize_for_replay();
                } else {
                    asset.validate()?;
                }
                if let Some(dedup_orig) = canonical_origin_dedup_key(&stored.target)
                    && matches!(stored.target, TargetSpec::HostPort { .. })
                    && let Some(eq_web) = self
                        .targets
                        .values()
                        .find(|ex| {
                            matches!(ex, TargetSpec::WebOrigin { .. })
                                && canonical_origin_dedup_key(ex).as_deref()
                                    == Some(dedup_orig.as_str())
                        })
                        .cloned()
                {
                    stored.target = eq_web;
                }
                stored.discovered_by = entry.actor_id.clone();
                stored.discovered_at_revision = entry.revision;
                let key = stored.target.canonical_key();
                let suppressed = self.suppressed_target_keys.contains(&key)
                    || canonical_origin_dedup_key(&stored.target)
                        .is_some_and(|dk| self.suppressed_target_keys.contains(&dk));
                let excluded = self.is_target_excluded(&stored.target);
                let covered_by_wildcard = stored.target.primary_host().is_some_and(|h| {
                    self.targets.values().any(|t| {
                        matches!(t, TargetSpec::DomainWildcard { .. })
                            && t.matches_network(&h, None)
                    })
                });
                let has_equiv_target = self.targets.contains_key(&key)
                    || canonical_origin_dedup_key(&stored.target).is_some_and(|dk| {
                        self.targets
                            .values()
                            .any(|ex| canonical_origin_dedup_key(ex).as_deref() == Some(&dk))
                    });
                let can_insert = has_equiv_target || self.targets.len() < MAX_CASE_TARGETS;

                if excluded {
                    stored.status = AssetPromotionStatus::Rejected;
                    stored.decision_reason = Some(
                        "blocked by declared DomainWildcard out-of-scope exclusion list".into(),
                    );
                } else if stored.target.is_network_target()
                    && can_insert
                    && !suppressed
                    && (covered_by_wildcard
                        || (self.policy.auto_promote_high_confidence_assets
                            && stored.confidence == AssetConfidence::High))
                {
                    stored.status = AssetPromotionStatus::Promoted;
                    stored.decision_reason = Some(if covered_by_wildcard {
                        "auto-promoted: matched declared wildcard domain scope".into()
                    } else {
                        "auto-promoted: high-confidence OSINT attribution".into()
                    });
                    let (_, eff_target) =
                        upsert_target_deduping_origin(&mut self.targets, stored.target.clone());
                    stored.target = eff_target;
                } else {
                    stored.status = AssetPromotionStatus::Pending;
                    stored.decision_reason = None;
                }
                self.discovered_assets.insert(stored.id.clone(), stored);
            }

            Event::AssetDecisionRecorded {
                asset_id,
                approve,
                reason,
            } => {
                ensure(
                    entry.actor == ActorRole::Operator,
                    "only Operator may approve or reject discovered OSINT assets",
                )?;
                ensure(valid_text(reason, MAX_SUMMARY_BYTES), "reason is required")?;
                let existing = self.discovered_assets.get_mut(asset_id).ok_or_else(|| {
                    Error::Denied(format!("unknown discovered asset '{asset_id}'"))
                })?;
                if is_replay {
                    existing.target = existing.target.normalize_for_replay();
                }
                let key = existing.target.canonical_key();
                if *approve {
                    if !is_replay {
                        existing.target.validate()?;
                    }
                    let has_equiv = self.targets.contains_key(&key)
                        || canonical_origin_dedup_key(&existing.target).is_some_and(|dk| {
                            self.targets
                                .values()
                                .any(|ex| canonical_origin_dedup_key(ex).as_deref() == Some(&dk))
                        });
                    ensure(
                        has_equiv || self.targets.len() < MAX_CASE_TARGETS,
                        "Case target limit (256) reached",
                    )?;
                    self.suppressed_target_keys.remove(&key);
                    let (eff_key, eff_target) =
                        upsert_target_deduping_origin(&mut self.targets, existing.target.clone());
                    self.suppressed_target_keys.remove(&eff_key);
                    existing.target = eff_target;
                    existing.status = AssetPromotionStatus::Promoted;
                    existing.decision_reason = Some(reason.clone());
                } else {
                    if !is_replay && self.targets.len() == 1 && self.targets.contains_key(&key) {
                        return Err(Error::Denied(
                            "cannot reject the sole remaining authorized target on a Case; add another target first or stop the Case"
                                .into(),
                        ));
                    }
                    existing.status = AssetPromotionStatus::Rejected;
                    existing.decision_reason = Some(reason.clone());
                    self.suppressed_target_keys.insert(key.clone());
                    if self.targets.len() > 1 {
                        self.targets.remove(&key);
                    }
                    self.prune_out_of_scope_origin_session_peers();
                }
            }

            Event::PolicyUpdated { policy, reason } => {
                ensure(
                    entry.actor == ActorRole::Operator,
                    "only Operator may update BoundaryPolicy",
                )?;
                ensure(valid_text(reason, MAX_SUMMARY_BYTES), "reason is required")?;
                let prev_approved = self.policy.approved_patterns.clone();
                if is_replay {
                    self.policy = policy.normalize_for_replay();
                    self.prune_out_of_scope_origin_session_peers();
                } else {
                    policy.validate()?;
                    self.validate_origin_session_peers(policy)?;
                    self.policy = policy.clone();
                }
                self.post_intel_approved_patterns
                    .retain(|p| self.policy.approved_patterns.contains(p));
                if self.has_ingested_external_intel {
                    for p in self.policy.approved_patterns.difference(&prev_approved) {
                        if !self.post_intel_approved_patterns.contains(p)
                            && self.post_intel_approved_patterns.len() >= 256
                            && let Some(evict) =
                                self.post_intel_approved_patterns.iter().next().cloned()
                        {
                            self.post_intel_approved_patterns.remove(&evict);
                        }
                        self.post_intel_approved_patterns.insert(p.clone());
                    }
                }
            }

            Event::CasePaused { reason } => {
                ensure(
                    entry.actor == ActorRole::Operator,
                    "only Operator may pause a Case",
                )?;
                ensure(valid_text(reason, MAX_SUMMARY_BYTES), "reason is required")?;
                if !is_replay {
                    ensure(
                        self.operational_state == CaseOperationalState::Active,
                        "only an Active Case can be paused",
                    )?;
                }
                self.operational_state = CaseOperationalState::Paused;
                self.active_clock.record_suspend(entry.timestamp_ms);
            }

            Event::CaseResumed { reason } => {
                ensure(
                    entry.actor == ActorRole::Operator,
                    "only Operator may resume a Case",
                )?;
                ensure(valid_text(reason, MAX_SUMMARY_BYTES), "reason is required")?;
                ensure(
                    self.operational_state == CaseOperationalState::Paused,
                    "only a Paused Case can be resumed",
                )?;
                self.operational_state = CaseOperationalState::Active;
                self.active_clock.record_resume(entry.timestamp_ms);
            }

            Event::CaseStopped { reason } => {
                if !is_replay {
                    ensure(
                        entry.actor == ActorRole::Operator,
                        "only Operator may stop a Case",
                    )?;
                } else {
                    ensure(
                        matches!(entry.actor, ActorRole::Operator | ActorRole::Lead),
                        "only Operator or Lead may stop a Case",
                    )?;
                }
                ensure(valid_text(reason, MAX_SUMMARY_BYTES), "reason is required")?;
                self.operational_state = CaseOperationalState::Stopped;
                self.active_clock.record_suspend(entry.timestamp_ms);
            }

            Event::CaseReopened { reason } => {
                ensure(
                    entry.actor == ActorRole::Operator,
                    "only Operator may reopen a Stopped Case",
                )?;
                ensure(valid_text(reason, MAX_SUMMARY_BYTES), "reason is required")?;
                ensure(
                    self.operational_state == CaseOperationalState::Stopped,
                    "Case is not stopped",
                )?;
                self.operational_state = CaseOperationalState::Active;
                self.active_clock.record_resume(entry.timestamp_ms);
            }

            Event::ArtifactRegistered { meta } => {
                ensure(valid_hash(&meta.hash), "artifact hash must be 64 hex chars")?;
                ensure(
                    valid_text(&meta.media_type, 128),
                    "artifact media_type is invalid",
                )?;
                ensure(valid_text(&meta.label, 256), "artifact label is invalid")?;
                self.artifacts.insert(meta.hash.clone(), meta.clone());
            }

            Event::ExecutionRecorded { record } => {
                ensure(valid_id(&record.id), "execution id is invalid")?;
                ensure(valid_text(&record.tool, 128), "execution tool is invalid")?;
                ensure(
                    record.args_preview.len() <= MAX_TEXT_BYTES,
                    "execution args_preview exceeds limit",
                )?;
                if let Some(ref aid) = record.attempt_id {
                    ensure(valid_id(aid), "execution attempt_id is invalid")?;
                }
                for h in &record.artifact_hashes {
                    ensure(valid_hash(h), "execution artifact hash is malformed")?;
                }
                if let Some(observation) = &record.endpoint {
                    observation.validate()?;
                }
                if let Some(usage) = &record.intel_usage {
                    usage.validate()?;
                }
                let mut stored_record = record.clone();
                if let Some(ref mut ep) = stored_record.endpoint
                    && ep.attempt_id.is_none()
                {
                    ep.attempt_id = stored_record.attempt_id.clone();
                }
                if let Some(ref aid) = stored_record.attempt_id {
                    let list = self.executions_by_attempt.entry(aid.clone()).or_default();
                    if !list.contains(&stored_record.id) {
                        list.push(stored_record.id.clone());
                    }
                }
                self.executions
                    .insert(stored_record.id.clone(), stored_record.clone());
                self.fold_execution_capability_receipts(
                    &stored_record,
                    entry.revision,
                    entry.timestamp_ms,
                );
                self.fold_intel_execution(&stored_record, entry.actor);
                if stored_record.status == ExecutionStatus::Succeeded {
                    // #91 Item 8: fold cross-Intent reuse count (`usage_count`) on crystallized tools.
                    for tool in self.crystallized_tools.values_mut() {
                        let rel = format!("tools/{}", tool.entrypoint.trim_start_matches('/'));
                        if stored_record.args_preview.contains(&rel) {
                            let is_cross_intent =
                                match (&stored_record.intent_id, &tool.source_intent_id) {
                                    (Some(exec_int), Some(src_int)) => exec_int != src_int,
                                    _ => true,
                                };
                            if is_cross_intent {
                                tool.usage_count = tool.usage_count.saturating_add(1);
                            }
                        }
                    }
                }
                if let Some(observation) = &stored_record.endpoint {
                    // Proxied script traffic is on the wire too, but under its own label.
                    let provenance = if stored_record.tool.starts_with("proxy") {
                        "proxy"
                    } else {
                        "runtime"
                    };
                    let pre_live_envs = self.active_non_superseded_env_note_count();
                    let classified_obs = self.classify_and_cluster_origin_fault(observation);
                    self.index_endpoint_observation(
                        &classified_obs,
                        &stored_record.artifact_hashes,
                    );
                    self.fold_endpoint_observation(&classified_obs, entry.revision, provenance);
                    self.fold_surface_and_perimeter_block_observation(
                        &classified_obs,
                        stored_record.artifact_hashes.iter().next().cloned(),
                        entry.revision,
                    );
                    self.parameter_dataflow.observe_endpoint_exchange(
                        &classified_obs,
                        &[],
                        self.credential_epoch,
                        entry.revision,
                    );
                    if self.active_non_superseded_env_note_count() != pre_live_envs {
                        self.last_recon_mutated_revision = entry.revision;
                    }
                }
            }

            Event::EndpointsObserved {
                observations,
                source,
            } => {
                ensure(
                    valid_text(source, 32),
                    "endpoints_observed source is required",
                )?;
                ensure(
                    !observations.is_empty()
                        && observations.len() <= MAX_ENDPOINT_OBSERVATIONS_PER_EVENT,
                    "endpoints_observed must carry between 1 and 500 observations",
                )?;
                for observation in observations {
                    observation.validate()?;
                }
                let pre_live_envs = self.active_non_superseded_env_note_count();
                let empty_hashes = BTreeSet::new();
                for observation in observations {
                    let classified = self.classify_and_cluster_origin_fault(observation);
                    self.index_endpoint_observation(&classified, &empty_hashes);
                    self.fold_endpoint_observation(&classified, entry.revision, source);
                    self.fold_surface_and_perimeter_block_observation(
                        &classified,
                        None,
                        entry.revision,
                    );
                }
                if self.active_non_superseded_env_note_count() != pre_live_envs {
                    self.last_recon_mutated_revision = entry.revision;
                }
            }

            Event::ApprovalRequested { request } => {
                ensure(valid_id(&request.id), "approval request id is invalid")?;
                ensure(
                    !self.approvals.contains_key(&request.id),
                    "approval request id already exists",
                )?;
                ensure(
                    valid_text(&request.summary, MAX_TEXT_BYTES),
                    "approval request summary is invalid",
                )?;
                ensure(
                    matches!(request.status, ApprovalStatus::Pending),
                    "new approval request must start Pending",
                )?;
                if let Some(h) = &request.details_artifact_hash {
                    ensure(valid_hash(h), "approval details artifact hash is malformed")?;
                }
                self.approvals.insert(request.id.clone(), request.clone());
            }

            Event::ApprovalResolved {
                request_id,
                decision,
                operator_note,
            } => {
                // Hard Risk Gate #1: ONLY human Operator may approve a risk ApprovalRequest.
                // `ActorRole::Runtime` is permitted strictly to record fail-closed `Denied`
                // resolutions on approval timeout or mission shutdown so zombie pending badges
                // never linger on the ledger.
                let runtime_fail_closed_deny = entry.actor == ActorRole::Runtime
                    && matches!(decision, ApprovalDecision::Denied { .. });
                ensure(
                    entry.actor == ActorRole::Operator || runtime_fail_closed_deny,
                    "only Operator may approve a risk ApprovalRequest",
                )?;
                let req = self.approvals.get_mut(request_id).ok_or_else(|| {
                    Error::Denied(format!("unknown approval request '{request_id}'"))
                })?;
                ensure(
                    matches!(req.status, ApprovalStatus::Pending),
                    "approval request is already resolved",
                )?;
                if let ApprovalDecision::ApprovedPattern { pattern } = decision {
                    ensure(valid_text(pattern, 256), "approval pattern is invalid")?;
                    if is_valid_http_approval_pattern(pattern) {
                        if !self.policy.approved_patterns.contains(pattern)
                            && self.policy.approved_patterns.len() >= 256
                            && let Some(evict) =
                                self.policy.approved_patterns.iter().next().cloned()
                        {
                            self.policy.approved_patterns.remove(&evict);
                            self.post_intel_approved_patterns.remove(&evict);
                        }
                        self.policy.approved_patterns.insert(pattern.clone());
                        if self.has_ingested_external_intel {
                            if !self.post_intel_approved_patterns.contains(pattern)
                                && self.post_intel_approved_patterns.len() >= 256
                                && let Some(evict) =
                                    self.post_intel_approved_patterns.iter().next().cloned()
                            {
                                self.post_intel_approved_patterns.remove(&evict);
                            }
                            self.post_intel_approved_patterns.insert(pattern.clone());
                        }
                    } else if !is_replay {
                        return Err(Error::Denied(
                            "approved pattern must be '<METHOD> http(s)://host[:port]/path[*]'"
                                .into(),
                        ));
                    }
                }
                if let ApprovalDecision::Denied { reason } = decision {
                    ensure(
                        valid_text(reason, MAX_SUMMARY_BYTES),
                        "denial reason is required",
                    )?;
                }
                req.status = ApprovalStatus::Resolved {
                    decision: decision.clone(),
                };
                req.resolved_at_ms = Some(entry.timestamp_ms);
                req.operator_note = operator_note.clone();
            }

            Event::ToolCrystallized { tool } => {
                tool.validate()?;
                ensure(
                    self.artifacts.contains_key(&tool.content_hash),
                    "crystallized tool content_hash must be a registered artifact",
                )?;
                let mut stored = tool.clone();
                if let Some(prev) = self.crystallized_tools.get(&stored.id) {
                    stored.usage_count = stored.usage_count.max(prev.usage_count);
                    if stored.source_intent_id.is_none() {
                        stored.source_intent_id = prev.source_intent_id.clone();
                    }
                }
                self.crystallized_tools.insert(stored.id.clone(), stored);
            }

            Event::ChatMessageRecorded { message } => {
                ensure(valid_id(&message.id), "chat message id is invalid")?;
                if message.role == crate::model::ChatRole::Operator {
                    ensure(
                        entry.actor == ActorRole::Operator,
                        "only Operator may record ChatRole::Operator messages",
                    )?;
                }
                ensure(
                    !message.content.trim().is_empty() && message.content.len() <= 64 * 1024,
                    "chat message content is empty or exceeds 64 KiB",
                )?;
                for h in &message.artifact_hashes {
                    ensure(valid_hash(h), "chat artifact hash is malformed")?;
                }
                self.chat_messages.push(message.clone());
            }

            Event::ProductModelUpserted { model } => {
                model.validate()?;
                let mut stored = model.clone();
                stored.updated_at_revision = entry.revision;
                match self.product_models.get_mut(&stored.id) {
                    Some(chain) => {
                        ensure(
                            stored.version == chain.current_version + 1,
                            format!(
                                "product model '{}' revision must be v{}",
                                stored.id,
                                chain.current_version + 1
                            ),
                        )?;
                        ensure(
                            stored.target == chain.target,
                            "product model revision cannot change target",
                        )?;
                        chain.current_version = stored.version;
                        chain.versions.insert(stored.version, stored);
                    }
                    None => {
                        ensure(
                            stored.version == 1,
                            "new product model must start at version 1",
                        )?;
                        let id = stored.id.clone();
                        let target = stored.target.clone();
                        self.product_models.insert(
                            id.clone(),
                            VersionedObject {
                                id,
                                target,
                                current_version: 1,
                                versions: [(1, stored)].into(),
                            },
                        );
                    }
                }
            }

            Event::InvariantUpserted { invariant } => {
                invariant.validate()?;
                let pm = self
                    .product_models
                    .get(&invariant.product_model_ref.object_id)
                    .ok_or_else(|| {
                        Error::Denied("invariant references unknown product model".into())
                    })?;
                ensure(
                    pm.versions
                        .contains_key(&invariant.product_model_ref.version),
                    "invariant references unknown product model version",
                )?;
                if let RequirementSource::CalibratedExpectation { note_id } =
                    &invariant.requirement_source
                {
                    let note = self.notes.get(note_id).ok_or_else(|| {
                        Error::Denied("calibrated expectation references unknown note_id".into())
                    })?;
                    ensure(
                        note.calibrated_confirmed == Some(true),
                        "calibrated expectation requires an operator-confirmed IntentCalibration note",
                    )?;
                }
                let mut stored = invariant.clone();
                stored.updated_at_revision = entry.revision;
                match self.invariants.get_mut(&stored.id) {
                    Some(chain) => {
                        ensure(
                            stored.version == chain.current_version + 1,
                            format!(
                                "invariant '{}' revision must be v{}",
                                stored.id,
                                chain.current_version + 1
                            ),
                        )?;
                        chain.current_version = stored.version;
                        chain.versions.insert(stored.version, stored);
                    }
                    None => {
                        ensure(stored.version == 1, "new invariant must start at version 1")?;
                        let id = stored.id.clone();
                        let target = stored.target.clone();
                        self.invariants.insert(
                            id.clone(),
                            VersionedObject {
                                id,
                                target,
                                current_version: 1,
                                versions: [(1, stored)].into(),
                            },
                        );
                    }
                }
            }

            Event::AssumptionUpserted { assumption } => {
                assumption.validate()?;
                let inv = self
                    .invariants
                    .get(&assumption.invariant_ref.object_id)
                    .ok_or_else(|| {
                        Error::Denied("assumption references unknown invariant".into())
                    })?;
                ensure(
                    inv.versions.contains_key(&assumption.invariant_ref.version),
                    "assumption references unknown invariant version",
                )?;
                let mut stored = assumption.clone();
                stored.updated_at_revision = entry.revision;
                match self.assumptions.get_mut(&stored.id) {
                    Some(chain) => {
                        ensure(
                            stored.version == chain.current_version + 1,
                            format!(
                                "assumption '{}' revision must be v{}",
                                stored.id,
                                chain.current_version + 1
                            ),
                        )?;
                        chain.current_version = stored.version;
                        chain.versions.insert(stored.version, stored);
                    }
                    None => {
                        ensure(
                            stored.version == 1,
                            "new assumption must start at version 1",
                        )?;
                        let id = stored.id.clone();
                        let target = stored.target.clone();
                        self.assumptions.insert(
                            id.clone(),
                            VersionedObject {
                                id,
                                target,
                                current_version: 1,
                                versions: [(1, stored)].into(),
                            },
                        );
                    }
                }
            }

            Event::HypothesisUpserted { hypothesis } => {
                hypothesis.validate()?;
                if !is_replay && hypothesis.deep_required {
                    for h in hypothesis
                        .supporting_artifacts
                        .iter()
                        .chain(hypothesis.contrary_artifacts.iter())
                    {
                        ensure(
                            self.artifacts.contains_key(h),
                            format!("deep hypothesis cites unregistered artifact '{h}'"),
                        )?;
                    }
                    hypothesis.validate_evidence_backing(&self.evidence_links)?;
                }
                let mut stored = hypothesis.clone();
                stored.updated_at_revision = entry.revision;
                let hyp_id = stored.id.clone();
                let hyp_status = stored.status;
                self.hypotheses.insert(hyp_id.clone(), stored);

                // Wave 3 (`Review §4.8`): When a hypothesis reaches a terminal status
                // (`Supported | Refuted | DeadEnd`), auto-prune residual unattempted (`Open`,
                // `attempt_count == 0`, non-Operator-P0, non-`int-seed-*`) intents bound to it
                // that do not fill any Gap.
                if matches!(
                    hyp_status,
                    HypothesisStatus::Supported
                        | HypothesisStatus::Refuted
                        | HypothesisStatus::DeadEnd
                ) {
                    let prune_ids: Vec<String> = self
                        .intents
                        .iter()
                        .filter(|(_, intent)| {
                            intent.status == IntentStatus::Open
                                && intent.attempt_count == 0
                                && intent.hypothesis_id.as_deref() == Some(hyp_id.as_str())
                                && intent.fills_gap_ids.is_empty()
                                && !intent.id.starts_with("int-seed-")
                                && !matches!(
                                    intent.system1_origin,
                                    Some(
                                        crate::cognition::System1IntentOrigin::Tier0SeedRecon
                                            | crate::cognition::System1IntentOrigin::EpochSurfaceRecon
                                    )
                                )
                                && !self.is_p0_command_or_verified_goal(intent)
                        })
                        .map(|(iid, _)| iid.clone())
                        .collect();
                    let reason = clip_utf8_state(
                        &format!(
                            "Auto-pruned on terminal hypothesis closure: '{}' -> {hyp_status:?}",
                            hyp_id
                        ),
                        MAX_SUMMARY_BYTES,
                    );
                    for iid in prune_ids {
                        if let Some(intent) = self.intents.get_mut(&iid) {
                            intent.status = IntentStatus::Pruned;
                            intent.claimed_by = None;
                            intent.lease_expires_at_ms = None;
                            intent.prune_reason = Some(reason.clone());
                            intent.updated_at_revision = entry.revision;
                        }
                    }
                }
            }

            Event::CognitionNoteRecorded { note } => {
                self.apply_single_cognition_note(entry, note, is_replay)?;
            }

            Event::CognitionNotesBatchRecorded { notes } => {
                ensure(
                    !notes.is_empty()
                        && notes.len() <= crate::recon_memory::MAX_RECON_NOTES_BATCH_LEN,
                    "cognition_notes_batch_recorded must contain 1..=32 notes",
                )?;
                for note in notes {
                    self.apply_single_cognition_note(entry, note, is_replay)?;
                }
            }

            Event::GoalUpserted { goal } => {
                ensure(valid_id(&goal.id), "goal id is invalid")?;
                ensure(valid_text(&goal.title, 256), "goal title is invalid")?;
                let mut stored = goal.clone();
                if stored.created_by_role.is_none() {
                    stored.created_by_role = self
                        .goals
                        .get(&stored.id)
                        .and_then(|prev| prev.created_by_role)
                        .or(Some(entry.actor));
                }
                stored.updated_at_revision = entry.revision;
                self.goals.insert(stored.id.clone(), stored);
            }

            Event::IntentUpserted { intent } => {
                self.apply_intent_upserted_core(entry, intent, is_replay, raw_line)?;
            }

            Event::IntentClaimed {
                intent_id,
                worker_id,
                lease_expires_at_ms,
            } => {
                ensure(valid_id(worker_id), "worker_id is invalid")?;
                ensure(
                    *lease_expires_at_ms > entry.timestamp_ms,
                    "intent lease expiration must be in the future",
                )?;
                // Replay compatibility: historical ledgers recorded before `autochain` dedup
                // tightened may contain `IntentClaimed` events for older synthesized chain IDs.
                if !self.intents.contains_key(intent_id) && intent_id.starts_with("int-autochain-")
                {
                    self.intents.insert(
                        intent_id.clone(),
                        Intent {
                            id: intent_id.clone(),
                            title: intent_id.clone(),
                            kind: IntentKind::Chain,
                            status: IntentStatus::Open,
                            updated_at_revision: entry.revision,
                            ..Intent::default()
                        },
                    );
                }
                let target_intent = self
                    .intents
                    .get(intent_id)
                    .ok_or_else(|| Error::Denied(format!("unknown intent '{intent_id}'")))?;
                if !is_replay {
                    ensure(
                        matches!(
                            target_intent.status,
                            IntentStatus::Open | IntentStatus::Claimed
                        ),
                        "cannot claim a Parked, Completed, Pruned, or Merged intent",
                    )?;
                    ensure(
                        self.is_intent_dag_ready_at(target_intent, entry.timestamp_ms),
                        format!(
                            "intent '{intent_id}' has unmet DAG dependencies or required capabilities"
                        ),
                    )?;
                }
                let intent = self.intents.get_mut(intent_id).unwrap();
                if !is_replay
                    && let IntentAffinity::Sticky {
                        worker_id: sticky_owner,
                    } = &intent.affinity
                {
                    ensure(
                        sticky_owner == worker_id,
                        format!("intent '{intent_id}' is sticky-bound to worker '{sticky_owner}'"),
                    )?;
                }
                if !is_replay && intent.status == IntentStatus::Claimed {
                    let same_worker = intent.claimed_by.as_deref() == Some(worker_id.as_str());
                    let lease_expired = intent
                        .lease_expires_at_ms
                        .is_none_or(|exp| exp <= entry.timestamp_ms);
                    ensure(
                        same_worker || lease_expired,
                        format!("intent '{intent_id}' is currently leased by another worker"),
                    )?;
                }
                intent.status = IntentStatus::Claimed;
                intent.claimed_by = Some(worker_id.clone());
                intent.lease_expires_at_ms = Some(*lease_expires_at_ms);
                intent.parked_by_guard = false;
                intent.deferred_by_focus = false;
                intent.hold_reason = None;
                intent.updated_at_revision = entry.revision;
                let entry_ts = entry.timestamp_ms;
                self.intent_activity_ms
                    .entry(intent_id.clone())
                    .and_modify(|(_, last)| *last = (*last).max(entry_ts))
                    .or_insert((entry_ts, entry_ts));
            }

            Event::PrimitiveRecorded { primitive } => {
                primitive.validate()?;
                for h in &primitive.artifact_hashes {
                    ensure(
                        self.artifacts.contains_key(h),
                        format!("primitive cites unregistered artifact '{h}'"),
                    )?;
                }
                let prim_id = primitive.id.clone();
                let prim_kind = primitive.kind.clone();
                let prim_summary = primitive.summary.clone();
                let prim_target = primitive.target.clone();
                let prim_tool = primitive.reusable_tool_id.clone();
                let prim_short_arts: Vec<String> = primitive
                    .artifact_hashes
                    .iter()
                    .take(3)
                    .map(|h| h.chars().take(12).collect())
                    .collect();
                let mut stored = primitive.clone();
                stored.recorded_at_revision = entry.revision;
                if stored.invalidated {
                    stored.verified = false;
                }
                let was_already_verified = self
                    .primitives
                    .get(&prim_id)
                    .is_some_and(|prev| !prev.invalidated && prev.verified);
                let is_invalidated = stored.invalidated;
                let is_verified = stored.verified;
                self.primitives.insert(prim_id.clone(), stored);
                if is_invalidated {
                    return Ok(());
                }
                if is_verified && !was_already_verified {
                    self.unlock_blocked_edges_for_capability(&prim_kind, Some(&prim_target));
                    if capability_matches(&prim_kind, "auth_session") {
                        self.bump_credential_epoch(entry.revision);
                    }
                }

                // --- REACTIVE GRAPH PROPAGATION (Gated Forward Message Passing) ---
                // 1. Auto-bridge ONLY genuinely `Open` Gaps when `primitive.verified == true` (`v4.5` `G-05`),
                //    whose `required_capability` causally matches `prim_kind` AND (for target-scoped
                //    capabilities) whose target matches `prim_target` (`#91` Item 2).
                //    Unverified candidate primitives leave `GapStatus::Open` untouched so a subsequent
                //    verified primitive still transitions `Open -> Bridged` and synthesizes Band-1
                //    `KernelAutoBridgedGapChain`.
                let allow_summary_match =
                    matches!(prim_kind.as_str(), "custom" | "capability" | "general");
                let consolidated = self.consolidated_host_set();
                let mut newly_bridged_gaps: Vec<Gap> = Vec::new();
                if is_verified {
                    for gap in self.gaps.values_mut() {
                        // When a typed `PrerequisiteSet` is bound on this Gap (`v4.5` Wave 2),
                        // evaluate ONLY through `reconcile_typed_capabilities_and_wakeup` below
                        // so a low-privilege `guest` session or `CipherInfoLeak` NEVER falsely bridges it!
                        if self
                            .gap_prerequisites
                            .get(&gap.id)
                            .is_some_and(|ps| !ps.is_empty())
                        {
                            continue;
                        }
                        // Likewise, if THIS primitive carries a typed `CapabilityContract`, do NOT
                        // allow untyped legacy token widening if its typed family/scope disagrees.
                        let matched = capability_matches(&prim_kind, &gap.required_capability)
                            || (allow_summary_match
                                && capability_matches(&prim_summary, &gap.required_capability));
                        if !matched {
                            continue;
                        }
                        let requires_target_match =
                            crate::cognition::is_target_scoped_capability(&prim_kind)
                                || crate::cognition::is_target_scoped_capability(
                                    &gap.required_capability,
                                );
                        if requires_target_match
                            && !crate::projection::primitive_matches_intent_target(
                                &prim_target,
                                &gap.target,
                                &self.targets,
                                &consolidated,
                            )
                        {
                            continue;
                        }
                        if gap.status == GapStatus::Open {
                            gap.bridged_by_primitive_ids.insert(prim_id.clone());
                            gap.status = GapStatus::Bridged;
                            gap.updated_at_revision = entry.revision;
                            newly_bridged_gaps.push(gap.clone());
                        } else if gap.status == GapStatus::Bridged {
                            // Record supplemental primitive lineage silently without re-spawning `int-autochain-*`!
                            gap.bridged_by_primitive_ids.insert(prim_id.clone());
                        }
                    }
                }
                let bridged_ids: BTreeSet<String> =
                    newly_bridged_gaps.iter().map(|g| g.id.clone()).collect();

                // 2. Wake any Parked Intent (except StallGuard-parked intents, `#44.3`) whose
                //    `required_capabilities` or `fills_gap_ids` matched on a compatible target (`#47.2`),
                //    ONLY when ALL `required_capabilities` are satisfied (`.all(...)`) AND all
                //    `depends_on_intent_ids` are terminal (`is_intent_dag_ready`, `v4.5` `G-05`)!
                let mut attach_prim_intent_ids: Vec<String> = Vec::new();
                let mut wake_intent_ids: Vec<String> = Vec::new();
                for (iid, intent) in &self.intents {
                    let target_ok = intent.target.as_deref().is_none_or(|it| {
                        crate::projection::primitive_matches_intent_target(
                            &prim_target,
                            it,
                            &self.targets,
                            &consolidated,
                        )
                    });
                    let cap_match = target_ok
                        && intent.required_capabilities.iter().any(|rc| {
                            capability_matches(&prim_kind, rc)
                                || (allow_summary_match && capability_matches(&prim_summary, rc))
                        });
                    let gap_match = intent
                        .fills_gap_ids
                        .iter()
                        .any(|gid| bridged_ids.contains(gid));
                    if cap_match || gap_match {
                        attach_prim_intent_ids.push(iid.clone());
                        let all_deps_terminal = intent.depends_on_intent_ids.iter().all(|dep_id| {
                            self.intents.get(dep_id).is_some_and(|dep| {
                                matches!(
                                    dep.status,
                                    IntentStatus::Completed
                                        | IntentStatus::Exhausted
                                        | IntentStatus::Pruned
                                        | IntentStatus::Merged
                                )
                            })
                        });
                        if intent.status == IntentStatus::Parked
                            && !intent.parked_by_guard
                            && all_deps_terminal
                            && self.is_intent_dag_ready_at(intent, entry.timestamp_ms)
                        {
                            wake_intent_ids.push(iid.clone());
                        }
                    }
                }
                for iid in attach_prim_intent_ids {
                    if let Some(intent) = self.intents.get_mut(&iid) {
                        intent.source_primitive_ids.insert(prim_id.clone());
                    }
                }
                for iid in wake_intent_ids {
                    if let Some(intent) = self.intents.get_mut(&iid) {
                        intent.status = IntentStatus::Open;
                        intent.claimed_by = None;
                        intent.lease_expires_at_ms = None;
                        intent.priority = intent.priority.max(120);
                        intent.escalation_tier = intent.escalation_tier.max(1);
                        intent.updated_at_revision = entry.revision;
                    }
                }
                self.reconcile_typed_capabilities_and_wakeup(entry.revision, entry.timestamp_ms);

                // 3. For newly bridged Gaps (`Open -> Bridged` transition ONLY) that have NO existing
                //    non-pruned Intent targeting them and no blocking DeadEnd, coalesce by
                //    `(target, required_capability)` so N pre-auth gaps on one origin synthesize at
                //    most ONE `IntentKind::Chain` node carrying all bridged `fills_gap_ids`.
                let mut grouped_bridged: BTreeMap<(String, String), Vec<Gap>> = BTreeMap::new();
                for gap in newly_bridged_gaps {
                    if gap.status == GapStatus::Closed {
                        continue;
                    }
                    let covered = self.intents.values().any(|i| {
                        !matches!(i.status, IntentStatus::Pruned)
                            && i.fills_gap_ids.contains(&gap.id)
                    });
                    let blocked_by_dead_end = self.dead_ends.values().any(|de| {
                        de.target.eq_ignore_ascii_case(&gap.target)
                            && (de
                                .fingerprint
                                .to_ascii_lowercase()
                                .contains(&gap.id.to_ascii_lowercase())
                                || de
                                    .fingerprint
                                    .to_ascii_lowercase()
                                    .starts_with("waf-block:"))
                    });
                    if !covered && !blocked_by_dead_end {
                        grouped_bridged
                            .entry((
                                gap.target.trim().to_ascii_lowercase(),
                                gap.required_capability.trim().to_ascii_lowercase(),
                            ))
                            .or_default()
                            .push(gap);
                    }
                }
                for (_bucket_key, bucket_gaps) in grouped_bridged {
                    if self.intents.len() >= 512 {
                        break;
                    }
                    let gap = &bucket_gaps[0];
                    let all_gap_ids: BTreeSet<String> =
                        bucket_gaps.iter().map(|g| g.id.clone()).collect();
                    let slug: String = gap
                        .id
                        .chars()
                        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                        .take(28)
                        .collect();
                    let chain_id = format!("int-autochain-{slug}-r{}", entry.revision);
                    if valid_id(&chain_id) && !self.intents.contains_key(&chain_id) {
                        let tool_note = prim_tool
                            .as_deref()
                            .map(str::trim)
                            .filter(|t| !t.is_empty())
                            .map(|t| format!(", tool='{t}'"))
                            .unwrap_or_default();
                        let art_note = if prim_short_arts.is_empty() {
                            String::new()
                        } else {
                            let refs: Vec<String> = prim_short_arts
                                .iter()
                                .map(|h| format!("artifact:{h}"))
                                .collect();
                            format!(", evidence=[{}]", refs.join(", "))
                        };
                        let prim_summary_clipped = clip_utf8_state(&prim_summary, 280);
                        let gap_desc_clipped = clip_utf8_state(&gap.description, 320);
                        let extra_gaps_note = if bucket_gaps.len() > 1 {
                            format!(" (+{} coalesced sibling gap(s))", bucket_gaps.len() - 1)
                        } else {
                            String::new()
                        };
                        let handoff_desc = clip_utf8_state(
                            &format!(
                                "[Known Facts & Tool/Session] primitive='{prim_id}' ({prim_kind}{tool_note}{art_note}): {prim_summary_clipped} | [Single Mandate] Bridge gap '{}'{} ({}: {gap_desc_clipped}) via non-destructive validation | [Scope] {} | [Deliverable] Measured target artifact + propose_finding or falsified hypothesis",
                                gap.id, extra_gaps_note, gap.required_capability, gap.target
                            ),
                            MAX_TEXT_BYTES,
                        );
                        self.intents.insert(
                            chain_id.clone(),
                            Intent {
                                id: chain_id,
                                title: format!(
                                    "Chain '{}' -> bridge gap '{}' on {}",
                                    prim_id, gap.id, gap.target
                                ),
                                description: handoff_desc,
                                kind: IntentKind::Chain,
                                affinity: IntentAffinity::Stateless,
                                target: Some(gap.target.clone()),
                                priority: if is_verified { 200 } else { 140 },
                                status: IntentStatus::Open,
                                source_primitive_ids: [prim_id.clone()].into(),
                                fills_gap_ids: all_gap_ids,
                                escalation_tier: 2,
                                created_by_role: Some(ActorRole::Runtime),
                                system1_origin: is_verified.then_some(
                                    crate::cognition::System1IntentOrigin::KernelAutoBridgedGapChain,
                                ),
                                updated_at_revision: entry.revision,
                                ..Intent::default()
                            },
                        );
                    }
                }
            }

            Event::PrimitiveInvalidated {
                primitive_id,
                reason,
                artifact_hashes,
            } => {
                ensure(valid_id(primitive_id), "primitive_id is invalid")?;
                ensure(
                    valid_text(reason, MAX_SUMMARY_BYTES),
                    "invalidation reason is invalid",
                )?;
                if !is_replay {
                    ensure(
                        !artifact_hashes.is_empty()
                            && artifact_hashes.len() <= crate::MAX_ARTIFACT_REFS,
                        "invalidate_primitive requires at least 1 evidence artifact_hash",
                    )?;
                    for h in artifact_hashes {
                        ensure(valid_hash(h), "invalidation artifact hash is malformed")?;
                        ensure(
                            self.artifacts.contains_key(h),
                            format!("invalidation cites unregistered artifact '{h}'"),
                        )?;
                    }
                    ensure(
                        self.primitives.contains_key(primitive_id),
                        format!("unknown primitive '{primitive_id}'"),
                    )?;
                }
                if let Some(prim) = self.primitives.get_mut(primitive_id) {
                    prim.invalidated = true;
                    prim.verified = false;
                    prim.invalidated_reason = Some(reason.clone());
                }
                // Operator Action Inbox (`v4.6.7`): automatically transition any `Verified` card
                // whose granted primitive (or `prim-auth-<role>` credential primitive) was just
                // invalidated into `Expired` so the operator can refresh it in-place without
                // opening a duplicate card.
                for item in self.operator_actions.values_mut() {
                    if item.status != OperatorActionStatus::Verified {
                        continue;
                    }
                    let matches_granted = item.granted_primitive_ids.contains(primitive_id);
                    let matches_cred_role = match &item.kind {
                        OperatorActionKind::CredentialDelivery { role_name, .. } => {
                            let role_lc = role_name.trim().to_ascii_lowercase();
                            let slug: String = role_lc
                                .chars()
                                .map(|c| {
                                    if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                                        c
                                    } else {
                                        '-'
                                    }
                                })
                                .collect();
                            primitive_id.eq_ignore_ascii_case(&format!("prim-auth-{slug}"))
                                || primitive_id
                                    .eq_ignore_ascii_case(&format!("prim-auth-{role_lc}"))
                        }
                        _ => false,
                    };
                    if matches_granted || matches_cred_role {
                        item.status = OperatorActionStatus::Expired;
                        item.close_or_expiry_reason = Some(clip_utf8_state(
                            &format!(
                                "Associated primitive '{primitive_id}' invalidated: {reason}"
                            ),
                            MAX_SUMMARY_BYTES,
                        ));
                        item.updated_at_revision = entry.revision;
                    }
                }
                // Reverse Unbridging (#91 Item 3): detach `primitive_id` from every Gap; if a
                // Bridged Gap has no remaining valid (`!invalidated`) primitive, reopen it!
                let valid_prims: BTreeSet<String> = self
                    .primitives
                    .iter()
                    .filter(|(_, p)| !p.invalidated)
                    .map(|(id, _)| id.clone())
                    .collect();
                for gap in self.gaps.values_mut() {
                    if gap.bridged_by_primitive_ids.remove(primitive_id) {
                        let still_supported = gap
                            .bridged_by_primitive_ids
                            .iter()
                            .any(|pid| valid_prims.contains(pid));
                        if !still_supported && gap.status == GapStatus::Bridged {
                            gap.status = GapStatus::Open;
                            gap.updated_at_revision = entry.revision;
                        }
                    }
                }
                // Auto-prune still-Open `int-autochain-*` and `int-e75-*` intents synthesized solely from this
                // invalidated primitive so Swarm Workers never burn tokens chasing ghosts.
                let mut auto_pruned_ids: Vec<String> = Vec::new();
                for intent in self.intents.values_mut() {
                    if (intent.id.starts_with("int-autochain-")
                        || intent.id.starts_with("int-e75-"))
                        && intent.status == IntentStatus::Open
                        && intent.source_primitive_ids.contains(primitive_id)
                        && !intent
                            .source_primitive_ids
                            .iter()
                            .any(|pid| pid != primitive_id && valid_prims.contains(pid))
                    {
                        intent.status = IntentStatus::Pruned;
                        intent.prune_reason = Some(clip_utf8_state(
                            &format!(
                                "Auto-pruned: source primitive '{primitive_id}' invalidated ({reason})"
                            ),
                            MAX_SUMMARY_BYTES,
                        ));
                        intent.updated_at_revision = entry.revision;
                        auto_pruned_ids.push(intent.id.clone());
                    }
                }
                for pid in auto_pruned_ids {
                    self.sync_anomaly_leads_for_intent_transition(&pid);
                }
                self.revoke_capability_and_cleanup_profile(
                    primitive_id,
                    reason,
                    entry.revision,
                    entry.timestamp_ms,
                );
            }

            Event::GapUpserted { gap } => {
                gap.validate()?;
                let mut stored = gap.clone();
                stored.updated_at_revision = entry.revision;
                self.gaps.insert(stored.id.clone(), stored);
            }

            Event::DeadEndRecorded { dead_end } => {
                dead_end.validate()?;
                let mut stored = dead_end.clone();
                stored.recorded_at_revision = entry.revision;
                self.dead_ends.insert(stored.fingerprint.clone(), stored);
            }

            // --- Hard Truth Gate #2 ---
            Event::FindingProposed { finding } => {
                if !is_replay {
                    finding.validate_proposal()?;
                    if let Some(ref parent_id) = finding.appends_to {
                        ensure(
                            self.findings.contains_key(parent_id),
                            format!("finding appends_to references unknown finding '{parent_id}'"),
                        )?;
                    }
                } else {
                    ensure(valid_id(&finding.id), "finding id is invalid")?;
                    let allow_empty_artifacts = matches!(
                        finding.verification,
                        crate::VerificationSpec::StaticCodeProof { .. }
                    );
                    ensure(
                        (allow_empty_artifacts || !finding.artifact_hashes.is_empty())
                            && finding.artifact_hashes.len() <= crate::MAX_ARTIFACT_REFS,
                        "finding must cite between 1 and 64 captured artifact hashes",
                    )?;
                }
                ensure(
                    self.findings.len() < MAX_CASE_FINDINGS,
                    "Case finding limit reached",
                )?;
                ensure(
                    !self.findings.contains_key(&finding.id),
                    format!("finding '{}' already exists", finding.id),
                )?;
                for h in &finding.artifact_hashes {
                    ensure(
                        self.artifacts.contains_key(h),
                        format!("finding cites unregistered artifact '{h}'"),
                    )?;
                }
                for inst in &finding.instances {
                    for h in &inst.artifact_hashes {
                        ensure(
                            self.artifacts.contains_key(h),
                            format!("finding instance cites unregistered artifact '{h}'"),
                        )?;
                    }
                }
                // Evidence provenance (#90): external intel is reference data, never proof.
                if self.provenance_guard_applies(&finding.artifact_hashes) {
                    self.ensure_target_measured_evidence(
                        &finding.artifact_hashes,
                        "finding proposal",
                    )?;
                }
                for inst in &finding.instances {
                    if self.provenance_guard_applies(&inst.artifact_hashes) {
                        self.ensure_target_measured_evidence(
                            &inst.artifact_hashes,
                            "finding instance",
                        )?;
                    }
                }
                let mut stored = finding.clone();
                // Proposals always enter as unverified Candidates regardless of input fields.
                stored.status = FindingStatus::Candidate;
                stored.proposed_at_revision = entry.revision;
                stored.verifications.clear();
                stored.signoff = None;
                stored.base_severity_candidate = Some(stored.severity_candidate);
                for inst in &mut stored.instances {
                    inst.status = InstanceVerificationStatus::Unverified;
                    inst.verifications.clear();
                    if inst.proposed_at_revision == 0 {
                        inst.proposed_at_revision = entry.revision;
                    }
                    if inst.proposed_at_ms == 0 {
                        inst.proposed_at_ms = entry.timestamp_ms;
                    }
                }
                self.finding_proposed_at_ms
                    .insert(stored.id.clone(), entry.timestamp_ms);
                for lead in self.anomaly_leads.values_mut() {
                    if !lead.resolved
                        && lead
                            .evidence_artifact_hashes
                            .iter()
                            .any(|h| stored.artifact_hashes.contains(h))
                    {
                        lead.resolved = true;
                    }
                }
                self.auto_record_finding_risk_coverage(&stored, &entry.actor_id, entry.revision);
                self.findings.insert(stored.id.clone(), stored);
            }

            Event::FindingCurated { patch } => {
                ensure(
                    matches!(
                        entry.actor,
                        ActorRole::Curator | ActorRole::Lead | ActorRole::Operator
                    ),
                    "only Curator, Lead, or Operator may curate findings",
                )?;
                ensure(valid_id(&patch.finding_id), "finding_id is invalid")?;
                for h in &patch.add_artifact_hashes {
                    ensure(valid_hash(h), "finding artifact hash is malformed")?;
                    ensure(
                        self.artifacts.contains_key(h),
                        format!("finding curation cites unregistered artifact '{h}'"),
                    )?;
                }
                if !is_replay && let Some(ref spec) = patch.verification {
                    spec.validate()?;
                }
                let existing = self
                    .findings
                    .get(&patch.finding_id)
                    .ok_or_else(|| {
                        Error::Denied(format!("unknown finding '{}'", patch.finding_id))
                    })?
                    .clone();
                if !is_replay
                    && existing.status == FindingStatus::Signed
                    && entry.actor != ActorRole::Operator
                {
                    return Err(Error::Denied(
                        "Operator-Signed findings cannot be modified by an agent".into(),
                    ));
                }
                // Evidence provenance (#90): attaching artifacts (e.g. a fetched advisory)
                // must not leave the finding resting on intel alone.
                if !patch.add_artifact_hashes.is_empty() {
                    let mut effective = existing.artifact_hashes.clone();
                    effective.extend(patch.add_artifact_hashes.iter().cloned());
                    if self.provenance_guard_applies(&effective) {
                        self.ensure_target_measured_evidence(&effective, "finding curation")?;
                    }
                }

                // 1. Duplicate consolidation (`merged_into = Some(primary_id)`): transfer evidence
                //    hashes & primitive links onto the primary finding, preserve the merged item
                //    as a child `FindingInstance` (keeping its own verification state), and archive!
                if let Some(ref primary_id) = patch.merged_into {
                    ensure(
                        primary_id != &patch.finding_id,
                        "finding cannot be merged into itself",
                    )?;
                    let primary_snapshot = self
                        .findings
                        .get(primary_id)
                        .ok_or_else(|| {
                            Error::Denied(format!(
                                "merge target finding '{primary_id}' does not exist"
                            ))
                        })?
                        .clone();
                    let primary_status = primary_snapshot.status;
                    ensure(
                        primary_status != FindingStatus::Rejected,
                        format!("merge target finding '{primary_id}' is already Rejected"),
                    )?;
                    if !is_replay
                        && primary_status == FindingStatus::Signed
                        && entry.actor != ActorRole::Operator
                    {
                        return Err(Error::Denied(format!(
                            "cannot merge into Operator-Signed finding '{primary_id}' without Operator confirmation; use `appends_to` instead"
                        )));
                    }
                    if !is_replay
                        && entry.actor != ActorRole::Operator
                        && matches!(
                            existing.status,
                            FindingStatus::Verified | FindingStatus::Signed
                        )
                        && primary_status == FindingStatus::Candidate
                    {
                        return Err(Error::Denied(format!(
                            "cannot merge independently Verified finding '{}' into unverified Candidate '{primary_id}'",
                            patch.finding_id
                        )));
                    }
                    let dup_hashes = existing.artifact_hashes.clone();
                    let dup_prims = existing.primitive_ids.clone();
                    let inst_hashes: BTreeSet<String> = existing
                        .artifact_hashes
                        .iter()
                        .chain(patch.add_artifact_hashes.iter())
                        .take(MAX_INSTANCE_ARTIFACTS)
                        .cloned()
                        .collect();
                    let merged_inst = (!inst_hashes.is_empty()).then(|| FindingInstance {
                        id: existing.id.clone(),
                        location: clip_utf8_state(&existing.target, 256),
                        symptom: clip_utf8_state(
                            &format!("{}: {}", existing.title, existing.summary),
                            MAX_SUMMARY_BYTES,
                        ),
                        artifact_hashes: inst_hashes,
                        verification: Some(existing.verification.clone()),
                        status: if matches!(
                            existing.status,
                            FindingStatus::Verified | FindingStatus::Signed
                        ) {
                            InstanceVerificationStatus::Verified
                        } else {
                            InstanceVerificationStatus::Unverified
                        },
                        severity_candidate: Some(existing.severity_candidate),
                        proposed_by: existing.proposed_by.clone(),
                        proposed_at_revision: existing.proposed_at_revision,
                        proposed_at_ms: self
                            .finding_proposed_at_ms
                            .get(&existing.id)
                            .copied()
                            .unwrap_or(entry.timestamp_ms),
                        verifications: existing.verifications.clone(),
                    });

                    // #84 Review #3: Preserve BOTH `merged_inst` AND all child `existing.instances`,
                    // and reject merges that would exceed `MAX_FINDING_INSTANCES` (64) instead of dropping!
                    let mut seen_ids: BTreeSet<String> = primary_snapshot
                        .instances
                        .iter()
                        .map(|i| i.id.clone())
                        .collect();
                    let mut to_append: Vec<FindingInstance> = Vec::new();
                    if let Some(inst) = merged_inst
                        && seen_ids.insert(inst.id.clone())
                    {
                        to_append.push(inst);
                    }
                    for child_inst in &existing.instances {
                        if seen_ids.insert(child_inst.id.clone()) {
                            to_append.push(child_inst.clone());
                        }
                    }
                    if !is_replay {
                        ensure(
                            primary_snapshot.instances.len() + to_append.len()
                                <= MAX_FINDING_INSTANCES,
                            "merging would exceed maximum limit of 64 finding instances",
                        )?;
                    }

                    let reason = patch
                        .archive_reason
                        .clone()
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or_else(|| format!("Consolidated duplicate into `{primary_id}`"));
                    ensure(
                        valid_text(&reason, MAX_SUMMARY_BYTES),
                        "archive_reason is invalid",
                    )?;

                    if let Some(primary) = self.findings.get_mut(primary_id) {
                        for h in dup_hashes
                            .into_iter()
                            .chain(patch.add_artifact_hashes.iter().cloned())
                            .chain(
                                existing
                                    .instances
                                    .iter()
                                    .flat_map(|i| i.artifact_hashes.iter().cloned()),
                            )
                        {
                            if primary.artifact_hashes.len() < crate::MAX_ARTIFACT_REFS {
                                primary.artifact_hashes.insert(h);
                            }
                        }
                        primary.primitive_ids.extend(dup_prims);
                        primary
                            .primitive_ids
                            .extend(patch.add_primitive_ids.iter().cloned());
                        for inst in to_append {
                            if primary.instances.len() < MAX_FINDING_INSTANCES {
                                primary.instances.push(inst);
                            }
                        }
                    }
                    if let Some(dup) = self.findings.get_mut(&patch.finding_id) {
                        dup.status = FindingStatus::Rejected;
                        dup.appends_to = None;
                        dup.signoff = Some(FindingSignoff {
                            approved: false,
                            reason,
                            signed_at_revision: entry.revision,
                            signed_at_ms: entry.timestamp_ms,
                            merged_into: Some(primary_id.clone()),
                        });
                    }
                } else if let Some(ref reason) = patch.archive_reason
                    && !reason.trim().is_empty()
                {
                    if existing.status == FindingStatus::Verified
                        && entry.actor != ActorRole::Operator
                    {
                        return Err(Error::Denied(
                            "an independently Verified finding cannot be archived without `merged_into` unless rejected by Operator".into(),
                        ));
                    }
                    ensure(
                        valid_text(reason, MAX_SUMMARY_BYTES),
                        "archive_reason is invalid",
                    )?;
                    if let Some(f) = self.findings.get_mut(&patch.finding_id) {
                        f.status = FindingStatus::Rejected;
                        f.signoff = Some(FindingSignoff {
                            approved: false,
                            reason: reason.clone(),
                            signed_at_revision: entry.revision,
                            signed_at_ms: entry.timestamp_ms,
                            merged_into: None,
                        });
                    }
                } else {
                    if let Some(ref t) = patch.title {
                        ensure(valid_text(t, 256), "finding title is invalid")?;
                    }
                    if let Some(ref tgt) = patch.target {
                        ensure(valid_text(tgt, 256), "finding target is invalid")?;
                    }
                    if let Some(ref s) = patch.summary {
                        ensure(valid_text(s, MAX_TEXT_BYTES), "finding summary is invalid")?;
                    }
                    if let Some(ref imp) = patch.impact {
                        ensure(valid_text(imp, MAX_TEXT_BYTES), "finding impact is invalid")?;
                    }
                    if let Some(ref rem) = patch.remediation {
                        ensure(
                            valid_text(rem, MAX_TEXT_BYTES),
                            "finding remediation is invalid",
                        )?;
                    }
                    if let Some(ref cl) = patch.claim {
                        ensure(
                            valid_text(cl, MAX_SUMMARY_BYTES),
                            "finding claim must be non-empty and <= 512 bytes",
                        )?;
                    }
                    if !is_replay && let Some(ref parent_id) = patch.appends_to {
                        ensure(
                            valid_id(parent_id)
                                && parent_id != &patch.finding_id
                                && self.findings.contains_key(parent_id),
                            format!("appends_to target '{parent_id}' is invalid or does not exist"),
                        )?;
                    }
                    if !is_replay && let Some(ref key) = patch.root_cause_key {
                        let next_gran = patch.granularity.unwrap_or(existing.granularity);
                        let mut probe_f = existing.clone();
                        if let Some(ref tgt) = patch.target {
                            probe_f.target = tgt.clone();
                        }
                        if let Some(ref ver) = patch.verification {
                            probe_f.verification = ver.clone();
                        }
                        let is_repo_key = key.starts_with("repo://");
                        let single_orig = extract_single_finding_origin(&probe_f);
                        if !is_repo_key && next_gran != FindingGranularity::EndpointLogic {
                            ensure(
                                single_orig.is_some(),
                                "root_cause_key requires a single concrete Web Origin target",
                            )?;
                        }
                        validate_root_cause_key(key, Some(next_gran), single_orig.as_deref())?;
                    }
                    // #84 Review #5: On a `Verified` finding, non-Operator actors may fill in a
                    // missing `None -> Some` `root_cause_key` (with compatible `granularity`), but
                    // can NEVER overwrite an existing `root_cause_key` or alter `granularity`!
                    if !is_replay
                        && entry.actor != ActorRole::Operator
                        && existing.status == FindingStatus::Verified
                    {
                        if existing.root_cause_key.is_some() {
                            if let Some(new_gran) = patch.granularity {
                                ensure(
                                    new_gran == existing.granularity,
                                    "cannot overwrite granularity of an independently Verified finding with an established root_cause_key",
                                )?;
                            }
                            if let Some(ref new_rck) = patch.root_cause_key {
                                ensure(
                                    Some(new_rck.as_str()) == existing.root_cause_key.as_deref(),
                                    "cannot overwrite root_cause_key of an independently Verified finding",
                                )?;
                            }
                        } else if let Some(new_gran) = patch.granularity
                            && new_gran != existing.granularity
                        {
                            ensure(
                                existing.granularity == FindingGranularity::EndpointLogic
                                    && patch.root_cause_key.is_some(),
                                "cannot alter granularity of an independently Verified finding unless filling in its initial root_cause_key",
                            )?;
                        }
                        if let Some(new_sev) = patch.severity_candidate {
                            ensure(
                                new_sev == existing.severity_candidate,
                                "cannot directly alter severity_candidate of an independently Verified finding via FindingCurated; escalate via FindingSeverityEscalated from a Verified instance or Operator review",
                            )?;
                        }
                    }
                    if let Some(f) = self.findings.get_mut(&patch.finding_id) {
                        let prev_class = f.class;
                        let prev_claim_hash = f.canonical_claim_hash();
                        let prev_ver = f.verification.clone();
                        if let Some(ref t) = patch.title {
                            f.title = t.clone();
                        }
                        if let Some(c) = patch.class {
                            f.class = c;
                        }
                        if let Some(sev) = patch.severity_candidate {
                            f.severity_candidate = sev;
                            f.base_severity_candidate = Some(sev);
                        }
                        if let Some(ref cwe) = patch.cwe {
                            f.cwe = Some(cwe.clone());
                        }
                        if let Some(ref tgt) = patch.target {
                            f.target = tgt.clone();
                        }
                        if let Some(ref s) = patch.summary {
                            f.summary = s.clone();
                        }
                        if let Some(ref imp) = patch.impact {
                            f.impact = imp.clone();
                        }
                        if let Some(ref rem) = patch.remediation {
                            f.remediation = Some(rem.clone());
                        }
                        if let Some(gran) = patch.granularity {
                            f.granularity = gran;
                        }
                        if let Some(ref rck) = patch.root_cause_key {
                            f.root_cause_key = Some(rck.clone());
                        }
                        if let Some(ref app) = patch.appends_to {
                            f.appends_to = Some(app.clone());
                        }
                        if let Some(ck) = patch.claim_kind {
                            f.claim_kind = Some(ck);
                        }
                        if let Some(ref cl) = patch.claim {
                            f.claim = Some(cl.clone());
                        }
                        for h in &patch.add_artifact_hashes {
                            if f.artifact_hashes.len() < crate::MAX_ARTIFACT_REFS {
                                f.artifact_hashes.insert(h.clone());
                            }
                        }
                        f.primitive_ids
                            .extend(patch.add_primitive_ids.iter().cloned());
                        if let Some(ref new_ver) = patch.verification
                            && new_ver != &prev_ver
                        {
                            f.verification = new_ver.clone();
                        }
                        let class_gate_invalidated =
                            !crate::FindingClass::editorial_relabel_preserves_verification(
                                prev_class, f.class,
                            );
                        let claim_invalidated =
                            f.canonical_claim_hash() != prev_claim_hash || class_gate_invalidated;
                        if claim_invalidated && f.status == FindingStatus::Verified {
                            f.status = FindingStatus::Candidate;
                        }
                    }
                }
            }

            Event::FindingVerified { receipt } => {
                ensure(
                    matches!(entry.actor, ActorRole::Verifier | ActorRole::Operator),
                    "only an independent Verifier or Operator may record FindingVerified",
                )?;
                ensure(valid_id(&receipt.id), "verification receipt id is invalid")?;
                ensure(
                    valid_text(&receipt.summary, MAX_TEXT_BYTES),
                    "verification summary is invalid",
                )?;
                ensure(
                    !receipt.artifact_hashes.is_empty(),
                    "verification receipt must cite at least one fresh verification artifact",
                )?;
                if let Some(ref ch) = receipt.claim_hash {
                    ensure(valid_hash(ch), "verification claim_hash is malformed")?;
                }
                for h in &receipt.artifact_hashes {
                    ensure(valid_hash(h), "verification artifact hash is malformed")?;
                    ensure(
                        self.artifacts.contains_key(h),
                        format!("verification receipt cites unregistered artifact '{h}'"),
                    )?;
                }
                let finding = self.findings.get_mut(&receipt.finding_id).ok_or_else(|| {
                    Error::Denied(format!("unknown finding '{}'", receipt.finding_id))
                })?;
                if !is_replay {
                    ensure(
                        finding.status != FindingStatus::Rejected,
                        "cannot verify Rejected finding",
                    )?;
                    ensure(
                        finding.status != FindingStatus::Signed,
                        "Signed findings are frozen; cannot append new verification receipts",
                    )?;
                }
                // Prevent self-verification if an agent tries to reuse proposer identity.
                if entry.actor == ActorRole::Verifier {
                    ensure(
                        receipt.verifier_id != finding.proposed_by,
                        "Verifier identity must be distinct from the finding proposer",
                    )?;
                }
                let contract_matches = finding.receipt_matches_current_contract(receipt);
                finding.verifications.push(receipt.clone());
                if contract_matches {
                    match receipt.outcome {
                        VerificationOutcome::Verified => {
                            if finding.status == FindingStatus::Candidate {
                                finding.status = FindingStatus::Verified;
                            }
                            let ceiling = finding.effective_verified_severity_ceiling();
                            if entry.actor != ActorRole::Operator
                                && finding.severity_candidate.severity_rank()
                                    > ceiling.severity_rank()
                            {
                                finding.severity_candidate = ceiling;
                            }
                        }
                        VerificationOutcome::Falsified
                        | VerificationOutcome::NeedsRepair
                        | VerificationOutcome::PendingAsyncOob => {
                            if finding.status == FindingStatus::Verified {
                                finding.status = FindingStatus::Candidate;
                            }
                        }
                        VerificationOutcome::Inconclusive
                        | VerificationOutcome::Tier1ReplayedPendingReview => {}
                    }
                }
                let finding_snap = finding.clone();
                self.capability_unlocked_reverify_findings
                    .remove(&finding_snap.id);
                if matches!(
                    finding_snap.status,
                    FindingStatus::Verified | FindingStatus::Signed
                ) {
                    self.auto_record_finding_risk_coverage(
                        &finding_snap,
                        &entry.actor_id,
                        entry.revision,
                    );
                    self.auto_promote_verified_finding_to_primitive(
                        &finding_snap,
                        entry.revision,
                        entry.timestamp_ms,
                    );
                } else if matches!(
                    receipt.outcome,
                    VerificationOutcome::Falsified
                        | VerificationOutcome::NeedsRepair
                        | VerificationOutcome::Inconclusive
                ) {
                    self.record_finding_gate_block_if_applicable(
                        &finding_snap,
                        &receipt.summary,
                        receipt.artifact_hashes.iter().next().cloned(),
                        entry.revision,
                    );
                }
            }

            Event::FindingSigned {
                finding_id,
                approved,
                reason,
            } => {
                ensure(
                    entry.actor == ActorRole::Operator,
                    "only Operator may sign or reject a Finding",
                )?;
                ensure(
                    valid_text(reason, MAX_SUMMARY_BYTES),
                    "signoff reason is required",
                )?;
                let finding = self
                    .findings
                    .get_mut(finding_id)
                    .ok_or_else(|| Error::Denied(format!("unknown finding '{finding_id}'")))?;
                if *approved {
                    ensure(
                        finding.status == FindingStatus::Verified,
                        "only an independently Verified finding may be Signed",
                    )?;
                    finding.status = FindingStatus::Signed;
                } else {
                    finding.status = FindingStatus::Rejected;
                }
                finding.signoff = Some(FindingSignoff {
                    approved: *approved,
                    reason: reason.clone(),
                    signed_at_revision: entry.revision,
                    signed_at_ms: entry.timestamp_ms,
                    merged_into: None,
                });
                if !*approved {
                    let derived_prim_id = derived_primitive_id_for_finding(finding_id);
                    if let Some(p) = self.primitives.get_mut(&derived_prim_id) {
                        p.invalidated = true;
                        p.verified = false;
                        p.recorded_at_revision = entry.revision;
                    }
                    if let Some(cc) = self.capability_contracts.get_mut(&derived_prim_id) {
                        cc.verified = false;
                    }
                }
            }

            Event::FindingInstanceAppended {
                finding_id,
                instance,
            } => {
                ensure(
                    !matches!(entry.actor, ActorRole::Verifier),
                    "Verifier cannot append finding instances",
                )?;
                if !is_replay {
                    instance.validate()?;
                } else {
                    ensure(valid_id(&instance.id), "finding instance id is invalid")?;
                }
                for h in &instance.artifact_hashes {
                    ensure(
                        self.artifacts.contains_key(h),
                        format!("finding instance cites unregistered artifact '{h}'"),
                    )?;
                }
                if self.provenance_guard_applies(&instance.artifact_hashes) {
                    self.ensure_target_measured_evidence(
                        &instance.artifact_hashes,
                        "finding instance",
                    )?;
                }
                let finding = self
                    .findings
                    .get_mut(finding_id)
                    .ok_or_else(|| Error::Denied(format!("unknown finding '{finding_id}'")))?;
                ensure(
                    finding.status != FindingStatus::Rejected,
                    format!("cannot append instance onto Rejected finding '{finding_id}'"),
                )?;
                if !is_replay
                    && finding.status == FindingStatus::Signed
                    && entry.actor != ActorRole::Operator
                {
                    return Err(Error::Denied(
                        "Operator-Signed findings cannot be modified by an agent; propose with `appends_to` instead"
                            .into(),
                    ));
                }
                if !is_replay {
                    ensure(
                        finding.instances.len() < MAX_FINDING_INSTANCES,
                        "finding instances exceed maximum limit of 64",
                    )?;
                }
                ensure(
                    !finding.instances.iter().any(|i| i.id == instance.id),
                    format!(
                        "instance '{}' already exists on finding '{finding_id}'",
                        instance.id
                    ),
                )?;
                let mut stored = instance.clone();
                if entry.actor != ActorRole::Operator {
                    stored.status = InstanceVerificationStatus::Unverified;
                    stored.verifications.clear();
                }
                stored.proposed_at_revision = entry.revision;
                if stored.proposed_at_ms == 0 {
                    stored.proposed_at_ms = entry.timestamp_ms;
                }
                finding.instances.push(stored);
            }

            Event::FindingInstanceVerified {
                finding_id,
                instance_id,
                receipt,
            } => {
                ensure(
                    matches!(entry.actor, ActorRole::Verifier | ActorRole::Operator),
                    "only an independent Verifier or Operator may record FindingInstanceVerified",
                )?;
                ensure(valid_id(&receipt.id), "verification receipt id is invalid")?;
                ensure(
                    valid_text(&receipt.summary, MAX_TEXT_BYTES),
                    "verification summary is invalid",
                )?;
                ensure(
                    !receipt.artifact_hashes.is_empty(),
                    "verification receipt must cite at least one fresh verification artifact",
                )?;
                if let Some(ref ch) = receipt.claim_hash {
                    ensure(valid_hash(ch), "verification claim_hash is malformed")?;
                }
                for h in &receipt.artifact_hashes {
                    ensure(valid_hash(h), "verification artifact hash is malformed")?;
                    ensure(
                        self.artifacts.contains_key(h),
                        format!("verification receipt cites unregistered artifact '{h}'"),
                    )?;
                }
                let finding = self
                    .findings
                    .get_mut(finding_id)
                    .ok_or_else(|| Error::Denied(format!("unknown finding '{finding_id}'")))?;
                if !is_replay {
                    ensure(
                        finding.status != FindingStatus::Rejected,
                        "cannot verify instance on Rejected finding",
                    )?;
                    if finding.status == FindingStatus::Signed && entry.actor != ActorRole::Operator
                    {
                        return Err(Error::Denied(
                            "Operator-Signed findings cannot be modified by an agent".into(),
                        ));
                    }
                }
                let inst = finding
                    .instances
                    .iter_mut()
                    .find(|i| &i.id == instance_id)
                    .ok_or_else(|| {
                        Error::Denied(format!(
                            "unknown instance '{instance_id}' on finding '{finding_id}'"
                        ))
                    })?;
                if entry.actor == ActorRole::Verifier {
                    ensure(
                        receipt.verifier_id != inst.proposed_by,
                        "Verifier identity must be distinct from the instance proposer",
                    )?;
                }
                let contract_matches = match (&receipt.verification_hash, &inst.verification) {
                    (Some(vh), Some(spec)) => vh == &spec.canonical_hash(),
                    (None, Some(_)) => true,
                    (_, None) => entry.actor == ActorRole::Operator,
                };
                inst.verifications.push(receipt.clone());
                if contract_matches {
                    match receipt.outcome {
                        VerificationOutcome::Verified => {
                            inst.status = InstanceVerificationStatus::Verified;
                            if entry.actor != ActorRole::Operator
                                && let Some(cap) = receipt.max_severity
                                && inst
                                    .severity_candidate
                                    .is_some_and(|s| s.severity_rank() > cap.severity_rank())
                            {
                                inst.severity_candidate = Some(cap);
                            }
                        }
                        VerificationOutcome::Falsified => {
                            inst.status = InstanceVerificationStatus::Falsified;
                        }
                        VerificationOutcome::NeedsRepair => {
                            inst.status = InstanceVerificationStatus::NeedsRepair;
                        }
                        VerificationOutcome::PendingAsyncOob => {
                            if inst.status == InstanceVerificationStatus::Verified {
                                inst.status = InstanceVerificationStatus::Unverified;
                            }
                        }
                        VerificationOutcome::Inconclusive
                        | VerificationOutcome::Tier1ReplayedPendingReview => {}
                    }
                }
            }

            Event::FindingSeverityEscalated {
                finding_id,
                instance_id,
                from,
                to,
                reason,
            } => {
                ensure(
                    matches!(
                        entry.actor,
                        ActorRole::Verifier | ActorRole::Curator | ActorRole::Operator
                    ),
                    "only an independent Verifier, Curator, or Operator may escalate finding severity",
                )?;
                ensure(
                    valid_text(reason, MAX_SUMMARY_BYTES),
                    "severity escalation reason is invalid",
                )?;
                let finding = self
                    .findings
                    .get_mut(finding_id)
                    .ok_or_else(|| Error::Denied(format!("unknown finding '{finding_id}'")))?;
                if !is_replay {
                    ensure(
                        finding.status != FindingStatus::Rejected,
                        "cannot escalate severity of Rejected finding",
                    )?;
                    if finding.status == FindingStatus::Signed && entry.actor != ActorRole::Operator
                    {
                        return Err(Error::Denied(
                            "Operator-Signed findings require Operator confirmation to escalate severity"
                                .into(),
                        ));
                    }
                }
                if !is_replay {
                    if finding.status == FindingStatus::Candidate
                        && entry.actor != ActorRole::Operator
                    {
                        return Err(Error::Denied(
                            "Candidate parent finding cannot be escalated by an instance before parent itself is Verified"
                                .into(),
                        ));
                    }
                    ensure(
                        finding.severity_candidate == *from,
                        format!(
                            "severity escalation base mismatch: expected {:?}, got {:?}",
                            finding.severity_candidate, from
                        ),
                    )?;
                    ensure(
                        to.severity_rank() > finding.severity_candidate.severity_rank(),
                        "severity_candidate escalation must be strictly monotonic (only increase severity)",
                    )?;
                    if entry.actor != ActorRole::Operator {
                        let ceiling = finding.effective_verified_severity_ceiling();
                        ensure(
                            to.severity_rank() <= ceiling.severity_rank(),
                            format!(
                                "severity escalation to {:?} exceeds verified receipt max_severity ceiling {:?}",
                                to, ceiling
                            ),
                        )?;
                    }
                    if entry.actor == ActorRole::Verifier {
                        let base_sev = finding
                            .base_severity_candidate
                            .unwrap_or(finding.severity_candidate);
                        ensure(
                            to.severity_rank() <= base_sev.severity_rank().saturating_add(1),
                            "Verifier severity escalation is capped at +1 severity rank above base parent severity",
                        )?;
                    }
                    let inst = finding
                        .instances
                        .iter()
                        .find(|i| &i.id == instance_id)
                        .ok_or_else(|| {
                            Error::Denied(format!(
                                "unknown instance '{instance_id}' on finding '{finding_id}'"
                            ))
                        })?;
                    ensure(
                        inst.status == InstanceVerificationStatus::Verified,
                        "only an independently Verified instance may escalate parent finding severity",
                    )?;
                }
                if finding.base_severity_candidate.is_none() {
                    finding.base_severity_candidate = Some(*from);
                }
                finding.severity_candidate = *to;
            }

            Event::FindingInstanceDetached {
                finding_id,
                instance_id,
                new_finding_id,
                reason,
            } => {
                ensure(
                    matches!(
                        entry.actor,
                        ActorRole::Operator | ActorRole::Curator | ActorRole::Lead
                    ),
                    "only Operator, Curator, or Lead may detach a finding instance",
                )?;
                ensure(valid_id(new_finding_id), "new_finding_id is invalid")?;
                ensure(
                    valid_text(reason, MAX_SUMMARY_BYTES),
                    "detach reason is invalid",
                )?;
                ensure(
                    !self.findings.contains_key(new_finding_id),
                    format!("finding '{new_finding_id}' already exists"),
                )?;
                ensure(
                    self.findings.len() < MAX_CASE_FINDINGS,
                    "Case finding limit reached",
                )?;
                let parent_snapshot = self
                    .findings
                    .get(finding_id)
                    .ok_or_else(|| Error::Denied(format!("unknown finding '{finding_id}'")))?
                    .clone();
                if !is_replay
                    && parent_snapshot.status == FindingStatus::Signed
                    && entry.actor != ActorRole::Operator
                {
                    return Err(Error::Denied(
                        "Operator-Signed findings cannot be modified by an agent".into(),
                    ));
                }
                let inst = {
                    let parent = self
                        .findings
                        .get_mut(finding_id)
                        .ok_or_else(|| Error::Denied(format!("unknown finding '{finding_id}'")))?;
                    let idx = parent
                        .instances
                        .iter()
                        .position(|i| &i.id == instance_id)
                        .ok_or_else(|| {
                            Error::Denied(format!(
                                "unknown instance '{instance_id}' on finding '{finding_id}'"
                            ))
                        })?;
                    let removed = parent.instances.remove(idx);
                    // #84 Review #8: If parent's `severity_candidate` had been escalated above
                    // `base_severity_candidate`, recompute from `base` + remaining `Verified` instances!
                    if let Some(base_sev) = parent.base_severity_candidate
                        && parent.severity_candidate.severity_rank() > base_sev.severity_rank()
                    {
                        let max_rem_verified_rank = if parent.status == FindingStatus::Candidate {
                            0
                        } else {
                            parent
                                .instances
                                .iter()
                                .filter(|i| i.status == InstanceVerificationStatus::Verified)
                                .filter_map(|i| {
                                    i.severity_candidate.map(SeverityCandidate::severity_rank)
                                })
                                .max()
                                .unwrap_or(0)
                        };
                        let next_rank = base_sev
                            .severity_rank()
                            .max(max_rem_verified_rank)
                            .min(parent.severity_candidate.severity_rank());
                        parent.severity_candidate = SeverityCandidate::from_rank(next_rank);
                    }
                    removed
                };
                let detached_status = if inst.status == InstanceVerificationStatus::Verified
                    && !inst.verifications.is_empty()
                {
                    FindingStatus::Verified
                } else {
                    FindingStatus::Candidate
                };
                let detached_sev = inst.severity_candidate.unwrap_or_else(|| {
                    parent_snapshot
                        .base_severity_candidate
                        .unwrap_or(parent_snapshot.severity_candidate)
                });
                let detached = Finding {
                    id: new_finding_id.clone(),
                    title: clip_utf8_state(
                        &format!("{} ({})", parent_snapshot.title, inst.location),
                        256,
                    ),
                    class: parent_snapshot.class,
                    severity_candidate: detached_sev,
                    claim_kind: parent_snapshot.claim_kind,
                    claim: parent_snapshot.claim,
                    cwe: parent_snapshot.cwe.clone(),
                    target: inst.location,
                    summary: inst.symptom,
                    impact: parent_snapshot.impact,
                    remediation: parent_snapshot.remediation,
                    attempt_id: parent_snapshot.attempt_id,
                    hypothesis_id: parent_snapshot.hypothesis_id,
                    primitive_ids: parent_snapshot.primitive_ids,
                    artifact_hashes: inst.artifact_hashes,
                    verification: inst.verification.unwrap_or(parent_snapshot.verification),
                    status: detached_status,
                    proposed_by: inst.proposed_by,
                    proposed_at_revision: entry.revision,
                    verifications: inst.verifications,
                    signoff: None,
                    granularity: FindingGranularity::EndpointLogic,
                    root_cause_key: None,
                    appends_to: None,
                    instances: Vec::new(),
                    base_severity_candidate: Some(detached_sev),
                };
                self.findings.insert(detached.id.clone(), detached);
            }

            Event::MindPalaceLinked { directory } => {
                ensure(
                    entry.actor == ActorRole::Operator,
                    "only Operator may link a Mind Palace directory",
                )?;
                ensure(
                    valid_text(directory, 1024),
                    "Mind Palace directory path is invalid",
                )?;
                self.mind_palace_directory = Some(directory.clone());
            }

            Event::EpisodicCardImported { card } => {
                card.validate()?;
                self.imported_cards.insert(card.id.clone(), card.clone());
            }

            Event::IntelTaintPropagated {
                actor_id,
                intent_id,
                reason,
            } => {
                ensure(
                    valid_text(reason, MAX_SUMMARY_BYTES),
                    "intel taint reason is invalid",
                )?;
                self.has_ingested_external_intel = true;
                if let Some(aid) = actor_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    ensure(valid_id(aid), "intel_tainted actor_id is invalid")?;
                    self.intel_tainted_actors.insert(aid.to_string());
                }
                if let Some(iid) = intent_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    ensure(valid_id(iid), "intel_tainted intent_id is invalid")?;
                    self.intel_tainted_intents.insert(iid.to_string());
                }
            }

            Event::OriginBaselineCalibrated {
                origin,
                status,
                body_len,
                body_contains,
                note,
                protocol_extractors,
                evidence_hashes,
            } => {
                let norm_origin = match normalize_web_origin_url(origin) {
                    Some(o) => o,
                    None if is_replay => origin.trim().to_string(),
                    None => {
                        return Err(Error::Denied(
                            "origin_baseline_calibrated requires a valid bare http(s) origin"
                                .into(),
                        ));
                    }
                };
                for h in evidence_hashes {
                    ensure(
                        valid_hash(h),
                        "origin_baseline_calibrated evidence_hash is malformed",
                    )?;
                    if !is_replay {
                        ensure(
                            self.artifacts.contains_key(h),
                            format!("origin_baseline_calibrated cites unregistered artifact '{h}'"),
                        )?;
                    }
                }
                if let Some(spec) = protocol_extractors {
                    if !is_replay {
                        spec.validate()?;
                        if entry.actor != ActorRole::Operator {
                            ensure(
                                !evidence_hashes.is_empty(),
                                "non-Operator origin protocol extractor calibration requires at least one physical wire artifact hash",
                            )?;
                            for h in evidence_hashes {
                                let meta = self.artifacts.get(h).ok_or_else(|| {
                                    Error::Denied(format!(
                                        "origin_baseline_calibrated cites unregistered artifact '{h}'"
                                    ))
                                })?;
                                ensure(
                                    meta.media_type == "application/vnd.holmes.http+json",
                                    format!(
                                        "protocol extractor physical anchor '{h}' must have media_type 'application/vnd.holmes.http+json'"
                                    ),
                                )?;
                                let obs = self
                                    .resolve_observation_by_artifact(h)
                                    .ok_or_else(|| {
                                        Error::Denied(format!(
                                            "protocol extractor physical anchor '{h}' must resolve to an indexed on-wire observation for '{norm_origin}'"
                                        ))
                                    })?;
                                let obs_orig = normalize_web_origin_url(&obs.origin)
                                    .unwrap_or_else(|| obs.origin.trim().to_string());
                                ensure(
                                    obs.on_wire && obs_orig == norm_origin,
                                    format!(
                                        "protocol extractor physical anchor '{h}' must be an on-wire observation for '{norm_origin}'"
                                    ),
                                )?;
                            }
                        }
                    }
                    self.origin_protocol_extractors
                        .insert(norm_origin.clone(), spec.clone());
                }

                let is_protocol_only = protocol_extractors.is_some() && *status == 0;
                if !is_protocol_only {
                    let raw_fp = body_contains.as_deref().map(str::trim).unwrap_or("");
                    if !is_replay {
                        ensure(
                            (200..=599).contains(status),
                            "origin_baseline_calibrated status must be in 200..=599",
                        )?;
                        if (200..300).contains(status) {
                            ensure(
                                !raw_fp.is_empty(),
                                "origin_baseline_calibrated 2xx soft-error baseline requires a non-empty fault fingerprint",
                            )?;
                        }
                        if let Some(bc) = body_contains {
                            ensure(
                                bc.len() <= MAX_SUMMARY_BYTES,
                                "origin_baseline_calibrated body_contains exceeds 512 bytes",
                            )?;
                        }
                        if let Some(n) = note {
                            ensure(
                                n.len() <= MAX_SUMMARY_BYTES,
                                "origin_baseline_calibrated note exceeds 512 bytes",
                            )?;
                        }
                    }
                    let fp = if !raw_fp.is_empty() {
                        raw_fp.to_owned()
                    } else {
                        format!("calibrated:{status}:{body_len}")
                    };
                    let sigs = self
                        .origin_fault_baselines
                        .entry(norm_origin.clone())
                        .or_default();
                    if let Some(existing) = sigs
                        .iter_mut()
                        .find(|s| s.status == *status && s.body_len == *body_len)
                    {
                        existing.body_fingerprint = fp;
                        existing.calibrated_by_ai = entry.actor != ActorRole::Operator;
                        if note.is_some() {
                            existing.note = note.clone();
                        }
                    } else if sigs.len() < 32 {
                        sigs.push(OriginFaultSignature {
                            origin: norm_origin.clone(),
                            status: *status,
                            body_len: *body_len,
                            body_fingerprint: fp,
                            sample_paths: BTreeSet::new(),
                            calibrated_by_ai: entry.actor != ActorRole::Operator,
                            note: note.clone(),
                        });
                    }
                    // Canary Blacklist backfill: any wire observation on `norm_origin` matching the
                    // calibrated fault baseline blacklists its extracted `business_code`.
                    let canary_codes: Vec<String> = self
                        .method_wire_index
                        .iter()
                        .filter(|((orig, _, _), _)| orig == &norm_origin)
                        .flat_map(|(_, bucket)| bucket.iter())
                        .filter(|obs| {
                            obs.on_wire
                                && obs.status == Some(*status)
                                && (*body_len == 0 || obs.body_len.abs_diff(*body_len) <= 4)
                        })
                        .filter_map(|obs| obs.business_code.clone())
                        .collect();
                    if !canary_codes.is_empty() {
                        let cal = self
                            .origin_envelope_calibrations
                            .entry(norm_origin.clone())
                            .or_default();
                        for code in canary_codes {
                            if cal.denied_codes.len() < 128 {
                                cal.denied_codes.insert(code.clone());
                            }
                            if cal.success_codes.get(&code)
                                == Some(&CalibrationSource::System1Advisory)
                            {
                                cal.success_codes.remove(&code);
                            }
                        }
                        self.refresh_origin_penetration_roles_2xx(&norm_origin);
                    }
                }
            }

            Event::RiskCoverageRecorded { entry: cov } => {
                self.apply_single_risk_coverage(entry, cov, is_replay)?;
            }

            Event::TrafficImported { entries } => {
                ensure(
                    !entries.is_empty() && entries.len() <= MAX_IMPORTED_TRAFFIC_ENTRIES,
                    "traffic_imported must carry between 1 and 500 entries",
                )?;
                if !is_replay {
                    for item in entries {
                        item.validate()?;
                    }
                }
                for item in entries {
                    let obs = item.to_endpoint_observation(entry.actor, entry.timestamp_ms);
                    if obs.validate().is_ok() {
                        self.fold_endpoint_observation(&obs, entry.revision, "traffic_import");
                    }
                }
            }

            Event::MissionStarted {
                run_id,
                tuning_digest,
                tuning_snapshot,
            } => {
                if !is_replay {
                    ensure(valid_id(run_id), "mission_started run_id is invalid")?;
                    ensure(
                        valid_text(tuning_digest, 128),
                        "mission_started tuning_digest is invalid",
                    )?;
                    let snap_len = serde_json::to_vec(tuning_snapshot)
                        .map(|b| b.len())
                        .unwrap_or(0);
                    ensure(
                        snap_len <= 16_384,
                        "mission_started tuning_snapshot exceeds 16 KiB limit",
                    )?;
                }
                self.last_mission_run_id = Some(run_id.clone());
                self.active_tuning_digest = Some(tuning_digest.clone());
            }

            Event::DirectionDeferred { deferral } => {
                if !is_replay {
                    deferral.validate()?;
                } else {
                    ensure(valid_id(&deferral.id), "deferred direction id is invalid")?;
                }
                let mut next = deferral.clone();
                if let Some(prev) = self.deferred_directions.get(&next.id) {
                    if next.created_at_ms == 0 {
                        next.created_at_ms = prev.created_at_ms;
                    }
                } else if next.created_at_ms == 0 {
                    next.created_at_ms = entry.timestamp_ms;
                }
                if next.updated_at_ms == 0 {
                    next.updated_at_ms = entry.timestamp_ms;
                }
                self.deferred_directions.insert(next.id.clone(), next);
            }

            Event::AnomalyLeadRecorded { lead } => {
                if !is_replay {
                    lead.validate()?;
                    for h in &lead.evidence_artifact_hashes {
                        ensure(
                            self.artifacts.contains_key(h)
                                || self.resolve_observation_by_artifact(h).is_some(),
                            format!("anomaly_lead cites unregistered artifact '{h}'"),
                        )?;
                    }
                } else {
                    ensure(valid_id(&lead.id), "anomaly lead id is invalid")?;
                }
                self.upsert_anomaly_lead(lead.clone(), entry.revision);
            }

            Event::DomainFixturesUpdated {
                fixtures,
                internal_candidates,
                anonymous_public_callsites,
            } => {
                if !is_replay {
                    ensure(
                        fixtures.len() <= 256
                            && internal_candidates.len() <= 64
                            && anonymous_public_callsites.len() <= 256,
                        "domain_fixtures_updated exceeds per-event bounds",
                    )?;
                    for f in fixtures {
                        f.validate()?;
                    }
                }
                let prev_roles = self.known_auth_roles_count();
                for f in fixtures {
                    self.fixture_bag.upsert_fixture(f.clone());
                }
                if prev_roles < 2 && self.known_auth_roles_count() >= 2 {
                    self.refresh_current_epoch_required_axes();
                }
                for cand in internal_candidates {
                    let trimmed = cand.trim();
                    if !trimmed.is_empty()
                        && trimmed.len() <= 512
                        && self.fixture_bag.internal_target_candidates.len() < 64
                    {
                        self.fixture_bag
                            .internal_target_candidates
                            .insert(trimmed.to_string());
                    }
                }
                for path in anonymous_public_callsites {
                    let trimmed = path.trim();
                    if trimmed.len() <= 512 {
                        self.fixture_bag.record_js_callsite(trimmed, false);
                    }
                }
            }

            Event::BlockedEdgeUpserted { edge } => {
                if !is_replay {
                    edge.validate()?;
                } else {
                    ensure(
                        !edge.surface_key.trim().is_empty(),
                        "blocked_edge surface_key is required",
                    )?;
                }
                let key = edge.surface_key.trim().to_string();
                if self.blocked_edges.contains_key(&key) || self.blocked_edges.len() < 1024 {
                    let mut stored = edge.clone();
                    stored.surface_key = key.clone();
                    stored = self.canonicalize_ban_blocked_edge(stored);
                    self.blocked_edges.insert(key, stored);
                }
            }

            Event::OperationAxesEvaluated {
                operation,
                axes,
                evidence_hashes,
            } => {
                self.apply_single_operation_axes(
                    entry.revision,
                    operation,
                    axes,
                    evidence_hashes,
                    is_replay,
                )?;
            }

            Event::PendingChatHoldUpserted { hold } => {
                ensure(
                    matches!(
                        entry.actor,
                        ActorRole::Operator | ActorRole::Lead | ActorRole::Runtime
                    ),
                    "only Operator, Lead, or Runtime may record PendingChatHoldUpserted",
                )?;
                let mut norm_hold = normalize_pending_chat_hold(hold.clone());
                if !is_replay {
                    validate_single_pending_chat_hold(&norm_hold)?;
                } else if !valid_id(&norm_hold.id) {
                    norm_hold.active = false;
                }
                if valid_id(&norm_hold.id) {
                    let covered_by_active_deny = self.policy.deny_rules.iter().any(|r| {
                        if !r.active {
                            return false;
                        }
                        let r_pat = normalize_rule_path(&r.path_pattern);
                        let host_covers = match (&r.host, &norm_hold.host) {
                            (None, _) => true,
                            (Some(rh), Some(hh)) => host_matches_domain_rule(hh, rh) || rh == hh,
                            (Some(_), None) => false,
                        };
                        host_covers && path_pattern_matches(&r_pat, &norm_hold.path_pattern)
                    });
                    let newer_lifted_deny = self.policy.deny_rules.iter().any(|r| {
                        !r.active
                            && r.host == norm_hold.host
                            && normalize_rule_path(&r.path_pattern) == norm_hold.path_pattern
                            && r.created_at_ms >= norm_hold.created_at_ms
                    });
                    let newer_released_hold = self.policy.pending_chat_holds.iter().any(|h| {
                        !h.active
                            && h.host == norm_hold.host
                            && normalize_rule_path(&h.path_pattern) == norm_hold.path_pattern
                            && h.created_at_ms >= norm_hold.created_at_ms
                    });
                    if !covered_by_active_deny && !newer_lifted_deny && !newer_released_hold {
                        let hold_host = norm_hold.host.clone();
                        let hold_pat = norm_hold.path_pattern.clone();
                        let hold_label = norm_hold.label.clone();
                        let hold_reason = norm_hold.reason.clone();
                        let is_active = norm_hold.active;
                        if let Some(existing) =
                            self.policy.pending_chat_holds.iter_mut().find(|h| {
                                h.id == norm_hold.id
                                    || (h.host == norm_hold.host
                                        && normalize_rule_path(&h.path_pattern)
                                            == norm_hold.path_pattern)
                            })
                        {
                            *existing = norm_hold;
                        } else if self.policy.pending_chat_holds.len() < 128 {
                            self.policy.pending_chat_holds.push(norm_hold);
                        }
                        if is_active {
                            let reason_msg =
                                format!("Pending Operator Chat Hold `{hold_label}`: {hold_reason}");
                            for intent in self.intents.values_mut() {
                                if intent.status == IntentStatus::Open
                                    && intent_matches_host_and_path_pattern(
                                        intent,
                                        hold_host.as_deref(),
                                        &hold_pat,
                                    )
                                {
                                    intent.status = IntentStatus::HoldDeferred;
                                    intent.deferred_by_focus = false;
                                    intent.hold_reason = Some(reason_msg.clone());
                                    intent.claimed_by = None;
                                    intent.lease_expires_at_ms = None;
                                    intent.updated_at_revision = entry.revision;
                                }
                            }
                        }
                    }
                }
            }

            Event::PendingChatHoldConfirmed {
                hold_id,
                rule,
                reason,
            } => {
                ensure(
                    matches!(entry.actor, ActorRole::Operator | ActorRole::Lead),
                    "only Operator or Lead may confirm a PendingChatHold",
                )?;
                let mut norm_rule = normalize_deny_rule(rule.clone());
                norm_rule.active = true;
                if !is_replay {
                    ensure(valid_id(hold_id), "pending chat hold_id is invalid")?;
                    ensure(valid_text(reason, MAX_SUMMARY_BYTES), "reason is required")?;
                    validate_single_deny_rule(&norm_rule)?;
                    if is_broad_root_ban_prefix(&norm_rule.path_pattern) {
                        ensure(
                            entry.actor == ActorRole::Operator,
                            "broad root prefix ban requires explicit Operator confirmation",
                        )?;
                    }
                }
                for h in &mut self.policy.pending_chat_holds {
                    if h.id == *hold_id
                        || (h.host == norm_rule.host
                            && normalize_rule_path(&h.path_pattern) == norm_rule.path_pattern)
                    {
                        h.active = false;
                    }
                }
                if valid_id(&norm_rule.id) {
                    let rule_host = norm_rule.host.clone();
                    let rule_pat = norm_rule.path_pattern.clone();
                    let rule_label = norm_rule.label.clone();
                    if let Some(existing) = self.policy.deny_rules.iter_mut().find(|r| {
                        r.id == norm_rule.id
                            || (r.host == norm_rule.host
                                && normalize_rule_path(&r.path_pattern) == norm_rule.path_pattern)
                    }) {
                        *existing = norm_rule;
                    } else if self.policy.deny_rules.len() < 128 {
                        self.policy.deny_rules.push(norm_rule);
                    }
                    let prune_msg = format!("Operator Endpoint Ban `{rule_label}`: {reason}");
                    let mut ban_pruned_ids: Vec<String> = Vec::new();
                    for intent in self.intents.values_mut() {
                        if matches!(
                            intent.status,
                            IntentStatus::Open | IntentStatus::HoldDeferred
                        ) && intent_matches_host_and_path_pattern(
                            intent,
                            rule_host.as_deref(),
                            &rule_pat,
                        ) {
                            intent.status = IntentStatus::Pruned;
                            intent.prune_reason = Some(prune_msg.clone());
                            intent.hold_reason = None;
                            intent.deferred_by_focus = false;
                            intent.claimed_by = None;
                            intent.lease_expires_at_ms = None;
                            intent.updated_at_revision = entry.revision;
                            ban_pruned_ids.push(intent.id.clone());
                        }
                    }
                    for pid in ban_pruned_ids {
                        self.sync_anomaly_leads_for_intent_transition(&pid);
                    }
                }
            }

            Event::PendingChatHoldReleased {
                path_pattern,
                host,
                msg_blake3,
                checked_at_revision: _,
                tier,
                confidence,
            } => {
                ensure(
                    matches!(
                        entry.actor,
                        ActorRole::Operator | ActorRole::Lead | ActorRole::Runtime
                    ),
                    "only Operator, Lead, or Runtime may release a PendingChatHold",
                )?;
                if !is_replay {
                    ensure(
                        !path_pattern.trim().is_empty() && path_pattern.len() <= 256,
                        "pending_chat_hold_released path_pattern is invalid",
                    )?;
                    ensure(
                        msg_blake3.len() <= 128 && tier.len() <= 64 && confidence.len() <= 64,
                        "pending_chat_hold_released metadata exceeds bounds",
                    )?;
                }
                let norm_pat = normalize_rule_path(path_pattern);
                let norm_host = host
                    .as_deref()
                    .map(normalize_rule_host)
                    .filter(|h| !h.is_empty());
                let norm_msg_hash = msg_blake3.trim().to_ascii_lowercase();

                // Check 1: strict idempotent No-op if already confirmed into an active DenyRule
                // or no active PendingChatHold matches `(norm_host, norm_pat)`.
                let already_banned = self.policy.deny_rules.iter().any(|r| {
                    r.active
                        && r.host == norm_host
                        && normalize_rule_path(&r.path_pattern) == norm_pat
                });
                let matched_hold = self
                    .policy
                    .pending_chat_holds
                    .iter()
                    .find(|h| {
                        h.active
                            && h.host == norm_host
                            && normalize_rule_path(&h.path_pattern) == norm_pat
                    })
                    .cloned();

                if !already_banned && let Some(hold_snap) = matched_hold {
                    // Check 2 (C2 TOCTOU Guard): live Runtime auto-release must re-verify
                    // message hash, single-path cardinality, non-broad prefix, and zero active
                    // write/exploit intents targeting `(norm_host, norm_pat)`.
                    let runtime_toctou_ok = if !is_replay && entry.actor == ActorRole::Runtime {
                        let has_write_intent = self.intents.values().any(|i| {
                            matches!(
                                i.status,
                                IntentStatus::Open
                                    | IntentStatus::Claimed
                                    | IntentStatus::HoldDeferred
                            ) && intent_matches_host_and_path_pattern(
                                i,
                                norm_host.as_deref(),
                                &norm_pat,
                            ) && is_write_or_exploit_intent(i)
                        });
                        hold_snap
                            .msg_blake3
                            .trim()
                            .eq_ignore_ascii_case(&norm_msg_hash)
                            && hold_snap.msg_path_count == 1
                            && !hold_snap.is_broad_root_prefix
                            && !is_broad_root_ban_prefix(&norm_pat)
                            && !has_write_intent
                    } else {
                        true
                    };

                    if runtime_toctou_ok {
                        for h in &mut self.policy.pending_chat_holds {
                            if h.active
                                && h.host == norm_host
                                && normalize_rule_path(&h.path_pattern) == norm_pat
                            {
                                h.active = false;
                            }
                        }
                        let reopen_ids: Vec<String> = self
                            .intents
                            .values()
                            .filter(|i| {
                                i.status == IntentStatus::HoldDeferred
                                    && !i.deferred_by_focus
                                    && intent_matches_host_and_path_pattern(
                                        i,
                                        norm_host.as_deref(),
                                        &norm_pat,
                                    )
                                    && !self.is_intent_out_of_focus(i)
                                    && !self.is_intent_target_denied_by_policy(i)
                            })
                            .map(|i| i.id.clone())
                            .collect();
                        for id in reopen_ids {
                            if let Some(intent) = self.intents.get_mut(&id) {
                                intent.status = IntentStatus::Open;
                                intent.hold_reason = None;
                                intent.updated_at_revision = entry.revision;
                            }
                        }
                    }
                }
            }

            Event::OriginEnvelopeCalibrated {
                origin,
                business_code,
                verdict,
                source,
                evidence_hashes,
            } => {
                let norm_origin = match normalize_web_origin_url(origin) {
                    Some(o) => o,
                    None if is_replay => origin.trim().to_string(),
                    None => {
                        return Err(Error::Denied(
                            "origin_envelope_calibrated requires a valid bare http(s) origin"
                                .into(),
                        ));
                    }
                };
                let code = business_code.trim();
                if !is_replay {
                    ensure(
                        !code.is_empty() && code.len() <= 64,
                        "origin_envelope_calibrated business_code must be 1..=64 bytes",
                    )?;
                    ensure(
                        *verdict != EnvelopeVerdict::Ambiguous,
                        "origin_envelope_calibrated verdict must be BusinessSuccess or BusinessDenied",
                    )?;
                    if *source == CalibrationSource::System1Advisory
                        && *verdict == EnvelopeVerdict::BusinessDenied
                    {
                        return Err(Error::Denied(
                            "System1Advisory is physically forbidden from calibrating a business_code to BusinessDenied"
                                .into(),
                        ));
                    }
                }
                for h in evidence_hashes {
                    ensure(
                        valid_hash(h),
                        "origin_envelope_calibrated evidence_hash is malformed",
                    )?;
                    if !is_replay {
                        ensure(
                            self.artifacts.contains_key(h)
                                || self.resolve_observation_by_artifact(h).is_some(),
                            format!("origin_envelope_calibrated cites unregistered artifact '{h}'"),
                        )?;
                    }
                }
                let blocked_system1_deny = *source == CalibrationSource::System1Advisory
                    && *verdict == EnvelopeVerdict::BusinessDenied;
                let mut added_deny = false;
                if !code.is_empty() && code.len() <= 64 && !blocked_system1_deny {
                    let cal = self
                        .origin_envelope_calibrations
                        .entry(norm_origin.clone())
                        .or_default();
                    match verdict {
                        EnvelopeVerdict::BusinessDenied => {
                            if cal.denied_codes.len() < 128 {
                                cal.denied_codes.insert(code.to_string());
                                added_deny = true;
                            }
                            if cal.success_codes.get(code)
                                == Some(&CalibrationSource::System1Advisory)
                            {
                                cal.success_codes.remove(code);
                            }
                        }
                        EnvelopeVerdict::BusinessSuccess => {
                            if !cal.denied_codes.contains(code)
                                && (cal.success_codes.contains_key(code)
                                    || cal.success_codes.len() < 128)
                            {
                                if *source == CalibrationSource::System1Advisory {
                                    cal.success_codes
                                        .entry(code.to_string())
                                        .or_insert(CalibrationSource::System1Advisory);
                                } else {
                                    cal.success_codes.insert(code.to_string(), *source);
                                }
                                added_deny = true;
                            }
                        }
                        EnvelopeVerdict::Ambiguous => {}
                    }
                }
                if added_deny {
                    self.refresh_origin_penetration_roles_2xx(&norm_origin);
                }
            }

            Event::AttemptStarted { attempt } => {
                attempt.validate()?;
                if !is_replay {
                    let known_target = self.intents.contains_key(&attempt.intent_id)
                        || (attempt.actor == ActorRole::Verifier
                            && attempt
                                .intent_id
                                .strip_prefix("verify:")
                                .is_some_and(|raw_fid| self.has_verifiable_finding_key(raw_fid)));
                    ensure(
                        known_target,
                        format!("attempt references unknown intent '{}'", attempt.intent_id),
                    )?;
                    ensure(
                        !self.attempts.contains_key(&attempt.id),
                        format!("attempt '{}' already exists", attempt.id),
                    )?;
                    if let Some(ref ph) = attempt.prompt_snapshot_hash {
                        ensure(
                            self.artifacts.contains_key(ph),
                            format!("attempt cites unregistered prompt_snapshot_hash '{ph}'"),
                        )?;
                    }
                    if let Some(ref th) = attempt.tool_snapshot_hash {
                        ensure(
                            self.artifacts.contains_key(th),
                            format!("attempt cites unregistered tool_snapshot_hash '{th}'"),
                        )?;
                    }
                }
                let mut stored = attempt.clone();
                if stored.started_at_ms == 0 {
                    stored.started_at_ms = entry.timestamp_ms;
                }
                stored.attribution_confidence = AttributionConfidence::Exact;
                stored.updated_at_revision = entry.revision;
                let by_int = self
                    .attempts_by_intent
                    .entry(stored.intent_id.clone())
                    .or_default();
                if !by_int.contains(&stored.id) {
                    by_int.push(stored.id.clone());
                }
                if let Some(intent) = self.intents.get_mut(&stored.intent_id)
                    && intent.status == IntentStatus::Claimed
                    && intent.claimed_by.as_deref() == Some(stored.worker_id.as_str())
                    && !stored.status.is_terminal()
                {
                    intent.active_attempt_id = Some(stored.id.clone());
                    intent.updated_at_revision = entry.revision;
                }
                self.attempts.insert(stored.id.clone(), stored);
            }

            Event::AttemptFinished {
                attempt_id,
                outcome,
                usage,
                tool_call_count,
                capsule_hash,
            } => {
                ensure(valid_id(attempt_id), "attempt_id is invalid")?;
                if let Some(ch) = capsule_hash {
                    ensure(valid_hash(ch), "attempt capsule_hash is malformed")?;
                    if !is_replay {
                        ensure(
                            self.artifacts.contains_key(ch),
                            format!("attempt_finished cites unregistered capsule_hash '{ch}'"),
                        )?;
                    }
                }
                if !is_replay {
                    ensure(
                        self.attempts.contains_key(attempt_id),
                        format!("unknown attempt '{attempt_id}'"),
                    )?;
                }
                let mut clear_intent_id: Option<String> = None;
                if let Some(att) = self.attempts.get_mut(attempt_id) {
                    if !att.status.is_terminal() {
                        att.outcome = Some(*outcome);
                        att.status = outcome.to_terminal_status();
                        att.tokens_used = *usage;
                        att.tool_call_count = *tool_call_count;
                    } else if att.status != crate::attempt::AttemptStatus::OutcomeUnknown {
                        if att.tokens_used.total_tokens == 0 && usage.total_tokens > 0 {
                            att.tokens_used = *usage;
                        }
                        if att.tool_call_count == 0 && *tool_call_count > 0 {
                            att.tool_call_count = *tool_call_count;
                        }
                    }
                    if capsule_hash.is_some() {
                        att.lineage_capsule_hash = capsule_hash.clone();
                    }
                    if att.finished_at_ms.is_none() {
                        att.finished_at_ms = Some(entry.timestamp_ms);
                    }
                    att.updated_at_revision = entry.revision;
                    clear_intent_id = Some(att.intent_id.clone());
                }
                if let Some(iid) = clear_intent_id
                    && let Some(intent) = self.intents.get_mut(&iid)
                {
                    if intent.active_attempt_id.as_deref() == Some(attempt_id.as_str()) {
                        intent.active_attempt_id = None;
                    }
                    if let Some(ch) = capsule_hash {
                        intent.lineage_capsule_hash = Some(ch.clone());
                    }
                }
            }

            Event::EvidenceLinked { links } => {
                ensure(
                    !links.is_empty() && links.len() <= 256,
                    "evidence_linked requires between 1 and 256 links",
                )?;
                self.apply_evidence_links_batch(links, is_replay)?;
            }

            Event::AttemptSettlementCommitted { commit } => {
                ensure(
                    valid_id(&commit.attempt_id),
                    "settlement attempt_id is invalid",
                )?;
                ensure(
                    valid_id(&commit.intent_id),
                    "settlement intent_id is invalid",
                )?;
                ensure(
                    valid_id(&commit.lease_owner),
                    "settlement lease_owner is invalid",
                )?;
                ensure(
                    commit.intent_after.id == commit.intent_id,
                    "settlement intent_after.id must match commit.intent_id",
                )?;
                if let Some(ref ch) = commit.capsule_hash {
                    ensure(valid_hash(ch), "settlement capsule_hash is malformed")?;
                    if !is_replay {
                        ensure(
                            self.artifacts.contains_key(ch),
                            format!("settlement cites unregistered capsule_hash '{ch}'"),
                        )?;
                    }
                }

                // 1. Validate lease & attempt fencing FIRST before touching any state!
                if !is_replay {
                    let cur_intent = self.intents.get(&commit.intent_id).ok_or_else(|| {
                        Error::Denied(format!(
                            "attempt settlement references unknown intent '{}'",
                            commit.intent_id
                        ))
                    })?;
                    let is_privileged_non_claimed = cur_intent.status != IntentStatus::Claimed
                        && matches!(entry.actor, ActorRole::Lead | ActorRole::Operator);
                    let is_claimed_by_lease_owner = cur_intent.status == IntentStatus::Claimed
                        && cur_intent.claimed_by.as_deref() == Some(commit.lease_owner.as_str());
                    ensure(
                        is_claimed_by_lease_owner || is_privileged_non_claimed,
                        format!(
                            "fenced out: intent '{}' (status={:?}, claimed_by={:?}) is no longer owned by lease_owner '{}'",
                            commit.intent_id,
                            cur_intent.status,
                            cur_intent.claimed_by,
                            commit.lease_owner
                        ),
                    )?;
                    if entry.actor == ActorRole::Worker {
                        ensure(
                            entry.actor_id == commit.lease_owner,
                            format!(
                                "fenced out: worker actor_id '{}' does not match commit.lease_owner '{}'",
                                entry.actor_id, commit.lease_owner
                            ),
                        )?;
                    }
                    if let Some(ref active_aid) = cur_intent.active_attempt_id
                        && active_aid != &commit.attempt_id
                        && !matches!(entry.actor, ActorRole::Operator)
                    {
                        return Err(Error::Denied(format!(
                            "fenced out: intent '{}' active_attempt_id '{}' supersedes attempt '{}'",
                            commit.intent_id, active_aid, commit.attempt_id
                        )));
                    }
                    if let Some(existing_att) = self.attempts.get(&commit.attempt_id) {
                        ensure(
                            existing_att.intent_id == commit.intent_id
                                && existing_att.worker_id == commit.lease_owner,
                            format!(
                                "fenced out: attempt '{}' belongs to (intent='{}', worker='{}'), not ('{}', '{}')",
                                commit.attempt_id,
                                existing_att.intent_id,
                                existing_att.worker_id,
                                commit.intent_id,
                                commit.lease_owner
                            ),
                        )?;
                    }
                }

                // 2. Execute all bundled updates atomically on a staging clone so any validation
                //    failure anywhere in the bundle produces ZERO partial mutations on `self`!
                let mut stage = self.clone();
                if !commit.evidence_links.is_empty() {
                    ensure(
                        commit.evidence_links.len() <= 256,
                        "settlement evidence_links exceeds 256 limit",
                    )?;
                    stage.apply_evidence_links_batch(&commit.evidence_links, is_replay)?;
                }
                ensure(
                    commit.risk_coverage.len() <= 128
                        && commit.axes_evaluated.len() <= 128
                        && commit.dead_ends.len() <= 64
                        && commit.gaps.len() <= 64
                        && commit.deferred_directions.len() <= 32
                        && commit.blocked_edges.len() <= 64
                        && commit.anomaly_leads.len() <= 64
                        && commit.recon_notes.len()
                            <= crate::recon_memory::MAX_RECON_NOTES_BATCH_LEN,
                    "settlement bundle exceeds per-commit collection bounds",
                )?;
                for cov in &commit.risk_coverage {
                    stage.apply_single_risk_coverage(entry, cov, is_replay)?;
                }
                for (op_key, axes, ev_hashes) in &commit.axes_evaluated {
                    stage.apply_single_operation_axes(
                        entry.revision,
                        op_key,
                        axes,
                        ev_hashes,
                        is_replay,
                    )?;
                }
                for dead_end in &commit.dead_ends {
                    if !is_replay {
                        dead_end.validate()?;
                    } else {
                        ensure(
                            !dead_end.fingerprint.trim().is_empty(),
                            "dead_end fingerprint is required",
                        )?;
                    }
                    let mut stored = dead_end.clone();
                    stored.recorded_at_revision = entry.revision;
                    stage.dead_ends.insert(stored.fingerprint.clone(), stored);
                }
                for gap in &commit.gaps {
                    if !is_replay {
                        gap.validate()?;
                    } else {
                        ensure(valid_id(&gap.id), "gap id is invalid")?;
                    }
                    let mut stored = gap.clone();
                    stored.updated_at_revision = entry.revision;
                    stage.gaps.insert(stored.id.clone(), stored);
                }
                for deferral in &commit.deferred_directions {
                    if !is_replay {
                        deferral.validate()?;
                    } else {
                        ensure(valid_id(&deferral.id), "deferred direction id is invalid")?;
                    }
                    let mut next = deferral.clone();
                    if let Some(prev) = stage.deferred_directions.get(&next.id) {
                        if next.created_at_ms == 0 {
                            next.created_at_ms = prev.created_at_ms;
                        }
                    } else if next.created_at_ms == 0 {
                        next.created_at_ms = entry.timestamp_ms;
                    }
                    if next.updated_at_ms == 0 {
                        next.updated_at_ms = entry.timestamp_ms;
                    }
                    stage.deferred_directions.insert(next.id.clone(), next);
                }
                for edge in &commit.blocked_edges {
                    if !is_replay {
                        edge.validate()?;
                    } else {
                        ensure(
                            !edge.surface_key.trim().is_empty(),
                            "blocked_edge surface_key is required",
                        )?;
                    }
                    let key = edge.surface_key.trim().to_string();
                    if stage.blocked_edges.contains_key(&key) || stage.blocked_edges.len() < 1024 {
                        let mut stored = edge.clone();
                        stored.surface_key = key.clone();
                        stored = stage.canonicalize_ban_blocked_edge(stored);
                        stage.blocked_edges.insert(key, stored);
                    }
                }
                for lead in &commit.anomaly_leads {
                    if !is_replay {
                        lead.validate()?;
                        for h in &lead.evidence_artifact_hashes {
                            ensure(
                                stage.artifacts.contains_key(h)
                                    || stage.resolve_observation_by_artifact(h).is_some(),
                                format!("anomaly_lead cites unregistered artifact '{h}'"),
                            )?;
                        }
                    } else {
                        ensure(valid_id(&lead.id), "anomaly lead id is invalid")?;
                    }
                    stage.upsert_anomaly_lead(lead.clone(), entry.revision);
                }
                for note in &commit.recon_notes {
                    stage.apply_single_cognition_note(entry, note, is_replay)?;
                }

                let mut intent_next = commit.intent_after.clone();
                intent_next.active_attempt_id = None;
                if let Some(ref ch) = commit.capsule_hash {
                    intent_next.lineage_capsule_hash = Some(ch.clone());
                }
                stage.apply_intent_upserted_core(entry, &intent_next, is_replay, raw_line)?;

                let terminal_status = commit.attempt_outcome.to_terminal_status();
                if let Some(att) = stage.attempts.get_mut(&commit.attempt_id) {
                    att.outcome = Some(commit.attempt_outcome);
                    att.status = terminal_status;
                    att.tokens_used = commit.usage;
                    att.tool_call_count = commit.tool_call_count;
                    if commit.capsule_hash.is_some() {
                        att.lineage_capsule_hash = commit.capsule_hash.clone();
                    }
                    att.finished_at_ms = Some(entry.timestamp_ms);
                    att.updated_at_revision = entry.revision;
                } else {
                    let synthesized = Attempt {
                        id: commit.attempt_id.clone(),
                        intent_id: commit.intent_id.clone(),
                        hypothesis_id: intent_next.hypothesis_id.clone(),
                        parent_attempt_id: None,
                        worker_id: commit.lease_owner.clone(),
                        actor: entry.actor,
                        model_route: String::new(),
                        provider_id: None,
                        prompt_snapshot_hash: None,
                        tool_snapshot_hash: None,
                        started_at_ms: entry.timestamp_ms,
                        finished_at_ms: Some(entry.timestamp_ms),
                        status: terminal_status,
                        turn_budget: 0,
                        token_budget: None,
                        tokens_used: commit.usage,
                        tool_call_count: commit.tool_call_count,
                        lineage_capsule_hash: commit.capsule_hash.clone(),
                        outcome: Some(commit.attempt_outcome),
                        mounted_card_ids: BTreeSet::new(),
                        explicitly_cited_card_ids: BTreeSet::new(),
                        attribution_confidence: AttributionConfidence::Inferred,
                        updated_at_revision: entry.revision,
                    };
                    let by_int = stage
                        .attempts_by_intent
                        .entry(commit.intent_id.clone())
                        .or_default();
                    if !by_int.contains(&commit.attempt_id) {
                        by_int.push(commit.attempt_id.clone());
                    }
                    stage
                        .attempts
                        .insert(commit.attempt_id.clone(), synthesized);
                }

                *self = stage;
            }

            Event::OobCanaryRegistered { canary } => {
                canary.validate()?;
                if !is_replay {
                    if let Some(ref dh) = canary.delivery_artifact_hash {
                        ensure(
                            self.artifacts.contains_key(dh),
                            format!(
                                "oob_canary_registered cites unregistered delivery_artifact_hash '{dh}'"
                            ),
                        )?;
                    }
                    if let Some(ref eid) = canary.execution_id {
                        ensure(
                            self.executions.contains_key(eid),
                            format!("oob_canary_registered cites unknown execution_id '{eid}'"),
                        )?;
                    }
                    if !self.oob_canaries.contains_key(&canary.token) {
                        ensure(
                            self.oob_canaries.len() < 2048,
                            "Case oob_canaries limit (2048) reached",
                        )?;
                    }
                }
                let mut stored = canary.clone();
                if stored.registered_at_ms == 0 {
                    stored.registered_at_ms = entry.timestamp_ms;
                }
                stored.updated_at_revision = entry.revision;
                if let Some(prev) = self.oob_canaries.get(&stored.token) {
                    if stored.hits.is_empty() && !prev.hits.is_empty() {
                        stored.hits = prev.hits.clone();
                    }
                    if stored.attempt_id.is_none() {
                        stored.attempt_id = prev.attempt_id.clone();
                    }
                    if stored.execution_id.is_none() {
                        stored.execution_id = prev.execution_id.clone();
                    }
                    if stored.delivery_artifact_hash.is_none() {
                        stored.delivery_artifact_hash = prev.delivery_artifact_hash.clone();
                    }
                }
                self.oob_canaries.insert(stored.token.clone(), stored);
            }

            Event::OobCallbackHit { token, hit } => {
                ensure(
                    crate::model::valid_oob_token(token),
                    "oob_callback_hit token is invalid",
                )?;
                hit.validate()?;
                if !is_replay {
                    ensure(
                        entry.actor == ActorRole::Runtime,
                        "only Runtime OOB daemon may record OobCallbackHit",
                    )?;
                    ensure(
                        self.artifacts.contains_key(&hit.callback_artifact_hash),
                        format!(
                            "oob_callback_hit cites unregistered callback_artifact_hash '{}'",
                            hit.callback_artifact_hash
                        ),
                    )?;
                    let canary_check = self.oob_canaries.get(token).ok_or_else(|| {
                        Error::Denied(format!(
                            "oob_callback_hit references unknown OOB canary token '{token}'"
                        ))
                    })?;
                    if let Some(ref dh) = canary_check.delivery_artifact_hash {
                        ensure(
                            self.artifacts.contains_key(dh),
                            format!("oob_callback_hit delivery anchor artifact '{dh}' is missing"),
                        )?;
                    }
                    if let Some(ref eid) = canary_check.execution_id {
                        ensure(
                            self.executions.contains_key(eid),
                            format!("oob_callback_hit delivery execution '{eid}' is missing"),
                        )?;
                    }
                }
                let mut reopen_hyp_id: Option<String> = None;
                if let Some(canary) = self.oob_canaries.get_mut(token) {
                    if !canary.hits.iter().any(|h| h.hit_id == hit.hit_id) && canary.hits.len() < 64
                    {
                        canary.hits.push(hit.clone());
                    }
                    canary.updated_at_revision = entry.revision;
                    reopen_hyp_id = canary.hypothesis_id.clone();
                }
                if let Some(hid) = reopen_hyp_id
                    && let Some(hyp) = self.hypotheses.get_mut(&hid)
                    && matches!(
                        hyp.status,
                        HypothesisStatus::Inconclusive | HypothesisStatus::Parked
                    )
                {
                    hyp.status = HypothesisStatus::Active;
                    hyp.updated_at_revision = entry.revision;
                }
            }

            Event::WirePlanExecuted { execution } => {
                execution.validate()?;
                if !is_replay {
                    for h in execution.all_artifact_hashes() {
                        ensure(
                            self.artifacts.contains_key(&h),
                            format!(
                                "wire_plan_executed '{}' cites unregistered artifact '{}'",
                                execution.id, h
                            ),
                        )?;
                    }
                    for nonce_key in &execution.refreshable_nonce_vars {
                        ensure(
                            !execution.frozen_bindings.contains_key(nonce_key),
                            format!(
                                "wire_plan_executed '{}' violates vault boundary: refreshable nonce/secret '{}' must never be persisted in frozen_bindings",
                                execution.id, nonce_key
                            ),
                        )?;
                    }
                }
                self.parameter_dataflow.observe_wire_plan_execution(
                    execution,
                    self.credential_epoch,
                    entry.revision,
                );
                self.wire_plan_executions
                    .insert(execution.id.clone(), (**execution).clone());
            }

            Event::WirePlanCrystallized {
                plan,
                source_execution_ids,
            } => {
                plan.validate()?;
                if !is_replay {
                    for eid in source_execution_ids {
                        let exec = self.executions.get(eid).ok_or_else(|| {
                            Error::Denied(format!(
                                "wire_plan_crystallized '{}' references unknown source execution '{}'",
                                plan.plan_id, eid
                            ))
                        })?;
                        ensure(
                            exec.endpoint.as_ref().is_some_and(|ep| ep.on_wire),
                            format!(
                                "wire_plan_crystallized '{}' source execution '{}' is not on_wire",
                                plan.plan_id, eid
                            ),
                        )?;
                    }
                }
                self.crystallized_wire_plans
                    .insert(plan.plan_id.clone(), (**plan).clone());
            }

            Event::DifferentialExperimentRecorded { record } => {
                ensure(
                    valid_id(&record.id),
                    "differential_experiment_recorded id is invalid",
                )?;
                record.experiment.validate()?;
                if !is_replay {
                    ensure(
                        self.wire_plan_executions
                            .contains_key(&record.wire_plan_execution_id),
                        format!(
                            "differential_experiment_recorded '{}' references unknown wire_plan_execution_id '{}'",
                            record.id, record.wire_plan_execution_id
                        ),
                    )?;
                    for h in [
                        record.baseline_artifact_hash.as_deref(),
                        record.perturbation_artifact_hash.as_deref(),
                        record.readback_artifact_hash.as_deref(),
                    ]
                    .into_iter()
                    .flatten()
                    {
                        ensure(
                            self.artifacts.contains_key(h),
                            format!(
                                "differential_experiment_recorded '{}' cites unregistered artifact '{h}'",
                                record.id
                            ),
                        )?;
                    }
                }
                // Automatic Dual `EvidenceLink` Indexing (`v4.5` Wave 1B §3.3 & Review §4.3):
                // simultaneously records `OwnerBaseline` + `Supporting` / `Contradicting` links across
                // the primary hypothesis and declared competing hypotheses whenever an attempt_id
                // and executed wire receipts exist.
                if let Some(ref att_id) = record.attempt_id
                    && let Some(wp_exec) = self
                        .wire_plan_executions
                        .get(&record.wire_plan_execution_id)
                        .cloned()
                {
                    let find_exec_id_for_hash = |target_h: &str| -> Option<String> {
                        wp_exec
                            .step_receipts
                            .iter()
                            .chain(wp_exec.readback_receipts.iter())
                            .find(|r| r.artifact_hash.as_deref() == Some(target_h))
                            .and_then(|r| r.execution_id.clone())
                            .or_else(|| {
                                self.executions
                                    .values()
                                    .find(|e| e.artifact_hashes.contains(target_h))
                                    .map(|e| e.id.clone())
                            })
                    };
                    let mut auto_links = Vec::new();
                    if let Some(ref bh) = record.baseline_artifact_hash
                        && let Some(eid) = find_exec_id_for_hash(bh)
                    {
                        auto_links.push(EvidenceLink {
                            attempt_id: att_id.clone(),
                            execution_id: eid,
                            artifact_hash: bh.clone(),
                            relation: EvidenceRelation::OwnerBaseline,
                            subject: EvidenceSubject::Hypothesis {
                                id: record.experiment.hypothesis_id.clone(),
                            },
                            note: Some(format!(
                                "DifferentialExperiment `{}` baseline arm",
                                record.id
                            )),
                        });
                    }
                    let primary_ev_hash = record
                        .readback_artifact_hash
                        .as_ref()
                        .or(record.perturbation_artifact_hash.as_ref())
                        .or(record.baseline_artifact_hash.as_ref());
                    if let Some(ph) = primary_ev_hash
                        && let Some(eid) = find_exec_id_for_hash(ph)
                    {
                        match record.verdict {
                            crate::wire_plan::ExperimentVerdict::SupportsHypothesis => {
                                auto_links.push(EvidenceLink {
                                    attempt_id: att_id.clone(),
                                    execution_id: eid.clone(),
                                    artifact_hash: ph.clone(),
                                    relation: if record.readback_artifact_hash.as_ref() == Some(ph)
                                    {
                                        EvidenceRelation::Readback
                                    } else {
                                        EvidenceRelation::Supporting
                                    },
                                    subject: EvidenceSubject::Hypothesis {
                                        id: record.experiment.hypothesis_id.clone(),
                                    },
                                    note: Some(record.summary.clone()),
                                });
                                for comp_id in &record.experiment.competing_hypothesis_ids {
                                    if valid_id(comp_id) {
                                        auto_links.push(EvidenceLink {
                                            attempt_id: att_id.clone(),
                                            execution_id: eid.clone(),
                                            artifact_hash: ph.clone(),
                                            relation: EvidenceRelation::Contradicting,
                                            subject: EvidenceSubject::Hypothesis {
                                                id: comp_id.clone(),
                                            },
                                            note: Some(format!(
                                                "Disconfirmed by DifferentialExperiment `{}` supporting `{}`",
                                                record.id, record.experiment.hypothesis_id
                                            )),
                                        });
                                    }
                                }
                            }
                            crate::wire_plan::ExperimentVerdict::RefutesHypothesis => {
                                auto_links.push(EvidenceLink {
                                    attempt_id: att_id.clone(),
                                    execution_id: eid.clone(),
                                    artifact_hash: ph.clone(),
                                    relation: EvidenceRelation::Contradicting,
                                    subject: EvidenceSubject::Hypothesis {
                                        id: record.experiment.hypothesis_id.clone(),
                                    },
                                    note: Some(record.summary.clone()),
                                });
                                if record.experiment.competing_hypothesis_ids.len() == 1 {
                                    let comp_id = &record.experiment.competing_hypothesis_ids[0];
                                    if valid_id(comp_id) {
                                        auto_links.push(EvidenceLink {
                                            attempt_id: att_id.clone(),
                                            execution_id: eid,
                                            artifact_hash: ph.clone(),
                                            relation: EvidenceRelation::Supporting,
                                            subject: EvidenceSubject::Hypothesis {
                                                id: comp_id.clone(),
                                            },
                                            note: Some(format!(
                                                "Supported by DifferentialExperiment `{}` refuting `{}`",
                                                record.id, record.experiment.hypothesis_id
                                            )),
                                        });
                                    }
                                }
                            }
                            crate::wire_plan::ExperimentVerdict::Inconclusive => {}
                        }
                    }
                    if !auto_links.is_empty() {
                        self.apply_evidence_links_batch(&auto_links, is_replay)?;
                    }
                }
                self.differential_experiments
                    .insert(record.id.clone(), (**record).clone());
            }

            Event::PendingMicroCriticUpserted { record } => {
                if !is_replay && !valid_id(&record.id) {
                    return Err(Error::Denied(format!(
                        "invalid PendingMicroCritic id '{}'",
                        record.id
                    )));
                }
                self.pending_micro_critics
                    .insert(record.id.clone(), (**record).clone());
            }

            Event::FindingPreflightRecorded {
                finding_id,
                receipt,
            } => {
                if !is_replay {
                    if !self.findings.contains_key(finding_id) {
                        return Err(Error::Denied(format!(
                            "FindingPreflightRecorded references unknown finding '{finding_id}'"
                        )));
                    }
                    if receipt.finding_id != *finding_id {
                        return Err(Error::Denied(
                            "FindingPreflightRecorded receipt finding_id mismatch".into(),
                        ));
                    }
                }
                let list = self
                    .finding_preflight_receipts
                    .entry(finding_id.clone())
                    .or_default();
                if list.len() >= 32 {
                    list.remove(0);
                }
                list.push((**receipt).clone());
            }

            Event::ParameterDataflowObserved {
                execution_id,
                resp_body_keys,
                secret_refs,
            } => {
                for sref in secret_refs {
                    // Enforce Vault secret boundary: fingerprint must be <= 24 hex/prefix chars, NEVER raw secrets.
                    if sref.secret_fingerprint.len() <= 24
                        && !crate::redact::looks_like_inline_auth_token(&sref.secret_fingerprint)
                    {
                        self.parameter_dataflow.upsert_secret_ref(sref.clone());
                    }
                }
                if let Some(obs) = self
                    .executions
                    .get(execution_id)
                    .and_then(|ex| ex.endpoint.clone())
                {
                    let bounded_keys: Vec<String> = resp_body_keys
                        .iter()
                        .filter(|k| !k.trim().is_empty() && k.len() <= 128)
                        .take(64)
                        .cloned()
                        .collect();
                    self.parameter_dataflow.observe_endpoint_exchange(
                        &obs,
                        &bounded_keys,
                        self.credential_epoch,
                        entry.revision,
                    );
                    self.maybe_auto_activate_tier1_workflow_graph(
                        &obs,
                        &bounded_keys,
                        entry.revision,
                    );
                }
            }

            Event::WorkflowStateGraphUpserted { graph } => {
                if !is_replay && !valid_id(&graph.workflow_id) {
                    return Err(Error::Denied(format!(
                        "invalid WorkflowStateGraph id '{}'",
                        graph.workflow_id
                    )));
                }
                let mut stored = (**graph).clone();
                stored.updated_at_revision = entry.revision;
                for cov in stored.seed_default_transition_coverage() {
                    let k = cov.key();
                    if self.workflow_transition_coverage.len()
                        < crate::workflow_state::MAX_WORKFLOW_TRANSITION_COVERAGE_ENTRIES
                    {
                        self.workflow_transition_coverage.entry(k).or_insert(cov);
                    }
                }
                if self.workflow_state_graphs.len()
                    < crate::workflow_state::MAX_WORKFLOW_STATE_GRAPHS
                    || self.workflow_state_graphs.contains_key(&stored.workflow_id)
                {
                    self.workflow_state_graphs
                        .insert(stored.workflow_id.clone(), stored);
                }
            }

            Event::WorkflowTransitionCoverageRecorded { entry: cov } => {
                let mut stored = (**cov).clone();
                stored.updated_at_revision = entry.revision;
                let k = stored.key();
                if self.workflow_transition_coverage.len()
                    < crate::workflow_state::MAX_WORKFLOW_TRANSITION_COVERAGE_ENTRIES
                    || self.workflow_transition_coverage.contains_key(&k)
                {
                    self.workflow_transition_coverage.insert(k, stored);
                }
            }

            Event::CapabilityContractBound {
                primitive_id,
                contract,
            } => {
                use crate::capability::{CapabilityProofKind, CapabilityVerificationStage};
                if !is_replay && !self.primitives.contains_key(primitive_id) {
                    return Err(Error::Denied(format!(
                        "CapabilityContractBound references unknown primitive '{primitive_id}'"
                    )));
                }
                let mut stored = (**contract).clone();
                if !is_replay {
                    if let Some(ref bp) = stored.bypass_proof {
                        self.validate_bypass_proof(bp)?;
                    }
                    if let Some(crate::capability::CapabilityMaterialRef::WireTransform {
                        ref material,
                    }) = stored.material_ref
                    {
                        material.validate()?;
                    }
                }
                let privileged_verifier = matches!(
                    entry.actor,
                    ActorRole::Runtime | ActorRole::Verifier | ActorRole::Operator
                );
                if !privileged_verifier
                    && (stored.bypass_proof.is_some()
                        || stored.proof_kind == Some(CapabilityProofKind::CandidateDifferential))
                {
                    stored.verified = false;
                    stored.verification_stage = Some(CapabilityVerificationStage::Candidate);
                }
                if stored.created_at_revision == 0 {
                    stored.created_at_revision = entry.revision;
                }
                if stored.created_by_actor.is_none() {
                    stored.created_by_actor = Some(entry.actor);
                }
                let stage = stored.effective_stage();
                if stage == CapabilityVerificationStage::Verified && stored.verified {
                    self.capability_consecutive_blocked.remove(primitive_id);
                    if privileged_verifier
                        && let Some(prim) = self.primitives.get_mut(primitive_id)
                        && !prim.invalidated
                    {
                        prim.verified = true;
                    }
                }
                self.capability_contracts
                    .insert(primitive_id.clone(), stored.clone());
                if stage == CapabilityVerificationStage::Revoked {
                    let reason = stored
                        .revoked_reason
                        .clone()
                        .unwrap_or_else(|| "capability contract marked revoked".into());
                    self.revoke_capability_and_cleanup_profile(
                        primitive_id,
                        &reason,
                        entry.revision,
                        entry.timestamp_ms,
                    );
                } else {
                    self.reconcile_typed_capabilities_and_wakeup(
                        entry.revision,
                        entry.timestamp_ms,
                    );
                }
            }

            Event::PrerequisiteSetBound {
                subject_kind,
                subject_id,
                prerequisites,
            } => {
                match subject_kind.trim().to_ascii_lowercase().as_str() {
                    "gap" => {
                        self.gap_prerequisites
                            .insert(subject_id.clone(), prerequisites.clone());
                    }
                    "blocked_edge" | "surface" => {
                        self.surface_prerequisites
                            .insert(subject_id.clone(), prerequisites.clone());
                    }
                    "intent" => {
                        if let Some(it) = self.intents.get_mut(subject_id) {
                            it.prerequisites = prerequisites.clone();
                            it.updated_at_revision = entry.revision;
                        }
                    }
                    other if !is_replay => {
                        return Err(Error::Denied(format!(
                            "unknown PrerequisiteSetBound subject_kind '{other}'"
                        )));
                    }
                    _ => {}
                }
                self.reconcile_typed_capabilities_and_wakeup(entry.revision, entry.timestamp_ms);
            }

            Event::CrossOriginTrustEdgeUpserted { edge_id, edge } => {
                if !is_replay {
                    if !valid_id(edge_id) {
                        return Err(Error::Denied(format!(
                            "invalid CrossOriginTrustEdge id '{edge_id}'"
                        )));
                    }
                    crate::capability::validate_trust_edge_within_case_scope(edge, &self.targets)?;
                }
                self.cross_origin_trust_edges
                    .insert(edge_id.clone(), (**edge).clone());
                self.reconcile_typed_capabilities_and_wakeup(entry.revision, entry.timestamp_ms);
            }

            Event::FindingChainBound {
                finding_id,
                chained_from_finding_ids,
                yields_capability,
            } => {
                if !is_replay {
                    ensure(
                        valid_id(finding_id) && self.findings.contains_key(finding_id),
                        format!("FindingChainBound references unknown finding '{finding_id}'"),
                    )?;
                    for pid in chained_from_finding_ids {
                        ensure(
                            valid_id(pid) && pid != finding_id,
                            format!("FindingChainBound parent finding id '{pid}' is invalid"),
                        )?;
                    }
                    if let Some(yc) = yields_capability {
                        yc.validate()?;
                    }
                }
                if !chained_from_finding_ids.is_empty() {
                    self.finding_chained_from
                        .entry(finding_id.clone())
                        .or_default()
                        .extend(chained_from_finding_ids.iter().cloned());
                }
                if let Some(yc) = yields_capability {
                    self.finding_capability_yields
                        .insert(finding_id.clone(), (**yc).clone());
                }
                if let Some(f_snap) = self.findings.get(finding_id).cloned()
                    && matches!(
                        f_snap.status,
                        FindingStatus::Verified | FindingStatus::Signed
                    )
                {
                    self.auto_promote_verified_finding_to_primitive(
                        &f_snap,
                        entry.revision,
                        entry.timestamp_ms,
                    );
                }
            }

            Event::OriginTransportProfileUpserted { profile } => {
                let mut stored = (**profile).clone();
                if let Some(norm) = normalize_web_origin_url(&stored.origin) {
                    stored.origin = norm;
                }
                if !is_replay {
                    stored.validate()?;
                    ensure(
                        crate::capability::origin_authorized_by_case_targets(
                            &stored.origin,
                            &self.targets,
                        ),
                        format!(
                            "OriginTransportProfile origin '{}' is outside authorized Case targets",
                            stored.origin
                        ),
                    )?;
                    if entry.actor != ActorRole::Operator {
                        let anchor = stored.anchor_artifact_hash.as_deref().ok_or_else(|| {
                            Error::Denied(
                                "non-Operator OriginTransportProfileUpserted requires `anchor_artifact_hash` proving non-blocked wire traffic".into(),
                            )
                        })?;
                        ensure(
                            self.artifacts.contains_key(anchor),
                            format!(
                                "OriginTransportProfile cites unregistered anchor_artifact_hash '{anchor}'"
                            ),
                        )?;
                    }
                }
                stored.updated_at_revision = entry.revision;
                let orig_key = stored.origin.clone();
                let anchor_hash = stored.anchor_artifact_hash.clone();
                let bound_verified = stored.bound_primitive_id.as_deref().is_some_and(|pid| {
                    self.capability_contracts.get(pid).is_some_and(|cc| {
                        cc.is_usable_at(self.credential_epoch, entry.timestamp_ms)
                    })
                });
                let prev_was_blocked = self
                    .origin_perimeter_states
                    .get(&orig_key)
                    .is_some_and(|s| s.is_blocked_or_diagnosing() || s.is_hard_blocked());
                self.origin_transport_profiles
                    .insert(orig_key.clone(), stored);
                if prev_was_blocked {
                    let next_posture = if entry.actor == ActorRole::Operator || bound_verified {
                        crate::model::OriginPerimeterState::VerifiedClear {
                            cleared_at_revision: entry.revision,
                            clear_evidence_hash: anchor_hash,
                        }
                    } else {
                        crate::model::OriginPerimeterState::ProvisionalClear {
                            cleared_at_revision: entry.revision,
                            anchor_artifact_hash: anchor_hash,
                            reason: Some(
                                "origin transport profile updated; awaiting 2 clean reads".into(),
                            ),
                        }
                    };
                    self.origin_perimeter_states
                        .insert(orig_key.clone(), next_posture);
                } else {
                    self.origin_perimeter_states
                        .entry(orig_key.clone())
                        .or_insert(crate::model::OriginPerimeterState::Clear);
                }
                self.origin_recent_block_window.remove(&orig_key);
                self.origin_provisional_clean_reads.remove(&orig_key);
                self.reconcile_typed_capabilities_and_wakeup(entry.revision, entry.timestamp_ms);
            }

            Event::OriginPerimeterStateUpdated { origin, state } => {
                let norm = normalize_web_origin_url(origin)
                    .unwrap_or_else(|| origin.trim().to_ascii_lowercase());
                if !is_replay {
                    ensure(
                        !norm.is_empty(),
                        "OriginPerimeterStateUpdated requires a valid origin",
                    )?;
                }
                if state.is_clear() || state.is_provisional_clear() {
                    self.origin_recent_block_window.remove(&norm);
                }
                if !state.is_provisional_clear() {
                    self.origin_provisional_clean_reads.remove(&norm);
                }
                self.origin_perimeter_states.insert(norm, state.clone());
                self.reconcile_typed_capabilities_and_wakeup(entry.revision, entry.timestamp_ms);
            }

            Event::OperatorActionUpserted { item } => {
                let canonical_dedup =
                    canonicalize_operator_action_dedup_key(&item.kind, &item.dedup_key);
                if !is_replay {
                    item.validate()?;
                    if self
                        .declined_operator_action_dedups
                        .contains_key(&canonical_dedup)
                        && entry.actor != ActorRole::Operator
                    {
                        return Err(Error::Denied(format!(
                            "operator action dedup_key '{canonical_dedup}' was declined by operator; wait for operator to reopen it"
                        )));
                    }
                    for h in &item.evidence_artifact_hashes {
                        ensure(
                            self.artifacts.contains_key(h),
                            format!("operator action cites unregistered artifact '{h}'"),
                        )?;
                    }
                }
                let existing_id = self
                    .operator_action_by_dedup
                    .get(&canonical_dedup)
                    .cloned()
                    .or_else(|| {
                        if self.operator_actions.contains_key(&item.id) {
                            Some(item.id.clone())
                        } else {
                            None
                        }
                    });
                if let Some(id) = existing_id {
                    if let Some(existing) = self.operator_actions.get_mut(&id) {
                        if !is_replay
                            && existing.status == OperatorActionStatus::Declined
                            && entry.actor != ActorRole::Operator
                        {
                            return Err(Error::Denied(format!(
                                "operator action '{id}' was declined by operator"
                            )));
                        }
                        if item.priority.rank() > existing.priority.rank() {
                            existing.priority = item.priority;
                        }
                        existing
                            .blocked_intent_ids
                            .extend(item.blocked_intent_ids.iter().cloned());
                        existing
                            .blocked_goal_ids
                            .extend(item.blocked_goal_ids.iter().cloned());
                        existing
                            .blocked_gap_ids
                            .extend(item.blocked_gap_ids.iter().cloned());
                        existing
                            .evidence_artifact_hashes
                            .extend(item.evidence_artifact_hashes.iter().cloned());
                        let authoritative_rewrite = matches!(
                            entry.actor,
                            ActorRole::Operator | ActorRole::Lead | ActorRole::Strategist
                        ) || existing.status == OperatorActionStatus::Obsolete;
                        if authoritative_rewrite {
                            existing.kind = item.kind.clone();
                            existing.title = item.title.clone();
                            existing.why_blocked = item.why_blocked.clone();
                            existing.expected_unlock_value = item.expected_unlock_value.clone();
                            existing.instructions = item.instructions.clone();
                            existing.verify_spec = item.verify_spec.clone();
                            if existing.status == OperatorActionStatus::Obsolete {
                                existing.status = OperatorActionStatus::Open;
                                existing.close_or_expiry_reason = None;
                            }
                        }
                        existing.dedup_key = canonical_dedup.clone();
                        existing.updated_at_revision = entry.revision;
                        self.operator_action_by_dedup
                            .insert(canonical_dedup, existing.id.clone());
                    }
                } else {
                    if !is_replay {
                        let active_slots = self
                            .operator_actions
                            .values()
                            .filter(|x| x.status.is_active_slot())
                            .count();
                        ensure(
                            active_slots < MAX_ACTIVE_OPERATOR_ACTIONS_PER_CASE,
                            format!(
                                "operator action inbox is full ({active_slots}/{MAX_ACTIVE_OPERATOR_ACTIONS_PER_CASE} active items); consolidate or close obsolete items first"
                            ),
                        )?;
                    }
                    let mut stored = (**item).clone();
                    if stored.id.trim().is_empty() {
                        stored.id = canonical_operator_action_id(&canonical_dedup);
                    }
                    stored.dedup_key = canonical_dedup.clone();
                    stored.status = OperatorActionStatus::Open;
                    stored.submission = None;
                    stored.verification_history.clear();
                    stored.granted_primitive_ids.clear();
                    stored.unparked_intent_ids.clear();
                    stored.close_or_expiry_reason = None;
                    if stored.created_by.trim().is_empty() {
                        stored.created_by = entry.actor_id.clone();
                    }
                    stored.created_at_revision = entry.revision;
                    stored.updated_at_revision = entry.revision;
                    let id = stored.id.clone();
                    self.operator_actions.insert(id.clone(), stored);
                    self.operator_action_by_dedup.insert(canonical_dedup, id);
                }
            }

            Event::OperatorActionSubmitted {
                action_id,
                submission,
            } => {
                if !is_replay {
                    ensure(
                        entry.actor == ActorRole::Operator,
                        "only the Operator may submit an OperatorActionItem",
                    )?;
                    submission.validate()?;
                    let existing = self.operator_actions.get(action_id).ok_or_else(|| {
                        Error::Denied(format!("unknown operator action '{action_id}'"))
                    })?;
                    ensure(
                        !matches!(
                            existing.status,
                            OperatorActionStatus::Declined | OperatorActionStatus::Obsolete
                        ),
                        format!(
                            "operator action '{action_id}' is {:?}; reopen before submitting",
                            existing.status
                        ),
                    )?;
                }
                let mut blocked_intents: BTreeSet<String> = BTreeSet::new();
                if let Some(item) = self.operator_actions.get_mut(action_id) {
                    item.submission = Some((**submission).clone());
                    item.status = OperatorActionStatus::Submitted;
                    item.close_or_expiry_reason = None;
                    item.updated_at_revision = entry.revision;
                    blocked_intents = item.blocked_intent_ids.clone();
                }
                if submission.upgraded_to_greybox {
                    for iid in &blocked_intents {
                        if let Some(intent) = self.intents.get_mut(iid)
                            && intent.surface_profile == SurfaceProfile::WhiteboxCode
                        {
                            intent.surface_profile = SurfaceProfile::HttpCore;
                            intent.updated_at_revision = entry.revision;
                        }
                    }
                }
            }

            Event::OperatorActionVerifyStarted {
                action_id,
                started_at_ms: _,
            } => {
                if !is_replay {
                    ensure(
                        self.operator_actions.contains_key(action_id),
                        format!("unknown operator action '{action_id}'"),
                    )?;
                }
                if let Some(item) = self.operator_actions.get_mut(action_id) {
                    item.status = OperatorActionStatus::Verifying;
                    item.updated_at_revision = entry.revision;
                }
            }

            Event::OperatorActionVerifyResult {
                action_id,
                passed,
                summary,
                artifact_hashes,
                produced_primitive_ids,
                verified_at_ms,
            } => {
                if !is_replay {
                    ensure(
                        self.operator_actions.contains_key(action_id),
                        format!("unknown operator action '{action_id}'"),
                    )?;
                    ensure(
                        valid_text(summary, MAX_SUMMARY_BYTES),
                        "operator action verify summary is invalid",
                    )?;
                    for h in artifact_hashes {
                        ensure(valid_hash(h), "verify artifact hash is malformed")?;
                        ensure(
                            self.artifacts.contains_key(h),
                            format!("verify cites unregistered artifact '{h}'"),
                        )?;
                    }
                }
                let mut blocked_intents: BTreeSet<String> = BTreeSet::new();
                let mut blocked_gaps: BTreeSet<String> = BTreeSet::new();
                if let Some(item) = self.operator_actions.get_mut(action_id) {
                    item.verification_history
                        .push(OperatorActionVerificationAttempt {
                            verified_at_ms: *verified_at_ms,
                            passed: *passed,
                            summary: clip_utf8_state(summary, MAX_SUMMARY_BYTES),
                            artifact_hashes: artifact_hashes.clone(),
                            produced_primitive_ids: produced_primitive_ids.clone(),
                        });
                    if item.verification_history.len() > MAX_OPERATOR_ACTION_VERIFY_HISTORY {
                        let excess =
                            item.verification_history.len() - MAX_OPERATOR_ACTION_VERIFY_HISTORY;
                        item.verification_history.drain(..excess);
                    }
                    item.granted_primitive_ids
                        .extend(produced_primitive_ids.iter().cloned());
                    if *passed {
                        item.status = OperatorActionStatus::Verified;
                        item.close_or_expiry_reason = None;
                    } else {
                        item.status = OperatorActionStatus::NeedsRetry;
                        item.close_or_expiry_reason =
                            Some(clip_utf8_state(summary, MAX_SUMMARY_BYTES));
                    }
                    item.updated_at_revision = entry.revision;
                    blocked_intents = item.blocked_intent_ids.clone();
                    blocked_gaps = item.blocked_gap_ids.clone();
                }
                if *passed {
                    // Track parked blocked intents before and after typed capability reconciliation
                    // so every unparked intent is recorded on the card's `unparked_intent_ids`.
                    let previously_parked: BTreeSet<String> = blocked_intents
                        .iter()
                        .filter(|iid| {
                            self.intents
                                .get(*iid)
                                .is_some_and(|i| i.status == IntentStatus::Parked)
                        })
                        .cloned()
                        .collect();
                    self.reconcile_typed_capabilities_and_wakeup(
                        entry.revision,
                        entry.timestamp_ms,
                    );
                    let mut newly_unparked: BTreeSet<String> = BTreeSet::new();
                    for iid in &previously_parked {
                        let currently_parked = self
                            .intents
                            .get(iid)
                            .is_some_and(|i| i.status == IntentStatus::Parked);
                        if !currently_parked {
                            if self
                                .intents
                                .get(iid)
                                .is_some_and(|i| i.status == IntentStatus::Open)
                            {
                                newly_unparked.insert(iid.clone());
                            }
                            continue;
                        }
                        // Unpark intents whose prerequisites are now satisfied (including
                        // intents that parked on a data/context/scope/challenge prerequisite
                        // with no unresolved capability dependency).
                        let can_unpark = self.intents.get(iid).is_some_and(|intent| {
                            self.is_intent_dag_ready_at(intent, entry.timestamp_ms)
                                || (intent.required_capabilities.is_empty()
                                    && intent.depends_on_intent_ids.is_empty())
                        });
                        if can_unpark && let Some(intent) = self.intents.get_mut(iid) {
                            intent.status = IntentStatus::Open;
                            intent.updated_at_revision = entry.revision;
                            newly_unparked.insert(iid.clone());
                        }
                    }
                    if !produced_primitive_ids.is_empty() {
                        for gid in &blocked_gaps {
                            if let Some(gap) = self.gaps.get_mut(gid)
                                && gap.status == GapStatus::Open
                            {
                                gap.bridged_by_primitive_ids
                                    .extend(produced_primitive_ids.iter().cloned());
                                gap.status = GapStatus::Bridged;
                                gap.updated_at_revision = entry.revision;
                            }
                        }
                    }
                    if !newly_unparked.is_empty()
                        && let Some(item) = self.operator_actions.get_mut(action_id)
                    {
                        item.unparked_intent_ids.extend(newly_unparked);
                    }
                }
            }

            Event::OperatorActionClosed {
                action_id,
                status,
                reason,
                closed_at_ms: _,
            } => {
                if !is_replay {
                    ensure(
                        self.operator_actions.contains_key(action_id),
                        format!("unknown operator action '{action_id}'"),
                    )?;
                    ensure(
                        matches!(
                            status,
                            OperatorActionStatus::Declined | OperatorActionStatus::Obsolete
                        ),
                        "OperatorActionClosed status must be declined or obsolete",
                    )?;
                    if *status == OperatorActionStatus::Declined {
                        ensure(
                            entry.actor == ActorRole::Operator,
                            "only the Operator may decline an OperatorActionItem",
                        )?;
                    } else {
                        ensure(
                            matches!(
                                entry.actor,
                                ActorRole::Operator
                                    | ActorRole::Lead
                                    | ActorRole::Strategist
                                    | ActorRole::Runtime
                            ),
                            "only Operator, Lead, Strategist, or Runtime may mark an OperatorActionItem obsolete",
                        )?;
                    }
                }
                let mut dedup_key = String::new();
                let mut blocked_intents: BTreeSet<String> = BTreeSet::new();
                let mut blocked_gaps: BTreeSet<String> = BTreeSet::new();
                if let Some(item) = self.operator_actions.get_mut(action_id) {
                    item.status = *status;
                    item.close_or_expiry_reason = Some(clip_utf8_state(reason, MAX_SUMMARY_BYTES));
                    item.updated_at_revision = entry.revision;
                    dedup_key = item.dedup_key.clone();
                    blocked_intents = item.blocked_intent_ids.clone();
                    blocked_gaps = item.blocked_gap_ids.clone();
                }
                if *status == OperatorActionStatus::Declined {
                    if !dedup_key.is_empty() {
                        self.declined_operator_action_dedups
                            .insert(dedup_key, clip_utf8_state(reason, MAX_SUMMARY_BYTES));
                    }
                    for iid in &blocked_intents {
                        if let Some(intent) = self.intents.get_mut(iid)
                            && intent.status == IntentStatus::Parked
                        {
                            intent.status = IntentStatus::Pruned;
                            intent.prune_reason = Some(clip_utf8_state(
                                &format!("Operator declined action '{action_id}': {reason}"),
                                MAX_SUMMARY_BYTES,
                            ));
                            intent.updated_at_revision = entry.revision;
                        }
                    }
                    for gid in &blocked_gaps {
                        if let Some(gap) = self.gaps.get_mut(gid)
                            && gap.status == GapStatus::Open
                        {
                            gap.status = GapStatus::Closed;
                            gap.updated_at_revision = entry.revision;
                        }
                    }
                }
            }

            Event::OperatorActionReopened {
                action_id,
                reason,
                reopened_at_ms: _,
            } => {
                if !is_replay {
                    ensure(
                        entry.actor == ActorRole::Operator,
                        "only the Operator may reopen an OperatorActionItem",
                    )?;
                    ensure(
                        self.operator_actions.contains_key(action_id),
                        format!("unknown operator action '{action_id}'"),
                    )?;
                }
                let mut dedup_key = String::new();
                if let Some(item) = self.operator_actions.get_mut(action_id) {
                    dedup_key = item.dedup_key.clone();
                    item.status = OperatorActionStatus::Open;
                    item.close_or_expiry_reason = if reason.trim().is_empty() {
                        None
                    } else {
                        Some(clip_utf8_state(reason, MAX_SUMMARY_BYTES))
                    };
                    item.updated_at_revision = entry.revision;
                }
                if !dedup_key.is_empty() {
                    self.declined_operator_action_dedups.remove(&dedup_key);
                }
            }

            Event::Unknown => {
                if !is_replay {
                    return Err(Error::Denied(
                        "Event::Unknown is strictly forbidden on live CaseState::apply; allowed only during historical ledger replay".into(),
                    ));
                }
            }
        }

        self.revision = entry.revision;
        if entry.actor == ActorRole::Operator && !matches!(entry.event, Event::CaseOpened { .. }) {
            self.last_operator_action_revision = entry.revision;
        }
        self.active_clock
            .observe_event_timestamp(entry.timestamp_ms);
        self.head_hash = entry.hash.clone();
        Ok(())
    }

    fn is_intent_target_denied_by_policy(&self, intent: &Intent) -> bool {
        let active_deny_blocks = self.policy.deny_rules.iter().any(|r| {
            r.active
                && intent_matches_host_and_path_pattern(
                    intent,
                    r.host.as_deref(),
                    &normalize_rule_path(&r.path_pattern),
                )
        });
        if active_deny_blocks {
            return true;
        }
        let active_hold_blocks = self.policy.pending_chat_holds.iter().any(|h| {
            h.active
                && intent_matches_host_and_path_pattern(
                    intent,
                    h.host.as_deref(),
                    &normalize_rule_path(&h.path_pattern),
                )
        });
        if active_hold_blocks {
            return true;
        }
        let Some(raw) = intent
            .target
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return false;
        };
        let without_op = if let Some(rest) = raw.strip_suffix(']')
            && let Some((head, _)) = rest.rsplit_once(" [")
        {
            head.trim()
        } else {
            raw
        };
        let url_part = match without_op.split_once(' ') {
            Some((_, rest))
                if rest.trim_start().starts_with("http://")
                    || rest.trim_start().starts_with("https://") =>
            {
                rest.trim()
            }
            _ => without_op,
        };
        let first_atom = crate::projection::split_target_spec_atoms(url_part)
            .into_iter()
            .next()
            .unwrap_or(url_part);
        if let Ok(parsed) = url::Url::parse(first_atom)
            && matches!(parsed.scheme(), "http" | "https")
            && let Some(host) = parsed.host_str()
        {
            let path = if parsed.path().is_empty() {
                "/"
            } else {
                parsed.path()
            };
            return self.policy.denied_by(host, path).is_some()
                || self.policy.held_by(host, path).is_some();
        }
        false
    }

    /// Fold one observation into the endpoint coverage ledger. Same key upserts, so
    /// replays and duplicates only refresh counts; self-reported script receipts have a
    /// bounded sub-quota (`MAX_SELF_REPORTED_ENDPOINT_NODES`) so directory brute-forcing
    /// can never starve real on-wire observations (`#55.3`).
    pub(crate) fn fold_endpoint_observation(
        &mut self,
        obs: &EndpointObservation,
        revision: u64,
        provenance: &str,
    ) {
        let is_pure_static_read = matches!(
            obs.method.trim().to_ascii_uppercase().as_str(),
            "GET" | "HEAD" | "OPTIONS" | "*"
        ) && is_static_asset_path(&obs.path)
            && !obs.path.contains('?')
            && !obs.vector.trim().starts_with("param:")
            && obs.req_body_keys.is_empty()
            && !obs.content_type.as_deref().is_some_and(|ct| {
                let lc = ct.to_ascii_lowercase();
                lc.contains("json") || lc.contains("graphql") || lc.contains("xml")
            });
        if is_pure_static_read {
            return;
        }
        let is_greybox_static = !obs.on_wire
            && (matches!(provenance, "greybox_sourcemap" | "greybox_repo")
                || provenance.starts_with("greybox_sourcemap:")
                || provenance.starts_with("greybox_repo:"));
        if !is_greybox_static {
            self.fold_penetration_observation(obs, None, false, None, revision);
        }
        let key = format!("{}{}", obs.origin, obs.path_template);
        if !self.endpoints.contains_key(&key) {
            if !obs.on_wire {
                let self_reported_count = self
                    .endpoints
                    .values()
                    .filter(|n| n.self_reported_only())
                    .count();
                if self_reported_count >= crate::model::MAX_SELF_REPORTED_ENDPOINT_NODES {
                    self.endpoint_nodes_dropped = self.endpoint_nodes_dropped.saturating_add(1);
                    return;
                }
            }
            if self.endpoints.len() >= MAX_ENDPOINT_NODES {
                // Evict one self-reported-only or unprobed static/greybox node to make room for real wire traffic.
                let evict_candidate = if obs.on_wire {
                    self.endpoints
                        .iter()
                        .find(|(_, n)| n.self_reported_only())
                        .map(|(k, _)| k.clone())
                        .or_else(|| {
                            self.endpoints
                                .values()
                                .filter(|n| !n.probed())
                                .min_by(|a, b| {
                                    a.last_seen_revision
                                        .cmp(&b.last_seen_revision)
                                        .then_with(|| a.key.cmp(&b.key))
                                })
                                .map(|n| n.key.clone())
                        })
                } else {
                    None
                };
                if let Some(evict_key) = evict_candidate {
                    self.endpoints.remove(&evict_key);
                    self.endpoint_nodes_dropped = self.endpoint_nodes_dropped.saturating_add(1);
                } else {
                    self.endpoint_nodes_dropped = self.endpoint_nodes_dropped.saturating_add(1);
                    return;
                }
            }
            self.endpoints.insert(
                key.clone(),
                EndpointCoverageNode {
                    key: key.clone(),
                    origin: obs.origin.clone(),
                    origins: vec![obs.origin.clone()],
                    path_template: obs.path_template.clone(),
                    first_seen_revision: revision,
                    last_seen_revision: revision,
                    methods: BTreeMap::new(),
                    provenance: BTreeSet::new(),
                    intent_ids: BTreeSet::new(),
                    discovery_revisions: BTreeSet::new(),
                    denied_attempts: 0,
                },
            );
        }
        let denied = obs.signal == EndpointSignal::Denied;
        let needs_approval = obs.signal == EndpointSignal::NeedsApproval;
        let not_sent = denied || needs_approval;
        let discovered = obs.signal == EndpointSignal::Discovered;
        let Some(node) = self.endpoints.get_mut(&key) else {
            return;
        };
        node.last_seen_revision = revision;
        node.provenance.insert(provenance.to_string());
        if discovered && node.discovery_revisions.len() < 16 {
            node.discovery_revisions.insert(revision);
        }
        if let Some(intent) = obs.intent_id.as_deref()
            && node.intent_ids.len() < crate::model::MAX_ENDPOINT_INTENTS
        {
            node.intent_ids.insert(intent.to_string());
        }
        if denied {
            node.denied_attempts = node.denied_attempts.saturating_add(1);
        }
        let method = node.methods.entry(obs.method.clone()).or_default();
        if matches!(
            provenance,
            "static_confirmed" | "openapi" | "traffic_import" | "sitemap"
        ) {
            method.static_confirmed = true;
        }
        if !not_sent && !discovered {
            method.request_count = method.request_count.saturating_add(1);
            method.last_status = obs.status;
        } else if method.request_count == 0 && method.last_status.is_none() {
            method.last_status = None;
        }
        if let Some(status) = obs.status
            && !method.statuses.contains(&status)
            && method.statuses.len() < crate::model::MAX_ENDPOINT_STATUSES
        {
            method.statuses.push(status);
        }
        let eff_op = obs.effective_operation();
        let raw_vec = obs.vector.trim();
        let norm_vec = if raw_vec.is_empty() && eff_op != EndpointObservation::DEFAULT_OPERATION {
            format!("op:{eff_op}")
        } else {
            raw_vec.to_string()
        };
        let target_vec_key = if norm_vec.starts_with("op:") {
            if method.vectors.contains_key(&norm_vec) || norm_vec == OPERATION_VECTOR_OVERFLOW_KEY {
                norm_vec
            } else {
                let op_count = method
                    .vectors
                    .keys()
                    .filter(|k| k.starts_with("op:") && k.as_str() != OPERATION_VECTOR_OVERFLOW_KEY)
                    .count();
                if op_count < MAX_OPERATION_VECTORS_PER_METHOD {
                    norm_vec
                } else {
                    OPERATION_VECTOR_OVERFLOW_KEY.to_string()
                }
            }
        } else {
            let non_op_count = method
                .vectors
                .keys()
                .filter(|k| !k.starts_with("op:"))
                .count();
            if non_op_count >= crate::model::MAX_ENDPOINT_VECTORS_PER_METHOD
                && !method.vectors.contains_key(&norm_vec)
            {
                return;
            }
            norm_vec
        };
        let vector = method.vectors.entry(target_vec_key).or_default();
        if vector.roles.len() >= crate::model::MAX_ENDPOINT_ROLES_PER_VECTOR
            && !vector.roles.contains_key(&obs.role)
        {
            return;
        }
        let outcome = vector.roles.entry(obs.role.clone()).or_default();
        // A later static discovery must NEVER overwrite an already-probed or denied outcome.
        if discovered {
            if outcome.request_count > 0 || outcome.last_seen_revision > 0 {
                return;
            }
            outcome.status = None;
            outcome.signal = EndpointSignal::Discovered;
            outcome.on_wire = false;
            outcome.request_count = 0;
            outcome.first_seen_revision = 0;
            outcome.last_seen_revision = revision;
            outcome.last_seen_at_ms = obs.observed_at_ms;
            return;
        }
        // A later Denied / NeedsApproval attempt must NEVER clobber a previously recorded real probe outcome (`#55.4`).
        if not_sent
            && outcome.request_count > 0
            && !matches!(
                outcome.signal,
                EndpointSignal::Denied | EndpointSignal::NeedsApproval | EndpointSignal::Discovered
            )
        {
            outcome.last_seen_revision = revision;
            outcome.last_seen_at_ms = obs.observed_at_ms;
            return;
        }
        let prev_count = outcome.request_count;
        let same_status_and_size = prev_count > 0
            && outcome.status == obs.status
            && outcome.last_body_len.abs_diff(obs.body_len) <= 4;
        outcome.request_count = outcome.request_count.saturating_add(1);
        outcome.status = obs.status;
        outcome.signal = obs.signal;
        if !not_sent {
            outcome.on_wire |= obs.on_wire;
        }
        outcome.artifact_hash = obs.artifact_hash.clone();
        if outcome.first_seen_revision == 0 {
            outcome.first_seen_revision = revision;
        }
        outcome.last_seen_revision = revision;
        outcome.last_seen_at_ms = obs.observed_at_ms;
        outcome.last_body_len = obs.body_len;
        outcome.last_business_code = obs.business_code.clone();
        outcome.last_content_type = obs.content_type.clone();
        outcome.last_envelope_deny_hint = obs.response_envelope_deny_hint;
        outcome.last_physical_verdict = obs.envelope_verdict;
        outcome.same_outcome_streak = if same_status_and_size {
            outcome.same_outcome_streak.saturating_add(1)
        } else {
            0
        };
    }

    pub(super) fn apply_evidence_links_batch(
        &mut self,
        links: &[EvidenceLink],
        is_replay: bool,
    ) -> Result<()> {
        for link in links {
            if !is_replay {
                link.validate()?;
                ensure(
                    self.artifacts.contains_key(&link.artifact_hash),
                    format!(
                        "evidence_link cites unregistered artifact '{}'",
                        link.artifact_hash
                    ),
                )?;
            } else {
                ensure(
                    valid_hash(&link.artifact_hash),
                    "evidence_link artifact_hash is malformed",
                )?;
            }
            let idx = self.evidence_links.len();
            let subj_key = link.subject.index_key();
            self.evidence_by_subject
                .entry(subj_key)
                .or_default()
                .push(idx);
            self.evidence_by_artifact
                .entry(link.artifact_hash.clone())
                .or_default()
                .push(idx);
            self.evidence_links.push(link.clone());
        }
        Ok(())
    }

    pub(super) fn apply_single_risk_coverage(
        &mut self,
        entry: &LedgerEntry,
        cov: &RiskCoverageEntry,
        is_replay: bool,
    ) -> Result<()> {
        if !is_replay {
            cov.validate()?;
        } else {
            ensure(
                !cov.surface_key.trim().is_empty() && !cov.risk_area.trim().is_empty(),
                "risk_coverage surface_key and risk_area are required",
            )?;
        }
        for h in &cov.artifact_hashes {
            ensure(
                self.artifacts.contains_key(h),
                format!("risk_coverage cites unregistered artifact '{h}'"),
            )?;
        }
        if !is_replay
            && entry.actor != ActorRole::Operator
            && matches!(
                cov.outcome,
                RiskCoverageOutcome::NoIssueObserved | RiskCoverageOutcome::RuledOut
            )
        {
            ensure(
                !cov.reason.trim().is_empty(),
                "NoIssueObserved and RuledOut require a non-empty reason",
            )?;
            ensure(
                cov.artifact_hashes
                    .iter()
                    .any(|h| self.is_target_measured_artifact(h)),
                "NoIssueObserved and RuledOut require at least one target-measured artifact_hash",
            )?;
            let key_check = cov.canonical_key();
            let active_reported_here = self.risk_coverage.get(&key_check).is_some_and(|prev| {
                prev.outcome == RiskCoverageOutcome::Reported
                    && prev.finding_id.as_deref().is_some_and(|fid| {
                        self.findings
                            .get(fid)
                            .is_some_and(|f| f.status != FindingStatus::Rejected)
                    })
            });
            if active_reported_here
                || self.has_active_finding_covering_risk_surface(&cov.surface_key, &cov.risk_area)
            {
                return Err(Error::Denied(format!(
                    "cannot record {:?} on '{}' under '{}': concrete surface is already covered by an active non-Rejected Finding",
                    cov.outcome, cov.surface_key, cov.risk_area
                )));
            }
        }
        let key = cov.canonical_key();
        if !is_replay && !self.risk_coverage.contains_key(&key) {
            ensure(
                self.risk_coverage.len() < MAX_RISK_COVERAGE_ENTRIES,
                "Case risk_coverage limit (2048) reached",
            )?;
        }
        let mut stored = cov.clone();
        stored.surface_key = stored.surface_key.trim().to_string();
        stored.risk_area = stored.risk_area.trim().to_ascii_lowercase();
        if stored.recorded_by.trim().is_empty() {
            stored.recorded_by = entry.actor_id.clone();
        }
        stored.updated_at_revision = entry.revision;
        self.fold_risk_coverage_into_penetration_axes(&stored);
        self.risk_coverage.insert(key, stored);
        Ok(())
    }

    pub(super) fn apply_single_operation_axes(
        &mut self,
        revision: u64,
        operation: &FiveDimOperationKey,
        axes: &BTreeSet<RequiredAxis>,
        evidence_hashes: &BTreeSet<String>,
        is_replay: bool,
    ) -> Result<()> {
        ensure(
            !axes.is_empty() && axes.len() <= 16,
            "operation_axes_evaluated requires between 1 and 16 axes",
        )?;
        for h in evidence_hashes {
            ensure(
                valid_hash(h),
                "operation_axes_evaluated evidence_hash is malformed",
            )?;
            if !is_replay {
                ensure(
                    self.artifacts.contains_key(h),
                    format!("operation_axes_evaluated cites unregistered artifact '{h}'"),
                )?;
            }
        }
        let norm_op = FiveDimOperationKey::new(
            &operation.origin,
            &operation.path_template,
            &operation.method,
            &operation.operation,
            operation.credential_epoch,
        );
        if norm_op.credential_epoch == self.credential_epoch
            && (is_replay || self.is_business_operation_eligible_for_axes(&norm_op))
            && (self.penetration_ledger.contains_key(&norm_op)
                || self.penetration_ledger.len() < MAX_ENDPOINT_NODES * 2)
        {
            let auth_roles_count = self.known_auth_roles_count_for_origin(&norm_op.origin);
            let rec = self
                .penetration_ledger
                .entry(norm_op.clone())
                .or_insert_with(|| OperationPenetrationRecord {
                    required_axes: derive_physical_required_axes(
                        &norm_op.operation,
                        auth_roles_count,
                        false,
                    ),
                    key: norm_op,
                    ..OperationPenetrationRecord::default()
                });
            rec.last_updated_revision = revision;
            for &ax in axes {
                rec.mark_axis_evaluated(ax);
            }
        }
        Ok(())
    }

    pub(super) fn apply_intent_upserted_core(
        &mut self,
        entry: &LedgerEntry,
        intent: &Intent,
        is_replay: bool,
        raw_line: Option<&str>,
    ) -> Result<()> {
        intent.validate()?;
        let mut stored = intent.clone();
        if let Some(ref area) = stored.risk_area {
            stored.risk_area = Some(
                crate::model::normalize_risk_area(area)
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| area.trim().to_ascii_lowercase()),
            );
        }
        stored.updated_at_revision = entry.revision;
        if stored.status != IntentStatus::Parked {
            stored.parked_by_guard = false;
        }
        let was_already_settled_verdict = self.intents.get(&stored.id).is_some_and(|p| {
            matches!(p.status, IntentStatus::Completed | IntentStatus::Exhausted)
                && p.settlement_verdict.is_some()
        });
        if !is_replay
            && entry.actor == ActorRole::Runtime
            && intent.system1_origin.is_some()
            && let Some(prev) = self.intents.get(&stored.id)
            && prev
                .created_by_role
                .is_some_and(|r| r != ActorRole::Runtime)
        {
            return Err(Error::Denied(format!(
                "non-Runtime actor {:?} already squatted kernel System-1 intent id '{}'",
                prev.created_by_role, stored.id
            )));
        }
        if let Some(prev) = self.intents.get(&stored.id) {
            stored.created_by_role = prev.created_by_role.or(Some(entry.actor));
            stored.system1_origin = prev
                .system1_origin
                .or(if entry.actor == ActorRole::Runtime {
                    intent.system1_origin
                } else {
                    None
                });
            if !is_replay
                && matches!(entry.actor, ActorRole::Strategist | ActorRole::Lead)
                && matches!(
                    stored.status,
                    IntentStatus::Pruned
                        | IntentStatus::HoldDeferred
                        | IntentStatus::Parked
                        | IntentStatus::Merged
                )
                && self.is_protected_active_perimeter_rescue_intent(prev)
            {
                return Err(Error::Denied(format!(
                    "Perimeter Sovereignty Guard: {:?} cannot set active PerimeterCircuitBreaker intent '{}' to {:?} while target Origin remains Blocked/Diagnosing",
                    entry.actor, prev.id, stored.status
                )));
            }
            if !is_replay
                && matches!(
                    prev.status,
                    IntentStatus::Completed | IntentStatus::Pruned | IntentStatus::Merged
                )
                && stored.status == IntentStatus::Open
                && matches!(entry.actor, ActorRole::Worker | ActorRole::Strategist)
            {
                return Err(Error::Denied(format!(
                    "{:?} cannot reopen terminal {:?} intent '{}' back to Open",
                    entry.actor, prev.status, stored.id
                )));
            }
            if prev.status == IntentStatus::HoldDeferred
                && stored.status == IntentStatus::HoldDeferred
            {
                if !stored.deferred_by_focus {
                    stored.deferred_by_focus = prev.deferred_by_focus;
                }
                if stored.hold_reason.is_none() {
                    stored.hold_reason = prev.hold_reason.clone();
                }
            }
            if stored.outcome_summary.is_none() {
                stored.outcome_summary = prev.outcome_summary.clone();
            }
            if stored.parent_intent_id.is_none() {
                stored.parent_intent_id = prev.parent_intent_id.clone();
            }
            if stored.lineage_capsule_hash.is_none() {
                stored.lineage_capsule_hash = prev.lineage_capsule_hash.clone();
            }
            if stored.hypothesis_id.is_none() {
                stored.hypothesis_id = prev.hypothesis_id.clone();
            }
            if stored.attempt_count == 0 {
                stored.attempt_count = prev.attempt_count;
            }
            if stored.panic_count == 0 {
                stored.panic_count = prev.panic_count;
            }
            if stored.evidence_artifact_hashes.is_empty() {
                stored.evidence_artifact_hashes = prev.evidence_artifact_hashes.clone();
            }
            if stored.escalation_tier == 0 {
                stored.escalation_tier = prev.escalation_tier;
            }
            if stored.domain_cell.is_none() {
                stored.domain_cell = prev.domain_cell.clone();
            }
            if stored.risk_area.is_none() {
                stored.risk_area = prev.risk_area.clone();
            }
            if stored.settlement_verdict.is_none() {
                stored.settlement_verdict = prev.settlement_verdict.clone();
            }
            if !stored.fast_settlement_only
                && stored.status == prev.status
                && stored.escalation_tier <= prev.escalation_tier
                && stored.attempt_count <= prev.attempt_count
            {
                stored.fast_settlement_only = prev.fast_settlement_only;
            }
            if !stored.mutates_shared_session
                && raw_line.is_some_and(|l| !l.contains("\"mutates_shared_session\""))
            {
                stored.mutates_shared_session = prev.mutates_shared_session;
            }
            if stored.seam_depth == 0 {
                stored.seam_depth = prev.seam_depth;
            }
            if stored.setup_chain.is_empty() && !prev.setup_chain.is_empty() {
                stored.setup_chain = prev.setup_chain.clone();
            }
            if stored.surface_profile == SurfaceProfile::HttpCore
                && prev.surface_profile != SurfaceProfile::HttpCore
                && raw_line.is_some_and(|l| !l.contains("\"surface_profile\""))
            {
                stored.surface_profile = prev.surface_profile;
            }
            if stored.created_at_ms == 0 {
                stored.created_at_ms = prev.created_at_ms;
            }
            let active_foreign_lease = prev.status == IntentStatus::Claimed
                && prev
                    .lease_expires_at_ms
                    .is_some_and(|exp| exp > entry.timestamp_ms)
                && prev.claimed_by.as_deref() != Some(entry.actor_id.as_str())
                && entry.actor != ActorRole::Operator;
            if active_foreign_lease && stored.status == IntentStatus::Open {
                stored.status = IntentStatus::Claimed;
                stored.claimed_by = prev.claimed_by.clone();
                stored.lease_expires_at_ms = prev.lease_expires_at_ms;
                stored.active_attempt_id = prev.active_attempt_id.clone();
            } else {
                match stored.status {
                    IntentStatus::Claimed => {
                        if stored.claimed_by.is_none() {
                            stored.claimed_by = prev.claimed_by.clone();
                        }
                        if stored.lease_expires_at_ms.is_none() {
                            stored.lease_expires_at_ms = prev.lease_expires_at_ms;
                        }
                        if stored.active_attempt_id.is_none() {
                            stored.active_attempt_id = prev.active_attempt_id.clone();
                        }
                    }
                    IntentStatus::Open
                    | IntentStatus::Parked
                    | IntentStatus::HoldDeferred
                    | IntentStatus::Exhausted => {
                        stored.claimed_by = None;
                        stored.lease_expires_at_ms = None;
                        stored.active_attempt_id = None;
                    }
                    IntentStatus::Completed | IntentStatus::Pruned | IntentStatus::Merged => {
                        stored.active_attempt_id = None;
                    }
                }
            }
        } else {
            stored.created_by_role = Some(entry.actor);
            if entry.actor != ActorRole::Runtime {
                stored.system1_origin = None;
            } else if is_replay && stored.system1_origin.is_none() {
                stored.system1_origin = match entry.actor_id.as_str() {
                    "anomaly-triage" => {
                        if stored.id.starts_with("int-oracle-verify-") {
                            Some(crate::cognition::System1IntentOrigin::ErrorOracleFastVerify)
                        } else if !stored.fills_gap_ids.is_empty()
                            || stored.title.contains("CapabilityUnlock")
                        {
                            Some(crate::cognition::System1IntentOrigin::CapabilityUnlockStrike)
                        } else {
                            Some(crate::cognition::System1IntentOrigin::AnomalyDeepStrike)
                        }
                    }
                    "tier0-seeder" | "origin-baseline-seeder" => {
                        Some(crate::cognition::System1IntentOrigin::Tier0SeedRecon)
                    }
                    "epoch-recon-seeder" => {
                        Some(crate::cognition::System1IntentOrigin::EpochSurfaceRecon)
                    }
                    "completion-gate" => {
                        Some(crate::cognition::System1IntentOrigin::CompletionSweep)
                    }
                    _ => None,
                };
            }
        }
        if stored.status == IntentStatus::HoldDeferred {
            stored.claimed_by = None;
            stored.lease_expires_at_ms = None;
            stored.active_attempt_id = None;
        } else {
            stored.deferred_by_focus = false;
            stored.hold_reason = None;
        }
        if stored.created_at_ms == 0 {
            stored.created_at_ms = entry.timestamp_ms;
        }
        if let Some(ref pid) = stored.parent_intent_id
            && let Some(parent) = self.intents.get(pid)
        {
            stored.seam_depth = parent.seam_depth.saturating_add(1);
        }
        if !(entry.actor == ActorRole::Operator
            && intent.tactical_phase != TacticalPhase::default())
        {
            stored.tactical_phase = self.derive_tactical_phase(&stored);
        }
        let verdict_unchanged = self
            .intents
            .get(&stored.id)
            .is_some_and(|p| p.settlement_verdict == intent.settlement_verdict);
        if !is_replay
            && intent.settlement_verdict.is_some()
            && !verdict_unchanged
            && !matches!(stored.status, IntentStatus::Merged | IntentStatus::Pruned)
            && let Some(ref verdict) = stored.settlement_verdict
        {
            self.validate_settlement_verdict(entry.actor, &stored, verdict, 8)?;
        }
        let missing_parked_by_guard_field =
            raw_line.is_some_and(|l| !l.contains("\"parked_by_guard\""));
        if is_replay
            && missing_parked_by_guard_field
            && stored.status == IntentStatus::Parked
            && !stored.parked_by_guard
            && stored
                .outcome_summary
                .as_deref()
                .is_some_and(|s| s.starts_with("[STALLGUARD]"))
        {
            stored.parked_by_guard = true;
        }
        let entry_ts = entry.timestamp_ms;
        self.intent_activity_ms
            .entry(stored.id.clone())
            .and_modify(|(_, last)| *last = (*last).max(entry_ts))
            .or_insert((entry_ts, entry_ts));
        if stored.status == IntentStatus::Completed {
            for def in self.deferred_directions.values_mut() {
                if !def.resolved && def.related_intent_ids.contains(&stored.id) {
                    def.resolved = true;
                    def.updated_at_ms = entry_ts;
                }
            }
            let evaluated_conclusion = !matches!(
                stored.settlement_verdict,
                Some(SettlementVerdict::Opaque { .. } | SettlementVerdict::GateBlocked { .. })
            );
            if evaluated_conclusion {
                for gid in &stored.fills_gap_ids {
                    if let Some(gap) = self.gaps.get_mut(gid)
                        && gap.status == GapStatus::Bridged
                    {
                        gap.status = GapStatus::Closed;
                        gap.updated_at_revision = entry.revision;
                    }
                }
            }
        }
        if !was_already_settled_verdict
            && matches!(
                stored.status,
                IntentStatus::Completed | IntentStatus::Exhausted
            )
        {
            self.fold_completed_intent_outer_gate_defended(&stored);
        }
        let intent_id_for_leads = stored.id.clone();
        let transitioned_terminal_status = stored.status;
        self.intents.insert(stored.id.clone(), stored);
        self.sync_anomaly_leads_for_intent_transition(&intent_id_for_leads);

        // `v4.5` `G-05`: Symmetric DAG wakeup — if a prerequisite intent in `depends_on_intent_ids`
        // reaches a terminal state AFTER all `required_capabilities` of a capability-parked
        // dependent intent were already satisfied, wake that dependent `Parked -> Open` now so it
        // never deadlocks waiting for another redundant `PrimitiveRecorded` event.
        if matches!(
            transitioned_terminal_status,
            IntentStatus::Completed
                | IntentStatus::Merged
                | IntentStatus::Pruned
                | IntentStatus::Exhausted
        ) {
            let ready_dependents: Vec<String> = self
                .intents
                .iter()
                .filter(|(_, cand)| {
                    cand.status == IntentStatus::Parked
                        && !cand.parked_by_guard
                        && cand.depends_on_intent_ids.contains(&intent_id_for_leads)
                        && (!cand.required_capabilities.is_empty()
                            || !cand.source_primitive_ids.is_empty())
                        && self.is_intent_dag_ready_at(cand, entry.timestamp_ms)
                })
                .map(|(iid, _)| iid.clone())
                .collect();
            for dep_iid in ready_dependents {
                if let Some(dep_intent) = self.intents.get_mut(&dep_iid) {
                    dep_intent.status = IntentStatus::Open;
                    dep_intent.claimed_by = None;
                    dep_intent.lease_expires_at_ms = None;
                    dep_intent.priority = dep_intent.priority.max(120);
                    dep_intent.escalation_tier = dep_intent.escalation_tier.max(1);
                    dep_intent.updated_at_revision = entry.revision;
                }
            }
        }
        Ok(())
    }
}

fn extract_intent_target_url_host_path(raw: &str) -> Option<(String, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let without_op = if let Some(rest) = trimmed.strip_suffix(']')
        && let Some((head, _)) = rest.rsplit_once(" [")
    {
        head.trim()
    } else {
        trimmed
    };
    let url_part = match without_op.split_once(' ') {
        Some((_, rest))
            if rest.trim_start().starts_with("http://")
                || rest.trim_start().starts_with("https://") =>
        {
            rest.trim()
        }
        _ => without_op,
    };
    let first_atom = crate::projection::split_target_spec_atoms(url_part)
        .into_iter()
        .next()
        .unwrap_or(url_part);
    let parsed = url::Url::parse(first_atom).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    let host = parsed.host_str()?;
    let path = if parsed.path().is_empty() {
        "/".to_string()
    } else {
        parsed.path().to_string()
    };
    Some((normalize_rule_host(host), path))
}

fn text_mentions_path_pattern(text: &str, norm_pat: &str) -> bool {
    let has_glob = norm_pat.ends_with('*');
    let needle = normalize_rule_path(norm_pat.trim_end_matches('*'));
    if needle.len() <= 1 {
        return false;
    }
    for hay in normalized_mention_haystacks(text) {
        if has_glob {
            if hay.contains(&needle) {
                return true;
            }
        } else {
            for (idx, _) in hay.match_indices(&needle) {
                let next_byte = hay.as_bytes().get(idx + needle.len()).copied();
                if next_byte.is_none_or(|b| !b.is_ascii_alphanumeric() && b != b'-' && b != b'_') {
                    return true;
                }
            }
        }
    }
    false
}

fn text_contains_matching_http_url(
    text: &str,
    norm_rule_host: Option<&str>,
    norm_pat: &str,
) -> bool {
    for raw_tok in text.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '`' | '"' | '\'' | '(' | ')' | '[' | ']' | '<' | '>' | ','
            )
    }) {
        if !(raw_tok.starts_with("http://") || raw_tok.starts_with("https://")) {
            continue;
        }
        let Ok(parsed) = url::Url::parse(raw_tok) else {
            continue;
        };
        let Some(host) = parsed.host_str() else {
            continue;
        };
        let th = normalize_rule_host(host);
        if let Some(rh) = norm_rule_host
            && !host_matches_domain_rule(&th, rh)
            && rh != th
        {
            continue;
        }
        let path = if parsed.path().is_empty() {
            "/"
        } else {
            parsed.path()
        };
        if canonical_path_variants(path)
            .iter()
            .any(|v| path_pattern_matches(norm_pat, v))
        {
            return true;
        }
    }
    false
}

fn intent_matches_host_and_path_pattern(
    intent: &Intent,
    rule_host: Option<&str>,
    rule_path_pattern: &str,
) -> bool {
    let norm_pat = normalize_rule_path(rule_path_pattern);
    let norm_rule_host = rule_host.map(normalize_rule_host).filter(|h| !h.is_empty());

    let mut target_host_matched_bare_origin = false;
    if let Some(ref raw_tgt) = intent.target {
        if let Some((t_host, t_path)) = extract_intent_target_url_host_path(raw_tgt) {
            if let Some(ref rh) = norm_rule_host
                && !host_matches_domain_rule(&t_host, rh)
                && rh != &t_host
            {
                return false;
            }
            if canonical_path_variants(&t_path)
                .iter()
                .any(|v| path_pattern_matches(&norm_pat, v))
            {
                return true;
            }
            if t_path == "/" {
                target_host_matched_bare_origin = true;
            }
        } else if raw_tgt.trim().starts_with('/') && norm_rule_host.is_none() {
            let bare_path = raw_tgt.split_whitespace().next().unwrap_or(raw_tgt.trim());
            if canonical_path_variants(bare_path)
                .iter()
                .any(|v| path_pattern_matches(&norm_pat, v))
            {
                return true;
            }
        }
    }

    if text_contains_matching_http_url(&intent.title, norm_rule_host.as_deref(), &norm_pat)
        || text_contains_matching_http_url(
            &intent.description,
            norm_rule_host.as_deref(),
            &norm_pat,
        )
    {
        return true;
    }

    let allow_prose_path_match = match &norm_rule_host {
        None => true,
        Some(rh) => {
            target_host_matched_bare_origin
                || (intent.target.is_none()
                    && (intent.title.to_ascii_lowercase().contains(rh)
                        || intent.description.to_ascii_lowercase().contains(rh)))
        }
    };
    allow_prose_path_match
        && (intent
            .target
            .as_deref()
            .is_some_and(|t| text_mentions_path_pattern(t, &norm_pat))
            || text_mentions_path_pattern(&intent.title, &norm_pat)
            || text_mentions_path_pattern(&intent.description, &norm_pat))
}

fn text_has_mutating_http_method(text: &str) -> bool {
    let trimmed_up = text.trim_start().to_ascii_uppercase();
    if ["POST ", "PUT ", "PATCH ", "DELETE "]
        .iter()
        .any(|m| trimmed_up.starts_with(m))
    {
        return true;
    }
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if !bytes[i].is_ascii_alphabetic() {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
            i += 1;
        }
        let word = &text[start..i];
        if matches!(
            word.to_ascii_uppercase().as_str(),
            "POST" | "PUT" | "PATCH" | "DELETE"
        ) {
            let rest = text[i..].trim_start();
            let rest_lc = rest.to_ascii_lowercase();
            if rest.starts_with('/')
                || rest_lc.starts_with("http://")
                || rest_lc.starts_with("https://")
                || rest.starts_with("`/")
                || rest_lc.starts_with("`http://")
                || rest_lc.starts_with("`https://")
            {
                return true;
            }
        }
    }
    false
}

fn is_write_or_exploit_intent(intent: &Intent) -> bool {
    matches!(intent.kind, IntentKind::DeepStrike | IntentKind::Verify)
        || intent
            .target
            .as_deref()
            .is_some_and(text_has_mutating_http_method)
        || text_has_mutating_http_method(&intent.title)
        || text_has_mutating_http_method(&intent.description)
}

impl CaseState {
    pub(crate) fn active_non_superseded_env_note_count(&self) -> usize {
        self.notes
            .values()
            .filter(|n| n.id.starts_with("note-env-") && !self.is_env_note_superseded_by_wire(n))
            .count()
    }

    pub(crate) fn apply_single_cognition_note(
        &mut self,
        entry: &LedgerEntry,
        note: &crate::CognitionNote,
        is_replay: bool,
    ) -> Result<()> {
        ensure(valid_id(&note.id), "note id is invalid")?;
        let is_operator_recon_slot = note.id.starts_with("note-op-recon");
        if is_operator_recon_slot
            || note.kind == NoteKind::OperatorHint
            || note.calibrated_confirmed.is_some()
        {
            ensure(
                entry.actor == ActorRole::Operator,
                "only Operator may record OperatorHint, note-op-recon*, or calibration confirmation",
            )?;
        }
        if note.id == crate::recon_memory::OPERATOR_RECON_NOTE_ID {
            ensure(
                note.content.len() <= crate::recon_memory::MAX_OPERATOR_RECON_NOTE_BYTES,
                "note-op-recon exceeds 24 KiB limit",
            )?;
        } else {
            ensure(
                valid_text(&note.content, MAX_TEXT_BYTES),
                "note content is invalid",
            )?;
        }
        if !is_replay
            && let Some(existing) = self.notes.get(&note.id)
            && (existing.kind == NoteKind::OperatorHint
                || existing.id.starts_with("note-op-recon")
                || existing.calibrated_confirmed.is_some())
        {
            ensure(
                entry.actor == ActorRole::Operator,
                "non-Operator cannot overwrite an existing OperatorHint, note-op-recon*, or calibrated note",
            )?;
        }
        if note.id == crate::recon_memory::OPERATOR_RECON_NOTE_ID && note.content.trim().is_empty()
        {
            self.notes.remove(&note.id);
            self.last_recon_mutated_revision = entry.revision;
            return Ok(());
        }
        let mut stored = note.clone();
        stored.recorded_at_revision = entry.revision;
        let is_new_key = !self.notes.contains_key(&stored.id);
        if is_new_key {
            if crate::recon_memory::is_settled_takeaway_note_id(&stored.id) {
                let settled_count = self
                    .notes
                    .keys()
                    .filter(|k| crate::recon_memory::is_settled_takeaway_note_id(k))
                    .count();
                if settled_count >= crate::recon_memory::MAX_SETTLED_TAKEAWAY_NOTES_IN_STATE
                    && let Some(oldest_key) = self
                        .notes
                        .values()
                        .filter(|n| crate::recon_memory::is_settled_takeaway_note_id(&n.id))
                        .min_by(|a, b| {
                            a.recorded_at_revision
                                .cmp(&b.recorded_at_revision)
                                .then_with(|| a.id.cmp(&b.id))
                        })
                        .map(|n| n.id.clone())
                {
                    self.notes.remove(&oldest_key);
                }
            } else if crate::recon_memory::is_adhoc_takeaway_note_id(&stored.id) {
                let adhoc_count = self
                    .notes
                    .keys()
                    .filter(|k| crate::recon_memory::is_adhoc_takeaway_note_id(k))
                    .count();
                if adhoc_count >= crate::recon_memory::MAX_ADHOC_RECON_NOTES_IN_STATE
                    && let Some(oldest_key) = self
                        .notes
                        .values()
                        .filter(|n| crate::recon_memory::is_adhoc_takeaway_note_id(&n.id))
                        .min_by(|a, b| {
                            a.recorded_at_revision
                                .cmp(&b.recorded_at_revision)
                                .then_with(|| a.id.cmp(&b.id))
                        })
                        .map(|n| n.id.clone())
                {
                    self.notes.remove(&oldest_key);
                }
            }
        }
        self.notes.insert(stored.id.clone(), stored);
        self.last_recon_mutated_revision = entry.revision;
        Ok(())
    }

    /// Follow `Intent.merged_into` up to `8` hops (with cycle detection) to find the ultimate
    /// primary `Intent` when an intent enters `IntentStatus::Merged` (`v4.4` `A2` / `R1`).
    pub fn resolve_merged_intent_chain(&self, start_id: &str) -> Option<&Intent> {
        let mut cur_id = start_id;
        let mut visited: BTreeSet<&str> = BTreeSet::new();
        for _ in 0..8 {
            if !visited.insert(cur_id) {
                return None;
            }
            let cur = self.intents.get(cur_id)?;
            if cur.status != IntentStatus::Merged {
                return Some(cur);
            }
            let next_id = cur
                .merged_into
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())?;
            cur_id = next_id;
        }
        let final_int = self.intents.get(cur_id)?;
        if final_int.status == IntentStatus::Merged {
            None
        } else {
            Some(final_int)
        }
    }

    /// Lossless 3-state `AnomalyLead` lifecycle synchronization (`v4.4` `A2` / `R1` + `M1`):
    /// - `Completed | Exhausted` -> `lead.resolved = true`;
    /// - `Pruned` on a Runtime `AnomalyDeepStrike` (`int-strike-*` / `int-cap-strike-*`, deterministic ID
    ///   that will never re-materialize) -> `lead.resolved = true` (keeping `spawned_intent_id`);
    /// - `Pruned` on a Strategist/Lead manual intent -> unlinks `lead.spawned_intent_id = None`
    ///   (keeping `lead.resolved = false` so Strategist or fallback auto-strike can still claim it);
    /// - `Merged` -> follows `merged_into` (`<= 8` hops): resolves if target is `Completed | Exhausted`
    ///   (or a `Pruned` Runtime `AnomalyDeepStrike`), repoints `spawned_intent_id` if target is
    ///   active/non-`Pruned`, or unlinks to `None` if target is manual-`Pruned` / missing / cyclic.
    pub(crate) fn sync_anomaly_leads_for_intent_transition(&mut self, intent_id: &str) {
        let is_deterministic_strike = |i: &Intent| {
            matches!(
                i.system1_origin,
                Some(
                    crate::cognition::System1IntentOrigin::AnomalyDeepStrike
                        | crate::cognition::System1IntentOrigin::CapabilityUnlockStrike
                        | crate::cognition::System1IntentOrigin::ErrorOracleFastVerify
                )
            )
        };
        let Some((status, is_auto_strike)) = self
            .intents
            .get(intent_id)
            .map(|i| (i.status, is_deterministic_strike(i)))
        else {
            return;
        };
        enum LeadTransition {
            ResolveKeepId,
            Unlink,
            RepointAndResolve(String),
            RepointActive(String),
            Noop,
        }
        let action = match status {
            IntentStatus::Completed | IntentStatus::Exhausted => LeadTransition::ResolveKeepId,
            IntentStatus::Pruned if is_auto_strike => LeadTransition::ResolveKeepId,
            IntentStatus::Pruned => LeadTransition::Unlink,
            IntentStatus::Merged => match self.resolve_merged_intent_chain(intent_id) {
                Some(primary)
                    if matches!(
                        primary.status,
                        IntentStatus::Completed | IntentStatus::Exhausted
                    ) || (primary.status == IntentStatus::Pruned
                        && is_deterministic_strike(primary)) =>
                {
                    LeadTransition::RepointAndResolve(primary.id.clone())
                }
                Some(primary)
                    if !matches!(primary.status, IntentStatus::Pruned | IntentStatus::Merged) =>
                {
                    LeadTransition::RepointActive(primary.id.clone())
                }
                _ => LeadTransition::Unlink,
            },
            _ => LeadTransition::Noop,
        };
        if matches!(action, LeadTransition::Noop) {
            return;
        }
        for lead in self.anomaly_leads.values_mut() {
            if lead.resolved || lead.spawned_intent_id.as_deref() != Some(intent_id) {
                continue;
            }
            match &action {
                LeadTransition::ResolveKeepId => {
                    lead.resolved = true;
                }
                LeadTransition::Unlink => {
                    lead.spawned_intent_id = None;
                    lead.resolved = false;
                }
                LeadTransition::RepointAndResolve(pid) => {
                    lead.spawned_intent_id = Some(pid.clone());
                    lead.resolved = true;
                }
                LeadTransition::RepointActive(pid) => {
                    lead.spawned_intent_id = Some(pid.clone());
                    lead.resolved = false;
                }
                LeadTransition::Noop => {}
            }
        }
    }

    fn has_verifiable_finding_key(&self, raw_fid: &str) -> bool {
        let base_fid = raw_fid
            .split_once('#')
            .map(|(fid, _)| fid)
            .unwrap_or(raw_fid)
            .trim();
        if base_fid.is_empty() {
            return false;
        }
        if self.findings.contains_key(base_fid) {
            return true;
        }
        self.findings.iter().any(|(k, f)| {
            let sanitized = sanitize_verify_id(k);
            if sanitized == base_fid
                || (sanitized.len() > 100
                    && sanitized.chars().take(100).collect::<String>() == base_fid)
            {
                return true;
            }
            f.instances.iter().any(|inst| {
                let combined = sanitize_verify_id(&format!("{k}#{}", inst.id));
                combined == base_fid
                    || (combined.len() > 100
                        && combined.chars().take(100).collect::<String>() == base_fid)
            })
        })
    }

    /// On-demand Tier-1 `WorkflowStateGraph` auto-activation (`v4.5` Wave 2 `Review §5.3 & §6.10`).
    ///
    /// Plain stateless CRUD endpoints allocate **0** nodes. A `WorkflowStateGraph` is instantiated
    /// ONLY when `should_activate_tier1_workflow_graph` detects BOTH a workflow handle / explicit
    /// lifecycle transition verb AND a domain lifecycle state field.
    pub(crate) fn maybe_auto_activate_tier1_workflow_graph(
        &mut self,
        obs: &EndpointObservation,
        resp_body_keys: &[String],
        revision: u64,
    ) {
        if !obs.on_wire {
            return;
        }
        let mut handle_names: BTreeSet<String> = obs.req_body_keys.clone();
        for fx in &self.fixture_bag.fixtures {
            if !fx.tombstoned {
                handle_names.insert(fx.entity_type.clone());
            }
        }
        let read_keys: BTreeSet<String> = resp_body_keys.iter().cloned().collect();
        let Some((family, state_field)) =
            crate::workflow_state::should_activate_tier1_workflow_graph(
                &obs.method,
                &obs.path_template,
                &handle_names,
                &read_keys,
            )
        else {
            return;
        };

        let host_slug = url::Url::parse(&obs.origin)
            .ok()
            .and_then(|u| u.host_str().map(|h| h.replace(['.', ':'], "-")))
            .unwrap_or_else(|| "origin".into());
        let wf_id = format!("wf-auto-{host_slug}-{family}");
        if self.workflow_state_graphs.len() >= crate::workflow_state::MAX_WORKFLOW_STATE_GRAPHS
            && !self.workflow_state_graphs.contains_key(&wf_id)
        {
            return;
        }

        let op_key = FiveDimOperationKey::from_observation(obs, self.credential_epoch);
        let graph = self
            .workflow_state_graphs
            .entry(wf_id.clone())
            .or_insert_with(|| crate::workflow_state::WorkflowStateGraph {
                workflow_id: wf_id.clone(),
                origin: obs.origin.clone(),
                entity_family: family.clone(),
                states: BTreeMap::new(),
                transitions: Vec::new(),
                invariants: Vec::new(),
                updated_at_revision: revision,
            });
        graph.updated_at_revision = revision;

        let readback_op = FiveDimOperationKey {
            origin: obs.origin.clone(),
            path_template: obs.path_template.clone(),
            method: "GET".into(),
            operation: String::new(),
            credential_epoch: self.credential_epoch,
        };
        graph
            .states
            .entry("ObservedActive".into())
            .or_insert_with(|| crate::workflow_state::EntityLifecycleNode {
                state_name: "ObservedActive".into(),
                readback_op,
                state_json_pointer: format!("/{state_field}"),
            });

        let is_mut = matches!(obs.method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE");
        if is_mut && !graph.transitions.iter().any(|t| t.via_op == op_key) {
            let req_handles: Vec<String> = handle_names
                .into_iter()
                .filter(|h| crate::workflow_state::is_workflow_handle_param_name(h))
                .take(8)
                .collect();
            let edge = crate::workflow_state::WorkflowTransitionEdge {
                from_state: "ObservedActive".into(),
                to_state: "Mutated".into(),
                via_op: op_key,
                required_handles: req_handles,
            };
            graph.transitions.push(edge);
        }

        let seeded = graph.seed_default_transition_coverage();
        for cov in seeded {
            let k = cov.key();
            if self.workflow_transition_coverage.len()
                < crate::workflow_state::MAX_WORKFLOW_TRANSITION_COVERAGE_ENTRIES
            {
                self.workflow_transition_coverage.entry(k).or_insert(cov);
            }
        }
    }

    /// Unified reactive propagation for typed `CapabilityContract`, `PrerequisiteSet`, and
    /// `CrossOriginTrustEdge` (`v4.5` Wave 2 `NextGen §6.2`).
    ///
    /// Atomically evaluates:
    /// 1. `BlockedEdge` waiving (`surface_prerequisites`),
    /// 2. `GapStatus::Open -> Bridged` (`gap_prerequisites`, strictly enforcing `verified == true`),
    /// 3. `IntentStatus::Parked -> Open` wakeup (`is_intent_dag_ready`, including `intent.prerequisites`
    ///    and single-hop `CrossOriginTrustEdge` propagation).
    pub(crate) fn reconcile_typed_capabilities_and_wakeup(&mut self, revision: u64, now_ms: u64) {
        // 1. Waive BlockedEdges whose bound `PrerequisiteSet` is now satisfied.
        let waive_surface_keys: Vec<String> = self
            .blocked_edges
            .iter()
            .filter(|(sk, edge)| {
                !edge.waived
                    && self.surface_prerequisites.get(*sk).is_some_and(|ps| {
                        !ps.is_empty()
                            && self.is_prerequisite_set_satisfied_at(
                                super::penetration::extract_blocked_edge_web_origin(sk).as_deref(),
                                ps,
                                true,
                                now_ms,
                            )
                    })
            })
            .map(|(sk, _)| sk.clone())
            .collect();
        for sk in waive_surface_keys {
            if let Some(edge) = self.blocked_edges.get_mut(&sk) {
                edge.waived = true;
            }
        }

        // 2. Bridge `Open` Gaps whose bound `PrerequisiteSet` is satisfied by verified, unexpired
        //    `CapabilityContract`s at deterministic ledger `now_ms`, and synthesize a Band-1
        //    `int-autochain-*` (`KernelAutoBridgedGapChain`) if no active intent covers the gap yet.
        let gap_ids_to_bridge: Vec<(String, Gap, BTreeSet<String>)> = self
            .gaps
            .iter()
            .filter_map(|(gid, gap)| {
                if gap.status != GapStatus::Open {
                    return None;
                }
                let ps = self.gap_prerequisites.get(gid)?;
                if ps.is_empty()
                    || !self.is_prerequisite_set_satisfied_at(Some(&gap.target), ps, true, now_ms)
                {
                    return None;
                }
                let matching_prims: BTreeSet<String> = self
                    .capability_contracts
                    .iter()
                    .filter(|(pid, c)| {
                        self.primitives
                            .get(*pid)
                            .is_some_and(|p| p.verified && !p.invalidated)
                            && ps.all_of.iter().any(|pred| {
                                c.satisfies_predicate(
                                    pred,
                                    Some(&gap.target),
                                    self.credential_epoch,
                                    now_ms,
                                    &self.cross_origin_trust_edges,
                                )
                            })
                    })
                    .map(|(pid, _)| pid.clone())
                    .collect();
                Some((gid.clone(), gap.clone(), matching_prims))
            })
            .collect();
        for (gid, gap_snapshot, prims) in gap_ids_to_bridge {
            if let Some(gap) = self.gaps.get_mut(&gid) {
                gap.status = GapStatus::Bridged;
                gap.bridged_by_primitive_ids.extend(prims.clone());
                gap.updated_at_revision = revision;
            }
            let covered = self.intents.values().any(|i| {
                !matches!(i.status, IntentStatus::Pruned) && i.fills_gap_ids.contains(&gid)
            });
            let blocked_by_dead_end = self.dead_ends.values().any(|de| {
                de.target.eq_ignore_ascii_case(&gap_snapshot.target)
                    && (de
                        .fingerprint
                        .to_ascii_lowercase()
                        .contains(&gid.to_ascii_lowercase())
                        || de
                            .fingerprint
                            .to_ascii_lowercase()
                            .starts_with("waf-block:"))
            });
            if !covered && !blocked_by_dead_end && self.intents.len() < 512 {
                let slug: String = gid
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                    .take(28)
                    .collect();
                let chain_id = format!("int-autochain-{slug}-r{revision}");
                if valid_id(&chain_id) && !self.intents.contains_key(&chain_id) {
                    let prim_label = if prims.is_empty() {
                        "typed-contract".to_string()
                    } else {
                        prims.iter().cloned().collect::<Vec<_>>().join(", ")
                    };
                    let gap_desc_clipped = clip_utf8_state(&gap_snapshot.description, 320);
                    let handoff_desc = clip_utf8_state(
                        &format!(
                            "[Known Facts & Typed Capability] primitives=[{prim_label}] | [Single Mandate] Bridge gap '{}' ({}: {gap_desc_clipped}) via non-destructive validation | [Scope] {} | [Deliverable] Measured target artifact + propose_finding or falsified hypothesis",
                            gap_snapshot.id, gap_snapshot.required_capability, gap_snapshot.target
                        ),
                        MAX_TEXT_BYTES,
                    );
                    self.intents.insert(
                        chain_id.clone(),
                        Intent {
                            id: chain_id,
                            title: clip_utf8_state(
                                &format!(
                                    "Chain '{}' -> bridge gap '{}' on {}",
                                    prim_label, gap_snapshot.id, gap_snapshot.target
                                ),
                                MAX_SUMMARY_BYTES,
                            ),
                            description: handoff_desc,
                            kind: IntentKind::Chain,
                            affinity: IntentAffinity::Stateless,
                            target: Some(gap_snapshot.target.clone()),
                            priority: 200,
                            status: IntentStatus::Open,
                            source_primitive_ids: prims,
                            fills_gap_ids: [gid].into(),
                            escalation_tier: 2,
                            created_by_role: Some(ActorRole::Runtime),
                            system1_origin: Some(
                                crate::cognition::System1IntentOrigin::KernelAutoBridgedGapChain,
                            ),
                            created_at_ms: now_ms,
                            updated_at_revision: revision,
                            ..Intent::default()
                        },
                    );
                }
            }
        }

        // 3. Wake `Parked` Intents (not guard-parked) that are now `is_intent_dag_ready_at(..., now_ms)`.
        let ready_parked_ids: Vec<String> = self
            .intents
            .iter()
            .filter(|(_, intent)| {
                intent.status == IntentStatus::Parked
                    && !intent.parked_by_guard
                    && self.is_intent_dag_ready_at(intent, now_ms)
            })
            .map(|(iid, _)| iid.clone())
            .collect();
        for iid in ready_parked_ids {
            if let Some(intent) = self.intents.get_mut(&iid) {
                intent.status = IntentStatus::Open;
                intent.claimed_by = None;
                intent.lease_expires_at_ms = None;
                intent.priority = intent.priority.max(120);
                intent.escalation_tier = intent.escalation_tier.max(1);
                intent.updated_at_revision = revision;
            }
        }

        // 4. Retroactive surface-gate wakeup for verified capabilities (`v4.6.3` `BP3`):
        //    reopen `Parked` intents blocked by a matching `SurfaceGateKind` and flag
        //    gate-blocked `Inconclusive` candidate findings for immediate `E3` re-verification.
        use crate::capability::{BypassLayer, extract_scope_origins};
        use crate::model::{FindingStatus, SurfaceGateKind, VerificationOutcome};
        let usable_caps: Vec<(String, BypassLayer, bool, Vec<String>, u64)> = self
            .capability_contracts
            .iter()
            .filter(|(pid, cc)| {
                self.primitives
                    .get(*pid)
                    .is_some_and(|p| p.verified && !p.invalidated)
                    && cc.is_usable_at(self.credential_epoch, now_ms)
            })
            .map(|(pid, cc)| {
                let layer = cc.effective_layer();
                let is_non_auth = cc.family != crate::capability::CapabilityFamily::AuthSession;
                let origins = extract_scope_origins(&cc.target_scope);
                (
                    pid.clone(),
                    layer,
                    is_non_auth,
                    origins,
                    cc.created_at_revision,
                )
            })
            .collect();
        let mut wake_intent_caps: BTreeMap<String, (BTreeSet<String>, BTreeSet<String>)> =
            BTreeMap::new();
        let mut reverify_findings: Vec<(String, u64)> = Vec::new();
        for (pid, layer, is_non_auth, origins, cap_rev) in &usable_caps {
            let matching_gates: &[SurfaceGateKind] = match layer {
                BypassLayer::AmbientPerimeter => &[SurfaceGateKind::IpOrRateGate],
                BypassLayer::RoutingAndAcl => &[
                    SurfaceGateKind::RoleOrAclGate,
                    SurfaceGateKind::AuthSessionGate,
                ],
                BypassLayer::ParserAndFilter => &[SurfaceGateKind::FilterOrValidatorGate],
                BypassLayer::StateAndPrivilegePivot => &[SurfaceGateKind::RoleOrAclGate],
            };
            let clear_tags: &[&str] = match layer {
                BypassLayer::AmbientPerimeter => &[
                    "client_identity_or_filter_bypass",
                    "client_identity_bypass",
                    "perimeter_unblock",
                    "ip_or_rate_bypass",
                ],
                BypassLayer::RoutingAndAcl => {
                    &["path_normalization_bypass", "routing_bypass", "acl_bypass"]
                }
                BypassLayer::ParserAndFilter => {
                    &["parser_or_filter_bypass", "filter_bypass", "waf_bypass"]
                }
                BypassLayer::StateAndPrivilegePivot => &[],
            };
            for rec in self.surface_block_records.values() {
                if !matching_gates.contains(&rec.gate_kind)
                    || !origins.iter().any(|o| o.eq_ignore_ascii_case(&rec.origin))
                {
                    continue;
                }
                for iid in &rec.blocked_intent_ids {
                    if self
                        .intents
                        .get(iid)
                        .is_some_and(|i| i.status == IntentStatus::Parked && !i.parked_by_guard)
                    {
                        let entry_w = wake_intent_caps.entry(iid.clone()).or_default();
                        if *layer != BypassLayer::AmbientPerimeter && *is_non_auth {
                            entry_w.0.insert(pid.clone());
                        }
                        for t in clear_tags {
                            entry_w.1.insert((*t).to_string());
                        }
                    }
                }
                for fid in &rec.blocked_finding_ids {
                    if let Some(f) = self.findings.get(fid)
                        && f.status == FindingStatus::Candidate
                        && f.verifications.last().is_some_and(|r| {
                            r.outcome == VerificationOutcome::Inconclusive
                                && (*cap_rev).max(revision) >= rec.last_blocked_revision
                        })
                    {
                        reverify_findings.push((fid.clone(), (*cap_rev).max(revision)));
                    }
                }
            }
            // Also wake Parked intents whose `required_capabilities` directly match `clear_tags` on the same origin.
            if !clear_tags.is_empty() {
                for (iid, intent) in &self.intents {
                    if intent.status != IntentStatus::Parked || intent.parked_by_guard {
                        continue;
                    }
                    let same_orig = intent
                        .target
                        .as_deref()
                        .and_then(normalize_web_origin_url)
                        .is_some_and(|io| origins.iter().any(|o| o.eq_ignore_ascii_case(&io)));
                    if same_orig
                        && !intent.required_capabilities.is_empty()
                        && intent.required_capabilities.iter().any(|rc| {
                            let rcl = rc.trim().to_ascii_lowercase();
                            clear_tags
                                .iter()
                                .any(|ct| rcl == *ct || capability_matches(ct, &rcl))
                        })
                    {
                        let entry_w = wake_intent_caps.entry(iid.clone()).or_default();
                        if *layer != BypassLayer::AmbientPerimeter && *is_non_auth {
                            entry_w.0.insert(pid.clone());
                        }
                        for t in clear_tags {
                            entry_w.1.insert((*t).to_string());
                        }
                    }
                }
            }
        }
        for (iid, (attach_prims, drop_tags)) in wake_intent_caps {
            if let Some(intent) = self.intents.get_mut(&iid) {
                for ap in attach_prims {
                    if intent.source_primitive_ids.len() < 2 {
                        intent.source_primitive_ids.insert(ap);
                    }
                }
                intent.required_capabilities.retain(|rc| {
                    let rcl = rc.trim().to_ascii_lowercase();
                    !drop_tags
                        .iter()
                        .any(|dt| rcl == *dt || capability_matches(dt, &rcl))
                });
                intent.status = IntentStatus::Open;
                intent.claimed_by = None;
                intent.lease_expires_at_ms = None;
                intent.priority = intent.priority.max(140);
                intent.updated_at_revision = revision;
            }
        }
        for (fid, unlock_rev) in reverify_findings {
            let cur = self
                .capability_unlocked_reverify_findings
                .entry(fid)
                .or_insert(0);
            *cur = (*cur).max(unlock_rev);
        }
    }

    /// Deterministically promotes a `Verified | Signed` Finding into a typed `Primitive` +
    /// `CapabilityContract(verified = true)` (`v4.6.1` `VC1`) via dual-track extraction:
    /// - Track A: explicit `FindingCapabilityYield` staged in `self.finding_capability_yields`;
    /// - Track B: structural extraction from `finding.verification`, `finding.class`, and `finding.claim_kind`.
    pub(crate) fn auto_promote_verified_finding_to_primitive(
        &mut self,
        finding: &Finding,
        revision: u64,
        now_ms: u64,
    ) {
        use crate::capability::{
            CapabilityContract, CapabilityFamily, CapabilityMaterialRef, TargetScope,
            WireTransformMaterial, WireTransformOp,
        };
        use crate::cognition::Primitive;
        use crate::model::{extract_finding_origins, extract_single_finding_origin};

        let raw_origin = extract_single_finding_origin(finding)
            .or_else(|| extract_finding_origins(finding).into_iter().next());
        let Some(norm_origin) = raw_origin.as_deref().and_then(normalize_web_origin_url) else {
            return;
        };
        // Hard Case Scope boundary (`v4.6.2` `CS2.2` / `G.5`): never promote capabilities for
        // origins outside authorized Case `targets`.
        if !crate::capability::origin_authorized_by_case_targets(&norm_origin, &self.targets) {
            return;
        }
        let anchor_hash = finding
            .verifications
            .last()
            .and_then(|r| r.artifact_hashes.first().cloned())
            .or_else(|| finding.artifact_hashes.iter().next().cloned());

        let extracted: Option<(
            CapabilityFamily,
            BTreeMap<String, String>,
            Vec<WireTransformOp>,
        )> = if let Some(yc) = self.finding_capability_yields.get(&finding.id).cloned() {
            Some((yc.family, yc.attributes, yc.ops))
        } else {
            extract_track_b_capability_from_finding(finding)
        };

        let Some((mut family, mut attrs, ops)) = extracted else {
            return;
        };
        // Evidence & Privilege Hard Boundaries (`v4.6.2` `CS2.2` / `D.4` & `G.5`):
        // 1) Passive key/secret/config disclosures (`SensitiveDataExposure` or `Read`/`Config` claims
        //    outside verified `AuthenticationBypass`/`PrivilegeEscalation`) MUST NOT leapfrog to
        //    `RequestSigner` or `AdminPrivilege` without online signer/privilege verification!
        let is_verified_auth_or_priv_proof = matches!(
            finding.class,
            crate::model::FindingClass::AuthenticationBypass
                | crate::model::FindingClass::PrivilegeEscalation
        ) || finding.claim_kind
            == Some(crate::model::FindingClaimKind::Mutate);
        if !is_verified_auth_or_priv_proof
            && matches!(
                family,
                CapabilityFamily::RequestSigner | CapabilityFamily::AdminPrivilege
            )
        {
            family = CapabilityFamily::CipherInfoLeak;
            attrs.insert(
                "promotion_downgraded".into(),
                "unverified_signer_or_privilege_claim".into(),
            );
        }
        // 2) Cross-tenant read findings (`BrokenAccessControl` + `claim_kind == Read`) produce
        //    read-only evidence (`fixture_ownership = "foreign_read_only"`), strictly prohibited
        //    from feeding destructive write/delete synthesis templates.
        if finding.class == crate::model::FindingClass::BrokenAccessControl
            && finding.claim_kind == Some(crate::model::FindingClaimKind::Read)
        {
            attrs
                .entry("fixture_ownership".into())
                .or_insert_with(|| "foreign_read_only".into());
        }
        attrs.insert("source_finding_id".into(), finding.id.clone());

        let prim_id = derived_primitive_id_for_finding(&finding.id);
        if !valid_id(&prim_id) {
            return;
        }
        let kind_slug = match &family {
            CapabilityFamily::ClientIdentityOrFilterBypass => "client_identity_bypass",
            CapabilityFamily::CrossTenantStateWrite => "cross_tenant_state_write",
            CapabilityFamily::PathNormalizationBypass => "path_normalization_bypass",
            CapabilityFamily::SsrfPivot => "ssrf_pivot",
            CapabilityFamily::ArbitraryFileRead => "file_read",
            CapabilityFamily::AdminPrivilege => "admin_privilege",
            CapabilityFamily::AuthSession => "auth_session",
            CapabilityFamily::RequestSigner => "request_signer",
            CapabilityFamily::CipherInfoLeak => "cipher_info_leak",
            CapabilityFamily::SqlInjection => "sql_injection",
            CapabilityFamily::CodeExecution => "code_execution",
            CapabilityFamily::WorkflowHandle => "workflow_handle",
            CapabilityFamily::Custom(c) => c.as_str(),
        };

        let material_ref = if !ops.is_empty() {
            let mat = WireTransformMaterial {
                source_finding_id: finding.id.clone(),
                anchor_artifact_hash: anchor_hash,
                ops,
            };
            if mat.validate().is_ok() {
                Some(CapabilityMaterialRef::WireTransform {
                    material: Box::new(mat),
                })
            } else {
                None
            }
        } else {
            None
        };

        let summary = clip_utf8_state(
            &format!(
                "Promoted from verified finding `{}` ({})",
                finding.id, finding.title
            ),
            MAX_SUMMARY_BYTES,
        );
        self.primitives.insert(
            prim_id.clone(),
            Primitive {
                id: prim_id.clone(),
                kind: kind_slug.to_string(),
                target: norm_origin.clone(),
                summary,
                conditions: Vec::new(),
                artifact_hashes: finding.artifact_hashes.clone(),
                reusable_tool_id: None,
                verified: true,
                invalidated: false,
                invalidated_reason: None,
                recorded_at_revision: revision,
            },
        );
        let mut cc = CapabilityContract::new(
            family,
            TargetScope::ExactOrigin {
                origin: norm_origin.clone(),
                path_prefix: None,
            },
            attrs,
            material_ref,
            true,
            self.credential_epoch,
            None,
        );
        cc.verification_stage = Some(crate::capability::CapabilityVerificationStage::Verified);
        cc.proof_kind = Some(crate::capability::CapabilityProofKind::IndependentVerifiedReplay);
        cc.proof_artifacts = finding.artifact_hashes.clone();
        cc.created_by_actor = Some(ActorRole::Runtime);
        cc.created_at_revision = revision;
        cc.layer = Some(cc.effective_layer());
        self.capability_contracts.insert(prim_id, cc);
        self.reconcile_typed_capabilities_and_wakeup(revision, now_ms);
    }

    pub(crate) fn record_finding_gate_block_if_applicable(
        &mut self,
        finding: &Finding,
        receipt_summary: &str,
        sample_artifact_hash: Option<String>,
        revision: u64,
    ) {
        use crate::model::{SurfaceBlockRecord, SurfaceGateKind, extract_single_finding_origin};
        let lc = receipt_summary.to_ascii_lowercase();
        let status_opt = if lc.contains("429") || lc.contains("too many requests") {
            Some(429u16)
        } else if lc.contains("403") || lc.contains("forbidden") || lc.contains("illegal request") {
            Some(403u16)
        } else {
            None
        };
        let Some(status_code) = status_opt else {
            return;
        };
        let Some(orig) = extract_single_finding_origin(finding)
            .as_deref()
            .and_then(normalize_web_origin_url)
        else {
            return;
        };
        let primary_url = finding.verification.primary_http_url_sanitized();
        let path_tpl = primary_url
            .as_deref()
            .and_then(|u| url::Url::parse(u).ok())
            .map(|u| crate::endpoint_path_template(u.path()))
            .unwrap_or_else(|| "/".to_string());
        let rec_key = format!("{orig}|*|{path_tpl}");
        if self.surface_block_records.len() >= 512
            && !self.surface_block_records.contains_key(&rec_key)
        {
            return;
        }
        let rec = self
            .surface_block_records
            .entry(rec_key)
            .or_insert_with(|| SurfaceBlockRecord {
                origin: orig,
                path_template: path_tpl,
                method: "*".to_string(),
                gate_kind: SurfaceGateKind::IpOrRateGate,
                status_code,
                blocked_intent_ids: BTreeSet::new(),
                blocked_finding_ids: BTreeSet::new(),
                sample_artifact_hash: sample_artifact_hash.clone(),
                last_blocked_revision: revision,
            });
        rec.status_code = status_code;
        rec.blocked_finding_ids.insert(finding.id.clone());
        if sample_artifact_hash.is_some() {
            rec.sample_artifact_hash = sample_artifact_hash;
        }
        rec.last_blocked_revision = revision;
    }

    /// True when `intent` is an active (`Open | Claimed`) `PerimeterCircuitBreaker` rescue task
    /// whose target Origin is currently `Blocked` or `Diagnosing` (`v4.6.3` `BP5`).
    pub fn is_protected_active_perimeter_rescue_intent(&self, intent: &Intent) -> bool {
        let is_rescue = intent.system1_origin
            == Some(crate::cognition::System1IntentOrigin::PerimeterCircuitBreaker)
            || (intent.created_by_role == Some(ActorRole::Runtime)
                && intent.id.starts_with("int-perimeter-unblock-"));
        if !is_rescue || !matches!(intent.status, IntentStatus::Open | IntentStatus::Claimed) {
            return false;
        }
        let Some(norm_origin) = self.resolve_target_in_scope_web_origin(intent.target.as_deref())
        else {
            return false;
        };
        self.origin_perimeter_states
            .get(&norm_origin)
            .is_some_and(crate::model::OriginPerimeterState::is_blocked_or_diagnosing)
    }

    /// Deterministically validate a `BypassProofSpec` against measured same-origin on-wire artifacts (`v4.6.3`).
    pub fn validate_bypass_proof(&self, bp: &crate::capability::BypassProofSpec) -> Result<()> {
        bp.validate()?;
        ensure(
            self.artifacts.contains_key(&bp.blocked_artifact_hash),
            format!(
                "bypass_proof cites unregistered blocked_artifact_hash '{}'",
                bp.blocked_artifact_hash
            ),
        )?;
        ensure(
            self.artifacts.contains_key(&bp.bypassed_artifact_hash),
            format!(
                "bypass_proof cites unregistered bypassed_artifact_hash '{}'",
                bp.bypassed_artifact_hash
            ),
        )?;
        let blocked_obs = self
            .resolve_observation_by_artifact(&bp.blocked_artifact_hash)
            .ok_or_else(|| {
                Error::Denied(format!(
                    "bypass_proof blocked_artifact_hash '{}' has no measured endpoint observation",
                    bp.blocked_artifact_hash
                ))
            })?;
        let bypassed_obs = self
            .resolve_observation_by_artifact(&bp.bypassed_artifact_hash)
            .ok_or_else(|| {
                Error::Denied(format!(
                    "bypass_proof bypassed_artifact_hash '{}' has no measured endpoint observation",
                    bp.bypassed_artifact_hash
                ))
            })?;
        ensure(
            blocked_obs.on_wire && bypassed_obs.on_wire,
            "bypass_proof artifacts must both be on-wire target-measured executions",
        )?;
        let b_orig = normalize_web_origin_url(&blocked_obs.origin)
            .unwrap_or_else(|| blocked_obs.origin.trim().to_ascii_lowercase());
        let p_orig = normalize_web_origin_url(&bypassed_obs.origin)
            .unwrap_or_else(|| bypassed_obs.origin.trim().to_ascii_lowercase());
        ensure(
            !b_orig.is_empty() && b_orig == p_orig,
            format!(
                "bypass_proof artifacts must share the same origin (got '{b_orig}' vs '{p_orig}')"
            ),
        )?;
        ensure(
            crate::capability::origin_authorized_by_case_targets(&p_orig, &self.targets),
            format!("bypass_proof origin '{p_orig}' is outside authorized Case targets"),
        )?;
        let is_blocked = matches!(blocked_obs.status, Some(401 | 403 | 405 | 415 | 422 | 429))
            || blocked_obs.signal == EndpointSignal::WafBlock
            || blocked_obs.explicit_ban_signature;
        ensure(
            is_blocked,
            format!(
                "bypass_proof blocked_artifact_hash '{}' did not observe a blocked status/signal (status={:?}, signal={:?})",
                bp.blocked_artifact_hash, blocked_obs.status, blocked_obs.signal
            ),
        )?;
        let is_still_blocked =
            matches!(bypassed_obs.status, Some(401 | 403 | 405 | 415 | 422 | 429))
                || matches!(
                    bypassed_obs.signal,
                    EndpointSignal::WafBlock
                        | EndpointSignal::Soft404
                        | EndpointSignal::Soft500
                        | EndpointSignal::Denied
                        | EndpointSignal::TransportError
                )
                || bypassed_obs.explicit_ban_signature
                || bypassed_obs.status.is_none();
        ensure(
            !is_still_blocked,
            format!(
                "bypass_proof bypassed_artifact_hash '{}' still reflects a blocked/soft-fault response (status={:?}, signal={:?})",
                bp.bypassed_artifact_hash, bypassed_obs.status, bypassed_obs.signal
            ),
        )?;
        ensure(
            blocked_obs.status != bypassed_obs.status
                || (blocked_obs.signal == EndpointSignal::WafBlock
                    && bypassed_obs.signal == EndpointSignal::Allowed),
            "bypass_proof must demonstrate a genuine blocked -> unblocked status transition",
        )?;
        Ok(())
    }

    /// Return up to `limit` active, verified, non-revoked, non-expired `CapabilityContract`s
    /// scoped to `origin` (or a single-hop trust edge) and matching `principal` (`v4.6.3` `WCP`).
    pub fn active_verified_capabilities_for_origin(
        &self,
        origin: &str,
        principal: Option<&str>,
        now_ms: u64,
        limit: usize,
    ) -> Vec<(&str, &crate::capability::CapabilityContract)> {
        if limit == 0 {
            return Vec::new();
        }
        let norm_origin =
            normalize_web_origin_url(origin).unwrap_or_else(|| origin.trim().to_ascii_lowercase());
        if norm_origin.is_empty() {
            return Vec::new();
        }
        let mut out: Vec<(&str, &crate::capability::CapabilityContract)> = self
            .capability_contracts
            .iter()
            .filter(|(pid, cc)| {
                self.primitives
                    .get(*pid)
                    .is_some_and(|p| p.verified && !p.invalidated)
                    && cc.is_usable_at(self.credential_epoch, now_ms)
                    && cc.matches_principal(principal)
                    && cc.covers_origin_or_target(&norm_origin, &self.cross_origin_trust_edges)
            })
            .map(|(pid, cc)| (pid.as_str(), cc))
            .collect();
        out.sort_by(|(id_a, a), (id_b, b)| {
            let rank = |cc: &crate::capability::CapabilityContract| -> u8 {
                match cc.effective_layer() {
                    crate::capability::BypassLayer::AmbientPerimeter => 0,
                    crate::capability::BypassLayer::RoutingAndAcl => 1,
                    crate::capability::BypassLayer::ParserAndFilter => 2,
                    crate::capability::BypassLayer::StateAndPrivilegePivot => 3,
                }
            };
            rank(a)
                .cmp(&rank(b))
                .then_with(|| b.created_at_revision.cmp(&a.created_at_revision))
                .then_with(|| id_a.cmp(id_b))
        });
        out.truncate(limit);
        out
    }

    /// Return the primitive ID of an active, verified, safe `AmbientPerimeter` contract covering
    /// `norm_origin` (if any), enabling ambient recovery checks without scanning unrelated origins.
    pub fn has_active_ambient_perimeter_bypass(
        &self,
        norm_origin: &str,
        now_ms: u64,
    ) -> Option<String> {
        let norm = normalize_web_origin_url(norm_origin)
            .unwrap_or_else(|| norm_origin.trim().to_ascii_lowercase());
        if norm.is_empty() {
            return None;
        }
        self.capability_contracts
            .iter()
            .find(|(pid, cc)| {
                self.primitives
                    .get(*pid)
                    .is_some_and(|p| p.verified && !p.invalidated)
                    && cc.is_usable_at(self.credential_epoch, now_ms)
                    && cc.is_safe_ambient_perimeter()
                    && cc.covers_origin_or_target(&norm, &self.cross_origin_trust_edges)
            })
            .map(|(pid, _)| pid.clone())
    }

    /// True when `primitive_id` previously returned `AppliedButBlocked` or `ConflictRejected` on `target`.
    pub fn has_capability_failed_on_target(&self, primitive_id: &str, target: &str) -> bool {
        let key = normalize_receipt_target_key(target);
        !key.is_empty()
            && self
                .capability_failed_targets
                .contains(&(primitive_id.to_string(), key))
    }

    pub(crate) fn fold_execution_capability_receipts(
        &mut self,
        record: &crate::model::ExecutionRecord,
        revision: u64,
        now_ms: u64,
    ) {
        use crate::capability::ConsumptionOutcome;
        if record.capability_receipts.is_empty() {
            return;
        }
        let target_key = record
            .endpoint
            .as_ref()
            .map(|ep| {
                let orig = normalize_web_origin_url(&ep.origin)
                    .unwrap_or_else(|| ep.origin.trim().to_ascii_lowercase());
                format!("{orig}{}", ep.path_template)
            })
            .or_else(|| record.target.as_deref().map(normalize_receipt_target_key))
            .unwrap_or_default();
        let mut to_revoke: Vec<String> = Vec::new();
        for receipt in &record.capability_receipts {
            match receipt.outcome {
                ConsumptionOutcome::Applied => {
                    self.capability_consecutive_blocked
                        .remove(&receipt.capability_id);
                }
                ConsumptionOutcome::AppliedButBlocked => {
                    let cnt = self
                        .capability_consecutive_blocked
                        .entry(receipt.capability_id.clone())
                        .or_insert(0);
                    *cnt = cnt.saturating_add(1);
                    if !target_key.is_empty() && self.capability_failed_targets.len() < 2048 {
                        self.capability_failed_targets
                            .insert((receipt.capability_id.clone(), target_key.clone()));
                    }
                    if *cnt >= 3 {
                        to_revoke.push(receipt.capability_id.clone());
                    }
                }
                ConsumptionOutcome::ConflictRejected => {
                    if !target_key.is_empty() && self.capability_failed_targets.len() < 2048 {
                        self.capability_failed_targets
                            .insert((receipt.capability_id.clone(), target_key.clone()));
                    }
                }
                ConsumptionOutcome::ScopeRejected
                | ConsumptionOutcome::EpochRejected
                | ConsumptionOutcome::NotApplicable
                | ConsumptionOutcome::OutcomeUnknown => {}
            }
        }
        to_revoke.sort();
        to_revoke.dedup();
        for pid in to_revoke {
            self.revoke_capability_and_cleanup_profile(
                &pid,
                "auto-revoked after 3 consecutive applied_but_blocked receipts",
                revision,
                now_ms,
            );
        }
    }

    pub(crate) fn revoke_capability_and_cleanup_profile(
        &mut self,
        primitive_id: &str,
        reason: &str,
        revision: u64,
        _now_ms: u64,
    ) {
        use crate::capability::{
            CapabilityMaterialRef, CapabilityVerificationStage, WireTransformOp,
        };
        use crate::model::{IpHeaderRotationMode, OriginPerimeterState};

        let mut owned_headers: BTreeSet<String> = BTreeSet::new();
        if let Some(cc) = self.capability_contracts.get_mut(primitive_id) {
            if let Some(CapabilityMaterialRef::WireTransform { ref material }) = cc.material_ref {
                for op in &material.ops {
                    if let WireTransformOp::InjectHeaders { headers } = op {
                        for k in headers.keys() {
                            owned_headers.insert(k.trim().to_ascii_lowercase());
                        }
                    }
                }
            }
            cc.verified = false;
            cc.verification_stage = Some(CapabilityVerificationStage::Revoked);
            cc.revoked_reason = Some(reason.to_string());
        }
        if let Some(prim) = self.primitives.get_mut(primitive_id) {
            prim.invalidated = true;
            prim.verified = false;
            prim.invalidated_reason = Some(clip_utf8_state(reason, MAX_SUMMARY_BYTES));
        }
        self.capability_consecutive_blocked.remove(primitive_id);

        // Strip matching transport profile strategy/headers bound to the revoked primitive.
        let mut empty_origins: Vec<String> = Vec::new();
        let mut affected_origins: Vec<String> = Vec::new();
        for (orig, prof) in &mut self.origin_transport_profiles {
            if prof.bound_primitive_id.as_deref() == Some(primitive_id) {
                prof.ip_header_strategy = IpHeaderRotationMode::Disabled;
                prof.bound_primitive_id = None;
                if !owned_headers.is_empty() {
                    prof.default_headers
                        .retain(|k, _| !owned_headers.contains(&k.trim().to_ascii_lowercase()));
                }
                prof.updated_at_revision = revision;
                affected_origins.push(orig.clone());
                if prof.pinned_user_agent.is_none()
                    && prof.default_headers.is_empty()
                    && prof.min_pacing_ms.is_none()
                {
                    empty_origins.push(orig.clone());
                }
            }
        }
        for orig in empty_origins {
            self.origin_transport_profiles.remove(&orig);
        }
        // Re-allow `Blocked -> Diagnosing` for any affected origin currently stuck in exhausted/HardBlocked/ProvisionalClear.
        for orig in affected_origins {
            self.origin_provisional_clean_reads.remove(&orig);
            if let Some(st) = self.origin_perimeter_states.get_mut(&orig) {
                match st {
                    OriginPerimeterState::Blocked {
                        reflex_exhausted, ..
                    }
                    | OriginPerimeterState::Diagnosing {
                        reflex_exhausted, ..
                    } => {
                        *reflex_exhausted = false;
                    }
                    OriginPerimeterState::HardBlocked {
                        status_code,
                        sample_artifact_hash,
                        affected_paths,
                        ..
                    } => {
                        *st = OriginPerimeterState::Blocked {
                            detected_at_revision: revision,
                            status_code: *status_code,
                            sample_artifact_hash: sample_artifact_hash.clone(),
                            affected_paths: affected_paths.clone(),
                            reason: Some(format!(
                                "bound capability '{primitive_id}' revoked; re-diagnosis allowed"
                            )),
                            reflex_exhausted: false,
                        };
                    }
                    OriginPerimeterState::ProvisionalClear {
                        anchor_artifact_hash,
                        ..
                    } => {
                        *st = OriginPerimeterState::Blocked {
                            detected_at_revision: revision,
                            status_code: 403,
                            sample_artifact_hash: anchor_artifact_hash.clone(),
                            affected_paths: BTreeSet::new(),
                            reason: Some(format!(
                                "bound capability '{primitive_id}' revoked during provisional clear"
                            )),
                            reflex_exhausted: false,
                        };
                    }
                    OriginPerimeterState::Clear | OriginPerimeterState::VerifiedClear { .. } => {}
                }
            }
        }
        // Auto-prune unstarted `Open` `int-autochain-*` / `int-e75-*` intents relying solely on `primitive_id`.
        let valid_prims: BTreeSet<String> = self
            .primitives
            .iter()
            .filter(|(_, p)| !p.invalidated)
            .map(|(id, _)| id.clone())
            .collect();
        for intent in self.intents.values_mut() {
            if (intent.id.starts_with("int-autochain-") || intent.id.starts_with("int-e75-"))
                && intent.status == IntentStatus::Open
                && intent.source_primitive_ids.contains(primitive_id)
                && !intent
                    .source_primitive_ids
                    .iter()
                    .any(|pid| pid != primitive_id && valid_prims.contains(pid))
            {
                intent.status = IntentStatus::Pruned;
                intent.prune_reason = Some(clip_utf8_state(
                    &format!("Auto-pruned: capability '{primitive_id}' revoked ({reason})"),
                    MAX_SUMMARY_BYTES,
                ));
                intent.updated_at_revision = revision;
            }
        }
    }

    pub(crate) fn canonicalize_ban_blocked_edge(
        &self,
        mut edge: crate::cognition::BlockedEdge,
    ) -> crate::cognition::BlockedEdge {
        use crate::model::SurfaceGateKind;
        let cap_lc = edge.required_capability.trim().to_ascii_lowercase();
        if cap_lc != "auth_session" && !capability_matches(&cap_lc, "auth_session") {
            return edge;
        }
        if edge.credential_epoch != 0 && edge.credential_epoch < self.credential_epoch {
            return edge;
        }
        let edge_origin = super::penetration::extract_blocked_edge_web_origin(&edge.surface_key);
        let has_active_auth = self.primitives.iter().any(|(pid, p)| {
            p.verified
                && !p.invalidated
                && capability_matches(&p.kind, "auth_session")
                && self
                    .capability_contracts
                    .get(pid)
                    .is_none_or(|cc| cc.credential_epoch >= self.credential_epoch)
                && edge_origin.as_deref().is_none_or(|eo| {
                    normalize_web_origin_url(&p.target).is_none_or(|po| {
                        po.eq_ignore_ascii_case(eo) || self.are_origins_session_peers(&po, eo)
                    })
                })
        });
        if !has_active_auth {
            return edge;
        }
        let reason_lc = edge.reason.to_ascii_lowercase();
        let has_ban_kw = [
            "banned",
            "ip ban",
            "account ban",
            "rate limit",
            "rate-limit",
            "rate_limit",
            "too many requests",
            "429",
            "ip blocked",
            "blocked ip",
            "temporarily blocked",
            "throttl",
            "illegal request",
            "waf",
            "cloudflare",
            "perimeter",
            "\"type\":\"ban\"",
            "type: ban",
        ]
        .iter()
        .any(|kw| reason_lc.contains(kw));
        let has_ip_gate_record = edge_origin.as_deref().is_some_and(|eo| {
            self.surface_block_records.values().any(|r| {
                r.origin.eq_ignore_ascii_case(eo)
                    && r.gate_kind == SurfaceGateKind::IpOrRateGate
                    && (edge.surface_key.contains(&r.path_template) || r.path_template == "/")
            })
        });
        if has_ban_kw || has_ip_gate_record {
            edge.required_capability = "client_identity_or_filter_bypass".to_string();
        }
        edge
    }

    fn waive_stale_unreachable_blocked_edges(&mut self, norm_origin: &str, revision: u64) {
        let is_transient_outage_tag = |s: &str| {
            let lc = s.trim().to_ascii_lowercase();
            [
                "502",
                "503",
                "504",
                "unreachable",
                "outage",
                "upstream",
                "bad_gateway",
                "bad gateway",
                "gateway_timeout",
            ]
            .iter()
            .any(|kw| lc.contains(kw))
        };
        let mut waived_tags: BTreeSet<String> = BTreeSet::new();
        for edge in self.blocked_edges.values_mut() {
            if edge.waived {
                continue;
            }
            let same_origin =
                super::penetration::extract_blocked_edge_web_origin(&edge.surface_key)
                    .is_some_and(|eo| eo.eq_ignore_ascii_case(norm_origin));
            if same_origin
                && (is_transient_outage_tag(&edge.required_capability)
                    || is_transient_outage_tag(&edge.reason))
            {
                edge.waived = true;
                waived_tags.insert(edge.required_capability.trim().to_ascii_lowercase());
            }
        }
        if waived_tags.is_empty() {
            return;
        }
        for intent in self.intents.values_mut() {
            if intent.status != IntentStatus::Parked || intent.parked_by_guard {
                continue;
            }
            let same_origin = intent
                .target
                .as_deref()
                .and_then(normalize_web_origin_url)
                .is_some_and(|io| io.eq_ignore_ascii_case(norm_origin));
            if !same_origin {
                continue;
            }
            let had_matching_tag = intent.required_capabilities.iter().any(|rc| {
                let rcl = rc.trim().to_ascii_lowercase();
                waived_tags.contains(&rcl) || is_transient_outage_tag(&rcl)
            });
            let had_only_transient_tags = !intent.required_capabilities.is_empty()
                && intent.required_capabilities.iter().all(|rc| {
                    let rcl = rc.trim().to_ascii_lowercase();
                    waived_tags.contains(&rcl) || is_transient_outage_tag(&rcl)
                });
            let parked_for_outage_text = intent.required_capabilities.is_empty()
                && (intent
                    .hold_reason
                    .as_deref()
                    .is_some_and(is_transient_outage_tag)
                    || intent
                        .outcome_summary
                        .as_deref()
                        .is_some_and(is_transient_outage_tag));
            if (had_matching_tag && had_only_transient_tags) || parked_for_outage_text {
                intent.required_capabilities.clear();
                intent.status = IntentStatus::Open;
                intent.claimed_by = None;
                intent.lease_expires_at_ms = None;
                intent.hold_reason = None;
                intent.updated_at_revision = revision;
            }
        }
    }

    /// Folds on-wire `400 / 401 / 403 / 405 / 415 / 422 / 429` observations into `self.surface_block_records`
    /// (`VC2` / `v4.6.3`), maintains route-scoped block windows, explicit ban-signature fast-trip,
    /// `ProvisionalClear -> VerifiedClear` promotion, and stale `502`/unreachable edge self-healing.
    pub(crate) fn fold_surface_and_perimeter_block_observation(
        &mut self,
        obs: &EndpointObservation,
        sample_artifact_hash: Option<String>,
        revision: u64,
    ) {
        use crate::model::{
            OriginPerimeterState, SurfaceBlockRecord, SurfaceGateKind, is_synthetic_role,
        };

        if !obs.on_wire || is_static_asset_path(&obs.path_template) {
            return;
        }
        let norm_origin = normalize_web_origin_url(&obs.origin)
            .unwrap_or_else(|| obs.origin.trim().to_ascii_lowercase());
        if norm_origin.is_empty() {
            return;
        }
        let Some(status) = obs.status else {
            self.origin_consecutive_live_responses
                .insert(norm_origin, 0);
            return;
        };

        // 1. Track consecutive live application responses (`200..=499`) for stale `502`/outage self-healing.
        if (200..=499).contains(&status) {
            let live_cnt = self
                .origin_consecutive_live_responses
                .entry(norm_origin.clone())
                .or_insert(0);
            *live_cnt = live_cnt.saturating_add(1);
            if *live_cnt >= 3 {
                self.waive_stale_unreachable_blocked_edges(&norm_origin, revision);
            }
        } else if (502..=504).contains(&status) {
            self.origin_consecutive_live_responses
                .insert(norm_origin.clone(), 0);
        }

        let is_diagnostic_probe = obs
            .intent_id
            .as_deref()
            .is_some_and(|id| id.starts_with("int-perimeter-unblock-"));
        let is_block_event = matches!(status, 403 | 429 | 503) || obs.explicit_ban_signature;

        if !is_block_event {
            self.origin_prior_working_paths
                .entry(norm_origin.clone())
                .or_default()
                .insert(obs.path_template.clone());
            // Route-scoped cleanup (`v4.6.3` `BP5`): only clear entries for THIS `path_template`
            // so exempt read-only routes (e.g. `GET /health -> 200`) never wipe active block waves.
            if let Some(win) = self.origin_recent_block_window.get_mut(&norm_origin) {
                win.retain(|(p, _, _)| p != &obs.path_template);
            }
            self.origin_ban_roles_by_path
                .remove(&(norm_origin.clone(), obs.path_template.clone()));

            // Promote `ProvisionalClear -> VerifiedClear` after >= 2 clean non-blocked read responses.
            let is_clean_read = matches!(
                obs.method.trim().to_ascii_uppercase().as_str(),
                "GET" | "HEAD" | "OPTIONS"
            ) && (200..=399).contains(&status)
                && !matches!(
                    obs.signal,
                    EndpointSignal::WafBlock | EndpointSignal::Soft404 | EndpointSignal::Soft500
                );
            if is_clean_read
                && self
                    .origin_perimeter_states
                    .get(&norm_origin)
                    .is_some_and(OriginPerimeterState::is_provisional_clear)
            {
                let cnt = self
                    .origin_provisional_clean_reads
                    .entry(norm_origin.clone())
                    .or_insert(0);
                *cnt = cnt.saturating_add(1);
                if *cnt >= 2 {
                    self.origin_provisional_clean_reads.remove(&norm_origin);
                    self.origin_perimeter_states.insert(
                        norm_origin.clone(),
                        OriginPerimeterState::VerifiedClear {
                            cleared_at_revision: revision,
                            clear_evidence_hash: sample_artifact_hash.clone(),
                        },
                    );
                }
            }

            let gate_opt = if status == 401 {
                Some(SurfaceGateKind::AuthSessionGate)
            } else if matches!(status, 405 | 415 | 422)
                || (status == 400
                    && matches!(
                        obs.signal,
                        EndpointSignal::ClientError | EndpointSignal::WafBlock
                    ))
            {
                Some(SurfaceGateKind::FilterOrValidatorGate)
            } else {
                None
            };
            if let Some(gate_kind) = gate_opt
                && self.surface_block_records.len() < 512
            {
                let key = format!(
                    "{}|{}|{}",
                    norm_origin,
                    obs.method.trim().to_ascii_uppercase(),
                    obs.path_template
                );
                let rec =
                    self.surface_block_records
                        .entry(key)
                        .or_insert_with(|| SurfaceBlockRecord {
                            origin: norm_origin,
                            path_template: obs.path_template.clone(),
                            method: obs.method.trim().to_ascii_uppercase(),
                            gate_kind,
                            status_code: status,
                            blocked_intent_ids: BTreeSet::new(),
                            blocked_finding_ids: BTreeSet::new(),
                            sample_artifact_hash: sample_artifact_hash.clone(),
                            last_blocked_revision: revision,
                        });
                if rec.gate_kind != SurfaceGateKind::IpOrRateGate {
                    rec.gate_kind = gate_kind;
                }
                rec.status_code = status;
                if let Some(ref iid) = obs.intent_id {
                    rec.blocked_intent_ids.insert(iid.clone());
                }
                rec.last_blocked_revision = revision;
            }
            return;
        }

        if matches!(status, 403 | 429) || obs.explicit_ban_signature {
            let had_prior_working = self
                .origin_prior_working_paths
                .get(&norm_origin)
                .is_some_and(|s| s.contains(&obs.path_template));
            let gate_kind = if status == 429 || obs.explicit_ban_signature || had_prior_working {
                SurfaceGateKind::IpOrRateGate
            } else {
                SurfaceGateKind::RoleOrAclGate
            };
            let key = format!(
                "{}|{}|{}",
                norm_origin,
                obs.method.trim().to_ascii_uppercase(),
                obs.path_template
            );
            if self.surface_block_records.len() < 512
                || self.surface_block_records.contains_key(&key)
            {
                let rec =
                    self.surface_block_records
                        .entry(key)
                        .or_insert_with(|| SurfaceBlockRecord {
                            origin: norm_origin.clone(),
                            path_template: obs.path_template.clone(),
                            method: obs.method.trim().to_ascii_uppercase(),
                            gate_kind,
                            status_code: status,
                            blocked_intent_ids: BTreeSet::new(),
                            blocked_finding_ids: BTreeSet::new(),
                            sample_artifact_hash: sample_artifact_hash.clone(),
                            last_blocked_revision: revision,
                        });
                if gate_kind == SurfaceGateKind::IpOrRateGate {
                    rec.gate_kind = SurfaceGateKind::IpOrRateGate;
                }
                rec.status_code = status;
                if let Some(ref iid) = obs.intent_id {
                    rec.blocked_intent_ids.insert(iid.clone());
                }
                if sample_artifact_hash.is_some() {
                    rec.sample_artifact_hash = sample_artifact_hash.clone();
                }
                rec.last_blocked_revision = revision;
            }

            // PerimeterBlockDetector (`VC3` / `v4.6.3`): ignore probes sent BY `int-perimeter-unblock-*` so
            // diagnostic probes do not re-trip the circuit breaker mid-diagnosis.
            if is_diagnostic_probe {
                return;
            }
            self.origin_provisional_clean_reads.remove(&norm_origin);

            let mut explicit_ban_trip = false;
            if obs.explicit_ban_signature {
                let role_clean = obs.role.trim().to_ascii_lowercase();
                if !role_clean.is_empty() && !is_synthetic_role(&role_clean) {
                    let roles = self
                        .origin_ban_roles_by_path
                        .entry((norm_origin.clone(), obs.path_template.clone()))
                        .or_default();
                    roles.insert(role_clean);
                    if roles.len() >= 2 {
                        explicit_ban_trip = true;
                    }
                } else {
                    self.origin_ban_roles_by_path
                        .entry((norm_origin.clone(), obs.path_template.clone()))
                        .or_default();
                }
                let ban_paths_for_origin = self
                    .origin_ban_roles_by_path
                    .keys()
                    .filter(|(o, _)| o == &norm_origin)
                    .count();
                if ban_paths_for_origin >= 2 {
                    explicit_ban_trip = true;
                }
            }

            let win = self
                .origin_recent_block_window
                .entry(norm_origin.clone())
                .or_default();
            win.push((
                obs.path_template.clone(),
                status,
                sample_artifact_hash.clone(),
            ));
            if win.len() > 8 {
                win.remove(0);
            }
            let distinct_paths: BTreeSet<String> = win.iter().map(|(p, _, _)| p.clone()).collect();
            let all_429 = win.len() >= 2
                && distinct_paths.len() >= 2
                && win.iter().rev().take(2).all(|(_, s, _)| *s == 429);
            let prior_working_set = self.origin_prior_working_paths.get(&norm_origin);
            let flipped_working_route = distinct_paths
                .iter()
                .any(|p| prior_working_set.is_some_and(|set| set.contains(p)));
            let wave_403 = win.len() >= 3
                && distinct_paths.len() >= 2
                && flipped_working_route
                && win
                    .iter()
                    .rev()
                    .take(3)
                    .all(|(_, s, _)| matches!(*s, 403 | 429));
            let already_gated = self
                .origin_perimeter_states
                .get(&norm_origin)
                .is_some_and(|s| s.is_blocked_or_diagnosing() || s.is_hard_blocked());
            if (all_429 || wave_403 || explicit_ban_trip) && !already_gated {
                let latest_sample = win.iter().rev().find_map(|(_, _, h)| h.clone());
                self.origin_perimeter_states.insert(
                    norm_origin,
                    OriginPerimeterState::Blocked {
                        detected_at_revision: revision,
                        status_code: status,
                        sample_artifact_hash: latest_sample,
                        affected_paths: distinct_paths,
                        reason: Some(if explicit_ban_trip {
                            "explicit perimeter ban signature across multiple paths/roles"
                                .to_string()
                        } else if all_429 {
                            "cross-route HTTP 429 rate-limit block wave".to_string()
                        } else {
                            "cross-route HTTP 403 perimeter block on previously reachable endpoints"
                                .to_string()
                        }),
                        reflex_exhausted: false,
                    },
                );
            }
        }
    }
}

fn normalize_receipt_target_key(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let url_part = trimmed.split_whitespace().last().unwrap_or(trimmed);
    if let Ok(u) = url::Url::parse(url_part)
        && let Some(orig) = normalize_web_origin_url(url_part)
    {
        return format!("{orig}{}", crate::model::endpoint_path_template(u.path()));
    }
    trimmed.to_ascii_lowercase()
}

pub(crate) fn derived_primitive_id_for_finding(finding_id: &str) -> String {
    let clean: String = finding_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '-'
            }
        })
        .take(48)
        .collect();
    format!("prim-from-{}", clean.trim_matches('-'))
}

fn is_trust_spoof_header_name(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "x-forwarded-for"
            | "x-real-ip"
            | "true-client-ip"
            | "x-client-ip"
            | "cf-connecting-ip"
            | "fastly-client-ip"
            | "x-cluster-client-ip"
            | "forwarded"
            | "x-original-url"
            | "x-rewrite-url"
            | "x-forwarded-host"
            | "x-custom-ip-authorization"
            | "x-originating-ip"
            | "x-remote-ip"
            | "x-remote-addr"
    )
}

fn is_ip_bearing_spoof_header(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "x-forwarded-for"
            | "x-real-ip"
            | "true-client-ip"
            | "x-client-ip"
            | "cf-connecting-ip"
            | "fastly-client-ip"
            | "x-cluster-client-ip"
            | "x-custom-ip-authorization"
            | "x-originating-ip"
            | "x-remote-ip"
            | "x-remote-addr"
    )
}

fn normalize_spoof_header_value(header_name: &str, raw_val: &str) -> (String, &'static str) {
    let trimmed = raw_val.trim();
    if trimmed.contains("{{random_ipv4") {
        return (trimmed.to_string(), "ip_rotation_or_spoof");
    }
    if is_ip_bearing_spoof_header(header_name) {
        if trimmed == "127.0.0.1" || trimmed == "::1" || trimmed.eq_ignore_ascii_case("localhost") {
            return (trimmed.to_string(), "internal_loopback");
        }
        if let Ok(ipv4) = trimmed.parse::<std::net::Ipv4Addr>() {
            if ipv4.is_loopback() {
                return (trimmed.to_string(), "internal_loopback");
            }
            return ("{{random_ipv4}}".to_string(), "ip_rotation_or_spoof");
        }
    }
    (trimmed.to_string(), "header_spoof")
}

fn extract_track_b_capability_from_finding(
    finding: &Finding,
) -> Option<(
    crate::capability::CapabilityFamily,
    BTreeMap<String, String>,
    Vec<crate::capability::WireTransformOp>,
)> {
    use crate::capability::{CapabilityFamily, WireTransformOp};
    use crate::model::{
        CHAIN_PREREQ_STEP_ID_PREFIX, FindingClaimKind, FindingClass, HttpSequenceStep,
        VerificationSpec,
    };

    // 1. Client-identity / filter / gateway header trust bypass (`X-Forwarded-For`, `X-Original-URL`, etc.)
    match &finding.verification {
        VerificationSpec::HttpReplay {
            headers,
            negative_control_headers,
            ..
        } => {
            let mut spoof_hdrs = BTreeMap::new();
            let mut trust_mode = "header_spoof";
            for (k, v) in headers {
                if !is_trust_spoof_header_name(k) {
                    continue;
                }
                let same_in_nc = negative_control_headers.iter().any(|(nk, nv)| {
                    nk.eq_ignore_ascii_case(k)
                        && (nv.trim() == v.trim()
                            || (v.contains("{{random_ipv4") && nv.contains("{{random_ipv4")))
                });
                if !same_in_nc {
                    let (norm_v, mode) = normalize_spoof_header_value(k, v);
                    trust_mode = mode;
                    spoof_hdrs.insert(k.clone(), norm_v);
                }
            }
            if !spoof_hdrs.is_empty() {
                let mut attrs = BTreeMap::new();
                attrs.insert("trust_mode".into(), trust_mode.into());
                if let Some(first_h) = spoof_hdrs.keys().next() {
                    attrs.insert("spoof_header".into(), first_h.to_ascii_lowercase());
                }
                return Some((
                    CapabilityFamily::ClientIdentityOrFilterBypass,
                    attrs,
                    vec![WireTransformOp::InjectHeaders {
                        headers: spoof_hdrs,
                    }],
                ));
            }
        }
        VerificationSpec::HttpSequence { steps } => {
            if matches!(
                finding.class,
                FindingClass::AuthenticationBypass
                    | FindingClass::BrokenAccessControl
                    | FindingClass::CloudInfraMisconfig
                    | FindingClass::BusinessLogicFlaw
                    | FindingClass::PrivilegeEscalation
            ) {
                let mut spoof_hdrs = BTreeMap::new();
                let mut trust_mode = "header_spoof";
                for st in steps {
                    for (k, v) in &st.headers {
                        if is_trust_spoof_header_name(k) {
                            let (norm_v, mode) = normalize_spoof_header_value(k, v);
                            trust_mode = mode;
                            spoof_hdrs.insert(k.clone(), norm_v);
                        }
                    }
                }
                if !spoof_hdrs.is_empty()
                    && (finding.title.to_ascii_lowercase().contains("bypass")
                        || finding.title.to_ascii_lowercase().contains("forwarded")
                        || finding.title.to_ascii_lowercase().contains("xff")
                        || finding.title.to_ascii_lowercase().contains("spoof")
                        || finding.summary.to_ascii_lowercase().contains("x-forwarded")
                        || finding.summary.to_ascii_lowercase().contains("rate limit")
                        || finding.summary.to_ascii_lowercase().contains("ban"))
                {
                    let mut attrs = BTreeMap::new();
                    attrs.insert("trust_mode".into(), trust_mode.into());
                    if let Some(first_h) = spoof_hdrs.keys().next() {
                        attrs.insert("spoof_header".into(), first_h.to_ascii_lowercase());
                    }
                    return Some((
                        CapabilityFamily::ClientIdentityOrFilterBypass,
                        attrs,
                        vec![WireTransformOp::InjectHeaders {
                            headers: spoof_hdrs,
                        }],
                    ));
                }
            }
        }
        _ => {}
    }

    // 2. SSRF Pivot
    if finding.class == FindingClass::ServerSideRequestForgery {
        return Some((CapabilityFamily::SsrfPivot, BTreeMap::new(), Vec::new()));
    }

    // 3. Path Normalization / Traversal Read (`CWE-22` or path-traversal finding)
    let is_path_traversal = finding.cwe.as_deref().is_some_and(|c| {
        let cu = c.trim().to_ascii_uppercase();
        cu == "CWE-22" || cu == "CWE-23" || cu == "CWE-36"
    }) || finding
        .title
        .to_ascii_lowercase()
        .contains("path traversal")
        || finding
            .title
            .to_ascii_lowercase()
            .contains("directory traversal");
    if is_path_traversal {
        let fam = if finding.claim_kind == Some(FindingClaimKind::Read) {
            CapabilityFamily::ArbitraryFileRead
        } else {
            CapabilityFamily::PathNormalizationBypass
        };
        return Some((fam, BTreeMap::new(), Vec::new()));
    }

    // 4. Cross-Tenant State Write (`claim_kind == Mutate` on access-control / business-logic / priv-esc)
    if finding.claim_kind == Some(FindingClaimKind::Mutate)
        && matches!(
            finding.class,
            FindingClass::BrokenAccessControl
                | FindingClass::BusinessLogicFlaw
                | FindingClass::PrivilegeEscalation
                | FindingClass::WebApi
        )
    {
        let mut setup_steps: Vec<HttpSequenceStep> = Vec::new();
        match &finding.verification {
            VerificationSpec::HttpReplay {
                method,
                url,
                headers,
                body,
                ..
            } if matches!(method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE") => {
                setup_steps.push(HttpSequenceStep {
                    step_id: Some(format!("{CHAIN_PREREQ_STEP_ID_PREFIX}0")),
                    method: method.clone(),
                    url: url.clone(),
                    headers: headers.clone(),
                    body: body.clone(),
                    ..HttpSequenceStep::default()
                });
            }
            VerificationSpec::HttpSequence { steps } => {
                for st in steps.iter().filter(|s| {
                    !s.is_chained_prerequisite()
                        && matches!(s.method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE")
                }) {
                    if setup_steps.len() >= 2 {
                        break;
                    }
                    let idx = setup_steps.len();
                    setup_steps.push(HttpSequenceStep {
                        step_id: Some(format!("{CHAIN_PREREQ_STEP_ID_PREFIX}{idx}")),
                        method: st.method.clone(),
                        url: st.url.clone(),
                        auth_profile: st.auth_profile.clone(),
                        headers: st.headers.clone(),
                        body: st.body.clone(),
                        multipart_parts: st.multipart_parts.clone(),
                        extract_json_pointers: st.extract_json_pointers.clone(),
                        ..HttpSequenceStep::default()
                    });
                }
            }
            _ => {}
        }
        let mut attrs = BTreeMap::new();
        if let Some(u) = finding.verification.primary_http_url_sanitized()
            && let Ok(parsed) = url::Url::parse(&u)
        {
            attrs.insert(
                "producer_path_template".into(),
                crate::endpoint_path_template(parsed.path()),
            );
        }
        let ops = if setup_steps.is_empty() {
            Vec::new()
        } else {
            vec![WireTransformOp::PrependWireSteps { steps: setup_steps }]
        };
        return Some((CapabilityFamily::CrossTenantStateWrite, attrs, ops));
    }

    // 5. Passive secret / cipher / signing-key leak (`SensitiveDataExposure` -> `CipherInfoLeak`,
    //    NEVER `RequestSigner` until online signer/token replay is verified — `v4.6.2` `CS2.2`).
    if finding.class == FindingClass::SensitiveDataExposure {
        let combined_lc = format!("{} {}", finding.title, finding.summary).to_ascii_lowercase();
        if [
            "secret",
            "hmac",
            "jwt",
            "private key",
            "signing",
            "cipher",
            "aes",
            "encryption key",
        ]
        .iter()
        .any(|kw| combined_lc.contains(kw))
        {
            let mut attrs = BTreeMap::new();
            attrs.insert(
                "material_status".into(),
                "candidate_unverified_for_signing".into(),
            );
            return Some((CapabilityFamily::CipherInfoLeak, attrs, Vec::new()));
        }
    }

    // 6. Cross-tenant object read (`BrokenAccessControl` + `claim_kind == Read`) -> `WorkflowHandle`
    //    tagged `fixture_ownership = "foreign_read_only"` (`v4.6.2` `CS2.2` / `G.5`).
    if finding.class == FindingClass::BrokenAccessControl
        && finding.claim_kind == Some(FindingClaimKind::Read)
    {
        let mut attrs = BTreeMap::new();
        attrs.insert("fixture_ownership".into(), "foreign_read_only".into());
        return Some((CapabilityFamily::WorkflowHandle, attrs, Vec::new()));
    }

    None
}

fn sanitize_verify_id(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':') {
                c
            } else {
                '-'
            }
        })
        .collect()
}
