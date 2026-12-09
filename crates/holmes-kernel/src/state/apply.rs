use std::collections::{BTreeMap, BTreeSet};

use super::leads::clip_utf8_state;
use super::{CaseState, MAX_CASE_PROGRAM_NAMES};
use crate::cognition::{
    Gap, GapStatus, Intent, IntentAffinity, IntentKind, IntentStatus, NoteKind, RequirementSource,
    SettlementVerdict, SurfaceProfile, TacticalPhase, VersionedObject, capability_matches,
};
use crate::events::{Event, LedgerEntry};
use crate::model::{
    ActorRole, ApprovalDecision, ApprovalStatus, AssetConfidence, AssetPromotionStatus,
    CalibrationSource, CaseOperationalState, EndpointCoverageNode, EndpointObservation,
    EndpointSignal, EnvelopeVerdict, ExecutionStatus, Finding, FindingGranularity, FindingInstance,
    FindingSignoff, FindingStatus, FiveDimOperationKey, InstanceVerificationStatus,
    MAX_ENDPOINT_NODES, MAX_ENDPOINT_OBSERVATIONS_PER_EVENT, MAX_FINDING_INSTANCES,
    MAX_IMPORTED_TRAFFIC_ENTRIES, MAX_INSTANCE_ARTIFACTS, MAX_RISK_COVERAGE_ENTRIES,
    OperationPenetrationRecord, OriginFaultSignature, RiskCoverageOutcome, SeverityCandidate,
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
                );
            // A program rename reaches stopped Cases as well: its name is leak-guard data.
            let program_relink_on_stopped =
                matches!(entry.actor, ActorRole::Operator | ActorRole::Runtime)
                    && matches!(entry.event, Event::ProgramLinked { .. });
            if self.operational_state == CaseOperationalState::Stopped
                && !operator_admin_on_stopped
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
                } else {
                    policy.validate()?;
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
                for h in &record.artifact_hashes {
                    ensure(valid_hash(h), "execution artifact hash is malformed")?;
                }
                if let Some(observation) = &record.endpoint {
                    observation.validate()?;
                }
                if let Some(usage) = &record.intel_usage {
                    usage.validate()?;
                }
                self.executions.insert(record.id.clone(), record.clone());
                self.fold_intel_execution(record, entry.actor);
                if record.status == ExecutionStatus::Succeeded {
                    // #91 Item 8: fold cross-Intent reuse count (`usage_count`) on crystallized tools.
                    for tool in self.crystallized_tools.values_mut() {
                        let rel = format!("tools/{}", tool.entrypoint.trim_start_matches('/'));
                        if record.args_preview.contains(&rel) {
                            let is_cross_intent = match (&record.intent_id, &tool.source_intent_id)
                            {
                                (Some(exec_int), Some(src_int)) => exec_int != src_int,
                                _ => true,
                            };
                            if is_cross_intent {
                                tool.usage_count = tool.usage_count.saturating_add(1);
                            }
                        }
                    }
                }
                if let Some(observation) = &record.endpoint {
                    // Proxied script traffic is on the wire too, but under its own label.
                    let provenance = if record.tool.starts_with("proxy") {
                        "proxy"
                    } else {
                        "runtime"
                    };
                    let classified_obs = self.classify_and_cluster_origin_fault(observation);
                    self.index_endpoint_observation(&classified_obs, &record.artifact_hashes);
                    self.fold_endpoint_observation(&classified_obs, entry.revision, provenance);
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
                let empty_hashes = BTreeSet::new();
                for observation in observations {
                    let classified = self.classify_and_cluster_origin_fault(observation);
                    self.index_endpoint_observation(&classified, &empty_hashes);
                    self.fold_endpoint_observation(&classified, entry.revision, source);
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
                let mut stored = hypothesis.clone();
                stored.updated_at_revision = entry.revision;
                self.hypotheses.insert(stored.id.clone(), stored);
            }

            Event::CognitionNoteRecorded { note } => {
                ensure(valid_id(&note.id), "note id is invalid")?;
                ensure(
                    valid_text(&note.content, MAX_TEXT_BYTES),
                    "note content is invalid",
                )?;
                if note.kind == NoteKind::OperatorHint || note.calibrated_confirmed.is_some() {
                    ensure(
                        entry.actor == ActorRole::Operator,
                        "only Operator may record OperatorHint or calibration confirmation",
                    )?;
                }
                if !is_replay
                    && let Some(existing) = self.notes.get(&note.id)
                    && (existing.kind == NoteKind::OperatorHint
                        || existing.calibrated_confirmed.is_some())
                {
                    ensure(
                        entry.actor == ActorRole::Operator,
                        "non-Operator cannot overwrite an existing OperatorHint or calibrated note",
                    )?;
                }
                let mut stored = note.clone();
                stored.recorded_at_revision = entry.revision;
                self.notes.insert(stored.id.clone(), stored);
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
                if let Some(prev) = self.intents.get(&stored.id) {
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
                    // Lineage outlives the intents that carry it: an upsert that does not
                    // mention it keeps what the ledger already knows.
                    if stored.parent_intent_id.is_none() {
                        stored.parent_intent_id = prev.parent_intent_id.clone();
                    }
                    if stored.lineage_capsule_hash.is_none() {
                        stored.lineage_capsule_hash = prev.lineage_capsule_hash.clone();
                    }
                    if stored.attempt_count == 0 {
                        stored.attempt_count = prev.attempt_count;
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
                    if !stored.fast_settlement_only {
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
                    // Protect active Worker leases (`#42.4`, `#74.1`): a planner (`Lead` / `Strategist`)
                    // reprioritizing an in-flight intent with default `status = Open` must NOT
                    // silently revoke an unexpired lease held by a Worker — both live and on replay!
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
                    } else {
                        match stored.status {
                            IntentStatus::Claimed => {
                                if stored.claimed_by.is_none() {
                                    stored.claimed_by = prev.claimed_by.clone();
                                }
                                if stored.lease_expires_at_ms.is_none() {
                                    stored.lease_expires_at_ms = prev.lease_expires_at_ms;
                                }
                            }
                            IntentStatus::Open
                            | IntentStatus::Parked
                            | IntentStatus::HoldDeferred
                            | IntentStatus::Exhausted => {
                                stored.claimed_by = None;
                                stored.lease_expires_at_ms = None;
                            }
                            _ => {}
                        }
                    }
                }
                if stored.status == IntentStatus::HoldDeferred {
                    stored.claimed_by = None;
                    stored.lease_expires_at_ms = None;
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
                if !is_replay
                    && intent.settlement_verdict.is_some()
                    && let Some(ref verdict) = stored.settlement_verdict
                {
                    self.validate_settlement_verdict(entry.actor, &stored, verdict, 8)?;
                }
                // Migrate genuine pre-`parked_by_guard` ledgers (`#74.2`) AFTER `outcome_summary`
                // inheritance, and ONLY when the raw JSON event omitted `"parked_by_guard"`.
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
                        Some(
                            SettlementVerdict::Opaque { .. }
                                | SettlementVerdict::GateBlocked { .. }
                        )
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
                self.intents.insert(stored.id.clone(), stored);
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
                        self.is_intent_dag_ready(target_intent),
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
                    self.unlock_blocked_edges_for_capability(&prim_kind);
                    if capability_matches(&prim_kind, "auth_session") {
                        self.bump_credential_epoch(entry.revision);
                    }
                }

                // --- REACTIVE GRAPH PROPAGATION (Gated Forward Message Passing) ---
                // 1. Auto-bridge ONLY genuinely `Open` Gaps whose `required_capability` causally matches
                //    `prim_kind` AND (for session/privilege/signer or unverified primitives) whose
                //    target matches `prim_target` (`#91` Item 2).
                let allow_summary_match =
                    matches!(prim_kind.as_str(), "custom" | "capability" | "general");
                let consolidated = self.consolidated_host_set();
                let mut newly_bridged_gaps: Vec<Gap> = Vec::new();
                for gap in self.gaps.values_mut() {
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
                            )
                            || !is_verified;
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
                let bridged_ids: BTreeSet<String> =
                    newly_bridged_gaps.iter().map(|g| g.id.clone()).collect();

                // 2. Wake any Parked Intent (except StallGuard-parked intents, `#44.3`) whose
                //    `required_capabilities` or `fills_gap_ids` just unlocked on a compatible target (`#47.2`)!
                for intent in self.intents.values_mut() {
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
                        intent.source_primitive_ids.insert(prim_id.clone());
                        if intent.status == IntentStatus::Parked && !intent.parked_by_guard {
                            intent.status = IntentStatus::Open;
                            intent.claimed_by = None;
                            intent.lease_expires_at_ms = None;
                            intent.priority = intent.priority.max(85);
                            intent.escalation_tier = intent.escalation_tier.max(1);
                            intent.updated_at_revision = entry.revision;
                        }
                    }
                }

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
                                priority: 88,
                                status: IntentStatus::Open,
                                source_primitive_ids: [prim_id.clone()].into(),
                                fills_gap_ids: all_gap_ids,
                                escalation_tier: 2,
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
                // Auto-prune still-Open `int-autochain-*` intents synthesized solely from this
                // invalidated primitive so Swarm Workers never burn tokens chasing ghosts.
                for intent in self.intents.values_mut() {
                    if intent.id.starts_with("int-autochain-")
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
                    }
                }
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
                    ensure(
                        !finding.artifact_hashes.is_empty()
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
                if let Some(ref spec) = patch.verification {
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
                        let single_orig = extract_single_finding_origin(&probe_f);
                        if next_gran != FindingGranularity::EndpointLogic {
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
                        for h in &patch.add_artifact_hashes {
                            if f.artifact_hashes.len() < crate::MAX_ARTIFACT_REFS {
                                f.artifact_hashes.insert(h.clone());
                            }
                        }
                        f.primitive_ids
                            .extend(patch.add_primitive_ids.iter().cloned());
                        if let Some(ref new_ver) = patch.verification
                            && new_ver != &f.verification
                        {
                            f.verification = new_ver.clone();
                            if f.status == FindingStatus::Verified {
                                f.status = FindingStatus::Candidate;
                            }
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
                let contract_matches = receipt
                    .verification_hash
                    .as_deref()
                    .is_none_or(|vh| vh == finding.verification.canonical_hash());
                finding.verifications.push(receipt.clone());
                if contract_matches {
                    match receipt.outcome {
                        VerificationOutcome::Verified => {
                            if finding.status == FindingStatus::Candidate {
                                finding.status = FindingStatus::Verified;
                            }
                        }
                        VerificationOutcome::Falsified | VerificationOutcome::NeedsRepair => {
                            if finding.status == FindingStatus::Verified {
                                finding.status = FindingStatus::Candidate;
                            }
                        }
                        VerificationOutcome::Inconclusive
                        | VerificationOutcome::Tier1ReplayedPendingReview => {}
                    }
                }
                let finding_snap = finding.clone();
                if matches!(
                    finding_snap.status,
                    FindingStatus::Verified | FindingStatus::Signed
                ) {
                    self.auto_record_finding_risk_coverage(
                        &finding_snap,
                        &entry.actor_id,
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
                        }
                        VerificationOutcome::Falsified => {
                            inst.status = InstanceVerificationStatus::Falsified;
                        }
                        VerificationOutcome::NeedsRepair => {
                            inst.status = InstanceVerificationStatus::NeedsRepair;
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
                    cwe: parent_snapshot.cwe.clone(),
                    target: inst.location,
                    summary: inst.symptom,
                    impact: parent_snapshot.impact,
                    remediation: parent_snapshot.remediation,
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
                        .entry(norm_origin)
                        .or_default();
                    for code in canary_codes {
                        if cal.denied_codes.len() < 128 {
                            cal.denied_codes.insert(code.clone());
                        }
                        if cal.success_codes.get(&code) == Some(&CalibrationSource::System1Advisory)
                        {
                            cal.success_codes.remove(&code);
                        }
                    }
                }
            }

            Event::RiskCoverageRecorded { entry: cov } => {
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
                    self.blocked_edges.insert(key, stored);
                }
            }

            Event::OperationAxesEvaluated {
                operation,
                axes,
                evidence_hashes,
            } => {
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
                    && (self.penetration_ledger.contains_key(&norm_op)
                        || self.penetration_ledger.len() < MAX_ENDPOINT_NODES * 2)
                {
                    let auth_roles_count = self.known_auth_roles_count();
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
                    rec.last_updated_revision = entry.revision;
                    for &ax in axes {
                        rec.mark_axis_evaluated(ax);
                    }
                }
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
                        }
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
                if !code.is_empty() && code.len() <= 64 && !blocked_system1_deny {
                    let cal = self
                        .origin_envelope_calibrations
                        .entry(norm_origin)
                        .or_default();
                    match verdict {
                        EnvelopeVerdict::BusinessDenied => {
                            if cal.denied_codes.len() < 128 {
                                cal.denied_codes.insert(code.to_string());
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
                            }
                        }
                        EnvelopeVerdict::Ambiguous => {}
                    }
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
        if is_static_asset_path(&obs.path) {
            return;
        }
        self.fold_penetration_observation(obs, None, false, None, revision);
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
                // Evict one self-reported-only node if needed to make room for real wire traffic.
                if obs.on_wire
                    && let Some(evict_key) = self
                        .endpoints
                        .iter()
                        .find(|(_, n)| n.self_reported_only())
                        .map(|(k, _)| k.clone())
                {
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
        if method.vectors.len() >= crate::model::MAX_ENDPOINT_VECTORS_PER_METHOD
            && !method.vectors.contains_key(&obs.vector)
        {
            return;
        }
        let vector = method.vectors.entry(obs.vector.clone()).or_default();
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
        outcome.same_outcome_streak = if same_status_and_size {
            outcome.same_outcome_streak.saturating_add(1)
        } else {
            0
        };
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
