use std::collections::BTreeSet;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::events::{Event, LedgerEntry};
use crate::model::ActorRole;
use crate::state::CaseState;

const MAX_EVENT_QUERY_LIMIT: usize = 500;
const MAX_SUMMARY_PREVIEW_BYTES: usize = 200;

pub(super) fn clip_utf8(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_string();
    }
    let mut cut = max_bytes;
    while cut > 0 && !text.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}…", &text[..cut])
}

/// Compact metadata view of one verified ledger entry (exhaustive match, zero JSON DOM overhead).
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct EventRecordView {
    pub revision: u64,
    pub timestamp_ms: u64,
    pub actor: ActorRole,
    pub actor_id: String,
    pub event_type: String,
    pub subject_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifact_hashes: Vec<String>,
}

pub(crate) fn extract_event_record_view(entry: &LedgerEntry) -> EventRecordView {
    let mut artifacts = Vec::new();
    let (subject_id, target, summary): (String, Option<String>, String) = match &entry.event {
        Event::CaseOpened {
            case_id, objective, ..
        } => (case_id.clone(), None, objective.clone()),
        Event::ProgramLinked {
            program_id,
            focus_targets,
            ..
        } => (
            program_id.clone(),
            focus_targets.first().cloned(),
            format!("linked to asset program '{program_id}'"),
        ),
        Event::FocusTargetsUpdated {
            focus_targets,
            reason,
        } => (
            String::new(),
            focus_targets.first().cloned(),
            if focus_targets.is_empty() {
                format!("cleared focus targets: {reason}")
            } else {
                format!("focus targets -> [{}]: {reason}", focus_targets.join(", "))
            },
        ),
        Event::TargetsUpdated {
            add,
            remove_keys,
            reason,
        } => (
            String::new(),
            add.first().map(|t| t.canonical_key()),
            format!("+{} -{} targets: {reason}", add.len(), remove_keys.len()),
        ),
        Event::AssetDiscovered { asset } => {
            artifacts.extend(asset.artifact_hashes.iter().cloned());
            (
                asset.id.clone(),
                Some(asset.target.canonical_key()),
                format!(
                    "[{:?}] {} via {} ({})",
                    asset.confidence,
                    asset.target.canonical_key(),
                    asset.source,
                    asset.attribution_evidence
                ),
            )
        }
        Event::AssetDecisionRecorded {
            asset_id,
            approve,
            reason,
        } => (
            asset_id.clone(),
            None,
            format!(
                "{}: {reason}",
                if *approve { "promoted" } else { "rejected" }
            ),
        ),
        Event::PolicyUpdated { reason, .. } => (String::new(), None, reason.clone()),
        Event::CasePaused { reason }
        | Event::CaseResumed { reason }
        | Event::CaseStopped { reason }
        | Event::CaseReopened { reason } => (String::new(), None, reason.clone()),
        Event::ArtifactRegistered { meta } => {
            artifacts.push(meta.hash.clone());
            (
                meta.hash.clone(),
                None,
                format!(
                    "{} ({}, {} bytes)",
                    meta.label, meta.media_type, meta.byte_len
                ),
            )
        }
        Event::ExecutionRecorded { record } => {
            artifacts.extend(record.artifact_hashes.iter().cloned());
            (
                record.id.clone(),
                record.target.clone(),
                format!(
                    "{} [{:?}] {}",
                    record.tool, record.status, record.args_preview
                ),
            )
        }
        Event::EndpointsObserved {
            observations,
            source,
        } => {
            artifacts.extend(observations.iter().filter_map(|o| o.artifact_hash.clone()));
            (
                String::new(),
                observations.first().map(|o| o.origin.clone()),
                format!("{source}: {} endpoint observation(s)", observations.len()),
            )
        }
        Event::ApprovalRequested { request } => {
            if let Some(h) = &request.details_artifact_hash {
                artifacts.push(h.clone());
            }
            (
                request.id.clone(),
                request.target.clone(),
                format!("[{:?}] {}", request.action_class, request.summary),
            )
        }
        Event::ApprovalResolved {
            request_id,
            decision,
            ..
        } => (request_id.clone(), None, format!("{decision:?}")),
        Event::ToolCrystallized { tool } => {
            artifacts.push(tool.content_hash.clone());
            (
                tool.id.clone(),
                tool.target.clone(),
                format!("{} ({}) — {}", tool.name, tool.entrypoint, tool.description),
            )
        }
        Event::ChatMessageRecorded { message } => {
            artifacts.extend(message.artifact_hashes.iter().cloned());
            (
                message.id.clone(),
                None,
                format!("[{:?}] {}", message.role, message.content),
            )
        }
        Event::ProductModelUpserted { model } => (
            format!("{}@v{}", model.id, model.version),
            Some(model.target.clone()),
            format!("{} entries", model.entries.len()),
        ),
        Event::InvariantUpserted { invariant } => {
            artifacts.extend(invariant.artifact_hashes.iter().cloned());
            (
                format!("{}@v{}", invariant.id, invariant.version),
                Some(invariant.target.clone()),
                invariant.statement.clone(),
            )
        }
        Event::AssumptionUpserted { assumption } => {
            artifacts.extend(assumption.artifact_hashes.iter().cloned());
            (
                format!("{}@v{}", assumption.id, assumption.version),
                Some(assumption.target.clone()),
                assumption.statement.clone(),
            )
        }
        Event::HypothesisUpserted { hypothesis } => {
            artifacts.extend(hypothesis.supporting_artifacts.iter().cloned());
            artifacts.extend(hypothesis.contrary_artifacts.iter().cloned());
            (
                hypothesis.id.clone(),
                Some(hypothesis.target.clone()),
                format!("[{:?}] {}", hypothesis.status, hypothesis.title),
            )
        }
        Event::CognitionNoteRecorded { note } => {
            artifacts.extend(note.artifact_hashes.iter().cloned());
            (
                note.id.clone(),
                note.target.clone(),
                format!("[{:?}] {}", note.kind, note.content),
            )
        }
        Event::CognitionNotesBatchRecorded { notes } => {
            for n in notes {
                artifacts.extend(n.artifact_hashes.iter().cloned());
            }
            let first_id = notes
                .first()
                .map(|n| n.id.clone())
                .unwrap_or_else(|| "notes-batch".into());
            let first_target = notes.iter().find_map(|n| n.target.clone());
            (
                first_id,
                first_target,
                format!("Recorded batch of {} cognition note(s)", notes.len()),
            )
        }
        Event::GoalUpserted { goal } => (
            goal.id.clone(),
            goal.target.clone(),
            format!("[{:?}] {}", goal.status, goal.title),
        ),
        Event::IntentUpserted { intent } => (
            intent.id.clone(),
            intent.target.clone(),
            format!(
                "[{:?}/{:?} p={}] {}",
                intent.kind, intent.status, intent.priority, intent.title
            ),
        ),
        Event::IntentClaimed {
            intent_id,
            worker_id,
            ..
        } => (intent_id.clone(), None, format!("claimed by {worker_id}")),
        Event::PrimitiveRecorded { primitive } => {
            artifacts.extend(primitive.artifact_hashes.iter().cloned());
            (
                primitive.id.clone(),
                Some(primitive.target.clone()),
                format!("[{}] {}", primitive.kind, primitive.summary),
            )
        }
        Event::PrimitiveInvalidated {
            primitive_id,
            reason,
            artifact_hashes,
        } => {
            artifacts.extend(artifact_hashes.iter().cloned());
            (
                primitive_id.clone(),
                None,
                format!("[invalidated] {reason}"),
            )
        }
        Event::GapUpserted { gap } => (
            gap.id.clone(),
            Some(gap.target.clone()),
            format!("[{:?}] need: {}", gap.status, gap.required_capability),
        ),
        Event::DeadEndRecorded { dead_end } => {
            artifacts.extend(dead_end.artifact_hashes.iter().cloned());
            (
                dead_end.fingerprint.clone(),
                Some(dead_end.target.clone()),
                dead_end.reason.clone(),
            )
        }
        Event::FindingProposed { finding } => {
            artifacts.extend(finding.artifact_hashes.iter().cloned());
            (
                finding.id.clone(),
                Some(finding.target.clone()),
                format!(
                    "[{:?}/{:?}] {}",
                    finding.severity_candidate, finding.class, finding.title
                ),
            )
        }
        Event::FindingCurated { patch } => {
            artifacts.extend(patch.add_artifact_hashes.iter().cloned());
            let summary = if let Some(ref into) = patch.merged_into {
                format!("curated: merged into `{into}`")
            } else if let Some(ref r) = patch.archive_reason {
                format!("curated: archived ({r})")
            } else {
                format!(
                    "curated: updated {}",
                    patch.title.as_deref().unwrap_or(&patch.finding_id)
                )
            };
            (patch.finding_id.clone(), patch.target.clone(), summary)
        }
        Event::FindingVerified { receipt } => {
            artifacts.extend(receipt.artifact_hashes.iter().cloned());
            (
                receipt.finding_id.clone(),
                None,
                format!("[{:?}] {}", receipt.outcome, receipt.summary),
            )
        }
        Event::FindingSigned {
            finding_id,
            approved,
            reason,
        } => (
            finding_id.clone(),
            None,
            format!(
                "{}: {reason}",
                if *approved { "signed" } else { "rejected" }
            ),
        ),
        Event::FindingInstanceAppended {
            finding_id,
            instance,
        } => {
            artifacts.extend(instance.artifact_hashes.iter().cloned());
            (
                finding_id.clone(),
                Some(instance.location.clone()),
                format!("instance `{}` appended ({})", instance.id, instance.symptom),
            )
        }
        Event::FindingInstanceVerified {
            finding_id,
            instance_id,
            receipt,
        } => {
            artifacts.extend(receipt.artifact_hashes.iter().cloned());
            (
                finding_id.clone(),
                None,
                format!(
                    "instance `{instance_id}` [{:?}] {}",
                    receipt.outcome, receipt.summary
                ),
            )
        }
        Event::FindingSeverityEscalated {
            finding_id,
            instance_id,
            from,
            to,
            reason,
        } => (
            finding_id.clone(),
            None,
            format!(
                "severity {:?} -> {:?} via `{instance_id}`: {reason}",
                from, to
            ),
        ),
        Event::FindingInstanceDetached {
            finding_id,
            instance_id,
            new_finding_id,
            reason,
        } => (
            finding_id.clone(),
            None,
            format!("detached instance `{instance_id}` -> `{new_finding_id}`: {reason}"),
        ),
        Event::MindPalaceLinked { directory } => (String::new(), None, directory.clone()),
        Event::EpisodicCardImported { card } => (
            card.id.clone(),
            None,
            format!("[{:?}] {}", card.class, card.title),
        ),
        Event::IntelTaintPropagated {
            actor_id,
            intent_id,
            reason,
        } => (
            intent_id
                .clone()
                .or_else(|| actor_id.clone())
                .unwrap_or_default(),
            None,
            format!("intel taint propagated: {reason}"),
        ),
        Event::OriginBaselineCalibrated {
            origin,
            status,
            body_len,
            note,
            protocol_extractors,
            evidence_hashes,
            ..
        } => {
            artifacts.extend(evidence_hashes.iter().cloned());
            let summary = if *status == 0 && protocol_extractors.is_some() {
                format!(
                    "calibrated origin protocol extractors{}",
                    note.as_deref()
                        .map(|n| format!(": {n}"))
                        .unwrap_or_default()
                )
            } else {
                format!(
                    "calibrated baseline HTTP {status} ({body_len}B){}",
                    note.as_deref()
                        .map(|n| format!(": {n}"))
                        .unwrap_or_default()
                )
            };
            (origin.clone(), Some(origin.clone()), summary)
        }
        Event::RiskCoverageRecorded { entry: cov } => {
            artifacts.extend(cov.artifact_hashes.iter().cloned());
            (
                cov.canonical_key(),
                Some(cov.surface_key.clone()),
                format!(
                    "[{:?}] {} #{}: {}",
                    cov.outcome, cov.surface_key, cov.risk_area, cov.reason
                ),
            )
        }
        Event::TrafficImported { entries } => (
            String::new(),
            entries.first().map(|e| e.origin.clone()),
            format!("imported {} traffic endpoint observations", entries.len()),
        ),
        Event::MissionStarted {
            run_id,
            tuning_digest,
            ..
        } => (
            run_id.clone(),
            None,
            format!(
                "mission started (tuning={})",
                &tuning_digest[..tuning_digest.len().min(12)]
            ),
        ),
        Event::DirectionDeferred { deferral } => (
            deferral.id.clone(),
            Some(deferral.affected_scope.clone()),
            format!(
                "[{}] {}: {}",
                if deferral.resolved {
                    "resolved"
                } else {
                    deferral.kind.as_str()
                },
                deferral.workstream,
                deferral.reason
            ),
        ),
        Event::AnomalyLeadRecorded { lead } => {
            artifacts.extend(lead.evidence_artifact_hashes.iter().cloned());
            (
                lead.id.clone(),
                Some(lead.surface_key.clone()),
                format!(
                    "[{:?}{}] {}: {}",
                    lead.kind,
                    if lead.resolved { "/resolved" } else { "" },
                    lead.surface_key,
                    lead.summary
                ),
            )
        }
        Event::DomainFixturesUpdated {
            fixtures,
            internal_candidates,
            anonymous_public_callsites,
        } => (
            String::new(),
            fixtures.first().map(|f| f.entity_type.clone()),
            if anonymous_public_callsites.is_empty() {
                format!(
                    "updated {} domain fixture(s), {} internal target candidate(s)",
                    fixtures.len(),
                    internal_candidates.len()
                )
            } else {
                format!(
                    "updated {} domain fixture(s), {} internal target candidate(s), {} anonymous public callsite(s)",
                    fixtures.len(),
                    internal_candidates.len(),
                    anonymous_public_callsites.len()
                )
            },
        ),
        Event::BlockedEdgeUpserted { edge } => (
            edge.surface_key.clone(),
            Some(edge.surface_key.clone()),
            format!(
                "[{}need: {}] {}",
                if edge.waived { "waived/" } else { "" },
                edge.required_capability,
                edge.reason
            ),
        ),
        Event::OperationAxesEvaluated {
            operation,
            axes,
            evidence_hashes,
        } => {
            artifacts.extend(evidence_hashes.iter().cloned());
            let surface = operation.surface_label();
            let axis_names: Vec<String> = axes.iter().map(|ax| format!("{ax:?}")).collect();
            (
                surface.clone(),
                Some(surface.clone()),
                format!("[axes: {}] {surface}", axis_names.join(", ")),
            )
        }
        Event::PendingChatHoldUpserted { hold } => (
            hold.id.clone(),
            hold.host.clone(),
            format!(
                "[hold{}] {} ({})",
                if hold.active { "" } else { "/inactive" },
                hold.label,
                hold.reason
            ),
        ),
        Event::PendingChatHoldConfirmed {
            hold_id,
            rule,
            reason,
        } => (
            hold_id.clone(),
            rule.host.clone(),
            format!("confirmed hold -> ban `{}`: {reason}", rule.label),
        ),
        Event::PendingChatHoldReleased {
            path_pattern,
            host,
            tier,
            confidence,
            ..
        } => (
            path_pattern.clone(),
            host.clone(),
            format!("released pending chat hold `{path_pattern}` ({tier}/{confidence})"),
        ),
        Event::OriginEnvelopeCalibrated {
            origin,
            business_code,
            verdict,
            source,
            evidence_hashes,
        } => {
            artifacts.extend(evidence_hashes.iter().cloned());
            (
                origin.clone(),
                Some(origin.clone()),
                format!("calibrated code `{business_code}` -> {verdict:?} ({source:?})"),
            )
        }
        Event::AttemptStarted { attempt } => (
            attempt.id.clone(),
            Some(attempt.intent_id.clone()),
            format!(
                "[{:?}] intent `{}` by {} ({})",
                attempt.status, attempt.intent_id, attempt.worker_id, attempt.model_route
            ),
        ),
        Event::AttemptFinished {
            attempt_id,
            outcome,
            usage,
            tool_call_count,
            capsule_hash,
        } => {
            if let Some(ch) = capsule_hash {
                artifacts.push(ch.clone());
            }
            (
                attempt_id.clone(),
                None,
                format!(
                    "[{:?}] tools={} tokens={}",
                    outcome, tool_call_count, usage.total_tokens
                ),
            )
        }
        Event::EvidenceLinked { links } => {
            artifacts.extend(links.iter().map(|l| l.artifact_hash.clone()));
            let first_subj = links
                .first()
                .map(|l| l.subject.index_key())
                .unwrap_or_default();
            (
                first_subj,
                None,
                format!("linked {} evidence relation(s)", links.len()),
            )
        }
        Event::AttemptSettlementCommitted { commit } => {
            if let Some(ref ch) = commit.capsule_hash {
                artifacts.push(ch.clone());
            }
            artifacts.extend(commit.intent_after.evidence_artifact_hashes.iter().cloned());
            for cov in &commit.risk_coverage {
                artifacts.extend(cov.artifact_hashes.iter().cloned());
            }
            for (_, _, ev) in &commit.axes_evaluated {
                artifacts.extend(ev.iter().cloned());
            }
            for de in &commit.dead_ends {
                artifacts.extend(de.artifact_hashes.iter().cloned());
            }
            for lead in &commit.anomaly_leads {
                artifacts.extend(lead.evidence_artifact_hashes.iter().cloned());
            }
            for note in &commit.recon_notes {
                artifacts.extend(note.artifact_hashes.iter().cloned());
            }
            for link in &commit.evidence_links {
                artifacts.push(link.artifact_hash.clone());
            }
            (
                commit.attempt_id.clone(),
                commit.intent_after.target.clone(),
                format!(
                    "settled intent `{}` -> {:?} (attempt {:?})",
                    commit.intent_id, commit.intent_after.status, commit.attempt_outcome
                ),
            )
        }
        Event::OobCanaryRegistered { canary } => {
            if let Some(ref dh) = canary.delivery_artifact_hash {
                artifacts.push(dh.clone());
            }
            (
                canary.token.clone(),
                canary.target_surface.clone(),
                format!("registered OOB canary `{}`", canary.token),
            )
        }
        Event::OobCallbackHit { token, hit } => {
            artifacts.push(hit.callback_artifact_hash.clone());
            (
                token.clone(),
                None,
                format!(
                    "OOB callback hit `{}` via {} from {}",
                    hit.hit_id, hit.protocol, hit.source_ip
                ),
            )
        }
        Event::WirePlanExecuted { execution } => {
            artifacts.extend(execution.all_artifact_hashes());
            (
                execution.id.clone(),
                execution
                    .step_receipts
                    .last()
                    .map(|r| r.resolved_url.clone()),
                format!(
                    "wire plan `{}` ({}) -> {:?} ({} step receipts)",
                    execution.plan_id,
                    execution.id,
                    execution.status,
                    execution.step_receipts.len()
                ),
            )
        }
        Event::WirePlanCrystallized {
            plan,
            source_execution_ids,
        } => (
            plan.plan_id.clone(),
            plan.steps.last().map(|s| s.request.url.clone()),
            format!(
                "crystallized wire plan `{}` ({} steps from {} executions)",
                plan.plan_id,
                plan.steps.len(),
                source_execution_ids.len()
            ),
        ),
        Event::DifferentialExperimentRecorded { record } => {
            for h in [
                record.baseline_artifact_hash.as_ref(),
                record.perturbation_artifact_hash.as_ref(),
                record.readback_artifact_hash.as_ref(),
            ]
            .into_iter()
            .flatten()
            {
                artifacts.push(h.clone());
            }
            (
                record.id.clone(),
                Some(record.experiment.baseline_arm.request.url.clone()),
                format!(
                    "differential experiment `{}` on `{}` -> {:?}: {}",
                    record.id, record.experiment.hypothesis_id, record.verdict, record.summary
                ),
            )
        }
        Event::PendingMicroCriticUpserted { record } => {
            artifacts.extend(record.evidence_artifact_hashes.iter().cloned());
            (
                record.id.clone(),
                Some(record.intent_id.clone()),
                format!(
                    "micro-critic `{}` on intent `{}` -> {:?} (slot_released={})",
                    record.id, record.intent_id, record.status, record.browser_slot_released
                ),
            )
        }
        Event::FindingPreflightRecorded {
            finding_id,
            receipt,
        } => {
            artifacts.extend(receipt.artifact_hashes.iter().cloned());
            (
                finding_id.clone(),
                None,
                format!("[preflight:{:?}] {}", receipt.outcome, receipt.summary),
            )
        }
        Event::ParameterDataflowObserved {
            execution_id,
            resp_body_keys,
            secret_refs,
        } => (
            execution_id.clone(),
            None,
            format!(
                "dataflow observed ({} resp keys, {} secret refs)",
                resp_body_keys.len(),
                secret_refs.len()
            ),
        ),
        Event::WorkflowStateGraphUpserted { graph } => (
            graph.workflow_id.clone(),
            None,
            format!(
                "workflow state graph `{}` ({} states, {} transitions, {} invariants)",
                graph.workflow_id,
                graph.states.len(),
                graph.transitions.len(),
                graph.invariants.len()
            ),
        ),
        Event::WorkflowTransitionCoverageRecorded { entry } => (
            entry.workflow_id.clone(),
            None,
            format!(
                "workflow transition `{}` ({} via {} {}) [{:?}] -> {:?}",
                entry.workflow_id,
                entry.from_state,
                entry.via_op.method,
                entry.via_op.path_template,
                entry.perturbation,
                entry.status
            ),
        ),
        Event::CapabilityContractBound {
            primitive_id,
            contract,
        } => (
            primitive_id.clone(),
            None,
            format!(
                "capability contract bound to `{}` ({:?}, verified={})",
                primitive_id, contract.family, contract.verified
            ),
        ),
        Event::PrerequisiteSetBound {
            subject_kind,
            subject_id,
            prerequisites,
        } => (
            subject_id.clone(),
            None,
            format!(
                "prerequisites bound on {} `{}` ({} predicates)",
                subject_kind,
                subject_id,
                prerequisites.all_of.len()
            ),
        ),
        Event::CrossOriginTrustEdgeUpserted { edge_id, .. } => (
            edge_id.clone(),
            None,
            format!("cross-origin trust edge `{edge_id}` upserted"),
        ),
        Event::FindingChainBound {
            finding_id,
            chained_from_finding_ids,
            yields_capability,
        } => (
            finding_id.clone(),
            None,
            format!(
                "finding `{finding_id}` chain metadata bound (parents={}, yields_capability={})",
                chained_from_finding_ids.len(),
                yields_capability.is_some()
            ),
        ),
        Event::OriginTransportProfileUpserted { profile } => (
            profile.origin.clone(),
            Some(profile.origin.clone()),
            format!(
                "origin transport profile upserted for `{}` ({} default headers)",
                profile.origin,
                profile.default_headers.len()
            ),
        ),
        Event::OriginPerimeterStateUpdated { origin, state } => (
            origin.clone(),
            Some(origin.clone()),
            format!("origin `{origin}` perimeter posture -> {state:?}"),
        ),
        Event::OperatorActionUpserted { item } => {
            artifacts.extend(item.evidence_artifact_hashes.iter().cloned());
            (
                item.id.clone(),
                None,
                format!(
                    "operator action `{}` ({}, {:?}) upserted: {}",
                    item.id,
                    item.kind.kind_slug(),
                    item.priority,
                    item.title
                ),
            )
        }
        Event::OperatorActionSubmitted {
            action_id,
            submission,
        } => (
            action_id.clone(),
            submission.bound_origins.first().cloned(),
            format!(
                "operator submitted action `{action_id}` (vault={:?}, fixtures={}, targets={}, greybox={})",
                submission.vault_profile_name,
                submission.fixture_values.len(),
                submission.approved_target_keys.len(),
                submission.upgraded_to_greybox
            ),
        ),
        Event::OperatorActionVerifyStarted { action_id, .. } => (
            action_id.clone(),
            None,
            format!("started verification for operator action `{action_id}`"),
        ),
        Event::OperatorActionVerifyResult {
            action_id,
            passed,
            summary,
            artifact_hashes,
            produced_primitive_ids,
            ..
        } => {
            artifacts.extend(artifact_hashes.iter().cloned());
            (
                action_id.clone(),
                None,
                format!(
                    "operator action `{action_id}` verification {} (primitives={}): {summary}",
                    if *passed { "PASSED" } else { "FAILED" },
                    produced_primitive_ids.len()
                ),
            )
        }
        Event::OperatorActionClosed {
            action_id,
            status,
            reason,
            ..
        } => (
            action_id.clone(),
            None,
            format!("operator action `{action_id}` closed as {status:?}: {reason}"),
        ),
        Event::OperatorActionReopened {
            action_id, reason, ..
        } => (
            action_id.clone(),
            None,
            format!("operator action `{action_id}` reopened: {reason}"),
        ),
        Event::Unknown => (
            String::new(),
            None,
            "unknown future event (tolerated during replay)".into(),
        ),
    };

    EventRecordView {
        revision: entry.revision,
        timestamp_ms: entry.timestamp_ms,
        actor: entry.actor,
        actor_id: entry.actor_id.clone(),
        event_type: entry.event.event_type().to_string(),
        subject_id,
        target,
        summary: clip_utf8(&summary, MAX_SUMMARY_PREVIEW_BYTES),
        artifact_hashes: artifacts,
    }
}

/// Filter & pagination parameters for `CaseStore::query_events`.
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct EventQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since_revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_types: Option<BTreeSet<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<ActorRole>,
    #[serde(default)]
    pub has_artifacts_only: bool,
    #[serde(default)]
    pub newest_first: bool,
    #[serde(default)]
    pub limit: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct EventQueryPage {
    pub case_id: String,
    pub head_revision: u64,
    pub head_hash: String,
    pub total_matching: usize,
    pub events: Vec<EventRecordView>,
    pub has_more: bool,
}

pub(crate) fn run_event_query(
    state: &CaseState,
    views: &[EventRecordView],
    query: &EventQuery,
) -> EventQueryPage {
    let limit = if query.limit == 0 {
        100
    } else {
        query.limit.min(MAX_EVENT_QUERY_LIMIT)
    };
    let matches = |ev: &&EventRecordView| -> bool {
        if let Some(since) = query.since_revision
            && ev.revision <= since
        {
            return false;
        }
        if let Some(before) = query.before_revision
            && ev.revision >= before
        {
            return false;
        }
        if let Some(types) = &query.event_types
            && !types.contains(&ev.event_type)
        {
            return false;
        }
        if let Some(target) = &query.target
            && ev.target.as_deref() != Some(target.as_str())
        {
            return false;
        }
        if let Some(actor) = query.actor
            && ev.actor != actor
        {
            return false;
        }
        if query.has_artifacts_only && ev.artifact_hashes.is_empty() {
            return false;
        }
        true
    };

    let filtered: Vec<&EventRecordView> = views.iter().filter(matches).collect();
    let total_matching = filtered.len();
    let events: Vec<EventRecordView> = if query.newest_first {
        filtered.into_iter().rev().take(limit).cloned().collect()
    } else {
        filtered.into_iter().take(limit).cloned().collect()
    };
    let has_more = total_matching > events.len();
    EventQueryPage {
        case_id: state.case_id.clone(),
        head_revision: state.revision,
        head_hash: state.head_hash.clone(),
        total_matching,
        events,
        has_more,
    }
}
