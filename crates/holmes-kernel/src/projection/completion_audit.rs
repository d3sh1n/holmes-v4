use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

use super::events_view::EventRecordView;
use crate::cognition::{
    GapStatus, GoalStatus, HypothesisStatus, IntentStatus, OpaqueBlockerKind, SettlementVerdict,
};
use crate::model::{
    COMPLETION_GATE_SETTLED_NOTE_ID, CRITIC_INCONCLUSIVE_NOTE_ID, CaseExecutionPhase,
    CaseOperationalState, EndpointCoverageNode, EndpointMethodCoverage, EndpointSignal,
    FindingStatus, MissionMode, PARTIAL_COMPLETION_GATE_NOTE_ID, RiskCoverageOutcome, SandboxMode,
    TargetSpec, endpoint_path_template, is_static_asset_path, is_synthetic_role,
    normalize_web_origin_url,
};
use crate::state::CaseState;

/// Deterministic zero-token Case completion & coverage gate audit (`#105`, `#106`, `v4.1`).
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct CaseCompletionAudit {
    pub phase: CaseExecutionPhase,
    pub settled_intents_count: usize,
    pub active_or_claimed_intents: usize,
    pub parked_intents_count: usize,
    pub guard_parked_intents_count: usize,
    pub unclosed_goals_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unprobed_write_endpoints: Vec<String>,
    pub unprobed_read_endpoints_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub single_role_auth_gaps: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub open_risk_follow_ups: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub opaque_surfaces: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gate_blocked_intents: Vec<String>,
    #[serde(default)]
    pub critic_inconclusive: bool,
    pub pending_verifications_count: usize,
    pub is_coverage_satisfied: bool,
    #[serde(default)]
    pub unprobed_operations_count: usize,
    #[serde(default)]
    pub outer_gated_operations_count: usize,
    #[serde(default)]
    pub schema_rejected_operations_count: usize,
    #[serde(default)]
    pub handler_evaluated_operations_count: usize,
    #[serde(default)]
    pub open_anomaly_leads_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub explicit_blocked_edges: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub incomplete_non_wildcard_ops: Vec<String>,
    #[serde(default)]
    pub hold_deferred_intents_count: usize,
    /// Non-blocking visibility count of `StaticUnconfirmed` routes/methods discovered from
    /// static bundles that have not yet been wire-observed or canary-confirmed (`v4.2.2` `P4.1`).
    #[serde(default)]
    pub untested_static_candidates_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub untested_static_candidates: Vec<String>,
    /// Total static/greybox candidate surfaces discovered (`WP9` `B4`, `14.3`).
    #[serde(default)]
    pub raw_static_candidates_count: usize,
    /// Static/greybox candidate surfaces subsequently probed/confirmed on the wire (`14.3`).
    #[serde(default)]
    pub verified_static_candidates_count: usize,
    /// Static/greybox candidate surfaces never examined on the wire (`14.3`).
    #[serde(default)]
    pub unexamined_static_candidates_count: usize,
    /// Unexpired `PendingAsyncOob` findings awaiting callback (`WP9` `B2b`, `14.4`).
    #[serde(default)]
    pub pending_async_oob_findings_count: usize,
    /// Expired `PendingAsyncOob { expired: true }` findings requiring operator review (`14.4`).
    #[serde(default)]
    pub expired_async_oob_findings_count: usize,
    /// Empirical 7-level `CoverageEvidenceLevel` summary across audited surfaces (`v4.5` `G-02`).
    #[serde(default)]
    pub coverage_level_counts: BTreeMap<String, usize>,
    /// Unresolved `deep_required` hypotheses (`Open | Active | Inconclusive`) blocking `Completed` (`v4.5` `G-02`).
    #[serde(default)]
    pub unresolved_deep_hypotheses_count: usize,
    #[serde(default)]
    pub unresolved_deep_hypotheses: Vec<String>,
}

/// Alias matching v4.1 architectural blueprint naming (`CompletionAudit`).
pub type CompletionAudit = CaseCompletionAudit;

/// Single-call summary for multi-Case Web dashboards, tables, and live SSE pulses.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct CaseOverview {
    pub case_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub focus_targets: Vec<String>,
    #[serde(default)]
    pub isolate_case_scope: bool,
    pub objective: String,
    pub revision: u64,
    pub head_hash: String,
    pub operational_state: CaseOperationalState,
    #[serde(default)]
    pub execution_phase: CaseExecutionPhase,
    #[serde(default)]
    pub completion_audit: CaseCompletionAudit,
    pub sandbox: SandboxMode,
    pub target_keys: Vec<String>,
    #[serde(default)]
    pub target_labels: Vec<String>,
    pub executions_count: usize,
    pub artifacts_count: usize,
    pub crystallized_tools_count: usize,
    pub product_models_count: usize,
    pub invariants_count: usize,
    pub hypotheses_count: usize,
    #[serde(default)]
    pub goals_count: usize,
    pub open_intents_count: usize,
    pub primitives_count: usize,
    pub open_gaps_count: usize,
    pub dead_ends_count: usize,
    pub stale_references_count: usize,
    pub pending_approvals_count: usize,
    #[serde(default)]
    pub pending_operator_actions_count: usize,
    #[serde(default)]
    pub pending_assets_count: usize,
    pub findings_total: usize,
    pub findings_verified: usize,
    pub findings_signed: usize,
    #[serde(default)]
    pub endpoints_tracked: usize,
    /// Endpoints known from bundles or route lists that no request has reached yet.
    #[serde(default)]
    pub endpoints_unprobed: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_event: Option<EventRecordView>,
}

pub(crate) fn build_case_overview(
    state: &CaseState,
    latest_event: Option<EventRecordView>,
) -> CaseOverview {
    let findings_verified = state
        .findings
        .values()
        .filter(|f| matches!(f.status, FindingStatus::Verified | FindingStatus::Signed))
        .count();
    let findings_signed = state
        .findings
        .values()
        .filter(|f| f.status == FindingStatus::Signed)
        .count();
    let open_gaps_count = state
        .gaps
        .values()
        .filter(|g| g.status == GapStatus::Open)
        .count();
    let completion_audit = state.completion_audit();
    let execution_phase = completion_audit.phase;
    CaseOverview {
        case_id: state.case_id.clone(),
        program_id: state.program_id.clone(),
        focus_targets: state.focus_targets.clone(),
        isolate_case_scope: state.policy.isolate_case_scope,
        objective: state.objective.clone(),
        revision: state.revision,
        head_hash: state.head_hash.clone(),
        operational_state: state.operational_state,
        execution_phase,
        completion_audit,
        sandbox: state.policy.sandbox.clone(),
        target_keys: state.targets.keys().cloned().collect(),
        target_labels: state
            .targets
            .values()
            .map(TargetSpec::display_label)
            .collect(),
        executions_count: state.executions.len(),
        artifacts_count: state.artifacts.len(),
        crystallized_tools_count: state.crystallized_tools.len(),
        product_models_count: state.product_models.len(),
        invariants_count: state.invariants.len(),
        hypotheses_count: state.hypotheses.len(),
        goals_count: state.goals.len(),
        open_intents_count: state.open_intents_count(),
        primitives_count: state.primitives.values().filter(|p| !p.invalidated).count(),
        open_gaps_count,
        dead_ends_count: state.dead_ends.len(),
        stale_references_count: state.stale_references().len(),
        pending_approvals_count: state.pending_approvals_count(),
        pending_operator_actions_count: state.pending_operator_actions_count(),
        pending_assets_count: state.pending_assets_count(),
        findings_total: state
            .findings
            .values()
            .filter(|f| f.status != FindingStatus::Rejected)
            .count(),
        findings_verified,
        findings_signed,
        endpoints_tracked: state.endpoints.len(),
        endpoints_unprobed: state
            .endpoints
            .values()
            .filter(|node| node.unprobed())
            .count(),
        latest_event,
    }
}

impl CaseState {
    fn eligible_endpoint_origin<'a>(&self, node: &'a EndpointCoverageNode) -> Option<&'a str> {
        if self.matches_focus_targets(&node.origin) {
            return (self
                .policy
                .denied_by(&node.origin, &node.path_template)
                .is_none()
                && self
                    .policy
                    .held_by(&node.origin, &node.path_template)
                    .is_none())
            .then_some(node.origin.as_str());
        }
        node.origins.iter().map(String::as_str).find(|orig| {
            self.matches_focus_targets(orig)
                && self.policy.denied_by(orig, &node.path_template).is_none()
                && self.policy.held_by(orig, &node.path_template).is_none()
        })
    }

    pub(super) fn surface_has_settled_idor_bac(
        &self,
        node: &EndpointCoverageNode,
        origin: &str,
        method: &str,
    ) -> bool {
        let path_template = &node.path_template;
        let full_endpoint = format!("{origin}{path_template}");
        let method_full = format!("{method} {full_endpoint}");
        let method_path = format!("{method} {path_template}");
        let wildcard_full = format!("* {full_endpoint}");
        let wildcard_path = format!("* {path_template}");

        for entry in self.risk_coverage.values() {
            if !matches!(
                entry.outcome,
                RiskCoverageOutcome::Reported
                    | RiskCoverageOutcome::RuledOut
                    | RiskCoverageOutcome::NoIssueObserved
            ) {
                continue;
            }
            let area_lc = entry
                .risk_area
                .trim()
                .to_ascii_lowercase()
                .replace('-', "_");
            if !matches!(
                area_lc.as_str(),
                "idor_bac" | "idor" | "bola" | "bac" | "broken_access_control"
            ) {
                continue;
            }
            let sk = entry.surface_key.trim();
            if sk.eq_ignore_ascii_case(&full_endpoint)
                || sk.eq_ignore_ascii_case(&method_full)
                || sk.eq_ignore_ascii_case(&wildcard_full)
                || sk.eq_ignore_ascii_case(path_template)
                || sk.eq_ignore_ascii_case(&method_path)
                || sk.eq_ignore_ascii_case(&wildcard_path)
            {
                return true;
            }
            let (sk_method, sk_url) = match sk.split_once(' ') {
                Some((m, rest))
                    if rest.trim_start().starts_with("http://")
                        || rest.trim_start().starts_with("https://") =>
                {
                    (Some(m.trim()), rest.trim())
                }
                _ => (None, sk),
            };
            if sk_method.is_some_and(|m| m != "*" && !m.eq_ignore_ascii_case(method)) {
                continue;
            }
            if (sk_url.starts_with("http://") || sk_url.starts_with("https://"))
                && let Ok(parsed) = Url::parse(sk_url)
                && let Some(norm_orig) = normalize_web_origin_url(sk_url)
            {
                let origin_matches = norm_orig.eq_ignore_ascii_case(origin)
                    || node
                        .origins
                        .iter()
                        .any(|o| o.eq_ignore_ascii_case(&norm_orig));
                if origin_matches && endpoint_path_template(parsed.path()) == *path_template {
                    return true;
                }
            }
        }
        for intent in self.intents.values() {
            if !matches!(
                intent.status,
                IntentStatus::Completed | IntentStatus::Exhausted | IntentStatus::Merged
            ) {
                continue;
            }
            if intent
                .risk_area
                .as_deref()
                .and_then(crate::model::normalize_risk_area)
                != Some("idor_bac")
            {
                continue;
            }
            let hashes = match &intent.settlement_verdict {
                Some(SettlementVerdict::Narrowed {
                    guard_evidence_hashes,
                    ..
                }) => guard_evidence_hashes,
                Some(SettlementVerdict::Broken {
                    evidence_hashes, ..
                }) => evidence_hashes,
                _ => continue,
            };
            for h in hashes {
                if let Some(obs) = self.resolve_observation_by_artifact(h) {
                    let obs_orig = normalize_web_origin_url(&obs.origin)
                        .unwrap_or_else(|| obs.origin.trim().to_string());
                    let orig_matches = obs_orig.eq_ignore_ascii_case(origin)
                        || node
                            .origins
                            .iter()
                            .any(|o| o.eq_ignore_ascii_case(&obs_orig));
                    if orig_matches
                        && obs.path_template == *path_template
                        && obs.method.eq_ignore_ascii_case(method)
                    {
                        return true;
                    }
                }
            }
        }
        false
    }

    fn is_write_method_auto_permitted(
        &self,
        method_upper: &str,
        origin: &str,
        path_template: &str,
    ) -> bool {
        if self.policy.ignore_risk_approvals {
            return true;
        }
        let class = if method_upper == "DELETE" {
            crate::model::RiskActionClass::ExploitDelivery
        } else {
            crate::model::RiskActionClass::NetworkWrite
        };
        if self.policy.risk_rules.get(&class) == Some(&crate::model::RiskTier::Auto) {
            return true;
        }
        let candidate = format!("{method_upper} {origin}{path_template}");
        self.policy.approved_patterns.iter().any(|pat| {
            if let Some(prefix) = pat.trim().strip_suffix('*') {
                candidate.starts_with(prefix)
            } else {
                candidate.eq_ignore_ascii_case(pat.trim())
            }
        })
    }

    fn is_risk_surface_eligible(&self, surface_key: &str) -> bool {
        let sk = surface_key.trim();
        let url_part = match sk.split_once(' ') {
            Some((_, rest))
                if rest.trim_start().starts_with("http://")
                    || rest.trim_start().starts_with("https://") =>
            {
                Some(rest.trim())
            }
            _ if sk.starts_with("http://") || sk.starts_with("https://") => Some(sk),
            _ => None,
        };
        if let Some(u_str) = url_part
            && let Ok(parsed) = Url::parse(u_str)
        {
            let orig = parsed.origin().ascii_serialization();
            return self.matches_focus_targets(&orig)
                && self.policy.denied_by(&orig, parsed.path()).is_none()
                && self.policy.held_by(&orig, parsed.path()).is_none();
        }
        if sk.starts_with('/') {
            return self.policy.denied_by("", sk).is_none()
                && self.policy.held_by("", sk).is_none();
        }
        true
    }

    /// Deterministic zero-token Case completion & coverage gate audit (`#105`, `#106`).
    pub fn completion_audit(&self) -> CaseCompletionAudit {
        let mut settled_intents_count = 0usize;
        let mut verdictless_exhausted_count = 0usize;
        let mut active_or_claimed_intents = 0usize;
        let mut dag_blocked_open = 0usize;
        let mut guard_parked_intents_count = 0usize;
        let mut regular_parked_count = 0usize;
        let mut hold_deferred_intents_count = 0usize;
        let mut max_intent_updated_rev = 0u64;
        let mut has_any_verdict_intents = false;

        let mut settled_verdict_methods: BTreeSet<(String, String, String)> = BTreeSet::new();
        let mut settled_surface_rev: BTreeMap<String, u64> = BTreeMap::new();
        let mut opaque_candidates: Vec<(String, u64)> = Vec::new();
        let mut gate_blocked_intents: Vec<String> = Vec::new();

        for intent in self.intents.values() {
            max_intent_updated_rev = max_intent_updated_rev.max(intent.updated_at_revision);
            if intent.settlement_verdict.is_some() {
                has_any_verdict_intents = true;
            }
            match intent.status {
                IntentStatus::Completed | IntentStatus::Exhausted | IntentStatus::Merged => {
                    if intent.status != IntentStatus::Exhausted
                        || intent.settlement_verdict.is_some()
                    {
                        settled_intents_count += 1;
                    } else {
                        verdictless_exhausted_count += 1;
                    }
                    match &intent.settlement_verdict {
                        Some(SettlementVerdict::Narrowed {
                            guard_evidence_hashes,
                            ..
                        }) => {
                            for h in guard_evidence_hashes {
                                if let Some(obs) = self.resolve_observation_by_artifact(h)
                                    && obs.on_wire
                                    && !self.is_obs_default_outer_gate_block(&obs)
                                {
                                    let orig = normalize_web_origin_url(&obs.origin)
                                        .unwrap_or_else(|| obs.origin.trim().to_string());
                                    let m_up = obs.method.trim().to_ascii_uppercase();
                                    settled_verdict_methods.insert((
                                        orig.clone(),
                                        obs.path_template.clone(),
                                        m_up.clone(),
                                    ));
                                    for sk in [
                                        format!("{m_up} {orig}{}", obs.path_template),
                                        format!("{orig}{}", obs.path_template),
                                    ] {
                                        settled_surface_rev
                                            .entry(sk)
                                            .and_modify(|r| {
                                                *r = (*r).max(intent.updated_at_revision)
                                            })
                                            .or_insert(intent.updated_at_revision);
                                    }
                                }
                            }
                            if let Some(ref dc) = intent.domain_cell {
                                settled_surface_rev
                                    .entry(dc.trim().to_string())
                                    .and_modify(|r| *r = (*r).max(intent.updated_at_revision))
                                    .or_insert(intent.updated_at_revision);
                            }
                        }
                        Some(SettlementVerdict::Broken {
                            evidence_hashes, ..
                        }) => {
                            for h in evidence_hashes {
                                if let Some(obs) = self.resolve_observation_by_artifact(h) {
                                    let orig = normalize_web_origin_url(&obs.origin)
                                        .unwrap_or_else(|| obs.origin.trim().to_string());
                                    let m_up = obs.method.trim().to_ascii_uppercase();
                                    settled_verdict_methods.insert((
                                        orig.clone(),
                                        obs.path_template.clone(),
                                        m_up.clone(),
                                    ));
                                    for sk in [
                                        format!("{m_up} {orig}{}", obs.path_template),
                                        format!("{orig}{}", obs.path_template),
                                    ] {
                                        settled_surface_rev
                                            .entry(sk)
                                            .and_modify(|r| {
                                                *r = (*r).max(intent.updated_at_revision)
                                            })
                                            .or_insert(intent.updated_at_revision);
                                    }
                                }
                            }
                            if let Some(ref dc) = intent.domain_cell {
                                settled_surface_rev
                                    .entry(dc.trim().to_string())
                                    .and_modify(|r| *r = (*r).max(intent.updated_at_revision))
                                    .or_insert(intent.updated_at_revision);
                            }
                        }
                        Some(SettlementVerdict::Opaque {
                            blocker,
                            raw_hashes,
                            ..
                        }) => {
                            let is_missing_owner_ctrl =
                                *blocker == OpaqueBlockerKind::MissingOwnerControl;
                            let mut any_obs = false;
                            for h in raw_hashes {
                                if let Some(obs) = self.resolve_observation_by_artifact(h) {
                                    any_obs = true;
                                    let orig = normalize_web_origin_url(&obs.origin)
                                        .unwrap_or_else(|| obs.origin.trim().to_string());
                                    let m_up = obs.method.trim().to_ascii_uppercase();
                                    if is_missing_owner_ctrl
                                        && !self.surface_has_authenticated_owner_2xx(
                                            &orig,
                                            &obs.path_template,
                                            &m_up,
                                        )
                                    {
                                        // Ownerless 401/403/422 without an authenticated owner 2xx
                                        // baseline is honest Inconclusive coverage (not an outer-gate
                                        // fault blocking E8 into NeedsOperatorReview, and still kept
                                        // out of CoverageEvidenceLevel::RuledOut).
                                        if obs.on_wire
                                            && !self.is_obs_default_outer_gate_block(&obs)
                                        {
                                            settled_verdict_methods.insert((
                                                orig,
                                                obs.path_template.clone(),
                                                m_up,
                                            ));
                                        }
                                    } else {
                                        opaque_candidates.push((
                                            format!("{m_up} {orig}{}", obs.path_template),
                                            intent.updated_at_revision,
                                        ));
                                    }
                                }
                            }
                            if !any_obs {
                                let fallback = intent
                                    .domain_cell
                                    .as_deref()
                                    .or(intent.target.as_deref())
                                    .unwrap_or(&intent.id)
                                    .trim()
                                    .to_string();
                                let missing_owner_without_baseline = is_missing_owner_ctrl
                                    && !self.target_label_has_authenticated_owner_2xx(&fallback);
                                if !missing_owner_without_baseline {
                                    opaque_candidates.push((fallback, intent.updated_at_revision));
                                }
                            }
                        }
                        Some(SettlementVerdict::GateBlocked { .. }) => {
                            let label = format!("{}: {}", intent.id, intent.title);
                            if gate_blocked_intents.len() < 12
                                && !gate_blocked_intents.contains(&label)
                            {
                                gate_blocked_intents.push(label);
                            }
                        }
                        _ => {}
                    }
                }
                IntentStatus::Claimed => {
                    active_or_claimed_intents += 1;
                }
                IntentStatus::Open => {
                    if !self.is_intent_out_of_focus(intent) {
                        if self.is_intent_dag_ready(intent) {
                            active_or_claimed_intents += 1;
                        } else {
                            dag_blocked_open += 1;
                        }
                    }
                }
                IntentStatus::Parked => {
                    if intent.parked_by_guard {
                        guard_parked_intents_count += 1;
                    } else {
                        regular_parked_count += 1;
                        let label = format!("{}: {}", intent.id, intent.title);
                        if gate_blocked_intents.len() < 12 && !gate_blocked_intents.contains(&label)
                        {
                            gate_blocked_intents.push(label);
                        }
                    }
                }
                IntentStatus::HoldDeferred => {
                    if !intent.deferred_by_focus && !self.is_intent_out_of_focus(intent) {
                        hold_deferred_intents_count += 1;
                        let label = format!("{}: {} [hold_deferred]", intent.id, intent.title);
                        if gate_blocked_intents.len() < 12 && !gate_blocked_intents.contains(&label)
                        {
                            gate_blocked_intents.push(label);
                        }
                    }
                }
                IntentStatus::Pruned => {}
            }
        }
        let parked_intents_count = regular_parked_count + dag_blocked_open;

        for cov_entry in self.risk_coverage.values() {
            if matches!(
                cov_entry.outcome,
                RiskCoverageOutcome::Reported
                    | RiskCoverageOutcome::NoIssueObserved
                    | RiskCoverageOutcome::RuledOut
            ) {
                for h in &cov_entry.artifact_hashes {
                    if let Some(obs) = self.resolve_observation_by_artifact(h)
                        && obs.on_wire
                        && !self.is_obs_default_outer_gate_block(&obs)
                    {
                        let orig = normalize_web_origin_url(&obs.origin)
                            .unwrap_or_else(|| obs.origin.trim().to_string());
                        let m_up = obs.method.trim().to_ascii_uppercase();
                        settled_verdict_methods.insert((orig, obs.path_template.clone(), m_up));
                    }
                }
            }
        }

        let mut opaque_surfaces: Vec<String> = Vec::new();
        for (surf, op_rev) in opaque_candidates {
            let settled_later = settled_surface_rev
                .get(&surf)
                .is_some_and(|&s_rev| s_rev >= op_rev);
            if !settled_later && !opaque_surfaces.contains(&surf) && opaque_surfaces.len() < 12 {
                opaque_surfaces.push(surf);
            }
        }

        let unclosed_goals_count = self
            .goals
            .values()
            .filter(|g| matches!(g.status, GoalStatus::Open | GoalStatus::InProgress))
            .count();

        let pending_verifications_count: usize = self
            .findings
            .values()
            .filter(|f| f.status != FindingStatus::Rejected)
            .map(|f| {
                usize::from(f.needs_verification_for_current_spec().is_some())
                    + f.instances_needing_verification().len()
            })
            .sum();

        let mut pending_async_oob_findings_count = 0usize;
        let mut expired_async_oob_findings_count = 0usize;
        for f in self.findings.values() {
            if matches!(f.status, FindingStatus::Rejected | FindingStatus::Signed) {
                continue;
            }
            if f.status == FindingStatus::Candidate
                && let Some(last) = f.verifications.last()
                && f.receipt_matches_current_contract(last)
                && last.outcome == crate::model::VerificationOutcome::PendingAsyncOob
            {
                if last.expired {
                    expired_async_oob_findings_count += 1;
                } else {
                    pending_async_oob_findings_count += 1;
                }
            }
            for inst in &f.instances {
                if inst.status == crate::model::InstanceVerificationStatus::Verified {
                    continue;
                }
                if let Some(ref spec) = inst.verification
                    && let Some(last) = inst.verifications.last()
                    && last
                        .verification_hash
                        .as_deref()
                        .is_none_or(|vh| vh == spec.canonical_hash())
                    && last.outcome == crate::model::VerificationOutcome::PendingAsyncOob
                {
                    if last.expired {
                        expired_async_oob_findings_count += 1;
                    } else {
                        pending_async_oob_findings_count += 1;
                    }
                }
            }
        }

        let effective_nodes = self.effective_endpoint_nodes(None);

        let mut unprobed_write_endpoints = Vec::new();
        let mut unprobed_read_endpoints_count = 0usize;
        let mut untested_static_candidates_count = 0usize;
        let mut verified_static_candidates_keys: BTreeSet<String> = BTreeSet::new();
        let mut raw_static_candidates: Vec<(u8, String)> = Vec::new();
        let mut counted_static_candidate_keys: BTreeSet<String> = BTreeSet::new();
        let mut single_role_auth_gaps = Vec::new();
        let mut audited_surfaces: BTreeSet<(String, String, String, String)> = BTreeSet::new();
        let static_candidate_tier = |label: &str| -> u8 {
            let verb = label.split_whitespace().next().unwrap_or("");
            if matches!(verb, "POST" | "PUT" | "PATCH" | "DELETE") {
                0
            } else if matches!(verb, "GET" | "HEAD")
                || label.contains('?')
                || label.contains("[param:")
            {
                1
            } else {
                2
            }
        };

        for node in &effective_nodes {
            let Some(origin) = self.eligible_endpoint_origin(node) else {
                continue;
            };

            let mut saw_real_method = false;
            for method in node.methods.keys() {
                if method != EndpointCoverageNode::DISCOVERED_METHOD {
                    saw_real_method = true;
                    audited_surfaces.insert((
                        origin.to_string(),
                        node.path_template.clone(),
                        method.trim().to_ascii_uppercase(),
                        "*".to_string(),
                    ));
                }
            }
            if !saw_real_method {
                audited_surfaces.insert((
                    origin.to_string(),
                    node.path_template.clone(),
                    "*".to_string(),
                    "*".to_string(),
                ));
            }

            let node_has_static_origin = !node.discovery_revisions.is_empty()
                || node.provenance.iter().any(|p| {
                    let s = p.as_str();
                    matches!(s, "discovered" | "greybox_sourcemap" | "greybox_repo")
                        || s.starts_with("greybox_sourcemap:")
                        || s.starts_with("greybox_repo:")
                });

            let mut had_unprobed_write = false;
            let mut had_static_unconfirmed_write = false;
            for (method, cov) in &node.methods {
                let m_up = method.trim().to_ascii_uppercase();
                if node_has_static_origin && m_up != EndpointCoverageNode::DISCOVERED_METHOD {
                    let cand_label = format!("{m_up} {origin}{}", node.path_template);
                    let wire_seen = cov
                        .vectors
                        .values()
                        .flat_map(|vc| vc.roles.values())
                        .any(|o| o.on_wire);
                    if wire_seen {
                        verified_static_candidates_keys.insert(cand_label);
                    } else if !matches!(m_up.as_str(), "POST" | "PUT" | "PATCH" | "DELETE")
                        && !node.unprobed()
                        && counted_static_candidate_keys.insert(cand_label.clone())
                    {
                        untested_static_candidates_count += 1;
                        raw_static_candidates
                            .push((static_candidate_tier(&cand_label), cand_label));
                    }
                }
                if matches!(m_up.as_str(), "POST" | "PUT" | "PATCH" | "DELETE")
                    && self.is_write_method_auto_permitted(&m_up, origin, &node.path_template)
                    && !self.method_probed_meaningfully(
                        node,
                        origin,
                        &m_up,
                        &settled_verdict_methods,
                        has_any_verdict_intents,
                    )
                {
                    let formatted = format!("{m_up} {origin}{}", node.path_template);
                    if self.is_node_method_confirmed_for_blocking(node, origin, &m_up, cov) {
                        had_unprobed_write = true;
                        if unprobed_write_endpoints.len() < 12
                            && !unprobed_write_endpoints.contains(&formatted)
                        {
                            unprobed_write_endpoints.push(formatted);
                        }
                    } else {
                        had_static_unconfirmed_write = true;
                        if counted_static_candidate_keys.insert(formatted.clone()) {
                            untested_static_candidates_count += 1;
                            raw_static_candidates
                                .push((static_candidate_tier(&formatted), formatted));
                        }
                    }
                }
            }

            if node_has_static_origin
                && node.probed()
                && verified_static_candidates_keys
                    .iter()
                    .all(|k| !k.ends_with(&format!(" {origin}{}", node.path_template)))
            {
                verified_static_candidates_keys
                    .insert(format!("GET/* {origin}{}", node.path_template));
            }

            if !had_unprobed_write && node.unprobed() {
                unprobed_read_endpoints_count += 1;
                if !had_static_unconfirmed_write
                    && !self.is_node_confirmed_by_provenance_or_wire(node, origin)
                {
                    let read_label = format!("GET/* {origin}{}", node.path_template);
                    if counted_static_candidate_keys.insert(read_label.clone()) {
                        untested_static_candidates_count += 1;
                        raw_static_candidates
                            .push((static_candidate_tier(&read_label), read_label));
                    }
                }
            }

            if self.origin_has_multi_role_capability(origin) && single_role_auth_gaps.len() < 8 {
                for (method, cov) in &node.methods {
                    if method == EndpointCoverageNode::DISCOVERED_METHOD {
                        continue;
                    }
                    let m_up = method.trim().to_ascii_uppercase();
                    if !looks_like_api_or_data_route(&node.path_template, &m_up, cov) {
                        continue;
                    }
                    let mut auth_2xx_roles: BTreeSet<&str> = BTreeSet::new();
                    let mut auth_tried_roles: BTreeSet<&str> = BTreeSet::new();
                    for vc in cov.vectors.values() {
                        for (role, outcome) in &vc.roles {
                            if !is_authenticated_role(role) || !outcome.on_wire {
                                continue;
                            }
                            if !matches!(
                                outcome.signal,
                                EndpointSignal::Denied
                                    | EndpointSignal::NeedsApproval
                                    | EndpointSignal::TransportError
                                    | EndpointSignal::Discovered
                            ) {
                                auth_tried_roles.insert(role.as_str());
                                if self.is_role_outcome_business_2xx(origin, outcome) {
                                    auth_2xx_roles.insert(role.as_str());
                                }
                            }
                        }
                    }
                    if auth_2xx_roles.len() == 1
                        && auth_tried_roles.len() == 1
                        && !self.surface_has_settled_idor_bac(node, origin, &m_up)
                    {
                        let formatted = format!("{m_up} {origin}{}", node.path_template);
                        if single_role_auth_gaps.len() < 8
                            && !single_role_auth_gaps.contains(&formatted)
                        {
                            single_role_auth_gaps.push(formatted);
                        }
                    }
                }
            }
        }

        let mut open_risk_follow_ups = Vec::new();
        for entry in self.risk_coverage.values() {
            if entry.outcome == RiskCoverageOutcome::NeedsFollowUp
                && self.is_risk_surface_eligible(&entry.surface_key)
            {
                let formatted = format!("{}#{}", entry.surface_key.trim(), entry.risk_area.trim());
                if open_risk_follow_ups.len() < 8 && !open_risk_follow_ups.contains(&formatted) {
                    open_risk_follow_ups.push(formatted);
                }
            }
        }

        let gate_cutoff_rev = max_intent_updated_rev.max(self.last_operator_action_revision);
        let critic_inconclusive = self
            .notes
            .get(CRITIC_INCONCLUSIVE_NOTE_ID)
            .is_some_and(|n| n.recorded_at_revision >= gate_cutoff_rev);
        let has_settled_gate_note = self
            .notes
            .get(COMPLETION_GATE_SETTLED_NOTE_ID)
            .is_some_and(|n| n.recorded_at_revision >= gate_cutoff_rev);
        let has_partial_gate_note = self
            .notes
            .get(PARTIAL_COMPLETION_GATE_NOTE_ID)
            .is_some_and(|n| n.recorded_at_revision >= gate_cutoff_rev);

        let explicit_blocked_edges: Vec<String> = self
            .blocked_edges
            .values()
            .filter(|e| !e.waived)
            .take(24)
            .map(|e| format!("{} [need: {}]", e.surface_key, e.required_capability))
            .collect();

        let mut unprobed_operations_count = 0usize;
        let mut outer_gated_operations_count = 0usize;
        let mut schema_rejected_operations_count = 0usize;
        let mut handler_evaluated_operations_count = 0usize;
        let mut incomplete_non_wildcard_ops_count = 0usize;
        let mut incomplete_non_wildcard_ops: Vec<String> = Vec::new();
        for rec in self.penetration_ledger.values() {
            if rec.key.credential_epoch != self.credential_epoch {
                continue;
            }
            if !self.is_business_operation_eligible_for_axes(&rec.key) {
                continue;
            }
            if !self.matches_focus_targets(&rec.key.origin)
                || self
                    .policy
                    .denied_by(&rec.key.origin, &rec.key.path_template)
                    .is_some()
                || self
                    .policy
                    .held_by(&rec.key.origin, &rec.key.path_template)
                    .is_some()
            {
                continue;
            }
            audited_surfaces.insert((
                rec.key.origin.clone(),
                rec.key.path_template.clone(),
                rec.key.method.trim().to_ascii_uppercase(),
                rec.key.operation.clone(),
            ));
            match rec.depth {
                crate::model::PenetrationDepth::Unprobed => {
                    unprobed_operations_count += 1;
                }
                crate::model::PenetrationDepth::OuterGated => {
                    outer_gated_operations_count += 1;
                }
                crate::model::PenetrationDepth::SchemaRejected => {
                    schema_rejected_operations_count += 1;
                }
                crate::model::PenetrationDepth::HandlerReached
                | crate::model::PenetrationDepth::Evaluated => {
                    handler_evaluated_operations_count += 1;
                }
            }
            if !crate::model::EndpointObservation::is_default_operation(&rec.key.operation) {
                let surface_label = rec.key.surface_label();
                let method_ep = format!(
                    "{} {}{}",
                    rec.key.method, rec.key.origin, rec.key.path_template
                );
                let ep_only = format!("{}{}", rec.key.origin, rec.key.path_template);
                let covered_by_blocked_edge = self.blocked_edges.values().any(|e| {
                    !e.waived
                        && (e.surface_key.eq_ignore_ascii_case(&surface_label)
                            || e.surface_key.eq_ignore_ascii_case(&method_ep)
                            || e.surface_key.eq_ignore_ascii_case(&ep_only)
                            || e.surface_key.eq_ignore_ascii_case(&rec.key.origin))
                });
                let has_unsatisfied_axes = rec.depth
                    == crate::model::PenetrationDepth::HandlerReached
                    && !rec.required_axes.is_empty()
                    && !rec.required_axes.is_subset(&rec.evaluated_axes);
                let reversibly_nonexistent = self.is_method_reversibly_nonexistent(
                    &rec.key.origin,
                    &rec.key.path_template,
                    &rec.key.method,
                );
                let static_unconfirmed_unprobed = rec.depth
                    == crate::model::PenetrationDepth::Unprobed
                    && rec.wire_attempts == 0
                    && !self.is_endpoint_method_confirmed_on_state(
                        &rec.key.origin,
                        &rec.key.path_template,
                        &rec.key.method,
                    );
                if static_unconfirmed_unprobed && !covered_by_blocked_edge {
                    if counted_static_candidate_keys.insert(surface_label.clone()) {
                        untested_static_candidates_count += 1;
                        raw_static_candidates
                            .push((static_candidate_tier(&surface_label), surface_label));
                    }
                } else if !covered_by_blocked_edge
                    && !reversibly_nonexistent
                    && (rec.depth == crate::model::PenetrationDepth::Unprobed
                        || has_unsatisfied_axes)
                {
                    incomplete_non_wildcard_ops_count += 1;
                    if incomplete_non_wildcard_ops.len() < 12 {
                        let op_entry = if has_unsatisfied_axes {
                            let missing_axes: Vec<crate::model::RequiredAxis> = rec
                                .required_axes
                                .difference(&rec.evaluated_axes)
                                .copied()
                                .collect();
                            format!("{surface_label} [missing: {missing_axes:?}]")
                        } else {
                            surface_label
                        };
                        if !incomplete_non_wildcard_ops.contains(&op_entry) {
                            incomplete_non_wildcard_ops.push(op_entry);
                        }
                    }
                }
            }
        }
        raw_static_candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let untested_static_candidates: Vec<String> = raw_static_candidates
            .into_iter()
            .take(12)
            .map(|(_, label)| label)
            .collect();
        let verified_static_candidates_count = verified_static_candidates_keys.len();
        let unexamined_static_candidates_count = untested_static_candidates_count;
        let raw_static_candidates_count =
            verified_static_candidates_count + unexamined_static_candidates_count;
        let open_anomaly_leads_count = self
            .anomaly_leads
            .values()
            .filter(|l| !l.resolved && self.is_risk_surface_eligible(&l.surface_key))
            .count();

        let coverage_preindex = self.build_surface_coverage_preindex();
        let mut coverage_level_counts: BTreeMap<String, usize> = BTreeMap::new();
        for (orig, pt, meth, op) in audited_surfaces {
            let level = self.evaluate_surface_coverage_level_with_preindex(
                &orig,
                &pt,
                &meth,
                &op,
                None,
                Some(&coverage_preindex),
            );
            *coverage_level_counts
                .entry(level.as_str().to_string())
                .or_insert(0) += 1;
        }

        let mut unresolved_deep_hypotheses_count = 0usize;
        let mut unresolved_deep_hypotheses: Vec<String> = Vec::new();
        for hyp in self.hypotheses.values() {
            if hyp.deep_required
                && matches!(
                    hyp.status,
                    HypothesisStatus::Open
                        | HypothesisStatus::Active
                        | HypothesisStatus::Inconclusive
                )
            {
                unresolved_deep_hypotheses_count += 1;
                if unresolved_deep_hypotheses.len() < 24 {
                    unresolved_deep_hypotheses.push(hyp.id.clone());
                }
            }
        }

        let directed_mode = self.policy.mission_mode == MissionMode::Directed;
        let base_coverage_satisfied = settled_intents_count > 0
            && verdictless_exhausted_count == 0
            && active_or_claimed_intents == 0
            && parked_intents_count == 0
            && guard_parked_intents_count == 0
            && hold_deferred_intents_count == 0
            && (directed_mode
                || (unprobed_write_endpoints.is_empty()
                    && single_role_auth_gaps.is_empty()
                    && incomplete_non_wildcard_ops_count == 0))
            && open_anomaly_leads_count == 0
            && open_risk_follow_ups.is_empty()
            && !critic_inconclusive
            && opaque_surfaces.is_empty()
            && gate_blocked_intents.is_empty()
            && explicit_blocked_edges.is_empty()
            && self.pending_operator_actions_count() == 0;

        let async_oob_blocks_e8 = !self.policy.accept_pending_async_oob_risk
            && (pending_async_oob_findings_count > 0 || expired_async_oob_findings_count > 0);
        let is_coverage_satisfied = base_coverage_satisfied
            && !async_oob_blocks_e8
            && unresolved_deep_hypotheses_count == 0;

        let phase = match self.operational_state {
            CaseOperationalState::Stopped => CaseExecutionPhase::Stopped,
            CaseOperationalState::Paused => CaseExecutionPhase::Paused,
            CaseOperationalState::Active => {
                if guard_parked_intents_count > 0 {
                    CaseExecutionPhase::Stalled
                } else if active_or_claimed_intents > 0 {
                    CaseExecutionPhase::Active
                } else if self.pending_operator_actions_count() > 0 {
                    CaseExecutionPhase::NeedsOperatorReview
                } else if parked_intents_count > 0 || self.pending_approvals_count() > 0 {
                    CaseExecutionPhase::BlockedOnPrerequisites
                } else if settled_intents_count > 0 && base_coverage_satisfied {
                    if !self.policy.accept_pending_async_oob_risk
                        && expired_async_oob_findings_count > 0
                    {
                        CaseExecutionPhase::NeedsOperatorReview
                    } else if !self.policy.accept_pending_async_oob_risk
                        && pending_async_oob_findings_count > 0
                    {
                        CaseExecutionPhase::WaitingAsyncOob
                    } else if unresolved_deep_hypotheses_count > 0 {
                        CaseExecutionPhase::NeedsOperatorReview
                    } else {
                        CaseExecutionPhase::Completed
                    }
                } else if !self.policy.accept_pending_async_oob_risk
                    && expired_async_oob_findings_count > 0
                    && (has_partial_gate_note || has_settled_gate_note || self.intents.is_empty())
                {
                    CaseExecutionPhase::NeedsOperatorReview
                } else if !self.policy.accept_pending_async_oob_risk
                    && pending_async_oob_findings_count > 0
                    && expired_async_oob_findings_count == 0
                    && pending_verifications_count == 0
                {
                    CaseExecutionPhase::WaitingAsyncOob
                } else if (settled_intents_count > 0
                    || verdictless_exhausted_count > 0
                    || hold_deferred_intents_count > 0
                    || unresolved_deep_hypotheses_count > 0
                    || !explicit_blocked_edges.is_empty()
                    || !gate_blocked_intents.is_empty())
                    && (has_partial_gate_note || has_settled_gate_note)
                {
                    CaseExecutionPhase::NeedsOperatorReview
                } else if settled_intents_count == 0
                    && self.gaps.values().any(|g| g.status == GapStatus::Open)
                {
                    CaseExecutionPhase::BlockedOnPrerequisites
                } else {
                    CaseExecutionPhase::Active
                }
            }
        };

        CaseCompletionAudit {
            phase,
            settled_intents_count,
            active_or_claimed_intents,
            parked_intents_count,
            guard_parked_intents_count,
            unclosed_goals_count,
            unprobed_write_endpoints,
            unprobed_read_endpoints_count,
            single_role_auth_gaps,
            open_risk_follow_ups,
            opaque_surfaces,
            gate_blocked_intents,
            critic_inconclusive,
            pending_verifications_count,
            is_coverage_satisfied,
            unprobed_operations_count,
            outer_gated_operations_count,
            schema_rejected_operations_count,
            handler_evaluated_operations_count,
            open_anomaly_leads_count,
            explicit_blocked_edges,
            incomplete_non_wildcard_ops,
            hold_deferred_intents_count,
            untested_static_candidates_count,
            untested_static_candidates,
            raw_static_candidates_count,
            verified_static_candidates_count,
            unexamined_static_candidates_count,
            pending_async_oob_findings_count,
            expired_async_oob_findings_count,
            coverage_level_counts,
            unresolved_deep_hypotheses_count,
            unresolved_deep_hypotheses,
        }
    }

    fn surface_has_authenticated_owner_2xx(
        &self,
        origin: &str,
        path_template: &str,
        method: &str,
    ) -> bool {
        let norm_origin =
            normalize_web_origin_url(origin).unwrap_or_else(|| origin.trim().to_string());
        let m_up = method.trim().to_ascii_uppercase();
        if let Some(bucket) = self.method_wire_index.get(&(
            norm_origin.clone(),
            path_template.to_string(),
            m_up.clone(),
        )) && bucket.iter().any(|obs| {
            obs.on_wire
                && is_authenticated_role(&obs.role)
                && self.is_obs_strict_physical_business_success(obs)
        }) {
            return true;
        }
        if let Some(node) = self.endpoints.get(&format!("{norm_origin}{path_template}")) {
            for (m, cov) in &node.methods {
                if m == EndpointCoverageNode::DISCOVERED_METHOD {
                    continue;
                }
                if !m_up.is_empty() && m_up != "*" && !m.eq_ignore_ascii_case(&m_up) {
                    continue;
                }
                for vc in cov.vectors.values() {
                    for (role, outcome) in &vc.roles {
                        if outcome.on_wire
                            && is_authenticated_role(role)
                            && self.is_role_outcome_business_2xx(&norm_origin, outcome)
                        {
                            return true;
                        }
                    }
                }
            }
        }
        self.executions.values().any(|rec| {
            rec.endpoint.as_ref().is_some_and(|obs| {
                let rec_orig = normalize_web_origin_url(&obs.origin)
                    .unwrap_or_else(|| obs.origin.trim().to_string());
                obs.on_wire
                    && rec_orig.eq_ignore_ascii_case(&norm_origin)
                    && obs.path_template == path_template
                    && (m_up.is_empty() || m_up == "*" || obs.method.eq_ignore_ascii_case(&m_up))
                    && is_authenticated_role(&obs.role)
                    && self.is_obs_strict_physical_business_success(obs)
            })
        })
    }

    fn target_label_has_authenticated_owner_2xx(&self, raw_label: &str) -> bool {
        let trimmed = raw_label.trim();
        let (method_opt, url_part) = match trimmed.split_once(' ') {
            Some((m, rest))
                if matches!(
                    m.trim().to_ascii_uppercase().as_str(),
                    "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
                ) =>
            {
                (m.trim().to_ascii_uppercase(), rest.trim())
            }
            _ => ("*".to_string(), trimmed),
        };
        let url_clean = url_part.split('#').next().unwrap_or(url_part).trim();
        let Ok(parsed) = Url::parse(url_clean) else {
            return false;
        };
        let orig = parsed.origin().ascii_serialization();
        let pt = endpoint_path_template(parsed.path());
        self.surface_has_authenticated_owner_2xx(&orig, &pt, &method_opt)
    }

    /// Reversible route non-existence check (`v4.2.2` `P2.1`): returns `true` iff BOTH an
    /// unauthenticated role (`none`/`anon`) AND at least one authenticated role probed the real
    /// HTTP `method` on the wire, and EVERY recorded wire observation on that `(origin, path_template, method)`
    /// matched the origin's nonexistent canary / soft-404 skeleton (`status != 204`).
    /// Reopens automatically (`false`) as soon as any non-canary response is observed.
    pub fn is_method_reversibly_nonexistent(
        &self,
        origin: &str,
        path_template: &str,
        method: &str,
    ) -> bool {
        let m_up = method.trim().to_ascii_uppercase();
        if m_up.is_empty() || m_up == EndpointCoverageNode::DISCOVERED_METHOD {
            return false;
        }
        let norm_origin =
            normalize_web_origin_url(origin).unwrap_or_else(|| origin.trim().to_string());
        let key = (norm_origin, path_template.to_string(), m_up);
        let Some(bucket) = self.method_wire_index.get(&key) else {
            return false;
        };
        let mut saw_unauth_canary = false;
        let mut saw_auth_canary = false;
        for obs in bucket {
            if !obs.on_wire {
                continue;
            }
            if obs.status == Some(204) {
                return false;
            }
            let matches_canary =
                obs.signal == EndpointSignal::Soft404 || self.is_obs_origin_fault(obs);
            if !matches_canary {
                return false;
            }
            if is_authenticated_role(&obs.role) {
                saw_auth_canary = true;
            } else {
                let r_lc = obs.role.trim().to_ascii_lowercase();
                if matches!(
                    r_lc.as_str(),
                    "none" | "anon" | "anonymous" | "unauth" | "unauthenticated"
                ) {
                    saw_unauth_canary = true;
                }
            }
        }
        saw_unauth_canary && saw_auth_canary
    }

    pub(crate) fn is_node_confirmed_by_provenance_or_wire(
        &self,
        node: &EndpointCoverageNode,
        primary_origin: &str,
    ) -> bool {
        if node.provenance.iter().any(|p| {
            matches!(
                p.as_str(),
                "static_confirmed" | "openapi" | "traffic_import" | "sitemap"
            )
        }) {
            return true;
        }
        for (method, cov) in &node.methods {
            if method == EndpointCoverageNode::DISCOVERED_METHOD {
                continue;
            }
            if cov.static_confirmed {
                return true;
            }
            for vc in cov.vectors.values() {
                for outcome in vc.roles.values() {
                    if !outcome.on_wire {
                        continue;
                    }
                    if matches!(
                        outcome.signal,
                        EndpointSignal::NotFound
                            | EndpointSignal::Soft404
                            | EndpointSignal::Soft500
                            | EndpointSignal::WafBlock
                            | EndpointSignal::Denied
                            | EndpointSignal::NeedsApproval
                            | EndpointSignal::TransportError
                            | EndpointSignal::Discovered
                    ) {
                        continue;
                    }
                    if let Some(st) = outcome.status
                        && !self.matches_origin_fault_baseline(
                            primary_origin,
                            st,
                            outcome.last_body_len,
                        )
                    {
                        return true;
                    }
                }
            }
        }
        false
    }

    pub(crate) fn is_node_method_confirmed_for_blocking(
        &self,
        node: &EndpointCoverageNode,
        primary_origin: &str,
        _m_up: &str,
        cov: &EndpointMethodCoverage,
    ) -> bool {
        if cov.static_confirmed
            || cov.request_count > 0
            || cov
                .vectors
                .values()
                .flat_map(|vc| vc.roles.values())
                .any(|o| {
                    o.on_wire
                        || (o.request_count > 0
                            && !matches!(
                                o.signal,
                                EndpointSignal::Denied
                                    | EndpointSignal::NeedsApproval
                                    | EndpointSignal::Discovered
                            ))
                })
        {
            return true;
        }
        self.is_node_confirmed_by_provenance_or_wire(node, primary_origin)
    }

    fn is_endpoint_method_confirmed_on_state(
        &self,
        origin: &str,
        path_template: &str,
        method: &str,
    ) -> bool {
        let norm_origin =
            normalize_web_origin_url(origin).unwrap_or_else(|| origin.trim().to_string());
        let key = format!("{norm_origin}{path_template}");
        let Some(node) = self.endpoints.get(&key) else {
            return false;
        };
        let m_up = method.trim().to_ascii_uppercase();
        if let Some(cov) = node.methods.get(&m_up) {
            return self.is_node_method_confirmed_for_blocking(node, &norm_origin, &m_up, cov);
        }
        self.is_node_confirmed_by_provenance_or_wire(node, &norm_origin)
    }

    fn method_probed_meaningfully(
        &self,
        node: &EndpointCoverageNode,
        primary_origin: &str,
        m_up: &str,
        settled_verdict_methods: &BTreeSet<(String, String, String)>,
        has_any_verdict_intents: bool,
    ) -> bool {
        if m_up == EndpointCoverageNode::DISCOVERED_METHOD {
            return false;
        }
        let mut candidate_origins: Vec<String> = vec![
            normalize_web_origin_url(primary_origin)
                .unwrap_or_else(|| primary_origin.trim().to_string()),
        ];
        for orig in &node.origins {
            let norm = normalize_web_origin_url(orig).unwrap_or_else(|| orig.trim().to_string());
            if !candidate_origins.contains(&norm) {
                candidate_origins.push(norm);
            }
        }

        for orig in &candidate_origins {
            if settled_verdict_methods.contains(&(
                orig.clone(),
                node.path_template.clone(),
                m_up.to_string(),
            )) || self.is_method_reversibly_nonexistent(orig, &node.path_template, m_up)
            {
                return true;
            }
        }

        let mut saw_indexed_wire_obs = false;
        for orig in &candidate_origins {
            let key = (orig.clone(), node.path_template.clone(), m_up.to_string());
            if let Some(bucket) = self.method_wire_index.get(&key) {
                saw_indexed_wire_obs = true;
                for obs in bucket {
                    if !obs.on_wire {
                        continue;
                    }
                    if self.is_obs_default_business_success(obs) {
                        return true;
                    }
                    if obs.status == Some(405)
                        && !self.is_obs_origin_fault(obs)
                        && obs.signal != EndpointSignal::WafBlock
                    {
                        return true;
                    }
                    if matches!(obs.status, Some(403 | 400 | 409 | 422))
                        && !self.is_obs_default_outer_gate_block(obs)
                        && (self.has_positive_baseline_for_method(orig, &node.path_template, m_up)
                            || !has_any_verdict_intents)
                    {
                        return true;
                    }
                }
            }
        }
        if saw_indexed_wire_obs {
            return false;
        }

        // Snapshot fallback when `method_wire_index` has no entries for this route:
        node.methods.iter().any(|(m, cov)| {
            m.eq_ignore_ascii_case(m_up)
                && cov.vectors.values().any(|vc| {
                    vc.roles.values().any(|outcome| {
                        if !outcome.on_wire
                            || matches!(
                                outcome.signal,
                                EndpointSignal::WafBlock
                                    | EndpointSignal::Soft404
                                    | EndpointSignal::Soft500
                                    | EndpointSignal::TransportError
                                    | EndpointSignal::Denied
                                    | EndpointSignal::NeedsApproval
                                    | EndpointSignal::Discovered
                            )
                        {
                            return false;
                        }
                        let Some(st) = outcome.status else {
                            return false;
                        };
                        if self.matches_origin_fault_baseline(
                            primary_origin,
                            st,
                            outcome.last_body_len,
                        ) {
                            return false;
                        }
                        self.is_role_outcome_business_2xx(primary_origin, outcome)
                            || st == 405
                            || (matches!(st, 403 | 400 | 409 | 422) && !has_any_verdict_intents)
                    })
                })
        })
    }
}

pub(crate) fn is_authenticated_role_name(role: &str) -> bool {
    is_authenticated_role(role)
}

fn is_authenticated_role(role: &str) -> bool {
    let lc = role.trim().to_ascii_lowercase();
    !lc.is_empty()
        && !is_synthetic_role(&lc)
        && !matches!(
            lc.as_str(),
            "anon" | "anonymous" | "unauth" | "unauthenticated"
        )
}

pub(super) fn looks_like_api_or_data_route(
    path_template: &str,
    method: &str,
    cov: &EndpointMethodCoverage,
) -> bool {
    if is_static_asset_path(path_template) {
        return false;
    }
    let lc = path_template.to_ascii_lowercase();
    if lc.starts_with("/.well-known/")
        || lc.ends_with("/openapi.json")
        || lc.ends_with("/swagger.json")
        || lc == "/robots.txt"
        || lc == "/favicon.ico"
    {
        return false;
    }
    let has_id_slot = path_template.contains("{id}")
        || path_template.contains("{uuid}")
        || path_template.contains("/{");
    if !has_id_slot {
        let last_seg = lc.trim_end_matches('/').rsplit('/').next().unwrap_or("");
        if matches!(
            last_seg,
            "login" | "logout" | "signin" | "signout" | "health" | "healthz" | "readyz" | "ping"
        ) {
            return false;
        }
    }
    has_id_slot
        || cov.vectors.keys().any(|v| !v.is_empty())
        || matches!(method, "POST" | "PUT" | "PATCH" | "DELETE")
        || lc == "/api"
        || lc.starts_with("/api/")
        || lc.contains("/api/")
        || lc == "/graphql"
        || lc.starts_with("/graphql/")
        || lc.ends_with("/graphql")
        || lc.starts_with("/rest/")
        || lc.contains("/rest/")
        || lc.starts_with("/rpc/")
        || lc.contains("/rpc/")
        || lc.starts_with("/trpc/")
        || lc.contains("/trpc/")
        || lc.starts_with("/odata/")
        || lc.contains("/odata/")
        || lc == "/admin"
        || lc.starts_with("/admin/")
        || lc.contains("/admin/")
        || lc == "/internal"
        || lc.starts_with("/internal/")
        || lc.contains("/internal/")
        || lc.ends_with(".json")
        || lc.ends_with(".xml")
        || lc.split('/').any(|seg| {
            seg.strip_prefix('v')
                .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
        })
}
