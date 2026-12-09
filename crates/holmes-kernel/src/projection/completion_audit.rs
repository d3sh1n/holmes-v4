use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

use super::events_view::EventRecordView;
use crate::cognition::{GapStatus, GoalStatus, IntentStatus, SettlementVerdict};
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
                || sk.eq_ignore_ascii_case(path_template)
                || sk.eq_ignore_ascii_case(&method_path)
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
            if sk_method.is_some_and(|m| !m.eq_ignore_ascii_case(method)) {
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
                        Some(SettlementVerdict::Opaque { raw_hashes, .. }) => {
                            let mut any_obs = false;
                            for h in raw_hashes {
                                if let Some(obs) = self.resolve_observation_by_artifact(h) {
                                    any_obs = true;
                                    let orig = normalize_web_origin_url(&obs.origin)
                                        .unwrap_or_else(|| obs.origin.trim().to_string());
                                    let m_up = obs.method.trim().to_ascii_uppercase();
                                    opaque_candidates.push((
                                        format!("{m_up} {orig}{}", obs.path_template),
                                        intent.updated_at_revision,
                                    ));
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
                                opaque_candidates.push((fallback, intent.updated_at_revision));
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

        let effective_nodes = self.effective_endpoint_nodes(None);
        let verified_auth_prims = self
            .primitives
            .values()
            .filter(|p| !p.invalidated && p.verified && p.kind.eq_ignore_ascii_case("auth_session"))
            .count();
        let live_2xx_auth_roles = self.live_2xx_auth_roles();
        let has_multi_role_capability = verified_auth_prims >= 2 || live_2xx_auth_roles.len() >= 2;

        let mut unprobed_write_endpoints = Vec::new();
        let mut unprobed_read_endpoints_count = 0usize;
        let mut single_role_auth_gaps = Vec::new();

        for node in &effective_nodes {
            let Some(origin) = self.eligible_endpoint_origin(node) else {
                continue;
            };

            let mut had_unprobed_write = false;
            for method in node.methods.keys() {
                let m_up = method.trim().to_ascii_uppercase();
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
                    had_unprobed_write = true;
                    let formatted = format!("{m_up} {origin}{}", node.path_template);
                    if unprobed_write_endpoints.len() < 12
                        && !unprobed_write_endpoints.contains(&formatted)
                    {
                        unprobed_write_endpoints.push(formatted);
                    }
                }
            }

            if !had_unprobed_write && node.unprobed() {
                unprobed_read_endpoints_count += 1;
            }

            if has_multi_role_capability && single_role_auth_gaps.len() < 8 {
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
                                if outcome.signal != EndpointSignal::Soft404
                                    && outcome.signal != EndpointSignal::Soft500
                                    && outcome.status.is_some_and(|s| (200..300).contains(&s))
                                {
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
                if !covered_by_blocked_edge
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
        let open_anomaly_leads_count = self.anomaly_leads.values().filter(|l| !l.resolved).count();

        let directed_mode = self.policy.mission_mode == MissionMode::Directed;
        let is_coverage_satisfied = settled_intents_count > 0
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
            && explicit_blocked_edges.is_empty();

        let phase = match self.operational_state {
            CaseOperationalState::Stopped => CaseExecutionPhase::Stopped,
            CaseOperationalState::Paused => CaseExecutionPhase::Paused,
            CaseOperationalState::Active => {
                if guard_parked_intents_count > 0 {
                    CaseExecutionPhase::Stalled
                } else if active_or_claimed_intents > 0 {
                    CaseExecutionPhase::Active
                } else if parked_intents_count > 0 || self.pending_approvals_count() > 0 {
                    CaseExecutionPhase::BlockedOnPrerequisites
                } else if settled_intents_count > 0 && is_coverage_satisfied {
                    CaseExecutionPhase::Completed
                } else if (settled_intents_count > 0
                    || verdictless_exhausted_count > 0
                    || hold_deferred_intents_count > 0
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
        }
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
            )) {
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
                        (200..300).contains(&st)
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
