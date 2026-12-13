//! On-demand 2-Tier `WorkflowStateGraph` and `WorkflowTransitionCoverage` (`v4.5` Wave 2, `NextGen §6.1` & `Review §5.1, §5.3, §6.10`).
//!
//! Architectural Guardrails:
//! - **Tier-0 Default Stateless Layer**: Plain read-only queries, static assets, and stateless CRUD
//!   endpoints allocate **0** `WorkflowStateGraph` nodes and continue using O(1) `FiveDimOperationKey`.
//! - **Tier-1 On-Demand Stateful Layer**: Instantiated ONLY when either:
//!   `(a)` explicitly registered (`WorkflowStateGraphUpserted`), OR
//!   `(b)` multi-step `WirePlanExecution` / dataflow traffic BOTH carries a stateful workflow handle
//!   (`order_id`, `cart_id`, `checkout_id`, `lock_token`, `refund_id`, `payout_id`, `coupon_code`)
//!   AND traverses an explicit lifecycle transition verb (`/lock`, `/approve`, `/redeem`, `/refund`,
//!   `/cancel`, `/confirm`, `/pay`, `/ship`, `/settle`) paired with a domain lifecycle state field
//!   (never false-activated by generic `{"status":"ok"}` API envelopes).
//! - **Composite State Key (`Review §5.1`)**: Tracks observed entity state snapshots by
//!   `(origin, entity_family, entity_id, tenant_or_role, credential_epoch)` so cross-tenant or
//!   post-credential-rotation states never alias.

use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::model::{EndpointObservation, FiveDimOperationKey};

pub const MAX_WORKFLOW_STATE_GRAPHS: usize = 64;
pub const MAX_WORKFLOW_TRANSITION_COVERAGE_ENTRIES: usize = 512;
pub const MAX_OBSERVED_ENTITY_STATE_SNAPSHOTS: usize = 512;

/// Composite entity state identity preventing cross-tenant / cross-epoch state aliasing (`v4.5` Wave 2 `Review §5.1`).
#[derive(
    Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
pub struct WorkflowEntityStateKey {
    pub origin: String,
    pub entity_family: String,
    pub entity_id: String,
    pub tenant_or_role: String,
    pub credential_epoch: u64,
}

impl WorkflowEntityStateKey {
    pub fn storage_key(&self) -> String {
        format!(
            "{}::{}::{}::{}::epoch{}",
            self.origin,
            self.entity_family,
            self.entity_id,
            self.tenant_or_role,
            self.credential_epoch
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ObservedEntityStateSnapshot {
    pub key: WorkflowEntityStateKey,
    pub workflow_id: String,
    pub state_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_artifact_hash: Option<String>,
    pub updated_at_revision: u64,
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum CompareOp {
    Lt,
    Le,
    Eq,
    Ge,
    Gt,
    Ne,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EntityLifecycleNode {
    pub state_name: String,
    /// Authoritative readback operation (Endpoint B, e.g. `GET /api/wallet/ledger` or `GET /api/orders/{id}`).
    pub readback_op: FiveDimOperationKey,
    /// JSON Pointer anchoring the state truth value (e.g. `"/data/order_status"`).
    pub state_json_pointer: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WorkflowTransitionEdge {
    pub from_state: String,
    pub to_state: String,
    /// Mutating write operation triggering the state transition (Endpoint A, e.g. `POST /api/orders/{id}/partial-refund`).
    pub via_op: FiveDimOperationKey,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_handles: Vec<String>,
}

/// Cross-endpoint business invariants (`v4.5` Wave 2 `NextGen §6.1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "invariant_kind", rename_all = "snake_case")]
pub enum CrossEndpointInvariant {
    /// Value / balance / quota conservation: e.g. `sum(refunds) <= paid_amount` on `readback_op`.
    ConservationOfValue {
        readback_op: FiveDimOperationKey,
        lhs_pointer: String,
        op: CompareOp,
        rhs_pointer: String,
    },
    /// Monotonic lifecycle ordering: forbids illegal backward transitions or prerequisite-skipping jumps.
    MonotonicStateOrder {
        forbidden_from: String,
        forbidden_to: String,
    },
    /// Single-use token / coupon idempotency under replay or concurrent race cohorts.
    SingleUseIdempotency {
        handle_name: String,
        max_effect_count: u32,
    },
    /// Cross-actor state isolation: Actor B's `mutation_op` (Endpoint A) MUST NOT alter Actor A's
    /// entity state/balance on `owner_readback_op` (Endpoint B).
    CrossActorIsolation {
        mutation_op: FiveDimOperationKey,
        owner_readback_op: FiveDimOperationKey,
        protected_pointer: String,
    },
}

/// On-demand Tier-1 business workflow state graph (`v4.5` Wave 2 `NextGen §6.1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WorkflowStateGraph {
    pub workflow_id: String,
    pub origin: String,
    pub entity_family: String,
    #[serde(default)]
    pub states: BTreeMap<String, EntityLifecycleNode>,
    #[serde(default)]
    pub transitions: Vec<WorkflowTransitionEdge>,
    #[serde(default)]
    pub invariants: Vec<CrossEndpointInvariant>,
    pub updated_at_revision: u64,
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum TransitionPerturbationClass {
    SkipPrerequisite,
    ReplaySameState,
    ReverseTransition,
    ConcurrentRace,
    CrossRoleHandoff,
}

impl TransitionPerturbationClass {
    pub const ALL: [Self; 5] = [
        Self::SkipPrerequisite,
        Self::ReplaySameState,
        Self::ReverseTransition,
        Self::ConcurrentRace,
        Self::CrossRoleHandoff,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SkipPrerequisite => "skip_prerequisite",
            Self::ReplaySameState => "replay_same_state",
            Self::ReverseTransition => "reverse_transition",
            Self::ConcurrentRace => "concurrent_race",
            Self::CrossRoleHandoff => "cross_role_handoff",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum TransitionCoverageStatus {
    Untested,
    ProbedInconclusive {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        artifact_hash: Option<String>,
    },
    Defended {
        mutation_artifact_hash: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        readback_artifact_hash: Option<String>,
    },
    Violated {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        finding_id: Option<String>,
        mutation_artifact_hash: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        readback_artifact_hash: Option<String>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WorkflowTransitionCoverageEntry {
    pub workflow_id: String,
    pub from_state: String,
    pub via_op: FiveDimOperationKey,
    pub perturbation: TransitionPerturbationClass,
    pub status: TransitionCoverageStatus,
    pub updated_at_revision: u64,
}

impl WorkflowTransitionCoverageEntry {
    pub fn coverage_key(
        workflow_id: &str,
        from_state: &str,
        via_op: &FiveDimOperationKey,
        perturbation: TransitionPerturbationClass,
    ) -> String {
        format!(
            "{}::{}::{}::{}::{}::{}::{}",
            workflow_id,
            from_state,
            via_op.origin,
            via_op.method,
            via_op.path_template,
            via_op.operation,
            perturbation.as_str()
        )
    }

    pub fn key(&self) -> String {
        Self::coverage_key(
            &self.workflow_id,
            &self.from_state,
            &self.via_op,
            self.perturbation,
        )
    }
}

const WORKFLOW_HANDLE_KEYWORDS: &[&str] = &[
    "lock_token",
    "checkout_token",
    "workflow_token",
    "step_token",
    "order_id",
    "cart_id",
    "checkout_id",
    "refund_id",
    "payout_id",
    "invoice_id",
    "escrow_id",
    "ticket_id",
    "coupon_code",
    "voucher_code",
];

const LIFECYCLE_ACTION_SEGMENTS: &[&str] = &[
    "lock",
    "unlock",
    "approve",
    "reject",
    "redeem",
    "refund",
    "partial-refund",
    "cancel",
    "confirm",
    "pay",
    "capture",
    "settle",
    "ship",
    "complete",
    "finalize",
    "revoke",
    "transfer",
];

const DOMAIN_LIFECYCLE_STATE_KEYS: &[&str] = &[
    "order_status",
    "payment_status",
    "refund_status",
    "payout_status",
    "checkout_state",
    "checkout_step",
    "workflow_state",
    "lifecycle_state",
    "lifecycle_phase",
    "approval_status",
    "fulfillment_status",
];

pub fn is_workflow_handle_param_name(name: &str) -> bool {
    let lc = name.trim().to_ascii_lowercase();
    WORKFLOW_HANDLE_KEYWORDS
        .iter()
        .any(|kw| lc == *kw || lc.ends_with(&format!("_{kw}")))
}

pub fn path_has_lifecycle_transition_verb(path_template: &str) -> bool {
    path_template
        .split('/')
        .map(|seg| seg.trim().to_ascii_lowercase())
        .any(|seg| LIFECYCLE_ACTION_SEGMENTS.contains(&seg.as_str()))
}

pub fn infer_entity_family_from_path(path_template: &str) -> Option<String> {
    let segs: Vec<&str> = path_template
        .split('/')
        .filter(|s| {
            !(s.is_empty()
                || matches!(
                    s.to_ascii_lowercase().as_str(),
                    "api" | "v1" | "v2" | "v3" | "rest" | "internal" | "public"
                )
                || (s.starts_with('{') && s.ends_with('}')))
        })
        .collect();
    segs.first().map(|s| {
        let lc = s.to_ascii_lowercase();
        lc.strip_suffix('s')
            .filter(|stem| stem.len() >= 3)
            .unwrap_or(&lc)
            .to_string()
    })
}

/// Strict Tier-1 on-demand activation test (`Review §5.3 & §6.10`):
/// Returns `Some((entity_family, state_field))` ONLY when we observe BOTH a workflow handle or
/// explicit lifecycle transition verb AND a domain lifecycle state field (preventing generic
/// `{"status":"ok"}` envelopes on stateless CRUD from ever creating a `WorkflowStateGraph`).
pub fn should_activate_tier1_workflow_graph(
    method: &str,
    path_template: &str,
    observed_param_or_handle_names: &BTreeSet<String>,
    observed_read_keys: &BTreeSet<String>,
) -> Option<(String, String)> {
    let is_mutating = matches!(
        method.trim().to_ascii_uppercase().as_str(),
        "POST" | "PUT" | "PATCH"
    );
    let has_lifecycle_verb = is_mutating && path_has_lifecycle_transition_verb(path_template);
    let has_workflow_handle = observed_param_or_handle_names
        .iter()
        .any(|k| is_workflow_handle_param_name(k));

    if !has_lifecycle_verb && !has_workflow_handle {
        return None;
    }

    // Require either an unambiguous domain lifecycle key (`order_status`, `workflow_state`, ...)
    // OR (`status`/`state`/`phase`/`step` SPECIFICALLY paired with BOTH a workflow handle AND a lifecycle transition verb).
    let explicit_domain_key = observed_read_keys.iter().find(|rk| {
        let lc = rk.to_ascii_lowercase();
        DOMAIN_LIFECYCLE_STATE_KEYS.contains(&lc.as_str())
    });
    let state_key = if let Some(dk) = explicit_domain_key {
        dk.clone()
    } else if has_lifecycle_verb && has_workflow_handle {
        observed_read_keys
            .iter()
            .find(|rk| {
                matches!(
                    rk.to_ascii_lowercase().as_str(),
                    "status" | "state" | "phase" | "step"
                )
            })?
            .clone()
    } else {
        return None;
    };

    let family = infer_entity_family_from_path(path_template)?;
    Some((family, state_key))
}

pub fn path_template_matches(pattern_tpl: &str, observed_tpl_or_path: &str) -> bool {
    if pattern_tpl == observed_tpl_or_path {
        return true;
    }
    let p_segs: Vec<&str> = pattern_tpl.split('/').filter(|s| !s.is_empty()).collect();
    let o_segs: Vec<&str> = observed_tpl_or_path
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    if p_segs.len() != o_segs.len() {
        return false;
    }
    p_segs.iter().zip(o_segs.iter()).all(|(ps, os)| {
        ps == os
            || (ps.starts_with('{') && ps.ends_with('}'))
            || (os.starts_with('{') && os.ends_with('}'))
    })
}

pub fn op_matches_observation(op: &FiveDimOperationKey, obs: &EndpointObservation) -> bool {
    let obs_origin = crate::model::normalize_web_origin_url(&obs.origin)
        .unwrap_or_else(|| obs.origin.trim().to_string());
    let op_origin = crate::model::normalize_web_origin_url(&op.origin)
        .unwrap_or_else(|| op.origin.trim().to_string());
    obs_origin.eq_ignore_ascii_case(&op_origin)
        && obs.method.eq_ignore_ascii_case(&op.method)
        && (path_template_matches(&op.path_template, &obs.path_template)
            || path_template_matches(&op.path_template, &obs.path))
        && (op.operation.is_empty() || obs.effective_operation() == op.operation)
}

impl WorkflowStateGraph {
    /// Seed default untested `WorkflowTransitionCoverageEntry` rows for each transition edge's
    /// high-value perturbation classes (`SkipPrerequisite`, `ReplaySameState`, `ConcurrentRace`, `CrossRoleHandoff`).
    pub fn seed_default_transition_coverage(&self) -> Vec<WorkflowTransitionCoverageEntry> {
        let mut out = Vec::new();
        for edge in &self.transitions {
            for pert in [
                TransitionPerturbationClass::SkipPrerequisite,
                TransitionPerturbationClass::ReplaySameState,
                TransitionPerturbationClass::ConcurrentRace,
                TransitionPerturbationClass::CrossRoleHandoff,
            ] {
                out.push(WorkflowTransitionCoverageEntry {
                    workflow_id: self.workflow_id.clone(),
                    from_state: edge.from_state.clone(),
                    via_op: edge.via_op.clone(),
                    perturbation: pert,
                    status: TransitionCoverageStatus::Untested,
                    updated_at_revision: self.updated_at_revision,
                });
            }
        }
        out
    }

    /// True when `mutation_obs` matches a registered transition `via_op` (or `CrossActorIsolation.mutation_op`)
    /// AND `readback_obs` matches a registered lifecycle `readback_op` (or `CrossEndpointInvariant` readback op)
    /// on this `WorkflowStateGraph` (`Write-A -> Read-B` cross-endpoint causal pairing!).
    pub fn matches_write_a_read_b_pair(
        &self,
        mutation_obs: &EndpointObservation,
        readback_obs: &EndpointObservation,
    ) -> bool {
        let mut_matches_edge = self
            .transitions
            .iter()
            .any(|e| op_matches_observation(&e.via_op, mutation_obs));
        let read_matches_state = self
            .states
            .values()
            .any(|s| op_matches_observation(&s.readback_op, readback_obs));
        if mut_matches_edge && read_matches_state {
            return true;
        }
        for inv in &self.invariants {
            match inv {
                CrossEndpointInvariant::CrossActorIsolation {
                    mutation_op,
                    owner_readback_op,
                    ..
                } => {
                    if op_matches_observation(mutation_op, mutation_obs)
                        && op_matches_observation(owner_readback_op, readback_obs)
                    {
                        return true;
                    }
                }
                CrossEndpointInvariant::ConservationOfValue { readback_op, .. } => {
                    if mut_matches_edge && op_matches_observation(readback_op, readback_obs) {
                        return true;
                    }
                }
                _ => {}
            }
        }
        false
    }

    pub fn participates_in_workflow(
        &self,
        origin: &str,
        path_template: &str,
        method: &str,
    ) -> bool {
        let norm_orig = crate::model::normalize_web_origin_url(origin)
            .unwrap_or_else(|| origin.trim().to_string());
        let matches_key = |op: &FiveDimOperationKey| -> bool {
            let op_orig = crate::model::normalize_web_origin_url(&op.origin)
                .unwrap_or_else(|| op.origin.trim().to_string());
            op_orig.eq_ignore_ascii_case(&norm_orig)
                && path_template_matches(&op.path_template, path_template)
                && op.method.eq_ignore_ascii_case(method)
        };
        self.transitions.iter().any(|e| matches_key(&e.via_op))
            || self.states.values().any(|s| matches_key(&s.readback_op))
            || self.invariants.iter().any(|inv| match inv {
                CrossEndpointInvariant::ConservationOfValue { readback_op, .. } => {
                    matches_key(readback_op)
                }
                CrossEndpointInvariant::CrossActorIsolation {
                    mutation_op,
                    owner_readback_op,
                    ..
                } => matches_key(mutation_op) || matches_key(owner_readback_op),
                _ => false,
            })
    }
}
