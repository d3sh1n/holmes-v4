//! First-class execution epoch (`Attempt`), relational evidence (`EvidenceLink`),
//! and unified empirical coverage evidence levels (`CoverageEvidenceLevel`) (`WP1`, `WP5`, `WP6`).

use std::collections::BTreeSet;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::model::ActorRole;
use crate::{MAX_SUMMARY_BYTES, Result, ensure, valid_hash, valid_id, valid_text};

fn default_attempt_actor() -> ActorRole {
    ActorRole::Worker
}

/// Lifecycle state of a single execution epoch (`Attempt`).
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    Serialize,
    Deserialize,
    JsonSchema,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
)]
#[serde(rename_all = "snake_case")]
pub enum AttemptStatus {
    #[default]
    Scheduled,
    Claimed,
    Running,
    Settling,
    Succeeded,
    Failed,
    Aborted,
    OutcomeUnknown,
}

impl AttemptStatus {
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Succeeded | Self::Failed | Self::Aborted | Self::OutcomeUnknown
        )
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Scheduled => "scheduled",
            Self::Claimed => "claimed",
            Self::Running => "running",
            Self::Settling => "settling",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Aborted => "aborted",
            Self::OutcomeUnknown => "outcome_unknown",
        }
    }
}

/// Terminal execution disposition of an `Attempt` (describes execution, not target safety).
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    Serialize,
    Deserialize,
    JsonSchema,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
)]
#[serde(rename_all = "snake_case")]
pub enum AttemptOutcome {
    Completed,
    Parked,
    Escalated,
    Exhausted,
    Failed,
    Aborted,
    #[default]
    OutcomeUnknown,
}

impl AttemptOutcome {
    pub fn to_terminal_status(self) -> AttemptStatus {
        match self {
            Self::Completed | Self::Parked | Self::Escalated | Self::Exhausted => {
                AttemptStatus::Succeeded
            }
            Self::Failed => AttemptStatus::Failed,
            Self::Aborted => AttemptStatus::Aborted,
            Self::OutcomeUnknown => AttemptStatus::OutcomeUnknown,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Parked => "parked",
            Self::Escalated => "escalated",
            Self::Exhausted => "exhausted",
            Self::Failed => "failed",
            Self::Aborted => "aborted",
            Self::OutcomeUnknown => "outcome_unknown",
        }
    }
}

/// Token consumption billed during an `Attempt`.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(default)]
pub struct AttemptTokenUsage {
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub cached_tokens: u64,
    pub total_tokens: u64,
}

/// Provenance confidence distinguishing runtime-recorded `Attempt`s from synthesized legacy views (`10.1 #2`).
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    Serialize,
    Deserialize,
    JsonSchema,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
)]
#[serde(rename_all = "snake_case")]
pub enum AttributionConfidence {
    #[default]
    Exact,
    Inferred,
}

impl AttributionConfidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Inferred => "inferred",
        }
    }
}

/// First-class persisted execution epoch binding `Intent`, `Worker`, model route, tool trajectory,
/// token usage, lineage capsule, and mounted experience cards (`5.1`).
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct Attempt {
    pub id: String,
    pub intent_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hypothesis_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_attempt_id: Option<String>,
    pub worker_id: String,
    #[serde(default = "default_attempt_actor")]
    pub actor: ActorRole,
    #[serde(default)]
    pub model_route: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_snapshot_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_snapshot_hash: Option<String>,
    #[serde(default)]
    pub started_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at_ms: Option<u64>,
    #[serde(default)]
    pub status: AttemptStatus,
    #[serde(default)]
    pub turn_budget: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_budget: Option<u64>,
    #[serde(default)]
    pub tokens_used: AttemptTokenUsage,
    #[serde(default)]
    pub tool_call_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lineage_capsule_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<AttemptOutcome>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub mounted_card_ids: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub explicitly_cited_card_ids: BTreeSet<String>,
    #[serde(default)]
    pub attribution_confidence: AttributionConfidence,
    #[serde(default)]
    pub updated_at_revision: u64,
}

impl Default for Attempt {
    fn default() -> Self {
        Self {
            id: String::new(),
            intent_id: String::new(),
            hypothesis_id: None,
            parent_attempt_id: None,
            worker_id: String::new(),
            actor: ActorRole::Worker,
            model_route: String::new(),
            provider_id: None,
            prompt_snapshot_hash: None,
            tool_snapshot_hash: None,
            started_at_ms: 0,
            finished_at_ms: None,
            status: AttemptStatus::Scheduled,
            turn_budget: 0,
            token_budget: None,
            tokens_used: AttemptTokenUsage::default(),
            tool_call_count: 0,
            lineage_capsule_hash: None,
            outcome: None,
            mounted_card_ids: BTreeSet::new(),
            explicitly_cited_card_ids: BTreeSet::new(),
            attribution_confidence: AttributionConfidence::Exact,
            updated_at_revision: 0,
        }
    }
}

impl Attempt {
    pub fn validate(&self) -> Result<()> {
        ensure(valid_id(&self.id), "attempt id is invalid")?;
        let valid_intent_fk = valid_id(&self.intent_id)
            || (self.actor == ActorRole::Verifier
                && self.intent_id.len() <= crate::MAX_ID_BYTES
                && self.intent_id.split_once('#').is_some_and(|(head, inst)| {
                    head.starts_with("verify:") && valid_id(head) && valid_id(inst)
                }));
        ensure(valid_intent_fk, "attempt intent_id is invalid")?;
        ensure(valid_id(&self.worker_id), "attempt worker_id is invalid")?;
        if let Some(ref hid) = self.hypothesis_id {
            ensure(valid_id(hid), "attempt hypothesis_id is invalid")?;
        }
        if let Some(ref pid) = self.parent_attempt_id {
            ensure(
                valid_id(pid) && pid != &self.id,
                "attempt parent_attempt_id is invalid or self-referential",
            )?;
        }
        ensure(
            self.model_route.len() <= 256,
            "attempt model_route exceeds 256 bytes",
        )?;
        if let Some(ref prov) = self.provider_id {
            ensure(
                valid_text(prov, 128),
                "attempt provider_id must be 1..=128 bytes when set",
            )?;
        }
        if let Some(ref ph) = self.prompt_snapshot_hash {
            ensure(
                valid_hash(ph),
                "attempt prompt_snapshot_hash must be 64 hex chars",
            )?;
        }
        if let Some(ref th) = self.tool_snapshot_hash {
            ensure(
                valid_hash(th),
                "attempt tool_snapshot_hash must be 64 hex chars",
            )?;
        }
        if let Some(ref ch) = self.lineage_capsule_hash {
            ensure(
                valid_hash(ch),
                "attempt lineage_capsule_hash must be 64 hex chars",
            )?;
        }
        ensure(
            self.mounted_card_ids.len() <= 64 && self.explicitly_cited_card_ids.len() <= 64,
            "attempt mounted/cited card sets exceed 64 limit",
        )?;
        for cid in self
            .mounted_card_ids
            .iter()
            .chain(self.explicitly_cited_card_ids.iter())
        {
            ensure(
                !cid.trim().is_empty() && cid.len() <= 192,
                "attempt card id is invalid",
            )?;
        }
        Ok(())
    }
}

/// Experimental role played by an immutable `Artifact` within a comparative test or conclusion (`5.3`).
#[derive(
    Clone, Copy, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq, PartialOrd, Ord, Hash,
)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceRelation {
    OwnerBaseline,
    Attacker,
    Anonymous,
    Attack,
    NegativeControl,
    Readback,
    Supporting,
    Contradicting,
}

impl EvidenceRelation {
    /// True when this relation constitutes positive/supporting evidence for a vulnerability hypothesis.
    pub fn is_supporting(self) -> bool {
        matches!(
            self,
            Self::Supporting | Self::Attack | Self::Attacker | Self::Anonymous | Self::Readback
        )
    }

    /// True when this relation constitutes falsifying/negative-control evidence against a hypothesis.
    pub fn is_contradicting(self) -> bool {
        matches!(self, Self::Contradicting | Self::NegativeControl)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::OwnerBaseline => "owner_baseline",
            Self::Attacker => "attacker",
            Self::Anonymous => "anonymous",
            Self::Attack => "attack",
            Self::NegativeControl => "negative_control",
            Self::Readback => "readback",
            Self::Supporting => "supporting",
            Self::Contradicting => "contradicting",
        }
    }
}

/// Target cognitive or coverage entity supported/contradicted by an `EvidenceLink`.
#[derive(
    Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq, PartialOrd, Ord, Hash,
)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EvidenceSubject {
    Hypothesis { id: String },
    Finding { id: String },
    CoverageCell { key: String },
    Primitive { id: String },
}

impl EvidenceSubject {
    pub fn kind_str(&self) -> &'static str {
        match self {
            Self::Hypothesis { .. } => "hypothesis",
            Self::Finding { .. } => "finding",
            Self::CoverageCell { .. } => "coverage_cell",
            Self::Primitive { .. } => "primitive",
        }
    }

    pub fn subject_id(&self) -> &str {
        match self {
            Self::Hypothesis { id } | Self::Finding { id } | Self::Primitive { id } => id.as_str(),
            Self::CoverageCell { key } => key.as_str(),
        }
    }

    pub fn index_key(&self) -> String {
        format!("{}:{}", self.kind_str(), self.subject_id())
    }

    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Hypothesis { id } => {
                ensure(valid_id(id), "evidence_link hypothesis id is invalid")?
            }
            Self::Finding { id } => ensure(valid_id(id), "evidence_link finding id is invalid")?,
            Self::Primitive { id } => {
                ensure(valid_id(id), "evidence_link primitive id is invalid")?
            }
            Self::CoverageCell { key } => ensure(
                valid_text(key, 384),
                "evidence_link coverage_cell key must be 1..=384 bytes",
            )?,
        }
        Ok(())
    }
}

/// Relational link connecting `(attempt_id, execution_id, artifact_hash)` to a subject entity (`5.3`).
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct EvidenceLink {
    pub attempt_id: String,
    pub execution_id: String,
    pub artifact_hash: String,
    pub relation: EvidenceRelation,
    pub subject: EvidenceSubject,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl EvidenceLink {
    pub fn validate(&self) -> Result<()> {
        ensure(
            valid_id(&self.attempt_id),
            "evidence_link attempt_id is invalid",
        )?;
        ensure(
            valid_id(&self.execution_id),
            "evidence_link execution_id is invalid",
        )?;
        ensure(
            valid_hash(&self.artifact_hash),
            "evidence_link artifact_hash must be 64 hex chars",
        )?;
        self.subject.validate()?;
        if let Some(ref n) = self.note {
            ensure(
                n.len() <= MAX_SUMMARY_BYTES,
                "evidence_link note exceeds 512 bytes",
            )?;
        }
        Ok(())
    }
}

/// Empirical 7-state coverage evidence level unifying `endpoints`, `penetration_ledger`, and `risk_coverage` (`8.3`).
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    Serialize,
    Deserialize,
    JsonSchema,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
)]
#[serde(rename_all = "snake_case")]
pub enum CoverageEvidenceLevel {
    /// Known from JS bundles, schemas, or passive traffic, never actively requested on wire.
    #[default]
    Discovered,
    /// Request sent, but did not reach handler semantics or lacks comparative controls.
    Requested,
    /// Confirmed to have reached the target business handler semantics.
    Reached,
    /// Comparative probes (Owner/Attacker/Anonymous/Canary) yielded distinguishable outcomes.
    Differentiated,
    /// Falsification criteria met under explicit role/vector/state/risk conditions.
    RuledOut,
    /// WAF, auth wall, timeout, pending async OOB, unknown attempt outcome, or insufficient evidence.
    Inconclusive,
    /// Structurally inapplicable to this surface/risk cell (excluded from coverage denominator).
    NotApplicable,
}

impl CoverageEvidenceLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Discovered => "discovered",
            Self::Requested => "requested",
            Self::Reached => "reached",
            Self::Differentiated => "differentiated",
            Self::RuledOut => "ruled_out",
            Self::Inconclusive => "inconclusive",
            Self::NotApplicable => "not_applicable",
        }
    }
}
