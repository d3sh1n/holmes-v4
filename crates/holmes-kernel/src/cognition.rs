//! Lightweight Holmes v4 business-logic cognition + Gen-4 bidirectional
//! `Primitive ⇄ Gap` blackboard search primitives.
//!
//! Unlike v3, none of these objects gate exploration tool calls. Agents write
//! them whenever structured reasoning helps deepen understanding, prevent
//! loops, bridge multi-step exploit chains, or resume cleanly across context
//! compaction. When a `ProductModel` or `Invariant` is revised to a newer
//! version, `StaleReference` detection automatically highlights every
//! downstream assumption or hypothesis anchored to an older version.

use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::model::ActorRole;
use crate::{
    MAX_ARTIFACT_REFS, MAX_SUMMARY_BYTES, MAX_TEXT_BYTES, Result, ensure, valid_hash, valid_id,
    valid_text,
};

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

/// Epistemic source label keeping observed facts distinct from model guesses.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CognitiveBasis {
    Observed,
    Inferred,
    Unknown,
}

/// Exact versioned pointer to a `ProductModel`, `Invariant`, or `ImplementationAssumption`.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct VersionedObjectRef {
    pub object_id: String,
    pub version: u64,
}

/// Append-only version chain preserving historical understanding alongside the current head.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct VersionedObject<T> {
    pub id: String,
    pub target: String,
    pub current_version: u64,
    pub versions: BTreeMap<u64, T>,
}

impl<T> VersionedObject<T> {
    pub fn current(&self) -> Option<&T> {
        self.versions.get(&self.current_version)
    }
}

/// Primitives for modeling a target system's business logic, architecture, or protocol.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProductModelEntryKind {
    /// Protected data, actors, tenants, balances, credentials, memory regions, or services.
    Entity,
    /// User operations, API/RPC handlers, CLI/syscall entries, async jobs/consumers.
    Operation,
    /// Lifecycle / state-machine transitions.
    StateTransition,
    /// Component that authoritatively decides identity, ownership, price, or permission.
    AuthoritySource,
    /// Boundary where inputs/tokens/state cross layers and get re-parsed or re-checked.
    TrustBoundary,
    /// Explicit modeling blind spot to clarify later.
    Unknown,
}

fn default_cognitive_basis_inferred() -> CognitiveBasis {
    CognitiveBasis::Inferred
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct ProductModelEntry {
    pub id: String,
    pub kind: ProductModelEntryKind,
    pub statement: String,
    #[serde(default = "default_cognitive_basis_inferred")]
    pub basis: CognitiveBasis,
    #[serde(default)]
    pub artifact_hashes: BTreeSet<String>,
}

/// Versioned localized model of a target system's structure & trust boundaries.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct ProductModel {
    pub id: String,
    pub target: String,
    pub version: u64,
    pub entries: Vec<ProductModelEntry>,
    pub updated_at_revision: u64,
}

impl ProductModel {
    pub fn validate(&self) -> Result<()> {
        ensure(valid_id(&self.id), "product model id is invalid")?;
        ensure(
            valid_text(&self.target, 256),
            "product model target is invalid",
        )?;
        ensure(self.version >= 1, "product model version must be >= 1")?;
        ensure(
            !self.entries.is_empty() && self.entries.len() <= 128,
            "product model needs 1..=128 entries",
        )?;
        let mut ids = BTreeSet::new();
        for entry in &self.entries {
            ensure(valid_id(&entry.id), "product model entry id is invalid")?;
            ensure(
                ids.insert(entry.id.as_str()),
                "product model entry ids must be unique within a version",
            )?;
            ensure(
                valid_text(&entry.statement, MAX_TEXT_BYTES),
                "product model entry statement is invalid",
            )?;
            ensure(
                entry.artifact_hashes.len() <= MAX_ARTIFACT_REFS,
                "product model entry artifact refs exceed limit",
            )?;
            for h in &entry.artifact_hashes {
                ensure(
                    valid_hash(h),
                    "product model entry artifact hash is malformed",
                )?;
            }
        }
        Ok(())
    }

    pub fn entity_ids(&self) -> BTreeSet<&str> {
        self.entries
            .iter()
            .filter(|e| e.kind == ProductModelEntryKind::Entity)
            .map(|e| e.id.as_str())
            .collect()
    }
}

/// Provenance of a security/business-logic invariant.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RequirementSource {
    OperatorDeclared,
    ObservableContract,
    InferredExpectation,
    CalibratedExpectation { note_id: String },
}

/// Security or business-logic invariant derived from a specific `ProductModel` version.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct Invariant {
    pub id: String,
    pub target: String,
    pub version: u64,
    pub product_model_ref: VersionedObjectRef,
    #[serde(default)]
    pub subjects: Vec<String>,
    pub statement: String,
    #[serde(default)]
    pub conditions: Vec<String>,
    pub requirement_source: RequirementSource,
    #[serde(default)]
    pub artifact_hashes: BTreeSet<String>,
    pub updated_at_revision: u64,
}

impl Invariant {
    pub fn validate(&self) -> Result<()> {
        ensure(valid_id(&self.id), "invariant id is invalid")?;
        ensure(valid_text(&self.target, 256), "invariant target is invalid")?;
        ensure(self.version >= 1, "invariant version must be >= 1")?;
        ensure(
            valid_id(&self.product_model_ref.object_id) && self.product_model_ref.version >= 1,
            "invariant product_model_ref is invalid",
        )?;
        ensure(
            valid_text(&self.statement, MAX_TEXT_BYTES),
            "invariant statement is invalid",
        )?;
        for h in &self.artifact_hashes {
            ensure(valid_hash(h), "invariant artifact hash is malformed")?;
        }
        Ok(())
    }
}

/// Implicit developer assumption protecting an `Invariant` — primary leverage
/// point for uncovering deep business-logic, state-machine, and parser bugs.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct ImplementationAssumption {
    pub id: String,
    pub target: String,
    pub version: u64,
    pub invariant_ref: VersionedObjectRef,
    pub statement: String,
    pub basis: CognitiveBasis,
    #[serde(default)]
    pub artifact_hashes: BTreeSet<String>,
    pub updated_at_revision: u64,
}

impl ImplementationAssumption {
    pub fn validate(&self) -> Result<()> {
        ensure(valid_id(&self.id), "assumption id is invalid")?;
        ensure(
            valid_text(&self.target, 256),
            "assumption target is invalid",
        )?;
        ensure(self.version >= 1, "assumption version must be >= 1")?;
        ensure(
            valid_id(&self.invariant_ref.object_id) && self.invariant_ref.version >= 1,
            "assumption invariant_ref is invalid",
        )?;
        ensure(
            valid_text(&self.statement, MAX_TEXT_BYTES),
            "assumption statement is invalid",
        )?;
        for h in &self.artifact_hashes {
            ensure(valid_hash(h), "assumption artifact hash is malformed")?;
        }
        Ok(())
    }
}

pub use crate::attempt::{
    Attempt, AttemptOutcome, AttemptStatus, AttemptTokenUsage, AttributionConfidence,
    CoverageEvidenceLevel, EvidenceLink, EvidenceRelation, EvidenceSubject,
};

#[derive(Clone, Copy, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HypothesisStatus {
    Open,
    Active,
    Supported,
    Refuted,
    Inconclusive,
    Parked,
    DeadEnd,
}

/// Structured vulnerability or mechanism hypothesis with competing explanations
/// and explicit falsification criteria.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct Hypothesis {
    pub id: String,
    pub target: String,
    pub title: String,
    pub mechanism: String,
    #[serde(default)]
    pub conditions: Vec<String>,
    pub status: HypothesisStatus,
    #[serde(default)]
    pub competing_hypothesis_ids: BTreeSet<String>,
    #[serde(default)]
    pub expected_observations: Vec<String>,
    #[serde(default)]
    pub falsification_conditions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_model_ref: Option<VersionedObjectRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invariant_ref: Option<VersionedObjectRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assumption_ref: Option<VersionedObjectRef>,
    #[serde(default)]
    pub supporting_artifacts: BTreeSet<String>,
    #[serde(default)]
    pub contrary_artifacts: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub deep_required: bool,
    pub updated_at_revision: u64,
}

impl Hypothesis {
    pub fn validate(&self) -> Result<()> {
        ensure(valid_id(&self.id), "hypothesis id is invalid")?;
        ensure(
            valid_text(&self.target, 256),
            "hypothesis target is invalid",
        )?;
        ensure(valid_text(&self.title, 256), "hypothesis title is invalid")?;
        ensure(
            valid_text(&self.mechanism, MAX_TEXT_BYTES),
            "hypothesis mechanism is invalid",
        )?;
        for h in self
            .supporting_artifacts
            .iter()
            .chain(self.contrary_artifacts.iter())
        {
            ensure(valid_hash(h), "hypothesis artifact hash is malformed")?;
        }
        Ok(())
    }

    /// Deep-research evidence-backing invariant (`WP5` / `11.2`):
    /// - `Supported` requires `>= 1` supporting artifact hash or supporting `EvidenceLink`;
    /// - `Refuted` requires `>= 1` contrary artifact hash or contrary/negative-control `EvidenceLink`.
    pub fn validate_evidence_backing(&self, evidence_links: &[EvidenceLink]) -> Result<()> {
        match self.status {
            HypothesisStatus::Supported => {
                let has_link = evidence_links.iter().any(|l| {
                    matches!(&l.subject, EvidenceSubject::Hypothesis { id } if id == &self.id)
                        && l.relation.is_supporting()
                });
                ensure(
                    !self.supporting_artifacts.is_empty() || has_link,
                    format!(
                        "Supported hypothesis '{}' requires at least one supporting artifact or supporting EvidenceLink",
                        self.id
                    ),
                )?;
            }
            HypothesisStatus::Refuted => {
                let has_link = evidence_links.iter().any(|l| {
                    matches!(&l.subject, EvidenceSubject::Hypothesis { id } if id == &self.id)
                        && l.relation.is_contradicting()
                });
                ensure(
                    !self.contrary_artifacts.is_empty() || has_link,
                    format!(
                        "Refuted hypothesis '{}' requires at least one contrary artifact or Contradicting/NegativeControl EvidenceLink",
                        self.id
                    ),
                )?;
            }
            _ => {}
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum GoalStatus {
    #[default]
    Open,
    InProgress,
    Completed,
    Abandoned,
}

/// High-level mission sub-goal decomposed by Lead or Strategist.
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct Goal {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub status: GoalStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assigned_to: Option<String>,
    #[serde(default)]
    pub priority: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by_role: Option<ActorRole>,
    pub updated_at_revision: u64,
}

/// Deterministic 3-phase tactical execution ordering (`#106`).
#[derive(
    Clone, Copy, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq, PartialOrd, Ord,
)]
#[serde(rename_all = "snake_case")]
pub enum TacticalPhase {
    Phase1ReconAndKeyUnlock,
    #[default]
    Phase2CoreImpact,
    Phase3PerimeterHygiene,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OpaqueBlockerKind {
    #[serde(alias = "auth_401_expired")]
    Auth401Expired,
    #[serde(alias = "redirect_3xx_login")]
    Redirect3xxLogin,
    CsrfOrSignature,
    WafOrRateLimit,
    #[serde(alias = "soft_404_or_fault")]
    Soft404OrFault,
    TransportTimeout,
    EncryptedPayload,
    BlindAsync,
    MissingOwnerControl,
    UnknownDialect,
}

impl OpaqueBlockerKind {
    pub fn is_transient(self) -> bool {
        matches!(self, Self::WafOrRateLimit | Self::TransportTimeout)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SettlementVerdict {
    ReconMapped {
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        surface_artifact_hashes: BTreeSet<String>,
        summary: String,
    },
    Broken {
        finding_ids: BTreeSet<String>,
        evidence_hashes: BTreeSet<String>,
    },
    Narrowed {
        guard_evidence_hashes: BTreeSet<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        owner_control_artifact_hash: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        canary_artifact_hash: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        readback_artifact_hash: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        charter_ref: Option<VersionedObjectRef>,
        inferred_guard_mechanism: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        open_seams: Vec<String>,
    },
    Opaque {
        blocker: OpaqueBlockerKind,
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        raw_hashes: BTreeSet<String>,
        pivot_plan: String,
    },
    GateBlocked {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        blocker_capability: Option<String>,
        reason: String,
    },
}

impl SettlementVerdict {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::ReconMapped {
                surface_artifact_hashes,
                summary,
            } => {
                ensure(
                    valid_text(summary, MAX_TEXT_BYTES),
                    "ReconMapped verdict summary must be non-empty and <= 4096 bytes",
                )?;
                ensure(
                    surface_artifact_hashes.len() <= MAX_ARTIFACT_REFS,
                    "ReconMapped surface_artifact_hashes exceed limit",
                )?;
                for h in surface_artifact_hashes {
                    ensure(
                        valid_hash(h),
                        "ReconMapped surface_artifact_hash is malformed",
                    )?;
                }
            }
            Self::Broken {
                finding_ids,
                evidence_hashes,
            } => {
                ensure(
                    !finding_ids.is_empty() && finding_ids.len() <= MAX_ARTIFACT_REFS,
                    "Broken verdict requires 1..=64 finding_ids",
                )?;
                for fid in finding_ids {
                    ensure(valid_id(fid), "Broken verdict finding_id is invalid")?;
                }
                ensure(
                    !evidence_hashes.is_empty() && evidence_hashes.len() <= MAX_ARTIFACT_REFS,
                    "Broken verdict requires 1..=64 evidence_hashes",
                )?;
                for h in evidence_hashes {
                    ensure(valid_hash(h), "Broken verdict evidence_hash is malformed")?;
                }
            }
            Self::Narrowed {
                guard_evidence_hashes,
                owner_control_artifact_hash,
                canary_artifact_hash,
                readback_artifact_hash,
                charter_ref,
                inferred_guard_mechanism,
                open_seams,
            } => {
                ensure(
                    !guard_evidence_hashes.is_empty()
                        && guard_evidence_hashes.len() <= MAX_ARTIFACT_REFS,
                    "Narrowed verdict requires 1..=64 guard_evidence_hashes",
                )?;
                for h in guard_evidence_hashes {
                    ensure(
                        valid_hash(h),
                        "Narrowed verdict guard_evidence_hash is malformed",
                    )?;
                }
                if let Some(h) = owner_control_artifact_hash {
                    ensure(
                        valid_hash(h),
                        "Narrowed verdict owner_control_artifact_hash is malformed",
                    )?;
                }
                if let Some(h) = canary_artifact_hash {
                    ensure(
                        valid_hash(h),
                        "Narrowed verdict canary_artifact_hash is malformed",
                    )?;
                }
                if let Some(h) = readback_artifact_hash {
                    ensure(
                        valid_hash(h),
                        "Narrowed verdict readback_artifact_hash is malformed",
                    )?;
                }
                if let Some(r) = charter_ref {
                    ensure(
                        valid_id(&r.object_id) && r.version >= 1,
                        "Narrowed verdict charter_ref is invalid",
                    )?;
                }
                ensure(
                    valid_text(inferred_guard_mechanism, MAX_TEXT_BYTES),
                    "Narrowed verdict requires non-empty inferred_guard_mechanism",
                )?;
                ensure(
                    open_seams.len() <= 8,
                    "Narrowed verdict open_seams exceeds hard cap of 8",
                )?;
                for seam in open_seams {
                    ensure(
                        valid_text(seam, MAX_SUMMARY_BYTES),
                        "Narrowed verdict open_seams entry must be non-empty and <= 512 bytes",
                    )?;
                }
            }
            Self::Opaque {
                blocker: _,
                raw_hashes,
                pivot_plan,
            } => {
                ensure(
                    raw_hashes.len() <= MAX_ARTIFACT_REFS,
                    "Opaque verdict raw_hashes exceed limit",
                )?;
                for h in raw_hashes {
                    ensure(valid_hash(h), "Opaque verdict raw_hash is malformed")?;
                }
                ensure(
                    valid_text(pivot_plan, MAX_TEXT_BYTES),
                    "Opaque verdict requires non-empty pivot_plan",
                )?;
            }
            Self::GateBlocked {
                blocker_capability,
                reason,
            } => {
                if let Some(cap) = blocker_capability {
                    ensure(
                        valid_text(cap, 128),
                        "GateBlocked blocker_capability must be non-empty and <= 128 bytes",
                    )?;
                }
                ensure(
                    valid_text(reason, MAX_TEXT_BYTES),
                    "GateBlocked verdict requires non-empty reason",
                )?;
            }
        }
        Ok(())
    }
}

/// Nature of an exploration / synthesis / verification unit on the shared blackboard.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum IntentKind {
    /// Breadth discovery or enumeration.
    Explore,
    /// Stage 1 module penetration mapping (batch baseline + 5-item micro-checklist).
    ModuleMap,
    /// Continuous stateful deep-dive (reverse engineering, multi-step state machine, exploit dev).
    DeepDive,
    /// Stage 2 focused single-target deep strike with causal `setup_chain`.
    DeepStrike,
    /// Cross-branch chaining combining discovered `Primitive`s to bridge a `Gap`.
    Chain,
    /// Gen-4 neuro-symbolic probe/differential/fuzz script synthesis + batch run.
    ProbeSynthesis,
    /// Independent verification of a candidate finding or primitive.
    Verify,
}

/// Tool schema mounting tier for Turn-0 token budget control (`v4.1`).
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
pub enum SurfaceProfile {
    #[default]
    HttpCore,
    BrowserDom,
    ScriptCrypto,
    /// Pure white-box source-code auditing surface (`v4.6.4`): excludes browser and HTTP probe tools.
    WhiteboxCode,
}

/// Worker affinity: stateless pool vs. sticky specialist keeping hot context.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(tag = "mode", rename_all = "snake_case")]
#[derive(Default)]
pub enum IntentAffinity {
    #[default]
    Stateless,
    Sticky {
        worker_id: String,
    },
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum IntentStatus {
    Open,
    Claimed,
    Parked,
    HoldDeferred,
    Exhausted,
    Completed,
    Pruned,
    Merged,
}

impl IntentStatus {
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Completed | Self::Exhausted | Self::Pruned | Self::Merged
        )
    }
}

/// Kernel-stamped provenance for deterministic System-1 / seed / sweep intents (`v4.2.3` `P1.5`).
/// Never writable via LLM tool arguments.
#[derive(
    Clone, Copy, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq, PartialOrd, Ord, Hash,
)]
#[serde(rename_all = "snake_case")]
pub enum System1IntentOrigin {
    Tier0SeedRecon,
    EpochSurfaceRecon,
    AnomalyDeepStrike,
    CapabilityUnlockStrike,
    ErrorOracleFastVerify,
    KernelAutoBridgedGapChain,
    /// Single-flight perimeter recovery diagnostic intent spawned after `E7.4` exhaustion (`v4.6.3`).
    PerimeterCircuitBreaker,
    /// Compositional chain synthesized from a verified/wire-proven capability contract (`v4.6.3`).
    VerifiedBypassChain,
    CompletionSweep,
}

/// Shared blackboard frontier unit for Dual-Frequency Swarm + Strategist + Reactive Graph Search.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct Intent {
    pub id: String,
    pub title: String,
    pub description: String,
    pub kind: IntentKind,
    #[serde(default)]
    pub affinity: IntentAffinity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Base priority (combined with live graph message-passing signals by `CaseState::intent_search_score`).
    #[serde(default)]
    pub priority: i32,
    pub status: IntentStatus,
    /// Hard DAG topological prerequisite intents (all must be `Completed` before this intent unlocks).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub depends_on_intent_ids: BTreeSet<String>,
    /// Required capability tags (e.g. `auth_session`, `ssrf`, `signer`) that gate execution until a matching `Primitive` exists.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub required_capabilities: BTreeSet<String>,
    #[serde(default)]
    pub source_primitive_ids: BTreeSet<String>,
    #[serde(default)]
    pub fills_gap_ids: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hypothesis_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_attempt_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claimed_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_expires_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merged_into: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prune_reason: Option<String>,
    /// Layer-2 progressive-disclosure 1-sentence outcome / blocker takeaway (keeps prompt lean while full raw output lives in `evidence_artifact_hashes`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome_summary: Option<String>,
    /// Layer-3 raw artifact hashes on disk for on-demand `fs_read("artifact:<hash>")` drill-down.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub evidence_artifact_hashes: BTreeSet<String>,
    /// The intent this one explicitly continues. Unlike `depends_on_intent_ids` (a hard
    /// DAG gate) this is lineage only: the next worker is handed the parent's
    /// `lineage_capsule` so it starts from what was already tried.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_intent_id: Option<String>,
    /// BLAKE3 hash of the capsule left by the last finished attempt of THIS intent
    /// (a tier-1 worker that ran out of turns, for example). Written by the engine only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lineage_capsule_hash: Option<String>,
    /// Number of execution / retry attempts (drives exploration decay & escalation ladder).
    #[serde(default)]
    pub attempt_count: u32,
    /// Dedicated persisted Worker task panic counter (`D1` / `N-A`, decoupled from normal `attempt_count` re-opens).
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub panic_count: u32,
    /// Escalation tier (`0` = T1 Fast Breadth, `1` = Fresh-Eyes Retry, `2` = T2 Strong General).
    #[serde(default)]
    pub escalation_tier: u8,
    /// True when parked specifically by case-level `StallGuard` (released only by Operator input,
    /// never by incidental `PrimitiveRecorded` events or model-authored summary prefixes).
    #[serde(default)]
    pub parked_by_guard: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub deferred_by_focus: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hold_reason: Option<String>,
    /// Optional Goal ID this Intent was explicitly scheduled to advance (`#91`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goal_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain_cell: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_area: Option<String>,
    #[serde(default)]
    pub tactical_phase: TacticalPhase,
    #[serde(default)]
    pub seam_depth: u8,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub fast_settlement_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settlement_verdict: Option<SettlementVerdict>,
    #[serde(default)]
    pub surface_profile: SurfaceProfile,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub mutates_shared_session: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub setup_chain: Vec<String>,
    /// Optional crystallized `WirePlanSpec` (`plan_id`) for `Stage 0..k-1` 0-token prerequisite
    /// state hydration prior to Worker `TurnRunner` start (`v4.5` Wave 1A/1B).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prerequisite_plan_id: Option<String>,
    /// Optional conjunctive `PrerequisiteSet` (`v4.5` Wave 2) evaluated alongside `required_capabilities`.
    #[serde(
        default,
        skip_serializing_if = "crate::capability::PrerequisiteSet::is_empty"
    )]
    pub prerequisites: crate::capability::PrerequisiteSet,
    /// Optional candidate capability yields (`v4.6.2` `CS1`) used strictly as read-only
    /// candidate-producer edges for backward subgoal projection (NEVER treated as `Satisfied`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub expected_yields: Vec<crate::capability::CapabilityYieldSpec>,
    /// First-creator role stamped immutably by the kernel on initial `Event::IntentUpserted` (`v4.2.3` `P1.5`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by_role: Option<ActorRole>,
    /// Kernel-only deterministic System-1 / seed / sweep provenance (`v4.2.3` `P1.5`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system1_origin: Option<System1IntentOrigin>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub created_at_ms: u64,
    pub updated_at_revision: u64,
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

impl Default for Intent {
    fn default() -> Self {
        Self {
            id: String::new(),
            title: String::new(),
            description: String::new(),
            kind: IntentKind::Explore,
            affinity: IntentAffinity::Stateless,
            target: None,
            priority: 50,
            status: IntentStatus::Open,
            depends_on_intent_ids: BTreeSet::new(),
            required_capabilities: BTreeSet::new(),
            source_primitive_ids: BTreeSet::new(),
            fills_gap_ids: BTreeSet::new(),
            hypothesis_id: None,
            active_attempt_id: None,
            claimed_by: None,
            lease_expires_at_ms: None,
            merged_into: None,
            prune_reason: None,
            outcome_summary: None,
            parent_intent_id: None,
            lineage_capsule_hash: None,
            evidence_artifact_hashes: BTreeSet::new(),
            attempt_count: 0,
            panic_count: 0,
            escalation_tier: 0,
            parked_by_guard: false,
            deferred_by_focus: false,
            hold_reason: None,
            goal_id: None,
            domain_cell: None,
            risk_area: None,
            tactical_phase: TacticalPhase::default(),
            seam_depth: 0,
            fast_settlement_only: false,
            settlement_verdict: None,
            surface_profile: SurfaceProfile::HttpCore,
            mutates_shared_session: false,
            setup_chain: Vec::new(),
            prerequisite_plan_id: None,
            prerequisites: crate::capability::PrerequisiteSet::default(),
            expected_yields: Vec::new(),
            created_by_role: None,
            system1_origin: None,
            created_at_ms: 0,
            updated_at_revision: 0,
        }
    }
}

impl Intent {
    pub fn validate(&self) -> Result<()> {
        ensure(valid_id(&self.id), "intent id is invalid")?;
        ensure(valid_text(&self.title, 256), "intent title is invalid")?;
        ensure(
            valid_text(&self.description, MAX_TEXT_BYTES),
            format!(
                "intent description is invalid (must be non-empty and <= {MAX_TEXT_BYTES} bytes; got {} bytes)",
                self.description.len()
            ),
        )?;
        for dep in &self.depends_on_intent_ids {
            ensure(
                valid_id(dep) && dep != &self.id,
                "intent depends_on_intent_ids contains invalid or self-referential id",
            )?;
        }
        for h in &self.evidence_artifact_hashes {
            ensure(valid_hash(h), "intent evidence_artifact_hash is malformed")?;
        }
        if let Some(parent) = &self.parent_intent_id {
            ensure(
                valid_id(parent) && parent != &self.id,
                "intent parent_intent_id is invalid or self-referential",
            )?;
        }
        if let Some(hash) = &self.lineage_capsule_hash {
            ensure(valid_hash(hash), "intent lineage_capsule_hash is malformed")?;
        }
        if let Some(ref aid) = self.active_attempt_id {
            ensure(valid_id(aid), "intent active_attempt_id is invalid")?;
        }
        if let Some(ref hid) = self.hypothesis_id {
            ensure(valid_id(hid), "intent hypothesis_id is invalid")?;
        }
        if let Some(ref dc) = self.domain_cell {
            ensure(valid_text(dc, 256), "intent domain_cell is invalid")?;
        }
        if let Some(ref hr) = self.hold_reason {
            ensure(
                valid_text(hr, MAX_SUMMARY_BYTES),
                "intent hold_reason is invalid",
            )?;
        }
        if let Some(ref ra) = self.risk_area {
            let area = ra.trim();
            ensure(
                !area.is_empty()
                    && area.len() <= 96
                    && area.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b':' | b'.')
                    }),
                "intent risk_area must be 1..=96 ASCII [A-Za-z0-9_.:-] chars",
            )?;
        }
        ensure(
            self.setup_chain.len() <= MAX_ARTIFACT_REFS
                && self.setup_chain.iter().all(|s| valid_text(s, 128)),
            "intent setup_chain exceeds bounds or contains invalid step reference",
        )?;
        ensure(
            self.expected_yields.len() <= 8,
            "intent expected_yields cannot exceed 8 entries",
        )?;
        if let Some(ref verdict) = self.settlement_verdict {
            verdict.validate()?;
            if matches!(verdict, SettlementVerdict::ReconMapped { .. }) {
                ensure(
                    matches!(self.kind, IntentKind::Explore | IntentKind::ModuleMap),
                    "ReconMapped verdict is restricted to Explore or ModuleMap reconnaissance intents",
                )?;
            }
        }
        Ok(())
    }
}

/// Canonical capability family matcher connecting `Primitive.kind` to `Gap.required_capability`
/// and `Intent.required_capabilities` across common security synonym phrasings.
/// Uses token-boundary matching so prose words like `design` (`sign`) or `resource`/`forced` (`rce`)
/// never trigger spurious capability wakeups.
pub fn capability_matches(provided: &str, required: &str) -> bool {
    let p = provided.trim().to_ascii_lowercase();
    let r = required.trim().to_ascii_lowercase();
    if p.is_empty() || r.is_empty() {
        return false;
    }
    if p == r {
        return true;
    }
    fn split_tokens(s: &str) -> Vec<&str> {
        s.split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|t| !t.is_empty())
            .collect()
    }
    let p_tokens = split_tokens(&p);
    let r_tokens = split_tokens(&r);
    if !r_tokens.is_empty() && r_tokens.iter().all(|rt| p_tokens.contains(rt)) {
        return true;
    }
    if !p_tokens.is_empty()
        && p.len() >= 4
        && !p.contains(char::is_whitespace)
        && p_tokens.iter().all(|pt| r_tokens.contains(pt))
    {
        return true;
    }
    let family = |tokens: &[&str]| -> Option<&'static str> {
        let has = |list: &[&str]| tokens.iter().any(|t| list.contains(t));
        if has(&[
            "auth",
            "authenticated",
            "session",
            "cookie",
            "cookies",
            "jwt",
            "sso",
            "login",
            "bearer",
            "oauth",
            "oidc",
        ]) {
            Some("auth_session")
        } else if has(&[
            "admin",
            "privilege",
            "privileged",
            "superuser",
            "rbac",
            "staff",
            "root",
        ]) {
            Some("admin_privilege")
        } else if has(&["ssrf", "intranet", "metadata"])
            || (tokens.contains(&"internal")
                && (tokens.contains(&"http")
                    || tokens.contains(&"exec")
                    || tokens.contains(&"url")))
        {
            Some("ssrf_pivot")
        } else if has(&["lfi", "traversal"])
            || (tokens.contains(&"file") && tokens.contains(&"read"))
            || (tokens.contains(&"arbitrary") && tokens.contains(&"read"))
        {
            Some("file_read")
        } else if has(&[
            "sign",
            "signer",
            "signing",
            "signature",
            "hmac",
            "checksum",
            "cipher",
            "aes",
            "rsa",
            "crypto",
            "encrypt",
            "decrypt",
        ]) {
            Some("request_signer")
        } else if has(&["sqli"])
            || (tokens.contains(&"sql")
                && tokens
                    .iter()
                    .any(|t| matches!(*t, "inject" | "injection" | "boolean" | "blind")))
        {
            Some("sql_injection")
        } else if has(&["rce", "deserialization", "deserialize"])
            || (tokens
                .iter()
                .any(|t| matches!(*t, "cmd" | "command" | "code"))
                && tokens
                    .iter()
                    .any(|t| matches!(*t, "exec" | "execution" | "inject" | "injection")))
        {
            Some("code_execution")
        } else {
            None
        }
    };
    match (family(&p_tokens), family(&r_tokens)) {
        (Some(fp), Some(fr)) => fp == fr,
        _ => false,
    }
}

/// True when `kind_or_cap` belongs to a host/origin-scoped capability family (`auth_session`,
/// `admin_privilege`, `request_signer`) that must NEVER blindly bridge a Gap on an unrelated
/// host (`#91`).
pub fn is_target_scoped_capability(kind_or_cap: &str) -> bool {
    capability_matches(kind_or_cap, "auth_session")
        || capability_matches(kind_or_cap, "admin_privilege")
        || capability_matches(kind_or_cap, "request_signer")
}

/// Gen-4 Forward capability primitive discovered during exploration (e.g.
/// arbitrary file read, internal SSRF, heap leak, signed token forgery).
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct Primitive {
    pub id: String,
    pub kind: String,
    pub target: String,
    pub summary: String,
    #[serde(default)]
    pub conditions: Vec<String>,
    pub artifact_hashes: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reusable_tool_id: Option<String>,
    #[serde(default)]
    pub verified: bool,
    #[serde(default)]
    pub invalidated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invalidated_reason: Option<String>,
    pub recorded_at_revision: u64,
}

impl Primitive {
    pub fn validate(&self) -> Result<()> {
        ensure(valid_id(&self.id), "primitive id is invalid")?;
        ensure(valid_text(&self.kind, 128), "primitive kind is invalid")?;
        ensure(valid_text(&self.target, 256), "primitive target is invalid")?;
        ensure(
            valid_text(&self.summary, MAX_SUMMARY_BYTES),
            "primitive summary is invalid",
        )?;
        ensure(
            !self.artifact_hashes.is_empty() && self.artifact_hashes.len() <= MAX_ARTIFACT_REFS,
            "primitive must cite between 1 and 64 artifact hashes",
        )?;
        for h in &self.artifact_hashes {
            ensure(valid_hash(h), "primitive artifact hash is malformed")?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum GapStatus {
    Open,
    Bridged,
    Closed,
}

/// Gen-4 Backward goal/invariant gap: the exact missing capability needed to
/// violate a target `Invariant` or satisfy the Case `Objective`.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct Gap {
    pub id: String,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_invariant_id: Option<String>,
    pub description: String,
    pub required_capability: String,
    pub status: GapStatus,
    #[serde(default)]
    pub bridged_by_primitive_ids: BTreeSet<String>,
    pub updated_at_revision: u64,
}

impl Gap {
    pub fn validate(&self) -> Result<()> {
        ensure(valid_id(&self.id), "gap id is invalid")?;
        ensure(valid_text(&self.target, 256), "gap target is invalid")?;
        ensure(
            valid_text(&self.description, MAX_TEXT_BYTES),
            "gap description is invalid",
        )?;
        ensure(
            valid_text(&self.required_capability, MAX_SUMMARY_BYTES),
            "gap required_capability is invalid",
        )?;
        Ok(())
    }
}

/// Broadcast negative-feedback fingerprint preventing swarm workers from
/// repeating already-falsified paths, WAF walls, or benign library functions.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct DeadEnd {
    pub fingerprint: String,
    pub target: String,
    pub reason: String,
    #[serde(default)]
    pub artifact_hashes: BTreeSet<String>,
    pub recorded_at_revision: u64,
}

impl DeadEnd {
    pub fn validate(&self) -> Result<()> {
        ensure(
            valid_text(&self.fingerprint, 256),
            "dead_end fingerprint is invalid",
        )?;
        ensure(valid_text(&self.target, 256), "dead_end target is invalid")?;
        ensure(
            valid_text(&self.reason, MAX_SUMMARY_BYTES),
            "dead_end reason is invalid",
        )?;
        for h in &self.artifact_hashes {
            ensure(valid_hash(h), "dead_end artifact hash is malformed")?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum NoteKind {
    Strategy,
    #[default]
    Modeling,
    OperatorHint,
    IntentCalibration,
    Learning,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct CognitionNote {
    pub id: String,
    pub kind: NoteKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub content: String,
    #[serde(default)]
    pub artifact_hashes: BTreeSet<String>,
    /// Set only by Operator calibration on an `IntentCalibration` note.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub calibrated_confirmed: Option<bool>,
    /// True when produced by an external-intel tainted Worker/Intent (`v4.4` `A7` `S1`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub taint_carrying: bool,
    pub recorded_at_revision: u64,
}

/// Automatically detected stale dependency when an upstream `ProductModel` or
/// `Invariant` advances to a newer version.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct StaleReference {
    pub owner_kind: String,
    pub owner_id: String,
    pub referenced_kind: String,
    pub referenced_id: String,
    pub referenced_version: u64,
    pub current_version: u64,
}

/// Dual-entry Stage 2 (`DeepStrike`) anomaly & hypothesis lead classification (`v4.1`).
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
pub enum AnomalyLeadKind {
    #[default]
    #[serde(alias = "error_oracle")]
    ErrorOracleFastVerify,
    #[serde(alias = "cross_role_leak")]
    CrossRoleBusinessLeak,
    #[serde(
        alias = "auth_5xx_vs_anon_4xx",
        alias = "auth_5xx_vs_anon4xx",
        alias = "auth5xx_vs_anon_4xx"
    )]
    Auth5xxVsAnon4xx,
    #[serde(alias = "state_transition", alias = "state_machine")]
    StateTransitionAnomaly,
    CapabilityUnlock,
    #[serde(alias = "hypothesis")]
    HypothesisDriven,
    CrossModuleDataflow,
}

/// Structured anomaly or hypothesis lead bridging Stage 1 (`ModuleMap` / wire detector) to Stage 2 (`DeepStrike`).
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct AnomalyLead {
    pub id: String,
    pub kind: AnomalyLeadKind,
    pub surface_key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub summary: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub setup_chain: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_role: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub evidence_artifact_hashes: BTreeSet<String>,
    #[serde(default)]
    pub response_skeleton_hash: String,
    #[serde(default)]
    pub root_cause_prefix: String,
    #[serde(default)]
    pub suggested_profile: SurfaceProfile,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_area: Option<String>,
    /// Kernel-tracked follow-up intent spawned from this lead (`v4.2.3` `P2.11`).
    /// Lead stays `resolved == false` until the spawned intent terminates or a covering Finding is filed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spawned_intent_id: Option<String>,
    #[serde(default)]
    pub resolved: bool,
    #[serde(default)]
    pub recorded_at_revision: u64,
}

impl AnomalyLead {
    pub fn dedup_key(&self) -> Option<(String, String)> {
        let skel = self.response_skeleton_hash.trim().to_ascii_lowercase();
        let rcp = self.root_cause_prefix.trim().to_ascii_lowercase();
        if skel.is_empty() && rcp.is_empty() {
            None
        } else {
            Some((skel, rcp))
        }
    }

    pub fn validate(&self) -> Result<()> {
        ensure(valid_id(&self.id), "anomaly lead id is invalid")?;
        ensure(
            valid_text(&self.surface_key, 512),
            "anomaly lead surface_key is invalid",
        )?;
        ensure(
            self.summary.len() <= MAX_TEXT_BYTES,
            "anomaly lead summary exceeds MAX_TEXT_BYTES",
        )?;
        ensure(
            self.setup_chain.len() <= MAX_ARTIFACT_REFS
                && self.setup_chain.iter().all(|s| valid_text(s, 128)),
            "anomaly lead setup_chain exceeds bounds or contains invalid step reference",
        )?;
        if let Some(ref role) = self.active_role {
            ensure(
                valid_text(role, 64),
                "anomaly lead active_role must be non-empty and <= 64 bytes",
            )?;
        }
        if let Some(ref ra) = self.risk_area {
            ensure(
                valid_text(ra, 64),
                "anomaly lead risk_area must be non-empty and <= 64 bytes",
            )?;
        }
        if let Some(ref iid) = self.spawned_intent_id {
            ensure(
                valid_id(iid),
                "anomaly lead spawned_intent_id must be a valid intent id",
            )?;
        }
        for h in &self.evidence_artifact_hashes {
            ensure(
                valid_hash(h),
                "anomaly lead evidence_artifact_hash is malformed",
            )?;
        }
        ensure(
            self.response_skeleton_hash.len() <= 128 && self.root_cause_prefix.len() <= 256,
            "anomaly lead deduplication keys exceed bounds",
        )?;
        Ok(())
    }
}

/// Explicit prerequisite/contract blocker on an unreachable or schema-gated 5-D surface (`v4.1`).
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct BlockedEdge {
    pub surface_key: String,
    pub required_capability: String,
    pub reason: String,
    #[serde(default)]
    pub credential_epoch: u64,
    #[serde(default)]
    pub waived: bool,
}

impl BlockedEdge {
    pub fn validate(&self) -> Result<()> {
        ensure(
            valid_text(&self.surface_key, 512),
            "blocked_edge surface_key is invalid",
        )?;
        ensure(
            valid_text(&self.required_capability, 128),
            "blocked_edge required_capability is invalid",
        )?;
        ensure(
            valid_text(&self.reason, MAX_SUMMARY_BYTES),
            "blocked_edge reason is invalid",
        )?;
        Ok(())
    }
}
