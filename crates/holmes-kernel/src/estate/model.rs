//! Domain model for the Cross-Case Target Estate & Knowledge Graph (`#101` Slice 5).
//!
//! Everything retrieved from the Estate Graph is strictly an **epistemic prior**:
//! it guides reconnaissance, sibling surface discovery, and hypothesis synthesis across
//! Cases belonging to the same `AssetProgram`, while NEVER counting as current-Case
//! on-wire proof, Truth Gate #2 verification, or unilateral Scope expansion.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{Error, Result, valid_id};

/// Mandatory epistemic guardrail prepended to every cross-Case Estate Graph projection.
pub const ESTATE_PRIOR_BANNER: &str = "[ESTATE PRIOR — CROSS-CASE GRAPH NEIGHBORHOOD; NEVER COUNTS AS CURRENT-CASE ON-WIRE PROOF OR SCOPE EXPANSION]";

fn default_json_object() -> Value {
    Value::Object(serde_json::Map::new())
}

/// Validate a `program_id` fail-closed on every Estate Graph write and read (`#101`).
pub fn validate_estate_program_id(program_id: &str) -> Result<&str> {
    let trimmed = program_id.trim();
    if trimmed.is_empty() || !valid_id(trimmed) {
        return Err(Error::Denied(
            "estate graph requires a non-empty, valid program_id".into(),
        ));
    }
    Ok(trimmed)
}

/// Typed vertex categories in the cross-Case Estate Graph.
#[derive(
    Clone, Copy, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq, PartialOrd, Ord, Hash,
)]
#[serde(rename_all = "snake_case")]
pub enum EstateNodeKind {
    Program,
    Case,
    Organization,
    Domain,
    HostPort,
    WebOrigin,
    EndpointTemplate,
    AuthBoundary,
    TechComponent,
    ProductModel,
    Invariant,
    Primitive,
    FindingRootCause,
    DeadEnd,
    EpisodicMechanism,
}

impl EstateNodeKind {
    pub const ALL: [Self; 15] = [
        Self::Program,
        Self::Case,
        Self::Organization,
        Self::Domain,
        Self::HostPort,
        Self::WebOrigin,
        Self::EndpointTemplate,
        Self::AuthBoundary,
        Self::TechComponent,
        Self::ProductModel,
        Self::Invariant,
        Self::Primitive,
        Self::FindingRootCause,
        Self::DeadEnd,
        Self::EpisodicMechanism,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Program => "program",
            Self::Case => "case",
            Self::Organization => "organization",
            Self::Domain => "domain",
            Self::HostPort => "host_port",
            Self::WebOrigin => "web_origin",
            Self::EndpointTemplate => "endpoint_template",
            Self::AuthBoundary => "auth_boundary",
            Self::TechComponent => "tech_component",
            Self::ProductModel => "product_model",
            Self::Invariant => "invariant",
            Self::Primitive => "primitive",
            Self::FindingRootCause => "finding_root_cause",
            Self::DeadEnd => "dead_end",
            Self::EpisodicMechanism => "episodic_mechanism",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "program" => Some(Self::Program),
            "case" => Some(Self::Case),
            "organization" => Some(Self::Organization),
            "domain" => Some(Self::Domain),
            "host_port" => Some(Self::HostPort),
            "web_origin" => Some(Self::WebOrigin),
            "endpoint_template" => Some(Self::EndpointTemplate),
            "auth_boundary" => Some(Self::AuthBoundary),
            "tech_component" => Some(Self::TechComponent),
            "product_model" => Some(Self::ProductModel),
            "invariant" => Some(Self::Invariant),
            "primitive" => Some(Self::Primitive),
            "finding_root_cause" => Some(Self::FindingRootCause),
            "dead_end" => Some(Self::DeadEnd),
            "episodic_mechanism" => Some(Self::EpisodicMechanism),
            _ => None,
        }
    }
}

impl fmt::Display for EstateNodeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for EstateNodeKind {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
            .ok_or_else(|| Error::Denied(format!("unknown estate node kind: '{}'", s.trim())))
    }
}

/// Typed directed relationship categories in the cross-Case Estate Graph.
#[derive(
    Clone, Copy, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq, PartialOrd, Ord, Hash,
)]
#[serde(rename_all = "snake_case")]
pub enum EstateEdgeKind {
    OwnsScope,
    ResolvesTo,
    ServesOrigin,
    ExposesEndpoint,
    SharesAuthBoundary,
    RunsTech,
    ObservedInCase,
    UnlocksCapability,
    ConfirmedRootCause,
    RuledOutByDeadEnd,
    DistilledMechanism,
}

impl EstateEdgeKind {
    pub const ALL: [Self; 11] = [
        Self::OwnsScope,
        Self::ResolvesTo,
        Self::ServesOrigin,
        Self::ExposesEndpoint,
        Self::SharesAuthBoundary,
        Self::RunsTech,
        Self::ObservedInCase,
        Self::UnlocksCapability,
        Self::ConfirmedRootCause,
        Self::RuledOutByDeadEnd,
        Self::DistilledMechanism,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::OwnsScope => "owns_scope",
            Self::ResolvesTo => "resolves_to",
            Self::ServesOrigin => "serves_origin",
            Self::ExposesEndpoint => "exposes_endpoint",
            Self::SharesAuthBoundary => "shares_auth_boundary",
            Self::RunsTech => "runs_tech",
            Self::ObservedInCase => "observed_in_case",
            Self::UnlocksCapability => "unlocks_capability",
            Self::ConfirmedRootCause => "confirmed_root_cause",
            Self::RuledOutByDeadEnd => "ruled_out_by_dead_end",
            Self::DistilledMechanism => "distilled_mechanism",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "owns_scope" => Some(Self::OwnsScope),
            "resolves_to" => Some(Self::ResolvesTo),
            "serves_origin" => Some(Self::ServesOrigin),
            "exposes_endpoint" => Some(Self::ExposesEndpoint),
            "shares_auth_boundary" => Some(Self::SharesAuthBoundary),
            "runs_tech" => Some(Self::RunsTech),
            "observed_in_case" => Some(Self::ObservedInCase),
            "unlocks_capability" => Some(Self::UnlocksCapability),
            "confirmed_root_cause" => Some(Self::ConfirmedRootCause),
            "ruled_out_by_dead_end" => Some(Self::RuledOutByDeadEnd),
            "distilled_mechanism" => Some(Self::DistilledMechanism),
            _ => None,
        }
    }
}

impl fmt::Display for EstateEdgeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for EstateEdgeKind {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
            .ok_or_else(|| Error::Denied(format!("unknown estate edge kind: '{}'", s.trim())))
    }
}

/// Mandatory tenant & Case-ACL query guard evaluated on every Estate Graph read (`#101`).
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct EstateScopeFilter {
    pub program_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_case_id: Option<String>,
    pub now_ms: u64,
}

impl EstateScopeFilter {
    pub fn new(
        program_id: impl Into<String>,
        current_case_id: Option<String>,
        now_ms: u64,
    ) -> Self {
        Self {
            program_id: program_id.into(),
            current_case_id,
            now_ms,
        }
    }

    pub fn validated_program_id(&self) -> Result<&str> {
        validate_estate_program_id(&self.program_id)
    }
}

/// Persisted vertex record hydrated from cold SQLite storage.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct EstateNodeRecord {
    #[serde(default)]
    pub node_uid: i64,
    pub program_id: String,
    pub kind: EstateNodeKind,
    pub canonical_key: String,
    pub label: String,
    pub summary: String,
    #[serde(default = "default_json_object")]
    pub metadata: Value,
    pub updated_at_ms: u64,
}

impl EstateNodeRecord {
    pub fn new(
        program_id: impl Into<String>,
        kind: EstateNodeKind,
        canonical_key: impl Into<String>,
        label: impl Into<String>,
        summary: impl Into<String>,
        metadata: Value,
        updated_at_ms: u64,
    ) -> Self {
        Self {
            node_uid: 0,
            program_id: program_id.into(),
            kind,
            canonical_key: canonical_key.into(),
            label: label.into(),
            summary: summary.into(),
            metadata,
            updated_at_ms,
        }
    }
}

/// Directed edge record linking two typed canonical vertices within one `program_id`.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct EstateEdgeRecord {
    pub program_id: String,
    #[serde(default)]
    pub src_uid: i64,
    pub src_kind: EstateNodeKind,
    pub src_key: String,
    #[serde(default)]
    pub dst_uid: i64,
    pub dst_kind: EstateNodeKind,
    pub dst_key: String,
    pub kind: EstateEdgeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance_case_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provenance_case_ids: Vec<String>,
    pub updated_at_ms: u64,
}

impl EstateEdgeRecord {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        program_id: impl Into<String>,
        src_kind: EstateNodeKind,
        src_key: impl Into<String>,
        dst_kind: EstateNodeKind,
        dst_key: impl Into<String>,
        kind: EstateEdgeKind,
        provenance_case_id: Option<String>,
        updated_at_ms: u64,
    ) -> Self {
        let provenance_case_ids = provenance_case_id.iter().cloned().collect();
        Self {
            program_id: program_id.into(),
            src_uid: 0,
            src_kind,
            src_key: src_key.into(),
            dst_uid: 0,
            dst_kind,
            dst_key: dst_key.into(),
            kind,
            provenance_case_id,
            provenance_case_ids,
            updated_at_ms,
        }
    }
}

/// Read-only audit record inspecting active and revoked source contributions for a vertex (`#111-G`).
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct EstateNodeSourceAudit {
    pub program_id: String,
    pub kind: EstateNodeKind,
    pub canonical_key: String,
    pub source_case_id: String,
    pub source_object_key: String,
    pub priority_tier: u8,
    pub active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_reason: Option<String>,
    pub label: String,
    pub summary: String,
    #[serde(default = "default_json_object")]
    pub metadata: Value,
    pub updated_at_ms: u64,
}

/// Bounded subgraph neighborhood returned to agents or operators with prior banner attached.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct EstateSubgraphView {
    pub prior_banner: String,
    pub program_id: String,
    pub nodes: Vec<EstateNodeRecord>,
    pub edges: Vec<EstateEdgeRecord>,
}

impl EstateSubgraphView {
    /// Render a compact, token-bounded text brief suitable for system-prompt / lens injection.
    pub fn formatted_prior_brief(&self, max_chars: usize) -> String {
        if max_chars == 0 {
            return String::new();
        }
        let mut out = String::new();
        let push_bounded = |buf: &mut String, line: &str| -> bool {
            let sep = if buf.is_empty() { "" } else { "\n" };
            let candidate_chars = buf.chars().count() + sep.chars().count() + line.chars().count();
            if candidate_chars <= max_chars {
                buf.push_str(sep);
                buf.push_str(line);
                true
            } else {
                false
            }
        };

        if !push_bounded(&mut out, &self.prior_banner) {
            return self.prior_banner.chars().take(max_chars).collect();
        }
        let _ = push_bounded(
            &mut out,
            &format!(
                "Program: {} | Nodes: {} | Edges: {}",
                self.program_id,
                self.nodes.len(),
                self.edges.len()
            ),
        );
        for node in &self.nodes {
            let line = if node.summary.is_empty() {
                format!("- [{}] {} ({})", node.kind, node.label, node.canonical_key)
            } else {
                format!(
                    "- [{}] {} ({}): {}",
                    node.kind, node.label, node.canonical_key, node.summary
                )
            };
            if !push_bounded(&mut out, &line) {
                return out;
            }
        }
        for edge in &self.edges {
            let line = format!("  {} --[{}]--> {}", edge.src_key, edge.kind, edge.dst_key);
            if !push_bounded(&mut out, &line) {
                break;
            }
        }
        out
    }
}

/// Multi-hop shortest path hit discovered across the Estate Graph.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct EstatePathHit {
    pub prior_banner: String,
    pub hops: usize,
    pub nodes: Vec<EstateNodeRecord>,
    pub edges: Vec<EstateEdgeRecord>,
}

/// Full-text search hit across `canonical_key`, `label`, and `summary` within one `program_id`.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct EstateSearchHit {
    pub prior_banner: String,
    pub rank: usize,
    pub node: EstateNodeRecord,
}

/// Per-program vertex, edge, and watermark summary statistics.
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct EstateGraphStats {
    pub program_id: String,
    pub total_nodes: usize,
    pub total_edges: usize,
    pub tracked_cases: usize,
    pub nodes_by_kind: BTreeMap<String, usize>,
    pub edges_by_kind: BTreeMap<String, usize>,
}
