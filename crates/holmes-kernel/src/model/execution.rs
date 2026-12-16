use std::collections::BTreeSet;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::endpoint::{
    EndpointCoverageNode, EndpointObservation, EndpointSignal, endpoint_path_template,
};
use super::finding::normalize_web_origin_url;
use super::policy::RiskActionClass;
use super::target::ActorRole;
use crate::{
    MAX_ARTIFACT_REFS, MAX_SUMMARY_BYTES, MAX_TEXT_BYTES, Result, ensure, valid_hash, valid_id,
    valid_text,
};

/// Metadata recorded when the Runtime Broker captures an immutable artifact.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct ArtifactMeta {
    pub hash: String,
    pub media_type: String,
    pub label: String,
    pub byte_len: u64,
    pub captured_at_ms: u64,
    pub captured_by: String,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionStatus {
    /// Retained for historical ledger deserialization compatibility (`#1`); live runtime records terminal receipts only.
    Running,
    /// Retained for historical ledger deserialization compatibility (`#1`); live approval waits use `ApprovalRequested`.
    PendingApproval,
    Succeeded,
    Failed,
    Denied,
}

/// Structured classification when an execution is blocked (`status == ExecutionStatus::Denied`).
#[derive(Clone, Copy, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DenialKind {
    HardDenyRule,
    PendingChatHold,
    OutOfScope,
    RiskGateDenied,
    CaseNotRunnable,
}

/// Runtime-captured execution record (zero boilerplate required from the LLM).
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct ExecutionRecord {
    pub id: String,
    pub actor: ActorRole,
    pub actor_id: String,
    pub tool: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub args_preview: String,
    pub status: ExecutionStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub artifact_hashes: BTreeSet<String>,
    pub started_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Structured endpoint observation for HTTP executions (`http_request`, proxy
    /// traffic, batches). It rides on this append instead of costing a second ledger
    /// write per request. Missing on ledgers written before endpoint coverage existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<EndpointObservation>,
    /// Search/fetch accounting for `web_search` / `web_fetch` executions (`#90`): token and
    /// tool-call usage billed by the provider plus the URLs this execution authorizes for
    /// later `web_fetch` calls (search citations, validated cross-host redirect targets).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intel_usage: Option<WebIntelUsage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub denial_kind: Option<DenialKind>,
    /// Runtime capability consumption receipts recorded on this execution (`v4.6.3` `WCP`).
    /// Piggybacked on `ExecutionRecord` to avoid a second ledger append per HTTP request.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capability_receipts: Vec<crate::capability::CapabilityConsumptionReceipt>,
}

/// Usage and derived permissions of one `web_search` / `web_fetch` execution (`#90`).
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(default)]
pub struct WebIntelUsage {
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub search_calls: u32,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub derived_allowed_urls: Vec<String>,
}

impl WebIntelUsage {
    pub fn validate(&self) -> Result<()> {
        ensure(
            self.derived_allowed_urls.len() <= crate::MAX_INTEL_ALLOWED_URLS_PER_EXECUTION,
            "intel_usage.derived_allowed_urls exceeds limit",
        )?;
        for url in &self.derived_allowed_urls {
            ensure(
                crate::canonical_intel_url(url).is_some(),
                "intel_usage.derived_allowed_urls entries must be plain http(s) URLs without credentials",
            )?;
        }
        Ok(())
    }
}

/// Gen-4 workspace tool crystallization: a reusable helper script/parser/signer
/// written by an agent for this Case and broadcast so all workers & verifiers
/// can invoke it immediately without re-deriving target mechanics.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct CrystallizedTool {
    pub id: String,
    pub name: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Relative path inside `workspace/tools/` (no `..` or absolute paths).
    pub entrypoint: String,
    /// BLAKE3 hash of the script/binary content stored in `artifacts/`.
    pub content_hash: String,
    pub usage: String,
    pub created_by: String,
    pub created_at_ms: u64,
    #[serde(default)]
    pub verified: bool,
    /// Optional Intent ID where this tool was originally crystallized (`#91` quota & reuse tracking).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_intent_id: Option<String>,
    /// Number of cross-Intent reuses folded from the execution ledger (`#91`).
    #[serde(default)]
    pub usage_count: u32,
}

impl CrystallizedTool {
    pub fn validate(&self) -> Result<()> {
        ensure(valid_id(&self.id), "crystallized tool id is invalid")?;
        ensure(
            valid_text(&self.name, 128),
            "crystallized tool name is invalid",
        )?;
        ensure(
            valid_text(&self.description, MAX_SUMMARY_BYTES),
            "crystallized tool description is invalid",
        )?;
        ensure(
            valid_text(&self.entrypoint, 256)
                && !self.entrypoint.starts_with('/')
                && !self.entrypoint.contains("..")
                && !self.entrypoint.contains('\\'),
            "crystallized tool entrypoint must be a safe relative path",
        )?;
        ensure(
            valid_hash(&self.content_hash),
            "crystallized tool content_hash must be 64 hex chars",
        )?;
        ensure(
            valid_text(&self.usage, MAX_TEXT_BYTES),
            "crystallized tool usage is invalid",
        )?;
        Ok(())
    }
}

/// Operator resolution for a risk-gated action.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum ApprovalDecision {
    ApprovedOnce,
    ApprovedPattern { pattern: String },
    Denied { reason: String },
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ApprovalStatus {
    Pending,
    Resolved { decision: ApprovalDecision },
}

/// Risk Gate #1 record pushed to the operator when a runtime action hits `Approve`.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct ApprovalRequest {
    pub id: String,
    pub execution_id: String,
    pub actor: ActorRole,
    pub actor_id: String,
    pub action_class: RiskActionClass,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pattern_key: String,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details_artifact_hash: Option<String>,
    pub requested_at_ms: u64,
    pub status: ApprovalStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator_note: Option<String>,
}

impl ApprovalRequest {
    /// Canonical pattern key (`<METHOD> <URL>` or command preview) used for wildcard pattern
    /// matching and live sibling auto-drain (`#100` Item 1). Falls back cleanly on historical
    /// ledgers where `pattern_key` was omitted.
    pub fn effective_pattern_key(&self) -> &str {
        if !self.pattern_key.is_empty() {
            return &self.pattern_key;
        }
        let s = self.summary.trim();
        s.strip_prefix("verification replay ")
            .or_else(|| s.strip_prefix("redirect hop "))
            .unwrap_or(s)
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ChatRole {
    Operator,
    Lead,
    System,
}

/// Interactive conversation / mid-run steering message recorded on the Case timeline.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct ChatMessage {
    pub id: String,
    pub role: ChatRole,
    pub content: String,
    /// True when the operator injected mid-run steering guidance.
    #[serde(default)]
    pub steering: bool,
    pub timestamp_ms: u64,
    #[serde(default)]
    pub artifact_hashes: BTreeSet<String>,
}

// ---------------------------------------------------------------------------
// #94 Item 9: Origin Response Baseline (`OriginFaultSignature`)
// ---------------------------------------------------------------------------

/// Calibrated or auto-clustered uniform 5xx/fault baseline on a Web Origin (`#94` Item 9).
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct OriginFaultSignature {
    pub origin: String,
    pub status: u16,
    pub body_len: u64,
    pub body_fingerprint: String,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub sample_paths: BTreeSet<String>,
    #[serde(default)]
    pub calibrated_by_ai: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

// ---------------------------------------------------------------------------
// #95 Step 2 & Step 3: 2D Empirical Risk Coverage Ledger & Traffic Import
// ---------------------------------------------------------------------------

/// Maximum unique `{surface_key}#{risk_area}` entries in `CaseState.risk_coverage`.
pub const MAX_RISK_COVERAGE_ENTRIES: usize = 2048;
/// Maximum `ImportedTrafficSummary` entries in a single `Event::TrafficImported`.
pub const MAX_IMPORTED_TRAFFIC_ENTRIES: usize = 500;

/// Normalize common risk-area synonyms into canonical Holmes risk-area identifiers (`#106`).
pub fn normalize_risk_area(raw: &str) -> Option<&'static str> {
    let lc = raw.trim().to_ascii_lowercase().replace('-', "_");
    match lc.as_str() {
        "idor_bac" | "idor" | "bola" | "bac" | "broken_access_control" => Some("idor_bac"),
        "authn_session"
        | "authn"
        | "auth"
        | "session"
        | "authentication"
        | "authentication_bypass" => Some("authn_session"),
        "sqli" | "sql_injection" | "sql" => Some("sqli"),
        "xss" | "cross_site_scripting" => Some("xss"),
        "ssrf" | "server_side_request_forgery" => Some("ssrf"),
        "cmdi" | "command_injection" | "rce" | "remote_code_execution" => Some("cmdi"),
        "path_traversal" | "lfi" | "traversal" | "file_read" => Some("path_traversal"),
        "mass_assignment" | "privilege_escalation" => Some("mass_assignment"),
        "business_logic" | "business_logic_flaw" | "logic" => Some("business_logic"),
        "file_upload" | "upload" | "unrestricted_file_upload" => Some("file_upload"),
        "cors_misconfig" | "cors" => Some("cors_misconfig"),
        "info_leak" | "sensitive_data_exposure" | "config_leak" => Some("info_leak"),
        "crypto_protocol" | "crypto" | "tls" | "jwt_alg" | "cryptography" => {
            Some("crypto_protocol")
        }
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RiskCoverageOutcome {
    Reported,
    #[default]
    NoIssueObserved,
    RuledOut,
    NotApplicable,
    NeedsFollowUp,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct RiskCoverageEntry {
    pub surface_key: String,
    pub risk_area: String,
    pub outcome: RiskCoverageOutcome,
    #[serde(default)]
    pub reason: String,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub artifact_hashes: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finding_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_control_artifact_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub readback_artifact_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inferred_guard_mechanism: Option<String>,
    #[serde(default)]
    pub recorded_by: String,
    #[serde(default)]
    pub updated_at_revision: u64,
}

impl RiskCoverageEntry {
    pub fn canonical_key(&self) -> String {
        format!(
            "{}#{}",
            self.surface_key.trim(),
            self.risk_area.trim().to_ascii_lowercase()
        )
    }

    pub fn validate(&self) -> Result<()> {
        ensure(
            valid_text(&self.surface_key, 256) && !self.surface_key.contains('#'),
            "risk_coverage surface_key must be 1..=256 bytes without '#'",
        )?;
        let area = self.risk_area.trim();
        ensure(
            !area.is_empty()
                && area.len() <= 96
                && area
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b':' | b'.')),
            "risk_coverage risk_area must be 1..=96 ASCII [A-Za-z0-9_.:-] chars",
        )?;
        ensure(
            self.reason.len() <= MAX_SUMMARY_BYTES,
            "risk_coverage reason exceeds 512 bytes",
        )?;
        ensure(
            self.artifact_hashes.len() <= MAX_ARTIFACT_REFS,
            "risk_coverage artifact_hashes exceed maximum limit of 64",
        )?;
        for h in &self.artifact_hashes {
            ensure(valid_hash(h), "risk_coverage artifact hash is malformed")?;
        }
        if let Some(ref fid) = self.finding_id {
            ensure(valid_id(fid), "risk_coverage finding_id is invalid")?;
        }
        if let Some(ref oh) = self.owner_control_artifact_hash {
            ensure(
                valid_hash(oh),
                "risk_coverage owner_control_artifact_hash is malformed",
            )?;
        }
        if let Some(ref rh) = self.readback_artifact_hash {
            ensure(
                valid_hash(rh),
                "risk_coverage readback_artifact_hash is malformed",
            )?;
        }
        if let Some(ref igm) = self.inferred_guard_mechanism {
            ensure(
                valid_text(igm, MAX_TEXT_BYTES),
                "risk_coverage inferred_guard_mechanism must be non-empty and <= 4096 bytes",
            )?;
        }
        Ok(())
    }
}

/// Summary of an operator-imported HTTP exchange (HAR / Burp / proxy capture, `#95` Step 3).
/// Folded into `CaseState.endpoints` with `on_wire = false` so imported routes/methods/vectors
/// guide exploration without faking runtime `on_wire` measurements or `target_measured_artifacts`.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct ImportedTrafficSummary {
    pub method: String,
    pub origin: String,
    pub path: String,
    #[serde(default)]
    pub path_template: String,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub vector: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    #[serde(default)]
    pub body_len: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_hash: Option<String>,
}

impl ImportedTrafficSummary {
    pub fn validate(&self) -> Result<()> {
        let method_up = self.method.trim().to_ascii_uppercase();
        ensure(
            method_up == EndpointCoverageNode::DISCOVERED_METHOD
                || matches!(
                    method_up.as_str(),
                    "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
                ),
            "imported traffic method is unsupported",
        )?;
        ensure(
            normalize_web_origin_url(&self.origin).is_some(),
            "imported traffic origin must be a valid bare http(s) origin",
        )?;
        ensure(
            self.path.starts_with('/') && self.path.len() <= 512,
            "imported traffic path must start with '/' and be <= 512 bytes",
        )?;
        ensure(
            self.path_template.len() <= 512
                && self.role.len() <= 64
                && self.vector.len() <= 128
                && self.status.is_none_or(|s| s <= 599),
            "imported traffic fields exceed bounds",
        )?;
        if let Some(ref ct) = self.content_type {
            ensure(ct.len() <= 128, "imported traffic content_type is too long")?;
        }
        if let Some(ref lbl) = self.source_label {
            ensure(
                lbl.len() <= 128,
                "imported traffic source_label is too long",
            )?;
        }
        if let Some(ref hash) = self.artifact_hash {
            ensure(
                valid_hash(hash),
                "imported traffic artifact_hash is malformed",
            )?;
        }
        Ok(())
    }

    pub fn to_endpoint_observation(
        &self,
        actor: ActorRole,
        timestamp_ms: u64,
    ) -> EndpointObservation {
        let method_up = self.method.trim().to_ascii_uppercase();
        let norm_origin = normalize_web_origin_url(&self.origin)
            .unwrap_or_else(|| self.origin.trim().to_string());
        let path_tmpl = if self.path_template.trim().is_empty() {
            endpoint_path_template(&self.path)
        } else {
            self.path_template.trim().to_string()
        };
        let role = if self.role.trim().is_empty() {
            "imported".to_string()
        } else {
            self.role.trim().to_string()
        };
        let is_placeholder = method_up == EndpointCoverageNode::DISCOVERED_METHOD;
        let (eff_status, signal) = if is_placeholder || self.status.is_none() {
            (None, EndpointSignal::Discovered)
        } else {
            (
                self.status,
                EndpointSignal::classify(self.status, false, false),
            )
        };
        let from_vec = EndpointObservation::operation_from_vector(&self.vector);
        let operation = if from_vec != EndpointObservation::DEFAULT_OPERATION {
            from_vec
        } else {
            EndpointObservation::extract_operation(&method_up, &self.path, None)
        };
        EndpointObservation {
            method: method_up,
            origin: norm_origin,
            path: self.path.clone(),
            path_template: path_tmpl,
            operation,
            role,
            vector: self.vector.trim().to_string(),
            status: eff_status,
            signal,
            content_type: self.content_type.clone(),
            body_len: self.body_len,
            actor,
            execution_id: None,
            artifact_hash: self.artifact_hash.clone(),
            intent_id: None,
            attempt_id: None,
            on_wire: false,
            observed_at_ms: timestamp_ms,
            req_header_names: BTreeSet::new(),
            req_body_keys: BTreeSet::new(),
            response_envelope_deny_hint: false,
            envelope_verdict: None,
            business_code: None,
            explicit_ban_signature: false,
        }
    }
}

// ---------------------------------------------------------------------------
// WP9 (`B2b`): Persistent Asynchronous Out-of-Band Canary & Unforgeable Capability
// ---------------------------------------------------------------------------

/// Validate an asynchronous OOB canary correlation token (`8..=128` ASCII `[A-Za-z0-9_-]` bytes).
pub fn valid_oob_token(token: &str) -> bool {
    let bytes = token.as_bytes();
    (8..=128).contains(&bytes.len())
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Verified out-of-band callback hit captured by the runtime OOB listener (`14.4`).
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct OobHitSummary {
    pub hit_id: String,
    pub protocol: String,
    pub source_ip: String,
    pub observed_at_ms: u64,
    pub callback_artifact_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
}

impl OobHitSummary {
    pub fn validate(&self) -> Result<()> {
        ensure(valid_id(&self.hit_id), "oob hit_id is invalid")?;
        ensure(
            valid_text(&self.protocol, 32),
            "oob hit protocol must be 1..=32 bytes",
        )?;
        ensure(
            valid_text(&self.source_ip, 96),
            "oob hit source_ip must be 1..=96 bytes",
        )?;
        ensure(
            valid_hash(&self.callback_artifact_hash),
            "oob hit callback_artifact_hash must be 64 hex chars",
        )?;
        if let Some(ref s) = self.summary {
            ensure(
                s.len() <= MAX_SUMMARY_BYTES,
                "oob hit summary exceeds 512 bytes",
            )?;
        }
        Ok(())
    }
}

/// Causal out-of-band canary record anchoring `token -> attempt_id -> execution_id -> delivery_artifact_hash` (`14.4`).
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct OobCanaryRecord {
    pub token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery_artifact_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hypothesis_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finding_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_surface: Option<String>,
    #[serde(default)]
    pub registered_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hits: Vec<OobHitSummary>,
    #[serde(default)]
    pub updated_at_revision: u64,
}

impl OobCanaryRecord {
    pub fn validate(&self) -> Result<()> {
        ensure(
            valid_oob_token(&self.token),
            "oob canary token must be 8..=128 ASCII [A-Za-z0-9_-] chars",
        )?;
        if let Some(ref aid) = self.attempt_id {
            ensure(valid_id(aid), "oob canary attempt_id is invalid")?;
        }
        if let Some(ref iid) = self.intent_id {
            ensure(valid_id(iid), "oob canary intent_id is invalid")?;
        }
        if let Some(ref eid) = self.execution_id {
            ensure(valid_id(eid), "oob canary execution_id is invalid")?;
        }
        if let Some(ref dh) = self.delivery_artifact_hash {
            ensure(
                valid_hash(dh),
                "oob canary delivery_artifact_hash must be 64 hex chars",
            )?;
        }
        if let Some(ref hid) = self.hypothesis_id {
            ensure(valid_id(hid), "oob canary hypothesis_id is invalid")?;
        }
        if let Some(ref fid) = self.finding_id {
            ensure(valid_id(fid), "oob canary finding_id is invalid")?;
        }
        if let Some(ref ts) = self.target_surface {
            ensure(
                valid_text(ts, 256),
                "oob canary target_surface must be 1..=256 bytes",
            )?;
        }
        ensure(
            self.hits.len() <= 64,
            "oob canary hits exceed maximum limit of 64",
        )?;
        for h in &self.hits {
            h.validate()?;
        }
        Ok(())
    }
}

/// Non-serializable capability witness required by `CaseStore::record_verified_oob_hit` (`14.4`).
/// Prevents LLM tool executors or untrusted external MCP adapters from forging OOB callback ledger events.
#[derive(Debug)]
pub struct OobDaemonCapability(#[allow(dead_code)] ());

impl OobDaemonCapability {
    #[cfg(any(test, feature = "internal-oob-daemon-cap"))]
    #[doc(hidden)]
    #[track_caller]
    pub fn mint_internal_runtime_only() -> Self {
        let caller = std::panic::Location::caller().file().replace('\\', "/");
        assert!(
            caller.ends_with("holmes-runtime/src/oob_daemon.rs")
                || caller.contains("holmes-kernel/src/tests/"),
            "OobDaemonCapability::mint_internal_runtime_only is restricted exclusively to holmes-runtime::oob_daemon (called from {caller})"
        );
        Self(())
    }
}
