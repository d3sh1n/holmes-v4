//! Holmes v4 execution runtime & transparent Risk Gate #1 broker.
//!
//! Core components:
//! - [`sandbox`]: `LocalWorkspaceSandbox` (default isolated workspace jail with
//!   process-group cleanup) and optional `DockerSandbox` (isolated container
//!   execution with label-based orphan cleanup).
//! - [`approval`]: `ApprovalHub` allowing risky runtime actions to pause
//!   in-place via async `oneshot` channels until resolved by an operator.
//! - [`proxy`]: `EgressProxy`, a per-Case loopback HTTP / HTTPS-CONNECT proxy
//!   enforcing `BoundaryPolicy` at the network layer and capturing every
//!   exchange into immutable BLAKE3 artifacts.
//! - [`broker`]: `RuntimeBroker`, the unified execution surface for
//!   `holmes-agent` and `holmes-server` covering shell, HTTP, workspace/repo
//!   files, tool crystallization, and multi-domain `VerificationSpec` runners.

pub mod approval;
pub mod broker;
pub mod browser_bundle;
pub mod proxy;
pub mod redaction;
pub mod sandbox;
pub mod telemetry;
pub mod vault;
pub mod web_fetch;
pub mod web_intel;

#[cfg(test)]
mod tests;

use serde::{Deserialize, Serialize};

pub use approval::ApprovalHub;
pub use broker::{
    BlindJudgeDecision, BlindJudgePacket, BlindJudgeVerdict, FileSearchHit, HttpBatchItemOutcome,
    HttpBatchResponse, HttpProbeRequest, HttpProbeResponse, MAX_HTTP_BATCH_ITEMS, RuntimeBroker,
    SCRIPT_RECEIPT_MEDIA_TYPE, SCRIPT_RECEIPTS_ENV, SemanticTruthJudge, ShellExecRequest,
    ShellExecResponse, classify_http_action, endpoint_role, is_forbidden_non_public_ip,
    normalize_workspace_rel_path,
};
pub use browser_bundle::{
    BundledBrowserRuntime, discover_driver_python, ensure_bundled_browser_runtime,
    locate_best_browser_binary, seed_workspace_browser_tools,
};
pub use proxy::EgressProxy;
pub use sandbox::{
    CommandOutput, CommandSpec, DockerSandbox, HOLMES_HTTP_PY, LocalWorkspaceSandbox,
    resolve_jailed_path,
};
pub use telemetry::{
    HttpTelemetryOutcome, detect_spa_soft_404, detect_waf_or_ratelimit, harvest_http_telemetry,
    is_anonymous_or_failed_auth_response,
};
pub use vault::{
    build_redacted_projection_array, delete_case_vault_role, ensure_case_vault_synced,
    extract_profile_headers, extract_vault_secret_literals, find_vault_profile_by_name,
    infer_role_tier, is_masked_secret_placeholder, json_contains_unmasked_auth_secrets,
    merge_vault_profiles, normalize_origin_entry, normalize_vault_profiles_json,
    persist_case_vault_and_projection, profile_allows_target_origin, read_vault_file_raw,
    write_vault_file_atomic,
};
pub use web_fetch::{
    CrossHostRedirect, WebFetchRequest, WebFetchResponse, html_to_markdown, normalize_intel_url,
};
pub use web_intel::{IntelBudgetLease, IntelGuard, IntelRoute, StructuredIntelQuery, cve_id_in};

#[derive(Debug, thiserror::Error)]
pub enum RuntimeError {
    #[error("kernel error: {0}")]
    Kernel(#[from] holmes_kernel::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("regex error: {0}")]
    Regex(#[from] regex::Error),
    #[error("policy denied: {0}")]
    Denied(String),
    #[error("approval rejected: {0}")]
    ApprovalRejected(String),
    #[error("approval timed out for request {0}")]
    ApprovalTimedOut(String),
    #[error("sandbox error: {0}")]
    Sandbox(String),
}

pub type Result<T> = std::result::Result<T, RuntimeError>;

/// Real-time telemetry events broadcast to SSE/WebSocket clients in `holmes-server`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum RuntimeEvent {
    ExecutionStarted {
        case_id: String,
        execution_id: String,
        actor_id: String,
        tool: String,
        target: Option<String>,
        args_preview: String,
    },
    ExecutionFinished {
        case_id: String,
        execution_id: String,
        status: holmes_kernel::ExecutionStatus,
        exit_code: Option<i32>,
        artifact_hashes: Vec<String>,
        duration_ms: u64,
    },
    TrafficCaptured {
        case_id: String,
        execution_id: String,
        method: String,
        url: String,
        status: u16,
        artifact_hash: String,
    },
    ApprovalPending {
        case_id: String,
        request: holmes_kernel::ApprovalRequest,
    },
    ApprovalDecided {
        case_id: String,
        request_id: String,
        decision: holmes_kernel::ApprovalDecision,
    },
    ToolCrystallized {
        case_id: String,
        tool: holmes_kernel::CrystallizedTool,
    },
    FindingUpdated {
        case_id: String,
        finding_id: String,
        status: holmes_kernel::FindingStatus,
    },
    ChatMessage {
        case_id: String,
        message: holmes_kernel::ChatMessage,
    },
    /// Incremental token chunk streamed live from the LLM while generating a reply.
    ChatDelta {
        case_id: String,
        actor_id: String,
        delta: String,
    },
    /// Emitted immediately before an agent invokes a tool so the UI reflects live progress.
    ToolCallStarted {
        case_id: String,
        actor_id: String,
        tool_name: String,
        args_preview: String,
    },
    /// Cumulative token consumption update for the active mission.
    TokenUsageUpdated {
        case_id: String,
        input_tokens: u64,
        output_tokens: u64,
        llm_calls: u64,
    },
    AgentProgress {
        case_id: String,
        actor: holmes_kernel::ActorRole,
        actor_id: String,
        phase: String,
        detail: String,
    },
    CaseUpdated {
        case_id: String,
        revision: u64,
    },
}

pub(crate) fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
