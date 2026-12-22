//! Holmes v4 native multi-model AI-Native security research agent engine.
//!
//! Architecture:
//! - [`provider`]: Native LLM clients for OpenAI / OpenAI-compatible (GLM,
//!   DeepSeek, Qwen, Grok, Ollama, vLLM), Anthropic Messages API, and Google
//!   Gemini API — zero external CLI coupling.
//! - [`mcp`]: JSON-RPC 2.0 stdio MCP client bridging external security tools
//!   through `RuntimeBroker` (with Risk Gate + auto-artifact capture).
//! - [`tools`]: Full native toolset spanning sandbox shell, HTTP, workspace &
//!   repo code search, tool crystallization, lightweight business-logic
//!   cognition, Gen-4 `Primitive ⇄ Gap` blackboard, Mind Palace, and finding
//!   proposals.
//! - [`engine`]: Dual-frequency orchestrator combining an interactive Lead
//!   Investigator (with mid-run steering), parallel Swarm workers reading
//!   `ScopedContextLens` projections, an async slow-frequency Strategist, and
//!   automatic clean-context Independent Verifiers.

#![forbid(clippy::disallowed_methods)]

pub mod bench_enterprise;
pub mod bench_tsec;
pub mod context;
pub mod discovery;
pub mod engine;
pub mod graph;
pub mod lineage;
pub mod loop_engine;
pub mod mcp;
pub mod prompts;
pub mod provider;
pub mod stall_guard;
pub mod tools;
pub mod trace;
pub mod web_intel;

#[cfg(test)]
mod tests;

pub use context::{
    CompiledStrategistContext, CompiledWorkerContext, ContextCompiler, WorkerCompileParams,
    compact_history_sliding, estimate_history_chars, fold_tool_output,
    load_shared_workspace_snapshot,
};
pub use discovery::{
    DiscoveryAgentOptions, DiscoveryTriageOptions, discovery_cancel_channel,
    discovery_tool_definitions, run_discovery_agent, run_discovery_triage_curator,
};
pub use engine::{
    AblationSwitches, CuratorJobStatus, CuratorPassMode, CuratorRunSummary, LlmSemanticTruthJudge,
    MissionConfig, MissionEngine, MissionHandle, TieredModels, ensure_origin_baseline_intents,
    get_curator_status, get_spec_repair_status, run_curator_pass, run_curator_pass_tracked,
    try_claim_curator_job, try_claim_spec_repair_job,
};
pub use graph::nodes::lead::maybe_auto_release_single_path_chat_holds;
pub use graph::nodes::verify_operator_action_once;
pub use graph::{
    CuratorWatermark, GraphCommand, GraphCursors, GraphReactor, TopologyInflight,
    load_curator_watermark, load_graph_cursors, save_curator_watermark, save_graph_cursors,
};
pub use loop_engine::{
    IntentLeaseGuard, LoopOutcome, LoopPhase, ModelRoute, OperationalGate, PhaseSpec,
    PhaseStopReason, PriorityLane, SettlementSpec, TokenEscalationPolicy, TurnHooks, TurnRunner,
    TurnRunnerConfig, WorkerCleanupOnAbort,
};
pub use mcp::{McpClient, McpRegistry, McpServerConfig, McpToolInfo};
pub use prompts::{parse_blind_judge_json, render_deferred_directions_sitrep_section};
pub use provider::{
    AnthropicProvider, AnthropicStreamAccumulator, CalibrationTier, ChatRequest, DeltaCallback,
    GeminiProvider, GeminiStreamAccumulator, HolmesSystem1Engine, LlmMessage, LlmProvider,
    LlmResponse, OpenAiCompatibleProvider, OpenAiStreamAccumulator, ProviderConfig, ProviderKind,
    ResponsesStreamAccumulator, System1Confidence, System1HealthState, System1StatusSnapshot,
    TokenUsage, ToolCall, ToolDefinition, TrustDomain, build_provider, current_llm_session_id,
    is_vip_llm_call, with_llm_session_id, with_vip_llm_priority, without_vip_llm_priority,
};
pub use stall_guard::{DEFAULT_WORKSTREAM_STALL_NOTIFY_MS, detect_and_notify_stalled_workstreams};
pub use tools::{
    CANONICAL_RISK_AREAS, ExtraToolHandler, ToolContext, ToolExecutor,
    build_risk_coverage_summary_json, detect_targetless_emergency_pause_chat,
    enforce_hygiene_and_operator_bans_on_open_queue, sync_operator_ban_rules,
};
pub use trace::{
    TraceRecorder, UsageSnapshot, UsageTracker, append_case_trace_to_dir,
    case_trace_generation_paths, clip_chat_for_ledger, parse_trace_json_line_lossless,
    read_merged_case_trace_lines,
};
pub use web_intel::{
    ResponsesWebIntelBackend, UNTRUSTED_INTEL_MARKER, WebCitation, WebIntelBackend,
    WebIntelBackendKind, WebIntelError, WebSearchOutput, WebSearchRequest, backend_from_providers,
};

#[derive(Debug, thiserror::Error)]
pub enum AgentError {
    #[error("kernel error: {0}")]
    Kernel(#[from] holmes_kernel::Error),
    #[error("runtime error: {0}")]
    Runtime(#[from] holmes_runtime::RuntimeError),
    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("LLM provider error: {0}")]
    Provider(String),
    #[error("MCP error: {0}")]
    Mcp(String),
    #[error("tool error: {0}")]
    Tool(String),
}

pub type Result<T> = std::result::Result<T, AgentError>;
