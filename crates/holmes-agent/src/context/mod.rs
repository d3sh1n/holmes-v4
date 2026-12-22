//! Context compilation, sliding-window compaction, and compact blackboard digests (`#101`).

pub mod compaction;
pub mod compiler;
pub mod digest;

pub use compaction::{
    COMPACTION_KEEP_TAIL, COMPACTION_TARGET_CHARS, COMPACTION_THRESHOLD_CHARS,
    COMPACTION_THRESHOLD_MESSAGES, CompactionBudget, MAX_COMPACT_BLACKBOARD_CHARS,
    MAX_DROPPED_TRAJECTORY_CAPSULES, MAX_SHARED_RECON_CHARS, STALE_TOOL_OUTPUT_MIN_CHARS,
    STALE_TOOL_OUTPUT_TURN_AGE, aligned_tail_start_preserving_last_turn_unit,
    build_lead_incremental_delta_snapshot, clip_head_tail, compact_history_sliding,
    compact_history_sliding_with_options, compile_estate_neighborhood_prior,
    compile_scoped_recon_excerpt, emergency_shrink_history_in_place, estimate_history_chars,
    extract_dropped_tool_trajectory_capsules, fold_stale_tool_outputs_in_history, fold_tool_output,
    load_shared_workspace_snapshot, load_worker_workspace_snapshot,
    load_worker_workspace_snapshot_scoped, neutralize_spoofed_control_markers,
    summarize_tool_output_one_line, sync_and_load_program_context,
    sync_and_load_program_context_for_test,
};
pub use compiler::{
    CompiledStrategistContext, CompiledWorkerContext, ContextCompiler,
    MAX_WORKER_INITIAL_USER_CHARS, PrefixCacheAddress, WorkerCompileParams,
};
pub use digest::{
    StickyBranchState, active_primitive_count, build_operator_action_inbox_digest,
    build_strategist_compact_digest,
    build_strategist_risk_briefing, build_worker_origin_baseline_artifacts_block,
    build_worker_origin_findings_index, build_worker_switch_tools_note,
    build_worker_tactical_playbook_and_context,
    build_worker_tactical_playbook_and_context_with_evolution,
    build_worker_tactical_playbook_and_context_with_evolution_meta, is_sticky_continuation,
    operator_chat_cursor, strategist_cognitive_signature,
};
