//! Read-only projections & queries for Holmes v4:
//! - `CaseOverview` (O(1) multi-Case dashboard & SSE summary)
//! - `EventQuery` / `EventQueryPage` / `EventRecordView` (structured event feed)
//! - `AnchorView` & `BlackboardView` (compact resumable recovery)
//! - `ScopedContextLens` (per-Worker focused neighborhood projection — cuts token bloat 70–80%)
//! - `AttackGraphView` (nodes + edges for interactive Web UI graph)

pub mod attack_graph;
pub mod completion_audit;
pub mod endpoints_view;
pub mod events_view;
pub mod lens;

pub use crate::model::{
    COMPLETION_GATE_SETTLED_NOTE_ID, CRITIC_INCONCLUSIVE_NOTE_ID, CaseExecutionPhase,
    PARTIAL_COMPLETION_GATE_NOTE_ID,
};
pub use attack_graph::{AttackGraphEdge, AttackGraphNode, AttackGraphView};
pub use completion_audit::{CaseCompletionAudit, CaseOverview, CompletionAudit};
pub(crate) use completion_audit::{build_case_overview, is_authenticated_role_name};
pub use endpoints_view::{EndpointCoverageFilter, EndpointCoverageView};
pub use events_view::{EventQuery, EventQueryPage, EventRecordView};
pub(crate) use events_view::{extract_event_record_view, run_event_query};
pub use lens::{
    AnchorView, BlackboardView, ScopedContextLens, normalize_target_spec_atom,
    parse_repo_target_atom, split_target_spec_atoms,
};
pub(crate) use lens::{parse_http_url_host_port, primitive_matches_intent_target};
