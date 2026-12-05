//! Cross-Case Target Estate & Knowledge Graph (`#101` Slice 5).
//!
//! Architecture:
//! - [`model`]: Typed vertices (`EstateNodeKind`), edges (`EstateEdgeKind`), mandatory
//!   tenant/ACL query guard (`EstateScopeFilter`), and epistemic guardrail (`ESTATE_PRIOR_BANNER`).
//! - [`store`]: Pluggable [`EstateGraphStore`] trait (`Send + Sync`).
//! - [`projector`]: Pure, secret-scrubbing graph extraction from `CaseState`, `LedgerEntry`,
//!   `AssetProgram`, and `MindPalaceStore` (never reading `vault/auth_profiles.json`).
//! - [`embedded`]: Default [`EmbeddedEstateGraph`] pairing private WAL SQLite + FTS5 cold storage
//!   (`0700` dir, `0600` DB) with an in-memory `petgraph` topology and `StringArena` interner.

pub mod embedded;
pub mod model;
pub mod projector;
pub mod store;

#[cfg(test)]
mod tests;

pub use embedded::{EmbeddedEstateGraph, sanitize_fts5_phrase_query};
pub use model::{
    ESTATE_PRIOR_BANNER, EstateEdgeKind, EstateEdgeRecord, EstateGraphStats, EstateNodeKind,
    EstateNodeRecord, EstatePathHit, EstateScopeFilter, EstateSearchHit, EstateSubgraphView,
    validate_estate_program_id,
};
pub use projector::{
    project_case_delta, project_case_state, project_legacy_program_and_palace,
    project_mind_palace_entry, redact_node_record,
};
pub use store::EstateGraphStore;
