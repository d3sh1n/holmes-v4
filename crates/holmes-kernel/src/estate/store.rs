//! Pluggable storage and traversal contract for the Cross-Case Estate Graph (`#101` Slice 5).

use crate::Result;
use crate::events::LedgerEntry;
use crate::mind_palace::MindPalaceStore;
use crate::program::AssetProgram;
use crate::state::CaseState;

use super::model::{
    EstateEdgeRecord, EstateGraphStats, EstateNodeKind, EstateNodeRecord, EstatePathHit,
    EstateScopeFilter, EstateSearchHit, EstateSubgraphView,
};

/// Pluggable backend for persisting and querying the cross-Case Target Estate & Knowledge Graph.
///
/// The default implementation ([`super::embedded::EmbeddedEstateGraph`]) pairs a private WAL-mode
/// SQLite + FTS5 cold store with an in-memory `petgraph` hot topology and string interner.
pub trait EstateGraphStore: Send + Sync {
    /// Incrementally fold newly appended `entries` and the resulting `state` for `(program_id, state.case_id)`,
    /// advancing the per-Case revision watermark idempotently.
    fn apply_case_delta(
        &self,
        program_id: &str,
        state: &CaseState,
        entries: &[LedgerEntry],
    ) -> Result<usize>;

    /// Full idempotent projection of a `CaseState` snapshot into `program_id` when the Case revision
    /// exceeds the persisted `(program_id, state.case_id)` watermark.
    fn sync_case_state(&self, program_id: &str, state: &CaseState) -> Result<usize>;

    /// One-way or periodic import of legacy `AssetProgram` shared scope/cognition and optional
    /// `MindPalaceStore` `EpisodicCard` entries (preserving Case ACLs, TTLs, and revocation).
    fn import_legacy_program_and_palace(
        &self,
        program: &AssetProgram,
        palace: Option<&MindPalaceStore>,
        now_ms: u64,
    ) -> Result<usize>;

    /// Bidirectional $k$-hop BFS neighborhood around `seed_keys` strictly scoped to `scope.program_id`
    /// and filtered by `scope.current_case_id` / `scope.now_ms`.
    fn query_neighborhood(
        &self,
        scope: &EstateScopeFilter,
        seed_keys: &[String],
        max_hops: usize,
        max_nodes: usize,
    ) -> Result<EstateSubgraphView>;

    /// Find up to `limit` shortest paths (up to `max_hops` edges) between vertices matching
    /// `from_query` and vertices matching `to_query` within `scope.program_id`.
    fn shortest_attack_paths(
        &self,
        scope: &EstateScopeFilter,
        from_query: &str,
        to_query: &str,
        max_hops: usize,
        limit: usize,
    ) -> Result<Vec<EstatePathHit>>;

    /// Discover sibling `WebOrigin` / `HostPort` / `Domain` vertices sharing an `AuthBoundary`,
    /// `TechComponent`, or parent `Domain` within 2 hops of `origin_or_host`.
    fn find_shared_boundary_siblings(
        &self,
        scope: &EstateScopeFilter,
        origin_or_host: &str,
        limit: usize,
    ) -> Result<Vec<EstateNodeRecord>>;

    /// Punctuation-safe FTS5 search over `canonical_key`, `label`, and `summary` within `scope`.
    fn search_estate(
        &self,
        scope: &EstateScopeFilter,
        query: &str,
        kind: Option<EstateNodeKind>,
        limit: usize,
    ) -> Result<Vec<EstateSearchHit>>;

    /// Return the highest `CaseState::revision` projected for `(program_id, case_id)`, or `0` if none.
    fn case_projected_revision(&self, program_id: &str, case_id: &str) -> Result<u64>;

    /// Aggregate vertex, edge, and tracked-Case counts for `program_id`.
    fn stats(&self, program_id: &str) -> Result<EstateGraphStats>;

    /// Batch-upsert pre-built vertices and edges in a single atomic commit (updating both cold
    /// SQLite + FTS5 and hot `petgraph` topology in lockstep).
    fn bulk_upsert_raw(
        &self,
        program_id: &str,
        nodes: &[EstateNodeRecord],
        edges: &[EstateEdgeRecord],
    ) -> Result<usize>;
}
