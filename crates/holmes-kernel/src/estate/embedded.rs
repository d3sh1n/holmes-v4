//! Hot/Cold `EmbeddedEstateGraph` combining WAL-mode SQLite + FTS5 cold persistence with an
//! in-memory `petgraph` topology and `StringArena` symbol interner (`#101` Slice 5, `#111-G` `v2`).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};

use petgraph::Direction;
use petgraph::graph::{DiGraph, EdgeIndex, NodeIndex};
use petgraph::visit::EdgeRef;
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde_json::{Value, json};

use crate::events::LedgerEntry;
use crate::mind_palace::MindPalaceStore;
use crate::model::SeverityCandidate;
use crate::program::AssetProgram;
use crate::redact::redact_secrets_in_text;
use crate::state::CaseState;
use crate::{Error, Result, ensure, valid_id};

use super::model::{
    ESTATE_PRIOR_BANNER, EstateEdgeKind, EstateEdgeRecord, EstateGraphStats, EstateNodeKind,
    EstateNodeRecord, EstateNodeSourceAudit, EstatePathHit, EstateScopeFilter, EstateSearchHit,
    EstateSubgraphView, validate_estate_program_id,
};
use super::projector::{
    EdgeSourceEmission, EstateProjectionMode, EstateProjectionPlan, NodeSourceEmission,
    PRIORITY_TIER_RAW, SOURCE_CASE_RAW, project_case_delta_plan, project_case_state_plan,
    project_legacy_program_and_palace_plans, pure_auth_boundary_display, redact_metadata_value,
};
use super::store::EstateGraphStore;

const ESTATE_SCHEMA_VERSION: u32 = 2;
const MAX_LEGACY_SHORT_KEY_MATCHES: usize = 8;

fn sqlite_err(err: rusqlite::Error) -> Error {
    Error::Io(std::io::Error::other(format!(
        "estate graph sqlite error: {err}"
    )))
}

fn ensure_private_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path)?;
    let meta = fs::symlink_metadata(path)?;
    ensure(
        meta.file_type().is_dir(),
        "estate graph directory must be a real directory, not a symlink",
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        ensure(
            meta.uid() == unsafe { libc::geteuid() },
            "estate graph directory must be owned by current user",
        )?;
        if meta.permissions().mode() & 0o077 != 0 {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(())
}

fn ensure_private_db_file(path: &Path) -> Result<()> {
    let mut opts = OpenOptions::new();
    opts.create(true).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file: File = opts.open(path)?;
    let meta = file.metadata()?;
    ensure(
        meta.is_file(),
        "estate_graph.db must be a regular non-symlink file",
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        ensure(
            meta.uid() == unsafe { libc::geteuid() },
            "estate_graph.db must be owned by current user",
        )?;
        if meta.permissions().mode() & 0o777 != 0o600 {
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
    }
    Ok(())
}

fn tighten_wal_sidecar_permissions(db_path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let euid = unsafe { libc::geteuid() };
        for suffix in ["-wal", "-shm"] {
            let sidecar = PathBuf::from(format!("{}{suffix}", db_path.display()));
            if sidecar.exists() {
                let meta = fs::symlink_metadata(&sidecar)?;
                ensure(
                    meta.file_type().is_file(),
                    format!("estate_graph.db{suffix} must not be a symlink"),
                )?;
                ensure(
                    meta.uid() == euid,
                    format!("estate_graph.db{suffix} must be owned by current user"),
                )?;
                if meta.permissions().mode() & 0o077 != 0 {
                    fs::set_permissions(&sidecar, fs::Permissions::from_mode(0o600))?;
                }
            }
        }
    }
    Ok(())
}

/// Compact bidirectional `String <-> u32` symbol interner for hot graph topology.
#[derive(Default, Debug)]
struct StringArena {
    to_sym: HashMap<String, u32>,
    from_sym: Vec<String>,
}

impl StringArena {
    fn intern(&mut self, s: &str) -> u32 {
        if let Some(&id) = self.to_sym.get(s) {
            return id;
        }
        let id = self.from_sym.len() as u32;
        let owned = s.to_string();
        self.from_sym.push(owned.clone());
        self.to_sym.insert(owned, id);
        id
    }

    fn lookup(&self, s: &str) -> Option<u32> {
        self.to_sym.get(s).copied()
    }

    fn resolve(&self, sym: u32) -> &str {
        self.from_sym
            .get(sym as usize)
            .map(String::as_str)
            .unwrap_or("")
    }
}

#[derive(Clone, Debug)]
struct CompactEstateNode {
    node_uid: i64,
    program_sym: u32,
    kind: EstateNodeKind,
    key_sym: u32,
    expires_at_ms: Option<u64>,
    revoked: bool,
    /// `None` = visible to all Cases in `program_id`; `Some(syms)` = restricted strictly to listed Cases.
    allowed_case_syms: Option<Box<[u32]>>,
    last_commit_seq: u64,
}

#[derive(Clone, Debug)]
struct CompactEstateEdge {
    program_sym: u32,
    kind: EstateEdgeKind,
    active: bool,
    provenance_case_sym: Option<u32>,
    extra_case_syms: Option<Box<[u32]>>,
    updated_at_ms: u64,
    last_commit_seq: u64,
}

#[derive(Clone, Debug)]
struct HotNodeSync {
    node_uid: i64,
    kind: EstateNodeKind,
    canonical_key: String,
    revoked: bool,
    expires_at_ms: Option<u64>,
    allowed_case_ids: Option<Vec<String>>,
}

#[derive(Clone, Debug)]
struct HotEdgeSync {
    src_uid: i64,
    src_kind: EstateNodeKind,
    src_key: String,
    dst_uid: i64,
    dst_kind: EstateNodeKind,
    dst_key: String,
    kind: EstateEdgeKind,
    active: bool,
    active_case_ids: Vec<String>,
    updated_at_ms: u64,
}

type EdgeLookupKey = (u32, NodeIndex<u32>, NodeIndex<u32>, EstateEdgeKind);

#[derive(Default, Debug)]
struct HotEstateTopology {
    graph: DiGraph<CompactEstateNode, CompactEstateEdge, u32>,
    arena: StringArena,
    uid_to_idx: HashMap<i64, NodeIndex<u32>>,
    canonical_to_idx: HashMap<(u32, EstateNodeKind, u32), NodeIndex<u32>>,
    program_key_to_indices: HashMap<(u32, u32), Vec<NodeIndex<u32>>>,
    program_lc_key_to_indices: HashMap<(u32, u32), Vec<NodeIndex<u32>>>,
    program_nodes: HashMap<u32, Vec<NodeIndex<u32>>>,
    edge_lookup: HashMap<EdgeLookupKey, EdgeIndex<u32>>,
    watermarks: HashMap<(u32, u32), u64>,
    programs_with_case_sources: HashSet<u32>,
}

impl HotEstateTopology {
    fn parse_allowed_case_ids_from_meta(meta: &Value) -> Option<Vec<String>> {
        let arr = meta.get("allowed_case_ids")?.as_array()?;
        let ids: Vec<String> = arr
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        (!ids.is_empty()).then_some(ids)
    }

    fn intern_allowed_cases(
        arena: &mut StringArena,
        allowed: Option<&[String]>,
    ) -> Option<Box<[u32]>> {
        let slice = allowed?;
        let syms: Vec<u32> = slice
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(|s| arena.intern(s))
            .collect();
        (!syms.is_empty()).then(|| syms.into_boxed_slice())
    }

    fn ensure_node_slot(
        &mut self,
        node_uid: i64,
        program_id: &str,
        kind: EstateNodeKind,
        canonical_key: &str,
    ) -> NodeIndex<u32> {
        if let Some(&idx) = self.uid_to_idx.get(&node_uid) {
            return idx;
        }
        let program_sym = self.arena.intern(program_id);
        let key_sym = self.arena.intern(canonical_key);
        let lc_key_sym = self.arena.intern(&canonical_key.to_ascii_lowercase());
        let idx = self.graph.add_node(CompactEstateNode {
            node_uid,
            program_sym,
            kind,
            key_sym,
            expires_at_ms: None,
            revoked: false,
            allowed_case_syms: None,
            last_commit_seq: 0,
        });
        self.uid_to_idx.insert(node_uid, idx);
        self.canonical_to_idx
            .insert((program_sym, kind, key_sym), idx);
        self.program_key_to_indices
            .entry((program_sym, key_sym))
            .or_default()
            .push(idx);
        self.program_lc_key_to_indices
            .entry((program_sym, lc_key_sym))
            .or_default()
            .push(idx);
        self.program_nodes.entry(program_sym).or_default().push(idx);
        idx
    }

    fn apply_node_sync(&mut self, program_id: &str, sync: &HotNodeSync, commit_seq: u64) {
        let idx = self.ensure_node_slot(sync.node_uid, program_id, sync.kind, &sync.canonical_key);
        let allowed_syms =
            Self::intern_allowed_cases(&mut self.arena, sync.allowed_case_ids.as_deref());
        if let Some(slot) = self.graph.node_weight_mut(idx)
            && commit_seq >= slot.last_commit_seq
        {
            slot.revoked = sync.revoked;
            slot.expires_at_ms = sync.expires_at_ms;
            slot.allowed_case_syms = allowed_syms;
            slot.last_commit_seq = commit_seq;
        }
    }

    fn apply_edge_sync(&mut self, program_id: &str, sync: &HotEdgeSync, commit_seq: u64) {
        let src_idx = self.ensure_node_slot(sync.src_uid, program_id, sync.src_kind, &sync.src_key);
        let dst_idx = self.ensure_node_slot(sync.dst_uid, program_id, sync.dst_kind, &sync.dst_key);
        if src_idx == dst_idx {
            return;
        }
        let program_sym = self.arena.intern(program_id);
        let prov_sym = sync
            .active_case_ids
            .first()
            .map(|c| self.arena.intern(c.as_str()));
        let extra_syms = (sync.active_case_ids.len() > 1).then(|| {
            sync.active_case_ids[1..]
                .iter()
                .map(|c| self.arena.intern(c.as_str()))
                .collect::<Vec<u32>>()
                .into_boxed_slice()
        });

        let ekey = (program_sym, src_idx, dst_idx, sync.kind);
        if let Some(&eidx) = self.edge_lookup.get(&ekey) {
            if let Some(ew) = self.graph.edge_weight_mut(eidx)
                && commit_seq >= ew.last_commit_seq
            {
                ew.active = sync.active;
                ew.provenance_case_sym = prov_sym;
                ew.extra_case_syms = extra_syms;
                ew.updated_at_ms = sync.updated_at_ms;
                ew.last_commit_seq = commit_seq;
            }
            return;
        }
        let eidx = self.graph.add_edge(
            src_idx,
            dst_idx,
            CompactEstateEdge {
                program_sym,
                kind: sync.kind,
                active: sync.active,
                provenance_case_sym: prov_sym,
                extra_case_syms: extra_syms,
                updated_at_ms: sync.updated_at_ms,
                last_commit_seq: commit_seq,
            },
        );
        self.edge_lookup.insert(ekey, eidx);
    }

    fn resolve_edge_provenance(&self, ew: &CompactEstateEdge) -> (Option<String>, Vec<String>) {
        let Some(first_sym) = ew.provenance_case_sym else {
            return (None, Vec::new());
        };
        let first = self.arena.resolve(first_sym).to_string();
        let mut all = Vec::with_capacity(1 + ew.extra_case_syms.as_ref().map_or(0, |s| s.len()));
        all.push(first.clone());
        if let Some(ref extra) = ew.extra_case_syms {
            for &sym in extra.iter() {
                all.push(self.arena.resolve(sym).to_string());
            }
        }
        (Some(first), all)
    }

    fn edge_visible(&self, ew: &CompactEstateEdge, program_sym: u32) -> bool {
        ew.program_sym == program_sym && ew.active
    }

    fn node_visible(
        &self,
        idx: NodeIndex<u32>,
        program_sym: u32,
        current_case_id: Option<&str>,
        now_ms: u64,
    ) -> bool {
        let Some(nw) = self.graph.node_weight(idx) else {
            return false;
        };
        if nw.program_sym != program_sym || nw.revoked {
            return false;
        }
        if let Some(exp) = nw.expires_at_ms
            && exp <= now_ms
        {
            return false;
        }
        if let Some(ref allowed) = nw.allowed_case_syms {
            let Some(cid) = current_case_id.map(str::trim).filter(|s| !s.is_empty()) else {
                return false;
            };
            let Some(csym) = self.arena.lookup(cid) else {
                return false;
            };
            if !allowed.contains(&csym) {
                return false;
            }
        }
        true
    }

    fn match_query_nodes(
        &self,
        program_sym: u32,
        current_case_id: Option<&str>,
        now_ms: u64,
        raw_query: &str,
    ) -> Vec<NodeIndex<u32>> {
        let trimmed = raw_query.trim();
        if trimmed.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut seen = HashSet::new();

        if let Some(ksym) = self.arena.lookup(trimmed)
            && let Some(list) = self.program_key_to_indices.get(&(program_sym, ksym))
        {
            for &idx in list {
                if self.node_visible(idx, program_sym, current_case_id, now_ms) && seen.insert(idx)
                {
                    out.push(idx);
                }
            }
        }
        let lc = trimmed.trim_end_matches('/').to_ascii_lowercase();
        if let Some(lksym) = self.arena.lookup(&lc)
            && let Some(list) = self.program_lc_key_to_indices.get(&(program_sym, lksym))
        {
            for &idx in list {
                if self.node_visible(idx, program_sym, current_case_id, now_ms) && seen.insert(idx)
                {
                    out.push(idx);
                }
            }
        }
        if !out.is_empty() {
            return out;
        }

        // Bounded legacy short-key lookup (`#111-G` `F.4`):
        // `<prefix>:<id>` resolves `current_case_id` first, then up to `MAX_LEGACY_SHORT_KEY_MATCHES`
        // visible sibling `<prefix>:<case_ns>:<id>` vertices in deterministic `canonical_key ASC` order.
        if let Some((prefix, tail_id)) = lc.split_once(':')
            && !tail_id.is_empty()
            && !tail_id.contains(':')
            && matches!(
                prefix,
                "primitive" | "product_model" | "invariant" | "dead_end" | "finding"
            )
        {
            if let Some(cid) = current_case_id.map(str::trim).filter(|s| !s.is_empty()) {
                let cur_key = format!("{prefix}:{}:{tail_id}", cid.to_ascii_lowercase());
                if let Some(cksym) = self.arena.lookup(&cur_key)
                    && let Some(list) = self.program_lc_key_to_indices.get(&(program_sym, cksym))
                {
                    for &idx in list {
                        if self.node_visible(idx, program_sym, current_case_id, now_ms)
                            && seen.insert(idx)
                        {
                            out.push(idx);
                        }
                    }
                }
            }
            if let Some(pnodes) = self.program_nodes.get(&program_sym) {
                let prefix_colon = format!("{prefix}:");
                let suffix_colon = format!(":{tail_id}");
                let mut siblings: Vec<(String, NodeIndex<u32>)> = Vec::new();
                for &idx in pnodes {
                    if seen.contains(&idx)
                        || !self.node_visible(idx, program_sym, current_case_id, now_ms)
                    {
                        continue;
                    }
                    let key_lc = self
                        .arena
                        .resolve(self.graph[idx].key_sym)
                        .to_ascii_lowercase();
                    if let Some(mid) = key_lc
                        .strip_prefix(&prefix_colon)
                        .and_then(|r| r.strip_suffix(&suffix_colon))
                        && !mid.is_empty()
                        && !mid.contains(':')
                    {
                        siblings.push((key_lc, idx));
                    }
                }
                siblings.sort_by(|a, b| a.0.cmp(&b.0));
                for (_, idx) in siblings.into_iter().take(MAX_LEGACY_SHORT_KEY_MATCHES) {
                    if seen.insert(idx) {
                        out.push(idx);
                    }
                }
            }
            if !out.is_empty() {
                return out;
            }
        }

        // Substring fallback restricted strictly to this `program_sym`.
        if let Some(pnodes) = self.program_nodes.get(&program_sym) {
            for &idx in pnodes {
                if !self.node_visible(idx, program_sym, current_case_id, now_ms) {
                    continue;
                }
                let key_str = self.arena.resolve(self.graph[idx].key_sym);
                if key_str.to_ascii_lowercase().contains(&lc) && seen.insert(idx) {
                    out.push(idx);
                }
            }
        }
        out
    }
}

#[derive(Clone, Debug)]
struct ActiveNodeSourceRow {
    source_case_id: String,
    #[allow(dead_code)]
    source_object_key: String,
    #[allow(dead_code)]
    priority_tier: u8,
    expires_at_ms: Option<u64>,
    label: String,
    summary: String,
    metadata_json: String,
    updated_at_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ExistingCaseNodeSourceSnap {
    priority_tier: u8,
    active: bool,
    expires_at_ms: Option<u64>,
    revoked_reason: Option<String>,
    label: String,
    summary: String,
    metadata_json: String,
}

struct SynthesizedNode {
    label: String,
    summary: String,
    metadata_json: String,
    revoked: bool,
    expires_at_ms: Option<u64>,
    allowed_case_ids: Option<Vec<String>>,
    updated_at_ms: u64,
}

/// Pure, write-order-independent canonical node synthesis from active sources sorted by
/// `(priority_tier DESC, source_case_id ASC, source_object_key ASC)` (`#111-G` `§2.1`).
fn synthesize_canonical_node(
    kind: EstateNodeKind,
    canonical_key: &str,
    active_sources: &[ActiveNodeSourceRow],
    fallback_ts: u64,
) -> SynthesizedNode {
    if active_sources.is_empty() {
        return SynthesizedNode {
            label: canonical_key.to_string(),
            summary: String::new(),
            metadata_json: "{}".to_string(),
            revoked: true,
            expires_at_ms: None,
            allowed_case_ids: None,
            updated_at_ms: fallback_ts,
        };
    }

    // `H.3`: If any active source has `expires_at_ms == None`, shared vertex does not expire;
    // otherwise `Some(max(t_i))`.
    let expires_at_ms = if active_sources.iter().any(|s| s.expires_at_ms.is_none()) {
        None
    } else {
        active_sources.iter().filter_map(|s| s.expires_at_ms).max()
    };
    let updated_at_ms = active_sources
        .iter()
        .map(|s| s.updated_at_ms)
        .max()
        .unwrap_or(fallback_ts);

    // `I.6`: Pure raw/offline seeds (`__raw__` only) preserve seed label/summary/metadata verbatim.
    let all_raw = active_sources
        .iter()
        .all(|s| s.source_case_id == SOURCE_CASE_RAW);
    if all_raw {
        let first = &active_sources[0];
        let allowed_case_ids = if kind == EstateNodeKind::EpisodicMechanism {
            serde_json::from_str::<Value>(&first.metadata_json)
                .ok()
                .and_then(|v| HotEstateTopology::parse_allowed_case_ids_from_meta(&v))
        } else {
            None
        };
        return SynthesizedNode {
            label: first.label.clone(),
            summary: first.summary.clone(),
            metadata_json: first.metadata_json.clone(),
            revoked: false,
            expires_at_ms,
            allowed_case_ids,
            updated_at_ms,
        };
    }

    match kind {
        EstateNodeKind::AuthBoundary => {
            let mut role_hint: Option<String> = None;
            let mut cap_kinds: BTreeSet<String> = BTreeSet::new();
            for s in active_sources {
                if let Ok(v) = serde_json::from_str::<Value>(&s.metadata_json) {
                    if role_hint.is_none()
                        && let Some(r) = v.get("role").and_then(Value::as_str)
                        && !r.trim().is_empty()
                    {
                        role_hint = Some(r.trim().to_string());
                    }
                    if let Some(ck) = v.get("capability_kind").and_then(Value::as_str)
                        && !ck.trim().is_empty()
                    {
                        cap_kinds.insert(ck.trim().to_string());
                    }
                }
            }
            let first_cap = cap_kinds.iter().next().map(String::as_str);
            let (label, summary, mut meta_val) =
                pure_auth_boundary_display(canonical_key, role_hint.as_deref(), first_cap);
            if cap_kinds.len() > 1
                && let Some(obj) = meta_val.as_object_mut()
            {
                obj.insert("capability_kinds".into(), json!(cap_kinds));
            }
            SynthesizedNode {
                label,
                summary,
                metadata_json: serde_json::to_string(&meta_val).unwrap_or_else(|_| "{}".into()),
                revoked: false,
                expires_at_ms,
                allowed_case_ids: None,
                updated_at_ms,
            }
        }
        EstateNodeKind::EndpointTemplate => {
            let mut origin = String::new();
            let mut path_template = String::new();
            let mut methods: BTreeSet<String> = BTreeSet::new();
            let mut allowed_roles: BTreeSet<String> = BTreeSet::new();
            let mut saw_observed_source = false;

            for s in active_sources {
                if !s.summary.is_empty() {
                    saw_observed_source = true;
                }
                if let Ok(v) = serde_json::from_str::<Value>(&s.metadata_json) {
                    if origin.is_empty()
                        && let Some(o) = v.get("origin").and_then(Value::as_str)
                    {
                        origin = o.to_string();
                    }
                    if path_template.is_empty()
                        && let Some(pt) = v.get("path_template").and_then(Value::as_str)
                    {
                        path_template = pt.to_string();
                    }
                    if let Some(m_arr) = v.get("methods").and_then(Value::as_array) {
                        saw_observed_source = true;
                        for m in m_arr.iter().filter_map(Value::as_str) {
                            let t = m.trim();
                            if !t.is_empty() {
                                methods.insert(t.to_string());
                            }
                        }
                    }
                    if let Some(r_arr) = v.get("allowed_roles").and_then(Value::as_array) {
                        for r in r_arr.iter().filter_map(Value::as_str) {
                            let t = r.trim();
                            if !t.is_empty() {
                                allowed_roles.insert(t.to_string());
                            }
                        }
                    }
                }
            }

            if path_template.is_empty() {
                path_template = canonical_key.to_string();
            }
            if !saw_observed_source && methods.is_empty() && allowed_roles.is_empty() {
                let meta = json!({
                    "origin": origin,
                    "path_template": path_template,
                });
                return SynthesizedNode {
                    label: path_template,
                    summary: String::new(),
                    metadata_json: serde_json::to_string(&meta).unwrap_or_else(|_| "{}".into()),
                    revoked: false,
                    expires_at_ms,
                    allowed_case_ids: None,
                    updated_at_ms,
                };
            }

            let methods_vec: Vec<String> = methods.into_iter().collect();
            let roles_vec: Vec<String> = allowed_roles.into_iter().collect();
            let label = if methods_vec.is_empty() {
                path_template.clone()
            } else {
                format!("{} {}", methods_vec.join(","), path_template)
            };
            let summary = if roles_vec.is_empty() {
                format!("Endpoint {path_template} on {origin}")
            } else {
                format!(
                    "Endpoint {path_template} on {origin} (roles: {})",
                    roles_vec.join(", ")
                )
            };
            let meta = json!({
                "origin": origin,
                "path_template": path_template,
                "methods": methods_vec,
                "allowed_roles": roles_vec,
            });
            SynthesizedNode {
                label,
                summary,
                metadata_json: serde_json::to_string(&meta).unwrap_or_else(|_| "{}".into()),
                revoked: false,
                expires_at_ms,
                allowed_case_ids: None,
                updated_at_ms,
            }
        }
        EstateNodeKind::FindingRootCause if canonical_key.starts_with("finding_rc:") => {
            let rck = canonical_key
                .strip_prefix("finding_rc:")
                .unwrap_or(canonical_key);
            let mut max_rank = 1u8;
            let mut classes: BTreeSet<String> = BTreeSet::new();
            let mut cwes: BTreeSet<String> = BTreeSet::new();
            let mut contributing: BTreeSet<String> = BTreeSet::new();

            for s in active_sources {
                if let Ok(v) = serde_json::from_str::<Value>(&s.metadata_json) {
                    if let Some(r) = v.get("severity_rank").and_then(Value::as_u64) {
                        max_rank = max_rank.max(r as u8);
                    } else if let Some(sev_val) = v.get("severity")
                        && let Ok(sev) =
                            serde_json::from_value::<SeverityCandidate>(sev_val.clone())
                    {
                        max_rank = max_rank.max(sev.severity_rank());
                    }
                    if let Some(cl) = v.get("class_label").and_then(Value::as_str)
                        && !cl.trim().is_empty()
                    {
                        classes.insert(cl.trim().to_string());
                    } else if let Some(cl) = v.get("class").and_then(Value::as_str)
                        && !cl.trim().is_empty()
                    {
                        classes.insert(cl.trim().to_string());
                    }
                    if let Some(cwe) = v.get("cwe").and_then(Value::as_str)
                        && !cwe.trim().is_empty()
                    {
                        cwes.insert(cwe.trim().to_string());
                    }
                    if let Some(fid) = v.get("finding_id").and_then(Value::as_str)
                        && !fid.trim().is_empty()
                    {
                        contributing.insert(format!("{}:{fid}", s.source_case_id));
                    } else {
                        contributing.insert(s.source_case_id.clone());
                    }
                }
            }

            let max_sev = SeverityCandidate::from_rank(max_rank);
            let classes_csv = if classes.is_empty() {
                "unspecified".to_string()
            } else {
                classes.iter().cloned().collect::<Vec<_>>().join(", ")
            };
            let cwes_suffix = if cwes.is_empty() {
                String::new()
            } else {
                format!(
                    "; cwes: {}",
                    cwes.iter().cloned().collect::<Vec<_>>().join(", ")
                )
            };
            let label = format!("Root cause: {rck}");
            let summary = format!(
                "[{max_sev:?}] Shared root cause '{rck}' ({} verified finding(s); classes: {classes_csv}{cwes_suffix})",
                contributing.len()
            );
            let meta = json!({
                "root_cause_key": rck,
                "max_severity": max_sev,
                "classes": classes,
                "cwes": cwes,
                "contributing_findings": contributing,
            });
            SynthesizedNode {
                label,
                summary,
                metadata_json: serde_json::to_string(&meta).unwrap_or_else(|_| "{}".into()),
                revoked: false,
                expires_at_ms,
                allowed_case_ids: None,
                updated_at_ms,
            }
        }
        _ => {
            // `SingleCaseFact` and `CanonicalActiveOrder` (`C.1`):
            // Select first non-empty field across immutable canonical active order
            // `(priority_tier DESC, source_case_id ASC, source_object_key ASC)`.
            let label = active_sources
                .iter()
                .find(|s| !s.label.is_empty() && s.label != canonical_key)
                .or_else(|| active_sources.first())
                .map(|s| {
                    if s.label.is_empty() {
                        canonical_key.to_string()
                    } else {
                        s.label.clone()
                    }
                })
                .unwrap_or_else(|| canonical_key.to_string());
            let summary = active_sources
                .iter()
                .find(|s| !s.summary.is_empty())
                .map(|s| s.summary.clone())
                .unwrap_or_default();
            let metadata_json = active_sources
                .iter()
                .find(|s| {
                    s.metadata_json != "{}"
                        && s.metadata_json != "null"
                        && !s.metadata_json.is_empty()
                })
                .map(|s| s.metadata_json.clone())
                .unwrap_or_else(|| "{}".to_string());

            let (revoked, allowed_case_ids) = if kind == EstateNodeKind::EpisodicMechanism {
                if let Ok(v) = serde_json::from_str::<Value>(&metadata_json) {
                    let rev = v.get("revoked").and_then(Value::as_bool).unwrap_or(false);
                    let acl = HotEstateTopology::parse_allowed_case_ids_from_meta(&v);
                    (rev, acl)
                } else {
                    (false, None)
                }
            } else {
                (false, None)
            };

            SynthesizedNode {
                label,
                summary,
                metadata_json,
                revoked,
                expires_at_ms,
                allowed_case_ids,
                updated_at_ms,
            }
        }
    }
}

/// Sanitize an arbitrary user query string into a punctuation-safe SQLite FTS5 `MATCH` expression.
///
/// Every whitespace-delimited token is wrapped in `"..."` with internal quotes doubled (`""`),
/// neutralizing `/`, `:`, `*`, `-`, `{`, `}`, `(`, `)`, `^`, and boolean keywords (`AND`/`OR`/`NOT`).
pub fn sanitize_fts5_phrase_query(raw: &str) -> Option<String> {
    let phrases: Vec<String> = raw
        .split_whitespace()
        .map(|tok| tok.trim_matches(|c: char| c.is_control()))
        .filter(|tok| !tok.is_empty())
        .map(|tok| format!("\"{}\"", tok.replace('"', "\"\"")))
        .collect();
    if phrases.is_empty() {
        None
    } else {
        Some(phrases.join(" "))
    }
}

/// Default embedded Estate Graph store backed by private WAL SQLite + FTS5 and in-memory `petgraph`.
pub struct EmbeddedEstateGraph {
    db_path: PathBuf,
    conn: Mutex<Connection>,
    hot: RwLock<HotEstateTopology>,
    next_commit_seq: AtomicU64,
}

impl std::fmt::Debug for EmbeddedEstateGraph {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmbeddedEstateGraph")
            .field("db_path", &self.db_path)
            .finish()
    }
}

impl EmbeddedEstateGraph {
    /// Open (or initialize/migrate to `v2`) `<dir>/estate_graph.db` with `0700` dir / `0600` DB
    /// permissions and hydrate the hot in-memory `petgraph` topology from SQLite.
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self> {
        let dir = dir.into();
        ensure_private_dir(&dir)?;
        let db_path = dir.join("estate_graph.db");
        ensure_private_db_file(&db_path)?;

        let mut conn = Connection::open(&db_path).map_err(sqlite_err)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA temp_store = MEMORY;",
        )
        .map_err(sqlite_err)?;

        Self::ensure_v2_schema(&mut conn)?;

        ensure_private_db_file(&db_path)?;
        tighten_wal_sidecar_permissions(&db_path)?;

        let hot = Self::load_hot_topology(&conn)?;
        Ok(Self {
            db_path,
            conn: Mutex::new(conn),
            hot: RwLock::new(hot),
            next_commit_seq: AtomicU64::new(1),
        })
    }

    fn ensure_v2_schema(conn: &mut Connection) -> Result<()> {
        let has_meta: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'estate_meta'",
                [],
                |r| r.get(0),
            )
            .map_err(sqlite_err)?;

        let current_ver: u32 = if has_meta > 0 {
            conn.query_row(
                "SELECT value FROM estate_meta WHERE key = 'schema_version'",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(sqlite_err)?
            .and_then(|s| s.trim().parse::<u32>().ok())
            .unwrap_or(0)
        } else {
            0
        };

        if current_ver < ESTATE_SCHEMA_VERSION {
            let tx = conn.transaction().map_err(sqlite_err)?;
            tx.execute_batch(
                "DROP TABLE IF EXISTS estate_fts;
                 DROP TABLE IF EXISTS estate_edge_sources;
                 DROP TABLE IF EXISTS estate_node_sources;
                 DROP TABLE IF EXISTS estate_edges;
                 DROP TABLE IF EXISTS estate_nodes;
                 DROP TABLE IF EXISTS estate_case_watermarks;
                 DROP TABLE IF EXISTS estate_meta;",
            )
            .map_err(sqlite_err)?;
            Self::create_v2_tables_on(&tx)?;
            tx.execute(
                "INSERT OR REPLACE INTO estate_meta (key, value) VALUES ('schema_version', ?1)",
                params![ESTATE_SCHEMA_VERSION.to_string()],
            )
            .map_err(sqlite_err)?;
            tx.commit().map_err(sqlite_err)?;
        } else {
            Self::create_v2_tables_on(conn)?;
        }
        Ok(())
    }

    fn create_v2_tables_on(conn: &Connection) -> Result<()> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS estate_meta (
                 key TEXT PRIMARY KEY,
                 value TEXT NOT NULL
             );

             CREATE TABLE IF NOT EXISTS estate_nodes (
                 node_uid INTEGER PRIMARY KEY,
                 program_id TEXT NOT NULL,
                 kind TEXT NOT NULL,
                 canonical_key TEXT NOT NULL,
                 label TEXT NOT NULL,
                 summary TEXT NOT NULL,
                 metadata_json TEXT NOT NULL,
                 revoked INTEGER NOT NULL DEFAULT 0,
                 expires_at_ms INTEGER,
                 updated_at_ms INTEGER NOT NULL,
                 UNIQUE(program_id, kind, canonical_key)
             );
             CREATE INDEX IF NOT EXISTS idx_estate_nodes_program
                 ON estate_nodes(program_id);

             CREATE TABLE IF NOT EXISTS estate_node_sources (
                 program_id TEXT NOT NULL,
                 node_uid INTEGER NOT NULL,
                 source_case_id TEXT NOT NULL,
                 source_object_key TEXT NOT NULL,
                 priority_tier INTEGER NOT NULL DEFAULT 1,
                 active INTEGER NOT NULL DEFAULT 1,
                 expires_at_ms INTEGER,
                 revoked_reason TEXT,
                 label TEXT NOT NULL,
                 summary TEXT NOT NULL,
                 metadata_json TEXT NOT NULL,
                 updated_at_ms INTEGER NOT NULL,
                 PRIMARY KEY(program_id, node_uid, source_case_id, source_object_key)
             );
             CREATE INDEX IF NOT EXISTS idx_estate_node_sources_case_obj
                 ON estate_node_sources(program_id, source_case_id, source_object_key);
             CREATE INDEX IF NOT EXISTS idx_estate_node_sources_uid_active
                 ON estate_node_sources(program_id, node_uid, active);

             CREATE TABLE IF NOT EXISTS estate_edges (
                 program_id TEXT NOT NULL,
                 src_uid INTEGER NOT NULL,
                 dst_uid INTEGER NOT NULL,
                 kind TEXT NOT NULL,
                 active INTEGER NOT NULL DEFAULT 1,
                 provenance_case_id TEXT,
                 updated_at_ms INTEGER NOT NULL,
                 PRIMARY KEY(program_id, src_uid, dst_uid, kind)
             );
             CREATE INDEX IF NOT EXISTS idx_estate_edges_program
                 ON estate_edges(program_id);

             CREATE TABLE IF NOT EXISTS estate_edge_sources (
                 program_id TEXT NOT NULL,
                 src_uid INTEGER NOT NULL,
                 dst_uid INTEGER NOT NULL,
                 kind TEXT NOT NULL,
                 source_case_id TEXT NOT NULL,
                 source_object_key TEXT NOT NULL,
                 active INTEGER NOT NULL DEFAULT 1,
                 updated_at_ms INTEGER NOT NULL,
                 PRIMARY KEY(program_id, src_uid, dst_uid, kind, source_case_id, source_object_key)
             );
             CREATE INDEX IF NOT EXISTS idx_estate_edge_sources_case_obj
                 ON estate_edge_sources(program_id, source_case_id, source_object_key);
             CREATE INDEX IF NOT EXISTS idx_estate_edge_sources_edge_active
                 ON estate_edge_sources(program_id, src_uid, dst_uid, kind, active);

             CREATE TABLE IF NOT EXISTS estate_case_watermarks (
                 program_id TEXT NOT NULL,
                 case_id TEXT NOT NULL,
                 last_revision INTEGER NOT NULL,
                 updated_at_ms INTEGER NOT NULL,
                 PRIMARY KEY(program_id, case_id)
             );

             CREATE VIRTUAL TABLE IF NOT EXISTS estate_fts USING fts5(
                 program_id UNINDEXED,
                 node_uid UNINDEXED,
                 kind UNINDEXED,
                 canonical_key,
                 label,
                 summary
             );",
        )
        .map_err(sqlite_err)
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Audit active and revoked source contributions backing `(program_id, kind, canonical_key)` (`#111-G` `F.2`).
    pub fn inspect_node_sources(
        &self,
        program_id: &str,
        kind: EstateNodeKind,
        canonical_key: &str,
    ) -> Result<Vec<EstateNodeSourceAudit>> {
        let pid = validate_estate_program_id(program_id)?;
        let ckey = canonical_key.trim();
        if ckey.is_empty() {
            return Ok(Vec::new());
        }
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn
            .prepare_cached(
                "SELECT s.source_case_id, s.source_object_key, s.priority_tier, s.active,
                        s.expires_at_ms, s.revoked_reason, s.label, s.summary, s.metadata_json, s.updated_at_ms
                 FROM estate_node_sources s
                 JOIN estate_nodes n ON n.program_id = s.program_id AND n.node_uid = s.node_uid
                 WHERE n.program_id = ?1 AND n.kind = ?2 AND n.canonical_key = ?3
                 ORDER BY s.active DESC, s.priority_tier DESC, s.source_case_id ASC, s.source_object_key ASC",
            )
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map(params![pid, kind.as_str(), ckey], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, Option<i64>>(4)?,
                    row.get::<_, Option<String>>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, String>(7)?,
                    row.get::<_, String>(8)?,
                    row.get::<_, i64>(9)?,
                ))
            })
            .map_err(sqlite_err)?;

        let mut out = Vec::new();
        for row in rows {
            let (
                source_case_id,
                source_object_key,
                priority_tier,
                active_i,
                expires_opt,
                revoked_reason,
                label,
                summary,
                meta_s,
                updated_i,
            ) = row.map_err(sqlite_err)?;
            let metadata: Value = serde_json::from_str(&meta_s).unwrap_or_else(|_| json!({}));
            out.push(EstateNodeSourceAudit {
                program_id: pid.to_string(),
                kind,
                canonical_key: ckey.to_string(),
                source_case_id,
                source_object_key,
                priority_tier: priority_tier.clamp(0, 255) as u8,
                active: active_i != 0,
                expires_at_ms: expires_opt.map(|v| v.max(0) as u64),
                revoked_reason,
                label,
                summary,
                metadata,
                updated_at_ms: updated_i.max(0) as u64,
            });
        }
        Ok(out)
    }

    fn load_hot_topology(conn: &Connection) -> Result<HotEstateTopology> {
        let mut hot = HotEstateTopology::default();
        let mut uid_info: HashMap<i64, (EstateNodeKind, String)> = HashMap::new();

        {
            let mut stmt = conn
                .prepare(
                    "SELECT node_uid, program_id, kind, canonical_key, metadata_json, revoked, expires_at_ms
                     FROM estate_nodes
                     ORDER BY node_uid ASC",
                )
                .map_err(sqlite_err)?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, i64>(5)?,
                        row.get::<_, Option<i64>>(6)?,
                    ))
                })
                .map_err(sqlite_err)?;
            for row in rows {
                let (uid, pid, kind_s, key, meta_s, revoked_i, exp_opt) =
                    row.map_err(sqlite_err)?;
                let Some(kind) = EstateNodeKind::parse(&kind_s) else {
                    continue;
                };
                let allowed_case_ids = if kind == EstateNodeKind::EpisodicMechanism {
                    serde_json::from_str::<Value>(&meta_s)
                        .ok()
                        .and_then(|v| HotEstateTopology::parse_allowed_case_ids_from_meta(&v))
                } else {
                    None
                };
                uid_info.insert(uid, (kind, key.clone()));
                hot.apply_node_sync(
                    &pid,
                    &HotNodeSync {
                        node_uid: uid,
                        kind,
                        canonical_key: key,
                        revoked: revoked_i != 0,
                        expires_at_ms: exp_opt.map(|v| v.max(0) as u64),
                        allowed_case_ids,
                    },
                    0,
                );
            }
        }

        {
            let mut stmt = conn
                .prepare(
                    "SELECT DISTINCT program_id FROM estate_node_sources WHERE source_case_id != ?1",
                )
                .map_err(sqlite_err)?;
            let rows = stmt
                .query_map(params![SOURCE_CASE_RAW], |r| r.get::<_, String>(0))
                .map_err(sqlite_err)?;
            for r in rows {
                let pid = r.map_err(sqlite_err)?;
                let psym = hot.arena.intern(&pid);
                hot.programs_with_case_sources.insert(psym);
            }
        }

        let mut edge_cases: HashMap<(String, i64, i64, EstateEdgeKind), Vec<String>> =
            HashMap::new();
        {
            let mut stmt = conn
                .prepare(
                    "SELECT program_id, src_uid, dst_uid, kind, source_case_id
                     FROM estate_edge_sources
                     WHERE active = 1 AND SUBSTR(source_case_id, 1, 2) != '__'
                     GROUP BY program_id, src_uid, dst_uid, kind, source_case_id
                     ORDER BY program_id, src_uid, dst_uid, kind, source_case_id ASC",
                )
                .map_err(sqlite_err)?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                    ))
                })
                .map_err(sqlite_err)?;
            for row in rows {
                let (pid, su, du, ks, cid) = row.map_err(sqlite_err)?;
                if let Some(ek) = EstateEdgeKind::parse(&ks) {
                    edge_cases.entry((pid, su, du, ek)).or_default().push(cid);
                }
            }
        }

        {
            let mut stmt = conn
                .prepare(
                    "SELECT program_id, src_uid, dst_uid, kind, active, provenance_case_id, updated_at_ms
                     FROM estate_edges",
                )
                .map_err(sqlite_err)?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, Option<String>>(5)?,
                        row.get::<_, i64>(6)?,
                    ))
                })
                .map_err(sqlite_err)?;
            for row in rows {
                let (pid, src_uid, dst_uid, kind_s, active_i, prov, updated_at) =
                    row.map_err(sqlite_err)?;
                let Some(kind) = EstateEdgeKind::parse(&kind_s) else {
                    continue;
                };
                let (Some((src_kind, src_key)), Some((dst_kind, dst_key))) =
                    (uid_info.get(&src_uid), uid_info.get(&dst_uid))
                else {
                    continue;
                };
                let active_case_ids = edge_cases
                    .remove(&(pid.clone(), src_uid, dst_uid, kind))
                    .unwrap_or_else(|| prov.into_iter().filter(|s| !s.is_empty()).collect());
                hot.apply_edge_sync(
                    &pid,
                    &HotEdgeSync {
                        src_uid,
                        src_kind: *src_kind,
                        src_key: src_key.clone(),
                        dst_uid,
                        dst_kind: *dst_kind,
                        dst_key: dst_key.clone(),
                        kind,
                        active: active_i != 0,
                        active_case_ids,
                        updated_at_ms: updated_at.max(0) as u64,
                    },
                    0,
                );
            }
        }

        {
            let mut stmt = conn
                .prepare("SELECT program_id, case_id, last_revision FROM estate_case_watermarks")
                .map_err(sqlite_err)?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                    ))
                })
                .map_err(sqlite_err)?;
            for row in rows {
                let (pid, cid, rev) = row.map_err(sqlite_err)?;
                let psym = hot.arena.intern(&pid);
                let csym = hot.arena.intern(&cid);
                hot.watermarks.insert((psym, csym), rev.max(0) as u64);
            }
        }
        Ok(hot)
    }

    fn resolve_or_insert_node_shell_in_tx(
        tx: &Transaction<'_>,
        pid: &str,
        kind: EstateNodeKind,
        ckey: &str,
        ts: u64,
        uid_cache: &mut HashMap<(EstateNodeKind, String), i64>,
        uid_to_meta: &mut HashMap<i64, (EstateNodeKind, String)>,
    ) -> Result<i64> {
        let lookup = (kind, ckey.to_string());
        if let Some(&uid) = uid_cache.get(&lookup) {
            uid_to_meta
                .entry(uid)
                .or_insert_with(|| (kind, ckey.to_string()));
            return Ok(uid);
        }
        let mut stmt = tx
            .prepare_cached(
                "INSERT INTO estate_nodes (program_id, kind, canonical_key, label, summary, metadata_json, revoked, expires_at_ms, updated_at_ms)
                 VALUES (?1, ?2, ?3, ?3, '', '{}', 0, NULL, ?4)
                 ON CONFLICT(program_id, kind, canonical_key) DO UPDATE SET
                     updated_at_ms = MAX(estate_nodes.updated_at_ms, excluded.updated_at_ms)
                 RETURNING node_uid",
            )
            .map_err(sqlite_err)?;
        let uid: i64 = stmt
            .query_row(params![pid, kind.as_str(), ckey, ts as i64], |r| r.get(0))
            .map_err(sqlite_err)?;
        uid_cache.insert(lookup, uid);
        uid_to_meta.insert(uid, (kind, ckey.to_string()));
        Ok(uid)
    }

    fn recompute_node_aggregate_in_tx(
        tx: &Transaction<'_>,
        pid: &str,
        node_uid: i64,
        kind: EstateNodeKind,
        canonical_key: &str,
        fallback_ts: u64,
    ) -> Result<HotNodeSync> {
        let active_sources: Vec<ActiveNodeSourceRow> = {
            let mut stmt = tx
                .prepare_cached(
                    "SELECT source_case_id, source_object_key, priority_tier, expires_at_ms,
                            label, summary, metadata_json, updated_at_ms
                     FROM estate_node_sources
                     WHERE program_id = ?1 AND node_uid = ?2 AND active = 1
                     ORDER BY priority_tier DESC, source_case_id ASC, source_object_key ASC",
                )
                .map_err(sqlite_err)?;
            let rows = stmt
                .query_map(params![pid, node_uid], |r| {
                    Ok(ActiveNodeSourceRow {
                        source_case_id: r.get(0)?,
                        source_object_key: r.get(1)?,
                        priority_tier: r.get::<_, i64>(2)?.clamp(0, 255) as u8,
                        expires_at_ms: r.get::<_, Option<i64>>(3)?.map(|v| v.max(0) as u64),
                        label: r.get(4)?,
                        summary: r.get(5)?,
                        metadata_json: r.get(6)?,
                        updated_at_ms: r.get::<_, i64>(7)?.max(0) as u64,
                    })
                })
                .map_err(sqlite_err)?;
            rows.collect::<std::result::Result<Vec<_>, _>>()
                .map_err(sqlite_err)?
        };

        let synth = synthesize_canonical_node(kind, canonical_key, &active_sources, fallback_ts);

        {
            let mut stmt_upd = tx
                .prepare_cached(
                    "UPDATE estate_nodes
                     SET label = ?1,
                         summary = ?2,
                         metadata_json = ?3,
                         revoked = ?4,
                         expires_at_ms = ?5,
                         updated_at_ms = ?6
                     WHERE program_id = ?7 AND node_uid = ?8",
                )
                .map_err(sqlite_err)?;
            stmt_upd
                .execute(params![
                    synth.label,
                    synth.summary,
                    synth.metadata_json,
                    i64::from(synth.revoked),
                    synth.expires_at_ms.map(|v| v as i64),
                    synth.updated_at_ms as i64,
                    pid,
                    node_uid,
                ])
                .map_err(sqlite_err)?;
        }

        {
            let mut stmt_fts_del = tx
                .prepare_cached("DELETE FROM estate_fts WHERE rowid = ?1")
                .map_err(sqlite_err)?;
            stmt_fts_del
                .execute(params![node_uid])
                .map_err(sqlite_err)?;
            if !synth.revoked {
                let mut stmt_fts_ins = tx
                    .prepare_cached(
                        "INSERT INTO estate_fts (rowid, program_id, node_uid, kind, canonical_key, label, summary)
                         VALUES (?1, ?2, ?1, ?3, ?4, ?5, ?6)",
                    )
                    .map_err(sqlite_err)?;
                stmt_fts_ins
                    .execute(params![
                        node_uid,
                        pid,
                        kind.as_str(),
                        canonical_key,
                        synth.label,
                        synth.summary,
                    ])
                    .map_err(sqlite_err)?;
            }
        }

        Ok(HotNodeSync {
            node_uid,
            kind,
            canonical_key: canonical_key.to_string(),
            revoked: synth.revoked,
            expires_at_ms: synth.expires_at_ms,
            allowed_case_ids: synth.allowed_case_ids,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn recompute_edge_aggregate_in_tx(
        tx: &Transaction<'_>,
        pid: &str,
        src_uid: i64,
        src_kind: EstateNodeKind,
        src_key: &str,
        dst_uid: i64,
        dst_kind: EstateNodeKind,
        dst_key: &str,
        kind: EstateEdgeKind,
        fallback_ts: u64,
    ) -> Result<HotEdgeSync> {
        let active_rows: Vec<(String, u64)> = {
            let mut stmt = tx
                .prepare_cached(
                    "SELECT source_case_id, MAX(updated_at_ms)
                     FROM estate_edge_sources
                     WHERE program_id = ?1 AND src_uid = ?2 AND dst_uid = ?3 AND kind = ?4 AND active = 1
                     GROUP BY source_case_id
                     ORDER BY source_case_id ASC",
                )
                .map_err(sqlite_err)?;
            let rows = stmt
                .query_map(params![pid, src_uid, dst_uid, kind.as_str()], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?.max(0) as u64))
                })
                .map_err(sqlite_err)?;
            rows.collect::<std::result::Result<Vec<_>, _>>()
                .map_err(sqlite_err)?
        };

        let active = !active_rows.is_empty();
        let updated_at_ms = active_rows
            .iter()
            .map(|(_, ts)| *ts)
            .max()
            .unwrap_or(fallback_ts);
        let active_case_ids: Vec<String> = active_rows
            .into_iter()
            .map(|(cid, _)| cid)
            .filter(|cid| !cid.starts_with("__"))
            .collect();
        let primary_prov = active_case_ids.first().map(String::as_str);

        {
            let mut stmt_edge = tx
                .prepare_cached(
                    "INSERT INTO estate_edges (program_id, src_uid, dst_uid, kind, active, provenance_case_id, updated_at_ms)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                     ON CONFLICT(program_id, src_uid, dst_uid, kind) DO UPDATE SET
                         active = excluded.active,
                         provenance_case_id = excluded.provenance_case_id,
                         updated_at_ms = excluded.updated_at_ms",
                )
                .map_err(sqlite_err)?;
            stmt_edge
                .execute(params![
                    pid,
                    src_uid,
                    dst_uid,
                    kind.as_str(),
                    i64::from(active),
                    primary_prov,
                    updated_at_ms as i64,
                ])
                .map_err(sqlite_err)?;
        }

        Ok(HotEdgeSync {
            src_uid,
            src_kind,
            src_key: src_key.to_string(),
            dst_uid,
            dst_kind,
            dst_key: dst_key.to_string(),
            kind,
            active,
            active_case_ids,
            updated_at_ms,
        })
    }

    fn commit_projection_plans(
        &self,
        program_id: &str,
        plans: &[EstateProjectionPlan],
        watermark: Option<(&str, u64, u64)>,
    ) -> Result<usize> {
        let pid = validate_estate_program_id(program_id)?;

        // Pre-seed `(kind, canonical_key) -> node_uid` from hot topology before acquiring `conn`
        // so unchanged nodes in `FullCaseReconcile` (`I.5`) resolve in O(1) without touching SQLite.
        let (mut uid_cache, mut uid_to_meta) = {
            let hot = self.hot.read().unwrap_or_else(|e| e.into_inner());
            let mut cache = HashMap::new();
            let mut meta = HashMap::new();
            if let Some(psym) = hot.arena.lookup(pid)
                && let Some(pnodes) = hot.program_nodes.get(&psym)
            {
                cache.reserve(pnodes.len());
                meta.reserve(pnodes.len());
                for &idx in pnodes {
                    let nw = &hot.graph[idx];
                    let key_s = hot.arena.resolve(nw.key_sym).to_string();
                    cache.insert((nw.kind, key_s.clone()), nw.node_uid);
                    meta.insert(nw.node_uid, (nw.kind, key_s));
                }
            }
            (cache, meta)
        };

        let fallback_ts = watermark
            .map(|(_, _, ts)| ts)
            .unwrap_or_else(crate::unix_millis);

        let (commit_seq, node_syncs, edge_syncs, has_non_raw_source) = {
            let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
            let tx = conn.unchecked_transaction().map_err(sqlite_err)?;

            let mut affected_node_uids: BTreeSet<i64> = BTreeSet::new();
            let mut affected_edges: BTreeSet<(i64, i64, EstateEdgeKind)> = BTreeSet::new();
            let mut has_non_raw = false;

            for plan in plans {
                let scid = plan.source_case_id.as_str();
                if scid != SOURCE_CASE_RAW {
                    has_non_raw = true;
                }

                match plan.mode {
                    EstateProjectionMode::FullCaseReconcile => {
                        // Delta-only `FullCaseReconcile` (`I.5`): load existing case source snapshots
                        // once via indexed query and write ONLY changed / newly-deactivated rows.
                        let mut existing_nodes: HashMap<(i64, String), ExistingCaseNodeSourceSnap> =
                            HashMap::new();
                        {
                            let mut stmt = tx
                                .prepare_cached(
                                    "SELECT s.node_uid, n.kind, n.canonical_key, s.source_object_key,
                                            s.priority_tier, s.active, s.expires_at_ms, s.revoked_reason,
                                            s.label, s.summary, s.metadata_json
                                     FROM estate_node_sources s
                                     JOIN estate_nodes n ON n.program_id = s.program_id AND n.node_uid = s.node_uid
                                     WHERE s.program_id = ?1 AND s.source_case_id = ?2",
                                )
                                .map_err(sqlite_err)?;
                            let rows = stmt
                                .query_map(params![pid, scid], |r| {
                                    Ok((
                                        r.get::<_, i64>(0)?,
                                        r.get::<_, String>(1)?,
                                        r.get::<_, String>(2)?,
                                        r.get::<_, String>(3)?,
                                        r.get::<_, i64>(4)?,
                                        r.get::<_, i64>(5)?,
                                        r.get::<_, Option<i64>>(6)?,
                                        r.get::<_, Option<String>>(7)?,
                                        r.get::<_, String>(8)?,
                                        r.get::<_, String>(9)?,
                                        r.get::<_, String>(10)?,
                                    ))
                                })
                                .map_err(sqlite_err)?;
                            for r in rows {
                                let (
                                    uid,
                                    kind_s,
                                    ckey,
                                    obj_key,
                                    tier,
                                    act,
                                    exp,
                                    rev_reason,
                                    lbl,
                                    sum,
                                    meta_s,
                                ) = r.map_err(sqlite_err)?;
                                if let Some(k) = EstateNodeKind::parse(&kind_s) {
                                    uid_cache.entry((k, ckey.clone())).or_insert(uid);
                                    uid_to_meta.entry(uid).or_insert((k, ckey));
                                }
                                existing_nodes.insert(
                                    (uid, obj_key),
                                    ExistingCaseNodeSourceSnap {
                                        priority_tier: tier.clamp(0, 255) as u8,
                                        active: act != 0,
                                        expires_at_ms: exp.map(|v| v.max(0) as u64),
                                        revoked_reason: rev_reason,
                                        label: lbl,
                                        summary: sum,
                                        metadata_json: meta_s,
                                    },
                                );
                            }
                        }

                        let mut existing_edges: HashMap<(i64, i64, EstateEdgeKind, String), bool> =
                            HashMap::new();
                        {
                            let mut stmt = tx
                                .prepare_cached(
                                    "SELECT src_uid, dst_uid, kind, source_object_key, active
                                     FROM estate_edge_sources
                                     WHERE program_id = ?1 AND source_case_id = ?2",
                                )
                                .map_err(sqlite_err)?;
                            let rows = stmt
                                .query_map(params![pid, scid], |r| {
                                    Ok((
                                        r.get::<_, i64>(0)?,
                                        r.get::<_, i64>(1)?,
                                        r.get::<_, String>(2)?,
                                        r.get::<_, String>(3)?,
                                        r.get::<_, i64>(4)?,
                                    ))
                                })
                                .map_err(sqlite_err)?;
                            for r in rows {
                                let (su, du, ks, obj_key, act) = r.map_err(sqlite_err)?;
                                if let Some(ek) = EstateEdgeKind::parse(&ks) {
                                    existing_edges.insert((su, du, ek, obj_key), act != 0);
                                }
                            }
                        }

                        {
                            let mut stmt_ns = tx
                                .prepare_cached(
                                    "INSERT INTO estate_node_sources (
                                         program_id, node_uid, source_case_id, source_object_key,
                                         priority_tier, active, expires_at_ms, revoked_reason,
                                         label, summary, metadata_json, updated_at_ms
                                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                                     ON CONFLICT(program_id, node_uid, source_case_id, source_object_key) DO UPDATE SET
                                         priority_tier = excluded.priority_tier,
                                         active = excluded.active,
                                         expires_at_ms = excluded.expires_at_ms,
                                         revoked_reason = excluded.revoked_reason,
                                         label = excluded.label,
                                         summary = excluded.summary,
                                         metadata_json = excluded.metadata_json,
                                         updated_at_ms = excluded.updated_at_ms",
                                )
                                .map_err(sqlite_err)?;

                            for em in &plan.node_sources {
                                let ckey = em.canonical_key.trim();
                                if ckey.is_empty() {
                                    continue;
                                }
                                let uid = Self::resolve_or_insert_node_shell_in_tx(
                                    &tx,
                                    pid,
                                    em.kind,
                                    ckey,
                                    em.updated_at_ms,
                                    &mut uid_cache,
                                    &mut uid_to_meta,
                                )?;
                                let meta_json = serde_json::to_string(&em.metadata)
                                    .unwrap_or_else(|_| "{}".into());
                                let candidate = ExistingCaseNodeSourceSnap {
                                    priority_tier: em.priority_tier,
                                    active: em.active,
                                    expires_at_ms: em.expires_at_ms,
                                    revoked_reason: em.revoked_reason.clone(),
                                    label: em.label.clone(),
                                    summary: em.summary.clone(),
                                    metadata_json: meta_json.clone(),
                                };
                                if existing_nodes
                                    .remove(&(uid, em.source_object_key.clone()))
                                    .as_ref()
                                    == Some(&candidate)
                                {
                                    continue;
                                }
                                stmt_ns
                                    .execute(params![
                                        pid,
                                        uid,
                                        scid,
                                        em.source_object_key,
                                        i64::from(em.priority_tier),
                                        i64::from(em.active),
                                        em.expires_at_ms.map(|v| v as i64),
                                        em.revoked_reason.as_deref(),
                                        em.label,
                                        em.summary,
                                        meta_json,
                                        em.updated_at_ms as i64,
                                    ])
                                    .map_err(sqlite_err)?;
                                affected_node_uids.insert(uid);
                            }
                        }

                        // Deactivate any historical node sources for this Case omitted from final `CaseState`.
                        if !existing_nodes.is_empty() {
                            let mut stmt_deact_n = tx
                                .prepare_cached(
                                    "UPDATE estate_node_sources
                                     SET active = 0, updated_at_ms = ?5
                                     WHERE program_id = ?1 AND node_uid = ?2 AND source_case_id = ?3 AND source_object_key = ?4",
                                )
                                .map_err(sqlite_err)?;
                            for ((old_uid, old_obj), old_snap) in existing_nodes {
                                if old_snap.active {
                                    stmt_deact_n
                                        .execute(params![
                                            pid,
                                            old_uid,
                                            scid,
                                            old_obj,
                                            fallback_ts as i64
                                        ])
                                        .map_err(sqlite_err)?;
                                    affected_node_uids.insert(old_uid);
                                }
                            }
                        }

                        {
                            let mut stmt_es = tx
                                .prepare_cached(
                                    "INSERT INTO estate_edge_sources (
                                         program_id, src_uid, dst_uid, kind,
                                         source_case_id, source_object_key, active, updated_at_ms
                                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                                     ON CONFLICT(program_id, src_uid, dst_uid, kind, source_case_id, source_object_key) DO UPDATE SET
                                         active = excluded.active,
                                         updated_at_ms = excluded.updated_at_ms",
                                )
                                .map_err(sqlite_err)?;

                            for es in &plan.edge_sources {
                                let sk = es.src_key.trim();
                                let dk = es.dst_key.trim();
                                if sk.is_empty()
                                    || dk.is_empty()
                                    || (es.src_kind == es.dst_kind && sk == dk)
                                {
                                    continue;
                                }
                                let src_uid = Self::resolve_or_insert_node_shell_in_tx(
                                    &tx,
                                    pid,
                                    es.src_kind,
                                    sk,
                                    es.updated_at_ms,
                                    &mut uid_cache,
                                    &mut uid_to_meta,
                                )?;
                                let dst_uid = Self::resolve_or_insert_node_shell_in_tx(
                                    &tx,
                                    pid,
                                    es.dst_kind,
                                    dk,
                                    es.updated_at_ms,
                                    &mut uid_cache,
                                    &mut uid_to_meta,
                                )?;
                                if src_uid == dst_uid {
                                    continue;
                                }
                                if existing_edges.remove(&(
                                    src_uid,
                                    dst_uid,
                                    es.kind,
                                    es.source_object_key.clone(),
                                )) == Some(es.active)
                                {
                                    continue;
                                }
                                stmt_es
                                    .execute(params![
                                        pid,
                                        src_uid,
                                        dst_uid,
                                        es.kind.as_str(),
                                        scid,
                                        es.source_object_key,
                                        i64::from(es.active),
                                        es.updated_at_ms as i64,
                                    ])
                                    .map_err(sqlite_err)?;
                                affected_edges.insert((src_uid, dst_uid, es.kind));
                            }
                        }

                        // Cascading edge deactivation for omitted source objects (`I.1`).
                        if !existing_edges.is_empty() {
                            let mut stmt_deact_e = tx
                                .prepare_cached(
                                    "UPDATE estate_edge_sources
                                     SET active = 0, updated_at_ms = ?7
                                     WHERE program_id = ?1 AND src_uid = ?2 AND dst_uid = ?3
                                       AND kind = ?4 AND source_case_id = ?5 AND source_object_key = ?6",
                                )
                                .map_err(sqlite_err)?;
                            for ((su, du, ek, old_obj), was_active) in existing_edges {
                                if was_active {
                                    stmt_deact_e
                                        .execute(params![
                                            pid,
                                            su,
                                            du,
                                            ek.as_str(),
                                            scid,
                                            old_obj,
                                            fallback_ts as i64
                                        ])
                                        .map_err(sqlite_err)?;
                                    affected_edges.insert((su, du, ek));
                                }
                            }
                        }
                    }

                    EstateProjectionMode::Delta | EstateProjectionMode::AdditiveSourceUpsert => {
                        // 1. Cascading deactivation of prior node AND edge source rows for every
                        //    revoked or replaced `source_object_key` (`I.1`).
                        if !plan.revoked_or_replaced_objects.is_empty() {
                            let mut stmt_find_n = tx
                                .prepare_cached(
                                    "SELECT s.node_uid, n.kind, n.canonical_key
                                     FROM estate_node_sources s
                                     JOIN estate_nodes n ON n.program_id = s.program_id AND n.node_uid = s.node_uid
                                     WHERE s.program_id = ?1 AND s.source_case_id = ?2 AND s.source_object_key = ?3",
                                )
                                .map_err(sqlite_err)?;
                            let mut stmt_deact_n = tx
                                .prepare_cached(
                                    "UPDATE estate_node_sources
                                     SET active = 0,
                                         revoked_reason = COALESCE(?4, revoked_reason),
                                         updated_at_ms = ?5
                                     WHERE program_id = ?1 AND source_case_id = ?2 AND source_object_key = ?3",
                                )
                                .map_err(sqlite_err)?;
                            let mut stmt_find_e = tx
                                .prepare_cached(
                                    "SELECT src_uid, dst_uid, kind
                                     FROM estate_edge_sources
                                     WHERE program_id = ?1 AND source_case_id = ?2 AND source_object_key = ?3",
                                )
                                .map_err(sqlite_err)?;
                            let mut stmt_deact_e = tx
                                .prepare_cached(
                                    "UPDATE estate_edge_sources
                                     SET active = 0, updated_at_ms = ?4
                                     WHERE program_id = ?1 AND source_case_id = ?2 AND source_object_key = ?3",
                                )
                                .map_err(sqlite_err)?;

                            for (obj_key, reason_opt) in &plan.revoked_or_replaced_objects {
                                let n_rows = stmt_find_n
                                    .query_map(params![pid, scid, obj_key], |r| {
                                        Ok((
                                            r.get::<_, i64>(0)?,
                                            r.get::<_, String>(1)?,
                                            r.get::<_, String>(2)?,
                                        ))
                                    })
                                    .map_err(sqlite_err)?;
                                let mut had_n = false;
                                for nr in n_rows {
                                    let (uid, ks, ck) = nr.map_err(sqlite_err)?;
                                    if let Some(k) = EstateNodeKind::parse(&ks) {
                                        uid_to_meta.entry(uid).or_insert((k, ck));
                                    }
                                    affected_node_uids.insert(uid);
                                    had_n = true;
                                }
                                if had_n {
                                    stmt_deact_n
                                        .execute(params![
                                            pid,
                                            scid,
                                            obj_key,
                                            reason_opt.as_deref(),
                                            fallback_ts as i64
                                        ])
                                        .map_err(sqlite_err)?;
                                }

                                let e_rows = stmt_find_e
                                    .query_map(params![pid, scid, obj_key], |r| {
                                        Ok((
                                            r.get::<_, i64>(0)?,
                                            r.get::<_, i64>(1)?,
                                            r.get::<_, String>(2)?,
                                        ))
                                    })
                                    .map_err(sqlite_err)?;
                                let mut had_e = false;
                                for er in e_rows {
                                    let (su, du, ks) = er.map_err(sqlite_err)?;
                                    if let Some(ek) = EstateEdgeKind::parse(&ks) {
                                        affected_edges.insert((su, du, ek));
                                        had_e = true;
                                    }
                                }
                                if had_e {
                                    stmt_deact_e
                                        .execute(params![pid, scid, obj_key, fallback_ts as i64])
                                        .map_err(sqlite_err)?;
                                }
                            }
                        }

                        // 2. Upsert emitted node sources.
                        let mut batch_node_uids: HashSet<i64> = HashSet::new();
                        {
                            let mut stmt_ns = tx
                                .prepare_cached(
                                    "INSERT INTO estate_node_sources (
                                         program_id, node_uid, source_case_id, source_object_key,
                                         priority_tier, active, expires_at_ms, revoked_reason,
                                         label, summary, metadata_json, updated_at_ms
                                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                                     ON CONFLICT(program_id, node_uid, source_case_id, source_object_key) DO UPDATE SET
                                         priority_tier = excluded.priority_tier,
                                         active = excluded.active,
                                         expires_at_ms = excluded.expires_at_ms,
                                         revoked_reason = excluded.revoked_reason,
                                         label = excluded.label,
                                         summary = excluded.summary,
                                         metadata_json = excluded.metadata_json,
                                         updated_at_ms = excluded.updated_at_ms",
                                )
                                .map_err(sqlite_err)?;

                            for em in &plan.node_sources {
                                let ckey = em.canonical_key.trim();
                                if ckey.is_empty() {
                                    continue;
                                }
                                let uid = Self::resolve_or_insert_node_shell_in_tx(
                                    &tx,
                                    pid,
                                    em.kind,
                                    ckey,
                                    em.updated_at_ms,
                                    &mut uid_cache,
                                    &mut uid_to_meta,
                                )?;
                                let meta_json = serde_json::to_string(&em.metadata)
                                    .unwrap_or_else(|_| "{}".into());
                                stmt_ns
                                    .execute(params![
                                        pid,
                                        uid,
                                        scid,
                                        em.source_object_key,
                                        i64::from(em.priority_tier),
                                        i64::from(em.active),
                                        em.expires_at_ms.map(|v| v as i64),
                                        em.revoked_reason.as_deref(),
                                        em.label,
                                        em.summary,
                                        meta_json,
                                        em.updated_at_ms as i64,
                                    ])
                                    .map_err(sqlite_err)?;
                                batch_node_uids.insert(uid);
                                affected_node_uids.insert(uid);
                            }
                        }

                        // 3. Upsert emitted edge sources (auto-stubbing any unreferenced endpoint vertex).
                        {
                            let mut stmt_es = tx
                                .prepare_cached(
                                    "INSERT INTO estate_edge_sources (
                                         program_id, src_uid, dst_uid, kind,
                                         source_case_id, source_object_key, active, updated_at_ms
                                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                                     ON CONFLICT(program_id, src_uid, dst_uid, kind, source_case_id, source_object_key) DO UPDATE SET
                                         active = excluded.active,
                                         updated_at_ms = excluded.updated_at_ms",
                                )
                                .map_err(sqlite_err)?;
                            let mut stmt_stub_ns = tx
                                .prepare_cached(
                                    "INSERT OR IGNORE INTO estate_node_sources (
                                         program_id, node_uid, source_case_id, source_object_key,
                                         priority_tier, active, expires_at_ms, revoked_reason,
                                         label, summary, metadata_json, updated_at_ms
                                     ) VALUES (?1, ?2, ?3, ?4, 0, 1, NULL, NULL, ?5, '', '{}', ?6)",
                                )
                                .map_err(sqlite_err)?;

                            for es in &plan.edge_sources {
                                let sk = es.src_key.trim();
                                let dk = es.dst_key.trim();
                                if sk.is_empty()
                                    || dk.is_empty()
                                    || (es.src_kind == es.dst_kind && sk == dk)
                                {
                                    continue;
                                }
                                let src_existed =
                                    uid_cache.contains_key(&(es.src_kind, sk.to_string()));
                                let src_uid = Self::resolve_or_insert_node_shell_in_tx(
                                    &tx,
                                    pid,
                                    es.src_kind,
                                    sk,
                                    es.updated_at_ms,
                                    &mut uid_cache,
                                    &mut uid_to_meta,
                                )?;
                                if !src_existed && !batch_node_uids.contains(&src_uid) {
                                    stmt_stub_ns
                                        .execute(params![
                                            pid,
                                            src_uid,
                                            scid,
                                            es.source_object_key,
                                            sk,
                                            es.updated_at_ms as i64,
                                        ])
                                        .map_err(sqlite_err)?;
                                    affected_node_uids.insert(src_uid);
                                }

                                let dst_existed =
                                    uid_cache.contains_key(&(es.dst_kind, dk.to_string()));
                                let dst_uid = Self::resolve_or_insert_node_shell_in_tx(
                                    &tx,
                                    pid,
                                    es.dst_kind,
                                    dk,
                                    es.updated_at_ms,
                                    &mut uid_cache,
                                    &mut uid_to_meta,
                                )?;
                                if !dst_existed && !batch_node_uids.contains(&dst_uid) {
                                    stmt_stub_ns
                                        .execute(params![
                                            pid,
                                            dst_uid,
                                            scid,
                                            es.source_object_key,
                                            dk,
                                            es.updated_at_ms as i64,
                                        ])
                                        .map_err(sqlite_err)?;
                                    affected_node_uids.insert(dst_uid);
                                }

                                if src_uid == dst_uid {
                                    continue;
                                }
                                stmt_es
                                    .execute(params![
                                        pid,
                                        src_uid,
                                        dst_uid,
                                        es.kind.as_str(),
                                        scid,
                                        es.source_object_key,
                                        i64::from(es.active),
                                        es.updated_at_ms as i64,
                                    ])
                                    .map_err(sqlite_err)?;
                                affected_edges.insert((src_uid, dst_uid, es.kind));
                            }
                        }
                    }
                }
            }

            // Ensure `uid_to_meta` covers any affected edge endpoints not already cached.
            for &(su, du, _) in &affected_edges {
                for uid in [su, du] {
                    if let std::collections::hash_map::Entry::Vacant(v) = uid_to_meta.entry(uid)
                        && let Some((ks, ck)) = tx
                            .query_row(
                                "SELECT kind, canonical_key FROM estate_nodes WHERE program_id = ?1 AND node_uid = ?2",
                                params![pid, uid],
                                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
                            )
                            .optional()
                            .map_err(sqlite_err)?
                        && let Some(k) = EstateNodeKind::parse(&ks)
                    {
                        v.insert((k, ck));
                    }
                }
            }

            let mut node_syncs = Vec::with_capacity(affected_node_uids.len());
            for uid in affected_node_uids {
                if let Some((kind, ckey)) = uid_to_meta.get(&uid) {
                    node_syncs.push(Self::recompute_node_aggregate_in_tx(
                        &tx,
                        pid,
                        uid,
                        *kind,
                        ckey,
                        fallback_ts,
                    )?);
                }
            }

            let mut edge_syncs = Vec::with_capacity(affected_edges.len());
            for (su, du, ek) in affected_edges {
                if let (Some((sk, s_key)), Some((dk, d_key))) =
                    (uid_to_meta.get(&su), uid_to_meta.get(&du))
                {
                    edge_syncs.push(Self::recompute_edge_aggregate_in_tx(
                        &tx,
                        pid,
                        su,
                        *sk,
                        s_key,
                        du,
                        *dk,
                        d_key,
                        ek,
                        fallback_ts,
                    )?);
                }
            }

            if let Some((case_id, rev, now_ms)) = watermark {
                tx.execute(
                    "INSERT INTO estate_case_watermarks (program_id, case_id, last_revision, updated_at_ms)
                     VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(program_id, case_id) DO UPDATE SET
                         last_revision = MAX(estate_case_watermarks.last_revision, excluded.last_revision),
                         updated_at_ms = MAX(estate_case_watermarks.updated_at_ms, excluded.updated_at_ms)",
                    params![pid, case_id, rev as i64, now_ms as i64],
                )
                .map_err(sqlite_err)?;
            }

            // Assign monotonic `commit_seq` INSIDE `conn` lock immediately prior to `tx.commit()` (`I.4`),
            // then release `conn` before acquiring `self.hot.write()`!
            let seq = self.next_commit_seq.fetch_add(1, Ordering::SeqCst);
            tx.commit().map_err(sqlite_err)?;
            let _ = tighten_wal_sidecar_permissions(&self.db_path);
            (seq, node_syncs, edge_syncs, has_non_raw)
        };

        let total_changes = node_syncs.len() + edge_syncs.len();
        {
            let mut hot = self.hot.write().unwrap_or_else(|e| e.into_inner());
            if has_non_raw_source {
                let psym = hot.arena.intern(pid);
                hot.programs_with_case_sources.insert(psym);
            }
            for ns in &node_syncs {
                hot.apply_node_sync(pid, ns, commit_seq);
            }
            for es in &edge_syncs {
                hot.apply_edge_sync(pid, es, commit_seq);
            }
            if let Some((case_id, rev, _)) = watermark {
                let psym = hot.arena.intern(pid);
                let csym = hot.arena.intern(case_id);
                let slot = hot.watermarks.entry((psym, csym)).or_insert(0);
                *slot = (*slot).max(rev);
            }
        }
        Ok(total_changes.max(usize::from(watermark.is_some())))
    }

    /// Single-pass `v2`-compliant bulk raw upsert when `program_id` has no mixed Case sources,
    /// avoiding 125k per-row readback `SELECT`s on synthetic scale benchmarks while keeping
    /// `estate_node_sources`, `estate_edge_sources`, and `estate_fts` 100% populated.
    fn bulk_upsert_raw_fast(
        &self,
        pid: &str,
        nodes: &[EstateNodeRecord],
        edges: &[EstateEdgeRecord],
    ) -> Result<usize> {
        let existing_known: HashSet<i64> = {
            let hot = self.hot.read().unwrap_or_else(|e| e.into_inner());
            hot.uid_to_idx.keys().copied().collect()
        };

        let (commit_seq, node_syncs, edge_syncs) = {
            let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
            let tx = conn.unchecked_transaction().map_err(sqlite_err)?;

            let mut node_syncs: Vec<HotNodeSync> = Vec::with_capacity(nodes.len());
            let mut batch_uids: HashMap<(EstateNodeKind, String), i64> =
                HashMap::with_capacity(nodes.len() * 2);

            {
                let mut stmt_node = tx
                    .prepare_cached(
                        "INSERT INTO estate_nodes (
                             program_id, kind, canonical_key, label, summary, metadata_json,
                             revoked, expires_at_ms, updated_at_ms
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, NULL, ?7)
                         ON CONFLICT(program_id, kind, canonical_key) DO UPDATE SET
                             label = excluded.label,
                             summary = excluded.summary,
                             metadata_json = excluded.metadata_json,
                             revoked = 0,
                             updated_at_ms = MAX(estate_nodes.updated_at_ms, excluded.updated_at_ms)
                         RETURNING node_uid",
                    )
                    .map_err(sqlite_err)?;
                let mut stmt_ns = tx
                    .prepare_cached(
                        "INSERT INTO estate_node_sources (
                             program_id, node_uid, source_case_id, source_object_key,
                             priority_tier, active, expires_at_ms, revoked_reason,
                             label, summary, metadata_json, updated_at_ms
                         ) VALUES (?1, ?2, ?3, 'raw', 0, 1, NULL, NULL, ?4, ?5, ?6, ?7)
                         ON CONFLICT(program_id, node_uid, source_case_id, source_object_key) DO UPDATE SET
                             active = 1,
                             label = excluded.label,
                             summary = excluded.summary,
                             metadata_json = excluded.metadata_json,
                             updated_at_ms = excluded.updated_at_ms",
                    )
                    .map_err(sqlite_err)?;
                let mut stmt_fts_del = tx
                    .prepare_cached("DELETE FROM estate_fts WHERE rowid = ?1")
                    .map_err(sqlite_err)?;
                let mut stmt_fts_ins = tx
                    .prepare_cached(
                        "INSERT INTO estate_fts (rowid, program_id, node_uid, kind, canonical_key, label, summary)
                         VALUES (?1, ?2, ?1, ?3, ?4, ?5, ?6)",
                    )
                    .map_err(sqlite_err)?;

                for n in nodes {
                    let ckey = n.canonical_key.trim();
                    if ckey.is_empty() {
                        continue;
                    }
                    let clean_label = if n.label.is_empty() {
                        ckey.to_string()
                    } else {
                        redact_secrets_in_text(&n.label)
                    };
                    let clean_summary = if n.summary.is_empty() {
                        String::new()
                    } else {
                        redact_secrets_in_text(&n.summary)
                    };
                    let clean_meta_val = redact_metadata_value(&n.metadata);
                    let meta_json =
                        serde_json::to_string(&clean_meta_val).unwrap_or_else(|_| "{}".into());

                    let uid: i64 = stmt_node
                        .query_row(
                            params![
                                pid,
                                n.kind.as_str(),
                                ckey,
                                clean_label,
                                clean_summary,
                                meta_json,
                                n.updated_at_ms as i64,
                            ],
                            |row| row.get(0),
                        )
                        .map_err(sqlite_err)?;

                    stmt_ns
                        .execute(params![
                            pid,
                            uid,
                            SOURCE_CASE_RAW,
                            clean_label,
                            clean_summary,
                            meta_json,
                            n.updated_at_ms as i64,
                        ])
                        .map_err(sqlite_err)?;

                    if existing_known.contains(&uid)
                        || batch_uids.contains_key(&(n.kind, ckey.to_string()))
                    {
                        stmt_fts_del.execute(params![uid]).map_err(sqlite_err)?;
                    }
                    stmt_fts_ins
                        .execute(params![
                            uid,
                            pid,
                            n.kind.as_str(),
                            ckey,
                            clean_label,
                            clean_summary,
                        ])
                        .map_err(sqlite_err)?;

                    let allowed_case_ids = if n.kind == EstateNodeKind::EpisodicMechanism {
                        HotEstateTopology::parse_allowed_case_ids_from_meta(&clean_meta_val)
                    } else {
                        None
                    };
                    batch_uids.insert((n.kind, ckey.to_string()), uid);
                    node_syncs.push(HotNodeSync {
                        node_uid: uid,
                        kind: n.kind,
                        canonical_key: ckey.to_string(),
                        revoked: false,
                        expires_at_ms: None,
                        allowed_case_ids,
                    });
                }
            }

            let mut edge_syncs: Vec<HotEdgeSync> = Vec::with_capacity(edges.len());
            {
                let mut resolve_uid = |kind: EstateNodeKind, key: &str, ts: u64| -> Result<i64> {
                    let k = key.trim();
                    if let Some(&uid) = batch_uids.get(&(kind, k.to_string())) {
                        return Ok(uid);
                    }
                    {
                        let hot = self.hot.read().unwrap_or_else(|e| e.into_inner());
                        if let (Some(psym), Some(ksym)) =
                            (hot.arena.lookup(pid), hot.arena.lookup(k))
                            && let Some(&idx) = hot.canonical_to_idx.get(&(psym, kind, ksym))
                        {
                            let uid = hot.graph[idx].node_uid;
                            batch_uids.insert((kind, k.to_string()), uid);
                            return Ok(uid);
                        }
                    }
                    let mut stmt_stub = tx
                            .prepare_cached(
                                "INSERT INTO estate_nodes (
                                     program_id, kind, canonical_key, label, summary, metadata_json,
                                     revoked, expires_at_ms, updated_at_ms
                                 ) VALUES (?1, ?2, ?3, ?3, '', '{}', 0, NULL, ?4)
                                 ON CONFLICT(program_id, kind, canonical_key) DO UPDATE SET
                                     updated_at_ms = MAX(estate_nodes.updated_at_ms, excluded.updated_at_ms)
                                 RETURNING node_uid",
                            )
                            .map_err(sqlite_err)?;
                    let uid: i64 = stmt_stub
                        .query_row(params![pid, kind.as_str(), k, ts as i64], |r| r.get(0))
                        .map_err(sqlite_err)?;
                    let mut stmt_stub_ns = tx
                        .prepare_cached(
                            "INSERT OR IGNORE INTO estate_node_sources (
                                     program_id, node_uid, source_case_id, source_object_key,
                                     priority_tier, active, expires_at_ms, revoked_reason,
                                     label, summary, metadata_json, updated_at_ms
                                 ) VALUES (?1, ?2, ?3, 'raw', 0, 1, NULL, NULL, ?4, '', '{}', ?5)",
                        )
                        .map_err(sqlite_err)?;
                    stmt_stub_ns
                        .execute(params![pid, uid, SOURCE_CASE_RAW, k, ts as i64])
                        .map_err(sqlite_err)?;
                    let mut stmt_fts_del = tx
                        .prepare_cached("DELETE FROM estate_fts WHERE rowid = ?1")
                        .map_err(sqlite_err)?;
                    let _ = stmt_fts_del.execute(params![uid]);
                    let mut stmt_fts_ins = tx
                            .prepare_cached(
                                "INSERT INTO estate_fts (rowid, program_id, node_uid, kind, canonical_key, label, summary)
                                 VALUES (?1, ?2, ?1, ?3, ?4, ?4, '')",
                            )
                            .map_err(sqlite_err)?;
                    stmt_fts_ins
                        .execute(params![uid, pid, kind.as_str(), k])
                        .map_err(sqlite_err)?;
                    batch_uids.insert((kind, k.to_string()), uid);
                    node_syncs.push(HotNodeSync {
                        node_uid: uid,
                        kind,
                        canonical_key: k.to_string(),
                        revoked: false,
                        expires_at_ms: None,
                        allowed_case_ids: None,
                    });
                    Ok(uid)
                };

                let mut stmt_edge = tx
                    .prepare_cached(
                        "INSERT INTO estate_edges (program_id, src_uid, dst_uid, kind, active, provenance_case_id, updated_at_ms)
                         VALUES (?1, ?2, ?3, ?4, 1, ?5, ?6)
                         ON CONFLICT(program_id, src_uid, dst_uid, kind) DO UPDATE SET
                             active = 1,
                             provenance_case_id = COALESCE(excluded.provenance_case_id, estate_edges.provenance_case_id),
                             updated_at_ms = MAX(estate_edges.updated_at_ms, excluded.updated_at_ms)",
                    )
                    .map_err(sqlite_err)?;
                let mut stmt_es = tx
                    .prepare_cached(
                        "INSERT INTO estate_edge_sources (
                             program_id, src_uid, dst_uid, kind, source_case_id, source_object_key, active, updated_at_ms
                         ) VALUES (?1, ?2, ?3, ?4, ?5, 'raw', 1, ?6)
                         ON CONFLICT(program_id, src_uid, dst_uid, kind, source_case_id, source_object_key) DO UPDATE SET
                             active = 1,
                             updated_at_ms = excluded.updated_at_ms",
                    )
                    .map_err(sqlite_err)?;

                for e in edges {
                    let sk = e.src_key.trim();
                    let dk = e.dst_key.trim();
                    if sk.is_empty() || dk.is_empty() || (e.src_kind == e.dst_kind && sk == dk) {
                        continue;
                    }
                    let src_uid = resolve_uid(e.src_kind, sk, e.updated_at_ms)?;
                    let dst_uid = resolve_uid(e.dst_kind, dk, e.updated_at_ms)?;
                    if src_uid == dst_uid {
                        continue;
                    }
                    let prov_clean = e
                        .provenance_case_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    let es_case = prov_clean.unwrap_or(SOURCE_CASE_RAW);
                    stmt_edge
                        .execute(params![
                            pid,
                            src_uid,
                            dst_uid,
                            e.kind.as_str(),
                            prov_clean,
                            e.updated_at_ms as i64,
                        ])
                        .map_err(sqlite_err)?;
                    stmt_es
                        .execute(params![
                            pid,
                            src_uid,
                            dst_uid,
                            e.kind.as_str(),
                            es_case,
                            e.updated_at_ms as i64,
                        ])
                        .map_err(sqlite_err)?;
                    edge_syncs.push(HotEdgeSync {
                        src_uid,
                        src_kind: e.src_kind,
                        src_key: sk.to_string(),
                        dst_uid,
                        dst_kind: e.dst_kind,
                        dst_key: dk.to_string(),
                        kind: e.kind,
                        active: true,
                        active_case_ids: prov_clean.map(str::to_string).into_iter().collect(),
                        updated_at_ms: e.updated_at_ms,
                    });
                }
            }

            let seq = self.next_commit_seq.fetch_add(1, Ordering::SeqCst);
            tx.commit().map_err(sqlite_err)?;
            let _ = tighten_wal_sidecar_permissions(&self.db_path);
            (seq, node_syncs, edge_syncs)
        };

        let total_changes = node_syncs.len() + edge_syncs.len();
        {
            let mut hot = self.hot.write().unwrap_or_else(|e| e.into_inner());
            for ns in &node_syncs {
                hot.apply_node_sync(pid, ns, commit_seq);
            }
            for es in &edge_syncs {
                hot.apply_edge_sync(pid, es, commit_seq);
            }
        }
        Ok(total_changes)
    }

    fn hydrate_nodes_map(
        &self,
        program_id: &str,
        uids: &[i64],
    ) -> Result<HashMap<i64, EstateNodeRecord>> {
        if uids.is_empty() {
            return Ok(HashMap::new());
        }
        let mut unique: Vec<i64> = uids.to_vec();
        unique.sort_unstable();
        unique.dedup();

        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut map = HashMap::with_capacity(unique.len());
        for chunk in unique.chunks(256) {
            let placeholders = (0..chunk.len())
                .map(|i| format!("?{}", i + 2))
                .collect::<Vec<_>>()
                .join(",");
            let sql = format!(
                "SELECT node_uid, program_id, kind, canonical_key, label, summary, metadata_json, updated_at_ms
                 FROM estate_nodes
                 WHERE program_id = ?1 AND revoked = 0 AND node_uid IN ({placeholders})"
            );
            let mut stmt = conn.prepare(&sql).map_err(sqlite_err)?;
            let mut bind_vals: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(chunk.len() + 1);
            bind_vals.push(&program_id);
            for id in chunk {
                bind_vals.push(id);
            }
            let rows = stmt
                .query_map(bind_vals.as_slice(), |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, String>(5)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, i64>(7)?,
                    ))
                })
                .map_err(sqlite_err)?;
            for row in rows {
                let (uid, pid, kind_s, ckey, label, summary, meta_s, ts) =
                    row.map_err(sqlite_err)?;
                let Some(kind) = EstateNodeKind::parse(&kind_s) else {
                    continue;
                };
                let metadata: Value = serde_json::from_str(&meta_s)
                    .unwrap_or_else(|_| Value::Object(Default::default()));
                map.insert(
                    uid,
                    EstateNodeRecord {
                        node_uid: uid,
                        program_id: pid,
                        kind,
                        canonical_key: ckey,
                        label,
                        summary,
                        metadata,
                        updated_at_ms: ts.max(0) as u64,
                    },
                );
            }
        }
        Ok(map)
    }
}

type PathStep = (NodeIndex<u32>, EdgeIndex<u32>);
type PartialPath = (Vec<NodeIndex<u32>>, Vec<EdgeIndex<u32>>);

fn forward_attack_neighbors(
    hot: &HotEstateTopology,
    u: NodeIndex<u32>,
    psym: u32,
    case_id: Option<&str>,
    now_ms: u64,
) -> Vec<PathStep> {
    let mut out = Vec::new();
    for e in hot.graph.edges_directed(u, Direction::Outgoing) {
        if hot.edge_visible(e.weight(), psym) && hot.node_visible(e.target(), psym, case_id, now_ms)
        {
            out.push((e.target(), e.id()));
        }
    }
    for e in hot.graph.edges_directed(u, Direction::Incoming) {
        if hot.edge_visible(e.weight(), psym)
            && matches!(
                e.weight().kind,
                EstateEdgeKind::SharesAuthBoundary | EstateEdgeKind::RunsTech
            )
            && hot.node_visible(e.source(), psym, case_id, now_ms)
        {
            out.push((e.source(), e.id()));
        }
    }
    out
}

fn backward_attack_neighbors(
    hot: &HotEstateTopology,
    v: NodeIndex<u32>,
    psym: u32,
    case_id: Option<&str>,
    now_ms: u64,
) -> Vec<PathStep> {
    let mut out = Vec::new();
    for e in hot.graph.edges_directed(v, Direction::Incoming) {
        if hot.edge_visible(e.weight(), psym) && hot.node_visible(e.source(), psym, case_id, now_ms)
        {
            out.push((e.source(), e.id()));
        }
    }
    for e in hot.graph.edges_directed(v, Direction::Outgoing) {
        if hot.edge_visible(e.weight(), psym)
            && matches!(
                e.weight().kind,
                EstateEdgeKind::SharesAuthBoundary | EstateEdgeKind::RunsTech
            )
            && hot.node_visible(e.target(), psym, case_id, now_ms)
        {
            out.push((e.target(), e.id()));
        }
    }
    out
}

fn expand_prefix_paths(
    cur: NodeIndex<u32>,
    preds: &HashMap<NodeIndex<u32>, Vec<PathStep>>,
    max_branches: usize,
) -> Vec<PartialPath> {
    let Some(parents) = preds.get(&cur) else {
        return vec![(vec![cur], Vec::new())];
    };
    if parents.is_empty() {
        return vec![(vec![cur], Vec::new())];
    }
    let mut results = Vec::new();
    for &(p_node, e_idx) in parents.iter().take(max_branches) {
        for (mut p_nodes, mut p_edges) in expand_prefix_paths(p_node, preds, max_branches) {
            if !p_nodes.contains(&cur) {
                p_nodes.push(cur);
                p_edges.push(e_idx);
                results.push((p_nodes, p_edges));
                if results.len() >= max_branches {
                    return results;
                }
            }
        }
    }
    results
}

fn expand_suffix_paths(
    cur: NodeIndex<u32>,
    succs: &HashMap<NodeIndex<u32>, Vec<PathStep>>,
    max_branches: usize,
) -> Vec<PartialPath> {
    let Some(children) = succs.get(&cur) else {
        return vec![(vec![cur], Vec::new())];
    };
    if children.is_empty() {
        return vec![(vec![cur], Vec::new())];
    }
    let mut results = Vec::new();
    for &(n_node, e_idx) in children.iter().take(max_branches) {
        for (s_nodes, s_edges) in expand_suffix_paths(n_node, succs, max_branches) {
            if !s_nodes.contains(&cur) {
                let mut nodes = Vec::with_capacity(1 + s_nodes.len());
                nodes.push(cur);
                nodes.extend(s_nodes);
                let mut edges = Vec::with_capacity(1 + s_edges.len());
                edges.push(e_idx);
                edges.extend(s_edges);
                results.push((nodes, edges));
                if results.len() >= max_branches {
                    return results;
                }
            }
        }
    }
    results
}

impl EstateGraphStore for EmbeddedEstateGraph {
    fn apply_case_delta(
        &self,
        program_id: &str,
        state: &CaseState,
        entries: &[LedgerEntry],
    ) -> Result<usize> {
        if state.policy.isolate_case_scope
            || crate::is_dedicated_isolated_program_prefix(program_id.trim())
        {
            return Ok(0);
        }
        let pid = validate_estate_program_id(program_id)?;
        let case_id = state.case_id.trim();
        ensure(valid_id(case_id), "estate graph requires a valid case_id")?;

        let prev_rev = self.case_projected_revision(pid, case_id)?;
        if state.revision <= prev_rev {
            return Ok(0);
        }
        let now_ms = entries
            .last()
            .map(|e| e.timestamp_ms)
            .unwrap_or_else(crate::unix_millis);
        let plan = if prev_rev == 0
            || entries.is_empty()
            || entries.first().is_some_and(|e| e.revision > prev_rev + 1)
        {
            project_case_state_plan(pid, state, now_ms)
        } else {
            project_case_delta_plan(pid, state, entries)
        };
        self.commit_projection_plans(pid, &[plan], Some((case_id, state.revision, now_ms)))
    }

    fn sync_case_state(&self, program_id: &str, state: &CaseState) -> Result<usize> {
        if state.policy.isolate_case_scope
            || crate::is_dedicated_isolated_program_prefix(program_id.trim())
        {
            return Ok(0);
        }
        let pid = validate_estate_program_id(program_id)?;
        let case_id = state.case_id.trim();
        ensure(valid_id(case_id), "estate graph requires a valid case_id")?;

        let prev_rev = self.case_projected_revision(pid, case_id)?;
        if state.revision <= prev_rev {
            return Ok(0);
        }
        let now_ms = crate::unix_millis();
        let plan = project_case_state_plan(pid, state, now_ms);
        self.commit_projection_plans(pid, &[plan], Some((case_id, state.revision, now_ms)))
    }

    fn import_legacy_program_and_palace(
        &self,
        program: &AssetProgram,
        palace: Option<&MindPalaceStore>,
        now_ms: u64,
    ) -> Result<usize> {
        if crate::is_dedicated_isolated_program_prefix(program.id.trim()) {
            return Ok(0);
        }
        let pid = validate_estate_program_id(&program.id)?;
        let palace_entries = match palace {
            Some(store) => store.entries()?,
            None => Vec::new(),
        };
        let plans = project_legacy_program_and_palace_plans(program, &palace_entries, now_ms);
        self.commit_projection_plans(pid, &plans, None)
    }

    fn query_neighborhood(
        &self,
        scope: &EstateScopeFilter,
        seed_keys: &[String],
        max_hops: usize,
        max_nodes: usize,
    ) -> Result<EstateSubgraphView> {
        let pid = scope.validated_program_id()?;
        let max_hops = max_hops.min(12);
        let max_nodes = if max_nodes == 0 {
            64
        } else {
            max_nodes.min(512)
        };
        let case_id = scope.current_case_id.as_deref();

        let (visited_uids, raw_edges) = {
            let hot = self.hot.read().unwrap_or_else(|e| e.into_inner());
            let Some(psym) = hot.arena.lookup(pid) else {
                return Ok(EstateSubgraphView {
                    prior_banner: ESTATE_PRIOR_BANNER.to_string(),
                    program_id: pid.to_string(),
                    nodes: Vec::new(),
                    edges: Vec::new(),
                });
            };

            let mut queue: VecDeque<(NodeIndex<u32>, usize)> = VecDeque::new();
            let mut visited_set: HashSet<NodeIndex<u32>> = HashSet::new();
            let mut visited_order: Vec<NodeIndex<u32>> = Vec::new();

            for sk in seed_keys {
                for idx in hot.match_query_nodes(psym, case_id, scope.now_ms, sk) {
                    if visited_order.len() >= max_nodes {
                        break;
                    }
                    if visited_set.insert(idx) {
                        visited_order.push(idx);
                        queue.push_back((idx, 0));
                    }
                }
            }

            while let Some((u, depth)) = queue.pop_front() {
                if depth >= max_hops || visited_order.len() >= max_nodes {
                    continue;
                }
                for dir in [Direction::Outgoing, Direction::Incoming] {
                    for e in hot.graph.edges_directed(u, dir) {
                        if !hot.edge_visible(e.weight(), psym) {
                            continue;
                        }
                        let nbr = match dir {
                            Direction::Outgoing => e.target(),
                            Direction::Incoming => e.source(),
                        };
                        if !hot.node_visible(nbr, psym, case_id, scope.now_ms) {
                            continue;
                        }
                        if visited_set.insert(nbr) {
                            visited_order.push(nbr);
                            queue.push_back((nbr, depth + 1));
                            if visited_order.len() >= max_nodes {
                                break;
                            }
                        }
                    }
                    if visited_order.len() >= max_nodes {
                        break;
                    }
                }
            }

            let uids: Vec<i64> = visited_order
                .iter()
                .map(|&idx| hot.graph[idx].node_uid)
                .collect();
            let mut edges_out = Vec::new();
            for &u in &visited_order {
                for e in hot.graph.edges_directed(u, Direction::Outgoing) {
                    if hot.edge_visible(e.weight(), psym) && visited_set.contains(&e.target()) {
                        let su = &hot.graph[u];
                        let du = &hot.graph[e.target()];
                        let (prov, provenance_case_ids) = hot.resolve_edge_provenance(e.weight());
                        edges_out.push(EstateEdgeRecord {
                            program_id: pid.to_string(),
                            src_uid: su.node_uid,
                            src_kind: su.kind,
                            src_key: hot.arena.resolve(su.key_sym).to_string(),
                            dst_uid: du.node_uid,
                            dst_kind: du.kind,
                            dst_key: hot.arena.resolve(du.key_sym).to_string(),
                            kind: e.weight().kind,
                            provenance_case_id: prov,
                            provenance_case_ids,
                            updated_at_ms: e.weight().updated_at_ms,
                        });
                    }
                }
            }
            (uids, edges_out)
        };

        let node_map = self.hydrate_nodes_map(pid, &visited_uids)?;
        let nodes = visited_uids
            .into_iter()
            .filter_map(|uid| node_map.get(&uid).cloned())
            .collect();
        Ok(EstateSubgraphView {
            prior_banner: ESTATE_PRIOR_BANNER.to_string(),
            program_id: pid.to_string(),
            nodes,
            edges: raw_edges,
        })
    }

    fn shortest_attack_paths(
        &self,
        scope: &EstateScopeFilter,
        from_query: &str,
        to_query: &str,
        max_hops: usize,
        limit: usize,
    ) -> Result<Vec<EstatePathHit>> {
        let pid = scope.validated_program_id()?;
        if max_hops == 0 || limit == 0 {
            return Ok(Vec::new());
        }
        let max_hops = max_hops.min(12);
        let limit = limit.min(32);
        let case_id = scope.current_case_id.as_deref();

        let (raw_paths, all_uids) = {
            let hot = self.hot.read().unwrap_or_else(|e| e.into_inner());
            let Some(psym) = hot.arena.lookup(pid) else {
                return Ok(Vec::new());
            };
            let starts = hot.match_query_nodes(psym, case_id, scope.now_ms, from_query);
            let goals: HashSet<NodeIndex<u32>> = hot
                .match_query_nodes(psym, case_id, scope.now_ms, to_query)
                .into_iter()
                .collect();
            if starts.is_empty() || goals.is_empty() {
                return Ok(Vec::new());
            }

            let half_f = max_hops / 2;
            let half_b = max_hops - half_f;
            let branch_cap = limit.clamp(2, 6);

            let mut dist_f: HashMap<NodeIndex<u32>, usize> = HashMap::new();
            let mut preds_f: HashMap<NodeIndex<u32>, Vec<PathStep>> = HashMap::new();
            let mut q_f: VecDeque<NodeIndex<u32>> = VecDeque::new();
            for &s in &starts {
                if dist_f.insert(s, 0).is_none() {
                    q_f.push_back(s);
                }
            }
            while let Some(u) = q_f.pop_front() {
                let d = dist_f[&u];
                if d >= half_f {
                    continue;
                }
                for (v, e_idx) in forward_attack_neighbors(&hot, u, psym, case_id, scope.now_ms) {
                    match dist_f.get(&v).copied() {
                        None => {
                            dist_f.insert(v, d + 1);
                            preds_f.insert(v, vec![(u, e_idx)]);
                            q_f.push_back(v);
                        }
                        Some(dv) if dv == d + 1 => {
                            let list = preds_f.entry(v).or_default();
                            if list.len() < branch_cap && !list.iter().any(|&(p, _)| p == u) {
                                list.push((u, e_idx));
                            }
                        }
                        _ => {}
                    }
                }
            }

            let mut dist_b: HashMap<NodeIndex<u32>, usize> = HashMap::new();
            let mut succs_b: HashMap<NodeIndex<u32>, Vec<PathStep>> = HashMap::new();
            let mut q_b: VecDeque<NodeIndex<u32>> = VecDeque::new();
            for &g in &goals {
                if dist_b.insert(g, 0).is_none() {
                    q_b.push_back(g);
                }
            }
            while let Some(v) = q_b.pop_front() {
                let d = dist_b[&v];
                if d >= half_b {
                    continue;
                }
                for (u, e_idx) in backward_attack_neighbors(&hot, v, psym, case_id, scope.now_ms) {
                    match dist_b.get(&u).copied() {
                        None => {
                            dist_b.insert(u, d + 1);
                            succs_b.insert(u, vec![(v, e_idx)]);
                            q_b.push_back(u);
                        }
                        Some(du) if du == d + 1 => {
                            let list = succs_b.entry(u).or_default();
                            if list.len() < branch_cap && !list.iter().any(|&(n, _)| n == v) {
                                list.push((v, e_idx));
                            }
                        }
                        _ => {}
                    }
                }
            }

            let mut meetings: Vec<(usize, NodeIndex<u32>)> = dist_f
                .iter()
                .filter_map(|(&m, &df)| {
                    let db = *dist_b.get(&m)?;
                    let total = df + db;
                    (total >= 1 && total <= max_hops).then_some((total, m))
                })
                .collect();
            meetings.sort_by_key(|&(total, m)| (total, m.index()));

            let mut seen_node_seqs: HashSet<Vec<NodeIndex<u32>>> = HashSet::new();
            let mut collected: Vec<(Vec<i64>, Vec<EstateEdgeRecord>)> = Vec::new();
            let mut uid_set: Vec<i64> = Vec::new();

            for (_, m) in meetings {
                let prefixes = expand_prefix_paths(m, &preds_f, branch_cap);
                let suffixes = expand_suffix_paths(m, &succs_b, branch_cap);
                for (p_nodes, p_edges) in &prefixes {
                    for (s_nodes, s_edges) in &suffixes {
                        if p_nodes[..p_nodes.len() - 1]
                            .iter()
                            .any(|x| s_nodes.contains(x))
                        {
                            continue;
                        }
                        let mut full_nodes = p_nodes.clone();
                        full_nodes.extend_from_slice(&s_nodes[1..]);
                        if full_nodes.len() < 2 || full_nodes.len() - 1 > max_hops {
                            continue;
                        }
                        if !seen_node_seqs.insert(full_nodes.clone()) {
                            continue;
                        }
                        let mut full_edges_idx = p_edges.clone();
                        full_edges_idx.extend_from_slice(s_edges);
                        let path_uids: Vec<i64> = full_nodes
                            .iter()
                            .map(|&idx| hot.graph[idx].node_uid)
                            .collect();
                        uid_set.extend_from_slice(&path_uids);
                        let edge_recs: Vec<EstateEdgeRecord> = full_edges_idx
                            .into_iter()
                            .filter_map(|eidx| {
                                let (su_i, du_i) = hot.graph.edge_endpoints(eidx)?;
                                let ew = hot.graph.edge_weight(eidx)?;
                                if !hot.edge_visible(ew, psym) {
                                    return None;
                                }
                                let su = &hot.graph[su_i];
                                let du = &hot.graph[du_i];
                                let (prov, provenance_case_ids) = hot.resolve_edge_provenance(ew);
                                Some(EstateEdgeRecord {
                                    program_id: pid.to_string(),
                                    src_uid: su.node_uid,
                                    src_kind: su.kind,
                                    src_key: hot.arena.resolve(su.key_sym).to_string(),
                                    dst_uid: du.node_uid,
                                    dst_kind: du.kind,
                                    dst_key: hot.arena.resolve(du.key_sym).to_string(),
                                    kind: ew.kind,
                                    provenance_case_id: prov,
                                    provenance_case_ids,
                                    updated_at_ms: ew.updated_at_ms,
                                })
                            })
                            .collect();
                        collected.push((path_uids, edge_recs));
                        if collected.len() >= limit {
                            break;
                        }
                    }
                    if collected.len() >= limit {
                        break;
                    }
                }
                if collected.len() >= limit {
                    break;
                }
            }
            collected.sort_by_key(|(_, e)| e.len());
            (collected, uid_set)
        };

        let node_map = self.hydrate_nodes_map(pid, &all_uids)?;
        let hits = raw_paths
            .into_iter()
            .map(|(uids, edges)| {
                let nodes: Vec<EstateNodeRecord> = uids
                    .into_iter()
                    .filter_map(|u| node_map.get(&u).cloned())
                    .collect();
                EstatePathHit {
                    prior_banner: ESTATE_PRIOR_BANNER.to_string(),
                    hops: edges.len(),
                    nodes,
                    edges,
                }
            })
            .collect();
        Ok(hits)
    }

    fn find_shared_boundary_siblings(
        &self,
        scope: &EstateScopeFilter,
        origin_or_host: &str,
        limit: usize,
    ) -> Result<Vec<EstateNodeRecord>> {
        let pid = scope.validated_program_id()?;
        let limit = if limit == 0 { 32 } else { limit.min(256) };
        let case_id = scope.current_case_id.as_deref();

        let sibling_uids = {
            let hot = self.hot.read().unwrap_or_else(|e| e.into_inner());
            let Some(psym) = hot.arena.lookup(pid) else {
                return Ok(Vec::new());
            };
            let seeds: HashSet<NodeIndex<u32>> = hot
                .match_query_nodes(psym, case_id, scope.now_ms, origin_or_host)
                .into_iter()
                .collect();
            if seeds.is_empty() {
                return Ok(Vec::new());
            }

            let is_pivot_edge = |k: EstateEdgeKind| {
                matches!(
                    k,
                    EstateEdgeKind::SharesAuthBoundary
                        | EstateEdgeKind::RunsTech
                        | EstateEdgeKind::ServesOrigin
                        | EstateEdgeKind::ResolvesTo
                )
            };
            let pivot_rank = |k: EstateNodeKind| -> Option<u8> {
                match k {
                    EstateNodeKind::AuthBoundary => Some(0),
                    EstateNodeKind::TechComponent => Some(1),
                    EstateNodeKind::Domain => Some(2),
                    EstateNodeKind::Organization => Some(3),
                    _ => None,
                }
            };

            let mut pivots: Vec<(u8, NodeIndex<u32>)> = Vec::new();
            let mut seen_pivots: HashSet<NodeIndex<u32>> = HashSet::new();
            for &s in &seeds {
                for dir in [Direction::Outgoing, Direction::Incoming] {
                    for e in hot.graph.edges_directed(s, dir) {
                        if !hot.edge_visible(e.weight(), psym) || !is_pivot_edge(e.weight().kind) {
                            continue;
                        }
                        let p = match dir {
                            Direction::Outgoing => e.target(),
                            Direction::Incoming => e.source(),
                        };
                        if let Some(rank) = pivot_rank(hot.graph[p].kind)
                            && hot.node_visible(p, psym, case_id, scope.now_ms)
                            && seen_pivots.insert(p)
                        {
                            pivots.push((rank, p));
                        }
                    }
                }
            }
            pivots.sort_by_key(|&(r, p)| (r, p.index()));

            let mut siblings = Vec::new();
            let mut seen_sibs: HashSet<NodeIndex<u32>> = HashSet::new();
            for (_, p) in pivots {
                for dir in [Direction::Outgoing, Direction::Incoming] {
                    for e in hot.graph.edges_directed(p, dir) {
                        if !hot.edge_visible(e.weight(), psym) || !is_pivot_edge(e.weight().kind) {
                            continue;
                        }
                        let sib = match dir {
                            Direction::Outgoing => e.target(),
                            Direction::Incoming => e.source(),
                        };
                        if seeds.contains(&sib) {
                            continue;
                        }
                        if matches!(
                            hot.graph[sib].kind,
                            EstateNodeKind::WebOrigin
                                | EstateNodeKind::HostPort
                                | EstateNodeKind::Domain
                        ) && hot.node_visible(sib, psym, case_id, scope.now_ms)
                            && seen_sibs.insert(sib)
                        {
                            siblings.push(hot.graph[sib].node_uid);
                            if siblings.len() >= limit {
                                break;
                            }
                        }
                    }
                    if siblings.len() >= limit {
                        break;
                    }
                }
                if siblings.len() >= limit {
                    break;
                }
            }
            siblings
        };

        let node_map = self.hydrate_nodes_map(pid, &sibling_uids)?;
        Ok(sibling_uids
            .into_iter()
            .filter_map(|u| node_map.get(&u).cloned())
            .collect())
    }

    fn search_estate(
        &self,
        scope: &EstateScopeFilter,
        query: &str,
        kind: Option<EstateNodeKind>,
        limit: usize,
    ) -> Result<Vec<EstateSearchHit>> {
        let pid = scope.validated_program_id()?;
        let limit = if limit == 0 { 20 } else { limit.min(100) };
        let Some(fts_query) = sanitize_fts5_phrase_query(query) else {
            return Ok(Vec::new());
        };
        let fetch_cap = (limit * 4).max(32) as i64;

        let candidate_uids: Vec<i64> = {
            let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(k) = kind {
                let mut stmt = conn
                    .prepare_cached(
                        "SELECT CAST(node_uid AS INTEGER)
                         FROM estate_fts
                         WHERE estate_fts MATCH ?1 AND program_id = ?2 AND kind = ?3
                         ORDER BY bm25(estate_fts)
                         LIMIT ?4",
                    )
                    .map_err(sqlite_err)?;
                let rows = stmt
                    .query_map(params![fts_query, pid, k.as_str(), fetch_cap], |r| r.get(0))
                    .map_err(sqlite_err)?;
                rows.collect::<std::result::Result<Vec<i64>, _>>()
                    .map_err(sqlite_err)?
            } else {
                let mut stmt = conn
                    .prepare_cached(
                        "SELECT CAST(node_uid AS INTEGER)
                         FROM estate_fts
                         WHERE estate_fts MATCH ?1 AND program_id = ?2
                         ORDER BY bm25(estate_fts)
                         LIMIT ?3",
                    )
                    .map_err(sqlite_err)?;
                let rows = stmt
                    .query_map(params![fts_query, pid, fetch_cap], |r| r.get(0))
                    .map_err(sqlite_err)?;
                rows.collect::<std::result::Result<Vec<i64>, _>>()
                    .map_err(sqlite_err)?
            }
        };

        let visible_uids: Vec<i64> = {
            let hot = self.hot.read().unwrap_or_else(|e| e.into_inner());
            let Some(psym) = hot.arena.lookup(pid) else {
                return Ok(Vec::new());
            };
            let case_id = scope.current_case_id.as_deref();
            candidate_uids
                .into_iter()
                .filter(|uid| {
                    hot.uid_to_idx
                        .get(uid)
                        .is_some_and(|&idx| hot.node_visible(idx, psym, case_id, scope.now_ms))
                })
                .take(limit)
                .collect()
        };

        let node_map = self.hydrate_nodes_map(pid, &visible_uids)?;
        Ok(visible_uids
            .into_iter()
            .filter_map(|uid| node_map.get(&uid).cloned())
            .enumerate()
            .map(|(i, node)| EstateSearchHit {
                prior_banner: ESTATE_PRIOR_BANNER.to_string(),
                rank: i + 1,
                node,
            })
            .collect())
    }

    fn case_projected_revision(&self, program_id: &str, case_id: &str) -> Result<u64> {
        let pid = validate_estate_program_id(program_id)?;
        let cid = case_id.trim();
        ensure(valid_id(cid), "estate graph requires a valid case_id")?;
        {
            let hot = self.hot.read().unwrap_or_else(|e| e.into_inner());
            if let (Some(psym), Some(csym)) = (hot.arena.lookup(pid), hot.arena.lookup(cid))
                && let Some(&rev) = hot.watermarks.get(&(psym, csym))
            {
                return Ok(rev);
            }
        }
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let rev_opt: Option<i64> = conn
            .query_row(
                "SELECT last_revision FROM estate_case_watermarks WHERE program_id = ?1 AND case_id = ?2",
                params![pid, cid],
                |r| r.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;
        Ok(rev_opt.unwrap_or(0).max(0) as u64)
    }

    fn stats(&self, program_id: &str) -> Result<EstateGraphStats> {
        let pid = validate_estate_program_id(program_id)?;
        let hot = self.hot.read().unwrap_or_else(|e| e.into_inner());
        let Some(psym) = hot.arena.lookup(pid) else {
            return Ok(EstateGraphStats {
                program_id: pid.to_string(),
                ..Default::default()
            });
        };
        let mut nodes_by_kind: BTreeMap<String, usize> = BTreeMap::new();
        let mut edges_by_kind: BTreeMap<String, usize> = BTreeMap::new();
        let mut total_nodes = 0usize;
        let mut total_edges = 0usize;

        if let Some(pnodes) = hot.program_nodes.get(&psym) {
            for &idx in pnodes {
                let nw = &hot.graph[idx];
                if nw.revoked {
                    continue;
                }
                total_nodes += 1;
                *nodes_by_kind
                    .entry(nw.kind.as_str().to_string())
                    .or_insert(0) += 1;
                for e in hot.graph.edges_directed(idx, Direction::Outgoing) {
                    if hot.edge_visible(e.weight(), psym) && !hot.graph[e.target()].revoked {
                        total_edges += 1;
                        *edges_by_kind
                            .entry(e.weight().kind.as_str().to_string())
                            .or_insert(0) += 1;
                    }
                }
            }
        }
        let tracked_cases = hot.watermarks.keys().filter(|&&(p, _)| p == psym).count();

        Ok(EstateGraphStats {
            program_id: pid.to_string(),
            total_nodes,
            total_edges,
            tracked_cases,
            nodes_by_kind,
            edges_by_kind,
        })
    }

    fn bulk_upsert_raw(
        &self,
        program_id: &str,
        nodes: &[EstateNodeRecord],
        edges: &[EstateEdgeRecord],
    ) -> Result<usize> {
        let pid = validate_estate_program_id(program_id)?;
        let has_mixed_sources = {
            let hot = self.hot.read().unwrap_or_else(|e| e.into_inner());
            hot.arena
                .lookup(pid)
                .is_some_and(|psym| hot.programs_with_case_sources.contains(&psym))
        };
        if !has_mixed_sources {
            return self.bulk_upsert_raw_fast(pid, nodes, edges);
        }

        let node_sources: Vec<NodeSourceEmission> = nodes
            .iter()
            .filter_map(|n| {
                let ck = n.canonical_key.trim();
                if ck.is_empty() {
                    return None;
                }
                Some(NodeSourceEmission {
                    kind: n.kind,
                    canonical_key: ck.to_string(),
                    source_object_key: "raw".to_string(),
                    priority_tier: PRIORITY_TIER_RAW,
                    active: true,
                    revoked_reason: None,
                    label: if n.label.is_empty() {
                        ck.to_string()
                    } else {
                        redact_secrets_in_text(&n.label)
                    },
                    summary: redact_secrets_in_text(&n.summary),
                    metadata: redact_metadata_value(&n.metadata),
                    expires_at_ms: None,
                    updated_at_ms: n.updated_at_ms,
                })
            })
            .collect();
        let edge_sources: Vec<EdgeSourceEmission> = edges
            .iter()
            .filter_map(|e| {
                let sk = e.src_key.trim();
                let dk = e.dst_key.trim();
                if sk.is_empty() || dk.is_empty() || (e.src_kind == e.dst_kind && sk == dk) {
                    return None;
                }
                Some(EdgeSourceEmission {
                    src_kind: e.src_kind,
                    src_key: sk.to_string(),
                    dst_kind: e.dst_kind,
                    dst_key: dk.to_string(),
                    kind: e.kind,
                    source_object_key: "raw".to_string(),
                    active: true,
                    updated_at_ms: e.updated_at_ms,
                })
            })
            .collect();

        let plan = EstateProjectionPlan {
            source_case_id: SOURCE_CASE_RAW.to_string(),
            mode: EstateProjectionMode::AdditiveSourceUpsert,
            revoked_or_replaced_objects: BTreeMap::new(),
            node_sources,
            edge_sources,
        };
        self.commit_projection_plans(pid, &[plan], None)
    }
}
