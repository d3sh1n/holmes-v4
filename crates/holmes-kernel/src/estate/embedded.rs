//! Hot/Cold `EmbeddedEstateGraph` combining WAL-mode SQLite + FTS5 cold persistence with an
//! in-memory `petgraph` topology and `StringArena` symbol interner (`#101` Slice 5).

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, RwLock};

use petgraph::Direction;
use petgraph::graph::{DiGraph, EdgeIndex, NodeIndex};
use petgraph::visit::EdgeRef;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::Value;

use crate::events::LedgerEntry;
use crate::mind_palace::MindPalaceStore;
use crate::program::AssetProgram;
use crate::redact::redact_secrets_in_text;
use crate::state::CaseState;
use crate::{Error, Result, ensure, valid_id};

use super::model::{
    ESTATE_PRIOR_BANNER, EstateEdgeKind, EstateEdgeRecord, EstateGraphStats, EstateNodeKind,
    EstateNodeRecord, EstatePathHit, EstateScopeFilter, EstateSearchHit, EstateSubgraphView,
    validate_estate_program_id,
};
use super::projector::{project_case_delta, project_case_state, project_legacy_program_and_palace};
use super::store::EstateGraphStore;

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
}

#[derive(Clone, Debug)]
struct CompactEstateEdge {
    program_sym: u32,
    kind: EstateEdgeKind,
    provenance_case_sym: Option<u32>,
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
}

impl HotEstateTopology {
    fn parse_episodic_acl(
        arena: &mut StringArena,
        kind: EstateNodeKind,
        meta: &Value,
    ) -> (Option<u64>, bool, Option<Box<[u32]>>) {
        if kind != EstateNodeKind::EpisodicMechanism {
            return (None, false, None);
        }
        let expires_at_ms = meta.get("expires_at_ms").and_then(Value::as_u64);
        let revoked = meta
            .get("revoked")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let allowed_case_syms = meta
            .get("allowed_case_ids")
            .and_then(Value::as_array)
            .and_then(|arr| {
                let syms: Vec<u32> = arr
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| arena.intern(s))
                    .collect();
                if syms.is_empty() {
                    None
                } else {
                    Some(syms.into_boxed_slice())
                }
            });
        (expires_at_ms, revoked, allowed_case_syms)
    }

    fn upsert_node(
        &mut self,
        node_uid: i64,
        program_id: &str,
        kind: EstateNodeKind,
        canonical_key: &str,
        meta: &Value,
    ) -> NodeIndex<u32> {
        let program_sym = self.arena.intern(program_id);
        let key_sym = self.arena.intern(canonical_key);
        let lc_key_sym = self.arena.intern(&canonical_key.to_ascii_lowercase());
        let (expires_at_ms, revoked, allowed_case_syms) =
            Self::parse_episodic_acl(&mut self.arena, kind, meta);

        if let Some(&idx) = self.uid_to_idx.get(&node_uid) {
            if let Some(slot) = self.graph.node_weight_mut(idx) {
                slot.expires_at_ms = expires_at_ms;
                slot.revoked = revoked;
                slot.allowed_case_syms = allowed_case_syms;
            }
            return idx;
        }

        let idx = self.graph.add_node(CompactEstateNode {
            node_uid,
            program_sym,
            kind,
            key_sym,
            expires_at_ms,
            revoked,
            allowed_case_syms,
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

    fn upsert_edge(
        &mut self,
        program_id: &str,
        src_idx: NodeIndex<u32>,
        dst_idx: NodeIndex<u32>,
        kind: EstateEdgeKind,
        provenance_case_id: Option<&str>,
        updated_at_ms: u64,
    ) {
        if src_idx == dst_idx {
            return;
        }
        let program_sym = self.arena.intern(program_id);
        let prov_sym = provenance_case_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| self.arena.intern(s));
        let ekey = (program_sym, src_idx, dst_idx, kind);
        if let Some(&eidx) = self.edge_lookup.get(&ekey) {
            if let Some(ew) = self.graph.edge_weight_mut(eidx) {
                ew.updated_at_ms = ew.updated_at_ms.max(updated_at_ms);
                if prov_sym.is_some() {
                    ew.provenance_case_sym = prov_sym;
                }
            }
            return;
        }
        let eidx = self.graph.add_edge(
            src_idx,
            dst_idx,
            CompactEstateEdge {
                program_sym,
                kind,
                provenance_case_sym: prov_sym,
                updated_at_ms,
            },
        );
        self.edge_lookup.insert(ekey, eidx);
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
}

impl std::fmt::Debug for EmbeddedEstateGraph {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmbeddedEstateGraph")
            .field("db_path", &self.db_path)
            .finish()
    }
}

impl EmbeddedEstateGraph {
    /// Open (or initialize) `<dir>/estate_graph.db` with `0700` dir / `0600` DB permissions
    /// and hydrate the hot in-memory `petgraph` topology from SQLite.
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self> {
        let dir = dir.into();
        ensure_private_dir(&dir)?;
        let db_path = dir.join("estate_graph.db");
        ensure_private_db_file(&db_path)?;

        let conn = Connection::open(&db_path).map_err(sqlite_err)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA temp_store = MEMORY;

             CREATE TABLE IF NOT EXISTS estate_nodes (
                 node_uid INTEGER PRIMARY KEY,
                 program_id TEXT NOT NULL,
                 kind TEXT NOT NULL,
                 canonical_key TEXT NOT NULL,
                 label TEXT NOT NULL,
                 summary TEXT NOT NULL,
                 metadata_json TEXT NOT NULL,
                 updated_at_ms INTEGER NOT NULL,
                 UNIQUE(program_id, kind, canonical_key)
             );
             CREATE INDEX IF NOT EXISTS idx_estate_nodes_program
                 ON estate_nodes(program_id);

             CREATE TABLE IF NOT EXISTS estate_edges (
                 program_id TEXT NOT NULL,
                 src_uid INTEGER NOT NULL,
                 dst_uid INTEGER NOT NULL,
                 kind TEXT NOT NULL,
                 provenance_case_id TEXT,
                 updated_at_ms INTEGER NOT NULL,
                 PRIMARY KEY(program_id, src_uid, dst_uid, kind)
             );
             CREATE INDEX IF NOT EXISTS idx_estate_edges_program
                 ON estate_edges(program_id);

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
        .map_err(sqlite_err)?;

        ensure_private_db_file(&db_path)?;
        tighten_wal_sidecar_permissions(&db_path)?;

        let hot = Self::load_hot_topology(&conn)?;
        Ok(Self {
            db_path,
            conn: Mutex::new(conn),
            hot: RwLock::new(hot),
        })
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    fn load_hot_topology(conn: &Connection) -> Result<HotEstateTopology> {
        let mut hot = HotEstateTopology::default();
        {
            let mut stmt = conn
                .prepare(
                    "SELECT node_uid, program_id, kind, canonical_key, metadata_json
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
                    ))
                })
                .map_err(sqlite_err)?;
            for row in rows {
                let (uid, pid, kind_s, key, meta_s) = row.map_err(sqlite_err)?;
                let Some(kind) = EstateNodeKind::parse(&kind_s) else {
                    continue;
                };
                let meta: Value = if kind == EstateNodeKind::EpisodicMechanism {
                    serde_json::from_str(&meta_s).unwrap_or(Value::Null)
                } else {
                    Value::Null
                };
                hot.upsert_node(uid, &pid, kind, &key, &meta);
            }
        }
        {
            let mut stmt = conn
                .prepare(
                    "SELECT program_id, src_uid, dst_uid, kind, provenance_case_id, updated_at_ms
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
                        row.get::<_, Option<String>>(4)?,
                        row.get::<_, i64>(5)?,
                    ))
                })
                .map_err(sqlite_err)?;
            for row in rows {
                let (pid, src_uid, dst_uid, kind_s, prov, updated_at) = row.map_err(sqlite_err)?;
                let Some(kind) = EstateEdgeKind::parse(&kind_s) else {
                    continue;
                };
                let (Some(&sidx), Some(&didx)) =
                    (hot.uid_to_idx.get(&src_uid), hot.uid_to_idx.get(&dst_uid))
                else {
                    continue;
                };
                hot.upsert_edge(
                    &pid,
                    sidx,
                    didx,
                    kind,
                    prov.as_deref(),
                    updated_at.max(0) as u64,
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

    fn commit_batch_internal(
        &self,
        program_id: &str,
        nodes: &[EstateNodeRecord],
        edges: &[EstateEdgeRecord],
        watermark: Option<(&str, u64, u64)>,
    ) -> Result<usize> {
        let pid = validate_estate_program_id(program_id)?;
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.unchecked_transaction().map_err(sqlite_err)?;

        let mut committed_nodes: Vec<(i64, EstateNodeKind, String, Value)> =
            Vec::with_capacity(nodes.len());
        let mut batch_uids: HashMap<(EstateNodeKind, String), i64> =
            HashMap::with_capacity(nodes.len() * 2);

        // Snapshot existing canonical `(kind, key) -> node_uid` for this program so we know
        // whether FTS5 needs rowid deletion and so edges referencing earlier nodes resolve in O(1).
        let existing_known: HashSet<i64> = {
            let hot = self.hot.read().unwrap_or_else(|e| e.into_inner());
            hot.uid_to_idx.keys().copied().collect()
        };

        {
            let mut stmt_node = tx
                .prepare_cached(
                    "INSERT INTO estate_nodes (program_id, kind, canonical_key, label, summary, metadata_json, updated_at_ms)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                     ON CONFLICT(program_id, kind, canonical_key) DO UPDATE SET
                         label = excluded.label,
                         summary = excluded.summary,
                         metadata_json = excluded.metadata_json,
                         updated_at_ms = MAX(estate_nodes.updated_at_ms, excluded.updated_at_ms)
                     RETURNING node_uid",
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
                let (meta_json, clean_meta) = if n.metadata.is_null()
                    || n.metadata.as_object().is_some_and(|m| m.is_empty())
                {
                    ("{}".to_string(), Value::Null)
                } else {
                    let raw = serde_json::to_string(&n.metadata).unwrap_or_else(|_| "{}".into());
                    let scrubbed = redact_secrets_in_text(&raw);
                    let parsed = if n.kind == EstateNodeKind::EpisodicMechanism {
                        serde_json::from_str(&scrubbed).unwrap_or(Value::Null)
                    } else {
                        Value::Null
                    };
                    (scrubbed, parsed)
                };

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

                batch_uids.insert((n.kind, ckey.to_string()), uid);
                committed_nodes.push((uid, n.kind, ckey.to_string(), clean_meta));
            }
        }

        let mut committed_edges: Vec<(i64, i64, EstateEdgeKind, Option<String>, u64)> =
            Vec::with_capacity(edges.len());

        {
            let mut resolve_uid = |kind: EstateNodeKind, key: &str, ts: u64| -> Result<i64> {
                let k = key.trim();
                if let Some(&uid) = batch_uids.get(&(kind, k.to_string())) {
                    return Ok(uid);
                }
                {
                    let hot = self.hot.read().unwrap_or_else(|e| e.into_inner());
                    if let (Some(psym), Some(ksym)) = (hot.arena.lookup(pid), hot.arena.lookup(k))
                        && let Some(&idx) = hot.canonical_to_idx.get(&(psym, kind, ksym))
                    {
                        let uid = hot.graph[idx].node_uid;
                        batch_uids.insert((kind, k.to_string()), uid);
                        return Ok(uid);
                    }
                }
                // Auto-materialize missing endpoint vertex so edges never dangle.
                let mut stmt_stub = tx
                    .prepare_cached(
                        "INSERT INTO estate_nodes (program_id, kind, canonical_key, label, summary, metadata_json, updated_at_ms)
                         VALUES (?1, ?2, ?3, ?3, '', '{}', ?4)
                         ON CONFLICT(program_id, kind, canonical_key) DO UPDATE SET
                             updated_at_ms = MAX(estate_nodes.updated_at_ms, excluded.updated_at_ms)
                         RETURNING node_uid",
                    )
                    .map_err(sqlite_err)?;
                let uid: i64 = stmt_stub
                    .query_row(params![pid, kind.as_str(), k, ts as i64], |r| r.get(0))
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
                committed_nodes.push((uid, kind, k.to_string(), Value::Null));
                Ok(uid)
            };

            let mut stmt_edge = tx
                .prepare_cached(
                    "INSERT INTO estate_edges (program_id, src_uid, dst_uid, kind, provenance_case_id, updated_at_ms)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                     ON CONFLICT(program_id, src_uid, dst_uid, kind) DO UPDATE SET
                         provenance_case_id = COALESCE(excluded.provenance_case_id, estate_edges.provenance_case_id),
                         updated_at_ms = MAX(estate_edges.updated_at_ms, excluded.updated_at_ms)",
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
                stmt_edge
                    .execute(params![
                        pid,
                        src_uid,
                        dst_uid,
                        e.kind.as_str(),
                        e.provenance_case_id.as_deref(),
                        e.updated_at_ms as i64,
                    ])
                    .map_err(sqlite_err)?;
                committed_edges.push((
                    src_uid,
                    dst_uid,
                    e.kind,
                    e.provenance_case_id.clone(),
                    e.updated_at_ms,
                ));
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

        tx.commit().map_err(sqlite_err)?;
        let _ = tighten_wal_sidecar_permissions(&self.db_path);

        let total_changes = committed_nodes.len() + committed_edges.len();
        {
            let mut hot = self.hot.write().unwrap_or_else(|e| e.into_inner());
            for (uid, kind, ckey, meta) in committed_nodes {
                hot.upsert_node(uid, pid, kind, &ckey, &meta);
            }
            for (src_uid, dst_uid, kind, prov, ts) in committed_edges {
                if let (Some(&sidx), Some(&didx)) =
                    (hot.uid_to_idx.get(&src_uid), hot.uid_to_idx.get(&dst_uid))
                {
                    hot.upsert_edge(pid, sidx, didx, kind, prov.as_deref(), ts);
                }
            }
            if let Some((case_id, rev, _)) = watermark {
                let psym = hot.arena.intern(pid);
                let csym = hot.arena.intern(case_id);
                let slot = hot.watermarks.entry((psym, csym)).or_insert(0);
                *slot = (*slot).max(rev);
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
                 WHERE program_id = ?1 AND node_uid IN ({placeholders})"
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
        if e.weight().program_sym == psym && hot.node_visible(e.target(), psym, case_id, now_ms) {
            out.push((e.target(), e.id()));
        }
    }
    for e in hot.graph.edges_directed(u, Direction::Incoming) {
        if e.weight().program_sym == psym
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
        if e.weight().program_sym == psym && hot.node_visible(e.source(), psym, case_id, now_ms) {
            out.push((e.source(), e.id()));
        }
    }
    for e in hot.graph.edges_directed(v, Direction::Outgoing) {
        if e.weight().program_sym == psym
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
        let (nodes, edges) = if prev_rev == 0
            || entries.is_empty()
            || entries.first().is_some_and(|e| e.revision > prev_rev + 1)
        {
            project_case_state(pid, state, now_ms)
        } else {
            project_case_delta(pid, state, entries)
        };
        self.commit_batch_internal(pid, &nodes, &edges, Some((case_id, state.revision, now_ms)))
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
        let (nodes, edges) = project_case_state(pid, state, now_ms);
        self.commit_batch_internal(pid, &nodes, &edges, Some((case_id, state.revision, now_ms)))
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
        let (nodes, edges) = project_legacy_program_and_palace(program, &palace_entries, now_ms);
        self.commit_batch_internal(pid, &nodes, &edges, None)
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
                        if e.weight().program_sym != psym {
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
                    if e.weight().program_sym == psym && visited_set.contains(&e.target()) {
                        let su = &hot.graph[u];
                        let du = &hot.graph[e.target()];
                        edges_out.push(EstateEdgeRecord {
                            program_id: pid.to_string(),
                            src_uid: su.node_uid,
                            src_kind: su.kind,
                            src_key: hot.arena.resolve(su.key_sym).to_string(),
                            dst_uid: du.node_uid,
                            dst_kind: du.kind,
                            dst_key: hot.arena.resolve(du.key_sym).to_string(),
                            kind: e.weight().kind,
                            provenance_case_id: e
                                .weight()
                                .provenance_case_sym
                                .map(|s| hot.arena.resolve(s).to_string()),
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
                                let su = &hot.graph[su_i];
                                let du = &hot.graph[du_i];
                                Some(EstateEdgeRecord {
                                    program_id: pid.to_string(),
                                    src_uid: su.node_uid,
                                    src_kind: su.kind,
                                    src_key: hot.arena.resolve(su.key_sym).to_string(),
                                    dst_uid: du.node_uid,
                                    dst_kind: du.kind,
                                    dst_key: hot.arena.resolve(du.key_sym).to_string(),
                                    kind: ew.kind,
                                    provenance_case_id: ew
                                        .provenance_case_sym
                                        .map(|s| hot.arena.resolve(s).to_string()),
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
                        if e.weight().program_sym != psym || !is_pivot_edge(e.weight().kind) {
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
                        if e.weight().program_sym != psym || !is_pivot_edge(e.weight().kind) {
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
                    if e.weight().program_sym == psym {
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
        self.commit_batch_internal(pid, nodes, edges, None)
    }
}
