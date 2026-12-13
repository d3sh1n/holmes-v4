//! Reconstructible incremental SQLite secondary query projection (`WP6` `7.3`, `v4.5` `G-02`).
//!
//! Stored under `<case_dir>/logs/projection_index.sqlite`. The hash-chained `events.jsonl`
//! ledger remains the sole source of truth:
//! - All table updates and the `(last_successful_revision, head_hash, schema_version)` watermark in `meta`
//!   commit atomically inside a single `IMMEDIATE` SQLite transaction, so SQLite busy,
//!   I/O error, or panic never advances `last_successful_revision`.
//! - Incremental sync applies revision-delta `INSERT OR REPLACE` upserts and removed-ID deletes
//!   since `prev_revision`, falling back to full table rebuild only when the DB is fresh,
//!   `schema_version` changed, or revision/lineage reset.
//! - Deleting `projection_index.sqlite` and calling [`ProjectionSqliteIndex::sync_from_store`]
//!   reconstructs the index 100% identically to `(state.revision, state.head_hash)`.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};

use rusqlite::{Connection, OptionalExtension, Statement, TransactionBehavior, params};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::attempt::{Attempt, EvidenceLink, EvidenceRelation, EvidenceSubject};
use crate::cognition::Hypothesis;
use crate::model::{EndpointCoverageNode, ExecutionRecord, Finding, FindingStatus};
use crate::state::CaseState;
use crate::store::CaseStore;
use crate::{Error, Result, ensure};

pub const PROJECTION_SQLITE_FILENAME: &str = "projection_index.sqlite";
pub const PROJECTION_SQLITE_SCHEMA_VERSION: i64 = 2;

fn sqlite_err(err: rusqlite::Error) -> Error {
    Error::Io(std::io::Error::other(format!(
        "projection sqlite index error: {err}"
    )))
}

fn ensure_private_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path)?;
    let meta = fs::symlink_metadata(path)?;
    ensure(
        meta.file_type().is_dir(),
        "projection index directory must be a real directory, not a symlink",
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        ensure(
            meta.uid() == unsafe { libc::geteuid() },
            "projection index directory must be owned by current user",
        )?;
        if meta.permissions().mode() & 0o077 != 0 {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(())
}

fn ensure_private_db_file(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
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
        "projection_index.sqlite must be a regular non-symlink file",
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        ensure(
            meta.uid() == unsafe { libc::geteuid() },
            "projection_index.sqlite must be owned by current user",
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
                    format!("projection_index.sqlite{suffix} must not be a symlink"),
                )?;
                ensure(
                    meta.uid() == euid,
                    format!("projection_index.sqlite{suffix} must be owned by current user"),
                )?;
                if meta.permissions().mode() & 0o077 != 0 {
                    fs::set_permissions(&sidecar, fs::Permissions::from_mode(0o600))?;
                }
            }
        }
    }
    Ok(())
}

/// Summary row counts in `projection_index.sqlite`.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct ProjectionSqliteCounts {
    pub attempts: usize,
    pub executions: usize,
    pub endpoints: usize,
    pub evidence_links: usize,
    #[serde(default)]
    pub findings: usize,
    #[serde(default)]
    pub hypotheses: usize,
}

/// Telemetry returned by [`ProjectionSqliteIndex::sync_with_stats`] (`v4.5` `G-02`).
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct ProjectionSyncStats {
    pub revision: u64,
    pub head_hash: String,
    pub full_rebuild: bool,
    pub rows_upserted: usize,
    pub rows_deleted: usize,
}

/// Structured findings summary queried from `projection_index.sqlite` (`v4.5` `G-02`).
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct ProjectionFindingsSummary {
    pub total: usize,
    pub active: usize,
    pub candidate: usize,
    pub verified: usize,
    pub signed: usize,
    pub rejected: usize,
    #[serde(default)]
    pub by_severity: BTreeMap<String, usize>,
    #[serde(default)]
    pub findings: Vec<Finding>,
}

/// Reconstructible SQLite secondary index for a single `CaseStore` (`<case_dir>/logs/projection_index.sqlite`).
#[derive(Clone, Debug)]
pub struct ProjectionSqliteIndex {
    db_path: PathBuf,
}

fn upsert_attempt_row(stmt: &mut Statement<'_>, att: &Attempt) -> Result<()> {
    let actor_s = serde_json::to_value(att.actor)?
        .as_str()
        .unwrap_or("worker")
        .to_string();
    let outcome_s = att.outcome.map(|o| o.as_str().to_string());
    let payload_json = serde_json::to_string(att)?;
    stmt.execute(params![
        att.id,
        att.intent_id,
        att.hypothesis_id,
        att.parent_attempt_id,
        att.worker_id,
        actor_s,
        att.model_route,
        att.status.as_str(),
        outcome_s,
        att.started_at_ms as i64,
        att.finished_at_ms.map(|v| v as i64),
        i64::from(att.tool_call_count),
        att.tokens_used.total_tokens as i64,
        att.attribution_confidence.as_str(),
        att.updated_at_revision as i64,
        payload_json,
    ])
    .map_err(sqlite_err)?;
    Ok(())
}

fn upsert_execution_row(
    stmt: &mut Statement<'_>,
    exec: &ExecutionRecord,
    status_s: &str,
) -> Result<()> {
    let actor_s = serde_json::to_value(exec.actor)?
        .as_str()
        .unwrap_or("worker")
        .to_string();
    let payload_json = serde_json::to_string(exec)?;
    stmt.execute(params![
        exec.id,
        exec.attempt_id,
        exec.intent_id,
        actor_s,
        exec.actor_id,
        exec.tool,
        exec.target,
        status_s,
        exec.started_at_ms as i64,
        exec.finished_at_ms.map(|v| v as i64),
        payload_json,
    ])
    .map_err(sqlite_err)?;
    Ok(())
}

fn upsert_endpoint_row(
    stmt: &mut Statement<'_>,
    node: &EndpointCoverageNode,
    payload_json: &str,
) -> Result<()> {
    stmt.execute(params![
        node.key,
        node.origin,
        node.path_template,
        node.first_seen_revision as i64,
        node.last_seen_revision as i64,
        i64::from(node.denied_attempts),
        payload_json,
    ])
    .map_err(sqlite_err)?;
    Ok(())
}

fn upsert_evidence_link_row(
    stmt: &mut Statement<'_>,
    seq: usize,
    link: &EvidenceLink,
) -> Result<()> {
    let payload_json = serde_json::to_string(link)?;
    stmt.execute(params![
        seq as i64,
        link.attempt_id,
        link.execution_id,
        link.artifact_hash,
        link.relation.as_str(),
        link.subject.kind_str(),
        link.subject.subject_id(),
        link.note,
        payload_json,
    ])
    .map_err(sqlite_err)?;
    Ok(())
}

fn upsert_finding_row(
    stmt: &mut Statement<'_>,
    finding: &Finding,
    payload_json: &str,
) -> Result<()> {
    let class_s = serde_json::to_value(finding.class)?
        .as_str()
        .unwrap_or("other")
        .to_string();
    let severity_s = serde_json::to_value(finding.severity_candidate)?
        .as_str()
        .unwrap_or("info")
        .to_string();
    let status_s = serde_json::to_value(finding.status)?
        .as_str()
        .unwrap_or("candidate")
        .to_string();
    stmt.execute(params![
        finding.id,
        finding.title,
        class_s,
        severity_s,
        status_s,
        finding.target,
        finding.attempt_id,
        finding.hypothesis_id,
        finding.proposed_at_revision as i64,
        payload_json,
    ])
    .map_err(sqlite_err)?;
    Ok(())
}

fn upsert_hypothesis_row(stmt: &mut Statement<'_>, hyp: &Hypothesis) -> Result<()> {
    let status_s = serde_json::to_value(hyp.status)?
        .as_str()
        .unwrap_or("open")
        .to_string();
    let payload_json = serde_json::to_string(hyp)?;
    stmt.execute(params![
        hyp.id,
        hyp.target,
        hyp.title,
        status_s,
        i64::from(hyp.deep_required),
        hyp.updated_at_revision as i64,
        payload_json,
    ])
    .map_err(sqlite_err)?;
    Ok(())
}

impl ProjectionSqliteIndex {
    pub fn new(db_path: impl Into<PathBuf>) -> Self {
        Self {
            db_path: db_path.into(),
        }
    }

    pub fn for_store(store: &CaseStore) -> Self {
        Self::new(store.logs_dir().join(PROJECTION_SQLITE_FILENAME))
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Open `<case_dir>/logs/projection_index.sqlite` without writing if it already exists and its
    /// committed `(case_id, last_successful_revision, head_hash, schema_version)` matches `store`.
    pub fn open_if_fresh(store: &CaseStore) -> Option<Self> {
        let state = store.read_arc().ok()?;
        Self::open_if_fresh_for_state(store, &state)
    }

    /// Open `<case_dir>/logs/projection_index.sqlite` without writing if its committed watermark
    /// matches `state`.
    pub fn open_if_fresh_for_state(store: &CaseStore, state: &CaseState) -> Option<Self> {
        let idx = Self::for_store(store);
        if !idx.db_path.exists() {
            return None;
        }
        let conn = idx.open_connection().ok()?;
        let meta = Self::read_meta(&conn).ok().flatten()?;
        (meta.0 == state.case_id
            && (meta.1.max(0) as u64) == state.revision
            && meta.2 == state.head_hash
            && meta.3 == PROJECTION_SQLITE_SCHEMA_VERSION)
            .then_some(idx)
    }

    /// Open (or recreate if deleted) `<case_dir>/logs/projection_index.sqlite` and synchronize
    /// it transactionally to `(state.revision, state.head_hash)`.
    pub fn sync_from_store(store: &CaseStore) -> Result<Self> {
        let idx = Self::for_store(store);
        idx.sync(store)?;
        Ok(idx)
    }

    fn open_connection(&self) -> Result<Connection> {
        ensure_private_db_file(&self.db_path)?;
        let conn = Connection::open(&self.db_path).map_err(sqlite_err)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 2000;

             CREATE TABLE IF NOT EXISTS meta (
                 id INTEGER PRIMARY KEY CHECK (id = 1),
                 case_id TEXT NOT NULL,
                 last_successful_revision INTEGER NOT NULL,
                 head_hash TEXT NOT NULL,
                 schema_version INTEGER NOT NULL DEFAULT 1
             );

             CREATE TABLE IF NOT EXISTS attempts (
                 id TEXT PRIMARY KEY,
                 intent_id TEXT NOT NULL,
                 hypothesis_id TEXT,
                 parent_attempt_id TEXT,
                 worker_id TEXT NOT NULL,
                 actor TEXT NOT NULL,
                 model_route TEXT NOT NULL,
                 status TEXT NOT NULL,
                 outcome TEXT,
                 started_at_ms INTEGER NOT NULL,
                 finished_at_ms INTEGER,
                 tool_call_count INTEGER NOT NULL,
                 total_tokens INTEGER NOT NULL,
                 attribution_confidence TEXT NOT NULL,
                 updated_at_revision INTEGER NOT NULL,
                 payload_json TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_attempts_intent
                 ON attempts (intent_id, started_at_ms, id);

             CREATE TABLE IF NOT EXISTS executions (
                 id TEXT PRIMARY KEY,
                 attempt_id TEXT,
                 intent_id TEXT,
                 actor TEXT NOT NULL,
                 actor_id TEXT NOT NULL,
                 tool TEXT NOT NULL,
                 target TEXT,
                 status TEXT NOT NULL,
                 started_at_ms INTEGER NOT NULL,
                 finished_at_ms INTEGER,
                 payload_json TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_executions_attempt
                 ON executions (attempt_id, started_at_ms, id);
             CREATE INDEX IF NOT EXISTS idx_executions_intent
                 ON executions (intent_id, started_at_ms, id);

             CREATE TABLE IF NOT EXISTS endpoints (
                 key TEXT PRIMARY KEY,
                 origin TEXT NOT NULL,
                 path_template TEXT NOT NULL,
                 first_seen_revision INTEGER NOT NULL,
                 last_seen_revision INTEGER NOT NULL,
                 denied_attempts INTEGER NOT NULL,
                 payload_json TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_endpoints_origin
                 ON endpoints (origin, path_template);

             CREATE TABLE IF NOT EXISTS evidence_links (
                 seq INTEGER PRIMARY KEY,
                 attempt_id TEXT NOT NULL,
                 execution_id TEXT NOT NULL,
                 artifact_hash TEXT NOT NULL,
                 relation TEXT NOT NULL,
                 subject_kind TEXT NOT NULL,
                 subject_id TEXT NOT NULL,
                 note TEXT,
                 payload_json TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_evidence_subject
                 ON evidence_links (subject_kind, subject_id, relation, artifact_hash);
             CREATE INDEX IF NOT EXISTS idx_evidence_artifact
                 ON evidence_links (artifact_hash, execution_id, relation);

             CREATE TABLE IF NOT EXISTS findings (
                 id TEXT PRIMARY KEY,
                 title TEXT NOT NULL,
                 class TEXT NOT NULL,
                 severity TEXT NOT NULL,
                 status TEXT NOT NULL,
                 target TEXT NOT NULL,
                 attempt_id TEXT,
                 hypothesis_id TEXT,
                 proposed_at_revision INTEGER NOT NULL,
                 payload_json TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_findings_status
                 ON findings (status, severity, id);

             CREATE TABLE IF NOT EXISTS hypotheses (
                 id TEXT PRIMARY KEY,
                 target TEXT NOT NULL,
                 title TEXT NOT NULL,
                 status TEXT NOT NULL,
                 deep_required INTEGER NOT NULL,
                 updated_at_revision INTEGER NOT NULL,
                 payload_json TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_hypotheses_deep_status
                 ON hypotheses (deep_required, status, id);",
        )
        .map_err(sqlite_err)?;

        let has_schema_version: bool = {
            let mut stmt = conn
                .prepare("PRAGMA table_info(meta)")
                .map_err(sqlite_err)?;
            let mut rows = stmt.query([]).map_err(sqlite_err)?;
            let mut found = false;
            while let Some(row) = rows.next().map_err(sqlite_err)? {
                let col_name: String = row.get(1).map_err(sqlite_err)?;
                if col_name == "schema_version" {
                    found = true;
                    break;
                }
            }
            found
        };
        if !has_schema_version {
            conn.execute(
                "ALTER TABLE meta ADD COLUMN schema_version INTEGER NOT NULL DEFAULT 1",
                [],
            )
            .map_err(sqlite_err)?;
        }

        tighten_wal_sidecar_permissions(&self.db_path)?;
        Ok(conn)
    }

    fn read_meta(conn: &Connection) -> Result<Option<(String, i64, String, i64)>> {
        conn.query_row(
            "SELECT case_id, last_successful_revision, head_hash, schema_version FROM meta WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .map_err(sqlite_err)
    }

    /// Return `(last_successful_revision, head_hash)` committed in `meta`, or `None` if uninitialized.
    pub fn watermark(&self) -> Result<Option<(u64, String)>> {
        if !self.db_path.exists() {
            return Ok(None);
        }
        let conn = self.open_connection()?;
        let row = Self::read_meta(&conn)?;
        Ok(row.map(|(_, rev, hash, _)| (rev.max(0) as u64, hash)))
    }

    /// Return `last_successful_revision` (`0` if uninitialized).
    pub fn last_successful_revision(&self) -> Result<u64> {
        Ok(self.watermark()?.map(|(rev, _)| rev).unwrap_or(0))
    }

    /// Synchronize the SQLite secondary index with `store`'s latest verified `CaseState`.
    pub fn sync(&self, store: &CaseStore) -> Result<(u64, String)> {
        let stats = self.sync_with_stats(store)?;
        Ok((stats.revision, stats.head_hash))
    }

    /// Synchronize with `store` and return incremental vs full-rebuild statistics (`v4.5` `G-02`).
    pub fn sync_with_stats(&self, store: &CaseStore) -> Result<ProjectionSyncStats> {
        let state = store.read_arc()?;
        let mut force_full_rebuild = false;
        if self.db_path.exists()
            && let Ok(conn) = self.open_connection()
            && let Ok(Some((ref cid, rev, ref prev_hash, sv))) = Self::read_meta(&conn)
        {
            let prev_rev = rev.max(0) as u64;
            if cid == &state.case_id
                && sv == PROJECTION_SQLITE_SCHEMA_VERSION
                && prev_rev > 0
                && state.revision > prev_rev
            {
                let anchor_ok = store
                    .read_events_since(prev_rev.saturating_sub(1))
                    .ok()
                    .and_then(|entries| entries.into_iter().find(|e| e.revision == prev_rev))
                    .is_some_and(|e| &e.hash == prev_hash);
                if !anchor_ok {
                    force_full_rebuild = true;
                }
            }
        }
        self.sync_inner(&state, force_full_rebuild, || Ok(()))
    }

    /// Synchronize directly against an in-memory `CaseState`.
    pub fn sync_state(&self, state: &CaseState) -> Result<(u64, String)> {
        let stats = self.sync_inner(state, false, || Ok(()))?;
        Ok((stats.revision, stats.head_hash))
    }

    /// Internal/test hook invoked inside the SQLite transaction right before updating `meta`
    /// and committing, proving failures or panics never advance `last_successful_revision`.
    pub fn sync_state_with_hook<F>(&self, state: &CaseState, pre_commit: F) -> Result<(u64, String)>
    where
        F: FnOnce() -> Result<()>,
    {
        let stats = self.sync_inner(state, false, pre_commit)?;
        Ok((stats.revision, stats.head_hash))
    }

    fn sync_inner<F>(
        &self,
        state: &CaseState,
        force_full_rebuild: bool,
        pre_commit: F,
    ) -> Result<ProjectionSyncStats>
    where
        F: FnOnce() -> Result<()>,
    {
        let mut conn = self.open_connection()?;
        let current_meta = Self::read_meta(&conn)?;

        if let Some((ref cid, rev, ref hh, sv)) = current_meta
            && !force_full_rebuild
            && cid == &state.case_id
            && (rev.max(0) as u64) == state.revision
            && hh == &state.head_hash
            && sv == PROJECTION_SQLITE_SCHEMA_VERSION
        {
            return Ok(ProjectionSyncStats {
                revision: state.revision,
                head_hash: state.head_hash.clone(),
                full_rebuild: false,
                rows_upserted: 0,
                rows_deleted: 0,
            });
        }

        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let mut prev_rev = 0u64;
        let mut can_incremental = if force_full_rebuild {
            false
        } else if let Some((ref cid, rev, ref hh, sv)) = current_meta {
            prev_rev = rev.max(0) as u64;
            cid == &state.case_id
                && sv == PROJECTION_SQLITE_SCHEMA_VERSION
                && prev_rev > 0
                && state.revision > prev_rev
                && !hh.is_empty()
        } else {
            false
        };

        let mut prev_ev_count = 0usize;
        if can_incremental {
            let n: i64 = tx
                .query_row("SELECT COUNT(*) FROM evidence_links", [], |r| r.get(0))
                .map_err(sqlite_err)?;
            prev_ev_count = n.max(0) as usize;
            if state.evidence_links.len() < prev_ev_count {
                can_incremental = false;
            } else if prev_ev_count > 0 {
                let last_idx = prev_ev_count - 1;
                let existing_last: Option<String> = tx
                    .query_row(
                        "SELECT payload_json FROM evidence_links WHERE seq = ?1",
                        params![last_idx as i64],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(sqlite_err)?;
                let expected_last = serde_json::to_string(&state.evidence_links[last_idx])?;
                if existing_last.as_deref() != Some(expected_last.as_str()) {
                    can_incremental = false;
                }
            }
        }

        let mut rows_upserted = 0usize;
        let mut rows_deleted = 0usize;

        if !can_incremental {
            for table in [
                "attempts",
                "executions",
                "endpoints",
                "evidence_links",
                "findings",
                "hypotheses",
            ] {
                let sql = format!("DELETE FROM {table}");
                tx.execute(&sql, []).map_err(sqlite_err)?;
            }

            {
                let mut stmt = tx
                    .prepare_cached(
                        "INSERT INTO attempts (
                             id, intent_id, hypothesis_id, parent_attempt_id, worker_id, actor,
                             model_route, status, outcome, started_at_ms, finished_at_ms,
                             tool_call_count, total_tokens, attribution_confidence,
                             updated_at_revision, payload_json
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
                    )
                    .map_err(sqlite_err)?;
                for att in state.attempts.values() {
                    upsert_attempt_row(&mut stmt, att)?;
                    rows_upserted += 1;
                }
            }

            {
                let mut stmt = tx
                    .prepare_cached(
                        "INSERT INTO executions (
                             id, attempt_id, intent_id, actor, actor_id, tool, target,
                             status, started_at_ms, finished_at_ms, payload_json
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                    )
                    .map_err(sqlite_err)?;
                for exec in state.executions.values() {
                    let status_s = serde_json::to_value(exec.status)?
                        .as_str()
                        .unwrap_or("succeeded")
                        .to_string();
                    upsert_execution_row(&mut stmt, exec, &status_s)?;
                    rows_upserted += 1;
                }
            }

            {
                let mut stmt = tx
                    .prepare_cached(
                        "INSERT INTO endpoints (
                             key, origin, path_template, first_seen_revision,
                             last_seen_revision, denied_attempts, payload_json
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    )
                    .map_err(sqlite_err)?;
                for node in state.endpoints.values() {
                    let payload_json = serde_json::to_string(node)?;
                    upsert_endpoint_row(&mut stmt, node, &payload_json)?;
                    rows_upserted += 1;
                }
            }

            {
                let mut stmt = tx
                    .prepare_cached(
                        "INSERT INTO evidence_links (
                             seq, attempt_id, execution_id, artifact_hash, relation,
                             subject_kind, subject_id, note, payload_json
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                    )
                    .map_err(sqlite_err)?;
                for (seq, link) in state.evidence_links.iter().enumerate() {
                    upsert_evidence_link_row(&mut stmt, seq, link)?;
                    rows_upserted += 1;
                }
            }

            {
                let mut stmt = tx
                    .prepare_cached(
                        "INSERT INTO findings (
                             id, title, class, severity, status, target,
                             attempt_id, hypothesis_id, proposed_at_revision, payload_json
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                    )
                    .map_err(sqlite_err)?;
                for finding in state.findings.values() {
                    let payload_json = serde_json::to_string(finding)?;
                    upsert_finding_row(&mut stmt, finding, &payload_json)?;
                    rows_upserted += 1;
                }
            }

            {
                let mut stmt = tx
                    .prepare_cached(
                        "INSERT INTO hypotheses (
                             id, target, title, status, deep_required,
                             updated_at_revision, payload_json
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    )
                    .map_err(sqlite_err)?;
                for hyp in state.hypotheses.values() {
                    upsert_hypothesis_row(&mut stmt, hyp)?;
                    rows_upserted += 1;
                }
            }
        } else {
            // 1. Incremental `attempts` delta upserts + removed-ID cleanup
            {
                let mut existing: BTreeMap<String, u64> = BTreeMap::new();
                {
                    let mut q = tx
                        .prepare_cached("SELECT id, updated_at_revision FROM attempts")
                        .map_err(sqlite_err)?;
                    let mut rows = q.query([]).map_err(sqlite_err)?;
                    while let Some(r) = rows.next().map_err(sqlite_err)? {
                        let id: String = r.get(0).map_err(sqlite_err)?;
                        let urev: i64 = r.get(1).map_err(sqlite_err)?;
                        existing.insert(id, urev.max(0) as u64);
                    }
                }
                {
                    let mut del = tx
                        .prepare_cached("DELETE FROM attempts WHERE id = ?1")
                        .map_err(sqlite_err)?;
                    for id in existing.keys() {
                        if !state.attempts.contains_key(id) {
                            del.execute(params![id]).map_err(sqlite_err)?;
                            rows_deleted += 1;
                        }
                    }
                }
                let mut stmt = tx
                    .prepare_cached(
                        "INSERT OR REPLACE INTO attempts (
                             id, intent_id, hypothesis_id, parent_attempt_id, worker_id, actor,
                             model_route, status, outcome, started_at_ms, finished_at_ms,
                             tool_call_count, total_tokens, attribution_confidence,
                             updated_at_revision, payload_json
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
                    )
                    .map_err(sqlite_err)?;
                for att in state.attempts.values() {
                    if att.updated_at_revision > prev_rev
                        || existing.get(&att.id).copied() != Some(att.updated_at_revision)
                    {
                        upsert_attempt_row(&mut stmt, att)?;
                        rows_upserted += 1;
                    }
                }
            }

            // 2. Incremental `executions` delta upserts + removed-ID cleanup
            {
                let mut existing: BTreeMap<String, (String, Option<i64>)> = BTreeMap::new();
                {
                    let mut q = tx
                        .prepare_cached("SELECT id, status, finished_at_ms FROM executions")
                        .map_err(sqlite_err)?;
                    let mut rows = q.query([]).map_err(sqlite_err)?;
                    while let Some(r) = rows.next().map_err(sqlite_err)? {
                        let id: String = r.get(0).map_err(sqlite_err)?;
                        let st: String = r.get(1).map_err(sqlite_err)?;
                        let fin: Option<i64> = r.get(2).map_err(sqlite_err)?;
                        existing.insert(id, (st, fin));
                    }
                }
                {
                    let mut del = tx
                        .prepare_cached("DELETE FROM executions WHERE id = ?1")
                        .map_err(sqlite_err)?;
                    for id in existing.keys() {
                        if !state.executions.contains_key(id) {
                            del.execute(params![id]).map_err(sqlite_err)?;
                            rows_deleted += 1;
                        }
                    }
                }
                let mut stmt = tx
                    .prepare_cached(
                        "INSERT OR REPLACE INTO executions (
                             id, attempt_id, intent_id, actor, actor_id, tool, target,
                             status, started_at_ms, finished_at_ms, payload_json
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                    )
                    .map_err(sqlite_err)?;
                for exec in state.executions.values() {
                    let status_s = serde_json::to_value(exec.status)?
                        .as_str()
                        .unwrap_or("succeeded")
                        .to_string();
                    let fin_i64 = exec.finished_at_ms.map(|v| v as i64);
                    let unchanged = existing
                        .get(&exec.id)
                        .is_some_and(|(st, fin)| st == &status_s && *fin == fin_i64);
                    if !unchanged {
                        upsert_execution_row(&mut stmt, exec, &status_s)?;
                        rows_upserted += 1;
                    }
                }
            }

            // 3. Incremental `endpoints` delta upserts + evicted-key cleanup
            {
                let mut existing: BTreeMap<String, (u64, Option<String>)> = BTreeMap::new();
                let check_fault_origins = !state.origin_fault_baselines.is_empty();
                {
                    let sql = if check_fault_origins {
                        "SELECT key, last_seen_revision, origin, payload_json FROM endpoints"
                    } else {
                        "SELECT key, last_seen_revision FROM endpoints"
                    };
                    let mut q = tx.prepare_cached(sql).map_err(sqlite_err)?;
                    let mut rows = q.query([]).map_err(sqlite_err)?;
                    while let Some(r) = rows.next().map_err(sqlite_err)? {
                        let key: String = r.get(0).map_err(sqlite_err)?;
                        let lrev: i64 = r.get(1).map_err(sqlite_err)?;
                        let fault_payload = if check_fault_origins {
                            let orig: String = r.get(2).map_err(sqlite_err)?;
                            if state.origin_fault_baselines.contains_key(&orig) {
                                Some(r.get::<_, String>(3).map_err(sqlite_err)?)
                            } else {
                                None
                            }
                        } else {
                            None
                        };
                        existing.insert(key, (lrev.max(0) as u64, fault_payload));
                    }
                }
                {
                    let mut del = tx
                        .prepare_cached("DELETE FROM endpoints WHERE key = ?1")
                        .map_err(sqlite_err)?;
                    for key in existing.keys() {
                        if !state.endpoints.contains_key(key) {
                            del.execute(params![key]).map_err(sqlite_err)?;
                            rows_deleted += 1;
                        }
                    }
                }
                let mut stmt = tx
                    .prepare_cached(
                        "INSERT OR REPLACE INTO endpoints (
                             key, origin, path_template, first_seen_revision,
                             last_seen_revision, denied_attempts, payload_json
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    )
                    .map_err(sqlite_err)?;
                for node in state.endpoints.values() {
                    let existing_entry = existing.get(&node.key);
                    let rev_dirty = node.last_seen_revision > prev_rev
                        || existing_entry.map(|(r, _)| *r) != Some(node.last_seen_revision);
                    if rev_dirty {
                        let payload_json = serde_json::to_string(node)?;
                        upsert_endpoint_row(&mut stmt, node, &payload_json)?;
                        rows_upserted += 1;
                    } else if state.origin_fault_baselines.contains_key(&node.origin) {
                        let payload_json = serde_json::to_string(node)?;
                        let same = existing_entry
                            .and_then(|(_, p)| p.as_deref())
                            .is_some_and(|p| p == payload_json);
                        if !same {
                            upsert_endpoint_row(&mut stmt, node, &payload_json)?;
                            rows_upserted += 1;
                        }
                    }
                }
            }

            // 4. Incremental `evidence_links` tail append (`prev_ev_count..len`)
            if state.evidence_links.len() > prev_ev_count {
                let mut stmt = tx
                    .prepare_cached(
                        "INSERT OR REPLACE INTO evidence_links (
                             seq, attempt_id, execution_id, artifact_hash, relation,
                             subject_kind, subject_id, note, payload_json
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                    )
                    .map_err(sqlite_err)?;
                for (seq, link) in state.evidence_links.iter().enumerate().skip(prev_ev_count) {
                    upsert_evidence_link_row(&mut stmt, seq, link)?;
                    rows_upserted += 1;
                }
            }

            // 5. Incremental `findings` payload-diff upserts + removed-ID cleanup
            {
                let mut existing: BTreeMap<String, String> = BTreeMap::new();
                {
                    let mut q = tx
                        .prepare_cached("SELECT id, payload_json FROM findings")
                        .map_err(sqlite_err)?;
                    let mut rows = q.query([]).map_err(sqlite_err)?;
                    while let Some(r) = rows.next().map_err(sqlite_err)? {
                        let id: String = r.get(0).map_err(sqlite_err)?;
                        let payload: String = r.get(1).map_err(sqlite_err)?;
                        existing.insert(id, payload);
                    }
                }
                {
                    let mut del = tx
                        .prepare_cached("DELETE FROM findings WHERE id = ?1")
                        .map_err(sqlite_err)?;
                    for id in existing.keys() {
                        if !state.findings.contains_key(id) {
                            del.execute(params![id]).map_err(sqlite_err)?;
                            rows_deleted += 1;
                        }
                    }
                }
                let mut stmt = tx
                    .prepare_cached(
                        "INSERT OR REPLACE INTO findings (
                             id, title, class, severity, status, target,
                             attempt_id, hypothesis_id, proposed_at_revision, payload_json
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                    )
                    .map_err(sqlite_err)?;
                for finding in state.findings.values() {
                    let payload_json = serde_json::to_string(finding)?;
                    if existing.get(&finding.id).map(String::as_str) != Some(payload_json.as_str())
                    {
                        upsert_finding_row(&mut stmt, finding, &payload_json)?;
                        rows_upserted += 1;
                    }
                }
            }

            // 6. Incremental `hypotheses` revision-delta upserts + removed-ID cleanup
            {
                let mut existing: BTreeMap<String, u64> = BTreeMap::new();
                {
                    let mut q = tx
                        .prepare_cached("SELECT id, updated_at_revision FROM hypotheses")
                        .map_err(sqlite_err)?;
                    let mut rows = q.query([]).map_err(sqlite_err)?;
                    while let Some(r) = rows.next().map_err(sqlite_err)? {
                        let id: String = r.get(0).map_err(sqlite_err)?;
                        let urev: i64 = r.get(1).map_err(sqlite_err)?;
                        existing.insert(id, urev.max(0) as u64);
                    }
                }
                {
                    let mut del = tx
                        .prepare_cached("DELETE FROM hypotheses WHERE id = ?1")
                        .map_err(sqlite_err)?;
                    for id in existing.keys() {
                        if !state.hypotheses.contains_key(id) {
                            del.execute(params![id]).map_err(sqlite_err)?;
                            rows_deleted += 1;
                        }
                    }
                }
                let mut stmt = tx
                    .prepare_cached(
                        "INSERT OR REPLACE INTO hypotheses (
                             id, target, title, status, deep_required,
                             updated_at_revision, payload_json
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    )
                    .map_err(sqlite_err)?;
                for hyp in state.hypotheses.values() {
                    if hyp.updated_at_revision > prev_rev
                        || existing.get(&hyp.id).copied() != Some(hyp.updated_at_revision)
                    {
                        upsert_hypothesis_row(&mut stmt, hyp)?;
                        rows_upserted += 1;
                    }
                }
            }
        }

        // Pre-commit hook (allows verifying rollback-on-error/busy before watermark advances).
        pre_commit()?;

        tx.execute(
            "INSERT INTO meta (id, case_id, last_successful_revision, head_hash, schema_version)
             VALUES (1, ?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET
                 case_id = excluded.case_id,
                 last_successful_revision = excluded.last_successful_revision,
                 head_hash = excluded.head_hash,
                 schema_version = excluded.schema_version",
            params![
                state.case_id,
                state.revision as i64,
                state.head_hash,
                PROJECTION_SQLITE_SCHEMA_VERSION
            ],
        )
        .map_err(sqlite_err)?;

        tx.commit().map_err(sqlite_err)?;
        tighten_wal_sidecar_permissions(&self.db_path)?;
        Ok(ProjectionSyncStats {
            revision: state.revision,
            head_hash: state.head_hash.clone(),
            full_rebuild: !can_incremental,
            rows_upserted,
            rows_deleted,
        })
    }

    pub fn table_counts(&self) -> Result<ProjectionSqliteCounts> {
        let conn = self.open_connection()?;
        let count_of = |table: &str| -> Result<usize> {
            let sql = format!("SELECT COUNT(*) FROM {table}");
            let n: i64 = conn.query_row(&sql, [], |r| r.get(0)).map_err(sqlite_err)?;
            Ok(n.max(0) as usize)
        };
        Ok(ProjectionSqliteCounts {
            attempts: count_of("attempts")?,
            executions: count_of("executions")?,
            endpoints: count_of("endpoints")?,
            evidence_links: count_of("evidence_links")?,
            findings: count_of("findings")?,
            hypotheses: count_of("hypotheses")?,
        })
    }

    /// Canonical BLAKE3 content digest across `meta` and all six indexed projection tables,
    /// enabling deterministic delete-and-rebuild equivalence assertions (`11.2`, `v4.5` `G-02`).
    pub fn snapshot_digest(&self) -> Result<String> {
        let conn = self.open_connection()?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"holmes-v4-projection-sqlite-snapshot\0");

        let meta_row = Self::read_meta(&conn)?;
        hasher.update(&serde_json::to_vec(&meta_row)?);

        for sql in [
            "SELECT id, payload_json FROM attempts ORDER BY id ASC",
            "SELECT id, payload_json FROM executions ORDER BY id ASC",
            "SELECT key, payload_json FROM endpoints ORDER BY key ASC",
            "SELECT CAST(seq AS TEXT), payload_json FROM evidence_links ORDER BY seq ASC",
            "SELECT id, payload_json FROM findings ORDER BY id ASC",
            "SELECT id, payload_json FROM hypotheses ORDER BY id ASC",
        ] {
            let mut stmt = conn.prepare(sql).map_err(sqlite_err)?;
            let mut rows = stmt.query([]).map_err(sqlite_err)?;
            while let Some(row) = rows.next().map_err(sqlite_err)? {
                let k: String = row.get(0).map_err(sqlite_err)?;
                let p: String = row.get(1).map_err(sqlite_err)?;
                hasher.update(&(k.len() as u64).to_le_bytes());
                hasher.update(k.as_bytes());
                hasher.update(&(p.len() as u64).to_le_bytes());
                hasher.update(p.as_bytes());
            }
        }
        Ok(hasher.finalize().to_hex().to_string())
    }

    /// Query executions belonging to `attempt_id` ordered by `(started_at_ms ASC, id ASC)` via `idx_executions_attempt`.
    pub fn query_executions_for_attempt(&self, attempt_id: &str) -> Result<Vec<ExecutionRecord>> {
        let conn = self.open_connection()?;
        let mut stmt = conn
            .prepare(
                "SELECT payload_json FROM executions
                 WHERE attempt_id = ?1
                 ORDER BY started_at_ms ASC, id ASC",
            )
            .map_err(sqlite_err)?;
        let mut rows = stmt.query(params![attempt_id]).map_err(sqlite_err)?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(sqlite_err)? {
            let json_s: String = row.get(0).map_err(sqlite_err)?;
            out.push(serde_json::from_str(&json_s)?);
        }
        Ok(out)
    }

    /// Query executions belonging to `intent_id` ordered by `(started_at_ms ASC, id ASC)` via `idx_executions_intent`.
    pub fn query_executions_for_intent(&self, intent_id: &str) -> Result<Vec<ExecutionRecord>> {
        let conn = self.open_connection()?;
        let mut stmt = conn
            .prepare(
                "SELECT payload_json FROM executions
                 WHERE intent_id = ?1
                 ORDER BY started_at_ms ASC, id ASC",
            )
            .map_err(sqlite_err)?;
        let mut rows = stmt.query(params![intent_id]).map_err(sqlite_err)?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(sqlite_err)? {
            let json_s: String = row.get(0).map_err(sqlite_err)?;
            out.push(serde_json::from_str(&json_s)?);
        }
        Ok(out)
    }

    /// Query attempts belonging to `intent_id` ordered by `(started_at_ms ASC, id ASC)` via `idx_attempts_intent`.
    pub fn query_attempts_for_intent(&self, intent_id: &str) -> Result<Vec<Attempt>> {
        let conn = self.open_connection()?;
        let mut stmt = conn
            .prepare(
                "SELECT payload_json FROM attempts
                 WHERE intent_id = ?1
                 ORDER BY started_at_ms ASC, id ASC",
            )
            .map_err(sqlite_err)?;
        let mut rows = stmt.query(params![intent_id]).map_err(sqlite_err)?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(sqlite_err)? {
            let json_s: String = row.get(0).map_err(sqlite_err)?;
            out.push(serde_json::from_str(&json_s)?);
        }
        Ok(out)
    }

    /// Query `EvidenceLink`s targeting `subject` (optionally filtered by `relation`) via `idx_evidence_subject`.
    pub fn query_evidence_for_subject(
        &self,
        subject: &EvidenceSubject,
        relation: Option<EvidenceRelation>,
    ) -> Result<Vec<EvidenceLink>> {
        let conn = self.open_connection()?;
        let mut out = Vec::new();
        if let Some(rel) = relation {
            let mut stmt = conn
                .prepare(
                    "SELECT payload_json FROM evidence_links
                     WHERE subject_kind = ?1 AND subject_id = ?2 AND relation = ?3
                     ORDER BY seq ASC",
                )
                .map_err(sqlite_err)?;
            let mut rows = stmt
                .query(params![
                    subject.kind_str(),
                    subject.subject_id(),
                    rel.as_str()
                ])
                .map_err(sqlite_err)?;
            while let Some(row) = rows.next().map_err(sqlite_err)? {
                let json_s: String = row.get(0).map_err(sqlite_err)?;
                out.push(serde_json::from_str(&json_s)?);
            }
        } else {
            let mut stmt = conn
                .prepare(
                    "SELECT payload_json FROM evidence_links
                     WHERE subject_kind = ?1 AND subject_id = ?2
                     ORDER BY seq ASC",
                )
                .map_err(sqlite_err)?;
            let mut rows = stmt
                .query(params![subject.kind_str(), subject.subject_id()])
                .map_err(sqlite_err)?;
            while let Some(row) = rows.next().map_err(sqlite_err)? {
                let json_s: String = row.get(0).map_err(sqlite_err)?;
                out.push(serde_json::from_str(&json_s)?);
            }
        }
        Ok(out)
    }

    /// Query `EvidenceLink`s referencing `artifact_hash` via `idx_evidence_artifact`.
    pub fn query_evidence_for_artifact(&self, artifact_hash: &str) -> Result<Vec<EvidenceLink>> {
        let conn = self.open_connection()?;
        let mut stmt = conn
            .prepare(
                "SELECT payload_json FROM evidence_links
                 WHERE artifact_hash = ?1
                 ORDER BY seq ASC",
            )
            .map_err(sqlite_err)?;
        let mut rows = stmt.query(params![artifact_hash]).map_err(sqlite_err)?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(sqlite_err)? {
            let json_s: String = row.get(0).map_err(sqlite_err)?;
            out.push(serde_json::from_str(&json_s)?);
        }
        Ok(out)
    }

    /// Query `EndpointCoverageNode`s for `origin` ordered by `path_template ASC` via `idx_endpoints_origin`.
    pub fn query_endpoints_for_origin(&self, origin: &str) -> Result<Vec<EndpointCoverageNode>> {
        let conn = self.open_connection()?;
        let mut stmt = conn
            .prepare(
                "SELECT payload_json FROM endpoints
                 WHERE origin = ?1
                 ORDER BY path_template ASC",
            )
            .map_err(sqlite_err)?;
        let mut rows = stmt.query(params![origin]).map_err(sqlite_err)?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(sqlite_err)? {
            let json_s: String = row.get(0).map_err(sqlite_err)?;
            out.push(serde_json::from_str(&json_s)?);
        }
        Ok(out)
    }

    /// Query aggregated findings summary and ordered findings list from `findings` (`v4.5` `G-02`).
    pub fn query_findings_summary(&self) -> Result<ProjectionFindingsSummary> {
        let conn = self.open_connection()?;
        let mut stmt = conn
            .prepare("SELECT severity, payload_json FROM findings ORDER BY id ASC")
            .map_err(sqlite_err)?;
        let mut rows = stmt.query([]).map_err(sqlite_err)?;
        let mut summary = ProjectionFindingsSummary::default();
        while let Some(row) = rows.next().map_err(sqlite_err)? {
            let sev_s: String = row.get(0).map_err(sqlite_err)?;
            let json_s: String = row.get(1).map_err(sqlite_err)?;
            let finding: Finding = serde_json::from_str(&json_s)?;
            summary.total += 1;
            match finding.status {
                FindingStatus::Candidate => {
                    summary.active += 1;
                    summary.candidate += 1;
                    *summary.by_severity.entry(sev_s).or_insert(0) += 1;
                }
                FindingStatus::Verified => {
                    summary.active += 1;
                    summary.verified += 1;
                    *summary.by_severity.entry(sev_s).or_insert(0) += 1;
                }
                FindingStatus::Signed => {
                    summary.active += 1;
                    summary.signed += 1;
                    *summary.by_severity.entry(sev_s).or_insert(0) += 1;
                }
                FindingStatus::Rejected => {
                    summary.rejected += 1;
                }
            }
            summary.findings.push(finding);
        }
        Ok(summary)
    }

    /// Query unresolved `deep_required` hypotheses (`Open | Active | Inconclusive`) via
    /// `idx_hypotheses_deep_status` (`v4.5` `G-02`).
    pub fn query_unresolved_deep_hypotheses(&self) -> Result<Vec<Hypothesis>> {
        let conn = self.open_connection()?;
        let mut stmt = conn
            .prepare(
                "SELECT payload_json FROM hypotheses
                 WHERE deep_required = 1
                   AND status IN ('open', 'active', 'inconclusive')
                 ORDER BY id ASC",
            )
            .map_err(sqlite_err)?;
        let mut rows = stmt.query([]).map_err(sqlite_err)?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(sqlite_err)? {
            let json_s: String = row.get(0).map_err(sqlite_err)?;
            out.push(serde_json::from_str(&json_s)?);
        }
        Ok(out)
    }
}
