//! Process-wide true-LRU incremental tail-replay cache for `CaseStore`.
//!
//! Avoids re-parsing and re-folding the entire `events.jsonl` log on every
//! dashboard poll, worker lens fetch, or SSE tick:
//! - Cache hit (same inode + byte length + mtime): O(1) `Arc` clone.
//! - Append-only growth (same inode + larger length + prior bytes ending on `\n`):
//!   seeks directly to `cached_len`, parses only the new tail lines, verifies
//!   the hash chain continuously, and folds incrementally!
//! - Truncation, replacement, symlink swap, or parse error: falls back to full
//!   fail-closed replay from byte 0.

use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::UNIX_EPOCH;

use crate::events::LedgerEntry;
use crate::projection::{
    CaseOverview, EventRecordView, build_case_overview, extract_event_record_view,
};
use crate::state::CaseState;
use crate::{Error, Result};

const MAX_CACHED_CASES: usize = 64;

/// Process-wide revision pulse listener invoked (outside all cache/observer locks) whenever
/// a Case ledger advances in memory or via incremental tail-replay (`#101`).
pub type RevisionCallback = Arc<dyn Fn(u64) + Send + Sync>;

/// RAII handle that unregisters a [`RevisionCallback`] from the process-wide observer registry on drop.
pub struct RevisionSubscription {
    key: PathBuf,
    id: u64,
}

impl std::fmt::Debug for RevisionSubscription {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RevisionSubscription")
            .field("key", &self.key)
            .field("id", &self.id)
            .finish()
    }
}

impl Drop for RevisionSubscription {
    fn drop(&mut self) {
        let mut guard = observer_map().write().unwrap_or_else(|e| e.into_inner());
        let remove_entry = if let Some(list) = guard.get_mut(&self.key) {
            list.retain(|(id, _)| *id != self.id);
            list.is_empty()
        } else {
            false
        };
        if remove_entry {
            guard.remove(&self.key);
        }
    }
}

static NEXT_OBSERVER_ID: AtomicU64 = AtomicU64::new(1);

type ObserverEntry = (u64, RevisionCallback);

fn observer_map() -> &'static RwLock<HashMap<PathBuf, Vec<ObserverEntry>>> {
    static OBSERVERS: OnceLock<RwLock<HashMap<PathBuf, Vec<ObserverEntry>>>> = OnceLock::new();
    OBSERVERS.get_or_init(|| RwLock::new(HashMap::new()))
}

pub(crate) fn subscribe_revision_callback(
    log_path: &Path,
    cb: RevisionCallback,
) -> RevisionSubscription {
    let key = cache_key(log_path);
    let id = NEXT_OBSERVER_ID.fetch_add(1, Ordering::Relaxed);
    let mut guard = observer_map().write().unwrap_or_else(|e| e.into_inner());
    guard.entry(key.clone()).or_default().push((id, cb));
    RevisionSubscription { key, id }
}

fn notify_revision_observers(key: &Path, revision: u64) {
    let callbacks: Vec<RevisionCallback> = {
        let guard = observer_map().read().unwrap_or_else(|e| e.into_inner());
        guard
            .get(key)
            .map(|list| list.iter().map(|(_, cb)| Arc::clone(cb)).collect())
            .unwrap_or_default()
    };
    for cb in callbacks {
        cb(revision);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileStamp {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    len: u64,
    mtime_nanos: u128,
}

impl FileStamp {
    fn from_metadata(meta: &std::fs::Metadata) -> Self {
        let mtime_nanos = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        Self {
            #[cfg(unix)]
            dev: std::os::unix::fs::MetadataExt::dev(meta),
            #[cfg(unix)]
            ino: std::os::unix::fs::MetadataExt::ino(meta),
            len: meta.len(),
            mtime_nanos,
        }
    }

    fn same_file(&self, other: &Self) -> bool {
        #[cfg(unix)]
        {
            self.dev == other.dev && self.ino == other.ino
        }
        #[cfg(not(unix))]
        {
            let _ = other;
            true
        }
    }
}

#[derive(Clone)]
struct CachedLedger {
    stamp: FileStamp,
    line_count: usize,
    state: Arc<CaseState>,
    events: Arc<Vec<EventRecordView>>,
    overview: Arc<OnceLock<CaseOverview>>,
    last_used: Arc<AtomicU64>,
}

static ACCESS_TICK: AtomicU64 = AtomicU64::new(1);

fn next_tick() -> u64 {
    ACCESS_TICK.fetch_add(1, Ordering::Relaxed)
}

fn cache_map() -> &'static RwLock<HashMap<PathBuf, CachedLedger>> {
    static CACHE: OnceLock<RwLock<HashMap<PathBuf, CachedLedger>>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

/// Canonicalize the parent directory while preserving the leaf filename so
/// symlink swaps or relative aliases never collide in cache (walking existing
/// ancestors when the case directory has not been created yet).
pub(crate) fn cache_key(log_path: &Path) -> PathBuf {
    if let (Some(parent), Some(name)) = (log_path.parent(), log_path.file_name()) {
        if let Ok(canon_parent) = std::fs::canonicalize(parent) {
            return canon_parent.join(name);
        }
        let mut cur = parent;
        while let Some(anc) = cur.parent() {
            if let Ok(canon_anc) = std::fs::canonicalize(anc)
                && let Ok(rel) = log_path.strip_prefix(anc)
            {
                return canon_anc.join(rel);
            }
            cur = anc;
        }
    }
    log_path.to_path_buf()
}

pub(crate) fn invalidate(log_path: &Path) {
    let key = cache_key(log_path);
    if let Ok(mut guard) = cache_map().write() {
        guard.remove(&key);
    }
}

/// Update the in-process LRU cache directly after an atomic append using the already-validated
/// `next_state` and `entry`, avoiding a redundant second `CaseState::clone()`, disk re-read,
/// JSON re-parse, and BLAKE3 re-hash on every write!
pub(crate) fn update_after_append(
    log_path: &Path,
    file: &File,
    prev_views: &Arc<Vec<EventRecordView>>,
    entry: &LedgerEntry,
    next_state: CaseState,
) -> Result<Arc<CaseState>> {
    let meta = file.metadata()?;
    let stamp = FileStamp::from_metadata(&meta);
    let key = cache_key(log_path);
    let mut views = Vec::with_capacity(prev_views.len() + 1);
    views.extend(prev_views.iter().cloned());
    views.push(extract_event_record_view(entry));
    let line_count = views.len();
    let state_arc = Arc::new(next_state);
    let views_arc = Arc::new(views);
    let rev = state_arc.revision;
    store_cached(
        key.clone(),
        stamp,
        line_count,
        Arc::clone(&state_arc),
        views_arc,
    );
    notify_revision_observers(&key, rev);
    Ok(state_arc)
}

/// Update only the in-memory `CaseState` (e.g., transient worker lease expiry renewal)
/// without appending a noisy heartbeat line to `events.jsonl` or bumping `revision`.
pub(crate) fn update_in_memory(
    log_path: &Path,
    file: &File,
    prev_views: &Arc<Vec<EventRecordView>>,
    next_state: CaseState,
) -> Result<Arc<CaseState>> {
    let meta = file.metadata()?;
    let stamp = FileStamp::from_metadata(&meta);
    let key = cache_key(log_path);
    let line_count = cache_map()
        .read()
        .ok()
        .and_then(|g| g.get(&key).map(|c| c.line_count))
        .unwrap_or_else(|| prev_views.len());
    let state_arc = Arc::new(next_state);
    let rev = state_arc.revision;
    store_cached(
        key.clone(),
        stamp,
        line_count,
        Arc::clone(&state_arc),
        Arc::clone(prev_views),
    );
    notify_revision_observers(&key, rev);
    Ok(state_arc)
}

/// Return a lazily memoized `CaseOverview` for the current ledger stamp, computing
/// `build_case_overview` at most once per `(case, stamp/revision)` so `GET /api/cases`
/// and dashboard polls remain O(1) across idle/unchanged cases.
pub(crate) fn load_or_replay_overview(log_path: &Path, file: &mut File) -> Result<CaseOverview> {
    let meta = file.metadata()?;
    let stamp = FileStamp::from_metadata(&meta);
    let key = cache_key(log_path);

    let maybe_cached = {
        let guard = cache_map().read().ok();
        guard.and_then(|map| map.get(&key).cloned())
    };
    if let Some(cached) = maybe_cached
        && cached.stamp == stamp
    {
        cached.last_used.store(next_tick(), Ordering::Relaxed);
        if !cached.state.initialized {
            return Err(Error::NotInitialized);
        }
        let ov = cached
            .overview
            .get_or_init(|| build_case_overview(&cached.state, cached.events.last().cloned()));
        return Ok(ov.clone());
    }

    let (state, views) = load_or_replay(log_path, file)?;
    if !state.initialized {
        return Err(Error::NotInitialized);
    }
    let post_cached = {
        let guard = cache_map().read().ok();
        guard.and_then(|map| map.get(&key).cloned())
    };
    if let Some(cached) = post_cached
        && Arc::ptr_eq(&cached.state, &state)
    {
        let ov = cached
            .overview
            .get_or_init(|| build_case_overview(&cached.state, cached.events.last().cloned()));
        return Ok(ov.clone());
    }
    Ok(build_case_overview(&state, views.last().cloned()))
}

pub(crate) fn load_or_replay(
    log_path: &Path,
    file: &mut File,
) -> Result<(Arc<CaseState>, Arc<Vec<EventRecordView>>)> {
    let meta = file.metadata()?;
    let stamp = FileStamp::from_metadata(&meta);
    let key = cache_key(log_path);

    // 1. Fast read-locked hit check (exact stamp match).
    let maybe_cached = {
        let guard = cache_map().read().ok();
        guard.and_then(|map| map.get(&key).cloned())
    };
    if let Some(cached) = &maybe_cached
        && cached.stamp == stamp
    {
        cached.last_used.store(next_tick(), Ordering::Relaxed);
        return Ok((Arc::clone(&cached.state), Arc::clone(&cached.events)));
    }

    // 2. Incremental tail-replay when same file grew cleanly after a complete line.
    if let Some(cached) = maybe_cached
        && cached.stamp.same_file(&stamp)
        && stamp.len > cached.stamp.len
        && let Ok(Some((next_state, next_events, next_lines))) =
            try_tail_replay(file, &cached, stamp.len)
    {
        let prev_rev = cached.state.revision;
        let new_rev = next_state.revision;
        let state = Arc::new(next_state);
        let events = Arc::new(next_events);
        store_cached(
            key.clone(),
            stamp,
            next_lines,
            Arc::clone(&state),
            Arc::clone(&events),
        );
        if new_rev > prev_rev {
            notify_revision_observers(&key, new_rev);
        }
        return Ok((state, events));
    }

    // 3. Full fail-closed replay from byte 0.
    file.seek(SeekFrom::Start(0))?;
    let mut raw = Vec::with_capacity(stamp.len as usize);
    file.read_to_end(&mut raw)?;
    let text = std::str::from_utf8(&raw).map_err(|_| Error::Corrupt {
        line: 1,
        reason: "events.jsonl is not valid UTF-8".into(),
    })?;

    let mut state = CaseState::default();
    let mut views = Vec::new();
    let mut line_count = 0usize;
    for (idx, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        line_count = idx + 1;
        let entry: LedgerEntry = serde_json::from_str(line).map_err(|e| Error::Corrupt {
            line: line_count,
            reason: format!("invalid JSON: {e}"),
        })?;
        if !LedgerEntry::verify_raw_line(line)? && !entry.verify_hash()? {
            return Err(Error::Corrupt {
                line: line_count,
                reason: "entry hash verification failed".into(),
            });
        }
        state
            .apply_replay_with_raw(&entry, Some(line))
            .map_err(|e| Error::Corrupt {
                line: line_count,
                reason: e.to_string(),
            })?;
        views.push(extract_event_record_view(&entry));
    }

    apply_lease_sidecar(log_path, &mut state);
    state.active_clock.record_cold_boot_gap(
        crate::unix_millis(),
        state.operational_state == crate::model::CaseOperationalState::Active,
    );

    let state = Arc::new(state);
    let events = Arc::new(views);
    // Only cache when the file ends cleanly on a newline (or is empty) so
    // a future tail-replay starts strictly on a line boundary.
    if raw.is_empty() || raw.ends_with(b"\n") {
        store_cached(
            key,
            stamp,
            line_count,
            Arc::clone(&state),
            Arc::clone(&events),
        );
    }
    Ok((state, events))
}

fn try_tail_replay(
    file: &mut File,
    cached: &CachedLedger,
    new_len: u64,
) -> Result<Option<(CaseState, Vec<EventRecordView>, usize)>> {
    file.seek(SeekFrom::Start(cached.stamp.len))?;
    let mut tail = Vec::with_capacity((new_len - cached.stamp.len) as usize);
    file.read_to_end(&mut tail)?;
    if !tail.ends_with(b"\n") {
        return Ok(None);
    }
    let Ok(text) = std::str::from_utf8(&tail) else {
        return Ok(None);
    };
    let mut state = (*cached.state).clone();
    let mut views = (*cached.events).clone();
    let mut line_no = cached.line_count;
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        line_no += 1;
        let entry: LedgerEntry = serde_json::from_str(line).map_err(|e| Error::Corrupt {
            line: line_no,
            reason: format!("invalid JSON in tail: {e}"),
        })?;
        if !LedgerEntry::verify_raw_line(line)? && !entry.verify_hash()? {
            return Err(Error::Corrupt {
                line: line_no,
                reason: "entry hash verification failed in tail".into(),
            });
        }
        state
            .apply_replay_with_raw(&entry, Some(line))
            .map_err(|e| Error::Corrupt {
                line: line_no,
                reason: e.to_string(),
            })?;
        views.push(extract_event_record_view(&entry));
    }
    Ok(Some((state, views, line_no)))
}

fn store_cached(
    key: PathBuf,
    stamp: FileStamp,
    line_count: usize,
    state: Arc<CaseState>,
    events: Arc<Vec<EventRecordView>>,
) {
    if let Ok(mut guard) = cache_map().write() {
        if guard.len() >= MAX_CACHED_CASES
            && !guard.contains_key(&key)
            && let Some(evict_key) = guard
                .iter()
                .min_by_key(|(_, entry)| entry.last_used.load(Ordering::Relaxed))
                .map(|(k, _)| k.clone())
        {
            guard.remove(&evict_key);
        }
        guard.insert(
            key,
            CachedLedger {
                stamp,
                line_count,
                state,
                events,
                overview: Arc::new(OnceLock::new()),
                last_used: Arc::new(AtomicU64::new(next_tick())),
            },
        );
    }
}

fn lease_sidecar_path(log_path: &Path) -> Option<PathBuf> {
    log_path.parent().map(|dir| dir.join("leases.json"))
}

pub(crate) fn persist_lease_sidecar(
    log_path: &Path,
    intent_id: &str,
    worker_id: &str,
    lease_expires_at_ms: u64,
    now_ms: u64,
) {
    let Some(sidecar) = lease_sidecar_path(log_path) else {
        return;
    };
    if std::fs::symlink_metadata(&sidecar)
        .ok()
        .is_some_and(|m| m.file_type().is_symlink())
    {
        return;
    }
    let mut map: std::collections::BTreeMap<String, (String, u64)> = std::fs::read(&sidecar)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    map.retain(|_, (_, exp)| *exp > now_ms);
    map.insert(
        intent_id.to_string(),
        (worker_id.to_string(), lease_expires_at_ms),
    );
    if let Ok(bytes) = serde_json::to_vec(&map) {
        let tmp = sidecar.with_extension("json.tmp");
        if std::fs::write(&tmp, &bytes).is_ok() {
            let _ = std::fs::rename(&tmp, &sidecar);
        }
    }
}

fn apply_lease_sidecar(log_path: &Path, state: &mut CaseState) {
    let Some(sidecar) = lease_sidecar_path(log_path) else {
        return;
    };
    if std::fs::symlink_metadata(&sidecar)
        .ok()
        .is_some_and(|m| m.file_type().is_symlink())
    {
        return;
    }
    let Ok(bytes) = std::fs::read(&sidecar) else {
        return;
    };
    let Ok(map) =
        serde_json::from_slice::<std::collections::BTreeMap<String, (String, u64)>>(&bytes)
    else {
        return;
    };
    for (intent_id, (worker_id, expires_at)) in map {
        if let Some(it) = state.intents.get_mut(&intent_id)
            && it.status == crate::IntentStatus::Claimed
            && it.claimed_by.as_deref() == Some(worker_id.as_str())
        {
            let prev = it.lease_expires_at_ms.unwrap_or(0);
            if expires_at > prev {
                it.lease_expires_at_ms = Some(expires_at);
            }
        }
    }
}
