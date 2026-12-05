//! Operator-curated, private cross-Case prior memory store (Mind Palace).
//!
//! Entries carry reusable vulnerability mechanisms (`EpisodicCard`) or
//! historical investigation hints, strictly filtered by ACL (`allowed_case_ids`),
//! TTL expiration, and revocation. Everything imported from Mind Palace stays a
//! **prior** — never current-Case evidence, never scope expansion, and never
//! execution authorization.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use fs2::FileExt;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::model::FindingClass;
use crate::{
    Error, MAX_SUMMARY_BYTES, MAX_TEXT_BYTES, Result, ensure, unix_millis, valid_id, valid_text,
};

const MAX_INDEX_BYTES: usize = 4 * 1024 * 1024;
const MAX_ENTRIES: usize = 1024;
const DAY_MS: u64 = 24 * 60 * 60 * 1000;

/// Reusable cross-target mechanism card distilled from a verified investigation.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct EpisodicCard {
    pub id: String,
    pub title: String,
    pub class: FindingClass,
    /// Abstract mechanism pattern (e.g. "async worker lacks state CAS after HTTP entry check").
    pub mechanism: String,
    /// Security invariant violated by this pattern.
    pub invariant_pattern: String,
    /// Key signals / observables to look for in a new target.
    #[serde(default)]
    pub signals: Vec<String>,
    /// Suggested verification strategy / probe synthesis template.
    pub verification_hint: String,
    #[serde(default)]
    pub tags: BTreeSet<String>,
    pub source_case_id: String,
    pub published_at_ms: u64,
}

impl EpisodicCard {
    pub fn validate(&self) -> Result<()> {
        ensure(valid_id(&self.id), "episodic card id is invalid")?;
        ensure(
            valid_text(&self.title, 256),
            "episodic card title is invalid",
        )?;
        ensure(
            valid_text(&self.mechanism, MAX_TEXT_BYTES),
            "episodic card mechanism is invalid",
        )?;
        ensure(
            valid_text(&self.invariant_pattern, MAX_SUMMARY_BYTES),
            "episodic card invariant_pattern is invalid",
        )?;
        ensure(
            valid_text(&self.verification_hint, MAX_TEXT_BYTES),
            "episodic card verification_hint is invalid",
        )?;
        ensure(self.tags.len() <= 16, "episodic card tags exceed 16")?;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MindPalaceKind {
    EpisodicCard,
    HistoricalHint,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct MindPalaceEntry {
    pub id: String,
    pub kind: MindPalaceKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_hint: Option<String>,
    pub card: EpisodicCard,
    /// Empty set means accessible to all Cases linking this Mind Palace; non-empty restricts strictly to listed Case IDs.
    #[serde(default)]
    pub allowed_case_ids: BTreeSet<String>,
    pub published_at_ms: u64,
    pub expires_at_ms: u64,
    #[serde(default)]
    pub revoked: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct MindPalaceHit {
    pub id: String,
    pub kind: MindPalaceKind,
    pub title: String,
    pub class: FindingClass,
    pub mechanism: String,
    pub invariant_pattern: String,
    pub tags: BTreeSet<String>,
    pub source_case_id: String,
    pub expires_at_ms: u64,
}

impl From<&MindPalaceEntry> for MindPalaceHit {
    fn from(entry: &MindPalaceEntry) -> Self {
        Self {
            id: entry.id.clone(),
            kind: entry.kind,
            title: entry.card.title.clone(),
            class: entry.card.class,
            mechanism: entry.card.mechanism.clone(),
            invariant_pattern: entry.card.invariant_pattern.clone(),
            tags: entry.card.tags.clone(),
            source_case_id: entry.card.source_case_id.clone(),
            expires_at_ms: entry.expires_at_ms,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct MindPalaceSearchQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class: Option<FindingClass>,
    #[serde(default)]
    pub limit: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct MindPalaceSearchResult {
    pub index_digest: String,
    pub hits: Vec<MindPalaceHit>,
    pub truncated: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct IndexDocument {
    schema_version: u32,
    entries: BTreeMap<String, MindPalaceEntry>,
    digest: String,
}

impl IndexDocument {
    fn empty() -> Self {
        let entries = BTreeMap::new();
        let digest = digest_entries(&entries).expect("empty mind palace serializes");
        Self {
            schema_version: 1,
            entries,
            digest,
        }
    }

    fn validate(&self) -> Result<()> {
        ensure(
            self.schema_version == 1
                && self.entries.len() <= MAX_ENTRIES
                && self.digest == digest_entries(&self.entries)?,
            "Mind Palace index is corrupt or exceeds bounds",
        )
    }
}

fn digest_entries(entries: &BTreeMap<String, MindPalaceEntry>) -> Result<String> {
    let bytes = serde_json::to_vec(entries)?;
    Ok(blake3::hash(&bytes).to_hex().to_string())
}

/// File-backed private Mind Palace store protected by advisory locking and integrity digests.
#[derive(Clone, Debug)]
pub struct MindPalaceStore {
    directory: PathBuf,
}

impl MindPalaceStore {
    pub fn new(directory: impl Into<PathBuf>) -> Self {
        Self {
            directory: directory.into(),
        }
    }

    pub fn directory(&self) -> &Path {
        &self.directory
    }

    fn index_path(&self) -> PathBuf {
        self.directory.join("index.json")
    }

    fn lock_path(&self) -> PathBuf {
        self.directory.join(".lock")
    }

    fn ensure_dir(&self) -> Result<()> {
        fs::create_dir_all(&self.directory)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&self.directory, fs::Permissions::from_mode(0o700))?;
        }
        Ok(())
    }

    fn open_lock(&self) -> Result<File> {
        self.ensure_dir()?;
        let mut opts = OpenOptions::new();
        opts.create(true).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        Ok(opts.open(self.lock_path())?)
    }

    fn load_unlocked(&self) -> Result<IndexDocument> {
        let path = self.index_path();
        if !path.exists() {
            return Ok(IndexDocument::empty());
        }
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = opts.open(&path)?;
        let meta = file.metadata()?;
        ensure(meta.is_file(), "Mind Palace index must be a regular file")?;
        ensure(
            meta.len() as usize <= MAX_INDEX_BYTES,
            "Mind Palace index exceeds size limit",
        )?;
        let mut bytes = Vec::with_capacity(meta.len() as usize);
        file.read_to_end(&mut bytes)?;
        let mut doc: IndexDocument = serde_json::from_slice(&bytes)?;
        ensure(
            doc.schema_version == 1 && doc.digest == digest_entries(&doc.entries)?,
            "Mind Palace index is corrupt or exceeds bounds",
        )?;
        if doc.entries.len() > MAX_ENTRIES {
            let now = unix_millis();
            doc.entries.retain(|_, e| e.expires_at_ms > now);
            if doc.entries.len() > MAX_ENTRIES {
                let excess = doc.entries.len() - MAX_ENTRIES;
                let mut revoked_ids: Vec<(u64, String)> = doc
                    .entries
                    .values()
                    .filter(|e| e.revoked)
                    .map(|e| (e.published_at_ms, e.id.clone()))
                    .collect();
                revoked_ids.sort();
                for (_, rid) in revoked_ids.into_iter().take(excess) {
                    doc.entries.remove(&rid);
                }
            }
        }
        doc.validate()?;
        Ok(doc)
    }

    fn save_unlocked(&self, doc: &mut IndexDocument) -> Result<()> {
        ensure(
            doc.entries.len() <= MAX_ENTRIES,
            "Mind Palace entry limit reached",
        )?;
        doc.digest = digest_entries(&doc.entries)?;
        let bytes = serde_json::to_vec_pretty(doc)?;
        ensure(
            bytes.len() <= MAX_INDEX_BYTES,
            "Mind Palace index exceeds size limit",
        )?;
        let tmp = self.directory.join(format!(
            ".index.tmp.{}.{}",
            std::process::id(),
            unix_millis()
        ));
        let mut opts = OpenOptions::new();
        opts.create(true).truncate(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = opts.open(&tmp)?;
        if let Err(err) = file.write_all(&bytes).and_then(|_| file.sync_data()) {
            let _ = fs::remove_file(&tmp);
            return Err(err.into());
        }
        if let Err(err) = fs::rename(&tmp, self.index_path()) {
            let _ = fs::remove_file(&tmp);
            return Err(err.into());
        }
        Ok(())
    }

    /// Publish an `EpisodicCard` into the Mind Palace with explicit ACL and retention TTL.
    /// Automatically prunes expired or revoked entries before checking capacity, and refuses
    /// to silently resurrect a previously revoked entry ID.
    pub fn publish(
        &self,
        kind: MindPalaceKind,
        card: EpisodicCard,
        target_hint: Option<String>,
        allowed_case_ids: BTreeSet<String>,
        ttl_days: u64,
    ) -> Result<MindPalaceHit> {
        card.validate()?;
        ensure(
            (1..=3650).contains(&ttl_days),
            "ttl_days must be in 1..=3650",
        )?;
        let lock = self.open_lock()?;
        lock.lock_exclusive()?;
        let mut doc = self.load_unlocked()?;
        let now = unix_millis();
        if let Some(existing) = doc.entries.get(&card.id)
            && existing.revoked
        {
            return Err(Error::Denied(format!(
                "Mind Palace entry '{}' was previously revoked; publish under a new card id",
                card.id
            )));
        }
        // Reclaim expired entries while preserving unexpired `revoked = true` tombstones (`#72`)
        // so revoking an entry ID and publishing another card never allows that revoked ID to
        // be silently resurrected before its TTL expires.
        doc.entries.retain(|_, e| e.expires_at_ms > now);
        let is_existing_active = doc
            .entries
            .get(&card.id)
            .is_some_and(|existing| !existing.revoked);
        if !is_existing_active && doc.entries.len() >= MAX_ENTRIES {
            let need_evict = (doc.entries.len() + 1).saturating_sub(MAX_ENTRIES);
            let mut revoked_ids: Vec<(u64, String)> = doc
                .entries
                .values()
                .filter(|e| e.revoked)
                .map(|e| (e.published_at_ms, e.id.clone()))
                .collect();
            revoked_ids.sort();
            for (_, rid) in revoked_ids.into_iter().take(need_evict) {
                doc.entries.remove(&rid);
            }
        }
        ensure(
            is_existing_active || doc.entries.len() < MAX_ENTRIES,
            "Mind Palace entry limit reached",
        )?;
        let expires_at_ms = now.saturating_add(ttl_days.saturating_mul(DAY_MS));
        let entry = MindPalaceEntry {
            id: card.id.clone(),
            kind,
            target_hint,
            card,
            allowed_case_ids,
            published_at_ms: now,
            expires_at_ms,
            revoked: false,
        };
        let hit = MindPalaceHit::from(&entry);
        doc.entries.insert(entry.id.clone(), entry);
        self.save_unlocked(&mut doc)?;
        Ok(hit)
    }

    /// Revoke an entry so future searches never return it.
    pub fn revoke(&self, entry_id: &str) -> Result<MindPalaceHit> {
        let lock = self.open_lock()?;
        lock.lock_exclusive()?;
        let mut doc = self.load_unlocked()?;
        let entry = doc
            .entries
            .get_mut(entry_id)
            .ok_or_else(|| Error::Denied(format!("Mind Palace entry '{entry_id}' not found")))?;
        entry.revoked = true;
        let hit = MindPalaceHit::from(&*entry);
        self.save_unlocked(&mut doc)?;
        Ok(hit)
    }

    /// Remove expired or revoked entries from the on-disk index.
    pub fn prune(&self) -> Result<usize> {
        let lock = self.open_lock()?;
        lock.lock_exclusive()?;
        let mut doc = self.load_unlocked()?;
        let now = unix_millis();
        let before = doc.entries.len();
        doc.entries
            .retain(|_, e| !e.revoked && e.expires_at_ms > now);
        let removed = before - doc.entries.len();
        if removed > 0 {
            self.save_unlocked(&mut doc)?;
        }
        Ok(removed)
    }

    /// Search entries visible to `case_id` respecting ACL, TTL, and revocation.
    pub fn search_for_case(
        &self,
        case_id: &str,
        query: &MindPalaceSearchQuery,
    ) -> Result<MindPalaceSearchResult> {
        let lock = self.open_lock()?;
        lock.lock_shared()?;
        let doc = self.load_unlocked()?;
        let now = unix_millis();
        let limit = if query.limit == 0 {
            20
        } else {
            query.limit.min(100)
        };
        let needle = query.text.as_deref().map(|s| s.to_ascii_lowercase());
        let mut matched: Vec<MindPalaceHit> = doc
            .entries
            .values()
            .filter(|e| {
                !e.revoked
                    && e.expires_at_ms > now
                    && (case_id == "*"
                        || e.allowed_case_ids.is_empty()
                        || e.allowed_case_ids.contains(case_id))
            })
            .filter(|e| query.class.is_none_or(|c| e.card.class == c))
            .filter(|e| query.tag.as_deref().is_none_or(|t| e.card.tags.contains(t)))
            .filter(|e| {
                needle.as_deref().is_none_or(|q| {
                    e.card.title.to_ascii_lowercase().contains(q)
                        || e.card.mechanism.to_ascii_lowercase().contains(q)
                        || e.card.invariant_pattern.to_ascii_lowercase().contains(q)
                })
            })
            .map(MindPalaceHit::from)
            .collect();
        let truncated = matched.len() > limit;
        matched.truncate(limit);
        Ok(MindPalaceSearchResult {
            index_digest: doc.digest,
            hits: matched,
            truncated,
        })
    }

    /// Resolve a full `EpisodicCard` for import into `case_id` after verifying ACL/TTL/revocation.
    pub fn resolve_card_for_case(&self, case_id: &str, entry_id: &str) -> Result<EpisodicCard> {
        let lock = self.open_lock()?;
        lock.lock_shared()?;
        let doc = self.load_unlocked()?;
        let now = unix_millis();
        let entry = doc
            .entries
            .get(entry_id)
            .ok_or_else(|| Error::Denied(format!("Mind Palace entry '{entry_id}' not found")))?;
        ensure(!entry.revoked, "Mind Palace entry has been revoked")?;
        ensure(entry.expires_at_ms > now, "Mind Palace entry has expired")?;
        ensure(
            entry.allowed_case_ids.is_empty() || entry.allowed_case_ids.contains(case_id),
            "Case is not authorized to import this Mind Palace entry",
        )?;
        Ok(entry.card.clone())
    }

    /// Snapshot all stored [`MindPalaceEntry`] records (preserving `allowed_case_ids`,
    /// `expires_at_ms`, and `revoked` metadata for cross-Case Estate Graph projection `#101`).
    pub fn entries(&self) -> Result<Vec<MindPalaceEntry>> {
        let lock = self.open_lock()?;
        lock.lock_shared()?;
        let doc = self.load_unlocked()?;
        Ok(doc.entries.into_values().collect())
    }

    /// Upsert a raw [`MindPalaceEntry`] with explicit `published_at_ms` and `expires_at_ms`
    /// (used by deterministic migration / retention tests and administrative imports).
    pub fn upsert_entry(&self, entry: MindPalaceEntry) -> Result<MindPalaceHit> {
        entry.card.validate()?;
        let lock = self.open_lock()?;
        lock.lock_exclusive()?;
        let mut doc = self.load_unlocked()?;
        ensure(
            doc.entries.contains_key(&entry.id) || doc.entries.len() < MAX_ENTRIES,
            "Mind Palace entry limit reached",
        )?;
        let hit = MindPalaceHit::from(&entry);
        doc.entries.insert(entry.id.clone(), entry);
        self.save_unlocked(&mut doc)?;
        Ok(hit)
    }
}
