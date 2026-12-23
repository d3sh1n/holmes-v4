//! Persistent, locked, fail-closed `CaseStore` for Holmes v4.
//!
//! Provides:
//! - FD-level `O_NOFOLLOW` + `fstat` regular/owner/private permission enforcement
//! - Cross-process `fs2` advisory locks
//! - Atomic append with `sync_data()` and `set_len(prior_len)` rollback on partial write
//! - Content-addressed immutable `artifacts/<blake3>` store with integrity verification
//! - O(1) cached projections (`read_arc`, `overview`, `query_events`, `blackboard`, `scoped_lens`, `attack_graph`)

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use fs2::FileExt;

use crate::cache;
use crate::cognition::{
    CognitionNote, DeadEnd, Gap, Goal, Hypothesis, ImplementationAssumption, Intent, IntentStatus,
    Invariant, Primitive, ProductModel,
};
use crate::events::{Event, LedgerEntry};
use crate::mind_palace::{EpisodicCard, MindPalaceStore};
use crate::model::{
    ActorRole, ApprovalDecision, ApprovalRequest, ArtifactMeta, BoundaryPolicy, CalibrationSource,
    ChatMessage, CrystallizedTool, DenyRule, EnvelopeVerdict, ExecutionRecord, Finding,
    FiveDimOperationKey, PendingChatHold, RequiredAxis, TargetSpec, VerificationReceipt,
    host_matches_domain_rule, normalize_deny_rule, normalize_pending_chat_hold,
    normalize_rule_path, path_pattern_matches,
};
use crate::operator_action::{
    OperatorActionItem, OperatorActionStatus, OperatorActionSubmission,
};
use crate::projection::{
    AnchorView, AttackGraphView, BlackboardView, CaseOverview, EndpointCoverageFilter,
    EndpointCoverageView, EventQuery, EventQueryPage, EventRecordView, ScopedContextLens,
    run_event_query,
};
use crate::state::CaseState;
use crate::{Error, MAX_ARTIFACT_BYTES, Result, ensure, unix_millis, valid_hash, valid_id};

#[derive(Clone, Debug)]
pub struct CaseStore {
    directory: PathBuf,
}

impl CaseStore {
    pub fn new(directory: impl Into<PathBuf>) -> Self {
        Self {
            directory: directory.into(),
        }
    }

    pub fn directory(&self) -> &Path {
        &self.directory
    }

    pub fn ledger_path(&self) -> PathBuf {
        self.directory.join("events.jsonl")
    }

    pub fn artifacts_dir(&self) -> PathBuf {
        self.directory.join("artifacts")
    }

    pub fn workspace_dir(&self) -> PathBuf {
        self.directory.join("workspace")
    }

    pub fn vault_dir(&self) -> PathBuf {
        self.directory.join("vault")
    }

    pub fn vault_auth_profiles_path(&self) -> PathBuf {
        self.vault_dir().join("auth_profiles.json")
    }

    pub fn logs_dir(&self) -> PathBuf {
        self.directory.join("logs")
    }

    fn lock_path(&self) -> PathBuf {
        self.directory.join(".lock")
    }

    // -----------------------------------------------------------------------
    // Private FD / directory hygiene (Unix O_NOFOLLOW + fstat)
    // -----------------------------------------------------------------------

    fn ensure_private_dir(path: &Path) -> Result<()> {
        fs::create_dir_all(path)?;
        let meta = fs::symlink_metadata(path)?;
        ensure(
            meta.file_type().is_dir(),
            "path must be a real directory, not a symlink",
        )?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            ensure(
                meta.uid() == unsafe { libc::geteuid() },
                "Case directory must be owned by current user",
            )?;
            if meta.permissions().mode() & 0o077 != 0 {
                fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
            }
        }
        Ok(())
    }

    fn verify_private_regular_fd(file: &File, label: &str) -> Result<()> {
        let meta = file.metadata()?;
        ensure(meta.is_file(), format!("{label} must be a regular file"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            ensure(
                meta.uid() == unsafe { libc::geteuid() },
                format!("{label} must be owned by current user"),
            )?;
            if meta.permissions().mode() & 0o077 != 0 {
                file.set_permissions(fs::Permissions::from_mode(0o600))?;
            }
        }
        Ok(())
    }

    fn open_lock(&self) -> Result<File> {
        Self::ensure_private_dir(&self.directory)?;
        let mut opts = OpenOptions::new();
        opts.create(true).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let file = opts.open(self.lock_path())?;
        Self::verify_private_regular_fd(&file, "Case lock file")?;
        Ok(file)
    }

    fn open_ledger_read(&self) -> Result<Option<File>> {
        let path = self.ledger_path();
        if !path.exists() {
            return Ok(None);
        }
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let file = opts.open(&path)?;
        Self::verify_private_regular_fd(&file, "events.jsonl")?;
        Ok(Some(file))
    }

    fn open_ledger_rw(&self) -> Result<File> {
        Self::ensure_private_dir(&self.directory)?;
        let mut opts = OpenOptions::new();
        opts.create(true).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let file = opts.open(self.ledger_path())?;
        Self::verify_private_regular_fd(&file, "events.jsonl")?;
        Ok(file)
    }

    fn load_cached_unlocked(&self) -> Result<(Arc<CaseState>, Arc<Vec<EventRecordView>>)> {
        match self.open_ledger_read()? {
            Some(mut file) => cache::load_or_replay(&self.ledger_path(), &mut file),
            None => Ok((Arc::new(CaseState::default()), Arc::new(Vec::new()))),
        }
    }

    // -----------------------------------------------------------------------
    // Read / Projection APIs (O(1) cached under shared lock)
    // -----------------------------------------------------------------------

    pub fn read_arc(&self) -> Result<Arc<CaseState>> {
        let lock = self.open_lock()?;
        lock.lock_shared()?;
        let (state, _) = self.load_cached_unlocked()?;
        if !state.initialized {
            return Err(Error::NotInitialized);
        }
        Ok(state)
    }

    pub fn read(&self) -> Result<CaseState> {
        Ok((*self.read_arc()?).clone())
    }

    pub fn current_revision(&self) -> u64 {
        self.read_arc().map(|s| s.revision).unwrap_or(0)
    }

    pub fn subscribe_revision_callback(
        &self,
        cb: crate::cache::RevisionCallback,
    ) -> crate::cache::RevisionSubscription {
        cache::subscribe_revision_callback(&self.ledger_path(), cb)
    }

    /// Read raw `LedgerEntry` records from `events.jsonl` under a shared advisory lock
    /// (optionally skipping entries with `revision <= after_revision`).
    pub fn read_events_since(&self, after_revision: u64) -> Result<Vec<LedgerEntry>> {
        let lock = self.open_lock()?;
        lock.lock_shared()?;
        let Some(file) = self.open_ledger_read()? else {
            return Ok(Vec::new());
        };
        let reader = std::io::BufReader::new(file);
        let mut entries = Vec::new();
        for (idx, line_res) in std::io::BufRead::lines(reader).enumerate() {
            let line = line_res?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let entry: LedgerEntry = serde_json::from_str(trimmed).map_err(|e| Error::Corrupt {
                line: idx + 1,
                reason: e.to_string(),
            })?;
            if entry.revision > after_revision {
                entries.push(entry);
            }
        }
        Ok(entries)
    }

    /// Read all raw `LedgerEntry` records from `events.jsonl` under a shared advisory lock.
    pub fn read_events(&self) -> Result<Vec<LedgerEntry>> {
        self.read_events_since(0)
    }

    pub fn overview(&self) -> Result<CaseOverview> {
        let lock = self.open_lock()?;
        lock.lock_shared()?;
        match self.open_ledger_read()? {
            Some(mut file) => cache::load_or_replay_overview(&self.ledger_path(), &mut file),
            None => Err(Error::NotInitialized),
        }
    }

    pub fn query_events(&self, query: &EventQuery) -> Result<EventQueryPage> {
        let lock = self.open_lock()?;
        lock.lock_shared()?;
        let (state, views) = self.load_cached_unlocked()?;
        if !state.initialized {
            return Err(Error::NotInitialized);
        }
        Ok(run_event_query(&state, &views, query))
    }

    pub fn anchor(&self) -> Result<AnchorView> {
        Ok(self.read_arc()?.anchor_view())
    }

    pub fn blackboard(&self) -> Result<BlackboardView> {
        Ok(self.read_arc()?.blackboard_view())
    }

    pub fn scoped_lens(&self, focus_target: &str) -> Result<ScopedContextLens> {
        Ok(self.read_arc()?.scoped_lens(focus_target))
    }

    pub fn attack_graph(&self) -> Result<AttackGraphView> {
        Ok(self.read_arc()?.attack_graph())
    }

    /// Paged view of the endpoint coverage ledger (the ledger itself is not part of
    /// the serialized Case payload).
    pub fn endpoint_coverage_view(
        &self,
        filter: &EndpointCoverageFilter,
    ) -> Result<EndpointCoverageView> {
        Ok(self.read_arc()?.endpoint_coverage_view(filter))
    }

    // -----------------------------------------------------------------------
    // Atomic CAS Append (with partial-write rollback)
    // -----------------------------------------------------------------------

    /// Append a single event guarded by optimistic CAS `expected_revision`.
    pub fn append_event(
        &self,
        expected_revision: u64,
        actor: ActorRole,
        actor_id: impl Into<String>,
        event: Event,
    ) -> Result<Arc<CaseState>> {
        let actor_id = actor_id.into();
        ensure(valid_id(&actor_id), "actor_id is invalid")?;
        let lock = self.open_lock()?;
        lock.lock_exclusive()?;

        let mut file = self.open_ledger_rw()?;
        let (state_arc, prev_views) = cache::load_or_replay(&self.ledger_path(), &mut file)?;
        if state_arc.revision != expected_revision {
            return Err(Error::Conflict {
                expected: expected_revision,
                actual: state_arc.revision,
            });
        }

        let revision = state_arc.revision + 1;
        let timestamp_ms = unix_millis();
        let prev_hash = state_arc.head_hash.clone();
        let hash = LedgerEntry::compute_hash(
            revision,
            timestamp_ms,
            &prev_hash,
            actor,
            &actor_id,
            &event,
        )?;
        let entry = LedgerEntry {
            revision,
            timestamp_ms,
            prev_hash,
            hash,
            actor,
            actor_id,
            event,
        };

        // Validate against a cloned state BEFORE touching disk.
        let mut next_state = (*state_arc).clone();
        next_state.apply(&entry)?;

        let mut line = serde_json::to_vec(&entry)?;
        line.push(b'\n');

        let prior_len = file.metadata()?.len();
        if prior_len > 0 {
            file.seek(SeekFrom::End(-1))?;
            let mut last = [0u8; 1];
            file.read_exact(&mut last)?;
            if last[0] != b'\n' {
                let mut prefixed = Vec::with_capacity(line.len() + 1);
                prefixed.push(b'\n');
                prefixed.extend_from_slice(&line);
                line = prefixed;
            }
        }
        file.seek(SeekFrom::End(0))?;
        if let Err(err) = file.write_all(&line).and_then(|_| file.sync_data()) {
            let _ = file.set_len(prior_len);
            let _ = file.sync_data();
            cache::invalidate(&self.ledger_path());
            return Err(err.into());
        }

        // Update cache directly with the already-validated state (zero redundant re-read/re-clone).
        let updated = cache::update_after_append(
            &self.ledger_path(),
            &file,
            &prev_views,
            &entry,
            next_state,
        )?;
        Ok(updated)
    }

    /// Append at the current latest revision (for non-interactive runtime capture
    /// where CAS conflicts should not lose telemetry). Still executes atomically
    /// under the exclusive lock and full state validation.
    pub fn append_latest(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        event: Event,
    ) -> Result<Arc<CaseState>> {
        let actor_id = actor_id.into();
        ensure(valid_id(&actor_id), "actor_id is invalid")?;
        let lock = self.open_lock()?;
        lock.lock_exclusive()?;

        let mut file = self.open_ledger_rw()?;
        let (state_arc, prev_views) = cache::load_or_replay(&self.ledger_path(), &mut file)?;
        let revision = state_arc.revision + 1;
        let timestamp_ms = unix_millis();
        let prev_hash = state_arc.head_hash.clone();
        let hash = LedgerEntry::compute_hash(
            revision,
            timestamp_ms,
            &prev_hash,
            actor,
            &actor_id,
            &event,
        )?;
        let entry = LedgerEntry {
            revision,
            timestamp_ms,
            prev_hash,
            hash,
            actor,
            actor_id,
            event,
        };

        let mut next_state = (*state_arc).clone();
        next_state.apply(&entry)?;

        let mut line = serde_json::to_vec(&entry)?;
        line.push(b'\n');
        let prior_len = file.metadata()?.len();
        if prior_len > 0 {
            file.seek(SeekFrom::End(-1))?;
            let mut last = [0u8; 1];
            file.read_exact(&mut last)?;
            if last[0] != b'\n' {
                let mut prefixed = Vec::with_capacity(line.len() + 1);
                prefixed.push(b'\n');
                prefixed.extend_from_slice(&line);
                line = prefixed;
            }
        }
        file.seek(SeekFrom::End(0))?;
        if let Err(err) = file.write_all(&line).and_then(|_| file.sync_data()) {
            let _ = file.set_len(prior_len);
            let _ = file.sync_data();
            cache::invalidate(&self.ledger_path());
            return Err(err.into());
        }

        let updated = cache::update_after_append(
            &self.ledger_path(),
            &file,
            &prev_views,
            &entry,
            next_state,
        )?;
        Ok(updated)
    }

    // -----------------------------------------------------------------------
    // Content-Addressed Immutable Artifact Store
    // -----------------------------------------------------------------------

    /// Write raw bytes into `artifacts/<blake3>` atomically and register its
    /// `ArtifactMeta` on the ledger. Returns the registered metadata.
    pub fn store_artifact(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        media_type: impl Into<String>,
        label: impl Into<String>,
        bytes: &[u8],
    ) -> Result<ArtifactMeta> {
        static ARTIFACT_TMP_SEQ: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(1);
        ensure(
            bytes.len() <= MAX_ARTIFACT_BYTES,
            format!("artifact exceeds {MAX_ARTIFACT_BYTES} byte limit"),
        )?;
        let actor_id = actor_id.into();
        let media_type = media_type.into();
        let label = label.into();
        let hash = blake3::hash(bytes).to_hex().to_string();

        let dir = self.artifacts_dir();
        Self::ensure_private_dir(&self.directory)?;
        Self::ensure_private_dir(&dir)?;
        let dest = dir.join(&hash);
        let already_valid = dest
            .metadata()
            .ok()
            .is_some_and(|m| m.is_file() && m.len() == bytes.len() as u64);
        if !already_valid {
            let seq = ARTIFACT_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let tmp = dir.join(format!(
                ".tmp.{}.{}.{}.{hash}",
                std::process::id(),
                unix_millis(),
                seq
            ));
            let mut opts = OpenOptions::new();
            opts.create_new(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
            }
            let mut f = opts.open(&tmp)?;
            if let Err(err) = f.write_all(bytes).and_then(|_| f.sync_data()) {
                let _ = fs::remove_file(&tmp);
                return Err(err.into());
            }
            if let Err(err) = fs::rename(&tmp, &dest) {
                let _ = fs::remove_file(&tmp);
                return Err(err.into());
            }
        }

        let meta = ArtifactMeta {
            hash: hash.clone(),
            media_type,
            label,
            byte_len: bytes.len() as u64,
            captured_at_ms: unix_millis(),
            captured_by: actor_id.clone(),
        };
        self.append_latest(
            actor,
            actor_id,
            Event::ArtifactRegistered { meta: meta.clone() },
        )?;
        Ok(meta)
    }

    /// Read and hash-verify an immutable artifact from disk (fail-closed on tamper or symlink).
    pub fn read_artifact(&self, hash: &str) -> Result<Vec<u8>> {
        ensure(valid_hash(hash), "artifact hash is malformed")?;
        let path = self.artifacts_dir().join(hash);
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = opts.open(&path)?;
        Self::verify_private_regular_fd(&file, "artifact")?;
        let len = file.metadata()?.len() as usize;
        ensure(len <= MAX_ARTIFACT_BYTES, "artifact exceeds size limit")?;
        let mut bytes = Vec::with_capacity(len);
        file.read_to_end(&mut bytes)?;
        let actual = blake3::hash(&bytes).to_hex().to_string();
        ensure(
            actual == hash,
            "artifact content failed BLAKE3 integrity verification",
        )?;
        Ok(bytes)
    }

    // -----------------------------------------------------------------------
    // High-Level Ergonomic Helpers
    // -----------------------------------------------------------------------

    pub fn open_case(
        &self,
        case_id: impl Into<String>,
        objective: impl Into<String>,
        targets: Vec<TargetSpec>,
        policy: BoundaryPolicy,
    ) -> Result<Arc<CaseState>> {
        self.open_case_in_program(case_id, objective, targets, policy, None, None, Vec::new())
    }

    /// Open a Case, optionally inside an AssetProgram. `program_name` is the program's display
    /// name, which the Case keeps for the web-intel leak guard (`#90`).
    #[allow(clippy::too_many_arguments)]
    pub fn open_case_in_program(
        &self,
        case_id: impl Into<String>,
        objective: impl Into<String>,
        targets: Vec<TargetSpec>,
        policy: BoundaryPolicy,
        program_id: Option<String>,
        program_name: Option<String>,
        focus_targets: Vec<String>,
    ) -> Result<Arc<CaseState>> {
        let targets = crate::model::expand_target_specs(targets)?;
        self.append_event(
            0,
            ActorRole::Operator,
            "operator",
            Event::CaseOpened {
                case_id: case_id.into(),
                objective: objective.into(),
                targets,
                policy,
                program_id,
                program_name,
                focus_targets,
            },
        )
    }

    /// Bind the Case to an AssetProgram. Linking the same id again only refreshes the
    /// recorded display name and focus targets.
    pub fn link_program(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        program_id: impl Into<String>,
        program_name: Option<String>,
        focus_targets: Vec<String>,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(
            actor,
            actor_id,
            Event::ProgramLinked {
                program_id: program_id.into(),
                program_name,
                focus_targets,
            },
        )
    }

    pub fn update_focus_targets(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        focus_targets: Vec<String>,
        reason: impl Into<String>,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(
            actor,
            actor_id,
            Event::FocusTargetsUpdated {
                focus_targets,
                reason: reason.into(),
            },
        )
    }

    pub fn update_targets(
        &self,
        expected_revision: u64,
        add: Vec<TargetSpec>,
        remove_keys: Vec<String>,
        reason: impl Into<String>,
    ) -> Result<Arc<CaseState>> {
        let add = if add.is_empty() {
            add
        } else {
            crate::model::expand_target_specs(add)?
        };
        let reason = reason.into();
        {
            let lock = self.open_lock()?;
            lock.lock_shared()?;
            let (state_arc, _) = self.load_cached_unlocked()?;
            if !state_arc.initialized {
                return Err(Error::NotInitialized);
            }
            if state_arc.revision != expected_revision {
                return Err(Error::Conflict {
                    expected: expected_revision,
                    actual: state_arc.revision,
                });
            }
            let (next_targets, next_suppressed) =
                state_arc.compute_targets_update(&add, &remove_keys, &reason, false)?;
            if next_targets == state_arc.targets
                && next_suppressed == state_arc.suppressed_target_keys
            {
                return Ok(state_arc);
            }
        }
        self.append_event(
            expected_revision,
            ActorRole::Operator,
            "operator",
            Event::TargetsUpdated {
                add,
                remove_keys,
                reason,
            },
        )
    }

    pub fn update_targets_latest(
        &self,
        add: Vec<TargetSpec>,
        remove_keys: Vec<String>,
        reason: impl Into<String>,
    ) -> Result<Arc<CaseState>> {
        let add = if add.is_empty() {
            add
        } else {
            crate::model::expand_target_specs(add)?
        };
        let reason = reason.into();
        {
            let lock = self.open_lock()?;
            lock.lock_shared()?;
            let (state_arc, _) = self.load_cached_unlocked()?;
            if !state_arc.initialized {
                return Err(Error::NotInitialized);
            }
            let (next_targets, next_suppressed) =
                state_arc.compute_targets_update(&add, &remove_keys, &reason, false)?;
            if next_targets == state_arc.targets
                && next_suppressed == state_arc.suppressed_target_keys
            {
                return Ok(state_arc);
            }
        }
        self.append_latest(
            ActorRole::Operator,
            "operator",
            Event::TargetsUpdated {
                add,
                remove_keys,
                reason,
            },
        )
    }

    pub fn decide_discovered_asset_latest(
        &self,
        asset_id: impl Into<String>,
        approve: bool,
        reason: impl Into<String>,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(
            ActorRole::Operator,
            "operator",
            Event::AssetDecisionRecorded {
                asset_id: asset_id.into(),
                approve,
                reason: reason.into(),
            },
        )
    }

    pub fn record_discovered_asset(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        asset: crate::model::DiscoveredAsset,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(actor, actor_id, Event::AssetDiscovered { asset })
    }

    pub fn decide_discovered_asset(
        &self,
        expected_revision: u64,
        asset_id: impl Into<String>,
        approve: bool,
        reason: impl Into<String>,
    ) -> Result<Arc<CaseState>> {
        self.append_event(
            expected_revision,
            ActorRole::Operator,
            "operator",
            Event::AssetDecisionRecorded {
                asset_id: asset_id.into(),
                approve,
                reason: reason.into(),
            },
        )
    }

    pub fn update_policy(
        &self,
        expected_revision: u64,
        policy: BoundaryPolicy,
        reason: impl Into<String>,
    ) -> Result<Arc<CaseState>> {
        self.append_event(
            expected_revision,
            ActorRole::Operator,
            "operator",
            Event::PolicyUpdated {
                policy,
                reason: reason.into(),
            },
        )
    }

    /// Operator: add a hard deny rule, or re-activate a lifted rule for the same
    /// `(host, path)`.
    pub fn add_deny_rule(&self, expected_revision: u64, rule: DenyRule) -> Result<Arc<CaseState>> {
        let state = self.read_arc()?;
        let mut policy = state.policy.clone();
        let rule = crate::normalize_deny_rule(rule);
        let label = rule.label.clone();
        upsert_deny_rule(&mut policy, rule);
        self.update_policy(expected_revision, policy, format!("Operator ban `{label}`"))
    }

    /// Derived from an operator chat message sent at `rule.created_at_ms`. Registers
    /// `rule` unless a rule for the same `(host, path)` already stems from that message
    /// or a newer one: lifted rules are never resurrected by old chat, while a fresh
    /// ban message re-activates them. `Ok(None)` = nothing changed.
    pub fn add_deny_rule_from_chat(
        &self,
        expected_revision: u64,
        rule: DenyRule,
    ) -> Result<Option<Arc<CaseState>>> {
        let state = self.read_arc()?;
        let mut policy = state.policy.clone();
        let rule = crate::normalize_deny_rule(rule);
        let already_covered = policy.deny_rules.iter().any(|existing| {
            existing.host == rule.host
                && existing.path_pattern == rule.path_pattern
                && existing.created_at_ms >= rule.created_at_ms
        });
        if already_covered {
            return Ok(None);
        }
        let label = rule.label.clone();
        upsert_deny_rule(&mut policy, rule);
        self.update_policy(
            expected_revision,
            policy,
            format!("Operator ban `{label}` (from chat)"),
        )
        .map(Some)
    }

    /// Operator: lift a ban. The rule stays on the policy with `active = false`.
    pub fn lift_deny_rule(&self, expected_revision: u64, rule_id: &str) -> Result<Arc<CaseState>> {
        let state = self.read_arc()?;
        let mut policy = state.policy.clone();
        let rule = policy
            .deny_rules
            .iter_mut()
            .find(|r| r.id == rule_id)
            .ok_or_else(|| Error::Denied(format!("unknown deny rule '{rule_id}'")))?;
        ensure(rule.active, "deny rule is already lifted")?;
        rule.active = false;
        let label = rule.label.clone();
        self.update_policy(
            expected_revision,
            policy,
            format!("Operator lifted ban `{label}`"),
        )
    }

    /// Derived from an operator chat message: registers a provisional `PendingChatHold`
    /// (transitioning matching `Open` intents to `HoldDeferred`) unless already covered
    /// by an active `DenyRule` or a lifted/released rule/hold with `created_at_ms >= hold.created_at_ms`.
    pub fn add_pending_chat_hold_from_chat(
        &self,
        expected_revision: u64,
        hold: PendingChatHold,
    ) -> Result<Option<Arc<CaseState>>> {
        let state = self.read_arc()?;
        let hold = normalize_pending_chat_hold(hold);
        let covered_by_active_deny = state.policy.deny_rules.iter().any(|r| {
            if !r.active {
                return false;
            }
            let r_pat = normalize_rule_path(&r.path_pattern);
            let host_covers = match (&r.host, &hold.host) {
                (None, _) => true,
                (Some(rh), Some(hh)) => host_matches_domain_rule(hh, rh) || rh == hh,
                (Some(_), None) => false,
            };
            host_covers && path_pattern_matches(&r_pat, &hold.path_pattern)
        });
        let covered_by_lifted_deny = state.policy.deny_rules.iter().any(|r| {
            !r.active
                && r.host == hold.host
                && normalize_rule_path(&r.path_pattern) == hold.path_pattern
                && r.created_at_ms >= hold.created_at_ms
        });
        let covered_by_existing_hold = state.policy.pending_chat_holds.iter().any(|h| {
            h.host == hold.host
                && normalize_rule_path(&h.path_pattern) == hold.path_pattern
                && h.created_at_ms >= hold.created_at_ms
        });
        if covered_by_active_deny || covered_by_lifted_deny || covered_by_existing_hold {
            return Ok(None);
        }
        self.append_event(
            expected_revision,
            ActorRole::Operator,
            "operator",
            Event::PendingChatHoldUpserted { hold },
        )
        .map(Some)
    }

    /// Confirm a `PendingChatHold` (matched by `id`, `label`, or normalized `path_pattern`)
    /// into a permanent `DenyRule`, pruning matching `Open` / `HoldDeferred` intents.
    pub fn confirm_pending_chat_hold(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        hold_id_or_path: &str,
        reason: impl Into<String>,
    ) -> Result<Arc<CaseState>> {
        let state = self.read_arc()?;
        let needle = hold_id_or_path.trim();
        let norm_needle_path = normalize_rule_path(needle);
        let matches_hold = |h: &&PendingChatHold| {
            h.id == needle
                || h.label.eq_ignore_ascii_case(needle)
                || normalize_rule_path(&h.path_pattern) == norm_needle_path
        };
        let hold = state
            .policy
            .pending_chat_holds
            .iter()
            .find(|h| h.active && matches_hold(h))
            .or_else(|| state.policy.pending_chat_holds.iter().find(matches_hold))
            .cloned()
            .ok_or_else(|| Error::Denied(format!("unknown pending chat hold '{needle}'")))?;
        let reason = reason.into();
        let raw_ban_id = format!("ban-{}", hold.id.trim_start_matches("hold-"));
        let rule_id = if valid_id(&raw_ban_id) {
            raw_ban_id
        } else {
            format!("ban-{}", unix_millis())
        };
        let rule = normalize_deny_rule(DenyRule {
            id: rule_id,
            label: hold.label.clone(),
            host: hold.host.clone(),
            path_pattern: hold.path_pattern.clone(),
            reason: reason.clone(),
            source: "chat_confirmed".into(),
            created_at_ms: hold.created_at_ms,
            active: true,
        });
        self.append_latest(
            actor,
            actor_id,
            Event::PendingChatHoldConfirmed {
                hold_id: hold.id,
                rule,
                reason,
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn release_pending_chat_hold(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        path_pattern: &str,
        host: Option<String>,
        msg_blake3: impl Into<String>,
        checked_at_revision: u64,
        tier: impl Into<String>,
        confidence: impl Into<String>,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(
            actor,
            actor_id,
            Event::PendingChatHoldReleased {
                path_pattern: path_pattern.to_string(),
                host,
                msg_blake3: msg_blake3.into(),
                checked_at_revision,
                tier: tier.into(),
                confidence: confidence.into(),
            },
        )
    }

    pub fn record_execution(&self, record: ExecutionRecord) -> Result<Arc<CaseState>> {
        self.append_latest(
            ActorRole::Runtime,
            "runtime-broker",
            Event::ExecutionRecorded { record },
        )
    }

    pub fn request_approval(&self, request: ApprovalRequest) -> Result<Arc<CaseState>> {
        self.append_latest(
            ActorRole::Runtime,
            "runtime-broker",
            Event::ApprovalRequested { request },
        )
    }

    pub fn resolve_approval(
        &self,
        expected_revision: u64,
        request_id: impl Into<String>,
        decision: ApprovalDecision,
        operator_note: Option<String>,
    ) -> Result<Arc<CaseState>> {
        self.append_event(
            expected_revision,
            ActorRole::Operator,
            "operator",
            Event::ApprovalResolved {
                request_id: request_id.into(),
                decision,
                operator_note,
            },
        )
    }

    /// Resolve a specific `ApprovalRequest` by `request_id` without failing on unrelated
    /// background Worker ledger appends (`#2`). Still strictly idempotent per `request_id`
    /// because `CaseState::apply` rejects resolving any non-`Pending` request.
    pub fn resolve_approval_latest(
        &self,
        request_id: impl Into<String>,
        decision: ApprovalDecision,
        operator_note: Option<String>,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(
            ActorRole::Operator,
            "operator",
            Event::ApprovalResolved {
                request_id: request_id.into(),
                decision,
                operator_note,
            },
        )
    }

    /// Fail-closed runtime auto-denial for timed-out or mission-cancelled approval requests
    /// so zombie `Pending` approvals never linger on the ledger.
    pub fn expire_approval(
        &self,
        request_id: impl Into<String>,
        reason: impl Into<String>,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(
            ActorRole::Runtime,
            "approval-hub",
            Event::ApprovalResolved {
                request_id: request_id.into(),
                decision: ApprovalDecision::Denied {
                    reason: reason.into(),
                },
                operator_note: Some("auto-denied by runtime (timeout/shutdown)".into()),
            },
        )
    }

    // --- Operator Action Inbox (`v4.6.7`) ---

    pub fn upsert_operator_action(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        item: OperatorActionItem,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(
            actor,
            actor_id,
            Event::OperatorActionUpserted {
                item: Box::new(item),
            },
        )
    }

    pub fn submit_operator_action(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        action_id: impl Into<String>,
        submission: OperatorActionSubmission,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(
            actor,
            actor_id,
            Event::OperatorActionSubmitted {
                action_id: action_id.into(),
                submission: Box::new(submission),
            },
        )
    }

    pub fn start_operator_action_verify(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        action_id: impl Into<String>,
        started_at_ms: u64,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(
            actor,
            actor_id,
            Event::OperatorActionVerifyStarted {
                action_id: action_id.into(),
                started_at_ms,
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_operator_action_verify_result(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        action_id: impl Into<String>,
        passed: bool,
        summary: impl Into<String>,
        artifact_hashes: BTreeSet<String>,
        produced_primitive_ids: BTreeSet<String>,
        verified_at_ms: u64,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(
            actor,
            actor_id,
            Event::OperatorActionVerifyResult {
                action_id: action_id.into(),
                passed,
                summary: summary.into(),
                artifact_hashes,
                produced_primitive_ids,
                verified_at_ms,
            },
        )
    }

    pub fn close_operator_action(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        action_id: impl Into<String>,
        status: OperatorActionStatus,
        reason: impl Into<String>,
        closed_at_ms: u64,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(
            actor,
            actor_id,
            Event::OperatorActionClosed {
                action_id: action_id.into(),
                status,
                reason: reason.into(),
                closed_at_ms,
            },
        )
    }

    pub fn reopen_operator_action(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        action_id: impl Into<String>,
        reason: impl Into<String>,
        reopened_at_ms: u64,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(
            actor,
            actor_id,
            Event::OperatorActionReopened {
                action_id: action_id.into(),
                reason: reason.into(),
                reopened_at_ms,
            },
        )
    }

    pub fn register_crystallized_tool(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        tool: CrystallizedTool,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(actor, actor_id, Event::ToolCrystallized { tool })
    }

    pub fn record_chat(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        message: ChatMessage,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(actor, actor_id, Event::ChatMessageRecorded { message })
    }

    pub fn upsert_product_model(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        model: ProductModel,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(actor, actor_id, Event::ProductModelUpserted { model })
    }

    pub fn upsert_invariant(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        invariant: Invariant,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(actor, actor_id, Event::InvariantUpserted { invariant })
    }

    pub fn upsert_assumption(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        assumption: ImplementationAssumption,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(actor, actor_id, Event::AssumptionUpserted { assumption })
    }

    pub fn upsert_hypothesis(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        hypothesis: Hypothesis,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(actor, actor_id, Event::HypothesisUpserted { hypothesis })
    }

    pub fn record_note(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        note: CognitionNote,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(actor, actor_id, Event::CognitionNoteRecorded { note })
    }

    /// Commit up to `MAX_RECON_NOTES_BATCH_LEN` (`32`) cognition notes in a single ledger event
    /// (`revision + 1`, `v4.4` `A7` `R4`). Empty batches return the current state without appending.
    pub fn record_notes_batch(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        notes: Vec<CognitionNote>,
    ) -> Result<Arc<CaseState>> {
        if notes.is_empty() {
            return self.read_arc();
        }
        let capped: Vec<CognitionNote> = notes
            .into_iter()
            .take(crate::recon_memory::MAX_RECON_NOTES_BATCH_LEN)
            .collect();
        self.append_latest(
            actor,
            actor_id,
            Event::CognitionNotesBatchRecorded { notes: capped },
        )
    }

    pub fn upsert_goal(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        goal: Goal,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(actor, actor_id, Event::GoalUpserted { goal })
    }

    pub fn upsert_intent(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        intent: Intent,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(actor, actor_id, Event::IntentUpserted { intent })
    }

    /// Atomically claim a blackboard `Intent` with CAS revision fencing so two
    /// concurrent workers never claim the exact same `Intent` simultaneously.
    pub fn claim_intent(
        &self,
        expected_revision: u64,
        intent_id: impl Into<String>,
        worker_id: impl Into<String>,
        lease_duration_ms: u64,
    ) -> Result<Arc<CaseState>> {
        let worker_id = worker_id.into();
        let lease_expires_at_ms = unix_millis().saturating_add(lease_duration_ms.max(1_000));
        self.append_event(
            expected_revision,
            ActorRole::Worker,
            worker_id.clone(),
            Event::IntentClaimed {
                intent_id: intent_id.into(),
                worker_id,
                lease_expires_at_ms,
            },
        )
    }

    /// Renew an active worker's lease on a claimed `Intent` in memory without polluting
    /// `events.jsonl` with per-minute `intent_claimed` heartbeat events or bumping `revision`.
    /// Rejected if another worker has taken ownership or the intent is no longer `Claimed`.
    pub fn renew_intent_lease(
        &self,
        intent_id: impl Into<String>,
        worker_id: impl Into<String>,
        lease_duration_ms: u64,
    ) -> Result<Arc<CaseState>> {
        let intent_id = intent_id.into();
        let worker_id = worker_id.into();
        ensure(valid_id(&worker_id), "worker_id is invalid")?;
        let lock = self.open_lock()?;
        lock.lock_exclusive()?;

        let mut file = self.open_ledger_rw()?;
        let (state_arc, prev_views) = cache::load_or_replay(&self.ledger_path(), &mut file)?;
        let Some(cur) = state_arc.intents.get(&intent_id) else {
            return Err(Error::Denied(format!("unknown intent '{intent_id}'")));
        };
        ensure(
            cur.status == IntentStatus::Claimed
                && cur.claimed_by.as_deref() == Some(worker_id.as_str()),
            format!("cannot renew lease on intent '{intent_id}': not claimed by '{worker_id}'"),
        )?;

        let lease_expires_at_ms = unix_millis().saturating_add(lease_duration_ms.max(1_000));
        let mut next_state = (*state_arc).clone();
        if let Some(it) = next_state.intents.get_mut(&intent_id) {
            it.lease_expires_at_ms = Some(lease_expires_at_ms);
        }
        cache::persist_lease_sidecar(
            &self.ledger_path(),
            &intent_id,
            &worker_id,
            lease_expires_at_ms,
            unix_millis(),
        );
        cache::update_in_memory(&self.ledger_path(), &file, &prev_views, next_state)
    }

    /// Atomically transition an intent currently owned (`Claimed`) by `worker_id`
    /// to `new_status` (e.g. `Completed` on clean finish, or `Open` on transient error).
    /// Returns `Ok(None)` without overwriting if another worker took over or the intent
    /// was already finalized.
    pub fn finish_or_reopen_intent(
        &self,
        worker_id: &str,
        intent_id: &str,
        new_status: IntentStatus,
    ) -> Result<Option<Arc<CaseState>>> {
        for _ in 0..6 {
            let state = self.read_arc()?;
            let Some(cur) = state.intents.get(intent_id) else {
                return Ok(None);
            };
            if cur.status != IntentStatus::Claimed || cur.claimed_by.as_deref() != Some(worker_id) {
                return Ok(None);
            }
            let mut next = cur.clone();
            next.status = new_status;
            if matches!(
                new_status,
                IntentStatus::Open | IntentStatus::Parked | IntentStatus::HoldDeferred
            ) {
                next.claimed_by = None;
                next.lease_expires_at_ms = None;
            }
            if new_status == IntentStatus::Open {
                next.attempt_count = next.attempt_count.saturating_add(1);
                next.escalation_tier = next.escalation_tier.saturating_add(1).min(2);
            }
            match self.append_event(
                state.revision,
                ActorRole::Worker,
                worker_id,
                Event::IntentUpserted { intent: next },
            ) {
                Ok(updated) => return Ok(Some(updated)),
                Err(Error::Conflict { .. }) => continue,
                Err(err) => return Err(err),
            }
        }
        Ok(None)
    }

    pub fn record_primitive(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        primitive: Primitive,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(actor, actor_id, Event::PrimitiveRecorded { primitive })
    }

    pub fn invalidate_primitive(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        primitive_id: impl Into<String>,
        reason: impl Into<String>,
        artifact_hashes: BTreeSet<String>,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(
            actor,
            actor_id,
            Event::PrimitiveInvalidated {
                primitive_id: primitive_id.into(),
                reason: reason.into(),
                artifact_hashes,
            },
        )
    }

    pub fn upsert_gap(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        gap: Gap,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(actor, actor_id, Event::GapUpserted { gap })
    }

    pub fn record_dead_end(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        dead_end: DeadEnd,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(actor, actor_id, Event::DeadEndRecorded { dead_end })
    }

    pub fn record_deferred_direction(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        deferral: crate::model::DeferredDirection,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(actor, actor_id, Event::DirectionDeferred { deferral })
    }

    pub fn propose_finding(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        finding: Finding,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(actor, actor_id, Event::FindingProposed { finding })
    }

    pub fn curate_finding(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        patch: crate::model::FindingCurationPatch,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(actor, actor_id, Event::FindingCurated { patch })
    }

    /// Snapshot-aware CAS curation (`#84` Step 4): commits `patch` at `expected_revision`,
    /// or on concurrent ledger advancement re-reads the live `CaseState` to re-verify state
    /// invariants (never touching `Signed` findings, never merging a newly `Verified` finding
    /// into an unverified `Candidate`, and never clobbering a concurrently `Verified` spec).
    pub fn curate_finding_cas(
        &self,
        expected_revision: u64,
        actor: ActorRole,
        actor_id: impl Into<String>,
        mut patch: crate::model::FindingCurationPatch,
    ) -> Result<Arc<CaseState>> {
        let actor_id_str = actor_id.into();
        let mut target_rev = expected_revision;
        for attempt in 0..8usize {
            if attempt > 0 {
                let live = self.read_arc()?;
                let Some(existing) = live.findings.get(&patch.finding_id) else {
                    return Err(Error::Denied(format!(
                        "unknown finding '{}'",
                        patch.finding_id
                    )));
                };
                if existing.status == crate::model::FindingStatus::Rejected {
                    return Err(Error::Denied(format!(
                        "finding '{}' was already Rejected/consolidated concurrently",
                        patch.finding_id
                    )));
                }
                if actor != ActorRole::Operator
                    && existing.status == crate::model::FindingStatus::Signed
                {
                    return Err(Error::Denied(format!(
                        "finding '{}' became Operator-Signed concurrently; skipping agent edit",
                        patch.finding_id
                    )));
                }
                if let Some(ref primary_id) = patch.merged_into.clone() {
                    let Some(primary) = live.findings.get(primary_id) else {
                        return Err(Error::Denied(format!(
                            "merge target finding '{primary_id}' does not exist"
                        )));
                    };
                    if primary.status == crate::model::FindingStatus::Rejected {
                        return Err(Error::Denied(format!(
                            "merge target finding '{primary_id}' became Rejected concurrently"
                        )));
                    }
                    if actor != ActorRole::Operator {
                        if matches!(
                            existing.status,
                            crate::model::FindingStatus::Verified
                                | crate::model::FindingStatus::Signed
                        ) && primary.status == crate::model::FindingStatus::Candidate
                        {
                            return Err(Error::Denied(format!(
                                "finding '{}' became Verified concurrently; refusing merge into Candidate '{primary_id}'",
                                patch.finding_id
                            )));
                        }
                        if primary.status == crate::model::FindingStatus::Signed {
                            // Gracefully convert concurrent `Signed` target merge into `appends_to`!
                            patch.merged_into = None;
                            patch.archive_reason = None;
                            patch.appends_to = Some(primary_id.clone());
                        }
                    }
                } else if actor != ActorRole::Operator
                    && existing.status == crate::model::FindingStatus::Verified
                {
                    // If Verifier concurrently promoted this finding while Curator was drafting a
                    // spec/severity repair, strip spec/severity overrides so we never demote it!
                    patch.verification = None;
                    patch.severity_candidate = None;
                }
                target_rev = live.revision;
            }
            match self.append_event(
                target_rev,
                actor,
                &actor_id_str,
                Event::FindingCurated {
                    patch: patch.clone(),
                },
            ) {
                Ok(updated) => return Ok(updated),
                Err(Error::Conflict { .. }) => continue,
                Err(err) => return Err(err),
            }
        }
        Err(Error::Denied(format!(
            "curate_finding_cas exhausted CAS retries on '{}'",
            patch.finding_id
        )))
    }

    pub fn append_finding_instance(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        finding_id: impl Into<String>,
        instance: crate::model::FindingInstance,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(
            actor,
            actor_id,
            Event::FindingInstanceAppended {
                finding_id: finding_id.into(),
                instance,
            },
        )
    }

    pub fn verify_finding_instance(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        finding_id: impl Into<String>,
        instance_id: impl Into<String>,
        receipt: VerificationReceipt,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(
            actor,
            actor_id,
            Event::FindingInstanceVerified {
                finding_id: finding_id.into(),
                instance_id: instance_id.into(),
                receipt,
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn escalate_finding_severity(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        finding_id: impl Into<String>,
        instance_id: impl Into<String>,
        from: crate::model::SeverityCandidate,
        to: crate::model::SeverityCandidate,
        reason: impl Into<String>,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(
            actor,
            actor_id,
            Event::FindingSeverityEscalated {
                finding_id: finding_id.into(),
                instance_id: instance_id.into(),
                from,
                to,
                reason: reason.into(),
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn detach_finding_instance(
        &self,
        expected_revision: Option<u64>,
        actor: ActorRole,
        actor_id: impl Into<String>,
        finding_id: impl Into<String>,
        instance_id: impl Into<String>,
        new_finding_id: impl Into<String>,
        reason: impl Into<String>,
    ) -> Result<Arc<CaseState>> {
        let ev = Event::FindingInstanceDetached {
            finding_id: finding_id.into(),
            instance_id: instance_id.into(),
            new_finding_id: new_finding_id.into(),
            reason: reason.into(),
        };
        match expected_revision {
            Some(rev) => self.append_event(rev, actor, actor_id, ev),
            None => self.append_latest(actor, actor_id, ev),
        }
    }

    pub fn verify_finding(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        receipt: VerificationReceipt,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(actor, actor_id, Event::FindingVerified { receipt })
    }

    pub fn sign_finding(
        &self,
        expected_revision: u64,
        finding_id: impl Into<String>,
        approved: bool,
        reason: impl Into<String>,
    ) -> Result<Arc<CaseState>> {
        self.append_event(
            expected_revision,
            ActorRole::Operator,
            "operator",
            Event::FindingSigned {
                finding_id: finding_id.into(),
                approved,
                reason: reason.into(),
            },
        )
    }

    pub fn sign_finding_latest(
        &self,
        finding_id: impl Into<String>,
        approved: bool,
        reason: impl Into<String>,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(
            ActorRole::Operator,
            "operator",
            Event::FindingSigned {
                finding_id: finding_id.into(),
                approved,
                reason: reason.into(),
            },
        )
    }

    /// Compare-and-set settlement of an intent owned by `worker_id` (`#55.8`), applying
    /// `mutate` against the live revision so an expired-lease takeover is never overwritten.
    pub fn settle_claimed_intent_cas<F>(
        &self,
        worker_id: &str,
        intent_id: &str,
        mut mutate: F,
    ) -> Result<Option<Arc<CaseState>>>
    where
        F: FnMut(&mut crate::cognition::Intent),
    {
        for _ in 0..8 {
            let state = self.read_arc()?;
            let Some(cur) = state.intents.get(intent_id) else {
                return Ok(None);
            };
            if cur.status != IntentStatus::Claimed || cur.claimed_by.as_deref() != Some(worker_id) {
                return Ok(None);
            }
            let mut next = cur.clone();
            mutate(&mut next);
            match self.append_event(
                state.revision,
                ActorRole::Worker,
                worker_id,
                Event::IntentUpserted { intent: next },
            ) {
                Ok(updated) => return Ok(Some(updated)),
                Err(Error::Conflict { .. }) => continue,
                Err(err) => return Err(err),
            }
        }
        Ok(None)
    }

    pub fn link_mind_palace(
        &self,
        expected_revision: u64,
        directory: &Path,
    ) -> Result<Arc<CaseState>> {
        ensure(
            directory.is_absolute(),
            "Mind Palace directory must be an absolute path",
        )?;
        self.append_event(
            expected_revision,
            ActorRole::Operator,
            "operator",
            Event::MindPalaceLinked {
                directory: directory.to_string_lossy().into_owned(),
            },
        )
    }

    /// Import one ACL/TTL-validated `EpisodicCard` prior from the Case's linked Mind Palace.
    pub fn import_mind_palace_card(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        entry_id: &str,
    ) -> Result<Arc<CaseState>> {
        let state = self.read_arc()?;
        let dir = state.mind_palace_directory.as_deref().ok_or_else(|| {
            Error::Denied("Case has no operator-linked Mind Palace directory".into())
        })?;
        let card: EpisodicCard =
            MindPalaceStore::new(dir).resolve_card_for_case(&state.case_id, entry_id)?;
        self.append_latest(actor, actor_id, Event::EpisodicCardImported { card })
    }

    pub fn propagate_intel_taint(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        tainted_actor_id: Option<String>,
        tainted_intent_id: Option<String>,
        reason: impl Into<String>,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(
            actor,
            actor_id,
            Event::IntelTaintPropagated {
                actor_id: tainted_actor_id,
                intent_id: tainted_intent_id,
                reason: reason.into(),
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn calibrate_origin_baseline(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        origin: impl Into<String>,
        status: u16,
        body_len: u64,
        body_contains: Option<String>,
        note: Option<String>,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(
            actor,
            actor_id,
            Event::OriginBaselineCalibrated {
                origin: origin.into(),
                status,
                body_len,
                body_contains,
                note,
                protocol_extractors: None,
                evidence_hashes: BTreeSet::new(),
            },
        )
    }

    /// Calibrate per-origin protocol operation extractors and/or response `code_pointer` (`WP8` `14.2`).
    /// When `actor != ActorRole::Operator`, verifies physical anchors against registered same-origin
    /// `application/vnd.holmes.http+json` artifacts on disk via `self.read_artifact`.
    pub fn calibrate_origin_protocol(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        origin: impl Into<String>,
        spec: crate::model::OriginProtocolExtractors,
        evidence_hashes: BTreeSet<String>,
        note: Option<String>,
    ) -> Result<Arc<CaseState>> {
        spec.validate()?;
        let raw_origin = origin.into();
        let norm_origin = crate::model::normalize_web_origin_url(&raw_origin).ok_or_else(|| {
            Error::Denied(
                "calibrate_origin_protocol requires a valid bare http(s)://host[:port] origin"
                    .into(),
            )
        })?;

        if actor != ActorRole::Operator {
            ensure(
                !evidence_hashes.is_empty(),
                "non-Operator calibrate_origin_protocol requires at least one physical wire artifact hash",
            )?;
            let state = self.read_arc()?;
            let mut parsed_anchors: Vec<(
                serde_json::Value,
                Option<crate::model::EndpointObservation>,
            )> = Vec::with_capacity(evidence_hashes.len());
            for h in &evidence_hashes {
                let meta = state.artifacts.get(h).ok_or_else(|| {
                    Error::Denied(format!(
                        "calibrate_origin_protocol cites unregistered artifact '{h}'"
                    ))
                })?;
                ensure(
                    meta.media_type == "application/vnd.holmes.http+json",
                    format!(
                        "physical anchor artifact '{h}' must have media_type 'application/vnd.holmes.http+json'"
                    ),
                )?;
                let bytes = self.read_artifact(h)?;
                let val: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| {
                    Error::Denied(format!("physical anchor artifact '{h}' is not valid JSON"))
                })?;
                let req_url_orig = val
                    .pointer("/request/url")
                    .or_else(|| val.get("url"))
                    .and_then(|v| v.as_str())
                    .and_then(crate::model::normalize_web_origin_url);
                if let Some(ref ruo) = req_url_orig {
                    ensure(
                        ruo == &norm_origin,
                        format!(
                            "physical anchor artifact '{h}' request origin '{ruo}' does not match '{norm_origin}'"
                        ),
                    )?;
                }
                let obs_opt = state.resolve_observation_by_artifact(h);
                if let Some(ref obs) = obs_opt {
                    let oo = crate::model::normalize_web_origin_url(&obs.origin)
                        .unwrap_or_else(|| obs.origin.trim().to_string());
                    ensure(
                        obs.on_wire && oo == norm_origin,
                        format!(
                            "physical anchor artifact '{h}' wire observation does not match '{norm_origin}'"
                        ),
                    )?;
                }
                ensure(
                    req_url_orig.is_some() || obs_opt.is_some(),
                    format!(
                        "physical anchor artifact '{h}' lacks same-origin wire proof for '{norm_origin}'"
                    ),
                )?;
                parsed_anchors.push((val, obs_opt));
            }

            // Verify each declared `operation_extractor` matches at least one cited physical wire artifact.
            for rule in &spec.operation_extractors {
                let single_spec = crate::model::OriginProtocolExtractors {
                    operation_extractors: vec![rule.clone()],
                    code_pointer: None,
                };
                let matched = parsed_anchors.iter().any(|(val, obs_opt)| {
                    let req_method = val
                        .pointer("/request/method")
                        .and_then(|v| v.as_str())
                        .or_else(|| obs_opt.as_ref().map(|o| o.method.as_str()))
                        .unwrap_or("POST");
                    let req_url = val
                        .pointer("/request/url")
                        .or_else(|| val.get("url"))
                        .and_then(|v| v.as_str())
                        .map(ToOwned::to_owned)
                        .or_else(|| obs_opt.as_ref().map(|o| format!("{}{}", o.origin, o.path)))
                        .unwrap_or_else(|| format!("{norm_origin}/"));
                    let mut hdr_map = std::collections::BTreeMap::new();
                    if let Some(hdr_obj) =
                        val.pointer("/request/headers").and_then(|v| v.as_object())
                    {
                        for (hk, hv) in hdr_obj {
                            if let Some(hs) = hv.as_str() {
                                hdr_map.insert(hk.clone(), hs.to_string());
                            }
                        }
                    } else if let Some(obs) = obs_opt {
                        for hn in &obs.req_header_names {
                            hdr_map.insert(hn.clone(), "present".to_string());
                        }
                    }
                    let req_body_owned = val
                        .pointer("/request/body")
                        .or_else(|| val.pointer("/request/body_preview"))
                        .and_then(|b| match b {
                            serde_json::Value::String(s) => Some(s.clone()),
                            serde_json::Value::Object(_) => serde_json::to_string(b).ok(),
                            _ => None,
                        })
                        .or_else(|| {
                            (val.get("request").is_none() && val.is_object())
                                .then(|| serde_json::to_string(val).ok())
                                .flatten()
                        });
                    let extracted = crate::model::EndpointObservation::extract_operation_with_spec(
                        req_method,
                        &req_url,
                        Some(&hdr_map),
                        req_body_owned.as_deref(),
                        Some(&single_spec),
                    );
                    extracted != crate::model::EndpointObservation::DEFAULT_OPERATION
                });
                ensure(
                    matched,
                    format!(
                        "operation extractor rule {rule:?} failed physical anchor verification against cited wire artifact(s)"
                    ),
                )?;
            }

            // Verify `code_pointer` resolves a scalar business code in at least one cited response artifact.
            if let Some(ref ptr) = spec.code_pointer {
                let ptr_matched = parsed_anchors.iter().any(|(val, _)| {
                    let resp_json: Option<serde_json::Value> = val
                        .pointer("/response/body")
                        .or_else(|| val.pointer("/response/body_preview"))
                        .and_then(|b| match b {
                            serde_json::Value::String(s) => serde_json::from_str(s.trim()).ok(),
                            serde_json::Value::Object(_) => Some(b.clone()),
                            _ => None,
                        })
                        .or_else(|| (val.get("response").is_none()).then(|| val.clone()));
                    resp_json
                        .as_ref()
                        .and_then(|rj| rj.pointer(ptr))
                        .is_some_and(|cv| {
                            cv.as_i64().is_some()
                                || cv.as_u64().is_some()
                                || cv
                                    .as_str()
                                    .is_some_and(|s| !s.trim().is_empty() && s.trim().len() <= 64)
                        })
                });
                ensure(
                    ptr_matched,
                    format!(
                        "code_pointer '{ptr}' failed physical anchor verification against cited wire response artifact(s)"
                    ),
                )?;
            }
        }

        self.append_latest(
            actor,
            actor_id,
            Event::OriginBaselineCalibrated {
                origin: norm_origin,
                status: 0,
                body_len: 0,
                body_contains: None,
                note,
                protocol_extractors: Some(spec),
                evidence_hashes,
            },
        )
    }

    pub fn record_risk_coverage(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        entry: crate::model::RiskCoverageEntry,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(actor, actor_id, Event::RiskCoverageRecorded { entry })
    }

    pub fn import_traffic(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        entries: Vec<crate::model::ImportedTrafficSummary>,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(actor, actor_id, Event::TrafficImported { entries })
    }

    pub fn record_mission_started(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        run_id: impl Into<String>,
        tuning_digest: impl Into<String>,
        tuning_snapshot: serde_json::Value,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(
            actor,
            actor_id,
            Event::MissionStarted {
                run_id: run_id.into(),
                tuning_digest: tuning_digest.into(),
                tuning_snapshot,
            },
        )
    }

    pub fn record_anomaly_lead(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        lead: crate::cognition::AnomalyLead,
    ) -> Result<Arc<CaseState>> {
        if let Ok(cur) = self.read_arc()
            && cur.anomaly_lead_is_redundant(&lead)
        {
            return Ok(cur);
        }
        self.append_latest(actor, actor_id, Event::AnomalyLeadRecorded { lead })
    }

    pub fn update_domain_fixtures(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        fixtures: Vec<crate::model::DomainFixture>,
        internal_candidates: BTreeSet<String>,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(
            actor,
            actor_id,
            Event::DomainFixturesUpdated {
                fixtures,
                internal_candidates,
                anonymous_public_callsites: BTreeSet::new(),
            },
        )
    }

    pub fn record_anonymous_public_callsites(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        anonymous_public_callsites: BTreeSet<String>,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(
            actor,
            actor_id,
            Event::DomainFixturesUpdated {
                fixtures: Vec::new(),
                internal_candidates: BTreeSet::new(),
                anonymous_public_callsites,
            },
        )
    }

    pub fn upsert_blocked_edge(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        edge: crate::cognition::BlockedEdge,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(actor, actor_id, Event::BlockedEdgeUpserted { edge })
    }

    pub fn record_operation_axes_evaluated(
        &self,
        actor: ActorRole,
        actor_id: &str,
        operation: FiveDimOperationKey,
        axes: BTreeSet<RequiredAxis>,
        evidence_hashes: BTreeSet<String>,
    ) -> Result<Arc<CaseState>> {
        let operation = FiveDimOperationKey::new(
            &operation.origin,
            &operation.path_template,
            &operation.method,
            &operation.operation,
            operation.credential_epoch,
        );
        let state = self.read_arc()?;
        if !axes.is_empty()
            && state
                .penetration_ledger
                .get(&operation)
                .is_some_and(|rec| axes.is_subset(&rec.evaluated_axes))
        {
            return Ok(state);
        }
        self.append_latest(
            actor,
            actor_id,
            Event::OperationAxesEvaluated {
                operation,
                axes,
                evidence_hashes,
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_origin_envelope_calibrated(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        origin: impl Into<String>,
        business_code: impl Into<String>,
        verdict: EnvelopeVerdict,
        source: CalibrationSource,
        evidence_hashes: BTreeSet<String>,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(
            actor,
            actor_id,
            Event::OriginEnvelopeCalibrated {
                origin: origin.into(),
                business_code: business_code.into(),
                verdict,
                source,
                evidence_hashes,
            },
        )
    }

    pub fn start_attempt(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        attempt: crate::attempt::Attempt,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(actor, actor_id, Event::AttemptStarted { attempt })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn finish_attempt(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        attempt_id: impl Into<String>,
        outcome: crate::attempt::AttemptOutcome,
        usage: crate::attempt::AttemptTokenUsage,
        tool_call_count: u32,
        capsule_hash: Option<String>,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(
            actor,
            actor_id,
            Event::AttemptFinished {
                attempt_id: attempt_id.into(),
                outcome,
                usage,
                tool_call_count,
                capsule_hash,
            },
        )
    }

    pub fn link_evidence(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        links: Vec<crate::attempt::EvidenceLink>,
    ) -> Result<Arc<CaseState>> {
        if links.is_empty() {
            return self.read_arc();
        }
        self.append_latest(actor, actor_id, Event::EvidenceLinked { links })
    }

    /// Compare-and-set atomic settlement of a worker `Attempt` (`WP4`).
    /// Returns `Ok(None)` without mutating coverage, leads, or notes if `build_commit` declines
    /// or the worker was fenced out by lease takeover.
    pub fn commit_attempt_settlement_cas<F>(
        &self,
        actor: ActorRole,
        actor_id: &str,
        mut build_commit: F,
    ) -> Result<Option<Arc<CaseState>>>
    where
        F: FnMut(&CaseState) -> Option<crate::events::AttemptSettlementCommit>,
    {
        for _ in 0..8 {
            let state = self.read_arc()?;
            let Some(commit) = build_commit(&state) else {
                return Ok(None);
            };
            let Some(cur_intent) = state.intents.get(&commit.intent_id) else {
                return Ok(None);
            };
            let privileged_non_claimed = cur_intent.status != IntentStatus::Claimed
                && matches!(actor, ActorRole::Lead | ActorRole::Operator);
            let claimed_by_owner = cur_intent.status == IntentStatus::Claimed
                && cur_intent.claimed_by.as_deref() == Some(commit.lease_owner.as_str());
            if !claimed_by_owner && !privileged_non_claimed {
                return Ok(None);
            }
            if actor == ActorRole::Worker && actor_id != commit.lease_owner {
                return Ok(None);
            }
            if let Some(ref active_aid) = cur_intent.active_attempt_id
                && active_aid != &commit.attempt_id
                && actor != ActorRole::Operator
            {
                return Ok(None);
            }
            if let Some(existing_att) = state.attempts.get(&commit.attempt_id)
                && (existing_att.intent_id != commit.intent_id
                    || existing_att.worker_id != commit.lease_owner)
            {
                return Ok(None);
            }
            match self.append_event(
                state.revision,
                actor,
                actor_id,
                Event::AttemptSettlementCommitted {
                    commit: Box::new(commit),
                },
            ) {
                Ok(updated) => return Ok(Some(updated)),
                Err(Error::Conflict { .. }) => continue,
                Err(Error::Denied(msg)) if msg.starts_with("fenced out:") => return Ok(None),
                Err(err) => return Err(err),
            }
        }
        Ok(None)
    }

    /// Crash-safe recovery sweep (`WP4`): transitions any lingering non-terminal `Attempt`s
    /// (`Scheduled | Claimed | Running | Settling`) from a crashed process into
    /// `AttemptStatus::OutcomeUnknown` + `AttemptOutcome::OutcomeUnknown`.
    pub fn recover_orphaned_attempts_as_outcome_unknown(&self) -> Result<usize> {
        self.recover_orphaned_attempts_started_before(None)
    }

    /// Crash-safe recovery sweep bounded by an optional `started_before_ms` cutoff (`NB5`):
    /// avoids touching a freshly spawned `Attempt` whose `started_at_ms >= cutoff_ms`.
    pub fn recover_orphaned_attempts_started_before(
        &self,
        started_before_ms: Option<u64>,
    ) -> Result<usize> {
        let state = self.read_arc()?;
        let orphaned_ids: Vec<String> = state
            .attempts
            .values()
            .filter(|att| {
                !att.status.is_terminal()
                    && started_before_ms.is_none_or(|cutoff| att.started_at_ms < cutoff)
            })
            .map(|att| att.id.clone())
            .collect();
        let mut recovered = 0usize;
        for aid in orphaned_ids {
            for _ in 0..4 {
                let live = self.read_arc()?;
                let Some(cur) = live.attempts.get(&aid) else {
                    break;
                };
                if cur.status.is_terminal()
                    || started_before_ms.is_some_and(|cutoff| cur.started_at_ms >= cutoff)
                {
                    break;
                }
                match self.append_event(
                    live.revision,
                    ActorRole::Runtime,
                    "crash-recovery",
                    Event::AttemptFinished {
                        attempt_id: cur.id.clone(),
                        outcome: crate::attempt::AttemptOutcome::OutcomeUnknown,
                        usage: cur.tokens_used,
                        tool_call_count: cur.tool_call_count,
                        capsule_hash: cur.lineage_capsule_hash.clone(),
                    },
                ) {
                    Ok(_) => {
                        recovered += 1;
                        break;
                    }
                    Err(Error::Conflict { .. }) => continue,
                    Err(err) => return Err(err),
                }
            }
        }

        // Normalize orphaned `WirePlanExecutionStatus::Running` records across crash recovery (`v4.5` Review §4.1).
        let orphaned_wp_ids: Vec<String> = self
            .read_arc()?
            .wire_plan_executions
            .values()
            .filter(|w| !w.status.is_terminal())
            .map(|w| w.id.clone())
            .collect();
        let now_ms = crate::unix_millis();
        for wpid in orphaned_wp_ids {
            let live = self.read_arc()?;
            if let Some(cur) = live.wire_plan_executions.get(&wpid)
                && !cur.status.is_terminal()
            {
                let mut patched = cur.clone();
                patched.status = if patched.step_receipts.is_empty() {
                    crate::wire_plan::WirePlanExecutionStatus::OutcomeUnknown
                } else {
                    crate::wire_plan::WirePlanExecutionStatus::PartiallyExecuted
                };
                patched.finished_at_ms = Some(now_ms);
                let _ = self.append_latest(
                    ActorRole::Runtime,
                    "crash-recovery",
                    Event::WirePlanExecuted {
                        execution: Box::new(patched),
                    },
                );
            }
        }

        // Normalize orphaned `PendingMicroCritic` entries (`v4.5` Review §4.4).
        let orphaned_mc_ids: Vec<String> = self
            .read_arc()?
            .pending_micro_critics
            .values()
            .filter(|m| m.status == crate::wire_plan::MicroCriticStatus::Pending)
            .map(|m| m.id.clone())
            .collect();
        for mcid in orphaned_mc_ids {
            let live = self.read_arc()?;
            if let Some(cur) = live.pending_micro_critics.get(&mcid)
                && cur.status == crate::wire_plan::MicroCriticStatus::Pending
            {
                let mut patched = cur.clone();
                patched.browser_slot_released = true;
                patched.consecutive_failure_count =
                    patched.consecutive_failure_count.saturating_add(1);
                patched.status = if patched.consecutive_failure_count >= 2 {
                    crate::wire_plan::MicroCriticStatus::NeedsOperatorReview
                } else {
                    crate::wire_plan::MicroCriticStatus::TimedOut
                };
                patched.resolution_note = Some(
                    "Recovered stale PendingMicroCritic across crash recovery without blocking settlement"
                        .into(),
                );
                let _ = self.append_latest(
                    ActorRole::Runtime,
                    "crash-recovery",
                    Event::PendingMicroCriticUpserted {
                        record: Box::new(patched),
                    },
                );
            }
        }
        Ok(recovered)
    }

    pub fn upsert_pending_micro_critic(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        record: crate::wire_plan::PendingMicroCritic,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(
            actor,
            actor_id,
            Event::PendingMicroCriticUpserted {
                record: Box::new(record),
            },
        )
    }

    pub fn upsert_workflow_state_graph(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        graph: crate::workflow_state::WorkflowStateGraph,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(
            actor,
            actor_id,
            Event::WorkflowStateGraphUpserted {
                graph: Box::new(graph),
            },
        )
    }

    pub fn record_workflow_transition_coverage(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        entry: crate::workflow_state::WorkflowTransitionCoverageEntry,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(
            actor,
            actor_id,
            Event::WorkflowTransitionCoverageRecorded {
                entry: Box::new(entry),
            },
        )
    }

    pub fn bind_capability_contract(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        primitive_id: impl Into<String>,
        contract: crate::capability::CapabilityContract,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(
            actor,
            actor_id,
            Event::CapabilityContractBound {
                primitive_id: primitive_id.into(),
                contract: Box::new(contract),
            },
        )
    }

    pub fn bind_prerequisite_set(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        subject_kind: impl Into<String>,
        subject_id: impl Into<String>,
        prerequisites: crate::capability::PrerequisiteSet,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(
            actor,
            actor_id,
            Event::PrerequisiteSetBound {
                subject_kind: subject_kind.into(),
                subject_id: subject_id.into(),
                prerequisites,
            },
        )
    }

    pub fn upsert_cross_origin_trust_edge(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        edge_id: impl Into<String>,
        edge: crate::capability::CrossOriginTrustEdge,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(
            actor,
            actor_id,
            Event::CrossOriginTrustEdgeUpserted {
                edge_id: edge_id.into(),
                edge: Box::new(edge),
            },
        )
    }

    pub fn bind_finding_chain_metadata(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        finding_id: impl Into<String>,
        chained_from_finding_ids: std::collections::BTreeSet<String>,
        yields_capability: Option<crate::capability::FindingCapabilityYield>,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(
            actor,
            actor_id,
            Event::FindingChainBound {
                finding_id: finding_id.into(),
                chained_from_finding_ids,
                yields_capability: yields_capability.map(Box::new),
            },
        )
    }

    pub fn upsert_origin_transport_profile(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        profile: crate::model::OriginTransportProfile,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(
            actor,
            actor_id,
            Event::OriginTransportProfileUpserted {
                profile: Box::new(profile),
            },
        )
    }

    pub fn update_origin_perimeter_state(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        origin: impl Into<String>,
        state: crate::model::OriginPerimeterState,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(
            actor,
            actor_id,
            Event::OriginPerimeterStateUpdated {
                origin: origin.into(),
                state,
            },
        )
    }

    pub fn record_parameter_dataflow_observed(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        execution_id: impl Into<String>,
        resp_body_keys: Vec<String>,
        secret_refs: Vec<crate::dataflow::SecretMaterialRef>,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(
            actor,
            actor_id,
            Event::ParameterDataflowObserved {
                execution_id: execution_id.into(),
                resp_body_keys,
                secret_refs,
            },
        )
    }

    pub fn record_wire_plan_execution(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        execution: crate::wire_plan::WirePlanExecution,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(
            actor,
            actor_id,
            Event::WirePlanExecuted {
                execution: Box::new(execution),
            },
        )
    }

    pub fn record_wire_plan_crystallized(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        plan: crate::wire_plan::WirePlanSpec,
        source_execution_ids: Vec<String>,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(
            actor,
            actor_id,
            Event::WirePlanCrystallized {
                plan: Box::new(plan),
                source_execution_ids,
            },
        )
    }

    pub fn record_differential_experiment(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        record: crate::wire_plan::DifferentialExperimentRecord,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(
            actor,
            actor_id,
            Event::DifferentialExperimentRecorded {
                record: Box::new(record),
            },
        )
    }

    pub fn record_finding_preflight(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        finding_id: impl Into<String>,
        receipt: crate::model::VerificationReceipt,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(
            actor,
            actor_id,
            Event::FindingPreflightRecorded {
                finding_id: finding_id.into(),
                receipt: Box::new(receipt),
            },
        )
    }

    pub fn register_oob_canary(
        &self,
        actor: ActorRole,
        actor_id: impl Into<String>,
        canary: crate::model::OobCanaryRecord,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(actor, actor_id, Event::OobCanaryRegistered { canary })
    }

    /// Capability-gated OOB callback hit commit (`WP9` `B2b`, `14.4`).
    pub fn record_verified_oob_hit(
        &self,
        _capability: &crate::model::OobDaemonCapability,
        token: impl Into<String>,
        hit: crate::model::OobHitSummary,
    ) -> Result<Arc<CaseState>> {
        self.append_latest(
            ActorRole::Runtime,
            crate::OOB_LISTENER_ACTOR_ID,
            Event::OobCallbackHit {
                token: token.into(),
                hit,
            },
        )
    }
}

/// Replace a rule for the same `(host, path)` in place (re-activation) or append it.
fn upsert_deny_rule(policy: &mut BoundaryPolicy, rule: DenyRule) {
    match policy
        .deny_rules
        .iter_mut()
        .find(|r| r.host == rule.host && r.path_pattern == rule.path_pattern)
    {
        Some(existing) => *existing = rule,
        None => policy.deny_rules.push(rule),
    }
}
