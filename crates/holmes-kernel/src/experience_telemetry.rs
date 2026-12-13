//! Experience telemetry & offline controlled evaluation (`WP10` `B3`, `14.6`).
//!
//! Design invariants:
//! - Live-only (`!is_replay`): ledger replay writes zero telemetry.
//! - Sidecar persistence under `<evolution_dir>/experience_telemetry.jsonl` (`fs2` locked,
//!   `0600` + `O_NOFOLLOW`), deduplicated idempotently by a bounded ring of
//!   `blake3(case_id || attempt_id || asset_id || content_digest || stage)`.
//! - `pending_async == true` (e.g. `PendingAsyncOob`) incurs zero `falsified` penalty.
//! - Read-only offline aggregation (`summarize_experience_telemetry`): **zero** automatic
//!   mutation of default playbook ordering, `enabled`, or `Quarantine` flags!

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use fs2::FileExt;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{Error, Result, ensure, unix_millis};

pub const EXPERIENCE_TELEMETRY_FILENAME: &str = "experience_telemetry.jsonl";
pub const MAX_EXPERIENCE_TELEMETRY_RING: usize = 4096;
/// Sentinel asset identifier for unexposed control-group `Attempt`s (`v4.5` `G-06`).
pub const BASELINE_UNEXPOSED_ASSET_ID: &str = "__baseline_unexposed__";

/// Attempt-attributed exposure, cost, coverage-gain, and outcome telemetry record for one
/// versioned playbook/operator/card (`asset_id@content_digest`) (`14.6 lines 886-910`).
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct ExperienceTelemetry {
    pub asset_id: String,
    pub content_digest: String,
    pub case_id: String,
    pub attempt_id: String,
    pub intent_id: String,
    pub model_route: String,

    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub target_features: BTreeMap<String, String>,
    pub mission_phase: String,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub mounted_card_ids: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub explicitly_cited_card_ids: BTreeSet<String>,

    #[serde(default)]
    pub coverage_delta: u32,
    #[serde(default)]
    pub unlocked_gap_count: u32,
    #[serde(default)]
    pub duplicate_probe_count: u32,
    #[serde(default)]
    pub token_cost: u64,
    #[serde(default)]
    pub elapsed_ms: u64,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_signed_outcome: Option<String>,
    #[serde(default)]
    pub false_narrowed: bool,
    #[serde(default)]
    pub pending_async: bool,

    /// Lifecycle stage discriminator in `blake3(case_id || attempt_id || asset_id || content_digest || stage)`
    /// (defaults to `"attempt_settled"` when omitted).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub stage: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    #[serde(default)]
    pub recorded_at_ms: u64,
}

impl ExperienceTelemetry {
    pub fn effective_stage(&self) -> &str {
        let s = self.stage.trim();
        if s.is_empty() { "attempt_settled" } else { s }
    }

    pub fn effective_content_digest(&self) -> &str {
        let d = self.content_digest.trim();
        if d.is_empty() && self.asset_id.trim() == BASELINE_UNEXPOSED_ASSET_ID {
            "baseline"
        } else {
            d
        }
    }

    /// Deterministic idempotency digest: `blake3(case_id || attempt_id || asset_id || content_digest || stage)`.
    pub fn compute_idempotency_key(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"holmes-v4-experience-telemetry-idem\0");
        for atom in [
            self.case_id.trim(),
            self.attempt_id.trim(),
            self.asset_id.trim(),
            self.effective_content_digest(),
            self.effective_stage(),
        ] {
            hasher.update(&(atom.len() as u64).to_le_bytes());
            hasher.update(atom.as_bytes());
        }
        hasher.finalize().to_hex().to_string()
    }

    pub fn versioned_asset_key(&self) -> String {
        format!(
            "{}@{}",
            self.asset_id.trim(),
            self.effective_content_digest()
        )
    }

    pub fn is_baseline_unexposed(&self) -> bool {
        self.asset_id.trim() == BASELINE_UNEXPOSED_ASSET_ID
    }

    /// True when `asset_id` was actually mounted or explicitly cited during this `Attempt` (`14.6`).
    pub fn is_asset_exposed(&self) -> bool {
        let id = self.asset_id.trim();
        id != BASELINE_UNEXPOSED_ASSET_ID
            && (self.mounted_card_ids.contains(id) || self.explicitly_cited_card_ids.contains(id))
    }

    pub fn validate(&self) -> Result<()> {
        ensure(
            !self.asset_id.trim().is_empty() && self.asset_id.len() <= 192,
            "experience_telemetry asset_id is required (<= 192 bytes)",
        )?;
        let allow_empty_digest = self.asset_id.trim() == BASELINE_UNEXPOSED_ASSET_ID;
        ensure(
            (allow_empty_digest || !self.content_digest.trim().is_empty())
                && self.content_digest.len() <= 128,
            "experience_telemetry content_digest is required (<= 128 bytes)",
        )?;
        ensure(
            !self.case_id.trim().is_empty() && self.case_id.len() <= 128,
            "experience_telemetry case_id is required (<= 128 bytes)",
        )?;
        ensure(
            !self.attempt_id.trim().is_empty() && self.attempt_id.len() <= 128,
            "experience_telemetry attempt_id is required (<= 128 bytes)",
        )?;
        Ok(())
    }
}

/// Offline aggregated statistics for a single `asset_id@content_digest` version (`14.6`).
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct AssetExperienceStats {
    pub asset_id: String,
    pub content_digest: String,
    pub exposure_count: u64,
    pub explicit_citation_count: u64,
    pub distinct_cases_count: usize,
    pub distinct_attempts_count: usize,
    pub total_coverage_delta: u64,
    pub total_unlocked_gaps: u64,
    pub total_duplicate_probes: u64,
    pub total_token_cost: u64,
    pub total_elapsed_ms: u64,
    pub verified_or_signed_count: u64,
    /// Strictly excludes `pending_async == true` (`PendingAsyncOob` zero-penalty invariant).
    pub falsified_count: u64,
    pub pending_async_count: u64,
    pub false_narrowed_count: u64,
}

/// Read-only offline evaluation summary across recorded `ExperienceTelemetry` rows (`14.6`).
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct ExperienceTelemetrySummary {
    pub total_records: usize,
    pub distinct_cases: usize,
    pub distinct_attempts: usize,
    pub assets: BTreeMap<String, AssetExperienceStats>,
}

#[derive(Default)]
struct FoldedAttemptAsset {
    asset_id: String,
    content_digest: String,
    explicitly_cited: bool,
    coverage_delta: u32,
    unlocked_gap_count: u32,
    duplicate_probe_count: u32,
    token_cost: u64,
    elapsed_ms: u64,
    /// Maturity order across non-pending outcomes: `3 = signed > 2 = verified > 1 = falsified > 0 = none`.
    max_outcome_maturity: u8,
    saw_pending_async: bool,
    false_narrowed: bool,
}

/// Aggregate `ExperienceTelemetry` records into per-`asset_id@content_digest` statistics without
/// mutating any playbook order, `enabled` state, or `Quarantine` flag (`14.6`, `v4.5` `G-06`).
///
/// Lifecycle stages (`attempt_settled`, `finding_verified`, `finding_signed`,
/// `attempt_false_narrowed`, etc.) are folded by `(case_id, attempt_id, asset_key)` FIRST so
/// multi-stage emission for one `Attempt` counts as `1` `exposure_count`, accumulates cost/coverage
/// once, selects the highest maturity non-pending outcome (`signed > verified > falsified`), and
/// records `false_narrowed` whenever any stage for `(case_id, attempt_id)` flagged `false_narrowed`.
pub fn summarize_experience_telemetry(
    entries: &[ExperienceTelemetry],
) -> ExperienceTelemetrySummary {
    let mut all_cases: BTreeSet<String> = BTreeSet::new();
    let mut all_attempts: BTreeSet<(String, String)> = BTreeSet::new();
    let mut false_narrowed_attempts: BTreeSet<(String, String)> = BTreeSet::new();
    let mut grouped: BTreeMap<(String, String, String), FoldedAttemptAsset> = BTreeMap::new();

    for entry in entries {
        let case_id = entry.case_id.trim().to_string();
        let attempt_id = entry.attempt_id.trim().to_string();
        let asset_id = entry.asset_id.trim().to_string();
        let content_digest = entry.effective_content_digest().to_string();
        let asset_key = entry.versioned_asset_key();

        all_cases.insert(case_id.clone());
        all_attempts.insert((case_id.clone(), attempt_id.clone()));

        let is_fn_stage = entry.false_narrowed
            || entry
                .effective_stage()
                .starts_with("attempt_false_narrowed");
        if is_fn_stage {
            false_narrowed_attempts.insert((case_id.clone(), attempt_id.clone()));
        }

        let folded = grouped
            .entry((case_id, attempt_id, asset_key))
            .or_insert_with(|| FoldedAttemptAsset {
                asset_id: asset_id.clone(),
                content_digest,
                ..FoldedAttemptAsset::default()
            });

        if asset_id != BASELINE_UNEXPOSED_ASSET_ID
            && entry.explicitly_cited_card_ids.contains(asset_id.as_str())
        {
            folded.explicitly_cited = true;
        }
        folded.coverage_delta = folded.coverage_delta.max(entry.coverage_delta);
        folded.unlocked_gap_count = folded.unlocked_gap_count.max(entry.unlocked_gap_count);
        folded.duplicate_probe_count = folded
            .duplicate_probe_count
            .max(entry.duplicate_probe_count);
        folded.token_cost = folded.token_cost.max(entry.token_cost);
        folded.elapsed_ms = folded.elapsed_ms.max(entry.elapsed_ms);

        if entry.pending_async {
            folded.saw_pending_async = true;
        } else if let Some(ref out) = entry.verified_signed_outcome {
            let maturity = match out.trim().to_ascii_lowercase().as_str() {
                "signed" => 3,
                "verified" => 2,
                "falsified" => 1,
                _ => 0,
            };
            folded.max_outcome_maturity = folded.max_outcome_maturity.max(maturity);
        }
        if is_fn_stage {
            folded.false_narrowed = true;
        }
    }

    let mut per_asset_cases: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut per_asset_attempts: BTreeMap<String, BTreeSet<(String, String)>> = BTreeMap::new();
    let mut assets: BTreeMap<String, AssetExperienceStats> = BTreeMap::new();

    for ((case_id, attempt_id, asset_key), folded) in grouped {
        let attempt_false_narrowed = folded.false_narrowed
            || false_narrowed_attempts.contains(&(case_id.clone(), attempt_id.clone()));
        per_asset_cases
            .entry(asset_key.clone())
            .or_default()
            .insert(case_id.clone());
        per_asset_attempts
            .entry(asset_key.clone())
            .or_default()
            .insert((case_id, attempt_id));

        let stats = assets
            .entry(asset_key)
            .or_insert_with(|| AssetExperienceStats {
                asset_id: folded.asset_id,
                content_digest: folded.content_digest,
                ..AssetExperienceStats::default()
            });
        stats.exposure_count = stats.exposure_count.saturating_add(1);
        if folded.explicitly_cited {
            stats.explicit_citation_count = stats.explicit_citation_count.saturating_add(1);
        }
        stats.total_coverage_delta = stats
            .total_coverage_delta
            .saturating_add(u64::from(folded.coverage_delta));
        stats.total_unlocked_gaps = stats
            .total_unlocked_gaps
            .saturating_add(u64::from(folded.unlocked_gap_count));
        stats.total_duplicate_probes = stats
            .total_duplicate_probes
            .saturating_add(u64::from(folded.duplicate_probe_count));
        stats.total_token_cost = stats.total_token_cost.saturating_add(folded.token_cost);
        stats.total_elapsed_ms = stats.total_elapsed_ms.saturating_add(folded.elapsed_ms);

        if folded.max_outcome_maturity >= 2 {
            stats.verified_or_signed_count = stats.verified_or_signed_count.saturating_add(1);
        } else if folded.max_outcome_maturity == 1 {
            stats.falsified_count = stats.falsified_count.saturating_add(1);
        } else if folded.saw_pending_async {
            stats.pending_async_count = stats.pending_async_count.saturating_add(1);
        }
        if attempt_false_narrowed {
            stats.false_narrowed_count = stats.false_narrowed_count.saturating_add(1);
        }
    }

    for (key, stats) in &mut assets {
        stats.distinct_cases_count = per_asset_cases.get(key).map_or(0, BTreeSet::len);
        stats.distinct_attempts_count = per_asset_attempts.get(key).map_or(0, BTreeSet::len);
    }

    ExperienceTelemetrySummary {
        total_records: entries.len(),
        distinct_cases: all_cases.len(),
        distinct_attempts: all_attempts.len(),
        assets,
    }
}

/// Sidecar `fs2`-locked store for `<evolution_dir>/experience_telemetry.jsonl` (`WP10`).
#[derive(Clone, Debug)]
pub struct ExperienceTelemetryStore {
    evolution_dir: PathBuf,
}

impl ExperienceTelemetryStore {
    pub fn new(evolution_dir: impl Into<PathBuf>) -> Self {
        Self {
            evolution_dir: evolution_dir.into(),
        }
    }

    pub fn evolution_dir(&self) -> &Path {
        &self.evolution_dir
    }

    pub fn telemetry_path(&self) -> PathBuf {
        self.evolution_dir.join(EXPERIENCE_TELEMETRY_FILENAME)
    }

    fn lock_path(&self) -> PathBuf {
        self.evolution_dir.join(".experience_telemetry.lock")
    }

    fn ring_path(&self) -> PathBuf {
        self.evolution_dir
            .join(".experience_telemetry_idem_ring.json")
    }

    fn ensure_private_dir(&self) -> Result<()> {
        if let Ok(meta) = fs::symlink_metadata(&self.evolution_dir) {
            ensure(
                !meta.file_type().is_symlink() && meta.file_type().is_dir(),
                "evolution telemetry directory must be a real directory, not a symlink",
            )?;
        } else {
            fs::create_dir_all(&self.evolution_dir)?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&self.evolution_dir, fs::Permissions::from_mode(0o700));
        }
        Ok(())
    }

    fn open_lock(&self) -> Result<File> {
        self.ensure_private_dir()?;
        let mut opts = OpenOptions::new();
        opts.create(true).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let file = opts.open(self.lock_path())?;
        ensure(
            file.metadata()?.is_file(),
            "experience telemetry lock must be a regular file",
        )?;
        Ok(file)
    }

    fn load_idempotency_ring_locked(&self) -> Result<VecDeque<String>> {
        let ring_file = self.ring_path();
        if ring_file.exists() {
            let meta = fs::symlink_metadata(&ring_file)?;
            ensure(
                !meta.file_type().is_symlink() && meta.file_type().is_file(),
                "experience telemetry ring file must not be a symlink",
            )?;
            if let Ok(bytes) = fs::read(&ring_file)
                && let Ok(vec) = serde_json::from_slice::<Vec<String>>(&bytes)
            {
                let mut ring =
                    VecDeque::with_capacity(vec.len().min(MAX_EXPERIENCE_TELEMETRY_RING));
                for k in vec
                    .into_iter()
                    .rev()
                    .take(MAX_EXPERIENCE_TELEMETRY_RING)
                    .rev()
                {
                    ring.push_back(k);
                }
                return Ok(ring);
            }
        }

        // Reconstruct ring from `experience_telemetry.jsonl` if ring sidecar is absent.
        let mut ring: VecDeque<String> = VecDeque::new();
        let path = self.telemetry_path();
        if !path.exists() {
            return Ok(ring);
        }
        let entries = self.read_all_unlocked()?;
        for e in entries {
            let key = e
                .idempotency_key
                .clone()
                .unwrap_or_else(|| e.compute_idempotency_key());
            if !ring.contains(&key) {
                if ring.len() >= MAX_EXPERIENCE_TELEMETRY_RING {
                    ring.pop_front();
                }
                ring.push_back(key);
            }
        }
        Ok(ring)
    }

    fn save_idempotency_ring_locked(&self, ring: &VecDeque<String>) -> Result<()> {
        let ring_file = self.ring_path();
        let tmp = ring_file.with_extension(format!("tmp.{}", std::process::id()));
        if let Ok(meta) = fs::symlink_metadata(&tmp) {
            ensure(
                !meta.file_type().is_symlink(),
                "temp ring path is a symlink",
            )?;
            let _ = fs::remove_file(&tmp);
        }
        let vec: Vec<&String> = ring.iter().collect();
        let bytes = serde_json::to_vec(&vec)?;
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_data()?;
        drop(f);
        fs::rename(&tmp, &ring_file)?;
        Ok(())
    }

    fn read_all_unlocked(&self) -> Result<Vec<ExperienceTelemetry>> {
        let path = self.telemetry_path();
        if !path.exists() {
            return Ok(Vec::new());
        }
        let pre = fs::symlink_metadata(&path)?;
        ensure(
            !pre.file_type().is_symlink() && pre.file_type().is_file(),
            "experience_telemetry.jsonl must be a regular non-symlink file",
        )?;
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let file = opts.open(&path)?;
        let reader = BufReader::new(file);
        let mut out = Vec::new();
        for (idx, line_res) in reader.lines().enumerate() {
            let line = line_res?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let entry: ExperienceTelemetry =
                serde_json::from_str(trimmed).map_err(|e| Error::Corrupt {
                    line: idx + 1,
                    reason: format!("invalid JSON in experience_telemetry.jsonl: {e}"),
                })?;
            out.push(entry);
        }
        Ok(out)
    }

    /// Record one live `ExperienceTelemetry` entry (`is_replay == true` performs zero writes and returns `Ok(false)`).
    /// Returns `Ok(true)` if newly appended, or `Ok(false)` if skipped (replay, unexposed, or duplicate idempotency key).
    pub fn record_live(&self, mut entry: ExperienceTelemetry, is_replay: bool) -> Result<bool> {
        if is_replay {
            return Ok(false);
        }
        entry.validate()?;
        if !entry.is_baseline_unexposed()
            && (!entry.mounted_card_ids.is_empty() || !entry.explicitly_cited_card_ids.is_empty())
            && !entry.is_asset_exposed()
        {
            return Ok(false);
        }

        let lock = self.open_lock()?;
        lock.lock_exclusive()?;

        let idem_key = entry.compute_idempotency_key();
        let mut ring = self.load_idempotency_ring_locked()?;
        if ring.contains(&idem_key) {
            return Ok(false);
        }

        if entry.stage.trim().is_empty() {
            entry.stage = "attempt_settled".to_string();
        }
        entry.idempotency_key = Some(idem_key.clone());
        if entry.recorded_at_ms == 0 {
            entry.recorded_at_ms = unix_millis();
        }

        let path = self.telemetry_path();
        if let Ok(meta) = fs::symlink_metadata(&path) {
            ensure(
                !meta.file_type().is_symlink() && meta.file_type().is_file(),
                "refusing to append to symlinked experience_telemetry.jsonl",
            )?;
        }
        let mut line = serde_json::to_vec(&entry)?;
        line.push(b'\n');
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = opts.open(&path)?;
        file.write_all(&line)?;
        file.sync_data()?;

        if ring.len() >= MAX_EXPERIENCE_TELEMETRY_RING {
            ring.pop_front();
        }
        ring.push_back(idem_key);
        let _ = self.save_idempotency_ring_locked(&ring);
        Ok(true)
    }

    /// Convenience live telemetry append (`is_replay = false`).
    pub fn record(&self, entry: ExperienceTelemetry) -> Result<bool> {
        self.record_live(entry, false)
    }

    /// Read all persisted `ExperienceTelemetry` entries under a shared `fs2` lock.
    pub fn read_all(&self) -> Result<Vec<ExperienceTelemetry>> {
        if !self.telemetry_path().exists() {
            return Ok(Vec::new());
        }
        let lock = self.open_lock()?;
        lock.lock_shared()?;
        self.read_all_unlocked()
    }

    /// Compute offline read-only aggregation across all persisted `ExperienceTelemetry` entries.
    pub fn summarize_experience_telemetry(&self) -> Result<ExperienceTelemetrySummary> {
        let entries = self.read_all()?;
        Ok(summarize_experience_telemetry(&entries))
    }

    /// Join multi-stage telemetry rows into unified per-`Attempt` lifecycle records (`v4.5` Wave 3).
    pub fn join_attempt_lifecycle_records(&self) -> Result<Vec<AttemptLifecycleJoinedRecord>> {
        let entries = self.read_all()?;
        Ok(join_attempt_lifecycle_records(&entries))
    }
}

/// Default delayed-outcome maturity window (`5 min`) so newly settled attempts awaiting
/// verification, operator signoff, or `E2.5` falsification are excluded rather than miscounted as negative (`Review §4.8`).
pub const DEFAULT_DR_MATURITY_WINDOW_MS: u64 = 300_000;

/// Coarse surface difficulty stratum `(protocol_family, auth_complexity, gate_class)` (`v4.5` Wave 3 `§8.1`).
#[derive(
    Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
pub struct SurfaceDifficultyStrata {
    pub protocol_family: String,
    pub auth_complexity: String,
    pub gate_class: String,
}

impl Default for SurfaceDifficultyStrata {
    fn default() -> Self {
        Self {
            protocol_family: "rest".to_string(),
            auth_complexity: "standard".to_string(),
            gate_class: "direct".to_string(),
        }
    }
}

impl SurfaceDifficultyStrata {
    pub fn from_features(features: &BTreeMap<String, String>) -> Self {
        let pick = |key: &str, fallback: &str| -> String {
            features
                .get(key)
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .unwrap_or(fallback)
                .to_ascii_lowercase()
        };
        Self {
            protocol_family: pick("protocol_family", "rest"),
            auth_complexity: pick("auth_complexity", "standard"),
            gate_class: pick("gate_class", "direct"),
        }
    }
}

/// Single asset exposure record within an [`AttemptLifecycleJoinedRecord`] (`v4.5` Wave 3 `§8.1`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct MountedAssetExposure {
    pub asset_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub content_digest: String,
    /// Propensity score `e(x) in (0, 1]` (or `0.0` when estimated empirically per stratum).
    pub propensity_score: f64,
    /// Explicit-citation-prioritized, co-mount-amortized attribution credit weight.
    pub credit_weight: f64,
}

/// Lifecycle-joined per-`(case_id, attempt_id)` counterfactual evaluation record (`v4.5` Wave 3 `§8.1`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct AttemptLifecycleJoinedRecord {
    pub case_id: String,
    pub attempt_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation_id: Option<String>,
    pub surface_strata: SurfaceDifficultyStrata,
    pub mounted_assets: Vec<MountedAssetExposure>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub explicitly_cited_assets: BTreeSet<String>,
    pub net_tokens_used: u64,
    pub elapsed_ms: u64,
    pub coverage_level_delta: i32,
    pub bridged_verified_gaps: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verified_finding_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub operator_signed_finding_ids: Vec<String>,
    pub overturned_false_narrowed: bool,
    #[serde(default)]
    pub pending_async: bool,
    #[serde(default)]
    pub settled_at_ms: u64,
    #[serde(default)]
    pub latest_event_at_ms: u64,
}

impl AttemptLifecycleJoinedRecord {
    /// Composite per-attempt utility `u_j` (`v4.5` `NextGen §8.1`):
    /// rewards verified/signed findings, bridged verified gaps, and coverage delta while
    /// penalizing overturned `false_narrowed` closures and net token burn.
    pub fn composite_utility(&self) -> f64 {
        let signed_term = 5.0 * (self.operator_signed_finding_ids.len() as f64);
        let verified_term = 3.5 * (self.verified_finding_ids.len() as f64);
        let gap_term = 1.5 * f64::from(self.bridged_verified_gaps);
        let cov_term = 0.5 * f64::from(self.coverage_level_delta);
        let fn_penalty = if self.overturned_false_narrowed {
            4.0
        } else {
            0.0
        };
        let tok_cost = 0.25 * (self.net_tokens_used as f64 / 10_000.0);
        signed_term + verified_term + gap_term + cov_term - fn_penalty - tok_cost
    }

    /// True when this attempt is still awaiting asynchronous OOB callback or falls inside
    /// `min_maturity_window_ms` without a terminal verified/signed/false-narrowed signal (`Review §4.8`).
    pub fn is_immature_at(&self, now_ms: u64, min_maturity_window_ms: u64) -> bool {
        if self.pending_async {
            return true;
        }
        if min_maturity_window_ms == 0 || now_ms == 0 || self.settled_at_ms == 0 {
            return false;
        }
        let has_terminal_high_signal = !self.operator_signed_finding_ids.is_empty()
            || !self.verified_finding_ids.is_empty()
            || self.overturned_false_narrowed;
        !has_terminal_high_signal
            && now_ms >= self.settled_at_ms
            && now_ms.saturating_sub(self.settled_at_ms) < min_maturity_window_ms
    }
}

/// Stratified Doubly-Robust counterfactual utility estimate with Case-cluster robust SE (`v4.5` Wave 3 `§8.1` & `Review §4.8`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct DoublyRobustAssetEstimate {
    pub asset_id: String,
    pub mature_sample_count: usize,
    pub immature_excluded_count: usize,
    pub treated_count: usize,
    pub control_count: usize,
    /// Number of distinct `case_id` clusters contributing to cluster-robust SE (`Review §4.8`).
    pub cluster_count: usize,
    pub dr_utility_gain: f64,
    pub cluster_robust_se: f64,
    pub lcb_95: f64,
    pub ucb_95: f64,
    pub treated_false_narrowed_rate: f64,
    pub control_false_narrowed_rate: f64,
    pub false_narrowed_delta: f64,
    pub promotion_recommended: bool,
}

/// Summary report emitted by `PlatformEvolutionStore::evaluate_doubly_robust_report` and `GET /api/evolution/dr-report`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct DoublyRobustEvaluationReport {
    pub evaluated_at_ms: u64,
    pub min_maturity_window_ms: u64,
    pub total_joined_attempts: usize,
    pub mature_attempts: usize,
    pub immature_excluded_count: usize,
    pub distinct_case_clusters: usize,
    pub champion_generation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenger_generation: Option<String>,
    pub estimates: BTreeMap<String, DoublyRobustAssetEstimate>,
}

/// Fold multi-stage `ExperienceTelemetry` rows (`attempt_settled`, `finding_verified:<fid>`,
/// `finding_signed:<fid>`, `attempt_false_narrowed`) into unified per-`(case_id, attempt_id)`
/// [`AttemptLifecycleJoinedRecord`] entries (`v4.5` Wave 3 `§8.1`).
pub fn join_attempt_lifecycle_records(
    entries: &[ExperienceTelemetry],
) -> Vec<AttemptLifecycleJoinedRecord> {
    #[derive(Default)]
    struct RawJoined {
        generation_id: Option<String>,
        explicit_propensity: Option<f64>,
        features: BTreeMap<String, String>,
        asset_digests: BTreeMap<String, String>,
        cited: BTreeSet<String>,
        net_tokens_used: u64,
        elapsed_ms: u64,
        coverage_delta: u32,
        unlocked_gaps: u32,
        verified_fids: BTreeSet<String>,
        signed_fids: BTreeSet<String>,
        false_narrowed: bool,
        saw_pending_async: bool,
        saw_falsified: bool,
        earliest_ms: u64,
        latest_ms: u64,
    }

    let mut by_attempt: BTreeMap<(String, String), RawJoined> = BTreeMap::new();
    for entry in entries {
        let cid = entry.case_id.trim().to_string();
        let aid = entry.attempt_id.trim().to_string();
        if cid.is_empty() || aid.is_empty() {
            continue;
        }
        let slot = by_attempt.entry((cid, aid.clone())).or_default();
        for (fk, fv) in &entry.target_features {
            slot.features
                .entry(fk.clone())
                .or_insert_with(|| fv.clone());
        }
        if slot.generation_id.is_none() {
            slot.generation_id = entry
                .target_features
                .get("evolution_generation")
                .or_else(|| entry.target_features.get("generation_id"))
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
        }
        if slot.explicit_propensity.is_none() {
            slot.explicit_propensity = entry
                .target_features
                .get("propensity_score")
                .and_then(|s| s.trim().parse::<f64>().ok())
                .filter(|p| p.is_finite() && *p > 0.0 && *p <= 1.0);
        }

        let asset_id = entry.asset_id.trim().to_string();
        if !asset_id.is_empty() {
            slot.asset_digests
                .entry(asset_id.clone())
                .or_insert_with(|| entry.effective_content_digest().to_string());
        }
        for mid in &entry.mounted_card_ids {
            let m = mid.trim();
            if !m.is_empty() {
                slot.asset_digests.entry(m.to_string()).or_default();
            }
        }
        for cited in &entry.explicitly_cited_card_ids {
            let c = cited.trim();
            if !c.is_empty() && c != BASELINE_UNEXPOSED_ASSET_ID {
                slot.cited.insert(c.to_string());
            }
        }

        slot.net_tokens_used = slot.net_tokens_used.max(entry.token_cost);
        slot.elapsed_ms = slot.elapsed_ms.max(entry.elapsed_ms);
        slot.coverage_delta = slot.coverage_delta.max(entry.coverage_delta);
        slot.unlocked_gaps = slot.unlocked_gaps.max(entry.unlocked_gap_count);

        let stage = entry.effective_stage();
        if entry.false_narrowed || stage.starts_with("attempt_false_narrowed") {
            slot.false_narrowed = true;
        }
        if let Some(fid) = stage.strip_prefix("finding_verified:") {
            let clean = fid.trim();
            if !clean.is_empty() {
                slot.verified_fids.insert(clean.to_string());
            }
        }
        if let Some(fid) = stage.strip_prefix("finding_signed:") {
            let clean = fid.trim();
            if !clean.is_empty() {
                slot.signed_fids.insert(clean.to_string());
            }
        }
        if entry.pending_async {
            slot.saw_pending_async = true;
        } else if let Some(ref out) = entry.verified_signed_outcome {
            match out.trim().to_ascii_lowercase().as_str() {
                "signed" => {
                    if slot.signed_fids.is_empty() {
                        slot.signed_fids.insert(format!("signed:{aid}"));
                    }
                }
                "verified" => {
                    if slot.verified_fids.is_empty() {
                        slot.verified_fids.insert(format!("verified:{aid}"));
                    }
                }
                "falsified" => {
                    slot.saw_falsified = true;
                }
                _ => {}
            }
        }
        if entry.recorded_at_ms > 0 {
            if slot.earliest_ms == 0 || entry.recorded_at_ms < slot.earliest_ms {
                slot.earliest_ms = entry.recorded_at_ms;
            }
            slot.latest_ms = slot.latest_ms.max(entry.recorded_at_ms);
        }
    }

    let mut out = Vec::with_capacity(by_attempt.len());
    for ((case_id, attempt_id), raw) in by_attempt {
        let non_baseline_ids: Vec<String> = raw
            .asset_digests
            .keys()
            .filter(|k| k.as_str() != BASELINE_UNEXPOSED_ASSET_ID)
            .cloned()
            .collect();
        let prop = raw.explicit_propensity.unwrap_or(0.0);
        let mounted_assets = if non_baseline_ids.is_empty() {
            vec![MountedAssetExposure {
                asset_id: BASELINE_UNEXPOSED_ASSET_ID.to_string(),
                content_digest: "baseline".to_string(),
                propensity_score: prop,
                credit_weight: 1.0,
            }]
        } else {
            let total_n = non_baseline_ids.len() as f64;
            let cited_mounted_count = non_baseline_ids
                .iter()
                .filter(|id| raw.cited.contains(*id))
                .count();
            non_baseline_ids
                .into_iter()
                .map(|id| {
                    let digest = raw.asset_digests.get(&id).cloned().unwrap_or_default();
                    let weight = if cited_mounted_count == 0 {
                        1.0 / total_n
                    } else if cited_mounted_count == raw.asset_digests.len() {
                        1.0 / (cited_mounted_count as f64)
                    } else if raw.cited.contains(&id) {
                        0.75 / (cited_mounted_count as f64) + 0.25 / total_n
                    } else {
                        0.25 / total_n
                    };
                    MountedAssetExposure {
                        asset_id: id,
                        content_digest: digest,
                        propensity_score: prop,
                        credit_weight: weight,
                    }
                })
                .collect()
        };

        let pending_async = raw.saw_pending_async
            && raw.verified_fids.is_empty()
            && raw.signed_fids.is_empty()
            && !raw.saw_falsified;

        out.push(AttemptLifecycleJoinedRecord {
            case_id,
            attempt_id,
            generation_id: raw.generation_id,
            surface_strata: SurfaceDifficultyStrata::from_features(&raw.features),
            mounted_assets,
            explicitly_cited_assets: raw.cited,
            net_tokens_used: raw.net_tokens_used,
            elapsed_ms: raw.elapsed_ms,
            coverage_level_delta: raw.coverage_delta as i32,
            bridged_verified_gaps: raw.unlocked_gaps,
            verified_finding_ids: raw.verified_fids.into_iter().collect(),
            operator_signed_finding_ids: raw.signed_fids.into_iter().collect(),
            overturned_false_narrowed: raw.false_narrowed,
            pending_async,
            settled_at_ms: raw.earliest_ms,
            latest_event_at_ms: raw.latest_ms,
        });
    }
    out
}

/// Compute stratified Doubly-Robust counterfactual utility estimates across mature
/// [`AttemptLifecycleJoinedRecord`] samples, using `case_id`-clustered robust standard errors
/// and excluding immature samples within `min_maturity_window_ms` (`v4.5` Wave 3 `§8.1` & `Review §4.8`).
pub fn estimate_doubly_robust_asset_utility(
    records: &[AttemptLifecycleJoinedRecord],
    now_ms: u64,
    min_maturity_window_ms: u64,
) -> BTreeMap<String, DoublyRobustAssetEstimate> {
    let mut mature: Vec<&AttemptLifecycleJoinedRecord> = Vec::new();
    let mut immature_excluded_count = 0usize;
    for rec in records {
        if rec.is_immature_at(now_ms, min_maturity_window_ms) {
            immature_excluded_count += 1;
        } else {
            mature.push(rec);
        }
    }

    let mut candidate_keys: BTreeSet<String> = BTreeSet::new();
    for rec in records {
        for m in &rec.mounted_assets {
            if m.asset_id != BASELINE_UNEXPOSED_ASSET_ID && !m.asset_id.trim().is_empty() {
                candidate_keys.insert(m.asset_id.clone());
            }
        }
        if let Some(ref gid) = rec.generation_id
            && !gid.trim().is_empty()
        {
            candidate_keys.insert(gid.clone());
        }
    }

    let distinct_clusters: BTreeSet<&str> = mature.iter().map(|r| r.case_id.as_str()).collect();
    let cluster_count = distinct_clusters.len();
    let n_total = mature.len();

    let mut out = BTreeMap::new();
    for key in candidate_keys {
        let is_treated = |rec: &AttemptLifecycleJoinedRecord| -> Option<f64> {
            if let Some(m) = rec.mounted_assets.iter().find(|m| m.asset_id == key) {
                return Some(m.propensity_score);
            }
            if rec.generation_id.as_deref() == Some(key.as_str()) {
                let p = rec
                    .mounted_assets
                    .first()
                    .map(|m| m.propensity_score)
                    .unwrap_or(0.0);
                return Some(p);
            }
            None
        };

        let mut treated_count = 0usize;
        let mut control_count = 0usize;
        let mut treated_fn = 0usize;
        let mut control_fn = 0usize;
        let mut sum_y1 = 0.0;
        let mut sum_y0 = 0.0;

        #[derive(Default)]
        struct StratumAcc {
            n1: usize,
            n0: usize,
            sum_y1: f64,
            sum_y0: f64,
        }
        let mut strata: BTreeMap<&SurfaceDifficultyStrata, StratumAcc> = BTreeMap::new();

        for rec in &mature {
            let y = rec.composite_utility();
            let s_acc = strata.entry(&rec.surface_strata).or_default();
            if is_treated(rec).is_some() {
                treated_count += 1;
                sum_y1 += y;
                s_acc.n1 += 1;
                s_acc.sum_y1 += y;
                if rec.overturned_false_narrowed {
                    treated_fn += 1;
                }
            } else {
                control_count += 1;
                sum_y0 += y;
                s_acc.n0 += 1;
                s_acc.sum_y0 += y;
                if rec.overturned_false_narrowed {
                    control_fn += 1;
                }
            }
        }

        let treated_fn_rate = if treated_count > 0 {
            treated_fn as f64 / treated_count as f64
        } else {
            0.0
        };
        let control_fn_rate = if control_count > 0 {
            control_fn as f64 / control_count as f64
        } else {
            0.0
        };
        let false_narrowed_delta = treated_fn_rate - control_fn_rate;

        if n_total == 0 || treated_count == 0 || control_count == 0 {
            out.insert(
                key.clone(),
                DoublyRobustAssetEstimate {
                    asset_id: key,
                    mature_sample_count: n_total,
                    immature_excluded_count,
                    treated_count,
                    control_count,
                    cluster_count,
                    dr_utility_gain: 0.0,
                    cluster_robust_se: 0.0,
                    lcb_95: 0.0,
                    ucb_95: 0.0,
                    treated_false_narrowed_rate: treated_fn_rate,
                    control_false_narrowed_rate: control_fn_rate,
                    false_narrowed_delta,
                    promotion_recommended: false,
                },
            );
            continue;
        }

        let global_mu1 = sum_y1 / (treated_count as f64);
        let global_mu0 = sum_y0 / (control_count as f64);

        let mut psi_by_obs: Vec<(&str, f64)> = Vec::with_capacity(n_total);
        let mut sum_psi = 0.0;
        for rec in &mature {
            let y = rec.composite_utility();
            let s_acc = &strata[&rec.surface_strata];
            let mu1_s = if s_acc.n1 > 0 {
                s_acc.sum_y1 / (s_acc.n1 as f64)
            } else {
                global_mu1
            };
            let mu0_s = if s_acc.n0 > 0 {
                s_acc.sum_y0 / (s_acc.n0 as f64)
            } else {
                global_mu0
            };
            let emp_e = ((s_acc.n1 as f64) + 0.5) / ((s_acc.n1 + s_acc.n0) as f64 + 1.0);
            let psi = if let Some(raw_p) = is_treated(rec) {
                let e = if raw_p > 0.0 && raw_p < 1.0 {
                    raw_p.clamp(0.05, 0.95)
                } else {
                    emp_e.clamp(0.05, 0.95)
                };
                (mu1_s - mu0_s) + (y - mu1_s) / e
            } else {
                let raw_ctrl_p = rec
                    .mounted_assets
                    .first()
                    .map(|m| m.propensity_score)
                    .unwrap_or(0.0);
                // If control observation stored P(control) = `1 - holdout_ratio`, convert to P(treated) = `1 - P(control)`.
                let e = if raw_ctrl_p > 0.0 && raw_ctrl_p < 1.0 {
                    (1.0 - raw_ctrl_p).clamp(0.05, 0.95)
                } else {
                    emp_e.clamp(0.05, 0.95)
                };
                (mu1_s - mu0_s) - (y - mu0_s) / (1.0 - e)
            };
            sum_psi += psi;
            psi_by_obs.push((rec.case_id.as_str(), psi));
        }

        let dr_gain = sum_psi / (n_total as f64);

        // Case-cluster robust variance (`Review §4.8`): cluster residuals by `case_id`.
        let mut cluster_residuals: BTreeMap<&str, f64> = BTreeMap::new();
        for (cid, psi) in &psi_by_obs {
            *cluster_residuals.entry(*cid).or_insert(0.0) += *psi - dr_gain;
        }
        let g = cluster_residuals.len();
        let se = if g >= 2 {
            let sum_sq: f64 = cluster_residuals.values().map(|r| r * r).sum();
            let var = (g as f64 / ((g - 1) as f64)) * sum_sq / ((n_total as f64).powi(2));
            var.max(0.0).sqrt()
        } else if n_total >= 2 {
            let sum_sq: f64 = psi_by_obs
                .iter()
                .map(|(_, psi)| (*psi - dr_gain).powi(2))
                .sum();
            (sum_sq / ((n_total * (n_total - 1)) as f64))
                .max(0.0)
                .sqrt()
        } else {
            0.0
        };

        let lcb_95 = if g >= 2 {
            dr_gain - 1.96 * se
        } else {
            // Single-Case cluster cannot identify cross-Case variance (`cluster_count < 2`).
            (dr_gain - 1.96 * se).min(0.0)
        };
        let ucb_95 = dr_gain + 1.96 * se;
        let promotion_recommended = g >= 2
            && treated_count > 0
            && control_count > 0
            && lcb_95 > 0.0
            && false_narrowed_delta <= 0.0;

        out.insert(
            key.clone(),
            DoublyRobustAssetEstimate {
                asset_id: key,
                mature_sample_count: n_total,
                immature_excluded_count,
                treated_count,
                control_count,
                cluster_count: g,
                dr_utility_gain: dr_gain,
                cluster_robust_se: se,
                lcb_95,
                ucb_95,
                treated_false_narrowed_rate: treated_fn_rate,
                control_false_narrowed_rate: control_fn_rate,
                false_narrowed_delta,
                promotion_recommended,
            },
        );
    }

    out
}
