//! Operator-curated compounding assets (`#83` v6):
//! - Layer 3: `<platform_root>/platform/evolution/tuning.json` (clamped parameters + `model_profiles`),
//!   `manifest.json`, `generations/gen-NNNN/`, and append-only BLAKE3 hash-chained `audit.jsonl`.
//! - Layer 2: Externalized tactical `playbooks/*.json` (`<= 1_400B` hard cap, `(priority DESC, id ASC)`).
//! - Layer 1: Audited read-only global `operators/` (`LocalAnalysis | NetworkRead` only, single-read
//!   `O_NOFOLLOW` BLAKE3 verification before `stdin` execution, plain-text-escaped `nominations.jsonl`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use fs2::FileExt;
use regex::Regex;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::model::{ActorRole, RiskActionClass};
use crate::{Error, Result, ensure, unix_millis, valid_id};

pub use crate::experience_telemetry::{
    AssetExperienceStats, AttemptLifecycleJoinedRecord, BASELINE_UNEXPOSED_ASSET_ID,
    DEFAULT_DR_MATURITY_WINDOW_MS, DoublyRobustAssetEstimate, DoublyRobustEvaluationReport,
    EXPERIENCE_TELEMETRY_FILENAME, ExperienceTelemetry, ExperienceTelemetryStore,
    ExperienceTelemetrySummary, MAX_EXPERIENCE_TELEMETRY_RING, MountedAssetExposure,
    SurfaceDifficultyStrata, estimate_doubly_robust_asset_utility, join_attempt_lifecycle_records,
    summarize_experience_telemetry,
};

pub const MAX_PLAYBOOK_BYTES: usize = 1_400;
pub const MAX_OPERATOR_DESC_BYTES: usize = 160;
pub const MAX_OPERATOR_SCRIPT_BYTES: usize = 65_536;
pub const MAX_NOMINATION_RATIONALE_BYTES: usize = 512;

pub const DEFAULT_MAX_TOOL_OUTPUT_CHARS: usize = 12_000;
pub const MIN_MAX_TOOL_OUTPUT_CHARS: usize = 2_000;
pub const MAX_MAX_TOOL_OUTPUT_CHARS: usize = 64_000;

pub const DEFAULT_HTTP_BATCH_PREVIEW_BYTES: usize = 240;
pub const MAX_HTTP_BATCH_PREVIEW_BYTES: usize = 1_024;

pub const DEFAULT_MAX_MOUNTED_PLAYBOOKS: usize = 6;
pub const MIN_MOUNTED_PLAYBOOKS: usize = 1;
pub const MAX_MOUNTED_PLAYBOOKS: usize = 6;

pub const DEFAULT_MAX_OPEN_SEAMS_PER_VERDICT: usize = 3;
pub const DEFAULT_MAX_SEAM_DEPTH: u8 = 2;
pub const DEFAULT_MAX_OPAQUE_PIVOTS_PER_SURFACE: u32 = 2;
pub const DEFAULT_RECON_SEED_TURN_BUDGET: usize = 6;
pub const DEFAULT_PHASE3_MAX_WAIT_SECS: u64 = 900;
pub const DEFAULT_MAX_E8_CRITIC_ROUNDS: u8 = 1;
pub const DEFAULT_MAX_CRITIC_SAMPLES: usize = 12;

fn default_max_open_seams_per_verdict() -> usize {
    DEFAULT_MAX_OPEN_SEAMS_PER_VERDICT
}
fn default_max_seam_depth() -> u8 {
    DEFAULT_MAX_SEAM_DEPTH
}
fn default_max_opaque_pivots_per_surface() -> u32 {
    DEFAULT_MAX_OPAQUE_PIVOTS_PER_SURFACE
}
fn default_recon_seed_turn_budget() -> usize {
    DEFAULT_RECON_SEED_TURN_BUDGET
}
fn default_phase3_max_wait_secs() -> u64 {
    DEFAULT_PHASE3_MAX_WAIT_SECS
}
fn default_max_e8_critic_rounds() -> u8 {
    DEFAULT_MAX_E8_CRITIC_ROUNDS
}
fn default_max_critic_samples() -> usize {
    DEFAULT_MAX_CRITIC_SAMPLES
}

pub const GENESIS_EVOLUTION_AUDIT_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

// ---------------------------------------------------------------------------
// Text Hygiene: ANSI / Control Stripping & Plain-Text Diff
// ---------------------------------------------------------------------------

fn ansi_escape_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?:\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_])")
            .expect("valid ansi_escape_regex")
    })
}

/// Strip ANSI CSI/OSC escape sequences and ASCII control characters (`< 0x20` except `\n`, `\t`,
/// plus `0x7f` DEL). Used for `http_batch` `untrusted_preview` and safe operator review views.
pub fn strip_ansi_and_control_chars(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    let normalized = raw.replace("\r\n", "\n");
    let no_ansi = ansi_escape_regex().replace_all(&normalized, "");
    let mut out = String::with_capacity(no_ansi.len());
    for ch in no_ansi.chars() {
        if ch == '\n' || ch == '\t' {
            out.push(ch);
        } else if (ch as u32) < 0x20 || ch == '\u{007f}' {
            continue;
        } else {
            out.push(ch);
        }
    }
    out
}

/// Escape/sanitize untrusted nomination or script text so Web/CLI operator review renders strictly
/// plain text without terminal escape injection or NUL bytes.
pub fn escape_plain_text_for_review(raw: &str) -> String {
    strip_ansi_and_control_chars(raw)
}

/// Produce a deterministic plain-text line diff (`--- current` / `+++ proposed`) for operator review.
pub fn compute_plain_text_diff(existing: &str, proposed: &str) -> String {
    let clean_old = escape_plain_text_for_review(existing);
    let clean_new = escape_plain_text_for_review(proposed);
    let old_lines: Vec<&str> = clean_old.lines().collect();
    let new_lines: Vec<&str> = clean_new.lines().collect();
    let mut out = String::from("--- existing\n+++ proposed\n");
    let max_len = old_lines.len().max(new_lines.len());
    for idx in 0..max_len {
        match (old_lines.get(idx).copied(), new_lines.get(idx).copied()) {
            (Some(a), Some(b)) if a == b => {
                out.push_str("  ");
                out.push_str(a);
                out.push('\n');
            }
            (Some(a), Some(b)) => {
                out.push_str("- ");
                out.push_str(a);
                out.push('\n');
                out.push_str("+ ");
                out.push_str(b);
                out.push('\n');
            }
            (Some(a), None) => {
                out.push_str("- ");
                out.push_str(a);
                out.push('\n');
            }
            (None, Some(b)) => {
                out.push_str("+ ");
                out.push_str(b);
                out.push('\n');
            }
            (None, None) => {}
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Layer 3: Tuning Parameters, Manifest, and Hash-Chained Audit Log
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(default)]
pub struct TuningOverrides {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_tool_output_chars: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_batch_preview_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_mounted_playbooks: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enable_two_stage_settlement: Option<bool>,
}

impl TuningOverrides {
    pub fn clamped(&self) -> Self {
        Self {
            max_tool_output_chars: self
                .max_tool_output_chars
                .map(|v| v.clamp(MIN_MAX_TOOL_OUTPUT_CHARS, MAX_MAX_TOOL_OUTPUT_CHARS)),
            http_batch_preview_bytes: self
                .http_batch_preview_bytes
                .map(|v| v.min(MAX_HTTP_BATCH_PREVIEW_BYTES)),
            max_mounted_playbooks: self
                .max_mounted_playbooks
                .map(|v| v.clamp(MIN_MOUNTED_PLAYBOOKS, MAX_MOUNTED_PLAYBOOKS)),
            enable_two_stage_settlement: self.enable_two_stage_settlement,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(default)]
pub struct EvolutionTuning {
    pub max_tool_output_chars: usize,
    pub http_batch_preview_bytes: usize,
    pub max_mounted_playbooks: usize,
    pub enable_two_stage_settlement: bool,
    #[serde(default = "default_max_open_seams_per_verdict")]
    pub max_open_seams_per_verdict: usize,
    #[serde(default = "default_max_seam_depth")]
    pub max_seam_depth: u8,
    #[serde(default = "default_max_opaque_pivots_per_surface")]
    pub max_opaque_pivots_per_surface: u32,
    #[serde(default = "default_recon_seed_turn_budget")]
    pub recon_seed_turn_budget: usize,
    #[serde(default = "default_phase3_max_wait_secs")]
    pub phase3_max_wait_secs: u64,
    #[serde(default = "default_max_e8_critic_rounds")]
    pub max_e8_critic_rounds: u8,
    #[serde(default = "default_max_critic_samples")]
    pub max_critic_samples: usize,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub model_profiles: BTreeMap<String, TuningOverrides>,
}

impl Default for EvolutionTuning {
    fn default() -> Self {
        Self {
            max_tool_output_chars: DEFAULT_MAX_TOOL_OUTPUT_CHARS,
            http_batch_preview_bytes: DEFAULT_HTTP_BATCH_PREVIEW_BYTES,
            max_mounted_playbooks: DEFAULT_MAX_MOUNTED_PLAYBOOKS,
            enable_two_stage_settlement: true,
            max_open_seams_per_verdict: DEFAULT_MAX_OPEN_SEAMS_PER_VERDICT,
            max_seam_depth: DEFAULT_MAX_SEAM_DEPTH,
            max_opaque_pivots_per_surface: DEFAULT_MAX_OPAQUE_PIVOTS_PER_SURFACE,
            recon_seed_turn_budget: DEFAULT_RECON_SEED_TURN_BUDGET,
            phase3_max_wait_secs: DEFAULT_PHASE3_MAX_WAIT_SECS,
            max_e8_critic_rounds: DEFAULT_MAX_E8_CRITIC_ROUNDS,
            max_critic_samples: DEFAULT_MAX_CRITIC_SAMPLES,
            model_profiles: BTreeMap::new(),
        }
    }
}

impl EvolutionTuning {
    pub fn validate(&self) -> Result<()> {
        ensure(
            (MIN_MAX_TOOL_OUTPUT_CHARS..=MAX_MAX_TOOL_OUTPUT_CHARS)
                .contains(&self.max_tool_output_chars),
            "max_tool_output_chars must be in 2000..=64000",
        )?;
        ensure(
            self.http_batch_preview_bytes <= MAX_HTTP_BATCH_PREVIEW_BYTES,
            "http_batch_preview_bytes must be <= 1024",
        )?;
        ensure(
            (MIN_MOUNTED_PLAYBOOKS..=MAX_MOUNTED_PLAYBOOKS).contains(&self.max_mounted_playbooks),
            "max_mounted_playbooks must be in 1..=6",
        )?;
        ensure(
            (1..=8).contains(&self.max_open_seams_per_verdict),
            "max_open_seams_per_verdict must be in 1..=8",
        )?;
        ensure(
            (1..=6).contains(&self.max_seam_depth),
            "max_seam_depth must be in 1..=6",
        )?;
        ensure(
            (1..=8).contains(&self.max_opaque_pivots_per_surface),
            "max_opaque_pivots_per_surface must be in 1..=8",
        )?;
        ensure(
            (2..=20).contains(&self.recon_seed_turn_budget),
            "recon_seed_turn_budget must be in 2..=20",
        )?;
        ensure(
            (30..=86_400).contains(&self.phase3_max_wait_secs),
            "phase3_max_wait_secs must be in 30..=86400",
        )?;
        ensure(
            self.max_e8_critic_rounds <= 4,
            "max_e8_critic_rounds must be in 0..=4",
        )?;
        ensure(
            (1..=32).contains(&self.max_critic_samples),
            "max_critic_samples must be in 1..=32",
        )?;
        Ok(())
    }

    pub fn clamped(&self) -> Self {
        let mut profiles = BTreeMap::new();
        for (k, v) in &self.model_profiles {
            let trimmed = k.trim();
            if !trimmed.is_empty() && trimmed.len() <= 128 {
                profiles.insert(trimmed.to_string(), v.clamped());
            }
        }
        Self {
            max_tool_output_chars: self
                .max_tool_output_chars
                .clamp(MIN_MAX_TOOL_OUTPUT_CHARS, MAX_MAX_TOOL_OUTPUT_CHARS),
            http_batch_preview_bytes: self
                .http_batch_preview_bytes
                .min(MAX_HTTP_BATCH_PREVIEW_BYTES),
            max_mounted_playbooks: self
                .max_mounted_playbooks
                .clamp(MIN_MOUNTED_PLAYBOOKS, MAX_MOUNTED_PLAYBOOKS),
            enable_two_stage_settlement: self.enable_two_stage_settlement,
            max_open_seams_per_verdict: self.max_open_seams_per_verdict.clamp(1, 8),
            max_seam_depth: self.max_seam_depth.clamp(1, 6),
            max_opaque_pivots_per_surface: self.max_opaque_pivots_per_surface.clamp(1, 8),
            recon_seed_turn_budget: self.recon_seed_turn_budget.clamp(2, 20),
            phase3_max_wait_secs: self.phase3_max_wait_secs.clamp(30, 86_400),
            max_e8_critic_rounds: self.max_e8_critic_rounds.clamp(0, 4),
            max_critic_samples: self.max_critic_samples.clamp(1, 32),
            model_profiles: profiles,
        }
    }

    pub fn resolve_for_model(&self, model_name: &str) -> Self {
        let base = self.clamped();
        let trimmed = model_name.trim();
        let matched = base.model_profiles.get(trimmed).or_else(|| {
            let lc = trimmed.to_ascii_lowercase();
            base.model_profiles
                .iter()
                .find(|(pat, _)| !pat.is_empty() && lc.contains(&pat.to_ascii_lowercase()))
                .map(|(_, ov)| ov)
        });
        let Some(ov) = matched else {
            return base;
        };
        let ov = ov.clamped();
        Self {
            max_tool_output_chars: ov
                .max_tool_output_chars
                .unwrap_or(base.max_tool_output_chars),
            http_batch_preview_bytes: ov
                .http_batch_preview_bytes
                .unwrap_or(base.http_batch_preview_bytes),
            max_mounted_playbooks: ov
                .max_mounted_playbooks
                .unwrap_or(base.max_mounted_playbooks),
            enable_two_stage_settlement: ov
                .enable_two_stage_settlement
                .unwrap_or(base.enable_two_stage_settlement),
            max_open_seams_per_verdict: base.max_open_seams_per_verdict,
            max_seam_depth: base.max_seam_depth,
            max_opaque_pivots_per_surface: base.max_opaque_pivots_per_surface,
            recon_seed_turn_budget: base.recon_seed_turn_budget,
            phase3_max_wait_secs: base.phase3_max_wait_secs,
            max_e8_critic_rounds: base.max_e8_critic_rounds,
            max_critic_samples: base.max_critic_samples,
            model_profiles: base.model_profiles,
        }
    }

    pub fn digest(&self) -> String {
        let canonical = self.clamped();
        let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"holmes-v4-evolution-tuning\0");
        hasher.update(&bytes);
        hasher.finalize().to_hex().to_string()
    }
}

pub const DEFAULT_CHAMPION_GENERATION: &str = "gen-champion-v4.5";
pub const DEFAULT_CHALLENGER_HOLDOUT_RATIO: f64 = 0.15;

fn default_champion_generation() -> String {
    DEFAULT_CHAMPION_GENERATION.to_string()
}

fn default_challenger_holdout_ratio() -> f64 {
    DEFAULT_CHALLENGER_HOLDOUT_RATIO
}

fn default_staged_by() -> String {
    "operator".to_string()
}

/// Shadow challenger generation staged alongside `champion_generation` (`v4.5` Wave 3 `§8.2`).
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ChallengerGenerationSpec {
    pub generation_id: String,
    #[serde(default = "default_challenger_holdout_ratio")]
    pub holdout_ratio: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub playbooks_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tuning_overrides: Option<TuningOverrides>,
    #[serde(default = "default_staged_by")]
    pub staged_by: String,
    #[serde(default)]
    pub staged_at_ms: u64,
    #[serde(default)]
    pub benchmark_passed: bool,
}

impl Default for ChallengerGenerationSpec {
    fn default() -> Self {
        Self {
            generation_id: String::new(),
            holdout_ratio: DEFAULT_CHALLENGER_HOLDOUT_RATIO,
            playbooks_digest: None,
            tuning_overrides: None,
            staged_by: default_staged_by(),
            staged_at_ms: 0,
            benchmark_passed: false,
        }
    }
}

impl PartialEq for ChallengerGenerationSpec {
    fn eq(&self, other: &Self) -> bool {
        self.generation_id == other.generation_id
            && self.holdout_ratio.to_bits() == other.holdout_ratio.to_bits()
            && self.playbooks_digest == other.playbooks_digest
            && self.tuning_overrides == other.tuning_overrides
            && self.staged_by == other.staged_by
            && self.staged_at_ms == other.staged_at_ms
            && self.benchmark_passed == other.benchmark_passed
    }
}

impl Eq for ChallengerGenerationSpec {}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(default)]
pub struct EvolutionManifest {
    pub active_generation: u64,
    pub tuning_digest: String,
    pub playbooks_digest: String,
    pub operators_digest: String,
    pub updated_at_ms: u64,
    #[serde(default = "default_champion_generation")]
    pub champion_generation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenger_generation: Option<ChallengerGenerationSpec>,
}

impl Default for EvolutionManifest {
    fn default() -> Self {
        Self {
            active_generation: 0,
            tuning_digest: String::new(),
            playbooks_digest: String::new(),
            operators_digest: String::new(),
            updated_at_ms: 0,
            champion_generation: default_champion_generation(),
            challenger_generation: None,
        }
    }
}

/// Deterministic Case-level shadow holdout router (`v4.5` Wave 3 `§8.2`):
/// hashes `blake3(case_id || challenger_id)` to assign `holdout_ratio` (`0.05..=0.50`) of Cases
/// to `challenger_generation` with exact `(generation_id, propensity_score)`.
pub fn route_case_evolution_generation(
    case_id: &str,
    manifest: &EvolutionManifest,
) -> (String, f64) {
    let champ = if manifest.champion_generation.trim().is_empty() {
        DEFAULT_CHAMPION_GENERATION
    } else {
        manifest.champion_generation.trim()
    };
    let Some(ref chall) = manifest.challenger_generation else {
        return (champ.to_string(), 1.0);
    };
    let chall_id = chall.generation_id.trim();
    if chall_id.is_empty() {
        return (champ.to_string(), 1.0);
    }
    let ratio = if chall.holdout_ratio.is_finite() {
        chall.holdout_ratio.clamp(0.05, 0.50)
    } else {
        DEFAULT_CHALLENGER_HOLDOUT_RATIO
    };
    let mut hasher = blake3::Hasher::new();
    hasher.update(case_id.trim().as_bytes());
    hasher.update(b"\0");
    hasher.update(chall_id.as_bytes());
    let digest = hasher.finalize();
    let mut raw8 = [0u8; 8];
    raw8.copy_from_slice(&digest.as_bytes()[..8]);
    let u = (u64::from_le_bytes(raw8) as f64) / (u64::MAX as f64);
    if u < ratio {
        (chall_id.to_string(), ratio)
    } else {
        (champ.to_string(), 1.0 - ratio)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct EvolutionAuditEntry {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub prev_hash: String,
    pub hash: String,
    pub actor: String,
    pub action: String,
    pub summary: String,
}

impl EvolutionAuditEntry {
    pub fn compute_hash(
        seq: u64,
        timestamp_ms: u64,
        prev_hash: &str,
        actor: &str,
        action: &str,
        summary: &str,
    ) -> Result<String> {
        let payload = serde_json::to_vec(&(seq, timestamp_ms, prev_hash, actor, action, summary))?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"holmes-v4-evolution-audit\0");
        hasher.update(&payload);
        Ok(hasher.finalize().to_hex().to_string())
    }

    pub fn verify(&self, expected_prev_hash: &str, expected_seq: u64) -> Result<bool> {
        if self.seq != expected_seq || self.prev_hash != expected_prev_hash {
            return Ok(false);
        }
        let expected = Self::compute_hash(
            self.seq,
            self.timestamp_ms,
            &self.prev_hash,
            &self.actor,
            &self.action,
            &self.summary,
        )?;
        Ok(self.hash == expected)
    }
}

// ---------------------------------------------------------------------------
// Layer 2: Externalized Tactical Playbooks (`playbooks/*.json`)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct TacticalPlaybookSpec {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub priority: i32,
    pub enabled: bool,
    #[serde(default)]
    pub triggers: Vec<String>,
    pub content: String,
}

impl TacticalPlaybookSpec {
    pub fn validate(&self) -> Result<()> {
        ensure(
            valid_evolution_slug(&self.id),
            format!("invalid playbook id '{}'", self.id),
        )?;
        ensure(
            !self.title.trim().is_empty() && self.title.len() <= 160,
            "playbook title must be 1..=160 bytes",
        )?;
        ensure(
            !self.content.trim().is_empty() && self.content.len() <= MAX_PLAYBOOK_BYTES,
            format!(
                "playbook '{}' content exceeds {MAX_PLAYBOOK_BYTES} byte hard cap (got {}B)",
                self.id,
                self.content.len()
            ),
        )?;
        ensure(
            self.triggers.len() <= 32
                && self
                    .triggers
                    .iter()
                    .all(|t| !t.trim().is_empty() && t.len() <= 64),
            "playbook triggers must have <= 32 non-empty keywords (<= 64B each)",
        )?;
        Ok(())
    }
}

/// Built-in tactical playbooks seeded into `<platform_root>/platform/evolution/playbooks/` with
/// `priority = 0` (`01`..`06` pre-#83 Worker playbook blocks, `07-immediate-settlement` disabled by
/// default, and `#102` elite `08-architectural-waf-auth-bypass` & `09-unorthodox-seams-and-chaining`).
pub fn builtin_seed_playbooks() -> Vec<TacticalPlaybookSpec> {
    vec![
        TacticalPlaybookSpec {
            id: "01-graphql-export".into(),
            title: "GraphQL & Data Export Assessment".into(),
            priority: 0,
            enabled: true,
            triggers: vec!["graphql".into(), "batchexport".into()],
            content: "[TACTICAL PLAYBOOK — GRAPHQL & DATA EXPORT ASSESSMENT]\n\
             1. DO NOT stop at missing-field configuration error oracles! Construct a real minimal read-only query (`pageSize: 1` / `limit: 1`) using the captured session/contract and send live requests immediately.\n\
             2. Probe GraphQL schema surface: test `__schema` / `__type` introspection, field-suggestion error messages on near-miss field names, and operation/objectType enumeration.\n\
             3. Test authorization & relational traversal: project sensitive fields (password hashes, tokens, mobile/PII, integration secrets), traverse nested/related `objectType` edges, tamper `tenantId`/`orgId`/`condition` filters, and compare `user_a` vs `user_b` vs `none` (`auth_diff_probe`).\n\
             4. Test query/filter injection (SQL/OData/GraphQL argument injection, alias batching) with read-only payloads."
                .into(),
        },
        TacticalPlaybookSpec {
            id: "02-xss-spa".into(),
            title: "Backend & SPA XSS Assessment".into(),
            priority: 0,
            enabled: true,
            triggers: vec!["xss".into(), "跨站".into()],
            content: "[TACTICAL PLAYBOOK — BACKEND & SPA XSS ASSESSMENT]\n\
             1. Enumerate reflection & client-render sinks across authenticated/unauthenticated surfaces: search/filter echoes, customPage/template schema fields, preview endpoints, error echoes, and URL/DOM (`location.hash`, `redirect`, `postMessage`) sinks.\n\
             2. Use non-destructive read/preview/canary payloads (`\"'><svg/onload=...>`, template `{{7*7}}`) — verify unescaped execution context (`Content-Type: text/html` or live DOM execution via `browser_render` / `chrome-hook`) rather than flagging JSON-encoded reflections."
                .into(),
        },
        TacticalPlaybookSpec {
            id: "03-idor-multitenant".into(),
            title: "Multi-Tenant IDOR, Write-Plane & Privilege Escalation".into(),
            priority: 0,
            enabled: true,
            triggers: vec![
                "profile".into(),
                "account".into(),
                "role".into(),
                "permission".into(),
                "setting".into(),
                "mass".into(),
                "idor".into(),
                "bola".into(),
                "multitenant".into(),
                "tenant".into(),
                "authz".into(),
                "越权".into(),
            ],
            content: "[TACTICAL PLAYBOOK — MULTI-TENANT IDOR, WRITE-PLANE & PRIVILEGE ESCALATION]\n\
             1. Method-level completeness: NEVER assume `/resource/{id}` is dead because `GET /resource/{id}` returned `404`! Always check `read_endpoint_coverage(unprobed_methods=true)` and `extracted_api_contracts`, and explicitly test cross-tenant `DELETE`, `PATCH`, and `PUT` on object endpoints (e.g. `DELETE /v1/projects/{victim_id}`) with User B's credentials.\n\
             2. Write-body tenant/owner attribution & mass-assignment: even when `GET /collection` is user-scoped, test `POST`/`PUT`/`PATCH` create/save/upsert bodies with caller-supplied ownership keys (`user`, `userId`, `owner`, `author`, `org_id`, `tenant_id`) set to Victim A's user/org ID from User B's session (followed by Victim A `GET` readback witnessing cross-namespace object injection!), as well as privilege fields (`role`, `is_admin`, `permissions`, `plan`, `verified`).\n\
             3. Strict Truth Gate #2 discipline: NEVER file `BrokenAccessControl` on `4xx`/`5xx` shared downstream errors or on endpoints that ignore the path `:id` (verify with a non-existent sentinel ID and prove actual victim data disclosure or post-write state mutation)."
                .into(),
        },
        TacticalPlaybookSpec {
            id: "03b-auth-state-machine".into(),
            title: "Auth, Signup & Invite State-Machine Assessment".into(),
            priority: 0,
            enabled: true,
            triggers: vec![
                "signup".into(),
                "register".into(),
                "invite".into(),
                "join".into(),
                "reset".into(),
                "auth".into(),
                "jwt".into(),
                "token".into(),
                "session".into(),
            ],
            content: "[TACTICAL PLAYBOOK — AUTH, SIGNUP & INVITE STATE-MACHINE ASSESSMENT]\n\
             1. State-switching & identity normalization: inspect `extracted_api_contracts` / decoded JS for hidden flow fields (`signupMethod: \"join\"` + `orgId`, `inviteCode`, `orgId`, `role`) and send direct API requests even if frontend pages fail; test identity normalization boundaries (email case `User@` vs `user@`, whitespace, reset-token reuse/binding).\n\
             2. Offline-first token/session integrity & purpose confusion: inspect live credential envelopes & issuing artifacts (`active_vault_roles` / `issued_by -> artifact`), locally verify whether issued tokens/cookies validate under degraded/empty/default secrets (`\"\"`, fallback dev keys, `alg`/`kid` confusion) BEFORE assuming secret immunity, and test cross-surface purpose confusion (scoped/reset/invite tokens reused as general session bearers)."
                .into(),
        },
        TacticalPlaybookSpec {
            id: "04-client-crypto-bundle".into(),
            title: "Client-Side Crypto & Auth Bundle Reverse".into(),
            priority: 0,
            enabled: true,
            triggers: vec![
                "login".into(),
                "encrypt".into(),
                "cipher".into(),
                "aes".into(),
                "sign".into(),
                "crypto".into(),
                "bundle".into(),
                "hmac".into(),
                "cookie".into(),
                "前端加密".into(),
            ],
            content: "[TACTICAL PLAYBOOK — CLIENT-SIDE CRYPTO & AUTH BUNDLE REVERSE]\n\
             1. Bundle & live-envelope inspection: inspect JS bundles, `chrome-hook` XHR/crypto hooks (`browser_eval(dump_hooks=true)`), and captured credential envelopes (JWT/JWE/HMAC/serialized or encrypted cookies, custom signing headers) for hardcoded keys, IVs, signature formulas, or offline-verifiable empty/default/fallback secrets.\n\
             2. Crystallize reusable helpers: package discovered signer/encryptor or token-minting logic via `crystallize_tool` or `tools/holmes_http.py` so downstream intents can send valid signed/forged requests directly without repeating bundle archaeology."
                .into(),
        },
        TacticalPlaybookSpec {
            id: "05-ssrf-path-traversal".into(),
            title: "SSRF Chain & Path Traversal".into(),
            priority: 0,
            enabled: true,
            triggers: vec![
                "avatar".into(),
                "webhook".into(),
                "fetch".into(),
                "ssrf".into(),
                "import".into(),
                "download".into(),
                "file".into(),
                "upload".into(),
                "multipart".into(),
                "export".into(),
                "path".into(),
                "template".into(),
            ],
            content: "[TACTICAL PLAYBOOK — SSRF CHAIN, MULTIPART & FILE SELF-CANARY WITNESS]\n\
             1. On URL-accepting fields (`avatar_url`, `webhook_url`, `callback`, `import_url`, `preview`, `endpoint`, `baseURL`), test controlled loopback/internal endpoints (`http://127.0.0.1:...`, internal container services, or `mint_oob_canary` tokens) and inspect response body/status/timing differentials.\n\
             2. Compliant Self-Uploaded Canary on File/Image Pipelines: `http_request` / `http_batch` `multipart_parts` automatically places text metadata fields (`file_id`, `endpoint`, `width`, `height`, `type`) ahead of file streams (RFC 7578 §4.3) and supports binary `value_base64: \"{{minimal_png_base64}}\"` + `{{random_uuid}}`. For image/avatar endpoints (`sharp`/`Pillow`), pass `content_type: \"image/png\"`, `value_base64: \"{{minimal_png_base64}}\"` plus required form metadata (`file_id`, `endpoint`, `width`, `height`) — NEVER park the file plane just because a separate document-embedding route fails!\n\
             3. Two-Step Cross-User File BOLA & Path Traversal Witness: once `user_a` uploads a compliant canary file and obtains real `file_id` + `filepath` + `source`, test (a) `user_b` cross-account `GET` download and `DELETE` (`files=[{file_id, filepath, source, embedded}]`) verified by `user_a` `GET` `200 -> 404` readback, and (b) verbatim relative/encoded `filename` (`../`, `%2e%2e%2f`) or `file_id`/`filepath` traversal."
                .into(),
        },
        TacticalPlaybookSpec {
            id: "06-sqli-differential".into(),
            title: "Differential Filter & SQL Injection".into(),
            priority: 0,
            enabled: true,
            triggers: vec![
                "search".into(),
                "filter".into(),
                "sort".into(),
                "order".into(),
                "query".into(),
                "product".into(),
                "sql".into(),
                "注入".into(),
            ],
            content: "[TACTICAL PLAYBOOK — DIFFERENTIAL FILTER & SQL INJECTION]\n\
             1. Use paired boolean/syntax differential probes (`q=test' AND '1'='1` vs `q=test' AND '1'='2`, numeric `1-0` vs `1/0`, `ORDER BY 1` vs `ORDER BY 9999`) via `http_batch`.\n\
             2. Prove injection via deterministic true/false row-count or SQL error differentials with `negative_control_url` rather than relying on status `200` alone."
                .into(),
        },
        TacticalPlaybookSpec {
            id: "07-immediate-settlement".into(),
            title: "Immediate Evidence Settlement".into(),
            priority: 0,
            enabled: false,
            triggers: vec!["*".into()],
            content: "[TACTICAL PLAYBOOK — IMMEDIATE EVIDENCE SETTLEMENT]\n\
             1. As soon as an on-wire response + negative/sentinel control proves a vulnerability, call `propose_finding` in the VERY NEXT turn before pivoting to new endpoints.\n\
             2. Persist verified auth capabilities or dead ends immediately so zero discoveries remain stranded in local chat memory."
                .into(),
        },
        TacticalPlaybookSpec {
            id: "08-architectural-waf-auth-bypass".into(),
            title: "5-Layer Architectural, Parser & Protocol Bypass".into(),
            priority: 0,
            enabled: true,
            triggers: vec![
                "403".into(),
                "401".into(),
                "waf".into(),
                "bypass".into(),
                "forbidden".into(),
                "blocked".into(),
                "gateway".into(),
                "middleware".into(),
                "proxy".into(),
                "filter".into(),
                "绕过".into(),
                "拦截".into(),
            ],
            content: "[TACTICAL PLAYBOOK — 5-LAYER ARCHITECTURAL & PARSER BYPASS]\n\
             1. L1 Edge/Proxy <-> Origin Desync: test path normalization differentials (`/api/v1/..;/admin`, `/admin;v=1`, `%2e%2e%2f`, double URL-encoding, trailing `.`/`/`), routing headers (`X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-Prefix`), and HTTP/2 `:authority` vs `Host`. Treat `403 -> 400/415/422/500` transitions as breakthrough proof you bypassed the gateway!\n\
             2. L2 Content-Type & Serializer Confusion: switch `application/json` <-> `application/x-www-form-urlencoded` <-> `multipart/form-data` <-> `application/xml`; test duplicate JSON keys (`{\"role\":\"user\",\"role\":\"admin\"}` first-wins vs last-wins), array/object folding (`id[]=1`), and non-ASCII charsets (`charset=utf-16be` / `ibm037`) to blind WAF body lexers.\n\
             3. L3 Entrypoint & Plane Switching: if REST returns 403, pivot to the same domain service via GraphQL resolvers, batch/import/export endpoints, mobile/legacy prefixes (`/v1/`, `/internal/`, `/m/api`), or WebSocket frames.\n\
             4. L4 Identity, Crypto & Normalization: test Unicode NFKC equivalence (`K`/`ﬁ`/case-folding) past blocklists, JWT `kid` path/SQLi & `jku`/`aud` confusion, and `X-HTTP-Method-Override`.\n\
             5. L5 Temporal & State Skipping: test concurrent single-packet TOCTOU races and cross-flow step-skipping (seed state in low-privilege flow A, finalize in flow B)."
                .into(),
        },
        TacticalPlaybookSpec {
            id: "09-unorthodox-seams-and-chaining".into(),
            title: "Unorthodox Seams, Async Secondary Contexts & Impact Escalation".into(),
            priority: 0,
            enabled: true,
            triggers: vec![
                "chain".into(),
                "escalat".into(),
                "primitive".into(),
                "export".into(),
                "pdf".into(),
                "render".into(),
                "cache".into(),
                "async".into(),
                "race".into(),
                "second".into(),
                "leak".into(),
                "redirect".into(),
                "深挖".into(),
                "串联".into(),
            ],
            content: "[TACTICAL PLAYBOOK — UNORTHODOX SEAMS & CHAIN-TO-IMPACT ESCALATION]\n\
             1. Mandatory Impact Escalation (Low Primitive != Final Stop): NEVER stop at filing an isolated `info`/`low` config leak, JS key, open redirect, SSRF, or file read. Register it via `record_primitive` and IMMEDIATELY test harmless vertical chaining: use leaked secrets/keys to forge signed high-privilege requests, use file read on env/config secrets, chain open redirect + OAuth `redirect_uri` quirks for ATO, or pivot SSRF to internal admin/metadata services.\n\
             2. Async & Secondary Execution Contexts: plant benign identifiable markers in low-privilege inputs that later execute inside high-privilege async consumers — headless PDF/HTML exporters (`wkhtmltopdf`/Chromium LFI/SSRF), webhook dispatchers, scheduled jobs, or admin review views.\n\
             3. Client-Side Seams & Cache Deception: test CSPT (Client-Side Path Traversal) + Web Cache Deception (`/api/me/..%2fstatic.css`), `postMessage` origin-regex flaws, and RSC / Server Action boundary deserialization."
                .into(),
        },
    ]
}

pub fn sort_playbooks(playbooks: &mut [TacticalPlaybookSpec]) {
    playbooks.sort_by(|a, b| b.priority.cmp(&a.priority).then_with(|| a.id.cmp(&b.id)));
}

pub fn select_playbooks_for_haystack_with_meta(
    playbooks: &[TacticalPlaybookSpec],
    haystack_ascii_lower: &str,
    max_mounted_playbooks: usize,
) -> Vec<(String, String, String)> {
    let cap = max_mounted_playbooks.clamp(MIN_MOUNTED_PLAYBOOKS, MAX_MOUNTED_PLAYBOOKS);
    let mut ordered: Vec<&TacticalPlaybookSpec> = playbooks.iter().filter(|p| p.enabled).collect();
    ordered.sort_by(|a, b| b.priority.cmp(&a.priority).then_with(|| a.id.cmp(&b.id)));
    ordered
        .into_iter()
        .filter(|p| {
            p.triggers.is_empty()
                || p.triggers.iter().any(|trig| {
                    let t = trig.trim().to_ascii_lowercase();
                    t == "*" || (!t.is_empty() && haystack_ascii_lower.contains(&t))
                })
        })
        .take(cap)
        .map(|p| {
            (
                p.id.clone(),
                compute_single_playbook_digest(p),
                p.content.clone(),
            )
        })
        .collect()
}

pub fn select_playbooks_for_haystack(
    playbooks: &[TacticalPlaybookSpec],
    haystack_ascii_lower: &str,
    max_mounted_playbooks: usize,
) -> Vec<String> {
    select_playbooks_for_haystack_with_meta(playbooks, haystack_ascii_lower, max_mounted_playbooks)
        .into_iter()
        .map(|(_, _, content)| content)
        .collect()
}

pub fn compute_single_playbook_digest(spec: &TacticalPlaybookSpec) -> String {
    let bytes = serde_json::to_vec(spec).unwrap_or_default();
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"holmes-v4-single-playbook\0");
    hasher.update(&bytes);
    hasher.finalize().to_hex().to_string()
}

// ---------------------------------------------------------------------------
// WS3 + R4 + R5: Doubly-Robust LCB Bandit Ranking, Calibrated Holdout & Soft Quarantine
// ---------------------------------------------------------------------------

/// Calibrated deterministic control-group holdout probability (`12%`) for non-pinned playbooks (`WS3`).
pub const BANDIT_EPSILON_HOLDOUT: f64 = 0.12;
/// Canary recovery probe probability (`5%`) for `SoftQuarantined` playbooks so environmental shifts
/// can rehabilitate previously negative-utility cards (`WS3`).
pub const BANDIT_RECOVERY_CANARY_PROB: f64 = 0.05;
/// Intra-Case shared-Blackboard SUTVA interference SE inflation factor (`R5`: controlled approximation
/// widens cluster-robust confidence intervals by `1.25x` so intra-Case Attempt coupling never
/// triggers premature exploitation or aggressive quarantine).
pub const BANDIT_SUTVA_SE_INFLATION: f64 = 1.25;
pub const BANDIT_MATURE_MIN_CLUSTERS: usize = 3;
pub const BANDIT_MATURE_MIN_TREATED: usize = 8;
pub const BANDIT_QUARANTINE_MIN_CLUSTERS: usize = 6;
pub const BANDIT_QUARANTINE_MIN_TREATED: usize = 20;
pub const BANDIT_QUARANTINE_MIN_CONTROL: usize = 3;
pub const BANDIT_MAX_FALSE_NARROWED_DELTA_MILLI: i64 = 150;

/// Quantized (millipoint) empirical bandit estimate for a single playbook (`WS3` & `R5`).
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct PlaybookBanditEntry {
    pub asset_id: String,
    pub content_digest: String,
    pub cluster_count: usize,
    pub treated_count: usize,
    pub control_count: usize,
    pub dr_gain_milli: i64,
    /// `R5` SUTVA-inflated (`1.25x` SE) 95% lower confidence bound in millipoints.
    pub sutva_lcb_milli: i64,
    /// `R5` SUTVA-inflated (`1.25x` SE) 95% upper confidence bound in millipoints.
    pub sutva_ucb_milli: i64,
    pub false_narrowed_delta_milli: i64,
    pub soft_quarantined: bool,
    pub sutva_approximation_adjusted: bool,
}

/// Cached platform-level Doubly-Robust LCB Bandit snapshot (`WS3`, `R4`, `R5`).
/// Never mutates `playbooks/*.json` on disk; `pinned_playbook_ids` (`R4`) provides an Operator
/// force-mount override channel immune to statistical holdout and `SoftQuarantine`.
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct PlaybookBanditSnapshot {
    pub evaluated_at_ms: u64,
    pub distinct_case_clusters: usize,
    pub mature_attempts: usize,
    /// Explicit disclosure (`R5`) that intra-Case multi-Attempt context sharing violates strict
    /// SUTVA, so `sutva_lcb_milli` / `sutva_ucb_milli` use `1.25x` cluster-SE inflation as a
    /// conservative controlled approximation.
    pub controlled_approximation_notice: String,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub pinned_playbook_ids: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub soft_quarantined_version_keys: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub entries: BTreeMap<String, PlaybookBanditEntry>,
}

/// Outcome of Bandit-driven playbook selection for a single Worker `Attempt` (`WS3`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PlaybookBanditSelection {
    /// Selected `(playbook_id, content_digest, content)` tuples in final mount order.
    pub mounted: Vec<(String, String, String)>,
    /// Trigger-matched playbooks skipped by the `12%` calibrated $\epsilon$-holdout.
    pub holdout_skipped_ids: BTreeSet<String>,
    /// Exact propensity score (`P(mounted)`) recorded per candidate for Doubly-Robust IPW (`WS3`).
    pub propensity_by_asset: BTreeMap<String, f64>,
}

fn deterministic_unit_draw(domain: &[u8], case_id: &str, seed_id: &str, asset_id: &str) -> f64 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(b"\0");
    hasher.update(case_id.trim().as_bytes());
    hasher.update(b"\0");
    hasher.update(seed_id.trim().as_bytes());
    hasher.update(b"\0");
    hasher.update(asset_id.trim().as_bytes());
    let digest = hasher.finalize();
    let mut raw8 = [0u8; 8];
    raw8.copy_from_slice(&digest.as_bytes()[..8]);
    (u64::from_le_bytes(raw8) as f64) / (u64::MAX as f64)
}

fn quantize_milli(v: f64) -> i64 {
    if !v.is_finite() {
        return 0;
    }
    (v * 1000.0)
        .round()
        .clamp(i64::MIN as f64 / 2.0, i64::MAX as f64 / 2.0) as i64
}

/// Select up to `max_mounted_playbooks` trigger-matched playbooks using the Doubly-Robust LCB
/// Bandit snapshot (`WS3`), honoring `R4` `pinned_playbook_ids` force-mount overrides, `12%`
/// calibrated $\epsilon$-holdout, `SoftQuarantine` (`5%` recovery probe), and cold-start fallback.
pub fn select_playbooks_for_attempt_with_bandit(
    playbooks: &[TacticalPlaybookSpec],
    haystack_ascii_lower: &str,
    max_mounted_playbooks: usize,
    bandit: Option<&PlaybookBanditSnapshot>,
    case_id: &str,
    seed_id: &str,
) -> PlaybookBanditSelection {
    let cap = max_mounted_playbooks.clamp(MIN_MOUNTED_PLAYBOOKS, MAX_MOUNTED_PLAYBOOKS);
    let Some(snap) = bandit.filter(|s| {
        !s.entries.is_empty()
            || !s.pinned_playbook_ids.is_empty()
            || !s.soft_quarantined_version_keys.is_empty()
    }) else {
        let mounted = select_playbooks_for_haystack_with_meta(playbooks, haystack_ascii_lower, cap);
        let mut propensity_by_asset = BTreeMap::new();
        for (id, _, _) in &mounted {
            propensity_by_asset.insert(id.clone(), 1.0);
        }
        return PlaybookBanditSelection {
            mounted,
            holdout_skipped_ids: BTreeSet::new(),
            propensity_by_asset,
        };
    };

    let matched: Vec<&TacticalPlaybookSpec> = playbooks
        .iter()
        .filter(|p| p.enabled)
        .filter(|p| {
            p.triggers.is_empty()
                || p.triggers.iter().any(|trig| {
                    let t = trig.trim().to_ascii_lowercase();
                    t == "*" || (!t.is_empty() && haystack_ascii_lower.contains(&t))
                })
        })
        .collect();

    let use_random_draws = !case_id.trim().is_empty() && !seed_id.trim().is_empty();
    let mut pinned_tier: Vec<(&TacticalPlaybookSpec, String)> = Vec::new();
    let mut active_tier: Vec<(&TacticalPlaybookSpec, String, i64)> = Vec::new();
    let mut holdout_skipped_ids = BTreeSet::new();
    let mut propensity_by_asset = BTreeMap::new();

    for p in matched {
        let digest = compute_single_playbook_digest(p);
        let version_key = format!("{}@{digest}", p.id);

        // `R4`: Operator-pinned playbooks bypass statistical holdout & SoftQuarantine (`propensity = 1.0`).
        if snap.pinned_playbook_ids.contains(&p.id) {
            propensity_by_asset.insert(p.id.clone(), 1.0);
            pinned_tier.push((p, digest));
            continue;
        }

        let entry_opt = snap.entries.get(&p.id);
        let is_quarantined = snap.soft_quarantined_version_keys.contains(&version_key)
            || entry_opt.is_some_and(|e| e.soft_quarantined && e.content_digest == digest);

        if is_quarantined {
            if use_random_draws {
                let u_rec =
                    deterministic_unit_draw(b"holmes-bandit-recovery", case_id, seed_id, &p.id);
                if u_rec < BANDIT_RECOVERY_CANARY_PROB {
                    propensity_by_asset.insert(p.id.clone(), BANDIT_RECOVERY_CANARY_PROB);
                } else {
                    propensity_by_asset.insert(p.id.clone(), 1.0 - BANDIT_RECOVERY_CANARY_PROB);
                    continue;
                }
            } else {
                continue;
            }
        } else if use_random_draws && snap.mature_attempts > 0 {
            let u_hold = deterministic_unit_draw(b"holmes-bandit-holdout", case_id, seed_id, &p.id);
            if u_hold < BANDIT_EPSILON_HOLDOUT {
                holdout_skipped_ids.insert(p.id.clone());
                propensity_by_asset.insert(p.id.clone(), BANDIT_EPSILON_HOLDOUT);
                continue;
            }
            propensity_by_asset.insert(p.id.clone(), 1.0 - BANDIT_EPSILON_HOLDOUT);
        } else {
            propensity_by_asset.insert(p.id.clone(), 1.0);
        }

        let rank_score_milli = match entry_opt {
            Some(e)
                if e.cluster_count >= BANDIT_MATURE_MIN_CLUSTERS
                    && e.treated_count >= BANDIT_MATURE_MIN_TREATED =>
            {
                // Mature regime: rank primarily by conservative SUTVA-adjusted 95% LCB (`WS3` & `R5`).
                e.sutva_lcb_milli
                    .saturating_add(i64::from(p.priority) * 100)
            }
            Some(e) => {
                // Cold-start exploration regime: optimistic UCB bonus prevents starving new tactics.
                i64::from(p.priority)
                    .saturating_mul(1_000)
                    .saturating_add((e.sutva_ucb_milli.max(0)) / 4)
            }
            None => i64::from(p.priority).saturating_mul(1_000),
        };
        active_tier.push((p, digest, rank_score_milli));
    }

    pinned_tier.sort_by(|(a, _), (b, _)| b.priority.cmp(&a.priority).then_with(|| a.id.cmp(&b.id)));
    active_tier.sort_by(|(a, _, sa), (b, _, sb)| {
        sb.cmp(sa)
            .then_with(|| b.priority.cmp(&a.priority))
            .then_with(|| a.id.cmp(&b.id))
    });

    let mut mounted = Vec::with_capacity(cap);
    for (p, digest) in pinned_tier
        .into_iter()
        .chain(active_tier.into_iter().map(|(p, d, _)| (p, d)))
        .take(cap)
    {
        mounted.push((p.id.clone(), digest, p.content.clone()));
    }

    PlaybookBanditSelection {
        mounted,
        holdout_skipped_ids,
        propensity_by_asset,
    }
}

/// Canonical BLAKE3 digests of unmodified historical built-in seed playbooks (`v4.0..v4.2.1`)
/// eligible for zero-loss atomic hot-upgrade when the operator has not customized them (`v4.2.2` `P1.3`).
pub fn legacy_builtin_playbook_digests() -> &'static [(String, String)] {
    static LEGACY: OnceLock<Vec<(String, String)>> = OnceLock::new();
    LEGACY.get_or_init(|| {
        let specs = [
            TacticalPlaybookSpec {
                id: "03b-auth-state-machine".into(),
                title: "Auth, Signup & Invite State-Machine Assessment".into(),
                priority: 0,
                enabled: true,
                triggers: vec![
                    "signup".into(),
                    "register".into(),
                    "invite".into(),
                    "join".into(),
                    "reset".into(),
                    "auth".into(),
                ],
                content: "[TACTICAL PLAYBOOK — AUTH, SIGNUP & INVITE STATE-MACHINE ASSESSMENT]\n\
                 1. Inspect `extracted_api_contracts` / decoded frontend sources for state-switching payload fields and enum values (e.g. `signupMethod: \"join\"` + `orgId`, `inviteCode`, `orgId`, `role`) and send direct API requests testing unauthorized org join / privilege binding even if a frontend page route returns 500.\n\
                 2. Test identity normalization and duplicate-account boundaries (e.g. email case-sensitivity `User@` vs `user@`, whitespace, password-reset token reuse/account binding, and weak/empty JWT signing secrets)."
                    .into(),
            },
            TacticalPlaybookSpec {
                id: "04-client-crypto-bundle".into(),
                title: "Client-Side Crypto & Auth Bundle Reverse".into(),
                priority: 0,
                enabled: true,
                triggers: vec![
                    "login".into(),
                    "encrypt".into(),
                    "cipher".into(),
                    "aes".into(),
                    "sign".into(),
                    "crypto".into(),
                    "bundle".into(),
                    "前端加密".into(),
                ],
                content: "[TACTICAL PLAYBOOK — CLIENT-SIDE CRYPTO & AUTH BUNDLE REVERSE]\n\
                 1. Inspect JS bundles or `chrome-hook` XHR/crypto hooks (`browser_eval(dump_hooks=true)`) for hardcoded AES/HMAC/RSA keys, IVs, signature formulas, or hidden debug/admin endpoints.\n\
                 2. Crystallize a reusable signer/encryptor helper via `crystallize_tool` or `tools/holmes_http.py` so downstream intents can send valid signed requests directly without repeating bundle archaeology."
                    .into(),
            },
            TacticalPlaybookSpec {
                id: "05-ssrf-path-traversal".into(),
                title: "SSRF Chain & Path Traversal".into(),
                priority: 0,
                enabled: true,
                triggers: vec![
                    "avatar".into(),
                    "webhook".into(),
                    "fetch".into(),
                    "ssrf".into(),
                    "import".into(),
                    "download".into(),
                    "file".into(),
                    "export".into(),
                    "path".into(),
                    "template".into(),
                ],
                content: "[TACTICAL PLAYBOOK — SSRF CHAIN & PATH TRAVERSAL]\n\
                 1. On URL-accepting fields (`avatar_url`, `webhook_url`, `callback`, `import_url`, `preview`), test controlled loopback/internal endpoints (`http://127.0.0.1:...` / internal admin routes) and inspect response body/status/timing differentials.\n\
                 2. On file/export/download parameters (`file`, `name`, `path`, `key`, `template`), test `../` / URL-encoded `%2e%2e%2f` / prefix-confusion traversal against known readable non-destructive files, comparing against a clean baseline."
                    .into(),
            },
            TacticalPlaybookSpec {
                id: "03-idor-multitenant".into(),
                title: "Multi-Tenant IDOR, Write-Plane & Privilege Escalation".into(),
                priority: 0,
                enabled: true,
                triggers: vec![
                    "profile".into(),
                    "account".into(),
                    "role".into(),
                    "permission".into(),
                    "setting".into(),
                    "mass".into(),
                    "idor".into(),
                    "bola".into(),
                    "multitenant".into(),
                    "tenant".into(),
                    "authz".into(),
                    "越权".into(),
                ],
                content: "[TACTICAL PLAYBOOK — MULTI-TENANT IDOR, WRITE-PLANE & PRIVILEGE ESCALATION]\n\
                 1. Method-level completeness: NEVER assume `/resource/{id}` is dead because `GET /resource/{id}` returned `404`! Always check `read_endpoint_coverage(unprobed_methods=true)` and `extracted_api_contracts`, and explicitly test cross-tenant `DELETE`, `PATCH`, and `PUT` on object endpoints (e.g. `DELETE /v1/projects/{victim_id}`) with User B's credentials.\n\
                 2. Mass-assignment & escalation: compare GET object schema against PATCH/PUT/POST update handlers and test extra privileged attributes (`role`, `is_admin`, `permissions`, `org_id`, `tenant_id`, `plan`, `verified`).\n\
                 3. Strict Truth Gate #2 discipline: NEVER file `BrokenAccessControl` on `4xx`/`5xx` shared downstream errors or on endpoints that ignore the path `:id` (verify with a non-existent sentinel ID and prove actual victim data disclosure or post-write state mutation)."
                    .into(),
            },
            TacticalPlaybookSpec {
                id: "05-ssrf-path-traversal".into(),
                title: "SSRF Chain & Path Traversal".into(),
                priority: 0,
                enabled: true,
                triggers: vec![
                    "avatar".into(),
                    "webhook".into(),
                    "fetch".into(),
                    "ssrf".into(),
                    "import".into(),
                    "download".into(),
                    "file".into(),
                    "upload".into(),
                    "multipart".into(),
                    "export".into(),
                    "path".into(),
                    "template".into(),
                ],
                content: "[TACTICAL PLAYBOOK — SSRF CHAIN, MULTIPART & FILE SELF-CANARY WITNESS]\n\
                 1. On URL-accepting fields (`avatar_url`, `webhook_url`, `callback`, `import_url`, `preview`, `endpoint`), test controlled loopback/internal endpoints (`http://127.0.0.1:...`, internal container services, or `mint_oob_canary` tokens) and inspect response body/status/timing differentials.\n\
                 2. Two-Step Self-Uploaded Canary Protocol on File Surfaces: first upload a compliant file as `user_a` via `http_request(multipart_parts=[...])` to extract the full server schema (`file_id`, `filepath`, `source`/storage backend); then test `user_b` cross-account read/delete across real `file_id` + candidate `source` enums, followed by `user_a` `GET` readback witnessing status/existence change (`200 -> 404`).\n\
                 3. Pure-Blackbox Path Traversal Witness: pass `multipart_parts` with verbatim encoded/relative `filename` (`../`, `%2e%2e%2f`) targeting a readable uploaded static asset or sibling user file so `GET 200 -> traversal write/delete -> GET 404/diff` forms a zero-shell `http_sequence` proof."
                    .into(),
            },
        ];
        specs
            .iter()
            .map(|s| (s.id.clone(), compute_single_playbook_digest(s)))
            .collect()
    })
}

pub fn is_unmodified_legacy_builtin_playbook(spec: &TacticalPlaybookSpec) -> bool {
    let digest = compute_single_playbook_digest(spec);
    legacy_builtin_playbook_digests()
        .iter()
        .any(|(id, d)| id == &spec.id && d == &digest)
}

pub fn compute_playbooks_digest(playbooks: &[TacticalPlaybookSpec]) -> String {
    let mut sorted = playbooks.to_vec();
    sorted.sort_by(|a, b| a.id.cmp(&b.id));
    let bytes = serde_json::to_vec(&sorted).unwrap_or_default();
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"holmes-v4-evolution-playbooks\0");
    hasher.update(&bytes);
    hasher.finalize().to_hex().to_string()
}

// ---------------------------------------------------------------------------
// Layer 1: Audited Read-Only Global Operators (`operators/`)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum GlobalOperatorLanguage {
    Python,
    Bash,
}

impl GlobalOperatorLanguage {
    pub fn extension(self) -> &'static str {
        match self {
            Self::Python => "py",
            Self::Bash => "sh",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Python => "python",
            Self::Bash => "bash",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct GlobalOperatorSpec {
    pub id: String,
    pub language: GlobalOperatorLanguage,
    pub description: String,
    pub blake3_hash: String,
    pub enforced_action_class: RiskActionClass,
    #[serde(default)]
    pub enabled: bool,
    pub created_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_case_id: Option<String>,
}

impl GlobalOperatorSpec {
    pub fn script_filename(&self) -> String {
        format!("{}.{}", self.id, self.language.extension())
    }

    pub fn validate(&self) -> Result<()> {
        ensure(
            valid_evolution_slug(&self.id),
            format!("invalid global operator id '{}'", self.id),
        )?;
        ensure(
            !self.description.trim().is_empty()
                && self.description.len() <= MAX_OPERATOR_DESC_BYTES,
            format!(
                "global operator description must be 1..={MAX_OPERATOR_DESC_BYTES} bytes (got {}B)",
                self.description.len()
            ),
        )?;
        ensure(
            self.blake3_hash.len() == 64 && self.blake3_hash.bytes().all(|b| b.is_ascii_hexdigit()),
            "global operator blake3_hash must be a 64-char hex digest",
        )?;
        ensure(
            is_readonly_operator_action_class(self.enforced_action_class),
            format!(
                "global operator enforced_action_class must be strictly LocalAnalysis or NetworkRead (got {:?})",
                self.enforced_action_class
            ),
        )?;
        if let Some(ref cid) = self.source_case_id {
            ensure(valid_id(cid), "source_case_id is invalid")?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct GlobalOperatorNomination {
    pub id: String,
    pub proposed_operator_id: String,
    pub language: GlobalOperatorLanguage,
    pub proposed_action_class: RiskActionClass,
    pub rationale: String,
    pub script: String,
    pub blake3_hash: String,
    pub case_id: String,
    pub actor_id: String,
    pub created_at_ms: u64,
}

pub fn is_readonly_operator_action_class(class: RiskActionClass) -> bool {
    matches!(
        class,
        RiskActionClass::LocalAnalysis | RiskActionClass::NetworkRead
    )
}

/// Format `[GLOBAL REUSABLE OPERATORS]` prompt block ONLY when `>= 1` operator has `enabled == true`.
/// When zero operators are enabled, returns `""` so baseline prompts stay 100% byte-identical.
pub fn format_enabled_global_operators_block(operators: &[GlobalOperatorSpec]) -> String {
    let mut enabled: Vec<&GlobalOperatorSpec> = operators.iter().filter(|o| o.enabled).collect();
    if enabled.is_empty() {
        return String::new();
    }
    enabled.sort_by(|a, b| a.id.cmp(&b.id));
    let lines: Vec<String> = enabled
        .into_iter()
        .take(16)
        .map(|op| {
            format!(
                "- `{}` ({}, `{:?}`): {}",
                op.id,
                op.language.label(),
                op.enforced_action_class,
                op.description
            )
        })
        .collect();
    format!(
        "[GLOBAL REUSABLE OPERATORS]\nInvoke audited read-only operators via `run_global_operator(id=..., args=[...])` (never pass `stdin`):\n{}",
        lines.join("\n")
    )
}

pub fn compute_operators_digest(operators: &[GlobalOperatorSpec]) -> String {
    let mut sorted = operators.to_vec();
    sorted.sort_by(|a, b| a.id.cmp(&b.id));
    let bytes = serde_json::to_vec(&sorted).unwrap_or_default();
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"holmes-v4-evolution-operators\0");
    hasher.update(&bytes);
    hasher.finalize().to_hex().to_string()
}

/// Static registration/nomination audit guard for global read-only operators (`#83` Layer 1):
/// - Single-file `stdin` contract: forbids `__file__`, relative local imports (`from .`), and relative `source`.
/// - Read-only HTTP contract: rejects mutating HTTP verbs (`POST`, `PUT`, `DELETE`, `PATCH`), dynamic
///   verb variables (`curl -X"$M"`, `r.request(M, ...)`), and body-write flags (`--data`, `--post-data`),
///   while explicitly allowing standard read-only discovery paths (`/graphql` GET introspection,
///   `/.well-known/*`, `/robots.txt`, `/swagger/v1/swagger.json`, `/openapi.json`, `/.git/config`).
/// - Zero hardcoded Case credentials (`redact_inline_credentials_in_text` clean check, preserving
///   legitimate identifier exclusions like `author`, `token_url`, `auth_type`, `Basic auth`, `Bearer token`).
pub fn audit_global_operator_script(language: GlobalOperatorLanguage, script: &str) -> Result<()> {
    let trimmed = script.trim();
    ensure(
        !trimmed.is_empty() && script.len() <= MAX_OPERATOR_SCRIPT_BYTES,
        format!("operator script must be 1..={MAX_OPERATOR_SCRIPT_BYTES} bytes"),
    )?;
    ensure(
        !script.contains('\0'),
        "operator script must not contain NUL bytes",
    )?;

    // 1. Single-file `stdin` execution contract (`python3 -` / `bash -s --`).
    ensure(
        !script.contains("__file__"),
        "global operator script cannot reference `__file__` (executed from memory via stdin)",
    )?;
    if language == GlobalOperatorLanguage::Python {
        static REL_IMPORT_RE: OnceLock<Regex> = OnceLock::new();
        let rel_re = REL_IMPORT_RE.get_or_init(|| {
            Regex::new(r"(?m)^\s*(?:from\s+\.[A-Za-z0-9_.]*\s+import\b|import\s+\.[A-Za-z0-9_.]+)")
                .expect("valid rel_import_re")
        });
        ensure(
            !rel_re.is_match(script),
            "global operator script must be single-file self-contained (relative imports `from .` are forbidden)",
        )?;
    } else {
        static REL_SOURCE_RE: OnceLock<Regex> = OnceLock::new();
        let src_re = REL_SOURCE_RE.get_or_init(|| {
            Regex::new(r#"(?m)(?:^\s*(?:source|\.)\s+\.?/|BASH_SOURCE|dirname\s+["']?\$0)"#)
                .expect("valid rel_source_re")
        });
        ensure(
            !src_re.is_match(script),
            "global operator bash script must be single-file self-contained (relative `source` / `$0` path lookups are forbidden)",
        )?;
    }

    // 2. Read-only HTTP enforcement (reject mutating HTTP verbs & dynamic method variables).
    ensure(
        !script_contains_mutating_or_dynamic_http(script),
        "global operator script must be strictly read-only (mutating HTTP methods POST/PUT/DELETE/PATCH or dynamic request verbs are forbidden)",
    )?;

    // 3. Reject hardcoded real credentials/tokens while allowing standard schema/header prose.
    let redacted = crate::redact::redact_inline_credentials_in_text(script);
    ensure(
        redacted == script,
        "global operator script appears to contain hardcoded credentials/tokens; pass role/target via CLI args instead",
    )?;

    Ok(())
}

/// Shared detector for mutating or dynamic HTTP method invocations in inline scripts/commands.
/// Returns `true` ONLY on write/dynamic HTTP patterns (`POST`/`PUT`/`DELETE`/`PATCH`, `-d`/`--data`,
/// `curl -X"$M"`, `wget --method=...` non-GET/HEAD, `fetch(url,{method:...})` non-GET/HEAD,
/// `r.request(M,...)` non-GET/HEAD, `Request(..., method=...)` non-GET/HEAD), keeping read-only
/// `GET`/`HEAD` scripts (`requests.get`, `urllib.request.urlopen`, `holmes_http.get`, `curl -s`)
/// 100% clean.
pub fn script_contains_mutating_or_dynamic_http(text: &str) -> bool {
    static EXPLICIT_WRITE_CALL_RE: OnceLock<Regex> = OnceLock::new();
    let explicit_re = EXPLICIT_WRITE_CALL_RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:\b(?:requests|session|s|client|http|httpx|aiohttp|axios|holmes_http|r)\s*\.\s*(?:post|put|delete|patch)\s*\(|\bholmes_post\s*\(|\.\s*open\s*\(\s*['"`](?:post|put|delete|patch)\b|--(?:data|data-raw|data-binary|data-urlencode|json|form|upload-file|post-data|post-file)\b|\bcurl\b[^\r\n;|&]*\s-(?:[A-Za-z0-9]*[dFT])\b)"#,
        )
        .expect("valid explicit_write_call_re")
    });
    if explicit_re.is_match(text) {
        return true;
    }

    // `curl -X <verb>` / `curl -X"$M"` / `--request <verb>` / `wget --method=<verb>`:
    // escalate unless the verb is a literal `GET` or `HEAD`.
    let lc = text.to_ascii_lowercase();
    if lc.contains("curl") {
        static CURL_X_RE: OnceLock<Regex> = OnceLock::new();
        let curl_x_re = CURL_X_RE.get_or_init(|| {
            Regex::new(r#"(?:^|[\s;|&(])-[sSikLvqfA-Za-z0-9]*X\s*([^\s;|&)]+)"#)
                .expect("valid curl_x_re")
        });
        for caps in curl_x_re.captures_iter(text) {
            let tok = caps[1].trim_matches(['\'', '"', '`']);
            if tok.is_empty()
                || tok.contains('$')
                || tok.contains('`')
                || !matches!(tok.to_ascii_uppercase().as_str(), "GET" | "HEAD")
            {
                return true;
            }
        }
    }
    static LONG_METHOD_FLAG_RE: OnceLock<Regex> = OnceLock::new();
    let long_flag_re = LONG_METHOD_FLAG_RE.get_or_init(|| {
        Regex::new(r#"(?i)--(?:request|method)(?:\s+|=)([^\s;|&)]+)"#)
            .expect("valid long_method_flag_re")
    });
    for caps in long_flag_re.captures_iter(text) {
        let tok = caps[1].trim_matches(['\'', '"', '`']);
        if tok.is_empty()
            || tok.contains('$')
            || tok.contains('`')
            || !matches!(tok.to_ascii_uppercase().as_str(), "GET" | "HEAD")
        {
            return true;
        }
    }

    // `.request(<first_arg>, ...)` (excluding `urllib.request.` module attribute access):
    // escalate unless `<first_arg>` is a string literal `'GET'` / `"GET"` / `'HEAD'` / `"HEAD"`.
    static DOT_REQUEST_RE: OnceLock<Regex> = OnceLock::new();
    let dot_req_re = DOT_REQUEST_RE.get_or_init(|| {
        Regex::new(r#"\.\s*request\s*\(\s*([^,\)\r\n]+)"#).expect("valid dot_request_re")
    });
    for caps in dot_req_re.captures_iter(text) {
        let arg = caps[1].trim();
        let norm_arg = arg
            .strip_prefix("method=")
            .or_else(|| arg.strip_prefix("method ="))
            .map(str::trim)
            .unwrap_or(arg);
        let is_readonly_lit = matches!(
            norm_arg,
            "'GET'"
                | "\"GET\""
                | "'get'"
                | "\"get\""
                | "'HEAD'"
                | "\"HEAD\""
                | "'head'"
                | "\"head\""
        );
        if !is_readonly_lit {
            return true;
        }
    }

    // JS `{ ... method: ... }` or Python `Request(..., method=...)` / `method=...`:
    // escalate when assigned a mutating verb literal or a dynamic variable identifier in a call/object.
    static JS_OBJ_METHOD_RE: OnceLock<Regex> = OnceLock::new();
    let js_re = JS_OBJ_METHOD_RE.get_or_init(|| {
        Regex::new(
            r#"(?is)\{[^;\}]*?\bmethod\s*:\s*(['"`][A-Za-z]+['"`]|\$[A-Za-z0-9_]*|[A-Za-z_$][A-Za-z0-9_$]*)"#,
        )
        .expect("valid js_obj_method_re")
    });
    for caps in js_re.captures_iter(text) {
        let raw_tok = caps[1].trim();
        let unquoted = raw_tok.trim_matches(['\'', '"', '`']);
        if raw_tok.starts_with(['\'', '"', '`']) {
            if !matches!(unquoted.to_ascii_uppercase().as_str(), "GET" | "HEAD") {
                return true;
            }
        } else if !matches!(unquoted, "undefined" | "null") {
            return true;
        }
    }
    static PY_KW_METHOD_RE: OnceLock<Regex> = OnceLock::new();
    let py_kw_re = PY_KW_METHOD_RE.get_or_init(|| {
        Regex::new(
            r#"(?i)\b(?:Request|urlopen|request)\s*\([^\)]*?\bmethod\s*=\s*(['"][A-Za-z]+['"]|[A-Za-z_][A-Za-z0-9_]*)"#,
        )
        .expect("valid py_kw_method_re")
    });
    for caps in py_kw_re.captures_iter(text) {
        let raw_tok = caps[1].trim();
        let unquoted = raw_tok.trim_matches(['\'', '"']);
        if raw_tok.starts_with(['\'', '"']) {
            if !matches!(unquoted.to_ascii_uppercase().as_str(), "GET" | "HEAD") {
                return true;
            }
        } else if unquoted != "None" {
            return true;
        }
    }

    // `urllib.request.urlopen(url, data=...)` or `Request(url, data=...)` where `data` != `None`.
    static URLLIB_DATA_RE: OnceLock<Regex> = OnceLock::new();
    let data_re = URLLIB_DATA_RE.get_or_init(|| {
        Regex::new(r#"\b(?:urlopen|Request)\s*\([^\)]*?\bdata\s*=\s*([^,\)\s]+)"#)
            .expect("valid urllib_data_re")
    });
    for caps in data_re.captures_iter(text) {
        let arg = caps[1].trim();
        if !matches!(arg, "None" | "b''" | "b\"\"") {
            return true;
        }
    }

    // GraphQL `mutation` inside global operator query strings.
    static GQL_MUTATION_RE: OnceLock<Regex> = OnceLock::new();
    let gql_re = GQL_MUTATION_RE.get_or_init(|| {
        Regex::new(r#"(?i)["'`]\s*mutation\b|\bquery\s*["']\s*:\s*["']\s*mutation\b"#)
            .expect("valid gql_mutation_re")
    });
    if gql_re.is_match(text) {
        return true;
    }

    false
}

// ---------------------------------------------------------------------------
// Frozen Snapshot & PlatformEvolutionStore
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EvolutionSnapshot {
    pub manifest: EvolutionManifest,
    pub tuning: EvolutionTuning,
    pub playbooks: Vec<TacticalPlaybookSpec>,
    pub operators: Vec<GlobalOperatorSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bandit_snapshot: Option<PlaybookBanditSnapshot>,
}

impl EvolutionSnapshot {
    pub fn default_seeded() -> Self {
        let tuning = EvolutionTuning::default();
        let mut playbooks = builtin_seed_playbooks();
        sort_playbooks(&mut playbooks);
        let operators = Vec::new();
        let manifest = EvolutionManifest {
            active_generation: 0,
            tuning_digest: tuning.digest(),
            playbooks_digest: compute_playbooks_digest(&playbooks),
            operators_digest: compute_operators_digest(&operators),
            updated_at_ms: 0,
            champion_generation: default_champion_generation(),
            challenger_generation: None,
        };
        Self {
            manifest,
            tuning,
            playbooks,
            operators,
            bandit_snapshot: None,
        }
    }

    pub fn has_enabled_global_operators(&self) -> bool {
        self.operators.iter().any(|o| o.enabled)
    }
}

#[derive(Clone, Debug)]
pub struct PlatformEvolutionStore {
    root: PathBuf,
}

impl PlatformEvolutionStore {
    pub fn new(evolution_dir: impl Into<PathBuf>) -> Self {
        Self {
            root: evolution_dir.into(),
        }
    }

    pub fn directory(&self) -> &Path {
        &self.root
    }

    /// Walk up at most 3 ancestors from `case_dir` to locate an active `<platform_root>/platform/evolution`
    /// (or `<platform_root>/platform` directory created by `AppState::new`). Returns `None` for isolated
    /// unit-test tempdirs that did not initialize `platform/`, keeping standalone Case tests side-effect-free.
    pub fn discover_for_case_dir(case_dir: &Path) -> Option<Self> {
        let mut cur = case_dir.parent();
        for _ in 0..3 {
            let dir = cur?;
            let evo = dir.join("platform/evolution");
            if evo.is_dir() {
                return Some(Self::new(evo));
            }
            if dir.join("platform").is_dir() {
                let store = Self::new(evo);
                if store.ensure_seeded().is_ok() {
                    return Some(store);
                }
            }
            cur = dir.parent();
        }
        None
    }

    fn lock_file(&self) -> Result<File> {
        ensure_secure_dir_0700(&self.root)?;
        let lock_path = self.root.join(".evolution.lock");
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(lock_path)?;
        file.lock_exclusive()?;
        Ok(file)
    }

    pub fn manifest_path(&self) -> PathBuf {
        self.root.join("manifest.json")
    }

    pub fn audit_path(&self) -> PathBuf {
        self.root.join("audit.jsonl")
    }

    pub fn tuning_path(&self) -> PathBuf {
        self.root.join("tuning.json")
    }

    pub fn playbooks_dir(&self) -> PathBuf {
        self.root.join("playbooks")
    }

    pub fn operators_dir(&self) -> PathBuf {
        self.root.join("operators")
    }

    pub fn operators_index_path(&self) -> PathBuf {
        self.operators_dir().join("index.json")
    }

    pub fn operators_scripts_dir(&self) -> PathBuf {
        self.operators_dir().join("scripts")
    }

    pub fn nominations_path(&self) -> PathBuf {
        self.operators_dir().join("nominations.jsonl")
    }

    pub fn generations_dir(&self) -> PathBuf {
        self.root.join("generations")
    }

    pub fn pinned_playbooks_path(&self) -> PathBuf {
        self.root.join("pinned_playbooks.json")
    }

    pub fn soft_quarantine_path(&self) -> PathBuf {
        self.root.join("soft_quarantine.json")
    }

    /// Idempotently initialize `<platform_root>/platform/evolution/` layout with default `tuning.json`,
    /// zero-padded tactical playbooks (`01..06` enabled, `07` disabled), empty `operators/index.json`,
    /// `manifest.json`, and genesis `audit.jsonl`.
    pub fn ensure_seeded(&self) -> Result<EvolutionSnapshot> {
        let _lock = self.lock_file()?;
        self.ensure_seeded_locked()
    }

    fn ensure_seeded_locked(&self) -> Result<EvolutionSnapshot> {
        ensure_secure_dir_0700(&self.root)?;
        ensure_secure_dir_0700(&self.playbooks_dir())?;
        ensure_secure_dir_0700(&self.operators_dir())?;
        ensure_secure_dir_0700(&self.operators_scripts_dir())?;
        ensure_secure_dir_0700(&self.generations_dir())?;

        let mut seeded_any = false;
        if !self.tuning_path().exists() {
            let tuning = EvolutionTuning::default();
            write_nofollow_0600(&self.tuning_path(), &serde_json::to_vec_pretty(&tuning)?)?;
            seeded_any = true;
        }
        let mut upgraded_playbooks: Vec<String> = Vec::new();
        for card in builtin_seed_playbooks() {
            let p = self.playbooks_dir().join(format!("{}.json", card.id));
            if !p.exists() {
                write_nofollow_0600(&p, &serde_json::to_vec_pretty(&card)?)?;
                seeded_any = true;
            } else if let Ok(bytes) = read_nofollow_bytes(&p, 64 * 1024)
                && let Ok(existing) = serde_json::from_slice::<TacticalPlaybookSpec>(&bytes)
                && existing != card
                && is_unmodified_legacy_builtin_playbook(&existing)
            {
                write_nofollow_0600(&p, &serde_json::to_vec_pretty(&card)?)?;
                seeded_any = true;
                upgraded_playbooks.push(card.id.clone());
            }
        }
        if !self.operators_index_path().exists() {
            let empty_ops: Vec<GlobalOperatorSpec> = Vec::new();
            write_nofollow_0600(
                &self.operators_index_path(),
                &serde_json::to_vec_pretty(&empty_ops)?,
            )?;
            seeded_any = true;
        }

        let tuning = self.read_tuning_unlocked()?;
        let playbooks = self.read_playbooks_unlocked()?;
        let operators = self.read_operators_unlocked()?;

        let manifest = if self.manifest_path().exists() && !seeded_any {
            let bytes = read_nofollow_bytes(&self.manifest_path(), 256 * 1024)?;
            serde_json::from_slice::<EvolutionManifest>(&bytes).unwrap_or_else(|_| {
                EvolutionManifest {
                    active_generation: 0,
                    tuning_digest: tuning.digest(),
                    playbooks_digest: compute_playbooks_digest(&playbooks),
                    operators_digest: compute_operators_digest(&operators),
                    updated_at_ms: unix_millis(),
                    champion_generation: default_champion_generation(),
                    challenger_generation: None,
                }
            })
        } else {
            let prev = if self.manifest_path().exists() {
                read_nofollow_bytes(&self.manifest_path(), 256 * 1024)
                    .ok()
                    .and_then(|b| serde_json::from_slice::<EvolutionManifest>(&b).ok())
            } else {
                None
            };
            let m = EvolutionManifest {
                active_generation: prev.as_ref().map_or(0, |p| p.active_generation),
                tuning_digest: tuning.digest(),
                playbooks_digest: compute_playbooks_digest(&playbooks),
                operators_digest: compute_operators_digest(&operators),
                updated_at_ms: unix_millis(),
                champion_generation: prev
                    .as_ref()
                    .map(|p| p.champion_generation.clone())
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(default_champion_generation),
                challenger_generation: prev.and_then(|p| p.challenger_generation),
            };
            write_nofollow_0600(&self.manifest_path(), &serde_json::to_vec_pretty(&m)?)?;
            m
        };

        if !self.audit_path().exists() {
            self.append_audit_locked(
                "operator",
                "evolution_seeded",
                "Initialized platform evolution store (tuning, seed playbooks 01..07, operators index)",
            )?;
        } else if !upgraded_playbooks.is_empty() {
            self.append_audit_locked(
                "runtime",
                "playbooks_hot_upgraded",
                &format!(
                    "Atomically upgraded unmodified legacy built-in playbooks: {} (digest={})",
                    upgraded_playbooks.join(", "),
                    &manifest.playbooks_digest[..12]
                ),
            )?;
        }

        let bandit_snapshot = self
            .compute_bandit_snapshot_unlocked(&playbooks, unix_millis(), 0)
            .ok()
            .filter(|b| {
                !b.entries.is_empty()
                    || !b.pinned_playbook_ids.is_empty()
                    || !b.soft_quarantined_version_keys.is_empty()
            });

        Ok(EvolutionSnapshot {
            manifest,
            tuning,
            playbooks,
            operators,
            bandit_snapshot,
        })
    }

    pub fn load_snapshot(&self) -> Result<EvolutionSnapshot> {
        self.ensure_seeded()
    }

    fn read_pinned_playbooks_unlocked(&self) -> BTreeSet<String> {
        if !self.pinned_playbooks_path().exists() {
            return BTreeSet::new();
        }
        read_nofollow_bytes(&self.pinned_playbooks_path(), 64 * 1024)
            .ok()
            .and_then(|b| serde_json::from_slice::<BTreeSet<String>>(&b).ok())
            .unwrap_or_default()
    }

    fn read_soft_quarantine_unlocked(&self) -> BTreeSet<String> {
        if !self.soft_quarantine_path().exists() {
            return BTreeSet::new();
        }
        read_nofollow_bytes(&self.soft_quarantine_path(), 128 * 1024)
            .ok()
            .and_then(|b| serde_json::from_slice::<BTreeSet<String>>(&b).ok())
            .unwrap_or_default()
    }

    /// Pin or unpin a playbook (`R4` Operator force-mount override channel).
    /// Pinned playbooks are always mounted when their triggers match and are immune to
    /// statistical $\epsilon$-holdout and automatic `SoftQuarantine`, without altering the
    /// playbook's `content_digest`.
    pub fn set_playbook_operator_pinned(
        &self,
        actor: ActorRole,
        playbook_id: &str,
        pinned: bool,
    ) -> Result<BTreeSet<String>> {
        ensure(
            actor == ActorRole::Operator,
            "only Operator may pin or unpin tactical playbooks",
        )?;
        let clean_id = playbook_id.trim();
        ensure(
            valid_evolution_slug(clean_id),
            format!("invalid playbook id '{clean_id}'"),
        )?;
        let _lock = self.lock_file()?;
        let _ = self.ensure_seeded_locked()?;
        let p_file = self.playbooks_dir().join(format!("{clean_id}.json"));
        ensure(p_file.exists(), format!("unknown playbook '{clean_id}'"))?;
        let mut pinned_set = self.read_pinned_playbooks_unlocked();
        let changed = if pinned {
            pinned_set.insert(clean_id.to_string())
        } else {
            pinned_set.remove(clean_id)
        };
        write_nofollow_0600(
            &self.pinned_playbooks_path(),
            &serde_json::to_vec_pretty(&pinned_set)?,
        )?;
        if changed {
            self.append_audit_locked(
                "operator",
                if pinned {
                    "playbook_operator_pinned"
                } else {
                    "playbook_operator_unpinned"
                },
                &format!(
                    "Set operator_pinned={} for tactical playbook '{clean_id}'",
                    pinned
                ),
            )?;
        }
        Ok(pinned_set)
    }

    pub fn read_pinned_playbooks(&self) -> Result<BTreeSet<String>> {
        let _lock = self.lock_file()?;
        Ok(self.read_pinned_playbooks_unlocked())
    }

    /// Recompute Doubly-Robust LCB Bandit estimates (`WS3`, `R4`, `R5`), persist any newly
    /// `SoftQuarantined` `playbook_id@content_digest` keys into `soft_quarantine.json` (never
    /// mutating `playbooks/*.json`), and append an immutable audit log entry for each transition.
    pub fn refresh_bandit_snapshot(
        &self,
        now_ms: u64,
        min_maturity_window_ms: u64,
    ) -> Result<PlaybookBanditSnapshot> {
        let _lock = self.lock_file()?;
        let _ = self.ensure_seeded_locked()?;
        let playbooks = self.read_playbooks_unlocked()?;
        let prev_quarantined = self.read_soft_quarantine_unlocked();
        let snap =
            self.compute_bandit_snapshot_unlocked(&playbooks, now_ms, min_maturity_window_ms)?;
        let newly_quarantined: Vec<String> = snap
            .soft_quarantined_version_keys
            .difference(&prev_quarantined)
            .cloned()
            .collect();
        if snap.soft_quarantined_version_keys != prev_quarantined {
            write_nofollow_0600(
                &self.soft_quarantine_path(),
                &serde_json::to_vec_pretty(&snap.soft_quarantined_version_keys)?,
            )?;
        }
        for vkey in newly_quarantined {
            let pid = vkey.split('@').next().unwrap_or(&vkey);
            let detail = snap
                .entries
                .get(pid)
                .map(|e| {
                    format!(
                        "clusters={}, treated={}, control={}, sutva_ucb_milli={}, fn_delta_milli={}",
                        e.cluster_count,
                        e.treated_count,
                        e.control_count,
                        e.sutva_ucb_milli,
                        e.false_narrowed_delta_milli
                    )
                })
                .unwrap_or_default();
            self.append_audit_locked(
                "bandit",
                "playbook_soft_quarantined",
                &format!("Soft-quarantined low-utility playbook '{vkey}' ({detail})"),
            )?;
        }
        Ok(snap)
    }

    fn compute_bandit_snapshot_unlocked(
        &self,
        playbooks: &[TacticalPlaybookSpec],
        now_ms: u64,
        min_maturity_window_ms: u64,
    ) -> Result<PlaybookBanditSnapshot> {
        let pinned = self.read_pinned_playbooks_unlocked();
        let mut soft_quarantined = self.read_soft_quarantine_unlocked();
        let telem_store = ExperienceTelemetryStore::new(&self.root);
        let raw_entries = if telem_store.telemetry_path().exists() {
            telem_store.read_all().unwrap_or_default()
        } else {
            Vec::new()
        };
        if raw_entries.is_empty() {
            return Ok(PlaybookBanditSnapshot {
                evaluated_at_ms: now_ms,
                distinct_case_clusters: 0,
                mature_attempts: 0,
                controlled_approximation_notice:
                    "Controlled approximation (`R5`): 1.25x cluster-robust SE inflation applied for intra-Case shared-Blackboard interference."
                        .into(),
                pinned_playbook_ids: pinned,
                soft_quarantined_version_keys: soft_quarantined,
                entries: BTreeMap::new(),
            });
        }

        let joined = join_attempt_lifecycle_records(&raw_entries);
        let mature_attempts = joined
            .iter()
            .filter(|r| !r.is_immature_at(now_ms, min_maturity_window_ms))
            .count();
        let distinct_clusters: BTreeSet<&str> = joined
            .iter()
            .filter(|r| !r.is_immature_at(now_ms, min_maturity_window_ms))
            .map(|r| r.case_id.as_str())
            .collect();
        let dr_map = estimate_doubly_robust_asset_utility(&joined, now_ms, min_maturity_window_ms);

        let mut digest_by_id = BTreeMap::new();
        for p in playbooks {
            let d = compute_single_playbook_digest(p);
            // If Operator pinned a playbook, actively clear any historical soft-quarantine on it (`R4`).
            if pinned.contains(&p.id) {
                soft_quarantined.remove(&format!("{}@{d}", p.id));
            }
            digest_by_id.insert(p.id.clone(), d);
        }

        let mut entries = BTreeMap::new();
        for (aid, est) in dr_map {
            let Some(cur_digest) = digest_by_id.get(&aid) else {
                continue;
            };
            let sutva_se = BANDIT_SUTVA_SE_INFLATION * est.cluster_robust_se;
            let sutva_lcb = if est.cluster_count >= 2 {
                est.dr_utility_gain - 1.96 * sutva_se
            } else {
                (est.dr_utility_gain - 1.96 * sutva_se).min(0.0)
            };
            let sutva_ucb = est.dr_utility_gain + 1.96 * sutva_se;
            let fn_milli = quantize_milli(est.false_narrowed_delta);
            let ucb_milli = quantize_milli(sutva_ucb);
            let lcb_milli = quantize_milli(sutva_lcb);
            let version_key = format!("{aid}@{cur_digest}");

            let meets_quarantine_gate = !pinned.contains(&aid)
                && est.cluster_count >= BANDIT_QUARANTINE_MIN_CLUSTERS
                && est.treated_count >= BANDIT_QUARANTINE_MIN_TREATED
                && est.control_count >= BANDIT_QUARANTINE_MIN_CONTROL
                && (sutva_ucb < 0.0 || fn_milli > BANDIT_MAX_FALSE_NARROWED_DELTA_MILLI);
            if meets_quarantine_gate {
                soft_quarantined.insert(version_key.clone());
            }
            let is_sq = !pinned.contains(&aid) && soft_quarantined.contains(&version_key);

            entries.insert(
                aid.clone(),
                PlaybookBanditEntry {
                    asset_id: aid,
                    content_digest: cur_digest.clone(),
                    cluster_count: est.cluster_count,
                    treated_count: est.treated_count,
                    control_count: est.control_count,
                    dr_gain_milli: quantize_milli(est.dr_utility_gain),
                    sutva_lcb_milli: lcb_milli,
                    sutva_ucb_milli: ucb_milli,
                    false_narrowed_delta_milli: fn_milli,
                    soft_quarantined: is_sq,
                    sutva_approximation_adjusted: true,
                },
            );
        }

        Ok(PlaybookBanditSnapshot {
            evaluated_at_ms: now_ms,
            distinct_case_clusters: distinct_clusters.len(),
            mature_attempts,
            controlled_approximation_notice:
                "Controlled approximation (`R5`): 1.25x cluster-robust SE inflation applied for intra-Case shared-Blackboard interference."
                    .into(),
            pinned_playbook_ids: pinned,
            soft_quarantined_version_keys: soft_quarantined,
            entries,
        })
    }

    fn read_tuning_unlocked(&self) -> Result<EvolutionTuning> {
        if !self.tuning_path().exists() {
            return Ok(EvolutionTuning::default());
        }
        let bytes = read_nofollow_bytes(&self.tuning_path(), 512 * 1024)?;
        let parsed: EvolutionTuning = serde_json::from_slice(&bytes)?;
        Ok(parsed.clamped())
    }

    fn read_playbooks_unlocked(&self) -> Result<Vec<TacticalPlaybookSpec>> {
        let mut out = Vec::new();
        let entries = fs::read_dir(self.playbooks_dir())?;
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let bytes = read_nofollow_bytes(&path, 64 * 1024)?;
            let spec: TacticalPlaybookSpec = serde_json::from_slice(&bytes)?;
            out.push(spec);
        }
        sort_playbooks(&mut out);
        Ok(out)
    }

    fn read_operators_unlocked(&self) -> Result<Vec<GlobalOperatorSpec>> {
        if !self.operators_index_path().exists() {
            return Ok(Vec::new());
        }
        let bytes = read_nofollow_bytes(&self.operators_index_path(), 1024 * 1024)?;
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum IndexWire {
            List(Vec<GlobalOperatorSpec>),
            Wrapped { operators: Vec<GlobalOperatorSpec> },
        }
        let mut ops = match serde_json::from_slice::<IndexWire>(&bytes)? {
            IndexWire::List(v) => v,
            IndexWire::Wrapped { operators } => operators,
        };
        ops.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(ops)
    }

    pub fn list_nominations(&self) -> Result<Vec<GlobalOperatorNomination>> {
        let path = self.nominations_path();
        if !path.exists() {
            return Ok(Vec::new());
        }
        let bytes = read_nofollow_bytes(&path, 4 * 1024 * 1024)?;
        let text = String::from_utf8_lossy(&bytes);
        let mut list = Vec::new();
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            if let Ok(nom) = serde_json::from_str::<GlobalOperatorNomination>(line) {
                list.push(nom);
            }
        }
        Ok(list)
    }

    pub fn verify_audit_chain(&self) -> Result<Vec<EvolutionAuditEntry>> {
        let path = self.audit_path();
        if !path.exists() {
            return Ok(Vec::new());
        }
        let bytes = read_nofollow_bytes(&path, 8 * 1024 * 1024)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| Error::Corrupt {
            line: 1,
            reason: "evolution audit.jsonl is not valid UTF-8".into(),
        })?;
        let mut entries = Vec::new();
        let mut expected_prev = GENESIS_EVOLUTION_AUDIT_HASH.to_string();
        let mut expected_seq = 1u64;
        for (idx, line) in text.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let entry: EvolutionAuditEntry =
                serde_json::from_str(line).map_err(|e| Error::Corrupt {
                    line: idx + 1,
                    reason: format!("invalid JSON in evolution audit.jsonl: {e}"),
                })?;
            if !entry.verify(&expected_prev, expected_seq)? {
                return Err(Error::Corrupt {
                    line: idx + 1,
                    reason: "evolution audit.jsonl BLAKE3 hash chain mismatch".into(),
                });
            }
            expected_prev = entry.hash.clone();
            expected_seq += 1;
            entries.push(entry);
        }
        Ok(entries)
    }

    fn append_audit_locked(&self, actor: &str, action: &str, summary: &str) -> Result<()> {
        let existing = self.verify_audit_chain()?;
        let (seq, prev_hash) = match existing.last() {
            Some(last) => (last.seq + 1, last.hash.clone()),
            None => (1, GENESIS_EVOLUTION_AUDIT_HASH.to_string()),
        };
        let timestamp_ms = unix_millis();
        let clean_summary = escape_plain_text_for_review(summary);
        let hash = EvolutionAuditEntry::compute_hash(
            seq,
            timestamp_ms,
            &prev_hash,
            actor,
            action,
            &clean_summary,
        )?;
        let entry = EvolutionAuditEntry {
            seq,
            timestamp_ms,
            prev_hash,
            hash,
            actor: actor.to_string(),
            action: action.to_string(),
            summary: clean_summary,
        };
        let mut line = serde_json::to_vec(&entry)?;
        line.push(b'\n');
        append_nofollow_0600(&self.audit_path(), &line)
    }

    fn refresh_manifest_locked(
        &self,
        active_generation_override: Option<u64>,
    ) -> Result<EvolutionManifest> {
        let prev = if self.manifest_path().exists() {
            read_nofollow_bytes(&self.manifest_path(), 256 * 1024)
                .ok()
                .and_then(|b| serde_json::from_slice::<EvolutionManifest>(&b).ok())
        } else {
            None
        };
        let prev_gen = prev.as_ref().map_or(0, |m| m.active_generation);
        let champion_generation = prev
            .as_ref()
            .map(|m| m.champion_generation.clone())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(default_champion_generation);
        let challenger_generation = prev.and_then(|m| m.challenger_generation);
        let tuning = self.read_tuning_unlocked()?;
        let playbooks = self.read_playbooks_unlocked()?;
        let operators = self.read_operators_unlocked()?;
        let manifest = EvolutionManifest {
            active_generation: active_generation_override.unwrap_or(prev_gen),
            tuning_digest: tuning.digest(),
            playbooks_digest: compute_playbooks_digest(&playbooks),
            operators_digest: compute_operators_digest(&operators),
            updated_at_ms: unix_millis(),
            champion_generation,
            challenger_generation,
        };
        write_nofollow_0600(
            &self.manifest_path(),
            &serde_json::to_vec_pretty(&manifest)?,
        )?;
        Ok(manifest)
    }

    pub fn save_tuning(
        &self,
        actor: ActorRole,
        tuning: EvolutionTuning,
    ) -> Result<EvolutionTuning> {
        ensure(
            actor == ActorRole::Operator,
            "only Operator may modify platform/evolution/tuning.json",
        )?;
        let _lock = self.lock_file()?;
        let _ = self.ensure_seeded_locked()?;
        let clamped = tuning.clamped();
        write_nofollow_0600(&self.tuning_path(), &serde_json::to_vec_pretty(&clamped)?)?;
        let manifest = self.refresh_manifest_locked(None)?;
        self.append_audit_locked(
            "operator",
            "tuning_updated",
            &format!(
                "Updated tuning.json (max_tool_output_chars={}, http_batch_preview_bytes={}, max_mounted_playbooks={}, two_stage_settlement={}, digest={})",
                clamped.max_tool_output_chars,
                clamped.http_batch_preview_bytes,
                clamped.max_mounted_playbooks,
                clamped.enable_two_stage_settlement,
                &manifest.tuning_digest[..12]
            ),
        )?;
        Ok(clamped)
    }

    pub fn save_playbook(
        &self,
        actor: ActorRole,
        spec: TacticalPlaybookSpec,
    ) -> Result<TacticalPlaybookSpec> {
        ensure(
            actor == ActorRole::Operator,
            "only Operator may modify platform/evolution/playbooks",
        )?;
        spec.validate()?;
        let _lock = self.lock_file()?;
        let _ = self.ensure_seeded_locked()?;
        let dest = self.playbooks_dir().join(format!("{}.json", spec.id));
        write_nofollow_0600(&dest, &serde_json::to_vec_pretty(&spec)?)?;
        let manifest = self.refresh_manifest_locked(None)?;
        self.append_audit_locked(
            "operator",
            "playbook_updated",
            &format!(
                "Saved playbook '{}' (enabled={}, priority={}, {}B, digest={})",
                spec.id,
                spec.enabled,
                spec.priority,
                spec.content.len(),
                &manifest.playbooks_digest[..12]
            ),
        )?;
        Ok(spec)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register_operator(
        &self,
        actor: ActorRole,
        id: &str,
        language: GlobalOperatorLanguage,
        description: &str,
        enforced_action_class: RiskActionClass,
        script: &str,
        source_case_id: Option<String>,
        enabled: bool,
    ) -> Result<GlobalOperatorSpec> {
        ensure(
            actor == ActorRole::Operator,
            "only Operator may register or modify global operators",
        )?;
        let clean_id = id.trim().to_string();
        ensure(
            valid_evolution_slug(&clean_id),
            format!("invalid global operator id '{clean_id}'"),
        )?;
        let clean_desc = escape_plain_text_for_review(description).trim().to_string();
        ensure(
            !clean_desc.is_empty() && clean_desc.len() <= MAX_OPERATOR_DESC_BYTES,
            format!("global operator description must be 1..={MAX_OPERATOR_DESC_BYTES} bytes"),
        )?;
        ensure(
            is_readonly_operator_action_class(enforced_action_class),
            format!(
                "global operator enforced_action_class must be strictly LocalAnalysis or NetworkRead (got {enforced_action_class:?})"
            ),
        )?;
        audit_global_operator_script(language, script)?;

        let _lock = self.lock_file()?;
        let _ = self.ensure_seeded_locked()?;

        let script_bytes = script.as_bytes();
        let blake3_hash = blake3::hash(script_bytes).to_hex().to_string();
        let spec = GlobalOperatorSpec {
            id: clean_id.clone(),
            language,
            description: clean_desc,
            blake3_hash: blake3_hash.clone(),
            enforced_action_class,
            enabled,
            created_at_ms: unix_millis(),
            source_case_id,
        };
        spec.validate()?;

        let script_path = self.operators_scripts_dir().join(spec.script_filename());
        write_nofollow_0600(&script_path, script_bytes)?;

        let mut ops = self.read_operators_unlocked()?;
        if let Some(existing) = ops.iter_mut().find(|o| o.id == clean_id) {
            *existing = spec.clone();
        } else {
            ops.push(spec.clone());
        }
        ops.sort_by(|a, b| a.id.cmp(&b.id));
        write_nofollow_0600(
            &self.operators_index_path(),
            &serde_json::to_vec_pretty(&ops)?,
        )?;
        let _ = self.refresh_manifest_locked(None)?;
        self.append_audit_locked(
            "operator",
            "operator_registered",
            &format!(
                "Registered global operator '{}' ({}, {:?}, enabled={}, blake3={})",
                spec.id,
                spec.language.label(),
                spec.enforced_action_class,
                spec.enabled,
                &blake3_hash[..12]
            ),
        )?;
        Ok(spec)
    }

    pub fn set_operator_enabled(
        &self,
        actor: ActorRole,
        id: &str,
        enabled: bool,
    ) -> Result<GlobalOperatorSpec> {
        ensure(
            actor == ActorRole::Operator,
            "only Operator may enable or disable global operators",
        )?;
        let _lock = self.lock_file()?;
        let _ = self.ensure_seeded_locked()?;
        let mut ops = self.read_operators_unlocked()?;
        let pos = ops
            .iter()
            .position(|o| o.id == id)
            .ok_or_else(|| Error::Denied(format!("unknown global operator '{id}'")))?;
        if enabled {
            let script_path = self
                .operators_scripts_dir()
                .join(ops[pos].script_filename());
            let bytes = read_nofollow_bytes(&script_path, MAX_OPERATOR_SCRIPT_BYTES)?;
            let actual = blake3::hash(&bytes).to_hex().to_string();
            ensure(
                actual == ops[pos].blake3_hash,
                format!(
                    "cannot enable global operator '{id}': on-disk script BLAKE3 mismatch (expected {}, got {})",
                    ops[pos].blake3_hash, actual
                ),
            )?;
            let script_str = std::str::from_utf8(&bytes).map_err(|_| {
                Error::Denied(format!("global operator '{id}' script is not valid UTF-8"))
            })?;
            audit_global_operator_script(ops[pos].language, script_str)?;
        }
        ops[pos].enabled = enabled;
        let updated = ops[pos].clone();
        write_nofollow_0600(
            &self.operators_index_path(),
            &serde_json::to_vec_pretty(&ops)?,
        )?;
        let _ = self.refresh_manifest_locked(None)?;
        self.append_audit_locked(
            "operator",
            if enabled {
                "operator_enabled"
            } else {
                "operator_disabled"
            },
            &format!(
                "Set global operator '{}' enabled={}",
                updated.id, updated.enabled
            ),
        )?;
        Ok(updated)
    }

    pub fn read_operator_script_plain_text(&self, id: &str) -> Result<String> {
        let ops = self.load_snapshot()?.operators;
        let spec = ops
            .iter()
            .find(|o| o.id == id)
            .ok_or_else(|| Error::Denied(format!("unknown global operator '{id}'")))?;
        let script_path = self.operators_scripts_dir().join(spec.script_filename());
        let bytes = read_nofollow_bytes(&script_path, MAX_OPERATOR_SCRIPT_BYTES)?;
        Ok(escape_plain_text_for_review(&String::from_utf8_lossy(
            &bytes,
        )))
    }

    /// Single-read `O_NOFOLLOW` load + BLAKE3 integrity check for `run_global_operator`:
    /// reads `scripts/<id>.{py|sh}` ONCE into memory, verifies `blake3::hash(&bytes) == spec.blake3_hash`,
    /// and returns `(spec, bytes)` to be piped directly into child `stdin`. Any 1-byte modification
    /// or disabled operator immediately returns `Error::Denied` before spawning any subprocess!
    pub fn read_verified_operator_script(
        &self,
        operator_id: &str,
    ) -> Result<(GlobalOperatorSpec, Vec<u8>)> {
        let clean_id = operator_id.trim();
        ensure(
            valid_evolution_slug(clean_id),
            format!("invalid global operator id '{clean_id}'"),
        )?;
        let ops = self.read_operators_unlocked()?;
        let spec = ops
            .into_iter()
            .find(|o| o.id == clean_id)
            .ok_or_else(|| Error::Denied(format!("unknown global operator '{clean_id}'")))?;
        ensure(
            spec.enabled,
            format!("global operator '{clean_id}' is disabled; only Operator may enable it"),
        )?;
        ensure(
            is_readonly_operator_action_class(spec.enforced_action_class),
            format!(
                "global operator '{clean_id}' has invalid action class {:?}",
                spec.enforced_action_class
            ),
        )?;
        let script_path = self.operators_scripts_dir().join(spec.script_filename());
        let bytes = read_nofollow_bytes(&script_path, MAX_OPERATOR_SCRIPT_BYTES).map_err(|e| {
            Error::Denied(format!(
                "failed to read global operator '{clean_id}' script safely: {e}"
            ))
        })?;
        let actual_hash = blake3::hash(&bytes).to_hex().to_string();
        ensure(
            actual_hash == spec.blake3_hash,
            format!(
                "integrity check failed for global operator '{clean_id}': BLAKE3 hash mismatch (expected {}, got {actual_hash}) — execution denied",
                spec.blake3_hash
            ),
        )?;
        Ok((spec, bytes))
    }

    /// Non-Operator nomination append (`nominations.jsonl`): agents can NEVER touch `index.json`,
    /// `scripts/`, `playbooks/`, or `tuning.json`, and can NEVER set `enabled = true`.
    #[allow(clippy::too_many_arguments)]
    pub fn submit_nomination(
        &self,
        _actor: ActorRole,
        actor_id: &str,
        case_id: &str,
        proposed_operator_id: &str,
        language: GlobalOperatorLanguage,
        proposed_action_class: RiskActionClass,
        rationale: &str,
        script: &str,
    ) -> Result<GlobalOperatorNomination> {
        let clean_prop_id = proposed_operator_id.trim().to_string();
        ensure(
            valid_evolution_slug(&clean_prop_id),
            format!("invalid proposed_operator_id '{clean_prop_id}'"),
        )?;
        ensure(valid_id(actor_id), "actor_id is invalid")?;
        ensure(valid_id(case_id), "case_id is invalid")?;
        ensure(
            is_readonly_operator_action_class(proposed_action_class),
            "nominated operator action_class must be LocalAnalysis or NetworkRead",
        )?;
        let clean_script = escape_plain_text_for_review(script);
        audit_global_operator_script(language, &clean_script)?;
        let clean_rationale = escape_plain_text_for_review(rationale)
            .trim()
            .chars()
            .take(MAX_NOMINATION_RATIONALE_BYTES)
            .collect::<String>();
        ensure(
            !clean_rationale.is_empty(),
            "nomination rationale cannot be empty",
        )?;

        let _lock = self.lock_file()?;
        let _ = self.ensure_seeded_locked()?;
        let created_at_ms = unix_millis();
        let blake3_hash = blake3::hash(clean_script.as_bytes()).to_hex().to_string();
        let nom = GlobalOperatorNomination {
            id: format!("nom-{created_at_ms}-{}", &blake3_hash[..8]),
            proposed_operator_id: clean_prop_id,
            language,
            proposed_action_class,
            rationale: clean_rationale,
            script: clean_script,
            blake3_hash,
            case_id: case_id.to_string(),
            actor_id: actor_id.to_string(),
            created_at_ms,
        };
        let mut line = serde_json::to_vec(&nom)?;
        line.push(b'\n');
        append_nofollow_0600(&self.nominations_path(), &line)?;
        Ok(nom)
    }

    /// Snapshot current `manifest.json`, `tuning.json`, `playbooks/`, and `operators/` into
    /// `generations/gen-NNNN/`, increment `active_generation`, and append hash-chained `audit.jsonl`.
    pub fn create_generation_snapshot(
        &self,
        actor: ActorRole,
        note: Option<&str>,
    ) -> Result<EvolutionManifest> {
        ensure(
            actor == ActorRole::Operator,
            "only Operator may create evolution generation snapshots",
        )?;
        let _lock = self.lock_file()?;
        let snap = self.ensure_seeded_locked()?;
        let next_gen = snap.manifest.active_generation + 1;
        let gen_name = format!("gen-{next_gen:04}");
        let gen_dir = self.generations_dir().join(&gen_name);
        ensure_secure_dir_0700(&gen_dir)?;
        ensure_secure_dir_0700(&gen_dir.join("playbooks"))?;
        ensure_secure_dir_0700(&gen_dir.join("operators"))?;
        ensure_secure_dir_0700(&gen_dir.join("operators/scripts"))?;

        write_nofollow_0600(
            &gen_dir.join("tuning.json"),
            &serde_json::to_vec_pretty(&snap.tuning)?,
        )?;
        for pb in &snap.playbooks {
            write_nofollow_0600(
                &gen_dir.join("playbooks").join(format!("{}.json", pb.id)),
                &serde_json::to_vec_pretty(pb)?,
            )?;
        }
        write_nofollow_0600(
            &gen_dir.join("operators/index.json"),
            &serde_json::to_vec_pretty(&snap.operators)?,
        )?;
        for op in &snap.operators {
            let src = self.operators_scripts_dir().join(op.script_filename());
            if src.exists() {
                let bytes = read_nofollow_bytes(&src, MAX_OPERATOR_SCRIPT_BYTES)?;
                write_nofollow_0600(
                    &gen_dir.join("operators/scripts").join(op.script_filename()),
                    &bytes,
                )?;
            }
        }
        let manifest = self.refresh_manifest_locked(Some(next_gen))?;
        write_nofollow_0600(
            &gen_dir.join("manifest.json"),
            &serde_json::to_vec_pretty(&manifest)?,
        )?;
        let summary = match note.map(str::trim).filter(|s| !s.is_empty()) {
            Some(n) => format!("Created immutable snapshot {gen_name}: {n}"),
            None => format!("Created immutable snapshot {gen_name}"),
        };
        self.append_audit_locked("operator", "snapshot_created", &summary)?;
        Ok(manifest)
    }

    /// Evaluate read-only Doubly-Robust counterfactual report over persisted `experience_telemetry.jsonl` (`v4.5` Wave 3 `§8.1`).
    pub fn evaluate_doubly_robust_report(
        &self,
        now_ms: u64,
        min_maturity_window_ms: u64,
    ) -> Result<DoublyRobustEvaluationReport> {
        let snap = self.load_snapshot()?;
        let telem_store = ExperienceTelemetryStore::new(&self.root);
        let raw_entries = telem_store.read_all()?;
        let joined = join_attempt_lifecycle_records(&raw_entries);
        let eff_now = if now_ms > 0 { now_ms } else { unix_millis() };
        let estimates =
            estimate_doubly_robust_asset_utility(&joined, eff_now, min_maturity_window_ms);

        let mut immature_excluded_count = 0usize;
        let mut mature_cases: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
        for rec in &joined {
            if rec.is_immature_at(eff_now, min_maturity_window_ms) {
                immature_excluded_count += 1;
            } else {
                mature_cases.insert(rec.case_id.as_str());
            }
        }
        let mature_attempts = joined.len().saturating_sub(immature_excluded_count);

        Ok(DoublyRobustEvaluationReport {
            evaluated_at_ms: eff_now,
            min_maturity_window_ms,
            total_joined_attempts: joined.len(),
            mature_attempts,
            immature_excluded_count,
            distinct_case_clusters: mature_cases.len(),
            champion_generation: snap.manifest.champion_generation,
            challenger_generation: snap.manifest.challenger_generation.map(|c| c.generation_id),
            estimates,
        })
    }

    /// Stage a `ChallengerGenerationSpec` for deterministic Case-level shadow holdout (`v4.5` Wave 3 `§8.2`).
    pub fn stage_challenger_generation(
        &self,
        actor: ActorRole,
        mut spec: ChallengerGenerationSpec,
    ) -> Result<EvolutionManifest> {
        ensure(
            actor == ActorRole::Operator,
            "only Operator may stage a challenger generation",
        )?;
        let clean_gen_id = spec.generation_id.trim().to_string();
        ensure(
            valid_generation_id(&clean_gen_id),
            format!("invalid challenger generation_id '{clean_gen_id}'"),
        )?;

        let _lock = self.lock_file()?;
        let snap = self.ensure_seeded_locked()?;
        ensure(
            clean_gen_id != snap.manifest.champion_generation,
            format!(
                "challenger generation_id '{clean_gen_id}' must differ from current champion_generation '{}'",
                snap.manifest.champion_generation
            ),
        )?;

        spec.generation_id = clean_gen_id;
        spec.holdout_ratio = if spec.holdout_ratio.is_finite() && spec.holdout_ratio > 0.0 {
            spec.holdout_ratio.clamp(0.05, 0.50)
        } else {
            DEFAULT_CHALLENGER_HOLDOUT_RATIO
        };
        spec.tuning_overrides = spec.tuning_overrides.map(|ov| ov.clamped());
        if spec.staged_by.trim().is_empty() {
            spec.staged_by = "operator".to_string();
        } else {
            spec.staged_by = escape_plain_text_for_review(spec.staged_by.trim());
        }
        if spec.staged_at_ms == 0 {
            spec.staged_at_ms = unix_millis();
        }

        let mut manifest = snap.manifest;
        manifest.updated_at_ms = unix_millis();
        manifest.challenger_generation = Some(spec.clone());
        write_nofollow_0600(
            &self.manifest_path(),
            &serde_json::to_vec_pretty(&manifest)?,
        )?;
        self.append_audit_locked(
            "operator",
            "challenger_staged",
            &format!(
                "Staged challenger generation '{}' (holdout_ratio={:.2}, benchmark_passed={})",
                spec.generation_id, spec.holdout_ratio, spec.benchmark_passed
            ),
        )?;
        Ok(manifest)
    }

    /// Promote the staged `challenger_generation` to `champion_generation` strictly when:
    /// 1. `actor == ActorRole::Operator`;
    /// 2. `challenger.benchmark_passed == true` (`enterprise-v3` A/B gate);
    /// 3. Mature Doubly-Robust `lcb_95 > 0.0` across `>= 2` Case clusters;
    /// 4. `false_narrowed_delta <= 0.0` (zero `overturned_false_narrowed` regression) (`v4.5` Wave 3 `§8.2`).
    pub fn promote_challenger_generation(
        &self,
        actor: ActorRole,
        candidate_asset_id: Option<&str>,
        now_ms: u64,
        min_maturity_window_ms: u64,
    ) -> Result<EvolutionManifest> {
        ensure(
            actor == ActorRole::Operator,
            "only Operator may promote a challenger generation",
        )?;

        let _lock = self.lock_file()?;
        let snap = self.ensure_seeded_locked()?;
        let chall =
            snap.manifest.challenger_generation.clone().ok_or_else(|| {
                Error::Denied("no challenger_generation is currently staged".into())
            })?;
        ensure(
            chall.benchmark_passed,
            format!(
                "cannot promote challenger '{}': enterprise-v3 benchmark gate has not passed (benchmark_passed=false)",
                chall.generation_id
            ),
        )?;

        let telem_store = ExperienceTelemetryStore::new(&self.root);
        let raw_entries = telem_store.read_all()?;
        let joined = join_attempt_lifecycle_records(&raw_entries);
        let eff_now = if now_ms > 0 { now_ms } else { unix_millis() };
        let estimates =
            estimate_doubly_robust_asset_utility(&joined, eff_now, min_maturity_window_ms);

        let est = if let Some(explicit_id) =
            candidate_asset_id.map(str::trim).filter(|s| !s.is_empty())
        {
            estimates.get(explicit_id).ok_or_else(|| {
                Error::Denied(format!(
                    "cannot promote challenger '{}': no Doubly-Robust estimate found for asset '{explicit_id}'",
                    chall.generation_id
                ))
            })?
        } else if let Some(gen_est) = estimates.get(&chall.generation_id) {
            gen_est
        } else if estimates.len() == 1 {
            estimates.values().next().unwrap()
        } else {
            return Err(Error::Denied(format!(
                "cannot promote challenger '{}': no Doubly-Robust telemetry found for generation '{}'",
                chall.generation_id, chall.generation_id
            )));
        };

        ensure(
            est.treated_count > 0 && est.control_count > 0 && est.cluster_count >= 2,
            format!(
                "cannot promote challenger '{}': insufficient Case-clustered mature telemetry (treated={}, control={}, clusters={})",
                chall.generation_id, est.treated_count, est.control_count, est.cluster_count
            ),
        )?;
        ensure(
            est.lcb_95 > 0.0,
            format!(
                "cannot promote challenger '{}': Doubly-Robust 95% LCB {:.4} must be > 0.0 (dr_gain={:.4}, se={:.4})",
                chall.generation_id, est.lcb_95, est.dr_utility_gain, est.cluster_robust_se
            ),
        )?;
        ensure(
            est.false_narrowed_delta <= 0.0,
            format!(
                "cannot promote challenger '{}': overturned false_narrowed rate regressed by +{:.4}",
                chall.generation_id, est.false_narrowed_delta
            ),
        )?;

        let mut new_tuning = snap.tuning;
        if let Some(ref ov) = chall.tuning_overrides {
            let clamped_ov = ov.clamped();
            if let Some(v) = clamped_ov.max_tool_output_chars {
                new_tuning.max_tool_output_chars = v;
            }
            if let Some(v) = clamped_ov.http_batch_preview_bytes {
                new_tuning.http_batch_preview_bytes = v;
            }
            if let Some(v) = clamped_ov.max_mounted_playbooks {
                new_tuning.max_mounted_playbooks = v;
            }
            if let Some(v) = clamped_ov.enable_two_stage_settlement {
                new_tuning.enable_two_stage_settlement = v;
            }
            new_tuning = new_tuning.clamped();
            write_nofollow_0600(
                &self.tuning_path(),
                &serde_json::to_vec_pretty(&new_tuning)?,
            )?;
        }

        let prev_champ = snap.manifest.champion_generation.clone();
        let next_gen = snap.manifest.active_generation + 1;
        let manifest = EvolutionManifest {
            active_generation: next_gen,
            tuning_digest: new_tuning.digest(),
            playbooks_digest: chall
                .playbooks_digest
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| compute_playbooks_digest(&snap.playbooks)),
            operators_digest: compute_operators_digest(&snap.operators),
            updated_at_ms: eff_now,
            champion_generation: chall.generation_id.clone(),
            challenger_generation: None,
        };
        write_nofollow_0600(
            &self.manifest_path(),
            &serde_json::to_vec_pretty(&manifest)?,
        )?;
        self.append_audit_locked(
            "operator",
            "challenger_promoted",
            &format!(
                "Promoted challenger '{}' over '{}' (gen={}, dr_gain={:.4}, lcb_95={:.4}, fn_delta={:.4})",
                chall.generation_id,
                prev_champ,
                next_gen,
                est.dr_utility_gain,
                est.lcb_95,
                est.false_narrowed_delta
            ),
        )?;
        Ok(manifest)
    }
}

pub fn valid_generation_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

// ---------------------------------------------------------------------------
// Hardened `0600` + `O_NOFOLLOW` Filesystem Helpers
// ---------------------------------------------------------------------------

pub fn valid_evolution_slug(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

fn ensure_secure_dir_0700(dir: &Path) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(dir) {
        ensure(
            !meta.file_type().is_symlink() && meta.file_type().is_dir(),
            format!(
                "evolution directory '{}' must be a real directory (not a symlink)",
                dir.display()
            ),
        )?;
    } else {
        fs::create_dir_all(dir)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn read_nofollow_bytes(path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    let pre_meta = fs::symlink_metadata(path)?;
    ensure(
        !pre_meta.file_type().is_symlink() && pre_meta.file_type().is_file(),
        format!(
            "refusing to read non-regular or symlinked file '{}'",
            path.display()
        ),
    )?;
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path)?;
    let post_meta = file.metadata()?;
    ensure(
        post_meta.file_type().is_file(),
        format!("opened handle '{}' is not a regular file", path.display()),
    )?;
    ensure(
        post_meta.len() <= max_bytes as u64,
        format!(
            "file '{}' exceeds {} byte safety cap",
            path.display(),
            max_bytes
        ),
    )?;
    let mut buf = Vec::with_capacity(post_meta.len() as usize);
    file.take(max_bytes as u64 + 1).read_to_end(&mut buf)?;
    ensure(
        buf.len() <= max_bytes,
        format!(
            "file '{}' grew past {} byte safety cap",
            path.display(),
            max_bytes
        ),
    )?;
    Ok(buf)
}

fn write_nofollow_0600(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        ensure_secure_dir_0700(parent)?;
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        ensure(
            !meta.file_type().is_symlink() && meta.file_type().is_file(),
            format!(
                "refusing to overwrite symlink or non-regular file '{}'",
                path.display()
            ),
        )?;
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    if let Ok(tmp_meta) = fs::symlink_metadata(&tmp) {
        ensure(
            !tmp_meta.file_type().is_symlink(),
            format!("temporary path '{}' is a symlink", tmp.display()),
        )?;
        let _ = fs::remove_file(&tmp);
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts.open(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp, path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn append_nofollow_0600(path: &Path, line: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        ensure_secure_dir_0700(parent)?;
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        ensure(
            !meta.file_type().is_symlink() && meta.file_type().is_file(),
            format!(
                "refusing to append to symlink or non-regular file '{}'",
                path.display()
            ),
        )?;
    }
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts.open(path)?;
    file.write_all(line)?;
    file.sync_data()?;
    Ok(())
}
