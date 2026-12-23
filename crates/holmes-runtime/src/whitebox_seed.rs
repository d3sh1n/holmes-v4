//! `v4.6.4`: Deterministic (0-Token) White-Box Repository Profiler, Coverage Ledger, and Optional
//! Offline SAST (Semgrep SARIF) Trigger.
//!
//! Invariants:
//! 1. **Zero Black-Box Overhead**: Only invoked when `CaseState::has_repo_target()` is true.
//! 2. **Incremental Cache**: Profiles live at `<case_dir>/index/whitebox_profile_<repo>.json`,
//!    keyed by `CachedCodeGraph.manifest_digest`.
//! 3. **Zero `events.jsonl` Bloat**: Inspected repository file sets stay in memory on
//!    `RuntimeBroker::whitebox_read_files` and flush to `<case_dir>/index/whitebox_coverage.json`
//!    at intent boundaries.
//! 4. **Anti-Symlink & Bounded Walk**: Checks `fs::symlink_metadata` on every directory/file and
//!    opens files via `open_nofollow_read`, skipping `vendor/`, `node_modules/`, `.git/`, etc. for
//!    entrypoint/sink clustering while recording vendored third-party directories separately.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use holmes_kernel::{
    ActorRole, ArtifactMeta, CaseState, CodeProofSpan, FindingStatus, SeverityCandidate,
    TargetSpec, VerificationAssurance, VerificationOutcome, VerificationSpec,
};
use serde::{Deserialize, Serialize};

use crate::broker::{RecentRepoRead, RuntimeBroker};
use crate::code_graph::{
    CachedCodeGraph, CodeSymbolNode, MAX_CODE_GRAPH_FILES, SinkClass, detect_language,
    sanitize_untrusted_repo_slice,
};
use crate::sandbox::open_nofollow_read;
use crate::{Result, RuntimeError};

pub const WHITEBOX_PROFILE_SCHEMA_VERSION: u32 = 2;

const MAX_WALK_FILES: usize = MAX_CODE_GRAPH_FILES;
const MAX_ENTRYPOINTS_STORED: usize = 500;
const MAX_CONTROLLERS_STORED: usize = 500;
const MAX_BIZ_ENTRYPOINTS_STORED: usize = 100;
const MAX_CONFIG_FILES_STORED: usize = 120;
const MAX_DEPENDENCIES_STORED: usize = 200;
const MAX_VENDORED_DIRS_STORED: usize = 64;
const MAX_SINK_CLUSTERS_STORED: usize = 32;
const MAX_GUARD_ANOMALIES_STORED: usize = 24;
const MAX_HIGH_RISK_SINK_FILES_STORED: usize = 300;
const MAX_PHP_SNIFF_BYTES: u64 = 16 * 1024;
const MAX_MANIFEST_PARSE_BYTES: u64 = 256 * 1024;
const MAX_CACHE_READ_BYTES: u64 = 8 * 1024 * 1024;
const MICRO_PEEK_FILE_MIN_BYTES: usize = 2_400;
const MICRO_PEEK_MIN_READ_BYTES: usize = 1_200;
const MICRO_PEEK_MIN_READ_LINES: usize = 40;
const MAX_RECENT_REPO_READS_PER_ACTOR: usize = 16;

const IGNORED_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "dist",
    "build",
    ".next",
    "__pycache__",
    ".venv",
    ".idea",
    ".vscode",
    "coverage",
    ".cache",
];

const VENDOR_CONTAINER_DIRS: &[&str] = &["vendor", "third_party", "3rdparty", "libs", "lib"];

const KNOWN_VENDORED_LIBS: &[&str] = &[
    "phpmailer",
    "phpexcel",
    "phpspreadsheet",
    "smarty",
    "tcpdf",
    "mpdf",
    "dompdf",
    "fpdf",
    "kindeditor",
    "ueditor",
    "ckeditor",
    "tinymce",
    "simplehtmldom",
    "nusoap",
    "onelogin",
    "php-saml",
    "guzzle",
    "monolog",
    "symfony",
    "firebase",
    "jwt",
    "swiftmailer",
    "adodb",
    "thinkphp",
];

const BIZ_LOGIC_KEYWORDS: &[&str] = &[
    "login", "signin", "auth", "sso", "saml", "oauth", "token", "otp", "sms", "verify", "reset",
    "password", "register", "signup", "pay", "payment", "checkout", "order", "refund", "voucher",
    "coupon", "redeem", "claim", "reward", "point", "credit", "wallet", "balance", "transfer",
    "withdraw", "upload", "import", "export", "download", "admin", "user", "role", "member",
];

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhiteboxLanguageStat {
    pub language: String,
    pub files: usize,
    pub bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhiteboxSinkCluster {
    pub sink_class: SinkClass,
    pub top_dir: String,
    pub count: usize,
    pub unsanitized_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sample_locations: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhiteboxDependency {
    pub kind: String,
    pub name: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_hint: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhiteboxGuardAnomaly {
    pub route_family: String,
    pub missing_guard: String,
    pub outlier_location: String,
    pub peer_enforced_ratio: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhiteboxRepoProfile {
    #[serde(default)]
    pub schema_version: u32,
    pub repo_target_id: String,
    pub repo_id: String,
    pub manifest_digest: String,
    pub indexed_files: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub languages: Vec<WhiteboxLanguageStat>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub frameworks: Vec<String>,
    pub entry_points_total: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entry_points: Vec<String>,
    #[serde(default)]
    pub controllers_total: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub controllers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub business_logic_entry_points: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub config_and_schema_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dependencies: Vec<WhiteboxDependency>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vendored_dirs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sink_clusters: Vec<WhiteboxSinkCluster>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub guard_anomalies: Vec<WhiteboxGuardAnomaly>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub high_risk_sink_files: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub sink_files_by_class: BTreeMap<String, Vec<String>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhiteboxRepoCoverage {
    pub repo_id: String,
    pub indexed_files: usize,
    pub inspected_files: usize,
    pub entry_points_total: usize,
    pub entry_points_inspected: usize,
    #[serde(default)]
    pub controllers_total: usize,
    #[serde(default)]
    pub controllers_inspected: usize,
    pub high_risk_sinks_total: usize,
    pub high_risk_sinks_inspected: usize,
    /// `sink_class -> (inspected_files, total_files)`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub sinks_by_class: BTreeMap<String, (usize, usize)>,
    pub dependencies_total: usize,
    pub dependencies_inspected: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shared_core_files_read: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uninspected_entrypoints_sample: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uninspected_controllers_sample: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uninspected_sinks_sample: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhiteboxSeverityRow {
    pub dynamic_reproduced: usize,
    pub static_verified: usize,
    pub static_conditional: usize,
    pub candidate: usize,
    pub needs_repair: usize,
    pub falsified: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhiteboxCaseCoverage {
    pub case_id: String,
    pub revision: u64,
    pub is_pure_whitebox: bool,
    pub indexed_files: usize,
    pub inspected_files: usize,
    pub entry_points_total: usize,
    pub entry_points_inspected: usize,
    #[serde(default)]
    pub controllers_total: usize,
    #[serde(default)]
    pub controllers_inspected: usize,
    pub high_risk_sinks_total: usize,
    pub high_risk_sinks_inspected: usize,
    pub dependencies_total: usize,
    pub dependencies_inspected: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub repos: Vec<WhiteboxRepoCoverage>,
    /// Persisted read-file sets reloaded by `RuntimeBroker::new`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub inspected_files_by_repo: BTreeMap<String, Vec<String>>,
    /// `critical|high|medium|low|info -> counts by assurance / outcome`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub severity_by_assurance: BTreeMap<String, WhiteboxSeverityRow>,
    pub total_verified_dynamic: usize,
    pub total_verified_static: usize,
    pub total_verified_conditional: usize,
    pub total_candidate: usize,
}

impl WhiteboxRepoProfile {
    /// Render a deterministic, bounded Markdown summary suitable for `note-contract-whitebox-<repo>`
    /// (`<= 2 KiB`) or `ContextCompiler` Block 1 (`<= 4 KiB`).
    pub fn render_compact_summary(&self, max_bytes: usize) -> String {
        let mut out = String::new();
        let langs = self
            .languages
            .iter()
            .take(5)
            .map(|l| format!("{}({})", l.language, l.files))
            .collect::<Vec<_>>()
            .join(", ");
        let fws = if self.frameworks.is_empty() {
            "unknown".to_string()
        } else {
            self.frameworks.join(", ")
        };
        out.push_str(&format!(
            "### repo:{} (files={}, languages=[{}], frameworks=[{}])\n",
            self.repo_id, self.indexed_files, langs, fws
        ));
        out.push_str(&format!(
            "- Access prefix: `repo:{}/<rel_path>` | entry_points={} | controllers={} | biz_entries={} | sink_files={} | deps={} | vendored_dirs={}\n",
            self.repo_id,
            self.entry_points_total,
            self.controllers_total,
            self.business_logic_entry_points.len(),
            self.high_risk_sink_files.len(),
            self.dependencies.len(),
            self.vendored_dirs.len()
        ));
        if !self.config_and_schema_files.is_empty() {
            let sample = self
                .config_and_schema_files
                .iter()
                .take(12)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ");
            out.push_str(&format!("- Config/Schema: {sample}\n"));
        }
        if !self.vendored_dirs.is_empty() {
            let sample = self
                .vendored_dirs
                .iter()
                .take(10)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ");
            out.push_str(&format!("- Vendored dirs: {sample}\n"));
        }
        if !self.dependencies.is_empty() {
            let sample = self
                .dependencies
                .iter()
                .take(12)
                .map(|d| match d.version_hint.as_deref() {
                    Some(v) => format!("{}@{} ({})", d.name, v, d.kind),
                    None => format!("{} ({})", d.name, d.kind),
                })
                .collect::<Vec<_>>()
                .join(", ");
            out.push_str(&format!("- Dependencies: {sample}\n"));
        }
        if !self.sink_clusters.is_empty() {
            out.push_str("- Top sink clusters:\n");
            for cl in self.sink_clusters.iter().take(8) {
                let locs = cl
                    .sample_locations
                    .iter()
                    .take(4)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ");
                out.push_str(&format!(
                    "  - `{}` in `{}`: {} ({} unsanitized) [{}]\n",
                    cl.sink_class.as_str(),
                    cl.top_dir,
                    cl.count,
                    cl.unsanitized_count,
                    locs
                ));
            }
        }
        if !self.business_logic_entry_points.is_empty() {
            let sample = self
                .business_logic_entry_points
                .iter()
                .take(12)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ");
            out.push_str(&format!("- Key business entries: {sample}\n"));
        }
        if !self.guard_anomalies.is_empty() {
            let sample = self
                .guard_anomalies
                .iter()
                .take(6)
                .map(|a| {
                    format!(
                        "{} missing `{}` ({})",
                        a.outlier_location, a.missing_guard, a.peer_enforced_ratio
                    )
                })
                .collect::<Vec<_>>()
                .join("; ");
            out.push_str(&format!("- Guard anomalies: {sample}\n"));
        }
        clip_utf8(&sanitize_untrusted_repo_slice(&out), max_bytes)
    }
}

impl WhiteboxCaseCoverage {
    pub fn entrypoint_coverage_ratio(&self) -> f64 {
        if self.entry_points_total == 0 {
            1.0
        } else {
            self.entry_points_inspected as f64 / self.entry_points_total as f64
        }
    }

    pub fn sink_coverage_ratio(&self) -> f64 {
        if self.high_risk_sinks_total == 0 {
            1.0
        } else {
            self.high_risk_sinks_inspected as f64 / self.high_risk_sinks_total as f64
        }
    }

    pub fn controller_coverage_ratio(&self) -> f64 {
        if self.controllers_total == 0 {
            1.0
        } else {
            self.controllers_inspected as f64 / self.controllers_total as f64
        }
    }

    /// Render a compact dynamic coverage delta block (`<= 1.6 KiB`) for `ContextCompiler` Block 2.
    pub fn render_compact_delta(&self, repo_filter: Option<&str>, max_bytes: usize) -> String {
        let mut out = format!(
            "WHITEBOX_COVERAGE (rev={}): files={}/{}, entry_points={}/{}, controllers={}/{}, high_risk_sinks={}/{}, deps={}/{} | verified(dyn={}, static={}, cond={}), candidate={}\n",
            self.revision,
            self.inspected_files,
            self.indexed_files,
            self.entry_points_inspected,
            self.entry_points_total,
            self.controllers_inspected,
            self.controllers_total,
            self.high_risk_sinks_inspected,
            self.high_risk_sinks_total,
            self.dependencies_inspected,
            self.dependencies_total,
            self.total_verified_dynamic,
            self.total_verified_static,
            self.total_verified_conditional,
            self.total_candidate,
        );
        let filter_clean = repo_filter.map(|r| r.trim().trim_start_matches("repo:"));
        for r in &self.repos {
            if let Some(f) = filter_clean
                && !f.is_empty()
                && r.repo_id != f
            {
                continue;
            }
            let sink_cls_summary = if r.sinks_by_class.is_empty() {
                String::new()
            } else {
                let parts = r
                    .sinks_by_class
                    .iter()
                    .map(|(k, (done, tot))| format!("{k}:{done}/{tot}"))
                    .collect::<Vec<_>>()
                    .join(",");
                format!(" [{parts}]")
            };
            out.push_str(&format!(
                "- repo:{}: files={}/{}, entries={}/{}, controllers={}/{}, sinks={}/{}{}\n",
                r.repo_id,
                r.inspected_files,
                r.indexed_files,
                r.entry_points_inspected,
                r.entry_points_total,
                r.controllers_inspected,
                r.controllers_total,
                r.high_risk_sinks_inspected,
                r.high_risk_sinks_total,
                sink_cls_summary,
            ));
            if !r.uninspected_controllers_sample.is_empty() {
                out.push_str(&format!(
                    "  uninspected_controllers: {}\n",
                    r.uninspected_controllers_sample
                        .iter()
                        .take(8)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            if !r.uninspected_entrypoints_sample.is_empty() {
                out.push_str(&format!(
                    "  uninspected_entries: {}\n",
                    r.uninspected_entrypoints_sample
                        .iter()
                        .take(8)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            if !r.uninspected_sinks_sample.is_empty() {
                out.push_str(&format!(
                    "  uninspected_sinks: {}\n",
                    r.uninspected_sinks_sample
                        .iter()
                        .take(8)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            if !r.shared_core_files_read.is_empty() {
                out.push_str(&format!(
                    "  already_read_core: {}\n",
                    r.shared_core_files_read
                        .iter()
                        .take(8)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
        }
        clip_utf8(&sanitize_untrusted_repo_slice(&out), max_bytes)
    }
}

pub(crate) fn load_persisted_read_files(case_dir: &Path) -> BTreeMap<String, BTreeSet<String>> {
    let path = case_dir.join("index").join("whitebox_coverage.json");
    let Ok(meta) = fs::symlink_metadata(&path) else {
        return BTreeMap::new();
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return BTreeMap::new();
    }
    let Ok(mut f) = open_nofollow_read(&path) else {
        return BTreeMap::new();
    };
    let mut buf = Vec::new();
    if f.by_ref()
        .take(MAX_CACHE_READ_BYTES)
        .read_to_end(&mut buf)
        .is_err()
    {
        return BTreeMap::new();
    }
    let Ok(cov) = serde_json::from_slice::<WhiteboxCaseCoverage>(&buf) else {
        return BTreeMap::new();
    };
    let mut out = BTreeMap::new();
    for (repo_id, files) in cov.inspected_files_by_repo {
        let mut set = BTreeSet::new();
        for rel in files.into_iter().take(MAX_CODE_GRAPH_FILES) {
            let norm = normalize_rel(&rel);
            if !norm.is_empty() {
                set.insert(norm);
            }
        }
        if !set.is_empty() {
            out.insert(repo_id.trim_start_matches("repo:").to_string(), set);
        }
    }
    out
}

impl RuntimeBroker {
    /// Record a deduplicated `fs_read` hit inside an authorized repository (in-memory only).
    pub fn record_whitebox_repo_file_read(&self, repo_id: &str, rel_path: &str) {
        self.record_whitebox_repo_file_read_window(
            None,
            repo_id,
            rel_path,
            MICRO_PEEK_MIN_READ_BYTES,
            MICRO_PEEK_MIN_READ_BYTES,
            1,
            MICRO_PEEK_MIN_READ_LINES,
        );
    }

    /// `v4.6.8`: Window-aware repository read accounting. Always updates `recent_repo_reads`
    /// for automatic code-slice materialization, while gating `whitebox_read_files` promotion so
    /// header-only micro-peeks (`<40 lines && <1,200 bytes` on files `>= 2,400 bytes`) stay in
    /// `whitebox_partial_reads` until cumulative reads cross threshold.
    #[allow(clippy::too_many_arguments)]
    pub fn record_whitebox_repo_file_read_window(
        &self,
        actor_id: Option<&str>,
        repo_id: &str,
        rel_path: &str,
        returned_bytes: usize,
        total_bytes: usize,
        start_line: usize,
        end_line: usize,
    ) {
        let rid = repo_id.trim().trim_start_matches("repo:");
        let norm = normalize_rel(rel_path);
        if rid.is_empty() || norm.is_empty() {
            return;
        }
        let s_u32 = start_line.max(1).min(u32::MAX as usize) as u32;
        let e_u32 = end_line.max(start_line.max(1)).min(u32::MAX as usize) as u32;
        let rec = RecentRepoRead {
            repo_id: rid.to_string(),
            rel_path: norm.clone(),
            start_line: s_u32,
            end_line: e_u32,
        };
        {
            let mut recent = self
                .recent_repo_reads
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut push_ring = |key: &str, item: RecentRepoRead| {
                let list = recent.entry(key.to_string()).or_default();
                list.retain(|x| !(x.repo_id == item.repo_id && x.rel_path == item.rel_path));
                list.push(item);
                if list.len() > MAX_RECENT_REPO_READS_PER_ACTOR {
                    let excess = list.len() - MAX_RECENT_REPO_READS_PER_ACTOR;
                    list.drain(0..excess);
                }
            };
            if let Some(aid) = actor_id.map(str::trim).filter(|s| !s.is_empty()) {
                push_ring(aid, rec.clone());
            }
            push_ring("*", rec);
        }

        let returned_lines = if returned_bytes == 0 {
            0
        } else {
            end_line.saturating_sub(start_line).saturating_add(1)
        };
        let mut promote = total_bytes < MICRO_PEEK_FILE_MIN_BYTES
            || returned_bytes >= MICRO_PEEK_MIN_READ_BYTES
            || returned_lines >= MICRO_PEEK_MIN_READ_LINES;

        let partial_key = (rid.to_string(), norm.clone());
        if !promote {
            let mut partials = self
                .whitebox_partial_reads
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let slot = partials.entry(partial_key.clone()).or_default();
            slot.cumulative_bytes = slot.cumulative_bytes.saturating_add(returned_bytes);
            slot.cumulative_lines = slot.cumulative_lines.saturating_add(returned_lines);
            slot.total_bytes = slot.total_bytes.max(total_bytes);
            if slot.cumulative_bytes >= MICRO_PEEK_MIN_READ_BYTES
                || slot.cumulative_lines >= MICRO_PEEK_MIN_READ_LINES
            {
                partials.remove(&partial_key);
                promote = true;
            }
        } else {
            let mut partials = self
                .whitebox_partial_reads
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            partials.remove(&partial_key);
        }

        if !promote {
            return;
        }

        let mut guard = self
            .whitebox_read_files
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let entry = guard.entry(rid.to_string()).or_default();
        if entry.len() < MAX_CODE_GRAPH_FILES && entry.insert(norm) {
            drop(guard);
            let mut ts = self
                .whitebox_new_read_ts
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if ts.len() < MAX_CODE_GRAPH_FILES * 4 {
                ts.push(crate::now_ms());
            }
        }
    }

    /// `v4.6.8`: Deterministically extract bounded, sanitized repository source lines from disk
    /// (anti-symlink, fail-closed) and persist them into CAS as `application/vnd.holmes.code-slice+json`.
    /// Satisfies `CaseState::ensure_target_measured_evidence` even after external web intelligence
    /// flips `has_ingested_external_intel = true` in Greybox Cases.
    #[allow(clippy::too_many_arguments)]
    pub fn materialize_repo_code_slice_artifact(
        &self,
        actor: ActorRole,
        actor_id: &str,
        repo_target_id: &str,
        file_path: &str,
        start_line: u32,
        end_line: u32,
        trace_spans: &[CodeProofSpan],
        label: &str,
    ) -> Result<ArtifactMeta> {
        let state = self.store().read_arc()?;
        let clean_repo = repo_target_id.trim().trim_start_matches("repo:");
        let read_bounded_span = |rid: &str,
                                 rel: &str,
                                 s_ln: u32,
                                 e_ln: u32,
                                 role: &str,
                                 note: Option<&str>|
         -> Result<serde_json::Value> {
            let target_key = format!("repo:{}", rid.trim().trim_start_matches("repo:"));
            let Some(TargetSpec::RepoPath { path, .. }) = state.targets.get(&target_key) else {
                return Err(RuntimeError::Denied(format!(
                    "repo target '{target_key}' is not registered in Case"
                )));
            };
            let canon_root = fs::canonicalize(path).map_err(|e| {
                RuntimeError::Denied(format!("repo root '{target_key}' unreadable: {e}"))
            })?;
            let norm_rel = normalize_rel(rel);
            if norm_rel.is_empty() || norm_rel.contains("..") {
                return Err(RuntimeError::Denied(format!(
                    "invalid repo file_path '{rel}'"
                )));
            }
            let joined = canon_root.join(&norm_rel);
            let meta = fs::symlink_metadata(&joined).map_err(|e| {
                RuntimeError::Denied(format!("file '{target_key}/{norm_rel}' not found: {e}"))
            })?;
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(RuntimeError::Denied(format!(
                    "'{target_key}/{norm_rel}' must be a regular non-symlink file"
                )));
            }
            let canon_file = fs::canonicalize(&joined).map_err(|e| {
                RuntimeError::Denied(format!("failed to canonicalize '{norm_rel}': {e}"))
            })?;
            if !canon_file.starts_with(&canon_root) {
                return Err(RuntimeError::Denied(format!(
                    "path '{norm_rel}' escapes repo root '{target_key}'"
                )));
            }
            let mut f = open_nofollow_read(&canon_file)?;
            let mut buf = Vec::new();
            f.by_ref().take(512 * 1024).read_to_end(&mut buf)?;
            let text = String::from_utf8_lossy(&buf);
            let lines: Vec<&str> = text.lines().collect();
            let total_lines = lines.len().max(1) as u32;
            let eff_start = s_ln.max(1).min(total_lines);
            let eff_end = e_ln
                .max(eff_start)
                .min(eff_start.saturating_add(119))
                .min(total_lines);
            let mut excerpt = String::new();
            for ln in eff_start..=eff_end {
                if let Some(line_txt) = lines.get((ln - 1) as usize) {
                    excerpt.push_str(&format!("{ln}: {line_txt}\n"));
                }
            }
            let sanitized = clip_utf8(&sanitize_untrusted_repo_slice(&excerpt), 16 * 1024);
            Ok(serde_json::json!({
                "role": role,
                "repo_target_id": rid.trim().trim_start_matches("repo:"),
                "file_path": norm_rel,
                "start_line": eff_start,
                "end_line": eff_end,
                "excerpt_bytes": sanitized.len(),
                "note": note,
                "excerpt": sanitized,
            }))
        };

        let primary_span = read_bounded_span(
            clean_repo,
            file_path,
            start_line,
            end_line,
            "primary",
            None,
        )?;
        let mut resolved_spans = Vec::new();
        for sp in trace_spans
            .iter()
            .take(holmes_kernel::MAX_STATIC_CODE_PROOF_SPANS)
        {
            let sp_rid = sp
                .repo_target_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(clean_repo);
            let role_str = serde_json::to_value(sp.role)
                .ok()
                .and_then(|v| v.as_str().map(ToOwned::to_owned))
                .unwrap_or_else(|| "propagator".to_string());
            if let Ok(v) = read_bounded_span(
                sp_rid,
                &sp.file_path,
                sp.start_line,
                sp.end_line,
                &role_str,
                sp.note.as_deref(),
            ) {
                resolved_spans.push(v);
            }
        }
        let bundle = serde_json::json!({
            "schema": "holmes.code_slice.v1",
            "repo_target_id": clean_repo,
            "primary_span": primary_span,
            "trace_spans": resolved_spans,
            "materialized_by": "v4.6.8_auto_slice",
        });
        let bytes = serde_json::to_vec(&bundle)?;
        let meta = self.store().store_artifact(
            actor,
            actor_id,
            "application/vnd.holmes.code-slice+json",
            label.to_string(),
            &bytes,
        )?;
        Ok(meta)
    }

    /// `v4.6.8`: Auto-materialize a `code-slice+json` artifact from the actor's most recent
    /// authorized `fs_read` on a repository target (or from `preferred_repo_target` if it already
    /// points to `repo:<id>/<rel_path>`).
    pub fn materialize_recent_repo_code_slice_artifact(
        &self,
        actor: ActorRole,
        actor_id: &str,
        preferred_repo_target: Option<&str>,
        label: &str,
    ) -> Result<Option<ArtifactMeta>> {
        if let Some(pref) = preferred_repo_target.map(str::trim)
            && let Some(rest) = pref.strip_prefix("repo:")
            && let Some((rid, rel)) = rest.split_once('/')
        {
            let clean_rel = rel.split(':').next().unwrap_or(rel).trim();
            if !rid.trim().is_empty() && !clean_rel.is_empty() {
                if let Ok(meta) = self.materialize_repo_code_slice_artifact(
                    actor,
                    actor_id,
                    rid.trim(),
                    clean_rel,
                    1,
                    80,
                    &[],
                    label,
                ) {
                    return Ok(Some(meta));
                }
            }
        }
        let pref_repo_id = preferred_repo_target
            .and_then(|s| s.trim().strip_prefix("repo:"))
            .map(|rest| rest.split('/').next().unwrap_or(rest).trim().to_string())
            .filter(|s| !s.is_empty());
        let recent = self.recent_repo_reads_for_actor(actor_id);
        let chosen = recent
            .iter()
            .rev()
            .find(|r| {
                pref_repo_id
                    .as_deref()
                    .is_none_or(|want| r.repo_id.eq_ignore_ascii_case(want))
            })
            .or_else(|| recent.last());
        let Some(hit) = chosen else {
            return Ok(None);
        };
        let meta = self.materialize_repo_code_slice_artifact(
            actor,
            actor_id,
            &hit.repo_id,
            &hit.rel_path,
            hit.start_line,
            hit.end_line,
            &[],
            label,
        )?;
        Ok(Some(meta))
    }

    /// Snapshot of `unix_millis` timestamps when distinct new repository files were first read.
    pub fn whitebox_new_read_timestamps(&self) -> Vec<u64> {
        self.whitebox_new_read_ts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Total distinct repository files read so far across all repos in this Case.
    pub fn whitebox_inspected_file_count(&self) -> usize {
        let guard = self
            .whitebox_read_files
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.values().map(BTreeSet::len).sum()
    }

    /// Build or load the cached deterministic white-box profile for `repo_id`.
    pub fn build_or_load_whitebox_profile(
        &self,
        state: &CaseState,
        repo_id: &str,
    ) -> Result<WhiteboxRepoProfile> {
        let clean_id = repo_id.trim().trim_start_matches("repo:");
        let (graph, canon_root) = self.load_or_build_code_graph(state, Some(clean_id))?;
        let index_dir = self.store().directory().join("index");
        let _ = fs::create_dir_all(&index_dir);
        let cache_name = format!(
            "whitebox_profile_{}.json",
            sanitize_cache_key(&graph.repo_target_id)
        );
        let cache_path = index_dir.join(cache_name);
        if let Some(cached) = read_cached_json::<WhiteboxRepoProfile>(&cache_path)
            && cached.schema_version == WHITEBOX_PROFILE_SCHEMA_VERSION
            && cached.manifest_digest == graph.manifest_digest
            && cached.repo_id == clean_id
        {
            return Ok(cached);
        }

        let profile = build_profile_from_disk_and_graph(clean_id, &canon_root, &graph)?;
        let _ = write_json_atomic(&cache_path, &profile);
        Ok(profile)
    }

    /// Build or load profiles for every valid `TargetSpec::RepoPath` in `state`.
    pub fn build_or_load_all_whitebox_profiles(
        &self,
        state: &CaseState,
    ) -> Vec<WhiteboxRepoProfile> {
        let mut out = Vec::new();
        for target in state.targets.values() {
            if let TargetSpec::RepoPath { id, .. } = target
                && let Ok(profile) = self.build_or_load_whitebox_profile(state, id)
            {
                out.push(profile);
            }
        }
        out.sort_by(|a, b| a.repo_id.cmp(&b.repo_id));
        out
    }

    /// Derive lightweight white-box code coverage & 3-axis finding statistics from in-memory
    /// read sets, `StaticCodeProof` references, cached profiles, and `state.findings`.
    pub fn compute_whitebox_coverage(&self, state: &CaseState) -> WhiteboxCaseCoverage {
        let mut reads: BTreeMap<String, BTreeSet<String>> = self
            .whitebox_read_files
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();

        // Merge files referenced by `StaticCodeProof` findings so restarts preserve coverage even
        // if an earlier run crashed before flushing `whitebox_coverage.json`.
        for f in state.findings.values() {
            if let VerificationSpec::StaticCodeProof {
                repo_target_id,
                file_path,
                trace_spans,
                ..
            } = &f.verification
            {
                let rid = repo_target_id.trim().trim_start_matches("repo:");
                let rel = normalize_rel(file_path);
                if !rid.is_empty() && !rel.is_empty() {
                    reads.entry(rid.to_string()).or_default().insert(rel);
                }
                for sp in trace_spans {
                    let srid = sp
                        .repo_target_id
                        .as_deref()
                        .map(|s| s.trim().trim_start_matches("repo:"))
                        .filter(|s| !s.is_empty())
                        .unwrap_or(rid);
                    let srel = normalize_rel(&sp.file_path);
                    if !srid.is_empty() && !srel.is_empty() {
                        reads.entry(srid.to_string()).or_default().insert(srel);
                    }
                }
            }
        }
        // `v4.6.8`: Also count `dead_ends` explicitly anchored to `repo:<repo_id>/<rel_path>`
        // as inspected/dispositioned files.
        for de in state.dead_ends.values() {
            for candidate in [&de.target, &de.fingerprint] {
                if let Some((rid, rel)) = extract_repo_rel_from_ref(candidate) {
                    reads.entry(rid).or_default().insert(rel);
                }
            }
        }

        let profiles = self.build_or_load_all_whitebox_profiles(state);
        let mut cov = WhiteboxCaseCoverage {
            case_id: state.case_id.clone(),
            revision: state.revision,
            is_pure_whitebox: state.is_pure_whitebox(),
            ..WhiteboxCaseCoverage::default()
        };

        for p in profiles {
            let repo_reads = reads.get(&p.repo_id);
            let is_read = |rel: &str| repo_reads.is_some_and(|s| s.contains(rel));

            let inspected_files = repo_reads
                .map(|s| s.iter().filter(|r| !is_excluded_vendor_path(r)).count())
                .unwrap_or(0);
            let entry_points_inspected = p.entry_points.iter().filter(|e| is_read(e)).count();
            let controllers_inspected = p.controllers.iter().filter(|c| is_read(c)).count();
            let high_risk_sinks_inspected =
                p.high_risk_sink_files.iter().filter(|e| is_read(e)).count();
            let mut sinks_by_class = BTreeMap::new();
            for (cls, files) in &p.sink_files_by_class {
                let done = files.iter().filter(|f| is_read(f)).count();
                sinks_by_class.insert(cls.clone(), (done, files.len()));
            }
            let dep_paths: BTreeSet<&str> =
                p.dependencies.iter().map(|d| d.path.as_str()).collect();
            let dependencies_total = dep_paths.len();
            let dependencies_inspected = dep_paths.iter().filter(|d| is_read(d)).count();

            let shared_core_files_read: Vec<String> = repo_reads
                .into_iter()
                .flatten()
                .filter(|rel| is_shared_core_file(rel))
                .take(20)
                .cloned()
                .collect();
            let uninspected_entrypoints_sample: Vec<String> = p
                .business_logic_entry_points
                .iter()
                .chain(p.entry_points.iter())
                .filter(|e| !is_read(e))
                .fold(Vec::new(), |mut acc, item| {
                    if acc.len() < 10 && !acc.contains(item) {
                        acc.push(item.clone());
                    }
                    acc
                });
            let uninspected_controllers_sample: Vec<String> = p
                .controllers
                .iter()
                .filter(|c| !is_read(c))
                .take(10)
                .cloned()
                .collect();
            let uninspected_sinks_sample: Vec<String> = p
                .high_risk_sink_files
                .iter()
                .filter(|s| !is_read(s))
                .take(10)
                .cloned()
                .collect();

            cov.indexed_files += p.indexed_files;
            cov.inspected_files += inspected_files;
            cov.entry_points_total += p.entry_points_total;
            cov.entry_points_inspected += entry_points_inspected;
            cov.controllers_total += p.controllers_total;
            cov.controllers_inspected += controllers_inspected;
            cov.high_risk_sinks_total += p.high_risk_sink_files.len();
            cov.high_risk_sinks_inspected += high_risk_sinks_inspected;
            cov.dependencies_total += dependencies_total;
            cov.dependencies_inspected += dependencies_inspected;

            cov.repos.push(WhiteboxRepoCoverage {
                repo_id: p.repo_id,
                indexed_files: p.indexed_files,
                inspected_files,
                entry_points_total: p.entry_points_total,
                entry_points_inspected,
                controllers_total: p.controllers_total,
                controllers_inspected,
                high_risk_sinks_total: p.high_risk_sink_files.len(),
                high_risk_sinks_inspected,
                sinks_by_class,
                dependencies_total,
                dependencies_inspected,
                shared_core_files_read,
                uninspected_entrypoints_sample,
                uninspected_controllers_sample,
                uninspected_sinks_sample,
            });
        }

        for (rid, set) in reads {
            cov.inspected_files_by_repo
                .insert(rid, set.into_iter().take(MAX_CODE_GRAPH_FILES).collect());
        }

        for sev in ["critical", "high", "medium", "low", "info"] {
            cov.severity_by_assurance
                .insert(sev.to_string(), WhiteboxSeverityRow::default());
        }
        for f in state.findings.values() {
            if f.status == FindingStatus::Rejected {
                continue;
            }
            let verified_receipt = f
                .verifications
                .iter()
                .rev()
                .find(|r| r.outcome == VerificationOutcome::Verified);
            let eff_sev = verified_receipt
                .and_then(|r| r.max_severity)
                .map(|cap| {
                    if cap.severity_rank() < f.severity_candidate.severity_rank() {
                        cap
                    } else {
                        f.severity_candidate
                    }
                })
                .unwrap_or(f.severity_candidate);
            let sev_key = severity_label(eff_sev);
            let row = cov
                .severity_by_assurance
                .entry(sev_key.to_string())
                .or_default();
            match f.status {
                FindingStatus::Verified | FindingStatus::Signed => {
                    let assurance = verified_receipt.and_then(|r| r.assurance_level).unwrap_or(
                        if matches!(f.verification, VerificationSpec::StaticCodeProof { .. }) {
                            VerificationAssurance::StaticVerified
                        } else {
                            VerificationAssurance::DynamicReproduced
                        },
                    );
                    match assurance {
                        VerificationAssurance::DynamicReproduced => {
                            row.dynamic_reproduced += 1;
                            cov.total_verified_dynamic += 1;
                        }
                        VerificationAssurance::StaticVerified => {
                            row.static_verified += 1;
                            cov.total_verified_static += 1;
                        }
                        VerificationAssurance::StaticConditional => {
                            row.static_conditional += 1;
                            cov.total_verified_conditional += 1;
                        }
                    }
                }
                FindingStatus::Candidate => match f.verifications.last().map(|r| r.outcome) {
                    Some(VerificationOutcome::NeedsRepair) => {
                        row.needs_repair += 1;
                        cov.total_candidate += 1;
                    }
                    Some(VerificationOutcome::Falsified) => {
                        row.falsified += 1;
                    }
                    _ => {
                        row.candidate += 1;
                        cov.total_candidate += 1;
                    }
                },
                FindingStatus::Rejected => {}
            }
        }

        cov
    }

    /// Persist the current white-box coverage snapshot to `<case_dir>/index/whitebox_coverage.json`.
    pub fn flush_whitebox_coverage(&self) {
        let Ok(state) = self.store().read_arc() else {
            return;
        };
        if !state.has_repo_target() {
            return;
        }
        let cov = self.compute_whitebox_coverage(&state);
        let path = self
            .store()
            .directory()
            .join("index")
            .join("whitebox_coverage.json");
        let _ = write_json_atomic(&path, &cov);
    }

    /// Optional offline Semgrep SARIF pass (`HOLMES_WHITEBOX_SEMGREP=1`, 120s timeout).
    /// Fails open / ignores errors when disabled or when `semgrep` is unavailable.
    pub fn maybe_run_optional_semgrep(&self, state: &CaseState, repo_id: &str) {
        if std::env::var("HOLMES_WHITEBOX_SEMGREP").ok().as_deref() != Some("1") {
            return;
        }
        let clean_id = repo_id.trim().trim_start_matches("repo:");
        let Some(TargetSpec::RepoPath { path, .. }) =
            state.targets.get(&format!("repo:{clean_id}"))
        else {
            return;
        };
        let repo_path = PathBuf::from(path);
        let Ok(meta) = fs::symlink_metadata(&repo_path) else {
            return;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return;
        }
        let index_dir = self.store().directory().join("index");
        let _ = fs::create_dir_all(&index_dir);
        let out_path = index_dir.join(format!("sast_{}.sarif", sanitize_cache_key(clean_id)));
        if out_path.is_file() {
            return;
        }
        let Ok(mut child) = Command::new("semgrep")
            .args(["--config", "auto", "--metrics=off", "--quiet", "--sarif"])
            .arg("--output")
            .arg(&out_path)
            .arg(&repo_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        else {
            return;
        };
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(250));
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
            }
        }
    }
}

fn build_profile_from_disk_and_graph(
    repo_id: &str,
    canon_root: &Path,
    graph: &CachedCodeGraph,
) -> Result<WhiteboxRepoProfile> {
    if !canon_root.is_dir() {
        return Err(RuntimeError::Denied(format!(
            "repo root for '{repo_id}' is not a directory"
        )));
    }
    let mut lang_counts: BTreeMap<String, (usize, u64)> = BTreeMap::new();
    let mut frameworks: BTreeSet<String> = BTreeSet::new();
    let mut entry_points: BTreeSet<String> = BTreeSet::new();
    let mut controllers: BTreeSet<String> = BTreeSet::new();
    let mut biz_entries: BTreeSet<String> = BTreeSet::new();
    let mut config_files: BTreeSet<String> = BTreeSet::new();
    let mut dependencies: Vec<WhiteboxDependency> = Vec::new();
    let mut seen_deps: BTreeSet<(String, String, String)> = BTreeSet::new();
    let mut vendored_dirs: BTreeSet<String> = BTreeSet::new();
    let mut visited_files = 0usize;
    let mut saw_php = false;

    struct WalkCtx<'a> {
        lang_counts: &'a mut BTreeMap<String, (usize, u64)>,
        frameworks: &'a mut BTreeSet<String>,
        entry_points: &'a mut BTreeSet<String>,
        controllers: &'a mut BTreeSet<String>,
        biz_entries: &'a mut BTreeSet<String>,
        config_files: &'a mut BTreeSet<String>,
        dependencies: &'a mut Vec<WhiteboxDependency>,
        seen_deps: &'a mut BTreeSet<(String, String, String)>,
        vendored_dirs: &'a mut BTreeSet<String>,
        visited_files: &'a mut usize,
        saw_php: &'a mut bool,
    }

    fn walk(dir: &Path, rel_prefix: &str, in_vendor: bool, ctx: &mut WalkCtx<'_>) {
        if *ctx.visited_files >= MAX_WALK_FILES {
            return;
        }
        let Ok(meta) = fs::symlink_metadata(dir) else {
            return;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return;
        }
        let Ok(rd) = fs::read_dir(dir) else {
            return;
        };
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            if *ctx.visited_files >= MAX_WALK_FILES {
                break;
            }
            let name_os = entry.file_name();
            let name = name_os.to_string_lossy().into_owned();
            let name_lc = name.to_ascii_lowercase();
            let full = entry.path();
            let rel = if rel_prefix.is_empty() {
                name.clone()
            } else {
                format!("{rel_prefix}/{name}")
            };
            let Ok(em) = fs::symlink_metadata(&full) else {
                continue;
            };
            if em.file_type().is_symlink() {
                continue;
            }
            if em.file_type().is_dir() {
                if IGNORED_DIRS.contains(&name_lc.as_str()) {
                    continue;
                }
                if name_lc == "vendor" || name_lc == "third_party" || name_lc == "3rdparty" {
                    if ctx.vendored_dirs.len() < MAX_VENDORED_DIRS_STORED {
                        ctx.vendored_dirs.insert(rel.clone());
                    }
                    walk(&full, &rel, true, ctx);
                    continue;
                }
                if KNOWN_VENDORED_LIBS
                    .iter()
                    .any(|lib| name_lc == *lib || name_lc.starts_with(&format!("{lib}-")))
                {
                    if ctx.vendored_dirs.len() < MAX_VENDORED_DIRS_STORED {
                        ctx.vendored_dirs.insert(rel.clone());
                    }
                    if name_lc.contains("thinkphp") {
                        ctx.frameworks.insert("ThinkPHP".to_string());
                    }
                    if ctx.dependencies.len() < MAX_DEPENDENCIES_STORED
                        && ctx
                            .seen_deps
                            .insert(("vendored".into(), name_lc.clone(), rel.clone()))
                    {
                        let ver = probe_vendor_version(&full);
                        ctx.dependencies.push(WhiteboxDependency {
                            kind: "vendored".into(),
                            name: name.clone(),
                            path: rel.clone(),
                            version_hint: ver,
                        });
                    }
                    // Don't recurse deeply into known vendored library internals.
                    continue;
                }
                if in_vendor {
                    // Only descend 2 levels inside vendor containers to spot nested lib names.
                    if rel.matches('/').count() <= 2 {
                        walk(&full, &rel, true, ctx);
                    }
                    continue;
                }
                let child_in_vendor = in_vendor
                    || (VENDOR_CONTAINER_DIRS.contains(&name_lc.as_str()) && name_lc == "vendor");
                if name_lc == "thinkphp" {
                    ctx.frameworks.insert("ThinkPHP".to_string());
                } else if name_lc == "wp-content" || name_lc == "wp-includes" {
                    ctx.frameworks.insert("WordPress".to_string());
                }
                walk(&full, &rel, child_in_vendor, ctx);
                continue;
            }
            if !em.file_type().is_file() {
                continue;
            }
            if in_vendor {
                continue;
            }
            *ctx.visited_files += 1;
            let len = em.len();
            let rel_lc = rel.to_ascii_lowercase();

            if let Some(lang) = detect_language(&full) {
                if lang == "php" {
                    *ctx.saw_php = true;
                }
                let slot = ctx.lang_counts.entry(lang.to_string()).or_insert((0, 0));
                slot.0 += 1;
                slot.1 = slot.1.saturating_add(len);
            }

            // Config & schema detection
            if is_config_or_schema(&name_lc, &rel_lc)
                && ctx.config_files.len() < MAX_CONFIG_FILES_STORED
            {
                ctx.config_files.insert(rel.clone());
            }

            // Dependency manifests
            match name_lc.as_str() {
                "composer.json" => {
                    parse_composer_json(
                        &full,
                        &rel,
                        ctx.frameworks,
                        ctx.dependencies,
                        ctx.seen_deps,
                    );
                }
                "package.json" => {
                    parse_package_json(
                        &full,
                        &rel,
                        ctx.frameworks,
                        ctx.dependencies,
                        ctx.seen_deps,
                    );
                }
                "requirements.txt" => {
                    parse_requirements_txt(
                        &full,
                        &rel,
                        ctx.frameworks,
                        ctx.dependencies,
                        ctx.seen_deps,
                    );
                }
                "go.mod" => {
                    parse_go_mod(&full, &rel, ctx.frameworks, ctx.dependencies, ctx.seen_deps);
                }
                "composer.lock" | "package-lock.json" | "pyproject.toml" | "pom.xml"
                | "build.gradle" | "cargo.toml" => {
                    if ctx.dependencies.len() < MAX_DEPENDENCIES_STORED
                        && ctx
                            .seen_deps
                            .insert(("manifest".into(), name_lc.clone(), rel.clone()))
                    {
                        ctx.dependencies.push(WhiteboxDependency {
                            kind: "manifest".into(),
                            name: name.clone(),
                            path: rel.clone(),
                            version_hint: None,
                        });
                    }
                    if (name_lc == "pom.xml" || name_lc == "build.gradle")
                        && let Some(txt) = read_small_text(&full, MAX_MANIFEST_PARSE_BYTES)
                        && txt.contains("spring-boot")
                    {
                        ctx.frameworks.insert("Spring".to_string());
                    }
                }
                "artisan" => {
                    ctx.frameworks.insert("Laravel".to_string());
                }
                "wp-config.php" | "wp-login.php" => {
                    ctx.frameworks.insert("WordPress".to_string());
                }
                "manage.py" => {
                    ctx.frameworks.insert("Django".to_string());
                }
                "next.config.js" | "next.config.mjs" | "next.config.ts" => {
                    ctx.frameworks.insert("Next.js".to_string());
                }
                _ => {}
            }

            // Entrypoint heuristics (skip minified assets)
            if rel_lc.ends_with(".min.js") || rel_lc.ends_with(".min.css") {
                continue;
            }
            if name_lc.ends_with(".php") {
                let path_looks_entry = name_lc == "index.php"
                    || rel_lc.contains("/api/")
                    || rel_lc.starts_with("api/")
                    || rel_lc.contains("/admin/")
                    || rel_lc.starts_with("admin/")
                    || rel_lc.contains("/ajax/")
                    || rel_lc.starts_with("ajax/")
                    || rel_lc.contains("/controller")
                    || rel_lc.contains("/public/")
                    || !rel.contains('/');
                let has_superglobal = if path_looks_entry {
                    true
                } else {
                    read_small_text(&full, MAX_PHP_SNIFF_BYTES).is_some_and(|txt| {
                        txt.contains("$_GET")
                            || txt.contains("$_POST")
                            || txt.contains("$_REQUEST")
                            || txt.contains("$_FILES")
                            || txt.contains("$_COOKIE")
                            || txt.contains("php://input")
                    })
                };
                if has_superglobal {
                    ctx.entry_points.insert(rel.clone());
                    if is_biz_logic_path(&rel_lc)
                        && ctx.biz_entries.len() < MAX_BIZ_ENTRYPOINTS_STORED
                    {
                        ctx.biz_entries.insert(rel.clone());
                    }
                }
                if name_lc == "codeigniter.php" {
                    ctx.frameworks.insert("CodeIgniter".to_string());
                }
                let looks_controller = (name_lc.ends_with("controller.php")
                    || rel_lc.contains("/controllers/"))
                    && name_lc != "controller.php"
                    && name_lc != "basecontroller.php"
                    && !name_lc.contains("apidoc");
                if looks_controller
                    && let Some(txt) = read_small_text(&full, MAX_MANIFEST_PARSE_BYTES)
                    && php_file_has_handler_method(&txt)
                {
                    ctx.controllers.insert(rel.clone());
                    ctx.entry_points.insert(rel.clone());
                }
            } else if name_lc.ends_with(".vue") || name_lc.ends_with(".svelte") {
                if name_lc.ends_with(".vue") {
                    ctx.frameworks.insert("Vue".to_string());
                } else {
                    ctx.frameworks.insert("Svelte".to_string());
                }
                let vue_view_entry = name_lc == "app.vue"
                    || rel_lc.contains("/views/")
                    || rel_lc.starts_with("src/views/")
                    || rel_lc.contains("/pages/")
                    || rel_lc.starts_with("src/pages/")
                    || rel_lc.contains("/router/");
                let has_dom_sink = if vue_view_entry {
                    true
                } else {
                    read_small_text(&full, MAX_PHP_SNIFF_BYTES).is_some_and(|txt| {
                        let tlc = txt.to_ascii_lowercase();
                        tlc.contains("v-html")
                            || tlc.contains(":inner-html.prop")
                            || tlc.contains("innerhtml")
                            || tlc.contains("document.write(")
                            || tlc.contains("dangerouslysetinnerhtml")
                    })
                };
                if has_dom_sink {
                    ctx.entry_points.insert(rel.clone());
                    if is_biz_logic_path(&rel_lc)
                        && ctx.biz_entries.len() < MAX_BIZ_ENTRYPOINTS_STORED
                    {
                        ctx.biz_entries.insert(rel.clone());
                    }
                }
            } else if (name_lc.ends_with(".js")
                || name_lc.ends_with(".ts")
                || name_lc.ends_with(".tsx")
                || name_lc.ends_with(".jsx"))
                && (rel_lc.contains("/router/")
                    || rel_lc.starts_with("src/router/")
                    || name_lc == "router.js"
                    || name_lc == "router.ts"
                    || rel_lc.contains("/controllers/"))
            {
                ctx.entry_points.insert(rel.clone());
                if rel_lc.contains("/controllers/") {
                    ctx.controllers.insert(rel.clone());
                }
            }
        }
    }

    let mut ctx = WalkCtx {
        lang_counts: &mut lang_counts,
        frameworks: &mut frameworks,
        entry_points: &mut entry_points,
        controllers: &mut controllers,
        biz_entries: &mut biz_entries,
        config_files: &mut config_files,
        dependencies: &mut dependencies,
        seen_deps: &mut seen_deps,
        vendored_dirs: &mut vendored_dirs,
        visited_files: &mut visited_files,
        saw_php: &mut saw_php,
    };
    walk(canon_root, "", false, &mut ctx);

    if saw_php
        && !frameworks.iter().any(|f| {
            matches!(
                f.as_str(),
                "Laravel" | "ThinkPHP" | "WordPress" | "CodeIgniter" | "Symfony"
            )
        })
    {
        frameworks.insert("PlainPHP".to_string());
    }

    // Merge route-annotated symbols and sinks from `CachedCodeGraph`.
    let mut cluster_map: BTreeMap<(SinkClass, String), (usize, usize, Vec<String>)> =
        BTreeMap::new();
    let mut high_risk_sink_files: BTreeSet<String> = BTreeSet::new();
    let mut sink_files_by_class_set: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for sym in &graph.symbols {
        let rel = normalize_rel(&sym.file_path);
        if rel.is_empty() || is_excluded_vendor_path(&rel) {
            continue;
        }
        if sym.route_path.is_some() {
            entry_points.insert(rel.clone());
            if is_biz_logic_path(&rel.to_ascii_lowercase())
                && biz_entries.len() < MAX_BIZ_ENTRYPOINTS_STORED
            {
                biz_entries.insert(rel.clone());
            }
        }
        let top_dir = top_level_dir(&rel);
        for sink in &sym.sinks {
            if rel.to_ascii_lowercase().ends_with(".vue")
                || rel.to_ascii_lowercase().ends_with(".svelte")
            {
                entry_points.insert(rel.clone());
            }
            let key = (sink.class, top_dir.clone());
            let slot = cluster_map.entry(key).or_insert((0, 0, Vec::new()));
            slot.0 += 1;
            if !sink.sanitized_nearby {
                slot.1 += 1;
                if high_risk_sink_files.len() < MAX_HIGH_RISK_SINK_FILES_STORED {
                    high_risk_sink_files.insert(rel.clone());
                }
                let loc = format!("{rel}:{} ({})", sink.line, sink.callee_atom);
                if slot.2.len() < 6 && !slot.2.contains(&loc) {
                    slot.2.push(loc);
                }
            }
            sink_files_by_class_set
                .entry(sink.class.as_str().to_string())
                .or_default()
                .insert(rel.clone());
        }
    }

    let mut sink_clusters: Vec<WhiteboxSinkCluster> = cluster_map
        .into_iter()
        .map(
            |((sink_class, top_dir), (count, unsanitized_count, sample_locations))| {
                WhiteboxSinkCluster {
                    sink_class,
                    top_dir,
                    count,
                    unsanitized_count,
                    sample_locations,
                }
            },
        )
        .collect();
    sink_clusters.sort_by(|a, b| {
        b.unsanitized_count
            .cmp(&a.unsanitized_count)
            .then_with(|| b.count.cmp(&a.count))
            .then_with(|| a.top_dir.cmp(&b.top_dir))
    });
    sink_clusters.truncate(MAX_SINK_CLUSTERS_STORED);

    let guard_anomalies = extract_guard_anomalies(graph);

    let mut languages: Vec<WhiteboxLanguageStat> = lang_counts
        .into_iter()
        .map(|(language, (files, bytes))| WhiteboxLanguageStat {
            language,
            files,
            bytes,
        })
        .collect();
    languages.sort_by(|a, b| {
        b.files
            .cmp(&a.files)
            .then_with(|| a.language.cmp(&b.language))
    });

    let entry_points_total = entry_points.len();
    let entry_points_vec: Vec<String> = entry_points
        .into_iter()
        .take(MAX_ENTRYPOINTS_STORED)
        .collect();
    let controllers_total = controllers.len();
    let controllers_vec: Vec<String> = controllers
        .into_iter()
        .take(MAX_CONTROLLERS_STORED)
        .collect();
    let sink_files_by_class = sink_files_by_class_set
        .into_iter()
        .map(|(k, v)| {
            (
                k,
                v.into_iter()
                    .take(MAX_HIGH_RISK_SINK_FILES_STORED)
                    .collect(),
            )
        })
        .collect();

    Ok(WhiteboxRepoProfile {
        schema_version: WHITEBOX_PROFILE_SCHEMA_VERSION,
        repo_target_id: format!("repo:{repo_id}"),
        repo_id: repo_id.to_string(),
        manifest_digest: graph.manifest_digest.clone(),
        indexed_files: graph.files_indexed.max(visited_files),
        languages,
        frameworks: frameworks.into_iter().collect(),
        entry_points_total,
        entry_points: entry_points_vec,
        controllers_total,
        controllers: controllers_vec,
        business_logic_entry_points: biz_entries.into_iter().collect(),
        config_and_schema_files: config_files.into_iter().collect(),
        dependencies,
        vendored_dirs: vendored_dirs.into_iter().collect(),
        sink_clusters,
        guard_anomalies,
        high_risk_sink_files: high_risk_sink_files.into_iter().collect(),
        sink_files_by_class,
    })
}

fn extract_guard_anomalies(graph: &CachedCodeGraph) -> Vec<WhiteboxGuardAnomaly> {
    let mut by_family: BTreeMap<String, Vec<&CodeSymbolNode>> = BTreeMap::new();
    let mut controller_dirs: BTreeMap<String, BTreeMap<String, (u32, BTreeSet<String>)>> =
        BTreeMap::new();
    let mut file_guards_all: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for node in &graph.symbols {
        if is_excluded_vendor_path(&node.file_path) {
            continue;
        }
        file_guards_all
            .entry(node.file_path.clone())
            .or_default()
            .extend(node.guards.iter().cloned());

        let file_lc = node.file_path.to_ascii_lowercase();
        let is_controller_file = (file_lc.contains("/controllers/")
            || file_lc.ends_with("controller.php"))
            && !file_lc.ends_with("/controller.php")
            && !file_lc.ends_with("/basecontroller.php")
            && !file_lc.contains("apidoc");
        if is_controller_file
            && (file_lc.contains("/backend/")
                || file_lc.contains("/admin/")
                || file_lc.contains("/controllers/"))
        {
            let dir_key = node
                .file_path
                .rsplit_once('/')
                .map(|(d, _)| d.to_string())
                .unwrap_or_else(|| ".".to_string());
            let entry = controller_dirs
                .entry(dir_key)
                .or_default()
                .entry(node.file_path.clone())
                .or_insert((node.start_line, BTreeSet::new()));
            entry.0 = entry.0.min(node.start_line);
            entry.1.extend(node.guards.iter().cloned());
        }

        let Some(ref rpath) = node.route_path else {
            continue;
        };
        let prefix = rpath
            .split('/')
            .filter(|s| !s.is_empty())
            .take(2)
            .collect::<Vec<_>>()
            .join("/");
        by_family
            .entry(format!("{}::/{prefix}", node.file_path))
            .or_default()
            .push(node);
    }

    let mut out = Vec::new();
    let mut seen_outliers: BTreeSet<(String, String)> = BTreeSet::new();

    for (family, handlers) in by_family {
        if handlers.len() < 2 {
            continue;
        }
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        for h in &handlers {
            for g in &h.guards {
                *counts.entry(g.as_str()).or_insert(0) += 1;
            }
        }
        for (guard, count) in counts {
            if count >= 2 && count < handlers.len() && count * 2 >= handlers.len() {
                for outlier in handlers.iter().filter(|h| !h.guards.contains(guard)) {
                    if out.len() >= MAX_GUARD_ANOMALIES_STORED {
                        return out;
                    }
                    let loc = format!("{}:{}", outlier.file_path, outlier.start_line);
                    if seen_outliers.insert((loc.clone(), guard.to_string())) {
                        out.push(WhiteboxGuardAnomaly {
                            route_family: family.clone(),
                            missing_guard: guard.to_string(),
                            outlier_location: loc,
                            peer_enforced_ratio: format!("{count}/{}", handlers.len()),
                        });
                    }
                }
            }
        }
    }

    // `v4.6.8`: Sibling Backend/Admin controller guard parity (>= 30% peer enforcement).
    for (dir_key, files) in controller_dirs {
        if files.len() < 3 {
            continue;
        }
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        for (_, guards) in files.values() {
            for g in guards {
                if g == "rbac_role_guard" || g == "auth_guard" {
                    *counts.entry(g.as_str()).or_insert(0) += 1;
                }
            }
        }
        for (guard, count) in counts {
            if count >= 2 && count < files.len() && count * 10 >= files.len() * 3 {
                for (fpath, (start_ln, guards)) in &files {
                    if guards.contains(guard) {
                        continue;
                    }
                    if out.len() >= MAX_GUARD_ANOMALIES_STORED {
                        return out;
                    }
                    let loc = format!("{fpath}:{start_ln}");
                    if seen_outliers.insert((loc.clone(), guard.to_string())) {
                        out.push(WhiteboxGuardAnomaly {
                            route_family: format!("{dir_key}/*"),
                            missing_guard: guard.to_string(),
                            outlier_location: loc,
                            peer_enforced_ratio: format!("{count}/{}", files.len()),
                        });
                    }
                }
            }
        }
    }

    // `v4.6.8`: Unscoped ORM write heuristic (`find` + `update`/`delete`/`save` without tenant/RBAC guard).
    let mut unscoped_added = 0usize;
    for node in &graph.symbols {
        if out.len() >= MAX_GUARD_ANOMALIES_STORED || unscoped_added >= 6 {
            break;
        }
        let file_lc = node.file_path.to_ascii_lowercase();
        if !(file_lc.contains("/controllers/") || file_lc.ends_with("controller.php"))
            || is_excluded_vendor_path(&node.file_path)
        {
            continue;
        }
        let has_lookup = node.callees.contains("find")
            || node.callees.contains("findOrFail")
            || node.callees.contains("first");
        let has_mutation = node.callees.contains("update")
            || node.callees.contains("delete")
            || node.callees.contains("destroy")
            || node.callees.contains("save");
        if !has_lookup || !has_mutation {
            continue;
        }
        let fg = file_guards_all.get(&node.file_path);
        let has_tenant = node.guards.contains("tenant_org_scope")
            || fg.is_some_and(|s| s.contains("tenant_org_scope"));
        let has_rbac = node.guards.contains("rbac_role_guard")
            || fg.is_some_and(|s| s.contains("rbac_role_guard"));
        if !has_tenant && !has_rbac {
            let loc = format!("{}:{}", node.file_path, node.start_line);
            if seen_outliers.insert((loc.clone(), "unscoped_orm_write".to_string())) {
                out.push(WhiteboxGuardAnomaly {
                    route_family: format!("{}::{}", node.file_path, node.name),
                    missing_guard: "tenant_org_scope/rbac_role_guard (unscoped ORM write)".into(),
                    outlier_location: loc,
                    peer_enforced_ratio: "heuristic".into(),
                });
                unscoped_added += 1;
            }
        }
    }

    out
}

fn parse_composer_json(
    path: &Path,
    rel: &str,
    frameworks: &mut BTreeSet<String>,
    deps: &mut Vec<WhiteboxDependency>,
    seen: &mut BTreeSet<(String, String, String)>,
) {
    let Some(txt) = read_small_text(path, MAX_MANIFEST_PARSE_BYTES) else {
        return;
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&txt) else {
        return;
    };
    if let Some(req) = val.get("require").and_then(serde_json::Value::as_object) {
        for (name, ver) in req {
            let nl = name.to_ascii_lowercase();
            if nl.starts_with("laravel/") {
                frameworks.insert("Laravel".into());
            } else if nl.starts_with("topthink/") {
                frameworks.insert("ThinkPHP".into());
            } else if nl.starts_with("symfony/") {
                frameworks.insert("Symfony".into());
            }
            if deps.len() < MAX_DEPENDENCIES_STORED
                && seen.insert(("composer".into(), name.clone(), rel.to_string()))
            {
                deps.push(WhiteboxDependency {
                    kind: "composer".into(),
                    name: name.clone(),
                    path: rel.to_string(),
                    version_hint: ver.as_str().map(ToOwned::to_owned),
                });
            }
        }
    }
}

fn parse_package_json(
    path: &Path,
    rel: &str,
    frameworks: &mut BTreeSet<String>,
    deps: &mut Vec<WhiteboxDependency>,
    seen: &mut BTreeSet<(String, String, String)>,
) {
    let Some(txt) = read_small_text(path, MAX_MANIFEST_PARSE_BYTES) else {
        return;
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&txt) else {
        return;
    };
    for section in ["dependencies", "devDependencies"] {
        if let Some(obj) = val.get(section).and_then(serde_json::Value::as_object) {
            for (name, ver) in obj {
                match name.as_str() {
                    "express" => {
                        frameworks.insert("Express".into());
                    }
                    "next" => {
                        frameworks.insert("Next.js".into());
                    }
                    "koa" => {
                        frameworks.insert("Koa".into());
                    }
                    "fastify" => {
                        frameworks.insert("Fastify".into());
                    }
                    "vue" | "@vue/cli-service" => {
                        frameworks.insert("Vue".into());
                    }
                    "nuxt" => {
                        frameworks.insert("Nuxt".into());
                    }
                    "react" => {
                        frameworks.insert("React".into());
                    }
                    "svelte" => {
                        frameworks.insert("Svelte".into());
                    }
                    _ => {}
                }
                if section == "dependencies"
                    && deps.len() < MAX_DEPENDENCIES_STORED
                    && seen.insert(("npm".into(), name.clone(), rel.to_string()))
                {
                    deps.push(WhiteboxDependency {
                        kind: "npm".into(),
                        name: name.clone(),
                        path: rel.to_string(),
                        version_hint: ver.as_str().map(ToOwned::to_owned),
                    });
                }
            }
        }
    }
}

fn parse_requirements_txt(
    path: &Path,
    rel: &str,
    frameworks: &mut BTreeSet<String>,
    deps: &mut Vec<WhiteboxDependency>,
    seen: &mut BTreeSet<(String, String, String)>,
) {
    let Some(txt) = read_small_text(path, MAX_MANIFEST_PARSE_BYTES) else {
        return;
    };
    for line in txt.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        if trimmed.is_empty() || trimmed.starts_with('-') {
            continue;
        }
        let (name, ver) = trimmed
            .split_once("==")
            .or_else(|| trimmed.split_once(">="))
            .map(|(n, v)| (n.trim(), Some(v.trim().to_string())))
            .unwrap_or((trimmed, None));
        let nl = name.to_ascii_lowercase();
        if nl == "django" {
            frameworks.insert("Django".into());
        } else if nl == "fastapi" {
            frameworks.insert("FastAPI".into());
        } else if nl == "flask" {
            frameworks.insert("Flask".into());
        }
        if deps.len() < MAX_DEPENDENCIES_STORED
            && seen.insert(("pip".into(), name.to_string(), rel.to_string()))
        {
            deps.push(WhiteboxDependency {
                kind: "pip".into(),
                name: name.to_string(),
                path: rel.to_string(),
                version_hint: ver,
            });
        }
    }
}

fn parse_go_mod(
    path: &Path,
    rel: &str,
    frameworks: &mut BTreeSet<String>,
    deps: &mut Vec<WhiteboxDependency>,
    seen: &mut BTreeSet<(String, String, String)>,
) {
    let Some(txt) = read_small_text(path, MAX_MANIFEST_PARSE_BYTES) else {
        return;
    };
    if txt.contains("github.com/gin-gonic/gin") {
        frameworks.insert("Go-Gin".into());
    } else if txt.contains("github.com/labstack/echo") {
        frameworks.insert("Go-Echo".into());
    } else {
        frameworks.insert("Go".into());
    }
    for line in txt.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with("//") || t.starts_with("module ") || t.starts_with("go ") {
            continue;
        }
        let t = t.strip_prefix("require ").unwrap_or(t).trim();
        let mut parts = t.split_whitespace();
        if let (Some(name), Some(ver)) = (parts.next(), parts.next())
            && name.contains('.')
            && deps.len() < MAX_DEPENDENCIES_STORED
            && seen.insert(("go".into(), name.to_string(), rel.to_string()))
        {
            deps.push(WhiteboxDependency {
                kind: "go".into(),
                name: name.to_string(),
                path: rel.to_string(),
                version_hint: Some(ver.to_string()),
            });
        }
    }
}

fn probe_vendor_version(dir: &Path) -> Option<String> {
    for candidate in ["VERSION", "version.txt", "composer.json", "package.json"] {
        let p = dir.join(candidate);
        let Some(txt) = read_small_text(&p, 4096) else {
            continue;
        };
        if candidate.ends_with(".json") {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&txt)
                && let Some(ver) = v.get("version").and_then(serde_json::Value::as_str)
                && !ver.trim().is_empty()
            {
                return Some(ver.trim().chars().take(48).collect());
            }
        } else if let Some(first) = txt.lines().map(str::trim).find(|l| !l.is_empty()) {
            return Some(first.chars().take(48).collect());
        }
    }
    None
}

fn read_small_text(path: &Path, max_bytes: u64) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    let mut f = open_nofollow_read(path).ok()?;
    let mut buf = Vec::new();
    f.by_ref().take(max_bytes).read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

fn is_config_or_schema(name_lc: &str, rel_lc: &str) -> bool {
    name_lc.starts_with(".env")
        || name_lc == ".htaccess"
        || name_lc.starts_with("docker-compose")
        || name_lc == "dockerfile"
        || name_lc.starts_with("nginx")
        || name_lc.ends_with(".sql")
        || name_lc.starts_with("config.")
        || name_lc == "settings.php"
        || name_lc == "settings.py"
        || name_lc == "database.php"
        || name_lc == "php.ini"
        || name_lc == "web.config"
        || name_lc == "application.yml"
        || name_lc == "application.yaml"
        || name_lc == "application.properties"
        || (rel_lc.contains("/config/")
            && (name_lc.ends_with(".php")
                || name_lc.ends_with(".json")
                || name_lc.ends_with(".yml")))
}

fn is_biz_logic_path(rel_lc: &str) -> bool {
    BIZ_LOGIC_KEYWORDS.iter().any(|kw| rel_lc.contains(kw))
}

fn is_shared_core_file(rel: &str) -> bool {
    let lc = rel.to_ascii_lowercase();
    lc.contains("config")
        || lc.contains("auth")
        || lc.contains("common")
        || lc.contains("bootstrap")
        || lc.contains("init.php")
        || lc.contains("db.")
        || lc.contains("database")
        || lc.contains("session")
        || lc.contains("middleware")
        || lc.ends_with(".sql")
}

fn is_excluded_vendor_path(rel: &str) -> bool {
    let lc = rel.to_ascii_lowercase();
    lc.starts_with("vendor/")
        || lc.contains("/vendor/")
        || lc.starts_with("node_modules/")
        || lc.contains("/node_modules/")
        || lc.starts_with("third_party/")
        || lc.contains("/third_party/")
        || lc.ends_with(".min.js")
        || lc.ends_with(".min.css")
}

fn top_level_dir(rel: &str) -> String {
    rel.split_once('/')
        .map(|(head, _)| head.to_string())
        .unwrap_or_else(|| ".".to_string())
}

fn php_file_has_handler_method(txt: &str) -> bool {
    for raw_line in txt.lines() {
        let trimmed = raw_line.trim();
        if trimmed.starts_with("//") || trimmed.starts_with('#') || trimmed.starts_with('*') {
            continue;
        }
        let lc = trimmed.to_ascii_lowercase();
        if let Some(after) = lc.strip_prefix("public function ")
            && !after.trim_start().starts_with("__construct")
        {
            return true;
        }
        if let Some(after) = lc.strip_prefix("public static function ")
            && !after.trim_start().starts_with("__construct")
        {
            return true;
        }
    }
    false
}

fn extract_repo_rel_from_ref(raw: &str) -> Option<(String, String)> {
    let trimmed = raw.trim();
    let idx = trimmed.find("repo:")?;
    let after = &trimmed[idx + 5..];
    let token = after.split_whitespace().next()?;
    let (rid, rest) = token.split_once('/')?;
    let rel_raw = rest.split(':').next().unwrap_or(rest);
    let rid = rid.trim();
    let rel = normalize_rel(rel_raw.trim_end_matches([',', ';', ')', ']']));
    if rid.is_empty() || rel.is_empty() {
        None
    } else {
        Some((rid.to_string(), rel))
    }
}

fn normalize_rel(raw: &str) -> String {
    raw.trim()
        .replace('\\', "/")
        .trim_start_matches("./")
        .trim_start_matches('/')
        .to_string()
}

fn sanitize_cache_key(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn severity_label(sev: SeverityCandidate) -> &'static str {
    match sev {
        SeverityCandidate::Critical => "critical",
        SeverityCandidate::High => "high",
        SeverityCandidate::Medium => "medium",
        SeverityCandidate::Low => "low",
        SeverityCandidate::Info => "info",
    }
}

fn read_cached_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Option<T> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    let mut f = open_nofollow_read(path).ok()?;
    let mut buf = Vec::new();
    f.by_ref()
        .take(MAX_CACHE_READ_BYTES)
        .read_to_end(&mut buf)
        .ok()?;
    serde_json::from_slice(&buf).ok()
}

fn write_json_atomic<T: Serialize>(path: &Path, val: &T) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Ok(());
    }
    let bytes = serde_json::to_vec_pretty(val).map_err(std::io::Error::other)?;
    let tmp = path.with_extension(format!("json.tmp.{}", uuid::Uuid::new_v4().simple()));
    fs::write(&tmp, bytes)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

fn clip_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}\n...[truncated]", &s[..end])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ApprovalHub;
    use holmes_kernel::{BoundaryPolicy, CaseStore};
    use tokio::sync::broadcast;

    #[test]
    fn whitebox_seed_profiles_synthetic_php_repo_and_tracks_coverage() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("sample-php");
        fs::create_dir_all(repo.join("api")).unwrap();
        fs::create_dir_all(repo.join("lib")).unwrap();
        fs::create_dir_all(repo.join("vendor/phpmailer")).unwrap();
        fs::write(
            repo.join("index.php"),
            "<?php require 'lib/db.class.php'; echo $_GET['id']; ?>\n",
        )
        .unwrap();
        fs::write(
            repo.join("api/voucher_redeem.php"),
            "<?php function redeem($pdo) { $id = $_POST['id']; return $pdo->query('SELECT * FROM v WHERE id=' . $id); } ?>\n",
        )
        .unwrap();
        fs::write(
            repo.join("lib/db.class.php"),
            "<?php function run_q($conn, $q) { return mysqli_query($conn, $q); } ?>\n",
        )
        .unwrap();
        fs::write(repo.join("schema.sql"), "CREATE TABLE v (id INT);\n").unwrap();
        fs::write(repo.join(".env.example"), "APP_ENV=local\n").unwrap();
        fs::write(repo.join("vendor/phpmailer/VERSION"), "5.2.17\n").unwrap();
        fs::write(
            repo.join("vendor/phpmailer/class.phpmailer.php"),
            "<?php eval($_GET['x']); ?>\n",
        )
        .unwrap();

        let case_dir = tmp.path().join("case-wb");
        let store = CaseStore::new(&case_dir);
        let state = store
            .open_case(
                "case-wb",
                "Audit sample PHP repository",
                vec![TargetSpec::RepoPath {
                    id: "sample-php".into(),
                    path: repo.to_string_lossy().into_owned(),
                    commit: None,
                    bound_web_origin: None,
                }],
                BoundaryPolicy::authorized_assessment_default(),
            )
            .unwrap();
        assert!(state.is_pure_whitebox());

        let (tx, _rx) = broadcast::channel(16);
        let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
        let profile = broker
            .build_or_load_whitebox_profile(&state, "sample-php")
            .unwrap();
        assert!(profile.frameworks.contains(&"PlainPHP".to_string()));
        assert!(profile.entry_points.iter().any(|e| e == "index.php"));
        assert!(
            profile
                .business_logic_entry_points
                .iter()
                .any(|e| e == "api/voucher_redeem.php")
        );
        assert!(
            profile
                .config_and_schema_files
                .iter()
                .any(|e| e == "schema.sql")
        );
        assert!(
            profile
                .config_and_schema_files
                .iter()
                .any(|e| e == ".env.example")
        );
        assert!(
            profile
                .dependencies
                .iter()
                .any(|d| d.name.eq_ignore_ascii_case("phpmailer")
                    && d.version_hint.as_deref() == Some("5.2.17"))
        );
        // Vendored sink files must not pollute business sink clusters.
        assert!(
            !profile
                .high_risk_sink_files
                .iter()
                .any(|f| f.starts_with("vendor/"))
        );

        // Reading via authorized absolute disk path succeeds and increments coverage.
        let abs_index = repo.join("index.php");
        let content = broker
            .fs_read(&abs_index.to_string_lossy(), Some(1), Some(1))
            .unwrap();
        assert!(content.contains("db.class.php"));
        assert_eq!(broker.whitebox_inspected_file_count(), 1);

        broker.flush_whitebox_coverage();
        let cov = broker.compute_whitebox_coverage(&state);
        assert_eq!(cov.inspected_files, 1);
        assert_eq!(cov.entry_points_inspected, 1);
        assert!(case_dir.join("index/whitebox_coverage.json").is_file());

        // Reloading a new RuntimeBroker restores persisted read counts.
        let (tx2, _rx2) = broadcast::channel(16);
        let broker2 = RuntimeBroker::new(store, ApprovalHub::new(), tx2).unwrap();
        assert_eq!(broker2.whitebox_inspected_file_count(), 1);
    }

    #[tokio::test]
    async fn tier1_static_code_proof_self_echo_artifact_and_symlink_escape() {
        use holmes_kernel::{ActorRole, Finding, FindingClass, FindingGranularity, FindingStatus};

        let tmp = tempfile::tempdir().unwrap();
        let outside = tmp.path().join("outside.txt");
        fs::write(&outside, "SECRET_OUTSIDE\n").unwrap();
        let repo = tmp.path().join("r");
        fs::create_dir_all(&repo).unwrap();
        fs::write(repo.join("a.php"), "<?php echo $_GET['x']; ?>\n").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, repo.join("link.txt")).unwrap();

        let store = CaseStore::new(tmp.path().join("case-t1"));
        let mut pol = BoundaryPolicy::authorized_assessment_default();
        pol.ignore_risk_approvals = true;
        store
            .open_case(
                "case-t1",
                "t1",
                vec![TargetSpec::RepoPath {
                    id: "r".into(),
                    path: repo.to_string_lossy().into_owned(),
                    commit: None,
                    bound_web_origin: None,
                }],
                pol,
            )
            .unwrap();
        let (tx, _rx) = broadcast::channel(16);
        let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();

        // Symlink inside repo accessed via absolute path is rejected, as is outside absolute path.
        #[cfg(unix)]
        assert!(
            broker
                .fs_read(&repo.join("link.txt").to_string_lossy(), None, None)
                .is_err()
        );
        assert!(
            broker
                .fs_read(&outside.to_string_lossy(), None, None)
                .is_err()
        );

        // Self-echoing harness_command is rejected at Tier-1.
        let make_finding =
            |id: &str, harness: Option<String>, expect_out: Option<String>| Finding {
                id: id.into(),
                title: id.into(),
                class: FindingClass::CrossSiteScripting,
                severity_candidate: SeverityCandidate::High,
                cwe: None,
                target: "repo:r".into(),
                summary: "s".into(),
                impact: "i".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: BTreeSet::new(),
                artifact_hashes: BTreeSet::new(),
                verification: VerificationSpec::StaticCodeProof {
                    repo_target_id: "r".into(),
                    commit: None,
                    file_path: "a.php".into(),
                    start_line: 1,
                    end_line: 1,
                    dataflow_summary: "GET x -> echo".into(),
                    harness_command: harness,
                    expect_harness_stdout_contains: expect_out,
                    trace_spans: Vec::new(),
                    preconditions: Vec::new(),
                },
                status: FindingStatus::Candidate,
                proposed_by: "w-1".into(),
                proposed_at_revision: 0,
                verifications: Vec::new(),
                signoff: None,
                granularity: FindingGranularity::EndpointLogic,
                root_cause_key: None,
                appends_to: None,
                instances: Vec::new(),
                base_severity_candidate: Some(SeverityCandidate::High),
                claim_kind: None,
                attempt_id: None,
                claim: None,
            };

        store
            .propose_finding(
                ActorRole::Worker,
                "w-1",
                make_finding(
                    "f-echo",
                    Some("echo FAKE_OK".into()),
                    Some("FAKE_OK".into()),
                ),
            )
            .unwrap();
        let rec_echo = broker
            .run_verification("v-1", None, "f-echo")
            .await
            .unwrap();
        assert_eq!(rec_echo.outcome, VerificationOutcome::Falsified);
        assert!(rec_echo.summary.contains("self-echoing"));

        // Valid harness with expect_harness_stdout_contains mints code-slice+json & DynamicReproduced.
        store
            .propose_finding(
                ActorRole::Worker,
                "w-1",
                make_finding(
                    "f-ok",
                    Some(format!("cat {}", repo.join("a.php").display())),
                    Some("$_GET".into()),
                ),
            )
            .unwrap();
        let rec_ok = broker.run_verification("v-1", None, "f-ok").await.unwrap();
        assert_eq!(rec_ok.outcome, VerificationOutcome::Verified);
        assert_eq!(
            rec_ok.assurance_level,
            Some(VerificationAssurance::DynamicReproduced)
        );
        let st = store.read_arc().unwrap();
        assert!(rec_ok.artifact_hashes.iter().any(|h| {
            st.artifacts
                .get(h)
                .is_some_and(|m| m.media_type == "application/vnd.holmes.code-slice+json")
        }));
    }
}
