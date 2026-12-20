//! Independent Asset Discovery subsystem: inventory records, discovery runs, and a
//! Program-scoped file store.
//!
//! This module is deliberately **decoupled from CaseState / GraphReactor / Truth Gate**:
//! - [`AssetInventory`] is the authoritative record of assets discovered for an `AssetProgram`.
//!   It is NOT Case Scope; only an operator-approved asset may be projected into
//!   `AssetProgram.targets` via [`target_spec_for_approved_asset`].
//! - [`DiscoveryRun`] is a bounded, resumable discovery task executed by a dedicated
//!   Discovery Agent (or deterministic source-only runner). It never uses testing Intents,
//!   Attempts, E0-E8 or verification receipts.
//! - [`DiscoveryStore`] persists inventory and run snapshots under
//!   `<programs_root>/<program_id>/discovery/{inventory.json,runs/<run_id>.json}`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fs2::FileExt;
use serde::{Deserialize, Serialize};

use crate::model::{AssetConfidence, TargetSpec};
use crate::{Error, MAX_TEXT_BYTES, Result, ensure, unix_millis, valid_hash, valid_id};

static DISCOVERY_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Hard cap on distinct inventory records kept per AssetProgram.
pub const MAX_DISCOVERY_ASSETS: usize = 5_000;
/// Soft cap on dead leads (unresolved/offline unapproved records) so dead NXDOMAINs cannot
/// crowd out live or verified assets.
pub const MAX_DISCOVERY_DEAD_LEADS: usize = MAX_DISCOVERY_ASSETS * 30 / 100;
/// Hard cap on the number of discovered asset sources merged into one record.
pub const MAX_ASSET_SOURCES: usize = 32;
/// Hard cap on the number of attribution evidence items merged into one record.
pub const MAX_ATTRIBUTION_EVIDENCE: usize = 32;
/// Hard cap on representative TLS SAN entries stored inline on one AssetRecord.
pub const MAX_ASSET_TLS_SANS: usize = 16;
/// Hard cap on representative discovered API/web endpoints stored inline on one AssetRecord.
pub const MAX_ASSET_DISCOVERED_ENDPOINTS: usize = 64;
/// Hard cap on operator review history entries retained per AssetRecord.
pub const MAX_ASSET_REVIEW_HISTORY: usize = 32;
/// Hard cap on tool log entries kept on a DiscoveryRun.
pub const MAX_DISCOVERY_TOOL_LOG: usize = 64;
/// Hard cap on stored discovery runs returned by listing.
pub const MAX_DISCOVERY_RUNS_LISTED: usize = 100;
/// Hard cap on recurring discovery schedules per AssetProgram.
pub const MAX_DISCOVERY_SCHEDULES: usize = 16;

const DEFAULT_MAX_TOOL_CALLS: u32 = 40;
const DEFAULT_MAX_AGENT_STEPS: u32 = 20;
const DEFAULT_MAX_SUBDOMAINS_PER_RUN: u32 = 500;
const DEFAULT_MAX_ASSETS_PER_RUN: u32 = 2_000;
const DEFAULT_HTTP_PROBE_TIMEOUT_MS: u64 = 6_000;
const DEFAULT_SOURCE_TIMEOUT_MS: u64 = 15_000;
const DEFAULT_AUTO_SCAN_MAX_ASSETS: u32 = 10;
const DEFAULT_MAX_REVIEW_PASSES: u32 = 3;
const DEFAULT_MAX_PIPELINE_JOBS: u32 = 4;
const DEFAULT_LOCAL_RATE_LIMIT_QPS: u32 = 50;
const DEFAULT_MAX_CONSECUTIVE_FAILURES: u32 = 3;

fn default_true() -> bool {
    true
}

fn default_auto_scan_max_assets() -> u32 {
    DEFAULT_AUTO_SCAN_MAX_ASSETS
}

fn default_max_review_passes() -> u32 {
    DEFAULT_MAX_REVIEW_PASSES
}

fn default_max_pipeline_jobs() -> u32 {
    DEFAULT_MAX_PIPELINE_JOBS
}

fn default_local_rate_limit_qps() -> u32 {
    DEFAULT_LOCAL_RATE_LIMIT_QPS
}

fn default_max_consecutive_failures() -> u32 {
    DEFAULT_MAX_CONSECUTIVE_FAILURES
}

/// DNS brute-force wordlist tier for local managed toolchain execution.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WordlistTier {
    Off,
    #[default]
    Quick,
    Standard,
    Deep,
}

impl WordlistTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Quick => "quick",
            Self::Standard => "standard",
            Self::Deep => "deep",
        }
    }
}

/// Execution profile for one discovery run.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DiscoveryRunProfile {
    #[default]
    Full,
    Incremental,
    ReprobeExisting,
}

/// Controls whether LLM commander turns are invoked on a run.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DiscoveryAiMode {
    /// Run 0-token pipeline first; invoke LLM commander only when high-signal deltas appear.
    #[default]
    AiOnDelta,
    /// Always invoke LLM commander (interactive / exploratory runs).
    AlwaysAi,
    /// Pure deterministic 0-token pipeline + sync; never invokes an LLM provider.
    PipelineOnly,
}

/// Overlap handling policy when a scheduled discovery run triggers while another run is active.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OverlapPolicy {
    #[default]
    SkipIfRunning,
    QueueNext,
    CancelPrevious,
}

/// Review triage flag maintained across multi-pass runs and operator reviews.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ReviewFlag {
    NewInLatestRun,
    ChangedSinceReview,
    StaleOffline,
    Reviewed,
}

impl ReviewFlag {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NewInLatestRun => "new_in_latest_run",
            Self::ChangedSinceReview => "changed_since_review",
            Self::StaleOffline => "stale_offline",
            Self::Reviewed => "reviewed",
        }
    }
}

/// Immutable audit entry recording each operator review decision on an asset.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AssetReviewEvent {
    pub timestamp_ms: u64,
    pub actor: String,
    pub action: String,
    pub from_lifecycle: AssetLifecycle,
    pub to_lifecycle: AssetLifecycle,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default)]
    pub evidence_count: usize,
}

/// Stage-level progress record persisted on a `DiscoveryRun` for 0-token pipeline execution.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PipelineStageStatus {
    pub stage: String,
    pub tool: String,
    pub status: String,
    pub count: usize,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
    pub updated_at_ms: u64,
}

/// Corroborated cross-domain root candidate surfaced by TLS SAN / CNAME inspection and persisted
/// on `DiscoveryRun` so operators can promote newly discovered sibling domains into Program Seeds.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoveryCrossDomainLead {
    pub root_domain: String,
    pub evidence_kind: String,
    pub detail: String,
    pub corroborated_by_seed: bool,
}

/// Business / architectural attack-surface cluster produced by the Red-Team AI Asset Curator.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TriageSurfaceCluster {
    pub id: String,
    pub name: String,
    /// e.g. `"control_plane" | "ai_api_gateway" | "developer_portal" | "non_prod_shadow" | "cloud_storage" | "internal_vpc" | "third_party_noise" | "infra"`
    pub role: String,
    /// `"critical" | "high" | "medium" | "low" | "info"`
    pub risk_tier: String,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub asset_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sample_hosts: Vec<String>,
}

/// Actionable Red-Team PT Campaign recommendation with grounded asset IDs and ready-to-launch objective.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TriageCampaignRecommendation {
    pub id: String,
    /// `"P0" | "P1" | "P2"`
    pub priority: String,
    pub title: String,
    pub rationale: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attack_vectors: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub asset_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub asset_values: Vec<String>,
    pub suggested_objective: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub preconditions: Vec<String>,
}

/// Red-team soft-underbelly pairing: production portal/API paired with its staging/test/PPE twin.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TriageShadowEnvPair {
    pub non_prod_asset_id: String,
    pub non_prod_host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prod_asset_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prod_host: Option<String>,
    pub rationale: String,
}

/// Explicit boundary hygiene item: third-party tenant noise, internal VPC SSRF watchlist, or wildcard bucket clutter.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TriageNoiseExclusion {
    /// `"third_party_tenant" | "internal_vpc_ssrf_wordlist" | "wildcard_or_private_bucket" | "dead_infra"`
    pub category: String,
    pub label: String,
    pub reason: String,
    /// `"reject" | "mark_reviewed" | "keep_as_ssrf_intel"`
    pub recommended_action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_domain: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub asset_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sample_hosts: Vec<String>,
}

/// Recommended cross-domain root expansion surfaced during red-team curation.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TriageExpansionLead {
    pub root_domain: String,
    pub reason: String,
    pub evidence: String,
    /// `"high" | "medium" | "low"`
    pub confidence: String,
}

/// Persisted Red-Team AI Asset Curation & Campaign Recommendation Report (`discovery/triage_report.json`).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoveryTriageReport {
    pub id: String,
    pub program_id: String,
    pub generated_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_run_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default)]
    pub input_tokens: u64,
    #[serde(default)]
    pub output_tokens: u64,
    #[serde(default)]
    pub total_assets_analyzed: usize,
    #[serde(default)]
    pub alive_assets_analyzed: usize,
    pub executive_brief: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub surface_clusters: Vec<TriageSurfaceCluster>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recommended_campaigns: Vec<TriageCampaignRecommendation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shadow_env_pairs: Vec<TriageShadowEnvPair>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub noise_exclusions: Vec<TriageNoiseExclusion>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub expansion_leads: Vec<TriageExpansionLead>,
    #[serde(default)]
    pub auto_annotated_count: usize,
}

/// Derive a unique valid triage report id: `triage-<10hex>`.
pub fn new_discovery_triage_id() -> String {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let material = format!("triage\0{}\0{}\0{seq}", unix_millis(), std::process::id());
    let hash = blake3::hash(material.as_bytes()).to_hex();
    format!("triage-{}", &hash[..10])
}

/// High-signal delta summary computed for a discovery run (ignoring CDN IP churn & whitespace titles).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoveryRunDiff {
    pub run_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_run_id: Option<String>,
    pub computed_at_ms: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub new_asset_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub newly_alive_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changed_asset_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub went_offline_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub promoted_verified_ids: Vec<String>,
    #[serde(default)]
    pub total_after: usize,
    #[serde(default)]
    pub high_signal_changes: usize,
}

/// Program-level recurring discovery schedule (stored in `<program>/discovery/schedules.json`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoverySchedule {
    pub id: String,
    pub program_id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Standard 5-field cron expression (`min hour dom mon dow`, local time).
    pub cron_expr: String,
    #[serde(default)]
    pub run_profile: DiscoveryRunProfile,
    #[serde(default)]
    pub wordlist_tier: WordlistTier,
    #[serde(default)]
    pub ai_mode: DiscoveryAiMode,
    #[serde(default = "default_true")]
    pub enable_alterx: bool,
    #[serde(default = "default_true")]
    pub enable_tlsx: bool,
    #[serde(default)]
    pub enable_port_scan: bool,
    #[serde(default)]
    pub enable_katana: bool,
    #[serde(default)]
    pub enable_gau: bool,
    #[serde(default)]
    pub enable_spa_js_harvest: bool,
    #[serde(default)]
    pub enable_external_intel: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub seed_target_keys: Vec<String>,
    #[serde(default)]
    pub overlap_policy: OverlapPolicy,
    #[serde(default = "default_max_consecutive_failures")]
    pub max_consecutive_failures: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_run_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_triggered_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_run_ms: Option<u64>,
    #[serde(default)]
    pub consecutive_failures: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

impl DiscoverySchedule {
    pub fn validate(&self) -> Result<()> {
        ensure(valid_id(&self.id), "discovery schedule id is invalid")?;
        ensure(
            valid_id(&self.program_id),
            "discovery schedule program_id is invalid",
        )?;
        ensure(
            !self.name.trim().is_empty() && self.name.len() <= 120,
            "discovery schedule name must be 1..=120 chars",
        )?;
        let fields: Vec<&str> = self.cron_expr.split_whitespace().collect();
        ensure(
            fields.len() == 5,
            "discovery schedule cron_expr must have 5 whitespace-separated fields",
        )?;
        ensure(
            (1..=20).contains(&self.max_consecutive_failures),
            "max_consecutive_failures must be in 1..=20",
        )?;
        Ok(())
    }
}

/// Derive a unique valid schedule id: `sched-<10hex>`.
pub fn new_discovery_schedule_id() -> String {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let material = format!("sched\0{}\0{}\0{seq}", unix_millis(), std::process::id());
    let hash = blake3::hash(material.as_bytes()).to_hex();
    format!("sched-{}", &hash[..10])
}

/// Standardized observation emitted into atomic `part-*.jsonl` shards by the 0-token pipeline.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct NormalizedObservation {
    pub source_tool: String,
    pub kind: AssetKind,
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_domain: Option<String>,
    #[serde(default, skip_serializing_if = "DnsFacts::is_empty")]
    pub dns: DnsFacts,
    #[serde(default, skip_serializing_if = "LivenessFacts::is_probed_default")]
    pub liveness: LivenessFacts,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tech: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waf_or_cdn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_org: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tls_sans: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub open_ports: Vec<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub favicon_mmh3: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub discovered_endpoints: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribution_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribution_summary: Option<String>,
    pub raw_sha256: String,
    pub observed_at_ms: u64,
}

/// Server-side filter & pagination parameters for `AssetInventory::query`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct InventoryQuery {
    pub q: Option<String>,
    pub lifecycle: Option<AssetLifecycle>,
    pub kind: Option<AssetKind>,
    pub review_flag: Option<ReviewFlag>,
    pub alive_only: bool,
    #[serde(default)]
    pub has_endpoints_only: bool,
    #[serde(default)]
    pub resolved_only: bool,
    pub root_domain: Option<String>,
    /// Exact tag inclusion filter (e.g. `"non_prod_env"`, `"public_listable_bucket"`, `"takeover_lead"`).
    #[serde(default)]
    pub tag: Option<String>,
    /// Exact tag exclusion filter (e.g. `"cloud_bucket"` to hide storage bucket noise).
    #[serde(default)]
    pub exclude_tag: Option<String>,
    /// Sort mode: `"priority"` (default: attack-surface value), `"last_seen"`, `"endpoints"`, or `"value"`.
    #[serde(default)]
    pub sort_by: Option<String>,
    pub page: usize,
    pub page_size: usize,
}

/// Canonicalize a discovered JS/crawled endpoint path by normalizing JS template interpolations
/// (`${Al}`, `${n.instanceId}`, `${e}`) into `{param}` so minified bundle variants deduplicate
/// cleanly into a single logical route.
pub fn normalize_discovered_endpoint_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return None;
    }
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        return Some(trimmed.to_string());
    }
    if !trimmed.starts_with('/') || trimmed.starts_with("//") {
        return None;
    }
    let mut out = String::with_capacity(trimmed.len());
    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'$'
            && i + 1 < bytes.len()
            && bytes[i + 1] == b'{'
            && let Some(rel_end) = trimmed[i + 2..].find('}')
        {
            out.push_str("{param}");
            i += 2 + rel_end + 1;
            continue;
        }
        if let Some(ch) = trimmed[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    // Collapse redundant slashes inside path.
    while out.contains("//") {
        out = out.replace("//", "/");
    }
    let clean = out.trim();
    if clean.len() < 2 {
        return None;
    }
    Some(clean.to_string())
}

/// Rank a discovered endpoint path by pentest interest (lower = higher priority) so capping at
/// `MAX_ASSET_DISCOVERED_ENDPOINTS` retains auth/billing/admin/upload/API routes over generic noise.
pub fn rank_discovered_endpoint_priority(path: &str) -> u8 {
    let lc = path.to_ascii_lowercase();
    if [
        "swagger",
        "openapi",
        "api-docs",
        "openid-configuration",
        "graphql",
        "actuator",
        "auth",
        "oauth",
        "sso",
        "login",
        "token",
        "session",
        "admin",
        "role",
        "perm",
        "iam",
        "billing",
        "pay",
        "order",
        "wallet",
        "balance",
        "account",
        "user",
        "member",
        "tenant",
        "org",
        "upload",
        "export",
        "import",
        "file",
        "download",
        "webhook",
        "proxy",
        "config",
        "secret",
        "key",
        "internal",
        "debug",
        "invite",
        "bind",
        "create",
        "delete",
        "update",
        "workspace",
        "project",
    ]
    .iter()
    .any(|kw| lc.contains(kw))
    {
        0
    } else if lc.starts_with("/api/")
        || lc.starts_with("/v1/")
        || lc.starts_with("/v2/")
        || lc.starts_with("/v3/")
        || lc.starts_with("/rest/")
        || lc.starts_with("/rpc/")
    {
        1
    } else if lc.ends_with(".map") {
        0
    } else {
        2
    }
}

/// Normalize, deduplicate, priority-rank, and cap discovered endpoints at `MAX_ASSET_DISCOVERED_ENDPOINTS`.
pub fn normalize_and_cap_discovered_endpoints<I, S>(iter: I) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut unique = BTreeSet::new();
    for raw in iter {
        if let Some(norm) = normalize_discovered_endpoint_path(raw.as_ref()) {
            unique.insert(norm);
        }
    }
    let mut ranked: Vec<String> = unique.into_iter().collect();
    ranked.sort_by(|a, b| {
        rank_discovered_endpoint_priority(a)
            .cmp(&rank_discovered_endpoint_priority(b))
            .then_with(|| a.cmp(b))
    });
    ranked.truncate(MAX_ASSET_DISCOVERED_ENDPOINTS);
    ranked
}

/// Determine whether an HTTP status code represents a live, reachable web/API service.
///
/// Treats 2xx/3xx plus `400/401/403/405/415/422/426/429` as alive (e.g. REST/RPC gateways and
/// token-gated consoles like Spark UI / Jetty that respond `400 Bad Request` on bare `GET /`),
/// and treats `500` as alive when an application title, server header, or tech fingerprint is present.
/// `404`, `502`, `503`, and `504` remain `false`.
pub fn is_http_status_alive(status: Option<u16>, has_app_signal: bool) -> bool {
    match status {
        Some(s) if s < 400 => true,
        Some(400 | 401 | 403 | 405 | 415 | 422 | 426 | 429) => true,
        Some(500) => has_app_signal,
        _ => false,
    }
}

/// Detect multi-cloud object storage bucket endpoints (S3, OSS, COS, OBS, TOS, GCS, Azure Blob, R2, MinIO)
/// from hostname, CNAME, or HTTP `Server` header.
pub fn is_cloud_storage_bucket(host: &str, server: Option<&str>, cname: Option<&str>) -> bool {
    if let Some(srv) = server {
        let s = srv.trim().to_ascii_lowercase();
        if [
            "tosserver",
            "amazons3",
            "aliyunoss",
            "tencent-cos",
            "qcloud-cos",
            "huaweicloud-obs",
            "minio",
            "ufile",
        ]
        .iter()
        .any(|pat| s.contains(pat))
        {
            return true;
        }
    }
    let check_name = |name: &str| -> bool {
        let lc = name.trim().to_ascii_lowercase();
        [
            ".tos-",
            ".tos.",
            ".oss-",
            ".oss.",
            ".cos.",
            ".s3.",
            ".s3-",
            ".obs.",
            ".blob.core.windows.net",
            ".storage.googleapis.com",
            ".r2.cloudflarestorage.com",
        ]
        .iter()
        .any(|pat| lc.contains(pat))
            || lc.starts_with("tos-")
            || lc.starts_with("oss-")
            || lc.starts_with("s3-")
    };
    check_name(host) || cname.is_some_and(check_name)
}

/// Detect third-party SaaS / PaaS / cloud-hosting CNAME targets known to be vulnerable to
/// dangling subdomain takeover (excludes generic enterprise CDNs like `akamaiedge.net` or
/// first-party traffic managers that normally return HTTP 404 on `/`).
pub fn is_known_takeover_cname_target(cname: &str) -> bool {
    let lc = cname.trim().trim_end_matches('.').to_ascii_lowercase();
    if lc.is_empty() {
        return false;
    }
    const SUFFIXES: &[&str] = &[
        "github.io",
        "herokuapp.com",
        "herokudns.com",
        "azurewebsites.net",
        "cloudapp.net",
        "cloudapp.azure.com",
        "trafficmanager.net",
        "blob.core.windows.net",
        "azureedge.net",
        "s3.amazonaws.com",
        "storage.googleapis.com",
        "aliyuncs.com",
        "myqcloud.com",
        "fastly.net",
        "ghost.io",
        "myshopify.com",
        "pantheonsite.io",
        "zendesk.com",
        "readme.io",
        "netlify.app",
        "netlify.com",
        "vercel-dns.com",
        "pages.dev",
        "bitbucket.io",
        "surge.sh",
        "wpengine.com",
        "unbouncepages.com",
        "helpscoutdocs.com",
        "helpjuice.com",
        "statuspage.io",
        "fly.dev",
        "onrender.com",
        "webflow.io",
        "readthedocs.io",
        "cargocollective.com",
        "feedpress.me",
        "freshdesk.com",
        "intercom.io",
        "kinsta.cloud",
        "launchrock.com",
        "ngrok.io",
        "strikinglydns.com",
        "tumblr.com",
        "uberflip.com",
        "uservoice.com",
        "wordpress.com",
        "wufoo.com",
    ];
    SUFFIXES
        .iter()
        .any(|s| lc == *s || lc.ends_with(&format!(".{s}")))
        || lc.contains(".s3-website")
        || lc.contains(".cos.ap-")
        || lc.contains(".tos-")
}

/// Detect direct sub-bucket hosts living directly inside a cloud object-storage provider's
/// wildcard endpoint zone (e.g. `<bucket>.tos-cn-beijing.<provider>`, `<bucket>.oss-cn-...`,
/// `<bucket>.s3.us-east-1.amazonaws.com`). An HTTP 404 directly on these wildcard zones is a
/// normal "bucket not found" response, not a dangling custom-domain CNAME takeover.
pub fn is_wildcard_provider_bucket_host(host: &str) -> bool {
    let lc = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = lc.split('.').filter(|s| !s.is_empty()).collect();
    if labels.len() < 4 {
        return false;
    }
    let parent_zone = labels[1..].join(".");
    let zone_label = labels[1];
    zone_label.starts_with("tos-")
        || zone_label.starts_with("oss-")
        || zone_label.starts_with("s3-")
        || zone_label == "s3"
        || zone_label == "cos"
        || zone_label == "obs"
        || parent_zone.contains(".tos.")
        || parent_zone.ends_with("s3.amazonaws.com")
        || parent_zone.ends_with("storage.googleapis.com")
        || parent_zone.ends_with("blob.core.windows.net")
        || parent_zone.ends_with("r2.cloudflarestorage.com")
}

/// Detect multi-tenant cloud load-balancer / reverse-proxy infrastructure hostnames whose TLS SANs
/// frequently belong to external cloud tenants rather than the cloud operator itself.
pub fn is_multi_tenant_cloud_lb_host(host: &str) -> bool {
    let lc = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = lc.split('.').filter(|s| !s.is_empty()).collect();
    if labels.len() < 3 {
        return false;
    }
    let first = labels[0];
    let has_lb_prefix = first.starts_with("nlb-")
        || first.starts_with("alb-")
        || first.starts_with("clb-")
        || first.starts_with("slb-")
        || first.starts_with("elb-")
        || first.starts_with("glb-");
    let has_lb_zone = labels[1..labels.len() - 1]
        .iter()
        .any(|l| matches!(*l, "nlb" | "alb" | "clb" | "slb" | "elb" | "glb"));
    has_lb_prefix || has_lb_zone
}

/// Normalize a non-production hostname into its putative production counterpart by stripping
/// common staging/test/PPE/UAT tokens from subdomain labels (e.g. `api-stg.console.example.com`
/// -> `api.console.example.com`, `portal-uat.example.com` -> `portal.example.com`).
pub fn putative_prod_counterpart_host(host: &str) -> Option<String> {
    if !is_non_prod_env_host(host) {
        return None;
    }
    let lc = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = lc.split('.').filter(|s| !s.is_empty()).collect();
    if labels.len() <= 2 {
        return None;
    }
    const ENV_TOKS: &[&str] = &[
        "test", "dev", "stg", "staging", "stage", "uat", "ppe", "pre", "beta", "demo", "boe", "qa",
        "sandbox", "debug",
    ];
    let mut out_labels: Vec<String> = Vec::with_capacity(labels.len());
    for label in &labels[..labels.len() - 2] {
        let kept: Vec<&str> = label
            .split('-')
            .filter(|tok| !tok.is_empty() && !ENV_TOKS.contains(tok))
            .collect();
        if !kept.is_empty() {
            out_labels.push(kept.join("-"));
        }
    }
    out_labels.push(labels[labels.len() - 2].to_string());
    out_labels.push(labels[labels.len() - 1].to_string());
    let candidate = out_labels.join(".");
    if candidate != lc && candidate.contains('.') {
        Some(candidate)
    } else {
        None
    }
}

/// Detect staging / test / pre-production / demo subdomains from non-root hostname labels.
pub fn is_non_prod_env_host(host: &str) -> bool {
    let lc = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = lc.split('.').filter(|s| !s.is_empty()).collect();
    if labels.len() <= 2 {
        return false;
    }
    for label in &labels[..labels.len() - 2] {
        for tok in label.split(['-', '_']) {
            if matches!(
                tok,
                "test"
                    | "dev"
                    | "stg"
                    | "staging"
                    | "stage"
                    | "uat"
                    | "ppe"
                    | "pre"
                    | "beta"
                    | "demo"
                    | "boe"
                    | "qa"
                    | "sandbox"
                    | "debug"
            ) {
                return true;
            }
        }
    }
    false
}

/// Compute a deterministic attack-surface priority score for operator triage and PT handoff ordering.
/// Higher scores surface live portals with discovered API endpoints, public cloud buckets, live
/// auth/token-gated apps (400/401/403), non-prod environments, and open ports ahead of dead leads
/// and private 403 storage bucket noise.
pub fn asset_priority_score(a: &AssetRecord) -> u64 {
    if matches!(
        a.lifecycle,
        AssetLifecycle::Rejected | AssetLifecycle::Archived
    ) {
        return 0;
    }
    let is_bucket = a.tags.contains("cloud_bucket")
        || is_cloud_storage_bucket(
            &a.value,
            a.liveness.server.as_deref(),
            a.dns.cname.as_deref(),
        );
    let is_listable_bucket = a.tags.contains("public_listable_bucket");
    let is_public_bucket = is_listable_bucket || (is_bucket && a.liveness.status == Some(200));
    let is_takeover_lead =
        a.tags.contains("takeover_lead") || a.tags.contains("bucket_404_takeover_lead");
    let has_sourcemap_or_spec =
        a.tags.contains("sourcemap_exposed") || a.tags.contains("openapi_exposed");
    let is_non_prod = a.tags.contains("non_prod_env") || is_non_prod_env_host(&a.value);

    let mut score: u64 = 100;
    if !a.discovered_endpoints.is_empty() {
        score += 10_000 + (a.discovered_endpoints.len().min(64) as u64) * 50;
    }
    if is_listable_bucket {
        score += 7_500;
    } else if is_public_bucket {
        score += 5_500;
    } else if a.liveness.alive {
        if is_bucket {
            score += 900;
        } else {
            score += match (a.liveness.status, a.liveness.title.is_some()) {
                (Some(200..=299), true) => 5_000,
                (Some(200..=299), false) => 4_200,
                (Some(401 | 403), _) => 3_800,
                (Some(400 | 405 | 415 | 422 | 426 | 429 | 500), true) => 4_100,
                (Some(400 | 405 | 415 | 422 | 426 | 429 | 500), false) => 3_600,
                (Some(300..=399), _) => 3_000,
                _ => 2_500,
            };
        }
    }
    if is_takeover_lead {
        score += 5_800;
    }
    if has_sourcemap_or_spec {
        score += 2_000;
    }
    if is_non_prod && (a.liveness.alive || !a.dns.ips.is_empty()) && !is_bucket {
        score += 450;
    }
    if !a.open_ports.is_empty() {
        let non_web_ports = a
            .open_ports
            .iter()
            .filter(|&&p| p != 80 && p != 443)
            .count() as u64;
        score += 1_200 + (a.open_ports.len().min(16) as u64) * 80 + non_web_ports * 120;
    }
    if !a.dns.ips.is_empty() {
        score += if is_bucket && !is_public_bucket {
            400
        } else {
            1_000
        };
    }
    if !a.tech.is_empty() {
        score += 600 + (a.tech.len().min(10) as u64) * 40;
    }
    if a.tls_org.is_some() || !a.tls_sans.is_empty() {
        score += 350;
    }
    score += match a.lifecycle {
        AssetLifecycle::Approved => 400,
        AssetLifecycle::Verified => 200,
        AssetLifecycle::Verifying => 80,
        AssetLifecycle::Discovered => 40,
        AssetLifecycle::Rejected | AssetLifecycle::Archived => 0,
    };
    if matches!(
        a.review_flag,
        Some(ReviewFlag::NewInLatestRun | ReviewFlag::ChangedSinceReview)
    ) {
        score += 150;
    }
    if a.notes.as_deref().is_some_and(|n| !n.trim().is_empty()) || !a.tags.is_empty() {
        score += 100;
    }
    if !a.linked_case_ids.is_empty() {
        score += 50;
    }
    score
}

/// Paginated slice returned by `AssetInventory::query`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InventoryPage {
    pub total_filtered: usize,
    pub page: usize,
    pub page_size: usize,
    pub total_pages: usize,
    pub items: Vec<AssetRecord>,
}

/// Solver-side policy for a Discovery run. Persisted on each run as a snapshot so a later
/// policy change cannot retroactively alter what a historical run was allowed to do.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct DiscoveryPolicy {
    /// Allow active DNS resolution / brute-force style subdomain enumeration.
    pub allow_dns_enum: bool,
    /// Allow querying Certificate Transparency (crt.sh) for subdomains.
    pub allow_ct_search: bool,
    /// Allow alternative passive OSINT sources (DoH, HackerTarget, OTX, URLScan).
    #[serde(default = "default_true")]
    pub allow_alt_sources: bool,
    /// Allow RDAP registry/registrar lookups for ownership evidence.
    pub allow_rdap_lookup: bool,
    /// Allow read-only HTTP GET/HEAD liveness probing (never mutating methods).
    pub allow_http_probe: bool,
    /// Allow invoking read-only OSINT tools registered in the operator's MCP registry.
    #[serde(default = "default_true")]
    pub allow_mcp_tools: bool,
    /// Execution profile (`full`, `incremental`, `reprobe_existing`).
    #[serde(default)]
    pub run_profile: DiscoveryRunProfile,
    /// Managed DNS brute-force wordlist tier (`off`, `quick`, `standard`, `deep`).
    #[serde(default)]
    pub wordlist_tier: WordlistTier,
    /// AI involvement mode (`ai_on_delta`, `always_ai`, `pipeline_only`).
    #[serde(default)]
    pub ai_mode: DiscoveryAiMode,
    /// Enable `alterx` smart subdomain permutation generation when available.
    #[serde(default = "default_true")]
    pub enable_alterx: bool,
    /// Enable `tlsx` TLS certificate SAN/Org inspection when available.
    #[serde(default = "default_true")]
    pub enable_tlsx: bool,
    /// Enable optional `naabu` lightweight port probing (off by default).
    #[serde(default)]
    pub enable_port_scan: bool,
    /// Enable optional `katana` crawler & JS endpoint discovery on alive web assets.
    #[serde(default)]
    pub enable_katana: bool,
    /// Enable optional `gau` passive historical URL/endpoint collection.
    #[serde(default)]
    pub enable_gau: bool,
    /// Enable native SPA Webpack/Vite lazy JS chunk static harvesting (ARTEX api-recon style).
    #[serde(default)]
    pub enable_spa_js_harvest: bool,
    /// Enable configured external intel sources (FOFA / Hunter) during pipeline runs.
    #[serde(default)]
    pub enable_external_intel: bool,
    /// Max review passes within a single commander run (`1..=5`, default `3`).
    #[serde(default = "default_max_review_passes")]
    pub max_review_passes: u32,
    /// Max 0-token pipeline dispatches per run (`1..=10`, default `4`).
    #[serde(default = "default_max_pipeline_jobs")]
    pub max_pipeline_jobs: u32,
    /// Conservative local DNS/HTTP rate limit QPS (`1..=500`, default `50`).
    #[serde(default = "default_local_rate_limit_qps")]
    pub local_rate_limit_qps: u32,
    /// Optional high-automation mode: after discovery finishes cleanly, auto-approve up to
    /// `auto_scan_max_assets` deterministically verified & live assets and start a scan Case.
    #[serde(default)]
    pub auto_scan_verified_live: bool,
    /// Cap on how many verified live assets may be auto-approved for a follow-up scan Case.
    #[serde(default = "default_auto_scan_max_assets")]
    pub auto_scan_max_assets: u32,
    pub max_tool_calls: u32,
    pub max_agent_steps: u32,
    pub max_subdomains_per_run: u32,
    pub max_assets_per_run: u32,
    pub http_probe_timeout_ms: u64,
    pub source_timeout_ms: u64,
}

impl Default for DiscoveryPolicy {
    fn default() -> Self {
        Self {
            allow_dns_enum: true,
            allow_ct_search: true,
            allow_alt_sources: true,
            allow_rdap_lookup: true,
            allow_http_probe: true,
            allow_mcp_tools: true,
            run_profile: DiscoveryRunProfile::Full,
            wordlist_tier: WordlistTier::Quick,
            ai_mode: DiscoveryAiMode::AiOnDelta,
            enable_alterx: true,
            enable_tlsx: true,
            enable_port_scan: false,
            enable_katana: false,
            enable_gau: false,
            enable_spa_js_harvest: false,
            enable_external_intel: false,
            max_review_passes: DEFAULT_MAX_REVIEW_PASSES,
            max_pipeline_jobs: DEFAULT_MAX_PIPELINE_JOBS,
            local_rate_limit_qps: DEFAULT_LOCAL_RATE_LIMIT_QPS,
            auto_scan_verified_live: false,
            auto_scan_max_assets: DEFAULT_AUTO_SCAN_MAX_ASSETS,
            max_tool_calls: DEFAULT_MAX_TOOL_CALLS,
            max_agent_steps: DEFAULT_MAX_AGENT_STEPS,
            max_subdomains_per_run: DEFAULT_MAX_SUBDOMAINS_PER_RUN,
            max_assets_per_run: DEFAULT_MAX_ASSETS_PER_RUN,
            http_probe_timeout_ms: DEFAULT_HTTP_PROBE_TIMEOUT_MS,
            source_timeout_ms: DEFAULT_SOURCE_TIMEOUT_MS,
        }
    }
}

impl DiscoveryPolicy {
    pub fn validate(&self) -> Result<()> {
        ensure(
            (1..=200).contains(&self.max_tool_calls),
            "discovery policy max_tool_calls must be in 1..=200",
        )?;
        ensure(
            (1..=100).contains(&self.max_agent_steps),
            "discovery policy max_agent_steps must be in 1..=100",
        )?;
        ensure(
            (1..=25).contains(&self.auto_scan_max_assets),
            "discovery policy auto_scan_max_assets must be in 1..=25",
        )?;
        ensure(
            (1..=5).contains(&self.max_review_passes),
            "discovery policy max_review_passes must be in 1..=5",
        )?;
        ensure(
            (1..=10).contains(&self.max_pipeline_jobs),
            "discovery policy max_pipeline_jobs must be in 1..=10",
        )?;
        ensure(
            (1..=500).contains(&self.local_rate_limit_qps),
            "discovery policy local_rate_limit_qps must be in 1..=500",
        )?;
        ensure(
            self.max_subdomains_per_run <= 5_000,
            "discovery policy max_subdomains_per_run exceeds 5000",
        )?;
        ensure(
            self.max_assets_per_run <= MAX_DISCOVERY_ASSETS as u32,
            "discovery policy max_assets_per_run exceeds global inventory cap",
        )?;
        ensure(
            (500..=60_000).contains(&self.http_probe_timeout_ms),
            "discovery policy http_probe_timeout_ms must be in 500..=60000",
        )?;
        ensure(
            (500..=120_000).contains(&self.source_timeout_ms),
            "discovery policy source_timeout_ms must be in 500..=120000",
        )?;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum AssetKind {
    Domain,
    Subdomain,
    Ip,
    Url,
}

impl AssetKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Subdomain => "subdomain",
            Self::Ip => "ip",
            Self::Url => "url",
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AssetLifecycle {
    Discovered,
    Verifying,
    Verified,
    Approved,
    Rejected,
    Archived,
}

impl AssetLifecycle {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Discovered => "discovered",
            Self::Verifying => "verifying",
            Self::Verified => "verified",
            Self::Approved => "approved",
            Self::Rejected => "rejected",
            Self::Archived => "archived",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct AssetSource {
    pub source: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct AttributionEvidence {
    /// Evidence type, e.g. `rdap_org`, `certificate_transparency`, `icp`, `asn`,
    /// `whois`, `operator`, `dns`, `agent_inference`.
    pub kind: String,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_url: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub artifact_hashes: BTreeSet<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DnsFacts {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ips: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cname: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub txt: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ns: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mx: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct LivenessFacts {
    #[serde(default)]
    pub probed: bool,
    #[serde(default)]
    pub alive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_location: Option<String>,
    #[serde(default)]
    pub checked_at_ms: u64,
}

/// Structured inventory record. Kept separate from the legacy Case `DiscoveredAsset`
/// feed, which is only a case-local discovery projection.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AssetRecord {
    pub id: String,
    pub program_id: String,
    pub kind: AssetKind,
    /// Canonical value (lowercase hostname, canonical IP, normalized URL).
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_asset_id: Option<String>,
    pub lifecycle: AssetLifecycle,
    pub confidence: AssetConfidence,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<AssetSource>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attribution: Vec<AttributionEvidence>,
    #[serde(default, skip_serializing_if = "DnsFacts::is_empty")]
    pub dns: DnsFacts,
    #[serde(default, skip_serializing_if = "LivenessFacts::is_probed_default")]
    pub liveness: LivenessFacts,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tech: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waf_or_cdn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_org: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tls_sans: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub open_ports: Vec<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub favicon_mmh3: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub discovered_endpoints: Vec<String>,
    #[serde(default)]
    pub consecutive_offline_runs: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_flag: Option<ReviewFlag>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub review_history: Vec<AssetReviewEvent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_changed_run_id: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub tags: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discovered_by_run_id: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub linked_case_ids: BTreeSet<String>,
    #[serde(default)]
    pub promoted_to_scope: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision_reason: Option<String>,
}

impl DnsFacts {
    pub fn is_empty(&self) -> bool {
        self.ips.is_empty()
            && self.cname.is_none()
            && self.txt.is_empty()
            && self.ns.is_empty()
            && self.mx.is_empty()
    }
}

impl LivenessFacts {
    pub fn is_probed_default(&self) -> bool {
        !self.probed
            && !self.alive
            && self.status.is_none()
            && self.title.is_none()
            && self.url.is_none()
            && self.server.is_none()
            && self.redirect_location.is_none()
            && self.checked_at_ms == 0
    }
}

impl AssetRecord {
    pub fn validate(&self) -> Result<()> {
        ensure(valid_id(&self.id), "asset id is invalid")?;
        ensure(valid_id(&self.program_id), "asset program_id is invalid")?;
        ensure(
            self.value == normalize_asset_value(self.kind, &self.value)?,
            "asset value must be canonical for its kind",
        )?;
        ensure(
            self.sources.len() <= MAX_ASSET_SOURCES,
            "asset sources exceed limit",
        )?;
        ensure(
            self.attribution.len() <= MAX_ATTRIBUTION_EVIDENCE,
            "asset attribution evidence exceeds limit",
        )?;
        if let Some(notes) = &self.notes {
            ensure(
                notes.len() <= MAX_TEXT_BYTES,
                "asset notes exceed MAX_TEXT_BYTES",
            )?;
        }
        if let Some(root) = &self.root_domain {
            ensure(
                normalize_asset_value(AssetKind::Domain, root).is_ok(),
                "asset root_domain is not a valid domain",
            )?;
        }
        for ev in &self.attribution {
            ensure(
                !ev.kind.trim().is_empty() && ev.kind.len() <= 64,
                "attribution evidence kind is invalid",
            )?;
            ensure(
                !ev.summary.trim().is_empty() && ev.summary.len() <= MAX_TEXT_BYTES,
                "attribution evidence summary is invalid",
            )?;
            ensure(
                ev.artifact_hashes.len() <= 32,
                "attribution evidence artifact_hashes exceed 32",
            )?;
            for h in &ev.artifact_hashes {
                ensure(
                    valid_hash(h),
                    "attribution artifact hash must be 64 hex chars",
                )?;
            }
        }
        Ok(())
    }

    /// True when the record has at least one deterministic attribution evidence item
    /// (as opposed to an agent inference). Only this can justify `Verified`.
    pub fn has_deterministic_attribution(&self) -> bool {
        self.attribution
            .iter()
            .any(|ev| is_deterministic_attribution_kind(&ev.kind))
    }

    /// Deterministic lifecycle derived from evidence quality. Operator decisions
    /// (Approved/Rejected/Archived) are never produced by this function.
    pub fn evidence_lifecycle(&self) -> AssetLifecycle {
        if self.has_deterministic_attribution() {
            AssetLifecycle::Verified
        } else if self.lifecycle == AssetLifecycle::Discovered {
            AssetLifecycle::Discovered
        } else {
            AssetLifecycle::Verifying
        }
    }
}

/// Evidence kinds that may justify `Verified` without operator approval.
pub fn is_deterministic_attribution_kind(kind: &str) -> bool {
    matches!(
        kind.trim().to_ascii_lowercase().as_str(),
        "rdap_org"
            | "rdap"
            | "certificate"
            | "certificate_transparency"
            | "ct"
            | "icp"
            | "asn"
            | "whois"
            | "dns_zone"
            | "operator"
    )
}

/// Canonicalize an asset value. Domain-ish values become lowercase without a trailing dot;
/// IPs are normalized through `IpAddr`; URLs drop fragments and default ports via `Url::parse`.
pub fn normalize_asset_value(kind: AssetKind, raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    ensure(!trimmed.is_empty(), "asset value is empty")?;
    match kind {
        AssetKind::Domain | AssetKind::Subdomain => {
            let norm = trimmed.trim_end_matches('.').to_ascii_lowercase();
            ensure(
                norm.parse::<std::net::IpAddr>().is_err(),
                format!(
                    "domain/subdomain asset value '{raw}' must not be an IP literal; use kind='ip'"
                ),
            )?;
            ensure(
                norm.len() <= 253
                    && !norm.starts_with('.')
                    && !norm.contains("..")
                    && norm.split('.').all(|label| {
                        !label.is_empty()
                            && label.len() <= 63
                            && !label.starts_with('-')
                            && !label.ends_with('-')
                            && label
                                .chars()
                                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                    }),
                format!("invalid domain asset value '{raw}'"),
            )?;
            ensure(
                norm.contains('.'),
                "domain/subdomain asset value must contain at least one dot",
            )?;
            Ok(norm)
        }
        AssetKind::Ip => {
            let ip: std::net::IpAddr = trimmed
                .trim_matches(['[', ']'])
                .parse()
                .map_err(|_| Error::Denied(format!("invalid IP asset value '{raw}'")))?;
            Ok(ip.to_string())
        }
        AssetKind::Url => {
            let parsed = url::Url::parse(trimmed)
                .map_err(|_| Error::Denied(format!("invalid URL asset value '{raw}'")))?;
            ensure(
                matches!(parsed.scheme(), "http" | "https") && parsed.host_str().is_some(),
                "URL asset must be http(s) with a host",
            )?;
            let mut norm = parsed;
            norm.set_fragment(None);
            Ok(norm.to_string())
        }
    }
}

/// Deterministic asset identity: `ast-<12 hex>` derived from program, kind, and value.
pub fn canonical_asset_id(program_id: &str, kind: AssetKind, value: &str) -> String {
    let material = format!("{program_id}\0{}\0{value}", kind.as_str());
    let hash = blake3::hash(material.as_bytes()).to_hex();
    format!("ast-{}", &hash[..12])
}

/// Build a new record with a deterministic id and canonical value.
pub fn new_asset_record(
    program_id: &str,
    kind: AssetKind,
    value: &str,
    confidence: AssetConfidence,
) -> Result<AssetRecord> {
    let value = normalize_asset_value(kind, value)?;
    let now = unix_millis();
    let id = canonical_asset_id(program_id, kind, &value);
    Ok(AssetRecord {
        id,
        program_id: program_id.to_string(),
        kind,
        value,
        root_domain: None,
        parent_asset_id: None,
        lifecycle: AssetLifecycle::Discovered,
        confidence,
        sources: Vec::new(),
        attribution: Vec::new(),
        dns: DnsFacts::default(),
        liveness: LivenessFacts::default(),
        tech: Vec::new(),
        waf_or_cdn: None,
        tls_org: None,
        tls_sans: Vec::new(),
        open_ports: Vec::new(),
        favicon_mmh3: None,
        discovered_endpoints: Vec::new(),
        consecutive_offline_runs: 0,
        review_flag: None,
        review_history: Vec::new(),
        last_changed_run_id: None,
        tags: BTreeSet::new(),
        notes: None,
        first_seen_ms: now,
        last_seen_ms: now,
        discovered_by_run_id: None,
        linked_case_ids: BTreeSet::new(),
        promoted_to_scope: false,
        decision_reason: None,
    })
}

/// Project an inventory record into the Scope target type it would become when approved.
///
/// Projection precision (`v4.6.6`):
/// - `Domain` (root domain) -> `DomainWildcard { pattern: "*.<domain>" }`
/// - `Subdomain`:
///   - when `as_wildcard == true` -> `DomainWildcard { pattern: "*.<subdomain>" }`
///   - else when probed `liveness.url` has an `http(s)` origin matching the subdomain -> `WebOrigin`
///   - else -> exact `HostPort { host: <subdomain>, port: None, protocol: None }`
/// - `Url` -> `WebOrigin`
/// - `Ip` -> `HostPort`
pub fn target_spec_for_asset_with_options(
    record: &AssetRecord,
    as_wildcard: bool,
) -> Result<TargetSpec> {
    ensure(
        record.lifecycle != AssetLifecycle::Rejected
            && record.lifecycle != AssetLifecycle::Archived,
        "rejected or archived assets cannot be projected into Program Scope",
    )?;
    let notes = Some(format!(
        "Approved from discovery inventory asset {}",
        record.id
    ));
    match record.kind {
        AssetKind::Domain => Ok(TargetSpec::DomainWildcard {
            pattern: format!("*.{}", record.value),
            exclude_hosts: Vec::new(),
            notes,
        }),
        AssetKind::Subdomain => {
            if as_wildcard {
                return Ok(TargetSpec::DomainWildcard {
                    pattern: format!("*.{}", record.value),
                    exclude_hosts: Vec::new(),
                    notes,
                });
            }
            if record.liveness.probed
                && let Some(raw_url) = record.liveness.url.as_deref()
                && let Ok(parsed) = url::Url::parse(raw_url)
                && matches!(parsed.scheme(), "http" | "https")
                && parsed
                    .host_str()
                    .is_some_and(|h| h.eq_ignore_ascii_case(&record.value))
            {
                let origin = parsed.origin().ascii_serialization();
                return Ok(TargetSpec::WebOrigin { origin, notes });
            }
            Ok(TargetSpec::HostPort {
                host: record.value.clone(),
                port: None,
                protocol: None,
            })
        }
        AssetKind::Url => {
            let parsed = url::Url::parse(&record.value)
                .map_err(|_| Error::Denied("approved URL asset is invalid".into()))?;
            let origin = parsed.origin().ascii_serialization();
            Ok(TargetSpec::WebOrigin { origin, notes })
        }
        AssetKind::Ip => Ok(TargetSpec::HostPort {
            host: record.value.clone(),
            port: None,
            protocol: None,
        }),
    }
}

/// Project an inventory record into the Scope target type it would become when approved.
/// Draft-only helper for pre-validation; promotion itself must use
/// [`target_spec_for_approved_asset`].
pub fn target_spec_for_asset(record: &AssetRecord) -> Result<TargetSpec> {
    target_spec_for_asset_with_options(record, false)
}

/// Project an Approved inventory record into the authorized Scope target type.
/// Callers MUST only call this after an operator decision has marked the record Approved.
pub fn target_spec_for_approved_asset(record: &AssetRecord) -> Result<TargetSpec> {
    ensure(
        record.lifecycle == AssetLifecycle::Approved && record.promoted_to_scope,
        "only operator-approved assets may be promoted into Program Scope",
    )?;
    target_spec_for_asset(record)
}

/// True if the target is an OSINT discovery seed (Organization or DomainWildcard).
pub fn is_discovery_seed_target(target: &TargetSpec) -> bool {
    matches!(
        target,
        TargetSpec::Organization { .. } | TargetSpec::DomainWildcard { .. }
    )
}

fn lifecycle_rank(lifecycle: AssetLifecycle) -> u8 {
    match lifecycle {
        AssetLifecycle::Discovered => 1,
        AssetLifecycle::Verifying => 2,
        AssetLifecycle::Verified => 3,
        AssetLifecycle::Approved => 5,
        AssetLifecycle::Rejected => 6,
        AssetLifecycle::Archived => 4,
    }
}

/// Outcome metadata for an inventory upsert (returned by `DiscoveryStore::upsert_asset`).
#[derive(Clone, Debug)]
pub struct UpsertAssetOutcome {
    pub record: AssetRecord,
    pub created: bool,
}

/// Summary returned by [`DiscoveryStore::upsert_assets_batch`].
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BatchUpsertOutcome {
    pub created_ids: Vec<String>,
    pub updated_ids: Vec<String>,
    pub newly_alive_ids: Vec<String>,
    pub changed_ids: Vec<String>,
    pub went_offline_ids: Vec<String>,
    pub promoted_verified_ids: Vec<String>,
    pub evicted_dead_ids: Vec<String>,
    pub skipped_cap: usize,
    pub errors: Vec<String>,
}

impl BatchUpsertOutcome {
    pub fn high_signal_changes(&self) -> usize {
        self.created_ids.len()
            + self.newly_alive_ids.len()
            + self.changed_ids.len()
            + self.went_offline_ids.len()
            + self.promoted_verified_ids.len()
    }

    pub fn into_run_diff(
        &self,
        run_id: &str,
        baseline_run_id: Option<String>,
        total_after: usize,
    ) -> DiscoveryRunDiff {
        DiscoveryRunDiff {
            run_id: run_id.to_string(),
            baseline_run_id,
            computed_at_ms: unix_millis(),
            new_asset_ids: self.created_ids.clone(),
            newly_alive_ids: self.newly_alive_ids.clone(),
            changed_asset_ids: self.changed_ids.clone(),
            went_offline_ids: self.went_offline_ids.clone(),
            promoted_verified_ids: self.promoted_verified_ids.clone(),
            total_after,
            high_signal_changes: self.high_signal_changes(),
        }
    }
}

#[derive(Default)]
struct MergeChangeSignal {
    created: bool,
    newly_alive: bool,
    high_signal_changed: bool,
    went_offline: bool,
    promoted_verified: bool,
}

fn is_dead_lead(a: &AssetRecord) -> bool {
    !a.liveness.alive
        && a.dns.ips.is_empty()
        && a.open_ports.is_empty()
        && !matches!(
            a.lifecycle,
            AssetLifecycle::Approved | AssetLifecycle::Rejected
        )
}

fn push_review_event(record: &mut AssetRecord, ev: AssetReviewEvent) {
    record.review_history.push(ev);
    if record.review_history.len() > MAX_ASSET_REVIEW_HISTORY {
        let excess = record.review_history.len() - MAX_ASSET_REVIEW_HISTORY;
        record.review_history.drain(0..excess);
    }
}

/// Program-level authoritative asset inventory.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AssetInventory {
    pub program_id: String,
    pub updated_at_ms: u64,
    #[serde(default)]
    pub assets: BTreeMap<String, AssetRecord>,
}

impl AssetInventory {
    pub fn new(program_id: &str) -> Self {
        Self {
            program_id: program_id.to_string(),
            updated_at_ms: 0,
            assets: BTreeMap::new(),
        }
    }

    pub fn stats(&self) -> serde_json::Value {
        let mut by_lifecycle = BTreeMap::<String, u64>::new();
        let mut by_kind = BTreeMap::<String, u64>::new();
        let mut by_review_flag = BTreeMap::<String, u64>::new();
        let mut by_root_domain = BTreeMap::<String, u64>::new();
        let mut alive_count: u64 = 0;
        let mut resolved_count: u64 = 0;
        let mut with_endpoints_count: u64 = 0;
        let mut total_endpoints_count: u64 = 0;
        let mut with_tech_count: u64 = 0;
        let mut with_tls_count: u64 = 0;
        let mut with_ports_count: u64 = 0;
        let mut cloud_bucket_count: u64 = 0;
        let mut public_bucket_count: u64 = 0;
        let mut public_listable_bucket_count: u64 = 0;
        let mut takeover_lead_count: u64 = 0;
        let mut sourcemap_or_spec_count: u64 = 0;
        let mut non_prod_count: u64 = 0;
        for asset in self.assets.values() {
            *by_lifecycle
                .entry(asset.lifecycle.as_str().to_string())
                .or_default() += 1;
            *by_kind.entry(asset.kind.as_str().to_string()).or_default() += 1;
            if asset.liveness.alive {
                alive_count += 1;
            }
            if !asset.dns.ips.is_empty() {
                resolved_count += 1;
            }
            if !asset.discovered_endpoints.is_empty() {
                with_endpoints_count += 1;
                total_endpoints_count += asset.discovered_endpoints.len() as u64;
            }
            if !asset.tech.is_empty() {
                with_tech_count += 1;
            }
            if asset.tls_org.is_some() || !asset.tls_sans.is_empty() {
                with_tls_count += 1;
            }
            if !asset.open_ports.is_empty() {
                with_ports_count += 1;
            }
            let is_bucket = asset.tags.contains("cloud_bucket")
                || is_cloud_storage_bucket(
                    &asset.value,
                    asset.liveness.server.as_deref(),
                    asset.dns.cname.as_deref(),
                );
            if is_bucket {
                cloud_bucket_count += 1;
                if asset.liveness.status == Some(200) {
                    public_bucket_count += 1;
                }
            }
            if asset.tags.contains("public_listable_bucket") {
                public_listable_bucket_count += 1;
            }
            if asset.tags.contains("takeover_lead")
                || asset.tags.contains("bucket_404_takeover_lead")
            {
                takeover_lead_count += 1;
            }
            if asset.tags.contains("sourcemap_exposed")
                || asset.tags.contains("openapi_exposed")
                || asset.tags.contains("oidc_discovered")
            {
                sourcemap_or_spec_count += 1;
            }
            if asset.tags.contains("non_prod_env") || is_non_prod_env_host(&asset.value) {
                non_prod_count += 1;
            }
            if let Some(root) = asset.root_domain.as_deref().filter(|s| !s.is_empty()) {
                *by_root_domain.entry(root.to_string()).or_default() += 1;
            }
            if let Some(flag) = asset.review_flag {
                *by_review_flag.entry(flag.as_str().to_string()).or_default() += 1;
            }
        }
        serde_json::json!({
            "total": self.assets.len(),
            "alive_count": alive_count,
            "resolved_count": resolved_count,
            "with_endpoints_count": with_endpoints_count,
            "total_endpoints_count": total_endpoints_count,
            "with_tech_count": with_tech_count,
            "with_tls_count": with_tls_count,
            "with_ports_count": with_ports_count,
            "cloud_bucket_count": cloud_bucket_count,
            "public_bucket_count": public_bucket_count,
            "public_listable_bucket_count": public_listable_bucket_count,
            "takeover_lead_count": takeover_lead_count,
            "sourcemap_or_spec_count": sourcemap_or_spec_count,
            "non_prod_count": non_prod_count,
            "by_lifecycle": by_lifecycle,
            "by_kind": by_kind,
            "by_review_flag": by_review_flag,
            "by_root_domain": by_root_domain,
        })
    }

    /// Server-side filtering and pagination over inventory assets (priority-first by default).
    pub fn query(&self, params: &InventoryQuery) -> InventoryPage {
        let q_lc = params
            .q
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let root_lc = params
            .root_domain
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let include_tags: Vec<String> = params
            .tag
            .as_deref()
            .map(|raw| {
                raw.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_ascii_lowercase)
                    .collect()
            })
            .unwrap_or_default();
        let exclude_tags: Vec<String> = params
            .exclude_tag
            .as_deref()
            .map(|raw| {
                raw.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_ascii_lowercase)
                    .collect()
            })
            .unwrap_or_default();

        let mut matched: Vec<&AssetRecord> = self
            .assets
            .values()
            .filter(|a| {
                if let Some(lc) = params.lifecycle
                    && a.lifecycle != lc
                {
                    return false;
                }
                if let Some(k) = params.kind
                    && a.kind != k
                {
                    return false;
                }
                if let Some(rf) = params.review_flag
                    && a.review_flag != Some(rf)
                {
                    return false;
                }
                if params.alive_only && !a.liveness.alive {
                    return false;
                }
                if params.has_endpoints_only && a.discovered_endpoints.is_empty() {
                    return false;
                }
                if params.resolved_only && a.dns.ips.is_empty() {
                    return false;
                }
                if let Some(ref rd) = root_lc
                    && a.root_domain.as_deref() != Some(rd.as_str())
                    && a.value != *rd
                {
                    return false;
                }
                if !include_tags.is_empty()
                    && !a.tags.iter().any(|t| {
                        include_tags
                            .iter()
                            .any(|wanted| t.eq_ignore_ascii_case(wanted))
                    })
                {
                    return false;
                }
                if !exclude_tags.is_empty()
                    && a.tags.iter().any(|t| {
                        exclude_tags
                            .iter()
                            .any(|blocked| t.eq_ignore_ascii_case(blocked))
                    })
                {
                    return false;
                }
                if let Some(ref q) = q_lc {
                    let hit = a.value.to_ascii_lowercase().contains(q)
                        || a.root_domain
                            .as_deref()
                            .is_some_and(|r| r.to_ascii_lowercase().contains(q))
                        || a.notes
                            .as_deref()
                            .is_some_and(|n| n.to_ascii_lowercase().contains(q))
                        || a.tags.iter().any(|t| t.to_ascii_lowercase().contains(q))
                        || a.liveness
                            .title
                            .as_deref()
                            .is_some_and(|t| t.to_ascii_lowercase().contains(q))
                        || a.liveness
                            .server
                            .as_deref()
                            .is_some_and(|s| s.to_ascii_lowercase().contains(q))
                        || a.tls_org
                            .as_deref()
                            .is_some_and(|o| o.to_ascii_lowercase().contains(q))
                        || a.tech.iter().any(|t| t.to_ascii_lowercase().contains(q))
                        || a.favicon_mmh3
                            .as_deref()
                            .is_some_and(|h| h.to_ascii_lowercase().contains(q))
                        || a.discovered_endpoints
                            .iter()
                            .any(|ep| ep.to_ascii_lowercase().contains(q))
                        || a.dns.ips.iter().any(|ip| ip.contains(q));
                    if !hit {
                        return false;
                    }
                }
                true
            })
            .collect();

        let sort_mode = params
            .sort_by
            .as_deref()
            .map(str::trim)
            .unwrap_or("priority");
        match sort_mode {
            "last_seen" => matched.sort_by(|a, b| {
                b.last_seen_ms
                    .cmp(&a.last_seen_ms)
                    .then_with(|| a.value.cmp(&b.value))
            }),
            "endpoints" => matched.sort_by(|a, b| {
                b.discovered_endpoints
                    .len()
                    .cmp(&a.discovered_endpoints.len())
                    .then_with(|| asset_priority_score(b).cmp(&asset_priority_score(a)))
                    .then_with(|| a.value.cmp(&b.value))
            }),
            "value" => matched.sort_by(|a, b| a.value.cmp(&b.value)),
            _ => matched.sort_by(|a, b| {
                asset_priority_score(b)
                    .cmp(&asset_priority_score(a))
                    .then_with(|| b.last_seen_ms.cmp(&a.last_seen_ms))
                    .then_with(|| a.value.cmp(&b.value))
            }),
        }

        let total_filtered = matched.len();
        let page_size = params.page_size.clamp(1, 500);
        let total_pages = total_filtered.div_ceil(page_size).max(1);
        let page = params.page.clamp(1, total_pages);
        let start = (page - 1) * page_size;
        let items: Vec<AssetRecord> = matched
            .into_iter()
            .skip(start)
            .take(page_size)
            .cloned()
            .collect();

        InventoryPage {
            total_filtered,
            page,
            page_size,
            total_pages,
            items,
        }
    }

    /// Merge a newly discovered record into an existing canonical record without losing
    /// earlier evidence or downgrading operator decisions.
    fn merge_into(&mut self, incoming: AssetRecord) -> UpsertAssetOutcome {
        let (outcome, _sig) = self.merge_into_tracked(incoming, None);
        outcome
    }

    /// Merge with high-signal delta tracking (ignores pure CDN IP rotation and whitespace-only
    /// HTML title churn so recurring runs do not cause review fatigue).
    fn merge_into_tracked(
        &mut self,
        mut incoming: AssetRecord,
        run_id: Option<&str>,
    ) -> (UpsertAssetOutcome, MergeChangeSignal) {
        let id = incoming.id.clone();
        if let Some(existing) = self.assets.get_mut(&id) {
            let mut sig = MergeChangeSignal::default();
            let old_lifecycle = existing.lifecycle;
            let old_alive = existing.liveness.alive;
            let old_probed = existing.liveness.probed;
            let old_status_class = existing.liveness.status.map(|s| s / 100);
            let old_cname = existing.dns.cname.clone();
            let old_tls_org = existing.tls_org.clone();
            let old_ports_len = existing.open_ports.len();
            let old_det_kinds: BTreeSet<String> = existing
                .attribution
                .iter()
                .filter(|e| is_deterministic_attribution_kind(&e.kind))
                .map(|e| e.kind.to_ascii_lowercase())
                .collect();

            // Operator decisions are terminal for automated updates.
            let keep_decision = matches!(
                existing.lifecycle,
                AssetLifecycle::Approved | AssetLifecycle::Rejected | AssetLifecycle::Archived
            );
            if !keep_decision
                && lifecycle_rank(incoming.lifecycle) > lifecycle_rank(existing.lifecycle)
            {
                existing.lifecycle = incoming.lifecycle;
            }
            if incoming.confidence_rank() > existing.confidence_rank() {
                existing.confidence = incoming.confidence;
            }
            for source in incoming.sources {
                if let Some(prev) = existing
                    .sources
                    .iter_mut()
                    .find(|s| s.source == source.source && s.url == source.url)
                {
                    if !source.detail.is_empty() {
                        prev.detail = source.detail;
                    }
                    continue;
                }
                if existing.sources.len() >= MAX_ASSET_SOURCES {
                    break;
                }
                existing.sources.push(source);
            }
            let mut gained_new_det_kind = false;
            for ev in incoming.attribution {
                if is_deterministic_attribution_kind(&ev.kind)
                    && !old_det_kinds.contains(&ev.kind.to_ascii_lowercase())
                {
                    gained_new_det_kind = true;
                }
                if let Some(prev) = existing
                    .attribution
                    .iter_mut()
                    .find(|a| a.kind.eq_ignore_ascii_case(&ev.kind) && a.summary == ev.summary)
                {
                    for h in ev.artifact_hashes {
                        if prev.artifact_hashes.len() < 32 {
                            prev.artifact_hashes.insert(h);
                        }
                    }
                    if prev.source_url.is_none() {
                        prev.source_url = ev.source_url;
                    }
                    continue;
                }
                if existing.attribution.len() >= MAX_ATTRIBUTION_EVIDENCE {
                    break;
                }
                existing.attribution.push(ev);
            }
            if !keep_decision
                && existing.has_deterministic_attribution()
                && lifecycle_rank(AssetLifecycle::Verified) > lifecycle_rank(existing.lifecycle)
            {
                existing.lifecycle = AssetLifecycle::Verified;
            }
            if old_lifecycle != AssetLifecycle::Verified
                && existing.lifecycle == AssetLifecycle::Verified
            {
                sig.promoted_verified = true;
            }

            // DNS merge: IP rotation alone is intentionally NOT treated as a high-signal change.
            for ip in incoming.dns.ips {
                if !existing.dns.ips.contains(&ip) && existing.dns.ips.len() < 64 {
                    existing.dns.ips.push(ip);
                }
            }
            if let Some(new_cname) = incoming.dns.cname {
                if let Some(ref prev) = old_cname
                    && prev != &new_cname
                {
                    sig.high_signal_changed = true;
                }
                existing.dns.cname = Some(new_cname);
            }
            for txt in incoming.dns.txt {
                if !existing.dns.txt.contains(&txt) && existing.dns.txt.len() < 32 {
                    existing.dns.txt.push(txt);
                }
            }
            for ns in incoming.dns.ns {
                if !existing.dns.ns.contains(&ns) && existing.dns.ns.len() < 32 {
                    existing.dns.ns.push(ns);
                }
            }
            for mx in incoming.dns.mx {
                if !existing.dns.mx.contains(&mx) && existing.dns.mx.len() < 32 {
                    existing.dns.mx.push(mx);
                }
            }

            // Liveness merge with high-signal status-class & stale-offline transitions.
            if incoming.liveness.probed
                && (incoming.liveness.checked_at_ms >= existing.liveness.checked_at_ms
                    || !existing.liveness.probed)
            {
                let new_alive = incoming.liveness.alive;
                let new_status_class = incoming.liveness.status.map(|s| s / 100);
                if new_alive {
                    existing.consecutive_offline_runs = 0;
                    if !old_alive {
                        sig.newly_alive = true;
                    } else if old_probed && old_status_class != new_status_class {
                        sig.high_signal_changed = true;
                    }
                } else {
                    existing.consecutive_offline_runs =
                        existing.consecutive_offline_runs.saturating_add(1);
                    if old_alive && existing.consecutive_offline_runs >= 2 {
                        sig.went_offline = true;
                    }
                }
                existing.liveness = incoming.liveness;
            }

            // Tech, WAF/CDN, TLS org/SANs, open ports.
            for tech in incoming.tech {
                if existing.tech.len() < 32
                    && !existing.tech.iter().any(|t| t.eq_ignore_ascii_case(&tech))
                {
                    existing.tech.push(tech);
                }
            }
            if incoming.waf_or_cdn.is_some() {
                existing.waf_or_cdn = incoming.waf_or_cdn;
            }
            if let Some(new_org) = incoming.tls_org {
                if old_tls_org.as_deref() != Some(new_org.as_str()) {
                    sig.high_signal_changed = true;
                }
                existing.tls_org = Some(new_org);
            }
            for san in incoming.tls_sans {
                if existing.tls_sans.len() < MAX_ASSET_TLS_SANS && !existing.tls_sans.contains(&san)
                {
                    existing.tls_sans.push(san);
                }
            }
            for port in incoming.open_ports {
                if existing.open_ports.len() < 32 && !existing.open_ports.contains(&port) {
                    existing.open_ports.push(port);
                }
            }
            existing.open_ports.sort_unstable();
            if existing.open_ports.len() > old_ports_len {
                sig.high_signal_changed = true;
            }
            if incoming.favicon_mmh3.is_some() {
                existing.favicon_mmh3 = incoming.favicon_mmh3;
            }
            let old_ep_set: BTreeSet<String> =
                existing.discovered_endpoints.iter().cloned().collect();
            let merged_eps = normalize_and_cap_discovered_endpoints(
                existing
                    .discovered_endpoints
                    .iter()
                    .map(String::as_str)
                    .chain(incoming.discovered_endpoints.iter().map(String::as_str)),
            );
            let gained_new_ep = merged_eps.iter().any(|ep| !old_ep_set.contains(ep));
            existing.discovered_endpoints = merged_eps;
            if gained_new_ep {
                sig.high_signal_changed = true;
            }

            if gained_new_det_kind {
                sig.high_signal_changed = true;
            }

            if existing.root_domain.is_none() {
                existing.root_domain = incoming.root_domain;
            }
            if existing.parent_asset_id.is_none() {
                existing.parent_asset_id = incoming.parent_asset_id;
            }
            if incoming.notes.is_some() {
                existing.notes = incoming.notes;
            }
            for tag in incoming.tags {
                if existing.tags.len() < 64 {
                    existing.tags.insert(tag);
                }
            }
            if existing.tags.contains("takeover_lead") {
                let valid_takeover = !existing.liveness.alive
                    && existing
                        .dns
                        .cname
                        .as_deref()
                        .is_some_and(is_known_takeover_cname_target)
                    && (matches!(existing.liveness.status, Some(404 | 502 | 503))
                        || (existing.dns.ips.is_empty() && existing.liveness.status.is_none()));
                if !valid_takeover {
                    existing.tags.remove("takeover_lead");
                }
            }
            if existing.tags.contains("bucket_404_takeover_lead")
                && (existing.liveness.alive
                    || existing.liveness.status != Some(404)
                    || is_wildcard_provider_bucket_host(&existing.value)
                    || !existing
                        .dns
                        .cname
                        .as_deref()
                        .is_some_and(is_known_takeover_cname_target))
            {
                existing.tags.remove("bucket_404_takeover_lead");
            }
            existing.linked_case_ids.extend(incoming.linked_case_ids);
            if existing.discovered_by_run_id.is_none() {
                existing.discovered_by_run_id = incoming.discovered_by_run_id;
            }
            existing.last_seen_ms = existing.last_seen_ms.max(incoming.last_seen_ms);

            // Set triage flag when a high-signal transition occurred (never silently flipping
            // Rejected/Approved lifecycle).
            if sig.went_offline {
                existing.review_flag = Some(ReviewFlag::StaleOffline);
                if let Some(rid) = run_id {
                    existing.last_changed_run_id = Some(rid.to_string());
                }
            } else if sig.newly_alive || sig.high_signal_changed || sig.promoted_verified {
                if existing.review_flag != Some(ReviewFlag::NewInLatestRun) {
                    existing.review_flag = Some(ReviewFlag::ChangedSinceReview);
                }
                if let Some(rid) = run_id {
                    existing.last_changed_run_id = Some(rid.to_string());
                }
            }

            let record = existing.clone();
            return (
                UpsertAssetOutcome {
                    record,
                    created: false,
                },
                sig,
            );
        }

        incoming.tls_sans.truncate(MAX_ASSET_TLS_SANS);
        incoming.open_ports.sort_unstable();
        incoming.open_ports.dedup();
        incoming.open_ports.truncate(32);
        incoming.tech.truncate(32);
        incoming.discovered_endpoints =
            normalize_and_cap_discovered_endpoints(&incoming.discovered_endpoints);
        if incoming.review_flag.is_none() {
            incoming.review_flag = Some(ReviewFlag::NewInLatestRun);
        }
        if let Some(rid) = run_id {
            incoming.last_changed_run_id = Some(rid.to_string());
        }
        self.assets.insert(id, incoming.clone());
        (
            UpsertAssetOutcome {
                record: incoming,
                created: true,
            },
            MergeChangeSignal {
                created: true,
                ..Default::default()
            },
        )
    }
}

impl AssetRecord {
    fn confidence_rank(&self) -> u8 {
        match self.confidence {
            AssetConfidence::Low => 1,
            AssetConfidence::Medium => 2,
            AssetConfidence::High => 3,
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DiscoveryRunStatus {
    Queued,
    Running,
    Completed,
    Failed,
    Cancelled,
}

impl DiscoveryRunStatus {
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Cancelled)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoveryToolLogEntry {
    pub step: u32,
    pub tool: String,
    pub ok: bool,
    pub detail: String,
}

/// A durable, independent discovery run (NOT a Case). Guarded by `DiscoveryPolicy`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoveryRun {
    pub id: String,
    pub program_id: String,
    pub status: DiscoveryRunStatus,
    /// Snapshot of the Organization / DomainWildcard seed targets this run is authorized to expand.
    pub seeds: Vec<TargetSpec>,
    #[serde(default)]
    pub policy: DiscoveryPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spawned_case_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff_summary: Option<DiscoveryRunDiff>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pipeline_stages: Vec<PipelineStageStatus>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub candidate_cross_domain_roots: Vec<DiscoveryCrossDomainLead>,
    #[serde(default)]
    pub used_tool_calls: u32,
    #[serde(default)]
    pub input_tokens: u64,
    #[serde(default)]
    pub output_tokens: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub created_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_log: Vec<DiscoveryToolLogEntry>,
}

impl DiscoveryRun {
    pub fn validate(&self) -> Result<()> {
        ensure(valid_id(&self.id), "discovery run id is invalid")?;
        ensure(
            valid_id(&self.program_id),
            "discovery run program_id is invalid",
        )?;
        ensure(
            !self.seeds.is_empty() && self.seeds.len() <= 64,
            "discovery run must keep 1..=64 seed targets",
        )?;
        for seed in &self.seeds {
            ensure(
                is_discovery_seed_target(seed),
                "discovery run seeds must be Organization or DomainWildcard targets",
            )?;
            seed.validate()?;
        }
        self.policy.validate()?;
        ensure(
            self.used_tool_calls <= self.policy.max_tool_calls,
            "discovery run used_tool_calls exceeds policy budget",
        )?;
        if self.tool_log.len() > MAX_DISCOVERY_TOOL_LOG {
            return Err(Error::Denied("discovery run tool_log exceeds limit".into()));
        }
        Ok(())
    }

    pub fn is_terminal(&self) -> bool {
        self.status.is_terminal()
    }
}

/// Derive a unique valid run id: `disc-<12hex>` from time, pid, and a process-local counter.
pub fn new_discovery_run_id() -> String {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let material = format!("{}\0{}\0{seq}", unix_millis(), std::process::id());
    let hash = blake3::hash(material.as_bytes()).to_hex();
    format!("disc-{}", &hash[..12])
}

/// File-backed store for Program asset inventories and discovery runs.
///
/// Layout:
/// `<programs_root>/<program_id>/discovery/inventory.json`
/// `<programs_root>/<program_id>/discovery/runs/<run_id>.json`
/// `<programs_root>/<program_id>/discovery/.lock`
#[derive(Clone, Debug)]
pub struct DiscoveryStore {
    programs_root: PathBuf,
}

impl DiscoveryStore {
    pub fn new(programs_root: impl Into<PathBuf>) -> Self {
        Self {
            programs_root: programs_root.into(),
        }
    }

    pub fn programs_root(&self) -> &Path {
        &self.programs_root
    }

    fn program_dir(&self, program_id: &str) -> Result<PathBuf> {
        ensure(
            valid_id(program_id) && !program_id.starts_with('.'),
            "program_id is invalid",
        )?;
        Ok(self.programs_root.join(program_id))
    }

    pub fn discovery_dir(&self, program_id: &str) -> Result<PathBuf> {
        Ok(self.program_dir(program_id)?.join("discovery"))
    }

    fn runs_dir(&self, program_id: &str) -> Result<PathBuf> {
        Ok(self.discovery_dir(program_id)?.join("runs"))
    }

    fn diffs_dir(&self, program_id: &str) -> Result<PathBuf> {
        Ok(self.discovery_dir(program_id)?.join("diffs"))
    }

    fn schedules_path(&self, program_id: &str) -> Result<PathBuf> {
        Ok(self.discovery_dir(program_id)?.join("schedules.json"))
    }

    fn triage_report_path(&self, program_id: &str) -> Result<PathBuf> {
        Ok(self.discovery_dir(program_id)?.join("triage_report.json"))
    }

    pub fn run_trace_path(&self, program_id: &str, run_id: &str) -> Result<PathBuf> {
        ensure(valid_id(run_id), "discovery run id is invalid")?;
        Ok(self
            .runs_dir(program_id)?
            .join(format!("{run_id}.trace.jsonl")))
    }

    pub fn append_run_trace_entry(
        &self,
        program_id: &str,
        run_id: &str,
        entry: &serde_json::Value,
    ) -> Result<()> {
        use std::io::Write;
        let path = self.run_trace_path(program_id, run_id)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut line = serde_json::to_string(entry)?;
        line.push('\n');
        let mut f = OpenOptions::new().create(true).append(true).open(&path)?;
        f.write_all(line.as_bytes())?;
        Ok(())
    }

    fn inventory_path(&self, program_id: &str) -> Result<PathBuf> {
        Ok(self.discovery_dir(program_id)?.join("inventory.json"))
    }

    fn run_path(&self, program_id: &str, run_id: &str) -> Result<PathBuf> {
        ensure(valid_id(run_id), "discovery run id is invalid")?;
        Ok(self.runs_dir(program_id)?.join(format!("{run_id}.json")))
    }

    fn open_lock(&self, program_id: &str) -> Result<File> {
        let dir = self.discovery_dir(program_id)?;
        fs::create_dir_all(&dir)?;
        fs::create_dir_all(dir.join("runs"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
            let _ = fs::set_permissions(dir.join("runs"), fs::Permissions::from_mode(0o700));
        }
        let lock_path = dir.join(".lock");
        let mut opts = OpenOptions::new();
        opts.create(true).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        Ok(opts.open(lock_path)?)
    }

    fn write_json_atomic(&self, dir: &Path, dest: &Path, value: &serde_json::Value) -> Result<()> {
        fs::create_dir_all(dir)?;
        let seq = DISCOVERY_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = dir.join(format!(
            ".tmp.{}.{}.{}.json",
            std::process::id(),
            unix_millis(),
            seq
        ));
        let bytes = serde_json::to_vec_pretty(value)?;
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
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
        if let Err(err) = fs::rename(&tmp, dest) {
            let _ = fs::remove_file(&tmp);
            return Err(err.into());
        }
        Ok(())
    }

    fn load_inventory_unlocked(&self, program_id: &str) -> Result<AssetInventory> {
        let path = self.inventory_path(program_id)?;
        if !path.exists() {
            return Ok(AssetInventory::new(program_id));
        }
        let bytes = fs::read(&path)?;
        let mut inv: AssetInventory = serde_json::from_slice(&bytes)?;
        if inv.program_id != program_id {
            return Err(Error::Denied(
                "inventory program_id does not match its directory".into(),
            ));
        }
        inv.assets.retain(|id, record| {
            record.program_id == program_id && record.id == *id && record.validate().is_ok()
        });
        // Self-heal legacy inventory records on load:
        // 1. Compact historical duplicate `sources` / `attribution` entries left from older builds.
        // 2. Retroactively promote probed HTTP 400/415/422/426/429/app-500 services to `alive = true`.
        // 3. Backfill deterministic classification tags (`cloud_bucket`, `public_bucket_200`,
        //    `app_error_400`, `non_prod_env`) so existing inventories immediately benefit from search & triage.
        for record in inv.assets.values_mut() {
            let mut dedup_sources: Vec<AssetSource> = Vec::with_capacity(record.sources.len());
            for src in std::mem::take(&mut record.sources) {
                if let Some(prev) = dedup_sources
                    .iter_mut()
                    .find(|s| s.source == src.source && s.url == src.url)
                {
                    if !src.detail.is_empty() {
                        prev.detail = src.detail;
                    }
                } else if dedup_sources.len() < MAX_ASSET_SOURCES {
                    dedup_sources.push(src);
                }
            }
            record.sources = dedup_sources;

            let mut dedup_attr: Vec<AttributionEvidence> =
                Vec::with_capacity(record.attribution.len());
            for ev in std::mem::take(&mut record.attribution) {
                if let Some(prev) = dedup_attr
                    .iter_mut()
                    .find(|a| a.kind.eq_ignore_ascii_case(&ev.kind) && a.summary == ev.summary)
                {
                    for h in ev.artifact_hashes {
                        if prev.artifact_hashes.len() < 32 {
                            prev.artifact_hashes.insert(h);
                        }
                    }
                    if prev.source_url.is_none() {
                        prev.source_url = ev.source_url;
                    }
                } else if dedup_attr.len() < MAX_ATTRIBUTION_EVIDENCE {
                    dedup_attr.push(ev);
                }
            }
            record.attribution = dedup_attr;

            if record.liveness.probed && !record.liveness.alive {
                let has_app_signal = record.liveness.title.is_some()
                    || record.liveness.server.is_some()
                    || !record.tech.is_empty();
                if is_http_status_alive(record.liveness.status, has_app_signal) {
                    record.liveness.alive = true;
                }
            }
            let is_bucket = is_cloud_storage_bucket(
                &record.value,
                record.liveness.server.as_deref(),
                record.dns.cname.as_deref(),
            );
            if is_bucket && record.tags.len() < 64 {
                record.tags.insert("cloud_bucket".into());
                if record.liveness.status == Some(200) && record.tags.len() < 64 {
                    record.tags.insert("public_bucket_200".into());
                }
            }
            if record.liveness.alive
                && matches!(record.liveness.status, Some(400 | 422 | 500))
                && record.tags.len() < 64
            {
                record.tags.insert("app_error_400".into());
            }
            if is_non_prod_env_host(&record.value) && record.tags.len() < 64 {
                record.tags.insert("non_prod_env".into());
            }
            if !record.discovered_endpoints.is_empty() {
                record.discovered_endpoints =
                    normalize_and_cap_discovered_endpoints(&record.discovered_endpoints);
            }
            if record.tags.contains("takeover_lead") {
                let valid_takeover = !record.liveness.alive
                    && record
                        .dns
                        .cname
                        .as_deref()
                        .is_some_and(is_known_takeover_cname_target)
                    && (matches!(record.liveness.status, Some(404 | 502 | 503))
                        || (record.dns.ips.is_empty() && record.liveness.status.is_none()));
                if !valid_takeover {
                    record.tags.remove("takeover_lead");
                }
            }
            if record.tags.contains("bucket_404_takeover_lead")
                && (record.liveness.alive
                    || record.liveness.status != Some(404)
                    || is_wildcard_provider_bucket_host(&record.value)
                    || !record
                        .dns
                        .cname
                        .as_deref()
                        .is_some_and(is_known_takeover_cname_target))
            {
                record.tags.remove("bucket_404_takeover_lead");
            }
        }
        Ok(inv)
    }

    pub fn load_inventory(&self, program_id: &str) -> Result<AssetInventory> {
        let lock = self.open_lock(program_id)?;
        lock.lock_shared()?;
        self.load_inventory_unlocked(program_id)
    }

    fn save_inventory_unlocked(&self, inventory: &AssetInventory) -> Result<()> {
        let dir = self.discovery_dir(&inventory.program_id)?;
        let path = self.inventory_path(&inventory.program_id)?;
        let value = serde_json::to_value(inventory)?;
        self.write_json_atomic(&dir, &path, &value)
    }

    /// Upsert one asset record with canonical id, merging with any existing record.
    /// Enforces the global inventory cap; when full, evicts an old dead lead if possible.
    pub fn upsert_asset(&self, record: AssetRecord) -> Result<UpsertAssetOutcome> {
        record.validate()?;
        let program_id = record.program_id.clone();
        ensure(
            record.id == canonical_asset_id(&program_id, record.kind, &record.value),
            "asset id does not match its canonical key",
        )?;
        let lock = self.open_lock(&program_id)?;
        lock.lock_exclusive()?;
        let mut inv = self.load_inventory_unlocked(&program_id)?;
        let exists = inv.assets.contains_key(&record.id);
        if !exists && inv.assets.len() >= MAX_DISCOVERY_ASSETS {
            if !is_dead_lead(&record)
                && let Some(evict_id) = inv
                    .assets
                    .values()
                    .filter(|a| is_dead_lead(a))
                    .min_by_key(|a| a.last_seen_ms)
                    .map(|a| a.id.clone())
            {
                inv.assets.remove(&evict_id);
            } else {
                return Err(Error::Denied(format!(
                    "discovery inventory reached max assets cap ({MAX_DISCOVERY_ASSETS})"
                )));
            }
        }
        let outcome = inv.merge_into(record);
        inv.updated_at_ms = unix_millis();
        self.save_inventory_unlocked(&inv)?;
        Ok(outcome)
    }

    /// High-throughput single-lock batch upsert for 0-token pipeline sync.
    /// Enforces the dead-lead soft quota (`MAX_DISCOVERY_DEAD_LEADS`), evicts oldest dead leads
    /// to preserve room for live/resolved assets, tracks high-signal delta IDs, and performs one
    /// atomic fsync write.
    pub fn upsert_assets_batch(
        &self,
        program_id: &str,
        records: Vec<AssetRecord>,
        run_id: Option<&str>,
    ) -> Result<BatchUpsertOutcome> {
        ensure(valid_id(program_id), "program_id is invalid")?;
        let mut out = BatchUpsertOutcome::default();
        if records.is_empty() {
            return Ok(out);
        }
        let lock = self.open_lock(program_id)?;
        lock.lock_exclusive()?;
        let mut inv = self.load_inventory_unlocked(program_id)?;
        let mut dead_count = inv.assets.values().filter(|a| is_dead_lead(a)).count();
        let mut dirty = false;

        for record in records {
            if record.program_id != program_id {
                out.errors
                    .push(format!("asset '{}' program_id mismatch", record.value));
                continue;
            }
            if let Err(e) = record.validate() {
                out.errors.push(format!("asset '{}': {e}", record.value));
                continue;
            }
            if record.id != canonical_asset_id(program_id, record.kind, &record.value) {
                out.errors
                    .push(format!("asset '{}' canonical id mismatch", record.value));
                continue;
            }
            let exists = inv.assets.contains_key(&record.id);
            let incoming_dead = is_dead_lead(&record);
            if !exists {
                if incoming_dead && dead_count >= MAX_DISCOVERY_DEAD_LEADS {
                    out.skipped_cap += 1;
                    continue;
                }
                if inv.assets.len() >= MAX_DISCOVERY_ASSETS {
                    if !incoming_dead
                        && let Some(evict_id) = inv
                            .assets
                            .values()
                            .filter(|a| is_dead_lead(a))
                            .min_by_key(|a| a.last_seen_ms)
                            .map(|a| a.id.clone())
                    {
                        inv.assets.remove(&evict_id);
                        dead_count = dead_count.saturating_sub(1);
                        out.evicted_dead_ids.push(evict_id);
                    } else {
                        out.skipped_cap += 1;
                        continue;
                    }
                }
            }
            let was_dead = inv.assets.get(&record.id).is_some_and(is_dead_lead);
            let (res, sig) = inv.merge_into_tracked(record, run_id);
            let now_dead = is_dead_lead(&res.record);
            if !exists && now_dead {
                dead_count += 1;
            } else if exists && was_dead && !now_dead {
                dead_count = dead_count.saturating_sub(1);
            } else if exists && !was_dead && now_dead {
                dead_count += 1;
            }
            dirty = true;
            if sig.created {
                out.created_ids.push(res.record.id.clone());
            } else {
                out.updated_ids.push(res.record.id.clone());
            }
            if sig.newly_alive {
                out.newly_alive_ids.push(res.record.id.clone());
            }
            if sig.high_signal_changed {
                out.changed_ids.push(res.record.id.clone());
            }
            if sig.went_offline {
                out.went_offline_ids.push(res.record.id.clone());
            }
            if sig.promoted_verified {
                out.promoted_verified_ids.push(res.record.id.clone());
            }
        }
        if dirty {
            inv.updated_at_ms = unix_millis();
            self.save_inventory_unlocked(&inv)?;
        }
        Ok(out)
    }

    /// Operator-only lifecycle decision: approve an asset for Scope projection.
    /// Idempotent when already Approved.
    pub fn approve_asset(&self, program_id: &str, asset_id: &str) -> Result<AssetRecord> {
        ensure(valid_id(program_id), "program_id is invalid")?;
        ensure(valid_id(asset_id), "asset_id is invalid")?;
        let lock = self.open_lock(program_id)?;
        lock.lock_exclusive()?;
        let mut inv = self.load_inventory_unlocked(program_id)?;
        let record = inv
            .assets
            .get_mut(asset_id)
            .ok_or_else(|| Error::Denied(format!("discovery asset '{asset_id}' not found")))?;
        ensure(
            !matches!(
                record.lifecycle,
                AssetLifecycle::Rejected | AssetLifecycle::Archived
            ),
            "rejected or archived assets cannot be approved; restore first",
        )?;
        let from_lc = record.lifecycle;
        let now = unix_millis();
        record.lifecycle = AssetLifecycle::Approved;
        record.promoted_to_scope = true;
        record.review_flag = Some(ReviewFlag::Reviewed);
        record.last_seen_ms = now;
        record.decision_reason = Some("operator approved for Scope".into());
        let ev = AssetReviewEvent {
            timestamp_ms: now,
            actor: "operator".into(),
            action: "approve".into(),
            from_lifecycle: from_lc,
            to_lifecycle: AssetLifecycle::Approved,
            run_id: record.last_changed_run_id.clone(),
            reason: record.decision_reason.clone(),
            evidence_count: record.attribution.len(),
        };
        push_review_event(record, ev);
        let out = record.clone();
        inv.updated_at_ms = now;
        self.save_inventory_unlocked(&inv)?;
        Ok(out)
    }

    pub fn reject_asset(
        &self,
        program_id: &str,
        asset_id: &str,
        reason: Option<&str>,
    ) -> Result<AssetRecord> {
        ensure(valid_id(program_id), "program_id is invalid")?;
        ensure(valid_id(asset_id), "asset_id is invalid")?;
        let lock = self.open_lock(program_id)?;
        lock.lock_exclusive()?;
        let mut inv = self.load_inventory_unlocked(program_id)?;
        let record = inv
            .assets
            .get_mut(asset_id)
            .ok_or_else(|| Error::Denied(format!("discovery asset '{asset_id}' not found")))?;
        let from_lc = record.lifecycle;
        let now = unix_millis();
        record.lifecycle = AssetLifecycle::Rejected;
        record.promoted_to_scope = false;
        record.review_flag = Some(ReviewFlag::Reviewed);
        record.last_seen_ms = now;
        let clean_reason = reason
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("operator rejected")
            .to_string();
        record.decision_reason = Some(clean_reason.clone());
        let ev = AssetReviewEvent {
            timestamp_ms: now,
            actor: "operator".into(),
            action: "reject".into(),
            from_lifecycle: from_lc,
            to_lifecycle: AssetLifecycle::Rejected,
            run_id: record.last_changed_run_id.clone(),
            reason: Some(clean_reason),
            evidence_count: record.attribution.len(),
        };
        push_review_event(record, ev);
        let out = record.clone();
        inv.updated_at_ms = now;
        self.save_inventory_unlocked(&inv)?;
        Ok(out)
    }

    /// Reversible operator decision: restore a Rejected or Archived asset back into active review.
    pub fn restore_asset(
        &self,
        program_id: &str,
        asset_id: &str,
        reason: Option<&str>,
    ) -> Result<AssetRecord> {
        ensure(valid_id(program_id), "program_id is invalid")?;
        ensure(valid_id(asset_id), "asset_id is invalid")?;
        let lock = self.open_lock(program_id)?;
        lock.lock_exclusive()?;
        let mut inv = self.load_inventory_unlocked(program_id)?;
        let record = inv
            .assets
            .get_mut(asset_id)
            .ok_or_else(|| Error::Denied(format!("discovery asset '{asset_id}' not found")))?;
        ensure(
            matches!(
                record.lifecycle,
                AssetLifecycle::Rejected | AssetLifecycle::Archived
            ),
            "only rejected or archived assets can be restored",
        )?;
        let from_lc = record.lifecycle;
        let to_lc = if record.has_deterministic_attribution() {
            AssetLifecycle::Verified
        } else {
            AssetLifecycle::Verifying
        };
        let now = unix_millis();
        record.lifecycle = to_lc;
        record.promoted_to_scope = false;
        record.review_flag = Some(ReviewFlag::ChangedSinceReview);
        record.last_seen_ms = now;
        let clean_reason = reason
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("operator restored for re-review")
            .to_string();
        record.decision_reason = Some(clean_reason.clone());
        let ev = AssetReviewEvent {
            timestamp_ms: now,
            actor: "operator".into(),
            action: "restore".into(),
            from_lifecycle: from_lc,
            to_lifecycle: to_lc,
            run_id: record.last_changed_run_id.clone(),
            reason: Some(clean_reason),
            evidence_count: record.attribution.len(),
        };
        push_review_event(record, ev);
        let out = record.clone();
        inv.updated_at_ms = now;
        self.save_inventory_unlocked(&inv)?;
        Ok(out)
    }

    /// Reversible operator decision: revoke an Approved asset from future Program Scope and
    /// archive it (caller removes the projected TargetSpec from AssetProgram.targets).
    pub fn revoke_scope_asset(
        &self,
        program_id: &str,
        asset_id: &str,
        reason: Option<&str>,
    ) -> Result<AssetRecord> {
        ensure(valid_id(program_id), "program_id is invalid")?;
        ensure(valid_id(asset_id), "asset_id is invalid")?;
        let lock = self.open_lock(program_id)?;
        lock.lock_exclusive()?;
        let mut inv = self.load_inventory_unlocked(program_id)?;
        let record = inv
            .assets
            .get_mut(asset_id)
            .ok_or_else(|| Error::Denied(format!("discovery asset '{asset_id}' not found")))?;
        ensure(
            record.lifecycle == AssetLifecycle::Approved || record.promoted_to_scope,
            "only approved / promoted assets can be revoked from Scope",
        )?;
        let from_lc = record.lifecycle;
        let now = unix_millis();
        record.lifecycle = AssetLifecycle::Archived;
        record.promoted_to_scope = false;
        record.review_flag = Some(ReviewFlag::Reviewed);
        record.last_seen_ms = now;
        let clean_reason = reason
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("operator revoked from Program Scope")
            .to_string();
        record.decision_reason = Some(clean_reason.clone());
        let ev = AssetReviewEvent {
            timestamp_ms: now,
            actor: "operator".into(),
            action: "revoke_scope".into(),
            from_lifecycle: from_lc,
            to_lifecycle: AssetLifecycle::Archived,
            run_id: record.last_changed_run_id.clone(),
            reason: Some(clean_reason),
            evidence_count: record.attribution.len(),
        };
        push_review_event(record, ev);
        let out = record.clone();
        inv.updated_at_ms = now;
        self.save_inventory_unlocked(&inv)?;
        Ok(out)
    }

    /// Mark a set of assets as reviewed for the current pass without changing their lifecycle.
    pub fn mark_assets_reviewed(
        &self,
        program_id: &str,
        asset_ids: &[String],
        run_id: Option<&str>,
    ) -> Result<usize> {
        ensure(valid_id(program_id), "program_id is invalid")?;
        let lock = self.open_lock(program_id)?;
        lock.lock_exclusive()?;
        let mut inv = self.load_inventory_unlocked(program_id)?;
        let now = unix_millis();
        let mut count = 0usize;
        for aid in asset_ids {
            if let Some(rec) = inv.assets.get_mut(aid)
                && rec.review_flag != Some(ReviewFlag::Reviewed)
            {
                rec.review_flag = Some(ReviewFlag::Reviewed);
                let ev = AssetReviewEvent {
                    timestamp_ms: now,
                    actor: "operator".into(),
                    action: "mark_reviewed".into(),
                    from_lifecycle: rec.lifecycle,
                    to_lifecycle: rec.lifecycle,
                    run_id: run_id.map(ToOwned::to_owned),
                    reason: None,
                    evidence_count: rec.attribution.len(),
                };
                push_review_event(rec, ev);
                count += 1;
            }
        }
        if count > 0 {
            inv.updated_at_ms = now;
            self.save_inventory_unlocked(&inv)?;
        }
        Ok(count)
    }

    pub fn save_run_diff(&self, program_id: &str, diff: &DiscoveryRunDiff) -> Result<()> {
        ensure(valid_id(program_id), "program_id is invalid")?;
        ensure(valid_id(&diff.run_id), "diff run_id is invalid")?;
        let lock = self.open_lock(program_id)?;
        lock.lock_exclusive()?;
        let dir = self.diffs_dir(program_id)?;
        let path = dir.join(format!("{}.json", diff.run_id));
        let val = serde_json::to_value(diff)?;
        self.write_json_atomic(&dir, &path, &val)
    }

    pub fn load_run_diff(
        &self,
        program_id: &str,
        run_id: &str,
    ) -> Result<Option<DiscoveryRunDiff>> {
        ensure(valid_id(program_id), "program_id is invalid")?;
        ensure(valid_id(run_id), "run_id is invalid")?;
        let path = self.diffs_dir(program_id)?.join(format!("{run_id}.json"));
        if !path.exists() {
            return Ok(None);
        }
        let bytes = fs::read(&path)?;
        let diff: DiscoveryRunDiff = serde_json::from_slice(&bytes)?;
        Ok(Some(diff))
    }

    pub fn load_schedules(&self, program_id: &str) -> Result<Vec<DiscoverySchedule>> {
        ensure(valid_id(program_id), "program_id is invalid")?;
        let lock = self.open_lock(program_id)?;
        lock.lock_shared()?;
        self.load_schedules_unlocked(program_id)
    }

    pub fn load_triage_report(&self, program_id: &str) -> Result<Option<DiscoveryTriageReport>> {
        ensure(valid_id(program_id), "program_id is invalid")?;
        let lock = self.open_lock(program_id)?;
        lock.lock_shared()?;
        let path = self.triage_report_path(program_id)?;
        if !path.exists() {
            return Ok(None);
        }
        let bytes = fs::read(&path)?;
        let report: DiscoveryTriageReport = serde_json::from_slice(&bytes)?;
        if report.program_id != program_id {
            return Ok(None);
        }
        Ok(Some(report))
    }

    pub fn save_triage_report(
        &self,
        report: &DiscoveryTriageReport,
    ) -> Result<DiscoveryTriageReport> {
        ensure(valid_id(&report.program_id), "program_id is invalid")?;
        ensure(valid_id(&report.id), "triage report id is invalid")?;
        let lock = self.open_lock(&report.program_id)?;
        lock.lock_exclusive()?;
        let dir = self.discovery_dir(&report.program_id)?;
        let path = self.triage_report_path(&report.program_id)?;
        let val = serde_json::to_value(report)?;
        self.write_json_atomic(&dir, &path, &val)?;
        Ok(report.clone())
    }

    fn load_schedules_unlocked(&self, program_id: &str) -> Result<Vec<DiscoverySchedule>> {
        let path = self.schedules_path(program_id)?;
        if !path.exists() {
            return Ok(Vec::new());
        }
        let bytes = fs::read(&path)?;
        let mut list: Vec<DiscoverySchedule> = serde_json::from_slice(&bytes)?;
        list.retain(|s| s.program_id == program_id && s.validate().is_ok());
        Ok(list)
    }

    fn save_schedules_unlocked(
        &self,
        program_id: &str,
        schedules: &[DiscoverySchedule],
    ) -> Result<()> {
        let dir = self.discovery_dir(program_id)?;
        let path = self.schedules_path(program_id)?;
        let val = serde_json::to_value(schedules)?;
        self.write_json_atomic(&dir, &path, &val)
    }

    pub fn upsert_schedule(&self, schedule: DiscoverySchedule) -> Result<DiscoverySchedule> {
        schedule.validate()?;
        let program_id = schedule.program_id.clone();
        let lock = self.open_lock(&program_id)?;
        lock.lock_exclusive()?;
        let mut list = self.load_schedules_unlocked(&program_id)?;
        if let Some(existing) = list.iter_mut().find(|s| s.id == schedule.id) {
            *existing = schedule.clone();
        } else {
            ensure(
                list.len() < MAX_DISCOVERY_SCHEDULES,
                format!("program reached max discovery schedules ({MAX_DISCOVERY_SCHEDULES})"),
            )?;
            list.push(schedule.clone());
        }
        self.save_schedules_unlocked(&program_id, &list)?;
        Ok(schedule)
    }

    pub fn delete_schedule(&self, program_id: &str, schedule_id: &str) -> Result<bool> {
        ensure(valid_id(program_id), "program_id is invalid")?;
        ensure(valid_id(schedule_id), "schedule_id is invalid")?;
        let lock = self.open_lock(program_id)?;
        lock.lock_exclusive()?;
        let mut list = self.load_schedules_unlocked(program_id)?;
        let before = list.len();
        list.retain(|s| s.id != schedule_id);
        let removed = list.len() < before;
        if removed {
            self.save_schedules_unlocked(program_id, &list)?;
        }
        Ok(removed)
    }

    pub fn update_schedule_runtime<F>(
        &self,
        program_id: &str,
        schedule_id: &str,
        f: F,
    ) -> Result<Option<DiscoverySchedule>>
    where
        F: FnOnce(&mut DiscoverySchedule),
    {
        ensure(valid_id(program_id), "program_id is invalid")?;
        ensure(valid_id(schedule_id), "schedule_id is invalid")?;
        let lock = self.open_lock(program_id)?;
        lock.lock_exclusive()?;
        let mut list = self.load_schedules_unlocked(program_id)?;
        let Some(sched) = list.iter_mut().find(|s| s.id == schedule_id) else {
            return Ok(None);
        };
        f(sched);
        sched.updated_at_ms = unix_millis();
        let updated = sched.clone();
        self.save_schedules_unlocked(program_id, &list)?;
        Ok(Some(updated))
    }

    /// Update operator-managed metadata (`notes`, `tags`, optional `review_flag`) on an asset.
    pub fn update_asset_metadata(
        &self,
        program_id: &str,
        asset_id: &str,
        notes: Option<Option<String>>,
        tags: Option<Vec<String>>,
        review_flag: Option<ReviewFlag>,
    ) -> Result<AssetRecord> {
        ensure(valid_id(program_id), "program_id is invalid")?;
        ensure(valid_id(asset_id), "asset_id is invalid")?;
        let lock = self.open_lock(program_id)?;
        lock.lock_exclusive()?;
        let mut inv = self.load_inventory_unlocked(program_id)?;
        let record = inv
            .assets
            .get_mut(asset_id)
            .ok_or_else(|| Error::Denied(format!("discovery asset '{asset_id}' not found")))?;
        if let Some(opt_notes) = notes {
            let cleaned = opt_notes
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            if let Some(ref s) = cleaned {
                ensure(
                    s.len() <= MAX_TEXT_BYTES,
                    "asset notes exceed MAX_TEXT_BYTES",
                )?;
            }
            record.notes = cleaned;
        }
        if let Some(new_tags) = tags {
            let mut clean_tags = BTreeSet::new();
            for raw in new_tags {
                let t = raw.trim().to_string();
                if !t.is_empty() && t.len() <= 64 && clean_tags.len() < 64 {
                    clean_tags.insert(t);
                }
            }
            record.tags = clean_tags;
        }
        if let Some(rf) = review_flag {
            record.review_flag = Some(rf);
        }
        let now = unix_millis();
        record.validate()?;
        let out = record.clone();
        inv.updated_at_ms = now;
        self.save_inventory_unlocked(&inv)?;
        Ok(out)
    }

    /// Record a linked Case ID on an inventory asset (e.g. when launching a scan Case from
    /// approved discovery assets).
    pub fn link_asset_case(
        &self,
        program_id: &str,
        asset_ids: &[String],
        case_id: &str,
    ) -> Result<usize> {
        ensure(valid_id(program_id), "program_id is invalid")?;
        ensure(valid_id(case_id), "case_id is invalid")?;
        let lock = self.open_lock(program_id)?;
        lock.lock_exclusive()?;
        let mut inv = self.load_inventory_unlocked(program_id)?;
        let mut updated = 0usize;
        for aid in asset_ids {
            if let Some(rec) = inv.assets.get_mut(aid)
                && rec.linked_case_ids.insert(case_id.to_string())
            {
                updated += 1;
            }
        }
        if updated > 0 {
            inv.updated_at_ms = unix_millis();
            self.save_inventory_unlocked(&inv)?;
        }
        Ok(updated)
    }

    /// Remove a deleted Case ID from `linked_case_ids` on all assets within `program_id`.
    pub fn unlink_case(&self, program_id: &str, case_id: &str) -> Result<usize> {
        ensure(valid_id(program_id), "program_id is invalid")?;
        ensure(valid_id(case_id), "case_id is invalid")?;
        let lock = self.open_lock(program_id)?;
        lock.lock_exclusive()?;
        let mut inv = self.load_inventory_unlocked(program_id)?;
        let mut removed = 0usize;
        for rec in inv.assets.values_mut() {
            if rec.linked_case_ids.remove(case_id) {
                removed += 1;
            }
        }
        if removed > 0 {
            inv.updated_at_ms = unix_millis();
            self.save_inventory_unlocked(&inv)?;
        }
        Ok(removed)
    }

    /// Remove a deleted Case ID from every Program inventory under `programs_root` so deleted
    /// cases never leave ghost links in the Discovery UI.
    pub fn unlink_case_everywhere(&self, case_id: &str) -> Result<usize> {
        ensure(valid_id(case_id), "case_id is invalid")?;
        if !self.programs_root.is_dir() {
            return Ok(0);
        }
        let mut total = 0usize;
        for entry in fs::read_dir(&self.programs_root)?.flatten() {
            let p = entry.path();
            if !p.is_dir() {
                continue;
            }
            let Some(pid) = p.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if valid_id(pid)
                && !pid.starts_with('.')
                && p.join("discovery").join("inventory.json").is_file()
                && let Ok(n) = self.unlink_case(pid, case_id)
            {
                total += n;
            }
        }
        Ok(total)
    }

    /// Remove any `linked_case_ids` that do not appear in `existing_case_ids` for `program_id`.
    pub fn prune_missing_linked_cases(
        &self,
        program_id: &str,
        existing_case_ids: &BTreeSet<String>,
    ) -> Result<usize> {
        ensure(valid_id(program_id), "program_id is invalid")?;
        let lock = self.open_lock(program_id)?;
        lock.lock_exclusive()?;
        let mut inv = self.load_inventory_unlocked(program_id)?;
        let mut removed = 0usize;
        for rec in inv.assets.values_mut() {
            let before = rec.linked_case_ids.len();
            rec.linked_case_ids
                .retain(|cid| existing_case_ids.contains(cid));
            removed += before.saturating_sub(rec.linked_case_ids.len());
        }
        if removed > 0 {
            inv.updated_at_ms = unix_millis();
            self.save_inventory_unlocked(&inv)?;
        }
        Ok(removed)
    }

    /// Reconcile orphaned `Queued` / `Running` discovery runs that have no active task in
    /// `live_run_ids` (for example after a server restart or task crash) so a Program is never
    /// stuck in `already_running`.
    pub fn reconcile_stale_runs(
        &self,
        program_id: &str,
        live_run_ids: &BTreeSet<String>,
        reason: &str,
    ) -> Result<usize> {
        let dir = self.runs_dir(program_id)?;
        if !dir.is_dir() {
            return Ok(0);
        }
        let lock = self.open_lock(program_id)?;
        lock.lock_exclusive()?;
        let mut reconciled = 0usize;
        for entry in fs::read_dir(&dir)?.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if live_run_ids.contains(stem) {
                continue;
            }
            let Ok(bytes) = fs::read(&path) else {
                continue;
            };
            let Ok(mut run) = serde_json::from_slice::<DiscoveryRun>(&bytes) else {
                continue;
            };
            if run.program_id != program_id || run.id != stem {
                continue;
            }
            if matches!(
                run.status,
                DiscoveryRunStatus::Queued | DiscoveryRunStatus::Running
            ) {
                run.status = DiscoveryRunStatus::Failed;
                run.error = Some(reason.to_string());
                if run.summary.is_empty() {
                    run.summary = reason.to_string();
                }
                run.finished_at_ms = Some(unix_millis());
                if self.save_run_unlocked(&run).is_ok() {
                    reconciled += 1;
                }
            }
        }
        Ok(reconciled)
    }

    fn save_run_unlocked(&self, run: &DiscoveryRun) -> Result<()> {
        run.validate()?;
        let dir = self.runs_dir(&run.program_id)?;
        let path = self.run_path(&run.program_id, &run.id)?;
        let value = serde_json::to_value(run)?;
        self.write_json_atomic(&dir, &path, &value)
    }

    pub fn create_run(&self, run: &DiscoveryRun) -> Result<()> {
        run.validate()?;
        let lock = self.open_lock(&run.program_id)?;
        lock.lock_exclusive()?;
        let path = self.run_path(&run.program_id, &run.id)?;
        ensure(!path.exists(), "discovery run id already exists")?;
        self.save_run_unlocked(run)
    }

    pub fn save_run(&self, run: &DiscoveryRun) -> Result<()> {
        run.validate()?;
        let lock = self.open_lock(&run.program_id)?;
        lock.lock_exclusive()?;
        let path = self.run_path(&run.program_id, &run.id)?;
        ensure(path.exists(), "discovery run does not exist")?;
        self.save_run_unlocked(run)
    }

    pub fn load_run(&self, program_id: &str, run_id: &str) -> Result<DiscoveryRun> {
        let path = self.run_path(program_id, run_id)?;
        if !path.exists() {
            return Err(Error::NotInitialized);
        }
        let bytes = fs::read(&path)?;
        let run: DiscoveryRun = serde_json::from_slice(&bytes)?;
        ensure(
            run.program_id == program_id && run.id == run_id,
            "discovery run file does not match requested identity",
        )?;
        Ok(run)
    }

    /// Atomic read-modify-write helper for agent/run updates under the discovery file lock.
    pub fn update_run<F>(&self, program_id: &str, run_id: &str, f: F) -> Result<DiscoveryRun>
    where
        F: FnOnce(&mut DiscoveryRun) -> Result<()>,
    {
        let lock = self.open_lock(program_id)?;
        lock.lock_exclusive()?;
        let path = self.run_path(program_id, run_id)?;
        if !path.exists() {
            return Err(Error::NotInitialized);
        }
        let bytes = fs::read(&path)?;
        let mut run: DiscoveryRun = serde_json::from_slice(&bytes)?;
        ensure(
            run.program_id == program_id && run.id == run_id,
            "discovery run file does not match requested identity",
        )?;
        f(&mut run)?;
        self.save_run_unlocked(&run)?;
        Ok(run)
    }

    /// List runs (newest first), capped at `MAX_DISCOVERY_RUNS_LISTED`.
    pub fn list_runs(&self, program_id: &str) -> Result<Vec<DiscoveryRun>> {
        let dir = self.runs_dir(program_id)?;
        if !dir.is_dir() {
            return Ok(Vec::new());
        }
        let lock = self.open_lock(program_id)?;
        lock.lock_shared()?;
        let mut out = Vec::new();
        for entry in fs::read_dir(&dir)?.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if let Ok(bytes) = fs::read(&path)
                && let Ok(run) = serde_json::from_slice::<DiscoveryRun>(&bytes)
                && run.program_id == program_id
                && run.id == stem
            {
                out.push(run);
            }
        }
        out.sort_by(|a, b| {
            b.created_at_ms
                .cmp(&a.created_at_ms)
                .then_with(|| a.id.cmp(&b.id))
        });
        out.truncate(MAX_DISCOVERY_RUNS_LISTED);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(program: &str, kind: AssetKind, value: &str) -> AssetRecord {
        new_asset_record(program, kind, value, AssetConfidence::Medium).unwrap()
    }

    #[test]
    fn canonical_values_kinds_and_ids_are_deterministic() {
        assert_eq!(
            normalize_asset_value(AssetKind::Domain, " Example.COM. ").unwrap(),
            "example.com"
        );
        assert_eq!(
            normalize_asset_value(AssetKind::Ip, "2001:0db8::1").unwrap(),
            "2001:db8::1"
        );
        assert_eq!(
            normalize_asset_value(AssetKind::Url, "https://Example.COM:443/a?x=1#frag").unwrap(),
            "https://example.com/a?x=1"
        );
        let a = record("prog-1", AssetKind::Domain, "example.com");
        let b = record("prog-1", AssetKind::Domain, "EXAMPLE.com");
        assert_eq!(a.id, b.id);
        assert_ne!(a.id, record("prog-2", AssetKind::Domain, "example.com").id);
        // Reject IP literals masquerading as Domain/Subdomain and dotless subdomains.
        assert!(normalize_asset_value(AssetKind::Domain, "127.0.0.1").is_err());
        assert!(normalize_asset_value(AssetKind::Subdomain, "93.184.216.34").is_err());
        assert!(normalize_asset_value(AssetKind::Subdomain, "barelabel").is_err());
    }

    #[test]
    fn store_upserts_merges_and_respects_operator_decisions() {
        let tmp = tempfile::tempdir().unwrap();
        let store = DiscoveryStore::new(tmp.path());
        let mut first = record("prog-1", AssetKind::Subdomain, "api.example.com");
        first.sources.push(AssetSource {
            source: "ct_search".into(),
            detail: "crt.sh".into(),
            url: None,
        });
        let out = store.upsert_asset(first).unwrap();
        assert!(out.created);

        let mut second = record("prog-1", AssetKind::Subdomain, "api.example.com");
        second.attribution.push(AttributionEvidence {
            kind: "rdap_org".into(),
            summary: "registrant matches".into(),
            source_url: None,
            artifact_hashes: BTreeSet::new(),
        });
        let out = store.upsert_asset(second).unwrap();
        assert!(!out.created);
        assert_eq!(out.record.sources.len(), 1);
        assert!(out.record.has_deterministic_attribution());
        assert_eq!(out.record.lifecycle, AssetLifecycle::Verified);

        let approved = store.approve_asset("prog-1", &out.record.id).unwrap();
        assert_eq!(approved.lifecycle, AssetLifecycle::Approved);
        assert!(approved.promoted_to_scope);

        let mut third = record("prog-1", AssetKind::Subdomain, "api.example.com");
        third.notes = Some("late enrichment".into());
        let merged = store.upsert_asset(third).unwrap().record;
        assert_eq!(merged.lifecycle, AssetLifecycle::Approved);
        assert_eq!(merged.notes.as_deref(), Some("late enrichment"));
    }

    #[test]
    fn approved_assets_project_to_scope_and_others_fail() {
        let tmp = tempfile::tempdir().unwrap();
        let store = DiscoveryStore::new(tmp.path());
        let rec = record("prog-1", AssetKind::Domain, "example.com");
        let stored = store.upsert_asset(rec).unwrap().record;
        assert!(target_spec_for_approved_asset(&stored).is_err());
        let approved = store.approve_asset("prog-1", &stored.id).unwrap();
        let target = target_spec_for_approved_asset(&approved).unwrap();
        assert!(matches!(
            target,
            TargetSpec::DomainWildcard { ref pattern, .. } if pattern == "*.example.com"
        ));

        // Subdomain without probed URL projects to precise HostPort (unless as_wildcard=true).
        let sub = record("prog-1", AssetKind::Subdomain, "api.example.com");
        let sub_stored = store.upsert_asset(sub).unwrap().record;
        let sub_approved = store.approve_asset("prog-1", &sub_stored.id).unwrap();
        let sub_target = target_spec_for_approved_asset(&sub_approved).unwrap();
        assert!(matches!(
            sub_target,
            TargetSpec::HostPort { ref host, port: None, .. } if host == "api.example.com"
        ));
        let sub_wc = target_spec_for_asset_with_options(&sub_approved, true).unwrap();
        assert!(matches!(
            sub_wc,
            TargetSpec::DomainWildcard { ref pattern, .. } if pattern == "*.api.example.com"
        ));

        // Subdomain with probed HTTPS URL projects to WebOrigin.
        let mut live_sub = record("prog-1", AssetKind::Subdomain, "app.example.com");
        live_sub.liveness = LivenessFacts {
            probed: true,
            alive: true,
            status: Some(200),
            url: Some("https://app.example.com/login".into()),
            ..Default::default()
        };
        let live_stored = store.upsert_asset(live_sub).unwrap().record;
        let live_approved = store.approve_asset("prog-1", &live_stored.id).unwrap();
        let live_target = target_spec_for_approved_asset(&live_approved).unwrap();
        assert!(matches!(
            live_target,
            TargetSpec::WebOrigin { ref origin, .. } if origin == "https://app.example.com"
        ));
    }

    #[test]
    fn run_store_roundtrips_and_updates() {
        let tmp = tempfile::tempdir().unwrap();
        let store = DiscoveryStore::new(tmp.path());
        let seed = TargetSpec::Organization {
            id: "org-1".into(),
            name: "Acme".into(),
            aliases: vec![],
            icp_or_asn: None,
            notes: None,
        };
        let run = DiscoveryRun {
            id: new_discovery_run_id(),
            program_id: "prog-1".into(),
            status: DiscoveryRunStatus::Queued,
            seeds: vec![seed],
            policy: DiscoveryPolicy::default(),
            provider_id: None,
            provider_name: None,
            model: None,
            spawned_case_id: None,
            schedule_id: None,
            diff_summary: None,
            pipeline_stages: Vec::new(),
            candidate_cross_domain_roots: Vec::new(),
            used_tool_calls: 0,
            input_tokens: 0,
            output_tokens: 0,
            summary: String::new(),
            error: None,
            created_at_ms: unix_millis(),
            started_at_ms: None,
            finished_at_ms: None,
            tool_log: Vec::new(),
        };
        store.create_run(&run).unwrap();
        let updated = store
            .update_run("prog-1", &run.id, |r| {
                r.status = DiscoveryRunStatus::Running;
                r.used_tool_calls = 1;
                Ok(())
            })
            .unwrap();
        assert_eq!(updated.status, DiscoveryRunStatus::Running);
        let loaded = store.load_run("prog-1", &run.id).unwrap();
        assert_eq!(loaded.used_tool_calls, 1);
        assert_eq!(store.list_runs("prog-1").unwrap().len(), 1);

        // Stale running run with empty live set is reconciled to Failed.
        let reconciled = store
            .reconcile_stale_runs("prog-1", &BTreeSet::new(), "restarted")
            .unwrap();
        assert_eq!(reconciled, 1);
        let after = store.load_run("prog-1", &run.id).unwrap();
        assert_eq!(after.status, DiscoveryRunStatus::Failed);
        assert_eq!(after.error.as_deref(), Some("restarted"));
    }

    #[test]
    fn batch_upsert_high_signal_diff_ignores_cdn_ip_churn_and_supports_reversible_review() {
        let tmp = tempfile::tempdir().unwrap();
        let store = DiscoveryStore::new(tmp.path());

        let mut a1 = record("prog-1", AssetKind::Subdomain, "api.example.com");
        a1.dns.ips = vec!["1.1.1.1".into()];
        a1.liveness = LivenessFacts {
            probed: true,
            alive: true,
            status: Some(200),
            title: Some("API".into()),
            checked_at_ms: 1000,
            ..Default::default()
        };
        let out1 = store
            .upsert_assets_batch("prog-1", vec![a1.clone()], Some("disc-1"))
            .unwrap();
        assert_eq!(out1.created_ids.len(), 1);
        assert_eq!(out1.high_signal_changes(), 1);

        // Mark reviewed, then re-ingest with only rotated CDN IP -> 0 high-signal changes!
        let reviewed = store
            .mark_assets_reviewed("prog-1", &out1.created_ids, Some("disc-1"))
            .unwrap();
        assert_eq!(reviewed, 1);

        let mut a1_cdn_rotate = record("prog-1", AssetKind::Subdomain, "api.example.com");
        a1_cdn_rotate.dns.ips = vec!["2.2.2.2".into()];
        a1_cdn_rotate.liveness = LivenessFacts {
            probed: true,
            alive: true,
            status: Some(200),
            title: Some("API  ".into()),
            checked_at_ms: 2000,
            ..Default::default()
        };
        let out2 = store
            .upsert_assets_batch("prog-1", vec![a1_cdn_rotate], Some("disc-2"))
            .unwrap();
        assert_eq!(out2.high_signal_changes(), 0);

        // Status class change (200 -> 403) + new port IS a high-signal change!
        let mut a1_changed = record("prog-1", AssetKind::Subdomain, "api.example.com");
        a1_changed.open_ports = vec![8443];
        a1_changed.liveness = LivenessFacts {
            probed: true,
            alive: true,
            status: Some(403),
            checked_at_ms: 3000,
            ..Default::default()
        };
        let out3 = store
            .upsert_assets_batch("prog-1", vec![a1_changed], Some("disc-3"))
            .unwrap();
        assert_eq!(out3.changed_ids.len(), 1);
        assert_eq!(out3.high_signal_changes(), 1);

        // Reversible review lifecycle: approve -> revoke_scope -> restore -> reject -> restore
        let id = out1.created_ids[0].clone();
        let app = store.approve_asset("prog-1", &id).unwrap();
        assert_eq!(app.lifecycle, AssetLifecycle::Approved);
        assert!(app.promoted_to_scope);

        let rev = store
            .revoke_scope_asset("prog-1", &id, Some("decommissioned"))
            .unwrap();
        assert_eq!(rev.lifecycle, AssetLifecycle::Archived);
        assert!(!rev.promoted_to_scope);

        let rest = store
            .restore_asset("prog-1", &id, Some("back online"))
            .unwrap();
        assert_eq!(rest.lifecycle, AssetLifecycle::Verifying);
        assert_eq!(rest.review_flag, Some(ReviewFlag::ChangedSinceReview));
        assert!(rest.review_history.len() >= 4);

        // Server-side query pagination
        let inv = store.load_inventory("prog-1").unwrap();
        let page = inv.query(&InventoryQuery {
            q: Some("api.example".into()),
            alive_only: true,
            page: 1,
            page_size: 10,
            ..Default::default()
        });
        assert_eq!(page.total_filtered, 1);
        assert_eq!(page.items[0].id, id);

        // Schedule CRUD roundtrip
        let now = unix_millis();
        let sched = DiscoverySchedule {
            id: new_discovery_schedule_id(),
            program_id: "prog-1".into(),
            name: "Daily Quick".into(),
            enabled: true,
            cron_expr: "0 3 * * *".into(),
            run_profile: DiscoveryRunProfile::ReprobeExisting,
            wordlist_tier: WordlistTier::Off,
            ai_mode: DiscoveryAiMode::AiOnDelta,
            enable_alterx: false,
            enable_tlsx: true,
            enable_port_scan: false,
            enable_katana: false,
            enable_gau: false,
            enable_spa_js_harvest: false,
            enable_external_intel: false,
            seed_target_keys: Vec::new(),
            overlap_policy: OverlapPolicy::SkipIfRunning,
            max_consecutive_failures: 3,
            last_run_id: None,
            last_triggered_ms: None,
            next_run_ms: None,
            consecutive_failures: 0,
            last_error: None,
            created_at_ms: now,
            updated_at_ms: now,
        };
        store.upsert_schedule(sched.clone()).unwrap();
        assert_eq!(store.load_schedules("prog-1").unwrap().len(), 1);
        assert!(store.delete_schedule("prog-1", &sched.id).unwrap());
        assert!(store.load_schedules("prog-1").unwrap().is_empty());
    }

    #[test]
    fn source_deduplication_priority_sort_and_metadata_update() {
        let tmp = tempfile::tempdir().unwrap();
        let store = DiscoveryStore::new(tmp.path());

        // Upsert same asset across 3 runs with identical source name but different run detail ->
        // should stay deduplicated to 1 source entry instead of growing per run.
        for run_idx in 1..=3 {
            let mut rec = record("prog-1", AssetKind::Subdomain, "portal.example.com");
            rec.root_domain = Some("example.com".into());
            rec.dns.ips = vec!["93.184.216.34".into()];
            rec.liveness = LivenessFacts {
                probed: true,
                alive: true,
                status: Some(200),
                title: Some("Portal".into()),
                checked_at_ms: 1000 * run_idx,
                ..Default::default()
            };
            rec.discovered_endpoints = vec!["/api/v1/users".into(), "/api/v1/billing".into()];
            rec.sources.push(AssetSource {
                source: "subfinder:crtsh".into(),
                detail: format!("local_pipeline:disc-{run_idx}"),
                url: None,
            });
            store
                .upsert_assets_batch("prog-1", vec![rec], Some(&format!("disc-{run_idx}")))
                .unwrap();
        }
        // Add a dead lead with a newer timestamp; priority sort MUST still place portal first.
        let mut dead = record("prog-1", AssetKind::Subdomain, "dead.example.com");
        dead.root_domain = Some("example.com".into());
        dead.last_seen_ms = u64::MAX - 10;
        store
            .upsert_assets_batch("prog-1", vec![dead], Some("disc-4"))
            .unwrap();

        let inv = store.load_inventory("prog-1").unwrap();
        let portal = inv
            .assets
            .values()
            .find(|a| a.value == "portal.example.com")
            .unwrap();
        assert_eq!(portal.sources.len(), 1);
        assert_eq!(portal.sources[0].detail, "local_pipeline:disc-3");

        let stats = inv.stats();
        assert_eq!(stats["resolved_count"], 1);
        assert_eq!(stats["with_endpoints_count"], 1);
        assert_eq!(stats["total_endpoints_count"], 2);
        assert_eq!(stats["by_root_domain"]["example.com"], 2);

        let page_prio = inv.query(&InventoryQuery {
            page: 1,
            page_size: 10,
            ..Default::default()
        });
        assert_eq!(page_prio.items[0].value, "portal.example.com");

        let page_ep = inv.query(&InventoryQuery {
            has_endpoints_only: true,
            page: 1,
            page_size: 10,
            ..Default::default()
        });
        assert_eq!(page_ep.total_filtered, 1);

        let updated = store
            .update_asset_metadata(
                "prog-1",
                &portal.id,
                Some(Some("Key SSO portal".into())),
                Some(vec!["sso".into(), "priority".into()]),
                Some(ReviewFlag::Reviewed),
            )
            .unwrap();
        assert_eq!(updated.notes.as_deref(), Some("Key SSO portal"));
        assert!(updated.tags.contains("sso"));
        assert_eq!(updated.review_flag, Some(ReviewFlag::Reviewed));
    }

    #[test]
    fn http_400_liveness_cloud_bucket_priority_and_legacy_self_heal() {
        assert!(is_http_status_alive(Some(400), true));
        assert!(is_http_status_alive(Some(422), false));
        assert!(is_http_status_alive(Some(500), true));
        assert!(!is_http_status_alive(Some(500), false));
        assert!(!is_http_status_alive(Some(404), true));
        assert!(!is_http_status_alive(Some(502), true));

        assert!(is_cloud_storage_bucket(
            "pub.s3.us-east-1.example.com",
            None,
            None
        ));
        assert!(is_cloud_storage_bucket(
            "bucket.example.com",
            Some("TosServer"),
            None
        ));
        assert!(!is_cloud_storage_bucket(
            "developer.example.com",
            Some("Tengine"),
            None
        ));

        assert!(is_non_prod_env_host("api-stg.console.example.com"));
        assert!(is_non_prod_env_host("edu-test.example.com"));
        assert!(!is_non_prod_env_host("console.example.com"));

        // Priority ordering: public bucket (200) and Spark UI (400 + Jetty) MUST outrank private 403 bucket.
        let mut pub_bucket = record("prog-1", AssetKind::Subdomain, "open.oss-cn.example.com");
        pub_bucket.dns.ips = vec!["1.1.1.1".into()];
        pub_bucket.liveness = LivenessFacts {
            probed: true,
            alive: true,
            status: Some(200),
            server: Some("AliyunOSS".into()),
            ..Default::default()
        };
        let mut spark_400 = record("prog-1", AssetKind::Subdomain, "sparkui-dev.example.com");
        spark_400.dns.ips = vec!["1.1.1.2".into()];
        spark_400.tech = vec!["Java".into(), "Jetty:9.4".into()];
        spark_400.liveness = LivenessFacts {
            probed: true,
            alive: true,
            status: Some(400),
            title: Some("Error 400 Invalid token".into()),
            server: Some("Jetty(9.4)".into()),
            ..Default::default()
        };
        let mut priv_bucket = record("prog-1", AssetKind::Subdomain, "priv.oss-cn.example.com");
        priv_bucket.dns.ips = vec!["1.1.1.3".into()];
        priv_bucket.liveness = LivenessFacts {
            probed: true,
            alive: true,
            status: Some(403),
            server: Some("AliyunOSS".into()),
            ..Default::default()
        };
        assert!(asset_priority_score(&pub_bucket) > asset_priority_score(&priv_bucket));
        assert!(asset_priority_score(&spark_400) > asset_priority_score(&priv_bucket));

        // Legacy self-heal on load: duplicate sources + legacy dead 400 healed cleanly.
        let tmp = tempfile::tempdir().unwrap();
        let store = DiscoveryStore::new(tmp.path());
        let mut legacy = record("prog-1", AssetKind::Subdomain, "sparkui-test.example.com");
        legacy.sources = vec![
            AssetSource {
                source: "subfinder:thc".into(),
                detail: "old1".into(),
                url: None,
            },
            AssetSource {
                source: "subfinder:thc".into(),
                detail: "old2".into(),
                url: None,
            },
        ];
        legacy.liveness = LivenessFacts {
            probed: true,
            alive: false,
            status: Some(400),
            title: Some("Error 400 Invalid token".into()),
            ..Default::default()
        };
        store.upsert_asset(legacy).unwrap();
        let loaded = store.load_inventory("prog-1").unwrap();
        let rec = loaded.assets.values().next().unwrap();
        assert_eq!(rec.sources.len(), 1);
        assert_eq!(rec.sources[0].detail, "old2");
        assert!(rec.liveness.alive);
        assert!(rec.tags.contains("app_error_400"));
        assert!(rec.tags.contains("non_prod_env"));
    }

    #[test]
    fn endpoint_normalization_priority_cap_tag_filters_and_ghost_case_unlink() {
        assert!(is_known_takeover_cname_target("my-app.github.io"));
        assert!(is_known_takeover_cname_target(
            "old.s3-website-us-east-1.amazonaws.com"
        ));
        assert!(!is_known_takeover_cname_target(
            "www.example.com.cdnedge.net"
        ));
        assert_eq!(
            normalize_discovered_endpoint_path("/auth/login/oauth/${Al}/").as_deref(),
            Some("/auth/login/oauth/{param}/")
        );
        assert_eq!(
            normalize_discovered_endpoint_path("/api/v1/users/${n.userId}/roles/${e}").as_deref(),
            Some("/api/v1/users/{param}/roles/{param}")
        );
        let deduped = normalize_and_cap_discovered_endpoints(vec![
            "/docs/guide".to_string(),
            "/auth/login/oauth/${Al}/".to_string(),
            "/auth/login/oauth/${Cl}/".to_string(),
            "/auth/login/oauth/${El}/".to_string(),
            "/api/v1/admin/users".to_string(),
        ]);
        assert_eq!(deduped.len(), 3);
        assert!(deduped.contains(&"/auth/login/oauth/{param}/".to_string()));
        assert!(deduped.contains(&"/api/v1/admin/users".to_string()));
        assert_eq!(
            deduped
                .iter()
                .filter(|p| p.starts_with("/auth/login/oauth/"))
                .count(),
            1
        );

        let tmp = tempfile::tempdir().unwrap();
        let store = DiscoveryStore::new(tmp.path());
        let mut a1 = record("prog-1", AssetKind::Subdomain, "api-stg.example.com");
        a1.tags.insert("non_prod_env".into());
        a1.tags.insert("sourcemap_exposed".into());
        a1.discovered_endpoints = vec![
            "/auth/login/oauth/${Al}/".into(),
            "/auth/login/oauth/${Cl}/".into(),
        ];
        a1.linked_case_ids.insert("case-alive".into());
        a1.linked_case_ids.insert("case-ghost".into());
        let mut a2 = record("prog-1", AssetKind::Subdomain, "pub.s3.example.com");
        a2.tags.insert("cloud_bucket".into());
        a2.tags.insert("public_listable_bucket".into());
        store.upsert_asset(a1.clone()).unwrap();
        store.upsert_asset(a2).unwrap();

        // Composable tag + exclude_tag + comma-separated OR tag list
        let inv = store.load_inventory("prog-1").unwrap();
        let loaded_a1 = inv.assets.get(&a1.id).unwrap();
        assert_eq!(
            loaded_a1.discovered_endpoints,
            vec!["/auth/login/oauth/{param}/".to_string()]
        );
        let page = inv.query(&InventoryQuery {
            tag: Some("sourcemap_exposed,openapi_exposed".into()),
            exclude_tag: Some("cloud_bucket".into()),
            ..Default::default()
        });
        assert_eq!(page.total_filtered, 1);
        assert_eq!(page.items[0].value, "api-stg.example.com");

        // Unlinking & pruning ghost cases
        assert_eq!(store.unlink_case("prog-1", "case-ghost").unwrap(), 1);
        let inv2 = store.load_inventory("prog-1").unwrap();
        assert!(!inv2.assets[&a1.id].linked_case_ids.contains("case-ghost"));
        assert!(inv2.assets[&a1.id].linked_case_ids.contains("case-alive"));

        let existing = BTreeSet::new();
        assert_eq!(
            store
                .prune_missing_linked_cases("prog-1", &existing)
                .unwrap(),
            1
        );
        let inv3 = store.load_inventory("prog-1").unwrap();
        assert!(inv3.assets[&a1.id].linked_case_ids.is_empty());
    }
}
