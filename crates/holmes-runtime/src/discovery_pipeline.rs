//! 0-Token local Asset Discovery pipeline runner & atomic-part sync engine (`v4.6.7`).
//!
//! Executes managed ProjectDiscovery CLI tools (`subfinder`, `dnsx`, `alterx`, `tlsx`, `httpx`)
//! via fixed argv arrays (zero shell interpolation), falling back cleanly to native Rust
//! discovery adapters whenever a tool is missing or offline.
//!
//! Hard security & scale invariants:
//! 1. **Pre-Probe Public-IP Barrier (SSRF / IMDS Defense)**: every host is DNS-resolved first;
//!    any host resolving to RFC1918, loopback, link-local (`169.254.0.0/16` cloud IMDS), or ULA
//!    is stripped BEFORE invoking `tlsx` or `httpx`.
//! 2. **Wildcard DNS Filtering**: 3 random hex labels are probed per root domain before DNS
//!    brute-force to filter wildcard IP sets.
//! 3. **Shared CDN Certificate Guard**: multi-tenant CDN certificates (>5 distinct root domains
//!    or known CDN/SaaS orgs) are flagged and never emitted as automatic expansion leads.
//! 4. **Atomic Part Sync + Single-Write Batch Upsert**: standardized `NormalizedObservation`
//!    records are flushed to `parts/part-NNNNNN.jsonl` via temp+rename, then ingested into
//!    `DiscoveryStore::upsert_assets_batch` in one atomic disk write (0 LLM tokens).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use futures_util::StreamExt;
use holmes_kernel::{
    AssetConfidence, AssetGateRule, AssetKind, AssetLifecycle, AssetSource, AttributionEvidence,
    BatchUpsertOutcome, DiscoveryPolicy, DiscoveryRunDiff, DiscoveryRunProfile, DiscoveryStore,
    DnsFacts, LivenessFacts, MAX_ASSET_DISCOVERED_ENDPOINTS, MAX_ASSET_TLS_SANS,
    NormalizedObservation, PipelineStageStatus, TargetSpec, UpstreamProxyConfig, WordlistTier,
    evaluate_asset_gate, is_cloud_storage_bucket, is_http_status_alive,
    is_known_takeover_cname_target, is_multi_tenant_cloud_lb_host, is_non_prod_env_host,
    is_wildcard_provider_bucket_host, load_asset_gate_config, load_external_sources_config,
    new_asset_record, unix_millis,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

use crate::discovery::{
    discovery_dns_lookup_batch, discovery_http_probe_batch, discovery_ip_is_public,
    discovery_seeds_allow_host, discovery_subdomain_enum, is_reserved_test_domain,
    normalize_discovery_host,
};
use crate::discovery_external::{
    fofa_search_assets, harvest_spa_static_endpoints, hunter_search_assets,
    probe_public_bucket_and_metadata_leads,
};
use crate::toolchain::{
    ensure_local_resolvers_file, ensure_wordlist_for_tier, resolve_managed_or_path_tool,
    runtime_configs_dir,
};
use crate::{Result, RuntimeError, now_ms};

const PART_BATCH_SIZE: usize = 200;
const MAX_LOCAL_THREADS: u32 = 15;
const MAX_ALTERX_SEEDS: usize = 80;
const MAX_ALTERX_CANDIDATES: usize = 1_500;
const MAX_PROBE_HOSTS: usize = 500;
const MAX_FALLBACK_HTTP_PROBES: usize = 60;
const MAX_RETAINED_JOB_DIRS: usize = 5;
const SPA_HARVEST_LIMIT: usize = 24;
const RECENT_PROBE_FRESH_MS: u64 = 6 * 3600 * 1000;

const SHARED_CDN_ORG_PATTERNS: &[&str] = &[
    "cloudflare",
    "akamai",
    "fastly",
    "cloudfront",
    "amazon",
    "alibaba cloud",
    "aliyun",
    "tencent cloud",
    "qcloud",
    "wangsu",
    "chinanetcenter",
    "cdn77",
    "incapsula",
    "imperva",
    "sucuri",
    "stackpath",
    "edgecast",
    "verizon digital",
    "shopify",
    "heroku",
    "vercel",
    "netlify",
    "github",
    "squarespace",
    "wix",
    "sni.cloudflaressl.com",
    "let's encrypt",
];

/// Extract an approximate registrable root domain (last 2 labels, or last 3 for common ccTLD SLDs).
pub fn approximate_root_domain(host: &str) -> Option<String> {
    let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = clean.split('.').filter(|s| !s.is_empty()).collect();
    if labels.len() < 2 {
        return None;
    }
    let last2 = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
    let multi_part_slds = [
        "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "co.uk", "org.uk", "co.jp", "com.hk",
        "com.tw", "com.sg", "com.au", "com.br", "co.kr",
    ];
    if labels.len() >= 3 && multi_part_slds.contains(&last2.as_str()) {
        Some(format!(
            "{}.{}.{}",
            labels[labels.len() - 3],
            labels[labels.len() - 2],
            labels[labels.len() - 1]
        ))
    } else {
        Some(last2)
    }
}

/// P0 CDN shared-certificate drift guard: returns `true` when a TLS certificate appears to be
/// a multi-tenant CDN/SaaS shared cert that MUST NOT drive automatic cross-domain expansion.
pub fn is_shared_cdn_certificate(org: Option<&str>, sans: &[String]) -> bool {
    if let Some(o) = org {
        let lc = o.to_ascii_lowercase();
        if SHARED_CDN_ORG_PATTERNS.iter().any(|pat| lc.contains(pat)) {
            return true;
        }
    }
    let mut distinct_roots = BTreeSet::new();
    for san in sans {
        let stripped = san.trim().trim_start_matches("*.").to_ascii_lowercase();
        if SHARED_CDN_ORG_PATTERNS
            .iter()
            .any(|pat| stripped.contains(pat))
        {
            return true;
        }
        if let Some(root) = approximate_root_domain(&stripped) {
            distinct_roots.insert(root);
            if distinct_roots.len() > 5 {
                return true;
            }
        }
    }
    false
}

/// Corroborated cross-domain root candidate surfaced by TLS SAN / CNAME inspection.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CrossDomainLead {
    pub root_domain: String,
    pub evidence_kind: String,
    pub detail: String,
    pub corroborated_by_seed: bool,
}

#[derive(Clone, Debug)]
pub struct LocalPipelineRequest {
    pub platform_root: PathBuf,
    pub program_id: String,
    pub run_id: String,
    pub seeds: Vec<TargetSpec>,
    pub domains: Vec<String>,
    pub existing_reprobe_hosts: Vec<String>,
    pub policy: DiscoveryPolicy,
    pub proxy_cfg: Option<UpstreamProxyConfig>,
    pub store: DiscoveryStore,
    pub baseline_run_id: Option<String>,
    /// Optional prefix (e.g. `"job2:"`) when AI Commander dispatches a secondary pipeline job so
    /// stage progress upserts cleanly without overwriting or duplicating the initial job's stages.
    pub stage_prefix: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LocalPipelineReport {
    pub job_id: String,
    pub stages: Vec<PipelineStageStatus>,
    pub batch_outcome: BatchUpsertOutcome,
    pub diff: DiscoveryRunDiff,
    pub wildcard_filtered_count: usize,
    pub private_ip_filtered_count: usize,
    pub shared_cdn_cert_filtered_count: usize,
    #[serde(default)]
    pub blocked_by_gate_count: usize,
    pub candidate_cross_domain_roots: Vec<CrossDomainLead>,
    pub top_live_highlights: Vec<Value>,
    pub tools_used: Vec<String>,
}

#[derive(Default, Clone)]
struct HostAccumulator {
    host: String,
    root_domain: Option<String>,
    dns: DnsFacts,
    liveness: LivenessFacts,
    tech: BTreeSet<String>,
    waf_or_cdn: Option<String>,
    tls_org: Option<String>,
    tls_sans: BTreeSet<String>,
    open_ports: BTreeSet<u16>,
    favicon_mmh3: Option<String>,
    discovered_endpoints: BTreeSet<String>,
    extra_tags: BTreeSet<String>,
    sources: BTreeSet<String>,
    attribution_kind: Option<String>,
    attribution_summary: Option<String>,
    raw_materials: Vec<String>,
    is_private_ip: bool,
    /// True when DNS/liveness were hydrated from a fresh (<6h) inventory record so Stage 4/5/6
    /// save their probe quota for newly discovered and previously unresolved/unprobed assets.
    cached_fresh_probe: bool,
    /// True when this host received new observations during the current pipeline run.
    mutated_this_run: bool,
}

fn push_stage(
    stages: &mut Vec<PipelineStageStatus>,
    stage: &str,
    tool: &str,
    status: &str,
    count: usize,
    detail: impl Into<String>,
) {
    let entry = PipelineStageStatus {
        stage: stage.to_string(),
        tool: tool.to_string(),
        status: status.to_string(),
        count,
        detail: detail.into(),
        updated_at_ms: now_ms(),
    };
    if let Some(existing) = stages.iter_mut().find(|s| s.stage == stage) {
        *existing = entry;
    } else {
        stages.push(entry);
    }
}

fn push_and_persist_stage(
    req: &LocalPipelineRequest,
    stages: &mut Vec<PipelineStageStatus>,
    stage: &str,
    tool: &str,
    status: &str,
    count: usize,
    detail: impl Into<String>,
) {
    let stage_key = match req.stage_prefix.as_deref() {
        Some(pfx) if !pfx.is_empty() => format!("{pfx}{stage}"),
        _ => stage.to_string(),
    };
    let detail_str = detail.into();
    tracing::info!(
        program_id = %req.program_id,
        run_id = %req.run_id,
        stage = %stage_key,
        tool = %tool,
        status = %status,
        count,
        detail = %detail_str,
        "Discovery pipeline stage"
    );
    push_stage(stages, &stage_key, tool, status, count, detail_str.clone());
    let entry = PipelineStageStatus {
        stage: stage_key.clone(),
        tool: tool.to_string(),
        status: status.to_string(),
        count,
        detail: detail_str,
        updated_at_ms: now_ms(),
    };
    let _ = req.store.update_run(&req.program_id, &req.run_id, |r| {
        if let Some(existing) = r.pipeline_stages.iter_mut().find(|s| s.stage == stage_key) {
            *existing = entry.clone();
        } else {
            r.pipeline_stages.push(entry.clone());
        }
        Ok(())
    });
}

const MAX_CLI_STDOUT_BYTES: usize = 16 * 1024 * 1024;
const MAX_CLI_STDERR_BYTES: usize = 4 * 1024;

#[derive(Debug, Default)]
struct CliRunOutput {
    stdout: String,
    stderr: String,
    exit_ok: bool,
    timed_out: bool,
}

fn compact_stderr_hint(stderr: &str) -> Option<String> {
    let line = stderr.lines().map(str::trim).rfind(|l| !l.is_empty())?;
    let clipped: String = line.chars().take(160).collect();
    if clipped.is_empty() {
        None
    } else {
        Some(clipped)
    }
}

/// Run a local CLI tool with optional stdin while streaming stdout and bounded stderr concurrently
/// so that even if the process hits `timeout_secs`, all already-emitted JSONL lines and error
/// diagnostics are preserved.
async fn run_cli_with_stdin(
    bin: &Path,
    args: &[String],
    stdin_payload: Option<&str>,
    timeout_secs: u64,
) -> std::result::Result<CliRunOutput, String> {
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .stdin(if stdin_payload.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn {}: {e}", bin.display()))?;
    if let Some(payload) = stdin_payload
        && let Some(mut stdin) = child.stdin.take()
    {
        let payload_bytes = payload.as_bytes().to_vec();
        tokio::spawn(async move {
            let _ = stdin.write_all(&payload_bytes).await;
            let _ = stdin.shutdown().await;
        });
    }
    let stdout_pipe = child.stdout.take();
    let stdout_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stdout_pipe {
            let mut chunk = [0u8; 8192];
            while let Ok(n) = pipe.read(&mut chunk).await {
                if n == 0 {
                    break;
                }
                let rem = MAX_CLI_STDOUT_BYTES.saturating_sub(buf.len());
                if rem == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n.min(rem)]);
            }
        }
        buf
    });
    let stderr_pipe = child.stderr.take();
    let stderr_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stderr_pipe {
            let mut chunk = [0u8; 2048];
            while let Ok(n) = pipe.read(&mut chunk).await {
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > MAX_CLI_STDERR_BYTES {
                    let excess = buf.len() - MAX_CLI_STDERR_BYTES;
                    buf.drain(0..excess);
                }
            }
        }
        buf
    });

    let wait_res = tokio::time::timeout(Duration::from_secs(timeout_secs), child.wait()).await;
    let (timed_out, exit_ok) = match wait_res {
        Ok(Ok(status)) => (false, status.success()),
        Ok(Err(_)) => (false, false),
        Err(_) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            (true, false)
        }
    };
    let captured_out = tokio::time::timeout(Duration::from_secs(2), stdout_task)
        .await
        .ok()
        .and_then(|r| r.ok())
        .unwrap_or_default();
    let captured_err = tokio::time::timeout(Duration::from_secs(2), stderr_task)
        .await
        .ok()
        .and_then(|r| r.ok())
        .unwrap_or_default();
    let stdout = String::from_utf8_lossy(&captured_out).into_owned();
    let stderr = String::from_utf8_lossy(&captured_err).into_owned();
    if (!exit_ok || timed_out)
        && let Some(hint) = compact_stderr_hint(&stderr)
    {
        tracing::warn!(
            tool = %bin.file_name().and_then(|n| n.to_str()).unwrap_or("cli"),
            timed_out,
            exit_ok,
            stderr_tail = %hint,
            "Local discovery CLI emitted stderr diagnostics"
        );
    }
    if timed_out && stdout.trim().is_empty() {
        let suffix = compact_stderr_hint(&stderr)
            .map(|h| format!(" ({h})"))
            .unwrap_or_default();
        return Err(format!(
            "{} timed out after {timeout_secs}s{suffix}",
            bin.display()
        ));
    }
    Ok(CliRunOutput {
        stdout,
        stderr,
        exit_ok,
        timed_out,
    })
}

/// Read local OS DNS nameservers from `/etc/resolv.conf`, split into `(ipv4, other/ipv6)`.
fn read_system_resolv_conf_nameservers() -> (Vec<String>, Vec<String>) {
    let Ok(content) = fs::read_to_string("/etc/resolv.conf") else {
        return (Vec::new(), Vec::new());
    };
    let mut ipv4 = Vec::new();
    let mut other = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        if parts.next() == Some("nameserver")
            && let Some(ns) = parts.next()
        {
            let clean = ns.trim();
            if clean.is_empty() {
                continue;
            }
            if clean.parse::<std::net::Ipv4Addr>().is_ok() {
                if !ipv4.contains(&clean.to_string()) {
                    ipv4.push(clean.to_string());
                }
            } else if !other.contains(&clean.to_string()) {
                other.push(clean.to_string());
            }
        }
    }
    (ipv4, other)
}

/// Probe which DNS resolver set actually responds over UDP/53 in the current network
/// (handling VPN / router DNS gateways that block direct external UDP/53 and preferring pure IPv4
/// resolvers over link-local IPv6 to keep brute-force and resolution fast).
async fn select_working_dnsx_resolvers(
    dnsx_bin: &Path,
    platform_root: &Path,
    probe_domains: &[String],
    default_resolvers_file: Option<&Path>,
) -> (Option<PathBuf>, String) {
    let mut canary_hosts = Vec::new();
    for d in probe_domains
        .iter()
        .filter(|d| !is_reserved_test_domain(d))
        .take(2)
    {
        canary_hosts.push(d.clone());
        canary_hosts.push(format!("www.{d}"));
    }
    if canary_hosts.is_empty() {
        return (
            default_resolvers_file.map(Path::to_path_buf),
            "default (no live canary domain)".to_string(),
        );
    }
    let stdin_payload = format!("{}\n", canary_hosts.join("\n"));
    let work_dir = platform_root.join("runtime").join("wordlists");
    let _ = fs::create_dir_all(&work_dir);

    let (sys_ipv4, sys_other) = read_system_resolv_conf_nameservers();
    let sys_file = work_dir.join(".resolvers-system-active.txt");

    // 1a. Try system IPv4 nameservers alone first (avoids slow IPv6 link-local timeouts on macOS/LAN).
    if !sys_ipv4.is_empty() && fs::write(&sys_file, format!("{}\n", sys_ipv4.join("\n"))).is_ok() {
        let args = vec![
            "-silent".into(),
            "-json".into(),
            "-a".into(),
            "-resp".into(),
            "-retry".into(),
            "1".into(),
            "-r".into(),
            sys_file.to_string_lossy().into_owned(),
        ];
        if let Ok(res) = run_cli_with_stdin(dnsx_bin, &args, Some(&stdin_payload), 6).await
            && res
                .stdout
                .lines()
                .any(|l| parse_dnsx_json_line(l).is_some())
        {
            return (
                Some(sys_file),
                format!("system IPv4 /etc/resolv.conf [{}]", sys_ipv4.join(",")),
            );
        }
    }

    // 1b. Fall back to combined IPv4 + IPv6 /etc/resolv.conf nameservers if IPv4-only failed.
    if !sys_other.is_empty() {
        let mut combined = sys_ipv4;
        combined.extend(sys_other);
        if fs::write(&sys_file, format!("{}\n", combined.join("\n"))).is_ok() {
            let args = vec![
                "-silent".into(),
                "-json".into(),
                "-a".into(),
                "-resp".into(),
                "-retry".into(),
                "1".into(),
                "-r".into(),
                sys_file.to_string_lossy().into_owned(),
            ];
            if let Ok(res) = run_cli_with_stdin(dnsx_bin, &args, Some(&stdin_payload), 6).await
                && res
                    .stdout
                    .lines()
                    .any(|l| parse_dnsx_json_line(l).is_some())
            {
                return (
                    Some(sys_file),
                    format!("system /etc/resolv.conf [{}]", combined.join(",")),
                );
            }
        }
    }

    // 2. Try curated public resolvers-local.txt next.
    if let Some(rf) = default_resolvers_file {
        let args = vec![
            "-silent".into(),
            "-json".into(),
            "-a".into(),
            "-resp".into(),
            "-retry".into(),
            "1".into(),
            "-r".into(),
            rf.to_string_lossy().into_owned(),
        ];
        if let Ok(res) = run_cli_with_stdin(dnsx_bin, &args, Some(&stdin_payload), 6).await
            && res
                .stdout
                .lines()
                .any(|l| parse_dnsx_json_line(l).is_some())
        {
            return (Some(rf.to_path_buf()), "curated public resolvers".into());
        }
    }

    // 3. Fallback: let dnsx use its own defaults without -r.
    (None, "dnsx built-in defaults".into())
}

/// Prune old `discovery/jobs/job-*` shard directories keeping only the `keep` newest by mtime.
fn prune_old_discovery_jobs(jobs_dir: &Path, keep: usize) {
    let Ok(entries) = fs::read_dir(jobs_dir) else {
        return;
    };
    let mut dirs: Vec<(std::time::SystemTime, PathBuf)> = entries
        .flatten()
        .filter_map(|e| {
            let p = e.path();
            if !p.is_dir() {
                return None;
            }
            let name = p.file_name()?.to_str()?;
            if !name.starts_with("job-") {
                return None;
            }
            let mtime = e
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .unwrap_or(std::time::UNIX_EPOCH);
            Some((mtime, p))
        })
        .collect();
    if dirs.len() <= keep {
        return;
    }
    dirs.sort_by(|a, b| b.0.cmp(&a.0));
    for (_, old_dir) in dirs.into_iter().skip(keep) {
        let _ = fs::remove_dir_all(old_dir);
    }
}

/// Probe 3 random nonexistent labels under `root` to detect Wildcard DNS IPs before brute-force.
pub async fn detect_wildcard_dns_ips(root: &str, timeout_ms: u64) -> BTreeSet<String> {
    let mut wildcard_ips = BTreeSet::new();
    let per_probe = Duration::from_millis(timeout_ms.clamp(1_000, 5_000));
    let mut hit_count = 0usize;
    for idx in 0..3u64 {
        let nonce = blake3::hash(format!("wc:{root}:{}:{idx}", now_ms()).as_bytes()).to_hex();
        let probe = format!("holmes-wc-{}.{root}", &nonce[..14]);
        if let Ok(Ok(addrs)) =
            tokio::time::timeout(per_probe, tokio::net::lookup_host((probe.as_str(), 443))).await
        {
            let mut got = false;
            for a in addrs {
                wildcard_ips.insert(a.ip().to_string());
                got = true;
            }
            if got {
                hit_count += 1;
            }
        }
    }
    if hit_count >= 2 {
        wildcard_ips
    } else {
        BTreeSet::new()
    }
}

fn parse_dnsx_json_line(line: &str) -> Option<(String, DnsFacts)> {
    let v: Value = serde_json::from_str(line.trim()).ok()?;
    let host_raw = v.get("host").and_then(Value::as_str)?;
    let host = normalize_discovery_host(host_raw).ok()?;
    let mut dns = DnsFacts::default();
    for key in ["a", "aaaa"] {
        if let Some(arr) = v.get(key).and_then(Value::as_array) {
            for item in arr.iter().filter_map(Value::as_str) {
                if let Ok(ip) = item.parse::<IpAddr>() {
                    let s = ip.to_string();
                    if !dns.ips.contains(&s) && dns.ips.len() < 32 {
                        dns.ips.push(s);
                    }
                }
            }
        }
    }
    if let Some(arr) = v.get("cname").and_then(Value::as_array)
        && let Some(first) = arr.iter().filter_map(Value::as_str).next()
    {
        let clean = first.trim().trim_end_matches('.').to_ascii_lowercase();
        if !clean.is_empty() {
            dns.cname = Some(clean);
        }
    }
    for (field, target) in [
        ("txt", &mut dns.txt),
        ("ns", &mut dns.ns),
        ("mx", &mut dns.mx),
    ] {
        if let Some(arr) = v.get(field).and_then(Value::as_array) {
            for item in arr.iter().filter_map(Value::as_str).take(24) {
                let clean = item.trim().trim_end_matches('.').to_string();
                if !clean.is_empty() && !target.contains(&clean) {
                    target.push(clean);
                }
            }
        }
    }
    Some((host, dns))
}

fn host_has_non_public_ip(ips: &[String]) -> bool {
    ips.iter().any(|raw| {
        raw.parse::<IpAddr>()
            .map(|ip| !discovery_ip_is_public(ip))
            .unwrap_or(true)
    })
}

fn write_atomic_observation_parts(
    parts_dir: &Path,
    observations: &[NormalizedObservation],
) -> Result<Vec<PathBuf>> {
    fs::create_dir_all(parts_dir)?;
    let mut written = Vec::new();
    for (idx, chunk) in observations.chunks(PART_BATCH_SIZE).enumerate() {
        let part_name = format!("part-{:06}.jsonl", idx + 1);
        let tmp_name = format!(".{part_name}.tmp.{}", now_ms());
        let tmp_path = parts_dir.join(&tmp_name);
        let final_path = parts_dir.join(&part_name);
        let mut f = File::create(&tmp_path)?;
        for obs in chunk {
            let line = serde_json::to_string(obs)?;
            writeln!(f, "{line}")?;
        }
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp_path, &final_path)?;
        written.push(final_path);
    }
    Ok(written)
}

/// Ingest atomic `part-*.jsonl` shards from `parts_dir` into `DiscoveryStore::upsert_assets_batch`
/// with zero-trust local re-verification of scope, exclusions, asset gate, public IPs, and hashes.
pub fn sync_observation_parts_into_store(
    parts_dir: &Path,
    store: &DiscoveryStore,
    program_id: &str,
    run_id: &str,
    seeds: &[TargetSpec],
    gate_rules: &[AssetGateRule],
) -> Result<(BatchUpsertOutcome, usize)> {
    if !parts_dir.is_dir() {
        return Ok((BatchUpsertOutcome::default(), 0));
    }
    let mut part_files: Vec<PathBuf> = fs::read_dir(parts_dir)?
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("part-") && n.ends_with(".jsonl"))
        })
        .collect();
    part_files.sort();

    let mut records = Vec::new();
    let mut blocked_by_gate = 0usize;
    for path in part_files {
        let content = fs::read_to_string(&path)?;
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(obs) = serde_json::from_str::<NormalizedObservation>(trimmed) else {
                continue;
            };
            // Zero-trust local re-verification against seeds, exclude_hosts, asset gate, and public IPs.
            if matches!(obs.kind, AssetKind::Domain | AssetKind::Subdomain)
                && !discovery_seeds_allow_host(seeds, &obs.value)
            {
                continue;
            }
            if !evaluate_asset_gate(
                gate_rules,
                &[],
                obs.kind,
                &obs.value,
                &obs.dns.ips,
                obs.liveness.url.as_deref(),
            )
            .allowed
            {
                blocked_by_gate += 1;
                continue;
            }
            if host_has_non_public_ip(&obs.dns.ips) {
                continue;
            }
            let deterministic = obs
                .attribution_kind
                .as_deref()
                .is_some_and(holmes_kernel::is_deterministic_attribution_kind);
            let conf = if deterministic {
                AssetConfidence::High
            } else if !obs.dns.ips.is_empty() || obs.liveness.alive {
                AssetConfidence::Medium
            } else {
                AssetConfidence::Low
            };
            let Ok(mut rec) = new_asset_record(program_id, obs.kind, &obs.value, conf) else {
                continue;
            };
            rec.root_domain = obs
                .root_domain
                .or_else(|| approximate_root_domain(&obs.value));
            rec.lifecycle = if deterministic {
                AssetLifecycle::Verified
            } else {
                AssetLifecycle::Verifying
            };
            rec.sources.push(AssetSource {
                source: obs.source_tool.clone(),
                detail: format!("local_pipeline:{run_id}"),
                url: None,
            });
            if let (Some(ak), Some(asum)) = (obs.attribution_kind, obs.attribution_summary) {
                let mut hashes = BTreeSet::new();
                if obs.raw_sha256.len() == 64
                    && obs
                        .raw_sha256
                        .bytes()
                        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                {
                    hashes.insert(obs.raw_sha256.clone());
                }
                rec.attribution.push(AttributionEvidence {
                    kind: ak,
                    summary: asum,
                    source_url: None,
                    artifact_hashes: hashes,
                });
            }
            rec.dns = obs.dns;
            rec.liveness = obs.liveness;
            rec.tech = obs.tech;
            rec.waf_or_cdn = obs.waf_or_cdn;
            rec.tls_org = obs.tls_org;
            rec.tls_sans = obs.tls_sans.into_iter().take(MAX_ASSET_TLS_SANS).collect();
            rec.open_ports = obs.open_ports;
            rec.favicon_mmh3 = obs.favicon_mmh3;
            rec.discovered_endpoints = obs
                .discovered_endpoints
                .into_iter()
                .take(MAX_ASSET_DISCOVERED_ENDPOINTS)
                .collect();
            for raw_tag in obs.tags {
                let t = raw_tag.trim().to_string();
                if !t.is_empty() && t.len() <= 64 && rec.tags.len() < 64 {
                    rec.tags.insert(t);
                }
            }
            rec.discovered_by_run_id = Some(run_id.to_string());
            rec.last_seen_ms = obs.observed_at_ms;
            records.push(rec);
        }
    }

    let outcome = store.upsert_assets_batch(program_id, records, Some(run_id))?;
    Ok((outcome, blocked_by_gate))
}

fn seed_matches_token(seeds: &[TargetSpec], token: &str) -> bool {
    let lc = token.trim().to_ascii_lowercase();
    if lc.len() < 3 {
        return false;
    }
    for s in seeds {
        match s {
            TargetSpec::Organization {
                name,
                aliases,
                icp_or_asn,
                ..
            } => {
                if name.to_ascii_lowercase().contains(&lc)
                    || lc.contains(&name.to_ascii_lowercase())
                    || aliases.iter().any(|a| {
                        let al = a.to_ascii_lowercase();
                        !al.is_empty() && (al.contains(&lc) || lc.contains(&al))
                    })
                    || icp_or_asn
                        .as_deref()
                        .is_some_and(|i| !i.is_empty() && lc.contains(&i.to_ascii_lowercase()))
                {
                    return true;
                }
            }
            TargetSpec::DomainWildcard { pattern, .. } => {
                if let Some(base) = pattern.trim().strip_prefix("*.")
                    && lc.contains(&base.to_ascii_lowercase())
                {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

/// Run the full 0-token local discovery pipeline, write atomic JSONL shards, sync directly into
/// `DiscoveryStore::upsert_assets_batch`, persist `DiscoveryRunDiff`, and return a compact report.
pub async fn run_local_discovery_pipeline(
    req: LocalPipelineRequest,
) -> Result<LocalPipelineReport> {
    let job_id = format!(
        "job-{}",
        &blake3::hash(format!("{}:{}:{}", req.program_id, req.run_id, now_ms()).as_bytes())
            .to_hex()[..10]
    );
    let mut stages = Vec::new();
    let mut tools_used = BTreeSet::new();
    let mut acc: BTreeMap<String, HostAccumulator> = BTreeMap::new();
    let mut wildcard_filtered_count = 0usize;
    let mut private_ip_filtered_count = 0usize;
    let mut shared_cdn_cert_filtered_count = 0usize;

    let qps = req.policy.local_rate_limit_qps.clamp(5, 500);
    let threads = MAX_LOCAL_THREADS.min(qps.max(4));
    let dns_threads = qps.clamp(10, 40);
    let timeout_secs = (req.policy.source_timeout_ms / 1000).clamp(15, 120);

    // Load current inventory snapshot once (read-only) so Stage 4/5/6/6d can avoid wasting
    // quota re-probing fresh hosts and achieve rolling coverage over unresolved & unharvested sites.
    let existing_by_host: BTreeMap<String, holmes_kernel::AssetRecord> = req
        .store
        .load_inventory(&req.program_id)
        .map(|inv| {
            inv.assets
                .into_values()
                .map(|rec| (rec.value.clone(), rec))
                .collect()
        })
        .unwrap_or_default();
    let run_start_ms = unix_millis();

    let subfinder_bin = resolve_managed_or_path_tool(&req.platform_root, "subfinder");
    let dnsx_bin = resolve_managed_or_path_tool(&req.platform_root, "dnsx");
    let alterx_bin = resolve_managed_or_path_tool(&req.platform_root, "alterx");
    let tlsx_bin = resolve_managed_or_path_tool(&req.platform_root, "tlsx");
    let httpx_bin = resolve_managed_or_path_tool(&req.platform_root, "httpx");
    let naabu_bin = resolve_managed_or_path_tool(&req.platform_root, "naabu");
    let katana_bin = resolve_managed_or_path_tool(&req.platform_root, "katana");
    let gau_bin = resolve_managed_or_path_tool(&req.platform_root, "gau");
    let default_resolvers_file = ensure_local_resolvers_file(&req.platform_root).ok();
    let gate_cfg = load_asset_gate_config(&req.platform_root).unwrap_or_default();
    let mut blocked_by_gate_count = 0usize;

    let mut clean_domains: Vec<String> = Vec::new();
    let mut seen_d = BTreeSet::new();
    for raw in &req.domains {
        if let Ok(d) = normalize_discovery_host(raw)
            && discovery_seeds_allow_host(&req.seeds, &d)
        {
            if !evaluate_asset_gate(&gate_cfg.rules, &[], AssetKind::Domain, &d, &[], None).allowed
            {
                blocked_by_gate_count += 1;
                continue;
            }
            if seen_d.insert(d.clone()) {
                clean_domains.push(d);
            }
        }
    }

    let (resolvers_file, resolver_source_label) = if let Some(ref dx_bin) = dnsx_bin {
        select_working_dnsx_resolvers(
            dx_bin,
            &req.platform_root,
            &clean_domains,
            default_resolvers_file.as_deref(),
        )
        .await
    } else {
        (default_resolvers_file, "native OS resolver".to_string())
    };

    // ReprobeExisting profile seeds accumulator from existing inventory hosts instead of enum.
    if req.policy.run_profile == DiscoveryRunProfile::ReprobeExisting {
        for raw in &req.existing_reprobe_hosts {
            if let Ok(h) = normalize_discovery_host(raw)
                && discovery_seeds_allow_host(&req.seeds, &h)
            {
                let entry = acc.entry(h.clone()).or_insert_with(|| HostAccumulator {
                    host: h.clone(),
                    root_domain: approximate_root_domain(&h),
                    ..Default::default()
                });
                entry.sources.insert("reprobe_existing".into());
            }
        }
        push_stage(
            &mut stages,
            "reprobe_seed",
            "inventory",
            "completed",
            acc.len(),
            format!(
                "Queued {} existing inventory hosts for 0-token reprobe",
                acc.len()
            ),
        );
    } else {
        // Seed root domains themselves.
        for d in &clean_domains {
            let entry = acc.entry(d.clone()).or_insert_with(|| HostAccumulator {
                host: d.clone(),
                root_domain: Some(d.clone()),
                ..Default::default()
            });
            entry.sources.insert("seed".into());
        }

        // Stage 1: Passive subdomain enumeration (subfinder + Rust multi-source fallback).
        let mut stage1_hits = 0usize;
        for domain in &clean_domains {
            if is_reserved_test_domain(domain) {
                continue;
            }
            let mut domain_found = 0usize;
            if let Some(ref bin) = subfinder_bin {
                tools_used.insert("subfinder".into());
                let mut args = vec![
                    "-d".into(),
                    domain.clone(),
                    "-silent".into(),
                    "-json".into(),
                    "-max-time".into(),
                    "1".into(),
                ];
                let cfg_path =
                    runtime_configs_dir(&req.platform_root).join("subfinder-providers.yaml");
                if cfg_path.is_file() {
                    args.push("-pc".into());
                    args.push(cfg_path.to_string_lossy().into_owned());
                }
                if let Ok(res) = run_cli_with_stdin(bin, &args, None, timeout_secs.max(45)).await {
                    for line in res.stdout.lines() {
                        if let Ok(v) = serde_json::from_str::<Value>(line.trim())
                            && let Some(h_raw) = v.get("host").and_then(Value::as_str)
                            && let Ok(h) = normalize_discovery_host(h_raw)
                            && discovery_seeds_allow_host(&req.seeds, &h)
                        {
                            let src = v
                                .get("source")
                                .and_then(Value::as_str)
                                .unwrap_or("subfinder");
                            let entry = acc.entry(h.clone()).or_insert_with(|| HostAccumulator {
                                host: h.clone(),
                                root_domain: Some(domain.clone()),
                                ..Default::default()
                            });
                            entry.sources.insert(format!("subfinder:{src}"));
                            entry.attribution_kind.get_or_insert_with(|| "ct".into());
                            entry.attribution_summary.get_or_insert_with(|| {
                                format!("Passive discovery via subfinder ({src}) under {domain}")
                            });
                            entry.raw_materials.push(line.trim().to_string());
                            domain_found += 1;
                            stage1_hits += 1;
                            if acc.len() >= req.policy.max_subdomains_per_run as usize {
                                break;
                            }
                        }
                    }
                }
            }
            // Fallback or supplement via built-in multi-source adapter if subfinder absent or sparse.
            if (subfinder_bin.is_none() || domain_found < 5)
                && (req.policy.allow_ct_search || req.policy.allow_alt_sources)
                && let Ok(sub) = discovery_subdomain_enum(
                    domain,
                    200.min(req.policy.max_subdomains_per_run as usize),
                    req.policy.source_timeout_ms,
                    req.policy.allow_ct_search,
                    req.policy.allow_alt_sources,
                    req.proxy_cfg.as_ref(),
                )
                .await
            {
                tools_used.insert("builtin:subdomain_enum".into());
                for h in sub.hosts {
                    if !discovery_seeds_allow_host(&req.seeds, &h) {
                        continue;
                    }
                    let entry = acc.entry(h.clone()).or_insert_with(|| HostAccumulator {
                        host: h.clone(),
                        root_domain: Some(domain.clone()),
                        ..Default::default()
                    });
                    entry.sources.insert("builtin:subdomain_enum".into());
                    entry.attribution_kind.get_or_insert_with(|| "ct".into());
                    entry.attribution_summary.get_or_insert_with(|| {
                        format!(
                            "Passive subdomain enum [{}] under {domain}",
                            sub.sources_used.join(",")
                        )
                    });
                    entry.raw_materials.push(format!("subenum:{h}"));
                    stage1_hits += 1;
                }
            }
        }
        push_and_persist_stage(
            &req,
            &mut stages,
            "passive_enum",
            if subfinder_bin.is_some() {
                "subfinder+builtin"
            } else {
                "builtin:subdomain_enum"
            },
            "completed",
            stage1_hits,
            format!(
                "Enumerated {} unique candidate host(s) across {} root domain(s)",
                acc.len(),
                clean_domains.len()
            ),
        );

        // Stage 1b: Optional external spatial intel (FOFA / Hunter) passive enrichment.
        if req.policy.enable_external_intel
            && let Ok(ext_cfg) = load_external_sources_config(&req.platform_root)
        {
            let mut ext_hits = 0usize;
            for domain in &clean_domains {
                if is_reserved_test_domain(domain) {
                    continue;
                }
                if ext_cfg.fofa.enabled
                    && !ext_cfg.fofa.api_key.trim().is_empty()
                    && let Ok(rows) = fofa_search_assets(
                        &ext_cfg.fofa,
                        &format!("domain=\"{domain}\""),
                        req.proxy_cfg.as_ref(),
                    )
                    .await
                {
                    tools_used.insert("fofa".into());
                    for obs in rows {
                        if matches!(obs.kind, AssetKind::Domain | AssetKind::Subdomain)
                            && discovery_seeds_allow_host(&req.seeds, &obs.value)
                        {
                            let entry =
                                acc.entry(obs.value.clone())
                                    .or_insert_with(|| HostAccumulator {
                                        host: obs.value.clone(),
                                        root_domain: obs
                                            .root_domain
                                            .or_else(|| Some(domain.clone())),
                                        ..Default::default()
                                    });
                            entry.sources.insert("fofa".into());
                            merge_dns(&mut entry.dns, obs.dns);
                            for p in obs.open_ports {
                                entry.open_ports.insert(p);
                            }
                            if obs.favicon_mmh3.is_some() && entry.favicon_mmh3.is_none() {
                                entry.favicon_mmh3 = obs.favicon_mmh3;
                            }
                            if let (Some(ak), Some(asum)) =
                                (obs.attribution_kind, obs.attribution_summary)
                            {
                                entry.attribution_kind = Some(ak);
                                entry.attribution_summary = Some(asum);
                            }
                            entry.raw_materials.push(obs.raw_sha256);
                            ext_hits += 1;
                        }
                    }
                }
                if ext_cfg.hunter.enabled
                    && !ext_cfg.hunter.api_key.trim().is_empty()
                    && let Ok(rows) = hunter_search_assets(
                        &ext_cfg.hunter,
                        &format!("domain.suffix=\"{domain}\""),
                        req.proxy_cfg.as_ref(),
                    )
                    .await
                {
                    tools_used.insert("hunter".into());
                    for obs in rows {
                        if matches!(obs.kind, AssetKind::Domain | AssetKind::Subdomain)
                            && discovery_seeds_allow_host(&req.seeds, &obs.value)
                        {
                            let entry =
                                acc.entry(obs.value.clone())
                                    .or_insert_with(|| HostAccumulator {
                                        host: obs.value.clone(),
                                        root_domain: obs
                                            .root_domain
                                            .or_else(|| Some(domain.clone())),
                                        ..Default::default()
                                    });
                            entry.sources.insert("hunter".into());
                            merge_dns(&mut entry.dns, obs.dns);
                            for p in obs.open_ports {
                                entry.open_ports.insert(p);
                            }
                            for t in obs.tech {
                                entry.tech.insert(t);
                            }
                            if let (Some(ak), Some(asum)) =
                                (obs.attribution_kind, obs.attribution_summary)
                            {
                                entry.attribution_kind = Some(ak);
                                entry.attribution_summary = Some(asum);
                            }
                            entry.raw_materials.push(obs.raw_sha256);
                            ext_hits += 1;
                        }
                    }
                }
            }
            if ext_hits > 0 {
                push_stage(
                    &mut stages,
                    "external_intel",
                    "fofa+hunter",
                    "completed",
                    ext_hits,
                    format!("Merged {ext_hits} observation(s) from FOFA/Hunter"),
                );
            }
        }

        // Stage 2: Active DNS wordlist brute-force with mandatory Wildcard DNS detection
        // (bounded 3-way concurrency across root domains to slash multi-domain latency).
        let mut wildcard_by_root: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        if req.policy.allow_dns_enum && req.policy.wordlist_tier != WordlistTier::Off {
            let wl_path = ensure_wordlist_for_tier(&req.platform_root, req.policy.wordlist_tier)
                .ok()
                .flatten();
            let active_domains: Vec<String> = clean_domains
                .iter()
                .filter(|d| !is_reserved_test_domain(d))
                .cloned()
                .collect();
            if !active_domains.is_empty() {
                push_and_persist_stage(
                    &req,
                    &mut stages,
                    "dns_bruteforce",
                    if dnsx_bin.is_some() {
                        "dnsx"
                    } else {
                        "builtin:dns_lookup_batch"
                    },
                    "running",
                    0,
                    format!(
                        "Brute-forcing {} domain(s) with tier={} [resolver: {}]",
                        active_domains.len(),
                        req.policy.wordlist_tier.as_str(),
                        resolver_source_label
                    ),
                );
            }
            let brute_timeout_secs = if req.policy.run_profile == DiscoveryRunProfile::Incremental {
                45
            } else {
                90
            };
            let per_domain_qps = (qps / active_domains.len().clamp(1, 3) as u32).max(15);
            let per_domain_threads = (dns_threads / active_domains.len().clamp(1, 3) as u32).max(8);

            struct BruteDomainOutcome {
                domain: String,
                wc_ips: BTreeSet<String>,
                hits: Vec<(String, DnsFacts, String, String)>,
                wc_filtered: usize,
                warn: Option<String>,
                used_tool: Option<&'static str>,
            }
            let domain_results: Vec<BruteDomainOutcome> =
                futures_util::stream::iter(active_domains.into_iter().map(|domain| {
                    let dnsx_bin = dnsx_bin.clone();
                    let wl_path = wl_path.clone();
                    let resolvers_file = resolvers_file.clone();
                    let seeds = req.seeds.clone();
                    let proxy_cfg = req.proxy_cfg.clone();
                    let tier_str = req.policy.wordlist_tier.as_str().to_string();
                    let probe_timeout_ms = req.policy.http_probe_timeout_ms;
                    async move {
                        let wc_ips = detect_wildcard_dns_ips(&domain, probe_timeout_ms).await;
                        let mut hits = Vec::new();
                        let mut wc_filtered = 0usize;
                        let mut warn = None;
                        let mut used_tool = None;
                        if let (Some(bin), Some(wl)) = (&dnsx_bin, &wl_path) {
                            used_tool = Some("dnsx");
                            let mut args = vec![
                                "-d".into(),
                                domain.clone(),
                                "-w".into(),
                                wl.to_string_lossy().into_owned(),
                                "-silent".into(),
                                "-json".into(),
                                "-a".into(),
                                "-resp".into(),
                                "-retry".into(),
                                "1".into(),
                                "-rl".into(),
                                per_domain_qps.to_string(),
                                "-t".into(),
                                per_domain_threads.to_string(),
                            ];
                            if let Some(ref rf) = resolvers_file {
                                args.push("-r".into());
                                args.push(rf.to_string_lossy().into_owned());
                            }
                            match run_cli_with_stdin(bin, &args, None, brute_timeout_secs).await {
                                Ok(res) => {
                                    if (res.timed_out || !res.exit_ok)
                                        && let Some(h) = compact_stderr_hint(&res.stderr)
                                    {
                                        warn = Some(h);
                                    }
                                    for line in res.stdout.lines() {
                                        if let Some((host, dns)) = parse_dnsx_json_line(line) {
                                            if !discovery_seeds_allow_host(&seeds, &host) {
                                                continue;
                                            }
                                            if !wc_ips.is_empty()
                                                && !dns.ips.is_empty()
                                                && dns.ips.iter().all(|ip| wc_ips.contains(ip))
                                            {
                                                wc_filtered += 1;
                                                continue;
                                            }
                                            hits.push((
                                                host,
                                                dns,
                                                format!("dnsx:wordlist:{tier_str}"),
                                                line.trim().to_string(),
                                            ));
                                        }
                                    }
                                }
                                Err(e) => warn = Some(e),
                            }
                        } else if let Some(wl) = &wl_path
                            && let Ok(content) = fs::read_to_string(wl)
                        {
                            used_tool = Some("builtin:dns_lookup_batch");
                            let probes: Vec<String> = content
                                .lines()
                                .map(str::trim)
                                .filter(|l| !l.is_empty())
                                .take(40)
                                .map(|p| format!("{p}.{domain}"))
                                .filter(|h| discovery_seeds_allow_host(&seeds, h))
                                .collect();
                            let items = discovery_dns_lookup_batch(
                                &probes,
                                false,
                                probe_timeout_ms,
                                proxy_cfg.as_ref(),
                            )
                            .await;
                            for item in items {
                                if item.ok
                                    && let Some(dns) = item.dns
                                {
                                    if !wc_ips.is_empty()
                                        && !dns.ips.is_empty()
                                        && dns.ips.iter().all(|ip| wc_ips.contains(ip))
                                    {
                                        wc_filtered += 1;
                                        continue;
                                    }
                                    let raw = format!("dns:{}", item.host);
                                    hits.push((item.host, dns, "builtin:dns_wordlist".into(), raw));
                                }
                            }
                        }
                        BruteDomainOutcome {
                            domain,
                            wc_ips,
                            hits,
                            wc_filtered,
                            warn,
                            used_tool,
                        }
                    }
                }))
                .buffer_unordered(3)
                .collect()
                .await;

            let mut brute_hits = 0usize;
            let mut brute_warn: Option<String> = None;
            for BruteDomainOutcome {
                domain,
                wc_ips,
                hits,
                wc_filtered,
                warn,
                used_tool,
            } in domain_results
            {
                if !wc_ips.is_empty() {
                    wildcard_by_root.insert(domain.clone(), wc_ips);
                }
                wildcard_filtered_count += wc_filtered;
                if brute_warn.is_none() {
                    brute_warn = warn;
                }
                if let Some(t) = used_tool {
                    tools_used.insert(t.into());
                }
                for (host, dns, src, raw_line) in hits {
                    let entry = acc.entry(host.clone()).or_insert_with(|| HostAccumulator {
                        host: host.clone(),
                        root_domain: Some(domain.clone()),
                        ..Default::default()
                    });
                    entry.sources.insert(src);
                    merge_dns(&mut entry.dns, dns);
                    entry
                        .attribution_kind
                        .get_or_insert_with(|| "dns_zone".into());
                    entry
                        .attribution_summary
                        .get_or_insert_with(|| format!("DNS wordlist resolution under {domain}"));
                    entry.raw_materials.push(raw_line);
                    brute_hits += 1;
                }
            }
            let warn_suffix = brute_warn
                .map(|w| format!(" · warn: {w}"))
                .unwrap_or_default();
            push_and_persist_stage(
                &req,
                &mut stages,
                "dns_bruteforce",
                if dnsx_bin.is_some() {
                    "dnsx"
                } else {
                    "builtin:dns_lookup_batch"
                },
                "completed",
                brute_hits,
                format!(
                    "Tier={} resolved {} host(s), filtered {} wildcard hit(s) [resolver: {}]{}",
                    req.policy.wordlist_tier.as_str(),
                    brute_hits,
                    wildcard_filtered_count,
                    resolver_source_label,
                    warn_suffix
                ),
            );
        }

        // Stage 3: alterx smart permutation generation -> dnsx verification.
        // Never feed cloud object-storage bucket subdomains into alterx: wildcard storage zones
        // (*.tos-cn-*, *.oss-cn-*, *.s3.*) resolve every mutated bucket name and return noisy 404s.
        if req.policy.enable_alterx
            && req.policy.allow_dns_enum
            && let (Some(ax_bin), Some(dx_bin)) = (&alterx_bin, &dnsx_bin)
        {
            let seed_subs: Vec<String> = acc
                .values()
                .filter(|e| {
                    !is_reserved_test_domain(&e.host)
                        && !is_wildcard_provider_bucket_host(&e.host)
                        && !is_cloud_storage_bucket(
                            &e.host,
                            e.liveness.server.as_deref(),
                            e.dns.cname.as_deref(),
                        )
                })
                .take(MAX_ALTERX_SEEDS)
                .map(|e| e.host.clone())
                .collect();
            if !seed_subs.is_empty() {
                tools_used.insert("alterx".into());
                push_and_persist_stage(
                    &req,
                    &mut stages,
                    "alterx_permute",
                    "alterx+dnsx",
                    "running",
                    0,
                    format!(
                        "Permuting {} non-bucket seed host(s) with alterx",
                        seed_subs.len()
                    ),
                );
                let stdin_text = format!("{}\n", seed_subs.join("\n"));
                let mut alterx_resolved = 0usize;
                if let Ok(permuted_res) =
                    run_cli_with_stdin(ax_bin, &["-silent".into()], Some(&stdin_text), 30).await
                {
                    let cands: Vec<String> = permuted_res
                        .stdout
                        .lines()
                        .filter_map(|l| normalize_discovery_host(l).ok())
                        .filter(|h| {
                            !acc.contains_key(h)
                                && !is_wildcard_provider_bucket_host(h)
                                && discovery_seeds_allow_host(&req.seeds, h)
                        })
                        .take(MAX_ALTERX_CANDIDATES)
                        .collect();
                    if !cands.is_empty() {
                        let cand_in = format!("{}\n", cands.join("\n"));
                        let mut args = vec![
                            "-silent".into(),
                            "-json".into(),
                            "-a".into(),
                            "-resp".into(),
                            "-retry".into(),
                            "1".into(),
                            "-rl".into(),
                            qps.to_string(),
                            "-t".into(),
                            dns_threads.to_string(),
                        ];
                        if let Some(ref rf) = resolvers_file {
                            args.push("-r".into());
                            args.push(rf.to_string_lossy().into_owned());
                        }
                        if let Ok(dx_res) =
                            run_cli_with_stdin(dx_bin, &args, Some(&cand_in), 60).await
                        {
                            for line in dx_res.stdout.lines() {
                                if let Some((host, dns)) = parse_dnsx_json_line(line) {
                                    let root = approximate_root_domain(&host);
                                    if let Some(ref r) = root
                                        && let Some(wc) = wildcard_by_root.get(r)
                                        && !dns.ips.is_empty()
                                        && dns.ips.iter().all(|ip| wc.contains(ip))
                                    {
                                        wildcard_filtered_count += 1;
                                        continue;
                                    }
                                    let entry = acc.entry(host.clone()).or_insert_with(|| {
                                        HostAccumulator {
                                            host: host.clone(),
                                            root_domain: root,
                                            ..Default::default()
                                        }
                                    });
                                    entry.sources.insert("alterx+dnsx".into());
                                    merge_dns(&mut entry.dns, dns);
                                    entry
                                        .attribution_kind
                                        .get_or_insert_with(|| "dns_zone".into());
                                    entry.attribution_summary.get_or_insert_with(|| {
                                        "Resolved altered subdomain permutation via alterx+dnsx"
                                            .into()
                                    });
                                    entry.raw_materials.push(line.trim().to_string());
                                    alterx_resolved += 1;
                                }
                            }
                        }
                    }
                }
                push_and_persist_stage(
                    &req,
                    &mut stages,
                    "alterx_permute",
                    "alterx+dnsx",
                    "completed",
                    alterx_resolved,
                    format!("Resolved {alterx_resolved} permuted subdomain(s)"),
                );
            }
        }
    }

    // On Full / Incremental runs, backfill up to 300 previously-discovered unresolved/unprobed
    // inventory hosts so historical DNS/HTTP blind spots shrink rapidly across runs.
    if req.policy.run_profile != DiscoveryRunProfile::ReprobeExisting
        && !req.existing_reprobe_hosts.is_empty()
    {
        for raw in req.existing_reprobe_hosts.iter().take(300) {
            if let Ok(h) = normalize_discovery_host(raw)
                && !is_reserved_test_domain(&h)
                && discovery_seeds_allow_host(&req.seeds, &h)
            {
                let entry = acc.entry(h.clone()).or_insert_with(|| HostAccumulator {
                    host: h.clone(),
                    root_domain: approximate_root_domain(&h),
                    ..Default::default()
                });
                entry.sources.insert("inventory_backfill".into());
            }
        }
    }

    // Also hydrate fresh (<6h) already-probed live portals from existing inventory so Stage 4/5/6
    // don't waste probe quota re-checking them, while Stage 6d (rolling SPA JS harvester) can still
    // discover unharvested React/Vue portals from the full live inventory!
    let mut skipped_fresh_dns = 0usize;
    if req.policy.run_profile != DiscoveryRunProfile::ReprobeExisting {
        for (host, existing) in &existing_by_host {
            let is_fresh = existing.liveness.probed
                && existing.liveness.checked_at_ms > 0
                && run_start_ms.saturating_sub(existing.liveness.checked_at_ms)
                    < RECENT_PROBE_FRESH_MS;
            if let Some(entry) = acc.get_mut(host) {
                if is_fresh && !existing.dns.ips.is_empty() && entry.dns.ips.is_empty() {
                    merge_dns(&mut entry.dns, existing.dns.clone());
                    entry.liveness = existing.liveness.clone();
                    for t in &existing.tech {
                        entry.tech.insert(t.clone());
                    }
                    if entry.waf_or_cdn.is_none() {
                        entry.waf_or_cdn = existing.waf_or_cdn.clone();
                    }
                    if entry.tls_org.is_none() {
                        entry.tls_org = existing.tls_org.clone();
                    }
                    for ep in &existing.discovered_endpoints {
                        entry.discovered_endpoints.insert(ep.clone());
                    }
                    entry.cached_fresh_probe = true;
                    skipped_fresh_dns += 1;
                }
            } else if existing.liveness.alive
                && existing.liveness.url.is_some()
                && existing.discovered_endpoints.is_empty()
                && !is_cloud_storage_bucket(
                    host,
                    existing.liveness.server.as_deref(),
                    existing.dns.cname.as_deref(),
                )
                && !existing.dns.ips.is_empty()
                && !host_has_non_public_ip(&existing.dns.ips)
                && discovery_seeds_allow_host(&req.seeds, host)
            {
                // Pull unharvested live web portals from inventory into `acc` strictly for Stage 6d
                // rolling SPA harvesting without re-burning DNS/HTTP probe slots.
                let mut entry = HostAccumulator {
                    host: host.clone(),
                    root_domain: existing.root_domain.clone(),
                    dns: existing.dns.clone(),
                    liveness: existing.liveness.clone(),
                    waf_or_cdn: existing.waf_or_cdn.clone(),
                    tls_org: existing.tls_org.clone(),
                    cached_fresh_probe: true,
                    ..Default::default()
                };
                for t in &existing.tech {
                    entry.tech.insert(t.clone());
                }
                acc.insert(host.clone(), entry);
            }
        }
    }

    // Stage 4: DNS resolution + P0 Public-IP Pre-Probe SSRF/IMDS Gate.
    let mut dns_stage_warn: Option<String> = None;
    if req.policy.allow_dns_enum {
        let mut unresolved_candidates: Vec<String> = acc
            .iter()
            .filter(|(h, a)| {
                !is_reserved_test_domain(h) && a.dns.ips.is_empty() && !a.cached_fresh_probe
            })
            .map(|(h, _)| h.clone())
            .collect();
        // Smart Stage 4 quota priority:
        // 1. Root domains first
        // 2. Brand-new hosts not yet in inventory ahead of old unresolved leads
        // 3. Non-cloud-storage hosts ahead of bulk object-storage bucket subdomains
        // 4. Shallower & shorter hostnames first
        unresolved_candidates.sort_by(|a, b| {
            let a_root = clean_domains.contains(a);
            let b_root = clean_domains.contains(b);
            let a_new = !existing_by_host.contains_key(a);
            let b_new = !existing_by_host.contains_key(b);
            let a_bucket = is_cloud_storage_bucket(a, None, None);
            let b_bucket = is_cloud_storage_bucket(b, None, None);
            b_root
                .cmp(&a_root)
                .then_with(|| b_new.cmp(&a_new))
                .then_with(|| a_bucket.cmp(&b_bucket))
                .then_with(|| a.matches('.').count().cmp(&b.matches('.').count()))
                .then_with(|| a.len().cmp(&b.len()))
                .then_with(|| a.cmp(b))
        });
        let to_resolve: Vec<String> = unresolved_candidates
            .into_iter()
            .take(MAX_PROBE_HOSTS)
            .collect();
        if !to_resolve.is_empty() {
            let mut dnsx_resolved_any = 0usize;
            if let Some(ref dx_bin) = dnsx_bin {
                tools_used.insert("dnsx".into());
                let stdin_text = format!("{}\n", to_resolve.join("\n"));
                let mut args = vec![
                    "-silent".into(),
                    "-json".into(),
                    "-a".into(),
                    "-cname".into(),
                    "-resp".into(),
                    "-retry".into(),
                    "1".into(),
                    "-rl".into(),
                    qps.to_string(),
                    "-t".into(),
                    dns_threads.to_string(),
                ];
                if let Some(ref rf) = resolvers_file {
                    args.push("-r".into());
                    args.push(rf.to_string_lossy().into_owned());
                }
                match run_cli_with_stdin(dx_bin, &args, Some(&stdin_text), 120).await {
                    Ok(res) => {
                        if (res.timed_out || !res.exit_ok)
                            && let Some(h) = compact_stderr_hint(&res.stderr)
                        {
                            dns_stage_warn = Some(h);
                        }
                        for line in res.stdout.lines() {
                            if let Some((host, dns)) = parse_dnsx_json_line(line)
                                && let Some(entry) = acc.get_mut(&host)
                            {
                                if !dns.ips.is_empty() {
                                    dnsx_resolved_any += 1;
                                }
                                merge_dns(&mut entry.dns, dns);
                                entry
                                    .attribution_kind
                                    .get_or_insert_with(|| "dns_zone".into());
                                entry.attribution_summary.get_or_insert_with(|| {
                                    "Verified DNS resolution via dnsx".into()
                                });
                                entry.raw_materials.push(line.trim().to_string());
                            }
                        }
                    }
                    Err(e) => {
                        dns_stage_warn = Some(e);
                    }
                }
            }
            // Automatic native OS DNS fallback/supplement if dnsx was absent OR resolved < 15%
            // of the batch (e.g. strict UDP/53 firewall or slow gateway resolver).
            let dnsx_sparse = dnsx_resolved_any == 0
                || (to_resolve.len() >= 10 && dnsx_resolved_any * 100 / to_resolve.len() < 15);
            if dnsx_bin.is_none() || dnsx_sparse {
                let remaining: Vec<String> = to_resolve
                    .iter()
                    .filter(|h| acc.get(*h).is_some_and(|e| e.dns.ips.is_empty()))
                    .take(150)
                    .cloned()
                    .collect();
                if !remaining.is_empty() {
                    tools_used.insert("builtin:dns_lookup_batch".into());
                    for chunk in remaining.chunks(50) {
                        let items = discovery_dns_lookup_batch(
                            chunk,
                            true,
                            req.policy.http_probe_timeout_ms,
                            req.proxy_cfg.as_ref(),
                        )
                        .await;
                        for item in items {
                            if item.ok
                                && let Some(dns) = item.dns
                                && let Some(entry) = acc.get_mut(&item.host)
                            {
                                merge_dns(&mut entry.dns, dns);
                                entry
                                    .attribution_kind
                                    .get_or_insert_with(|| "dns_zone".into());
                                entry
                                    .attribution_summary
                                    .get_or_insert_with(|| "Verified DNS resolution".into());
                                entry.raw_materials.push(format!("dns:{}", item.host));
                            }
                        }
                    }
                }
            }
        }
    }

    // Enforce P0 Public-IP Gate BEFORE tlsx / httpx so internal/IMDS targets are never touched.
    // Skip recently-probed cached hosts on Full/Incremental runs so probe capacity focuses on new
    // & previously unprobed public hosts.
    let mut public_hosts_for_probing = Vec::new();
    for entry in acc.values_mut() {
        if !entry.dns.ips.is_empty() {
            if host_has_non_public_ip(&entry.dns.ips) {
                entry.is_private_ip = true;
                private_ip_filtered_count += 1;
            } else if !entry.cached_fresh_probe && public_hosts_for_probing.len() < MAX_PROBE_HOSTS
            {
                public_hosts_for_probing.push(entry.host.clone());
            }
        }
    }
    let dns_warn_suffix = dns_stage_warn
        .map(|w| format!(" · warn: {w}"))
        .unwrap_or_default();
    let fresh_note = if skipped_fresh_dns > 0 {
        format!(" ({skipped_fresh_dns} fresh <6h reused)")
    } else {
        String::new()
    };
    push_and_persist_stage(
        &req,
        &mut stages,
        "dns_public_gate",
        if dnsx_bin.is_some() {
            "dnsx"
        } else {
            "builtin:dns"
        },
        "completed",
        public_hosts_for_probing.len(),
        format!(
            "{} public resolved host(s) cleared for probing{}; {} private/IMDS host(s) blocked [resolver: {}]{}",
            public_hosts_for_probing.len(),
            fresh_note,
            private_ip_filtered_count,
            resolver_source_label,
            dns_warn_suffix
        ),
    );

    // Stage 5: tlsx TLS certificate SAN / Organization inspection (with CDN shared-cert filter).
    let mut candidate_leads_map: BTreeMap<String, CrossDomainLead> = BTreeMap::new();
    let known_roots: BTreeSet<String> = clean_domains
        .iter()
        .filter_map(|d| approximate_root_domain(d))
        .collect();
    if req.policy.enable_tlsx
        && let Some(ref tx_bin) = tlsx_bin
        && !public_hosts_for_probing.is_empty()
    {
        tools_used.insert("tlsx".into());
        let stdin_text = format!("{}\n", public_hosts_for_probing.join("\n"));
        let args = vec![
            "-silent".into(),
            "-json".into(),
            "-c".into(),
            threads.to_string(),
            "-timeout".into(),
            "5".into(),
        ];
        let mut tls_hits = 0usize;
        let mut tls_warn: Option<String> = None;
        match run_cli_with_stdin(tx_bin, &args, Some(&stdin_text), 90).await {
            Ok(res) => {
                if (res.timed_out || !res.exit_ok)
                    && let Some(h) = compact_stderr_hint(&res.stderr)
                {
                    tls_warn = Some(h);
                }
                for line in res.stdout.lines() {
                    let Ok(v) = serde_json::from_str::<Value>(line.trim()) else {
                        continue;
                    };
                    let Some(h_raw) = v.get("host").and_then(Value::as_str) else {
                        continue;
                    };
                    let Ok(host) = normalize_discovery_host(h_raw) else {
                        continue;
                    };
                    let org = v
                        .get("subject_org")
                        .and_then(|o| {
                            o.as_array()
                                .and_then(|a| a.first().and_then(Value::as_str))
                                .or_else(|| o.as_str())
                        })
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty());
                    let sans: Vec<String> = v
                        .get("subject_an")
                        .and_then(Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(Value::as_str)
                                .map(|s| s.trim().to_ascii_lowercase())
                                .filter(|s| !s.is_empty())
                                .collect()
                        })
                        .unwrap_or_default();

                    let shared_cdn = is_shared_cdn_certificate(org.as_deref(), &sans);
                    if shared_cdn {
                        shared_cdn_cert_filtered_count += 1;
                    }
                    if let Some(entry) = acc.get_mut(&host) {
                        tls_hits += 1;
                        if let Some(ref o) = org {
                            entry.tls_org = Some(o.clone());
                        }
                        if !shared_cdn {
                            for s in sans.iter().take(MAX_ASSET_TLS_SANS) {
                                entry.tls_sans.insert(s.clone());
                            }
                            if let Some(ref o) = org
                                && seed_matches_token(&req.seeds, o)
                            {
                                entry.attribution_kind = Some("certificate".into());
                                entry.attribution_summary =
                                    Some(format!("TLS certificate org: {o}"));
                            }
                            // Collect non-CDN cross-domain SAN root candidates.
                            for s in &sans {
                                let clean = s.trim_start_matches("*.");
                                if let Some(root) = approximate_root_domain(clean)
                                    && !known_roots.contains(&root)
                                {
                                    let corroborated = org
                                        .as_deref()
                                        .is_some_and(|o| seed_matches_token(&req.seeds, o))
                                        || seed_matches_token(&req.seeds, &root);
                                    // Multi-tenant cloud LBs (*.nlb.*, *.alb.*, *.elb.*, *.slb.*)
                                    // frequently serve third-party customer certificates; suppress
                                    // uncorroborated tenant SANs so they do not pollute expansion leads.
                                    if !corroborated && is_multi_tenant_cloud_lb_host(&host) {
                                        continue;
                                    }
                                    candidate_leads_map.entry(root.clone()).or_insert(
                                        CrossDomainLead {
                                            root_domain: root,
                                            evidence_kind: "tls_san".into(),
                                            detail: format!(
                                                "SAN on {host} (org={})",
                                                org.as_deref().unwrap_or("unknown")
                                            ),
                                            corroborated_by_seed: corroborated,
                                        },
                                    );
                                }
                            }
                        }
                        entry.raw_materials.push(line.trim().to_string());
                    }
                }
            }
            Err(e) => {
                tls_warn = Some(e);
            }
        }
        let tls_warn_suffix = tls_warn
            .filter(|_| tls_hits == 0)
            .map(|w| format!(" · warn: {w}"))
            .unwrap_or_default();
        push_and_persist_stage(
            &req,
            &mut stages,
            "tlsx_cert_inspect",
            "tlsx",
            "completed",
            tls_hits,
            format!(
                "Inspected {tls_hits} TLS cert(s); ignored {shared_cdn_cert_filtered_count} shared CDN cert(s){tls_warn_suffix}"
            ),
        );
    }

    // Collect cross-domain CNAME leads too (e.g. example.com -> example-cloud.com).
    for entry in acc.values() {
        if let Some(ref cname) = entry.dns.cname
            && let Some(root) = approximate_root_domain(cname)
            && !known_roots.contains(&root)
            && !SHARED_CDN_ORG_PATTERNS.iter().any(|p| root.contains(p))
            && seed_matches_token(&req.seeds, &root)
        {
            candidate_leads_map
                .entry(root.clone())
                .or_insert(CrossDomainLead {
                    root_domain: root,
                    evidence_kind: "cname".into(),
                    detail: format!("{} CNAME -> {cname}", entry.host),
                    corroborated_by_seed: true,
                });
        }
    }

    // Stage 5b: Optional `naabu` port discovery (passive Shodan InternetDB + lightweight TCP connect).
    if req.policy.enable_port_scan
        && let Some(ref nb_bin) = naabu_bin
        && !public_hosts_for_probing.is_empty()
    {
        tools_used.insert("naabu".into());
        let port_hosts: Vec<String> = public_hosts_for_probing.iter().take(60).cloned().collect();
        let stdin_text = format!("{}\n", port_hosts.join("\n"));
        // Use passive InternetDB lookup first (zero active packets) plus bounded non-root TCP connect.
        let args = vec![
            "-silent".into(),
            "-json".into(),
            "-s".into(),
            "c".into(),
            "-top-ports".into(),
            "100".into(),
            "-rate".into(),
            qps.min(100).to_string(),
            "-c".into(),
            threads.min(10).to_string(),
            "-timeout".into(),
            "3000".into(),
        ];
        let mut port_hits = 0usize;
        if let Ok(res) = run_cli_with_stdin(nb_bin, &args, Some(&stdin_text), 90).await {
            for line in res.stdout.lines() {
                let Ok(v) = serde_json::from_str::<Value>(line.trim()) else {
                    continue;
                };
                let host_raw = v
                    .get("host")
                    .and_then(Value::as_str)
                    .or_else(|| v.get("ip").and_then(Value::as_str));
                let port = v
                    .get("port")
                    .and_then(Value::as_u64)
                    .and_then(|p| u16::try_from(p).ok());
                if let (Some(hr), Some(p)) = (host_raw, port)
                    && let Ok(host) = normalize_discovery_host(hr)
                    && let Some(entry) = acc.get_mut(&host)
                {
                    if entry.open_ports.insert(p) {
                        port_hits += 1;
                    }
                    entry.sources.insert("naabu".into());
                    entry.raw_materials.push(line.trim().to_string());
                }
            }
        }
        push_stage(
            &mut stages,
            "naabu_ports",
            "naabu",
            "completed",
            port_hits,
            format!(
                "Discovered {port_hits} open port(s) across {} public host(s)",
                port_hosts.len()
            ),
        );
    }

    // Stage 6: httpx liveness, title, tech-detect, favicon, CDN/WAF fingerprinting (or native fallback).
    // Follows up to 2 safe same-host redirects (`-fhr -maxr 2`) so portals redirecting `/` -> `/home`
    // or `/ui/index.html` get fingerprinted, and feeds non-80/443 `naabu` ports into httpx as `host:port`.
    let mut alive_hits = 0usize;
    if req.policy.allow_http_probe && !public_hosts_for_probing.is_empty() {
        if let Some(ref hx_bin) = httpx_bin {
            tools_used.insert("httpx".into());
            let mut httpx_targets = public_hosts_for_probing.clone();
            let mut extra_port_targets = 0usize;
            for h in &public_hosts_for_probing {
                if extra_port_targets >= 60 {
                    break;
                }
                if let Some(entry) = acc.get(h) {
                    for &p in &entry.open_ports {
                        if p != 80 && p != 443 && extra_port_targets < 60 {
                            httpx_targets.push(format!("{h}:{p}"));
                            extra_port_targets += 1;
                        }
                    }
                }
            }
            let stdin_text = format!("{}\n", httpx_targets.join("\n"));
            let probe_secs = (req.policy.http_probe_timeout_ms / 1000).clamp(3, 20);
            let args = vec![
                "-silent".into(),
                "-json".into(),
                "-status-code".into(),
                "-title".into(),
                "-server".into(),
                "-tech-detect".into(),
                "-favicon".into(),
                "-cdn".into(),
                "-location".into(),
                "-no-color".into(),
                "-fhr".into(),
                "-maxr".into(),
                "2".into(),
                "-timeout".into(),
                probe_secs.to_string(),
                "-rl".into(),
                qps.to_string(),
                "-t".into(),
                threads.to_string(),
            ];
            if let Ok(res) = run_cli_with_stdin(hx_bin, &args, Some(&stdin_text), 120).await {
                for line in res.stdout.lines() {
                    let Ok(v) = serde_json::from_str::<Value>(line.trim()) else {
                        continue;
                    };
                    let input_raw = v
                        .get("input")
                        .and_then(Value::as_str)
                        .or_else(|| v.get("host").and_then(Value::as_str));
                    let Some(raw_in) = input_raw else {
                        continue;
                    };
                    let (host_part, explicit_port) = match raw_in.rsplit_once(':') {
                        Some((h, p)) if p.parse::<u16>().is_ok() => (h, p.parse::<u16>().ok()),
                        _ => (raw_in, None),
                    };
                    let Ok(host) = normalize_discovery_host(host_part) else {
                        continue;
                    };
                    let Some(entry) = acc.get_mut(&host) else {
                        continue;
                    };
                    let status = v
                        .get("status_code")
                        .and_then(Value::as_u64)
                        .map(|s| s as u16);
                    let title = v
                        .get("title")
                        .and_then(Value::as_str)
                        .map(|s| s.trim().chars().take(200).collect::<String>())
                        .filter(|s| !s.is_empty());
                    let server = v
                        .get("webserver")
                        .and_then(Value::as_str)
                        .map(|s| s.trim().chars().take(120).collect::<String>())
                        .filter(|s| !s.is_empty());
                    let has_tech = v
                        .get("tech")
                        .and_then(Value::as_array)
                        .is_some_and(|a| !a.is_empty());
                    let alive = is_http_status_alive(
                        status,
                        title.is_some() || server.is_some() || has_tech,
                    );
                    let url_out = v.get("url").and_then(Value::as_str).map(ToOwned::to_owned);
                    let is_non_std_port = explicit_port.is_some_and(|p| p != 80 && p != 443);
                    if let Some(p) = explicit_port {
                        entry.open_ports.insert(p);
                    }
                    // If this came from a secondary non-80/443 port and the primary web port is
                    // already alive, record the alt-port URL in discovered_endpoints rather than
                    // clobbering primary liveness.
                    if is_non_std_port && entry.liveness.alive {
                        if alive && let Some(ref u) = url_out {
                            entry.discovered_endpoints.insert(u.clone());
                            entry.mutated_this_run = true;
                        }
                    } else {
                        if alive {
                            alive_hits += 1;
                        }
                        entry.liveness = LivenessFacts {
                            probed: true,
                            alive,
                            status,
                            title,
                            url: url_out,
                            server,
                            redirect_location: v
                                .get("location")
                                .and_then(Value::as_str)
                                .map(|s| s.trim().chars().take(300).collect::<String>())
                                .filter(|s| !s.is_empty()),
                            checked_at_ms: unix_millis(),
                        };
                        entry.mutated_this_run = true;
                    }
                    if let Some(arr) = v.get("tech").and_then(Value::as_array) {
                        for t in arr.iter().filter_map(Value::as_str).take(24) {
                            let clean = t.trim();
                            if !clean.is_empty() {
                                entry.tech.insert(clean.to_string());
                            }
                        }
                    }
                    if let Some(cdn) = v
                        .get("cdn_name")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        entry.waf_or_cdn = Some(cdn.to_string());
                    }
                    if let Some(fav) = v
                        .get("favicon")
                        .and_then(|x| {
                            x.as_str()
                                .map(ToOwned::to_owned)
                                .or_else(|| x.as_i64().map(|n| n.to_string()))
                        })
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                    {
                        entry.favicon_mmh3 = Some(fav);
                    }
                    entry.raw_materials.push(line.trim().to_string());
                }
            }
        } else {
            tools_used.insert("builtin:http_probe_batch".into());
            let urls: Vec<String> = public_hosts_for_probing
                .iter()
                .take(MAX_FALLBACK_HTTP_PROBES)
                .map(|h| format!("https://{h}/"))
                .collect();
            for chunk in urls.chunks(20) {
                let items = discovery_http_probe_batch(
                    chunk,
                    req.policy.http_probe_timeout_ms,
                    req.proxy_cfg.as_ref(),
                )
                .await;
                for item in items {
                    if let Some(live) = item.liveness
                        && let Some(host) = crate::discovery::url_asset_host(&item.url)
                        && let Some(entry) = acc.get_mut(&host)
                    {
                        if live.alive {
                            alive_hits += 1;
                        }
                        entry.liveness = live;
                        entry.raw_materials.push(format!("http:{}", item.url));
                    }
                }
            }
        }
        push_and_persist_stage(
            &req,
            &mut stages,
            "http_fingerprint",
            if httpx_bin.is_some() {
                "httpx"
            } else {
                "builtin:http_probe_batch"
            },
            "completed",
            alive_hits,
            format!(
                "Probed {} public host(s); {} alive",
                public_hosts_for_probing.len(),
                alive_hits
            ),
        );
    }

    // Collect top alive public web origins for optional gau / katana / SPA JS harvesting:
    // 1. Exclude cloud object storage buckets (XML/static blobs, not SPA web portals)
    // 2. Prioritize UNHARVESTED sites ahead of already-harvested sites for rolling 100% coverage
    // 3. Within each tier, prefer HTTP 200 HTML portals with titles/JS frameworks over 3xx/4xx APIs.
    let mut alive_candidates: Vec<&HostAccumulator> = acc
        .values()
        .filter(|e| {
            !e.is_private_ip
                && e.liveness.alive
                && e.liveness.url.is_some()
                && !is_cloud_storage_bucket(
                    &e.host,
                    e.liveness.server.as_deref(),
                    e.dns.cname.as_deref(),
                )
        })
        .collect();
    let has_frontend_tech = |e: &HostAccumulator| -> bool {
        e.tech.iter().any(|t| {
            let lc = t.to_ascii_lowercase();
            [
                "react", "vue", "next", "nuxt", "angular", "svelte", "vite", "webpack", "lodash",
            ]
            .iter()
            .any(|kw| lc.contains(kw))
        })
    };
    alive_candidates.sort_by(|a, b| {
        let a_done = !a.discovered_endpoints.is_empty()
            || existing_by_host
                .get(&a.host)
                .is_some_and(|ex| !ex.discovered_endpoints.is_empty());
        let b_done = !b.discovered_endpoints.is_empty()
            || existing_by_host
                .get(&b.host)
                .is_some_and(|ex| !ex.discovered_endpoints.is_empty());
        let rank = |e: &HostAccumulator| -> u8 {
            match (
                e.liveness.status,
                e.liveness.title.is_some(),
                has_frontend_tech(e),
            ) {
                (Some(200), true, true) => 0,
                (Some(200), true, false) => 1,
                (Some(200), false, true) => 2,
                (Some(200), false, false) => 3,
                (Some(s), _, _) if (200..300).contains(&s) => 4,
                (Some(s), _, _) if (300..400).contains(&s) => 5,
                _ => 6,
            }
        };
        a_done
            .cmp(&b_done)
            .then_with(|| rank(a).cmp(&rank(b)))
            .then_with(|| a.host.cmp(&b.host))
    });
    let alive_origins: Vec<String> = alive_candidates
        .into_iter()
        .filter_map(|e| e.liveness.url.clone())
        .take(SPA_HARVEST_LIMIT)
        .collect();

    // Stage 6b: Optional `gau` passive historical URL/endpoint collection (0 active packets).
    if req.policy.enable_gau
        && let Some(ref g_bin) = gau_bin
        && !clean_domains.is_empty()
    {
        tools_used.insert("gau".into());
        let mut gau_endpoints = 0usize;
        let stdin_text = format!(
            "{}\n",
            clean_domains
                .iter()
                .filter(|d| !is_reserved_test_domain(d))
                .take(4)
                .cloned()
                .collect::<Vec<_>>()
                .join("\n")
        );
        if !stdin_text.trim().is_empty() {
            let args = vec![
                "--subs".into(),
                "--threads".into(),
                "4".into(),
                "--timeout".into(),
                "20".into(),
            ];
            if let Ok(res) = run_cli_with_stdin(g_bin, &args, Some(&stdin_text), 45).await {
                for line in res.stdout.lines().take(500) {
                    let Ok(parsed) = url::Url::parse(line.trim()) else {
                        continue;
                    };
                    let Some(host_raw) = parsed.host_str() else {
                        continue;
                    };
                    let Ok(host) = normalize_discovery_host(host_raw) else {
                        continue;
                    };
                    if !discovery_seeds_allow_host(&req.seeds, &host) {
                        continue;
                    }
                    let path = parsed.path().trim();
                    let is_api_like = path.len() > 1
                        && !path.ends_with(".png")
                        && !path.ends_with(".jpg")
                        && !path.ends_with(".css")
                        && !path.ends_with(".svg")
                        && !path.ends_with(".woff2");
                    if let Some(entry) = acc.get_mut(&host) {
                        if is_api_like
                            && entry.discovered_endpoints.len() < MAX_ASSET_DISCOVERED_ENDPOINTS
                            && entry.discovered_endpoints.insert(path.to_string())
                        {
                            gau_endpoints += 1;
                        }
                        entry.sources.insert("gau".into());
                    }
                }
            }
        }
        push_stage(
            &mut stages,
            "gau_history",
            "gau",
            "completed",
            gau_endpoints,
            format!("Collected {gau_endpoints} historical path(s) via gau"),
        );
    }

    // Stage 6c: Optional `katana` bounded crawler + JS endpoint extractor on alive sites.
    if req.policy.enable_katana
        && req.policy.allow_http_probe
        && let Some(ref kt_bin) = katana_bin
        && !alive_origins.is_empty()
    {
        tools_used.insert("katana".into());
        let stdin_text = format!(
            "{}\n",
            alive_origins
                .iter()
                .take(8)
                .cloned()
                .collect::<Vec<_>>()
                .join("\n")
        );
        let args = vec![
            "-silent".into(),
            "-jsonl".into(),
            "-jc".into(),
            "-d".into(),
            "2".into(),
            "-c".into(),
            threads.min(8).to_string(),
            "-rl".into(),
            qps.min(50).to_string(),
            "-timeout".into(),
            "8".into(),
        ];
        let mut kt_endpoints = 0usize;
        if let Ok(res) = run_cli_with_stdin(kt_bin, &args, Some(&stdin_text), 75).await {
            for line in res.stdout.lines().take(600) {
                let Ok(v) = serde_json::from_str::<Value>(line.trim()) else {
                    continue;
                };
                let ep_url = v
                    .get("request")
                    .and_then(|r| r.get("endpoint"))
                    .and_then(Value::as_str)
                    .or_else(|| v.get("endpoint").and_then(Value::as_str));
                let Some(raw_u) = ep_url else {
                    continue;
                };
                let Ok(parsed) = url::Url::parse(raw_u) else {
                    continue;
                };
                let Some(host_raw) = parsed.host_str() else {
                    continue;
                };
                let Ok(host) = normalize_discovery_host(host_raw) else {
                    continue;
                };
                let path = parsed.path().trim();
                if path.len() > 1
                    && let Some(entry) = acc.get_mut(&host)
                    && entry.discovered_endpoints.len() < MAX_ASSET_DISCOVERED_ENDPOINTS
                    && entry.discovered_endpoints.insert(path.to_string())
                {
                    entry.sources.insert("katana".into());
                    kt_endpoints += 1;
                }
            }
        }
        push_stage(
            &mut stages,
            "katana_crawl",
            "katana",
            "completed",
            kt_endpoints,
            format!("Extracted {kt_endpoints} crawled/JS endpoint(s) via katana"),
        );
    }

    // Stage 6d: Optional native SPA Webpack/Vite lazy JS chunk static harvester (ARTEX api-recon).
    // Also auto-activates as a smooth fallback whenever `enable_katana` was requested but the
    // external `katana` binary is missing or crashed (`v4.6.9`).
    let katana_fallback_spa = req.policy.enable_katana && katana_bin.is_none();
    if (req.policy.enable_spa_js_harvest || katana_fallback_spa)
        && req.policy.allow_http_probe
        && !alive_origins.is_empty()
    {
        tools_used.insert("builtin:spa_js_harvester".into());
        if katana_fallback_spa {
            push_and_persist_stage(
                &req,
                &mut stages,
                "katana_fallback",
                "builtin:spa_js_harvester",
                "completed",
                0,
                "External `katana` unavailable/crashed; automatically falling back to built-in SPA JS harvester",
            );
        }
        let harvested = harvest_spa_static_endpoints(
            &alive_origins,
            req.policy.http_probe_timeout_ms,
            req.proxy_cfg.as_ref(),
        )
        .await;
        let mut spa_endpoints = 0usize;
        let mut spa_scripts = 0usize;
        let mut spa_sourcemaps = 0usize;
        for site in harvested {
            spa_scripts += site.scripts_fetched;
            if let Some(entry) = acc.get_mut(&site.host) {
                entry.sources.insert("spa_js_harvester".into());
                for ep in site.api_endpoints {
                    if entry.discovered_endpoints.insert(ep) {
                        spa_endpoints += 1;
                        entry.mutated_this_run = true;
                    }
                }
                for sm in site.sourcemap_urls {
                    entry.extra_tags.insert("sourcemap_exposed".into());
                    entry.discovered_endpoints.insert(sm);
                    entry.mutated_this_run = true;
                    spa_sourcemaps += 1;
                }
            }
        }
        let sm_note = if spa_sourcemaps > 0 {
            format!(", {spa_sourcemaps} verified SourceMap(s)")
        } else {
            String::new()
        };
        push_and_persist_stage(
            &req,
            &mut stages,
            "spa_js_harvest",
            "builtin:spa_js_harvester",
            "completed",
            spa_endpoints,
            format!(
                "Harvested {spa_scripts} JS chunk(s) and extracted {spa_endpoints} normalized SPA API endpoint(s){sm_note}"
            ),
        );
    }

    // Stage 6e: Lightweight P0 Red-Team Verification (dangling CNAME / takeover leads, verified
    // anonymous XML ListBucket check on 200 cloud buckets, and verified OpenAPI/OIDC/robots probes).
    {
        let mut takeover_hits = 0usize;
        let mut bucket_200_origins = Vec::new();
        for entry in acc.values_mut() {
            if entry.is_private_ip {
                continue;
            }
            let is_bucket = is_cloud_storage_bucket(
                &entry.host,
                entry.liveness.server.as_deref(),
                entry.dns.cname.as_deref(),
            );
            if is_bucket && entry.liveness.status == Some(200) {
                if let Some(ref u) = entry.liveness.url {
                    bucket_200_origins.push(u.clone());
                } else {
                    bucket_200_origins.push(format!("https://{}/", entry.host));
                }
            }
            if is_bucket
                && entry.liveness.status == Some(404)
                && !is_wildcard_provider_bucket_host(&entry.host)
                && entry
                    .dns
                    .cname
                    .as_deref()
                    .is_some_and(is_known_takeover_cname_target)
            {
                if entry.extra_tags.insert("bucket_404_takeover_lead".into()) {
                    entry.mutated_this_run = true;
                    takeover_hits += 1;
                }
            } else if !entry.liveness.alive
                && let Some(ref cname) = entry.dns.cname
                && is_known_takeover_cname_target(cname)
                && let Some(cname_root) = approximate_root_domain(cname)
                && !known_roots.contains(&cname_root)
                && (matches!(entry.liveness.status, Some(404 | 502 | 503))
                    || (entry.dns.ips.is_empty() && entry.liveness.status.is_none()))
                && entry.extra_tags.insert("takeover_lead".into())
            {
                entry.mutated_this_run = true;
                takeover_hits += 1;
            }
        }
        let mut listable_buckets = 0usize;
        let mut meta_hits_count = 0usize;
        if req.policy.allow_http_probe
            && (!bucket_200_origins.is_empty() || !alive_origins.is_empty())
        {
            let verified = probe_public_bucket_and_metadata_leads(
                &bucket_200_origins,
                &alive_origins,
                req.policy.http_probe_timeout_ms,
                req.proxy_cfg.as_ref(),
            )
            .await;
            for bhost in verified.public_listable_buckets {
                if let Some(entry) = acc.get_mut(&bhost) {
                    entry.extra_tags.insert("public_listable_bucket".into());
                    entry.mutated_this_run = true;
                    listable_buckets += 1;
                }
            }
            for (mhost, path, tag) in verified.metadata_hits {
                if let Some(entry) = acc.get_mut(&mhost) {
                    entry.extra_tags.insert(tag.to_string());
                    entry.discovered_endpoints.insert(path);
                    entry.mutated_this_run = true;
                    meta_hits_count += 1;
                }
            }
        }
        if takeover_hits > 0 || listable_buckets > 0 || meta_hits_count > 0 {
            push_and_persist_stage(
                &req,
                &mut stages,
                "redteam_verify_leads",
                "builtin:lead_verifier",
                "completed",
                takeover_hits + listable_buckets + meta_hits_count,
                format!(
                    "{listable_buckets} verified listable bucket(s), {takeover_hits} takeover lead(s), {meta_hits_count} OpenAPI/OIDC/robots hit(s)"
                ),
            );
        }
    }

    // Stage 7: Emit NormalizedObservations into atomic part shards & sync into DiscoveryStore.
    let now = unix_millis();
    let mut observations = Vec::new();
    for entry in acc.values() {
        if entry.is_private_ip {
            continue;
        }
        // Skip cached inventory portals that were pulled in purely for rolling SPA check and had
        // zero new observations this run.
        if entry.cached_fresh_probe && !entry.mutated_this_run && entry.sources.is_empty() {
            continue;
        }
        let kind = if clean_domains.contains(&entry.host) {
            AssetKind::Domain
        } else {
            AssetKind::Subdomain
        };
        let raw_concat = if entry.raw_materials.is_empty() {
            format!("obs:{}:{}", entry.host, now)
        } else {
            entry.raw_materials.join("\n")
        };
        let raw_sha256 = blake3::hash(raw_concat.as_bytes()).to_hex().to_string();
        let src_label = if entry.sources.is_empty() {
            "local_pipeline".to_string()
        } else {
            entry.sources.iter().cloned().collect::<Vec<_>>().join(",")
        };
        let mut auto_tags = Vec::new();
        let is_bucket = is_cloud_storage_bucket(
            &entry.host,
            entry.liveness.server.as_deref(),
            entry.dns.cname.as_deref(),
        );
        if is_bucket {
            auto_tags.push("cloud_bucket".to_string());
            if entry.liveness.status == Some(200) {
                auto_tags.push("public_bucket_200".to_string());
            }
        }
        if entry.liveness.alive && matches!(entry.liveness.status, Some(400 | 422 | 500)) {
            auto_tags.push("app_error_400".to_string());
        }
        if is_non_prod_env_host(&entry.host) {
            auto_tags.push("non_prod_env".to_string());
        }
        for t in &entry.extra_tags {
            if !auto_tags.contains(t) {
                auto_tags.push(t.clone());
            }
        }
        observations.push(NormalizedObservation {
            source_tool: src_label,
            kind,
            value: entry.host.clone(),
            root_domain: entry.root_domain.clone(),
            dns: entry.dns.clone(),
            liveness: entry.liveness.clone(),
            tech: entry.tech.iter().cloned().collect(),
            waf_or_cdn: entry.waf_or_cdn.clone(),
            tls_org: entry.tls_org.clone(),
            tls_sans: entry.tls_sans.iter().cloned().collect(),
            open_ports: entry.open_ports.iter().copied().collect(),
            favicon_mmh3: entry.favicon_mmh3.clone(),
            discovered_endpoints: holmes_kernel::normalize_and_cap_discovered_endpoints(
                &entry.discovered_endpoints,
            ),
            tags: auto_tags,
            attribution_kind: entry.attribution_kind.clone(),
            attribution_summary: entry.attribution_summary.clone(),
            raw_sha256,
            observed_at_ms: now,
        });
    }

    let jobs_dir = req
        .store
        .discovery_dir(&req.program_id)
        .map_err(|e| RuntimeError::Denied(e.to_string()))?
        .join("jobs");
    let parts_dir = jobs_dir.join(&job_id).join("parts");
    let part_paths = write_atomic_observation_parts(&parts_dir, &observations)?;
    let (batch_outcome, sync_gate_blocked) = sync_observation_parts_into_store(
        &parts_dir,
        &req.store,
        &req.program_id,
        &req.run_id,
        &req.seeds,
        &gate_cfg.rules,
    )
    .map_err(|e| RuntimeError::Denied(e.to_string()))?;
    blocked_by_gate_count += sync_gate_blocked;
    prune_old_discovery_jobs(&jobs_dir, MAX_RETAINED_JOB_DIRS);

    let total_after = req
        .store
        .load_inventory(&req.program_id)
        .map(|i| i.assets.len())
        .unwrap_or(0);
    let diff = batch_outcome.into_run_diff(&req.run_id, req.baseline_run_id.clone(), total_after);
    let _ = req.store.save_run_diff(&req.program_id, &diff);

    push_stage(
        &mut stages,
        "atomic_sync",
        "sync_engine",
        "completed",
        batch_outcome.created_ids.len() + batch_outcome.updated_ids.len(),
        format!(
            "Synced {} part shard(s): +{} new, ~{} updated, {} high-signal delta(s)",
            part_paths.len(),
            batch_outcome.created_ids.len(),
            batch_outcome.updated_ids.len(),
            diff.high_signal_changes
        ),
    );

    let mut top_live: Vec<Value> = acc
        .values()
        .filter(|e| !e.is_private_ip && e.liveness.alive)
        .take(30)
        .map(|e| {
            json!({
                "host": e.host,
                "status": e.liveness.status,
                "title": e.liveness.title,
                "server": e.liveness.server,
                "tech": e.tech.iter().take(6).cloned().collect::<Vec<_>>(),
                "waf_or_cdn": e.waf_or_cdn,
            })
        })
        .collect();
    top_live.truncate(30);

    Ok(LocalPipelineReport {
        job_id,
        stages,
        batch_outcome,
        diff,
        wildcard_filtered_count,
        private_ip_filtered_count,
        shared_cdn_cert_filtered_count,
        blocked_by_gate_count,
        candidate_cross_domain_roots: candidate_leads_map.into_values().collect(),
        top_live_highlights: top_live,
        tools_used: tools_used.into_iter().collect(),
    })
}

fn merge_dns(dst: &mut DnsFacts, src: DnsFacts) {
    for ip in src.ips {
        if !dst.ips.contains(&ip) && dst.ips.len() < 32 {
            dst.ips.push(ip);
        }
    }
    if dst.cname.is_none() {
        dst.cname = src.cname;
    }
    for t in src.txt {
        if !dst.txt.contains(&t) && dst.txt.len() < 24 {
            dst.txt.push(t);
        }
    }
    for n in src.ns {
        if !dst.ns.contains(&n) && dst.ns.len() < 24 {
            dst.ns.push(n);
        }
    }
    for m in src.mx {
        if !dst.mx.contains(&m) && dst.mx.len() < 24 {
            dst.mx.push(m);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_cdn_cert_guard_blocks_cloudflare_and_multi_tenant_certs() {
        assert!(is_shared_cdn_certificate(
            Some("Cloudflare, Inc."),
            &["a.example.com".into()]
        ));
        assert!(is_shared_cdn_certificate(
            None,
            &[
                "a.one.com".into(),
                "b.two.com".into(),
                "c.three.com".into(),
                "d.four.com".into(),
                "e.five.com".into(),
                "f.six.com".into(),
            ]
        ));
        assert!(!is_shared_cdn_certificate(
            Some("Acme Corporation"),
            &["*.acme.com".into(), "*.acme-cloud.com".into()]
        ));
    }

    #[test]
    fn atomic_part_sync_enforces_exclude_hosts_and_blocks_imds_private_ips() {
        let tmp = tempfile::tempdir().unwrap();
        let store = DiscoveryStore::new(tmp.path());
        let parts_dir = tmp.path().join("parts");
        let seeds = vec![TargetSpec::DomainWildcard {
            pattern: "*.acme.example".into(),
            exclude_hosts: vec!["blocked.acme.example".into()],
            notes: None,
        }];
        let hash = blake3::hash(b"obs-proof").to_hex().to_string();
        let obs = vec![
            // Valid public host
            NormalizedObservation {
                source_tool: "dnsx".into(),
                kind: AssetKind::Subdomain,
                value: "api.acme.example".into(),
                root_domain: Some("acme.example".into()),
                dns: DnsFacts {
                    ips: vec!["93.184.216.34".into()],
                    ..Default::default()
                },
                liveness: LivenessFacts {
                    probed: true,
                    alive: true,
                    status: Some(200),
                    title: Some("Acme API".into()),
                    checked_at_ms: 1000,
                    ..Default::default()
                },
                tech: vec!["Nginx".into()],
                waf_or_cdn: None,
                tls_org: Some("Acme Corp".into()),
                tls_sans: vec!["api.acme.example".into()],
                open_ports: vec![443],
                favicon_mmh3: Some("123456".into()),
                discovered_endpoints: vec!["/api/v1/health".into()],
                tags: vec!["non_prod_env".into()],
                attribution_kind: Some("dns_zone".into()),
                attribution_summary: Some("dnsx resolved".into()),
                raw_sha256: hash.clone(),
                observed_at_ms: 1000,
            },
            // Excluded host MUST be dropped
            NormalizedObservation {
                source_tool: "subfinder".into(),
                kind: AssetKind::Subdomain,
                value: "blocked.acme.example".into(),
                root_domain: Some("acme.example".into()),
                dns: DnsFacts {
                    ips: vec!["93.184.216.34".into()],
                    ..Default::default()
                },
                liveness: LivenessFacts::default(),
                tech: Vec::new(),
                waf_or_cdn: None,
                tls_org: None,
                tls_sans: Vec::new(),
                open_ports: Vec::new(),
                favicon_mmh3: None,
                discovered_endpoints: Vec::new(),
                tags: Vec::new(),
                attribution_kind: None,
                attribution_summary: None,
                raw_sha256: hash.clone(),
                observed_at_ms: 1000,
            },
            // Cloud IMDS 169.254.169.254 host MUST be dropped
            NormalizedObservation {
                source_tool: "dnsx".into(),
                kind: AssetKind::Subdomain,
                value: "imds.acme.example".into(),
                root_domain: Some("acme.example".into()),
                dns: DnsFacts {
                    ips: vec!["169.254.169.254".into()],
                    ..Default::default()
                },
                liveness: LivenessFacts::default(),
                tech: Vec::new(),
                waf_or_cdn: None,
                tls_org: None,
                tls_sans: Vec::new(),
                open_ports: Vec::new(),
                favicon_mmh3: None,
                discovered_endpoints: Vec::new(),
                tags: Vec::new(),
                attribution_kind: None,
                attribution_summary: None,
                raw_sha256: hash,
                observed_at_ms: 1000,
            },
        ];

        let paths = write_atomic_observation_parts(&parts_dir, &obs).unwrap();
        assert_eq!(paths.len(), 1);
        let (outcome, blocked) = sync_observation_parts_into_store(
            &parts_dir,
            &store,
            "prog-1",
            "disc-1",
            &seeds,
            &holmes_kernel::default_builtin_asset_gate_rules(),
        )
        .unwrap();
        assert_eq!(blocked, 0);
        assert_eq!(outcome.created_ids.len(), 1);
        let inv = store.load_inventory("prog-1").unwrap();
        assert_eq!(inv.assets.len(), 1);
        let saved = inv.assets.values().next().unwrap();
        assert_eq!(saved.value, "api.acme.example");
        assert_eq!(saved.lifecycle, AssetLifecycle::Verified);
        assert_eq!(saved.tech, vec!["Nginx"]);
        assert_eq!(saved.tls_org.as_deref(), Some("Acme Corp"));
        assert!(!saved.attribution[0].artifact_hashes.is_empty());
    }
}
