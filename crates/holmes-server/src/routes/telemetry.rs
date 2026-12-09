//! LLM trace inspection, sidecar caching, wire dedup scanning, and `V41TelemetrySummary`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::UNIX_EPOCH;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use holmes_agent::UsageSnapshot;
use holmes_kernel::{CaseOverview, CaseState, CaseStore, ExecutionStatus, GoalStatus};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::api_err;
use crate::AppState;

#[derive(Clone, Default, Serialize, Deserialize)]
struct PersistedTraceStats {
    #[serde(default)]
    stats_version: u32,
    #[serde(default)]
    scanned_bytes: u64,
    #[serde(default)]
    first_line_sig: String,
    #[serde(default)]
    llm_calls: u64,
    #[serde(default)]
    llm_errors: u64,
    #[serde(default)]
    read_only_turns: u64,
    #[serde(default)]
    compactions: u64,
    #[serde(default)]
    tool_calls: u64,
    #[serde(default)]
    tool_errors: u64,
    #[serde(default)]
    policy_denials: u64,
    #[serde(default)]
    folded_outputs: u64,
    #[serde(default)]
    total_input_tokens: u64,
    #[serde(default)]
    total_output_tokens: u64,
    #[serde(default)]
    total_cached_input_tokens: u64,
    #[serde(default)]
    aborted_stream_retries: u64,
    #[serde(default)]
    est_aborted_input_tokens: u64,
    #[serde(default)]
    est_aborted_output_tokens: u64,
    #[serde(default)]
    by_actor: BTreeMap<String, [u64; 5]>,
}

const TRACE_STATS_SCHEMA_VERSION: u32 = 5;

const V41_BUDGET_TARGET_TOKENS: u64 = 3_700_000;

static TRACE_STATS_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn is_local_read_only_tool(name: &str) -> bool {
    matches!(
        name.trim(),
        "fs_read"
            | "fs_list"
            | "fs_search"
            | "search_traffic"
            | "read_endpoint_coverage"
            | "read_blackboard"
            | "read_scoped_lens"
            | "list_findings_detail"
            | "search_mind_palace"
            | "query_estate_graph"
            | "read_artifact"
    )
}

fn round_pct_1dp(numerator: u64, denominator: u64) -> f64 {
    if denominator == 0 {
        0.0
    } else {
        let clamped = numerator.min(denominator);
        (((clamped as f64) * 1000.0) / (denominator as f64)).round() / 10.0
    }
}

/// True when a `tool_exec` error reflects normal `BoundaryPolicy` / `RiskGate` / `Origin-Pinning` /
/// `Operator ban` / `IntelGuard` enforcement rather than a broken tool or malformed schema (`#94` Item 7).
pub fn is_policy_denial_trace(v: &Value) -> bool {
    let preview = v
        .get("error_preview")
        .and_then(Value::as_str)
        .or_else(|| v.get("error").and_then(Value::as_str))
        .unwrap_or("");
    if preview.is_empty() {
        return false;
    }
    let lc = preview.to_ascii_lowercase();
    lc.contains("boundarypolicy")
        || lc.contains("outside authorized case scope")
        || lc.contains("out-of-scope")
        || lc.contains("out of scope")
        || lc.contains("risk gate")
        || lc.contains("riskgate")
        || lc.contains("denied by operator")
        || lc.contains("approval denied")
        || lc.contains("approval timed out")
        || lc.contains("requires interactive approval")
        || lc.contains("origin-pinning")
        || lc.contains("origin pinning")
        || lc.contains("operator ban")
        || lc.contains("hard ban")
        || lc.contains("banned by operator")
        || lc.contains("blocked by operator")
        || lc.contains("deny rule")
        || lc.contains("intelguard")
        || lc.contains("external intel has been ingested")
        || lc.contains("role permission denied")
        || lc.contains("zero-touch seed guard")
}

impl PersistedTraceStats {
    fn absorb_value(&mut self, v: &Value) {
        let kind = v["kind"].as_str().unwrap_or_default();
        let actor_id = v["actor_id"].as_str().unwrap_or("unknown").to_string();
        match kind {
            "llm_call" => {
                self.llm_calls += 1;
                let inp = v["input_tokens"].as_u64().unwrap_or(0);
                let out = v["output_tokens"].as_u64().unwrap_or(0);
                let cached_inp = v["cached_input_tokens"].as_u64().unwrap_or(0);
                let has_err = v["error"].as_str().is_some();
                self.total_input_tokens += inp;
                self.total_output_tokens += out;
                self.total_cached_input_tokens += cached_inp;
                self.aborted_stream_retries += v["aborted_stream_retries"].as_u64().unwrap_or(0);
                self.est_aborted_input_tokens +=
                    v["est_aborted_input_tokens"].as_u64().unwrap_or(0);
                self.est_aborted_output_tokens +=
                    v["est_aborted_output_tokens"].as_u64().unwrap_or(0);
                if v["compacted"].as_bool().unwrap_or(false) {
                    self.compactions += 1;
                }
                if has_err {
                    self.llm_errors += 1;
                } else if let Some(tcs) = v.get("tool_calls").and_then(Value::as_array)
                    && !tcs.is_empty()
                    && tcs
                        .iter()
                        .all(|item| item.as_str().is_some_and(is_local_read_only_tool))
                {
                    self.read_only_turns += 1;
                }
                let e = self.by_actor.entry(actor_id).or_default();
                e[0] += 1;
                e[1] += inp;
                e[2] += out;
                if has_err {
                    e[3] += 1;
                }
                e[4] += cached_inp;
            }
            "tool_exec" => {
                self.tool_calls += 1;
                if v["is_error"].as_bool().unwrap_or(false) {
                    if is_policy_denial_trace(v) {
                        self.policy_denials += 1;
                    } else {
                        self.tool_errors += 1;
                    }
                }
                if v["folded"].as_bool().unwrap_or(false) {
                    self.folded_outputs += 1;
                }
            }
            _ => {}
        }
    }

    fn absorb_line(&mut self, line: &str) {
        for v in holmes_agent::parse_trace_json_line_lossless(line) {
            self.absorb_value(&v);
        }
    }
}

fn read_tail_json_lines(
    path: &std::path::Path,
    max_tail_bytes: u64,
    max_entries: usize,
) -> Vec<Value> {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(mut f) = std::fs::File::open(path) else {
        return Vec::new();
    };
    let Ok(meta) = f.metadata() else {
        return Vec::new();
    };
    let len = meta.len();
    if len == 0 {
        return Vec::new();
    }
    let start = len.saturating_sub(max_tail_bytes);
    if f.seek(SeekFrom::Start(start)).is_err() {
        return Vec::new();
    }
    let mut buf = Vec::with_capacity((len - start) as usize);
    if f.read_to_end(&mut buf).is_err() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&buf);
    let mut lines_iter = text.lines();
    if start > 0 {
        // Drop partial line split across seek boundary.
        let _ = lines_iter.next();
    }
    let mut out = Vec::new();
    for line in lines_iter.filter(|l| !l.trim().is_empty()) {
        for v in holmes_agent::parse_trace_json_line_lossless(line) {
            out.push(v);
        }
    }
    if out.len() > max_entries {
        out.drain(0..out.len() - max_entries);
    }
    out
}

fn sync_persisted_trace_stats(dir: &std::path::Path) -> (bool, PersistedTraceStats) {
    use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};

    let logs_dir = dir.join("logs");
    let trace_path = logs_dir.join("trace.jsonl");
    let rotated_primary = logs_dir.join("trace.1.jsonl");
    let rotated_legacy = logs_dir.join("trace.jsonl.1");
    let rotated_paths = [&rotated_legacy, &rotated_primary];
    let stats_path = logs_dir.join("trace_stats.json");

    let exists = trace_path.is_file() || rotated_primary.is_file() || rotated_legacy.is_file();
    let mut loaded_valid_stats = false;
    let mut stats: PersistedTraceStats = std::fs::read(&stats_path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .filter(|s: &PersistedTraceStats| s.stats_version == TRACE_STATS_SCHEMA_VERSION)
        .inspect(|_| loaded_valid_stats = true)
        .unwrap_or_else(|| PersistedTraceStats {
            stats_version: TRACE_STATS_SCHEMA_VERSION,
            ..PersistedTraceStats::default()
        });

    let mut dirty = !loaded_valid_stats && exists;

    // Cold-start / schema-upgrade backfill across `[trace.jsonl.1, trace.1.jsonl]` in exact order (`#83` v6)
    // when `trace_stats.json` was not yet created on disk or upgraded to a new schema version.
    if !loaded_valid_stats {
        for rot in rotated_paths {
            if let Ok(raw_rot) = std::fs::read_to_string(rot) {
                for line in raw_rot.lines().filter(|l| !l.trim().is_empty()) {
                    stats.absorb_line(line);
                }
            }
        }
    }

    if let Ok(mut tf) = std::fs::File::open(&trace_path)
        && let Ok(meta) = tf.metadata()
    {
        let file_len = meta.len();
        let mut first_buf = String::new();
        let _ = BufReader::new(&tf).read_line(&mut first_buf);
        let cur_sig: String = first_buf.trim().chars().take(96).collect();
        if stats.scanned_bytes > file_len
            || (!stats.first_line_sig.is_empty() && stats.first_line_sig != cur_sig)
        {
            // When `append_case_trace` rotated `trace.jsonl` -> `trace.1.jsonl` (`#79.2`),
            // preserve cumulative `stats.by_actor` and scan the fresh active file from byte 0.
            if !rotated_primary.is_file() && !rotated_legacy.is_file() {
                stats = PersistedTraceStats {
                    stats_version: TRACE_STATS_SCHEMA_VERSION,
                    ..PersistedTraceStats::default()
                };
            } else {
                stats.scanned_bytes = 0;
            }
            dirty = true;
        }
        if stats.first_line_sig != cur_sig {
            stats.first_line_sig = cur_sig;
            dirty = true;
        }

        if file_len > stats.scanned_bytes && tf.seek(SeekFrom::Start(stats.scanned_bytes)).is_ok() {
            let mut delta =
                Vec::with_capacity((file_len - stats.scanned_bytes).min(8 * 1024 * 1024) as usize);
            if tf.read_to_end(&mut delta).is_ok() {
                let text = String::from_utf8_lossy(&delta);
                for line in text.lines().filter(|l| !l.trim().is_empty()) {
                    stats.absorb_line(line);
                }
                stats.scanned_bytes = file_len;
                dirty = true;
            }
        }
    }

    if dirty
        && exists
        && let Ok(encoded) = serde_json::to_vec(&stats)
    {
        let tmp_seq = TRACE_STATS_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = logs_dir.join(format!("trace_stats.json.tmp.{tmp_seq}"));
        if std::fs::write(&tmp_path, encoded).is_ok() {
            let _ = std::fs::rename(&tmp_path, &stats_path);
        }
    }

    (exists, stats)
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct V41TelemetrySummary {
    pub total_tokens: u64,
    pub input_tokens: u64,
    pub cached_input_tokens: u64,
    pub uncached_input_tokens: u64,
    pub output_tokens: u64,
    pub cache_hit_pct: f64,
    pub llm_calls: u64,
    pub read_only_turn_pct: f64,
    pub budget_target_tokens: u64,
    pub unprobed_ops: usize,
    pub outer_gated_ops: usize,
    pub schema_rejected_ops: usize,
    pub handler_evaluated_ops: usize,
    pub blocked_edges_count: usize,
    pub wire_requests_total: u64,
    pub wire_requests_duplicate: u64,
    pub wire_duplicate_pct: f64,
    pub anomaly_leads_total: usize,
    pub anomaly_leads_resolved: usize,
    pub verified_findings_count: usize,
    pub total_findings_count: usize,
    pub goals_total: usize,
    pub goals_closed: usize,
    pub goals_completed: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SidecarFileStamp {
    ledger_revision: u64,
    head_hash: String,
    trace_meta: Option<(u64, u128)>,
    rot_primary_meta: Option<(u64, u128)>,
    rot_legacy_meta: Option<(u64, u128)>,
    trace_stats_meta: Option<(u64, u128)>,
    traffic_meta: Option<(u64, u128)>,
}

#[derive(Clone)]
struct CachedSidecarTelemetry {
    stamp: SidecarFileStamp,
    trace_stats: PersistedTraceStats,
    wire_requests_total: u64,
    wire_requests_duplicate: u64,
}

static TELEMETRY_SIDECAR_CACHE: LazyLock<Mutex<HashMap<PathBuf, CachedSidecarTelemetry>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub(super) fn evict_telemetry_sidecar_cache(dir: &std::path::Path) {
    if let Ok(mut guard) = TELEMETRY_SIDECAR_CACHE.lock() {
        guard.remove(dir);
    }
}

fn probe_sidecar_stamp(dir: &std::path::Path, state: &CaseState) -> SidecarFileStamp {
    let logs_dir = dir.join("logs");
    let stat = |p: PathBuf| -> Option<(u64, u128)> {
        std::fs::metadata(p).ok().map(|m| {
            let modified_unix_nanos = m
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            (m.len(), modified_unix_nanos)
        })
    };
    SidecarFileStamp {
        ledger_revision: state.revision,
        head_hash: state.head_hash.clone(),
        trace_meta: stat(logs_dir.join("trace.jsonl")),
        rot_primary_meta: stat(logs_dir.join("trace.1.jsonl")),
        rot_legacy_meta: stat(logs_dir.join("trace.jsonl.1")),
        trace_stats_meta: stat(logs_dir.join("trace_stats.json")),
        traffic_meta: stat(logs_dir.join("traffic_index.jsonl")),
    }
}

#[derive(Deserialize)]
struct MinimalTrafficIndexLine {
    exchange_id: String,
    on_wire: bool,
    method: String,
    url: String,
    role: String,
    req_len: u64,
}

fn canonicalize_wire_url(raw: &str) -> String {
    let trimmed = raw.trim();
    url::Url::parse(trimmed)
        .map(|u| u.to_string())
        .unwrap_or_else(|_| trimmed.to_string())
}

fn scan_wire_dedup_stats(dir: &std::path::Path, state: &CaseState) -> (u64, u64) {
    use std::io::{BufRead, BufReader};

    let mut total = 0u64;
    let mut duplicate = 0u64;
    let mut seen: HashSet<(String, String, String, u64)> = HashSet::new();
    let mut covered_exec_ids: HashSet<String> = HashSet::new();

    let index_path = dir.join("logs/traffic_index.jsonl");
    if let Ok(file) = std::fs::File::open(&index_path) {
        let mut lines = BufReader::new(file).lines();
        // Skip first-line `TrafficIndexHeader`.
        let _ = lines.next();
        for line in lines.map_while(Result::ok) {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(entry) = serde_json::from_str::<MinimalTrafficIndexLine>(trimmed) else {
                continue;
            };
            let base_id = entry
                .exchange_id
                .split(':')
                .next()
                .unwrap_or(&entry.exchange_id)
                .to_string();
            covered_exec_ids.insert(base_id);
            if !entry.on_wire {
                continue;
            }
            total += 1;
            let key = (
                entry.method.trim().to_ascii_uppercase(),
                canonicalize_wire_url(&entry.url),
                entry.role.trim().to_ascii_lowercase(),
                entry.req_len,
            );
            if !seen.insert(key) {
                duplicate += 1;
            }
        }
    }

    let store = CaseStore::new(dir);
    for rec in state.executions.values() {
        if covered_exec_ids.contains(&rec.id) || rec.status != ExecutionStatus::Succeeded {
            continue;
        }
        let is_http_tool = matches!(
            rec.tool.as_str(),
            "http_request" | "http_batch" | "browser_render" | "proxy_http"
        );
        let obs_opt = rec.endpoint.as_ref();
        if !is_http_tool && !obs_opt.is_some_and(|o| o.on_wire) {
            continue;
        }
        let fallback_role = obs_opt
            .map(|o| o.role.trim().to_ascii_lowercase())
            .filter(|r| !r.is_empty())
            .unwrap_or_else(|| "none".to_string());

        let mut extracted_from_artifacts = false;
        for hash in &rec.artifact_hashes {
            let Ok(bytes) = store.read_artifact(hash) else {
                continue;
            };
            let Ok(val) = serde_json::from_slice::<Value>(&bytes) else {
                continue;
            };
            if val.get("on_wire").and_then(Value::as_bool) == Some(false) {
                extracted_from_artifacts = true;
                continue;
            }
            let Some(req_obj) = val.get("request").and_then(Value::as_object) else {
                continue;
            };
            let method = req_obj
                .get("method")
                .and_then(Value::as_str)
                .or_else(|| obs_opt.map(|o| o.method.as_str()))
                .unwrap_or("GET")
                .trim()
                .to_ascii_uppercase();
            let raw_url = req_obj
                .get("url")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .or_else(|| obs_opt.map(|o| format!("{}{}", o.origin, o.path)));
            let Some(raw_url) = raw_url else {
                continue;
            };
            let req_len = req_obj
                .get("body")
                .and_then(Value::as_str)
                .or_else(|| req_obj.get("body_preview").and_then(Value::as_str))
                .unwrap_or("")
                .len() as u64;
            let role = req_obj
                .get("auth_profile")
                .and_then(Value::as_str)
                .map(|r| r.trim().to_ascii_lowercase())
                .filter(|r| !r.is_empty())
                .unwrap_or_else(|| fallback_role.clone());
            extracted_from_artifacts = true;
            total += 1;
            if !seen.insert((method, canonicalize_wire_url(&raw_url), role, req_len)) {
                duplicate += 1;
            }
        }

        if !extracted_from_artifacts
            && let Some(obs) = obs_opt
            && obs.on_wire
        {
            let raw_url = rec
                .target
                .as_deref()
                .map(str::trim)
                .filter(|t| t.starts_with("http://") || t.starts_with("https://"))
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| format!("{}{}", obs.origin, obs.path));
            let key = (
                obs.method.trim().to_ascii_uppercase(),
                canonicalize_wire_url(&raw_url),
                fallback_role,
                0u64,
            );
            total += 1;
            if !seen.insert(key) {
                duplicate += 1;
            }
        }
    }

    (total, duplicate)
}

pub(super) async fn compute_case_telemetry_summary(
    dir: PathBuf,
    case_state: Arc<CaseState>,
    overview: &CaseOverview,
    live_usage: &UsageSnapshot,
) -> V41TelemetrySummary {
    let stamp = probe_sidecar_stamp(&dir, &case_state);
    let cached_opt = TELEMETRY_SIDECAR_CACHE
        .lock()
        .ok()
        .and_then(|g| g.get(&dir).cloned())
        .filter(|entry| entry.stamp == stamp);

    let (trace_stats, wire_requests_total, wire_requests_duplicate) = match cached_opt {
        Some(hit) => (
            hit.trace_stats,
            hit.wire_requests_total,
            hit.wire_requests_duplicate,
        ),
        None => {
            let dir_for_scan = dir.clone();
            let state_for_scan = Arc::clone(&case_state);
            let scanned = tokio::task::spawn_blocking(move || {
                let (_, ts) = sync_persisted_trace_stats(&dir_for_scan);
                let (wt, wd) = scan_wire_dedup_stats(&dir_for_scan, &state_for_scan);
                (ts, wt, wd)
            })
            .await
            .unwrap_or_default();
            if let Ok(mut guard) = TELEMETRY_SIDECAR_CACHE.lock() {
                if guard.len() >= 256 {
                    guard.clear();
                }
                guard.insert(
                    dir,
                    CachedSidecarTelemetry {
                        stamp,
                        trace_stats: scanned.0.clone(),
                        wire_requests_total: scanned.1,
                        wire_requests_duplicate: scanned.2,
                    },
                );
            }
            scanned
        }
    };

    let input_tokens = trace_stats.total_input_tokens.max(live_usage.input_tokens);
    let output_tokens = trace_stats
        .total_output_tokens
        .max(live_usage.output_tokens);
    let cached_input_tokens = trace_stats
        .total_cached_input_tokens
        .max(live_usage.cached_input_tokens)
        .min(input_tokens);
    let uncached_input_tokens = input_tokens.saturating_sub(cached_input_tokens);
    let total_tokens = input_tokens.saturating_add(output_tokens);
    let llm_calls = trace_stats.llm_calls.max(live_usage.llm_calls);
    let cache_hit_pct = round_pct_1dp(cached_input_tokens, input_tokens);
    let read_only_turn_pct = round_pct_1dp(trace_stats.read_only_turns, trace_stats.llm_calls);

    let audit = &overview.completion_audit;
    let blocked_edges_count = case_state
        .blocked_edges
        .values()
        .filter(|e| !e.waived)
        .count();

    let anomaly_leads_total = case_state.anomaly_leads.len();
    let anomaly_leads_resolved = case_state
        .anomaly_leads
        .values()
        .filter(|l| l.resolved)
        .count();

    let goals_total = case_state.goals.len();
    let goals_completed = case_state
        .goals
        .values()
        .filter(|g| g.status == GoalStatus::Completed)
        .count();
    let goals_closed = case_state
        .goals
        .values()
        .filter(|g| matches!(g.status, GoalStatus::Completed | GoalStatus::Abandoned))
        .count();

    V41TelemetrySummary {
        total_tokens,
        input_tokens,
        cached_input_tokens,
        uncached_input_tokens,
        output_tokens,
        cache_hit_pct,
        llm_calls,
        read_only_turn_pct,
        budget_target_tokens: V41_BUDGET_TARGET_TOKENS,
        unprobed_ops: audit.unprobed_operations_count,
        outer_gated_ops: audit.outer_gated_operations_count,
        schema_rejected_ops: audit.schema_rejected_operations_count,
        handler_evaluated_ops: audit.handler_evaluated_operations_count,
        blocked_edges_count,
        wire_requests_total,
        wire_requests_duplicate,
        wire_duplicate_pct: round_pct_1dp(wire_requests_duplicate, wire_requests_total),
        anomaly_leads_total,
        anomaly_leads_resolved,
        verified_findings_count: overview.findings_verified,
        total_findings_count: overview.findings_total,
        goals_total,
        goals_closed,
        goals_completed,
    }
}

pub(super) async fn get_case_trace(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(dir) = state.case_dir(&id) else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let system1_status = {
        let guard = state.live_cases.lock().await;
        guard
            .get(&id)
            .and_then(|live| live.mission.as_ref().map(|m| m.system1_status()))
    };
    let pstore = state.program_store();
    let payload = tokio::task::spawn_blocking(move || -> Value {
        const TAIL_READ_BYTES: u64 = 512 * 1024;

        let logs_dir = dir.join("logs");
        let trace_path = logs_dir.join("trace.jsonl");
        let rotated_primary = logs_dir.join("trace.1.jsonl");
        let rotated_legacy = logs_dir.join("trace.jsonl.1");
        let (exists, stats) = sync_persisted_trace_stats(&dir);

        let mut recent = read_tail_json_lines(&trace_path, TAIL_READ_BYTES, 150);
        for rot in [&rotated_primary, &rotated_legacy] {
            if recent.len() < 150 && rot.is_file() {
                let needed = 150 - recent.len();
                let mut older = read_tail_json_lines(rot, TAIL_READ_BYTES, needed);
                older.extend(recent);
                recent = older;
            }
        }

        let actors: Vec<Value> = stats
            .by_actor
            .into_iter()
            .map(
                |(
                    actor_id,
                    [
                        calls,
                        input_tokens,
                        output_tokens,
                        errors,
                        cached_input_tokens,
                    ],
                )| {
                    json!({
                        "actor_id": actor_id,
                        "calls": calls,
                        "input_tokens": input_tokens,
                        "output_tokens": output_tokens,
                        "cached_input_tokens": cached_input_tokens,
                        "errors": errors,
                    })
                },
            )
            .collect();

        let prog_id_opt = CaseStore::new(&dir)
            .read_arc()
            .ok()
            .and_then(|s| s.program_id.clone());
        let recon_state = std::fs::read_to_string(dir.join("workspace/RECON_STATE.md"))
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                prog_id_opt
                    .as_deref()
                    .and_then(|pid| pstore.read_shared_file(pid, "RECON_STATE.md"))
            });
        let trace_store = CaseStore::new(&dir);
        let _ = holmes_runtime::ensure_case_vault_synced(&trace_store);
        let auth_profiles = std::fs::read_to_string(dir.join("workspace/auth_profiles.json"))
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                prog_id_opt
                    .as_deref()
                    .and_then(|pid| pstore.read_shared_file(pid, "auth_profiles.json"))
                    .and_then(|raw| {
                        let val: Value = serde_json::from_str(raw.trim()).ok()?;
                        let entries = holmes_runtime::normalize_vault_profiles_json(&val).ok()?;
                        let proj = holmes_runtime::build_redacted_projection_array(&entries);
                        serde_json::to_string_pretty(&proj).ok()
                    })
            });

        let cache_hit_pct =
            round_pct_1dp(stats.total_cached_input_tokens, stats.total_input_tokens);
        let read_only_turn_pct = round_pct_1dp(stats.read_only_turns, stats.llm_calls);

        json!({
            "exists": exists,
            "system1_status": system1_status,
            "llm_calls": stats.llm_calls,
            "llm_errors": stats.llm_errors,
            "read_only_turns": stats.read_only_turns,
            "read_only_turn_pct": read_only_turn_pct,
            "compactions": stats.compactions,
            "tool_calls": stats.tool_calls,
            "tool_errors": stats.tool_errors,
            "policy_denials": stats.policy_denials,
            "folded_outputs": stats.folded_outputs,
            "total_input_tokens": stats.total_input_tokens,
            "total_output_tokens": stats.total_output_tokens,
            "total_cached_input_tokens": stats.total_cached_input_tokens,
            "cache_hit_pct": cache_hit_pct,
            "by_actor": actors,
            "recent": recent,
            "recon_state": recon_state,
            "auth_profiles": auth_profiles,
        })
    })
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok(Json(payload))
}
