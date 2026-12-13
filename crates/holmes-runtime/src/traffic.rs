//! Case-private reconstructible sidecar traffic index (`<case_dir>/logs/traffic_index.jsonl`)
//! and operator-gated `BoundaryPolicy`-enforcing HAR import (`#95` Step 3).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine as _;
use holmes_kernel::{
    ActorRole, CaseState, CaseStore, Event, ExecutionStatus, IMPORTED_HAR_MEDIA_TYPE,
    ImportedTrafficSummary, LedgerEntry, TargetSpec, canonical_origin_dedup_key,
    endpoint_path_template, endpoint_vector, harvest_case_vault_secret_literals,
    normalize_web_origin_url, redact_with_extra_secrets,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;

use crate::broker::RuntimeBroker;
pub use crate::footprint::{
    DetectedErrorOracle, ExercisedWireAxis, SessionWireFootprint, VerifiedCoverageCandidate,
    detect_error_oracle_signature,
};
use crate::{Result, RuntimeError, RuntimeEvent, now_ms};

pub const TRAFFIC_INDEX_SCHEMA_VERSION: u32 = 1;
pub const MAX_BODY_SEARCH_TEXT_BYTES: usize = 64 * 1024;
pub const MAX_HAR_IMPORT_ENTRIES: usize = 200;
pub const MAX_HAR_ENTRY_BYTES: usize = 2 * 1024 * 1024;
pub const DEFAULT_TRAFFIC_SEARCH_LIMIT: usize = 20;
pub const MAX_TRAFFIC_SEARCH_LIMIT: usize = 50;
pub const MAX_TRAFFIC_SNIPPET_BYTES: usize = 160;

static TRAFFIC_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrafficIndexHeader {
    pub schema_version: u32,
    pub indexed_revision: u64,
    pub head_hash: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrafficIndexEntry {
    pub exchange_id: String,
    pub revision: u64,
    pub actor: ActorRole,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent_id: Option<String>,
    pub role: String,
    pub on_wire: bool,
    pub provenance: String,
    pub origin: String,
    pub method: String,
    pub url: String,
    pub path: String,
    pub path_template: String,
    pub vector: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    pub req_len: u64,
    pub resp_len: u64,
    pub artifact_hash: String,
    #[serde(default)]
    pub req_header_names: Vec<String>,
    #[serde(default)]
    pub resp_header_names: Vec<String>,
    #[serde(default)]
    pub param_names: Vec<String>,
    #[serde(default)]
    pub body_search_text: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TrafficSearchQuery {
    #[serde(default)]
    pub origin: Option<String>,
    #[serde(default)]
    pub path_template: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub status: Option<u16>,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub min_resp_len: Option<u64>,
    #[serde(default)]
    pub max_resp_len: Option<u64>,
    #[serde(default)]
    pub header_name: Option<String>,
    #[serde(default)]
    pub param_name: Option<String>,
    #[serde(default)]
    pub body_contains: Option<String>,
    #[serde(default)]
    pub on_wire: Option<bool>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub offset: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrafficSearchHit {
    pub exchange_id: String,
    pub revision: u64,
    pub actor: ActorRole,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent_id: Option<String>,
    pub role: String,
    pub on_wire: bool,
    pub provenance: String,
    pub origin: String,
    pub method: String,
    pub url: String,
    pub path: String,
    pub path_template: String,
    pub vector: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    pub req_len: u64,
    pub resp_len: u64,
    pub artifact_hash: String,
    pub artifact_ref: String,
    pub snippet: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrafficSearchResult {
    pub total_matches: usize,
    pub indexed_revision: u64,
    pub hits: Vec<TrafficSearchHit>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrafficImportReport {
    pub imported_count: usize,
    pub skipped_static_count: usize,
    pub stripped_out_of_scope_count: usize,
    pub stripped_denied_count: usize,
    pub stripped_reasons: Vec<String>,
    pub artifact_hashes: Vec<String>,
    pub revision: u64,
}

struct AdvisoryFlock {
    file: File,
}

impl AdvisoryFlock {
    fn lock_exclusive(lock_path: &Path) -> Result<Self> {
        let mut opts = OpenOptions::new();
        opts.create(true).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let file = opts.open(lock_path)?;
        verify_private_regular_file(&file, "traffic_index lock")?;
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
            if rc != 0 {
                return Err(RuntimeError::Io(std::io::Error::last_os_error()));
            }
        }
        Ok(Self { file })
    }
}

impl Drop for AdvisoryFlock {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            unsafe {
                let _ = libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
            }
        }
        let _ = &self.file;
    }
}

fn ensure_private_logs_dir(logs_dir: &Path) -> Result<()> {
    fs::create_dir_all(logs_dir)?;
    let meta = fs::symlink_metadata(logs_dir)?;
    if !meta.file_type().is_dir() {
        return Err(RuntimeError::Denied(
            "logs directory must be a real directory, not a symlink".into(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if meta.uid() != unsafe { libc::geteuid() } {
            return Err(RuntimeError::Denied(
                "logs directory must be owned by current user".into(),
            ));
        }
        if meta.permissions().mode() & 0o077 != 0 {
            fs::set_permissions(logs_dir, fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(())
}

fn verify_private_regular_file(file: &File, label: &str) -> Result<()> {
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(RuntimeError::Denied(format!(
            "{label} must be a regular file"
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if meta.uid() != unsafe { libc::geteuid() } {
            return Err(RuntimeError::Denied(format!(
                "{label} must be owned by current user"
            )));
        }
        if meta.permissions().mode() & 0o077 != 0 {
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
    }
    Ok(())
}

fn open_nofollow_private_read(path: &Path) -> std::result::Result<File, std::io::Error> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let f = opts.open(path)?;
    let meta = f.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "not a regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if meta.uid() != unsafe { libc::geteuid() } {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "not owned by current user",
            ));
        }
        if meta.permissions().mode() & 0o077 != 0 {
            let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        }
    }
    Ok(f)
}

fn write_index_atomic(
    logs_dir: &Path,
    dest: &Path,
    header: &TrafficIndexHeader,
    entries: &[TrafficIndexEntry],
) -> Result<()> {
    let seq = TRAFFIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = logs_dir.join(format!(
        ".tmp.traffic_index.{}.{}.{seq}.jsonl",
        std::process::id(),
        now_ms()
    ));
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts.open(&tmp)?;
    let write_res = (|| -> Result<()> {
        let mut buf = serde_json::to_vec(header)?;
        buf.push(b'\n');
        for entry in entries {
            serde_json::to_writer(&mut buf, entry)?;
            buf.push(b'\n');
        }
        file.write_all(&buf)?;
        file.sync_data()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, dest) {
        let _ = fs::remove_file(&tmp);
        return Err(RuntimeError::Io(err));
    }
    Ok(())
}

fn read_existing_index(
    path: &Path,
) -> std::result::Result<(TrafficIndexHeader, Vec<TrafficIndexEntry>), ()> {
    let file = open_nofollow_private_read(path).map_err(|_| ())?;
    let reader = BufReader::new(file);
    let mut lines = reader.lines();
    let first_line = lines.next().ok_or(())?.map_err(|_| ())?;
    let header: TrafficIndexHeader = serde_json::from_str(first_line.trim()).map_err(|_| ())?;
    if header.schema_version != TRAFFIC_INDEX_SCHEMA_VERSION {
        return Err(());
    }
    let mut entries = Vec::new();
    for line_res in lines {
        let line = line_res.map_err(|_| ())?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let entry: TrafficIndexEntry = serde_json::from_str(trimmed).map_err(|_| ())?;
        entries.push(entry);
    }
    Ok((header, entries))
}

fn truncate_utf8_exact(raw: &str, max_bytes: usize) -> String {
    if raw.len() <= max_bytes {
        return raw.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    raw[..end].to_string()
}

fn collect_top_level_json_keys(text: &str, out: &mut BTreeSet<String>) {
    let trimmed = text.trim();
    if !trimmed.starts_with('{') {
        return;
    }
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(trimmed) else {
        return;
    };
    for (k, v) in &map {
        let key = k.trim();
        if !key.is_empty() && key.len() <= 96 && out.len() < 128 {
            out.insert(key.to_string());
        }
        if matches!(key, "data" | "variables" | "params" | "input")
            && let Value::Object(sub) = v
        {
            for sk in sub.keys() {
                let sk_trim = sk.trim();
                if !sk_trim.is_empty() && sk_trim.len() <= 96 && out.len() < 128 {
                    out.insert(sk_trim.to_string());
                }
            }
        }
    }
}

fn collect_urlencoded_keys(text: &str, content_type: Option<&str>, out: &mut BTreeSet<String>) {
    let is_form = content_type
        .map(|ct| ct.to_ascii_lowercase().contains("x-www-form-urlencoded"))
        .unwrap_or(false);
    if !is_form {
        return;
    }
    for (k, _) in url::form_urlencoded::parse(text.as_bytes()) {
        let key = k.trim();
        if !key.is_empty() && key.len() <= 96 && out.len() < 128 {
            out.insert(key.to_string());
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_entry_from_artifact_json(
    val: &Value,
    exchange_id: String,
    revision: u64,
    actor: ActorRole,
    intent_id: Option<String>,
    role: String,
    on_wire: bool,
    provenance: &str,
    artifact_hash: String,
    fallback_method: Option<&str>,
    fallback_origin: Option<&str>,
    fallback_path: Option<&str>,
    fallback_path_template: Option<&str>,
    fallback_vector: Option<&str>,
    fallback_status: Option<u16>,
    fallback_ct: Option<&str>,
    fallback_resp_len: Option<u64>,
) -> Option<TrafficIndexEntry> {
    let req_obj = val.get("request")?.as_object()?;
    let resp_obj = val.get("response")?.as_object()?;

    let method = req_obj
        .get("method")
        .and_then(Value::as_str)
        .or(fallback_method)?
        .trim()
        .to_ascii_uppercase();
    let raw_url = req_obj
        .get("url")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| {
            Some(format!(
                "{}{}",
                fallback_origin?,
                fallback_path.unwrap_or("/")
            ))
        })?;
    let parsed = Url::parse(&raw_url).ok()?;
    let origin = normalize_web_origin_url(&raw_url)
        .or_else(|| fallback_origin.and_then(normalize_web_origin_url))
        .unwrap_or_else(|| parsed.origin().ascii_serialization());
    let path = if parsed.path().is_empty() {
        fallback_path.unwrap_or("/").to_string()
    } else {
        parsed.path().to_string()
    };
    let path_template = fallback_path_template
        .filter(|s| !s.trim().is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| endpoint_path_template(&path));

    let req_body_str = req_obj
        .get("body")
        .and_then(Value::as_str)
        .or_else(|| req_obj.get("body_preview").and_then(Value::as_str))
        .unwrap_or("");
    let req_len = req_body_str.len() as u64;

    let vector = fallback_vector.map(ToOwned::to_owned).unwrap_or_else(|| {
        endpoint_vector(
            &path,
            parsed.query().unwrap_or(""),
            (!req_body_str.is_empty()).then_some(req_body_str),
        )
    });

    let status = resp_obj
        .get("status")
        .and_then(Value::as_u64)
        .filter(|&s| (100..=599).contains(&s))
        .map(|s| s as u16)
        .or(fallback_status);

    let mut req_headers_set = BTreeSet::new();
    let mut req_ct: Option<String> = None;
    if let Some(hmap) = req_obj.get("headers").and_then(Value::as_object) {
        for (k, v) in hmap {
            let kl = k.trim().to_ascii_lowercase();
            if !kl.is_empty() && req_headers_set.len() < 128 {
                if kl == "content-type" && req_ct.is_none() {
                    req_ct = v.as_str().map(|s| s.trim().to_string());
                }
                req_headers_set.insert(kl);
            }
        }
    }

    let mut resp_headers_set = BTreeSet::new();
    let mut detected_ct: Option<String> = None;
    if let Some(hmap) = resp_obj.get("headers").and_then(Value::as_object) {
        for (k, v) in hmap {
            let kl = k.trim().to_ascii_lowercase();
            if !kl.is_empty() && resp_headers_set.len() < 128 {
                if kl == "content-type" && detected_ct.is_none() {
                    detected_ct = v.as_str().map(|s| s.chars().take(128).collect::<String>());
                }
                resp_headers_set.insert(kl);
            }
        }
    }
    let content_type = detected_ct.or_else(|| fallback_ct.map(ToOwned::to_owned));

    let is_binary = resp_obj
        .get("is_binary")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let resp_body_str = resp_obj
        .get("body")
        .and_then(Value::as_str)
        .or_else(|| resp_obj.get("body_preview").and_then(Value::as_str))
        .unwrap_or("");
    let resp_len = resp_obj
        .get("body_len")
        .and_then(Value::as_u64)
        .or(fallback_resp_len)
        .unwrap_or(resp_body_str.len() as u64);

    let mut param_set = BTreeSet::new();
    for (qk, _) in parsed.query_pairs() {
        let key = qk.trim();
        if !key.is_empty() && key.len() <= 96 && param_set.len() < 128 {
            param_set.insert(key.to_string());
        }
    }
    if !req_body_str.is_empty() {
        collect_top_level_json_keys(req_body_str, &mut param_set);
        collect_urlencoded_keys(req_body_str, req_ct.as_deref(), &mut param_set);
    }
    if !is_binary && !resp_body_str.is_empty() {
        collect_top_level_json_keys(resp_body_str, &mut param_set);
    }

    let searchable_resp = if is_binary { "" } else { resp_body_str };
    let combined_body = match (!req_body_str.is_empty(), !searchable_resp.is_empty()) {
        (true, true) => format!("{req_body_str}\n{searchable_resp}"),
        (true, false) => req_body_str.to_string(),
        (false, true) => searchable_resp.to_string(),
        (false, false) => String::new(),
    };
    let body_search_text = truncate_utf8_exact(&combined_body, MAX_BODY_SEARCH_TEXT_BYTES);

    Some(TrafficIndexEntry {
        exchange_id,
        revision,
        actor,
        intent_id,
        role,
        on_wire,
        provenance: provenance.to_string(),
        origin,
        method,
        url: parsed.to_string(),
        path,
        path_template,
        vector,
        status,
        content_type,
        req_len,
        resp_len,
        artifact_hash,
        req_header_names: req_headers_set.into_iter().collect(),
        resp_header_names: resp_headers_set.into_iter().collect(),
        param_names: param_set.into_iter().collect(),
        body_search_text,
    })
}

fn extract_entries_from_ledger_event(
    store: &CaseStore,
    ledger_entry: &LedgerEntry,
) -> Vec<TrafficIndexEntry> {
    let mut out = Vec::new();
    match &ledger_entry.event {
        Event::ExecutionRecorded { record } => {
            if record.status != ExecutionStatus::Succeeded
                || !matches!(
                    record.tool.as_str(),
                    "http_request" | "http_batch" | "browser_render" | "proxy_http"
                )
            {
                return out;
            }
            let provenance = if record.tool.starts_with("proxy") {
                "proxy"
            } else {
                "runtime"
            };
            let obs = record.endpoint.as_ref();
            let role = obs
                .map(|o| o.role.clone())
                .unwrap_or_else(|| "none".to_string());
            for (idx, hash) in record.artifact_hashes.iter().enumerate() {
                let Ok(bytes) = store.read_artifact(hash) else {
                    continue;
                };
                let Ok(val) = serde_json::from_slice::<Value>(&bytes) else {
                    continue;
                };
                let exchange_id = if idx == 0 {
                    record.id.clone()
                } else {
                    format!("{}:{idx}", record.id)
                };
                if let Some(entry) = build_entry_from_artifact_json(
                    &val,
                    exchange_id,
                    ledger_entry.revision,
                    ledger_entry.actor,
                    record.intent_id.clone(),
                    role.clone(),
                    true,
                    provenance,
                    hash.clone(),
                    obs.map(|o| o.method.as_str()),
                    obs.map(|o| o.origin.as_str()),
                    obs.map(|o| o.path.as_str()),
                    obs.map(|o| o.path_template.as_str()),
                    obs.map(|o| o.vector.as_str()),
                    obs.and_then(|o| o.status),
                    obs.and_then(|o| o.content_type.as_deref()),
                    obs.map(|o| o.body_len),
                ) {
                    out.push(entry);
                }
            }
        }
        Event::TrafficImported { entries } => {
            for (idx, summary) in entries.iter().enumerate() {
                let Some(ref hash) = summary.artifact_hash else {
                    continue;
                };
                let Ok(bytes) = store.read_artifact(hash) else {
                    continue;
                };
                let Ok(val) = serde_json::from_slice::<Value>(&bytes) else {
                    continue;
                };
                let role = if summary.role.trim().is_empty() {
                    "imported".to_string()
                } else {
                    summary.role.trim().to_string()
                };
                let exchange_id = format!("har-r{}-{idx}", ledger_entry.revision);
                if let Some(entry) = build_entry_from_artifact_json(
                    &val,
                    exchange_id,
                    ledger_entry.revision,
                    ledger_entry.actor,
                    None,
                    role,
                    false,
                    "imported_har",
                    hash.clone(),
                    Some(summary.method.as_str()),
                    Some(summary.origin.as_str()),
                    Some(summary.path.as_str()),
                    (!summary.path_template.trim().is_empty())
                        .then_some(summary.path_template.as_str()),
                    Some(summary.vector.as_str()),
                    summary.status,
                    summary.content_type.as_deref(),
                    Some(summary.body_len),
                ) {
                    out.push(entry);
                }
            }
        }
        Event::EndpointsObserved {
            observations,
            source,
        } => {
            let provenance = if source.trim().is_empty() {
                "browser-cdp"
            } else {
                source.trim()
            };
            for (idx, obs) in observations.iter().enumerate() {
                if !obs.on_wire {
                    continue;
                }
                let Some(ref hash) = obs.artifact_hash else {
                    continue;
                };
                let Ok(bytes) = store.read_artifact(hash) else {
                    continue;
                };
                let Ok(val) = serde_json::from_slice::<Value>(&bytes) else {
                    continue;
                };
                let role = if obs.role.trim().is_empty() {
                    "browser".to_string()
                } else {
                    obs.role.trim().to_string()
                };
                let exchange_id = format!("cdp-r{}-{idx}", ledger_entry.revision);
                if let Some(entry) = build_entry_from_artifact_json(
                    &val,
                    exchange_id,
                    ledger_entry.revision,
                    obs.actor,
                    obs.intent_id.clone(),
                    role,
                    true,
                    provenance,
                    hash.clone(),
                    Some(obs.method.as_str()),
                    Some(obs.origin.as_str()),
                    Some(obs.path.as_str()),
                    (!obs.path_template.trim().is_empty()).then_some(obs.path_template.as_str()),
                    Some(obs.vector.as_str()),
                    obs.status,
                    obs.content_type.as_deref(),
                    Some(obs.body_len),
                ) {
                    out.push(entry);
                }
            }
        }
        _ => {}
    }
    out
}

fn build_redacted_snippet(
    entry: &TrafficIndexEntry,
    needle_opt: Option<&str>,
    vault_secrets: &[String],
) -> String {
    let text = if entry.body_search_text.is_empty() {
        entry.url.as_str()
    } else {
        entry.body_search_text.as_str()
    };
    if text.is_empty() {
        return String::new();
    }
    let raw_window = if let Some(needle) = needle_opt.map(str::trim).filter(|s| !s.is_empty()) {
        let needle_lc = needle.to_ascii_lowercase();
        let text_lc = text.to_ascii_lowercase();
        if let Some(pos) = text_lc.find(&needle_lc) {
            let mut start = pos.saturating_sub(48);
            while start > 0 && !text.is_char_boundary(start) {
                start -= 1;
            }
            let mut end = (start + 136).min(text.len());
            while end > start && !text.is_char_boundary(end) {
                end -= 1;
            }
            &text[start..end]
        } else {
            let mut end = 136.min(text.len());
            while end > 0 && !text.is_char_boundary(end) {
                end -= 1;
            }
            &text[..end]
        }
    } else {
        let mut end = 136.min(text.len());
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        &text[..end]
    };
    let collapsed: String = raw_window
        .chars()
        .map(|c| {
            if matches!(c, '\r' | '\n' | '\t') {
                ' '
            } else {
                c
            }
        })
        .collect();
    let redacted = redact_with_extra_secrets(&collapsed, vault_secrets);
    truncate_utf8_exact(&redacted, MAX_TRAFFIC_SNIPPET_BYTES)
}

fn is_static_binary_har_media(path: &str, content_type: Option<&str>) -> bool {
    let path_lc = path.to_ascii_lowercase();
    if [
        ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".avif", ".woff", ".woff2",
        ".ttf", ".eot", ".otf", ".mp4", ".mp3", ".webm", ".wav", ".ogg", ".avi", ".mov",
    ]
    .iter()
    .any(|ext| path_lc.ends_with(ext))
    {
        return true;
    }
    if let Some(ct) = content_type {
        let ct_lc = ct.to_ascii_lowercase();
        let media = ct_lc.split(';').next().unwrap_or(&ct_lc).trim();
        if (media.starts_with("image/") && !media.contains("svg"))
            || media.starts_with("font/")
            || media.starts_with("audio/")
            || media.starts_with("video/")
        {
            return true;
        }
    }
    false
}

fn parse_har_headers_map(val: Option<&Value>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Some(v) = val else {
        return out;
    };
    if let Some(arr) = v.as_array() {
        for item in arr {
            let Some(name) = item.get("name").and_then(Value::as_str) else {
                continue;
            };
            let val_str = item.get("value").and_then(Value::as_str).unwrap_or("");
            let key = name.trim();
            if key.is_empty() {
                continue;
            }
            out.entry(key.to_string())
                .and_modify(|ex: &mut String| {
                    ex.push('\n');
                    ex.push_str(val_str);
                })
                .or_insert_with(|| val_str.to_string());
        }
    } else if let Some(obj) = v.as_object() {
        for (k, v) in obj {
            let key = k.trim();
            if key.is_empty() {
                continue;
            }
            if let Some(s) = v.as_str() {
                out.insert(key.to_string(), s.to_string());
            }
        }
    }
    out
}

fn is_har_target_suppressed(
    state: &CaseState,
    host: &str,
    port: Option<u16>,
    url_str: &str,
) -> bool {
    if state.suppressed_target_keys.is_empty() {
        return false;
    }
    let host_lc = host.trim().trim_matches(['[', ']']).to_ascii_lowercase();
    if state.suppressed_target_keys.contains(&host_lc) {
        return true;
    }
    let hp = TargetSpec::HostPort {
        host: host_lc.clone(),
        port,
        protocol: None,
    };
    if state.suppressed_target_keys.contains(&hp.canonical_key()) {
        return true;
    }
    let hp_any = TargetSpec::HostPort {
        host: host_lc,
        port: None,
        protocol: None,
    };
    if state
        .suppressed_target_keys
        .contains(&hp_any.canonical_key())
    {
        return true;
    }
    if let Some(norm_origin) = normalize_web_origin_url(url_str) {
        let web_spec = TargetSpec::WebOrigin {
            origin: norm_origin,
            notes: None,
        };
        if state
            .suppressed_target_keys
            .contains(&web_spec.canonical_key())
        {
            return true;
        }
        if canonical_origin_dedup_key(&web_spec)
            .is_some_and(|dk| state.suppressed_target_keys.contains(&dk))
        {
            return true;
        }
    }
    false
}

fn extract_raw_url_path_before_parse(url_str: &str) -> Option<&str> {
    let after_scheme = url_str.split_once("://")?.1;
    let slash_idx = after_scheme.find('/')?;
    let from_slash = &after_scheme[slash_idx..];
    let path_end = from_slash.find(['?', '#']).unwrap_or(from_slash.len());
    Some(&from_slash[..path_end])
}

struct StagedHarItem {
    method_upper: String,
    canonical_url: String,
    origin: String,
    path: String,
    path_template: String,
    role: String,
    vector: String,
    status: Option<u16>,
    content_type: Option<String>,
    body_len: u64,
    req_headers: BTreeMap<String, String>,
    req_body: Option<String>,
    resp_headers: BTreeMap<String, String>,
    resp_body: String,
}

impl RuntimeBroker {
    pub fn traffic_index_path(&self) -> PathBuf {
        self.store().logs_dir().join("traffic_index.jsonl")
    }

    /// Synchronize `<case_dir>/logs/traffic_index.jsonl` with `events.jsonl` (incremental when
    /// ahead, full deterministic self-healing rebuild when missing, corrupt, or mismatched).
    pub fn sync_traffic_index(&self) -> Result<(TrafficIndexHeader, Vec<TrafficIndexEntry>)> {
        let _mem_guard = self
            .traffic_index_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let logs_dir = self.store().logs_dir();
        ensure_private_logs_dir(&logs_dir)?;
        let _flock = AdvisoryFlock::lock_exclusive(&logs_dir.join(".traffic_index.lock"))?;

        let state = self.store().read_arc()?;
        let index_path = logs_dir.join("traffic_index.jsonl");

        if let Ok((existing_hdr, mut existing_entries)) = read_existing_index(&index_path) {
            if existing_hdr.indexed_revision == state.revision
                && existing_hdr.head_hash == state.head_hash
            {
                return Ok((existing_hdr, existing_entries));
            }
            if existing_hdr.indexed_revision < state.revision {
                let tail_events = self
                    .store()
                    .read_events_since(existing_hdr.indexed_revision)?;
                let chain_ok = match tail_events.first() {
                    Some(first) => {
                        first.revision == existing_hdr.indexed_revision + 1
                            && first.prev_hash == existing_hdr.head_hash
                            && tail_events.last().is_some_and(|last| {
                                last.revision == state.revision && last.hash == state.head_hash
                            })
                    }
                    None => false,
                };
                if chain_ok {
                    for ev in &tail_events {
                        if ev.revision <= state.revision {
                            existing_entries
                                .extend(extract_entries_from_ledger_event(self.store(), ev));
                        }
                    }
                    let new_hdr = TrafficIndexHeader {
                        schema_version: TRAFFIC_INDEX_SCHEMA_VERSION,
                        indexed_revision: state.revision,
                        head_hash: state.head_hash.clone(),
                    };
                    write_index_atomic(&logs_dir, &index_path, &new_hdr, &existing_entries)?;
                    return Ok((new_hdr, existing_entries));
                }
            }
        }

        // Full deterministic self-healing rebuild from `events.jsonl` + `artifacts/`.
        let all_events = self.store().read_events()?;
        let mut rebuilt_entries = Vec::new();
        for ev in &all_events {
            if ev.revision <= state.revision {
                rebuilt_entries.extend(extract_entries_from_ledger_event(self.store(), ev));
            }
        }
        let rebuilt_hdr = TrafficIndexHeader {
            schema_version: TRAFFIC_INDEX_SCHEMA_VERSION,
            indexed_revision: state.revision,
            head_hash: state.head_hash.clone(),
        };
        write_index_atomic(&logs_dir, &index_path, &rebuilt_hdr, &rebuilt_entries)?;
        Ok((rebuilt_hdr, rebuilt_entries))
    }

    pub fn search_traffic(&self, query: &TrafficSearchQuery) -> Result<TrafficSearchResult> {
        let (header, entries) = self.sync_traffic_index()?;
        let vault_secrets = harvest_case_vault_secret_literals(self.store().directory(), 6);

        let origin_filter = query
            .origin
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let norm_origin_filter = origin_filter.and_then(normalize_web_origin_url);
        let pt_filter = query
            .path_template
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let method_filter = query
            .method
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_uppercase);
        let role_filter = query
            .role
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let hdr_filter = query
            .header_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let param_filter = query
            .param_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let body_filter_raw = query
            .body_contains
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let body_filter_lc = body_filter_raw.map(str::to_ascii_lowercase);

        let limit = query
            .limit
            .unwrap_or(DEFAULT_TRAFFIC_SEARCH_LIMIT)
            .clamp(1, MAX_TRAFFIC_SEARCH_LIMIT);

        let matched: Vec<&TrafficIndexEntry> = entries
            .iter()
            .filter(|e| {
                if let Some(want_wire) = query.on_wire
                    && e.on_wire != want_wire
                {
                    return false;
                }
                if let Some(want_status) = query.status
                    && e.status != Some(want_status)
                {
                    return false;
                }
                if let Some(ref want_method) = method_filter
                    && !e.method.eq_ignore_ascii_case(want_method)
                {
                    return false;
                }
                if let Some(ref want_role) = role_filter
                    && !e.role.eq_ignore_ascii_case(want_role)
                {
                    return false;
                }
                if let Some(min_len) = query.min_resp_len
                    && e.resp_len < min_len
                {
                    return false;
                }
                if let Some(max_len) = query.max_resp_len
                    && e.resp_len > max_len
                {
                    return false;
                }
                if let Some(raw_orig) = origin_filter {
                    let ok = if let Some(ref norm_o) = norm_origin_filter {
                        e.origin.eq_ignore_ascii_case(norm_o)
                    } else {
                        e.origin
                            .to_ascii_lowercase()
                            .contains(&raw_orig.to_ascii_lowercase())
                    };
                    if !ok {
                        return false;
                    }
                }
                if let Some(pt) = pt_filter {
                    let pt_lc = pt.to_ascii_lowercase();
                    let matches_pt = e.path_template == pt
                        || e.path == pt
                        || e.path_template.to_ascii_lowercase().contains(&pt_lc)
                        || e.path.to_ascii_lowercase().contains(&pt_lc);
                    if !matches_pt {
                        return false;
                    }
                }
                if let Some(ref hn) = hdr_filter
                    && !e.req_header_names.iter().any(|h| h == hn)
                    && !e.resp_header_names.iter().any(|h| h == hn)
                {
                    return false;
                }
                if let Some(ref pn) = param_filter
                    && !e
                        .param_names
                        .iter()
                        .any(|p| p.eq_ignore_ascii_case(pn.as_str()))
                {
                    return false;
                }
                if let Some(ref needle_lc) = body_filter_lc {
                    let in_body = e
                        .body_search_text
                        .to_ascii_lowercase()
                        .contains(needle_lc.as_str());
                    let in_url = e.url.to_ascii_lowercase().contains(needle_lc.as_str());
                    if !in_body && !in_url {
                        return false;
                    }
                }
                true
            })
            .collect();

        let total_matches = matched.len();
        let hits: Vec<TrafficSearchHit> = matched
            .into_iter()
            .skip(query.offset)
            .take(limit)
            .map(|e| {
                let snippet = build_redacted_snippet(e, body_filter_raw, &vault_secrets);
                TrafficSearchHit {
                    exchange_id: e.exchange_id.clone(),
                    revision: e.revision,
                    actor: e.actor,
                    intent_id: e.intent_id.clone(),
                    role: e.role.clone(),
                    on_wire: e.on_wire,
                    provenance: e.provenance.clone(),
                    origin: e.origin.clone(),
                    method: e.method.clone(),
                    url: redact_with_extra_secrets(&e.url, &vault_secrets),
                    path: e.path.clone(),
                    path_template: e.path_template.clone(),
                    vector: e.vector.clone(),
                    status: e.status,
                    content_type: e.content_type.clone(),
                    req_len: e.req_len,
                    resp_len: e.resp_len,
                    artifact_hash: e.artifact_hash.clone(),
                    artifact_ref: format!("artifact:{}", e.artifact_hash),
                    snippet,
                }
            })
            .collect();

        Ok(TrafficSearchResult {
            total_matches,
            indexed_revision: header.indexed_revision,
            hits,
        })
    }

    pub fn import_har_traffic(
        &self,
        actor: ActorRole,
        actor_id: &str,
        raw_payload: &Value,
        strict: bool,
        source_label: Option<String>,
    ) -> Result<TrafficImportReport> {
        if actor != ActorRole::Operator {
            return Err(RuntimeError::Denied(
                "import_har_traffic requires Operator role".into(),
            ));
        }
        let state = self.store().read_arc()?;

        let raw_entries = raw_payload
            .pointer("/log/entries")
            .and_then(Value::as_array)
            .or_else(|| raw_payload.as_array())
            .ok_or_else(|| {
                RuntimeError::Denied(
                    "invalid HAR payload: expected HAR 1.2 `{\"log\": {\"entries\": [...]}}` or JSON array of `{request, response}` entries"
                        .into(),
                )
            })?;

        if raw_entries.len() > MAX_HAR_IMPORT_ENTRIES {
            return Err(RuntimeError::Denied(format!(
                "import_har_traffic is capped at {MAX_HAR_IMPORT_ENTRIES} entries per call (got {})",
                raw_entries.len()
            )));
        }

        let clean_source_label = source_label
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.chars().take(128).collect::<String>());

        let mut skipped_static_count = 0usize;
        let mut stripped_out_of_scope_count = 0usize;
        let mut stripped_denied_count = 0usize;
        let mut stripped_reasons = Vec::new();
        let mut staged = Vec::new();

        for (idx, entry_val) in raw_entries.iter().enumerate() {
            let entry_bytes_len = serde_json::to_vec(entry_val)?.len();
            if entry_bytes_len > MAX_HAR_ENTRY_BYTES {
                return Err(RuntimeError::Denied(format!(
                    "HAR entry #{idx} exceeds 2 MiB limit ({entry_bytes_len} bytes)"
                )));
            }
            let Some(req_obj) = entry_val.get("request").and_then(Value::as_object) else {
                return Err(RuntimeError::Denied(format!(
                    "HAR entry #{idx} is missing `request` object"
                )));
            };
            let resp_obj = entry_val.get("response").and_then(Value::as_object);

            let method_raw = req_obj
                .get("method")
                .and_then(Value::as_str)
                .unwrap_or("GET")
                .trim();
            let method_upper = method_raw.to_ascii_uppercase();
            let raw_url = req_obj
                .get("url")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let parsed = match Url::parse(raw_url) {
                Ok(u) => u,
                Err(e) => {
                    stripped_out_of_scope_count += 1;
                    stripped_reasons.push(format!("entry #{idx}: invalid URL '{raw_url}': {e}"));
                    continue;
                }
            };
            if !matches!(parsed.scheme(), "http" | "https") {
                stripped_out_of_scope_count += 1;
                stripped_reasons.push(format!(
                    "entry #{idx} ({raw_url}): unsupported scheme '{}'",
                    parsed.scheme()
                ));
                continue;
            }
            let Some(host) = parsed.host_str() else {
                stripped_out_of_scope_count += 1;
                stripped_reasons.push(format!("entry #{idx} ({raw_url}): missing host"));
                continue;
            };
            let port = parsed.port_or_known_default();

            // 1. Strict BoundaryPolicy Scope + `suppressed_target_keys` check (NEVER expands Scope).
            if !state.is_network_in_scope(host, port)
                || is_har_target_suppressed(&state, host, port, parsed.as_str())
            {
                stripped_out_of_scope_count += 1;
                stripped_reasons.push(format!(
                    "entry #{idx} ({method_upper} {}): target '{host}' is out of Case Scope",
                    parsed.as_str()
                ));
                continue;
            }

            // 2. Percent-decoded + dot-normalized operator `deny_rules` check.
            let raw_unparsed_path =
                extract_raw_url_path_before_parse(raw_url).unwrap_or(parsed.path());
            let norm_path = holmes_kernel::model::normalize_rule_path(raw_unparsed_path);
            let denied_rule = state
                .policy
                .denied_by(host, raw_unparsed_path)
                .or_else(|| state.policy.denied_by(host, parsed.path()))
                .or_else(|| state.policy.denied_by(host, &norm_path));
            if let Some(rule) = denied_rule {
                stripped_denied_count += 1;
                stripped_reasons.push(format!(
                    "entry #{idx} ({method_upper} {}): blocked by operator ban '{}' ({})",
                    parsed.as_str(),
                    rule.label,
                    rule.path_pattern
                ));
                continue;
            }
            let held_rule = state
                .policy
                .held_by(host, raw_unparsed_path)
                .or_else(|| state.policy.held_by(host, parsed.path()))
                .or_else(|| state.policy.held_by(host, &norm_path));
            if let Some(hold) = held_rule {
                stripped_denied_count += 1;
                stripped_reasons.push(format!(
                    "entry #{idx} ({method_upper} {}): {} ({})",
                    parsed.as_str(),
                    crate::broker::pending_chat_hold_error(hold),
                    hold.path_pattern
                ));
                continue;
            }

            if !matches!(
                method_upper.as_str(),
                "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
            ) {
                continue;
            }

            let req_headers = parse_har_headers_map(req_obj.get("headers"));
            let resp_headers = parse_har_headers_map(resp_obj.and_then(|r| r.get("headers")));

            let content_obj = resp_obj
                .and_then(|r| r.get("content"))
                .and_then(Value::as_object);
            let mime_type = content_obj
                .and_then(|c| c.get("mimeType"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .or_else(|| {
                    resp_headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                        .map(|(_, v)| v.trim().to_string())
                        .filter(|s| !s.is_empty())
                });

            // 3. Skip static binary media.
            if is_static_binary_har_media(parsed.path(), mime_type.as_deref()) {
                skipped_static_count += 1;
                continue;
            }

            let req_body = req_obj
                .get("postData")
                .and_then(|pd| pd.get("text"))
                .and_then(Value::as_str)
                .or_else(|| req_obj.get("body").and_then(Value::as_str))
                .map(ToOwned::to_owned);

            let status = resp_obj
                .and_then(|r| r.get("status"))
                .and_then(Value::as_u64)
                .filter(|&s| (100..=599).contains(&s))
                .map(|s| s as u16);

            let resp_body = if let Some(c_obj) = content_obj {
                let raw_txt = c_obj.get("text").and_then(Value::as_str).unwrap_or("");
                let is_b64 = c_obj
                    .get("encoding")
                    .and_then(Value::as_str)
                    .is_some_and(|e| e.eq_ignore_ascii_case("base64"));
                if is_b64 && !raw_txt.is_empty() {
                    match base64::engine::general_purpose::STANDARD.decode(raw_txt.trim()) {
                        Ok(decoded) => String::from_utf8_lossy(&decoded).into_owned(),
                        Err(_) => raw_txt.to_string(),
                    }
                } else {
                    raw_txt.to_string()
                }
            } else {
                resp_obj
                    .and_then(|r| r.get("body"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string()
            };

            let body_len = content_obj
                .and_then(|c| c.get("size"))
                .and_then(Value::as_i64)
                .filter(|&sz| sz >= 0)
                .map(|sz| sz as u64)
                .or_else(|| {
                    resp_obj
                        .and_then(|r| r.get("body_len"))
                        .and_then(Value::as_u64)
                })
                .unwrap_or(resp_body.len() as u64);

            let Some(origin) = normalize_web_origin_url(parsed.as_str()) else {
                stripped_out_of_scope_count += 1;
                stripped_reasons.push(format!("entry #{idx} ({raw_url}): invalid web origin"));
                continue;
            };
            let path: String = parsed.path().chars().take(512).collect();
            let path_template = endpoint_path_template(&path);
            let vector = endpoint_vector(&path, parsed.query().unwrap_or(""), req_body.as_deref());
            let role = entry_val
                .get("role")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("imported")
                .chars()
                .take(64)
                .collect::<String>();
            let content_type = mime_type.map(|ct| ct.chars().take(128).collect::<String>());

            let mut final_resp_headers = resp_headers;
            if let Some(ref ct) = content_type
                && !final_resp_headers
                    .keys()
                    .any(|k| k.eq_ignore_ascii_case("content-type"))
            {
                final_resp_headers.insert("content-type".into(), ct.clone());
            }

            staged.push(StagedHarItem {
                method_upper,
                canonical_url: parsed.to_string(),
                origin,
                path,
                path_template,
                role,
                vector,
                status,
                content_type,
                body_len,
                req_headers,
                req_body,
                resp_headers: final_resp_headers,
                resp_body,
            });
        }

        if strict && (stripped_out_of_scope_count > 0 || stripped_denied_count > 0) {
            return Err(RuntimeError::Denied(format!(
                "strict HAR import rejected ({stripped_out_of_scope_count} out-of-scope, {stripped_denied_count} banned): {}",
                stripped_reasons.join("; ")
            )));
        }

        if staged.is_empty() {
            let _ = self.sync_traffic_index()?;
            return Ok(TrafficImportReport {
                imported_count: 0,
                skipped_static_count,
                stripped_out_of_scope_count,
                stripped_denied_count,
                stripped_reasons,
                artifact_hashes: Vec::new(),
                revision: state.revision,
            });
        }

        let mut artifact_hashes = Vec::with_capacity(staged.len());
        let mut summaries = Vec::with_capacity(staged.len());
        let label_tag = clean_source_label.as_deref().unwrap_or("har");

        for item in staged {
            let capture = json!({
                "provenance": "imported_har",
                "on_wire": false,
                "source_label": clean_source_label,
                "request": {
                    "method": item.method_upper,
                    "url": item.canonical_url,
                    "headers": item.req_headers,
                    "body": item.req_body,
                },
                "response": {
                    "status": item.status,
                    "headers": item.resp_headers,
                    "is_binary": false,
                    "body_len": item.body_len,
                    "body": item.resp_body,
                }
            });
            let art_label: String = format!(
                "imported-har:{label_tag} {} {}",
                item.method_upper, item.path
            )
            .chars()
            .take(240)
            .collect();
            let meta = self.store().store_artifact(
                ActorRole::Operator,
                actor_id,
                IMPORTED_HAR_MEDIA_TYPE,
                art_label,
                &serde_json::to_vec_pretty(&capture)?,
            )?;
            artifact_hashes.push(meta.hash.clone());
            summaries.push(ImportedTrafficSummary {
                method: item.method_upper,
                origin: item.origin,
                path: item.path,
                path_template: item.path_template,
                role: item.role,
                vector: item.vector,
                status: item.status,
                content_type: item.content_type,
                body_len: item.body_len,
                source_label: clean_source_label.clone(),
                artifact_hash: Some(meta.hash),
            });
        }

        let imported_count = summaries.len();
        let updated = self
            .store()
            .import_traffic(ActorRole::Operator, actor_id, summaries)?;
        let _ = self.sync_traffic_index()?;
        let _ = self.events().send(RuntimeEvent::CaseUpdated {
            case_id: updated.case_id.clone(),
            revision: updated.revision,
        });

        Ok(TrafficImportReport {
            imported_count,
            skipped_static_count,
            stripped_out_of_scope_count,
            stripped_denied_count,
            stripped_reasons,
            artifact_hashes,
            revision: updated.revision,
        })
    }
}
