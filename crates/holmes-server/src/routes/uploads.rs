//! Streaming multipart `.zip` source-code upload endpoints (up to 5 GiB by default).
//!
//! Uploaded archives are streamed directly to a private staging directory on disk (never buffered
//! in RAM), validated against size and ZIP-magic bounds, extracted on Tokio's blocking pool via
//! [`holmes_runtime::extract_source_zip_safely`], optionally unwrapped when wrapped in a single
//! top-level folder, moved into `<case_dir>/uploads/repos/<repo_id>`, and registered as
//! [`holmes_kernel::TargetSpec::RepoPath`] so `code_graph_query`, `repo:` reads, `web_greybox`,
//! and Docker read-only bind mounts activate immediately.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use axum::Json;
use axum::extract::multipart::Field;
use axum::extract::{Multipart, Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode, header};
use holmes_kernel::{TargetSpec, expand_target_specs};
use holmes_runtime::{
    RuntimeError, RuntimeEvent, SourceZipExtractReport, extract_source_zip_safely_with_password,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::io::{AsyncWriteExt, BufWriter};
use uuid::Uuid;

use super::api_err;
use super::cases::{CreateCaseReq, create_case_inner};
use crate::{AppState, valid_case_id};

const STREAM_BUF_BYTES: usize = 256 * 1024;
const MULTIPART_OVERHEAD_BYTES: u64 = 64 * 1024 * 1024;
const MAX_TEXT_FIELD_BYTES: usize = 4 * 1024;
const MAX_METADATA_FIELD_BYTES: usize = 64 * 1024;
const MAX_FILES_PER_CREATE_REQ: usize = 16;

type ApiResult<T> = std::result::Result<T, (StatusCode, Json<Value>)>;

/// RAII cleanup guard ensuring staging or uncommitted directories are removed on error, panic, or
/// client disconnect mid-upload.
struct DirCleanupGuard {
    path: Option<PathBuf>,
    prune_empty_parent: bool,
}

impl DirCleanupGuard {
    fn new(path: PathBuf) -> Self {
        Self {
            path: Some(path),
            prune_empty_parent: false,
        }
    }

    fn with_prune_empty_parent(mut self) -> Self {
        self.prune_empty_parent = true;
        self
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for DirCleanupGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = fs::remove_dir_all(&p);
            if self.prune_empty_parent
                && let Some(parent) = p.parent()
            {
                let _ = fs::remove_dir(parent);
            }
        }
    }
}

#[derive(Default, Deserialize)]
struct RepoZipMeta {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    commit: Option<String>,
    #[serde(default)]
    bound_web_origin: Option<String>,
    #[serde(default)]
    unwrap_single_root: Option<bool>,
    #[serde(default)]
    password: Option<String>,
}

struct StagedArchive {
    zip_path: PathBuf,
    filename: String,
    archive_bytes: u64,
}

struct ExtractedArchive {
    source_root: PathBuf,
    unwrapped_root: Option<String>,
    filename: String,
    archive_bytes: u64,
    report: SourceZipExtractReport,
}

#[derive(Debug, Serialize)]
struct RepoUploadSummary {
    repo_id: String,
    path: String,
    target: TargetSpec,
    archive_bytes: u64,
    extracted_files: u64,
    extracted_dirs: u64,
    extracted_bytes: u64,
    skipped_symlinks: u64,
    skipped_special_files: u64,
    skipped_metadata_entries: u64,
    unwrapped_root: Option<String>,
    warnings: Vec<String>,
}

/// `POST /api/cases/{id}/targets/upload-repo`
///
/// Multipart fields (accepted in any order; placing text fields before `file` enables immediate
/// fail-fast validation before streaming large archives):
/// - `file`: `.zip` archive (required, single file, <= `UploadConfig::max_zip_bytes`, default 5 GiB)
/// - `id`: optional repository target ID (`[A-Za-z0-9][A-Za-z0-9_-]{0,63}`)
/// - `commit`: optional commit ref string
/// - `bound_web_origin`: optional bare `http(s)://host[:port]` origin for grey-box mapping
/// - `unwrap_single_root`: optional boolean (default `true`)
/// - `reason`: optional ledger audit reason
pub(super) async fn upload_case_repo_zip(
    State(state): State<AppState>,
    AxumPath(case_id): AxumPath<String>,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let Some(broker) = state.ensure_live_broker(&case_id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let cfg = state.upload_config;
    check_content_length_fast(&headers, cfg.max_zip_bytes)?;

    let case_dir = broker.store().directory().to_path_buf();
    let uploads_root = case_dir.join("uploads");
    let repos_root = uploads_root.join("repos");
    let staging_dir = uploads_root.join(format!(".staging-{}", Uuid::new_v4().simple()));
    fs::create_dir_all(&staging_dir).map_err(io_err_to_api)?;
    let _staging_guard = DirCleanupGuard::new(staging_dir.clone()).with_prune_empty_parent();

    let mut meta = RepoZipMeta::default();
    let mut reason: Option<String> = None;
    let mut staged: Option<StagedArchive> = None;
    let mut total_uploaded_bytes: u64 = 0;

    while let Some(field) = multipart.next_field().await.map_err(multipart_err_to_api)? {
        let name = field.name().unwrap_or_default().to_string();
        match name.as_str() {
            "file" => {
                if staged.is_some() {
                    return Err(api_err(
                        StatusCode::BAD_REQUEST,
                        "upload-repo accepts only one 'file' field per request",
                    ));
                }
                let zip_path = staging_dir.join("upload.zip");
                staged = Some(
                    stream_zip_field_to_disk(
                        field,
                        &zip_path,
                        cfg.max_zip_bytes,
                        &mut total_uploaded_bytes,
                    )
                    .await?,
                );
            }
            "id" => {
                let raw = read_bounded_text(field, MAX_TEXT_FIELD_BYTES, "id").await?;
                let trimmed = raw.trim().to_string();
                if !trimmed.is_empty() {
                    validate_explicit_repo_id(&trimmed)?;
                    ensure_repo_id_available(&broker, &repos_root, &trimmed)?;
                    meta.id = Some(trimmed);
                }
            }
            "commit" => {
                let raw = read_bounded_text(field, MAX_TEXT_FIELD_BYTES, "commit").await?;
                let trimmed = raw.trim().to_string();
                if !trimmed.is_empty() {
                    meta.commit = Some(trimmed);
                }
            }
            "bound_web_origin" => {
                let raw =
                    read_bounded_text(field, MAX_TEXT_FIELD_BYTES, "bound_web_origin").await?;
                let trimmed = raw.trim().to_string();
                if !trimmed.is_empty() {
                    validate_bound_origin_early(&trimmed)?;
                    meta.bound_web_origin = Some(trimmed);
                }
            }
            "unwrap_single_root" => {
                let raw =
                    read_bounded_text(field, MAX_TEXT_FIELD_BYTES, "unwrap_single_root").await?;
                if !raw.trim().is_empty() {
                    meta.unwrap_single_root = Some(parse_bool_flag(&raw));
                }
            }
            "reason" => {
                let raw = read_bounded_text(field, MAX_TEXT_FIELD_BYTES, "reason").await?;
                let trimmed = raw.trim().to_string();
                if !trimmed.is_empty() {
                    reason = Some(trimmed);
                }
            }
            "password" => {
                let raw = read_bounded_text(field, MAX_TEXT_FIELD_BYTES, "password").await?;
                if !raw.is_empty() {
                    meta.password = Some(raw);
                }
            }
            other => {
                return Err(api_err(
                    StatusCode::BAD_REQUEST,
                    format!("unexpected multipart field '{other}'"),
                ));
            }
        }
    }

    let staged = staged.ok_or_else(|| {
        api_err(
            StatusCode::BAD_REQUEST,
            "missing required 'file' field containing a .zip archive",
        )
    })?;

    let unwrap = meta.unwrap_single_root.unwrap_or(true);
    let extract_dir = staging_dir.join("extracted");
    let extracted = extract_staged_archive(
        staged,
        extract_dir,
        cfg.extract_limits,
        unwrap,
        meta.password.take(),
    )
    .await?;

    let (repo_id, final_dir, mut final_guard) = place_extracted_repo_for_case(
        &broker,
        &repos_root,
        meta.id.as_deref(),
        &extracted.filename,
        &extracted.source_root,
    )?;

    let abs_path = fs::canonicalize(&final_dir)
        .unwrap_or(final_dir)
        .to_string_lossy()
        .into_owned();
    let target = TargetSpec::RepoPath {
        id: repo_id.clone(),
        path: abs_path.clone(),
        commit: meta.commit,
        bound_web_origin: meta.bound_web_origin,
    };
    target
        .validate()
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;

    let reason_text = reason.unwrap_or_else(|| {
        format!(
            "Operator uploaded source ZIP archive '{}' as repo:{repo_id}",
            extracted.filename
        )
    });
    let updated = broker
        .store()
        .update_targets_latest(vec![target.clone()], Vec::new(), reason_text)
        .map_err(|e| api_err(StatusCode::CONFLICT, e.to_string()))?;
    final_guard.disarm();

    let _ = broker.events().send(RuntimeEvent::CaseUpdated {
        case_id: updated.case_id.clone(),
        revision: updated.revision,
    });

    let summary = build_upload_summary(repo_id, abs_path, target, extracted);
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "revision": updated.revision,
            "repo_id": summary.repo_id,
            "path": summary.path,
            "target": summary.target,
            "archive_bytes": summary.archive_bytes,
            "extracted_files": summary.extracted_files,
            "extracted_dirs": summary.extracted_dirs,
            "extracted_bytes": summary.extracted_bytes,
            "skipped_symlinks": summary.skipped_symlinks,
            "skipped_special_files": summary.skipped_special_files,
            "skipped_metadata_entries": summary.skipped_metadata_entries,
            "unwrapped_root": summary.unwrapped_root,
            "warnings": summary.warnings,
        })),
    ))
}

/// `POST /api/cases/from-repo-zip`
///
/// Atomically creates a new Case from one or more uploaded `.zip` repositories (plus optional extra
/// targets such as `web_origin` supplied inside `metadata.targets` for grey-box testing).
///
/// Multipart fields (accepted in any order; placing `metadata` before `file` enables fast-fail):
/// - `file` / `files`: 1..=16 `.zip` archives (combined size <= `UploadConfig::max_zip_bytes`, default 5 GiB)
/// - `metadata`: optional JSON matching `POST /api/cases` (`targets` and `objective` may be omitted)
/// - `repo_meta`: optional JSON array `[{ id?, commit?, bound_web_origin?, unwrap_single_root? }]`
/// - `id`, `commit`, `bound_web_origin`, `unwrap_single_root`: optional single-file shorthands
pub(super) async fn create_case_from_repo_zip(
    State(state): State<AppState>,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let cfg = state.upload_config;
    check_content_length_fast(&headers, cfg.max_zip_bytes)?;

    let staging_root = state.root_dir.join(".upload-staging");
    let staging_dir = staging_root.join(Uuid::new_v4().simple().to_string());
    fs::create_dir_all(&staging_dir).map_err(io_err_to_api)?;
    let _staging_guard = DirCleanupGuard::new(staging_dir.clone()).with_prune_empty_parent();

    let mut metadata_raw: Option<String> = None;
    let mut repo_meta_list: Option<Vec<RepoZipMeta>> = None;
    let mut shorthand = RepoZipMeta::default();
    let mut staged_files: Vec<StagedArchive> = Vec::new();
    let mut total_uploaded_bytes: u64 = 0;

    while let Some(field) = multipart.next_field().await.map_err(multipart_err_to_api)? {
        let name = field.name().unwrap_or_default().to_string();
        match name.as_str() {
            "file" | "files" => {
                if staged_files.len() >= MAX_FILES_PER_CREATE_REQ {
                    return Err(api_err(
                        StatusCode::BAD_REQUEST,
                        format!("at most {MAX_FILES_PER_CREATE_REQ} .zip archives per request"),
                    ));
                }
                let zip_path = staging_dir.join(format!("upload-{}.zip", staged_files.len()));
                let item = stream_zip_field_to_disk(
                    field,
                    &zip_path,
                    cfg.max_zip_bytes,
                    &mut total_uploaded_bytes,
                )
                .await?;
                staged_files.push(item);
            }
            "metadata" => {
                let raw = read_bounded_text(field, MAX_METADATA_FIELD_BYTES, "metadata").await?;
                if !raw.trim().is_empty() {
                    let parsed = parse_case_metadata(&raw, &[])?;
                    validate_case_request_early(&state, &parsed)?;
                    metadata_raw = Some(raw);
                }
            }
            "repo_meta" => {
                let raw = read_bounded_text(field, MAX_METADATA_FIELD_BYTES, "repo_meta").await?;
                if !raw.trim().is_empty() {
                    let parsed: Vec<RepoZipMeta> =
                        serde_json::from_str(raw.trim()).map_err(|e| {
                            api_err(
                                StatusCode::BAD_REQUEST,
                                format!("invalid repo_meta JSON: {e}"),
                            )
                        })?;
                    if parsed.len() > MAX_FILES_PER_CREATE_REQ {
                        return Err(api_err(
                            StatusCode::BAD_REQUEST,
                            format!(
                                "repo_meta exceeds maximum of {MAX_FILES_PER_CREATE_REQ} entries"
                            ),
                        ));
                    }
                    for entry in &parsed {
                        if let Some(id) =
                            entry.id.as_deref().map(str::trim).filter(|s| !s.is_empty())
                        {
                            validate_explicit_repo_id(id)?;
                        }
                        if let Some(bwo) = entry
                            .bound_web_origin
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            validate_bound_origin_early(bwo)?;
                        }
                    }
                    repo_meta_list = Some(parsed);
                }
            }
            "id" => {
                let raw = read_bounded_text(field, MAX_TEXT_FIELD_BYTES, "id").await?;
                let trimmed = raw.trim().to_string();
                if !trimmed.is_empty() {
                    validate_explicit_repo_id(&trimmed)?;
                    shorthand.id = Some(trimmed);
                }
            }
            "commit" => {
                let raw = read_bounded_text(field, MAX_TEXT_FIELD_BYTES, "commit").await?;
                let trimmed = raw.trim().to_string();
                if !trimmed.is_empty() {
                    shorthand.commit = Some(trimmed);
                }
            }
            "bound_web_origin" => {
                let raw =
                    read_bounded_text(field, MAX_TEXT_FIELD_BYTES, "bound_web_origin").await?;
                let trimmed = raw.trim().to_string();
                if !trimmed.is_empty() {
                    validate_bound_origin_early(&trimmed)?;
                    shorthand.bound_web_origin = Some(trimmed);
                }
            }
            "unwrap_single_root" => {
                let raw =
                    read_bounded_text(field, MAX_TEXT_FIELD_BYTES, "unwrap_single_root").await?;
                if !raw.trim().is_empty() {
                    shorthand.unwrap_single_root = Some(parse_bool_flag(&raw));
                }
            }
            "password" => {
                let raw = read_bounded_text(field, MAX_TEXT_FIELD_BYTES, "password").await?;
                if !raw.is_empty() {
                    shorthand.password = Some(raw);
                }
            }
            other => {
                return Err(api_err(
                    StatusCode::BAD_REQUEST,
                    format!("unexpected multipart field '{other}'"),
                ));
            }
        }
    }

    if staged_files.is_empty() {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "missing required 'file' field containing a .zip archive",
        ));
    }

    let filenames: Vec<String> = staged_files.iter().map(|s| s.filename.clone()).collect();
    let mut req = match metadata_raw.as_deref() {
        Some(raw) => parse_case_metadata(raw, &filenames)?,
        None => parse_case_metadata("{}", &filenames)?,
    };
    validate_case_request_early(&state, &req)?;

    let mut per_file_meta = repo_meta_list.unwrap_or_default();
    if per_file_meta.len() > staged_files.len() {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "repo_meta has more entries than uploaded .zip files",
        ));
    }
    while per_file_meta.len() < staged_files.len() {
        per_file_meta.push(RepoZipMeta::default());
    }
    if staged_files.len() == 1 {
        let first = &mut per_file_meta[0];
        if first.id.is_none() {
            first.id = shorthand.id;
        }
        if first.commit.is_none() {
            first.commit = shorthand.commit;
        }
        if first.bound_web_origin.is_none() {
            first.bound_web_origin = shorthand.bound_web_origin;
        }
        if first.unwrap_single_root.is_none() {
            first.unwrap_single_root = shorthand.unwrap_single_root;
        }
    } else if shorthand.id.is_some() {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "use 'repo_meta' JSON array instead of a single 'id' field when uploading multiple .zip files",
        ));
    }
    // A top-level `password` acts as a shared fallback for every archive in a batch upload whose
    // per-file `repo_meta` entry omits `password`. It is never logged or persisted to the ledger.
    if let Some(shared_pw) = shorthand.password.as_deref().filter(|s| !s.is_empty()) {
        for entry in &mut per_file_meta {
            if entry.password.as_deref().is_none_or(str::is_empty) {
                entry.password = Some(shared_pw.to_string());
            }
        }
    }

    let mut remaining_unpack_bytes = cfg.extract_limits.max_total_bytes;
    let mut extracted_items: Vec<(ExtractedArchive, RepoZipMeta)> =
        Vec::with_capacity(staged_files.len());
    for (idx, (staged, mut meta)) in staged_files
        .into_iter()
        .zip(per_file_meta.into_iter())
        .enumerate()
    {
        if remaining_unpack_bytes == 0 {
            return Err(api_err(
                StatusCode::BAD_REQUEST,
                format!(
                    "combined extracted archive size exceeds limit of {} bytes",
                    cfg.extract_limits.max_total_bytes
                ),
            ));
        }
        let mut limits = cfg.extract_limits;
        limits.max_total_bytes = remaining_unpack_bytes;
        limits.max_single_file_bytes = limits.max_single_file_bytes.min(remaining_unpack_bytes);
        let unwrap = meta.unwrap_single_root.unwrap_or(true);
        let extract_dir = staging_dir.join(format!("extracted-{idx}"));
        let extracted =
            extract_staged_archive(staged, extract_dir, limits, unwrap, meta.password.take())
                .await?;
        remaining_unpack_bytes =
            remaining_unpack_bytes.saturating_sub(extracted.report.extracted_bytes);
        extracted_items.push((extracted, meta));
    }

    let case_id = match req
        .case_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(custom) => {
            if !valid_case_id(custom) {
                return Err(api_err(StatusCode::BAD_REQUEST, "invalid case_id"));
            }
            custom.to_string()
        }
        None => format!("case-{}", &Uuid::new_v4().simple().to_string()[..10]),
    };
    let case_dir = state.root_dir.join(&case_id);
    if case_dir.exists() {
        return Err(api_err(StatusCode::CONFLICT, "case_id already exists"));
    }
    let repos_root = case_dir.join("uploads").join("repos");
    fs::create_dir(&case_dir).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            api_err(StatusCode::CONFLICT, "case_id already exists")
        } else {
            io_err_to_api(e)
        }
    })?;
    let mut case_dir_guard = DirCleanupGuard::new(case_dir);
    fs::create_dir_all(&repos_root).map_err(io_err_to_api)?;

    let mut used_ids: BTreeSet<String> = req
        .targets
        .iter()
        .filter_map(|t| match t {
            TargetSpec::RepoPath { id, .. } => Some(id.clone()),
            _ => None,
        })
        .collect();
    let mut upload_summaries: Vec<RepoUploadSummary> = Vec::with_capacity(extracted_items.len());
    for (extracted, meta) in extracted_items {
        let explicit = meta.id.as_deref().map(str::trim).filter(|s| !s.is_empty());
        let repo_id = if let Some(id) = explicit {
            validate_explicit_repo_id(id)?;
            if used_ids.contains(id) {
                return Err(api_err(
                    StatusCode::CONFLICT,
                    format!("duplicate repo target id '{id}'"),
                ));
            }
            id.to_string()
        } else {
            derive_repo_id_from_filename(&extracted.filename, &used_ids)
        };
        let final_dir = repos_root.join(&repo_id);
        fs::rename(&extracted.source_root, &final_dir).map_err(io_err_to_api)?;
        let abs_path = fs::canonicalize(&final_dir)
            .unwrap_or(final_dir)
            .to_string_lossy()
            .into_owned();
        let target = TargetSpec::RepoPath {
            id: repo_id.clone(),
            path: abs_path.clone(),
            commit: meta
                .commit
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            bound_web_origin: meta
                .bound_web_origin
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
        };
        target
            .validate()
            .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
        used_ids.insert(repo_id.clone());
        req.targets.push(target.clone());
        upload_summaries.push(build_upload_summary(repo_id, abs_path, target, extracted));
    }

    let (status, mut body) = create_case_inner(state, req, Some(case_id), true).await?;
    case_dir_guard.disarm();
    if let Some(obj) = body.as_object_mut() {
        obj.insert("uploads".into(), json!(upload_summaries));
    }
    Ok((status, Json(body)))
}

fn check_content_length_fast(headers: &HeaderMap, max_zip_bytes: u64) -> ApiResult<()> {
    let Some(raw) = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
    else {
        return Ok(());
    };
    let Ok(len) = raw.trim().parse::<u64>() else {
        return Ok(());
    };
    let allowed = max_zip_bytes.saturating_add(MULTIPART_OVERHEAD_BYTES);
    if len > allowed {
        return Err(payload_too_large_err(max_zip_bytes));
    }
    Ok(())
}

fn payload_too_large_err(max_zip_bytes: u64) -> (StatusCode, Json<Value>) {
    api_err(
        StatusCode::PAYLOAD_TOO_LARGE,
        format!(
            "上传的 ZIP 文件超过大小上限（{}）/ Uploaded ZIP exceeds maximum size limit ({max_zip_bytes} bytes)",
            format_byte_limit(max_zip_bytes)
        ),
    )
}

fn format_byte_limit(bytes: u64) -> String {
    const GIB: u64 = 1024 * 1024 * 1024;
    const MIB: u64 = 1024 * 1024;
    const KIB: u64 = 1024;
    if bytes.is_multiple_of(GIB) {
        format!("{} GiB", bytes / GIB)
    } else if bytes.is_multiple_of(MIB) {
        format!("{} MiB", bytes / MIB)
    } else if bytes.is_multiple_of(KIB) {
        format!("{} KiB", bytes / KIB)
    } else {
        format!("{bytes} B")
    }
}

async fn read_bounded_text(
    mut field: Field<'_>,
    max_bytes: usize,
    field_name: &str,
) -> ApiResult<String> {
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = field.chunk().await.map_err(multipart_err_to_api)? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(api_err(
                StatusCode::PAYLOAD_TOO_LARGE,
                format!("multipart field '{field_name}' exceeds {max_bytes}-byte limit"),
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    String::from_utf8(buf).map_err(|_| {
        api_err(
            StatusCode::BAD_REQUEST,
            format!("multipart field '{field_name}' must be valid UTF-8"),
        )
    })
}

async fn stream_zip_field_to_disk(
    mut field: Field<'_>,
    zip_path: &Path,
    max_zip_bytes: u64,
    total_uploaded_bytes: &mut u64,
) -> ApiResult<StagedArchive> {
    let raw_name = field.file_name().unwrap_or("repository.zip").to_string();
    let filename = Path::new(&raw_name)
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("repository.zip")
        .to_string();
    if field.file_name().is_some() && !filename.to_ascii_lowercase().ends_with(".zip") {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            format!("only .zip archives are supported (got '{filename}')"),
        ));
    }

    let file = tokio::fs::File::create(zip_path)
        .await
        .map_err(io_err_to_api)?;
    let mut writer = BufWriter::with_capacity(STREAM_BUF_BYTES, file);
    let mut file_bytes: u64 = 0;
    let mut magic = [0u8; 4];
    let mut magic_len: usize = 0;

    while let Some(chunk) = field.chunk().await.map_err(multipart_err_to_api)? {
        if chunk.is_empty() {
            continue;
        }
        let next_total = total_uploaded_bytes.saturating_add(chunk.len() as u64);
        if next_total > max_zip_bytes {
            return Err(payload_too_large_err(max_zip_bytes));
        }
        if magic_len < 4 {
            let take = (4 - magic_len).min(chunk.len());
            magic[magic_len..magic_len + take].copy_from_slice(&chunk[..take]);
            magic_len += take;
            if magic_len == 4 && !is_zip_magic(magic) {
                return Err(api_err(
                    StatusCode::BAD_REQUEST,
                    format!("file '{filename}' does not have a valid ZIP header"),
                ));
            }
        }
        writer.write_all(&chunk).await.map_err(io_err_to_api)?;
        *total_uploaded_bytes = next_total;
        file_bytes = file_bytes.saturating_add(chunk.len() as u64);
    }
    writer.flush().await.map_err(io_err_to_api)?;

    if file_bytes < 4 || !is_zip_magic(magic) {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            format!("file '{filename}' is empty or not a valid ZIP archive"),
        ));
    }

    Ok(StagedArchive {
        zip_path: zip_path.to_path_buf(),
        filename,
        archive_bytes: file_bytes,
    })
}

fn is_zip_magic(magic: [u8; 4]) -> bool {
    matches!(&magic, b"PK\x03\x04" | b"PK\x05\x06" | b"PK\x07\x08")
}

async fn extract_staged_archive(
    staged: StagedArchive,
    extract_dir: PathBuf,
    limits: holmes_runtime::SourceZipExtractLimits,
    unwrap_single_root: bool,
    password: Option<String>,
) -> ApiResult<ExtractedArchive> {
    let zip_path = staged.zip_path.clone();
    let extract_dir_clone = extract_dir.clone();
    let report = tokio::task::spawn_blocking(move || {
        extract_source_zip_safely_with_password(
            &zip_path,
            &extract_dir_clone,
            limits,
            password.as_deref().map(str::as_bytes),
        )
    })
    .await
    .map_err(|e| {
        api_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("extraction task failed: {e}"),
        )
    })?
    .map_err(runtime_err_to_api)?;

    // Drop the raw uploaded `.zip` immediately so multi-GB archives are not duplicated on disk.
    let _ = fs::remove_file(&staged.zip_path);

    let (source_root, unwrapped_root) =
        resolve_unwrapped_source_root(&extract_dir, unwrap_single_root);
    Ok(ExtractedArchive {
        source_root,
        unwrapped_root,
        filename: staged.filename,
        archive_bytes: staged.archive_bytes,
        report,
    })
}

fn resolve_unwrapped_source_root(extract_dir: &Path, unwrap: bool) -> (PathBuf, Option<String>) {
    if !unwrap {
        return (extract_dir.to_path_buf(), None);
    }
    let Ok(read_dir) = fs::read_dir(extract_dir) else {
        return (extract_dir.to_path_buf(), None);
    };
    let mut significant = Vec::new();
    for entry in read_dir.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == ".DS_Store" || name == "__MACOSX" {
            continue;
        }
        significant.push((name, entry.path()));
        if significant.len() > 1 {
            return (extract_dir.to_path_buf(), None);
        }
    }
    if let Some((name, path)) = significant.into_iter().next()
        && let Ok(meta) = fs::symlink_metadata(&path)
        && meta.file_type().is_dir()
        && !meta.file_type().is_symlink()
    {
        return (path, Some(name));
    }
    (extract_dir.to_path_buf(), None)
}

fn validate_explicit_repo_id(id: &str) -> ApiResult<()> {
    let ok = !id.is_empty()
        && id.len() <= 64
        && !id.starts_with('-')
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !ok {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "repo target id must be 1-64 ASCII letters, digits, '-' or '_' (and must not start with '-')",
        ));
    }
    Ok(())
}

fn validate_bound_origin_early(origin: &str) -> ApiResult<()> {
    TargetSpec::RepoPath {
        id: "probe".into(),
        path: "/probe".into(),
        commit: None,
        bound_web_origin: Some(origin.to_string()),
    }
    .validate()
    .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))
}

fn collect_used_repo_ids(
    broker: &holmes_runtime::RuntimeBroker,
    repos_root: &Path,
) -> ApiResult<BTreeSet<String>> {
    let state = broker
        .store()
        .read_arc()
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let mut used: BTreeSet<String> = state
        .targets
        .keys()
        .filter_map(|k| k.strip_prefix("repo:").map(ToOwned::to_owned))
        .collect();
    if let Ok(entries) = fs::read_dir(repos_root) {
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                used.insert(name.to_string());
            }
        }
    }
    Ok(used)
}

fn ensure_repo_id_available(
    broker: &holmes_runtime::RuntimeBroker,
    repos_root: &Path,
    repo_id: &str,
) -> ApiResult<()> {
    let used = collect_used_repo_ids(broker, repos_root)?;
    if used.contains(repo_id) {
        return Err(api_err(
            StatusCode::CONFLICT,
            format!("repo target 'repo:{repo_id}' already exists in this Case"),
        ));
    }
    Ok(())
}

fn derive_repo_id_from_filename(filename: &str, used: &BTreeSet<String>) -> String {
    let stem = filename
        .strip_suffix(".zip")
        .or_else(|| filename.strip_suffix(".ZIP"))
        .or_else(|| {
            if filename.to_ascii_lowercase().ends_with(".zip") {
                Some(&filename[..filename.len() - 4])
            } else {
                None
            }
        })
        .unwrap_or(filename);

    let mut slug = String::new();
    let mut prev_dash = false;
    for ch in stem.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash {
            slug.push('-');
            prev_dash = true;
        }
    }
    let cleaned = slug.trim_matches(|c| c == '-' || c == '_');
    let mut base = if cleaned.is_empty() {
        "repo".to_string()
    } else {
        cleaned.to_string()
    };
    if base.len() > 56 {
        base.truncate(56);
        while base.ends_with('-') {
            base.pop();
        }
        if base.is_empty() {
            base = "repo".to_string();
        }
    }
    if !used.contains(&base) {
        return base;
    }
    for n in 2..=9999u32 {
        let candidate = format!("{base}-{n}");
        if !used.contains(&candidate) {
            return candidate;
        }
    }
    format!("repo-{}", &Uuid::new_v4().simple().to_string()[..8])
}

fn place_extracted_repo_for_case(
    broker: &holmes_runtime::RuntimeBroker,
    repos_root: &Path,
    explicit_id: Option<&str>,
    filename: &str,
    source_root: &Path,
) -> ApiResult<(String, PathBuf, DirCleanupGuard)> {
    fs::create_dir_all(repos_root).map_err(io_err_to_api)?;
    let mut used = collect_used_repo_ids(broker, repos_root)?;
    if let Some(id) = explicit_id {
        validate_explicit_repo_id(id)?;
        if used.contains(id) {
            return Err(api_err(
                StatusCode::CONFLICT,
                format!("repo target 'repo:{id}' already exists in this Case"),
            ));
        }
        let final_dir = repos_root.join(id);
        fs::rename(source_root, &final_dir).map_err(|e| {
            if matches!(
                e.kind(),
                std::io::ErrorKind::AlreadyExists | std::io::ErrorKind::DirectoryNotEmpty
            ) {
                api_err(
                    StatusCode::CONFLICT,
                    format!("repo target 'repo:{id}' already exists in this Case"),
                )
            } else {
                io_err_to_api(e)
            }
        })?;
        return Ok((
            id.to_string(),
            final_dir.clone(),
            DirCleanupGuard::new(final_dir),
        ));
    }

    for _ in 0..32 {
        let candidate = derive_repo_id_from_filename(filename, &used);
        let final_dir = repos_root.join(&candidate);
        match fs::rename(source_root, &final_dir) {
            Ok(()) => {
                return Ok((
                    candidate,
                    final_dir.clone(),
                    DirCleanupGuard::new(final_dir),
                ));
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::AlreadyExists | std::io::ErrorKind::DirectoryNotEmpty
                ) =>
            {
                used.insert(candidate);
            }
            Err(e) => return Err(io_err_to_api(e)),
        }
    }
    Err(api_err(
        StatusCode::CONFLICT,
        "could not allocate a unique repository target id after concurrent uploads",
    ))
}

fn parse_case_metadata(raw: &str, filenames: &[String]) -> ApiResult<CreateCaseReq> {
    let mut map: Map<String, Value> = serde_json::from_str(raw.trim()).map_err(|e| {
        api_err(
            StatusCode::BAD_REQUEST,
            format!("invalid metadata JSON: {e}"),
        )
    })?;
    let missing_objective = map
        .get("objective")
        .and_then(Value::as_str)
        .is_none_or(|s| s.trim().is_empty());
    if missing_objective {
        let label = if filenames.is_empty() {
            "uploaded source repository".to_string()
        } else {
            filenames.join(", ")
        };
        map.insert(
            "objective".into(),
            Value::String(format!("Source code security audit of {label}")),
        );
    }
    serde_json::from_value(Value::Object(map)).map_err(|e| {
        api_err(
            StatusCode::BAD_REQUEST,
            format!("invalid metadata fields: {e}"),
        )
    })
}

fn validate_case_request_early(state: &AppState, req: &CreateCaseReq) -> ApiResult<()> {
    if let Some(cid) = req
        .case_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !valid_case_id(cid) {
            return Err(api_err(StatusCode::BAD_REQUEST, "invalid case_id"));
        }
        if state.root_dir.join(cid).exists() {
            return Err(api_err(StatusCode::CONFLICT, "case_id already exists"));
        }
    }
    if let Some(pid) = req
        .program_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && !valid_case_id(pid)
    {
        return Err(api_err(StatusCode::BAD_REQUEST, "invalid program_id"));
    }
    if !req.targets.is_empty() {
        expand_target_specs(req.targets.clone())
            .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    }
    Ok(())
}

fn build_upload_summary(
    repo_id: String,
    path: String,
    target: TargetSpec,
    extracted: ExtractedArchive,
) -> RepoUploadSummary {
    let mut warnings = Vec::new();
    if extracted.report.skipped_symlinks > 0 {
        warnings.push(format!(
            "Skipped {} symlink entry(ies) for security",
            extracted.report.skipped_symlinks
        ));
    }
    if extracted.report.skipped_special_files > 0 {
        warnings.push(format!(
            "Skipped {} special non-regular file entry(ies)",
            extracted.report.skipped_special_files
        ));
    }
    RepoUploadSummary {
        repo_id,
        path,
        target,
        archive_bytes: extracted.archive_bytes,
        extracted_files: extracted.report.extracted_files,
        extracted_dirs: extracted.report.extracted_dirs,
        extracted_bytes: extracted.report.extracted_bytes,
        skipped_symlinks: extracted.report.skipped_symlinks,
        skipped_special_files: extracted.report.skipped_special_files,
        skipped_metadata_entries: extracted.report.skipped_metadata_entries,
        unwrapped_root: extracted.unwrapped_root,
        warnings,
    }
}

fn parse_bool_flag(raw: &str) -> bool {
    !matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "0" | "false" | "no" | "off"
    )
}

fn multipart_err_to_api(
    err: axum::extract::multipart::MultipartError,
) -> (StatusCode, Json<Value>) {
    api_err(
        err.status(),
        format!("multipart upload error: {}", err.body_text()),
    )
}

fn runtime_err_to_api(err: RuntimeError) -> (StatusCode, Json<Value>) {
    match err {
        RuntimeError::Denied(msg) | RuntimeError::Sandbox(msg) => {
            api_err(StatusCode::BAD_REQUEST, msg)
        }
        RuntimeError::Io(io_err) => io_err_to_api(io_err),
        other => api_err(StatusCode::BAD_REQUEST, other.to_string()),
    }
}

fn io_err_to_api(err: std::io::Error) -> (StatusCode, Json<Value>) {
    #[cfg(unix)]
    if err.raw_os_error() == Some(libc::ENOSPC) {
        return api_err(
            StatusCode::INSUFFICIENT_STORAGE,
            "insufficient disk space while storing or extracting uploaded archive",
        );
    }
    api_err(
        StatusCode::INTERNAL_SERVER_ERROR,
        format!("storage error while processing upload: {err}"),
    )
}
