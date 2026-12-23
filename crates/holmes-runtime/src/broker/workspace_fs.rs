//! Jailed Case workspace & read-only target repository file operations (`fs_read`, `fs_write`, `fs_append`, `fs_list`, `fs_search`).

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use holmes_kernel::{ActorRole, ArtifactMeta, CaseState, TargetSpec};
use regex::Regex;

use super::{
    DEFAULT_FS_READ_WINDOW_CHARS, FileSearchHit, FsReadOptions, MAX_READ_BYTES,
    MAX_SEARCH_FILE_BYTES, MAX_SEARCH_HITS_PER_LINE, MAX_WINDOWED_READ_BYTES, RuntimeBroker,
    SEARCH_SNIPPET_RADIUS_CHARS,
};
use crate::sandbox::{
    LocalWorkspaceSandbox, open_nofollow_read, resolve_jailed_path, write_nofollow_file,
};
use crate::{Result, RuntimeError};

impl RuntimeBroker {
    // -----------------------------------------------------------------------
    // 3. Workspace & Mounted Repo/Binary File Operations
    // -----------------------------------------------------------------------

    /// Resolve workspace-relative paths, `repo:<id>/<rel>`, `binary:<id>`, or
    /// `artifact:<blake3_hash>` / `artifacts/<blake3_hash>` (fail-closed validated).
    fn resolve_readable_path(&self, state: &CaseState, spec: &str) -> Result<PathBuf> {
        self.resolve_readable_path_with_repo(state, spec)
            .map(|(path, _)| path)
    }

    /// Resolve workspace-relative paths, `repo:<id>/<rel>`, authorized absolute paths under a
    /// `TargetSpec::RepoPath`, `binary:<id>`, or `artifact:<blake3_hash>` / `artifacts/<blake3_hash>`
    /// (fail-closed validated). Also returns `(repo_id, rel_path)` when targeting a file inside an
    /// authorized repository so callers can update in-memory white-box coverage (`v4.6.4`).
    fn resolve_readable_path_with_repo(
        &self,
        state: &CaseState,
        spec: &str,
    ) -> Result<(PathBuf, Option<(String, String)>)> {
        if let Some(raw_hash) = spec
            .strip_prefix("artifact:")
            .or_else(|| spec.strip_prefix("artifacts/"))
        {
            let clean = raw_hash
                .trim()
                .trim_end_matches('.')
                .trim_end_matches('…')
                .to_ascii_lowercase();
            if clean.len() == 64 && clean.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Ok((self.store.artifacts_dir().join(clean), None));
            }
            if (8..64).contains(&clean.len()) && clean.bytes().all(|b| b.is_ascii_hexdigit()) {
                let mut matches: Vec<&str> = state
                    .artifacts
                    .keys()
                    .filter(|h| h.starts_with(&clean))
                    .map(String::as_str)
                    .collect();
                if matches.len() == 1 {
                    return Ok((self.store.artifacts_dir().join(matches[0]), None));
                }
                if matches.len() > 1 {
                    return Err(RuntimeError::Denied(format!(
                        "ambiguous artifact hash prefix '{raw_hash}' ({} matches)",
                        matches.len()
                    )));
                }
                // Fallback scan on disk if an artifact was written moments ago.
                matches.clear();
                let mut disk_matches: Vec<String> = Vec::new();
                if let Ok(entries) = fs::read_dir(self.store.artifacts_dir()) {
                    for entry in entries.flatten() {
                        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                        if name.len() == 64
                            && name.bytes().all(|b| b.is_ascii_hexdigit())
                            && name.starts_with(&clean)
                        {
                            disk_matches.push(name);
                        }
                    }
                }
                if disk_matches.len() == 1 {
                    return Ok((self.store.artifacts_dir().join(&disk_matches[0]), None));
                }
                if disk_matches.len() > 1 {
                    return Err(RuntimeError::Denied(format!(
                        "ambiguous artifact hash prefix '{raw_hash}' ({} matches)",
                        disk_matches.len()
                    )));
                }
                return Err(RuntimeError::Denied(format!(
                    "unknown artifact hash prefix '{raw_hash}'"
                )));
            }
            return Err(RuntimeError::Denied(format!(
                "invalid artifact hash '{raw_hash}'"
            )));
        }
        if let Some(rest) = spec.strip_prefix("repo:") {
            let (repo_id, rel) = rest.split_once('/').unwrap_or((rest, ""));
            let key = format!("repo:{repo_id}");
            let Some(TargetSpec::RepoPath { path, .. }) = state.targets.get(&key) else {
                return Err(RuntimeError::Denied(format!(
                    "unknown repo target '{repo_id}'"
                )));
            };
            let base = PathBuf::from(path);
            let rel_clean = rel.trim_start_matches('/');
            return if rel_clean.is_empty() {
                Ok((base, None))
            } else {
                let resolved = resolve_jailed_path(&base, rel_clean, false)?;
                Ok((resolved, Some((repo_id.to_string(), rel_clean.to_string()))))
            };
        }
        if let Some(bin_id) = spec.strip_prefix("binary:") {
            let key = format!("binary:{bin_id}");
            let Some(TargetSpec::BinaryFile { path, .. }) = state.targets.get(&key) else {
                return Err(RuntimeError::Denied(format!(
                    "unknown binary target '{bin_id}'"
                )));
            };
            return Ok((PathBuf::from(path), None));
        }
        // `v4.6.4`: Map authorized disk absolute paths strictly contained inside a declared
        // `TargetSpec::RepoPath` root (e.g., paths printed by `shell_exec` or `tier0`) through
        // `resolve_jailed_path` instead of rejecting them as workspace-relative traversal.
        let spec_path = Path::new(spec);
        if spec_path.is_absolute() {
            for target in state.targets.values() {
                let TargetSpec::RepoPath { id, path, .. } = target else {
                    continue;
                };
                let base = PathBuf::from(path);
                let Ok(meta) = fs::symlink_metadata(&base) else {
                    continue;
                };
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    continue;
                }
                let Ok(canon_base) = fs::canonicalize(&base) else {
                    continue;
                };
                if let Ok(rel) = spec_path
                    .strip_prefix(&base)
                    .or_else(|_| spec_path.strip_prefix(&canon_base))
                {
                    let rel_str = rel
                        .to_string_lossy()
                        .replace('\\', "/")
                        .trim_start_matches('/')
                        .to_string();
                    if rel_str.is_empty() {
                        return Ok((canon_base, None));
                    }
                    let resolved = resolve_jailed_path(&canon_base, &rel_str, false)?;
                    return Ok((resolved, Some((id.clone(), rel_str))));
                }
            }
        }
        let norm = normalize_workspace_rel_path(spec);
        if norm.is_empty() {
            LocalWorkspaceSandbox::new(self.store.workspace_dir()).prepare()?;
            return Ok((self.store.workspace_dir(), None));
        }
        let primary = resolve_jailed_path(&self.store.workspace_dir(), norm, true)?;
        if !primary.exists() {
            // Backward-compatible fallback for legacy Cases that wrote into a real nested
            // `workspace/workspace/<norm>` directory before the self-symlink guard.
            let legacy_nested_root = self.store.workspace_dir().join("workspace");
            if fs::symlink_metadata(&legacy_nested_root)
                .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
                && let Ok(fallback) = resolve_jailed_path(&legacy_nested_root, norm, false)
                && fallback.exists()
            {
                return Ok((fallback, None));
            }
        }
        Ok((primary, None))
    }

    pub fn fs_read_bytes(&self, path_spec: &str) -> Result<Vec<u8>> {
        if !path_spec.starts_with("artifact:")
            && !path_spec.starts_with("artifacts/")
            && !path_spec.starts_with("repo:")
            && !path_spec.starts_with("binary:")
        {
            let norm_spec = normalize_workspace_rel_path(path_spec);
            if norm_spec.eq_ignore_ascii_case("auth_profiles.json") {
                let _ = self.ensure_vault_synced();
            } else if norm_spec.eq_ignore_ascii_case("RECON_STATE.md") {
                self.maybe_refresh_materialized_recon_on_read(path_spec);
            }
        }
        let state = self.store.read_arc()?;
        let path = self.resolve_readable_path(&state, path_spec)?;
        let file = open_nofollow_read(&path)?;
        let declared_len = file.metadata().map(|m| m.len() as usize).unwrap_or(0);
        if declared_len > 512 * 1024 {
            return Err(RuntimeError::Denied(format!(
                "script '{}' exceeds 512 KB crystallization limit ({declared_len} bytes)",
                path_spec
            )));
        }
        let mut bytes = Vec::with_capacity(declared_len.clamp(256, 512 * 1024 + 1));
        file.take(512 * 1024 + 1).read_to_end(&mut bytes)?;
        if bytes.len() > 512 * 1024 {
            return Err(RuntimeError::Denied(format!(
                "script '{}' exceeds 512 KB crystallization limit",
                path_spec
            )));
        }
        Ok(bytes)
    }

    pub fn fs_read(
        &self,
        path_spec: &str,
        start_line: Option<usize>,
        end_line: Option<usize>,
    ) -> Result<String> {
        self.fs_read_for_actor(None, path_spec, start_line, end_line)
    }

    pub fn fs_read_for_actor(
        &self,
        actor_id: Option<&str>,
        path_spec: &str,
        start_line: Option<usize>,
        end_line: Option<usize>,
    ) -> Result<String> {
        if !path_spec.starts_with("artifact:")
            && !path_spec.starts_with("artifacts/")
            && !path_spec.starts_with("repo:")
            && !path_spec.starts_with("binary:")
        {
            let norm_spec = normalize_workspace_rel_path(path_spec);
            if norm_spec.eq_ignore_ascii_case("auth_profiles.json") {
                let _ = self.ensure_vault_synced();
            } else if norm_spec.eq_ignore_ascii_case("RECON_STATE.md") {
                self.maybe_refresh_materialized_recon_on_read(path_spec);
            }
        }
        let state = self.store.read_arc()?;
        let (path, repo_hit) = self.resolve_readable_path_with_repo(&state, path_spec)?;
        let file = open_nofollow_read(&path)?;
        let meta = file.metadata().ok();
        let is_regular_file = meta.as_ref().is_some_and(fs::Metadata::is_file);
        let declared_len = meta.map(|m| m.len() as usize).unwrap_or(0);
        let mut bytes = Vec::with_capacity(declared_len.clamp(256, MAX_READ_BYTES + 1));
        file.take(MAX_READ_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        let was_truncated = bytes.len() > MAX_READ_BYTES || declared_len > MAX_READ_BYTES;
        let total_bytes = declared_len.max(bytes.len());
        let slice = &bytes[..bytes.len().min(MAX_READ_BYTES)];
        let text = String::from_utf8_lossy(slice);
        if start_line.is_none() && end_line.is_none() {
            let line_cnt = text.lines().count().max(1);
            if is_regular_file && let Some((ref repo_id, ref rel_path)) = repo_hit {
                self.record_whitebox_repo_file_read_window(
                    actor_id,
                    repo_id,
                    rel_path,
                    slice.len(),
                    total_bytes,
                    1,
                    line_cnt,
                );
            }
            let mut out = text.into_owned();
            if was_truncated {
                out.push_str(&format!(
                    "\n[TRUNCATED: file is {total_bytes} bytes; read capped at {MAX_READ_BYTES} bytes — use fs_search or shell_exec to inspect later offsets]"
                ));
            }
            return Ok(out);
        }
        let start = start_line.unwrap_or(1).max(1);
        let end = end_line.unwrap_or(usize::MAX);
        let mut actual_start = usize::MAX;
        let mut actual_end = 0usize;
        let mut returned_bytes = 0usize;
        let mut out: Vec<String> = text
            .lines()
            .enumerate()
            .filter_map(|(i, line)| {
                let ln = i + 1;
                if ln >= start && ln <= end {
                    actual_start = actual_start.min(ln);
                    actual_end = actual_end.max(ln);
                    returned_bytes = returned_bytes.saturating_add(line.len() + 1);
                    Some(format!("{ln}: {line}"))
                } else {
                    None
                }
            })
            .collect();
        if is_regular_file && let Some((ref repo_id, ref rel_path)) = repo_hit {
            let s_ln = if actual_start == usize::MAX {
                start
            } else {
                actual_start
            };
            let e_ln = if actual_end == 0 { s_ln } else { actual_end };
            self.record_whitebox_repo_file_read_window(
                actor_id,
                repo_id,
                rel_path,
                returned_bytes,
                total_bytes,
                s_ln,
                e_ln,
            );
        }
        if was_truncated {
            let loaded_lines = text.lines().count();
            if out.is_empty() || end >= loaded_lines {
                out.push(format!(
                    "[TRUNCATED: file is {total_bytes} bytes (only first {MAX_READ_BYTES} bytes / {loaded_lines} lines loaded) — use fs_search or shell_exec for later lines]"
                ));
            }
        }
        Ok(out.join("\n"))
    }

    /// Windowed `5 MiB` reader for Agent `fs_read`, supporting `byte_offset`, `max_chars`,
    /// `around_match` (case-insensitive substring windowing for single-line minified JS bundles),
    /// and automatic `<= 10,800`-char slicing when reading oversized single-line payloads so
    /// `TurnRunner` never burns turns on useless line-based pagination hints.
    pub fn fs_read_with_options(&self, path_spec: &str, opts: FsReadOptions) -> Result<String> {
        let actor_id = opts.actor_id.as_deref();
        let has_window_opts = opts.byte_offset.is_some()
            || opts.max_chars.is_some()
            || opts
                .around_match
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
        if !has_window_opts && (opts.start_line.is_some() || opts.end_line.is_some()) {
            let line_out =
                self.fs_read_for_actor(actor_id, path_spec, opts.start_line, opts.end_line)?;
            if line_out.chars().count() <= DEFAULT_FS_READ_WINDOW_CHARS {
                return Ok(line_out);
            }
            let clipped: String = line_out
                .chars()
                .take(DEFAULT_FS_READ_WINDOW_CHARS)
                .collect();
            let next_off = clipped.len();
            return Ok(format!(
                "{clipped}\n[SINGLE-LINE / OVERSIZED LINE AUTO-WINDOWED at {DEFAULT_FS_READ_WINDOW_CHARS} chars — paginate via fs_read(path=\"{path_spec}\", byte_offset={next_off}, max_chars=10000) or around_match=\"...\"]"
            ));
        }

        if !path_spec.starts_with("artifact:")
            && !path_spec.starts_with("artifacts/")
            && !path_spec.starts_with("repo:")
            && !path_spec.starts_with("binary:")
        {
            let norm_spec = normalize_workspace_rel_path(path_spec);
            if norm_spec.eq_ignore_ascii_case("auth_profiles.json") {
                let _ = self.ensure_vault_synced();
            } else if norm_spec.eq_ignore_ascii_case("RECON_STATE.md") {
                self.maybe_refresh_materialized_recon_on_read(path_spec);
            }
        }
        let state = self.store.read_arc()?;
        let (path, repo_hit) = self.resolve_readable_path_with_repo(&state, path_spec)?;
        let file = open_nofollow_read(&path)?;
        let meta = file.metadata().ok();
        let is_regular_file = meta.as_ref().is_some_and(fs::Metadata::is_file);
        let declared_len = meta.map(|m| m.len() as usize).unwrap_or(0);

        if !has_window_opts && declared_len <= MAX_READ_BYTES {
            let mut bytes = Vec::with_capacity(declared_len.clamp(256, MAX_READ_BYTES + 1));
            file.take(MAX_READ_BYTES as u64 + 1)
                .read_to_end(&mut bytes)?;
            let total_bytes = declared_len.max(bytes.len());
            let slice = &bytes[..bytes.len().min(MAX_READ_BYTES)];
            let text = String::from_utf8_lossy(slice);
            let total_chars = text.chars().count();
            let line_count = text.lines().count().max(1);
            if total_chars <= DEFAULT_FS_READ_WINDOW_CHARS || line_count > 8 {
                if is_regular_file && let Some((ref repo_id, ref rel_path)) = repo_hit {
                    self.record_whitebox_repo_file_read_window(
                        actor_id,
                        repo_id,
                        rel_path,
                        slice.len(),
                        total_bytes,
                        1,
                        line_count,
                    );
                }
                return Ok(text.into_owned());
            }
            let clipped: String = text.chars().take(DEFAULT_FS_READ_WINDOW_CHARS).collect();
            let next_byte = clipped.len();
            if is_regular_file && let Some((ref repo_id, ref rel_path)) = repo_hit {
                self.record_whitebox_repo_file_read_window(
                    actor_id,
                    repo_id,
                    rel_path,
                    clipped.len(),
                    total_bytes,
                    1,
                    clipped.lines().count().max(1),
                );
            }
            return Ok(format!(
                "[WINDOW byte_offset=0..{next_byte} of {} bytes (minified/long-line auto-window)]\n{clipped}\n[NEXT WINDOW: call fs_read(path=\"{path_spec}\", byte_offset={next_byte}, max_chars=10000) or around_match=\"<keyword>\"]",
                slice.len()
            ));
        }

        let mut bytes = Vec::with_capacity(declared_len.clamp(256, MAX_WINDOWED_READ_BYTES + 1));
        file.take(MAX_WINDOWED_READ_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        let total_bytes = declared_len.max(bytes.len());
        let capped_len = bytes.len().min(MAX_WINDOWED_READ_BYTES);
        let full_slice = &bytes[..capped_len];
        let full_text = String::from_utf8_lossy(full_slice);
        let max_chars = opts
            .max_chars
            .unwrap_or(DEFAULT_FS_READ_WINDOW_CHARS)
            .clamp(128, DEFAULT_FS_READ_WINDOW_CHARS);

        let mut start_byte = opts.byte_offset.unwrap_or(0).min(full_text.len());
        while start_byte < full_text.len() && !full_text.is_char_boundary(start_byte) {
            start_byte += 1;
        }

        if let Some(needle_raw) = opts
            .around_match
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let search_hay = &full_text[start_byte..];
            let needle_lc = needle_raw.to_ascii_lowercase();
            let found_rel = search_hay
                .find(needle_raw)
                .or_else(|| search_hay.to_ascii_lowercase().find(&needle_lc));
            let Some(rel_idx) = found_rel else {
                return Ok(format!(
                    "[NO MATCH for \"{needle_raw}\" in {path_spec} from byte_offset={start_byte}..{} (total_bytes={total_bytes})]",
                    full_text.len()
                ));
            };
            let match_byte = start_byte + rel_idx;
            let half_chars = max_chars / 2;
            let prefix_text = &full_text[..match_byte];
            let mut back_bytes = 0usize;
            for (count, ch) in prefix_text.chars().rev().enumerate() {
                if count >= half_chars {
                    break;
                }
                back_bytes += ch.len_utf8();
            }
            let win_start = match_byte.saturating_sub(back_bytes);
            let win_str: String = full_text[win_start..].chars().take(max_chars).collect();
            let win_end = win_start + win_str.len();
            if is_regular_file && let Some((ref repo_id, ref rel_path)) = repo_hit {
                let s_ln = full_text[..win_start].bytes().filter(|&b| b == b'\n').count() + 1;
                let e_ln = s_ln + win_str.bytes().filter(|&b| b == b'\n').count();
                self.record_whitebox_repo_file_read_window(
                    actor_id,
                    repo_id,
                    rel_path,
                    win_str.len(),
                    total_bytes,
                    s_ln,
                    e_ln,
                );
            }
            return Ok(format!(
                "[MATCH \"{needle_raw}\" at byte {match_byte}; WINDOW byte_offset={win_start}..{win_end} of {total_bytes} bytes]\n{win_str}{}",
                if win_end < full_text.len() {
                    format!(
                        "\n[NEXT MATCH/WINDOW: fs_read(path=\"{path_spec}\", byte_offset={}, around_match=\"{needle_raw}\") or byte_offset={win_end}]",
                        (match_byte + needle_raw.len()).min(full_text.len())
                    )
                } else {
                    String::new()
                }
            ));
        }

        let win_str: String = full_text[start_byte..].chars().take(max_chars).collect();
        let end_byte = start_byte + win_str.len();
        if is_regular_file && let Some((ref repo_id, ref rel_path)) = repo_hit {
            let s_ln = full_text[..start_byte].bytes().filter(|&b| b == b'\n').count() + 1;
            let e_ln = s_ln + win_str.bytes().filter(|&b| b == b'\n').count();
            self.record_whitebox_repo_file_read_window(
                actor_id,
                repo_id,
                rel_path,
                win_str.len(),
                total_bytes,
                s_ln,
                e_ln,
            );
        }
        let mut header = format!(
            "[WINDOW byte_offset={start_byte}..{end_byte} of {total_bytes} bytes{}]",
            if total_bytes > MAX_WINDOWED_READ_BYTES {
                " (5 MiB read ceiling)"
            } else {
                ""
            }
        );
        header.push('\n');
        header.push_str(&win_str);
        if end_byte < full_text.len() {
            header.push_str(&format!(
                "\n[NEXT WINDOW: call fs_read(path=\"{path_spec}\", byte_offset={end_byte}, max_chars={max_chars}) or around_match=\"<keyword>\"]"
            ));
        }
        Ok(header)
    }

    pub fn fs_write(
        &self,
        actor: ActorRole,
        actor_id: &str,
        rel_path: &str,
        content: &[u8],
    ) -> Result<ArtifactMeta> {
        let norm_rel_check = normalize_workspace_rel_path(rel_path);
        if norm_rel_check.eq_ignore_ascii_case("auth_profiles.json") {
            let raw_str = std::str::from_utf8(content).map_err(|_| {
                RuntimeError::Denied("auth_profiles.json must be valid UTF-8 JSON".into())
            })?;
            return self.write_vault_auth_profiles(actor, actor_id, raw_str, true);
        }
        let _guard = self.fs_write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let sandbox = LocalWorkspaceSandbox::new(self.store.workspace_dir());
        sandbox.prepare()?;
        let norm_rel = normalize_workspace_rel_path(rel_path);
        if norm_rel.is_empty() {
            return Err(RuntimeError::Denied(
                "cannot write directly to workspace root directory".into(),
            ));
        }
        let dest = resolve_jailed_path(sandbox.workspace_dir(), norm_rel, true)?;
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        // Re-verify jailed path after creating intermediate directories to prevent symlink race.
        let verified_dest = resolve_jailed_path(sandbox.workspace_dir(), norm_rel, true)?;
        write_nofollow_file(&verified_dest, content)?;
        let meta = self.store.store_artifact(
            actor,
            actor_id,
            "application/octet-stream",
            format!("workspace:{norm_rel}"),
            content,
        )?;
        Ok(meta)
    }

    /// Concurrency-safe atomic append for shared workspace notes (e.g. `RECON_STATE.md`)
    /// so parallel Swarm Workers and Lead never overwrite each other's findings.
    pub fn fs_append(
        &self,
        actor: ActorRole,
        actor_id: &str,
        rel_path: &str,
        content: &[u8],
    ) -> Result<ArtifactMeta> {
        let norm_rel_check = normalize_workspace_rel_path(rel_path);
        let is_root_or_intent_recon = norm_rel_check.eq_ignore_ascii_case("RECON_STATE.md")
            || (norm_rel_check.starts_with("intents/")
                && norm_rel_check
                    .rsplit('/')
                    .next()
                    .is_some_and(|f| f.eq_ignore_ascii_case("RECON_STATE.md")));
        if is_root_or_intent_recon {
            let incoming = String::from_utf8_lossy(content);
            return self.ingest_agent_recon_markdown(actor, actor_id, None, None, &incoming);
        }
        let _guard = self.fs_write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let sandbox = LocalWorkspaceSandbox::new(self.store.workspace_dir());
        sandbox.prepare()?;
        let norm_rel = normalize_workspace_rel_path(rel_path);
        if norm_rel.is_empty() {
            return Err(RuntimeError::Denied(
                "cannot append directly to workspace root directory".into(),
            ));
        }
        let dest = resolve_jailed_path(sandbox.workspace_dir(), norm_rel, true)?;
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        let dest = resolve_jailed_path(sandbox.workspace_dir(), norm_rel, true)?;
        let is_recon_md = dest
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("RECON_STATE.md"));

        if is_recon_md {
            let existing = open_nofollow_read(&dest)
                .ok()
                .and_then(|mut f| {
                    let mut s = String::new();
                    f.read_to_string(&mut s).ok().map(|_| s)
                })
                .unwrap_or_default();
            let incoming = String::from_utf8_lossy(content);
            let merged = merge_dedup_recon_markdown(&existing, &incoming, 24_000);
            write_nofollow_file(&dest, merged.as_bytes())?;
        } else {
            if let Ok(meta) = fs::symlink_metadata(&dest)
                && meta.file_type().is_symlink()
            {
                return Err(RuntimeError::Denied(format!(
                    "refusing to append to symlink '{}'",
                    dest.display()
                )));
            }
            let needs_leading_newline = fs::metadata(&dest).ok().is_some_and(|m| m.len() > 0)
                && !content.starts_with(b"\n");
            let mut opts = OpenOptions::new();
            opts.create(true).append(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.custom_flags(libc::O_NOFOLLOW);
            }
            let mut file = opts.open(&dest)?;
            if needs_leading_newline {
                file.write_all(b"\n")?;
            }
            file.write_all(content)?;
            file.flush()?;
        }
        let meta = self.store.store_artifact(
            actor,
            actor_id,
            "application/octet-stream",
            format!("workspace-append:{norm_rel}"),
            content,
        )?;
        Ok(meta)
    }

    pub fn fs_list(&self, dir_spec: Option<&str>) -> Result<Vec<String>> {
        let state = self.store.read_arc()?;
        let root = match dir_spec.filter(|s| !s.trim().is_empty()) {
            Some(spec) => self.resolve_readable_path(&state, spec)?,
            None => {
                LocalWorkspaceSandbox::new(self.store.workspace_dir()).prepare()?;
                self.store.workspace_dir()
            }
        };
        let mut results = Vec::new();
        collect_paths(&root, &root, &mut results, 500);
        results.sort();
        Ok(results)
    }

    pub fn fs_search(
        &self,
        pattern: &str,
        scope_spec: Option<&str>,
        max_hits: usize,
    ) -> Result<Vec<FileSearchHit>> {
        let re = Regex::new(pattern)?;
        let state = self.store.read_arc()?;
        let root = match scope_spec.filter(|s| !s.trim().is_empty()) {
            Some(spec) => self.resolve_readable_path(&state, spec)?,
            None => self.store.workspace_dir(),
        };
        let cap = max_hits.clamp(1, 200);
        let mut files = Vec::new();
        collect_paths(&root, &root, &mut files, 2000);
        let mut hits = Vec::new();
        for rel in files {
            if hits.len() >= cap {
                break;
            }
            let full = root.join(&rel);
            let Ok(meta) = fs::metadata(&full) else {
                continue;
            };
            if !meta.is_file() || meta.len() > MAX_SEARCH_FILE_BYTES {
                continue;
            }
            let Ok(bytes) = fs::read(&full) else {
                continue;
            };
            if bytes.contains(&0) {
                continue;
            }
            let text = String::from_utf8_lossy(&bytes);
            for (idx, line) in text.lines().enumerate() {
                for m in re.find_iter(line).take(MAX_SEARCH_HITS_PER_LINE) {
                    hits.push(FileSearchHit {
                        path: rel.clone(),
                        line: idx + 1,
                        text: extract_match_window(
                            line,
                            m.start(),
                            m.end(),
                            SEARCH_SNIPPET_RADIUS_CHARS,
                        ),
                    });
                    if hits.len() >= cap {
                        break;
                    }
                }
                if hits.len() >= cap {
                    break;
                }
            }
        }
        Ok(hits)
    }
}

/// Extract a UTF-8 safe snippet centered around byte span `[match_start..match_end]`,
/// ensuring single-line minified JS bundles reveal the actual matched route/token.
fn extract_match_window(
    line: &str,
    match_start: usize,
    match_end: usize,
    radius_chars: usize,
) -> String {
    let before = &line[..match_start.min(line.len())];
    let matched = &line[match_start.min(line.len())..match_end.min(line.len())];
    let after = &line[match_end.min(line.len())..];

    let before_chars: Vec<char> = before.chars().collect();
    let clipped_left = before_chars.len() > radius_chars;
    let left_start = before_chars.len().saturating_sub(radius_chars);
    let left_str: String = before_chars[left_start..].iter().collect();

    let matched_clipped: String = matched.chars().take(radius_chars * 2).collect();

    let mut right_iter = after.chars();
    let right_str: String = right_iter.by_ref().take(radius_chars).collect();
    let clipped_right = right_iter.next().is_some();

    let mut out = String::new();
    if clipped_left {
        out.push('…');
    }
    out.push_str(&left_str);
    out.push_str(&matched_clipped);
    out.push_str(&right_str);
    if clipped_right {
        out.push('…');
    }
    out
}

fn collect_paths(base: &Path, dir: &Path, out: &mut Vec<String>, limit: usize) {
    if out.len() >= limit {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if out.len() >= limit {
            break;
        }
        let path = entry.path();
        let name = entry.file_name();
        if name == ".git"
            || name == "target"
            || name == "node_modules"
            || name == "Library"
            || name == "__pycache__"
            || name == ".pytest_cache"
            || name == ".DS_Store"
        {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_paths(base, &path, out, limit);
        } else if meta.is_file()
            && let Ok(rel) = path.strip_prefix(base)
        {
            out.push(rel.to_string_lossy().into_owned());
        }
    }
}

/// Deduplicates repeated bullet/content lines when concurrent Swarm workers append to
/// `RECON_STATE.md`, while bounding total file size (`max_bytes`) by preserving top headers
/// plus the most recent unique intelligence entries.
fn merge_dedup_recon_markdown(existing: &str, incoming: &str, max_bytes: usize) -> String {
    let mut seen_norm = std::collections::HashSet::<String>::new();
    let mut lines_out = Vec::<String>::new();

    for line in existing.lines().chain(incoming.lines()) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            if lines_out.last().is_some_and(|prev| !prev.trim().is_empty()) {
                lines_out.push(String::new());
            }
            continue;
        }
        if trimmed.starts_with('#') {
            if lines_out.last().map(|s| s.trim()) != Some(trimmed) {
                lines_out.push(line.to_string());
            }
            continue;
        }
        let norm = trimmed.to_ascii_lowercase();
        if seen_norm.insert(norm) {
            lines_out.push(line.to_string());
        }
    }

    let mut joined = lines_out.join("\n");
    if !joined.ends_with('\n') {
        joined.push('\n');
    }
    if joined.len() <= max_bytes {
        return joined;
    }

    let head_count = 16.min(lines_out.len());
    let head_part = lines_out[..head_count].join("\n");
    let budget_tail = max_bytes.saturating_sub(head_part.len() + 64).max(512);
    let mut tail_lines = Vec::new();
    let mut acc = 0usize;
    for l in lines_out[head_count..].iter().rev() {
        if acc + l.len() + 1 > budget_tail {
            break;
        }
        acc += l.len() + 1;
        tail_lines.push(l.as_str());
    }
    tail_lines.reverse();
    format!(
        "{head_part}\n... [compacted older recon lines] ...\n{}\n",
        tail_lines.join("\n")
    )
}

/// Canonical workspace-relative path stripper shared by `RuntimeBroker` and `ToolExecutor`:
/// iteratively peels leading `./` and `workspace/` prefixes so `workspace/./auth_profiles.json`
/// and `./workspace/auth_profiles.json` normalize identically to `auth_profiles.json` (#54.16).
pub fn normalize_workspace_rel_path(spec: &str) -> &str {
    let mut s = spec.trim();
    loop {
        if let Some(rest) = s.strip_prefix("./") {
            s = rest.trim_start_matches('/');
            continue;
        }
        if let Some(rest) = s.strip_prefix("/workspace/") {
            s = rest.trim_start_matches('/');
            continue;
        }
        if s == "."
            || s == "workspace"
            || s == "workspace/"
            || s == "/workspace"
            || s == "/workspace/"
        {
            return "";
        }
        if let Some(rest) = s.strip_prefix("workspace/") {
            s = rest.trim_start_matches('/');
            continue;
        }
        break;
    }
    loop {
        if let Some(rest) = s.strip_suffix("/.") {
            s = rest;
            continue;
        }
        if let Some(rest) = s.strip_suffix('/') {
            s = rest;
            continue;
        }
        break;
    }
    if s == "." { "" } else { s }
}
