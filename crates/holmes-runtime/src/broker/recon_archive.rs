//! Holmes v4.4 (`A7`) Cold Recon WAL (`workspace/recon_archive/journal.jsonl`),
//! unified `RECON_STATE.md` ledger ingestion, `fs_write_lock`-guarded materialized view
//! synchronization, and 3-gate `shell_exec` shadow `RECON_STATE.md` harvester.

use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};

use holmes_kernel::{
    ActorRole, ArtifactMeta, CognitionNote, MAX_OPERATOR_RECON_NOTE_BYTES,
    MAX_RECON_NOTES_BATCH_LEN, NoteKind, OPERATOR_RECON_NOTE_ID, OPERATOR_RECON_TOMBSTONES_NOTE_ID,
    RECON_VIEW_WATERMARK_PREFIX, build_adhoc_takeaway_note_id, collapse_single_line_recon,
    diff_operator_recon_edit, harvest_case_vault_secret_literals, neutralize_recon_control_markers,
    open_private_append_file, operator_line_tombstone_key, parse_recon_view_watermark_rev,
    redact_with_extra_secrets, serialize_tombstones_capped,
};
use serde_json::json;

use super::{RuntimeBroker, normalize_workspace_rel_path};
use crate::sandbox::{
    LocalWorkspaceSandbox, open_nofollow_read, resolve_jailed_path, write_nofollow_file,
};
use crate::{Result, now_ms};

/// `1.5 MiB` per cold archive shard — strictly under `MAX_SEARCH_FILE_BYTES` (`2 MiB`) so every
/// shard remains 100% searchable via `fs_search(scope="recon_archive")` (`B7`).
pub const RECON_ARCHIVE_SHARD_MAX_BYTES: usize = 1_536 * 1024;
/// Maximum retained cold archive shards (`journal.jsonl` + `journal.1..=3.jsonl` = `4` shards, `6 MiB`).
pub const RECON_ARCHIVE_MAX_SHARDS: usize = 4;
/// Maximum shadow `intents/<id>/RECON_STATE.md` size eligible for UTF-8 ledger harvesting (`64 KiB`).
pub const MAX_SHADOW_RECON_HARVEST_BYTES: usize = 64 * 1024;

impl RuntimeBroker {
    /// Neutralize spoofed D4 prompt/view control markers AND scrub Case Credential Vault secret
    /// literals + inline bearer/cookie tokens (`B6` + `S1`).
    pub fn scrub_recon_text(&self, raw: &str) -> String {
        let neutralized = neutralize_recon_control_markers(raw);
        let extra_secrets: Vec<String> =
            harvest_case_vault_secret_literals(self.store.directory(), 6)
                .into_iter()
                .collect();
        if extra_secrets.is_empty() {
            neutralized
        } else {
            redact_with_extra_secrets(&neutralized, &extra_secrets)
        }
    }

    /// Append one lossless scrubbed JSONL record to `workspace/recon_archive/journal.jsonl`
    /// with `1.5 MiB` × 4 shard rotation under `self.fs_write_lock`, returning the scrubbed text.
    pub fn append_recon_archive_entry(
        &self,
        actor: ActorRole,
        actor_id: &str,
        intent_id: Option<&str>,
        tainted: bool,
        source: &str,
        raw_text: &str,
    ) -> String {
        let scrubbed = self.scrub_recon_text(raw_text);
        if scrubbed.trim().is_empty() {
            return scrubbed;
        }
        let rev = self.store.current_revision();
        let record = json!({
            "ts_ms": now_ms(),
            "rev": rev,
            "actor": actor,
            "actor_id": actor_id,
            "intent_id": intent_id,
            "tainted": tainted,
            "source": source,
            "text": scrubbed,
        });
        let mut line = serde_json::to_string(&record).unwrap_or_default();
        line.push('\n');

        let _guard = self.fs_write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let ws_dir = self.store.workspace_dir();
        let _ = LocalWorkspaceSandbox::new(&ws_dir).prepare();
        let archive_dir = ws_dir.join("recon_archive");
        if fs::symlink_metadata(&archive_dir)
            .ok()
            .is_some_and(|m| m.file_type().is_symlink())
        {
            return scrubbed;
        }
        if fs::create_dir_all(&archive_dir).is_err() {
            return scrubbed;
        }
        let Ok(active_path) = resolve_jailed_path(&ws_dir, "recon_archive/journal.jsonl", true)
        else {
            return scrubbed;
        };
        let cur_len = fs::metadata(&active_path)
            .map(|m| m.len() as usize)
            .unwrap_or(0);
        if cur_len > 0 && cur_len + line.len() > RECON_ARCHIVE_SHARD_MAX_BYTES {
            // Rotate `journal.2.jsonl -> journal.3.jsonl`, `journal.1.jsonl -> journal.2.jsonl`, `journal.jsonl -> journal.1.jsonl`.
            for idx in (1..RECON_ARCHIVE_MAX_SHARDS).rev() {
                let src_name = if idx == 1 {
                    "recon_archive/journal.jsonl".to_string()
                } else {
                    format!("recon_archive/journal.{}.jsonl", idx - 1)
                };
                let dst_name = format!("recon_archive/journal.{idx}.jsonl");
                if let (Ok(src_p), Ok(dst_p)) = (
                    resolve_jailed_path(&ws_dir, &src_name, true),
                    resolve_jailed_path(&ws_dir, &dst_name, true),
                ) && src_p.is_file()
                {
                    let _ = fs::rename(&src_p, &dst_p);
                }
            }
        }
        if let Ok(mut file) = open_private_append_file(&active_path) {
            let _ = file.write_all(line.as_bytes());
            let _ = file.flush();
        }
        scrubbed
    }

    /// Deterministically render and atomically write `workspace/RECON_STATE.md` (`<= 11,500` bytes)
    /// under `self.fs_write_lock` (pure synchronous block, zero `.await` — Safeguard #12).
    pub fn sync_materialized_recon_state_md(
        &self,
        extra_tombstones: &BTreeSet<String>,
    ) -> Result<String> {
        let _guard = self.fs_write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let state = self.store.read_arc()?;
        let rendered = state.render_materialized_recon_state_md(extra_tombstones);
        let ws_dir = self.store.workspace_dir();
        LocalWorkspaceSandbox::new(&ws_dir).prepare()?;
        let dest = resolve_jailed_path(&ws_dir, "RECON_STATE.md", true)?;
        write_nofollow_file(&dest, rendered.as_bytes())?;
        Ok(rendered)
    }

    /// Lazy self-healing watermark check on `fs_read("RECON_STATE.md")` (`Safeguards #11 & #12`):
    /// - Unwatermarked files (`!raw.starts_with("<!-- holmes-recon-view:")`) are NEVER overwritten,
    ///   preserving direct low-level `RuntimeBroker::fs_write` fixtures (`context_loop_engine.rs:2101`);
    /// - Watermarked files are re-rendered under `self.fs_write_lock` ONLY when
    ///   `file_recon_rev < state.effective_recon_revision()` (`0` disk writes during ordinary HTTP traffic).
    pub(crate) fn maybe_refresh_materialized_recon_on_read(&self, path_spec: &str) {
        if path_spec.starts_with("artifact:")
            || path_spec.starts_with("artifacts/")
            || path_spec.starts_with("repo:")
            || path_spec.starts_with("binary:")
        {
            return;
        }
        if !normalize_workspace_rel_path(path_spec).eq_ignore_ascii_case("RECON_STATE.md") {
            return;
        }
        let Ok(state) = self.store.read_arc() else {
            return;
        };
        let target_recon_rev = state.effective_recon_revision();
        if target_recon_rev == 0 {
            return;
        }
        let ws_dir = self.store.workspace_dir();
        let recon_path = ws_dir.join("RECON_STATE.md");
        if recon_path.exists() {
            let Ok(file) = open_nofollow_read(&recon_path) else {
                return;
            };
            let mut head_buf = Vec::with_capacity(160);
            if file.take(160).read_to_end(&mut head_buf).is_err() {
                return;
            }
            let head_str = String::from_utf8_lossy(&head_buf);
            if !head_str.starts_with(RECON_VIEW_WATERMARK_PREFIX) {
                // Safeguard #11: Leave unwatermarked raw files completely untouched!
                return;
            }
            if parse_recon_view_watermark_rev(&head_str).is_some_and(|r| r >= target_recon_rev) {
                return;
            }
        }

        // Pure synchronous re-check & re-render under `fs_write_lock` (zero `.await`!).
        let _guard = self.fs_write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let Ok(latest_state) = self.store.read_arc() else {
            return;
        };
        let latest_rev = latest_state.effective_recon_revision();
        if latest_rev == 0 {
            return;
        }
        if recon_path.exists()
            && let Ok(file) = open_nofollow_read(&recon_path)
        {
            let mut head_buf = Vec::with_capacity(160);
            if file.take(160).read_to_end(&mut head_buf).is_ok() {
                let head_str = String::from_utf8_lossy(&head_buf);
                if !head_str.starts_with(RECON_VIEW_WATERMARK_PREFIX)
                    || parse_recon_view_watermark_rev(&head_str).is_some_and(|r| r >= latest_rev)
                {
                    return;
                }
            }
        }
        if LocalWorkspaceSandbox::new(&ws_dir).prepare().is_ok()
            && let Ok(dest) = resolve_jailed_path(&ws_dir, "RECON_STATE.md", true)
        {
            let rendered = latest_state.render_materialized_recon_state_md(&BTreeSet::new());
            let _ = write_nofollow_file(&dest, rendered.as_bytes());
        }
    }

    /// Ingest Agent/Tool `fs_write("RECON_STATE.md")` or `fs_append("RECON_STATE.md")` into
    /// `recon_archive/journal.jsonl` + a single `Event::CognitionNotesBatchRecorded` (`<= 32`
    /// `note-takeaway-adhoc-*` entries, `revision + 1`), then re-render `RECON_STATE.md`.
    /// Tainted intents/actors are strictly quarantined to `recon_archive/journal.jsonl` (`tainted: true`)
    /// and never pollute shared `CaseState.notes` or root `RECON_STATE.md` (`B6`).
    pub fn ingest_agent_recon_markdown(
        &self,
        actor: ActorRole,
        actor_id: &str,
        active_intent_id: Option<&str>,
        target_hint: Option<&str>,
        raw_markdown: &str,
    ) -> Result<ArtifactMeta> {
        let cur_state = self.store.read_arc()?;
        let is_tainted = cur_state.intel_tainted_actors.contains(actor_id)
            || active_intent_id.is_some_and(|iid| cur_state.intel_tainted_intents.contains(iid));
        let scrubbed = self.append_recon_archive_entry(
            actor,
            actor_id,
            active_intent_id,
            is_tainted,
            "agent_recon_write",
            raw_markdown,
        );
        let meta = self.store.store_artifact(
            actor,
            actor_id,
            "application/octet-stream",
            "workspace-append:RECON_STATE.md",
            scrubbed.as_bytes(),
        )?;
        if is_tainted {
            return Ok(meta);
        }

        // Preserve any pre-existing unwatermarked disk lines on first transition to materialized view.
        let mut combined_lines: Vec<String> = Vec::new();
        let ws_recon = self.store.workspace_dir().join("RECON_STATE.md");
        if ws_recon.is_file()
            && let Ok(mut f) = open_nofollow_read(&ws_recon)
        {
            let mut existing = String::new();
            if f.read_to_string(&mut existing).is_ok()
                && !existing.trim().is_empty()
                && !existing.starts_with(RECON_VIEW_WATERMARK_PREFIX)
            {
                for l in existing.lines() {
                    let clean = self.scrub_recon_text(l);
                    if !clean.trim().is_empty() {
                        combined_lines.push(clean);
                    }
                }
            }
        }
        for l in scrubbed.lines() {
            if !l.trim().is_empty() {
                combined_lines.push(l.to_string());
            }
        }

        let tombstones = cur_state.active_recon_tombstones(&BTreeSet::new());
        let mut unique_notes: Vec<CognitionNote> = Vec::new();
        let mut seen_ids: BTreeSet<String> = BTreeSet::new();
        // Walk from newest to oldest to keep the latest `<= 32` unique ad-hoc lines, then reverse.
        for raw_line in combined_lines.iter().rev() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty()
                || trimmed.starts_with(RECON_VIEW_WATERMARK_PREFIX)
                || trimmed.contains("<!-- id:note-")
                || matches!(
                    trimmed,
                    "## 1. Operator & Pinned Notes"
                        | "## 2. Architecture & Contracts"
                        | "## 3. Live Environment & Session Status"
                        | "## 4. Recent Surface Takeaways"
                )
            {
                continue;
            }
            let norm_lc = trimmed.to_ascii_lowercase();
            let note_id = build_adhoc_takeaway_note_id(&norm_lc);
            if tombstones.contains(&note_id)
                || tombstones.contains(&operator_line_tombstone_key(trimmed))
                || !seen_ids.insert(note_id.clone())
            {
                continue;
            }
            let body = collapse_single_line_recon(trimmed, 360);
            if body.is_empty() {
                continue;
            }
            unique_notes.push(CognitionNote {
                id: note_id,
                kind: NoteKind::Modeling,
                target: target_hint.map(ToOwned::to_owned),
                content: body,
                artifact_hashes: BTreeSet::new(),
                calibrated_confirmed: None,
                taint_carrying: false,
                recorded_at_revision: 0,
            });
            if unique_notes.len() >= MAX_RECON_NOTES_BATCH_LEN {
                break;
            }
        }
        unique_notes.reverse();
        if !unique_notes.is_empty() {
            let _ = self
                .store
                .record_notes_batch(actor, actor_id, unique_notes)?;
        }
        let _ = self.sync_materialized_recon_state_md(&BTreeSet::new())?;
        Ok(meta)
    }

    /// Ingest an Operator edit of `RECON_STATE.md` from the Web Console (`routes/workspace.rs` /
    /// `routes/programs.rs`), computing machine-ID & human-line tombstones, supporting 3-way merge
    /// against `base_content`, storing up to `24 KiB` in `note-op-recon` via a single batch event,
    /// and re-rendering `workspace/RECON_STATE.md`.
    pub fn ingest_operator_recon_edit(
        &self,
        base_content: Option<&str>,
        edited_markdown: &str,
        replace: bool,
        extra_shared_tombstones: &BTreeSet<String>,
    ) -> Result<(ArtifactMeta, BTreeSet<String>)> {
        let _ = self.append_recon_archive_entry(
            ActorRole::Operator,
            "operator",
            None,
            false,
            "operator_recon_edit",
            edited_markdown,
        );
        let cur_state = self.store.read_arc()?;
        let disk_existing = {
            let p = self.store.workspace_dir().join("RECON_STATE.md");
            open_nofollow_read(&p).ok().and_then(|mut f| {
                let mut s = String::new();
                f.read_to_string(&mut s).ok().map(|_| s)
            })
        };

        let eff_diff_base = if replace && base_content.is_none() {
            None
        } else {
            base_content
                .filter(|b| !b.trim().is_empty())
                .or(disk_existing.as_deref())
        };
        let (edited_op_body, newly_deleted_tombstones) =
            diff_operator_recon_edit(eff_diff_base, edited_markdown);

        let mut merged_tombstones = if replace && base_content.is_none() {
            extra_shared_tombstones.clone()
        } else {
            cur_state.active_recon_tombstones(extra_shared_tombstones)
        };
        for t in &newly_deleted_tombstones {
            if merged_tombstones.len() >= holmes_kernel::MAX_RECON_TOMBSTONES {
                break;
            }
            merged_tombstones.insert(t.clone());
        }
        // Un-tombstone any human line explicitly re-added by the Operator in `edited_op_body`!
        for line in edited_op_body.lines() {
            let t = line.trim();
            if !t.is_empty() {
                merged_tombstones.remove(&operator_line_tombstone_key(t));
            }
        }

        let final_op_body = if replace {
            filter_lines_against_tombstones(&edited_op_body, &merged_tombstones)
        } else {
            let base_op = base_content
                .map(|b| diff_operator_recon_edit(None, b).0)
                .unwrap_or_default();
            let current_op = match (
                cur_state
                    .notes
                    .get(OPERATOR_RECON_NOTE_ID)
                    .map(|n| n.content.as_str()),
                disk_existing.as_deref(),
            ) {
                (Some(ledger_op), Some(disk_raw)) => {
                    let disk_op = diff_operator_recon_edit(None, disk_raw).0;
                    merge_operator_pinned_three_way(Some(ledger_op), Some(ledger_op), &disk_op)
                }
                (Some(ledger_op), None) => ledger_op.to_string(),
                (None, Some(disk_raw)) => diff_operator_recon_edit(None, disk_raw).0,
                (None, None) => String::new(),
            };
            let merged_3way = merge_operator_pinned_three_way(
                (!base_op.is_empty()).then_some(base_op.as_str()),
                (!current_op.is_empty()).then_some(current_op.as_str()),
                &edited_op_body,
            );
            filter_lines_against_tombstones(&merged_3way, &merged_tombstones)
        };

        let safe_op_body = clip_utf8_at_char_boundary(
            &neutralize_recon_control_markers(&final_op_body),
            MAX_OPERATOR_RECON_NOTE_BYTES,
        );

        let mut batch = Vec::with_capacity(2);
        batch.push(CognitionNote {
            id: OPERATOR_RECON_NOTE_ID.to_string(),
            kind: NoteKind::OperatorHint,
            target: None,
            content: safe_op_body,
            artifact_hashes: BTreeSet::new(),
            calibrated_confirmed: None,
            taint_carrying: false,
            recorded_at_revision: 0,
        });
        if !merged_tombstones.is_empty()
            || cur_state
                .notes
                .contains_key(OPERATOR_RECON_TOMBSTONES_NOTE_ID)
        {
            batch.push(CognitionNote {
                id: OPERATOR_RECON_TOMBSTONES_NOTE_ID.to_string(),
                kind: NoteKind::OperatorHint,
                target: None,
                content: serialize_tombstones_capped(&merged_tombstones),
                artifact_hashes: BTreeSet::new(),
                calibrated_confirmed: None,
                taint_carrying: false,
                recorded_at_revision: 0,
            });
        }
        let _ = self
            .store
            .record_notes_batch(ActorRole::Operator, "operator", batch)?;
        let rendered = self.sync_materialized_recon_state_md(&merged_tombstones)?;
        let meta = self.store.store_artifact(
            ActorRole::Operator,
            "operator",
            "application/octet-stream",
            "workspace:RECON_STATE.md",
            rendered.as_bytes(),
        )?;
        Ok((meta, newly_deleted_tombstones))
    }

    /// Propagate shared tombstones (e.g. from a non-isolated sibling Case in the same `AssetProgram`)
    /// into this Case's `note-op-recon-tombstones`, pruning matching human lines from `note-op-recon`
    /// and re-rendering `workspace/RECON_STATE.md` (`#80.2`).
    pub fn apply_recon_tombstones_and_sync(&self, add_tombstones: &BTreeSet<String>) -> Result<()> {
        if add_tombstones.is_empty() {
            return Ok(());
        }
        let cur_state = self.store.read_arc()?;
        let merged_tombstones = cur_state.active_recon_tombstones(add_tombstones);
        let mut batch = Vec::with_capacity(2);
        if let Some(op_note) = cur_state.notes.get(OPERATOR_RECON_NOTE_ID) {
            let filtered = filter_lines_against_tombstones(&op_note.content, &merged_tombstones);
            if filtered != op_note.content {
                batch.push(CognitionNote {
                    id: OPERATOR_RECON_NOTE_ID.to_string(),
                    kind: NoteKind::OperatorHint,
                    target: op_note.target.clone(),
                    content: filtered,
                    artifact_hashes: BTreeSet::new(),
                    calibrated_confirmed: None,
                    taint_carrying: false,
                    recorded_at_revision: 0,
                });
            }
        }
        batch.push(CognitionNote {
            id: OPERATOR_RECON_TOMBSTONES_NOTE_ID.to_string(),
            kind: NoteKind::OperatorHint,
            target: None,
            content: serialize_tombstones_capped(&merged_tombstones),
            artifact_hashes: BTreeSet::new(),
            calibrated_confirmed: None,
            taint_carrying: false,
            recorded_at_revision: 0,
        });
        let _ = self
            .store
            .record_notes_batch(ActorRole::Operator, "operator", batch)?;
        let _ = self.sync_materialized_recon_state_md(&merged_tombstones)?;
        Ok(())
    }

    /// Post-`shell_exec` shadow `intents/<id>/RECON_STATE.md` AND direct root `RECON_STATE.md`
    /// 3-gate harvester (`B6`):
    /// 1. Binary / `\0` / non-UTF-8 / `> 64 KiB` -> record metadata in archive & restore clean view;
    /// 2. D4 control-marker neutralization + Vault secret scrubbing;
    /// 3. Tainted intents -> archive-only (`tainted: true`), zero shared ledger/view pollution;
    ///    (`auth_profiles.json` is intentionally NEVER folded).
    pub fn harvest_shadow_intent_recon_after_shell(
        &self,
        actor: ActorRole,
        actor_id: &str,
        intent_id: Option<&str>,
        target_hint: Option<&str>,
        pre_root_existed: bool,
        pre_root_recon: Option<&[u8]>,
    ) {
        let is_tainted = self.store.read_arc().is_ok_and(|st| {
            st.intel_tainted_actors.contains(actor_id)
                || intent_id.is_some_and(|iid| st.intel_tainted_intents.contains(iid))
        });
        let ws_dir = self.store.workspace_dir();

        // Gate pass A: `intents/<owner>/RECON_STATE.md` shadow file (when `cwd` was inside intent dir).
        let owner_key = intent_id
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(actor_id);
        let intent_rel = self.ensure_intent_workspace(owner_key);
        let shadow_rel = format!("{intent_rel}/RECON_STATE.md");
        if let Ok(shadow_path) = resolve_jailed_path(&ws_dir, &shadow_rel, true)
            && let Ok(sym_meta) = fs::symlink_metadata(&shadow_path)
        {
            if sym_meta.file_type().is_symlink() || !sym_meta.is_file() {
                let _ = fs::remove_file(&shadow_path);
            } else if sym_meta.len() as usize > MAX_SHADOW_RECON_HARVEST_BYTES {
                let _ = self.append_recon_archive_entry(
                    actor,
                    actor_id,
                    intent_id,
                    is_tainted,
                    "shadow_recon_oversized_skipped",
                    &format!(
                        "[shadow file {shadow_rel} ({} bytes > 64 KiB) skipped ledger harvest]",
                        sym_meta.len()
                    ),
                );
                let _ = fs::remove_file(&shadow_path);
            } else if let Ok(f) = open_nofollow_read(&shadow_path) {
                let mut bytes = Vec::with_capacity(sym_meta.len() as usize);
                if f.take(MAX_SHADOW_RECON_HARVEST_BYTES as u64 + 1)
                    .read_to_end(&mut bytes)
                    .is_ok()
                {
                    if bytes.contains(&0) || std::str::from_utf8(&bytes).is_err() {
                        let _ = self.append_recon_archive_entry(
                            actor,
                            actor_id,
                            intent_id,
                            is_tainted,
                            "shadow_recon_binary_skipped",
                            &format!(
                                "[shadow file {shadow_rel} ({} bytes non-UTF-8/binary) skipped ledger harvest]",
                                bytes.len()
                            ),
                        );
                    } else {
                        let text = String::from_utf8_lossy(&bytes);
                        if !text.trim().is_empty() {
                            let _ = self.ingest_agent_recon_markdown(
                                actor,
                                actor_id,
                                intent_id,
                                target_hint,
                                &text,
                            );
                        }
                    }
                }
                let _ = fs::remove_file(&shadow_path);
            }
        }

        // Gate pass B: direct shell redirection `> RECON_STATE.md` or `>> RECON_STATE.md` at workspace root.
        let Ok(root_path) = resolve_jailed_path(&ws_dir, "RECON_STATE.md", true) else {
            return;
        };
        let Ok(root_meta) = fs::symlink_metadata(&root_path) else {
            return;
        };
        let restore_clean_root = || {
            if self
                .store
                .read_arc()
                .is_ok_and(|st| st.effective_recon_revision() > 0)
            {
                let _ = self.sync_materialized_recon_state_md(&BTreeSet::new());
            } else if let Some(prev) = pre_root_recon {
                let _ = write_nofollow_file(&root_path, prev);
            } else if !pre_root_existed {
                let _ = fs::remove_file(&root_path);
            }
        };
        if root_meta.file_type().is_symlink() || !root_meta.is_file() {
            let _ = fs::remove_file(&root_path);
            restore_clean_root();
            return;
        }
        if root_meta.len() as usize > MAX_SHADOW_RECON_HARVEST_BYTES {
            if pre_root_existed && pre_root_recon.is_none() {
                // Pre-existing oversized unwatermarked fixture untouched by us: only skip if size didn't grow,
                // otherwise quarantine & restore materialized view if active.
                if self
                    .store
                    .read_arc()
                    .is_ok_and(|st| st.effective_recon_revision() > 0)
                {
                    let _ = self.append_recon_archive_entry(
                        actor,
                        actor_id,
                        intent_id,
                        is_tainted,
                        "shadow_recon_oversized_skipped",
                        &format!(
                            "[root shell write RECON_STATE.md ({} bytes > 64 KiB) skipped ledger harvest]",
                            root_meta.len()
                        ),
                    );
                    restore_clean_root();
                }
                return;
            }
            let _ = self.append_recon_archive_entry(
                actor,
                actor_id,
                intent_id,
                is_tainted,
                "shadow_recon_oversized_skipped",
                &format!(
                    "[root shell write RECON_STATE.md ({} bytes > 64 KiB) skipped ledger harvest]",
                    root_meta.len()
                ),
            );
            restore_clean_root();
            return;
        }
        let Ok(rf) = open_nofollow_read(&root_path) else {
            return;
        };
        let mut cur_bytes = Vec::with_capacity(root_meta.len() as usize);
        if rf
            .take(MAX_SHADOW_RECON_HARVEST_BYTES as u64 + 1)
            .read_to_end(&mut cur_bytes)
            .is_err()
        {
            return;
        }
        if pre_root_existed && pre_root_recon.is_some_and(|prev| prev == cur_bytes.as_slice()) {
            // `shell_exec` did NOT touch root `RECON_STATE.md` -> 0 work, Safeguard #11 preserved!
            return;
        }
        let delta_text = if let Some(prev) = pre_root_recon {
            if !prev.is_empty() && cur_bytes.starts_with(prev) {
                let tail = &cur_bytes[prev.len()..];
                if tail.contains(&0) || std::str::from_utf8(tail).is_err() {
                    let _ = self.append_recon_archive_entry(
                        actor,
                        actor_id,
                        intent_id,
                        is_tainted,
                        "shadow_recon_binary_skipped",
                        &format!(
                            "[root shell write RECON_STATE.md ({} bytes non-UTF-8/binary) skipped ledger harvest]",
                            tail.len()
                        ),
                    );
                    restore_clean_root();
                    return;
                }
                String::from_utf8_lossy(tail).into_owned()
            } else if cur_bytes.contains(&0) || std::str::from_utf8(&cur_bytes).is_err() {
                let _ = self.append_recon_archive_entry(
                    actor,
                    actor_id,
                    intent_id,
                    is_tainted,
                    "shadow_recon_binary_skipped",
                    &format!(
                        "[root shell write RECON_STATE.md ({} bytes non-UTF-8/binary) skipped ledger harvest]",
                        cur_bytes.len()
                    ),
                );
                restore_clean_root();
                return;
            } else if let Ok(prev_str) = std::str::from_utf8(prev) {
                // Line-level diff so in-place edits (`sed -i` / full overwrite) never re-ingest
                // pre-existing Operator Section 1 or machine lines into the 64-slot ad-hoc ring!
                let prev_lines: BTreeSet<&str> = prev_str
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .collect();
                let cur_str = String::from_utf8_lossy(&cur_bytes);
                cur_str
                    .lines()
                    .filter(|l| {
                        let t = l.trim();
                        !t.is_empty() && !prev_lines.contains(t)
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            } else {
                String::from_utf8_lossy(&cur_bytes).into_owned()
            }
        } else {
            if cur_bytes.contains(&0) || std::str::from_utf8(&cur_bytes).is_err() {
                let _ = self.append_recon_archive_entry(
                    actor,
                    actor_id,
                    intent_id,
                    is_tainted,
                    "shadow_recon_binary_skipped",
                    &format!(
                        "[root shell write RECON_STATE.md ({} bytes non-UTF-8/binary) skipped ledger harvest]",
                        cur_bytes.len()
                    ),
                );
                restore_clean_root();
                return;
            }
            String::from_utf8_lossy(&cur_bytes).into_owned()
        };
        // Restore pre-shell root file BEFORE `ingest_agent_recon_markdown` so unwatermarked shell
        // overwrites don't bypass scrubbing or survive when `is_tainted == true`!
        restore_clean_root();
        if !delta_text.trim().is_empty() {
            let _ = self.ingest_agent_recon_markdown(
                actor,
                actor_id,
                intent_id,
                target_hint,
                &delta_text,
            );
        }
    }
}

fn clip_utf8_at_char_boundary(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].trim_end().to_string()
}

fn filter_lines_against_tombstones(text: &str, tombstones: &BTreeSet<String>) -> String {
    let mut kept: Vec<&str> = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if !t.is_empty() && tombstones.contains(&operator_line_tombstone_key(t)) {
            continue;
        }
        kept.push(line);
    }
    // Remove orphan trailing blank lines while keeping internal structure.
    kept.join("\n").trim().to_string()
}

fn merge_operator_pinned_three_way(
    base: Option<&str>,
    current: Option<&str>,
    incoming: &str,
) -> String {
    let Some(cur) = current.filter(|c| !c.trim().is_empty()) else {
        return incoming.trim().to_string();
    };
    let base_lines: BTreeSet<&str> = base
        .unwrap_or("")
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let incoming_trimmed: BTreeSet<&str> = incoming
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();

    // Start with incoming's exact line order & rewrites, then append any concurrent sections/lines
    // present in `cur` that were NOT in `base` (so operator deletions/rewrites of `base` win,
    // while concurrent new sections/lines in `cur` are preserved!).
    let mut out_lines: Vec<String> = incoming.lines().map(ToOwned::to_owned).collect();
    let mut pending_heading: Option<&str> = None;
    for cur_line in cur.lines() {
        let t = cur_line.trim();
        if t.is_empty() {
            continue;
        }
        if t.starts_with('#') {
            if !incoming_trimmed.contains(t) && !base_lines.contains(t) {
                out_lines.push(cur_line.to_string());
                pending_heading = None;
            } else if !incoming_trimmed.contains(t) {
                pending_heading = Some(cur_line);
            } else {
                pending_heading = None;
            }
            continue;
        }
        if !base_lines.contains(t) && !incoming_trimmed.contains(t) {
            if let Some(h) = pending_heading.take() {
                out_lines.push(h.to_string());
            }
            out_lines.push(cur_line.to_string());
        }
    }
    out_lines.join("\n").trim().to_string()
}
