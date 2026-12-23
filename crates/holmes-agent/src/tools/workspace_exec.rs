//! Sandbox filesystem, shell execution, crystallized tools, global operators, and taint tracking.

use super::{
    ToolContext, ToolExecutor, clip_utf8_bytes, opt_str, opt_str_vec, req_str,
    resolve_artifact_hashes, sanitize_slug_id,
};
use holmes_kernel::{ActorRole, CaseState, RiskActionClass, TargetSpec};
use holmes_runtime::ShellExecRequest;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Component, Path};
use uuid::Uuid;

/// Lexically fold internal `.` and `..` segments in a workspace-relative path BEFORE passing to
/// `RuntimeBroker` (which strictly rejects any remaining `Component::ParentDir`), rejecting any
/// path that attempts to traverse above the workspace root (`../outside` or `../../escape`).
pub(super) fn fold_workspace_rel_path(raw: &str) -> std::result::Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let is_workspace_abs =
        trimmed == "/workspace" || trimmed == "/workspace/" || trimmed.starts_with("/workspace/");
    if (trimmed.starts_with('/') || trimmed.starts_with('\\')) && !is_workspace_abs {
        return Err(format!("path traversal '{raw}' escapes workspace boundary"));
    }
    let stripped = holmes_runtime::normalize_workspace_rel_path(trimmed);
    if stripped.is_empty() {
        return Ok(String::new());
    }
    let mut stack: Vec<&str> = Vec::new();
    for comp in Path::new(stripped).components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(os) => {
                let seg = os
                    .to_str()
                    .ok_or_else(|| format!("invalid UTF-8 in workspace path '{raw}'"))?;
                if !seg.is_empty() {
                    stack.push(seg);
                }
            }
            Component::ParentDir => {
                if stack.pop().is_none() {
                    return Err(format!("path traversal '{raw}' escapes workspace boundary"));
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(format!("path traversal '{raw}' escapes workspace boundary"));
            }
        }
    }
    let folded = stack.join("/");
    // If a Worker inside `intents/<id>` wrote `intents/<id>/../RECON_STATE.md` (1 `..` instead of 2)
    // aiming for shared root `RECON_STATE.md` / `auth_profiles.json`, map cleanly to workspace root.
    if folded.eq_ignore_ascii_case("intents/RECON_STATE.md") {
        return Ok("RECON_STATE.md".to_string());
    }
    if folded.eq_ignore_ascii_case("intents/auth_profiles.json") {
        return Ok("auth_profiles.json".to_string());
    }
    Ok(folded)
}

impl ToolExecutor {
    pub(super) async fn execute_workspace_tool(
        &self,
        ctx: &ToolContext,
        tool_name: &str,
        args: Value,
    ) -> std::result::Result<(Value, Option<String>), String> {
        let store = self.broker.store();
        match tool_name {
            "shell_exec" => {
                let mut raw_args = opt_str_vec(&args, "args");
                let (raw_command, defaulted_to_sh) = match opt_str(&args, "command")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                {
                    Some(cmd) => (cmd, false),
                    None if !raw_args.is_empty() => ("sh".to_string(), true),
                    None => return Err("missing string argument 'command'".into()),
                };
                if defaulted_to_sh
                    && raw_args.len() == 1
                    && !raw_args[0].starts_with('-')
                    && raw_args[0].chars().any(|c| {
                        c.is_whitespace()
                            || matches!(
                                c,
                                '|' | '&' | ';' | '>' | '<' | '$' | '`' | '(' | ')' | '\'' | '"'
                            )
                    })
                {
                    raw_args = vec!["-c".to_string(), raw_args.remove(0)];
                }
                let mut captcha_haystack = format!("{raw_command} {}", raw_args.join(" "));
                for arg in &raw_args {
                    let lc_arg = arg.trim().to_ascii_lowercase();
                    if (lc_arg.ends_with(".py")
                        || lc_arg.ends_with(".sh")
                        || lc_arg.ends_with(".js"))
                        && let Ok(folded_arg) = fold_workspace_rel_path(arg)
                        && !folded_arg.is_empty()
                    {
                        if let Ok(src) = self.broker.fs_read(&folded_arg, Some(1), Some(200)) {
                            captcha_haystack.push('\n');
                            captcha_haystack.push_str(&src);
                        } else if let Some(iid) = ctx.active_intent_id.as_deref()
                            && let Ok(src) = self.broker.fs_read(
                                &format!("intents/{iid}/{folded_arg}"),
                                Some(1),
                                Some(200),
                            )
                        {
                            captcha_haystack.push('\n');
                            captcha_haystack.push_str(&src);
                        }
                    }
                }
                if super::cognition::is_prohibited_captcha_solver_execution(&captcha_haystack) {
                    return Err(self.reject_prohibited_captcha_solver(
                        ctx,
                        opt_str(&args, "target").as_deref(),
                        "shell_exec",
                    ));
                }
                let combined_heredoc_src = if raw_args.is_empty() {
                    Some(raw_command.as_str())
                } else if matches!(
                    raw_command.as_str(),
                    "sh" | "bash" | "/bin/sh" | "/bin/bash"
                ) && raw_args.len() == 2
                    && raw_args[0] == "-c"
                {
                    Some(raw_args[1].as_str())
                } else {
                    None
                };
                // Auto-materialize pure inline `python3 - <<'EOF' ... EOF` heredocs into clean
                // workspace `.py` files so multi-line inline scripts obey code-owned hygiene automatically!
                let (command, cmd_args) = if let Some(src) = combined_heredoc_src
                    && let Some(py_body) = extract_pure_python_heredoc(src)
                {
                    let dir_rel = match ctx.active_intent_id.as_deref() {
                        Some(iid) if !iid.is_empty() => format!("intents/{iid}"),
                        _ => "scratch".to_string(),
                    };
                    let script_rel = format!(
                        "{dir_rel}/inline_{}.py",
                        &Uuid::new_v4().simple().to_string()[..8]
                    );
                    if self
                        .broker
                        .fs_write(ctx.actor, &ctx.actor_id, &script_rel, py_body.as_bytes())
                        .is_ok()
                    {
                        ("python3".to_string(), vec![script_rel])
                    } else {
                        ("sh".to_string(), vec!["-c".to_string(), raw_command])
                    }
                } else if raw_args.is_empty()
                    && let Some((bin, parsed_args)) =
                        holmes_runtime::try_split_readonly_offline_argv(&raw_command)
                {
                    (bin, parsed_args)
                } else if raw_command.chars().any(|c| {
                    c.is_whitespace()
                        || matches!(
                            c,
                            '|' | '&'
                                | ';'
                                | '>'
                                | '<'
                                | '$'
                                | '`'
                                | '*'
                                | '?'
                                | '('
                                | ')'
                                | '\''
                                | '"'
                        )
                }) {
                    if raw_args.is_empty() {
                        ("sh".to_string(), vec!["-c".to_string(), raw_command])
                    } else {
                        let escaped: Vec<String> = raw_args
                            .iter()
                            .map(|a| format!("'{}'", a.replace('\'', "'\\''")))
                            .collect();
                        (
                            "sh".to_string(),
                            vec![
                                "-c".to_string(),
                                format!("{raw_command} {}", escaped.join(" ")),
                            ],
                        )
                    }
                } else {
                    (raw_command, raw_args)
                };
                let cwd = opt_str(&args, "cwd");
                let timeout_secs = args
                    .get("timeout_secs")
                    .and_then(Value::as_u64)
                    .unwrap_or(60);
                let action_class = args
                    .get("action_class")
                    .cloned()
                    .and_then(|v| serde_json::from_value::<RiskActionClass>(v).ok())
                    .unwrap_or(RiskActionClass::LocalAnalysis);
                let ws_dir = store.workspace_dir();
                let pre_top_files: std::collections::BTreeSet<std::ffi::OsString> =
                    std::fs::read_dir(&ws_dir)
                        .ok()
                        .into_iter()
                        .flatten()
                        .filter_map(|e| e.ok().map(|ent| ent.file_name()))
                        .collect();
                let root_recon_p = ws_dir.join("RECON_STATE.md");
                let pre_root_meta = std::fs::symlink_metadata(&root_recon_p).ok();
                let pre_root_existed = pre_root_meta.is_some();
                let pre_root_bytes = pre_root_meta
                    .filter(|m| {
                        m.is_file()
                            && (m.len() as usize) <= holmes_runtime::MAX_SHADOW_RECON_HARVEST_BYTES
                    })
                    .and_then(|_| std::fs::read(&root_recon_p).ok());
                let shell_target_opt = opt_str(&args, "target");
                let exec_res = self
                    .broker
                    .exec_shell(
                        ctx.actor,
                        &ctx.actor_id,
                        ShellExecRequest {
                            command,
                            args: cmd_args,
                            cwd,
                            env: BTreeMap::new(),
                            stdin: opt_str(&args, "stdin"),
                            timeout_secs,
                            action_class,
                            target: shell_target_opt.clone(),
                            intent_id: ctx.active_intent_id.clone(),
                            session_slot: opt_str(&args, "session_slot"),
                        },
                    )
                    .await;
                self.broker.harvest_shadow_intent_recon_after_shell(
                    ctx.actor,
                    &ctx.actor_id,
                    ctx.active_intent_id.as_deref(),
                    shell_target_opt.as_deref(),
                    pre_root_existed,
                    pre_root_bytes.as_deref(),
                );
                if let Ok(entries) = std::fs::read_dir(&ws_dir) {
                    for ent in entries.flatten() {
                        let fname = ent.file_name();
                        if pre_top_files.contains(&fname) {
                            continue;
                        }
                        let is_stray = fname
                            .to_str()
                            .is_some_and(|s| s == "|" || s.bytes().any(|b| b <= 0x1F));
                        if is_stray && ent.file_type().is_ok_and(|ft| ft.is_file()) {
                            let _ = std::fs::remove_file(ent.path());
                        }
                    }
                }
                let res = exec_res.map_err(|e| e.to_string())?;
                Ok((serde_json::to_value(res).unwrap_or(Value::Null), None))
            }

            "fs_read" => {
                let raw_path = req_str(&args, "path")?;
                let path = raw_path.trim().to_string();
                let start = args
                    .get("start_line")
                    .and_then(Value::as_u64)
                    .map(|n| n as usize);
                let end = args
                    .get("end_line")
                    .and_then(Value::as_u64)
                    .map(|n| n as usize);
                let is_special_scheme = path.starts_with("artifact:")
                    || path.starts_with("artifacts/")
                    || path.starts_with("repo:")
                    || path.starts_with("binary:");
                if ctx.actor == ActorRole::Strategist {
                    let lc = path.to_ascii_lowercase();
                    if lc.ends_with(".js") || lc.ends_with(".map") || lc.ends_with(".wasm") {
                        return Ok((
                            json!({
                                "path": path,
                                "skipped": true,
                                "note": "Strategist does NOT inspect raw JS/SourceMap bundles directly. Emit a focused `upsert_intent` so a Worker analyzes this bundle with Python tooling!"
                            }),
                            None,
                        ));
                    }
                }
                let mut accessed_sibling_intent: Option<String> = None;
                let effective_path = if ctx.actor == ActorRole::Worker && !is_special_scheme {
                    let norm_rel = fold_workspace_rel_path(&path)?;
                    let owner_key = ctx
                        .active_intent_id
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .unwrap_or(ctx.actor_id.as_str());
                    let intent_dir = self.broker.ensure_intent_workspace(owner_key);
                    let intent_prefix = format!("{intent_dir}/");
                    if norm_rel.eq_ignore_ascii_case("RECON_STATE.md")
                        || norm_rel.eq_ignore_ascii_case("auth_profiles.json")
                        || norm_rel == "tools"
                        || norm_rel.starts_with("tools/")
                        || norm_rel == "recon_archive"
                        || norm_rel.starts_with("recon_archive/")
                        || norm_rel == intent_dir
                        || norm_rel.starts_with(&intent_prefix)
                    {
                        if norm_rel.starts_with(&intent_prefix)
                            && norm_rel
                                .rsplit('/')
                                .next()
                                .is_some_and(|f| f.eq_ignore_ascii_case("RECON_STATE.md"))
                            && !store.workspace_dir().join(&norm_rel).is_file()
                        {
                            "RECON_STATE.md".to_string()
                        } else {
                            norm_rel
                        }
                    } else if let Some(after_intents) = norm_rel.strip_prefix("intents/") {
                        let sibling_id = after_intents.split('/').next().unwrap_or("");
                        if sibling_id.is_empty() {
                            return Err(format!("invalid intent workspace path '{path}'"));
                        }
                        let sib_dir = store.workspace_dir().join("intents").join(sibling_id);
                        if !sib_dir.is_dir() {
                            return Err(format!(
                                "sibling intent workspace 'intents/{sibling_id}' does not exist"
                            ));
                        }
                        accessed_sibling_intent = Some(sibling_id.to_string());
                        norm_rel
                    } else {
                        let scoped_rel = format!("{intent_dir}/{norm_rel}");
                        if store.workspace_dir().join(&scoped_rel).exists()
                            || !store.workspace_dir().join(&norm_rel).is_file()
                        {
                            scoped_rel
                        } else {
                            norm_rel
                        }
                    }
                } else if !is_special_scheme {
                    let norm_rel = fold_workspace_rel_path(&path)?;
                    if let Some(after_intents) = norm_rel.strip_prefix("intents/") {
                        let sibling_id = after_intents.split('/').next().unwrap_or("");
                        if !sibling_id.is_empty()
                            && ctx.active_intent_id.as_deref() != Some(sibling_id)
                        {
                            accessed_sibling_intent = Some(sibling_id.to_string());
                        }
                    }
                    norm_rel
                } else if let Some(bin_id) = path.strip_prefix("binary:").map(str::trim) {
                    // #100 Item 7.3: If `binary:<id>` is NOT a registered `BinaryFile` target ID,
                    // transparently resolve `<id>` against `cur_state.artifacts` via `resolve_artifact_hashes`
                    // and read via `artifact:<resolved_hash>` instead of failing with `unknown binary target`!
                    if let Ok(cur_st) = store.read_arc() {
                        let is_registered_binary_target = cur_st.targets.values().any(
                            |t| matches!(t, TargetSpec::BinaryFile { id, .. } if id == bin_id),
                        );
                        if !is_registered_binary_target {
                            let resolved = resolve_artifact_hashes(
                                &cur_st,
                                [bin_id.to_string()].into_iter().collect(),
                            );
                            if let Some(h) = resolved.iter().next()
                                && cur_st.artifacts.contains_key(h)
                            {
                                format!("artifact:{h}")
                            } else {
                                path.clone()
                            }
                        } else {
                            path.clone()
                        }
                    } else {
                        path.clone()
                    }
                } else {
                    path.clone()
                };
                let read_opts = holmes_runtime::FsReadOptions {
                    start_line: start,
                    end_line: end,
                    byte_offset: args
                        .get("byte_offset")
                        .and_then(Value::as_u64)
                        .map(|n| n as usize),
                    max_chars: args
                        .get("max_chars")
                        .and_then(Value::as_u64)
                        .map(|n| n as usize),
                    around_match: opt_str(&args, "around_match"),
                    actor_id: Some(ctx.actor_id.clone()),
                };
                match self.broker.fs_read_with_options(&effective_path, read_opts) {
                    Ok(content) => {
                        if let Ok(cur_st) = store.read_arc() {
                            if let Some(ref sib_id) = accessed_sibling_intent
                                && cur_st.intel_tainted_intents.contains(sib_id)
                            {
                                self.propagate_read_taint(
                                    ctx,
                                    &cur_st,
                                    format!(
                                        "fs_read accessed workspace output of external-intel-tainted sibling intent '{sib_id}'"
                                    ),
                                );
                            }
                            if (effective_path == "recon_archive"
                                || effective_path.starts_with("recon_archive/"))
                                && let Some(tainted_owner) = recon_archive_content_tainted_owner(
                                    &content,
                                    &cur_st,
                                    ctx.active_intent_id.as_deref(),
                                )
                            {
                                self.propagate_read_taint(
                                    ctx,
                                    &cur_st,
                                    format!(
                                        "fs_read accessed external-intel-tainted recon_archive record from '{tainted_owner}'"
                                    ),
                                );
                            }
                            if let Some(raw_hash) = effective_path
                                .strip_prefix("artifact:")
                                .or_else(|| effective_path.strip_prefix("artifacts/"))
                                .or_else(|| path.strip_prefix("artifact:"))
                                .or_else(|| path.strip_prefix("artifacts/"))
                            {
                                let clean_h = raw_hash.trim();
                                let resolved = resolve_artifact_hashes(
                                    &cur_st,
                                    [clean_h.to_string()].into_iter().collect(),
                                );
                                for h in resolved {
                                    if let Some(meta) = cur_st.artifacts.get(&h)
                                        && holmes_kernel::is_external_intel_media_type(
                                            &meta.media_type,
                                        )
                                    {
                                        self.propagate_read_taint(
                                            ctx,
                                            &cur_st,
                                            format!(
                                                "fs_read accessed external-intel artifact {} ({})",
                                                &meta.hash[..12.min(meta.hash.len())],
                                                meta.media_type
                                            ),
                                        );
                                    }
                                }
                            }
                        }
                        let out_txt = if ctx.actor == ActorRole::Strategist && content.len() > 4_000
                        {
                            format!(
                                "{}\n... [capped at 4000 bytes for Strategist; emit upsert_intent now]",
                                clip_utf8_bytes(&content, 4_000)
                            )
                        } else {
                            content
                        };
                        Ok((
                            json!({ "path": effective_path, "exists": true, "content": out_txt }),
                            None,
                        ))
                    }
                    Err(holmes_runtime::RuntimeError::Io(io_err))
                        if !is_special_scheme && io_err.kind() == std::io::ErrorKind::NotFound =>
                    {
                        Ok((
                            json!({
                                "path": effective_path,
                                "exists": false,
                                "content": "",
                                "note": "Workspace file has not been created yet (empty). Do NOT search for it with fs_list or fs_search."
                            }),
                            None,
                        ))
                    }
                    Err(e) => Err(e.to_string()),
                }
            }

            "fs_write" => {
                let path = req_str(&args, "path")?;
                let content = req_str(&args, "content")?;
                if args.get("run_now_args").is_some()
                    && super::cognition::is_prohibited_captcha_solver_execution(&content)
                {
                    return Err(self.reject_prohibited_captcha_solver(
                        ctx,
                        opt_str(&args, "target").as_deref(),
                        "fs_write(run_now_args)",
                    ));
                }
                let append = args
                    .get("mode")
                    .and_then(Value::as_str)
                    .is_some_and(|m| m.eq_ignore_ascii_case("append"));
                let norm_path = fold_workspace_rel_path(&path)?;
                let basename = Path::new(&norm_path)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(norm_path.as_str());
                if norm_path.is_empty()
                    || matches!(basename, "|" | ";" | "&" | "<" | ">")
                    || norm_path.bytes().any(|b| b <= 0x1F)
                {
                    return Err(format!(
                        "refused invalid workspace filename '{path}': shell operator characters (`|`, `;`, `&`, `<`, `>`) and ASCII control characters (`0x00..=0x1F`) are prohibited"
                    ));
                }
                if norm_path.eq_ignore_ascii_case("auth_profiles.json") {
                    if append {
                        return Err("cannot `append` raw text to `auth_profiles.json` — call `save_auth_profile` instead so the JSON array schema stays valid!".into());
                    }
                    let incoming_val: Value = serde_json::from_str(&content).map_err(|e| {
                        format!("refused invalid JSON write to `auth_profiles.json` ({e}); call `save_auth_profile(role=..., header_name=..., header_value=...)` instead!")
                    })?;
                    let normalized = holmes_runtime::normalize_vault_profiles_json(&incoming_val)
                        .map_err(|e| format!("refused invalid `auth_profiles.json` ({e}); call `save_auth_profile` instead!"))?;
                    let pretty = serde_json::to_string_pretty(&normalized).map_err(|e| {
                        format!("failed to serialize normalized auth_profiles.json: {e}")
                    })?;
                    let meta = self
                        .broker
                        .write_vault_auth_profiles(ctx.actor, &ctx.actor_id, &pretty, false)
                        .map_err(|e| e.to_string())?;
                    let profiles_count = self
                        .broker
                        .ensure_vault_synced()
                        .map(|v| v.len())
                        .unwrap_or(normalized.len());
                    return Ok((
                        json!({
                            "path": "auth_profiles.json",
                            "mode": "normalized_vault_merge",
                            "profiles_count": profiles_count,
                            "artifact_hash": meta.hash,
                            "bytes": meta.byte_len,
                            "note": "Stored real credentials in externalized Case vault (`vault/auth_profiles.json`) and wrote redacted metadata projection to `workspace/auth_profiles.json`. Prefer `save_auth_profile` directly."
                        }),
                        None,
                    ));
                }
                // Shared `RECON_STATE.md` (including `intents/<seg>/RECON_STATE.md` shadow writes,
                // excluding `auth_profiles.json`) folds into `A7` structured recon ledger + archive!
                let is_folded_recon_md = norm_path.eq_ignore_ascii_case("RECON_STATE.md")
                    || (norm_path.starts_with("intents/")
                        && norm_path
                            .rsplit('/')
                            .next()
                            .is_some_and(|f| f.eq_ignore_ascii_case("RECON_STATE.md")))
                    || (ctx.actor == ActorRole::Worker
                        && !norm_path.contains('/')
                        && norm_path.eq_ignore_ascii_case("RECON_STATE.md"));
                if is_folded_recon_md {
                    let inferred_target_hint = opt_str(&args, "target").or_else(|| {
                        ctx.active_intent_id.as_deref().and_then(|iid| {
                            store
                                .read_arc()
                                .ok()
                                .and_then(|st| st.intents.get(iid).and_then(|i| i.target.clone()))
                        })
                    });
                    let meta = self
                        .broker
                        .ingest_agent_recon_markdown(
                            ctx.actor,
                            &ctx.actor_id,
                            ctx.active_intent_id.as_deref(),
                            inferred_target_hint.as_deref(),
                            &content,
                        )
                        .map_err(|e| e.to_string())?;
                    return Ok((
                        json!({
                            "path": "RECON_STATE.md",
                            "mode": "append",
                            "artifact_hash": meta.hash,
                            "bytes": meta.byte_len,
                            "note": if append { Value::Null } else { json!("Coerced `RECON_STATE.md` write to safe deduplicated `append` mode to preserve shared reconnaissance notes.") }
                        }),
                        None,
                    ));
                }
                let effective_write_path = if ctx.actor == ActorRole::Worker {
                    let owner_key = ctx
                        .active_intent_id
                        .as_deref()
                        .unwrap_or(ctx.actor_id.as_str());
                    let intent_dir = self.broker.ensure_intent_workspace(owner_key);
                    let intent_prefix = format!("{intent_dir}/");
                    if norm_path == intent_dir || norm_path.starts_with(&intent_prefix) {
                        norm_path
                    } else if norm_path.starts_with("intents/") || norm_path.starts_with("tools/") {
                        return Err(format!(
                            "Worker `fs_write` is isolated to `{intent_dir}/` (use `crystallize_tool` for `tools/` or `RECON_STATE.md` for shared notes); denied '{path}'."
                        ));
                    } else if norm_path.is_empty() {
                        return Err("`path` cannot be empty".into());
                    } else {
                        format!("{intent_dir}/{norm_path}")
                    }
                } else if norm_path.is_empty() {
                    return Err("`path` cannot be empty".into());
                } else {
                    norm_path
                };
                let meta = if append {
                    self.broker
                        .fs_append(
                            ctx.actor,
                            &ctx.actor_id,
                            &effective_write_path,
                            content.as_bytes(),
                        )
                        .map_err(|e| e.to_string())?
                } else {
                    self.broker
                        .fs_write(
                            ctx.actor,
                            &ctx.actor_id,
                            &effective_write_path,
                            content.as_bytes(),
                        )
                        .map_err(|e| e.to_string())?
                };
                if args.get("run_now_args").is_some() {
                    let run_args = opt_str_vec(&args, "run_now_args");
                    let timeout_secs = args
                        .get("timeout_secs")
                        .and_then(Value::as_u64)
                        .unwrap_or(60)
                        .clamp(5, 300);
                    let lower = effective_write_path.to_ascii_lowercase();
                    let (command, mut cmd_args) = if lower.ends_with(".py") {
                        ("python3".to_string(), vec![effective_write_path.clone()])
                    } else if lower.ends_with(".sh") {
                        ("bash".to_string(), vec![effective_write_path.clone()])
                    } else if lower.ends_with(".js") || lower.ends_with(".mjs") {
                        ("node".to_string(), vec![effective_write_path.clone()])
                    } else {
                        return Err(format!(
                            "`fs_write` with `run_now_args` requires a `.py`, `.sh`, `.js`, or `.mjs` script path (got '{effective_write_path}')."
                        ));
                    };
                    cmd_args.extend(run_args);
                    let inferred_target = opt_str(&args, "target").or_else(|| {
                        ctx.active_intent_id.as_deref().and_then(|iid| {
                            store
                                .read_arc()
                                .ok()
                                .and_then(|st| st.intents.get(iid).and_then(|i| i.target.clone()))
                        })
                    });
                    let root_recon_p = store.workspace_dir().join("RECON_STATE.md");
                    let pre_root_meta = std::fs::symlink_metadata(&root_recon_p).ok();
                    let pre_root_existed = pre_root_meta.is_some();
                    let pre_root_bytes = pre_root_meta
                        .filter(|m| {
                            m.is_file()
                                && (m.len() as usize)
                                    <= holmes_runtime::MAX_SHADOW_RECON_HARVEST_BYTES
                        })
                        .and_then(|_| std::fs::read(&root_recon_p).ok());
                    let run_res = self
                        .broker
                        .exec_shell(
                            ctx.actor,
                            &ctx.actor_id,
                            holmes_runtime::ShellExecRequest {
                                command,
                                args: cmd_args,
                                cwd: None,
                                env: BTreeMap::new(),
                                stdin: None,
                                timeout_secs,
                                action_class: RiskActionClass::NetworkRead,
                                target: inferred_target.clone(),
                                intent_id: ctx.active_intent_id.clone(),
                                session_slot: None,
                            },
                        )
                        .await;
                    self.broker.harvest_shadow_intent_recon_after_shell(
                        ctx.actor,
                        &ctx.actor_id,
                        ctx.active_intent_id.as_deref(),
                        inferred_target.as_deref(),
                        pre_root_existed,
                        pre_root_bytes.as_deref(),
                    );
                    let run_res = run_res.map_err(|e| e.to_string())?;
                    return Ok((
                        json!({
                            "path": effective_write_path,
                            "mode": if append { "append" } else { "overwrite" },
                            "file_artifact_hash": meta.hash,
                            "bytes": meta.byte_len,
                            "executed": true,
                            "exit_code": run_res.exit_code,
                            "timed_out": run_res.timed_out,
                            "stdout": run_res.stdout_preview,
                            "stderr": run_res.stderr_preview,
                            "artifact_hash": run_res.artifact_hash,
                            "duration_ms": run_res.duration_ms,
                        }),
                        None,
                    ));
                }
                let lower_written = effective_write_path.to_ascii_lowercase();
                let ephemeral_poc_url = if (lower_written.ends_with(".html")
                    || lower_written.ends_with(".htm"))
                    && meta.byte_len <= holmes_runtime::MAX_EPHEMERAL_POC_BYTES as u64
                {
                    self.broker
                        .mount_ephemeral_workspace_poc(&effective_write_path)
                        .await
                        .ok()
                } else {
                    None
                };
                let mut out_obj = json!({
                    "path": effective_write_path,
                    "mode": if append { "append" } else { "overwrite" },
                    "artifact_hash": meta.hash,
                    "bytes": meta.byte_len
                });
                if let (Some(u), Some(obj)) = (ephemeral_poc_url, out_obj.as_object_mut()) {
                    obj.insert("ephemeral_poc_url".into(), json!(u));
                }
                Ok((out_obj, None))
            }

            "fs_list" => {
                let raw_path = opt_str(&args, "path");
                let effective_path = if ctx.actor == ActorRole::Worker {
                    let owner_key = ctx
                        .active_intent_id
                        .as_deref()
                        .unwrap_or(ctx.actor_id.as_str());
                    let intent_dir = self.broker.ensure_intent_workspace(owner_key);
                    let intent_prefix = format!("{intent_dir}/");
                    match raw_path {
                        None => Some(intent_dir),
                        Some(p) if p.starts_with("repo:") => Some(p),
                        Some(p) => {
                            let norm = fold_workspace_rel_path(&p)?;
                            if norm.is_empty() {
                                Some(intent_dir)
                            } else if norm == "tools"
                                || norm.starts_with("tools/")
                                || norm == "recon_archive"
                                || norm.starts_with("recon_archive/")
                                || norm == "intents"
                                || norm == intent_dir
                                || norm.starts_with(&intent_prefix)
                            {
                                Some(norm)
                            } else if let Some(after_intents) = norm.strip_prefix("intents/") {
                                let sibling_id = after_intents.split('/').next().unwrap_or("");
                                if sibling_id.is_empty()
                                    || !store
                                        .workspace_dir()
                                        .join("intents")
                                        .join(sibling_id)
                                        .is_dir()
                                {
                                    return Err(format!(
                                        "sibling intent workspace 'intents/{sibling_id}' does not exist"
                                    ));
                                }
                                Some(norm)
                            } else {
                                Some(format!("{intent_dir}/{norm}"))
                            }
                        }
                    }
                } else {
                    match raw_path {
                        None => None,
                        Some(p) if p.starts_with("repo:") => Some(p),
                        Some(p) => {
                            let norm = fold_workspace_rel_path(&p)?;
                            (!norm.is_empty()).then_some(norm)
                        }
                    }
                };
                let files = self
                    .broker
                    .fs_list(effective_path.as_deref())
                    .map_err(|e| e.to_string())?;
                Ok((json!({ "files": files }), None))
            }

            "fs_search" => {
                let pattern = req_str(&args, "pattern")?;
                let raw_scope = opt_str(&args, "scope");
                let mut searched_sibling_intent: Option<String> = None;
                let effective_scope = if ctx.actor == ActorRole::Worker {
                    let owner_key = ctx
                        .active_intent_id
                        .as_deref()
                        .unwrap_or(ctx.actor_id.as_str());
                    let intent_dir = self.broker.ensure_intent_workspace(owner_key);
                    let intent_prefix = format!("{intent_dir}/");
                    match raw_scope {
                        None => Some(intent_dir),
                        Some(s) if s.starts_with("repo:") => Some(s),
                        Some(s) => {
                            let norm = fold_workspace_rel_path(&s)?;
                            if norm.is_empty() {
                                Some(intent_dir)
                            } else if norm == "tools"
                                || norm.starts_with("tools/")
                                || norm == "recon_archive"
                                || norm.starts_with("recon_archive/")
                                || norm == "intents"
                                || norm == intent_dir
                                || norm.starts_with(&intent_prefix)
                            {
                                Some(norm)
                            } else if let Some(after_intents) = norm.strip_prefix("intents/") {
                                let sibling_id = after_intents.split('/').next().unwrap_or("");
                                if sibling_id.is_empty()
                                    || !store
                                        .workspace_dir()
                                        .join("intents")
                                        .join(sibling_id)
                                        .is_dir()
                                {
                                    return Err(format!(
                                        "sibling intent workspace 'intents/{sibling_id}' does not exist"
                                    ));
                                }
                                searched_sibling_intent = Some(sibling_id.to_string());
                                Some(norm)
                            } else {
                                Some(format!("{intent_dir}/{norm}"))
                            }
                        }
                    }
                } else {
                    match raw_scope {
                        None => None,
                        Some(s) if s.starts_with("repo:") => Some(s),
                        Some(s) => {
                            let norm = fold_workspace_rel_path(&s)?;
                            if let Some(after_intents) = norm.strip_prefix("intents/") {
                                let sibling_id = after_intents.split('/').next().unwrap_or("");
                                if !sibling_id.is_empty()
                                    && ctx.active_intent_id.as_deref() != Some(sibling_id)
                                {
                                    searched_sibling_intent = Some(sibling_id.to_string());
                                }
                            }
                            (!norm.is_empty()).then_some(norm)
                        }
                    }
                };
                let max_hits = args.get("max_hits").and_then(Value::as_u64).unwrap_or(50) as usize;
                let hits = self
                    .broker
                    .fs_search(&pattern, effective_scope.as_deref(), max_hits)
                    .map_err(|e| e.to_string())?;
                if let Ok(cur_st) = store.read_arc() {
                    let mut tainted_sib: Option<String> = searched_sibling_intent
                        .filter(|sid| cur_st.intel_tainted_intents.contains(sid));
                    if tainted_sib.is_none() {
                        for hit in &hits {
                            if let Some(after_intents) = hit.path.strip_prefix("intents/") {
                                let sid: &str =
                                    after_intents.split(['/', ':']).next().unwrap_or("");
                                if !sid.is_empty()
                                    && ctx.active_intent_id.as_deref() != Some(sid)
                                    && cur_st.intel_tainted_intents.contains(sid)
                                {
                                    tainted_sib = Some(sid.to_string());
                                    break;
                                }
                            }
                        }
                    }
                    if let Some(sib_id) = tainted_sib {
                        self.propagate_read_taint(
                            ctx,
                            &cur_st,
                            format!(
                                "fs_search accessed workspace output of external-intel-tainted sibling intent '{sib_id}'"
                            ),
                        );
                    } else if let Some(archive_owner) = recon_archive_hits_tainted_owner(
                        &store.workspace_dir(),
                        effective_scope.as_deref(),
                        &hits,
                        &cur_st,
                        ctx.active_intent_id.as_deref(),
                    ) {
                        self.propagate_read_taint(
                            ctx,
                            &cur_st,
                            format!(
                                "fs_search matched external-intel-tainted recon_archive record from '{archive_owner}'"
                            ),
                        );
                    }
                }
                Ok((json!({ "hits": hits }), None))
            }

            "crystallize_tool" => {
                let id = sanitize_slug_id(&req_str(&args, "id")?, "tool");
                let name = clip_utf8_bytes(&req_str(&args, "name")?, 120);
                let description = clip_utf8_bytes(&req_str(&args, "description")?, 480);
                let raw_entry = req_str(&args, "entrypoint")?;
                let entrypoint = raw_entry
                    .trim()
                    .trim_start_matches("./")
                    .trim_start_matches("workspace/")
                    .trim_start_matches("tools/")
                    .to_string();
                let usage = clip_utf8_bytes(&req_str(&args, "usage")?, 3800);
                // Enforce per-Intent crystallization quota (`<= 2` distinct tools per Worker Intent — `#91` Item 8).
                if ctx.actor == ActorRole::Worker
                    && let Some(ref active_iid) = ctx.active_intent_id
                {
                    let cur_state = store.read_arc().map_err(|e| e.to_string())?;
                    if !cur_state.crystallized_tools.contains_key(&id) {
                        let registered_in_intent = cur_state
                            .crystallized_tools
                            .values()
                            .filter(|t| t.source_intent_id.as_deref() == Some(active_iid.as_str()))
                            .count();
                        if registered_in_intent >= 2 {
                            return Err(format!(
                                "Per-Intent crystallization quota reached (2/2 tools already registered in `{active_iid}`). Update one of your existing tool IDs in place, or run task-specific scripts directly via `fs_write(path=..., content=..., run_now_args=[...])` without polluting global `crystallized_tools`!"
                            ));
                        }
                    }
                }
                let script_bytes = if let Some(inline) =
                    opt_str(&args, "script").filter(|s| !s.trim().is_empty())
                {
                    inline.into_bytes()
                } else if let Some(src_raw) =
                    opt_str(&args, "source_path").filter(|s| !s.trim().is_empty())
                {
                    let norm_src = fold_workspace_rel_path(&src_raw)?;
                    if norm_src.is_empty() {
                        return Err("`source_path` cannot be empty".into());
                    }
                    if ctx.actor == ActorRole::Worker {
                        let owner_key = ctx
                            .active_intent_id
                            .as_deref()
                            .unwrap_or(ctx.actor_id.as_str());
                        let intent_dir = self.broker.ensure_intent_workspace(owner_key);
                        let intent_prefix = format!("{intent_dir}/");
                        let candidate = if norm_src == intent_dir
                            || norm_src.starts_with(&intent_prefix)
                            || norm_src.starts_with("tools/")
                        {
                            norm_src.clone()
                        } else if norm_src.starts_with("intents/") {
                            return Err(format!(
                                "Worker `crystallize_tool(source_path=...)` cannot read another Intent's private directory ('{src_raw}')."
                            ));
                        } else {
                            format!("{intent_dir}/{norm_src}")
                        };
                        self.broker
                            .fs_read_bytes(&candidate)
                            .or_else(|_| self.broker.fs_read_bytes(&norm_src))
                            .map_err(|e| e.to_string())?
                    } else {
                        self.broker
                            .fs_read_bytes(&norm_src)
                            .map_err(|e| e.to_string())?
                    }
                } else {
                    return Err(
                        "missing `script` or `source_path` — provide inline `script` or write the file via `fs_write` first and pass `source_path`."
                            .into(),
                    );
                };
                if super::cognition::is_prohibited_captcha_solver_execution(&format!(
                    "{id} {name} {description}\n{}",
                    String::from_utf8_lossy(&script_bytes)
                )) {
                    return Err(self.reject_prohibited_captcha_solver(
                        ctx,
                        opt_str(&args, "target").as_deref(),
                        "crystallize_tool",
                    ));
                }
                let tool = self
                    .broker
                    .crystallize_tool_with_intent(
                        ctx.actor,
                        &ctx.actor_id,
                        id.clone(),
                        name,
                        description,
                        opt_str(&args, "target"),
                        &entrypoint,
                        &script_bytes,
                        usage,
                        ctx.active_intent_id.clone(),
                    )
                    .map_err(|e| e.to_string())?;
                if args.get("run_now_args").is_some() {
                    let run_args = opt_str_vec(&args, "run_now_args");
                    let timeout_secs = args
                        .get("timeout_secs")
                        .and_then(Value::as_u64)
                        .unwrap_or(60);
                    let run_res = self
                        .broker
                        .run_crystallized_tool_with_intent(
                            ctx.actor,
                            &ctx.actor_id,
                            &id,
                            run_args,
                            None,
                            timeout_secs,
                            RiskActionClass::NetworkRead,
                            ctx.active_intent_id.clone(),
                        )
                        .await
                        .map_err(|e| e.to_string())?;
                    return Ok((
                        json!({
                            "tool": tool,
                            "executed": true,
                            "exit_code": run_res.exit_code,
                            "timed_out": run_res.timed_out,
                            "stdout": run_res.stdout_preview,
                            "stderr": run_res.stderr_preview,
                            "artifact_hash": run_res.artifact_hash,
                            "duration_ms": run_res.duration_ms,
                        }),
                        None,
                    ));
                }
                Ok((serde_json::to_value(tool).unwrap_or(Value::Null), None))
            }

            "run_crystallized_tool" => {
                let id = opt_str(&args, "id")
                    .or_else(|| opt_str(&args, "name"))
                    .ok_or_else(|| "missing string argument 'id'".to_string())?;
                if matches!(id.trim().to_ascii_lowercase().as_str(), "noop" | "none") {
                    return Ok((
                        json!({
                            "noop": true,
                            "id": id.trim(),
                            "executed": false,
                            "hint": "No-op placeholder ignored cleanly; invoke a concrete tool or settle via `complete_intent`."
                        }),
                        None,
                    ));
                }
                let run_args = opt_str_vec(&args, "args");
                let stdin = opt_str(&args, "stdin");
                let timeout_secs = args
                    .get("timeout_secs")
                    .and_then(Value::as_u64)
                    .unwrap_or(60);
                let action_class = args
                    .get("action_class")
                    .cloned()
                    .and_then(|v| serde_json::from_value::<RiskActionClass>(v).ok())
                    .unwrap_or(RiskActionClass::NetworkRead);
                let res = self
                    .broker
                    .run_crystallized_tool_with_intent(
                        ctx.actor,
                        &ctx.actor_id,
                        &id,
                        run_args,
                        stdin,
                        timeout_secs,
                        action_class,
                        ctx.active_intent_id.clone(),
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                Ok((serde_json::to_value(res).unwrap_or(Value::Null), None))
            }

            "run_global_operator" => {
                if args.get("stdin").is_some() {
                    return Err(
                        "Denied: caller-supplied `stdin` parameter is forbidden on `run_global_operator`"
                            .into(),
                    );
                }
                let id = req_str(&args, "id")?;
                let run_args = opt_str_vec(&args, "args");
                let timeout_secs = args
                    .get("timeout_secs")
                    .and_then(Value::as_u64)
                    .unwrap_or(60);
                let target = opt_str(&args, "target");
                let res = self
                    .broker
                    .run_global_operator(
                        ctx.actor,
                        &ctx.actor_id,
                        &id,
                        run_args,
                        None,
                        timeout_secs,
                        target,
                        ctx.active_intent_id.clone(),
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                Ok((serde_json::to_value(res).unwrap_or(Value::Null), None))
            }

            "nominate_global_operator" => {
                let evo_store = self
                    .broker
                    .evolution_store()
                    .ok_or("platform evolution store is not configured")?;
                let id = sanitize_slug_id(&req_str(&args, "id")?, "op");
                let lang_raw = req_str(&args, "language")?.to_ascii_lowercase();
                let language = match lang_raw.as_str() {
                    "python" | "py" => holmes_kernel::GlobalOperatorLanguage::Python,
                    "bash" | "sh" => holmes_kernel::GlobalOperatorLanguage::Bash,
                    other => {
                        return Err(format!(
                            "unsupported operator language '{other}' (expected 'python' or 'bash')"
                        ));
                    }
                };
                let action_class = match opt_str(&args, "action_class")
                    .as_deref()
                    .unwrap_or("network_read")
                {
                    "local_analysis" => RiskActionClass::LocalAnalysis,
                    "network_read" => RiskActionClass::NetworkRead,
                    other => {
                        return Err(format!(
                            "Denied: global operators only allow 'local_analysis' or 'network_read' (got '{other}')"
                        ));
                    }
                };
                let rationale = req_str(&args, "rationale")?;
                let script_text = if let Some(inline) =
                    opt_str(&args, "script").filter(|s| !s.trim().is_empty())
                {
                    inline
                } else if let Some(src_raw) =
                    opt_str(&args, "source_path").filter(|s| !s.trim().is_empty())
                {
                    let norm_src = holmes_runtime::normalize_workspace_rel_path(&src_raw);
                    let bytes = self
                        .broker
                        .fs_read_bytes(norm_src)
                        .map_err(|e| e.to_string())?;
                    String::from_utf8(bytes)
                        .map_err(|_| "nominated source_path is not valid UTF-8".to_string())?
                } else {
                    return Err(
                        "missing `script` or `source_path` for `nominate_global_operator`".into(),
                    );
                };
                let case_id = store
                    .read_arc()
                    .map(|s| s.case_id.clone())
                    .unwrap_or_else(|_| "unknown-case".into());
                let nom = evo_store
                    .submit_nomination(
                        ctx.actor,
                        &ctx.actor_id,
                        &case_id,
                        &id,
                        language,
                        action_class,
                        &rationale,
                        &script_text,
                    )
                    .map_err(|e| e.to_string())?;
                Ok((
                    json!({
                        "nominated": true,
                        "nomination_id": nom.id,
                        "proposed_operator_id": nom.proposed_operator_id,
                        "blake3_hash": nom.blake3_hash,
                        "enabled": false,
                        "note": "Recorded in operators/nominations.jsonl for Operator diff review; inactive until promoted and enabled by Operator.",
                    }),
                    None,
                ))
            }

            "read_blackboard" => {
                let bb = store.blackboard().map_err(|e| e.to_string())?;
                Ok((serde_json::to_value(bb).unwrap_or(Value::Null), None))
            }

            "read_scoped_lens" => {
                let target = req_str(&args, "target")?;
                let lens = store.scoped_lens(&target).map_err(|e| e.to_string())?;
                Ok((serde_json::to_value(lens).unwrap_or(Value::Null), None))
            }
            other => Err(format!("unknown tool '{other}'")),
        }
    }

    pub(super) fn propagate_read_taint(
        &self,
        ctx: &ToolContext,
        cur_state: &CaseState,
        reason: String,
    ) {
        if ctx.actor == ActorRole::Operator {
            return;
        }
        let actor_missing =
            !ctx.actor_id.is_empty() && !cur_state.intel_tainted_actors.contains(&ctx.actor_id);
        let intent_missing = ctx
            .active_intent_id
            .as_deref()
            .filter(|s| !s.is_empty())
            .is_some_and(|iid| !cur_state.intel_tainted_intents.contains(iid));
        if actor_missing || intent_missing {
            let _ = self.broker.store().propagate_intel_taint(
                ActorRole::Runtime,
                "runtime-fs",
                (!ctx.actor_id.is_empty()).then(|| ctx.actor_id.clone()),
                ctx.active_intent_id.clone().filter(|s| !s.is_empty()),
                reason,
            );
        }
    }
}

pub(super) fn extract_pure_python_heredoc(cmd: &str) -> Option<String> {
    let trimmed = cmd.trim();
    let lines: Vec<&str> = trimmed.lines().collect();
    if lines.len() < 3 {
        return None;
    }
    let first = lines[0].trim();
    let (_, after_heredoc) = first.rsplit_once("<<")?;
    if !first.contains("python") || first.contains('|') {
        return None;
    }
    let delim = after_heredoc
        .trim()
        .trim_start_matches('-')
        .trim()
        .trim_matches('\'')
        .trim_matches('"');
    if delim.is_empty() || !delim.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    let last = lines.last()?.trim();
    if last != delim {
        return None;
    }
    Some(lines[1..lines.len() - 1].join("\n") + "\n")
}

fn recon_archive_line_tainted_owner(
    line: &str,
    state: &holmes_kernel::CaseState,
    my_intent_id: Option<&str>,
) -> Option<String> {
    let trimmed = line.trim();
    if !trimmed.starts_with('{') {
        return None;
    }
    let val: Value = serde_json::from_str(trimmed).ok()?;
    let rec_iid = val.get("intent_id").and_then(Value::as_str);
    if rec_iid.is_some() && rec_iid == my_intent_id {
        return None;
    }
    let flagged_tainted = val.get("tainted").and_then(Value::as_bool) == Some(true)
        || rec_iid.is_some_and(|iid| state.intel_tainted_intents.contains(iid))
        || val
            .get("actor_id")
            .and_then(Value::as_str)
            .is_some_and(|aid| state.intel_tainted_actors.contains(aid));
    if flagged_tainted {
        Some(
            rec_iid
                .or_else(|| val.get("actor_id").and_then(Value::as_str))
                .unwrap_or("recon_archive")
                .to_string(),
        )
    } else {
        None
    }
}

fn recon_archive_content_tainted_owner(
    content: &str,
    state: &holmes_kernel::CaseState,
    my_intent_id: Option<&str>,
) -> Option<String> {
    for line in content.lines() {
        let stripped = match line.split_once(": ") {
            Some((num, rest)) if num.chars().all(|c| c.is_ascii_digit()) => rest,
            _ => line,
        };
        if let Some(owner) = recon_archive_line_tainted_owner(stripped, state, my_intent_id) {
            return Some(owner);
        }
    }
    None
}

fn recon_archive_hits_tainted_owner(
    workspace_dir: &std::path::Path,
    effective_scope: Option<&str>,
    hits: &[holmes_runtime::FileSearchHit],
    state: &holmes_kernel::CaseState,
    my_intent_id: Option<&str>,
) -> Option<String> {
    let scope_is_archive = effective_scope.is_some_and(|s| {
        let norm = s.trim_matches('/');
        norm == "recon_archive" || norm.starts_with("recon_archive/")
    });
    for hit in hits {
        let rel_path = if scope_is_archive && !hit.path.starts_with("recon_archive/") {
            let base = effective_scope.unwrap_or("recon_archive").trim_matches('/');
            if std::path::Path::new(base)
                .extension()
                .is_some_and(|e| e == "jsonl")
            {
                base.to_string()
            } else {
                format!("{base}/{}", hit.path.trim_start_matches('/'))
            }
        } else {
            hit.path.clone()
        };
        if !rel_path.starts_with("recon_archive/") && rel_path != "recon_archive/journal.jsonl" {
            continue;
        }
        if let Some(owner) = recon_archive_line_tainted_owner(&hit.text, state, my_intent_id) {
            return Some(owner);
        }
        // Inspect the full line on disk so snippet windowing never hides `"tainted":true` at line start!
        let full_file = workspace_dir.join(&rel_path);
        if let Ok(raw) = std::fs::read_to_string(&full_file)
            && hit.line > 0
            && let Some(full_line) = raw.lines().nth(hit.line - 1)
            && let Some(owner) = recon_archive_line_tainted_owner(full_line, state, my_intent_id)
        {
            return Some(owner);
        }
    }
    None
}
