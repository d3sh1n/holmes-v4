//! Sandboxed shell execution, script receipt harvesting, Gen-4 crystallized tools, and global operators.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use holmes_kernel::{
    ActorRole, CaseState, CrystallizedTool, DenialKind, EndpointObservation, EndpointSignal, Event,
    ExecutionRecord, ExecutionStatus, RiskActionClass, SandboxMode, TargetSpec,
    endpoint_path_template, endpoint_vector,
};
use url::Url;
use uuid::Uuid;

use super::risk_gate::normalize_shell_command_and_args;
use super::{
    MAX_SCRIPT_RECEIPT_BYTES, MAX_SCRIPT_RECEIPTS_PER_EXEC, RuntimeBroker,
    SCRIPT_RECEIPT_MEDIA_TYPE, SCRIPT_RECEIPTS_ENV, ShellExecRequest, ShellExecResponse,
    normalize_workspace_rel_path, operator_ban_error, pending_chat_hold_error,
    reclassify_shell_action_class,
};
use crate::sandbox::{CommandSpec, DockerSandbox, LocalWorkspaceSandbox};
use crate::{Result, RuntimeError, RuntimeEvent, now_ms};

impl RuntimeBroker {
    // -----------------------------------------------------------------------
    // 1. Sandbox Shell / Command Execution
    // -----------------------------------------------------------------------

    pub async fn exec_shell(
        &self,
        actor: ActorRole,
        actor_id: &str,
        req: ShellExecRequest,
    ) -> Result<ShellExecResponse> {
        self.exec_shell_with_author(actor, actor_id, None, req)
            .await
    }

    pub(crate) async fn exec_shell_with_author(
        &self,
        actor: ActorRole,
        actor_id: &str,
        author_actor_id: Option<&str>,
        req: ShellExecRequest,
    ) -> Result<ShellExecResponse> {
        let state = self.ensure_runnable(actor)?;
        let exec_id = format!("exec-{}", &Uuid::new_v4().simple().to_string()[..12]);
        let args_preview = format!("{} {}", req.command, req.args.join(" "))
            .trim()
            .chars()
            .take(400)
            .collect::<String>();
        let taint_subject_id = author_actor_id.unwrap_or(actor_id);

        // #90 / #94: after external intel has been ingested in this actor/intent context,
        // PoC-shaped code may be untrusted, so a sandbox that can reach the network stops running
        // it for tainted contexts while independent Swarm Workers remain unblocked (Operator exempt).
        if let Some(reason) = self.web_intel_exec_gate_reason_for(
            &state,
            actor,
            taint_subject_id,
            req.intent_id.as_deref(),
        ) {
            let _ = self.record_execution_attributed(ExecutionRecord {
                id: exec_id,
                actor,
                actor_id: actor_id.to_string(),
                tool: "shell_exec".into(),
                target: req.target.clone(),
                args_preview,
                status: ExecutionStatus::Denied,
                exit_code: None,
                artifact_hashes: BTreeSet::new(),
                started_at_ms: now_ms(),
                finished_at_ms: Some(now_ms()),
                intent_id: req.intent_id.clone(),
                error: Some(reason.clone()),
                endpoint: None,
                intel_usage: None,
                denial_kind: Some(DenialKind::RiskGateDenied),
                attempt_id: None,
                capability_receipts: Vec::new(),
            });
            return Err(RuntimeError::Denied(reason));
        }

        let _slot_guard = if let Some(slot) = &req.session_slot {
            let lock = self.slot_mutex(&format!(
                "{}:{slot}",
                req.target.as_deref().unwrap_or("local")
            ));
            Some(lock.lock_owned().await)
        } else {
            None
        };

        let full_command_text = format!("{} {}", req.command, req.args.join(" "));
        let full_cmd_lc = full_command_text.to_ascii_lowercase();
        if actor != ActorRole::Operator
            && (full_cmd_lc.contains("../vault")
                || full_cmd_lc.contains("/vault/auth_profiles")
                || full_cmd_lc.contains("vault/auth_profiles.json"))
        {
            let reason = "direct shell access to externalized credential vault (`vault/auth_profiles.json`) is forbidden; pass `auth_profile` to `http_request` / `http_batch` / `auth_diff_probe` instead".to_string();
            let _ = self.record_execution_attributed(ExecutionRecord {
                id: exec_id,
                actor,
                actor_id: actor_id.to_string(),
                tool: "shell_exec".into(),
                target: req.target,
                args_preview,
                status: ExecutionStatus::Denied,
                exit_code: None,
                artifact_hashes: BTreeSet::new(),
                started_at_ms: now_ms(),
                finished_at_ms: Some(now_ms()),
                intent_id: req.intent_id,
                error: Some(reason.clone()),
                endpoint: None,
                intel_usage: None,
                denial_kind: Some(DenialKind::RiskGateDenied),
                attempt_id: None,
                capability_receipts: Vec::new(),
            });
            return Err(RuntimeError::Denied(reason));
        }
        let norm_cwd = req
            .cwd
            .as_deref()
            .map(normalize_workspace_rel_path)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let (exec_cmd, exec_args) = normalize_shell_command_and_args(&req.command, &req.args);
        let effective_action_class = reclassify_shell_action_class(
            actor,
            req.action_class,
            self.store.workspace_dir().as_path(),
            norm_cwd.as_deref(),
            &exec_cmd,
            &exec_args,
            req.stdin.as_deref(),
        );
        // Operator bans & pending holds: stop a banned/held path typed straight into a command
        // (best effort for free-form shell; proxy-honouring tools are additionally covered by `EgressProxy`).
        let gate_result =
            if let Some(rule) = state.policy.deny_rule_mentioned_in(&full_command_text) {
                Err((operator_ban_error(rule), DenialKind::HardDenyRule))
            } else if let Some(hold) = state.policy.pending_hold_mentioned_in(&full_command_text) {
                Err((pending_chat_hold_error(hold), DenialKind::PendingChatHold))
            } else {
                self.enforce_risk_gate(
                    &state,
                    &exec_id,
                    actor,
                    taint_subject_id,
                    req.intent_id.as_deref(),
                    effective_action_class,
                    req.target.clone(),
                    &args_preview,
                    &args_preview,
                    false,
                )
                .await
                .map_err(|e| {
                    let kind = if effective_action_class == RiskActionClass::OutOfScopeEgress {
                        DenialKind::OutOfScope
                    } else {
                        DenialKind::RiskGateDenied
                    };
                    (e, kind)
                })
            };
        if let Err((err, denial_kind)) = gate_result {
            let _ = self.record_execution_attributed(ExecutionRecord {
                id: exec_id,
                actor,
                actor_id: actor_id.to_string(),
                tool: "shell_exec".into(),
                target: req.target,
                args_preview,
                status: ExecutionStatus::Denied,
                exit_code: None,
                artifact_hashes: BTreeSet::new(),
                started_at_ms: now_ms(),
                finished_at_ms: Some(now_ms()),
                intent_id: req.intent_id,
                error: Some(err.to_string()),
                endpoint: None,
                intel_usage: None,
                denial_kind: Some(denial_kind),
                attempt_id: None,
                capability_receipts: Vec::new(),
            });
            return Err(err);
        }

        // Re-read fresh Case state after slot-lock and approval wait (#53.6).
        let state = match self.ensure_runnable_typed(actor).and_then(|fresh| {
            if let Some(rule) = fresh.policy.deny_rule_mentioned_in(&full_command_text) {
                Err((operator_ban_error(rule), DenialKind::HardDenyRule))
            } else if let Some(hold) = fresh.policy.pending_hold_mentioned_in(&full_command_text) {
                Err((pending_chat_hold_error(hold), DenialKind::PendingChatHold))
            } else if let Some(reason) = self.web_intel_exec_gate_reason_for(
                &fresh,
                actor,
                taint_subject_id,
                req.intent_id.as_deref(),
            ) {
                // Intel may have been ingested in this context while an approval was pending.
                Err((RuntimeError::Denied(reason), DenialKind::RiskGateDenied))
            } else {
                Ok(fresh)
            }
        }) {
            Ok(fresh) => fresh,
            Err((err, denial_kind)) => {
                let _ = self.record_execution_attributed(ExecutionRecord {
                    id: exec_id,
                    actor,
                    actor_id: actor_id.to_string(),
                    tool: "shell_exec".into(),
                    target: req.target,
                    args_preview,
                    status: ExecutionStatus::Denied,
                    exit_code: None,
                    artifact_hashes: BTreeSet::new(),
                    started_at_ms: now_ms(),
                    finished_at_ms: Some(now_ms()),
                    intent_id: req.intent_id,
                    error: Some(err.to_string()),
                    endpoint: None,
                    intel_usage: None,
                    denial_kind: Some(denial_kind),
                    attempt_id: None,
                    capability_receipts: Vec::new(),
                });
                return Err(err);
            }
        };

        // Ensure any legacy cleartext `workspace/auth_profiles.json` is migrated to `vault/` and
        // rewritten as a redacted projection before launching subprocesses in `workspace/`.
        let _ = self.ensure_vault_synced();

        let started_at_ms = now_ms();
        let _ = self.events.send(RuntimeEvent::ExecutionStarted {
            case_id: state.case_id.clone(),
            execution_id: exec_id.clone(),
            actor_id: actor_id.to_string(),
            tool: "shell_exec".into(),
            target: req.target.clone(),
            args_preview: args_preview.clone(),
        });

        let mut cmd_spec = CommandSpec {
            command: exec_cmd,
            args: exec_args,
            cwd: norm_cwd.clone(),
            env: req.env.clone(),
            stdin: req.stdin.as_ref().map(|s| s.as_bytes().to_vec()),
            timeout_secs: req.timeout_secs,
        };
        let receipts_rel = req
            .intent_id
            .as_deref()
            .filter(|id| !id.is_empty() && id.len() <= 128)
            .map(intent_receipts_rel_path);
        let receipts_path = receipts_rel
            .as_deref()
            .map(|rel| self.store.workspace_dir().join(rel));
        if let Some(rel) = &receipts_rel {
            let env_receipts_path = match &state.policy.sandbox {
                SandboxMode::LocalWorkspace => self
                    .store
                    .workspace_dir()
                    .join(rel)
                    .to_string_lossy()
                    .into_owned(),
                SandboxMode::Docker { .. } => format!("/workspace/{rel}"),
            };
            cmd_spec
                .env
                .entry(SCRIPT_RECEIPTS_ENV.to_string())
                .or_insert(env_receipts_path);
        }
        let receipts_before = receipts_path
            .as_deref()
            .and_then(|path| fs::metadata(path).ok())
            .map(|meta| meta.len())
            .unwrap_or(0);

        let mut proxy_full = self.proxy_full_info().await;
        if proxy_full.is_none() && matches!(actor, ActorRole::Operator | ActorRole::Verifier) {
            let _ = self.ensure_proxy().await;
            proxy_full = self.proxy_full_info().await;
        }
        let up_cfg_opt = self.effective_upstream_proxy_config_checked(&state)?;
        let upstream_proxy = up_cfg_opt.as_ref().and_then(|c| c.to_proxy_url());
        let up_tls_insecure = up_cfg_opt.as_ref().is_some_and(|c| c.tls_insecure);
        let output = match &state.policy.sandbox {
            SandboxMode::LocalWorkspace => {
                LocalWorkspaceSandbox::new(self.store.workspace_dir())
                    .with_upstream_tls_insecure(up_tls_insecure)
                    .run(
                        &cmd_spec,
                        proxy_full.as_ref().map(|(u, _, _)| u.as_str()),
                        upstream_proxy.as_deref(),
                    )
                    .await?
            }
            SandboxMode::Docker {
                image,
                network_enabled,
            } => {
                let targets: Vec<TargetSpec> = state.targets.values().cloned().collect();
                let p_port = proxy_full.as_ref().map(|(_, port, _)| *port);
                let p_tok = proxy_full.as_ref().and_then(|(_, _, tok)| tok.as_deref());
                DockerSandbox::new(
                    &state.case_id,
                    self.store.workspace_dir(),
                    image,
                    *network_enabled,
                )
                .with_upstream_tls_insecure(up_tls_insecure)
                .run(
                    &exec_id,
                    &cmd_spec,
                    &targets,
                    p_port,
                    p_tok,
                    upstream_proxy.as_deref(),
                )
                .await?
            }
        };

        let stdout_text = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr_text = String::from_utf8_lossy(&output.stderr).into_owned();
        let envelope = serde_json::json!({
            "command": req.command,
            "args": req.args,
            "cwd": req.cwd,
            "exit_code": output.exit_code,
            "timed_out": output.timed_out,
            "duration_ms": output.duration_ms,
            "stdout": stdout_text,
            "stderr": stderr_text,
        });
        let art_bytes = serde_json::to_vec_pretty(&envelope)?;
        let receipts_harvested = match (receipts_path.as_deref(), req.intent_id.as_deref()) {
            (Some(path), Some(intent_id)) => self.harvest_script_receipts(
                actor,
                actor_id,
                &state,
                intent_id,
                path,
                receipts_before,
            ),
            _ => 0,
        };
        let meta = self.store.store_artifact(
            ActorRole::Runtime,
            "runtime-broker",
            "application/vnd.holmes.shell+json",
            format!("shell: {}", req.command),
            &art_bytes,
        )?;

        let status = if output.timed_out || output.exit_code != Some(0) {
            ExecutionStatus::Failed
        } else {
            ExecutionStatus::Succeeded
        };
        let updated = self.record_execution_attributed(ExecutionRecord {
            id: exec_id.clone(),
            actor,
            actor_id: actor_id.to_string(),
            tool: "shell_exec".into(),
            target: req.target,
            args_preview,
            status,
            exit_code: output.exit_code,
            artifact_hashes: [meta.hash.clone()].into(),
            started_at_ms,
            finished_at_ms: Some(now_ms()),
            intent_id: req.intent_id,
            error: output.timed_out.then(|| "command timed out".to_string()),
            endpoint: None,
            intel_usage: None,
            denial_kind: None,
            attempt_id: None,
            capability_receipts: Vec::new(),
        })?;

        let _ = self.events.send(RuntimeEvent::ExecutionFinished {
            case_id: updated.case_id.clone(),
            execution_id: exec_id.clone(),
            status,
            exit_code: output.exit_code,
            artifact_hashes: vec![meta.hash.clone()],
            duration_ms: output.duration_ms,
        });
        let _ = self.events.send(RuntimeEvent::CaseUpdated {
            case_id: updated.case_id.clone(),
            revision: updated.revision,
        });

        Ok(ShellExecResponse {
            execution_id: exec_id,
            exit_code: output.exit_code,
            timed_out: output.timed_out,
            stdout_preview: stdout_text.chars().take(8000).collect(),
            stderr_preview: stderr_text.chars().take(4000).collect(),
            artifact_hash: meta.hash,
            duration_ms: output.duration_ms,
            receipts_harvested,
        })
    }

    /// Fold the receipt lines a script execution appended into the endpoint ledger.
    ///
    /// A receipt is the script's own claim about what it sent, so it is stored as
    /// evidence under its own media type, marked `on_wire = false`, and never counts
    /// as proof of anything. Out-of-scope hosts and malformed lines are dropped.
    fn harvest_script_receipts(
        &self,
        actor: ActorRole,
        actor_id: &str,
        state: &CaseState,
        intent_id: &str,
        path: &Path,
        from_offset: u64,
    ) -> usize {
        let observations_and_lines = {
            let Ok(meta) = fs::metadata(path) else {
                return 0;
            };
            if meta.len() <= from_offset || meta.len() - from_offset > MAX_SCRIPT_RECEIPT_BYTES {
                return 0;
            }
            let Ok(mut file) = fs::File::open(path) else {
                return 0;
            };
            if file.seek(SeekFrom::Start(from_offset)).is_err() {
                return 0;
            }
            let mut buf = Vec::new();
            if file.read_to_end(&mut buf).is_err() {
                return 0;
            }
            let text = String::from_utf8_lossy(&buf);
            let mut kept = Vec::new();
            for line in text.lines().take(MAX_SCRIPT_RECEIPTS_PER_EXEC) {
                let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
                    continue;
                };
                let (Some(method), Some(url), Some(status)) = (
                    value.get("method").and_then(|v| v.as_str()),
                    value.get("url").and_then(|v| v.as_str()),
                    value.get("status").and_then(|v| v.as_u64()),
                ) else {
                    continue;
                };
                let Ok(parsed) = Url::parse(url.trim()) else {
                    continue;
                };
                let Some(host) = parsed.host_str() else {
                    continue;
                };
                if !matches!(parsed.scheme(), "http" | "https")
                    || !state.is_network_in_scope(host, parsed.port_or_known_default())
                    || state.policy.denied_by(host, parsed.path()).is_some()
                    || state.policy.held_by(host, parsed.path()).is_some()
                    || value
                        .get("blocked_by_runtime")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false)
                    || status > 599
                {
                    continue;
                }
                let role = value
                    .get("role")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|r| !r.is_empty())
                    .unwrap_or("none");
                let norm_origin = holmes_kernel::normalize_web_origin_url(parsed.as_str())
                    .unwrap_or_else(|| parsed.origin().ascii_serialization());
                let proto_spec = state.origin_protocol_extractors.get(&norm_origin);
                let eff_attempt = self.resolve_effective_attempt_id(Some(intent_id));
                let observation = EndpointObservation {
                    method: method.trim().to_ascii_uppercase(),
                    origin: parsed.origin().ascii_serialization(),
                    path: parsed.path().to_string(),
                    path_template: endpoint_path_template(parsed.path()),
                    operation: EndpointObservation::extract_operation_with_spec(
                        method,
                        parsed.as_str(),
                        None,
                        None,
                        proto_spec,
                    ),
                    role: role.chars().take(64).collect(),
                    vector: endpoint_vector(parsed.path(), parsed.query().unwrap_or(""), None),
                    status: Some(status as u16),
                    signal: EndpointSignal::classify(Some(status as u16), false, false),
                    content_type: value
                        .get("content_type")
                        .and_then(|v| v.as_str())
                        .map(|ct| ct.chars().take(128).collect()),
                    body_len: value.get("body_len").and_then(|v| v.as_u64()).unwrap_or(0),
                    actor,
                    execution_id: None,
                    artifact_hash: None,
                    intent_id: Some(intent_id.to_string()),
                    on_wire: false,
                    observed_at_ms: now_ms(),
                    req_header_names: BTreeSet::new(),
                    req_body_keys: BTreeSet::new(),
                    response_envelope_deny_hint: false,
                    envelope_verdict: None,
                    business_code: None,
                    attempt_id: eff_attempt,
                    explicit_ban_signature: false,
                };
                if observation.validate().is_err() {
                    continue;
                }
                kept.push((observation, line.to_string()));
            }
            kept
        };
        if observations_and_lines.is_empty() {
            return 0;
        }
        let receipt_bytes = observations_and_lines
            .iter()
            .map(|(_, line)| format!("{line}\n"))
            .collect::<String>()
            .into_bytes();
        let Ok(meta) = self.store.store_artifact(
            actor,
            actor_id,
            SCRIPT_RECEIPT_MEDIA_TYPE,
            format!("script-receipts:{intent_id}"),
            &receipt_bytes,
        ) else {
            return 0;
        };
        let harvested = observations_and_lines.len();
        let observations: Vec<EndpointObservation> = observations_and_lines
            .into_iter()
            .map(|(mut observation, _)| {
                observation.artifact_hash = Some(meta.hash.clone());
                observation
            })
            .collect();
        let _ = self.store.append_latest(
            actor,
            actor_id,
            Event::EndpointsObserved {
                observations,
                source: "script".into(),
            },
        );
        harvested
    }

    // -----------------------------------------------------------------------
    // 4. Gen-4 Tool Crystallization
    // -----------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub fn crystallize_tool(
        &self,
        actor: ActorRole,
        actor_id: &str,
        id: impl Into<String>,
        name: impl Into<String>,
        description: impl Into<String>,
        target: Option<String>,
        rel_entrypoint: &str,
        script_bytes: &[u8],
        usage: impl Into<String>,
    ) -> Result<CrystallizedTool> {
        self.crystallize_tool_with_intent(
            actor,
            actor_id,
            id,
            name,
            description,
            target,
            rel_entrypoint,
            script_bytes,
            usage,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn crystallize_tool_with_intent(
        &self,
        actor: ActorRole,
        actor_id: &str,
        id: impl Into<String>,
        name: impl Into<String>,
        description: impl Into<String>,
        target: Option<String>,
        rel_entrypoint: &str,
        script_bytes: &[u8],
        usage: impl Into<String>,
        source_intent_id: Option<String>,
    ) -> Result<CrystallizedTool> {
        let tool_name = name.into();
        // #90: a newly crystallized script runs through `exec_shell`, so it faces the same gate.
        let gate_state = self.store.read_arc()?;
        if let Some(reason) = self.web_intel_exec_gate_reason_for(
            &gate_state,
            actor,
            actor_id,
            source_intent_id.as_deref(),
        ) {
            let _ = self.record_execution_attributed(ExecutionRecord {
                id: format!("exec-{}", &Uuid::new_v4().simple().to_string()[..12]),
                actor,
                actor_id: actor_id.to_string(),
                tool: "crystallize_tool".into(),
                target: target.clone(),
                args_preview: tool_name.chars().take(400).collect(),
                status: ExecutionStatus::Denied,
                exit_code: None,
                artifact_hashes: BTreeSet::new(),
                started_at_ms: now_ms(),
                finished_at_ms: Some(now_ms()),
                intent_id: source_intent_id,
                error: Some(reason.clone()),
                endpoint: None,
                intel_usage: None,
                denial_kind: Some(DenialKind::RiskGateDenied),
                attempt_id: None,
                capability_receipts: Vec::new(),
            });
            return Err(RuntimeError::Denied(reason));
        }
        let sandbox = LocalWorkspaceSandbox::new(self.store.workspace_dir());
        sandbox.prepare()?;
        let ws_root = sandbox.workspace_dir();
        let tools_dir = crate::sandbox::ensure_real_dir_within_workspace(ws_root, "tools")?;
        let _ =
            crate::sandbox::resolve_jailed_path_within(ws_root, &tools_dir, rel_entrypoint, false)?;
        let jailed_rel = format!("tools/{}", rel_entrypoint.trim_start_matches('/'));
        let _dest =
            crate::sandbox::write_jailed_file_at(ws_root, &jailed_rel, script_bytes, 0o700, true)?;
        let meta = self.store.store_artifact(
            actor,
            actor_id,
            "text/plain",
            format!("tool:{rel_entrypoint}"),
            script_bytes,
        )?;
        let tool_id = id.into();
        let existing_tool = gate_state.crystallized_tools.get(&tool_id);
        let tool = CrystallizedTool {
            id: tool_id,
            name: tool_name,
            description: description.into(),
            target,
            entrypoint: rel_entrypoint.to_string(),
            content_hash: meta.hash,
            usage: usage.into(),
            created_by: actor_id.to_string(),
            created_at_ms: now_ms(),
            verified: false,
            source_intent_id: source_intent_id
                .or_else(|| existing_tool.and_then(|t| t.source_intent_id.clone())),
            usage_count: existing_tool.map(|t| t.usage_count).unwrap_or(0),
        };
        let state = self
            .store
            .register_crystallized_tool(actor, actor_id, tool.clone())?;
        let _ = self.events.send(RuntimeEvent::ToolCrystallized {
            case_id: state.case_id.clone(),
            tool: tool.clone(),
        });
        let _ = self.events.send(RuntimeEvent::CaseUpdated {
            case_id: state.case_id.clone(),
            revision: state.revision,
        });
        Ok(tool)
    }

    /// Execute a registered `CrystallizedTool` from `workspace/tools/<entrypoint>` inside the
    /// Case sandbox, capturing stdout/stderr as immutable BLAKE3 artifacts without flooding
    /// the Case ledger with hundreds of individual HTTP requests.
    #[allow(clippy::too_many_arguments)]
    pub async fn run_crystallized_tool(
        &self,
        actor: ActorRole,
        actor_id: &str,
        tool_id: &str,
        extra_args: Vec<String>,
        stdin: Option<String>,
        timeout_secs: u64,
        action_class: RiskActionClass,
    ) -> Result<ShellExecResponse> {
        self.run_crystallized_tool_with_intent(
            actor,
            actor_id,
            tool_id,
            extra_args,
            stdin,
            timeout_secs,
            action_class,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn run_crystallized_tool_with_intent(
        &self,
        actor: ActorRole,
        actor_id: &str,
        tool_id: &str,
        extra_args: Vec<String>,
        stdin: Option<String>,
        timeout_secs: u64,
        action_class: RiskActionClass,
        intent_id: Option<String>,
    ) -> Result<ShellExecResponse> {
        let state = self.store.read_arc()?;
        let tool = state
            .crystallized_tools
            .get(tool_id)
            .ok_or_else(|| {
                RuntimeError::Denied(format!(
                    "unknown crystallized_tool '{tool_id}' — register it via crystallize_tool first"
                ))
            })?
            .clone();
        let entry_rel = format!("tools/{}", tool.entrypoint.trim_start_matches('/'));
        let lower = tool.entrypoint.to_ascii_lowercase();
        let (command, mut args) = if lower.ends_with(".py") {
            ("python3".to_string(), vec![entry_rel])
        } else if lower.ends_with(".sh") {
            ("bash".to_string(), vec![entry_rel])
        } else if lower.ends_with(".js") || lower.ends_with(".mjs") {
            ("node".to_string(), vec![entry_rel])
        } else {
            (format!("./{entry_rel}"), Vec::new())
        };
        args.extend(extra_args);
        self.exec_shell(
            actor,
            actor_id,
            ShellExecRequest {
                command,
                args,
                cwd: None,
                env: BTreeMap::new(),
                stdin,
                timeout_secs: timeout_secs.clamp(5, 300),
                action_class,
                target: tool.target,
                intent_id,
                session_slot: None,
            },
        )
        .await
    }

    /// Execute an Operator-audited read-only global operator (`#83` Layer 1):
    /// - Rejects any caller-supplied `stdin` parameter (`Denied`).
    /// - Respects `web_intel_exec_gate_reason_for`.
    /// - Reads `operators/scripts/<id>.{py|sh}` ONCE into memory via `O_NOFOLLOW`, verifies
    ///   `blake3::hash(&bytes) == spec.blake3_hash` (`Denied` on even 1-byte tamper before spawning!),
    ///   and feeds `CommandSpec.stdin = Some(bytes)` to `python3 - <args>` or `bash -s -- <args>`
    ///   inside `LocalWorkspace` or `Docker` (`docker run -i`) under `spec.enforced_action_class`.
    #[allow(clippy::too_many_arguments)]
    pub async fn run_global_operator(
        &self,
        actor: ActorRole,
        actor_id: &str,
        operator_id: &str,
        extra_args: Vec<String>,
        caller_stdin: Option<String>,
        timeout_secs: u64,
        target: Option<String>,
        intent_id: Option<String>,
    ) -> Result<ShellExecResponse> {
        let state = self.ensure_runnable(actor)?;
        let exec_id = format!("exec-{}", &Uuid::new_v4().simple().to_string()[..12]);
        let args_preview = format!("global_operator:{operator_id} {}", extra_args.join(" "))
            .trim()
            .chars()
            .take(400)
            .collect::<String>();

        if caller_stdin.is_some() {
            let reason = "`run_global_operator` forbids caller-supplied `stdin`; stdin is strictly reserved for BLAKE3-verified operator script delivery".to_string();
            let _ = self.record_execution_attributed(ExecutionRecord {
                id: exec_id,
                actor,
                actor_id: actor_id.to_string(),
                tool: "run_global_operator".into(),
                target,
                args_preview,
                status: ExecutionStatus::Denied,
                exit_code: None,
                artifact_hashes: BTreeSet::new(),
                started_at_ms: now_ms(),
                finished_at_ms: Some(now_ms()),
                intent_id,
                error: Some(reason.clone()),
                endpoint: None,
                intel_usage: None,
                denial_kind: Some(DenialKind::RiskGateDenied),
                attempt_id: None,
                capability_receipts: Vec::new(),
            });
            return Err(RuntimeError::Denied(reason));
        }

        if let Some(reason) =
            self.web_intel_exec_gate_reason_for(&state, actor, actor_id, intent_id.as_deref())
        {
            let _ = self.record_execution_attributed(ExecutionRecord {
                id: exec_id,
                actor,
                actor_id: actor_id.to_string(),
                tool: "run_global_operator".into(),
                target,
                args_preview,
                status: ExecutionStatus::Denied,
                exit_code: None,
                artifact_hashes: BTreeSet::new(),
                started_at_ms: now_ms(),
                finished_at_ms: Some(now_ms()),
                intent_id,
                error: Some(reason.clone()),
                endpoint: None,
                intel_usage: None,
                denial_kind: Some(DenialKind::RiskGateDenied),
                attempt_id: None,
                capability_receipts: Vec::new(),
            });
            return Err(RuntimeError::Denied(reason));
        }

        let Some(evo_store) = self.evolution_store() else {
            let reason = "platform evolution store is not configured".to_string();
            return Err(RuntimeError::Denied(reason));
        };

        let (spec, verified_script_bytes) =
            match evo_store.read_verified_operator_script(operator_id) {
                Ok(pair) => pair,
                Err(err) => {
                    let reason = err.to_string();
                    let _ = self.record_execution_attributed(ExecutionRecord {
                        id: exec_id,
                        actor,
                        actor_id: actor_id.to_string(),
                        tool: "run_global_operator".into(),
                        target,
                        args_preview,
                        status: ExecutionStatus::Denied,
                        exit_code: None,
                        artifact_hashes: BTreeSet::new(),
                        started_at_ms: now_ms(),
                        finished_at_ms: Some(now_ms()),
                        intent_id,
                        error: Some(reason.clone()),
                        endpoint: None,
                        intel_usage: None,
                        denial_kind: Some(DenialKind::RiskGateDenied),
                        attempt_id: None,
                        capability_receipts: Vec::new(),
                    });
                    return Err(RuntimeError::Denied(reason));
                }
            };

        let gate_result = if let Some(rule) = state.policy.deny_rule_mentioned_in(&args_preview) {
            Err((operator_ban_error(rule), DenialKind::HardDenyRule))
        } else if let Some(hold) = state.policy.pending_hold_mentioned_in(&args_preview) {
            Err((pending_chat_hold_error(hold), DenialKind::PendingChatHold))
        } else {
            self.enforce_risk_gate(
                &state,
                &exec_id,
                actor,
                actor_id,
                intent_id.as_deref(),
                spec.enforced_action_class,
                target.clone(),
                &args_preview,
                &args_preview,
                false,
            )
            .await
            .map_err(|e| {
                let kind = if spec.enforced_action_class == RiskActionClass::OutOfScopeEgress {
                    DenialKind::OutOfScope
                } else {
                    DenialKind::RiskGateDenied
                };
                (e, kind)
            })
        };
        if let Err((err, denial_kind)) = gate_result {
            let _ = self.record_execution_attributed(ExecutionRecord {
                id: exec_id,
                actor,
                actor_id: actor_id.to_string(),
                tool: "run_global_operator".into(),
                target,
                args_preview,
                status: ExecutionStatus::Denied,
                exit_code: None,
                artifact_hashes: BTreeSet::new(),
                started_at_ms: now_ms(),
                finished_at_ms: Some(now_ms()),
                intent_id,
                error: Some(err.to_string()),
                endpoint: None,
                intel_usage: None,
                denial_kind: Some(denial_kind),
                attempt_id: None,
                capability_receipts: Vec::new(),
            });
            return Err(err);
        }

        let state = match self.ensure_runnable_typed(actor).and_then(|fresh| {
            if let Some(rule) = fresh.policy.deny_rule_mentioned_in(&args_preview) {
                Err((operator_ban_error(rule), DenialKind::HardDenyRule))
            } else if let Some(hold) = fresh.policy.pending_hold_mentioned_in(&args_preview) {
                Err((pending_chat_hold_error(hold), DenialKind::PendingChatHold))
            } else if let Some(reason) =
                self.web_intel_exec_gate_reason_for(&fresh, actor, actor_id, intent_id.as_deref())
            {
                Err((RuntimeError::Denied(reason), DenialKind::RiskGateDenied))
            } else {
                Ok(fresh)
            }
        }) {
            Ok(fresh) => fresh,
            Err((err, denial_kind)) => {
                let _ = self.record_execution_attributed(ExecutionRecord {
                    id: exec_id,
                    actor,
                    actor_id: actor_id.to_string(),
                    tool: "run_global_operator".into(),
                    target,
                    args_preview,
                    status: ExecutionStatus::Denied,
                    exit_code: None,
                    artifact_hashes: BTreeSet::new(),
                    started_at_ms: now_ms(),
                    finished_at_ms: Some(now_ms()),
                    intent_id,
                    error: Some(err.to_string()),
                    endpoint: None,
                    intel_usage: None,
                    denial_kind: Some(denial_kind),
                    attempt_id: None,
                    capability_receipts: Vec::new(),
                });
                return Err(err);
            }
        };

        let _ = self.ensure_vault_synced();
        let started_at_ms = now_ms();
        let _ = self.events.send(RuntimeEvent::ExecutionStarted {
            case_id: state.case_id.clone(),
            execution_id: exec_id.clone(),
            actor_id: actor_id.to_string(),
            tool: "run_global_operator".into(),
            target: target.clone(),
            args_preview: args_preview.clone(),
        });

        let (exec_cmd, mut exec_args) = match spec.language {
            holmes_kernel::GlobalOperatorLanguage::Python => {
                ("python3".to_string(), vec!["-".to_string()])
            }
            holmes_kernel::GlobalOperatorLanguage::Bash => {
                ("bash".to_string(), vec!["-s".to_string(), "--".to_string()])
            }
        };
        exec_args.extend(extra_args.clone());

        let mut cmd_spec = CommandSpec {
            command: exec_cmd,
            args: exec_args,
            cwd: None,
            env: BTreeMap::new(),
            stdin: Some(verified_script_bytes),
            timeout_secs: timeout_secs.clamp(5, 300),
        };
        let receipts_rel = intent_id
            .as_deref()
            .filter(|id| !id.is_empty() && id.len() <= 128)
            .map(intent_receipts_rel_path);
        let receipts_path = receipts_rel
            .as_deref()
            .map(|rel| self.store.workspace_dir().join(rel));
        if let Some(rel) = &receipts_rel {
            let env_receipts_path = match &state.policy.sandbox {
                SandboxMode::LocalWorkspace => self
                    .store
                    .workspace_dir()
                    .join(rel)
                    .to_string_lossy()
                    .into_owned(),
                SandboxMode::Docker { .. } => format!("/workspace/{rel}"),
            };
            cmd_spec
                .env
                .entry(SCRIPT_RECEIPTS_ENV.to_string())
                .or_insert(env_receipts_path);
        }
        let receipts_before = receipts_path
            .as_deref()
            .and_then(|path| fs::metadata(path).ok())
            .map(|meta| meta.len())
            .unwrap_or(0);

        let proxy_full = self.proxy_full_info().await;
        let up_cfg_opt = self.effective_upstream_proxy_config_checked(&state)?;
        let upstream_proxy = up_cfg_opt.as_ref().and_then(|c| c.to_proxy_url());
        let up_tls_insecure = up_cfg_opt.as_ref().is_some_and(|c| c.tls_insecure);
        let output = match &state.policy.sandbox {
            SandboxMode::LocalWorkspace => {
                LocalWorkspaceSandbox::new(self.store.workspace_dir())
                    .with_upstream_tls_insecure(up_tls_insecure)
                    .run(
                        &cmd_spec,
                        proxy_full.as_ref().map(|(u, _, _)| u.as_str()),
                        upstream_proxy.as_deref(),
                    )
                    .await?
            }
            SandboxMode::Docker {
                image,
                network_enabled,
            } => {
                let targets: Vec<TargetSpec> = state.targets.values().cloned().collect();
                let p_port = proxy_full.as_ref().map(|(_, port, _)| *port);
                let p_tok = proxy_full.as_ref().and_then(|(_, _, tok)| tok.as_deref());
                DockerSandbox::new(
                    &state.case_id,
                    self.store.workspace_dir(),
                    image,
                    *network_enabled,
                )
                .with_upstream_tls_insecure(up_tls_insecure)
                .run(
                    &exec_id,
                    &cmd_spec,
                    &targets,
                    p_port,
                    p_tok,
                    upstream_proxy.as_deref(),
                )
                .await?
            }
        };

        let stdout_text = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr_text = String::from_utf8_lossy(&output.stderr).into_owned();
        let envelope = serde_json::json!({
            "global_operator": spec.id,
            "blake3_hash": spec.blake3_hash,
            "args": extra_args,
            "exit_code": output.exit_code,
            "timed_out": output.timed_out,
            "duration_ms": output.duration_ms,
            "stdout": stdout_text,
            "stderr": stderr_text,
        });
        let art_bytes = serde_json::to_vec_pretty(&envelope)?;
        let receipts_harvested = match (receipts_path.as_deref(), intent_id.as_deref()) {
            (Some(path), Some(iid)) => {
                self.harvest_script_receipts(actor, actor_id, &state, iid, path, receipts_before)
            }
            _ => 0,
        };
        let meta = self.store.store_artifact(
            ActorRole::Runtime,
            "runtime-broker",
            "application/vnd.holmes.shell+json",
            format!("global_operator: {}", spec.id),
            &art_bytes,
        )?;
        let status = if output.timed_out || output.exit_code != Some(0) {
            ExecutionStatus::Failed
        } else {
            ExecutionStatus::Succeeded
        };
        let updated = self.record_execution_attributed(ExecutionRecord {
            id: exec_id.clone(),
            actor,
            actor_id: actor_id.to_string(),
            tool: "run_global_operator".into(),
            target,
            args_preview,
            status,
            exit_code: output.exit_code,
            artifact_hashes: [meta.hash.clone()].into(),
            started_at_ms,
            finished_at_ms: Some(now_ms()),
            intent_id,
            error: output.timed_out.then(|| "command timed out".to_string()),
            endpoint: None,
            intel_usage: None,
            denial_kind: None,
            attempt_id: None,
            capability_receipts: Vec::new(),
        })?;
        let _ = self.events.send(RuntimeEvent::ExecutionFinished {
            case_id: updated.case_id.clone(),
            execution_id: exec_id.clone(),
            status,
            exit_code: output.exit_code,
            artifact_hashes: vec![meta.hash.clone()],
            duration_ms: output.duration_ms,
        });
        let _ = self.events.send(RuntimeEvent::CaseUpdated {
            case_id: updated.case_id.clone(),
            revision: updated.revision,
        });
        Ok(ShellExecResponse {
            execution_id: exec_id,
            exit_code: output.exit_code,
            timed_out: output.timed_out,
            stdout_preview: stdout_text.chars().take(8_000).collect(),
            stderr_preview: stderr_text.chars().take(4_000).collect(),
            artifact_hash: meta.hash,
            duration_ms: output.duration_ms,
            receipts_harvested,
        })
    }
}

/// Workspace-relative receipt file an intent's scripts append to.
fn intent_receipts_rel_path(intent_id: &str) -> String {
    let safe_id: String = intent_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '-'
            }
        })
        .take(64)
        .collect();
    format!("intents/{safe_id}/.holmes_http_receipts.jsonl")
}
