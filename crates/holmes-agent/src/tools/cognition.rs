//! Intent scheduling, verdict settlement, risk/dead-end memory, and Attack Graph state mutations.

use super::browser_auth::is_native_browser_tool;
use super::policy_intel::{hard_ban_reason_in_text, violates_operator_ban_directives};
use super::{
    CANONICAL_RISK_AREAS, ToolContext, ToolExecutionOutput, ToolExecutor, clip_utf8_bytes, now_ms,
    opt_str, opt_str_set, opt_str_vec, opt_ver_ref, req_str, resolve_artifact_hashes,
    resolve_single_artifact_hash, sanitize_slug_id,
};
use holmes_kernel::{
    ActorRole, AnomalyLead, AnomalyLeadKind, AssetConfidence, AssetPromotionStatus, BlockedEdge,
    CaseState, CognitionNote, CognitiveBasis, DeadEnd, DiscoveredAsset, EndpointCoverageNode,
    EndpointSignal, Event, FindingStatus, Gap, GapStatus, Goal, GoalStatus, Hypothesis,
    HypothesisStatus, ImplementationAssumption, Intent, IntentAffinity, IntentKind, IntentStatus,
    Invariant, NoteKind, OpaqueBlockerKind, Primitive, ProductModel, ProductModelEntry,
    RequirementSource, RiskCoverageEntry, RiskCoverageOutcome, SurfaceProfile, TargetSpec,
    VersionedObjectRef, endpoint_path_template,
};
use holmes_runtime::RuntimeEvent;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::sync::atomic::Ordering;
use uuid::Uuid;

pub const MAX_SWARM_LEAD_DIRECT_PROBES: usize = 4;
pub const MAX_MANUAL_LEADS_PER_MODULE_MAP: usize = 3;

/// Platform Anti-CAPTCHA Hard Gate (`v4.1`): returns `true` when an intent, anomaly lead,
/// crystallized tool, or shell command attempts OCR, image processing, or automated solving
/// of CAPTCHA / Turnstile / reCAPTCHA / hCaptcha / slider challenges.
///
/// Passive observational notes that explicitly skip or pivot away from CAPTCHAs (e.g.
/// `"login has captcha, skipping"` or `"bypass captcha via alternative distributed login endpoint"`)
/// return `false` unless accompanied by actual OCR/image-solver libraries or code.
pub fn is_prohibited_captcha_solver_text(text: &str) -> bool {
    let lc = text.to_ascii_lowercase();
    let mentions_challenge = [
        "captcha",
        "验证码",
        "图形验证",
        "图片验证",
        "滑块验证",
        "点选验证",
        "turnstile",
        "recaptcha",
        "hcaptcha",
        "geetest",
        "极验",
        "altcha",
        "cf_chl",
    ]
    .iter()
    .any(|kw| lc.contains(kw));
    if !mentions_challenge {
        return false;
    }

    let has_hard_solver_code = [
        "ddddocr",
        "pytesseract",
        "tesseract",
        "easyocr",
        "paddleocr",
        "from pil",
        "import pil",
        "pillow",
        "image.open(",
        "imageops",
        "imagefilter",
        "import cv2",
        "cv2.",
        "opencv",
        "2captcha",
        "anticaptcha",
        "capsolver",
        "yescaptcha",
    ]
    .iter()
    .any(|kw| lc.contains(kw));
    if has_hard_solver_code {
        return true;
    }

    let is_avoidance_note = [
        "skipping",
        "skip captcha",
        "avoid captcha",
        "do not solve",
        "never solve",
        "without solving",
        "alternative distributed login",
        "alternative login",
        "captcha-free",
        "跳过验证码",
        "跳过图形验证",
        "不破解验证码",
        "禁止破解",
        "免验证码",
    ]
    .iter()
    .any(|kw| lc.contains(kw));
    if is_avoidance_note {
        return false;
    }

    let has_word_token = |needle: &str| -> bool {
        lc.split(|c: char| !c.is_ascii_alphanumeric())
            .any(|tok| tok == needle)
    };
    has_word_token("ocr")
        || has_word_token("pil")
        || has_word_token("solver")
        || has_word_token("bitmap")
        || has_word_token("glyph")
        || [
            "captcha_ocr",
            "captcha-ocr",
            "captcha_solver",
            "captcha-solver",
            "solve captcha",
            "solve_captcha",
            "crack captcha",
            "break captcha",
            "decode captcha",
            "recognize captcha",
            "parse captcha",
            "template matching",
            "识别验证码",
            "验证码识别",
            "破解验证码",
            "验证码破解",
            "识别图形验证",
            "破解图形验证",
            "滑块破解",
            "计算滑块缺口",
        ]
        .iter()
        .any(|kw| lc.contains(kw))
}

fn url_looks_like_canary_404_probe(url: &str) -> bool {
    let lc = url.to_ascii_lowercase();
    [
        "canary",
        "nonexistent",
        "non-existent",
        "notfound",
        "not-found",
        "404",
        "__holmes_",
        "probe_405",
        "probe-405",
    ]
    .iter()
    .any(|kw| lc.contains(kw))
}

fn infer_opaque_blocker_from_state(
    state: &CaseState,
    hashes: &BTreeSet<String>,
    blocker_hint: Option<&str>,
) -> OpaqueBlockerKind {
    if let Some(raw) = blocker_hint.map(str::trim).filter(|s| !s.is_empty()) {
        let norm = normalize_opaque_blocker_spelling(raw);
        if let Ok(parsed) = serde_json::from_value::<OpaqueBlockerKind>(Value::String(norm)) {
            return parsed;
        }
        let lc = raw.to_ascii_lowercase();
        if lc.contains("csrf") || lc.contains("sign") {
            return OpaqueBlockerKind::CsrfOrSignature;
        }
        if lc.contains("401") || lc.contains("auth") || lc.contains("token") {
            return OpaqueBlockerKind::Auth401Expired;
        }
        if lc.contains("302") || lc.contains("redirect") || lc.contains("login") {
            return OpaqueBlockerKind::Redirect3xxLogin;
        }
        if lc.contains("waf") || lc.contains("429") || lc.contains("rate") {
            return OpaqueBlockerKind::WafOrRateLimit;
        }
        if lc.contains("encrypt") || lc.contains("cipher") {
            return OpaqueBlockerKind::EncryptedPayload;
        }
    }
    for h in hashes {
        if let Some(obs) = state.resolve_observation_by_artifact(h) {
            if obs.signal == EndpointSignal::WafBlock || obs.status == Some(429) {
                return OpaqueBlockerKind::WafOrRateLimit;
            }
            if obs.signal == EndpointSignal::Soft404 || state.is_obs_origin_fault(&obs) {
                return OpaqueBlockerKind::Soft404OrFault;
            }
            if obs.status == Some(401) {
                return OpaqueBlockerKind::Auth401Expired;
            }
            if obs.status.is_some_and(|s| (300..400).contains(&s)) {
                return OpaqueBlockerKind::Redirect3xxLogin;
            }
        }
    }
    OpaqueBlockerKind::MissingOwnerControl
}

fn blocker_looks_like_capability_tag(raw: &str) -> bool {
    let lc = raw.trim().to_ascii_lowercase();
    if lc.is_empty() {
        return false;
    }
    let norm = normalize_opaque_blocker_spelling(&lc);
    if serde_json::from_value::<OpaqueBlockerKind>(Value::String(norm)).is_ok() {
        return false;
    }
    [
        "auth_session",
        "session",
        "credential",
        "cookie",
        "token",
        "signer",
        "request_signer",
        "ssrf",
        "vpn",
        "proxy",
        "contract",
        "fixture",
        "admin",
        "mfa",
        "otp",
    ]
    .iter()
    .any(|kw| lc.contains(kw))
        || lc
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ':'))
}

impl ToolExecutor {
    /// Record a `BlockedEdge` and `Gap(required_capability="auth_session")` whenever the Platform
    /// Anti-CAPTCHA Hard Gate intercepts a CAPTCHA/Turnstile OCR or solver attempt.
    pub(super) fn reject_prohibited_captcha_solver(
        &self,
        ctx: &ToolContext,
        surface_hint: Option<&str>,
        context_label: &str,
    ) -> String {
        let store = self.broker.store();
        let cur_state = store.read_arc().unwrap_or_default();
        let fallback_intent_target = ctx
            .active_intent_id
            .as_deref()
            .and_then(|iid| cur_state.intents.get(iid))
            .and_then(|i| i.target.clone());
        let surface_key = surface_hint
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or(fallback_intent_target)
            .or_else(|| cur_state.targets.keys().next().cloned())
            .unwrap_or_else(|| "auth_captcha_gate".to_string());
        let reason = clip_utf8_bytes(
            &format!(
                "CAPTCHA/bot-challenge gate encountered ({context_label}); automated OCR/solver blocked by platform policy."
            ),
            500,
        );
        let _ = store.upsert_blocked_edge(
            ctx.actor,
            &ctx.actor_id,
            BlockedEdge {
                surface_key: clip_utf8_bytes(&surface_key, 512),
                required_capability: "auth_session".into(),
                reason: reason.clone(),
                credential_epoch: cur_state.credential_epoch,
                waived: false,
            },
        );
        let gap_slug: String = sanitize_slug_id(&surface_key, "auth")
            .chars()
            .take(36)
            .collect();
        let _ = store.upsert_gap(
            ctx.actor,
            &ctx.actor_id,
            Gap {
                id: format!("gap-captcha-{gap_slug}"),
                target: clip_utf8_bytes(&surface_key, 250),
                target_invariant_id: None,
                description: reason,
                required_capability: "auth_session".into(),
                status: GapStatus::Open,
                bridged_by_primitive_ids: BTreeSet::new(),
                updated_at_revision: 0,
            },
        );
        "Platform Anti-CAPTCHA Hard Gate: CAPTCHA/Turnstile/bot-challenge OCR and solver tasks or scripts are strictly prohibited. Recorded BlockedEdge and Gap (`required_capability=\"auth_session\"`); pivot to captcha-free APIs/endpoints or request Operator credential injection via `auth_profiles.json`.".to_string()
    }

    /// Enforce Settlement Phase tool allowlist at execution time even if the model attempts
    /// to call a disabled probing tool from memory.
    pub async fn execute_settlement_only(
        &self,
        ctx: &ToolContext,
        name: &str,
        args: Value,
    ) -> ToolExecutionOutput {
        if !matches!(
            name,
            "propose_finding"
                | "record_primitive"
                | "invalidate_primitive"
                | "discover_asset"
                | "record_dead_end"
                | "calibrate_origin_baseline"
                | "record_risk_coverage"
                | "record_anomaly_lead"
                | "upsert_hypothesis"
                | "record_cognition_note"
                | "search_traffic"
                | "fs_write"
                | "fs_read"
                | "fs_list"
                | "fs_search"
                | "complete_intent"
        ) || (name == "fs_write" && args.get("run_now_args").is_some())
        {
            return ToolExecutionOutput {
                content: "{\"error\":\"Probing and execution tools are disabled during Mandatory Settlement Phase. Look up hashes via `search_traffic`/`fs_list`/`fs_search` if needed, persist findings via `propose_finding`, leads via `record_anomaly_lead`, capabilities via `record_primitive`, and takeaways via `fs_write(path=\\\"RECON_STATE.md\\\", mode=\\\"append\\\")`, then call `complete_intent`.\"}"
                    .into(),
                is_error: true,
                proposed_finding_id: None,
            };
        }
        let mut settle_ctx = ctx.clone();
        settle_ctx.in_settlement_phase = true;
        self.execute(&settle_ctx, name, args).await
    }

    /// Enforce Swarm Supervisor hard tool boundary at execution time even if the model attempts
    /// to invoke an execution tool from memory when `enable_swarm == true`.
    ///
    /// Permits `<= 4` bounded read-only direct network probes (`web_surface_probe`, `dns_lookup`,
    /// and read-only `http_request`), plus local `search_traffic` and guarded `fs_read`, while
    /// blocking `shell_exec`, `http_batch`, `browser_*`, `fs_write`, and `crystallize_tool`.
    pub async fn execute_swarm_supervisor_only(
        &self,
        ctx: &ToolContext,
        name: &str,
        args: Value,
    ) -> ToolExecutionOutput {
        if matches!(
            name,
            "http_batch"
                | "auth_diff_probe"
                | "browser_render"
                | "oob_probe"
                | "shell_exec"
                | "fs_write"
                | "fs_list"
                | "fs_search"
                | "crystallize_tool"
                | "run_crystallized_tool"
                | "run_global_operator"
                | "nominate_global_operator"
        ) || is_native_browser_tool(name)
            || name.starts_with("mcp__")
        {
            return ToolExecutionOutput {
                content: "{\"error\":\"Direct bulk/shell/browser/write tools are physically disabled on Lead in Swarm Supervisor mode (`enable_swarm=true`). Use bounded read-only `http_request`/`web_surface_probe`/`dns_lookup` (`<= 4` probes/turn) or delegate to the parallel Worker pool via `upsert_intent` (auto-boosted to P0 priority >= 400)!\"}"
                    .into(),
                is_error: true,
                proposed_finding_id: None,
            };
        }
        if name == "http_request" {
            let method = args
                .get("method")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("GET")
                .to_ascii_uppercase();
            let url = args.get("url").and_then(Value::as_str).unwrap_or("");
            let has_nonempty_body = match args.get("body") {
                None | Some(Value::Null) => false,
                Some(Value::String(s)) => !s.trim().is_empty(),
                _ => true,
            };
            let allowed_readonly = matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS")
                || (method == "POST" && !has_nonempty_body && url_looks_like_canary_404_probe(url));
            if !allowed_readonly {
                return ToolExecutionOutput {
                    content: "{\"error\":\"Mutating `http_request` methods (`POST`/`PUT`/`PATCH`/`DELETE`) are disabled on Lead in Swarm Supervisor mode (except empty-body canary/404 `POST` probes for `405` falsification). Delegate mutating tests to Swarm Workers via `upsert_intent`!\"}"
                        .into(),
                    is_error: true,
                    proposed_finding_id: None,
                };
            }
        }
        if matches!(name, "http_request" | "web_surface_probe" | "dns_lookup") {
            let used = ctx.swarm_probe_count.fetch_add(1, Ordering::SeqCst);
            if used >= MAX_SWARM_LEAD_DIRECT_PROBES {
                ctx.swarm_probe_count
                    .store(MAX_SWARM_LEAD_DIRECT_PROBES, Ordering::SeqCst);
                return ToolExecutionOutput {
                    content: "{\"error\":\"Swarm Supervisor `Lead` direct probe cap reached (`4/4` read-only network probes used in this wakeup). Delegate further endpoint testing to the parallel Worker pool via `upsert_intent` and reply to the Operator!\"}"
                        .into(),
                    is_error: true,
                    proposed_finding_id: None,
                };
            }
        }
        if name == "fs_read"
            && let Some(p) = args.get("path").and_then(Value::as_str)
        {
            let lc = holmes_runtime::normalize_workspace_rel_path(p).to_ascii_lowercase();
            if lc.ends_with(".js")
                || lc.ends_with(".map")
                || lc.ends_with(".wasm")
                || (lc.ends_with(".json") && !lc.ends_with("auth_profiles.json"))
            {
                return ToolExecutionOutput {
                    content: "{\"error\":\"Supervisor `Lead` must NOT perform local `.js`/`.json` file archaeology. Delegate bundle/export inspection to a Swarm Worker via `upsert_intent`!\"}"
                        .into(),
                    is_error: true,
                    proposed_finding_id: None,
                };
            }
        }
        self.execute(ctx, name, args).await
    }

    pub(super) async fn execute_cognition_tool(
        &self,
        ctx: &ToolContext,
        tool_name: &str,
        args: Value,
    ) -> std::result::Result<(Value, Option<String>), String> {
        let store = self.broker.store();
        match tool_name {
            "record_anomaly_lead" => {
                let raw_surface = opt_str(&args, "surface_key")
                    .or_else(|| opt_str(&args, "target"))
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        "missing string argument 'surface_key' (or 'target')".to_string()
                    })?;
                let summary = req_str(&args, "summary")?;
                if is_prohibited_captcha_solver_text(&format!("{raw_surface} {summary}")) {
                    return Err(self.reject_prohibited_captcha_solver(
                        ctx,
                        Some(&raw_surface),
                        "record_anomaly_lead",
                    ));
                }
                let cur_state = store.read_arc().map_err(|e| e.to_string())?;
                let active_iid = opt_str(&args, "intent_id")
                    .or_else(|| ctx.active_intent_id.clone())
                    .filter(|s| !s.trim().is_empty());
                let intent_lead_prefix = active_iid.as_deref().map(|iid| {
                    let slug: String = sanitize_slug_id(iid, "int").chars().take(48).collect();
                    format!("lead-{slug}-")
                });
                if let Some(ref iid) = active_iid
                    && let Some(active_intent) = cur_state.intents.get(iid)
                    && active_intent.kind == IntentKind::ModuleMap
                    && let Some(ref pfx) = intent_lead_prefix
                {
                    let existing_count = cur_state
                        .anomaly_leads
                        .values()
                        .filter(|l| l.id.starts_with(pfx.as_str()))
                        .count();
                    if existing_count >= MAX_MANUAL_LEADS_PER_MODULE_MAP {
                        return Err(format!(
                            "Stage-1 ModuleMap intent '{iid}' has already registered the maximum of {MAX_MANUAL_LEADS_PER_MODULE_MAP} manual anomaly leads. Consolidate remaining clues or settle via `complete_intent(disposition=\"lead_escalated\")`."
                        ));
                    }
                }
                let kind: AnomalyLeadKind = match args.get("kind").cloned() {
                    Some(v) if !v.is_null() => serde_json::from_value(v).map_err(|e| {
                        format!(
                            "invalid `kind` ({e}); allowed: error_oracle_fast_verify, cross_role_business_leak, auth_5xx_vs_anon_4xx, state_transition_anomaly, capability_unlock, hypothesis_driven, cross_module_dataflow"
                        )
                    })?,
                    _ => AnomalyLeadKind::HypothesisDriven,
                };
                let suggested_profile: SurfaceProfile = match args.get("suggested_profile").cloned()
                {
                    Some(v) if !v.is_null() => serde_json::from_value(v).map_err(|e| {
                        format!(
                            "invalid `suggested_profile` ({e}); allowed: http_core, browser_dom, script_crypto"
                        )
                    })?,
                    _ => SurfaceProfile::HttpCore,
                };
                let mut raw_hashes = opt_str_set(&args, "evidence_hashes");
                raw_hashes.extend(opt_str_set(&args, "artifact_hashes"));
                let mut evidence_artifact_hashes: BTreeSet<String> =
                    resolve_artifact_hashes(&cur_state, raw_hashes)
                        .into_iter()
                        .filter(|h| h.len() == 64 && cur_state.artifacts.contains_key(h))
                        .take(holmes_kernel::MAX_ARTIFACT_REFS)
                        .collect();
                let footprint = active_iid
                    .as_deref()
                    .and_then(|iid| self.broker.extract_session_wire_footprint(iid).ok())
                    .unwrap_or_default();
                if evidence_artifact_hashes.is_empty() {
                    for h in &footprint.wire_artifact_hashes {
                        if h.len() == 64 && cur_state.artifacts.contains_key(h) {
                            evidence_artifact_hashes.insert(h.clone());
                            if evidence_artifact_hashes.len() >= 4 {
                                break;
                            }
                        }
                    }
                }
                let setup_chain: Vec<String> = footprint
                    .setup_chain
                    .into_iter()
                    .filter(|s| !s.trim().is_empty() && s.len() <= 128)
                    .take(holmes_kernel::MAX_ARTIFACT_REFS)
                    .collect();
                let active_role = footprint
                    .active_role
                    .filter(|r| !r.trim().is_empty() && r.len() <= 64);
                let response_skeleton_hash = evidence_artifact_hashes
                    .iter()
                    .find_map(|h| {
                        cur_state.resolve_observation_by_artifact(h).map(|obs| {
                            clip_utf8_bytes(
                                &format!(
                                    "{}:{}:{}",
                                    obs.status.unwrap_or(0),
                                    obs.body_len / 64,
                                    obs.method
                                ),
                                128,
                            )
                        })
                    })
                    .unwrap_or_default();
                let root_cause_prefix = opt_str(&args, "root_cause_prefix")
                    .map(|s| clip_utf8_bytes(s.trim(), 256))
                    .unwrap_or_default();
                let lead_id = if let Some(ref pfx) = intent_lead_prefix {
                    format!("{pfx}{}", &Uuid::new_v4().simple().to_string()[..8])
                } else {
                    opt_str(&args, "id")
                        .map(|raw| sanitize_slug_id(&raw, "lead"))
                        .unwrap_or_else(|| {
                            format!("lead-{}", &Uuid::new_v4().simple().to_string()[..10])
                        })
                };
                let surface_key = clip_utf8_bytes(&raw_surface, 512);
                let lead = AnomalyLead {
                    id: lead_id.clone(),
                    kind,
                    surface_key: surface_key.clone(),
                    summary: clip_utf8_bytes(&summary, holmes_kernel::MAX_TEXT_BYTES),
                    setup_chain: setup_chain.clone(),
                    active_role: active_role.clone(),
                    evidence_artifact_hashes,
                    response_skeleton_hash,
                    root_cause_prefix,
                    suggested_profile,
                    resolved: false,
                    recorded_at_revision: 0,
                };
                let state = store
                    .record_anomaly_lead(ctx.actor, &ctx.actor_id, lead)
                    .map_err(|e| e.to_string())?;
                Ok((
                    json!({
                        "lead_id": lead_id,
                        "surface_key": surface_key,
                        "kind": kind,
                        "suggested_profile": suggested_profile,
                        "setup_chain": setup_chain,
                        "active_role": active_role,
                        "revision": state.revision,
                    }),
                    None,
                ))
            }

            "record_risk_coverage" => {
                let raw_surface_key = req_str(&args, "surface_key")?.trim().to_string();
                let raw_area = req_str(&args, "risk_area")?;
                let risk_area = normalize_risk_area(&raw_area)?;
                let outcome: RiskCoverageOutcome = serde_json::from_value(
                    args.get("outcome")
                        .cloned()
                        .ok_or("record_risk_coverage requires `outcome`")?,
                )
                .map_err(|e| {
                    format!(
                        "invalid `outcome` ({e}); allowed: no_issue_observed, ruled_out, not_applicable, needs_follow_up, reported"
                    )
                })?;
                let reason = clip_utf8_bytes(&opt_str(&args, "reason").unwrap_or_default(), 500);
                let cur_state = store.read_arc().map_err(|e| e.to_string())?;
                let raw_hashes = opt_str_set(&args, "artifact_hashes");
                let resolved_hashes: BTreeSet<String> =
                    resolve_artifact_hashes(&cur_state, raw_hashes)
                        .into_iter()
                        .filter(|h| cur_state.artifacts.contains_key(h))
                        .collect();
                let surface_key = resolve_or_canonicalize_risk_surface_key(
                    &cur_state,
                    &raw_surface_key,
                    &resolved_hashes,
                )?;
                let finding_id = opt_str(&args, "finding_id").filter(|s| !s.trim().is_empty());
                let owner_control_artifact_hash = opt_str(&args, "owner_control_artifact_hash")
                    .map(|raw| resolve_single_artifact_hash(&cur_state, &raw))
                    .filter(|s| !s.is_empty());
                let readback_artifact_hash = opt_str(&args, "readback_artifact_hash")
                    .map(|raw| resolve_single_artifact_hash(&cur_state, &raw))
                    .filter(|s| !s.is_empty());
                let inferred_guard_mechanism = opt_str(&args, "inferred_guard_mechanism")
                    .map(|s| clip_utf8_bytes(s.trim(), 256))
                    .filter(|s| !s.is_empty());
                let entry = RiskCoverageEntry {
                    surface_key: surface_key.clone(),
                    risk_area: risk_area.clone(),
                    outcome,
                    reason,
                    artifact_hashes: resolved_hashes,
                    finding_id,
                    owner_control_artifact_hash,
                    readback_artifact_hash,
                    inferred_guard_mechanism,
                    recorded_by: ctx.actor_id.clone(),
                    updated_at_revision: 0,
                };
                if self.ablation.falsification_gate
                    && matches!(
                        outcome,
                        RiskCoverageOutcome::NoIssueObserved | RiskCoverageOutcome::RuledOut
                    )
                {
                    cur_state
                        .validate_risk_coverage_wire_evidence(&entry)
                        .map_err(|e| e.to_string())?;
                }
                let canonical_key = entry.canonical_key();
                let state = store
                    .record_risk_coverage(ctx.actor, &ctx.actor_id, entry.clone())
                    .map_err(|e| e.to_string())?;
                let _ = self.broker.events().send(RuntimeEvent::CaseUpdated {
                    case_id: state.case_id.clone(),
                    revision: state.revision,
                });
                Ok((
                    json!({
                        "revision": state.revision,
                        "key": canonical_key,
                        "surface_key": surface_key,
                        "risk_area": risk_area,
                        "outcome": outcome,
                    }),
                    None,
                ))
            }

            "upsert_product_model" => {
                let cur_state = store.read_arc().unwrap_or_default();
                let raw_entries = args
                    .get("entries")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let mut normalized_entries = Vec::with_capacity(raw_entries.len());
                for (idx, item) in raw_entries.into_iter().enumerate() {
                    if let Ok(mut parsed) =
                        serde_json::from_value::<ProductModelEntry>(item.clone())
                    {
                        parsed.artifact_hashes =
                            resolve_artifact_hashes(&cur_state, parsed.artifact_hashes);
                        normalized_entries.push(parsed);
                        continue;
                    }
                    // Tolerantly accept common LLM field aliases (type/entry_type -> kind,
                    // description/name -> statement, default basis -> observed) so valid modeling
                    // calls succeed on the first attempt.
                    let Some(obj) = item.as_object() else {
                        return Err(format!("invalid entries[{idx}]: expected object"));
                    };
                    let mut patched = obj.clone();
                    if !patched.contains_key("id") {
                        patched.insert("id".into(), json!(format!("entry-{}", idx + 1)));
                    }
                    if !patched.contains_key("kind") {
                        let fallback_kind = patched
                            .get("type")
                            .or_else(|| patched.get("entry_type"))
                            .and_then(Value::as_str)
                            .unwrap_or("unknown")
                            .to_ascii_lowercase();
                        patched.insert("kind".into(), json!(fallback_kind));
                    }
                    if !patched.contains_key("statement") {
                        let fallback_stmt = patched
                            .get("description")
                            .or_else(|| patched.get("summary"))
                            .or_else(|| patched.get("name"))
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        patched.insert("statement".into(), json!(fallback_stmt));
                    }
                    if !patched.contains_key("basis") {
                        patched.insert("basis".into(), json!("observed"));
                    }
                    let mut parsed: ProductModelEntry =
                        serde_json::from_value(Value::Object(patched)).map_err(|e| {
                            format!(
                                "invalid entries[{idx}]: {e} (required: id, kind in [entity|operation|state_transition|authority_source|trust_boundary|unknown], statement, basis in [observed|inferred|unknown])"
                            )
                        })?;
                    parsed.artifact_hashes =
                        resolve_artifact_hashes(&cur_state, parsed.artifact_hashes);
                    normalized_entries.push(parsed);
                }
                let pm_id = req_str(&args, "id")?;
                let next_ver = store
                    .read_arc()
                    .ok()
                    .and_then(|s| s.product_models.get(&pm_id).map(|c| c.current_version + 1))
                    .unwrap_or_else(|| args.get("version").and_then(Value::as_u64).unwrap_or(1));
                let model = ProductModel {
                    id: pm_id,
                    target: req_str(&args, "target")?,
                    version: next_ver,
                    entries: normalized_entries,
                    updated_at_revision: 0,
                };
                let state = store
                    .upsert_product_model(ctx.actor, &ctx.actor_id, model)
                    .map_err(|e| e.to_string())?;
                Ok((
                    json!({ "revision": state.revision, "version": next_ver, "stale_references": state.stale_references() }),
                    None,
                ))
            }

            "upsert_invariant" => {
                let cur_state = store.read_arc().unwrap_or_default();
                let inv_id = req_str(&args, "id")?;
                let pm_id = req_str(&args, "product_model_id")?;
                let (next_ver, pm_ver) = {
                    let iv = cur_state
                        .invariants
                        .get(&inv_id)
                        .map(|c| c.current_version + 1)
                        .unwrap_or_else(|| {
                            args.get("version").and_then(Value::as_u64).unwrap_or(1)
                        });
                    let pv = args
                        .get("product_model_version")
                        .and_then(Value::as_u64)
                        .or_else(|| {
                            cur_state
                                .product_models
                                .get(&pm_id)
                                .map(|c| c.current_version)
                        })
                        .unwrap_or(1);
                    (iv, pv)
                };
                let inv = Invariant {
                    id: inv_id,
                    target: req_str(&args, "target")?,
                    version: next_ver,
                    product_model_ref: VersionedObjectRef {
                        object_id: pm_id,
                        version: pm_ver,
                    },
                    subjects: opt_str_vec(&args, "subjects"),
                    statement: req_str(&args, "statement")?,
                    conditions: opt_str_vec(&args, "conditions"),
                    requirement_source: RequirementSource::InferredExpectation,
                    artifact_hashes: resolve_artifact_hashes(
                        &cur_state,
                        opt_str_set(&args, "artifact_hashes"),
                    ),
                    updated_at_revision: 0,
                };
                let state = store
                    .upsert_invariant(ctx.actor, &ctx.actor_id, inv)
                    .map_err(|e| e.to_string())?;
                Ok((
                    json!({ "revision": state.revision, "version": next_ver }),
                    None,
                ))
            }

            "upsert_assumption" => {
                let cur_state = store.read_arc().unwrap_or_default();
                let basis = args
                    .get("basis")
                    .cloned()
                    .and_then(|v| serde_json::from_value::<CognitiveBasis>(v).ok())
                    .unwrap_or(CognitiveBasis::Inferred);
                let asm_id = req_str(&args, "id")?;
                let inv_id = req_str(&args, "invariant_id")?;
                let (next_ver, inv_ver) = {
                    let av = cur_state
                        .assumptions
                        .get(&asm_id)
                        .map(|c| c.current_version + 1)
                        .unwrap_or_else(|| {
                            args.get("version").and_then(Value::as_u64).unwrap_or(1)
                        });
                    let iv = args
                        .get("invariant_version")
                        .and_then(Value::as_u64)
                        .or_else(|| cur_state.invariants.get(&inv_id).map(|c| c.current_version))
                        .unwrap_or(1);
                    (av, iv)
                };
                let asm = ImplementationAssumption {
                    id: asm_id,
                    target: req_str(&args, "target")?,
                    version: next_ver,
                    invariant_ref: VersionedObjectRef {
                        object_id: inv_id,
                        version: inv_ver,
                    },
                    statement: req_str(&args, "statement")?,
                    basis,
                    artifact_hashes: resolve_artifact_hashes(
                        &cur_state,
                        opt_str_set(&args, "artifact_hashes"),
                    ),
                    updated_at_revision: 0,
                };
                let state = store
                    .upsert_assumption(ctx.actor, &ctx.actor_id, asm)
                    .map_err(|e| e.to_string())?;
                Ok((
                    json!({ "revision": state.revision, "version": next_ver }),
                    None,
                ))
            }

            "upsert_hypothesis" => {
                let cur_state = store.read_arc().unwrap_or_default();
                let status = args
                    .get("status")
                    .cloned()
                    .and_then(|v| serde_json::from_value::<HypothesisStatus>(v).ok())
                    .unwrap_or(HypothesisStatus::Active);
                let hyp = Hypothesis {
                    id: req_str(&args, "id")?,
                    target: req_str(&args, "target")?,
                    title: req_str(&args, "title")?,
                    mechanism: req_str(&args, "mechanism")?,
                    conditions: opt_str_vec(&args, "conditions"),
                    status,
                    competing_hypothesis_ids: opt_str_set(&args, "competing_hypothesis_ids"),
                    expected_observations: opt_str_vec(&args, "expected_observations"),
                    falsification_conditions: opt_str_vec(&args, "falsification_conditions"),
                    product_model_ref: opt_ver_ref(
                        &args,
                        "product_model_id",
                        "product_model_version",
                    ),
                    invariant_ref: opt_ver_ref(&args, "invariant_id", "invariant_version"),
                    assumption_ref: opt_ver_ref(&args, "assumption_id", "assumption_version"),
                    supporting_artifacts: resolve_artifact_hashes(
                        &cur_state,
                        opt_str_set(&args, "supporting_artifacts"),
                    ),
                    contrary_artifacts: resolve_artifact_hashes(
                        &cur_state,
                        opt_str_set(&args, "contrary_artifacts"),
                    ),
                    updated_at_revision: 0,
                };
                let state = store
                    .upsert_hypothesis(ctx.actor, &ctx.actor_id, hyp)
                    .map_err(|e| e.to_string())?;
                Ok((json!({ "revision": state.revision }), None))
            }

            "upsert_goal" => {
                let goal_id = req_str(&args, "id")?;
                let existing = store
                    .read_arc()
                    .ok()
                    .and_then(|s| s.goals.get(&goal_id).cloned());
                let status = args
                    .get("status")
                    .cloned()
                    .and_then(|v| serde_json::from_value::<GoalStatus>(v).ok())
                    .or_else(|| existing.as_ref().map(|g| g.status))
                    .unwrap_or(GoalStatus::Open);
                let title = match opt_str(&args, "title").filter(|s| !s.trim().is_empty()) {
                    Some(t) => t,
                    None => existing.as_ref().map(|g| g.title.clone()).ok_or_else(|| {
                        "missing string argument 'title' for new goal".to_string()
                    })?,
                };
                let goal = Goal {
                    id: goal_id,
                    parent_id: opt_str(&args, "parent_id")
                        .or_else(|| existing.as_ref().and_then(|g| g.parent_id.clone())),
                    title,
                    target: opt_str(&args, "target")
                        .or_else(|| existing.as_ref().and_then(|g| g.target.clone())),
                    status,
                    assigned_to: opt_str(&args, "assigned_to")
                        .or_else(|| existing.as_ref().and_then(|g| g.assigned_to.clone())),
                    priority: args
                        .get("priority")
                        .and_then(Value::as_i64)
                        .map(|p| p as i32)
                        .or_else(|| existing.as_ref().map(|g| g.priority))
                        .unwrap_or(0),
                    created_by_role: existing
                        .as_ref()
                        .and_then(|g| g.created_by_role)
                        .or(Some(ctx.actor)),
                    updated_at_revision: 0,
                };
                let state = store
                    .upsert_goal(ctx.actor, &ctx.actor_id, goal)
                    .map_err(|e| e.to_string())?;
                let _ = self.broker.events().send(RuntimeEvent::CaseUpdated {
                    case_id: state.case_id.clone(),
                    revision: state.revision,
                });
                Ok((json!({ "revision": state.revision }), None))
            }

            "discover_asset" => {
                let source_target_key = req_str(&args, "source_target_key")?;
                let value = req_str(&args, "value")?.trim().to_string();
                let kind_hint = opt_str(&args, "kind").map(|s| s.to_ascii_lowercase());
                let exclude_hosts: Vec<String> = args
                    .get("exclude_hosts")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect()
                    })
                    .unwrap_or_default();
                let target = parse_discovered_target(&value, kind_hint.as_deref(), exclude_hosts)?;
                let confidence = args
                    .get("confidence")
                    .cloned()
                    .and_then(|v| serde_json::from_value::<AssetConfidence>(v).ok())
                    .unwrap_or(AssetConfidence::Medium);
                let source = req_str(&args, "source")?;
                let attribution_evidence = req_str(&args, "attribution_evidence")?;
                let cur_state = store.read_arc().unwrap_or_default();
                let artifact_hashes =
                    resolve_artifact_hashes(&cur_state, opt_str_set(&args, "artifact_hashes"));
                let asset_id = opt_str(&args, "id").unwrap_or_else(|| {
                    format!("asset-{}", &Uuid::new_v4().simple().to_string()[..10])
                });
                let asset = DiscoveredAsset {
                    id: asset_id.clone(),
                    source_target_key,
                    target: target.clone(),
                    confidence,
                    attribution_evidence,
                    source: source.clone(),
                    artifact_hashes,
                    status: AssetPromotionStatus::Pending,
                    discovered_by: ctx.actor_id.clone(),
                    discovered_at_revision: 0,
                    decision_reason: None,
                };
                let state = store
                    .record_discovered_asset(ctx.actor, &ctx.actor_id, asset)
                    .map_err(|e| e.to_string())?;
                let _ = self.broker.events().send(RuntimeEvent::CaseUpdated {
                    case_id: state.case_id.clone(),
                    revision: state.revision,
                });
                let stored = state.discovered_assets.get(&asset_id);
                let status = stored
                    .map(|a| a.status)
                    .unwrap_or(AssetPromotionStatus::Pending);
                let decision_reason = stored.and_then(|a| a.decision_reason.clone());
                let target_key = target.canonical_key();

                // Automatically spawn an Explore intent for newly promoted network assets so Swarm
                // workers immediately enumerate endpoints & business logic on discovered SRC domains!
                if status == AssetPromotionStatus::Promoted {
                    let already_queued = state.intents.values().any(|i| {
                        i.target.as_deref() == Some(target_key.as_str())
                            && matches!(i.status, IntentStatus::Open | IntentStatus::Claimed)
                    });
                    if !already_queued {
                        let _ = store.upsert_intent(
                            ActorRole::Runtime,
                            "osint-promoter",
                            Intent {
                                id: format!(
                                    "int-osint-{}",
                                    &Uuid::new_v4().simple().to_string()[..8]
                                ),
                                title: format!("Full-spectrum security audit of {target_key}"),
                                description: format!(
                                    "Asset `{target_key}` was promoted via OSINT (`{source}`). Conduct a full-spectrum audit across ALL severity tiers (config/info/SourceMap leaks, hardcoded JS secrets/ciphers, auth/enumeration/session flaws, CORS/open-redirect, injection/XSS/SSRF, and access-control/business logic); immediately submit EVERY confirmed defect via `propose_finding` and append takeaways to `RECON_STATE.md`."
                                ),
                                kind: IntentKind::Explore,
                                affinity: IntentAffinity::Stateless,
                                target: Some(target_key.clone()),
                                priority: 70,
                                status: IntentStatus::Open,
                                source_primitive_ids: BTreeSet::new(),
                                fills_gap_ids: BTreeSet::new(),
                                hypothesis_id: None,
                                claimed_by: None,
                                lease_expires_at_ms: None,
                                merged_into: None,
                                prune_reason: None,
                                updated_at_revision: 0,
                                ..Intent::default()
                            },
                        );
                    }
                }

                Ok((
                    json!({
                        "asset_id": asset_id,
                        "target_key": target_key,
                        "status": status,
                        "promoted_to_scope": status == AssetPromotionStatus::Promoted,
                        "decision_reason": decision_reason,
                        "revision": state.revision,
                    }),
                    None,
                ))
            }

            "upsert_intent" => {
                if ctx.actor == ActorRole::Worker {
                    return Err(
                        "Single-Planner Authority: Workers cannot spawn or mutate Intents via `upsert_intent`. Finish your current Intent and append `[LEAD-FOR-PLANNER] <1-line clue>` to `RECON_STATE.md` (`mode=\"append\"`) so Strategist/Lead schedules follow-up work!"
                            .into(),
                    );
                }
                let explicit_status = args
                    .get("status")
                    .cloned()
                    .and_then(|v| serde_json::from_value::<IntentStatus>(v).ok());
                let intent_id = req_str(&args, "id")?;
                let cur_state_opt = store.read_arc().ok();
                let existing = cur_state_opt
                    .as_ref()
                    .and_then(|s| s.intents.get(&intent_id).cloned());
                let raw_desc_opt = opt_str(&args, "description").filter(|s| !s.trim().is_empty());
                let title = opt_str(&args, "title")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .or_else(|| existing.as_ref().map(|e| e.title.clone()))
                    .unwrap_or_else(|| {
                        synthesize_intent_title(&intent_id, raw_desc_opt.as_deref())
                    });
                let description = raw_desc_opt
                    .or_else(|| existing.as_ref().map(|e| e.description.clone()))
                    .unwrap_or_else(|| title.clone());
                let kind = args
                    .get("kind")
                    .cloned()
                    .and_then(|v| serde_json::from_value::<IntentKind>(v).ok())
                    .or_else(|| existing.as_ref().map(|e| e.kind))
                    .unwrap_or(IntentKind::Explore);
                let mut status = explicit_status
                    .or_else(|| existing.as_ref().map(|e| e.status))
                    .unwrap_or(IntentStatus::Open);
                let merged_into = opt_str(&args, "merged_into")
                    .or_else(|| existing.as_ref().and_then(|e| e.merged_into.clone()));
                let prune_reason = opt_str(&args, "prune_reason")
                    .or_else(|| existing.as_ref().and_then(|e| e.prune_reason.clone()));
                let domain_cell = opt_str(&args, "domain_cell")
                    .map(|s| clip_utf8_bytes(s.trim(), 128))
                    .filter(|s| !s.is_empty())
                    .or_else(|| existing.as_ref().and_then(|e| e.domain_cell.clone()));
                let risk_area = match opt_str(&args, "risk_area").filter(|s| !s.trim().is_empty()) {
                    Some(raw_ra) => Some(normalize_risk_area(&raw_ra)?),
                    None => existing.as_ref().and_then(|e| e.risk_area.clone()),
                };
                if self.ablation.falsification_gate {
                    if ctx.actor != ActorRole::Runtime
                        && (matches!(
                            explicit_status,
                            Some(IntentStatus::Completed | IntentStatus::Exhausted)
                        ) || (existing.is_none()
                            && matches!(status, IntentStatus::Completed | IntentStatus::Exhausted)))
                    {
                        return Err(
                            "falsification_gate forbids setting terminal status completed/exhausted via upsert_intent; execute probes and call complete_intent with a structured verdict"
                                .into(),
                        );
                    }
                    if status == IntentStatus::Merged {
                        let valid_merge = merged_into.as_deref().is_some_and(|mid| {
                            mid != intent_id
                                && cur_state_opt
                                    .as_ref()
                                    .and_then(|st| st.intents.get(mid))
                                    .is_some_and(|t| {
                                        matches!(
                                            t.status,
                                            IntentStatus::Open | IntentStatus::Claimed
                                        )
                                    })
                        });
                        if !valid_merge {
                            return Err(
                                "falsification_gate requires status='merged' to set `merged_into` referencing an existing Open or Claimed intent"
                                    .into(),
                            );
                        }
                    }
                    if status == IntentStatus::Pruned {
                        if prune_reason
                            .as_deref()
                            .is_none_or(|pr| pr.trim().is_empty())
                        {
                            return Err(
                                "falsification_gate requires a non-empty `prune_reason` when setting status='pruned'"
                                    .into(),
                            );
                        }
                        match ctx.actor {
                            ActorRole::Operator | ActorRole::Lead | ActorRole::Runtime => {}
                            ActorRole::Strategist => {
                                let Some(ref ex) = existing else {
                                    return Err(
                                        "Strategist cannot create a brand-new intent directly in status='pruned'"
                                            .into(),
                                    );
                                };
                                if ex.status != IntentStatus::Open {
                                    return Err(format!(
                                        "Strategist may only prune `Open` intents (intent '{}' has status {:?})",
                                        ex.id, ex.status
                                    ));
                                }
                                if ex.attempt_count > 0 {
                                    return Err(format!(
                                        "Strategist may only prune unattempted intents (`attempt_count == 0`); intent '{}' has attempt_count={}",
                                        ex.id, ex.attempt_count
                                    ));
                                }
                                if ex.id.starts_with("int-seed-") {
                                    return Err(format!(
                                        "Strategist cannot prune seed intent '{}'",
                                        ex.id
                                    ));
                                }
                                if cur_state_opt
                                    .as_ref()
                                    .is_some_and(|st| st.is_p0_command_or_verified_goal(ex))
                                {
                                    return Err(format!(
                                        "Strategist cannot prune Operator/Lead P0 intent '{}'",
                                        ex.id
                                    ));
                                }
                            }
                            _ => {
                                return Err(
                                    "falsification_gate allows status='pruned' only for Operator, Lead, Runtime, or Strategist (on unattempted non-seed non-P0 Open intents)"
                                        .into(),
                                );
                            }
                        }
                    }
                }
                let affinity = existing
                    .as_ref()
                    .map(|e| e.affinity.clone())
                    .unwrap_or(IntentAffinity::Stateless);
                let resolved_target = opt_str(&args, "target")
                    .or_else(|| existing.as_ref().and_then(|e| e.target.clone()));
                let resolved_source_primitive_ids = if args.get("source_primitive_ids").is_some() {
                    opt_str_set(&args, "source_primitive_ids")
                } else {
                    existing
                        .as_ref()
                        .map(|e| e.source_primitive_ids.clone())
                        .unwrap_or_default()
                };

                let text_mutated = existing.is_none()
                    || args.get("title").is_some()
                    || args.get("description").is_some();
                let explicit_delta = opt_str(&args, "delta")
                    .map(|d| d.trim().to_ascii_lowercase())
                    .filter(|d| !d.is_empty());
                let explicit_delta_reason = opt_str(&args, "delta_reason")
                    .map(|d| d.trim().to_string())
                    .filter(|d| !d.is_empty());
                if status == IntentStatus::Open {
                    if text_mutated
                        && is_prohibited_captcha_solver_text(&format!("{title} {description}"))
                    {
                        return Err(self.reject_prohibited_captcha_solver(
                            ctx,
                            resolved_target.as_deref(),
                            "upsert_intent",
                        ));
                    }
                    if ctx.actor == ActorRole::Strategist
                        && text_mutated
                        && let Some(reason) =
                            detect_census_or_retest_churn_intent(&intent_id, &title, &description)
                    {
                        return Err(reason);
                    }
                    if ctx.actor == ActorRole::Strategist
                        && existing.is_none()
                        && let Some(ref st) = cur_state_opt
                    {
                        // 1. Backlog Starvation Drain Guard (`R4.1`): block fresh Strategist pile-on
                        //    when older unattempted business intents are starving in the queue.
                        if crate::graph::triggers::has_starved_claimable_intent(st, now_ms())
                            && resolved_source_primitive_ids.is_empty()
                            && !matches!(
                                explicit_delta.as_deref(),
                                Some("operator" | "new_primitive")
                            )
                        {
                            return Err(
                                "Backlog drain guard: claimable queue already has starved unattempted business intents; reprioritize/merge existing intents or return 0 new intents until Workers drain the backlog."
                                    .into(),
                            );
                        }
                        // 2. Same-Key Active Intent Coalescing (`R3.3` Step 2): merge duplicate queued
                        //    route-level intents sharing `(canonical_target_atoms, kind, risk_area, source_primitive_ids)`
                        //    into the existing active intent instead of enqueuing a clone.
                        if let Some(existing_active_id) = find_coalescable_active_intent(
                            st,
                            &intent_id,
                            kind,
                            resolved_target.as_deref(),
                            risk_area.as_deref(),
                            &resolved_source_primitive_ids,
                            explicit_delta.as_deref(),
                        ) {
                            let existing_prio = st
                                .intents
                                .get(&existing_active_id)
                                .map(|i| i.priority)
                                .unwrap_or(50);
                            return Ok((
                                json!({
                                    "revision": st.revision,
                                    "deduplicated": true,
                                    "merged_into_existing_intent_id": existing_active_id,
                                    "effective_priority": existing_prio,
                                }),
                                None,
                            ));
                        }
                        // 3. Evidenced Closed-Surface Guard (`R3.3` Step 3): reject re-testing route
                        //    cells that already have evidenced negative/reported risk conclusions when
                        //    neither kernel state nor `delta` supplies a post-closure change reason.
                        if (self.ablation.risk_coverage_ledger || self.ablation.falsification_gate)
                            && let Some(closed_err) = check_closed_surface_intent_guard(
                                st,
                                kind,
                                resolved_target.as_deref(),
                                risk_area.as_deref(),
                                &title,
                                &resolved_source_primitive_ids,
                                explicit_delta.as_deref(),
                                explicit_delta_reason.as_deref(),
                            )
                        {
                            return Err(closed_err);
                        }
                    }
                    if let Some(ref st) = cur_state_opt
                        && let Some(dup_reason) = detect_semantic_duplicate_intent(
                            st,
                            ctx.actor,
                            &intent_id,
                            kind,
                            resolved_target.as_deref(),
                            &title,
                            &description,
                            &resolved_source_primitive_ids,
                        )
                    {
                        return Err(dup_reason);
                    }
                    if ctx.actor != ActorRole::Operator
                        && let Some(ref st) = cur_state_opt
                        && let Some(ban_reason) =
                            violates_operator_ban_directives(st, &intent_id, &title, &description)
                                .or_else(|| {
                                    hard_ban_reason_in_text(
                                        st,
                                        &format!(
                                            "{intent_id} {title} {}",
                                            resolved_target.clone().unwrap_or_default()
                                        ),
                                    )
                                })
                    {
                        return Err(ban_reason);
                    }
                }

                // Zero-Touch Seed Guard (`#91` Item 5): non-Operator actors cannot prune an untouched
                // initial seed or root `Explore` intent before any on-wire execution or same-target
                // DeadEnd evidence exists (unless explicitly covered by an Operator hard ban, or
                // Strategist pruning its own redundant unattempted non-seed non-P0 Open intent).
                let strategist_non_seed_prune = ctx.actor == ActorRole::Strategist
                    && existing.as_ref().is_some_and(|ex| {
                        ex.status == IntentStatus::Open
                            && ex.attempt_count == 0
                            && !ex.id.starts_with("int-seed-")
                            && !ex.id.starts_with("int-origin-baseline-")
                            && cur_state_opt
                                .as_ref()
                                .is_none_or(|st| !st.is_p0_command_or_verified_goal(ex))
                    });
                if status == IntentStatus::Pruned
                    && ctx.actor != ActorRole::Operator
                    && !strategist_non_seed_prune
                    && let Some(ref st) = cur_state_opt
                    && let Some(ref ex) = existing
                    && let Some(refuse_msg) = zero_touch_seed_prune_violation(
                        st,
                        ex,
                        &title,
                        &description,
                        resolved_target.as_deref(),
                    )
                {
                    return Err(refuse_msg);
                }

                let parent_intent_id = if self.ablation.lineage_capsule
                    || self.ablation.falsification_gate
                {
                    match opt_str(&args, "parent_intent_id") {
                        Some(parent) => {
                            if cur_state_opt
                                .as_ref()
                                .is_none_or(|st| !st.intents.contains_key(&parent))
                            {
                                return Err(format!(
                                    "parent_intent_id '{parent}' is not an intent on this Case's blackboard"
                                ));
                            }
                            Some(parent)
                        }
                        None if existing.is_none() && self.ablation.lineage_capsule => {
                            auto_link_parent(
                                cur_state_opt.as_deref(),
                                &intent_id,
                                &title,
                                &description,
                            )
                        }
                        None => existing.as_ref().and_then(|e| e.parent_intent_id.clone()),
                    }
                } else {
                    None
                };
                let seam_depth: u8 = if let Some(ref pid) = parent_intent_id
                    && let Some(parent) = cur_state_opt.as_ref().and_then(|st| st.intents.get(pid))
                {
                    parent.seam_depth.saturating_add(1)
                } else {
                    existing.as_ref().map(|e| e.seam_depth).unwrap_or(0)
                };
                if self.ablation.falsification_gate
                    && existing.is_none()
                    && status == IntentStatus::Open
                {
                    let tuning = self.effective_tuning();
                    if seam_depth > tuning.max_seam_depth {
                        return Err(format!(
                            "seam_depth exceeds max_seam_depth ({}); consolidate into a hypothesis or escalate to Operator",
                            tuning.max_seam_depth
                        ));
                    }
                    // Covered-Parent Subset Continuation Guard (`R3.3` Step 5): block Strategist
                    // continuations (`seam_depth >= 1`) when the target route already has 0 unprobed
                    // methods / single-role gaps / follow-ups and no new Primitive or delta applies.
                    if ctx.actor == ActorRole::Strategist
                        && seam_depth >= 1
                        && let Some(ref st) = cur_state_opt
                        && let Some(ref pid) = parent_intent_id
                        && let Some(parent) = st.intents.get(pid)
                        && let Some(rem) =
                            st.unclosed_surface_items_for_target(resolved_target.as_deref())
                        && rem.is_empty()
                    {
                        let parent_rev = parent.updated_at_revision;
                        let has_new_verified_prim = st.primitives.values().any(|p| {
                            !p.invalidated
                                && p.verified
                                && (p.recorded_at_revision > parent_rev
                                    || (!parent.source_primitive_ids.contains(&p.id)
                                        && resolved_source_primitive_ids.contains(&p.id)))
                        });
                        let has_allowed_continuation_delta = matches!(
                            explicit_delta.as_deref(),
                            Some(
                                "new_primitive"
                                    | "new_mechanism"
                                    | "new_role"
                                    | "state_change"
                                    | "operator"
                            )
                        );
                        if !has_new_verified_prim && !has_allowed_continuation_delta {
                            return Err(format!(
                                "Continuation blocked: parent intent '{}' surface ({:?}) already has 0 unprobed methods, single-role gaps, or open follow-ups, and no new verified Primitive or `delta` (`new_primitive | new_mechanism | new_role | state_change`) was supplied.",
                                pid, resolved_target
                            ));
                        }
                    }
                    if let Some(ref st) = cur_state_opt {
                        for surf_key in candidate_surface_keys_for_intent(
                            st,
                            resolved_target.as_deref(),
                            &title,
                        ) {
                            if st.opaque_pivot_count_for_surface(&surf_key)
                                >= tuning.max_opaque_pivots_per_surface
                            {
                                let now = holmes_kernel::unix_millis();
                                let def_id =
                                    format!("def-opaque-{}", sanitize_slug_id(&surf_key, "surf"));
                                let deferral = holmes_kernel::DeferredDirection {
                                    id: def_id,
                                    workstream: clip_utf8_bytes(
                                        &format!("Opaque surface retry cap on {surf_key}"),
                                        240,
                                    ),
                                    kind: holmes_kernel::DeferralKind::Deferred,
                                    reason: clip_utf8_bytes(
                                        &format!(
                                            "Surface '{surf_key}' reached max_opaque_pivots_per_surface ({}); external prerequisite or operator guidance needed before spawning another retry.",
                                            tuning.max_opaque_pivots_per_surface
                                        ),
                                        480,
                                    ),
                                    affected_scope: clip_utf8_bytes(&surf_key, 480),
                                    related_intent_ids: vec![intent_id.clone()],
                                    actor: ActorRole::Runtime,
                                    created_at_ms: now,
                                    updated_at_ms: now,
                                    resolved: false,
                                };
                                let _ = store.record_deferred_direction(
                                    ActorRole::Runtime,
                                    "convergence-guard",
                                    deferral,
                                );
                                return Err(format!(
                                    "surface '{surf_key}' reached max_opaque_pivots_per_surface ({}); recorded DeferredDirection instead of spawning a 3rd blind retry intent",
                                    tuning.max_opaque_pivots_per_surface
                                ));
                            }
                        }
                    }
                }
                if let Some(ref ex) = existing
                    && ex.status == IntentStatus::Claimed
                    && ex.claimed_by.as_deref() != Some(ctx.actor_id.as_str())
                    && ex.lease_expires_at_ms.unwrap_or(0) > now_ms()
                    && ctx.actor != ActorRole::Operator
                {
                    if status == IntentStatus::Open {
                        // Conservatively preserve the active Worker's `Claimed` lease when Strategist/Lead
                        // updates priority/description while still passing `status: "open"` (`#91` Item 7.4).
                        status = IntentStatus::Claimed;
                    } else if !matches!(
                        status,
                        IntentStatus::Claimed | IntentStatus::Pruned | IntentStatus::Merged
                    ) {
                        return Err(format!(
                            "intent '{intent_id}' is actively claimed by '{}' — cannot revoke active lease via `upsert_intent` (omit `status` to update priority/description in place).",
                            ex.claimed_by.as_deref().unwrap_or("worker")
                        ));
                    }
                }
                let (claimed_by, lease_expires_at_ms) = if status == IntentStatus::Claimed {
                    existing
                        .as_ref()
                        .map(|e| (e.claimed_by.clone(), e.lease_expires_at_ms))
                        .unwrap_or((None, None))
                } else {
                    (None, None)
                };
                let goal_id = opt_str(&args, "goal_id")
                    .or_else(|| existing.as_ref().and_then(|e| e.goal_id.clone()));
                let raw_prio = args
                    .get("priority")
                    .and_then(Value::as_i64)
                    .map(|n| n as i32)
                    .or_else(|| existing.as_ref().map(|e| e.priority))
                    .unwrap_or(50);
                // Operator / Lead P0 Preemption (`R3.6`): intents dispatched by `Lead` on behalf of
                // the Operator jump straight to the front of the Swarm queue (`>= 400`), and non-Operator
                // actors (`Strategist`) can NEVER demote an existing `>= 400` Lead/Operator intent!
                let existing_p0_floor = existing
                    .as_ref()
                    .filter(|e| e.priority >= 400 && ctx.actor != ActorRole::Operator)
                    .map(|e| e.priority);
                let effective_prio = if let Some(floor) = existing_p0_floor {
                    raw_prio.max(floor)
                } else if ctx.actor == ActorRole::Lead
                    && matches!(status, IntentStatus::Open | IntentStatus::Claimed)
                {
                    raw_prio.max(400)
                } else if self.ablation.tactical_priority && ctx.actor == ActorRole::Strategist {
                    let is_op_or_lead_goal = goal_id.as_deref().is_some_and(|gid| {
                        cur_state_opt
                            .as_ref()
                            .is_some_and(|st| st.is_operator_or_lead_goal(gid))
                    });
                    if is_op_or_lead_goal {
                        raw_prio
                    } else {
                        raw_prio.clamp(40, 110)
                    }
                } else {
                    raw_prio
                };
                // #100 Item 7.1: Spill > 4KB `Intent.description` losslessly to
                // `workspace/intents/<sanitized_intent_id>/brief.md` via `broker.fs_write`!
                let mut description = description;
                let mut spilled_brief_path: Option<String> = None;
                let mut spilled_brief_hash: Option<String> = None;
                if description.len() > holmes_kernel::MAX_TEXT_BYTES {
                    let intent_ws_rel = self.broker.ensure_intent_workspace(&intent_id);
                    let brief_rel = format!("{intent_ws_rel}/brief.md");
                    let meta = self
                        .broker
                        .fs_write(ctx.actor, &ctx.actor_id, &brief_rel, description.as_bytes())
                        .map_err(|e| {
                            format!(
                                "failed to spill oversized intent description to '{brief_rel}': {e}"
                            )
                        })?;
                    let suffix =
                        format!("\n\n[Full brief spilled to {brief_rel} — read via fs_read]");
                    let max_prefix = holmes_kernel::MAX_TEXT_BYTES.saturating_sub(suffix.len());
                    let mut cut = max_prefix.min(description.len());
                    while cut > 0 && !description.is_char_boundary(cut) {
                        cut -= 1;
                    }
                    description = format!("{}{suffix}", description[..cut].trim_end());
                    spilled_brief_path = Some(brief_rel);
                    spilled_brief_hash = Some(meta.hash);
                }
                let resolved_ev_hashes = if args.get("evidence_artifact_hashes").is_some() {
                    let raw_ev = opt_str_set(&args, "evidence_artifact_hashes");
                    match cur_state_opt.as_deref() {
                        Some(st) => resolve_artifact_hashes(st, raw_ev),
                        None => raw_ev,
                    }
                } else {
                    existing
                        .as_ref()
                        .map(|e| e.evidence_artifact_hashes.clone())
                        .unwrap_or_default()
                };
                let mut intent = Intent {
                    id: intent_id,
                    title,
                    description,
                    kind,
                    affinity,
                    target: resolved_target,
                    domain_cell,
                    risk_area,
                    tactical_phase: existing
                        .as_ref()
                        .map(|e| e.tactical_phase)
                        .unwrap_or_default(),
                    seam_depth,
                    fast_settlement_only: existing.as_ref().is_some_and(|e| e.fast_settlement_only),
                    goal_id,
                    priority: effective_prio,
                    status,
                    depends_on_intent_ids: if args.get("depends_on_intent_ids").is_some() {
                        opt_str_set(&args, "depends_on_intent_ids")
                    } else {
                        existing
                            .as_ref()
                            .map(|e| e.depends_on_intent_ids.clone())
                            .unwrap_or_default()
                    },
                    required_capabilities: if args.get("required_capabilities").is_some() {
                        opt_str_set(&args, "required_capabilities")
                    } else {
                        existing
                            .as_ref()
                            .map(|e| e.required_capabilities.clone())
                            .unwrap_or_default()
                    },
                    source_primitive_ids: resolved_source_primitive_ids,
                    fills_gap_ids: if args.get("fills_gap_ids").is_some() {
                        opt_str_set(&args, "fills_gap_ids")
                    } else {
                        existing
                            .as_ref()
                            .map(|e| e.fills_gap_ids.clone())
                            .unwrap_or_default()
                    },
                    hypothesis_id: opt_str(&args, "hypothesis_id")
                        .or_else(|| existing.as_ref().and_then(|e| e.hypothesis_id.clone())),
                    claimed_by,
                    lease_expires_at_ms,
                    merged_into,
                    parent_intent_id,
                    prune_reason,
                    outcome_summary: opt_str(&args, "outcome_summary")
                        .or_else(|| existing.as_ref().and_then(|e| e.outcome_summary.clone())),
                    settlement_verdict: existing
                        .as_ref()
                        .and_then(|e| e.settlement_verdict.clone()),
                    parked_by_guard: existing
                        .as_ref()
                        .is_some_and(|e| e.parked_by_guard && status == IntentStatus::Parked),
                    // Preserve engine-attached capsule on existing intent; caller never forges one.
                    lineage_capsule_hash: existing
                        .as_ref()
                        .and_then(|e| e.lineage_capsule_hash.clone()),
                    evidence_artifact_hashes: resolved_ev_hashes,
                    attempt_count: existing.as_ref().map(|e| e.attempt_count).unwrap_or(0),
                    escalation_tier: args
                        .get("escalation_tier")
                        .and_then(Value::as_u64)
                        .map(|n| n.min(2) as u8)
                        .or_else(|| existing.as_ref().map(|e| e.escalation_tier))
                        .unwrap_or(0),
                    surface_profile: args
                        .get("surface_profile")
                        .cloned()
                        .and_then(|v| serde_json::from_value(v).ok())
                        .or_else(|| existing.as_ref().map(|e| e.surface_profile))
                        .unwrap_or_default(),
                    setup_chain: if args.get("setup_chain").is_some() {
                        args.get("setup_chain")
                            .and_then(Value::as_array)
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|v| v.as_str().map(str::trim))
                                    .filter(|s| !s.is_empty())
                                    .map(ToOwned::to_owned)
                                    .collect()
                            })
                            .unwrap_or_default()
                    } else {
                        existing
                            .as_ref()
                            .map(|e| e.setup_chain.clone())
                            .unwrap_or_default()
                    },
                    created_at_ms: existing.as_ref().map(|e| e.created_at_ms).unwrap_or(0),
                    updated_at_revision: 0,
                };
                if let Some(ref st) = cur_state_opt {
                    intent.tactical_phase = st.derive_tactical_phase(&intent);
                }
                let state = store
                    .upsert_intent(ctx.actor, &ctx.actor_id, intent)
                    .map_err(|e| e.to_string())?;
                let mut out_obj =
                    json!({ "revision": state.revision, "effective_priority": effective_prio });
                if let Some(p) = spilled_brief_path {
                    out_obj["spilled_brief_path"] = Value::String(p);
                }
                if let Some(h) = spilled_brief_hash {
                    out_obj["spilled_brief_artifact_hash"] = Value::String(h);
                }
                Ok((out_obj, None))
            }

            "complete_intent" => {
                let intent_id = opt_str(&args, "intent_id")
                    .or_else(|| opt_str(&args, "id"))
                    .or_else(|| ctx.active_intent_id.clone())
                    .ok_or_else(|| "missing intent_id".to_string())?;
                let top_summary = opt_str(&args, "summary")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                let blocker_cap =
                    opt_str(&args, "blocker_capability").or_else(|| opt_str(&args, "blocker"));
                let mut art_hashes = opt_str_set(&args, "artifact_hashes");
                art_hashes.extend(opt_str_set(&args, "evidence_hashes"));

                let mut cur_state = store.read_arc().map_err(|e| e.to_string())?;
                let Some(cur_intent_init) = cur_state.intents.get(&intent_id).cloned() else {
                    return Err(format!("unknown intent '{intent_id}'"));
                };
                if ctx.actor == ActorRole::Worker {
                    let is_active_self =
                        ctx.active_intent_id.as_deref() == Some(intent_id.as_str());
                    let holds_live_lease = cur_intent_init.status == IntentStatus::Claimed
                        && cur_intent_init.claimed_by.as_deref() == Some(ctx.actor_id.as_str())
                        && cur_intent_init.lease_expires_at_ms.unwrap_or(0) > now_ms();
                    if !is_active_self && !holds_live_lease {
                        return Err(format!(
                            "Worker '{}' may only call `complete_intent` on its own actively claimed intent (got '{intent_id}')",
                            ctx.actor_id
                        ));
                    }
                }
                if cur_intent_init.status == IntentStatus::Claimed
                    && cur_intent_init.claimed_by.as_deref() != Some(ctx.actor_id.as_str())
                    && cur_intent_init.lease_expires_at_ms.unwrap_or(0) > now_ms()
                {
                    return Err(format!(
                        "intent '{intent_id}' is actively claimed by '{}' — do not close another worker's active lease",
                        cur_intent_init.claimed_by.as_deref().unwrap_or("worker")
                    ));
                }
                let target_str = cur_intent_init
                    .target
                    .clone()
                    .or_else(|| cur_state.targets.keys().next().cloned())
                    .unwrap_or_else(|| "unknown".into());
                let resolved_art_hashes = resolve_artifact_hashes(&cur_state, art_hashes);

                let merge_domain_cell = opt_str(&args, "domain_cell")
                    .or_else(|| {
                        args.get("verdict")
                            .and_then(|v| v.get("domain_cell"))
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned)
                    })
                    .map(|s| clip_utf8_bytes(s.trim(), 128))
                    .filter(|s| !s.is_empty());
                let merge_risk_area = match opt_str(&args, "risk_area")
                    .or_else(|| {
                        args.get("verdict")
                            .and_then(|v| v.get("risk_area"))
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned)
                    })
                    .filter(|s| !s.trim().is_empty())
                {
                    Some(raw_ra) => Some(normalize_risk_area(&raw_ra)?),
                    None => None,
                };

                let explicit_verdict_opt = args.get("verdict").filter(|v| !v.is_null()).cloned();
                let has_flat_disposition = args
                    .get("disposition")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.trim().is_empty());

                if self.ablation.falsification_gate
                    || explicit_verdict_opt.is_some()
                    || has_flat_disposition
                {
                    let tuning = self.effective_tuning();
                    let mut validation_intent = cur_intent_init.clone();
                    if let Some(ref dc) = merge_domain_cell {
                        validation_intent.domain_cell = Some(dc.clone());
                    }
                    if let Some(ref ra) = merge_risk_area {
                        validation_intent.risk_area = Some(ra.clone());
                    }
                    for h in &resolved_art_hashes {
                        if cur_state.artifacts.contains_key(h) {
                            validation_intent.evidence_artifact_hashes.insert(h.clone());
                        }
                    }
                    validation_intent.tactical_phase =
                        cur_state.derive_tactical_phase(&validation_intent);

                    let (verdict, resolved_surfaces, auto_downgraded, mode2_disposition) =
                        if let Some(raw_verdict_val) = explicit_verdict_opt {
                            // Mode 1: Explicit `verdict` object — preserve 100% strict validation
                            // (`is_error = true` on `validate_settlement_verdict` failure, Self-Check #12).
                            let resolved_verdict_val = resolve_verdict_json_with_fallbacks(
                                &cur_state,
                                raw_verdict_val,
                                &resolved_art_hashes,
                            );
                            let v: holmes_kernel::SettlementVerdict =
                                parse_settlement_verdict_value(resolved_verdict_val)?;
                            let surfaces = cur_state
                                .validate_settlement_verdict(
                                    ctx.actor,
                                    &validation_intent,
                                    &v,
                                    tuning.max_open_seams_per_verdict,
                                )
                                .map_err(|e| e.to_string())?;
                            let _ = self.broker.apply_session_wire_footprint(
                                ctx.actor,
                                &ctx.actor_id,
                                &intent_id,
                            );
                            (v, surfaces, false, None)
                        } else {
                            // Mode 2: Flat `disposition` (or legacy top-level `outcome` without `verdict`).
                            let footprint = self
                                .broker
                                .apply_session_wire_footprint(ctx.actor, &ctx.actor_id, &intent_id)
                                .unwrap_or_default();
                            cur_state = store.read_arc().map_err(|e| e.to_string())?;

                            let mut all_valid_hashes: BTreeSet<String> = resolved_art_hashes
                                .iter()
                                .filter(|h| {
                                    h.len() == 64
                                        && (cur_state.artifacts.contains_key(*h)
                                            || cur_state
                                                .resolve_observation_by_artifact(h)
                                                .is_some())
                                })
                                .cloned()
                                .collect();
                            for h in &footprint.wire_artifact_hashes {
                                if h.len() == 64
                                    && (cur_state.artifacts.contains_key(h)
                                        || cur_state.resolve_observation_by_artifact(h).is_some())
                                {
                                    all_valid_hashes.insert(h.clone());
                                }
                            }
                            for h in &cur_intent_init.evidence_artifact_hashes {
                                if h.len() == 64
                                    && (cur_state.artifacts.contains_key(h)
                                        || cur_state.resolve_observation_by_artifact(h).is_some())
                                {
                                    all_valid_hashes.insert(h.clone());
                                }
                            }
                            for h in &all_valid_hashes {
                                if cur_state.artifacts.contains_key(h) {
                                    validation_intent.evidence_artifact_hashes.insert(h.clone());
                                }
                            }
                            validation_intent.tactical_phase =
                                cur_state.derive_tactical_phase(&validation_intent);

                            // Fold optional `verified_risk_areas` into `CaseStore` when wire-validated.
                            let verified_areas = opt_str_vec(&args, "verified_risk_areas");
                            if !verified_areas.is_empty() && !all_valid_hashes.is_empty() {
                                let mut cand_surfaces: BTreeSet<String> = BTreeSet::new();
                                for h in &all_valid_hashes {
                                    if let Some(obs) = cur_state.resolve_observation_by_artifact(h)
                                        && obs.on_wire
                                    {
                                        let sk =
                                            holmes_kernel::FiveDimOperationKey::from_observation(
                                                &obs,
                                                cur_state.credential_epoch,
                                            )
                                            .surface_label();
                                        if !sk.is_empty() && !sk.contains('#') {
                                            cand_surfaces.insert(clip_utf8_bytes(&sk, 256));
                                        }
                                    }
                                }
                                if cand_surfaces.is_empty()
                                    && let Ok(sk) = resolve_or_canonicalize_risk_surface_key(
                                        &cur_state,
                                        &target_str,
                                        &all_valid_hashes,
                                    )
                                {
                                    cand_surfaces.insert(sk);
                                }
                                let reason_txt = clip_utf8_bytes(
                                    top_summary
                                        .as_deref()
                                        .unwrap_or("Verified risk area during complete_intent"),
                                    500,
                                );
                                let mut recorded_any = false;
                                for raw_ra in verified_areas {
                                    let Some(norm_ra) = holmes_kernel::normalize_risk_area(&raw_ra)
                                    else {
                                        continue;
                                    };
                                    for sk in &cand_surfaces {
                                        let owner_ctrl = if norm_ra == "idor_bac" {
                                            footprint.owner_control_by_op.get(sk).cloned()
                                        } else {
                                            None
                                        };
                                        let entry = RiskCoverageEntry {
                                            surface_key: sk.clone(),
                                            risk_area: norm_ra.to_string(),
                                            outcome: RiskCoverageOutcome::NoIssueObserved,
                                            reason: reason_txt.clone(),
                                            artifact_hashes: all_valid_hashes
                                                .iter()
                                                .filter(|h| cur_state.artifacts.contains_key(*h))
                                                .take(holmes_kernel::MAX_ARTIFACT_REFS)
                                                .cloned()
                                                .collect(),
                                            finding_id: None,
                                            owner_control_artifact_hash: owner_ctrl,
                                            readback_artifact_hash: None,
                                            inferred_guard_mechanism: None,
                                            recorded_by: ctx.actor_id.clone(),
                                            updated_at_revision: 0,
                                        };
                                        if entry.validate().is_ok()
                                            && cur_state
                                                .validate_risk_coverage_wire_evidence(&entry)
                                                .is_ok()
                                            && store
                                                .record_risk_coverage(
                                                    ctx.actor,
                                                    &ctx.actor_id,
                                                    entry,
                                                )
                                                .is_ok()
                                        {
                                            recorded_any = true;
                                        }
                                    }
                                }
                                if recorded_any {
                                    cur_state = store.read_arc().map_err(|e| e.to_string())?;
                                }
                            }

                            let raw_disp = opt_str(&args, "disposition")
                                .map(|s| s.trim().to_ascii_lowercase())
                                .filter(|s| !s.is_empty());
                            let raw_outcome = opt_str(&args, "outcome")
                                .map(|s| s.trim().to_ascii_lowercase())
                                .filter(|s| !s.is_empty());

                            if raw_disp.is_none() {
                                let Some(ref out_s) = raw_outcome else {
                                    return Err(
                                    "complete_intent requires `disposition` (`recon_mapped | finding_logged | defended | business_rule_verified | lead_escalated | blocked`)"
                                        .into(),
                                );
                                };
                                if out_s == "completed"
                                    && !ctx.in_settlement_phase
                                    && all_valid_hashes.is_empty()
                                {
                                    return Err(
                                    "falsification_gate requires `complete_intent` to supply `disposition` with on-wire probe evidence (cannot close an untouched intent as `completed`)"
                                        .into(),
                                );
                                }
                            }

                            let session_finding_ids: BTreeSet<String> = cur_state
                                .findings
                                .values()
                                .filter(|f| {
                                    f.status != FindingStatus::Rejected
                                        && (f.proposed_by == ctx.actor_id
                                            || (!all_valid_hashes.is_empty()
                                                && !f
                                                    .artifact_hashes
                                                    .is_disjoint(&all_valid_hashes)))
                                })
                                .map(|f| f.id.clone())
                                .collect();

                            let eff_disp = match raw_disp.as_deref() {
                                Some(
                                    d @ ("recon_mapped"
                                    | "finding_logged"
                                    | "defended"
                                    | "business_rule_verified"
                                    | "lead_escalated"
                                    | "blocked"),
                                ) => d.to_string(),
                                Some(other) => {
                                    return Err(format!(
                                        "invalid `disposition` '{other}'; allowed: recon_mapped, finding_logged, defended, business_rule_verified, lead_escalated, blocked"
                                    ));
                                }
                                None => match raw_outcome.as_deref() {
                                    Some("parked" | "dead_end") => "blocked".to_string(),
                                    Some("escalate") => "lead_escalated".to_string(),
                                    Some("completed") => {
                                        if !session_finding_ids.is_empty() {
                                            "finding_logged".to_string()
                                        } else if matches!(
                                            cur_intent_init.kind,
                                            IntentKind::Explore | IntentKind::ModuleMap
                                        ) {
                                            "recon_mapped".to_string()
                                        } else {
                                            "defended".to_string()
                                        }
                                    }
                                    Some(other) => {
                                        return Err(format!("invalid `outcome` '{other}'"));
                                    }
                                    None => "blocked".to_string(),
                                },
                            };

                            if raw_outcome.as_deref() == Some("dead_end") {
                                let has_non_opaque = all_valid_hashes.iter().any(|h| {
                                    cur_state.resolve_observation_by_artifact(h).is_some_and(
                                        |obs| !cur_state.is_obs_default_outer_gate_block(&obs),
                                    )
                                });
                                if has_non_opaque {
                                    let _ = store.record_dead_end(
                                        ctx.actor,
                                        &ctx.actor_id,
                                        DeadEnd {
                                            fingerprint: format!("intent:{intent_id}"),
                                            target: target_str.clone(),
                                            reason: clip_utf8_bytes(
                                                top_summary.as_deref().unwrap_or("Dead end"),
                                                240,
                                            ),
                                            artifact_hashes: all_valid_hashes
                                                .iter()
                                                .filter(|h| cur_state.artifacts.contains_key(*h))
                                                .take(holmes_kernel::MAX_ARTIFACT_REFS)
                                                .cloned()
                                                .collect(),
                                            recorded_at_revision: 0,
                                        },
                                    );
                                    cur_state = store.read_arc().map_err(|e| e.to_string())?;
                                }
                            }

                            let summary_text = top_summary
                                .clone()
                                .filter(|s| !s.trim().is_empty())
                                .unwrap_or_else(|| format!("Settled {intent_id} ({eff_disp})"));
                            let capped_hashes: BTreeSet<String> = all_valid_hashes
                                .iter()
                                .filter(|h| cur_state.artifacts.contains_key(*h))
                                .take(holmes_kernel::MAX_ARTIFACT_REFS)
                                .cloned()
                                .collect();
                            let is_recon_intent = matches!(
                                cur_intent_init.kind,
                                IntentKind::Explore | IntentKind::ModuleMap
                            );
                            let build_fallback_verdict =
                                |st: &CaseState, blocker_override: Option<OpaqueBlockerKind>| {
                                    if is_recon_intent && !capped_hashes.is_empty() {
                                        holmes_kernel::SettlementVerdict::ReconMapped {
                                            summary: clip_utf8_bytes(&summary_text, 500),
                                            surface_artifact_hashes: capped_hashes.clone(),
                                        }
                                    } else {
                                        let mut blk = blocker_override.unwrap_or_else(|| {
                                            infer_opaque_blocker_from_state(
                                                st,
                                                &all_valid_hashes,
                                                blocker_cap.as_deref(),
                                            )
                                        });
                                        if blk.is_transient() {
                                            blk = OpaqueBlockerKind::Soft404OrFault;
                                        }
                                        holmes_kernel::SettlementVerdict::Opaque {
                                            blocker: blk,
                                            pivot_plan: clip_utf8_bytes(&summary_text, 500),
                                            raw_hashes: capped_hashes.clone(),
                                        }
                                    }
                                };

                            let mut downgraded = false;
                            let chosen_verdict = match eff_disp.as_str() {
                                "finding_logged" => {
                                    if session_finding_ids.is_empty() {
                                        if !ctx.in_settlement_phase {
                                            return Err(
                                            "disposition='finding_logged' requires registering at least one Finding via `propose_finding` first."
                                                .into(),
                                        );
                                        }
                                        downgraded = true;
                                        build_fallback_verdict(&cur_state, None)
                                    } else {
                                        let mut ev = capped_hashes.clone();
                                        for fid in &session_finding_ids {
                                            if let Some(f) = cur_state.findings.get(fid) {
                                                for fh in &f.artifact_hashes {
                                                    if ev.len() < holmes_kernel::MAX_ARTIFACT_REFS {
                                                        ev.insert(fh.clone());
                                                    }
                                                }
                                            }
                                        }
                                        holmes_kernel::SettlementVerdict::Broken {
                                            finding_ids: session_finding_ids
                                                .iter()
                                                .take(32)
                                                .cloned()
                                                .collect(),
                                            evidence_hashes: ev,
                                        }
                                    }
                                }

                                "recon_mapped" | "lead_escalated" => {
                                    if !session_finding_ids.is_empty() && !is_recon_intent {
                                        let mut ev = capped_hashes.clone();
                                        for fid in &session_finding_ids {
                                            if let Some(f) = cur_state.findings.get(fid) {
                                                for fh in &f.artifact_hashes {
                                                    if ev.len() < holmes_kernel::MAX_ARTIFACT_REFS {
                                                        ev.insert(fh.clone());
                                                    }
                                                }
                                            }
                                        }
                                        holmes_kernel::SettlementVerdict::Broken {
                                            finding_ids: session_finding_ids
                                                .iter()
                                                .take(32)
                                                .cloned()
                                                .collect(),
                                            evidence_hashes: ev,
                                        }
                                    } else if is_recon_intent {
                                        holmes_kernel::SettlementVerdict::ReconMapped {
                                            summary: clip_utf8_bytes(&summary_text, 500),
                                            surface_artifact_hashes: capped_hashes.clone(),
                                        }
                                    } else {
                                        build_fallback_verdict(&cur_state, None)
                                    }
                                }

                                "defended" | "business_rule_verified" => {
                                    let on_wire_hashes: BTreeSet<String> = all_valid_hashes
                                        .iter()
                                        .filter(|h| {
                                            cur_state
                                                .resolve_observation_by_artifact(h)
                                                .is_some_and(|o| o.on_wire)
                                        })
                                        .cloned()
                                        .collect();
                                    if eff_disp == "business_rule_verified"
                                        && on_wire_hashes.is_empty()
                                        && !ctx.in_settlement_phase
                                    {
                                        return Err(
                                        "disposition='business_rule_verified' requires at least 1 on-wire `evidence_hashes` artifact."
                                            .into(),
                                    );
                                    }

                                    // Collect missing symmetric headers/body keys from session footprint + state observations.
                                    let mut missing_sym: BTreeSet<String> = BTreeSet::new();
                                    for hdrs in footprint.missing_symmetric_headers_by_op.values() {
                                        for h in hdrs {
                                            missing_sym.insert(h.clone());
                                        }
                                    }
                                    for keys in footprint.missing_symmetric_body_keys_by_op.values()
                                    {
                                        for k in keys {
                                            missing_sym.insert(k.clone());
                                        }
                                    }

                                    let mut guard_hashes: BTreeSet<String> = BTreeSet::new();
                                    for gh_set in footprint.guard_deny_by_op.values() {
                                        for gh in gh_set {
                                            if cur_state.artifacts.contains_key(gh)
                                                || cur_state
                                                    .resolve_observation_by_artifact(gh)
                                                    .is_some()
                                            {
                                                guard_hashes.insert(gh.clone());
                                            }
                                        }
                                    }
                                    let mut owner_hash_opt: Option<String> = footprint
                                        .owner_control_by_op
                                        .values()
                                        .find(|h| {
                                            cur_state.artifacts.contains_key(*h)
                                                || cur_state
                                                    .resolve_observation_by_artifact(h)
                                                    .is_some()
                                        })
                                        .cloned();

                                    // Pair observations directly from `cur_state` when `guard_hashes` or `owner_hash_opt`
                                    // spans exchanges captured outside `footprint.guard_deny_by_op`.
                                    for h in &on_wire_hashes {
                                        if let Some(obs) =
                                            cur_state.resolve_observation_by_artifact(h)
                                        {
                                            let is_guard_deny = !cur_state
                                                .is_obs_default_business_success(&obs)
                                                && !cur_state.is_obs_default_outer_gate_block(&obs);
                                            if is_guard_deny {
                                                guard_hashes.insert(h.clone());
                                                // Check Case-wide owner 2xx baseline parity on same (origin, path_template, method).
                                                let g_orig =
                                                    holmes_kernel::normalize_web_origin_url(
                                                        &obs.origin,
                                                    )
                                                    .unwrap_or_else(|| {
                                                        obs.origin.trim().to_string()
                                                    });
                                                let g_hdrs: BTreeSet<String> = obs
                                                    .req_header_names
                                                    .iter()
                                                    .map(|x| x.trim().to_ascii_lowercase())
                                                    .collect();
                                                for rec in cur_state.executions.values().rev() {
                                                    let Some(ref o_obs) = rec.endpoint else {
                                                        continue;
                                                    };
                                                    let o_orig =
                                                        holmes_kernel::normalize_web_origin_url(
                                                            &o_obs.origin,
                                                        )
                                                        .unwrap_or_else(|| {
                                                            o_obs.origin.trim().to_string()
                                                        });
                                                    if o_orig == g_orig
                                                        && o_obs.path_template == obs.path_template
                                                        && o_obs
                                                            .method
                                                            .eq_ignore_ascii_case(&obs.method)
                                                        && !o_obs
                                                            .role
                                                            .eq_ignore_ascii_case(&obs.role)
                                                        && cur_state
                                                            .is_obs_default_business_success(o_obs)
                                                    {
                                                        if owner_hash_opt.is_none() {
                                                            owner_hash_opt = o_obs
                                                                .artifact_hash
                                                                .clone()
                                                                .or_else(|| {
                                                                    rec.artifact_hashes
                                                                        .iter()
                                                                        .next()
                                                                        .cloned()
                                                                });
                                                        }
                                                        for mh in o_obs
                                                            .non_credential_custom_headers()
                                                            .difference(&g_hdrs)
                                                        {
                                                            missing_sym.insert(mh.clone());
                                                        }
                                                        for mk in o_obs
                                                            .req_body_keys
                                                            .difference(&obs.req_body_keys)
                                                        {
                                                            missing_sym.insert(mk.clone());
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }

                                    if guard_hashes.is_empty()
                                        && eff_disp == "business_rule_verified"
                                    {
                                        for h in on_wire_hashes.iter().take(16) {
                                            guard_hashes.insert(h.clone());
                                        }
                                    }

                                    if !missing_sym.is_empty() {
                                        let missing_vec: Vec<String> =
                                            missing_sym.into_iter().collect();
                                        if eff_disp == "defended" && !ctx.in_settlement_phase {
                                            let first_nudge = self
                                                .anti_masking_nudged_intents
                                                .lock()
                                                .unwrap_or_else(|e| e.into_inner())
                                                .insert(intent_id.clone());
                                            if first_nudge {
                                                return Err(format!(
                                                    "Anti-masking check: owner 2xx baseline carried headers/keys {:?} omitted in cross-role probe. Replay 1 symmetric request with matching headers/keys, or settle with disposition='blocked'.",
                                                    missing_vec
                                                ));
                                            }
                                        }
                                        downgraded = true;
                                        build_fallback_verdict(
                                            &cur_state,
                                            Some(OpaqueBlockerKind::CsrfOrSignature),
                                        )
                                    } else {
                                        let cand_narrowed =
                                            holmes_kernel::SettlementVerdict::Narrowed {
                                                inferred_guard_mechanism: clip_utf8_bytes(
                                                    &summary_text,
                                                    500,
                                                ),
                                                open_seams: Vec::new(),
                                                guard_evidence_hashes: guard_hashes
                                                    .into_iter()
                                                    .take(holmes_kernel::MAX_ARTIFACT_REFS)
                                                    .collect(),
                                                owner_control_artifact_hash: owner_hash_opt,
                                                canary_artifact_hash: None,
                                                readback_artifact_hash: None,
                                                charter_ref: None,
                                            };
                                        match cur_state.validate_settlement_verdict(
                                            ctx.actor,
                                            &validation_intent,
                                            &cand_narrowed,
                                            tuning.max_open_seams_per_verdict,
                                        ) {
                                            Ok(_) => cand_narrowed,
                                            Err(err) => {
                                                let err_s = err.to_string();
                                                let is_sym_parity_err = err_s.contains(
                                                    "omitted custom/anti-CSRF request headers",
                                                ) || err_s
                                                    .contains("omitted top-level JSON body keys")
                                                    || err_s
                                                        .contains("omitted Content-Type header");
                                                if is_sym_parity_err
                                                    && eff_disp == "defended"
                                                    && !ctx.in_settlement_phase
                                                {
                                                    let first_nudge = self
                                                        .anti_masking_nudged_intents
                                                        .lock()
                                                        .unwrap_or_else(|e| e.into_inner())
                                                        .insert(intent_id.clone());
                                                    if first_nudge {
                                                        return Err(format!(
                                                            "Anti-masking check: {err_s} Replay 1 symmetric request with matching headers/keys, or settle with disposition='blocked'."
                                                        ));
                                                    }
                                                }
                                                downgraded = true;
                                                let blk = if is_sym_parity_err {
                                                    Some(OpaqueBlockerKind::CsrfOrSignature)
                                                } else {
                                                    None
                                                };
                                                build_fallback_verdict(&cur_state, blk)
                                            }
                                        }
                                    }
                                }

                                _ => {
                                    // `"blocked"` (and legacy `"parked"` / `"dead_end"`):
                                    let use_gate_blocked = raw_outcome.as_deref() == Some("parked")
                                        || blocker_cap
                                            .as_deref()
                                            .is_some_and(blocker_looks_like_capability_tag);
                                    if use_gate_blocked {
                                        let cap_clean = blocker_cap
                                            .clone()
                                            .map(|c| clip_utf8_bytes(c.trim(), 128))
                                            .filter(|c| !c.is_empty());
                                        if let Some(ref cap) = cap_clean
                                            && !target_str.is_empty()
                                            && target_str != "unknown"
                                        {
                                            let _ = store.upsert_blocked_edge(
                                                ctx.actor,
                                                &ctx.actor_id,
                                                BlockedEdge {
                                                    surface_key: clip_utf8_bytes(&target_str, 512),
                                                    required_capability: cap.clone(),
                                                    reason: clip_utf8_bytes(&summary_text, 500),
                                                    credential_epoch: cur_state.credential_epoch,
                                                    waived: false,
                                                },
                                            );
                                            cur_state =
                                                store.read_arc().map_err(|e| e.to_string())?;
                                        }
                                        holmes_kernel::SettlementVerdict::GateBlocked {
                                            blocker_capability: cap_clean,
                                            reason: clip_utf8_bytes(&summary_text, 500),
                                        }
                                    } else {
                                        build_fallback_verdict(&cur_state, None)
                                    }
                                }
                            };

                            match cur_state.validate_settlement_verdict(
                                ctx.actor,
                                &validation_intent,
                                &chosen_verdict,
                                tuning.max_open_seams_per_verdict,
                            ) {
                                Ok(surfaces) => {
                                    (chosen_verdict, surfaces, downgraded, Some(eff_disp))
                                }
                                Err(_) => {
                                    let safe_opaque = holmes_kernel::SettlementVerdict::Opaque {
                                        blocker: OpaqueBlockerKind::UnknownDialect,
                                        pivot_plan: clip_utf8_bytes(&summary_text, 500),
                                        raw_hashes: BTreeSet::new(),
                                    };
                                    (safe_opaque, Vec::new(), true, Some(eff_disp))
                                }
                            }
                        };

                    if let holmes_kernel::SettlementVerdict::GateBlocked {
                        ref blocker_capability,
                        ref reason,
                        ..
                    } = verdict
                    {
                        let eff_cap = blocker_capability
                            .clone()
                            .or_else(|| blocker_cap.clone())
                            .filter(|c| !c.trim().is_empty());
                        if let Some(ref cap) = eff_cap {
                            let gap_id = format!(
                                "gap-{}-{}",
                                intent_id
                                    .chars()
                                    .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                                    .take(18)
                                    .collect::<String>(),
                                cap.chars()
                                    .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                                    .take(14)
                                    .collect::<String>()
                                    .to_ascii_lowercase()
                            );
                            let _ = store.upsert_gap(
                                ctx.actor,
                                &ctx.actor_id,
                                Gap {
                                    id: gap_id,
                                    target: target_str.clone(),
                                    target_invariant_id: None,
                                    description: clip_utf8_bytes(reason, 4000),
                                    required_capability: cap.clone(),
                                    status: GapStatus::Open,
                                    bridged_by_primitive_ids: BTreeSet::new(),
                                    updated_at_revision: 0,
                                },
                            );
                        }
                    }

                    let mut settled_rev = 0u64;
                    let mut settled = false;
                    let mut outcome_label = "completed";
                    for _ in 0..8 {
                        let latest = store.read_arc().map_err(|e| e.to_string())?;
                        let Some(mut cur_intent) = latest.intents.get(&intent_id).cloned() else {
                            return Err(format!("unknown intent '{intent_id}'"));
                        };
                        if cur_intent.status == IntentStatus::Claimed
                            && cur_intent.claimed_by.as_deref() != Some(ctx.actor_id.as_str())
                            && cur_intent.lease_expires_at_ms.unwrap_or(0) > now_ms()
                        {
                            return Err(format!(
                                "intent '{intent_id}' was reclaimed by '{}' before settlement",
                                cur_intent.claimed_by.as_deref().unwrap_or("worker")
                            ));
                        }
                        let was_claimed_by_self = cur_intent.status == IntentStatus::Claimed
                            && cur_intent.claimed_by.as_deref() == Some(ctx.actor_id.as_str());
                        if let Some(ref dc) = merge_domain_cell {
                            cur_intent.domain_cell = Some(dc.clone());
                        }
                        if let Some(ref ra) = merge_risk_area {
                            cur_intent.risk_area = Some(ra.clone());
                        }
                        cur_intent.parked_by_guard = false;
                        cur_intent.fast_settlement_only = false;
                        for h in &resolved_art_hashes {
                            if latest.artifacts.contains_key(h) {
                                cur_intent.evidence_artifact_hashes.insert(h.clone());
                            }
                        }
                        cur_intent.claimed_by = None;
                        cur_intent.lease_expires_at_ms = None;

                        match verdict {
                            holmes_kernel::SettlementVerdict::ReconMapped {
                                ref summary, ..
                            } => {
                                outcome_label = "recon_mapped";
                                cur_intent.status = IntentStatus::Completed;
                                let eff_sum = top_summary
                                    .as_deref()
                                    .filter(|s| !s.is_empty())
                                    .unwrap_or(summary.as_str());
                                cur_intent.outcome_summary = Some(clip_utf8_bytes(eff_sum, 480));
                            }
                            holmes_kernel::SettlementVerdict::Broken {
                                ref finding_ids, ..
                            } => {
                                outcome_label = "broken";
                                cur_intent.status = IntentStatus::Completed;
                                let joined = finding_ids
                                    .iter()
                                    .map(String::as_str)
                                    .collect::<Vec<_>>()
                                    .join(", ");
                                let eff_sum = top_summary.clone().unwrap_or_else(|| {
                                    format!("Confirmed broken invariant(s): {joined}")
                                });
                                cur_intent.outcome_summary = Some(clip_utf8_bytes(&eff_sum, 480));
                            }
                            holmes_kernel::SettlementVerdict::Narrowed {
                                ref inferred_guard_mechanism,
                                ref open_seams,
                                ref guard_evidence_hashes,
                                ref owner_control_artifact_hash,
                                ref readback_artifact_hash,
                                ..
                            } => {
                                outcome_label = "narrowed";
                                cur_intent.status = IntentStatus::Completed;
                                for h in guard_evidence_hashes.iter() {
                                    if latest.artifacts.contains_key(h) {
                                        cur_intent.evidence_artifact_hashes.insert(h.clone());
                                    }
                                }
                                if let Some(h) = owner_control_artifact_hash.as_ref()
                                    && latest.artifacts.contains_key(h)
                                {
                                    cur_intent.evidence_artifact_hashes.insert(h.clone());
                                }
                                if let Some(h) = readback_artifact_hash.as_ref()
                                    && latest.artifacts.contains_key(h)
                                {
                                    cur_intent.evidence_artifact_hashes.insert(h.clone());
                                }
                                let seams_vec: Vec<&str> =
                                    open_seams.iter().map(String::as_str).collect();
                                let eff_sum = top_summary.clone().unwrap_or_else(|| {
                                    if seams_vec.is_empty() {
                                        inferred_guard_mechanism.clone()
                                    } else {
                                        format!(
                                            "{inferred_guard_mechanism} (open_seams: {})",
                                            seams_vec.join("; ")
                                        )
                                    }
                                });
                                cur_intent.outcome_summary = Some(clip_utf8_bytes(&eff_sum, 480));
                            }
                            holmes_kernel::SettlementVerdict::Opaque {
                                ref blocker,
                                ref pivot_plan,
                                ref raw_hashes,
                                ..
                            } => {
                                outcome_label = "opaque";
                                for h in raw_hashes.iter() {
                                    if latest.artifacts.contains_key(h) {
                                        cur_intent.evidence_artifact_hashes.insert(h.clone());
                                    }
                                }
                                if blocker.is_transient() && cur_intent.attempt_count < 2 {
                                    cur_intent.status = IntentStatus::Open;
                                    cur_intent.attempt_count =
                                        cur_intent.attempt_count.saturating_add(1);
                                    cur_intent.outcome_summary = Some(clip_utf8_bytes(
                                        &format!("[TRANSIENT OPAQUE {:?}] {}", blocker, pivot_plan),
                                        480,
                                    ));
                                } else {
                                    cur_intent.status = IntentStatus::Exhausted;
                                    cur_intent.attempt_count =
                                        cur_intent.attempt_count.saturating_add(1);
                                    cur_intent.outcome_summary = Some(clip_utf8_bytes(
                                        &format!("[OPAQUE {:?}] {}", blocker, pivot_plan),
                                        480,
                                    ));
                                }
                            }
                            holmes_kernel::SettlementVerdict::GateBlocked {
                                ref blocker_capability,
                                ref reason,
                                ..
                            } => {
                                outcome_label = "gate_blocked";
                                cur_intent.status = IntentStatus::Parked;
                                cur_intent.outcome_summary = Some(clip_utf8_bytes(reason, 480));
                                let eff_cap = blocker_capability
                                    .clone()
                                    .or_else(|| blocker_cap.clone())
                                    .filter(|c| !c.trim().is_empty());
                                if let Some(cap) = eff_cap {
                                    let gap_id = format!(
                                        "gap-{}-{}",
                                        intent_id
                                            .chars()
                                            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                                            .take(18)
                                            .collect::<String>(),
                                        cap.chars()
                                            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                                            .take(14)
                                            .collect::<String>()
                                            .to_ascii_lowercase()
                                    );
                                    cur_intent.required_capabilities.insert(cap);
                                    cur_intent.fills_gap_ids.insert(gap_id);
                                }
                            }
                        }
                        cur_intent.settlement_verdict = Some(verdict.clone());
                        cur_intent.tactical_phase = latest.derive_tactical_phase(&cur_intent);

                        if was_claimed_by_self {
                            let target_next = cur_intent.clone();
                            match store.settle_claimed_intent_cas(
                                &ctx.actor_id,
                                &intent_id,
                                |next| {
                                    *next = target_next.clone();
                                },
                            ) {
                                Ok(Some(st)) => {
                                    settled_rev = st.revision;
                                    settled = true;
                                    break;
                                }
                                Ok(None) => {
                                    return Err(format!(
                                        "intent '{intent_id}' is no longer claimed by '{}'",
                                        ctx.actor_id
                                    ));
                                }
                                Err(holmes_kernel::Error::Conflict { .. }) => continue,
                                Err(e) => return Err(e.to_string()),
                            }
                        } else {
                            match store.append_event(
                                latest.revision,
                                ctx.actor,
                                &ctx.actor_id,
                                Event::IntentUpserted { intent: cur_intent },
                            ) {
                                Ok(st) => {
                                    settled_rev = st.revision;
                                    settled = true;
                                    break;
                                }
                                Err(holmes_kernel::Error::Conflict { .. }) => continue,
                                Err(e) => return Err(e.to_string()),
                            }
                        }
                    }
                    if !settled {
                        return Err(format!(
                            "failed to settle intent '{intent_id}' due to concurrent ledger contention"
                        ));
                    }

                    // Post-settlement ledger projections (`Narrowed` RiskCoverageEntry & `Opaque` DeferredDirection).
                    let eff_risk_area = merge_risk_area.or(cur_intent_init.risk_area);
                    if let holmes_kernel::SettlementVerdict::Narrowed {
                        ref inferred_guard_mechanism,
                        ref guard_evidence_hashes,
                        ref owner_control_artifact_hash,
                        ref readback_artifact_hash,
                        ..
                    } = verdict
                        && self.ablation.risk_coverage_ledger
                        && let Some(ra) = eff_risk_area
                    {
                        let mut surface_keys: BTreeSet<String> = resolved_surfaces
                            .iter()
                            .map(|(orig, path_tmpl, _)| {
                                clip_utf8_bytes(&format!("{orig}{path_tmpl}"), 256)
                            })
                            .filter(|s| !s.is_empty() && !s.contains('#'))
                            .collect();
                        if surface_keys.is_empty()
                            && !target_str.is_empty()
                            && target_str != "unknown"
                            && !target_str.contains('#')
                        {
                            surface_keys.insert(clip_utf8_bytes(&target_str, 256));
                        }
                        let art_set: BTreeSet<String> = guard_evidence_hashes
                            .iter()
                            .filter(|h| cur_state.artifacts.contains_key(*h))
                            .cloned()
                            .collect();
                        let owner_h = owner_control_artifact_hash
                            .as_ref()
                            .filter(|h| cur_state.artifacts.contains_key(*h))
                            .cloned();
                        let readback_h = readback_artifact_hash
                            .as_ref()
                            .filter(|h| cur_state.artifacts.contains_key(*h))
                            .cloned();
                        for sk in surface_keys {
                            let rc_entry = RiskCoverageEntry {
                                surface_key: sk,
                                risk_area: ra.clone(),
                                outcome: RiskCoverageOutcome::NoIssueObserved,
                                reason: clip_utf8_bytes(inferred_guard_mechanism, 500),
                                artifact_hashes: art_set.clone(),
                                finding_id: None,
                                owner_control_artifact_hash: owner_h.clone(),
                                readback_artifact_hash: readback_h.clone(),
                                inferred_guard_mechanism: Some(clip_utf8_bytes(
                                    inferred_guard_mechanism,
                                    256,
                                )),
                                recorded_by: ctx.actor_id.clone(),
                                updated_at_revision: 0,
                            };
                            if let Ok(st_rc) =
                                store.record_risk_coverage(ctx.actor, &ctx.actor_id, rc_entry)
                            {
                                settled_rev = st_rc.revision;
                            }
                        }
                    }

                    if let holmes_kernel::SettlementVerdict::Opaque {
                        ref blocker,
                        ref pivot_plan,
                        ..
                    } = verdict
                        && !blocker.is_transient()
                    {
                        let mut surf_candidates: Vec<String> = resolved_surfaces
                            .iter()
                            .map(|(orig, path_tmpl, _)| format!("{orig}{path_tmpl}"))
                            .collect();
                        if let Some(ref tgt) = cur_intent_init.target
                            && !tgt.trim().is_empty()
                            && !surf_candidates.contains(&tgt.trim().to_string())
                        {
                            surf_candidates.push(tgt.trim().to_string());
                        }
                        for surf_key in surf_candidates {
                            let prev_count = cur_state.opaque_pivot_count_for_surface(&surf_key);
                            if prev_count.saturating_add(1) >= tuning.max_opaque_pivots_per_surface
                            {
                                let now = holmes_kernel::unix_millis();
                                let def_id =
                                    format!("def-opaque-{}", sanitize_slug_id(&surf_key, "surf"));
                                let deferral = holmes_kernel::DeferredDirection {
                                    id: def_id,
                                    workstream: clip_utf8_bytes(
                                        &format!("External/opaque blocker on {surf_key}"),
                                        240,
                                    ),
                                    kind: holmes_kernel::DeferralKind::Deferred,
                                    reason: clip_utf8_bytes(
                                        &format!(
                                            "Surface '{surf_key}' accumulated >= {} Opaque settlements ({:?}: {}).",
                                            tuning.max_opaque_pivots_per_surface,
                                            blocker,
                                            pivot_plan
                                        ),
                                        480,
                                    ),
                                    affected_scope: clip_utf8_bytes(&surf_key, 480),
                                    related_intent_ids: vec![intent_id.clone()],
                                    actor: ActorRole::Runtime,
                                    created_at_ms: now,
                                    updated_at_ms: now,
                                    resolved: false,
                                };
                                if let Ok(st_def) = store.record_deferred_direction(
                                    ActorRole::Runtime,
                                    "opaque-blocker-guard",
                                    deferral,
                                ) {
                                    settled_rev = st_def.revision;
                                }
                                break;
                            }
                        }
                    }

                    let mut res_obj = json!({
                        "intent_id": intent_id,
                        "outcome": outcome_label,
                        "revision": settled_rev,
                    });
                    if let Some(disp) = mode2_disposition {
                        res_obj["disposition"] = Value::String(disp);
                        res_obj["auto_downgraded"] = Value::Bool(auto_downgraded);
                    }
                    return Ok((res_obj, None));
                }

                let outcome = req_str(&args, "outcome")?;
                let summary = req_str(&args, "summary")?;

                match outcome.as_str() {
                    "parked" => {
                        if let Some(ref cap) = blocker_cap
                            && !cap.trim().is_empty()
                        {
                            let gap_id = format!(
                                "gap-{}-{}",
                                intent_id
                                    .chars()
                                    .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                                    .take(18)
                                    .collect::<String>(),
                                cap.chars()
                                    .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                                    .take(14)
                                    .collect::<String>()
                                    .to_ascii_lowercase()
                            );
                            let _ = store.upsert_gap(
                                ctx.actor,
                                &ctx.actor_id,
                                Gap {
                                    id: gap_id,
                                    target: target_str.clone(),
                                    target_invariant_id: None,
                                    description: summary.clone(),
                                    required_capability: cap.clone(),
                                    status: GapStatus::Open,
                                    bridged_by_primitive_ids: BTreeSet::new(),
                                    updated_at_revision: 0,
                                },
                            );
                        }
                    }
                    "dead_end" => {
                        let _ = store.record_dead_end(
                            ctx.actor,
                            &ctx.actor_id,
                            DeadEnd {
                                fingerprint: format!("intent:{intent_id}"),
                                target: target_str.clone(),
                                reason: summary.chars().take(240).collect(),
                                artifact_hashes: resolved_art_hashes.clone(),
                                recorded_at_revision: 0,
                            },
                        );
                    }
                    _ => {}
                }

                // Settle with CAS retry so concurrent non-conflicting events don't fail,
                // while a reclaimed lease by another worker is NEVER clobbered (#55.8).
                let mut settled_rev = 0u64;
                let mut settled = false;
                for _ in 0..8 {
                    let latest = store.read_arc().map_err(|e| e.to_string())?;
                    let Some(mut cur_intent) = latest.intents.get(&intent_id).cloned() else {
                        return Err(format!("unknown intent '{intent_id}'"));
                    };
                    if cur_intent.status == IntentStatus::Claimed
                        && cur_intent.claimed_by.as_deref() != Some(ctx.actor_id.as_str())
                        && cur_intent.lease_expires_at_ms.unwrap_or(0) > now_ms()
                    {
                        return Err(format!(
                            "intent '{intent_id}' was reclaimed by '{}' before settlement",
                            cur_intent.claimed_by.as_deref().unwrap_or("worker")
                        ));
                    }
                    let was_claimed_by_self = cur_intent.status == IntentStatus::Claimed
                        && cur_intent.claimed_by.as_deref() == Some(ctx.actor_id.as_str());
                    cur_intent.outcome_summary = Some(summary.chars().take(480).collect());
                    cur_intent.parked_by_guard = false;
                    for h in &resolved_art_hashes {
                        if latest.artifacts.contains_key(h) {
                            cur_intent.evidence_artifact_hashes.insert(h.clone());
                        }
                    }
                    cur_intent.claimed_by = None;
                    cur_intent.lease_expires_at_ms = None;
                    match outcome.as_str() {
                        "parked" => {
                            cur_intent.status = IntentStatus::Parked;
                            if let Some(ref cap) = blocker_cap
                                && !cap.trim().is_empty()
                            {
                                cur_intent.required_capabilities.insert(cap.clone());
                                let gap_id = format!(
                                    "gap-{}-{}",
                                    intent_id
                                        .chars()
                                        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                                        .take(18)
                                        .collect::<String>(),
                                    cap.chars()
                                        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                                        .take(14)
                                        .collect::<String>()
                                        .to_ascii_lowercase()
                                );
                                cur_intent.fills_gap_ids.insert(gap_id);
                            }
                        }
                        "escalate" => {
                            let cp: String = summary.chars().take(420).collect();
                            if cur_intent.escalation_tier < 2 {
                                cur_intent.status = IntentStatus::Open;
                                cur_intent.escalation_tier = 2;
                                cur_intent.attempt_count =
                                    cur_intent.attempt_count.saturating_add(1);
                                cur_intent.outcome_summary =
                                    Some(format!("[ESCALATED TO TIER-2] {cp}"));
                            } else {
                                cur_intent.status = IntentStatus::Exhausted;
                                cur_intent.attempt_count =
                                    cur_intent.attempt_count.saturating_add(1);
                                cur_intent.outcome_summary =
                                    Some(format!("[TIER-2 CHECKPOINT] {cp}"));
                            }
                        }
                        _ => {
                            cur_intent.status = IntentStatus::Completed;
                        }
                    }
                    if was_claimed_by_self {
                        let target_next = cur_intent.clone();
                        match store.settle_claimed_intent_cas(&ctx.actor_id, &intent_id, |next| {
                            *next = target_next.clone();
                        }) {
                            Ok(Some(st)) => {
                                settled_rev = st.revision;
                                settled = true;
                                break;
                            }
                            Ok(None) => {
                                return Err(format!(
                                    "intent '{intent_id}' is no longer claimed by '{}'",
                                    ctx.actor_id
                                ));
                            }
                            Err(holmes_kernel::Error::Conflict { .. }) => continue,
                            Err(e) => return Err(e.to_string()),
                        }
                    } else {
                        match store.append_event(
                            latest.revision,
                            ctx.actor,
                            &ctx.actor_id,
                            Event::IntentUpserted { intent: cur_intent },
                        ) {
                            Ok(st) => {
                                settled_rev = st.revision;
                                settled = true;
                                break;
                            }
                            Err(holmes_kernel::Error::Conflict { .. }) => continue,
                            Err(e) => return Err(e.to_string()),
                        }
                    }
                }
                if !settled {
                    return Err(format!(
                        "failed to settle intent '{intent_id}' due to concurrent ledger contention"
                    ));
                }
                Ok((
                    json!({
                        "intent_id": intent_id,
                        "outcome": outcome,
                        "revision": settled_rev,
                    }),
                    None,
                ))
            }

            "record_primitive" => {
                let cur_state = store.read_arc().map_err(|e| e.to_string())?;
                let raw_hashes = opt_str_set(&args, "artifact_hashes");
                let resolved_hashes = resolve_artifact_hashes(&cur_state, raw_hashes);
                // Agent-supplied `verified: true` is ONLY honored when grounded in real Case artifacts (#54.15).
                let verified = args
                    .get("verified")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                    && !resolved_hashes.is_empty()
                    && matches!(ctx.actor, ActorRole::Operator | ActorRole::Runtime);
                let prim = Primitive {
                    id: sanitize_slug_id(&req_str(&args, "id")?, "prim"),
                    kind: clip_utf8_bytes(&req_str(&args, "kind")?, 120),
                    target: clip_utf8_bytes(&req_str(&args, "target")?, 250),
                    summary: clip_utf8_bytes(&req_str(&args, "summary")?, 500),
                    conditions: opt_str_vec(&args, "conditions"),
                    artifact_hashes: resolved_hashes,
                    reusable_tool_id: opt_str(&args, "reusable_tool_id"),
                    verified,
                    recorded_at_revision: 0,
                    ..Primitive::default()
                };
                let state = store
                    .record_primitive(ctx.actor, &ctx.actor_id, prim)
                    .map_err(|e| e.to_string())?;
                Ok((json!({ "revision": state.revision }), None))
            }

            "invalidate_primitive" => {
                let cur_state = store.read_arc().map_err(|e| e.to_string())?;
                let primitive_id = opt_str(&args, "primitive_id")
                    .or_else(|| opt_str(&args, "id"))
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| "missing required string field 'primitive_id'".to_string())?;
                let reason = clip_utf8_bytes(&req_str(&args, "reason")?, 500);
                let resolved_hashes =
                    resolve_artifact_hashes(&cur_state, opt_str_set(&args, "artifact_hashes"));
                if resolved_hashes.is_empty() {
                    return Err(
                        "`invalidate_primitive` requires at least one valid 64-char Case `artifact_hashes` entry proving the primitive is falsified."
                            .into(),
                    );
                }
                let pre_bridged: BTreeSet<String> = cur_state
                    .gaps
                    .values()
                    .filter(|g| g.status == GapStatus::Bridged)
                    .map(|g| g.id.clone())
                    .collect();
                let pre_open_autochains: BTreeSet<String> = cur_state
                    .intents
                    .values()
                    .filter(|i| {
                        i.id.starts_with("int-autochain-") && i.status == IntentStatus::Open
                    })
                    .map(|i| i.id.clone())
                    .collect();
                let state = store
                    .invalidate_primitive(
                        ctx.actor,
                        &ctx.actor_id,
                        &primitive_id,
                        reason,
                        resolved_hashes,
                    )
                    .map_err(|e| e.to_string())?;
                let reopened_gaps: Vec<String> = pre_bridged
                    .into_iter()
                    .filter(|gid| {
                        state
                            .gaps
                            .get(gid)
                            .is_some_and(|g| g.status == GapStatus::Open)
                    })
                    .collect();
                let pruned_autochains: Vec<String> = pre_open_autochains
                    .into_iter()
                    .filter(|iid| {
                        state
                            .intents
                            .get(iid)
                            .is_some_and(|i| i.status == IntentStatus::Pruned)
                    })
                    .collect();
                let _ = self
                    .broker
                    .events()
                    .send(holmes_runtime::RuntimeEvent::CaseUpdated {
                        case_id: state.case_id.clone(),
                        revision: state.revision,
                    });
                Ok((
                    json!({
                        "revision": state.revision,
                        "primitive_id": primitive_id,
                        "invalidated": true,
                        "reopened_gaps": reopened_gaps,
                        "pruned_autochains": pruned_autochains,
                    }),
                    None,
                ))
            }

            "upsert_gap" => {
                let cur_state = store.read_arc().unwrap_or_default();
                let _ = resolve_artifact_hashes(&cur_state, opt_str_set(&args, "artifact_hashes"));
                let status = args
                    .get("status")
                    .cloned()
                    .and_then(|v| serde_json::from_value::<GapStatus>(v).ok())
                    .unwrap_or(GapStatus::Open);
                let gap = Gap {
                    id: sanitize_slug_id(&req_str(&args, "id")?, "gap"),
                    target: clip_utf8_bytes(&req_str(&args, "target")?, 250),
                    target_invariant_id: opt_str(&args, "target_invariant_id"),
                    description: clip_utf8_bytes(&req_str(&args, "description")?, 4000),
                    required_capability: clip_utf8_bytes(
                        &req_str(&args, "required_capability")?,
                        500,
                    ),
                    status,
                    bridged_by_primitive_ids: opt_str_set(&args, "bridged_by_primitive_ids"),
                    updated_at_revision: 0,
                };
                let state = store
                    .upsert_gap(ctx.actor, &ctx.actor_id, gap)
                    .map_err(|e| e.to_string())?;
                Ok((json!({ "revision": state.revision }), None))
            }

            "record_dead_end" => {
                let cur_state = store.read_arc().map_err(|e| e.to_string())?;
                let raw_hashes = opt_str_set(&args, "artifact_hashes");
                let resolved_hashes = resolve_artifact_hashes(&cur_state, raw_hashes);
                let raw_fp = clip_utf8_bytes(&req_str(&args, "fingerprint")?, 250);
                let raw_target = clip_utf8_bytes(&req_str(&args, "target")?, 250);
                let reason = clip_utf8_bytes(&req_str(&args, "reason")?, 500);
                let norm_target = holmes_kernel::normalize_web_origin_url(&raw_target)
                    .unwrap_or_else(|| raw_target.clone());
                let incoming_sig = structured_dead_end_signature(
                    &norm_target,
                    &raw_fp,
                    &reason,
                    &cur_state,
                    &resolved_hashes,
                );
                if let Some(existing_de) = cur_state.dead_ends.values().find(|d| {
                    d.fingerprint.eq_ignore_ascii_case(&raw_fp)
                        || (incoming_sig.is_some()
                            && structured_dead_end_signature(
                                &holmes_kernel::normalize_web_origin_url(&d.target)
                                    .unwrap_or_else(|| d.target.clone()),
                                &d.fingerprint,
                                &d.reason,
                                &cur_state,
                                &d.artifact_hashes,
                            ) == incoming_sig)
                }) {
                    let existing_fp = existing_de.fingerprint.clone();
                    let mut merged_arts = existing_de.artifact_hashes.clone();
                    let prev_len = merged_arts.len();
                    merged_arts.extend(resolved_hashes);
                    let final_rev = if merged_arts.len() > prev_len {
                        let mut updated_de = existing_de.clone();
                        updated_de.artifact_hashes = merged_arts;
                        store
                            .record_dead_end(ctx.actor, &ctx.actor_id, updated_de)
                            .map(|s| s.revision)
                            .unwrap_or(cur_state.revision)
                    } else {
                        cur_state.revision
                    };
                    return Ok((
                        json!({
                            "revision": final_rev,
                            "deduplicated": true,
                            "existing_fingerprint": existing_fp,
                            "auto_pruned_intents": Vec::<String>::new(),
                        }),
                        None,
                    ));
                }
                let de = DeadEnd {
                    fingerprint: raw_fp,
                    target: norm_target,
                    reason,
                    artifact_hashes: resolved_hashes,
                    recorded_at_revision: 0,
                };
                let state = store
                    .record_dead_end(ctx.actor, &ctx.actor_id, de.clone())
                    .map_err(|e| e.to_string())?;
                let pruned_intents = auto_prune_open_intents_for_dead_end(
                    store,
                    &de,
                    self.ablation.falsification_gate,
                );
                let final_rev = store
                    .read_arc()
                    .map(|s| s.revision)
                    .unwrap_or(state.revision);
                Ok((
                    json!({
                        "revision": final_rev,
                        "auto_pruned_intents": pruned_intents,
                    }),
                    None,
                ))
            }

            "record_cognition_note" => {
                let cur_state = store.read_arc().map_err(|e| e.to_string())?;
                let kind = args
                    .get("kind")
                    .cloned()
                    .and_then(|v| serde_json::from_value::<NoteKind>(v).ok())
                    .filter(|k| match k {
                        NoteKind::OperatorHint => ctx.actor == ActorRole::Operator,
                        NoteKind::Strategy | NoteKind::Modeling | NoteKind::Learning => true,
                        NoteKind::IntentCalibration => false,
                    })
                    .unwrap_or(NoteKind::Modeling);
                let note_id = opt_str(&args, "id")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .map(|raw| sanitize_slug_id(&raw, "note"))
                    .unwrap_or_else(|| {
                        format!("note-{}", &Uuid::new_v4().simple().to_string()[..10])
                    });
                let target = opt_str(&args, "target")
                    .map(|s| clip_utf8_bytes(s.trim(), 256))
                    .filter(|s| !s.is_empty());
                let raw_content = req_str(&args, "content")?;
                let content = clip_utf8_bytes(raw_content.trim(), holmes_kernel::MAX_TEXT_BYTES);
                if content.is_empty() {
                    return Err("record_cognition_note `content` cannot be empty".into());
                }
                let artifact_hashes =
                    resolve_artifact_hashes(&cur_state, opt_str_set(&args, "artifact_hashes"));
                let note = CognitionNote {
                    id: note_id.clone(),
                    kind,
                    target,
                    content,
                    artifact_hashes,
                    calibrated_confirmed: None,
                    recorded_at_revision: 0,
                };
                let state = store
                    .record_note(ctx.actor, &ctx.actor_id, note)
                    .map_err(|e| e.to_string())?;
                let _ = self
                    .broker
                    .events()
                    .send(holmes_runtime::RuntimeEvent::CaseUpdated {
                        case_id: state.case_id.clone(),
                        revision: state.revision,
                    });
                Ok((
                    json!({
                        "revision": state.revision,
                        "id": note_id,
                    }),
                    None,
                ))
            }

            "record_note" => {
                let cur_state = store.read_arc().unwrap_or_default();
                let kind = args
                    .get("kind")
                    .cloned()
                    .and_then(|v| serde_json::from_value::<NoteKind>(v).ok())
                    .filter(|k| !matches!(k, NoteKind::OperatorHint | NoteKind::IntentCalibration))
                    .unwrap_or(NoteKind::Learning);
                let note = CognitionNote {
                    id: opt_str(&args, "id").unwrap_or_else(|| {
                        format!("note-{}", &Uuid::new_v4().simple().to_string()[..10])
                    }),
                    kind,
                    target: opt_str(&args, "target"),
                    content: req_str(&args, "content")?,
                    artifact_hashes: resolve_artifact_hashes(
                        &cur_state,
                        opt_str_set(&args, "artifact_hashes"),
                    ),
                    calibrated_confirmed: None,
                    recorded_at_revision: 0,
                };
                let state = store
                    .record_note(ctx.actor, &ctx.actor_id, note)
                    .map_err(|e| e.to_string())?;
                Ok((json!({ "revision": state.revision }), None))
            }

            "set_focus_targets" => {
                if !matches!(
                    ctx.actor,
                    ActorRole::Lead | ActorRole::Operator | ActorRole::Runtime
                ) {
                    return Err(
                        "only Lead or Operator may update Case focus_targets via `set_focus_targets`"
                            .into(),
                    );
                }
                let reason = clip_utf8_bytes(&req_str(&args, "reason")?, 480);
                let raw_targets: Vec<String> = args
                    .get("targets")
                    .and_then(Value::as_array)
                    .ok_or_else(|| "missing array argument 'targets'".to_string())?
                    .iter()
                    .filter_map(Value::as_str)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();

                let cur_state = store.read_arc().map_err(|e| e.to_string())?;
                for ft in &raw_targets {
                    if !cur_state.is_focus_target_within_scope(ft) {
                        return Err(format!(
                            "focus target '{ft}' is outside authorized Case Scope (set_focus_targets can ONLY narrow/re-focus within already-authorized Case targets: {:?})",
                            cur_state.targets.keys().collect::<Vec<_>>()
                        ));
                    }
                }

                let mut state = store
                    .update_focus_targets(ctx.actor, &ctx.actor_id, raw_targets, &reason)
                    .map_err(|e| e.to_string())?;

                let pause_out_of_focus = args
                    .get("pause_out_of_focus_intents")
                    .and_then(Value::as_bool)
                    .unwrap_or(!state.focus_targets.is_empty());

                let mut deferred_intent_ids = Vec::new();
                let mut deferred_scopes = BTreeSet::new();
                if pause_out_of_focus && !state.focus_targets.is_empty() {
                    let out_of_focus_open: Vec<Intent> = state
                        .intents
                        .values()
                        .filter(|i| {
                            i.status == IntentStatus::Open && state.is_intent_out_of_focus(i)
                        })
                        .cloned()
                        .collect();
                    for mut intent in out_of_focus_open {
                        if let Some(ref t) = intent.target {
                            deferred_scopes.insert(t.clone());
                        }
                        intent.status = IntentStatus::Pruned;
                        intent.claimed_by = None;
                        intent.lease_expires_at_ms = None;
                        intent.prune_reason = Some(clip_utf8_bytes(
                            &format!(
                                "Deferred by set_focus_targets ({}): outside active focus [{}]",
                                reason,
                                state.focus_targets.join(", ")
                            ),
                            480,
                        ));
                        if let Ok(next_st) =
                            store.upsert_intent(ctx.actor, &ctx.actor_id, intent.clone())
                        {
                            deferred_intent_ids.push(intent.id);
                            state = next_st;
                        }
                    }
                }

                let mut recorded_deferral_id: Option<String> = None;
                if !deferred_intent_ids.is_empty() {
                    let now = holmes_kernel::unix_millis();
                    let def_id = format!(
                        "def-focus-{}",
                        sanitize_slug_id(&state.focus_targets.join("-"), "scope")
                    );
                    let affected_scope = if deferred_scopes.is_empty() {
                        format!("{} intent(s) outside focus", deferred_intent_ids.len())
                    } else {
                        clip_utf8_bytes(
                            &deferred_scopes.into_iter().collect::<Vec<_>>().join(", "),
                            480,
                        )
                    };
                    let deferral = holmes_kernel::DeferredDirection {
                        id: def_id.clone(),
                        workstream: clip_utf8_bytes(
                            &format!(
                                "Out-of-focus target intents (focused onto [{}])",
                                state.focus_targets.join(", ")
                            ),
                            240,
                        ),
                        kind: holmes_kernel::DeferralKind::Deprioritized,
                        reason: reason.clone(),
                        affected_scope,
                        related_intent_ids: deferred_intent_ids.clone(),
                        actor: ctx.actor,
                        created_at_ms: now,
                        updated_at_ms: now,
                        resolved: false,
                    };
                    if let Ok(next_st) =
                        store.record_deferred_direction(ctx.actor, &ctx.actor_id, deferral)
                    {
                        recorded_deferral_id = Some(def_id);
                        state = next_st;
                    }
                }

                let _ = self.broker.events().send(RuntimeEvent::CaseUpdated {
                    case_id: state.case_id.clone(),
                    revision: state.revision,
                });
                Ok((
                    json!({
                        "revision": state.revision,
                        "focus_targets": state.focus_targets,
                        "pause_out_of_focus_intents": pause_out_of_focus,
                        "deferred_intents": deferred_intent_ids,
                        "deferral_id": recorded_deferral_id,
                    }),
                    None,
                ))
            }

            "defer_direction" => {
                let workstream = clip_utf8_bytes(&req_str(&args, "workstream")?, 240);
                let reason = clip_utf8_bytes(&req_str(&args, "reason")?, 480);
                let affected_scope = clip_utf8_bytes(&req_str(&args, "affected_scope")?, 480);
                let kind: holmes_kernel::DeferralKind = match args.get("kind").cloned() {
                    Some(v) if !v.is_null() => serde_json::from_value(v)
                        .map_err(|e| format!("invalid deferral kind: {e}"))?,
                    _ => holmes_kernel::DeferralKind::Deprioritized,
                };
                let resolved = args
                    .get("resolved")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let related_intent_ids: Vec<String> = opt_str_vec(&args, "related_intent_ids")
                    .into_iter()
                    .filter(|id| !id.trim().is_empty() && id.len() <= 128)
                    .take(128)
                    .collect();
                let id = opt_str(&args, "id")
                    .map(|raw| sanitize_slug_id(&raw, "def"))
                    .unwrap_or_else(|| format!("def-{}", sanitize_slug_id(&workstream, "dir")));
                let now = holmes_kernel::unix_millis();
                let deferral = holmes_kernel::DeferredDirection {
                    id: id.clone(),
                    workstream: workstream.clone(),
                    kind,
                    reason: reason.clone(),
                    affected_scope: affected_scope.clone(),
                    related_intent_ids,
                    actor: ctx.actor,
                    created_at_ms: now,
                    updated_at_ms: now,
                    resolved,
                };
                let state = store
                    .record_deferred_direction(ctx.actor, &ctx.actor_id, deferral.clone())
                    .map_err(|e| e.to_string())?;
                let _ = self.broker.events().send(RuntimeEvent::CaseUpdated {
                    case_id: state.case_id.clone(),
                    revision: state.revision,
                });
                let mut chat_notified = false;
                if !resolved {
                    let chat_role = if ctx.actor == ActorRole::Lead {
                        holmes_kernel::ChatRole::Lead
                    } else {
                        holmes_kernel::ChatRole::System
                    };
                    let notice_text = format!(
                        "⏸ **【方向搁置/降级通告】**\n- **决定**：将「{}」标记为 `{}`（`{}`）\n- **原因**：{}\n- **影响范围**：{}\n如需立即恢复或优先推进该方向，请随时在对话中指示。",
                        deferral.workstream,
                        deferral.kind.zh_label(),
                        deferral.kind.as_str(),
                        deferral.reason,
                        deferral.affected_scope
                    );
                    let msg = holmes_kernel::ChatMessage {
                        id: format!("msg-{}", &Uuid::new_v4().simple().to_string()[..12]),
                        role: chat_role,
                        content: notice_text,
                        steering: false,
                        timestamp_ms: now,
                        artifact_hashes: BTreeSet::new(),
                    };
                    if let Ok(st_chat) = store.record_chat(ctx.actor, &ctx.actor_id, msg.clone()) {
                        let _ = self.broker.events().send(RuntimeEvent::ChatMessage {
                            case_id: st_chat.case_id.clone(),
                            message: msg,
                        });
                        chat_notified = true;
                    }
                }
                Ok((
                    json!({
                        "deferred_id": id,
                        "workstream": workstream,
                        "kind": kind,
                        "resolved": resolved,
                        "operator_notified": chat_notified,
                        "revision": state.revision,
                    }),
                    None,
                ))
            }
            other => Err(format!("unknown tool '{other}'")),
        }
    }
}

pub(super) fn parse_discovered_target(
    raw: &str,
    kind_hint: Option<&str>,
    exclude_hosts: Vec<String>,
) -> std::result::Result<TargetSpec, String> {
    let val = raw.trim();
    if val.is_empty() {
        return Err("discovered asset value cannot be empty".into());
    }
    let kind = match kind_hint {
        Some(k) => k,
        None if val.starts_with("http://") || val.starts_with("https://") => "web_origin",
        None if val.starts_with("*.") => "domain_wildcard",
        None if val.contains('/') => "cidr",
        None => "host_port",
    };
    let target = match kind {
        "web_origin" => {
            let normalized = if val.starts_with("http://") || val.starts_with("https://") {
                val.trim_end_matches('/').to_string()
            } else {
                format!("https://{}", val.trim_end_matches('/'))
            };
            // Strip any accidental path/query down to pure origin so validation succeeds cleanly.
            let parsed = reqwest::Url::parse(&normalized)
                .map_err(|e| format!("invalid web_origin '{val}': {e}"))?;
            let host = parsed
                .host_str()
                .ok_or_else(|| format!("missing host in web_origin '{val}'"))?;
            let origin = match parsed.port() {
                Some(p) => format!("{}://{host}:{p}", parsed.scheme()),
                None => format!("{}://{host}", parsed.scheme()),
            };
            TargetSpec::WebOrigin {
                origin,
                notes: None,
            }
        }
        "domain_wildcard" => {
            let pattern = if val.starts_with("*.") {
                val.to_ascii_lowercase()
            } else {
                format!("*.{}", val.trim_start_matches('.').to_ascii_lowercase())
            };
            TargetSpec::DomainWildcard {
                pattern,
                exclude_hosts,
                notes: None,
            }
        }
        "cidr" => TargetSpec::Cidr {
            cidr: val.to_string(),
            notes: None,
        },
        "host_port" => {
            if let Some(rest) = val.strip_prefix('[')
                && let Some(end) = rest.find(']')
            {
                let host = rest[..end].to_string();
                let port = rest[end + 1..]
                    .strip_prefix(':')
                    .and_then(|p| p.parse::<u16>().ok());
                TargetSpec::HostPort {
                    host,
                    port,
                    protocol: None,
                }
            } else if let Some((h, p)) = val.rsplit_once(':')
                && !h.contains(':')
                && let Ok(port) = p.parse::<u16>()
            {
                TargetSpec::HostPort {
                    host: h.to_string(),
                    port: Some(port),
                    protocol: None,
                }
            } else {
                TargetSpec::HostPort {
                    host: val.to_string(),
                    port: None,
                    protocol: None,
                }
            }
        }
        other => {
            return Err(format!(
                "unsupported discovered asset kind '{other}' (allowed: web_origin, domain_wildcard, host_port, cidr)"
            ));
        }
    };
    target.validate().map_err(|e| e.to_string())?;
    Ok(target)
}

pub(super) fn detect_census_or_retest_churn_intent(
    id: &str,
    title: &str,
    desc: &str,
) -> Option<String> {
    let id_title_lc = format!("{id} {title}").to_ascii_lowercase();
    let full_lc = format!("{id_title_lc} {desc}").to_ascii_lowercase();

    // 1. Block Strategist from asking exploratory Workers to promote existing Candidate findings to Verified!
    let is_retest_promote = id_title_lc.contains("promote-verify")
        || id_title_lc.contains("promote-artifact")
        || id_title_lc.contains("promote-ledger")
        || id_title_lc.contains("status-promote")
        || full_lc.contains("candidate→verified")
        || full_lc.contains("candidate->verified")
        || (id_title_lc.contains("promote") && id_title_lc.contains("finding-"));
    if is_retest_promote {
        return Some(
            "Rejected by Retest-Isolation Gate: Swarm Workers cannot promote existing `Candidate` findings to `Verified` (Truth Gate #2 `Verifier` & `Curator` own finding verification/repair). Schedule net-new attack surfaces or emit 0 intents instead!"
                .into(),
        );
    }

    // 2. Block academic population census / statistical quantification / offline set-join churn on known bugs!
    let is_census = id_title_lc.contains("census")
        || id_title_lc.contains("普查")
        || id_title_lc.contains("offline quantification")
        || id_title_lc.contains("离线量化")
        || id_title_lc.contains("offline join")
        || id_title_lc.contains("离线关联")
        || id_title_lc.contains("cost-factor census")
        || id_title_lc.contains("quantify admin-class");
    if is_census {
        return Some(
            "Rejected by Anti-Census Gate (One-Proof-Per-Root-Cause): once a vulnerability class/endpoint is proven with a reproducible sample, do NOT schedule statistical census, population counting, or offline set-join tasks. Pivot to untested endpoints, deeper exploitation chains, or unmet Operator Goals!"
                .into(),
        );
    }
    None
}

pub(super) fn intent_semantic_tokens(title: &str, description: &str) -> BTreeSet<String> {
    const BOILERPLATE: &[&str] = &[
        "known",
        "facts",
        "tool",
        "session",
        "tool/session",
        "single",
        "mandate",
        "scope",
        "deliverable",
        "verify",
        "test",
        "probe",
        "check",
        "endpoint",
        "endpoints",
        "target",
        "intent",
        "artifact",
        "propose_finding",
        "hypothesis",
    ];
    let combined = format!("{title} {description}").to_lowercase();
    let mut out = BTreeSet::new();
    for raw in combined.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '|' | ',' | ';' | '(' | ')' | '[' | ']' | '\'' | '"' | '`'
            )
    }) {
        let tok = raw
            .trim_start_matches([':', '.', '!', '?', '#', '-', '='])
            .trim_end_matches([':', '.', '!', '?', '#', '-', '=', '/']);
        if tok.is_empty() || BOILERPLATE.contains(&tok) {
            continue;
        }
        if !tok.chars().any(|c| c.is_alphanumeric()) {
            continue;
        }
        let is_route_path = tok.starts_with('/') && tok.len() >= 2;
        if is_route_path || tok.len() >= 4 {
            out.insert(tok.to_string());
        }
    }
    out
}

pub(super) fn jaccard_similarity(a: &BTreeSet<String>, b: &BTreeSet<String>) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    let inter = a.intersection(b).count();
    let union = a.union(b).count();
    if union == 0 {
        0.0
    } else {
        inter as f64 / union as f64
    }
}

pub(super) fn resolve_or_canonicalize_risk_surface_key(
    state: &CaseState,
    raw_surface_key: &str,
    artifact_hashes: &BTreeSet<String>,
) -> std::result::Result<String, String> {
    let trimmed = raw_surface_key.trim();
    if trimmed.is_empty() {
        return Err("record_risk_coverage requires a non-empty `surface_key`".into());
    }
    if let Some(canon) = state.canonicalize_surface_spec(trimmed, None) {
        return Ok(canon);
    }
    // Auto-snap from cited wire observation(s) when all cited artifacts point to one endpoint!
    let mut obs_surfaces: BTreeSet<String> = BTreeSet::new();
    for h in artifact_hashes {
        if let Some(obs) = state.obs_by_artifact.get(h) {
            obs_surfaces.insert(format!("{}{}", obs.origin, obs.path_template));
        }
    }
    if obs_surfaces.len() == 1 {
        return Ok(obs_surfaces.pop_first().unwrap());
    }
    // Support explicit origin-wide scope slugs (`cors`, `jwt`, `headers`, `graphql`, `tls`, `bundle`).
    let lc = trimmed.to_ascii_lowercase();
    let is_origin_scope_slug = [
        "cors",
        "jwt",
        "authn",
        "session",
        "tls",
        "header",
        "csp",
        "graphql",
        "bundle",
        "sourcemap",
        "origin",
        "global",
    ]
    .iter()
    .any(|kw| lc.contains(kw));
    if is_origin_scope_slug {
        let slug: String = lc
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .take(48)
            .collect();
        if let Some(orig) = state
            .focus_targets
            .iter()
            .find_map(|ft| holmes_kernel::normalize_web_origin_url(ft))
            .or_else(|| state.endpoints.values().next().map(|n| n.origin.clone()))
        {
            return Ok(format!("{orig}::{}", slug.trim_matches('_')));
        }
    }
    // Preserve compatibility when no endpoint ledger routes exist yet on the Case (e.g. cold unit tests),
    // provided the key is a clean slug/identifier without whitespace prose.
    if state.endpoints.is_empty() || !trimmed.contains(char::is_whitespace) {
        return Ok(trimmed.to_string());
    }
    let suggestions: Vec<String> = state
        .endpoints
        .values()
        .take(6)
        .map(|n| format!("{}{}", n.origin, n.path_template))
        .collect();
    Err(format!(
        "record_risk_coverage `surface_key` '{}' could not be resolved to an endpoint template (`[METHOD ]http(s)://origin/path_template`) or origin scope (`http(s)://origin::scope`). Known endpoints include: [{}]",
        trimmed,
        suggestions.join(", ")
    ))
}

pub(super) fn structured_dead_end_signature(
    norm_target: &str,
    fingerprint: &str,
    reason: &str,
    state: &CaseState,
    artifact_hashes: &BTreeSet<String>,
) -> Option<(String, String, &'static str)> {
    let combined_lc = format!("{fingerprint} {reason}").to_ascii_lowercase();
    let blocker = if combined_lc.contains("waf")
        || combined_lc.contains("429")
        || combined_lc.contains("rate limit")
    {
        "waf_or_ratelimit"
    } else if combined_lc.contains("405") || combined_lc.contains("method not allowed") {
        "http_405"
    } else if combined_lc.contains("404") || combined_lc.contains("not found") {
        "http_404"
    } else if combined_lc.contains("401")
        || combined_lc.contains("403")
        || combined_lc.contains("auth wall")
        || combined_lc.contains("unauthenticated")
        || combined_lc.contains("unauthorized")
        || combined_lc.contains("前置认证")
    {
        "auth_wall"
    } else {
        return None;
    };

    // Extract canonical path template from cited wire observation first, else from `/path` token in text,
    // else collapse origin-wide pre-auth walls onto `origin::auth_wall`.
    for h in artifact_hashes {
        if let Some(obs) = state.obs_by_artifact.get(h) {
            return Some((
                obs.origin.to_ascii_lowercase(),
                obs.path_template.to_ascii_lowercase(),
                blocker,
            ));
        }
    }
    for tok in fingerprint
        .split_whitespace()
        .chain(reason.split_whitespace())
    {
        let clean = tok.trim_matches(|c: char| {
            matches!(c, '\'' | '"' | '`' | ',' | ';' | '(' | ')' | '[' | ']')
        });
        if clean.starts_with('/') && clean.len() > 1 {
            let path_only = clean
                .split('?')
                .next()
                .unwrap_or(clean)
                .trim_end_matches('/');
            let tmpl = holmes_kernel::endpoint_path_template(path_only).to_ascii_lowercase();
            return Some((norm_target.to_ascii_lowercase(), tmpl, blocker));
        }
    }
    if blocker == "auth_wall" {
        return Some((
            norm_target.to_ascii_lowercase(),
            "origin::auth_wall".to_string(),
            blocker,
        ));
    }
    None
}

pub(super) fn canonical_route_atoms_for_intent(
    state: &CaseState,
    target: Option<&str>,
) -> BTreeSet<String> {
    let Some(raw) = target.map(str::trim).filter(|s| !s.is_empty() && *s != "*") else {
        return BTreeSet::new();
    };
    let mut out = BTreeSet::new();
    for atom in holmes_kernel::projection::split_target_spec_atoms(raw) {
        if let Some(canon) = state.canonicalize_surface_spec(atom, None) {
            // Only treat atoms containing a concrete route path (beyond bare `scheme://host[:port]`)
            // as route-level keys so broad origin-wide Explore/Chain intents are not falsely merged.
            let has_route_path = if let Some(idx) = canon.find("://") {
                canon[idx + 3..].contains('/')
            } else {
                canon.contains('/')
            };
            if has_route_path {
                out.insert(canon);
            }
        }
    }
    out
}

pub(super) fn infer_intent_risk_area<'a>(
    explicit_risk_area: Option<&'a str>,
    title: &str,
) -> Option<&'a str> {
    if let Some(ra) = explicit_risk_area {
        return Some(ra);
    }
    let t = title.to_ascii_lowercase();
    if t.contains("idor") || t.contains("bola") || t.contains("bac") || t.contains("cross-tenant") {
        Some("idor_bac")
    } else if t.contains("sqli") || t.contains("sql injection") {
        Some("sqli")
    } else if t.contains("xss") {
        Some("xss")
    } else if t.contains("ssrf") {
        Some("ssrf")
    } else if t.contains("mass assignment") {
        Some("mass_assignment")
    } else if t.contains("cors") {
        Some("cors_misconfig")
    } else {
        None
    }
}

pub(super) fn find_coalescable_active_intent(
    state: &CaseState,
    incoming_id: &str,
    kind: IntentKind,
    target: Option<&str>,
    risk_area: Option<&str>,
    source_primitive_ids: &BTreeSet<String>,
    explicit_delta: Option<&str>,
) -> Option<String> {
    if matches!(kind, IntentKind::Explore | IntentKind::Verify) {
        return None;
    }
    if matches!(
        explicit_delta,
        Some("new_role" | "new_mechanism" | "state_change" | "operator")
    ) {
        return None;
    }
    let cand_atoms = canonical_route_atoms_for_intent(state, target);
    if cand_atoms.is_empty() {
        return None;
    }
    for ex in state.intents.values() {
        if ex.id == incoming_id
            || !matches!(ex.status, IntentStatus::Open | IntentStatus::Claimed)
            || ex.kind != kind
            || ex.source_primitive_ids != *source_primitive_ids
            || ex.risk_area.as_deref() != risk_area
        {
            continue;
        }
        let ex_atoms = canonical_route_atoms_for_intent(state, ex.target.as_deref());
        if ex_atoms == cand_atoms {
            return Some(ex.id.clone());
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
pub(super) fn check_closed_surface_intent_guard(
    state: &CaseState,
    kind: IntentKind,
    target: Option<&str>,
    explicit_risk_area: Option<&str>,
    title: &str,
    source_primitive_ids: &BTreeSet<String>,
    explicit_delta: Option<&str>,
    explicit_delta_reason: Option<&str>,
) -> Option<String> {
    if matches!(kind, IntentKind::Explore | IntentKind::Verify) {
        return None;
    }
    if matches!(
        explicit_delta,
        Some(
            "new_role"
                | "new_primitive"
                | "new_mechanism"
                | "state_change"
                | "transient"
                | "operator"
                | "verification"
        )
    ) {
        // Require `new_primitive` to actually reference at least one active verified primitive;
        // other non-initial deltas (`new_mechanism`, `new_role`, `state_change`, `transient`, `operator`) pass.
        if explicit_delta != Some("new_primitive")
            || source_primitive_ids.iter().any(|pid| {
                state
                    .primitives
                    .get(pid)
                    .is_some_and(|p| !p.invalidated && p.verified)
            })
            || explicit_delta_reason.is_some()
        {
            return None;
        }
    }
    let area = infer_intent_risk_area(explicit_risk_area, title)?;
    let cand_atoms = canonical_route_atoms_for_intent(state, target);
    if cand_atoms.is_empty() {
        return None;
    }

    let mut max_closed_rev = 0u64;
    let mut closing_evidence: BTreeSet<String> = BTreeSet::new();
    let mut closing_keys: Vec<String> = Vec::new();

    for atom in &cand_atoms {
        let stripped_atom = atom
            .split_once(char::is_whitespace)
            .map(|(_, rest)| rest)
            .unwrap_or(atom.as_str());
        let matched_rc = state.risk_coverage.values().find(|rc| {
            if !rc.risk_area.eq_ignore_ascii_case(area)
                || !matches!(
                    rc.outcome,
                    RiskCoverageOutcome::NoIssueObserved
                        | RiskCoverageOutcome::RuledOut
                        | RiskCoverageOutcome::NotApplicable
                        | RiskCoverageOutcome::Reported
                )
                || (rc.artifact_hashes.is_empty() && rc.finding_id.is_none())
            {
                return false;
            }
            let rc_canon = state
                .canonicalize_surface_spec(&rc.surface_key, None)
                .unwrap_or_else(|| rc.surface_key.trim().to_string());
            let rc_stripped = rc_canon
                .split_once(char::is_whitespace)
                .map(|(_, rest)| rest)
                .unwrap_or(rc_canon.as_str());
            rc_canon.eq_ignore_ascii_case(atom) || rc_stripped.eq_ignore_ascii_case(stripped_atom)
        })?;
        max_closed_rev = max_closed_rev.max(matched_rc.updated_at_revision);
        closing_keys.push(matched_rc.canonical_key());
        for h in matched_rc.artifact_hashes.iter().take(2) {
            closing_evidence.insert(h.chars().take(12).collect());
        }
        if let Some(ref fid) = matched_rc.finding_id {
            closing_evidence.insert(format!("finding:{fid}"));
        }
    }

    // Kernel auto-delta check: did any verified Primitive or new authenticated wire role appear AFTER `max_closed_rev`?
    let has_newer_verified_prim = state.primitives.values().any(|p| {
        !p.invalidated
            && p.verified
            && (p.recorded_at_revision > max_closed_rev
                || source_primitive_ids.contains(&p.id) && p.recorded_at_revision >= max_closed_rev)
    });
    if has_newer_verified_prim {
        return None;
    }
    let has_newer_auth_role = state.endpoints.values().any(|n| {
        n.methods.values().any(|m| {
            m.vectors.values().any(|v| {
                v.roles.iter().any(|(r, out)| {
                    !holmes_kernel::is_synthetic_role(r)
                        && out.on_wire
                        && out.first_seen_revision > max_closed_rev
                })
            })
        })
    });
    if has_newer_auth_role {
        return None;
    }

    let ev_list: Vec<String> = closing_evidence.into_iter().collect();
    Some(format!(
        "Closed-surface duplicate blocked: target surface(s) [{}] are already closed with evidenced conclusions (rev r{}, evidence=[{}]) and no newer verified Primitive or new role appeared since closure. Supply `delta` (`new_mechanism | state_change | new_role | new_primitive`) only if testing a distinct mechanism or state mutation.",
        closing_keys.join(", "),
        max_closed_rev,
        ev_list.join(", ")
    ))
}

#[allow(clippy::too_many_arguments)]
pub fn detect_semantic_duplicate_intent(
    state: &CaseState,
    actor: ActorRole,
    intent_id: &str,
    kind: IntentKind,
    target: Option<&str>,
    title: &str,
    description: &str,
    source_primitive_ids: &BTreeSet<String>,
) -> Option<String> {
    if actor != ActorRole::Strategist || state.intents.contains_key(intent_id) {
        return None;
    }
    let cand_tokens = intent_semantic_tokens(title, description);
    if cand_tokens.len() < 3 {
        return None;
    }
    let normalize_target = |raw_opt: Option<&str>| -> String {
        let raw = raw_opt
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("*");
        let trimmed = raw.trim_end_matches('/');
        if trimmed.is_empty() {
            "*".to_string()
        } else {
            trimmed.to_ascii_lowercase()
        }
    };
    let cand_tgt = normalize_target(target);

    let mut settled_same_surface = 0usize;
    let mut no_verdict_exhausted = 0usize;
    let mut sample_settled_id = String::new();
    for ex in state.intents.values() {
        if ex.status == IntentStatus::Pruned {
            continue;
        }
        if normalize_target(ex.target.as_deref()) != cand_tgt {
            continue;
        }
        if ex.source_primitive_ids != *source_primitive_ids {
            continue;
        }
        let ex_tokens = intent_semantic_tokens(&ex.title, &ex.description);
        if ex_tokens.is_empty() {
            continue;
        }
        let sim = jaccard_similarity(&cand_tokens, &ex_tokens);
        if sim < 0.72 {
            continue;
        }
        match ex.status {
            IntentStatus::Open | IntentStatus::Claimed if ex.kind == kind => {
                return Some(format!(
                    "Semantic duplicate intent blocked: active intent '{}' ({:?}) already covers this target surface with identical capabilities.",
                    ex.id, ex.status
                ));
            }
            IntentStatus::Completed | IntentStatus::Exhausted => {
                if let Some(ref sv) = ex.settlement_verdict {
                    if matches!(
                        sv,
                        holmes_kernel::SettlementVerdict::Narrowed { .. }
                            | holmes_kernel::SettlementVerdict::Broken { .. }
                    ) {
                        if sample_settled_id.is_empty() {
                            sample_settled_id = ex.id.clone();
                        }
                        settled_same_surface += 1;
                    }
                } else if ex.status == IntentStatus::Completed {
                    if sample_settled_id.is_empty() {
                        sample_settled_id = ex.id.clone();
                    }
                    settled_same_surface += 1;
                } else {
                    if sample_settled_id.is_empty() {
                        sample_settled_id = ex.id.clone();
                    }
                    no_verdict_exhausted += 1;
                }
            }
            _ => {}
        }
    }
    if settled_same_surface >= 2
        || no_verdict_exhausted >= 2
        || (settled_same_surface + no_verdict_exhausted) >= 2
    {
        return Some(format!(
            "Diminishing-returns churn guard: >= 2 prior settled intents (e.g. '{}') already tested this exact surface without new source_primitive_ids; pivot to a distinct attack surface or new hypothesis.",
            sample_settled_id
        ));
    }
    None
}

/// The first finished intent that a new intent's handoff names by id. Planners are
/// told to dispatch continuations for `Exhausted` intents and routinely quote the id
/// in the description; linking it here means the capsule follows even when the model
/// forgets `parent_intent_id`.
pub(super) fn auto_link_parent(
    state: Option<&holmes_kernel::CaseState>,
    intent_id: &str,
    title: &str,
    description: &str,
) -> Option<String> {
    let state = state?;
    let hay = format!("{title} {description}");
    hay.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_')))
        .filter(|token| token.len() >= 6 && *token != intent_id)
        .find_map(|token| {
            state.intents.get(token).and_then(|target| {
                matches!(
                    target.status,
                    IntentStatus::Exhausted
                        | IntentStatus::Completed
                        | IntentStatus::Pruned
                        | IntentStatus::Merged
                )
                .then(|| token.to_string())
            })
        })
}

pub(super) fn contains_exact_host_token(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    let hay = haystack.to_ascii_lowercase();
    let ndl = needle.to_ascii_lowercase();
    let hb = hay.as_bytes();
    let nb = ndl.as_bytes();
    if nb.len() > hb.len() {
        return false;
    }
    let is_host_char = |b: u8| b.is_ascii_alphanumeric() || b == b'.' || b == b'-';
    let mut pos = 0usize;
    while let Some(rel) = hay[pos..].find(&ndl) {
        let idx = pos + rel;
        let end = idx + nb.len();
        let left_ok = idx == 0 || !is_host_char(hb[idx - 1]);
        let right_ok = end == hb.len() || !is_host_char(hb[end]);
        if left_ok && right_ok {
            return true;
        }
        pos = idx + 1;
    }
    false
}

pub(super) fn parse_ipv4_cidr_spec(raw: &str) -> Option<(u32, u8)> {
    let trimmed = raw.trim().strip_prefix("cidr:").unwrap_or(raw.trim());
    let (ip_str, pref_str) = trimmed.split_once('/')?;
    let ip: std::net::Ipv4Addr = ip_str.trim().parse().ok()?;
    let prefix: u8 = pref_str.trim().parse().ok()?;
    if prefix > 32 {
        return None;
    }
    let mask = if prefix == 0 {
        0u32
    } else {
        u32::MAX << (32 - prefix)
    };
    Some((u32::from(ip) & mask, prefix))
}

pub(super) fn extract_ipv4_tokens(text: &str) -> Vec<std::net::Ipv4Addr> {
    let mut out = Vec::new();
    for tok in text.split(|c: char| !c.is_ascii_digit() && c != '.') {
        let trimmed = tok.trim_matches('.');
        if trimmed.matches('.').count() == 3
            && let Ok(ip) = trimmed.parse::<std::net::Ipv4Addr>()
        {
            out.push(ip);
        }
    }
    out
}

pub(super) fn state_has_host_touch(st: &holmes_kernel::CaseState, host_or_ip: &str) -> bool {
    st.executions.values().any(|r| {
        matches!(
            r.status,
            holmes_kernel::ExecutionStatus::Succeeded | holmes_kernel::ExecutionStatus::Failed
        ) && (r
            .target
            .as_deref()
            .is_some_and(|t| contains_exact_host_token(t, host_or_ip))
            || contains_exact_host_token(&r.args_preview, host_or_ip))
    }) || st.endpoints.values().any(|n| {
        n.methods.values().any(|m| m.request_count > 0)
            && contains_exact_host_token(&n.origin, host_or_ip)
    }) || st
        .dead_ends
        .values()
        .any(|d| contains_exact_host_token(&d.target, host_or_ip))
}

/// Enforce `#91` Item 5: refuse non-Operator `status="pruned"` on an untouched initial seed
/// (`int-seed-*` / `int-origin-baseline-*`) or zero-attempt root `Explore` intent when no
/// on-wire execution, endpoint observation, or same-target `DeadEnd` exists yet.
pub(super) fn zero_touch_seed_prune_violation(
    st: &holmes_kernel::CaseState,
    ex: &Intent,
    title: &str,
    description: &str,
    target_opt: Option<&str>,
) -> Option<String> {
    let is_protected_seed = ex.id.starts_with("int-seed-")
        || ex.id.starts_with("int-origin-baseline-")
        || (ex.attempt_count == 0
            && ex.kind == IntentKind::Explore
            && ex.parent_intent_id.is_none());
    if !is_protected_seed {
        return None;
    }
    let tgt_key = target_opt.map(str::trim).filter(|s| !s.is_empty())?;
    // Operator hard bans are always allowed to prune immediately.
    if violates_operator_ban_directives(st, &ex.id, title, description).is_some()
        || hard_ban_reason_in_text(st, &format!("{} {title} {tgt_key}", ex.id)).is_some()
    {
        return None;
    }
    if ex.attempt_count > 0 || !ex.evidence_artifact_hashes.is_empty() {
        return None;
    }
    if st.executions.values().any(|r| {
        matches!(
            r.status,
            holmes_kernel::ExecutionStatus::Succeeded | holmes_kernel::ExecutionStatus::Failed
        ) && r.intent_id.as_deref() == Some(ex.id.as_str())
    }) {
        return None;
    }
    if st
        .dead_ends
        .values()
        .any(|d| d.target.eq_ignore_ascii_case(tgt_key))
    {
        return None;
    }

    let cidr_str_opt = match st.targets.get(tgt_key) {
        Some(TargetSpec::Cidr { cidr, .. }) => Some(cidr.as_str()),
        _ => None,
    }
    .or(Some(tgt_key));

    if let Some((net_base, prefix)) = cidr_str_opt.and_then(parse_ipv4_cidr_spec) {
        if prefix >= 31 {
            // Small `/31` or `/32` CIDR (`#91` Item 5 `58.34.165.76/31`): neighbor `.77` alone
            // must NEVER justify pruning `.76` without touching `.76`!
            let count = 1u32 << (32 - prefix);
            let mut untouched_ips = Vec::new();
            for offset in 0..count {
                let ip = std::net::Ipv4Addr::from(net_base.wrapping_add(offset)).to_string();
                if !state_has_host_touch(st, &ip) {
                    untouched_ips.push(ip);
                }
            }
            if untouched_ips.is_empty() {
                return None;
            }
            return Some(format!(
                "Zero-Touch Seed Guard: refusing to prune authorized seed '{}' (`{tgt_key}`) because host(s) [{}] have ZERO on-wire probes or DeadEnd evidence yet (neighbor host inference is prohibited — complete a minimal first-touch probe first).",
                ex.id,
                untouched_ips.join(", ")
            ));
        }
        let mask = if prefix == 0 {
            0u32
        } else {
            u32::MAX << (32 - prefix)
        };
        let in_cidr = |text: &str| -> bool {
            extract_ipv4_tokens(text)
                .into_iter()
                .any(|ip| (u32::from(ip) & mask) == net_base)
        };
        let touched = st.executions.values().any(|r| {
            matches!(
                r.status,
                holmes_kernel::ExecutionStatus::Succeeded | holmes_kernel::ExecutionStatus::Failed
            ) && (r.target.as_deref().is_some_and(&in_cidr) || in_cidr(&r.args_preview))
        }) || st
            .endpoints
            .values()
            .any(|n| n.methods.values().any(|m| m.request_count > 0) && in_cidr(&n.origin))
            || st.dead_ends.values().any(|d| in_cidr(&d.target));
        if touched {
            return None;
        }
        return Some(format!(
            "Zero-Touch Seed Guard: refusing to prune authorized CIDR seed '{}' (`{tgt_key}`) with zero on-wire probes or DeadEnds inside `{tgt_key}`.",
            ex.id
        ));
    }

    let mut host_tokens: Vec<String> = Vec::new();
    match st.targets.get(tgt_key) {
        Some(TargetSpec::WebOrigin { origin, .. }) => {
            if let Ok(u) = reqwest::Url::parse(origin)
                && let Some(h) = u.host_str()
            {
                host_tokens.push(h.to_string());
            }
        }
        Some(TargetSpec::HostPort { host, .. }) => host_tokens.push(host.clone()),
        Some(TargetSpec::DomainWildcard { pattern, .. }) => {
            let root = pattern.trim_start_matches("*.");
            if !root.is_empty() {
                host_tokens.push(root.to_string());
            }
        }
        Some(TargetSpec::Organization { name, .. }) => {
            if st
                .discovered_assets
                .values()
                .any(|a| a.source_target_key.eq_ignore_ascii_case(tgt_key))
            {
                return None;
            }
            host_tokens.push(name.clone());
        }
        Some(TargetSpec::RepoPath { id, .. })
        | Some(TargetSpec::BinaryFile { id, .. })
        | Some(TargetSpec::ContainerLab { id, .. }) => {
            host_tokens.push(id.clone());
        }
        _ => {}
    }
    if host_tokens.is_empty() {
        if let Ok(u) = reqwest::Url::parse(tgt_key)
            && let Some(h) = u.host_str()
        {
            host_tokens.push(h.to_string());
        } else {
            let stripped = tgt_key
                .strip_prefix("host:")
                .or_else(|| tgt_key.strip_prefix("web:"))
                .unwrap_or(tgt_key);
            let host_only = stripped.split(':').next().unwrap_or(stripped).trim();
            if !host_only.is_empty() {
                host_tokens.push(host_only.to_string());
            }
        }
    }

    if host_tokens.iter().any(|tok| state_has_host_touch(st, tok)) {
        return None;
    }

    Some(format!(
        "Zero-Touch Seed Guard: refusing to prune authorized seed '{}' (`{tgt_key}`) before any minimal first-touch probe, EndpointObservation, or same-target DeadEnd is recorded in the Case ledger.",
        ex.id
    ))
}

pub(super) fn normalize_risk_area(raw: &str) -> std::result::Result<String, String> {
    holmes_kernel::normalize_risk_area(raw)
        .map(ToOwned::to_owned)
        .ok_or_else(|| {
            format!(
                "invalid `risk_area` '{raw}'; allowed values: {}",
                CANONICAL_RISK_AREAS.join(", ")
            )
        })
}

pub(super) fn infer_priority_risk_areas(
    path_template: &str,
    on_wire_methods: &[&str],
) -> Vec<&'static str> {
    let lc = path_template.to_ascii_lowercase();
    let has_write = on_wire_methods
        .iter()
        .any(|m| matches!(*m, "POST" | "PUT" | "PATCH" | "DELETE"));
    let has_id = path_template.contains("{id}")
        || path_template.contains("{uuid}")
        || lc.contains("/:")
        || lc.ends_with("/id");
    let mut areas = Vec::new();
    let mut push_unique = |a: &'static str| {
        if !areas.contains(&a) {
            areas.push(a);
        }
    };
    if has_id || has_write {
        push_unique("idor_bac");
    }
    if on_wire_methods
        .iter()
        .any(|m| matches!(*m, "POST" | "PUT" | "PATCH"))
    {
        push_unique("mass_assignment");
    }
    if lc.contains("login")
        || lc.contains("auth")
        || lc.contains("token")
        || lc.contains("session")
        || lc.contains("sso")
        || lc.contains("signup")
        || lc.contains("register")
        || lc.contains("reset")
        || lc.contains("invite")
    {
        push_unique("authn_session");
        push_unique("business_logic");
    } else if has_write {
        push_unique("business_logic");
    }
    if lc.contains("url")
        || lc.contains("webhook")
        || lc.contains("avatar")
        || lc.contains("fetch")
        || lc.contains("import")
        || lc.contains("callback")
    {
        push_unique("ssrf");
    }
    if lc.contains("file")
        || lc.contains("download")
        || lc.contains("export")
        || lc.contains("template")
    {
        push_unique("path_traversal");
    }
    if lc.contains("search")
        || lc.contains("query")
        || lc.contains("filter")
        || lc.contains("graphql")
    {
        push_unique("sqli");
    }
    areas
}

pub(super) fn surface_has_recorded_risk_area(
    state: &CaseState,
    origin: &str,
    path_template: &str,
    methods: &[&str],
    risk_area: &str,
) -> bool {
    let full_endpoint = format!("{origin}{path_template}");
    for entry in state.risk_coverage.values() {
        if !entry.risk_area.eq_ignore_ascii_case(risk_area) {
            continue;
        }
        let sk = entry.surface_key.trim();
        if sk.eq_ignore_ascii_case(&full_endpoint)
            || sk.eq_ignore_ascii_case(path_template)
            || methods.iter().any(|m| {
                sk.eq_ignore_ascii_case(&format!("{m} {full_endpoint}"))
                    || sk.eq_ignore_ascii_case(&format!("{m} {path_template}"))
            })
        {
            return true;
        }
    }
    false
}

/// Build a structured 2D empirical risk coverage summary (`#95` Step 2) for `read_endpoint_coverage(risk_gaps=true)`,
/// `GET /api/cases/{id}/risk-coverage`, and the Strategist planning digest.
pub fn build_risk_coverage_summary_json(state: &CaseState, origin_filter: Option<&str>) -> Value {
    let clean_orig = origin_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            holmes_kernel::normalize_web_origin_url(s).unwrap_or_else(|| s.to_ascii_lowercase())
        });
    let matches_origin = |candidate: &str| -> bool {
        let Some(ref want) = clean_orig else {
            return true;
        };
        candidate
            .to_ascii_lowercase()
            .contains(&want.to_ascii_lowercase())
    };

    let mut reported = 0usize;
    let mut needs_follow_up_cnt = 0usize;
    let mut no_issue_observed = 0usize;
    let mut ruled_out = 0usize;
    let mut not_applicable = 0usize;
    let mut follow_ups = Vec::new();

    for entry in state.risk_coverage.values() {
        if !matches_origin(&entry.surface_key) {
            continue;
        }
        match entry.outcome {
            RiskCoverageOutcome::Reported => reported += 1,
            RiskCoverageOutcome::NeedsFollowUp => {
                needs_follow_up_cnt += 1;
                if follow_ups.len() < 32 {
                    follow_ups.push(json!({
                        "surface_key": entry.surface_key,
                        "risk_area": entry.risk_area,
                        "reason": entry.reason,
                        "artifact_hashes": entry.artifact_hashes,
                        "recorded_by": entry.recorded_by,
                    }));
                }
            }
            RiskCoverageOutcome::NoIssueObserved => no_issue_observed += 1,
            RiskCoverageOutcome::RuledOut => ruled_out += 1,
            RiskCoverageOutcome::NotApplicable => not_applicable += 1,
        }
    }

    let mut high_value_unexamined = Vec::new();
    for node in state.endpoints.values() {
        if !matches_origin(&node.origin) {
            continue;
        }
        let mut wire_methods: Vec<&str> = Vec::new();
        for (method, cov) in &node.methods {
            if method == EndpointCoverageNode::DISCOVERED_METHOD {
                continue;
            }
            let has_substantive_wire = cov.vectors.values().any(|vec_cov| {
                vec_cov.roles.values().any(|ro| {
                    ro.on_wire
                        && !matches!(
                            ro.signal,
                            EndpointSignal::Denied
                                | EndpointSignal::NotFound
                                | EndpointSignal::Soft404
                                | EndpointSignal::TransportError
                        )
                })
            });
            if has_substantive_wire {
                wire_methods.push(method.as_str());
            }
        }
        if wire_methods.is_empty() {
            continue;
        }
        let is_high_value = wire_methods
            .iter()
            .any(|m| matches!(*m, "POST" | "PUT" | "PATCH" | "DELETE"))
            || node.path_template.contains("{id}")
            || node.path_template.contains("{uuid}");
        if !is_high_value {
            continue;
        }
        let priority_areas = infer_priority_risk_areas(&node.path_template, &wire_methods);
        let unexamined: Vec<&str> = priority_areas
            .into_iter()
            .filter(|area| {
                !surface_has_recorded_risk_area(
                    state,
                    &node.origin,
                    &node.path_template,
                    &wire_methods,
                    area,
                )
            })
            .collect();
        if !unexamined.is_empty() && high_value_unexamined.len() < 24 {
            high_value_unexamined.push(json!({
                "surface_key": format!("{}{}", node.origin, node.path_template),
                "origin": node.origin,
                "path_template": node.path_template,
                "methods": wire_methods,
                "unexamined_risk_areas": unexamined,
            }));
        }
    }

    json!({
        "total_recorded": reported + needs_follow_up_cnt + no_issue_observed + ruled_out + not_applicable,
        "counts_by_outcome": {
            "reported": reported,
            "needs_follow_up": needs_follow_up_cnt,
            "no_issue_observed": no_issue_observed,
            "ruled_out": ruled_out,
            "not_applicable": not_applicable,
        },
        "needs_follow_up": follow_ups,
        "high_value_unexamined": high_value_unexamined,
    })
}

pub(super) fn synthesize_intent_title(intent_id: &str, description: Option<&str>) -> String {
    if let Some(desc) = description {
        let mut candidate = desc.trim();
        // If description starts with a `[Section Header]` tag, strip the bracket tag to surface the real mandate.
        if let Some(rest) = candidate.strip_prefix('[')
            && let Some((_, after_bracket)) = rest.split_once(']')
        {
            let trimmed_after = after_bracket.trim();
            if !trimmed_after.is_empty() {
                candidate = trimmed_after;
            }
        }
        let first_clause = candidate
            .split(['\n', '\r', '|', '。', '；'])
            .map(str::trim)
            .find(|s| !s.is_empty())
            .unwrap_or(candidate);
        let first_sentence = first_clause
            .split(". ")
            .map(str::trim)
            .find(|s| !s.is_empty())
            .unwrap_or(first_clause);
        let clipped = clip_utf8_bytes(first_sentence.trim(), 96)
            .trim()
            .to_string();
        if !clipped.is_empty() {
            return clipped;
        }
    }
    let from_id = intent_id
        .trim()
        .trim_start_matches("int-")
        .trim_start_matches("intent-")
        .replace(['-', '_'], " ");
    let clean = clip_utf8_bytes(from_id.trim(), 96).trim().to_string();
    if clean.is_empty() {
        clip_utf8_bytes(intent_id.trim(), 96)
    } else {
        clean
    }
}

pub(super) fn extract_concrete_dead_end_paths(text: &str) -> Vec<String> {
    const GENERIC_ROOT_PREFIXES: &[&str] = &[
        "/", "/api", "/app", "/web", "/v1", "/v2", "/v3", "/src", "/public", "/static", "/assets",
    ];
    let mut out = Vec::new();
    for raw_tok in text.split(|c: char| {
        c.is_whitespace() || matches!(c, '\'' | '"' | '`' | '(' | ')' | '[' | ']' | ',' | ';')
    }) {
        let tok = raw_tok.trim();
        if tok.is_empty() {
            continue;
        }
        let maybe_path = if tok.starts_with("http://") || tok.starts_with("https://") {
            reqwest::Url::parse(tok).ok().map(|u| u.path().to_string())
        } else if let Some(idx) = tok.find('/') {
            let candidate = &tok[idx..];
            (idx == 0 || tok[..idx].ends_with(':')).then(|| candidate.to_string())
        } else {
            None
        };
        let Some(raw_p) = maybe_path else {
            continue;
        };
        let clean_p = raw_p
            .split(['?', '#'])
            .next()
            .unwrap_or(&raw_p)
            .trim_end_matches('/')
            .to_string();
        if !clean_p.starts_with('/')
            || clean_p.len() < 4
            || clean_p.contains('*')
            || clean_p.contains('{')
            || clean_p.contains('}')
            || GENERIC_ROOT_PREFIXES
                .iter()
                .any(|g| clean_p.eq_ignore_ascii_case(g))
        {
            continue;
        }
        if !out
            .iter()
            .any(|ex: &String| ex.eq_ignore_ascii_case(&clean_p))
        {
            out.push(clean_p);
        }
    }
    out
}

pub(super) fn extract_host_tokens_from_spec(state: &CaseState, spec: &str) -> BTreeSet<String> {
    let mut hosts = BTreeSet::new();
    for orig in holmes_kernel::extract_target_web_origins(spec) {
        if let Ok(u) = reqwest::Url::parse(&orig)
            && let Some(h) = u.host_str()
        {
            hosts.insert(h.to_ascii_lowercase());
            if let Some(port) = u.port() {
                hosts.insert(format!("{}:{port}", h.to_ascii_lowercase()));
            }
        }
    }
    if let Some(t) = state.targets.get(spec)
        && let Some(h) = t.primary_host()
    {
        hosts.insert(h.to_ascii_lowercase());
    }
    if let Ok(u) = reqwest::Url::parse(spec.trim())
        && let Some(h) = u.host_str()
    {
        hosts.insert(h.to_ascii_lowercase());
        if let Some(port) = u.port() {
            hosts.insert(format!("{}:{port}", h.to_ascii_lowercase()));
        }
    } else {
        let trimmed = spec
            .trim()
            .trim_start_matches("host:")
            .trim_start_matches("web:");
        if !trimmed.is_empty()
            && !trimmed.starts_with('/')
            && !trimmed.contains(' ')
            && trimmed.contains('.')
        {
            let hp = trimmed
                .split('/')
                .next()
                .unwrap_or(trimmed)
                .to_ascii_lowercase();
            hosts.insert(hp.clone());
            if let Some((h, _)) = hp.split_once(':') {
                hosts.insert(h.to_string());
            }
        }
    }
    hosts
}

pub(super) fn text_targets_dead_end_path(hay: &str, dead_path: &str) -> bool {
    let hay_lc = hay.to_ascii_lowercase();
    let needle_lc = dead_path.to_ascii_lowercase();
    let mut search_from = 0usize;
    while let Some(rel_pos) = hay_lc[search_from..].find(&needle_lc) {
        let start = search_from + rel_pos;
        let end = start + needle_lc.len();
        let left_ok = if start == 0 {
            true
        } else {
            let prev = hay_lc[..start].chars().next_back().unwrap_or(' ');
            if prev.is_whitespace() || matches!(prev, '\'' | '"' | '`' | '(' | '[' | ':' | ',') {
                true
            } else {
                // Allow `http(s)://host[:port]/dead_path` where `start` is the `/` right after authority.
                let prefix_slice = &hay_lc[..start];
                prefix_slice
                    .rsplit_once("://")
                    .is_some_and(|(_, authority)| !authority.is_empty() && !authority.contains('/'))
            }
        };
        let right_ok = if end >= hay_lc.len() {
            true
        } else {
            let next = hay_lc[end..].chars().next().unwrap_or(' ');
            next.is_whitespace()
                || matches!(
                    next,
                    '/' | '?' | '#' | '\'' | '"' | '`' | ')' | ']' | ',' | ';' | ':'
                )
        };
        if left_ok && right_ok {
            return true;
        }
        search_from = start + 1;
    }
    false
}

pub(super) fn normalize_opaque_blocker_spelling(raw: &str) -> String {
    let norm = raw.trim().to_ascii_lowercase().replace('-', "_");
    match norm.as_str() {
        "auth_401_expired" | "auth401expired" => "auth401_expired".into(),
        "redirect_3xx_login" | "redirect3xxlogin" => "redirect3xx_login".into(),
        "soft_404_or_fault" | "soft404orfault" | "soft_404" | "soft404" => {
            "soft404_or_fault".into()
        }
        "waf" | "rate_limit" | "ratelimit" | "waf_block" => "waf_or_rate_limit".into(),
        "csrf" | "signature" => "csrf_or_signature".into(),
        "timeout" | "transport_error" => "transport_timeout".into(),
        _ => norm,
    }
}

pub(super) fn resolve_verdict_json_artifact_hashes(
    state: &holmes_kernel::CaseState,
    mut val: Value,
) -> Value {
    if let Some(obj) = val.as_object_mut() {
        if let Some(kind_slot) = obj.get_mut("kind")
            && let Some(ks) = kind_slot.as_str()
        {
            *kind_slot = Value::String(ks.trim().to_ascii_lowercase().replace('-', "_"));
        }
        if let Some(blocker_slot) = obj.get_mut("blocker")
            && let Some(bs) = blocker_slot.as_str()
        {
            *blocker_slot = Value::String(normalize_opaque_blocker_spelling(bs));
        }
        let keys: Vec<String> = obj.keys().cloned().collect();
        for key in keys {
            if key.ends_with("_hashes") {
                if let Some(arr) = obj.get_mut(&key).and_then(Value::as_array_mut) {
                    for item in arr.iter_mut() {
                        if let Some(s) = item.as_str() {
                            *item = Value::String(resolve_single_artifact_hash(state, s));
                        }
                    }
                }
            } else if key.ends_with("_hash")
                && let Some(slot) = obj.get_mut(&key)
                && let Some(s) = slot.as_str()
            {
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    *slot = Value::Null;
                } else {
                    *slot = Value::String(resolve_single_artifact_hash(state, trimmed));
                }
            }
        }
    }
    val
}

pub(super) fn resolve_verdict_json_with_fallbacks(
    state: &holmes_kernel::CaseState,
    raw_val: Value,
    top_level_resolved_hashes: &BTreeSet<String>,
) -> Value {
    let mut val = resolve_verdict_json_artifact_hashes(state, raw_val);
    let Some(obj) = val.as_object_mut() else {
        return val;
    };
    let kind = obj
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    if kind == "broken" {
        // Redirect any Curator-merged secondary finding IDs (`status == Rejected` with `merged_into`)
        // to their live active primary so concurrent E4 curation never breaks Worker settlement (#108).
        let mut canonical_fids = Vec::new();
        if let Some(farr) = obj.get("finding_ids").and_then(Value::as_array) {
            for item in farr {
                if let Some(fid) = item.as_str() {
                    let mut cur = fid;
                    let mut resolved = fid.to_string();
                    for _ in 0..4 {
                        let Some(f) = state.findings.get(cur) else {
                            break;
                        };
                        if f.status != FindingStatus::Rejected {
                            resolved = f.id.clone();
                            break;
                        }
                        let Some(next_id) =
                            f.signoff.as_ref().and_then(|s| s.merged_into.as_deref())
                        else {
                            break;
                        };
                        cur = next_id;
                    }
                    if !canonical_fids.contains(&resolved) {
                        canonical_fids.push(resolved);
                    }
                }
            }
        }
        if !canonical_fids.is_empty() {
            obj.insert("finding_ids".into(), json!(canonical_fids));
        }

        let needs_ev_fallback = obj
            .get("evidence_hashes")
            .and_then(Value::as_array)
            .is_none_or(Vec::is_empty);
        if needs_ev_fallback {
            let mut fallback: Vec<String> = top_level_resolved_hashes.iter().cloned().collect();
            if fallback.is_empty() {
                for fid in &canonical_fids {
                    if let Some(f) = state.findings.get(fid) {
                        for h in &f.artifact_hashes {
                            if fallback.len() < 32 && !fallback.contains(h) {
                                fallback.push(h.clone());
                            }
                        }
                        for inst in &f.instances {
                            for h in &inst.artifact_hashes {
                                if fallback.len() < 32 && !fallback.contains(h) {
                                    fallback.push(h.clone());
                                }
                            }
                        }
                    }
                }
            }
            if !fallback.is_empty() {
                obj.insert("evidence_hashes".into(), json!(fallback));
            }
        }
    } else if kind == "recon_mapped" {
        let needs_surf_fallback = obj
            .get("surface_artifact_hashes")
            .and_then(Value::as_array)
            .is_none_or(Vec::is_empty);
        if needs_surf_fallback && !top_level_resolved_hashes.is_empty() {
            let surf: Vec<String> = top_level_resolved_hashes.iter().cloned().collect();
            obj.insert("surface_artifact_hashes".into(), json!(surf));
        }
    }
    val
}

pub(super) fn parse_settlement_verdict_value(
    val: Value,
) -> std::result::Result<holmes_kernel::SettlementVerdict, String> {
    match serde_json::from_value::<holmes_kernel::SettlementVerdict>(val.clone()) {
        Ok(v) => Ok(v),
        Err(first_err) => {
            if let Value::Object(mut map) = val
                && (map.remove("domain_cell").is_some() || map.remove("risk_area").is_some())
                && let Ok(v) =
                    serde_json::from_value::<holmes_kernel::SettlementVerdict>(Value::Object(map))
            {
                return Ok(v);
            }
            Err(format!(
                "invalid `verdict` payload for `complete_intent`: {first_err} (expected object with `kind` in [recon_mapped, broken, narrowed, opaque, gate_blocked])"
            ))
        }
    }
}

pub(super) fn candidate_surface_keys_for_intent(
    state: &CaseState,
    target: Option<&str>,
    title: &str,
) -> Vec<String> {
    let mut keys = Vec::new();
    let mut push_unique = |s: String| {
        let t = s.trim().to_string();
        if !t.is_empty() && !keys.contains(&t) {
            keys.push(t);
        }
    };
    let raw_tgt = target.map(str::trim).unwrap_or("");
    let tgt_paths = extract_concrete_dead_end_paths(raw_tgt);
    let title_paths = extract_concrete_dead_end_paths(title);
    let origins = {
        let mut origs = holmes_kernel::extract_target_web_origins(raw_tgt);
        if origs.is_empty() {
            origs = holmes_kernel::extract_target_web_origins(title);
        }
        if origs.is_empty()
            && state.targets.len() == 1
            && let Some((_, spec)) = state.targets.iter().next()
            && let Some(dedup) = holmes_kernel::canonical_origin_dedup_key(spec)
        {
            origs.insert(dedup);
        }
        origs
    };

    if !raw_tgt.is_empty() && (!tgt_paths.is_empty() || title_paths.is_empty()) {
        push_unique(raw_tgt.to_string());
    }
    for p in tgt_paths.iter().chain(title_paths.iter()) {
        let tmpl = endpoint_path_template(p);
        for orig in &origins {
            push_unique(format!("{orig}{tmpl}"));
            if tmpl != *p {
                push_unique(format!("{orig}{p}"));
            }
        }
    }
    keys
}

pub(super) fn extract_explicit_http_methods(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for tok in text.split(|c: char| !c.is_ascii_alphabetic()) {
        let up = tok.to_ascii_uppercase();
        if matches!(
            up.as_str(),
            "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
        ) {
            out.insert(up);
        }
    }
    out
}

pub(super) fn auto_prune_open_intents_for_dead_end(
    store: &holmes_kernel::CaseStore,
    de: &DeadEnd,
    falsification_gate: bool,
) -> Vec<String> {
    let Ok(cur_state) = store.read_arc() else {
        return Vec::new();
    };
    if falsification_gate {
        let verified_surfaces = cur_state.validate_dead_end_wire_evidence(&de.artifact_hashes);
        if verified_surfaces.is_empty() {
            return Vec::new();
        }
        let candidates: Vec<Intent> = cur_state
            .intents
            .values()
            .filter(|i| i.status == IntentStatus::Open && i.claimed_by.is_none())
            .cloned()
            .collect();

        let mut pruned_ids = Vec::new();
        let reason_str = clip_utf8_bytes(
            &format!("Auto-pruned by wire-verified DeadEnd {}", de.fingerprint),
            480,
        );
        for mut intent in candidates {
            if intent.id.starts_with("int-seed-") || intent.id.starts_with("int-origin-baseline-") {
                continue;
            }
            let target_str = intent.target.as_deref().unwrap_or("");
            let mut intent_hosts = extract_host_tokens_from_spec(&cur_state, target_str);
            if intent_hosts.is_empty() {
                intent_hosts.extend(extract_host_tokens_from_spec(&cur_state, &intent.title));
            }
            if intent_hosts.is_empty()
                && cur_state.targets.len() == 1
                && let Some(only_key) = cur_state.targets.keys().next()
            {
                intent_hosts.extend(extract_host_tokens_from_spec(&cur_state, only_key));
            }
            let mut intent_paths = extract_concrete_dead_end_paths(target_str);
            for p in extract_concrete_dead_end_paths(&intent.title) {
                if !intent_paths.iter().any(|ex| ex.eq_ignore_ascii_case(&p)) {
                    intent_paths.push(p);
                }
            }
            if intent_paths.is_empty() {
                continue;
            }
            let mut intent_methods = extract_explicit_http_methods(target_str);
            intent_methods.extend(extract_explicit_http_methods(&intent.title));

            let matched =
                verified_surfaces
                    .iter()
                    .any(|(v_origin, v_path_tmpl, v_method, v_role)| {
                        let v_hosts = extract_host_tokens_from_spec(&cur_state, v_origin);
                        if !intent_hosts.iter().any(|h| v_hosts.contains(h)) {
                            return false;
                        }
                        let path_ok = intent_paths.iter().any(|ip| {
                            endpoint_path_template(ip).eq_ignore_ascii_case(v_path_tmpl)
                                || ip.eq_ignore_ascii_case(v_path_tmpl)
                        });
                        if !path_ok {
                            return false;
                        }
                        let v_meth_up = v_method.trim().to_ascii_uppercase();
                        let method_ok = intent_methods.is_empty()
                            || v_meth_up == "*"
                            || v_meth_up == EndpointCoverageNode::DISCOVERED_METHOD
                            || intent_methods.contains(&v_meth_up);
                        if !method_ok {
                            return false;
                        }
                        intent.required_capabilities.is_empty()
                            || intent.required_capabilities.iter().any(|cap| {
                                cap.eq_ignore_ascii_case(v_role)
                                    || (cap.eq_ignore_ascii_case("auth_session")
                                        && !matches!(
                                            v_role.trim().to_ascii_lowercase().as_str(),
                                            "" | "none"
                                                | "anon"
                                                | "anonymous"
                                                | "unauth"
                                                | "unauthenticated"
                                        ))
                            })
                    });
            if !matched {
                continue;
            }
            intent.status = IntentStatus::Pruned;
            intent.prune_reason = Some(reason_str.clone());
            intent.outcome_summary = Some(clip_utf8_bytes(
                &format!("{} ({})", reason_str, de.reason),
                480,
            ));
            if store
                .upsert_intent(ActorRole::Runtime, "dead-end-pruner", intent.clone())
                .is_ok()
            {
                pruned_ids.push(intent.id);
            }
        }
        return pruned_ids;
    }

    let mut dead_paths = extract_concrete_dead_end_paths(&de.fingerprint);
    for p in extract_concrete_dead_end_paths(&de.target) {
        if !dead_paths.iter().any(|ex| ex.eq_ignore_ascii_case(&p)) {
            dead_paths.push(p);
        }
    }
    if dead_paths.is_empty() {
        return Vec::new();
    }
    let mut de_hosts = extract_host_tokens_from_spec(&cur_state, &de.target);
    de_hosts.extend(extract_host_tokens_from_spec(&cur_state, &de.fingerprint));
    if de_hosts.is_empty() {
        return Vec::new();
    }

    let candidates: Vec<Intent> = cur_state
        .intents
        .values()
        .filter(|i| i.status == IntentStatus::Open && i.claimed_by.is_none())
        .cloned()
        .collect();

    let mut pruned_ids = Vec::new();
    let tag = format!("[Auto-Pruned by DeadEnd {}]", de.fingerprint);

    for mut intent in candidates {
        // Never auto-prune initial seed or origin-wide baseline intents unless their target/title
        // explicitly focuses on the dead-end path itself.
        if intent.id.starts_with("int-seed-") || intent.id.starts_with("int-origin-baseline-") {
            continue;
        }
        let mut intent_hosts = intent
            .target
            .as_deref()
            .map(|t| extract_host_tokens_from_spec(&cur_state, t))
            .unwrap_or_default();
        if intent_hosts.is_empty() {
            intent_hosts.extend(extract_host_tokens_from_spec(&cur_state, &intent.title));
            intent_hosts.extend(extract_host_tokens_from_spec(
                &cur_state,
                &intent.description,
            ));
        }
        if intent_hosts.is_empty()
            && cur_state.targets.len() == 1
            && let Some(only_key) = cur_state.targets.keys().next()
        {
            intent_hosts.extend(extract_host_tokens_from_spec(&cur_state, only_key));
        }
        if !intent_hosts.iter().any(|h| de_hosts.contains(h)) {
            continue;
        }
        let target_str = intent.target.as_deref().unwrap_or("");
        let matches_specific_path = dead_paths.iter().any(|dp| {
            text_targets_dead_end_path(target_str, dp)
                || text_targets_dead_end_path(&intent.title, dp)
        });
        if !matches_specific_path {
            continue;
        }
        intent.status = IntentStatus::Completed;
        if !intent.description.contains(&tag) {
            intent.description =
                clip_utf8_bytes(&format!("{} {tag}", intent.description.trim_end()), 3900);
        }
        intent.outcome_summary = Some(clip_utf8_bytes(&format!("{tag} {}", de.reason), 480));
        if store
            .upsert_intent(ActorRole::Runtime, "dead-end-pruner", intent.clone())
            .is_ok()
        {
            pruned_ids.push(intent.id);
        }
    }
    pruned_ids
}
