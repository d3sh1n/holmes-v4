//! Finding curation/verification/signing, Mind Palace publishing & PII scrubbing, and Case/Program reports.

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use holmes_agent::build_provider;
use holmes_kernel::{
    ActorRole, CaseStore, ChatRole, EpisodicCard, FindingClass, MindPalaceKind,
    MindPalaceSearchQuery, MindPalaceStore, TargetSpec,
};
use holmes_runtime::RuntimeEvent;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use super::{api_err, flag_on, now_ms, truncate_utf8_bytes};
use crate::{AppState, report, valid_case_id};

// ---------------------------------------------------------------------------
// Truth Gate #2: Verify, Sign, Export & Cross-Case Findings
// ---------------------------------------------------------------------------

#[derive(Deserialize, Default)]
pub(super) struct CurateFindingsReq {
    #[serde(default)]
    provider_id: Option<String>,
    #[serde(default)]
    focus: Option<String>,
    #[serde(default = "default_async_true")]
    async_mode: bool,
}

fn default_async_true() -> bool {
    true
}

pub(super) async fn curate_case_findings(
    State(state): State<AppState>,
    Path(id): Path<String>,
    body: Option<Json<CurateFindingsReq>>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let req = body.map(|Json(r)| r).unwrap_or_default();
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let prov_cfg = {
        let list = state.providers.lock().await;
        match &req.provider_id {
            Some(pid) => list.iter().find(|p| &p.id == pid).cloned(),
            None => list.first().cloned(),
        }
    }
    .ok_or_else(|| {
        api_err(
            StatusCode::BAD_REQUEST,
            "No LLM provider configured; add one in System -> LLM Providers first",
        )
    })?;
    let provider =
        build_provider(&prov_cfg).map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    let model = prov_cfg.default_model.clone();
    let fast_fallback = prov_cfg
        .fast_model
        .as_deref()
        .map(str::trim)
        .filter(|fm| !fm.is_empty() && *fm != model)
        .map(|fm| (Arc::clone(&provider), fm.to_string()));
    let ver_label = Some(prov_cfg.default_model);

    if req.async_mode {
        if !holmes_agent::try_claim_curator_job(
            &id,
            "已进入 VIP 优先通道，正在启动漏洞编审官 Curator…",
        ) {
            return Ok(Json(json!({
                "dispatched": false,
                "already_running": true,
                "actor": "curator-1",
                "curator_status": holmes_agent::get_curator_status(&id),
            })));
        }
        if let Ok(st) = broker.store().read_arc() {
            let _ = broker.events().send(RuntimeEvent::CaseUpdated {
                case_id: st.case_id.clone(),
                revision: st.revision,
            });
        }
        let focus = req.focus.clone();
        tokio::spawn(async move {
            if let Err(err) = holmes_agent::run_curator_pass_tracked(
                broker.clone(),
                provider,
                model,
                fast_fallback,
                ver_label,
                focus,
                true,
            )
            .await
            {
                let msg = holmes_kernel::ChatMessage {
                    id: format!("msg-{}", &Uuid::new_v4().simple().to_string()[..12]),
                    role: ChatRole::System,
                    content: format!("⚠ Curator error: {err}"),
                    steering: false,
                    timestamp_ms: now_ms(),
                    artifact_hashes: BTreeSet::new(),
                };
                if let Ok(st) =
                    broker
                        .store()
                        .record_chat(ActorRole::Runtime, "curator-runner", msg.clone())
                {
                    let _ = broker.events().send(RuntimeEvent::ChatMessage {
                        case_id: st.case_id.clone(),
                        message: msg,
                    });
                }
            }
        });
        return Ok(Json(json!({
            "dispatched": true,
            "already_running": false,
            "actor": "curator-1",
            "curator_status": holmes_agent::get_curator_status(&id),
        })));
    }

    let summary = holmes_agent::run_curator_pass_tracked(
        broker,
        provider,
        model,
        fast_fallback,
        ver_label,
        req.focus,
        false,
    )
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(serde_json::to_value(summary).unwrap_or(Value::Null)))
}

pub(super) async fn verify_finding(
    State(state): State<AppState>,
    Path((id, fid)): Path<(String, String)>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let verifier_id = format!("verifier-{}", &Uuid::new_v4().simple().to_string()[..10]);
    let receipt = broker
        .run_verification(&verifier_id, None, &fid)
        .await
        .map_err(|e| api_err(StatusCode::CONFLICT, e.to_string()))?;
    Ok(Json(serde_json::to_value(receipt).unwrap_or(Value::Null)))
}

#[derive(Deserialize)]
pub(super) struct SignFindingReq {
    #[serde(default)]
    expected_revision: u64,
    approved: bool,
    reason: String,
}

fn anonymize_url_path_template(raw_url_or_target: &str) -> String {
    let trimmed = raw_url_or_target
        .trim()
        .strip_prefix("origin:")
        .unwrap_or(raw_url_or_target.trim());
    let path = if let Ok(u) = url::Url::parse(trimmed) {
        u.path().to_string()
    } else if trimmed.starts_with('/') {
        trimmed
            .split_whitespace()
            .next()
            .unwrap_or(trimmed)
            .split('?')
            .next()
            .unwrap_or(trimmed)
            .to_string()
    } else if let Some(extracted) = trimmed.split_whitespace().find_map(|tok| {
        let clean = tok.trim_matches(|c: char| {
            matches!(
                c,
                '(' | ')' | '[' | ']' | '<' | '>' | '"' | '\'' | '`' | ',' | ';'
            )
        });
        if clean.starts_with("http://") || clean.starts_with("https://") {
            url::Url::parse(clean).ok().map(|u| u.path().to_string())
        } else if clean.starts_with('/') && clean.len() > 1 {
            Some(clean.split('?').next().unwrap_or(clean).to_string())
        } else {
            None
        }
    }) {
        extracted
    } else {
        return "<target-endpoint>".into();
    };
    let segments: Vec<String> = path
        .split('/')
        .map(|seg| {
            if seg.is_empty() {
                String::new()
            } else if seg.bytes().all(|b| b.is_ascii_digit())
                || (seg.len() >= 16 && seg.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-'))
            {
                "{id}".to_string()
            } else {
                seg.to_string()
            }
        })
        .collect();
    let joined = segments.join("/");
    if joined.is_empty() {
        "/".into()
    } else {
        joined
    }
}

fn mp_email_regex() -> &'static regex::Regex {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(r"(?i)\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b")
            .expect("valid mp_email_regex")
    })
}

fn mp_phone_regex() -> &'static regex::Regex {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(r"(?:\+?86[-\s]?)?1[3-9]\d{9}\b").expect("valid mp_phone_regex")
    })
}

fn scrub_mind_palace_text(
    case_state: &holmes_kernel::CaseState,
    finding_target: &str,
    raw: &str,
) -> String {
    let mut out = report::redact_inline_credentials_in_text(raw);
    out = mp_email_regex()
        .replace_all(&out, "<redacted-email>")
        .into_owned();
    out = mp_phone_regex()
        .replace_all(&out, "<redacted-phone>")
        .into_owned();
    let mut sensitive_terms: Vec<(String, &'static str)> = Vec::new();
    let mut wildcard_roots: Vec<String> = Vec::new();
    let collect_url_terms = |u_str: &str, terms: &mut Vec<(String, &'static str)>| {
        let clean = u_str.trim().strip_prefix("origin:").unwrap_or(u_str.trim());
        if let Ok(u) = url::Url::parse(clean) {
            let origin = u.origin().ascii_serialization();
            if origin != "null" && origin.len() >= 4 {
                terms.push((origin, "<target-origin>"));
            }
            if let Some(h) = u.host_str()
                && h.len() >= 3
            {
                terms.push((h.to_string(), "<target-host>"));
            }
        }
    };
    static IPV4_RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let ipv4_re = IPV4_RE.get_or_init(|| {
        regex::Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").expect("valid ipv4 regex")
    });
    collect_url_terms(finding_target, &mut sensitive_terms);
    for t in case_state.targets.values() {
        match t {
            TargetSpec::WebOrigin { origin, .. } => collect_url_terms(origin, &mut sensitive_terms),
            TargetSpec::DomainWildcard { pattern, .. } => {
                let dom = pattern.trim().trim_start_matches("*.");
                if dom.len() >= 3 {
                    wildcard_roots.push(dom.to_ascii_lowercase());
                    sensitive_terms.push((pattern.trim().to_string(), "<target-wildcard>"));
                    sensitive_terms.push((dom.to_string(), "<target-domain>"));
                }
            }
            TargetSpec::HostPort { host, .. } => {
                if host.trim().len() >= 3 {
                    sensitive_terms.push((host.trim().to_string(), "<target-host>"));
                }
            }
            TargetSpec::Organization { name, aliases, .. } => {
                if name.trim().len() >= 2 {
                    sensitive_terms.push((name.trim().to_string(), "<target-org>"));
                }
                for al in aliases {
                    if al.trim().len() >= 2 {
                        sensitive_terms.push((al.trim().to_string(), "<target-org>"));
                    }
                }
            }
            TargetSpec::Cidr { .. } => {
                // Scrub any IPv4 literal matching this CIDR target (`#80.4`)!
                out = ipv4_re
                    .replace_all(&out, |caps: &regex::Captures<'_>| {
                        let cand = &caps[0];
                        if t.matches_network(cand, None) {
                            "<target-ip>".to_string()
                        } else {
                            cand.to_string()
                        }
                    })
                    .into_owned();
            }
            _ => {}
        }
    }
    // Scrub full subdomains matching `*.root` (`sub1.sub2.root` -> `<target-domain>`) so subdomain labels
    // never leak into Mind Palace (#72)!
    for root in &wildcard_roots {
        let pat = format!(r"(?i)\b(?:[a-z0-9-]+\.)+{}\b", regex::escape(root));
        if let Ok(re) = regex::Regex::new(&pat) {
            out = re.replace_all(&out, "<target-domain>").into_owned();
        }
    }
    // Also scrub any generic `http(s)://<host>[:port]` hostnames (case-insensitive scheme, `#80.4`),
    // advancing strictly along UTF-8 char boundaries so `https://目标站` or trailing `https://` NEVER panics (#61)!
    for scheme_lc in ["https://", "http://"] {
        let mut idx = 0usize;
        while idx < out.len() {
            let Some(rel) = out[idx..].to_ascii_lowercase().find(scheme_lc) else {
                break;
            };
            let h_start = idx + rel + scheme_lc.len();
            if h_start >= out.len() {
                break;
            }
            let rest = &out[h_start..];
            let h_len = rest
                .bytes()
                .take_while(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']')
                })
                .count();
            if h_len > 0 && &rest[..h_len] != "<target-host>" {
                out.replace_range(h_start..h_start + h_len, "<target-host>");
                idx = h_start + "<target-host>".len();
            } else if h_len > 0 {
                idx = h_start + h_len;
            } else {
                let next_char_len = rest.chars().next().map(char::len_utf8).unwrap_or(1);
                idx = h_start + next_char_len;
            }
        }
    }
    sensitive_terms.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
    for (needle, placeholder) in sensitive_terms {
        if needle.is_empty() {
            continue;
        }
        // Case-insensitive replacement on ASCII hostnames; exact replacement on non-ASCII org names.
        if needle.is_ascii() {
            let needle_lc = needle.to_ascii_lowercase();
            let mut cursor = 0usize;
            while cursor <= out.len() {
                let hay_lc = out[cursor..].to_ascii_lowercase();
                let Some(pos) = hay_lc.find(&needle_lc) else {
                    break;
                };
                let abs = cursor + pos;
                let end = abs + needle.len();
                if out.is_char_boundary(abs) && out.is_char_boundary(end) {
                    out.replace_range(abs..end, placeholder);
                    cursor = abs + placeholder.len();
                } else {
                    break;
                }
            }
        } else {
            out = out.replace(&needle, placeholder);
        }
    }
    if out.trim().is_empty() {
        "desensitized pattern".into()
    } else {
        out
    }
}

fn distill_desensitized_verification_hint(
    spec: &holmes_kernel::VerificationSpec,
    case_state: &holmes_kernel::CaseState,
    finding_target: &str,
) -> String {
    match spec {
        holmes_kernel::VerificationSpec::HttpReplay {
            method,
            url,
            expect_status,
            negative_control_url,
            ..
        } => {
            let path_tmpl = anonymize_url_path_template(url);
            let neg = if negative_control_url.is_some() {
                "; includes negative control replay"
            } else {
                ""
            };
            format!(
                "http_replay {} <target-origin>{} -> expect HTTP {:?}{} (credentials & body omitted)",
                method.to_ascii_uppercase(),
                path_tmpl,
                expect_status,
                neg
            )
        }
        holmes_kernel::VerificationSpec::HttpSequence { steps } => {
            let summary_steps: Vec<String> = steps
                .iter()
                .map(|s| {
                    let clean_u = holmes_kernel::sanitize_sequence_template_url(&s.url);
                    let path_tmpl = anonymize_url_path_template(&clean_u);
                    format!(
                        "{} <target-origin>{} -> {:?}",
                        s.method.to_ascii_uppercase(),
                        path_tmpl,
                        s.expect_status
                    )
                })
                .collect();
            format!(
                "http_sequence [{}] (credentials & bodies omitted)",
                summary_steps.join(" ; ")
            )
        }
        holmes_kernel::VerificationSpec::CommandPoC {
            command,
            expect_exit_code,
            ..
        } => {
            let safe_cmd = scrub_mind_palace_text(case_state, finding_target, command);
            format!(
                "command_poc `{safe_cmd}` -> expect exit {:?} (arguments & credentials omitted)",
                expect_exit_code
            )
        }
        holmes_kernel::VerificationSpec::BrowserCheck { start_url, .. } => {
            let path_tmpl = anonymize_url_path_template(start_url);
            format!("browser_check on <target-origin>{path_tmpl} (steps & session omitted)")
        }
        holmes_kernel::VerificationSpec::StaticCodeProof {
            file_path,
            start_line,
            end_line,
            ..
        } => format!("static_code_proof {file_path}:{start_line}-{end_line}"),
        holmes_kernel::VerificationSpec::CrashTrace {
            binary_target_id, ..
        } => format!("crash_trace on binary `{binary_target_id}`"),
        holmes_kernel::VerificationSpec::HttpRace {
            race_requests,
            min_winning_responses,
            ..
        } => {
            let summary_reqs: Vec<String> = race_requests
                .iter()
                .map(|s| {
                    let clean_u = holmes_kernel::sanitize_sequence_template_url(&s.url);
                    let path_tmpl = anonymize_url_path_template(&clean_u);
                    format!(
                        "{} <target-origin>{}",
                        s.method.to_ascii_uppercase(),
                        path_tmpl
                    )
                })
                .collect();
            format!(
                "http_race [{}] -> min_wins={} (credentials & bodies omitted)",
                summary_reqs.join(" || "),
                min_winning_responses
            )
        }
        holmes_kernel::VerificationSpec::AsyncOob {
            trigger_spec,
            min_hits,
            ..
        } => {
            let inner =
                distill_desensitized_verification_hint(trigger_spec, case_state, finding_target);
            format!("async_oob (min_hits={min_hits}; trigger={inner}; token omitted)")
        }
        holmes_kernel::VerificationSpec::AsyncStatePoll {
            trigger_steps,
            witness_steps,
            poll_intervals_secs,
            ..
        } => {
            format!(
                "async_state_poll (triggers={}, witnesses={}, polls={}; credentials & bodies omitted)",
                trigger_steps.len(),
                witness_steps.len(),
                poll_intervals_secs.len()
            )
        }
    }
}

pub(super) async fn sign_finding(
    State(state): State<AppState>,
    Path((id, fid)): Path<(String, String)>,
    Json(req): Json<SignFindingReq>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let _ = req.expected_revision;

    // Pre-build desensitized Mind Palace card BEFORE appending `FindingSigned` so any unexpected
    // error happens prior to ledger commit instead of stranding a Signed finding (#61)!
    let pre_card_and_acl: Option<(EpisodicCard, BTreeSet<String>)> = if req.approved
        && let Ok(pre_state) = broker.store().read_arc()
        && let Some(finding) = pre_state.findings.get(&fid)
    {
        let slug = |s: &str| -> String {
            s.chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() {
                        c.to_ascii_lowercase()
                    } else {
                        '-'
                    }
                })
                .take(24)
                .collect()
        };
        let card_id = format!("card-{}-{}", slug(&pre_state.case_id), slug(&finding.id));
        let mut tags = BTreeSet::new();
        tags.insert(format!("{:?}", finding.class).to_ascii_lowercase());
        if let Some(ref cwe) = finding.cwe {
            tags.insert(cwe.to_ascii_lowercase());
        }
        let safe_title = truncate_utf8_bytes(
            &scrub_mind_palace_text(&pre_state, &finding.target, &finding.title),
            240,
        );
        let safe_mech = truncate_utf8_bytes(
            &scrub_mind_palace_text(&pre_state, &finding.target, &finding.summary),
            3800,
        );
        let safe_inv = truncate_utf8_bytes(
            &scrub_mind_palace_text(&pre_state, &finding.target, &finding.impact),
            480,
        );
        let safe_ver_hint = truncate_utf8_bytes(
            &distill_desensitized_verification_hint(
                &finding.verification,
                &pre_state,
                &finding.target,
            ),
            3800,
        );
        let safe_signal = anonymize_url_path_template(&finding.target);
        let mut signals = vec![safe_signal];
        for inst in finding
            .instances
            .iter()
            .filter(|i| i.status == holmes_kernel::InstanceVerificationStatus::Verified)
            .take(7)
        {
            let tmpl = anonymize_url_path_template(&inst.location);
            if !tmpl.is_empty() && !signals.contains(&tmpl) {
                signals.push(tmpl);
            }
        }

        let mut allowed_cases = BTreeSet::new();
        allowed_cases.insert(pre_state.case_id.clone());
        if !pre_state.policy.isolate_case_scope
            && let Some(ref pid) = pre_state.program_id
            && !holmes_kernel::is_dedicated_isolated_program_prefix(pid)
        {
            if let Ok(prog) = state.program_store().load(pid) {
                for sc in prog.source_cases {
                    let is_isolated_sib = state
                        .case_dir(&sc)
                        .and_then(|d| CaseStore::new(d).read_arc().ok())
                        .is_some_and(|s| s.policy.isolate_case_scope);
                    if !is_isolated_sib {
                        allowed_cases.insert(sc);
                    }
                }
            }
            for (cid, dir) in state.list_case_dirs() {
                if CaseStore::new(dir).read_arc().ok().is_some_and(|s| {
                    s.program_id.as_deref() == Some(pid.as_str()) && !s.policy.isolate_case_scope
                }) {
                    allowed_cases.insert(cid);
                }
            }
        }
        Some((
            EpisodicCard {
                id: card_id,
                title: safe_title,
                class: finding.class,
                mechanism: safe_mech,
                invariant_pattern: safe_inv,
                signals,
                verification_hint: safe_ver_hint,
                tags,
                source_case_id: pre_state.case_id.clone(),
                published_at_ms: now_ms(),
                mechanism_template: None,
            },
            allowed_cases,
        ))
    } else {
        None
    };

    let updated = broker
        .store()
        .sign_finding_latest(&fid, req.approved, req.reason)
        .map_err(|e| api_err(StatusCode::CONFLICT, e.to_string()))?;

    if req.approved
        && let Some(evo_store) = broker
            .evolution_store()
            .or_else(|| Some(state.evolution_store()))
    {
        record_signed_finding_experience_telemetry(&evo_store, &updated, &fid);
    }

    let mut mp_published = false;
    let mut mp_warning: Option<String> = None;
    if let Some((card, allowed_cases)) = pre_card_and_acl {
        let mp = MindPalaceStore::new(state.mind_palace_dir());
        match mp.publish(MindPalaceKind::EpisodicCard, card, None, allowed_cases, 365) {
            Ok(_) => mp_published = true,
            Err(err) => {
                tracing::warn!(case_id = %updated.case_id, finding_id = %fid, error = %err, "Failed to auto-publish desensitized EpisodicCard on signoff");
                mp_warning = Some(err.to_string());
            }
        }
    }

    let _ = broker.events().send(RuntimeEvent::CaseUpdated {
        case_id: updated.case_id.clone(),
        revision: updated.revision,
    });

    Ok(Json(json!({
        "revision": updated.revision,
        "mind_palace_published": mp_published,
        "mind_palace_warning": mp_warning,
    })))
}

fn record_signed_finding_experience_telemetry(
    evo_store: &holmes_kernel::PlatformEvolutionStore,
    state: &holmes_kernel::CaseState,
    finding_id: &str,
) {
    let Some(finding) = state.findings.get(finding_id) else {
        return;
    };
    let Some(attempt) = finding
        .attempt_id
        .as_deref()
        .and_then(|aid| state.attempts.get(aid))
    else {
        return;
    };
    let mut all_assets: BTreeSet<String> = attempt.mounted_card_ids.clone();
    all_assets.extend(attempt.explicitly_cited_card_ids.iter().cloned());
    if all_assets.is_empty() {
        all_assets.insert(holmes_kernel::BASELINE_UNEXPOSED_ASSET_ID.to_string());
    }
    let snap = evo_store
        .load_snapshot()
        .unwrap_or_else(|_| holmes_kernel::EvolutionSnapshot::default_seeded());
    let digest_by_id: std::collections::BTreeMap<String, String> = snap
        .playbooks
        .iter()
        .map(|p| {
            (
                p.id.clone(),
                holmes_kernel::compute_single_playbook_digest(p),
            )
        })
        .collect();
    let telem_store = holmes_kernel::ExperienceTelemetryStore::new(evo_store.directory());
    let stage = format!("finding_signed:{finding_id}");
    let recorded_at_ms = now_ms();
    for asset_id in all_assets {
        let content_digest = digest_by_id
            .get(&asset_id)
            .cloned()
            .or_else(|| {
                state.imported_cards.get(&asset_id).map(|card| {
                    let bytes = serde_json::to_vec(card).unwrap_or_default();
                    blake3::hash(&bytes).to_hex().to_string()
                })
            })
            .unwrap_or_else(|| blake3::hash(asset_id.as_bytes()).to_hex().to_string());
        let entry = holmes_kernel::ExperienceTelemetry {
            asset_id,
            content_digest,
            case_id: state.case_id.clone(),
            attempt_id: attempt.id.clone(),
            intent_id: attempt.intent_id.clone(),
            model_route: attempt.model_route.clone(),
            target_features: std::collections::BTreeMap::new(),
            mission_phase: "signoff".into(),
            mounted_card_ids: attempt.mounted_card_ids.clone(),
            explicitly_cited_card_ids: attempt.explicitly_cited_card_ids.clone(),
            coverage_delta: 0,
            unlocked_gap_count: 0,
            duplicate_probe_count: 0,
            token_cost: 0,
            elapsed_ms: 0,
            verified_signed_outcome: Some("signed".into()),
            false_narrowed: false,
            pending_async: false,
            stage: stage.clone(),
            idempotency_key: None,
            recorded_at_ms,
        };
        let _ = telem_store.record_live(entry, false);
    }
}

#[derive(Deserialize, Default)]
pub(super) struct DetachFindingInstanceReq {
    #[serde(default)]
    expected_revision: Option<u64>,
    #[serde(default)]
    new_finding_id: Option<String>,
    #[serde(default)]
    reason: Option<String>,
}

pub(super) async fn detach_finding_instance(
    State(state): State<AppState>,
    Path((id, fid, inst_id)): Path<(String, String, String)>,
    body: Option<Json<DetachFindingInstanceReq>>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let req = body.map(|Json(r)| r).unwrap_or_default();
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let clean_fid: String = fid
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(64)
        .collect();
    let default_new_id = format!(
        "{}-detached-{}",
        if clean_fid.is_empty() {
            "finding"
        } else {
            &clean_fid
        },
        &Uuid::new_v4().simple().to_string()[..6]
    );
    let new_finding_id = req
        .new_finding_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or(default_new_id);
    let reason = req
        .reason
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("Detached instance `{inst_id}` from `{fid}` by Operator"));

    let updated = broker
        .store()
        .detach_finding_instance(
            req.expected_revision,
            ActorRole::Operator,
            "operator",
            &fid,
            &inst_id,
            &new_finding_id,
            reason,
        )
        .map_err(|e| api_err(StatusCode::CONFLICT, e.to_string()))?;

    let _ = broker.events().send(RuntimeEvent::CaseUpdated {
        case_id: updated.case_id.clone(),
        revision: updated.revision,
    });
    Ok(Json(json!({
        "revision": updated.revision,
        "finding_id": fid,
        "detached_instance_id": inst_id,
        "new_finding_id": new_finding_id,
    })))
}

pub(super) async fn verify_finding_instance(
    State(state): State<AppState>,
    Path((id, fid, inst_id)): Path<(String, String, String)>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let cur = broker
        .store()
        .read_arc()
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let finding = cur
        .findings
        .get(&fid)
        .ok_or_else(|| api_err(StatusCode::NOT_FOUND, "finding not found"))?;
    if finding.status == holmes_kernel::FindingStatus::Signed {
        return Err(api_err(
            StatusCode::CONFLICT,
            format!(
                "finding `{fid}` is already Operator-Signed and frozen against instance re-verification"
            ),
        ));
    }
    let verifier_id = format!("verifier-{}", &Uuid::new_v4().simple().to_string()[..10]);
    let receipt = broker
        .run_instance_verification(&verifier_id, None, &fid, &inst_id)
        .await
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(serde_json::to_value(receipt).unwrap_or(Value::Null)))
}

#[derive(Deserialize, Default)]
pub(super) struct ConfirmFindingAppendReq {
    #[serde(default)]
    reason: Option<String>,
}

pub(super) async fn confirm_finding_append(
    State(state): State<AppState>,
    Path((id, fid)): Path<(String, String)>,
    body: Option<Json<ConfirmFindingAppendReq>>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let req = body.map(|Json(r)| r).unwrap_or_default();
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let cur = broker
        .store()
        .read_arc()
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let cand = cur
        .findings
        .get(&fid)
        .ok_or_else(|| api_err(StatusCode::NOT_FOUND, "finding not found"))?;
    let Some(ref target_signed_id) = cand.appends_to else {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "finding does not have a pending `appends_to` target",
        ));
    };
    let primary = cur.findings.get(target_signed_id).ok_or_else(|| {
        api_err(
            StatusCode::NOT_FOUND,
            format!("target primary finding `{target_signed_id}` not found"),
        )
    })?;
    if primary.status == holmes_kernel::FindingStatus::Signed
        && cand.status != holmes_kernel::FindingStatus::Verified
    {
        return Err(api_err(
            StatusCode::CONFLICT,
            format!(
                "candidate finding `{fid}` must be independently Verified before appending onto Signed finding `{target_signed_id}`"
            ),
        ));
    }
    let reason = req
        .reason
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            format!("Operator confirmed append into Signed root-cause finding `{target_signed_id}`")
        });
    let patch = holmes_kernel::FindingCurationPatch {
        finding_id: fid.clone(),
        merged_into: Some(target_signed_id.clone()),
        archive_reason: Some(reason),
        ..holmes_kernel::FindingCurationPatch::default()
    };
    let updated = broker
        .store()
        .curate_finding_cas(cur.revision, ActorRole::Operator, "operator", patch)
        .map_err(|e| api_err(StatusCode::CONFLICT, e.to_string()))?;
    let _ = broker.events().send(RuntimeEvent::CaseUpdated {
        case_id: updated.case_id.clone(),
        revision: updated.revision,
    });
    Ok(Json(json!({
        "revision": updated.revision,
        "merged_into": target_signed_id,
    })))
}

#[derive(Deserialize, Default)]
pub(super) struct ReportParams {
    format: Option<String>,
    include_secrets: Option<String>,
    include_rejected: Option<String>,
    verified_only: Option<String>,
}

pub(super) async fn export_report(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<ReportParams>,
) -> Response {
    let Some(dir) = state.case_dir(&id) else {
        return api_err(StatusCode::NOT_FOUND, "case not found").into_response();
    };
    let store = CaseStore::new(dir);
    let Ok(case_state) = store.read_arc() else {
        return api_err(StatusCode::INTERNAL_SERVER_ERROR, "case unreadable").into_response();
    };
    let opts = report::ReportExportOptions {
        include_secrets: flag_on(&q.include_secrets),
        include_rejected: flag_on(&q.include_rejected),
        verified_only: flag_on(&q.verified_only),
    };
    match q.format.as_deref().unwrap_or("md") {
        "json" => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
            report::json_report_with_store_and_options(&case_state, Some(&store), opts),
        )
            .into_response(),
        "sarif" => (
            StatusCode::OK,
            [(
                header::CONTENT_TYPE,
                "application/sarif+json; charset=utf-8",
            )],
            report::sarif_report_with_store_and_options(&case_state, Some(&store), opts),
        )
            .into_response(),
        _ => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/markdown; charset=utf-8")],
            report::markdown_report_with_options(&case_state, Some(&store), opts),
        )
            .into_response(),
    }
}

pub(super) async fn export_program_report(
    State(state): State<AppState>,
    Path(program_id): Path<String>,
    Query(q): Query<ReportParams>,
) -> Response {
    if !valid_case_id(&program_id) {
        return api_err(StatusCode::BAD_REQUEST, "invalid program id").into_response();
    }
    state.sync_programs_and_migrate_orphans();
    let Ok(program) = state.program_store().load(&program_id) else {
        return api_err(StatusCode::NOT_FOUND, "asset program not found").into_response();
    };
    let opts = report::ReportExportOptions {
        include_secrets: flag_on(&q.include_secrets),
        include_rejected: flag_on(&q.include_rejected),
        verified_only: flag_on(&q.verified_only),
    };
    let mut child_cases: Vec<(holmes_kernel::CaseState, CaseStore)> = Vec::new();
    for (_, dir) in state.list_case_dirs() {
        let st_store = CaseStore::new(dir);
        if let Ok(arc_st) = st_store.read_arc()
            && arc_st.program_id.as_deref() == Some(program_id.as_str())
        {
            child_cases.push(((*arc_st).clone(), st_store));
        }
    }
    match q.format.as_deref().unwrap_or("md") {
        "json" => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
            report::program_json_report_with_options(&program, &child_cases, opts),
        )
            .into_response(),
        _ => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/markdown; charset=utf-8")],
            report::program_markdown_report_with_options(&program, &child_cases, opts),
        )
            .into_response(),
    }
}

pub(super) async fn all_findings(State(state): State<AppState>) -> impl IntoResponse {
    let mut list = Vec::new();
    for (case_id, dir) in state.list_case_dirs() {
        let store = CaseStore::new(dir);
        if let Some(idx) = holmes_kernel::ProjectionSqliteIndex::open_if_fresh(&store)
            && let Ok(summary) = idx.query_findings_summary()
        {
            for finding in summary
                .findings
                .into_iter()
                .filter(|f| f.status != holmes_kernel::FindingStatus::Rejected)
            {
                list.push(json!({ "case_id": case_id, "finding": finding }));
            }
            continue;
        }
        if let Ok(st) = store.read_arc() {
            for finding in st
                .findings
                .values()
                .filter(|f| f.status != holmes_kernel::FindingStatus::Rejected)
            {
                list.push(json!({ "case_id": case_id, "finding": finding }));
            }
        }
    }
    Json(list)
}

// ---------------------------------------------------------------------------
// Mind Palace & System Settings (Providers + MCP)
// ---------------------------------------------------------------------------

#[derive(Deserialize, Default)]
pub(super) struct MpQuery {
    text: Option<String>,
    tag: Option<String>,
    case_id: Option<String>,
}

pub(super) async fn list_mind_palace(
    State(state): State<AppState>,
    Query(q): Query<MpQuery>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let mp = MindPalaceStore::new(state.mind_palace_dir());
    let q_case = q.case_id.as_deref().unwrap_or("*").trim();
    let mut res = mp
        .search_for_case(
            q_case,
            &MindPalaceSearchQuery {
                text: q.text,
                tag: q.tag,
                class: None,
                limit: 100,
            },
        )
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    if q_case != "*"
        && state
            .case_dir(q_case)
            .and_then(|d| CaseStore::new(d).read_arc().ok())
            .is_some_and(|s| s.policy.isolate_case_scope)
    {
        res.hits.retain(|hit| {
            let src = hit.source_case_id.trim();
            src == q_case || src.is_empty() || matches!(src, "manual" | "operator-manual")
        });
    }
    Ok(Json(serde_json::to_value(res).unwrap_or(Value::Null)))
}

#[derive(Deserialize)]
pub(super) struct PublishMpReq {
    id: String,
    title: String,
    class: FindingClass,
    mechanism: String,
    invariant_pattern: String,
    verification_hint: String,
    #[serde(default)]
    tags: BTreeSet<String>,
    #[serde(default)]
    allowed_case_ids: BTreeSet<String>,
    source_case_id: String,
    #[serde(default)]
    program_id: Option<String>,
    #[serde(default = "default_ttl")]
    ttl_days: u64,
    #[serde(default)]
    mechanism_template: Option<holmes_kernel::MechanismTemplate>,
}

fn default_ttl() -> u64 {
    90
}

pub(super) async fn publish_mind_palace(
    State(state): State<AppState>,
    Json(req): Json<PublishMpReq>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let mp = MindPalaceStore::new(state.mind_palace_dir());
    let src_trimmed = req.source_case_id.trim();
    let is_manual_card =
        src_trimmed.is_empty() || matches!(src_trimmed, "manual" | "operator-manual");
    // Scrub inline credentials and enforce UTF-8 byte bounds so long Chinese findings never 400 (#25.15, #51, #61).
    let card_state = (!is_manual_card)
        .then(|| {
            state
                .case_dir(src_trimmed)
                .and_then(|d| CaseStore::new(d).read_arc().ok())
        })
        .flatten();
    let scrub = |txt: &str| -> String {
        match &card_state {
            Some(st) => scrub_mind_palace_text(st, "", txt),
            None => {
                let r = report::redact_inline_credentials_in_text(txt);
                let r = mp_email_regex().replace_all(&r, "<redacted-email>");
                mp_phone_regex()
                    .replace_all(&r, "<redacted-phone>")
                    .into_owned()
            }
        }
    };
    let mut allowed = req.allowed_case_ids;
    if allowed.is_empty() {
        let src_is_isolated = card_state
            .as_ref()
            .is_some_and(|st| st.policy.isolate_case_scope);
        if src_is_isolated && !is_manual_card {
            allowed.insert(src_trimmed.to_string());
        } else if let Some(explicit_pid) = req
            .program_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if !holmes_kernel::is_dedicated_isolated_program_prefix(explicit_pid) {
                if let Ok(prog) = state.program_store().load(explicit_pid) {
                    for sc in prog.source_cases {
                        let is_iso = state
                            .case_dir(&sc)
                            .and_then(|d| CaseStore::new(d).read_arc().ok())
                            .is_some_and(|s| s.policy.isolate_case_scope);
                        if !is_iso {
                            allowed.insert(sc);
                        }
                    }
                }
                for (cid, dir) in state.list_case_dirs() {
                    if CaseStore::new(dir).read_arc().ok().is_some_and(|s| {
                        s.program_id.as_deref() == Some(explicit_pid)
                            && !s.policy.isolate_case_scope
                    }) {
                        allowed.insert(cid);
                    }
                }
            } else if !is_manual_card {
                allowed.insert(src_trimmed.to_string());
            }
        } else if !is_manual_card {
            allowed.insert(src_trimmed.to_string());
            if let Some(ref st) = card_state
                && !st.policy.isolate_case_scope
                && let Some(ref pid) = st.program_id
                && !holmes_kernel::is_dedicated_isolated_program_prefix(pid)
                && let Ok(prog) = state.program_store().load(pid)
            {
                for sc in prog.source_cases {
                    let is_iso = state
                        .case_dir(&sc)
                        .and_then(|d| CaseStore::new(d).read_arc().ok())
                        .is_some_and(|s| s.policy.isolate_case_scope);
                    if !is_iso {
                        allowed.insert(sc);
                    }
                }
            }
        }
        // Manual cards published from the global Mind Palace console (`"manual"` / `"operator-manual"`)
        // without a `program_id` keep `allowed` empty so all Cases can search them (#67.2)!
    }
    let card = EpisodicCard {
        id: req.id,
        title: truncate_utf8_bytes(&scrub(&req.title), 240),
        class: req.class,
        mechanism: truncate_utf8_bytes(&scrub(&req.mechanism), 3800),
        invariant_pattern: truncate_utf8_bytes(&scrub(&req.invariant_pattern), 480),
        signals: Vec::new(),
        verification_hint: truncate_utf8_bytes(&scrub(&req.verification_hint), 3800),
        tags: req.tags,
        source_case_id: req.source_case_id,
        published_at_ms: now_ms(),
        mechanism_template: req.mechanism_template,
    };
    let hit = mp
        .publish(
            MindPalaceKind::EpisodicCard,
            card,
            None,
            allowed,
            req.ttl_days,
        )
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    if let Ok(programs) = state.program_store().list() {
        let ts = now_ms();
        for prog in &programs {
            if holmes_kernel::is_dedicated_isolated_program_prefix(&prog.id) {
                continue;
            }
            let _ = state
                .estate_graph()
                .import_legacy_program_and_palace(prog, Some(&mp), ts);
        }
    }
    Ok(Json(serde_json::to_value(hit).unwrap_or(Value::Null)))
}

pub(super) async fn revoke_mind_palace(
    State(state): State<AppState>,
    Path(entry_id): Path<String>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let mp = MindPalaceStore::new(state.mind_palace_dir());
    let hit = mp
        .revoke(&entry_id)
        .map_err(|e| api_err(StatusCode::NOT_FOUND, e.to_string()))?;
    if let Ok(programs) = state.program_store().list() {
        let ts = now_ms();
        for prog in &programs {
            if holmes_kernel::is_dedicated_isolated_program_prefix(&prog.id) {
                continue;
            }
            let _ = state
                .estate_graph()
                .import_legacy_program_and_palace(prog, Some(&mp), ts);
        }
    }
    Ok(Json(serde_json::to_value(hit).unwrap_or(Value::Null)))
}
