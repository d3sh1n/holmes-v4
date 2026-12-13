use super::coverage_view::canonical_route_atoms_for_intent;
use super::settlement::extract_explicit_http_methods;
use crate::tools::policy_intel::{hard_ban_reason_in_text, violates_operator_ban_directives};
use crate::tools::{ToolContext, ToolExecutor, clip_utf8_bytes, sanitize_slug_id};
use holmes_kernel::{
    ActorRole, BlockedEdge, CaseState, DeadEnd, EndpointCoverageNode, Gap, GapStatus, Intent,
    IntentKind, IntentStatus, TargetSpec, endpoint_path_template,
};
use std::collections::BTreeSet;

/// Cognitive planning layer Anti-CAPTCHA check (`v4.2.2` `P2.2`):
/// Rejects intents/leads that explicitly plan concrete OCR/image-processing or 3rd-party CAPTCHA
/// solving libraries (`ddddocr`, `pytesseract`, `easyocr`, `paddleocr`, `2captcha`, `capsolver`,
/// or `PIL`/`cv2` combined with a challenge target), without false-blocking natural Chinese/English
/// observational notes about skipping, avoiding, or routing around CAPTCHA gates.
pub fn contains_hard_captcha_solver_library(text: &str) -> bool {
    let lc = text.to_ascii_lowercase();
    let has_unambiguous_solver_pkg = [
        "ddddocr",
        "pytesseract",
        "easyocr",
        "paddleocr",
        "2captcha",
        "anticaptcha",
        "capsolver",
        "yescaptcha",
        "captcha_ocr",
        "captcha-ocr",
        "captcha_solver",
        "captcha-solver",
    ]
    .iter()
    .any(|kw| lc.contains(kw));
    if has_unambiguous_solver_pkg {
        return true;
    }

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

    [
        "tesseract",
        "from pil",
        "import pil",
        "pillow",
        "image.open(",
        "imageops",
        "imagefilter",
        "import cv2",
        "cv2.",
        "opencv",
    ]
    .iter()
    .any(|kw| lc.contains(kw))
}

/// Execution-layer Anti-CAPTCHA Hard Gate (`v4.2.2` `P2.2`): full solver/OCR/code inspection
/// enforced on `shell_exec`, `fs_write(run_now_args)`, and `crystallize_tool`.
pub fn is_prohibited_captcha_solver_execution(code_or_cmd: &str) -> bool {
    is_prohibited_captcha_solver_text(code_or_cmd)
}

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

impl ToolExecutor {
    /// Record a `BlockedEdge` and `Gap(required_capability="auth_session")` whenever the Platform
    /// Anti-CAPTCHA Hard Gate intercepts a CAPTCHA/Turnstile OCR or solver attempt.
    pub(in crate::tools) fn reject_prohibited_captcha_solver(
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
}

pub(in crate::tools) fn detect_retest_promote_churn_intent(
    id: &str,
    title: &str,
    desc: &str,
) -> Option<String> {
    let id_title_lc = format!("{id} {title}").to_ascii_lowercase();
    let full_lc = format!("{id_title_lc} {desc}").to_ascii_lowercase();

    // Block Strategist from asking exploratory Workers to promote existing Candidate findings to Verified!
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
    None
}

pub(in crate::tools) fn is_census_or_sweep_intent(
    kind: IntentKind,
    id: &str,
    title: &str,
    desc: &str,
) -> bool {
    if kind == IntentKind::ModuleMap {
        return false;
    }
    const HIGH_SPECIFICITY_SWEEP_MARKERS: &[&str] = &[
        "offline quantification",
        "离线量化",
        "offline join",
        "离线关联",
        "cost-factor census",
        "quantify admin-class",
    ];
    let id_lc = id.trim().to_ascii_lowercase();
    if id_lc.contains("-census") || id_lc.starts_with("census-") || id_lc == "census" {
        return true;
    }
    let id_title_lc = format!("{id_lc} {}", title.to_ascii_lowercase());
    if HIGH_SPECIFICITY_SWEEP_MARKERS
        .iter()
        .any(|kw| id_title_lc.contains(kw))
    {
        return true;
    }
    let desc_lc = desc.to_ascii_lowercase();
    HIGH_SPECIFICITY_SWEEP_MARKERS
        .iter()
        .any(|kw| desc_lc.contains(kw))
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
            IntentStatus::HoldDeferred => {}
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
