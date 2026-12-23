//! Risk Gate #1: runnable Case state, slot locks, rate limits, SSRF IP guards, SMS flood protection, and action classification.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use holmes_kernel::{
    ActorRole, ApprovalDecision, ApprovalRequest, ApprovalStatus, CaseOperationalState, CaseState,
    DenialKind, RiskActionClass, RiskTier, TargetSpec, endpoint_path_template,
};
use url::Url;
use uuid::Uuid;

use super::{RuntimeBroker, normalize_workspace_rel_path};
use crate::sandbox::open_nofollow_read;
use crate::{Result, RuntimeError, now_ms};

impl RuntimeBroker {
    // -----------------------------------------------------------------------
    // Guardrails: operational state, budget, slot lock, rate limit, risk gate
    // -----------------------------------------------------------------------

    pub(crate) fn ensure_runnable(&self, actor: ActorRole) -> Result<Arc<CaseState>> {
        self.ensure_runnable_typed(actor).map_err(|(err, _)| err)
    }

    pub(crate) fn ensure_runnable_typed(
        &self,
        actor: ActorRole,
    ) -> std::result::Result<Arc<CaseState>, (RuntimeError, DenialKind)> {
        let state = self
            .store
            .read_arc()
            .map_err(|e| (RuntimeError::from(e), DenialKind::RiskGateDenied))?;
        let allowed_state = state.operational_state == CaseOperationalState::Active
            || (state.operational_state == CaseOperationalState::Paused
                && actor == ActorRole::Verifier);
        if !allowed_state {
            return Err((
                RuntimeError::Denied(format!(
                    "Case '{}' is {:?}; execution blocked",
                    state.case_id, state.operational_state
                )),
                DenialKind::CaseNotRunnable,
            ));
        }
        if actor != ActorRole::Verifier
            && let Some(max) = state.policy.max_executions
            && state.executions.len() as u64 >= max
        {
            return Err((
                RuntimeError::Denied(format!(
                    "Case execution budget ({max}) exhausted; ask operator to raise policy limit"
                )),
                DenialKind::RiskGateDenied,
            ));
        }
        Ok(state)
    }

    pub(crate) fn slot_mutex(&self, key: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut guard = self.slot_locks.lock().unwrap_or_else(|e| e.into_inner());
        Arc::clone(
            guard
                .entry(key.to_string())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        )
    }

    pub(crate) async fn enforce_rate_limit(&self, host: &str, min_interval_ms: Option<u64>) {
        let Some(min_ms) = min_interval_ms.filter(|m| *m > 0) else {
            return;
        };
        let min_dur = Duration::from_millis(min_ms);
        let sleep_for = {
            let mut map = self.host_last_req.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            if let Some(last) = map.get(host) {
                let elapsed = now.saturating_duration_since(*last);
                if elapsed < min_dur {
                    let wait = min_dur - elapsed;
                    map.insert(host.to_string(), now + wait);
                    Some(wait)
                } else {
                    map.insert(host.to_string(), now);
                    None
                }
            } else {
                map.insert(host.to_string(), now);
                None
            }
        };
        if let Some(wait) = sleep_for {
            tokio::time::sleep(wait).await;
        }
    }

    /// Public Risk Gate #1 entry point for out-of-broker network/browser actions
    /// (such as `mcp:chrome-hook:browser_replay` after effective URL resolution).
    #[allow(clippy::too_many_arguments)]
    pub async fn enforce_external_risk_gate(
        &self,
        state: &CaseState,
        exec_id: &str,
        actor: ActorRole,
        actor_id: &str,
        action_class: RiskActionClass,
        target: Option<String>,
        pattern_key: &str,
        summary: &str,
    ) -> Result<()> {
        self.enforce_risk_gate(
            state,
            exec_id,
            actor,
            actor_id,
            None,
            action_class,
            target,
            pattern_key,
            summary,
            false,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn enforce_external_risk_gate_with_intent(
        &self,
        state: &CaseState,
        exec_id: &str,
        actor: ActorRole,
        actor_id: &str,
        intent_id: Option<&str>,
        action_class: RiskActionClass,
        target: Option<String>,
        pattern_key: &str,
        summary: &str,
    ) -> Result<()> {
        self.enforce_risk_gate(
            state,
            exec_id,
            actor,
            actor_id,
            intent_id,
            action_class,
            target,
            pattern_key,
            summary,
            false,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn enforce_risk_gate(
        &self,
        state: &CaseState,
        exec_id: &str,
        actor: ActorRole,
        actor_id: &str,
        intent_id: Option<&str>,
        action_class: RiskActionClass,
        target: Option<String>,
        pattern_key: &str,
        summary: &str,
        verifier_bypass_allowed: bool,
    ) -> Result<()> {
        match state.evaluate_risk_for(actor, actor_id, intent_id, action_class, Some(pattern_key)) {
            RiskTier::Auto => Ok(()),
            RiskTier::Deny => Err(RuntimeError::Denied(format!(
                "action [{action_class:?}] '{summary}' is denied by BoundaryPolicy"
            ))),
            // Independent Verifiers skip interactive approval for idempotent reads ONLY.
            // A verification spec is written by the same model that proposed the finding, so
            // letting it replay state-changing requests would make "verification" an
            // approval-free `DELETE`/`POST`. Non-idempotent replays go through the gate like
            // any other call: the operator sees an approval request, and a replay that nobody
            // approves is recorded as `Inconclusive` (never `Falsified`, never silent).
            RiskTier::Approve if actor == ActorRole::Verifier && verifier_bypass_allowed => Ok(()),
            RiskTier::Approve => {
                let req = ApprovalRequest {
                    id: format!("appr-{}", &Uuid::new_v4().simple().to_string()[..12]),
                    execution_id: exec_id.to_string(),
                    actor,
                    actor_id: actor_id.to_string(),
                    action_class,
                    target,
                    pattern_key: pattern_key.to_string(),
                    summary: summary.to_string(),
                    details_artifact_hash: None,
                    requested_at_ms: now_ms(),
                    status: ApprovalStatus::Pending,
                    resolved_at_ms: None,
                    operator_note: None,
                };
                match self
                    .approvals
                    .request_and_wait(&self.store, &self.events, req, self.approval_timeout)
                    .await?
                {
                    ApprovalDecision::ApprovedOnce | ApprovalDecision::ApprovedPattern { .. } => {
                        Ok(())
                    }
                    ApprovalDecision::Denied { reason } => {
                        Err(RuntimeError::ApprovalRejected(reason))
                    }
                }
            }
        }
    }

    pub fn known_vault_test_roles(&self) -> BTreeSet<String> {
        let _guard = self.fs_write_lock.lock().unwrap_or_else(|e| e.into_inner());
        crate::vault::collect_known_vault_roles(&self.store)
    }

    /// True when an in-scope mutating HTTP request (`POST`, `PUT`, `PATCH`, `DELETE`) targets an
    /// active `DomainFixture` that is either `created_by_holmes == true` OR owned by one of the
    /// Case's configured `auth_profiles` test roles, and does NOT hit an account/org destruction
    /// endpoint, SMS dispatch endpoint, or out-of-scope target (`Risk Gate #1` Rule 6).
    #[allow(clippy::too_many_arguments)]
    pub fn is_mutating_http_preauthorized(
        &self,
        state: &CaseState,
        in_scope: bool,
        is_sms: bool,
        action_class: RiskActionClass,
        method_upper: &str,
        parsed: &Url,
        req_body: Option<&str>,
    ) -> bool {
        if !in_scope
            || is_sms
            || action_class == RiskActionClass::OutOfScopeEgress
            || !matches!(method_upper, "POST" | "PUT" | "PATCH" | "DELETE")
            || is_account_destruction_endpoint(parsed.path())
        {
            return false;
        }
        if state.fixture_bag.fixtures.is_empty() {
            return false;
        }
        let known_vault_roles = self.known_vault_test_roles();
        let path_with_query = match parsed.query() {
            Some(q) if !q.is_empty() => format!("{}?{q}", parsed.path()),
            _ => parsed.path().to_string(),
        };
        if state
            .fixture_bag
            .is_write_target_preauthorized(&path_with_query, &known_vault_roles)
        {
            return true;
        }
        if let Some(body_trimmed) = req_body.map(str::trim).filter(|s| s.starts_with('{'))
            && let Ok(serde_json::Value::Object(map)) =
                serde_json::from_str::<serde_json::Value>(body_trimmed)
        {
            for (k, v) in &map {
                let kl = k.trim().to_ascii_lowercase();
                let is_id_key = kl == "id"
                    || kl == "uuid"
                    || kl.ends_with("_id")
                    || k.trim().ends_with("Id")
                    || kl.ends_with("_uuid");
                if !is_id_key {
                    continue;
                }
                let scalar_opt = match v {
                    serde_json::Value::String(s) if !s.trim().is_empty() && s.len() <= 128 => {
                        Some(s.trim().to_string())
                    }
                    serde_json::Value::Number(n) => n
                        .as_u64()
                        .filter(|&u| u > 0)
                        .map(|u| u.to_string())
                        .or_else(|| n.as_i64().filter(|&i| i > 0).map(|i| i.to_string())),
                    _ => None,
                };
                if let Some(id_val) = scalar_opt {
                    let synthetic_path = format!("{}?id={id_val}", parsed.path());
                    if state
                        .fixture_bag
                        .is_write_target_preauthorized(&synthetic_path, &known_vault_roles)
                    {
                        return true;
                    }
                }
            }
        }
        false
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn enforce_http_risk_gate(
        &self,
        state: &CaseState,
        exec_id: &str,
        actor: ActorRole,
        actor_id: &str,
        intent_id: Option<&str>,
        action_class: RiskActionClass,
        target: Option<String>,
        pattern_key: &str,
        summary: &str,
        verifier_bypass_allowed: bool,
        preauthorized_write: bool,
    ) -> Result<()> {
        if preauthorized_write
            && actor != ActorRole::Verifier
            && state.evaluate_risk_for(actor, actor_id, intent_id, action_class, Some(pattern_key))
                == RiskTier::Approve
        {
            return Ok(());
        }
        self.enforce_risk_gate(
            state,
            exec_id,
            actor,
            actor_id,
            intent_id,
            action_class,
            target,
            pattern_key,
            summary,
            verifier_bypass_allowed,
        )
        .await
    }
}

pub(crate) fn operator_ban_error(rule: &holmes_kernel::DenyRule) -> RuntimeError {
    RuntimeError::Denied(format!(
        "blocked by operator ban `{}` ({})",
        rule.label, rule.reason
    ))
}

pub(crate) fn pending_chat_hold_error(hold: &holmes_kernel::PendingChatHold) -> RuntimeError {
    RuntimeError::Denied(format!(
        "Denied by operator ban hold (TRANSIENT PENDING CONFIRMATION — NOT a permanent ban; pivot to other routes now, intent auto-reopens if released): `{}` ({})",
        hold.label, hold.reason
    ))
}

fn is_compound_shell_command(cmd: &str) -> bool {
    cmd.trim().chars().any(|c| {
        c.is_whitespace()
            || matches!(
                c,
                '|' | '&' | ';' | '>' | '<' | '$' | '`' | '*' | '?' | '(' | ')' | '\'' | '"'
            )
    })
}

const OFFLINE_READONLY_ALLOWLIST: &[&str] = &[
    "ls",
    "cat",
    "head",
    "tail",
    "grep",
    "rg",
    "jq",
    "file",
    "strings",
    "objdump",
    "wc",
    "sort",
    "uniq",
    "cut",
    "tr",
    "sha256sum",
];

fn is_system_readonly_binary(cmd: &str) -> bool {
    let trimmed = cmd.trim();
    if trimmed.is_empty() || trimmed.starts_with("./") || trimmed.starts_with("../") {
        return false;
    }
    let basename = if let Some((dir, base)) = trimmed.rsplit_once('/') {
        if !matches!(
            dir,
            "/bin" | "/usr/bin" | "/usr/local/bin" | "/opt/homebrew/bin"
        ) {
            return false;
        }
        base
    } else {
        trimmed
    };
    OFFLINE_READONLY_ALLOWLIST.contains(&basename)
}

/// Parse a simple POSIX single-command string into literal `argv` tokens ONLY when there are
/// ZERO unquoted shell metacharacters (`|`, `&`, `;`, `<`, `>`, `(`, `)`, `$`, `` ` ``, `*`, `?`,
/// `~`, `#`, `\n`, `\r`), balanced quotes, no variable/command expansion inside `"..."`, and
/// `argv[0]` is a system binary in `OFFLINE_READONLY_ALLOWLIST`.
///
/// This lets single-string read-only invocations like `grep 'a|b' file` or `jq . a.json` execute
/// directly via `execve` without spawning `sh -c`, while any real pipeline (`grep a | sh`) or
/// expansion (`curl -X"$M"`) falls back to shell handling and escalates cleanly.
pub fn try_split_readonly_offline_argv(raw: &str) -> Option<(String, Vec<String>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\n') || trimmed.contains('\r') {
        return None;
    }
    let mut tokens: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut mode = 0u8; // 0 = unquoted, 1 = single-quoted, 2 = double-quoted
    for ch in trimmed.chars() {
        match mode {
            0 => {
                if ch.is_ascii_whitespace() {
                    if in_token {
                        tokens.push(std::mem::take(&mut cur));
                        in_token = false;
                    }
                } else if ch == '\'' {
                    mode = 1;
                    in_token = true;
                } else if ch == '"' {
                    mode = 2;
                    in_token = true;
                } else if matches!(
                    ch,
                    '|' | '&'
                        | ';'
                        | '<'
                        | '>'
                        | '('
                        | ')'
                        | '$'
                        | '`'
                        | '*'
                        | '?'
                        | '~'
                        | '#'
                        | '\\'
                ) {
                    return None;
                } else {
                    cur.push(ch);
                    in_token = true;
                }
            }
            1 => {
                if ch == '\'' {
                    mode = 0;
                } else {
                    cur.push(ch);
                }
            }
            2 => {
                if ch == '"' {
                    mode = 0;
                } else if matches!(ch, '$' | '`' | '\\') {
                    return None;
                } else {
                    cur.push(ch);
                }
            }
            _ => unreachable!(),
        }
    }
    if mode != 0 {
        return None;
    }
    if in_token {
        tokens.push(cur);
    }
    let first = tokens.first()?;
    if first.contains('=') || !is_system_readonly_binary(first) {
        return None;
    }
    let cmd = tokens.remove(0);
    Some((cmd, tokens))
}

pub(crate) fn normalize_shell_command_and_args(
    command: &str,
    args: &[String],
) -> (String, Vec<String>) {
    if args.is_empty()
        && let Some((bin, parsed_args)) = try_split_readonly_offline_argv(command)
    {
        return (bin, parsed_args);
    }
    if is_compound_shell_command(command) {
        if args.is_empty() {
            (
                "sh".to_string(),
                vec!["-c".to_string(), command.to_string()],
            )
        } else {
            let escaped_args: Vec<String> = args
                .iter()
                .map(|a| format!("'{}'", a.replace('\'', "'\\''")))
                .collect();
            (
                "sh".to_string(),
                vec![
                    "-c".to_string(),
                    format!("{command} {}", escaped_args.join(" ")),
                ],
            )
        }
    } else {
        (command.to_string(), args.to_vec())
    }
}

fn percent_decode_multi(raw: &str) -> String {
    let mut cur = raw.replace('\0', "");
    for _ in 0..3 {
        let bytes = cur.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%'
                && i + 5 < bytes.len()
                && matches!(bytes[i + 1], b'u' | b'U')
                && let (Some(d0), Some(d1), Some(d2), Some(d3)) = (
                    (bytes[i + 2] as char).to_digit(16),
                    (bytes[i + 3] as char).to_digit(16),
                    (bytes[i + 4] as char).to_digit(16),
                    (bytes[i + 5] as char).to_digit(16),
                )
            {
                let cp = (d0 << 12) | (d1 << 8) | (d2 << 4) | d3;
                if cp != 0
                    && let Some(ch) = char::from_u32(cp)
                {
                    let mut ubuf = [0u8; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut ubuf).as_bytes());
                }
                i += 6;
            } else if bytes[i] == b'%'
                && i + 2 < bytes.len()
                && let (Some(hi), Some(lo)) = (
                    (bytes[i + 1] as char).to_digit(16),
                    (bytes[i + 2] as char).to_digit(16),
                )
            {
                let b = ((hi << 4) | lo) as u8;
                if b != 0 {
                    out.push(b);
                }
                i += 3;
            } else {
                out.push(bytes[i]);
                i += 1;
            }
        }
        let next = String::from_utf8_lossy(&out).into_owned();
        if next == cur {
            break;
        }
        cur = next;
    }
    cur
}

pub fn classify_http_action(
    state: &CaseState,
    host: &str,
    port: Option<u16>,
    path: &str,
    query: &str,
    method_upper: &str,
) -> (bool, bool, bool, RiskActionClass) {
    let in_scope = state.is_network_in_scope(host, port);
    let is_osint = !in_scope && state.policy.is_osint_host(host);
    let is_sms = is_sms_dispatch_path(path, query);
    let class = if in_scope {
        if method_upper == "DELETE" {
            RiskActionClass::ExploitDelivery
        } else if is_sms || !matches!(method_upper, "GET" | "HEAD" | "OPTIONS") {
            RiskActionClass::NetworkWrite
        } else {
            RiskActionClass::NetworkRead
        }
    } else if is_osint {
        RiskActionClass::OsintQuery
    } else {
        RiskActionClass::OutOfScopeEgress
    };
    (in_scope, is_osint, is_sms, class)
}

pub(crate) fn is_sms_dispatch_path(path: &str, query: &str) -> bool {
    let decoded_path = holmes_kernel::model::normalize_rule_path(path).to_ascii_lowercase();
    let decoded_query = percent_decode_multi(query).to_ascii_lowercase();
    let direct = [
        "sendcheckcode",
        "loginsendcheckcode",
        "sendsms",
        "sendotp",
        "sendcode",
        "sendverifycode",
        "getverifycode",
        "sendverificationcode",
        "getverificationcode",
        "verificationcode",
        "verify_code",
        "send_sms",
        "send_code",
        "send_otp",
        "smscode",
        "mobilecode",
        "phonecode",
        "/sms/send",
        "/sms/push",
        "/otp/send",
        "/captcha/send",
        "/verify/send",
    ]
    .iter()
    .any(|kw| decoded_path.contains(kw) || decoded_query.contains(kw));
    if direct {
        return true;
    }
    let has_channel = ["sms", "otp", "vcode", "checkcode", "captcha", "verify"]
        .iter()
        .any(|k| decoded_path.contains(k) || decoded_query.contains(k));
    let has_verb = ["send", "dispatch", "request", "trigger", "push"]
        .iter()
        .any(|k| decoded_path.contains(k) || decoded_query.contains(k));
    has_channel && has_verb
}

fn is_synthetic_mobile_number(cand: &str) -> bool {
    matches!(
        cand,
        "13800138000"
            | "13800000000"
            | "13000000000"
            | "13900000000"
            | "11111111111"
            | "12345678901"
            | "10000000000"
    ) || cand.ends_with("00000000")
}

pub(crate) fn extract_real_mobile_number(blob: &str) -> Option<String> {
    let decoded = percent_decode_multi(blob);
    let bytes = decoded.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'1' && i + 1 < bytes.len() && matches!(bytes[i + 1], b'3'..=b'9') {
            // Allow bare boundary OR explicit `+86` / `0086` / `86-` / `86 ` prefix (#39).
            let valid_left_boundary = (i == 0 || !bytes[i - 1].is_ascii_digit())
                || (i >= 3 && (&bytes[i - 3..i] == b"+86" || &bytes[i - 3..i] == b" 86"))
                || (i >= 2
                    && &bytes[i - 2..i] == b"86"
                    && (i == 2 || !bytes[i - 3].is_ascii_digit()))
                || (i >= 4
                    && &bytes[i - 4..i] == b"0086"
                    && (i == 4 || !bytes[i - 5].is_ascii_digit()));
            if valid_left_boundary {
                let mut digits = String::with_capacity(11);
                let mut j = i;
                while j < bytes.len() && digits.len() < 11 {
                    let b = bytes[j];
                    if b.is_ascii_digit() {
                        digits.push(b as char);
                        j += 1;
                    } else if matches!(b, b'-' | b' ')
                        && matches!(digits.len(), 3 | 7)
                        && j + 1 < bytes.len()
                        && bytes[j + 1].is_ascii_digit()
                    {
                        j += 1;
                    } else {
                        break;
                    }
                }
                let valid_right_boundary =
                    digits.len() == 11 && (j == bytes.len() || !bytes[j].is_ascii_digit());
                if valid_right_boundary {
                    if !is_synthetic_mobile_number(&digits) {
                        return Some(digits);
                    }
                    i = j;
                    continue;
                }
            }
        }
        i += 1;
    }
    None
}

pub(crate) fn load_persisted_sms_dispatches(case_dir: &Path) -> HashSet<String> {
    let path = case_dir.join("sms_guard.json");
    fs::read(&path)
        .ok()
        .and_then(|b| serde_json::from_slice::<Vec<String>>(&b).ok())
        .map(|v| v.into_iter().collect())
        .unwrap_or_default()
}

fn canonical_sms_path_key(raw_path: &str) -> String {
    let mut canon = holmes_kernel::model::normalize_rule_path(raw_path);
    loop {
        let mut stripped_any = false;
        for ext in [
            ".json", ".xml", ".html", ".htm", ".do", ".action", ".php", ".jsp", ".aspx",
        ] {
            if let Some(stripped) = canon.strip_suffix(ext)
                && !stripped.is_empty()
            {
                canon = stripped.to_string();
                stripped_any = true;
                break;
            }
        }
        if !stripped_any {
            break;
        }
    }
    endpoint_path_template(&canon).to_ascii_lowercase()
}

pub(crate) fn check_sms_flood_guard(
    case_dir: &Path,
    mem_set: &Mutex<HashSet<String>>,
    in_scope: bool,
    is_sms_endpoint: bool,
    parsed: &Url,
    body: Option<&str>,
) -> Result<Option<String>> {
    if !in_scope || !is_sms_endpoint {
        return Ok(None);
    }
    let inspect_blob = format!(
        "{} {} {}",
        parsed.path(),
        parsed.query().unwrap_or(""),
        body.unwrap_or("")
    );
    let Some(real_phone) = extract_real_mobile_number(&inspect_blob) else {
        return Ok(None);
    };
    let origin_lc = parsed.origin().ascii_serialization().to_ascii_lowercase();
    let path_tpl = canonical_sms_path_key(parsed.path());
    let key = format!("{origin_lc}|{path_tpl}|{real_phone}");
    let already = {
        let mut g = mem_set.lock().unwrap_or_else(|e| e.into_inner());
        for k in load_persisted_sms_dispatches(case_dir) {
            g.insert(k);
        }
        g.contains(&key)
    };
    if already {
        return Err(RuntimeError::Denied(format!(
            "SMS flood guard: real mobile number '{real_phone}' was already contacted on '{}'. Use synthetic non-routable test numbers (e.g. '10000000000' or '13800138000') for rate-limit / branch differential probes so the operator's account/phone is never flooded.",
            parsed.path()
        )));
    }
    Ok(Some(key))
}

pub(crate) fn commit_sms_dispatch(
    case_dir: &Path,
    mem_set: &Mutex<HashSet<String>>,
    key: &str,
    raw_path: &str,
) -> Result<()> {
    let all_keys: Vec<String> = {
        let mut g = mem_set.lock().unwrap_or_else(|e| e.into_inner());
        for k in load_persisted_sms_dispatches(case_dir) {
            g.insert(k);
        }
        if !g.insert(key.to_string()) {
            let phone = key.rsplit('|').next().unwrap_or("unknown");
            return Err(RuntimeError::Denied(format!(
                "SMS flood guard: real mobile number '{phone}' was already contacted on '{raw_path}'."
            )));
        }
        let mut sorted: Vec<String> = g.iter().cloned().collect();
        sorted.sort();
        sorted
    };
    if case_dir.is_dir()
        && let Ok(bytes) = serde_json::to_vec(&all_keys)
    {
        let tmp = case_dir.join(format!(
            ".tmp.sms_guard.{}.json",
            &Uuid::new_v4().simple().to_string()[..8]
        ));
        if fs::write(&tmp, &bytes).is_ok() {
            let _ = fs::rename(&tmp, case_dir.join("sms_guard.json"));
        } else {
            let _ = fs::remove_file(&tmp);
        }
    }
    Ok(())
}

/// Returns `true` when `ip` is loopback, RFC1918 private, link-local (including cloud metadata
/// `169.254.169.254`), CGNAT (`100.64.0.0/10`, including `100.100.100.200`), unspecified,
/// multicast/broadcast, benchmarking/reserved, IPv6 ULA/link-local/loopback, or an IPv4-mapped
/// / NAT64 form of any of those ranges (#1).
pub fn is_forbidden_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_forbidden_v4(mapped);
            }
            let segs = v6.segments();
            // NAT64 well-known prefix 64:ff9b::/96 embeds IPv4 in the final 32 bits.
            if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6].iter().all(|&s| s == 0) {
                let v4 = Ipv4Addr::new(
                    (segs[6] >> 8) as u8,
                    segs[6] as u8,
                    (segs[7] >> 8) as u8,
                    segs[7] as u8,
                );
                return is_forbidden_v4(v4);
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (segs[0] & 0xfe00) == 0xfc00 // fc00::/7 Unique Local
                || (segs[0] & 0xffc0) == 0xfe80 // fe80::/10 Link-Local
                || (segs[0] == 0x2001 && segs[1] == 0x0db8) // documentation
        }
    }
}

fn is_forbidden_v4(v4: Ipv4Addr) -> bool {
    let oct = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_multicast()
        || v4.is_broadcast()
        || oct[0] == 0
        || (oct[0] == 100 && (oct[1] & 0xc0) == 64) // 100.64.0.0/10 CGNAT / Aliyun metadata
        || (oct[0] == 192 && oct[1] == 0 && oct[2] == 0) // 192.0.0.0/24 IETF protocol assignments & Oracle 192.0.0.192 metadata
        || (oct[0] == 198 && matches!(oct[1], 18 | 19)) // 198.18.0.0/15 benchmarking
        || (oct[0] == 192 && oct[1] == 0 && oct[2] == 2)
        || (oct[0] == 198 && oct[1] == 51 && oct[2] == 100)
        || (oct[0] == 203 && oct[1] == 0 && oct[2] == 113)
        || oct[0] >= 240
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        other => other,
    }
}

fn is_non_public_ip_explicitly_authorized(
    state: &CaseState,
    requested_host: &str,
    port: u16,
    resolved_ip: IpAddr,
) -> bool {
    let norm_ip = normalize_ip(resolved_ip);
    let ip_str = norm_ip.to_string();
    let req_host_lc = requested_host
        .trim()
        .trim_matches(['[', ']'])
        .to_ascii_lowercase();
    for target in state.targets.values() {
        match target {
            TargetSpec::Cidr { .. } => {
                if target.matches_network(&ip_str, Some(port)) {
                    return true;
                }
            }
            TargetSpec::WebOrigin { origin, .. } => {
                if let Ok(u) = Url::parse(origin)
                    && let Some(th) = u.host_str()
                {
                    let th_clean = th.trim_matches(['[', ']']);
                    if th_clean.eq_ignore_ascii_case("localhost")
                        && req_host_lc == "localhost"
                        && norm_ip.is_loopback()
                        && target.matches_network("localhost", Some(port))
                    {
                        return true;
                    }
                    if let Ok(declared_ip) = th_clean.parse::<IpAddr>()
                        && req_host_lc == th_clean.to_ascii_lowercase()
                        && normalize_ip(declared_ip) == norm_ip
                        && target.matches_network(th_clean, Some(port))
                    {
                        return true;
                    }
                }
            }
            TargetSpec::HostPort { host: th, .. } => {
                let th_clean = th.trim().trim_matches(['[', ']']);
                if th_clean.eq_ignore_ascii_case("localhost")
                    && req_host_lc == "localhost"
                    && norm_ip.is_loopback()
                    && target.matches_network("localhost", Some(port))
                {
                    return true;
                }
                if let Ok(declared_ip) = th_clean.parse::<IpAddr>()
                    && normalize_ip(declared_ip) == norm_ip
                    && target.matches_network(th_clean, Some(port))
                {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

fn is_hard_loopback_or_cloud_metadata_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_link_local()
                || v4.octets() == [100, 100, 100, 200]
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xffc0) == 0xfe80
                || v6.to_ipv4_mapped().is_some_and(|v4| {
                    v4.is_loopback()
                        || v4.is_unspecified()
                        || v4.is_link_local()
                        || v4.octets() == [100, 100, 100, 200]
                })
        }
    }
}

pub(crate) async fn resolve_and_validate_target_addrs_with_proxy(
    state: &CaseState,
    host: &str,
    port: u16,
    dns_overrides: &Mutex<HashMap<String, Vec<IpAddr>>>,
    proxy_cfg: Option<&holmes_kernel::UpstreamProxyConfig>,
) -> Result<Vec<SocketAddr>> {
    let clean_host = host.trim().trim_matches(['[', ']']);
    // Layer 1 Anti-Self-Ping preflight on `(clean_host, port)` before DNS or upstream proxy delegation.
    crate::oob_daemon::check_not_self_oob_target(clean_host, port, &[])?;

    let active_proxy = proxy_cfg.filter(|c| c.enabled && !c.should_bypass_host(clean_host));
    let has_upstream_proxy = active_proxy.is_some();
    let trust_proxy_dns = active_proxy
        .is_some_and(|c| c.trust_proxy_dns || c.normalized_scheme() == "socks5h")
        || (has_upstream_proxy
            && std::env::var("HOLMES_TRUST_UPSTREAM_PROXY_DNS")
                .ok()
                .is_some_and(|v| matches!(v.trim(), "1" | "true" | "yes")));

    let override_ips = dns_overrides
        .lock()
        .ok()
        .and_then(|g| g.get(&clean_host.to_ascii_lowercase()).cloned());

    if let Some(ips) = override_ips {
        if ips.is_empty() {
            return Err(RuntimeError::Denied(format!(
                "DNS override for '{clean_host}' resolved to zero addresses"
            )));
        }
        let resolved: Vec<SocketAddr> = ips.iter().map(|&ip| SocketAddr::new(ip, port)).collect();
        crate::oob_daemon::check_not_self_oob_target(clean_host, port, &resolved)?;
        for &ip in &ips {
            if is_forbidden_non_public_ip(ip)
                && !is_non_public_ip_explicitly_authorized(state, clean_host, port, ip)
            {
                return Err(RuntimeError::Denied(format!(
                    "DNS SSRF guard: '{clean_host}' resolved to private/loopback/metadata IP {ip}, which is not explicitly authorized in Case Scope"
                )));
            }
        }
        return Ok(resolved);
    }

    if let Ok(ip) = clean_host.parse::<IpAddr>() {
        let addr = SocketAddr::new(ip, port);
        crate::oob_daemon::check_not_self_oob_target(clean_host, port, &[addr])?;
        if is_forbidden_non_public_ip(ip)
            && !is_non_public_ip_explicitly_authorized(state, clean_host, port, ip)
        {
            return Err(RuntimeError::Denied(format!(
                "SSRF guard: non-public IP '{ip}' is not explicitly authorized in Case Scope"
            )));
        }
        return Ok(vec![addr]);
    }

    if clean_host.eq_ignore_ascii_case("localhost") {
        let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let addr = SocketAddr::new(lo, port);
        crate::oob_daemon::check_not_self_oob_target(clean_host, port, &[addr])?;
        if !is_non_public_ip_explicitly_authorized(state, clean_host, port, lo) {
            return Err(RuntimeError::Denied(
                "SSRF guard: 'localhost' loopback is not explicitly authorized in Case Scope"
                    .into(),
            ));
        }
        return Ok(vec![addr]);
    }

    let host_lc = clean_host.to_ascii_lowercase();
    let allow_proxy_only_dns = has_upstream_proxy
        && (trust_proxy_dns
            || [
                ".test",
                ".corp",
                ".internal",
                ".local",
                ".lan",
                ".intranet",
                ".svc",
                ".cluster.local",
            ]
            .iter()
            .any(|sfx| host_lc.ends_with(sfx)));
    let lookup_timeout = if has_upstream_proxy {
        Duration::from_secs(3)
    } else {
        Duration::from_secs(8)
    };
    match tokio::time::timeout(lookup_timeout, tokio::net::lookup_host((clean_host, port))).await {
        Ok(Ok(iter)) => {
            let addrs: Vec<SocketAddr> = iter.collect();
            if addrs.is_empty() {
                crate::oob_daemon::check_not_self_oob_target(clean_host, port, &[])?;
                if allow_proxy_only_dns {
                    return Ok(Vec::new());
                }
                return Err(RuntimeError::Io(std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    format!("DNS resolution returned no addresses for '{clean_host}'"),
                )));
            }
            crate::oob_daemon::check_not_self_oob_target(clean_host, port, &addrs)?;
            let mut has_fake_or_split_private = false;
            for addr in &addrs {
                let ip = addr.ip();
                if is_forbidden_non_public_ip(ip)
                    && !is_non_public_ip_explicitly_authorized(state, clean_host, port, ip)
                {
                    let is_fake_ip_v4 = matches!(
                        normalize_ip(ip),
                        IpAddr::V4(v4) if v4.octets()[0] == 198 && matches!(v4.octets()[1], 18 | 19)
                    );
                    if !is_hard_loopback_or_cloud_metadata_ip(ip) {
                        if allow_proxy_only_dns || (has_upstream_proxy && is_fake_ip_v4) {
                            has_fake_or_split_private = true;
                            continue;
                        }
                        if is_fake_ip_v4 {
                            // Transparent Layer-3 TUN proxy Fake-IP (`198.18.0.0/15`, e.g. macOS/Linux
                            // Clash/Surge/sing-box TUN without an explicit HTTP upstream proxy): allow
                            // direct TCP connection to the OS-resolved TUN Fake-IP for in-scope domains.
                            continue;
                        }
                    }
                    return Err(RuntimeError::Denied(format!(
                        "DNS SSRF guard: '{clean_host}' resolved to private/loopback/metadata IP {ip}, which is not explicitly authorized in Case Scope"
                    )));
                }
            }
            if has_fake_or_split_private || trust_proxy_dns {
                // Delegate domain resolution to the remote upstream proxy rather than pinning a local Fake-IP.
                Ok(Vec::new())
            } else {
                Ok(addrs)
            }
        }
        Ok(Err(e)) => {
            if allow_proxy_only_dns {
                Ok(Vec::new())
            } else {
                Err(RuntimeError::Io(e))
            }
        }
        Err(_) => {
            if allow_proxy_only_dns {
                Ok(Vec::new())
            } else {
                Err(RuntimeError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("DNS lookup timed out for '{clean_host}'"),
                )))
            }
        }
    }
}

pub(crate) fn collect_command_and_referenced_scripts(
    workspace_dir: &Path,
    cwd: Option<&str>,
    command: &str,
    args: &[String],
    stdin: Option<&str>,
) -> String {
    let mut inspect = format!("{command} {}", args.join(" "));
    if let Some(s) = stdin.filter(|s| !s.is_empty()) {
        inspect.push('\n');
        inspect.push_str(s);
    }
    let norm_cwd = cwd
        .map(normalize_workspace_rel_path)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    for tok in std::iter::once(command).chain(args.iter().map(String::as_str)) {
        for cand in tok.split_whitespace() {
            let trimmed = cand.trim_matches(['\'', '"', ';', ')', '(', ',']);
            let norm_rel = normalize_workspace_rel_path(trimmed);
            if norm_rel.is_empty() || norm_rel.starts_with('-') {
                continue;
            }
            let looks_script = norm_rel.ends_with(".py")
                || norm_rel.ends_with(".sh")
                || norm_rel.ends_with(".js")
                || norm_rel.ends_with(".mjs")
                || norm_rel.ends_with(".rb")
                || norm_rel.ends_with(".pl")
                || norm_rel.ends_with(".php")
                || norm_rel.contains("tools/")
                || norm_rel.contains("intents/")
                || norm_rel.contains("scratch/");
            if !looks_script {
                continue;
            }
            let mut candidate_rels = Vec::with_capacity(2);
            if let Some(ref c) = norm_cwd {
                candidate_rels.push(format!("{c}/{norm_rel}"));
            }
            candidate_rels.push(norm_rel.to_string());
            for rel in candidate_rels {
                if let Ok(p) = crate::sandbox::resolve_jailed_path_within(
                    workspace_dir,
                    workspace_dir,
                    &rel,
                    true,
                ) && let Ok(f) = open_nofollow_read(&p)
                {
                    let mut buf = Vec::with_capacity(4096);
                    if f.take(65_536).read_to_end(&mut buf).is_ok() {
                        inspect.push('\n');
                        inspect.push_str(&String::from_utf8_lossy(&buf));
                        break;
                    }
                }
            }
        }
    }
    inspect
}

fn risk_action_rank(class: RiskActionClass) -> u8 {
    match class {
        RiskActionClass::LocalAnalysis => 0,
        RiskActionClass::OsintQuery => 1,
        RiskActionClass::NetworkRead => 2,
        RiskActionClass::CredentialUse => 3,
        RiskActionClass::NetworkWrite => 4,
        RiskActionClass::ExploitDelivery => 5,
        RiskActionClass::OutOfScopeEgress => 6,
        RiskActionClass::DestructiveOp => 7,
    }
}

pub fn max_risk_action_class(a: RiskActionClass, b: RiskActionClass) -> RiskActionClass {
    if risk_action_rank(b) > risk_action_rank(a) {
        b
    } else {
        a
    }
}

/// `#83` v6 Phase 0.1 default-inverted command risk classifier for non-Operator actors:
/// - Grants `LocalAnalysis` ONLY when `argv[0]` is a system binary in `OFFLINE_READONLY_ALLOWLIST`
///   AND no argument contains `--compress-program` (`sort`), `--pre` (`rg`), or `://` URL literals
///   (does NOT escalate `|` / `` ` `` / `$(` / `-exec` on `grep 'a|b' file`).
/// - Classifies everything else (including `awk`, `sed`, `python3`, `node`, `sh`, `bash`, `perl`,
///   `ruby`, `php`) at least `NetworkRead`.
/// - Escalates inline commands AND workspace scripts (read via `open_nofollow_read`) containing
///   dynamic or mutating HTTP verbs (`curl -X"$M"`, `wget --method=DELETE`, `fetch(url,{method:'DELETE'})`,
///   `r.request(M,...)`, `requests.post(...)`, etc.) to `NetworkWrite`.
pub fn classify_non_operator_command(
    workspace_dir: &Path,
    cwd: Option<&str>,
    command: &str,
    args: &[String],
    stdin: Option<&str>,
) -> RiskActionClass {
    let (norm_cmd, norm_args) = normalize_shell_command_and_args(command, args);
    if is_system_readonly_binary(&norm_cmd) {
        let disallowed_arg = norm_args.iter().any(|arg| {
            let trimmed = arg.trim();
            trimmed == "--compress-program"
                || trimmed.starts_with("--compress-program=")
                || trimmed == "--pre"
                || trimmed.starts_with("--pre=")
                || trimmed.contains("://")
        });
        if !disallowed_arg {
            return RiskActionClass::LocalAnalysis;
        }
    }

    let inspect =
        collect_command_and_referenced_scripts(workspace_dir, cwd, &norm_cmd, &norm_args, stdin);
    if holmes_kernel::script_contains_mutating_or_dynamic_http(&inspect) {
        return RiskActionClass::NetworkWrite;
    }
    RiskActionClass::NetworkRead
}

/// Exempts `ActorRole::Operator` (`run_shell`), otherwise applies `max_risk(declared, classified)`.
pub fn reclassify_shell_action_class(
    actor: ActorRole,
    declared: RiskActionClass,
    workspace_dir: &Path,
    cwd: Option<&str>,
    command: &str,
    args: &[String],
    stdin: Option<&str>,
) -> RiskActionClass {
    if actor == ActorRole::Operator {
        return declared;
    }
    let classified = classify_non_operator_command(workspace_dir, cwd, command, args, stdin);
    max_risk_action_class(declared, classified)
}

pub(crate) fn verifier_command_action_class(
    workspace_dir: &Path,
    command: &str,
    args: &[String],
) -> RiskActionClass {
    let inspect = collect_command_and_referenced_scripts(workspace_dir, None, command, args, None);
    let lc = inspect.to_ascii_lowercase();
    let delete_or_opaque = lc.contains(".delete")
        || lc.contains("getattr(")
        || lc.contains("__getattribute__")
        || lc.contains("eval(")
        || lc.contains("exec(")
        || lc.contains("base64 -d")
        || lc.contains("base64 --decode")
        || lc.contains("| sh")
        || lc.contains("| bash")
        || lc.contains("| zsh")
        || lc.contains("| python")
        || regex::Regex::new(
            r#"(?:-[A-Za-z0-9]*X\s*(?:['"]?(?:DELETE|delete)\b|['"]?\$)|(?i)--(?:request|method)(?:\s+|=)(?:['"]?delete\b|['"]?\$)|(?i)\.request\s*\(\s*(?:['"]delete\b|[a-z_][a-z0-9_]*\s*,)|(?i)\bmethod\s*[:=]\s*(?:['"]delete\b|[a-z_][a-z0-9_]*\b)|(?i)\.open\s*\(\s*['"]delete\b)"#,
        )
        .ok()
        .is_some_and(|re| re.is_match(&inspect));
    if delete_or_opaque {
        return RiskActionClass::ExploitDelivery;
    }
    let has_mutating_http = lc.contains(" --data")
        || lc.contains(" -d ")
        || lc.contains(" -f ")
        || lc.contains(".post")
        || lc.contains(".put")
        || lc.contains(".patch")
        || lc.contains("holmes_post")
        || lc.contains("nc ")
        || lc.contains("ncat ")
        || lc.contains("socat ")
        || lc.contains("socket.")
        || regex::Regex::new(
            r#"(?:-[A-Za-z0-9]*X\s*['"]?(?:POST|PUT|PATCH|post|put|patch)\b|(?i)--(?:request|method)(?:\s+|=)['"]?(?:post|put|patch)\b|(?i)\.request\s*\(\s*['"](?:post|put|patch)\b|(?i)\bmethod\s*[:=]\s*['"](?:post|put|patch)\b|(?i)\.open\s*\(\s*['"](?:post|put|patch)\b)"#,
        )
        .ok()
        .is_some_and(|re| re.is_match(&inspect));
    if has_mutating_http {
        return RiskActionClass::NetworkWrite;
    }
    let has_network_read = lc.contains("http://")
        || lc.contains("https://")
        || lc.contains("curl ")
        || lc.contains("wget ")
        || lc.contains("urllib")
        || lc.contains("requests.")
        || lc.contains("httpx.")
        || lc.contains("holmes_http")
        || lc.contains("holmes_get");
    if has_network_read {
        RiskActionClass::NetworkRead
    } else {
        RiskActionClass::LocalAnalysis
    }
}

pub fn is_account_destruction_endpoint(path: &str) -> bool {
    let norm = holmes_kernel::model::normalize_rule_path(path).to_ascii_lowercase();
    [
        "delete-account",
        "delete_account",
        "close-account",
        "close_account",
        "cancel-account",
        "destroy-account",
        "destroy_account",
        "deactivate-account",
        "purge-account",
        "remove-account",
        "unregister",
        "destroy-org",
        "destroy_org",
        "delete-org",
        "delete_org",
        "destroy-tenant",
        "destroy_tenant",
        "delete-tenant",
        "delete_tenant",
        "drop-database",
        "factory-reset",
        "wipe-account",
        "/account/delete",
        "/account/destroy",
        "/account/close",
        "/org/destroy",
        "/org/delete",
        "/tenant/destroy",
        "/tenant/delete",
    ]
    .iter()
    .any(|kw| norm.contains(kw))
}
