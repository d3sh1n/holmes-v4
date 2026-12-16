//! Native `dns_lookup` over JSON DoH with wildcard canary detection, dangling-CNAME hints,
//! `IntelGuard` secret-exfiltration prevention, and OSINT host circuit breaker (`#94` Item 2).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use holmes_kernel::{
    ActorRole, CaseState, DNS_LOOKUP_MEDIA_TYPE, DenialKind, ExecutionRecord, ExecutionStatus,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;
use uuid::Uuid;

use crate::broker::RuntimeBroker;
use crate::{Result, RuntimeError, RuntimeEvent, now_ms};

pub const MAX_DNS_LOOKUP_NAMES: usize = 32;
pub const SUPPORTED_DNS_RECORD_TYPES: &[&str] = &["A", "AAAA", "CNAME", "TXT", "NS", "MX", "CAA"];
pub const DEFAULT_OSINT_CIRCUIT_COOLDOWN_MS: u64 = 600_000;
pub const OSINT_CIRCUIT_FAILURE_THRESHOLD: u32 = 2;

const DOH_PROVIDERS: &[(&str, &str)] = &[
    ("dns.alidns.com", "https://dns.alidns.com/resolve"),
    ("doh.pub", "https://doh.pub/dns-query"),
    ("cloudflare-dns.com", "https://cloudflare-dns.com/dns-query"),
    ("dns.google", "https://dns.google/resolve"),
];

const SECOND_LEVEL_PUBLIC_LABELS: &[&str] = &["com", "net", "org", "gov", "edu", "ac", "co"];

fn default_dns_record_types() -> Vec<String> {
    vec!["A".into(), "AAAA".into(), "CNAME".into(), "TXT".into()]
}

fn default_wildcard_check() -> bool {
    true
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DnsLookupRequest {
    pub names: Vec<String>,
    #[serde(default = "default_dns_record_types")]
    pub record_types: Vec<String>,
    #[serde(default = "default_wildcard_check")]
    pub wildcard_check: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent_id: Option<String>,
}

impl Default for DnsLookupRequest {
    fn default() -> Self {
        Self {
            names: Vec::new(),
            record_types: default_dns_record_types(),
            wildcard_check: true,
            intent_id: None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DnsRecord {
    pub name: String,
    pub record_type: String,
    pub ttl: u32,
    pub data: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DanglingCnameHint {
    pub name: String,
    pub cname_target: String,
    pub rcode: u16,
    pub note: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DnsNameResolution {
    pub name: String,
    pub rcode: u16,
    pub records: Vec<DnsRecord>,
    pub cnames: Vec<String>,
    pub ips: Vec<String>,
    pub wildcard_filtered: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DnsLookupResponse {
    pub execution_id: String,
    pub artifact_hash: String,
    pub resolver_used: String,
    pub names: Vec<DnsNameResolution>,
    pub wildcard_detected: bool,
    pub wildcard_ips: Vec<String>,
    pub dangling_cnames: Vec<DanglingCnameHint>,
    pub duration_ms: u64,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct OsintCircuitHostState {
    pub consecutive_failures: u32,
    pub open_until_ms: u64,
}

#[derive(Debug)]
pub(crate) struct OsintCircuitBreaker {
    pub cooldown_ms: u64,
    pub hosts: HashMap<String, OsintCircuitHostState>,
}

impl Default for OsintCircuitBreaker {
    fn default() -> Self {
        Self {
            cooldown_ms: DEFAULT_OSINT_CIRCUIT_COOLDOWN_MS,
            hosts: HashMap::new(),
        }
    }
}

impl OsintCircuitBreaker {
    fn key(host: &str) -> String {
        host.trim()
            .trim_matches(['[', ']'])
            .trim_end_matches('.')
            .to_ascii_lowercase()
    }

    pub fn check_open(&mut self, host: &str, now: u64) -> Option<(u32, u64)> {
        let k = Self::key(host);
        let entry = self.hosts.get_mut(&k)?;
        if entry.consecutive_failures >= OSINT_CIRCUIT_FAILURE_THRESHOLD {
            if now < entry.open_until_ms {
                return Some((entry.consecutive_failures, entry.open_until_ms - now));
            }
            // Cooldown elapsed: allow half-open probe by keeping consecutive_failures at threshold - 1.
            entry.consecutive_failures = OSINT_CIRCUIT_FAILURE_THRESHOLD.saturating_sub(1);
            entry.open_until_ms = 0;
        }
        None
    }

    pub fn record_failure(&mut self, host: &str, now: u64) -> (u32, u64) {
        let k = Self::key(host);
        let cooldown = self.cooldown_ms;
        let entry = self.hosts.entry(k).or_default();
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
        if entry.consecutive_failures >= OSINT_CIRCUIT_FAILURE_THRESHOLD {
            entry.open_until_ms = now.saturating_add(cooldown);
        }
        (entry.consecutive_failures, entry.open_until_ms)
    }

    pub fn record_success(&mut self, host: &str) {
        let k = Self::key(host);
        self.hosts.remove(&k);
    }

    pub fn inspect(&self, host: &str) -> Option<(u32, u64)> {
        let k = Self::key(host);
        self.hosts
            .get(&k)
            .map(|e| (e.consecutive_failures, e.open_until_ms))
    }
}

fn dns_type_code_to_name(code: u64) -> Option<&'static str> {
    match code {
        1 => Some("A"),
        2 => Some("NS"),
        5 => Some("CNAME"),
        15 => Some("MX"),
        16 => Some("TXT"),
        28 => Some("AAAA"),
        257 => Some("CAA"),
        _ => None,
    }
}

fn normalize_dns_hostname(raw: &str) -> std::result::Result<String, String> {
    let clean = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() || clean.len() > 253 {
        return Err(format!("invalid DNS name '{raw}': must be 1..=253 bytes"));
    }
    if clean.parse::<IpAddr>().is_ok() {
        return Err(format!(
            "invalid DNS name '{raw}': expected a domain hostname, not an IP literal"
        ));
    }
    if clean != "localhost" && !clean.contains('.') {
        return Err(format!(
            "invalid DNS name '{raw}': expected a multi-label domain name"
        ));
    }
    if clean.starts_with('.') || clean.contains("..") {
        return Err(format!("invalid DNS name '{raw}': empty DNS label"));
    }
    for label in clean.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(format!("invalid DNS label '{label}' in '{raw}'"));
        }
    }
    Ok(clean)
}

fn parent_domain_for_wildcard(name: &str) -> Option<String> {
    if name == "localhost" || !name.contains('.') {
        return None;
    }
    let labels: Vec<&str> = name.split('.').collect();
    if labels.len() < 2 {
        return None;
    }
    let apex_labels = if labels.len() >= 3
        && labels[labels.len() - 1].len() == 2
        && SECOND_LEVEL_PUBLIC_LABELS.contains(&labels[labels.len() - 2])
    {
        3
    } else {
        2
    };
    if labels.len() > apex_labels {
        Some(labels[1..].join("."))
    } else {
        Some(name.to_string())
    }
}

#[derive(Clone)]
struct DohCandidate {
    host: String,
    endpoint: Url,
    client: reqwest::Client,
    is_test_override: bool,
}

impl RuntimeBroker {
    pub async fn dns_lookup(
        &self,
        actor: ActorRole,
        actor_id: &str,
        req: DnsLookupRequest,
    ) -> Result<DnsLookupResponse> {
        let state = self.ensure_runnable(actor)?;
        let exec_id = format!("exec-{}", &Uuid::new_v4().simple().to_string()[..12]);
        let started_at_ms = now_ms();
        let started_inst = Instant::now();

        if req.names.is_empty() || req.names.len() > MAX_DNS_LOOKUP_NAMES {
            return Err(RuntimeError::Denied(format!(
                "dns_lookup requires between 1 and {MAX_DNS_LOOKUP_NAMES} domain names (got {})",
                req.names.len()
            )));
        }

        // 1. Outbound credential leak guard BEFORE any network traffic or syntax rejection.
        let field_labels: Vec<String> = (0..req.names.len())
            .map(|i| format!("names[{i}]"))
            .collect();
        let guard_pairs: Vec<(&str, &str)> = field_labels
            .iter()
            .zip(req.names.iter())
            .map(|(f, v)| (f.as_str(), v.as_str()))
            .collect();
        if let Err(reason) = self.intel_guard_dns_check(&state, &guard_pairs) {
            let _ = self.record_execution_attributed(ExecutionRecord {
                id: exec_id,
                actor,
                actor_id: actor_id.to_string(),
                tool: "dns_lookup".into(),
                target: None,
                args_preview: "DNS_LOOKUP [redacted by IntelGuard]".into(),
                status: ExecutionStatus::Denied,
                exit_code: None,
                artifact_hashes: BTreeSet::new(),
                started_at_ms,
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

        // 2. Normalize and validate DNS names and record types.
        let mut norm_names = Vec::with_capacity(req.names.len());
        let mut seen_names = BTreeSet::new();
        for raw_name in &req.names {
            let norm = normalize_dns_hostname(raw_name).map_err(RuntimeError::Denied)?;
            if seen_names.insert(norm.clone()) {
                norm_names.push(norm);
            }
        }
        for name in &norm_names {
            if let Some(rule) = state.policy.denies_host(name) {
                let err = crate::broker::operator_ban_error(rule);
                let _ = self.record_execution_attributed(ExecutionRecord {
                    id: exec_id,
                    actor,
                    actor_id: actor_id.to_string(),
                    tool: "dns_lookup".into(),
                    target: Some(name.clone()),
                    args_preview: format!("DNS_LOOKUP {}", norm_names.join(","))
                        .chars()
                        .take(400)
                        .collect(),
                    status: ExecutionStatus::Denied,
                    exit_code: None,
                    artifact_hashes: BTreeSet::new(),
                    started_at_ms,
                    finished_at_ms: Some(now_ms()),
                    intent_id: req.intent_id,
                    error: Some(err.to_string()),
                    endpoint: None,
                    intel_usage: None,
                    denial_kind: Some(DenialKind::HardDenyRule),
                    attempt_id: None,
                    capability_receipts: Vec::new(),
                });
                return Err(err);
            }
            if let Some(hold) = state.policy.holds_host(name) {
                let err = crate::broker::pending_chat_hold_error(hold);
                let _ = self.record_execution_attributed(ExecutionRecord {
                    id: exec_id,
                    actor,
                    actor_id: actor_id.to_string(),
                    tool: "dns_lookup".into(),
                    target: Some(name.clone()),
                    args_preview: format!("DNS_LOOKUP {}", norm_names.join(","))
                        .chars()
                        .take(400)
                        .collect(),
                    status: ExecutionStatus::Denied,
                    exit_code: None,
                    artifact_hashes: BTreeSet::new(),
                    started_at_ms,
                    finished_at_ms: Some(now_ms()),
                    intent_id: req.intent_id,
                    error: Some(err.to_string()),
                    endpoint: None,
                    intel_usage: None,
                    denial_kind: Some(DenialKind::PendingChatHold),
                    attempt_id: None,
                    capability_receipts: Vec::new(),
                });
                return Err(err);
            }
        }

        let raw_types = if req.record_types.is_empty() {
            default_dns_record_types()
        } else {
            req.record_types.clone()
        };
        let mut record_types = Vec::with_capacity(raw_types.len());
        let mut seen_types = BTreeSet::new();
        for rt in &raw_types {
            let up = rt.trim().to_ascii_uppercase();
            if !SUPPORTED_DNS_RECORD_TYPES.contains(&up.as_str()) {
                return Err(RuntimeError::Denied(format!(
                    "unsupported DNS record type '{rt}' (allowed: {})",
                    SUPPORTED_DNS_RECORD_TYPES.join(", ")
                )));
            }
            if seen_types.insert(up.clone()) {
                record_types.push(up);
            }
        }

        let args_preview: String = format!(
            "DNS_LOOKUP {} [{}]",
            norm_names.join(","),
            record_types.join(",")
        )
        .chars()
        .take(400)
        .collect();

        // 3. Risk Gate #1 (`RiskActionClass::OsintQuery`).
        if let Err(err) = self
            .enforce_osint_dns_risk_gate(
                &state,
                &exec_id,
                actor,
                actor_id,
                norm_names.first().cloned(),
                &args_preview,
            )
            .await
        {
            let _ = self.record_execution_attributed(ExecutionRecord {
                id: exec_id,
                actor,
                actor_id: actor_id.to_string(),
                tool: "dns_lookup".into(),
                target: norm_names.first().cloned(),
                args_preview,
                status: ExecutionStatus::Denied,
                exit_code: None,
                artifact_hashes: BTreeSet::new(),
                started_at_ms,
                finished_at_ms: Some(now_ms()),
                intent_id: req.intent_id,
                error: Some(err.to_string()),
                endpoint: None,
                intel_usage: None,
                denial_kind: Some(DenialKind::RiskGateDenied),
                attempt_id: None,
                capability_receipts: Vec::new(),
            });
            return Err(err);
        }

        let state = self.ensure_runnable(actor)?;
        let _ = self.events().send(RuntimeEvent::ExecutionStarted {
            case_id: state.case_id.clone(),
            execution_id: exec_id.clone(),
            actor_id: actor_id.to_string(),
            tool: "dns_lookup".into(),
            target: norm_names.first().cloned(),
            args_preview: args_preview.clone(),
        });

        let candidates = self.build_doh_candidates(&state)?;
        let mut active_doh: Option<DohCandidate> = None;

        // Probe candidates on the first `(name, type)` to pick a responsive DoH endpoint.
        let first_name = &norm_names[0];
        let first_type = &record_types[0];
        let mut first_probe_payload: Option<Value> = None;
        for cand in &candidates {
            match self.query_doh_single(cand, first_name, first_type).await {
                Ok(val) => {
                    if !cand.is_test_override {
                        self.record_osint_circuit_success(&cand.host);
                    }
                    active_doh = Some(cand.clone());
                    first_probe_payload = Some(val);
                    break;
                }
                Err(_) => {
                    if !cand.is_test_override {
                        self.record_osint_circuit_failure(&cand.host);
                    }
                }
            }
        }

        let resolver_used: String;
        let mut resolutions = Vec::with_capacity(norm_names.len());
        let mut dangling_cnames = Vec::new();

        if let Some(ref doh) = active_doh {
            resolver_used = format!("doh:{}", doh.host);
            for (n_idx, name) in norm_names.iter().enumerate() {
                let mut rcode: u16 = 0;
                let mut records: Vec<DnsRecord> = Vec::new();
                let mut seen_rec_keys: BTreeSet<(String, String, String)> = BTreeSet::new();
                let mut cnames: BTreeSet<String> = BTreeSet::new();
                let mut ips: BTreeSet<String> = BTreeSet::new();

                for (t_idx, rtype) in record_types.iter().enumerate() {
                    let payload_opt = if n_idx == 0 && t_idx == 0 {
                        first_probe_payload.take()
                    } else {
                        self.query_doh_single(doh, name, rtype).await.ok()
                    };
                    if let Some(val) = payload_opt {
                        absorb_doh_json_answers(
                            &val,
                            name,
                            &mut rcode,
                            &mut records,
                            &mut seen_rec_keys,
                            &mut cnames,
                            &mut ips,
                        );
                    }
                }

                // Ensure A/AAAA resolution is checked whenever a CNAME was discovered so dangling
                // CNAME detection is deterministic even if the caller only requested `["CNAME"]`
                // or if a mock DoH stand-in returns CNAME without chasing the target host.
                if !cnames.is_empty() && ips.is_empty() {
                    for addr_type in ["A", "AAAA"] {
                        if !record_types.iter().any(|t| t == addr_type)
                            && let Ok(val) = self.query_doh_single(doh, name, addr_type).await
                        {
                            absorb_doh_json_answers(
                                &val,
                                name,
                                &mut rcode,
                                &mut records,
                                &mut seen_rec_keys,
                                &mut cnames,
                                &mut ips,
                            );
                        }
                    }
                    if ips.is_empty()
                        && let Some(cname_target) = cnames.iter().next().cloned()
                        && cname_target != *name
                    {
                        for addr_type in ["A", "AAAA"] {
                            if let Ok(val) =
                                self.query_doh_single(doh, &cname_target, addr_type).await
                            {
                                let st =
                                    val.get("Status").and_then(Value::as_u64).unwrap_or(0) as u16;
                                if st != 0 && rcode == 0 {
                                    rcode = st;
                                }
                                if let Some(arr) = val.get("Answer").and_then(Value::as_array) {
                                    for ans in arr {
                                        if let Some((rt, _, data)) = parse_doh_answer_item(ans)
                                            && matches!(rt.as_str(), "A" | "AAAA")
                                        {
                                            ips.insert(data);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                if !cnames.is_empty() && ips.is_empty() {
                    let cname_target = cnames.iter().next().cloned().unwrap_or_default();
                    let effective_rcode = if rcode == 0 { 3 } else { rcode };
                    dangling_cnames.push(DanglingCnameHint {
                        name: name.clone(),
                        cname_target: cname_target.clone(),
                        rcode: effective_rcode,
                        note: format!(
                            "'{name}' points via CNAME to '{cname_target}' with no A/AAAA resolution (rcode={effective_rcode}) — verify potential subdomain takeover"
                        ),
                    });
                }

                resolutions.push(DnsNameResolution {
                    name: name.clone(),
                    rcode,
                    records,
                    cnames: cnames.into_iter().collect(),
                    ips: ips.into_iter().collect(),
                    wildcard_filtered: false,
                });
            }
        } else {
            resolver_used = "system_resolver".into();
            let wants_v4 = record_types.iter().any(|t| t == "A");
            let wants_v6 = record_types.iter().any(|t| t == "AAAA");
            for name in &norm_names {
                let resolved_ips = self.fallback_lookup_ips(name).await;
                let mut records = Vec::new();
                let mut ips = BTreeSet::new();
                for ip in resolved_ips {
                    match ip {
                        IpAddr::V4(_) if wants_v4 => {
                            let s = ip.to_string();
                            ips.insert(s.clone());
                            records.push(DnsRecord {
                                name: name.clone(),
                                record_type: "A".into(),
                                ttl: 60,
                                data: s,
                            });
                        }
                        IpAddr::V6(_) if wants_v6 => {
                            let s = ip.to_string();
                            ips.insert(s.clone());
                            records.push(DnsRecord {
                                name: name.clone(),
                                record_type: "AAAA".into(),
                                ttl: 60,
                                data: s,
                            });
                        }
                        _ => {}
                    }
                }
                let rcode = if records.is_empty() { 3 } else { 0 };
                resolutions.push(DnsNameResolution {
                    name: name.clone(),
                    rcode,
                    records,
                    cnames: Vec::new(),
                    ips: ips.into_iter().collect(),
                    wildcard_filtered: false,
                });
            }
        }

        // 4. Wildcard canary detection (`holmes-canary-<8hex>.<parent_domain>`).
        let mut wildcard_detected = false;
        let mut all_wildcard_ips = BTreeSet::new();
        let mut parent_wildcard_map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        if req.wildcard_check {
            let mut unique_parents = BTreeSet::new();
            for name in &norm_names {
                if let Some(p) = parent_domain_for_wildcard(name) {
                    unique_parents.insert(p);
                }
            }
            for parent in unique_parents {
                let canary = format!(
                    "holmes-canary-{}.{parent}",
                    &Uuid::new_v4().simple().to_string()[..8]
                );
                let mut canary_ips = BTreeSet::new();
                if let Some(ref doh) = active_doh {
                    for addr_type in ["A", "AAAA"] {
                        if let Ok(val) = self.query_doh_single(doh, &canary, addr_type).await
                            && let Some(arr) = val.get("Answer").and_then(Value::as_array)
                        {
                            for ans in arr {
                                if let Some((rt, _, data)) = parse_doh_answer_item(ans)
                                    && matches!(rt.as_str(), "A" | "AAAA")
                                {
                                    canary_ips.insert(data);
                                }
                            }
                        }
                    }
                } else {
                    for ip in self.fallback_lookup_ips(&canary).await {
                        canary_ips.insert(ip.to_string());
                    }
                }
                if !canary_ips.is_empty() {
                    wildcard_detected = true;
                    all_wildcard_ips.extend(canary_ips.iter().cloned());
                    parent_wildcard_map.insert(parent, canary_ips);
                }
            }
            if wildcard_detected {
                for res in &mut resolutions {
                    if let Some(parent) = parent_domain_for_wildcard(&res.name)
                        && let Some(w_ips) = parent_wildcard_map.get(&parent)
                        && !res.ips.is_empty()
                        && res.ips.iter().all(|ip| w_ips.contains(ip))
                    {
                        res.wildcard_filtered = true;
                    }
                }
            }
        }

        let wildcard_ips: Vec<String> = all_wildcard_ips.into_iter().collect();
        let duration_ms = started_inst.elapsed().as_millis() as u64;
        let artifact_payload = json!({
            "resolver_used": resolver_used,
            "requested_names": norm_names,
            "record_types": record_types,
            "wildcard_check": req.wildcard_check,
            "wildcard_detected": wildcard_detected,
            "wildcard_ips": wildcard_ips,
            "dangling_cnames": dangling_cnames,
            "names": resolutions,
            "duration_ms": duration_ms,
        });
        let meta = self.store().store_artifact(
            ActorRole::Runtime,
            "runtime-broker",
            DNS_LOOKUP_MEDIA_TYPE,
            format!("dns_lookup {}", norm_names.join(","))
                .chars()
                .take(240)
                .collect::<String>(),
            &serde_json::to_vec_pretty(&artifact_payload)?,
        )?;

        let updated = self.record_execution_attributed(ExecutionRecord {
            id: exec_id.clone(),
            actor,
            actor_id: actor_id.to_string(),
            tool: "dns_lookup".into(),
            target: norm_names.first().cloned(),
            args_preview,
            status: ExecutionStatus::Succeeded,
            exit_code: Some(0),
            artifact_hashes: [meta.hash.clone()].into(),
            started_at_ms,
            finished_at_ms: Some(now_ms()),
            intent_id: req.intent_id,
            error: None,
            endpoint: None,
            intel_usage: None,
            denial_kind: None,
            attempt_id: None,
            capability_receipts: Vec::new(),
        })?;

        let _ = self.events().send(RuntimeEvent::ExecutionFinished {
            case_id: updated.case_id.clone(),
            execution_id: exec_id.clone(),
            status: ExecutionStatus::Succeeded,
            exit_code: Some(0),
            artifact_hashes: vec![meta.hash.clone()],
            duration_ms,
        });
        let _ = self.events().send(RuntimeEvent::CaseUpdated {
            case_id: updated.case_id.clone(),
            revision: updated.revision,
        });

        Ok(DnsLookupResponse {
            execution_id: exec_id,
            artifact_hash: meta.hash,
            resolver_used,
            names: resolutions,
            wildcard_detected,
            wildcard_ips,
            dangling_cnames,
            duration_ms,
        })
    }

    fn build_doh_candidates(&self, state: &CaseState) -> Result<Vec<DohCandidate>> {
        let up_cfg_opt = self.effective_upstream_proxy_config_checked(state)?;
        #[cfg(any(test, feature = "test-hooks"))]
        let test_map: HashMap<String, Url> = self
            .web_intel_test_endpoints()
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        #[cfg(not(any(test, feature = "test-hooks")))]
        let test_map: HashMap<String, Url> = HashMap::new();

        let has_any_doh_test_override =
            DOH_PROVIDERS.iter().any(|(h, _)| test_map.contains_key(*h));

        let mut out = Vec::new();
        for &(host, raw_url) in DOH_PROVIDERS {
            let Ok(mut endpoint) = Url::parse(raw_url) else {
                continue;
            };
            if state.policy.denied_by(host, endpoint.path()).is_some()
                || state.policy.held_by(host, endpoint.path()).is_some()
                || !state.policy.is_osint_host(host)
            {
                continue;
            }
            let is_test_override = if let Some(override_base) = test_map.get(host) {
                let _ = endpoint.set_scheme(override_base.scheme());
                let _ = endpoint.set_host(override_base.host_str());
                let _ = endpoint.set_port(override_base.port());
                true
            } else {
                if has_any_doh_test_override {
                    // When loopback test endpoints are registered, never fall through to live internet DoH.
                    continue;
                }
                if self.check_osint_circuit_open(host).is_some() {
                    continue;
                }
                false
            };

            let eff_host = endpoint.host_str().unwrap_or(host).to_string();
            let eff_port =
                endpoint
                    .port_or_known_default()
                    .unwrap_or(if endpoint.scheme() == "https" {
                        443
                    } else {
                        80
                    });
            let is_loopback = matches!(
                eff_host.as_str(),
                "127.0.0.1" | "localhost" | "::1" | "[::1]"
            );
            let override_addrs: Vec<SocketAddr> = self
                .dns_override_ips(host)
                .unwrap_or_default()
                .into_iter()
                .map(|ip| SocketAddr::new(ip, eff_port))
                .collect();

            let active_up = up_cfg_opt
                .as_ref()
                .filter(|cfg| !is_loopback && !cfg.should_bypass_host(&eff_host));
            let tls_insecure = active_up.is_none_or(|c| c.tls_insecure);
            let mut builder = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .danger_accept_invalid_certs(tls_insecure)
                .connect_timeout(Duration::from_secs(4))
                .timeout(Duration::from_secs(6));
            if let Some(cfg) = active_up {
                let px = Self::build_reqwest_proxy_from_config(cfg)?;
                builder = builder.proxy(px);
            } else {
                builder = builder.no_proxy();
            }
            if !is_loopback
                && eff_host.trim_matches(['[', ']']).parse::<IpAddr>().is_err()
                && !override_addrs.is_empty()
            {
                builder =
                    builder.resolve_to_addrs(eff_host.trim_matches(['[', ']']), &override_addrs);
            }
            if let Ok(client) = builder.build() {
                out.push(DohCandidate {
                    host: host.to_string(),
                    endpoint,
                    client,
                    is_test_override,
                });
            }
        }
        Ok(out)
    }

    async fn query_doh_single(
        &self,
        cand: &DohCandidate,
        qname: &str,
        qtype: &str,
    ) -> Result<Value> {
        let mut url = cand.endpoint.clone();
        url.query_pairs_mut()
            .append_pair("name", qname)
            .append_pair("type", qtype);
        let resp = cand
            .client
            .get(url.as_str())
            .header("Accept", "application/dns-json")
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(RuntimeError::Http(format!(
                "DoH endpoint '{}' returned HTTP {}",
                cand.host,
                resp.status()
            )));
        }
        let (bytes, _) = crate::web_intel::read_capped(resp, 256 * 1024).await?;
        let parsed: Value = serde_json::from_slice(&bytes)?;
        Ok(parsed)
    }

    async fn fallback_lookup_ips(&self, name: &str) -> Vec<IpAddr> {
        if let Some(ips) = self.dns_override_ips(name) {
            return ips;
        }
        match tokio::time::timeout(Duration::from_secs(4), tokio::net::lookup_host((name, 80)))
            .await
        {
            Ok(Ok(iter)) => {
                let mut seen = BTreeSet::new();
                let mut out = Vec::new();
                for sa in iter {
                    if seen.insert(sa.ip()) {
                        out.push(sa.ip());
                    }
                }
                out
            }
            _ => Vec::new(),
        }
    }
}

fn parse_doh_answer_item(ans: &Value) -> Option<(String, u32, String)> {
    let rtype = if let Some(code) = ans.get("type").and_then(Value::as_u64) {
        dns_type_code_to_name(code)?.to_string()
    } else if let Some(s) = ans.get("type").and_then(Value::as_str) {
        let up = s.trim().to_ascii_uppercase();
        if SUPPORTED_DNS_RECORD_TYPES.contains(&up.as_str()) {
            up
        } else {
            return None;
        }
    } else {
        return None;
    };
    let ttl = ans
        .get("TTL")
        .or_else(|| ans.get("ttl"))
        .and_then(Value::as_u64)
        .unwrap_or(60) as u32;
    let raw_data = ans.get("data")?.as_str()?.trim();
    if raw_data.is_empty() {
        return None;
    }
    let data = match rtype.as_str() {
        "CNAME" | "NS" => raw_data.trim_end_matches('.').to_ascii_lowercase(),
        "TXT" => raw_data.trim_matches('"').to_string(),
        _ => raw_data.trim_end_matches('.').to_string(),
    };
    Some((rtype, ttl, data))
}

fn absorb_doh_json_answers(
    val: &Value,
    queried_name: &str,
    rcode: &mut u16,
    records: &mut Vec<DnsRecord>,
    seen_rec_keys: &mut BTreeSet<(String, String, String)>,
    cnames: &mut BTreeSet<String>,
    ips: &mut BTreeSet<String>,
) {
    let val_status = val.get("Status").and_then(Value::as_u64).unwrap_or(0) as u16;
    if val_status != 0 && *rcode == 0 {
        *rcode = val_status;
    }
    let Some(arr) = val.get("Answer").and_then(Value::as_array) else {
        return;
    };
    if !arr.is_empty() && val_status == 0 {
        *rcode = 0;
    }
    for ans in arr {
        let Some((rtype, ttl, data)) = parse_doh_answer_item(ans) else {
            continue;
        };
        let rec_name = ans
            .get("name")
            .and_then(Value::as_str)
            .map(|n| n.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| queried_name.to_string());
        if rtype == "CNAME" {
            cnames.insert(data.clone());
        } else if matches!(rtype.as_str(), "A" | "AAAA") {
            ips.insert(data.clone());
        }
        let key = (rec_name.clone(), rtype.clone(), data.clone());
        if seen_rec_keys.insert(key) {
            records.push(DnsRecord {
                name: rec_name,
                record_type: rtype,
                ttl,
                data,
            });
        }
    }
}
