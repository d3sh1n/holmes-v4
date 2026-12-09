use super::{LEAD_AUTO_WAKEUP_COOLDOWN, LeadWakeupDecision, TopologyInflight};
use crate::graph::cursors::{GraphCursors, compute_lead_signatures};
use holmes_kernel::{CaseOperationalState, CaseState, IntentStatus};
use std::collections::BTreeSet;
use std::time::Duration;

/// Pure Lead checkpoint evaluation: returns `Some(prompt)` and mutates signature cursors
/// when Swarm workers drain ready/claimed intents and hit a breakthrough or prerequisite wall.
pub fn check_autonomous_lead_wakeup(
    state: &CaseState,
    baseline_blocked_sig: &mut usize,
    baseline_breakthrough_sig: &mut usize,
) -> Option<String> {
    if state.operational_state != CaseOperationalState::Active {
        return None;
    }
    let any_active_worker_intent = state
        .intents
        .values()
        .any(|i| i.status == IntentStatus::Claimed || state.is_intent_claimable_open(i));
    if any_active_worker_intent {
        return None;
    }

    let (cur_blocked, cur_breakthrough) = compute_lead_signatures(state);
    if cur_breakthrough > *baseline_breakthrough_sig {
        *baseline_breakthrough_sig = cur_breakthrough;
        *baseline_blocked_sig = cur_blocked;
        return Some(
            "[AUTONOMOUS CHECKPOINT — NEW CAPABILITY OR FINDING]\n\
             Swarm workers finished the current wave and recorded new Primitives or Candidate Findings. \
             Review the `[LIVE ATTACK GRAPH WAR-BOARD]`, `RECON_STATE.md`, and `auth_profiles.json`: \
             if multi-role credentials (`user_a`, `user_b`) are available, dispatch high-priority `auth_diff_probe` or `chain` intents \
             across discovered object and business APIs; otherwise synthesize follow-up `chain` intents or report verified results to the Operator."
                .into(),
        );
    }
    if cur_blocked > *baseline_blocked_sig {
        *baseline_blocked_sig = cur_blocked;
        if state
            .intents
            .values()
            .any(crate::stall_guard::is_guard_parked)
        {
            return None;
        }
        return Some(
            "[AUTONOMOUS CHECKPOINT — FRONTIER BLOCKED ON PREREQUISITES]\n\
             Swarm workers have parked intents or hit authentication/capability walls (`Open` Gaps) with no ready tasks left. \
             1) Review extracted JS/API routes in `RECON_STATE.md` and check if any unauthenticated registration, public token endpoint, or `.js.map` leak unlocks the gap; \
             2) If genuine human SSO/MFA credentials are required, write a concise summary to the Operator listing the discovered API surface and requesting two test roles (`user_a`, `user_b`) in `auth_profiles.json` (Auth Credential Vault) for cross-account access-control verification."
                .into(),
        );
    }
    None
}

fn insert_intent_covered_origins(raw_target: &str, out: &mut BTreeSet<String>) {
    out.insert(raw_target.to_string());
    let trimmed = raw_target.trim();
    if trimmed.is_empty() {
        return;
    }
    if trimmed != raw_target {
        out.insert(trimmed.to_string());
    }
    if let Some(norm) = holmes_kernel::normalize_web_origin_url(trimmed) {
        out.insert(norm);
    }
    out.extend(holmes_kernel::extract_target_web_origins(trimmed));

    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        let authority_end = trimmed
            .find("://")
            .map(|idx| idx + 3)
            .and_then(|start| {
                trimmed[start..]
                    .find(['/', '?', '#'])
                    .map(|rel| start + rel)
            })
            .unwrap_or(trimmed.len());
        if let Some(norm) = holmes_kernel::normalize_web_origin_url(&trimmed[..authority_end]) {
            out.insert(norm);
        }
    } else if !trimmed.contains(char::is_whitespace)
        && !trimmed.contains('/')
        && !trimmed.contains("://")
    {
        if let Some(rest) = trimmed.strip_prefix('[') {
            if let Some((ipv6_host, after)) = rest.split_once(']')
                && let Some(port_s) = after.strip_prefix(':')
            {
                let scheme = match port_s {
                    "443" => Some("https"),
                    "80" => Some("http"),
                    _ => None,
                };
                if let Some(sc) = scheme
                    && let Some(norm) =
                        holmes_kernel::normalize_web_origin_url(&format!("{sc}://[{ipv6_host}]"))
                {
                    out.insert(norm);
                }
            }
        } else if let Some((h, port_s)) = trimmed.rsplit_once(':')
            && !h.contains(':')
            && !h.is_empty()
        {
            let scheme = match port_s {
                "443" => Some("https"),
                "80" => Some("http"),
                _ => None,
            };
            if let Some(sc) = scheme
                && let Some(norm) = holmes_kernel::normalize_web_origin_url(&format!("{sc}://{h}"))
            {
                out.insert(norm);
            }
        }
    }
}

/// `E0 (OriginBaselineSeed)`: detects uncovered in-scope `WebOrigin`s or open queue ban/goal hygiene work.
pub fn evaluate_e0_origin_baseline_seed(state: &CaseState) -> bool {
    evaluate_e0_origin_baseline_seed_with_options(state, true)
}

pub fn evaluate_e0_origin_baseline_seed_with_options(
    state: &CaseState,
    allow_auto_origin_baseline: bool,
) -> bool {
    if state.operational_state == CaseOperationalState::Stopped {
        return false;
    }
    if allow_auto_origin_baseline {
        let focus_set: BTreeSet<&str> = state.focus_targets.iter().map(String::as_str).collect();
        let has_focus_filter =
            !focus_set.is_empty() && state.targets.keys().any(|k| focus_set.contains(k.as_str()));
        let mut candidate_origins: Vec<(&str, String)> = Vec::new();
        let mut seen_origins: BTreeSet<String> = BTreeSet::new();
        for (key, target) in &state.targets {
            if has_focus_filter && !focus_set.contains(key.as_str()) {
                continue;
            }
            let Some(norm_orig) = holmes_kernel::canonical_origin_dedup_key(target) else {
                continue;
            };
            if seen_origins.insert(norm_orig.clone()) {
                candidate_origins.push((key.as_str(), norm_orig));
            }
        }
        if !candidate_origins.is_empty() {
            let mut covered_keys_and_origins: BTreeSet<String> = BTreeSet::new();
            for i in state.intents.values() {
                if let Some(t) = i.target.as_deref() {
                    insert_intent_covered_origins(t, &mut covered_keys_and_origins);
                }
            }
            for (key, norm_orig) in &candidate_origins {
                if !covered_keys_and_origins.contains(*key)
                    && !covered_keys_and_origins.contains(norm_orig.as_str())
                {
                    return true;
                }
            }
        }
    }
    state.intents.values().any(|i| {
        i.status == IntentStatus::Open
            && (crate::tools::operator_ban_reason_for_intent(state, i).is_some()
                || (i.goal_id.is_some() && i.priority < 95))
    })
}

/// `E1 (LeadCheckpointWakeup)`: pure autonomous Lead checkpoint evaluation.
pub fn evaluate_e1_lead_checkpoint_wakeup(
    state: &CaseState,
    enable_swarm: bool,
    lead_has_engaged: bool,
    inflight: &TopologyInflight,
    cursors: &GraphCursors,
    elapsed_since_last_lead_turn: Duration,
) -> Option<LeadWakeupDecision> {
    if !enable_swarm
        || !lead_has_engaged
        || inflight.lead_busy
        || cursors.lead_auto_wakeups_this_cycle >= 2
    {
        return None;
    }
    let mut next_blocked = cursors.lead_blocked_sig;
    let mut next_breakthrough = cursors.lead_breakthrough_sig;
    let prompt = check_autonomous_lead_wakeup(state, &mut next_blocked, &mut next_breakthrough)?;
    if elapsed_since_last_lead_turn < LEAD_AUTO_WAKEUP_COOLDOWN {
        return Some(LeadWakeupDecision::WaitCooldown(
            LEAD_AUTO_WAKEUP_COOLDOWN.saturating_sub(elapsed_since_last_lead_turn),
        ));
    }
    Some(LeadWakeupDecision::Fire {
        prompt,
        next_blocked_sig: next_blocked,
        next_breakthrough_sig: next_breakthrough,
    })
}
