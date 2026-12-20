//! 0-Token stall circuit breaker (backlog `P4-STALLGUARD`).
//!
//! Two levels, both deterministic. Nothing here calls a model.
//!
//! **Inside one attempt** ([`note_tool_result`]): a run of tool calls that fail before
//! doing any work (a script that keeps crashing, a tool that does not exist), or a run
//! of HTTP probes that return nothing the endpoint ledger did not already hold (same
//! endpoint, same identity, same status), ends the probing early and sends the worker
//! straight to its settlement phase. The turns that would have repeated the loop are
//! never spent.
//!
//! **Across the Case** ([`guard_before_claim`], [`guard_while_idle`]): when the last
//! three settled attempts each made real probes and none produced a new endpoint,
//! primitive, or finding, the ready queue is parked and the operator is told. Parking
//! is a ledger fact with hysteresis: it is released only by evidence — a new operator
//! message, a policy or scope change, an operator note, a resume — never by time.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use holmes_kernel::{
    ActorRole, CaseOperationalState, CaseState, CaseStore, ChatMessage, ChatRole, DeferralKind,
    DeferredDirection, EndpointRoleOutcome, EndpointSignal, EnvelopeVerdict, Event, EventQuery,
    HypothesisStatus, Intent, IntentStatus, sanitize_slug, unix_millis,
};
use holmes_runtime::{RuntimeBroker, RuntimeEvent};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Consecutive tool calls that fail before doing any work before the attempt gives up.
pub const SCRIPT_ERROR_LIMIT: u32 = 3;
/// Consecutive HTTP probes that add nothing new before the attempt gives up.
pub const NO_INFO_LIMIT: u32 = 6;
/// Settled attempts in a row with zero yield before the queue is parked.
pub const TRIP_ATTEMPTS: usize = 3;
/// Settled attempts in a row with only micro-drip (`<= 1` static/404 endpoint, zero non-404
/// role outcomes, and zero security findings/primitives/supported hypotheses) before parking.
pub const DIMINISHING_RETURNS_ATTEMPTS: usize = 6;
/// An attempt with fewer probes than this is not evidence of a stall either way.
pub const MIN_PROBES_PER_ATTEMPT: usize = 3;
/// Prefix of the `outcome_summary` that marks an intent parked by the guard.
pub const PARK_MARKER: &str = "[STALLGUARD]";
/// Default wall-clock staleness threshold (`4 hours`) before an unclaimed open workstream
/// (such as primary-target CVE verification displaced by higher-priority work) triggers a
/// proactive Operator confirmation alert (`#99`).
pub const DEFAULT_WORKSTREAM_STALL_NOTIFY_MS: u64 = 4 * 60 * 60 * 1000;
const STALL_GUARD_DEFERRAL_ID: &str = "def-stall-guard-queue";
const TRIPPED_MESSAGE: &str = "🛑 StallGuard tripped";
const RELEASED_MESSAGE: &str = "🛑 StallGuard released";
const RESUMED_NOTE: &str = "Resumed by StallGuard after operator input.";
/// Event types the case-level verdict is derived from.
const VIEWED: [&str; 10] = [
    "intent_claimed",
    "intent_upserted",
    "attempt_started",
    "attempt_settlement_committed",
    "chat_message_recorded",
    "policy_updated",
    "targets_updated",
    "case_resumed",
    "asset_decision_recorded",
    "cognition_note_recorded",
];

/// Maximum boundary-shift status/layer transitions in one attempt that reset `no_info`
/// without discovering a brand-new endpoint/outcome, preventing infinite ping-pong loops.
const MAX_BOUNDARY_SHIFTS_PER_ATTEMPT: u8 = 4;

/// Per-attempt counters and last-probe boundary state for the in-intent breakers.
#[derive(Debug, Default, Clone, Copy)]
pub struct AttemptStall {
    harness_errors: u32,
    no_info: u32,
    last_origin_surface_hash: Option<u64>,
    last_status: Option<u16>,
    last_signal: Option<EndpointSignal>,
    last_envelope_verdict: Option<EnvelopeVerdict>,
    boundary_shifts: u8,
    workflow_state_probes: u8,
}

fn hash_origin_surface(origin: &str, path_template: &str, operation: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    origin.hash(&mut hasher);
    path_template.hash(&mut hasher);
    operation.hash(&mut hasher);
    hasher.finish()
}

fn is_envelope_boundary_shift(
    prev_envelope: Option<EnvelopeVerdict>,
    cur_envelope: EnvelopeVerdict,
) -> bool {
    matches!(
        (prev_envelope, cur_envelope),
        (
            Some(EnvelopeVerdict::BusinessDenied),
            EnvelopeVerdict::BusinessSuccess
        ) | (
            Some(EnvelopeVerdict::BusinessSuccess),
            EnvelopeVerdict::BusinessDenied
        )
    )
}
fn is_perimeter_wall_signal(sig: EndpointSignal) -> bool {
    matches!(sig, EndpointSignal::WafBlock | EndpointSignal::AuthWall)
}

fn is_backend_parser_or_server_signal(sig: EndpointSignal, status: u16) -> bool {
    matches!(sig, EndpointSignal::ClientError)
        || (matches!(sig, EndpointSignal::ServerError) && (500..=599).contains(&status))
}

fn is_boundary_shift_transition(
    prev_status: u16,
    prev_signal: EndpointSignal,
    cur_status: u16,
    cur_signal: EndpointSignal,
) -> bool {
    if cur_status == prev_status {
        return false;
    }
    (is_perimeter_wall_signal(prev_signal)
        && is_backend_parser_or_server_signal(cur_signal, cur_status))
        || (is_backend_parser_or_server_signal(prev_signal, prev_status)
            && is_perimeter_wall_signal(cur_signal))
}

const CRASH_MARKERS: &[&str] = &[
    "Traceback (most recent call last)",
    "SyntaxError",
    "IndentationError",
    "ModuleNotFoundError",
    "ImportError",
    "NameError",
    "UnboundLocalError",
    "AttributeError",
    "KeyError",
    "ParseError",
    "FatalError",
    "No such file or directory",
    "command not found",
    "Permission denied",
    "can't open file",
    "syntax error near unexpected token",
    "unexpected end of file",
];

fn first_crash_marker(text: &str) -> Option<&'static str> {
    CRASH_MARKERS
        .iter()
        .copied()
        .find(|marker| text.contains(marker))
}

/// Tools whose result is a script run (`exit_code` + captured stderr).
fn is_script_tool(tool_name: &str) -> bool {
    matches!(
        tool_name,
        "shell_exec" | "run_crystallized_tool" | "crystallize_tool"
    )
}

/// The reason a tool call failed before doing any work, when it did.
pub fn harness_error(tool_name: &str, content: &str, is_error: bool) -> Option<String> {
    let value = serde_json::from_str::<Value>(content).ok();
    if is_error {
        let error = value
            .as_ref()
            .and_then(|v| v.get("error"))
            .and_then(Value::as_str)
            .unwrap_or(content);
        let broken_invocation = error.contains("unknown tool")
            || error.contains("Malformed or truncated JSON arguments")
            || (is_script_tool(tool_name)
                && (error.contains("sandbox error") || error.contains("failed to spawn")));
        // A policy refusal is information, not a crash: it never counts here.
        return broken_invocation.then(|| error.chars().take(140).collect::<String>());
    }
    if !is_script_tool(tool_name) {
        return None;
    }
    let value = value?;
    let failed = value
        .get("exit_code")
        .and_then(Value::as_i64)
        .is_some_and(|code| code != 0);
    if !failed {
        return None;
    }
    let stderr = ["stderr", "stderr_preview"]
        .iter()
        .filter_map(|key| value.get(key).and_then(Value::as_str))
        .find(|stderr| !stderr.trim().is_empty())?;
    let marker = first_crash_marker(stderr)?;
    let line = stderr
        .lines()
        .rev()
        .find(|line| line.contains(marker))
        .unwrap_or(marker);
    Some(line.trim().chars().take(140).collect::<String>())
}

/// True when an `http_request` result told the ledger nothing it did not already hold
/// (same endpoint, vector, identity, status, AND near-identical body size), unless the
/// probe crossed a perimeter/backend layer boundary (`WafBlock`/`AuthWall` <-> `ClientError`/non-`Soft500` `ServerError`)
/// on the same `(origin, path_template)` with a distinct HTTP status (`#102` Slice 4).
fn http_added_nothing(broker: &RuntimeBroker, content: &str, stall: &mut AttemptStall) -> bool {
    let Ok(value) = serde_json::from_str::<Value>(content) else {
        return false;
    };
    let Some(execution_id) = value.get("execution_id").and_then(Value::as_str) else {
        return value.get("dedup_cached").and_then(Value::as_bool) == Some(true);
    };
    if value.get("dedup_cached").and_then(Value::as_bool) == Some(true) {
        return true;
    }
    let Ok(state) = broker.store().read_arc() else {
        return false;
    };
    let Some(observation) = state
        .executions
        .get(execution_id)
        .and_then(|execution| execution.endpoint.as_ref())
    else {
        return false;
    };
    let mut boundary_shift = false;
    if !matches!(
        observation.signal,
        EndpointSignal::Denied | EndpointSignal::Soft404
    ) && let Some(cur_status) = observation.status
    {
        let cur_op = observation.effective_operation();
        let cur_hash =
            hash_origin_surface(&observation.origin, &observation.path_template, &cur_op);
        let cur_envelope = state.effective_obs_envelope_verdict(observation);
        let status_layer_shift =
            stall
                .last_status
                .zip(stall.last_signal)
                .is_some_and(|(prev_st, prev_sig)| {
                    is_boundary_shift_transition(prev_st, prev_sig, cur_status, observation.signal)
                });
        let envelope_shift = is_envelope_boundary_shift(stall.last_envelope_verdict, cur_envelope);
        boundary_shift = stall.boundary_shifts < MAX_BOUNDARY_SHIFTS_PER_ATTEMPT
            && stall.last_origin_surface_hash == Some(cur_hash)
            && (status_layer_shift || envelope_shift);
        stall.last_origin_surface_hash = Some(cur_hash);
        stall.last_status = Some(cur_status);
        stall.last_signal = Some(observation.signal);
        stall.last_envelope_verdict = Some(cur_envelope);
    }
    let ledger_added_nothing = if matches!(
        observation.signal,
        EndpointSignal::WafBlock
            | EndpointSignal::Soft404
            | EndpointSignal::Soft500
            | EndpointSignal::Denied
    ) {
        true
    } else {
        let key = format!("{}{}", observation.origin, observation.path_template);
        state
            .endpoints
            .get(&key)
            .and_then(|node| node.methods.get(&observation.method))
            .and_then(|method| method.vectors.get(&observation.vector))
            .and_then(|vector| vector.roles.get(&observation.role))
            .is_some_and(|outcome| outcome.request_count > 1 && outcome.same_outcome_streak >= 1)
    };
    if !ledger_added_nothing {
        stall.boundary_shifts = 0;
        return false;
    }
    if boundary_shift {
        stall.boundary_shifts = stall.boundary_shifts.saturating_add(1);
        return false;
    }
    // `v4.5` Wave 2: repeated `2xx` setup/readback operations on an active Tier-1
    // `WorkflowStateGraph` (e.g. setup order creation + wallet balance readback before/after
    // perturbation) count as stateful experiment progress up to a bounded allowance (`12` probes)
    // instead of prematurely tripping `NO_INFO_LIMIT = 6`!
    if observation.status.is_some_and(|s| (200..300).contains(&s))
        && stall.workflow_state_probes < 12
        && state.is_workflow_stateful_operation(
            &observation.origin,
            &observation.path_template,
            &observation.method,
        )
    {
        stall.workflow_state_probes = stall.workflow_state_probes.saturating_add(1);
        return false;
    }
    true
}

/// True when every row in an `http_batch` result either errored/blocked or repeated an
/// already-known `(endpoint, method, vector, role, status, body_len)` outcome.
fn http_batch_added_nothing(broker: Option<&RuntimeBroker>, content: &str) -> bool {
    let Ok(value) = serde_json::from_str::<Value>(content) else {
        return false;
    };
    let Some(rows) = value.get("results").and_then(Value::as_array) else {
        return false;
    };
    if rows.is_empty() {
        return true;
    }
    let state_opt = broker.and_then(|b| b.store().read_arc().ok());
    for row in rows {
        if row.get("error").is_some()
            || row.get("dedup_cached").and_then(Value::as_bool) == Some(true)
        {
            continue;
        }
        let sig = row.get("signal").and_then(Value::as_str).unwrap_or("");
        if matches!(
            sig,
            "waf_block"
                | "WafBlock"
                | "soft_404"
                | "Soft404"
                | "denied"
                | "Denied"
                | "transport_error"
                | "TransportError"
        ) {
            continue;
        }
        if let (Some(state), Some(art_prefix)) = (
            state_opt.as_ref(),
            row.get("artifact").and_then(Value::as_str),
        ) {
            let matched_obs = state.executions.values().find_map(|e| {
                e.endpoint.as_ref().filter(|obs| {
                    obs.artifact_hash
                        .as_deref()
                        .is_some_and(|h| h.starts_with(art_prefix))
                })
            });
            if let Some(obs) = matched_obs {
                let key = format!("{}{}", obs.origin, obs.path_template);
                let repeated = state
                    .endpoints
                    .get(&key)
                    .and_then(|n| n.methods.get(&obs.method))
                    .and_then(|m| m.vectors.get(&obs.vector))
                    .and_then(|v| v.roles.get(&obs.role))
                    .is_some_and(|o| o.request_count > 1 && o.same_outcome_streak >= 1);
                if !repeated {
                    return false;
                }
                continue;
            }
        }
        // Without a broker snapshot we conservatively assume an unblocked row added signal.
        return false;
    }
    true
}

/// True when a multi-step `http_workflow` or `run_differential_experiment` invocation
/// advanced setup/readback steps, extracted state bindings, or evaluated assertions (`v4.5` Wave 3).
fn multi_step_workflow_advanced(content: &str, is_error: bool) -> bool {
    let Ok(val) = serde_json::from_str::<Value>(content) else {
        return !is_error;
    };
    if !is_error {
        return true;
    }
    val.get("completed_steps")
        .and_then(Value::as_u64)
        .is_some_and(|n| n > 0)
        || val
            .get("step_outcomes")
            .and_then(Value::as_array)
            .is_some_and(|arr| !arr.is_empty())
        || val
            .get("frozen_bindings")
            .and_then(Value::as_object)
            .is_some_and(|m| !m.is_empty())
        || val.get("verdict").is_some_and(|v| !v.is_null())
        || val
            .get("assertions_evaluated")
            .and_then(Value::as_u64)
            .is_some_and(|n| n > 0)
}

/// Feed one tool result to the in-intent breakers. `Some(reason)` when the attempt
/// should stop probing now.
pub fn note_tool_result(
    broker: Option<&RuntimeBroker>,
    tool_name: &str,
    content: &str,
    is_error: bool,
    stall: &mut AttemptStall,
) -> Option<String> {
    if let Some(error) = harness_error(tool_name, content, is_error) {
        stall.harness_errors = stall.harness_errors.saturating_add(1);
        stall.no_info = 0;
        return (stall.harness_errors >= SCRIPT_ERROR_LIMIT).then(|| {
            format!(
                "{} consecutive tool calls failed before doing any work (last: {error}).",
                stall.harness_errors
            )
        });
    }
    if matches!(tool_name, "http_workflow" | "run_differential_experiment") {
        if multi_step_workflow_advanced(content, is_error) {
            stall.harness_errors = 0;
            stall.no_info = 0;
            return None;
        }
        stall.no_info = stall.no_info.saturating_add(1);
        stall.harness_errors = 0;
        return (stall.no_info >= NO_INFO_LIMIT).then(|| {
            format!(
                "{} consecutive workflow probes failed without advancing setup/readback steps.",
                stall.no_info
            )
        });
    }
    if matches!(tool_name, "http_request" | "http_batch") {
        let nothing_new = is_error
            || if tool_name == "http_request" {
                broker.is_some_and(|broker| http_added_nothing(broker, content, stall))
            } else {
                http_batch_added_nothing(broker, content)
            };
        if nothing_new {
            stall.no_info = stall.no_info.saturating_add(1);
            stall.harness_errors = 0;
            return (stall.no_info >= NO_INFO_LIMIT).then(|| {
                format!(
                    "{} consecutive HTTP probes returned nothing not already in the endpoint ledger (same endpoint, identity, and status).",
                    stall.no_info
                )
            });
        }
    }
    stall.harness_errors = 0;
    stall.no_info = 0;
    None
}

// ---------------------------------------------------------------------------
// Case-level guard: derived from the ledger, with hysteresis
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GuardAction {
    Proceed,
    /// The guard is tripped: do not claim.
    Tripped,
    /// The guard just released parked intents after operator input.
    Released,
}

/// Per-mission memo so idle workers do not re-derive the verdict on every poll.
#[derive(Debug, Default)]
pub struct GuardCache {
    revision: u64,
    tripped: bool,
}

/// True for an intent the guard parked and the operator has not released yet.
/// Uses the structured `Intent::parked_by_guard` ledger flag (#44.2) so free-form Worker
/// `outcome_summary` text starting with `[STALLGUARD]` can never spoof a case-wide trip.
pub fn is_guard_parked(intent: &Intent) -> bool {
    intent.status == IntentStatus::Parked && intent.parked_by_guard
}

struct Attempt {
    attempt_id: Option<String>,
    intent_id: String,
    claim_rev: u64,
    claim_ts: u64,
    settle_rev: u64,
    settle_ts: u64,
}

/// `"[Explore/Open p=60] title"` -> `"Open"`.
pub fn upserted_status(summary: &str) -> Option<&str> {
    let rest = summary.strip_prefix('[')?;
    let (kind, tail) = rest.split_once('/')?;
    if kind.is_empty() {
        return None;
    }
    let (status, _) = tail.split_once(' ')?;
    Some(status)
}

fn is_operator_input(ev: &holmes_kernel::EventRecordView) -> bool {
    match ev.event_type.as_str() {
        "chat_message_recorded" | "cognition_note_recorded" => ev.actor == ActorRole::Operator,
        "policy_updated" | "targets_updated" | "case_resumed" | "asset_decision_recorded" => true,
        _ => false,
    }
}

struct Verdict {
    tripped: bool,
    missing_trip_notice: bool,
    /// Operator evidence recorded after the trip that justifies releasing.
    release: Option<String>,
    should_trip: bool,
    streak: usize,
    low_value_streak: usize,
}

/// True when an endpoint role outcome represents a genuine on-wire backend response rather
/// than policy/transport failure, WAF/SPA Soft-404/Soft-500 noise, or a calibrated uniform
/// `OriginFaultSignature` error shell (`#105`).
pub fn is_meaningful_endpoint_outcome(
    state: &CaseState,
    origin: &str,
    outcome: &EndpointRoleOutcome,
) -> bool {
    if !outcome.on_wire
        || matches!(
            outcome.signal,
            EndpointSignal::Denied
                | EndpointSignal::Discovered
                | EndpointSignal::Soft404
                | EndpointSignal::WafBlock
                | EndpointSignal::Soft500
                | EndpointSignal::TransportError
        )
    {
        return false;
    }
    if let Some(status) = outcome.status {
        let trimmed = origin.trim().trim_end_matches('/');
        let sigs = state
            .origin_fault_baselines
            .get(origin)
            .or_else(|| state.origin_fault_baselines.get(trimmed));
        if sigs.is_some_and(|list| {
            list.iter().any(|sig| {
                sig.status == status && sig.body_len.abs_diff(outcome.last_body_len) <= 32
            })
        }) {
            return false;
        }
    }
    true
}

fn evaluate(
    state: &CaseState,
    store: &CaseStore,
    cached_probes: &[(String, u64)],
    whitebox_new_read_ts: &[u64],
) -> Verdict {
    let mut views = store
        .query_events(&EventQuery {
            event_types: Some(VIEWED.iter().map(|s| s.to_string()).collect()),
            newest_first: true,
            limit: 500,
            ..EventQuery::default()
        })
        .map(|page| page.events)
        .unwrap_or_default();
    views.reverse();
    let system_note = |prefix: &str| {
        views.iter().rev().find(|ev| {
            ev.event_type == "chat_message_recorded"
                && ev.actor == ActorRole::Runtime
                && ev.summary.starts_with(&format!("[System] {prefix}"))
        })
    };
    let tripped = state.intents.values().any(is_guard_parked);
    if tripped {
        let trip_note = system_note(TRIPPED_MESSAGE);
        let trip_rev = trip_note.map(|ev| ev.revision);
        let fallback_trip_ts = state
            .chat_messages
            .iter()
            .rev()
            .find(|m| m.role == ChatRole::System && m.content.starts_with(TRIPPED_MESSAGE))
            .map(|m| m.timestamp_ms);
        let missing_trip_notice = trip_rev.is_none() && fallback_trip_ts.is_none();
        let release = match (trip_rev, fallback_trip_ts) {
            (Some(rev), _) => views
                .iter()
                .rev()
                .find(|ev| ev.revision > rev && is_operator_input(ev))
                .map(|ev| ev.summary.chars().take(120).collect::<String>()),
            (None, Some(ts)) => views
                .iter()
                .rev()
                .find(|ev| ev.timestamp_ms > ts && is_operator_input(ev))
                .map(|ev| ev.summary.chars().take(120).collect::<String>()),
            (None, None) => None,
        };
        return Verdict {
            tripped: true,
            missing_trip_notice,
            release,
            should_trip: false,
            streak: 0,
            low_value_streak: 0,
        };
    }
    // Attempts settle when a `Claimed` intent is upserted with any other status.
    let release_rev = system_note(RELEASED_MESSAGE)
        .map(|ev| ev.revision)
        .unwrap_or(0);
    let mut open: HashMap<String, (u64, u64, Option<String>)> = HashMap::new();
    let mut attempts: Vec<Attempt> = Vec::new();
    for ev in &views {
        match ev.event_type.as_str() {
            "intent_claimed" => {
                if let Some((claim_rev, claim_ts, prev_aid)) = open.remove(&ev.subject_id) {
                    attempts.push(Attempt {
                        attempt_id: prev_aid,
                        intent_id: ev.subject_id.clone(),
                        claim_rev,
                        claim_ts,
                        settle_rev: ev.revision,
                        settle_ts: ev.timestamp_ms,
                    });
                }
                open.insert(ev.subject_id.clone(), (ev.revision, ev.timestamp_ms, None));
            }
            "attempt_started" => {
                if let Some(att_rec) = state.attempts.get(&ev.subject_id) {
                    if let Some(slot) = open.get_mut(&att_rec.intent_id) {
                        slot.2 = Some(ev.subject_id.clone());
                    } else {
                        open.insert(
                            att_rec.intent_id.clone(),
                            (ev.revision, ev.timestamp_ms, Some(ev.subject_id.clone())),
                        );
                    }
                }
            }
            "intent_upserted" => {
                if upserted_status(&ev.summary).is_some_and(|status| status != "Claimed")
                    && let Some((claim_rev, claim_ts, bound_aid)) = open.remove(&ev.subject_id)
                {
                    let resolved_aid = bound_aid.or_else(|| {
                        state
                            .attempts_by_intent
                            .get(&ev.subject_id)
                            .and_then(|aids| {
                                aids.iter().rev().find_map(|aid| {
                                    let a = state.attempts.get(aid)?;
                                    (a.attribution_confidence
                                        == holmes_kernel::AttributionConfidence::Exact
                                        && a.started_at_ms >= claim_ts.saturating_sub(1_000)
                                        && a.updated_at_revision <= ev.revision.saturating_add(2))
                                    .then(|| aid.clone())
                                })
                            })
                    });
                    attempts.push(Attempt {
                        attempt_id: resolved_aid,
                        intent_id: ev.subject_id.clone(),
                        claim_rev,
                        claim_ts,
                        settle_rev: ev.revision,
                        settle_ts: ev.timestamp_ms,
                    });
                }
            }
            "attempt_settlement_committed" => {
                let real_att = state.attempts.get(&ev.subject_id);
                let settled_iid = real_att.map(|a| a.intent_id.clone()).or_else(|| {
                    ev.summary
                        .strip_prefix("settled intent `")
                        .and_then(|rest| rest.split_once('`').map(|(iid, _)| iid.to_string()))
                });
                if let Some(iid) = settled_iid
                    && let Some((claim_rev, claim_ts, bound_aid)) = open.remove(&iid)
                {
                    let exact_aid = real_att.map(|_| ev.subject_id.clone()).or(bound_aid);
                    attempts.push(Attempt {
                        attempt_id: exact_aid,
                        intent_id: iid,
                        claim_rev,
                        claim_ts,
                        settle_rev: ev.revision,
                        settle_ts: ev.timestamp_ms,
                    });
                }
            }
            _ => {}
        }
    }
    attempts.sort_by_key(|attempt| attempt.settle_rev);
    let sqlite_idx = holmes_kernel::ProjectionSqliteIndex::open_if_fresh_for_state(store, state);
    let mut exact_probes_by_attempt: HashMap<String, usize> = HashMap::new();
    let any_attempt_attributed_execs_by_intent: BTreeSet<&str> = state
        .executions
        .values()
        .filter(|e| e.attempt_id.is_some())
        .filter_map(|e| e.intent_id.as_deref())
        .collect();
    for attempt in &attempts {
        let Some(ref aid) = attempt.attempt_id else {
            continue;
        };
        if !state.attempts.contains_key(aid) {
            continue;
        }
        let sqlite_cnt = sqlite_idx
            .as_ref()
            .and_then(|idx| idx.query_executions_for_attempt(aid).ok())
            .map(|rows| rows.len());
        let mem_cnt = state
            .executions_by_attempt
            .get(aid)
            .map_or(0, |ids| ids.len());
        let cnt = sqlite_cnt.unwrap_or(mem_cnt).max(mem_cnt);
        if cnt > 0 || any_attempt_attributed_execs_by_intent.contains(attempt.intent_id.as_str()) {
            exact_probes_by_attempt.insert(aid.clone(), cnt);
        }
    }
    let mut probes_by_intent: HashMap<&str, Vec<u64>> = HashMap::new();
    let mut populated_from_sqlite = false;
    if let Some(ref idx) = sqlite_idx {
        let distinct_iids: std::collections::BTreeSet<&str> =
            attempts.iter().map(|a| a.intent_id.as_str()).collect();
        let mut all_ok = true;
        for iid in distinct_iids {
            match idx.query_executions_for_intent(iid) {
                Ok(rows) => {
                    let starts = probes_by_intent.entry(iid).or_default();
                    for row in rows {
                        starts.push(row.started_at_ms);
                    }
                }
                Err(_) => {
                    all_ok = false;
                    break;
                }
            }
        }
        if all_ok {
            populated_from_sqlite = true;
        } else {
            probes_by_intent.clear();
        }
    }
    if !populated_from_sqlite {
        for execution in state.executions.values() {
            if let Some(intent_id) = execution.intent_id.as_deref() {
                probes_by_intent
                    .entry(intent_id)
                    .or_default()
                    .push(execution.started_at_ms);
            }
        }
    }
    for (intent_id, ts) in cached_probes {
        probes_by_intent
            .entry(intent_id.as_str())
            .or_default()
            .push(*ts);
    }
    let need_artifact_rev_index = state.hypotheses.values().any(|hyp| {
        (hyp.status == HypothesisStatus::Supported && !hyp.supporting_artifacts.is_empty())
            || (hyp.status == HypothesisStatus::Refuted && !hyp.contrary_artifacts.is_empty())
    });
    let mut artifact_rev_by_hash: HashMap<String, u64> = HashMap::new();
    if need_artifact_rev_index
        && let Ok(art_page) = store.query_events(&EventQuery {
            event_types: Some(["artifact_registered".to_string()].into_iter().collect()),
            newest_first: true,
            limit: 500,
            ..EventQuery::default()
        })
    {
        for ev in art_page.events {
            artifact_rev_by_hash
                .entry(ev.subject_id)
                .and_modify(|rev| *rev = (*rev).min(ev.revision))
                .or_insert(ev.revision);
        }
    }

    let mut streak = 0usize;
    let mut low_value_streak = 0usize;
    let mut streak_active = true;
    let mut low_value_active = true;
    for attempt in attempts.iter().rev() {
        if attempt.settle_rev <= release_rev {
            break;
        }
        let probes = attempt
            .attempt_id
            .as_ref()
            .and_then(|aid| exact_probes_by_attempt.get(aid).copied())
            .unwrap_or_else(|| {
                probes_by_intent
                    .get(attempt.intent_id.as_str())
                    .map(|starts| {
                        starts
                            .iter()
                            .filter(|started| {
                                **started >= attempt.claim_ts && **started <= attempt.settle_ts
                            })
                            .count()
                    })
                    .unwrap_or(0)
            });
        // An attempt that barely probed says nothing about a stall: skip it.
        if probes < MIN_PROBES_PER_ATTEMPT {
            continue;
        }
        let in_window =
            |revision: u64| revision > attempt.claim_rev && revision <= attempt.settle_rev;
        let mut newly_exercised_roles = 0usize;
        let mut non_404_meaningful_roles = 0usize;
        for node in state.endpoints.values() {
            for (method, coverage) in &node.methods {
                if method == holmes_kernel::EndpointCoverageNode::DISCOVERED_METHOD {
                    continue;
                }
                for vc in coverage.vectors.values() {
                    for outcome in vc.roles.values() {
                        if is_meaningful_endpoint_outcome(state, &node.origin, outcome)
                            && in_window(outcome.first_seen_revision)
                        {
                            newly_exercised_roles += 1;
                            if outcome.status != Some(404) {
                                non_404_meaningful_roles += 1;
                            }
                        }
                    }
                }
            }
        }
        let new_meaningful_endpoints = state
            .endpoints
            .values()
            .filter(|node| {
                in_window(node.first_seen_revision)
                    && node
                        .methods
                        .iter()
                        .filter(|(method, _)| {
                            *method != holmes_kernel::EndpointCoverageNode::DISCOVERED_METHOD
                        })
                        .flat_map(|(_, coverage)| coverage.vectors.values())
                        .flat_map(|vc| vc.roles.values())
                        .any(|outcome| is_meaningful_endpoint_outcome(state, &node.origin, outcome))
            })
            .count();
        let findings_in_window = state
            .findings
            .values()
            .filter(|finding| in_window(finding.proposed_at_revision))
            .count();
        let primitives_in_window = state
            .primitives
            .values()
            .filter(|primitive| !primitive.invalidated && in_window(primitive.recorded_at_revision))
            .count();
        let supported_hypotheses_in_window = state
            .hypotheses
            .values()
            .filter(|hyp| {
                hyp.status == HypothesisStatus::Supported
                    && if hyp.supporting_artifacts.is_empty() {
                        in_window(hyp.updated_at_revision)
                    } else {
                        hyp.supporting_artifacts.iter().any(|hash| {
                            if let Some(&rev) = artifact_rev_by_hash.get(hash) {
                                in_window(rev)
                            } else {
                                state.artifacts.get(hash).is_some_and(|meta| {
                                    meta.captured_at_ms >= attempt.claim_ts
                                        && meta.captured_at_ms <= attempt.settle_ts
                                })
                            }
                        })
                    }
            })
            .count();
        let refuted_hypotheses_in_window = state
            .hypotheses
            .values()
            .filter(|hyp| {
                hyp.status == HypothesisStatus::Refuted
                    && !hyp.contrary_artifacts.is_empty()
                    && hyp.validate_evidence_backing(&state.evidence_links).is_ok()
                    && (in_window(hyp.updated_at_revision)
                        || attempt.attempt_id.as_deref().is_some_and(|aid| {
                            state.evidence_links.iter().any(|l| {
                                l.attempt_id == aid
                                    && l.relation == holmes_kernel::EvidenceRelation::Contradicting
                                    && l.subject
                                        == holmes_kernel::EvidenceSubject::Hypothesis {
                                            id: hyp.id.clone(),
                                        }
                            })
                        })
                        || hyp.contrary_artifacts.iter().any(|hash| {
                            if let Some(&rev) = artifact_rev_by_hash.get(hash) {
                                in_window(rev)
                            } else {
                                state.artifacts.get(hash).is_some_and(|meta| {
                                    meta.captured_at_ms >= attempt.claim_ts
                                        && meta.captured_at_ms <= attempt.settle_ts
                                })
                            }
                        }))
            })
            .count();
        let workflow_transitions_in_window = state
            .workflow_transition_coverage
            .values()
            .filter(|cov| {
                !matches!(
                    cov.status,
                    holmes_kernel::TransitionCoverageStatus::Untested
                ) && in_window(cov.updated_at_revision)
            })
            .count();
        let whitebox_progress = if state.is_pure_whitebox() {
            let notes_in_window = state
                .notes
                .values()
                .filter(|n| {
                    matches!(
                        n.kind,
                        holmes_kernel::NoteKind::Modeling
                            | holmes_kernel::NoteKind::Strategy
                            | holmes_kernel::NoteKind::Learning
                    ) && in_window(n.recorded_at_revision)
                })
                .count();
            let dead_ends_in_window = state
                .dead_ends
                .values()
                .filter(|d| in_window(d.recorded_at_revision))
                .count();
            let hyps_in_window = state
                .hypotheses
                .values()
                .filter(|h| in_window(h.updated_at_revision))
                .count();
            let new_reads_in_window = whitebox_new_read_ts
                .iter()
                .filter(|&&ts| ts >= attempt.claim_ts && ts <= attempt.settle_ts)
                .count();
            notes_in_window + dead_ends_in_window + hyps_in_window + new_reads_in_window
        } else {
            0
        };
        let security_progress = findings_in_window
            + primitives_in_window
            + supported_hypotheses_in_window
            + refuted_hypotheses_in_window
            + workflow_transitions_in_window
            + whitebox_progress;
        let yield_count = security_progress + new_meaningful_endpoints + newly_exercised_roles;
        if streak_active {
            if yield_count > 0 {
                streak_active = false;
            } else {
                streak += 1;
            }
        }
        if low_value_active {
            if security_progress == 0
                && non_404_meaningful_roles == 0
                && new_meaningful_endpoints <= 1
            {
                low_value_streak += 1;
            } else {
                low_value_active = false;
            }
        }
        let streak_done = !streak_active || streak >= TRIP_ATTEMPTS;
        let low_value_done = !low_value_active || low_value_streak >= DIMINISHING_RETURNS_ATTEMPTS;
        if streak_done && low_value_done {
            break;
        }
    }
    Verdict {
        tripped: false,
        missing_trip_notice: false,
        release: None,
        should_trip: streak >= TRIP_ATTEMPTS || low_value_streak >= DIMINISHING_RETURNS_ATTEMPTS,
        streak,
        low_value_streak,
    }
}

fn system_reply(broker: &RuntimeBroker, text: String) {
    let message = ChatMessage {
        id: format!("msg-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]),
        role: ChatRole::System,
        content: text,
        steering: false,
        timestamp_ms: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0),
        artifact_hashes: Default::default(),
    };
    if let Ok(state) =
        broker
            .store()
            .record_chat(ActorRole::Runtime, "runtime-broker", message.clone())
    {
        let _ = broker.events().send(RuntimeEvent::ChatMessage {
            case_id: state.case_id.clone(),
            message,
        });
    }
}

/// Move one intent with compare-and-set, re-reading on conflict. `edit` returns `None`
/// to leave the intent alone once its state no longer matches.
fn edit_intent(
    broker: &RuntimeBroker,
    intent_id: &str,
    edit: impl Fn(&Intent) -> Option<Intent>,
) -> bool {
    for _ in 0..6 {
        let Ok(state) = broker.store().read_arc() else {
            return false;
        };
        let Some(current) = state.intents.get(intent_id) else {
            return false;
        };
        let Some(next) = edit(current) else {
            return false;
        };
        match broker.store().append_event(
            state.revision,
            ActorRole::Runtime,
            "stall-guard",
            Event::IntentUpserted { intent: next },
        ) {
            Ok(_) => return true,
            Err(holmes_kernel::Error::Conflict { .. }) => continue,
            Err(_) => return false,
        }
    }
    false
}

/// Park every Open, ready intent. Idempotent, and it never touches an intent a worker
/// has claimed in the meantime. Returns the parked intent IDs.
fn park_ready_intents(broker: &RuntimeBroker, state: &CaseState, reason: &str) -> Vec<String> {
    let ids: Vec<String> = state
        .intents
        .values()
        .filter(|intent| state.is_intent_claimable_open(intent))
        .map(|intent| intent.id.clone())
        .collect();
    ids.into_iter()
        .filter(|id| {
            edit_intent(broker, id, |current| {
                (current.status == IntentStatus::Open).then(|| {
                    let mut next = current.clone();
                    next.status = IntentStatus::Parked;
                    next.parked_by_guard = true;
                    next.claimed_by = None;
                    next.lease_expires_at_ms = None;
                    next.outcome_summary = Some(format!("{PARK_MARKER} {reason}"));
                    next
                })
            })
        })
        .collect()
}

fn record_stall_guard_deferral(
    broker: &RuntimeBroker,
    parked_ids: &[String],
    reason: &str,
    resolved: bool,
) {
    let now = unix_millis();
    let preview = if parked_ids.is_empty() {
        "ready intent queue".to_string()
    } else {
        let head: Vec<&str> = parked_ids.iter().take(6).map(String::as_str).collect();
        format!(
            "{} 个待执行 Intent（{}）",
            parked_ids.len(),
            head.join(", ")
        )
    };
    let deferral = DeferredDirection {
        id: STALL_GUARD_DEFERRAL_ID.to_string(),
        workstream: "待执行任务队列（StallGuard 零产出熔断泊车）".to_string(),
        kind: DeferralKind::Stalled,
        reason: reason.chars().take(240).collect(),
        affected_scope: preview.chars().take(240).collect(),
        related_intent_ids: parked_ids.iter().take(64).cloned().collect(),
        actor: ActorRole::Runtime,
        created_at_ms: now,
        updated_at_ms: now,
        resolved,
    };
    if let Ok(st) =
        broker
            .store()
            .record_deferred_direction(ActorRole::Runtime, "stall-guard", deferral)
    {
        let _ = broker.events().send(RuntimeEvent::CaseUpdated {
            case_id: st.case_id.clone(),
            revision: st.revision,
        });
    }
}

fn release_parked_intents(broker: &RuntimeBroker, state: &CaseState) -> usize {
    let ids: Vec<String> = state
        .intents
        .values()
        .filter(|intent| is_guard_parked(intent))
        .map(|intent| intent.id.clone())
        .collect();
    ids.into_iter()
        .filter(|id| {
            edit_intent(broker, id, |current| {
                is_guard_parked(current).then(|| {
                    let mut next = current.clone();
                    next.status = IntentStatus::Open;
                    next.parked_by_guard = false;
                    next.outcome_summary = Some(RESUMED_NOTE.into());
                    next
                })
            })
        })
        .count()
}

fn stall_reason(streak: usize, low_value_streak: usize) -> String {
    if streak >= TRIP_ATTEMPTS {
        format!(
            "the last {streak} settled worker attempts made real probes yet produced no new endpoint, primitive, or finding."
        )
    } else {
        format!(
            "the last {low_value_streak} settled worker attempts showed diminishing returns (only static/404 micro-drip and zero new findings, primitives, supported hypotheses, or non-404 outcomes)."
        )
    }
}

/// Pure pre-trip inspection (`#102` Slice 4 / `#105`): returns `Some(streak)` when `evaluate`
/// finds `!verdict.tripped` and either `verdict.should_trip` or `low_value_streak + 1 == DIMINISHING_RETURNS_ATTEMPTS`,
/// WITHOUT mutating the ledger or parking ready intents yet so `GraphReactor` can run one
/// `E5-Meta` Metacognitive Pivot first.
pub fn pre_trip_stall_streak(broker: &RuntimeBroker) -> Option<usize> {
    let state = broker.store().read_arc().ok()?;
    let cached_probes = broker.dedup_cached_probe_timestamps();
    let wb_reads = broker.whitebox_new_read_timestamps();
    let verdict = evaluate(&state, broker.store(), &cached_probes, &wb_reads);
    if verdict.tripped {
        return None;
    }
    if verdict.streak >= TRIP_ATTEMPTS {
        Some(verdict.streak)
    } else if verdict.low_value_streak >= DIMINISHING_RETURNS_ATTEMPTS
        || verdict.low_value_streak + 1 == DIMINISHING_RETURNS_ATTEMPTS
    {
        Some(verdict.low_value_streak)
    } else {
        None
    }
}

/// Called by a worker that has a ready intent to claim. `Tripped` means: do not claim.
pub fn guard_before_claim(broker: &RuntimeBroker, cache: &mut GuardCache) -> GuardAction {
    let Ok(state) = broker.store().read_arc() else {
        return GuardAction::Proceed;
    };
    if cache.revision == state.revision {
        return if cache.tripped {
            GuardAction::Tripped
        } else {
            GuardAction::Proceed
        };
    }
    let cached_probes = broker.dedup_cached_probe_timestamps();
    let wb_reads = broker.whitebox_new_read_timestamps();
    let verdict = evaluate(&state, broker.store(), &cached_probes, &wb_reads);
    let action = match verdict {
        Verdict {
            tripped: true,
            release: Some(evidence),
            ..
        } => {
            let released = release_parked_intents(broker, &state);
            if state
                .deferred_directions
                .get(STALL_GUARD_DEFERRAL_ID)
                .is_some_and(|d| !d.resolved)
            {
                record_stall_guard_deferral(broker, &[], RESUMED_NOTE, true);
            }
            system_reply(
                broker,
                format!(
                    "{RELEASED_MESSAGE}: operator input recorded ({evidence}). {released} intent(s) are back in the queue."
                ),
            );
            GuardAction::Released
        }
        Verdict {
            tripped: true,
            missing_trip_notice,
            release: None,
            ..
        } => {
            let _ = park_ready_intents(
                broker,
                &state,
                "the queue is parked pending operator input.",
            );
            if missing_trip_notice {
                // Self-heal if a prior process crashed between parking intents and writing the notice (#44.2).
                system_reply(
                    broker,
                    format!(
                        "{TRIPPED_MESSAGE}: recovered guard-parked queue. Send a chat message, update policy or targets, or resume the Case to release them."
                    ),
                );
            }
            GuardAction::Tripped
        }
        Verdict {
            should_trip: true,
            streak,
            low_value_streak,
            ..
        } => {
            let reason = stall_reason(streak, low_value_streak);
            let parked_ids = park_ready_intents(broker, &state, &reason);
            let parked = parked_ids.len();
            record_stall_guard_deferral(broker, &parked_ids, &reason, false);
            let scope_preview = if parked_ids.is_empty() {
                "ready queue".to_string()
            } else {
                parked_ids
                    .iter()
                    .take(5)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            system_reply(
                broker,
                format!(
                    "{TRIPPED_MESSAGE}: {reason} {parked} intent(s) are parked ({scope_preview}) and no worker will probe until you respond. \
                     Send a chat message with a new direction (scope, credentials, a specific hypothesis), change policy or targets, \
                     or resume the Case to release them."
                ),
            );
            GuardAction::Tripped
        }
        _ => GuardAction::Proceed,
    };
    if let Ok(after) = broker.store().read_arc() {
        cache.revision = after.revision;
        cache.tripped = matches!(action, GuardAction::Tripped);
    }
    action
}

/// Called by an idle worker: a tripped guard keeps watching for operator input, and
/// nothing else can end it.
pub fn guard_while_idle(broker: &RuntimeBroker) -> GuardAction {
    let Ok(state) = broker.store().read_arc() else {
        return GuardAction::Proceed;
    };
    if !state.intents.values().any(is_guard_parked) {
        return GuardAction::Proceed;
    }
    let cached_probes = broker.dedup_cached_probe_timestamps();
    let wb_reads = broker.whitebox_new_read_timestamps();
    match evaluate(&state, broker.store(), &cached_probes, &wb_reads) {
        Verdict {
            tripped: true,
            release: Some(evidence),
            ..
        } => {
            let released = release_parked_intents(broker, &state);
            if state
                .deferred_directions
                .get(STALL_GUARD_DEFERRAL_ID)
                .is_some_and(|d| !d.resolved)
            {
                record_stall_guard_deferral(broker, &[], RESUMED_NOTE, true);
            }
            system_reply(
                broker,
                format!(
                    "{RELEASED_MESSAGE}: operator input recorded ({evidence}). {released} intent(s) are back in the queue."
                ),
            );
            GuardAction::Released
        }
        Verdict {
            tripped: true,
            missing_trip_notice: true,
            release: None,
            ..
        } => {
            system_reply(
                broker,
                format!(
                    "{TRIPPED_MESSAGE}: recovered guard-parked queue. Send a chat message, update policy or targets, or resume the Case to release them."
                ),
            );
            GuardAction::Tripped
        }
        _ => GuardAction::Tripped,
    }
}

fn intent_mentions_cve_or_advisory(intent: &Intent) -> bool {
    let hay = format!("{} {} {}", intent.id, intent.title, intent.description).to_ascii_lowercase();
    hay.contains("cve")
        || hay.contains("advisory")
        || hay.contains("nvd")
        || hay.contains("osv")
        || hay.contains("版本漏洞")
        || hay.contains("历史漏洞")
        || hay.contains("已知漏洞")
}

struct WorkstreamBucket {
    def_id: String,
    workstream: String,
    target_label: String,
    is_cve: bool,
    all_intent_ids: Vec<String>,
    open_intent_ids: Vec<String>,
    claimed_count: usize,
}

fn classify_intent_workstream(
    state: &CaseState,
    intent: &Intent,
) -> (String, String, String, bool) {
    let tgt = intent
        .target
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("primary");
    let tgt_slug = {
        let s = sanitize_slug(tgt);
        if s.is_empty() {
            "primary".to_string()
        } else {
            s.chars().take(48).collect()
        }
    };
    if intent_mentions_cve_or_advisory(intent) {
        return (
            format!("def-stalled-cve-{tgt_slug}"),
            format!("目标 `{tgt}` 的版本与已知 CVE 匹配验证"),
            tgt.to_string(),
            true,
        );
    }
    if let Some(ref gid) = intent.goal_id
        && let Some(goal) = state.goals.get(gid)
    {
        let g_slug: String = sanitize_slug(gid).chars().take(36).collect();
        return (
            format!("def-stalled-goal-{tgt_slug}-{g_slug}"),
            format!("目标 `{tgt}` 下的规划方向「{}」", goal.title),
            tgt.to_string(),
            false,
        );
    }
    (
        format!("def-stalled-ws-{tgt_slug}"),
        format!("目标 `{tgt}` 的已立项待测方向"),
        tgt.to_string(),
        false,
    )
}

fn format_elapsed_zh(elapsed_ms: u64) -> String {
    if elapsed_ms >= 3_600_000 {
        format!("{:.1} 小时", elapsed_ms as f64 / 3_600_000.0)
    } else if elapsed_ms >= 60_000 {
        format!("{} 分钟", elapsed_ms / 60_000)
    } else {
        format!("{:.1} 秒", elapsed_ms as f64 / 1000.0)
    }
}

/// Inspect active unclaimed `Open` / non-guard `Parked` workstreams (such as primary-target
/// version->CVE verification) and proactively record `Event::DirectionDeferred` + notify the
/// Operator via `ChatMessage` when a workstream produces zero new activity for `>= threshold_ms` (`#99`).
pub fn detect_and_notify_stalled_workstreams(
    broker: &RuntimeBroker,
    now_ms: u64,
    threshold_ms: u64,
) -> Vec<DeferredDirection> {
    if threshold_ms == 0 {
        return Vec::new();
    }
    let Ok(state) = broker.store().read_arc() else {
        return Vec::new();
    };
    if state.operational_state != CaseOperationalState::Active {
        return Vec::new();
    }

    let normalize_origin_key = |raw: &str| -> String {
        holmes_kernel::normalize_web_origin_url(raw)
            .unwrap_or_else(|| raw.trim().to_ascii_lowercase())
    };

    let mut origin_claimed: BTreeSet<String> = BTreeSet::new();
    let mut origin_last_act_ms: BTreeMap<String, u64> = BTreeMap::new();
    for intent in state.intents.values() {
        let Some(raw_tgt) = intent
            .target
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let okey = normalize_origin_key(raw_tgt);
        if intent.status == IntentStatus::Claimed {
            origin_claimed.insert(okey.clone());
        }
        if let Some(&(_, last)) = state.intent_activity_ms.get(&intent.id) {
            origin_last_act_ms
                .entry(okey)
                .and_modify(|prev| *prev = (*prev).max(last))
                .or_insert(last);
        }
    }
    for ex in state.executions.values() {
        let ts = ex.finished_at_ms.unwrap_or(ex.started_at_ms);
        if let Some(raw_tgt) = ex
            .target
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let okey = normalize_origin_key(raw_tgt);
            origin_last_act_ms
                .entry(okey)
                .and_modify(|prev| *prev = (*prev).max(ts))
                .or_insert(ts);
        }
    }

    let mut buckets: BTreeMap<String, WorkstreamBucket> = BTreeMap::new();
    for intent in state.intents.values() {
        if state.is_intent_out_of_focus(intent) {
            continue;
        }
        let (def_id, workstream, target_label, is_cve) = classify_intent_workstream(&state, intent);
        let bucket = buckets
            .entry(def_id.clone())
            .or_insert_with(|| WorkstreamBucket {
                def_id,
                workstream,
                target_label,
                is_cve,
                all_intent_ids: Vec::new(),
                open_intent_ids: Vec::new(),
                claimed_count: 0,
            });
        bucket.all_intent_ids.push(intent.id.clone());
        match intent.status {
            IntentStatus::Claimed => {
                bucket.claimed_count += 1;
            }
            IntentStatus::Open => {
                bucket.open_intent_ids.push(intent.id.clone());
            }
            IntentStatus::Parked if !is_guard_parked(intent) => {
                bucket.open_intent_ids.push(intent.id.clone());
            }
            IntentStatus::HoldDeferred => {}
            _ => {}
        }
    }

    let global_latest_activity_ms = state
        .executions
        .values()
        .map(|ex| ex.finished_at_ms.unwrap_or(ex.started_at_ms))
        .chain(state.intent_activity_ms.values().map(|&(_, last)| last))
        .chain(state.finding_proposed_at_ms.values().copied())
        .max()
        .unwrap_or(0);

    let mut emitted = Vec::new();
    for bucket in buckets.into_values() {
        if bucket.open_intent_ids.is_empty() || bucket.claimed_count > 0 {
            continue;
        }
        let origin_key = normalize_origin_key(&bucket.target_label);
        if !bucket.is_cve && origin_claimed.contains(&origin_key) {
            continue;
        }
        if state
            .deferred_directions
            .get(&bucket.def_id)
            .is_some_and(|d| !d.resolved)
        {
            continue;
        }
        let open_set: BTreeSet<&str> = bucket.open_intent_ids.iter().map(String::as_str).collect();
        let already_covered_by_explicit_deferral = state.deferred_directions.values().any(|d| {
            !d.resolved
                && (!d.related_intent_ids.is_empty()
                    && open_set
                        .iter()
                        .all(|oid| d.related_intent_ids.iter().any(|rid| rid == oid)))
        });
        if already_covered_by_explicit_deferral {
            continue;
        }

        let mut last_act_ms: u64 = bucket
            .all_intent_ids
            .iter()
            .filter_map(|id| state.intent_activity_ms.get(id).map(|&(_, last)| last))
            .max()
            .unwrap_or(0);
        if !bucket.is_cve
            && let Some(&orig_ts) = origin_last_act_ms.get(&origin_key)
        {
            last_act_ms = last_act_ms.max(orig_ts);
        }

        let bucket_intent_set: BTreeSet<&str> =
            bucket.all_intent_ids.iter().map(String::as_str).collect();
        for ex in state.executions.values() {
            if ex
                .intent_id
                .as_deref()
                .is_some_and(|iid| bucket_intent_set.contains(iid))
            {
                last_act_ms = last_act_ms.max(ex.finished_at_ms.unwrap_or(ex.started_at_ms));
            } else if bucket.is_cve {
                let args_lc = ex.args_preview.to_ascii_lowercase();
                if args_lc.contains("cve") {
                    last_act_ms = last_act_ms.max(ex.finished_at_ms.unwrap_or(ex.started_at_ms));
                }
            }
        }
        if bucket.is_cve {
            for f in state.findings.values() {
                let hay = format!(
                    "{} {} {} {}",
                    f.id,
                    f.title,
                    f.summary,
                    f.cwe.as_deref().unwrap_or("")
                )
                .to_ascii_lowercase();
                if hay.contains("cve")
                    && let Some(&f_ts) = state.finding_proposed_at_ms.get(&f.id)
                {
                    last_act_ms = last_act_ms.max(f_ts);
                }
            }
        }

        let elapsed_ms = state.effective_active_elapsed_ms(last_act_ms, now_ms);
        if last_act_ms == 0 || elapsed_ms < threshold_ms {
            continue;
        }

        let elapsed_desc = format_elapsed_zh(elapsed_ms);
        let displaced = global_latest_activity_ms > last_act_ms;
        let reason = if displaced {
            format!(
                "受其他更高优先级并发任务挤占调度槽位，该方向已持续 {elapsed_desc} 无新探测或验证产出"
            )
        } else {
            format!("该已立项方向已持续 {elapsed_desc} 无新探测或验证产出")
        };
        let preview_ids: String = bucket
            .open_intent_ids
            .iter()
            .take(5)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        let affected_scope = format!(
            "目标 `{}` 下共 {} 个未完成 Intent（{}{}）",
            bucket.target_label,
            bucket.open_intent_ids.len(),
            preview_ids,
            if bucket.open_intent_ids.len() > 5 {
                ", …"
            } else {
                ""
            }
        );

        let deferral = DeferredDirection {
            id: bucket.def_id.clone(),
            workstream: bucket.workstream.chars().take(200).collect(),
            kind: DeferralKind::Stalled,
            reason: reason.chars().take(240).collect(),
            affected_scope: affected_scope.chars().take(240).collect(),
            related_intent_ids: bucket.open_intent_ids.into_iter().take(64).collect(),
            actor: ActorRole::Runtime,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
            resolved: false,
        };
        if let Ok(st_after) = broker.store().record_deferred_direction(
            ActorRole::Runtime,
            "stall-watchdog",
            deferral.clone(),
        ) {
            let _ = broker.events().send(RuntimeEvent::CaseUpdated {
                case_id: st_after.case_id.clone(),
                revision: st_after.revision,
            });
            emitted.push(deferral);
        }
    }

    if emitted.len() == 1 {
        let deferral = &emitted[0];
        system_reply(
            broker,
            format!(
                "⏰ **【方向长期停摆提醒 / 待确认】**\n- **决定**：将「{}」标记为 `{}`（`stalled`）\n- **原因**：{}\n- **影响范围**：{}\n请确认是否需要重新置顶继续推进该方向，或明确暂缓/放弃。",
                deferral.workstream,
                deferral.kind.zh_label(),
                deferral.reason,
                deferral.affected_scope
            ),
        );
    } else if emitted.len() > 1 {
        let mut lines = Vec::with_capacity(emitted.len().min(8) + 3);
        lines.push(format!(
            "⏰ **【方向长期停摆汇总提醒 / 待确认】**（本轮共标记 `{}` 个停摆方向为 `stalled`）",
            emitted.len()
        ));
        for deferral in emitted.iter().take(8) {
            lines.push(format!(
                "- **决定**：将「{}」标记为 `{}` — **原因**：{}；**影响范围**：{}",
                deferral.workstream,
                deferral.kind.zh_label(),
                deferral.reason,
                deferral.affected_scope
            ));
        }
        if emitted.len() > 8 {
            lines.push(format!(
                "- … 其余 {} 个停摆方向已同步记录至账本 DeferredDirections",
                emitted.len() - 8
            ));
        }
        lines.push("请确认需要重新置顶继续推进的目标，或直接回复明确暂缓/放弃。".to_string());
        system_reply(broker, lines.join("\n"));
    }

    emitted
}
