//! Built-in recurring discovery cron scheduler (local execution, 30s tick).
//!
//! Features:
//! - Standard 5-field cron parser & evaluator (`min hour dom mon dow`, local wall clock)
//! - Exact `next_cron_run_ms` calculator (skips non-matching days/hours cleanly)
//! - Concurrency guard via `AppState::discovery_scheduler_semaphore` (1 active scheduled pipeline)
//! - `OverlapPolicy` enforcement (`SkipIfRunning` / `QueueNext` / `CancelPrevious`)
//! - 3-consecutive-failure circuit breaker (auto-disables schedule + records `last_error`)

use std::time::Duration;

use holmes_kernel::{DiscoveryRunStatus, DiscoverySchedule, OverlapPolicy, unix_millis};

use crate::AppState;
use crate::routes::discovery::{
    StartDiscoveryReq, cancel_program_discovery_tasks, start_program_discovery_with_permit,
};

const SCHEDULER_TICK_SECS: u64 = 30;
const MAX_CRON_SEARCH_DAYS: u32 = 366 * 4;

#[derive(Clone, Debug, PartialEq, Eq)]
struct CronField {
    allowed: Vec<bool>,
    is_wildcard: bool,
}

impl CronField {
    fn matches(&self, val: usize) -> bool {
        self.allowed.get(val).copied().unwrap_or(false)
    }
}

/// Parsed 5-field standard cron expression (`min hour dom mon dow`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CronExpr {
    minute: CronField,
    hour: CronField,
    dom: CronField,
    month: CronField,
    dow: CronField,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LocalDateTime {
    minute: usize, // 0..=59
    hour: usize,   // 0..=23
    dom: usize,    // 1..=31
    month: usize,  // 1..=12
    dow: usize,    // 0..=6 (0 = Sunday)
}

fn parse_cron_field(
    raw: &str,
    min: usize,
    max: usize,
    map_seven_to_zero: bool,
) -> Result<CronField, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty cron field".into());
    }
    let is_wildcard = trimmed == "*";
    let mut allowed = vec![false; max + 1];

    for part in trimmed.split(',') {
        let part = part.trim();
        if part.is_empty() {
            return Err(format!("empty list entry in cron field '{raw}'"));
        }
        let (range_part, step) = match part.split_once('/') {
            Some((lhs, rhs)) => {
                let s: usize = rhs
                    .trim()
                    .parse()
                    .map_err(|_| format!("invalid cron step '{rhs}' in '{raw}'"))?;
                if s == 0 {
                    return Err(format!("cron step must be >= 1 in '{raw}'"));
                }
                (lhs.trim(), s)
            }
            None => (part, 1usize),
        };

        let (start, end) = if range_part == "*" {
            (min, max)
        } else if let Some((a_s, b_s)) = range_part.split_once('-') {
            let a: usize = a_s
                .trim()
                .parse()
                .map_err(|_| format!("invalid cron range start '{a_s}' in '{raw}'"))?;
            let b: usize = b_s
                .trim()
                .parse()
                .map_err(|_| format!("invalid cron range end '{b_s}' in '{raw}'"))?;
            let max_input = if map_seven_to_zero { 7 } else { max };
            if a < min || b > max_input || a > b {
                return Err(format!(
                    "cron range '{a}-{b}' out of bounds ({min}..={max_input}) in '{raw}'"
                ));
            }
            (a, b)
        } else {
            let v: usize = range_part
                .parse()
                .map_err(|_| format!("invalid cron value '{range_part}' in '{raw}'"))?;
            let max_input = if map_seven_to_zero { 7 } else { max };
            if v < min || v > max_input {
                return Err(format!(
                    "cron value '{v}' out of bounds ({min}..={max_input}) in '{raw}'"
                ));
            }
            if part.contains('/') {
                (v, max_input)
            } else {
                (v, v)
            }
        };

        let mut cur = start;
        while cur <= end {
            let normalized = if map_seven_to_zero && cur == 7 {
                0
            } else {
                cur
            };
            if normalized <= max {
                allowed[normalized] = true;
            }
            cur = cur.saturating_add(step);
        }
    }

    if !allowed.iter().any(|&v| v) {
        return Err(format!("cron field '{raw}' matches no values"));
    }
    Ok(CronField {
        allowed,
        is_wildcard,
    })
}

/// Parse and validate a standard 5-field cron expression (`min hour dom mon dow`).
pub fn parse_cron_expr(expr: &str) -> Result<CronExpr, String> {
    let fields: Vec<&str> = expr.split_whitespace().collect();
    if fields.len() != 5 {
        return Err(format!(
            "cron expression must have 5 fields (min hour dom mon dow), got {}",
            fields.len()
        ));
    }
    Ok(CronExpr {
        minute: parse_cron_field(fields[0], 0, 59, false)?,
        hour: parse_cron_field(fields[1], 0, 23, false)?,
        dom: parse_cron_field(fields[2], 1, 31, false)?,
        month: parse_cron_field(fields[3], 1, 12, false)?,
        dow: parse_cron_field(fields[4], 0, 6, true)?,
    })
}

#[cfg(unix)]
fn local_datetime_from_unix_secs(unix_secs: i64) -> LocalDateTime {
    let t = unix_secs as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let ptr = unsafe { libc::localtime_r(&t, &mut tm) };
    if ptr.is_null() {
        return utc_datetime_from_unix_secs(unix_secs);
    }
    LocalDateTime {
        minute: tm.tm_min.clamp(0, 59) as usize,
        hour: tm.tm_hour.clamp(0, 23) as usize,
        dom: tm.tm_mday.clamp(1, 31) as usize,
        month: (tm.tm_mon + 1).clamp(1, 12) as usize,
        dow: tm.tm_wday.clamp(0, 6) as usize,
    }
}

#[cfg(not(unix))]
fn local_datetime_from_unix_secs(unix_secs: i64) -> LocalDateTime {
    utc_datetime_from_unix_secs(unix_secs)
}

/// Pure-Rust Howard Hinnant civil-from-days UTC decomposition (fallback & deterministic testing).
fn utc_datetime_from_unix_secs(unix_secs: i64) -> LocalDateTime {
    let days = unix_secs.div_euclid(86_400);
    let secs_of_day = unix_secs.rem_euclid(86_400) as usize;
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let dow = ((days + 4).rem_euclid(7)) as usize; // 1970-01-01 was Thursday (4)

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let dom = (doy - (153 * mp + 2) / 5 + 1) as usize;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as usize;

    LocalDateTime {
        minute,
        hour,
        dom,
        month,
        dow,
    }
}

impl CronExpr {
    fn matches_day(&self, dt: LocalDateTime) -> bool {
        if !self.month.matches(dt.month) {
            return false;
        }
        match (self.dom.is_wildcard, self.dow.is_wildcard) {
            (true, true) => true,
            (false, true) => self.dom.matches(dt.dom),
            (true, false) => self.dow.matches(dt.dow),
            (false, false) => self.dom.matches(dt.dom) || self.dow.matches(dt.dow),
        }
    }

    pub fn matches_unix_secs(&self, unix_secs: i64) -> bool {
        let dt = local_datetime_from_unix_secs(unix_secs);
        self.matches_day(dt) && self.hour.matches(dt.hour) && self.minute.matches(dt.minute)
    }

    pub fn next_run_after_ms(&self, after_ms: u64) -> Option<u64> {
        let after_secs = (after_ms / 1000) as i64;
        // Start at the next whole minute strictly after `after_ms`.
        let mut candidate = ((after_secs / 60) + 1) * 60;
        let max_candidate = candidate + (MAX_CRON_SEARCH_DAYS as i64) * 86_400;

        while candidate <= max_candidate {
            let dt = local_datetime_from_unix_secs(candidate);
            if !self.matches_day(dt) {
                // Skip ahead by ~1 hour (safe across DST transitions) until day changes.
                let mins_to_next_hour = (60 - dt.minute) as i64;
                candidate += mins_to_next_hour * 60;
                continue;
            }
            if !self.hour.matches(dt.hour) {
                let mins_to_next_hour = (60 - dt.minute) as i64;
                candidate += mins_to_next_hour * 60;
                continue;
            }
            if !self.minute.matches(dt.minute) {
                candidate += 60;
                continue;
            }
            return u64::try_from(candidate).ok().map(|s| s * 1000);
        }
        None
    }
}

/// Compute the next fire timestamp (Unix epoch ms) strictly after `after_ms`.
pub fn next_cron_run_ms(expr: &str, after_ms: u64) -> Result<u64, String> {
    let parsed = parse_cron_expr(expr)?;
    parsed
        .next_run_after_ms(after_ms)
        .ok_or_else(|| format!("cron expression '{expr}' has no upcoming match within 4 years"))
}

pub(crate) fn build_start_req_from_schedule(sched: &DiscoverySchedule) -> StartDiscoveryReq {
    StartDiscoveryReq {
        seed_target_keys: (!sched.seed_target_keys.is_empty())
            .then(|| sched.seed_target_keys.clone()),
        run_profile: Some(sched.run_profile),
        wordlist_tier: Some(sched.wordlist_tier),
        ai_mode: Some(sched.ai_mode),
        enable_alterx: Some(sched.enable_alterx),
        enable_tlsx: Some(sched.enable_tlsx),
        enable_port_scan: Some(sched.enable_port_scan),
        enable_katana: Some(sched.enable_katana),
        enable_gau: Some(sched.enable_gau),
        enable_spa_js_harvest: Some(sched.enable_spa_js_harvest),
        enable_external_intel: Some(sched.enable_external_intel),
        schedule_id: Some(sched.id.clone()),
        ..Default::default()
    }
}

/// Spawn the background 30-second recurring discovery scheduler loop.
pub fn spawn_discovery_scheduler(state: AppState) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(SCHEDULER_TICK_SECS));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Skip the immediate tick on startup so server startup settles first.
        interval.tick().await;
        loop {
            interval.tick().await;
            let now = unix_millis();
            tick_discovery_schedules_once(&state, now).await;
        }
    })
}

/// Execute one deterministic scheduler tick (exposed for integration tests).
pub async fn tick_discovery_schedules_once(state: &AppState, now_ms: u64) -> usize {
    let Ok(programs) = state.program_store().list() else {
        return 0;
    };
    let dstore = state.discovery_store();
    let mut triggered = 0usize;

    for program in programs {
        let Ok(schedules) = dstore.load_schedules(&program.id) else {
            continue;
        };
        for sched in schedules {
            if !sched.enabled {
                continue;
            }
            if sched.consecutive_failures >= sched.max_consecutive_failures {
                let _ = dstore.update_schedule_runtime(&program.id, &sched.id, |s| {
                    s.enabled = false;
                    if s.last_error.is_none() {
                        s.last_error = Some(format!(
                            "auto-disabled after {} consecutive failures",
                            s.consecutive_failures
                        ));
                    }
                });
                continue;
            }

            let Some(next_ms) = sched.next_run_ms else {
                if let Ok(computed) = next_cron_run_ms(&sched.cron_expr, now_ms) {
                    let _ = dstore.update_schedule_runtime(&program.id, &sched.id, |s| {
                        s.next_run_ms = Some(computed);
                    });
                }
                continue;
            };
            if now_ms < next_ms {
                continue;
            }

            // Acquire global local scheduled concurrency permit (1 active scheduled pipeline).
            let Ok(permit) = state
                .discovery_scheduler_semaphore
                .clone()
                .try_acquire_owned()
            else {
                // Local scheduled runner slot is currently busy; defer until next tick.
                return triggered;
            };

            let is_program_running = {
                let tasks = state.discovery_tasks.lock().await;
                tasks.values().any(|h| h.program_id == program.id)
            };
            let next_after = next_cron_run_ms(&sched.cron_expr, now_ms).ok();

            if is_program_running {
                match sched.overlap_policy {
                    OverlapPolicy::SkipIfRunning => {
                        let _ = dstore.update_schedule_runtime(&program.id, &sched.id, |s| {
                            s.next_run_ms = next_after;
                        });
                        drop(permit);
                        continue;
                    }
                    OverlapPolicy::QueueNext => {
                        {
                            let mut q = state.queued_discovery_schedules.lock().await;
                            q.insert(program.id.clone(), sched.id.clone());
                        }
                        let _ = dstore.update_schedule_runtime(&program.id, &sched.id, |s| {
                            s.next_run_ms = next_after;
                        });
                        drop(permit);
                        continue;
                    }
                    OverlapPolicy::CancelPrevious => {
                        cancel_program_discovery_tasks(state, &program.id).await;
                    }
                }
            }

            let req = build_start_req_from_schedule(&sched);
            match start_program_discovery_with_permit(
                state.clone(),
                program.id.clone(),
                req,
                Some(permit),
            )
            .await
            {
                Ok(val) if val.get("started").and_then(|v| v.as_bool()) == Some(true) => {
                    let run_id = val
                        .get("run")
                        .and_then(|r| r.get("id"))
                        .and_then(|v| v.as_str())
                        .map(ToOwned::to_owned);
                    let _ = dstore.update_schedule_runtime(&program.id, &sched.id, |s| {
                        s.last_triggered_ms = Some(now_ms);
                        s.next_run_ms = next_after;
                        if let Some(rid) = run_id {
                            s.last_run_id = Some(rid);
                        }
                    });
                    triggered += 1;
                }
                Ok(val) => {
                    let reason = val
                        .get("detail")
                        .or_else(|| val.get("reason"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("scheduled discovery start skipped")
                        .to_string();
                    let _ = dstore.update_schedule_runtime(&program.id, &sched.id, |s| {
                        s.last_triggered_ms = Some(now_ms);
                        s.next_run_ms = next_after;
                        s.consecutive_failures = s.consecutive_failures.saturating_add(1);
                        s.last_error = Some(reason);
                        if s.consecutive_failures >= s.max_consecutive_failures {
                            s.enabled = false;
                        }
                    });
                }
                Err((_, err_json)) => {
                    let msg = err_json
                        .0
                        .get("error")
                        .and_then(|v| v.as_str())
                        .unwrap_or("scheduled discovery start failed")
                        .to_string();
                    let _ = dstore.update_schedule_runtime(&program.id, &sched.id, |s| {
                        s.last_triggered_ms = Some(now_ms);
                        s.next_run_ms = next_after;
                        s.consecutive_failures = s.consecutive_failures.saturating_add(1);
                        s.last_error = Some(msg);
                        if s.consecutive_failures >= s.max_consecutive_failures {
                            s.enabled = false;
                        }
                    });
                }
            }
        }
    }

    triggered
}

/// Called when a discovery run completes to update schedule health/circuit-breaker and drain
/// any pending `OverlapPolicy::QueueNext` schedule for the program.
pub async fn on_discovery_run_finished(
    state: &AppState,
    program_id: &str,
    schedule_id: Option<&str>,
    status: DiscoveryRunStatus,
    error: Option<&str>,
) {
    let dstore = state.discovery_store();
    if let Some(sid) = schedule_id {
        let _ = dstore.update_schedule_runtime(program_id, sid, |s| match status {
            DiscoveryRunStatus::Completed => {
                s.consecutive_failures = 0;
                s.last_error = None;
            }
            DiscoveryRunStatus::Failed => {
                s.consecutive_failures = s.consecutive_failures.saturating_add(1);
                s.last_error = error
                    .map(ToOwned::to_owned)
                    .or_else(|| Some("scheduled discovery run failed".into()));
                if s.consecutive_failures >= s.max_consecutive_failures {
                    s.enabled = false;
                }
            }
            DiscoveryRunStatus::Cancelled
            | DiscoveryRunStatus::Queued
            | DiscoveryRunStatus::Running => {}
        });
    }

    // Drain any queued next schedule for this program.
    let queued_sid = {
        let mut q = state.queued_discovery_schedules.lock().await;
        q.remove(program_id)
    };
    if let Some(sid) = queued_sid
        && let Ok(schedules) = dstore.load_schedules(program_id)
        && let Some(sched) = schedules.into_iter().find(|s| s.id == sid && s.enabled)
        && let Ok(permit) = state
            .discovery_scheduler_semaphore
            .clone()
            .try_acquire_owned()
    {
        let req = build_start_req_from_schedule(&sched);
        let state_next = state.clone();
        let pid_next = program_id.to_string();
        tokio::spawn(async move {
            let _ =
                start_program_discovery_with_permit(state_next, pid_next, req, Some(permit)).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cron_parser_validates_and_computes_next_run() {
        assert!(parse_cron_expr("*/15 * * * *").is_ok());
        assert!(parse_cron_expr("0 3 * * 0").is_ok());
        assert!(parse_cron_expr("0 3 * * 7").is_ok());
        assert!(parse_cron_expr("5,25,45 9-17/2 * 1-6 1-5").is_ok());

        assert!(parse_cron_expr("* * *").is_err());
        assert!(parse_cron_expr("60 * * * *").is_err());
        assert!(parse_cron_expr("*/0 * * * *").is_err());
        assert!(parse_cron_expr("0 25 * * *").is_err());

        let base_ms: u64 = 1_760_000_000_000;
        let next = next_cron_run_ms("*/15 * * * *", base_ms).unwrap();
        assert!(next > base_ms);
        assert!(next - base_ms <= 15 * 60 * 1000 + 60_000);
        let expr = parse_cron_expr("*/15 * * * *").unwrap();
        assert!(expr.matches_unix_secs((next / 1000) as i64));
    }
}
