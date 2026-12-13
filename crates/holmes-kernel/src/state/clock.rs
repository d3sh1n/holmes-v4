//! Effective active mission clock accounting (`v4.2.2` `P3.3`).
//!
//! Deducts `CasePaused..CaseResumed`, `CaseStopped..CaseReopened`, and cold-boot process downtime
//! (`process_boot_gap_ms`) via merged interval union so operator pauses or daemon restarts never
//! prematurely wall-clock-timeout active worker claims or findings.

use super::CaseState;

/// Cap on suspended intervals retained in memory per Case (`v4.2.2` `P3.3`).
pub const MAX_SUSPENDED_INTERVALS: usize = 256;

#[derive(Clone, Debug, Default)]
pub struct RuntimeActiveClock {
    pub suspended_intervals_ms: Vec<(u64, Option<u64>)>,
    pub last_event_timestamp_ms: u64,
    pub process_boot_gap_ms: Option<(u64, u64)>,
}

impl PartialEq for RuntimeActiveClock {
    fn eq(&self, other: &Self) -> bool {
        self.suspended_intervals_ms == other.suspended_intervals_ms
            && self.last_event_timestamp_ms == other.last_event_timestamp_ms
    }
}

impl Eq for RuntimeActiveClock {}

impl RuntimeActiveClock {
    pub fn record_suspend(&mut self, at_ms: u64) {
        if at_ms == 0 {
            return;
        }
        if self
            .suspended_intervals_ms
            .last()
            .is_some_and(|(_, end)| end.is_none())
        {
            return;
        }
        if self.suspended_intervals_ms.len() >= MAX_SUSPENDED_INTERVALS {
            self.suspended_intervals_ms.remove(0);
        }
        self.suspended_intervals_ms.push((at_ms, None));
    }

    pub fn record_resume(&mut self, at_ms: u64) {
        if let Some((start, end @ None)) = self.suspended_intervals_ms.last_mut() {
            *end = Some(at_ms.max(*start));
        }
    }

    pub fn observe_event_timestamp(&mut self, ts_ms: u64) {
        if ts_ms > self.last_event_timestamp_ms {
            self.last_event_timestamp_ms = ts_ms;
        }
    }

    pub fn record_cold_boot_gap(&mut self, boot_now_ms: u64, is_active: bool) {
        if is_active
            && self.last_event_timestamp_ms > 0
            && boot_now_ms > self.last_event_timestamp_ms
        {
            self.process_boot_gap_ms = Some((self.last_event_timestamp_ms, boot_now_ms));
        }
    }

    pub fn has_intervals(&self) -> bool {
        !self.suspended_intervals_ms.is_empty() || self.process_boot_gap_ms.is_some()
    }

    pub fn active_elapsed_between(&self, start_ms: u64, now_ms: u64) -> u64 {
        self.effective_active_elapsed_ms(start_ms, now_ms)
    }

    pub fn effective_active_elapsed_ms(&self, start_ms: u64, now_ms: u64) -> u64 {
        if start_ms == 0 || now_ms <= start_ms {
            return 0;
        }
        let mut spans: Vec<(u64, u64)> = Vec::with_capacity(self.suspended_intervals_ms.len() + 1);
        for &(raw_s, raw_e) in &self.suspended_intervals_ms {
            let s = raw_s.max(start_ms);
            let e = raw_e.unwrap_or(now_ms).min(now_ms);
            if e > s {
                spans.push((s, e));
            }
        }
        if let Some((gs, ge)) = self.process_boot_gap_ms {
            let s = gs.max(start_ms);
            let e = ge.min(now_ms);
            if e > s {
                spans.push((s, e));
            }
        }
        if spans.is_empty() {
            return now_ms - start_ms;
        }
        spans.sort_unstable_by_key(|&(s, _)| s);
        let mut deducted_ms = 0u64;
        let (mut cur_s, mut cur_e) = spans[0];
        for &(s, e) in &spans[1..] {
            if s <= cur_e {
                cur_e = cur_e.max(e);
            } else {
                deducted_ms = deducted_ms.saturating_add(cur_e - cur_s);
                cur_s = s;
                cur_e = e;
            }
        }
        deducted_ms = deducted_ms.saturating_add(cur_e - cur_s);
        (now_ms - start_ms).saturating_sub(deducted_ms)
    }
}

impl CaseState {
    /// Compute active elapsed milliseconds between `start_ms` and `now_ms`, deducting all
    /// `CasePaused..CaseResumed`, `CaseStopped..CaseReopened`, and cold-boot process gaps (`v4.2.2` `P3.3`).
    pub fn effective_active_elapsed_ms(&self, start_ms: u64, now_ms: u64) -> u64 {
        self.active_clock
            .effective_active_elapsed_ms(start_ms, now_ms)
    }
}
