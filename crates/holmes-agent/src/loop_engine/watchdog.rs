//! Four-budget monotonic streaming watchdog (`S3.1`: queue-wait `<= 600s`, backoff-sleep
//! `<= 120s`, permit-held active execution wall `<= 300s`, and dual-stage `180s` TTFT -> `75s`
//! inter-chunk idle) plus VIP priority lane guards (`#101` Slice 2).

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::watch;

use crate::provider::{
    ChatRequest, DeltaCallback, LlmProvider, LlmResponse, with_vip_llm_priority,
};
use crate::trace::AbortedStreamStats;

pub const IDLE_CHUNK_TIMEOUT_SECS: u64 = 75;
pub const DEFAULT_PRE_FIRST_DELTA_TTFT_SECS: u64 = 180;
pub const QUEUE_WAIT_TOTAL_CAP_SECS: u64 = 600;
pub const BACKOFF_SLEEP_TOTAL_CAP_SECS: u64 = 120;
pub const CURATOR_MAX_WALL_SECS: u64 = 300;
pub const CURATOR_FAST_FALLBACK_MAX_WALL_SECS: u64 = 150;
pub const STRATEGIST_MAX_WALL_SECS: u64 = 300;
pub const WORKER_MAX_WALL_SECS: u64 = 300;
pub const LEAD_MAX_WALL_SECS: u64 = 300;
pub const LEAD_SETTLEMENT_MAX_WALL_SECS: u64 = 60;
pub const BLIND_JUDGE_MAX_WALL_SECS: u64 = 90;
pub const LLM_QUEUE_WAIT_TIMEOUT_MARKER: &str = "[HOLMES_LLM_QUEUE_WAIT_TIMEOUT]";

pub fn is_llm_queue_wait_timeout_error(err: &str) -> bool {
    err.contains(LLM_QUEUE_WAIT_TIMEOUT_MARKER)
}

#[cfg(test)]
static TEST_STREAM_IDLE_TIMEOUT_MS: AtomicU64 = AtomicU64::new(0);
#[cfg(test)]
static TEST_STREAM_MAX_WALL_MS: AtomicU64 = AtomicU64::new(0);

#[cfg(test)]
tokio::task_local! {
    static TASK_STREAM_WATCHDOG_OVERRIDE_MS: (u64, u64);
}

#[cfg(test)]
pub(crate) fn set_test_stream_watchdog_overrides_ms(idle_ms: u64, max_wall_ms: u64) {
    TEST_STREAM_IDLE_TIMEOUT_MS.store(idle_ms, Ordering::SeqCst);
    TEST_STREAM_MAX_WALL_MS.store(max_wall_ms, Ordering::SeqCst);
}

#[cfg(test)]
pub(crate) async fn with_test_stream_watchdog_overrides_ms<F: std::future::Future>(
    idle_ms: u64,
    max_wall_ms: u64,
    fut: F,
) -> F::Output {
    TASK_STREAM_WATCHDOG_OVERRIDE_MS
        .scope((idle_ms, max_wall_ms), fut)
        .await
}

#[cfg(test)]
pub(crate) fn current_test_stream_watchdog_overrides_ms() -> Option<(u64, u64)> {
    TASK_STREAM_WATCHDOG_OVERRIDE_MS.try_with(|v| *v).ok()
}

pub fn effective_stream_idle_timeout() -> Duration {
    #[cfg(test)]
    {
        if let Ok((idle_ms, _)) = TASK_STREAM_WATCHDOG_OVERRIDE_MS.try_with(|v| *v)
            && idle_ms > 0
        {
            return Duration::from_millis(idle_ms);
        }
        let v = TEST_STREAM_IDLE_TIMEOUT_MS.load(Ordering::SeqCst);
        if v > 0 {
            return Duration::from_millis(v);
        }
    }
    Duration::from_secs(IDLE_CHUNK_TIMEOUT_SECS)
}

pub fn effective_max_wall(default_secs: u64) -> Duration {
    #[cfg(test)]
    {
        if let Ok((_, max_wall_ms)) = TASK_STREAM_WATCHDOG_OVERRIDE_MS.try_with(|v| *v)
            && max_wall_ms > 0
        {
            return Duration::from_millis(max_wall_ms);
        }
        let v = TEST_STREAM_MAX_WALL_MS.load(Ordering::SeqCst);
        if v > 0 {
            return Duration::from_millis(v);
        }
    }
    Duration::from_secs(default_secs)
}

pub fn effective_curator_max_wall() -> Duration {
    effective_max_wall(CURATOR_MAX_WALL_SECS)
}

pub fn effective_strategist_max_wall() -> Duration {
    effective_max_wall(STRATEGIST_MAX_WALL_SECS)
}

pub fn effective_worker_max_wall() -> Duration {
    effective_max_wall(WORKER_MAX_WALL_SECS)
}

pub fn effective_lead_max_wall() -> Duration {
    effective_max_wall(LEAD_MAX_WALL_SECS)
}

/// RAII counter guard decrementing an actor's in-flight atomic counter on drop.
pub struct InFlightGuard(Arc<AtomicUsize>);

impl InFlightGuard {
    /// Increment `counter` immediately and decrement on drop.
    pub fn acquire(counter: &Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::SeqCst);
        Self(Arc::clone(counter))
    }

    /// Adopt an already-incremented `counter` (e.g. `MissionHandle::send_chat` pre-increment)
    /// and decrement on drop.
    pub fn from_acquired(counter: Arc<AtomicUsize>) -> Self {
        Self(counter)
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        let _ = self
            .0
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |v| {
                Some(v.saturating_sub(1))
            });
    }
}

/// Process-wide active foreground VIP LLM call counter (`Lead` + `Curator`) so background
/// Swarm Workers and Strategist courteously pause before initiating new LLM requests while
/// foreground interactive / curation work is running.
pub static GLOBAL_VIP_INFLIGHT: AtomicUsize = AtomicUsize::new(0);

pub struct VipInflightGuard;

impl VipInflightGuard {
    pub fn new() -> Self {
        GLOBAL_VIP_INFLIGHT.fetch_add(1, Ordering::SeqCst);
        Self
    }
}

impl Default for VipInflightGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for VipInflightGuard {
    fn drop(&mut self) {
        let _ = GLOBAL_VIP_INFLIGHT.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |v| {
            Some(v.saturating_sub(1))
        });
    }
}

/// Courteous VIP priority lane: when the human Operator has an active chat/steering turn
/// or `Curator` batch in flight (`lead_inflight > 0 || GLOBAL_VIP_INFLIGHT > 0`), background
/// Swarm Workers and Strategist pause briefly before starting new LLM calls so foreground
/// work never contends for rate-limited Coding Plan slots.
pub async fn yield_to_active_lead(
    lead_inflight: &AtomicUsize,
    cancel_rx: &mut watch::Receiver<bool>,
) {
    let deadline = Instant::now() + Duration::from_secs(90);
    while (lead_inflight.load(Ordering::Relaxed) > 0
        || GLOBAL_VIP_INFLIGHT.load(Ordering::Relaxed) > 0)
        && Instant::now() < deadline
    {
        if *cancel_rx.borrow() {
            break;
        }
        tokio::select! {
            _ = cancel_rx.changed() => { if *cancel_rx.borrow() { break; } }
            _ = tokio::time::sleep(Duration::from_millis(250)) => {}
        }
    }
}

fn has_test_stream_watchdog_override() -> bool {
    #[cfg(test)]
    {
        if let Ok((idle_ms, wall_ms)) = TASK_STREAM_WATCHDOG_OVERRIDE_MS.try_with(|v| *v)
            && (idle_ms > 0 || wall_ms > 0)
        {
            return true;
        }
        if TEST_STREAM_IDLE_TIMEOUT_MS.load(Ordering::SeqCst) > 0
            || TEST_STREAM_MAX_WALL_MS.load(Ordering::SeqCst) > 0
        {
            return true;
        }
    }
    false
}

pub fn configured_ttft_timeout_secs() -> u64 {
    std::env::var("HOLMES_LLM_TTFT_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map(|v| v.clamp(15, 600))
        .unwrap_or(DEFAULT_PRE_FIRST_DELTA_TTFT_SECS)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WatchdogPhase {
    QueueWait,
    InPermit,
    BackoffSleep,
}

struct WatchdogInner {
    phase: WatchdogPhase,
    phase_entered_at: Instant,
    queue_wait_accum: Duration,
    backoff_sleep_accum: Duration,
    exec_in_permit_accum: Duration,
    saw_delta_in_attempt: bool,
    last_activity_in_permit_at: Instant,
}

impl WatchdogInner {
    fn new(now: Instant) -> Self {
        Self {
            // Starts in `InPermit` so mock test `LlmProvider`s that bypass provider semaphores are
            // timed immediately; real providers switch to `QueueWait` before `semaphore.acquire()`.
            phase: WatchdogPhase::InPermit,
            phase_entered_at: now,
            queue_wait_accum: Duration::ZERO,
            backoff_sleep_accum: Duration::ZERO,
            exec_in_permit_accum: Duration::ZERO,
            saw_delta_in_attempt: false,
            last_activity_in_permit_at: now,
        }
    }

    fn advance_to(&mut self, now: Instant) {
        let delta = now.saturating_duration_since(self.phase_entered_at);
        match self.phase {
            WatchdogPhase::QueueWait => {
                self.queue_wait_accum = self.queue_wait_accum.saturating_add(delta);
            }
            WatchdogPhase::InPermit => {
                self.exec_in_permit_accum = self.exec_in_permit_accum.saturating_add(delta);
            }
            WatchdogPhase::BackoffSleep => {
                self.backoff_sleep_accum = self.backoff_sleep_accum.saturating_add(delta);
            }
        }
        self.phase_entered_at = now;
    }

    fn set_phase(&mut self, next: WatchdogPhase, now: Instant) {
        self.advance_to(now);
        self.phase = next;
        if next == WatchdogPhase::InPermit {
            self.saw_delta_in_attempt = false;
            self.last_activity_in_permit_at = now;
        }
    }

    fn record_delta(&mut self, now: Instant) {
        if self.phase != WatchdogPhase::InPermit {
            self.advance_to(now);
            self.phase = WatchdogPhase::InPermit;
        }
        self.saw_delta_in_attempt = true;
        self.last_activity_in_permit_at = now;
    }
}

pub struct StreamWatchdogControl {
    inner: Mutex<WatchdogInner>,
    headless_stream: bool,
    aborted_retries: AtomicU64,
    est_aborted_input_tokens: AtomicU64,
    est_aborted_output_tokens: AtomicU64,
}

impl StreamWatchdogControl {
    fn new(headless_stream: bool) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(WatchdogInner::new(Instant::now())),
            headless_stream,
            aborted_retries: AtomicU64::new(0),
            est_aborted_input_tokens: AtomicU64::new(0),
            est_aborted_output_tokens: AtomicU64::new(0),
        })
    }

    fn snapshot_aborted(&self) -> AbortedStreamStats {
        AbortedStreamStats {
            retries: self.aborted_retries.load(Ordering::SeqCst),
            est_input_tokens: self.est_aborted_input_tokens.load(Ordering::SeqCst),
            est_output_tokens: self.est_aborted_output_tokens.load(Ordering::SeqCst),
        }
    }
}

tokio::task_local! {
    static ACTIVE_STREAM_WATCHDOG: Arc<StreamWatchdogControl>;
}

/// Notify the active task-local watchdog that this call is waiting for a local provider permit.
pub fn notify_llm_queue_wait_entered() {
    let _ = ACTIVE_STREAM_WATCHDOG.try_with(|ctrl| {
        if let Ok(mut g) = ctrl.inner.lock() {
            g.set_phase(WatchdogPhase::QueueWait, Instant::now());
        }
    });
}

/// Notify the active task-local watchdog that a provider permit was acquired for an HTTP attempt.
pub fn notify_llm_permit_acquired() {
    let _ = ACTIVE_STREAM_WATCHDOG.try_with(|ctrl| {
        if let Ok(mut g) = ctrl.inner.lock() {
            g.set_phase(WatchdogPhase::InPermit, Instant::now());
        }
    });
}

/// Notify the active task-local watchdog that the permit was released before retry backoff sleep.
pub fn notify_llm_backoff_entered() {
    let _ = ACTIVE_STREAM_WATCHDOG.try_with(|ctrl| {
        if let Ok(mut g) = ctrl.inner.lock() {
            g.set_phase(WatchdogPhase::BackoffSleep, Instant::now());
        }
    });
}

/// True when executing inside a headless background `TurnRunner` / `SingleShot` stream
/// (`user_delta_cb.is_none()`), permitting narrow-whitelist mid-stream disconnect retries (`S3.2`).
pub fn is_headless_retryable_stream() -> bool {
    ACTIVE_STREAM_WATCHDOG
        .try_with(|ctrl| ctrl.headless_stream)
        .unwrap_or(false)
}

/// Record conservative token estimates (`S3.3`) for an `emitted == true` mid-stream disconnect retry.
pub fn notify_aborted_stream_retry(est_input_tokens: u64, est_output_tokens: u64) {
    let _ = ACTIVE_STREAM_WATCHDOG.try_with(|ctrl| {
        ctrl.aborted_retries.fetch_add(1, Ordering::SeqCst);
        ctrl.est_aborted_input_tokens
            .fetch_add(est_input_tokens, Ordering::SeqCst);
        ctrl.est_aborted_output_tokens
            .fetch_add(est_output_tokens, Ordering::SeqCst);
    });
}

#[cfg(test)]
tokio::task_local! {
    static TEST_WATCHDOG_QUEUE_AND_BACKOFF_CAPS_MS: (u64, u64);
}

#[cfg(test)]
pub(crate) async fn with_test_watchdog_queue_and_backoff_caps_ms<F: std::future::Future>(
    queue_ms: u64,
    backoff_ms: u64,
    fut: F,
) -> F::Output {
    TEST_WATCHDOG_QUEUE_AND_BACKOFF_CAPS_MS
        .scope((queue_ms, backoff_ms), fut)
        .await
}

fn effective_queue_wait_cap() -> Duration {
    #[cfg(test)]
    if let Ok((q_ms, _)) = TEST_WATCHDOG_QUEUE_AND_BACKOFF_CAPS_MS.try_with(|v| *v)
        && q_ms > 0
    {
        return Duration::from_millis(q_ms);
    }
    Duration::from_secs(QUEUE_WAIT_TOTAL_CAP_SECS)
}

fn effective_backoff_sleep_cap() -> Duration {
    #[cfg(test)]
    if let Ok((_, b_ms)) = TEST_WATCHDOG_QUEUE_AND_BACKOFF_CAPS_MS.try_with(|v| *v)
        && b_ms > 0
    {
        return Duration::from_millis(b_ms);
    }
    Duration::from_secs(BACKOFF_SLEEP_TOTAL_CAP_SECS)
}

/// Execute `complete_streaming` guarded by the four-budget monotonic watchdog (`S3.1`) and return
/// both the response/error and any aborted mid-stream retry token estimates (`S3.3`).
pub async fn complete_streaming_with_idle_watchdog_tracked(
    provider: &dyn LlmProvider,
    req: ChatRequest,
    idle_timeout: Duration,
    max_wall: Duration,
    vip_priority: bool,
    user_delta_cb: Option<DeltaCallback>,
) -> (std::result::Result<LlmResponse, String>, AbortedStreamStats) {
    let ctrl = StreamWatchdogControl::new(user_delta_cb.is_none());
    let ctrl_for_delta = Arc::clone(&ctrl);
    let delta_cb: DeltaCallback = Arc::new(move |chunk: &str| {
        if let Ok(mut g) = ctrl_for_delta.inner.lock() {
            g.record_delta(Instant::now());
        }
        if let Some(ref ucb) = user_delta_cb {
            ucb(chunk);
        }
    });

    let test_override_active = has_test_stream_watchdog_override()
        || idle_timeout < Duration::from_secs(IDLE_CHUNK_TIMEOUT_SECS);
    let raw_ttft = if test_override_active {
        idle_timeout
    } else {
        Duration::from_secs(configured_ttft_timeout_secs()).max(idle_timeout)
    };
    let exec_wall_cap = if !test_override_active && max_wall >= Duration::from_secs(240) {
        max_wall.max(raw_ttft.saturating_add(Duration::from_secs(120)))
    } else {
        max_wall
    };
    let pre_first_delta_timeout = raw_ttft.min(exec_wall_cap);
    let inter_chunk_idle_timeout = idle_timeout.max(Duration::from_millis(20));
    let queue_wait_cap = effective_queue_wait_cap();
    let backoff_cap = effective_backoff_sleep_cap();

    let ctrl_for_scope = Arc::clone(&ctrl);
    let stream_fut = ACTIVE_STREAM_WATCHDOG.scope(ctrl_for_scope, async {
        if vip_priority {
            with_vip_llm_priority(provider.complete_streaming(req, Some(delta_cb))).await
        } else {
            provider.complete_streaming(req, Some(delta_cb)).await
        }
    });

    let ctrl_for_poll = Arc::clone(&ctrl);
    let poll_interval = inter_chunk_idle_timeout
        .min(queue_wait_cap)
        .min(backoff_cap)
        .min(exec_wall_cap)
        .div_f32(4.0)
        .clamp(Duration::from_millis(5), Duration::from_millis(100));

    let watchdog_fut = async move {
        loop {
            tokio::time::sleep(poll_interval).await;
            let now = Instant::now();
            let (q_elapsed, b_elapsed, e_elapsed, in_permit_idle) = {
                let Ok(g) = ctrl_for_poll.inner.lock() else {
                    continue;
                };
                let cur_delta = now.saturating_duration_since(g.phase_entered_at);
                let q = g.queue_wait_accum
                    + if g.phase == WatchdogPhase::QueueWait {
                        cur_delta
                    } else {
                        Duration::ZERO
                    };
                let b = g.backoff_sleep_accum
                    + if g.phase == WatchdogPhase::BackoffSleep {
                        cur_delta
                    } else {
                        Duration::ZERO
                    };
                let e = g.exec_in_permit_accum
                    + if g.phase == WatchdogPhase::InPermit {
                        cur_delta
                    } else {
                        Duration::ZERO
                    };
                let idle = (g.phase == WatchdogPhase::InPermit).then(|| {
                    let cap = if g.saw_delta_in_attempt {
                        inter_chunk_idle_timeout
                    } else {
                        pre_first_delta_timeout
                    };
                    (
                        now.saturating_duration_since(g.last_activity_in_permit_at),
                        cap,
                    )
                });
                (q, b, e, idle)
            };

            if q_elapsed >= queue_wait_cap {
                return format!(
                    "{LLM_QUEUE_WAIT_TIMEOUT_MARKER} LLM streaming call exceeded cumulative queue-wait ceiling ({:.1}s)",
                    queue_wait_cap.as_secs_f64()
                );
            }
            if b_elapsed >= backoff_cap {
                return format!(
                    "LLM streaming call exceeded cumulative retry backoff ceiling ({:.1}s)",
                    backoff_cap.as_secs_f64()
                );
            }
            if e_elapsed >= exec_wall_cap {
                return format!(
                    "LLM streaming call exceeded outer wall ceiling ({:.1}s)",
                    exec_wall_cap.as_secs_f64()
                );
            }
            if let Some((idle_dur, idle_cap)) = in_permit_idle
                && idle_dur >= idle_cap
            {
                return format!(
                    "LLM streaming call idle-timed out after {:.1}s without chunks",
                    idle_cap.as_secs_f64()
                );
            }
        }
    };

    let res = tokio::select! {
        biased;
        res = stream_fut => res.map_err(|e| e.to_string()),
        err_msg = watchdog_fut => Err(err_msg),
    };
    let aborted = ctrl.snapshot_aborted();
    (res, aborted)
}

pub async fn complete_streaming_with_idle_watchdog(
    provider: &dyn LlmProvider,
    req: ChatRequest,
    idle_timeout: Duration,
    max_wall: Duration,
    vip_priority: bool,
    user_delta_cb: Option<DeltaCallback>,
) -> std::result::Result<LlmResponse, String> {
    complete_streaming_with_idle_watchdog_tracked(
        provider,
        req,
        idle_timeout,
        max_wall,
        vip_priority,
        user_delta_cb,
    )
    .await
    .0
}
