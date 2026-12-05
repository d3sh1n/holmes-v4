//! Unified streaming idle-chunk watchdog and VIP priority lane guards (`#101` Slice 2).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use tokio::sync::watch;

use crate::provider::{
    ChatRequest, DeltaCallback, LlmProvider, LlmResponse, with_vip_llm_priority,
};

pub const IDLE_CHUNK_TIMEOUT_SECS: u64 = 75;
pub const CURATOR_MAX_WALL_SECS: u64 = 240;
pub const CURATOR_FAST_FALLBACK_MAX_WALL_SECS: u64 = 150;
pub const STRATEGIST_MAX_WALL_SECS: u64 = 240;
pub const WORKER_MAX_WALL_SECS: u64 = 240;
pub const LEAD_MAX_WALL_SECS: u64 = 240;
pub const LEAD_SETTLEMENT_MAX_WALL_SECS: u64 = 60;
pub const BLIND_JUDGE_MAX_WALL_SECS: u64 = 90;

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

/// Execute `complete_streaming` guarded by an **idle-chunk watchdog** (`deadline_ms` renewed on
/// every incoming text/reasoning/tool-call `StreamDelta`) bounded by an outer `max_wall` ceiling
/// (`#100` Item 4, `#101` Slice 2).
///
/// When `user_delta_cb` is `Some`, each chunk both renews `deadline_ms` AND forwards to
/// `user_delta_cb` (e.g. `Lead` emitting `RuntimeEvent::ChatDelta`).
pub async fn complete_streaming_with_idle_watchdog(
    provider: &dyn LlmProvider,
    req: ChatRequest,
    idle_timeout: Duration,
    max_wall: Duration,
    vip_priority: bool,
    user_delta_cb: Option<DeltaCallback>,
) -> std::result::Result<LlmResponse, String> {
    let epoch = Instant::now();
    let idle_ms = idle_timeout.as_millis().max(20) as u64;
    let deadline_ms = Arc::new(AtomicU64::new(idle_ms));
    let dl_cb = Arc::clone(&deadline_ms);
    let delta_cb: DeltaCallback = Arc::new(move |chunk: &str| {
        let now_rel = epoch.elapsed().as_millis() as u64;
        dl_cb.store(now_rel.saturating_add(idle_ms), Ordering::SeqCst);
        if let Some(ref ucb) = user_delta_cb {
            ucb(chunk);
        }
    });

    let stream_fut = async {
        if vip_priority {
            with_vip_llm_priority(provider.complete_streaming(req, Some(delta_cb))).await
        } else {
            provider.complete_streaming(req, Some(delta_cb)).await
        }
    };

    let idle_fut = async {
        loop {
            let dl = deadline_ms.load(Ordering::SeqCst);
            let now_rel = epoch.elapsed().as_millis() as u64;
            if now_rel >= dl {
                break;
            }
            let sleep_ms = (dl - now_rel).clamp(5, 200);
            tokio::time::sleep(Duration::from_millis(sleep_ms)).await;
        }
    };

    tokio::select! {
        biased;
        res = stream_fut => res.map_err(|e| e.to_string()),
        _ = tokio::time::sleep(max_wall) => Err(format!(
            "LLM streaming call exceeded outer wall ceiling ({:.1}s)",
            max_wall.as_secs_f64()
        )),
        _ = idle_fut => Err(format!(
            "LLM streaming call idle-timed out after {:.1}s without chunks",
            idle_timeout.as_secs_f64()
        )),
    }
}
