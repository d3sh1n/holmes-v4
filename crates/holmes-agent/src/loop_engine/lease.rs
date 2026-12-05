//! RAII Swarm Worker intent lease heartbeat and abort cleanup guards (`#101` Slice 2).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use holmes_kernel::{CaseStore, IntentStatus};
use holmes_runtime::RuntimeBroker;

use crate::mcp::McpRegistry;

pub const WORKER_INTENT_LEASE_MS: u64 = 300_000;
pub const WORKER_LEASE_RENEW_INTERVAL_SECS: u64 = 60;

/// RAII background lease-renewal heartbeat running across an entire Worker intent attempt
/// (including Lead yield, LLM streaming, 600s shell/approval waits, `Paused` sleeps, and
/// Mandatory Settlement, `#48.1`). Aborts the renewal task automatically on drop.
pub struct IntentLeaseGuard {
    lease_lost: Arc<AtomicBool>,
    task: tokio::task::JoinHandle<()>,
}

impl IntentLeaseGuard {
    pub fn spawn(store: CaseStore, intent_id: String, worker_id: String, lease_ms: u64) -> Self {
        let lease_lost = Arc::new(AtomicBool::new(false));
        let lost_clone = Arc::clone(&lease_lost);
        let task = tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(WORKER_LEASE_RENEW_INTERVAL_SECS)).await;
                match store.renew_intent_lease(&intent_id, &worker_id, lease_ms) {
                    Ok(_) => {}
                    Err(_) => {
                        let still_ours = match store.read_arc() {
                            Ok(st) => st.intents.get(&intent_id).is_some_and(|ci| {
                                ci.status != IntentStatus::Claimed
                                    || ci.claimed_by.as_deref() == Some(worker_id.as_str())
                            }),
                            // Transient storage error on BOTH renew and read: keep working rather
                            // than falsely abandoning a healthy lease (#68.5).
                            Err(_) => true,
                        };
                        if !still_ours {
                            lost_clone.store(true, Ordering::SeqCst);
                            break;
                        }
                    }
                }
            }
        });
        Self { lease_lost, task }
    }

    pub fn lease_lost_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.lease_lost)
    }

    pub fn is_lease_lost(&self) -> bool {
        self.lease_lost.load(Ordering::SeqCst)
    }
}

impl Drop for IntentLeaseGuard {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// RAII guard releasing a `Claimed` intent back to `Open` and closing actor browser /
/// chrome-hook slots if a Swarm Worker task is aborted mid-flight (`stop_and_wait` timeout, `#68.1`).
pub struct WorkerCleanupOnAbort {
    broker: RuntimeBroker,
    mcp: McpRegistry,
    worker_id: String,
    active_intent_id: Option<String>,
    armed: bool,
}

impl WorkerCleanupOnAbort {
    pub fn new(
        broker: RuntimeBroker,
        mcp: McpRegistry,
        worker_id: String,
        active_intent_id: String,
    ) -> Self {
        Self {
            broker,
            mcp,
            worker_id,
            active_intent_id: Some(active_intent_id),
            armed: true,
        }
    }

    pub fn clear_active_intent(&mut self) {
        self.active_intent_id = None;
    }

    pub fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for WorkerCleanupOnAbort {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if let Some(ref iid) = self.active_intent_id {
            let _ = self
                .broker
                .store()
                .settle_claimed_intent_cas(&self.worker_id, iid, |next| {
                    next.status = IntentStatus::Open;
                    next.claimed_by = None;
                    next.lease_expires_at_ms = None;
                    next.parked_by_guard = false;
                });
        }
        if let Ok(st) = self.broker.store().read_arc()
            && let Ok(rt) = tokio::runtime::Handle::try_current()
        {
            let broker = self.broker.clone();
            let mcp = self.mcp.clone();
            let cid = st.case_id.clone();
            let wid = self.worker_id.clone();
            rt.spawn(async move {
                broker.browser_manager().close_actor_slots(&wid).await;
                mcp.close_actor_chrome_hook_slots(&cid, &wid).await;
            });
        }
    }
}
