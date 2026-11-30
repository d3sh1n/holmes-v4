//! Live async Risk Gate #1 hub: pauses risky agent/proxy actions in place until
//! the human operator resolves the `ApprovalRequest` via Web UI or CLI.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use holmes_kernel::{ApprovalDecision, ApprovalRequest, CaseState, CaseStore};
use tokio::sync::{broadcast, oneshot};

use crate::{Result, RuntimeError, RuntimeEvent};

#[derive(Clone, Default)]
pub struct ApprovalHub {
    pending: Arc<Mutex<HashMap<String, oneshot::Sender<ApprovalDecision>>>>,
}

impl ApprovalHub {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a pending `ApprovalRequest` on the Case ledger, notify live SSE
    /// subscribers, and suspend until the operator resolves it or `timeout` elapses.
    pub async fn request_and_wait(
        &self,
        store: &CaseStore,
        events: &broadcast::Sender<RuntimeEvent>,
        request: ApprovalRequest,
        timeout: Duration,
    ) -> Result<ApprovalDecision> {
        let req_id = request.id.clone();
        let (tx, rx) = oneshot::channel();
        {
            let mut guard = self
                .pending
                .lock()
                .map_err(|_| RuntimeError::Sandbox("approval hub mutex poisoned".into()))?;
            guard.insert(req_id.clone(), tx);
        }

        let state = match store.request_approval(request.clone()) {
            Ok(s) => s,
            Err(err) => {
                if let Ok(mut guard) = self.pending.lock() {
                    guard.remove(&req_id);
                }
                return Err(err.into());
            }
        };

        let _ = events.send(RuntimeEvent::ApprovalPending {
            case_id: state.case_id.clone(),
            request,
        });
        let _ = events.send(RuntimeEvent::CaseUpdated {
            case_id: state.case_id.clone(),
            revision: state.revision,
        });

        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(decision)) => Ok(decision),
            Ok(Err(_)) => {
                // Cancelled (e.g. mission/case stopped): record fail-closed auto-denial cleanly.
                if let Ok(updated) =
                    store.expire_approval(&req_id, "cancelled while awaiting operator approval")
                {
                    let _ = events.send(RuntimeEvent::CaseUpdated {
                        case_id: updated.case_id.clone(),
                        revision: updated.revision,
                    });
                }
                Err(RuntimeError::ApprovalRejected(
                    "approval channel closed before resolution".into(),
                ))
            }
            Err(_) => {
                if let Ok(mut guard) = self.pending.lock() {
                    guard.remove(&req_id);
                }
                if let Ok(updated) = store.expire_approval(&req_id, "approval request timed out") {
                    let _ = events.send(RuntimeEvent::CaseUpdated {
                        case_id: updated.case_id.clone(),
                        revision: updated.revision,
                    });
                }
                Err(RuntimeError::ApprovalTimedOut(req_id))
            }
        }
    }

    /// Wake and fail-closed cancel all currently waiting approval requests (e.g. on Stop).
    pub fn cancel_all(&self) -> usize {
        if let Ok(mut guard) = self.pending.lock() {
            let count = guard.len();
            guard.clear();
            count
        } else {
            0
        }
    }

    /// Operator resolution entry point: appends resolution at latest Case revision
    /// (idempotent by `request_id` so concurrent Worker executions never cause spurious
    /// `409 Conflict`), notifies SSE clients, and wakes the paused waiter in place.
    /// If the process restarted and no live runtime task is waiting on `request_id`,
    /// expires the orphaned request and reports the stale state explicitly.
    pub fn resolve(
        &self,
        store: &CaseStore,
        events: &broadcast::Sender<RuntimeEvent>,
        _expected_revision: u64,
        request_id: &str,
        decision: ApprovalDecision,
        operator_note: Option<String>,
    ) -> Result<Arc<CaseState>> {
        let has_waiter = self
            .pending
            .lock()
            .ok()
            .is_some_and(|guard| guard.contains_key(request_id));
        if !has_waiter
            && let Ok(snap) = store.read_arc()
            && snap
                .approvals
                .get(request_id)
                .is_some_and(|r| r.status == holmes_kernel::ApprovalStatus::Pending)
        {
            if let Ok(updated) = store.expire_approval(
                request_id,
                "stale pending approval expired (no active runtime waiter after restart)",
            ) {
                let _ = events.send(RuntimeEvent::CaseUpdated {
                    case_id: updated.case_id.clone(),
                    revision: updated.revision,
                });
            }
            return Err(RuntimeError::Denied(format!(
                "approval request '{request_id}' has no active runtime waiter (process restarted or request already cancelled); marked expired"
            )));
        }

        let state = store.resolve_approval_latest(request_id, decision.clone(), operator_note)?;
        let sender = self
            .pending
            .lock()
            .ok()
            .and_then(|mut guard| guard.remove(request_id));
        if let Some(tx) = sender {
            let _ = tx.send(decision.clone());
        }
        let _ = events.send(RuntimeEvent::ApprovalDecided {
            case_id: state.case_id.clone(),
            request_id: request_id.to_string(),
            decision,
        });
        let _ = events.send(RuntimeEvent::CaseUpdated {
            case_id: state.case_id.clone(),
            revision: state.revision,
        });
        Ok(state)
    }

    /// Expire any orphaned `Pending` approvals left in `store` from a prior server process
    /// that has no live waiter in this `ApprovalHub`.
    pub fn expire_stale_pending(&self, store: &CaseStore) -> usize {
        let Ok(snap) = store.read_arc() else {
            return 0;
        };
        let live_ids: std::collections::HashSet<String> = self
            .pending
            .lock()
            .map(|g| g.keys().cloned().collect())
            .unwrap_or_default();
        let stale_ids: Vec<String> = snap
            .approvals
            .values()
            .filter(|r| {
                r.status == holmes_kernel::ApprovalStatus::Pending && !live_ids.contains(&r.id)
            })
            .map(|r| r.id.clone())
            .collect();
        let mut expired = 0usize;
        for id in stale_ids {
            if store
                .expire_approval(&id, "expired on startup (no active runtime waiter)")
                .is_ok()
            {
                expired += 1;
            }
        }
        expired
    }

    pub fn active_waiters(&self) -> usize {
        self.pending.lock().map(|g| g.len()).unwrap_or(0)
    }
}
