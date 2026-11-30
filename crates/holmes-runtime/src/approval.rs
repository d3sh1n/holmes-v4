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

    /// Operator resolution entry point: validates CAS + Operator authority on
    /// `CaseStore`, notifies SSE clients, and wakes the paused waiter in place.
    pub fn resolve(
        &self,
        store: &CaseStore,
        events: &broadcast::Sender<RuntimeEvent>,
        expected_revision: u64,
        request_id: &str,
        decision: ApprovalDecision,
        operator_note: Option<String>,
    ) -> Result<Arc<CaseState>> {
        let state = store.resolve_approval(
            expected_revision,
            request_id,
            decision.clone(),
            operator_note,
        )?;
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

    pub fn active_waiters(&self) -> usize {
        self.pending.lock().map(|g| g.len()).unwrap_or(0)
    }
}
