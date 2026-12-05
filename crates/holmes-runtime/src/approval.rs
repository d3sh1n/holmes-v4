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

        // Race-free check: if the operator concurrently enabled `ignore_risk_approvals` or granted
        // a matching `ApprovedPattern` right as this request was appended, resolve it immediately
        // instead of parking (#ignore-risk / #100 Item 1).
        let eff_key = request.effective_pattern_key();
        let auto_by_pattern = !eff_key.is_empty()
            && state.policy.matches_approved_pattern(eff_key)
            && state.evaluate_risk(request.action_class, Some(eff_key))
                == holmes_kernel::RiskTier::Auto;
        if state.policy.ignore_risk_approvals || auto_by_pattern {
            if let Ok(mut guard) = self.pending.lock() {
                guard.remove(&req_id);
            }
            let note = if state.policy.ignore_risk_approvals {
                "Auto-approved: Ignore Risk mode is active"
            } else {
                "Auto-approved: matching pattern already approved"
            };
            if let Ok(resolved) = store.resolve_approval_latest(
                &req_id,
                ApprovalDecision::ApprovedOnce,
                Some(note.into()),
            ) {
                let _ = events.send(RuntimeEvent::ApprovalDecided {
                    case_id: resolved.case_id.clone(),
                    request_id: req_id,
                    decision: ApprovalDecision::ApprovedOnce,
                });
                let _ = events.send(RuntimeEvent::CaseUpdated {
                    case_id: resolved.case_id.clone(),
                    revision: resolved.revision,
                });
            }
            return Ok(ApprovalDecision::ApprovedOnce);
        }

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

        let mut state =
            store.resolve_approval_latest(request_id, decision.clone(), operator_note)?;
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
            decision: decision.clone(),
        });
        let _ = events.send(RuntimeEvent::CaseUpdated {
            case_id: state.case_id.clone(),
            revision: state.revision,
        });

        // #100 Item 1 Live Sibling Auto-Drain: when the Operator approves with `ApprovedPattern`,
        // immediately drain & wake all other currently pending `ApprovalRequest`s whose `pattern_key`
        // matches `wildcard_matches(&pattern, req.effective_pattern_key())` in 0ms!
        if let ApprovalDecision::ApprovedPattern { ref pattern } = decision {
            let matching_sibling_ids: Vec<String> = state
                .approvals
                .values()
                .filter(|r| {
                    r.id != request_id
                        && r.status == holmes_kernel::ApprovalStatus::Pending
                        && holmes_kernel::wildcard_matches(pattern, r.effective_pattern_key())
                })
                .map(|r| r.id.clone())
                .collect();
            for other_id in matching_sibling_ids {
                let has_other_waiter = self
                    .pending
                    .lock()
                    .ok()
                    .is_some_and(|guard| guard.contains_key(&other_id));
                if has_other_waiter {
                    if let Ok(next_state) = store.resolve_approval_latest(
                        &other_id,
                        ApprovalDecision::ApprovedOnce,
                        Some(format!("Auto-approved by matching pattern `{pattern}`")),
                    ) {
                        let other_tx = self
                            .pending
                            .lock()
                            .ok()
                            .and_then(|mut guard| guard.remove(&other_id));
                        if let Some(tx) = other_tx {
                            let _ = tx.send(ApprovalDecision::ApprovedOnce);
                        }
                        let _ = events.send(RuntimeEvent::ApprovalDecided {
                            case_id: next_state.case_id.clone(),
                            request_id: other_id,
                            decision: ApprovalDecision::ApprovedOnce,
                        });
                        let _ = events.send(RuntimeEvent::CaseUpdated {
                            case_id: next_state.case_id.clone(),
                            revision: next_state.revision,
                        });
                        state = next_state;
                    }
                } else if let Ok(expired_state) = store.expire_approval(
                    &other_id,
                    "stale pending approval expired (no active runtime waiter)",
                ) {
                    let _ = events.send(RuntimeEvent::CaseUpdated {
                        case_id: expired_state.case_id.clone(),
                        revision: expired_state.revision,
                    });
                    state = expired_state;
                }
            }
        }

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

    /// Auto-approve all currently pending `ApprovalRequest`s on this Case (invoked when the
    /// operator enables `ignore_risk_approvals` mid-run), waking every live waiter in place
    /// with `ApprovalDecision::ApprovedOnce` and expiring any orphaned stale entries.
    pub fn approve_all_pending(
        &self,
        store: &CaseStore,
        events: &broadcast::Sender<RuntimeEvent>,
        note: &str,
    ) -> usize {
        let Ok(snap) = store.read_arc() else {
            return 0;
        };
        let pending_ids: Vec<String> = snap
            .approvals
            .values()
            .filter(|r| r.status == holmes_kernel::ApprovalStatus::Pending)
            .map(|r| r.id.clone())
            .collect();
        let mut approved_count = 0usize;
        for req_id in pending_ids {
            let has_waiter = self
                .pending
                .lock()
                .ok()
                .is_some_and(|guard| guard.contains_key(&req_id));
            if has_waiter {
                if let Ok(state) = store.resolve_approval_latest(
                    &req_id,
                    ApprovalDecision::ApprovedOnce,
                    Some(note.to_string()),
                ) {
                    let sender = self
                        .pending
                        .lock()
                        .ok()
                        .and_then(|mut guard| guard.remove(&req_id));
                    if let Some(tx) = sender {
                        let _ = tx.send(ApprovalDecision::ApprovedOnce);
                    }
                    let _ = events.send(RuntimeEvent::ApprovalDecided {
                        case_id: state.case_id.clone(),
                        request_id: req_id,
                        decision: ApprovalDecision::ApprovedOnce,
                    });
                    let _ = events.send(RuntimeEvent::CaseUpdated {
                        case_id: state.case_id.clone(),
                        revision: state.revision,
                    });
                    approved_count += 1;
                }
            } else if let Ok(updated) = store.expire_approval(
                &req_id,
                "stale pending approval expired (no active runtime waiter)",
            ) {
                let _ = events.send(RuntimeEvent::CaseUpdated {
                    case_id: updated.case_id.clone(),
                    revision: updated.revision,
                });
            }
        }
        approved_count
    }
}
