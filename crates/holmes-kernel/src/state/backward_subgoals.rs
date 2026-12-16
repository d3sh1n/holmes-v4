//! Read-Only Backward Missing-Subgoal Projector & Bounded `k <= 2` Discounted Reachability (`v4.6.2` `CS1`).
//!
//! Hard Safety & Replay Invariants:
//! 1. **Authoritative Satisfaction**: `CaseState::is_prerequisite_set_satisfied_at` is the sole
//!    criterion for capability satisfaction (`verified == true`, `!invalidated`, `target_scope`,
//!    `required_attributes`, `credential_epoch`, and `expires_at_ms > now_ms`).
//!    `Intent.expected_yields` is NEVER treated as `Satisfied`.
//! 2. **Cycle-Safe Bounded Discount (`0..=30`)**: `compute_backward_subgoal_discount_delta`
//!    deduplicates reachable blocked sinks by `sink_id` (`UniqueBlockedSinks`, shortest hop
//!    `d in {1, 2}`, `gamma = 0.75`), clamping the total bonus to `0..=30` so it never crosses
//!    `Band 0..2` or `BoundaryPolicy` gates.

use std::collections::{BTreeMap, BTreeSet};

use crate::capability::{
    CapabilityFamily, CapabilityPredicate, CapabilityYieldSpec, PrerequisiteSet, TargetScope,
    compute_capability_context_fingerprint, normalize_origin_str,
};
use crate::cognition::{GapStatus, GoalStatus, Intent, IntentStatus, TacticalPhase};
use crate::state::CaseState;

/// Read-only missing subgoal projected for `Strategist` planning (`[BACKWARD SEARCH MISSING SUBGOALS]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackwardMissingSubgoal {
    pub sink_id: String,
    pub sink_label: String,
    pub missing_predicate: CapabilityPredicate,
    pub context_fingerprint: String,
    pub blocking_weight: i64,
    pub candidate_evidence_leads: Vec<String>,
    pub formatted_hint: String,
}

#[derive(Clone, Debug)]
struct BlockedHighValueSink {
    sink_id: String,
    sink_label: String,
    target: Option<String>,
    base_value: i64,
    unsat_predicates: Vec<CapabilityPredicate>,
    unsat_gap_ids: BTreeSet<String>,
    depends_on_intents: BTreeSet<String>,
}

fn infer_family_from_legacy_capability_str(raw: &str) -> CapabilityFamily {
    let lc = raw.trim().to_ascii_lowercase();
    if lc.contains("admin") {
        CapabilityFamily::AdminPrivilege
    } else if lc.contains("sign") || lc.contains("hmac") {
        CapabilityFamily::RequestSigner
    } else if lc.contains("cipher") || lc.contains("key") || lc.contains("crypto") {
        CapabilityFamily::CipherInfoLeak
    } else if lc.contains("ssrf") {
        CapabilityFamily::SsrfPivot
    } else if lc.contains("file") || lc.contains("traversal") {
        CapabilityFamily::ArbitraryFileRead
    } else if lc.contains("sql") {
        CapabilityFamily::SqlInjection
    } else if lc.contains("rce") || lc.contains("cmd") || lc.contains("exec") {
        CapabilityFamily::CodeExecution
    } else if lc.contains("bypass") || lc.contains("xff") || lc.contains("filter") {
        CapabilityFamily::ClientIdentityOrFilterBypass
    } else if lc.contains("auth")
        || lc.contains("session")
        || lc.contains("login")
        || lc.contains("jwt")
    {
        CapabilityFamily::AuthSession
    } else {
        CapabilityFamily::Custom(lc)
    }
}

pub(crate) fn infer_candidate_yields_for_intent(intent: &Intent) -> Vec<CapabilityYieldSpec> {
    if !intent.expected_yields.is_empty() {
        return intent.expected_yields.clone();
    }
    let mut out = Vec::new();
    let scope_opt = intent
        .target
        .as_deref()
        .filter(|t| !t.trim().is_empty() && t.trim() != "*")
        .map(|t| TargetScope::ExactOrigin {
            origin: normalize_origin_str(t),
            path_prefix: None,
        });
    if let Some(ra) = intent
        .risk_area
        .as_deref()
        .and_then(crate::model::normalize_risk_area)
    {
        let fam_opt = match ra {
            "authn_session" => Some(CapabilityFamily::AuthSession),
            "crypto_protocol" => Some(CapabilityFamily::RequestSigner),
            "info_leak" => Some(CapabilityFamily::CipherInfoLeak),
            "ssrf" => Some(CapabilityFamily::SsrfPivot),
            "sqli" => Some(CapabilityFamily::SqlInjection),
            "cmdi" => Some(CapabilityFamily::CodeExecution),
            "path_traversal" => Some(CapabilityFamily::ArbitraryFileRead),
            _ => None,
        };
        if let Some(family) = fam_opt {
            out.push(CapabilityYieldSpec {
                family,
                target_scope: scope_opt,
                attributes: BTreeMap::new(),
            });
        }
    }
    out
}

fn yield_spec_could_produce_predicate(
    y: &CapabilityYieldSpec,
    pred: &CapabilityPredicate,
    sink_target: Option<&str>,
) -> bool {
    if y.family != pred.family {
        return false;
    }
    for (rk, rv) in &pred.required_attributes {
        if let Some(yv) = y.attributes.get(rk)
            && yv != rv
        {
            return false;
        }
    }
    let want_orig = match &pred.target_scope {
        Some(TargetScope::ExactOrigin { origin, .. }) => Some(normalize_origin_str(origin)),
        Some(TargetScope::LegacyTargetString { raw_target }) => {
            Some(normalize_origin_str(raw_target))
        }
        _ => sink_target.map(normalize_origin_str),
    };
    let yield_orig = match &y.target_scope {
        Some(TargetScope::ExactOrigin { origin, .. }) => Some(normalize_origin_str(origin)),
        Some(TargetScope::LegacyTargetString { raw_target }) => {
            Some(normalize_origin_str(raw_target))
        }
        _ => None,
    };
    if let (Some(wo), Some(yo)) = (want_orig, yield_orig)
        && !wo.is_empty()
        && !yo.is_empty()
        && wo != yo
    {
        return false;
    }
    true
}

/// Natural 2-hop upstream prerequisite lead (`A -> B -> C`): e.g. `CipherInfoLeak` / `ArbitraryFileRead`
/// is an upstream candidate lead when a sink requires `RequestSigner`.
fn upstream_prerequisite_family_for(fam: &CapabilityFamily) -> Option<CapabilityFamily> {
    match fam {
        CapabilityFamily::RequestSigner => Some(CapabilityFamily::CipherInfoLeak),
        CapabilityFamily::AdminPrivilege => Some(CapabilityFamily::AuthSession),
        _ => None,
    }
}

impl CaseState {
    fn collect_blocked_high_value_sinks(&self, now_ms: u64) -> Vec<BlockedHighValueSink> {
        let mut sinks = Vec::new();

        // 1. Intents (`Parked | Open`) blocked on unsatisfied `prerequisites`, `required_capabilities`, or `depends_on_intent_ids`.
        for intent in self.intents.values() {
            if !matches!(intent.status, IntentStatus::Parked | IntentStatus::Open)
                || self.is_intent_out_of_focus(intent)
                || self.effective_tactical_phase(intent, now_ms)
                    == TacticalPhase::Phase3PerimeterHygiene
            {
                continue;
            }
            let mut unsat_preds = Vec::new();
            let consolidated = self.consolidated_host_set();
            for pred in &intent.prerequisites.all_of {
                let single = PrerequisiteSet {
                    all_of: vec![pred.clone()],
                };
                if !self.is_prerequisite_set_satisfied_at(
                    intent.target.as_deref(),
                    &single,
                    false,
                    now_ms,
                ) {
                    unsat_preds.push(pred.clone());
                }
            }
            for req_cap in &intent.required_capabilities {
                if !self.has_satisfied_capability_for_target(
                    intent.target.as_deref(),
                    req_cap,
                    &consolidated,
                    now_ms,
                ) {
                    let fam = infer_family_from_legacy_capability_str(req_cap);
                    if !unsat_preds.iter().any(|p| p.family == fam) {
                        unsat_preds.push(CapabilityPredicate {
                            family: fam,
                            target_scope: intent.target.as_deref().map(|t| {
                                TargetScope::ExactOrigin {
                                    origin: normalize_origin_str(t),
                                    path_prefix: None,
                                }
                            }),
                            required_attributes: BTreeMap::new(),
                            require_verified: true,
                        });
                    }
                }
            }
            let unsat_deps: BTreeSet<String> = intent
                .depends_on_intent_ids
                .iter()
                .filter(|dep_id| {
                    self.intents.get(*dep_id).is_some_and(|d| {
                        !matches!(
                            d.status,
                            IntentStatus::Completed | IntentStatus::Merged | IntentStatus::Pruned
                        )
                    })
                })
                .cloned()
                .collect();

            if !unsat_preds.is_empty() || !unsat_deps.is_empty() {
                let has_active_goal = intent.goal_id.as_deref().is_some_and(|gid| {
                    self.goals.get(gid).is_some_and(|g| {
                        matches!(g.status, GoalStatus::Open | GoalStatus::InProgress)
                    })
                });
                let base_value = if self.is_p0_command_or_verified_goal(intent) {
                    24
                } else if has_active_goal || intent.priority >= 145 {
                    20
                } else {
                    14
                };
                sinks.push(BlockedHighValueSink {
                    sink_id: format!("intent:{}", intent.id),
                    sink_label: format!(
                        "{} ({})",
                        intent.title,
                        intent.target.as_deref().unwrap_or("*")
                    ),
                    target: intent.target.clone(),
                    base_value,
                    unsat_predicates: unsat_preds,
                    unsat_gap_ids: BTreeSet::new(),
                    depends_on_intents: unsat_deps,
                });
            }
        }

        // 2. Open `Gap`s with typed `gap_prerequisites` or required capability.
        for (gid, gap) in &self.gaps {
            if gap.status != GapStatus::Open {
                continue;
            }
            let mut unsat_preds = Vec::new();
            if let Some(ps) = self.gap_prerequisites.get(gid) {
                for pred in &ps.all_of {
                    let single = PrerequisiteSet {
                        all_of: vec![pred.clone()],
                    };
                    if !self.is_prerequisite_set_satisfied_at(
                        Some(gap.target.as_str()),
                        &single,
                        false,
                        now_ms,
                    ) {
                        unsat_preds.push(pred.clone());
                    }
                }
            } else {
                unsat_preds.push(CapabilityPredicate {
                    family: infer_family_from_legacy_capability_str(&gap.required_capability),
                    target_scope: Some(TargetScope::ExactOrigin {
                        origin: normalize_origin_str(&gap.target),
                        path_prefix: None,
                    }),
                    required_attributes: BTreeMap::new(),
                    require_verified: true,
                });
            }
            if !unsat_preds.is_empty() {
                sinks.push(BlockedHighValueSink {
                    sink_id: format!("gap:{gid}"),
                    sink_label: format!("Gap `{gid}` on {}", gap.target),
                    target: Some(gap.target.clone()),
                    base_value: 18,
                    unsat_predicates: unsat_preds,
                    unsat_gap_ids: BTreeSet::from([gid.clone()]),
                    depends_on_intents: BTreeSet::new(),
                });
            }
        }

        // 3. `BlockedEdge`s with explicit `surface_prerequisites`.
        for (sk, ps) in &self.surface_prerequisites {
            let Some(edge) = self.blocked_edges.get(sk) else {
                continue;
            };
            if edge.waived {
                continue;
            }
            let mut unsat_preds = Vec::new();
            for pred in &ps.all_of {
                let single = PrerequisiteSet {
                    all_of: vec![pred.clone()],
                };
                if !self.is_prerequisite_set_satisfied_at(Some(sk.as_str()), &single, false, now_ms)
                {
                    unsat_preds.push(pred.clone());
                }
            }
            if !unsat_preds.is_empty() {
                sinks.push(BlockedHighValueSink {
                    sink_id: format!("surface:{sk}"),
                    sink_label: format!("Blocked surface `{sk}`"),
                    target: Some(sk.clone()),
                    base_value: 20,
                    unsat_predicates: unsat_preds,
                    unsat_gap_ids: BTreeSet::new(),
                    depends_on_intents: BTreeSet::new(),
                });
            }
        }

        sinks
    }

    /// Read-only `k <= 2` backward projection of unsatisfied capability prerequisites lacking an
    /// active `Open | Claimed` candidate producer intent (`v4.6.2` `CS1`, `Top-3` for `Strategist`).
    pub fn project_backward_missing_subgoals(
        &self,
        now_ms: u64,
        top_k: usize,
    ) -> Vec<BackwardMissingSubgoal> {
        if top_k == 0 {
            return Vec::new();
        }
        let sinks = self.collect_blocked_high_value_sinks(now_ms);
        if sinks.is_empty() {
            return Vec::new();
        }

        let active_producers: Vec<(&Intent, Vec<CapabilityYieldSpec>)> = self
            .intents
            .values()
            .filter(|i| {
                matches!(i.status, IntentStatus::Open | IntentStatus::Claimed) && !i.parked_by_guard
            })
            .map(|i| (i, infer_candidate_yields_for_intent(i)))
            .collect();

        let mut grouped: BTreeMap<String, BackwardMissingSubgoal> = BTreeMap::new();
        for sink in &sinks {
            for pred in &sink.unsat_predicates {
                let covered_by_active = active_producers.iter().any(|(pi, yields)| {
                    (sink
                        .unsat_gap_ids
                        .iter()
                        .any(|gid| pi.fills_gap_ids.contains(gid)))
                        || yields.iter().any(|y| {
                            yield_spec_could_produce_predicate(y, pred, sink.target.as_deref())
                        })
                });
                if covered_by_active {
                    continue;
                }
                let fp = compute_capability_context_fingerprint(
                    &pred.family,
                    pred.target_scope.as_ref(),
                    sink.target.as_deref(),
                    &pred.required_attributes,
                    self.credential_epoch,
                );
                if let Some(existing) = grouped.get_mut(&fp) {
                    existing.blocking_weight += sink.base_value;
                    continue;
                }

                let mut leads: Vec<String> = Vec::new();
                if let Some(up_fam) = upstream_prerequisite_family_for(&pred.family) {
                    let has_verified_up = self
                        .capability_contracts
                        .values()
                        .any(|cc| cc.verified && cc.family == up_fam);
                    if has_verified_up {
                        leads.push(format!(
                            "verified `{up_fam:?}` candidate material exists -> schedule online verification/crystallization intent to prove `{:?}`",
                            pred.family
                        ));
                    } else {
                        leads.push(format!(
                            "2-hop upstream subgoal: acquire `{up_fam:?}` / inspect JS bundle or config contracts -> verify `{:?}`",
                            pred.family
                        ));
                    }
                } else {
                    leads.push(format!(
                        "schedule focused prerequisite intent to acquire verified `{:?}`",
                        pred.family
                    ));
                }

                let attrs_str = if pred.required_attributes.is_empty() {
                    String::new()
                } else {
                    let pairs: Vec<String> = pred
                        .required_attributes
                        .iter()
                        .map(|(k, v)| format!("{k}={v}"))
                        .collect();
                    format!("({})", pairs.join(", "))
                };
                let formatted_hint = format!(
                    "Blocked sink `{}` requires `{:?}{attrs_str}` -> no active producer in queue; {}",
                    sink.sink_label,
                    pred.family,
                    leads.join("; ")
                );
                grouped.insert(
                    fp.clone(),
                    BackwardMissingSubgoal {
                        sink_id: sink.sink_id.clone(),
                        sink_label: sink.sink_label.clone(),
                        missing_predicate: pred.clone(),
                        context_fingerprint: fp,
                        blocking_weight: sink.base_value,
                        candidate_evidence_leads: leads,
                        formatted_hint,
                    },
                );
            }
        }

        let mut ranked: Vec<BackwardMissingSubgoal> = grouped.into_values().collect();
        ranked.sort_by(|a, b| {
            b.blocking_weight
                .cmp(&a.blocking_weight)
                .then_with(|| a.context_fingerprint.cmp(&b.context_fingerprint))
        });
        ranked.truncate(top_k);
        ranked
    }

    /// Cycle-safe, `sink_id`-deduplicated `k <= 2` backward reachability discount bonus (`0..=30`) (`v4.6.2` `CS1`).
    ///
    /// $$\Delta_{\text{bwd}}(e) = \text{clamp}\left(\sum_{g \in \text{UniqueBlockedSinks}_{1..=2}(e)} \lfloor 0.75^{d(e,g)} \cdot B(g) / \max(1, |\text{UnsatPre}(g)|) \rfloor, 0, 30\right)$$
    pub fn compute_backward_subgoal_discount_delta(&self, intent: &Intent, now_ms: u64) -> i64 {
        let sinks = self.collect_blocked_high_value_sinks(now_ms);
        if sinks.is_empty() {
            return 0;
        }
        let cand_yields = infer_candidate_yields_for_intent(intent);
        let self_sink_key = format!("intent:{}", intent.id);

        // `sink_id -> (shortest_distance d in {1, 2}, base_value, unsat_count >= 1)`
        let mut unique_reached: BTreeMap<String, (u8, i64, usize)> = BTreeMap::new();
        let mut hop1_unlocked_intents: BTreeSet<String> = BTreeSet::new();

        for sink in &sinks {
            if sink.sink_id == self_sink_key {
                continue;
            }
            let unsat_total = (sink.unsat_predicates.len()
                + sink.unsat_gap_ids.len()
                + sink.depends_on_intents.len())
            .max(1);
            let direct_hit = sink.depends_on_intents.contains(&intent.id)
                || sink
                    .unsat_gap_ids
                    .iter()
                    .any(|gid| intent.fills_gap_ids.contains(gid))
                || sink.unsat_predicates.iter().any(|pred| {
                    cand_yields.iter().any(|y| {
                        yield_spec_could_produce_predicate(y, pred, sink.target.as_deref())
                    })
                });
            if direct_hit {
                unique_reached.insert(sink.sink_id.clone(), (1, sink.base_value, unsat_total));
                if let Some(iid) = sink.sink_id.strip_prefix("intent:") {
                    hop1_unlocked_intents.insert(iid.to_string());
                }
            }
        }

        // Hop 2 (`d = 2`):
        // (a) Sinks depending on a hop-1 intermediate intent (`A -> B -> C`), OR
        // (b) Sinks requiring `RequestSigner` / `AdminPrivilege` when `intent` yields the 2-hop
        //     upstream `CipherInfoLeak` / `AuthSession` prerequisite (`CipherInfoLeak -> RequestSigner -> Sink`).
        for sink in &sinks {
            if sink.sink_id == self_sink_key || unique_reached.contains_key(&sink.sink_id) {
                continue;
            }
            let unsat_total = (sink.unsat_predicates.len()
                + sink.unsat_gap_ids.len()
                + sink.depends_on_intents.len())
            .max(1);
            let via_intermediate_intent = sink
                .depends_on_intents
                .iter()
                .any(|dep| hop1_unlocked_intents.contains(dep));
            let via_upstream_family = sink.unsat_predicates.iter().any(|pred| {
                upstream_prerequisite_family_for(&pred.family).is_some_and(|up_fam| {
                    let up_pred = CapabilityPredicate {
                        family: up_fam,
                        target_scope: pred.target_scope.clone(),
                        required_attributes: BTreeMap::new(),
                        require_verified: true,
                    };
                    cand_yields.iter().any(|y| {
                        yield_spec_could_produce_predicate(y, &up_pred, sink.target.as_deref())
                    })
                })
            });
            if via_intermediate_intent || via_upstream_family {
                unique_reached.insert(sink.sink_id.clone(), (2, sink.base_value, unsat_total));
            }
        }

        let mut total_delta: i64 = 0;
        for (_sid, (dist, base_val, unsat_cnt)) in unique_reached {
            let gamma_pow = if dist <= 1 { 0.75_f64 } else { 0.5625_f64 };
            let term = ((gamma_pow * (base_val as f64)) / (unsat_cnt.max(1) as f64)).floor() as i64;
            total_delta += term.max(1);
        }
        total_delta.clamp(0, 30)
    }
}
