use std::collections::BTreeSet;

use super::CaseState;
use super::settlement::dead_end_matches_intent;
use crate::cognition::{
    GapStatus, Goal, GoalStatus, Intent, IntentAffinity, IntentKind, IntentStatus,
    SettlementVerdict, TacticalPhase, capability_matches,
};
use crate::model::{
    ActorRole, ApprovalStatus, FiveDimOperationKey, PenetrationDepth, is_static_asset_path,
};

impl CaseState {
    /// True iff all topological `depends_on_intent_ids` are satisfied AND all
    /// `required_capabilities` are satisfied by at least one recorded `Primitive`.
    /// Note: when an upstream intent terminates at `Exhausted` (budget reached + settled) AND
    /// this downstream intent declares explicit `required_capabilities` (which are verified right
    /// below), we allow the chain to advance once those capabilities have genuinely been acquired
    /// rather than deadlocking the entire downstream graph!
    fn has_satisfied_capability_for_target(
        &self,
        intent_target: Option<&str>,
        req_cap: &str,
        consolidated: &BTreeSet<String>,
    ) -> bool {
        self.primitives.values().any(|p| {
            if p.invalidated {
                return false;
            }
            let allow_summary = matches!(p.kind.as_str(), "custom" | "capability" | "general");
            let target_ok = intent_target.is_none_or(|it| {
                crate::projection::primitive_matches_intent_target(
                    &p.target,
                    it,
                    &self.targets,
                    consolidated,
                )
            });
            target_ok
                && (capability_matches(&p.kind, req_cap)
                    || (allow_summary && capability_matches(&p.summary, req_cap)))
        })
    }

    pub fn is_intent_dag_ready(&self, intent: &Intent) -> bool {
        let consolidated = self.consolidated_host_set();
        for dep_id in &intent.depends_on_intent_ids {
            match self.intents.get(dep_id) {
                Some(dep)
                    if matches!(
                        dep.status,
                        IntentStatus::Completed | IntentStatus::Merged | IntentStatus::Pruned
                    ) => {}
                // Topological ordering vs capability gating:
                // `Exhausted` is a terminal settled state of `dep`. It only continues blocking a
                // successor when `dep` explicitly settled as `GateBlocked` and neither `dep`'s
                // `blocker_capability` nor explicit `intent.required_capabilities` has been satisfied.
                Some(dep) if dep.status == IntentStatus::Exhausted => {
                    if let Some(SettlementVerdict::GateBlocked {
                        ref blocker_capability,
                        ..
                    }) = dep.settlement_verdict
                        && intent.required_capabilities.is_empty()
                    {
                        let cap_unlocked = blocker_capability.as_deref().is_some_and(|cap| {
                            self.has_satisfied_capability_for_target(
                                intent.target.as_deref(),
                                cap,
                                &consolidated,
                            )
                        });
                        if !cap_unlocked {
                            return false;
                        }
                    }
                }
                _ => return false,
            }
        }
        for req_cap in &intent.required_capabilities {
            if !self.has_satisfied_capability_for_target(
                intent.target.as_deref(),
                req_cap,
                &consolidated,
            ) {
                return false;
            }
        }
        true
    }

    /// True when `intent` is `Open`, within active `focus_targets`, and DAG-ready to be claimed.
    pub fn is_intent_claimable_open(&self, intent: &Intent) -> bool {
        intent.status == IntentStatus::Open
            && !self.is_intent_out_of_focus(intent)
            && self.is_intent_dag_ready(intent)
    }

    /// Gated Message-Passing Best-First Search scorer for candidate `Intent` nodes:
    /// combines base priority, upstream `Primitive` activation, downstream `Gap -> Invariant`
    /// pull, stale-reference Forget-Gate decay, `DeadEnd` negative back-propagation, and
    /// attempt exploration decay.
    pub fn intent_search_score(&self, intent: &Intent) -> i64 {
        let mut score = intent.priority as i64;

        // 1. Forward Capability Message Passing from upstream Primitives.
        for pid in &intent.source_primitive_ids {
            if let Some(prim) = self.primitives.get(pid)
                && !prim.invalidated
            {
                score += if prim.verified { 24 } else { 14 };
            }
        }

        // 2. Backward Goal / Invariant Pull from Gaps being bridged.
        for gid in &intent.fills_gap_ids {
            if let Some(gap) = self.gaps.get(gid) {
                score += 22;
                if gap.target_invariant_id.is_some() {
                    score += 12;
                }
            }
        }

        // 3. Kind & Escalation bonus.
        if matches!(
            intent.kind,
            IntentKind::Chain | IntentKind::ProbeSynthesis | IntentKind::DeepStrike
        ) {
            score += 15;
        }
        if intent.escalation_tier >= 2 {
            score += 8;
        } else if intent.escalation_tier == 1 {
            score += 4;
        }

        // 4. Forget-Gate Decay when linked Hypothesis has stale upstream ProductModel/Invariant.
        if let Some(hid) = &intent.hypothesis_id {
            let is_stale = self
                .stale_references()
                .iter()
                .any(|s| s.owner_kind == "hypothesis" && &s.owner_id == hid);
            if is_stale {
                score -= 20;
            }
        }

        // 5. Negative Potential Back-Propagation from matching target DeadEnds.
        let title_lc = intent.title.to_ascii_lowercase();
        let desc_lc = intent.description.to_ascii_lowercase();
        for de in self.dead_ends.values() {
            let same_target = intent
                .target
                .as_deref()
                .is_some_and(|t| t.eq_ignore_ascii_case(&de.target));
            if same_target && dead_end_matches_intent(&de.fingerprint, &title_lc, &desc_lc) {
                score -= 28;
            }
        }

        // 6. Exploration Retry Decay (prevents hammering stalled branches).
        score -= (intent.attempt_count as i64) * 16;

        // 7. Intra-phase Target Sensitivity Bonus (`#106`: Tier-S +25, Tier-A +10, Tier-B +0).
        let target_lc = intent.target.as_deref().unwrap_or("").to_ascii_lowercase();
        let cell_lc = intent
            .domain_cell
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase();
        let has_tier_s = [
            "admin",
            "role",
            "permission",
            "wallet",
            "transfer",
            "withdraw",
            "refund",
            "pay",
            "order",
            "account",
            "token",
            "key",
            "sso",
            "oauth",
            "webhook",
            "upload",
            "import",
            "export",
            "exec",
            "graphql",
            "internal",
        ]
        .iter()
        .any(|kw| {
            title_lc.contains(kw)
                || desc_lc.contains(kw)
                || target_lc.contains(kw)
                || cell_lc.contains(kw)
        }) || [
            "管理", "权限", "提现", "转账", "退款", "支付", "订单", "密钥",
        ]
        .iter()
        .any(|kw| {
            intent.title.contains(kw)
                || intent.description.contains(kw)
                || intent.target.as_deref().is_some_and(|t| t.contains(kw))
                || intent
                    .domain_cell
                    .as_deref()
                    .is_some_and(|c| c.contains(kw))
        });
        if has_tier_s {
            score += 25;
        } else if [
            "/api/",
            "/rpc/",
            "/rest/",
            "gateway",
            "action=",
            "bizcontent",
        ]
        .iter()
        .any(|kw| {
            title_lc.contains(kw)
                || desc_lc.contains(kw)
                || target_lc.contains(kw)
                || cell_lc.contains(kw)
        }) {
            score += 10;
        }

        // 8. Queue-Aging Anti-Starvation Boost: unattempted Open intents accumulate bounded
        //    revision-age priority after 24 revisions so newly minted Strategist intents cannot
        //    indefinitely starve older queued business intents.
        if intent.status == IntentStatus::Open
            && intent.attempt_count == 0
            && intent.updated_at_revision > 0
        {
            let age_revs = self.revision.saturating_sub(intent.updated_at_revision);
            if age_revs >= 24 {
                score += (((age_revs - 24) / 16 + 1) as i64 * 6).min(96);
            }
        }

        // 9. Bounded JIT Frontier Information-Directed Sampling (`ids_frontier_score`, `-35..=+65`):
        //    decays high-`evaluated_defended_count` outer-gate siblings, boosts `breakthrough_observed`
        //    siblings and high-`omega_unlock` capability-unlock intents.
        score += self.intent_ids_frontier_delta(intent);

        score
    }

    pub fn intent_wait_age_ms(&self, intent: &Intent, now_ms: u64) -> u64 {
        let created_ms = if intent.created_at_ms > 0 {
            intent.created_at_ms
        } else {
            self.intent_activity_ms
                .get(&intent.id)
                .map(|(created, _)| *created)
                .unwrap_or(0)
        };
        if created_ms > 0 {
            now_ms.saturating_sub(created_ms)
        } else {
            0
        }
    }

    pub fn is_p0_command_or_verified_goal(&self, intent: &Intent) -> bool {
        intent.priority >= 400
            || (intent.priority >= 300
                && intent
                    .goal_id
                    .as_deref()
                    .is_some_and(|gid| self.is_operator_or_lead_goal(gid)))
    }

    pub fn is_bridged_chain_intent(&self, intent: &Intent) -> bool {
        intent.id.starts_with("int-autochain-")
            || (intent.kind == IntentKind::Chain
                && !intent.source_primitive_ids.is_empty()
                && intent.source_primitive_ids.iter().all(|pid| {
                    self.primitives
                        .get(pid)
                        .is_some_and(|p| p.verified && !p.invalidated)
                }))
    }

    pub fn effective_tactical_phase(&self, intent: &Intent, now_ms: u64) -> TacticalPhase {
        let derived = self.derive_tactical_phase(intent);
        let base = if derived == TacticalPhase::Phase2CoreImpact
            && intent.tactical_phase != TacticalPhase::Phase2CoreImpact
        {
            intent.tactical_phase
        } else {
            derived
        };
        if base == TacticalPhase::Phase3PerimeterHygiene {
            let created_ms = if intent.created_at_ms > 0 {
                intent.created_at_ms
            } else {
                self.intent_activity_ms
                    .get(&intent.id)
                    .map(|(created, _)| *created)
                    .unwrap_or(0)
            };
            if created_ms > 0 && now_ms.saturating_sub(created_ms) >= 900_000 {
                return TacticalPhase::Phase2CoreImpact;
            }
        }
        base
    }

    /// Return highest-scoring DAG-ready claimable intents for `worker_id` (respecting
    /// topological `depends_on`, capability gates, sticky affinity, and lease expiry).
    pub fn next_claimable_intents(
        &self,
        worker_id: &str,
        now_ms: u64,
        limit: usize,
    ) -> Vec<&Intent> {
        let mut candidates: Vec<&Intent> = self
            .intents
            .values()
            .filter(|intent| match intent.status {
                IntentStatus::Open => true,
                IntentStatus::Claimed => {
                    intent.claimed_by.as_deref() == Some(worker_id)
                        || intent.lease_expires_at_ms.is_none_or(|exp| exp <= now_ms)
                }
                IntentStatus::Parked
                | IntentStatus::HoldDeferred
                | IntentStatus::Exhausted
                | IntentStatus::Completed
                | IntentStatus::Pruned
                | IntentStatus::Merged => false,
            })
            .filter(|intent| !self.is_intent_out_of_focus(intent))
            .filter(|intent| self.is_intent_dag_ready(intent))
            .filter(|intent| match &intent.affinity {
                IntentAffinity::Stateless => true,
                IntentAffinity::Sticky { worker_id: owner } => owner == worker_id,
            })
            .collect();

        let has_starved_business = candidates.iter().any(|c| {
            c.kind != IntentKind::Verify
                && c.status == IntentStatus::Open
                && c.attempt_count == 0
                && ((c.updated_at_revision > 0
                    && self.revision.saturating_sub(c.updated_at_revision) >= 120)
                    || self.intent_wait_age_ms(c, now_ms) >= 300_000)
        });

        candidates.sort_by(|a, b| {
            let focus_a = self.is_intent_in_primary_focus(a);
            let focus_b = self.is_intent_in_primary_focus(b);
            let p0_a = self.is_p0_command_or_verified_goal(a);
            let p0_b = self.is_p0_command_or_verified_goal(b);
            let chain_a = self.is_bridged_chain_intent(a);
            let chain_b = self.is_bridged_chain_intent(b);
            let verify_deprioritized_a =
                has_starved_business && a.kind == IntentKind::Verify && !p0_a;
            let verify_deprioritized_b =
                has_starved_business && b.kind == IntentKind::Verify && !p0_b;
            let phase_a = self.effective_tactical_phase(a, now_ms);
            let phase_b = self.effective_tactical_phase(b, now_ms);
            let sticky_a =
                matches!(&a.affinity, IntentAffinity::Sticky { worker_id: w } if w == worker_id);
            let sticky_b =
                matches!(&b.affinity, IntentAffinity::Sticky { worker_id: w } if w == worker_id);
            let score_a = self.intent_search_score(a);
            let score_b = self.intent_search_score(b);
            focus_b
                .cmp(&focus_a)
                .then_with(|| p0_b.cmp(&p0_a))
                .then_with(|| verify_deprioritized_a.cmp(&verify_deprioritized_b))
                .then_with(|| chain_b.cmp(&chain_a))
                .then_with(|| phase_a.cmp(&phase_b))
                .then_with(|| sticky_b.cmp(&sticky_a))
                .then_with(|| score_b.cmp(&score_a))
                .then_with(|| a.id.cmp(&b.id))
        });
        candidates.truncate(limit);
        candidates
    }

    pub fn pending_approvals_count(&self) -> usize {
        self.approvals
            .values()
            .filter(|a| matches!(a.status, ApprovalStatus::Pending))
            .count()
    }

    pub fn open_intents_count(&self) -> usize {
        self.intents
            .values()
            .filter(|i| matches!(i.status, IntentStatus::Open | IntentStatus::Claimed))
            .count()
    }

    pub fn active_dead_end_fingerprints(&self, target: Option<&str>) -> BTreeSet<String> {
        self.dead_ends
            .values()
            .filter(|d| target.is_none_or(|t| d.target == t))
            .map(|d| d.fingerprint.clone())
            .collect()
    }

    pub fn is_operator_or_lead_goal(&self, goal_id: &str) -> bool {
        self.goals.get(goal_id).is_some_and(|g| {
            matches!(g.status, GoalStatus::Open | GoalStatus::InProgress)
                && matches!(
                    g.created_by_role,
                    Some(ActorRole::Operator | ActorRole::Lead)
                )
        })
    }

    pub fn is_active_campaign_goal(&self, goal_id: &str) -> bool {
        self.goals.get(goal_id).is_some_and(|g| {
            matches!(g.status, GoalStatus::Open | GoalStatus::InProgress)
                && matches!(
                    g.created_by_role,
                    Some(ActorRole::Operator | ActorRole::Lead | ActorRole::Strategist) | None
                )
        })
    }

    /// Active campaign `Goal`s across `Operator`, `Lead`, and `Strategist` (`Milestone Semantic Architect`),
    /// ordered deterministically (`Operator`/`Lead` goals first, then priority desc, then id asc).
    pub fn active_campaign_goals(&self) -> Vec<&Goal> {
        let mut active: Vec<&Goal> = self
            .goals
            .values()
            .filter(|g| {
                matches!(g.status, GoalStatus::Open | GoalStatus::InProgress)
                    && matches!(
                        g.created_by_role,
                        Some(ActorRole::Operator | ActorRole::Lead | ActorRole::Strategist) | None
                    )
            })
            .collect();
        active.sort_by(|a, b| {
            let op_a = matches!(
                a.created_by_role,
                Some(ActorRole::Operator | ActorRole::Lead)
            );
            let op_b = matches!(
                b.created_by_role,
                Some(ActorRole::Operator | ActorRole::Lead)
            );
            op_b.cmp(&op_a)
                .then_with(|| b.priority.cmp(&a.priority))
                .then_with(|| a.id.cmp(&b.id))
        });
        active
    }

    /// Clamp non-Operator/non-Lead intent priority so `Phase3PerimeterHygiene` stays `<= 110` even
    /// when linked to a `Strategist`-authored campaign `Goal`.
    pub fn clamp_campaign_intent_priority(&self, actor: ActorRole, intent: &Intent) -> i32 {
        if matches!(actor, ActorRole::Operator | ActorRole::Lead)
            || self.is_p0_command_or_verified_goal(intent)
        {
            return intent.priority;
        }
        if self.derive_tactical_phase(intent) == TacticalPhase::Phase3PerimeterHygiene {
            return intent.priority.clamp(40, 110);
        }
        if intent
            .goal_id
            .as_deref()
            .is_some_and(|gid| self.is_active_campaign_goal(gid))
        {
            return intent.priority.clamp(40, 180);
        }
        intent.priority.clamp(40, 110)
    }

    pub fn derive_tactical_phase(&self, intent: &Intent) -> TacticalPhase {
        if intent.id.starts_with("int-seed-recon-") || intent.id.starts_with("int-origin-baseline-")
        {
            return TacticalPhase::Phase1ReconAndKeyUnlock;
        }
        let norm_area = intent
            .risk_area
            .as_deref()
            .and_then(crate::model::normalize_risk_area);
        let title_lc = intent.title.to_ascii_lowercase();
        let desc_lc = intent.description.to_ascii_lowercase();
        let target_lc = intent.target.as_deref().unwrap_or("").to_ascii_lowercase();

        if norm_area == Some("authn_session") {
            return TacticalPhase::Phase1ReconAndKeyUnlock;
        }
        if norm_area == Some("info_leak")
            && [
                ".env",
                "config",
                "actuator",
                "swagger",
                "openapi",
                "sourcemap",
                ".js.map",
                "bundle",
                "secret",
                "key",
                "crypto",
                "encrypt",
                "jwt",
                "credential",
                "token",
            ]
            .iter()
            .any(|kw| title_lc.contains(kw) || desc_lc.contains(kw) || target_lc.contains(kw))
        {
            return TacticalPhase::Phase1ReconAndKeyUnlock;
        }
        if matches!(intent.kind, IntentKind::Explore | IntentKind::ModuleMap)
            && ["web_surface_probe", "recon", "discover_asset", "subdomain"]
                .iter()
                .any(|kw| title_lc.contains(kw) || desc_lc.contains(kw))
        {
            return TacticalPhase::Phase1ReconAndKeyUnlock;
        }

        if norm_area == Some("cors_misconfig") {
            return TacticalPhase::Phase3PerimeterHygiene;
        }
        if norm_area == Some("xss") {
            let is_reflected = title_lc.contains("reflected")
                || desc_lc.contains("reflected")
                || intent.title.contains("反射")
                || intent.description.contains("反射");
            let is_stored_or_dom = title_lc.contains("stored")
                || desc_lc.contains("stored")
                || intent.title.contains("存储")
                || intent.description.contains("存储")
                || title_lc.contains("dom")
                || desc_lc.contains("dom");
            if is_reflected && !is_stored_or_dom {
                return TacticalPhase::Phase3PerimeterHygiene;
            }
        }
        let is_passive_hygiene = [
            "security header",
            "response header",
            "server banner",
            "csp",
            "content-security-policy",
            "hsts",
            "strict-transport-security",
            "x-frame-options",
            "clickjacking",
            "open redirect",
            "open-redirect",
            "open_redirect",
            "cookie flag",
            "httponly",
            "samesite",
        ]
        .iter()
        .any(|kw| title_lc.contains(kw) || desc_lc.contains(kw));
        let has_core_sink = [
            "ssrf",
            "sqli",
            "sql",
            "rce",
            "cmdi",
            "command",
            "traversal",
            "lfi",
            "idor",
            "bola",
            "upload",
            "deserializ",
            "ssti",
            "xxe",
        ]
        .iter()
        .any(|kw| title_lc.contains(kw) || desc_lc.contains(kw));
        if is_passive_hygiene
            && !has_core_sink
            && norm_area.is_none_or(|a| {
                !matches!(
                    a,
                    "ssrf"
                        | "sqli"
                        | "cmdi"
                        | "path_traversal"
                        | "idor_bac"
                        | "mass_assignment"
                        | "business_logic"
                        | "file_upload"
                        | "crypto_protocol"
                )
            })
        {
            return TacticalPhase::Phase3PerimeterHygiene;
        }

        TacticalPhase::Phase2CoreImpact
    }

    fn intent_ids_frontier_delta(&self, intent: &Intent) -> i64 {
        if self.penetration_ledger.is_empty()
            && self.outer_gate_classes.is_empty()
            && self.blocked_edges.is_empty()
            && self.gaps.is_empty()
        {
            return 0;
        }
        let unlocks_cap: Option<&str> = intent
            .fills_gap_ids
            .iter()
            .find_map(|gid| {
                self.gaps
                    .get(gid)
                    .filter(|g| g.status != GapStatus::Closed)
                    .map(|g| g.required_capability.as_str())
            })
            .or_else(|| {
                (intent.risk_area.as_deref() == Some("authn_session")).then_some("auth_session")
            });

        let has_active_unlock_demand = (!self.blocked_edges.is_empty() || !self.gaps.is_empty())
            && unlocks_cap
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_some_and(|cap| {
                    self.blocked_edges
                        .values()
                        .any(|e| !e.waived && capability_matches(cap, &e.required_capability))
                        || self.gaps.values().any(|g| {
                            g.status == GapStatus::Open
                                && capability_matches(cap, &g.required_capability)
                        })
                });
        if self.penetration_ledger.is_empty()
            && self.outer_gate_classes.is_empty()
            && !has_active_unlock_demand
        {
            return 0;
        }

        let mut candidate_keys = self.resolve_intent_penetration_keys(intent);
        if candidate_keys.is_empty()
            && has_active_unlock_demand
            && let Some(surf) = self.parse_intent_surface_components(intent)
        {
            candidate_keys.push(FiveDimOperationKey::new(
                surf.origin,
                surf.path_template
                    .unwrap_or_else(|| "/__unlock__".to_string()),
                surf.method.unwrap_or_else(|| "POST".to_string()),
                "*",
                self.credential_epoch,
            ));
        }
        if candidate_keys.is_empty() {
            return 0;
        }

        let total_steps = (self.executions.len() as f64).max(1.0);
        let neutral_ucb = 1.414 * (1.0 + total_steps).ln().sqrt();

        let mut best_delta: Option<i64> = None;
        for op_key in &candidate_keys {
            let has_lead = !intent.setup_chain.is_empty()
                || self.anomaly_leads.values().any(|l| {
                    !l.resolved
                        && l.surface_key.contains(&op_key.origin)
                        && l.surface_key.contains(&op_key.path_template)
                });
            let raw_ids = self.ids_frontier_score(
                op_key,
                intent.goal_id.as_deref(),
                unlocks_cap,
                has_lead,
                1.0,
            );

            let path_lc = op_key.path_template.to_ascii_lowercase();
            let op_lc = op_key.operation.to_ascii_lowercase();
            let is_tier_s = [
                "admin", "role", "wallet", "transfer", "withdraw", "refund", "pay", "order",
                "account", "token", "key", "sso", "oauth", "webhook", "upload", "import", "export",
                "graphql", "internal", "coupon", "checkout",
            ]
            .iter()
            .any(|kw| path_lc.contains(kw) || op_lc.contains(kw));
            let is_write = matches!(op_key.method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE");
            let base_mu = if is_tier_s {
                1.5
            } else if is_write {
                1.2
            } else {
                1.0
            };
            let neutral_ids = base_mu + neutral_ucb;
            if neutral_ids <= f64::EPSILON {
                continue;
            }
            let ratio = raw_ids / neutral_ids;
            let delta = if ratio < 1.0 {
                ((ratio - 1.0) * 60.0).round() as i64
            } else {
                ((ratio - 1.0) * 36.0).round() as i64
            }
            .clamp(-35, 65);
            best_delta = Some(best_delta.map_or(delta, |prev| prev.max(delta)));
        }

        best_delta.unwrap_or(0)
    }

    /// JIT Frontier Information-Directed Sampling (`IDS_Score`, Blueprint §3.1.4):
    ///
    /// Incorporates:
    /// - `\omega_{goal}`: active Operator/Lead (`2.5x`) or Strategist campaign (`1.5x`) goal boost;
    /// - `\omega_{unlock} = 1.0 + ln(1 + blocked_count)`: capability unlock multiplier;
    /// - `\rho_{real}`: real-handler reliability factor (**NEVER penalizing `401/403` outer walls!**,
    ///   boosting `breakthrough_observed` outer-gate siblings by `2.5x`, and discounting `Soft404` / `origin_degraded`);
    /// - `n_{eff}(C_k, \alpha)`: effective evaluation count across `OuterGateEquivalenceClass` `C_k`.
    pub fn ids_frontier_score(
        &self,
        key: &FiveDimOperationKey,
        goal_id: Option<&str>,
        unlocks_capability: Option<&str>,
        has_lead_or_dataflow: bool,
        expected_cost: f64,
    ) -> f64 {
        let omega_goal = match goal_id {
            Some(gid) if self.is_operator_or_lead_goal(gid) => 2.5,
            Some(gid) if self.is_active_campaign_goal(gid) => 1.5,
            _ => 1.0,
        };

        let blocked_count = match unlocks_capability.map(str::trim).filter(|s| !s.is_empty()) {
            Some(cap) => {
                let blocked_edges_n = self
                    .blocked_edges
                    .values()
                    .filter(|e| !e.waived && capability_matches(cap, &e.required_capability))
                    .count();
                let open_gaps_n = self
                    .gaps
                    .values()
                    .filter(|g| {
                        g.status == GapStatus::Open
                            && capability_matches(cap, &g.required_capability)
                    })
                    .count();
                blocked_edges_n + open_gaps_n
            }
            None => 0,
        };
        let omega_unlock = 1.0 + ((1 + blocked_count) as f64).ln();

        let rec_opt = self.penetration_ledger.get(key);
        let cls_opt = rec_opt
            .and_then(|r| r.outer_gate_class_id.as_deref())
            .and_then(|cid| self.outer_gate_classes.get(cid));

        // \rho_{real}: NEVER penalize 401/403 outer walls! Only discount SPA Soft404 shells and
        // uniform 5xx degraded origins, while multiplying siblings of a broken outer gate.
        let mut rho_real = if is_static_asset_path(&key.path_template) {
            0.05
        } else if rec_opt.is_some_and(|r| {
            r.saw_soft_404 && r.depth <= PenetrationDepth::OuterGated && cls_opt.is_none()
        }) {
            0.15
        } else {
            1.0
        };
        if self.is_origin_degraded(&key.origin) {
            rho_real *= 0.35;
        }
        if cls_opt.is_some_and(|cls| cls.breakthrough_observed) {
            rho_real *= 2.5;
        }

        // n_eff(C_k, \alpha): accumulate defended outer-gate evaluations across equivalence class C_k.
        let own_attempts = rec_opt.map(|r| r.wire_attempts).unwrap_or(0);
        let class_defended = cls_opt
            .filter(|cls| !cls.breakthrough_observed)
            .map(|cls| cls.evaluated_defended_count)
            .unwrap_or(0);
        let n_eff = own_attempts.saturating_add(class_defended);

        let path_lc = key.path_template.to_ascii_lowercase();
        let op_lc = key.operation.to_ascii_lowercase();
        let is_tier_s = [
            "admin", "role", "wallet", "transfer", "withdraw", "refund", "pay", "order", "account",
            "token", "key", "sso", "oauth", "webhook", "upload", "import", "export", "graphql",
            "internal", "coupon", "checkout",
        ]
        .iter()
        .any(|kw| path_lc.contains(kw) || op_lc.contains(kw));
        let is_write = matches!(key.method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE");

        let mu_impact = if rec_opt.is_some_and(|r| r.depth == PenetrationDepth::Evaluated) {
            0.05
        } else if is_tier_s {
            1.5
        } else if is_write {
            1.2
        } else {
            1.0
        };

        let total_steps = (self.executions.len() as f64).max(1.0);
        let ucb_explore = 1.414 * ((1.0 + total_steps).ln() / (1.0 + n_eff as f64)).sqrt();
        let phi_lead = if has_lead_or_dataflow { 1.25 } else { 0.0 };
        let unclosed_suggested = rec_opt
            .map(|r| r.suggested_axes.difference(&r.evaluated_axes).count())
            .unwrap_or(0);
        let phi_suggested = if rec_opt.is_some_and(|r| r.depth == PenetrationDepth::Evaluated) {
            0.0
        } else {
            (unclosed_suggested.min(4) as f64) * 0.08
        };
        let denom = expected_cost.max(0.25);

        (omega_goal
            * omega_unlock
            * rho_real
            * (mu_impact + ucb_explore + phi_lead + phi_suggested))
            / denom
    }
}
