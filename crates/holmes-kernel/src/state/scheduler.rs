use std::collections::BTreeSet;

use super::CaseState;
use super::settlement::dead_end_matches_intent;
use crate::cognition::{
    GapStatus, Goal, GoalStatus, HypothesisStatus, Intent, IntentAffinity, IntentKind,
    IntentStatus, SettlementVerdict, System1IntentOrigin, TacticalPhase, capability_matches,
};
use crate::model::{
    ActorRole, ApprovalStatus, FiveDimOperationKey, PenetrationDepth, is_static_asset_path,
};

pub fn contains_session_mutating_path(raw: &str) -> bool {
    let lc = raw.to_ascii_lowercase();
    const PATTERNS: &[&str] = &[
        "/logout",
        "/signout",
        "/sign-out",
        "/log-out",
        "/reset-password",
        "/change-password",
        "/password",
        "/token/revoke",
        "/revoke",
        "/mfa",
        "/deactivate",
    ];
    for pat in PATTERNS {
        let mut search_from = 0usize;
        while let Some(rel_idx) = lc[search_from..].find(pat) {
            let idx = search_from + rel_idx;
            let after_idx = idx + pat.len();
            let boundary_ok = lc[after_idx..]
                .chars()
                .next()
                .is_none_or(|ch| !ch.is_ascii_alphanumeric() && ch != '_');
            if boundary_ok {
                return true;
            }
            search_from = idx + 1;
        }
    }
    false
}

/// True when `intent.mutates_shared_session` is declared OR `intent.target` explicitly points at a
/// session-invalidating / credential-mutating endpoint (`/logout`, `/signout`, `/password`,
/// `/reset-password`, `/token/revoke`, `/revoke`, `/mfa`, `/deactivate`) requiring an exclusive
/// origin `SessionMutationLease` (`v4.2` / `v4.5.1` `C4`).
pub fn is_session_mutating_intent(intent: &Intent) -> bool {
    intent.mutates_shared_session
        || intent
            .target
            .as_deref()
            .is_some_and(contains_session_mutating_path)
}

/// Pure role + `IntentKind` priority clamping helper (`v4.2.3` `P1.5`) when no `CaseState` is available.
pub fn clamp_campaign_role_intent_priority(
    actor: ActorRole,
    kind: IntentKind,
    raw_prio: i32,
) -> i32 {
    if actor == ActorRole::Operator {
        return raw_prio.max(260);
    }
    match kind {
        IntentKind::ModuleMap | IntentKind::Explore => raw_prio.clamp(80, 115),
        IntentKind::DeepStrike
        | IntentKind::DeepDive
        | IntentKind::Verify
        | IntentKind::Chain
        | IntentKind::ProbeSynthesis => raw_prio.clamp(120, 160),
    }
}

impl CaseState {
    /// True iff all topological `depends_on_intent_ids` are satisfied AND all
    /// `required_capabilities` are satisfied by at least one recorded `Primitive`.
    /// Note: when an upstream intent terminates at `Exhausted` (budget reached + settled) AND
    /// this downstream intent declares explicit `required_capabilities` (which are verified right
    /// below), we allow the chain to advance once those capabilities have genuinely been acquired
    /// rather than deadlocking the entire downstream graph!
    /// True when `req_cap` names a built-in, read-only local source-audit tool/proof capability
    /// rather than an unlocked target-side security primitive (e.g. `auth_session`, `ssrf_pivot`).
    pub fn is_builtin_whitebox_capability(req_cap: &str) -> bool {
        let norm: String = req_cap
            .trim()
            .chars()
            .map(|c| {
                if c == '-' || c.is_whitespace() {
                    '_'
                } else {
                    c.to_ascii_lowercase()
                }
            })
            .collect();
        matches!(
            norm.as_str(),
            "repo_read"
                | "fs_read"
                | "code_read"
                | "source_read"
                | "source_access"
                | "read_repo"
                | "static_code_proof"
                | "static_analysis"
                | "code_graph"
                | "whitebox_code"
                | "local_analysis"
        )
    }

    pub(crate) fn has_satisfied_capability_for_target(
        &self,
        intent_target: Option<&str>,
        req_cap: &str,
        consolidated: &BTreeSet<String>,
        now_ms: u64,
    ) -> bool {
        if self.has_repo_target()
            && Self::is_builtin_whitebox_capability(req_cap)
            && (self.is_pure_whitebox()
                || intent_target.is_none_or(|t| {
                    let tr = t.trim();
                    tr.is_empty()
                        || tr == "*"
                        || crate::projection::split_target_spec_atoms(tr)
                            .into_iter()
                            .any(|atom| {
                                crate::projection::parse_repo_target_atom(atom).is_some_and(
                                    |(rid, _)| {
                                        self.targets.values().any(|spec| match spec {
                                            crate::TargetSpec::RepoPath { id, .. } => {
                                                id.eq_ignore_ascii_case(rid)
                                            }
                                            _ => false,
                                        })
                                    },
                                )
                            })
                }))
        {
            return true;
        }
        self.primitives.values().any(|p| {
            if p.invalidated {
                return false;
            }
            // If this primitive has a typed `CapabilityContract` (`v4.5` Wave 2), honor cross-origin
            // `CrossOriginTrustEdge` single-hop reachability AND prevent `CipherInfoLeak` from matching `request_signer`!
            if let Some(contract) = self.capability_contracts.get(&p.id) {
                let family_matches_legacy = match &contract.family {
                    crate::capability::CapabilityFamily::AuthSession => {
                        capability_matches("auth_session", req_cap)
                    }
                    crate::capability::CapabilityFamily::AdminPrivilege => {
                        capability_matches("admin_privilege", req_cap)
                    }
                    crate::capability::CapabilityFamily::RequestSigner => {
                        capability_matches("request_signer", req_cap)
                    }
                    crate::capability::CapabilityFamily::CipherInfoLeak => {
                        req_cap.to_ascii_lowercase().contains("leak")
                            || req_cap.to_ascii_lowercase().contains("decrypt")
                    }
                    crate::capability::CapabilityFamily::SsrfPivot => {
                        capability_matches("ssrf_pivot", req_cap)
                    }
                    crate::capability::CapabilityFamily::ArbitraryFileRead => {
                        capability_matches("file_read", req_cap)
                    }
                    crate::capability::CapabilityFamily::SqlInjection => {
                        capability_matches("sql_injection", req_cap)
                    }
                    crate::capability::CapabilityFamily::CodeExecution => {
                        capability_matches("code_execution", req_cap)
                    }
                    crate::capability::CapabilityFamily::WorkflowHandle => {
                        req_cap.to_ascii_lowercase().contains("handle")
                            || req_cap.to_ascii_lowercase().contains("token")
                    }
                    crate::capability::CapabilityFamily::ClientIdentityOrFilterBypass => {
                        let lc = req_cap.to_ascii_lowercase();
                        lc.contains("bypass")
                            || lc.contains("perimeter")
                            || lc.contains("xff")
                            || lc.contains("filter")
                            || lc.contains("ip_spoof")
                    }
                    crate::capability::CapabilityFamily::CrossTenantStateWrite => {
                        let lc = req_cap.to_ascii_lowercase();
                        lc.contains("state_write")
                            || lc.contains("cross_tenant")
                            || lc.contains("pollution")
                    }
                    crate::capability::CapabilityFamily::PathNormalizationBypass => {
                        let lc = req_cap.to_ascii_lowercase();
                        lc.contains("path") || lc.contains("traversal") || lc.contains("bypass")
                    }
                    crate::capability::CapabilityFamily::Custom(c) => {
                        capability_matches(c, req_cap)
                    }
                };
                if !family_matches_legacy {
                    return false;
                }
                let pred = crate::capability::CapabilityPredicate {
                    family: contract.family.clone(),
                    target_scope: None,
                    required_attributes: std::collections::BTreeMap::new(),
                    require_verified: false,
                };
                return contract.satisfies_predicate(
                    &pred,
                    intent_target,
                    self.credential_epoch,
                    now_ms,
                    &self.cross_origin_trust_edges,
                );
            }
            let legacy = crate::capability::LegacyTokenCompatibilityContract::from_primitive(p);
            legacy.satisfies_legacy_requirement(
                req_cap,
                intent_target,
                false,
                &self.targets,
                consolidated,
            )
        })
    }

    /// True when ALL predicates in `prereqs` are satisfied by active `CapabilityContract`s
    /// (with single-hop `CrossOriginTrustEdge` propagation) on `target` (`v4.5` Wave 2 `NextGen §6.2`).
    pub fn is_prerequisite_set_satisfied(
        &self,
        target: Option<&str>,
        prereqs: &crate::capability::PrerequisiteSet,
        force_verified: bool,
    ) -> bool {
        self.is_prerequisite_set_satisfied_at(target, prereqs, force_verified, 0)
    }

    /// Clock-aware [`Self::is_prerequisite_set_satisfied`] honoring `CapabilityContract::expires_at_ms`.
    pub fn is_prerequisite_set_satisfied_at(
        &self,
        target: Option<&str>,
        prereqs: &crate::capability::PrerequisiteSet,
        force_verified: bool,
        now_ms: u64,
    ) -> bool {
        prereqs.all_of.iter().all(|pred| {
            let mut eff_pred = pred.clone();
            if force_verified {
                eff_pred.require_verified = true;
            }
            self.capability_contracts.iter().any(|(pid, contract)| {
                let prim_alive = self
                    .primitives
                    .get(pid)
                    .is_some_and(|p| !p.invalidated && (!eff_pred.require_verified || p.verified));
                prim_alive
                    && contract.satisfies_predicate(
                        &eff_pred,
                        target,
                        self.credential_epoch,
                        now_ms,
                        &self.cross_origin_trust_edges,
                    )
            })
        })
    }

    /// Count of remaining `Untested` or `ProbedInconclusive` Tier-1 `WorkflowTransitionCoverage`
    /// perturbation edges touching `target` (`v4.5` Wave 2/3).
    pub fn untested_workflow_perturbations_for_target(&self, target: Option<&str>) -> usize {
        let Some(t) = target.map(str::trim).filter(|s| !s.is_empty() && *s != "*") else {
            return self
                .workflow_transition_coverage
                .values()
                .filter(|c| {
                    matches!(
                        c.status,
                        crate::workflow_state::TransitionCoverageStatus::Untested
                            | crate::workflow_state::TransitionCoverageStatus::ProbedInconclusive { .. }
                    )
                })
                .count();
        };
        let t_orig =
            crate::model::normalize_web_origin_url(t).unwrap_or_else(|| t.to_ascii_lowercase());
        self.workflow_transition_coverage
            .values()
            .filter(|c| {
                matches!(
                    c.status,
                    crate::workflow_state::TransitionCoverageStatus::Untested
                        | crate::workflow_state::TransitionCoverageStatus::ProbedInconclusive { .. }
                ) && (c.via_op.origin.eq_ignore_ascii_case(&t_orig)
                    || t.contains(&c.via_op.path_template))
            })
            .count()
    }

    pub fn is_workflow_stateful_operation(
        &self,
        origin: &str,
        path_template: &str,
        method: &str,
    ) -> bool {
        self.workflow_state_graphs
            .values()
            .any(|g| g.participates_in_workflow(origin, path_template, method))
    }

    pub fn is_intent_dag_ready(&self, intent: &Intent) -> bool {
        self.is_intent_dag_ready_at(intent, 0)
    }

    pub fn is_intent_dag_ready_at(&self, intent: &Intent, now_ms: u64) -> bool {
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
                        && (intent.required_capabilities.is_empty()
                            || blocker_capability.as_deref() == Some("runtime_panic_recovery"))
                    {
                        let cap_unlocked = blocker_capability.as_deref().is_some_and(|cap| {
                            self.has_satisfied_capability_for_target(
                                intent.target.as_deref(),
                                cap,
                                &consolidated,
                                now_ms,
                            )
                        });
                        if !cap_unlocked {
                            return false;
                        }
                    }
                }
                // Streaming Capability Unblocking (`v4.6.1` `VC4`):
                // When an upstream reconnaissance intent (`Explore | ModuleMap`) is actively
                // `Claimed`, do not stall downstream `Phase 2` business/file/BOLA intents for 15+
                // minutes once explicit capability prerequisites AND `>= 5` non-static API routes
                // (or the downstream target route itself) are already observed on the origin!
                Some(dep)
                    if dep.status == IntentStatus::Claimed
                        && matches!(
                            dep.kind,
                            crate::cognition::IntentKind::Explore
                                | crate::cognition::IntentKind::ModuleMap
                        )
                        && (!intent.required_capabilities.is_empty()
                            || !intent.prerequisites.is_empty())
                        && self.has_streaming_recon_route_readiness(intent, dep) => {}
                _ => return false,
            }
        }
        for req_cap in &intent.required_capabilities {
            if !self.has_satisfied_capability_for_target(
                intent.target.as_deref(),
                req_cap,
                &consolidated,
                now_ms,
            ) {
                return false;
            }
        }
        if !intent.prerequisites.is_empty()
            && !self.is_prerequisite_set_satisfied_at(
                intent.target.as_deref(),
                &intent.prerequisites,
                false,
                now_ms,
            )
        {
            return false;
        }
        true
    }

    /// True when `intent` is linked to a terminal (`Supported | Refuted | DeadEnd`) hypothesis,
    /// fills no still-open `Gap`, and is neither Operator-P0 nor a `int-seed-*` reconnaissance seed.
    pub fn is_intent_blocked_by_closed_hypothesis(&self, intent: &Intent) -> bool {
        if self.is_p0_command_or_verified_goal(intent)
            || intent.id.starts_with("int-seed-")
            || matches!(
                intent.system1_origin,
                Some(System1IntentOrigin::Tier0SeedRecon | System1IntentOrigin::EpochSurfaceRecon)
            )
        {
            return false;
        }
        let Some(ref hid) = intent.hypothesis_id else {
            return false;
        };
        let Some(hyp) = self.hypotheses.get(hid) else {
            return false;
        };
        if !matches!(
            hyp.status,
            HypothesisStatus::Supported | HypothesisStatus::Refuted | HypothesisStatus::DeadEnd
        ) {
            return false;
        }
        let has_open_gap = intent.fills_gap_ids.iter().any(|gid| {
            self.gaps
                .get(gid)
                .is_some_and(|g| g.status == GapStatus::Open)
        });
        !has_open_gap
    }

    /// True when `intent` is `Open`, within active `focus_targets`, not attached to an already-closed
    /// hypothesis without open gaps, and DAG-ready to be claimed.
    pub fn is_intent_claimable_open(&self, intent: &Intent) -> bool {
        self.is_intent_claimable_open_at(intent, 0)
    }

    pub fn is_intent_claimable_open_at(&self, intent: &Intent, now_ms: u64) -> bool {
        intent.status == IntentStatus::Open
            && !self.is_intent_out_of_focus(intent)
            && !self.is_intent_blocked_by_closed_hypothesis(intent)
            && self.is_intent_dag_ready_at(intent, now_ms)
    }

    /// Deterministic 6-band scheduler classification (`v4.2.3` `P1.5` / `v4.4` `A2` / `v4.5.1` `C3`):
    /// - Band 0 (`1000..=1100`): `Operator` command intents (or intents >=260 linked to an `Operator`-only Goal)
    /// - Band 1 (`700..=790`): Kernel-stamped System-1 graph-unblocking unlocks & bridged chains (`Runtime` + `CapabilityUnlockStrike | KernelAutoBridgedGapChain`)
    /// - Band 2 (`600..=640`): Kernel-stamped Tier-0 seed recon (`Runtime` + `Tier0SeedRecon | EpochSurfaceRecon`)
    /// - Band 3 (`357..=525`): Campaign hypothesis deep-dives (`DeepStrike | DeepDive | Verify | Chain | ProbeSynthesis`), `ActiveSyntaxOracle` `ErrorOracleFastVerify`, `AnomalyDeepStrike`, and unstamped `Runtime`
    /// - Band 4 (`202..=325`): Campaign module mapping & breadth (`ModuleMap | Explore`) plus `PassiveVerboseLeak` (`Phase3PerimeterHygiene`) `ErrorOracleFastVerify`
    /// - Band 5 (`100..=130`): Completion sweeps / census (`Runtime` + `CompletionSweep` or `fast_settlement_only` <= 45)
    pub fn intent_priority_band(&self, intent: &Intent) -> u8 {
        if self.is_p0_command_or_verified_goal(intent) {
            return 0;
        }
        if intent.created_by_role == Some(ActorRole::Runtime) {
            match intent.system1_origin {
                Some(
                    System1IntentOrigin::PerimeterCircuitBreaker
                    | System1IntentOrigin::VerifiedBypassChain
                    | System1IntentOrigin::CapabilityUnlockStrike
                    | System1IntentOrigin::KernelAutoBridgedGapChain,
                ) => return 1,
                Some(
                    System1IntentOrigin::Tier0SeedRecon | System1IntentOrigin::EpochSurfaceRecon,
                ) => return 2,
                Some(System1IntentOrigin::ErrorOracleFastVerify) => {
                    return if intent.tactical_phase == TacticalPhase::Phase3PerimeterHygiene
                        || intent.priority < 120
                    {
                        4
                    } else {
                        3
                    };
                }
                Some(System1IntentOrigin::CompletionSweep) => return 5,
                Some(System1IntentOrigin::AnomalyDeepStrike) | None => {}
            }
        } else if intent.created_by_role.is_none() {
            // Synthetic direct-struct test fallback ONLY (never reachable via `CaseStore::upsert_intent`,
            // which always stamps `created_by_role = Some(entry.actor)`).
            if intent.id.starts_with("int-cap-strike-")
                || intent.id.starts_with("int-cap-unlock-")
                || intent.id.starts_with("int-autochain-")
            {
                return 1;
            }
            if intent.id.starts_with("int-oracle-verify-") {
                return if intent.tactical_phase == TacticalPhase::Phase3PerimeterHygiene
                    || intent.priority < 120
                {
                    4
                } else {
                    3
                };
            }
            if intent.id.starts_with("int-seed-recon-")
                || intent.id.starts_with("int-origin-baseline-")
                || intent.id.starts_with("int-seed-")
            {
                return 2;
            }
            if intent.id.starts_with("int-completion-sweep-") {
                return 5;
            }
        }
        if intent.fast_settlement_only && intent.priority <= 45 {
            return 5;
        }
        // `v4.6.3` `BP3`: Promote any `IntentKind::Chain` (or explicit `source_primitive_ids`
        // chain) referencing >= 1 verified, usable, non-`AuthSession` `CapabilityContract` to Band 1
        // provided the target Origin is not `HardBlocked`, has no composition conflict, and did not
        // previously fail (`AppliedButBlocked` / `ConflictRejected`) on the same target.
        if self.intent_qualifies_for_verified_bypass_band1(intent, 0) {
            return 1;
        }
        match intent.kind {
            IntentKind::DeepStrike
            | IntentKind::DeepDive
            | IntentKind::Verify
            | IntentKind::Chain
            | IntentKind::ProbeSynthesis => 3,
            IntentKind::ModuleMap | IntentKind::Explore => 4,
        }
    }

    fn compute_campaign_graph_delta(&self, intent: &Intent) -> i64 {
        let mut delta = 0i64;

        // 1. Forward Capability Message Passing from upstream Primitives.
        for pid in &intent.source_primitive_ids {
            if let Some(prim) = self.primitives.get(pid)
                && !prim.invalidated
            {
                delta += if prim.verified { 24 } else { 14 };
            }
        }

        // 2. Backward Goal / Invariant Pull from Gaps being bridged.
        for gid in &intent.fills_gap_ids {
            if let Some(gap) = self.gaps.get(gid) {
                delta += 22;
                if gap.target_invariant_id.is_some() {
                    delta += 12;
                }
            }
        }

        // 2b. Breakthrough momentum bonus (`+35`, `v4.6.3` `BP3`) when target matches a
        //     `SurfaceBlockRecord` cracked by an active verified non-`AuthSession` capability.
        if let Some(raw_t) = intent.target.as_deref()
            && let Some(norm_orig) = self.resolve_target_in_scope_web_origin(Some(raw_t))
        {
            let target_path = raw_t
                .split_whitespace()
                .last()
                .and_then(|u| url::Url::parse(u).ok())
                .map(|u| crate::model::endpoint_path_template(u.path()));
            let has_cracked_surface = self.surface_block_records.values().any(|rec| {
                if !rec.origin.eq_ignore_ascii_case(&norm_orig) {
                    return false;
                }
                if let Some(ref tp) = target_path
                    && rec.path_template != *tp
                    && rec.path_template != "/"
                {
                    return false;
                }
                self.capability_contracts.iter().any(|(pid, cc)| {
                    cc.family != crate::capability::CapabilityFamily::AuthSession
                        && self
                            .primitives
                            .get(pid)
                            .is_some_and(|p| p.verified && !p.invalidated)
                        && cc.is_usable_at(self.credential_epoch, 0)
                        && cc.covers_origin_or_target(&norm_orig, &self.cross_origin_trust_edges)
                        && matches!(
                            (cc.effective_layer(), rec.gate_kind),
                            (
                                crate::capability::BypassLayer::AmbientPerimeter,
                                crate::model::SurfaceGateKind::IpOrRateGate
                            ) | (
                                crate::capability::BypassLayer::RoutingAndAcl,
                                crate::model::SurfaceGateKind::RoleOrAclGate
                                    | crate::model::SurfaceGateKind::AuthSessionGate
                            ) | (
                                crate::capability::BypassLayer::ParserAndFilter,
                                crate::model::SurfaceGateKind::FilterOrValidatorGate
                            )
                        )
                })
            });
            if has_cracked_surface {
                delta += 35;
            }
        }

        // 3. Kind & Escalation bonus.
        if matches!(
            intent.kind,
            IntentKind::Chain | IntentKind::ProbeSynthesis | IntentKind::DeepStrike
        ) {
            delta += 10;
        }
        if intent.escalation_tier >= 2 {
            delta += 8;
        } else if intent.escalation_tier == 1 {
            delta += 4;
        }

        // 4. Forget-Gate Decay when linked Hypothesis has stale upstream ProductModel/Invariant.
        if let Some(hid) = &intent.hypothesis_id {
            let is_stale = self
                .stale_references()
                .iter()
                .any(|s| s.owner_kind == "hypothesis" && &s.owner_id == hid);
            if is_stale {
                delta -= 20;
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
                delta -= 28;
            }
        }

        // 6. Exploration Retry Decay (prevents hammering stalled branches).
        delta -= (intent.attempt_count as i64) * 16;

        // 7. Intra-band Target Sensitivity Bonus (`Tier-S +25, Tier-A +10`).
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
            delta += 25;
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
            delta += 10;
        }

        // 8. Observable VoI signals (`v4.5` Wave 3 `Review §4.8`):
        //    - Untested Tier-1 `WorkflowTransitionCoverage` perturbations on target;
        //    - Active Hypothesis information gain (`competing_hypothesis_ids` + `1.5x` `deep_required`);
        //    - Downstream `PrerequisiteSet` / `Gap` / `Parked` intent unlock count;
        //    - Empirical-Bayes measured `Attempt.tokens_used` cost & lineage repetition penalty.
        let untested_wf = self.untested_workflow_perturbations_for_target(intent.target.as_deref());
        if untested_wf > 0 {
            delta += ((untested_wf.min(4) as i64) * 6).max(8);
        }
        if let Some(ref hid) = intent.hypothesis_id
            && let Some(hyp) = self.hypotheses.get(hid)
            && matches!(
                hyp.status,
                HypothesisStatus::Open | HypothesisStatus::Active | HypothesisStatus::Inconclusive
            )
        {
            let active_competing = self.active_competing_hypotheses_count(hyp);
            let raw_hyp_voi = 6 + (active_competing.min(4) as i64) * 5;
            delta += if hyp.deep_required {
                ((raw_hyp_voi as f64) * 1.5).round() as i64
            } else {
                raw_hyp_voi
            };
        }
        let downstream_unlocks = self.estimate_downstream_prerequisite_unlock_count(intent);
        let one_hop_bonus = ((downstream_unlocks.min(4) as i64) * 5).clamp(0, 20);
        let bwd_discount = self.compute_backward_subgoal_discount_delta(intent, 0);
        let combined_unlock_bonus = one_hop_bonus.max(bwd_discount).clamp(0, 30);
        if combined_unlock_bonus > 0 {
            delta += combined_unlock_bonus;
        }
        if !self.attempts.is_empty() {
            let exp_cost = self.estimate_intent_expected_cost(intent, intent.target.as_deref());
            if (exp_cost - 1.0).abs() > 0.05 {
                let cost_adj = if exp_cost > 1.0 {
                    -((exp_cost - 1.0) * 12.0).round() as i64
                } else {
                    ((1.0 - exp_cost) * 16.0).round() as i64
                };
                delta += cost_adj.clamp(-30, 12);
            }
        }

        // 9. Bounded JIT Frontier Information-Directed Sampling (`ids_frontier_score`, `-35..=+65`).
        delta += self.intent_ids_frontier_delta(intent);
        delta
    }

    /// Strictly non-overlapping 6-band Gated Message-Passing Best-First Search scorer (`v4.2.3` `P1.5`)
    /// with bounded intra-band wall-clock aging (`intent_wait_age_ms`).
    pub fn intent_search_score_at(&self, intent: &Intent, now_ms: u64) -> i64 {
        let wait_ms = if intent.status == IntentStatus::Open && intent.attempt_count == 0 {
            self.intent_wait_age_ms(intent, now_ms)
        } else {
            0
        };
        match self.intent_priority_band(intent) {
            0 => {
                let prio_offset = ((intent.priority.clamp(260, 500) - 260) / 4) as i64;
                let aging = ((wait_ms / 180_000) as i64 * 5).min(20);
                (1020 + prio_offset + aging).clamp(1000, 1100)
            }
            1 => {
                if intent.system1_origin == Some(System1IntentOrigin::PerimeterCircuitBreaker) {
                    return 795;
                }
                let aging = ((wait_ms / 180_000) as i64 * 5).min(30);
                match intent.system1_origin {
                    Some(System1IntentOrigin::VerifiedBypassChain) => {
                        let prio_off = ((intent.priority.clamp(160, 220) - 160) / 12) as i64;
                        (745 + prio_off + aging).clamp(745, 780)
                    }
                    Some(System1IntentOrigin::CapabilityUnlockStrike) => {
                        (760 + aging).clamp(700, 790)
                    }
                    Some(System1IntentOrigin::KernelAutoBridgedGapChain) => {
                        (740 + aging).clamp(700, 790)
                    }
                    _ if self.intent_qualifies_for_verified_bypass_band1(intent, now_ms) => {
                        let prio_off = ((intent.priority.clamp(120, 180) - 120) / 12) as i64;
                        (735 + prio_off + aging).clamp(735, 770)
                    }
                    _ => {
                        let base = if intent.id.starts_with("int-cap-strike-")
                            || intent.id.starts_with("int-cap-unlock-")
                        {
                            760
                        } else if intent.id.starts_with("int-autochain-") {
                            740
                        } else {
                            720
                        };
                        (base + aging).clamp(700, 790)
                    }
                }
            }
            2 => {
                let base = if intent.system1_origin == Some(System1IntentOrigin::EpochSurfaceRecon)
                {
                    625
                } else {
                    610
                };
                let prio_offset = ((intent.priority.clamp(60, 100) - 60) / 4) as i64;
                let aging = ((wait_ms / 180_000) as i64 * 4).min(20);
                (base + prio_offset + aging).clamp(600, 645)
            }
            3 => {
                let p_clamped = intent.priority.clamp(120, 160);
                let hint_delta = match p_clamped {
                    120..=133 => -15,
                    134..=146 => 0,
                    _ => 15,
                };
                let goal_bonus = if intent
                    .goal_id
                    .as_deref()
                    .is_some_and(|gid| self.is_active_campaign_goal(gid))
                {
                    15
                } else {
                    0
                };
                let graph_delta = self.compute_campaign_graph_delta(intent).clamp(-48, 45);
                let aging = ((wait_ms / 180_000) as i64 * 5).min(30);
                (420 + hint_delta + goal_bonus + graph_delta + aging).clamp(357, 525)
            }
            4 => {
                let p_clamped = intent.priority.clamp(80, 115);
                let hint_delta = match p_clamped {
                    80..=91 => -10,
                    92..=103 => 0,
                    _ => 10,
                };
                let goal_bonus = if intent
                    .goal_id
                    .as_deref()
                    .is_some_and(|gid| self.is_active_campaign_goal(gid))
                {
                    10
                } else {
                    0
                };
                let graph_delta = self.compute_campaign_graph_delta(intent).clamp(-48, 30);
                let aging = ((wait_ms / 180_000) as i64 * 3).min(15);
                (260 + hint_delta + goal_bonus + graph_delta + aging).clamp(202, 325)
            }
            _ => {
                let aging = ((wait_ms / 180_000) as i64 * 4).min(20);
                (110 + aging).clamp(100, 130)
            }
        }
    }

    pub fn intent_search_score(&self, intent: &Intent) -> i64 {
        let anchor_ms = self.active_clock.last_event_timestamp_ms;
        self.intent_search_score_at(intent, anchor_ms)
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
            self.effective_active_elapsed_ms(created_ms, now_ms)
        } else {
            0
        }
    }

    pub fn is_operator_only_goal(&self, goal_id: &str) -> bool {
        self.goals.get(goal_id).is_some_and(|g| {
            matches!(g.status, GoalStatus::Open | GoalStatus::InProgress)
                && g.created_by_role == Some(ActorRole::Operator)
        })
    }

    pub fn is_p0_command_or_verified_goal(&self, intent: &Intent) -> bool {
        intent.created_by_role == Some(ActorRole::Operator)
            || (intent.created_by_role.is_none()
                && (intent.priority >= 400 || intent.id.starts_with("int-op-")))
            || (intent.priority >= 260
                && intent
                    .goal_id
                    .as_deref()
                    .is_some_and(|gid| self.is_operator_only_goal(gid)))
    }

    pub fn is_bridged_chain_intent(&self, intent: &Intent) -> bool {
        (intent.created_by_role == Some(ActorRole::Runtime)
            && intent.system1_origin == Some(System1IntentOrigin::KernelAutoBridgedGapChain))
            || (intent.created_by_role.is_none() && intent.id.starts_with("int-autochain-"))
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
            let active_wait = if self.active_clock.has_intervals() {
                self.active_clock.active_elapsed_between(created_ms, now_ms)
            } else {
                now_ms.saturating_sub(created_ms)
            };
            if created_ms > 0 && active_wait >= 900_000 {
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
            .filter(|intent| {
                intent.status != IntentStatus::Open
                    || !self.is_intent_blocked_by_closed_hypothesis(intent)
            })
            .filter(|intent| self.is_intent_dag_ready_at(intent, now_ms))
            .filter(|intent| !self.is_intent_blocked_by_origin_perimeter_at(intent, now_ms))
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
            let band_a = self.intent_priority_band(a);
            let band_b = self.intent_priority_band(b);
            let starved_map_a = band_a == 4
                && matches!(a.kind, IntentKind::ModuleMap | IntentKind::Explore)
                && !is_session_mutating_intent(a)
                && self.is_target_surface_starved(a.target.as_deref());
            let starved_map_b = band_b == 4
                && matches!(b.kind, IntentKind::ModuleMap | IntentKind::Explore)
                && !is_session_mutating_intent(b)
                && self.is_target_surface_starved(b.target.as_deref());
            let eff_band_a = if starved_map_a { 3 } else { band_a };
            let eff_band_b = if starved_map_b { 3 } else { band_b };
            let p0_a = band_a == 0;
            let p0_b = band_b == 0;
            let is_rescue_a =
                a.system1_origin == Some(System1IntentOrigin::PerimeterCircuitBreaker);
            let is_rescue_b =
                b.system1_origin == Some(System1IntentOrigin::PerimeterCircuitBreaker);
            let verify_deprioritized_a =
                has_starved_business && a.kind == IntentKind::Verify && !p0_a && !is_rescue_a;
            let verify_deprioritized_b =
                has_starved_business && b.kind == IntentKind::Verify && !p0_b && !is_rescue_b;
            let phase_a = self.effective_tactical_phase(a, now_ms);
            let phase_b = self.effective_tactical_phase(b, now_ms);
            let intra_band_verified_chain_a = a.kind == IntentKind::Chain
                && !a.source_primitive_ids.is_empty()
                && a.source_primitive_ids.iter().all(|pid| {
                    self.primitives
                        .get(pid)
                        .is_some_and(|p| p.verified && !p.invalidated)
                });
            let intra_band_verified_chain_b = b.kind == IntentKind::Chain
                && !b.source_primitive_ids.is_empty()
                && b.source_primitive_ids.iter().all(|pid| {
                    self.primitives
                        .get(pid)
                        .is_some_and(|p| p.verified && !p.invalidated)
                });
            let sticky_a =
                matches!(&a.affinity, IntentAffinity::Sticky { worker_id: w } if w == worker_id);
            let sticky_b =
                matches!(&b.affinity, IntentAffinity::Sticky { worker_id: w } if w == worker_id);
            let score_a = self.intent_search_score_at(a, now_ms);
            let score_b = self.intent_search_score_at(b, now_ms);
            focus_b
                .cmp(&focus_a)
                .then_with(|| eff_band_a.cmp(&eff_band_b))
                .then_with(|| verify_deprioritized_a.cmp(&verify_deprioritized_b))
                .then_with(|| starved_map_b.cmp(&starved_map_a))
                .then_with(|| intra_band_verified_chain_b.cmp(&intra_band_verified_chain_a))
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

    pub fn pending_operator_actions_count(&self) -> usize {
        self.operator_actions
            .values()
            .filter(|item| item.status.is_pending_operator())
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

    /// Clamp campaign intent priority uniformly across `Lead`, `Strategist`, and `Worker` (`v4.2.3` `P1.5`):
    /// - `Operator` (or explicit `>= 260` on an `Operator`-created Goal): `260..=300` (or preserved `>= 260`);
    /// - `Runtime` with `system1_origin`: `190..=220` (`Tier0SeedRecon`: `60..=100`, `CompletionSweep`: `100..=120`);
    /// - `Lead / Strategist / Worker` (and unstamped `Runtime`):
    ///   - `ModuleMap | Explore` -> `80..=115` (`Phase3PerimeterHygiene` capped at `<= 110`);
    ///   - `DeepStrike | DeepDive | Verify | Chain | ProbeSynthesis` -> `120..=160` (`Phase3PerimeterHygiene` capped at `<= 110`).
    pub fn clamp_campaign_intent_priority(&self, actor: ActorRole, intent: &Intent) -> i32 {
        let is_operator_goal_p0 = intent.priority >= 260
            && intent.goal_id.as_deref().is_some_and(|gid| {
                self.goals
                    .get(gid)
                    .is_some_and(|g| g.created_by_role == Some(ActorRole::Operator))
            });
        if actor == ActorRole::Operator
            || intent.created_by_role == Some(ActorRole::Operator)
            || is_operator_goal_p0
        {
            return intent.priority.max(260);
        }
        if actor == ActorRole::Runtime && intent.system1_origin.is_some() {
            return match intent.system1_origin {
                Some(
                    System1IntentOrigin::Tier0SeedRecon | System1IntentOrigin::EpochSurfaceRecon,
                ) => intent.priority.clamp(60, 100),
                Some(System1IntentOrigin::ErrorOracleFastVerify) => {
                    if intent.tactical_phase == TacticalPhase::Phase3PerimeterHygiene
                        || intent.priority < 120
                    {
                        intent.priority.clamp(80, 115)
                    } else {
                        intent.priority.clamp(120, 160)
                    }
                }
                Some(System1IntentOrigin::PerimeterCircuitBreaker) => 245,
                Some(System1IntentOrigin::VerifiedBypassChain) => intent.priority.clamp(175, 220),
                Some(System1IntentOrigin::CompletionSweep) => intent.priority.clamp(100, 120),
                Some(_) => intent.priority.clamp(190, 220),
                None => intent.priority,
            };
        }
        if self.derive_tactical_phase(intent) == TacticalPhase::Phase3PerimeterHygiene {
            return intent.priority.clamp(80, 110);
        }
        match intent.kind {
            IntentKind::ModuleMap | IntentKind::Explore => intent.priority.clamp(80, 115),
            IntentKind::DeepStrike
            | IntentKind::DeepDive
            | IntentKind::Verify
            | IntentKind::Chain
            | IntentKind::ProbeSynthesis => intent.priority.clamp(120, 160),
        }
    }

    pub fn derive_tactical_phase(&self, intent: &Intent) -> TacticalPhase {
        if (intent.created_by_role == Some(ActorRole::Runtime)
            && matches!(
                intent.system1_origin,
                Some(System1IntentOrigin::Tier0SeedRecon | System1IntentOrigin::EpochSurfaceRecon)
            ))
            || (intent.created_by_role.is_none()
                && (intent.id.starts_with("int-seed-recon-")
                    || intent.id.starts_with("int-origin-baseline-")))
        {
            return TacticalPhase::Phase1ReconAndKeyUnlock;
        }
        if (intent.created_by_role == Some(ActorRole::Runtime)
            && intent.system1_origin == Some(System1IntentOrigin::ErrorOracleFastVerify))
            || (intent.created_by_role.is_none() && intent.id.starts_with("int-oracle-verify-"))
        {
            return intent.tactical_phase;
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
            "cors ",
            "cors-",
            "cors header",
            "access-control-allow-origin",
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
            "account takeover",
            "credential theft",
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

    pub fn active_competing_hypotheses_count(&self, hyp: &crate::cognition::Hypothesis) -> usize {
        hyp.competing_hypothesis_ids
            .iter()
            .filter(|cid| {
                *cid != &hyp.id
                    && self.hypotheses.get(*cid).is_none_or(|ch| {
                        !matches!(
                            ch.status,
                            HypothesisStatus::Supported
                                | HypothesisStatus::Refuted
                                | HypothesisStatus::DeadEnd
                        )
                    })
            })
            .count()
    }

    /// Count downstream `Gap`s, `PrerequisiteSet`-gated `BlockedEdge`s, and `Parked` intents
    /// unlocked if `intent` acquires or bridges its target capability (`v4.5` Wave 3 `Review §4.8`).
    pub fn estimate_downstream_prerequisite_unlock_count(&self, intent: &Intent) -> usize {
        let mut count = 0usize;
        for gid in &intent.fills_gap_ids {
            if self
                .gaps
                .get(gid)
                .is_some_and(|g| g.status == GapStatus::Open)
            {
                count += 1;
            }
        }
        count += self
            .intents
            .values()
            .filter(|other| {
                other.id != intent.id
                    && matches!(other.status, IntentStatus::Parked | IntentStatus::Open)
                    && other.depends_on_intent_ids.contains(&intent.id)
            })
            .count();

        let inferred_family = match intent
            .risk_area
            .as_deref()
            .and_then(crate::model::normalize_risk_area)
        {
            Some("authn_session") => Some(crate::capability::CapabilityFamily::AuthSession),
            Some("crypto_protocol") => Some(crate::capability::CapabilityFamily::RequestSigner),
            Some("ssrf") => Some(crate::capability::CapabilityFamily::SsrfPivot),
            Some("sqli") => Some(crate::capability::CapabilityFamily::SqlInjection),
            Some("cmdi") => Some(crate::capability::CapabilityFamily::CodeExecution),
            Some("path_traversal") => Some(crate::capability::CapabilityFamily::ArbitraryFileRead),
            _ => None,
        };
        if let Some(ref fam) = inferred_family {
            count += self
                .gap_prerequisites
                .iter()
                .filter(|(gid, ps)| {
                    !intent.fills_gap_ids.contains(*gid)
                        && self
                            .gaps
                            .get(*gid)
                            .is_some_and(|g| g.status == GapStatus::Open)
                        && ps.all_of.iter().any(|p| &p.family == fam)
                })
                .count();
            count += self
                .surface_prerequisites
                .iter()
                .filter(|(sk, ps)| {
                    self.blocked_edges.get(*sk).is_some_and(|e| !e.waived)
                        && ps.all_of.iter().any(|p| &p.family == fam)
                })
                .count();
            count += self
                .intents
                .values()
                .filter(|other| {
                    other.id != intent.id
                        && other.status == IntentStatus::Parked
                        && !other.depends_on_intent_ids.contains(&intent.id)
                        && other.prerequisites.all_of.iter().any(|p| &p.family == fam)
                })
                .count();
        }
        count
    }

    /// Empirical-Bayes smoothed expected token cost (`1.0` = `32,000` tokens baseline when `n == 0`)
    /// across completed `Attempt`s matching `(origin, intent.kind)` plus lineage repetition penalty (`Review §4.8`).
    pub fn estimate_intent_expected_cost(&self, intent: &Intent, origin_hint: Option<&str>) -> f64 {
        let want_origin = origin_hint
            .and_then(crate::model::normalize_web_origin_url)
            .or_else(|| {
                intent
                    .target
                    .as_deref()
                    .and_then(crate::model::normalize_web_origin_url)
            });
        let mut n = 0usize;
        let mut sum_tokens = 0u64;
        let mut same_lineage_repeats = 0usize;
        for att in self.attempts.values() {
            if !att.status.is_terminal() {
                continue;
            }
            let Some(ai) = self.intents.get(&att.intent_id) else {
                continue;
            };
            if ai.kind != intent.kind {
                continue;
            }
            let ai_orig = ai
                .target
                .as_deref()
                .and_then(crate::model::normalize_web_origin_url);
            let origin_matches = match (&want_origin, &ai_orig) {
                (Some(w), Some(a)) => w.eq_ignore_ascii_case(a),
                (None, None) => ai.target == intent.target,
                _ => false,
            };
            if !origin_matches {
                continue;
            }
            let used = if att.tokens_used.total_tokens > 0 {
                att.tokens_used.total_tokens
            } else {
                att.tokens_used
                    .prompt_tokens
                    .saturating_add(att.tokens_used.completion_tokens)
            };
            n += 1;
            sum_tokens = sum_tokens.saturating_add(used);

            let same_cell_or_target = (intent.domain_cell.is_some()
                && intent.domain_cell == ai.domain_cell)
                || (intent.domain_cell.is_none()
                    && intent.target.is_some()
                    && intent.target == ai.target);
            if att.intent_id != intent.id
                && same_cell_or_target
                && !matches!(
                    ai.settlement_verdict,
                    Some(SettlementVerdict::Broken { .. })
                )
            {
                same_lineage_repeats += 1;
            }
        }
        let eb_cost = if n == 0 {
            1.0
        } else {
            ((sum_tokens as f64 + 32_000.0) / ((n as f64 + 1.0) * 32_000.0)).clamp(0.5, 4.0)
        };
        let lineage_penalty =
            (intent.attempt_count as f64) * 0.25 + (same_lineage_repeats.min(6) as f64) * 0.20;
        (eb_cost + lineage_penalty).clamp(0.5, 5.0)
    }

    fn intent_hypothesis_voi_multiplier(&self, intent: &Intent) -> f64 {
        let mut mult = 1.0;
        if let Some(ref hid) = intent.hypothesis_id
            && let Some(hyp) = self.hypotheses.get(hid)
            && matches!(
                hyp.status,
                HypothesisStatus::Open | HypothesisStatus::Active | HypothesisStatus::Inconclusive
            )
        {
            let active_competing = self.active_competing_hypotheses_count(hyp);
            mult *= 1.0 + (active_competing.min(4) as f64) * 0.18;
            if hyp.deep_required {
                mult *= 1.5;
            }
        }
        let typed_unlocks = self.estimate_downstream_prerequisite_unlock_count(intent);
        if typed_unlocks > 0 {
            mult *= 1.0 + (typed_unlocks as f64).ln_1p() * 0.20;
        }
        mult
    }

    fn intent_ids_frontier_delta(&self, intent: &Intent) -> i64 {
        let has_untested_wf =
            self.untested_workflow_perturbations_for_target(intent.target.as_deref()) > 0;
        let has_active_hyp = intent
            .hypothesis_id
            .as_deref()
            .and_then(|hid| self.hypotheses.get(hid))
            .is_some_and(|h| {
                matches!(
                    h.status,
                    HypothesisStatus::Open
                        | HypothesisStatus::Active
                        | HypothesisStatus::Inconclusive
                )
            });
        let has_voi_extras = has_untested_wf
            || has_active_hyp
            || !self.attempts.is_empty()
            || self.estimate_downstream_prerequisite_unlock_count(intent) > 0;
        if self.penetration_ledger.is_empty()
            && self.outer_gate_classes.is_empty()
            && self.blocked_edges.is_empty()
            && self.gaps.is_empty()
            && !has_voi_extras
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
                    self.blocked_edges.values().any(|e| {
                        !e.waived
                            && !e.surface_key.starts_with("intent://")
                            && capability_matches(cap, &e.required_capability)
                    }) || self.gaps.values().any(|g| {
                        g.status == GapStatus::Open
                            && capability_matches(cap, &g.required_capability)
                    })
                });
        if self.penetration_ledger.is_empty()
            && self.outer_gate_classes.is_empty()
            && !has_active_unlock_demand
            && !has_voi_extras
        {
            return 0;
        }

        let mut candidate_keys = self.resolve_intent_penetration_keys(intent);
        if candidate_keys.is_empty()
            && (has_active_unlock_demand || has_voi_extras)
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
        let hyp_voi_mult = self.intent_hypothesis_voi_multiplier(intent);

        let mut best_delta: Option<i64> = None;
        for op_key in &candidate_keys {
            let has_lead = !intent.setup_chain.is_empty()
                || self.anomaly_leads.values().any(|l| {
                    !l.resolved
                        && l.surface_key.contains(&op_key.origin)
                        && l.surface_key.contains(&op_key.path_template)
                });
            let expected_cost =
                self.estimate_intent_expected_cost(intent, Some(op_key.origin.as_str()));
            let raw_ids = self.ids_frontier_score(
                op_key,
                intent.goal_id.as_deref(),
                unlocks_cap,
                has_lead,
                expected_cost,
            ) * hyp_voi_mult;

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
                    .filter(|e| {
                        !e.waived
                            && !e.surface_key.starts_with("intent://")
                            && capability_matches(cap, &e.required_capability)
                    })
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

        let surface_cov_level = self.evaluate_surface_coverage_level(
            &key.origin,
            &key.path_template,
            &key.method,
            &key.operation,
            None,
        );
        let is_surface_converged = matches!(
            surface_cov_level,
            crate::attempt::CoverageEvidenceLevel::RuledOut
                | crate::attempt::CoverageEvidenceLevel::NotApplicable
        ) || rec_opt
            .is_some_and(|r| r.depth == PenetrationDepth::Evaluated);

        let untested_wf = self.untested_workflow_perturbations_for_target(Some(&format!(
            "{}{}",
            key.origin, key.path_template
        )));
        let mu_impact = if is_surface_converged {
            if untested_wf > 0 {
                (0.55 + (untested_wf.min(4) as f64) * 0.10).max(0.55)
            } else {
                0.05
            }
        } else {
            let base = if is_tier_s {
                1.5
            } else if is_write {
                1.2
            } else {
                1.0
            };
            base + (untested_wf.min(4) as f64) * 0.12
        };

        let total_steps = (self.executions.len() as f64).max(1.0);
        let ucb_explore = 1.414 * ((1.0 + total_steps).ln() / (1.0 + n_eff as f64)).sqrt();
        let phi_lead = if has_lead_or_dataflow { 1.25 } else { 0.0 };
        let unclosed_suggested = rec_opt
            .map(|r| r.suggested_axes.difference(&r.evaluated_axes).count())
            .unwrap_or(0);
        let phi_suggested = if is_surface_converged {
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

    /// Resolve a raw intent `target` (origin, bare host[:port], or full endpoint URL) to its
    /// canonical `TargetSpec::WebOrigin` in `self.targets`, if present.
    pub fn resolve_target_in_scope_web_origin(&self, raw_target: Option<&str>) -> Option<String> {
        let mut raw = raw_target?.trim();
        if let Some((verb, rest)) = raw.split_once(char::is_whitespace)
            && matches!(
                verb.to_ascii_uppercase().as_str(),
                "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
            )
        {
            raw = rest.trim();
        }
        if raw.is_empty() || raw == "*" {
            return None;
        }
        // Extract `scheme://host[:port]` prefix even when `raw` carries a concrete path or `{id}` template.
        let candidate_origin = if let Some(rest) = raw
            .strip_prefix("https://")
            .map(|r| ("https://", r))
            .or_else(|| raw.strip_prefix("http://").map(|r| ("http://", r)))
        {
            let authority = rest.1.split(['/', '?', '#']).next().unwrap_or("");
            if authority.is_empty() {
                return None;
            }
            format!("{}{authority}", rest.0)
        } else {
            let authority = raw.split(['/', '?', '#']).next().unwrap_or("");
            if authority.is_empty() || !authority.contains('.') && !authority.contains(':') {
                return None;
            }
            format!("https://{authority}")
        };
        let norm_cand = crate::normalize_web_origin_url(&candidate_origin)
            .unwrap_or_else(|| candidate_origin.trim_end_matches('/').to_string());
        for t in self.targets.values() {
            if let crate::TargetSpec::WebOrigin { origin, .. } = t {
                let norm_t = crate::normalize_web_origin_url(origin)
                    .unwrap_or_else(|| origin.trim_end_matches('/').to_string());
                if norm_t.eq_ignore_ascii_case(&norm_cand) {
                    return Some(norm_t);
                }
                // Match bare host without explicit scheme against `http://` WebOrigin targets as well.
                if !raw.starts_with("http://") && !raw.starts_with("https://") {
                    let cand_host = norm_cand.strip_prefix("https://").unwrap_or(&norm_cand);
                    let target_host = norm_t
                        .strip_prefix("http://")
                        .or_else(|| norm_t.strip_prefix("https://"))
                        .unwrap_or(&norm_t);
                    if target_host.eq_ignore_ascii_case(cand_host) {
                        return Some(norm_t);
                    }
                }
            }
        }
        None
    }

    /// Count distinct `(method, path_template)` business operations on `norm_origin` that have
    /// reached `HandlerReached | Evaluated` (`exact_epoch == None` counts across all epochs).
    pub fn origin_substantive_business_op_count(
        &self,
        norm_origin: &str,
        exact_epoch: Option<u64>,
    ) -> usize {
        let mut distinct: BTreeSet<(String, String)> = BTreeSet::new();
        for rec in self.penetration_ledger.values() {
            if !rec.key.origin.eq_ignore_ascii_case(norm_origin) {
                continue;
            }
            if let Some(ep) = exact_epoch
                && rec.key.credential_epoch != ep
            {
                continue;
            }
            if !matches!(
                rec.depth,
                PenetrationDepth::HandlerReached | PenetrationDepth::Evaluated
            ) {
                continue;
            }
            if !self.is_business_operation_eligible_for_axes(&rec.key) {
                continue;
            }
            distinct.insert((
                rec.key.method.to_ascii_uppercase(),
                rec.key.path_template.clone(),
            ));
        }
        distinct.len()
    }

    /// Count distinct concrete business operations (`Unprobed..=Evaluated`) registered on
    /// `norm_origin` at `epoch` (excluding wildcard `"*"` discovery methods).
    pub fn origin_concrete_business_op_count_at_epoch(
        &self,
        norm_origin: &str,
        epoch: u64,
    ) -> usize {
        let mut distinct: BTreeSet<(String, String)> = BTreeSet::new();
        for rec in self.penetration_ledger.values() {
            if rec.key.credential_epoch != epoch
                || !rec.key.origin.eq_ignore_ascii_case(norm_origin)
                || rec.key.method == "*"
                || !self.is_business_operation_eligible_for_axes(&rec.key)
            {
                continue;
            }
            distinct.insert((
                rec.key.method.to_ascii_uppercase(),
                rec.key.path_template.clone(),
            ));
        }
        distinct.len()
    }

    /// True when `norm_origin` already achieved substantive business handler coverage (`>= 3` ops)
    /// in the immediately preceding credential epoch AND `>= 5` cumulative ops overall (`v4.3` §2.1).
    pub fn is_origin_already_substantively_mapped(&self, norm_origin: &str) -> bool {
        if self.credential_epoch < 2 {
            return false;
        }
        let prev_epoch = self.credential_epoch - 1;
        self.origin_substantive_business_op_count(norm_origin, Some(prev_epoch)) >= 3
            && self.origin_substantive_business_op_count(norm_origin, None) >= 5
    }

    /// True when `target` resolves to an in-scope `WebOrigin` that still lacks grounded business
    /// surface visibility (`< 3` cumulative `HandlerReached | Evaluated` business operations AND
    /// `< 5` cumulative substantive + current-epoch concrete discovered operations, `v4.3` §2.3).
    pub fn is_target_surface_starved(&self, target: Option<&str>) -> bool {
        let Some(norm_origin) = self.resolve_target_in_scope_web_origin(target) else {
            return false;
        };
        let substantive = self.origin_substantive_business_op_count(&norm_origin, None);
        if substantive >= 3 {
            return false;
        }
        let cur_concrete =
            self.origin_concrete_business_op_count_at_epoch(&norm_origin, self.credential_epoch);
        substantive.saturating_add(cur_concrete) < 5
    }

    /// True when a downstream `Intent` depending on an actively `Claimed` `Explore | ModuleMap`
    /// intent already has `>= 5` non-static API route templates observed on the origin, or its
    /// explicit target route path is already present in `self.endpoints` (`v4.6.1` `VC4`).
    pub fn has_streaming_recon_route_readiness(&self, intent: &Intent, dep: &Intent) -> bool {
        let origin_opt = self
            .resolve_target_in_scope_web_origin(intent.target.as_deref())
            .or_else(|| self.resolve_target_in_scope_web_origin(dep.target.as_deref()));
        let Some(norm_origin) = origin_opt else {
            return false;
        };
        if let Some(raw_target) = intent.target.as_deref()
            && let Ok(parsed) = url::Url::parse(raw_target.trim())
            && parsed.path() != "/"
            && !parsed.path().is_empty()
        {
            let tpl = crate::endpoint_path_template(parsed.path());
            let exact_key = format!("{norm_origin}{tpl}");
            if self.endpoints.contains_key(&exact_key)
                || self.endpoints.values().any(|n| {
                    n.origin.eq_ignore_ascii_case(&norm_origin)
                        && (n.path_template == tpl || n.path_template.starts_with(&tpl))
                })
            {
                return true;
            }
        }
        let non_static_routes = self
            .endpoints
            .values()
            .filter(|n| {
                n.origin.eq_ignore_ascii_case(&norm_origin)
                    && !is_static_asset_path(&n.path_template)
            })
            .count();
        non_static_routes >= 5
    }

    /// True when `intent` is a `Chain` referencing `>= 1` verified, usable, non-`AuthSession`
    /// capability without composition conflicts, `HardBlocked` origin, or prior target failures (`v4.6.3` `BP3`).
    pub fn intent_qualifies_for_verified_bypass_band1(&self, intent: &Intent, now_ms: u64) -> bool {
        if intent.kind != IntentKind::Chain || intent.source_primitive_ids.is_empty() {
            return false;
        }
        if let Some(norm_origin) = self.resolve_target_in_scope_web_origin(intent.target.as_deref())
            && self
                .origin_perimeter_states
                .get(&norm_origin)
                .is_some_and(|s| s.is_hard_blocked_at(now_ms))
        {
            return false;
        }
        let target_str = intent.target.as_deref().unwrap_or("");
        let has_verified_non_auth = intent.source_primitive_ids.iter().any(|pid| {
            self.primitives
                .get(pid)
                .is_some_and(|p| p.verified && !p.invalidated)
                && self.capability_contracts.get(pid).is_some_and(|cc| {
                    cc.family != crate::capability::CapabilityFamily::AuthSession
                        && cc.is_usable_at(self.credential_epoch, now_ms)
                })
        });
        if !has_verified_non_auth {
            return false;
        }
        if !target_str.is_empty()
            && intent
                .source_primitive_ids
                .iter()
                .all(|pid| self.has_capability_failed_on_target(pid, target_str))
        {
            return false;
        }
        let prim_ids: Vec<String> = intent.source_primitive_ids.iter().cloned().collect();
        crate::capability::check_primitive_composition_compatibility(
            &prim_ids,
            &self.primitives,
            &self.capability_contracts,
            &self.targets,
            &self.cross_origin_trust_edges,
            target_str,
            "GET",
            self.credential_epoch,
            now_ms,
        )
        .is_ok()
    }

    /// True when `intent` targets an Origin currently blocked/diagnosing/hard-blocked (or in
    /// `ProvisionalClear` for a mutating/high-risk intent), unless exempt (`v4.6.1`–`v4.6.3`).
    pub fn is_intent_blocked_by_origin_perimeter(&self, intent: &Intent) -> bool {
        self.is_intent_blocked_by_origin_perimeter_at(intent, 0)
    }

    pub fn is_intent_blocked_by_origin_perimeter_at(&self, intent: &Intent, now_ms: u64) -> bool {
        use crate::model::OriginPerimeterState;
        if intent.id.starts_with("int-perimeter-unblock-")
            || intent.system1_origin == Some(System1IntentOrigin::PerimeterCircuitBreaker)
            || self.is_p0_command_or_verified_goal(intent)
        {
            return false;
        }
        let Some(norm_origin) = self.resolve_target_in_scope_web_origin(intent.target.as_deref())
        else {
            return false;
        };
        let Some(pstate) = self.origin_perimeter_states.get(&norm_origin) else {
            return false;
        };
        if pstate.is_clear() {
            return false;
        }
        // During `ProvisionalClear`, always hold mutating/high-risk intents until 2 clean reads
        // promote the origin to `VerifiedClear` (WCP §5), even if an earlier ambient bypass exists.
        if let OriginPerimeterState::ProvisionalClear { .. } = pstate {
            let explicit_write_target = intent.target.as_deref().is_some_and(|t| {
                let up = t.trim().to_ascii_uppercase();
                up.starts_with("POST ")
                    || up.starts_with("PUT ")
                    || up.starts_with("PATCH ")
                    || up.starts_with("DELETE ")
            });
            if explicit_write_target || is_session_mutating_intent(intent) {
                return true;
            }
            return matches!(
                intent.kind,
                IntentKind::DeepStrike | IntentKind::Chain | IntentKind::ProbeSynthesis
            );
        }
        if self
            .has_active_ambient_perimeter_bypass(&norm_origin, now_ms)
            .is_some()
        {
            return false;
        }
        let has_verified_bypass_prim = intent.source_primitive_ids.iter().any(|pid| {
            self.primitives
                .get(pid)
                .is_some_and(|p| p.verified && !p.invalidated)
                && self.capability_contracts.get(pid).is_some_and(|cc| {
                    cc.is_usable_at(self.credential_epoch, now_ms)
                        && cc.family
                            == crate::capability::CapabilityFamily::ClientIdentityOrFilterBypass
                })
        });
        if has_verified_bypass_prim {
            return false;
        }
        match pstate {
            OriginPerimeterState::Clear
            | OriginPerimeterState::VerifiedClear { .. }
            | OriginPerimeterState::ProvisionalClear { .. } => false,
            OriginPerimeterState::Blocked { .. }
            | OriginPerimeterState::Diagnosing { .. }
            | OriginPerimeterState::HardBlocked { .. } => true,
        }
    }

    pub fn chained_from_finding_ids(&self, finding_id: &str) -> BTreeSet<String> {
        self.finding_chained_from
            .get(finding_id)
            .cloned()
            .unwrap_or_default()
    }
}
