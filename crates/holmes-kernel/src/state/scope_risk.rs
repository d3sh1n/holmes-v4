use std::collections::{BTreeMap, BTreeSet};

use super::CaseState;
use super::leads::clip_utf8_state;
use crate::cognition::{HypothesisStatus, Intent, StaleReference};
use crate::model::{
    ActorRole, AssetPromotionStatus, BoundaryPolicy, EndpointObservation, EndpointSignal,
    ExecutionRecord, ExecutionStatus, Finding, FindingGranularity, FindingStatus,
    MAX_RISK_COVERAGE_ENTRIES, OriginFaultSignature, RiskActionClass, RiskCoverageEntry,
    RiskCoverageOutcome, RiskTier, SandboxMode, TargetSpec, extract_single_finding_origin,
    host_matches_domain_rule, is_non_concrete_origin_target, normalize_web_origin_url,
    upsert_target_deduping_origin,
};
use crate::{MAX_CASE_TARGETS, MAX_SUMMARY_BYTES, Result, ensure, valid_text};

/// Tools whose successful, in-scope executions produce target-measured evidence (`#90`).
/// Proxied script traffic counts: it is on the wire too, under its own label.
fn is_target_measurement_tool(tool: &str, actor: ActorRole) -> bool {
    actor == ActorRole::Verifier
        || matches!(tool, "http_request" | "http_batch" | "browser_render")
        || tool.starts_with("proxy")
}

impl CaseState {
    /// True if any declared `DomainWildcard` target explicitly excludes `host`.
    pub fn is_host_excluded(&self, host: &str) -> bool {
        self.targets
            .values()
            .any(|target| target.excludes_host(host))
    }

    /// True if a candidate target's primary host is explicitly excluded by out-of-scope rules.
    pub fn is_target_excluded(&self, target: &TargetSpec) -> bool {
        target
            .primary_host()
            .is_some_and(|h| self.is_host_excluded(&h))
    }

    /// Check whether `(host, port)` matches any declared network target in scope
    /// and is not blocked by an explicit exclusion rule.
    pub fn is_network_in_scope(&self, host: &str, port: Option<u16>) -> bool {
        !self.is_host_excluded(host)
            && self
                .targets
                .values()
                .any(|target| target.matches_network(host, port))
    }

    /// Pure helper computing `(next_targets, next_suppressed_target_keys)` for `TargetsUpdated`
    /// so `CaseStore::update_targets` / `update_targets_latest` can short-circuit idempotent
    /// `[ProgramSync]` / duplicate updates without appending redundant ledger events (`#100` Item 5).
    pub(crate) fn compute_targets_update(
        &self,
        add: &[TargetSpec],
        remove_keys: &[String],
        reason: &str,
        is_replay: bool,
    ) -> Result<(BTreeMap<String, TargetSpec>, BTreeSet<String>)> {
        ensure(valid_text(reason, MAX_SUMMARY_BYTES), "reason is required")?;
        ensure(
            !add.is_empty() || !remove_keys.is_empty(),
            "targets_updated must add or remove at least one target",
        )?;
        let mut next = self.targets.clone();
        let mut next_suppressed = self.suppressed_target_keys.clone();
        let is_program_sync = reason.starts_with("[ProgramSync]");
        for key in remove_keys {
            next.remove(key);
            next_suppressed.insert(key.clone());
            // Also normalize legacy bracketed IPv6 HostPort keys (`[::1]:8080` -> `::1:8080`, `#74.3`).
            let norm_key = if let Some(rest) = key.strip_prefix('[')
                && let Some((ipv6, after)) = rest.split_once(']')
            {
                format!("{}{}", ipv6.to_ascii_lowercase(), after)
            } else {
                key.trim().to_ascii_lowercase()
            };
            if norm_key != *key {
                next.remove(&norm_key);
                next_suppressed.insert(norm_key);
            }
        }
        for raw_target in add {
            let target = if is_replay {
                raw_target.normalize_for_replay()
            } else {
                let norm = raw_target.clone().normalize_user_input();
                norm.validate()?;
                norm
            };
            let raw_key = target.canonical_key();
            let (eff_key, _) = upsert_target_deduping_origin(&mut next, target);
            if !is_program_sync {
                next_suppressed.remove(&raw_key);
                next_suppressed.remove(&eff_key);
            }
        }
        ensure(
            (is_replay || !next.is_empty()) && next.len() <= MAX_CASE_TARGETS,
            "Case must keep between 1 and 256 targets",
        )?;
        Ok((next, next_suppressed))
    }

    /// True when `raw_focus` narrows or selects within already-authorized `CaseState.targets`
    /// (`#100` Item 5: `set_focus_targets` can NEVER expand Case Scope).
    pub fn is_focus_target_within_scope(&self, raw_focus: &str) -> bool {
        let ft = raw_focus.trim();
        if ft.is_empty() {
            return false;
        }
        if self.targets.iter().any(|(k, t)| {
            k.eq_ignore_ascii_case(ft)
                || t.display_label().eq_ignore_ascii_case(ft)
                || match t {
                    TargetSpec::Organization { id, name, .. } => {
                        id.eq_ignore_ascii_case(ft) || name.eq_ignore_ascii_case(ft)
                    }
                    TargetSpec::RepoPath { id, .. }
                    | TargetSpec::BinaryFile { id, .. }
                    | TargetSpec::ContainerLab { id, .. } => id.eq_ignore_ascii_case(ft),
                    _ => false,
                }
        }) {
            return true;
        }
        if let Some((repo_id, _)) = crate::projection::parse_repo_target_atom(ft)
            && self.targets.values().any(|t| match t {
                TargetSpec::RepoPath { id, .. } => id.eq_ignore_ascii_case(repo_id),
                _ => false,
            })
        {
            return true;
        }
        let stripped = ft
            .strip_prefix("domain:")
            .or_else(|| ft.strip_prefix("web:"))
            .or_else(|| ft.strip_prefix("host:"))
            .unwrap_or(ft)
            .trim();
        if let Some(suffix) = stripped.to_ascii_lowercase().strip_prefix("*.") {
            if suffix.is_empty() {
                return false;
            }
            return self.targets.values().any(|t| match t {
                TargetSpec::DomainWildcard {
                    pattern,
                    exclude_hosts,
                    ..
                } => {
                    host_matches_domain_rule(suffix, pattern)
                        && !exclude_hosts
                            .iter()
                            .any(|ex| host_matches_domain_rule(suffix, ex))
                }
                _ => false,
            });
        }
        if let Some((host, explicit_port, default_port)) = parse_focus_network_endpoint(stripped) {
            return self.is_network_in_scope(&host, explicit_port.or(default_port));
        }
        false
    }

    /// True when `candidate_target` matches at least one entry in `self.focus_targets`
    /// (or when `self.focus_targets` is empty).
    fn matches_single_focus_target_atom(&self, candidate_atom: &str) -> bool {
        let cand = crate::projection::normalize_target_spec_atom(candidate_atom);
        if cand.is_empty() {
            return false;
        }
        let cand_stripped = cand
            .strip_prefix("domain:")
            .or_else(|| cand.strip_prefix("web:"))
            .or_else(|| cand.strip_prefix("host:"))
            .or_else(|| cand.strip_prefix("origin:"))
            .unwrap_or(cand)
            .trim()
            .trim_end_matches('/');
        let cand_endpoint = parse_focus_network_endpoint(cand_stripped);

        for raw_ft in &self.focus_targets {
            let ft = crate::projection::normalize_target_spec_atom(raw_ft);
            if ft.is_empty() {
                continue;
            }
            if ft.eq_ignore_ascii_case(cand) || ft.eq_ignore_ascii_case(cand_stripped) {
                return true;
            }
            let ft_stripped = ft
                .strip_prefix("domain:")
                .or_else(|| ft.strip_prefix("web:"))
                .or_else(|| ft.strip_prefix("host:"))
                .or_else(|| ft.strip_prefix("origin:"))
                .unwrap_or(ft)
                .trim()
                .trim_end_matches('/');
            if ft_stripped.eq_ignore_ascii_case(cand_stripped) {
                return true;
            }
            if let (Some((fid, frel)), Some((cid, crel))) = (
                crate::projection::parse_repo_target_atom(ft),
                crate::projection::parse_repo_target_atom(cand),
            ) {
                if cid.eq_ignore_ascii_case(fid)
                    && crate::projection::lens::repo_rel_path_within(crel, frel)
                {
                    return true;
                }
                continue;
            }
            let ft_lc = ft_stripped.to_ascii_lowercase();
            if ft_lc.starts_with("*.") {
                if let Some(cand_suffix) = cand_stripped.to_ascii_lowercase().strip_prefix("*.") {
                    if host_matches_domain_rule(cand_suffix, &ft_lc) {
                        return true;
                    }
                } else if let Some((ref ch, _, _)) = cand_endpoint
                    && host_matches_domain_rule(ch, &ft_lc)
                {
                    return true;
                }
                continue;
            }
            if let (Some((fh, f_exp_port, _)), Some((ch, c_exp_port, _))) = (
                parse_focus_network_endpoint(ft_stripped),
                cand_endpoint.as_ref(),
            ) && &fh == ch
                && match (f_exp_port, *c_exp_port) {
                    (Some(fp), Some(cp)) => fp == cp,
                    _ => true,
                }
            {
                return true;
            }
        }
        false
    }

    pub fn matches_focus_targets(&self, candidate_target: &str) -> bool {
        if self.focus_targets.is_empty() {
            return true;
        }
        let atoms = crate::projection::split_target_spec_atoms(candidate_target);
        if atoms.is_empty() {
            return false;
        }
        atoms
            .into_iter()
            .any(|atom| self.matches_single_focus_target_atom(atom))
    }

    /// True when `spec` belongs to `self.focus_targets` (used by `ProgramSync` so focused Cases
    /// do not auto-import unfocused sibling targets from their parent `AssetProgram`).
    pub fn is_target_spec_in_focus(&self, spec: &TargetSpec) -> bool {
        if self.focus_targets.is_empty() {
            return true;
        }
        self.matches_focus_targets(&spec.canonical_key())
            || self.matches_focus_targets(&spec.display_label())
            || spec
                .primary_host()
                .is_some_and(|h| self.matches_focus_targets(&h))
    }

    /// True when `self.focus_targets` is non-empty AND `raw_target` carries a concrete target
    /// (`host` / `origin` / specific asset) that falls outside `self.focus_targets`.
    pub fn is_target_str_out_of_focus(&self, raw_target: &str) -> bool {
        if self.focus_targets.is_empty() {
            return false;
        }
        let raw_t = raw_target.trim();
        if raw_t.is_empty() {
            return false;
        }
        if self.matches_focus_targets(raw_t) {
            return false;
        }
        let atoms = crate::projection::split_target_spec_atoms(raw_t);
        if atoms.is_empty() {
            return false;
        }
        let any_broad_in_focus = atoms.into_iter().any(|atom| {
            let norm = crate::projection::normalize_target_spec_atom(atom);
            let lc = norm.to_ascii_lowercase();
            if lc.is_empty() || lc == "*" || lc.starts_with("org:") {
                return true;
            }
            let stripped_wc = lc.strip_prefix("domain:").unwrap_or(&lc);
            if stripped_wc.starts_with("*.") {
                // A broad parent wildcard (e.g. `*.example.com`) that covers at least one focus target
                // is non-concrete rather than an out-of-focus sibling; an unrelated wildcard (`*.other.com`)
                // is out-of-focus.
                return self.focus_targets.iter().any(|ft| {
                    let ft_s = crate::projection::normalize_target_spec_atom(ft);
                    let ft_s = ft_s
                        .strip_prefix("domain:")
                        .or_else(|| ft_s.strip_prefix("web:"))
                        .or_else(|| ft_s.strip_prefix("host:"))
                        .or_else(|| ft_s.strip_prefix("origin:"))
                        .unwrap_or(ft_s);
                    if let Some(sub) = ft_s.to_ascii_lowercase().strip_prefix("*.") {
                        host_matches_domain_rule(sub, stripped_wc)
                    } else if let Some((fh, _, _)) = parse_focus_network_endpoint(ft_s) {
                        host_matches_domain_rule(&fh, stripped_wc)
                    } else {
                        false
                    }
                });
            }
            false
        });
        !any_broad_in_focus
    }

    /// True when `self.focus_targets` is non-empty AND `intent` carries a concrete target
    /// (`host` / `origin` / specific asset) that falls outside `self.focus_targets` (`#100` Item 5).
    ///
    /// Exemption: parent-Program SSO / `auth_session` unblocker intents whose target is in
    /// authorized Case Scope AND either (a) yields a capability currently blocking a `Parked`
    /// in-focus intent or open `Gap`, or (b) verifies/mints an unverified `auth_session` primitive
    /// registered on that exact in-scope origin, remain claimable so cross-origin SSO/token
    /// issuance can unblock focused targets.
    pub fn is_intent_out_of_focus(&self, intent: &Intent) -> bool {
        let Some(raw_t) = intent.target.as_deref() else {
            return false;
        };
        if !self.is_target_str_out_of_focus(raw_t) {
            return false;
        }
        if self.is_in_scope_prerequisite_unblocker(intent, raw_t) {
            return false;
        }
        true
    }

    fn is_in_scope_prerequisite_unblocker(&self, intent: &Intent, raw_target: &str) -> bool {
        let target_origins = crate::extract_target_web_origins(raw_target);
        if target_origins.is_empty() {
            return false;
        }
        let all_in_scope = target_origins.iter().all(|orig| {
            url::Url::parse(orig).ok().is_some_and(|u| {
                u.host_str()
                    .is_some_and(|h| self.is_network_in_scope(h, u.port_or_known_default()))
            })
        });
        if !all_in_scope {
            return false;
        }

        fn yield_family_token(fam: &crate::CapabilityFamily) -> &str {
            match fam {
                crate::CapabilityFamily::AuthSession => "auth_session",
                crate::CapabilityFamily::AdminPrivilege => "admin_privilege",
                crate::CapabilityFamily::RequestSigner => "request_signer",
                crate::CapabilityFamily::CipherInfoLeak => "cipher_info_leak",
                crate::CapabilityFamily::SsrfPivot => "ssrf_pivot",
                crate::CapabilityFamily::ArbitraryFileRead => "arbitrary_file_read",
                crate::CapabilityFamily::SqlInjection => "sql_injection",
                crate::CapabilityFamily::CodeExecution => "code_execution",
                crate::CapabilityFamily::WorkflowHandle => "workflow_handle",
                crate::CapabilityFamily::ClientIdentityOrFilterBypass => "filter_bypass",
                crate::CapabilityFamily::CrossTenantStateWrite => "cross_tenant_state_write",
                crate::CapabilityFamily::PathNormalizationBypass => "path_normalization_bypass",
                crate::CapabilityFamily::Custom(s) => s.as_str(),
            }
        }

        // (a) `expected_yields` produces a capability needed by an in-focus `Parked` intent or open `Gap`.
        if !intent.expected_yields.is_empty() {
            let unblocks_parked_focus = self.intents.values().any(|other| {
                other.id != intent.id
                    && other.status == crate::IntentStatus::Parked
                    && other
                        .target
                        .as_deref()
                        .is_none_or(|ot| !self.is_target_str_out_of_focus(ot))
                    && other.required_capabilities.iter().any(|req_cap| {
                        intent.expected_yields.iter().any(|y| {
                            crate::cognition::capability_matches(
                                yield_family_token(&y.family),
                                req_cap,
                            )
                        })
                    })
            });
            let unblocks_open_gap = self.gaps.values().any(|g| {
                g.status == crate::GapStatus::Open
                    && intent.expected_yields.iter().any(|y| {
                        crate::cognition::capability_matches(
                            yield_family_token(&y.family),
                            &g.required_capability,
                        )
                    })
            });
            if unblocks_parked_focus || unblocks_open_gap {
                return true;
            }
        }

        // (b) Verifying or activating an unverified `auth_session` primitive pinned to this SSO/console origin.
        let targets_unverified_auth_origin = self.primitives.values().any(|p| {
            !p.verified
                && !p.invalidated
                && crate::cognition::capability_matches(&p.kind, "auth_session")
                && crate::extract_target_web_origins(&p.target)
                    .iter()
                    .any(|po| target_origins.contains(po))
        });
        if targets_unverified_auth_origin
            && (intent.risk_area.as_deref() == Some("authn_session")
                || intent.expected_yields.iter().any(|y| {
                    crate::cognition::capability_matches(
                        yield_family_token(&y.family),
                        "auth_session",
                    )
                })
                || (matches!(
                    intent.created_by_role,
                    Some(ActorRole::Lead | ActorRole::Operator)
                ) && matches!(
                    intent.kind,
                    crate::IntentKind::Verify | crate::IntentKind::Explore
                )))
        {
            return true;
        }

        false
    }

    /// True when `intent` explicitly targets one of `self.focus_targets`.
    pub fn is_intent_in_primary_focus(&self, intent: &Intent) -> bool {
        if self.focus_targets.is_empty() {
            return true;
        }
        intent
            .target
            .as_deref()
            .map(str::trim)
            .is_some_and(|t| !t.is_empty() && self.matches_focus_targets(t))
    }

    /// Effective Risk Gate #1 tier with the `#90` / `#100` intel-ingestion fallback: after external
    /// intel has been read on this Case, mutating requests and credential use need Operator
    /// approval again unless the Operator accepted that risk explicitly OR approved a matching
    /// pattern AFTER external intel was ingested (`post_intel_approved_patterns`).
    pub fn evaluate_risk(&self, class: RiskActionClass, pattern_key: Option<&str>) -> RiskTier {
        let tier = self.policy.evaluate_risk(class, pattern_key);
        if self.policy.ignore_risk_approvals {
            return tier;
        }
        let post_intel_pattern_approved = pattern_key.is_some_and(|key| {
            BoundaryPolicy::matches_pattern_set(&self.post_intel_approved_patterns, key)
        });
        if tier == RiskTier::Auto
            && self.has_ingested_external_intel
            && !self.policy.web_intel.allow_auto_write_after_intel
            && !post_intel_pattern_approved
            && matches!(
                class,
                RiskActionClass::NetworkWrite | RiskActionClass::CredentialUse
            )
        {
            RiskTier::Approve
        } else {
            tier
        }
    }

    /// True when `(actor_id, intent_id)` has directly ingested or been tainted by external web intel
    /// (`#94` Item 1 / `#100` Item 1), falling back to `has_ingested_external_intel` ONLY for pre-`#94`
    /// ledgers where both taint sets are empty.
    pub fn is_actor_or_intent_intel_tainted(
        &self,
        actor_id: &str,
        intent_id: Option<&str>,
    ) -> bool {
        self.is_context_intel_tainted(actor_id, intent_id)
    }

    /// Scoped Risk Gate #1 evaluation (`#100` Item 1):
    /// - `Operator` or `ignore_risk_approvals` -> `self.policy.evaluate_risk(class, pattern_key)`
    /// - Untainted `(actor_id, intent_id)` -> `self.policy.evaluate_risk(class, pattern_key)` directly
    ///   (parallel Workers on untainted intents suffer zero collateral damage!)
    /// - Tainted `(actor_id, intent_id)` -> applies `#90` `NetworkWrite | CredentialUse` fallback ONLY
    ///   when `!allow_auto_write_after_intel` AND `pattern_key` does NOT match `post_intel_approved_patterns`!
    pub fn evaluate_risk_for(
        &self,
        actor: ActorRole,
        actor_id: &str,
        intent_id: Option<&str>,
        class: RiskActionClass,
        pattern_key: Option<&str>,
    ) -> RiskTier {
        let tier = self.policy.evaluate_risk(class, pattern_key);
        if actor == ActorRole::Operator || self.policy.ignore_risk_approvals {
            return tier;
        }
        let tainted = self.is_actor_intent_context_tainted(actor, actor_id, intent_id);
        if !tainted {
            return tier;
        }
        let post_intel_pattern_approved = pattern_key.is_some_and(|k| {
            BoundaryPolicy::matches_pattern_set(&self.post_intel_approved_patterns, k)
        });
        if tier == RiskTier::Auto
            && !self.policy.web_intel.allow_auto_write_after_intel
            && !post_intel_pattern_approved
            && matches!(
                class,
                RiskActionClass::NetworkWrite | RiskActionClass::CredentialUse
            )
        {
            RiskTier::Approve
        } else {
            tier
        }
    }

    /// True when `(actor_id, intent_id)` has directly ingested or been tainted by external web intel (`#94` Item 1).
    pub fn is_context_intel_tainted(&self, actor_id: &str, intent_id: Option<&str>) -> bool {
        let actor_hit =
            !actor_id.trim().is_empty() && self.intel_tainted_actors.contains(actor_id.trim());
        let intent_hit = intent_id
            .map(str::trim)
            .is_some_and(|iid| !iid.is_empty() && self.intel_tainted_intents.contains(iid));
        if actor_hit || intent_hit {
            return true;
        }
        // Fallback when `has_ingested_external_intel` was set synthetically without per-actor tracking.
        self.has_ingested_external_intel
            && self.intel_tainted_actors.is_empty()
            && self.intel_tainted_intents.is_empty()
    }

    /// Role-aware `#102` context taint check:
    /// - Swarm `ActorRole::Worker` starts every `Intent` with a brand-new blank LLM context window,
    ///   so when a non-empty `intent_id` is supplied, taint is scoped strictly to that `intent_id`
    ///   (plus the legacy synthetic fallback when both taint sets are empty) rather than permanently
    ///   blocking a reused `worker-*` slot across future untainted intents.
    /// - Persistent-session roles (e.g. `ActorRole::Lead`) or calls with `None`/empty `intent_id`
    ///   continue checking `is_context_intel_tainted(actor_id, intent_id)`.
    pub fn is_actor_intent_context_tainted(
        &self,
        actor: ActorRole,
        actor_id: &str,
        intent_id: Option<&str>,
    ) -> bool {
        if actor == ActorRole::Worker
            && let Some(iid) = intent_id.map(str::trim).filter(|s| !s.is_empty())
        {
            if self.intel_tainted_intents.contains(iid) {
                return true;
            }
            return self.has_ingested_external_intel
                && self.intel_tainted_actors.is_empty()
                && self.intel_tainted_intents.is_empty();
        }
        self.is_context_intel_tainted(actor_id, intent_id)
    }

    /// Scoped `#90` / `#94` / `#102` host-side execution gate: blocks `shell_exec` / `crystallize_tool`
    /// ONLY for contexts tainted by external web intel, leaving Swarm Workers on untainted intents
    /// (including reused `worker-*` slots from earlier intents) unblocked!
    pub fn web_intel_exec_gate_active_for(
        &self,
        actor: ActorRole,
        actor_id: &str,
        intent_id: Option<&str>,
    ) -> bool {
        if actor == ActorRole::Operator
            || self.policy.web_intel.allow_local_exec_after_intel
            || self.policy.ignore_risk_approvals
            || !self.is_actor_intent_context_tainted(actor, actor_id, intent_id)
        {
            return false;
        }
        match self.policy.sandbox {
            SandboxMode::LocalWorkspace => true,
            SandboxMode::Docker {
                network_enabled, ..
            } => network_enabled,
        }
    }

    /// True while the `#90` host-side execution gate is in force: external intel has been
    /// ingested and the sandbox can reach the network from the Operator's own machine (a
    /// `LocalWorkspace`, or a Docker sandbox with networking on), so untrusted PoC code must
    /// not run there without an explicit risk acceptance.
    pub fn web_intel_exec_gate_active(&self) -> bool {
        if !self.has_ingested_external_intel
            || self.policy.web_intel.allow_local_exec_after_intel
            || self.policy.ignore_risk_approvals
        {
            return false;
        }
        match self.policy.sandbox {
            SandboxMode::LocalWorkspace => true,
            SandboxMode::Docker {
                network_enabled, ..
            } => network_enabled,
        }
    }

    /// True when a URL is a cross-host redirect target granted earlier by `web_fetch`.
    pub fn is_derived_intel_url(&self, url: &str) -> bool {
        crate::canonical_intel_url(url)
            .is_some_and(|key| self.derived_intel_fetch_urls.contains(&key))
    }

    /// True when `(origin, status, body_len)` hits a calibrated or auto-clustered uniform fault
    /// signature (`OriginResponseBaseline` / `Soft500`, `#94` Item 9, widened for v4.1 soft-`200`).
    pub fn matches_origin_fault_baseline(&self, origin: &str, status: u16, body_len: u64) -> bool {
        let norm_origin =
            normalize_web_origin_url(origin).unwrap_or_else(|| origin.trim().to_string());
        self.origin_fault_baselines
            .get(&norm_origin)
            .is_some_and(|sigs| {
                sigs.iter().any(|s| {
                    if s.status != status {
                        return false;
                    }
                    if (200..300).contains(&status) {
                        // Soft-200 baselines require an exact body_len match (when > 0) when
                        // evaluated without body content, so arbitrary healthy 200 responses
                        // are never poisoned by a `body_len == 0` fingerprint-only baseline.
                        s.body_len > 0 && s.body_len == body_len
                    } else {
                        s.body_len == 0 || s.body_len == body_len
                    }
                })
            })
    }

    pub fn matches_origin_fault_baseline_with_body(
        &self,
        origin: &str,
        status: u16,
        body_len: u64,
        body_preview: Option<&str>,
    ) -> bool {
        if self.matches_origin_fault_baseline(origin, status, body_len) {
            return true;
        }
        let Some(body) = body_preview.filter(|b| !b.is_empty()) else {
            return false;
        };
        let norm_origin =
            normalize_web_origin_url(origin).unwrap_or_else(|| origin.trim().to_string());
        self.origin_fault_baselines
            .get(&norm_origin)
            .is_some_and(|sigs| {
                sigs.iter().any(|s| {
                    s.status == status
                        && !s.body_fingerprint.is_empty()
                        && !s.body_fingerprint.starts_with("calibrated:")
                        && !s.body_fingerprint.starts_with("auto:")
                        && body.contains(&s.body_fingerprint)
                })
            })
    }

    pub(super) fn classify_and_cluster_origin_fault(
        &mut self,
        obs: &EndpointObservation,
    ) -> EndpointObservation {
        let Some(status) = obs.status else {
            return obs.clone();
        };
        if status < 500 {
            return obs.clone();
        }
        let norm_origin =
            normalize_web_origin_url(&obs.origin).unwrap_or_else(|| obs.origin.trim().to_string());
        if obs.on_wire && obs.body_len > 0 {
            let cluster_key = (norm_origin.clone(), status, obs.body_len);
            if self.origin_5xx_clusters.contains_key(&cluster_key)
                || self.origin_5xx_clusters.len() < 512
            {
                let paths = self.origin_5xx_clusters.entry(cluster_key).or_default();
                if paths.len() < 16 {
                    paths.insert(obs.path.clone());
                }
                if paths.len() >= 3 {
                    let sample_copy = paths.clone();
                    let sigs = self
                        .origin_fault_baselines
                        .entry(norm_origin.clone())
                        .or_default();
                    if let Some(existing_sig) = sigs
                        .iter_mut()
                        .find(|s| s.status == status && s.body_len == obs.body_len)
                    {
                        for sp in sample_copy {
                            if existing_sig.sample_paths.len() < 16 {
                                existing_sig.sample_paths.insert(sp);
                            }
                        }
                    } else if sigs.len() < 32 {
                        sigs.push(OriginFaultSignature {
                            origin: norm_origin.clone(),
                            status,
                            body_len: obs.body_len,
                            body_fingerprint: format!("auto:{status}:{}", obs.body_len),
                            sample_paths: sample_copy,
                            calibrated_by_ai: false,
                            note: Some(format!(
                                "Auto-clustered uniform HTTP {status} ({}B) across >=3 distinct paths",
                                obs.body_len
                            )),
                        });
                    }
                    // Retroactively upgrade matching `ServerError` observations on the same origin.
                    for node in self.endpoints.values_mut() {
                        if node.origin == norm_origin {
                            for mc in node.methods.values_mut() {
                                for vc in mc.vectors.values_mut() {
                                    for ro in vc.roles.values_mut() {
                                        if ro.status == Some(status)
                                            && ro.last_body_len == obs.body_len
                                            && ro.signal == EndpointSignal::ServerError
                                        {
                                            ro.signal = EndpointSignal::Soft500;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        if self.matches_origin_fault_baseline(&norm_origin, status, obs.body_len)
            && !matches!(
                obs.signal,
                EndpointSignal::Denied | EndpointSignal::WafBlock
            )
        {
            let mut next = obs.clone();
            next.signal = EndpointSignal::Soft500;
            return next;
        }
        obs.clone()
    }

    pub(super) fn auto_record_finding_risk_coverage(
        &mut self,
        finding: &Finding,
        actor_id: &str,
        revision: u64,
    ) {
        if is_non_concrete_origin_target(&finding.target) {
            return;
        }
        let is_cors = finding
            .cwe
            .as_deref()
            .is_some_and(|c| c.trim().eq_ignore_ascii_case("CWE-942"))
            || finding.root_cause_key.as_deref().is_some_and(|k| {
                let lc = k.to_ascii_lowercase();
                lc.contains("#cors") || lc.contains("#cwe-942")
            });
        let primary_area = if is_cors {
            "cors_misconfig"
        } else {
            finding.class.mapped_risk_areas()[0]
        };

        let mut surfaces = finding.covered_concrete_operation_surfaces();
        if finding.granularity != FindingGranularity::EndpointLogic
            && let Some(ref rck) = finding.root_cause_key
            && let Some((url_part, _)) = rck.split_once('#')
            && valid_text(url_part, 256)
            && !url_part.contains('#')
        {
            surfaces.insert(url_part.to_string());
        }
        if surfaces.is_empty()
            && let Some(orig) = extract_single_finding_origin(finding)
        {
            surfaces.insert(orig);
        }

        let sample_arts: std::collections::BTreeSet<String> =
            finding.artifact_hashes.iter().take(8).cloned().collect();
        for surface_key in surfaces {
            if !valid_text(&surface_key, 256) || surface_key.contains('#') {
                continue;
            }
            let cov = RiskCoverageEntry {
                surface_key,
                risk_area: primary_area.to_string(),
                outcome: RiskCoverageOutcome::Reported,
                reason: clip_utf8_state(&finding.title, MAX_SUMMARY_BYTES),
                artifact_hashes: sample_arts.clone(),
                finding_id: Some(finding.id.clone()),
                owner_control_artifact_hash: None,
                readback_artifact_hash: None,
                inferred_guard_mechanism: None,
                recorded_by: actor_id.to_string(),
                updated_at_revision: revision,
            };
            let key = cov.canonical_key();
            if self.risk_coverage.contains_key(&key)
                || self.risk_coverage.len() < MAX_RISK_COVERAGE_ENTRIES
            {
                self.risk_coverage.insert(key, cov.clone());
                self.fold_risk_coverage_into_penetration_axes(&cov);
            }
        }
    }

    /// True when at least one non-`Rejected` active `Finding` covers the concrete `(origin, path_template)`
    /// (and method, if specified) of `surface_key` under `risk_area` (`v4.2.3` `P0.1`).
    /// Never treats a bare-origin `surface_key` or bare-origin `Finding` as locking unrelated endpoints.
    pub fn has_active_finding_covering_risk_surface(
        &self,
        surface_key: &str,
        risk_area: &str,
    ) -> bool {
        let Some((q_method, q_orig, q_pt)) = parse_concrete_surface_key_triplet(surface_key) else {
            return false;
        };
        let norm_area = crate::model::normalize_risk_area(risk_area)
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| risk_area.trim().to_ascii_lowercase().replace('-', "_"));

        self.findings.values().any(|f| {
            if f.status == FindingStatus::Rejected {
                return false;
            }
            let is_cors_finding = f
                .cwe
                .as_deref()
                .is_some_and(|c| c.trim().eq_ignore_ascii_case("CWE-942"))
                || f.root_cause_key.as_deref().is_some_and(|k| {
                    let lc = k.to_ascii_lowercase();
                    lc.contains("#cors") || lc.contains("#cwe-942")
                });
            let area_matches = f.class.matches_risk_area(risk_area)
                || (norm_area == "cors_misconfig" && is_cors_finding);
            if !area_matches {
                return false;
            }
            f.covered_concrete_operation_surfaces()
                .iter()
                .filter_map(|sk| parse_concrete_surface_key_triplet(sk))
                .any(|(f_method, f_orig, f_pt)| {
                    if !f_orig.eq_ignore_ascii_case(&q_orig) || f_pt != q_pt {
                        return false;
                    }
                    match (q_method.as_deref(), f_method.as_deref()) {
                        (_, Some("*")) | (Some("*"), _) | (None, _) | (_, None) => true,
                        (Some(qm), Some(fm)) => qm.eq_ignore_ascii_case(fm),
                    }
                })
        })
    }

    /// Fold the `#90` / `#94` intel counters, scoped taint sets, proxy-correlated target-evidence
    /// index, and fetch permissions carried by one execution record.
    pub(super) fn fold_intel_execution(&mut self, record: &ExecutionRecord, actor: ActorRole) {
        let is_intel_tool = matches!(
            record.tool.as_str(),
            crate::WEB_SEARCH_TOOL | crate::WEB_FETCH_TOOL
        );
        if record.status == ExecutionStatus::Succeeded {
            match record.tool.as_str() {
                crate::WEB_SEARCH_TOOL => {
                    self.web_searches_used = self.web_searches_used.saturating_add(1);
                }
                crate::WEB_FETCH_TOOL => {
                    self.web_fetches_used = self.web_fetches_used.saturating_add(1);
                }
                _ => {}
            }
            if is_intel_tool {
                self.has_ingested_external_intel = true;
                let aid = record.actor_id.trim();
                if !aid.is_empty() {
                    self.intel_tainted_actors.insert(aid.to_string());
                }
                if let Some(iid) = record
                    .intent_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    self.intel_tainted_intents.insert(iid.to_string());
                }
            }
            let in_scope = record
                .target
                .as_deref()
                .is_some_and(|t| self.execution_target_in_scope(t))
                || record
                    .endpoint
                    .as_ref()
                    .and_then(|obs| url::Url::parse(&obs.origin).ok())
                    .and_then(|u| {
                        u.host_str().map(|h| {
                            (
                                h.trim_matches(['[', ']']).to_string(),
                                u.port_or_known_default(),
                            )
                        })
                    })
                    .is_some_and(|(h, p)| self.is_network_in_scope(&h, p));
            if in_scope && is_target_measurement_tool(&record.tool, actor) {
                self.target_measured_artifacts
                    .extend(record.artifact_hashes.iter().cloned());
                // If a `proxy_http` / `proxy_connect` record arrives during or right after an
                // active `shell_exec` / `run_crystallized_tool`, correlate its artifacts cleanly!
                if matches!(record.tool.as_str(), "proxy_http" | "proxy_connect") {
                    let p_start = record.started_at_ms;
                    let p_end = record.finished_at_ms.unwrap_or(record.started_at_ms);
                    let correlated_hashes: Vec<String> = self
                        .executions
                        .values()
                        .filter(|ex| {
                            ex.id != record.id
                                && ex.status == ExecutionStatus::Succeeded
                                && matches!(
                                    ex.tool.as_str(),
                                    "shell_exec" | "run_crystallized_tool"
                                )
                                && {
                                    let win_s = ex.started_at_ms.saturating_sub(500);
                                    let win_e = ex
                                        .finished_at_ms
                                        .unwrap_or(ex.started_at_ms)
                                        .saturating_add(500);
                                    p_start <= win_e && p_end >= win_s
                                }
                        })
                        .flat_map(|ex| ex.artifact_hashes.iter().cloned())
                        .collect();
                    self.target_measured_artifacts.extend(correlated_hashes);
                }
            } else if matches!(record.tool.as_str(), "shell_exec" | "run_crystallized_tool") {
                let win_start = record.started_at_ms.saturating_sub(500);
                let win_end = record
                    .finished_at_ms
                    .unwrap_or(record.started_at_ms)
                    .saturating_add(500);
                let has_proxy_correlation = self.executions.values().any(|ex| {
                    ex.id != record.id
                        && ex.status == ExecutionStatus::Succeeded
                        && matches!(ex.tool.as_str(), "proxy_http" | "proxy_connect")
                        && ex
                            .target
                            .as_deref()
                            .is_some_and(|t| self.execution_target_in_scope(t))
                        && {
                            let p_start = ex.started_at_ms;
                            let p_end = ex.finished_at_ms.unwrap_or(ex.started_at_ms);
                            p_start <= win_end && p_end >= win_start
                        }
                });
                if (in_scope
                    && !self.is_actor_intent_context_tainted(
                        record.actor,
                        &record.actor_id,
                        record.intent_id.as_deref(),
                    ))
                    || has_proxy_correlation
                {
                    self.target_measured_artifacts
                        .extend(record.artifact_hashes.iter().cloned());
                }
            }
            if let Some(usage) = &record.intel_usage {
                for url in &usage.derived_allowed_urls {
                    let Some(key) = crate::canonical_intel_url(url) else {
                        continue;
                    };
                    self.allowed_intel_fetch_urls.insert(key.clone());
                    if record.tool == crate::WEB_FETCH_TOOL {
                        self.derived_intel_fetch_urls.insert(key);
                    }
                }
            }
        } else if record.status == ExecutionStatus::Failed
            && record.tool == crate::WEB_SEARCH_TOOL
            && record
                .intel_usage
                .as_ref()
                .is_some_and(|u| u.search_calls > 0 || u.completion_tokens > 0)
        {
            // Upstream executed a billed search (e.g. status="incomplete" at max_output_tokens),
            // so count it against the per-Case search budget to stop retry loops burning quota.
            self.web_searches_used = self.web_searches_used.saturating_add(1);
        }
    }

    /// Scope check for the free-form `ExecutionRecord.target` (bare host, `host:port`, or URL).
    fn execution_target_in_scope(&self, target: &str) -> bool {
        let trimmed = target.trim();
        if trimmed.is_empty() {
            return false;
        }
        let unbracket = |h: &str| h.trim_matches(['[', ']']).to_string();
        // `host:port` must not be mistaken for a URL: `app.test:443` is a valid "scheme:path"
        // for the URL parser, so only an explicit `://` counts as a URL.
        let as_url = if trimmed.contains("://") {
            url::Url::parse(trimmed).ok()
        } else {
            None
        };
        let host = if let Some(parsed) = as_url {
            parsed.host_str().map(unbracket).unwrap_or_default()
        } else if trimmed.parse::<std::net::IpAddr>().is_ok() {
            unbracket(trimmed)
        } else {
            match trimmed.rsplit_once(':') {
                Some((host, port))
                    if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) =>
                {
                    unbracket(host)
                }
                _ => unbracket(trimmed),
            }
        };
        !host.is_empty() && self.is_network_in_scope(&host, None)
    }

    fn has_whitebox_targets(&self) -> bool {
        self.targets.values().any(|target| {
            matches!(
                target,
                TargetSpec::RepoPath { .. } | TargetSpec::BinaryFile { .. }
            )
        })
    }

    /// True when `hash` is runtime-captured evidence about an authorized target. External
    /// intel never qualifies; for white-box Cases local static/sandbox analysis does.
    pub fn is_target_measured_artifact(&self, hash: &str) -> bool {
        if self.target_measured_artifacts.contains(hash) {
            return true;
        }
        let Some(meta) = self.artifacts.get(hash) else {
            return false;
        };
        if crate::is_external_intel_media_type(&meta.media_type)
            || meta.media_type == crate::IMPORTED_HAR_MEDIA_TYPE
            || meta.label.starts_with("imported-har:")
        {
            return false;
        }
        if let Some(origin) = meta
            .label
            .strip_prefix(crate::WEB_SURFACE_PROBE_LABEL_PREFIX)
        {
            return url::Url::parse(origin.trim())
                .ok()
                .and_then(|parsed| {
                    parsed
                        .host_str()
                        .map(|h| h.trim_matches(['[', ']']).to_string())
                })
                .is_some_and(|host| self.is_network_in_scope(&host, None));
        }
        if meta.captured_by == crate::OOB_LISTENER_ACTOR_ID {
            return true;
        }
        self.has_whitebox_targets()
    }

    /// The `#90` / `#95` provenance guard applies once external intel is in play on this Case, or
    /// as soon as the cited set itself contains an external-intel or imported-HAR artifact.
    pub fn provenance_guard_applies(&self, hashes: &BTreeSet<String>) -> bool {
        self.has_ingested_external_intel
            || hashes.iter().any(|h| {
                self.artifacts.get(h).is_some_and(|m| {
                    crate::is_external_intel_media_type(&m.media_type)
                        || m.media_type == crate::IMPORTED_HAR_MEDIA_TYPE
                        || m.label.starts_with("imported-har:")
                })
            })
    }

    /// Evidence provenance guard (`#90`): a finding may not rest on external intel, MCP
    /// output, workspace notes, or target-less shell output alone.
    pub fn ensure_target_measured_evidence(
        &self,
        hashes: &BTreeSet<String>,
        what: &str,
    ) -> Result<()> {
        ensure(
            hashes.iter().any(|h| self.is_target_measured_artifact(h)),
            format!(
                "{what} must cite at least one target-measured artifact (in-scope http/proxy/browser evidence, an in-scope web_surface_probe summary, an OOB hit, or, for white-box Cases, local analysis); external intel, MCP output, workspace notes and target-less shell output do not count"
            ),
        )
    }

    pub fn pending_assets_count(&self) -> usize {
        self.discovered_assets
            .values()
            .filter(|a| a.status == AssetPromotionStatus::Pending)
            .count()
    }

    /// Detect every downstream `Invariant`, `ImplementationAssumption`, and active
    /// `Hypothesis` still anchored to an outdated version of its upstream model.
    pub fn stale_references(&self) -> Vec<StaleReference> {
        let mut stale = Vec::new();
        for chain in self.invariants.values() {
            if let Some(inv) = chain.current()
                && let Some(pm) = self.product_models.get(&inv.product_model_ref.object_id)
                && inv.product_model_ref.version < pm.current_version
            {
                stale.push(StaleReference {
                    owner_kind: "invariant".into(),
                    owner_id: inv.id.clone(),
                    referenced_kind: "product_model".into(),
                    referenced_id: pm.id.clone(),
                    referenced_version: inv.product_model_ref.version,
                    current_version: pm.current_version,
                });
            }
        }
        for chain in self.assumptions.values() {
            if let Some(asm) = chain.current()
                && let Some(inv) = self.invariants.get(&asm.invariant_ref.object_id)
                && asm.invariant_ref.version < inv.current_version
            {
                stale.push(StaleReference {
                    owner_kind: "assumption".into(),
                    owner_id: asm.id.clone(),
                    referenced_kind: "invariant".into(),
                    referenced_id: inv.id.clone(),
                    referenced_version: asm.invariant_ref.version,
                    current_version: inv.current_version,
                });
            }
        }
        for hyp in self.hypotheses.values() {
            if matches!(
                hyp.status,
                HypothesisStatus::Refuted | HypothesisStatus::DeadEnd
            ) {
                continue;
            }
            if let Some(r) = &hyp.product_model_ref
                && let Some(pm) = self.product_models.get(&r.object_id)
                && r.version < pm.current_version
            {
                stale.push(StaleReference {
                    owner_kind: "hypothesis".into(),
                    owner_id: hyp.id.clone(),
                    referenced_kind: "product_model".into(),
                    referenced_id: pm.id.clone(),
                    referenced_version: r.version,
                    current_version: pm.current_version,
                });
            }
            if let Some(r) = &hyp.invariant_ref
                && let Some(inv) = self.invariants.get(&r.object_id)
                && r.version < inv.current_version
            {
                stale.push(StaleReference {
                    owner_kind: "hypothesis".into(),
                    owner_id: hyp.id.clone(),
                    referenced_kind: "invariant".into(),
                    referenced_id: inv.id.clone(),
                    referenced_version: r.version,
                    current_version: inv.current_version,
                });
            }
            if let Some(r) = &hyp.assumption_ref
                && let Some(asm) = self.assumptions.get(&r.object_id)
                && r.version < asm.current_version
            {
                stale.push(StaleReference {
                    owner_kind: "hypothesis".into(),
                    owner_id: hyp.id.clone(),
                    referenced_kind: "assumption".into(),
                    referenced_id: asm.id.clone(),
                    referenced_version: r.version,
                    current_version: asm.current_version,
                });
            }
        }
        stale
    }
}

fn parse_focus_network_endpoint(raw: &str) -> Option<(String, Option<u16>, Option<u16>)> {
    let trimmed = crate::projection::normalize_target_spec_atom(raw);
    if trimmed.is_empty() || trimmed.starts_with("*.") {
        return None;
    }
    if let Some(parsed) = crate::projection::parse_http_url_host_port(trimmed) {
        return Some(parsed);
    }
    if trimmed.starts_with("http://")
        || trimmed.starts_with("https://")
        || trimmed.contains(char::is_whitespace)
    {
        return None;
    }
    let host_part = trimmed.split('/').next().unwrap_or(trimmed);
    if let Some(rest) = host_part.strip_prefix('[')
        && let Some((ipv6, after)) = rest.split_once(']')
    {
        let exp_port = after
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .filter(|p| *p > 0);
        if after.is_empty() || exp_port.is_some() {
            return Some((ipv6.to_ascii_lowercase(), exp_port, exp_port));
        }
        return None;
    }
    if host_part.parse::<std::net::IpAddr>().is_ok() {
        return Some((host_part.to_ascii_lowercase(), None, None));
    }
    if let Some((h, p_str)) = host_part.rsplit_once(':')
        && !h.contains(':')
        && !h.is_empty()
        && let Ok(p) = p_str.parse::<u16>()
        && p > 0
    {
        return Some((
            h.trim_end_matches('.').to_ascii_lowercase(),
            Some(p),
            Some(p),
        ));
    }
    if !host_part.contains(':')
        && !host_part.contains('*')
        && (host_part.contains('.') || host_part.eq_ignore_ascii_case("localhost"))
    {
        return Some((
            host_part.trim_end_matches('.').to_ascii_lowercase(),
            None,
            None,
        ));
    }
    None
}

pub(crate) fn parse_concrete_surface_key_triplet(
    raw_surface: &str,
) -> Option<(Option<String>, String, String)> {
    let trimmed = raw_surface.trim();
    if trimmed.is_empty() {
        return None;
    }
    let without_op = if let Some(rest) = trimmed.strip_suffix(']')
        && let Some((head, _)) = rest.rsplit_once(" [")
    {
        head.trim()
    } else {
        trimmed
    };
    let (opt_method, url_part) = if let Some((m, rest)) = without_op.split_once(' ')
        && matches!(
            m.trim().to_ascii_uppercase().as_str(),
            "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS" | "*"
        ) {
        (Some(m.trim().to_ascii_uppercase()), rest.trim())
    } else {
        (None, without_op)
    };
    let (orig, pt) = crate::model::url_has_explicit_non_empty_path(url_part)?;
    Some((opt_method, orig, pt))
}
