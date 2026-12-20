use std::collections::BTreeSet;

use url::Url;

use super::CaseState;
use crate::cognition::{Intent, IntentKind, IntentStatus, SettlementVerdict, capability_matches};
use crate::model::{
    ActorRole, CalibrationSource, EndpointCoverageNode, EndpointObservation, EndpointRoleOutcome,
    EndpointSignal, EnvelopeVerdict, FindingStatus, RiskCoverageEntry, RiskCoverageOutcome,
    endpoint_path_template, is_synthetic_role, normalize_web_origin_url,
};
use crate::{Error, Result, ensure};

impl CaseState {
    // -----------------------------------------------------------------------
    // #106 v4.5 Wire Evidence Gates, Settlement Verdicts & Phase Scheduling
    // -----------------------------------------------------------------------

    pub(crate) fn index_endpoint_observation(
        &mut self,
        obs: &EndpointObservation,
        fallback_hashes: &BTreeSet<String>,
    ) {
        if let Some(ref h) = obs.artifact_hash
            && (obs.on_wire || !self.obs_by_artifact.contains_key(h))
        {
            self.obs_by_artifact.insert(h.clone(), obs.clone());
        }
        for h in fallback_hashes {
            self.obs_by_artifact
                .entry(h.clone())
                .or_insert_with(|| obs.clone());
        }
        if obs.on_wire && obs.method != EndpointCoverageNode::DISCOVERED_METHOD {
            let norm_origin = normalize_web_origin_url(&obs.origin)
                .unwrap_or_else(|| obs.origin.trim().to_string());
            let method_up = obs.method.trim().to_ascii_uppercase();
            let key = (
                norm_origin.clone(),
                obs.path_template.clone(),
                method_up.clone(),
            );
            let bucket = self.method_wire_index.entry(key.clone()).or_default();
            if let Some(existing) = bucket.iter_mut().find(|o| {
                o.role == obs.role
                    && o.effective_operation() == obs.effective_operation()
                    && o.status == obs.status
                    && o.signal == obs.signal
                    && o.response_envelope_deny_hint == obs.response_envelope_deny_hint
                    && o.envelope_verdict == obs.envelope_verdict
                    && o.business_code == obs.business_code
            }) {
                *existing = obs.clone();
            } else if bucket.len() < 32 {
                bucket.push(obs.clone());
            }

            self.auto_calibrate_origin_envelope_from_wire(&norm_origin, &method_up, obs);
        }
    }

    fn auto_calibrate_origin_envelope_from_wire(
        &mut self,
        norm_origin: &str,
        method_up: &str,
        obs: &EndpointObservation,
    ) {
        let is_clean_2xx = obs.status.is_some_and(|s| (200..300).contains(&s))
            && !matches!(
                obs.signal,
                EndpointSignal::Soft404
                    | EndpointSignal::Soft500
                    | EndpointSignal::WafBlock
                    | EndpointSignal::Denied
                    | EndpointSignal::NeedsApproval
                    | EndpointSignal::TransportError
                    | EndpointSignal::Discovered
            );
        let is_origin_fault = self.is_obs_origin_fault(obs);
        let is_auth_role = crate::projection::is_authenticated_role_name(&obs.role);
        let is_unauth_role = is_synthetic_role(&obs.role)
            || obs.role.trim().eq_ignore_ascii_case("anon")
            || !is_auth_role;
        let is_login_path = is_login_endpoint_path(&obs.path);

        if let Some(code) = obs
            .business_code
            .as_deref()
            .map(str::trim)
            .filter(|c| !c.is_empty() && c.len() <= 64)
        {
            // 1. Canary Blacklist: fault-baseline matching observations blacklist their business_code.
            if obs
                .status
                .is_some_and(|st| self.matches_origin_fault_baseline(&obs.origin, st, obs.body_len))
            {
                let cal = self
                    .origin_envelope_calibrations
                    .entry(norm_origin.to_string())
                    .or_default();
                if cal.denied_codes.len() < 128 {
                    cal.denied_codes.insert(code.to_string());
                }
                if cal.success_codes.get(code) == Some(&CalibrationSource::System1Advisory) {
                    cal.success_codes.remove(code);
                }
            }

            // 2. Anchor B (forward): Auth 2xx Ambiguous vs prior Unauth 401/403 or BusinessDenied on same route.
            if is_clean_2xx
                && !is_origin_fault
                && is_auth_role
                && obs.effective_envelope_verdict() == EnvelopeVerdict::Ambiguous
            {
                let has_unauth_deny = self
                    .method_wire_index
                    .get(&(
                        norm_origin.to_string(),
                        obs.path_template.clone(),
                        method_up.to_string(),
                    ))
                    .is_some_and(|bucket| {
                        bucket.iter().any(|o| {
                            (is_synthetic_role(&o.role)
                                || o.role.trim().eq_ignore_ascii_case("anon")
                                || !crate::projection::is_authenticated_role_name(&o.role))
                                && (matches!(o.status, Some(401 | 403))
                                    || o.effective_envelope_verdict()
                                        == EnvelopeVerdict::BusinessDenied)
                        })
                    });
                if has_unauth_deny {
                    let cal = self
                        .origin_envelope_calibrations
                        .entry(norm_origin.to_string())
                        .or_default();
                    if !cal.denied_codes.contains(code) && cal.success_codes.len() < 128 {
                        cal.success_codes
                            .insert(code.to_string(), CalibrationSource::PhysicalAnchor);
                    }
                }
            }

            // 3. Anchor A (step 1): POST login/auth/token/session 2xx with Ambiguous code.
            if method_up == "POST"
                && is_login_path
                && is_clean_2xx
                && !is_origin_fault
                && obs.effective_envelope_verdict() == EnvelopeVerdict::Ambiguous
            {
                let already_has_protected_auth_2xx =
                    self.method_wire_index.iter().any(|((orig, _, _), bucket)| {
                        orig == norm_origin
                            && bucket.iter().any(|o| {
                                crate::projection::is_authenticated_role_name(&o.role)
                                    && !is_login_endpoint_path(&o.path)
                                    && o.status.is_some_and(|s| (200..300).contains(&s))
                                    && !self.is_obs_origin_fault(o)
                                    && o.effective_envelope_verdict()
                                        != EnvelopeVerdict::BusinessDenied
                            })
                    });
                if already_has_protected_auth_2xx {
                    let cal = self
                        .origin_envelope_calibrations
                        .entry(norm_origin.to_string())
                        .or_default();
                    if !cal.denied_codes.contains(code) && cal.success_codes.len() < 128 {
                        cal.success_codes
                            .insert(code.to_string(), CalibrationSource::PhysicalAnchor);
                    }
                } else {
                    let pending = self
                        .pending_login_codes
                        .entry(norm_origin.to_string())
                        .or_default();
                    if pending.len() < 32 {
                        pending.insert(code.to_string());
                    }
                }
            }
        }

        // 2b. Anchor B (reverse): Unauth denial arriving AFTER an Auth 2xx Ambiguous observation.
        if is_unauth_role
            && (matches!(obs.status, Some(401 | 403))
                || obs.effective_envelope_verdict() == EnvelopeVerdict::BusinessDenied)
        {
            let auth_codes: Vec<String> = self
                .method_wire_index
                .get(&(
                    norm_origin.to_string(),
                    obs.path_template.clone(),
                    method_up.to_string(),
                ))
                .map(|bucket| {
                    bucket
                        .iter()
                        .filter(|o| {
                            crate::projection::is_authenticated_role_name(&o.role)
                                && o.status.is_some_and(|s| (200..300).contains(&s))
                                && !self.is_obs_origin_fault(o)
                                && o.effective_envelope_verdict() == EnvelopeVerdict::Ambiguous
                        })
                        .filter_map(|o| o.business_code.clone())
                        .collect()
                })
                .unwrap_or_default();
            if !auth_codes.is_empty() {
                let cal = self
                    .origin_envelope_calibrations
                    .entry(norm_origin.to_string())
                    .or_default();
                for c in auth_codes {
                    if !cal.denied_codes.contains(&c) && cal.success_codes.len() < 128 {
                        cal.success_codes
                            .insert(c, CalibrationSource::PhysicalAnchor);
                    }
                }
            }
        }

        // 3b. Anchor A (step 2): Protected/non-login Auth 2xx promotes pending login codes.
        if is_auth_role
            && !is_login_path
            && is_clean_2xx
            && !is_origin_fault
            && obs.effective_envelope_verdict() != EnvelopeVerdict::BusinessDenied
            && let Some(codes) = self.pending_login_codes.remove(norm_origin)
        {
            let cal = self
                .origin_envelope_calibrations
                .entry(norm_origin.to_string())
                .or_default();
            for c in codes {
                if !cal.denied_codes.contains(&c) && cal.success_codes.len() < 128 {
                    cal.success_codes
                        .insert(c, CalibrationSource::PhysicalAnchor);
                }
            }
        }
    }

    pub fn effective_obs_envelope_verdict(&self, obs: &EndpointObservation) -> EnvelopeVerdict {
        let norm_origin =
            normalize_web_origin_url(&obs.origin).unwrap_or_else(|| obs.origin.trim().to_string());
        let cal = self.origin_envelope_calibrations.get(&norm_origin);
        if let Some(code) = obs.business_code.as_deref() {
            if cal.is_some_and(|c| c.denied_codes.contains(code)) {
                return EnvelopeVerdict::BusinessDenied;
            }
            if obs.effective_envelope_verdict() == EnvelopeVerdict::Ambiguous
                && cal.is_some_and(|c| c.success_codes.contains_key(code))
            {
                return EnvelopeVerdict::BusinessSuccess;
            }
        }
        obs.effective_envelope_verdict()
    }

    /// Strict physical-anchor variant of [`Self::effective_obs_envelope_verdict`] used on
    /// negative-defense exclusion paths (`Narrowed`, `NoIssueObserved` / `RuledOut`, and
    /// `has_positive_baseline_for_method`): ignores `CalibrationSource::System1Advisory`
    /// promotions so heuristic System1 guesses can never fabricate a positive defense baseline.
    pub fn effective_obs_envelope_verdict_strict_physical(
        &self,
        obs: &EndpointObservation,
    ) -> EnvelopeVerdict {
        let norm_origin =
            normalize_web_origin_url(&obs.origin).unwrap_or_else(|| obs.origin.trim().to_string());
        let cal = self.origin_envelope_calibrations.get(&norm_origin);
        if let Some(code) = obs.business_code.as_deref() {
            if cal.is_some_and(|c| c.denied_codes.contains(code)) {
                return EnvelopeVerdict::BusinessDenied;
            }
            if obs.effective_envelope_verdict() == EnvelopeVerdict::Ambiguous
                && cal.is_some_and(|c| {
                    c.success_codes.get(code) == Some(&CalibrationSource::PhysicalAnchor)
                })
            {
                return EnvelopeVerdict::BusinessSuccess;
            }
        }
        obs.effective_envelope_verdict()
    }

    pub fn resolve_observation_by_artifact(&self, hash: &str) -> Option<EndpointObservation> {
        let trimmed = hash.trim();
        if trimmed.is_empty() {
            return None;
        }
        if let Some(obs) = self.obs_by_artifact.get(trimmed) {
            return Some(obs.clone());
        }
        // `apply.rs` indexes every `ExecutionRecorded` observation (and all its `artifact_hashes`)
        // plus every `EndpointsObserved` entry into `obs_by_artifact`. Skipping the O(E) fallback
        // scan on initialized ledgers prevents O(surfaces * intents * hashes * executions) stalls
        // inside `completion_audit()` / `evaluate_surface_coverage_level()` on large cases.
        if self.initialized {
            return None;
        }
        for rec in self.executions.values().rev() {
            if let Some(ref obs) = rec.endpoint
                && (obs.artifact_hash.as_deref() == Some(trimmed)
                    || rec.artifact_hashes.contains(trimmed))
            {
                return Some(obs.clone());
            }
        }
        None
    }

    pub fn is_obs_origin_fault(&self, obs: &EndpointObservation) -> bool {
        if obs.signal == EndpointSignal::Soft500 {
            return true;
        }
        let Some(st) = obs.status else {
            return false;
        };
        if self.matches_origin_fault_baseline(&obs.origin, st, obs.body_len) {
            return true;
        }
        if (200..300).contains(&st) && obs.response_envelope_deny_hint {
            let norm_origin = normalize_web_origin_url(&obs.origin)
                .unwrap_or_else(|| obs.origin.trim().to_string());
            return self
                .origin_fault_baselines
                .get(&norm_origin)
                .is_some_and(|sigs| sigs.iter().any(|s| s.status == st && s.body_len == 0));
        }
        false
    }

    /// Dynamic business-2xx evaluation on a folded `EndpointRoleOutcome` (`WP8` `14.2`):
    /// checks `on_wire`, `2xx` status, non-fault/non-Soft404 signal, origin fault baseline,
    /// AND the latest `origin_envelope_calibrations` (`denied_codes` / `success_codes`),
    /// so later `denied_codes` calibrations automatically withdraw historical soft-denied `200 OK`s.
    pub fn is_role_outcome_business_2xx(
        &self,
        origin: &str,
        outcome: &EndpointRoleOutcome,
    ) -> bool {
        if !outcome.on_wire {
            return false;
        }
        let Some(st) = outcome.status else {
            return false;
        };
        if !(200..300).contains(&st) {
            return false;
        }
        if matches!(
            outcome.signal,
            EndpointSignal::Soft404
                | EndpointSignal::Soft500
                | EndpointSignal::WafBlock
                | EndpointSignal::Denied
                | EndpointSignal::NeedsApproval
                | EndpointSignal::TransportError
                | EndpointSignal::Discovered
        ) {
            return false;
        }
        let norm_origin =
            normalize_web_origin_url(origin).unwrap_or_else(|| origin.trim().to_string());
        if self.matches_origin_fault_baseline(&norm_origin, st, outcome.last_body_len) {
            return false;
        }
        if outcome.last_envelope_deny_hint
            && self
                .origin_fault_baselines
                .get(&norm_origin)
                .is_some_and(|sigs| sigs.iter().any(|s| s.status == st && s.body_len == 0))
        {
            return false;
        }
        let base_verdict =
            outcome
                .last_physical_verdict
                .unwrap_or(if outcome.last_envelope_deny_hint {
                    EnvelopeVerdict::BusinessDenied
                } else {
                    EnvelopeVerdict::BusinessSuccess
                });
        let cal = self.origin_envelope_calibrations.get(&norm_origin);
        let effective_code = outcome.last_business_code.as_deref().or_else(|| {
            outcome
                .artifact_hash
                .as_deref()
                .and_then(|h| self.obs_by_artifact.get(h))
                .and_then(|o| o.business_code.as_deref())
        });
        if let Some(code) = effective_code {
            if cal.is_some_and(|c| c.denied_codes.contains(code)) {
                return false;
            }
            if base_verdict == EnvelopeVerdict::Ambiguous
                && cal.is_some_and(|c| c.success_codes.contains_key(code))
            {
                return true;
            }
        }
        base_verdict == EnvelopeVerdict::BusinessSuccess
    }

    pub fn is_obs_default_business_success(&self, obs: &EndpointObservation) -> bool {
        obs.on_wire
            && obs.status.is_some_and(|s| (200..300).contains(&s))
            && !matches!(
                obs.signal,
                EndpointSignal::Soft404
                    | EndpointSignal::Soft500
                    | EndpointSignal::WafBlock
                    | EndpointSignal::Denied
                    | EndpointSignal::NeedsApproval
                    | EndpointSignal::TransportError
                    | EndpointSignal::Discovered
            )
            && !self.is_obs_origin_fault(obs)
            && self.effective_obs_envelope_verdict(obs) == EnvelopeVerdict::BusinessSuccess
    }

    /// Strict physical-anchor 2xx `BusinessSuccess` check for negative-defense baselines
    /// (`Narrowed` / `NoIssueObserved` / `RuledOut` / `has_positive_baseline_for_method`).
    pub fn is_obs_strict_physical_business_success(&self, obs: &EndpointObservation) -> bool {
        obs.on_wire
            && obs.status.is_some_and(|s| (200..300).contains(&s))
            && !matches!(
                obs.signal,
                EndpointSignal::Soft404
                    | EndpointSignal::Soft500
                    | EndpointSignal::WafBlock
                    | EndpointSignal::Denied
                    | EndpointSignal::NeedsApproval
                    | EndpointSignal::TransportError
                    | EndpointSignal::Discovered
            )
            && !self.is_obs_origin_fault(obs)
            && self.effective_obs_envelope_verdict_strict_physical(obs)
                == EnvelopeVerdict::BusinessSuccess
    }

    pub fn is_obs_default_outer_gate_block(&self, obs: &EndpointObservation) -> bool {
        !obs.on_wire
            || obs.status.is_none()
            || obs
                .status
                .is_some_and(|s| s == 401 || s == 429 || (300..400).contains(&s) || s >= 500)
            || matches!(
                obs.signal,
                EndpointSignal::WafBlock
                    | EndpointSignal::Soft404
                    | EndpointSignal::Soft500
                    | EndpointSignal::TransportError
                    | EndpointSignal::Denied
                    | EndpointSignal::NeedsApproval
                    | EndpointSignal::Discovered
            )
            || self.is_obs_origin_fault(obs)
    }

    pub fn has_positive_baseline_for_method(
        &self,
        origin: &str,
        path_template: &str,
        method: &str,
    ) -> bool {
        let norm_origin =
            normalize_web_origin_url(origin).unwrap_or_else(|| origin.trim().to_string());
        let m_up = method.trim().to_ascii_uppercase();
        let key = (norm_origin.clone(), path_template.to_string(), m_up.clone());
        if let Some(bucket) = self.method_wire_index.get(&key) {
            return bucket
                .iter()
                .any(|obs| self.is_obs_strict_physical_business_success(obs));
        }
        // Snapshot fallback when transient `method_wire_index` was not populated on hand-built
        // uninitialized structs; initialized ledgers always index every `on_wire` observation.
        if !self.initialized {
            for rec in self.executions.values() {
                if let Some(ref obs) = rec.endpoint {
                    let rec_orig = normalize_web_origin_url(&obs.origin)
                        .unwrap_or_else(|| obs.origin.trim().to_string());
                    if rec_orig == norm_origin
                        && obs.path_template == path_template
                        && obs.method.eq_ignore_ascii_case(&m_up)
                    {
                        if self.is_obs_strict_physical_business_success(obs) {
                            return true;
                        }
                        if obs.on_wire
                            && self.effective_obs_envelope_verdict_strict_physical(obs)
                                == EnvelopeVerdict::BusinessDenied
                        {
                            return false;
                        }
                    }
                }
            }
        }
        let ep_key = format!("{norm_origin}{path_template}");
        self.endpoints.get(&ep_key).is_some_and(|node| {
            node.methods.get(&m_up).is_some_and(|cov| {
                cov.vectors.values().any(|vc| {
                    vc.roles
                        .values()
                        .any(|outcome| self.is_role_outcome_business_2xx(&norm_origin, outcome))
                })
            })
        })
    }

    pub fn live_2xx_auth_roles(&self) -> BTreeSet<String> {
        self.live_2xx_auth_roles_scoped(None)
    }

    pub fn live_2xx_auth_roles_for_origin(&self, origin: &str) -> BTreeSet<String> {
        let norm = normalize_web_origin_url(origin).unwrap_or_else(|| origin.trim().to_string());
        self.live_2xx_auth_roles_scoped(Some(&norm))
    }

    fn live_2xx_auth_roles_scoped(&self, filter_origin: Option<&str>) -> BTreeSet<String> {
        let matches_orig = |cand: &str| -> bool {
            let Some(want) = filter_origin else {
                return true;
            };
            let norm_c = normalize_web_origin_url(cand).unwrap_or_else(|| cand.trim().to_string());
            norm_c.eq_ignore_ascii_case(want)
        };
        let mut roles = BTreeSet::new();
        for bucket in self.method_wire_index.values() {
            for obs in bucket {
                if matches_orig(&obs.origin)
                    && crate::projection::is_authenticated_role_name(&obs.role)
                    && self.is_obs_default_business_success(obs)
                {
                    roles.insert(obs.role.trim().to_ascii_lowercase());
                }
            }
        }
        if roles.is_empty() {
            for node in self.endpoints.values() {
                if !matches_orig(&node.origin) && !node.origins.iter().any(|o| matches_orig(o)) {
                    continue;
                }
                for (method, cov) in &node.methods {
                    if method == EndpointCoverageNode::DISCOVERED_METHOD {
                        continue;
                    }
                    for vc in cov.vectors.values() {
                        for (role, outcome) in &vc.roles {
                            if crate::projection::is_authenticated_role_name(role)
                                && self.is_role_outcome_business_2xx(&node.origin, outcome)
                            {
                                roles.insert(role.trim().to_ascii_lowercase());
                            }
                        }
                    }
                }
            }
        }
        roles
    }

    /// True when `origin` itself has at least 2 distinct authenticated principals/sessions
    /// (deduplicated by `auth_fp:*` material fingerprint so a single SSO account captured
    /// across `app.corp.test` + `api.corp.test` never masquerades as 2 distinct roles).
    pub fn origin_has_multi_role_capability(&self, origin: &str) -> bool {
        let norm_origin =
            normalize_web_origin_url(origin).unwrap_or_else(|| origin.trim().to_string());
        let mut distinct_identities: BTreeSet<String> = BTreeSet::new();
        for p in self.primitives.values() {
            if p.invalidated || !p.verified || !p.kind.eq_ignore_ascii_case("auth_session") {
                continue;
            }
            let t = p.target.trim();
            let covers_origin = if t == "*" {
                true
            } else {
                let norm_t = normalize_web_origin_url(t).unwrap_or_else(|| t.to_string());
                norm_t.eq_ignore_ascii_case(&norm_origin)
            };
            if !covers_origin {
                continue;
            }
            let identity_key = p
                .conditions
                .iter()
                .find_map(|c| c.strip_prefix("auth_fp:").map(|fp| format!("fp:{fp}")))
                .unwrap_or_else(|| format!("prim:{}", p.id));
            distinct_identities.insert(identity_key);
            if distinct_identities.len() >= 2 {
                return true;
            }
        }
        self.live_2xx_auth_roles_for_origin(&norm_origin).len() >= 2
    }

    /// True when `mutation_obs` (Endpoint A) and `readback_obs` (Endpoint B) form a registered
    /// `Write-A -> Read-B` causal pair on an active Tier-1 `WorkflowStateGraph` (`v4.5` Wave 2).
    pub fn is_registered_cross_endpoint_write_readback_pair(
        &self,
        mutation_obs: &EndpointObservation,
        readback_obs: &EndpointObservation,
    ) -> bool {
        self.workflow_state_graphs
            .values()
            .any(|g| g.matches_write_a_read_b_pair(mutation_obs, readback_obs))
    }

    fn verify_idor_bac_parity(
        &self,
        owner_obs: &EndpointObservation,
        guard_obs: &EndpointObservation,
    ) -> Result<()> {
        let owner_origin = normalize_web_origin_url(&owner_obs.origin)
            .unwrap_or_else(|| owner_obs.origin.trim().to_string());
        let guard_origin = normalize_web_origin_url(&guard_obs.origin)
            .unwrap_or_else(|| guard_obs.origin.trim().to_string());
        let guard_method = guard_obs.method.trim().to_ascii_uppercase();

        ensure(
            !owner_obs.role.eq_ignore_ascii_case(&guard_obs.role),
            format!(
                "idor_bac Narrowed requires distinct roles between owner_control ('{}') and guard probe ('{}')",
                owner_obs.role, guard_obs.role
            ),
        )?;
        // `v4.5` Wave 2: allow cross-endpoint `Write-A -> Read-B` `CrossActorIsolation` pairing
        // when `guard_obs` (Actor B mutation on Endpoint A) is paired against `owner_obs` (Actor A
        // state readback on Endpoint B) in an active `WorkflowStateGraph`!
        if self.is_registered_cross_endpoint_write_readback_pair(guard_obs, owner_obs)
            || self.is_registered_cross_endpoint_write_readback_pair(owner_obs, guard_obs)
        {
            return Ok(());
        }
        ensure(
            owner_origin == guard_origin
                && owner_obs.method.eq_ignore_ascii_case(&guard_method)
                && owner_obs.path_template == guard_obs.path_template,
            "idor_bac Narrowed requires owner_control and guard probe to share exact (origin, path_template, method) (or a registered WorkflowStateGraph Write-A -> Read-B pair)",
        )?;

        let owner_hdrs_lc: BTreeSet<String> = owner_obs
            .req_header_names
            .iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .collect();
        let guard_hdrs_lc: BTreeSet<String> = guard_obs
            .req_header_names
            .iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .collect();
        let is_write_or_body = !owner_obs.req_body_keys.is_empty()
            || !guard_obs.req_body_keys.is_empty()
            || matches!(guard_method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE");
        if is_write_or_body
            && owner_hdrs_lc.contains("content-type")
            && !guard_hdrs_lc.contains("content-type")
        {
            return Err(Error::Denied(
                "idor_bac Narrowed rejected: guard probe omitted Content-Type header present on owner control"
                    .into(),
            ));
        }

        let missing_headers: Vec<String> = owner_obs
            .non_credential_custom_headers()
            .difference(&guard_hdrs_lc)
            .cloned()
            .collect();
        if !missing_headers.is_empty() {
            return Err(Error::Denied(format!(
                "idor_bac Narrowed rejected: guard probe omitted custom/anti-CSRF request headers present on owner control: {:?}. Replay guard probe with matching headers before concluding Narrowed.",
                missing_headers
            )));
        }

        let missing_keys: Vec<String> = owner_obs
            .req_body_keys
            .difference(&guard_obs.req_body_keys)
            .cloned()
            .collect();
        if !missing_keys.is_empty() {
            return Err(Error::Denied(format!(
                "idor_bac Narrowed rejected: guard probe omitted top-level JSON body keys present on owner control: {:?}. Replay guard probe with matching body keys before concluding Narrowed.",
                missing_keys
            )));
        }
        Ok(())
    }

    /// Physical cross-role denial pair verification (`v4.2.2` `P2.1`):
    /// Returns `true` strictly when `owner_obs` achieved `2xx` physical `BusinessSuccess` and a
    /// distinct role `guard_obs` probed the **exact same concrete object path and vector**
    /// (`owner_obs.path == guard_obs.path && owner_obs.vector == guard_obs.vector`) with symmetric
    /// headers/body keys (`verify_idor_bac_parity`) and received an authoritative non-owner denial
    /// (`401/403/405/400/409/422`, same-path `404/410`, or `2xx BusinessDenied`).
    pub fn verify_same_object_cross_role_denial_pair(
        &self,
        owner_obs: &EndpointObservation,
        guard_obs: &EndpointObservation,
    ) -> bool {
        if !owner_obs.on_wire
            || !guard_obs.on_wire
            || !self.is_obs_strict_physical_business_success(owner_obs)
            || (guard_obs.status != Some(404)
                && guard_obs.status != Some(410)
                && self.is_obs_origin_fault(guard_obs))
        {
            return false;
        }
        let is_registered_cross_endpoint_pair = self
            .is_registered_cross_endpoint_write_readback_pair(guard_obs, owner_obs)
            || self.is_registered_cross_endpoint_write_readback_pair(owner_obs, guard_obs);
        if !is_registered_cross_endpoint_pair
            && (owner_obs.path != guard_obs.path || owner_obs.vector != guard_obs.vector)
        {
            return false;
        }
        let is_anon_role = |r: &str| {
            matches!(
                r.trim().to_ascii_lowercase().as_str(),
                "" | "none" | "anon" | "anonymous" | "unauth" | "unauthenticated"
            )
        };
        if self.live_2xx_auth_roles().len() >= 2
            && (is_anon_role(&owner_obs.role) || is_anon_role(&guard_obs.role))
        {
            return false;
        }
        if self.verify_idor_bac_parity(owner_obs, guard_obs).is_err() {
            return false;
        }
        match guard_obs.status {
            Some(401 | 403 | 405 | 400 | 409 | 422 | 404 | 410) => true,
            Some(s)
                if (200..300).contains(&s)
                    && (guard_obs.response_envelope_deny_hint
                        || self.effective_obs_envelope_verdict(guard_obs)
                            == EnvelopeVerdict::BusinessDenied) =>
            {
                true
            }
            _ => false,
        }
    }

    pub fn validate_settlement_verdict(
        &self,
        actor: ActorRole,
        intent: &Intent,
        verdict: &SettlementVerdict,
        max_open_seams: usize,
    ) -> Result<Vec<(String, String, String)>> {
        verdict.validate()?;
        let push_dedup = |out: &mut Vec<(String, String, String)>, obs: &EndpointObservation| {
            let orig = normalize_web_origin_url(&obs.origin)
                .unwrap_or_else(|| obs.origin.trim().to_string());
            let tup = (
                orig,
                obs.path_template.clone(),
                obs.method.trim().to_ascii_uppercase(),
            );
            if !out.contains(&tup) {
                out.push(tup);
            }
        };

        match verdict {
            SettlementVerdict::ReconMapped {
                surface_artifact_hashes,
                ..
            } => {
                ensure(
                    matches!(intent.kind, IntentKind::Explore | IntentKind::ModuleMap),
                    "ReconMapped verdict is restricted to Explore or ModuleMap reconnaissance intents",
                )?;
                for h in surface_artifact_hashes {
                    ensure(
                        self.artifacts.contains_key(h)
                            || self.resolve_observation_by_artifact(h).is_some(),
                        format!("ReconMapped cites unknown surface artifact '{h}'"),
                    )?;
                }
                Ok(Vec::new())
            }

            SettlementVerdict::Broken {
                finding_ids,
                evidence_hashes,
            } => {
                for fid in finding_ids {
                    let f = self.findings.get(fid).ok_or_else(|| {
                        Error::Denied(format!("Broken verdict cites unknown finding '{fid}'"))
                    })?;
                    let is_active_or_consolidated = if f.status != FindingStatus::Rejected {
                        true
                    } else {
                        // A duplicate finding consolidated by Curator (`merged_into = Some(primary)`)
                        // has `status == Rejected` for deduplication, NOT falsification (#108).
                        let mut cur_opt = f.signoff.as_ref().and_then(|s| s.merged_into.as_deref());
                        let mut valid_primary = false;
                        for _ in 0..4 {
                            let Some(pid) = cur_opt else {
                                break;
                            };
                            let Some(pf) = self.findings.get(pid) else {
                                break;
                            };
                            if pf.status != FindingStatus::Rejected {
                                valid_primary = true;
                                break;
                            }
                            cur_opt = pf.signoff.as_ref().and_then(|s| s.merged_into.as_deref());
                        }
                        valid_primary
                    };
                    ensure(
                        is_active_or_consolidated,
                        format!("Broken verdict cannot cite Rejected finding '{fid}'"),
                    )?;
                }
                let mut resolved_tuples = Vec::new();
                let mut has_valid_evidence = false;
                for eh in evidence_hashes {
                    let obs_opt = self.resolve_observation_by_artifact(eh);
                    ensure(
                        self.artifacts.contains_key(eh)
                            || obs_opt.is_some()
                            || self.target_measured_artifacts.contains(eh),
                        format!("Broken verdict cites unknown evidence artifact '{eh}'"),
                    )?;
                    if self.artifacts.contains_key(eh)
                        || self.target_measured_artifacts.contains(eh)
                        || obs_opt.as_ref().is_some_and(|o| o.on_wire)
                    {
                        has_valid_evidence = true;
                    }
                    if let Some(obs) = obs_opt {
                        push_dedup(&mut resolved_tuples, &obs);
                    }
                }
                ensure(
                    has_valid_evidence,
                    "Broken verdict requires at least one registered or on-wire evidence artifact",
                )?;
                Ok(resolved_tuples)
            }

            SettlementVerdict::Narrowed {
                guard_evidence_hashes,
                owner_control_artifact_hash,
                canary_artifact_hash,
                readback_artifact_hash,
                inferred_guard_mechanism: _,
                open_seams,
                ..
            } => {
                ensure(
                    open_seams.len() <= max_open_seams,
                    "Narrowed open_seams exceeds max_open_seams_per_verdict",
                )?;
                let is_idor_bac = intent
                    .risk_area
                    .as_deref()
                    .and_then(crate::model::normalize_risk_area)
                    == Some("idor_bac");

                let owner_obs = if let Some(oh) = owner_control_artifact_hash {
                    let obs = self.resolve_observation_by_artifact(oh).ok_or_else(|| {
                        Error::Denied(format!(
                            "Narrowed owner_control_artifact_hash '{oh}' does not resolve to an HTTP observation"
                        ))
                    })?;
                    ensure(
                        self.is_obs_strict_physical_business_success(&obs),
                        format!(
                            "Narrowed owner_control_artifact_hash '{oh}' must be an on-wire 2xx BusinessSuccess without deny envelope or Soft404/Soft500"
                        ),
                    )?;
                    Some(obs)
                } else {
                    None
                };

                if is_idor_bac && owner_obs.is_none() {
                    return Err(Error::Denied(
                        "idor_bac Narrowed requires owner_control_artifact_hash; use GateBlocked if owner role is unavailable"
                            .into(),
                    ));
                }

                let canary_obs = if let Some(ch) = canary_artifact_hash {
                    let obs = self.resolve_observation_by_artifact(ch).ok_or_else(|| {
                        Error::Denied(format!(
                            "Narrowed canary_artifact_hash '{ch}' does not resolve to an HTTP observation"
                        ))
                    })?;
                    ensure(
                        self.is_obs_strict_physical_business_success(&obs),
                        "Narrowed canary_artifact_hash must resolve to an on-wire 2xx BusinessSuccess observation",
                    )?;
                    Some(obs)
                } else {
                    None
                };

                let readback_obs = if let Some(rbh) = readback_artifact_hash {
                    let rb_obs = self.resolve_observation_by_artifact(rbh).ok_or_else(|| {
                        Error::Denied(format!(
                            "Narrowed readback_artifact_hash '{rbh}' does not resolve to an HTTP observation"
                        ))
                    })?;
                    ensure(
                        rb_obs.on_wire,
                        "Narrowed readback_artifact_hash must resolve to an on-wire observation",
                    )?;
                    Some(rb_obs)
                } else {
                    None
                };

                let mut resolved_tuples = Vec::new();
                for gh in guard_evidence_hashes {
                    let guard_obs = self.resolve_observation_by_artifact(gh).ok_or_else(|| {
                        Error::Denied(format!(
                            "Narrowed guard_evidence_hash '{gh}' does not resolve to an HTTP observation"
                        ))
                    })?;
                    ensure(
                        guard_obs.on_wire,
                        format!("Narrowed guard_evidence_hash '{gh}' must be captured on_wire"),
                    )?;
                    ensure(
                        !self.is_obs_default_outer_gate_block(&guard_obs),
                        format!(
                            "Narrowed guard_evidence_hash '{gh}' hit an outer gate block (status={:?}, signal={:?}); classify as Opaque instead of Narrowed",
                            guard_obs.status, guard_obs.signal
                        ),
                    )?;

                    if is_idor_bac {
                        let owner = owner_obs.as_ref().expect("checked above");
                        self.verify_idor_bac_parity(owner, &guard_obs)?;
                    }

                    let guard_origin = normalize_web_origin_url(&guard_obs.origin)
                        .unwrap_or_else(|| guard_obs.origin.trim().to_string());
                    let guard_method = guard_obs.method.trim().to_ascii_uppercase();
                    let owner_same_route = owner_obs.as_ref().is_some_and(|oo| {
                        let oo_orig = normalize_web_origin_url(&oo.origin)
                            .unwrap_or_else(|| oo.origin.trim().to_string());
                        oo_orig == guard_origin
                            && oo.path_template == guard_obs.path_template
                            && oo.method.eq_ignore_ascii_case(&guard_method)
                    });
                    let has_pos_baseline = self.has_positive_baseline_for_method(
                        &guard_origin,
                        &guard_obs.path_template,
                        &guard_method,
                    );
                    let canary_same_role_ok = canary_obs.as_ref().is_some_and(|co| {
                        co.role.eq_ignore_ascii_case(&guard_obs.role)
                            && self.is_obs_strict_physical_business_success(co)
                    });

                    let cross_endpoint_workflow_pair = readback_obs.as_ref().is_some_and(|ro| {
                        self.is_registered_cross_endpoint_write_readback_pair(&guard_obs, ro)
                    }) || owner_obs.as_ref().is_some_and(|oo| {
                        self.is_registered_cross_endpoint_write_readback_pair(&guard_obs, oo)
                    });

                    match guard_obs.status {
                        Some(405) => {}
                        Some(403) => {
                            ensure(
                                owner_same_route
                                    || cross_endpoint_workflow_pair
                                    || (!is_idor_bac && (has_pos_baseline || canary_same_role_ok)),
                                "Narrowed 403 rejected: requires owner_control on same route (or WorkflowStateGraph Write-A -> Read-B pair / positive baseline / same-role canary for non-IDOR) to distinguish BusinessDeny from outer gateway/WAF block; classify as Opaque",
                            )?;
                        }
                        Some(404) => {
                            let same_concrete_object = owner_obs.as_ref().is_some_and(|oo| {
                                let oo_orig = normalize_web_origin_url(&oo.origin)
                                    .unwrap_or_else(|| oo.origin.trim().to_string());
                                oo_orig == guard_origin
                                    && oo.method.eq_ignore_ascii_case(&guard_method)
                                    && oo.path == guard_obs.path
                                    && oo.vector == guard_obs.vector
                            });
                            ensure(
                                same_concrete_object || cross_endpoint_workflow_pair,
                                format!(
                                    "Narrowed 404 rejected: 404 requires owner_control_artifact_hash on the exact same concrete path '{}' and vector '{}' proving the object exists; otherwise classify as Opaque",
                                    guard_obs.path, guard_obs.vector
                                ),
                            )?;
                        }
                        Some(400 | 409 | 422) => {
                            ensure(
                                owner_same_route
                                    || has_pos_baseline
                                    || cross_endpoint_workflow_pair,
                                "Narrowed 400/409/422 rejected: requires owner_control or positive 2xx baseline on same (origin, path_template, method) proving schema/dialect validity; otherwise classify as Opaque",
                            )?;
                        }
                        Some(s)
                            if (200..300).contains(&s)
                                && (guard_obs.response_envelope_deny_hint
                                    || self.effective_obs_envelope_verdict(&guard_obs)
                                        == EnvelopeVerdict::BusinessDenied) =>
                        {
                            ensure(
                                owner_same_route
                                    || has_pos_baseline
                                    || cross_endpoint_workflow_pair,
                                "Narrowed 2xx deny-envelope rejected: requires paired clean 2xx BusinessSuccess owner_control or positive baseline on same (origin, path_template, method); otherwise classify as Opaque",
                            )?;
                        }
                        Some(s) if (200..300).contains(&s) => {
                            ensure(
                                !is_idor_bac || cross_endpoint_workflow_pair,
                                "idor_bac Narrowed rejected: guard probe returned 2xx without an application deny envelope (or WorkflowStateGraph Write-A -> Read-B readback proof); verify whether cross-role access succeeded (Broken) instead of marking Narrowed",
                            )?;
                        }
                        other => {
                            return Err(Error::Denied(format!(
                                "Narrowed rejected: status {other:?} is Opaque or missing positive control"
                            )));
                        }
                    }

                    push_dedup(&mut resolved_tuples, &guard_obs);
                }
                Ok(resolved_tuples)
            }

            SettlementVerdict::Opaque { raw_hashes, .. } => {
                let mut resolved_tuples = Vec::new();
                for rh in raw_hashes {
                    let obs_opt = self.resolve_observation_by_artifact(rh);
                    ensure(
                        self.artifacts.contains_key(rh) || obs_opt.is_some(),
                        format!("Opaque verdict cites unknown artifact '{rh}'"),
                    )?;
                    if let Some(obs) = obs_opt {
                        push_dedup(&mut resolved_tuples, &obs);
                    }
                }
                Ok(resolved_tuples)
            }

            SettlementVerdict::GateBlocked {
                blocker_capability, ..
            } => {
                if actor != ActorRole::Operator
                    && let Some(cap) = blocker_capability
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                {
                    let consolidated = self.consolidated_host_set();
                    let satisfied_by_prim = self.primitives.values().any(|p| {
                        if !p.verified || p.invalidated {
                            return false;
                        }
                        let target_ok = intent.target.as_deref().is_none_or(|it| {
                            crate::projection::primitive_matches_intent_target(
                                &p.target,
                                it,
                                &self.targets,
                                &consolidated,
                            )
                        });
                        target_ok
                            && (p.id.eq_ignore_ascii_case(cap)
                                || p.id
                                    .strip_prefix("prim-auth-")
                                    .is_some_and(|r| r.eq_ignore_ascii_case(cap))
                                || capability_matches(&p.kind, cap))
                    });
                    let live_roles = self.live_2xx_auth_roles();
                    let satisfied_by_role = live_roles.contains(&cap.to_ascii_lowercase());
                    ensure(
                        !satisfied_by_prim && !satisfied_by_role,
                        "blocker_capability is already satisfied by an available credential",
                    )?;
                }
                Ok(Vec::new())
            }
        }
    }

    pub fn validate_dead_end_wire_evidence(
        &self,
        artifact_hashes: &BTreeSet<String>,
    ) -> Vec<(String, String, String, String)> {
        if artifact_hashes.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        for h in artifact_hashes {
            if let Some(obs) = self.resolve_observation_by_artifact(h)
                && obs.on_wire
                && !self.is_obs_default_outer_gate_block(&obs)
            {
                let orig = normalize_web_origin_url(&obs.origin)
                    .unwrap_or_else(|| obs.origin.trim().to_string());
                let tup = (
                    orig,
                    obs.path_template.clone(),
                    obs.method.trim().to_ascii_uppercase(),
                    obs.role.clone(),
                );
                if !out.contains(&tup) {
                    out.push(tup);
                }
            }
        }
        out
    }

    pub fn validate_risk_coverage_wire_evidence(&self, entry: &RiskCoverageEntry) -> Result<()> {
        if !matches!(
            entry.outcome,
            RiskCoverageOutcome::NoIssueObserved | RiskCoverageOutcome::RuledOut
        ) {
            return Ok(());
        }
        ensure(
            !entry.artifact_hashes.is_empty(),
            "NoIssueObserved and RuledOut require non-empty artifact_hashes",
        )?;
        let valid_obs: Vec<EndpointObservation> = entry
            .artifact_hashes
            .iter()
            .filter_map(|h| self.resolve_observation_by_artifact(h))
            .filter(|obs| obs.on_wire && !self.is_obs_default_outer_gate_block(obs))
            .collect();
        ensure(
            !valid_obs.is_empty(),
            "NoIssueObserved and RuledOut require at least one on-wire HTTP observation that is not an outer gate block",
        )?;

        if let Some(ref rbh) = entry.readback_artifact_hash {
            let rb = self.resolve_observation_by_artifact(rbh).ok_or_else(|| {
                Error::Denied(
                    "readback_artifact_hash does not resolve to an HTTP observation".into(),
                )
            })?;
            ensure(
                rb.on_wire,
                "readback_artifact_hash must resolve to an on-wire HTTP observation",
            )?;
        }

        if crate::model::normalize_risk_area(&entry.risk_area) == Some("idor_bac")
            && (self.live_2xx_auth_roles().len() >= 2
                || entry.owner_control_artifact_hash.is_some())
        {
            let is_idor_deny = |obs: &EndpointObservation,
                                owner: &EndpointObservation|
             -> Result<()> {
                self.verify_idor_bac_parity(owner, obs)?;
                match obs.status {
                    Some(403 | 405 | 400 | 409 | 422) => Ok(()),
                    Some(404) => {
                        ensure(
                            owner.path == obs.path && owner.vector == obs.vector,
                            "idor_bac 404 evidence requires owner_control on exact same concrete path and vector",
                        )
                    }
                    Some(s)
                        if (200..300).contains(&s)
                            && (obs.response_envelope_deny_hint
                                || self.effective_obs_envelope_verdict(obs)
                                    == EnvelopeVerdict::BusinessDenied) =>
                    {
                        Ok(())
                    }
                    _ => Err(Error::Denied(
                        "idor_bac guard observation must be a BusinessDeny (403/404-same-path/405/4xx or 2xx deny envelope), not clean 2xx"
                            .into(),
                    )),
                }
            };

            if let Some(ref oh) = entry.owner_control_artifact_hash {
                let owner_obs = self.resolve_observation_by_artifact(oh).ok_or_else(|| {
                    Error::Denied(format!(
                        "owner_control_artifact_hash '{oh}' does not resolve to an HTTP observation"
                    ))
                })?;
                ensure(
                    self.is_obs_strict_physical_business_success(&owner_obs),
                    "owner_control_artifact_hash must resolve to a 2xx BusinessSuccess observation",
                )?;
                let mut last_err = None;
                let mut matched = false;
                for g_obs in &valid_obs {
                    if g_obs.artifact_hash.as_deref() == Some(oh.as_str()) {
                        continue;
                    }
                    match is_idor_deny(g_obs, &owner_obs) {
                        Ok(()) => {
                            matched = true;
                            break;
                        }
                        Err(e) => last_err = Some(e),
                    }
                }
                if !matched {
                    return Err(last_err.unwrap_or_else(|| {
                        Error::Denied(
                            "idor_bac risk coverage requires a cross-role guard observation paired with owner_control_artifact_hash"
                                .into(),
                        )
                    }));
                }
            } else {
                let auth_obs: Vec<&EndpointObservation> = valid_obs
                    .iter()
                    .filter(|o| crate::projection::is_authenticated_role_name(&o.role))
                    .collect();
                let distinct_roles: BTreeSet<String> = auth_obs
                    .iter()
                    .map(|o| o.role.trim().to_ascii_lowercase())
                    .collect();
                ensure(
                    distinct_roles.len() >= 2,
                    "idor_bac NoIssueObserved/RuledOut requires owner_control_artifact_hash or >=2 distinct authenticated roles in artifact_hashes",
                )?;
                let mut last_err = None;
                let mut matched = false;
                'outer: for owner_cand in &auth_obs {
                    if !self.is_obs_strict_physical_business_success(owner_cand) {
                        continue;
                    }
                    for guard_cand in &auth_obs {
                        if owner_cand.role.eq_ignore_ascii_case(&guard_cand.role) {
                            continue;
                        }
                        match is_idor_deny(guard_cand, owner_cand) {
                            Ok(()) => {
                                matched = true;
                                break 'outer;
                            }
                            Err(e) => last_err = Some(e),
                        }
                    }
                }
                if !matched {
                    return Err(last_err.unwrap_or_else(|| {
                        Error::Denied(
                            "idor_bac risk coverage requires one authenticated BusinessSuccess owner control and one distinct-role BusinessDeny with matching custom headers and JSON body keys"
                                .into(),
                        )
                    }));
                }
            }
        }
        Ok(())
    }

    pub fn opaque_pivot_count_for_surface(&self, surface_key: &str) -> u32 {
        let sk_trimmed = surface_key.trim();
        if sk_trimmed.is_empty() {
            return 0;
        }
        fn strip_method(raw: &str) -> &str {
            match raw.split_once(' ') {
                Some((m, rest))
                    if matches!(
                        m.trim().to_ascii_uppercase().as_str(),
                        "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
                    ) =>
                {
                    rest.trim()
                }
                _ => raw.trim(),
            }
        }
        let sk_clean = strip_method(sk_trimmed);
        let sk_parsed = if sk_clean.starts_with("http://") || sk_clean.starts_with("https://") {
            Url::parse(sk_clean).ok().map(|u| {
                (
                    normalize_web_origin_url(sk_clean)
                        .unwrap_or_else(|| u.origin().ascii_serialization()),
                    endpoint_path_template(u.path()),
                )
            })
        } else {
            None
        };

        let obs_matches = |obs: &EndpointObservation| -> bool {
            let orig = normalize_web_origin_url(&obs.origin)
                .unwrap_or_else(|| obs.origin.trim().to_string());
            let full = format!("{orig}{}", obs.path_template);
            if sk_clean.eq_ignore_ascii_case(&full)
                || sk_clean.eq_ignore_ascii_case(&obs.path_template)
                || sk_clean.eq_ignore_ascii_case(&obs.path)
            {
                return true;
            }
            if let Some((ref po, ref pt)) = sk_parsed {
                return orig.eq_ignore_ascii_case(po) && &obs.path_template == pt;
            }
            false
        };

        let target_orig_opt: Option<String> = sk_parsed.as_ref().map(|(o, _)| o.clone());
        let latest_bypass_or_transport_rev: u64 = target_orig_opt
            .as_ref()
            .map(|orig| {
                let otp_rev = self
                    .origin_transport_profiles
                    .get(orig)
                    .map(|p| p.updated_at_revision)
                    .unwrap_or(0);
                let prim_rev = self
                    .primitives
                    .values()
                    .filter(|p| {
                        p.verified
                            && !p.invalidated
                            && normalize_web_origin_url(&p.target).as_deref()
                                == Some(orig.as_str())
                            && (p.kind.eq_ignore_ascii_case("auth_session")
                                || p.kind.eq_ignore_ascii_case("admin_privilege")
                                || self.capability_contracts.get(&p.id).is_some_and(|cc| {
                                    cc.verified
                                        && matches!(
                                            cc.family,
                                            crate::capability::CapabilityFamily::ClientIdentityOrFilterBypass
                                                | crate::capability::CapabilityFamily::PathNormalizationBypass
                                                | crate::capability::CapabilityFamily::AuthSession
                                                | crate::capability::CapabilityFamily::AdminPrivilege
                                        )
                                }))
                    })
                    .map(|p| p.recorded_at_revision)
                    .max()
                    .unwrap_or(0);
                otp_rev.max(prim_rev)
            })
            .unwrap_or(0);

        let mut count = 0u32;
        for intent in self.intents.values() {
            if !matches!(
                intent.status,
                IntentStatus::Completed | IntentStatus::Exhausted | IntentStatus::Merged
            ) {
                continue;
            }
            let Some(SettlementVerdict::Opaque {
                blocker,
                raw_hashes,
                ..
            }) = &intent.settlement_verdict
            else {
                continue;
            };
            if blocker.is_transient() {
                continue;
            }
            // VC2/VC3: Pre-breakthrough Opaque walls settled before a verified bypass primitive or
            // OriginTransportProfile was recorded, OR caused by perimeter/IP rate-gate blocks, do not
            // permanently burn the surface retry quota!
            if latest_bypass_or_transport_rev > 0
                && intent.updated_at_revision < latest_bypass_or_transport_rev
            {
                continue;
            }
            if !raw_hashes.is_empty() {
                let matching_obs: Vec<EndpointObservation> = raw_hashes
                    .iter()
                    .filter_map(|h| self.resolve_observation_by_artifact(h))
                    .filter(&obs_matches)
                    .collect();
                if !matching_obs.is_empty()
                    && matching_obs.iter().all(|obs| {
                        matches!(obs.status, Some(403 | 429))
                            && (self
                                .origin_perimeter_states
                                .get(&obs.origin)
                                .is_some_and(|s| {
                                    s.is_blocked_or_diagnosing() || s.is_hard_blocked()
                                })
                                || self.surface_block_records.values().any(|r| {
                                    r.origin == obs.origin
                                        && r.path_template == obs.path_template
                                        && r.gate_kind
                                            == crate::model::SurfaceGateKind::IpOrRateGate
                                }))
                    })
                {
                    continue;
                }
            }
            let matched = if !raw_hashes.is_empty() {
                raw_hashes
                    .iter()
                    .filter_map(|h| self.resolve_observation_by_artifact(h))
                    .any(|obs| obs_matches(&obs))
            } else {
                intent
                    .domain_cell
                    .as_deref()
                    .or(intent.target.as_deref())
                    .is_some_and(|t| {
                        let tc = strip_method(t);
                        if tc.eq_ignore_ascii_case(sk_clean) {
                            return true;
                        }
                        if (tc.starts_with("http://") || tc.starts_with("https://"))
                            && let Ok(u) = Url::parse(tc)
                        {
                            let orig = normalize_web_origin_url(tc)
                                .unwrap_or_else(|| u.origin().ascii_serialization());
                            let pt = endpoint_path_template(u.path());
                            let full = format!("{orig}{pt}");
                            return sk_clean.eq_ignore_ascii_case(&full)
                                || sk_clean.eq_ignore_ascii_case(&pt)
                                || sk_parsed.as_ref().is_some_and(|(po, ppt)| {
                                    orig.eq_ignore_ascii_case(po) && &pt == ppt
                                });
                        }
                        false
                    })
            };
            if matched {
                count = count.saturating_add(1);
            }
        }
        count
    }
}

pub fn dead_end_matches_intent(fingerprint: &str, title_lc: &str, desc_lc: &str) -> bool {
    let fp_lc = fingerprint.trim().to_ascii_lowercase();
    if fp_lc.is_empty() {
        return false;
    }
    if title_lc.contains(&fp_lc) || desc_lc.contains(&fp_lc) {
        return true;
    }

    for raw_part in fp_lc.split([' ', '|', ';', ',', '?', '#', '(', ')', '[', ']', '\'', '"']) {
        let without_origin = if let Some(rest) = raw_part
            .strip_prefix("https://")
            .or_else(|| raw_part.strip_prefix("http://"))
        {
            match rest.find('/') {
                Some(idx) => &rest[idx..],
                None => continue,
            }
        } else {
            raw_part
        };
        for chunk in without_origin.split(':') {
            let trimmed_path = chunk.trim_matches('/');
            if trimmed_path.len() >= 7
                && trimmed_path.contains('/')
                && trimmed_path.split('/').all(|seg| !seg.is_empty())
                && (title_lc.contains(trimmed_path) || desc_lc.contains(trimmed_path))
            {
                return true;
            }
        }
    }

    for tok in fp_lc.split([':', '/', '-', '_', '.', ' ']) {
        if tok.len() < 6 {
            continue;
        }
        if tok.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        if matches!(
            tok,
            "users"
                | "orders"
                | "admin"
                | "login"
                | "logout"
                | "signin"
                | "signup"
                | "account"
                | "accounts"
                | "profile"
                | "profiles"
                | "config"
                | "status"
                | "health"
                | "public"
                | "common"
                | "search"
                | "export"
                | "import"
                | "upload"
                | "probed"
                | "filtered"
                | "timeout"
                | "intent"
                | "graphql"
                | "tenant"
                | "tenants"
                | "member"
                | "members"
                | "system"
                | "portal"
                | "service"
                | "gateway"
        ) {
            continue;
        }
        if title_lc.contains(tok) || desc_lc.contains(tok) {
            return true;
        }
    }
    false
}

fn is_login_endpoint_path(path: &str) -> bool {
    let clean = path
        .split(['?', '#'])
        .next()
        .unwrap_or(path)
        .trim()
        .trim_end_matches('/')
        .to_ascii_lowercase();
    [
        "/login", "/signin", "/sign-in", "/auth", "/token", "/session",
    ]
    .iter()
    .any(|suffix| clean == *suffix || clean.ends_with(suffix))
}
