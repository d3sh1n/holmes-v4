use std::collections::BTreeSet;

use url::Url;

use super::CaseState;
use crate::cognition::{
    BlockedEdge, Intent, OpaqueBlockerKind, SettlementVerdict, capability_matches,
};
use crate::model::{
    EndpointCoverageNode, EndpointObservation, EndpointSignal, FindingStatus, FiveDimOperationKey,
    MAX_ENDPOINT_NODES, OperationPenetrationRecord, OuterGateEquivalenceClass, PenetrationDepth,
    RequiredAxis, RiskCoverageEntry, RiskCoverageOutcome, compute_request_shape_hash,
    derive_physical_required_axes, derive_suggested_axes, endpoint_path_template,
    is_static_asset_path, is_synthetic_role, normalize_web_origin_url,
};

impl CaseState {
    // -----------------------------------------------------------------------
    // Holmes v4.1: Causal Hypergraph State Folding, 0-Token Anomaly & Valves,
    // and JIT Frontier Information-Directed Sampling (`ids_frontier_score`)
    // -----------------------------------------------------------------------

    /// Advance `credential_epoch` when a newly verified `auth_session` primitive or credential
    /// profile enters the Case, re-opening previously `OuterGated`/`Unprobed` operations as
    /// `Unprobed` under the new epoch while preserving `SchemaRejected` / `HandlerReached` /
    /// `Evaluated` progress and accumulated multi-role `roles_2xx` parity (`v4.1.1`).
    pub fn bump_credential_epoch(&mut self, revision: u64) -> u64 {
        let prev_epoch = self.credential_epoch;
        let next_epoch = prev_epoch.saturating_add(1);
        self.credential_epoch = next_epoch;
        self.last_operator_action_revision = self.last_operator_action_revision.max(revision);

        let auth_roles_count = self.known_auth_roles_count();
        let carry: Vec<OperationPenetrationRecord> = self
            .penetration_ledger
            .values()
            .filter(|rec| rec.key.credential_epoch == prev_epoch)
            .cloned()
            .collect();
        for old_rec in carry {
            let mut next_key = old_rec.key.clone();
            next_key.credential_epoch = next_epoch;
            let origin_roles_count = self
                .known_auth_roles_count_for_origin(&next_key.origin)
                .min(auth_roles_count);
            self.penetration_ledger
                .entry(next_key.clone())
                .or_insert_with(|| {
                    let mut next_suggested = old_rec.suggested_axes.clone();
                    next_suggested.extend(derive_suggested_axes(
                        &next_key.method,
                        &next_key.path_template,
                        &old_rec.param_names,
                        &old_rec.body_keys,
                        origin_roles_count,
                    ));
                    match old_rec.depth {
                        PenetrationDepth::Unprobed | PenetrationDepth::OuterGated => {
                            let next_required = derive_physical_required_axes(
                                &next_key.operation,
                                origin_roles_count,
                                false,
                            );
                            OperationPenetrationRecord {
                                required_axes: next_required,
                                suggested_axes: next_suggested,
                                key: next_key,
                                depth: PenetrationDepth::Unprobed,
                                outer_gate_class_id: None,
                                param_names: old_rec.param_names,
                                body_keys: old_rec.body_keys,
                                req_shape_hashes: BTreeSet::new(),
                                evaluated_axes: BTreeSet::new(),
                                roles_probed: BTreeSet::new(),
                                roles_2xx: BTreeSet::new(),
                                saw_soft_404: false,
                                wire_attempts: 0,
                                last_updated_revision: revision,
                            }
                        }
                        PenetrationDepth::SchemaRejected
                        | PenetrationDepth::HandlerReached
                        | PenetrationDepth::Evaluated => {
                            let has_authenticated_2xx = !old_rec.roles_2xx.is_empty();
                            let next_required = derive_physical_required_axes(
                                &next_key.operation,
                                origin_roles_count,
                                has_authenticated_2xx,
                            );
                            let next_depth = if old_rec.depth == PenetrationDepth::Evaluated
                                && !next_required.is_subset(&old_rec.evaluated_axes)
                            {
                                PenetrationDepth::HandlerReached
                            } else {
                                old_rec.depth
                            };
                            OperationPenetrationRecord {
                                required_axes: next_required,
                                suggested_axes: next_suggested,
                                key: next_key,
                                depth: next_depth,
                                outer_gate_class_id: None,
                                param_names: old_rec.param_names,
                                body_keys: old_rec.body_keys,
                                req_shape_hashes: old_rec.req_shape_hashes,
                                evaluated_axes: old_rec.evaluated_axes,
                                roles_probed: old_rec.roles_probed,
                                roles_2xx: old_rec.roles_2xx,
                                saw_soft_404: old_rec.saw_soft_404,
                                wire_attempts: old_rec.wire_attempts,
                                last_updated_revision: revision,
                            }
                        }
                    }
                });
        }
        next_epoch
    }

    pub fn unlock_blocked_edges_for_capability(
        &mut self,
        capability: &str,
        primitive_target: Option<&str>,
    ) -> usize {
        let scoped_target = primitive_target
            .map(str::trim)
            .filter(|t| !t.is_empty() && *t != "*");
        if scoped_target.is_none() {
            let mut unlocked = 0usize;
            for edge in self.blocked_edges.values_mut() {
                if !edge.waived && capability_matches(capability, &edge.required_capability) {
                    edge.waived = true;
                    unlocked += 1;
                }
            }
            return unlocked;
        }

        let pt = scoped_target.unwrap_or_default();
        let prim_origin = extract_blocked_edge_web_origin(pt);
        let prim_host_prefix = if let Some(ref po) = prim_origin {
            Url::parse(po).ok().and_then(|u| {
                let host = u.host_str()?.to_ascii_lowercase();
                if host.is_empty() {
                    return None;
                }
                Some(match u.port() {
                    Some(port) => format!("{host}:{port}"),
                    None => host,
                })
            })
        } else {
            extract_normalized_target_host_or_prefix(pt)
        };
        let consolidated = self.consolidated_host_set();

        let keys_to_waive: Vec<String> = self
            .blocked_edges
            .iter()
            .filter(|(_, edge)| {
                if edge.waived || !capability_matches(capability, &edge.required_capability) {
                    return false;
                }
                let edge_origin = extract_blocked_edge_web_origin(&edge.surface_key);
                if let (Some(po), Some(eo)) = (&prim_origin, &edge_origin) {
                    return po.eq_ignore_ascii_case(eo) || self.are_origins_session_peers(po, eo);
                }
                let sk_trimmed = edge.surface_key.trim();
                let target_helper_match = !sk_trimmed.is_empty()
                    && sk_trimmed != "*"
                    && !sk_trimmed.starts_with('/')
                    && crate::projection::primitive_matches_intent_target(
                        pt,
                        sk_trimmed,
                        &self.targets,
                        &consolidated,
                    );
                if target_helper_match {
                    return true;
                }
                prim_host_prefix
                    .as_ref()
                    .is_some_and(|hp| sk_trimmed.to_ascii_lowercase().contains(hp.as_str()))
            })
            .map(|(k, _)| k.clone())
            .collect();

        let mut unlocked = 0usize;
        for k in keys_to_waive {
            if let Some(edge) = self.blocked_edges.get_mut(&k)
                && !edge.waived
            {
                edge.waived = true;
                unlocked += 1;
            }
        }
        unlocked
    }

    pub fn known_auth_roles_count(&self) -> usize {
        self.known_auth_roles_count_with(None)
    }

    fn known_auth_roles_count_with(&self, extra_2xx_role: Option<&str>) -> usize {
        let mut roles = self.live_2xx_auth_roles();
        for rec in self.penetration_ledger.values() {
            for r in &rec.roles_2xx {
                if !is_synthetic_role(r) {
                    roles.insert(r.trim().to_ascii_lowercase());
                }
            }
        }
        if let Some(extra) = extra_2xx_role
            && !is_synthetic_role(extra)
        {
            roles.insert(extra.trim().to_ascii_lowercase());
        }
        for f in self.fixture_bag.active_fixtures() {
            if !is_synthetic_role(&f.owner_role) {
                roles.insert(f.owner_role.trim().to_ascii_lowercase());
            }
        }
        let verified_auth_prims = self
            .primitives
            .values()
            .filter(|p| !p.invalidated && p.verified && capability_matches(&p.kind, "auth_session"))
            .count();
        roles.len().max(verified_auth_prims)
    }

    /// Number of verified distinct authenticated identities valid for `origin` (`v4.2.3` `P0.2`).
    /// When `< 2`, `AuthzCrossRole` is structurally exempt on `origin`.
    pub fn known_auth_roles_count_for_origin(&self, origin: &str) -> usize {
        self.known_auth_roles_count_for_origin_with(origin, None)
    }

    fn known_auth_roles_count_for_origin_with(
        &self,
        origin: &str,
        extra_2xx_role: Option<&str>,
    ) -> usize {
        let norm_origin =
            normalize_web_origin_url(origin).unwrap_or_else(|| origin.trim().to_string());
        let mut roles = BTreeSet::new();
        for ((orig, _, _), bucket) in &self.method_wire_index {
            if orig.eq_ignore_ascii_case(&norm_origin) {
                for obs in bucket {
                    if crate::projection::is_authenticated_role_name(&obs.role)
                        && self.is_obs_default_business_success(obs)
                    {
                        roles.insert(obs.role.trim().to_ascii_lowercase());
                    }
                }
            }
        }
        for rec in self.penetration_ledger.values() {
            if rec.key.origin.eq_ignore_ascii_case(&norm_origin) {
                for r in &rec.roles_2xx {
                    if !is_synthetic_role(r) {
                        roles.insert(r.trim().to_ascii_lowercase());
                    }
                }
            }
        }
        if let Some(extra) = extra_2xx_role
            && !is_synthetic_role(extra)
        {
            roles.insert(extra.trim().to_ascii_lowercase());
        }
        // Only credit global `fixture_bag` roles when no multi-origin split contradicts `norm_origin`
        // (or when `norm_origin` has not yet recorded wire 2xx under any other origin exclusively).
        let any_other_origin_has_2xx = self
            .penetration_ledger
            .values()
            .any(|r| !r.key.origin.eq_ignore_ascii_case(&norm_origin) && !r.roles_2xx.is_empty());
        if !any_other_origin_has_2xx {
            for f in self.fixture_bag.active_fixtures() {
                if !is_synthetic_role(&f.owner_role) {
                    roles.insert(f.owner_role.trim().to_ascii_lowercase());
                }
            }
        }
        let consolidated = self.consolidated_host_set();
        let verified_auth_prims = self
            .primitives
            .values()
            .filter(|p| {
                !p.invalidated
                    && p.verified
                    && capability_matches(&p.kind, "auth_session")
                    && crate::projection::primitive_matches_intent_target(
                        &p.target,
                        &norm_origin,
                        &self.targets,
                        &consolidated,
                    )
            })
            .count();
        roles.len().max(verified_auth_prims)
    }

    /// True iff `op_key` represents a genuine business operation eligible for required-axis
    /// accounting (`v4.2.3` `P0.2`):
    /// - Excludes `OPTIONS` and `DISCOVERED` placeholders;
    /// - Excludes pure static `GET`/`HEAD` assets without query/body params, `Set-Cookie`, or JSON/API response;
    /// - Excludes router-level misses ONLY (`depth < HandlerReached` and 100% of wire attempts are
    ///   `Soft404`, `is_obs_origin_fault`, or `is_method_reversibly_nonexistent`), strictly preserving
    ///   handler-level business `404` endpoints (e.g. `GET /v1/runs/{id} -> 404 {"error":"Run not found"}`).
    pub fn is_business_operation_eligible_for_axes(&self, op_key: &FiveDimOperationKey) -> bool {
        let m_up = op_key.method.trim().to_ascii_uppercase();
        if m_up == "OPTIONS" {
            return false;
        }
        let norm_orig = normalize_web_origin_url(&op_key.origin)
            .unwrap_or_else(|| op_key.origin.trim().to_string());
        let wire_bucket = self.method_wire_index.get(&(
            norm_orig.clone(),
            op_key.path_template.clone(),
            m_up.clone(),
        ));
        let rec_opt = self.penetration_ledger.get(op_key);

        if matches!(m_up.as_str(), "GET" | "HEAD" | "*")
            && is_static_asset_path(&op_key.path_template)
        {
            let has_rec_params_or_body =
                rec_opt.is_some_and(|r| !r.param_names.is_empty() || !r.body_keys.is_empty());
            let has_dynamic_wire_signal = wire_bucket.is_some_and(|bucket| {
                bucket.iter().any(|obs| {
                    obs.path.contains('?')
                        || obs.vector.trim().starts_with("param:")
                        || !obs.req_body_keys.is_empty()
                        || obs.content_type.as_deref().is_some_and(|ct| {
                            let lc = ct.to_ascii_lowercase();
                            lc.contains("json") || lc.contains("graphql") || lc.contains("xml")
                        })
                })
            });
            if !has_rec_params_or_body && !has_dynamic_wire_signal {
                return false;
            }
        }

        if rec_opt.is_some_and(|r| {
            matches!(
                r.depth,
                PenetrationDepth::HandlerReached | PenetrationDepth::Evaluated
            )
        }) {
            return true;
        }

        if self.is_method_reversibly_nonexistent(&norm_orig, &op_key.path_template, &m_up) {
            return false;
        }

        if let Some(bucket) = wire_bucket {
            let real_wire: Vec<&EndpointObservation> = bucket
                .iter()
                .filter(|obs| {
                    obs.on_wire
                        && !matches!(
                            obs.signal,
                            EndpointSignal::Discovered
                                | EndpointSignal::Denied
                                | EndpointSignal::NeedsApproval
                                | EndpointSignal::TransportError
                        )
                })
                .collect();
            if !real_wire.is_empty()
                && real_wire.iter().all(|obs| {
                    obs.signal == EndpointSignal::Soft404 || self.is_obs_origin_fault(obs)
                })
            {
                return false;
            }
        }

        true
    }

    pub(super) fn refresh_current_epoch_required_axes(&mut self) {
        let epoch = self.credential_epoch;
        let origins: BTreeSet<String> = self
            .penetration_ledger
            .keys()
            .filter(|k| k.credential_epoch == epoch)
            .map(|k| k.origin.clone())
            .collect();
        let roles_by_origin: std::collections::BTreeMap<String, usize> = origins
            .into_iter()
            .map(|o| {
                let c = self.known_auth_roles_count_for_origin(&o);
                (o, c)
            })
            .collect();
        for rec in self.penetration_ledger.values_mut() {
            if rec.key.credential_epoch != epoch {
                continue;
            }
            let auth_roles_count = roles_by_origin.get(&rec.key.origin).copied().unwrap_or(0);
            rec.required_axes = derive_physical_required_axes(
                &rec.key.operation,
                auth_roles_count,
                !rec.roles_2xx.is_empty(),
            );
            rec.suggested_axes.extend(derive_suggested_axes(
                &rec.key.method,
                &rec.key.path_template,
                &rec.param_names,
                &rec.body_keys,
                auth_roles_count,
            ));
            if rec.depth == PenetrationDepth::Evaluated
                && !rec.required_axes.is_subset(&rec.evaluated_axes)
            {
                rec.depth = PenetrationDepth::HandlerReached;
            }
            rec.refresh_evaluated_promotion();
        }
    }

    /// Re-evaluate `roles_2xx` across `penetration_ledger` entries for `norm_origin` after a
    /// retroactive `denied_codes` calibration (`WP8` `14.2` / `11.2`) so historical soft-denied
    /// `200 OK` responses are immediately withdrawn from authenticated 2xx and coverage conclusions.
    pub(super) fn refresh_origin_penetration_roles_2xx(&mut self, norm_origin: &str) {
        let epoch = self.credential_epoch;
        let keys: Vec<FiveDimOperationKey> = self
            .penetration_ledger
            .keys()
            .filter(|k| k.credential_epoch == epoch && k.origin.eq_ignore_ascii_case(norm_origin))
            .cloned()
            .collect();
        for key in keys {
            let mut valid_roles_2xx: BTreeSet<String> = BTreeSet::new();
            if let Some(bucket) = self.method_wire_index.get(&(
                key.origin.clone(),
                key.path_template.clone(),
                key.method.clone(),
            )) {
                for obs in bucket {
                    if obs.effective_operation() == key.operation
                        && !is_synthetic_role(&obs.role)
                        && self.is_obs_default_business_success(obs)
                    {
                        valid_roles_2xx.insert(obs.role.clone());
                    }
                }
            } else {
                let ep_key = format!("{}{}", key.origin, key.path_template);
                if let Some(node) = self.endpoints.get(&ep_key)
                    && let Some(mc) = node.methods.get(&key.method)
                {
                    let want_op_vec = (key.operation != EndpointObservation::DEFAULT_OPERATION)
                        .then(|| format!("op:{}", key.operation));
                    let has_exact_op_vec = want_op_vec
                        .as_ref()
                        .is_some_and(|wv| mc.vectors.contains_key(wv));
                    for (v_key, vc) in &mc.vectors {
                        if has_exact_op_vec && want_op_vec.as_deref() != Some(v_key.as_str()) {
                            continue;
                        }
                        for (role, outcome) in &vc.roles {
                            if !is_synthetic_role(role)
                                && self.is_role_outcome_business_2xx(&key.origin, outcome)
                            {
                                valid_roles_2xx.insert(role.clone());
                            }
                        }
                    }
                }
            }
            if let Some(rec) = self.penetration_ledger.get_mut(&key) {
                rec.roles_2xx = valid_roles_2xx;
            }
        }
        self.refresh_current_epoch_required_axes();
    }

    pub(super) fn default_obs_skeleton_hash(obs: &EndpointObservation) -> String {
        let ct = obs
            .content_type
            .as_deref()
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        format!(
            "st:{}:sig:{:?}:len:{}:ct:{}:deny:{}",
            obs.status.unwrap_or(0),
            obs.signal,
            obs.body_len,
            ct,
            obs.response_envelope_deny_hint
        )
    }

    fn is_obs_canary_match(&self, obs: &EndpointObservation) -> bool {
        if !obs.on_wire {
            return false;
        }
        let Some(status) = obs.status else {
            return false;
        };
        // Authenticated 403 is NEVER treated as an outer pre-routing Canary wall!
        if status == 403 && !is_synthetic_role(&obs.role) {
            return false;
        }
        self.is_obs_origin_fault(obs)
    }

    /// Record a wire or discovered endpoint observation into the 5-D penetration ledger and
    /// `OuterGateEquivalenceClass` table with optional explicit response skeleton / header hints.
    pub fn record_wire_observation_hypergraph(
        &mut self,
        obs: &EndpointObservation,
        response_skeleton_hash: Option<&str>,
        has_www_authenticate: bool,
        matches_canary: Option<bool>,
        revision: u64,
    ) {
        let is_pure_static_read = matches!(
            obs.method.trim().to_ascii_uppercase().as_str(),
            "GET" | "HEAD" | "OPTIONS" | "*"
        ) && is_static_asset_path(&obs.path)
            && !obs.path.contains('?')
            && !obs.vector.trim().starts_with("param:")
            && obs.req_body_keys.is_empty()
            && !obs.content_type.as_deref().is_some_and(|ct| {
                let lc = ct.to_ascii_lowercase();
                lc.contains("json") || lc.contains("graphql") || lc.contains("xml")
            });
        if is_pure_static_read || obs.method.eq_ignore_ascii_case("OPTIONS") {
            return;
        }
        self.fold_penetration_observation(
            obs,
            response_skeleton_hash,
            has_www_authenticate,
            matches_canary,
            revision,
        );
    }

    pub(super) fn fold_penetration_observation(
        &mut self,
        obs: &EndpointObservation,
        response_skeleton_hash: Option<&str>,
        has_www_authenticate: bool,
        matches_canary_override: Option<bool>,
        revision: u64,
    ) {
        let norm_origin =
            normalize_web_origin_url(&obs.origin).unwrap_or_else(|| obs.origin.trim().to_string());
        if obs.method.eq_ignore_ascii_case("OPTIONS") {
            return;
        }
        let epoch = self.credential_epoch;
        if obs.method != EndpointCoverageNode::DISCOVERED_METHOD {
            let placeholder_key = FiveDimOperationKey::new(
                &norm_origin,
                &obs.path_template,
                EndpointCoverageNode::DISCOVERED_METHOD,
                EndpointObservation::DEFAULT_OPERATION,
                epoch,
            );
            self.penetration_ledger.remove(&placeholder_key);
        }

        let op_key = FiveDimOperationKey::from_observation(obs, epoch);
        if self.penetration_ledger.len() >= MAX_ENDPOINT_NODES * 2
            && !self.penetration_ledger.contains_key(&op_key)
        {
            if obs.on_wire
                && let Some(evict_key) = self
                    .penetration_ledger
                    .values()
                    .filter(|rec| rec.depth == PenetrationDepth::Unprobed && rec.wire_attempts == 0)
                    .min_by(|a, b| {
                        a.last_updated_revision
                            .cmp(&b.last_updated_revision)
                            .then_with(|| a.key.cmp(&b.key))
                    })
                    .map(|rec| rec.key.clone())
            {
                self.penetration_ledger.remove(&evict_key);
            } else {
                return;
            }
        }

        let mut obs_params = BTreeSet::new();
        if let Some(p) = obs.vector.trim().strip_prefix("param:")
            && !p.trim().is_empty()
        {
            obs_params.insert(p.trim().to_string());
        }
        if let Some((_, query)) = obs.path.split_once('?') {
            for pair in query.split('&') {
                if let Some((k, _)) = pair.split_once('=')
                    && !k.trim().is_empty()
                    && k.len() <= 64
                {
                    obs_params.insert(k.trim().to_string());
                }
            }
        }

        let skel_hash = response_skeleton_hash
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| Self::default_obs_skeleton_hash(obs));

        let is_authenticated = !is_synthetic_role(&obs.role);
        let mut distinct_unauth_routes = 0usize;
        if obs.on_wire
            && obs.signal != EndpointSignal::Soft404
            && !is_authenticated
            && let Some(st) = obs.status
            && (st == 401 || ((200..300).contains(&st) && obs.response_envelope_deny_hint))
        {
            let cand_key = (norm_origin.clone(), st, skel_hash.clone());
            if self.unauth_gate_candidates.contains_key(&cand_key)
                || self.unauth_gate_candidates.len() < 512
            {
                let set = self.unauth_gate_candidates.entry(cand_key).or_default();
                if set.len() < 256 {
                    set.insert(op_key.clone());
                }
                let routes: BTreeSet<&str> = set.iter().map(|k| k.path_template.as_str()).collect();
                distinct_unauth_routes = routes.len();
            }
        }

        let matches_canary =
            matches_canary_override.unwrap_or_else(|| self.is_obs_canary_match(obs));
        let is_origin_fault = self.is_obs_origin_fault(obs);
        let obs_depth = obs.classify_penetration_depth(
            is_origin_fault,
            matches_canary,
            has_www_authenticate,
            distinct_unauth_routes >= 3,
        );

        let is_biz_2xx = self.is_obs_default_business_success(obs);
        let prev_auth_roles_count = self.known_auth_roles_count_for_origin(&norm_origin);
        let auth_roles_count = self.known_auth_roles_count_for_origin_with(
            &norm_origin,
            (is_biz_2xx && is_authenticated).then_some(obs.role.as_str()),
        );
        let surface_label = op_key.surface_label();

        let (final_depth, shape_count) = {
            let rec = self
                .penetration_ledger
                .entry(op_key.clone())
                .or_insert_with(|| OperationPenetrationRecord {
                    key: op_key.clone(),
                    ..OperationPenetrationRecord::default()
                });
            rec.param_names.extend(obs_params.iter().cloned());
            rec.body_keys.extend(obs.req_body_keys.iter().cloned());
            if obs.on_wire
                && !matches!(
                    obs.signal,
                    EndpointSignal::Discovered
                        | EndpointSignal::Denied
                        | EndpointSignal::NeedsApproval
                        | EndpointSignal::TransportError
                )
            {
                rec.wire_attempts = rec.wire_attempts.saturating_add(1);
                rec.roles_probed.insert(obs.role.clone());
                if obs.signal == EndpointSignal::Soft404 {
                    rec.saw_soft_404 = true;
                }
            }
            if obs_depth == PenetrationDepth::SchemaRejected {
                let shape_hash = compute_request_shape_hash(&obs_params, &obs.req_body_keys);
                rec.req_shape_hashes.insert(shape_hash);
            }
            if is_biz_2xx && is_authenticated {
                rec.roles_2xx.insert(obs.role.clone());
            }
            rec.required_axes = derive_physical_required_axes(
                &op_key.operation,
                auth_roles_count,
                !rec.roles_2xx.is_empty(),
            );
            rec.suggested_axes.extend(derive_suggested_axes(
                &op_key.method,
                &op_key.path_template,
                &rec.param_names,
                &rec.body_keys,
                auth_roles_count,
            ));
            rec.depth = rec.depth.max(obs_depth);
            if rec.depth == PenetrationDepth::Evaluated
                && !rec.required_axes.is_subset(&rec.evaluated_axes)
            {
                rec.depth = PenetrationDepth::HandlerReached;
            }
            rec.last_updated_revision = revision;
            rec.refresh_evaluated_promotion();
            (rec.depth, rec.req_shape_hashes.len())
        };
        if prev_auth_roles_count < 2 && auth_roles_count >= 2 {
            self.refresh_current_epoch_required_axes();
        }

        // Track 5xx skeleton clusters per origin for Valve 3 (`origin_degraded` >= 30% endpoints).
        if obs.on_wire && obs.status.is_some_and(|s| (500..600).contains(&s)) {
            let sk_key = (norm_origin.clone(), skel_hash.clone());
            if self.origin_5xx_skeletons.contains_key(&sk_key)
                || self.origin_5xx_skeletons.len() < 512
            {
                let eps = self.origin_5xx_skeletons.entry(sk_key).or_default();
                if eps.len() < 256 {
                    eps.insert(obs.path_template.clone());
                }
            }
        }

        // Safe Outer-Gate Equivalence Class (`OuterGateEquivalenceClass`) enrollment.
        // Strictly excludes authenticated `403` responses!
        if obs_depth == PenetrationDepth::OuterGated
            && OuterGateEquivalenceClass::can_cluster_observation(
                obs,
                matches_canary,
                has_www_authenticate,
                distinct_unauth_routes,
            )
            && let Some(st) = obs.status
        {
            let cred_class = if is_authenticated {
                format!("role:{}", obs.role.trim().to_ascii_lowercase())
            } else {
                "anon".to_string()
            };
            let class_id = format!("og:{norm_origin}:{cred_class}:{st}:{skel_hash}");
            let siblings_to_enroll: Vec<FiveDimOperationKey> = if distinct_unauth_routes >= 3 {
                self.unauth_gate_candidates
                    .get(&(norm_origin.clone(), st, skel_hash.clone()))
                    .map(|set| set.iter().cloned().collect())
                    .unwrap_or_else(|| vec![op_key.clone()])
            } else {
                vec![op_key.clone()]
            };

            if self.outer_gate_classes.contains_key(&class_id)
                || self.outer_gate_classes.len() < 256
            {
                let cls = self
                    .outer_gate_classes
                    .entry(class_id.clone())
                    .or_insert_with(|| OuterGateEquivalenceClass {
                        class_id: class_id.clone(),
                        origin: norm_origin.clone(),
                        credential_class: cred_class,
                        status: st,
                        response_skeleton_hash: skel_hash.clone(),
                        member_operations: BTreeSet::new(),
                        evaluated_defended_count: 0,
                        breakthrough_observed: false,
                    });
                for sib in &siblings_to_enroll {
                    cls.member_operations.insert(sib.clone());
                }
            }
            for sib in siblings_to_enroll {
                if let Some(sib_rec) = self.penetration_ledger.get_mut(&sib) {
                    sib_rec.outer_gate_class_id = Some(class_id.clone());
                    // Retroactively demote earlier `<3`-route unauth `200+deny_hint` siblings that
                    // had no real authenticated or 2xx handler penetration back to `OuterGated`.
                    if sib_rec.roles_2xx.is_empty()
                        && sib_rec.roles_probed.iter().all(|r| is_synthetic_role(r))
                        && sib_rec.depth == PenetrationDepth::HandlerReached
                    {
                        sib_rec.depth = PenetrationDepth::OuterGated;
                    }
                }
            }
        }

        // Breakthrough propagation & contract-blocker clearance once HandlerReached!
        if final_depth >= PenetrationDepth::HandlerReached {
            for cls in self.outer_gate_classes.values_mut() {
                if cls.origin == op_key.origin
                    && cls.member_operations.iter().any(|m| {
                        m.path_template == op_key.path_template
                            && m.method == op_key.method
                            && m.operation == op_key.operation
                    })
                {
                    cls.breakthrough_observed = true;
                }
            }
            if let Some(edge) = self.blocked_edges.get(&surface_label)
                && edge.required_capability == "missing_contract"
            {
                self.blocked_edges.remove(&surface_label);
            }
        } else if final_depth == PenetrationDepth::SchemaRejected && shape_count >= 3 {
            // Valve 1: SchemaRejected across >= 3 distinct request shapes transitions to BlockedEdge.
            self.blocked_edges.insert(
                surface_label.clone(),
                BlockedEdge {
                    surface_key: surface_label,
                    required_capability: "missing_contract".to_string(),
                    reason: format!(
                        "SchemaRejected (400/422) persisted across {shape_count} distinct request shapes"
                    ),
                    credential_epoch: epoch,
                    waived: false,
                },
            );
        }
    }

    pub fn mark_operation_axis_evaluated(&mut self, key: &FiveDimOperationKey, axis: RequiredAxis) {
        if let Some(rec) = self.penetration_ledger.get_mut(key) {
            rec.mark_axis_evaluated(axis);
        }
    }

    pub(super) fn fold_risk_coverage_into_penetration_axes(&mut self, cov: &RiskCoverageEntry) {
        let epoch = self.credential_epoch;
        let norm_area = crate::model::normalize_risk_area(&cov.risk_area);

        match cov.outcome {
            RiskCoverageOutcome::Reported => {
                let mut axes = BTreeSet::new();
                match norm_area {
                    Some("idor_bac") => {
                        axes.insert(RequiredAxis::AuthzCrossRole);
                    }
                    Some("mass_assignment") => {
                        axes.insert(RequiredAxis::MassAssignmentEcho);
                    }
                    Some("ssrf") => {
                        axes.insert(RequiredAxis::OutboundUrlFetch);
                    }
                    Some("sqli" | "xss" | "cmdi" | "path_traversal" | "file_upload") => {
                        axes.insert(RequiredAxis::InputInjectionOrTraversal);
                    }
                    Some("authn_session" | "crypto_protocol") => {
                        axes.insert(RequiredAxis::TokenOrCryptoIntegrity);
                    }
                    Some("info_leak") => {
                        axes.insert(RequiredAxis::ParamErrorOracle);
                    }
                    Some("business_logic") => {
                        axes.insert(RequiredAxis::NumericSignBoundary);
                    }
                    _ => {}
                }
                if axes.is_empty() {
                    return;
                }
                let target_label = cov.surface_key.trim();
                let mut op_keys = BTreeSet::new();
                if let Some((opt_m, orig, pt)) =
                    super::scope_risk::parse_concrete_surface_key_triplet(target_label)
                {
                    for k in self.penetration_ledger.keys() {
                        if k.credential_epoch != epoch
                            || !k.origin.eq_ignore_ascii_case(&orig)
                            || k.path_template != pt
                        {
                            continue;
                        }
                        let method_ok = match opt_m.as_deref() {
                            None | Some("*") => true,
                            Some(m) => k.method.eq_ignore_ascii_case(m),
                        };
                        if method_ok
                            && (k.surface_label().eq_ignore_ascii_case(target_label)
                                || !target_label.ends_with(']'))
                        {
                            op_keys.insert(k.clone());
                        }
                    }
                }
                for op_key in op_keys {
                    if self.is_business_operation_eligible_for_axes(&op_key) {
                        for &ax in &axes {
                            self.mark_operation_axis_evaluated(&op_key, ax);
                        }
                    }
                }
            }
            RiskCoverageOutcome::NoIssueObserved | RiskCoverageOutcome::RuledOut => {
                // v4.2.3 P0.1: Zero free-text `axes:` parsing and zero unconditional negative stamping.
                // Only `idor_bac` backed by a verified physical same-object cross-role denial pair
                // may fold `AuthzCrossRole` onto that exact operation.
                if norm_area != Some("idor_bac") {
                    return;
                }
                let Some(ref owner_h) = cov.owner_control_artifact_hash else {
                    return;
                };
                let Some(owner_obs) = self.resolve_observation_by_artifact(owner_h) else {
                    return;
                };
                let matched_pair = cov.artifact_hashes.iter().any(|gh| {
                    gh != owner_h
                        && self
                            .resolve_observation_by_artifact(gh)
                            .is_some_and(|guard_obs| {
                                self.verify_same_object_cross_role_denial_pair(
                                    &owner_obs, &guard_obs,
                                )
                            })
                });
                if !matched_pair {
                    return;
                }
                let op_key = FiveDimOperationKey::from_observation(&owner_obs, epoch);
                if let Some((opt_m, orig, pt)) =
                    super::scope_risk::parse_concrete_surface_key_triplet(&cov.surface_key)
                    && (!op_key.origin.eq_ignore_ascii_case(&orig)
                        || op_key.path_template != pt
                        || opt_m
                            .as_deref()
                            .is_some_and(|m| m != "*" && !op_key.method.eq_ignore_ascii_case(m)))
                {
                    return;
                }
                if self.is_business_operation_eligible_for_axes(&op_key) {
                    self.mark_operation_axis_evaluated(&op_key, RequiredAxis::AuthzCrossRole);
                }
            }
            _ => {}
        }
    }

    pub fn record_outer_gate_defended(&mut self, class_id: &str) {
        if let Some(cls) = self.outer_gate_classes.get_mut(class_id) {
            cls.evaluated_defended_count = cls.evaluated_defended_count.saturating_add(1);
        }
    }

    /// Parse `(normalized_origin, optional_path_template, optional_method, optional_operation)` from an `Intent`.
    pub(super) fn parse_intent_surface_components(
        &self,
        intent: &Intent,
    ) -> Option<ParsedIntentSurface> {
        let raw_target = intent.target.as_deref()?.trim();
        if raw_target.is_empty() {
            return None;
        }
        let (without_op, explicit_op) = if let Some(rest) = raw_target.strip_suffix(']')
            && let Some((head, op_part)) = rest.rsplit_once(" [")
        {
            let op_trimmed = op_part.trim();
            (
                head.trim(),
                (!op_trimmed.is_empty()).then(|| op_trimmed.to_string()),
            )
        } else {
            (raw_target, None)
        };

        let (explicit_method, url_candidate) = if let Some((m, rest)) = without_op.split_once(' ')
            && matches!(
                m.trim().to_ascii_uppercase().as_str(),
                "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
            ) {
            (Some(m.trim().to_ascii_uppercase()), rest.trim())
        } else {
            (None, without_op)
        };

        let first_atom = crate::projection::split_target_spec_atoms(url_candidate)
            .into_iter()
            .next()
            .unwrap_or(url_candidate);
        let parsed = if first_atom.starts_with("http://") || first_atom.starts_with("https://") {
            Url::parse(first_atom).ok()?
        } else {
            return None;
        };
        let norm_orig = normalize_web_origin_url(parsed.as_str())?;
        let raw_path = parsed.path();
        let extracted_url_op = EndpointObservation::extract_operation(
            explicit_method.as_deref().unwrap_or("GET"),
            first_atom,
            None,
        );
        let op_opt = explicit_op.or_else(|| {
            (!EndpointObservation::is_default_operation(&extracted_url_op))
                .then_some(extracted_url_op)
        });

        let mut path_opt = if raw_path.is_empty() || raw_path == "/" {
            None
        } else {
            Some(endpoint_path_template(raw_path))
        };

        if path_opt.is_none() {
            for text in [
                intent.domain_cell.as_deref().unwrap_or(""),
                intent.title.as_str(),
                intent.description.as_str(),
            ] {
                for tok in text.split(|c: char| {
                    c.is_whitespace()
                        || matches!(c, '"' | '\'' | '`' | '(' | ')' | '[' | ']' | ',' | ';')
                }) {
                    let clean = tok.trim_end_matches(['.', ':', '?', '!']);
                    if clean.starts_with('/') && clean.len() > 1 && !clean.starts_with("//") {
                        let path_only = clean.split('?').next().unwrap_or(clean);
                        let cand_pt = endpoint_path_template(path_only);
                        let lo = FiveDimOperationKey {
                            origin: norm_orig.clone(),
                            path_template: cand_pt.clone(),
                            method: String::new(),
                            operation: String::new(),
                            credential_epoch: 0,
                        };
                        let exists = self
                            .penetration_ledger
                            .range(lo..)
                            .take_while(|(k, _)| {
                                k.origin == norm_orig && k.path_template == cand_pt
                            })
                            .any(|(k, _)| k.credential_epoch == self.credential_epoch)
                            || self.outer_gate_classes.values().any(|cls| {
                                cls.origin == norm_orig
                                    && cls
                                        .member_operations
                                        .iter()
                                        .any(|m| m.path_template == cand_pt)
                            });
                        if exists {
                            path_opt = Some(cand_pt);
                            break;
                        }
                    }
                }
                if path_opt.is_some() {
                    break;
                }
            }
        }

        Some(ParsedIntentSurface {
            origin: norm_orig,
            path_template: path_opt,
            method: explicit_method,
            operation: op_opt,
        })
    }

    pub(super) fn resolve_intent_penetration_keys(
        &self,
        intent: &Intent,
    ) -> Vec<FiveDimOperationKey> {
        let Some(ParsedIntentSurface {
            origin: norm_orig,
            path_template: Some(pt),
            method: method_opt,
            operation: op_opt,
        }) = self.parse_intent_surface_components(intent)
        else {
            return Vec::new();
        };
        let epoch = self.credential_epoch;
        let lo = FiveDimOperationKey {
            origin: norm_orig.clone(),
            path_template: pt.clone(),
            method: String::new(),
            operation: String::new(),
            credential_epoch: 0,
        };
        let mut out: Vec<FiveDimOperationKey> = self
            .penetration_ledger
            .range(lo..)
            .take_while(|(k, _)| k.origin == norm_orig && k.path_template == pt)
            .filter(|(k, _)| {
                k.credential_epoch == epoch
                    && method_opt.as_deref().is_none_or(|m| k.method == m)
                    && op_opt.as_deref().is_none_or(|op| k.operation == op)
            })
            .map(|(k, _)| k.clone())
            .collect();
        if out.is_empty() {
            for cls in self.outer_gate_classes.values() {
                if cls.origin == norm_orig {
                    for m in &cls.member_operations {
                        if m.credential_epoch == epoch
                            && m.path_template == pt
                            && method_opt.as_deref().is_none_or(|meth| m.method == meth)
                            && op_opt.as_deref().is_none_or(|op| m.operation == op)
                            && !out.contains(m)
                        {
                            out.push(m.clone());
                        }
                    }
                }
            }
        }
        out
    }

    pub(super) fn fold_completed_intent_outer_gate_defended(&mut self, intent: &Intent) {
        let mut verdict_hashes: BTreeSet<String> = intent.evidence_artifact_hashes.clone();
        match &intent.settlement_verdict {
            Some(SettlementVerdict::Narrowed {
                guard_evidence_hashes,
                owner_control_artifact_hash,
                canary_artifact_hash,
                readback_artifact_hash,
                ..
            }) => {
                verdict_hashes.extend(guard_evidence_hashes.iter().cloned());
                if let Some(h) = owner_control_artifact_hash {
                    verdict_hashes.insert(h.clone());
                }
                if let Some(h) = canary_artifact_hash {
                    verdict_hashes.insert(h.clone());
                }
                if let Some(h) = readback_artifact_hash {
                    verdict_hashes.insert(h.clone());
                }
            }
            Some(SettlementVerdict::Opaque {
                blocker:
                    OpaqueBlockerKind::Auth401Expired
                    | OpaqueBlockerKind::Redirect3xxLogin
                    | OpaqueBlockerKind::WafOrRateLimit,
                raw_hashes,
                ..
            }) => {
                verdict_hashes.extend(raw_hashes.iter().cloned());
            }
            _ => return,
        }

        if !verdict_hashes.is_empty() {
            let has_finding_breakthrough = self.findings.values().any(|f| {
                f.status != FindingStatus::Rejected
                    && (f.artifact_hashes.iter().any(|h| verdict_hashes.contains(h))
                        || f.instances.iter().any(|inst| {
                            inst.artifact_hashes
                                .iter()
                                .any(|h| verdict_hashes.contains(h))
                        }))
            });
            let has_primitive_breakthrough = self.primitives.values().any(|p| {
                !p.invalidated && p.artifact_hashes.iter().any(|h| verdict_hashes.contains(h))
            });
            if has_finding_breakthrough || has_primitive_breakthrough {
                return;
            }
        }

        let epoch = self.credential_epoch;
        let mut class_ids: BTreeSet<String> = BTreeSet::new();
        for h in &verdict_hashes {
            if let Some(obs) = self.resolve_observation_by_artifact(h) {
                let op_key = FiveDimOperationKey::from_observation(&obs, epoch);
                if let Some(cid) = self
                    .penetration_ledger
                    .get(&op_key)
                    .and_then(|r| r.outer_gate_class_id.as_ref())
                {
                    class_ids.insert(cid.clone());
                }
                for cls in self.outer_gate_classes.values() {
                    if cls.member_operations.contains(&op_key) {
                        class_ids.insert(cls.class_id.clone());
                    }
                }
            }
        }

        for op_key in self.resolve_intent_penetration_keys(intent) {
            if let Some(cid) = self
                .penetration_ledger
                .get(&op_key)
                .and_then(|r| r.outer_gate_class_id.as_ref())
            {
                class_ids.insert(cid.clone());
            }
            for cls in self.outer_gate_classes.values() {
                if cls.member_operations.contains(&op_key) {
                    class_ids.insert(cls.class_id.clone());
                }
            }
        }

        let eligible: Vec<String> = class_ids
            .into_iter()
            .filter(|cid| {
                self.outer_gate_classes
                    .get(cid)
                    .is_some_and(|cls| !cls.breakthrough_observed)
            })
            .collect();
        for cid in eligible {
            self.record_outer_gate_defended(&cid);
        }
    }
}

pub(super) struct ParsedIntentSurface {
    pub(super) origin: String,
    pub(super) path_template: Option<String>,
    pub(super) method: Option<String>,
    pub(super) operation: Option<String>,
}

pub(crate) fn extract_blocked_edge_web_origin(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return None;
    }
    let without_op = if let Some(rest) = trimmed.strip_suffix(']')
        && let Some((head, _)) = rest.rsplit_once(" [")
    {
        head.trim()
    } else {
        trimmed
    };
    let atom = crate::projection::normalize_target_spec_atom(without_op);
    if let Some(norm) = normalize_web_origin_url(atom) {
        return Some(norm);
    }
    if let Some(scheme_end) = atom.find("://") {
        let after_scheme = &atom[scheme_end + 3..];
        let authority_end = after_scheme
            .find(['/', '?', '#', ' '])
            .unwrap_or(after_scheme.len());
        let origin_only = &atom[..scheme_end + 3 + authority_end];
        if let Some(norm) = normalize_web_origin_url(origin_only) {
            return Some(norm);
        }
    }
    None
}

fn extract_normalized_target_host_or_prefix(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return None;
    }
    let without_op = if let Some(rest) = trimmed.strip_suffix(']')
        && let Some((head, _)) = rest.rsplit_once(" [")
    {
        head.trim()
    } else {
        trimmed
    };
    let atom = crate::projection::normalize_target_spec_atom(without_op);
    let atom = atom.strip_prefix("origin:").unwrap_or(atom).trim();
    let atom = atom.strip_prefix("host:").unwrap_or(atom).trim();
    let atom = atom.strip_prefix("wildcard:").unwrap_or(atom).trim();
    let atom = atom.strip_prefix("*.").unwrap_or(atom);
    let atom = atom.strip_prefix('.').unwrap_or(atom);
    let norm = atom.trim().trim_end_matches('/').to_ascii_lowercase();
    (!norm.is_empty() && norm != "*").then_some(norm)
}
