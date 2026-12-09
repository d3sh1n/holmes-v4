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
            self.penetration_ledger
                .entry(next_key.clone())
                .or_insert_with(|| {
                    let mut next_suggested = old_rec.suggested_axes.clone();
                    next_suggested.extend(derive_suggested_axes(
                        &next_key.method,
                        &next_key.path_template,
                        &old_rec.param_names,
                        &old_rec.body_keys,
                        auth_roles_count,
                    ));
                    match old_rec.depth {
                        PenetrationDepth::Unprobed | PenetrationDepth::OuterGated => {
                            let next_required = derive_physical_required_axes(
                                &next_key.operation,
                                auth_roles_count,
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
                                auth_roles_count,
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

    pub fn unlock_blocked_edges_for_capability(&mut self, capability: &str) -> usize {
        let mut unlocked = 0usize;
        for edge in self.blocked_edges.values_mut() {
            if !edge.waived && capability_matches(capability, &edge.required_capability) {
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

    pub(super) fn refresh_current_epoch_required_axes(&mut self) {
        let auth_roles_count = self.known_auth_roles_count();
        let epoch = self.credential_epoch;
        for rec in self.penetration_ledger.values_mut() {
            if rec.key.credential_epoch != epoch {
                continue;
            }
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
        if is_static_asset_path(&obs.path) {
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
            return;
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
        let prev_auth_roles_count = self.known_auth_roles_count();
        let auth_roles_count = self.known_auth_roles_count_with(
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
        if !matches!(
            cov.outcome,
            RiskCoverageOutcome::NoIssueObserved
                | RiskCoverageOutcome::RuledOut
                | RiskCoverageOutcome::Reported
        ) {
            return;
        }
        let mut axes = BTreeSet::new();
        match crate::model::normalize_risk_area(&cov.risk_area) {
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
        if let Some(after) = cov.reason.split_once("axes:").map(|(_, r)| r) {
            let list_part = after.split([']', ' ']).next().unwrap_or("");
            for slug in list_part.split(',') {
                let axis_opt = match slug.trim() {
                    "authz_cross_role" => Some(RequiredAxis::AuthzCrossRole),
                    "param_error_oracle" => Some(RequiredAxis::ParamErrorOracle),
                    "input_injection_or_traversal" => Some(RequiredAxis::InputInjectionOrTraversal),
                    "outbound_url_fetch" => Some(RequiredAxis::OutboundUrlFetch),
                    "mass_assignment_echo" => Some(RequiredAxis::MassAssignmentEcho),
                    "numeric_sign_boundary" => Some(RequiredAxis::NumericSignBoundary),
                    "token_or_crypto_integrity" => Some(RequiredAxis::TokenOrCryptoIntegrity),
                    _ => None,
                };
                if let Some(ax) = axis_opt {
                    axes.insert(ax);
                }
            }
        }
        if axes.is_empty() {
            return;
        }
        let epoch = self.credential_epoch;
        let mut op_keys = BTreeSet::new();
        for h in &cov.artifact_hashes {
            if let Some(obs) = self.resolve_observation_by_artifact(h)
                && obs.on_wire
                && !self.is_obs_default_outer_gate_block(&obs)
            {
                op_keys.insert(FiveDimOperationKey::from_observation(&obs, epoch));
            }
        }
        let target_label = cov.surface_key.trim();
        if op_keys.is_empty() && !target_label.is_empty() {
            for k in self.penetration_ledger.keys() {
                if k.credential_epoch == epoch && k.surface_label() == target_label {
                    op_keys.insert(k.clone());
                }
            }
        }
        for op_key in op_keys {
            for &ax in &axes {
                self.mark_operation_axis_evaluated(&op_key, ax);
            }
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
