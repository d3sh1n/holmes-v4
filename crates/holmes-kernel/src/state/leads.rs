use std::collections::BTreeSet;

use super::CaseState;
use crate::cognition::{AnomalyLead, AnomalyLeadKind, SurfaceProfile};
use crate::model::{
    EndpointObservation, EndpointSignal, FiveDimOperationKey, is_static_asset_path,
    is_synthetic_role, normalize_web_origin_url,
};

impl CaseState {
    /// Returns `true` when `incoming` adds zero new information to `self.anomaly_leads`
    /// (idempotent exact-ID or semantic-signature duplicate), allowing `CaseStore::record_anomaly_lead`
    /// to avoid appending redundant `AnomalyLeadRecorded` events and inflating the ledger (`v4.6.9`).
    pub fn anomaly_lead_is_redundant(&self, incoming: &AnomalyLead) -> bool {
        let incoming_summary = incoming.summary.trim();
        let incoming_surface = incoming.surface_key.trim();
        let evidence_covered = |existing: &AnomalyLead| -> bool {
            existing.evidence_artifact_hashes.len() >= crate::MAX_ARTIFACT_REFS
                || incoming
                    .evidence_artifact_hashes
                    .is_subset(&existing.evidence_artifact_hashes)
        };
        if let Some(ex) = self.anomaly_leads.get(&incoming.id) {
            let summary_unchanged =
                incoming_summary.is_empty() || ex.summary.trim() == incoming_summary;
            let intent_unchanged = incoming.spawned_intent_id.is_none()
                || incoming.spawned_intent_id == ex.spawned_intent_id;
            let setup_unchanged =
                !ex.setup_chain.is_empty() || incoming.setup_chain.is_empty();
            let status_unchanged =
                ex.observed_status.is_some() || incoming.observed_status.is_none();
            let risk_unchanged = ex.risk_area.is_some() || incoming.risk_area.is_none();
            if ex.resolved == incoming.resolved
                && summary_unchanged
                && intent_unchanged
                && setup_unchanged
                && status_unchanged
                && risk_unchanged
                && evidence_covered(ex)
            {
                return true;
            }
        }
        if incoming.spawned_intent_id.is_none() {
            let incoming_dedup = incoming.dedup_key();
            for ex in self.anomaly_leads.values() {
                let semantic_match = ex.kind == incoming.kind
                    && ex.surface_key.trim().eq_ignore_ascii_case(incoming_surface)
                    && ex.risk_area == incoming.risk_area
                    && ex.summary.trim() == incoming_summary
                    && ex.resolved == incoming.resolved;
                let dedup_key_match = !ex.resolved
                    && !incoming.resolved
                    && incoming_dedup.is_some()
                    && ex.dedup_key() == incoming_dedup
                    && (incoming_summary.is_empty() || ex.summary.trim() == incoming_summary);
                if (semantic_match || dedup_key_match)
                    && evidence_covered(ex)
                    && (!ex.setup_chain.is_empty() || incoming.setup_chain.is_empty())
                    && (ex.observed_status.is_some() || incoming.observed_status.is_none())
                    && (ex.risk_area.is_some() || incoming.risk_area.is_none())
                {
                    return true;
                }
            }
        }
        false
    }

    /// Valve 2: Deduplicate `AnomalyLead` entries by `(response_skeleton_hash, root_cause_prefix)`.
    /// Returns `true` when inserted as a distinct lead, or `false` when coalesced into an existing lead.
    pub fn upsert_anomaly_lead(&mut self, mut incoming: AnomalyLead, revision: u64) -> bool {
        if incoming.recorded_at_revision == 0 {
            incoming.recorded_at_revision = revision;
        }
        if let Some(existing) = self.anomaly_leads.get_mut(&incoming.id) {
            for h in incoming.evidence_artifact_hashes {
                if existing.evidence_artifact_hashes.len() < crate::MAX_ARTIFACT_REFS {
                    existing.evidence_artifact_hashes.insert(h);
                }
            }
            if existing.setup_chain.is_empty() && !incoming.setup_chain.is_empty() {
                existing.setup_chain = incoming.setup_chain;
            }
            if existing.observed_status.is_none() {
                existing.observed_status = incoming.observed_status;
            }
            if existing.risk_area.is_none() {
                existing.risk_area = incoming.risk_area;
            }
            if incoming.spawned_intent_id.is_some() {
                existing.spawned_intent_id = incoming.spawned_intent_id;
            }
            existing.resolved = incoming.resolved;
            if !incoming.summary.trim().is_empty() {
                existing.summary = incoming.summary;
            }
            existing.recorded_at_revision = revision;
            return false;
        }

        if let Some(dedup_k) = incoming.dedup_key()
            && let Some(existing_id) = self
                .anomaly_leads
                .iter()
                .find(|(_, l)| !l.resolved && l.dedup_key() == Some(dedup_k.clone()))
                .map(|(id, _)| id.clone())
            && let Some(existing) = self.anomaly_leads.get_mut(&existing_id)
        {
            for h in incoming.evidence_artifact_hashes {
                if existing.evidence_artifact_hashes.len() < crate::MAX_ARTIFACT_REFS {
                    existing.evidence_artifact_hashes.insert(h);
                }
            }
            if existing.setup_chain.is_empty() && !incoming.setup_chain.is_empty() {
                existing.setup_chain = incoming.setup_chain;
            }
            if existing.observed_status.is_none() {
                existing.observed_status = incoming.observed_status;
            }
            if existing.risk_area.is_none() {
                existing.risk_area = incoming.risk_area;
            }
            if existing.spawned_intent_id.is_none() && incoming.spawned_intent_id.is_some() {
                existing.spawned_intent_id = incoming.spawned_intent_id;
            }
            return false;
        }

        if self.anomaly_leads.len() < 512 {
            self.anomaly_leads.insert(incoming.id.clone(), incoming);
            true
        } else {
            false
        }
    }

    /// Valve 3: True when `>= 30%` (and at least 2) of an origin's known endpoints share the same `5xx` skeleton.
    pub fn is_origin_degraded(&self, origin: &str) -> bool {
        self.is_module_degraded(origin, "")
    }

    /// Valve 3 (module-scoped): True when `>= 30%` (and at least 2) of an origin/module's known
    /// endpoints share the exact same `5xx` response skeleton.
    pub fn is_module_degraded(&self, origin: &str, module_prefix: &str) -> bool {
        let norm_origin =
            normalize_web_origin_url(origin).unwrap_or_else(|| origin.trim().to_string());
        let prefix = module_prefix.trim();
        let mut known_paths: BTreeSet<&str> = self
            .endpoints
            .values()
            .filter(|n| n.origin == norm_origin && n.path_template.starts_with(prefix))
            .map(|n| n.path_template.as_str())
            .collect();
        for key in self.penetration_ledger.keys() {
            if key.origin == norm_origin && key.path_template.starts_with(prefix) {
                known_paths.insert(key.path_template.as_str());
            }
        }
        let total = known_paths.len();
        if total < 2 {
            return false;
        }
        let max_shared = self
            .origin_5xx_skeletons
            .iter()
            .filter(|((orig, _), _)| orig == &norm_origin)
            .map(|(_, paths)| paths.iter().filter(|p| p.starts_with(prefix)).count())
            .max()
            .unwrap_or(0);
        max_shared >= 2 && max_shared * 100 >= total * 30
    }

    /// Valve 1: Residual re-dispatch gate for surfaces blocked by `SchemaRejected` 3-shape cap (`missing_contract`).
    /// Blocks re-dispatch unless a genuine state `delta` (new fixture, new contract keys, or higher `credential_epoch`) occurred.
    pub fn is_surface_blocked_without_delta(
        &self,
        surface_key: &str,
        has_new_fixture: bool,
        has_new_contract_keys: bool,
        last_try_epoch: u64,
    ) -> bool {
        let Some(edge) = self.blocked_edges.get(surface_key.trim()) else {
            return false;
        };
        if edge.waived {
            return false;
        }
        let epoch_advanced = self.credential_epoch > last_try_epoch.max(edge.credential_epoch);
        if edge.required_capability == "missing_contract" {
            !(has_new_fixture || has_new_contract_keys || epoch_advanced)
        } else {
            !epoch_advanced
        }
    }

    /// 0-Token Cross-Role & Auth-Differential Wire Anomaly Detector (`v4.1`).
    ///
    /// - Flags cross-role `2xx` non-deny data/mutation leaks (`CrossRoleBusinessLeak`) and
    ///   `auth 5xx vs anon 4xx` differentials (`Auth5xxVsAnon4xx`).
    /// - Explicitly DOES NOT flag "owner `200` + attacker clean `403` or `404`" (normal resource-hiding defense!).
    pub fn detect_wire_anomaly_lead(
        &self,
        obs: &EndpointObservation,
        response_skeleton_hash: Option<&str>,
    ) -> Option<AnomalyLead> {
        if !obs.on_wire || is_static_asset_path(&obs.path) {
            return None;
        }
        let status = obs.status?;
        // Hard negative guard: clean 401/403/404/410, Soft404, or 2xx denial envelopes NEVER spawn an anomaly!
        if matches!(status, 401 | 403 | 404 | 410)
            || obs.signal == EndpointSignal::Soft404
            || obs.response_envelope_deny_hint
        {
            return None;
        }

        let norm_origin =
            normalize_web_origin_url(&obs.origin).unwrap_or_else(|| obs.origin.trim().to_string());
        let m_up = obs.method.trim().to_ascii_uppercase();
        let op = obs.effective_operation();
        let skel = response_skeleton_hash
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| Self::default_obs_skeleton_hash(obs));
        let op_key = FiveDimOperationKey::new(
            &norm_origin,
            &obs.path_template,
            &m_up,
            &op,
            self.credential_epoch,
        );
        let surface_key = op_key.surface_label();
        let is_authenticated = !is_synthetic_role(&obs.role);

        // 1. Cross-role `2xx` non-deny data/mutation leak (`CrossRoleBusinessLeak`).
        if self.is_obs_default_business_success(obs) && is_authenticated {
            if self
                .fixture_bag
                .anonymous_public_callsites
                .contains(&obs.path_template)
            {
                return None;
            }
            let wire_bucket = self.method_wire_index.get(&(
                norm_origin.clone(),
                obs.path_template.clone(),
                m_up.clone(),
            ));
            let anon_gets_same_public_2xx = wire_bucket.is_some_and(|b| {
                b.iter().any(|prior| {
                    is_synthetic_role(&prior.role)
                        && prior.path == obs.path
                        && prior.effective_operation() == op
                        && self.is_obs_default_business_success(prior)
                        && prior.body_len.abs_diff(obs.body_len) <= 4
                })
            });

            // Check (a): request path/query references an active fixture owned by a DIFFERENT role!
            let path_toks: Vec<&str> = obs
                .path
                .split(['/', '?', '&', '='])
                .filter(|s| !s.is_empty())
                .collect();
            let foreign_owner_fixture = self.fixture_bag.active_fixtures().find(|f| {
                !is_synthetic_role(&f.owner_role)
                    && !f.owner_role.eq_ignore_ascii_case(&obs.role)
                    && path_toks.iter().any(|tok| *tok == f.id_value)
            });

            // Check (b): another authenticated role already succeeded (`2xx`) on the exact same
            // object-bearing path, write mutation, or privileged sub-operation.
            let op_lc = op.to_ascii_lowercase();
            let is_self_scoped_op = op_lc == "gql:me"
                || op_lc.starts_with("gql:my")
                || op_lc == "act:me"
                || op_lc.starts_with("act:my");
            let is_sensitive_shared_surface = obs.path != obs.path_template
                || matches!(m_up.as_str(), "POST" | "PUT" | "PATCH" | "DELETE")
                || (op != EndpointObservation::DEFAULT_OPERATION && !is_self_scoped_op);
            let prior_other_role_2xx = is_sensitive_shared_surface
                && !anon_gets_same_public_2xx
                && wire_bucket.is_some_and(|b| {
                    b.iter().any(|prior| {
                        !is_synthetic_role(&prior.role)
                            && !prior.role.eq_ignore_ascii_case(&obs.role)
                            && prior.path == obs.path
                            && prior.effective_operation() == op
                            && self.is_obs_default_business_success(prior)
                    })
                });

            if let Some(fx) = foreign_owner_fixture {
                let mut evidence = BTreeSet::new();
                if let Some(ref h) = obs.artifact_hash {
                    evidence.insert(h.clone());
                }
                let lead_id = format!(
                    "lead-bola-{}-r{}",
                    &blake3::hash(format!("{surface_key}:{}:{}", obs.role, fx.id_value).as_bytes())
                        .to_hex()
                        .as_str()[..10],
                    self.revision
                );
                return Some(AnomalyLead {
                    id: lead_id,
                    kind: AnomalyLeadKind::CrossRoleBusinessLeak,
                    surface_key: surface_key.clone(),
                    summary: format!(
                        "Role '{}' received 2xx ({}B) accessing {} fixture '{}' owned by '{}'",
                        obs.role, obs.body_len, fx.entity_type, fx.id_value, fx.owner_role
                    ),
                    setup_chain: Vec::new(),
                    active_role: Some(obs.role.clone()),
                    evidence_artifact_hashes: evidence,
                    response_skeleton_hash: skel,
                    root_cause_prefix: format!("{surface_key}#idor_bac"),
                    suggested_profile: SurfaceProfile::HttpCore,
                    observed_status: Some(status),
                    risk_area: Some("idor_bac".into()),
                    resolved: false,
                    recorded_at_revision: self.revision,
                    spawned_intent_id: None,
                });
            } else if prior_other_role_2xx {
                let mut evidence = BTreeSet::new();
                if let Some(ref h) = obs.artifact_hash {
                    evidence.insert(h.clone());
                }
                let lead_id = format!(
                    "lead-xrole-{}-r{}",
                    &blake3::hash(format!("{surface_key}:{}:{}", obs.role, obs.path).as_bytes())
                        .to_hex()
                        .as_str()[..10],
                    self.revision
                );
                return Some(AnomalyLead {
                    id: lead_id,
                    kind: AnomalyLeadKind::CrossRoleBusinessLeak,
                    surface_key: surface_key.clone(),
                    summary: format!(
                        "Cross-role 2xx ({}B) on '{}' under role '{}'",
                        obs.body_len, obs.path, obs.role
                    ),
                    setup_chain: Vec::new(),
                    active_role: Some(obs.role.clone()),
                    evidence_artifact_hashes: evidence,
                    response_skeleton_hash: skel,
                    root_cause_prefix: format!("{surface_key}#idor_bac"),
                    suggested_profile: SurfaceProfile::HttpCore,
                    observed_status: Some(status),
                    risk_area: Some("idor_bac".into()),
                    resolved: false,
                    recorded_at_revision: self.revision,
                    spawned_intent_id: None,
                });
            }
        }

        // 2. Authenticated 5xx vs Anonymous 4xx differential (`Auth5xxVsAnon4xx`).
        if !self.is_origin_degraded(&norm_origin) {
            let wire_bucket = self.method_wire_index.get(&(
                norm_origin.clone(),
                obs.path_template.clone(),
                m_up.clone(),
            ));
            if is_authenticated
                && (500..600).contains(&status)
                && obs.signal != EndpointSignal::Soft500
                && !self.is_obs_origin_fault(obs)
                && wire_bucket.is_some_and(|b| {
                    b.iter().any(|prior| {
                        is_synthetic_role(&prior.role)
                            && prior.effective_operation() == op
                            && prior.status.is_some_and(|st| (400..500).contains(&st))
                    })
                })
            {
                let mut evidence = BTreeSet::new();
                if let Some(ref h) = obs.artifact_hash {
                    evidence.insert(h.clone());
                }
                let lead_id = format!(
                    "lead-auth5xx-{}-r{}",
                    &blake3::hash(surface_key.as_bytes()).to_hex().as_str()[..10],
                    self.revision
                );
                return Some(AnomalyLead {
                    id: lead_id,
                    kind: AnomalyLeadKind::Auth5xxVsAnon4xx,
                    surface_key: surface_key.clone(),
                    summary: format!(
                        "Authenticated role '{}' triggered HTTP {status} while anonymous requests returned 4xx on {surface_key}",
                        obs.role
                    ),
                    setup_chain: Vec::new(),
                    active_role: Some(obs.role.clone()),
                    evidence_artifact_hashes: evidence,
                    response_skeleton_hash: skel,
                    root_cause_prefix: format!("{surface_key}#auth_5xx"),
                    suggested_profile: SurfaceProfile::HttpCore,
                    observed_status: Some(status),
                    risk_area: Some("business_logic".into()),
                    resolved: false,
                    recorded_at_revision: self.revision,
                    spawned_intent_id: None,
                });
            } else if !is_authenticated
                && (400..500).contains(&status)
                && let Some(auth_5xx_obs) = wire_bucket.and_then(|b| {
                    b.iter().find(|prior| {
                        !is_synthetic_role(&prior.role)
                            && prior.effective_operation() == op
                            && prior.status.is_some_and(|st| (500..600).contains(&st))
                            && prior.signal != EndpointSignal::Soft500
                            && !self.is_obs_origin_fault(prior)
                    })
                })
            {
                let mut evidence = BTreeSet::new();
                if let Some(ref h) = auth_5xx_obs.artifact_hash {
                    evidence.insert(h.clone());
                }
                if let Some(ref h) = obs.artifact_hash {
                    evidence.insert(h.clone());
                }
                let auth_skel = Self::default_obs_skeleton_hash(auth_5xx_obs);
                let lead_id = format!(
                    "lead-auth5xx-{}-r{}",
                    &blake3::hash(surface_key.as_bytes()).to_hex().as_str()[..10],
                    self.revision
                );
                return Some(AnomalyLead {
                    id: lead_id,
                    kind: AnomalyLeadKind::Auth5xxVsAnon4xx,
                    surface_key: surface_key.clone(),
                    summary: format!(
                        "Authenticated role '{}' triggered HTTP {} while anonymous request returned HTTP {status} on {surface_key}",
                        auth_5xx_obs.role,
                        auth_5xx_obs.status.unwrap_or(500)
                    ),
                    setup_chain: Vec::new(),
                    active_role: Some(auth_5xx_obs.role.clone()),
                    evidence_artifact_hashes: evidence,
                    response_skeleton_hash: auth_skel,
                    root_cause_prefix: format!("{surface_key}#auth_5xx"),
                    suggested_profile: SurfaceProfile::HttpCore,
                    observed_status: auth_5xx_obs.status.or(Some(500)),
                    risk_area: Some("business_logic".into()),
                    resolved: false,
                    recorded_at_revision: self.revision,
                    spawned_intent_id: None,
                });
            }
        }

        None
    }

    /// Detect and insert (deduplicated by `(response_skeleton_hash, root_cause_prefix)`) a wire anomaly lead.
    pub fn evaluate_and_record_wire_anomaly(
        &mut self,
        obs: &EndpointObservation,
        response_skeleton_hash: Option<&str>,
    ) -> Option<AnomalyLead> {
        let lead = self.detect_wire_anomaly_lead(obs, response_skeleton_hash)?;
        if self.upsert_anomaly_lead(lead.clone(), self.revision) {
            Some(lead)
        } else {
            None
        }
    }
}

pub(super) fn clip_utf8_state(s: &str, max_bytes: usize) -> String {
    let trimmed = s.trim();
    if trimmed.len() <= max_bytes {
        return trimmed.to_string();
    }
    let mut end = max_bytes.saturating_sub(3);
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &trimmed[..end])
}
