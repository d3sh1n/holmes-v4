//! Vault-safe `ParameterDataflowGraph`, `SecretMaterialRef`, and `JsonSchemaSkeleton` (`v4.5` Wave 1C).
//!
//! Enforces the strict Vault secret boundary (`Review §4.5`): raw credentials, session tokens,
//! CSRF tokens, nonces, and storage secrets NEVER enter `CaseState`, `events.jsonl`, `ScopedContextLens`,
//! `Estate`, or `MindPalace`. Only content-fingerprinted `SecretMaterialRef` handles and non-secret
//! structural parameter/schema relationships are stored on the ledger.

use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::model::{EndpointObservation, FiveDimOperationKey};
use crate::redact::{
    is_sensitive_header_name, is_sensitive_json_key_name, looks_like_inline_auth_token,
};

/// Hard byte ceiling (`1,536` bytes = `1.5 KiB`) on `TypedDataflowSlice` injected into
/// `ScopedContextLens` so Worker prompts retain parameter/fixture memory across sliding compaction
/// without prompt bloat (`v4.5` Wave 1C).
pub const MAX_TYPED_DATAFLOW_SLICE_BYTES: usize = 1_536;
pub const MAX_DATAFLOW_SECRET_REFS: usize = 256;
pub const MAX_DATAFLOW_EDGES: usize = 256;
pub const MAX_SCHEMA_SKELETONS: usize = 256;

/// Privileged / state-bearing field names whose presence in read responses (`GET`) alongside
/// absence from write requests (`POST`/`PUT`/`PATCH`) signals a mass-assignment candidate (`v4.5` Wave 1C).
const PRIVILEGED_SCHEMA_CANDIDATE_KEYS: &[&str] = &[
    "role",
    "roles",
    "is_admin",
    "isadmin",
    "admin",
    "tenant_id",
    "tenantid",
    "org_id",
    "orgid",
    "organization_id",
    "owner_id",
    "ownerid",
    "account_id",
    "permissions",
    "scopes",
    "tier",
    "plan",
    "balance",
    "credits",
    "approved",
    "verified",
    "is_verified",
    "status",
    "state",
    "price",
    "discount",
    "fee",
];

/// Vault/SessionBus reference to sensitive or ephemeral material (`v4.5` Wave 1C Review §4.5).
///
/// Stores ONLY metadata and a 12-hex BLAKE3 fingerprint — NEVER the raw token, cookie, or nonce.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SecretMaterialRef {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_entry_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_id: Option<String>,
    pub key_name: String,
    /// 12-hex BLAKE3 prefix of the raw secret value (`blake3(raw)[..12]`), solely for rotation/equality tracking.
    pub secret_fingerprint: String,
    pub origin: String,
    pub principal: String,
    pub credential_epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minted_by_execution_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
}

impl SecretMaterialRef {
    /// Construct a `SecretMaterialRef` from a raw runtime value, immediately hashing the value into
    /// a non-reversible 12-hex BLAKE3 fingerprint and discarding the plaintext.
    #[allow(clippy::too_many_arguments)]
    pub fn from_raw_secret(
        vault_entry_id: Option<String>,
        slot_id: Option<String>,
        key_name: impl Into<String>,
        raw_secret_value: &str,
        origin: impl Into<String>,
        principal: impl Into<String>,
        credential_epoch: u64,
        minted_by_execution_id: Option<String>,
        expires_at_ms: Option<u64>,
    ) -> Self {
        let fp = blake3::hash(raw_secret_value.as_bytes()).to_hex();
        Self {
            vault_entry_id,
            slot_id,
            key_name: key_name.into(),
            secret_fingerprint: fp[..12].to_string(),
            origin: origin.into(),
            principal: principal.into(),
            credential_epoch,
            minted_by_execution_id,
            expires_at_ms,
        }
    }

    pub fn ref_key(&self) -> String {
        format!(
            "{}::{}::{}::{}",
            self.origin,
            self.principal,
            self.slot_id.as_deref().unwrap_or("-"),
            self.key_name.to_ascii_lowercase()
        )
    }
}

/// Classification of a cross-endpoint parameter binding (`v4.5` Wave 1C).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ParameterValueKind {
    EntityHandle {
        entity_family: String,
        sample_shape: String,
        /// Populated ONLY when verified non-secret (`!is_sensitive_key && !looks_like_inline_auth_token`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        non_sensitive_preview: Option<String>,
    },
    CsrfOrNonceRef {
        material_ref: SecretMaterialRef,
    },
    WorkflowHandleRef {
        material_ref: SecretMaterialRef,
    },
    TenantBoundaryRef {
        material_ref: SecretMaterialRef,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DataflowEdge {
    pub producer_op: String,
    pub consumer_op: String,
    pub param_name: String,
    pub value_kind: ParameterValueKind,
    pub last_seen_revision: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct JsonSchemaSkeleton {
    pub resource_key: String,
    pub origin: String,
    pub path_template: String,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub observed_write_keys: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub observed_read_keys: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub mass_assignment_candidates: BTreeSet<String>,
}

impl JsonSchemaSkeleton {
    pub fn recompute_mass_assignment_candidates(&mut self) {
        let write_lc: BTreeSet<String> = self
            .observed_write_keys
            .iter()
            .map(|k| k.to_ascii_lowercase())
            .collect();
        self.mass_assignment_candidates.clear();
        for rk in &self.observed_read_keys {
            let rkl = rk.to_ascii_lowercase();
            if write_lc.contains(&rkl) {
                continue;
            }
            let is_priv = PRIVILEGED_SCHEMA_CANDIDATE_KEYS
                .iter()
                .any(|cand| rkl == *cand || rkl.ends_with(&format!("_{cand}")));
            if is_priv && self.mass_assignment_candidates.len() < 16 {
                self.mass_assignment_candidates.insert(rk.clone());
            }
        }
    }
}

/// Compact `<= 1.5 KiB` projection injected into `ScopedContextLens` (`v4.5` Wave 1C).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TypedDataflowSlice {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entity_bindings: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secret_material_refs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cross_step_edges: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mass_assignment_candidates: Vec<String>,
}

impl TypedDataflowSlice {
    pub fn is_empty(&self) -> bool {
        self.entity_bindings.is_empty()
            && self.secret_material_refs.is_empty()
            && self.cross_step_edges.is_empty()
            && self.mass_assignment_candidates.is_empty()
    }
}

/// In-memory / replay-deterministic parameter & schema dataflow graph (`v4.5` Wave 1C).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParameterDataflowGraph {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub secret_refs: BTreeMap<String, SecretMaterialRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub edges: Vec<DataflowEdge>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub schema_skeletons: BTreeMap<String, JsonSchemaSkeleton>,
    /// Tracks which operation last observed a given non-secret parameter name (`(origin, param_lc) -> op_label`).
    #[serde(skip)]
    producer_by_param: BTreeMap<(String, String), String>,
}

pub fn is_secret_or_ephemeral_param_name(name: &str) -> bool {
    let lc = name.trim().to_ascii_lowercase();
    is_sensitive_json_key_name(&lc)
        || is_sensitive_header_name(&lc)
        || lc.contains("csrf")
        || lc.contains("xsrf")
        || lc.contains("nonce")
        || lc.contains("token")
        || lc.contains("secret")
        || lc.contains("password")
        || lc.contains("passwd")
        || lc.contains("session")
        || lc.contains("jwt")
        || lc.contains("signature")
}

pub fn sanitize_non_sensitive_entity_preview(param_name: &str, raw_val: &str) -> Option<String> {
    let trimmed = raw_val.trim();
    if trimmed.is_empty()
        || trimmed.len() > 48
        || is_secret_or_ephemeral_param_name(param_name)
        || looks_like_inline_auth_token(trimmed)
        || trimmed.contains("[REDACTED]")
    {
        return None;
    }
    // Reject high-entropy opaque tokens (>24 alnum/base64 chars without separator or clear numeric/slug prefix).
    if trimmed.len() > 24 && !trimmed.chars().all(|c| c.is_ascii_digit() || c == '-') {
        return None;
    }
    Some(trimmed.to_string())
}

fn resource_family_path(path_template: &str) -> String {
    let mut segs: Vec<&str> = path_template.split('/').filter(|s| !s.is_empty()).collect();
    while segs
        .last()
        .is_some_and(|last| last.starts_with('{') && last.ends_with('}'))
    {
        segs.pop();
    }
    if segs.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", segs.join("/"))
    }
}

impl ParameterDataflowGraph {
    pub fn upsert_secret_ref(&mut self, mat_ref: SecretMaterialRef) {
        let key = mat_ref.ref_key();
        if self.secret_refs.len() >= MAX_DATAFLOW_SECRET_REFS
            && !self.secret_refs.contains_key(&key)
            && let Some(first_k) = self.secret_refs.keys().next().cloned()
        {
            self.secret_refs.remove(&first_k);
        }
        self.secret_refs.insert(key, mat_ref);
    }

    pub fn observe_endpoint_exchange(
        &mut self,
        obs: &EndpointObservation,
        resp_json_keys: &[String],
        credential_epoch: u64,
        revision: u64,
    ) {
        if !obs.on_wire {
            return;
        }
        let op_key = FiveDimOperationKey::from_observation(obs, credential_epoch);
        let op_label = format!("{} {}{}", op_key.method, obs.origin, obs.path_template);
        let fam_path = resource_family_path(&obs.path_template);
        let skel_key = format!("{}{}", obs.origin, fam_path);

        if self.schema_skeletons.len() < MAX_SCHEMA_SKELETONS
            || self.schema_skeletons.contains_key(&skel_key)
        {
            let skel = self
                .schema_skeletons
                .entry(skel_key.clone())
                .or_insert_with(|| JsonSchemaSkeleton {
                    resource_key: skel_key,
                    origin: obs.origin.clone(),
                    path_template: fam_path,
                    ..JsonSchemaSkeleton::default()
                });
            let is_write = matches!(op_key.method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE");
            if is_write {
                for k in &obs.req_body_keys {
                    if skel.observed_write_keys.len() < 64 {
                        skel.observed_write_keys.insert(k.clone());
                    }
                }
            }
            for rk in resp_json_keys {
                if skel.observed_read_keys.len() < 64 {
                    skel.observed_read_keys.insert(rk.clone());
                }
            }
            skel.recompute_mass_assignment_candidates();
        }

        // Record response keys as potential parameter producers on this origin.
        for rk in resp_json_keys {
            let rkl = rk.trim().to_ascii_lowercase();
            if rkl.is_empty() {
                continue;
            }
            if is_secret_or_ephemeral_param_name(rk) {
                // Store fingerprint-only reference placeholder (no raw secret value!).
                let sref = SecretMaterialRef {
                    vault_entry_id: None,
                    slot_id: None,
                    key_name: rk.clone(),
                    secret_fingerprint: format!(
                        "obs-{}",
                        &blake3::hash(format!("{}:{}:{}", obs.origin, rk, revision).as_bytes())
                            .to_hex()[..8]
                    ),
                    origin: obs.origin.clone(),
                    principal: obs.role.clone(),
                    credential_epoch,
                    minted_by_execution_id: obs.execution_id.clone(),
                    expires_at_ms: None,
                };
                self.upsert_secret_ref(sref);
            }
            self.producer_by_param
                .insert((obs.origin.clone(), rkl), op_label.clone());
        }

        // Link consumer request body keys back to known producer operations on the same origin.
        for req_k in &obs.req_body_keys {
            let rkl = req_k.trim().to_ascii_lowercase();
            if rkl.is_empty() {
                continue;
            }
            if let Some(prod_op) = self
                .producer_by_param
                .get(&(obs.origin.clone(), rkl.clone()))
                .cloned()
                && prod_op != op_label
            {
                let vkind = if is_secret_or_ephemeral_param_name(req_k) {
                    ParameterValueKind::CsrfOrNonceRef {
                        material_ref: SecretMaterialRef {
                            vault_entry_id: None,
                            slot_id: None,
                            key_name: req_k.clone(),
                            secret_fingerprint: "redacted_ref".into(),
                            origin: obs.origin.clone(),
                            principal: obs.role.clone(),
                            credential_epoch,
                            minted_by_execution_id: obs.execution_id.clone(),
                            expires_at_ms: None,
                        },
                    }
                } else {
                    ParameterValueKind::EntityHandle {
                        entity_family: req_k.clone(),
                        sample_shape: "scalar_key".into(),
                        non_sensitive_preview: None,
                    }
                };
                self.push_edge(DataflowEdge {
                    producer_op: prod_op,
                    consumer_op: op_label.clone(),
                    param_name: req_k.clone(),
                    value_kind: vkind,
                    last_seen_revision: revision,
                });
            }
        }
    }

    pub fn observe_wire_plan_execution(
        &mut self,
        exec: &crate::wire_plan::WirePlanExecution,
        credential_epoch: u64,
        revision: u64,
    ) {
        let mut prev_op: Option<(String, String)> = None;
        for step in &exec.step_receipts {
            let Some(parsed) = url::Url::parse(&step.resolved_url).ok() else {
                continue;
            };
            let origin = parsed.origin().ascii_serialization();
            let tpl = crate::model::endpoint_path_template(parsed.path());
            let cur_op = format!("{} {origin}{tpl}", step.method);
            let principal = step
                .auth_profile
                .clone()
                .unwrap_or_else(|| "default".into());
            for var in &step.extracted_var_names {
                if is_secret_or_ephemeral_param_name(var) {
                    let sref = SecretMaterialRef {
                        vault_entry_id: step.auth_profile.clone(),
                        slot_id: None,
                        key_name: var.clone(),
                        secret_fingerprint: format!(
                            "wp-{}",
                            &blake3::hash(format!("{}:{var}:{}", exec.id, revision).as_bytes())
                                .to_hex()[..8]
                        ),
                        origin: origin.clone(),
                        principal: principal.clone(),
                        credential_epoch,
                        minted_by_execution_id: step.execution_id.clone(),
                        expires_at_ms: None,
                    };
                    self.upsert_secret_ref(sref);
                }
                self.producer_by_param
                    .insert((origin.clone(), var.to_ascii_lowercase()), cur_op.clone());
            }
            if let Some((p_op, p_var)) = prev_op.take()
                && p_op != cur_op
            {
                let vkind = if is_secret_or_ephemeral_param_name(&p_var) {
                    ParameterValueKind::CsrfOrNonceRef {
                        material_ref: SecretMaterialRef {
                            vault_entry_id: step.auth_profile.clone(),
                            slot_id: None,
                            key_name: p_var.clone(),
                            secret_fingerprint: "wp_ephemeral".into(),
                            origin: origin.clone(),
                            principal,
                            credential_epoch,
                            minted_by_execution_id: step.execution_id.clone(),
                            expires_at_ms: None,
                        },
                    }
                } else {
                    let preview = exec
                        .frozen_bindings
                        .iter()
                        .find(|(k, _)| k.ends_with(&format!(".{p_var}")) || *k == &p_var)
                        .and_then(|(_, v)| sanitize_non_sensitive_entity_preview(&p_var, v));
                    ParameterValueKind::EntityHandle {
                        entity_family: p_var.clone(),
                        sample_shape: "wire_plan_var".into(),
                        non_sensitive_preview: preview,
                    }
                };
                self.push_edge(DataflowEdge {
                    producer_op: p_op,
                    consumer_op: cur_op.clone(),
                    param_name: p_var,
                    value_kind: vkind,
                    last_seen_revision: revision,
                });
            }
            if let Some(first_var) = step.extracted_var_names.first() {
                prev_op = Some((cur_op, first_var.clone()));
            }
        }
    }

    pub fn push_edge(&mut self, edge: DataflowEdge) {
        if let Some(ex) = self.edges.iter_mut().find(|e| {
            e.producer_op == edge.producer_op
                && e.consumer_op == edge.consumer_op
                && e.param_name == edge.param_name
        }) {
            ex.value_kind = edge.value_kind;
            ex.last_seen_revision = edge.last_seen_revision;
            return;
        }
        if self.edges.len() >= MAX_DATAFLOW_EDGES {
            self.edges.remove(0);
        }
        self.edges.push(edge);
    }

    /// Build a strictly bounded (`<= 1,536` bytes), Vault-safe `TypedDataflowSlice` scoped to
    /// `focus_target` (`v4.5` Wave 1C).
    pub fn project_typed_dataflow_slice(
        &self,
        fixture_bag: &crate::model::DomainFixtureBag,
        focus_target: &str,
    ) -> Option<TypedDataflowSlice> {
        let focus_origins = crate::model::extract_target_web_origins(focus_target);
        let origin_matches = |orig: &str| -> bool {
            focus_target.trim().is_empty()
                || focus_target.trim() == "*"
                || focus_origins.is_empty()
                || focus_origins.iter().any(|fo| fo.eq_ignore_ascii_case(orig))
                || focus_target.contains(orig)
        };

        let mut slice = TypedDataflowSlice::default();

        // 1. Non-sensitive entity bindings from verified `DomainFixtureBag`.
        for fx in fixture_bag.fixtures.iter().filter(|f| !f.tombstoned) {
            if let Some(safe_val) =
                sanitize_non_sensitive_entity_preview(&fx.entity_type, &fx.id_value)
            {
                let item = format!("{}[{}]={safe_val}", fx.entity_type, fx.owner_role);
                if !slice.entity_bindings.contains(&item) {
                    slice.entity_bindings.push(item);
                }
                if slice.entity_bindings.len() >= 10 {
                    break;
                }
            }
        }

        // 2. Mass-assignment candidates on matching origins.
        for skel in self.schema_skeletons.values() {
            if !origin_matches(&skel.origin) || skel.mass_assignment_candidates.is_empty() {
                continue;
            }
            let cands: Vec<&str> = skel
                .mass_assignment_candidates
                .iter()
                .take(6)
                .map(String::as_str)
                .collect();
            slice.mass_assignment_candidates.push(format!(
                "{}{} -> [{}]",
                skel.origin,
                skel.path_template,
                cands.join(", ")
            ));
            if slice.mass_assignment_candidates.len() >= 6 {
                break;
            }
        }

        // 3. Cross-step parameter flow edges (most recent first).
        for edge in self.edges.iter().rev() {
            let matches_e = focus_origins.is_empty()
                || focus_origins
                    .iter()
                    .any(|fo| edge.producer_op.contains(fo) || edge.consumer_op.contains(fo));
            if !matches_e {
                continue;
            }
            let tag = match &edge.value_kind {
                ParameterValueKind::EntityHandle {
                    non_sensitive_preview: Some(pv),
                    ..
                } => format!(
                    "{} -> {} ({}={pv})",
                    edge.producer_op, edge.consumer_op, edge.param_name
                ),
                ParameterValueKind::CsrfOrNonceRef { material_ref } => format!(
                    "{} -> {} ({}=ref:{})",
                    edge.producer_op,
                    edge.consumer_op,
                    edge.param_name,
                    material_ref.secret_fingerprint
                ),
                _ => format!(
                    "{} -> {} ({})",
                    edge.producer_op, edge.consumer_op, edge.param_name
                ),
            };
            slice.cross_step_edges.push(tag);
            if slice.cross_step_edges.len() >= 8 {
                break;
            }
        }

        // 4. SecretMaterialRefs (fingerprints & handles only — ZERO plaintext secrets!).
        for sref in self.secret_refs.values() {
            if !origin_matches(&sref.origin) {
                continue;
            }
            slice.secret_material_refs.push(format!(
                "{}[role={},slot={},fp={}]",
                sref.key_name,
                sref.principal,
                sref.slot_id.as_deref().unwrap_or("-"),
                sref.secret_fingerprint
            ));
            if slice.secret_material_refs.len() >= 8 {
                break;
            }
        }

        if slice.is_empty() {
            return None;
        }

        // Strictly enforce `<= MAX_TYPED_DATAFLOW_SLICE_BYTES` (`1,536` bytes).
        while serde_json::to_string(&slice)
            .map(|s| s.len() > MAX_TYPED_DATAFLOW_SLICE_BYTES)
            .unwrap_or(false)
        {
            if slice.secret_material_refs.len() > 2 {
                slice.secret_material_refs.pop();
            } else if slice.cross_step_edges.len() > 2 {
                slice.cross_step_edges.pop();
            } else if slice.entity_bindings.len() > 2 {
                slice.entity_bindings.pop();
            } else if !slice.mass_assignment_candidates.is_empty() {
                slice.mass_assignment_candidates.pop();
            } else {
                break;
            }
        }

        (!slice.is_empty()).then_some(slice)
    }
}
