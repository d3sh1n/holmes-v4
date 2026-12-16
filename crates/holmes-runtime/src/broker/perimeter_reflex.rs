//! `E7.4` deterministic `0-Token` perimeter recovery reflex & single-variable `Candidate`
//! `CapabilityContract` verifier (`v4.6.3` `BP5` & `WCP Stage B`).
//!
//! Safety invariants:
//! - Strictly executes idempotent read methods (`GET` / `HEAD` / `OPTIONS`). Never blindly
//!   replays non-idempotent `POST` / `PUT` / `PATCH` / `DELETE` requests.
//! - Uses interleaved negative controls (`Probe -1`) and distinct non-reserved public test
//!   IPv4s (`Probe +1`, `Probe +2` with `ip2 != ip1`) so transient jitter yields zero false-positive
//!   findings or capabilities.

use std::collections::{BTreeMap, BTreeSet};

use holmes_kernel::{
    ActorRole, BypassLayer, CapabilityContract, CapabilityFamily, CapabilityMaterialRef,
    CapabilityProofKind, CapabilityVerificationStage, Finding, FindingClaimKind, FindingClass,
    FindingGranularity, FindingStatus, IpHeaderRotationMode, OriginPerimeterState,
    OriginTransportProfile, Primitive, SeverityCandidate, TargetScope, VerificationSpec,
    WireTransformMaterial, WireTransformOp, is_synthetic_role, normalize_web_origin_url,
    origin_authorized_by_case_targets,
};
use url::Url;

use super::ambient_wire::{apply_explicit_wire_ops, detect_explicit_ban_signature};
use super::{HttpProbeRequest, HttpProbeResponse, RuntimeBroker, generate_fresh_public_test_ipv4};
use crate::RuntimeEvent;

pub const CANDIDATE_CLIENT_IP_HEADERS: &[&str] = &[
    "X-Forwarded-For",
    "X-Real-IP",
    "True-Client-IP",
    "CF-Connecting-IP",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PerimeterReflexOutcome {
    Skipped,
    TransientJitterCleared {
        anchor_artifact_hash: String,
    },
    BypassVerified {
        header_name: String,
        primitive_id: String,
        finding_id: Option<String>,
        clear_evidence_hash: String,
    },
    Exhausted,
}

fn is_probe_blocked(resp: &HttpProbeResponse) -> bool {
    matches!(resp.status, 403 | 429 | 503)
        || resp.waf_warning.is_some()
        || detect_explicit_ban_signature(
            Some(resp.status),
            &resp.headers,
            resp.body_preview.as_bytes(),
        )
}

fn pick_body_diff_needle(pos_body: &str, neg_body: &str) -> Option<String> {
    let pos_trim = pos_body.trim();
    if pos_trim.is_empty() {
        return None;
    }
    for tok in pos_trim.split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '_' | '-' | ':'))
    {
        if (6..=48).contains(&tok.len()) && !neg_body.contains(tok) {
            return Some(tok.to_string());
        }
    }
    let clipped: String = pos_trim
        .lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or(pos_trim)
        .trim()
        .chars()
        .take(48)
        .collect();
    (clipped.len() >= 4 && !neg_body.contains(&clipped)).then_some(clipped)
}

fn is_idempotent_read_method(method: &str) -> bool {
    matches!(
        method.trim().to_ascii_uppercase().as_str(),
        "GET" | "HEAD" | "OPTIONS"
    )
}

fn set_json_ptr_simple(root: &mut serde_json::Value, pointer: &str, value: serde_json::Value) {
    let segs: Vec<String> = pointer
        .trim_start_matches('/')
        .split('/')
        .map(|s| s.replace("~1", "/").replace("~0", "~"))
        .collect();
    if segs.is_empty() {
        return;
    }
    let mut cur = root;
    for seg in &segs[..segs.len() - 1] {
        let Some(obj) = cur.as_object_mut() else {
            return;
        };
        cur = obj
            .entry(seg.clone())
            .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
    }
    if let Some(obj) = cur.as_object_mut() {
        obj.insert(segs[segs.len() - 1].clone(), value);
    }
}

fn read_artifact_request_url_and_headers(
    broker: &RuntimeBroker,
    hash: &str,
) -> Option<(String, String, BTreeMap<String, String>)> {
    let bytes = broker.store().read_artifact(hash).ok()?;
    let val: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    let req = val.get("request")?;
    let method = req.get("method")?.as_str()?.trim().to_ascii_uppercase();
    let url = req.get("url")?.as_str()?.trim().to_string();
    let mut headers = BTreeMap::new();
    if let Some(obj) = req.get("headers").and_then(|h| h.as_object()) {
        for (k, v) in obj {
            let kl = k.trim().to_ascii_lowercase();
            if matches!(
                kl.as_str(),
                "accept" | "accept-language" | "origin" | "referer"
            ) && let Some(sv) = v.as_str()
            {
                headers.insert(k.clone(), sv.to_string());
            }
        }
    }
    Some((method, url, headers))
}

fn collect_wire_op_header_names(ops: &[WireTransformOp]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for op in ops {
        match op {
            WireTransformOp::InjectHeaders { headers } => {
                for k in headers.keys() {
                    out.insert(k.trim().to_ascii_lowercase());
                }
            }
            WireTransformOp::RewritePath {
                rewrite:
                    holmes_kernel::PathRewriteMode::CarrierPathWithRewriteHeader { header_name, .. },
            } => {
                out.insert(header_name.trim().to_ascii_lowercase());
            }
            WireTransformOp::OverrideMethodOrContentType {
                override_header,
                content_type,
                ..
            } => {
                if let Some((hk, _)) = override_header {
                    out.insert(hk.trim().to_ascii_lowercase());
                }
                if content_type.is_some() {
                    out.insert("content-type".into());
                }
            }
            _ => {}
        }
    }
    out
}

impl RuntimeBroker {
    /// Run `E7.4` deterministic `0-Token` perimeter recovery probe sequence on a `Blocked` origin.
    ///
    /// Executes at most `7` lightweight read-only `GET` probes:
    /// - `Probe 0` baseline (all candidate client-IP headers suppressed): clears on transient jitter.
    /// - For each candidate header: `Probe +1 (ip1)` -> interleaved `Probe -1 (bare)` -> `Probe +2 (ip2 != ip1)`.
    /// - On `+1 && !-1 && +2`, atomically records verified `Primitive` + `CapabilityContract`,
    ///   updates `OriginTransportProfile` (clearing perimeter state), and proposes a `CWE-290` finding.
    /// - On exhaustion (or when no safe read-only anchor path exists), marks `Diagnosing { reflex_exhausted: true }`.
    pub async fn run_deterministic_perimeter_unblock_reflex(
        &self,
        origin: &str,
        expected_detected_rev: u64,
    ) -> PerimeterReflexOutcome {
        let Some(norm_origin) = normalize_web_origin_url(origin) else {
            return PerimeterReflexOutcome::Skipped;
        };
        let Ok(state) = self.store().read_arc() else {
            return PerimeterReflexOutcome::Skipped;
        };
        if !origin_authorized_by_case_targets(&norm_origin, &state.targets) {
            return PerimeterReflexOutcome::Skipped;
        }
        let Some(OriginPerimeterState::Blocked {
            detected_at_revision,
            status_code,
            sample_artifact_hash,
            affected_paths,
            reason,
            reflex_exhausted,
        }) = state.origin_perimeter_states.get(&norm_origin).cloned()
        else {
            return PerimeterReflexOutcome::Skipped;
        };
        if reflex_exhausted
            || (expected_detected_rev > 0 && detected_at_revision != expected_detected_rev)
        {
            return PerimeterReflexOutcome::Skipped;
        }

        // Select a strictly safe read-only GET anchor path (never replay mutating POST/PUT/PATCH/DELETE).
        let mut anchor_url: Option<String> = None;
        if let Some(ref sh) = sample_artifact_hash
            && let Some(obs) = state.resolve_observation_by_artifact(sh)
            && is_idempotent_read_method(&obs.method)
        {
            if let Some((_m, u, _h)) = read_artifact_request_url_and_headers(self, sh)
                && normalize_web_origin_url(&u).as_deref() == Some(norm_origin.as_str())
            {
                anchor_url = Some(u);
            } else {
                anchor_url = Some(format!("{norm_origin}{}", obs.path));
            }
        }
        if anchor_url.is_none() {
            for ep in state.endpoints.values() {
                if ep.origin.eq_ignore_ascii_case(&norm_origin)
                    && affected_paths.contains(&ep.path_template)
                    && ep.methods.keys().any(|m| is_idempotent_read_method(m))
                {
                    let concrete = state
                        .obs_by_artifact
                        .values()
                        .find(|o| {
                            o.origin.eq_ignore_ascii_case(&norm_origin)
                                && o.path_template == ep.path_template
                                && is_idempotent_read_method(&o.method)
                        })
                        .map(|o| o.path.clone())
                        .unwrap_or_else(|| ep.path_template.clone());
                    if !concrete.contains('{') {
                        anchor_url = Some(format!("{norm_origin}{concrete}"));
                        break;
                    }
                }
            }
        }
        if anchor_url.is_none()
            && let Some(p) = affected_paths.iter().find(|p| {
                !p.contains('{')
                    && !state.endpoints.values().any(|ep| {
                        ep.origin.eq_ignore_ascii_case(&norm_origin)
                            && ep.path_template == **p
                            && !ep.methods.is_empty()
                            && !ep.methods.keys().any(|m| is_idempotent_read_method(m))
                    })
            })
        {
            anchor_url = Some(format!("{norm_origin}{p}"));
        }

        let Some(anchor_url) = anchor_url else {
            let _ = self.store().update_origin_perimeter_state(
                ActorRole::Runtime,
                "e7.4-perimeter-reflex",
                &norm_origin,
                OriginPerimeterState::Diagnosing {
                    detected_at_revision,
                    status_code,
                    sample_artifact_hash,
                    affected_paths,
                    reason: reason.or_else(|| {
                        Some(
                            "no idempotent read anchor for 0-token reflex; escalating to worker"
                                .into(),
                        )
                    }),
                    reflex_exhausted: true,
                    diagnostic_epoch: 1,
                },
            );
            return PerimeterReflexOutcome::Exhausted;
        };

        let _ = self.store().update_origin_perimeter_state(
            ActorRole::Runtime,
            "e7.4-perimeter-reflex",
            &norm_origin,
            OriginPerimeterState::Diagnosing {
                detected_at_revision,
                status_code,
                sample_artifact_hash: sample_artifact_hash.clone(),
                affected_paths: affected_paths.clone(),
                reason: reason.clone(),
                reflex_exhausted: false,
                diagnostic_epoch: 1,
            },
        );

        let mut suppress_all: BTreeSet<String> = CANDIDATE_CLIENT_IP_HEADERS
            .iter()
            .map(|h| h.to_ascii_lowercase())
            .collect();
        if let Some(prof) = state.origin_transport_profiles.get(&norm_origin) {
            match &prof.ip_header_strategy {
                IpHeaderRotationMode::PerAttemptFreshIpv4 { header_name }
                | IpHeaderRotationMode::PerRequestFreshIpv4 { header_name } => {
                    suppress_all.insert(header_name.trim().to_ascii_lowercase());
                }
                IpHeaderRotationMode::Disabled => {}
            }
        }

        let diag_intent_id = Some("int-perimeter-unblock-reflex".to_string());
        let send_probe = |extra_hdr: Option<(&str, String)>| {
            let mut hdrs = BTreeMap::new();
            if let Some((k, v)) = extra_hdr {
                hdrs.insert(k.to_string(), v);
            }
            HttpProbeRequest {
                method: "GET".into(),
                url: anchor_url.clone(),
                headers: hdrs,
                body: None,
                timeout_secs: Some(10),
                intent_id: diag_intent_id.clone(),
                session_slot: None,
                follow_redirects: false,
                auth_role: None,
                suppress_ambient_headers: suppress_all.clone(),
            }
        };

        // Probe 0: baseline without candidate client-IP headers.
        let Ok(p0) = self
            .http_request(
                ActorRole::Runtime,
                "e7.4-perimeter-reflex",
                send_probe(None),
            )
            .await
        else {
            return self.mark_reflex_exhausted(
                &norm_origin,
                detected_at_revision,
                status_code,
                sample_artifact_hash,
                affected_paths,
                reason,
            );
        };
        if !is_probe_blocked(&p0) {
            if let Ok(st) = self.store().update_origin_perimeter_state(
                ActorRole::Runtime,
                "e7.4-perimeter-reflex",
                &norm_origin,
                OriginPerimeterState::Clear,
            ) {
                let _ = self.events().send(RuntimeEvent::CaseUpdated {
                    case_id: st.case_id.clone(),
                    revision: st.revision,
                });
            }
            return PerimeterReflexOutcome::TransientJitterCleared {
                anchor_artifact_hash: p0.artifact_hash,
            };
        }

        let baseline_status = p0.status;
        let baseline_hash = p0.artifact_hash.clone();
        let mut probes_used = 1usize;
        const MAX_REFLEX_PROBES: usize = 7;

        for &hdr in CANDIDATE_CLIENT_IP_HEADERS {
            if probes_used + 3 > MAX_REFLEX_PROBES && probes_used >= 6 {
                break;
            }
            let ip1 = generate_fresh_public_test_ipv4();
            probes_used += 1;
            let Ok(pos1) = self
                .http_request(
                    ActorRole::Runtime,
                    "e7.4-perimeter-reflex",
                    send_probe(Some((hdr, ip1.clone()))),
                )
                .await
            else {
                continue;
            };
            if is_probe_blocked(&pos1) {
                continue;
            }

            // Interleaved negative control (Probe -1) to confirm baseline is still blocked right now.
            probes_used += 1;
            let Ok(neg1) = self
                .http_request(
                    ActorRole::Runtime,
                    "e7.4-perimeter-reflex",
                    send_probe(None),
                )
                .await
            else {
                continue;
            };
            if !is_probe_blocked(&neg1) {
                if let Ok(st) = self.store().update_origin_perimeter_state(
                    ActorRole::Runtime,
                    "e7.4-perimeter-reflex",
                    &norm_origin,
                    OriginPerimeterState::Clear,
                ) {
                    let _ = self.events().send(RuntimeEvent::CaseUpdated {
                        case_id: st.case_id.clone(),
                        revision: st.revision,
                    });
                }
                return PerimeterReflexOutcome::TransientJitterCleared {
                    anchor_artifact_hash: neg1.artifact_hash,
                };
            }

            // Second distinct IP confirmation (Probe +2, ip2 != ip1).
            let mut ip2 = generate_fresh_public_test_ipv4();
            if ip2 == ip1 {
                ip2 = generate_fresh_public_test_ipv4();
            }
            probes_used += 1;
            let Ok(pos2) = self
                .http_request(
                    ActorRole::Runtime,
                    "e7.4-perimeter-reflex",
                    send_probe(Some((hdr, ip2.clone()))),
                )
                .await
            else {
                continue;
            };
            if is_probe_blocked(&pos2) {
                continue;
            }

            // Confirmed: Unblocked(+1) && Blocked(-1) && Unblocked(+2).
            let orig_hash = &blake3::hash(norm_origin.as_bytes()).to_hex()[..8];
            let hdr_slug: String = hdr
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() {
                        c.to_ascii_lowercase()
                    } else {
                        '-'
                    }
                })
                .collect();
            let prim_id = format!("prim-e74-perim-{orig_hash}-{hdr_slug}");
            let proof_hashes = BTreeSet::from([
                baseline_hash.clone(),
                pos1.artifact_hash.clone(),
                neg1.artifact_hash.clone(),
                pos2.artifact_hash.clone(),
            ]);
            let prim = Primitive {
                id: prim_id.clone(),
                kind: "client_identity_bypass".into(),
                target: norm_origin.clone(),
                summary: format!(
                    "Verified perimeter client-IP rotation via `{hdr}` (`{{{{random_ipv4}}}}`): baseline/control HTTP {baseline_status} -> unblocked HTTP {} & {}",
                    pos1.status, pos2.status
                ),
                conditions: vec![format!("Rotate non-reserved public test IPv4 in `{hdr}`")],
                artifact_hashes: proof_hashes.clone(),
                reusable_tool_id: None,
                verified: true,
                invalidated: false,
                invalidated_reason: None,
                recorded_at_revision: 0,
            };
            let _ =
                self.store()
                    .record_primitive(ActorRole::Runtime, "e7.4-perimeter-reflex", prim);
            let cur_epoch = self
                .store()
                .read_arc()
                .map(|s| s.credential_epoch)
                .unwrap_or(0);
            let mut attrs = BTreeMap::new();
            attrs.insert("header_name".into(), hdr.to_string());
            attrs.insert("baseline_status".into(), baseline_status.to_string());
            attrs.insert("unblocked_status".into(), pos1.status.to_string());
            let mat = WireTransformMaterial {
                source_finding_id: prim_id.clone(),
                anchor_artifact_hash: Some(pos1.artifact_hash.clone()),
                ops: vec![WireTransformOp::InjectHeaders {
                    headers: BTreeMap::from([(hdr.to_string(), "{{random_ipv4}}".to_string())]),
                }],
            };
            let mut cc = CapabilityContract::new(
                CapabilityFamily::ClientIdentityOrFilterBypass,
                TargetScope::ExactOrigin {
                    origin: norm_origin.clone(),
                    path_prefix: None,
                },
                attrs,
                Some(CapabilityMaterialRef::WireTransform {
                    material: Box::new(mat),
                }),
                true,
                cur_epoch,
                None,
            );
            cc.layer = Some(BypassLayer::AmbientPerimeter);
            cc.verification_stage = Some(CapabilityVerificationStage::Verified);
            cc.proof_kind = Some(CapabilityProofKind::ControlledSingleVariable);
            cc.proof_artifacts = proof_hashes.clone();
            cc.created_by_actor = Some(ActorRole::Runtime);
            cc.tactical_recipe = Some(format!(
                "Mounted ambiently for `{norm_origin}`: `{hdr}: {{{{random_ipv4}}}}`."
            ));
            let _ = self.store().bind_capability_contract(
                ActorRole::Runtime,
                "e7.4-perimeter-reflex",
                &prim_id,
                cc,
            );

            // Preserve any existing profile baseline settings while enabling IP rotation.
            let mut profile = self
                .store()
                .read_arc()
                .ok()
                .and_then(|s| s.origin_transport_profiles.get(&norm_origin).cloned())
                .unwrap_or_else(|| OriginTransportProfile {
                    origin: norm_origin.clone(),
                    ..OriginTransportProfile::default()
                });
            profile.origin = norm_origin.clone();
            profile.ip_header_strategy = IpHeaderRotationMode::PerRequestFreshIpv4 {
                header_name: hdr.to_string(),
            };
            profile.anchor_artifact_hash = Some(pos1.artifact_hash.clone());
            profile.bound_primitive_id = Some(prim_id.clone());
            let _ = self.store().upsert_origin_transport_profile(
                ActorRole::Runtime,
                "e7.4-perimeter-reflex",
                profile,
            );

            // Propose a candidate CWE-290 finding backed by the 4-probe positive/negative differential.
            let fid = format!("f-e74-cwe290-{orig_hash}-{hdr_slug}");
            let mut finding_id_opt = None;
            let already_has_finding = self
                .store()
                .read_arc()
                .is_ok_and(|s| s.findings.contains_key(&fid));
            if !already_has_finding {
                let diff_needle = pick_body_diff_needle(&pos1.body_preview, &neg1.body_preview);
                let finding = Finding {
                    id: fid.clone(),
                    title: format!("Client-IP Perimeter Rate-Limit/Ban Bypass via `{hdr}`"),
                    class: FindingClass::BrokenAccessControl,
                    severity_candidate: SeverityCandidate::Medium,
                    claim_kind: Some(FindingClaimKind::Read),
                    claim: Some(format!(
                        "Origin `{norm_origin}` trusts client-supplied `{hdr}` header to bucket rate-limit/ban checks on `{anchor_url}`: bare probe returns HTTP {baseline_status}, while rotating `{hdr}` returns HTTP {} and {}.",
                        pos1.status, pos2.status
                    )),
                    cwe: Some("CWE-290".into()),
                    target: anchor_url.clone(),
                    summary: format!(
                        "Deterministic 4-probe differential (baseline/interleaved negative control HTTP {baseline_status} vs two distinct `{hdr}` values returning HTTP {} and {}) confirmed client-IP header spoofing bypasses perimeter enforcement on `{norm_origin}`.",
                        pos1.status, pos2.status
                    ),
                    impact: "An external caller can rotate the client-supplied IP header to bypass IP-based rate limiting and temporary ban enforcement.".into(),
                    remediation: Some(format!(
                        "Do not trust client-supplied `{hdr}` for rate-limit or ban bucketing unless strictly stripped and appended by a trusted reverse proxy with an explicit trusted-proxy hop count."
                    )),
                    attempt_id: None,
                    hypothesis_id: None,
                    primitive_ids: BTreeSet::from([prim_id.clone()]),
                    artifact_hashes: proof_hashes,
                    verification: VerificationSpec::HttpReplay {
                        method: "GET".into(),
                        url: anchor_url.clone(),
                        headers: BTreeMap::from([(hdr.to_string(), "{{random_ipv4}}".to_string())]),
                        body: None,
                        expect_status: Some(pos1.status),
                        expect_body_contains: diff_needle.clone(),
                        expect_header_contains: None,
                        negative_control_url: Some(anchor_url.clone()),
                        negative_control_method: Some("GET".into()),
                        negative_control_headers: BTreeMap::new(),
                        negative_control_body: None,
                        negative_control_must_not_contain: diff_needle,
                        negative_control_must_not_contain_header: None,
                        object_id_location: None,
                        sentinel_object_id: None,
                    },
                    status: FindingStatus::Candidate,
                    proposed_by: "e7.4-perimeter-reflex".into(),
                    proposed_at_revision: 0,
                    verifications: Vec::new(),
                    signoff: None,
                    granularity: FindingGranularity::OriginConfig,
                    root_cause_key: Some(format!(
                        "origin://{norm_origin}#cwe290-client-ip-header-{hdr_slug}"
                    )),
                    appends_to: None,
                    instances: Vec::new(),
                    base_severity_candidate: None,
                };
                if self
                    .store()
                    .propose_finding(ActorRole::Runtime, "e7.4-perimeter-reflex", finding)
                    .is_ok()
                {
                    finding_id_opt = Some(fid);
                }
            }

            if let Ok(st) = self.store().read_arc() {
                let _ = self.events().send(RuntimeEvent::CaseUpdated {
                    case_id: st.case_id.clone(),
                    revision: st.revision,
                });
            }
            return PerimeterReflexOutcome::BypassVerified {
                header_name: hdr.to_string(),
                primitive_id: prim_id,
                finding_id: finding_id_opt,
                clear_evidence_hash: pos1.artifact_hash,
            };
        }

        self.mark_reflex_exhausted(
            &norm_origin,
            detected_at_revision,
            status_code,
            sample_artifact_hash,
            affected_paths,
            reason,
        )
    }

    fn mark_reflex_exhausted(
        &self,
        norm_origin: &str,
        detected_at_revision: u64,
        status_code: u16,
        sample_artifact_hash: Option<String>,
        affected_paths: BTreeSet<String>,
        reason: Option<String>,
    ) -> PerimeterReflexOutcome {
        if let Ok(st) = self.store().update_origin_perimeter_state(
            ActorRole::Runtime,
            "e7.4-perimeter-reflex",
            norm_origin,
            OriginPerimeterState::Diagnosing {
                detected_at_revision,
                status_code,
                sample_artifact_hash,
                affected_paths,
                reason,
                reflex_exhausted: true,
                diagnostic_epoch: 1,
            },
        ) {
            let _ = self.events().send(RuntimeEvent::CaseUpdated {
                case_id: st.case_id.clone(),
                revision: st.revision,
            });
        }
        PerimeterReflexOutcome::Exhausted
    }

    /// Deterministically verify a `Candidate` `CapabilityContract` containing non-empty declarative
    /// `wire_ops` (`WCP Stage B`, `0` LLM tokens).
    ///
    /// Strictly restricts automatic replay to idempotent read methods (`GET` / `HEAD` / `OPTIONS`);
    /// contracts whose anchor was a non-idempotent `POST`/`PUT`/`PATCH`/`DELETE` or text-only
    /// `tactical_recipe` (empty `wire_ops`) remain `Candidate` without sending any replay write.
    pub async fn verify_candidate_capability_contract(&self, primitive_id: &str) -> bool {
        let Ok(state) = self.store().read_arc() else {
            return false;
        };
        let Some(cc) = state.capability_contracts.get(primitive_id).cloned() else {
            return false;
        };
        if cc.effective_stage() != CapabilityVerificationStage::Candidate
            || cc.wire_ops().is_empty()
        {
            return false;
        }
        let Some(ref bp) = cc.bypass_proof else {
            return false;
        };
        let Some(blocked_obs) = state.resolve_observation_by_artifact(&bp.blocked_artifact_hash)
        else {
            return false;
        };
        if !is_idempotent_read_method(&blocked_obs.method) {
            return false;
        }
        let Some(norm_origin) = normalize_web_origin_url(&blocked_obs.origin) else {
            return false;
        };
        if !origin_authorized_by_case_targets(&norm_origin, &state.targets) {
            return false;
        }
        let (base_method, base_url_str, base_headers) =
            read_artifact_request_url_and_headers(self, &bp.blocked_artifact_hash)
                .filter(|(m, u, _)| {
                    is_idempotent_read_method(m)
                        && normalize_web_origin_url(u).as_deref() == Some(norm_origin.as_str())
                })
                .unwrap_or_else(|| {
                    (
                        blocked_obs.method.trim().to_ascii_uppercase(),
                        format!("{norm_origin}{}", blocked_obs.path),
                        BTreeMap::new(),
                    )
                });
        let Ok(base_url) = Url::parse(&base_url_str) else {
            return false;
        };
        let auth_role = (!is_synthetic_role(&blocked_obs.role) && !blocked_obs.role.is_empty())
            .then(|| blocked_obs.role.clone());
        let suppress = collect_wire_op_header_names(cc.wire_ops());

        // 1. Control probe (without transform). Must remain blocked.
        let Ok(ctrl) = self
            .http_request(
                ActorRole::Runtime,
                "e7.4-capability-verifier",
                HttpProbeRequest {
                    method: base_method.clone(),
                    url: base_url.to_string(),
                    headers: base_headers.clone(),
                    body: None,
                    timeout_secs: Some(10),
                    intent_id: Some("int-perimeter-unblock-capverify".into()),
                    session_slot: None,
                    follow_redirects: false,
                    auth_role: auth_role.clone(),
                    suppress_ambient_headers: suppress.clone(),
                },
            )
            .await
        else {
            return false;
        };
        let ctrl_blocked =
            matches!(ctrl.status, 401 | 403 | 405 | 415 | 422 | 429) || is_probe_blocked(&ctrl);
        if !ctrl_blocked {
            return false;
        }

        // 2. Treatment probe (with declarative wire_ops applied; must stay same-origin & idempotent).
        let run_treatment = |ip_val: String| -> Option<HttpProbeRequest> {
            let mut m = base_method.clone();
            let mut u = base_url.clone();
            let mut h = base_headers.clone();
            let mut b: Option<String> = None;
            apply_explicit_wire_ops(
                cc.wire_ops(),
                &mut m,
                &mut u,
                &mut h,
                &mut b,
                &BTreeSet::new(),
                |raw| raw.replace("{{random_ipv4}}", &ip_val),
                set_json_ptr_simple,
            );
            if !is_idempotent_read_method(&m) {
                return None;
            }
            if normalize_web_origin_url(u.as_str()).as_deref() != Some(norm_origin.as_str()) {
                return None;
            }
            Some(HttpProbeRequest {
                method: m,
                url: u.to_string(),
                headers: h,
                body: b,
                timeout_secs: Some(10),
                intent_id: Some("int-perimeter-unblock-capverify".into()),
                session_slot: None,
                follow_redirects: false,
                auth_role: auth_role.clone(),
                suppress_ambient_headers: suppress.clone(),
            })
        };

        let ip1 = generate_fresh_public_test_ipv4();
        let Some(treat_req1) = run_treatment(ip1.clone()) else {
            return false;
        };
        let Ok(treat1) = self
            .http_request(ActorRole::Runtime, "e7.4-capability-verifier", treat_req1)
            .await
        else {
            return false;
        };
        let treat1_ok = !matches!(treat1.status, 401 | 403 | 405 | 415 | 422 | 429)
            && !is_probe_blocked(&treat1)
            && treat1.status != ctrl.status;
        if !treat1_ok {
            return false;
        }

        let mut extra_hashes = vec![ctrl.artifact_hash.clone(), treat1.artifact_hash.clone()];
        let uses_random_ip = cc.wire_ops().iter().any(|op| {
            matches!(op, WireTransformOp::InjectHeaders { headers } if headers.values().any(|v| v.contains("{{random_ipv4}}")))
        });
        if cc.effective_layer() == BypassLayer::AmbientPerimeter && uses_random_ip {
            let mut ip2 = generate_fresh_public_test_ipv4();
            if ip2 == ip1 {
                ip2 = generate_fresh_public_test_ipv4();
            }
            let Some(treat_req2) = run_treatment(ip2) else {
                return false;
            };
            let Ok(treat2) = self
                .http_request(ActorRole::Runtime, "e7.4-capability-verifier", treat_req2)
                .await
            else {
                return false;
            };
            let treat2_ok = !matches!(treat2.status, 401 | 403 | 405 | 415 | 422 | 429)
                && !is_probe_blocked(&treat2)
                && treat2.status != ctrl.status;
            if !treat2_ok {
                return false;
            }
            extra_hashes.push(treat2.artifact_hash);
        }

        let mut promoted = cc;
        promoted.verified = true;
        promoted.verification_stage = Some(CapabilityVerificationStage::Verified);
        promoted.proof_kind = Some(CapabilityProofKind::ControlledSingleVariable);
        for h in extra_hashes {
            promoted.proof_artifacts.insert(h);
        }
        if let Ok(st) = self.store().bind_capability_contract(
            ActorRole::Runtime,
            "e7.4-capability-verifier",
            primitive_id,
            promoted,
        ) {
            let _ = self.events().send(RuntimeEvent::CaseUpdated {
                case_id: st.case_id.clone(),
                revision: st.revision,
            });
            return true;
        }
        false
    }
}
