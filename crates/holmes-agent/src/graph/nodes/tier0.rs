//! Tier 0 deterministic seeders and lease/affinity hygiene (`#101` Slice 3).

use std::collections::{BTreeMap, BTreeSet};

use holmes_kernel::{
    ActorRole, CaseOperationalState, Event, Intent, IntentAffinity, IntentKind, IntentStatus,
    TargetSpec,
};
use holmes_runtime::RuntimeBroker;

use crate::Result;

pub(crate) fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub(crate) fn reopen_claimed_intents_for_workers(broker: &RuntimeBroker, worker_ids: &[String]) {
    if worker_ids.is_empty() {
        return;
    }
    let Ok(st) = broker.store().read_arc() else {
        return;
    };
    let to_reopen: Vec<(String, String)> = st
        .intents
        .values()
        .filter_map(|ci| {
            let owner = ci.claimed_by.as_deref()?;
            (ci.status == IntentStatus::Claimed && worker_ids.iter().any(|w| w == owner))
                .then(|| (ci.id.clone(), owner.to_string()))
        })
        .collect();
    for (intent_id, owner) in to_reopen {
        let _ = broker
            .store()
            .settle_claimed_intent_cas(&owner, &intent_id, |next| {
                next.status = IntentStatus::Open;
                next.claimed_by = None;
                next.lease_expires_at_ms = None;
                next.parked_by_guard = false;
            });
    }
}

pub(crate) fn clear_stale_sticky_affinities(broker: &RuntimeBroker, active_worker_ids: &[String]) {
    let Ok(st) = broker.store().read_arc() else {
        return;
    };
    let now = now_ms();
    let stale_ids: Vec<String> = st
        .intents
        .values()
        .filter_map(|ci| match &ci.affinity {
            IntentAffinity::Sticky { worker_id }
                if !active_worker_ids.iter().any(|w| w == worker_id)
                    && (matches!(ci.status, IntentStatus::Open | IntentStatus::Parked)
                        || (ci.status == IntentStatus::Claimed
                            && ci.lease_expires_at_ms.is_none_or(|exp| exp <= now))) =>
            {
                Some(ci.id.clone())
            }
            _ => None,
        })
        .collect();
    for iid in stale_ids {
        for _ in 0..4 {
            let Ok(cur) = broker.store().read_arc() else {
                break;
            };
            let Some(mut updated) = cur.intents.get(&iid).cloned() else {
                break;
            };
            if !matches!(updated.affinity, IntentAffinity::Sticky { .. }) {
                break;
            }
            updated.affinity = IntentAffinity::Stateless;
            let now_inner = now_ms();
            if updated.status == IntentStatus::Claimed
                && updated
                    .lease_expires_at_ms
                    .is_none_or(|exp| exp <= now_inner)
            {
                updated.status = IntentStatus::Open;
                updated.claimed_by = None;
                updated.lease_expires_at_ms = None;
            }
            match broker.store().append_event(
                cur.revision,
                ActorRole::Runtime,
                "engine-startup",
                Event::IntentUpserted { intent: updated },
            ) {
                Ok(_) => break,
                Err(holmes_kernel::Error::Conflict { .. }) => continue,
                Err(_) => break,
            }
        }
    }
}

/// Tier 0 deterministic pre-pass: inspects declared targets with 0 LLM tokens
/// and seeds initial `Explore` intents if the blackboard is currently empty.
#[allow(dead_code)]
pub(crate) fn run_tier0_seed(broker: &RuntimeBroker) -> Result<()> {
    run_tier0_seed_with_options(broker, false)
}

pub(crate) fn run_tier0_seed_with_options(
    broker: &RuntimeBroker,
    split_web_recon: bool,
) -> Result<()> {
    let state = broker.store().read_arc()?;
    if !state.intents.is_empty() {
        return Ok(());
    }

    let focus_set: BTreeSet<&str> = state.focus_targets.iter().map(String::as_str).collect();
    let has_focus_filter =
        !focus_set.is_empty() && state.targets.keys().any(|k| focus_set.contains(k.as_str()));

    let mut host_groups: BTreeMap<String, Vec<(String, Option<u16>)>> = BTreeMap::new();
    let mut other_targets: Vec<(String, TargetSpec)> = Vec::new();
    for (key, target) in &state.targets {
        if has_focus_filter && !focus_set.contains(key.as_str()) {
            continue;
        }
        if let TargetSpec::HostPort { host, port, .. } = target {
            host_groups
                .entry(host.to_ascii_lowercase())
                .or_default()
                .push((key.clone(), *port));
        } else {
            other_targets.push((key.clone(), target.clone()));
        }
    }

    let mut next_idx = 1usize;

    for (host, entries) in host_groups {
        let primary_key = entries
            .first()
            .map(|(k, _)| k.clone())
            .unwrap_or_else(|| host.clone());
        let ports: Vec<u16> = entries.iter().filter_map(|(_, p)| *p).collect();
        let (title, desc) = if ports.len() > 1 {
            let port_list = ports
                .iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            (
                format!("Probe multi-service host {host} (ports: {port_list})"),
                format!(
                    "[Known Facts] Declared host `{host}` exposes ports [{port_list}]. | \
                     [Single Mandate] Enumerate and correlate exposed services across ports [{port_list}] (e.g. SMB/LDAP/Kerberos/HTTP) before deep exploitation. | \
                     [Scope] Host `{host}` ports [{port_list}]. | \
                     [Deliverable] Record verified capabilities via `record_primitive`, reproducible issues via `propose_finding`, and service notes in `RECON_STATE.md`."
                ),
            )
        } else {
            let endpoint_label = ports
                .first()
                .map(|p| format!("{host}:{p}"))
                .unwrap_or_else(|| host.clone());
            (
                format!("Probe service on {primary_key}"),
                format!(
                    "[Known Facts] Declared service endpoint `{endpoint_label}` (`{primary_key}`). | \
                     [Single Mandate] Identify service protocol, banners, authentication boundary, and attack surface on `{endpoint_label}`. | \
                     [Scope] `{primary_key}`. | \
                     [Deliverable] Persist verified primitives, findings, or dead ends and summarize observations in `RECON_STATE.md`."
                ),
            )
        };
        let _ = broker.store().upsert_intent(
            ActorRole::Runtime,
            "tier0-seeder",
            Intent {
                id: format!("int-seed-{next_idx}"),
                title,
                description: desc,
                kind: IntentKind::Explore,
                affinity: IntentAffinity::Stateless,
                target: Some(primary_key),
                priority: 60,
                status: IntentStatus::Open,
                ..Intent::default()
            },
        );
        next_idx += 1;
    }

    for (key, target) in other_targets {
        let (title, desc) = match &target {
            TargetSpec::Organization {
                name,
                aliases,
                icp_or_asn,
                notes,
                ..
            } => {
                let alias_hint = if aliases.is_empty() {
                    String::new()
                } else {
                    format!(" (aliases: {})", aliases.join(", "))
                };
                let icp_hint = icp_or_asn
                    .as_deref()
                    .map(|v| format!("; ICP/ASN hint: {v}"))
                    .unwrap_or_default();
                let extra = notes
                    .as_deref()
                    .map(|v| format!("; notes: {v}"))
                    .unwrap_or_default();
                (
                    format!("OSINT asset discovery & attribution for {name}"),
                    format!(
                        "[Known Facts] Declared organization `{name}`{alias_hint}{icp_hint}{extra}. | \
                         [Single Mandate] Query approved passive OSINT sources (DNS/DoH, RDAP, HackerTarget, crt.sh, public filings/certs, MCP intel tools) with bounded timeouts (`--connect-timeout 5 --max-time 12`, pivoting to alternate sources instead of `sleep` retry loops on slow endpoints) to discover owned root domains, subdomains, IPs, and web portals. | \
                         [Scope] Passive OSINT attribution for `{name}`{alias_hint}. | \
                         [Deliverable] Call `discover_asset` with concrete attribution evidence so high-confidence assets promote into Case Scope."
                    ),
                )
            }
            TargetSpec::DomainWildcard {
                pattern,
                exclude_hosts,
                ..
            } => {
                let excl = if exclude_hosts.is_empty() {
                    String::new()
                } else {
                    format!(" (excluded hosts: {})", exclude_hosts.join(", "))
                };
                (
                    format!("Subdomain discovery & surface mapping for {pattern}"),
                    format!(
                        "[Known Facts] Authorized wildcard scope `{pattern}`{excl}. | \
                         [Single Mandate] Enumerate active subdomains and exposed web/API services via passive OSINT (`--connect-timeout 5 --max-time 12`, pivoting to DNS/DoH, HackerTarget, or URLScan without `sleep` retry loops if crt.sh stalls). | \
                         [Scope] Wildcard `{pattern}`{excl}. | \
                         [Deliverable] Record concrete in-scope assets via `discover_asset` with attribution evidence before deep endpoint testing."
                    ),
                )
            }
            TargetSpec::WebOrigin { origin, notes } => {
                let note_hint = notes
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|v| format!(" (notes: {})", v.chars().take(180).collect::<String>()))
                    .unwrap_or_default();
                if split_web_recon {
                    (
                        format!("Rapid surface & auth contract mapping for {origin}"),
                        format!(
                            "[Known Facts] Authorized web origin `{origin}`{note_hint}. | \
                             [Single Mandate] Run `web_surface_probe` on `{origin}` to establish Soft-404 baseline, fingerprint WAF/stack, inspect `.js.map` / JS bundles, and harvest concrete API routes, auth/session flows, and CSRF/signing contracts within the rapid recon budget. | \
                             [Scope] Origin `{origin}` rapid reconnaissance and auth/route contract mapping. | \
                             [Deliverable] Persist verified credentials/capabilities via `save_auth_profile` / `record_primitive`, append concise route & contract bullets to `RECON_STATE.md`, and finish via `complete_intent(verdict={{\"kind\":\"recon_mapped\",\"summary\":\"...\"}})` so Strategist fans out phase-ordered exploitation intents."
                        ),
                    )
                } else {
                    (
                        format!("Full-spectrum Web & API surface audit for {origin}"),
                        format!(
                            "[Known Facts] Authorized web origin `{origin}`{note_hint}. | \
                             [Single Mandate] Run `web_surface_probe` on `{origin}` first to establish Soft-404 baseline, fingerprint WAF/stack, check `.js.map` SourceMap exposure, and extract frontend JS API routes and client secrets/crypto; then test pre-auth and `auth_profiles.json` surfaces across config leaks, auth/session flaws, CORS/open-redirect, access control, and injection/XSS/SSRF. | \
                             [Scope] Origin `{origin}` (for origin-wide config/middleware/build issues, consolidate with `granularity=\"origin_config\"` and `root_cause_key=\"origin://{origin}#<slug>\"`). | \
                             [Deliverable] Call `propose_finding` for each reproducible High/Medium/Low/Info security defect confirmed (persisting confirmed pre-auth findings before parking on missing credentials) and update `RECON_STATE.md`."
                        ),
                    )
                }
            }
            TargetSpec::Cidr { cidr, .. } => (
                format!("Discover active services in {cidr}"),
                format!(
                    "[Known Facts] Authorized CIDR range `{cidr}`. | \
                     [Single Mandate] Enumerate live hosts and exposed network/web services within `{cidr}`. | \
                     [Scope] CIDR `{cidr}`. | \
                     [Deliverable] Register discovered assets via `discover_asset` and summarize active services in `RECON_STATE.md`."
                ),
            ),
            TargetSpec::RepoPath { id, path, .. } => {
                let preview = broker
                    .fs_list(Some(&format!("repo:{id}")))
                    .map(|f| f.into_iter().take(25).collect::<Vec<_>>().join(", "))
                    .unwrap_or_default();
                (
                    format!("Audit architecture & security invariants of repo:{id}"),
                    format!(
                        "[Known Facts] Source repository `repo:{id}` at `{path}` (top files: {preview}). | \
                         [Single Mandate] Map trust boundaries, authentication/state invariants, and untrusted input sinks. | \
                         [Scope] `repo:{id}` (`{path}`). | \
                         [Deliverable] Record verified models, primitives, or reproducible `propose_finding` entries and summarize architecture in `RECON_STATE.md`."
                    ),
                )
            }
            TargetSpec::BinaryFile {
                id, path, format, ..
            } => {
                let fmt_label = format.as_deref().unwrap_or("binary");
                (
                    format!("Analyze binary:{id} ({fmt_label})"),
                    format!(
                        "[Known Facts] Target `binary:{id}` ({fmt_label}) at `{path}`. | \
                         [Single Mandate] Inspect mitigations (`checksec`), imports, strings, and parser/crypto/memory entry points. | \
                         [Scope] `binary:{id}` (`{path}`). | \
                         [Deliverable] Record verified memory/crypto/logic primitives or findings and append analysis notes to `RECON_STATE.md`."
                    ),
                )
            }
            TargetSpec::ContainerLab { id, image, .. } => (
                format!("Investigate lab container:{id} ({image})"),
                format!(
                    "[Known Facts] Target container lab `{id}` (`{image}`). | \
                     [Single Mandate] Assess exposed container surfaces, configurations, and application logic against the Case objective. | \
                     [Scope] `lab:{id}` (`{image}`). | \
                     [Deliverable] Persist verified primitives and `propose_finding` entries and update `RECON_STATE.md`."
                ),
            ),
            TargetSpec::HostPort { .. } => continue,
        };
        let seed_priority = match &target {
            TargetSpec::Organization { .. } => 85,
            TargetSpec::WebOrigin { .. } => 82,
            TargetSpec::DomainWildcard { .. } => 75,
            _ => 60,
        };
        let is_web_recon_seed = split_web_recon && matches!(&target, TargetSpec::WebOrigin { .. });
        let seed_id = if is_web_recon_seed {
            format!("int-seed-recon-{next_idx}")
        } else {
            format!("int-seed-{next_idx}")
        };
        let tactical_phase = if is_web_recon_seed {
            holmes_kernel::TacticalPhase::Phase1ReconAndKeyUnlock
        } else {
            holmes_kernel::TacticalPhase::default()
        };
        let _ = broker.store().upsert_intent(
            ActorRole::Runtime,
            "tier0-seeder",
            Intent {
                id: seed_id,
                title,
                description: desc,
                kind: IntentKind::Explore,
                affinity: IntentAffinity::Stateless,
                target: Some(key),
                tactical_phase,
                priority: seed_priority,
                status: IntentStatus::Open,
                ..Intent::default()
            },
        );
        next_idx += 1;
    }
    Ok(())
}

/// Deterministic front-loaded `WebOrigin` baseline scheduler (`#84` Step 3).
pub fn ensure_origin_baseline_intents(broker: &RuntimeBroker) -> usize {
    ensure_origin_baseline_intents_inner(broker, false)
}

/// Directed-mode `WebOrigin` baseline check (`#107`): skips idle origins that do not yet
/// have at least one explicit `Intent` on the blackboard targeting that origin.
pub(crate) fn ensure_directed_origin_baseline_intents(broker: &RuntimeBroker) -> usize {
    ensure_origin_baseline_intents_inner(broker, true)
}

fn ensure_origin_baseline_intents_inner(
    broker: &RuntimeBroker,
    require_existing_origin_intent: bool,
) -> usize {
    let Ok(state) = broker.store().read_arc() else {
        return 0;
    };
    if state.operational_state == CaseOperationalState::Stopped {
        return 0;
    }
    let focus_set: BTreeSet<&str> = state.focus_targets.iter().map(String::as_str).collect();
    let has_focus_filter =
        !focus_set.is_empty() && state.targets.keys().any(|k| focus_set.contains(k.as_str()));

    let mut seeded = 0usize;
    let mut seen_origins: BTreeSet<String> = BTreeSet::new();
    for (key, target) in &state.targets {
        if has_focus_filter && !focus_set.contains(key.as_str()) {
            continue;
        }
        let Some(norm_orig) = holmes_kernel::canonical_origin_dedup_key(target) else {
            continue;
        };
        if !seen_origins.insert(norm_orig.clone()) {
            continue;
        }
        let covered = state.intents.values().any(|i| {
            i.target.as_deref() == Some(key.as_str())
                || i.target.as_deref() == Some(norm_orig.as_str())
                || i.target.as_deref().is_some_and(|t| {
                    holmes_kernel::extract_target_web_origins(t).contains(&norm_orig)
                        || holmes_kernel::canonical_origin_dedup_key(
                            &TargetSpec::Organization {
                                id: "probe".into(),
                                name: t.trim().to_string(),
                                aliases: Vec::new(),
                                icp_or_asn: None,
                                notes: None,
                            }
                            .normalize_user_input(),
                        )
                        .as_deref()
                            == Some(norm_orig.as_str())
                })
        });
        if require_existing_origin_intent && !covered {
            continue;
        }
        if covered {
            continue;
        }
        let slug: String = norm_orig
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_lowercase()
                } else {
                    '-'
                }
            })
            .collect::<String>()
            .trim_matches('-')
            .chars()
            .take(48)
            .collect();
        let intent_id = format!("int-origin-baseline-{slug}");
        if state.intents.contains_key(&intent_id) {
            continue;
        }
        if broker
            .store()
            .upsert_intent(
                ActorRole::Runtime,
                "origin-baseline-seeder",
                Intent {
                    id: intent_id,
                    title: format!("Origin baseline & environment characterization for {norm_orig}"),
                    description: format!(
                        "[Known Facts] Newly scoped web origin `{norm_orig}` lacks baseline characterization. | \
                         [Single Mandate] Run `web_surface_probe(origin=\"{norm_orig}\", check_cors=true)` first to establish Soft-404 baseline, CORS credentialed-reflection policy, and bundle/SourceMap inventory before deep endpoint testing. | \
                         [Scope] Origin `{norm_orig}` (consolidate origin-wide configuration or development-mode exposure under `granularity=\"origin_config\"` and `root_cause_key=\"origin://{norm_orig}#<slug>\"`). | \
                         [Deliverable] Calibrate baseline signals, propose any reproducible origin-level finding once, and append environment notes to `RECON_STATE.md`."
                    ),
                    kind: IntentKind::Explore,
                    affinity: IntentAffinity::Stateless,
                    target: Some(key.clone()),
                    priority: 88,
                    status: IntentStatus::Open,
                    ..Intent::default()
                },
            )
            .is_ok()
        {
            seeded += 1;
        }
    }
    seeded
}
