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
    let mut state = broker.store().read_arc()?;
    if state.is_pure_whitebox() {
        return seed_whitebox_tier0(broker, &state);
    }
    if state
        .targets
        .values()
        .any(|t| matches!(t, TargetSpec::RepoPath { .. }))
        && broker
            .seed_greybox_repo_candidates(ActorRole::Runtime, "e0-greybox-seeder")
            .is_ok_and(|rep| rep.observations_recorded > 0 || rep.notes_recorded > 0)
        && let Ok(updated) = broker.store().read_arc()
    {
        state = updated;
    }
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
                     [Deliverable] Record verified capabilities via `record_primitive`, reproducible issues via `propose_finding`, and pass structured service `takeaways` / `recon_contracts` in `complete_intent`."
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
                     [Deliverable] Persist verified primitives, findings, or dead ends and pass concise observations via `complete_intent(takeaways=[...], recon_contracts=[...])`."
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
                system1_origin: Some(holmes_kernel::System1IntentOrigin::Tier0SeedRecon),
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
                             [Deliverable] Persist verified credentials/capabilities via `save_auth_profile` / `record_primitive`, and finish in one call via `complete_intent(disposition=\"recon_mapped\", summary=\"...\", recon_contracts=[...], takeaways=[...], anomaly_leads=[...])` so Strategist fans out phase-ordered exploitation intents."
                        ),
                    )
                } else {
                    (
                        format!("Full-spectrum Web & API surface audit for {origin}"),
                        format!(
                            "[Known Facts] Authorized web origin `{origin}`{note_hint}. | \
                             [Single Mandate] Run `web_surface_probe` on `{origin}` first to establish Soft-404 baseline, fingerprint WAF/stack, check `.js.map` SourceMap exposure, and extract frontend JS API routes and client secrets/crypto; then test pre-auth and `auth_profiles.json` surfaces across config leaks, auth/session flaws, CORS/open-redirect, access control, and injection/XSS/SSRF. | \
                             [Scope] Origin `{origin}` (for origin-wide config/middleware/build issues, consolidate with `granularity=\"origin_config\"` and `root_cause_key=\"origin://{origin}#<slug>\"`). | \
                             [Deliverable] Call `propose_finding` for each reproducible High/Medium/Low/Info security defect confirmed (persisting confirmed pre-auth findings before parking on missing credentials) and pass structured `takeaways` / `recon_contracts` in `complete_intent`."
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
                     [Deliverable] Register discovered assets via `discover_asset` and pass active service `takeaways` in `complete_intent`."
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
                         [Deliverable] Record verified models, primitives, or reproducible `propose_finding` entries and pass structured `recon_contracts` / `takeaways` in `complete_intent`."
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
                         [Deliverable] Record verified memory/crypto/logic primitives or findings and pass analysis `takeaways` in `complete_intent`."
                    ),
                )
            }
            TargetSpec::ContainerLab { id, image, .. } => (
                format!("Investigate lab container:{id} ({image})"),
                format!(
                    "[Known Facts] Target container lab `{id}` (`{image}`). | \
                     [Single Mandate] Assess exposed container surfaces, configurations, and application logic against the Case objective. | \
                     [Scope] `lab:{id}` (`{image}`). | \
                     [Deliverable] Persist verified primitives and `propose_finding` entries and pass `takeaways` / `recon_contracts` in `complete_intent`."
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
                system1_origin: Some(holmes_kernel::System1IntentOrigin::Tier0SeedRecon),
                ..Intent::default()
            },
        );
        next_idx += 1;
    }
    Ok(())
}

/// Deterministic front-loaded `WebOrigin` baseline scheduler (`#84` Step 3).
pub fn ensure_origin_baseline_intents(broker: &RuntimeBroker) -> usize {
    if broker
        .store()
        .read_arc()
        .ok()
        .is_some_and(|s| s.is_pure_whitebox())
    {
        return 0;
    }
    ensure_origin_baseline_intents_inner(broker, false)
}

/// `v4.6.4`: Deterministic (0-Token) white-box Tier-0 profiler & structured intent seeder.
/// Builds `<case_dir>/index/whitebox_profile_<repo>.json`, persists a concise
/// `note-contract-whitebox-<repo>` (`<= 2 KiB`), and seeds up to 3-4 orthogonal intents per repo
/// (capped at `12` total across the Case) when `state.intents.is_empty()`.
pub(crate) fn seed_whitebox_tier0(
    broker: &RuntimeBroker,
    initial_state: &holmes_kernel::CaseState,
) -> Result<()> {
    const MAX_TOTAL_WHITEBOX_SEED_INTENTS: usize = 12;

    let mut repo_ids: Vec<String> = initial_state
        .targets
        .values()
        .filter_map(|t| match t {
            TargetSpec::RepoPath { id, .. } => Some(id.clone()),
            _ => None,
        })
        .collect();
    repo_ids.sort();
    repo_ids.dedup();
    if repo_ids.is_empty() {
        return Ok(());
    }

    let mut profiles = Vec::new();
    for rid in &repo_ids {
        broker.maybe_run_optional_semgrep(initial_state, rid);
        let Ok(profile) = broker.build_or_load_whitebox_profile(initial_state, rid) else {
            continue;
        };
        let note_id = format!(
            "note-contract-whitebox-{}",
            rid.chars()
                .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c.to_ascii_lowercase()
                } else {
                    '-'
                })
                .collect::<String>()
        );
        if !initial_state.notes.contains_key(&note_id) {
            let summary = profile.render_compact_summary(2_000);
            let _ = broker.store().record_note(
                ActorRole::Runtime,
                "tier0-whitebox-seeder",
                holmes_kernel::CognitionNote {
                    id: note_id,
                    kind: holmes_kernel::NoteKind::Modeling,
                    target: Some(format!("repo:{rid}")),
                    content: summary,
                    ..holmes_kernel::CognitionNote::default()
                },
            );
        }
        profiles.push(profile);
    }

    let fresh = broker.store().read_arc()?;
    if !fresh.intents.is_empty() {
        return Ok(());
    }

    let mut seeded = 0usize;
    let per_repo_cap = (MAX_TOTAL_WHITEBOX_SEED_INTENTS / profiles.len().max(1)).clamp(2, 4);
    for profile in &profiles {
        if seeded >= MAX_TOTAL_WHITEBOX_SEED_INTENTS {
            break;
        }
        let rid = &profile.repo_id;
        let slug_rid: String = rid
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c.to_ascii_lowercase()
                } else {
                    '-'
                }
            })
            .collect();
        let repo_target = format!("repo:{rid}");
        let fws = if profile.frameworks.is_empty() {
            "unknown".to_string()
        } else {
            profile.frameworks.join(", ")
        };
        let mut candidates: Vec<(String, String, String, IntentKind, i32, &str)> = Vec::new();

        // 1. Auth / config / schema inventory
        let cfg_sample = profile
            .config_and_schema_files
            .iter()
            .take(8)
            .map(|f| format!("repo:{rid}/{f}"))
            .collect::<Vec<_>>()
            .join(", ");
        candidates.push((
            format!("int-wb-{slug_rid}-arch-auth-config"),
            format!("[wb_inventory] Auth, config & schema baseline for repo:{rid}"),
            format!(
                "[Known Facts] Repository `repo:{rid}` (frameworks=[{fws}], files={}, entry_points={}). Config/schema files: [{}]. | \
                 [Single Mandate] Inspect global prepend/bootstrap/auth/session files, configuration files, and `.sql` schemas (note missing UNIQUE indexes or transaction boundaries). Record `record_cognition_note(kind=\"modeling\")` and immediately file any hardcoded secrets, empty-key crypto, or auth bypass defects via `propose_finding` with `verification.kind=\"static_code_proof\"` (and optional offline `harness_command`). | \
                 [Scope] `repo:{rid}` (focus on 3-8 core auth/config/schema files; address paths via `repo:{rid}/<rel_path>`).",
                profile.indexed_files, profile.entry_points_total, cfg_sample
            ),
            IntentKind::Explore,
            115,
            "authentication_and_config",
        ));

        // 2. Top unsanitized sink cluster(s)
        let max_sink_clusters = if !profile.business_logic_entry_points.is_empty()
            || !profile.dependencies.is_empty()
            || !profile.vendored_dirs.is_empty()
        {
            1
        } else {
            2
        };
        for cl in profile
            .sink_clusters
            .iter()
            .filter(|c| c.unsanitized_count > 0)
            .take(max_sink_clusters)
        {
            let cls_str = cl.sink_class.as_str();
            let dir_slug: String = cl
                .top_dir
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() {
                        c.to_ascii_lowercase()
                    } else {
                        '-'
                    }
                })
                .take(24)
                .collect();
            let locs = cl
                .sample_locations
                .iter()
                .take(6)
                .map(|l| format!("repo:{rid}/{l}"))
                .collect::<Vec<_>>()
                .join(", ");
            candidates.push((
                format!("int-wb-{slug_rid}-sink-{cls_str}-{dir_slug}"),
                format!("[wb_slice_audit] Audit `{cls_str}` sinks in repo:{rid}/{}", cl.top_dir),
                format!(
                    "[Known Facts] Cluster `{cls_str}` in `repo:{rid}/{}` has {} sink occurrences ({} unsanitized). Hotspots: [{}]. | \
                     [Single Mandate] Use `code_graph_query` and bounded `fs_read` to trace untrusted sources into these `{cls_str}` sinks (3-8 files), verifying upstream `require`/`include` guards and auth checks. File each confirmed reachable flaw immediately via `propose_finding` (`static_code_proof` with `trace_spans` and `root_cause_key=\"repo://{rid}/<path>#<slug>\"`, plus offline `harness_command` when feasible). Record safe paths with `record_dead_end`. | \
                     [Scope] `repo:{rid}`.",
                    cl.top_dir, cl.count, cl.unsanitized_count, locs
                ),
                IntentKind::DeepDive,
                110,
                cls_str,
            ));
        }

        // 3. Business-logic / state-machine / concurrency entry points
        if !profile.business_logic_entry_points.is_empty() {
            let biz_sample = profile
                .business_logic_entry_points
                .iter()
                .take(8)
                .map(|f| format!("repo:{rid}/{f}"))
                .collect::<Vec<_>>()
                .join(", ");
            candidates.push((
                format!("int-wb-{slug_rid}-business-logic"),
                format!("[wb_logic_audit] State-machine, authz & race audit for repo:{rid}"),
                format!(
                    "[Known Facts] High-value business-logic entry points in `repo:{rid}`: [{}]. | \
                     [Single Mandate] Audit 3-8 priority endpoints (auth/login/SSO/SAML, voucher/order/payment/redeem, file upload/export, admin). Cross-check `.sql` tables for missing `UNIQUE` indexes or `SELECT ... FOR UPDATE` locks, and check missing role/ownership checks. File each confirmed flaw immediately via `propose_finding` (`static_code_proof` with `trace_spans` and explicit `preconditions`). | \
                     [Scope] `repo:{rid}`.",
                    biz_sample
                ),
                IntentKind::DeepDive,
                108,
                "business_logic",
            ));
        }

        // 4. Dependencies & vendored third-party libraries
        if !profile.dependencies.is_empty() || !profile.vendored_dirs.is_empty() {
            let dep_sample = profile
                .dependencies
                .iter()
                .take(10)
                .map(|d| match d.version_hint.as_deref() {
                    Some(v) => format!("{}@{}", d.name, v),
                    None => d.name.clone(),
                })
                .collect::<Vec<_>>()
                .join(", ");
            let vendor_sample = profile
                .vendored_dirs
                .iter()
                .take(6)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ");
            candidates.push((
                format!("int-wb-{slug_rid}-deps-vendored"),
                format!("[wb_dep_audit] Dependencies & vendored libraries for repo:{rid}"),
                format!(
                    "[Known Facts] Manifest dependencies: [{}]. Vendored directories: [{}]. | \
                     [Single Mandate] Inspect dependency versions and vendored third-party libraries (e.g. PHPMailer, PHPExcel, Smarty, editors, SAML/JWT libs) for exposed web-reachable entry scripts, outdated versions with known dangerous sinks, or unsafe demo/upload endpoints. File confirmed reachable flaws via `propose_finding` (`static_code_proof`). | \
                     [Scope] `repo:{rid}`.",
                    dep_sample, vendor_sample
                ),
                IntentKind::Explore,
                96,
                "code_supply_chain",
            ));
        }

        for (id, title, description, kind, priority, risk_area) in
            candidates.into_iter().take(per_repo_cap)
        {
            if seeded >= MAX_TOTAL_WHITEBOX_SEED_INTENTS {
                break;
            }
            let _ = broker.store().upsert_intent(
                ActorRole::Runtime,
                "tier0-whitebox-seeder",
                Intent {
                    id,
                    title,
                    description,
                    kind,
                    affinity: IntentAffinity::Stateless,
                    target: Some(repo_target.clone()),
                    risk_area: Some(risk_area.to_string()),
                    tactical_phase: if priority >= 112 {
                        holmes_kernel::TacticalPhase::Phase1ReconAndKeyUnlock
                    } else {
                        holmes_kernel::TacticalPhase::Phase2CoreImpact
                    },
                    surface_profile: holmes_kernel::SurfaceProfile::WhiteboxCode,
                    priority,
                    status: IntentStatus::Open,
                    system1_origin: Some(holmes_kernel::System1IntentOrigin::Tier0SeedRecon),
                    ..Intent::default()
                },
            );
            seeded += 1;
        }
    }
    broker.flush_whitebox_coverage();
    Ok(())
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
                         [Deliverable] Calibrate baseline signals, propose any reproducible origin-level finding once, and pass `recon_contracts` / `env_status` / `takeaways` in `complete_intent`."
                    ),
                    kind: IntentKind::Explore,
                    affinity: IntentAffinity::Stateless,
                    target: Some(key.clone()),
                    priority: 88,
                    status: IntentStatus::Open,
                    system1_origin: Some(holmes_kernel::System1IntentOrigin::Tier0SeedRecon),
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

/// Deterministic Epoch-Gated Authenticated Surface Recon & Environmental-Unblock Seeder (`v4.3` §2.1):
/// - Scenario A (`credential_epoch >= 1`): seeds at most ONE Band-2 `EpochSurfaceRecon` (`ModuleMap`)
///   per `(epoch, origin)` whenever an active in-focus `WebOrigin` has NOT already achieved substantive
///   business coverage in the preceding epoch (`!is_origin_already_substantively_mapped`).
/// - Scenario B (`credential_epoch == 0`): if initial `Tier0SeedRecon` settled with `0` on-wire exchanges
///   on `origin` (e.g. early Fake-IP DNS-SSRF / missing proxy block) and an Operator action / policy
///   update occurred afterwards (`last_operator_action_revision > seed.updated_at_revision`), seeds at
///   most ONE recovery `int-epoch-recon-e0-{slug}` pass.
pub fn ensure_epoch_surface_recon_intents(broker: &RuntimeBroker) -> usize {
    ensure_epoch_surface_recon_intents_inner(broker, false)
}

pub(crate) fn ensure_directed_epoch_surface_recon_intents(broker: &RuntimeBroker) -> usize {
    ensure_epoch_surface_recon_intents_inner(broker, true)
}

fn ensure_epoch_surface_recon_intents_inner(
    broker: &RuntimeBroker,
    require_existing_origin_intent: bool,
) -> usize {
    let Ok(state) = broker.store().read_arc() else {
        return 0;
    };
    if state.operational_state != CaseOperationalState::Active {
        return 0;
    }
    let epoch = state.credential_epoch;
    let vault_entries =
        holmes_runtime::vault::ensure_case_vault_synced(broker.store()).unwrap_or_default();

    let mut seeded = 0usize;
    let mut seen_origins: BTreeSet<String> = BTreeSet::new();
    for (key, target) in &state.targets {
        if !matches!(target, TargetSpec::WebOrigin { .. }) {
            continue;
        }
        let Some(norm_orig) = holmes_kernel::canonical_origin_dedup_key(target) else {
            continue;
        };
        if state.is_target_str_out_of_focus(&norm_orig) && state.is_target_str_out_of_focus(key) {
            continue;
        }
        if !seen_origins.insert(norm_orig.clone()) {
            continue;
        }

        if require_existing_origin_intent {
            let has_any = state.intents.values().any(|i| {
                state
                    .resolve_target_in_scope_web_origin(i.target.as_deref())
                    .is_some_and(|o| o.eq_ignore_ascii_case(&norm_orig))
            });
            if !has_any {
                continue;
            }
        }

        // Never seed while any Band-2 recon intent targeting this origin is already Open or Claimed.
        let has_inflight_band2_on_origin = state.intents.values().any(|i| {
            matches!(i.status, IntentStatus::Open | IntentStatus::Claimed)
                && i.created_by_role == Some(ActorRole::Runtime)
                && matches!(
                    i.system1_origin,
                    Some(
                        holmes_kernel::System1IntentOrigin::Tier0SeedRecon
                            | holmes_kernel::System1IntentOrigin::EpochSurfaceRecon
                    )
                )
                && state
                    .resolve_target_in_scope_web_origin(i.target.as_deref())
                    .is_some_and(|o| o.eq_ignore_ascii_case(&norm_orig))
        });
        if has_inflight_band2_on_origin {
            continue;
        }

        let slug: String = norm_orig
            .strip_prefix("https://")
            .or_else(|| norm_orig.strip_prefix("http://"))
            .unwrap_or(&norm_orig)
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
            .take(44)
            .collect();
        let intent_id = format!("int-epoch-recon-e{epoch}-{slug}");
        if state.intents.contains_key(&intent_id) {
            continue;
        }

        if epoch >= 1 {
            // Scenario A: Skip when the previous credential epoch already mapped >= 3 substantive
            // business handlers and >= 5 cumulative business operations (`v4.3` §2.1).
            if state.is_origin_already_substantively_mapped(&norm_orig) {
                continue;
            }
            let mut matching_roles: Vec<String> = Vec::new();
            for entry in &vault_entries {
                if let Some(role_name) = entry.get("role").and_then(serde_json::Value::as_str)
                    && !role_name.trim().is_empty()
                    && holmes_runtime::vault::profile_allows_target_origin(
                        entry, &norm_orig, &state,
                    )
                    .is_ok()
                    && !matching_roles
                        .iter()
                        .any(|r| r.eq_ignore_ascii_case(role_name))
                {
                    matching_roles.push(role_name.trim().to_string());
                }
            }
            let has_origin_auth_primitive = state.primitives.values().any(|p| {
                !p.invalidated
                    && holmes_kernel::capability_matches(&p.kind, "auth_session")
                    && (p.target.trim() == "*"
                        || holmes_kernel::extract_target_web_origins(&p.target)
                            .iter()
                            .any(|po| po.eq_ignore_ascii_case(&norm_orig)))
            });
            if matching_roles.is_empty() && !has_origin_auth_primitive {
                // Skip origins that received zero applicable Vault roles or auth_session primitives in this epoch.
                continue;
            }
            let (roles_display, auth_arg_snippet, primary_role_note) =
                if let Some(pref) = matching_roles.last().cloned() {
                    (
                        matching_roles.join(", "),
                        format!(", auth_profile=\"{pref}\""),
                        format!("; primary role: `{pref}`"),
                    )
                } else {
                    (
                        "active session primitive".to_string(),
                        String::new(),
                        String::new(),
                    )
                };

            let title = format!(
                "Epoch-{epoch} authenticated surface & JS architecture modeling for {norm_orig}"
            );
            let desc = format!(
                "[Known Facts] Credential epoch advanced to `{epoch}` on `{norm_orig}` (available vault roles: `{roles_display}`{primary_role_note}). Prior epochs had `< 3` substantive business handlers reached. | \
                 [Single Mandate] Map the authenticated application architecture BEFORE speculative exploitation: (1) run `web_surface_probe(origin=\"{norm_orig}\"{auth_arg_snippet}, max_scripts=8, max_dynamic_chunks=14, check_cors=true)`; (2) if the page uses lazy/dynamic DOM components or static extraction yields `< 5` concrete business routes, open the authenticated landing page via `browser_launch(start_url=\"{norm_orig}/\"{auth_arg_snippet}, wait_ms=5000)` -> `browser_sitemap` -> `browser_close` so live XHRs and loaded component JS automatically ingest into the endpoint ledger; (3) read the core DataLayer/API-wrapper & top business JS modules to model real URL assembly, CSRF/signing headers, and domain entities via `upsert_product_model` (citing non-AuthWall 2xx/JS/DOM `artifact_hashes`). | \
                 [Scope] Authenticated surface & frontend JS contract modeling on `{norm_orig}`. | \
                 [Deliverable] Grounded `upsert_product_model` and `complete_intent(disposition=\"recon_mapped\", summary=\"...\", recon_contracts=[...], takeaways=[...])`."
            );
            if broker
                .store()
                .upsert_intent(
                    ActorRole::Runtime,
                    "epoch-recon-seeder",
                    Intent {
                        id: intent_id,
                        title,
                        description: desc,
                        kind: IntentKind::ModuleMap,
                        affinity: IntentAffinity::Stateless,
                        target: Some(key.clone()),
                        tactical_phase: holmes_kernel::TacticalPhase::Phase1ReconAndKeyUnlock,
                        surface_profile: holmes_kernel::SurfaceProfile::BrowserDom,
                        priority: 92,
                        status: IntentStatus::Open,
                        system1_origin: Some(holmes_kernel::System1IntentOrigin::EpochSurfaceRecon),
                        ..Intent::default()
                    },
                )
                .is_ok()
            {
                seeded += 1;
            }
        } else {
            // Scenario B (`epoch == 0`): Environmental / egress unblock recovery when initial
            // `Tier0SeedRecon` settled with ZERO on-wire exchanges on `norm_orig` and an Operator
            // policy/proxy update happened afterwards.
            let settled_seed_max_rev = state
                .intents
                .values()
                .filter(|i| {
                    i.created_by_role == Some(ActorRole::Runtime)
                        && i.system1_origin
                            == Some(holmes_kernel::System1IntentOrigin::Tier0SeedRecon)
                        && matches!(i.status, IntentStatus::Completed | IntentStatus::Exhausted)
                        && state
                            .resolve_target_in_scope_web_origin(i.target.as_deref())
                            .is_some_and(|o| o.eq_ignore_ascii_case(&norm_orig))
                })
                .map(|i| i.updated_at_revision)
                .max();
            let any_wire_on_origin = state
                .obs_by_artifact
                .values()
                .any(|o| o.on_wire && o.origin.eq_ignore_ascii_case(&norm_orig));
            if let Some(seed_rev) = settled_seed_max_rev
                && !any_wire_on_origin
                && state.last_operator_action_revision > seed_rev
            {
                let title =
                    format!("Post-unblock surface & JS contract reconnaissance for {norm_orig}");
                let desc = format!(
                    "[Known Facts] Initial seed recon on `{norm_orig}` completed with `0` target HTTP exchanges prior to Operator policy/egress update at rev `{}`. | \
                     [Single Mandate] Re-run `web_surface_probe(origin=\"{norm_orig}\", max_scripts=8, max_dynamic_chunks=12, check_cors=true)` to establish Soft-404 baseline, harvest frontend JS modules & API contracts, and record grounded `upsert_product_model` + structured recon contracts. | \
                     [Scope] Origin `{norm_orig}` initial surface mapping. | \
                     [Deliverable] Grounded `upsert_product_model` (if reachable) and `complete_intent(disposition=\"recon_mapped\", summary=\"...\", recon_contracts=[...], env_status=\"...\", takeaways=[...])`.",
                    state.last_operator_action_revision
                );
                if broker
                    .store()
                    .upsert_intent(
                        ActorRole::Runtime,
                        "epoch-recon-seeder",
                        Intent {
                            id: intent_id,
                            title,
                            description: desc,
                            kind: IntentKind::ModuleMap,
                            affinity: IntentAffinity::Stateless,
                            target: Some(key.clone()),
                            tactical_phase: holmes_kernel::TacticalPhase::Phase1ReconAndKeyUnlock,
                            priority: 90,
                            status: IntentStatus::Open,
                            system1_origin: Some(
                                holmes_kernel::System1IntentOrigin::EpochSurfaceRecon,
                            ),
                            ..Intent::default()
                        },
                    )
                    .is_ok()
                {
                    seeded += 1;
                }
            }
        }
    }
    seeded
}
