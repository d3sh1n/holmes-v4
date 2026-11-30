//! Asset & Target Program layer (`AssetProgram` + `AssetProgramStore`).
//!
//! Organizes security research hierarchically:
//! - **Top-Level Asset / Program (`AssetProgram`)**: represents a company, SRC program,
//!   or unified target estate (e.g. `lixiang` / `理想汽车 SRC`), maintaining the canonical
//!   authorized Scope (`targets`), OSINT `discovered_assets`, shared multi-role credentials
//!   (`shared/auth_profiles.json`), shared intelligence (`shared/RECON_STATE.md`), and
//!   cross-Case **Shared Asset Cognition** (`ProductModel`, `Invariant`, `Primitive`, `DeadEnd`).
//! - **Child Cases (`CaseState` with `program_id`)**: focused investigations mounted under
//!   an `AssetProgram` (optionally scoped to specific `focus_targets` while inheriting the
//!   parent Asset's authorized Scope and shared cognitive memory).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::cognition::{DeadEnd, Invariant, Primitive, ProductModel, VersionedObject};
use crate::model::{
    AssetPromotionStatus, DiscoveredAsset, TargetSpec, default_osint_allowed_hosts,
};
use crate::projection::CaseOverview;
use crate::state::CaseState;
use crate::{Error, MAX_CASE_TARGETS, Result, ensure, unix_millis, valid_id};

fn default_auto_promote() -> bool {
    false
}

/// Top-level Asset / SRC Program grouping multiple Cases and sharing Scope + Cognition.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AssetProgram {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    pub targets: BTreeMap<String, TargetSpec>,
    #[serde(default = "default_auto_promote")]
    pub auto_promote_high_confidence_assets: bool,
    #[serde(default = "default_osint_allowed_hosts")]
    pub osint_allowed_hosts: Vec<String>,
    #[serde(default)]
    pub discovered_assets: BTreeMap<String, DiscoveredAsset>,
    #[serde(default)]
    pub product_models: BTreeMap<String, VersionedObject<ProductModel>>,
    #[serde(default)]
    pub invariants: BTreeMap<String, VersionedObject<Invariant>>,
    #[serde(default)]
    pub primitives: BTreeMap<String, Primitive>,
    #[serde(default)]
    pub dead_ends: BTreeMap<String, DeadEnd>,
    #[serde(default)]
    pub source_cases: BTreeSet<String>,
}

/// Summary view of an `AssetProgram` aggregated with its child Cases for Dashboard & Sidebar.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct AssetProgramOverview {
    pub id: String,
    pub name: String,
    pub description: String,
    pub target_keys: Vec<String>,
    pub target_labels: Vec<String>,
    pub targets_count: usize,
    pub discovered_assets_count: usize,
    pub pending_assets_count: usize,
    pub product_models_count: usize,
    pub invariants_count: usize,
    pub primitives_count: usize,
    pub dead_ends_count: usize,
    pub cases_count: usize,
    pub active_missions_count: usize,
    pub findings_total: usize,
    pub findings_verified: usize,
    pub updated_at_ms: u64,
}

impl AssetProgram {
    pub fn build_overview(
        &self,
        child_cases: &[&CaseOverview],
        active_missions: &BTreeSet<String>,
    ) -> AssetProgramOverview {
        let pending_assets_count = self
            .discovered_assets
            .values()
            .filter(|a| a.status == AssetPromotionStatus::Pending)
            .count();
        let active_missions_count = child_cases
            .iter()
            .filter(|c| active_missions.contains(&c.case_id))
            .count();
        let findings_total = child_cases.iter().map(|c| c.findings_total).sum();
        let findings_verified = child_cases.iter().map(|c| c.findings_verified).sum();
        AssetProgramOverview {
            id: self.id.clone(),
            name: self.name.clone(),
            description: self.description.clone(),
            target_keys: self.targets.keys().cloned().collect(),
            target_labels: self
                .targets
                .values()
                .map(TargetSpec::display_label)
                .collect(),
            targets_count: self.targets.len(),
            discovered_assets_count: self.discovered_assets.len(),
            pending_assets_count,
            product_models_count: self.product_models.len(),
            invariants_count: self.invariants.len(),
            primitives_count: self.primitives.len(),
            dead_ends_count: self.dead_ends.len(),
            cases_count: child_cases.len(),
            active_missions_count,
            findings_total,
            findings_verified,
            updated_at_ms: self.updated_at_ms,
        }
    }

    /// Format a bounded, high-signal cross-Case Shared Asset Cognition prompt block
    /// for Lead Investigator, Async Strategist, and Swarm Workers.
    pub fn format_shared_cognition_prompt(
        &self,
        current_case_id: Option<&str>,
        focus_targets: &[String],
        shared_recon: Option<&str>,
        shared_auth: Option<&str>,
    ) -> String {
        let mut lines = Vec::new();
        lines.push(format!("[ASSET PROGRAM: {} ({})]", self.name, self.id));
        if !focus_targets.is_empty() {
            lines.push(format!(
                "Primary Focus Target(s) for THIS Case: {} (prioritize auditing these targets; broader Asset Program targets remain authorized in Scope for SSO/API dependencies).",
                focus_targets.join(", ")
            ));
        }
        if let Some(auth) = shared_auth
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "[]")
        {
            let clipped: String = auth.chars().take(2400).collect();
            lines.push(format!(
                "--- Program Shared Auth Profiles (auth_profiles.json) ---\n{clipped}"
            ));
        }
        if let Some(recon) = shared_recon.map(str::trim).filter(|s| !s.is_empty()) {
            let clipped: String = recon.chars().take(3200).collect();
            lines.push(format!(
                "--- Program Shared Recon Board (RECON_STATE.md) ---\n{clipped}"
            ));
        }

        if !self.product_models.is_empty() {
            lines.push("Shared Asset Business Models (ProductModels across sibling Cases):".into());
            for pm in self.product_models.values().take(12) {
                if let Some(cur) = pm.versions.get(&pm.current_version) {
                    let stmts: Vec<String> = cur
                        .entries
                        .iter()
                        .take(5)
                        .map(|e| format!("{:?}: {}", e.kind, e.statement))
                        .collect();
                    lines.push(format!(
                        "- {}@v{} [{}]: {}",
                        pm.id,
                        pm.current_version,
                        pm.target,
                        stmts.join(" | ")
                    ));
                }
            }
        }
        if !self.invariants.is_empty() {
            lines.push("Shared Asset Security Invariants:".into());
            for inv in self.invariants.values().take(12) {
                if let Some(cur) = inv.versions.get(&inv.current_version) {
                    lines.push(format!(
                        "- {}@v{} [{}]: {}",
                        inv.id, inv.current_version, inv.target, cur.statement
                    ));
                }
            }
        }
        if !self.primitives.is_empty() {
            lines.push("Shared Asset Attack Primitives (reusable across Cases):".into());
            for p in self.primitives.values().take(20) {
                lines.push(format!(
                    "- [{}] {} on `{}`: {}",
                    p.kind, p.id, p.target, p.summary
                ));
            }
        }
        if !self.dead_ends.is_empty() {
            lines
                .push("Shared Asset Verified Dead-Ends (DO NOT repeat these across Cases):".into());
            for d in self.dead_ends.values().take(20) {
                lines.push(format!(
                    "- `{}` on `{}`: {}",
                    d.fingerprint, d.target, d.reason
                ));
            }
        }
        let other_cases: Vec<&String> = self
            .source_cases
            .iter()
            .filter(|cid| Some(cid.as_str()) != current_case_id)
            .collect();
        if !other_cases.is_empty() {
            lines.push(format!(
                "Sibling Cases under this Asset Program: {}",
                other_cases
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        lines.join("\n")
    }
}

/// Derive a clean `(program_id, program_name)` for migrating or auto-grouping a Case
/// when no explicit `program_id` was supplied.
pub fn derive_program_seed_from_case(state: &CaseState) -> (String, String) {
    // 1. Prefer Organization target if present.
    for t in state.targets.values() {
        if let TargetSpec::Organization { id, name, .. } = t {
            let slug = sanitize_slug(id);
            let prog_id = if slug.is_empty() {
                "program-org".to_string()
            } else {
                slug
            };
            return (prog_id, name.clone());
        }
    }
    // 2. Next prefer DomainWildcard root domain.
    for t in state.targets.values() {
        if let TargetSpec::DomainWildcard { pattern, .. } = t {
            let root = pattern.trim().trim_start_matches("*.");
            let slug = sanitize_slug(root);
            if !slug.is_empty() {
                return (slug, format!("{root} 资产组"));
            }
        }
    }
    // 3. Next extract registrable apex domain (or host) from WebOrigin / HostPort.
    for t in state.targets.values() {
        if let Some(host) = t.primary_host() {
            let apex = extract_apex_domain(&host);
            let slug = sanitize_slug(&apex);
            if !slug.is_empty() {
                return (slug, apex);
            }
        }
    }
    // 4. Fallback to first target label or case_id.
    if let Some(first) = state.targets.values().next() {
        let label = first.display_label();
        let slug = sanitize_slug(&state.case_id);
        return (
            if slug.is_empty() {
                "default-program".into()
            } else {
                slug
            },
            label,
        );
    }
    let fallback = sanitize_slug(&state.case_id);
    (
        if fallback.is_empty() {
            "default-program".into()
        } else {
            fallback
        },
        state.case_id.clone(),
    )
}

pub fn extract_apex_domain(host: &str) -> String {
    let trimmed = host
        .trim()
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if trimmed.parse::<std::net::IpAddr>().is_ok() || !trimmed.contains('.') {
        return trimmed;
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    let tld = parts[parts.len() - 1];
    let sld = parts[parts.len() - 2];
    let last2 = format!("{sld}.{tld}");
    let is_multipart_public_suffix = (tld.len() == 2
        && matches!(
            sld,
            "com"
                | "co"
                | "net"
                | "org"
                | "gov"
                | "edu"
                | "ac"
                | "mil"
                | "or"
                | "ne"
                | "go"
                | "gob"
                | "gouv"
                | "govt"
                | "asn"
                | "id"
                | "gen"
                | "ltd"
                | "plc"
                | "me"
                | "sch"
                | "nhs"
                | "police"
                | "mod"
                | "nom"
                | "ind"
                | "inf"
                | "jus"
                | "med"
                | "pro"
                | "rec"
                | "srv"
                | "tur"
                | "vet"
                | "biz"
                | "info"
                | "per"
                | "asso"
                | "presse"
                | "tm"
        ))
        || matches!(
            last2.as_str(),
            "github.io"
                | "gitlab.io"
                | "vercel.app"
                | "netlify.app"
                | "pages.dev"
                | "workers.dev"
                | "herokuapp.com"
                | "onrender.com"
                | "fly.dev"
                | "run.app"
                | "web.app"
                | "firebaseapp.com"
                | "azurewebsites.net"
                | "cloudfront.net"
                | "s3.amazonaws.com"
        );
    if is_multipart_public_suffix {
        if parts.len() >= 3 {
            return parts[parts.len() - 3..].join(".");
        }
        return trimmed;
    }
    if parts.len() >= 2 {
        parts[parts.len() - 2..].join(".")
    } else {
        trimmed
    }
}

pub fn sanitize_slug(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_dash = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if (ch == '-' || ch == '_' || ch == '.') && !out.is_empty() && !prev_dash {
            out.push('-');
            prev_dash = true;
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    trimmed.chars().take(48).collect()
}

/// Persistent file-backed store for `AssetProgram` entities under `<root>/platform/programs`.
#[derive(Clone, Debug)]
pub struct AssetProgramStore {
    root: PathBuf,
}

impl AssetProgramStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn program_dir(&self, program_id: &str) -> Result<PathBuf> {
        ensure(
            valid_id(program_id) && !program_id.starts_with('.'),
            "program_id is invalid",
        )?;
        Ok(self.root.join(program_id))
    }

    pub fn shared_dir(&self, program_id: &str) -> Result<PathBuf> {
        Ok(self.program_dir(program_id)?.join("shared"))
    }

    fn json_path(&self, program_id: &str) -> Result<PathBuf> {
        Ok(self.program_dir(program_id)?.join("program.json"))
    }

    pub fn save(&self, program: &AssetProgram) -> Result<()> {
        ensure(valid_id(&program.id), "program.id is invalid")?;
        let dir = self.program_dir(&program.id)?;
        let shared = self.shared_dir(&program.id)?;
        fs::create_dir_all(&dir)?;
        fs::create_dir_all(&shared)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
            let _ = fs::set_permissions(&shared, fs::Permissions::from_mode(0o700));
        }

        let dest = dir.join("program.json");
        let tmp = dir.join(format!(".tmp.{}.program.json", std::process::id()));
        let bytes = serde_json::to_vec_pretty(program)?;
        let mut opts = OpenOptions::new();
        opts.create(true).truncate(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_data()?;
        fs::rename(&tmp, &dest)?;
        Ok(())
    }

    pub fn load(&self, program_id: &str) -> Result<AssetProgram> {
        let path = self.json_path(program_id)?;
        if !path.is_file() {
            return Err(Error::NotInitialized);
        }
        let bytes = fs::read(&path)?;
        let prog: AssetProgram = serde_json::from_slice(&bytes)?;
        Ok(prog)
    }

    pub fn list(&self) -> Result<Vec<AssetProgram>> {
        if !self.root.is_dir() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.root)?.flatten() {
            let p = entry.path().join("program.json");
            if p.is_file()
                && let Ok(bytes) = fs::read(&p)
                && let Ok(prog) = serde_json::from_slice::<AssetProgram>(&bytes)
            {
                out.push(prog);
            }
        }
        out.sort_by(|a, b| {
            b.updated_at_ms
                .cmp(&a.updated_at_ms)
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(out)
    }

    pub fn delete(&self, program_id: &str) -> Result<bool> {
        let dir = self.program_dir(program_id)?;
        if !dir.exists() {
            return Ok(false);
        }
        fs::remove_dir_all(&dir)?;
        Ok(true)
    }

    pub fn create_or_update(
        &self,
        id: &str,
        name: impl Into<String>,
        description: impl Into<String>,
        targets: Vec<TargetSpec>,
        auto_promote_high_confidence_assets: Option<bool>,
        osint_allowed_hosts: Option<Vec<String>>,
    ) -> Result<AssetProgram> {
        ensure(valid_id(id), "program_id is invalid")?;
        let name = name.into();
        ensure(!name.trim().is_empty(), "program name is required")?;
        let now = unix_millis();
        let mut prog = match self.load(id) {
            Ok(existing) => existing,
            Err(_) => AssetProgram {
                id: id.to_string(),
                name: name.clone(),
                description: String::new(),
                created_at_ms: now,
                updated_at_ms: now,
                targets: BTreeMap::new(),
                auto_promote_high_confidence_assets: false,
                osint_allowed_hosts: default_osint_allowed_hosts(),
                discovered_assets: BTreeMap::new(),
                product_models: BTreeMap::new(),
                invariants: BTreeMap::new(),
                primitives: BTreeMap::new(),
                dead_ends: BTreeMap::new(),
                source_cases: BTreeSet::new(),
            },
        };
        prog.name = name;
        prog.description = description.into();
        prog.updated_at_ms = now;
        if let Some(ap) = auto_promote_high_confidence_assets {
            prog.auto_promote_high_confidence_assets = ap;
        }
        if let Some(hosts) = osint_allowed_hosts {
            prog.osint_allowed_hosts = hosts;
        }
        for raw_t in targets {
            let t = raw_t.normalize_user_input();
            t.validate()?;
            if prog.targets.len() < MAX_CASE_TARGETS {
                prog.targets.insert(t.canonical_key(), t);
            }
        }
        ensure(
            !prog.targets.is_empty(),
            "AssetProgram requires at least one authorized target",
        )?;
        self.save(&prog)?;
        Ok(prog)
    }

    pub fn update_targets(
        &self,
        program_id: &str,
        add: Vec<TargetSpec>,
        remove_keys: Vec<String>,
    ) -> Result<AssetProgram> {
        let mut prog = self.load(program_id)?;
        for k in remove_keys {
            prog.targets.remove(&k);
        }
        for raw_t in add {
            let t = raw_t.normalize_user_input();
            t.validate()?;
            if prog.targets.len() < MAX_CASE_TARGETS {
                prog.targets.insert(t.canonical_key(), t);
            }
        }
        ensure(
            !prog.targets.is_empty(),
            "AssetProgram must retain at least one target",
        )?;
        prog.updated_at_ms = unix_millis();
        self.save(&prog)?;
        Ok(prog)
    }

    pub fn decide_discovered_asset(
        &self,
        program_id: &str,
        asset_id: &str,
        approve: bool,
        reason: impl Into<String>,
    ) -> Result<AssetProgram> {
        let mut prog = self.load(program_id)?;
        let reason = reason.into();
        let target_to_promote = {
            let asset = prog
                .discovered_assets
                .get_mut(asset_id)
                .ok_or_else(|| Error::Denied(format!("unknown asset '{asset_id}'")))?;
            if approve {
                asset.status = AssetPromotionStatus::Promoted;
                asset.decision_reason = Some(reason);
                Some(asset.target.clone())
            } else {
                asset.status = AssetPromotionStatus::Rejected;
                asset.decision_reason = Some(reason);
                None
            }
        };
        if let Some(t) = target_to_promote {
            if prog.targets.len() < MAX_CASE_TARGETS {
                prog.targets.insert(t.canonical_key(), t);
            }
        } else {
            // If rejected and present as non-last target, remove from active scope
            if let Some(asset) = prog.discovered_assets.get(asset_id) {
                let k = asset.target.canonical_key();
                if prog.targets.len() > 1 {
                    prog.targets.remove(&k);
                }
            }
        }
        prog.updated_at_ms = unix_millis();
        self.save(&prog)?;
        Ok(prog)
    }

    /// Idempotently merge newly discovered targets, OSINT assets, ProductModels, Invariants,
    /// Primitives, and DeadEnds from a child `CaseState` up into its parent `AssetProgram`.
    pub fn sync_from_case(&self, program_id: &str, state: &CaseState) -> Result<AssetProgram> {
        let now = unix_millis();
        let mut changed = false;
        let mut prog = match self.load(program_id) {
            Ok(existing) => existing,
            Err(_) => {
                let (_, derived_name) = derive_program_seed_from_case(state);
                changed = true;
                AssetProgram {
                    id: program_id.to_string(),
                    name: derived_name,
                    description: String::new(),
                    created_at_ms: now,
                    updated_at_ms: now,
                    targets: state.targets.clone(),
                    auto_promote_high_confidence_assets: state
                        .policy
                        .auto_promote_high_confidence_assets,
                    osint_allowed_hosts: state.policy.osint_allowed_hosts.clone(),
                    discovered_assets: BTreeMap::new(),
                    product_models: BTreeMap::new(),
                    invariants: BTreeMap::new(),
                    primitives: BTreeMap::new(),
                    dead_ends: BTreeMap::new(),
                    source_cases: BTreeSet::new(),
                }
            }
        };

        if prog.source_cases.insert(state.case_id.clone()) {
            changed = true;
        }
        for (k, t) in &state.targets {
            if !prog.targets.contains_key(k) && prog.targets.len() < MAX_CASE_TARGETS {
                prog.targets.insert(k.clone(), t.clone());
                changed = true;
            }
        }
        for (aid, asset) in &state.discovered_assets {
            match prog.discovered_assets.get(aid) {
                None => {
                    prog.discovered_assets.insert(aid.clone(), asset.clone());
                    if asset.status == AssetPromotionStatus::Promoted
                        && prog.targets.len() < MAX_CASE_TARGETS
                    {
                        prog.targets
                            .insert(asset.target.canonical_key(), asset.target.clone());
                    } else if asset.status == AssetPromotionStatus::Rejected
                        && prog.targets.len() > 1
                    {
                        prog.targets.remove(&asset.target.canonical_key());
                    }
                    changed = true;
                }
                Some(prev) if prev.status != asset.status => {
                    prog.discovered_assets.insert(aid.clone(), asset.clone());
                    if asset.status == AssetPromotionStatus::Promoted
                        && prog.targets.len() < MAX_CASE_TARGETS
                    {
                        prog.targets
                            .insert(asset.target.canonical_key(), asset.target.clone());
                    } else if asset.status == AssetPromotionStatus::Rejected
                        && prog.targets.len() > 1
                    {
                        prog.targets.remove(&asset.target.canonical_key());
                    }
                    changed = true;
                }
                _ => {}
            }
        }
        for (pmid, pm) in &state.product_models {
            let should_update = prog
                .product_models
                .get(pmid)
                .is_none_or(|existing| pm.current_version > existing.current_version);
            if should_update {
                prog.product_models.insert(pmid.clone(), pm.clone());
                changed = true;
            }
        }
        for (inv_id, inv) in &state.invariants {
            let should_update = prog
                .invariants
                .get(inv_id)
                .is_none_or(|existing| inv.current_version > existing.current_version);
            if should_update {
                prog.invariants.insert(inv_id.clone(), inv.clone());
                changed = true;
            }
        }
        for (pid, prim) in &state.primitives {
            if !prog.primitives.contains_key(pid) {
                prog.primitives.insert(pid.clone(), prim.clone());
                changed = true;
            }
        }
        for (fp, de) in &state.dead_ends {
            if !prog.dead_ends.contains_key(fp) {
                prog.dead_ends.insert(fp.clone(), de.clone());
                changed = true;
            }
        }

        if changed {
            prog.updated_at_ms = now;
            self.save(&prog)?;
        }
        Ok(prog)
    }

    pub fn read_shared_file(&self, program_id: &str, filename: &str) -> Option<String> {
        if !matches!(filename, "RECON_STATE.md" | "auth_profiles.json") {
            return None;
        }
        let path = self.shared_dir(program_id).ok()?.join(filename);
        fs::read_to_string(path).ok()
    }

    pub fn write_shared_file(&self, program_id: &str, filename: &str, content: &str) -> Result<()> {
        ensure(
            matches!(filename, "RECON_STATE.md" | "auth_profiles.json"),
            "unsupported shared program file name",
        )?;
        let shared = self.shared_dir(program_id)?;
        fs::create_dir_all(&shared)?;
        let dest = shared.join(filename);
        let mut opts = OpenOptions::new();
        opts.create(true).truncate(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&dest)?;
        f.write_all(content.as_bytes())?;
        f.sync_data()?;
        Ok(())
    }
}
