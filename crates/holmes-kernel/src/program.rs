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

use fs2::FileExt;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::cognition::{DeadEnd, Invariant, Primitive, ProductModel, VersionedObject};
use crate::model::{
    AssetPromotionStatus, DiscoveredAsset, TargetSpec, WebIntelPolicy, default_osint_allowed_hosts,
    host_matches_domain_rule,
};
use crate::projection::CaseOverview;
use crate::state::CaseState;
use crate::{Error, MAX_CASE_TARGETS, Result, ensure, unix_millis, valid_id};

static PROG_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Prefix reserved for dedicated per-Case isolated `AssetProgram` containers (`v4.4 A6`).
pub const DEDICATED_ISOLATED_PROGRAM_PREFIX: &str = "solo-";

/// True iff `program_id` is a dedicated single-Case isolated container (`solo-*`).
pub fn is_dedicated_isolated_program_prefix(program_id: &str) -> bool {
    program_id.starts_with(DEDICATED_ISOLATED_PROGRAM_PREFIX)
}

/// Deterministically derive the dedicated isolated container ID (`solo-<case_slug>`) for `case_id`,
/// guaranteed `<= 64` bytes and satisfying `valid_id` (`v4.4 A6`).
pub fn derive_isolated_program_id(case_id: &str) -> String {
    let slug = sanitize_slug(case_id);
    let base = if slug.is_empty() {
        let h = blake3::hash(case_id.as_bytes()).to_hex();
        format!("case-{}", &h[..12])
    } else {
        slug
    };
    let candidate = format!("{DEDICATED_ISOLATED_PROGRAM_PREFIX}{base}");
    if candidate.len() <= 64 && valid_id(&candidate) {
        candidate
    } else {
        let h = blake3::hash(case_id.as_bytes()).to_hex();
        let prefix_cap = 64 - DEDICATED_ISOLATED_PROGRAM_PREFIX.len() - 9;
        let trimmed: String = base.chars().take(prefix_cap).collect();
        let trimmed = trimmed.trim_end_matches('-');
        format!("{DEDICATED_ISOLATED_PROGRAM_PREFIX}{trimmed}-{}", &h[..8])
    }
}

/// True iff `program_id` is the dedicated isolated `solo-*` container belonging to `case_id`.
pub fn is_dedicated_isolated_program_id(program_id: &str, case_id: &str) -> bool {
    !case_id.trim().is_empty() && program_id == derive_isolated_program_id(case_id)
}

fn default_auto_promote() -> bool {
    false
}

fn validate_osint_hosts(hosts: &[String]) -> Result<()> {
    ensure(hosts.len() <= 128, "osint_allowed_hosts exceeds 128 limit")?;
    for host in hosts {
        let norm = host.trim().to_ascii_lowercase();
        let check = norm.strip_prefix("*.").unwrap_or(&norm);
        ensure(
            !check.is_empty()
                && check.len() <= 253
                && !check.starts_with('.')
                && !check.ends_with('.')
                && !check.contains("..")
                && check.split('.').all(|l| {
                    !l.is_empty()
                        && l.len() <= 63
                        && !l.starts_with('-')
                        && !l.ends_with('-')
                        && l.chars()
                            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                }),
            "osint_allowed_hosts entry must be a valid hostname or *.domain",
        )?;
    }
    Ok(())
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
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub suppressed_target_keys: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub rejected_asset_ids: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub promoted_asset_ids: BTreeSet<String>,
    #[serde(default = "default_auto_promote")]
    pub auto_promote_high_confidence_assets: bool,
    #[serde(default = "default_osint_allowed_hosts")]
    pub osint_allowed_hosts: Vec<String>,
    /// Default web-intel policy for Cases created under this program (`#90`); a Case's own
    /// policy is authoritative once it exists.
    #[serde(default)]
    pub web_intel: WebIntelPolicy,
    /// Default risk-approval bypass inherited by new Cases under this program.
    #[serde(default)]
    pub ignore_risk_approvals: bool,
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
    #[serde(default)]
    pub ignore_risk_approvals: bool,
    pub updated_at_ms: u64,
}

impl AssetProgram {
    /// Normalize legacy mis-typed target entries (such as `Organization { name: "*.lorealchina.com" }`)
    /// via `TargetSpec::normalize_user_input()` and deduplicate `WebOrigin` vs `HostPort(80/443)` via
    /// `upsert_target_deduping_origin` so `self.targets` keys are always canonical (`#100` Item 5).
    /// Returns `true` if `self.targets` or `self.discovered_assets` changed.
    pub fn normalize_targets_in_place(&mut self) -> bool {
        let mut canonical_targets = BTreeMap::new();
        for raw_spec in self.targets.values() {
            let norm = raw_spec
                .clone()
                .normalize_user_input()
                .normalize_for_replay();
            crate::model::upsert_target_deduping_origin(&mut canonical_targets, norm);
        }
        let mut changed = canonical_targets != self.targets;
        if changed {
            self.targets = canonical_targets;
        }
        for asset in self.discovered_assets.values_mut() {
            let norm_t = asset
                .target
                .clone()
                .normalize_user_input()
                .normalize_for_replay();
            if norm_t != asset.target {
                asset.target = norm_t;
                changed = true;
            }
        }
        changed
    }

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
            primitives_count: self.primitives.values().filter(|p| !p.invalidated).count(),
            dead_ends_count: self.dead_ends.len(),
            cases_count: child_cases.len(),
            active_missions_count,
            findings_total,
            findings_verified,
            ignore_risk_approvals: self.ignore_risk_approvals,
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
        let mut active_prims: Vec<&Primitive> = self
            .primitives
            .values()
            .filter(|p| !p.invalidated)
            .collect();
        active_prims.sort_by(|a, b| {
            b.verified
                .cmp(&a.verified)
                .then_with(|| b.recorded_at_revision.cmp(&a.recorded_at_revision))
        });
        if !active_prims.is_empty() {
            lines.push("Shared Asset Attack Primitives (reusable across Cases):".into());
            for p in active_prims.into_iter().take(20) {
                lines.push(format!(
                    "- [{}] {} on `{}`: {}",
                    p.kind, p.id, p.target, p.summary
                ));
            }
        }
        if !self.dead_ends.is_empty() {
            let mut sorted_de: Vec<&DeadEnd> = self.dead_ends.values().collect();
            sorted_de.sort_by(|a, b| b.recorded_at_revision.cmp(&a.recorded_at_revision));
            lines
                .push("Shared Asset Verified Dead-Ends (DO NOT repeat these across Cases):".into());
            for d in sorted_de.into_iter().take(20) {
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
    // 1. Prefer Organization target if present (derive slug from organization `name` + short hash,
    //    never from constant CLI `id = "org-1"`, so distinct organizations never merge!).
    for t in state.targets.values() {
        if let TargetSpec::Organization { name, .. } = t {
            let base = sanitize_slug(name);
            let short = &blake3::hash(name.trim().to_lowercase().as_bytes()).to_hex()[..6];
            let prog_id = if base.is_empty() {
                format!("org-{short}")
            } else {
                format!("{base}-{short}")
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
                | "appspot.com"
                | "azurewebsites.net"
                | "cloudfront.net"
                | "amazonaws.com"
                | "aliyuncs.com"
                | "myqcloud.com"
                | "s3.amazonaws.com"
        )
        || trimmed.ends_with(".amazonaws.com")
        || trimmed.ends_with(".aliyuncs.com")
        || trimmed.ends_with(".myqcloud.com");
    if is_multipart_public_suffix {
        if (trimmed.ends_with(".amazonaws.com")
            || trimmed.ends_with(".aliyuncs.com")
            || trimmed.ends_with(".myqcloud.com"))
            && parts.len() >= 4
        {
            let svc = parts[parts.len() - 4];
            let reg = parts[parts.len() - 3];
            if parts.len() >= 5
                && (reg.contains('-')
                    || matches!(
                        svc,
                        "s3" | "execute-api" | "elb" | "rds" | "oss" | "cos" | "lambda-url"
                    ))
            {
                return parts[parts.len() - 5..].join(".");
            }
            return parts[parts.len() - 4..].join(".");
        }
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

    fn open_program_lock(&self, program_id: &str) -> Result<fs::File> {
        let dir = self.program_dir(program_id)?;
        fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        }
        let lock_path = dir.join(".lock");
        let mut opts = OpenOptions::new();
        opts.create(true).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        Ok(opts.open(lock_path)?)
    }

    fn next_tmp_path(dir: &Path, suffix: &str) -> PathBuf {
        let seq = PROG_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        dir.join(format!(
            ".tmp.{}.{}.{}.{}",
            std::process::id(),
            unix_millis(),
            seq,
            suffix
        ))
    }

    fn save_unlocked(&self, program: &AssetProgram) -> Result<()> {
        ensure(valid_id(&program.id), "program.id is invalid")?;
        validate_osint_hosts(&program.osint_allowed_hosts)?;
        ensure(
            !program.targets.is_empty() && program.targets.len() <= MAX_CASE_TARGETS,
            "AssetProgram must keep between 1 and 256 targets",
        )?;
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
        let tmp = Self::next_tmp_path(&dir, "program.json");
        let mut normalized_copy = program.clone();
        normalized_copy.normalize_targets_in_place();
        let bytes = serde_json::to_vec_pretty(&normalized_copy)?;
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut f = opts.open(&tmp)?;
        if let Err(err) = f.write_all(&bytes).and_then(|_| f.sync_data()) {
            let _ = fs::remove_file(&tmp);
            return Err(err.into());
        }
        if let Err(err) = fs::rename(&tmp, &dest) {
            let _ = fs::remove_file(&tmp);
            return Err(err.into());
        }
        Ok(())
    }

    pub fn save(&self, program: &AssetProgram) -> Result<()> {
        let lock = self.open_program_lock(&program.id)?;
        lock.lock_exclusive()?;
        self.save_unlocked(program)
    }

    fn load_unlocked_with_dirty(&self, program_id: &str) -> Result<(AssetProgram, bool)> {
        let path = self.json_path(program_id)?;
        if !path.exists() {
            return Err(Error::NotInitialized);
        }
        let bytes = fs::read(&path)?;
        let mut prog: AssetProgram = serde_json::from_slice(&bytes)?;
        // Sanitize legacy invalid `osint_allowed_hosts` entries on load so `sync_from_case`
        // never fails validation on pre-upgrade `program.json` files (`#72`).
        prog.osint_allowed_hosts
            .retain(|h| validate_osint_hosts(std::slice::from_ref(h)).is_ok());
        prog.osint_allowed_hosts.truncate(128);
        let targets_normalized = prog.normalize_targets_in_place();
        Ok((prog, targets_normalized))
    }

    fn load_unlocked(&self, program_id: &str) -> Result<AssetProgram> {
        self.load_unlocked_with_dirty(program_id).map(|(p, _)| p)
    }

    pub fn load(&self, program_id: &str) -> Result<AssetProgram> {
        let path = self.json_path(program_id)?;
        if !path.exists() {
            return Err(Error::NotInitialized);
        }
        let lock = self.open_program_lock(program_id)?;
        lock.lock_shared()?;
        self.load_unlocked(program_id)
    }

    pub fn exists(&self, program_id: &str) -> bool {
        self.json_path(program_id)
            .map(|p| p.exists())
            .unwrap_or(false)
    }

    pub fn list(&self) -> Result<Vec<AssetProgram>> {
        if !self.root.is_dir() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.root)?.flatten() {
            let p = entry.path().join("program.json");
            if p.is_file()
                && let Some(id) = entry.file_name().to_str()
            {
                match self.load(id) {
                    Ok(prog) => out.push(prog),
                    Err(Error::Json(_)) => {
                        let bak = entry.path().join("program.json.corrupt.bak");
                        if !bak.exists() {
                            let _ = fs::copy(&p, &bak);
                        }
                    }
                    Err(_) => {}
                }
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

    #[allow(clippy::too_many_arguments)]
    pub fn create_new(
        &self,
        id: &str,
        name: impl Into<String>,
        description: impl Into<String>,
        targets: Vec<TargetSpec>,
        auto_promote_high_confidence_assets: Option<bool>,
        osint_allowed_hosts: Option<Vec<String>>,
        web_intel: Option<WebIntelPolicy>,
    ) -> Result<AssetProgram> {
        self.create_new_with_risk(
            id,
            name,
            description,
            targets,
            auto_promote_high_confidence_assets,
            osint_allowed_hosts,
            web_intel,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_new_with_risk(
        &self,
        id: &str,
        name: impl Into<String>,
        description: impl Into<String>,
        targets: Vec<TargetSpec>,
        auto_promote_high_confidence_assets: Option<bool>,
        osint_allowed_hosts: Option<Vec<String>>,
        web_intel: Option<WebIntelPolicy>,
        ignore_risk_approvals: Option<bool>,
    ) -> Result<AssetProgram> {
        ensure(
            valid_id(id) && !id.starts_with('.'),
            "program_id is invalid",
        )?;
        let name_str = name.into();
        ensure(!name_str.trim().is_empty(), "program name is required")?;
        let targets = crate::model::expand_target_specs(targets)?;
        ensure(
            !targets.is_empty() && targets.len() <= MAX_CASE_TARGETS,
            "AssetProgram requires between 1 and 256 targets",
        )?;
        if let Some(ref hosts) = osint_allowed_hosts {
            validate_osint_hosts(hosts)?;
        }
        for raw_t in &targets {
            raw_t.validate()?;
        }
        if self.exists(id) {
            return Err(Error::Conflict {
                expected: 0,
                actual: 1,
            });
        }
        let lock = self.open_program_lock(id)?;
        lock.lock_exclusive()?;
        match self.load_unlocked(id) {
            Ok(_) => {
                return Err(Error::Conflict {
                    expected: 0,
                    actual: 1,
                });
            }
            Err(Error::NotInitialized) => {}
            Err(other) => return Err(other),
        }
        self.upsert_unlocked(
            id,
            name_str,
            description.into(),
            targets,
            auto_promote_high_confidence_assets,
            osint_allowed_hosts,
            web_intel,
            ignore_risk_approvals,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_or_update(
        &self,
        id: &str,
        name: impl Into<String>,
        description: impl Into<String>,
        targets: Vec<TargetSpec>,
        auto_promote_high_confidence_assets: Option<bool>,
        osint_allowed_hosts: Option<Vec<String>>,
        web_intel: Option<WebIntelPolicy>,
    ) -> Result<AssetProgram> {
        self.create_or_update_with_risk(
            id,
            name,
            description,
            targets,
            auto_promote_high_confidence_assets,
            osint_allowed_hosts,
            web_intel,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_or_update_with_risk(
        &self,
        id: &str,
        name: impl Into<String>,
        description: impl Into<String>,
        targets: Vec<TargetSpec>,
        auto_promote_high_confidence_assets: Option<bool>,
        osint_allowed_hosts: Option<Vec<String>>,
        web_intel: Option<WebIntelPolicy>,
        ignore_risk_approvals: Option<bool>,
    ) -> Result<AssetProgram> {
        ensure(
            valid_id(id) && !id.starts_with('.'),
            "program_id is invalid",
        )?;
        let name_str = name.into();
        ensure(!name_str.trim().is_empty(), "program name is required")?;
        if let Some(ref hosts) = osint_allowed_hosts {
            validate_osint_hosts(hosts)?;
        }
        let targets = if targets.is_empty() {
            targets
        } else {
            crate::model::expand_target_specs(targets)?
        };
        for raw_t in &targets {
            raw_t.validate()?;
        }
        if !self.exists(id) {
            ensure(
                !targets.is_empty(),
                "AssetProgram requires at least one authorized target",
            )?;
        }
        let lock = self.open_program_lock(id)?;
        lock.lock_exclusive()?;
        self.upsert_unlocked(
            id,
            name_str,
            description.into(),
            targets,
            auto_promote_high_confidence_assets,
            osint_allowed_hosts,
            web_intel,
            ignore_risk_approvals,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn upsert_unlocked(
        &self,
        id: &str,
        name: String,
        description: String,
        targets: Vec<TargetSpec>,
        auto_promote_high_confidence_assets: Option<bool>,
        osint_allowed_hosts: Option<Vec<String>>,
        web_intel: Option<WebIntelPolicy>,
        ignore_risk_approvals: Option<bool>,
    ) -> Result<AssetProgram> {
        ensure(!name.trim().is_empty(), "program name is required")?;
        let now = unix_millis();
        let mut prog = match self.load_unlocked(id) {
            Ok(existing) => existing,
            Err(Error::NotInitialized) => AssetProgram {
                id: id.to_string(),
                name: name.clone(),
                description: String::new(),
                created_at_ms: now,
                updated_at_ms: now,
                targets: BTreeMap::new(),
                suppressed_target_keys: BTreeSet::new(),
                rejected_asset_ids: BTreeSet::new(),
                promoted_asset_ids: BTreeSet::new(),
                auto_promote_high_confidence_assets: false,
                osint_allowed_hosts: default_osint_allowed_hosts(),
                web_intel: WebIntelPolicy::default(),
                ignore_risk_approvals: false,
                discovered_assets: BTreeMap::new(),
                product_models: BTreeMap::new(),
                invariants: BTreeMap::new(),
                primitives: BTreeMap::new(),
                dead_ends: BTreeMap::new(),
                source_cases: BTreeSet::new(),
            },
            Err(other) => return Err(other),
        };
        prog.name = name;
        prog.description = description;
        prog.updated_at_ms = now;
        if let Some(ap) = auto_promote_high_confidence_assets {
            prog.auto_promote_high_confidence_assets = ap;
        }
        if let Some(hosts) = osint_allowed_hosts {
            validate_osint_hosts(&hosts)?;
            prog.osint_allowed_hosts = hosts;
        }
        if let Some(web_intel) = web_intel {
            web_intel.validate()?;
            prog.web_intel = web_intel;
        }
        if let Some(ignore_risk) = ignore_risk_approvals {
            prog.ignore_risk_approvals = ignore_risk;
        }
        let expanded_targets = if targets.is_empty() {
            targets
        } else {
            crate::model::expand_target_specs(targets)?
        };
        for t in expanded_targets {
            t.validate()?;
            let raw_key = t.canonical_key();
            let has_equiv = prog.targets.contains_key(&raw_key)
                || crate::model::canonical_origin_dedup_key(&t).is_some_and(|dk| {
                    prog.targets.values().any(|ex| {
                        crate::model::canonical_origin_dedup_key(ex).as_deref() == Some(&dk)
                    })
                });
            ensure(
                has_equiv || prog.targets.len() < MAX_CASE_TARGETS,
                "AssetProgram target limit (256) reached",
            )?;
            prog.suppressed_target_keys.remove(&raw_key);
            let (eff_key, _) = crate::model::upsert_target_deduping_origin(&mut prog.targets, t);
            prog.suppressed_target_keys.remove(&eff_key);
        }
        ensure(
            !prog.targets.is_empty(),
            "AssetProgram requires at least one authorized target",
        )?;
        self.save_unlocked(&prog)?;
        Ok(prog)
    }

    pub fn update_targets(
        &self,
        program_id: &str,
        add: Vec<TargetSpec>,
        remove_keys: Vec<String>,
    ) -> Result<AssetProgram> {
        if !self.exists(program_id) {
            return Err(Error::NotInitialized);
        }
        let lock = self.open_program_lock(program_id)?;
        lock.lock_exclusive()?;
        let mut prog = self.load_unlocked(program_id)?;
        for k in remove_keys {
            if prog.targets.remove(&k).is_some() {
                prog.suppressed_target_keys.insert(k);
            }
        }
        let expanded_add = if add.is_empty() {
            add
        } else {
            crate::model::expand_target_specs(add)?
        };
        for t in expanded_add {
            t.validate()?;
            let raw_key = t.canonical_key();
            let has_equiv = prog.targets.contains_key(&raw_key)
                || crate::model::canonical_origin_dedup_key(&t).is_some_and(|dk| {
                    prog.targets.values().any(|ex| {
                        crate::model::canonical_origin_dedup_key(ex).as_deref() == Some(&dk)
                    })
                });
            ensure(
                has_equiv || prog.targets.len() < MAX_CASE_TARGETS,
                "AssetProgram target limit (256) reached",
            )?;
            prog.suppressed_target_keys.remove(&raw_key);
            let (eff_key, _) = crate::model::upsert_target_deduping_origin(&mut prog.targets, t);
            prog.suppressed_target_keys.remove(&eff_key);
        }
        ensure(
            !prog.targets.is_empty(),
            "AssetProgram must retain at least one target",
        )?;
        prog.updated_at_ms = unix_millis();
        self.save_unlocked(&prog)?;
        Ok(prog)
    }

    pub fn decide_discovered_asset(
        &self,
        program_id: &str,
        asset_id: &str,
        approve: bool,
        reason: impl Into<String>,
    ) -> Result<AssetProgram> {
        if !self.exists(program_id) {
            return Err(Error::NotInitialized);
        }
        let lock = self.open_program_lock(program_id)?;
        lock.lock_exclusive()?;
        let mut prog = self.load_unlocked(program_id)?;
        let reason = reason.into();
        let target_key = prog
            .discovered_assets
            .get(asset_id)
            .map(|a| (a.target.clone(), a.target.canonical_key()))
            .ok_or_else(|| Error::Denied(format!("unknown asset '{asset_id}'")))?;
        if approve {
            let has_equiv = prog.targets.contains_key(&target_key.1)
                || crate::model::canonical_origin_dedup_key(&target_key.0).is_some_and(|dk| {
                    prog.targets.values().any(|ex| {
                        crate::model::canonical_origin_dedup_key(ex).as_deref() == Some(&dk)
                    })
                });
            ensure(
                has_equiv || prog.targets.len() < MAX_CASE_TARGETS,
                "AssetProgram target limit (256) reached",
            )?;
            prog.rejected_asset_ids.remove(asset_id);
            prog.promoted_asset_ids.insert(asset_id.to_string());
            prog.suppressed_target_keys.remove(&target_key.1);
            let (eff_key, eff_target) =
                crate::model::upsert_target_deduping_origin(&mut prog.targets, target_key.0);
            prog.suppressed_target_keys.remove(&eff_key);
            if let Some(asset) = prog.discovered_assets.get_mut(asset_id) {
                asset.target = eff_target;
                asset.status = AssetPromotionStatus::Promoted;
                asset.decision_reason = Some(reason);
            }
        } else {
            if let Some(asset) = prog.discovered_assets.get_mut(asset_id) {
                asset.status = AssetPromotionStatus::Rejected;
                asset.decision_reason = Some(reason);
            }
            prog.promoted_asset_ids.remove(asset_id);
            prog.rejected_asset_ids.insert(asset_id.to_string());
            prog.suppressed_target_keys.insert(target_key.1.clone());
            if prog.targets.len() > 1 {
                prog.targets.remove(&target_key.1);
            }
        }
        prog.updated_at_ms = unix_millis();
        self.save_unlocked(&prog)?;
        Ok(prog)
    }

    /// Idempotently merge newly discovered targets, OSINT assets, ProductModels, Invariants,
    /// Primitives, and DeadEnds from a child `CaseState` up into its parent `AssetProgram`.
    pub fn sync_from_case(&self, program_id: &str, state: &CaseState) -> Result<AssetProgram> {
        ensure(valid_id(program_id), "program_id is invalid")?;
        if state.policy.isolate_case_scope
            && !is_dedicated_isolated_program_id(program_id, &state.case_id)
        {
            return self.load(program_id);
        }
        let lock = self.open_program_lock(program_id)?;
        lock.lock_exclusive()?;
        let now = unix_millis();
        let mut changed = false;
        let mut prog = match self.load_unlocked_with_dirty(program_id) {
            Ok((existing, normalized_dirty)) => {
                if normalized_dirty {
                    changed = true;
                }
                existing
            }
            Err(Error::NotInitialized) => {
                let (_, derived_name) = derive_program_seed_from_case(state);
                changed = true;
                let mut fresh = AssetProgram {
                    id: program_id.to_string(),
                    name: derived_name,
                    description: String::new(),
                    created_at_ms: now,
                    updated_at_ms: now,
                    targets: state.targets.clone(),
                    suppressed_target_keys: state.suppressed_target_keys.clone(),
                    rejected_asset_ids: BTreeSet::new(),
                    promoted_asset_ids: BTreeSet::new(),
                    auto_promote_high_confidence_assets: state
                        .policy
                        .auto_promote_high_confidence_assets,
                    osint_allowed_hosts: state.policy.osint_allowed_hosts.clone(),
                    web_intel: state.policy.web_intel.clone(),
                    ignore_risk_approvals: state.policy.ignore_risk_approvals,
                    discovered_assets: BTreeMap::new(),
                    product_models: BTreeMap::new(),
                    invariants: BTreeMap::new(),
                    primitives: BTreeMap::new(),
                    dead_ends: BTreeMap::new(),
                    source_cases: BTreeSet::new(),
                };
                fresh.normalize_targets_in_place();
                fresh
            }
            Err(other) => return Err(other),
        };

        if prog.source_cases.insert(state.case_id.clone()) {
            changed = true;
        }
        let is_excluded_in_prog = |cand: &TargetSpec, targets: &BTreeMap<String, TargetSpec>| {
            cand.primary_host().is_some_and(|h| {
                targets.values().any(|t| match t {
                    TargetSpec::DomainWildcard { exclude_hosts, .. } => exclude_hosts
                        .iter()
                        .any(|ex| host_matches_domain_rule(&h, ex)),
                    _ => false,
                })
            })
        };
        for (raw_k, raw_t) in &state.targets {
            let t = raw_t.clone().normalize_user_input().normalize_for_replay();
            let k = t.canonical_key();
            let has_equiv = prog.targets.contains_key(&k)
                || crate::model::canonical_origin_dedup_key(&t).is_some_and(|dk| {
                    prog.targets.values().any(|ex| {
                        crate::model::canonical_origin_dedup_key(ex).as_deref() == Some(&dk)
                    })
                });
            let suppressed = prog.suppressed_target_keys.contains(raw_k)
                || prog.suppressed_target_keys.contains(&k);
            if !has_equiv
                && !suppressed
                && !is_excluded_in_prog(&t, &prog.targets)
                && prog.targets.len() < MAX_CASE_TARGETS
            {
                crate::model::upsert_target_deduping_origin(&mut prog.targets, t);
                changed = true;
            } else if matches!(t, TargetSpec::WebOrigin { .. })
                && let Some(dk) = crate::model::canonical_origin_dedup_key(&t)
                && prog.targets.values().any(|ex| {
                    matches!(ex, TargetSpec::HostPort { .. })
                        && crate::model::canonical_origin_dedup_key(ex).as_deref() == Some(&dk)
                })
                && !suppressed
                && !is_excluded_in_prog(&t, &prog.targets)
            {
                crate::model::upsert_target_deduping_origin(&mut prog.targets, t);
                changed = true;
            }
        }
        for (aid, asset) in &state.discovered_assets {
            if prog.rejected_asset_ids.contains(aid) {
                continue;
            }
            match prog.discovered_assets.get(aid) {
                None => {
                    let mut copy = asset.clone();
                    copy.target = copy.target.normalize_user_input().normalize_for_replay();
                    let k = copy.target.canonical_key();
                    if prog.suppressed_target_keys.contains(&k)
                        && copy.status == AssetPromotionStatus::Promoted
                    {
                        copy.status = AssetPromotionStatus::Rejected;
                    }
                    if copy.status == AssetPromotionStatus::Promoted
                        && !prog.suppressed_target_keys.contains(&k)
                        && !is_excluded_in_prog(&copy.target, &prog.targets)
                        && prog.targets.len() < MAX_CASE_TARGETS
                    {
                        let (_, eff_t) = crate::model::upsert_target_deduping_origin(
                            &mut prog.targets,
                            copy.target.clone(),
                        );
                        copy.target = eff_t;
                    } else if copy.status == AssetPromotionStatus::Rejected {
                        prog.rejected_asset_ids.insert(aid.clone());
                        prog.suppressed_target_keys.insert(k.clone());
                        if prog.targets.len() > 1 {
                            prog.targets.remove(&k);
                        }
                    }
                    prog.discovered_assets.insert(aid.clone(), copy);
                    changed = true;
                }
                Some(prev) if prev.status != asset.status => {
                    // Never allow a child Case's stale status to overwrite an explicit Program-level
                    // Rejected (`#26`) OR sticky Promoted (`#72`) decision!
                    if prev.status == AssetPromotionStatus::Rejected
                        || (prev.status == AssetPromotionStatus::Promoted
                            && prog.promoted_asset_ids.contains(aid))
                    {
                        continue;
                    }
                    let mut norm_asset = asset.clone();
                    norm_asset.target = norm_asset
                        .target
                        .normalize_user_input()
                        .normalize_for_replay();
                    let k = norm_asset.target.canonical_key();
                    if norm_asset.status == AssetPromotionStatus::Promoted
                        && prog.suppressed_target_keys.contains(&k)
                    {
                        continue;
                    }
                    if norm_asset.status == AssetPromotionStatus::Promoted
                        && !is_excluded_in_prog(&norm_asset.target, &prog.targets)
                        && prog.targets.len() < MAX_CASE_TARGETS
                    {
                        let (_, eff_t) = crate::model::upsert_target_deduping_origin(
                            &mut prog.targets,
                            norm_asset.target.clone(),
                        );
                        norm_asset.target = eff_t;
                    } else if norm_asset.status == AssetPromotionStatus::Rejected {
                        prog.rejected_asset_ids.insert(aid.clone());
                        prog.suppressed_target_keys.insert(k.clone());
                        if prog.targets.len() > 1 {
                            prog.targets.remove(&k);
                        }
                    }
                    prog.discovered_assets.insert(aid.clone(), norm_asset);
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
            if prim.invalidated {
                if prog.primitives.remove(pid).is_some() {
                    changed = true;
                }
            } else if !prog.primitives.contains_key(pid) {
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
            self.save_unlocked(&prog)?;
        }
        Ok(prog)
    }

    pub fn read_shared_file(&self, program_id: &str, filename: &str) -> Option<String> {
        if !matches!(filename, "RECON_STATE.md" | "auth_profiles.json") {
            return None;
        }
        let path = self.shared_dir(program_id).ok()?.join(filename);
        if !path.is_file() {
            return None;
        }
        let lock = self.open_program_lock(program_id).ok()?;
        let _ = lock.lock_shared();
        fs::read_to_string(path).ok()
    }

    pub fn write_shared_file(&self, program_id: &str, filename: &str, content: &str) -> Result<()> {
        ensure(
            matches!(filename, "RECON_STATE.md" | "auth_profiles.json"),
            "unsupported shared program file name",
        )?;
        if !self.exists(program_id) {
            return Err(Error::NotInitialized);
        }
        let lock = self.open_program_lock(program_id)?;
        lock.lock_exclusive()?;
        let shared = self.shared_dir(program_id)?;
        fs::create_dir_all(&shared)?;
        let dest = shared.join(filename);
        let tmp = Self::next_tmp_path(&shared, filename);
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut f = opts.open(&tmp)?;
        if let Err(err) = f.write_all(content.as_bytes()).and_then(|_| f.sync_data()) {
            let _ = fs::remove_file(&tmp);
            return Err(err.into());
        }
        if let Err(err) = fs::rename(&tmp, &dest) {
            let _ = fs::remove_file(&tmp);
            return Err(err.into());
        }
        Ok(())
    }
}
