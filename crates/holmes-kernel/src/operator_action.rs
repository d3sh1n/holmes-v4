//! Persistent, verifiable Human-in-the-Loop Operator Action Inbox (`v4.6.7`).
//!
//! Bridges asynchronous human prerequisites (multi-role credentials, live test data/objects,
//! explicit billable/write grants, scope & whitebox->greybox expansion, manual MFA/CAPTCHA
//! challenges, and architecture context/file delivery) cleanly into the event-sourced kernel:
//! - Strict secret hygiene: raw credentials/cookies/JWTs NEVER enter `events.jsonl` or
//!   `OperatorActionSubmission`; only Vault references and fingerprints are persisted.
//! - Kernel-canonicalized `dedup_key`: prevents concurrent Workers from spawning duplicate cards.
//! - Reactive wakeup & expiry: verification passes unpark blocked `IntentStatus::Parked` items,
//!   and `Event::PrimitiveInvalidated` automatically reopens `Verified -> Expired` for in-place refresh.

use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::model::{TargetSpec, normalize_web_origin_url};
use crate::{MAX_SUMMARY_BYTES, MAX_TEXT_BYTES, Result, ensure, valid_hash, valid_id, valid_text};

pub const MAX_ACTIVE_OPERATOR_ACTIONS_PER_CASE: usize = 12;
pub const MAX_OPERATOR_ACTION_INSTRUCTIONS: usize = 8;
pub const MAX_OPERATOR_ACTION_VERIFY_HISTORY: usize = 16;
pub const MAX_OPERATOR_ACTION_DEDUP_KEY_BYTES: usize = 160;
pub const MAX_OPERATOR_CONTEXT_ANSWER_BYTES: usize = 2_048;
pub const MAX_OPERATOR_NOTE_BYTES: usize = 1_024;

fn default_agent_verify_turns() -> u8 {
    3
}

#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum OperatorActionPriority {
    Medium,
    #[default]
    High,
    Critical,
}

impl OperatorActionPriority {
    pub fn rank(self) -> u8 {
        match self {
            Self::Medium => 1,
            Self::High => 2,
            Self::Critical => 3,
        }
    }
}

#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum OperatorActionStatus {
    #[default]
    Open,
    Submitted,
    Verifying,
    Verified,
    NeedsRetry,
    Expired,
    Declined,
    Obsolete,
}

impl OperatorActionStatus {
    /// True when the card requires operator attention right now (reflected in badge counts).
    pub fn is_pending_operator(self) -> bool {
        matches!(self, Self::Open | Self::NeedsRetry | Self::Expired)
    }

    /// True when the card occupies one of the active per-Case slots.
    pub fn is_active_slot(self) -> bool {
        matches!(
            self,
            Self::Open | Self::Submitted | Self::Verifying | Self::NeedsRetry | Self::Expired
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OperatorActionKind {
    CredentialDelivery {
        role_name: String,
        target_origin: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        login_url: Option<String>,
        #[serde(default)]
        required_privilege: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        header_hint: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        browser_slot_hint: Option<String>,
    },
    DataOrEnvPrep {
        target_origin: String,
        expected_object_kind: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        fixture_keys: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        owner_role: Option<String>,
    },
    ExplicitGrant {
        grant_key: String,
        capability_name: String,
        target_scope_hint: String,
        cost_or_risk_note: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cleanup_plan: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_uses: Option<u32>,
    },
    ScopeExpansion {
        proposed_targets: Vec<TargetSpec>,
        justification: String,
        #[serde(default)]
        allow_greybox_online_upgrade: bool,
    },
    ManualChallenge {
        target_origin: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        challenge_url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        browser_slot_hint: Option<String>,
    },
    ContextOrFileDelivery {
        target: String,
        question_or_file_spec: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_workspace_path: Option<String>,
    },
}

impl OperatorActionKind {
    pub fn kind_slug(&self) -> &'static str {
        match self {
            Self::CredentialDelivery { .. } => "credential_delivery",
            Self::DataOrEnvPrep { .. } => "data_or_env_prep",
            Self::ExplicitGrant { .. } => "explicit_grant",
            Self::ScopeExpansion { .. } => "scope_expansion",
            Self::ManualChallenge { .. } => "manual_challenge",
            Self::ContextOrFileDelivery { .. } => "context_or_file_delivery",
        }
    }

    pub fn validate(&self) -> Result<()> {
        match self {
            Self::CredentialDelivery {
                role_name,
                target_origin,
                login_url,
                required_privilege,
                header_hint,
                browser_slot_hint,
            } => {
                ensure(
                    valid_id(role_name) && role_name.len() <= 64,
                    "credential_delivery role_name is invalid",
                )?;
                ensure(
                    valid_text(target_origin, 256),
                    "credential_delivery target_origin is invalid",
                )?;
                if let Some(u) = login_url {
                    ensure(valid_text(u, 512), "credential_delivery login_url is invalid")?;
                }
                ensure(
                    required_privilege.len() <= 256,
                    "credential_delivery required_privilege exceeds 256 bytes",
                )?;
                if let Some(h) = header_hint {
                    ensure(valid_text(h, 128), "credential_delivery header_hint is invalid")?;
                }
                if let Some(s) = browser_slot_hint {
                    ensure(
                        valid_text(s, 64),
                        "credential_delivery browser_slot_hint is invalid",
                    )?;
                }
            }
            Self::DataOrEnvPrep {
                target_origin,
                expected_object_kind,
                fixture_keys,
                owner_role,
            } => {
                ensure(
                    valid_text(target_origin, 256),
                    "data_or_env_prep target_origin is invalid",
                )?;
                ensure(
                    valid_text(expected_object_kind, 128),
                    "data_or_env_prep expected_object_kind is invalid",
                )?;
                ensure(
                    fixture_keys.len() <= 16,
                    "data_or_env_prep fixture_keys cannot exceed 16 entries",
                )?;
                for k in fixture_keys {
                    ensure(valid_text(k, 64), "data_or_env_prep fixture key is invalid")?;
                }
                if let Some(r) = owner_role {
                    ensure(valid_text(r, 64), "data_or_env_prep owner_role is invalid")?;
                }
            }
            Self::ExplicitGrant {
                grant_key,
                capability_name,
                target_scope_hint,
                cost_or_risk_note,
                cleanup_plan,
                ..
            } => {
                ensure(
                    valid_id(grant_key) && grant_key.len() <= 96,
                    "explicit_grant grant_key is invalid",
                )?;
                ensure(
                    valid_text(capability_name, 128),
                    "explicit_grant capability_name is invalid",
                )?;
                ensure(
                    valid_text(target_scope_hint, 256),
                    "explicit_grant target_scope_hint is invalid",
                )?;
                ensure(
                    valid_text(cost_or_risk_note, MAX_SUMMARY_BYTES),
                    "explicit_grant cost_or_risk_note is invalid",
                )?;
                if let Some(cp) = cleanup_plan {
                    ensure(
                        valid_text(cp, MAX_SUMMARY_BYTES),
                        "explicit_grant cleanup_plan is invalid",
                    )?;
                }
            }
            Self::ScopeExpansion {
                proposed_targets,
                justification,
                ..
            } => {
                ensure(
                    !proposed_targets.is_empty() && proposed_targets.len() <= 16,
                    "scope_expansion requires 1..=16 proposed_targets",
                )?;
                for t in proposed_targets {
                    t.validate()?;
                }
                ensure(
                    valid_text(justification, MAX_SUMMARY_BYTES),
                    "scope_expansion justification is invalid",
                )?;
            }
            Self::ManualChallenge {
                target_origin,
                challenge_url,
                browser_slot_hint,
            } => {
                ensure(
                    valid_text(target_origin, 256),
                    "manual_challenge target_origin is invalid",
                )?;
                if let Some(u) = challenge_url {
                    ensure(valid_text(u, 512), "manual_challenge challenge_url is invalid")?;
                }
                if let Some(s) = browser_slot_hint {
                    ensure(
                        valid_text(s, 64),
                        "manual_challenge browser_slot_hint is invalid",
                    )?;
                }
            }
            Self::ContextOrFileDelivery {
                target,
                question_or_file_spec,
                target_workspace_path,
            } => {
                ensure(
                    valid_text(target, 256),
                    "context_or_file_delivery target is invalid",
                )?;
                ensure(
                    valid_text(question_or_file_spec, MAX_SUMMARY_BYTES),
                    "context_or_file_delivery question_or_file_spec is invalid",
                )?;
                if let Some(p) = target_workspace_path {
                    ensure(
                        valid_text(p, 256) && !p.contains("..") && !p.starts_with('/'),
                        "context_or_file_delivery target_workspace_path is invalid",
                    )?;
                }
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum OperatorActionVerifySpec {
    HttpProbe {
        method: String,
        url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        auth_profile: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        expected_status_in: Vec<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        must_contain: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        must_not_contain: Option<String>,
    },
    VaultRoleActive {
        role_name: String,
        target_origin: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        check_url: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        expected_status_in: Vec<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        must_not_contain: Option<String>,
    },
    BrowserSlotSyncAndCheck {
        slot_name: String,
        role_name: String,
        target_origin: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        check_url: Option<String>,
    },
    ScopeContainsTargets,
    GrantImmediate,
    ContextAcceptedImmediate,
    AgentVerify {
        instructions: String,
        #[serde(default = "default_agent_verify_turns")]
        max_turns: u8,
    },
}

impl OperatorActionVerifySpec {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::HttpProbe {
                method,
                url,
                auth_profile,
                must_contain,
                must_not_contain,
                ..
            } => {
                ensure(
                    valid_text(method, 16)
                        && matches!(
                            method.trim().to_ascii_uppercase().as_str(),
                            "GET" | "HEAD" | "OPTIONS" | "POST"
                        ),
                    "verify_spec http_probe method must be GET/HEAD/OPTIONS/POST",
                )?;
                ensure(
                    valid_text(url, 1024)
                        && (url.starts_with("http://") || url.starts_with("https://")),
                    "verify_spec http_probe url must be http(s)",
                )?;
                if let Some(p) = auth_profile {
                    ensure(valid_text(p, 64), "verify_spec auth_profile is invalid")?;
                }
                if let Some(mc) = must_contain {
                    ensure(mc.len() <= 256, "verify_spec must_contain exceeds 256 bytes")?;
                }
                if let Some(mnc) = must_not_contain {
                    ensure(
                        mnc.len() <= 256,
                        "verify_spec must_not_contain exceeds 256 bytes",
                    )?;
                }
            }
            Self::VaultRoleActive {
                role_name,
                target_origin,
                check_url,
                must_not_contain,
                ..
            } => {
                ensure(
                    valid_id(role_name) && role_name.len() <= 64,
                    "verify_spec vault_role_active role_name is invalid",
                )?;
                ensure(
                    valid_text(target_origin, 256),
                    "verify_spec vault_role_active target_origin is invalid",
                )?;
                if let Some(u) = check_url {
                    ensure(
                        valid_text(u, 1024)
                            && (u.starts_with("http://") || u.starts_with("https://")),
                        "verify_spec vault_role_active check_url must be http(s)",
                    )?;
                }
                if let Some(mnc) = must_not_contain {
                    ensure(
                        mnc.len() <= 256,
                        "verify_spec must_not_contain exceeds 256 bytes",
                    )?;
                }
            }
            Self::BrowserSlotSyncAndCheck {
                slot_name,
                role_name,
                target_origin,
                check_url,
            } => {
                ensure(
                    valid_text(slot_name, 64),
                    "verify_spec browser_slot_sync_and_check slot_name is invalid",
                )?;
                ensure(
                    valid_id(role_name) && role_name.len() <= 64,
                    "verify_spec browser_slot_sync_and_check role_name is invalid",
                )?;
                ensure(
                    valid_text(target_origin, 256),
                    "verify_spec browser_slot_sync_and_check target_origin is invalid",
                )?;
                if let Some(u) = check_url {
                    ensure(
                        valid_text(u, 1024)
                            && (u.starts_with("http://") || u.starts_with("https://")),
                        "verify_spec browser_slot_sync_and_check check_url must be http(s)",
                    )?;
                }
            }
            Self::ScopeContainsTargets | Self::GrantImmediate | Self::ContextAcceptedImmediate => {}
            Self::AgentVerify {
                instructions,
                max_turns,
            } => {
                ensure(
                    valid_text(instructions, MAX_SUMMARY_BYTES),
                    "verify_spec agent_verify instructions are invalid",
                )?;
                ensure(
                    (1..=5).contains(max_turns),
                    "verify_spec agent_verify max_turns must be 1..=5",
                )?;
            }
        }
        Ok(())
    }
}

/// Strictly redacted submission record persisted on the ledger (`events.jsonl`).
/// NEVER stores raw cookies, JWTs, passwords, or Authorization header values!
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OperatorActionSubmission {
    pub submitted_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_profile_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slim_profile_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub header_names: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bound_origins: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cookie_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fixture_values: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub approved_target_keys: Vec<String>,
    #[serde(default)]
    pub upgraded_to_greybox: bool,
    #[serde(default)]
    pub shared_with_program: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved_workspace_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_answer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator_note: Option<String>,
}

fn looks_like_raw_secret_material(val: &str) -> bool {
    let trimmed = val.trim();
    if trimmed.len() >= 40 {
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("bearer ")
            || lower.contains("cookie:")
            || lower.contains("authorization:")
            || lower.contains("set-cookie:")
        {
            return true;
        }
        // Raw JWT structure `eyJ... . eyJ... . ...`
        let parts: Vec<&str> = trimmed.split('.').collect();
        if parts.len() == 3
            && parts[0].starts_with("eyJ")
            && parts[1].len() >= 12
            && parts[2].len() >= 12
        {
            return true;
        }
    }
    false
}

impl OperatorActionSubmission {
    pub fn validate(&self) -> Result<()> {
        if let Some(ref p) = self.vault_profile_name {
            ensure(
                valid_text(p, 64),
                "submission vault_profile_name is invalid",
            )?;
        }
        if let Some(ref sp) = self.slim_profile_name {
            ensure(
                valid_text(sp, 80),
                "submission slim_profile_name is invalid",
            )?;
        }
        if let Some(ref fp) = self.secret_fingerprint {
            ensure(
                valid_text(fp, 64),
                "submission secret_fingerprint is invalid",
            )?;
        }
        ensure(
            self.fixture_values.len() <= 24,
            "submission fixture_values cannot exceed 24 entries",
        )?;
        for (k, v) in &self.fixture_values {
            ensure(valid_text(k, 64), "submission fixture key is invalid")?;
            ensure(
                valid_text(v, 128) && !looks_like_raw_secret_material(v),
                "submission fixture value is invalid or appears to contain raw credential material",
            )?;
        }
        if let Some(ref p) = self.saved_workspace_path {
            ensure(
                valid_text(p, 256) && !p.contains("..") && !p.starts_with('/'),
                "submission saved_workspace_path is invalid",
            )?;
        }
        if let Some(ref ans) = self.context_answer {
            ensure(
                ans.len() <= MAX_OPERATOR_CONTEXT_ANSWER_BYTES
                    && !looks_like_raw_secret_material(ans),
                "submission context_answer exceeds limit or appears to contain raw secret material",
            )?;
        }
        if let Some(ref note) = self.operator_note {
            ensure(
                note.len() <= MAX_OPERATOR_NOTE_BYTES && !looks_like_raw_secret_material(note),
                "submission operator_note exceeds limit or appears to contain raw secret material",
            )?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OperatorActionVerificationAttempt {
    pub verified_at_ms: u64,
    pub passed: bool,
    pub summary: String,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub artifact_hashes: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub produced_primitive_ids: BTreeSet<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OperatorActionItem {
    pub id: String,
    pub dedup_key: String,
    pub kind: OperatorActionKind,
    #[serde(default)]
    pub priority: OperatorActionPriority,
    pub title: String,
    pub why_blocked: String,
    pub expected_unlock_value: String,
    #[serde(default)]
    pub instructions: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub blocked_intent_ids: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub blocked_goal_ids: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub blocked_gap_ids: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub evidence_artifact_hashes: BTreeSet<String>,
    pub verify_spec: OperatorActionVerifySpec,
    #[serde(default)]
    pub status: OperatorActionStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submission: Option<OperatorActionSubmission>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verification_history: Vec<OperatorActionVerificationAttempt>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub granted_primitive_ids: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub unparked_intent_ids: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub close_or_expiry_reason: Option<String>,
    #[serde(default)]
    pub created_by: String,
    #[serde(default)]
    pub created_at_revision: u64,
    #[serde(default)]
    pub updated_at_revision: u64,
}

fn slugify_dedup_token(raw: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_len));
    let mut prev_sep = true;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_sep = false;
        } else if matches!(ch, '-' | '_' | '.') && !prev_sep {
            out.push(if ch == '.' { '_' } else { ch });
            prev_sep = true;
        } else if !prev_sep {
            out.push('-');
            prev_sep = true;
        }
        if out.len() >= max_len {
            break;
        }
    }
    let trimmed = out.trim_matches(|c| matches!(c, '-' | '_')).to_string();
    if trimmed.is_empty() {
        "default".into()
    } else {
        trimmed
    }
}

fn normalize_target_for_dedup(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(norm) = normalize_web_origin_url(trimmed) {
        return norm;
    }
    if let Some(rest) = trimmed
        .strip_prefix("repo:")
        .or_else(|| trimmed.strip_prefix("REPO:"))
    {
        let repo_id = rest
            .split(|c: char| c == '/' || c.is_whitespace())
            .next()
            .unwrap_or("")
            .trim();
        if !repo_id.is_empty() {
            return format!("repo:{}", repo_id.to_ascii_lowercase());
        }
    }
    slugify_dedup_token(trimmed, 64)
}

/// Deterministically normalize an `OperatorActionItem`'s `dedup_key` by `kind` and canonical target
/// so concurrent Workers cannot invent conflicting free-text keys for the exact same blocker.
pub fn canonicalize_operator_action_dedup_key(kind: &OperatorActionKind, hint: &str) -> String {
    let raw = match kind {
        OperatorActionKind::CredentialDelivery {
            role_name,
            target_origin,
            ..
        } => {
            let orig = normalize_target_for_dedup(target_origin);
            let role = slugify_dedup_token(role_name, 48);
            format!("cred:{orig}:{role}")
        }
        OperatorActionKind::DataOrEnvPrep {
            target_origin,
            expected_object_kind,
            ..
        } => {
            let orig = normalize_target_for_dedup(target_origin);
            let obj = slugify_dedup_token(expected_object_kind, 48);
            format!("prep:{orig}:{obj}")
        }
        OperatorActionKind::ExplicitGrant {
            grant_key,
            target_scope_hint,
            ..
        } => {
            let orig = normalize_target_for_dedup(target_scope_hint);
            let gk = slugify_dedup_token(grant_key, 48);
            format!("grant:{orig}:{gk}")
        }
        OperatorActionKind::ScopeExpansion {
            proposed_targets, ..
        } => {
            let mut keys: Vec<String> = proposed_targets
                .iter()
                .map(|t| t.canonical_key().to_ascii_lowercase())
                .collect();
            keys.sort();
            keys.dedup();
            let joined = keys.join(",");
            if joined.len() <= 140 {
                format!("scope:{joined}")
            } else {
                let hash = blake3::hash(joined.as_bytes()).to_hex();
                format!("scope:set-{}", &hash[..16])
            }
        }
        OperatorActionKind::ManualChallenge {
            target_origin,
            challenge_url,
            ..
        } => {
            let orig = normalize_target_for_dedup(target_origin);
            let suffix = if !hint.trim().is_empty() {
                slugify_dedup_token(hint, 40)
            } else if let Some(u) = challenge_url {
                slugify_dedup_token(u, 40)
            } else {
                "challenge".into()
            };
            format!("challenge:{orig}:{suffix}")
        }
        OperatorActionKind::ContextOrFileDelivery {
            target,
            question_or_file_spec,
            target_workspace_path,
        } => {
            let tgt = normalize_target_for_dedup(target);
            let slug_src = if !hint.trim().is_empty() {
                hint
            } else if let Some(p) = target_workspace_path {
                p.as_str()
            } else {
                question_or_file_spec.as_str()
            };
            format!("ctx:{tgt}:{}", slugify_dedup_token(slug_src, 48))
        }
    };
    if raw.len() <= MAX_OPERATOR_ACTION_DEDUP_KEY_BYTES {
        raw
    } else {
        let hash = blake3::hash(raw.as_bytes()).to_hex();
        let prefix_len = MAX_OPERATOR_ACTION_DEDUP_KEY_BYTES.saturating_sub(18);
        let mut end = prefix_len.min(raw.len());
        while end > 0 && !raw.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}:{}", &raw[..end], &hash[..16])
    }
}

/// Deterministic canonical action ID derived from a canonical `dedup_key`.
pub fn canonical_operator_action_id(dedup_key: &str) -> String {
    let h = blake3::hash(dedup_key.as_bytes()).to_hex();
    format!("opact-{}", &h[..12])
}

impl OperatorActionItem {
    pub fn validate(&self) -> Result<()> {
        ensure(valid_id(&self.id), "operator action id is invalid")?;
        ensure(
            valid_text(&self.dedup_key, MAX_OPERATOR_ACTION_DEDUP_KEY_BYTES),
            "operator action dedup_key is invalid",
        )?;
        self.kind.validate()?;
        self.verify_spec.validate()?;
        ensure(
            valid_text(&self.title, 200),
            "operator action title must be 1..=200 bytes",
        )?;
        ensure(
            valid_text(&self.why_blocked, MAX_SUMMARY_BYTES),
            "operator action why_blocked is invalid",
        )?;
        ensure(
            valid_text(&self.expected_unlock_value, MAX_SUMMARY_BYTES),
            "operator action expected_unlock_value is invalid",
        )?;
        ensure(
            !self.instructions.is_empty()
                && self.instructions.len() <= MAX_OPERATOR_ACTION_INSTRUCTIONS,
            "operator action requires 1..=8 instructions",
        )?;
        for step in &self.instructions {
            ensure(
                valid_text(step, MAX_TEXT_BYTES),
                "operator action instruction step is invalid",
            )?;
        }
        for iid in &self.blocked_intent_ids {
            ensure(valid_id(iid), "operator action blocked_intent_id is invalid")?;
        }
        for gid in &self.blocked_goal_ids {
            ensure(valid_id(gid), "operator action blocked_goal_id is invalid")?;
        }
        for gap_id in &self.blocked_gap_ids {
            ensure(valid_id(gap_id), "operator action blocked_gap_id is invalid")?;
        }
        for h in &self.evidence_artifact_hashes {
            ensure(
                valid_hash(h),
                "operator action evidence_artifact_hash is malformed",
            )?;
        }
        if let Some(ref sub) = self.submission {
            sub.validate()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ActorRole, BoundaryPolicy, CaseStore, Event, Gap, GapStatus, Intent, IntentKind,
        IntentStatus, Primitive, SurfaceProfile, TargetSpec,
    };

    #[test]
    fn dedup_key_canonicalization_merges_equivalent_requests() {
        let k1 = OperatorActionKind::CredentialDelivery {
            role_name: "User_B".into(),
            target_origin: "https://portal.example.test:443/login".into(),
            login_url: Some("https://portal.example.test/login".into()),
            required_privilege: "standard user".into(),
            header_hint: Some("Cookie".into()),
            browser_slot_hint: None,
        };
        let k2 = OperatorActionKind::CredentialDelivery {
            role_name: "user_b".into(),
            target_origin: "https://PORTAL.EXAMPLE.TEST/".into(),
            login_url: None,
            required_privilege: "second role".into(),
            header_hint: None,
            browser_slot_hint: None,
        };
        assert_eq!(
            canonicalize_operator_action_dedup_key(&k1, "worker-1-custom-hint"),
            "cred:https://portal.example.test:user_b"
        );
        assert_eq!(
            canonicalize_operator_action_dedup_key(&k1, "a"),
            canonicalize_operator_action_dedup_key(&k2, "b")
        );
    }

    #[test]
    fn operator_action_lifecycle_wakeup_expiry_decline_and_replay() {
        let dir = tempfile::tempdir().unwrap();
        let store = CaseStore::new(dir.path().join("case-opact"));
        store
            .open_case(
                "case-opact",
                "Verify operator action state machine",
                vec![TargetSpec::WebOrigin {
                    origin: "https://portal.example.test".into(),
                    notes: None,
                }],
                BoundaryPolicy::authorized_assessment_default(),
            )
            .unwrap();

        // Park an intent requiring `operator_billable_consent` and another requiring `auth_session`.
        store
            .upsert_intent(
                ActorRole::Strategist,
                "strat-1",
                Intent {
                    id: "int-grant-1".into(),
                    title: "Run billable mint chain".into(),
                    description: "Requires explicit grant".into(),
                    kind: IntentKind::Chain,
                    target: Some("https://portal.example.test/api/mint".into()),
                    status: IntentStatus::Parked,
                    required_capabilities: ["operator_billable_consent".to_string()].into(),
                    surface_profile: SurfaceProfile::WhiteboxCode,
                    ..Intent::default()
                },
            )
            .unwrap();
        store
            .upsert_intent(
                ActorRole::Strategist,
                "strat-1",
                Intent {
                    id: "int-bola-1".into(),
                    title: "Cross-role BOLA diff".into(),
                    description: "Needs second user".into(),
                    kind: IntentKind::DeepStrike,
                    target: Some("https://portal.example.test/api/orders".into()),
                    status: IntentStatus::Parked,
                    required_capabilities: ["auth_session".to_string()].into(),
                    ..Intent::default()
                },
            )
            .unwrap();
        store
            .upsert_gap(
                ActorRole::Strategist,
                "strat-1",
                Gap {
                    id: "gap-user-b".into(),
                    target: "https://portal.example.test".into(),
                    target_invariant_id: None,
                    description: "Need second account".into(),
                    required_capability: "auth_session".into(),
                    status: GapStatus::Open,
                    bridged_by_primitive_ids: BTreeSet::new(),
                    updated_at_revision: 0,
                },
            )
            .unwrap();

        // 1. Upsert ExplicitGrant item (and test dedup merge).
        let grant_kind = OperatorActionKind::ExplicitGrant {
            grant_key: "billable_mint".into(),
            capability_name: "operator_billable_consent".into(),
            target_scope_hint: "https://portal.example.test".into(),
            cost_or_risk_note: "Creates 1 minimal test job and deletes it".into(),
            cleanup_plan: Some("DELETE /api/jobs/{id}".into()),
            max_uses: Some(1),
        };
        let dedup_grant = canonicalize_operator_action_dedup_key(&grant_kind, "");
        let grant_id = canonical_operator_action_id(&dedup_grant);
        let item_grant = OperatorActionItem {
            id: grant_id.clone(),
            dedup_key: dedup_grant.clone(),
            kind: grant_kind.clone(),
            priority: OperatorActionPriority::Critical,
            title: "Approve 1 minimal billable test job".into(),
            why_blocked: "No existing job IDs exist in test account".into(),
            expected_unlock_value: "Unlocks data-plane token mint chain".into(),
            instructions: vec!["Review cleanup plan and click confirm".into()],
            blocked_intent_ids: ["int-grant-1".to_string()].into(),
            blocked_goal_ids: BTreeSet::new(),
            blocked_gap_ids: BTreeSet::new(),
            evidence_artifact_hashes: BTreeSet::new(),
            verify_spec: OperatorActionVerifySpec::GrantImmediate,
            status: OperatorActionStatus::Open,
            submission: None,
            verification_history: vec![],
            granted_primitive_ids: BTreeSet::new(),
            unparked_intent_ids: BTreeSet::new(),
            close_or_expiry_reason: None,
            created_by: "lead-1".into(),
            created_at_revision: 0,
            updated_at_revision: 0,
        };
        let st1 = store
            .upsert_operator_action(ActorRole::Lead, "lead-1", item_grant.clone())
            .unwrap();
        assert_eq!(st1.pending_operator_actions_count(), 1);
        assert_eq!(store.overview().unwrap().pending_operator_actions_count, 1);

        // Second upsert with different id but same dedup_key merges cleanly instead of duplicating!
        let mut dup_grant = item_grant.clone();
        dup_grant.id = "opact-another12345".into();
        let st_merged = store
            .upsert_operator_action(ActorRole::Worker, "worker-2", dup_grant)
            .unwrap();
        assert_eq!(st_merged.operator_actions.len(), 1);

        // Non-operator CANNOT submit ExplicitGrant!
        assert!(
            store
                .submit_operator_action(
                    ActorRole::Lead,
                    "lead-1",
                    &grant_id,
                    OperatorActionSubmission {
                        submitted_at_ms: 1_000,
                        ..Default::default()
                    },
                )
                .is_err()
        );

        // Operator submits ExplicitGrant (with greybox upgrade flag) -> transitions to Submitted & upgrades WhiteboxCode intent.
        let st_sub = store
            .submit_operator_action(
                ActorRole::Operator,
                "operator",
                &grant_id,
                OperatorActionSubmission {
                    submitted_at_ms: 1_000,
                    upgraded_to_greybox: true,
                    operator_note: Some("Approved for 1 test run".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(
            st_sub.operator_actions[&grant_id].status,
            OperatorActionStatus::Submitted
        );
        assert_eq!(
            st_sub.intents["int-grant-1"].surface_profile,
            SurfaceProfile::HttpCore
        );

        // Mint verified primitive + commit OperatorActionVerifyResult -> unparks `int-grant-1`!
        let art = store
            .store_artifact(
                ActorRole::Runtime,
                "opact-verifier",
                "text/plain",
                "grant.txt",
                b"operator grant verified",
            )
            .unwrap();
        store
            .record_primitive(
                ActorRole::Runtime,
                "opact-verifier",
                Primitive {
                    id: "prim-opgrant-test".into(),
                    kind: "operator_billable_consent".into(),
                    target: "https://portal.example.test".into(),
                    summary: "Operator explicit billable grant".into(),
                    conditions: vec![],
                    reusable_tool_id: None,
                    artifact_hashes: [art.hash.clone()].into(),
                    verified: true,
                    invalidated: false,
                    invalidated_reason: None,
                    recorded_at_revision: 0,
                },
            )
            .unwrap();
        store
            .start_operator_action_verify(ActorRole::Runtime, "opact-verifier", &grant_id, 1_001)
            .unwrap();
        let st_ver = store
            .record_operator_action_verify_result(
                ActorRole::Runtime,
                "opact-verifier",
                &grant_id,
                true,
                "Grant verified and applied",
                [art.hash.clone()].into(),
                ["prim-opgrant-test".to_string()].into(),
                1_002,
            )
            .unwrap();
        assert_eq!(
            st_ver.operator_actions[&grant_id].status,
            OperatorActionStatus::Verified
        );
        assert_eq!(st_ver.intents["int-grant-1"].status, IntentStatus::Open);
        assert_eq!(st_ver.pending_operator_actions_count(), 0);

        // 2. PrimitiveInvalidated automatically transitions Verified -> Expired!
        let st_exp = store
            .invalidate_primitive(
                ActorRole::Runtime,
                "runtime",
                "prim-opgrant-test",
                "Single-use grant consumed",
                [art.hash.clone()].into(),
            )
            .unwrap();
        assert_eq!(
            st_exp.operator_actions[&grant_id].status,
            OperatorActionStatus::Expired
        );
        assert_eq!(st_exp.pending_operator_actions_count(), 1);
        assert_eq!(store.overview().unwrap().pending_operator_actions_count, 1);

        // 3. Upsert CredentialDelivery -> Decline -> prunes parked intent & blocks re-submission until Reopen.
        let cred_kind = OperatorActionKind::CredentialDelivery {
            role_name: "user_b".into(),
            target_origin: "https://portal.example.test".into(),
            login_url: Some("https://portal.example.test/login".into()),
            required_privilege: "second standard user".into(),
            header_hint: Some("Cookie".into()),
            browser_slot_hint: None,
        };
        let cred_dedup = canonicalize_operator_action_dedup_key(&cred_kind, "");
        let cred_id = canonical_operator_action_id(&cred_dedup);
        let cred_item = OperatorActionItem {
            id: cred_id.clone(),
            dedup_key: cred_dedup.clone(),
            kind: cred_kind,
            priority: OperatorActionPriority::High,
            title: "Provide second user_b session".into(),
            why_blocked: "MFA blocks self-provisioning".into(),
            expected_unlock_value: "Unlocks cross-role BOLA diff".into(),
            instructions: vec!["Sign in as user_b and paste Cookie".into()],
            blocked_intent_ids: ["int-bola-1".to_string()].into(),
            blocked_goal_ids: BTreeSet::new(),
            blocked_gap_ids: ["gap-user-b".to_string()].into(),
            evidence_artifact_hashes: [art.hash.clone()].into(),
            verify_spec: OperatorActionVerifySpec::VaultRoleActive {
                role_name: "user_b".into(),
                target_origin: "https://portal.example.test".into(),
                check_url: Some("https://portal.example.test/api/me".into()),
                expected_status_in: vec![200],
                must_not_contain: None,
            },
            status: OperatorActionStatus::Open,
            submission: None,
            verification_history: vec![],
            granted_primitive_ids: BTreeSet::new(),
            unparked_intent_ids: BTreeSet::new(),
            close_or_expiry_reason: None,
            created_by: "lead-1".into(),
            created_at_revision: 0,
            updated_at_revision: 0,
        };
        store
            .upsert_operator_action(ActorRole::Lead, "lead-1", cred_item.clone())
            .unwrap();
        let st_dec = store
            .close_operator_action(
                ActorRole::Operator,
                "operator",
                &cred_id,
                OperatorActionStatus::Declined,
                "No second account available",
                2_000,
            )
            .unwrap();
        assert_eq!(
            st_dec.operator_actions[&cred_id].status,
            OperatorActionStatus::Declined
        );
        assert_eq!(st_dec.intents["int-bola-1"].status, IntentStatus::Pruned);
        assert_eq!(st_dec.gaps["gap-user-b"].status, GapStatus::Closed);
        assert!(
            store
                .upsert_operator_action(ActorRole::Worker, "worker-1", cred_item.clone())
                .is_err(),
            "declined dedup_key must reject re-submission"
        );

        // Reopen allows operator to change their mind.
        let st_reopen = store
            .reopen_operator_action(ActorRole::Operator, "operator", &cred_id, "Got second user", 3_000)
            .unwrap();
        assert_eq!(
            st_reopen.operator_actions[&cred_id].status,
            OperatorActionStatus::Open
        );

        // Cold replay matches live state exactly.
        let events = CaseStore::new(dir.path().join("case-opact"))
            .read_events()
            .unwrap();
        let mut replayed = crate::CaseState::default();
        for ev in &events {
            replayed.apply_replay(ev).unwrap();
        }
        assert_eq!(replayed.operator_actions, st_reopen.operator_actions);
        assert_eq!(
            replayed.pending_operator_actions_count(),
            st_reopen.pending_operator_actions_count()
        );
        // Sanity check: BoundaryPolicy default keeps auto_pause_when_operator_blocked == false.
        assert!(!BoundaryPolicy::default().auto_pause_when_operator_blocked);
        // Raw secret guard rejects raw JWTs in OperatorActionSubmission.
        let bad_sub = OperatorActionSubmission {
            submitted_at_ms: 1,
            context_answer: Some(
                "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
                    .into(),
            ),
            ..Default::default()
        };
        assert!(bad_sub.validate().is_err());
        let _ = Event::Unknown; // silence unused import if any
    }
}
