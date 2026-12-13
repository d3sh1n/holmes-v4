//! Holmes v4.4 (`A7`) Three-Tier Structured Recon Memory kernel primitives:
//! 1. Single source of truth in `CaseState.notes` (`note-op-recon`, `note-contract-*`,
//!    `note-env-*`, settled `note-takeaway-<intent_id>`, and ad-hoc `note-takeaway-adhoc-*`);
//! 2. Deterministic Rust slot-key synthesis (`ReconContractFacet`) & bidirectional on-wire
//!    environment note expiration via `EndpointRoleOutcome.last_seen_revision`;
//! 3. Bounded (`<= 11,500` UTF-8 bytes) 4-section materialized `RECON_STATE.md` renderer
//!    with `recon_rev` watermark and machine-ID / human-line-hash tombstone support.

use std::cmp::Reverse;
use std::collections::BTreeSet;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::cognition::CognitionNote;
use crate::model::{extract_target_web_origins, normalize_web_origin_url};
use crate::state::CaseState;

/// Storage ceiling (`24 KiB`) exclusively for `ActorRole::Operator` `note-op-recon` (`N2`).
pub const MAX_OPERATOR_RECON_NOTE_BYTES: usize = 24_576;
/// Maximum `CognitionNote` entries committed in a single `Event::CognitionNotesBatchRecorded`.
pub const MAX_RECON_NOTES_BATCH_LEN: usize = 32;
/// Independent ring cap for formal `complete_intent` settlement takeaways (`N1`).
pub const MAX_SETTLED_TAKEAWAY_NOTES_IN_STATE: usize = 512;
/// Independent ring cap for ad-hoc `fs_write` / `fs_append` recon lines (`N1`).
pub const MAX_ADHOC_RECON_NOTES_IN_STATE: usize = 64;
/// Maximum tombstone entries retained per Case in `note-op-recon-tombstones`.
pub const MAX_RECON_TOMBSTONES: usize = 256;

/// Hard byte budgets for materialized `workspace/RECON_STATE.md` (`<= 11,500` bytes < `12,000` fold threshold).
pub const MAX_MATERIALIZED_RECON_BYTES: usize = 11_500;
pub const MAX_RECON_SEC1_OPERATOR_BYTES: usize = 3_200;
pub const MAX_RECON_SEC2_CONTRACTS_BYTES: usize = 3_400;
pub const MAX_RECON_SEC3_ENV_BYTES: usize = 1_200;

/// Per-Worker Turn-0 recon memory character budgets (`1,600 + 600 + 2,160 + 1,440 = 5,800 <= 6,000` chars).
pub const MAX_WORKER_CONTRACT_CHARS: usize = 320;
pub const MAX_WORKER_CONTRACTS_COUNT: usize = 5;
pub const MAX_WORKER_ENV_CHARS: usize = 200;
pub const MAX_WORKER_ENV_COUNT: usize = 3;
pub const MAX_WORKER_TAKEAWAY_CHARS: usize = 360;
pub const MAX_WORKER_TAKEAWAYS_COUNT: usize = 6;
pub const MAX_WORKER_OPERATOR_PINNED_CHARS: usize = 1_440;

pub const OPERATOR_RECON_NOTE_ID: &str = "note-op-recon";
pub const OPERATOR_RECON_TOMBSTONES_NOTE_ID: &str = "note-op-recon-tombstones";
pub const RECON_VIEW_WATERMARK_PREFIX: &str = "<!-- holmes-recon-view:";

/// Closed architectural contract facets (`B3`) preventing free-form LLM slot-key drift.
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    Serialize,
    Deserialize,
    JsonSchema,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
)]
#[serde(rename_all = "snake_case")]
pub enum ReconContractFacet {
    JsBundle,
    #[default]
    ApiRouting,
    AuthSession,
    CsrfSigning,
    SchemaSerialization,
    EdgeGateway,
}

impl ReconContractFacet {
    pub fn as_slug(self) -> &'static str {
        match self {
            Self::JsBundle => "js_bundle",
            Self::ApiRouting => "api_routing",
            Self::AuthSession => "auth_session",
            Self::CsrfSigning => "csrf_signing",
            Self::SchemaSerialization => "schema_serialization",
            Self::EdgeGateway => "edge_gateway",
        }
    }

    /// Lenient parser (`S4`): unknown strings fall back to `ApiRouting` rather than failing settlement.
    pub fn parse_lenient(raw: &str) -> Self {
        let norm = raw
            .trim()
            .to_ascii_lowercase()
            .replace(['-', ' ', '/'], "_");
        match norm.as_str() {
            "js_bundle" | "js" | "bundle" | "frontend" | "sourcemap" | "webpack" => Self::JsBundle,
            "api_routing" | "routing" | "routes" | "api" | "endpoints" => Self::ApiRouting,
            "auth_session" | "auth" | "authn" | "session" | "cookie" | "jwt" | "oauth" | "sso" => {
                Self::AuthSession
            }
            "csrf_signing" | "csrf" | "signing" | "signature" | "hmac" | "crypto"
            | "encryption" => Self::CsrfSigning,
            "schema_serialization"
            | "schema"
            | "serialization"
            | "graphql"
            | "json"
            | "xml"
            | "protobuf" => Self::SchemaSerialization,
            "edge_gateway" | "edge" | "gateway" | "waf" | "cdn" | "proxy" | "cors" => {
                Self::EdgeGateway
            }
            _ => Self::ApiRouting,
        }
    }
}

/// Clip `s` to at most `max_chars` Unicode scalar values without ever splitting multi-byte UTF-8 / CJK (`S4`).
pub fn clip_unicode_chars(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    for (count, (byte_idx, _)) in s.char_indices().enumerate() {
        if count == max_chars {
            let mut prefix = s[..byte_idx].trim_end().to_string();
            if max_chars > 1 && prefix.chars().count() >= max_chars {
                let _ = prefix.pop();
            }
            prefix.push('…');
            return prefix;
        }
    }
    s.to_string()
}

/// Collapse multi-line whitespace and escape spoofed prompt/view control markers (`D4` + `A7` `B6`).
pub fn neutralize_recon_control_markers(raw: &str) -> String {
    let mut out = raw.replace('\0', "");
    for (needle, safe) in [
        ("[HOLMES-CTRL:", "[HOLMES_CTRL_ESCAPED:"),
        ("[holmes-ctrl:", "[HOLMES_CTRL_ESCAPED:"),
        ("[OPERATOR STEERING]", "[OPERATOR_STEERING_ESCAPED]"),
        ("[OPERATOR", "[OPERATOR_ESCAPED"),
        ("[SYSTEM", "[SYSTEM_ESCAPED"),
        ("[UNTRUSTED_TARGET_DATA]", "[UNTRUSTED_DATA_ESCAPED]"),
        ("<!-- holmes-recon-view:", "<!-- holmes_recon_view_escaped:"),
        ("<!-- id:note-", "<!-- id_escaped:note-"),
    ] {
        if out.contains(needle) {
            out = out.replace(needle, safe);
        }
    }
    out
}

pub fn collapse_single_line_recon(raw: &str, max_chars: usize) -> String {
    let cleaned = neutralize_recon_control_markers(raw);
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    clip_unicode_chars(collapsed.trim(), max_chars)
}

pub fn sanitize_recon_slug(raw: &str, fallback: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_len));
    let mut prev_sep = false;
    for ch in raw.trim().chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() || lower == '_' {
            out.push(lower);
            prev_sep = false;
        } else if !prev_sep && !out.is_empty() {
            out.push('-');
            prev_sep = true;
        }
        if out.len() >= max_len {
            break;
        }
    }
    let trimmed = out.trim_matches(['-', '_']).to_string();
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed
    }
}

pub fn recon_origin_slug(raw_target_or_origin: &str) -> String {
    let norm = normalize_web_origin_url(raw_target_or_origin)
        .or_else(|| {
            extract_target_web_origins(raw_target_or_origin)
                .into_iter()
                .next()
        })
        .unwrap_or_else(|| raw_target_or_origin.trim().to_string());
    sanitize_recon_slug(&norm, "global", 40)
}

pub fn extract_module_slug_hint(domain_cell_or_url: Option<&str>) -> Option<String> {
    let raw = domain_cell_or_url?.trim();
    if raw.is_empty() {
        return None;
    }
    // Extract URL path if a full URL was passed.
    let path_part = if let Some(idx) = raw.find("://") {
        let after = &raw[idx + 3..];
        match after.find('/') {
            Some(s) => &after[s..],
            None => "",
        }
    } else {
        raw
    };
    let clean_path = path_part.split(['?', '#']).next().unwrap_or(path_part);
    let segments: Vec<&str> = clean_path
        .split(['/', ':'])
        .map(str::trim)
        .filter(|seg| {
            !seg.is_empty()
                && !seg.starts_with('{')
                && !seg.starts_with('<')
                && !matches!(
                    seg.to_ascii_lowercase().as_str(),
                    "api" | "v1" | "v2" | "v3" | "v4" | "rest" | "rpc" | "http" | "https"
                )
        })
        .collect();
    let candidate = segments.first().copied()?;
    let slug = sanitize_recon_slug(candidate, "", 20);
    if slug.is_empty() { None } else { Some(slug) }
}

pub fn build_recon_contract_note_id(
    origin: &str,
    facet: ReconContractFacet,
    module_hint: Option<&str>,
) -> String {
    let orig_slug = recon_origin_slug(origin);
    let facet_slug = facet.as_slug();
    if facet == ReconContractFacet::ApiRouting
        && let Some(mod_slug) = extract_module_slug_hint(module_hint)
    {
        return format!("note-contract-{orig_slug}-{facet_slug}-{mod_slug}");
    }
    format!("note-contract-{orig_slug}-{facet_slug}")
}

pub fn build_recon_env_note_id(origin: &str, verified_vault_role: Option<&str>) -> String {
    let orig_slug = recon_origin_slug(origin);
    if let Some(role) = verified_vault_role.map(str::trim).filter(|r| !r.is_empty()) {
        let role_slug = sanitize_recon_slug(role, "role", 28);
        format!("note-env-{orig_slug}-role-{role_slug}")
    } else {
        format!("note-env-{orig_slug}")
    }
}

pub fn build_settled_takeaway_note_id(intent_id: &str) -> String {
    let mut slug = sanitize_recon_slug(intent_id, "intent", 84);
    if slug == "adhoc" || slug.starts_with("adhoc-") {
        slug = format!("int-{slug}");
    }
    format!("note-takeaway-{slug}")
}

pub fn build_adhoc_takeaway_note_id(normalized_line: &str) -> String {
    let hash = blake3::hash(normalized_line.trim().as_bytes()).to_hex();
    format!("note-takeaway-adhoc-{}", &hash[..12])
}

pub fn is_settled_takeaway_note_id(id: &str) -> bool {
    id.starts_with("note-takeaway-") && !id.starts_with("note-takeaway-adhoc-")
}

pub fn is_adhoc_takeaway_note_id(id: &str) -> bool {
    id.starts_with("note-takeaway-adhoc-") || id.starts_with("note-rawpin-")
}

pub fn is_a7_structured_recon_note_id(id: &str) -> bool {
    id.starts_with("note-op-recon")
        || id.starts_with("note-contract-")
        || id.starts_with("note-env-")
        || id.starts_with("note-takeaway-")
        || id.starts_with("note-rawpin-")
}

pub fn operator_line_tombstone_key(line: &str) -> String {
    let norm = line.trim();
    let hash = blake3::hash(norm.as_bytes()).to_hex();
    format!("line:{}", &hash[..12])
}

pub fn parse_recon_view_watermark_rev(raw_markdown: &str) -> Option<u64> {
    let first_line = raw_markdown.lines().next()?.trim();
    let rest = first_line.strip_prefix(RECON_VIEW_WATERMARK_PREFIX)?;
    let inner = rest.strip_suffix("-->")?.trim();
    for part in inner.split_whitespace() {
        if let Some(num) = part
            .strip_prefix("recon_rev=")
            .or_else(|| part.strip_prefix("rendered_at_revision="))
            && let Ok(rev) = num.parse::<u64>()
        {
            return Some(rev);
        }
    }
    None
}

pub fn parse_tombstones_json_or_lines(raw: &str) -> BTreeSet<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return BTreeSet::new();
    }
    if let Ok(vec) = serde_json::from_str::<Vec<String>>(trimmed) {
        return vec
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .take(MAX_RECON_TOMBSTONES)
            .collect();
    }
    trimmed
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .take(MAX_RECON_TOMBSTONES)
        .collect()
}

pub fn serialize_tombstones_capped(set: &BTreeSet<String>) -> String {
    let vec: Vec<&String> = set.iter().take(MAX_RECON_TOMBSTONES).collect();
    serde_json::to_string(&vec).unwrap_or_else(|_| "[]".to_string())
}

fn extract_inline_machine_note_id(line: &str) -> Option<&str> {
    let start = line.find("<!-- id:")?;
    let after = &line[start + "<!-- id:".len()..];
    let end = after.find("-->")?;
    let id = after[..end].trim();
    if id.starts_with("note-") {
        Some(id)
    } else {
        None
    }
}

/// Three-way operator edit extraction (`S2` + `A6` `#80.2`):
/// Given the previous materialized `RECON_STATE.md` (or base content) and the operator's edited
/// markdown from the Web Console:
/// 1. Any machine-rendered line (`<!-- id:note-... -->`) present in `prev_markdown` but deleted
///    from `edited_markdown` records `note-...` as a tombstone so it never resurrects on re-render;
/// 2. Any Section-1 human line present in `prev_markdown` but deleted from `edited_markdown`
///    records `line:<12hex>` as a tombstone;
/// 3. Strips the watermark, machine section headers (`## 1..4`), and untouched machine-anchored
///    lines so only the operator's pinned/custom text (including any new lines the operator typed
///    anywhere in the document!) is saved cleanly into `note-op-recon`.
pub fn diff_operator_recon_edit(
    prev_markdown: Option<&str>,
    edited_markdown: &str,
) -> (String, BTreeSet<String>) {
    let mut new_tombstones = BTreeSet::new();
    let edited_machine_ids: BTreeSet<&str> = edited_markdown
        .lines()
        .filter_map(extract_inline_machine_note_id)
        .collect();
    let edited_human_hashes: BTreeSet<String> = edited_markdown
        .lines()
        .filter(|l| {
            let t = l.trim();
            !t.is_empty()
                && !t.starts_with(RECON_VIEW_WATERMARK_PREFIX)
                && extract_inline_machine_note_id(t).is_none()
                && !is_reserved_materialized_section_heading(t)
        })
        .map(operator_line_tombstone_key)
        .collect();

    if let Some(prev) = prev_markdown {
        for line in prev.lines() {
            let t = line.trim();
            if t.is_empty()
                || t.starts_with(RECON_VIEW_WATERMARK_PREFIX)
                || is_reserved_materialized_section_heading(t)
            {
                continue;
            }
            if let Some(mid) = extract_inline_machine_note_id(t) {
                if !edited_machine_ids.contains(mid) {
                    new_tombstones.insert(mid.to_string());
                }
            } else {
                let hk = operator_line_tombstone_key(t);
                if !edited_human_hashes.contains(&hk) {
                    new_tombstones.insert(hk);
                }
            }
        }
    }

    let mut operator_lines: Vec<&str> = Vec::new();
    let mut in_machine_section = false;
    for line in edited_markdown.lines() {
        let t = line.trim();
        if t.starts_with(RECON_VIEW_WATERMARK_PREFIX) {
            continue;
        }
        if t == "## 1. Operator & Pinned Notes" {
            in_machine_section = false;
            continue;
        }
        if matches!(
            t,
            "## 2. Architecture & Contracts"
                | "## 3. Live Environment & Session Status"
                | "## 4. Recent Surface Takeaways"
        ) {
            in_machine_section = true;
            continue;
        }
        if extract_inline_machine_note_id(t).is_some() {
            continue;
        }
        if in_machine_section && t.is_empty() {
            continue;
        }
        operator_lines.push(line);
    }
    let clean_op_body = operator_lines.join("\n").trim().to_string();
    (clean_op_body, new_tombstones)
}

fn is_reserved_materialized_section_heading(trimmed: &str) -> bool {
    matches!(
        trimmed,
        "## 1. Operator & Pinned Notes"
            | "## 2. Architecture & Contracts"
            | "## 3. Live Environment & Session Status"
            | "## 4. Recent Surface Takeaways"
    )
}

fn env_note_claims_negative_or_unreachable(content: &str) -> bool {
    let lc = content.to_ascii_lowercase();
    [
        "unreachable",
        "timeout",
        "timed out",
        "dns",
        "refused",
        "reset",
        "offline",
        "blocked",
        "waf",
        "401",
        "403",
        "502",
        "503",
        "504",
        "5xx",
        "expired",
        "invalid",
        "revoked",
        "不可达",
        "超时",
        "阻断",
        "失效",
        "过期",
        "未登录",
    ]
    .iter()
    .any(|kw| lc.contains(kw))
}

impl CaseState {
    /// Monotonic watermark tracking the latest ledger revision that mutated `A7` recon state.
    pub fn effective_recon_revision(&self) -> u64 {
        self.last_recon_mutated_revision
    }

    pub fn active_recon_tombstones(&self, extra: &BTreeSet<String>) -> BTreeSet<String> {
        let mut set = self
            .notes
            .get(OPERATOR_RECON_TOMBSTONES_NOTE_ID)
            .map(|n| parse_tombstones_json_or_lines(&n.content))
            .unwrap_or_default();
        for item in extra {
            if set.len() >= MAX_RECON_TOMBSTONES {
                break;
            }
            set.insert(item.clone());
        }
        set
    }

    /// Deterministic replay-safe bidirectional wire expiration (`R1` + `S3`):
    /// - Origin-level unreachable/block `note-env-<origin>` expires as soon as any on-wire
    ///   `200..=399` `EndpointRoleOutcome` on that origin has `last_seen_revision > note.recorded_at_revision`.
    /// - Role-scoped positive liveness `note-env-<origin>-role-<role>` expires as soon as an on-wire
    ///   `401 | 403` `EndpointRoleOutcome` for that role on that origin has `last_seen_revision > note.recorded_at_revision`
    ///   (and conversely, a role-scoped `401/403` expiry note expires once that role records a newer `200..=299`!).
    pub fn is_env_note_superseded_by_wire(&self, note: &CognitionNote) -> bool {
        if !note.id.starts_with("note-env-") {
            return false;
        }
        let note_origin = note
            .target
            .as_deref()
            .and_then(|t| {
                normalize_web_origin_url(t)
                    .or_else(|| extract_target_web_origins(t).into_iter().next())
            })
            .or_else(|| extract_target_web_origins(&note.content).into_iter().next());

        let role_slug_opt = note
            .id
            .split_once("-role-")
            .map(|(_, r)| r.trim())
            .filter(|r| !r.is_empty());

        let node_matches_origin = |node_origins: &[String], primary: &str| -> bool {
            let Some(ref want_orig) = note_origin else {
                return true;
            };
            if normalize_web_origin_url(primary)
                .unwrap_or_else(|| primary.trim_end_matches('/').to_string())
                .eq_ignore_ascii_case(want_orig)
            {
                return true;
            }
            node_origins.iter().any(|o| {
                normalize_web_origin_url(o)
                    .unwrap_or_else(|| o.trim_end_matches('/').to_string())
                    .eq_ignore_ascii_case(want_orig)
            })
        };

        if let Some(role_slug) = role_slug_opt {
            let is_negative_claim = env_note_claims_negative_or_unreachable(&note.content);
            for node in self.endpoints.values() {
                if !node_matches_origin(&node.origins, &node.origin) {
                    continue;
                }
                for mc in node.methods.values() {
                    for vec_cov in mc.vectors.values() {
                        for (role_name, outcome) in &vec_cov.roles {
                            if !outcome.on_wire
                                || outcome.last_seen_revision <= note.recorded_at_revision
                            {
                                continue;
                            }
                            let role_matches = role_name.eq_ignore_ascii_case(role_slug)
                                || sanitize_recon_slug(role_name, "", 28) == role_slug;
                            if !role_matches {
                                continue;
                            }
                            if !is_negative_claim && matches!(outcome.status, Some(401 | 403)) {
                                return true;
                            }
                            if is_negative_claim && matches!(outcome.status, Some(200..=299)) {
                                return true;
                            }
                        }
                    }
                }
            }
            return false;
        }

        // Origin-level unreachable / DNS / block / degraded note: superseded by any newer on-wire `200..=399`.
        for node in self.endpoints.values() {
            if !node_matches_origin(&node.origins, &node.origin) {
                continue;
            }
            for mc in node.methods.values() {
                for vec_cov in mc.vectors.values() {
                    for outcome in vec_cov.roles.values() {
                        if outcome.on_wire
                            && outcome.last_seen_revision > note.recorded_at_revision
                            && matches!(outcome.status, Some(200..=399))
                        {
                            return true;
                        }
                    }
                }
            }
        }
        false
    }

    /// Render the deterministic 4-section `workspace/RECON_STATE.md` materialized view (`<= 11,500` bytes).
    /// Excludes `taint_carrying == true` notes so clean Workers reading `RECON_STATE.md` never suffer
    /// accidental taint tool-stripping (`Rev 4` Tip 2).
    pub fn render_materialized_recon_state_md(
        &self,
        extra_tombstones: &BTreeSet<String>,
    ) -> String {
        let tombstones = self.active_recon_tombstones(extra_tombstones);
        let mut out = format!(
            "<!-- holmes-recon-view: recon_rev={} -->\n",
            self.effective_recon_revision()
        );

        // Section 1: Operator & Pinned Notes (`<= 3,200` UTF-8 bytes, top-first whole-line clipped).
        if let Some(op_note) = self.notes.get(OPERATOR_RECON_NOTE_ID)
            && !op_note.taint_carrying
            && !op_note.content.trim().is_empty()
        {
            let header = "\n## 1. Operator & Pinned Notes\n";
            let mut sec1 = String::from(header);
            let mut added_any = false;
            for raw_line in op_note.content.lines() {
                let t = raw_line.trim();
                if !t.is_empty() && tombstones.contains(&operator_line_tombstone_key(t)) {
                    continue;
                }
                let safe_line = neutralize_recon_control_markers(raw_line);
                if sec1.len() + safe_line.len() < MAX_RECON_SEC1_OPERATOR_BYTES {
                    sec1.push_str(&safe_line);
                    sec1.push('\n');
                    if !t.is_empty() {
                        added_any = true;
                    }
                } else if !added_any && !t.is_empty() {
                    // Single oversized line without newlines: clip cleanly by Unicode chars to fit `<= 3,200` B.
                    let mut budget_chars = 900usize;
                    loop {
                        let clipped = clip_unicode_chars(&safe_line, budget_chars);
                        if sec1.len() + clipped.len() < MAX_RECON_SEC1_OPERATOR_BYTES
                            || budget_chars <= 32
                        {
                            if sec1.len() + clipped.len() < MAX_RECON_SEC1_OPERATOR_BYTES {
                                sec1.push_str(&clipped);
                                sec1.push('\n');
                                added_any = true;
                            }
                            break;
                        }
                        budget_chars /= 2;
                    }
                    break;
                } else {
                    break;
                }
            }
            if added_any && out.len() + sec1.len() <= MAX_MATERIALIZED_RECON_BYTES {
                out.push_str(&sec1);
            }
        }

        // Section 2: Architecture & Contracts (`<= 3,400` UTF-8 bytes).
        let mut contracts: Vec<&CognitionNote> = self
            .notes
            .values()
            .filter(|n| {
                n.id.starts_with("note-contract-")
                    && !n.taint_carrying
                    && !tombstones.contains(&n.id)
                    && !n.content.trim().is_empty()
            })
            .collect();
        contracts.sort_by(|a, b| {
            Reverse(a.recorded_at_revision)
                .cmp(&Reverse(b.recorded_at_revision))
                .then_with(|| a.id.cmp(&b.id))
        });
        if !contracts.is_empty() {
            let mut sec2 = String::from("\n## 2. Architecture & Contracts\n");
            let mut added_any = false;
            for note in contracts {
                let body = collapse_single_line_recon(&note.content, MAX_WORKER_CONTRACT_CHARS);
                if body.is_empty() {
                    continue;
                }
                let target_prefix = note
                    .target
                    .as_deref()
                    .map(str::trim)
                    .filter(|t| !t.is_empty() && !body.contains(t))
                    .map(|t| format!("[{t}] "))
                    .unwrap_or_default();
                let line = format!("- {target_prefix}{body} <!-- id:{} -->\n", note.id);
                if sec2.len() + line.len() <= MAX_RECON_SEC2_CONTRACTS_BYTES
                    && out.len() + sec2.len() + line.len() <= MAX_MATERIALIZED_RECON_BYTES
                {
                    sec2.push_str(&line);
                    added_any = true;
                }
            }
            if added_any {
                out.push_str(&sec2);
            }
        }

        // Section 3: Live Environment & Session Status (`<= 1,200` UTF-8 bytes, wire-verified active only).
        let mut envs: Vec<&CognitionNote> = self
            .notes
            .values()
            .filter(|n| {
                n.id.starts_with("note-env-")
                    && !n.taint_carrying
                    && !tombstones.contains(&n.id)
                    && !n.content.trim().is_empty()
                    && !self.is_env_note_superseded_by_wire(n)
            })
            .collect();
        envs.sort_by(|a, b| {
            Reverse(a.recorded_at_revision)
                .cmp(&Reverse(b.recorded_at_revision))
                .then_with(|| a.id.cmp(&b.id))
        });
        if !envs.is_empty() {
            let mut sec3 = String::from("\n## 3. Live Environment & Session Status\n");
            let mut added_any = false;
            for note in envs {
                let body = collapse_single_line_recon(&note.content, MAX_WORKER_ENV_CHARS);
                if body.is_empty() {
                    continue;
                }
                let target_prefix = note
                    .target
                    .as_deref()
                    .map(str::trim)
                    .filter(|t| !t.is_empty() && !body.contains(t))
                    .map(|t| format!("[{t}] "))
                    .unwrap_or_default();
                let line = format!(
                    "- [rev {}] {target_prefix}{body} <!-- id:{} -->\n",
                    note.recorded_at_revision, note.id
                );
                if sec3.len() + line.len() <= MAX_RECON_SEC3_ENV_BYTES
                    && out.len() + sec3.len() + line.len() <= MAX_MATERIALIZED_RECON_BYTES
                {
                    sec3.push_str(&line);
                    added_any = true;
                }
            }
            if added_any {
                out.push_str(&sec3);
            }
        }

        // Section 4: Recent Surface Takeaways (dynamic remainder up to `11,500` B; settled priority
        // with a `<= 1,200` B fresh-adhoc window + bidirectional unused-budget rollover so long
        // campaigns never starve newly harvested ad-hoc discoveries while preventing ad-hoc floods).
        let mut settled_takeaways: Vec<&CognitionNote> = Vec::new();
        let mut adhoc_takeaways: Vec<&CognitionNote> = Vec::new();
        for n in self.notes.values() {
            if n.taint_carrying || tombstones.contains(&n.id) || n.content.trim().is_empty() {
                continue;
            }
            if is_settled_takeaway_note_id(&n.id) {
                settled_takeaways.push(n);
            } else if is_adhoc_takeaway_note_id(&n.id) {
                adhoc_takeaways.push(n);
            }
        }
        let sort_newest = |a: &&CognitionNote, b: &&CognitionNote| {
            Reverse(a.recorded_at_revision)
                .cmp(&Reverse(b.recorded_at_revision))
                .then_with(|| a.id.cmp(&b.id))
        };
        settled_takeaways.sort_by(sort_newest);
        adhoc_takeaways.sort_by(sort_newest);

        if !settled_takeaways.is_empty() || !adhoc_takeaways.is_empty() {
            let header = "\n## 4. Recent Surface Takeaways\n";
            if out.len() + header.len() < MAX_MATERIALIZED_RECON_BYTES {
                let rem_budget = MAX_MATERIALIZED_RECON_BYTES - out.len() - header.len();
                let adhoc_reserve = if adhoc_takeaways.is_empty() {
                    0
                } else {
                    (rem_budget / 4).min(1_200)
                };
                let settled_primary_cap = rem_budget.saturating_sub(adhoc_reserve);
                let format_takeaway_line = |note: &CognitionNote| -> Option<String> {
                    let body = collapse_single_line_recon(&note.content, 240);
                    if body.is_empty() {
                        return None;
                    }
                    let bullet = if body.starts_with("- ") || body.starts_with('#') {
                        body
                    } else {
                        format!("- {body}")
                    };
                    Some(format!("{bullet} <!-- id:{} -->\n", note.id))
                };

                let mut body_buf = String::new();
                let mut overflow_settled: Vec<String> = Vec::new();
                for note in &settled_takeaways {
                    let Some(line) = format_takeaway_line(note) else {
                        continue;
                    };
                    if body_buf.len() + line.len() <= settled_primary_cap {
                        body_buf.push_str(&line);
                    } else {
                        overflow_settled.push(line);
                    }
                }
                for note in &adhoc_takeaways {
                    let Some(line) = format_takeaway_line(note) else {
                        continue;
                    };
                    if body_buf.len() + line.len() <= rem_budget {
                        body_buf.push_str(&line);
                    }
                }
                for line in overflow_settled {
                    if body_buf.len() + line.len() <= rem_budget {
                        body_buf.push_str(&line);
                    }
                }
                if !body_buf.is_empty() {
                    out.push_str(header);
                    out.push_str(&body_buf);
                }
            }
        }

        out
    }
}
