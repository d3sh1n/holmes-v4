//! `WP9` `B4`: Lightweight Grey-Box Candidate Route & Contract Scanner (`14.3`).
//!
//! Security & Determinism Invariants:
//! 1. **Multi-Origin Safety (`14.3`)**: Maps a `TargetSpec::RepoPath` to a `WebOrigin` ONLY when
//!    `bound_web_origin` is explicitly set (and passes Scope + Focus checks) OR when the Case has
//!    **exactly 1** in-scope, in-focus `WebOrigin` target. Otherwise (`0` or `>= 2` `WebOrigin`s
//!    without valid `bound_web_origin`), emits ZERO `EndpointObservation`s and records only a
//!    single atom-sanitized `repo:<id>` summary `CognitionNote` without guessing any `WebOrigin`.
//! 2. **Per-Component Symlink & Traversal Defense**: Inspects `fs::symlink_metadata` on the repo
//!    root, every intermediate directory, and every leaf file (`ft.is_symlink() -> skip`), opens
//!    leaf files with `O_NOFOLLOW` on Unix (`<= 256 KiB`), and verifies canonical prefix containment.
//! 3. **First-Hit Budget**: Stops cleanly as soon as `files_scanned >= 2_000`,
//!    `bytes_read >= 24 MiB`, or `elapsed >= 500 ms` (`2,000 ms` hard safety fuse).
//! 4. **Strict Atom-Only Anti-Poisoning**: Strips comments before route matching and validates
//!    every emitted `method`, `path_template` (`^/[A-Za-z0-9._~:/{}\[\]-]{1,160}$`), `operation`,
//!    `param_keys` (`<= 12` atoms), `GreyboxAuthHint`, and `source_loc`
//!    (`^[A-Za-z0-9_./-]{1,120}:\d+$`) against closed character whitelists — zero source comments,
//!    string literals, or free text ever enter `EndpointObservation` or `note-contract-greybox-*`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use holmes_kernel::{
    ActorRole, CaseState, CognitionNote, EndpointObservation, EndpointSignal, Event, NoteKind,
    TargetSpec, endpoint_path_template, normalize_web_origin_url,
};
use regex::Regex;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::broker::RuntimeBroker;
use crate::sandbox::open_nofollow_read;
use crate::{Result, now_ms};

pub const GREYBOX_DEFAULT_MAX_FILES: usize = 2_000;
pub const GREYBOX_DEFAULT_MAX_BYTES: u64 = 24 * 1024 * 1024;
pub const GREYBOX_DEFAULT_MAX_ELAPSED: Duration = Duration::from_millis(500);
pub const GREYBOX_HARD_FUSE_ELAPSED: Duration = Duration::from_millis(2_000);
pub const GREYBOX_MAX_SINGLE_FILE_BYTES: u64 = 256 * 1024;
pub const GREYBOX_MAX_OPS_PER_ENDPOINT: usize = 32;
pub const GREYBOX_MAX_PARAM_KEYS: usize = 12;

const SKIPPED_DIR_NAMES: [&str; 7] = [
    ".git",
    "node_modules",
    "target",
    "vendor",
    "dist",
    "build",
    ".next",
];

#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum GreyboxAuthHint {
    ExplicitPublic,
    GuardAnnotated,
    #[default]
    Unannotated,
}

impl GreyboxAuthHint {
    pub fn as_atom(self) -> &'static str {
        match self {
            Self::ExplicitPublic => "explicit_public",
            Self::GuardAnnotated => "guard_annotated",
            Self::Unannotated => "unannotated",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GreyboxCandidateRoute {
    pub repo_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_origin: Option<String>,
    pub framework: String,
    pub method: String,
    pub path_template: String,
    pub operation: String,
    #[serde(default)]
    pub param_keys: Vec<String>,
    pub auth_hint: GreyboxAuthHint,
    pub source_loc: String,
}

#[derive(Clone, Copy, Debug)]
pub struct GreyboxRepoScanBudget {
    pub max_files: usize,
    pub max_bytes: u64,
    pub max_elapsed: Duration,
    pub hard_fuse: Duration,
}

impl Default for GreyboxRepoScanBudget {
    fn default() -> Self {
        Self {
            max_files: GREYBOX_DEFAULT_MAX_FILES,
            max_bytes: GREYBOX_DEFAULT_MAX_BYTES,
            max_elapsed: GREYBOX_DEFAULT_MAX_ELAPSED,
            hard_fuse: GREYBOX_HARD_FUSE_ELAPSED,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GreyboxRepoScanReport {
    pub repos_scanned: usize,
    pub files_scanned: usize,
    pub bytes_read: u64,
    pub elapsed_ms: u64,
    pub budget_exhausted: bool,
    pub symlinks_skipped: usize,
    pub candidates: Vec<GreyboxCandidateRoute>,
    pub observations_recorded: usize,
    pub notes_recorded: usize,
}

// ---------------------------------------------------------------------------
// Closed-Whitelist Atom Sanitizers & Validators (`14.3`)
// ---------------------------------------------------------------------------

fn path_template_whitelist_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^/[A-Za-z0-9._~:/{}\[\]-]{1,160}$").expect("valid path_template whitelist")
    })
}

fn source_loc_whitelist_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^[A-Za-z0-9_./-]{1,120}:\d+$").expect("valid source_loc whitelist")
    })
}

/// Closed-whitelist operation/identifier atom matching `holmes_kernel::model::hypergraph::sanitize_operation_atom`.
pub(crate) fn sanitize_greybox_operation_atom(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut out = String::with_capacity(trimmed.len().min(64));
    for ch in trimmed.chars() {
        if out.len() >= 64 {
            break;
        }
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.' | ':' | '/') {
            out.push(ch);
        } else {
            return None;
        }
    }
    let clean = out.trim_matches(['/', ':', '.']);
    if clean.is_empty() || clean.len() > 64 {
        None
    } else {
        Some(clean.to_string())
    }
}

fn sanitize_param_key_atom(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 48 {
        return None;
    }
    if trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        Some(trimmed.to_string())
    } else {
        None
    }
}

fn sanitize_repo_id_atom(raw: &str) -> String {
    let mut out: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') {
                c
            } else {
                '_'
            }
        })
        .take(48)
        .collect();
    if out.is_empty() {
        out.push_str("repo");
    }
    out
}

fn normalize_closed_http_method(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "GET" => Some("GET"),
        "POST" => Some("POST"),
        "PUT" => Some("PUT"),
        "PATCH" => Some("PATCH"),
        "DELETE" => Some("DELETE"),
        "OPTIONS" => Some("OPTIONS"),
        "HEAD" => Some("HEAD"),
        _ => None,
    }
}

fn build_validated_source_loc(rel_path: &Path, line_1based: usize) -> Option<String> {
    let raw_rel = rel_path.to_string_lossy();
    let mut clean_rel = String::with_capacity(raw_rel.len().min(120));
    for ch in raw_rel.chars() {
        if clean_rel.len() >= 120 {
            break;
        }
        let mapped = if ch == '\\' {
            '/'
        } else if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '/' | '-') {
            ch
        } else {
            '_'
        };
        clean_rel.push(mapped);
    }
    let clean_rel = clean_rel.trim_start_matches('/');
    if clean_rel.is_empty() || clean_rel.contains("..") {
        return None;
    }
    let candidate = format!("{clean_rel}:{}", line_1based.max(1));
    source_loc_whitelist_re()
        .is_match(&candidate)
        .then_some(candidate)
}

/// Join prefix + sub-path, convert `:id` / `*path` / `<int:id>` / `[id]` / `[...slug]` to `{id}`,
/// extract dynamic parameter atoms, and enforce `^/[A-Za-z0-9._~:/{}\[\]-]{1,160}$`.
fn normalize_and_validate_route_path(
    prefix: &str,
    sub: &str,
    extra_params: &mut BTreeSet<String>,
) -> Option<String> {
    let joined = match (prefix.trim(), sub.trim()) {
        ("", "") => "/".to_string(),
        (p, "") => format!("/{}", p.trim_matches('/')),
        ("", s) => format!("/{}", s.trim_start_matches('/')),
        (p, s) => {
            let p_clean = p.trim_matches('/');
            let s_clean = s.trim_start_matches('/');
            if p_clean.is_empty() {
                format!("/{s_clean}")
            } else if s_clean.is_empty() {
                format!("/{p_clean}")
            } else {
                format!("/{p_clean}/{s_clean}")
            }
        }
    };
    let no_query = joined
        .split_once('?')
        .map(|(p, _)| p)
        .unwrap_or(&joined)
        .split_once('#')
        .map(|(p, _)| p)
        .unwrap_or(&joined);

    let mut norm_segs: Vec<String> = Vec::new();
    for seg in no_query.split('/') {
        let s = seg.trim();
        if s.is_empty() {
            continue;
        }
        if s == "." || s == ".." {
            return None;
        }
        // Express / Gin / Echo `:param` or `*param` (also `:id(\\d+)` regex suffix stripped)
        if let Some(rest) = s.strip_prefix(':').or_else(|| s.strip_prefix('*')) {
            let param_head = rest.split('(').next().unwrap_or(rest);
            let atom = sanitize_param_key_atom(param_head)?;
            if extra_params.len() < GREYBOX_MAX_PARAM_KEYS {
                extra_params.insert(atom.clone());
            }
            norm_segs.push(format!("{{{atom}}}"));
            continue;
        }
        // Flask `<int:user_id>` or `<user_id>`
        if let Some(inner) = s.strip_prefix('<').and_then(|r| r.strip_suffix('>')) {
            let param_name = inner.rsplit(':').next().unwrap_or(inner);
            let atom = sanitize_param_key_atom(param_name)?;
            if extra_params.len() < GREYBOX_MAX_PARAM_KEYS {
                extra_params.insert(atom.clone());
            }
            norm_segs.push(format!("{{{atom}}}"));
            continue;
        }
        // Next.js / Spring / FastAPI `{param}` or `{param:.+}` or `[param]` / `[[...param]]`
        if let Some(inner) = s.strip_prefix('{').and_then(|r| r.strip_suffix('}')) {
            let param_name = inner
                .split([':', '='])
                .next()
                .unwrap_or(inner)
                .trim_start_matches('*');
            let atom = sanitize_param_key_atom(param_name)?;
            if extra_params.len() < GREYBOX_MAX_PARAM_KEYS {
                extra_params.insert(atom.clone());
            }
            norm_segs.push(format!("{{{atom}}}"));
            continue;
        }
        if let Some(inner) = s.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
            let clean_inner = inner.trim_matches(['[', ']']).trim_start_matches("...");
            let atom = sanitize_param_key_atom(clean_inner)?;
            if extra_params.len() < GREYBOX_MAX_PARAM_KEYS {
                extra_params.insert(atom.clone());
            }
            norm_segs.push(format!("{{{atom}}}"));
            continue;
        }
        norm_segs.push(s.to_string());
    }

    let candidate = if norm_segs.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", norm_segs.join("/"))
    };
    if candidate.len() > 160 || !path_template_whitelist_re().is_match(&candidate) {
        return None;
    }
    Some(candidate)
}

/// Strip `//`, `#` (for Python), and `/* ... */` comments while preserving exact 1-based line numbers
/// and ignoring comment markers inside single/double/backtick quotes so commented-out routes or
/// prompt-injection payloads inside source comments never reach any extractor!
fn strip_comments_preserving_lines(src: &str, hash_line_comments: bool) -> Vec<String> {
    let mut lines = Vec::new();
    let mut cur = String::new();
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut in_block = false;
    let mut in_quote: Option<u8> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\n' {
            lines.push(std::mem::take(&mut cur));
            if in_quote != Some(b'`') {
                in_quote = None;
            }
            i += 1;
            continue;
        }
        if in_block {
            if b == b'*' && bytes.get(i + 1) == Some(&b'/') {
                in_block = false;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if let Some(q) = in_quote {
            cur.push(b as char);
            if b == b'\\' && i + 1 < bytes.len() && bytes[i + 1] != b'\n' {
                cur.push(bytes[i + 1] as char);
                i += 2;
                continue;
            }
            if b == q {
                in_quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            in_block = true;
            cur.push(' ');
            i += 2;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if hash_line_comments && b == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if matches!(b, b'\'' | b'"' | b'`') {
            in_quote = Some(b);
        }
        cur.push(b as char);
        i += 1;
    }
    lines.push(cur);
    lines
}

// ---------------------------------------------------------------------------
// Framework Extractors (Express/Fastify, NestJS, Next.js, Spring, FastAPI/Flask, Gin/Echo)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct RawExtractedRoute {
    framework: &'static str,
    method: &'static str,
    path_template: String,
    operation: String,
    param_keys: Vec<String>,
    auth_hint: GreyboxAuthHint,
    source_loc: String,
}

#[allow(clippy::too_many_arguments)]
fn finalize_route(
    framework: &'static str,
    raw_method: &str,
    prefix: &str,
    sub_path: &str,
    raw_op: Option<&str>,
    mut params: BTreeSet<String>,
    auth_hint: GreyboxAuthHint,
    rel_path: &Path,
    line_1based: usize,
) -> Option<RawExtractedRoute> {
    let method = normalize_closed_http_method(raw_method)?;
    let path_template = normalize_and_validate_route_path(prefix, sub_path, &mut params)?;
    let source_loc = build_validated_source_loc(rel_path, line_1based)?;
    let operation = raw_op
        .and_then(sanitize_greybox_operation_atom)
        .unwrap_or_else(|| EndpointObservation::DEFAULT_OPERATION.to_string());
    let param_keys: Vec<String> = params.into_iter().take(GREYBOX_MAX_PARAM_KEYS).collect();
    Some(RawExtractedRoute {
        framework,
        method,
        path_template,
        operation,
        param_keys,
        auth_hint,
        source_loc,
    })
}

fn collect_js_ts_window_params(lines: &[String], center_idx: usize, params: &mut BTreeSet<String>) {
    static JS_PARAM_RE: OnceLock<Regex> = OnceLock::new();
    let re = JS_PARAM_RE.get_or_init(|| {
        Regex::new(
            r#"(?:req\.(?:query|body|params)\.([A-Za-z_][A-Za-z0-9_]{0,47})|@(?:Param|Query|Body)\(\s*['"]([A-Za-z0-9_.-]{1,48})['"]\s*\)|searchParams\.get\(\s*['"]([A-Za-z0-9_.-]{1,48})['"]\s*\))"#,
        )
        .expect("valid js param regex")
    });
    let end = (center_idx + 12).min(lines.len());
    for line in &lines[center_idx..end] {
        for cap in re.captures_iter(line) {
            if let Some(m) = cap.get(1).or_else(|| cap.get(2)).or_else(|| cap.get(3))
                && let Some(atom) = sanitize_param_key_atom(m.as_str())
                && params.len() < GREYBOX_MAX_PARAM_KEYS
            {
                params.insert(atom);
            }
        }
    }
}

fn extract_nextjs_app_router_path(
    rel_path: &Path,
    params: &mut BTreeSet<String>,
) -> Option<String> {
    let comps: Vec<String> = rel_path
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    let file_name = comps.last()?;
    if !matches!(
        file_name.as_str(),
        "route.ts" | "route.tsx" | "route.js" | "route.jsx" | "route.mjs"
    ) {
        return None;
    }
    let app_pos = comps.iter().position(|c| c == "app")?;
    let mut url_segs = Vec::new();
    for seg in &comps[app_pos + 1..comps.len() - 1] {
        // Next.js route groups `(marketing)` and parallel slots `@modal` do not appear in URL path.
        if (seg.starts_with('(') && seg.ends_with(')')) || seg.starts_with('@') {
            continue;
        }
        url_segs.push(seg.as_str());
    }
    let raw_sub = if url_segs.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", url_segs.join("/"))
    };
    normalize_and_validate_route_path("", &raw_sub, params)
}

fn extract_js_ts_routes(rel_path: &Path, src: &str) -> Vec<RawExtractedRoute> {
    static EXPRESS_RE: OnceLock<Regex> = OnceLock::new();
    static NEST_CTRL_RE: OnceLock<Regex> = OnceLock::new();
    static NEST_METHOD_RE: OnceLock<Regex> = OnceLock::new();
    static NEXT_EXPORT_RE: OnceLock<Regex> = OnceLock::new();

    let express_re = EXPRESS_RE.get_or_init(|| {
        Regex::new(
            r#"\b(?:app|router|server|fastify|api|v1|v2)\s*\.\s*(get|post|put|patch|delete|options|head|all)\s*\(\s*['"`](/[^'"`\s]{0,160})['"`]"#,
        )
        .expect("valid express regex")
    });
    let nest_ctrl_re = NEST_CTRL_RE.get_or_init(|| {
        Regex::new(r#"@Controller\s*\(\s*(?:['"`]([^'"`]*)['"`])?\s*\)"#)
            .expect("valid nest controller regex")
    });
    let nest_method_re = NEST_METHOD_RE.get_or_init(|| {
        Regex::new(
            r#"@(Get|Post|Put|Patch|Delete|Options|Head)\s*\(\s*(?:['"`]([^'"`]*)['"`])?\s*\)"#,
        )
        .expect("valid nest method regex")
    });
    let next_export_re = NEXT_EXPORT_RE.get_or_init(|| {
        Regex::new(
            r#"\bexport\s+(?:async\s+function|function|const)\s+(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)\b"#,
        )
        .expect("valid nextjs export regex")
    });

    let lines = strip_comments_preserving_lines(src, false);
    let mut out = Vec::new();

    // 1. Next.js App Router `app/**/route.{ts,tsx,js,jsx,mjs}`
    let mut next_params = BTreeSet::new();
    if let Some(next_path) = extract_nextjs_app_router_path(rel_path, &mut next_params) {
        let file_has_guard = lines.iter().any(|l| {
            l.contains("getServerSession")
                || l.contains("requireAuth")
                || l.contains("verifyToken")
                || l.contains("currentUser(")
        });
        for (idx, line) in lines.iter().enumerate() {
            for cap in next_export_re.captures_iter(line) {
                let mut params = next_params.clone();
                collect_js_ts_window_params(&lines, idx, &mut params);
                let auth = if file_has_guard {
                    GreyboxAuthHint::GuardAnnotated
                } else {
                    GreyboxAuthHint::Unannotated
                };
                if let Some(r) = finalize_route(
                    "nextjs",
                    &cap[1],
                    "",
                    &next_path,
                    None,
                    params,
                    auth,
                    rel_path,
                    idx + 1,
                ) {
                    out.push(r);
                }
            }
        }
    }

    // 2. NestJS `@Controller(...)` + `@Get/@Post/...` & Express/Fastify `router.get(...)`
    let mut nest_prefix: Option<String> = None;
    let mut class_auth = GreyboxAuthHint::Unannotated;
    let mut pending_auth: Option<GreyboxAuthHint> = None;

    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if let Some(cap) = nest_ctrl_re.captures(trimmed) {
            nest_prefix = Some(
                cap.get(1)
                    .map(|m| m.as_str().to_string())
                    .unwrap_or_default(),
            );
            class_auth = pending_auth.take().unwrap_or(GreyboxAuthHint::Unannotated);
            continue;
        }
        if trimmed.contains("@Public(")
            || trimmed.contains("@AllowAnonymous(")
            || trimmed.contains("@SkipAuth(")
        {
            pending_auth = Some(GreyboxAuthHint::ExplicitPublic);
        } else if (trimmed.contains("@UseGuards(")
            || trimmed.contains("@Roles(")
            || trimmed.contains("@ApiBearerAuth(")
            || trimmed.contains("@Auth("))
            && pending_auth != Some(GreyboxAuthHint::ExplicitPublic)
        {
            pending_auth = Some(GreyboxAuthHint::GuardAnnotated);
        }

        if let Some(ref ctrl_prefix) = nest_prefix
            && let Some(cap) = nest_method_re.captures(trimmed)
        {
            let sub = cap.get(2).map(|m| m.as_str()).unwrap_or("");
            let eff_auth = pending_auth.take().unwrap_or(class_auth);
            let mut params = BTreeSet::new();
            collect_js_ts_window_params(&lines, idx, &mut params);
            if let Some(r) = finalize_route(
                "nestjs",
                &cap[1],
                ctrl_prefix,
                sub,
                None,
                params,
                eff_auth,
                rel_path,
                idx + 1,
            ) {
                out.push(r);
            }
            continue;
        }

        for cap in express_re.captures_iter(line) {
            let verb = cap[1].to_ascii_uppercase();
            let raw_path = &cap[2];
            let window_end = (idx + 3).min(lines.len());
            let call_window = lines[idx..window_end].join(" ");
            let auth =
                if call_window.contains("allowAnonymous") || call_window.contains("publicRoute") {
                    GreyboxAuthHint::ExplicitPublic
                } else if call_window.contains("requireAuth")
                    || call_window.contains("authenticate")
                    || call_window.contains("authMiddleware")
                    || call_window.contains("verifyToken")
                    || call_window.contains("isAdmin")
                    || call_window.contains("ensureAuth")
                {
                    GreyboxAuthHint::GuardAnnotated
                } else {
                    GreyboxAuthHint::Unannotated
                };
            let verb_str = verb.as_str();
            let methods: &[&str] = if verb_str == "ALL" {
                &["GET", "POST"]
            } else {
                std::slice::from_ref(&verb_str)
            };
            for m in methods {
                let mut params = BTreeSet::new();
                collect_js_ts_window_params(&lines, idx, &mut params);
                if let Some(r) = finalize_route(
                    "express_fastify",
                    m,
                    "",
                    raw_path,
                    None,
                    params,
                    auth,
                    rel_path,
                    idx + 1,
                ) {
                    out.push(r);
                }
            }
        }

        if !trimmed.starts_with('@') && !trimmed.is_empty() && nest_prefix.is_some() {
            pending_auth = None;
        }
    }

    out
}

fn extract_spring_mapping_path(args: &str) -> Option<String> {
    static NAMED_PATH_RE: OnceLock<Regex> = OnceLock::new();
    static FIRST_STR_RE: OnceLock<Regex> = OnceLock::new();
    let named_re = NAMED_PATH_RE.get_or_init(|| {
        Regex::new(r#"\b(?:value|path)\s*=\s*(?:\{\s*)?"([^"]{1,160})""#)
            .expect("valid spring named path regex")
    });
    let first_re = FIRST_STR_RE
        .get_or_init(|| Regex::new(r#"^\s*(?:\{\s*)?"([^"]{0,160})""#).expect("valid str regex"));
    if let Some(cap) = named_re.captures(args) {
        return Some(cap[1].to_string());
    }
    if let Some(cap) = first_re.captures(args) {
        return Some(cap[1].to_string());
    }
    None
}

fn extract_spring_routes(rel_path: &Path, src: &str) -> Vec<RawExtractedRoute> {
    static MAPPING_RE: OnceLock<Regex> = OnceLock::new();
    static SPRING_PARAM_RE: OnceLock<Regex> = OnceLock::new();
    let mapping_re = MAPPING_RE.get_or_init(|| {
        Regex::new(
            r#"@(RequestMapping|GetMapping|PostMapping|PutMapping|PatchMapping|DeleteMapping)\b(?:\s*\(([^)]*)\))?"#,
        )
        .expect("valid spring mapping regex")
    });
    let param_re = SPRING_PARAM_RE.get_or_init(|| {
        Regex::new(
            r#"@(?:RequestParam|PathVariable)\s*(?:\(\s*(?:(?:value|name)\s*=\s*)?"([A-Za-z0-9_.-]{1,48})"\s*\))?\s*(?:final\s+)?[A-Za-z0-9_<>,.?]+\s+([A-Za-z_][A-Za-z0-9_]{0,47})"#,
        )
        .expect("valid spring param regex")
    });

    let lines = strip_comments_preserving_lines(src, false);
    let mut out = Vec::new();
    let mut seen_class_decl = false;
    let mut class_prefix = String::new();
    let mut class_auth = GreyboxAuthHint::Unannotated;
    let mut pending_auth: Option<GreyboxAuthHint> = None;

    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.contains("@PermitAll") || trimmed.contains("@AnonymousAccess") {
            pending_auth = Some(GreyboxAuthHint::ExplicitPublic);
        } else if (trimmed.contains("@PreAuthorize")
            || trimmed.contains("@Secured")
            || trimmed.contains("@RolesAllowed"))
            && pending_auth != Some(GreyboxAuthHint::ExplicitPublic)
        {
            pending_auth = Some(GreyboxAuthHint::GuardAnnotated);
        }

        if !seen_class_decl
            && (trimmed.contains("class ") || trimmed.contains("interface "))
            && !trimmed.starts_with('@')
        {
            seen_class_decl = true;
            if let Some(pa) = pending_auth.take() {
                class_auth = pa;
            }
        }

        if let Some(cap) = mapping_re.captures(trimmed) {
            let kind = &cap[1];
            let args = cap.get(2).map(|m| m.as_str()).unwrap_or("");
            let extracted_path = extract_spring_mapping_path(args).unwrap_or_default();

            let next_few = lines[idx..(idx + 4).min(lines.len())].join(" ");
            if !seen_class_decl && kind == "RequestMapping" && next_few.contains("class ") {
                class_prefix = extracted_path;
                if let Some(pa) = pending_auth.take() {
                    class_auth = pa;
                }
                continue;
            }

            let methods: Vec<&str> = match kind {
                "GetMapping" => vec!["GET"],
                "PostMapping" => vec!["POST"],
                "PutMapping" => vec!["PUT"],
                "PatchMapping" => vec!["PATCH"],
                "DeleteMapping" => vec!["DELETE"],
                "RequestMapping" => {
                    let mut ms = Vec::new();
                    for cand in ["GET", "POST", "PUT", "PATCH", "DELETE"] {
                        if args.contains(&format!("RequestMethod.{cand}")) {
                            ms.push(cand);
                        }
                    }
                    if ms.is_empty() {
                        ms.push("GET");
                    }
                    ms
                }
                _ => vec![],
            };

            let eff_auth = pending_auth.take().unwrap_or(class_auth);
            let sig_window = lines[idx..(idx + 6).min(lines.len())].join(" ");
            let mut params = BTreeSet::new();
            for pcap in param_re.captures_iter(&sig_window) {
                let raw_p = pcap
                    .get(1)
                    .map(|m| m.as_str())
                    .unwrap_or_else(|| pcap.get(2).map(|m| m.as_str()).unwrap_or(""));
                if let Some(atom) = sanitize_param_key_atom(raw_p)
                    && params.len() < GREYBOX_MAX_PARAM_KEYS
                {
                    params.insert(atom);
                }
            }

            for m in methods {
                if let Some(r) = finalize_route(
                    "spring",
                    m,
                    &class_prefix,
                    &extracted_path,
                    None,
                    params.clone(),
                    eff_auth,
                    rel_path,
                    idx + 1,
                ) {
                    out.push(r);
                }
            }
            continue;
        }

        if seen_class_decl && trimmed.ends_with('{') && !trimmed.starts_with('@') {
            pending_auth = None;
        }
    }

    out
}

fn extract_python_routes(rel_path: &Path, src: &str) -> Vec<RawExtractedRoute> {
    static ROUTER_PREFIX_RE: OnceLock<Regex> = OnceLock::new();
    static PY_ROUTE_RE: OnceLock<Regex> = OnceLock::new();
    static METHODS_LIST_RE: OnceLock<Regex> = OnceLock::new();
    static PY_SIG_PARAM_RE: OnceLock<Regex> = OnceLock::new();

    let prefix_re = ROUTER_PREFIX_RE.get_or_init(|| {
        Regex::new(
            r#"\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:APIRouter|Blueprint)\s*\([^)]*?(?:prefix|url_prefix)\s*=\s*['"]([^'"]{1,120})['"]"#,
        )
        .expect("valid python prefix regex")
    });
    let route_re = PY_ROUTE_RE.get_or_init(|| {
        Regex::new(
            r#"@([A-Za-z_][A-Za-z0-9_]*)\s*\.\s*(get|post|put|patch|delete|options|head|route|api_route)\s*\(\s*['"]([^'"]{1,160})['"]([^)]*)\)"#,
        )
        .expect("valid python route regex")
    });
    let methods_re = METHODS_LIST_RE.get_or_init(|| {
        Regex::new(r#"methods\s*=\s*\[([^\]]+)\]"#).expect("valid python methods regex")
    });
    let sig_param_re = PY_SIG_PARAM_RE.get_or_init(|| {
        Regex::new(r#"\b([A-Za-z_][A-Za-z0-9_]{0,47})\s*:\s*(?:str|int|float|bool|UUID|Optional)"#)
            .expect("valid py param regex")
    });

    let lines = strip_comments_preserving_lines(src, true);
    let mut router_prefixes: BTreeMap<String, String> = BTreeMap::new();
    let mut router_guarded: BTreeSet<String> = BTreeSet::new();
    let joined_all = lines.join("\n");
    for cap in prefix_re.captures_iter(&joined_all) {
        router_prefixes.insert(cap[1].to_string(), cap[2].to_string());
    }
    for line in &lines {
        if line.contains("APIRouter")
            && line.contains("Depends(")
            && let Some((lhs, _)) = line.split_once('=')
        {
            router_guarded.insert(lhs.trim().to_string());
        }
    }

    let mut out = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        let Some(cap) = route_re.captures(trimmed) else {
            continue;
        };
        let receiver = &cap[1];
        let verb = cap[2].to_ascii_lowercase();
        let sub_path = &cap[3];
        let rest_args = cap.get(4).map(|m| m.as_str()).unwrap_or("");
        let prefix = router_prefixes
            .get(receiver)
            .map(String::as_str)
            .unwrap_or("");

        let methods: Vec<String> = if matches!(verb.as_str(), "route" | "api_route") {
            if let Some(mcap) = methods_re.captures(rest_args) {
                mcap[1]
                    .split(',')
                    .filter_map(|tok| {
                        let cleaned = tok.trim().trim_matches(['\'', '"']);
                        normalize_closed_http_method(cleaned).map(ToOwned::to_owned)
                    })
                    .collect()
            } else {
                vec!["GET".into()]
            }
        } else if let Some(m) = normalize_closed_http_method(&verb) {
            vec![m.to_string()]
        } else {
            continue;
        };

        let window = lines[idx..(idx + 7).min(lines.len())].join(" ");
        let has_guard = router_guarded.contains(receiver)
            || rest_args.contains("Depends(")
            || window.contains("Depends(")
            || window.contains("@login_required")
            || window.contains("@jwt_required")
            || window.contains("@requires_auth");
        let auth = if has_guard {
            GreyboxAuthHint::GuardAnnotated
        } else {
            GreyboxAuthHint::Unannotated
        };

        let mut params = BTreeSet::new();
        for scap in sig_param_re.captures_iter(&window) {
            let pname = &scap[1];
            if !matches!(
                pname,
                "self" | "cls" | "request" | "response" | "db" | "session" | "current_user"
            ) && let Some(atom) = sanitize_param_key_atom(pname)
                && params.len() < GREYBOX_MAX_PARAM_KEYS
            {
                params.insert(atom);
            }
        }

        for m in methods {
            if let Some(r) = finalize_route(
                "fastapi_flask",
                &m,
                prefix,
                sub_path,
                None,
                params.clone(),
                auth,
                rel_path,
                idx + 1,
            ) {
                out.push(r);
            }
        }
    }

    out
}

fn extract_go_routes(rel_path: &Path, src: &str) -> Vec<RawExtractedRoute> {
    static GO_GROUP_RE: OnceLock<Regex> = OnceLock::new();
    static GO_ROUTE_RE: OnceLock<Regex> = OnceLock::new();
    let group_re = GO_GROUP_RE.get_or_init(|| {
        Regex::new(
            r#"\b([A-Za-z_][A-Za-z0-9_]*)\s*:?=\s*([A-Za-z_][A-Za-z0-9_]*)\s*\.\s*Group\s*\(\s*"([^"]{0,120})"(.*)\)"#,
        )
        .expect("valid go group regex")
    });
    let route_re = GO_ROUTE_RE.get_or_init(|| {
        Regex::new(
            r#"\b([A-Za-z_][A-Za-z0-9_]*)\s*\.\s*(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD|Any)\s*\(\s*"([^"]{1,160})"(.*)\)"#,
        )
        .expect("valid go route regex")
    });

    let lines = strip_comments_preserving_lines(src, false);
    let mut group_prefixes: BTreeMap<String, String> = BTreeMap::new();
    let mut guarded_groups: BTreeSet<String> = BTreeSet::new();
    let mut out = Vec::new();

    let has_go_auth_token = |s: &str| {
        let lc = s.to_ascii_lowercase();
        lc.contains("auth") || lc.contains("jwt") || lc.contains("admin") || lc.contains("guard")
    };

    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if let Some(gcap) = group_re.captures(trimmed) {
            let var = gcap[1].to_string();
            let parent = &gcap[2];
            let sub = &gcap[3];
            let tail = gcap.get(4).map(|m| m.as_str()).unwrap_or("");
            let parent_pref = group_prefixes.get(parent).map(String::as_str).unwrap_or("");
            let mut dummy_params = BTreeSet::new();
            let joined = normalize_and_validate_route_path(parent_pref, sub, &mut dummy_params)
                .unwrap_or_else(|| sub.to_string());
            if guarded_groups.contains(parent) || has_go_auth_token(tail) {
                guarded_groups.insert(var.clone());
            }
            group_prefixes.insert(var, joined);
            continue;
        }
        if let Some((recv, rest)) = trimmed.split_once(".Use(")
            && has_go_auth_token(rest)
        {
            guarded_groups.insert(recv.trim().to_string());
            continue;
        }

        let Some(rcap) = route_re.captures(trimmed) else {
            continue;
        };
        let recv = &rcap[1];
        let verb = &rcap[2];
        let sub = &rcap[3];
        let tail = rcap.get(4).map(|m| m.as_str()).unwrap_or("");
        let prefix = group_prefixes.get(recv).map(String::as_str).unwrap_or("");
        let auth = if guarded_groups.contains(recv) || has_go_auth_token(tail) {
            GreyboxAuthHint::GuardAnnotated
        } else {
            GreyboxAuthHint::Unannotated
        };
        let methods: &[&str] = if verb == "Any" {
            &["GET", "POST"]
        } else {
            std::slice::from_ref(&verb)
        };
        for m in methods {
            if let Some(r) = finalize_route(
                "gin_echo",
                m,
                prefix,
                sub,
                None,
                BTreeSet::new(),
                auth,
                rel_path,
                idx + 1,
            ) {
                out.push(r);
            }
        }
    }

    out
}

fn extract_routes_from_file(rel_path: &Path, src: &str) -> Vec<RawExtractedRoute> {
    let ext = rel_path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" => extract_js_ts_routes(rel_path, src),
        "java" | "kt" => extract_spring_routes(rel_path, src),
        "py" => extract_python_routes(rel_path, src),
        "go" => extract_go_routes(rel_path, src),
        _ => Vec::new(),
    }
}

fn is_supported_source_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            matches!(
                ext.to_ascii_lowercase().as_str(),
                "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" | "java" | "kt" | "py" | "go"
            )
        })
}

// ---------------------------------------------------------------------------
// Multi-Origin Resolution & Iterative Budgeted Repo Scanner
// ---------------------------------------------------------------------------

fn eligible_case_web_origins(state: &CaseState) -> Vec<String> {
    let mut origins = BTreeSet::new();
    for target in state.targets.values() {
        if let TargetSpec::WebOrigin { origin, .. } = target
            && let Some(norm) = normalize_web_origin_url(origin)
            && let Ok(parsed) = Url::parse(&norm)
            && let Some(host) = parsed.host_str()
            && state.is_network_in_scope(host, parsed.port_or_known_default())
            && !state.is_target_str_out_of_focus(&norm)
        {
            origins.insert(norm);
        }
    }
    origins.into_iter().collect()
}

fn resolve_repo_bound_web_origin(
    state: &CaseState,
    bound_web_origin: Option<&str>,
    eligible_origins: &[String],
) -> Option<String> {
    if let Some(explicit) = bound_web_origin.map(str::trim).filter(|s| !s.is_empty()) {
        let norm = normalize_web_origin_url(explicit)?;
        let parsed = Url::parse(&norm).ok()?;
        let host = parsed.host_str()?;
        if state.is_network_in_scope(host, parsed.port_or_known_default())
            && !state.is_target_str_out_of_focus(&norm)
        {
            return Some(norm);
        }
        return None;
    }
    if eligible_origins.len() == 1 {
        Some(eligible_origins[0].clone())
    } else {
        None
    }
}

fn format_atom_only_greybox_note_content(
    safe_repo_id: &str,
    bound_origin: Option<&str>,
    routes: &[GreyboxCandidateRoute],
) -> String {
    let origin_atom = bound_origin.unwrap_or("unbound_ambiguous");
    let mut lines = Vec::with_capacity(routes.len().min(48) + 1);
    lines.push(format!(
        "greybox_repo={safe_repo_id} origin={origin_atom} candidates={}",
        routes.len()
    ));
    for r in routes.iter().take(48) {
        let params_atom = r.param_keys.join(",");
        lines.push(format!(
            "{} {} op={} auth={} framework={} params=[{}] src={}",
            r.method,
            r.path_template,
            r.operation,
            r.auth_hint.as_atom(),
            r.framework,
            params_atom,
            r.source_loc
        ));
    }
    lines.join("\n")
}

impl RuntimeBroker {
    /// Scan all `TargetSpec::RepoPath` targets in `CaseState`, extract grey-box route & auth
    /// candidates under strict closed-whitelist anti-poisoning rules, and seed discovered
    /// `EndpointObservation`s (`on_wire = false`, `source = "greybox_repo"`) plus structured
    /// `note-contract-greybox-*` notes (`WP9` `B4` `14.3`).
    pub fn seed_greybox_repo_candidates(
        &self,
        actor: ActorRole,
        actor_id: &str,
    ) -> Result<GreyboxRepoScanReport> {
        self.seed_greybox_repo_candidates_with_budget(
            actor,
            actor_id,
            GreyboxRepoScanBudget::default(),
        )
    }

    pub fn seed_greybox_repo_candidates_with_budget(
        &self,
        actor: ActorRole,
        actor_id: &str,
        budget: GreyboxRepoScanBudget,
    ) -> Result<GreyboxRepoScanReport> {
        let state = self.store().read_arc()?;
        let eligible_origins = eligible_case_web_origins(&state);
        let eff_attempt = self.resolve_effective_attempt_id(None);

        let mut repo_targets: Vec<(String, String, Option<String>)> = state
            .targets
            .values()
            .filter_map(|t| match t {
                TargetSpec::RepoPath {
                    id,
                    path,
                    bound_web_origin,
                    ..
                } => Some((id.clone(), path.clone(), bound_web_origin.clone())),
                _ => None,
            })
            .collect();
        repo_targets.sort_by(|a, b| a.0.cmp(&b.0));

        let global_start = Instant::now();
        let mut report = GreyboxRepoScanReport::default();
        let mut all_observations: Vec<EndpointObservation> = Vec::new();
        let mut all_notes: Vec<CognitionNote> = Vec::new();
        let mut ops_per_endpoint: BTreeMap<(String, String), usize> = BTreeMap::new();
        let mut dedup_candidates: BTreeSet<(String, Option<String>, String, String, String)> =
            BTreeSet::new();

        'repo_loop: for (repo_id, raw_path_str, bound_web_origin) in repo_targets {
            if global_start.elapsed() >= budget.hard_fuse
                || report.files_scanned >= budget.max_files
                || report.bytes_read >= budget.max_bytes
                || global_start.elapsed() >= budget.max_elapsed
            {
                report.budget_exhausted = true;
                break;
            }

            let raw_root = PathBuf::from(raw_path_str.trim());
            let Ok(root_sym_meta) = fs::symlink_metadata(&raw_root) else {
                continue;
            };
            if root_sym_meta.file_type().is_symlink() {
                report.symlinks_skipped += 1;
                continue;
            }
            if !root_sym_meta.is_dir() {
                continue;
            }
            let Ok(canon_root) = fs::canonicalize(&raw_root) else {
                continue;
            };

            report.repos_scanned += 1;
            let resolved_origin = resolve_repo_bound_web_origin(
                &state,
                bound_web_origin.as_deref(),
                &eligible_origins,
            );
            let safe_repo_id = sanitize_repo_id_atom(&repo_id);
            let mut repo_routes: Vec<GreyboxCandidateRoute> = Vec::new();

            let mut stack: Vec<PathBuf> = vec![canon_root.clone()];
            while let Some(dir) = stack.pop() {
                if global_start.elapsed() >= budget.hard_fuse
                    || report.files_scanned >= budget.max_files
                    || report.bytes_read >= budget.max_bytes
                    || global_start.elapsed() >= budget.max_elapsed
                {
                    report.budget_exhausted = true;
                    break;
                }

                let Ok(rd) = fs::read_dir(&dir) else {
                    continue;
                };
                let mut entries: Vec<fs::DirEntry> = rd.filter_map(|e| e.ok()).collect();
                entries.sort_by_key(|e| e.file_name());

                let mut child_dirs: Vec<PathBuf> = Vec::new();
                for entry in entries {
                    if global_start.elapsed() >= budget.hard_fuse
                        || report.files_scanned >= budget.max_files
                        || report.bytes_read >= budget.max_bytes
                        || global_start.elapsed() >= budget.max_elapsed
                    {
                        report.budget_exhausted = true;
                        break;
                    }

                    let entry_path = entry.path();
                    let name_os = entry.file_name();
                    let name_str = name_os.to_string_lossy();
                    if SKIPPED_DIR_NAMES.contains(&name_str.as_ref()) {
                        continue;
                    }

                    let Ok(sym_meta) = fs::symlink_metadata(&entry_path) else {
                        continue;
                    };
                    if sym_meta.file_type().is_symlink() {
                        report.symlinks_skipped += 1;
                        continue;
                    }

                    let Ok(canon_entry) = fs::canonicalize(&entry_path) else {
                        continue;
                    };
                    if !canon_entry.starts_with(&canon_root) {
                        continue;
                    }

                    if sym_meta.is_dir() {
                        if !name_str.starts_with('.') {
                            child_dirs.push(canon_entry);
                        }
                        continue;
                    }
                    if !sym_meta.is_file() || !is_supported_source_extension(&canon_entry) {
                        continue;
                    }
                    if sym_meta.len() > GREYBOX_MAX_SINGLE_FILE_BYTES {
                        continue;
                    }

                    let Ok(rel_path) = canon_entry.strip_prefix(&canon_root) else {
                        continue;
                    };
                    let Ok(file) = open_nofollow_read(&canon_entry) else {
                        continue;
                    };
                    let mut buf = Vec::with_capacity((sym_meta.len() as usize).min(65_536));
                    if file
                        .take(GREYBOX_MAX_SINGLE_FILE_BYTES + 1)
                        .read_to_end(&mut buf)
                        .is_err()
                        || (buf.len() as u64) > GREYBOX_MAX_SINGLE_FILE_BYTES
                    {
                        continue;
                    }

                    report.files_scanned += 1;
                    report.bytes_read = report.bytes_read.saturating_add(buf.len() as u64);

                    let Ok(src_text) = std::str::from_utf8(&buf) else {
                        continue;
                    };
                    for extracted in extract_routes_from_file(rel_path, src_text) {
                        let dedup_key = (
                            safe_repo_id.clone(),
                            resolved_origin.clone(),
                            extracted.method.to_string(),
                            extracted.path_template.clone(),
                            extracted.operation.clone(),
                        );
                        if !dedup_candidates.insert(dedup_key) {
                            continue;
                        }
                        let cand = GreyboxCandidateRoute {
                            repo_id: safe_repo_id.clone(),
                            bound_origin: resolved_origin.clone(),
                            framework: extracted.framework.to_string(),
                            method: extracted.method.to_string(),
                            path_template: extracted.path_template,
                            operation: extracted.operation,
                            param_keys: extracted.param_keys,
                            auth_hint: extracted.auth_hint,
                            source_loc: extracted.source_loc,
                        };
                        repo_routes.push(cand);
                    }
                }

                // Push in reverse lexicographical order so `stack.pop()` visits in strict
                // lexicographical order.
                for sub_dir in child_dirs.into_iter().rev() {
                    stack.push(sub_dir);
                }
            }

            if let Some(ref origin) = resolved_origin {
                for cand in &repo_routes {
                    let ep_key = (origin.clone(), cand.path_template.clone());
                    let count = ops_per_endpoint.entry(ep_key).or_insert(0);
                    if *count >= GREYBOX_MAX_OPS_PER_ENDPOINT {
                        continue;
                    }
                    let obs = EndpointObservation {
                        method: cand.method.clone(),
                        origin: origin.clone(),
                        path: cand.path_template.clone(),
                        path_template: endpoint_path_template(&cand.path_template),
                        operation: cand.operation.clone(),
                        role: "greybox".into(),
                        vector: String::new(),
                        status: None,
                        signal: EndpointSignal::Discovered,
                        content_type: None,
                        body_len: 0,
                        actor,
                        execution_id: None,
                        artifact_hash: None,
                        intent_id: None,
                        on_wire: false,
                        observed_at_ms: now_ms(),
                        req_header_names: BTreeSet::new(),
                        req_body_keys: cand.param_keys.iter().cloned().collect(),
                        response_envelope_deny_hint: false,
                        envelope_verdict: None,
                        business_code: None,
                        attempt_id: eff_attempt.clone(),
                        explicit_ban_signature: false,
                    };
                    if obs.validate().is_ok() {
                        *count += 1;
                        all_observations.push(obs);
                    }
                }
                if !repo_routes.is_empty() {
                    let id_hash =
                        &blake3::hash(format!("{safe_repo_id}|{origin}").as_bytes()).to_hex()[..12];
                    all_notes.push(CognitionNote {
                        id: format!("note-contract-greybox-{id_hash}"),
                        kind: NoteKind::Modeling,
                        target: Some(origin.clone()),
                        content: format_atom_only_greybox_note_content(
                            &safe_repo_id,
                            Some(origin),
                            &repo_routes,
                        ),
                        artifact_hashes: BTreeSet::new(),
                        calibrated_confirmed: None,
                        taint_carrying: false,
                        recorded_at_revision: 0,
                    });
                }
            } else {
                // `0` or `>= 2` WebOrigins without valid `bound_web_origin`: emit ZERO
                // `EndpointObservation`s and ONLY a single atom-sanitized `repo:<id>` summary note!
                let id_hash =
                    &blake3::hash(format!("unbound|{safe_repo_id}").as_bytes()).to_hex()[..12];
                all_notes.push(CognitionNote {
                    id: format!("note-contract-greybox-repo-{id_hash}"),
                    kind: NoteKind::Modeling,
                    target: Some(format!("repo:{safe_repo_id}")),
                    content: format_atom_only_greybox_note_content(
                        &safe_repo_id,
                        None,
                        &repo_routes,
                    ),
                    artifact_hashes: BTreeSet::new(),
                    calibrated_confirmed: None,
                    taint_carrying: false,
                    recorded_at_revision: 0,
                });
            }

            report.candidates.extend(repo_routes);
            if report.budget_exhausted {
                break 'repo_loop;
            }
        }

        for chunk in all_observations.chunks(256) {
            self.store().append_latest(
                actor,
                actor_id,
                Event::EndpointsObserved {
                    observations: chunk.to_vec(),
                    source: "greybox_repo".into(),
                },
            )?;
            report.observations_recorded += chunk.len();
        }
        if !all_notes.is_empty() {
            let max_batch = holmes_kernel::MAX_RECON_NOTES_BATCH_LEN;
            for chunk in all_notes.chunks(max_batch) {
                self.store()
                    .record_notes_batch(actor, actor_id, chunk.to_vec())?;
                report.notes_recorded += chunk.len();
            }
        }

        report.elapsed_ms = global_start.elapsed().as_millis() as u64;
        Ok(report)
    }
}
