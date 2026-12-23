//! `WS4.1`: On-Demand Incremental Structural Code Graph, Cross-File Taint Path & Sibling Guard
//! Anomaly Slicer (`code_graph_query`).
//!
//! Architectural & Security Invariants:
//! 1. **Zero Blackbox Overhead**: Never initialized or loaded unless the Case declares at least
//!    one `TargetSpec::RepoPath` and a whitebox query is invoked.
//! 2. **Content-Addressed Incremental Cache**: Stores `<case_dir>/index/code_graph.json` keyed by
//!    `blake3(repo_id || sorted(rel_path, size, mtime))` so repeated queries execute in `< 2ms`.
//! 3. **Anti-Symlink & Traversal Defense**: Every directory and leaf file is checked via
//!    `fs::symlink_metadata` (`is_symlink() -> skip`), opened via `open_nofollow_read`, and
//!    verified for canonical containment under the authorized `RepoPath` root.
//! 4. **Bounded Output & Prompt-Injection Isolation**: Every returned slice is strictly capped at
//!    `<= 4_096` UTF-8 bytes (`MAX_CODE_GRAPH_OUTPUT_BYTES`) with source excerpts wrapped inside
//!    `<untrusted_repo_slice>...</untrusted_repo_slice>` tags and control/ANSI characters stripped.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::UNIX_EPOCH;

use holmes_kernel::{ActorRole, CaseState, ExecutionRecord, ExecutionStatus, TargetSpec};
use regex::Regex;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::broker::RuntimeBroker;
use crate::sandbox::open_nofollow_read;
use crate::{Result, RuntimeError, now_ms};

pub const MAX_CODE_GRAPH_FILES: usize = 25_000;
pub const MAX_CODE_GRAPH_SINGLE_FILE_BYTES: u64 = 512 * 1024;
pub const MAX_CODE_GRAPH_OUTPUT_BYTES: usize = 4_096;

const SKIPPED_DIRS: [&str; 9] = [
    ".git",
    "node_modules",
    "target",
    "vendor",
    "dist",
    "build",
    ".next",
    "__pycache__",
    ".venv",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SinkClass {
    Sql,
    Command,
    Deserialization,
    PathTraversal,
    Ssrf,
    JwtVerify,
    RawEval,
    FileUpload,
    XssDom,
}

impl SinkClass {
    pub fn parse_opt(raw: Option<&str>) -> Option<Self> {
        let lc = raw?.trim().to_ascii_lowercase();
        match lc.as_str() {
            "sql" | "sqli" => Some(Self::Sql),
            "command" | "cmd" | "cmdi" | "shell" => Some(Self::Command),
            "deserialization" | "deser" | "pickle" | "yaml" => Some(Self::Deserialization),
            "path_traversal" | "path" | "lfi" | "fs" | "file" => Some(Self::PathTraversal),
            "ssrf" | "http" | "fetch" => Some(Self::Ssrf),
            "jwt" | "jwt_verify" | "crypto" | "auth" => Some(Self::JwtVerify),
            "eval" | "raw_eval" | "code_injection" => Some(Self::RawEval),
            "file_upload" | "upload" | "import" | "excel" | "zip" => Some(Self::FileUpload),
            "xss_dom" | "xss" | "dom_xss" | "v_html" | "innerhtml" => Some(Self::XssDom),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sql => "sql",
            Self::Command => "command",
            Self::Deserialization => "deserialization",
            Self::PathTraversal => "path_traversal",
            Self::Ssrf => "ssrf",
            Self::JwtVerify => "jwt_verify",
            Self::RawEval => "raw_eval",
            Self::FileUpload => "file_upload",
            Self::XssDom => "xss_dom",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SinkOccurrence {
    pub class: SinkClass,
    pub line: u32,
    pub callee_atom: String,
    pub sanitized_nearby: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeSymbolNode {
    pub id: String,
    pub name: String,
    pub file_path: String,
    pub start_line: u32,
    pub end_line: u32,
    pub language: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_path: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub guards: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub callees: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sinks: Vec<SinkOccurrence>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalSarifFlow {
    pub rule_id: String,
    pub sink_class: Option<SinkClass>,
    pub source_loc: String,
    pub sink_loc: String,
    pub message: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedCodeGraph {
    pub repo_target_id: String,
    pub manifest_digest: String,
    pub files_indexed: usize,
    pub symbols: Vec<CodeSymbolNode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_sarif_flows: Vec<ExternalSarifFlow>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CodeGraphQueryRequest {
    pub action: String,
    #[serde(default)]
    pub repo_target_id: Option<String>,
    #[serde(default)]
    pub symbol: Option<String>,
    #[serde(default)]
    pub direction: Option<String>,
    #[serde(default)]
    pub max_depth: Option<usize>,
    #[serde(default)]
    pub entry_pattern: Option<String>,
    #[serde(default)]
    pub sink_class: Option<String>,
    #[serde(default)]
    pub router_or_module: Option<String>,
}

pub(crate) fn detect_language(path: &Path) -> Option<&'static str> {
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    match ext.as_str() {
        "rs" => Some("rust"),
        "ts" | "tsx" => Some("typescript"),
        "js" | "jsx" | "mjs" | "cjs" => Some("javascript"),
        "py" => Some("python"),
        "go" => Some("go"),
        "java" | "kt" => Some("jvm"),
        "php" => Some("php"),
        "rb" => Some("ruby"),
        "c" | "cc" | "cpp" | "h" | "hpp" => Some("c_cpp"),
        "vue" | "svelte" => Some("vue"),
        _ => None,
    }
}

/// Strip ANSI/control characters (preserving `\n` and `\t`) and escape closing
/// `</untrusted_repo_slice>` tags (any ASCII casing/whitespace) so repository text cannot
/// break out of spotlighted `<untrusted_repo_slice>` blocks (`v4.6.4`).
pub fn sanitize_untrusted_repo_slice(raw: &str) -> String {
    static CLOSE_TAG_RE: OnceLock<Regex> = OnceLock::new();
    let re = CLOSE_TAG_RE.get_or_init(|| {
        Regex::new(r"(?i)<\s*/\s*untrusted_repo_slice\s*>")
            .expect("valid untrusted_repo_slice regex")
    });
    let clean = holmes_kernel::strip_ansi_and_control_chars(raw);
    re.replace_all(&clean, r"<\/untrusted_repo_slice>")
        .into_owned()
}

fn sanitize_untrusted_code_line(raw: &str) -> String {
    let clean = sanitize_untrusted_repo_slice(raw);
    clean.trim().chars().take(180).collect()
}

fn collect_repo_files_nofollow(
    canonical_root: &Path,
    cur_dir: &Path,
    rel_prefix: &str,
    out: &mut Vec<(String, PathBuf, u64, u64, u32)>,
    sarif_files: &mut Vec<PathBuf>,
) {
    if out.len() >= MAX_CODE_GRAPH_FILES {
        return;
    }
    let Ok(meta) = fs::symlink_metadata(cur_dir) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return;
    }
    let Ok(entries) = fs::read_dir(cur_dir) else {
        return;
    };
    let mut sorted_entries: Vec<_> = entries.flatten().collect();
    sorted_entries.sort_by_key(|e| e.file_name());

    for entry in sorted_entries {
        if out.len() >= MAX_CODE_GRAPH_FILES {
            break;
        }
        let path = entry.path();
        let Ok(emeta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if emeta.file_type().is_symlink() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let rel = if rel_prefix.is_empty() {
            name.to_string()
        } else {
            format!("{rel_prefix}/{name}")
        };
        if emeta.file_type().is_dir() {
            if SKIPPED_DIRS.contains(&name) {
                continue;
            }
            collect_repo_files_nofollow(canonical_root, &path, &rel, out, sarif_files);
        } else if emeta.file_type().is_file() {
            let Ok(canon) = fs::canonicalize(&path) else {
                continue;
            };
            if !canon.starts_with(canonical_root) {
                continue;
            }
            if name.ends_with(".sarif") || name == "cpg_findings.json" {
                if sarif_files.len() < 16 {
                    sarif_files.push(canon);
                }
                continue;
            }
            if detect_language(&path).is_none() || emeta.len() > MAX_CODE_GRAPH_SINGLE_FILE_BYTES {
                continue;
            }
            let (secs, nanos) = emeta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| (d.as_secs(), d.subsec_nanos()))
                .unwrap_or((0, 0));
            out.push((rel, canon, emeta.len(), secs, nanos));
        }
    }
}

fn fn_decl_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?m)^\s*(?:pub(?:\([^)]*\))?\s+)?(?:(?:public|protected|private|static|final|abstract)\s+)*(?:export\s+)?(?:default\s+)?(?:async\s+)?(?:fn|def|func|function)\s+([A-Za-z_][A-Za-z0-9_]{1,63})\s*[(<]"#,
        )
        .expect("valid fn_decl_regex")
    })
}

fn route_decl_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:\b(?:app|router|server|api|v1|r|mux|group)\s*\.\s*(get|post|put|patch|delete)|@(Get|Post|Put|Patch|Delete)(?:Mapping)?)\s*\(\s*['"`](/[^'"`\s)]{0,140})['"`]"#,
        )
        .expect("valid route_decl_regex")
    })
}

fn call_ident_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"\b([A-Za-z_][A-Za-z0-9_]{1,63})\s*\("#).expect("valid call_ident_regex")
    })
}

fn is_language_keyword(tok: &str) -> bool {
    matches!(
        tok,
        "if" | "else"
            | "for"
            | "while"
            | "loop"
            | "match"
            | "switch"
            | "return"
            | "sizeof"
            | "typeof"
            | "catch"
            | "function"
            | "fn"
            | "def"
            | "func"
            | "Some"
            | "Ok"
            | "Err"
            | "vec"
            | "format"
            | "println"
    )
}

fn detect_guards_in_span(lines: &[&str]) -> BTreeSet<String> {
    let mut guards = BTreeSet::new();
    for line in lines {
        let lc = line.to_ascii_lowercase();
        if lc.contains("requireauth")
            || lc.contains("require_auth")
            || lc.contains("isauthenticated")
            || lc.contains("authmiddleware")
            || lc.contains("auth_middleware")
            || lc.contains("authenticate")
            || lc.contains("@login_required")
            || lc.contains("depends(get_current_user")
            || lc.contains("verify_jwt")
            || lc.contains("checkaccess")
            || lc.contains("check_access")
            || lc.contains("@preauthorize")
            || lc.contains("middleware('auth")
            || lc.contains("middleware(\"auth")
            || lc.contains("auth::check")
        {
            guards.insert("auth_guard".into());
        }
        if lc.contains("org_id")
            || lc.contains("orgid")
            || lc.contains("tenant_id")
            || lc.contains("tenantid")
            || lc.contains("workspace_id")
            || lc.contains("channel_id")
            || lc.contains("msg_channel_id")
            || lc.contains("sa_id")
            || lc.contains("project_id") && (lc.contains("where") || lc.contains("ctx.user"))
        {
            guards.insert("tenant_org_scope".into());
        }
        if lc.contains("require_admin")
            || lc.contains("is_admin")
            || lc.contains("has_role")
            || lc.contains("check_permission")
            || lc.contains("haspermission")
            || lc.contains("role ==")
            || lc.contains("use-controller")
            || lc.contains("checkiscansuse")
            || lc.contains("->can(")
            || lc.contains("authorize(")
            || lc.contains("gate::allows(")
            || lc.contains("gate::denies(")
        {
            guards.insert("rbac_role_guard".into());
        }
    }
    guards
}

fn detect_sinks_in_span(lines: &[&str], start_line_1based: u32) -> Vec<SinkOccurrence> {
    let mut sinks = Vec::new();
    let span_joined_lc = lines.join("\n").to_ascii_lowercase();
    let has_param_sql = span_joined_lc.contains("$1")
        || span_joined_lc.contains("sqlx::query_as")
        || span_joined_lc.contains("preparedstatement");
    let has_path_canon = span_joined_lc.contains("canonicalize")
        || span_joined_lc.contains("starts_with(")
        || span_joined_lc.contains("o_nofollow");
    let has_upload_guard =
        span_joined_lc.contains("uploadguard::") || span_joined_lc.contains("finfo");
    let has_dom_sanitize =
        span_joined_lc.contains("dompurify") || span_joined_lc.contains("sanitizehtml");

    for (offset, raw_line) in lines.iter().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.starts_with("//") || trimmed.starts_with('#') || trimmed.starts_with('*') {
            continue;
        }
        let lc = trimmed.to_ascii_lowercase();
        let line_no = start_line_1based + (offset as u32);

        let mut push_sink = |class: SinkClass, atom: &str, sanitized: bool| {
            if sinks.len() < 16 {
                sinks.push(SinkOccurrence {
                    class,
                    line: line_no,
                    callee_atom: atom.to_string(),
                    sanitized_nearby: sanitized,
                });
            }
        };

        let is_laravel_raw_sql = (lc.contains("whereraw(")
            || lc.contains("orwhereraw(")
            || lc.contains("selectraw(")
            || lc.contains("orderbyraw(")
            || lc.contains("havingraw(")
            || lc.contains("groupbyraw(")
            || lc.contains("db::raw(")
            || lc.contains("db::select(")
            || lc.contains("db::statement(")
            || lc.contains("db::unprepared("))
            && (lc.contains('$')
                || lc.contains(" . ")
                || lc.contains(".$")
                || lc.contains(". $")
                || lc.contains("${")
                || lc.contains(" + "));
        if is_laravel_raw_sql {
            let has_placeholder_binding = lc.contains('?') && lc.contains('[');
            push_sink(SinkClass::Sql, "laravel_raw_sql", has_placeholder_binding);
        } else if (lc.contains(".query(")
            || lc.contains(".raw(")
            || lc.contains("execute_sql")
            || lc.contains("cursor.execute(")
            || lc.contains("sql.unsafe("))
            && (lc.contains("${")
                || lc.contains("format!(")
                || lc.contains(" + ")
                || lc.contains("f\"")
                || lc.contains("raw"))
        {
            push_sink(SinkClass::Sql, "raw_sql_query", has_param_sql);
        }
        if lc.contains("command::new(")
            || lc.contains("child_process.exec")
            || lc.contains("execsync(")
            || lc.contains("subprocess.popen")
            || lc.contains("os.system(")
            || lc.contains("shell=true")
        {
            push_sink(SinkClass::Command, "process_exec", false);
        }
        if lc.contains("pickle.loads")
            || lc.contains("yaml.load(")
            || lc.contains("objectinputstream")
            || lc.contains("unserialize(")
        {
            let safe_yaml = lc.contains("safeloader");
            push_sink(SinkClass::Deserialization, "unsafe_deserialize", safe_yaml);
        }
        if lc.contains("readfile(")
            || lc.contains("readfilesync(")
            || lc.contains("fs::read")
            || lc.contains("send_file(")
            || lc.contains("open(") && lc.contains("req.")
        {
            push_sink(SinkClass::PathTraversal, "filesystem_read", has_path_canon);
        }
        if lc.contains("->file(")
            || lc.contains("->hasfile(")
            || lc.contains("->storeas(")
            || lc.contains("->move(")
            || lc.contains("getclientoriginalname")
            || lc.contains("getclientoriginalextension")
            || lc.contains("getclientmimetype")
            || lc.contains("excel::import")
            || lc.contains("excel::toarray")
            || lc.contains("excel::load")
            || lc.contains("phpspreadsheet")
            || lc.contains("ziparchive")
            || lc.contains("uploadedfile")
            || lc.contains("multer(")
            || lc.contains("multipartfile")
        {
            push_sink(
                SinkClass::FileUpload,
                "file_upload_or_import",
                has_upload_guard,
            );
        }
        if (lc.contains("reqwest::get")
            || lc.contains("axios.get(")
            || lc.contains("axios.post(")
            || lc.contains("requests.get(")
            || lc.contains("urllib.request")
            || lc.contains("fetch("))
            && (lc.contains("req.")
                || lc.contains("url")
                || lc.contains("target")
                || lc.contains("webhook"))
        {
            push_sink(SinkClass::Ssrf, "outbound_url_fetch", false);
        } else if lc.contains("image::make(")
            || lc.contains("guzzlehttp\\client")
            || lc.contains("new client(")
            || lc.contains("http::get(")
            || lc.contains("http::post(")
            || lc.contains("soapclient")
            || lc.contains("simplexmlelement")
            || lc.contains("loadxml(")
        {
            push_sink(SinkClass::Ssrf, "php_ssrf_or_xml_fetch", false);
        }
        if lc.contains("jwt.verify(")
            || lc.contains("jwt.decode(")
            || lc.contains("jsonwebtoken::decode")
        {
            let unverified = lc.contains("verify=false") || lc.contains("insecure_disable");
            push_sink(
                SinkClass::JwtVerify,
                "jwt_verify",
                !unverified && !lc.contains("\"\""),
            );
        }
        if lc.contains("eval(") || lc.contains("new function(") || lc.contains("vm.runin") {
            push_sink(SinkClass::RawEval, "dynamic_code_eval", false);
        }
        if lc.contains("v-html")
            || lc.contains(":inner-html.prop")
            || lc.contains("dangerouslysetinnerhtml")
            || lc.contains(".innerhtml")
            || lc.contains(".outerhtml")
            || lc.contains("document.write(")
            || lc.contains("insertadjacenthtml(")
            || (lc.contains("swal.fire(") && span_joined_lc.contains("html:"))
        {
            push_sink(SinkClass::XssDom, "dom_html_sink", has_dom_sanitize);
        }
    }
    sinks
}

fn index_single_source_file(rel_path: &str, lang: &str, text: &str) -> Vec<CodeSymbolNode> {
    let lines: Vec<&str> = text.lines().collect();
    if lines.is_empty() {
        return Vec::new();
    }

    // Collect explicit function declarations and route handler blocks.
    type SymbolAnchor = (usize, String, Option<(String, String)>);
    let mut anchors: Vec<SymbolAnchor> = Vec::new();
    let mut byte_to_line = Vec::with_capacity(lines.len());
    let mut acc = 0usize;
    for l in &lines {
        byte_to_line.push(acc);
        acc += l.len() + 1;
    }
    let line_for_byte = |b: usize| -> usize {
        match byte_to_line.binary_search(&b) {
            Ok(i) => i,
            Err(i) => i.saturating_sub(1),
        }
    };

    for cap in fn_decl_regex().captures_iter(text) {
        if let (Some(m0), Some(name_m)) = (cap.get(0), cap.get(1)) {
            let l_idx = line_for_byte(m0.start());
            anchors.push((l_idx, name_m.as_str().to_string(), None));
        }
    }
    for cap in route_decl_regex().captures_iter(text) {
        if let (Some(m0), Some(path_m)) = (cap.get(0), cap.get(3)) {
            let verb = cap
                .get(1)
                .or_else(|| cap.get(2))
                .map(|m| m.as_str().to_ascii_uppercase())
                .unwrap_or_else(|| "GET".into());
            let rpath = path_m.as_str().to_string();
            let l_idx = line_for_byte(m0.start());
            // Attach to a declaration on the next 1..=3 lines (e.g. `@GetMapping` above `def handler`)
            // or synthesize an inline route-handler symbol (`PATCH:/v1/projects/:id`).
            if let Some(existing) = anchors
                .iter_mut()
                .find(|(al, _, rb)| rb.is_none() && (*al >= l_idx && *al <= l_idx + 3))
            {
                existing.2 = Some((verb, rpath));
            } else {
                let slug: String = rpath
                    .chars()
                    .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                    .collect();
                let syn_name = format!(
                    "route_{}_{}",
                    verb.to_ascii_lowercase(),
                    slug.trim_matches('_')
                );
                anchors.push((l_idx, syn_name, Some((verb, rpath))));
            }
        }
    }

    if lang == "vue" {
        for (idx, line) in lines.iter().enumerate() {
            let trimmed = line.trim_start().to_ascii_lowercase();
            if trimmed.starts_with("<template") {
                anchors.push((idx, "<template>".into(), None));
            } else if trimmed.starts_with("<script") {
                anchors.push((idx, "<script>".into(), None));
            }
        }
    }

    anchors.sort_by_key(|a| a.0);
    anchors.dedup_by(|a, b| a.0 == b.0);

    if anchors.is_empty() {
        anchors.push((0, "<module>".into(), None));
    }

    let max_span_lines = if lang == "vue" { 400 } else { 200 };
    let mut nodes = Vec::with_capacity(anchors.len());
    for (i, (start_idx, sym_name, route_opt)) in anchors.iter().enumerate() {
        let next_start = anchors.get(i + 1).map(|a| a.0).unwrap_or(lines.len());
        let end_idx = next_start
            .saturating_sub(1)
            .max(*start_idx)
            .min(lines.len() - 1);
        let span_end = (end_idx + 1)
            .min(*start_idx + max_span_lines)
            .min(lines.len());
        let span_lines = &lines[*start_idx..span_end];

        let mut callees = BTreeSet::new();
        for l in span_lines {
            let trimmed = l.trim();
            if trimmed.starts_with("//") || trimmed.starts_with('#') {
                continue;
            }
            for cap in call_ident_regex().captures_iter(trimmed) {
                if let Some(m) = cap.get(1) {
                    let ident = m.as_str();
                    if ident != sym_name && !is_language_keyword(ident) && callees.len() < 48 {
                        callees.insert(ident.to_string());
                    }
                }
            }
        }

        let guards = detect_guards_in_span(span_lines);
        let start_1 = (*start_idx as u32) + 1;
        let end_1 = (span_end as u32).max(start_1);
        let sinks = detect_sinks_in_span(span_lines, start_1);

        nodes.push(CodeSymbolNode {
            id: format!("{rel_path}::{sym_name}"),
            name: sym_name.clone(),
            file_path: rel_path.to_string(),
            start_line: start_1,
            end_line: end_1,
            language: lang.to_string(),
            route_method: route_opt.as_ref().map(|(m, _)| m.clone()),
            route_path: route_opt.as_ref().map(|(_, p)| p.clone()),
            guards,
            callees,
            sinks,
        });
    }
    nodes
}

fn parse_external_sarif_file(path: &Path) -> Vec<ExternalSarifFlow> {
    let Ok(mut f) = open_nofollow_read(path) else {
        return Vec::new();
    };
    let mut raw = Vec::new();
    if f.by_ref()
        .take(2 * 1024 * 1024)
        .read_to_end(&mut raw)
        .is_err()
    {
        return Vec::new();
    }
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(&raw) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(runs) = val.get("runs").and_then(serde_json::Value::as_array) {
        for run in runs {
            let Some(results) = run.get("results").and_then(serde_json::Value::as_array) else {
                continue;
            };
            for res in results.iter().take(64) {
                let rule_id = res
                    .get("ruleId")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("sarif_rule")
                    .to_string();
                let msg = res
                    .pointer("/message/text")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let loc_uri = res
                    .pointer("/locations/0/physicalLocation/artifactLocation/uri")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("unknown");
                let loc_line = res
                    .pointer("/locations/0/physicalLocation/region/startLine")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(1);
                let sink_loc = format!("{loc_uri}:{loc_line}");
                let source_loc = res
                    .pointer("/codeFlows/0/threadFlows/0/locations/0/location/physicalLocation")
                    .map(|pl| {
                        let u = pl
                            .pointer("/artifactLocation/uri")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or(loc_uri);
                        let l = pl
                            .pointer("/region/startLine")
                            .and_then(serde_json::Value::as_u64)
                            .unwrap_or(loc_line);
                        format!("{u}:{l}")
                    })
                    .unwrap_or_else(|| sink_loc.clone());
                let rule_lc = format!("{rule_id} {msg}").to_ascii_lowercase();
                let sink_class = if rule_lc.contains("sql") {
                    Some(SinkClass::Sql)
                } else if rule_lc.contains("cmd") || rule_lc.contains("command") {
                    Some(SinkClass::Command)
                } else if rule_lc.contains("ssrf") {
                    Some(SinkClass::Ssrf)
                } else if rule_lc.contains("path") || rule_lc.contains("traversal") {
                    Some(SinkClass::PathTraversal)
                } else if rule_lc.contains("deser") {
                    Some(SinkClass::Deserialization)
                } else if rule_lc.contains("upload") || rule_lc.contains("zip") {
                    Some(SinkClass::FileUpload)
                } else if rule_lc.contains("xss")
                    || rule_lc.contains("innerhtml")
                    || rule_lc.contains("v-html")
                {
                    Some(SinkClass::XssDom)
                } else {
                    None
                };
                out.push(ExternalSarifFlow {
                    rule_id: sanitize_untrusted_code_line(&rule_id),
                    sink_class,
                    source_loc: sanitize_untrusted_code_line(&source_loc),
                    sink_loc: sanitize_untrusted_code_line(&sink_loc),
                    message: sanitize_untrusted_code_line(&msg),
                });
            }
        }
    }
    out
}

fn read_bounded_code_excerpt(
    repo_root: &Path,
    rel_path: &str,
    start_line: u32,
    end_line: u32,
) -> String {
    if rel_path.contains("..") {
        return String::new();
    }
    let full = repo_root.join(rel_path);
    let Ok(canon) = fs::canonicalize(&full) else {
        return String::new();
    };
    if !canon.starts_with(repo_root) {
        return String::new();
    }
    let Ok(mut f) = open_nofollow_read(&canon) else {
        return String::new();
    };
    let mut txt = String::new();
    if f.by_ref()
        .take(MAX_CODE_GRAPH_SINGLE_FILE_BYTES)
        .read_to_string(&mut txt)
        .is_err()
    {
        return String::new();
    }
    let s = (start_line.saturating_sub(1)) as usize;
    let e = (end_line as usize).min(s + 12);
    let mut excerpt_lines = Vec::new();
    for (idx, line) in txt
        .lines()
        .enumerate()
        .skip(s)
        .take(e.saturating_sub(s).max(1))
    {
        excerpt_lines.push(format!(
            "L{}: {}",
            idx + 1,
            sanitize_untrusted_code_line(line)
        ));
    }
    format!(
        "<untrusted_repo_slice file=\"{}\">\n{}\n</untrusted_repo_slice>",
        sanitize_untrusted_code_line(rel_path),
        excerpt_lines.join("\n")
    )
}

fn enforce_bounded_json_slice(mut val: serde_json::Value) -> serde_json::Value {
    let encoded = serde_json::to_string(&val).unwrap_or_default();
    if encoded.len() <= MAX_CODE_GRAPH_OUTPUT_BYTES {
        return val;
    }
    for key in ["results", "paths", "anomalies", "chain"] {
        loop {
            let cur_len = val
                .get(key)
                .and_then(serde_json::Value::as_array)
                .map_or(0, Vec::len);
            if cur_len == 0 {
                break;
            }
            if let Some(obj) = val.as_object_mut() {
                if let Some(arr) = obj.get_mut(key).and_then(serde_json::Value::as_array_mut) {
                    arr.pop();
                }
                obj.insert("truncated_to_4kib_cap".into(), serde_json::json!(true));
            }
            if serde_json::to_string(&val)
                .map(|s| s.len() <= MAX_CODE_GRAPH_OUTPUT_BYTES)
                .unwrap_or(true)
            {
                return val;
            }
        }
    }
    val
}

impl RuntimeBroker {
    fn resolve_authorized_repo_target(
        &self,
        state: &CaseState,
        requested_id: Option<&str>,
    ) -> Result<(String, PathBuf)> {
        let mut repos: Vec<(String, PathBuf)> = Vec::new();
        for (tid, spec) in &state.targets {
            if let TargetSpec::RepoPath { path, .. } = spec {
                let p = PathBuf::from(path);
                if let Ok(meta) = fs::symlink_metadata(&p)
                    && !meta.file_type().is_symlink()
                    && meta.file_type().is_dir()
                    && let Ok(canon) = fs::canonicalize(&p)
                {
                    repos.push((tid.clone(), canon));
                }
            }
        }
        if repos.is_empty() {
            return Err(RuntimeError::Denied(
                "code_graph_query requires an authorized `TargetSpec::RepoPath` target in Case Scope"
                    .into(),
            ));
        }
        if let Some(want) = requested_id.map(str::trim).filter(|s| !s.is_empty()) {
            repos
                .into_iter()
                .find(|(tid, _)| tid == want || tid.strip_prefix("repo:") == Some(want))
                .ok_or_else(|| {
                    RuntimeError::Denied(format!(
                        "repo_target_id '{want}' is not an authorized RepoPath target"
                    ))
                })
        } else {
            Ok(repos.remove(0))
        }
    }

    pub fn load_or_build_code_graph(
        &self,
        state: &CaseState,
        repo_target_id: Option<&str>,
    ) -> Result<(CachedCodeGraph, PathBuf)> {
        let (tid, canon_root) = self.resolve_authorized_repo_target(state, repo_target_id)?;
        let mut manifest_files = Vec::new();
        let mut sarif_files = Vec::new();
        collect_repo_files_nofollow(
            &canon_root,
            &canon_root,
            "",
            &mut manifest_files,
            &mut sarif_files,
        );

        let index_dir = self.store().directory().join("index");
        let _ = fs::create_dir_all(&index_dir);
        let repo_sarif_name = format!(
            "sast_{}.sarif",
            tid.strip_prefix("repo:").unwrap_or(&tid).replace(':', "_")
        );
        for extra_sarif in [
            "semgrep.sarif",
            "codeql.sarif",
            "cpg_findings.json",
            repo_sarif_name.as_str(),
        ] {
            let p = index_dir.join(extra_sarif);
            if let Ok(m) = fs::symlink_metadata(&p)
                && !m.file_type().is_symlink()
                && m.file_type().is_file()
                && let Ok(c) = fs::canonicalize(&p)
            {
                sarif_files.push(c);
            }
        }

        let mut hasher = blake3::Hasher::new();
        hasher.update(b"holmes-v4.6.8-code-graph-v2\0");
        hasher.update(tid.as_bytes());
        for (rel, _, len, secs, nanos) in &manifest_files {
            hasher.update(rel.as_bytes());
            hasher.update(&len.to_le_bytes());
            hasher.update(&secs.to_le_bytes());
            hasher.update(&nanos.to_le_bytes());
        }
        for sf in &sarif_files {
            hasher.update(sf.to_string_lossy().as_bytes());
        }
        let manifest_digest = hasher.finalize().to_hex().to_string();

        let cache_file = index_dir.join(format!("code_graph_{}.json", tid.replace(':', "_")));
        if let Ok(meta) = fs::symlink_metadata(&cache_file)
            && !meta.file_type().is_symlink()
            && meta.file_type().is_file()
            && let Ok(mut f) = open_nofollow_read(&cache_file)
        {
            let mut buf = Vec::new();
            if f.by_ref()
                .take(16 * 1024 * 1024)
                .read_to_end(&mut buf)
                .is_ok()
                && let Ok(cached) = serde_json::from_slice::<CachedCodeGraph>(&buf)
                && cached.manifest_digest == manifest_digest
            {
                return Ok((cached, canon_root));
            }
        }

        let mut symbols = Vec::new();
        for (rel, canon_file, _, _, _) in &manifest_files {
            let Some(lang) = detect_language(canon_file) else {
                continue;
            };
            let Ok(mut f) = open_nofollow_read(canon_file) else {
                continue;
            };
            let mut text = String::new();
            if f.by_ref()
                .take(MAX_CODE_GRAPH_SINGLE_FILE_BYTES)
                .read_to_string(&mut text)
                .is_ok()
            {
                symbols.extend(index_single_source_file(rel, lang, &text));
            }
        }

        let mut external_sarif_flows = Vec::new();
        for sf in &sarif_files {
            external_sarif_flows.extend(parse_external_sarif_file(sf));
        }

        let graph = CachedCodeGraph {
            repo_target_id: tid,
            manifest_digest,
            files_indexed: manifest_files.len(),
            symbols,
            external_sarif_flows,
        };
        if let Ok(bytes) = serde_json::to_vec(&graph) {
            let _ = fs::write(&cache_file, bytes);
        }
        Ok((graph, canon_root))
    }

    pub fn query_code_graph(
        &self,
        actor: ActorRole,
        actor_id: &str,
        intent_id: Option<String>,
        req: CodeGraphQueryRequest,
    ) -> Result<serde_json::Value> {
        let started = now_ms();
        let state = self.ensure_runnable(actor)?;
        let (graph, repo_root) =
            self.load_or_build_code_graph(&state, req.repo_target_id.as_deref())?;

        let action = req.action.trim().to_ascii_lowercase();
        let raw_out = match action.as_str() {
            "call_chain_slice" => {
                let target_sym = req
                    .symbol
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        RuntimeError::Denied("call_chain_slice requires non-empty `symbol`".into())
                    })?;
                let max_depth = req.max_depth.unwrap_or(3).clamp(1, 4);
                let dir = req
                    .direction
                    .as_deref()
                    .unwrap_or("both")
                    .trim()
                    .to_ascii_lowercase();

                let mut by_name: BTreeMap<&str, Vec<&CodeSymbolNode>> = BTreeMap::new();
                let mut callers_of: BTreeMap<&str, Vec<&CodeSymbolNode>> = BTreeMap::new();
                for node in &graph.symbols {
                    by_name.entry(node.name.as_str()).or_default().push(node);
                    for cal in &node.callees {
                        callers_of.entry(cal.as_str()).or_default().push(node);
                    }
                }

                let mut queue: VecDeque<(&CodeSymbolNode, usize, &'static str)> = VecDeque::new();
                let mut visited: BTreeSet<&str> = BTreeSet::new();
                for node in &graph.symbols {
                    if (node.name == target_sym
                        || node.id.ends_with(&format!("::{target_sym}"))
                        || node.name.contains(target_sym))
                        && visited.insert(node.id.as_str())
                    {
                        queue.push_back((node, 0, "root"));
                    }
                }

                let mut chain = Vec::new();
                while let Some((node, depth, rel)) = queue.pop_front() {
                    if chain.len() >= 10 {
                        break;
                    }
                    let slice = if depth <= 1 {
                        Some(read_bounded_code_excerpt(
                            &repo_root,
                            &node.file_path,
                            node.start_line,
                            node.end_line,
                        ))
                    } else {
                        None
                    };
                    chain.push(serde_json::json!({
                        "symbol": node.id,
                        "relation": rel,
                        "depth": depth,
                        "location": format!("{}:{}-{}", node.file_path, node.start_line, node.end_line),
                        "route": node.route_method.as_ref().zip(node.route_path.as_ref()).map(|(m, p)| format!("{m} {p}")),
                        "guards": node.guards,
                        "sinks": node.sinks,
                        "slice": slice,
                    }));
                    if depth < max_depth {
                        if dir != "callers" {
                            for cal_name in &node.callees {
                                if let Some(targets) = by_name.get(cal_name.as_str()) {
                                    for t in targets {
                                        if visited.insert(t.id.as_str()) {
                                            queue.push_back((t, depth + 1, "callee"));
                                        }
                                    }
                                }
                            }
                        }
                        if dir != "callees"
                            && let Some(callers) = callers_of.get(node.name.as_str())
                        {
                            for c in callers {
                                if visited.insert(c.id.as_str()) {
                                    queue.push_back((c, depth + 1, "caller"));
                                }
                            }
                        }
                    }
                }

                serde_json::json!({
                    "action": "call_chain_slice",
                    "repo_target_id": graph.repo_target_id,
                    "files_indexed": graph.files_indexed,
                    "chain": chain,
                })
            }

            "source_to_sink_paths" => {
                let want_sink = SinkClass::parse_opt(req.sink_class.as_deref());
                let entry_pat = req
                    .entry_pattern
                    .as_deref()
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty());

                let mut by_name: BTreeMap<&str, Vec<&CodeSymbolNode>> = BTreeMap::new();
                for node in &graph.symbols {
                    by_name.entry(node.name.as_str()).or_default().push(node);
                }

                let mut paths = Vec::new();
                for start in &graph.symbols {
                    let is_entry = start.route_path.is_some()
                        || entry_pat.as_ref().is_some_and(|p| {
                            start.name.to_ascii_lowercase().contains(p)
                                || start.file_path.to_ascii_lowercase().contains(p)
                        });
                    if !is_entry {
                        continue;
                    }
                    if let Some(ref pat) = entry_pat {
                        let hay = format!(
                            "{} {} {}",
                            start.id,
                            start.route_method.as_deref().unwrap_or(""),
                            start.route_path.as_deref().unwrap_or("")
                        )
                        .to_ascii_lowercase();
                        if !hay.contains(pat) {
                            continue;
                        }
                    }

                    // BFS up to depth 4 from `start` to any symbol carrying a matching `SinkOccurrence`.
                    let mut q: VecDeque<(&CodeSymbolNode, Vec<String>)> = VecDeque::new();
                    let mut seen: BTreeSet<&str> = BTreeSet::from([start.id.as_str()]);
                    q.push_back((start, vec![start.id.clone()]));

                    while let Some((cur, hop_ids)) = q.pop_front() {
                        for sink in &cur.sinks {
                            if want_sink.is_none_or(|w| w == sink.class) && paths.len() < 10 {
                                paths.push(serde_json::json!({
                                    "entry": start.id,
                                    "route": start.route_method.as_ref().zip(start.route_path.as_ref()).map(|(m, p)| format!("{m} {p}")),
                                    "sink_class": sink.class.as_str(),
                                    "sink_location": format!("{}:{}", cur.file_path, sink.line),
                                    "sanitized_nearby": sink.sanitized_nearby,
                                    "hops": hop_ids,
                                    "sink_slice": read_bounded_code_excerpt(&repo_root, &cur.file_path, sink.line.saturating_sub(2).max(1), sink.line + 3),
                                }));
                            }
                        }
                        if hop_ids.len() <= 4 {
                            for cal in &cur.callees {
                                if let Some(nexts) = by_name.get(cal.as_str()) {
                                    for nx in nexts {
                                        if seen.insert(nx.id.as_str()) {
                                            let mut next_hops = hop_ids.clone();
                                            next_hops.push(nx.id.clone());
                                            q.push_back((nx, next_hops));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                // Prefer unsanitized paths first, and append matching external SARIF/CPG flows.
                paths.sort_by_key(|p| {
                    p.get("sanitized_nearby")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false)
                });
                for sf in &graph.external_sarif_flows {
                    if want_sink.is_none_or(|w| sf.sink_class == Some(w)) && paths.len() < 10 {
                        paths.push(serde_json::json!({
                            "source": "external_sarif_cpg",
                            "rule_id": sf.rule_id,
                            "sink_class": sf.sink_class.map(SinkClass::as_str),
                            "entry": sf.source_loc,
                            "sink_location": sf.sink_loc,
                            "sanitized_nearby": false,
                            "message": sf.message,
                        }));
                    }
                }

                serde_json::json!({
                    "action": "source_to_sink_paths",
                    "repo_target_id": graph.repo_target_id,
                    "files_indexed": graph.files_indexed,
                    "paths": paths,
                })
            }

            "sibling_guard_anomaly" => {
                let filter_mod = req
                    .router_or_module
                    .as_deref()
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty());

                let mut by_family: BTreeMap<String, Vec<&CodeSymbolNode>> = BTreeMap::new();
                for node in &graph.symbols {
                    let (Some(_m), Some(rpath)) = (&node.route_method, &node.route_path) else {
                        continue;
                    };
                    if let Some(ref fm) = filter_mod
                        && !node.file_path.to_ascii_lowercase().contains(fm)
                        && !rpath.to_ascii_lowercase().contains(fm)
                    {
                        continue;
                    }
                    let prefix = rpath
                        .split('/')
                        .filter(|s| !s.is_empty())
                        .take(2)
                        .collect::<Vec<_>>()
                        .join("/");
                    let family_key = format!("{}::/{prefix}", node.file_path);
                    by_family.entry(family_key).or_default().push(node);
                }

                let mut anomalies = Vec::new();
                for (family, handlers) in by_family {
                    if handlers.len() < 2 {
                        continue;
                    }
                    let mut guard_counts: BTreeMap<&str, usize> = BTreeMap::new();
                    for h in &handlers {
                        for g in &h.guards {
                            *guard_counts.entry(g.as_str()).or_insert(0) += 1;
                        }
                    }
                    for (guard_name, count) in guard_counts {
                        // Peer majority rule: >= 2 siblings (and >= 50% of the route group) enforce `guard_name`,
                        // while >= 1 sibling omits it!
                        if count >= 2 && count < handlers.len() && count * 2 >= handlers.len() {
                            for outlier in
                                handlers.iter().filter(|h| !h.guards.contains(guard_name))
                            {
                                if anomalies.len() >= 10 {
                                    break;
                                }
                                anomalies.push(serde_json::json!({
                                    "route_family": family,
                                    "missing_guard": guard_name,
                                    "peer_enforced_ratio": format!("{count}/{}", handlers.len()),
                                    "outlier_symbol": outlier.id,
                                    "outlier_route": format!(
                                        "{} {}",
                                        outlier.route_method.as_deref().unwrap_or("GET"),
                                        outlier.route_path.as_deref().unwrap_or("/")
                                    ),
                                    "location": format!(
                                        "{}:{}-{}",
                                        outlier.file_path, outlier.start_line, outlier.end_line
                                    ),
                                    "slice": read_bounded_code_excerpt(
                                        &repo_root,
                                        &outlier.file_path,
                                        outlier.start_line,
                                        outlier.end_line,
                                    ),
                                }));
                            }
                        }
                    }
                }

                serde_json::json!({
                    "action": "sibling_guard_anomaly",
                    "repo_target_id": graph.repo_target_id,
                    "files_indexed": graph.files_indexed,
                    "anomalies": anomalies,
                })
            }

            other => {
                return Err(RuntimeError::Denied(format!(
                    "unsupported code_graph_query action '{other}' (expected 'call_chain_slice', 'source_to_sink_paths', or 'sibling_guard_anomaly')"
                )));
            }
        };

        let bounded = enforce_bounded_json_slice(raw_out);
        let _ = self.record_execution_attributed(ExecutionRecord {
            id: format!("exec-{}", &Uuid::new_v4().simple().to_string()[..12]),
            actor,
            actor_id: actor_id.to_string(),
            tool: "code_graph_query".into(),
            target: Some(graph.repo_target_id.clone()),
            args_preview: format!("code_graph_query({action})"),
            status: ExecutionStatus::Succeeded,
            exit_code: Some(0),
            artifact_hashes: BTreeSet::new(),
            started_at_ms: started,
            finished_at_ms: Some(now_ms()),
            intent_id,
            error: None,
            endpoint: None,
            intel_usage: None,
            denial_kind: None,
            attempt_id: None,
            capability_receipts: Vec::new(),
        });
        Ok(bounded)
    }
}
