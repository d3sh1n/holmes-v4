use std::collections::BTreeSet;
use std::net::IpAddr;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

use super::endpoint::segment_is_identifier;
use super::hypergraph::percent_decode_lossy;
use crate::{Result, ensure, valid_text};

/// Maximum active (non-tombstoned) fixtures retained per `(entity_type, owner_role)` bucket (Rule 7).
pub const MAX_ACTIVE_FIXTURES_PER_ENTITY_ROLE: usize = 8;

/// Controlled entity fixture harvested from verified `on_wire` responses (`DomainFixtureBag`).
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct DomainFixture {
    pub entity_type: String,
    pub id_value: String,
    pub owner_role: String,
    #[serde(default)]
    pub created_by_holmes: bool,
    #[serde(default)]
    pub verified: bool,
    #[serde(default)]
    pub tombstoned: bool,
    #[serde(default)]
    pub credential_epoch: u64,
}

impl DomainFixture {
    pub fn validate(&self) -> Result<()> {
        ensure(
            valid_text(&self.entity_type, 64),
            "domain fixture entity_type is invalid",
        )?;
        ensure(
            valid_text(&self.id_value, 128),
            "domain fixture id_value is invalid",
        )?;
        ensure(
            valid_text(&self.owner_role, 64),
            "domain fixture owner_role is invalid",
        )?;
        Ok(())
    }
}

/// 8-Rule deterministic entity fixture & internal-host harvester (`DomainFixtureBag`).
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct DomainFixtureBag {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fixtures: Vec<DomainFixture>,
    /// Internal URLs/hostnames harvested from config/metadata responses for `G7` `OutboundUrlFetch`.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub internal_target_candidates: BTreeSet<String>,
    /// Public anonymous callsites harvested from JS bundles (`attaches_credentials == false`, Rule 7).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub anonymous_public_callsites: BTreeSet<String>,
}

impl DomainFixtureBag {
    pub fn is_empty(&self) -> bool {
        self.fixtures.is_empty()
            && self.internal_target_candidates.is_empty()
            && self.anonymous_public_callsites.is_empty()
    }

    pub fn active_fixtures(&self) -> impl Iterator<Item = &DomainFixture> {
        self.fixtures.iter().filter(|f| !f.tombstoned)
    }

    pub fn verified_fixtures(&self) -> impl Iterator<Item = &DomainFixture> {
        self.fixtures.iter().filter(|f| !f.tombstoned && f.verified)
    }

    pub fn record_js_callsite(&mut self, path_template: &str, attaches_credentials: bool) {
        if !attaches_credentials {
            let trimmed = path_template.trim();
            if !trimmed.is_empty() && self.anonymous_public_callsites.len() < 256 {
                self.anonymous_public_callsites.insert(trimmed.to_string());
            }
        }
    }

    /// Rule 6: Write/mutation requests targeting an active fixture ID in `path` are pre-authorized
    /// when `created_by_holmes == true` OR `vault_test_roles` contains `fixture.owner_role`.
    pub fn is_write_target_preauthorized(
        &self,
        path: &str,
        vault_test_roles: &BTreeSet<String>,
    ) -> bool {
        let tokens = extract_path_and_query_tokens(path);
        if tokens.is_empty() {
            return false;
        }
        self.fixtures.iter().any(|fixture| {
            !fixture.tombstoned
                && tokens.iter().any(|tok| tok == &fixture.id_value)
                && (fixture.created_by_holmes
                    || vault_test_roles.contains(&fixture.owner_role)
                    || vault_test_roles
                        .iter()
                        .any(|r| r.eq_ignore_ascii_case(&fixture.owner_role)))
        })
    }

    /// Rule 8: Mark matching active fixtures as `tombstoned = true` on `DELETE` `2xx` / `204`.
    pub fn mark_deleted_on_path(&mut self, path: &str) -> usize {
        let tokens = extract_path_and_query_tokens(path);
        if tokens.is_empty() {
            return 0;
        }
        let (path_entity, _) = infer_path_entity_and_detail_id(path);
        let mut count = 0usize;
        for fixture in &mut self.fixtures {
            if !fixture.tombstoned
                && tokens.iter().any(|tok| tok == &fixture.id_value)
                && (path_entity == "resource" || fixture.entity_type == path_entity)
            {
                fixture.tombstoned = true;
                count += 1;
            }
        }
        if count == 0 {
            for fixture in &mut self.fixtures {
                if !fixture.tombstoned && tokens.iter().any(|tok| tok == &fixture.id_value) {
                    fixture.tombstoned = true;
                    count += 1;
                }
            }
        }
        count
    }

    /// Upsert a single validated `DomainFixture` enforcing Rule 7 (cap 8 active per `(entity_type, owner_role)`).
    pub fn upsert_fixture(&mut self, incoming: DomainFixture) {
        let entity = normalize_entity_name(&incoming.entity_type);
        let id_val = incoming.id_value.trim().to_string();
        let owner = incoming.owner_role.trim().to_string();
        if entity.is_empty() || id_val.is_empty() || owner.is_empty() {
            return;
        }
        if let Some(pos) = self.fixtures.iter().position(|f| {
            f.entity_type == entity
                && f.id_value == id_val
                && f.owner_role.eq_ignore_ascii_case(&owner)
        }) {
            let mut updated = self.fixtures.remove(pos);
            updated.created_by_holmes |= incoming.created_by_holmes;
            updated.verified |= incoming.verified;
            if incoming.tombstoned {
                updated.tombstoned = true;
            } else if incoming.created_by_holmes {
                updated.tombstoned = false;
            }
            updated.credential_epoch = updated.credential_epoch.max(incoming.credential_epoch);
            self.fixtures.push(updated);
            return;
        }

        if !incoming.tombstoned {
            let active_indices: Vec<usize> = self
                .fixtures
                .iter()
                .enumerate()
                .filter(|(_, f)| {
                    !f.tombstoned
                        && f.entity_type == entity
                        && f.owner_role.eq_ignore_ascii_case(&owner)
                })
                .map(|(idx, _)| idx)
                .collect();
            if active_indices.len() >= MAX_ACTIVE_FIXTURES_PER_ENTITY_ROLE {
                let evict_idx = active_indices
                    .iter()
                    .copied()
                    .find(|&idx| !self.fixtures[idx].verified)
                    .unwrap_or(active_indices[0]);
                self.fixtures.remove(evict_idx);
            }
        }

        if self.fixtures.len() >= 1024
            && let Some(tomb_idx) = self.fixtures.iter().position(|f| f.tombstoned)
        {
            self.fixtures.remove(tomb_idx);
        }

        self.fixtures.push(DomainFixture {
            entity_type: entity,
            id_value: id_val,
            owner_role: owner,
            created_by_holmes: incoming.created_by_holmes,
            verified: incoming.verified,
            tombstoned: incoming.tombstoned,
            credential_epoch: incoming.credential_epoch,
        });
    }

    /// Deterministically harvest entity fixtures and internal target URLs/hosts from a `2xx` JSON response
    /// following all 8 `DomainFixtureBag` rules.
    #[allow(clippy::too_many_arguments)]
    pub fn harvest_from_json_response(
        &mut self,
        origin: &str,
        path: &str,
        method: &str,
        role: &str,
        is_write_creation: bool,
        json_body: &str,
        credential_epoch: u64,
    ) -> Vec<DomainFixture> {
        let method_up = method.trim().to_ascii_uppercase();
        if method_up == "DELETE" {
            self.mark_deleted_on_path(path);
            return Vec::new();
        }

        let owner_role = if role.trim().is_empty() {
            "none".to_string()
        } else {
            role.trim().to_string()
        };
        let (path_entity, path_detail_id) = infer_path_entity_and_detail_id(path);
        let path_is_single_entity_detail = path_detail_id.is_some();

        // Rule 5: Subsequent `200 GET /{entity}/{id}` promotes matching candidate fixture to `verified = true`.
        if method_up == "GET"
            && let Some(ref detail_id) = path_detail_id
        {
            for existing in &mut self.fixtures {
                if !existing.tombstoned
                    && existing.id_value == *detail_id
                    && (path_entity == "resource" || existing.entity_type == path_entity)
                {
                    existing.verified = true;
                }
            }
        }

        let trimmed = json_body.trim();
        if trimmed.is_empty() || trimmed.len() > 512 * 1024 {
            return Vec::new();
        }
        let Ok(root_val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
            return Vec::new();
        };

        let mut harvested = Vec::new();
        let mut ctx = FixtureHarvestCtx {
            origin,
            path_entity: &path_entity,
            path_is_single_entity_detail,
            method_is_get: method_up == "GET",
            is_write_creation,
            owner_role: &owner_role,
            credential_epoch,
        };
        walk_json_for_fixtures(
            &root_val,
            None,
            false,
            None,
            0,
            &mut ctx,
            &mut harvested,
            &mut self.internal_target_candidates,
        );

        for item in &harvested {
            self.upsert_fixture(item.clone());
        }
        harvested
    }
}

struct FixtureHarvestCtx<'a> {
    origin: &'a str,
    path_entity: &'a str,
    path_is_single_entity_detail: bool,
    method_is_get: bool,
    is_write_creation: bool,
    owner_role: &'a str,
    credential_epoch: u64,
}

fn extract_path_and_query_tokens(path: &str) -> Vec<String> {
    let no_frag = path.split_once('#').map(|(h, _)| h).unwrap_or(path);
    let (path_part, query_opt) = match no_frag.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (no_frag, None),
    };
    let mut out = Vec::new();
    for seg in path_part.split('/') {
        let s = seg.trim();
        if s.is_empty() {
            continue;
        }
        out.push(s.to_string());
        if let Some((stem, ext)) = s.rsplit_once('.')
            && !stem.is_empty()
            && matches!(ext, "json" | "xml" | "html" | "pdf" | "csv")
        {
            out.push(stem.to_string());
        }
    }
    if let Some(q) = query_opt {
        for pair in q.split('&') {
            if let Some((_, rv)) = pair.split_once('=') {
                let v = percent_decode_lossy(rv);
                let vt = v.trim();
                if !vt.is_empty() {
                    out.push(vt.to_string());
                }
            }
        }
    }
    out
}

fn singularize_noun(raw: &str) -> String {
    let lc = raw.trim().to_ascii_lowercase();
    if lc.is_empty() {
        return String::new();
    }
    if let Some(stem) = lc.strip_suffix("ies")
        && !stem.is_empty()
    {
        return format!("{stem}y");
    }
    if let Some(stem) = lc.strip_suffix("sses")
        && !stem.is_empty()
    {
        return format!("{stem}ss");
    }
    if (lc.ends_with("ches") || lc.ends_with("shes") || lc.ends_with("xes") || lc.ends_with("zes"))
        && lc.len() > 4
    {
        return lc[..lc.len() - 2].to_string();
    }
    if lc.ends_with("ses") && lc.len() > 4 && !lc.ends_with("uses") {
        return lc[..lc.len() - 2].to_string();
    }
    if lc.ends_with('s')
        && !lc.ends_with("ss")
        && !lc.ends_with("us")
        && !lc.ends_with("is")
        && lc.len() > 2
    {
        return lc[..lc.len() - 1].to_string();
    }
    lc
}

fn camel_to_snake(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 4);
    let mut prev_lower_or_digit = false;
    for ch in raw.chars() {
        if ch.is_ascii_uppercase() {
            if prev_lower_or_digit && !out.ends_with('_') {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
            prev_lower_or_digit = false;
        } else if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_lower_or_digit = ch.is_ascii_lowercase() || ch.is_ascii_digit();
        } else if matches!(ch, '_' | '-') && !out.is_empty() && !out.ends_with('_') {
            out.push('_');
            prev_lower_or_digit = false;
        }
    }
    out.trim_matches('_').to_string()
}

fn normalize_entity_name(raw: &str) -> String {
    let snake = camel_to_snake(raw);
    if snake.is_empty() {
        return "resource".to_string();
    }
    singularize_noun(&snake)
}

fn is_api_boilerplate_segment(seg_lc: &str) -> bool {
    matches!(
        seg_lc,
        "api"
            | "rest"
            | "rpc"
            | "graphql"
            | "gateway"
            | "web"
            | "app"
            | "public"
            | "private"
            | "internal"
            | "external"
            | "detail"
            | "details"
            | "info"
            | "list"
            | "create"
            | "update"
            | "delete"
            | "remove"
            | "cancel"
            | "lock"
            | "apply"
    ) || (seg_lc.starts_with('v')
        && seg_lc.len() <= 4
        && seg_lc[1..].bytes().all(|b| b.is_ascii_digit()))
}

fn looks_like_path_detail_id(seg: &str) -> bool {
    if seg.is_empty() {
        return false;
    }
    let lc = seg.to_ascii_lowercase();
    if is_api_boilerplate_segment(&lc) {
        return false;
    }
    if segment_is_identifier(seg) {
        return true;
    }
    // Also recognize hyphen/underscore-prefixed handles with digits like `chk-9001` or `ord_1001`.
    seg.len() <= 64
        && seg.bytes().any(|b| b.is_ascii_digit())
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn infer_path_entity_and_detail_id(path: &str) -> (String, Option<String>) {
    let no_frag = path.split_once('#').map(|(h, _)| h).unwrap_or(path);
    let path_only = no_frag.split_once('?').map(|(p, _)| p).unwrap_or(no_frag);
    let segs: Vec<&str> = path_only
        .split('/')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if segs.is_empty() {
        return ("resource".to_string(), None);
    }
    let last = segs[segs.len() - 1];
    let detail_id = if looks_like_path_detail_id(last) {
        Some(last.to_string())
    } else {
        None
    };
    for seg in segs.iter().rev() {
        if looks_like_path_detail_id(seg) {
            continue;
        }
        let lc = seg.to_ascii_lowercase();
        if is_api_boilerplate_segment(&lc) {
            continue;
        }
        let ent = normalize_entity_name(seg);
        if !ent.is_empty() {
            return (ent, detail_id);
        }
    }
    ("resource".to_string(), detail_id)
}

/// Rule 2: Hard blacklist of scalar metadata keys that must NEVER be harvested as entity IDs.
fn is_blacklisted_fixture_scalar_key(key: &str) -> bool {
    let snake = camel_to_snake(key);
    if snake.is_empty() {
        return true;
    }
    if snake.contains("time") || snake.ends_with("_at") {
        return true;
    }
    matches!(
        snake.as_str(),
        "code"
            | "errcode"
            | "err_code"
            | "error_code"
            | "errno"
            | "status"
            | "status_code"
            | "http_status"
            | "total"
            | "total_count"
            | "total_pages"
            | "count"
            | "page"
            | "page_no"
            | "pageno"
            | "page_num"
            | "pagenum"
            | "per_page"
            | "size"
            | "page_size"
            | "pagesize"
            | "limit"
            | "offset"
            | "cursor"
            | "version"
            | "ver"
            | "seq"
            | "port"
            | "ttl"
            | "expires_in"
            | "age"
            | "amount"
            | "price"
            | "balance"
            | "fee"
            | "rate"
            | "score"
            | "ok"
            | "success"
            | "msg"
            | "message"
            | "error"
            | "reason"
            | "trace_id"
            | "request_id"
            | "req_id"
            | "span_id"
            | "correlation_id"
    )
}

fn is_generic_envelope_container_key(key: &str) -> bool {
    let lc = camel_to_snake(key);
    matches!(
        lc.as_str(),
        "data"
            | "result"
            | "results"
            | "items"
            | "list"
            | "records"
            | "rows"
            | "nodes"
            | "edges"
            | "content"
            | "payload"
            | "body"
            | "response"
    )
}

fn is_non_entity_container_key(key: &str) -> bool {
    let lc = camel_to_snake(key);
    matches!(
        lc.as_str(),
        "meta" | "metadata" | "pagination" | "page_info" | "error" | "errors" | "headers" | "debug"
    )
}

/// Extract explicit entity prefix from `*_id`, `*Id`, or `uuid` keys (Rule 1 & 2).
fn extract_explicit_entity_id_key(key: &str, fallback_entity: &str) -> Option<String> {
    let trimmed = key.trim();
    if trimmed.eq_ignore_ascii_case("uuid") {
        return Some(fallback_entity.to_string());
    }
    let snake = camel_to_snake(trimmed);
    if let Some(prefix) = snake.strip_suffix("_id")
        && !prefix.is_empty()
        && !matches!(
            prefix,
            "trace" | "request" | "req" | "span" | "correlation" | "app" | "client" | "chain"
        )
    {
        return Some(singularize_noun(prefix));
    }
    if let Some(prefix) = snake.strip_suffix("_uuid")
        && !prefix.is_empty()
    {
        return Some(singularize_noun(prefix));
    }
    None
}

/// Rule 3: Accept positive integer IDs (`> 0`, e.g. `"1001"`, `"1002"`, `"7"`) with NO minimum
/// string length, and non-empty opaque handle strings; reject `""`, `"0"`, `"-1"`, `"null"`, `"true"`, `"false"`.
fn parse_valid_fixture_id(val: &serde_json::Value) -> Option<String> {
    match val {
        serde_json::Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                (u > 0).then(|| u.to_string())
            } else if let Some(i) = n.as_i64() {
                (i > 0).then(|| i.to_string())
            } else {
                None
            }
        }
        serde_json::Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty()
                || trimmed.len() > 128
                || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
            {
                return None;
            }
            let lc = trimmed.to_ascii_lowercase();
            if matches!(
                lc.as_str(),
                "null"
                    | "none"
                    | "nil"
                    | "undefined"
                    | "true"
                    | "false"
                    | "nan"
                    | "ok"
                    | "error"
                    | "fail"
                    | "failed"
                    | "denied"
                    | "forbidden"
                    | "unauthorized"
            ) {
                return None;
            }
            let num_check = trimmed.strip_prefix('+').unwrap_or(trimmed);
            if trimmed.starts_with('-') && trimmed[1..].bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            if !num_check.is_empty() && num_check.bytes().all(|b| b.is_ascii_digit()) {
                let parsed = num_check.parse::<u128>().ok()?;
                return (parsed > 0).then(|| parsed.to_string());
            }
            Some(trimmed.to_string())
        }
        _ => None,
    }
}

fn is_internal_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || (v4.octets()[0] == 100 && (64..=127).contains(&v4.octets()[1]))
                || v4.octets()[0] == 0
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local() || v6.is_unspecified(),
    }
}

fn is_internal_hostname(host: &str) -> bool {
    let h = host
        .trim()
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if h.is_empty() {
        return false;
    }
    if let Ok(ip) = h.parse::<IpAddr>() {
        return is_internal_ip(ip);
    }
    h == "localhost"
        || h.ends_with(".localhost")
        || h.ends_with(".internal")
        || h.ends_with(".local")
        || h.ends_with(".svc")
        || h.ends_with(".cluster.local")
        || h.ends_with(".intranet")
        || h.ends_with(".corp")
        || h.ends_with(".lan")
        || !h.contains('.')
}

fn maybe_harvest_internal_target(
    origin: &str,
    parent_key: Option<&str>,
    raw_val: &str,
    candidates: &mut BTreeSet<String>,
) {
    if candidates.len() >= 64 {
        return;
    }
    let trimmed = raw_val.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return;
    }
    let origin_host_port = Url::parse(origin).ok().map(|u| {
        (
            u.host_str().unwrap_or("").to_ascii_lowercase(),
            u.port_or_known_default(),
        )
    });

    let key_hints_internal = parent_key.is_some_and(|k| {
        let lc = camel_to_snake(k);
        lc.contains("internal")
            || lc.contains("metadata")
            || lc.contains("intranet")
            || lc.contains("upstream")
            || lc.contains("backend")
    });

    if (trimmed.starts_with("http://") || trimmed.starts_with("https://"))
        && let Ok(u) = Url::parse(trimmed)
        && let Some(h) = u.host_str()
    {
        let same_as_origin = origin_host_port
            .as_ref()
            .is_some_and(|(oh, op)| oh.eq_ignore_ascii_case(h) && *op == u.port_or_known_default());
        if !same_as_origin && (is_internal_hostname(h) || key_hints_internal) {
            candidates.insert(trimmed.to_string());
            return;
        }
    }

    if key_hints_internal && !trimmed.contains(char::is_whitespace) && !trimmed.starts_with('/') {
        let probe_url = format!("http://{trimmed}");
        if let Ok(u) = Url::parse(&probe_url)
            && let Some(h) = u.host_str()
            && is_internal_hostname(h)
        {
            candidates.insert(probe_url);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_json_for_fixtures(
    val: &serde_json::Value,
    parent_key: Option<&str>,
    in_collection_item: bool,
    collection_entity: Option<&str>,
    depth: usize,
    ctx: &mut FixtureHarvestCtx<'_>,
    out: &mut Vec<DomainFixture>,
    internal_candidates: &mut BTreeSet<String>,
) {
    if depth > 10 {
        return;
    }
    match val {
        serde_json::Value::String(s) => {
            maybe_harvest_internal_target(ctx.origin, parent_key, s, internal_candidates);
        }
        serde_json::Value::Array(arr) => {
            let inferred_col_entity = parent_key
                .filter(|k| {
                    !is_generic_envelope_container_key(k) && !is_non_entity_container_key(k)
                })
                .map(normalize_entity_name);
            let eff_col_entity = inferred_col_entity
                .as_deref()
                .or(collection_entity)
                .unwrap_or(ctx.path_entity);
            for item in arr.iter().take(64) {
                walk_json_for_fixtures(
                    item,
                    parent_key,
                    true,
                    Some(eff_col_entity),
                    depth + 1,
                    ctx,
                    out,
                    internal_candidates,
                );
            }
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                if let serde_json::Value::String(s) = v {
                    maybe_harvest_internal_target(ctx.origin, Some(k), s, internal_candidates);
                }
                if is_non_entity_container_key(k) {
                    continue;
                }
                if matches!(
                    v,
                    serde_json::Value::Number(_) | serde_json::Value::String(_)
                ) {
                    if is_blacklisted_fixture_scalar_key(k) {
                        continue;
                    }
                    let fallback_entity = collection_entity
                        .or_else(|| {
                            parent_key
                                .filter(|pk| !is_generic_envelope_container_key(pk))
                                .map(|_| "")
                        })
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned)
                        .unwrap_or_else(|| {
                            parent_key
                                .filter(|pk| !is_generic_envelope_container_key(pk))
                                .map(normalize_entity_name)
                                .unwrap_or_else(|| ctx.path_entity.to_string())
                        });

                    let slot_entity: Option<String> = if let Some(explicit_ent) =
                        extract_explicit_entity_id_key(k, &fallback_entity)
                    {
                        Some(explicit_ent)
                    } else if k.trim().eq_ignore_ascii_case("id") {
                        if in_collection_item {
                            Some(collection_entity.unwrap_or(ctx.path_entity).to_string())
                        } else if ctx.is_write_creation
                            || ctx.path_is_single_entity_detail
                            || parent_key.is_some_and(|pk| {
                                !is_generic_envelope_container_key(pk)
                                    && !is_non_entity_container_key(pk)
                            })
                            || (ctx.path_entity != "resource"
                                && (parent_key.is_none()
                                    || parent_key.is_some_and(is_generic_envelope_container_key)))
                        {
                            Some(fallback_entity)
                        } else {
                            None
                        }
                    } else {
                        None
                    };

                    if let Some(entity_type) = slot_entity
                        && let Some(id_value) = parse_valid_fixture_id(v)
                    {
                        let created_by_holmes = ctx.is_write_creation;
                        let verified = if ctx.is_write_creation {
                            true
                        } else {
                            ctx.method_is_get
                                && ctx.path_is_single_entity_detail
                                && !in_collection_item
                        };
                        out.push(DomainFixture {
                            entity_type,
                            id_value,
                            owner_role: ctx.owner_role.to_string(),
                            created_by_holmes,
                            verified,
                            tombstoned: false,
                            credential_epoch: ctx.credential_epoch,
                        });
                    }
                } else {
                    walk_json_for_fixtures(
                        v,
                        Some(k),
                        false,
                        collection_entity,
                        depth + 1,
                        ctx,
                        out,
                        internal_candidates,
                    );
                }
            }
        }
        _ => {}
    }
}
