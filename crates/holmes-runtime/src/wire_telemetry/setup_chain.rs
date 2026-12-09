//! Causal prerequisite `setup_chain` reconstruction across session wire exchanges.

use std::collections::{BTreeSet, HashMap};

use holmes_kernel::EndpointSignal;
use serde_json::Value;
use url::Url;

use super::ParsedWireExchange;

pub(super) fn reconstruct_setup_chain(all_exchanges: &[ParsedWireExchange]) -> Vec<String> {
    // Map each distinct minted entity ID / flow handle / token -> earliest `(seq_idx, artifact_hash)`.
    // Two-pass over chronologically sorted `all_exchanges` handles both out-of-order UUID keys
    // and sub-millisecond loopback `observed_at_ms` ties (`lock -> apply` within the same 1ms tick).
    let mut producers: HashMap<String, (usize, String)> = HashMap::new();
    let mut consumed_by_idx: Vec<BTreeSet<String>> = Vec::with_capacity(all_exchanges.len());

    for (idx, ex) in all_exchanges.iter().enumerate() {
        let consumed = extract_request_consumed_tokens(ex);
        if ex.obs.status.is_some_and(|s| (200..400).contains(&s))
            && ex.obs.signal != EndpointSignal::Soft404
            && !ex.obs.response_envelope_deny_hint
            && let Some(ref art_hash) = ex.artifact_hash
        {
            for minted in extract_response_minted_tokens(ex) {
                if !consumed.contains(&minted) {
                    producers
                        .entry(minted)
                        .or_insert_with(|| (idx, art_hash.clone()));
                }
            }
        }
        consumed_by_idx.push(consumed);
    }

    let mut parent_prereqs: HashMap<usize, BTreeSet<usize>> = HashMap::new();
    let mut session_prereq_roots: BTreeSet<usize> = BTreeSet::new();

    for (idx, ex) in all_exchanges.iter().enumerate() {
        for tok in &consumed_by_idx[idx] {
            if let Some(&(prod_idx, _)) = producers.get(tok)
                && prod_idx != idx
                && all_exchanges[prod_idx].obs.observed_at_ms <= ex.obs.observed_at_ms
                && all_exchanges[prod_idx].artifact_hash != ex.artifact_hash
                && !parent_prereqs
                    .get(&prod_idx)
                    .is_some_and(|anc| anc.contains(&idx))
            {
                parent_prereqs.entry(idx).or_default().insert(prod_idx);
                if ex.in_session {
                    session_prereq_roots.insert(prod_idx);
                }
            }
        }
    }

    if session_prereq_roots.is_empty() {
        return Vec::new();
    }

    // Transitively close causal ancestors (`create -> lock -> apply`) in chronological order.
    let mut all_prereq_indices: BTreeSet<usize> = session_prereq_roots.clone();
    let mut stack: Vec<usize> = session_prereq_roots.into_iter().collect();
    while let Some(cur) = stack.pop() {
        if let Some(parents) = parent_prereqs.get(&cur) {
            for &p in parents {
                if all_prereq_indices.insert(p) {
                    stack.push(p);
                }
            }
        }
    }

    let mut ordered_hashes = Vec::new();
    for idx in all_prereq_indices {
        if let Some(ref h) = all_exchanges[idx].artifact_hash
            && !ordered_hashes.contains(h)
        {
            ordered_hashes.push(h.clone());
        }
    }
    ordered_hashes
}

fn is_valid_causal_handle_token(key: &str, raw_val: &str) -> bool {
    let trimmed = raw_val.trim();
    if trimmed.is_empty()
        || trimmed.len() > 256
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return false;
    }
    let lc = trimmed.to_ascii_lowercase();
    if matches!(
        lc.as_str(),
        "true"
            | "false"
            | "null"
            | "none"
            | "nil"
            | "undefined"
            | "ok"
            | "success"
            | "error"
            | "failed"
            | "active"
            | "pending"
            | "created"
            | "locked"
            | "applied"
            | "0"
            | "-1"
            | "1"
    ) {
        // Note: pure `"1"` is skipped only for generic keys unless key explicitly ends in `_id`/`Id`
        // to avoid matching `"ok": 1` or `"page": 1`, while `"1001"` / `"chk-9001"` always pass!
        let kl = key.trim().to_ascii_lowercase();
        if trimmed == "1" && (kl == "id" || kl.ends_with("_id") || key.ends_with("Id")) {
            return true;
        }
        return false;
    }
    let kl = key.trim().to_ascii_lowercase();
    if kl.contains("time")
        || kl.ends_with("_at")
        || matches!(
            kl.as_str(),
            "code"
                | "errno"
                | "errcode"
                | "status"
                | "status_code"
                | "total"
                | "count"
                | "page"
                | "size"
                | "limit"
                | "offset"
                | "amount"
                | "price"
                | "balance"
                | "fee"
                | "rate"
                | "version"
                | "msg"
                | "message"
        )
    {
        return false;
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        // Require explicit ID/number key for pure integers so scalar counts/HTTP codes never false-chain.
        return kl == "id"
            || kl.ends_with("_id")
            || key.ends_with("Id")
            || kl.ends_with("_no")
            || kl.ends_with("_num");
    }
    trimmed.len() >= 4
}

fn is_causal_producer_key(key: &str) -> bool {
    let trimmed = key.trim();
    let lc = trimmed.to_ascii_lowercase();
    lc == "id"
        || lc == "uuid"
        || lc == "token"
        || lc == "jwt"
        || lc == "nonce"
        || lc == "csrf"
        || lc == "csrf_token"
        || lc == "csrftoken"
        || lc == "ticket"
        || lc == "checkout"
        || lc.ends_with("_id")
        || trimmed.ends_with("Id")
        || lc.ends_with("_uuid")
        || trimmed.ends_with("Uuid")
        || lc.ends_with("_token")
        || trimmed.ends_with("Token")
        || lc.ends_with("_handle")
        || trimmed.ends_with("Handle")
        || lc.ends_with("_ticket")
        || trimmed.ends_with("Ticket")
        || lc.ends_with("_key")
        || trimmed.ends_with("Key")
        || lc.ends_with("_no")
        || lc.ends_with("_num")
}

fn extract_response_minted_tokens(ex: &ParsedWireExchange) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let trimmed = ex.resp_body.trim();
    if (trimmed.starts_with('{') || trimmed.starts_with('['))
        && trimmed.len() <= 256 * 1024
        && let Ok(val) = serde_json::from_str::<Value>(trimmed)
    {
        fn walk_resp(val: &Value, depth: usize, out: &mut BTreeSet<String>) {
            if depth > 8 || out.len() >= 64 {
                return;
            }
            match val {
                Value::Object(map) => {
                    for (k, v) in map {
                        if is_causal_producer_key(k) {
                            match v {
                                Value::String(s) if is_valid_causal_handle_token(k, s) => {
                                    out.insert(s.trim().to_string());
                                }
                                Value::Number(n) => {
                                    let s = n.to_string();
                                    if is_valid_causal_handle_token(k, &s) {
                                        out.insert(s);
                                    }
                                }
                                _ => {}
                            }
                        }
                        if matches!(v, Value::Object(_) | Value::Array(_)) {
                            walk_resp(v, depth + 1, out);
                        }
                    }
                }
                Value::Array(arr) => {
                    for item in arr.iter().take(16) {
                        walk_resp(item, depth + 1, out);
                    }
                }
                _ => {}
            }
        }
        walk_resp(&val, 0, &mut out);
    }

    for sc in &ex.resp_set_cookies {
        if let Some(first) = sc.split(';').next()
            && let Some((k, v)) = first.split_once('=')
        {
            let val = v.trim().trim_matches('"');
            if val.len() >= 6 && is_valid_causal_handle_token(k.trim(), val) {
                out.insert(val.to_string());
            }
        }
    }
    if let Some(loc) = ex.resp_headers.get("location") {
        for seg in loc.split(['/', '?', '&', '=']) {
            let s = seg.trim();
            if s.len() >= 4
                && s.bytes().any(|b| b.is_ascii_digit())
                && is_valid_causal_handle_token("id", s)
            {
                out.insert(s.to_string());
            }
        }
    }
    out
}

fn extract_request_consumed_tokens(ex: &ParsedWireExchange) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    if let Ok(parsed) = Url::parse(&ex.url) {
        for seg in parsed.path().split('/').filter(|s| !s.is_empty()) {
            out.insert(seg.trim().to_string());
        }
        for (_, qv) in parsed.query_pairs() {
            let vt = qv.trim();
            if !vt.is_empty() && vt.len() <= 256 {
                out.insert(vt.to_string());
            }
        }
    }
    for (hk, hv) in &ex.req_headers {
        if !matches!(
            hk.as_str(),
            "host"
                | "user-agent"
                | "accept"
                | "accept-encoding"
                | "accept-language"
                | "connection"
                | "content-type"
                | "content-length"
        ) {
            let vt = hv.trim();
            if !vt.is_empty() && vt.len() <= 512 {
                out.insert(vt.to_string());
                if let Some(rest) = vt
                    .strip_prefix("Bearer ")
                    .or_else(|| vt.strip_prefix("bearer "))
                {
                    out.insert(rest.trim().to_string());
                }
                if hk == "cookie" {
                    for pair in vt.split(';') {
                        if let Some((_, cv)) = pair.split_once('=') {
                            let cvt = cv.trim();
                            if !cvt.is_empty() {
                                out.insert(cvt.to_string());
                            }
                        }
                    }
                }
            }
        }
    }
    let body_trimmed = ex.req_body.trim();
    if (body_trimmed.starts_with('{') || body_trimmed.starts_with('['))
        && body_trimmed.len() <= 256 * 1024
        && let Ok(val) = serde_json::from_str::<Value>(body_trimmed)
    {
        fn walk_req(val: &Value, depth: usize, out: &mut BTreeSet<String>) {
            if depth > 8 || out.len() >= 128 {
                return;
            }
            match val {
                Value::String(s) => {
                    let st = s.trim();
                    if !st.is_empty() && st.len() <= 256 {
                        out.insert(st.to_string());
                    }
                }
                Value::Number(n) => {
                    out.insert(n.to_string());
                }
                Value::Object(map) => {
                    for v in map.values() {
                        walk_req(v, depth + 1, out);
                    }
                }
                Value::Array(arr) => {
                    for v in arr.iter().take(32) {
                        walk_req(v, depth + 1, out);
                    }
                }
                _ => {}
            }
        }
        walk_req(&val, 0, &mut out);
    } else if !body_trimmed.is_empty() && body_trimmed.contains('=') {
        for pair in body_trimmed.split('&') {
            if let Some((_, rv)) = pair.split_once('=') {
                let decoded = url::form_urlencoded::parse(format!("v={rv}").as_bytes())
                    .next()
                    .map(|(_, v)| v.into_owned())
                    .unwrap_or_else(|| rv.to_string());
                let vt = decoded.trim();
                if !vt.is_empty() && vt.len() <= 256 {
                    out.insert(vt.to_string());
                }
            }
        }
    }
    out
}
