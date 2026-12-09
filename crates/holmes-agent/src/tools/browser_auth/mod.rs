//! Native headless browser tools, MCP bridge (`chrome-hook`), and credential/session profiles.

mod auth_capture;
mod dom_actions;
mod navigation;

pub use dom_actions::is_native_browser_tool;

pub(crate) use auth_capture::merge_and_normalize_auth_profiles_value;
pub(in crate::tools) use auth_capture::{apply_auth_profile_for_url, list_auth_profile_names};

use crate::tools::{ToolContext, ToolExecutor};
use serde_json::Value;
use std::collections::BTreeMap;

impl ToolExecutor {
    pub(in crate::tools) async fn execute_browser_or_auth_tool(
        &self,
        ctx: &ToolContext,
        tool_name: &str,
        args: Value,
    ) -> std::result::Result<(Value, Option<String>), String> {
        match tool_name {
            "browser_render" => self.execute_browser_render(ctx, args).await,
            "save_auth_profile" => self.execute_save_auth_profile(ctx, args),
            other => Err(format!("unknown tool '{other}'")),
        }
    }
}

pub(super) fn scoped_worker_browser_slot(worker_id: &str, raw_slot: &str) -> String {
    let wid = worker_id.trim().to_ascii_lowercase();
    let s = raw_slot.trim().to_ascii_lowercase();
    if s.is_empty() || s == "a" || s == "default" || s == wid || s.starts_with("worker-") {
        if s == format!("{wid}-b") {
            return s;
        }
        return wid;
    }
    if s == "b" || s == "2" || s == "user_b" || s.ends_with("-b") || s.ends_with("_b") {
        return format!("{wid}-b");
    }
    wid
}

pub(super) fn extract_mcp_json_payload(mcp_val: &Value) -> Option<Value> {
    if let Some(arr) = mcp_val.get("content").and_then(Value::as_array) {
        for item in arr {
            if let Some(txt) = item.get("text").and_then(Value::as_str)
                && let Ok(parsed) = serde_json::from_str::<Value>(txt)
            {
                return Some(parsed);
            }
        }
    }
    mcp_val.is_object().then(|| mcp_val.clone())
}

pub(super) fn is_login_or_blank_url(raw_url: &str) -> bool {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("about:blank") {
        return true;
    }
    let Ok(parsed) = url::Url::parse(trimmed) else {
        return false;
    };
    let path_lc = parsed.path().to_ascii_lowercase();
    path_lc == "/login"
        || path_lc.ends_with("/login")
        || path_lc.contains("/login/")
        || path_lc == "/signin"
        || path_lc.ends_with("/signin")
        || path_lc.contains("/sso/login")
        || path_lc.contains("/auth/login")
}

pub(super) fn collect_browser_intel_guard_fields<'a>(
    args: &'a Value,
    scratch: &'a mut Vec<(String, String)>,
) {
    const SKIP_META_KEYS: &[&str] = &[
        "slot",
        "slot_a",
        "slot_b",
        "project",
        "auth_profile",
        "auth_role",
        "event_id",
        "action_id",
        "kind",
        "wait_ms",
        "limit",
        "status",
        "submit",
        "observe",
        "dump_hooks",
        "headless",
    ];
    let Some(obj) = args.as_object() else {
        return;
    };
    for (k, v) in obj {
        if SKIP_META_KEYS.contains(&k.as_str()) {
            continue;
        }
        match v {
            Value::String(s) if !s.trim().is_empty() => {
                scratch.push((k.clone(), s.clone()));
            }
            Value::Array(_) | Value::Object(_) => {
                let ser = v.to_string();
                if !ser.is_empty() && ser != "{}" && ser != "[]" {
                    scratch.push((k.clone(), ser));
                }
            }
            _ => {}
        }
    }
}

pub(super) fn json_obj_to_header_map(val: Option<&Value>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Some(obj) = val.and_then(Value::as_object) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                out.insert(k.clone(), s.to_string());
            } else if !v.is_null() {
                out.insert(k.clone(), v.to_string());
            }
        }
    }
    out
}
