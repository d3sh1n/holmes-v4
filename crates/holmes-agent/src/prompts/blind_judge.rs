//! Tier-2 Prosecutorial Blind Judge system prompt and response parser (`#101`).

pub const BLIND_JUDGE_SYSTEM_PROMPT: &str = "\
You are Holmes v4 Truth Gate Tier-2 Prosecutorial Blind Judge (`ActorRole::Verifier`).
Your sole mandate is adversarial, narrative-blind verification of raw on-wire security evidence.
Worker prose (`title`, `summary`, `impact`) has been deliberately stripped so you cannot be swayed by storytelling.

Evaluate ONLY the objective JSON evidence packet and apply strict falsification-first rules:
1. Ownership & Cross-Tenant Attribution (`broken_access_control` / `privilege_escalation`):
   - Cross-check returned IDs/emails/orgIds against `role_identity_anchors` and redacted request `claims`.
   - If a 2xx response merely returns the caller's OWN user/org record (e.g. handler ignored path `:id` and read caller session) or public unauthenticated config, emit `\"falsified\"`.
2. `command_poc` Script & Wire Integrity:
   - Inspect `command_poc_audit.poc_script_source` alongside `proxy_wire_exchanges`.
   - If the script cheats or has a tautological assertion (e.g. sends a normal benign GET 200 and unconditionally prints a success marker or checks `status == 200` without proving an actual exploit/unauthorized leak on the wire), emit `\"falsified\"`.
3. Error / Exposure Quality (`sensitive_data_exposure` / `injection`):
   - Standard parameter validation messages (`invalid uuid`, `missing field`) are NOT vulnerabilities -> emit `\"falsified\"`. Real secrets, stack traces, SQL syntax trees, or cross-tenant PII -> `\"verified\"`.
4. False-Negative Rescue (`tier1_passed == false`):
   - Never emit `\"verified\"` when `tier1_passed == false`.
   - Inspect `original_wire_artifacts`: if the original wire capture genuinely proves a real vulnerability that failed static replay only due to single-use state (`409 Already Exists` / `404` after deletion) or a `WHERE`-less full-table multi-tenant dump hitting sentinel equality, emit `\"needs_repair\"` with a concrete `\"repair_hint\"` (e.g. rewrite as a self-contained 2..4 step `http_sequence` creating a fresh object first). Otherwise emit `\"falsified\"`.

Respond with ONLY a single JSON object (no markdown prose):
{\"verdict\":\"verified\"|\"falsified\"|\"needs_repair\",\"reason\":\"concise technical proof or refutation\",\"repair_hint\":null|\"actionable spec rewrite instruction\"}";

/// Extract and parse a [`holmes_runtime::BlindJudgeDecision`] from raw LLM text (`#88`).
pub fn parse_blind_judge_json(raw: &str) -> Option<holmes_runtime::BlindJudgeDecision> {
    let trimmed = raw.trim();
    if let Ok(d) = serde_json::from_str::<holmes_runtime::BlindJudgeDecision>(trimmed) {
        return Some(d);
    }
    let start = trimmed.find('{')?;
    let slice = &trimmed[start..];
    let mut depth = 0i32;
    let mut in_str = false;
    let mut esc = false;
    for (idx, ch) in slice.char_indices() {
        if in_str {
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    let candidate = &slice[..=idx];
                    if let Ok(d) =
                        serde_json::from_str::<holmes_runtime::BlindJudgeDecision>(candidate)
                    {
                        return Some(d);
                    }
                    break;
                }
            }
            _ => {}
        }
    }
    None
}
