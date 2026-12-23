//! Role-specific system prompt builders and response parsers (`#101`).

pub mod blind_judge;
pub mod curator;
pub mod lead;
pub mod strategist;
pub mod worker;

pub use blind_judge::{
    BLIND_JUDGE_SYSTEM_PROMPT, WHITEBOX_BLIND_JUDGE_SYSTEM_PROMPT, parse_blind_judge_json,
};
pub use curator::{CURATOR_SYSTEM_PROMPT, CURATOR_WHITEBOX_ADDENDUM, build_curator_system_prompt};
pub use lead::{
    LEAD_WEB_INTEL_RULE, build_lead_system_prompt, render_deferred_directions_sitrep_section,
};
pub use strategist::{
    STRATEGIST_GREYBOX_ADDENDUM, STRATEGIST_WHITEBOX_ADDENDUM, build_strategist_system_prompt,
};
pub use worker::{
    WORKER_EXEC_GATE_NOTE, WORKER_SOP_PROBING_BASELINE, WORKER_SOP_PROBING_HTTP_BATCH,
    WORKER_WEB_INTEL_BASE, WORKER_WEB_INTEL_DISCIPLINE, WORKER_WEB_INTEL_EXEC_GATE_NOTE,
    WorkerPromptInput, build_worker_static_system_prompt, build_worker_system_prompt,
    build_worker_whitebox_system_prompt, worker_web_intel_paragraph,
};
