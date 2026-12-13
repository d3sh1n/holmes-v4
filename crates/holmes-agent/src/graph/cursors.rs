//! Atomic cursor & watermark persistence for `GraphReactor` (`#101` Slice 3).
//!
//! Persists `<case_dir>/logs/graph_cursors.json` atomically (`0600` + `O_NOFOLLOW` temp file
//! + rename on Unix) and maintains seamless backward compatibility with `curator_watermark.json`.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::path::Path;

use holmes_kernel::{CaseState, GapStatus, IntentStatus};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::context::{
    active_primitive_count, operator_chat_cursor, strategist_cognitive_signature,
};

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CuratorWatermark {
    pub last_curated_finding_rev: u64,
    pub runs_done: usize,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct GraphCursors {
    pub mission_started_rev: u64,
    pub strategist_last_rev: u64,
    pub strategist_last_goal_rev: u64,
    pub strategist_last_prim_count: usize,
    pub strategist_seen_op_msgs: usize,
    pub strategist_cog_sig: u64,
    pub strategist_recon_len: usize,
    pub lead_blocked_sig: usize,
    pub lead_breakthrough_sig: usize,
    pub lead_auto_wakeups_this_cycle: usize,
    pub last_curated_finding_rev: u64,
    pub curator_runs_done: usize,
    pub auto_repair_counts: BTreeMap<String, u8>,
    pub last_repaired_ver_counts: BTreeMap<String, usize>,
    pub last_urgent_origin_sets: BTreeMap<String, BTreeSet<String>>,
    pub dispatched_verifier_specs: BTreeMap<String, String>,
    pub last_estate_projected_rev: u64,
    pub metacognitive_pivot_used_in_cycle: bool,
    pub pivot_triggered_by_stall_streak: bool,
    pub last_metacognitive_pivot_rev: u64,
    pub pivot_spawned_intent_ids: BTreeSet<String>,
    pub completion_sweep_runs: u8,
    pub completion_announced_in_cycle: bool,
    #[serde(default)]
    pub e8_critic_rounds_in_cycle: u8,
    #[serde(default)]
    pub recon_seen_completed_ids: BTreeSet<String>,
    #[serde(default)]
    pub pending_recon_fanout_due_ms: Option<u64>,
    #[serde(default)]
    pub first_recon_fanout_done: bool,
    #[serde(default)]
    pub last_architect_credential_epoch: u64,
    #[serde(default)]
    pub last_architect_internal_candidates_count: usize,
    #[serde(default)]
    pub last_module_batch_drained_count: usize,
    #[serde(default)]
    pub last_completion_sweep_epoch: Option<u64>,
    #[serde(default)]
    pub last_completion_sweep_rev: Option<u64>,
    #[serde(default)]
    pub verifier_retry_not_before_ms: BTreeMap<String, u64>,
    #[serde(default)]
    pub spec_repair_error_counts: BTreeMap<String, u8>,
    #[serde(default)]
    pub spec_repair_backoff_until_ms: BTreeMap<String, u64>,
    #[serde(default)]
    pub mission_started_ms: u64,
    #[serde(default)]
    pub last_curator_finished_ms: u64,
    #[serde(default)]
    pub curator_error_count: u8,
    #[serde(default)]
    pub curator_backoff_until_ms: Option<u64>,
}

fn read_private_file_to_string(path: &Path) -> Option<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true).custom_flags(libc::O_NOFOLLOW);
        let mut file = opts.open(path).ok()?;
        let mut out = String::new();
        file.read_to_string(&mut out).ok()?;
        Some(out)
    }
    #[cfg(not(unix))]
    {
        std::fs::read_to_string(path).ok()
    }
}

fn write_private_json_atomic(dir: &Path, filename: &str, bytes: &[u8]) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        let mut db = std::fs::DirBuilder::new();
        db.recursive(true).mode(0o700);
        if db.create(dir).is_err() {
            return;
        }
        let tmp_name = format!(".{filename}.tmp.{}", Uuid::new_v4().simple());
        let tmp_path = dir.join(tmp_name);
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW);
        let Ok(mut file) = opts.open(&tmp_path) else {
            return;
        };
        if file.write_all(bytes).is_err() || file.flush().is_err() {
            let _ = std::fs::remove_file(&tmp_path);
            return;
        }
        drop(file);
        if std::fs::rename(&tmp_path, dir.join(filename)).is_err() {
            let _ = std::fs::remove_file(&tmp_path);
        }
    }
    #[cfg(not(unix))]
    {
        if std::fs::create_dir_all(dir).is_ok() {
            let tmp_path = dir.join(format!(".{filename}.tmp.{}", Uuid::new_v4().simple()));
            if std::fs::write(&tmp_path, bytes).is_ok()
                && std::fs::rename(&tmp_path, dir.join(filename)).is_err()
            {
                let _ = std::fs::remove_file(&tmp_path);
            }
        }
    }
}

pub fn load_curator_watermark(logs_dir: &Path) -> Option<CuratorWatermark> {
    let raw = read_private_file_to_string(&logs_dir.join("curator_watermark.json"))?;
    serde_json::from_str::<CuratorWatermark>(&raw).ok()
}

pub fn save_curator_watermark(logs_dir: &Path, wm: &CuratorWatermark) {
    if let Ok(bytes) = serde_json::to_vec_pretty(wm) {
        write_private_json_atomic(logs_dir, "curator_watermark.json", &bytes);
    }
}

pub fn load_graph_cursors(logs_dir: &Path) -> Option<GraphCursors> {
    let raw = read_private_file_to_string(&logs_dir.join("graph_cursors.json"))?;
    serde_json::from_str::<GraphCursors>(&raw).ok()
}

pub fn save_graph_cursors(logs_dir: &Path, cursors: &GraphCursors) {
    if let Ok(bytes) = serde_json::to_vec_pretty(cursors) {
        write_private_json_atomic(logs_dir, "graph_cursors.json", &bytes);
    }
}

/// Persist `GraphCursors` and mirror curator watermark fields into `curator_watermark.json`
/// so legacy watermark readers and tests stay 100% synchronized.
pub fn save_curator_progress(logs_dir: &Path, cursors: &GraphCursors) {
    save_graph_cursors(logs_dir, cursors);
    save_curator_watermark(
        logs_dir,
        &CuratorWatermark {
            last_curated_finding_rev: cursors.last_curated_finding_rev,
            runs_done: cursors.curator_runs_done,
        },
    );
}

pub fn compute_lead_signatures(state: &CaseState) -> (usize, usize) {
    let blocked = state
        .intents
        .values()
        .filter(|i| matches!(i.status, IntentStatus::Parked | IntentStatus::Exhausted))
        .count()
        + state
            .gaps
            .values()
            .filter(|g| g.status == GapStatus::Open)
            .count();
    let breakthrough = state.primitives.len() + state.findings.len();
    (blocked, breakthrough)
}

fn seed_preexisting_verifier_specs(cursors: &mut GraphCursors, state: &CaseState) {
    for f in state.findings.values() {
        if f.proposed_at_revision <= cursors.mission_started_rev {
            let h = f.verification.canonical_hash();
            let inc_cnt =
                super::triggers::inconclusive_receipt_count_for_spec(&f.verifications, &h);
            cursors.dispatched_verifier_specs.insert(
                f.id.clone(),
                super::triggers::verifier_dispatch_token(&h, inc_cnt),
            );
        }
        for inst in &f.instances {
            if inst.proposed_at_revision <= cursors.mission_started_rev
                && let Some(ref spec) = inst.verification
            {
                let h = spec.canonical_hash();
                let inc_cnt =
                    super::triggers::inconclusive_receipt_count_for_spec(&inst.verifications, &h);
                cursors.dispatched_verifier_specs.insert(
                    format!("{}#{}", f.id, inst.id),
                    super::triggers::verifier_dispatch_token(&h, inc_cnt),
                );
            }
        }
    }
}

/// Load `<case_dir>/logs/graph_cursors.json` on Mission startup, migrating seamlessly from
/// `curator_watermark.json` if `graph_cursors.json` does not exist yet, and recording pre-mission
/// static finding spec hashes so `E3` only verifies newly proposed or repaired specs.
pub fn load_or_init_graph_cursors(
    logs_dir: &Path,
    state: &CaseState,
    recon_len: usize,
) -> GraphCursors {
    let (cur_blocked, cur_breakthrough) = compute_lead_signatures(state);
    let now_epoch_ms = holmes_kernel::unix_millis();
    if let Some(mut cur) = load_graph_cursors(logs_dir) {
        cur.mission_started_rev = state.revision;
        if cur.mission_started_ms == 0 {
            cur.mission_started_ms = now_epoch_ms;
        }
        cur.lead_auto_wakeups_this_cycle = 0;
        cur.lead_blocked_sig = cur_blocked;
        cur.lead_breakthrough_sig = cur_breakthrough;
        if let Some(wm) = load_curator_watermark(logs_dir)
            && wm.last_curated_finding_rev > cur.last_curated_finding_rev
        {
            cur.last_curated_finding_rev = wm.last_curated_finding_rev;
            cur.curator_runs_done = cur.curator_runs_done.max(wm.runs_done);
        }
        seed_preexisting_verifier_specs(&mut cur, state);
        save_graph_cursors(logs_dir, &cur);
        return cur;
    }

    let (last_curated_finding_rev, curator_runs_done) =
        if let Some(wm) = load_curator_watermark(logs_dir) {
            (wm.last_curated_finding_rev, wm.runs_done)
        } else {
            let init_rev = super::triggers::max_case_finding_or_instance_rev(state);
            save_curator_watermark(
                logs_dir,
                &CuratorWatermark {
                    last_curated_finding_rev: init_rev,
                    runs_done: 0,
                },
            );
            (init_rev, 0usize)
        };

    let mut cur = GraphCursors {
        mission_started_rev: state.revision,
        mission_started_ms: now_epoch_ms,
        strategist_last_rev: state.revision,
        strategist_last_goal_rev: state.revision,
        strategist_last_prim_count: active_primitive_count(state),
        strategist_seen_op_msgs: operator_chat_cursor(state),
        strategist_cog_sig: strategist_cognitive_signature(state),
        strategist_recon_len: recon_len,
        lead_blocked_sig: cur_blocked,
        lead_breakthrough_sig: cur_breakthrough,
        lead_auto_wakeups_this_cycle: 0,
        last_curated_finding_rev,
        curator_runs_done,
        last_architect_credential_epoch: state.credential_epoch,
        last_architect_internal_candidates_count: state
            .fixture_bag
            .internal_target_candidates
            .len(),
        last_module_batch_drained_count: state
            .intents
            .values()
            .filter(|i| {
                i.kind == holmes_kernel::IntentKind::ModuleMap
                    && !matches!(
                        i.status,
                        IntentStatus::Open | IntentStatus::Claimed | IntentStatus::HoldDeferred
                    )
            })
            .count(),
        ..GraphCursors::default()
    };
    seed_preexisting_verifier_specs(&mut cur, state);
    save_graph_cursors(logs_dir, &cur);
    cur
}
