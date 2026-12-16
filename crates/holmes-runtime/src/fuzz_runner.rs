//! `WS4.2`: Asynchronous Sandboxed Coverage-Guided Fuzzing Campaign Supervisor & Deduplicated
//! `CrashTrace` Auto-Distillation (`manage_fuzz_campaign`).
//!
//! Design Invariants:
//! 1. **Token-Economic Division of Labor**: LLM Workers synthesize semantic initial `seeds` and
//!    `dictionary` tokens and launch bounded background campaigns in `< 10ms` without burning LLM
//!    context turns polling millions of fuzz iterations.
//! 2. **Zero Shell Interpolation & Anti-Symlink Jail**: Executes harness binaries strictly via
//!    `tokio::process::Command` argv (`0` `sh -c` evaluation), confining corpus and crash dirs
//!    under `<case_dir>/workspace/fuzz/<campaign_id>/`.
//! 3. **Two-Signal Blackboard Wakeup**:
//!    - **Deduplicated Crash**: Hashes normalized crash signal / top sanitizer stack frames,
//!      persists the crashing input as a BLAKE3 artifact, and auto-proposes a deterministic
//!      `Finding` with `VerificationSpec::CrashTrace` so Independent Verifier reproduces it.
//!    - **Coverage Plateau**: Records a compact `CognitionNote` (`note-fuzz-plateau-<id>`) when
//!      edge discovery stalls, inviting targeted LLM seed synthesis via `action: "inject_seeds"`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use base64::Engine as _;
use holmes_kernel::{
    ActorRole, CaseOperationalState, CognitionNote, ExecutionRecord, ExecutionStatus, Finding,
    FindingClaimKind, FindingClass, FindingGranularity, NoteKind, RiskActionClass, RiskTier,
    SeverityCandidate, TargetSpec, VerificationSpec,
};
use serde::{Deserialize, Serialize};
use tokio::process::Command;
use uuid::Uuid;

use crate::broker::RuntimeBroker;
use crate::{Result, RuntimeError, RuntimeEvent, now_ms};

pub const MAX_FUZZ_CAMPAIGN_DURATION_SECS: u64 = 600;
pub const MAX_FUZZ_SEEDS_PER_CALL: usize = 32;
pub const MAX_FUZZ_SEED_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FuzzCampaignRequest {
    /// `"start" | "status" | "inject_seeds" | "stop"`
    pub action: String,
    #[serde(default)]
    pub campaign_id: Option<String>,
    #[serde(default)]
    pub binary_target_id: Option<String>,
    /// `"standalone_stdin" | "standalone_file" | "libfuzzer"`
    #[serde(default)]
    pub engine: Option<String>,
    #[serde(default)]
    pub extra_args: Vec<String>,
    /// UTF-8 or `base64:<...>` seed inputs synthesized by the LLM Worker.
    #[serde(default)]
    pub seeds: Vec<String>,
    #[serde(default)]
    pub dictionary: Vec<String>,
    #[serde(default)]
    pub max_duration_secs: Option<u64>,
    #[serde(default)]
    pub max_iterations: Option<u64>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct FuzzCampaignStatus {
    pub campaign_id: String,
    pub binary_target_id: String,
    pub engine: String,
    pub state: String,
    pub iterations_executed: u64,
    pub max_coverage_edges: u64,
    pub plateau_notified: bool,
    pub unique_crashes: usize,
    pub auto_proposed_findings: Vec<String>,
    pub started_at_ms: u64,
    pub updated_at_ms: u64,
}

struct ActiveCampaignHandle {
    cancel: Arc<AtomicBool>,
    status: Arc<Mutex<FuzzCampaignStatus>>,
    corpus_dir: PathBuf,
}

fn campaign_registry() -> &'static Mutex<BTreeMap<String, ActiveCampaignHandle>> {
    static REG: OnceLock<Mutex<BTreeMap<String, ActiveCampaignHandle>>> = OnceLock::new();
    REG.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn decode_seed_payload(raw: &str) -> Vec<u8> {
    if let Some(b64) = raw.strip_prefix("base64:")
        && let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(b64.trim())
    {
        return bytes[..bytes.len().min(MAX_FUZZ_SEED_BYTES)].to_vec();
    }
    let b = raw.as_bytes();
    b[..b.len().min(MAX_FUZZ_SEED_BYTES)].to_vec()
}

fn deterministic_mutate_seed(base: &[u8], iter: u64, dict: &[Vec<u8>]) -> Vec<u8> {
    let mut out = if base.is_empty() {
        b"HOLMES".to_vec()
    } else {
        base.to_vec()
    };
    let h = blake3::hash(&iter.to_le_bytes());
    let hb = h.as_bytes();
    match iter % 4 {
        0 => {
            // Bit/byte flip.
            let idx = (hb[0] as usize) % out.len();
            out[idx] ^= hb[1].max(1);
        }
        1 if !dict.is_empty() => {
            // Dictionary splice.
            let tok = &dict[(hb[2] as usize) % dict.len()];
            let pos = (hb[3] as usize) % (out.len() + 1);
            if out.len() + tok.len() <= MAX_FUZZ_SEED_BYTES {
                out.splice(pos..pos, tok.iter().copied());
            }
        }
        2 => {
            // Boundary integer / length overwrite.
            let specials: [&[u8]; 4] =
                [b"\xff\xff\xff\x7f", b"\x00\x00\x00\x80", b"%s%s%n", b"\x00"];
            let sp = specials[(hb[4] as usize) % specials.len()];
            if out.len() + sp.len() <= MAX_FUZZ_SEED_BYTES {
                out.extend_from_slice(sp);
            }
        }
        _ => {
            // Tail expansion / duplication.
            let clone_slice = out[..out.len().min(32)].to_vec();
            if out.len() + clone_slice.len() <= MAX_FUZZ_SEED_BYTES {
                out.extend_from_slice(&clone_slice);
            }
        }
    }
    out
}

fn detect_crash_signature(
    exit_code: Option<i32>,
    unix_signal: Option<i32>,
    stderr_text: &str,
) -> Option<(String, String)> {
    for san in [
        "AddressSanitizer",
        "UndefinedBehaviorSanitizer",
        "MemorySanitizer",
        "HWAddressSanitizer",
        "SEGV",
        "heap-buffer-overflow",
        "stack-buffer-overflow",
        "heap-use-after-free",
    ] {
        if stderr_text.contains(san) {
            let top_frame = stderr_text
                .lines()
                .find(|l| l.trim_start().starts_with("#0 "))
                .unwrap_or(san);
            let sig_hash = blake3::hash(format!("{san}:{top_frame}").as_bytes())
                .to_hex()
                .to_string()[..16]
                .to_string();
            return Some((san.to_string(), sig_hash));
        }
    }
    if let Some(sig) = unix_signal
        && matches!(sig, 4 | 6 | 7 | 8 | 11)
    {
        let label = match sig {
            4 => "SIGILL",
            6 => "SIGABRT",
            7 => "SIGBUS",
            8 => "SIGFPE",
            11 => "SIGSEGV",
            _ => "SIGNAL",
        };
        let top_line = stderr_text.lines().next().unwrap_or(label);
        let sig_hash = blake3::hash(format!("{label}:{top_line}").as_bytes())
            .to_hex()
            .to_string()[..16]
            .to_string();
        return Some((label.to_string(), sig_hash));
    }
    if let Some(code) = exit_code
        && matches!(code, 132 | 134 | 135 | 136 | 139)
    {
        let label = match code {
            134 => "SIGABRT",
            139 => "SIGSEGV",
            _ => "CRASH",
        };
        let sig_hash = blake3::hash(format!("{label}:{code}").as_bytes())
            .to_hex()
            .to_string()[..16]
            .to_string();
        return Some((label.to_string(), sig_hash));
    }
    None
}

impl RuntimeBroker {
    pub async fn manage_fuzz_campaign(
        &self,
        actor: ActorRole,
        actor_id: &str,
        intent_id: Option<String>,
        req: FuzzCampaignRequest,
    ) -> Result<serde_json::Value> {
        let state = self.ensure_runnable(actor)?;
        let action = req.action.trim().to_ascii_lowercase();

        match action.as_str() {
            "status" => {
                let reg = campaign_registry().lock().expect("fuzz registry lock");
                if let Some(cid) = req
                    .campaign_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let key = format!("{}::{cid}", state.case_id);
                    let Some(h) = reg.get(&key) else {
                        return Err(RuntimeError::Denied(format!(
                            "unknown fuzz campaign '{cid}'"
                        )));
                    };
                    let st = h.status.lock().expect("status lock").clone();
                    return Ok(serde_json::to_value(st)?);
                }
                let prefix = format!("{}::", state.case_id);
                let all: Vec<FuzzCampaignStatus> = reg
                    .iter()
                    .filter(|(k, _)| k.starts_with(&prefix))
                    .map(|(_, h)| h.status.lock().expect("status lock").clone())
                    .collect();
                Ok(serde_json::json!({ "campaigns": all }))
            }

            "stop" => {
                let cid = req
                    .campaign_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| RuntimeError::Denied("stop requires `campaign_id`".into()))?;
                let key = format!("{}::{cid}", state.case_id);
                let reg = campaign_registry().lock().expect("fuzz registry lock");
                let Some(h) = reg.get(&key) else {
                    return Err(RuntimeError::Denied(format!(
                        "unknown fuzz campaign '{cid}'"
                    )));
                };
                h.cancel.store(true, Ordering::SeqCst);
                let mut st = h.status.lock().expect("status lock");
                st.state = "stopped".into();
                st.updated_at_ms = now_ms();
                Ok(serde_json::to_value(st.clone())?)
            }

            "inject_seeds" => {
                let cid = req
                    .campaign_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        RuntimeError::Denied("inject_seeds requires `campaign_id`".into())
                    })?;
                if req.seeds.is_empty() || req.seeds.len() > MAX_FUZZ_SEEDS_PER_CALL {
                    return Err(RuntimeError::Denied(format!(
                        "inject_seeds requires 1..={MAX_FUZZ_SEEDS_PER_CALL} seeds"
                    )));
                }
                let corpus_dir = {
                    let key = format!("{}::{cid}", state.case_id);
                    let reg = campaign_registry().lock().expect("fuzz registry lock");
                    let Some(h) = reg.get(&key) else {
                        return Err(RuntimeError::Denied(format!(
                            "unknown fuzz campaign '{cid}'"
                        )));
                    };
                    h.corpus_dir.clone()
                };
                let mut written = 0usize;
                for raw_seed in &req.seeds {
                    let bytes = decode_seed_payload(raw_seed);
                    let digest = &blake3::hash(&bytes).to_hex().to_string()[..16];
                    let p = corpus_dir.join(format!("seed-{digest}"));
                    if fs::write(&p, &bytes).is_ok() {
                        written += 1;
                    }
                }
                Ok(serde_json::json!({
                    "ok": true,
                    "campaign_id": cid,
                    "seeds_injected": written,
                }))
            }

            "start" => {
                // Enforce Risk Gate #1 (`LocalAnalysis`) before launching any local fuzz binary.
                match state.evaluate_risk_for(
                    actor,
                    actor_id,
                    intent_id.as_deref(),
                    RiskActionClass::LocalAnalysis,
                    Some("manage_fuzz_campaign:start"),
                ) {
                    RiskTier::Auto => {}
                    RiskTier::Deny => {
                        return Err(RuntimeError::Denied(
                            "manage_fuzz_campaign denied by BoundaryPolicy (LocalAnalysis)".into(),
                        ));
                    }
                    RiskTier::Approve if actor != ActorRole::Operator => {
                        return Err(RuntimeError::Denied(
                            "manage_fuzz_campaign requires BoundaryPolicy LocalAnalysis=Auto or Operator approval".into(),
                        ));
                    }
                    RiskTier::Approve => {}
                }

                // Resolve authorized `TargetSpec::BinaryFile`.
                let mut binaries: Vec<(String, PathBuf)> = Vec::new();
                for (tid, spec) in &state.targets {
                    if let TargetSpec::BinaryFile { path, .. } = spec {
                        let p = PathBuf::from(path);
                        if let Ok(m) = fs::symlink_metadata(&p)
                            && !m.file_type().is_symlink()
                            && m.file_type().is_file()
                            && let Ok(c) = fs::canonicalize(&p)
                        {
                            binaries.push((tid.clone(), c));
                        }
                    }
                }
                if binaries.is_empty() {
                    return Err(RuntimeError::Denied(
                        "manage_fuzz_campaign requires an authorized `TargetSpec::BinaryFile` target in Case Scope"
                            .into(),
                    ));
                }
                let (bin_tid, bin_path) = match req
                    .binary_target_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    Some(want) => binaries
                        .into_iter()
                        .find(|(id, _)| id == want || id.strip_prefix("binary:") == Some(want))
                        .ok_or_else(|| {
                            RuntimeError::Denied(format!(
                                "binary_target_id '{want}' is not an authorized BinaryFile target"
                            ))
                        })?,
                    None => binaries.remove(0),
                };

                let cid = req
                    .campaign_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| crate::oob_daemon::is_valid_kernel_id(s))
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| {
                        format!("fuzz-{}", &Uuid::new_v4().simple().to_string()[..10])
                    });
                let engine = req
                    .engine
                    .as_deref()
                    .unwrap_or("standalone_file")
                    .trim()
                    .to_ascii_lowercase();
                if !matches!(
                    engine.as_str(),
                    "standalone_file" | "standalone_stdin" | "libfuzzer"
                ) {
                    return Err(RuntimeError::Denied(format!(
                        "unsupported fuzz engine '{engine}' (expected 'standalone_file', 'standalone_stdin', or 'libfuzzer')"
                    )));
                }

                let fuzz_root = self.store().workspace_dir().join("fuzz").join(&cid);
                let corpus_dir = fuzz_root.join("corpus");
                let crash_dir = fuzz_root.join("crashes");
                fs::create_dir_all(&corpus_dir)?;
                fs::create_dir_all(&crash_dir)?;

                let mut initial_corpus: Vec<Vec<u8>> = Vec::new();
                for raw_seed in req.seeds.iter().take(MAX_FUZZ_SEEDS_PER_CALL) {
                    let b = decode_seed_payload(raw_seed);
                    let digest = &blake3::hash(&b).to_hex().to_string()[..16];
                    let _ = fs::write(corpus_dir.join(format!("seed-{digest}")), &b);
                    initial_corpus.push(b);
                }
                if initial_corpus.is_empty() {
                    let default_seed = b"HOLMES_SEED\n".to_vec();
                    let _ = fs::write(corpus_dir.join("seed-default"), &default_seed);
                    initial_corpus.push(default_seed);
                }
                let dict_bytes: Vec<Vec<u8>> = req
                    .dictionary
                    .iter()
                    .take(64)
                    .map(|d| decode_seed_payload(d))
                    .filter(|b| !b.is_empty())
                    .collect();

                let max_dur_secs = req
                    .max_duration_secs
                    .unwrap_or(30)
                    .clamp(1, MAX_FUZZ_CAMPAIGN_DURATION_SECS);
                let max_iters = req.max_iterations.unwrap_or(250).clamp(1, 50_000);
                let started_ms = now_ms();

                let status = Arc::new(Mutex::new(FuzzCampaignStatus {
                    campaign_id: cid.clone(),
                    binary_target_id: bin_tid.clone(),
                    engine: engine.clone(),
                    state: "running".into(),
                    iterations_executed: 0,
                    max_coverage_edges: initial_corpus.len() as u64,
                    plateau_notified: false,
                    unique_crashes: 0,
                    auto_proposed_findings: Vec::new(),
                    started_at_ms: started_ms,
                    updated_at_ms: started_ms,
                }));
                let cancel = Arc::new(AtomicBool::new(false));
                {
                    let mut reg = campaign_registry().lock().expect("fuzz registry lock");
                    let key = format!("{}::{cid}", state.case_id);
                    if let Some(prev) = reg.remove(&key) {
                        prev.cancel.store(true, Ordering::SeqCst);
                    }
                    reg.insert(
                        key,
                        ActiveCampaignHandle {
                            cancel: Arc::clone(&cancel),
                            status: Arc::clone(&status),
                            corpus_dir: corpus_dir.clone(),
                        },
                    );
                }

                let _ = self.record_execution_attributed(ExecutionRecord {
                    id: format!("exec-{}", &Uuid::new_v4().simple().to_string()[..12]),
                    actor,
                    actor_id: actor_id.to_string(),
                    tool: "manage_fuzz_campaign".into(),
                    target: Some(bin_tid.clone()),
                    args_preview: format!(
                        "manage_fuzz_campaign(start, id={cid}, engine={engine}, max_iters={max_iters})"
                    ),
                    status: ExecutionStatus::Succeeded,
                    exit_code: Some(0),
                    artifact_hashes: BTreeSet::new(),
                    started_at_ms: started_ms,
                    finished_at_ms: Some(now_ms()),
                    intent_id: intent_id.clone(),
                    error: None,
                    endpoint: None,
                    intel_usage: None,
                    denial_kind: None,
                    attempt_id: None,
                    capability_receipts: Vec::new(),
                });

                // Spawn asynchronous background fuzzing supervisor (`0` LLM turn blocking!).
                let broker_cl = self.clone();
                let status_cl = Arc::clone(&status);
                let cancel_cl = Arc::clone(&cancel);
                let extra_args = req.extra_args.clone();
                let cid_cl = cid.clone();
                let actor_id_owned = actor_id.to_string();

                tokio::spawn(async move {
                    let deadline = Instant::now() + Duration::from_secs(max_dur_secs);
                    let mut seen_crash_sigs: BTreeSet<String> = BTreeSet::new();
                    let mut seen_response_shapes: BTreeSet<u64> = BTreeSet::new();
                    let mut last_new_edge_iter = 0u64;

                    for iter in 0..max_iters {
                        if cancel_cl.load(Ordering::SeqCst) || Instant::now() >= deadline {
                            break;
                        }
                        if broker_cl
                            .store()
                            .read_arc()
                            .ok()
                            .is_some_and(|s| s.operational_state != CaseOperationalState::Active)
                        {
                            break;
                        }

                        // Refresh corpus files so newly injected LLM seeds participate immediately.
                        let mut live_seeds = initial_corpus.clone();
                        if let Ok(rd) = fs::read_dir(&corpus_dir) {
                            for ent in rd.flatten().take(64) {
                                if let Ok(b) = fs::read(ent.path())
                                    && !b.is_empty()
                                    && b.len() <= MAX_FUZZ_SEED_BYTES
                                {
                                    live_seeds.push(b);
                                }
                            }
                        }

                        let candidate = if (iter as usize) < live_seeds.len() {
                            live_seeds[iter as usize].clone()
                        } else {
                            let base = &live_seeds[(iter as usize) % live_seeds.len()];
                            deterministic_mutate_seed(base, iter, &dict_bytes)
                        };

                        let input_file = crash_dir.join(format!("cur-input-{cid_cl}.bin"));
                        let _ = fs::write(&input_file, &candidate);

                        let mut cmd = Command::new(&bin_path);
                        cmd.current_dir(&fuzz_root)
                            .stdin(if engine == "standalone_stdin" {
                                Stdio::piped()
                            } else {
                                Stdio::null()
                            })
                            .stdout(Stdio::piped())
                            .stderr(Stdio::piped())
                            .kill_on_drop(true);

                        for arg in &extra_args {
                            if arg == "@@" {
                                cmd.arg(&input_file);
                            } else {
                                cmd.arg(arg);
                            }
                        }
                        if engine == "standalone_file" && !extra_args.iter().any(|a| a == "@@") {
                            cmd.arg(&input_file);
                        } else if engine == "libfuzzer" {
                            cmd.arg(format!("-artifact_prefix={}/", crash_dir.display()));
                            cmd.arg("-runs=32");
                            cmd.arg(&corpus_dir);
                        }

                        let Ok(mut child) = cmd.spawn() else {
                            break;
                        };
                        if engine == "standalone_stdin"
                            && let Some(mut stdin) = child.stdin.take()
                        {
                            use tokio::io::AsyncWriteExt as _;
                            let _ = stdin.write_all(&candidate).await;
                            drop(stdin);
                        }

                        let Ok(Ok(out)) =
                            tokio::time::timeout(Duration::from_secs(3), child.wait_with_output())
                                .await
                        else {
                            continue;
                        };

                        #[cfg(unix)]
                        let unix_sig = {
                            use std::os::unix::process::ExitStatusExt as _;
                            out.status.signal()
                        };
                        #[cfg(not(unix))]
                        let unix_sig: Option<i32> = None;

                        let stderr_txt = String::from_utf8_lossy(&out.stderr);
                        let stdout_txt = String::from_utf8_lossy(&out.stdout);

                        // Track proxy output/stderr diversity as behavioral edge proxy on standalone binaries,
                        // or parse `cov: <N>` from libFuzzer stderr.
                        let mut discovered_new_edge = false;
                        for tok in stderr_txt.split_whitespace().collect::<Vec<_>>().windows(2) {
                            if tok[0] == "cov:"
                                && let Ok(cov_n) = tok[1].parse::<u64>()
                            {
                                let mut st = status_cl.lock().expect("status lock");
                                if cov_n > st.max_coverage_edges {
                                    st.max_coverage_edges = cov_n;
                                    discovered_new_edge = true;
                                }
                            }
                        }
                        let shape_h = {
                            let mut h = blake3::Hasher::new();
                            h.update(&(out.status.code().unwrap_or(-1)).to_le_bytes());
                            h.update(&(stdout_txt.len() / 16).to_le_bytes());
                            h.update(&(stderr_txt.len() / 16).to_le_bytes());
                            let d = h.finalize();
                            u64::from_le_bytes(d.as_bytes()[..8].try_into().unwrap_or([0; 8]))
                        };
                        if seen_response_shapes.insert(shape_h) {
                            discovered_new_edge = true;
                            let mut st = status_cl.lock().expect("status lock");
                            st.max_coverage_edges =
                                st.max_coverage_edges.max(seen_response_shapes.len() as u64);
                        }
                        if discovered_new_edge {
                            last_new_edge_iter = iter;
                        }

                        if let Some((sig_label, sig_hash)) =
                            detect_crash_signature(out.status.code(), unix_sig, &stderr_txt)
                            && seen_crash_sigs.insert(sig_hash.clone())
                        {
                            // Deduplicated crash captured -> store artifacts & auto-propose CrashTrace Finding!
                            if let (Ok(in_meta), Ok(trace_meta)) = (
                                broker_cl.store().store_artifact(
                                    ActorRole::Runtime,
                                    "fuzz-supervisor",
                                    "application/octet-stream",
                                    format!("fuzz-crash-input:{cid_cl}:{sig_hash}"),
                                    &candidate,
                                ),
                                broker_cl.store().store_artifact(
                                    ActorRole::Runtime,
                                    "fuzz-supervisor",
                                    "text/plain",
                                    format!("fuzz-crash-trace:{cid_cl}:{sig_hash}"),
                                    format!(
                                        "signal_or_sanitizer={sig_label}\nexit={:?}\nstderr:\n{}",
                                        out.status.code(),
                                        &stderr_txt[..stderr_txt.len().min(8192)]
                                    )
                                    .as_bytes(),
                                ),
                            ) {
                                let saved_repro = crash_dir.join(format!("crash-{sig_hash}.bin"));
                                let _ = fs::write(&saved_repro, &candidate);
                                let runner_cmd = if engine == "standalone_stdin" {
                                    format!("{} < {{INPUT}}", bin_path.display())
                                } else {
                                    format!("{} {{INPUT}}", bin_path.display())
                                };
                                let canonical_bin_target = if bin_tid.starts_with("binary:") {
                                    bin_tid.clone()
                                } else {
                                    format!("binary:{bin_tid}")
                                };
                                let bare_bin_id = bin_tid
                                    .strip_prefix("binary:")
                                    .unwrap_or(bin_tid.as_str())
                                    .to_string();
                                let fid = format!("finding-fuzz-crash-{sig_hash}");
                                let finding = Finding {
                                    id: fid.clone(),
                                    title: format!(
                                        "Binary target `{bare_bin_id}` crash ({sig_label}) discovered by fuzz campaign `{cid_cl}`"
                                    ),
                                    class: FindingClass::MemoryCorruption,
                                    severity_candidate: SeverityCandidate::High,
                                    base_severity_candidate: Some(SeverityCandidate::High),
                                    cwe: Some("CWE-119".into()),
                                    target: canonical_bin_target.clone(),
                                    summary: format!(
                                        "Asynchronous coverage-guided fuzz campaign `{cid_cl}` triggered deterministic `{sig_label}` crash on `{bare_bin_id}` (dedup stack digest `{sig_hash}`)."
                                    ),
                                    impact: "Memory corruption or unhandled fatal signal in native binary target, potentially enabling denial-of-service or arbitrary code execution.".into(),
                                    remediation: Some("Validate input bounds and lengths before buffer copy/indexing and compile with sanitizer checks.".into()),
                                    artifact_hashes: BTreeSet::from([
                                        in_meta.hash.clone(),
                                        trace_meta.hash,
                                    ]),
                                    primitive_ids: BTreeSet::new(),
                                    verification: VerificationSpec::CrashTrace {
                                        binary_target_id: bare_bin_id.clone(),
                                        input_artifact_hash: in_meta.hash,
                                        runner_command: runner_cmd,
                                        expected_signal_or_sanitizer: sig_label,
                                    },
                                    status: holmes_kernel::FindingStatus::Candidate,
                                    verifications: Vec::new(),
                                    signoff: None,
                                    proposed_by: format!("fuzz-supervisor-{actor_id_owned}"),
                                    proposed_at_revision: 0,
                                    granularity: FindingGranularity::EndpointLogic,
                                    root_cause_key: None,
                                    appends_to: None,
                                    instances: Vec::new(),
                                    claim_kind: Some(FindingClaimKind::Mutate),
                                    attempt_id: None,
                                    hypothesis_id: None,
                                    claim: Some(format!(
                                        "reproducer input triggers fatal crash on {canonical_bin_target}"
                                    )),
                                };
                                if let Ok(ns) = broker_cl.store().propose_finding(
                                    ActorRole::Worker,
                                    format!("fuzz-supervisor-{actor_id_owned}"),
                                    finding,
                                ) {
                                    let _ = broker_cl.events().send(RuntimeEvent::CaseUpdated {
                                        case_id: ns.case_id.clone(),
                                        revision: ns.revision,
                                    });
                                    let mut st = status_cl.lock().expect("status lock");
                                    st.unique_crashes += 1;
                                    st.auto_proposed_findings.push(fid);
                                }
                            }
                        }

                        // Coverage plateau feedback wakeup (`WS4.2`).
                        let plateau_reached = iter.saturating_sub(last_new_edge_iter) >= 32;
                        {
                            let mut st = status_cl.lock().expect("status lock");
                            st.iterations_executed = iter + 1;
                            st.updated_at_ms = now_ms();
                            if plateau_reached && !st.plateau_notified && st.unique_crashes == 0 {
                                st.plateau_notified = true;
                                let edges = st.max_coverage_edges;
                                drop(st);
                                let canonical_note_target = if bin_tid.starts_with("binary:") {
                                    bin_tid.clone()
                                } else {
                                    format!("binary:{bin_tid}")
                                };
                                let note = CognitionNote {
                                    id: format!("note-fuzz-plateau-{cid_cl}"),
                                    kind: NoteKind::Modeling,
                                    target: Some(canonical_note_target.clone()),
                                    content: format!(
                                        "Campaign `{cid_cl}` on `{canonical_note_target}` executed {} iterations with coverage plateauing at {edges} distinct behavioral edges. Inspect input parser magic bytes/checksums and inject high-semantic seeds via `manage_fuzz_campaign(action=\"inject_seeds\", campaign_id=\"{cid_cl}\", seeds=[...])`.",
                                        iter + 1
                                    ),
                                    artifact_hashes: BTreeSet::new(),
                                    calibrated_confirmed: None,
                                    taint_carrying: false,
                                    recorded_at_revision: 0,
                                };
                                if let Ok(ns) = broker_cl.store().record_note(
                                    ActorRole::Runtime,
                                    "fuzz-supervisor",
                                    note,
                                ) {
                                    let _ = broker_cl.events().send(RuntimeEvent::CaseUpdated {
                                        case_id: ns.case_id.clone(),
                                        revision: ns.revision,
                                    });
                                }
                            }
                        }
                    }

                    let mut st = status_cl.lock().expect("status lock");
                    if st.state == "running" {
                        st.state = "completed".into();
                        st.updated_at_ms = now_ms();
                    }
                });

                let snap = status.lock().expect("status lock").clone();
                Ok(serde_json::to_value(snap)?)
            }

            other => Err(RuntimeError::Denied(format!(
                "unsupported manage_fuzz_campaign action '{other}' (expected 'start', 'status', 'inject_seeds', or 'stop')"
            ))),
        }
    }
}
