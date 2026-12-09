//! 7-D Anti-Crosstalk True-LRU Cache (`capacity = 512`), Structural Wire Skeleton Hasher,
//! Per-Case `16 + 8 = 24` Split Call Budget, and Provider Rolling Health Tracker.

use std::collections::{BTreeMap, HashMap};
use std::hash::Hash;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};

use serde_json::Value;

use super::{System1HealthState, TrustDomain};

/// Default bounded true-LRU capacity for System-1 micro-decisions per Case.
pub const SYSTEM1_LRU_CAPACITY: usize = 512;

/// Per-Case general low-stakes System-1 call cap (e.g. `triage_wire_anomaly`).
pub const MAX_GENERAL_SYSTEM1_CALLS: u32 = 16;

/// Per-Case high-stakes System-1 call cap (`evaluate_operator_chat_hold`, `evaluate_ambiguous_envelope`).
pub const MAX_HIGH_STAKES_SYSTEM1_CALLS: u32 = 8;

/// Minimum rolling sample count before >50% failure rate marks a provider `Degraded`.
pub const DEGRADED_MIN_SAMPLES: u64 = 10;

/// 7-dimensional anti-crosstalk cache key isolating trust domain, principal auth class,
/// credential epoch, provider identity, model version, business status code, and wire skeleton.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct System1CacheKey {
    pub trust_domain: TrustDomain,
    pub auth_class: String,
    pub credential_epoch: u64,
    pub provider_id: String,
    pub model_version: String,
    pub business_code: String,
    pub skeleton_blake3: String,
}

fn is_semantic_envelope_key(key: &str) -> bool {
    matches!(
        key,
        "business_code"
            | "code"
            | "errcode"
            | "errCode"
            | "error_code"
            | "status_code"
            | "ok"
            | "success"
            | "status"
            | "authorized"
    )
}

fn write_json_skeleton(val: &Value, depth: usize, out: &mut String) {
    if depth >= 12 {
        out.push_str("...");
        return;
    }
    match val {
        Value::Null => out.push_str("null"),
        Value::Bool(_) => out.push('B'),
        Value::Number(_) => out.push('N'),
        Value::String(_) => out.push('S'),
        Value::Array(arr) => {
            out.push('[');
            if let Some(first) = arr.first() {
                write_json_skeleton(first, depth + 1, out);
                if arr.len() > 1 {
                    out.push('+');
                }
            }
            out.push(']');
        }
        Value::Object(map) => {
            // Canonicalize key order via sorted key references.
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_unstable();
            out.push('{');
            for (idx, k) in keys.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(k);
                out.push(':');
                let v = &map[k];
                if depth == 0 && is_semantic_envelope_key(k) {
                    match v {
                        Value::Null => out.push_str("null"),
                        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
                        Value::Number(n) => out.push_str(&n.to_string()),
                        Value::String(s) => {
                            let clipped: String = s.chars().take(96).collect();
                            out.push_str(&format!("lit({clipped})"));
                        }
                        other => write_json_skeleton(other, depth + 1, out),
                    }
                } else {
                    write_json_skeleton(v, depth + 1, out);
                }
            }
            out.push('}');
        }
    }
}

fn normalize_non_json_skeleton(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "empty".to_string();
    }
    // Sample head + tail chars safely and scrub volatile digit/token runs without collapsing prose keywords.
    let chars: Vec<char> = if trimmed.chars().count() <= 512 {
        trimmed.chars().collect()
    } else {
        let mut v: Vec<char> = trimmed.chars().take(256).collect();
        v.push('|');
        let total = trimmed.chars().count();
        v.extend(trimmed.chars().skip(total.saturating_sub(256)));
        v
    };
    let mut out = String::with_capacity(chars.len());
    let mut in_digits = false;
    let mut alnum_run = 0usize;
    for ch in chars {
        if ch.is_ascii_digit() {
            if !in_digits {
                out.push('#');
                in_digits = true;
            }
            alnum_run += 1;
        } else {
            in_digits = false;
            if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
                alnum_run += 1;
                if alnum_run <= 20 {
                    out.push(ch.to_ascii_lowercase());
                } else if alnum_run == 21 {
                    out.push('*');
                }
            } else {
                alnum_run = 0;
                if ch.is_whitespace() {
                    if !out.ends_with(' ') {
                        out.push(' ');
                    }
                } else {
                    out.push(ch);
                }
            }
        }
    }
    out
}

/// Compute a deterministic BLAKE3 structural wire skeleton hash preserving:
/// - HTTP status code
/// - `Content-Type` media essence (stripped of charset/boundary parameters)
/// - Exact top-level `business_code` literal
/// - Structural JSON key paths and leaf types (`"S"`, `"N"`, `"B"`), while preserving top-level
///   `business_code` / `code` / `ok` / `success` / `status` literals verbatim.
pub fn compute_wire_skeleton_blake3(
    status: u16,
    content_type: Option<&str>,
    business_code: Option<&str>,
    raw_body: &str,
) -> String {
    let media_essence = content_type
        .unwrap_or("none")
        .split(';')
        .next()
        .unwrap_or("none")
        .trim()
        .to_ascii_lowercase();
    let bcode_lit = business_code.unwrap_or("").trim();

    let trimmed = raw_body.trim();
    let body_skel = if (trimmed.starts_with('{') || trimmed.starts_with('['))
        && trimmed.len() <= 262_144
        && let Ok(parsed) = serde_json::from_str::<Value>(trimmed)
    {
        let mut s = String::with_capacity(256);
        write_json_skeleton(&parsed, 0, &mut s);
        s
    } else {
        normalize_non_json_skeleton(trimmed)
    };

    let canonical = format!(
        "holmes_s1_skel_v1|status={status}|ct={media_essence}|bcode={bcode_lit}|body={body_skel}"
    );
    blake3::hash(canonical.as_bytes()).to_hex().to_string()
}

/// Bounded $O(\log N)$ true-LRU cache (`capacity = 512` by default) promoting entries on both
/// `get` and `insert`.
pub struct System1LruCache<K, V> {
    capacity: usize,
    tick: u64,
    order: BTreeMap<u64, K>,
    entries: HashMap<K, (u64, V)>,
}

impl<K: Clone + Eq + Hash, V: Clone> System1LruCache<K, V> {
    pub fn with_capacity(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            tick: 0,
            order: BTreeMap::new(),
            entries: HashMap::with_capacity(cap.min(64)),
        }
    }

    pub fn new_default() -> Self {
        Self::with_capacity(SYSTEM1_LRU_CAPACITY)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn next_tick(&mut self) -> u64 {
        self.tick = self.tick.wrapping_add(1);
        self.tick
    }

    pub fn get(&mut self, key: &K) -> Option<V> {
        let (old_tick, val) = self.entries.get(key)?.clone();
        self.order.remove(&old_tick);
        let fresh_tick = self.next_tick();
        self.order.insert(fresh_tick, key.clone());
        self.entries.insert(key.clone(), (fresh_tick, val.clone()));
        Some(val)
    }

    pub fn insert(&mut self, key: K, value: V) {
        if let Some((old_tick, _)) = self.entries.remove(&key) {
            self.order.remove(&old_tick);
        } else if self.entries.len() >= self.capacity
            && let Some((_, oldest_key)) = self.order.pop_first()
        {
            self.entries.remove(&oldest_key);
        }
        let fresh_tick = self.next_tick();
        self.order.insert(fresh_tick, key.clone());
        self.entries.insert(key, (fresh_tick, value));
    }
}

/// Atomic per-Case `16 + 8 = 24` split call budget isolating high-stakes gates from general triage.
#[derive(Debug, Default)]
pub struct System1CaseBudget {
    general_used: AtomicU32,
    high_stakes_used: AtomicU32,
}

impl System1CaseBudget {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn try_reserve_calls(&self, high_stakes: bool, count: u32) -> bool {
        if count == 0 {
            return true;
        }
        let (slot, limit) = if high_stakes {
            (&self.high_stakes_used, MAX_HIGH_STAKES_SYSTEM1_CALLS)
        } else {
            (&self.general_used, MAX_GENERAL_SYSTEM1_CALLS)
        };
        slot.fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
            cur.checked_add(count).filter(|&next| next <= limit)
        })
        .is_ok()
    }

    pub fn refund_unused(&self, high_stakes: bool, count: u32) {
        if count == 0 {
            return;
        }
        let slot = if high_stakes {
            &self.high_stakes_used
        } else {
            &self.general_used
        };
        let _ = slot.fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
            Some(cur.saturating_sub(count))
        });
    }

    pub fn general_used(&self) -> u32 {
        self.general_used.load(Ordering::Acquire)
    }

    pub fn high_stakes_used(&self) -> u32 {
        self.high_stakes_used.load(Ordering::Acquire)
    }

    pub fn total_used(&self) -> u32 {
        self.general_used().saturating_add(self.high_stakes_used())
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct ProviderHealthCounts {
    total_samples: u64,
    timeout_or_fallback_samples: u64,
    latched_degraded: bool,
}

impl ProviderHealthCounts {
    fn state(&self) -> System1HealthState {
        if self.latched_degraded
            || (self.total_samples >= DEGRADED_MIN_SAMPLES
                && self.timeout_or_fallback_samples.saturating_mul(2) > self.total_samples)
        {
            System1HealthState::Degraded
        } else {
            System1HealthState::Healthy
        }
    }
}

/// Rolling provider health tracker keyed by `provider_id`.
/// Transitions to `System1HealthState::Degraded` when `total_samples >= 10` and
/// `timeout_or_fallback_samples * 2 > total_samples` (`> 50%` failure/timeout rate).
#[derive(Debug, Default)]
pub struct ProviderHealthTracker {
    per_provider: Mutex<HashMap<String, ProviderHealthCounts>>,
}

impl ProviderHealthTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_sample(
        &self,
        provider_id: &str,
        timeout_or_fallback: bool,
    ) -> System1HealthState {
        let mut guard = self.per_provider.lock().unwrap_or_else(|e| e.into_inner());
        let entry = guard.entry(provider_id.to_string()).or_default();
        entry.total_samples = entry.total_samples.saturating_add(1);
        if timeout_or_fallback {
            entry.timeout_or_fallback_samples = entry.timeout_or_fallback_samples.saturating_add(1);
        }
        if entry.total_samples >= DEGRADED_MIN_SAMPLES
            && entry.timeout_or_fallback_samples.saturating_mul(2) > entry.total_samples
        {
            entry.latched_degraded = true;
        }
        entry.state()
    }

    pub fn health_for(&self, provider_id: &str) -> System1HealthState {
        let guard = self.per_provider.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .get(provider_id)
            .map(ProviderHealthCounts::state)
            .unwrap_or(System1HealthState::Healthy)
    }

    pub fn counts_for(&self, provider_id: &str) -> (u64, u64) {
        let guard = self.per_provider.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .get(provider_id)
            .map(|c| (c.total_samples, c.timeout_or_fallback_samples))
            .unwrap_or((0, 0))
    }
}
