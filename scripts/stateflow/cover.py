#!/usr/bin/env python3
"""Coverage cross-check: every ledger event variant and every status / control enum value in the
source must be mentioned by name somewhere in the generated diagram text.

usage: cover.py <repo> <html>
"""
import html
import re
import sys
from pathlib import Path

repo, out = Path(sys.argv[1]), Path(sys.argv[2])
raw_html = out.read_text(encoding="utf-8")
svg_m = re.search(r"<svg\b.*?</svg>", raw_html, flags=re.S)
text = html.unescape(re.sub(r"<[^>]+>", " ", svg_m.group(0) if svg_m else raw_html))


def snake(name):
    return re.sub(r"(?<!^)(?=[A-Z])", "_", name).lower()


def variants(path, enum, file=None):
    for f in ([file] if file else sorted((repo / path).rglob("*.rs"))):
        if "tests" in f.parts or f.name.endswith("tests.rs") or f.name.startswith("bench_"):
            continue
        src = f.read_text(encoding="utf-8")
        m = re.search(r"\benum " + enum + r"\s*\{", src)
        if not m:
            continue
        body = src[m.end():]
        # stop at the first top-level closing brace
        depth, end = 1, 0
        for i, ch in enumerate(body):
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    end = i
                    break
        body = body[:end]
        body = re.sub(r"///.*", "", body)
        body = re.sub(r"//[^\n]*", "", body)
        body = re.sub(r"#\[.*?\]", "", body, flags=re.S)
        names = re.findall(r"^\s*([A-Z][A-Za-z0-9]*)\s*(?:\{|\(|,|\n)", body, flags=re.M)
        return names
    return []


TOTALS = {"enums": 0, "values": 0}


def check(label, names, aliases=None):
    missing = []
    TOTALS["enums"] += 1
    TOTALS["values"] += len(names)
    for n in names:
        keys = [n, snake(n)]
        for a in (aliases or {}).get(n, []):
            keys.append(a)
        if not any(k in text for k in keys):
            missing.append(n)
    print(f"{label}: {len(names)} total, {len(names) - len(missing)} mentioned, missing: {missing or 'none'}")
    return missing


K = "crates/holmes-kernel/src/"
A = "crates/holmes-agent/src/"
R = "crates/holmes-runtime/src/"
m = []
m += check("Event variants (events.rs)", variants(K, "Event"))
m += check("CaseOperationalState", variants(K, "CaseOperationalState"))
m += check("CaseExecutionPhase", variants(K, "CaseExecutionPhase"),
           {"BlockedOnPrerequisites": ["BlockedOn…"], "NeedsOperatorReview": ["NeedsOp…"]})
m += check("AssetPromotionStatus", variants(K, "AssetPromotionStatus"))
m += check("ExecutionStatus", variants(K, "ExecutionStatus"))
m += check("DenialKind", variants(K, "DenialKind"))
m += check("EndpointSignal", variants(K, "EndpointSignal"))
m += check("EnvelopeVerdict", variants(K, "EnvelopeVerdict"))
m += check("CalibrationSource", variants(K, "CalibrationSource"))
m += check("ApprovalStatus", variants(K, "ApprovalStatus"))
m += check("ApprovalDecision", variants(K, "ApprovalDecision"))
m += check("RiskTier", variants(K, "RiskTier"))
m += check("VerificationOutcome", variants(K, "VerificationOutcome"))
m += check("InstanceVerificationStatus", variants(K, "InstanceVerificationStatus"))
m += check("FindingStatus", variants(K, "FindingStatus"))
m += check("DeferralKind", variants(K, "DeferralKind"))
m += check("RiskCoverageOutcome", variants(K, "RiskCoverageOutcome"))
m += check("PenetrationDepth", variants(K, "PenetrationDepth"))
m += check("HypothesisStatus", variants(K, "HypothesisStatus"))
m += check("GoalStatus", variants(K, "GoalStatus"))
m += check("SettlementVerdict", variants(K, "SettlementVerdict"))
m += check("IntentStatus", variants(K, "IntentStatus"))
m += check("GapStatus", variants(K, "GapStatus"))
m += check("TacticalPhase", variants(K, "TacticalPhase"),
           {"Phase1ReconAndKeyUnlock": ["Phase1"], "Phase2CoreImpact": ["Phase2"], "Phase3PerimeterHygiene": ["Phase3"]})
m += check("MissionMode", variants(K, "MissionMode"))
m += check("BlindJudgeVerdict", variants(R, "BlindJudgeVerdict"))
print("--- enums that gate a transition ---")
m += check("RequiredAxis", variants(K, "RequiredAxis"))
m += check("OpaqueBlockerKind", variants(K, "OpaqueBlockerKind"))
m += check("ExercisedWireAxis", variants(R, "ExercisedWireAxis"))
print("--- process-level control enums (agent crate) ---")
for e in ("LoopPhase", "PhaseStopReason", "BeforeTurnFlow", "NoToolCallsDecision", "AfterToolAction", "AfterBatchAction",
          "OperationalGate", "GuardAction", "CompletionGateDecision", "ArchitectMilestone", "GraphCommand", "CuratorMode",
          "LeadWakeupDecision", "StrategistDecision", "GraphTaskOutcome", "CalibrationTier", "System1HealthState"):
    m += check(e, variants(A, e))
m += check("FetchOutcome", variants(R, "FetchOutcome"))
m += check("Vault profile status", ["active", "expired"])
m += check("Reactor edges", [f"E{i}" for i in range(9)])
print("TOTALS (excluding the reactor-edge row):", {k: v - (1 if k == "enums" else 9) for k, v in TOTALS.items()})
sys.exit(1 if m else 0)
