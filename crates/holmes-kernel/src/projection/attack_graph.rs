use std::collections::BTreeSet;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::events_view::clip_utf8;
use crate::cognition::IntentStatus;
use crate::model::{ApprovalStatus, TargetSpec};
use crate::state::CaseState;

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct AttackGraphNode {
    pub id: String,
    pub kind: String,
    pub label: String,
    pub status: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct AttackGraphEdge {
    pub from: String,
    pub to: String,
    pub relation: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct AttackGraphView {
    pub case_id: String,
    pub revision: u64,
    pub nodes: Vec<AttackGraphNode>,
    pub edges: Vec<AttackGraphEdge>,
}

impl CaseState {
    /// Build a causal Attack & Cognition Graph for the Web SPA visualizer.
    pub fn attack_graph(&self) -> AttackGraphView {
        let mut nodes = Vec::new();
        let mut edges = Vec::new();
        let mut seen = BTreeSet::new();

        let mut push_node = |id: String, kind: &str, label: String, status: String| {
            if seen.insert(id.clone()) {
                nodes.push(AttackGraphNode {
                    id,
                    kind: kind.to_string(),
                    label,
                    status,
                });
            }
        };

        for (key, spec) in &self.targets {
            let label = match spec {
                TargetSpec::Organization { name, .. } => format!("{name} ({key})"),
                _ => key.clone(),
            };
            push_node(
                format!("target:{key}"),
                "target",
                clip_utf8(&label, 72),
                match spec {
                    TargetSpec::Organization { .. } => "osint_seed",
                    TargetSpec::DomainWildcard { .. } => "wildcard_scope",
                    _ => "in_scope",
                }
                .into(),
            );
        }
        for asset in self.discovered_assets.values() {
            let dest_key = asset.target.canonical_key();
            let dest_nid = format!("target:{dest_key}");
            push_node(
                dest_nid.clone(),
                "target",
                clip_utf8(&dest_key, 72),
                format!("{:?}", asset.status).to_ascii_lowercase(),
            );
            edges.push(AttackGraphEdge {
                from: format!("target:{}", asset.source_target_key),
                to: dest_nid,
                relation: format!("osint:{}", asset.source),
            });
        }
        for goal in self.goals.values() {
            let nid = format!("goal:{}", goal.id);
            push_node(
                nid.clone(),
                "goal",
                clip_utf8(&goal.title, 72),
                format!("{:?}", goal.status).to_ascii_lowercase(),
            );
            if let Some(pid) = &goal.parent_id {
                edges.push(AttackGraphEdge {
                    from: format!("goal:{pid}"),
                    to: nid.clone(),
                    relation: "sub_goal".into(),
                });
            }
            if let Some(target) = &goal.target {
                edges.push(AttackGraphEdge {
                    from: nid,
                    to: format!("target:{target}"),
                    relation: "targets".into(),
                });
            }
        }
        for chain in self.product_models.values() {
            if let Some(pm) = chain.current() {
                let nid = format!("pm:{}", pm.id);
                push_node(
                    nid.clone(),
                    "product_model",
                    format!("{} v{}", pm.id, pm.version),
                    format!("{} entries", pm.entries.len()),
                );
                edges.push(AttackGraphEdge {
                    from: format!("target:{}", pm.target),
                    to: nid,
                    relation: "modeled_by".into(),
                });
            }
        }
        for chain in self.invariants.values() {
            if let Some(inv) = chain.current() {
                let nid = format!("inv:{}", inv.id);
                push_node(
                    nid.clone(),
                    "invariant",
                    clip_utf8(&inv.statement, 80),
                    format!("v{}", inv.version),
                );
                edges.push(AttackGraphEdge {
                    from: format!("pm:{}", inv.product_model_ref.object_id),
                    to: nid,
                    relation: "constrains".into(),
                });
            }
        }
        for hyp in self.hypotheses.values() {
            let nid = format!("hyp:{}", hyp.id);
            push_node(
                nid.clone(),
                "hypothesis",
                clip_utf8(&hyp.title, 80),
                format!("{:?}", hyp.status).to_ascii_lowercase(),
            );
            if let Some(inv) = &hyp.invariant_ref {
                edges.push(AttackGraphEdge {
                    from: format!("inv:{}", inv.object_id),
                    to: nid.clone(),
                    relation: "targets".into(),
                });
            } else {
                edges.push(AttackGraphEdge {
                    from: format!("target:{}", hyp.target),
                    to: nid.clone(),
                    relation: "hypothesizes".into(),
                });
            }
            for other in &hyp.competing_hypothesis_ids {
                edges.push(AttackGraphEdge {
                    from: nid.clone(),
                    to: format!("hyp:{other}"),
                    relation: "competes_with".into(),
                });
            }
        }
        for prim in self.primitives.values().filter(|p| !p.invalidated) {
            let nid = format!("prim:{}", prim.id);
            push_node(
                nid.clone(),
                "primitive",
                format!("{}: {}", prim.kind, clip_utf8(&prim.summary, 60)),
                if prim.verified {
                    "verified"
                } else {
                    "observed"
                }
                .into(),
            );
            edges.push(AttackGraphEdge {
                from: format!("target:{}", prim.target),
                to: nid,
                relation: "yields_primitive".into(),
            });
        }
        for gap in self.gaps.values() {
            let nid = format!("gap:{}", gap.id);
            push_node(
                nid.clone(),
                "gap",
                clip_utf8(&gap.required_capability, 70),
                format!("{:?}", gap.status).to_ascii_lowercase(),
            );
            if let Some(inv_id) = &gap.target_invariant_id {
                edges.push(AttackGraphEdge {
                    from: nid.clone(),
                    to: format!("inv:{inv_id}"),
                    relation: "needed_to_break".into(),
                });
            } else {
                edges.push(AttackGraphEdge {
                    from: format!("target:{}", gap.target),
                    to: nid.clone(),
                    relation: "missing_cap".into(),
                });
            }
            for pid in &gap.bridged_by_primitive_ids {
                edges.push(AttackGraphEdge {
                    from: format!("prim:{pid}"),
                    to: nid.clone(),
                    relation: "bridges".into(),
                });
            }
        }
        // Render active, parked, and capability-chained Intent frontier nodes on the causal graph!
        for intent in self.intents.values() {
            if matches!(intent.status, IntentStatus::Pruned | IntentStatus::Merged) {
                continue;
            }
            let nid = format!("intent:{}", intent.id);
            let ready = self.is_intent_dag_ready(intent);
            let score = self.intent_search_score(intent);
            let st_str = if intent.status == IntentStatus::Open && !ready {
                format!("dag_blocked · S{score}")
            } else if intent.status == IntentStatus::HoldDeferred {
                format!("HOLD_DEFERRED · S{score}")
            } else {
                format!(
                    "{} · S{score}",
                    format!("{:?}", intent.status).to_ascii_lowercase()
                )
            };
            push_node(nid.clone(), "intent", clip_utf8(&intent.title, 70), st_str);
            for dep in &intent.depends_on_intent_ids {
                edges.push(AttackGraphEdge {
                    from: format!("intent:{dep}"),
                    to: nid.clone(),
                    relation: "unlocks".into(),
                });
            }
            for pid in &intent.source_primitive_ids {
                edges.push(AttackGraphEdge {
                    from: format!("prim:{pid}"),
                    to: nid.clone(),
                    relation: "powers".into(),
                });
            }
            for gid in &intent.fills_gap_ids {
                edges.push(AttackGraphEdge {
                    from: nid.clone(),
                    to: format!("gap:{gid}"),
                    relation: "fills_gap".into(),
                });
            }
            if intent.depends_on_intent_ids.is_empty()
                && intent.source_primitive_ids.is_empty()
                && let Some(t) = &intent.target
            {
                edges.push(AttackGraphEdge {
                    from: format!("target:{t}"),
                    to: nid,
                    relation: format!("{:?}", intent.kind).to_ascii_lowercase(),
                });
            }
        }
        for finding in self.findings.values() {
            let nid = format!("finding:{}", finding.id);
            push_node(
                nid.clone(),
                "finding",
                clip_utf8(&finding.title, 80),
                format!("{:?}", finding.status).to_ascii_lowercase(),
            );
            if let Some(hid) = &finding.hypothesis_id {
                edges.push(AttackGraphEdge {
                    from: format!("hyp:{hid}"),
                    to: nid.clone(),
                    relation: "proves".into(),
                });
            }
            for pid in &finding.primitive_ids {
                edges.push(AttackGraphEdge {
                    from: format!("prim:{pid}"),
                    to: nid.clone(),
                    relation: "chains_into".into(),
                });
            }
        }
        // Highlight pending risk approvals on the graph if any exist.
        for req in self.approvals.values() {
            if matches!(req.status, ApprovalStatus::Pending) {
                let nid = format!("approval:{}", req.id);
                push_node(
                    nid.clone(),
                    "approval",
                    clip_utf8(&req.summary, 70),
                    "pending".into(),
                );
                if let Some(target) = &req.target {
                    edges.push(AttackGraphEdge {
                        from: format!("target:{target}"),
                        to: nid,
                        relation: "gated_by".into(),
                    });
                }
            }
        }

        AttackGraphView {
            case_id: self.case_id.clone(),
            revision: self.revision,
            nodes,
            edges,
        }
    }
}
