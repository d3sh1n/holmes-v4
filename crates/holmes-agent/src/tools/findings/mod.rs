//! Finding truth-gate prechecks, verification binding, root-cause/origin consolidation, and Curator.

mod curate;
mod dedup;
mod normalize_spec;
mod propose;
mod synthesize_seq;

pub(crate) use curate::build_compact_findings_batch_json;
pub(crate) use dedup::auto_merge_duplicate_findings_in_ledger;
pub(crate) use synthesize_seq::try_extract_step0_original_artifact_replay;

use self::curate::build_findings_detail_json;
use crate::tools::{ToolContext, ToolExecutor};
use serde_json::Value;

impl ToolExecutor {
    pub(in crate::tools) async fn execute_finding_tool(
        &self,
        ctx: &ToolContext,
        tool_name: &str,
        args: Value,
    ) -> std::result::Result<(Value, Option<String>), String> {
        let store = self.broker.store();
        match tool_name {
            "propose_finding" => self.execute_propose_finding(ctx, store, args).await,
            "list_findings_detail" => {
                let st = store.read_arc().map_err(|e| e.to_string())?;
                let include_rejected = args
                    .get("include_rejected")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                Ok((build_findings_detail_json(&st, include_rejected), None))
            }

            "curate_findings" => {
                let res = self.execute_curate_findings(ctx, &args)?;
                Ok((res, None))
            }
            other => Err(format!("unknown tool '{other}'")),
        }
    }
}
