//! Frontend SPA, Webpack/Vite chunk, and SourceMap API contract extraction (`web_surface_probe`).

mod bundle_scan;
mod probe;
mod traffic_search;

#[cfg(test)]
pub(crate) use bundle_scan::{discover_dynamic_frontend_chunks, extract_api_base_prefixes};
pub(in crate::tools) use probe::execute_web_surface_probe;

use std::collections::BTreeSet;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FrontendApiContract {
    pub method: String,
    pub path: String,
    pub target_origin: Option<String>,
    pub body_keys: BTreeSet<String>,
    pub enum_hints: BTreeSet<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct InlineSourceMapExtraction {
    pub map_count: usize,
    pub source_names: Vec<String>,
    pub sources_text: String,
}
