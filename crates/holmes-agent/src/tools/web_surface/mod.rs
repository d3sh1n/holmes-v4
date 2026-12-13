//! Frontend SPA, Webpack/Vite chunk, and SourceMap API contract extraction (`web_surface_probe`).

mod bundle_scan;
mod probe;
mod traffic_search;

pub(in crate::tools) use bundle_scan::{chunk_security_priority_score, is_runtime_shell_script};
#[cfg(test)]
pub(crate) use bundle_scan::{discover_dynamic_frontend_chunks, extract_api_base_prefixes};
pub(in crate::tools) use probe::execute_web_surface_probe;
pub(in crate::tools) use traffic_search::{
    bind_placeholder_url_templates, extract_frontend_api_contracts, extract_structural_app_routes,
    extract_unescaped_html_embedded_configs,
};
#[cfg(test)]
#[allow(unused_imports)]
pub(crate) use traffic_search::{
    expand_contracts_with_api_prefixes, is_positive_http_client_identifier,
};

use std::collections::BTreeSet;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FrontendApiContract {
    pub method: String,
    pub path: String,
    pub target_origin: Option<String>,
    pub uses_client_wrapper: bool,
    pub body_keys: BTreeSet<String>,
    pub enum_hints: BTreeSet<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct InlineSourceMapExtraction {
    pub map_count: usize,
    pub source_names: Vec<String>,
    pub sources_text: String,
}
