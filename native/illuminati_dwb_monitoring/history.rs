// ----------------------------------------------------------------------------
// BROWSER HISTORY SUMMARY (validated coverage map, families C/D/G)
// Metadata only: record counts and salted domain hashes. Raw URLs, titles
// and timestamps are never persisted.
// ----------------------------------------------------------------------------

use crate::shannon::hash_with_salt;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Debug, Default, Clone, Serialize, Deserialize, rustler::NifMap)]
pub struct HistorySummary {
    pub total_lines: usize,
    pub url_records: usize,
    pub unique_domain_hashes: Vec<String>,
    pub https_records: usize,
    pub http_records: usize,
}

pub fn parse_history(content: &str, salt: &str) -> HistorySummary {
    let mut summary = HistorySummary::default();
    let mut domains = HashSet::new();

    for line in content.lines() {
        summary.total_lines += 1;
        for token in line.split_whitespace() {
            let token = token.trim_matches(|c| c == '"' || c == ',' || c == '\'');
            let Some(after_scheme) = token.split("://").nth(1) else {
                continue;
            };
            let host = after_scheme.split('/').next().unwrap_or("");
            let host = host.split(':').next().unwrap_or("");
            if !host.contains('.') {
                continue;
            }
            summary.url_records += 1;
            if token.starts_with("https://") {
                summary.https_records += 1;
            } else if token.starts_with("http://") {
                summary.http_records += 1;
            }
            domains.insert(hash_with_salt(&host.to_lowercase(), salt));
        }
    }
    summary.unique_domain_hashes = domains.into_iter().collect();
    summary
}
