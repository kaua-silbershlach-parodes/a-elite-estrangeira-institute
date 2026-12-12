// ----------------------------------------------------------------------------
// NOTICE / CHANNEL REDIRECT PARSER (validated batch 005, ATTENTION.txt)
// Commercial notice files redirecting to external channels. Only presence
// and marker counts are recorded: URLs and handles are never persisted.
// ----------------------------------------------------------------------------

use serde::{Deserialize, Serialize};

#[derive(Debug, Default, Clone, Serialize, Deserialize, rustler::NifMap)]
pub struct NoticeSummary {
    pub total_lines: usize,
    pub content_lines: usize,
    pub url_lines: usize,
    pub channel_marker_lines: usize,
    pub sales_marker_lines: usize,
    pub is_channel_redirect: bool,
}

pub fn parse_notice(content: &str) -> NoticeSummary {
    let mut summary = NoticeSummary::default();

    for line in content.lines() {
        summary.total_lines += 1;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        summary.content_lines += 1;
        let lower = trimmed.to_lowercase();
        if lower.contains("http://") || lower.contains("https://") || lower.contains("www.") {
            summary.url_lines += 1;
        }
        if lower.contains("telegram") || lower.contains("channel") || lower.contains("support") {
            summary.channel_marker_lines += 1;
        }
        if ["sell", "buy", "sale", "price", "shop", "store"]
            .iter()
            .any(|marker| lower.contains(marker))
        {
            summary.sales_marker_lines += 1;
        }
    }

    summary.is_channel_redirect = summary.url_lines > 0 && summary.channel_marker_lines > 0;
    summary
}
