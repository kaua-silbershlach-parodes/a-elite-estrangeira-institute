// ----------------------------------------------------------------------------
// 5. FAST-PATH DOMAIN DETECT PARSER (domain detect.txt)
// ----------------------------------------------------------------------------

use serde::{Deserialize, Serialize};

#[derive(Debug, Default, Clone, Serialize, Deserialize, rustler::NifMap)]
pub struct DomainDetectSummary {
    pub empty_category_headers: usize,
    pub is_crypto_target: bool,
    pub is_banking_target: bool,
    pub detected_domains: Vec<String>,
}

pub fn parse_domain_detect(content: &str) -> DomainDetectSummary {
    let mut summary = DomainDetectSummary::default();

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let lower = trimmed.to_lowercase();
        if trimmed.ends_with(':') && !trimmed.contains(' ') {
            summary.empty_category_headers += 1;
            continue;
        }
        if lower.contains("[crypt_label]") {
            summary.is_crypto_target = true;
        }
        if lower.contains("[banking]") || lower.contains("bank") {
            summary.is_banking_target = true;
        }

        let candidate = match trimmed.find("] ") {
            Some(pos) => &trimmed[pos + 2..],
            None => trimmed,
        };
        if let Some(domain) = candidate
            .split_whitespace()
            .map(|token| token.trim_matches(|c: char| !c.is_alphanumeric() && c != '.' && c != '-'))
            .find(|token| token.contains('.') && !token.contains(':'))
        {
            summary.detected_domains.push(domain.to_string());
        }
    }

    summary
}
