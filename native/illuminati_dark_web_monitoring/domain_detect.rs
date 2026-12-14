// ----------------------------------------------------------------------------
// FAST-PATH DOMAIN DETECT PARSER
// ----------------------------------------------------------------------------

use serde::{Deserialize, Serialize};

#[derive(Debug, Default, Clone, Serialize, Deserialize, rustler::NifMap)]
pub struct DomainDetectSummary {
    pub empty_category_headers: usize,
    pub is_crypto_target: bool,
    pub is_banking_target: bool,
    pub detected_domain_hashes: Vec<String>,
}

pub fn parse_domain_detect(content: &str, salt: &str) -> DomainDetectSummary {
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
            summary
                .detected_domain_hashes
                .push(crate::shannon::hash_with_salt(&domain.to_lowercase(), salt));
        }
    }

    summary
}

// ----------------------------------------------------------------------------
// DOMAIN DETECT SECTION VARIANT (validated format census)
// Section headers such as LoginData and Cookies, with detected domains
// listed below each section. Domains are normalized and hashed only.
// ----------------------------------------------------------------------------

#[derive(Debug, Default, Clone, Serialize, Deserialize, rustler::NifMap)]
pub struct DomainSectionSummary {
    pub sections: usize,
    pub login_data_entries: usize,
    pub cookie_entries: usize,
    pub domain_hashes: Vec<String>,
}

pub fn parse_domain_sections(content: &str, salt: &str) -> DomainSectionSummary {
    let mut summary = DomainSectionSummary::default();
    let mut current = String::new();

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if matches!(trimmed, "LoginData" | "Cookies" | "Passwords" | "Autofill") {
            summary.sections += 1;
            current = trimmed.to_lowercase();
            continue;
        }
        if trimmed.contains('.') && !trimmed.contains(' ') {
            match current.as_str() {
                "logindata" => summary.login_data_entries += 1,
                "cookies" => summary.cookie_entries += 1,
                _ => {}
            }
            summary
                .domain_hashes
                .push(crate::shannon::hash_with_salt(&trimmed.to_lowercase(), salt));
        }
    }
    summary
}
