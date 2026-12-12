// ----------------------------------------------------------------------------
// 6. AUTOFILL & PII SCANNER (Autofill logs)
// ----------------------------------------------------------------------------

use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Debug, Default, Clone, Serialize, Deserialize, rustler::NifMap)]
pub struct AutofillSummary {
    pub extracted_emails: Vec<String>,
    pub has_corporate_email: bool,
}

pub fn parse_autofill(content: &str, corporate_domain: &str) -> AutofillSummary {
    let mut emails = HashSet::new();
    let mut has_corp = false;

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.contains('@') {
            for word in trimmed.split_whitespace() {
                if word.contains('@') && word.contains('.') {
                    let clean_email = word.trim_matches(|c: char| {
                        !c.is_alphanumeric() && c != '@' && c != '.' && c != '_' && c != '-'
                    });
                    if !clean_email.is_empty() && clean_email.contains('@') {
                        if !corporate_domain.is_empty()
                            && clean_email.ends_with(corporate_domain)
                        {
                            has_corp = true;
                        }
                        emails.insert(clean_email.to_string());
                    }
                }
            }
        }
    }

    AutofillSummary {
        extracted_emails: emails
            .iter()
            .map(|_| "[REDACTED_PRIVACY_BY_DESIGN]".to_string())
            .collect(),
        has_corporate_email: has_corp,
    }
}
