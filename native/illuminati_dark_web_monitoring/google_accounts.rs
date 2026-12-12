// ----------------------------------------------------------------------------
// GOOGLE ACCOUNTS PARSER (validated batch 006)
// One record per line: <opaque account token>:<numeric account id>.
// Both segments are credential-equivalent: only redacted placeholders,
// salted hashes, lengths and entropy are exposed. Never raw values.
// Category: UserIdentity, subcategory FederatedAuth, type AccountToken.
// ----------------------------------------------------------------------------

use crate::shannon::{calculate_shannon_entropy, hash_with_salt};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, rustler::NifMap)]
pub struct GoogleAccountRecord {
    pub token_value: String,
    pub token_hash: String,
    pub token_length: usize,
    pub token_entropy: f64,
    pub account_id_hash: String,
    pub account_id_length: usize,
    pub has_long_lived_token_pattern: bool,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize, rustler::NifMap)]
pub struct GoogleAccountsSummary {
    pub records: Vec<GoogleAccountRecord>,
    pub total_lines: usize,
    pub parsed_records: usize,
    pub unknown_lines: usize,
}

pub fn parse_google_accounts(content: &str, salt: &str) -> GoogleAccountsSummary {
    let mut summary = GoogleAccountsSummary::default();

    for line in content.lines() {
        let trimmed = line.trim();
        summary.total_lines += 1;
        if trimmed.is_empty() {
            continue;
        }

        let Some((token, account_id)) = trimmed.rsplit_once(':') else {
            summary.unknown_lines += 1;
            continue;
        };

        if account_id.is_empty() || !account_id.chars().all(|c| c.is_ascii_digit()) {
            summary.unknown_lines += 1;
            continue;
        }

        let has_long_lived_token_pattern = token.len() >= 50
            && token
                .chars()
                .next()
                .map(|c| c.is_ascii_digit())
                .unwrap_or(false)
            && token[1..].starts_with("//");

        summary.records.push(GoogleAccountRecord {
            token_value: "[REDACTED_PRIVACY_BY_DESIGN]".to_string(),
            token_hash: hash_with_salt(token, salt),
            token_length: token.len(),
            token_entropy: calculate_shannon_entropy(token),
            account_id_hash: hash_with_salt(account_id, salt),
            account_id_length: account_id.len(),
            has_long_lived_token_pattern,
        });
        summary.parsed_records += 1;
    }

    summary
}
