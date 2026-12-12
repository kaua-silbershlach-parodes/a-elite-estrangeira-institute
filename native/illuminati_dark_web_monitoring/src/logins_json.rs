// ----------------------------------------------------------------------------
// BROWSER LOGINS JSON PARSER (validated batch 008)
// Structured login vault export. Metadata only: counts, key presence and
// salted hashes. Encrypted fields are never decrypted or persisted raw.
// ----------------------------------------------------------------------------

use crate::shannon::hash_with_salt;
use serde::{Deserialize, Serialize};

#[derive(Debug, Default, Clone, Serialize, Deserialize, rustler::NifMap)]
pub struct LoginsJsonSummary {
    pub total_records: usize,
    pub active_records: usize,
    pub tombstone_records: usize,
    pub https_hostnames: usize,
    pub empty_form_submit_urls: usize,
    pub null_http_realms: usize,
    pub encrypted_username_present: usize,
    pub encrypted_password_present: usize,
    pub hostname_hashes: Vec<String>,
    pub guid_hashes: Vec<String>,
    pub has_vulnerable_passwords_list: bool,
    pub has_sync_block: bool,
}

fn count_occurrences(content: &str, needle: &str) -> usize {
    content.matches(needle).count()
}

/// Structural scan without a JSON dependency: key presence and counts only.
/// Hostname and guid values are hashed in RAM when extracted by pattern.
pub fn parse_logins_json(content: &str, salt: &str) -> LoginsJsonSummary {
    let mut summary = LoginsJsonSummary::default();
    summary.total_records = count_occurrences(content, "\"hostname\"")
        + count_occurrences(content, "\"deleted\":true")
        + count_occurrences(content, "\"deleted\": true");
    summary.tombstone_records = count_occurrences(content, "\"deleted\":true")
        + count_occurrences(content, "\"deleted\": true");
    summary.active_records = summary.total_records.saturating_sub(summary.tombstone_records);
    summary.https_hostnames = count_occurrences(content, "\"hostname\":\"https://")
        + count_occurrences(content, "\"hostname\": \"https://");
    summary.empty_form_submit_urls = count_occurrences(content, "\"formSubmitURL\":\"\"")
        + count_occurrences(content, "\"formSubmitURL\": \"\"");
    summary.null_http_realms = count_occurrences(content, "\"httpRealm\":null")
        + count_occurrences(content, "\"httpRealm\": null");
    summary.encrypted_username_present = count_occurrences(content, "\"encryptedUsername\"");
    summary.encrypted_password_present = count_occurrences(content, "\"encryptedPassword\"");
    summary.has_vulnerable_passwords_list =
        content.contains("\"potentiallyVulnerablePasswords\"");
    summary.has_sync_block = content.contains("\"sync\"");

    for key in ["\"hostname\":\"", "\"guid\":\""] {
        let mut rest = content;
        while let Some(pos) = rest.find(key) {
            let after = &rest[pos + key.len()..];
            if let Some(end) = after.find('"') {
                let value = &after[..end];
                if key.contains("hostname") {
                    summary.hostname_hashes.push(hash_with_salt(value, salt));
                } else {
                    summary.guid_hashes.push(hash_with_salt(value, salt));
                }
                rest = &after[end..];
            } else {
                break;
            }
        }
    }
    summary
}
