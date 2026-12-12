// ----------------------------------------------------------------------------
// BROWSER PROFILE COMPANION ARTIFACTS (validated coverage map, family B)
// Per-profile companion files: MasterKeys, Path, Version, UA, FingerPrint,
// Bookmarks, Download, Credits, Local Storages. Metadata only: presence,
// counts, lengths and salted hashes. Master key material and URLs are never
// stored or revealed raw; LevelDB content is never opened.
// ----------------------------------------------------------------------------

use crate::shannon::hash_with_salt;
use serde::{Deserialize, Serialize};

#[derive(Debug, Default, Clone, Serialize, Deserialize, rustler::NifMap)]
pub struct BrowserProfileSummary {
    pub master_key_files: usize,
    pub master_key_hashes: Vec<String>,
    pub path_files: usize,
    pub version_files: usize,
    pub user_agent_files: usize,
    pub fingerprint_files: usize,
    pub bookmark_records: usize,
    pub download_records: usize,
    pub url_domain_hashes: Vec<String>,
    pub credit_records: usize,
    pub local_storage_present: bool,
}

fn domain_of(url: &str) -> Option<String> {
    let after_scheme = url.split("://").nth(1)?;
    let host = after_scheme.split('/').next()?;
    let host = host.split(':').next()?;
    if host.contains('.') {
        Some(host.to_lowercase())
    } else {
        None
    }
}

/// Summarize one companion artifact by category name and content.
/// Content is inspected in RAM only; outputs are counts and hashes.
pub fn summarize_browser_artifact(
    summary: &mut BrowserProfileSummary,
    category: &str,
    content: &str,
    salt: &str,
) {
    match category.to_lowercase().as_str() {
        "masterkeys" => {
            summary.master_key_files += 1;
            summary.master_key_hashes.push(hash_with_salt(content.trim(), salt));
        }
        "path" => summary.path_files += 1,
        "version" => summary.version_files += 1,
        "ua" => summary.user_agent_files += 1,
        "fingerprint" => summary.fingerprint_files += 1,
        "bookmarks" | "download" => {
            for token in content.split_whitespace() {
                if let Some(domain) = domain_of(token.trim_matches(|c| c == '"' || c == ',')) {
                    if category.eq_ignore_ascii_case("bookmarks") {
                        summary.bookmark_records += 1;
                    } else {
                        summary.download_records += 1;
                    }
                    summary.url_domain_hashes.push(hash_with_salt(&domain, salt));
                }
            }
        }
        "credits" | "creditcards" => {
            summary.credit_records += content.lines().filter(|l| !l.trim().is_empty()).count();
        }
        "local storages" | "local storage" => summary.local_storage_present = true,
        _ => {}
    }
}
