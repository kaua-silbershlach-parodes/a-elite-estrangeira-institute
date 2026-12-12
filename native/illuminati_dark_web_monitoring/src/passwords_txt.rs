// ----------------------------------------------------------------------------
// 4. CREDENTIAL PARSER (passwords.txt & unique_passwords.txt)
// ----------------------------------------------------------------------------

use crate::shannon::{calculate_shannon_entropy, hash_with_salt};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, rustler::NifMap)]
pub struct CredentialRecord {
    pub soft: String,
    pub host: String,
    pub login: String,
    pub password_value: String,
    pub password_hash: String,
    pub password_entropy: f64,
    pub is_corporate_domain: bool,
    pub is_complete: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, rustler::NifMap)]
pub struct UniquePasswordRecord {
    pub password_hash: String,
    pub password_entropy: f64,
    pub length: usize,
}

pub fn parse_passwords_txt(
    content: &str,
    salt: &str,
    corporate_domain: &str,
) -> Vec<CredentialRecord> {
    let mut records = Vec::new();
    let mut current_soft = String::new();
    let mut current_host = String::new();
    let mut current_login = String::new();

    for raw_line in content.lines() {
        let line = raw_line.trim_matches('\r').trim();
        if line.is_empty() {
            continue;
        }

        if let Some((key, val)) = line.split_once(':') {
            let k = key.trim();
            let v = val.trim();
            match k {
                "Soft" => current_soft = v.to_string(),
                "Host" => current_host = v.to_string(),
                "Login" => current_login = v.to_string(),
                "Password" => {
                    let raw_pass = v.to_string();
                    let entropy = calculate_shannon_entropy(&raw_pass);
                    let pass_hash = hash_with_salt(&raw_pass, salt);
                    let is_corp = !corporate_domain.is_empty()
                        && (current_host.contains(corporate_domain)
                            || current_login.ends_with(corporate_domain));

                    let redacted_login = if current_login.is_empty() {
                        "".to_string()
                    } else {
                        "[REDACTED_PRIVACY_BY_DESIGN]".to_string()
                    };

                    let stored_pass = "[REDACTED_PRIVACY_BY_DESIGN]".to_string();

                    records.push(CredentialRecord {
                        soft: current_soft.clone(),
                        host: current_host.clone(),
                        login: redacted_login,
                        password_value: stored_pass,
                        password_hash: pass_hash,
                        password_entropy: entropy,
                        is_corporate_domain: is_corp,
                        is_complete: !current_login.is_empty() && !raw_pass.is_empty(),
                    });
                }
                _ => {}
            }
        }
    }

    records
}

pub fn parse_unique_passwords_txt(content: &str, salt: &str) -> Vec<UniquePasswordRecord> {
    let mut records = Vec::new();

    for raw_line in content.lines() {
        let pass = raw_line.trim_matches('\r').trim();
        if pass.is_empty() {
            continue;
        }

        let entropy = calculate_shannon_entropy(pass);
        let pass_hash = hash_with_salt(pass, salt);

        records.push(UniquePasswordRecord {
            password_hash: pass_hash,
            password_entropy: entropy,
            length: pass.len(),
        });
    }

    records
}

// ----------------------------------------------------------------------------
// CREDENTIAL BLOCK VARIANTS (validated format census)
// Browser logins and all-passwords files use URL/Username/Password blocks
// with an optional Application line. Tabular variant lines start with a URL
// scheme. Values are redacted or hashed only, as in the classic parser.
// ----------------------------------------------------------------------------

#[derive(Debug, Default, Clone, Serialize, Deserialize, rustler::NifMap)]
pub struct CredentialVariantSummary {
    pub blocks: usize,
    pub complete_blocks: usize,
    pub application_lines: usize,
    pub tabular_lines: usize,
    pub host_hashes: Vec<String>,
}

pub fn parse_credential_variant(
    content: &str,
    salt: &str,
    corporate_domain: &str,
) -> CredentialVariantSummary {
    let mut summary = CredentialVariantSummary::default();
    let mut has_url = false;
    let mut has_login = false;
    let mut has_password = false;

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("https://") || trimmed.starts_with("http://") || trimmed.starts_with("android://") {
            summary.tabular_lines += 1;
            continue;
        }
        if let Some((key, value)) = trimmed.split_once(':') {
            match key.trim().to_lowercase().as_str() {
                "url" => {
                    if has_url {
                        summary.blocks += 1;
                        if has_login && has_password {
                            summary.complete_blocks += 1;
                        }
                    }
                    has_url = true;
                    has_login = false;
                    has_password = false;
                    let host = value
                        .trim()
                        .split("://")
                        .nth(1)
                        .unwrap_or(value.trim())
                        .split('/')
                        .next()
                        .unwrap_or("");
                    if host.contains('.') {
                        summary.host_hashes.push(crate::shannon::hash_with_salt(
                            &host.to_lowercase(),
                            salt,
                        ));
                    }
                    let _ = corporate_domain;
                }
                "username" | "login" => has_login = !value.trim().is_empty(),
                "password" => has_password = !value.trim().is_empty(),
                "application" => summary.application_lines += 1,
                _ => {}
            }
        }
    }
    if has_url {
        summary.blocks += 1;
        if has_login && has_password {
            summary.complete_blocks += 1;
        }
    }
    summary
}
