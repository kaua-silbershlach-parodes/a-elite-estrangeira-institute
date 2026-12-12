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
