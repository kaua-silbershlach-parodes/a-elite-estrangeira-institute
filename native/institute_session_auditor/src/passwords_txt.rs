// =====================================================================
// MODULE 4: passwords_txt.rs (Dual Parser for passwords.txt & unique_passwords.txt)
// =====================================================================

use crate::shannon::{calculate_shannon_entropy, hash_token_with_salt};
use serde::{Deserialize, Serialize};

#[derive(Debug, Default, Clone, Serialize, Deserialize, rustler::NifMap)]
pub struct CredentialRecord {
    pub soft: String,
    pub host: String,
    pub login: String,
    pub password_hash: String,
    pub password_entropy: f64,
    pub is_corporate_domain: bool,
    pub redacted_password: String,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize, rustler::NifMap)]
pub struct UniquePasswordRecord {
    pub password_hash: String,
    pub password_entropy: f64,
    pub redacted_password: String,
}

/// Parses structured `passwords.txt` logs (Soft / Host / Login / Password blocks).
pub fn parse_passwords_log(content: &str, salt: &str) -> Vec<CredentialRecord> {
    let mut records = Vec::new();
    let mut current_soft = String::new();
    let mut current_host = String::new();
    let mut current_login = String::new();
    let mut current_pass = String::new();

    for raw_line in content.lines() {
        let line = raw_line.trim_matches('\r').trim();
        if line.is_empty() {
            if !current_host.is_empty() || !current_pass.is_empty() || !current_login.is_empty() {
                let entropy = calculate_shannon_entropy(&current_pass);
                let pass_hash = hash_token_with_salt(&current_pass, salt);
                let lower_host = current_host.to_lowercase();
                let is_corp = lower_host.contains("gov");

                let redacted_login = if current_login.is_empty() {
                    "".to_string()
                } else {
                    "[REDACTED_PRIVACY_BY_DESIGN]".to_string()
                };

                let displayed_pass = if !current_pass.is_empty() {
                    "[REDACTED_PRIVACY_BY_DESIGN]".to_string()
                } else {
                    "".to_string()
                };

                records.push(CredentialRecord {
                    soft: current_soft.clone(),
                    host: current_host.clone(),
                    login: redacted_login,
                    password_hash: pass_hash,
                    password_entropy: entropy,
                    is_corporate_domain: is_corp,
                    redacted_password: displayed_pass,
                });

                current_soft.clear();
                current_host.clear();
                current_login.clear();
                current_pass.clear();
            }
            continue;
        }

        if let Some((key, val)) = line.split_once(':') {
            let k = key.trim();
            let v = val.trim();
            match k {
                "Soft" => current_soft = v.to_string(),
                "Host" => current_host = v.to_string(),
                "Login" => current_login = v.to_string(),
                "Password" => current_pass = v.to_string(),
                _ => {}
            }
        }
    }

    // Flush last block if file does not end with blank line
    if !current_host.is_empty() || !current_pass.is_empty() || !current_login.is_empty() {
        let entropy = calculate_shannon_entropy(&current_pass);
        let pass_hash = hash_token_with_salt(&current_pass, salt);
        let lower_host = current_host.to_lowercase();
        let is_corp = lower_host.contains("gov");

        let redacted_login = if current_login.is_empty() {
            "".to_string()
        } else {
            "[REDACTED_PRIVACY_BY_DESIGN]".to_string()
        };

        let displayed_pass = if !current_pass.is_empty() {
            "[REDACTED_PRIVACY_BY_DESIGN]".to_string()
        } else {
            "".to_string()
        };

        records.push(CredentialRecord {
            soft: current_soft,
            host: current_host,
            login: redacted_login,
            password_hash: pass_hash,
            password_entropy: entropy,
            is_corporate_domain: is_corp,
            redacted_password: displayed_pass,
        });
    }

    records
}

/// Parses plain-text `unique_passwords.txt` logs (one unique raw password per line).
pub fn parse_unique_passwords_log(content: &str, salt: &str) -> Vec<UniquePasswordRecord> {
    let mut records = Vec::new();

    for raw_line in content.lines() {
        let raw_pass = raw_line.trim_matches('\r').trim();
        if raw_pass.is_empty() {
            continue;
        }

        let entropy = calculate_shannon_entropy(raw_pass);
        let pass_hash = hash_token_with_salt(raw_pass, salt);

        let displayed_pass = "[REDACTED_PRIVACY_BY_DESIGN]".to_string();

        records.push(UniquePasswordRecord {
            password_hash: pass_hash,
            password_entropy: entropy,
            redacted_password: displayed_pass,
        });
    }

    records
}
