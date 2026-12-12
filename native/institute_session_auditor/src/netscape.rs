// ----------------------------------------------------------------------------
// FILE 2: src/netscape.rs
// ----------------------------------------------------------------------------
pub mod netscape {
    use crate::shannon::{calculate_shannon_entropy, classify_token, TokenCategory};
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Clone, Serialize, Deserialize, rustler::NifMap)]
    pub struct CookieRecord {
        pub domain: String,
        pub include_subdomains: bool,
        pub path: String,
        pub secure: bool,
        pub expiration: i64,
        pub name: String,
        pub value: String,
        pub token_hash: String,
        pub entropy: f64,
        pub category: TokenCategory,
    }

    fn hash_token_with_salt(value: &str, salt: &str) -> String {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};

        let mut hasher = DefaultHasher::new();
        value.hash(&mut hasher);
        salt.hash(&mut hasher);
        format!("{:x}", hasher.finish())
    }

    pub fn parse_netscape_cookies(content: &str, salt: &str) -> Vec<CookieRecord> {
        let mut records = Vec::new();

        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }

            let parts: Vec<&str> = line.split('\t').collect();
            if parts.len() >= 7 {
                let domain = parts[0].to_string();
                let include_subdomains = parts[1].eq_ignore_ascii_case("true");
                let path = parts[2].to_string();
                let secure = parts[3].eq_ignore_ascii_case("true");
                let expiration = parts[4].parse::<i64>().unwrap_or(0);
                let name = parts[5].to_string();
                let raw_val = parts[6].to_string();

                let entropy = calculate_shannon_entropy(&raw_val);
                let category = classify_token(&name, &raw_val, entropy);
                let token_hash = hash_token_with_salt(&raw_val, salt);

                let stored_val = "[REDACTED_PRIVACY_BY_DESIGN]".to_string();

                records.push(CookieRecord {
                    domain,
                    include_subdomains,
                    path,
                    secure,
                    expiration,
                    name,
                    value: stored_val,
                    token_hash,
                    entropy,
                    category,
                });
            }
        }

        records
    }
}
