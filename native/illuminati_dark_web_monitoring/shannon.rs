// =====================================================================
// SHANNON ENTROPY & TOKEN CLASSIFICATION
// =====================================================================

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, rustler::NifUnitEnum)]
pub enum TokenCategory {
    UserIdentity,
    DeviceTelemetry,
    IntegrityNonce,
    PreferencesLocale,
    AnalyticsTracking,
    Generic,
}

/// Calculates Shannon Entropy in bits per character.
pub fn calculate_shannon_entropy(input: &str) -> f64 {
    if input.is_empty() {
        return 0.0;
    }

    let mut frequencies = HashMap::new();
    for ch in input.chars() {
        *frequencies.entry(ch).or_insert(0) += 1;
    }

    let len = input.chars().count() as f64;
    frequencies.values().fold(0.0, |acc, &count| {
        let p = (count as f64) / len;
        acc - p * p.log2()
    })
}

// Helper for Privacy-by-Design Salted Hash.
// HMAC-SHA-256 keyed by the external salt: deterministic across executions
// and versions, unlike the standard library default hasher.
pub fn hash_with_salt(value: &str, salt: &str) -> String {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;

    let mut mac = Hmac::<Sha256>::new_from_slice(salt.as_bytes())
        .expect("HMAC accepts keys of any length");
    mac.update(value.as_bytes());
    mac.finalize()
        .into_bytes()
        .iter()
        .map(|byte| format!("{:02x}", byte))
        .collect()
}

/// Classifies tokens into 5 categories based on names, signatures, and Shannon entropy.
pub fn classify_token(name: &str, value: &str, entropy: f64) -> TokenCategory {
    if let Some(category) = crate::taxonomy::classify_exact(name) {
        return category;
    }
    if let Some(category) = crate::taxonomy::classify_pattern(name) {
        return category;
    }
    let lower_name = name.to_lowercase();

    // 1. Device Context & Telemetry
    if lower_name.contains("device")
        || lower_name.contains("muid")
        || lower_name.contains("guid")
        || lower_name.contains("visitor")
        || lower_name.contains("x-melli")
        || lower_name.contains("telemetry")
        || lower_name.contains("mc1")
        || lower_name.contains("msfpc")
        || lower_name.contains("_edge_v")
        || lower_name == "datr"
        || lower_name == "sb"
        || lower_name == "fr"
    {
        return TokenCategory::DeviceTelemetry;
    }

    // 2. Account Identity & Access Keys
    if lower_name.contains("sid")
        || lower_name.contains("session")
        || lower_name.contains("auth")
        || lower_name.contains("token")
        || lower_name.contains("ghy")
        || lower_name.contains("user")
        || lower_name.starts_with("__secure-")
        || lower_name.starts_with("__host-")
        || lower_name == "c_user"
        || lower_name == "xs"
        || lower_name == "apisid"
        || lower_name == "sapisid"
        || lower_name == "lsid"
        || lower_name == "osid"
    {
        return TokenCategory::UserIdentity;
    }

    // 3. Integrity, Timestamps & Nonce (Anti-Replay)
    if lower_name.contains("ts")
        || lower_name.contains("time")
        || lower_name.contains("csrf")
        || lower_name.contains("nonce")
        || lower_name.contains("sidts")
        || lower_name.contains("sidcc")
        || lower_name == "presence"
    {
        return TokenCategory::IntegrityNonce;
    }

    // 4. Preferences, Locale & Region
    if lower_name.contains("sptmarket")
        || lower_name.contains("srchusr")
        || lower_name.contains("srchd")
        || lower_name.contains("srchuid")
        || lower_name.contains("lang")
        || lower_name.contains("locale")
        || lower_name == "wd"
    {
        return TokenCategory::PreferencesLocale;
    }

    // 5. Analytics & Tracking
    if lower_name.starts_with("_ga")
        || lower_name.starts_with("_gid")
        || lower_name.starts_with("_fbp")
        || lower_name.contains("clsk")
        || lower_name.contains("analytics")
        || lower_name.contains("clid")
    {
        return TokenCategory::AnalyticsTracking;
    }

    // Fallback: High Entropy (> 3.8 bits) on long strings -> User Identity
    if entropy > 3.8 && value.len() > 16 {
        return TokenCategory::UserIdentity;
    }

    TokenCategory::Generic
}
