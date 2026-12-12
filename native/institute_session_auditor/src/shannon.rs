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

/// Calculate the Shannon entropy (in bits per character) of a string.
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

/// Classify a token into the five Institute categories based on key
/// patterns, service signatures, and Shannon entropy.
pub fn classify_token(name: &str, value: &str, entropy: f64) -> TokenCategory {
    let lower_name = name.to_lowercase();

    // 1. Device context and telemetry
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

    // 2. Identity and account authorization keys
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

    // 3. Integrity, timestamps, and anti-replay (nonce)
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

    // 4. Preferences, locale, and region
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

    // 5. Analytics and tracking
    if lower_name.starts_with("_ga")
        || lower_name.starts_with("_gid")
        || lower_name.starts_with("_fbp")
        || lower_name.contains("clsk")
        || lower_name.contains("analytics")
        || lower_name.contains("clid")
    {
        return TokenCategory::AnalyticsTracking;
    }

    // Fallback heuristic: high entropy (> 3.8 bits) in long strings
    if entropy > 3.8 && value.len() > 16 {
        return TokenCategory::UserIdentity;
    }

    TokenCategory::Generic
}
