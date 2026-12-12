//! Token classification by name and entropy category.
//!
//! Raw token values are only inspected in memory to derive an entropy
//! category. They are never stored, logged, or returned by this module.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenCategory {
    UserIdentity,
    DeviceTelemetry,
    IntegrityNonce,
    PreferencesLocale,
    AnalyticsTracking,
    Generic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntropyCategory {
    Empty,
    Low,
    Medium,
    High,
}

pub(crate) fn calculate_shannon_entropy(input: &str) -> f64 {
    if input.is_empty() {
        return 0.0;
    }

    let mut frequencies = [0usize; 256];
    for byte in input.bytes() {
        frequencies[byte as usize] += 1;
    }

    let len = input.len() as f64;
    frequencies
        .iter()
        .filter(|&&count| count > 0)
        .fold(0.0, |acc, &count| {
            let p = count as f64 / len;
            acc - p * p.log2()
        })
}

pub fn entropy_category(value: &str) -> EntropyCategory {
    if value.is_empty() {
        return EntropyCategory::Empty;
    }

    let entropy = calculate_shannon_entropy(value);
    if entropy < 2.5 {
        EntropyCategory::Low
    } else if entropy < 3.8 {
        EntropyCategory::Medium
    } else {
        EntropyCategory::High
    }
}

pub fn classify_token_name(name: &str) -> TokenCategory {
    let lower_name = name.to_ascii_lowercase();

    if lower_name.contains("device")
        || lower_name.contains("muid")
        || lower_name.contains("guid")
        || lower_name.contains("visitor")
        || lower_name.contains("telemetry")
        || lower_name == "datr"
        || lower_name == "sb"
        || lower_name == "fr"
    {
        return TokenCategory::DeviceTelemetry;
    }

    if lower_name.contains("sid")
        || lower_name.contains("session")
        || lower_name.contains("auth")
        || lower_name.contains("token")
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

    if lower_name.contains("csrf")
        || lower_name.contains("nonce")
        || lower_name.contains("sidts")
        || lower_name.contains("sidcc")
        || lower_name == "presence"
    {
        return TokenCategory::IntegrityNonce;
    }

    if lower_name.contains("lang")
        || lower_name.contains("locale")
        || lower_name == "wd"
    {
        return TokenCategory::PreferencesLocale;
    }

    if lower_name.starts_with("_ga")
        || lower_name.starts_with("_gid")
        || lower_name.starts_with("_fbp")
        || lower_name.contains("analytics")
        || lower_name.contains("clid")
        || lower_name.contains("clsk")
    {
        return TokenCategory::AnalyticsTracking;
    }

    TokenCategory::Generic
}

/// Classify a token without retaining its value.
///
/// A high-entropy value only upgrades an otherwise generic name. Named
/// categories always win, so telemetry and preference cookies are not
/// misreported as identity material.
pub fn classify_token(name: &str, value: &str) -> (TokenCategory, EntropyCategory) {
    let category = classify_token_name(name);
    let entropy = entropy_category(value);

    let category = if category == TokenCategory::Generic
        && entropy == EntropyCategory::High
        && value.len() > 16
    {
        TokenCategory::UserIdentity
    } else {
        category
    };

    (category, entropy)
}
