// ----------------------------------------------------------------------------
// SOURCE CONVERGENCE DETECTOR
// Each source has its own matrix style, still being discovered source by
// source. Convergence is detected by the shape of the tree, never by the
// source name or handle: those stay outside the repository. Three levels:
// outer matrix -> subfolder matrix -> subfolders and core files. The channel
// image is registered as metadata and salted hash only; the image itself is
// never persisted here.
// ----------------------------------------------------------------------------

use crate::shannon::hash_with_salt;
use serde::{Deserialize, Serialize};

#[derive(Debug, Default, Clone, Serialize, Deserialize, rustler::NifMap)]
pub struct ChannelImageRecord {
    pub present: bool,
    pub format: String,
    pub width: u32,
    pub height: u32,
    pub size_bytes: usize,
    pub has_exif: bool,
    pub filename_has_at_handle: bool,
    pub filename_has_platform_word: bool,
    pub file_hash: String,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize, rustler::NifMap)]
pub struct MatrixConvergence {
    pub structural_fingerprint: String,
    pub convergence_score: u8,
    pub matrix_levels: usize,
    pub subfolder_count: usize,
    pub total_files: usize,
    pub max_depth: usize,
    pub has_all_cookies: bool,
    pub has_cookies: bool,
    pub has_autofill: bool,
    pub has_google_accounts: bool,
    pub has_information: bool,
    pub has_passwords: bool,
    pub has_unique_passwords: bool,
    pub has_domain_detect: bool,
    pub has_attention: bool,
    pub has_handle_filename: bool,
    pub handle_filename_count: usize,
    pub same_source_token_across_artifacts: bool,
    pub source_token_hash: String,
    pub has_root_image: bool,
    pub has_root_json: bool,
    pub unknown_default_count: usize,
    pub channel_image: ChannelImageRecord,
}

fn normalize_name(name: &str) -> String {
    let lower = name.to_lowercase();
    let trimmed = lower.trim_matches(|c| c == '#' || c == ' ' || c == '_');
    trimmed.replace(' ', "_").replace('[', "_").replace(']', "")
}

fn handle_token(name: &str) -> Option<String> {
    let start = name.find('@')? + 1;
    let token: String = name[start..]
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '.' || *c == '-')
        .collect();
    if token.is_empty() {
        None
    } else {
        Some(token.to_lowercase())
    }
}

/// Detect convergence from relative paths only. Path values are inspected in
/// RAM for shape; names and handles are never emitted, only flags, counts,
/// the structural fingerprint and a salted source-token hash.
pub fn detect_convergence(paths: &[String], salt: &str) -> MatrixConvergence {
    let mut summary = MatrixConvergence::default();
    summary.total_files = paths.len();
    let mut handles: Vec<String> = Vec::new();
    let mut canonical: Vec<String> = Vec::new();

    for path in paths {
        let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
        summary.max_depth = summary.max_depth.max(parts.len());
        let file = parts.last().copied().unwrap_or("");
        let normalized = normalize_name(file);
        canonical.push(
            parts
                .iter()
                .map(|p| {
                    if p.contains('@') {
                        "@<HANDLE>".to_string()
                    } else {
                        normalize_name(p)
                    }
                })
                .collect::<Vec<_>>()
                .join("/"),
        );

        if let Some(token) = handle_token(file) {
            summary.handle_filename_count += 1;
            handles.push(token);
        }
        if normalized.starts_with("unknown_default") {
            summary.unknown_default_count += 1;
        }
        match normalized.as_str() {
            "information.txt" => summary.has_information = true,
            "passwords.txt" => summary.has_passwords = true,
            "unique_passwords.txt" => summary.has_unique_passwords = true,
            "domain_detect.txt" => summary.has_domain_detect = true,
            "attention.txt" => summary.has_attention = true,
            _ => {}
        }
        for part in &parts {
            match normalize_name(part).as_str() {
                "all_cookies" => summary.has_all_cookies = true,
                "cookies" => summary.has_cookies = true,
                "autofill" => summary.has_autofill = true,
                "googleaccounts" => summary.has_google_accounts = true,
                _ => {}
            }
        }
        let lower = file.to_lowercase();
        if parts.len() == 1
            && (lower.ends_with(".jpg") || lower.ends_with(".jpeg") || lower.ends_with(".png"))
        {
            summary.has_root_image = true;
            summary.channel_image.present = true;
            summary.channel_image.format = if lower.ends_with(".png") {
                "png".to_string()
            } else {
                "jpeg".to_string()
            };
            summary.channel_image.filename_has_at_handle = file.contains('@');
        }
        if parts.len() == 1 && lower.ends_with(".json") {
            summary.has_root_json = true;
        }
    }

    summary.has_handle_filename = summary.handle_filename_count > 0;
    summary.same_source_token_across_artifacts =
        handles.len() > 1 && handles.iter().all(|h| h == &handles[0]);
    if let Some(token) = handles.first() {
        summary.source_token_hash = hash_with_salt(token, salt);
    }
    summary.subfolder_count = [
        summary.has_all_cookies,
        summary.has_cookies,
        summary.has_autofill,
        summary.has_google_accounts,
    ]
    .iter()
    .filter(|present| **present)
    .count();
    summary.matrix_levels = if summary.max_depth >= 3 { 3 } else { summary.max_depth };

    let mut score: u8 = 0;
    if summary.subfolder_count == 4 {
        score += 25;
    }
    if summary.has_information && summary.has_passwords && summary.has_unique_passwords {
        score += 20;
    }
    if summary.has_domain_detect {
        score += 5;
    }
    if summary.has_attention {
        score += 5;
    }
    if summary.unknown_default_count > 0 {
        score += 15;
    }
    if summary.has_cookies {
        score += 5;
    }
    if summary.has_autofill {
        score += 5;
    }
    if summary.has_google_accounts {
        score += 5;
    }
    if summary.has_handle_filename {
        score += 5;
    }
    if summary.has_root_image {
        score += 5;
    }
    if summary.has_root_json {
        score += 3;
    }
    if summary.max_depth <= 3 {
        score += 2;
    }
    summary.convergence_score = score.min(100);

    canonical.sort();
    summary.structural_fingerprint = hash_with_salt(&canonical.join("\n"), "structural");
    summary
}

// ----------------------------------------------------------------------------
// MATRIX STYLE FAMILIES (validated by sampling, 890 matrices, 7 families)
// Source signature (notice + marker file + channel image) is shared across
// families; the tree shape is what distinguishes them.
// ----------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, rustler::NifUnitEnum)]
pub enum MatrixFamily {
    /// A: All_Cookies quartet, shallow, complete core.
    AllCookiesMatrix,
    /// B: single Browser/ parent with internal categories, deep.
    BrowserOnly,
    /// C: Autofill + Cookies + GoogleAccounts trio and variants.
    CoreTrioPlus,
    /// D: Cookies + Autofill, no GoogleAccounts, History-heavy.
    CookiesAutofill,
    /// E: per-browser/per-profile folders, structural duplication.
    BrowserMixed,
    /// F: root only, telemetry and source markers.
    RootOnly,
    /// G: other variants, e.g. mirrored Cookies + History, minimal core.
    OtherVariant,
}

fn normalize_subfolder(name: &str) -> String {
    match name.to_lowercase().as_str() {
        "autofills" => "autofill".to_string(),
        "cookie" | "cookies browser" => "cookies".to_string(),
        "browserhistory" => "history".to_string(),
        "browsers" | "browserdata" | "chrome" | "edge" | "opera" | "brave" | "yandex"
        | "coccoc" => "browser".to_string(),
        "credit cards" | "bankcards" => "creditcards".to_string(),
        "wallet" => "wallets".to_string(),
        "mail" => "mails".to_string(),
        "systems" => "system".to_string(),
        other => other.to_string(),
    }
}

/// Classify a matrix into its style family from top-level subfolder names.
/// Names are inspected in RAM only; the family is the only output.
pub fn classify_matrix_family(subfolders: &[String]) -> MatrixFamily {
    let set: std::collections::HashSet<String> =
        subfolders.iter().map(|s| normalize_subfolder(s)).collect();
    let has = |name: &str| set.contains(name);

    if has("all_cookies") {
        return MatrixFamily::AllCookiesMatrix;
    }
    if set.len() == 1 && has("browser") {
        return MatrixFamily::BrowserOnly;
    }
    if has("autofill") && has("cookies") && has("googleaccounts") {
        return MatrixFamily::CoreTrioPlus;
    }
    if has("autofill") && has("cookies") {
        return MatrixFamily::CookiesAutofill;
    }
    if has("browser") {
        return MatrixFamily::BrowserMixed;
    }
    if set.is_empty() {
        return MatrixFamily::RootOnly;
    }
    MatrixFamily::OtherVariant
}
