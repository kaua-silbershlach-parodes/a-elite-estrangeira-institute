//! Redacted information-file parsing.
//!
//! These files can contain credentials and session material. This parser
//! therefore records only section names, key names, sensitivity, entropy
//! category, and an optional salted fingerprint. Raw values are inspected
//! in memory and dropped; they are never stored in returned records.

use crate::netscape::salted_fingerprint;
use crate::shannon::{entropy_category, EntropyCategory};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InformationSensitivity {
    Sensitive,
    Generic,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactedInformationRecord {
    pub section: Option<String>,
    pub key: String,
    pub sensitivity: InformationSensitivity,
    pub entropy_category: EntropyCategory,
    /// Hex-encoded salted SHA-256 fingerprint, present only when the
    /// caller supplied a non-empty salt. This is not the raw value.
    pub value_fingerprint: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParserState {
    OutsideSection,
    InsideSection,
}

/// Parse information-file content into redacted records.
///
/// Recognized structure is deliberately small: section headers in square
/// brackets and `key: value` or `key = value` lines. Anything else is
/// ignored rather than retained, so free-form secret material cannot leak
/// into the output through an unrecognized line.
pub fn parse_information_txt(
    content: &str,
    salt: &[u8],
) -> Vec<RedactedInformationRecord> {
    let mut records = Vec::new();
    let mut section: Option<String> = None;
    let mut state = ParserState::OutsideSection;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }

        if let Some(header) = line
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
        {
            let header = header.trim();
            if !header.is_empty() {
                section = Some(header.to_string());
                state = ParserState::InsideSection;
            }
            continue;
        }

        let Some((key, value)) = split_key_value(line) else {
            continue;
        };

        let key = key.trim();
        if key.is_empty() || key.len() > 128 {
            continue;
        }

        // Values live only in this scope: sensitivity, entropy category,
        // and the optional fingerprint are derived here, then dropped.
        let value = value.trim();
        let sensitivity = sensitivity_for_key(key);
        let entropy = entropy_category(value);
        let value_fingerprint = if salt.is_empty() || value.is_empty() {
            None
        } else {
            Some(salted_fingerprint(salt, value.as_bytes()))
        };

        records.push(RedactedInformationRecord {
            section: match state {
                ParserState::InsideSection => section.clone(),
                ParserState::OutsideSection => None,
            },
            key: key.to_string(),
            sensitivity,
            entropy_category: entropy,
            value_fingerprint,
        });
    }

    records
}

fn split_key_value(line: &str) -> Option<(&str, &str)> {
    let colon = line.find(':');
    let equals = line.find('=');

    let index = match (colon, equals) {
        (Some(c), Some(e)) => c.min(e),
        (Some(c), None) => c,
        (None, Some(e)) => e,
        (None, None) => return None,
    };

    Some((&line[..index], &line[index + 1..]))
}

fn sensitivity_for_key(key: &str) -> InformationSensitivity {
    let lower_key = key.to_ascii_lowercase();
    const SENSITIVE_MARKERS: [&str; 10] = [
        "password",
        "passwd",
        "cookie",
        "session",
        "token",
        "secret",
        "auth",
        "credential",
        "private",
        "api_key",
    ];

    if SENSITIVE_MARKERS
        .iter()
        .any(|marker| lower_key.contains(marker))
    {
        InformationSensitivity::Sensitive
    } else {
        InformationSensitivity::Generic
    }
}
