//! Redacted session auditor.
//!
//! This crate classifies session-related artifacts for defensive incident
//! response without retaining raw secret values. Callers receive metadata,
//! categories, entropy categories, and optional salted fingerprints only.
//!
//! The BEAM NIF surface will be added on top of these modules. Keeping the
//! core logic dependency-free lets it be reviewed and tested on its own
//! before any NIF binding is introduced.

pub mod information_txt;
pub mod netscape;
pub mod shannon;

pub use information_txt::{parse_information_txt, RedactedInformationRecord};
pub use netscape::{parse_netscape_cookies, RedactedCookieRecord};
pub use shannon::{classify_token, classify_token_name, entropy_category, EntropyCategory, TokenCategory};
