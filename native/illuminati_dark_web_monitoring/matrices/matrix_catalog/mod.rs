// Recognition for the catalogued matrix: file types, catalog census and
// extension census. Identified by shape only.
//
// Single catalog rule: file_types::CATALOG_CENSUS is the one registry.
// Every newly catalogued source feeds that registry and declares its
// types in exactly one type catalog below, one folder per type at
// the same level as its function catalog; counts are never copied into the type folders,
// so recognition grows in one place only.

pub mod file_types;
pub mod session_catalog;
pub mod autofill_catalog;
pub mod browser_catalog;
pub mod domain_catalog;
pub mod account_catalog;
pub mod notice_catalog;
pub mod host_catalog;
pub mod matrix_catalog;

// One folder per census type, at the same level as the function catalogs.
pub mod cookies_catalog;
pub mod cookie_restore_catalog;
pub mod credentials_catalog;
pub mod logins_json_catalog;
pub mod browser_profile_catalog;
pub mod history_catalog;
pub mod leveldb_store_catalog;
pub mod json_artifact_catalog;
pub mod domain_detect_catalog;
pub mod account_token_catalog;
pub mod restore_token_catalog;
pub mod client_tokens_catalog;
pub mod mail_artifact_catalog;
pub mod ftp_artifact_catalog;
pub mod host_telemetry_catalog;
pub mod app_artifacts_catalog;
pub mod debug_log_catalog;
pub mod screenshot_catalog;
pub mod grabber_artifact_catalog;
pub mod checker_artifact_catalog;
pub mod vpn_config_catalog;
pub mod source_marker_catalog;
pub mod channel_image_catalog;
pub mod numeric_id_catalog;
pub mod text_artifact_catalog;

/// Every function catalog, in registry order.
pub const FUNCTION_CATALOGS: &[&[file_types::FileType]] = &[
    session_catalog::FILE_TYPES,
    autofill_catalog::FILE_TYPES,
    browser_catalog::FILE_TYPES,
    domain_catalog::FILE_TYPES,
    account_catalog::FILE_TYPES,
    notice_catalog::FILE_TYPES,
    host_catalog::FILE_TYPES,
    matrix_catalog::FILE_TYPES,
];

/// Every type catalog, one folder per census type, in registry order.
pub const TYPE_CATALOGS: &[&[file_types::FileType]] = &[
    cookies_catalog::FILE_TYPES,
    cookie_restore_catalog::FILE_TYPES,
    credentials_catalog::FILE_TYPES,
    logins_json_catalog::FILE_TYPES,
    autofill_catalog::FILE_TYPES,
    browser_profile_catalog::FILE_TYPES,
    history_catalog::FILE_TYPES,
    leveldb_store_catalog::FILE_TYPES,
    json_artifact_catalog::FILE_TYPES,
    domain_detect_catalog::FILE_TYPES,
    account_token_catalog::FILE_TYPES,
    restore_token_catalog::FILE_TYPES,
    client_tokens_catalog::FILE_TYPES,
    mail_artifact_catalog::FILE_TYPES,
    ftp_artifact_catalog::FILE_TYPES,
    notice_catalog::FILE_TYPES,
    host_telemetry_catalog::FILE_TYPES,
    app_artifacts_catalog::FILE_TYPES,
    debug_log_catalog::FILE_TYPES,
    screenshot_catalog::FILE_TYPES,
    grabber_artifact_catalog::FILE_TYPES,
    checker_artifact_catalog::FILE_TYPES,
    vpn_config_catalog::FILE_TYPES,
    source_marker_catalog::FILE_TYPES,
    channel_image_catalog::FILE_TYPES,
    numeric_id_catalog::FILE_TYPES,
    text_artifact_catalog::FILE_TYPES,
];

#[cfg(test)]
mod tests {
    use super::file_types::CATALOG_CENSUS;
    use super::{FUNCTION_CATALOGS, TYPE_CATALOGS};

    #[test]
    fn every_census_type_has_exactly_one_function_catalog() {
        assert_eq!(CATALOG_CENSUS.len(), 27);
        assert_eq!(TYPE_CATALOGS.len(), 27);
        assert!(TYPE_CATALOGS.iter().all(|catalog| catalog.len() == 1));
        for (file_type, _, _) in CATALOG_CENSUS {
            let owners = FUNCTION_CATALOGS
                .iter()
                .flat_map(|catalog| catalog.iter())
                .filter(|owned| *owned == file_type)
                .count();
            assert_eq!(owners, 1, "{file_type:?} must have exactly one catalog");
        }
    }
}
