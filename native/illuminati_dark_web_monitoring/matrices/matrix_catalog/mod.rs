// Recognition for the catalogued matrix: file types, catalog census and
// extension census. Identified by shape only.
//
// Single catalog rule: file_types::CATALOG_CENSUS is the one registry.
// Every newly catalogued source feeds that registry and declares its
// types in exactly one type catalog below, one folder per type, side by
// side; counts are never copied into the type folders, so recognition
// grows in one place only. Function is the grouping carried on the same
// registry line as its type, never a separate catalog or folder.

pub mod file_types;
pub mod cookies_catalog;
pub mod cookie_restore_catalog;
pub mod credentials_catalog;
pub mod logins_json_catalog;
pub mod autofill_catalog;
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
pub mod notice_catalog;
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

/// Function grouping of a type catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Function {
    Session,
    Autofill,
    Browser,
    Domain,
    Account,
    Notice,
    Host,
    Matrix,
}

/// Every type catalog, one folder per census type, in registry order,
/// each carrying its function on the same line.
pub const TYPE_CATALOGS: &[(Function, &[file_types::FileType])] = &[
    (Function::Session, cookies_catalog::FILE_TYPES),
    (Function::Session, cookie_restore_catalog::FILE_TYPES),
    (Function::Session, credentials_catalog::FILE_TYPES),
    (Function::Session, logins_json_catalog::FILE_TYPES),
    (Function::Autofill, autofill_catalog::FILE_TYPES),
    (Function::Browser, browser_profile_catalog::FILE_TYPES),
    (Function::Browser, history_catalog::FILE_TYPES),
    (Function::Browser, leveldb_store_catalog::FILE_TYPES),
    (Function::Browser, json_artifact_catalog::FILE_TYPES),
    (Function::Domain, domain_detect_catalog::FILE_TYPES),
    (Function::Account, account_token_catalog::FILE_TYPES),
    (Function::Account, restore_token_catalog::FILE_TYPES),
    (Function::Account, client_tokens_catalog::FILE_TYPES),
    (Function::Account, mail_artifact_catalog::FILE_TYPES),
    (Function::Account, ftp_artifact_catalog::FILE_TYPES),
    (Function::Notice, notice_catalog::FILE_TYPES),
    (Function::Host, host_telemetry_catalog::FILE_TYPES),
    (Function::Host, app_artifacts_catalog::FILE_TYPES),
    (Function::Host, debug_log_catalog::FILE_TYPES),
    (Function::Host, screenshot_catalog::FILE_TYPES),
    (Function::Host, grabber_artifact_catalog::FILE_TYPES),
    (Function::Host, checker_artifact_catalog::FILE_TYPES),
    (Function::Host, vpn_config_catalog::FILE_TYPES),
    (Function::Matrix, source_marker_catalog::FILE_TYPES),
    (Function::Matrix, channel_image_catalog::FILE_TYPES),
    (Function::Matrix, numeric_id_catalog::FILE_TYPES),
    (Function::Matrix, text_artifact_catalog::FILE_TYPES),
];

#[cfg(test)]
mod tests {
    use super::file_types::CATALOG_CENSUS;
    use super::TYPE_CATALOGS;

    #[test]
    fn every_census_type_has_exactly_one_type_catalog() {
        assert_eq!(CATALOG_CENSUS.len(), 27);
        assert_eq!(TYPE_CATALOGS.len(), 27);
        assert!(TYPE_CATALOGS.iter().all(|(_, catalog)| catalog.len() == 1));
        for (file_type, _, _) in CATALOG_CENSUS {
            let owners = TYPE_CATALOGS
                .iter()
                .flat_map(|(_, catalog)| catalog.iter())
                .filter(|owned| *owned == file_type)
                .count();
            assert_eq!(owners, 1, "{file_type:?} must have exactly one catalog");
        }
    }
}
