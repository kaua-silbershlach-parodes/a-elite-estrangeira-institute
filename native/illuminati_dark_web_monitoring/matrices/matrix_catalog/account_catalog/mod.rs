// account_catalog: function catalog grouping its type catalogs, which live
// beside it, one folder per file type at the same level.
// Ownership only; census counts live once in file_types::CATALOG_CENSUS,
// the single registry fed by every newly catalogued source.
use super::file_types::FileType;

pub const FILE_TYPES: &[FileType] = &[
    super::account_token_catalog::FILE_TYPE,
    super::restore_token_catalog::FILE_TYPE,
    super::client_tokens_catalog::FILE_TYPE,
    super::mail_artifact_catalog::FILE_TYPE,
    super::ftp_artifact_catalog::FILE_TYPE,
];
