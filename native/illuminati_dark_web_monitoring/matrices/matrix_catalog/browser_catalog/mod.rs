// browser_catalog: function catalog grouping its type catalogs, which live
// beside it, one folder per file type at the same level.
// Ownership only; census counts live once in file_types::CATALOG_CENSUS,
// the single registry fed by every newly catalogued source.
use super::file_types::FileType;

pub const FILE_TYPES: &[FileType] = &[
    super::browser_profile_catalog::FILE_TYPE,
    super::history_catalog::FILE_TYPE,
    super::leveldb_store_catalog::FILE_TYPE,
    super::json_artifact_catalog::FILE_TYPE,
    FileType::BrowserDatabase,
];
