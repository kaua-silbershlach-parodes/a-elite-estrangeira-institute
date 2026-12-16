// browser_catalog: file types owned by this function catalog.
// Ownership only; census counts live once in file_types::CATALOG_CENSUS,
// the single registry fed by every newly catalogued source.
use super::file_types::FileType;

pub const FILE_TYPES: &[FileType] = &[
    FileType::BrowserProfile,
    FileType::BrowserDatabase,
    FileType::History,
    FileType::LevelDbStore,
    FileType::JsonArtifact,
];
