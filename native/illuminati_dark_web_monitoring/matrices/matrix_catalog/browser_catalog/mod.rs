// browser_catalog: file types owned by this function catalog.
use super::file_types::FileType;

pub const FILE_TYPES: &[FileType] = &[FileType::BrowserProfile, FileType::BrowserDatabase, FileType::History, FileType::LevelDbStore];
