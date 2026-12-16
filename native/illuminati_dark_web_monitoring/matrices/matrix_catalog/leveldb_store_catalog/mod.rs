// leveldb_store_catalog: the LevelDbStore file type, owned by browser_catalog.
// Ownership only; census counts live once in file_types::CATALOG_CENSUS,
// the single registry fed by every newly catalogued source.
use super::file_types::FileType;

pub const FILE_TYPE: FileType = FileType::LevelDbStore;
pub const FILE_TYPES: &[FileType] = &[FILE_TYPE];
