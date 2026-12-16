// screenshot_catalog: the Screenshot file type, Function::Host.
// Ownership only; census counts live once in file_types::CATALOG_CENSUS,
// the single registry fed by every newly catalogued source.
use super::file_types::FileType;

pub const FILE_TYPE: FileType = FileType::Screenshot;
pub const FILE_TYPES: &[FileType] = &[FILE_TYPE];
