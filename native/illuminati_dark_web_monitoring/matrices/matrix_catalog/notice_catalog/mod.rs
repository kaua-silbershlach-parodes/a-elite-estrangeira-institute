// notice_catalog: the Notice file type, Function::Notice.
// Ownership only; census counts live once in file_types::CATALOG_CENSUS,
// the single registry fed by every newly catalogued source.
use super::file_types::FileType;

pub const FILE_TYPE: FileType = FileType::Notice;
pub const FILE_TYPES: &[FileType] = &[
    FileType::Notice,
];
