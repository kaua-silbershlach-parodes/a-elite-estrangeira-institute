// autofill_catalog: the Autofill file type, Function::Autofill.
// Ownership only; census counts live once in file_types::CATALOG_CENSUS,
// the single registry fed by every newly catalogued source.
use super::file_types::FileType;

pub const FILE_TYPE: FileType = FileType::Autofill;
pub const FILE_TYPES: &[FileType] = &[
    FileType::Autofill,
];
