// autofill_catalog: function catalog grouping its type catalogs, which live
// beside it, one folder per file type at the same level.
// Ownership only; census counts live once in file_types::CATALOG_CENSUS,
// the single registry fed by every newly catalogued source.
use super::file_types::FileType;

pub const FILE_TYPE: FileType = FileType::Autofill;
pub const FILE_TYPES: &[FileType] = &[
    FileType::Autofill,
];
