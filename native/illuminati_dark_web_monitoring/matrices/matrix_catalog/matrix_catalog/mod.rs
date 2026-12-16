// matrix_catalog: function catalog grouping its type catalogs, which live
// beside it, one folder per file type at the same level.
// Ownership only; census counts live once in file_types::CATALOG_CENSUS,
// the single registry fed by every newly catalogued source.
use super::file_types::FileType;

pub const FILE_TYPES: &[FileType] = &[
    super::source_marker_catalog::FILE_TYPE,
    super::channel_image_catalog::FILE_TYPE,
    super::numeric_id_catalog::FILE_TYPE,
    super::text_artifact_catalog::FILE_TYPE,
    FileType::Unknown,
];
