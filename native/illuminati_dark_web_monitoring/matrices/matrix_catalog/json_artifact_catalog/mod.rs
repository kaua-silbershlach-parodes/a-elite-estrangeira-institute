// json_artifact_catalog: the JsonArtifact file type, owned by browser_catalog.
// Ownership only; census counts live once in file_types::CATALOG_CENSUS,
// the single registry fed by every newly catalogued source.
use super::file_types::FileType;

pub const FILE_TYPE: FileType = FileType::JsonArtifact;
pub const FILE_TYPES: &[FileType] = &[FILE_TYPE];
