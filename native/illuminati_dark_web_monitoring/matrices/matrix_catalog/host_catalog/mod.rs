// host_catalog: function catalog grouping its type catalogs, which live
// beside it, one folder per file type at the same level.
// Ownership only; census counts live once in file_types::CATALOG_CENSUS,
// the single registry fed by every newly catalogued source.
use super::file_types::FileType;

pub const FILE_TYPES: &[FileType] = &[
    super::host_telemetry_catalog::FILE_TYPE,
    super::app_artifacts_catalog::FILE_TYPE,
    super::debug_log_catalog::FILE_TYPE,
    super::screenshot_catalog::FILE_TYPE,
    super::grabber_artifact_catalog::FILE_TYPE,
    super::checker_artifact_catalog::FILE_TYPE,
    super::vpn_config_catalog::FILE_TYPE,
];
