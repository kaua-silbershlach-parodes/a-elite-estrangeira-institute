// Recognition for the catalogued matrix: file types, catalog census and
// extension census. Identified by shape only.
//
// Single catalog rule: file_types::CATALOG_CENSUS is the one registry.
// Every newly catalogued source feeds that registry and declares its
// types in exactly one function catalog below; counts are never copied
// into the function folders, so recognition grows in one place only.

pub mod file_types;
pub mod session_catalog;
pub mod autofill_catalog;
pub mod browser_catalog;
pub mod domain_catalog;
pub mod account_catalog;
pub mod notice_catalog;
pub mod host_catalog;
pub mod matrix_catalog;

/// Every function catalog, in registry order.
pub const FUNCTION_CATALOGS: &[&[file_types::FileType]] = &[
    session_catalog::FILE_TYPES,
    autofill_catalog::FILE_TYPES,
    browser_catalog::FILE_TYPES,
    domain_catalog::FILE_TYPES,
    account_catalog::FILE_TYPES,
    notice_catalog::FILE_TYPES,
    host_catalog::FILE_TYPES,
    matrix_catalog::FILE_TYPES,
];

#[cfg(test)]
mod tests {
    use super::file_types::CATALOG_CENSUS;
    use super::FUNCTION_CATALOGS;

    #[test]
    fn every_census_type_has_exactly_one_function_catalog() {
        assert_eq!(CATALOG_CENSUS.len(), 27);
        for (file_type, _, _) in CATALOG_CENSUS {
            let owners = FUNCTION_CATALOGS
                .iter()
                .flat_map(|catalog| catalog.iter())
                .filter(|owned| *owned == file_type)
                .count();
            assert_eq!(owners, 1, "{file_type:?} must have exactly one catalog");
        }
    }
}
