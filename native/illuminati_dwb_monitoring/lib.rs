// ----------------------------------------------------------------------------
// RUSTLER NIF BINDINGS (Elixir Integration)
// ----------------------------------------------------------------------------

pub mod app_artifacts;
pub mod autofill;
pub mod browser_profile;
pub mod convergence;
pub mod domain_detect;
#[path = "matrices/matrix_catalog/mod.rs"]
pub mod matrix_catalog;

pub mod google_accounts;
pub mod history;
pub mod information_txt;
pub mod logins_json;
pub mod netscape;
pub mod notice;
pub mod passwords_txt;
pub mod shannon;
pub mod taxonomy;

use app_artifacts::{inventory_app_artifacts, AppArtifactsSummary};
use autofill::{parse_autofill, AutofillSummary};
use browser_profile::{summarize_browser_artifact, BrowserProfileSummary};
use history::{parse_history, HistorySummary};
use convergence::{classify_matrix_family, detect_convergence, MatrixConvergence, MatrixFamily};
use logins_json::{parse_logins_json, LoginsJsonSummary};
use matrix_catalog::file_types::{classify_file_type, FileType};
use domain_detect::{parse_domain_detect, DomainDetectSummary};
use google_accounts::{parse_google_accounts, GoogleAccountsSummary};
use notice::{parse_notice, NoticeSummary};
use information_txt::{
    parse_information_txt, summarize_host_variant, HostTelemetry, HostVariantSummary,
};
use netscape::{parse_netscape_cookies, CookieRecord};
use passwords_txt::{
    parse_passwords_txt, parse_unique_passwords_txt, CredentialRecord, UniquePasswordRecord,
};
use shannon::calculate_shannon_entropy;

#[rustler::nif]
fn calculate_entropy_nif(input: String) -> f64 {
    calculate_shannon_entropy(&input)
}

#[rustler::nif]
fn parse_telemetry_file_nif(content: String) -> HostTelemetry {
    parse_information_txt(&content)
}

#[rustler::nif]
fn parse_netscape_log_nif(content: String, salt: String) -> Vec<CookieRecord> {
    parse_netscape_cookies(&content, &salt)
}

#[rustler::nif]
fn parse_passwords_log_nif(
    content: String,
    salt: String,
    corporate_domain: String,
) -> Vec<CredentialRecord> {
    parse_passwords_txt(&content, &salt, &corporate_domain)
}

#[rustler::nif]
fn parse_unique_passwords_log_nif(content: String, salt: String) -> Vec<UniquePasswordRecord> {
    parse_unique_passwords_txt(&content, &salt)
}

#[rustler::nif]
fn parse_domain_detect_nif(content: String, salt: String) -> DomainDetectSummary {
    parse_domain_detect(&content, &salt)
}

#[rustler::nif]
fn parse_autofill_nif(content: String, salt: String, corporate_domain: String) -> AutofillSummary {
    parse_autofill(&content, &salt, &corporate_domain)
}

#[rustler::nif]
fn parse_google_accounts_nif(content: String, salt: String) -> GoogleAccountsSummary {
    parse_google_accounts(&content, &salt)
}

#[rustler::nif]
fn parse_notice_nif(content: String) -> NoticeSummary {
    parse_notice(&content)
}

#[rustler::nif]
fn detect_convergence_nif(paths: Vec<String>, salt: String) -> MatrixConvergence {
    detect_convergence(&paths, &salt)
}

#[rustler::nif]
fn parse_logins_json_nif(content: String, salt: String) -> LoginsJsonSummary {
    parse_logins_json(&content, &salt)
}

#[rustler::nif]
fn classify_matrix_family_nif(subfolders: Vec<String>) -> MatrixFamily {
    classify_matrix_family(&subfolders)
}

#[rustler::nif]
fn summarize_browser_artifact_nif(
    category: String,
    content: String,
    salt: String,
) -> BrowserProfileSummary {
    let mut summary = BrowserProfileSummary::default();
    summarize_browser_artifact(&mut summary, &category, &content, &salt);
    summary
}

#[rustler::nif]
fn parse_history_nif(content: String, salt: String) -> HistorySummary {
    parse_history(&content, &salt)
}

#[rustler::nif]
fn inventory_app_artifacts_nif(
    paths: Vec<String>,
    sizes: Vec<u64>,
    salt: String,
) -> AppArtifactsSummary {
    let entries: Vec<(String, u64)> = paths.into_iter().zip(sizes).collect();
    inventory_app_artifacts(&entries, &salt)
}

#[rustler::nif]
fn summarize_host_variant_nif(file_name: String, content: String) -> HostVariantSummary {
    summarize_host_variant(&file_name, &content)
}

#[rustler::nif]
fn classify_file_type_nif(path: String) -> FileType {
    classify_file_type(&path)
}

rustler::init!("Elixir.AEliteEstrangeira.Institute.NativeEngine");
