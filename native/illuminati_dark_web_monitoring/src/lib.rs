// ----------------------------------------------------------------------------
// 7. RUSTLER NIF BINDINGS (Elixir Integration)
// ----------------------------------------------------------------------------

pub mod autofill;
pub mod convergence;
pub mod domain_detect;
pub mod google_accounts;
pub mod information_txt;
pub mod logins_json;
pub mod netscape;
pub mod notice;
pub mod passwords_txt;
pub mod shannon;
pub mod taxonomy;

use autofill::{parse_autofill, AutofillSummary};
use convergence::{classify_matrix_family, detect_convergence, MatrixConvergence, MatrixFamily};
use logins_json::{parse_logins_json, LoginsJsonSummary};
use domain_detect::{parse_domain_detect, DomainDetectSummary};
use google_accounts::{parse_google_accounts, GoogleAccountsSummary};
use notice::{parse_notice, NoticeSummary};
use information_txt::{parse_information_txt, HostTelemetry};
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
fn parse_domain_detect_nif(content: String) -> DomainDetectSummary {
    parse_domain_detect(&content)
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

rustler::init!("Elixir.AEliteEstrangeira.Institute.NativeEngine");
