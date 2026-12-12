// =====================================================================
// MODULE 5: lib.rs (Rustler NIF Bindings for Elixir/BEAM VM)
// =====================================================================

pub mod information_txt;
pub mod netscape;
pub mod passwords_txt;
pub mod shannon;

use information_txt::{parse_information_txt, HostTelemetry};
use netscape::{parse_netscape_cookies, CookieRecord};
use passwords_txt::{
    parse_passwords_log, parse_unique_passwords_log, CredentialRecord, UniquePasswordRecord,
};
use shannon::calculate_shannon_entropy;

#[rustler::nif]
fn calculate_entropy(input: String) -> f64 {
    calculate_shannon_entropy(&input)
}

#[rustler::nif]
fn parse_telemetry_file(content: String) -> HostTelemetry {
    parse_information_txt(&content)
}

#[rustler::nif]
fn parse_netscape_log(content: String, salt: String) -> Vec<CookieRecord> {
    parse_netscape_cookies(&content, &salt)
}

#[rustler::nif]
fn parse_passwords_log_nif(content: String, salt: String) -> Vec<CredentialRecord> {
    parse_passwords_log(&content, &salt)
}

#[rustler::nif]
fn parse_unique_passwords_log_nif(content: String, salt: String) -> Vec<UniquePasswordRecord> {
    parse_unique_passwords_log(&content, &salt)
}

rustler::init!("Elixir.AEliteEstrangeira.Institute.NativeEngine");
