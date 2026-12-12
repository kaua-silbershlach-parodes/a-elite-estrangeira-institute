// ----------------------------------------------------------------------------
// FILE 4: src/lib.rs
// ----------------------------------------------------------------------------
pub mod lib {
    use super::information_txt::{parse_information_txt, HostTelemetry};
    use super::netscape::{parse_netscape_cookies, CookieRecord};
    use super::shannon::{calculate_shannon_entropy, TokenCategory};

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

    rustler::init!("Elixir.AEliteEstrangeira.Institute.NativeEngine");
}
