// ----------------------------------------------------------------------------
// TAXONOMY: static cookie classification tables (validated batches 001-002)
// 121 catalogued names, 5 categories, 12 subcategory bitflags.
// Exact match first, then suffix/prefix patterns, then Shannon heuristics.
// No dynamic allocation during lookup: sorted const arrays + binary search.
// ----------------------------------------------------------------------------

use crate::shannon::TokenCategory;

pub mod subcategory {
    pub const FEDERATED_AUTH: u16 = 1 << 0;
    pub const PRIVILEGE_ELEVATION: u16 = 1 << 1;
    pub const BOT_DEFENSE: u16 = 1 << 2;
    pub const DURABLE_IDENTIFIER: u16 = 1 << 3;
    pub const REGIONAL_ROUTING: u16 = 1 << 4;
    pub const CONSENT_STATE: u16 = 1 << 5;
    pub const EXPERIMENTATION: u16 = 1 << 6;
    pub const SEARCH_INTENT: u16 = 1 << 7;
    pub const CONTACT_CHANNEL: u16 = 1 << 8;
    pub const POSTAL_ADDRESS: u16 = 1 << 9;
    pub const GOVERNMENT_ID: u16 = 1 << 10;
    pub const PAYMENT_IDENTITY: u16 = 1 << 11;
}

pub const USER_IDENTITY: &[&str] = &[
    "ACCOUNT_CHOOSER",
    "APISID",
    "HSID",
    "JSESSIONID",
    "LOGIN_INFO",
    "LSID",
    "MSPAuth",
    "OSID",
    "SAPISID",
    "SDIDC",
    "SID",
    "SSID",
    "WLSSC",
    "__Host-1PLSID",
    "__Host-3PLSID",
    "__Host-GAPS",
    "__Host-GMAIL_SCH_GML",
    "__Host-GMAIL_SCH_GMN",
    "__Host-GMAIL_SCH_GMS",
    "__Host-MSAAUTHP",
    "__Secure-1PAPISID",
    "__Secure-1PSID",
    "__Secure-3PAPISID",
    "__Secure-3PSID",
    "__Secure-OSID",
    "api_token",
    "auth-token",
    "bits_sudo",
    "cmpl_token",
    "d_ticket",
    "ds_user_id",
    "last_login",
    "login",
    "msToken",
    "multi_sids",
    "name",
    "persistent",
    "sessionid",
    "sessionid_ss",
    "sid_tt",
    "sid_ucp_v1",
    "sp_dc",
    "sp_key",
    "ssid_ucp_v1",
    "sudo",
    "svSession",
    "tt_chain_token",
    "tt_session_tlb_tag",
    "twilight-user",
    "uid_tt",
    "uid_tt_ss",
];

pub const DEVICE_TELEMETRY: &[&str] = &[
    "ANON",
    "COMPASS",
    "MSFPC",
    "MSPCID",
    "MUID",
    "NAP",
    "NID",
    "OTZ",
    "SNID",
    "VISITOR_INFO1_LIVE",
    "__stripe_mid",
    "datr",
    "ig_did",
    "mid",
    "odin_tt",
    "store-idc",
    "tt-target-idc",
    "ttwid",
];

pub const INTEGRITY_NONCE: &[&str] = &[
    "AEC",
    "JSHP",
    "MSPTC",
    "SEARCH_SAMESITE",
    "SIDCC",
    "__Secure-1PSIDCC",
    "__Secure-1PSIDTS",
    "__Secure-3PSIDCC",
    "__Secure-3PSIDTS",
    "__cf_bm",
    "_abck",
    "cf_clearance",
    "csrftoken",
    "passport_csrf_token",
    "passport_csrf_token_default",
    "sid_guard",
    "store-country-sign",
    "tt-target-idc-sign",
];

pub const PREFERENCES_LOCALE: &[&str] = &[
    "CookieConsent",
    "LSOLH",
    "OptanonAlertBoxClosed",
    "OptanonConsent",
    "PREF",
    "VISITOR_PRIVACY_METADATA",
    "__Secure-ENID",
    "currency",
    "dpr",
    "euconsent-v2",
    "ig_direct_region_hint",
    "ig_nrcb",
    "lang",
    "locale",
    "mkt",
    "ps_l",
    "ps_n",
    "receive-cookie-deprecation",
    "rur",
    "sp_m",
    "store-country-code",
    "store-country-code-src",
    "timezone",
    "twitch.lohp.countryCode",
    "usprivacy",
    "wd",
];

pub const ANALYTICS_TRACKING: &[&str] = &[
    "APC",
    "FCNEC",
    "GCL_AW_P",
    "MSCC",
    "MSPPre",
    "MSPProf",
    "MSPSoftVis",
    "OAID",
    "PPLState",
    "XANDR_PANID",
    "XID",
    "__eoi",
    "__gads",
    "__gpi",
    "_clck",
    "_cs_c",
    "_cs_id",
    "_fbp",
    "_ga",
    "_ga_BMC5VGR8YS",
    "_ga_S35RN5WNT2",
    "_ga_ZWG1NSHWD8",
    "_gcl_au",
    "_gid",
    "_hp5_event_props.4043975597",
    "_hp5_let.4043975597",
    "_hp5_meta.4043975597",
    "_scid",
    "_scid_r",
    "_sctr",
    "_ttp",
    "_uetvid",
    "_yjsu_yjad",
    "audit_p",
    "cto_bundle",
    "experiment_overrides",
    "khaos_p",
    "referrer_url",
    "sp_adid",
    "sp_t",
    "tluidp",
    "unique_id",
    "unique_id_durable",
];


fn contains(sorted: &[&str], name: &str) -> bool {
    sorted.binary_search(&name).is_ok()
}

/// Subcategory bitflags for a catalogued name. Zero when none apply.
pub fn subcategory_flags(name: &str) -> u16 {
    use subcategory::*;
    match name {
        "ACCOUNT_CHOOSER" | "__Host-GAPS" | "__Host-GMAIL_SCH_GML" | "__Host-GMAIL_SCH_GMN"
        | "__Host-GMAIL_SCH_GMS" => FEDERATED_AUTH,
        "sudo" | "bits_sudo" | "sid_guard" => PRIVILEGE_ELEVATION,
        "AEC" | "JSHP" | "msToken" | "cmpl_token" | "d_ticket" => BOT_DEFENSE,
        "unique_id_durable" | "ttwid" | "odin_tt" | "mid" => DURABLE_IDENTIFIER,
        "store-idc" | "tt-target-idc" | "store-country-code" | "store-country-code-src"
        | "ig_direct_region_hint" => REGIONAL_ROUTING,
        "OptanonConsent" | "OptanonAlertBoxClosed" | "ig_nrcb" => CONSENT_STATE,
        "experiment_overrides" | "PPLState" => EXPERIMENTATION,
        "referrer_url" => SEARCH_INTENT,
        "receive-cookie-deprecation" | "CookieConsent" | "euconsent-v2" | "usprivacy" => {
            CONSENT_STATE
        }
        "cf_clearance" | "__cf_bm" | "_abck" | "MSPTC" => BOT_DEFENSE,
        _ => 0,
    }
}

/// Exact static classification. Returns None when the name is not catalogued,
/// so callers can fall back to pattern and entropy heuristics.
pub fn classify_exact(name: &str) -> Option<TokenCategory> {
    if contains(USER_IDENTITY, name) {
        return Some(TokenCategory::UserIdentity);
    }
    if contains(DEVICE_TELEMETRY, name) {
        return Some(TokenCategory::DeviceTelemetry);
    }
    if contains(INTEGRITY_NONCE, name) {
        return Some(TokenCategory::IntegrityNonce);
    }
    if contains(PREFERENCES_LOCALE, name) {
        return Some(TokenCategory::PreferencesLocale);
    }
    if contains(ANALYTICS_TRACKING, name) {
        return Some(TokenCategory::AnalyticsTracking);
    }
    None
}

/// Static pattern classification for name families with variable suffixes.
pub fn classify_pattern(name: &str) -> Option<TokenCategory> {
    let lower = name.to_lowercase();
    if lower.ends_with("sidcc") || lower.ends_with("sidts") || lower.contains("csrf") {
        return Some(TokenCategory::IntegrityNonce);
    }
    if lower.starts_with("_ga_")
        || lower.starts_with("_hp5_")
        || lower.starts_with("_gcl_")
        || lower.starts_with("_cs_")
        || lower.starts_with("_scid")
        || lower.starts_with("gcl_")
        || lower.starts_with("unique_id")
        || lower.starts_with("_hj")
        || lower.starts_with("amcv_")
        || lower.starts_with("ttcsid_")
        || lower.starts_with("cmplz_")
        || lower.starts_with("cookielawinfo-")
        || lower.starts_with("kndctr_")
        || lower.starts_with("_gat_")
        || lower.starts_with("ajs_")
    {
        return Some(TokenCategory::AnalyticsTracking);
    }
    if lower.starts_with("visid_incap_") {
        return Some(TokenCategory::IntegrityNonce);
    }
    if lower.starts_with("intercom-device-id-") {
        return Some(TokenCategory::DeviceTelemetry);
    }
    if lower.starts_with("remember_web_") {
        return Some(TokenCategory::UserIdentity);
    }
    if lower.starts_with("__secure-") || lower.starts_with("__host-") {
        return Some(TokenCategory::UserIdentity);
    }
    None
}
