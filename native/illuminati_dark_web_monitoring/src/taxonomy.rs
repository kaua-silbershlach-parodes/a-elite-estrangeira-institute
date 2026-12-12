// ----------------------------------------------------------------------------
// TAXONOMY: static cookie classification tables (validated batches and scale census)
// Catalogued names from 2,318,048 records across the full collection, 5 categories, 12 subcategory bitflags.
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
    ".MSA.Auth",
    "ACCOUNT_CHOOSER",
    "APISID",
    "HSID",
    "JSESSIONID",
    "LOGIN_INFO",
    "LSID",
    "MSPAuth",
    "MSPBack",
    "MSPOK",
    "MSPRequ",
    "OSID",
    "PHPSESSID",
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
    "__lc_cst",
    "ai_session",
    "api_token",
    "auth-token",
    "bits_sudo",
    "bscookie",
    "cmpl_token",
    "d_ticket",
    "ds_user_id",
    "g_state",
    "laravel_session",
    "last_login",
    "login",
    "msToken",
    "multi_sids",
    "name",
    "passport_auth_status",
    "passport_auth_status_ss",
    "persistent",
    "server_session_id",
    "session-id",
    "session-id-time",
    "sessionid",
    "sessionid_ss",
    "sid_tt",
    "sid_ucp_v1",
    "sign_identity",
    "sp_dc",
    "sp_key",
    "spare_key",
    "ssid_ucp_v1",
    "sudo",
    "svSession",
    "tt_chain_token",
    "tt_session_tlb_tag",
    "twilight-user",
    "uid_tt",
    "uid_tt_ss",
    "viewer_token",
    "wrvUserID",
];

pub const DEVICE_TELEMETRY: &[&str] = &[
    "ANON",
    "ANON_ID",
    "AWSALB",
    "COMPASS",
    "ClientId",
    "MSFPC",
    "MSPCID",
    "MUID",
    "MUIDB",
    "MicrosoftApplicationsTelemetryDeviceId",
    "NAP",
    "NID",
    "OTZ",
    "SNID",
    "SRCHUID",
    "TapAd_DID",
    "TapAd_TS",
    "VISITOR",
    "VISITOR_INFO1_LIVE",
    "WMF-Uniq",
    "_EDGE_S",
    "_EDGE_V",
    "__lc_cid",
    "__stripe_mid",
    "_cfuvid",
    "amsc",
    "bcookie",
    "brwsr",
    "cna",
    "connectId",
    "datr",
    "fptctx2",
    "guest_id",
    "ig_did",
    "lidc",
    "mid",
    "oai-did",
    "odin_tt",
    "panoramaId",
    "panoramaIdType",
    "panoramaId_expiry",
    "sb",
    "store-idc",
    "tt-target-idc",
    "ttwid",
    "visitor-id",
];

pub const INTEGRITY_NONCE: &[&str] = &[
    "AEC",
    "AWSALBCORS",
    "JSH",
    "JSHP",
    "MSPTC",
    "SEARCH_SAMESITE",
    "SIDCC",
    "TestIfCookieP",
    "XSRF-TOKEN",
    "_GRECAPTCHA",
    "__Host-GAPSTS",
    "__Secure-1PSIDCC",
    "__Secure-1PSIDRTS",
    "__Secure-1PSIDTS",
    "__Secure-3PSIDCC",
    "__Secure-3PSIDRTS",
    "__Secure-3PSIDTS",
    "__cf_bm",
    "__cflb",
    "_abck",
    "ak_bmsc",
    "bm_sv",
    "bm_sz",
    "cf_clearance",
    "csrfToken",
    "csrftoken",
    "passport_csrf_token",
    "passport_csrf_token_default",
    "pxrc",
    "sid_guard",
    "store-country-sign",
    "tt-target-idc-sign",
    "tt_csrf_token",
];

pub const PREFERENCES_LOCALE: &[&str] = &[
    "CMPRO",
    "CMPS",
    "CookieConsent",
    "FCCDCF",
    "LSOLH",
    "OParams",
    "OParams1",
    "OptanonAlertBoxClosed",
    "OptanonConsent",
    "PREF",
    "SRCHD",
    "SRCHHPGUSR",
    "SRCHUSR",
    "USRLOC",
    "VISITOR_PRIVACY_METADATA",
    "__Secure-ENID",
    "__Secure-ROLLOUT_TOKEN",
    "_tracking_consent",
    "_tt_enable_cookie",
    "ad-privacy",
    "cookie-consent",
    "cookiePricesDisplayed",
    "currency",
    "devicePixelRatio",
    "dpr",
    "enabledapps.uploader",
    "euconsent-v2",
    "ibulanguage",
    "ibulocale",
    "ig_direct_region_hint",
    "ig_nrcb",
    "lang",
    "locale",
    "localization",
    "mkt",
    "mkt1",
    "personalization_id",
    "ps_l",
    "ps_n",
    "receive-cookie-deprecation",
    "rur",
    "sp_m",
    "sp_new",
    "sptmarket",
    "sptmarket_restored",
    "store-country-code",
    "store-country-code-src",
    "timezone",
    "twitch.lohp.countryCode",
    "usprivacy",
    "wd",
];

pub const ANALYTICS_TRACKING: &[&str] = &[
    "A3",
    "ADKUID",
    "APC",
    "APP_ANON",
    "CLID",
    "CMID",
    "Conversion",
    "FCNEC",
    "FPAU",
    "FPID",
    "GCL_AW_P",
    "GCL_DC_P",
    "IDE",
    "IDSYNC",
    "KADUSERCOOKIE",
    "MC1",
    "MSCC",
    "MSPPre",
    "MSPProf",
    "MSPSoftVis",
    "MSPVis",
    "OAID",
    "PPLState",
    "SRM_B",
    "SRM_M",
    "TDCPM",
    "TDID",
    "XANDR_PANID",
    "XID",
    "__bpn_puid",
    "__dtsu",
    "__eoi",
    "__gads",
    "__gpi",
    "__gsas",
    "__mguid_",
    "__qca",
    "__rtbh.lid",
    "__utma",
    "__utmz",
    "__uvt",
    "_aUID",
    "_awl",
    "_cb",
    "_cc_dc",
    "_cc_id",
    "_chartbeat2",
    "_clck",
    "_clsk",
    "_cs_c",
    "_cs_id",
    "_dd_s",
    "_fbp",
    "_ga",
    "_ga_BMC5VGR8YS",
    "_ga_S35RN5WNT2",
    "_ga_ZWG1NSHWD8",
    "_gat",
    "_gcl_au",
    "_gid",
    "_hp5_event_props.4043975597",
    "_hp5_let.4043975597",
    "_hp5_meta.4043975597",
    "_lc2_fpi",
    "_lc2_fpi_meta",
    "_lr_env_src_ats",
    "_pin_unauth",
    "_pubcid",
    "_pubcid_cst",
    "_rdt_uuid",
    "_rxuuid",
    "_scid",
    "_scid_r",
    "_scor_uid",
    "_sctr",
    "_sharedID",
    "_sharedID_cst",
    "_shopify_y",
    "_tracker",
    "_ttp",
    "_uetsid",
    "_uetvid",
    "_vwo_uuid_v2",
    "_yjsu_yjad",
    "_ym_d",
    "_ym_isad",
    "_ym_uid",
    "ad-id",
    "afclick",
    "ai_user",
    "amdt_t",
    "amuid2",
    "anj",
    "ar_debug",
    "audit",
    "audit_p",
    "avxUId",
    "bcid",
    "bito",
    "bitoIsSecure",
    "cto_bidid",
    "cto_bundle",
    "demdex",
    "didts",
    "dpm",
    "everest_g_v2",
    "experiment_overrides",
    "fpc",
    "fr",
    "guest_id_ads",
    "guest_id_marketing",
    "id5",
    "khaos",
    "khaos_p",
    "li_sugr",
    "lidid",
    "ljt_reader",
    "lluid",
    "mako_uid",
    "mbox",
    "mc",
    "muc_ads",
    "oaidts",
    "obuid",
    "pamdt_t",
    "pamuid2",
    "pb_rtb_ev_part",
    "pbjs-unifiedid",
    "pbjs-unifiedid_cst",
    "psd_amuid2",
    "redhash",
    "referrer_url",
    "rlas3",
    "sa-user-id",
    "sa-user-id-v2",
    "sa-user-id-v3",
    "sd_amuid2",
    "smn_uid",
    "sp_adid",
    "sp_landing",
    "sp_landingref",
    "sp_t",
    "suid",
    "syncedCookie",
    "t_pt_gid",
    "tluid",
    "tluidp",
    "ttcsid",
    "tuuid",
    "tuuid_lu",
    "uclick",
    "uid_id2",
    "uids",
    "unique_id",
    "unique_id_durable",
    "uuid2",
    "vdz_sync",
    "vid",
    "vmuid",
    "yandexuid",
    "ym_user_cookie",
    "yuidss",
    "zuid",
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
        "cookie-consent" | "receive-cookie-deprecation" | "CookieConsent" | "euconsent-v2" | "usprivacy" => {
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
    if lower.ends_with("sidcc") || lower.ends_with("sidts") || lower.contains("csrf")
        || lower.contains("xsrf") {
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
        || lower.starts_with("__cmp")
        || lower.starts_with("gdm_")
        || lower.starts_with("data-")
        || lower.starts_with("_pop__")
        || lower.starts_with("krtbcookie_")
        || lower.starts_with("sa-user-id")
        || lower.starts_with("uid-bp-")
        || lower.starts_with("dsp_")
        || lower.starts_with("_pk_")
        || lower.starts_with("iprc_")
        || lower.starts_with("_sp_")
        || lower.starts_with("amp_")
        || lower.starts_with("abtest_")
        || lower.starts_with("visitor_id")
        || lower.starts_with("ezux_")
        || lower.starts_with("bemob-")
        || lower.starts_with("ph_phc_")
    {
        return Some(TokenCategory::AnalyticsTracking);
    }
    if lower.starts_with("visid_incap_") {
        return Some(TokenCategory::IntegrityNonce);
    }
    if lower.starts_with("intercom-device-id-") || lower.starts_with("intercom-id-") {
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
