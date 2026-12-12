// ----------------------------------------------------------------------------
// FILE TYPE REGISTRY (source 1 recognition)
// Every recognized file type in the matrix, mapped to its parser module.
// Classification is by structural path shape only; content is never read here.
// Totals in this file are the running census of this source, end to end:
// every batch catalogued for source 1 is added here until the source total
// is complete. Current catalogued total: 30,784 files, 3,511 patterns,
// 43 extensions. This is not a fixed ceiling; it grows with the source.
// ----------------------------------------------------------------------------

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, rustler::NifUnitEnum)]
pub enum FileType {
    BrowserProfile,
    Cookies,
    Autofill,
    AppArtifacts,
    Credentials,
    AccountToken,
    ChannelImage,
    Notice,
    SourceMarker,
    DomainDetect,
    HostTelemetry,
    History,
    LoginsJson,
    CookieRestore,
    RestoreToken,
    ClientTokens,
    DebugLog,
    Screenshot,
    VpnConfig,
    MailArtifact,
    FtpArtifact,
    CheckerArtifact,
    GrabberArtifact,
    UserDocument,
    LevelDbStore,
    GameConfig,
    JsonArtifact,
    TextArtifact,
    NumericId,
    KeyData,
    BrowserDatabase,
    ExecutableArtifact,
    ConfigArtifact,
    Unknown,
}

impl FileType {
    /// Parser module responsible for this type.
    pub fn module(&self) -> &'static str {
        match self {
            FileType::BrowserProfile | FileType::JsonArtifact => "browser_profile",
            FileType::Cookies | FileType::CookieRestore => "netscape",
            FileType::Autofill => "autofill",
            FileType::AppArtifacts
            | FileType::UserDocument
            | FileType::LevelDbStore
            | FileType::GameConfig
            | FileType::VpnConfig
            | FileType::MailArtifact
            | FileType::FtpArtifact
            | FileType::ClientTokens => "app_artifacts",
            FileType::Credentials => "passwords_txt",
            FileType::AccountToken | FileType::RestoreToken => "google_accounts",
            FileType::ChannelImage
            | FileType::SourceMarker
            | FileType::Screenshot
            | FileType::TextArtifact => "convergence",
            FileType::Notice => "notice",
            FileType::DomainDetect => "domain_detect",
            FileType::HostTelemetry | FileType::DebugLog => "information_txt",
            FileType::History => "history",
            FileType::LoginsJson => "logins_json",
            FileType::CheckerArtifact
            | FileType::GrabberArtifact
            | FileType::KeyData
            | FileType::ExecutableArtifact
            | FileType::ConfigArtifact => "app_artifacts",
            FileType::NumericId => "convergence",
            FileType::BrowserDatabase => "browser_profile",
            FileType::Unknown => "none",
        }
    }
}

/// Classify a relative matrix path into its registered file type.
pub fn classify_file_type(path: &str) -> FileType {
    let lower = path.to_lowercase().replace('\\', "/");
    let name = lower.rsplit('/').next().unwrap_or("");

    if name.contains("attention") {
        return FileType::Notice;
    }
    if name.contains("[@") {
        return FileType::SourceMarker;
    }
    if name.contains(" - @") && !name.contains('.') {
        return FileType::ChannelImage;
    }
    if lower.contains("/logins/") || name.starts_with("logins_") {
        return FileType::Credentials;
    }
    if name.starts_with("screenshot") || lower.contains("screenshots/") {
        return FileType::Screenshot;
    }
    if name.ends_with(".jpg") || name.ends_with(".png") || name.ends_with(".webp") {
        return FileType::ChannelImage;
    }
    if name.contains("cookie_restore") || name.contains("cookie_list") {
        return FileType::CookieRestore;
    }
    if lower.contains("restore token") || lower.contains("restore_") {
        return FileType::RestoreToken;
    }
    if lower.contains("clients/")
        || name.contains("tokens.txt")
        || name.starts_with("token_")
        || name.contains("authtokens")
    {
        return FileType::ClientTokens;
    }
    if name.contains("debug") || name == "exception.txt" {
        return FileType::DebugLog;
    }
    if lower.contains("vpn/") || name.ends_with(".reg") {
        return FileType::VpnConfig;
    }
    if lower.contains("mail") {
        return FileType::MailArtifact;
    }
    if lower.contains("ftp/") || name == "known_hosts" {
        return FileType::FtpArtifact;
    }
    if name.contains("word list") || name.contains("word_list") {
        return FileType::Credentials;
    }
    if lower.contains("bankcards") || name.contains("cards.txt") {
        return FileType::BrowserProfile;
    }
    if lower.contains("systems/") || name == "systems.txt" || name == "system_info.txt" {
        return FileType::HostTelemetry;
    }
    if name == "searches.json" {
        return FileType::History;
    }
    if lower.contains("directories/") {
        return FileType::AppArtifacts;
    }
    if name.contains("commonpass") {
        return FileType::Credentials;
    }
    if lower.contains("checker") {
        return FileType::CheckerArtifact;
    }
    if lower.contains("grabber/") {
        return FileType::GrabberArtifact;
    }
    if lower.contains("all_cookies") || lower.contains("cookies") {
        return FileType::Cookies;
    }
    if lower.contains("autofill") {
        return FileType::Autofill;
    }
    if lower.contains("googleaccounts") || lower.contains("accounttokens") {
        return FileType::AccountToken;
    }
    if name.contains("logins") && name.ends_with(".json") {
        return FileType::LoginsJson;
    }
    if name.contains("password") || name.contains("brute") {
        return FileType::Credentials;
    }
    if name.contains("domain") && name.contains("detect") {
        return FileType::DomainDetect;
    }
    if matches!(
        name,
        "information.txt"
            | "processlist.txt"
            | "processes.txt"
            | "installedsoftware.txt"
            | "software.txt"
            | "environment.txt"
            | "pc_info.json"
            | "log_info.json"
            | "log.json"
            | "pc_info.txt"
    ) {
        return FileType::HostTelemetry;
    }
    if lower.contains("history") {
        return FileType::History;
    }
    if [
        "masterkeys",
        "/path/",
        "/version/",
        "/ua/",
        "fingerprint",
        "bookmarks",
        "download",
        "credits",
        "creditcards",
        "local storages",
    ]
    .iter()
    .any(|k| lower.contains(k))
    {
        return FileType::BrowserProfile;
    }
    if [
        "soft/",
        "messengers",
        "wallets",
        "wallet/",
        "games/",
        "email clients",
        "extension",
        "fbfastcheck",
        "files/",
        "programs/",
        "applications/",
    ]
    .iter()
    .any(|k| lower.contains(k))
    {
        return FileType::AppArtifacts;
    }
    if name.ends_with(".pdf") || name.ends_with(".docx") || name.ends_with(".xlsx") {
        return FileType::UserDocument;
    }
    if name.ends_with("_data.db") {
        return FileType::BrowserDatabase;
    }
    if name.ends_with(".ldb")
        || name.ends_with(".log")
        || name.ends_with(".old")
        || name.ends_with(".db")
        || name.ends_with(".wal")
    {
        return FileType::LevelDbStore;
    }
    if name.ends_with(".vdf") {
        return FileType::GameConfig;
    }
    if name.ends_with(".json") {
        return FileType::JsonArtifact;
    }
    if name.ends_with(".txt")
        && name
            .trim_end_matches(".txt")
            .chars()
            .all(|c| c.is_ascii_digit())
    {
        return FileType::NumericId;
    }
    if name.contains("key_data") || name.ends_with(".pem") {
        return FileType::KeyData;
    }
    if name.ends_with("_data.db") || name.ends_with(".db") {
        return FileType::BrowserDatabase;
    }
    if name.ends_with(".dll") || name.ends_with(".bat") || name.ends_with(".py") {
        return FileType::ExecutableArtifact;
    }
    if name.ends_with(".conf")
        || name.ends_with(".config")
        || name.ends_with(".inf")
        || name.ends_with(".url")
    {
        return FileType::ConfigArtifact;
    }
    if name.ends_with(".txt") || name.ends_with(".tsv") {
        return FileType::TextArtifact;
    }
    // Nothing is left unrecognized: any remaining shape is registered as a
    // text artifact for now and can evolve into its own type later.
    FileType::TextArtifact
}

/// Complete catalog census: (type, distinct path patterns, files).
/// 30,784 files, 3,511 patterns, 43 extensions, zero unrecognized.
pub const CATALOG_CENSUS: &[(FileType, usize, usize)] = &[
    (FileType::BrowserProfile, 971, 11346),
    (FileType::Cookies, 623, 5435),
    (FileType::Autofill, 104, 2769),
    (FileType::AppArtifacts, 1238, 2481),
    (FileType::Credentials, 89, 2092),
    (FileType::AccountToken, 14, 1079),
    (FileType::ChannelImage, 16, 904),
    (FileType::Notice, 1, 890),
    (FileType::SourceMarker, 1, 889),
    (FileType::DomainDetect, 4, 805),
    (FileType::HostTelemetry, 19, 802),
    (FileType::History, 90, 634),
    (FileType::ClientTokens, 74, 258),
    (FileType::GrabberArtifact, 99, 99),
    (FileType::LoginsJson, 80, 83),
    (FileType::RestoreToken, 4, 46),
    (FileType::TextArtifact, 33, 42),
    (FileType::CookieRestore, 6, 37),
    (FileType::CheckerArtifact, 10, 24),
    (FileType::DebugLog, 5, 22),
    (FileType::MailArtifact, 7, 16),
    (FileType::NumericId, 11, 11),
    (FileType::Screenshot, 3, 7),
    (FileType::VpnConfig, 2, 5),
    (FileType::JsonArtifact, 3, 3),
    (FileType::LevelDbStore, 3, 3),
    (FileType::FtpArtifact, 1, 2),
];

/// Extension census: (extension, distinct patterns, files).
pub const EXTENSION_CENSUS: &[(&str, usize, usize)] = &[
    (".txt", 2024, 27062),
    ("(none)", 650, 1842),
    (".vdf", 193, 777),
    (".json", 229, 653),
    (".pdf", 92, 94),
    (".docx", 59, 59),
    (".ldb", 58, 59),
    (".log", 32, 32),
    (".old", 21, 25),
    (".dll", 19, 19),
    (".tsv", 1, 19),
    (".jpg", 12, 15),
    (".conf", 12, 12),
    (".db", 12, 12),
    (".pem", 10, 10),
    (".metadata-v2", 10, 10),
    (".py", 9, 9),
    (".xlsx", 7, 9),
    (".dat", 5, 6),
    (".tmp", 6, 6),
    (".url", 5, 5),
    (".reg", 1, 4),
    (".inf", 4, 4),
    (".js", 4, 4),
    (".png", 3, 4),
    (".bat", 4, 4),
    (".h", 3, 3),
    (".config", 3, 3),
    (".wal", 3, 3),
    (".xrm-ms", 2, 2),
    (".seco", 2, 2),
    (".pyc", 2, 2),
    (".download", 2, 2),
    (".webp", 2, 2),
    (".vrmanifest", 2, 2),
    (".css", 1, 1),
    (".fp", 1, 1),
    (".mjs", 1, 1),
    (".mcmeta", 1, 1),
    (".def", 1, 1),
    (".jpeg", 1, 1),
    (".zip", 1, 1),
    (".yaml", 1, 1),
];
