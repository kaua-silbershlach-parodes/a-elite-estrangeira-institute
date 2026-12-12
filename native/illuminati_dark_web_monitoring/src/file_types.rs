// ----------------------------------------------------------------------------
// FILE TYPE REGISTRY (validated full collection census, 30,784 files)
// Every recognized file type in the matrix, mapped to its parser module.
// Classification is by structural path shape only; content is never read here.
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
            FileType::CheckerArtifact | FileType::GrabberArtifact => "app_artifacts",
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
    if lower.contains("clients/") || name.contains("tokens.txt") {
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
    if name.ends_with(".txt") {
        return FileType::TextArtifact;
    }
    FileType::Unknown
}
