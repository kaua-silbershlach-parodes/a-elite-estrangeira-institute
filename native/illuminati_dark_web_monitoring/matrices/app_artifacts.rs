// ----------------------------------------------------------------------------
// APPLICATION ARTIFACT INVENTORY (validated coverage map)
// Messenger, wallet, game, email-client, extension and remote-access
// artifacts. Structural presence only: categories, counts, bytes, depth and
// salted path hashes. Artifact content is never opened, decoded or
// decrypted; tokens, keys, seeds and session stores are never extracted.
// ----------------------------------------------------------------------------

use crate::shannon::hash_with_salt;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, rustler::NifUnitEnum)]
pub enum AppArtifactCategory {
    MessengerSession,
    Wallet,
    GameAccount,
    EmailClient,
    RemoteAccess,
    Extension,
    FastCheck,
    UserFiles,
    ApplicationConfig,
    Unknown,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize, rustler::NifMap)]
pub struct AppArtifactsSummary {
    pub messenger_files: usize,
    pub wallet_files: usize,
    pub game_files: usize,
    pub email_client_files: usize,
    pub remote_access_files: usize,
    pub extension_files: usize,
    pub fastcheck_files: usize,
    pub user_files: usize,
    pub config_files: usize,
    pub unknown_files: usize,
    pub total_bytes: u64,
    pub max_depth: usize,
    pub leveldb_present: bool,
    pub token_named_files: usize,
    pub path_hashes: Vec<String>,
}

pub fn classify_app_artifact(path: &str) -> AppArtifactCategory {
    let lower = path.to_lowercase().replace('\\', "/");
    let top = lower.split('/').next().unwrap_or("");
    match top {
        "messengers" => AppArtifactCategory::MessengerSession,
        "wallets" | "wallet" => AppArtifactCategory::Wallet,
        "games" => AppArtifactCategory::GameAccount,
        "email clients" => AppArtifactCategory::EmailClient,
        "extension" => AppArtifactCategory::Extension,
        "fbfastcheck" => AppArtifactCategory::FastCheck,
        "files" => AppArtifactCategory::UserFiles,
        "soft" | "programs" | "applications" => {
            if lower.contains("telegram") || lower.contains("discord") {
                AppArtifactCategory::MessengerSession
            } else if lower.contains("steam") || lower.contains("roblox") {
                AppArtifactCategory::GameAccount
            } else if lower.contains("anydesk") {
                AppArtifactCategory::RemoteAccess
            } else {
                AppArtifactCategory::ApplicationConfig
            }
        }
        _ => AppArtifactCategory::Unknown,
    }
}

/// Inventory relative paths with sizes. Paths are hashed, never emitted raw.
pub fn inventory_app_artifacts(
    entries: &[(String, u64)],
    salt: &str,
) -> AppArtifactsSummary {
    let mut summary = AppArtifactsSummary::default();
    for (path, bytes) in entries {
        summary.total_bytes += bytes;
        summary.max_depth = summary
            .max_depth
            .max(path.split(['/', '\\']).count());
        let lower = path.to_lowercase();
        if lower.ends_with(".ldb") || lower.contains("leveldb") {
            summary.leveldb_present = true;
        }
        if lower.contains("token") {
            summary.token_named_files += 1;
        }
        match classify_app_artifact(path) {
            AppArtifactCategory::MessengerSession => summary.messenger_files += 1,
            AppArtifactCategory::Wallet => summary.wallet_files += 1,
            AppArtifactCategory::GameAccount => summary.game_files += 1,
            AppArtifactCategory::EmailClient => summary.email_client_files += 1,
            AppArtifactCategory::RemoteAccess => summary.remote_access_files += 1,
            AppArtifactCategory::Extension => summary.extension_files += 1,
            AppArtifactCategory::FastCheck => summary.fastcheck_files += 1,
            AppArtifactCategory::UserFiles => summary.user_files += 1,
            AppArtifactCategory::ApplicationConfig => summary.config_files += 1,
            AppArtifactCategory::Unknown => summary.unknown_files += 1,
        }
        summary.path_hashes.push(hash_with_salt(path, salt));
    }
    summary
}
