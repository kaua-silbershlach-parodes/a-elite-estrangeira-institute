// =====================================================================
// MODULE 3: information_txt.rs (Host Telemetry State Machine Parser)
// =====================================================================

use serde::{Deserialize, Serialize};

#[derive(Debug, Default, Clone, Serialize, Deserialize, rustler::NifMap)]
pub struct HostTelemetry {
    pub country: String,
    pub malware_version: String,
    pub machine_id: String,
    pub guid: String,
    pub hwid: String,
    pub temp_path: String,
    pub os_edition: String,
    pub computer_name: String,
    pub user_name: String,
    pub antivirus: String,
    pub is_enterprise_os: bool,
    pub is_high_risk_malware_in_temp: bool,
    pub date: String,
    pub work_dir: String,
    pub install_date: String,
    pub display_resolution: String,
    pub keyboard_languages: String,
    pub local_time: String,
    pub timezone: String,
    pub processor: String,
    pub cores: String,
    pub threads: String,
    pub ram: String,
    pub video_card: String,
    pub running_processes: Vec<String>,
    pub installed_software: Vec<String>,
}

pub fn parse_information_txt(content: &str) -> HostTelemetry {
    let mut telemetry = HostTelemetry::default();
    let mut current_section = "METADATA";

    for raw_line in content.lines() {
        let line = raw_line.trim_matches('\r').trim();
        if line.is_empty() {
            continue;
        }

        match line {
            "[Hardware]" => {
                current_section = "HARDWARE";
                continue;
            }
            "[Processes]" => {
                current_section = "PROCESSES";
                continue;
            }
            "[Software]" => {
                current_section = "SOFTWARE";
                continue;
            }
            _ => {}
        }

        match current_section {
            "METADATA" | "HARDWARE" => {
                if let Some((key, val)) = line.split_once(':') {
                    let k = key.trim();
                    let v = val.trim();
                    match k {
                        "Country" => telemetry.country = v.to_string(),
                        "Version" => telemetry.malware_version = v.to_string(),
                        "MachineID" => {
                            telemetry.machine_id = "[REDACTED_PRIVACY_BY_DESIGN]".to_string()
                        }
                        "GUID" => telemetry.guid = "[REDACTED_PRIVACY_BY_DESIGN]".to_string(),
                        "HWID" => telemetry.hwid = "[REDACTED_PRIVACY_BY_DESIGN]".to_string(),
                        "Path" => {
                            telemetry.temp_path = "[REDACTED_PRIVACY_BY_DESIGN]".to_string();
                            if v.contains("Temp") && v.ends_with(".exe") {
                                telemetry.is_high_risk_malware_in_temp = true;
                            }
                        }
                        "Windows" => {
                            telemetry.os_edition = v.to_string();
                            if v.contains("Enterprise") || v.contains("Server") {
                                telemetry.is_enterprise_os = true;
                            }
                        }
                        "AV" => telemetry.antivirus = v.to_string(),
                        "Computer Name" => {
                            telemetry.computer_name = "[REDACTED_PRIVACY_BY_DESIGN]".to_string()
                        }
                        "User Name" => {
                            telemetry.user_name = "[REDACTED_PRIVACY_BY_DESIGN]".to_string()
                        }
                        _ => {}
                    }
                }
            }
            "PROCESSES" => telemetry.running_processes.push(line.to_string()),
            "SOFTWARE" => telemetry.installed_software.push(line.to_string()),
            _ => {}
        }
    }

    telemetry
}

// ----------------------------------------------------------------------------
// Static geolocation and corporate-environment tables.
// Country risk is not invented here: it stays Unknown until a criterion
// is defined by the Institute.
// ----------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, rustler::NifUnitEnum)]
pub enum RegionalRisk {
    Unknown,
}

/// Static ISO country code to country name lookup. No allocation.
pub fn country_name(code: &str) -> Option<&'static str> {
    match code {
        "AR" => Some("Argentina"),
        "BB" => Some("Barbados"),
        "BR" => Some("Brazil"),
        "CA" => Some("Canada"),
        "CL" => Some("Chile"),
        "CO" => Some("Colombia"),
        "DE" => Some("Germany"),
        "ES" => Some("Spain"),
        "FR" => Some("France"),
        "GB" => Some("United Kingdom"),
        "IT" => Some("Italy"),
        "JP" => Some("Japan"),
        "MX" => Some("Mexico"),
        "NL" => Some("Netherlands"),
        "PT" => Some("Portugal"),
        "US" => Some("United States"),
        _ => None,
    }
}

pub const CORPORATE_OS_MARKERS: &[&str] = &[
    "Enterprise",
    "Server",
    "Windows 10 Enterprise",
    "Windows 11 Enterprise",
    "Windows Server",
];

pub const SYSTEM_PROCESSES: &[&str] = &[
    "csrss.exe",
    "dwm.exe",
    "explorer.exe",
    "lsass.exe",
    "services.exe",
    "smss.exe",
    "svchost.exe",
    "wininit.exe",
    "winlogon.exe",
];

pub const VOLATILE_PATH_MARKERS: &[&str] = &[
    "\\Temp\\",
    "\\AppData\\Local\\Temp\\",
    "\\Users\\Public\\",
    "\\ProgramData\\",
];

/// True when a path sits in a volatile directory and ends in an executable.
pub fn is_volatile_executable_path(path: &str) -> bool {
    path.to_lowercase().ends_with(".exe")
        && VOLATILE_PATH_MARKERS
            .iter()
            .any(|marker| path.contains(marker))
}
