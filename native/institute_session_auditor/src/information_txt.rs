// ----------------------------------------------------------------------------
// FILE 3: src/information_txt.rs
// ----------------------------------------------------------------------------
pub mod information_txt {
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
                                telemetry.machine_id =
                                    "[REDACTED_PRIVACY_BY_DESIGN]".to_string()
                            }
                            "GUID" => {
                                telemetry.guid = "[REDACTED_PRIVACY_BY_DESIGN]".to_string()
                            }
                            "HWID" => {
                                telemetry.hwid = "[REDACTED_PRIVACY_BY_DESIGN]".to_string()
                            }
                            "Path" => {
                                telemetry.temp_path =
                                    "[REDACTED_PRIVACY_BY_DESIGN]".to_string();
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
                                telemetry.computer_name =
                                    "[REDACTED_PRIVACY_BY_DESIGN]".to_string()
                            }
                            "User Name" => {
                                telemetry.user_name =
                                    "[REDACTED_PRIVACY_BY_DESIGN]".to_string()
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
}
