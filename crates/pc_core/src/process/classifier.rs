//! Process classification module.
//!
//! Identifies and categorizes processes into:
//! - Browsers (web browsers)
//! - Games (game applications)
//! - User Software (user-installed applications)
//! - System (system processes)

use crate::error::CoreResult;
use shared::types::{ProcessCategory, CategorizedProcess};
use std::collections::HashSet;

/// Process classifier
pub struct ProcessClassifier {
    /// Known browser names
    browsers: HashSet<String>,
    /// Known game paths/keywords
    game_keywords: HashSet<String>,
    /// System paths
    system_paths: Vec<String>,
    /// Firewall and antivirus process names (filtered out)
    security_software: HashSet<String>,
}

impl ProcessClassifier {
    /// Create a new process classifier
    pub fn new() -> Self {
        let mut browsers = HashSet::new();
        // Common browsers
        for browser in &[
            "chrome.exe", "firefox.exe", "msedge.exe", "brave.exe",
            "opera.exe", "vivaldi.exe", "chromium.exe", "safari.exe",
            "waterfox.exe", "palemoon.exe", "maxthon.exe",
        ] {
            browsers.insert(browser.to_string());
        }

        let mut game_keywords = HashSet::new();
        // Common game keywords and paths
        for keyword in &[
            // Steam games
            "steamapps",
            // Common game folders
            "\\Games\\", "\\GAMES\\",
            // Game launchers
            "epicgameslauncher", "upc", "battle.net", "origin",
            "minecraft", "roblox", "league of legends", "lol",
            "valorant", "csgo", "dota", "pubg",
        ] {
            game_keywords.insert(keyword.to_string());
        }

        let system_paths = vec![
            "C:\\Windows\\".to_string(),
            "C:\\Program Files\\Windows".to_string(),
            "C:\\Program Files (x86)\\Windows".to_string(),
        ];

        let mut security_software = HashSet::new();
        // Common firewall and antivirus software
        for name in &[
            // Antivirus
            "msmpeng.exe",  // Windows Defender
            "savservice.exe",  // Sophos
            "avp.exe",  // Kaspersky
            "avguard.exe",  // Avira
            "avgwdsvc.exe",  // AVG
            "mcshield.exe",  // McAfee
            "mbae.exe",  // Malwarebytes Anti-Exploit
            "mbam.exe",  // Malwarebytes Anti-Malware
            "bdagent.exe",  // Bitdefender
            "egui.exe",  // ESET
            "ekrn.exe",  // ESET
            "f-secure.exe",  // F-Secure
            "pavfnsvr.exe",  // Panda
            "sophosps.exe",  // Sophos
            "tpsrv.exe",  // Trend Micro
            "webroot.exe",  // Webroot
            "wrusr.exe",  // Webroot
            // Firewall
            "firewall.exe",
            "firewallcontrolpanel.exe",
            "outpost.exe",
            "zonealarm.exe",
            "comodo.exe",
            "agnt.exe",  // Cisco Security Agent
            "cpf.exe",  // Comodo Firewall
            "kpf4.exe",  // Kerio Firewall
            "wfcrun32.exe",  // Check Point ZoneAlarm
            "spider.exe",  // Dr.Web Firewall
            // Security suites
            "norton.exe",  // Norton
            "nortonsecurity.exe",
            "ccsvchst.exe",  // Norton
            "ns.exe",  // Norton
            "symantec.exe",  // Symantec
            "sepui.exe",  // Symantec Endpoint
            "sas.exe",  // SuperAntiSpyware
            "spywareterminatorshield.exe",
            "v3medic.exe",  // AhnLab
            "tmbmsrv.exe",  // Trend Micro
            "popwnd.exe",  // Bitdefender Pop-up
            "armor2net.exe",
            "fnrb32.exe",
        ] {
            security_software.insert(name.to_string());
        }

        Self {
            browsers,
            game_keywords,
            system_paths,
            security_software,
        }
    }

    /// Classify a process by name and path
    pub fn classify(&self, name: &str, path: Option<&std::path::PathBuf>) -> ProcessCategory {
        let name_lower = name.to_lowercase();

        // Check if it's a browser
        if self.browsers.contains(&name_lower) {
            return ProcessCategory::Browser;
        }

        // Check if it's in system path
        if let Some(exe_path) = path {
            let path_str = exe_path.to_string_lossy().to_lowercase();
            for sys_path in &self.system_paths {
                if path_str.starts_with(&sys_path.to_lowercase()) {
                    return ProcessCategory::System;
                }
            }

            // Check for game keywords in path
            for keyword in &self.game_keywords {
                if path_str.contains(&keyword.to_lowercase()) {
                    return ProcessCategory::Game;
                }
            }
        }

        // Check system process names
        if self.is_system_process_name(&name_lower) {
            return ProcessCategory::System;
        }

        // Default to user software
        ProcessCategory::UserSoftware
    }

    /// Check if process name is a system process
    fn is_system_process_name(&self, name: &str) -> bool {
        matches!(
            name,
            "system" | "smss.exe" | "csrss.exe" | "wininit.exe" |
            "services.exe" | "lsass.exe" | "svchost.exe" |
            "winlogon.exe" | "explorer.exe" | "dwm.exe" |
            "spoolsv.exe" | "audiodg.exe" | "dllhost.exe"
        )
    }

    /// Get display name for category
    pub fn category_display_name(category: ProcessCategory) -> &'static str {
        match category {
            ProcessCategory::System => "系统进程",
            ProcessCategory::Browser => "浏览器",
            ProcessCategory::Game => "游戏",
            ProcessCategory::UserSoftware => "用户软件",
            ProcessCategory::Unknown => "未知",
        }
    }

    /// Get category description
    pub fn category_description(category: ProcessCategory) -> &'static str {
        match category {
            ProcessCategory::System => "Windows 系统核心进程，不建议禁用",
            ProcessCategory::Browser => "网页浏览器，可设置使用时间限制",
            ProcessCategory::Game => "游戏应用程序，可限制使用时间",
            ProcessCategory::UserSoftware => "用户安装的应用程序",
            ProcessCategory::Unknown => "未知类型的进程",
        }
    }

    /// Get recommended default action for category
    pub fn category_default_action(category: ProcessCategory) -> &'static str {
        match category {
            ProcessCategory::System => "allow",
            ProcessCategory::Browser => "limit",
            ProcessCategory::Game => "block",
            ProcessCategory::UserSoftware => "allow",
            ProcessCategory::Unknown => "allow",
        }
    }

    /// Check if a process should be filtered out (not displayed)
    /// Returns true for system processes and security software
    pub fn should_filter_process(&self, name: &str, path: Option<&std::path::PathBuf>) -> bool {
        let name_lower = name.to_lowercase();

        // Check if it's security software (firewall/antivirus)
        if self.security_software.contains(&name_lower) {
            return true;
        }

        // Check if it's in system paths
        if let Some(exe_path) = path {
            let path_str = exe_path.to_string_lossy().to_lowercase();
            for sys_path in &self.system_paths {
                if path_str.starts_with(&sys_path.to_lowercase()) {
                    return true;
                }
            }
        }

        // Check system process names
        if self.is_system_process_name(&name_lower) {
            return true;
        }

        false
    }
}

impl Default for ProcessClassifier {
    fn default() -> Self {
        Self::new()
    }
}

/// Get all running processes categorized (filtered - excludes system and security software)
pub fn get_categorized_processes(
    processes: Vec<super::info::ProcessInfo>,
) -> CoreResult<Vec<CategorizedProcess>> {
    let classifier = ProcessClassifier::new();

    let categorized = processes
        .into_iter()
        .filter(|p| !classifier.should_filter_process(&p.name, p.executable_path.as_ref()))
        .map(|p| {
            let category = classifier.classify(&p.name, p.executable_path.as_ref());
            CategorizedProcess {
                pid: p.pid,
                name: p.name.clone(),
                executable_path: p.executable_path.map(|p| p.to_string_lossy().to_string()),
                category,
                category_name: ProcessClassifier::category_display_name(category).to_string(),
                description: ProcessClassifier::category_description(category).to_string(),
                recommended_action: ProcessClassifier::category_default_action(category).to_string(),
            }
        })
        .collect();

    Ok(categorized)
}

/// Get filtered processes (excludes system and security software)
pub fn get_filtered_processes(
    processes: Vec<super::info::ProcessInfo>,
) -> Vec<super::info::ProcessInfo> {
    let classifier = ProcessClassifier::new();

    processes
        .into_iter()
        .filter(|p| !classifier.should_filter_process(&p.name, p.executable_path.as_ref()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_classify_browser() {
        let classifier = ProcessClassifier::new();
        assert_eq!(
            classifier.classify("chrome.exe", None),
            ProcessCategory::Browser
        );
        assert_eq!(
            classifier.classify("msedge.exe", None),
            ProcessCategory::Browser
        );
    }

    #[test]
    fn test_classify_system() {
        let classifier = ProcessClassifier::new();
        assert_eq!(
            classifier.classify("svchost.exe", None),
            ProcessCategory::System
        );
    }

    #[test]
    fn test_classify_game() {
        let classifier = ProcessClassifier::new();
        let path = std::path::PathBuf::from(r"C:\Games\Steam\steamapps\common\game.exe");
        assert_eq!(
            classifier.classify("game.exe", Some(&path)),
            ProcessCategory::Game
        );
    }
}
