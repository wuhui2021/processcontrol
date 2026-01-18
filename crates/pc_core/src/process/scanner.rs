//! Application scanner - detects installed applications on Windows

use crate::error::CoreResult;
use std::path::{Path, PathBuf};
use tracing::{info, debug};

/// Detected application information
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DetectedApp {
    pub name: String,
    pub display_name: String,
    pub executable_path: Option<PathBuf>,
    pub install_path: Option<PathBuf>,
    pub icon_path: Option<PathBuf>,
    pub version: Option<String>,
    pub publisher: Option<String>,
    pub app_type: AppType,
}

/// Application type
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AppType {
    Browser,
    Game,
    Social,
    Media,
    Office,
    Development,
    Other,
}

/// Application scanner
pub struct AppScanner {
    common_paths: Vec<PathBuf>,
}

impl AppScanner {
    /// Create a new application scanner
    pub fn new() -> Self {
        let mut common_paths = Vec::new();

        // Add common installation directories
        if let Ok(program_files) = std::env::var("ProgramFiles") {
            common_paths.push(PathBuf::from(program_files));
        }
        if let Ok(program_files_x86) = std::env::var("ProgramFiles(x86)") {
            common_paths.push(PathBuf::from(program_files_x86));
        }
        if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
            common_paths.push(PathBuf::from(local_app_data).join("Programs"));
        }
        if let Ok(app_data) = std::env::var("APPDATA") {
            common_paths.push(PathBuf::from(app_data).join("..\\Local\\Programs"));
        }

        // Add game directories
        if let Ok(program_files) = std::env::var("ProgramFiles") {
            common_paths.push(PathBuf::from(program_files.clone()).join("Steam"));
            common_paths.push(PathBuf::from(program_files).join("Epic Games"));
        }

        Self {
            common_paths,
        }
    }

    /// Scan for installed applications
    pub fn scan_installed_apps(&self) -> CoreResult<Vec<DetectedApp>> {
        info!("[SCANNER] Starting application scan...");
        let mut apps = Vec::new();

        // Scan common directories
        for path in &self.common_paths {
            if path.exists() {
                debug!("[SCANNER] Scanning directory: {:?}", path);
                self.scan_directory(path, &mut apps);
            }
        }

        // Detect by known executables
        self.detect_known_apps(&mut apps);

        info!("[SCANNER] Found {} applications", apps.len());
        Ok(apps)
    }

    fn scan_directory(&self, dir: &Path, apps: &mut Vec<DetectedApp>) {
        let entries = match std::fs::read_dir(dir) {
            Ok(e) => e,
            Err(_) => return,
        };

        for entry in entries.flatten() {
            let path = entry.path();

            // Skip if not a directory
            if !path.is_dir() {
                continue;
            }

            let app_name = path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_string();

            // Look for main executable
            let exe_path = self.find_main_executable(&path);

            if exe_path.is_some() || self.is_valid_app_directory(&path) {
                let app_type = self.classify_app(&app_name, &path);

                apps.push(DetectedApp {
                    name: app_name.clone(),
                    display_name: self.get_display_name(&app_name),
                    executable_path: exe_path,
                    install_path: Some(path.clone()),
                    icon_path: self.find_app_icon(&path),
                    version: None,
                    publisher: None,
                    app_type,
                });
            }
        }
    }

    fn find_main_executable(&self, dir: &Path) -> Option<PathBuf> {
        // Common executable names to look for
        let dir_name = dir.file_name()?.to_str()?;
        let exe_names = vec![
            format!("{}.exe", dir_name),
            format!("{}.cmd", dir_name),
            String::from("app.exe"),
            String::from("main.exe"),
            String::from("start.exe"),
        ];

        for exe_name in exe_names {
            let exe_path = dir.join(exe_name);
            if exe_path.exists() {
                return Some(exe_path);
            }
        }
        None
    }

    fn is_valid_app_directory(&self, path: &Path) -> bool {
        // Check for common app indicators
        if let Ok(entries) = path.read_dir() {
            for entry in entries.flatten() {
                if entry.path().extension().map_or(false, |ext| {
                    ext.eq_ignore_ascii_case("exe") ||
                    ext.eq_ignore_ascii_case("lnk")
                }) {
                    return true;
                }
            }
        }
        false
    }

    fn find_app_icon(&self, dir: &Path) -> Option<PathBuf> {
        let dir_name = dir.file_name()?.to_str()?;
        let icon_paths = vec![
            String::from("app.ico"),
            String::from("icon.ico"),
            String::from("logo.ico"),
            format!("{}.ico", dir_name),
        ];

        for icon_name in icon_paths {
            let icon_path = dir.join(icon_name);
            if icon_path.exists() {
                return Some(icon_path);
            }
        }
        None
    }

    fn classify_app(&self, name: &str, path: &Path) -> AppType {
        let name_lower = name.to_lowercase();
        let path_str = path.to_string_lossy().to_lowercase();

        // Browsers
        if name_lower.contains("chrome") || name_lower.contains("edge") ||
           name_lower.contains("firefox") || name_lower.contains("brave") ||
           name_lower.contains("opera") || name_lower.contains("safari") {
            return AppType::Browser;
        }

        // Games
        if name_lower.contains("game") || path_str.contains("game") ||
           path_str.contains("steam") || path_str.contains("epic") ||
           path_str.contains("origin") || path_str.contains("ubisoft") {
            return AppType::Game;
        }

        // Social
        if name_lower.contains("wechat") || name_lower.contains("qq") ||
           name_lower.contains("discord") || name_lower.contains("telegram") ||
           name_lower.contains("skype") || name_lower.contains("zoom") {
            return AppType::Social;
        }

        // Media
        if name_lower.contains("spotify") || name_lower.contains("netflix") ||
           name_lower.contains("vlc") || name_lower.contains("itunes") ||
           name_lower.contains("youtube") {
            return AppType::Media;
        }

        // Office
        if name_lower.contains("office") || name_lower.contains("word") ||
           name_lower.contains("excel") || name_lower.contains("powerpoint") ||
           name_lower.contains("outlook") {
            return AppType::Office;
        }

        // Development
        if name_lower.contains("visual studio") || name_lower.contains("vscode") ||
           name_lower.contains("jetbrains") || name_lower.contains("intellij") ||
           name_lower.contains("python") || name_lower.contains("node") {
            return AppType::Development;
        }

        AppType::Other
    }

    fn detect_known_apps(&self, apps: &mut Vec<DetectedApp>) {
        // Detect commonly installed browsers
        let browser_paths = vec![
            (r"C:\Program Files\Google\Chrome\Application\chrome.exe", "Google Chrome"),
            (r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe", "Google Chrome"),
            (r"C:\Program Files\Microsoft\Edge\Application\msedge.exe", "Microsoft Edge"),
            (r"C:\Program Files\Mozilla Firefox\firefox.exe", "Mozilla Firefox"),
            (r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe", "Brave"),
            (r"C:\Program Files\Opera\launcher.exe", "Opera"),
        ];

        for (path, display_name) in browser_paths {
            if Path::new(path).exists() {
                if !apps.iter().any(|a| a.executable_path.as_ref().map_or(false, |p| p == Path::new(path))) {
                    apps.push(DetectedApp {
                        name: Path::new(path).file_stem().and_then(|s| s.to_str()).unwrap_or("unknown").to_string(),
                        display_name: display_name.to_string(),
                        executable_path: Some(PathBuf::from(path)),
                        install_path: Path::new(path).parent().and_then(|p| p.parent()).map(PathBuf::from),
                        icon_path: None,
                        version: None,
                        publisher: None,
                        app_type: AppType::Browser,
                    });
                }
            }
        }
    }

    fn get_display_name(&self, name: &str) -> String {
        // Convert common abbreviations to display names
        match name.to_lowercase().as_str() {
            "chrome" => "Google Chrome",
            "msedge" => "Microsoft Edge",
            "firefox" => "Mozilla Firefox",
            "opera" => "Opera",
            "brave" => "Brave Browser",
            _ => name,
        }.to_string()
    }
}

impl Default for AppScanner {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_scanner_creation() {
        let scanner = AppScanner::new();
        assert!(!scanner.common_paths.is_empty());
    }

    #[test]
    fn test_classify_browser() {
        let scanner = AppScanner::new();
        assert_eq!(scanner.classify_app("chrome", Path::new("C:\\Program Files\\Google")), AppType::Browser);
        assert_eq!(scanner.classify_app("edge", Path::new("C:\\Program Files\\Microsoft")), AppType::Browser);
    }

    #[test]
    fn test_classify_game() {
        let scanner = AppScanner::new();
        assert_eq!(scanner.classify_app("MyGame", Path::new("C:\\Games\\Steam")), AppType::Game);
    }
}
