//! Process information structure.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Extended process information
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInfo {
    /// Process ID
    pub pid: u32,
    /// Parent Process ID
    pub parent_pid: Option<u32>,
    /// Process name
    pub name: String,
    /// Executable path
    pub executable_path: Option<PathBuf>,
    /// Start time
    pub start_time: DateTime<Utc>,
    /// User who started the process
    pub user: Option<String>,
    /// Command line arguments
    pub command_line: Option<String>,
    /// Working directory
    pub working_directory: Option<PathBuf>,
    /// Is system process
    pub is_system: bool,
}

impl ProcessInfo {
    /// Create a new ProcessInfo
    pub fn new(pid: u32, name: String) -> Self {
        Self {
            pid,
            parent_pid: None,
            name,
            executable_path: None,
            start_time: Utc::now(),
            user: None,
            command_line: None,
            working_directory: None,
            is_system: false,
        }
    }

    /// Check if this is a system process (critical system process)
    pub fn is_critical_system_process(&self) -> bool {
        let name_lower = self.name.to_lowercase();
        matches!(
            name_lower.as_str(),
            "system" | "smss.exe" | "csrss.exe" | "wininit.exe" |
            "services.exe" | "lsass.exe" | "svchost.exe" |
            "winlogon.exe" | "explorer.exe"
        )
    }
}
