//! Application configuration structures.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Get the local data directory
fn get_data_dir() -> PathBuf {
    directories::BaseDirs::new()
        .map(|bases| bases.data_local_dir().to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Main application configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    /// Database configuration
    pub database: DatabaseConfig,
    /// Service configuration
    pub service: ServiceConfig,
    /// Security configuration
    pub security: SecurityConfig,
    /// Logging configuration
    pub logging: LoggingConfig,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            database: DatabaseConfig::default(),
            service: ServiceConfig::default(),
            security: SecurityConfig::default(),
            logging: LoggingConfig::default(),
        }
    }
}

/// Database configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DatabaseConfig {
    /// Path to the database file
    pub path: PathBuf,
    /// Connection pool size
    pub pool_size: u32,
    /// Enable WAL mode
    pub wal_enabled: bool,
    /// Backup interval in hours
    pub backup_interval_hours: u64,
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Self {
            path: get_data_dir()
                .join("ProcessControl")
                .join("data.db"),
            pool_size: 5,
            wal_enabled: true,
            backup_interval_hours: 6,
        }
    }
}

/// Service configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceConfig {
    /// Service name
    pub name: String,
    /// Service display name
    pub display_name: String,
    /// IPC pipe name
    pub ipc_pipe_name: String,
    /// Process check interval in milliseconds
    pub check_interval_ms: u64,
}

impl Default for ServiceConfig {
    fn default() -> Self {
        Self {
            name: "ProcessControlService".to_string(),
            display_name: "Process Control Service".to_string(),
            ipc_pipe_name: r"\\.\pipe\ProcessControl".to_string(),
            check_interval_ms: 30000, // 30 seconds - less aggressive, reduces CPU usage
        }
    }
}

/// Security configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityConfig {
    /// Session timeout in seconds
    pub session_timeout_secs: u64,
    /// Max login attempts
    pub max_login_attempts: u32,
    /// Lockout duration in seconds
    pub lockout_duration_secs: u64,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            session_timeout_secs: 1800, // 30 minutes
            max_login_attempts: 5,
            lockout_duration_secs: 300, // 5 minutes
        }
    }
}

/// Logging configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoggingConfig {
    /// Log directory path
    pub log_dir: PathBuf,
    /// Log level (trace, debug, info, warn, error)
    pub level: String,
    /// Log retention days
    pub retention_days: i64,
    /// Max log file size in MB
    pub max_file_size_mb: usize,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            log_dir: get_data_dir()
                .join("ProcessControl")
                .join("logs"),
            level: "info".to_string(),
            retention_days: 30,
            max_file_size_mb: 100,
        }
    }
}

/// Process matcher type for rule matching
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProcessMatcherType {
    /// Exact match
    Exact,
    /// Wildcard match (* and ?)
    Wildcard,
    /// Regular expression match
    Regex,
}

/// Rule action type
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleAction {
    /// Block the process
    Block,
    /// Allow the process
    Allow,
    /// Limit usage time
    TimeLimit,
}

impl std::fmt::Display for RuleAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Block => write!(f, "block"),
            Self::Allow => write!(f, "allow"),
            Self::TimeLimit => write!(f, "time_limit"),
        }
    }
}

/// Time window for rule scheduling
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimeWindow {
    /// Start time in HH:MM format
    pub start: String,
    /// End time in HH:MM format
    pub end: String,
    /// Days of week (1=Monday, 7=Sunday)
    pub days: Vec<u8>,
}

impl AppConfig {
    /// Load configuration from a file
    pub fn from_file<P: AsRef<std::path::Path>>(path: P) -> Result<Self, Box<dyn std::error::Error>> {
        let content = std::fs::read_to_string(path)?;
        let config: AppConfig = toml::from_str(&content)?;
        Ok(config)
    }

    /// Save configuration to a file
    pub fn to_file<P: AsRef<std::path::Path>>(&self, path: P) -> Result<(), Box<dyn std::error::Error>> {
        let content = toml::to_string_pretty(self)?;
        std::fs::write(path, content)?;
        Ok(())
    }
}
