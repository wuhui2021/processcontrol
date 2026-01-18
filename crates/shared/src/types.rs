//! Shared data types for the Process Control application.

use crate::config::{ProcessMatcherType, RuleAction, TimeWindow};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use uuid::Uuid;

/// Process information
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInfo {
    /// Process ID
    pub pid: u32,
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
}

/// Process category
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProcessCategory {
    /// System process
    System,
    /// Web browser
    Browser,
    /// Game application
    Game,
    /// User-installed software
    UserSoftware,
    /// Unknown category
    Unknown,
}

/// Categorized process info for setup
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CategorizedProcess {
    pub pid: u32,
    pub name: String,
    pub executable_path: Option<String>,
    pub category: ProcessCategory,
    pub category_name: String,
    pub description: String,
    pub recommended_action: String,
}

/// Application information for setup
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplicationInfo {
    pub name: String,
    pub display_name: String,
    pub executable_path: Option<String>,
    pub install_path: Option<String>,
    pub icon_path: Option<String>,
    pub version: Option<String>,
    pub publisher: Option<String>,
    pub app_type: ApplicationType,
    pub category_name: String,
}

/// Application type
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ApplicationType {
    Browser,
    Game,
    Social,
    Media,
    Office,
    Development,
    Other,
}

/// Rule definition
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rule {
    /// Unique rule ID
    pub id: String,
    /// Rule name
    pub name: String,
    /// Rule description
    pub description: Option<String>,
    /// Whether the rule is enabled
    pub enabled: bool,

    // Matching conditions
    /// Matcher type
    pub match_type: ProcessMatcherType,
    /// Process name to match
    pub process_name: Option<String>,
    /// Executable path to match
    pub executable_path: Option<String>,

    // Control action
    /// Action to take
    pub action: RuleAction,
    /// Time limit in seconds (for TimeLimit action)
    pub time_limit_seconds: Option<u64>,

    // Time windows
    /// Allowed time windows
    pub time_windows: Vec<TimeWindow>,

    // Metadata
    /// Created at
    pub created_at: DateTime<Utc>,
    /// Updated at
    pub updated_at: DateTime<Utc>,
    /// Created by
    pub created_by: Option<String>,
}

impl Default for Rule {
    fn default() -> Self {
        let now = Utc::now();
        Self {
            id: Uuid::new_v4().to_string(),
            name: String::new(),
            description: None,
            enabled: true,
            match_type: ProcessMatcherType::Exact,
            process_name: None,
            executable_path: None,
            action: RuleAction::Allow,
            time_limit_seconds: None,
            time_windows: Vec::new(),
            created_at: now,
            updated_at: now,
            created_by: None,
        }
    }
}

/// Access control decision
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AccessDecision {
    /// Allow the process
    Allow,
    /// Block the process
    Block { reason: String },
    /// Limit with remaining time
    Limit { remaining_seconds: u64 },
}

/// Access log entry
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessLog {
    /// Log ID
    pub id: Option<i64>,
    /// Session ID
    pub session_id: Option<String>,

    // Process information
    /// Process ID
    pub process_id: u32,
    /// Process name
    pub process_name: String,
    /// Executable path
    pub executable_path: Option<String>,

    // Rule matching
    /// Matched rule ID
    pub matched_rule_id: Option<String>,
    /// Action taken
    pub action: String,

    // Time information
    /// Started at
    pub started_at: DateTime<Utc>,
    /// Ended at
    pub ended_at: Option<DateTime<Utc>>,
    /// Duration in seconds
    pub duration_seconds: Option<i64>,

    // Other
    /// Block reason
    pub reason: Option<String>,
    /// User
    pub user: Option<String>,
}

/// Active session for time tracking
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveSession {
    /// Session ID
    pub id: String,
    /// Process ID
    pub process_id: u32,
    /// Rule ID
    pub rule_id: String,
    /// Started at
    pub started_at: DateTime<Utc>,
    /// Limit in seconds
    pub limit_seconds: u64,
    /// Whether user has been notified
    pub notified: bool,
}

/// System event log entry
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemEvent {
    /// Event ID
    pub id: Option<i64>,
    /// Event type
    pub event_type: String,
    /// Severity (info, warning, error)
    pub severity: String,
    /// Message
    pub message: String,
    /// Additional details (JSON)
    pub details: Option<String>,
    /// Created at
    pub created_at: DateTime<Utc>,
}

/// User information
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    /// User ID
    pub id: Option<i64>,
    /// Username
    pub username: String,
    /// Password hash
    pub password_hash: String,
    /// Salt
    pub salt: String,
    /// Created at
    pub created_at: DateTime<Utc>,
    /// Last login
    pub last_login: Option<DateTime<Utc>>,
}

/// Authentication session
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthSession {
    /// Session token
    pub token: String,
    /// User ID
    pub user_id: i64,
    /// Created at
    pub created_at: DateTime<Utc>,
    /// Expires at
    pub expires_at: DateTime<Utc>,
}

/// IPC request messages
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum IpcRequest {
    /// Authenticate with password
    Authenticate { password: String },
    /// Get all processes
    GetProcesses,
    /// Get categorized processes (for setup)
    GetCategorizedProcesses,
    /// Get all rules
    GetRules,
    /// Add a rule
    AddRule { rule: Rule },
    /// Update a rule
    UpdateRule { rule: Rule },
    /// Delete a rule
    DeleteRule { rule_id: String },
    /// Get access logs
    GetAccessLogs { limit: Option<usize>, offset: Option<usize> },
    /// Get system events
    GetSystemEvents { limit: Option<usize> },
    /// Get application config
    GetConfig,
    /// Update application config
    UpdateConfig { config: String },
    /// Terminate a process
    TerminateProcess { pid: u32 },
    /// Heartbeat
    Heartbeat,
    /// Check if first run setup is needed
    CheckFirstRun,
    /// Complete first run setup
    CompleteFirstRun,
}

/// IPC response messages
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum IpcResponse {
    /// Authentication result
    AuthResult { success: bool, token: Option<String>, error: Option<String> },
    /// Process list
    ProcessList { processes: Vec<ProcessInfo> },
    /// Categorized process list (for setup)
    CategorizedProcessList { processes: Vec<CategorizedProcess> },
    /// Rule list
    RuleList { rules: Vec<Rule> },
    /// Operation success
    Success { message: String },
    /// Operation failure
    Error { error: String },
    /// Access logs
    AccessLogs { logs: Vec<AccessLog> },
    /// System events
    SystemEvents { events: Vec<SystemEvent> },
    /// Application config
    Config { config: String },
    /// Heartbeat response
    Pong,
    /// First run check response
    FirstRunCheck { needs_setup: bool },
}

/// Process event
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ProcessEvent {
    /// Process started
    Started { process: ProcessInfo },
    /// Process ended
    Ended { pid: u32 },
}

/// App configuration entry
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigEntry {
    /// Config key
    pub key: String,
    /// Config value
    pub value: String,
}
