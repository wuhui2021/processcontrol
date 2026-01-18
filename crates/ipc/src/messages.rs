//! IPC message definitions.

use serde::{Deserialize, Serialize};
use shared::types::*;

/// IPC message wrapper
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcMessage {
    pub id: String,
    pub timestamp: i64,
    pub payload: IpcPayload,
}

impl IpcMessage {
    pub fn new(payload: IpcPayload) -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            timestamp: chrono::Utc::now().timestamp(),
            payload,
        }
    }

    pub fn request(request: IpcRequest) -> Self {
        Self::new(IpcPayload::Request(request))
    }

    pub fn response(response: IpcResponse) -> Self {
        Self::new(IpcPayload::Response(response))
    }
}

/// IPC payload types
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum IpcPayload {
    Request(IpcRequest),
    Response(IpcResponse),
    Notification(Notification),
}

/// IPC request messages
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum IpcRequest {
    /// Authenticate with password
    Authenticate { password: String },
    /// Get all processes
    GetProcesses,
    /// Get categorized processes (for setup) - deprecated, use GetApplications
    GetCategorizedProcesses,
    /// Get installed applications
    GetApplications,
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
    /// Refresh session token
    RefreshSession { token: String },
    /// Logout
    Logout { token: String },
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
    /// Application list
    ApplicationList { applications: Vec<ApplicationInfo> },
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
    /// Session refreshed
    SessionRefreshed { token: String, expires_at: String },
    /// First run check response
    FirstRunCheck { needs_setup: bool },
}

/// Notification messages (server -> client push)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Notification {
    /// Process started event
    ProcessStarted { process: ProcessInfo },
    /// Process ended event
    ProcessEnded { pid: u32 },
    /// Process blocked event
    ProcessBlocked { pid: u32, reason: String },
    /// Time limit warning
    TimeLimitWarning { pid: u32, remaining_seconds: u64 },
    /// Time limit exceeded
    TimeLimitExceeded { pid: u32 },
    /// System event
    SystemEvent { event: SystemEvent },
    /// Rule updated
    RuleUpdated { rule: Rule },
    /// Service status changed
    ServiceStatusChanged { status: ServiceStatus },
}

/// Service status
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ServiceStatus {
    Starting,
    Running,
    Stopping,
    Stopped,
    Error,
}

impl std::fmt::Display for ServiceStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Starting => write!(f, "starting"),
            Self::Running => write!(f, "running"),
            Self::Stopping => write!(f, "stopping"),
            Self::Stopped => write!(f, "stopped"),
            Self::Error => write!(f, "error"),
        }
    }
}
