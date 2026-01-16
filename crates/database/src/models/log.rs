//! Log database models.

use chrono::{DateTime, Utc};

/// Access log model for database storage
#[derive(Debug, Clone)]
pub struct AccessLogModel {
    pub id: Option<i64>,
    pub session_id: Option<String>,
    pub process_id: i64,
    pub process_name: String,
    pub executable_path: Option<String>,
    pub matched_rule_id: Option<String>,
    pub action: String,
    pub started_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
    pub duration_seconds: Option<i64>,
    pub reason: Option<String>,
    pub user: Option<String>,
}

/// System event model for database storage
#[derive(Debug, Clone)]
pub struct SystemEventModel {
    pub id: Option<i64>,
    pub event_type: String,
    pub severity: String,
    pub message: String,
    pub details: Option<String>,
    pub created_at: DateTime<Utc>,
}

/// Event severity levels
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventSeverity {
    Info,
    Warning,
    Error,
}

impl EventSeverity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }
}

/// Log action types
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogAction {
    Block,
    Allow,
    Limit,
}

impl LogAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Block => "block",
            Self::Allow => "allow",
            Self::Limit => "limit",
        }
    }
}
