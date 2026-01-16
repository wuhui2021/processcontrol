//! Session database model.

use chrono::{DateTime, Utc};

/// Active session model for database storage
#[derive(Debug, Clone)]
pub struct ActiveSessionModel {
    pub id: String,
    pub process_id: i64,
    pub rule_id: String,
    pub started_at: DateTime<Utc>,
    pub limit_seconds: i64,
    pub notified: bool,
}
