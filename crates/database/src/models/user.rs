//! User database model.

use chrono::{DateTime, Utc};

/// User model for database storage
#[derive(Debug, Clone)]
pub struct UserModel {
    pub id: Option<i64>,
    pub username: String,
    pub password_hash: String,
    pub salt: String,
    pub created_at: DateTime<Utc>,
    pub last_login: Option<DateTime<Utc>>,
}
