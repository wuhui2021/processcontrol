//! Database layer for the Process Control application.
//!
//! Provides SQLite database management, migrations, and repository pattern
//! for data access.

pub mod connection;
pub mod models;
pub mod repositories;
pub mod error;

pub use connection::{Database, DbConnection};
pub use error::{DbError, DbResult};
pub use models::*;
pub use repositories::rule_repository::RuleRepository;
pub use repositories::log_repository::{AccessLogRepository, SystemEventRepository};
pub use repositories::user_repository::UserRepository;
pub use repositories::session_repository::ActiveSessionRepository;
pub use repositories::config_repository::ConfigRepository;
