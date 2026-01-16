//! Config database model.

use serde::Serialize;

/// Config model for database storage
#[derive(Debug, Clone, Serialize)]
pub struct ConfigModel {
    pub key: String,
    pub value: String,
    pub updated_at: Option<chrono::DateTime<chrono::Utc>>,
}
