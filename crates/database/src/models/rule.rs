//! Rule database model.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Rule model for database storage
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleModel {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub enabled: bool,
    pub match_type: String,
    pub process_name: Option<String>,
    pub executable_path: Option<String>,
    pub action: String,
    pub time_limit_seconds: Option<i64>,
    pub time_windows: Option<String>, // JSON string
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub created_by: Option<String>,
}

/// Rule action model
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuleActionModel {
    #[serde(rename = "block")]
    Block,
    #[serde(rename = "allow")]
    Allow,
    #[serde(rename = "time_limit")]
    TimeLimit,
}

/// Matcher type model
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MatcherTypeModel {
    #[serde(rename = "exact")]
    Exact,
    #[serde(rename = "wildcard")]
    Wildcard,
    #[serde(rename = "regex")]
    Regex,
}
