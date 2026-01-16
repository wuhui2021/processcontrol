//! Shared types, configurations, and constants for the Process Control application.

pub mod constants;
pub mod config;
pub mod types;

pub use config::{AppConfig, ProcessMatcherType, RuleAction};
pub use types::*;
