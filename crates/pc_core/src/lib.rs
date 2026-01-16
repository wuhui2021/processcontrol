//! Core business logic for the Process Control application.

pub mod process;
pub mod rule;
pub mod access;
pub mod auth;
pub mod error;

pub use error::{CoreError, CoreResult};
pub use process::monitor::{ProcessMonitor, ProcessEvent};
pub use rule::{RuleEngine, RuleMatcher};
pub use access::controller::AccessController;
pub use auth::service::AuthService;
