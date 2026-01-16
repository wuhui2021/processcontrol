//! Rule engine module.

pub mod engine;
pub mod matcher;

pub use engine::{RuleEngine, AccessDecision};
pub use matcher::RuleMatcher;
