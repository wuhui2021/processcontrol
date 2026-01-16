//! Authentication module.

pub mod service;
pub mod crypto;

pub use service::AuthService;
pub use crypto::{hash_password, verify_password, generate_salt};
