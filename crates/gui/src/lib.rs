//! Tauri GUI application for Process Control.

pub mod app;
pub mod commands;
pub mod state;

pub use app::run_app;
pub use state::AppState;
