//! Windows service implementation for Process Control.

pub mod service;
pub mod bootstrap;
pub mod recovery;
pub mod ipc_handler;

pub use service::ProcessControlService;
pub use bootstrap::ServiceBootstrap;
pub use recovery::Watchdog;
