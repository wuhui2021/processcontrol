//! IPC (Inter-Process Communication) module for the Process Control application.
//!
//! Provides communication between the Windows service and GUI client using
//! named pipes on Windows.

pub mod server;
pub mod client;
pub mod messages;

pub use server::IpcServer;
pub use client::IpcClient;
pub use messages::{IpcMessage, IpcRequest, IpcResponse};
