//! Application state for the Tauri GUI.

use ipc::IpcClient;
use std::sync::Arc;
use tokio::sync::RwLock;

/// Application state
pub struct AppState {
    /// IPC client for communicating with the service
    pub ipc_client: Arc<RwLock<IpcClient>>,
    /// Authentication token
    pub auth_token: Arc<RwLock<Option<String>>>,
    /// Connected status
    pub connected: Arc<RwLock<bool>>,
}

impl AppState {
    /// Create a new application state
    pub fn new() -> Self {
        Self {
            ipc_client: Arc::new(RwLock::new(IpcClient::default())),
            auth_token: Arc::new(RwLock::new(None)),
            connected: Arc::new(RwLock::new(false)),
        }
    }

    /// Set the authentication token
    pub async fn set_token(&self, token: String) {
        let mut auth_token = self.auth_token.write().await;
        *auth_token = Some(token);
    }

    /// Get the authentication token
    pub async fn get_token(&self) -> Option<String> {
        let auth_token = self.auth_token.read().await;
        auth_token.clone()
    }

    /// Clear the authentication token
    pub async fn clear_token(&self) {
        let mut auth_token = self.auth_token.write().await;
        *auth_token = None;
    }

    /// Check if authenticated
    pub async fn is_authenticated(&self) -> bool {
        let auth_token = self.auth_token.read().await;
        auth_token.is_some()
    }

    /// Set connected status
    pub async fn set_connected(&self, connected: bool) {
        let mut conn = self.connected.write().await;
        *conn = connected;
    }

    /// Check if connected to service
    pub async fn is_connected(&self) -> bool {
        let conn = self.connected.read().await;
        *conn
    }
}

impl Default for AppState {
    fn default() -> Self {
        Self::new()
    }
}
