//! IPC client implementation.

use super::messages::*;
use shared::types::Rule;
use std::fmt;
use tracing::{debug, warn, error, info};

/// Maximum response size to prevent memory exhaustion (10MB)
const MAX_RESPONSE_SIZE: usize = 10 * 1024 * 1024;

/// IPC client
pub struct IpcClient {
    pipe_name: String,
    timeout: std::time::Duration,
}

impl IpcClient {
    /// Create a new IPC client
    pub fn new(pipe_name: String) -> Self {
        Self {
            pipe_name,
            timeout: std::time::Duration::from_secs(30),
        }
    }

    /// Set the request timeout
    pub fn with_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Send a request and wait for response
    pub async fn send_request(&self, request: IpcRequest) -> Result<IpcResponse, IpcClientError> {
        info!("[IPC-CLIENT] Sending request to pipe '{}'", self.pipe_name);
        debug!("[IPC-CLIENT] Request type: {:?}", std::mem::discriminant(&request));

        #[cfg(windows)]
        {
            self.send_request_windows(request).await
        }

        #[cfg(not(windows))]
        {
            Err(IpcClientError::NotSupported)
        }
    }

    #[cfg(windows)]
    async fn send_request_windows(&self, request: IpcRequest) -> Result<IpcResponse, IpcClientError> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::time::timeout;

        // Connect to pipe with retry
        let mut client = self.connect_with_retry().await?;

        // Create message
        let message = IpcMessage::request(request);
        let message_bytes = serde_json::to_vec(&message)?;
        let message_len = (message_bytes.len() as u32).to_be_bytes();

        // Send request
        client.write_all(&message_len).await?;
        client.write_all(&message_bytes).await?;
        client.flush().await?;

        // Read response length
        let mut len_bytes = [0u8; 4];
        timeout(self.timeout, client.read_exact(&mut len_bytes)).await
            .map_err(|_| IpcClientError::Timeout)??;

        let response_len = u32::from_be_bytes(len_bytes) as usize;

        // Validate response size to prevent memory exhaustion
        if response_len > MAX_RESPONSE_SIZE {
            return Err(IpcClientError::InvalidMessage(
                format!("Response too large: {} bytes (max: {})", response_len, MAX_RESPONSE_SIZE)
            ));
        }

        // Read response
        let mut response_bytes = vec![0u8; response_len];
        timeout(self.timeout, client.read_exact(&mut response_bytes)).await
            .map_err(|_| IpcClientError::Timeout)??;

        // Parse response
        let response_message: IpcMessage = serde_json::from_slice(&response_bytes)?;

        match response_message.payload {
            IpcPayload::Response(response) => {
                debug!("Received IPC response");
                Ok(response)
            }
            IpcPayload::Request(_) => {
                Err(IpcClientError::InvalidMessage("Unexpected request".to_string()))
            }
            IpcPayload::Notification(_) => {
                Err(IpcClientError::InvalidMessage("Unexpected notification".to_string()))
            }
        }
    }

    #[cfg(windows)]
    async fn connect_with_retry(&self) -> Result<tokio::net::windows::named_pipe::NamedPipeClient, IpcClientError> {
        let mut attempts = 0;
        let max_attempts = 10;

        info!("[IPC-CLIENT] Attempting to connect to pipe '{}' (max {} attempts)",
            self.pipe_name, max_attempts);

        loop {
            match tokio::net::windows::named_pipe::ClientOptions::new().open(&self.pipe_name) {
                Ok(client) => {
                    info!("[IPC-CLIENT] Successfully connected to pipe '{}' (attempt {})",
                        self.pipe_name, attempts + 1);
                    return Ok(client);
                }
                Err(e) if attempts < max_attempts => {
                    attempts += 1;
                    warn!("[IPC-CLIENT] Connection attempt {}/{} failed: {}",
                        attempts, max_attempts, e);
                    // Progressive backoff: 100ms, 200ms, 300ms...
                    let delay = std::time::Duration::from_millis(100 * attempts as u64);
                    debug!("[IPC-CLIENT] Waiting {:?} before retry...", delay);
                    tokio::time::sleep(delay).await;
                }
                Err(e) => {
                    error!("[IPC-CLIENT] All connection attempts failed. Last error: {}", e);
                    error!("[IPC-CLIENT] Please ensure ProcessControlService is running and accessible");
                    return Err(IpcClientError::ConnectionFailed(
                        format!("Service not available. Please ensure ProcessControlService is running.\nLast error: {}", e)
                    ));
                }
            }
        }
    }

    /// Authenticate with the service
    pub async fn authenticate(&self, password: String) -> Result<IpcResponse, IpcClientError> {
        self.send_request(IpcRequest::Authenticate { password }).await
    }

    /// Get all processes
    pub async fn get_processes(&self) -> Result<IpcResponse, IpcClientError> {
        self.send_request(IpcRequest::GetProcesses).await
    }

    /// Get categorized processes (for setup)
    pub async fn get_categorized_processes(&self) -> Result<IpcResponse, IpcClientError> {
        self.send_request(IpcRequest::GetCategorizedProcesses).await
    }

    /// Get all rules
    pub async fn get_rules(&self) -> Result<IpcResponse, IpcClientError> {
        self.send_request(IpcRequest::GetRules).await
    }

    /// Add a rule
    pub async fn add_rule(&self, rule: Rule) -> Result<IpcResponse, IpcClientError> {
        self.send_request(IpcRequest::AddRule { rule }).await
    }

    /// Update a rule
    pub async fn update_rule(&self, rule: Rule) -> Result<IpcResponse, IpcClientError> {
        self.send_request(IpcRequest::UpdateRule { rule }).await
    }

    /// Delete a rule
    pub async fn delete_rule(&self, rule_id: String) -> Result<IpcResponse, IpcClientError> {
        self.send_request(IpcRequest::DeleteRule { rule_id }).await
    }

    /// Get access logs
    pub async fn get_access_logs(&self, limit: Option<usize>, offset: Option<usize>) -> Result<IpcResponse, IpcClientError> {
        self.send_request(IpcRequest::GetAccessLogs { limit, offset }).await
    }

    /// Get system events
    pub async fn get_system_events(&self, limit: Option<usize>) -> Result<IpcResponse, IpcClientError> {
        self.send_request(IpcRequest::GetSystemEvents { limit }).await
    }

    /// Get application config
    pub async fn get_config(&self) -> Result<IpcResponse, IpcClientError> {
        self.send_request(IpcRequest::GetConfig).await
    }

    /// Update application config
    pub async fn update_config(&self, config: String) -> Result<IpcResponse, IpcClientError> {
        self.send_request(IpcRequest::UpdateConfig { config }).await
    }

    /// Terminate a process
    pub async fn terminate_process(&self, pid: u32) -> Result<IpcResponse, IpcClientError> {
        self.send_request(IpcRequest::TerminateProcess { pid }).await
    }

    /// Send heartbeat
    pub async fn heartbeat(&self) -> Result<IpcResponse, IpcClientError> {
        self.send_request(IpcRequest::Heartbeat).await
    }

    /// Refresh session token
    pub async fn refresh_session(&self, token: String) -> Result<IpcResponse, IpcClientError> {
        self.send_request(IpcRequest::RefreshSession { token }).await
    }

    /// Logout
    pub async fn logout(&self, token: String) -> Result<IpcResponse, IpcClientError> {
        self.send_request(IpcRequest::Logout { token }).await
    }

    /// Check if first run setup is needed
    pub async fn check_first_run(&self) -> Result<IpcResponse, IpcClientError> {
        self.send_request(IpcRequest::CheckFirstRun).await
    }

    /// Complete first run setup
    pub async fn complete_first_run(&self) -> Result<IpcResponse, IpcClientError> {
        self.send_request(IpcRequest::CompleteFirstRun).await
    }
}

/// IPC client error
#[derive(Debug)]
pub enum IpcClientError {
    ConnectionFailed(String),
    Timeout,
    Io(std::io::Error),
    Serialization(serde_json::Error),
    InvalidMessage(String),
    NotSupported,
}

impl fmt::Display for IpcClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConnectionFailed(s) => write!(f, "Connection failed: {}", s),
            Self::Timeout => write!(f, "Request timeout"),
            Self::Io(e) => write!(f, "IO error: {}", e),
            Self::Serialization(e) => write!(f, "Serialization error: {}", e),
            Self::InvalidMessage(s) => write!(f, "Invalid message: {}", s),
            Self::NotSupported => write!(f, "IPC not supported on this platform"),
        }
    }
}

impl std::error::Error for IpcClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Serialization(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for IpcClientError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<serde_json::Error> for IpcClientError {
    fn from(err: serde_json::Error) -> Self {
        Self::Serialization(err)
    }
}

impl Default for IpcClient {
    fn default() -> Self {
        Self::new(r"\\.\pipe\ProcessControl".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_client_creation() {
        let client = IpcClient::new(r"\\.\pipe\TestPipe".to_string());
        assert_eq!(client.pipe_name, r"\\.\pipe\TestPipe");
    }

    #[test]
    fn test_client_default() {
        let client = IpcClient::default();
        assert_eq!(client.pipe_name, r"\\.\pipe\ProcessControl");
    }
}
