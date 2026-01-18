//! IPC server implementation.

use super::messages::*;
use async_trait::async_trait;
use shared::types::Rule;
use std::fmt;
use std::sync::Arc;
use tokio::sync::RwLock;
use tracing::{debug, info, warn};

/// IPC server error
#[derive(Debug)]
pub enum IpcError {
    Connection(String),
    Serialization(serde_json::Error),
    Io(std::io::Error),
    InvalidMessage(String),
}

impl fmt::Display for IpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connection(s) => write!(f, "Connection error: {}", s),
            Self::Serialization(e) => write!(f, "Serialization error: {}", e),
            Self::Io(e) => write!(f, "IO error: {}", e),
            Self::InvalidMessage(s) => write!(f, "Invalid message: {}", s),
        }
    }
}

impl std::error::Error for IpcError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Serialization(e) => Some(e),
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for IpcError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<serde_json::Error> for IpcError {
    fn from(err: serde_json::Error) -> Self {
        Self::Serialization(err)
    }
}

pub type IpcResult<T> = Result<T, IpcError>;

/// IPC server handler trait
#[async_trait]
pub trait IpcRequestHandler: Send + Sync {
    async fn handle_authenticate(&self, password: String) -> IpcResult<IpcResponse>;
    async fn handle_get_processes(&self) -> IpcResult<IpcResponse>;
    async fn handle_get_categorized_processes(&self) -> IpcResult<IpcResponse>;
    async fn handle_get_applications(&self) -> IpcResult<IpcResponse>;
    async fn handle_get_rules(&self) -> IpcResult<IpcResponse>;
    async fn handle_add_rule(&self, rule: Rule) -> IpcResult<IpcResponse>;
    async fn handle_update_rule(&self, rule: Rule) -> IpcResult<IpcResponse>;
    async fn handle_delete_rule(&self, rule_id: String) -> IpcResult<IpcResponse>;
    async fn handle_get_access_logs(&self, limit: Option<usize>, offset: Option<usize>) -> IpcResult<IpcResponse>;
    async fn handle_get_system_events(&self, limit: Option<usize>) -> IpcResult<IpcResponse>;
    async fn handle_get_config(&self) -> IpcResult<IpcResponse>;
    async fn handle_update_config(&self, config: String) -> IpcResult<IpcResponse>;
    async fn handle_terminate_process(&self, pid: u32) -> IpcResult<IpcResponse>;
    async fn handle_heartbeat(&self) -> IpcResult<IpcResponse>;
    async fn handle_refresh_session(&self, token: String) -> IpcResult<IpcResponse>;
    async fn handle_logout(&self, token: String) -> IpcResult<IpcResponse>;
    async fn handle_check_first_run(&self) -> IpcResult<IpcResponse>;
    async fn handle_complete_first_run(&self) -> IpcResult<IpcResponse>;

    /// Send a notification to connected clients
    async fn send_notification(&self, notification: Notification);
}

/// IPC server
pub struct IpcServer {
    pipe_name: String,
    handler: Arc<dyn IpcRequestHandler>,
    running: Arc<RwLock<bool>>,
    client_tasks: Arc<RwLock<Vec<tokio::task::JoinHandle<()>>>>,
}

impl IpcServer {
    /// Create a new IPC server
    pub fn new(pipe_name: String, handler: Arc<dyn IpcRequestHandler>) -> Self {
        Self {
            pipe_name,
            handler,
            running: Arc::new(RwLock::new(false)),
            client_tasks: Arc::new(RwLock::new(Vec::new())),
        }
    }

    /// Start the IPC server
    pub async fn start(&self) -> IpcResult<()> {
        {
            let mut running = self.running.write().await;
            if *running {
                return Err(IpcError::Connection("Server already running".to_string()));
            }
            *running = true;
        }

        info!("[IPC] Server starting on pipe: {}", self.pipe_name);
        info!("[IPC] Waiting for client connections...");

        #[cfg(windows)]
        {
            self.run_windows().await?;
        }

        #[cfg(not(windows))]
        {
            return Err(IpcError::Connection("IPC not supported on this platform".to_string()));
        }

        Ok(())
    }

    /// Stop the IPC server
    pub async fn stop(&self) {
        let mut running = self.running.write().await;
        *running = false;

        // Abort all client tasks
        let mut tasks = self.client_tasks.write().await;
        let task_count = tasks.len();
        for task in tasks.drain(..) {
            task.abort();
        }

        info!("[IPC] Server stopping (terminated {} client connections)", task_count);
    }

    /// Check if server is running
    pub async fn is_running(&self) -> bool {
        *self.running.read().await
    }

    #[cfg(windows)]
    async fn run_windows(&self) -> IpcResult<()> {
        let mut client_counter = 0u64;
        let mut first_print = true;

        while *self.running.read().await {
            // Try to create the pipe server
            match tokio::net::windows::named_pipe::ServerOptions::new()
                .create(&self.pipe_name)
            {
                Ok(server) => {
                    client_counter += 1;
                    if first_print {
                        println!("[IPC] 等待客户端连接...");
                        first_print = false;
                    }

                    let handler = self.handler.clone();
                    let running = self.running.clone();
                    let client_id = client_counter;
                    let handle = tokio::spawn(async move {
                        let mut server_mut = server;
                        let mut request_count = 0u64;

                        // Wait for client connection
                        match server_mut.connect().await {
                            Ok(_) => {
                                println!("[IPC] 客户端 #{} 已连接", client_id);
                            }
                            Err(e) => {
                                eprintln!("[IPC] 连接失败: {}", e);
                                return;
                            }
                        }

                        // Handle client with proper error handling
                        while *running.read().await {
                            match Self::handle_client_once(&mut server_mut, &handler).await {
                                Ok(should_continue) => {
                                    if !should_continue {
                                        if request_count > 0 {
                                            println!("[IPC] 客户端 #{} 断开连接 ({} 个请求)", client_id, request_count);
                                        }
                                        break;
                                    }
                                    request_count += 1;
                                }
                                Err(e) => {
                                    eprintln!("[IPC] 处理客户端 #{} 时出错: {}", client_id, e);
                                    break;
                                }
                            }
                        }
                    });

                    // Track the task for cleanup
                    let mut tasks = self.client_tasks.write().await;
                    tasks.push(handle);
                    // Clean up finished tasks
                    tasks.retain(|t| !t.is_finished());
                }
                Err(_e) => {
                    // Pipe already exists or other error - wait and retry
                    tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
                    continue;
                }
            }
        }

        Ok(())
    }

    #[cfg(windows)]
    async fn handle_client_once(
        client: &mut tokio::net::windows::named_pipe::NamedPipeServer,
        handler: &Arc<dyn IpcRequestHandler>,
    ) -> IpcResult<bool> {
        use tokio::io::AsyncWriteExt;

        // Use longer timeout for read (30 seconds)
        let read_result = tokio::time::timeout(
            tokio::time::Duration::from_secs(30),
            Self::read_message(client)
        ).await;

        let message = match read_result {
            Ok(Ok(msg)) => msg,
            Ok(Err(IpcError::Io(e))) if e.kind() == std::io::ErrorKind::BrokenPipe => {
                return Ok(false);
            }
            Ok(Err(IpcError::Io(e))) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Ok(false);
            }
            Ok(Err(e)) => {
                return Err(e);
            }
            Err(_) => {
                // Timeout - client idle
                return Ok(false);
            }
        };

        // Handle request
        let response = match message.payload {
            IpcPayload::Request(request) => {
                Self::handle_request(&**handler, request).await
            }
            IpcPayload::Response(_) => {
                Err(IpcError::InvalidMessage("Unexpected response".to_string()))
            }
            IpcPayload::Notification(_) => {
                Err(IpcError::InvalidMessage("Unexpected notification".to_string()))
            }
        };

        // Send response
        let response_msg = match response {
            Ok(r) => IpcMessage::response(r),
            Err(e) => IpcMessage::response(IpcResponse::Error { error: e.to_string() }),
        };

        let response_bytes = serde_json::to_vec(&response_msg)?;
        let response_len = (response_bytes.len() as u32).to_be_bytes();

        // Use longer timeout for write (60 seconds) - process lists can be large
        let write_result = tokio::time::timeout(
            tokio::time::Duration::from_secs(60),
            async {
                client.write_all(&response_len).await?;
                client.write_all(&response_bytes).await?;
                client.flush().await?;
                Ok::<(), IpcError>(())
            }
        ).await;

        match write_result {
            Ok(Ok(_)) => Ok(true),
            Ok(Err(e)) => Err(e),
            Err(_) => Ok(false)
        }
    }

    #[cfg(windows)]
    async fn read_message(
        client: &mut tokio::net::windows::named_pipe::NamedPipeServer,
    ) -> IpcResult<IpcMessage> {
        use tokio::io::AsyncReadExt;

        // Read message length (4 bytes)
        let mut len_bytes = [0u8; 4];
        client.read_exact(&mut len_bytes).await?;

        let msg_len = u32::from_be_bytes(len_bytes) as usize;

        // Validate message size (prevent excessive memory allocation)
        if msg_len > 10 * 1024 * 1024 { // 10MB max message size
            return Err(IpcError::InvalidMessage("Message too large".to_string()));
        }

        // Read message content
        let mut buffer = vec![0u8; msg_len];
        client.read_exact(&mut buffer).await?;

        // Parse message
        let message: IpcMessage = serde_json::from_slice(&buffer)?;
        Ok(message)
    }

    #[cfg(windows)]
    async fn handle_client(
        mut client: tokio::net::windows::named_pipe::NamedPipeServer,
        handler: Arc<dyn IpcRequestHandler>,
    ) -> IpcResult<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut buffer = vec![0u8; 65536];

        loop {
            // Read message length (4 bytes)
            let mut len_bytes = [0u8; 4];
            match client.read_exact(&mut len_bytes).await {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {
                    debug!("Client disconnected");
                    return Ok(());
                }
                Err(e) => {
                    return Err(IpcError::Connection(e.to_string()));
                }
            }

            let msg_len = u32::from_be_bytes(len_bytes) as usize;

            // Read message content
            if msg_len > buffer.len() {
                buffer.resize(msg_len, 0);
            }

            client.read_exact(&mut buffer[..msg_len]).await?;

            // Parse message
            let message: IpcMessage = serde_json::from_slice(&buffer[..msg_len])?;

            // Handle request
            let response = match message.payload {
                IpcPayload::Request(request) => {
                    Self::handle_request(&*handler, request).await
                }
                IpcPayload::Response(_) => {
                    Err(IpcError::InvalidMessage("Unexpected response".to_string()))
                }
                IpcPayload::Notification(_) => {
                    Err(IpcError::InvalidMessage("Unexpected notification".to_string()))
                }
            };

            // Send response
            let response_msg = match response {
                Ok(r) => IpcMessage::response(r),
                Err(e) => IpcMessage::response(IpcResponse::Error { error: e.to_string() }),
            };

            let response_bytes = serde_json::to_vec(&response_msg)?;
            let response_len = (response_bytes.len() as u32).to_be_bytes();

            client.write_all(&response_len).await?;
            client.write_all(&response_bytes).await?;
            client.flush().await?;
        }
    }

    async fn handle_request(
        handler: &dyn IpcRequestHandler,
        request: IpcRequest,
    ) -> IpcResult<IpcResponse> {
        match request {
            IpcRequest::Authenticate { password } => {
                handler.handle_authenticate(password).await
            }
            IpcRequest::GetProcesses => {
                handler.handle_get_processes().await
            }
            IpcRequest::GetCategorizedProcesses => {
                handler.handle_get_categorized_processes().await
            }
            IpcRequest::GetApplications => {
                handler.handle_get_applications().await
            }
            IpcRequest::GetRules => {
                handler.handle_get_rules().await
            }
            IpcRequest::AddRule { rule } => {
                handler.handle_add_rule(rule).await
            }
            IpcRequest::UpdateRule { rule } => {
                handler.handle_update_rule(rule).await
            }
            IpcRequest::DeleteRule { rule_id } => {
                handler.handle_delete_rule(rule_id).await
            }
            IpcRequest::GetAccessLogs { limit, offset } => {
                handler.handle_get_access_logs(limit, offset).await
            }
            IpcRequest::GetSystemEvents { limit } => {
                handler.handle_get_system_events(limit).await
            }
            IpcRequest::GetConfig => {
                handler.handle_get_config().await
            }
            IpcRequest::UpdateConfig { config } => {
                handler.handle_update_config(config).await
            }
            IpcRequest::TerminateProcess { pid } => {
                handler.handle_terminate_process(pid).await
            }
            IpcRequest::Heartbeat => {
                handler.handle_heartbeat().await
            }
            IpcRequest::RefreshSession { token } => {
                handler.handle_refresh_session(token).await
            }
            IpcRequest::Logout { token } => {
                handler.handle_logout(token).await
            }
            IpcRequest::CheckFirstRun => {
                handler.handle_check_first_run().await
            }
            IpcRequest::CompleteFirstRun => {
                handler.handle_complete_first_run().await
            }
        }
    }
}
