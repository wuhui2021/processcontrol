//! Tauri commands for the GUI.

use crate::state::AppState;
use ipc::{IpcRequest, IpcResponse};
use shared::types::*;
use tauri::State;

/// Authenticate with the service
#[tauri::command]
pub async fn authenticate(
    password: String,
    state: State<'_, AppState>,
) -> Result<AuthResponse, String> {
    let client = state.ipc_client.read().await;
    let response = client.send_request(IpcRequest::Authenticate { password })
        .await
        .map_err(|e| {
            format!("无法连接到服务。请确保 ProcessControlService 正在运行。\n错误详情: {}", e)
        })?;

    match response {
        IpcResponse::AuthResult { success, token, error } => {
            if success {
                if let Some(ref token) = token {
                    state.set_token(token.clone()).await;
                }
                Ok(AuthResponse {
                    success: true,
                    token,
                    error: None,
                })
            } else {
                Ok(AuthResponse {
                    success: false,
                    token: None,
                    error,
                })
            }
        }
        IpcResponse::Error { error } => Err(format!("认证失败: {}", error)),
        _ => Err("意外的响应类型".to_string()),
    }
}

/// Get all processes
#[tauri::command]
pub async fn get_processes(
    state: State<'_, AppState>,
) -> Result<Vec<ProcessInfo>, String> {
    if !state.is_authenticated().await {
        return Err("未登录，请先登录".to_string());
    }

    let client = state.ipc_client.read().await;
    let response = client.send_request(IpcRequest::GetProcesses)
        .await
        .map_err(|e| {
            format!("无法连接到服务。请确保 ProcessControlService 正在运行。\n错误详情: {}", e)
        })?;

    match response {
        IpcResponse::ProcessList { processes } => Ok(processes),
        IpcResponse::Error { error } => Err(format!("获取进程列表失败: {}", error)),
        _ => Err("意外的响应类型".to_string()),
    }
}

/// Get categorized processes (for setup wizard)
#[tauri::command]
pub async fn get_categorized_processes(
    state: State<'_, AppState>,
) -> Result<Vec<shared::types::CategorizedProcess>, String> {
    println!("[GUI] Getting categorized processes...");
    let client = state.ipc_client.read().await;
    let response = client.send_request(IpcRequest::GetCategorizedProcesses)
        .await
        .map_err(|e| {
            eprintln!("[GUI] Failed to get processes: {}", e);
            format!("无法连接到服务。请确保 ProcessControlService 正在运行。\n错误详情: {}", e)
        })?;

    match response {
        IpcResponse::CategorizedProcessList { processes } => {
            println!("[GUI] Got {} processes", processes.len());
            Ok(processes)
        }
        IpcResponse::Error { error } => Err(format!("获取进程列表失败: {}", error)),
        _ => Err("意外的响应类型".to_string()),
    }
}

/// Check if first run setup is needed
#[tauri::command]
pub async fn check_first_run(
    state: State<'_, AppState>,
) -> Result<bool, String> {
    let client = state.ipc_client.read().await;
    let response = client.send_request(IpcRequest::CheckFirstRun)
        .await
        .map_err(|e| {
            format!("无法连接到服务。请确保 ProcessControlService 正在运行。\n错误详情: {}", e)
        })?;

    match response {
        IpcResponse::FirstRunCheck { needs_setup } => Ok(needs_setup),
        IpcResponse::Error { error } => Err(format!("检查失败: {}", error)),
        _ => Err("意外的响应类型".to_string()),
    }
}

/// Complete first run setup
#[tauri::command]
pub async fn complete_first_run(
    state: State<'_, AppState>,
) -> Result<String, String> {
    let client = state.ipc_client.read().await;
    let response = client.send_request(IpcRequest::CompleteFirstRun)
        .await
        .map_err(|e| e.to_string())?;

    match response {
        IpcResponse::Success { message } => Ok(message),
        IpcResponse::Error { error } => Err(error),
        _ => Err("Unexpected response".to_string()),
    }
}

/// Get installed applications
#[tauri::command]
pub async fn get_applications(
    state: State<'_, AppState>,
) -> Result<Vec<shared::types::ApplicationInfo>, String> {
    println!("[GUI] Getting applications...");
    let client = state.ipc_client.read().await;
    let response = client.send_request(IpcRequest::GetApplications)
        .await
        .map_err(|e| {
            eprintln!("[GUI] Failed to get applications: {}", e);
            format!("无法连接到服务。请确保 ProcessControlService 正在运行。\n错误详情: {}", e)
        })?;

    match response {
        IpcResponse::ApplicationList { applications } => {
            println!("[GUI] Got {} applications", applications.len());
            Ok(applications)
        }
        IpcResponse::Error { error } => Err(format!("获取应用列表失败: {}", error)),
        _ => Err("意外的响应类型".to_string()),
    }
}

/// Get all rules
#[tauri::command]
pub async fn get_rules(
    state: State<'_, AppState>,
) -> Result<Vec<Rule>, String> {
    if !state.is_authenticated().await {
        return Err("Not authenticated".to_string());
    }

    let client = state.ipc_client.read().await;
    let response = client.send_request(IpcRequest::GetRules)
        .await
        .map_err(|e| e.to_string())?;

    match response {
        IpcResponse::RuleList { rules } => Ok(rules),
        IpcResponse::Error { error } => Err(error),
        _ => Err("Unexpected response".to_string()),
    }
}

/// Add a rule
#[tauri::command]
pub async fn add_rule(
    rule: Rule,
    state: State<'_, AppState>,
) -> Result<String, String> {
    if !state.is_authenticated().await {
        return Err("Not authenticated".to_string());
    }

    let client = state.ipc_client.read().await;
    let response = client.send_request(IpcRequest::AddRule { rule })
        .await
        .map_err(|e| e.to_string())?;

    match response {
        IpcResponse::Success { message } => Ok(message),
        IpcResponse::Error { error } => Err(error),
        _ => Err("Unexpected response".to_string()),
    }
}

/// Update a rule
#[tauri::command]
pub async fn update_rule(
    rule: Rule,
    state: State<'_, AppState>,
) -> Result<String, String> {
    if !state.is_authenticated().await {
        return Err("Not authenticated".to_string());
    }

    let client = state.ipc_client.read().await;
    let response = client.send_request(IpcRequest::UpdateRule { rule })
        .await
        .map_err(|e| e.to_string())?;

    match response {
        IpcResponse::Success { message } => Ok(message),
        IpcResponse::Error { error } => Err(error),
        _ => Err("Unexpected response".to_string()),
    }
}

/// Delete a rule
#[tauri::command]
pub async fn delete_rule(
    rule_id: String,
    state: State<'_, AppState>,
) -> Result<String, String> {
    if !state.is_authenticated().await {
        return Err("Not authenticated".to_string());
    }

    let client = state.ipc_client.read().await;
    let response = client.send_request(IpcRequest::DeleteRule { rule_id })
        .await
        .map_err(|e| e.to_string())?;

    match response {
        IpcResponse::Success { message } => Ok(message),
        IpcResponse::Error { error } => Err(error),
        _ => Err("Unexpected response".to_string()),
    }
}

/// Get access logs
#[tauri::command]
pub async fn get_access_logs(
    limit: Option<usize>,
    offset: Option<usize>,
    state: State<'_, AppState>,
) -> Result<Vec<AccessLog>, String> {
    if !state.is_authenticated().await {
        return Err("Not authenticated".to_string());
    }

    let client = state.ipc_client.read().await;
    let response = client.send_request(IpcRequest::GetAccessLogs { limit, offset })
        .await
        .map_err(|e| e.to_string())?;

    match response {
        IpcResponse::AccessLogs { logs } => Ok(logs),
        IpcResponse::Error { error } => Err(error),
        _ => Err("Unexpected response".to_string()),
    }
}

/// Get system events
#[tauri::command]
pub async fn get_system_events(
    limit: Option<usize>,
    state: State<'_, AppState>,
) -> Result<Vec<SystemEvent>, String> {
    if !state.is_authenticated().await {
        return Err("Not authenticated".to_string());
    }

    let client = state.ipc_client.read().await;
    let response = client.send_request(IpcRequest::GetSystemEvents { limit })
        .await
        .map_err(|e| e.to_string())?;

    match response {
        IpcResponse::SystemEvents { events } => Ok(events),
        IpcResponse::Error { error } => Err(error),
        _ => Err("Unexpected response".to_string()),
    }
}

/// Get application config
#[tauri::command]
pub async fn get_config(
    state: State<'_, AppState>,
) -> Result<String, String> {
    if !state.is_authenticated().await {
        return Err("Not authenticated".to_string());
    }

    let client = state.ipc_client.read().await;
    let response = client.send_request(IpcRequest::GetConfig)
        .await
        .map_err(|e| e.to_string())?;

    match response {
        IpcResponse::Config { config } => Ok(config),
        IpcResponse::Error { error } => Err(error),
        _ => Err("Unexpected response".to_string()),
    }
}

/// Terminate a process
#[tauri::command]
pub async fn terminate_process(
    pid: u32,
    state: State<'_, AppState>,
) -> Result<String, String> {
    if !state.is_authenticated().await {
        return Err("Not authenticated".to_string());
    }

    let client = state.ipc_client.read().await;
    let response = client.send_request(IpcRequest::TerminateProcess { pid })
        .await
        .map_err(|e| e.to_string())?;

    match response {
        IpcResponse::Success { message } => Ok(message),
        IpcResponse::Error { error } => Err(error),
        _ => Err("Unexpected response".to_string()),
    }
}

/// Logout
#[tauri::command]
pub async fn logout(
    state: State<'_, AppState>,
) -> Result<String, String> {
    let token = state.get_token().await;

    if let Some(token) = token {
        let client = state.ipc_client.read().await;
        let _ = client.send_request(IpcRequest::Logout { token }).await;
    }

    state.clear_token().await;

    Ok("Logged out successfully".to_string())
}

/// Response type for authentication
#[derive(serde::Serialize)]
pub struct AuthResponse {
    pub success: bool,
    pub token: Option<String>,
    pub error: Option<String>,
}
