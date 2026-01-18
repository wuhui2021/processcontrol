//! Process Control Windows Service implementation.

use crate::ipc_handler::ServiceIpcHandler;
use pc_core::access::controller::AccessController;
use pc_core::auth::service::AuthService;
use pc_core::process::monitor::ProcessMonitor;
use pc_core::rule::engine::RuleEngine;
use database::Database;
use ipc::IpcServer;
use shared::config::AppConfig;
use shared::constants::*;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::RwLock;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

/// Process Control Windows Service
pub struct ProcessControlService {
    config: AppConfig,
    db: Arc<RwLock<database::DbConnection>>,
    process_monitor: Arc<RwLock<ProcessMonitor>>,
    rule_engine: Arc<RwLock<RuleEngine>>,
    access_controller: Arc<RwLock<AccessController>>,
    auth_service: Arc<RwLock<AuthService>>,
    ipc_server: Arc<IpcServer>,
    running: Arc<AtomicBool>,
    monitoring_task: Arc<RwLock<Option<JoinHandle<()>>>>,
    cleanup_task: Arc<RwLock<Option<JoinHandle<()>>>>,
}

impl ProcessControlService {
    /// Create a new service instance
    pub fn new(config: AppConfig) -> anyhow::Result<Self> {
        info!("Initializing Process Control Service");

        // Initialize database
        let db_path = &config.database.path;
        let db_manager = Database::new(db_path);
        db_manager.initialize()?;

        let db = Arc::new(RwLock::new(db_manager.connect()?));
        info!("Database initialized at: {}", db_path.display());

        // Initialize process monitor
        let process_monitor = Arc::new(RwLock::new(ProcessMonitor::new()));

        // Initialize rule engine
        let rule_engine = Arc::new(RwLock::new(RuleEngine::new()));

        // Initialize access controller
        let access_controller = Arc::new(RwLock::new(
            AccessController::new(
                RuleEngine::new(),
                ProcessMonitor::new()
            )
        ));

        // Initialize auth service
        let auth_service = Arc::new(RwLock::new(AuthService::new(db.clone())));

        // Initialize IPC server
        let ipc_handler = Arc::new(ServiceIpcHandler::new(
            db.clone(),
            process_monitor.clone(),
            rule_engine.clone(),
            access_controller.clone(),
            auth_service.clone(),
        ));

        let ipc_server = Arc::new(IpcServer::new(
            config.service.ipc_pipe_name.clone(),
            ipc_handler,
        ));

        // Initialize default admin user if not exists
        // Note: We'll create the default user during service start instead of during construction
        // This avoids blocking the constructor or creating multiple runtimes

        Ok(Self {
            config,
            db,
            process_monitor,
            rule_engine,
            access_controller,
            auth_service,
            ipc_server,
            running: Arc::new(AtomicBool::new(false)),
            monitoring_task: Arc::new(RwLock::new(None)),
            cleanup_task: Arc::new(RwLock::new(None)),
        })
    }

    /// Start the service
    pub async fn start(&self) -> anyhow::Result<()> {
        println!("========================================");
        println!("  进程控制服务正在启动...");
        println!("========================================");

        if self.running.swap(true, Ordering::SeqCst) {
            println!("! 服务已在运行中");
            return Ok(());
        }

        // Ensure default admin user exists (async, non-blocking)
        if let Err(e) = Self::ensure_default_user(&self.auth_service).await {
            eprintln!("! 创建默认用户失败: {}", e);
        }

        // Load initial rules from database
        self.load_rules().await?;

        // Start IPC server
        self.ipc_server.start().await?;

        // Start process monitoring
        self.start_process_monitoring().await?;

        // Start periodic tasks
        self.start_periodic_tasks().await?;

        println!("========================================");
        println!("  服务已启动 - 等待客户端连接");
        println!("  管道: {}", self.config.service.ipc_pipe_name);
        println!("========================================");
        Ok(())
    }

    /// Stop the service
    pub async fn stop(&self) -> anyhow::Result<()> {
        println!("========================================");
        println!("  正在停止进程控制服务...");
        println!("========================================");

        // Signal all tasks to stop
        self.running.store(false, Ordering::SeqCst);

        // Abort monitoring task
        let mut task = self.monitoring_task.write().await;
        if let Some(handle) = task.take() {
            handle.abort();
        }

        // Abort cleanup task
        let mut task = self.cleanup_task.write().await;
        if let Some(handle) = task.take() {
            handle.abort();
        }

        // Stop IPC server
        self.ipc_server.stop().await;

        println!("========================================");
        println!("  服务已停止");
        println!("========================================");
        Ok(())
    }

    /// Check if service is running
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    /// Load rules from database
    async fn load_rules(&self) -> anyhow::Result<()> {
        use database::repositories::rule_repository::RuleRepository;
        use shared::config::{ProcessMatcherType, RuleAction};

        let db = self.db.read().await;
        let conn = db.inner();

        let rule_models = RuleRepository::list_all(conn)?;

        let mut engine = self.rule_engine.write().await;

        for model in rule_models {
            let rule_name = model.name.clone();
            let rule = shared::types::Rule {
                id: model.id,
                name: model.name,
                description: model.description,
                enabled: model.enabled,
                match_type: match model.match_type.as_str() {
                    "exact" => ProcessMatcherType::Exact,
                    "wildcard" => ProcessMatcherType::Wildcard,
                    "regex" => ProcessMatcherType::Regex,
                    _ => ProcessMatcherType::Exact,
                },
                process_name: model.process_name,
                executable_path: model.executable_path,
                action: match model.action.as_str() {
                    "block" => RuleAction::Block,
                    "allow" => RuleAction::Allow,
                    "time_limit" => RuleAction::TimeLimit,
                    _ => RuleAction::Allow,
                },
                time_limit_seconds: model.time_limit_seconds.map(|v| v as u64),
                time_windows: model.time_windows
                    .and_then(|s| serde_json::from_str(&s).ok())
                    .unwrap_or_default(),
                created_at: model.created_at,
                updated_at: model.updated_at,
                created_by: model.created_by,
            };

            if let Err(e) = engine.add_rule(rule) {
                warn!("Failed to load rule {}: {}", rule_name, e);
            }
        }

        info!("Loaded {} rules from database", engine.get_all_rules().len());
        Ok(())
    }

    /// Start process monitoring
    async fn start_process_monitoring(&self) -> anyhow::Result<()> {
        let monitor = self.process_monitor.clone();
        let controller = self.access_controller.clone();
        let running = self.running.clone();
        let check_interval = std::time::Duration::from_millis(self.config.service.check_interval_ms);

        let handle = tokio::spawn(async move {
            let mut iteration = 0u64;

            while running.load(Ordering::SeqCst) {
                iteration += 1;

                // Enumerate processes
                match monitor.write().await.enumerate_processes() {
                    Ok(processes) => {
                        let mut blocked_count = 0;

                        for process in &processes {
                            // Check access control
                            match controller.read().await.check_access(process.pid).await {
                                Ok(decision) => {
                                    match &decision {
                                        pc_core::rule::AccessDecision::Block { reason } => {
                                            println!("[监控] 阻止进程: {} (PID: {}) - {}", process.name, process.pid, reason);
                                            blocked_count += 1;
                                        }
                                        _ => {}
                                    }

                                    let _ = controller.read().await.enforce_decision(process.pid, &decision).await;
                                }
                                _ => {}
                            }
                        }
                    }
                    Err(_) => {}
                }

                tokio::time::sleep(check_interval).await;
            }
        });

        // Store the join handle for later cancellation
        let mut task = self.monitoring_task.write().await;
        *task = Some(handle);

        Ok(())
    }

    /// Start periodic maintenance tasks
    async fn start_periodic_tasks(&self) -> anyhow::Result<()> {
        let db = self.db.clone();
        let auth = self.auth_service.clone();
        let controller = self.access_controller.clone();
        let running = self.running.clone();

        // Cleanup task (runs every hour)
        let handle = tokio::spawn(async move {
            let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(3600));

            while running.load(Ordering::SeqCst) {
                interval.tick().await;

                // Cleanup old logs
                let d = db.read().await;
                let _ = d.cleanup(DEFAULT_LOG_RETENTION_DAYS);

                // Cleanup expired sessions
                let _ = auth.write().await.cleanup_expired_sessions().await;

                // Cleanup stale time tracking sessions
                let _ = controller.write().await.cleanup_stale_sessions().await;
            }
        });

        // Store the join handle for later cancellation
        let mut task = self.cleanup_task.write().await;
        *task = Some(handle);

        Ok(())
    }

    /// Ensure default admin user exists
    async fn ensure_default_user(auth: &Arc<RwLock<AuthService>>) -> anyhow::Result<()> {
        // Try to create default user (will fail if already exists)
        match auth.write().await.create_user("admin", "admin123").await {
            Ok(_) => {
                info!("Created default admin user (username: admin, password: admin123)");
                warn!("Please change the default password after first login!");
            }
            Err(e) => {
                debug!("Default admin user check: {}", e);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_service_creation() {
        let config = AppConfig::default();
        let service = ProcessControlService::new(config);
        assert!(service.is_ok());
    }
}
