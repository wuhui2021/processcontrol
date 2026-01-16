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
use tracing::{debug, error, info, warn};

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
        info!("========================================");
        info!("Starting Process Control Service");
        info!("========================================");

        if self.running.swap(true, Ordering::SeqCst) {
            warn!("Service is already running");
            return Ok(());
        }

        // Ensure default admin user exists (async, non-blocking)
        info!("[INIT] Checking default admin user...");
        if let Err(e) = Self::ensure_default_user(&self.auth_service).await {
            warn!("Failed to create default user: {}", e);
        } else {
            info!("[INIT] Default admin user check completed");
        }

        // Load initial rules from database
        info!("[INIT] Loading rules from database...");
        self.load_rules().await?;
        info!("[INIT] Rules loaded successfully");

        // Start IPC server
        info!("[INIT] Starting IPC server on pipe: {}", self.config.service.ipc_pipe_name);
        self.ipc_server.start().await?;
        info!("[INIT] IPC server started - waiting for client connections");

        // Start process monitoring
        info!("[INIT] Starting process monitoring (interval: {}ms)", self.config.service.check_interval_ms);
        self.start_process_monitoring().await?;
        info!("[INIT] Process monitoring started");

        // Start periodic tasks
        info!("[INIT] Starting periodic maintenance tasks...");
        self.start_periodic_tasks().await?;
        info!("[INIT] Periodic tasks started");

        info!("========================================");
        info!("Process Control Service is RUNNING");
        info!("========================================");
        Ok(())
    }

    /// Stop the service
    pub async fn stop(&self) -> anyhow::Result<()> {
        info!("========================================");
        info!("Stopping Process Control Service");
        info!("========================================");

        // Signal all tasks to stop
        self.running.store(false, Ordering::SeqCst);

        // Abort monitoring task
        let mut task = self.monitoring_task.write().await;
        if let Some(handle) = task.take() {
            handle.abort();
            info!("[STOP] Process monitoring task aborted");
        }

        // Abort cleanup task
        let mut task = self.cleanup_task.write().await;
        if let Some(handle) = task.take() {
            handle.abort();
            info!("[STOP] Cleanup task aborted");
        }

        // Stop IPC server
        self.ipc_server.stop().await;
        info!("[STOP] IPC server stopped");

        info!("========================================");
        info!("Process Control Service STOPPED");
        info!("========================================");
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
            info!("[MONITOR] Process monitoring loop started");
            let mut iteration = 0u64;

            while running.load(Ordering::SeqCst) {
                iteration += 1;

                // Enumerate processes
                match monitor.write().await.enumerate_processes() {
                    Ok(processes) => {
                        info!("[MONITOR] Iteration #{}: Found {} active processes (filtered)", iteration, processes.len());

                        let mut blocked_count = 0;
                        let mut allowed_count = 0;
                        let mut limited_count = 0;

                        for process in &processes {
                            // Check access control
                            match controller.read().await.check_access(process.pid).await {
                                Ok(decision) => {
                                    match &decision {
                                        pc_core::rule::AccessDecision::Allow => {
                                            allowed_count += 1;
                                        }
                                        pc_core::rule::AccessDecision::Block { reason } => {
                                            info!("[MONITOR] Blocking PID {} ({}): {}", process.pid, process.name, reason);
                                            blocked_count += 1;
                                        }
                                        pc_core::rule::AccessDecision::Limit { .. } => {
                                            limited_count += 1;
                                        }
                                    }

                                    if let Err(e) = controller.read().await.enforce_decision(process.pid, &decision).await {
                                        error!("[MONITOR] Failed to enforce decision for PID {}: {}", process.pid, e);
                                    }
                                }
                                Err(e) => {
                                    debug!("[MONITOR] Skip PID {} ({}): {}", process.pid, process.name, e);
                                }
                            }
                        }

                        if blocked_count > 0 || limited_count > 0 {
                            info!("[MONITOR] Summary: {} allowed, {} blocked, {} limited",
                                allowed_count, blocked_count, limited_count);
                        }
                    }
                    Err(e) => {
                        error!("[MONITOR] Failed to enumerate processes: {}", e);
                    }
                }

                tokio::time::sleep(check_interval).await;
            }

            info!("[MONITOR] Process monitoring loop stopped after {} iterations", iteration);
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
