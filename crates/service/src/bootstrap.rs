//! Service bootstrap and Windows service integration.

use crate::ProcessControlService;
use shared::config::AppConfig;
use std::ffi::OsString;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;
use tracing::{error, info};

/// Service bootstrap for Windows
#[cfg(windows)]
pub struct ServiceBootstrap {
    service_name: String,
    #[allow(dead_code)]
    service: Arc<Mutex<Option<ProcessControlService>>>,
}

#[cfg(windows)]
impl ServiceBootstrap {
    /// Create a new service bootstrap
    pub fn new(service_name: String) -> Self {
        Self {
            service_name,
            service: Arc::new(Mutex::new(None)),
        }
    }

    /// Run as Windows service
    pub fn run_as_service(self) -> anyhow::Result<()> {
        use windows_service::{
            define_windows_service,
            service_dispatcher,
        };

        define_windows_service!(ffi_service_main, service_main);

        // Dispatch to service control manager
        service_dispatcher::start(&self.service_name, ffi_service_main)
            .map_err(|e| anyhow::anyhow!("Failed to dispatch service: {}", e))
    }

    /// Run as console application (for debugging)
    pub async fn run_as_console(&self) -> anyhow::Result<()> {
        info!("Running in console mode");

        let config = AppConfig::default();
        let service = ProcessControlService::new(config)?;

        service.start().await?;

        info!("Service started. Press Ctrl+C to stop.");

        // Wait for Ctrl+C
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("Received Ctrl+C, shutting down...");
            }
            _ = tokio::time::sleep(Duration::from_secs(u64::MAX)) => {
                unreachable!();
            }
        }

        service.stop().await?;
        info!("Service stopped");

        Ok(())
    }
}

#[cfg(windows)]
fn service_main(arguments: Vec<OsString>) {
    if let Err(e) = run_service_impl(arguments) {
        error!("Service main error: {}", e);
    }
}

#[cfg(windows)]
fn run_service_impl(_arguments: Vec<OsString>) -> anyhow::Result<()> {
    use windows_service::{
        service::{
            ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
            ServiceType,
        },
        service_control_handler::{self, ServiceControlHandlerResult},
    };

    let service_name = shared::constants::SERVICE_NAME;

    // Create event handler
    let event_handler = move |control_event| -> ServiceControlHandlerResult {
        match control_event {
            ServiceControl::Stop => {
                info!("Received stop command");
                // TODO: Stop service
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            ServiceControl::Shutdown => {
                info!("Received shutdown command");
                ServiceControlHandlerResult::NoError
            }
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };

    // Register service control handler
    let status_handle = service_control_handler::register(service_name, event_handler)
        .map_err(|e| anyhow::anyhow!("Failed to register service handler: {}", e))?;

    // Tell SCM service is starting
    status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::StartPending,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::from_secs(30),
        process_id: None,
    })?;

    // Initialize and start the actual service
    info!("Initializing Process Control Service...");
    let config = shared::config::AppConfig::default();
    let process_control_service = ProcessControlService::new(config)?;

    // Create a runtime for async service operations
    let rt = tokio::runtime::Runtime::new()?;
    let service_handle = rt.spawn(async move {
        if let Err(e) = process_control_service.start().await {
            error!("Service start failed: {}", e);
        }
        // Keep service running indefinitely
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });

    // Tell SCM service is running
    status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Running,
        controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    })?;

    info!("Service running");

    // Keep the service running until shutdown
    // In a real implementation, this would wait for a shutdown signal
    // For now, block on the service task
    rt.block_on(async move {
        let _ = service_handle.await;
    });

    info!("Service stopping...");

    // Tell SCM service is stopped
    let _ = status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    });

    Ok(())
}

#[cfg(not(windows))]
pub struct ServiceBootstrap;

#[cfg(not(windows))]
impl ServiceBootstrap {
    pub fn new(_service_name: String) -> Self {
        Self
    }

    pub fn run_as_service(self) -> anyhow::Result<()> {
        Err(anyhow::anyhow!("Windows services are not supported on this platform"))
    }

    pub async fn run_as_console(&self) -> anyhow::Result<()> {
        use crate::ProcessControlService;
        use shared::config::AppConfig;

        info!("Running in console mode");

        let config = AppConfig::default();
        let service = ProcessControlService::new(config)?;

        service.start().await?;

        info!("Service started. Press Ctrl+C to stop.");

        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("Received Ctrl+C, shutting down...");
            }
            _ = tokio::time::sleep(std::time::Duration::from_secs(u64::MAX)) => {
                unreachable!();
            }
        }

        service.stop().await?;
        info!("Service stopped");

        Ok(())
    }
}
