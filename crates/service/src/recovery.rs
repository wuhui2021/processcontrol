//! Watchdog and recovery mechanisms.

use shared::constants::*;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tracing::{debug, error, info, warn};

/// Watchdog for monitoring and restarting the service
pub struct Watchdog {
    service_name: String,
    check_interval: Duration,
    max_restarts: u32,
    restart_count: Arc<AtomicU32>,
    running: Arc<AtomicBool>,
}

impl Watchdog {
    /// Create a new watchdog
    pub fn new(service_name: String) -> Self {
        Self {
            service_name,
            check_interval: Duration::from_secs(WATCHDOG_CHECK_INTERVAL_SECS),
            max_restarts: MAX_RESTART_ATTEMPTS,
            restart_count: Arc::new(AtomicU32::new(0)),
            running: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Set the check interval
    pub fn with_check_interval(mut self, interval: Duration) -> Self {
        self.check_interval = interval;
        self
    }

    /// Set the maximum restart attempts
    pub fn with_max_restarts(mut self, max: u32) -> Self {
        self.max_restarts = max;
        self
    }

    /// Start the watchdog
    pub async fn start(&self) -> anyhow::Result<()> {
        if self.running.swap(true, Ordering::SeqCst) {
            warn!("Watchdog is already running");
            return Ok(());
        }

        info!("Starting watchdog for service: {}", self.service_name);

        let service_name = self.service_name.clone();
        let check_interval = self.check_interval;
        let restart_count = self.restart_count.clone();
        let max_restarts = self.max_restarts;
        let running = self.running.clone();

        tokio::spawn(async move {
            while running.load(Ordering::SeqCst) {
                tokio::time::sleep(check_interval).await;

                #[cfg(windows)]
                {
                    if let Err(e) = Self::check_and_restart_service(&service_name, restart_count.clone(), max_restarts).await {
                        error!("Watchdog error: {}", e);
                    }
                }

                #[cfg(not(windows))]
                {
                    debug!("Watchdog check skipped (not on Windows)");
                }
            }
        });

        Ok(())
    }

    /// Stop the watchdog
    pub fn stop(&self) {
        self.running.store(false, Ordering::SeqCst);
        info!("Watchdog stopped");
    }

    /// Get the current restart count
    pub fn restart_count(&self) -> u32 {
        self.restart_count.load(Ordering::SeqCst)
    }

    /// Reset the restart count
    pub fn reset_restart_count(&self) {
        self.restart_count.store(0, Ordering::SeqCst);
    }

    /// Check and restart service
    #[cfg(windows)]
    async fn check_and_restart_service(
        service_name: &str,
        restart_count: Arc<AtomicU32>,
        max_restarts: u32,
    ) -> anyhow::Result<()> {
        // Check if service is running
        if Self::is_service_running(service_name)? {
            debug!("Service {} is running", service_name);
            // Reset restart count if service is stable
            restart_count.store(0, Ordering::SeqCst);
            return Ok(());
        }

        // Service is not running
        warn!("Service {} is not running, attempting restart", service_name);

        let current_count = restart_count.load(Ordering::SeqCst);
        if current_count >= max_restarts {
            error!("Maximum restart attempts ({}) reached, giving up", max_restarts);
            return Err(anyhow::anyhow!("Maximum restart attempts reached"));
        }

        info!("Restarting service {} (attempt {}/{})", service_name, current_count + 1, max_restarts);
        restart_count.fetch_add(1, Ordering::SeqCst);

        // Restart service
        Self::restart_service(service_name)?;

        Ok(())
    }

    /// Check if a Windows service is running
    #[cfg(windows)]
    fn is_service_running(service_name: &str) -> anyhow::Result<bool> {
        use windows::Win32::System::Services::{
            CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus,
            SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
        };
        use windows::core::PCWSTR;
        use std::os::windows::ffi::OsStrExt;

        unsafe {
            let scm = OpenSCManagerW(None, None, SC_MANAGER_CONNECT)?;
            // SAFETY: Convert service name to UTF-16 null-terminated string
            // We store it in a variable to ensure it lives long enough
            let name_utf16: Vec<u16> = std::ffi::OsStr::new(service_name)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            let name_pcwstr = PCWSTR::from_raw(name_utf16.as_ptr());
            let service = OpenServiceW(scm, name_pcwstr, SERVICE_QUERY_STATUS)?;

            let mut status = Default::default();
            QueryServiceStatus(service, &mut status)?;

            CloseServiceHandle(service)?;
            CloseServiceHandle(scm)?;

            Ok(status.dwCurrentState == SERVICE_RUNNING)
        }
    }

    /// Restart a Windows service
    #[cfg(windows)]
    fn restart_service(service_name: &str) -> anyhow::Result<()> {
        use std::process::Command;

        info!("Starting service: {}", service_name);

        let output = Command::new("sc")
            .args(&["start", service_name])
            .output()?;

        if output.status.success() {
            info!("Service started successfully");
            Ok(())
        } else {
            let error = String::from_utf8_lossy(&output.stderr);
            Err(anyhow::anyhow!("Failed to start service: {}", error))
        }
    }
}

impl Default for Watchdog {
    fn default() -> Self {
        Self::new("ProcessControlService".to_string())
    }
}

/// Crash recovery state persistence
pub struct RecoveryState {
    state_path: std::path::PathBuf,
}

impl RecoveryState {
    /// Create a new recovery state manager
    pub fn new() -> anyhow::Result<Self> {
        let data_dir = directories::BaseDirs::new()
            .map(|bases| bases.data_local_dir().to_path_buf())
            .unwrap_or_else(|| std::path::PathBuf::from("."))
            .join("ProcessControl");

        std::fs::create_dir_all(&data_dir)?;

        Ok(Self {
            state_path: data_dir.join("recovery_state.json"),
        })
    }

    /// Save the current state
    pub fn save_state(&self, state: &serde_json::Value) -> anyhow::Result<()> {
        let json = serde_json::to_string_pretty(state)?;
        std::fs::write(&self.state_path, json)?;
        debug!("Recovery state saved to: {}", self.state_path.display());
        Ok(())
    }

    /// Load the saved state
    pub fn load_state(&self) -> anyhow::Result<Option<serde_json::Value>> {
        if !self.state_path.exists() {
            return Ok(None);
        }

        let json = std::fs::read_to_string(&self.state_path)?;
        let state = serde_json::from_str(&json)?;
        debug!("Recovery state loaded from: {}", self.state_path.display());
        Ok(Some(state))
    }

    /// Clear the saved state
    pub fn clear_state(&self) -> anyhow::Result<()> {
        if self.state_path.exists() {
            std::fs::remove_file(&self.state_path)?;
            debug!("Recovery state cleared");
        }
        Ok(())
    }
}

impl Default for RecoveryState {
    fn default() -> Self {
        Self::new().expect("Failed to create recovery state")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_watchdog_creation() {
        let watchdog = Watchdog::new("TestService".to_string());
        assert_eq!(watchdog.restart_count(), 0);
    }

    #[tokio::test]
    async fn test_recovery_state() {
        let state = RecoveryState::new().unwrap();

        let test_state = serde_json::json!({
            "last_run": "2024-01-01T00:00:00Z",
            "crash_count": 3
        });

        state.save_state(&test_state).unwrap();

        let loaded = state.load_state().unwrap();
        assert!(loaded.is_some());

        state.clear_state().unwrap();
        assert!(state.load_state().unwrap().is_none());
    }
}
