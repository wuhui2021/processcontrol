//! Process monitor implementation.

use super::info::ProcessInfo;
use super::classifier::ProcessClassifier;
use crate::error::{CoreError, CoreResult};
use chrono::{TimeZone, Utc};
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;
use tokio::sync::mpsc;
use tracing::{debug, info};

/// Process event type
#[derive(Debug, Clone)]
pub enum ProcessEvent {
    /// Process started
    Started { pid: u32, name: String },
    /// Process ended
    Ended { pid: u32 },
}

/// Process monitor
pub struct ProcessMonitor {
    known_processes: HashMap<u32, ProcessInfo>,
    classifier: ProcessClassifier,
}

impl ProcessMonitor {
    /// Create a new process monitor
    pub fn new() -> Self {
        Self {
            known_processes: HashMap::new(),
            classifier: ProcessClassifier::new(),
        }
    }

    /// Enumerate all running processes
    pub fn enumerate_processes(&mut self) -> CoreResult<Vec<ProcessInfo>> {
        let mut processes = Vec::new();
        let mut filtered_count = 0;

        #[cfg(windows)]
        {
            use sysinfo::System;

            let mut sys = System::new_all();
            sys.refresh_all();

            info!("[MONITOR] Starting process enumeration...");

            for (pid, process) in sys.processes() {
                let name = process.name().to_string();
                let executable_path = process.exe().map(PathBuf::from);
                // Convert u64 timestamp to DateTime
                let start_time = Utc.timestamp_opt(process.start_time() as i64, 0)
                    .single()
                    .unwrap_or_else(|| Utc::now());
                let cmd = process.cmd().join(" ");

                // Check if this process should be filtered BEFORE creating ProcessInfo
                let should_filter = self.classifier.should_filter_process(&name, executable_path.as_ref());

                let info = ProcessInfo {
                    pid: pid.as_u32(),
                    parent_pid: process.parent().map(|p| p.as_u32()),
                    name: name.clone(),
                    executable_path,
                    start_time,
                    user: None,
                    command_line: Some(cmd),
                    working_directory: process.cwd().map(PathBuf::from),
                    is_system: Self::is_system_process(&name),
                };

                if should_filter {
                    filtered_count += 1;
                    debug!("[MONITOR] Filtered process: {} (PID: {})", name, pid);
                } else {
                    processes.push(info.clone());
                    debug!("[MONITOR] Added process: {} (PID: {})", name, pid);
                }

                self.known_processes.insert(pid.as_u32(), info);
            }

            info!("[MONITOR] Enumeration complete: {} processes added, {} filtered out",
                processes.len(), filtered_count);
        }

        #[cfg(not(windows))]
        {
            // For non-Windows platforms, use basic process enumeration
            use sysinfo::System;

            let mut sys = System::new_all();
            sys.refresh_all();

            info!("[MONITOR] Starting process enumeration...");

            for (pid, process) in sys.processes() {
                let name = process.name().to_string();
                let executable_path = process.exe().map(PathBuf::from);
                let start_time = Utc.timestamp_opt(process.start_time() as i64, 0)
                    .single()
                    .unwrap_or_else(|| Utc::now());

                // Check if this process should be filtered BEFORE creating ProcessInfo
                let should_filter = self.classifier.should_filter_process(&name, executable_path.as_ref());

                let info = ProcessInfo {
                    pid: pid.as_u32(),
                    parent_pid: process.parent().map(|p| p.as_u32()),
                    name: name.clone(),
                    executable_path,
                    start_time,
                    user: None,
                    command_line: Some(process.cmd().join(" ")),
                    working_directory: process.cwd().map(PathBuf::from),
                    is_system: Self::is_system_process(&name),
                };

                if should_filter {
                    filtered_count += 1;
                    debug!("[MONITOR] Filtered process: {} (PID: {})", name, pid);
                } else {
                    processes.push(info.clone());
                }

                self.known_processes.insert(pid.as_u32(), info);
            }

            info!("[MONITOR] Enumeration complete: {} processes added, {} filtered out",
                processes.len(), filtered_count);
        }

        Ok(processes)
    }

    /// Get process info by PID
    pub fn get_process(&self, pid: u32) -> Option<ProcessInfo> {
        self.known_processes.get(&pid).cloned()
    }

    /// Watch for process events (start/stop)
    pub async fn watch_events(&mut self, interval: Duration) -> mpsc::Receiver<ProcessEvent> {
        let (tx, rx) = mpsc::channel(100);

        let mut known_pids = self.known_processes.keys().copied().collect::<Vec<_>>();

        tokio::spawn(async move {
            let mut sys = sysinfo::System::new_all();

            loop {
                sys.refresh_all();

                let current_pids: Vec<u32> = sys.processes()
                    .keys()
                    .map(|p| p.as_u32())
                    .collect();

                // Detect new processes
                for &pid in &current_pids {
                    if !known_pids.contains(&pid) {
                        if let Some(process) = sys.process(sysinfo::Pid::from_u32(pid)) {
                            let name = process.name().to_string();
                            let name_clone = name.clone();
                            let _ = tx.send(ProcessEvent::Started { pid, name }).await;
                            debug!("Process started: PID={} Name={}", pid, name_clone);
                        }
                    }
                }

                // Detect ended processes
                for &pid in &known_pids {
                    if !current_pids.contains(&pid) {
                        let _ = tx.send(ProcessEvent::Ended { pid }).await;
                        debug!("Process ended: PID={}", pid);
                    }
                }

                known_pids = current_pids;
                tokio::time::sleep(interval).await;
            }
        });

        rx
    }

    /// Terminate a process with safety checks
    pub fn terminate_process(&self, pid: u32) -> CoreResult<()> {
        info!("Attempting to terminate process: PID={}", pid);

        // Safety check: never terminate critical system PIDs
        if pid <= 4 {
            // PID 0 = System Idle Process
            // PID 4 = System (Windows kernel)
            return Err(CoreError::TerminationFailed(
                format!("Cannot terminate critical system process PID={}", pid)
            ));
        }

        // Safety check: verify the process is not a critical system process
        if let Some(process) = self.get_process(pid) {
            if process.is_critical_system_process() {
                return Err(CoreError::TerminationFailed(
                    format!("Cannot terminate critical system process: {} (PID={})", process.name, pid)
                ));
            }
        }

        #[cfg(windows)]
        {
            use windows::Win32::Foundation::CloseHandle;
            use windows::Win32::System::Threading::{
                OpenProcess, TerminateProcess, PROCESS_QUERY_INFORMATION, PROCESS_TERMINATE,
            };

            unsafe {
                // Additional safety: open with QUERY_INFORMATION first to check if we can access
                let handle = OpenProcess(PROCESS_TERMINATE | PROCESS_QUERY_INFORMATION, false, pid)
                    .map_err(|e| CoreError::TerminationFailed(e.to_string()))?;

                let result = TerminateProcess(handle, 1);

                let _ = CloseHandle(handle);

                if result.is_err() {
                    return Err(CoreError::TerminationFailed("Failed to terminate process".to_string()));
                }
            }

            info!("Process terminated successfully: PID={}", pid);
            Ok(())
        }

        #[cfg(not(windows))]
        {
            // For non-Windows platforms
            Err(CoreError::TerminationFailed("Process termination not supported on this platform".to_string()))
        }
    }

    /// Check if a process is a system process
    fn is_system_process(name: &str) -> bool {
        let name_lower = name.to_lowercase();
        matches!(
            name_lower.as_str(),
            "system" | "smss.exe" | "csrss.exe" | "wininit.exe" |
            "services.exe" | "lsass.exe" | "svchost.exe" |
            "winlogon.exe" | "explorer.exe" | "dwm.exe"
        )
    }
}

impl Default for ProcessMonitor {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_enumerate_processes() {
        let mut monitor = ProcessMonitor::new();
        let processes = monitor.enumerate_processes();

        assert!(processes.is_ok());
        let procs = processes.unwrap();
        // Should have at least some processes
        assert!(!procs.is_empty());
    }

    #[test]
    fn test_is_critical_system_process() {
        let info = ProcessInfo {
            pid: 1,
            parent_pid: None,
            name: "System".to_string(),
            executable_path: None,
            start_time: Utc::now(),
            user: None,
            command_line: None,
            working_directory: None,
            is_system: true,
        };

        assert!(info.is_critical_system_process());
    }
}
