//! Access controller implementation.

use super::limiter::TimeLimiter;
use crate::error::{CoreError, CoreResult};
use crate::process::monitor::ProcessMonitor;
use crate::rule::engine::{AccessDecision, RuleEngine};
use chrono::Utc;
use shared::types::{AccessLog, ActiveSession};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;
use tracing::{debug, info, warn};

/// Access controller
pub struct AccessController {
    rule_engine: Arc<RwLock<RuleEngine>>,
    process_monitor: Arc<RwLock<ProcessMonitor>>,
    time_limiters: Arc<RwLock<HashMap<u32, TimeLimiter>>>,
}

impl AccessController {
    /// Create a new access controller
    pub fn new(rule_engine: RuleEngine, process_monitor: ProcessMonitor) -> Self {
        Self {
            rule_engine: Arc::new(RwLock::new(rule_engine)),
            process_monitor: Arc::new(RwLock::new(process_monitor)),
            time_limiters: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Check access for a process
    pub async fn check_access(&self, pid: u32) -> CoreResult<AccessDecision> {
        // Get process info
        let process = {
            let monitor = self.process_monitor.read().await;
            monitor.get_process(pid)
                .ok_or_else(|| CoreError::ProcessNotFound(pid))?
        };

        // Make decision using rule engine
        let decision = {
            let engine = self.rule_engine.read().await;
            engine.make_decision(&process)
        };

        match &decision {
            AccessDecision::Block { reason } => {
                warn!("Access blocked for PID {}: {}", pid, reason);
            }
            AccessDecision::Allow => {
                debug!("Access allowed for PID {}", pid);
            }
            AccessDecision::Limit { remaining_seconds } => {
                debug!("Access limited for PID {}: {} seconds remaining", pid, remaining_seconds);
            }
        }

        Ok(decision)
    }

    /// Enforce an access decision
    pub async fn enforce_decision(&self, pid: u32, decision: &AccessDecision) -> CoreResult<()> {
        match decision {
            AccessDecision::Allow => {
                debug!("Process {} allowed to run", pid);
                Ok(())
            }
            AccessDecision::Block { reason } => {
                info!("Terminating process {}: {}", pid, reason);
                let monitor = self.process_monitor.read().await;
                // Safety: terminate_process has internal checks for critical processes
                match monitor.terminate_process(pid) {
                    Ok(_) => Ok(()),
                    Err(CoreError::TerminationFailed(e)) => {
                        // Log but don't crash if termination fails
                        warn!("Failed to terminate process {}: {}", pid, e);
                        Err(CoreError::TerminationFailed(e))
                    }
                    Err(e) => Err(e),
                }
            }
            AccessDecision::Limit { remaining_seconds } => {
                // Create or update time limiter
                let mut limiters = self.time_limiters.write().await;
                let limiter = TimeLimiter::new(*remaining_seconds);
                limiters.insert(pid, limiter);
                debug!("Time limit set for process {}: {} seconds", pid, remaining_seconds);
                Ok(())
            }
        }
    }

    /// Start time tracking for a process
    pub async fn start_time_tracking(&self, pid: u32, limit_seconds: u64) -> CoreResult<String> {
        let session_id = uuid::Uuid::new_v4().to_string();

        let mut limiters = self.time_limiters.write().await;
        let limiter = TimeLimiter::new(limit_seconds);
        limiters.insert(pid, limiter);

        info!("Started time tracking for process {}: {} seconds (session: {})",
              pid, limit_seconds, session_id);

        Ok(session_id)
    }

    /// Check if a process has exceeded its time limit
    pub async fn check_time_limit(&self, pid: u32) -> CoreResult<TimeLimitStatus> {
        let mut limiters = self.time_limiters.write().await;

        if let Some(limiter) = limiters.get_mut(&pid) {
            let elapsed = limiter.elapsed();
            let remaining = limiter.remaining();

            if elapsed >= limiter.limit() {
                // Time exceeded
                warn!("Process {} exceeded time limit", pid);
                drop(limiters);
                let monitor = self.process_monitor.read().await;
                monitor.terminate_process(pid)?;
                Ok(TimeLimitStatus::Exceeded)
            } else if remaining < 60 {
                // Less than 1 minute remaining
                Ok(TimeLimitStatus::Warning { remaining_seconds: remaining })
            } else {
                Ok(TimeLimitStatus::Ok { remaining_seconds: remaining })
            }
        } else {
            // No time limit set
            Ok(TimeLimitStatus::NoLimit)
        }
    }

    /// Stop time tracking for a process
    pub async fn stop_time_tracking(&self, pid: u32) -> CoreResult<()> {
        let mut limiters = self.time_limiters.write().await;
        limiters.remove(&pid);
        debug!("Stopped time tracking for process {}", pid);
        Ok(())
    }

    /// Get active session info for a process
    pub async fn get_session_info(&self, pid: u32) -> Option<ActiveSession> {
        let limiters = self.time_limiters.read().await;
        limiters.get(&pid).map(|limiter| {
            ActiveSession {
                id: uuid::Uuid::new_v4().to_string(),
                process_id: pid,
                rule_id: "time-limit".to_string(),
                started_at: limiter.started_at(),
                limit_seconds: limiter.limit(),
                notified: false,
            }
        })
    }

    /// Create an access log entry
    pub fn create_access_log(
        &self,
        pid: u32,
        process_name: &str,
        decision: &AccessDecision,
        matched_rule_id: Option<String>,
    ) -> AccessLog {
        let (action, reason) = match decision {
            AccessDecision::Allow => ("allow".to_string(), None),
            AccessDecision::Block { reason: r } => ("block".to_string(), Some(r.clone())),
            AccessDecision::Limit { .. } => ("limit".to_string(), None),
        };

        AccessLog {
            id: None,
            session_id: None,
            process_id: pid,
            process_name: process_name.to_string(),
            executable_path: None,
            matched_rule_id,
            action,
            started_at: Utc::now(),
            ended_at: None,
            duration_seconds: None,
            reason,
            user: None,
        }
    }

    /// Clean up stale time limiters
    pub async fn cleanup_stale_sessions(&self) -> CoreResult<Vec<u32>> {
        let mut limiters = self.time_limiters.write().await;
        let mut stale_pids = Vec::new();

        // Check if processes still exist
        let monitor = self.process_monitor.read().await;
        for (&pid, _) in limiters.iter() {
            if monitor.get_process(pid).is_none() {
                stale_pids.push(pid);
            }
        }
        drop(monitor);

        // Remove stale entries
        for pid in &stale_pids {
            limiters.remove(pid);
            debug!("Cleaned up stale session for process {}", pid);
        }

        Ok(stale_pids)
    }
}

/// Time limit status
#[derive(Debug, Clone)]
pub enum TimeLimitStatus {
    /// No time limit set
    NoLimit,
    /// Time limit OK
    Ok { remaining_seconds: u64 },
    /// Time limit warning (less than 1 minute)
    Warning { remaining_seconds: u64 },
    /// Time limit exceeded
    Exceeded,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_check_access() {
        let rule_engine = RuleEngine::new();
        let process_monitor = ProcessMonitor::new();
        let controller = AccessController::new(rule_engine, process_monitor);

        // Test with non-existent process
        let result = controller.check_access(99999).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_time_tracking() {
        let rule_engine = RuleEngine::new();
        let process_monitor = ProcessMonitor::new();
        let controller = AccessController::new(rule_engine, process_monitor);

        let session_id = controller.start_time_tracking(1234, 60).await.unwrap();
        assert!(!session_id.is_empty());

        let status = controller.check_time_limit(1234).await.unwrap();
        match status {
            TimeLimitStatus::Ok { .. } => {}
            _ => panic!("Expected Ok status"),
        }

        controller.stop_time_tracking(1234).await.unwrap();
    }
}
