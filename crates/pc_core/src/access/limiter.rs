//! Time limiter implementation.

use chrono::{DateTime, Utc};
use std::time::Instant;

/// Time limiter for tracking process usage time
#[derive(Debug, Clone)]
pub struct TimeLimiter {
    limit: u64,
    started_at: DateTime<Utc>,
    start_instant: Instant,
}

impl TimeLimiter {
    /// Create a new time limiter
    pub fn new(limit_seconds: u64) -> Self {
        Self {
            limit: limit_seconds,
            started_at: Utc::now(),
            start_instant: Instant::now(),
        }
    }

    /// Get the time limit in seconds
    pub fn limit(&self) -> u64 {
        self.limit
    }

    /// Get elapsed time in seconds
    pub fn elapsed(&self) -> u64 {
        self.start_instant.elapsed().as_secs()
    }

    /// Get remaining time in seconds
    pub fn remaining(&self) -> u64 {
        if self.elapsed() >= self.limit {
            0
        } else {
            self.limit - self.elapsed()
        }
    }

    /// Check if time limit has been exceeded
    pub fn is_exceeded(&self) -> bool {
        self.elapsed() >= self.limit
    }

    /// Get the start time
    pub fn started_at(&self) -> DateTime<Utc> {
        self.started_at
    }

    /// Get the elapsed percentage (0-100)
    pub fn elapsed_percent(&self) -> u8 {
        if self.limit == 0 {
            return 100;
        }
        let percent = (self.elapsed() as f64 / self.limit as f64 * 100.0) as u8;
        percent.min(100)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn test_time_limiter() {
        let limiter = TimeLimiter::new(10); // 10 seconds

        assert_eq!(limiter.limit(), 10);
        assert!(!limiter.is_exceeded());

        let remaining = limiter.remaining();
        assert!(remaining <= 10);
    }

    #[test]
    fn test_elapsed_percent() {
        let limiter = TimeLimiter::new(100);
        let percent = limiter.elapsed_percent();
        assert!(percent < 10); // Should be close to 0
    }

    #[test]
    fn test_remaining_decreases() {
        let limiter = TimeLimiter::new(5);
        let remaining1 = limiter.remaining();
        thread::sleep(std::time::Duration::from_secs(1));
        let remaining2 = limiter.remaining();
        assert!(remaining2 < remaining1);
    }
}
