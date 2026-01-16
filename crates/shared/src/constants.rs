//! Application-wide constants.

/// Default service name for Windows Service
pub const SERVICE_NAME: &str = "ProcessControlService";

/// Default service display name
pub const SERVICE_DISPLAY_NAME: &str = "Process Control Service";

/// IPC pipe name prefix
pub const IPC_PIPE_PREFIX: &str = r"\\.\pipe\ProcessControl";

/// Default database directory
pub const DEFAULT_DATA_DIR: &str = "ProcessControl";

/// Default database filename
pub const DB_FILENAME: &str = "data.db";

/// Default log directory
pub const DEFAULT_LOG_DIR: &str = "ProcessControl\\logs";

/// Default log filename
pub const LOG_FILENAME: &str = "service.log";

/// Max session timeout in seconds
pub const MAX_SESSION_TIMEOUT_SECS: u64 = 86400; // 24 hours

/// Default session timeout in seconds
pub const DEFAULT_SESSION_TIMEOUT_SECS: u64 = 1800; // 30 minutes

/// Default log retention days
pub const DEFAULT_LOG_RETENTION_DAYS: i64 = 30;

/// Process check interval in milliseconds
pub const PROCESS_CHECK_INTERVAL_MS: u64 = 5000;

/// Time limit warning threshold (seconds)
pub const TIME_LIMIT_WARNING_THRESHOLD: u64 = 60; // 1 minute

/// Max restart attempts for watchdog
pub const MAX_RESTART_ATTEMPTS: u32 = 5;

/// Watchdog check interval in seconds
pub const WATCHDOG_CHECK_INTERVAL_SECS: u64 = 10;

/// Database connection pool size
pub const DB_POOL_SIZE: u32 = 5;

/// Default service IPC port (if using TCP)
pub const DEFAULT_SERVICE_PORT: u16 = 50051;

/// Password hashing parameters
pub const ARGON2_MEMORY_COST: u32 = 65536; // 64 MB
pub const ARGON2_TIME_COST: u32 = 3;
pub const ARGON2_PARALLELISM: u32 = 4;
pub const ARGON2_OUTPUT_LEN: usize = 32;
