//! Database connection and initialization.

use super::error::{DbError, DbResult};
use rusqlite::{Connection, Result as SqliteResult, OpenFlags};
use std::path::Path;
use tracing::info;

/// Helper function to execute SQL and ignore ExecuteReturnedResults errors
fn execute_or_ignore(conn: &Connection, sql: &str, params: &[&dyn rusqlite::ToSql]) -> DbResult<()> {
    match conn.execute(sql, params) {
        Ok(_) => Ok(()),
        Err(rusqlite::Error::ExecuteReturnedResults) => {
            // This is expected for CREATE IF NOT EXISTS when object exists
            Ok(())
        },
        Err(e) => Err(e.into()),
    }
}

/// Database manager
pub struct Database {
    path: String,
}

impl Database {
    /// Create a new database manager
    pub fn new<P: AsRef<Path>>(path: P) -> Self {
        Self {
            path: path.as_ref().to_string_lossy().to_string(),
        }
    }

    /// Initialize the database with schema
    pub fn initialize(&self) -> DbResult<()> {
        // Create parent directories if they don't exist
        if let Some(parent) = std::path::Path::new(&self.path).parent() {
            std::fs::create_dir_all(parent)?;
        }

        // Use open_with_flags for URI support (e.g., file:memdb?mode=memory&cache=shared)
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE | OpenFlags::SQLITE_OPEN_URI;
        let conn = Connection::open_with_flags(&self.path, flags)?;

        // Enable WAL mode for better concurrency
        execute_or_ignore(&conn, "PRAGMA journal_mode=WAL", &[])?;
        execute_or_ignore(&conn, "PRAGMA synchronous=NORMAL", &[])?;
        execute_or_ignore(&conn, "PRAGMA foreign_keys=ON", &[])?;

        // Run migrations
        self.run_migrations(&conn)?;

        info!("Database initialized at: {}", self.path);
        Ok(())
    }

    /// Run database migrations
    fn run_migrations(&self, conn: &Connection) -> DbResult<()> {
        // Create users table
        execute_or_ignore(
            conn,
            "CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                last_login DATETIME
            )",
            &[],
        )?;

        // Create rules table
        execute_or_ignore(
            conn,
            "CREATE TABLE IF NOT EXISTS rules (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                description TEXT,
                enabled BOOLEAN NOT NULL DEFAULT 1,
                match_type TEXT NOT NULL,
                process_name TEXT,
                executable_path TEXT,
                action TEXT NOT NULL,
                time_limit_seconds INTEGER,
                time_windows TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                created_by TEXT
            )",
            &[],
        )?;

        // Create indexes for rules
        execute_or_ignore(
            conn,
            "CREATE INDEX IF NOT EXISTS idx_rules_enabled ON rules(enabled)",
            &[],
        )?;
        execute_or_ignore(
            conn,
            "CREATE INDEX IF NOT EXISTS idx_rules_action ON rules(action)",
            &[],
        )?;

        // Create access_logs table
        execute_or_ignore(
            conn,
            "CREATE TABLE IF NOT EXISTS access_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT,
                process_id INTEGER NOT NULL,
                process_name TEXT NOT NULL,
                executable_path TEXT,
                matched_rule_id TEXT,
                action TEXT NOT NULL,
                started_at DATETIME NOT NULL,
                ended_at DATETIME,
                duration_seconds INTEGER,
                reason TEXT,
                user TEXT,
                FOREIGN KEY (matched_rule_id) REFERENCES rules(id) ON DELETE SET NULL
            )",
            &[],
        )?;

        // Create indexes for access_logs
        execute_or_ignore(
            conn,
            "CREATE INDEX IF NOT EXISTS idx_access_logs_started_at ON access_logs(started_at)",
            &[],
        )?;
        execute_or_ignore(
            conn,
            "CREATE INDEX IF NOT EXISTS idx_access_logs_process_name ON access_logs(process_name)",
            &[],
        )?;
        execute_or_ignore(
            conn,
            "CREATE INDEX IF NOT EXISTS idx_access_logs_action ON access_logs(action)",
            &[],
        )?;

        // Create active_sessions table
        execute_or_ignore(
            conn,
            "CREATE TABLE IF NOT EXISTS active_sessions (
                id TEXT PRIMARY KEY,
                process_id INTEGER NOT NULL,
                rule_id TEXT NOT NULL,
                started_at DATETIME NOT NULL,
                limit_seconds INTEGER NOT NULL,
                notified BOOLEAN DEFAULT 0,
                FOREIGN KEY (rule_id) REFERENCES rules(id) ON DELETE CASCADE
            )",
            &[],
        )?;

        execute_or_ignore(
            conn,
            "CREATE INDEX IF NOT EXISTS idx_active_sessions_process_id ON active_sessions(process_id)",
            &[],
        )?;

        // Create system_events table
        execute_or_ignore(
            conn,
            "CREATE TABLE IF NOT EXISTS system_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                message TEXT NOT NULL,
                details TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )",
            &[],
        )?;

        execute_or_ignore(
            conn,
            "CREATE INDEX IF NOT EXISTS idx_system_events_created_at ON system_events(created_at)",
            &[],
        )?;
        execute_or_ignore(
            conn,
            "CREATE INDEX IF NOT EXISTS idx_system_events_severity ON system_events(severity)",
            &[],
        )?;

        // Create app_config table
        execute_or_ignore(
            conn,
            "CREATE TABLE IF NOT EXISTS app_config (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )",
            &[],
        )?;

        // Insert default config values
        let mut stmt = conn.prepare("SELECT COUNT(*) FROM app_config")?;
        let count: i64 = stmt.query_row([], |row| row.get(0))?;

        if count == 0 {
            // Insert default configurations
            let defaults = vec![
                ("service_port", "50051"),
                ("log_retention_days", "30"),
                ("session_timeout_minutes", "30"),
                ("auto_cleanup_enabled", "1"),
            ];

            for (key, value) in defaults {
                conn.execute(
                    "INSERT INTO app_config (key, value) VALUES (?1, ?2)",
                    rusqlite::params![key, value],
                )?;
            }
            info!("Default configuration values inserted");
        }

        info!("Database migrations completed successfully");
        Ok(())
    }

    /// Get a database connection
    pub fn connect(&self) -> DbResult<DbConnection> {
        // Use open_with_flags for URI support (e.g., file:memdb?mode=memory&cache=shared)
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_URI;
        let conn = Connection::open_with_flags(&self.path, flags)
            .map_err(|e| DbError::Connection(e.to_string()))?;

        // Configure connection
        // Note: PRAGMA statements may return results, so we ignore ExecuteReturnedResults errors
        let _ = conn.execute("PRAGMA journal_mode=WAL", []);
        let _ = conn.execute("PRAGMA synchronous=NORMAL", []);
        let _ = conn.execute("PRAGMA foreign_keys=ON", []);
        let _ = conn.execute("PRAGMA busy_timeout=5000", []);

        Ok(DbConnection { conn })
    }

    /// Backup the database to a file
    pub fn backup<P: AsRef<Path>>(&self, backup_path: P) -> DbResult<()> {
        use std::fs;

        // Ensure source directory exists
        if let Some(parent) = std::path::Path::new(&self.path).parent() {
            fs::create_dir_all(parent)?;
        }

        // Copy database file (SQLite is safe to copy while in use with WAL mode)
        fs::copy(&self.path, &backup_path)
            .map_err(|e| DbError::Io(e))?;

        // Also copy WAL and SHM files if they exist
        let wal_path = format!("{}-wal", self.path);
        let shm_path = format!("{}-shm", self.path);
        let backup_wal = format!("{}-wal", backup_path.as_ref().display());
        let backup_shm = format!("{}-shm", backup_path.as_ref().display());

        let _ = fs::copy(&wal_path, &backup_wal);
        let _ = fs::copy(&shm_path, &backup_shm);

        info!("Database backed up to: {}", backup_path.as_ref().display());
        Ok(())
    }
}

/// Database connection wrapper
pub struct DbConnection {
    conn: Connection,
}

impl DbConnection {
    /// Get a reference to the underlying connection
    pub fn inner(&self) -> &Connection {
        &self.conn
    }

    /// Begin a transaction
    pub fn transaction(&mut self) -> SqliteResult<rusqlite::Transaction<'_>> {
        self.conn.transaction()
    }

    /// Execute a cleanup operation (delete old logs and events)
    pub fn cleanup(&self, retention_days: i64) -> DbResult<()> {
        let tx = self.conn.unchecked_transaction()?;

        // Delete old access logs
        let logs_deleted = tx.execute(
            "DELETE FROM access_logs WHERE started_at < datetime('now', '-' || ?1 || ' days')",
            rusqlite::params![retention_days],
        )?;

        // Delete old system events
        let events_deleted = tx.execute(
            "DELETE FROM system_events WHERE created_at < datetime('now', '-' || ?1 || ' days')",
            rusqlite::params![retention_days],
        )?;

        tx.commit()?;

        if logs_deleted > 0 || events_deleted > 0 {
            info!("Cleanup completed: {} logs, {} events deleted", logs_deleted, events_deleted);
        }

        Ok(())
    }

    /// Run VACUUM to reclaim disk space
    pub fn vacuum(&self) -> DbResult<()> {
        self.conn.execute("VACUUM", [])?;
        info!("Database VACUUM completed");
        Ok(())
    }

    /// Get database size in bytes
    pub fn size(&self) -> DbResult<u64> {
        let mut stmt = self.conn.prepare("SELECT page_count * page_size FROM pragma_page_count(), pragma_page_size()")?;
        let size: u64 = stmt.query_row([], |row| row.get(0))?;
        Ok(size)
    }

    /// Get database statistics
    pub fn stats(&self) -> DbResult<DatabaseStats> {
        let access_logs_count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM access_logs",
            [],
            |row| row.get(0),
        )?;

        let rules_count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM rules",
            [],
            |row| row.get(0),
        )?;

        let active_sessions_count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM active_sessions",
            [],
            |row| row.get(0),
        )?;

        let system_events_count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM system_events",
            [],
            |row| row.get(0),
        )?;

        Ok(DatabaseStats {
            size_bytes: self.size()?,
            access_logs_count,
            rules_count,
            active_sessions_count,
            system_events_count,
        })
    }
}

// SAFETY: DbConnection is used exclusively within Arc<RwLock<>> in the application.
// The RwLock ensures that only one thread at a time can access the underlying Connection.
// rusqlite::Connection uses RefCell internally which is !Send + !Sync, but the
// RwLock wrapper provides the necessary synchronization for safe concurrent access.
unsafe impl Send for DbConnection {}
unsafe impl Sync for DbConnection {}

/// Database statistics
#[derive(Debug, Clone)]
pub struct DatabaseStats {
    pub size_bytes: u64,
    pub access_logs_count: i64,
    pub rules_count: i64,
    pub active_sessions_count: i64,
    pub system_events_count: i64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_initialize_database() {
        // Use a temporary file database for testing
        let temp_dir = std::env::temp_dir();
        let db_path = temp_dir.join("test_process_control.db");
        let _ = std::fs::remove_file(&db_path); // Clean up any existing file

        let db = Database::new(db_path.to_str().unwrap());
        db.initialize().unwrap();

        let conn = db.connect().unwrap();
        let mut stmt = conn.inner().prepare("SELECT name FROM sqlite_master WHERE type='table'").unwrap();
        let tables: Vec<String> = stmt.query_map([], |row: &rusqlite::Row| row.get(0)).unwrap().map(|r| r.unwrap()).collect();

        assert!(tables.contains(&"users".to_string()));
        assert!(tables.contains(&"rules".to_string()));
        assert!(tables.contains(&"access_logs".to_string()));
        assert!(tables.contains(&"active_sessions".to_string()));
        assert!(tables.contains(&"system_events".to_string()));
        assert!(tables.contains(&"app_config".to_string()));

        // Clean up
        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(format!("{}-wal", db_path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", db_path.display()));
    }

    #[test]
    fn test_database_stats() {
        // Use a temporary file database for testing
        let temp_dir = std::env::temp_dir();
        let db_path = temp_dir.join("test_process_control_stats.db");
        let _ = std::fs::remove_file(&db_path); // Clean up any existing file

        let db = Database::new(db_path.to_str().unwrap());
        db.initialize().unwrap();

        let conn = db.connect().unwrap();
        let stats = conn.stats().unwrap();

        assert_eq!(stats.access_logs_count, 0);
        assert_eq!(stats.rules_count, 0);
        assert_eq!(stats.active_sessions_count, 0);
        assert_eq!(stats.system_events_count, 0);

        // Clean up
        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(format!("{}-wal", db_path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", db_path.display()));
    }
}
