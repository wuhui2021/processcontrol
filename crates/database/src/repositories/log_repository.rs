//! Log repository for database operations.

use super::super::error::DbResult;
use super::super::models::{AccessLogModel, SystemEventModel};
use rusqlite::{Connection, params};

/// Access log repository
pub struct AccessLogRepository;

impl AccessLogRepository {
    /// Insert a new access log entry
    pub fn insert(conn: &Connection, log: &AccessLogModel) -> DbResult<i64> {
        conn.execute(
            "INSERT INTO access_logs (session_id, process_id, process_name, executable_path, matched_rule_id, action, started_at, ended_at, duration_seconds, reason, user)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                log.session_id,
                log.process_id,
                log.process_name,
                log.executable_path,
                log.matched_rule_id,
                log.action,
                log.started_at,
                log.ended_at,
                log.duration_seconds,
                log.reason,
                log.user,
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Update an access log entry (e.g., set end time)
    pub fn update(conn: &Connection, log: &AccessLogModel) -> DbResult<()> {
        conn.execute(
            "UPDATE access_logs SET session_id = ?1, process_id = ?2, process_name = ?3,
             executable_path = ?4, matched_rule_id = ?5, action = ?6, started_at = ?7,
             ended_at = ?8, duration_seconds = ?9, reason = ?10, user = ?11 WHERE id = ?12",
            params![
                log.session_id,
                log.process_id,
                log.process_name,
                log.executable_path,
                log.matched_rule_id,
                log.action,
                log.started_at,
                log.ended_at,
                log.duration_seconds,
                log.reason,
                log.user,
                log.id,
            ],
        )?;
        Ok(())
    }

    /// List access logs with pagination
    pub fn list(conn: &Connection, limit: Option<usize>, offset: Option<usize>) -> DbResult<Vec<AccessLogModel>> {
        let limit = limit.unwrap_or(100);
        let offset = offset.unwrap_or(0);

        let mut stmt = conn.prepare(
            "SELECT id, session_id, process_id, process_name, executable_path, matched_rule_id,
             action, started_at, ended_at, duration_seconds, reason, user
             FROM access_logs ORDER BY started_at DESC LIMIT ?1 OFFSET ?2"
        )?;

        let rows = stmt.query_map(params![limit, offset], |row| {
            Ok(AccessLogModel {
                id: Some(row.get(0)?),
                session_id: row.get(1)?,
                process_id: row.get(2)?,
                process_name: row.get(3)?,
                executable_path: row.get(4)?,
                matched_rule_id: row.get(5)?,
                action: row.get(6)?,
                started_at: row.get(7)?,
                ended_at: row.get(8)?,
                duration_seconds: row.get(9)?,
                reason: row.get(10)?,
                user: row.get(11)?,
            })
        })?;

        let mut logs = Vec::new();
        for row in rows {
            logs.push(row?);
        }
        Ok(logs)
    }

    /// Get access logs by process name
    pub fn find_by_process_name(conn: &Connection, process_name: &str, limit: Option<usize>) -> DbResult<Vec<AccessLogModel>> {
        let limit = limit.unwrap_or(100);

        let mut stmt = conn.prepare(
            "SELECT id, session_id, process_id, process_name, executable_path, matched_rule_id,
             action, started_at, ended_at, duration_seconds, reason, user
             FROM access_logs WHERE process_name = ?1 ORDER BY started_at DESC LIMIT ?2"
        )?;

        let rows = stmt.query_map(params![process_name, limit], |row| {
            Ok(AccessLogModel {
                id: Some(row.get(0)?),
                session_id: row.get(1)?,
                process_id: row.get(2)?,
                process_name: row.get(3)?,
                executable_path: row.get(4)?,
                matched_rule_id: row.get(5)?,
                action: row.get(6)?,
                started_at: row.get(7)?,
                ended_at: row.get(8)?,
                duration_seconds: row.get(9)?,
                reason: row.get(10)?,
                user: row.get(11)?,
            })
        })?;

        let mut logs = Vec::new();
        for row in rows {
            logs.push(row?);
        }
        Ok(logs)
    }

    /// Delete old logs (cleanup)
    pub fn delete_old_logs(conn: &Connection, days: i64) -> DbResult<u64> {
        let rows_affected = conn.execute(
            "DELETE FROM access_logs WHERE started_at < datetime('now', '-' || ?1 || ' days')",
            params![days],
        )?;
        Ok(rows_affected as u64)
    }
}

/// System event repository
pub struct SystemEventRepository;

impl SystemEventRepository {
    /// Insert a new system event
    pub fn insert(conn: &Connection, event: &SystemEventModel) -> DbResult<i64> {
        conn.execute(
            "INSERT INTO system_events (event_type, severity, message, details, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                event.event_type,
                event.severity,
                event.message,
                event.details,
                event.created_at,
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// List system events with pagination
    pub fn list(conn: &Connection, limit: Option<usize>) -> DbResult<Vec<SystemEventModel>> {
        let limit = limit.unwrap_or(100);

        let mut stmt = conn.prepare(
            "SELECT id, event_type, severity, message, details, created_at
             FROM system_events ORDER BY created_at DESC LIMIT ?1"
        )?;

        let rows = stmt.query_map(params![limit], |row| {
            Ok(SystemEventModel {
                id: Some(row.get(0)?),
                event_type: row.get(1)?,
                severity: row.get(2)?,
                message: row.get(3)?,
                details: row.get(4)?,
                created_at: row.get(5)?,
            })
        })?;

        let mut events = Vec::new();
        for row in rows {
            events.push(row?);
        }
        Ok(events)
    }

    /// Delete old events (cleanup)
    pub fn delete_old_events(conn: &Connection, days: i64) -> DbResult<u64> {
        let rows_affected = conn.execute(
            "DELETE FROM system_events WHERE created_at < datetime('now', '-' || ?1 || ' days')",
            params![days],
        )?;
        Ok(rows_affected as u64)
    }
}
