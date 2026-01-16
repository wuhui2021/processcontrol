//! Active session repository for database operations.

use super::super::error::{DbError, DbResult};
use super::super::models::ActiveSessionModel;
use rusqlite::{Connection, params};

pub struct ActiveSessionRepository;

impl ActiveSessionRepository {
    /// Insert a new active session
    pub fn insert(conn: &Connection, session: &ActiveSessionModel) -> DbResult<()> {
        conn.execute(
            "INSERT INTO active_sessions (id, process_id, rule_id, started_at, limit_seconds, notified)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                session.id,
                session.process_id,
                session.rule_id,
                session.started_at,
                session.limit_seconds,
                session.notified,
            ],
        )?;
        Ok(())
    }

    /// Update an active session
    pub fn update(conn: &Connection, session: &ActiveSessionModel) -> DbResult<()> {
        conn.execute(
            "UPDATE active_sessions SET process_id = ?1, rule_id = ?2, started_at = ?3,
             limit_seconds = ?4, notified = ?5 WHERE id = ?6",
            params![
                session.process_id,
                session.rule_id,
                session.started_at,
                session.limit_seconds,
                session.notified,
                session.id,
            ],
        )?;
        Ok(())
    }

    /// Delete a session by ID
    pub fn delete(conn: &Connection, id: &str) -> DbResult<()> {
        let rows_affected = conn.execute("DELETE FROM active_sessions WHERE id = ?1", params![id])?;
        if rows_affected == 0 {
            return Err(DbError::NotFound(format!("Session with id {} not found", id)));
        }
        Ok(())
    }

    /// Delete a session by process ID
    pub fn delete_by_process_id(conn: &Connection, process_id: i64) -> DbResult<()> {
        conn.execute("DELETE FROM active_sessions WHERE process_id = ?1", params![process_id])?;
        Ok(())
    }

    /// Find session by ID
    pub fn find_by_id(conn: &Connection, id: &str) -> DbResult<Option<ActiveSessionModel>> {
        let mut stmt = conn.prepare(
            "SELECT id, process_id, rule_id, started_at, limit_seconds, notified
             FROM active_sessions WHERE id = ?1"
        )?;

        let mut rows = stmt.query(params![id])?;

        if let Some(row) = rows.next()? {
            Ok(Some(ActiveSessionModel {
                id: row.get(0)?,
                process_id: row.get(1)?,
                rule_id: row.get(2)?,
                started_at: row.get(3)?,
                limit_seconds: row.get(4)?,
                notified: row.get(5)?,
            }))
        } else {
            Ok(None)
        }
    }

    /// Find session by process ID
    pub fn find_by_process_id(conn: &Connection, process_id: i64) -> DbResult<Option<ActiveSessionModel>> {
        let mut stmt = conn.prepare(
            "SELECT id, process_id, rule_id, started_at, limit_seconds, notified
             FROM active_sessions WHERE process_id = ?1"
        )?;

        let mut rows = stmt.query(params![process_id])?;

        if let Some(row) = rows.next()? {
            Ok(Some(ActiveSessionModel {
                id: row.get(0)?,
                process_id: row.get(1)?,
                rule_id: row.get(2)?,
                started_at: row.get(3)?,
                limit_seconds: row.get(4)?,
                notified: row.get(5)?,
            }))
        } else {
            Ok(None)
        }
    }

    /// List all active sessions
    pub fn list_all(conn: &Connection) -> DbResult<Vec<ActiveSessionModel>> {
        let mut stmt = conn.prepare(
            "SELECT id, process_id, rule_id, started_at, limit_seconds, notified
             FROM active_sessions ORDER BY started_at DESC"
        )?;

        let rows = stmt.query_map([], |row| {
            Ok(ActiveSessionModel {
                id: row.get(0)?,
                process_id: row.get(1)?,
                rule_id: row.get(2)?,
                started_at: row.get(3)?,
                limit_seconds: row.get(4)?,
                notified: row.get(5)?,
            })
        })?;

        let mut sessions = Vec::new();
        for row in rows {
            sessions.push(row?);
        }
        Ok(sessions)
    }

    /// Delete expired sessions (cleanup)
    pub fn delete_expired(conn: &Connection, hours: i64) -> DbResult<u64> {
        let rows_affected = conn.execute(
            "DELETE FROM active_sessions WHERE started_at < datetime('now', '-' || ?1 || ' hours')",
            params![hours],
        )?;
        Ok(rows_affected as u64)
    }

    /// Update notified flag
    pub fn update_notified(conn: &Connection, id: &str, notified: bool) -> DbResult<()> {
        conn.execute(
            "UPDATE active_sessions SET notified = ?1 WHERE id = ?2",
            params![notified, id],
        )?;
        Ok(())
    }
}
