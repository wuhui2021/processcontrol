//! Rule repository for database operations.

use super::super::error::{DbError, DbResult};
use super::super::models::RuleModel;
use rusqlite::{Connection, params};

pub struct RuleRepository;

impl RuleRepository {
    /// Insert a new rule
    pub fn insert(conn: &Connection, rule: &RuleModel) -> DbResult<()> {
        conn.execute(
            "INSERT INTO rules (id, name, description, enabled, match_type, process_name, executable_path, action, time_limit_seconds, time_windows, created_at, updated_at, created_by)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                rule.id,
                rule.name,
                rule.description,
                rule.enabled,
                rule.match_type,
                rule.process_name,
                rule.executable_path,
                rule.action,
                rule.time_limit_seconds,
                rule.time_windows,
                rule.created_at,
                rule.updated_at,
                rule.created_by,
            ],
        )?;
        Ok(())
    }

    /// Update an existing rule
    pub fn update(conn: &Connection, rule: &RuleModel) -> DbResult<()> {
        conn.execute(
            "UPDATE rules SET name = ?1, description = ?2, enabled = ?3, match_type = ?4,
             process_name = ?5, executable_path = ?6, action = ?7, time_limit_seconds = ?8,
             time_windows = ?9, updated_at = ?10 WHERE id = ?11",
            params![
                rule.name,
                rule.description,
                rule.enabled,
                rule.match_type,
                rule.process_name,
                rule.executable_path,
                rule.action,
                rule.time_limit_seconds,
                rule.time_windows,
                rule.updated_at,
                rule.id,
            ],
        )?;
        Ok(())
    }

    /// Delete a rule by ID
    pub fn delete(conn: &Connection, id: &str) -> DbResult<()> {
        let rows_affected = conn.execute("DELETE FROM rules WHERE id = ?1", params![id])?;
        if rows_affected == 0 {
            return Err(DbError::NotFound(format!("Rule with id {} not found", id)));
        }
        Ok(())
    }

    /// Find a rule by ID
    pub fn find_by_id(conn: &Connection, id: &str) -> DbResult<Option<RuleModel>> {
        let mut stmt = conn.prepare(
            "SELECT id, name, description, enabled, match_type, process_name, executable_path,
             action, time_limit_seconds, time_windows, created_at, updated_at, created_by
             FROM rules WHERE id = ?1"
        )?;

        let mut rows = stmt.query(params![id])?;

        if let Some(row) = rows.next()? {
            Ok(Some(RuleModel {
                id: row.get(0)?,
                name: row.get(1)?,
                description: row.get(2)?,
                enabled: row.get(3)?,
                match_type: row.get(4)?,
                process_name: row.get(5)?,
                executable_path: row.get(6)?,
                action: row.get(7)?,
                time_limit_seconds: row.get(8)?,
                time_windows: row.get(9)?,
                created_at: row.get(10)?,
                updated_at: row.get(11)?,
                created_by: row.get(12)?,
            }))
        } else {
            Ok(None)
        }
    }

    /// List all rules
    pub fn list_all(conn: &Connection) -> DbResult<Vec<RuleModel>> {
        let mut stmt = conn.prepare(
            "SELECT id, name, description, enabled, match_type, process_name, executable_path,
             action, time_limit_seconds, time_windows, created_at, updated_at, created_by
             FROM rules ORDER BY created_at DESC"
        )?;

        let rows = stmt.query_map([], |row| {
            Ok(RuleModel {
                id: row.get(0)?,
                name: row.get(1)?,
                description: row.get(2)?,
                enabled: row.get(3)?,
                match_type: row.get(4)?,
                process_name: row.get(5)?,
                executable_path: row.get(6)?,
                action: row.get(7)?,
                time_limit_seconds: row.get(8)?,
                time_windows: row.get(9)?,
                created_at: row.get(10)?,
                updated_at: row.get(11)?,
                created_by: row.get(12)?,
            })
        })?;

        let mut rules = Vec::new();
        for row in rows {
            rules.push(row?);
        }
        Ok(rules)
    }

    /// List all enabled rules
    pub fn list_enabled(conn: &Connection) -> DbResult<Vec<RuleModel>> {
        let mut stmt = conn.prepare(
            "SELECT id, name, description, enabled, match_type, process_name, executable_path,
             action, time_limit_seconds, time_windows, created_at, updated_at, created_by
             FROM rules WHERE enabled = 1 ORDER BY created_at DESC"
        )?;

        let rows = stmt.query_map([], |row| {
            Ok(RuleModel {
                id: row.get(0)?,
                name: row.get(1)?,
                description: row.get(2)?,
                enabled: row.get(3)?,
                match_type: row.get(4)?,
                process_name: row.get(5)?,
                executable_path: row.get(6)?,
                action: row.get(7)?,
                time_limit_seconds: row.get(8)?,
                time_windows: row.get(9)?,
                created_at: row.get(10)?,
                updated_at: row.get(11)?,
                created_by: row.get(12)?,
            })
        })?;

        let mut rules = Vec::new();
        for row in rows {
            rules.push(row?);
        }
        Ok(rules)
    }

    /// Count all rules
    pub fn count(conn: &Connection) -> DbResult<i64> {
        let mut stmt = conn.prepare("SELECT COUNT(*) FROM rules")?;
        let count = stmt.query_row([], |row| row.get(0))?;
        Ok(count)
    }
}
