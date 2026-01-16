//! Config repository for database operations.

use super::super::error::DbResult;
use super::super::models::ConfigModel;
use rusqlite::{Connection, params};

pub struct ConfigRepository;

impl ConfigRepository {
    /// Insert or update a config entry (upsert)
    pub fn upsert(conn: &Connection, config: &ConfigModel) -> DbResult<()> {
        conn.execute(
            "INSERT INTO app_config (key, value, updated_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET value = ?2, updated_at = ?3",
            params![
                config.key,
                config.value,
                config.updated_at,
            ],
        )?;
        Ok(())
    }

    /// Get a config value by key
    pub fn get(conn: &Connection, key: &str) -> DbResult<Option<String>> {
        let mut stmt = conn.prepare("SELECT value FROM app_config WHERE key = ?1")?;
        let mut rows = stmt.query(params![key])?;

        if let Some(row) = rows.next()? {
            Ok(Some(row.get(0)?))
        } else {
            Ok(None)
        }
    }

    /// Delete a config entry by key
    pub fn delete(conn: &Connection, key: &str) -> DbResult<()> {
        conn.execute("DELETE FROM app_config WHERE key = ?1", params![key])?;
        Ok(())
    }

    /// Get all config entries
    pub fn get_all(conn: &Connection) -> DbResult<Vec<ConfigModel>> {
        let mut stmt = conn.prepare("SELECT key, value, updated_at FROM app_config")?;

        let rows = stmt.query_map([], |row| {
            Ok(ConfigModel {
                key: row.get(0)?,
                value: row.get(1)?,
                updated_at: row.get(2)?,
            })
        })?;

        let mut configs = Vec::new();
        for row in rows {
            configs.push(row?);
        }
        Ok(configs)
    }
}
