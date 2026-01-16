//! User repository for database operations.

use super::super::error::{DbError, DbResult};
use super::super::models::UserModel;
use rusqlite::{Connection, params};

pub struct UserRepository;

impl UserRepository {
    /// Insert a new user
    pub fn insert(conn: &Connection, user: &UserModel) -> DbResult<i64> {
        conn.execute(
            "INSERT INTO users (username, password_hash, salt, created_at, last_login)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                user.username,
                user.password_hash,
                user.salt,
                user.created_at,
                user.last_login,
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Update user
    pub fn update(conn: &Connection, user: &UserModel) -> DbResult<()> {
        let id = user.id.ok_or_else(|| DbError::InvalidData("User ID is missing".to_string()))?;
        conn.execute(
            "UPDATE users SET username = ?1, password_hash = ?2, salt = ?3, last_login = ?4 WHERE id = ?5",
            params![
                user.username,
                user.password_hash,
                user.salt,
                user.last_login,
                id,
            ],
        )?;
        Ok(())
    }

    /// Find user by ID
    pub fn find_by_id(conn: &Connection, id: i64) -> DbResult<Option<UserModel>> {
        let mut stmt = conn.prepare(
            "SELECT id, username, password_hash, salt, created_at, last_login
             FROM users WHERE id = ?1"
        )?;

        let mut rows = stmt.query(params![id])?;

        if let Some(row) = rows.next()? {
            Ok(Some(UserModel {
                id: Some(row.get(0)?),
                username: row.get(1)?,
                password_hash: row.get(2)?,
                salt: row.get(3)?,
                created_at: row.get(4)?,
                last_login: row.get(5)?,
            }))
        } else {
            Ok(None)
        }
    }

    /// Find user by username
    pub fn find_by_username(conn: &Connection, username: &str) -> DbResult<Option<UserModel>> {
        let mut stmt = conn.prepare(
            "SELECT id, username, password_hash, salt, created_at, last_login
             FROM users WHERE username = ?1"
        )?;

        let mut rows = stmt.query(params![username])?;

        if let Some(row) = rows.next()? {
            Ok(Some(UserModel {
                id: Some(row.get(0)?),
                username: row.get(1)?,
                password_hash: row.get(2)?,
                salt: row.get(3)?,
                created_at: row.get(4)?,
                last_login: row.get(5)?,
            }))
        } else {
            Ok(None)
        }
    }

    /// Update last login time
    pub fn update_last_login(conn: &Connection, id: i64, last_login: chrono::DateTime<chrono::Utc>) -> DbResult<()> {
        conn.execute(
            "UPDATE users SET last_login = ?1 WHERE id = ?2",
            params![last_login, id],
        )?;
        Ok(())
    }
}
