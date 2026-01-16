//! Authentication service implementation.

use super::crypto::{hash_password, verify_password};
use crate::error::{CoreError, CoreResult};
use chrono::{DateTime, Duration, Utc};
use database::DbConnection;
use database::models::UserModel;
use database::repositories::user_repository::UserRepository;
use shared::constants::DEFAULT_SESSION_TIMEOUT_SECS;
use std::sync::Arc;
use tokio::sync::RwLock;
use tracing::{debug, info, warn};
use uuid::Uuid;

/// Authentication session
#[derive(Debug, Clone)]
pub struct AuthSession {
    pub token: String,
    pub user_id: i64,
    pub username: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

/// Authentication service
pub struct AuthService {
    db: Arc<RwLock<DbConnection>>,
    session_storage: Arc<RwLock<std::collections::HashMap<String, AuthSession>>>,
    session_timeout_secs: u64,
}

impl AuthService {
    /// Create a new authentication service
    pub fn new(db: Arc<RwLock<DbConnection>>) -> Self {
        Self {
            db,
            session_storage: Arc::new(RwLock::new(std::collections::HashMap::new())),
            session_timeout_secs: DEFAULT_SESSION_TIMEOUT_SECS,
        }
    }

    /// Set session timeout
    pub fn set_session_timeout(&mut self, timeout_secs: u64) {
        self.session_timeout_secs = timeout_secs;
    }

    /// Authenticate a user with username and password
    pub async fn authenticate(&self, username: &str, password: &str) -> CoreResult<AuthSession> {
        let db = self.db.read().await;
        let conn = db.inner();

        // Find user by username
        let user = UserRepository::find_by_username(conn, username)?
            .ok_or_else(|| CoreError::AuthenticationFailed("Invalid username or password".to_string()))?;

        // Verify password
        let is_valid = verify_password(password, &user.password_hash)?;

        if !is_valid {
            warn!("Failed authentication attempt for user: {}", username);
            return Err(CoreError::AuthenticationFailed("Invalid username or password".to_string()));
        }

        // Update last login
        let now = Utc::now();
        UserRepository::update_last_login(conn, user.id.unwrap(), now)?;

        // Create session
        let session = AuthSession {
            token: Uuid::new_v4().to_string(),
            user_id: user.id.unwrap(),
            username: user.username.clone(),
            created_at: now,
            expires_at: now + Duration::seconds(self.session_timeout_secs as i64),
        };

        // Store session
        let mut storage = self.session_storage.write().await;
        storage.insert(session.token.clone(), session.clone());

        info!("User authenticated successfully: {}", username);
        debug!("Session created: {} (expires at {})", session.token, session.expires_at);

        Ok(session)
    }

    /// Verify a session token
    pub async fn verify_session(&self, token: &str) -> CoreResult<AuthSession> {
        let storage = self.session_storage.read().await;

        if let Some(session) = storage.get(token) {
            // Check if session is expired
            if Utc::now() > session.expires_at {
                drop(storage);
                let mut storage = self.session_storage.write().await;
                storage.remove(token);
                return Err(CoreError::AuthenticationFailed("Session expired".to_string()));
            }

            Ok(session.clone())
        } else {
            Err(CoreError::AuthenticationFailed("Invalid session token".to_string()))
        }
    }

    /// Refresh a session (extend expiration)
    pub async fn refresh_session(&self, token: &str) -> CoreResult<AuthSession> {
        let mut storage = self.session_storage.write().await;

        if let Some(session) = storage.get_mut(token) {
            // Check if session is expired
            if Utc::now() > session.expires_at {
                storage.remove(token);
                return Err(CoreError::AuthenticationFailed("Session expired".to_string()));
            }

            // Extend expiration
            session.expires_at = Utc::now() + Duration::seconds(self.session_timeout_secs as i64);

            debug!("Session refreshed: {}", token);
            Ok(session.clone())
        } else {
            Err(CoreError::AuthenticationFailed("Invalid session token".to_string()))
        }
    }

    /// Logout (invalidate session)
    pub async fn logout(&self, token: &str) -> CoreResult<()> {
        let mut storage = self.session_storage.write().await;

        if storage.remove(token).is_some() {
            info!("User logged out, session invalidated: {}", token);
            Ok(())
        } else {
            Err(CoreError::AuthenticationFailed("Invalid session token".to_string()))
        }
    }

    /// Create a new user
    pub async fn create_user(&self, username: &str, password: &str) -> CoreResult<i64> {
        let db = self.db.read().await;
        let conn = db.inner();

        // Check if user already exists
        if UserRepository::find_by_username(conn, username)?.is_some() {
            return Err(CoreError::AuthenticationFailed("User already exists".to_string()));
        }

        // Hash password
        let password_hash = hash_password(password)?;

        // Create user
        let user = UserModel {
            id: None,
            username: username.to_string(),
            password_hash,
            salt: String::new(), // Argon2 includes salt in hash
            created_at: Utc::now(),
            last_login: None,
        };

        let user_id = UserRepository::insert(conn, &user)?;
        info!("New user created: {} (ID: {})", username, user_id);

        Ok(user_id)
    }

    /// Change password for a user
    pub async fn change_password(&self, username: &str, old_password: &str, new_password: &str) -> CoreResult<()> {
        let db = self.db.read().await;
        let conn = db.inner();

        // Find user
        let mut user = UserRepository::find_by_username(conn, username)?
            .ok_or_else(|| CoreError::AuthenticationFailed("User not found".to_string()))?;

        // Verify old password
        let is_valid = verify_password(old_password, &user.password_hash)?;
        if !is_valid {
            return Err(CoreError::AuthenticationFailed("Invalid current password".to_string()));
        }

        // Hash new password
        user.password_hash = hash_password(new_password)?;

        // Update user
        UserRepository::update(conn, &user)?;

        info!("Password changed for user: {}", username);

        Ok(())
    }

    /// Clean up expired sessions
    pub async fn cleanup_expired_sessions(&self) -> usize {
        let mut storage = self.session_storage.write().await;
        let now = Utc::now();

        let before_count = storage.len();
        storage.retain(|_, session| session.expires_at > now);
        let after_count = storage.len();

        let removed = before_count - after_count;
        if removed > 0 {
            debug!("Cleaned up {} expired sessions", removed);
        }

        removed
    }

    /// Get active session count
    pub async fn session_count(&self) -> usize {
        let storage = self.session_storage.read().await;
        storage.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use database::Database;

    #[tokio::test]
    async fn test_hash_and_verify() {
        let hash = hash_password("test_password").unwrap();
        assert!(verify_password("test_password", &hash).unwrap());
        assert!(!verify_password("wrong_password", &hash).unwrap());
    }

    #[tokio::test]
    async fn test_session_validation() {
        // Use a temporary file database for testing
        let temp_dir = std::env::temp_dir();
        let db_path = temp_dir.join(format!("test_auth_{}.db", std::process::id()));

        // Clean up any existing file
        let _ = std::fs::remove_file(&db_path);

        let database = Database::new(db_path.to_str().unwrap());
        database.initialize().unwrap();
        let db = Arc::new(RwLock::new(database.connect().unwrap()));
        let service = AuthService::new(db);

        // Create a test user first
        let _ = service.create_user("admin", "password123").await;

        // Authenticate
        let session = service.authenticate("admin", "password123").await.unwrap();
        assert_eq!(session.username, "admin");

        // Verify session
        let verified = service.verify_session(&session.token).await.unwrap();
        assert_eq!(verified.username, "admin");

        // Logout
        service.logout(&session.token).await.unwrap();

        // Session should no longer be valid
        assert!(service.verify_session(&session.token).await.is_err());

        // Clean up
        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(format!("{}-wal", db_path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", db_path.display()));
    }
}
