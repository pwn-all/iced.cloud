use crate::links_repo::StorageError;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};
use std::collections::HashMap;
use tokio::sync::Mutex;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserRecord {
    pub id: Uuid,
    pub handle: String,
    pub display_name: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasskeyRecord {
    pub id: Uuid,
    pub user_id: Uuid,
    pub credential_id: Vec<u8>,
    pub passkey_json: serde_json::Value,
    pub label: String,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
}

#[async_trait]
pub trait AccountRepository: Send + Sync {
    async fn create_user(
        &self,
        id: Uuid,
        handle: &str,
        display_name: &str,
    ) -> Result<UserRecord, StorageError>;
    async fn get_user_by_id(&self, id: Uuid) -> Result<Option<UserRecord>, StorageError>;
    async fn get_user_by_handle(&self, handle: &str) -> Result<Option<UserRecord>, StorageError>;
    async fn delete_user(&self, id: Uuid) -> Result<bool, StorageError>;

    async fn add_passkey(
        &self,
        user_id: Uuid,
        credential_id: Vec<u8>,
        passkey_json: serde_json::Value,
        label: &str,
    ) -> Result<PasskeyRecord, StorageError>;
    async fn list_passkeys(&self, user_id: Uuid) -> Result<Vec<PasskeyRecord>, StorageError>;
    async fn update_passkey_json(
        &self,
        credential_id: &[u8],
        passkey_json: serde_json::Value,
    ) -> Result<(), StorageError>;
}

pub struct PgAccountRepository {
    pool: PgPool,
}

impl PgAccountRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl AccountRepository for PgAccountRepository {
    async fn create_user(
        &self,
        id: Uuid,
        handle: &str,
        display_name: &str,
    ) -> Result<UserRecord, StorageError> {
        let row = sqlx::query(
            r#"
            INSERT INTO users (id, handle, display_name)
            VALUES ($1, $2, $3)
            RETURNING id, handle, display_name, created_at
            "#,
        )
        .bind(id)
        .bind(handle)
        .bind(display_name)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| StorageError::Database(e.to_string()))?;

        Ok(UserRecord {
            id: row.get("id"),
            handle: row.get("handle"),
            display_name: row.get("display_name"),
            created_at: row.get("created_at"),
        })
    }

    async fn get_user_by_id(&self, id: Uuid) -> Result<Option<UserRecord>, StorageError> {
        let row =
            sqlx::query("SELECT id, handle, display_name, created_at FROM users WHERE id = $1")
                .bind(id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| StorageError::Database(e.to_string()))?;

        Ok(row.map(|r| UserRecord {
            id: r.get("id"),
            handle: r.get("handle"),
            display_name: r.get("display_name"),
            created_at: r.get("created_at"),
        }))
    }

    async fn get_user_by_handle(&self, handle: &str) -> Result<Option<UserRecord>, StorageError> {
        let row =
            sqlx::query("SELECT id, handle, display_name, created_at FROM users WHERE handle = $1")
                .bind(handle)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| StorageError::Database(e.to_string()))?;

        Ok(row.map(|r| UserRecord {
            id: r.get("id"),
            handle: r.get("handle"),
            display_name: r.get("display_name"),
            created_at: r.get("created_at"),
        }))
    }

    async fn delete_user(&self, id: Uuid) -> Result<bool, StorageError> {
        let res = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(|e| StorageError::Database(e.to_string()))?;
        Ok(res.rows_affected() > 0)
    }

    async fn add_passkey(
        &self,
        user_id: Uuid,
        credential_id: Vec<u8>,
        passkey_json: serde_json::Value,
        label: &str,
    ) -> Result<PasskeyRecord, StorageError> {
        let row = sqlx::query(
            r#"
            INSERT INTO passkey_credentials (user_id, credential_id, passkey_json, label)
            VALUES ($1, $2, $3, $4)
            RETURNING id, user_id, credential_id, passkey_json, label, created_at, last_used_at
            "#,
        )
        .bind(user_id)
        .bind(credential_id)
        .bind(passkey_json)
        .bind(label)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| StorageError::Database(e.to_string()))?;

        Ok(PasskeyRecord {
            id: row.get("id"),
            user_id: row.get("user_id"),
            credential_id: row.get("credential_id"),
            passkey_json: row.get("passkey_json"),
            label: row.get("label"),
            created_at: row.get("created_at"),
            last_used_at: row.get("last_used_at"),
        })
    }

    async fn list_passkeys(&self, user_id: Uuid) -> Result<Vec<PasskeyRecord>, StorageError> {
        let rows = sqlx::query(
            r#"
            SELECT id, user_id, credential_id, passkey_json, label, created_at, last_used_at
            FROM passkey_credentials WHERE user_id = $1
            ORDER BY created_at ASC
            "#,
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| StorageError::Database(e.to_string()))?;

        Ok(rows
            .into_iter()
            .map(|r| PasskeyRecord {
                id: r.get("id"),
                user_id: r.get("user_id"),
                credential_id: r.get("credential_id"),
                passkey_json: r.get("passkey_json"),
                label: r.get("label"),
                created_at: r.get("created_at"),
                last_used_at: r.get("last_used_at"),
            })
            .collect())
    }

    async fn update_passkey_json(
        &self,
        credential_id: &[u8],
        passkey_json: serde_json::Value,
    ) -> Result<(), StorageError> {
        sqlx::query(
            r#"
            UPDATE passkey_credentials
            SET passkey_json = $2, last_used_at = NOW()
            WHERE credential_id = $1
            "#,
        )
        .bind(credential_id)
        .bind(passkey_json)
        .execute(&self.pool)
        .await
        .map_err(|e| StorageError::Database(e.to_string()))?;
        Ok(())
    }
}

#[derive(Default)]
struct MemAccounts {
    users: HashMap<Uuid, UserRecord>,
    by_handle: HashMap<String, Uuid>,
    passkeys: HashMap<Uuid, Vec<PasskeyRecord>>,
}

#[derive(Default)]
pub struct MemoryAccountRepository {
    state: Mutex<MemAccounts>,
}

impl MemoryAccountRepository {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl AccountRepository for MemoryAccountRepository {
    async fn create_user(
        &self,
        id: Uuid,
        handle: &str,
        display_name: &str,
    ) -> Result<UserRecord, StorageError> {
        let mut st = self.state.lock().await;
        if st.by_handle.contains_key(handle) {
            return Err(StorageError::IdCollision);
        }
        let user = UserRecord {
            id,
            handle: handle.to_string(),
            display_name: display_name.to_string(),
            created_at: Utc::now(),
        };
        st.by_handle.insert(handle.to_string(), user.id);
        st.users.insert(user.id, user.clone());
        Ok(user)
    }

    async fn get_user_by_id(&self, id: Uuid) -> Result<Option<UserRecord>, StorageError> {
        let st = self.state.lock().await;
        Ok(st.users.get(&id).cloned())
    }

    async fn get_user_by_handle(&self, handle: &str) -> Result<Option<UserRecord>, StorageError> {
        let st = self.state.lock().await;
        Ok(st
            .by_handle
            .get(handle)
            .and_then(|id| st.users.get(id))
            .cloned())
    }

    async fn delete_user(&self, id: Uuid) -> Result<bool, StorageError> {
        let mut st = self.state.lock().await;
        if let Some(u) = st.users.remove(&id) {
            st.by_handle.remove(&u.handle);
            st.passkeys.remove(&id);
            return Ok(true);
        }
        Ok(false)
    }

    async fn add_passkey(
        &self,
        user_id: Uuid,
        credential_id: Vec<u8>,
        passkey_json: serde_json::Value,
        label: &str,
    ) -> Result<PasskeyRecord, StorageError> {
        let mut st = self.state.lock().await;
        let rec = PasskeyRecord {
            id: Uuid::new_v4(),
            user_id,
            credential_id,
            passkey_json,
            label: label.to_string(),
            created_at: Utc::now(),
            last_used_at: None,
        };
        st.passkeys.entry(user_id).or_default().push(rec.clone());
        Ok(rec)
    }

    async fn list_passkeys(&self, user_id: Uuid) -> Result<Vec<PasskeyRecord>, StorageError> {
        let st = self.state.lock().await;
        Ok(st.passkeys.get(&user_id).cloned().unwrap_or_default())
    }

    async fn update_passkey_json(
        &self,
        credential_id: &[u8],
        passkey_json: serde_json::Value,
    ) -> Result<(), StorageError> {
        let mut st = self.state.lock().await;
        for list in st.passkeys.values_mut() {
            for pk in list.iter_mut() {
                if pk.credential_id == credential_id {
                    pk.passkey_json = passkey_json.clone();
                    pk.last_used_at = Some(Utc::now());
                }
            }
        }
        Ok(())
    }
}
