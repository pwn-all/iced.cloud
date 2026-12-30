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
    /// Atomically create a user and their initial passkey inside a single transaction
    /// so a passkey insert failure never leaves an orphaned, unusable account handle.
    async fn create_user_with_passkey(
        &self,
        id: Uuid,
        handle: &str,
        display_name: &str,
        credential_id: Vec<u8>,
        passkey_json: serde_json::Value,
        label: &str,
    ) -> Result<(UserRecord, PasskeyRecord), StorageError>;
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
    /// Optimistic compare-and-swap update of passkey JSON scoped by `(user_id, credential_id, expected_json)`.
    /// Returns `Ok(true)` iff exactly one row matched and was updated.
    async fn update_passkey_json_cas(
        &self,
        user_id: Uuid,
        credential_id: &[u8],
        expected_passkey_json: &serde_json::Value,
        new_passkey_json: serde_json::Value,
    ) -> Result<bool, StorageError>;
}

pub struct PgAccountRepository {
    pool: PgPool,
}

impl PgAccountRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn map_pg_err(e: sqlx::Error) -> StorageError {
    if let sqlx::Error::Database(ref db_err) = e {
        if db_err.code().as_deref() == Some("23505") {
            return StorageError::IdCollision;
        }
    }
    StorageError::Database(e.to_string())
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
        .map_err(map_pg_err)?;

        Ok(UserRecord {
            id: row.get("id"),
            handle: row.get("handle"),
            display_name: row.get("display_name"),
            created_at: row.get("created_at"),
        })
    }

    async fn create_user_with_passkey(
        &self,
        id: Uuid,
        handle: &str,
        display_name: &str,
        credential_id: Vec<u8>,
        passkey_json: serde_json::Value,
        label: &str,
    ) -> Result<(UserRecord, PasskeyRecord), StorageError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| StorageError::Database(e.to_string()))?;

        let user_row = sqlx::query(
            r#"
            INSERT INTO users (id, handle, display_name)
            VALUES ($1, $2, $3)
            RETURNING id, handle, display_name, created_at
            "#,
        )
        .bind(id)
        .bind(handle)
        .bind(display_name)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        let pk_row = sqlx::query(
            r#"
            INSERT INTO passkey_credentials (user_id, credential_id, passkey_json, label)
            VALUES ($1, $2, $3, $4)
            RETURNING id, user_id, credential_id, passkey_json, label, created_at, last_used_at
            "#,
        )
        .bind(id)
        .bind(credential_id)
        .bind(passkey_json)
        .bind(label)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        tx.commit()
            .await
            .map_err(|e| StorageError::Database(e.to_string()))?;

        Ok((
            UserRecord {
                id: user_row.get("id"),
                handle: user_row.get("handle"),
                display_name: user_row.get("display_name"),
                created_at: user_row.get("created_at"),
            },
            PasskeyRecord {
                id: pk_row.get("id"),
                user_id: pk_row.get("user_id"),
                credential_id: pk_row.get("credential_id"),
                passkey_json: pk_row.get("passkey_json"),
                label: pk_row.get("label"),
                created_at: pk_row.get("created_at"),
                last_used_at: pk_row.get("last_used_at"),
            },
        ))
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

    async fn update_passkey_json_cas(
        &self,
        user_id: Uuid,
        credential_id: &[u8],
        expected_passkey_json: &serde_json::Value,
        new_passkey_json: serde_json::Value,
    ) -> Result<bool, StorageError> {
        let res = sqlx::query(
            r#"
            UPDATE passkey_credentials
            SET passkey_json = $4, last_used_at = NOW()
            WHERE user_id = $1
              AND credential_id = $2
              AND passkey_json = $3
            "#,
        )
        .bind(user_id)
        .bind(credential_id)
        .bind(expected_passkey_json)
        .bind(new_passkey_json)
        .execute(&self.pool)
        .await
        .map_err(|e| StorageError::Database(e.to_string()))?;
        Ok(res.rows_affected() == 1)
    }
}

#[derive(Default)]
struct MemAccounts {
    users: HashMap<Uuid, UserRecord>,
    by_handle: HashMap<String, Uuid>,
    passkeys: HashMap<Uuid, Vec<PasskeyRecord>>,
}

impl MemAccounts {
    fn has_credential(&self, credential_id: &[u8]) -> bool {
        self.passkeys
            .values()
            .flatten()
            .any(|pk| pk.credential_id == credential_id)
    }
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
        if st.by_handle.contains_key(handle) || st.users.contains_key(&id) {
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

    async fn create_user_with_passkey(
        &self,
        id: Uuid,
        handle: &str,
        display_name: &str,
        credential_id: Vec<u8>,
        passkey_json: serde_json::Value,
        label: &str,
    ) -> Result<(UserRecord, PasskeyRecord), StorageError> {
        let mut st = self.state.lock().await;
        if st.by_handle.contains_key(handle) || st.users.contains_key(&id) {
            return Err(StorageError::IdCollision);
        }
        if st.has_credential(&credential_id) {
            return Err(StorageError::IdCollision);
        }
        let now = Utc::now();
        let user = UserRecord {
            id,
            handle: handle.to_string(),
            display_name: display_name.to_string(),
            created_at: now,
        };
        let rec = PasskeyRecord {
            id: Uuid::new_v4(),
            user_id: id,
            credential_id,
            passkey_json,
            label: label.to_string(),
            created_at: now,
            last_used_at: None,
        };
        st.by_handle.insert(handle.to_string(), user.id);
        st.users.insert(user.id, user.clone());
        st.passkeys.entry(user.id).or_default().push(rec.clone());
        Ok((user, rec))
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
        if !st.users.contains_key(&user_id) {
            return Err(StorageError::NotFound);
        }
        if st.has_credential(&credential_id) {
            return Err(StorageError::IdCollision);
        }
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

    async fn update_passkey_json_cas(
        &self,
        user_id: Uuid,
        credential_id: &[u8],
        expected_passkey_json: &serde_json::Value,
        new_passkey_json: serde_json::Value,
    ) -> Result<bool, StorageError> {
        let mut st = self.state.lock().await;
        if let Some(list) = st.passkeys.get_mut(&user_id) {
            for pk in list.iter_mut() {
                if pk.credential_id == credential_id {
                    if pk.passkey_json != *expected_passkey_json {
                        return Ok(false);
                    }
                    pk.passkey_json = new_passkey_json;
                    pk.last_used_at = Some(Utc::now());
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn duplicate_initial_credential_does_not_reserve_account_handle() {
        let repo = MemoryAccountRepository::new();
        let u1 = Uuid::new_v4();
        let cred = vec![1, 2, 3, 4];
        repo.create_user_with_passkey(
            u1,
            "alice",
            "Alice",
            cred.clone(),
            serde_json::json!({"counter": 1}),
            "Key 1",
        )
        .await
        .unwrap();

        let u2 = Uuid::new_v4();
        let err = repo
            .create_user_with_passkey(
                u2,
                "bob",
                "Bob",
                cred,
                serde_json::json!({"counter": 1}),
                "Dup Key",
            )
            .await
            .unwrap_err();
        assert!(matches!(err, StorageError::IdCollision));
        // Failed passkey insert must NOT leave an orphaned "bob" user row!
        assert!(repo.get_user_by_handle("bob").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn stale_credential_writer_cannot_roll_back_newer_counter() {
        let repo = MemoryAccountRepository::new();
        let uid = Uuid::new_v4();
        let cred = vec![9, 8, 7];
        let initial = serde_json::json!({"counter": 1});
        repo.create_user_with_passkey(uid, "carol", "Carol", cred.clone(), initial.clone(), "Key")
            .await
            .unwrap();

        let newer = serde_json::json!({"counter": 2});
        assert!(repo
            .update_passkey_json_cas(uid, &cred, &initial, newer.clone())
            .await
            .unwrap());

        // Stale writer reading `initial` cannot overwrite `newer`!
        let stale = serde_json::json!({"counter": 1, "stale": true});
        assert!(!repo
            .update_passkey_json_cas(uid, &cred, &initial, stale)
            .await
            .unwrap());

        let stored = repo.list_passkeys(uid).await.unwrap();
        assert_eq!(stored[0].passkey_json, newer);
    }

    #[tokio::test]
    async fn duplicate_user_id_cannot_redirect_an_existing_handle() {
        let repo = MemoryAccountRepository::new();
        let id = Uuid::new_v4();
        repo.create_user(id, "alice", "Alice").await.unwrap();
        assert!(matches!(
            repo.create_user(id, "bob", "Bob").await,
            Err(StorageError::IdCollision)
        ));
        assert_eq!(
            repo.get_user_by_handle("alice")
                .await
                .unwrap()
                .unwrap()
                .display_name,
            "Alice"
        );
        assert!(repo.get_user_by_handle("bob").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn adding_a_key_to_a_deleted_account_cannot_leave_orphans() {
        let repo = MemoryAccountRepository::new();
        let id = Uuid::new_v4();
        repo.create_user(id, "alice", "Alice").await.unwrap();
        assert!(repo.delete_user(id).await.unwrap());
        assert!(repo
            .add_passkey(id, vec![1], serde_json::json!({}), "Key")
            .await
            .is_err());
        assert!(repo.list_passkeys(id).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_additional_passkey_cannot_belong_to_two_users() {
        let repo = MemoryAccountRepository::new();
        let alice = Uuid::new_v4();
        let bob = Uuid::new_v4();
        repo.create_user(alice, "alice", "Alice").await.unwrap();
        repo.create_user(bob, "bob", "Bob").await.unwrap();
        let key = repo
            .add_passkey(alice, vec![1], serde_json::json!({}), "Phone")
            .await
            .unwrap();
        assert!(repo
            .add_passkey(bob, vec![1], serde_json::json!({}), "Duplicate")
            .await
            .is_err());
        assert!(repo.list_passkeys(bob).await.unwrap().is_empty());
        assert_eq!(repo.list_passkeys(alice).await.unwrap()[0].id, key.id);
        repo.delete_user(alice).await.unwrap();
        let reused = repo
            .add_passkey(bob, vec![1], serde_json::json!({}), "Phone")
            .await
            .unwrap();
        assert_eq!(reused.user_id, bob);
    }
}
