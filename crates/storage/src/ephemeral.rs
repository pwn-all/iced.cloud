use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use iced_core::Clock;
use redis::AsyncCommands;
use std::collections::HashMap;
use std::sync::Arc;
use thiserror::Error;
use tokio::sync::RwLock;

#[derive(Debug, Error)]
pub enum EphemeralError {
    #[error("ephemeral store unavailable: {0}")]
    Backend(String),
}

#[async_trait]
pub trait EphemeralStore: Send + Sync {
    async fn get(&self, key: &str) -> Result<Option<String>, EphemeralError>;
    async fn set_ex(&self, key: &str, value: &str, ttl_secs: u64) -> Result<(), EphemeralError>;
    /// Atomically set key only if it does not exist, with TTL. Returns true if set.
    async fn set_nx_ex(
        &self,
        key: &str,
        value: &str,
        ttl_secs: u64,
    ) -> Result<bool, EphemeralError>;
    /// Atomically get and delete a key (used for single-use PoW & admission tokens).
    async fn get_del(&self, key: &str) -> Result<Option<String>, EphemeralError>;
    async fn del(&self, key: &str) -> Result<(), EphemeralError>;
    /// Atomically increment a counter; sets TTL when created. Returns new count.
    async fn incr_with_ttl(&self, key: &str, ttl_secs: u64) -> Result<u64, EphemeralError>;
    /// Return remaining TTL in seconds if key exists.
    async fn ttl_secs(&self, key: &str) -> Result<Option<u64>, EphemeralError>;
    async fn ping(&self) -> Result<(), EphemeralError>;
}

/// Production Valkey / Redis implementation using `redis::aio::ConnectionManager`.
pub struct ValkeyEphemeralStore {
    conn: redis::aio::ConnectionManager,
}

impl ValkeyEphemeralStore {
    pub async fn connect(url: &str) -> Result<Self, EphemeralError> {
        let client =
            redis::Client::open(url).map_err(|e| EphemeralError::Backend(e.to_string()))?;
        let cfg = redis::aio::ConnectionManagerConfig::new()
            .set_connection_timeout(Some(std::time::Duration::from_secs(3)))
            .set_response_timeout(Some(std::time::Duration::from_secs(3)));
        let conn = redis::aio::ConnectionManager::new_with_config(client, cfg)
            .await
            .map_err(|e| EphemeralError::Backend(e.to_string()))?;
        Ok(Self { conn })
    }
}

#[async_trait]
impl EphemeralStore for ValkeyEphemeralStore {
    async fn get(&self, key: &str) -> Result<Option<String>, EphemeralError> {
        let mut c = self.conn.clone();
        c.get(key)
            .await
            .map_err(|e| EphemeralError::Backend(e.to_string()))
    }

    async fn set_ex(&self, key: &str, value: &str, ttl_secs: u64) -> Result<(), EphemeralError> {
        let mut c = self.conn.clone();
        let _: () = c
            .set_ex(key, value, ttl_secs.max(1))
            .await
            .map_err(|e| EphemeralError::Backend(e.to_string()))?;
        Ok(())
    }

    async fn set_nx_ex(
        &self,
        key: &str,
        value: &str,
        ttl_secs: u64,
    ) -> Result<bool, EphemeralError> {
        let mut c = self.conn.clone();
        let res: Option<String> = redis::cmd("SET")
            .arg(key)
            .arg(value)
            .arg("NX")
            .arg("EX")
            .arg(ttl_secs.max(1))
            .query_async(&mut c)
            .await
            .map_err(|e| EphemeralError::Backend(e.to_string()))?;
        Ok(res.is_some())
    }

    async fn get_del(&self, key: &str) -> Result<Option<String>, EphemeralError> {
        let mut c = self.conn.clone();
        redis::cmd("GETDEL")
            .arg(key)
            .query_async(&mut c)
            .await
            .map_err(|e| EphemeralError::Backend(e.to_string()))
    }

    async fn del(&self, key: &str) -> Result<(), EphemeralError> {
        let mut c = self.conn.clone();
        let _: () = c
            .del(key)
            .await
            .map_err(|e| EphemeralError::Backend(e.to_string()))?;
        Ok(())
    }

    async fn incr_with_ttl(&self, key: &str, ttl_secs: u64) -> Result<u64, EphemeralError> {
        let mut c = self.conn.clone();
        let script = redis::Script::new(
            r"
            local v = redis.call('INCR', KEYS[1])
            if v == 1 then
                redis.call('EXPIRE', KEYS[1], ARGV[1])
            end
            return v
            ",
        );
        script
            .key(key)
            .arg(ttl_secs.max(1))
            .invoke_async(&mut c)
            .await
            .map_err(|e| EphemeralError::Backend(e.to_string()))
    }

    async fn ttl_secs(&self, key: &str) -> Result<Option<u64>, EphemeralError> {
        let mut c = self.conn.clone();
        let ttl: i64 = c
            .ttl(key)
            .await
            .map_err(|e| EphemeralError::Backend(e.to_string()))?;
        if ttl > 0 {
            Ok(Some(ttl as u64))
        } else {
            Ok(None)
        }
    }

    async fn ping(&self) -> Result<(), EphemeralError> {
        let mut c = self.conn.clone();
        let _: String = redis::cmd("PING")
            .query_async(&mut c)
            .await
            .map_err(|e| EphemeralError::Backend(e.to_string()))?;
        Ok(())
    }
}

#[derive(Debug, Clone)]
struct Entry {
    value: String,
    expires_at: DateTime<Utc>,
}

/// Thread-safe, atomic in-memory EphemeralStore for unit/integration tests and local development.
pub struct MemoryEphemeralStore {
    clock: Arc<dyn Clock>,
    data: RwLock<HashMap<String, Entry>>,
}

impl MemoryEphemeralStore {
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            data: RwLock::new(HashMap::new()),
        }
    }
}

#[async_trait]
impl EphemeralStore for MemoryEphemeralStore {
    async fn get(&self, key: &str) -> Result<Option<String>, EphemeralError> {
        let now = self.clock.now();
        let guard = self.data.read().await;
        Ok(guard
            .get(key)
            .filter(|e| e.expires_at > now)
            .map(|e| e.value.clone()))
    }

    async fn set_ex(&self, key: &str, value: &str, ttl_secs: u64) -> Result<(), EphemeralError> {
        let now = self.clock.now();
        let mut guard = self.data.write().await;
        guard.insert(
            key.to_string(),
            Entry {
                value: value.to_string(),
                expires_at: now + Duration::seconds(ttl_secs.max(1) as i64),
            },
        );
        Ok(())
    }

    async fn set_nx_ex(
        &self,
        key: &str,
        value: &str,
        ttl_secs: u64,
    ) -> Result<bool, EphemeralError> {
        let now = self.clock.now();
        let mut guard = self.data.write().await;
        if let Some(existing) = guard.get(key) {
            if existing.expires_at > now {
                return Ok(false);
            }
        }
        guard.insert(
            key.to_string(),
            Entry {
                value: value.to_string(),
                expires_at: now + Duration::seconds(ttl_secs.max(1) as i64),
            },
        );
        Ok(true)
    }

    async fn get_del(&self, key: &str) -> Result<Option<String>, EphemeralError> {
        let now = self.clock.now();
        let mut guard = self.data.write().await;
        Ok(guard
            .remove(key)
            .filter(|e| e.expires_at > now)
            .map(|e| e.value))
    }

    async fn del(&self, key: &str) -> Result<(), EphemeralError> {
        let mut guard = self.data.write().await;
        guard.remove(key);
        Ok(())
    }

    async fn incr_with_ttl(&self, key: &str, ttl_secs: u64) -> Result<u64, EphemeralError> {
        let now = self.clock.now();
        let mut guard = self.data.write().await;
        let next = match guard.get(key) {
            Some(e) if e.expires_at > now => {
                let current = e.value.parse::<u64>().unwrap_or(0) + 1;
                let exp = e.expires_at;
                guard.insert(
                    key.to_string(),
                    Entry {
                        value: current.to_string(),
                        expires_at: exp,
                    },
                );
                current
            }
            _ => {
                guard.insert(
                    key.to_string(),
                    Entry {
                        value: "1".to_string(),
                        expires_at: now + Duration::seconds(ttl_secs.max(1) as i64),
                    },
                );
                1
            }
        };
        Ok(next)
    }

    async fn ttl_secs(&self, key: &str) -> Result<Option<u64>, EphemeralError> {
        let now = self.clock.now();
        let guard = self.data.read().await;
        Ok(guard.get(key).and_then(|e| {
            let diff = (e.expires_at - now).num_seconds();
            if diff > 0 {
                Some(diff as u64)
            } else {
                None
            }
        }))
    }

    async fn ping(&self) -> Result<(), EphemeralError> {
        Ok(())
    }
}
