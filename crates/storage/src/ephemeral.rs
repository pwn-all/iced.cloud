use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use iced_core::Clock;
use redis::AsyncCommands;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use thiserror::Error;
use tokio::sync::RwLock;

#[derive(Debug, Error)]
pub enum EphemeralError {
    #[error("ephemeral store unavailable: {0}")]
    Backend(String),
    #[error("invalid ephemeral store input: {0}")]
    InvalidInput(String),
}

/// Validates that a cluster node identifier uses only canonical JSON-safe ASCII characters
/// so Lua `cjson.encode` and Rust `serde_json::to_string` produce byte-for-byte identical lease JSON.
pub fn is_valid_node_id(node_id: &str) -> bool {
    !node_id.is_empty()
        && node_id.len() <= 128
        && node_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
}

#[derive(Serialize)]
struct CanonicalHostLease<'a> {
    node_id: &'a str,
    generation: u64,
    host_peer_id: &'a str,
}

#[derive(Debug, Clone)]
pub struct AtomicHostClaim {
    pub state_key: String,
    pub gen_key: String,
    pub lease_key: String,
    pub expected_state: String,
    pub next_state: Option<(String, u64)>,
    pub node_id: String,
    pub host_peer_id: String,
    pub lease_ttl_secs: u64,
    pub gen_ttl_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AtomicHostClaimOutcome {
    Claimed {
        generation: u64,
        lease_json: String,
        previous_lease_json: Option<String>,
    },
    RoomMissing,
    StateConflict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerCasOutcome {
    Applied,
    StateConflict,
    NotFound,
    FencedOut,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerRemoveOutcome {
    Removed(Option<String>),
    FencedOut,
}

#[derive(Debug, Clone)]
pub struct AtomicAdmitKeys {
    pub room_state_key: String,
    pub host_lease_key: String,
    pub peers_zset_key: String,
    pub peer_data_hash_key: String,
    pub admit_token_key: String,
}

#[derive(Debug, Clone)]
pub struct AtomicAdmitParams {
    pub expected_room_id: String,
    pub expected_ip_hash: String,
    pub peer_node_id: String,
    pub max_peers: usize,
    pub peer_lease_ttl_ms: u64,
    pub collection_ttl_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AtomicAdmitOutcome {
    Admitted {
        admit_json: String,
        host_lease_json: String,
        peer_json: String,
    },
    RoomUnavailable,
    RoomFrozen,
    HostOffline,
    RoomFull,
    InvalidAdmission,
    ClientMismatch,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MinimalAdmitFields {
    room_id: String,
    peer_id: String,
    peer_name: String,
    client_ip_hash: String,
    browser_family: String,
    os_label: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FencedCasOutcome {
    /// Host lease matched, atomic operation completed cleanly.
    Applied,
    /// Host lease did not match `expected_lease` (superseded by a newer host) — caller must abort!
    FencedOut,
    /// Host lease matched, but `state_key` changed concurrently — caller should retry CAS!
    StateConflict,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MinimalRoomStateField {
    state: String,
    #[serde(default)]
    room_id: String,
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
    /// Atomically delete multiple keys in a single command; returns number of keys deleted.
    async fn del_many(&self, keys: &[&str]) -> Result<u64, EphemeralError>;
    /// Atomically push a payload onto a bounded short-lived mailbox list.
    /// Rejects new writes (`Ok(false)`) when `LLEN >= max_len` so previously accepted FIFO
    /// handshake messages are never silently dropped.
    async fn mailbox_push(
        &self,
        key: &str,
        payload: &str,
        max_len: usize,
        ttl_secs: u64,
    ) -> Result<bool, EphemeralError>;
    /// Atomically drain all buffered entries from a mailbox list in FIFO order (`LRANGE` + `DEL`).
    async fn mailbox_drain(&self, key: &str) -> Result<Vec<String>, EphemeralError>;
    /// Atomically enqueue a critical signaling message into a target replica's bounded durable outbox
    /// (`HSET` + `ZADD(now_ms + initial_retry_delay_ms)` + `EXPIRE`).
    /// Rejects (`Ok(false)`) when `HLEN >= max_len` so previously accepted messages are never dropped.
    #[allow(clippy::too_many_arguments)]
    async fn outbox_enqueue(
        &self,
        data_key: &str,
        pending_key: &str,
        msg_id: &str,
        payload: &str,
        max_len: usize,
        ttl_secs: u64,
        initial_retry_delay_ms: u64,
    ) -> Result<bool, EphemeralError>;
    /// Non-destructively claim due messages from a replica's durable outbox (`ZRANGEBYSCORE` / `ZRANGE`),
    /// advancing their next-retry score by `retry_backoff_ms` WITHOUT deleting them until `outbox_ack`.
    async fn outbox_claim_due(
        &self,
        data_key: &str,
        pending_key: &str,
        batch_size: usize,
        retry_backoff_ms: u64,
        force_all: bool,
    ) -> Result<Vec<(String, String)>, EphemeralError>;
    /// Explicitly acknowledge and remove a delivered message from the durable outbox (`ZREM` + `HDEL`).
    async fn outbox_ack(
        &self,
        data_key: &str,
        pending_key: &str,
        msg_id: &str,
    ) -> Result<bool, EphemeralError>;
    /// Atomically verify host lease ownership, delete the lease, AND CAS-update room state in ONE script.
    async fn atomic_fenced_release_and_cas(
        &self,
        lease_key: &str,
        state_key: &str,
        expected_lease: &str,
        expected_state: Option<&str>,
        next_state: Option<(&str, u64)>,
    ) -> Result<FencedCasOutcome, EphemeralError>;
    /// Atomically verify host lease ownership AND CAS-update room state while keeping the lease intact.
    async fn atomic_fenced_cas_while_holding_lease(
        &self,
        lease_key: &str,
        state_key: &str,
        expected_lease: &str,
        expected_state: &str,
        next_state: &str,
        ttl_secs: u64,
    ) -> Result<FencedCasOutcome, EphemeralError>;
    /// Atomically CAS-update `RoomRecord` for invitation rotation AND prune all non-approved peers
    /// from the room's ZSET and HASH in ONE single-slot `{room_uid}` Lua script.
    /// Returns `Some(evicted_peer_ids)` on swap, or `None` on CAS conflict.
    async fn atomic_rotate_room_and_prune(
        &self,
        state_key: &str,
        peers_zset_key: &str,
        peer_data_hash_key: &str,
        expected_state: &str,
        next_state: &str,
        ttl_secs: u64,
    ) -> Result<Option<Vec<String>>, EphemeralError>;
    /// Atomically increment a counter; sets TTL when created. Returns new count.
    async fn incr_with_ttl(&self, key: &str, ttl_secs: u64) -> Result<u64, EphemeralError>;
    /// Return remaining TTL in seconds if key exists.
    async fn ttl_secs(&self, key: &str) -> Result<Option<u64>, EphemeralError>;
    async fn ping(&self) -> Result<(), EphemeralError>;

    /// Atomically compare current value against `expected` (`None` means key must not exist)
    /// and write `new_value` with `ttl_secs`. Returns `true` if swapped.
    async fn compare_and_swap(
        &self,
        key: &str,
        expected: Option<&str>,
        new_value: &str,
        ttl_secs: u64,
    ) -> Result<bool, EphemeralError>;

    /// Atomically delete `key` ONLY if its current value equals `expected` (fenced delete).
    async fn compare_and_del(&self, key: &str, expected: &str) -> Result<bool, EphemeralError>;

    /// Atomically refresh TTL on `key` ONLY if its current value equals `expected` (fenced renew).
    /// NEVER rewrites the value itself.
    async fn compare_and_expire(
        &self,
        key: &str,
        expected: &str,
        ttl_secs: u64,
    ) -> Result<bool, EphemeralError>;

    /// Atomically refresh TTL on `lease_key` ONLY if `state_key` still exists AND `lease_key == expected_lease`,
    /// capping the renewed lease TTL by the remaining TTL of `state_key`.
    async fn compare_and_expire_if_present(
        &self,
        state_key: &str,
        lease_key: &str,
        expected_lease: &str,
        ttl_secs: u64,
    ) -> Result<bool, EphemeralError>;

    /// Atomically verify room state matches `expected_state`, optionally CAS-update room state,
    /// increment monotonic generation counter, and write canonical host lease JSON (capped by state TTL)
    /// in ONE atomic operation. Returns `RoomMissing` or `StateConflict` with zero side effects.
    async fn atomic_claim_host_lease(
        &self,
        claim: &AtomicHostClaim,
    ) -> Result<AtomicHostClaimOutcome, EphemeralError>;

    /// Atomically check room active + host lease live + peer limit (after pruning expired peers
    /// using store server time) + valid admission token BEFORE consuming the single-use admission
    /// token and inserting the peer.
    async fn atomic_admit_peer(
        &self,
        keys: &AtomicAdmitKeys,
        params: &AtomicAdmitParams,
    ) -> Result<AtomicAdmitOutcome, EphemeralError>;

    /// Renew a peer's expiry score in the peers ZSET ONLY if room state still exists AND the peer
    /// is currently live (using store server time), computing a monotonic deadline capped by room state TTL.
    async fn renew_peer_lease(
        &self,
        state_key: &str,
        peers_zset_key: &str,
        peer_data_hash_key: &str,
        peer_id: &str,
        lease_ttl_ms: u64,
        collection_ttl_secs: u64,
    ) -> Result<bool, EphemeralError>;

    /// Atomically read a single live peer record JSON using store server time (returns `None` if expired or missing).
    async fn get_live_peer(
        &self,
        peers_zset_key: &str,
        peer_data_hash_key: &str,
        peer_id: &str,
    ) -> Result<Option<String>, EphemeralError>;

    /// Atomically compare-and-swap a peer's JSON record inside the room peer HASH,
    /// succeeding ONLY if optional `host_fence` `(lease_key, expected_lease_json)` matches,
    /// the peer is still live (using store server time), and the current JSON equals `expected_json`.
    async fn cas_live_peer(
        &self,
        peers_zset_key: &str,
        peer_data_hash_key: &str,
        peer_id: &str,
        expected_json: &str,
        new_json: &str,
        host_fence: Option<(&str, &str)>,
    ) -> Result<PeerCasOutcome, EphemeralError>;

    /// Remove a peer from both ZSET and HASH (optionally fenced by exact host lease),
    /// returning its previous JSON if present or `FencedOut` if host ownership changed.
    async fn remove_peer(
        &self,
        peers_zset_key: &str,
        peer_data_hash_key: &str,
        peer_id: &str,
        host_fence: Option<(&str, &str)>,
    ) -> Result<PeerRemoveOutcome, EphemeralError>;

    /// Prune expired peers (using store server time) from both ZSET and HASH and return all live `(peer_id, json)` entries.
    async fn list_live_peers(
        &self,
        peers_zset_key: &str,
        peer_data_hash_key: &str,
    ) -> Result<Vec<(String, String)>, EphemeralError>;
}

/// Production Valkey / Redis implementation using `redis::aio::ConnectionManager` and atomic Lua scripts.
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

    async fn del_many(&self, keys: &[&str]) -> Result<u64, EphemeralError> {
        if keys.is_empty() {
            return Ok(0);
        }
        let mut c = self.conn.clone();
        let mut cmd = redis::cmd("DEL");
        for k in keys {
            cmd.arg(*k);
        }
        let deleted: u64 = cmd
            .query_async(&mut c)
            .await
            .map_err(|e| EphemeralError::Backend(e.to_string()))?;
        Ok(deleted)
    }

    async fn mailbox_push(
        &self,
        key: &str,
        payload: &str,
        max_len: usize,
        ttl_secs: u64,
    ) -> Result<bool, EphemeralError> {
        let mut c = self.conn.clone();
        let script = redis::Script::new(
            r"
            local max_len = tonumber(ARGV[2])
            if redis.call('LLEN', KEYS[1]) >= max_len then
                return 0
            end
            redis.call('RPUSH', KEYS[1], ARGV[1])
            redis.call('EXPIRE', KEYS[1], tonumber(ARGV[3]))
            return 1
            ",
        );
        let pushed: i64 = script
            .key(key)
            .arg(payload)
            .arg(max_len.max(1))
            .arg(ttl_secs.max(1))
            .invoke_async(&mut c)
            .await
            .map_err(|e| EphemeralError::Backend(e.to_string()))?;
        Ok(pushed == 1)
    }

    async fn mailbox_drain(&self, key: &str) -> Result<Vec<String>, EphemeralError> {
        let mut c = self.conn.clone();
        let script = redis::Script::new(
            r"
            local items = redis.call('LRANGE', KEYS[1], 0, -1)
            if #items > 0 then
                redis.call('DEL', KEYS[1])
            end
            return items
            ",
        );
        script
            .key(key)
            .invoke_async(&mut c)
            .await
            .map_err(|e| EphemeralError::Backend(e.to_string()))
    }

    async fn outbox_enqueue(
        &self,
        data_key: &str,
        pending_key: &str,
        msg_id: &str,
        payload: &str,
        max_len: usize,
        ttl_secs: u64,
        initial_retry_delay_ms: u64,
    ) -> Result<bool, EphemeralError> {
        let mut c = self.conn.clone();
        let script = redis::Script::new(
            r"
            local max_len = tonumber(ARGV[3])
            if redis.call('HEXISTS', KEYS[1], ARGV[1]) == 0 and redis.call('HLEN', KEYS[1]) >= max_len then
                return 0
            end
            local t = redis.call('TIME')
            local now_ms = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
            local due_ms = now_ms + tonumber(ARGV[5])
            redis.call('HSET', KEYS[1], ARGV[1], ARGV[2])
            redis.call('ZADD', KEYS[2], due_ms, ARGV[1])
            local ttl = tonumber(ARGV[4])
            redis.call('EXPIRE', KEYS[1], ttl)
            redis.call('EXPIRE', KEYS[2], ttl)
            return 1
            ",
        );
        let ok: i64 = script
            .key(data_key)
            .key(pending_key)
            .arg(msg_id)
            .arg(payload)
            .arg(max_len.max(1))
            .arg(ttl_secs.max(1))
            .arg(initial_retry_delay_ms)
            .invoke_async(&mut c)
            .await
            .map_err(|e| EphemeralError::Backend(e.to_string()))?;
        Ok(ok == 1)
    }

    async fn outbox_claim_due(
        &self,
        data_key: &str,
        pending_key: &str,
        batch_size: usize,
        retry_backoff_ms: u64,
        force_all: bool,
    ) -> Result<Vec<(String, String)>, EphemeralError> {
        let mut c = self.conn.clone();
        let script = redis::Script::new(
            r"
            local t = redis.call('TIME')
            local now_ms = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
            local limit = tonumber(ARGV[1])
            local backoff = tonumber(ARGV[2])
            local force_all = ARGV[3] == '1'
            local ids
            if force_all then
                ids = redis.call('ZRANGE', KEYS[2], 0, limit - 1)
            else
                ids = redis.call('ZRANGEBYSCORE', KEYS[2], '-inf', now_ms, 'LIMIT', 0, limit)
            end
            local out = {}
            local next_due = now_ms + backoff
            for i = 1, #ids do
                local id = ids[i]
                local val = redis.call('HGET', KEYS[1], id)
                if val == false then
                    redis.call('ZREM', KEYS[2], id)
                else
                    redis.call('ZADD', KEYS[2], 'XX', next_due, id)
                    table.insert(out, id)
                    table.insert(out, val)
                end
            end
            return out
            ",
        );
        let flat: Vec<String> = script
            .key(data_key)
            .key(pending_key)
            .arg(batch_size.max(1))
            .arg(retry_backoff_ms.max(100))
            .arg(if force_all { "1" } else { "0" })
            .invoke_async(&mut c)
            .await
            .map_err(|e| EphemeralError::Backend(e.to_string()))?;
        let mut items = Vec::with_capacity(flat.len() / 2);
        let mut iter = flat.into_iter();
        while let (Some(id), Some(payload)) = (iter.next(), iter.next()) {
            items.push((id, payload));
        }
        Ok(items)
    }

    async fn outbox_ack(
        &self,
        data_key: &str,
        pending_key: &str,
        msg_id: &str,
    ) -> Result<bool, EphemeralError> {
        let mut c = self.conn.clone();
        let script = redis::Script::new(
            r"
            local r1 = redis.call('ZREM', KEYS[2], ARGV[1])
            local r2 = redis.call('HDEL', KEYS[1], ARGV[1])
            if r1 > 0 or r2 > 0 then
                return 1
            end
            return 0
            ",
        );
        let removed: i64 = script
            .key(data_key)
            .key(pending_key)
            .arg(msg_id)
            .invoke_async(&mut c)
            .await
            .map_err(|e| EphemeralError::Backend(e.to_string()))?;
        Ok(removed == 1)
    }

    async fn atomic_fenced_release_and_cas(
        &self,
        lease_key: &str,
        state_key: &str,
        expected_lease: &str,
        expected_state: Option<&str>,
        next_state: Option<(&str, u64)>,
    ) -> Result<FencedCasOutcome, EphemeralError> {
        let mut c = self.conn.clone();
        let script = redis::Script::new(
            r"
            local cur_lease = redis.call('GET', KEYS[1])
            if cur_lease ~= ARGV[1] then
                return -1
            end
            local has_state = ARGV[2]
            if has_state == '1' then
                local cur_state = redis.call('GET', KEYS[2])
                if cur_state ~= ARGV[3] then
                    return 0
                end
                redis.call('SET', KEYS[2], ARGV[4], 'EX', tonumber(ARGV[5]))
            end
            redis.call('DEL', KEYS[1])
            return 1
            ",
        );
        let (has_state, exp_s, next_s, next_ttl) = match (expected_state, next_state) {
            (Some(e), Some((n, ttl))) => ("1", e, n, ttl.max(1)),
            _ => ("0", "", "", 1),
        };
        let code: i64 = script
            .key(lease_key)
            .key(state_key)
            .arg(expected_lease)
            .arg(has_state)
            .arg(exp_s)
            .arg(next_s)
            .arg(next_ttl)
            .invoke_async(&mut c)
            .await
            .map_err(|e| EphemeralError::Backend(e.to_string()))?;
        Ok(match code {
            1 => FencedCasOutcome::Applied,
            -1 => FencedCasOutcome::FencedOut,
            _ => FencedCasOutcome::StateConflict,
        })
    }

    async fn atomic_fenced_cas_while_holding_lease(
        &self,
        lease_key: &str,
        state_key: &str,
        expected_lease: &str,
        expected_state: &str,
        next_state: &str,
        ttl_secs: u64,
    ) -> Result<FencedCasOutcome, EphemeralError> {
        let mut c = self.conn.clone();
        let script = redis::Script::new(
            r"
            local cur_lease = redis.call('GET', KEYS[1])
            if cur_lease ~= ARGV[1] then
                return -1
            end
            local cur_state = redis.call('GET', KEYS[2])
            if cur_state ~= ARGV[2] then
                return 0
            end
            redis.call('SET', KEYS[2], ARGV[3], 'EX', tonumber(ARGV[4]))
            return 1
            ",
        );
        let code: i64 = script
            .key(lease_key)
            .key(state_key)
            .arg(expected_lease)
            .arg(expected_state)
            .arg(next_state)
            .arg(ttl_secs.max(1))
            .invoke_async(&mut c)
            .await
            .map_err(|e| EphemeralError::Backend(e.to_string()))?;
        Ok(match code {
            1 => FencedCasOutcome::Applied,
            -1 => FencedCasOutcome::FencedOut,
            _ => FencedCasOutcome::StateConflict,
        })
    }

    async fn atomic_rotate_room_and_prune(
        &self,
        state_key: &str,
        peers_zset_key: &str,
        peer_data_hash_key: &str,
        expected_state: &str,
        next_state: &str,
        ttl_secs: u64,
    ) -> Result<Option<Vec<String>>, EphemeralError> {
        let mut c = self.conn.clone();
        let script = redis::Script::new(
            r"
            local cur = redis.call('GET', KEYS[1])
            if cur ~= ARGV[1] then
                return {'CONFLICT'}
            end
            redis.call('SET', KEYS[1], ARGV[2], 'EX', tonumber(ARGV[3]))
            local all_peers = redis.call('HGETALL', KEYS[3])
            local evicted = {'OK'}
            for i = 1, #all_peers, 2 do
                local pid = all_peers[i]
                local pjson = all_peers[i + 1]
                local ok_p, p = pcall(cjson.decode, pjson)
                if not ok_p or type(p) ~= 'table' or p.stage ~= 'approved' then
                    redis.call('ZREM', KEYS[2], pid)
                    redis.call('HDEL', KEYS[3], pid)
                    table.insert(evicted, pid)
                end
            end
            return evicted
            ",
        );
        let res: Vec<String> = script
            .key(state_key)
            .key(peers_zset_key)
            .key(peer_data_hash_key)
            .arg(expected_state)
            .arg(next_state)
            .arg(ttl_secs.max(1))
            .invoke_async(&mut c)
            .await
            .map_err(|e| EphemeralError::Backend(e.to_string()))?;
        if res.first().map(String::as_str) == Some("OK") {
            Ok(Some(res.into_iter().skip(1).collect()))
        } else {
            Ok(None)
        }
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

    async fn compare_and_swap(
        &self,
        key: &str,
        expected: Option<&str>,
        new_value: &str,
        ttl_secs: u64,
    ) -> Result<bool, EphemeralError> {
        let mut c = self.conn.clone();
        let script = redis::Script::new(
            r"
            local cur = redis.call('GET', KEYS[1])
            local expect_exists = ARGV[1]
            if expect_exists == '0' then
                if cur ~= false then
                    return 0
                end
            else
                if cur ~= ARGV[2] then
                    return 0
                end
            end
            redis.call('SET', KEYS[1], ARGV[3], 'EX', tonumber(ARGV[4]))
            return 1
            ",
        );
        let (flag, exp_str) = match expected {
            Some(v) => ("1", v),
            None => ("0", ""),
        };
        let swapped: i64 = script
            .key(key)
            .arg(flag)
            .arg(exp_str)
            .arg(new_value)
            .arg(ttl_secs.max(1))
            .invoke_async(&mut c)
            .await
            .map_err(|e| EphemeralError::Backend(e.to_string()))?;
        Ok(swapped == 1)
    }

    async fn compare_and_del(&self, key: &str, expected: &str) -> Result<bool, EphemeralError> {
        let mut c = self.conn.clone();
        let script = redis::Script::new(
            r"
            local cur = redis.call('GET', KEYS[1])
            if cur == ARGV[1] then
                redis.call('DEL', KEYS[1])
                return 1
            end
            return 0
            ",
        );
        let deleted: i64 = script
            .key(key)
            .arg(expected)
            .invoke_async(&mut c)
            .await
            .map_err(|e| EphemeralError::Backend(e.to_string()))?;
        Ok(deleted == 1)
    }

    async fn compare_and_expire(
        &self,
        key: &str,
        expected: &str,
        ttl_secs: u64,
    ) -> Result<bool, EphemeralError> {
        let mut c = self.conn.clone();
        let script = redis::Script::new(
            r"
            local cur = redis.call('GET', KEYS[1])
            if cur == ARGV[1] then
                redis.call('EXPIRE', KEYS[1], tonumber(ARGV[2]))
                return 1
            end
            return 0
            ",
        );
        let renewed: i64 = script
            .key(key)
            .arg(expected)
            .arg(ttl_secs.max(1))
            .invoke_async(&mut c)
            .await
            .map_err(|e| EphemeralError::Backend(e.to_string()))?;
        Ok(renewed == 1)
    }

    async fn compare_and_expire_if_present(
        &self,
        state_key: &str,
        lease_key: &str,
        expected_lease: &str,
        ttl_secs: u64,
    ) -> Result<bool, EphemeralError> {
        let mut c = self.conn.clone();
        let script = redis::Script::new(
            r"
            local state_pttl = redis.call('PTTL', KEYS[1])
            if state_pttl <= 0 then
                return 0
            end
            local cur = redis.call('GET', KEYS[2])
            if cur ~= ARGV[1] then
                return 0
            end
            local want_ms = tonumber(ARGV[2]) * 1000
            if want_ms > state_pttl then
                want_ms = state_pttl
            end
            if want_ms < 1 then
                return 0
            end
            redis.call('PEXPIRE', KEYS[2], want_ms)
            return 1
            ",
        );
        let renewed: i64 = script
            .key(state_key)
            .key(lease_key)
            .arg(expected_lease)
            .arg(ttl_secs.max(1))
            .invoke_async(&mut c)
            .await
            .map_err(|e| EphemeralError::Backend(e.to_string()))?;
        Ok(renewed == 1)
    }

    async fn atomic_claim_host_lease(
        &self,
        claim: &AtomicHostClaim,
    ) -> Result<AtomicHostClaimOutcome, EphemeralError> {
        if !is_valid_node_id(&claim.node_id) {
            return Err(EphemeralError::InvalidInput(
                "node_id contains non-canonical JSON characters".into(),
            ));
        }
        let mut c = self.conn.clone();
        let script = redis::Script::new(
            r#"
            local cur_state = redis.call('GET', KEYS[1])
            if cur_state == false then
                return {'ROOM_MISSING'}
            end
            if cur_state ~= ARGV[1] then
                return {'STATE_CONFLICT'}
            end
            local state_pttl = redis.call('PTTL', KEYS[1])
            if ARGV[2] == '1' then
                local next_ttl = tonumber(ARGV[4])
                redis.call('SET', KEYS[1], ARGV[3], 'EX', next_ttl)
                state_pttl = next_ttl * 1000
            elseif state_pttl <= 0 then
                return {'ROOM_MISSING'}
            end
            local prev = redis.call('GET', KEYS[3])
            local gen = redis.call('INCR', KEYS[2])
            redis.call('EXPIRE', KEYS[2], tonumber(ARGV[8]))
            local lease_json = '{"node_id":' .. cjson.encode(ARGV[5]) .. ',"generation":' .. tostring(gen) .. ',"host_peer_id":' .. cjson.encode(ARGV[6]) .. '}'
            local lease_ttl_ms = tonumber(ARGV[7]) * 1000
            if state_pttl > 0 and lease_ttl_ms > state_pttl then
                lease_ttl_ms = state_pttl
            end
            if lease_ttl_ms < 1 then
                lease_ttl_ms = 1
            end
            redis.call('SET', KEYS[3], lease_json, 'PX', lease_ttl_ms)
            if prev == false then
                return {'CLAIMED', tostring(gen), lease_json, ''}
            else
                return {'CLAIMED', tostring(gen), lease_json, prev}
            end
            "#,
        );
        let (has_next, next_s, next_ttl) = match &claim.next_state {
            Some((s, ttl)) => ("1", s.as_str(), (*ttl).max(1)),
            None => ("0", "", 1),
        };
        let res: Vec<String> = script
            .key(&claim.state_key)
            .key(&claim.gen_key)
            .key(&claim.lease_key)
            .arg(&claim.expected_state)
            .arg(has_next)
            .arg(next_s)
            .arg(next_ttl)
            .arg(&claim.node_id)
            .arg(&claim.host_peer_id)
            .arg(claim.lease_ttl_secs.max(1))
            .arg(claim.gen_ttl_secs.max(1))
            .invoke_async(&mut c)
            .await
            .map_err(|e| EphemeralError::Backend(e.to_string()))?;

        match res.first().map(String::as_str) {
            Some("CLAIMED") if res.len() >= 4 => {
                let generation = res[1]
                    .parse::<u64>()
                    .map_err(|_| EphemeralError::Backend("invalid generation reply".into()))?;
                let lease_json = res[2].clone();
                let previous_lease_json = Some(res[3].clone()).filter(|s| !s.is_empty());
                Ok(AtomicHostClaimOutcome::Claimed {
                    generation,
                    lease_json,
                    previous_lease_json,
                })
            }
            Some("STATE_CONFLICT") => Ok(AtomicHostClaimOutcome::StateConflict),
            _ => Ok(AtomicHostClaimOutcome::RoomMissing),
        }
    }

    async fn atomic_admit_peer(
        &self,
        keys: &AtomicAdmitKeys,
        params: &AtomicAdmitParams,
    ) -> Result<AtomicAdmitOutcome, EphemeralError> {
        let mut c = self.conn.clone();
        let script = redis::Script::new(
            r"
            local room_raw = redis.call('GET', KEYS[1])
            if room_raw == false then
                return {'ROOM_UNAVAILABLE'}
            end
            local state_pttl = redis.call('PTTL', KEYS[1])
            if state_pttl <= 0 then
                return {'ROOM_UNAVAILABLE'}
            end
            local ok_room, room = pcall(cjson.decode, room_raw)
            if not ok_room or type(room) ~= 'table' then
                return {'ROOM_UNAVAILABLE'}
            end
            if room.state == 'frozen' then
                return {'ROOM_FROZEN'}
            end
            if room.state == 'closed' or room.state == 'expired' then
                return {'ROOM_UNAVAILABLE'}
            end
            if room.room_id ~= ARGV[1] then
                return {'ROOM_UNAVAILABLE'}
            end

            local lease_raw = redis.call('GET', KEYS[2])
            if lease_raw == false then
                return {'HOST_OFFLINE'}
            end

            local t = redis.call('TIME')
            local now_ms = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
            local expired = redis.call('ZRANGEBYSCORE', KEYS[3], '-inf', now_ms)
            if #expired > 0 then
                redis.call('ZREMRANGEBYSCORE', KEYS[3], '-inf', now_ms)
                redis.call('HDEL', KEYS[4], unpack(expired))
            end

            local count = redis.call('ZCARD', KEYS[3])
            if count >= tonumber(ARGV[4]) then
                return {'ROOM_FULL'}
            end

            local admit_raw = redis.call('GET', KEYS[5])
            if admit_raw == false then
                return {'INVALID_ADMISSION'}
            end
            local ok_adm, adm = pcall(cjson.decode, admit_raw)
            if not ok_adm or type(adm) ~= 'table' then
                return {'INVALID_ADMISSION'}
            end
            if adm.room_id ~= ARGV[1] then
                return {'INVALID_ADMISSION'}
            end
            if adm.client_ip_hash ~= ARGV[2] then
                return {'CLIENT_MISMATCH'}
            end

            -- All preconditions satisfied: consume single-use admission token & reserve peer seat atomically!
            redis.call('DEL', KEYS[5])
            local peer_obj = {
                peer_id = adm.peer_id,
                node_id = ARGV[3],
                ip_hash = ARGV[2],
                peer_name = adm.peer_name,
                browser_family = adm.browser_family,
                os_label = adm.os_label,
                stage = 'authenticating',
                sas_code = cjson.null,
                sent_hello = false,
                sent_confirm = false,
                sent_resume_proof = false
            }
            local peer_json = cjson.encode(peer_obj)
            local lease_ms = tonumber(ARGV[5])
            if lease_ms > state_pttl then
                lease_ms = state_pttl
            end
            if lease_ms < 1 then
                lease_ms = 1
            end
            local expires_at_ms = now_ms + lease_ms
            redis.call('HSET', KEYS[4], adm.peer_id, peer_json)
            redis.call('ZADD', KEYS[3], expires_at_ms, adm.peer_id)
            local col_ttl_ms = tonumber(ARGV[6]) * 1000
            if col_ttl_ms > state_pttl then
                col_ttl_ms = state_pttl
            end
            if col_ttl_ms < 1000 then
                col_ttl_ms = 1000
            end
            redis.call('PEXPIRE', KEYS[3], col_ttl_ms)
            redis.call('PEXPIRE', KEYS[4], col_ttl_ms)
            return {'ADMITTED', admit_raw, lease_raw, peer_json}
            ",
        );
        let res: Vec<String> = script
            .key(&keys.room_state_key)
            .key(&keys.host_lease_key)
            .key(&keys.peers_zset_key)
            .key(&keys.peer_data_hash_key)
            .key(&keys.admit_token_key)
            .arg(&params.expected_room_id)
            .arg(&params.expected_ip_hash)
            .arg(&params.peer_node_id)
            .arg(params.max_peers)
            .arg(params.peer_lease_ttl_ms.max(1000))
            .arg(params.collection_ttl_secs.max(1))
            .invoke_async(&mut c)
            .await
            .map_err(|e| EphemeralError::Backend(e.to_string()))?;

        match res.first().map(String::as_str) {
            Some("ADMITTED") if res.len() >= 4 => Ok(AtomicAdmitOutcome::Admitted {
                admit_json: res[1].clone(),
                host_lease_json: res[2].clone(),
                peer_json: res[3].clone(),
            }),
            Some("ROOM_FROZEN") => Ok(AtomicAdmitOutcome::RoomFrozen),
            Some("HOST_OFFLINE") => Ok(AtomicAdmitOutcome::HostOffline),
            Some("ROOM_FULL") => Ok(AtomicAdmitOutcome::RoomFull),
            Some("INVALID_ADMISSION") => Ok(AtomicAdmitOutcome::InvalidAdmission),
            Some("CLIENT_MISMATCH") => Ok(AtomicAdmitOutcome::ClientMismatch),
            _ => Ok(AtomicAdmitOutcome::RoomUnavailable),
        }
    }

    async fn renew_peer_lease(
        &self,
        state_key: &str,
        peers_zset_key: &str,
        peer_data_hash_key: &str,
        peer_id: &str,
        lease_ttl_ms: u64,
        collection_ttl_secs: u64,
    ) -> Result<bool, EphemeralError> {
        let mut c = self.conn.clone();
        let script = redis::Script::new(
            r"
            local state_pttl = redis.call('PTTL', KEYS[1])
            if state_pttl <= 0 then
                return 0
            end
            local t = redis.call('TIME')
            local now_ms = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
            local score = redis.call('ZSCORE', KEYS[2], ARGV[1])
            if score == false then
                return 0
            end
            local cur_score = tonumber(score)
            if cur_score <= now_ms or redis.call('HEXISTS', KEYS[3], ARGV[1]) == 0 then
                redis.call('ZREM', KEYS[2], ARGV[1])
                redis.call('HDEL', KEYS[3], ARGV[1])
                return 0
            end
            local want_ms = tonumber(ARGV[2])
            if want_ms > state_pttl then
                want_ms = state_pttl
            end
            local proposed = now_ms + want_ms
            local max_allowed = now_ms + state_pttl
            local next_score = cur_score
            if proposed > next_score then
                next_score = proposed
            end
            if next_score > max_allowed then
                next_score = max_allowed
            end
            if next_score <= now_ms then
                return 0
            end
            redis.call('ZADD', KEYS[2], 'XX', next_score, ARGV[1])
            local col_ttl_ms = tonumber(ARGV[3]) * 1000
            if col_ttl_ms > state_pttl then
                col_ttl_ms = state_pttl
            end
            if col_ttl_ms < 1000 then
                col_ttl_ms = 1000
            end
            redis.call('PEXPIRE', KEYS[2], col_ttl_ms)
            redis.call('PEXPIRE', KEYS[3], col_ttl_ms)
            return 1
            ",
        );
        let ok: i64 = script
            .key(state_key)
            .key(peers_zset_key)
            .key(peer_data_hash_key)
            .arg(peer_id)
            .arg(lease_ttl_ms.max(1000))
            .arg(collection_ttl_secs.max(1))
            .invoke_async(&mut c)
            .await
            .map_err(|e| EphemeralError::Backend(e.to_string()))?;
        Ok(ok == 1)
    }

    async fn get_live_peer(
        &self,
        peers_zset_key: &str,
        peer_data_hash_key: &str,
        peer_id: &str,
    ) -> Result<Option<String>, EphemeralError> {
        let mut c = self.conn.clone();
        let script = redis::Script::new(
            r"
            local t = redis.call('TIME')
            local now_ms = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
            local score = redis.call('ZSCORE', KEYS[1], ARGV[1])
            if score == false then
                return false
            end
            if tonumber(score) <= now_ms then
                redis.call('ZREM', KEYS[1], ARGV[1])
                redis.call('HDEL', KEYS[2], ARGV[1])
                return false
            end
            return redis.call('HGET', KEYS[2], ARGV[1])
            ",
        );
        script
            .key(peers_zset_key)
            .key(peer_data_hash_key)
            .arg(peer_id)
            .invoke_async(&mut c)
            .await
            .map_err(|e| EphemeralError::Backend(e.to_string()))
    }

    async fn cas_live_peer(
        &self,
        peers_zset_key: &str,
        peer_data_hash_key: &str,
        peer_id: &str,
        expected_json: &str,
        new_json: &str,
        host_fence: Option<(&str, &str)>,
    ) -> Result<PeerCasOutcome, EphemeralError> {
        let mut c = self.conn.clone();
        let script = redis::Script::new(
            r"
            if ARGV[4] == '1' then
                local cur_lease = redis.call('GET', KEYS[3])
                if cur_lease ~= ARGV[5] then
                    return -2
                end
            end
            local t = redis.call('TIME')
            local now_ms = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
            local score = redis.call('ZSCORE', KEYS[1], ARGV[1])
            if score == false or tonumber(score) <= now_ms then
                return -1
            end
            local cur = redis.call('HGET', KEYS[2], ARGV[1])
            if cur == false then
                return -1
            end
            if cur ~= ARGV[2] then
                return 0
            end
            redis.call('HSET', KEYS[2], ARGV[1], ARGV[3])
            return 1
            ",
        );
        let (has_fence, lease_key, expected_lease) = match host_fence {
            Some((lk, el)) => ("1", lk, el),
            None => ("0", peers_zset_key, ""),
        };
        let code: i64 = script
            .key(peers_zset_key)
            .key(peer_data_hash_key)
            .key(lease_key)
            .arg(peer_id)
            .arg(expected_json)
            .arg(new_json)
            .arg(has_fence)
            .arg(expected_lease)
            .invoke_async(&mut c)
            .await
            .map_err(|e| EphemeralError::Backend(e.to_string()))?;
        Ok(match code {
            1 => PeerCasOutcome::Applied,
            -2 => PeerCasOutcome::FencedOut,
            -1 => PeerCasOutcome::NotFound,
            _ => PeerCasOutcome::StateConflict,
        })
    }

    async fn remove_peer(
        &self,
        peers_zset_key: &str,
        peer_data_hash_key: &str,
        peer_id: &str,
        host_fence: Option<(&str, &str)>,
    ) -> Result<PeerRemoveOutcome, EphemeralError> {
        let mut c = self.conn.clone();
        let script = redis::Script::new(
            r"
            if ARGV[2] == '1' then
                local cur_lease = redis.call('GET', KEYS[3])
                if cur_lease ~= ARGV[3] then
                    return {'FENCED_OUT'}
                end
            end
            local prev = redis.call('HGET', KEYS[2], ARGV[1])
            redis.call('ZREM', KEYS[1], ARGV[1])
            redis.call('HDEL', KEYS[2], ARGV[1])
            if prev == false then
                return {'REMOVED', ''}
            end
            return {'REMOVED', prev}
            ",
        );
        let (has_fence, lease_key, expected_lease) = match host_fence {
            Some((lk, el)) => ("1", lk, el),
            None => ("0", peers_zset_key, ""),
        };
        let res: Vec<String> = script
            .key(peers_zset_key)
            .key(peer_data_hash_key)
            .key(lease_key)
            .arg(peer_id)
            .arg(has_fence)
            .arg(expected_lease)
            .invoke_async(&mut c)
            .await
            .map_err(|e| EphemeralError::Backend(e.to_string()))?;
        match res.first().map(String::as_str) {
            Some("FENCED_OUT") => Ok(PeerRemoveOutcome::FencedOut),
            _ => Ok(PeerRemoveOutcome::Removed(
                res.get(1).filter(|s| !s.is_empty()).cloned(),
            )),
        }
    }

    async fn list_live_peers(
        &self,
        peers_zset_key: &str,
        peer_data_hash_key: &str,
    ) -> Result<Vec<(String, String)>, EphemeralError> {
        let mut c = self.conn.clone();
        let script = redis::Script::new(
            r"
            local t = redis.call('TIME')
            local now_ms = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
            local expired = redis.call('ZRANGEBYSCORE', KEYS[1], '-inf', now_ms)
            if #expired > 0 then
                redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now_ms)
                redis.call('HDEL', KEYS[2], unpack(expired))
            end
            local live = redis.call('ZRANGE', KEYS[1], 0, -1)
            local out = {}
            for i = 1, #live do
                local pid = live[i]
                local val = redis.call('HGET', KEYS[2], pid)
                if val ~= false then
                    table.insert(out, pid)
                    table.insert(out, val)
                end
            end
            return out
            ",
        );
        let flat: Vec<String> = script
            .key(peers_zset_key)
            .key(peer_data_hash_key)
            .invoke_async(&mut c)
            .await
            .map_err(|e| EphemeralError::Backend(e.to_string()))?;
        let mut pairs = Vec::with_capacity(flat.len() / 2);
        let mut iter = flat.into_iter();
        while let (Some(pid), Some(val)) = (iter.next(), iter.next()) {
            pairs.push((pid, val));
        }
        Ok(pairs)
    }
}

#[derive(Debug, Clone)]
struct Entry {
    value: String,
    expires_at: DateTime<Utc>,
}

#[derive(Debug, Default)]
struct MemoryInner {
    kv: HashMap<String, Entry>,
    zsets: HashMap<String, (HashMap<String, i64>, DateTime<Utc>)>,
    hashes: HashMap<String, (HashMap<String, String>, DateTime<Utc>)>,
    lists: HashMap<String, (Vec<String>, DateTime<Utc>)>,
}

/// Thread-safe, atomic in-memory EphemeralStore mirroring all Valkey Lua semantics
/// for deterministic single-node and multi-replica unit/integration tests.
pub struct MemoryEphemeralStore {
    clock: Arc<dyn Clock>,
    inner: RwLock<MemoryInner>,
}

impl MemoryEphemeralStore {
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            inner: RwLock::new(MemoryInner::default()),
        }
    }

    /// Free what has expired. Valkey does this itself; reads here only skip such entries.
    pub async fn remove_expired(&self) {
        let now = self.clock.now();
        let mut guard = self.inner.write().await;
        guard.kv.retain(|_, e| e.expires_at > now);
        guard.zsets.retain(|_, (_, exp)| *exp > now);
        guard.hashes.retain(|_, (_, exp)| *exp > now);
        guard.lists.retain(|_, (_, exp)| *exp > now);
    }
}

#[async_trait]
impl EphemeralStore for MemoryEphemeralStore {
    async fn get(&self, key: &str) -> Result<Option<String>, EphemeralError> {
        let now = self.clock.now();
        let guard = self.inner.read().await;
        Ok(guard
            .kv
            .get(key)
            .filter(|e| e.expires_at > now)
            .map(|e| e.value.clone()))
    }

    async fn set_ex(&self, key: &str, value: &str, ttl_secs: u64) -> Result<(), EphemeralError> {
        let now = self.clock.now();
        let mut guard = self.inner.write().await;
        guard.kv.insert(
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
        let mut guard = self.inner.write().await;
        if let Some(existing) = guard.kv.get(key) {
            if existing.expires_at > now {
                return Ok(false);
            }
        }
        guard.kv.insert(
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
        let mut guard = self.inner.write().await;
        Ok(guard
            .kv
            .remove(key)
            .filter(|e| e.expires_at > now)
            .map(|e| e.value))
    }

    async fn del(&self, key: &str) -> Result<(), EphemeralError> {
        let mut guard = self.inner.write().await;
        guard.kv.remove(key);
        guard.zsets.remove(key);
        guard.hashes.remove(key);
        guard.lists.remove(key);
        Ok(())
    }

    async fn del_many(&self, keys: &[&str]) -> Result<u64, EphemeralError> {
        let mut guard = self.inner.write().await;
        let mut deleted = 0u64;
        for k in keys {
            let mut hit = false;
            if guard.kv.remove(*k).is_some() {
                hit = true;
            }
            if guard.zsets.remove(*k).is_some() {
                hit = true;
            }
            if guard.hashes.remove(*k).is_some() {
                hit = true;
            }
            if guard.lists.remove(*k).is_some() {
                hit = true;
            }
            if hit {
                deleted += 1;
            }
        }
        Ok(deleted)
    }

    async fn mailbox_push(
        &self,
        key: &str,
        payload: &str,
        max_len: usize,
        ttl_secs: u64,
    ) -> Result<bool, EphemeralError> {
        let now = self.clock.now();
        let exp = now + Duration::seconds(ttl_secs.max(1) as i64);
        let mut guard = self.inner.write().await;
        let entry = guard
            .lists
            .entry(key.to_string())
            .or_insert_with(|| (Vec::new(), exp));
        if entry.1 <= now {
            entry.0.clear();
        }
        let cap = max_len.max(1);
        if entry.0.len() >= cap {
            return Ok(false);
        }
        entry.0.push(payload.to_string());
        entry.1 = exp;
        Ok(true)
    }

    async fn mailbox_drain(&self, key: &str) -> Result<Vec<String>, EphemeralError> {
        let now = self.clock.now();
        let mut guard = self.inner.write().await;
        Ok(guard
            .lists
            .remove(key)
            .filter(|(_, exp)| *exp > now)
            .map(|(items, _)| items)
            .unwrap_or_default())
    }

    async fn outbox_enqueue(
        &self,
        data_key: &str,
        pending_key: &str,
        msg_id: &str,
        payload: &str,
        max_len: usize,
        ttl_secs: u64,
        initial_retry_delay_ms: u64,
    ) -> Result<bool, EphemeralError> {
        let now = self.clock.now();
        let now_ms = now.timestamp_millis();
        let exp = now + Duration::seconds(ttl_secs.max(1) as i64);
        let cap = max_len.max(1);
        let mut guard = self.inner.write().await;

        let already_exists = guard
            .hashes
            .get(data_key)
            .filter(|(_, e)| *e > now)
            .map(|(m, _)| m.contains_key(msg_id))
            .unwrap_or(false);
        let cur_len = guard
            .hashes
            .get(data_key)
            .filter(|(_, e)| *e > now)
            .map(|(m, _)| m.len())
            .unwrap_or(0);
        if !already_exists && cur_len >= cap {
            return Ok(false);
        }

        let hentry = guard
            .hashes
            .entry(data_key.to_string())
            .or_insert_with(|| (HashMap::new(), exp));
        if hentry.1 <= now {
            hentry.0.clear();
        }
        hentry.0.insert(msg_id.to_string(), payload.to_string());
        hentry.1 = exp;

        let zentry = guard
            .zsets
            .entry(pending_key.to_string())
            .or_insert_with(|| (HashMap::new(), exp));
        if zentry.1 <= now {
            zentry.0.clear();
        }
        zentry
            .0
            .insert(msg_id.to_string(), now_ms + initial_retry_delay_ms as i64);
        zentry.1 = exp;
        Ok(true)
    }

    async fn outbox_claim_due(
        &self,
        data_key: &str,
        pending_key: &str,
        batch_size: usize,
        retry_backoff_ms: u64,
        force_all: bool,
    ) -> Result<Vec<(String, String)>, EphemeralError> {
        let now = self.clock.now();
        let now_ms = now.timestamp_millis();
        let limit = batch_size.max(1);
        let next_due = now_ms + retry_backoff_ms.max(100) as i64;
        let mut guard = self.inner.write().await;

        let mut candidates: Vec<(i64, String)> = match guard.zsets.get(pending_key) {
            Some((zmap, exp)) if *exp > now => zmap
                .iter()
                .filter(|(_, &score)| force_all || score <= now_ms)
                .map(|(id, &score)| (score, id.clone()))
                .collect(),
            _ => return Ok(Vec::new()),
        };
        candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        candidates.truncate(limit);

        let mut out = Vec::with_capacity(candidates.len());
        let mut orphans = Vec::new();
        let mut claimed_ids = Vec::new();
        for (_, id) in candidates {
            let payload = guard
                .hashes
                .get(data_key)
                .filter(|(_, exp)| *exp > now)
                .and_then(|(hmap, _)| hmap.get(&id).cloned());
            match payload {
                Some(p) => {
                    claimed_ids.push(id.clone());
                    out.push((id, p));
                }
                None => orphans.push(id),
            }
        }
        if let Some((zmap, _)) = guard.zsets.get_mut(pending_key) {
            for id in orphans {
                zmap.remove(&id);
            }
            for id in claimed_ids {
                if let Some(score) = zmap.get_mut(&id) {
                    *score = next_due;
                }
            }
        }
        Ok(out)
    }

    async fn outbox_ack(
        &self,
        data_key: &str,
        pending_key: &str,
        msg_id: &str,
    ) -> Result<bool, EphemeralError> {
        let mut guard = self.inner.write().await;
        let r1 = guard
            .zsets
            .get_mut(pending_key)
            .and_then(|(zmap, _)| zmap.remove(msg_id))
            .is_some();
        let r2 = guard
            .hashes
            .get_mut(data_key)
            .and_then(|(hmap, _)| hmap.remove(msg_id))
            .is_some();
        Ok(r1 || r2)
    }

    async fn atomic_fenced_release_and_cas(
        &self,
        lease_key: &str,
        state_key: &str,
        expected_lease: &str,
        expected_state: Option<&str>,
        next_state: Option<(&str, u64)>,
    ) -> Result<FencedCasOutcome, EphemeralError> {
        let now = self.clock.now();
        let mut guard = self.inner.write().await;
        let lease_matches = guard
            .kv
            .get(lease_key)
            .filter(|e| e.expires_at > now)
            .map(|e| e.value.as_str() == expected_lease)
            .unwrap_or(false);
        if !lease_matches {
            return Ok(FencedCasOutcome::FencedOut);
        }
        if let (Some(exp_s), Some((next_s, ttl))) = (expected_state, next_state) {
            let cur_s = guard
                .kv
                .get(state_key)
                .filter(|e| e.expires_at > now)
                .map(|e| e.value.as_str());
            if cur_s != Some(exp_s) {
                return Ok(FencedCasOutcome::StateConflict);
            }
            guard.kv.insert(
                state_key.to_string(),
                Entry {
                    value: next_s.to_string(),
                    expires_at: now + Duration::seconds(ttl.max(1) as i64),
                },
            );
        }
        guard.kv.remove(lease_key);
        Ok(FencedCasOutcome::Applied)
    }

    async fn atomic_fenced_cas_while_holding_lease(
        &self,
        lease_key: &str,
        state_key: &str,
        expected_lease: &str,
        expected_state: &str,
        next_state: &str,
        ttl_secs: u64,
    ) -> Result<FencedCasOutcome, EphemeralError> {
        let now = self.clock.now();
        let mut guard = self.inner.write().await;
        let lease_matches = guard
            .kv
            .get(lease_key)
            .filter(|e| e.expires_at > now)
            .map(|e| e.value.as_str() == expected_lease)
            .unwrap_or(false);
        if !lease_matches {
            return Ok(FencedCasOutcome::FencedOut);
        }
        let cur_s = guard
            .kv
            .get(state_key)
            .filter(|e| e.expires_at > now)
            .map(|e| e.value.as_str());
        if cur_s != Some(expected_state) {
            return Ok(FencedCasOutcome::StateConflict);
        }
        guard.kv.insert(
            state_key.to_string(),
            Entry {
                value: next_state.to_string(),
                expires_at: now + Duration::seconds(ttl_secs.max(1) as i64),
            },
        );
        Ok(FencedCasOutcome::Applied)
    }

    async fn atomic_rotate_room_and_prune(
        &self,
        state_key: &str,
        peers_zset_key: &str,
        peer_data_hash_key: &str,
        expected_state: &str,
        next_state: &str,
        ttl_secs: u64,
    ) -> Result<Option<Vec<String>>, EphemeralError> {
        let now = self.clock.now();
        let mut guard = self.inner.write().await;
        let cur = guard
            .kv
            .get(state_key)
            .filter(|e| e.expires_at > now)
            .map(|e| e.value.as_str());
        if cur != Some(expected_state) {
            return Ok(None);
        }
        guard.kv.insert(
            state_key.to_string(),
            Entry {
                value: next_state.to_string(),
                expires_at: now + Duration::seconds(ttl_secs.max(1) as i64),
            },
        );
        let mut evicted = Vec::new();
        if let Some((hmap, exp)) = guard.hashes.get_mut(peer_data_hash_key) {
            if *exp > now {
                hmap.retain(|pid, pjson| {
                    let is_approved = serde_json::from_str::<serde_json::Value>(pjson)
                        .ok()
                        .and_then(|v| {
                            v.get("stage")
                                .and_then(|s| s.as_str())
                                .map(|s| s == "approved")
                        })
                        .unwrap_or(false);
                    if is_approved {
                        true
                    } else {
                        evicted.push(pid.clone());
                        false
                    }
                });
            }
        }
        if !evicted.is_empty() {
            if let Some((zmap, _)) = guard.zsets.get_mut(peers_zset_key) {
                for pid in &evicted {
                    zmap.remove(pid);
                }
            }
        }
        Ok(Some(evicted))
    }

    async fn incr_with_ttl(&self, key: &str, ttl_secs: u64) -> Result<u64, EphemeralError> {
        let now = self.clock.now();
        let mut guard = self.inner.write().await;
        let next = match guard.kv.get(key) {
            Some(e) if e.expires_at > now => {
                let current = e.value.parse::<u64>().unwrap_or(0) + 1;
                let exp = e.expires_at;
                guard.kv.insert(
                    key.to_string(),
                    Entry {
                        value: current.to_string(),
                        expires_at: exp,
                    },
                );
                current
            }
            _ => {
                guard.kv.insert(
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
        let guard = self.inner.read().await;
        Ok(guard.kv.get(key).and_then(|e| {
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

    async fn compare_and_swap(
        &self,
        key: &str,
        expected: Option<&str>,
        new_value: &str,
        ttl_secs: u64,
    ) -> Result<bool, EphemeralError> {
        let now = self.clock.now();
        let mut guard = self.inner.write().await;
        let current = guard
            .kv
            .get(key)
            .filter(|e| e.expires_at > now)
            .map(|e| e.value.as_str());
        if current != expected {
            return Ok(false);
        }
        guard.kv.insert(
            key.to_string(),
            Entry {
                value: new_value.to_string(),
                expires_at: now + Duration::seconds(ttl_secs.max(1) as i64),
            },
        );
        Ok(true)
    }

    async fn compare_and_del(&self, key: &str, expected: &str) -> Result<bool, EphemeralError> {
        let now = self.clock.now();
        let mut guard = self.inner.write().await;
        let matches = guard
            .kv
            .get(key)
            .filter(|e| e.expires_at > now)
            .map(|e| e.value.as_str() == expected)
            .unwrap_or(false);
        if matches {
            guard.kv.remove(key);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    async fn compare_and_expire(
        &self,
        key: &str,
        expected: &str,
        ttl_secs: u64,
    ) -> Result<bool, EphemeralError> {
        let now = self.clock.now();
        let mut guard = self.inner.write().await;
        if let Some(entry) = guard.kv.get_mut(key) {
            if entry.expires_at > now && entry.value == expected {
                entry.expires_at = now + Duration::seconds(ttl_secs.max(1) as i64);
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn compare_and_expire_if_present(
        &self,
        state_key: &str,
        lease_key: &str,
        expected_lease: &str,
        ttl_secs: u64,
    ) -> Result<bool, EphemeralError> {
        let now = self.clock.now();
        let mut guard = self.inner.write().await;
        let Some(state_exp) = guard
            .kv
            .get(state_key)
            .filter(|e| e.expires_at > now)
            .map(|e| e.expires_at)
        else {
            return Ok(false);
        };
        if let Some(entry) = guard.kv.get_mut(lease_key) {
            if entry.expires_at > now && entry.value == expected_lease {
                let desired = now + Duration::seconds(ttl_secs.max(1) as i64);
                entry.expires_at = desired.min(state_exp);
                return Ok(entry.expires_at > now);
            }
        }
        Ok(false)
    }

    async fn atomic_claim_host_lease(
        &self,
        claim: &AtomicHostClaim,
    ) -> Result<AtomicHostClaimOutcome, EphemeralError> {
        if !is_valid_node_id(&claim.node_id) {
            return Err(EphemeralError::InvalidInput(
                "node_id contains non-canonical JSON characters".into(),
            ));
        }
        let now = self.clock.now();
        let mut guard = self.inner.write().await;
        let Some((cur_state, cur_state_exp)) = guard
            .kv
            .get(&claim.state_key)
            .filter(|e| e.expires_at > now)
            .map(|e| (e.value.clone(), e.expires_at))
        else {
            return Ok(AtomicHostClaimOutcome::RoomMissing);
        };
        if cur_state != claim.expected_state {
            return Ok(AtomicHostClaimOutcome::StateConflict);
        }
        let effective_state_exp = if let Some((next_raw, next_ttl)) = &claim.next_state {
            let exp = now + Duration::seconds((*next_ttl).max(1) as i64);
            guard.kv.insert(
                claim.state_key.clone(),
                Entry {
                    value: next_raw.clone(),
                    expires_at: exp,
                },
            );
            exp
        } else {
            cur_state_exp
        };

        let prev = guard
            .kv
            .get(&claim.lease_key)
            .filter(|e| e.expires_at > now)
            .map(|e| e.value.clone());
        let next_gen = guard
            .kv
            .get(&claim.gen_key)
            .filter(|e| e.expires_at > now)
            .and_then(|e| e.value.parse::<u64>().ok())
            .unwrap_or(0)
            .saturating_add(1);
        guard.kv.insert(
            claim.gen_key.clone(),
            Entry {
                value: next_gen.to_string(),
                expires_at: now + Duration::seconds(claim.gen_ttl_secs.max(1) as i64),
            },
        );
        // Serialize via CanonicalHostLease struct to guarantee exact field order matching HostLease & Valkey Lua.
        let lease_json = serde_json::to_string(&CanonicalHostLease {
            node_id: &claim.node_id,
            generation: next_gen,
            host_peer_id: &claim.host_peer_id,
        })
        .map_err(|e| EphemeralError::Backend(e.to_string()))?;
        let lease_exp =
            (now + Duration::seconds(claim.lease_ttl_secs.max(1) as i64)).min(effective_state_exp);
        guard.kv.insert(
            claim.lease_key.clone(),
            Entry {
                value: lease_json.clone(),
                expires_at: lease_exp,
            },
        );
        Ok(AtomicHostClaimOutcome::Claimed {
            generation: next_gen,
            lease_json,
            previous_lease_json: prev,
        })
    }

    async fn atomic_admit_peer(
        &self,
        keys: &AtomicAdmitKeys,
        params: &AtomicAdmitParams,
    ) -> Result<AtomicAdmitOutcome, EphemeralError> {
        let now = self.clock.now();
        let now_ms = now.timestamp_millis();
        let mut guard = self.inner.write().await;

        let Some((room_raw, state_exp)) = guard
            .kv
            .get(&keys.room_state_key)
            .filter(|e| e.expires_at > now)
            .map(|e| (e.value.clone(), e.expires_at))
        else {
            return Ok(AtomicAdmitOutcome::RoomUnavailable);
        };
        let Ok(room_state) = serde_json::from_str::<MinimalRoomStateField>(&room_raw) else {
            return Ok(AtomicAdmitOutcome::RoomUnavailable);
        };
        if room_state.state == "frozen" {
            return Ok(AtomicAdmitOutcome::RoomFrozen);
        }
        if room_state.state == "closed" || room_state.state == "expired" {
            return Ok(AtomicAdmitOutcome::RoomUnavailable);
        }
        if room_state.room_id != params.expected_room_id {
            return Ok(AtomicAdmitOutcome::RoomUnavailable);
        }

        let Some(host_lease_json) = guard
            .kv
            .get(&keys.host_lease_key)
            .filter(|e| e.expires_at > now)
            .map(|e| e.value.clone())
        else {
            return Ok(AtomicAdmitOutcome::HostOffline);
        };

        // Prune expired peers from ZSET & HASH using store clock
        let mut expired_ids = Vec::new();
        if let Some((zmap, exp)) = guard.zsets.get_mut(&keys.peers_zset_key) {
            if *exp <= now {
                zmap.clear();
            } else {
                zmap.retain(|pid, score| {
                    if *score <= now_ms {
                        expired_ids.push(pid.clone());
                        false
                    } else {
                        true
                    }
                });
            }
        }
        if !expired_ids.is_empty() {
            if let Some((hmap, _)) = guard.hashes.get_mut(&keys.peer_data_hash_key) {
                for pid in &expired_ids {
                    hmap.remove(pid);
                }
            }
        }
        let live_count = guard
            .zsets
            .get(&keys.peers_zset_key)
            .filter(|(_, exp)| *exp > now)
            .map(|(m, _)| m.len())
            .unwrap_or(0);
        if live_count >= params.max_peers {
            return Ok(AtomicAdmitOutcome::RoomFull);
        }

        let Some(admit_json) = guard
            .kv
            .get(&keys.admit_token_key)
            .filter(|e| e.expires_at > now)
            .map(|e| e.value.clone())
        else {
            return Ok(AtomicAdmitOutcome::InvalidAdmission);
        };
        let Ok(adm) = serde_json::from_str::<MinimalAdmitFields>(&admit_json) else {
            return Ok(AtomicAdmitOutcome::InvalidAdmission);
        };
        if adm.room_id != params.expected_room_id {
            return Ok(AtomicAdmitOutcome::InvalidAdmission);
        }
        if adm.client_ip_hash != params.expected_ip_hash {
            return Ok(AtomicAdmitOutcome::ClientMismatch);
        }

        // All preconditions satisfied -> atomically consume token and insert peer!
        guard.kv.remove(&keys.admit_token_key);
        let peer_json = serde_json::json!({
            "peer_id": adm.peer_id,
            "node_id": params.peer_node_id,
            "ip_hash": params.expected_ip_hash,
            "peer_name": adm.peer_name,
            "browser_family": adm.browser_family,
            "os_label": adm.os_label,
            "stage": "authenticating",
            "sas_code": serde_json::Value::Null,
            "sent_hello": false,
            "sent_confirm": false,
            "sent_resume_proof": false,
        })
        .to_string();

        let state_exp_ms = state_exp.timestamp_millis();
        let peer_expires_at_ms = (now_ms + params.peer_lease_ttl_ms.max(1000) as i64)
            .min(state_exp_ms)
            .max(now_ms + 1);
        let col_exp = (now + Duration::seconds(params.collection_ttl_secs.max(1) as i64))
            .min(state_exp)
            .max(now + Duration::seconds(1));

        let zentry = guard
            .zsets
            .entry(keys.peers_zset_key.clone())
            .or_insert_with(|| (HashMap::new(), col_exp));
        if zentry.1 <= now {
            zentry.0.clear();
        }
        zentry.0.insert(adm.peer_id.clone(), peer_expires_at_ms);
        zentry.1 = col_exp;

        let hentry = guard
            .hashes
            .entry(keys.peer_data_hash_key.clone())
            .or_insert_with(|| (HashMap::new(), col_exp));
        if hentry.1 <= now {
            hentry.0.clear();
        }
        hentry.0.insert(adm.peer_id, peer_json.clone());
        hentry.1 = col_exp;

        Ok(AtomicAdmitOutcome::Admitted {
            admit_json,
            host_lease_json,
            peer_json,
        })
    }

    async fn renew_peer_lease(
        &self,
        state_key: &str,
        peers_zset_key: &str,
        peer_data_hash_key: &str,
        peer_id: &str,
        lease_ttl_ms: u64,
        collection_ttl_secs: u64,
    ) -> Result<bool, EphemeralError> {
        let now = self.clock.now();
        let now_ms = now.timestamp_millis();
        let mut guard = self.inner.write().await;
        let Some(state_exp) = guard
            .kv
            .get(state_key)
            .filter(|e| e.expires_at > now)
            .map(|e| e.expires_at)
        else {
            return Ok(false);
        };
        let state_exp_ms = state_exp.timestamp_millis();
        let has_hash = guard
            .hashes
            .get(peer_data_hash_key)
            .filter(|(_, exp)| *exp > now)
            .map(|(hmap, _)| hmap.contains_key(peer_id))
            .unwrap_or(false);
        let cur_score = guard
            .zsets
            .get(peers_zset_key)
            .filter(|(_, exp)| *exp > now)
            .and_then(|(zmap, _)| zmap.get(peer_id).copied());

        match cur_score {
            Some(score) if score > now_ms && has_hash => {
                let proposed = now_ms + lease_ttl_ms.max(1000) as i64;
                let next_score = score.max(proposed).min(state_exp_ms);
                if next_score <= now_ms {
                    return Ok(false);
                }
                let col_exp = (now + Duration::seconds(collection_ttl_secs.max(1) as i64))
                    .min(state_exp)
                    .max(now + Duration::seconds(1));
                if let Some((zmap, exp)) = guard.zsets.get_mut(peers_zset_key) {
                    zmap.insert(peer_id.to_string(), next_score);
                    *exp = col_exp;
                }
                if let Some((_, exp)) = guard.hashes.get_mut(peer_data_hash_key) {
                    *exp = col_exp;
                }
                Ok(true)
            }
            Some(_) => {
                // Expired or missing hash record -> prune cleanly, never revive!
                if let Some((zmap, _)) = guard.zsets.get_mut(peers_zset_key) {
                    zmap.remove(peer_id);
                }
                if let Some((hmap, _)) = guard.hashes.get_mut(peer_data_hash_key) {
                    hmap.remove(peer_id);
                }
                Ok(false)
            }
            None => Ok(false),
        }
    }

    async fn get_live_peer(
        &self,
        peers_zset_key: &str,
        peer_data_hash_key: &str,
        peer_id: &str,
    ) -> Result<Option<String>, EphemeralError> {
        let now = self.clock.now();
        let now_ms = now.timestamp_millis();
        let mut guard = self.inner.write().await;
        let expired = match guard.zsets.get(peers_zset_key) {
            Some((zmap, exp)) if *exp > now => match zmap.get(peer_id) {
                Some(&score) if score > now_ms => false,
                Some(_) => true,
                None => return Ok(None),
            },
            _ => return Ok(None),
        };
        if expired {
            if let Some((zmap, _)) = guard.zsets.get_mut(peers_zset_key) {
                zmap.remove(peer_id);
            }
            if let Some((hmap, _)) = guard.hashes.get_mut(peer_data_hash_key) {
                hmap.remove(peer_id);
            }
            return Ok(None);
        }
        Ok(guard
            .hashes
            .get(peer_data_hash_key)
            .filter(|(_, exp)| *exp > now)
            .and_then(|(hmap, _)| hmap.get(peer_id).cloned()))
    }

    async fn cas_live_peer(
        &self,
        peers_zset_key: &str,
        peer_data_hash_key: &str,
        peer_id: &str,
        expected_json: &str,
        new_json: &str,
        host_fence: Option<(&str, &str)>,
    ) -> Result<PeerCasOutcome, EphemeralError> {
        let now = self.clock.now();
        let now_ms = now.timestamp_millis();
        let mut guard = self.inner.write().await;
        if let Some((lease_key, expected_lease)) = host_fence {
            let lease_ok = guard
                .kv
                .get(lease_key)
                .filter(|e| e.expires_at > now)
                .map(|e| e.value.as_str() == expected_lease)
                .unwrap_or(false);
            if !lease_ok {
                return Ok(PeerCasOutcome::FencedOut);
            }
        }
        let is_live = guard
            .zsets
            .get(peers_zset_key)
            .filter(|(_, exp)| *exp > now)
            .and_then(|(zmap, _)| zmap.get(peer_id))
            .map(|&score| score > now_ms)
            .unwrap_or(false);
        if !is_live {
            return Ok(PeerCasOutcome::NotFound);
        }
        let Some((hmap, exp)) = guard.hashes.get_mut(peer_data_hash_key) else {
            return Ok(PeerCasOutcome::NotFound);
        };
        if *exp <= now {
            return Ok(PeerCasOutcome::NotFound);
        }
        let Some(cur) = hmap.get(peer_id) else {
            return Ok(PeerCasOutcome::NotFound);
        };
        if cur.as_str() != expected_json {
            return Ok(PeerCasOutcome::StateConflict);
        }
        hmap.insert(peer_id.to_string(), new_json.to_string());
        Ok(PeerCasOutcome::Applied)
    }

    async fn remove_peer(
        &self,
        peers_zset_key: &str,
        peer_data_hash_key: &str,
        peer_id: &str,
        host_fence: Option<(&str, &str)>,
    ) -> Result<PeerRemoveOutcome, EphemeralError> {
        let now = self.clock.now();
        let mut guard = self.inner.write().await;
        if let Some((lease_key, expected_lease)) = host_fence {
            let lease_ok = guard
                .kv
                .get(lease_key)
                .filter(|e| e.expires_at > now)
                .map(|e| e.value.as_str() == expected_lease)
                .unwrap_or(false);
            if !lease_ok {
                return Ok(PeerRemoveOutcome::FencedOut);
            }
        }
        if let Some((zmap, _)) = guard.zsets.get_mut(peers_zset_key) {
            zmap.remove(peer_id);
        }
        let prev = guard
            .hashes
            .get_mut(peer_data_hash_key)
            .and_then(|(hmap, _)| hmap.remove(peer_id));
        Ok(PeerRemoveOutcome::Removed(prev))
    }

    async fn list_live_peers(
        &self,
        peers_zset_key: &str,
        peer_data_hash_key: &str,
    ) -> Result<Vec<(String, String)>, EphemeralError> {
        let now = self.clock.now();
        let now_ms = now.timestamp_millis();
        let mut guard = self.inner.write().await;
        let mut expired = Vec::new();
        let mut live_ids = Vec::new();
        if let Some((zmap, exp)) = guard.zsets.get_mut(peers_zset_key) {
            if *exp <= now {
                zmap.clear();
            } else {
                zmap.retain(|pid, score| {
                    if *score <= now_ms {
                        expired.push(pid.clone());
                        false
                    } else {
                        live_ids.push(pid.clone());
                        true
                    }
                });
            }
        }
        if !expired.is_empty() {
            if let Some((hmap, _)) = guard.hashes.get_mut(peer_data_hash_key) {
                for pid in &expired {
                    hmap.remove(pid);
                }
            }
        }
        let mut out = Vec::with_capacity(live_ids.len());
        if let Some((hmap, exp)) = guard.hashes.get(peer_data_hash_key) {
            if *exp > now {
                for pid in live_ids {
                    if let Some(val) = hmap.get(&pid) {
                        out.push((pid, val.clone()));
                    }
                }
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iced_core::FixedClock;

    #[tokio::test]
    async fn expired_entries_give_their_memory_back() {
        let clock = Arc::new(FixedClock::new(Utc::now()));
        let store = MemoryEphemeralStore::new(clock.clone());
        for i in 0..100 {
            let id = format!("pow:used:{i}");
            store.set_ex(&id, "link", 120).await.unwrap();
            let list = format!("mb:{i}");
            store.mailbox_push(&list, "x", 2, 60).await.unwrap();
        }
        store.set_ex("session", "long", 1_800).await.unwrap();
        clock.advance(Duration::seconds(121));
        store.remove_expired().await;
        let inner = store.inner.read().await;
        assert_eq!((inner.kv.len(), inner.lists.len()), (1, 0));
    }

    #[tokio::test]
    async fn expired_peer_cannot_be_revived_and_mailbox_overflow_preserves_fifo() {
        let clock = Arc::new(FixedClock::new(Utc::now()));
        let store = MemoryEphemeralStore::new(clock.clone());

        // SIG-06: bounded mailbox rejects new pushes when full, preserving accepted FIFO items
        assert!(store.mailbox_push("mb:1", "first", 2, 60).await.unwrap());
        assert!(store.mailbox_push("mb:1", "second", 2, 60).await.unwrap());
        assert!(!store
            .mailbox_push("mb:1", "third-overflow", 2, 60)
            .await
            .unwrap());
        assert_eq!(
            store.mailbox_drain("mb:1").await.unwrap(),
            vec!["first".to_string(), "second".to_string()]
        );

        // R6 + R10: expired peer cannot be revived; stale host lease fenced on CAS/remove
        let room_state =
            serde_json::json!({"state": "waiting_for_peers", "room_id": "abc1234"}).to_string();
        store
            .set_ex("room:{u}:state", &room_state, 300)
            .await
            .unwrap();
        let claim1 = store
            .atomic_claim_host_lease(&AtomicHostClaim {
                state_key: "room:{u}:state".into(),
                gen_key: "room:{u}:gen".into(),
                lease_key: "room:{u}:lease".into(),
                expected_state: room_state.clone(),
                next_state: None,
                node_id: "node-a".into(),
                host_peer_id: "host1".into(),
                lease_ttl_secs: 45,
                gen_ttl_secs: 3600,
            })
            .await
            .unwrap();
        let lease1_json = match claim1 {
            AtomicHostClaimOutcome::Claimed { lease_json, .. } => lease_json,
            other => panic!("expected claimed, got {other:?}"),
        };

        // Invalid node_id containing '/' is rejected (R8)
        assert!(store
            .atomic_claim_host_lease(&AtomicHostClaim {
                state_key: "room:{u}:state".into(),
                gen_key: "room:{u}:gen".into(),
                lease_key: "room:{u}:lease".into(),
                expected_state: room_state.clone(),
                next_state: None,
                node_id: "bad/node".into(),
                host_peer_id: "host1".into(),
                lease_ttl_secs: 45,
                gen_ttl_secs: 3600,
            })
            .await
            .is_err());

        let adm_json = serde_json::json!({
            "room_id": "abc1234",
            "peer_id": "p1",
            "peer_name": "Peer 1",
            "client_ip_hash": "hash1",
            "browser_family": "Firefox",
            "os_label": "Linux"
        })
        .to_string();
        store
            .set_ex("room:{u}:admit:tok", &adm_json, 120)
            .await
            .unwrap();
        let admitted = store
            .atomic_admit_peer(
                &AtomicAdmitKeys {
                    room_state_key: "room:{u}:state".into(),
                    host_lease_key: "room:{u}:lease".into(),
                    peers_zset_key: "room:{u}:peers".into(),
                    peer_data_hash_key: "room:{u}:peer_data".into(),
                    admit_token_key: "room:{u}:admit:tok".into(),
                },
                &AtomicAdmitParams {
                    expected_room_id: "abc1234".into(),
                    expected_ip_hash: "hash1".into(),
                    peer_node_id: "node-b".into(),
                    max_peers: 16,
                    peer_lease_ttl_ms: 10_000,
                    collection_ttl_secs: 300,
                },
            )
            .await
            .unwrap();
        let peer_json = match admitted {
            AtomicAdmitOutcome::Admitted { peer_json, .. } => peer_json,
            other => panic!("expected admitted, got {other:?}"),
        };

        // Takeover by node-c produces generation 2
        let claim2 = store
            .atomic_claim_host_lease(&AtomicHostClaim {
                state_key: "room:{u}:state".into(),
                gen_key: "room:{u}:gen".into(),
                lease_key: "room:{u}:lease".into(),
                expected_state: room_state,
                next_state: None,
                node_id: "node-c".into(),
                host_peer_id: "host1".into(),
                lease_ttl_secs: 45,
                gen_ttl_secs: 3600,
            })
            .await
            .unwrap();
        assert!(matches!(
            claim2,
            AtomicHostClaimOutcome::Claimed { generation: 2, .. }
        ));

        // Stale host lease1 is FencedOut on BOTH cas_live_peer and remove_peer!
        assert_eq!(
            store
                .cas_live_peer(
                    "room:{u}:peers",
                    "room:{u}:peer_data",
                    "p1",
                    &peer_json,
                    "{\"stage\":\"approved\"}",
                    Some(("room:{u}:lease", &lease1_json)),
                )
                .await
                .unwrap(),
            PeerCasOutcome::FencedOut
        );
        assert_eq!(
            store
                .remove_peer(
                    "room:{u}:peers",
                    "room:{u}:peer_data",
                    "p1",
                    Some(("room:{u}:lease", &lease1_json)),
                )
                .await
                .unwrap(),
            PeerRemoveOutcome::FencedOut
        );

        // Advance clock past peer lease (10s) -> renew_peer_lease must NOT revive expired peer!
        clock.advance(Duration::seconds(11));
        assert!(!store
            .renew_peer_lease(
                "room:{u}:state",
                "room:{u}:peers",
                "room:{u}:peer_data",
                "p1",
                45_000,
                300,
            )
            .await
            .unwrap());
    }
}
