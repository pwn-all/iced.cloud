use async_trait::async_trait;
use chrono::{DateTime, Duration, Timelike, Utc};
use iced_common::{LinkStatus, OsPlatform, ReputationVerdict, ResourceType};
use iced_security::EncryptedUrlEnvelope;
use serde::{Deserialize, Serialize};
use sqlx::{pool::PoolConnection, PgPool, Postgres, Row};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use thiserror::Error;
use tokio::sync::Mutex;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("id collision")]
    IdCollision,
    #[error("not found")]
    NotFound,
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("database error: {0}")]
    Database(String),
}

fn key_changed() -> StorageError {
    StorageError::Conflict("The key was changed at the same moment. Please try again.".into())
}

#[derive(Debug, Clone)]
pub struct CreateLinkRecord {
    pub id: String,
    pub owner_user_id: Option<Uuid>,
    pub envelope: EncryptedUrlEnvelope,
    pub destination_scheme: String,
    pub admin_verifier: Vec<u8>,
    pub geo_allow_countries: Vec<String>,
    pub geo_block_countries: Vec<String>,
    pub block_tor: bool,
    pub block_vpn: bool,
    pub allowed_os: Vec<OsPlatform>,
    pub allow_tracking_params: bool,
    pub allowed_attribution_keys: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub max_expires_at: DateTime<Utc>,
    pub max_opens: Option<i64>,
    pub reputation_verdict: ReputationVerdict,
}

#[derive(Debug, Clone)]
pub struct LinkRecord {
    pub id: String,
    pub owner_user_id: Option<Uuid>,
    pub status: LinkStatus,
    pub envelope: Option<EncryptedUrlEnvelope>,
    pub destination_scheme: String,
    pub admin_verifier: Vec<u8>,
    pub admin_key_version: i32,
    pub geo_allow_countries: Vec<String>,
    pub geo_block_countries: Vec<String>,
    pub block_tor: bool,
    pub block_vpn: bool,
    pub allowed_os: Vec<OsPlatform>,
    pub allow_tracking_params: bool,
    pub allowed_attribution_keys: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub max_expires_at: DateTime<Utc>,
    pub max_opens: Option<i64>,
    pub successful_opens: i64,
    pub reputation_verdict: ReputationVerdict,
    pub reputation_checked_at: DateTime<Utc>,
}

impl LinkRecord {
    pub fn is_finished(&self, now: DateTime<Utc>) -> bool {
        self.expires_at <= now
            || self
                .max_opens
                .is_some_and(|max| self.successful_opens >= max)
    }

    /// Apply an owner's edit; see `LinkRepository::update_policies`.
    fn apply_update(
        &mut self,
        now: DateTime<Utc>,
        update: LinkPolicyUpdate,
    ) -> Result<(), StorageError> {
        // Owners can NEVER overwrite `BlockedMalicious` / `Expired` / `Deleted`!
        if !matches!(self.status, LinkStatus::Active | LinkStatus::Paused) || self.is_finished(now)
        {
            return Err(StorageError::Conflict(
                "Expired, blocked or deleted links cannot be modified.".into(),
            ));
        }
        if let Some(st) = update.status {
            if !matches!(st, LinkStatus::Active | LinkStatus::Paused) {
                return Err(StorageError::Conflict(
                    "Link status cannot be modified in its current state.".into(),
                ));
            }
            self.status = st;
        }
        if let Some(ga) = update.geo_allow_countries {
            self.geo_allow_countries = ga;
        }
        if let Some(gb) = update.geo_block_countries {
            self.geo_block_countries = gb;
        }
        if !self.geo_allow_countries.is_empty() && !self.geo_block_countries.is_empty() {
            return Err(StorageError::Conflict(
                "Allowlist and blocklist countries cannot both be non-empty.".into(),
            ));
        }
        if let Some(bt) = update.block_tor {
            self.block_tor = bt;
        }
        if let Some(bv) = update.block_vpn {
            self.block_vpn = bv;
        }
        if let Some(os) = update.allowed_os {
            self.allowed_os = os;
        }
        if let Some(exp) = update.expires_at {
            self.expires_at = exp.min(self.max_expires_at);
        }
        if let Some(mo) = update.max_opens {
            self.max_opens = mo;
        }
        if let Some(ak) = update.allowed_attribution_keys {
            self.allowed_attribution_keys = ak;
        }
        if self.is_finished(now) {
            self.status = LinkStatus::Expired;
            self.envelope = None;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default)]
pub struct LinkPolicyUpdate {
    pub status: Option<LinkStatus>,
    pub geo_allow_countries: Option<Vec<String>>,
    pub geo_block_countries: Option<Vec<String>>,
    pub block_tor: Option<bool>,
    pub block_vpn: Option<bool>,
    pub allowed_os: Option<Vec<OsPlatform>>,
    pub expires_at: Option<DateTime<Utc>>,
    pub max_opens: Option<Option<i64>>,
    pub allowed_attribution_keys: Option<Vec<String>>,
}

#[derive(Debug, Clone)]
pub enum ResolveAttemptOutcome {
    /// Atomically decrypted, consumed 1 open, and (if exhausted) wiped destination ciphertext.
    Consumed {
        destination_url: String,
        destination_scheme: String,
        exhausted_after_this: bool,
    },
    /// Decryption failed inside the transaction; transaction was rolled back and open NOT consumed.
    DecryptFailed,
    /// Link was expired, paused, malicious, or already hit max_opens.
    Unavailable,
}

#[derive(Debug, Clone)]
pub struct AnalyticsEvent {
    pub link_id: String,
    pub timestamp: DateTime<Utc>,
    pub successful_open: bool,
    pub allowed_request: bool,
    pub blocked_request: bool,
    pub rejected_bot: bool,
    pub country: Option<String>,
    pub os: Option<String>,
    pub browser_family: Option<String>,
    pub device_category: Option<String>,
    pub referrer_host: Option<String>,
    pub is_direct: bool,
    pub attribution: Vec<(String, String)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnalyticsGranularity {
    Minute,
    #[default]
    Hour,
    Day,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalyticsTimeseriesPoint {
    pub bucket_start: DateTime<Utc>,
    /// Legacy alias kept identical to `bucket_start` for API backwards compatibility.
    pub bucket_hour: DateTime<Utc>,
    pub successful_opens: i64,
    pub blocked_requests: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalyticsDimensionCount {
    pub label: String,
    pub count: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalyticsSummary {
    pub granularity: AnalyticsGranularity,
    pub total_successful_opens: i64,
    pub allowed_requests: i64,
    pub blocked_requests: i64,
    pub rejected_bot_requests: i64,
    pub direct_traffic: i64,
    pub timeseries: Vec<AnalyticsTimeseriesPoint>,
    pub countries: Vec<AnalyticsDimensionCount>,
    pub operating_systems: Vec<AnalyticsDimensionCount>,
    pub browsers: Vec<AnalyticsDimensionCount>,
    pub devices: Vec<AnalyticsDimensionCount>,
    pub referrers: Vec<AnalyticsDimensionCount>,
    pub attribution: Vec<AnalyticsDimensionCount>,
}

#[derive(Debug, Clone)]
pub struct AbuseReportInput {
    pub resource_id: String,
    pub resource_type: ResourceType,
    pub category: String,
    pub details: String,
    pub reporter_ip_hash: String,
}

pub const MAX_STORED_REPORTS_PER_RESOURCE: i64 = 100;
pub const MAX_STORED_REPORTS_GLOBAL: i64 = 100_000;
/// Every report goes after this many days, whatever its status.
const ABUSE_REPORT_RETENTION_DAYS: i64 = 90;
/// Reports closed by a moderator go this many days after their last change.
const CLOSED_ABUSE_REPORT_RETENTION_DAYS: i64 = 30;
/// Length of the longest per-reporter limit; afterwards the hash has no use.
const REPORTER_HASH_RETENTION_HOURS: i64 = 24;
/// Distinct labels kept per link and dimension; further ones are counted as `other`.
const MAX_LABELS_PER_DIMENSION: i64 = 500;
const OTHER_LABEL: &str = "other";

/// Fixed 64-bit PostgreSQL session advisory lock key (`"icedclnu"` in ASCII).
const PG_CLEANUP_ADVISORY_LOCK_KEY: i64 = 0x6963_6564_636c_6e75;

/// Resource-level mutual exclusion guard for background PostgreSQL cleanup cycles.
/// Holds a dedicated PostgreSQL session connection with `pg_try_advisory_lock` until `release()` is called.
pub enum CleanupAdvisoryLockGuard {
    Postgres(PoolConnection<Postgres>),
    Noop,
}

impl CleanupAdvisoryLockGuard {
    pub async fn release(self) {
        if let Self::Postgres(mut conn) = self {
            let unlocked = sqlx::query_scalar::<_, bool>("SELECT pg_advisory_unlock($1)")
                .bind(PG_CLEANUP_ADVISORY_LOCK_KEY)
                .fetch_one(&mut *conn)
                .await
                .unwrap_or(false);
            if !unlocked {
                // Close the connection rather than returning a potentially still-locked session to the pool.
                let _ = conn.close().await;
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluatedLinkPolicy {
    pub geo_allow_countries: Vec<String>,
    pub geo_block_countries: Vec<String>,
    pub block_tor: bool,
    pub block_vpn: bool,
    pub allowed_os: Vec<OsPlatform>,
}

#[async_trait]
pub trait LinkRepository: Send + Sync {
    /// Reserve a 7-char ID in `issued_ids` (fails with `IdCollision` if ever used before).
    async fn reserve_issued_id(
        &self,
        id: &str,
        resource_type: ResourceType,
    ) -> Result<(), StorageError>;
    async fn lookup_issued_id_type(&self, id: &str) -> Result<Option<ResourceType>, StorageError>;

    async fn create_link(&self, record: CreateLinkRecord) -> Result<(), StorageError>;
    async fn get_link(&self, id: &str) -> Result<Option<LinkRecord>, StorageError>;

    /// Atomically validate status + expiration + max_opens + evaluated access policy,
    /// decrypt destination INSIDE the transaction, and only commit `successful_opens + 1`
    /// (and ciphertext wipe if exhausted) if decryption succeeds. Rolls back cleanly on
    /// decryption error so one-time links are never lost.
    async fn atomic_consume_open(
        &self,
        id: &str,
        now: DateTime<Utc>,
        expected_policy: &EvaluatedLinkPolicy,
        decrypt: &(dyn for<'a> Fn(&'a EncryptedUrlEnvelope) -> Result<String, iced_security::EnvelopeError>
              + Send
              + Sync),
    ) -> Result<ResolveAttemptOutcome, StorageError>;

    /// Mark an actually-expired or exhausted link as expired and immediately purge its
    /// destination ciphertext, retaining aggregated analytics until `max_expires_at`.
    /// Re-verifies current `expires_at <= now` or `successful_opens >= max_opens` atomically
    /// so a stale resolver snapshot can never wipe a link that was concurrently extended.
    async fn expire_and_wipe_destination(
        &self,
        id: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, StorageError>;

    /// Apply an owner's edit. A link that is already expired or used up at `now` cannot be edited
    /// (it may only be waiting for cleanup); an edit that itself expires or uses up the link wipes
    /// the destination in the same transaction.
    async fn update_policies(
        &self,
        id: &str,
        now: DateTime<Utc>,
        update: LinkPolicyUpdate,
    ) -> Result<LinkRecord, StorageError>;

    /// Fails with `Conflict` unless the key still has `version`, and returns the new version.
    async fn rotate_admin_verifier(
        &self,
        id: &str,
        version: i32,
        new_verifier: Vec<u8>,
    ) -> Result<i32, StorageError>;

    /// Permanently delete destination URL, settings, verifier, and analytics.
    /// Keeps ONLY the minimal `issued_ids` entry so the ID is never reassigned.
    async fn delete_link_permanently(&self, id: &str) -> Result<bool, StorageError>;

    /// Acquire a resource-level PostgreSQL session advisory lock for cleanup SQL mutual exclusion.
    async fn try_acquire_cleanup_advisory_lock(
        &self,
    ) -> Result<Option<CleanupAdvisoryLockGuard>, StorageError> {
        Ok(Some(CleanupAdvisoryLockGuard::Noop))
    }

    async fn record_analytics(&self, event: AnalyticsEvent) -> Result<(), StorageError>;
    async fn get_analytics(
        &self,
        id: &str,
        granularity: AnalyticsGranularity,
    ) -> Result<Option<AnalyticsSummary>, StorageError>;

    async fn list_user_links(&self, user_id: Uuid) -> Result<Vec<LinkRecord>, StorageError>;

    /// Check whether a link currently exists and is reportable (`active`/`paused`, unexpired, has ciphertext & remaining opens).
    async fn is_reportable_link(&self, id: &str, now: DateTime<Utc>) -> Result<bool, StorageError>;

    /// Atomically insert an abuse report subject to per-resource and global storage caps.
    /// Returns `Ok(Some(id))` if stored, or `Ok(None)` if storage cap was reached.
    async fn create_abuse_report(
        &self,
        report: AbuseReportInput,
    ) -> Result<Option<Uuid>, StorageError>;

    /// Replace reporter hashes older than `REPORTER_HASH_RETENTION_HOURS` and purge abuse reports
    /// past their retention (closed ones earlier than open ones) in bounded batches.
    async fn purge_abuse_reports(&self, now: DateTime<Utc>) -> Result<u64, StorageError>;

    /// Periodic cleanup: wipe destination ciphertexts of expired and used-up links,
    /// and delete links + analytics past `max_expires_at` (preserving `issued_ids`).
    async fn purge_expired(&self, now: DateTime<Utc>) -> Result<(u64, u64), StorageError>;
    async fn health_check(&self) -> Result<(), StorageError>;
}

fn status_to_str(s: LinkStatus) -> &'static str {
    match s {
        LinkStatus::Active => "active",
        LinkStatus::Paused => "paused",
        LinkStatus::Expired => "expired",
        LinkStatus::BlockedMalicious => "blocked_malicious",
        LinkStatus::Deleted => "deleted",
    }
}

fn str_to_status(s: &str) -> LinkStatus {
    match s {
        "active" => LinkStatus::Active,
        "paused" => LinkStatus::Paused,
        "expired" => LinkStatus::Expired,
        "blocked_malicious" => LinkStatus::BlockedMalicious,
        _ => LinkStatus::Deleted,
    }
}

fn str_to_os(s: &str) -> OsPlatform {
    match s {
        "windows" => OsPlatform::Windows,
        "macos" => OsPlatform::Macos,
        "linux" => OsPlatform::Linux,
        "android" => OsPlatform::Android,
        "ios" => OsPlatform::Ios,
        _ => OsPlatform::Other,
    }
}

fn verdict_to_str(v: ReputationVerdict) -> &'static str {
    match v {
        ReputationVerdict::Safe => "safe",
        ReputationVerdict::Suspicious => "suspicious",
        ReputationVerdict::Malicious => "malicious",
        ReputationVerdict::Unknown => "unknown",
    }
}

fn str_to_verdict(s: &str) -> ReputationVerdict {
    match s {
        "safe" => ReputationVerdict::Safe,
        "suspicious" => ReputationVerdict::Suspicious,
        "malicious" => ReputationVerdict::Malicious,
        _ => ReputationVerdict::Unknown,
    }
}

fn truncate_minute(ts: DateTime<Utc>) -> DateTime<Utc> {
    ts.with_second(0)
        .and_then(|t| t.with_nanosecond(0))
        .unwrap_or(ts)
}

fn truncate_hour(ts: DateTime<Utc>) -> DateTime<Utc> {
    ts.with_minute(0)
        .and_then(|t| t.with_second(0))
        .and_then(|t| t.with_nanosecond(0))
        .unwrap_or(ts)
}

fn truncate_day(ts: DateTime<Utc>) -> DateTime<Utc> {
    ts.with_hour(0)
        .and_then(|t| t.with_minute(0))
        .and_then(|t| t.with_second(0))
        .and_then(|t| t.with_nanosecond(0))
        .unwrap_or(ts)
}

/// PostgreSQL repository using SQLx parameterized queries & ACID transactions.
pub struct PgLinkRepository {
    pool: PgPool,
}

impl PgLinkRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl LinkRepository for PgLinkRepository {
    async fn reserve_issued_id(
        &self,
        id: &str,
        resource_type: ResourceType,
    ) -> Result<(), StorageError> {
        let rt = match resource_type {
            ResourceType::Link => "link",
            ResourceType::Room => "room",
        };
        // A client timeout alone leaves PostgreSQL waiting on the lock with a pool slot.
        let res = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut tx = self.pool.begin_with("BEGIN; SET LOCAL statement_timeout = '3s'").await?;
            let res = sqlx::query(
                "INSERT INTO issued_ids (id, resource_type) VALUES ($1, $2) ON CONFLICT (id) DO NOTHING",
            )
            .bind(id)
            .bind(rt)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            Ok::<_, sqlx::Error>(res)
        })
        .await
        .map_err(|_| StorageError::Database("ID reservation timed out".into()))?
        .map_err(|e| StorageError::Database(e.to_string()))?;

        if res.rows_affected() == 0 {
            return Err(StorageError::IdCollision);
        }
        Ok(())
    }

    async fn lookup_issued_id_type(&self, id: &str) -> Result<Option<ResourceType>, StorageError> {
        let row = sqlx::query("SELECT resource_type FROM issued_ids WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| StorageError::Database(e.to_string()))?;
        Ok(row.map(|r| {
            let rt: String = r.get("resource_type");
            if rt == "room" {
                ResourceType::Room
            } else {
                ResourceType::Link
            }
        }))
    }

    async fn create_link(&self, record: CreateLinkRecord) -> Result<(), StorageError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| StorageError::Database(e.to_string()))?;

        let os_strings: Vec<String> = record
            .allowed_os
            .iter()
            .map(|o| o.as_str().to_string())
            .collect();

        sqlx::query(
            r#"
            INSERT INTO links (
                id, owner_user_id, status,
                destination_ciphertext, destination_nonce, wrapped_dek, wrapped_dek_nonce, kek_version,
                destination_scheme, admin_verifier,
                geo_allow_countries, geo_block_countries, block_tor, block_vpn, allowed_os,
                allow_tracking_params, allowed_attribution_keys,
                created_at, expires_at, max_expires_at, max_opens,
                reputation_verdict, reputation_checked_at
            ) VALUES (
                $1, $2, 'active',
                $3, $4, $5, $6, $7,
                $8, $9,
                $10, $11, $12, $13, $14,
                $15, $16,
                $17, $18, $19, $20,
                $21, $17
            )
            "#,
        )
        .bind(&record.id)
        .bind(record.owner_user_id)
        .bind(&record.envelope.destination_ciphertext)
        .bind(&record.envelope.destination_nonce)
        .bind(&record.envelope.wrapped_dek)
        .bind(&record.envelope.wrapped_dek_nonce)
        .bind(record.envelope.kek_version)
        .bind(&record.destination_scheme)
        .bind(&record.admin_verifier)
        .bind(&record.geo_allow_countries)
        .bind(&record.geo_block_countries)
        .bind(record.block_tor)
        .bind(record.block_vpn)
        .bind(&os_strings)
        .bind(record.allow_tracking_params)
        .bind(&record.allowed_attribution_keys)
        .bind(record.created_at)
        .bind(record.expires_at)
        .bind(record.max_expires_at)
        .bind(record.max_opens)
        .bind(verdict_to_str(record.reputation_verdict))
        .execute(&mut *tx)
        .await
        .map_err(|e| StorageError::Database(e.to_string()))?;

        sqlx::query("INSERT INTO link_analytics_totals (link_id) VALUES ($1)")
            .bind(&record.id)
            .execute(&mut *tx)
            .await
            .map_err(|e| StorageError::Database(e.to_string()))?;

        tx.commit()
            .await
            .map_err(|e| StorageError::Database(e.to_string()))?;
        Ok(())
    }

    async fn get_link(&self, id: &str) -> Result<Option<LinkRecord>, StorageError> {
        let row = sqlx::query(
            r#"
            SELECT id, owner_user_id, status,
                   destination_ciphertext, destination_nonce, wrapped_dek, wrapped_dek_nonce, kek_version,
                   destination_scheme, admin_verifier, admin_key_version,
                   geo_allow_countries, geo_block_countries, block_tor, block_vpn, allowed_os,
                   allow_tracking_params, allowed_attribution_keys,
                   created_at, expires_at, max_expires_at, max_opens, successful_opens,
                   reputation_verdict, reputation_checked_at
            FROM links WHERE id = $1
            "#,
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| StorageError::Database(e.to_string()))?;

        Ok(row.map(|r| row_to_link(&r)))
    }

    async fn atomic_consume_open(
        &self,
        id: &str,
        now: DateTime<Utc>,
        expected_policy: &EvaluatedLinkPolicy,
        decrypt: &(dyn for<'a> Fn(&'a EncryptedUrlEnvelope) -> Result<String, iced_security::EnvelopeError>
              + Send
              + Sync),
    ) -> Result<ResolveAttemptOutcome, StorageError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| StorageError::Database(e.to_string()))?;

        let os_strings: Vec<String> = expected_policy
            .allowed_os
            .iter()
            .map(|o| o.as_str().to_string())
            .collect();

        // Single atomic conditional UPDATE prevents race conditions under concurrent requests
        // and verifies the access-control policy has not changed since evaluation.
        // Because it runs inside `tx`, rolling back on decrypt failure leaves the one-time link intact.
        let row = sqlx::query(
            r#"
            UPDATE links
            SET successful_opens = successful_opens + 1,
                status = CASE
                    WHEN max_opens IS NOT NULL AND successful_opens + 1 >= max_opens THEN 'expired'
                    ELSE status
                END
            WHERE id = $1
              AND status = 'active'
              AND expires_at > $2
              AND destination_ciphertext IS NOT NULL
              AND (max_opens IS NULL OR successful_opens < max_opens)
              AND geo_allow_countries IS NOT DISTINCT FROM $3
              AND geo_block_countries IS NOT DISTINCT FROM $4
              AND block_tor = $5
              AND block_vpn = $6
              AND allowed_os IS NOT DISTINCT FROM $7
            RETURNING destination_ciphertext, destination_nonce, wrapped_dek, wrapped_dek_nonce,
                      kek_version, destination_scheme, max_opens, successful_opens
            "#,
        )
        .bind(id)
        .bind(now)
        .bind(&expected_policy.geo_allow_countries)
        .bind(&expected_policy.geo_block_countries)
        .bind(expected_policy.block_tor)
        .bind(expected_policy.block_vpn)
        .bind(&os_strings)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| StorageError::Database(e.to_string()))?;

        let Some(r) = row else {
            tx.rollback().await.ok();
            return Ok(ResolveAttemptOutcome::Unavailable);
        };

        let envelope = EncryptedUrlEnvelope {
            destination_ciphertext: r.get("destination_ciphertext"),
            destination_nonce: r.get("destination_nonce"),
            wrapped_dek: r.get("wrapped_dek"),
            wrapped_dek_nonce: r.get("wrapped_dek_nonce"),
            kek_version: r.get("kek_version"),
        };

        // Decrypt BEFORE committing or wiping ciphertext!
        let Ok(destination_url) = decrypt(&envelope) else {
            tx.rollback().await.ok();
            return Ok(ResolveAttemptOutcome::DecryptFailed);
        };

        let destination_scheme: String = r.get("destination_scheme");
        let max_opens: Option<i64> = r.get("max_opens");
        let successful_opens: i64 = r.get("successful_opens");
        let exhausted = max_opens.map(|m| successful_opens >= m).unwrap_or(false);

        if exhausted {
            // Immediately wipe encrypted URL once max opens reached (keep analytics until max_expires_at).
            sqlx::query(
                r#"
                UPDATE links
                SET destination_ciphertext = NULL,
                    destination_nonce = NULL,
                    wrapped_dek = NULL,
                    wrapped_dek_nonce = NULL
                WHERE id = $1
                "#,
            )
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(|e| StorageError::Database(e.to_string()))?;
        }

        tx.commit()
            .await
            .map_err(|e| StorageError::Database(e.to_string()))?;

        Ok(ResolveAttemptOutcome::Consumed {
            destination_url,
            destination_scheme,
            exhausted_after_this: exhausted,
        })
    }

    async fn expire_and_wipe_destination(
        &self,
        id: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, StorageError> {
        let res = sqlx::query(
            r#"
            UPDATE links
            SET status = 'expired',
                destination_ciphertext = NULL,
                destination_nonce = NULL,
                wrapped_dek = NULL,
                wrapped_dek_nonce = NULL
            WHERE id = $1
              AND status IN ('active', 'paused')
              AND (
                  expires_at <= $2
                  OR (max_opens IS NOT NULL AND successful_opens >= max_opens)
              )
            "#,
        )
        .bind(id)
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(|e| StorageError::Database(e.to_string()))?;
        Ok(res.rows_affected() > 0)
    }

    async fn update_policies(
        &self,
        id: &str,
        now: DateTime<Utc>,
        update: LinkPolicyUpdate,
    ) -> Result<LinkRecord, StorageError> {
        let started = std::time::Instant::now();
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| StorageError::Database(e.to_string()))?;

        let Some(row) = sqlx::query(
            r#"
            SELECT id, owner_user_id, status,
                   destination_ciphertext, destination_nonce, wrapped_dek, wrapped_dek_nonce, kek_version,
                   destination_scheme, admin_verifier, admin_key_version,
                   geo_allow_countries, geo_block_countries, block_tor, block_vpn, allowed_os,
                   allow_tracking_params, allowed_attribution_keys,
                   created_at, expires_at, max_expires_at, max_opens, successful_opens,
                   reputation_verdict, reputation_checked_at
            FROM links
            WHERE id = $1
            FOR UPDATE
            "#,
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| StorageError::Database(e.to_string()))?
        else {
            return Err(StorageError::NotFound);
        };

        let mut current = row_to_link(&row);

        // Evaluated inside the FOR UPDATE transaction. The link may have expired during the wait for it.
        let waited = Duration::from_std(started.elapsed()).unwrap_or_default();
        current.apply_update(now + waited, update)?;

        let os_strings: Vec<String> = current
            .allowed_os
            .iter()
            .map(|o| o.as_str().to_string())
            .collect();

        let affected = sqlx::query(
            r#"
            UPDATE links
            SET status = $2,
                geo_allow_countries = $3,
                geo_block_countries = $4,
                block_tor = $5,
                block_vpn = $6,
                allowed_os = $7,
                expires_at = $8,
                max_opens = $9,
                allowed_attribution_keys = $10,
                destination_ciphertext = CASE WHEN $11 THEN NULL ELSE destination_ciphertext END,
                destination_nonce = CASE WHEN $11 THEN NULL ELSE destination_nonce END,
                wrapped_dek = CASE WHEN $11 THEN NULL ELSE wrapped_dek END,
                wrapped_dek_nonce = CASE WHEN $11 THEN NULL ELSE wrapped_dek_nonce END
            WHERE id = $1
              AND status IN ('active', 'paused')
            "#,
        )
        .bind(id)
        .bind(status_to_str(current.status))
        .bind(&current.geo_allow_countries)
        .bind(&current.geo_block_countries)
        .bind(current.block_tor)
        .bind(current.block_vpn)
        .bind(&os_strings)
        .bind(current.expires_at)
        .bind(current.max_opens)
        .bind(&current.allowed_attribution_keys)
        .bind(current.envelope.is_none())
        .execute(&mut *tx)
        .await
        .map_err(|e| StorageError::Database(e.to_string()))?
        .rows_affected();

        if affected == 0 {
            return Err(StorageError::Conflict(
                "Link status changed concurrently.".into(),
            ));
        }

        tx.commit()
            .await
            .map_err(|e| StorageError::Database(e.to_string()))?;

        Ok(current)
    }

    async fn rotate_admin_verifier(
        &self,
        id: &str,
        version: i32,
        new_verifier: Vec<u8>,
    ) -> Result<i32, StorageError> {
        let row = sqlx::query(
            r#"
            UPDATE links
            SET admin_verifier = $2,
                admin_key_version = admin_key_version + 1
            WHERE id = $1 AND admin_key_version = $3
            RETURNING admin_key_version
            "#,
        )
        .bind(id)
        .bind(new_verifier)
        .bind(version)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| StorageError::Database(e.to_string()))?
        .ok_or_else(key_changed)?;

        Ok(row.get("admin_key_version"))
    }

    async fn delete_link_permanently(&self, id: &str) -> Result<bool, StorageError> {
        // CASCADE deletes link_analytics_* rows while `issued_ids` retains the ID.
        let res = sqlx::query("DELETE FROM links WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(|e| StorageError::Database(e.to_string()))?;
        Ok(res.rows_affected() > 0)
    }

    async fn try_acquire_cleanup_advisory_lock(
        &self,
    ) -> Result<Option<CleanupAdvisoryLockGuard>, StorageError> {
        let mut conn = self
            .pool
            .acquire()
            .await
            .map_err(|e| StorageError::Database(e.to_string()))?;
        let locked = sqlx::query_scalar::<_, bool>("SELECT pg_try_advisory_lock($1)")
            .bind(PG_CLEANUP_ADVISORY_LOCK_KEY)
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| StorageError::Database(e.to_string()))?;
        if locked {
            Ok(Some(CleanupAdvisoryLockGuard::Postgres(conn)))
        } else {
            Ok(None)
        }
    }

    async fn record_analytics(&self, event: AnalyticsEvent) -> Result<(), StorageError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| StorageError::Database(e.to_string()))?;

        sqlx::query(
            r#"
            INSERT INTO link_analytics_totals (
                link_id, total_successful_opens, allowed_requests, blocked_requests,
                rejected_bot_requests, direct_traffic, updated_at
            ) VALUES ($1, $2, $3, $4, $5, $6, NOW())
            ON CONFLICT (link_id) DO UPDATE SET
                total_successful_opens = link_analytics_totals.total_successful_opens + EXCLUDED.total_successful_opens,
                allowed_requests = link_analytics_totals.allowed_requests + EXCLUDED.allowed_requests,
                blocked_requests = link_analytics_totals.blocked_requests + EXCLUDED.blocked_requests,
                rejected_bot_requests = link_analytics_totals.rejected_bot_requests + EXCLUDED.rejected_bot_requests,
                direct_traffic = link_analytics_totals.direct_traffic + EXCLUDED.direct_traffic,
                updated_at = NOW()
            "#,
        )
        .bind(&event.link_id)
        .bind(i64::from(event.successful_open))
        .bind(i64::from(event.allowed_request))
        .bind(i64::from(event.blocked_request))
        .bind(i64::from(event.rejected_bot))
        .bind(i64::from(event.is_direct && event.successful_open))
        .execute(&mut *tx)
        .await
        .map_err(|e| StorageError::Database(e.to_string()))?;

        let bucket_hour = truncate_hour(event.timestamp);
        sqlx::query(
            r#"
            INSERT INTO link_analytics_timeseries (link_id, bucket_hour, successful_opens, blocked_requests)
            VALUES ($1, $2, $3, $4)
            ON CONFLICT (link_id, bucket_hour) DO UPDATE SET
                successful_opens = link_analytics_timeseries.successful_opens + EXCLUDED.successful_opens,
                blocked_requests = link_analytics_timeseries.blocked_requests + EXCLUDED.blocked_requests
            "#,
        )
        .bind(&event.link_id)
        .bind(bucket_hour)
        .bind(i64::from(event.successful_open))
        .bind(i64::from(event.blocked_request))
        .execute(&mut *tx)
        .await
        .map_err(|e| StorageError::Database(e.to_string()))?;

        let bucket_minute = truncate_minute(event.timestamp);
        sqlx::query(
            r#"
            INSERT INTO link_analytics_timeseries_minute (link_id, bucket_minute, successful_opens, blocked_requests)
            VALUES ($1, $2, $3, $4)
            ON CONFLICT (link_id, bucket_minute) DO UPDATE SET
                successful_opens = link_analytics_timeseries_minute.successful_opens + EXCLUDED.successful_opens,
                blocked_requests = link_analytics_timeseries_minute.blocked_requests + EXCLUDED.blocked_requests
            "#,
        )
        .bind(&event.link_id)
        .bind(bucket_minute)
        .bind(i64::from(event.successful_open))
        .bind(i64::from(event.blocked_request))
        .execute(&mut *tx)
        .await
        .map_err(|e| StorageError::Database(e.to_string()))?;

        if event.successful_open {
            let mut dim_names: Vec<String> = Vec::with_capacity(6 + event.attribution.len());
            let mut dim_labels: Vec<String> = Vec::with_capacity(6 + event.attribution.len());
            if let Some(c) = event.country {
                dim_names.push("country".to_string());
                dim_labels.push(c);
            }
            if let Some(o) = event.os {
                dim_names.push("os".to_string());
                dim_labels.push(o);
            }
            if let Some(b) = event.browser_family {
                dim_names.push("browser".to_string());
                dim_labels.push(b);
            }
            if let Some(d) = event.device_category {
                dim_names.push("device".to_string());
                dim_labels.push(d);
            }
            if let Some(r) = event.referrer_host {
                dim_names.push("referrer".to_string());
                dim_labels.push(r);
            }
            for (k, v) in event.attribution {
                dim_names.push("attribution".to_string());
                dim_labels.push(format!("{k}={v}"));
            }

            if !dim_names.is_empty() {
                // The totals row locked above serializes events per link, so the cap holds under load
                sqlx::query(
                    r#"
                    WITH incoming AS (
                        SELECT DISTINCT d.dim, d.lbl, EXISTS (
                            SELECT 1 FROM link_analytics_dimensions k
                            WHERE k.link_id = $1 AND k.dimension = d.dim AND k.label = d.lbl
                        ) AS known
                        FROM UNNEST($2::text[], $3::text[]) AS d(dim, lbl)
                    ), numbered AS (
                        SELECT i.*, ROW_NUMBER() OVER (PARTITION BY dim, known ORDER BY lbl) + (
                            SELECT COUNT(*) FROM link_analytics_dimensions k
                            WHERE k.link_id = $1 AND k.dimension = i.dim
                        ) AS place
                        FROM incoming i
                    )
                    INSERT INTO link_analytics_dimensions (link_id, dimension, label, count)
                    SELECT $1, dim, CASE WHEN known OR place <= $4 THEN lbl ELSE $5 END, COUNT(*)
                    FROM numbered
                    GROUP BY 2, 3
                    ON CONFLICT (link_id, dimension, label) DO UPDATE SET
                        count = link_analytics_dimensions.count + EXCLUDED.count
                    "#,
                )
                .bind(&event.link_id)
                .bind(&dim_names)
                .bind(&dim_labels)
                .bind(MAX_LABELS_PER_DIMENSION)
                .bind(OTHER_LABEL)
                .execute(&mut *tx)
                .await
                .map_err(|e| StorageError::Database(e.to_string()))?;
            }
        }

        tx.commit()
            .await
            .map_err(|e| StorageError::Database(e.to_string()))?;
        Ok(())
    }

    async fn get_analytics(
        &self,
        id: &str,
        granularity: AnalyticsGranularity,
    ) -> Result<Option<AnalyticsSummary>, StorageError> {
        let Some(tot) = sqlx::query(
            r#"
            SELECT total_successful_opens, allowed_requests, blocked_requests,
                   rejected_bot_requests, direct_traffic
            FROM link_analytics_totals WHERE link_id = $1
            "#,
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| StorageError::Database(e.to_string()))?
        else {
            return Ok(None);
        };

        let mut ts_rows = match granularity {
            AnalyticsGranularity::Minute => {
                sqlx::query(
                    r#"
                    SELECT bucket_minute AS bucket_start, successful_opens, blocked_requests
                    FROM link_analytics_timeseries_minute
                    WHERE link_id = $1
                    ORDER BY bucket_minute DESC
                    LIMIT 1440
                    "#,
                )
                .bind(id)
                .fetch_all(&self.pool)
                .await
            }
            AnalyticsGranularity::Hour => {
                sqlx::query(
                    r#"
                    SELECT bucket_hour AS bucket_start, successful_opens, blocked_requests
                    FROM link_analytics_timeseries
                    WHERE link_id = $1
                    ORDER BY bucket_hour DESC
                    LIMIT 744
                    "#,
                )
                .bind(id)
                .fetch_all(&self.pool)
                .await
            }
            AnalyticsGranularity::Day => {
                sqlx::query(
                    r#"
                    SELECT (date_trunc('day', bucket_hour AT TIME ZONE 'UTC') AT TIME ZONE 'UTC') AS bucket_start,
                           SUM(successful_opens)::BIGINT AS successful_opens,
                           SUM(blocked_requests)::BIGINT AS blocked_requests
                    FROM link_analytics_timeseries
                    WHERE link_id = $1
                    GROUP BY 1
                    ORDER BY 1 DESC
                    LIMIT 62
                    "#,
                )
                .bind(id)
                .fetch_all(&self.pool)
                .await
            }
        }
        .map_err(|e| StorageError::Database(e.to_string()))?;
        ts_rows.reverse();

        let dim_rows = sqlx::query(
            r#"
            SELECT dimension, label, count
            FROM link_analytics_dimensions
            WHERE link_id = $1
            ORDER BY count DESC
            "#,
        )
        .bind(id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| StorageError::Database(e.to_string()))?;

        let mut summary = AnalyticsSummary {
            granularity,
            total_successful_opens: tot.get("total_successful_opens"),
            allowed_requests: tot.get("allowed_requests"),
            blocked_requests: tot.get("blocked_requests"),
            rejected_bot_requests: tot.get("rejected_bot_requests"),
            direct_traffic: tot.get("direct_traffic"),
            timeseries: ts_rows
                .into_iter()
                .map(|r| {
                    let ts: DateTime<Utc> = r.get("bucket_start");
                    AnalyticsTimeseriesPoint {
                        bucket_start: ts,
                        bucket_hour: ts,
                        successful_opens: r.get("successful_opens"),
                        blocked_requests: r.get("blocked_requests"),
                    }
                })
                .collect(),
            countries: Vec::new(),
            operating_systems: Vec::new(),
            browsers: Vec::new(),
            devices: Vec::new(),
            referrers: Vec::new(),
            attribution: Vec::new(),
        };

        for r in dim_rows {
            let dim: String = r.get("dimension");
            let item = AnalyticsDimensionCount {
                label: r.get("label"),
                count: r.get("count"),
            };
            match dim.as_str() {
                "country" => summary.countries.push(item),
                "os" => summary.operating_systems.push(item),
                "browser" => summary.browsers.push(item),
                "device" => summary.devices.push(item),
                "referrer" => summary.referrers.push(item),
                "attribution" => summary.attribution.push(item),
                _ => {}
            }
        }

        Ok(Some(summary))
    }

    async fn list_user_links(&self, user_id: Uuid) -> Result<Vec<LinkRecord>, StorageError> {
        let rows = sqlx::query(
            r#"
            SELECT id, owner_user_id, status,
                   destination_ciphertext, destination_nonce, wrapped_dek, wrapped_dek_nonce, kek_version,
                   destination_scheme, admin_verifier, admin_key_version,
                   geo_allow_countries, geo_block_countries, block_tor, block_vpn, allowed_os,
                   allow_tracking_params, allowed_attribution_keys,
                   created_at, expires_at, max_expires_at, max_opens, successful_opens,
                   reputation_verdict, reputation_checked_at
            FROM links
            WHERE owner_user_id = $1
            ORDER BY created_at DESC
            LIMIT 200
            "#,
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| StorageError::Database(e.to_string()))?;

        Ok(rows.iter().map(row_to_link).collect())
    }

    async fn is_reportable_link(&self, id: &str, now: DateTime<Utc>) -> Result<bool, StorageError> {
        let row = sqlx::query(
            r#"
            SELECT EXISTS (
                SELECT 1
                FROM links
                WHERE id = $1
                  AND status IN ('active', 'paused')
                  AND expires_at > $2
                  AND destination_ciphertext IS NOT NULL
                  AND (max_opens IS NULL OR successful_opens < max_opens)
            ) AS reportable
            "#,
        )
        .bind(id)
        .bind(now)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| StorageError::Database(e.to_string()))?;

        Ok(row.get::<bool, _>("reportable"))
    }

    async fn create_abuse_report(
        &self,
        report: AbuseReportInput,
    ) -> Result<Option<Uuid>, StorageError> {
        let rt = match report.resource_type {
            ResourceType::Link => "link",
            ResourceType::Room => "room",
        };
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| StorageError::Database(e.to_string()))?;

        // One lock for all reports: the global cap below counts across resources
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext('abuse_reports'))")
            .execute(&mut *tx)
            .await
            .map_err(|e| StorageError::Database(e.to_string()))?;

        // Re-verify live link reportability inside the transaction (FOR SHARE) to prevent
        // races with concurrent admin block/delete!
        if report.resource_type == ResourceType::Link {
            let still_reportable: Option<String> = sqlx::query_scalar(
                r#"
                SELECT id
                FROM links
                WHERE id = $1
                  AND status IN ('active', 'paused')
                  AND expires_at > NOW()
                  AND destination_ciphertext IS NOT NULL
                  AND (max_opens IS NULL OR successful_opens < max_opens)
                FOR SHARE
                "#,
            )
            .bind(&report.resource_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| StorageError::Database(e.to_string()))?;
            if still_reportable.is_none() {
                return Ok(None);
            }
        }

        let resource_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM abuse_reports WHERE resource_type = $1 AND resource_id = $2",
        )
        .bind(rt)
        .bind(&report.resource_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| StorageError::Database(e.to_string()))?;

        if resource_count >= MAX_STORED_REPORTS_PER_RESOURCE {
            return Ok(None);
        }

        let global_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM abuse_reports")
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| StorageError::Database(e.to_string()))?;

        if global_count >= MAX_STORED_REPORTS_GLOBAL {
            tracing::warn!("Abuse report table is full, new reports are dropped");
            return Ok(None);
        }

        let row = sqlx::query(
            r#"
            INSERT INTO abuse_reports (resource_id, resource_type, category, details, reporter_ip_hash)
            VALUES ($1, $2, $3, $4, $5)
            RETURNING id
            "#,
        )
        .bind(&report.resource_id)
        .bind(rt)
        .bind(&report.category)
        .bind(&report.details)
        .bind(&report.reporter_ip_hash)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| StorageError::Database(e.to_string()))?;

        tx.commit()
            .await
            .map_err(|e| StorageError::Database(e.to_string()))?;

        Ok(Some(row.get("id")))
    }

    async fn purge_abuse_reports(&self, now: DateTime<Utc>) -> Result<u64, StorageError> {
        // Keeps reporters countable per resource without keeping anything derived from their address
        sqlx::query(
            r#"
            UPDATE abuse_reports r
            SET reporter_ip_hash = g.anonymous
            FROM (
                SELECT resource_type, resource_id, reporter_ip_hash,
                       'anon:' || MIN(id::text) AS anonymous
                FROM abuse_reports
                WHERE created_at < $1 AND reporter_ip_hash <> '' AND reporter_ip_hash NOT LIKE 'anon:%'
                GROUP BY resource_type, resource_id, reporter_ip_hash
            ) g
            WHERE r.created_at < $1
              AND r.resource_type = g.resource_type
              AND r.resource_id = g.resource_id
              AND r.reporter_ip_hash = g.reporter_ip_hash
            "#,
        )
        .bind(now - Duration::hours(REPORTER_HASH_RETENTION_HOURS))
        .execute(&self.pool)
        .await
        .map_err(|e| StorageError::Database(e.to_string()))?;

        // Small batches, so that no statement holds many rows. All stored reports fit into one run.
        const BATCH: i64 = 1_000;
        let mut deleted = 0;
        for _ in 0..=MAX_STORED_REPORTS_GLOBAL / BATCH {
            let batch = sqlx::query(
                r#"
                DELETE FROM abuse_reports
                WHERE id IN (
                    SELECT id FROM abuse_reports
                    WHERE created_at < $1
                       OR (status IN ('actioned', 'dismissed') AND updated_at < $2)
                    LIMIT $3
                )
                "#,
            )
            .bind(now - Duration::days(ABUSE_REPORT_RETENTION_DAYS))
            .bind(now - Duration::days(CLOSED_ABUSE_REPORT_RETENTION_DAYS))
            .bind(BATCH)
            .execute(&self.pool)
            .await
            .map_err(|e| StorageError::Database(e.to_string()))?
            .rows_affected();
            deleted += batch;
            if batch < BATCH as u64 {
                break;
            }
        }
        Ok(deleted)
    }

    async fn purge_expired(&self, now: DateTime<Utc>) -> Result<(u64, u64), StorageError> {
        // 1. Wipe destinations of expired and used-up links while retaining analytics until
        // max_expires_at. An edit in version 1.1.0 could leave a link used up without wiping it.
        let wiped = sqlx::query(
            r#"
            UPDATE links
            SET status = 'expired',
                destination_ciphertext = NULL,
                destination_nonce = NULL,
                wrapped_dek = NULL,
                wrapped_dek_nonce = NULL
            WHERE destination_ciphertext IS NOT NULL
              AND (
                  expires_at <= $1
                  OR (status IN ('active', 'paused') AND successful_opens >= max_opens)
              )
            "#,
        )
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(|e| StorageError::Database(e.to_string()))?
        .rows_affected();

        // 2. Delete links & cascaded analytics past max_expires_at (issued_ids stays intact)
        let deleted = sqlx::query("DELETE FROM links WHERE max_expires_at <= $1")
            .bind(now)
            .execute(&self.pool)
            .await
            .map_err(|e| StorageError::Database(e.to_string()))?
            .rows_affected();

        Ok((wiped, deleted))
    }

    async fn health_check(&self) -> Result<(), StorageError> {
        sqlx::query("SELECT 1")
            .execute(&self.pool)
            .await
            .map_err(|e| StorageError::Database(e.to_string()))?;
        Ok(())
    }
}

fn row_to_link(r: &sqlx::postgres::PgRow) -> LinkRecord {
    let ct: Option<Vec<u8>> = r.get("destination_ciphertext");
    let nonce: Option<Vec<u8>> = r.get("destination_nonce");
    let dek: Option<Vec<u8>> = r.get("wrapped_dek");
    let dek_nonce: Option<Vec<u8>> = r.get("wrapped_dek_nonce");
    let kek_version: i16 = r.get("kek_version");

    let envelope = match (ct, nonce, dek, dek_nonce) {
        (Some(c), Some(n), Some(d), Some(dn)) => Some(EncryptedUrlEnvelope {
            destination_ciphertext: c,
            destination_nonce: n,
            wrapped_dek: d,
            wrapped_dek_nonce: dn,
            kek_version,
        }),
        _ => None,
    };

    let os_raw: Vec<String> = r.get("allowed_os");
    let allowed_os = os_raw.iter().map(|s| str_to_os(s)).collect();
    let status_raw: String = r.get("status");
    let verdict_raw: String = r.get("reputation_verdict");

    LinkRecord {
        id: r.get("id"),
        owner_user_id: r.get("owner_user_id"),
        status: str_to_status(&status_raw),
        envelope,
        destination_scheme: r.get("destination_scheme"),
        admin_verifier: r.get("admin_verifier"),
        admin_key_version: r.get("admin_key_version"),
        geo_allow_countries: r.get("geo_allow_countries"),
        geo_block_countries: r.get("geo_block_countries"),
        block_tor: r.get("block_tor"),
        block_vpn: r.get("block_vpn"),
        allowed_os,
        allow_tracking_params: r.get("allow_tracking_params"),
        allowed_attribution_keys: r.get("allowed_attribution_keys"),
        created_at: r.get("created_at"),
        expires_at: r.get("expires_at"),
        max_expires_at: r.get("max_expires_at"),
        max_opens: r.get("max_opens"),
        successful_opens: r.get("successful_opens"),
        reputation_verdict: str_to_verdict(&verdict_raw),
        reputation_checked_at: r.get("reputation_checked_at"),
    }
}

/// Strictly atomic in-memory LinkRepository (used in fast unit/concurrency/API tests).
#[derive(Default)]
struct MemAnalytics {
    total_successful_opens: i64,
    allowed_requests: i64,
    blocked_requests: i64,
    rejected_bot_requests: i64,
    direct_traffic: i64,
    timeseries_minute: BTreeMap<DateTime<Utc>, (i64, i64)>,
    timeseries_hour: BTreeMap<DateTime<Utc>, (i64, i64)>,
    dimensions: HashMap<(String, String), i64>,
}

#[derive(Default)]
struct MemState {
    issued_ids: HashMap<String, ResourceType>,
    links: HashMap<String, LinkRecord>,
    analytics: HashMap<String, MemAnalytics>,
    abuse_reports: Vec<(Uuid, AbuseReportInput)>,
}

#[derive(Default)]
pub struct MemoryLinkRepository {
    state: Mutex<MemState>,
}

impl MemoryLinkRepository {
    pub fn new() -> Self {
        Self::default()
    }

    /// What a moderator's block does to a link, for tests without the PostgreSQL admin repository.
    pub async fn block_link(&self, id: &str) {
        if let Some(link) = self.state.lock().await.links.get_mut(id) {
            link.status = LinkStatus::BlockedMalicious;
            link.reputation_verdict = ReputationVerdict::Malicious;
        }
    }
}

#[async_trait]
impl LinkRepository for MemoryLinkRepository {
    async fn reserve_issued_id(
        &self,
        id: &str,
        resource_type: ResourceType,
    ) -> Result<(), StorageError> {
        let mut st = self.state.lock().await;
        if st.issued_ids.contains_key(id) {
            return Err(StorageError::IdCollision);
        }
        st.issued_ids.insert(id.to_string(), resource_type);
        Ok(())
    }

    async fn lookup_issued_id_type(&self, id: &str) -> Result<Option<ResourceType>, StorageError> {
        let st = self.state.lock().await;
        Ok(st.issued_ids.get(id).copied())
    }

    async fn create_link(&self, record: CreateLinkRecord) -> Result<(), StorageError> {
        let mut st = self.state.lock().await;
        if st.links.contains_key(&record.id)
            || st.issued_ids.get(&record.id) == Some(&ResourceType::Room)
        {
            return Err(StorageError::IdCollision);
        }
        st.issued_ids.insert(record.id.clone(), ResourceType::Link);
        let id = record.id.clone();
        st.links.insert(
            id.clone(),
            LinkRecord {
                id: record.id,
                owner_user_id: record.owner_user_id,
                status: LinkStatus::Active,
                envelope: Some(record.envelope),
                destination_scheme: record.destination_scheme,
                admin_verifier: record.admin_verifier,
                admin_key_version: 1,
                geo_allow_countries: record.geo_allow_countries,
                geo_block_countries: record.geo_block_countries,
                block_tor: record.block_tor,
                block_vpn: record.block_vpn,
                allowed_os: record.allowed_os,
                allow_tracking_params: record.allow_tracking_params,
                allowed_attribution_keys: record.allowed_attribution_keys,
                created_at: record.created_at,
                expires_at: record.expires_at,
                max_expires_at: record.max_expires_at,
                max_opens: record.max_opens,
                successful_opens: 0,
                reputation_verdict: record.reputation_verdict,
                reputation_checked_at: record.created_at,
            },
        );
        st.analytics.insert(id, MemAnalytics::default());
        Ok(())
    }

    async fn get_link(&self, id: &str) -> Result<Option<LinkRecord>, StorageError> {
        let st = self.state.lock().await;
        Ok(st.links.get(id).cloned())
    }

    async fn atomic_consume_open(
        &self,
        id: &str,
        now: DateTime<Utc>,
        expected_policy: &EvaluatedLinkPolicy,
        decrypt: &(dyn for<'a> Fn(&'a EncryptedUrlEnvelope) -> Result<String, iced_security::EnvelopeError>
              + Send
              + Sync),
    ) -> Result<ResolveAttemptOutcome, StorageError> {
        let mut st = self.state.lock().await;
        let Some(link) = st.links.get_mut(id) else {
            return Ok(ResolveAttemptOutcome::Unavailable);
        };
        if link.status != LinkStatus::Active || link.expires_at <= now {
            return Ok(ResolveAttemptOutcome::Unavailable);
        }
        if let Some(max) = link.max_opens {
            if link.successful_opens >= max {
                return Ok(ResolveAttemptOutcome::Unavailable);
            }
        }
        if link.geo_allow_countries != expected_policy.geo_allow_countries
            || link.geo_block_countries != expected_policy.geo_block_countries
            || link.block_tor != expected_policy.block_tor
            || link.block_vpn != expected_policy.block_vpn
            || link.allowed_os != expected_policy.allowed_os
        {
            return Ok(ResolveAttemptOutcome::Unavailable);
        }
        let Some(ref envelope) = link.envelope else {
            return Ok(ResolveAttemptOutcome::Unavailable);
        };

        // Decrypt BEFORE mutating open counter or wiping ciphertext!
        let Ok(destination_url) = decrypt(envelope) else {
            return Ok(ResolveAttemptOutcome::DecryptFailed);
        };

        link.successful_opens += 1;
        let exhausted = link
            .max_opens
            .map(|m| link.successful_opens >= m)
            .unwrap_or(false);
        if exhausted {
            link.status = LinkStatus::Expired;
            link.envelope = None;
        }

        Ok(ResolveAttemptOutcome::Consumed {
            destination_url,
            destination_scheme: link.destination_scheme.clone(),
            exhausted_after_this: exhausted,
        })
    }

    async fn expire_and_wipe_destination(
        &self,
        id: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, StorageError> {
        let mut st = self.state.lock().await;
        if let Some(link) = st.links.get_mut(id) {
            let actually_expired = link.expires_at <= now
                || link
                    .max_opens
                    .map(|max| link.successful_opens >= max)
                    .unwrap_or(false);
            if matches!(link.status, LinkStatus::Active | LinkStatus::Paused) && actually_expired {
                link.status = LinkStatus::Expired;
                link.envelope = None;
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn update_policies(
        &self,
        id: &str,
        now: DateTime<Utc>,
        update: LinkPolicyUpdate,
    ) -> Result<LinkRecord, StorageError> {
        let mut st = self.state.lock().await;
        let link = st.links.get_mut(id).ok_or(StorageError::NotFound)?;
        let mut next = link.clone();
        next.apply_update(now, update)?;
        *link = next.clone();
        Ok(next)
    }

    async fn rotate_admin_verifier(
        &self,
        id: &str,
        version: i32,
        new_verifier: Vec<u8>,
    ) -> Result<i32, StorageError> {
        let mut st = self.state.lock().await;
        let link = st.links.get_mut(id).ok_or_else(key_changed)?;
        if link.admin_key_version != version {
            return Err(key_changed());
        }
        link.admin_verifier = new_verifier;
        link.admin_key_version += 1;
        Ok(link.admin_key_version)
    }

    async fn delete_link_permanently(&self, id: &str) -> Result<bool, StorageError> {
        let mut st = self.state.lock().await;
        st.analytics.remove(id);
        Ok(st.links.remove(id).is_some())
    }

    async fn record_analytics(&self, event: AnalyticsEvent) -> Result<(), StorageError> {
        let mut st = self.state.lock().await;
        let a = st
            .analytics
            .get_mut(&event.link_id)
            .ok_or(StorageError::NotFound)?;
        if event.successful_open {
            a.total_successful_opens += 1;
        }
        if event.allowed_request {
            a.allowed_requests += 1;
        }
        if event.blocked_request {
            a.blocked_requests += 1;
        }
        if event.rejected_bot {
            a.rejected_bot_requests += 1;
        }
        if event.is_direct && event.successful_open {
            a.direct_traffic += 1;
        }
        let bucket_hour = truncate_hour(event.timestamp);
        let entry_h = a.timeseries_hour.entry(bucket_hour).or_insert((0, 0));
        if event.successful_open {
            entry_h.0 += 1;
        }
        if event.blocked_request {
            entry_h.1 += 1;
        }

        let bucket_min = truncate_minute(event.timestamp);
        let entry_m = a.timeseries_minute.entry(bucket_min).or_insert((0, 0));
        if event.successful_open {
            entry_m.0 += 1;
        }
        if event.blocked_request {
            entry_m.1 += 1;
        }

        if event.successful_open {
            let mut labels: BTreeSet<(&str, String)> = event
                .attribution
                .into_iter()
                .map(|(k, v)| ("attribution", format!("{k}={v}")))
                .collect();
            for (dimension, label) in [
                ("country", event.country),
                ("os", event.os),
                ("browser", event.browser_family),
                ("device", event.device_category),
                ("referrer", event.referrer_host),
            ] {
                labels.extend(label.map(|l| (dimension, l)));
            }
            for (dimension, label) in labels {
                let known = a.dimensions.keys().filter(|(d, _)| d == dimension).count() as i64;
                let mut key = (dimension.to_string(), label);
                if known >= MAX_LABELS_PER_DIMENSION && !a.dimensions.contains_key(&key) {
                    key.1 = OTHER_LABEL.into();
                }
                *a.dimensions.entry(key).or_default() += 1;
            }
        }
        Ok(())
    }

    async fn get_analytics(
        &self,
        id: &str,
        granularity: AnalyticsGranularity,
    ) -> Result<Option<AnalyticsSummary>, StorageError> {
        let st = self.state.lock().await;
        let Some(a) = st.analytics.get(id) else {
            return Ok(None);
        };
        let collect_dim = |name: &str| -> Vec<AnalyticsDimensionCount> {
            let mut v: Vec<_> = a
                .dimensions
                .iter()
                .filter(|((d, _), _)| d == name)
                .map(|((_, label), &count)| AnalyticsDimensionCount {
                    label: label.clone(),
                    count,
                })
                .collect();
            v.sort_by(|x, y| y.count.cmp(&x.count).then_with(|| x.label.cmp(&y.label)));
            v
        };

        let timeseries: Vec<AnalyticsTimeseriesPoint> = match granularity {
            AnalyticsGranularity::Minute => a
                .timeseries_minute
                .iter()
                .map(
                    |(&ts, &(successful_opens, blocked_requests))| AnalyticsTimeseriesPoint {
                        bucket_start: ts,
                        bucket_hour: ts,
                        successful_opens,
                        blocked_requests,
                    },
                )
                .collect(),
            AnalyticsGranularity::Hour => a
                .timeseries_hour
                .iter()
                .map(
                    |(&ts, &(successful_opens, blocked_requests))| AnalyticsTimeseriesPoint {
                        bucket_start: ts,
                        bucket_hour: ts,
                        successful_opens,
                        blocked_requests,
                    },
                )
                .collect(),
            AnalyticsGranularity::Day => {
                let mut by_day: BTreeMap<DateTime<Utc>, (i64, i64)> = BTreeMap::new();
                for (&ts, &(opens, blocked)) in &a.timeseries_hour {
                    let day = truncate_day(ts);
                    let e = by_day.entry(day).or_insert((0, 0));
                    e.0 += opens;
                    e.1 += blocked;
                }
                by_day
                    .into_iter()
                    .map(
                        |(ts, (successful_opens, blocked_requests))| AnalyticsTimeseriesPoint {
                            bucket_start: ts,
                            bucket_hour: ts,
                            successful_opens,
                            blocked_requests,
                        },
                    )
                    .collect()
            }
        };

        Ok(Some(AnalyticsSummary {
            granularity,
            total_successful_opens: a.total_successful_opens,
            allowed_requests: a.allowed_requests,
            blocked_requests: a.blocked_requests,
            rejected_bot_requests: a.rejected_bot_requests,
            direct_traffic: a.direct_traffic,
            timeseries,
            countries: collect_dim("country"),
            operating_systems: collect_dim("os"),
            browsers: collect_dim("browser"),
            devices: collect_dim("device"),
            referrers: collect_dim("referrer"),
            attribution: collect_dim("attribution"),
        }))
    }

    async fn list_user_links(&self, user_id: Uuid) -> Result<Vec<LinkRecord>, StorageError> {
        let st = self.state.lock().await;
        let mut links: Vec<_> = st
            .links
            .values()
            .filter(|l| l.owner_user_id == Some(user_id))
            .cloned()
            .collect();
        links.sort_by_key(|b| std::cmp::Reverse(b.created_at));
        Ok(links)
    }

    async fn is_reportable_link(&self, id: &str, now: DateTime<Utc>) -> Result<bool, StorageError> {
        let st = self.state.lock().await;
        let Some(link) = st.links.get(id) else {
            return Ok(false);
        };
        Ok(
            matches!(link.status, LinkStatus::Active | LinkStatus::Paused)
                && link.expires_at > now
                && link.envelope.is_some()
                && link
                    .max_opens
                    .map(|m| link.successful_opens < m)
                    .unwrap_or(true),
        )
    }

    async fn create_abuse_report(
        &self,
        report: AbuseReportInput,
    ) -> Result<Option<Uuid>, StorageError> {
        let mut st = self.state.lock().await;
        let res_cnt = st
            .abuse_reports
            .iter()
            .filter(|(_, r)| {
                r.resource_type == report.resource_type && r.resource_id == report.resource_id
            })
            .count() as i64;
        if res_cnt >= MAX_STORED_REPORTS_PER_RESOURCE
            || st.abuse_reports.len() as i64 >= MAX_STORED_REPORTS_GLOBAL
        {
            return Ok(None);
        }
        let id = Uuid::new_v4();
        st.abuse_reports.push((id, report));
        Ok(Some(id))
    }

    async fn purge_abuse_reports(&self, _now: DateTime<Utc>) -> Result<u64, StorageError> {
        Ok(0)
    }

    async fn purge_expired(&self, now: DateTime<Utc>) -> Result<(u64, u64), StorageError> {
        let mut st = self.state.lock().await;
        let mut wiped = 0u64;
        for link in st.links.values_mut() {
            if link.is_finished(now) && link.envelope.is_some() {
                link.status = LinkStatus::Expired;
                link.envelope = None;
                wiped += 1;
            }
        }
        let expired_ids: Vec<String> = st
            .links
            .iter()
            .filter(|(_, l)| l.max_expires_at <= now)
            .map(|(k, _)| k.clone())
            .collect();
        let deleted = expired_ids.len() as u64;
        for id in expired_ids {
            st.links.remove(&id);
            st.analytics.remove(&id);
        }
        Ok((wiped, deleted))
    }

    async fn health_check(&self) -> Result<(), StorageError> {
        Ok(())
    }
}

#[tokio::test]
async fn a_stalled_database_cannot_hold_room_creation_open() {
    use std::time::Duration;
    let stalled = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let options = sqlx::postgres::PgConnectOptions::new()
        .host("127.0.0.1")
        .port(stalled.local_addr().unwrap().port());
    let repo = PgLinkRepository::new(PgPool::connect_lazy_with(options));
    let reservation = repo.reserve_issued_id("AbCd123", ResourceType::Room);
    let result = tokio::time::timeout(Duration::from_secs(6), reservation)
        .await
        .expect("room creation must answer even if PostgreSQL never replies");
    assert!(matches!(result, Err(StorageError::Database(_))));
}
