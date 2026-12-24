use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use iced_common::ReputationVerdict;
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};
use std::collections::HashMap;
use tokio::sync::Mutex;

use crate::StorageError;

/// What is known about a host itself. Signals of a single URL must not end up here: the record is
/// shared by all URLs of the host.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainReputationRecord {
    pub host: String,
    pub registrable_domain: String,
    pub verdict: ReputationVerdict,
    pub reasons: Vec<String>,
    pub registered_at: Option<DateTime<Utc>>,
    pub domain_age_days: Option<i32>,
    pub vt_malicious: Option<i32>,
    pub vt_suspicious: Option<i32>,
    pub gsb_flagged: bool,
    pub quad9_blocked: bool,
    pub cf_malware_blocked: bool,
    pub last_scanned_at: DateTime<Utc>,
}

#[async_trait]
pub trait DomainReputationStore: Send + Sync {
    async fn get_domain(&self, host: &str) -> Result<Option<DomainReputationRecord>, StorageError>;
    /// Keeps a row with a later `last_scanned_at`. Two scans can overlap, and an incomplete one, which
    /// is dated back, must not replace a complete one.
    async fn upsert_domain(&self, record: &DomainReputationRecord) -> Result<(), StorageError>;
    /// Delete domain reputation records whose `last_scanned_at` is older than `cutoff` (e.g., 30 days).
    async fn purge_older_than(&self, cutoff: DateTime<Utc>) -> Result<u64, StorageError>;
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

pub struct PgDomainReputationStore {
    pool: PgPool,
}

impl PgDomainReputationStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl DomainReputationStore for PgDomainReputationStore {
    async fn get_domain(&self, host: &str) -> Result<Option<DomainReputationRecord>, StorageError> {
        let row = sqlx::query(
            r#"
            SELECT host, registrable_domain, verdict, reasons, registered_at, domain_age_days,
                   vt_malicious, vt_suspicious, gsb_flagged, quad9_blocked, cf_malware_blocked,
                   last_scanned_at
            FROM domain_reputation_cache
            WHERE host = $1
            "#,
        )
        .bind(host)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| StorageError::Database(e.to_string()))?;

        let Some(r) = row else {
            return Ok(None);
        };

        let reasons_val: serde_json::Value = r.get("reasons");
        let reasons: Vec<String> = serde_json::from_value(reasons_val).unwrap_or_default();

        Ok(Some(DomainReputationRecord {
            host: r.get("host"),
            registrable_domain: r.get("registrable_domain"),
            verdict: str_to_verdict(r.get("verdict")),
            reasons,
            registered_at: r.get("registered_at"),
            domain_age_days: r.get("domain_age_days"),
            vt_malicious: r.get("vt_malicious"),
            vt_suspicious: r.get("vt_suspicious"),
            gsb_flagged: r.get("gsb_flagged"),
            quad9_blocked: r.get("quad9_blocked"),
            cf_malware_blocked: r.get("cf_malware_blocked"),
            last_scanned_at: r.get("last_scanned_at"),
        }))
    }

    async fn upsert_domain(&self, record: &DomainReputationRecord) -> Result<(), StorageError> {
        let reasons_json =
            serde_json::to_value(&record.reasons).unwrap_or_else(|_| serde_json::json!([]));

        sqlx::query(
            r#"
            INSERT INTO domain_reputation_cache (
                host, registrable_domain, verdict, reasons, registered_at, domain_age_days,
                vt_malicious, vt_suspicious, gsb_flagged, quad9_blocked, cf_malware_blocked,
                last_scanned_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
            ON CONFLICT (host) DO UPDATE SET
                registrable_domain = EXCLUDED.registrable_domain,
                verdict = EXCLUDED.verdict,
                reasons = EXCLUDED.reasons,
                registered_at = COALESCE(EXCLUDED.registered_at, domain_reputation_cache.registered_at),
                domain_age_days = COALESCE(EXCLUDED.domain_age_days, domain_reputation_cache.domain_age_days),
                vt_malicious = EXCLUDED.vt_malicious,
                vt_suspicious = EXCLUDED.vt_suspicious,
                gsb_flagged = EXCLUDED.gsb_flagged,
                quad9_blocked = EXCLUDED.quad9_blocked,
                cf_malware_blocked = EXCLUDED.cf_malware_blocked,
                last_scanned_at = EXCLUDED.last_scanned_at
            WHERE domain_reputation_cache.last_scanned_at <= EXCLUDED.last_scanned_at
            "#,
        )
        .bind(&record.host)
        .bind(&record.registrable_domain)
        .bind(verdict_to_str(record.verdict))
        .bind(reasons_json)
        .bind(record.registered_at)
        .bind(record.domain_age_days)
        .bind(record.vt_malicious)
        .bind(record.vt_suspicious)
        .bind(record.gsb_flagged)
        .bind(record.quad9_blocked)
        .bind(record.cf_malware_blocked)
        .bind(record.last_scanned_at)
        .execute(&self.pool)
        .await
        .map_err(|e| StorageError::Database(e.to_string()))?;

        Ok(())
    }

    async fn purge_older_than(&self, cutoff: DateTime<Utc>) -> Result<u64, StorageError> {
        let res = sqlx::query(
            r#"
            DELETE FROM domain_reputation_cache
            WHERE last_scanned_at < $1
            "#,
        )
        .bind(cutoff)
        .execute(&self.pool)
        .await
        .map_err(|e| StorageError::Database(e.to_string()))?;

        Ok(res.rows_affected())
    }
}

/// Deterministic in-memory implementation for unit & integration tests.
#[derive(Default)]
pub struct MemoryDomainReputationStore {
    rows: Mutex<HashMap<String, DomainReputationRecord>>,
}

impl MemoryDomainReputationStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl DomainReputationStore for MemoryDomainReputationStore {
    async fn get_domain(&self, host: &str) -> Result<Option<DomainReputationRecord>, StorageError> {
        Ok(self.rows.lock().await.get(host).cloned())
    }

    async fn upsert_domain(&self, record: &DomainReputationRecord) -> Result<(), StorageError> {
        let mut rows = self.rows.lock().await;
        let newer = |row: &DomainReputationRecord| row.last_scanned_at > record.last_scanned_at;
        if !rows.get(&record.host).is_some_and(newer) {
            rows.insert(record.host.clone(), record.clone());
        }
        Ok(())
    }

    async fn purge_older_than(&self, cutoff: DateTime<Utc>) -> Result<u64, StorageError> {
        let mut guard = self.rows.lock().await;
        let before = guard.len();
        guard.retain(|_, v| v.last_scanned_at >= cutoff);
        Ok((before - guard.len()) as u64)
    }
}

/// Helper to check whether a cached record is still within the 24h (or configured) scan window.
pub fn is_record_fresh(
    record: &DomainReputationRecord,
    now: DateTime<Utc>,
    ttl_hours: i64,
) -> bool {
    now - record.last_scanned_at < Duration::hours(ttl_hours.max(1))
}
