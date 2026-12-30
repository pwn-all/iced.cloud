use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::RwLock;
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::StorageError;

pub const DETAILS_PREVIEW_MAX_CHARS: usize = 140;
pub const MIN_POW_DIFFICULTY_BITS: u8 = 8;
pub const MAX_POW_DIFFICULTY_BITS: u8 = 22;
pub const MIN_LINK_LIFETIME_DAYS: u32 = 1;
pub const MAX_LINK_LIFETIME_DAYS: u32 = 3650;
pub const DEFAULT_ANONYMOUS_LINK_LIFETIME_DAYS: u32 = 1;
pub const DEFAULT_REGISTERED_LINK_LIFETIME_DAYS: u32 = 31;

fn default_anonymous_link_lifetime_days() -> u32 {
    DEFAULT_ANONYMOUS_LINK_LIFETIME_DAYS
}

fn default_registered_link_lifetime_days() -> u32 {
    DEFAULT_REGISTERED_LINK_LIFETIME_DAYS
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynamicPowSettings {
    pub create_link_pow_enabled: bool,
    pub create_link_pow_difficulty: u8,
    pub abuse_report_pow_enabled: bool,
    pub abuse_report_pow_difficulty: u8,
    pub resolve_link_pow_difficulty: u8,
    #[serde(default = "default_anonymous_link_lifetime_days")]
    pub anonymous_link_lifetime_days: u32,
    #[serde(default = "default_registered_link_lifetime_days")]
    pub registered_link_lifetime_days: u32,
}

impl DynamicPowSettings {
    pub fn production_default(base_resolve_difficulty: u8) -> Self {
        Self {
            create_link_pow_enabled: true,
            create_link_pow_difficulty: 16,
            abuse_report_pow_enabled: true,
            abuse_report_pow_difficulty: 18,
            resolve_link_pow_difficulty: base_resolve_difficulty
                .clamp(MIN_POW_DIFFICULTY_BITS, MAX_POW_DIFFICULTY_BITS),
            anonymous_link_lifetime_days: DEFAULT_ANONYMOUS_LINK_LIFETIME_DAYS,
            registered_link_lifetime_days: DEFAULT_REGISTERED_LINK_LIFETIME_DAYS,
        }
    }

    pub fn testing_default(base_resolve_difficulty: u8) -> Self {
        Self {
            create_link_pow_enabled: false,
            create_link_pow_difficulty: 8,
            abuse_report_pow_enabled: true,
            abuse_report_pow_difficulty: 8,
            resolve_link_pow_difficulty: base_resolve_difficulty
                .clamp(MIN_POW_DIFFICULTY_BITS, MAX_POW_DIFFICULTY_BITS),
            anonymous_link_lifetime_days: DEFAULT_ANONYMOUS_LINK_LIFETIME_DAYS,
            registered_link_lifetime_days: DEFAULT_REGISTERED_LINK_LIFETIME_DAYS,
        }
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        let range = MIN_POW_DIFFICULTY_BITS..=MAX_POW_DIFFICULTY_BITS;
        if !range.contains(&self.create_link_pow_difficulty)
            || !range.contains(&self.abuse_report_pow_difficulty)
            || !range.contains(&self.resolve_link_pow_difficulty)
        {
            return Err("PoW difficulty must be between 8 and 22 bits.");
        }
        let days_range = MIN_LINK_LIFETIME_DAYS..=MAX_LINK_LIFETIME_DAYS;
        if !days_range.contains(&self.anonymous_link_lifetime_days)
            || !days_range.contains(&self.registered_link_lifetime_days)
        {
            return Err("Link lifetime must be between 1 and 3650 days.");
        }
        Ok(())
    }
}

/// Monotonically versioned dynamic PoW & link lifetime settings snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionedPowSettings {
    pub settings: DynamicPowSettings,
    pub version: u64,
}

/// Thread-safe live handle for zero-restart dynamic PoW configuration shared across API & link services.
/// Tracks a monotonic `version` so out-of-order reconciliation polls can never revert a newer update.
pub struct RuntimePowSettings {
    inner: RwLock<VersionedPowSettings>,
}

impl RuntimePowSettings {
    pub fn new(initial: DynamicPowSettings) -> Self {
        Self::new_versioned(initial, 0)
    }

    pub fn new_versioned(initial: DynamicPowSettings, version: u64) -> Self {
        Self {
            inner: RwLock::new(VersionedPowSettings {
                settings: initial,
                version,
            }),
        }
    }

    pub fn snapshot(&self) -> DynamicPowSettings {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .settings
    }

    pub fn versioned_snapshot(&self) -> VersionedPowSettings {
        *self.inner.read().unwrap_or_else(|e| e.into_inner())
    }

    pub fn version(&self) -> u64 {
        self.inner.read().unwrap_or_else(|e| e.into_inner()).version
    }

    pub fn update(&self, next: DynamicPowSettings) {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.settings = next;
        guard.version = guard.version.saturating_add(1);
    }

    /// Apply `next` ONLY if `version > current_version`. Returns `true` if applied.
    pub fn update_if_newer(&self, next: DynamicPowSettings, version: u64) -> bool {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if version > guard.version {
            guard.settings = next;
            guard.version = version;
            true
        } else {
            false
        }
    }
}

#[derive(Clone)]
pub struct AdminPanelConfig {
    pub url_hash_digest: Vec<u8>,
    pub password_salt: Vec<u8>,
    pub password_hash: Vec<u8>,
    pub pbkdf2_iterations: i32,
    pub created_at: DateTime<Utc>,
}

impl std::fmt::Debug for AdminPanelConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminPanelConfig")
            .field("url_hash_digest", &"[REDACTED]")
            .field("password_salt", &"[REDACTED]")
            .field("password_hash", &"[REDACTED]")
            .field("pbkdf2_iterations", &self.pbkdf2_iterations)
            .field("created_at", &self.created_at)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AbuseReportRecord {
    pub id: Uuid,
    pub resource_id: String,
    pub resource_type: String,
    pub category: String,
    pub details: String,
    pub status: String,
    pub moderator_notes: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// Live link status if `resource_type == "link"` and link still exists.
    pub link_status: Option<String>,
    /// Live link reputation verdict if `resource_type == "link"` and link still exists.
    pub link_reputation_verdict: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AbuseResourceGroup {
    pub resource_id: String,
    pub resource_type: String,
    pub group_status: String,
    pub total_reports: i64,
    pub open_reports: i64,
    pub reviewing_reports: i64,
    pub actioned_reports: i64,
    pub dismissed_reports: i64,
    pub unique_reporters: i64,
    pub categories: Vec<String>,
    pub details_preview: String,
    pub details_truncated: bool,
    pub latest_moderator_notes: String,
    pub first_report_at: DateTime<Utc>,
    pub last_report_at: DateTime<Utc>,
    pub link_status: Option<String>,
    pub link_reputation_verdict: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct AbuseReportFilter {
    /// Strict allowlist value or None (`"open" | "reviewing" | "actioned" | "dismissed"`).
    pub status: Option<String>,
    /// Strict allowlist value or None (`"phishing" | "malware" | "scam" | "spam" | "illegal" | "other"`).
    pub category: Option<String>,
    /// Strict allowlist value or None (`"link" | "room"`).
    pub resource_type: Option<String>,
    /// Optional exact validated 7-char Base58 resource ID.
    pub resource_id: Option<String>,
    /// Optional sanitized plain-text substring search (max 64 chars, wildcards stripped).
    pub search_query: Option<String>,
    pub limit: i64,
    pub offset: i64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct AbuseStatusCounts {
    pub open: i64,
    pub reviewing: i64,
    pub actioned: i64,
    pub dismissed: i64,
    pub total: i64,
    pub total_raw_reports: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AbuseGroupListPage {
    pub groups: Vec<AbuseResourceGroup>,
    pub total: i64,
    pub counts: AbuseStatusCounts,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResourceReportsPage {
    pub reports: Vec<AbuseReportRecord>,
    pub total: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ModerationAction {
    BlockLink,
    DeleteLink,
    MarkReviewing,
    DismissAll,
    ReopenAll,
}

impl ModerationAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::BlockLink => "block_link",
            Self::DeleteLink => "delete_link",
            Self::MarkReviewing => "mark_reviewing",
            Self::DismissAll => "dismiss_all",
            Self::ReopenAll => "reopen_all",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ResourceModerationResult {
    pub resource_id: String,
    pub resource_type: String,
    pub action: String,
    pub updated_reports: u64,
    pub link_status: Option<String>,
}

#[async_trait]
pub trait AdminRepository: Send + Sync {
    async fn is_initialized(&self) -> Result<bool, StorageError>;
    async fn get_config(&self) -> Result<Option<AdminPanelConfig>, StorageError>;
    /// Atomically insert singleton admin configuration once. Returns `true` if inserted, `false` if already initialized.
    async fn create_config_once(&self, cfg: &AdminPanelConfig) -> Result<bool, StorageError>;

    async fn list_abuse_groups(
        &self,
        filter: &AbuseReportFilter,
    ) -> Result<AbuseGroupListPage, StorageError>;

    async fn list_resource_reports(
        &self,
        resource_type: &str,
        resource_id: &str,
        limit: i64,
        offset: i64,
    ) -> Result<ResourceReportsPage, StorageError>;

    async fn moderate_resource(
        &self,
        resource_type: &str,
        resource_id: &str,
        action: ModerationAction,
        moderator_notes: &str,
    ) -> Result<ResourceModerationResult, StorageError>;

    async fn delete_resource_reports(
        &self,
        resource_type: &str,
        resource_id: &str,
    ) -> Result<u64, StorageError>;

    async fn get_abuse_report(&self, id: Uuid) -> Result<Option<AbuseReportRecord>, StorageError>;
    async fn update_abuse_report(
        &self,
        id: Uuid,
        status: &str,
        moderator_notes: &str,
    ) -> Result<Option<AbuseReportRecord>, StorageError>;
    async fn delete_abuse_report(&self, id: Uuid) -> Result<bool, StorageError>;

    async fn get_pow_settings(&self) -> Result<Option<DynamicPowSettings>, StorageError>;
    async fn save_pow_settings(&self, settings: DynamicPowSettings) -> Result<(), StorageError>;
    async fn get_pow_settings_versioned(
        &self,
    ) -> Result<Option<VersionedPowSettings>, StorageError>;
    /// Persist settings and return the new strictly monotonic version committed in storage.
    async fn save_pow_settings_versioned(
        &self,
        settings: DynamicPowSettings,
    ) -> Result<u64, StorageError>;
}

pub struct PgAdminRepository {
    pool: PgPool,
}

impl PgAdminRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn row_to_abuse_report(row: &sqlx::postgres::PgRow) -> AbuseReportRecord {
    AbuseReportRecord {
        id: row.get("id"),
        resource_id: row.get("resource_id"),
        resource_type: row.get("resource_type"),
        category: row.get("category"),
        details: row.get("details"),
        status: row.get("status"),
        moderator_notes: row.get("moderator_notes"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
        link_status: row.try_get("link_status").ok().flatten(),
        link_reputation_verdict: row.try_get("link_reputation_verdict").ok().flatten(),
    }
}

#[async_trait]
impl AdminRepository for PgAdminRepository {
    async fn is_initialized(&self) -> Result<bool, StorageError> {
        let row = sqlx::query("SELECT EXISTS(SELECT 1 FROM admin_panel_config WHERE id = 1) AS ok")
            .fetch_one(&self.pool)
            .await
            .map_err(|e| StorageError::Database(e.to_string()))?;
        Ok(row.get::<bool, _>("ok"))
    }

    async fn get_config(&self) -> Result<Option<AdminPanelConfig>, StorageError> {
        let row = sqlx::query(
            r#"
            SELECT url_hash_digest, password_salt, password_hash, pbkdf2_iterations, created_at
            FROM admin_panel_config
            WHERE id = 1
            "#,
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| StorageError::Database(e.to_string()))?;

        Ok(row.map(|r| AdminPanelConfig {
            url_hash_digest: r.get("url_hash_digest"),
            password_salt: r.get("password_salt"),
            password_hash: r.get("password_hash"),
            pbkdf2_iterations: r.get("pbkdf2_iterations"),
            created_at: r.get("created_at"),
        }))
    }

    async fn create_config_once(&self, cfg: &AdminPanelConfig) -> Result<bool, StorageError> {
        let res = sqlx::query(
            r#"
            INSERT INTO admin_panel_config
                (id, url_hash_digest, password_salt, password_hash, pbkdf2_iterations, created_at)
            VALUES (1, $1, $2, $3, $4, $5)
            ON CONFLICT (id) DO NOTHING
            "#,
        )
        .bind(&cfg.url_hash_digest)
        .bind(&cfg.password_salt)
        .bind(&cfg.password_hash)
        .bind(cfg.pbkdf2_iterations)
        .bind(cfg.created_at)
        .execute(&self.pool)
        .await
        .map_err(|e| StorageError::Database(e.to_string()))?;

        Ok(res.rows_affected() == 1)
    }

    async fn list_abuse_groups(
        &self,
        filter: &AbuseReportFilter,
    ) -> Result<AbuseGroupListPage, StorageError> {
        let search_like = filter.search_query.as_ref().map(|q| format!("%{q}%"));
        let limit = filter.limit.clamp(1, 100);
        let offset = filter.offset.max(0);

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| StorageError::Database(e.to_string()))?;

        let total: i64 = sqlx::query_scalar(
            r#"
            WITH grouped AS (
                SELECT
                    ar.resource_type,
                    ar.resource_id,
                    CASE
                        WHEN COUNT(*) FILTER (WHERE ar.status = 'open') > 0 THEN 'open'
                        WHEN COUNT(*) FILTER (WHERE ar.status = 'reviewing') > 0 THEN 'reviewing'
                        WHEN COUNT(*) FILTER (WHERE ar.status = 'actioned') > 0 THEN 'actioned'
                        ELSE 'dismissed'
                    END AS group_status
                FROM abuse_reports ar
                WHERE ($1::TEXT IS NULL OR ar.resource_type = $1)
                  AND ($2::TEXT IS NULL OR ar.resource_id = $2)
                GROUP BY ar.resource_type, ar.resource_id
                HAVING BOOL_OR(
                    ($4::TEXT IS NULL OR ar.category = $4)
                    AND (
                        $5::TEXT IS NULL
                        OR ar.details ILIKE $5
                        OR ar.moderator_notes ILIKE $5
                        OR ar.resource_id ILIKE $5
                    )
                )
            )
            SELECT COUNT(*)::BIGINT
            FROM grouped
            WHERE ($3::TEXT IS NULL OR group_status = $3)
            "#,
        )
        .bind(filter.resource_type.as_deref())
        .bind(filter.resource_id.as_deref())
        .bind(filter.status.as_deref())
        .bind(filter.category.as_deref())
        .bind(search_like.as_deref())
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| StorageError::Database(e.to_string()))?;

        let rows = sqlx::query(
            r#"
            WITH grouped AS (
                SELECT
                    ar.resource_type,
                    ar.resource_id,
                    COUNT(*)::BIGINT AS total_reports,
                    COUNT(*) FILTER (WHERE ar.status = 'open')::BIGINT AS open_reports,
                    COUNT(*) FILTER (WHERE ar.status = 'reviewing')::BIGINT AS reviewing_reports,
                    COUNT(*) FILTER (WHERE ar.status = 'actioned')::BIGINT AS actioned_reports,
                    COUNT(*) FILTER (WHERE ar.status = 'dismissed')::BIGINT AS dismissed_reports,
                    GREATEST(
                        COUNT(DISTINCT NULLIF(ar.reporter_ip_hash, ''))::BIGINT,
                        CASE WHEN COUNT(*) > 0 THEN 1::BIGINT ELSE 0::BIGINT END
                    ) AS unique_reporters,
                    ARRAY_AGG(DISTINCT ar.category ORDER BY ar.category) AS categories,
                    MIN(ar.created_at) AS first_report_at,
                    MAX(ar.created_at) AS last_report_at,
                    CASE
                        WHEN COUNT(*) FILTER (WHERE ar.status = 'open') > 0 THEN 'open'
                        WHEN COUNT(*) FILTER (WHERE ar.status = 'reviewing') > 0 THEN 'reviewing'
                        WHEN COUNT(*) FILTER (WHERE ar.status = 'actioned') > 0 THEN 'actioned'
                        ELSE 'dismissed'
                    END AS group_status
                FROM abuse_reports ar
                WHERE ($1::TEXT IS NULL OR ar.resource_type = $1)
                  AND ($2::TEXT IS NULL OR ar.resource_id = $2)
                GROUP BY ar.resource_type, ar.resource_id
                HAVING BOOL_OR(
                    ($4::TEXT IS NULL OR ar.category = $4)
                    AND (
                        $5::TEXT IS NULL
                        OR ar.details ILIKE $5
                        OR ar.moderator_notes ILIKE $5
                        OR ar.resource_id ILIKE $5
                    )
                )
            )
            SELECT
                g.resource_type,
                g.resource_id,
                g.group_status,
                g.total_reports,
                g.open_reports,
                g.reviewing_reports,
                g.actioned_reports,
                g.dismissed_reports,
                g.unique_reporters,
                g.categories,
                g.first_report_at,
                g.last_report_at,
                COALESCE(LEFT(d.details, 140), '') AS details_preview,
                (COALESCE(char_length(d.details) > 140, FALSE) OR g.total_reports > 1) AS details_truncated,
                COALESCE(n.moderator_notes, '') AS latest_moderator_notes,
                l.status AS link_status,
                l.reputation_verdict AS link_reputation_verdict
            FROM grouped g
            LEFT JOIN LATERAL (
                SELECT r.details
                FROM abuse_reports r
                WHERE r.resource_type = g.resource_type
                  AND r.resource_id = g.resource_id
                  AND r.details <> ''
                ORDER BY r.created_at DESC, r.id DESC
                LIMIT 1
            ) d ON TRUE
            LEFT JOIN LATERAL (
                SELECT r.moderator_notes
                FROM abuse_reports r
                WHERE r.resource_type = g.resource_type
                  AND r.resource_id = g.resource_id
                  AND r.moderator_notes <> ''
                ORDER BY r.updated_at DESC, r.id DESC
                LIMIT 1
            ) n ON TRUE
            LEFT JOIN links l
                ON g.resource_type = 'link' AND l.id = g.resource_id
            WHERE ($3::TEXT IS NULL OR g.group_status = $3)
            ORDER BY g.last_report_at DESC, g.resource_type DESC, g.resource_id DESC
            LIMIT $6 OFFSET $7
            "#,
        )
        .bind(filter.resource_type.as_deref())
        .bind(filter.resource_id.as_deref())
        .bind(filter.status.as_deref())
        .bind(filter.category.as_deref())
        .bind(search_like.as_deref())
        .bind(limit)
        .bind(offset)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| StorageError::Database(e.to_string()))?;

        let counts_row = sqlx::query(
            r#"
            WITH all_groups AS (
                SELECT
                    COUNT(*)::BIGINT AS raw_cnt,
                    CASE
                        WHEN COUNT(*) FILTER (WHERE status = 'open') > 0 THEN 'open'
                        WHEN COUNT(*) FILTER (WHERE status = 'reviewing') > 0 THEN 'reviewing'
                        WHEN COUNT(*) FILTER (WHERE status = 'actioned') > 0 THEN 'actioned'
                        ELSE 'dismissed'
                    END AS eff_status
                FROM abuse_reports
                GROUP BY resource_type, resource_id
            )
            SELECT
                COUNT(*) FILTER (WHERE eff_status = 'open')::BIGINT AS open_cnt,
                COUNT(*) FILTER (WHERE eff_status = 'reviewing')::BIGINT AS reviewing_cnt,
                COUNT(*) FILTER (WHERE eff_status = 'actioned')::BIGINT AS actioned_cnt,
                COUNT(*) FILTER (WHERE eff_status = 'dismissed')::BIGINT AS dismissed_cnt,
                COUNT(*)::BIGINT AS total_cnt,
                COALESCE(SUM(raw_cnt), 0)::BIGINT AS total_raw
            FROM all_groups
            "#,
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| StorageError::Database(e.to_string()))?;

        tx.commit()
            .await
            .map_err(|e| StorageError::Database(e.to_string()))?;

        let groups = rows
            .iter()
            .map(|r| AbuseResourceGroup {
                resource_id: r.get("resource_id"),
                resource_type: r.get("resource_type"),
                group_status: r.get("group_status"),
                total_reports: r.get("total_reports"),
                open_reports: r.get("open_reports"),
                reviewing_reports: r.get("reviewing_reports"),
                actioned_reports: r.get("actioned_reports"),
                dismissed_reports: r.get("dismissed_reports"),
                unique_reporters: r.get("unique_reporters"),
                categories: r.get("categories"),
                details_preview: r.get("details_preview"),
                details_truncated: r.get("details_truncated"),
                latest_moderator_notes: r.get("latest_moderator_notes"),
                first_report_at: r.get("first_report_at"),
                last_report_at: r.get("last_report_at"),
                link_status: r.try_get("link_status").ok().flatten(),
                link_reputation_verdict: r.try_get("link_reputation_verdict").ok().flatten(),
            })
            .collect();

        let counts = AbuseStatusCounts {
            open: counts_row.get("open_cnt"),
            reviewing: counts_row.get("reviewing_cnt"),
            actioned: counts_row.get("actioned_cnt"),
            dismissed: counts_row.get("dismissed_cnt"),
            total: counts_row.get("total_cnt"),
            total_raw_reports: counts_row.get("total_raw"),
        };

        Ok(AbuseGroupListPage {
            groups,
            total,
            counts,
        })
    }

    async fn list_resource_reports(
        &self,
        resource_type: &str,
        resource_id: &str,
        limit: i64,
        offset: i64,
    ) -> Result<ResourceReportsPage, StorageError> {
        let limit = limit.clamp(1, 100);
        let offset = offset.max(0);

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| StorageError::Database(e.to_string()))?;

        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)::BIGINT FROM abuse_reports WHERE resource_type = $1 AND resource_id = $2",
        )
        .bind(resource_type)
        .bind(resource_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| StorageError::Database(e.to_string()))?;

        let rows = sqlx::query(
            r#"
            SELECT
                ar.id, ar.resource_id, ar.resource_type, ar.category, ar.details,
                ar.status, ar.moderator_notes, ar.created_at, ar.updated_at,
                l.status AS link_status,
                l.reputation_verdict AS link_reputation_verdict
            FROM abuse_reports ar
            LEFT JOIN links l
                ON ar.resource_type = 'link' AND l.id = ar.resource_id
            WHERE ar.resource_type = $1
              AND ar.resource_id = $2
            ORDER BY ar.created_at DESC, ar.id DESC
            LIMIT $3 OFFSET $4
            "#,
        )
        .bind(resource_type)
        .bind(resource_id)
        .bind(limit)
        .bind(offset)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| StorageError::Database(e.to_string()))?;

        tx.commit()
            .await
            .map_err(|e| StorageError::Database(e.to_string()))?;

        Ok(ResourceReportsPage {
            reports: rows.iter().map(row_to_abuse_report).collect(),
            total,
        })
    }

    async fn moderate_resource(
        &self,
        resource_type: &str,
        resource_id: &str,
        action: ModerationAction,
        moderator_notes: &str,
    ) -> Result<ResourceModerationResult, StorageError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| StorageError::Database(e.to_string()))?;

        let (target_status, only_unfinished, next_link_status) = match action {
            ModerationAction::BlockLink => {
                if resource_type != "link" {
                    return Err(StorageError::Conflict(
                        "BlockLink is only supported for short links.".into(),
                    ));
                }
                let updated_link = sqlx::query(
                    r#"
                    UPDATE links
                    SET status = 'blocked_malicious',
                        reputation_verdict = 'malicious'
                    WHERE id = $1
                    RETURNING status
                    "#,
                )
                .bind(resource_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| StorageError::Database(e.to_string()))?;

                let Some(row) = updated_link else {
                    return Err(StorageError::NotFound);
                };
                ("actioned", true, Some(row.get::<String, _>("status")))
            }
            ModerationAction::DeleteLink => {
                if resource_type != "link" {
                    return Err(StorageError::Conflict(
                        "DeleteLink is only supported for short links.".into(),
                    ));
                }
                let deleted = sqlx::query("DELETE FROM links WHERE id = $1 RETURNING id")
                    .bind(resource_id)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(|e| StorageError::Database(e.to_string()))?;
                if deleted.is_none() {
                    return Err(StorageError::NotFound);
                }
                ("actioned", true, None)
            }
            ModerationAction::MarkReviewing => ("reviewing", true, None),
            ModerationAction::DismissAll => ("dismissed", true, None),
            ModerationAction::ReopenAll => ("open", false, None),
        };

        let updated_reports = if only_unfinished {
            sqlx::query(
                r#"
                UPDATE abuse_reports
                SET status = $3,
                    moderator_notes = CASE WHEN $4 <> '' THEN $4 ELSE moderator_notes END,
                    updated_at = NOW()
                WHERE resource_type = $1
                  AND resource_id = $2
                  AND status IN ('open', 'reviewing')
                "#,
            )
            .bind(resource_type)
            .bind(resource_id)
            .bind(target_status)
            .bind(moderator_notes)
            .execute(&mut *tx)
            .await
            .map_err(|e| StorageError::Database(e.to_string()))?
            .rows_affected()
        } else {
            sqlx::query(
                r#"
                UPDATE abuse_reports
                SET status = $3,
                    moderator_notes = CASE WHEN $4 <> '' THEN $4 ELSE moderator_notes END,
                    updated_at = NOW()
                WHERE resource_type = $1
                  AND resource_id = $2
                "#,
            )
            .bind(resource_type)
            .bind(resource_id)
            .bind(target_status)
            .bind(moderator_notes)
            .execute(&mut *tx)
            .await
            .map_err(|e| StorageError::Database(e.to_string()))?
            .rows_affected()
        };

        let resolved_link_status = if resource_type == "link" && next_link_status.is_none() {
            if action == ModerationAction::DeleteLink {
                None
            } else {
                sqlx::query_scalar::<_, String>("SELECT status FROM links WHERE id = $1")
                    .bind(resource_id)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(|e| StorageError::Database(e.to_string()))?
            }
        } else {
            next_link_status
        };

        tx.commit()
            .await
            .map_err(|e| StorageError::Database(e.to_string()))?;

        Ok(ResourceModerationResult {
            resource_id: resource_id.to_string(),
            resource_type: resource_type.to_string(),
            action: action.as_str().to_string(),
            updated_reports,
            link_status: resolved_link_status,
        })
    }

    async fn delete_resource_reports(
        &self,
        resource_type: &str,
        resource_id: &str,
    ) -> Result<u64, StorageError> {
        let res =
            sqlx::query("DELETE FROM abuse_reports WHERE resource_type = $1 AND resource_id = $2")
                .bind(resource_type)
                .bind(resource_id)
                .execute(&self.pool)
                .await
                .map_err(|e| StorageError::Database(e.to_string()))?;
        Ok(res.rows_affected())
    }

    async fn get_abuse_report(&self, id: Uuid) -> Result<Option<AbuseReportRecord>, StorageError> {
        let row = sqlx::query(
            r#"
            SELECT
                ar.id, ar.resource_id, ar.resource_type, ar.category, ar.details,
                ar.status, ar.moderator_notes, ar.created_at, ar.updated_at,
                l.status AS link_status,
                l.reputation_verdict AS link_reputation_verdict
            FROM abuse_reports ar
            LEFT JOIN links l
                ON ar.resource_type = 'link' AND l.id = ar.resource_id
            WHERE ar.id = $1
            "#,
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| StorageError::Database(e.to_string()))?;

        Ok(row.as_ref().map(row_to_abuse_report))
    }

    async fn update_abuse_report(
        &self,
        id: Uuid,
        status: &str,
        moderator_notes: &str,
    ) -> Result<Option<AbuseReportRecord>, StorageError> {
        // One statement: a second query could return what another moderator changed in between
        let row = sqlx::query(
            r#"
            WITH ar AS (
                UPDATE abuse_reports
                SET status = $2,
                    moderator_notes = $3,
                    updated_at = NOW()
                WHERE id = $1
                RETURNING *
            )
            SELECT
                ar.id, ar.resource_id, ar.resource_type, ar.category, ar.details,
                ar.status, ar.moderator_notes, ar.created_at, ar.updated_at,
                l.status AS link_status,
                l.reputation_verdict AS link_reputation_verdict
            FROM ar
            LEFT JOIN links l
                ON ar.resource_type = 'link' AND l.id = ar.resource_id
            "#,
        )
        .bind(id)
        .bind(status)
        .bind(moderator_notes)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| StorageError::Database(e.to_string()))?;

        Ok(row.as_ref().map(row_to_abuse_report))
    }

    async fn delete_abuse_report(&self, id: Uuid) -> Result<bool, StorageError> {
        let res = sqlx::query("DELETE FROM abuse_reports WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(|e| StorageError::Database(e.to_string()))?;
        Ok(res.rows_affected() > 0)
    }

    async fn get_pow_settings(&self) -> Result<Option<DynamicPowSettings>, StorageError> {
        Ok(self.get_pow_settings_versioned().await?.map(|v| v.settings))
    }

    async fn save_pow_settings(&self, settings: DynamicPowSettings) -> Result<(), StorageError> {
        let _ = self.save_pow_settings_versioned(settings).await?;
        Ok(())
    }

    async fn get_pow_settings_versioned(
        &self,
    ) -> Result<Option<VersionedPowSettings>, StorageError> {
        let row = sqlx::query(
            r#"
            SELECT
                create_link_pow_enabled,
                create_link_pow_difficulty,
                abuse_report_pow_enabled,
                abuse_report_pow_difficulty,
                resolve_link_pow_difficulty,
                anonymous_link_lifetime_days,
                registered_link_lifetime_days,
                (EXTRACT(EPOCH FROM updated_at) * 1000000)::BIGINT AS version
            FROM runtime_security_settings
            WHERE id = 1
            "#,
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| StorageError::Database(e.to_string()))?;

        Ok(row.map(|r| VersionedPowSettings {
            settings: DynamicPowSettings {
                create_link_pow_enabled: r.get("create_link_pow_enabled"),
                create_link_pow_difficulty: (r.get::<i16, _>("create_link_pow_difficulty") as u8)
                    .clamp(MIN_POW_DIFFICULTY_BITS, MAX_POW_DIFFICULTY_BITS),
                abuse_report_pow_enabled: r.get("abuse_report_pow_enabled"),
                abuse_report_pow_difficulty: (r.get::<i16, _>("abuse_report_pow_difficulty") as u8)
                    .clamp(MIN_POW_DIFFICULTY_BITS, MAX_POW_DIFFICULTY_BITS),
                resolve_link_pow_difficulty: (r.get::<i16, _>("resolve_link_pow_difficulty") as u8)
                    .clamp(MIN_POW_DIFFICULTY_BITS, MAX_POW_DIFFICULTY_BITS),
                anonymous_link_lifetime_days: (r
                    .get::<i32, _>("anonymous_link_lifetime_days")
                    .max(1) as u32)
                    .clamp(MIN_LINK_LIFETIME_DAYS, MAX_LINK_LIFETIME_DAYS),
                registered_link_lifetime_days: (r
                    .get::<i32, _>("registered_link_lifetime_days")
                    .max(1) as u32)
                    .clamp(MIN_LINK_LIFETIME_DAYS, MAX_LINK_LIFETIME_DAYS),
            },
            version: r.get::<i64, _>("version").max(1) as u64,
        }))
    }

    async fn save_pow_settings_versioned(
        &self,
        settings: DynamicPowSettings,
    ) -> Result<u64, StorageError> {
        let version: i64 = sqlx::query_scalar(
            r#"
            INSERT INTO runtime_security_settings (
                id,
                create_link_pow_enabled,
                create_link_pow_difficulty,
                abuse_report_pow_enabled,
                abuse_report_pow_difficulty,
                resolve_link_pow_difficulty,
                anonymous_link_lifetime_days,
                registered_link_lifetime_days,
                updated_at
            ) VALUES (1, $1, $2, $3, $4, $5, $6, $7, NOW())
            ON CONFLICT (id) DO UPDATE SET
                create_link_pow_enabled = EXCLUDED.create_link_pow_enabled,
                create_link_pow_difficulty = EXCLUDED.create_link_pow_difficulty,
                abuse_report_pow_enabled = EXCLUDED.abuse_report_pow_enabled,
                abuse_report_pow_difficulty = EXCLUDED.abuse_report_pow_difficulty,
                resolve_link_pow_difficulty = EXCLUDED.resolve_link_pow_difficulty,
                anonymous_link_lifetime_days = EXCLUDED.anonymous_link_lifetime_days,
                registered_link_lifetime_days = EXCLUDED.registered_link_lifetime_days,
                updated_at = GREATEST(NOW(), runtime_security_settings.updated_at + INTERVAL '1 microsecond')
            RETURNING (EXTRACT(EPOCH FROM updated_at) * 1000000)::BIGINT
            "#,
        )
        .bind(settings.create_link_pow_enabled)
        .bind(settings.create_link_pow_difficulty as i16)
        .bind(settings.abuse_report_pow_enabled)
        .bind(settings.abuse_report_pow_difficulty as i16)
        .bind(settings.resolve_link_pow_difficulty as i16)
        .bind(settings.anonymous_link_lifetime_days as i32)
        .bind(settings.registered_link_lifetime_days as i32)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| StorageError::Database(e.to_string()))?;
        Ok(version.max(1) as u64)
    }
}

#[derive(Default)]
struct MemAdminState {
    config: Option<AdminPanelConfig>,
    reports: Vec<(AbuseReportRecord, String)>, // (record, reporter_ip_hash)
    link_statuses: BTreeMap<String, String>,
    pow_settings: Option<VersionedPowSettings>,
    pow_version_seq: u64,
}

/// In-memory repository for unit and integration tests.
#[derive(Default)]
pub struct MemoryAdminRepository {
    state: Mutex<MemAdminState>,
}

impl MemoryAdminRepository {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn seed_report(&self, record: AbuseReportRecord) {
        self.seed_report_with_reporter(record, "reporter-1").await;
    }

    pub async fn seed_report_with_reporter(
        &self,
        record: AbuseReportRecord,
        reporter_ip_hash: &str,
    ) {
        let mut st = self.state.lock().await;
        if let Some(ls) = &record.link_status {
            st.link_statuses
                .insert(record.resource_id.clone(), ls.clone());
        }
        st.reports.push((record, reporter_ip_hash.to_string()));
    }
}

fn effective_group_status(open: i64, reviewing: i64, actioned: i64) -> &'static str {
    if open > 0 {
        "open"
    } else if reviewing > 0 {
        "reviewing"
    } else if actioned > 0 {
        "actioned"
    } else {
        "dismissed"
    }
}

#[async_trait]
impl AdminRepository for MemoryAdminRepository {
    async fn is_initialized(&self) -> Result<bool, StorageError> {
        Ok(self.state.lock().await.config.is_some())
    }

    async fn get_config(&self) -> Result<Option<AdminPanelConfig>, StorageError> {
        Ok(self.state.lock().await.config.clone())
    }

    async fn create_config_once(&self, cfg: &AdminPanelConfig) -> Result<bool, StorageError> {
        let mut st = self.state.lock().await;
        if st.config.is_some() {
            return Ok(false);
        }
        st.config = Some(cfg.clone());
        Ok(true)
    }

    async fn list_abuse_groups(
        &self,
        filter: &AbuseReportFilter,
    ) -> Result<AbuseGroupListPage, StorageError> {
        let st = self.state.lock().await;

        let mut all_by_key: BTreeMap<(String, String), Vec<&(AbuseReportRecord, String)>> =
            BTreeMap::new();
        for entry in &st.reports {
            all_by_key
                .entry((entry.0.resource_type.clone(), entry.0.resource_id.clone()))
                .or_default()
                .push(entry);
        }

        let mut counts = AbuseStatusCounts {
            total_raw_reports: st.reports.len() as i64,
            ..Default::default()
        };

        let q_lower = filter.search_query.as_ref().map(|q| q.to_lowercase());
        let mut groups = Vec::new();

        for ((rt, rid), entries) in all_by_key {
            let open_reports = entries.iter().filter(|(r, _)| r.status == "open").count() as i64;
            let reviewing_reports = entries
                .iter()
                .filter(|(r, _)| r.status == "reviewing")
                .count() as i64;
            let actioned_reports = entries
                .iter()
                .filter(|(r, _)| r.status == "actioned")
                .count() as i64;
            let dismissed_reports = entries
                .iter()
                .filter(|(r, _)| r.status == "dismissed")
                .count() as i64;
            let eff = effective_group_status(open_reports, reviewing_reports, actioned_reports);

            counts.total += 1;
            match eff {
                "open" => counts.open += 1,
                "reviewing" => counts.reviewing += 1,
                "actioned" => counts.actioned += 1,
                _ => counts.dismissed += 1,
            }

            if let Some(ref f_rt) = filter.resource_type {
                if &rt != f_rt {
                    continue;
                }
            }
            if let Some(ref f_rid) = filter.resource_id {
                if &rid != f_rid {
                    continue;
                }
            }

            if let Some(ref f_status) = filter.status {
                if eff != f_status {
                    continue;
                }
            }

            let matches_having = entries.iter().any(|(r, _)| {
                if let Some(ref c) = filter.category {
                    if &r.category != c {
                        return false;
                    }
                }
                if let Some(ref q) = q_lower {
                    if !r.details.to_lowercase().contains(q)
                        && !r.moderator_notes.to_lowercase().contains(q)
                        && !r.resource_id.to_lowercase().contains(q)
                    {
                        return false;
                    }
                }
                true
            });
            if !matches_having {
                continue;
            }

            let mut sorted = entries.clone();
            sorted.sort_by_key(|(r, _)| std::cmp::Reverse(r.created_at));
            let first_report_at = sorted
                .last()
                .map(|(r, _)| r.created_at)
                .unwrap_or_else(Utc::now);
            let last_report_at = sorted
                .first()
                .map(|(r, _)| r.created_at)
                .unwrap_or_else(Utc::now);

            let categories: Vec<String> = sorted
                .iter()
                .map(|(r, _)| r.category.clone())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();

            let unique_set: BTreeSet<&str> = sorted
                .iter()
                .map(|(_, h)| h.as_str())
                .filter(|h| !h.is_empty())
                .collect();
            let unique_reporters = (unique_set.len() as i64).max(1);

            let latest_details = sorted
                .iter()
                .find(|(r, _)| !r.details.is_empty())
                .map(|(r, _)| r.details.as_str())
                .unwrap_or("");
            let details_preview: String = latest_details
                .chars()
                .take(DETAILS_PREVIEW_MAX_CHARS)
                .collect();
            let details_truncated =
                latest_details.chars().count() > DETAILS_PREVIEW_MAX_CHARS || sorted.len() > 1;

            let latest_moderator_notes = sorted
                .iter()
                .find(|(r, _)| !r.moderator_notes.is_empty())
                .map(|(r, _)| r.moderator_notes.clone())
                .unwrap_or_default();

            let link_status = st
                .link_statuses
                .get(&rid)
                .cloned()
                .or_else(|| sorted.first().and_then(|(r, _)| r.link_status.clone()));
            let link_reputation_verdict = sorted
                .first()
                .and_then(|(r, _)| r.link_reputation_verdict.clone());

            groups.push(AbuseResourceGroup {
                resource_id: rid,
                resource_type: rt,
                group_status: eff.to_string(),
                total_reports: sorted.len() as i64,
                open_reports,
                reviewing_reports,
                actioned_reports,
                dismissed_reports,
                unique_reporters,
                categories,
                details_preview,
                details_truncated,
                latest_moderator_notes,
                first_report_at,
                last_report_at,
                link_status,
                link_reputation_verdict,
            });
        }

        groups.sort_by_key(|g| std::cmp::Reverse(g.last_report_at));
        let total = groups.len() as i64;
        let offset = filter.offset.max(0) as usize;
        let limit = filter.limit.clamp(1, 100) as usize;
        let page = groups.into_iter().skip(offset).take(limit).collect();

        Ok(AbuseGroupListPage {
            groups: page,
            total,
            counts,
        })
    }

    async fn list_resource_reports(
        &self,
        resource_type: &str,
        resource_id: &str,
        limit: i64,
        offset: i64,
    ) -> Result<ResourceReportsPage, StorageError> {
        let st = self.state.lock().await;
        let mut list: Vec<AbuseReportRecord> = st
            .reports
            .iter()
            .filter(|(r, _)| r.resource_type == resource_type && r.resource_id == resource_id)
            .map(|(r, _)| {
                let mut cloned = r.clone();
                if let Some(ls) = st.link_statuses.get(&cloned.resource_id) {
                    cloned.link_status = Some(ls.clone());
                }
                cloned
            })
            .collect();
        list.sort_by_key(|r| std::cmp::Reverse(r.created_at));
        let total = list.len() as i64;
        let offset = offset.max(0) as usize;
        let limit = limit.clamp(1, 100) as usize;
        Ok(ResourceReportsPage {
            reports: list.into_iter().skip(offset).take(limit).collect(),
            total,
        })
    }

    async fn moderate_resource(
        &self,
        resource_type: &str,
        resource_id: &str,
        action: ModerationAction,
        moderator_notes: &str,
    ) -> Result<ResourceModerationResult, StorageError> {
        let mut st = self.state.lock().await;
        let (target_status, only_unfinished, link_status) = match action {
            ModerationAction::BlockLink => {
                if resource_type != "link" {
                    return Err(StorageError::Conflict("Only links can be blocked.".into()));
                }
                st.link_statuses
                    .insert(resource_id.to_string(), "blocked_malicious".to_string());
                ("actioned", true, Some("blocked_malicious".to_string()))
            }
            ModerationAction::DeleteLink => {
                if resource_type != "link" {
                    return Err(StorageError::Conflict("Only links can be deleted.".into()));
                }
                st.link_statuses.remove(resource_id);
                ("actioned", true, None)
            }
            ModerationAction::MarkReviewing => (
                "reviewing",
                true,
                st.link_statuses.get(resource_id).cloned(),
            ),
            ModerationAction::DismissAll => (
                "dismissed",
                true,
                st.link_statuses.get(resource_id).cloned(),
            ),
            ModerationAction::ReopenAll => {
                ("open", false, st.link_statuses.get(resource_id).cloned())
            }
        };

        let mut updated = 0u64;
        for (r, _) in st.reports.iter_mut() {
            if r.resource_type == resource_type && r.resource_id == resource_id {
                if only_unfinished && !matches!(r.status.as_str(), "open" | "reviewing") {
                    continue;
                }
                r.status = target_status.to_string();
                if !moderator_notes.is_empty() {
                    r.moderator_notes = moderator_notes.to_string();
                }
                r.updated_at = Utc::now();
                r.link_status = link_status.clone();
                updated += 1;
            }
        }

        Ok(ResourceModerationResult {
            resource_id: resource_id.to_string(),
            resource_type: resource_type.to_string(),
            action: action.as_str().to_string(),
            updated_reports: updated,
            link_status,
        })
    }

    async fn delete_resource_reports(
        &self,
        resource_type: &str,
        resource_id: &str,
    ) -> Result<u64, StorageError> {
        let mut st = self.state.lock().await;
        let before = st.reports.len();
        st.reports
            .retain(|(r, _)| !(r.resource_type == resource_type && r.resource_id == resource_id));
        Ok((before - st.reports.len()) as u64)
    }

    async fn get_abuse_report(&self, id: Uuid) -> Result<Option<AbuseReportRecord>, StorageError> {
        let st = self.state.lock().await;
        Ok(st
            .reports
            .iter()
            .find(|(r, _)| r.id == id)
            .map(|(r, _)| r.clone()))
    }

    async fn update_abuse_report(
        &self,
        id: Uuid,
        status: &str,
        moderator_notes: &str,
    ) -> Result<Option<AbuseReportRecord>, StorageError> {
        let mut st = self.state.lock().await;
        if let Some((r, _)) = st.reports.iter_mut().find(|(r, _)| r.id == id) {
            r.status = status.to_string();
            r.moderator_notes = moderator_notes.to_string();
            r.updated_at = Utc::now();
            return Ok(Some(r.clone()));
        }
        Ok(None)
    }

    async fn delete_abuse_report(&self, id: Uuid) -> Result<bool, StorageError> {
        let mut st = self.state.lock().await;
        let before = st.reports.len();
        st.reports.retain(|(r, _)| r.id != id);
        Ok(st.reports.len() < before)
    }

    async fn get_pow_settings(&self) -> Result<Option<DynamicPowSettings>, StorageError> {
        Ok(self.state.lock().await.pow_settings.map(|v| v.settings))
    }

    async fn save_pow_settings(&self, settings: DynamicPowSettings) -> Result<(), StorageError> {
        let _ = self.save_pow_settings_versioned(settings).await?;
        Ok(())
    }

    async fn get_pow_settings_versioned(
        &self,
    ) -> Result<Option<VersionedPowSettings>, StorageError> {
        Ok(self.state.lock().await.pow_settings)
    }

    async fn save_pow_settings_versioned(
        &self,
        settings: DynamicPowSettings,
    ) -> Result<u64, StorageError> {
        let mut st = self.state.lock().await;
        st.pow_version_seq = st.pow_version_seq.saturating_add(1);
        let version = st.pow_version_seq;
        st.pow_settings = Some(VersionedPowSettings { settings, version });
        Ok(version)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_settings_keep_their_lifetimes_and_production_requires_proof_of_work() {
        let legacy: DynamicPowSettings = serde_json::from_value(serde_json::json!({
            "create_link_pow_enabled":true,"create_link_pow_difficulty":16,
            "abuse_report_pow_enabled":true,"abuse_report_pow_difficulty":18,
            "resolve_link_pow_difficulty":22
        }))
        .unwrap();
        assert_eq!(legacy.anonymous_link_lifetime_days, 1);
        assert_eq!(legacy.registered_link_lifetime_days, 31);
        assert_eq!(DynamicPowSettings::production_default(24), legacy);
        assert_eq!(
            DynamicPowSettings::production_default(0).resolve_link_pow_difficulty,
            8
        );
        let mut settings = legacy;
        settings.validate().unwrap();
        settings.abuse_report_pow_difficulty = 23;
        assert!(settings.validate().unwrap_err().contains("difficulty"));
        settings.abuse_report_pow_difficulty = 8;
        settings.registered_link_lifetime_days = 3651;
        assert!(settings.validate().unwrap_err().contains("lifetime"));
        settings.registered_link_lifetime_days = 3650;
        settings.validate().unwrap();
    }

    #[tokio::test]
    async fn stale_broadcast_cannot_replace_the_latest_saved_settings() {
        let repo = MemoryAdminRepository::new();
        assert!(repo.get_pow_settings().await.unwrap().is_none());
        let old = DynamicPowSettings::production_default(16);
        let new = DynamicPowSettings::production_default(20);
        repo.save_pow_settings(old).await.unwrap();
        let initial = repo.get_pow_settings_versioned().await.unwrap().unwrap();
        let live = RuntimePowSettings::new_versioned(initial.settings, initial.version);
        let version = repo.save_pow_settings_versioned(new).await.unwrap();
        assert!(version > initial.version);
        assert_eq!(repo.get_pow_settings().await.unwrap(), Some(new));
        assert!(live.update_if_newer(new, version));
        assert!(!live.update_if_newer(old, version));
        assert!(!live.update_if_newer(old, initial.version));
        let current = live.versioned_snapshot();
        assert_eq!(current.settings, new);
        assert_eq!(current.version, version);
    }

    #[tokio::test]
    async fn search_matches_one_report_but_counts_whole_groups_before_pagination() {
        let repo = MemoryAdminRepository::new();
        let now = Utc::now();
        let record = |resource: &str, status: &str, category: &str, text: &str| AbuseReportRecord {
            id: Uuid::new_v4(),
            resource_type: "room".into(),
            resource_id: resource.into(),
            category: category.into(),
            details: text.into(),
            status: status.into(),
            moderator_notes: String::new(),
            created_at: now,
            updated_at: now,
            link_status: None,
            link_reputation_verdict: None,
        };
        let open = record("AbCd123", "open", "spam", "phoney address");
        let id = open.id;
        repo.seed_report(open).await;
        repo.seed_report(record("AbCd123", "dismissed", "other", "wrong PIN"))
            .await;
        repo.seed_report(record("AbCd124", "actioned", "spam", "wrong pin"))
            .await;
        for (start, count, status) in [
            (125, 2, "reviewing"),
            (127, 2, "open"),
            (129, 4, "dismissed"),
        ] {
            for number in start..start + count {
                repo.seed_report(record(
                    &format!("AbCd{number}"),
                    status,
                    "other",
                    "unrelated",
                ))
                .await;
            }
        }
        let mut filter = AbuseReportFilter {
            search_query: Some("Pin".into()),
            category: Some("spam".into()),
            limit: 1,
            ..Default::default()
        };
        let page = repo.list_abuse_groups(&filter).await.unwrap();
        assert_eq!(page.total, 1);
        assert_eq!(page.groups[0].resource_id, "AbCd124");
        assert_eq!(page.counts.total_raw_reports, 11);
        assert_eq!(page.counts.total, 10);
        assert_eq!(
            (
                page.counts.actioned,
                page.counts.reviewing,
                page.counts.open,
                page.counts.dismissed
            ),
            (1, 2, 3, 4)
        );
        filter.category = None;
        filter.resource_id = Some("AbCd123".into());
        let page = repo.list_abuse_groups(&filter).await.unwrap();
        assert_eq!(page.groups[0].group_status, "open");
        assert_eq!(page.groups[0].total_reports, 2);
        assert_eq!(page.groups[0].unique_reporters, 1);
        assert_eq!(
            repo.get_abuse_report(id).await.unwrap().unwrap().details,
            "phoney address"
        );
        assert_eq!(
            repo.delete_resource_reports("room", "AbCd123")
                .await
                .unwrap(),
            2
        );
        assert!(repo.get_abuse_report(id).await.unwrap().is_none());
        assert_eq!(
            repo.list_abuse_groups(&filter).await.unwrap().counts.total,
            9
        );
    }

    #[test]
    fn admin_config_diagnostics_hide_the_password_and_url_material() {
        let cfg = AdminPanelConfig {
            url_hash_digest: vec![11; 32],
            password_salt: vec![22; 32],
            password_hash: vec![33; 32],
            pbkdf2_iterations: 310000,
            created_at: Utc::now(),
        };
        let log = format!("{cfg:?}");
        assert!(log.contains("310000"));
        for field in [cfg.url_hash_digest, cfg.password_hash, cfg.password_salt] {
            assert!(!log.contains(&format!("{field:?}")));
        }
    }
}
