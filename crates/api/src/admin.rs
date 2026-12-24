use chrono::Utc;
use iced_common::{generate_token, is_valid_public_id, ApiError, ErrorCode};
use iced_core::AppConfig;
use iced_security::{
    compute_admin_panel_hash_digest, is_valid_admin_panel_hash, pbkdf2_hmac_sha256,
    sanitize_admin_search_query, validate_abuse_category, validate_abuse_status,
    validate_admin_password_policy, validate_and_sanitize_note, verify_admin_panel_hash,
    verify_pbkdf2_password, ADMIN_PBKDF2_ITERATIONS, MAX_ADMIN_NOTE_LEN,
};
use iced_storage::{
    AbuseGroupListPage, AbuseReportFilter, AbuseReportRecord, AdminPanelConfig, AdminRepository,
    BanStatus, ClusterBus, DynamicPowSettings, EphemeralStore, ModerationAction, RateLimiter,
    ResourceModerationResult, ResourceReportsPage, RuntimePowSettings, StorageError,
    CLUSTER_BROADCAST_CHANNEL,
};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use uuid::Uuid;

pub const ADMIN_PANEL_SESSION_TTL_SECS: u64 = 1800; // 30 minutes

const BASE58_ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

#[derive(Deserialize)]
pub struct AdminSetupRequest {
    pub password: String,
    pub password_confirm: String,
    #[serde(default)]
    pub setup_token: Option<String>,
}

impl std::fmt::Debug for AdminSetupRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminSetupRequest")
            .field("password", &"[REDACTED]")
            .field("password_confirm", &"[REDACTED]")
            .field(
                "setup_token",
                &self.setup_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

#[derive(Debug, Serialize)]
pub struct AdminSetupResponse {
    pub url_hash: String,
    pub admin_path: String,
}

#[derive(Deserialize)]
pub struct AdminLoginRequest {
    pub password: String,
}

impl std::fmt::Debug for AdminLoginRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminLoginRequest")
            .field("password", &"[REDACTED]")
            .finish()
    }
}

#[derive(Serialize)]
pub struct AdminLoginResult {
    pub session_token: String,
    pub csrf_token: String,
    pub expires_in_secs: u64,
}

#[derive(Debug, Serialize, Deserialize)]
struct AdminPanelSessionData {
    hash_digest_hex: String,
    csrf_token: String,
}

#[derive(Debug, Deserialize)]
pub struct AdminAbuseListQuery {
    #[serde(default = "default_status_filter")]
    pub status: String,
    #[serde(default = "default_all_filter")]
    pub category: String,
    #[serde(default = "default_all_filter")]
    pub resource_type: String,
    #[serde(default)]
    pub resource_id: String,
    #[serde(default)]
    pub q: String,
    #[serde(default = "default_limit")]
    pub limit: i64,
    #[serde(default)]
    pub offset: i64,
}

#[derive(Debug, Deserialize)]
pub struct ResourceReportsQuery {
    #[serde(default = "default_resource_reports_limit")]
    pub limit: i64,
    #[serde(default)]
    pub offset: i64,
}

fn default_status_filter() -> String {
    "open".to_string()
}

fn default_all_filter() -> String {
    "all".to_string()
}

fn default_limit() -> i64 {
    25
}

fn default_resource_reports_limit() -> i64 {
    20
}

#[derive(Debug, Deserialize)]
pub struct UpdateAbuseReportRequest {
    pub status: String,
    #[serde(default)]
    pub moderator_notes: String,
}

#[derive(Debug, Deserialize)]
pub struct ModerateResourceRequest {
    pub action: ModerationAction,
    #[serde(default)]
    pub moderator_notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PowSettingsBroadcast {
    pub kind: String,
    pub version: u64,
    pub settings: DynamicPowSettings,
}

pub const POW_SETTINGS_BROADCAST_KIND: &str = "pow_settings_updated";

pub struct AdminPanelService {
    config: Arc<AppConfig>,
    admin_repo: Arc<dyn AdminRepository>,
    ephemeral: Arc<dyn EphemeralStore>,
    cluster_bus: Arc<dyn ClusterBus>,
    rate_limiter: Arc<RateLimiter>,
    pow_settings: Arc<RuntimePowSettings>,
    pbkdf2_iterations: u32,
}

impl AdminPanelService {
    pub fn new(
        config: Arc<AppConfig>,
        admin_repo: Arc<dyn AdminRepository>,
        ephemeral: Arc<dyn EphemeralStore>,
        cluster_bus: Arc<dyn ClusterBus>,
        rate_limiter: Arc<RateLimiter>,
        pow_settings: Arc<RuntimePowSettings>,
    ) -> Self {
        let pbkdf2_iterations = if cfg!(test) {
            10_000
        } else {
            ADMIN_PBKDF2_ITERATIONS
        };
        Self {
            config,
            admin_repo,
            ephemeral,
            cluster_bus,
            rate_limiter,
            pow_settings,
            pbkdf2_iterations,
        }
    }

    pub fn get_pow_settings(&self) -> DynamicPowSettings {
        self.pow_settings.snapshot()
    }

    pub async fn update_pow_settings(
        &self,
        next: DynamicPowSettings,
    ) -> Result<DynamicPowSettings, ApiError> {
        next.validate()
            .map_err(|msg| ApiError::new(ErrorCode::BadRequest, msg))?;
        // 1. Commit strictly monotonic version to PostgreSQL FIRST so reconciliation can never roll it back
        let version = self
            .admin_repo
            .save_pow_settings_versioned(next)
            .await
            .map_err(|_| ApiError::new(ErrorCode::InternalError, "Failed to save PoW settings."))?;
        // 2. Apply monotonically on this replica
        self.pow_settings.update_if_newer(next, version);
        // 3. Broadcast versioned invalidation to all other replicas via Valkey Pub/Sub
        let msg = PowSettingsBroadcast {
            kind: POW_SETTINGS_BROADCAST_KIND.to_string(),
            version,
            settings: next,
        };
        if let Ok(payload) = serde_json::to_string(&msg) {
            if let Err(e) = self
                .cluster_bus
                .publish(CLUSTER_BROADCAST_CHANNEL, &payload)
                .await
            {
                tracing::warn!(error = %e, version, "Failed to broadcast PoW settings update; replicas will converge via PG reconciliation");
            }
        }
        tracing::info!(
            version,
            create_link_pow_enabled = next.create_link_pow_enabled,
            create_link_pow_difficulty = next.create_link_pow_difficulty,
            abuse_report_pow_enabled = next.abuse_report_pow_enabled,
            abuse_report_pow_difficulty = next.abuse_report_pow_difficulty,
            resolve_link_pow_difficulty = next.resolve_link_pow_difficulty,
            anonymous_link_lifetime_days = next.anonymous_link_lifetime_days,
            registered_link_lifetime_days = next.registered_link_lifetime_days,
            "Updated live runtime security & link lifetime settings across cluster (zero restart)"
        );
        Ok(next)
    }

    fn session_valkey_key(&self, session_token: &str) -> String {
        let digest = compute_admin_panel_hash_digest(
            &self.config.admin_verifier_pepper,
            &format!("panel-session:{session_token}"),
        );
        format!("panel:sess:{}", hex::encode(digest))
    }

    fn is_valid_session_token_format(token: &str) -> bool {
        (24..=128).contains(&token.len())
            && token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    }

    pub async fn check_setup_status(&self, client_ip: IpAddr) -> Result<bool, ApiError> {
        let ip_hash = self.rate_limiter.ip_hash(client_ip);
        self.rate_limiter
            .check_window("admin_setup_status_ip", &ip_hash, 30, 300)
            .await?;
        self.is_initialized().await
    }

    pub fn requires_setup_token(&self) -> bool {
        self.config.production_mode || self.config.admin_setup_token.is_some()
    }

    pub async fn is_initialized(&self) -> Result<bool, ApiError> {
        self.admin_repo
            .is_initialized()
            .await
            .map_err(|_| ApiError::new(ErrorCode::InternalError, "Storage error."))
    }

    /// One-time initial admin setup (`/admin/setup`).
    /// Generates a cryptographically random 32-char Base58 secret URL hash (`/{hash}/admin`),
    /// hashes the password with PBKDF2-HMAC-SHA256, stores only digests in PostgreSQL,
    /// and permanently disables `/admin/setup` afterwards.
    pub async fn complete_setup(
        &self,
        req: AdminSetupRequest,
        client_ip: IpAddr,
    ) -> Result<AdminSetupResponse, ApiError> {
        let ip_hash = self.rate_limiter.ip_hash(client_ip);
        self.rate_limiter
            .check_window("admin_setup_ip", &ip_hash, 10, 300)
            .await?;

        if self.is_initialized().await? {
            return Err(ApiError::new(ErrorCode::NotFound, "Not found."));
        }

        // Deployment ownership proof: required in production and whenever ICED_ADMIN_SETUP_TOKEN is configured.
        match self.config.admin_setup_token.as_ref() {
            Some(expected_secret) => {
                let provided = req.setup_token.as_deref().map(str::trim).unwrap_or("");
                if provided.is_empty() {
                    return Err(ApiError::new(
                        ErrorCode::Unauthorized,
                        "Deployment setup token is required.",
                    ));
                }
                let expected_digest = compute_admin_panel_hash_digest(
                    &self.config.admin_verifier_pepper,
                    expected_secret.expose(),
                );
                let provided_digest =
                    compute_admin_panel_hash_digest(&self.config.admin_verifier_pepper, provided);
                if !bool::from(expected_digest.ct_eq(&provided_digest)) {
                    return Err(ApiError::new(
                        ErrorCode::Unauthorized,
                        "Invalid deployment setup token.",
                    ));
                }
            }
            None if self.config.production_mode => {
                return Err(ApiError::new(
                    ErrorCode::Forbidden,
                    "Admin setup is disabled until ICED_ADMIN_SETUP_TOKEN is configured on the server.",
                ));
            }
            None => {}
        }
        // After the token check, so callers without the token cannot use it up
        self.rate_limiter
            .check_window("admin_setup_global", "all", 20, 300)
            .await?;

        if req.password != req.password_confirm {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                "Password confirmation does not match.",
            ));
        }

        validate_admin_password_policy(&req.password)
            .map_err(|msg| ApiError::new(ErrorCode::BadRequest, msg))?;

        let url_hash = generate_admin_url_hash();
        let url_hash_digest =
            compute_admin_panel_hash_digest(&self.config.admin_verifier_pepper, &url_hash);

        let mut salt = [0u8; 32];
        getrandom::fill(&mut salt).expect("OS CSPRNG unavailable");
        let iterations = self.pbkdf2_iterations;
        let pwd_bytes = req.password.into_bytes();

        let password_hash =
            tokio::task::spawn_blocking(move || pbkdf2_hmac_sha256(&pwd_bytes, &salt, iterations))
                .await
                .map_err(|_| ApiError::new(ErrorCode::InternalError, "Password hashing failed."))?;

        let cfg = AdminPanelConfig {
            url_hash_digest: url_hash_digest.to_vec(),
            password_salt: salt.to_vec(),
            password_hash: password_hash.to_vec(),
            pbkdf2_iterations: iterations as i32,
            created_at: Utc::now(),
        };

        let inserted = self
            .admin_repo
            .create_config_once(&cfg)
            .await
            .map_err(|_| ApiError::new(ErrorCode::InternalError, "Storage error."))?;

        if !inserted {
            return Err(ApiError::new(ErrorCode::NotFound, "Not found."));
        }

        let admin_path = format!("/{url_hash}/admin");
        tracing::info!("Hidden admin panel initialized; /admin/setup is now permanently locked");

        Ok(AdminSetupResponse {
            url_hash,
            admin_path,
        })
    }

    /// Constant-time check of `{hash}` against stored HMAC digest.
    /// Validates hash format BEFORE hitting PostgreSQL; returns uniform 404 on mismatch or uninitialized.
    async fn verify_hash(&self, url_hash: &str) -> Result<AdminPanelConfig, ApiError> {
        if !is_valid_admin_panel_hash(url_hash) {
            return Err(ApiError::new(ErrorCode::NotFound, "Not found."));
        }
        let Some(cfg) =
            self.admin_repo.get_config().await.map_err(|_| {
                ApiError::new(ErrorCode::ServiceUnavailable, "Storage unavailable.")
            })?
        else {
            return Err(ApiError::new(ErrorCode::NotFound, "Not found."));
        };

        if !verify_admin_panel_hash(
            &self.config.admin_verifier_pepper,
            url_hash,
            &cfg.url_hash_digest,
        ) {
            return Err(ApiError::new(ErrorCode::NotFound, "Not found."));
        }

        Ok(cfg)
    }

    pub async fn login(
        &self,
        url_hash: &str,
        req: AdminLoginRequest,
        client_ip: IpAddr,
    ) -> Result<AdminLoginResult, ApiError> {
        let ip_hash = self.rate_limiter.ip_hash(client_ip);

        // Enforce ban + per-IP brute-force rate limits before any crypto work
        if let BanStatus::Banned { retry_after_secs } = self
            .rate_limiter
            .check_ban("panel_admin_auth", client_ip)
            .await?
        {
            return Err(ApiError::new(
                ErrorCode::RateLimited,
                format!("Too many failed login attempts. Retry after {retry_after_secs}s."),
            ));
        }
        self.rate_limiter
            .check_window("panel_admin_login_ip", &ip_hash, 10, 60)
            .await?;

        // Check URL hash first (returns 404 on mismatch, never reveals password validity)
        let cfg = match self.verify_hash(url_hash).await {
            Ok(c) => c,
            Err(e) => {
                if e.code == ErrorCode::NotFound {
                    let _ = self
                        .rate_limiter
                        .record_auth_failure("panel_admin_auth", client_ip)
                        .await;
                }
                return Err(e);
            }
        };

        // Charged only to callers who know the hidden URL, so nobody else can use it up
        self.rate_limiter
            .check_window("panel_admin_login_global", "all", 40, 60)
            .await?;

        // Consistent Unicode scalar character limit matching setup policy (1..=128 chars)
        let char_len = req.password.chars().count();
        if char_len == 0 || char_len > 128 {
            let _ = self
                .rate_limiter
                .record_auth_failure("panel_admin_auth", client_ip)
                .await;
            return Err(ApiError::new(
                ErrorCode::AuthenticationFailed,
                "Invalid password.",
            ));
        }

        let iterations = cfg.pbkdf2_iterations.clamp(10_000, 1_000_000) as u32;
        let salt = cfg.password_salt.clone();
        let expected_hash = cfg.password_hash.clone();
        let pwd = req.password;

        let valid = tokio::task::spawn_blocking(move || {
            verify_pbkdf2_password(&pwd, &salt, iterations, &expected_hash)
        })
        .await
        .map_err(|_| ApiError::new(ErrorCode::InternalError, "Authentication error."))?;

        if !valid {
            let _ = self
                .rate_limiter
                .record_auth_failure("panel_admin_auth", client_ip)
                .await;
            return Err(ApiError::new(
                ErrorCode::AuthenticationFailed,
                "Invalid password.",
            ));
        }

        self.rate_limiter
            .clear_failures("panel_admin_auth", client_ip)
            .await;

        let session_token = generate_token();
        let csrf_token = generate_token();
        let session_data = AdminPanelSessionData {
            hash_digest_hex: hex::encode(&cfg.url_hash_digest),
            csrf_token: csrf_token.clone(),
        };
        let key = self.session_valkey_key(&session_token);
        let payload = serde_json::to_string(&session_data)
            .map_err(|_| ApiError::new(ErrorCode::InternalError, "Session encoding error."))?;

        self.ephemeral
            .set_ex(&key, &payload, ADMIN_PANEL_SESSION_TTL_SECS)
            .await
            .map_err(|_| {
                ApiError::new(ErrorCode::ServiceUnavailable, "Session store unavailable.")
            })?;

        Ok(AdminLoginResult {
            session_token,
            csrf_token,
            expires_in_secs: ADMIN_PANEL_SESSION_TTL_SECS,
        })
    }

    pub async fn validate_session(
        &self,
        url_hash: &str,
        session_token: Option<&str>,
        csrf_header: Option<&str>,
        client_ip: Option<IpAddr>,
    ) -> Result<String, ApiError> {
        if let Some(ip) = client_ip {
            let ip_hash = self.rate_limiter.ip_hash(ip);
            self.rate_limiter
                .check_window("panel_admin_me_ip", &ip_hash, 120, 60)
                .await?;
        }

        let cfg = self.verify_hash(url_hash).await?;

        let Some(token) = session_token.filter(|t| Self::is_valid_session_token_format(t)) else {
            return Err(ApiError::new(
                ErrorCode::Unauthorized,
                "Admin authentication required.",
            ));
        };

        let key = self.session_valkey_key(token);
        let raw = self
            .ephemeral
            .get(&key)
            .await
            .map_err(|_| {
                ApiError::new(ErrorCode::ServiceUnavailable, "Session store unavailable.")
            })?
            .ok_or_else(|| {
                ApiError::new(ErrorCode::Unauthorized, "Admin session expired or invalid.")
            })?;

        let data: AdminPanelSessionData = serde_json::from_str(&raw)
            .map_err(|_| ApiError::new(ErrorCode::Unauthorized, "Invalid admin session."))?;

        let expected_hex = hex::encode(&cfg.url_hash_digest);
        if data.hash_digest_hex.len() != expected_hex.len()
            || !bool::from(
                data.hash_digest_hex
                    .as_bytes()
                    .ct_eq(expected_hex.as_bytes()),
            )
        {
            return Err(ApiError::new(ErrorCode::NotFound, "Not found."));
        }

        if let Some(provided_csrf) = csrf_header {
            if provided_csrf.len() != data.csrf_token.len()
                || !bool::from(provided_csrf.as_bytes().ct_eq(data.csrf_token.as_bytes()))
            {
                return Err(ApiError::new(
                    ErrorCode::Forbidden,
                    "Invalid or missing CSRF token.",
                ));
            }
        }

        Ok(data.csrf_token)
    }

    pub async fn logout(&self, session_token: &str) -> Result<(), ApiError> {
        if !Self::is_valid_session_token_format(session_token) {
            return Ok(());
        }
        let key = self.session_valkey_key(session_token);
        self.ephemeral.del(&key).await.map_err(|_| {
            ApiError::new(
                ErrorCode::ServiceUnavailable,
                "Failed to revoke server session.",
            )
        })
    }

    /// List abuse reports grouped by `(resource_type, resource_id)` with mandatory strict filter validation.
    pub async fn list_abuse_groups(
        &self,
        query: AdminAbuseListQuery,
    ) -> Result<AbuseGroupListPage, ApiError> {
        let status = match query.status.trim() {
            "" | "all" => None,
            other => match validate_abuse_status(other) {
                Some(valid) => Some(valid.to_string()),
                None => return Err(ApiError::new(
                    ErrorCode::BadRequest,
                    "Invalid status filter. Allowed: all, open, reviewing, actioned, dismissed.",
                )),
            },
        };

        let category = match query.category.trim() {
            "" | "all" => None,
            other => match validate_abuse_category(other) {
                Some(valid) => Some(valid.to_string()),
                None => {
                    return Err(ApiError::new(
                        ErrorCode::BadRequest,
                        "Invalid category filter. Allowed: all, phishing, malware, scam, spam, illegal, other.",
                    ))
                }
            },
        };

        let resource_type = match query.resource_type.trim() {
            "" | "all" => None,
            "link" => Some("link".to_string()),
            "room" => Some("room".to_string()),
            _ => {
                return Err(ApiError::new(
                    ErrorCode::BadRequest,
                    "Invalid resource_type filter. Allowed: all, link, room.",
                ))
            }
        };

        let resource_id = {
            let trimmed = query.resource_id.trim().trim_start_matches('#');
            if trimmed.is_empty() {
                None
            } else if is_valid_public_id(trimmed) {
                Some(trimmed.to_string())
            } else {
                return Err(ApiError::new(
                    ErrorCode::BadRequest,
                    "Invalid resource_id filter. Expected a 7-character Base58 ID.",
                ));
            }
        };

        let search_query = sanitize_admin_search_query(&query.q)
            .map_err(|msg| ApiError::new(ErrorCode::BadRequest, msg))?;

        let filter = AbuseReportFilter {
            status,
            category,
            resource_type,
            resource_id,
            search_query,
            limit: query.limit.clamp(1, 100),
            offset: query.offset.clamp(0, 100_000),
        };

        self.admin_repo
            .list_abuse_groups(&filter)
            .await
            .map_err(|_| ApiError::new(ErrorCode::InternalError, "Failed to query abuse reports."))
    }

    pub async fn list_resource_reports(
        &self,
        resource_type: &str,
        resource_id: &str,
        query: ResourceReportsQuery,
    ) -> Result<ResourceReportsPage, ApiError> {
        let rt = validate_resource_type(resource_type)?;
        if !is_valid_public_id(resource_id) {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                "Invalid 7-character Base58 resource ID.",
            ));
        }

        self.admin_repo
            .list_resource_reports(
                rt,
                resource_id,
                query.limit.clamp(1, 100),
                query.offset.clamp(0, 100_000),
            )
            .await
            .map_err(|_| {
                ApiError::new(ErrorCode::InternalError, "Failed to load resource reports.")
            })
    }

    /// Transactionally moderate a resource (`block_link`, `delete_link`, `mark_reviewing`, `dismiss_all`, `reopen_all`).
    /// Never swallows link deletion/blocking failures.
    pub async fn moderate_resource(
        &self,
        resource_type: &str,
        resource_id: &str,
        req: ModerateResourceRequest,
    ) -> Result<ResourceModerationResult, ApiError> {
        let rt = validate_resource_type(resource_type)?;
        if !is_valid_public_id(resource_id) {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                "Invalid 7-character Base58 resource ID.",
            ));
        }
        let notes =
            validate_and_sanitize_note(&req.moderator_notes, MAX_ADMIN_NOTE_LEN).map_err(|_| {
                ApiError::new(
                    ErrorCode::BadRequest,
                    format!("Moderator notes must not exceed {MAX_ADMIN_NOTE_LEN} characters."),
                )
            })?;

        self.admin_repo
            .moderate_resource(rt, resource_id, req.action, &notes)
            .await
            .map_err(|e| match e {
                StorageError::NotFound => ApiError::new(
                    ErrorCode::NotFound,
                    "Target link does not exist or was already deleted.",
                ),
                StorageError::Conflict(msg) => ApiError::new(ErrorCode::PolicyConflict, msg),
                _ => ApiError::new(
                    ErrorCode::InternalError,
                    "Failed to moderate resource atomically.",
                ),
            })
    }

    pub async fn delete_resource_reports(
        &self,
        resource_type: &str,
        resource_id: &str,
    ) -> Result<u64, ApiError> {
        let rt = validate_resource_type(resource_type)?;
        if !is_valid_public_id(resource_id) {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                "Invalid 7-character Base58 resource ID.",
            ));
        }
        let deleted = self
            .admin_repo
            .delete_resource_reports(rt, resource_id)
            .await
            .map_err(|_| {
                ApiError::new(
                    ErrorCode::InternalError,
                    "Failed to delete resource reports.",
                )
            })?;
        if deleted == 0 {
            return Err(ApiError::new(
                ErrorCode::NotFound,
                "No abuse reports found for this resource.",
            ));
        }
        Ok(deleted)
    }

    pub async fn update_abuse_report(
        &self,
        report_id: Uuid,
        req: UpdateAbuseReportRequest,
    ) -> Result<AbuseReportRecord, ApiError> {
        let Some(status) = validate_abuse_status(&req.status) else {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                "Invalid status. Allowed: open, reviewing, actioned, dismissed.",
            ));
        };
        let notes =
            validate_and_sanitize_note(&req.moderator_notes, MAX_ADMIN_NOTE_LEN).map_err(|_| {
                ApiError::new(
                    ErrorCode::BadRequest,
                    format!("Moderator notes must not exceed {MAX_ADMIN_NOTE_LEN} characters."),
                )
            })?;

        self.admin_repo
            .update_abuse_report(report_id, status, &notes)
            .await
            .map_err(|_| ApiError::new(ErrorCode::InternalError, "Failed to update report."))?
            .ok_or_else(|| ApiError::new(ErrorCode::NotFound, "Abuse report not found."))
    }

    pub async fn delete_abuse_report(&self, report_id: Uuid) -> Result<(), ApiError> {
        let deleted = self
            .admin_repo
            .delete_abuse_report(report_id)
            .await
            .map_err(|_| ApiError::new(ErrorCode::InternalError, "Failed to delete report."))?;
        if !deleted {
            return Err(ApiError::new(
                ErrorCode::NotFound,
                "Abuse report not found.",
            ));
        }
        Ok(())
    }
}

fn validate_resource_type(raw: &str) -> Result<&'static str, ApiError> {
    match raw.trim() {
        "link" => Ok("link"),
        "room" => Ok("room"),
        _ => Err(ApiError::new(
            ErrorCode::BadRequest,
            "Invalid resource type. Allowed: link, room.",
        )),
    }
}

/// Cryptographically uniform 32-character Base58 URL hash (~187 bits of entropy) using rejection sampling.
fn generate_admin_url_hash() -> String {
    const LEN: usize = 32;
    const LIMIT: u8 = (256u16 - (256u16 % 58)) as u8; // 232
    let mut out = String::with_capacity(LEN);
    let mut buf = [0u8; 64];
    while out.len() < LEN {
        getrandom::fill(&mut buf).expect("OS CSPRNG unavailable");
        for &b in &buf {
            if b < LIMIT {
                out.push(BASE58_ALPHABET[(b % 58) as usize] as char);
                if out.len() == LEN {
                    break;
                }
            }
        }
    }
    out
}
