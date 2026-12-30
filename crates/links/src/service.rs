use crate::tracking_sanitizer::sanitize_tracking_parameters;
use crate::url_validator::{validate_destination_url, verify_dns_dual_public, MAX_URL_LENGTH};
use chrono::{DateTime, Duration, Utc};
use iced_common::{
    generate_admin_secret, generate_public_id, generate_token, is_valid_admin_secret,
    is_valid_public_id, ApiError, CountryCode, ErrorCode, LinkStatus, OsPlatform,
    ReputationVerdict, ResourceType,
};
use iced_core::{AppConfig, Clock};
use iced_geoip::{GeoIpProvider, IpIntelligenceProvider};
use iced_reputation::{ReputationAssessment, ReputationEngine};
use iced_security::{
    compute_admin_verifier, normalize_referrer_host, sanitize_attribution_label,
    sanitize_attribution_params, session_store_key, validate_abuse_category,
    validate_and_sanitize_note, verify_admin_secret, EnvelopeCipher, PowChallenge, PowSolution,
    PowVerifier, UserAgentAnalyzer, MAX_ABUSE_DETAILS_LEN,
};
use iced_storage::{
    AbuseReportInput, AnalyticsEvent, AnalyticsGranularity, AnalyticsSummary, BanStatus,
    CreateLinkRecord, EphemeralStore, LinkPolicyUpdate, LinkRecord, LinkRepository, RateLimiter,
    ResolveAttemptOutcome, RuntimePowSettings, StorageError, MAX_LINK_LIFETIME_DAYS,
    MIN_LINK_LIFETIME_DAYS,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use url::Url;
use uuid::Uuid;

pub const ANONYMOUS_MAX_LIFETIME_HOURS: i64 = 24;
pub const REGISTERED_MAX_LIFETIME_DAYS: i64 = 31;
pub const MGMT_SESSION_TTL_SECS: u64 = 1800; // 30 minutes
/// Ceiling per minute shared by all callers. It protects the server from overload and is far above
/// what single clients may do, so a handful of them cannot shut everyone else out.
const GLOBAL_LOAD_SHED_PER_MIN: u64 = 6_000;

#[derive(Debug, Clone, Deserialize)]
pub struct PreviewUrlRequest {
    pub url: String,
    #[serde(default)]
    pub allow_tracking_params: bool,
    #[serde(default)]
    pub custom_attribution_params: Vec<(String, String)>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PreviewUrlResponse {
    pub cleaned_url: String,
    pub removed_tracking_params: Vec<String>,
    pub is_http: bool,
    pub warnings: Vec<String>,
    pub has_sensitive_params: bool,
    pub max_lifetime_days: u32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateLinkRequest {
    pub url: String,
    #[serde(default)]
    pub geo_allow_countries: Vec<String>,
    #[serde(default)]
    pub geo_block_countries: Vec<String>,
    #[serde(default)]
    pub block_tor: bool,
    #[serde(default)]
    pub block_vpn: bool,
    pub allowed_os: Option<Vec<OsPlatform>>,
    pub max_opens: Option<i64>,
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub allow_tracking_params: bool,
    #[serde(default)]
    pub custom_attribution_params: Vec<(String, String)>,
    #[serde(default)]
    pub allowed_attribution_keys: Vec<String>,
    #[serde(default)]
    pub allow_external_scan_of_sensitive_url: bool,
    #[serde(default)]
    pub pow: Option<PowSolution>,
    #[serde(default)]
    pub client_session: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PowChallengeEnvelope {
    pub required: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub challenge: Option<PowChallenge>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CreateLinkResponse {
    pub id: String,
    pub public_url: String,
    pub admin_url: String,
    pub admin_secret: String,
    pub cleaned_url: String,
    pub removed_tracking_params: Vec<String>,
    pub expires_at: DateTime<Utc>,
    pub max_expires_at: DateTime<Utc>,
    pub max_opens: Option<i64>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ResolveLinkRequest {
    pub id: String,
    pub pow: PowSolution,
    pub client_session: String,
    pub referrer: Option<String>,
    #[serde(default)]
    pub attribution: BTreeMap<String, String>,
    pub platform_hint: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResolveLinkResponse {
    pub destination_url: String,
    pub warning_http: bool,
    pub warning_suspicious: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warning_reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManagementSessionData {
    pub link_id: String,
    pub admin_key_version: i32,
    pub csrf_token: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ManagementAuthResult {
    pub session_token: String,
    pub csrf_token: String,
    pub expires_in_secs: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct LinkManagementInfo {
    pub id: String,
    pub status: LinkStatus,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub max_expires_at: DateTime<Utc>,
    pub remaining_seconds: i64,
    pub max_opens: Option<i64>,
    pub successful_opens: i64,
    pub remaining_opens: Option<i64>,
    pub geo_allow_countries: Vec<String>,
    pub geo_block_countries: Vec<String>,
    pub block_tor: bool,
    pub block_vpn: bool,
    pub allowed_os: Vec<OsPlatform>,
    pub allowed_attribution_keys: Vec<String>,
    pub reputation_verdict: ReputationVerdict,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpdateLinkPolicyRequest {
    pub status: Option<LinkStatus>,
    pub geo_allow_countries: Option<Vec<String>>,
    pub geo_block_countries: Option<Vec<String>>,
    pub block_tor: Option<bool>,
    pub block_vpn: Option<bool>,
    pub allowed_os: Option<Vec<OsPlatform>>,
    pub expires_at: Option<DateTime<Utc>>,
    /// Missing keeps the limit, `null` removes it.
    #[serde(default, deserialize_with = "present_or_null")]
    pub max_opens: Option<Option<i64>>,
    pub allowed_attribution_keys: Option<Vec<String>>,
}

/// Serde reads `null` as a missing field unless told otherwise.
fn present_or_null<'de, D: serde::Deserializer<'de>>(
    de: D,
) -> Result<Option<Option<i64>>, D::Error> {
    Option::deserialize(de).map(Some)
}

#[derive(Debug, Clone, Deserialize)]
pub struct AbuseReportRequest {
    pub resource_id: String,
    #[serde(default)]
    pub resource_type: Option<ResourceType>,
    pub category: String,
    #[serde(default)]
    pub details: String,
    #[serde(default)]
    pub pow: Option<PowSolution>,
    #[serde(default)]
    pub client_session: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AbuseReportOutcome {
    pub reference: Uuid,
    #[serde(skip_serializing)]
    pub persisted: bool,
}

pub struct RequestHeadersContext<'a> {
    pub client_ip: IpAddr,
    pub user_agent: Option<&'a str>,
    pub sec_ch_ua_platform: Option<&'a str>,
    pub sec_ch_ua_mobile: Option<&'a str>,
}

pub struct LinkService {
    config: Arc<AppConfig>,
    clock: Arc<dyn Clock>,
    repo: Arc<dyn LinkRepository>,
    ephemeral: Arc<dyn EphemeralStore>,
    rate_limiter: Arc<RateLimiter>,
    geoip: Arc<dyn GeoIpProvider>,
    ip_intel: Arc<dyn IpIntelligenceProvider>,
    reputation: Arc<ReputationEngine>,
    envelope: EnvelopeCipher,
    pow: PowVerifier,
    pow_settings: Arc<RuntimePowSettings>,
    own_public_host: String,
}

impl LinkService {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        config: Arc<AppConfig>,
        clock: Arc<dyn Clock>,
        repo: Arc<dyn LinkRepository>,
        ephemeral: Arc<dyn EphemeralStore>,
        rate_limiter: Arc<RateLimiter>,
        geoip: Arc<dyn GeoIpProvider>,
        ip_intel: Arc<dyn IpIntelligenceProvider>,
        reputation: Arc<ReputationEngine>,
        pow_settings: Arc<RuntimePowSettings>,
    ) -> Self {
        let own_public_host = Url::parse(&config.public_base_url)
            .ok()
            .and_then(|u| u.host_str().map(|s| s.to_string()))
            .unwrap_or_else(|| "iced.cloud".to_string());
        let envelope = EnvelopeCipher::new(config.master_kek, config.kek_version);
        let pow = PowVerifier::new(config.token_signing_key);

        Self {
            config,
            clock,
            repo,
            ephemeral,
            rate_limiter,
            geoip,
            ip_intel,
            reputation,
            envelope,
            pow,
            pow_settings,
            own_public_host,
        }
    }

    pub fn preview_url(
        &self,
        req: &PreviewUrlRequest,
        is_registered: bool,
    ) -> Result<PreviewUrlResponse, ApiError> {
        let validated = validate_destination_url(&req.url, &self.own_public_host)?;
        let allow_tracking = is_registered && req.allow_tracking_params;
        let custom_attrs = if is_registered {
            &req.custom_attribution_params[..]
        } else {
            &[]
        };
        let sanitized = sanitize_tracking_parameters(&validated.url, allow_tracking, custom_attrs)?;
        if sanitized.cleaned_url.as_str().len() > MAX_URL_LENGTH {
            return Err(ApiError::new(
                ErrorCode::InvalidUrl,
                format!("Final URL exceeds maximum length of {MAX_URL_LENGTH} characters."),
            ));
        }
        let has_sensitive_params =
            iced_reputation::has_sensitive_query_or_path(&sanitized.cleaned_url);
        let runtime_cfg = self.pow_settings.snapshot();
        let max_lifetime_days = if is_registered {
            runtime_cfg.registered_link_lifetime_days
        } else {
            runtime_cfg.anonymous_link_lifetime_days
        }
        .clamp(MIN_LINK_LIFETIME_DAYS, MAX_LINK_LIFETIME_DAYS);

        Ok(PreviewUrlResponse {
            cleaned_url: sanitized.cleaned_url.to_string(),
            removed_tracking_params: sanitized.removed_params,
            is_http: validated.is_http,
            warnings: validated.warnings,
            has_sensitive_params,
            max_lifetime_days,
        })
    }

    pub async fn create_link(
        &self,
        req: CreateLinkRequest,
        owner_user_id: Option<Uuid>,
        client_ip: IpAddr,
    ) -> Result<CreateLinkResponse, ApiError> {
        self.rate_limiter
            .check_client_window("link_create_ip", client_ip, 30, 60)
            .await?;

        // 0. Dynamic runtime Mini PoW check on link creation (editable live without restart)
        let pow_cfg = self.pow_settings.snapshot();
        if pow_cfg.create_link_pow_enabled {
            let client_session = req.client_session.as_deref().unwrap_or("");
            if !is_valid_client_session(client_session) {
                return Err(ApiError::new(
                    ErrorCode::PowInvalid,
                    "Proof-of-work verification is required to create a short link.",
                ));
            }
            let Some(pow_sol) = req.pow.as_ref() else {
                return Err(ApiError::new(
                    ErrorCode::PowInvalid,
                    "Proof-of-work solution is required to create a short link.",
                ));
            };
            let now = self.clock.now();
            self.pow
                .verify(pow_sol, "create_link", "create_link", client_session, now)?;
            let pow_key = format!("pow:used:create:{}", pow_sol.challenge.challenge_id);
            let consumed = self.ephemeral.get_del(&pow_key).await.map_err(|_| {
                ApiError::new(
                    ErrorCode::ServiceUnavailable,
                    "Challenge store unavailable.",
                )
            })?;
            if consumed.as_deref() != Some("create_link") {
                return Err(ApiError::new(
                    ErrorCode::PowInvalid,
                    "Proof-of-work challenge was already used or expired.",
                ));
            }
        }

        let is_registered = owner_user_id.is_some();

        // 1. Validate URL syntax, scheme, port, bare IP, nested shorteners, dangerous extensions, SSRF, cyclic, homograph
        let mut validated = validate_destination_url(&req.url, &self.own_public_host)?;
        let dns_signals = if self.config.production_mode {
            verify_dns_dual_public(&validated.url).await?
        } else {
            iced_reputation::DnsThreatSignals::default()
        };

        // 2. Apply tracking parameter policy
        let allow_tracking = is_registered && req.allow_tracking_params;
        let custom_attrs = if is_registered {
            &req.custom_attribution_params[..]
        } else {
            &[]
        };
        let sanitized = sanitize_tracking_parameters(&validated.url, allow_tracking, custom_attrs)?;
        if sanitized.cleaned_url.as_str().len() > MAX_URL_LENGTH {
            return Err(ApiError::new(
                ErrorCode::InvalidUrl,
                format!("Final URL exceeds maximum length of {MAX_URL_LENGTH} characters."),
            ));
        }

        // 3. Validate GeoIP policy (strictly mutually exclusive ISO 3166-1 alpha-2)
        let geo_allow = parse_country_list(&req.geo_allow_countries)?;
        let geo_block = parse_country_list(&req.geo_block_countries)?;
        if !geo_allow.is_empty() && !geo_block.is_empty() {
            return Err(ApiError::new(
                ErrorCode::PolicyConflict,
                "Allowlist and blocklist countries cannot be active at the same time.",
            ));
        }

        // 4. Validate OS list
        let allowed_os = match req.allowed_os {
            Some(list) if !list.is_empty() => list,
            Some(_) => {
                return Err(ApiError::new(
                    ErrorCode::PolicyConflict,
                    "At least one operating system platform must be allowed.",
                ))
            }
            None => OsPlatform::all(),
        };

        // 5. Validate expiration policy against server clock and live admin-configured tier cap
        let now = self.clock.now();
        let max_lifetime_days = if is_registered {
            pow_cfg.registered_link_lifetime_days
        } else {
            pow_cfg.anonymous_link_lifetime_days
        }
        .clamp(MIN_LINK_LIFETIME_DAYS, MAX_LINK_LIFETIME_DAYS);
        let max_expires_at = now + Duration::days(i64::from(max_lifetime_days));

        let expires_at = match req.expires_at {
            Some(requested) => {
                if requested <= now + Duration::seconds(60) {
                    return Err(ApiError::new(
                        ErrorCode::BadRequest,
                        "Expiration time must be at least 1 minute in the future.",
                    ));
                }
                if requested > max_expires_at {
                    let day_word = if max_lifetime_days == 1 {
                        "day"
                    } else {
                        "days"
                    };
                    return Err(ApiError::new(
                        ErrorCode::PolicyConflict,
                        if is_registered {
                            format!(
                                "Expiration exceeds the {max_lifetime_days}-{day_word} maximum lifetime for registered accounts."
                            )
                        } else {
                            format!(
                                "Expiration exceeds the {max_lifetime_days}-{day_word} maximum lifetime for anonymous links."
                            )
                        },
                    ));
                }
                requested
            }
            None => max_expires_at,
        };

        if let Some(max_opens) = req.max_opens {
            if max_opens <= 0 || max_opens > 10_000_000 {
                return Err(ApiError::new(
                    ErrorCode::BadRequest,
                    "Maximum opens must be a positive integer.",
                ));
            }
        }

        // 6. Attribution keys policy
        let allowed_attribution_keys = if is_registered && !req.allowed_attribution_keys.is_empty()
        {
            let mut clean: Vec<String> = req
                .allowed_attribution_keys
                .iter()
                .take(8)
                .filter_map(|k| sanitize_attribution_label(k, 32))
                .collect();
            if !clean.iter().any(|k| k == "source") {
                clean.push("source".to_string());
            }
            clean
        } else {
            vec!["source".to_string()]
        };

        // 7. URL & Domain Reputation check (local feeds + heuristics + 24h DB cache + domain-only VT/GSB/RDAP + protective DNS)
        let mut rep = self
            .reputation
            .assess_with_dns(
                &sanitized.cleaned_url,
                req.allow_external_scan_of_sensitive_url,
                dns_signals,
            )
            .await
            .map_err(|_| {
                ApiError::new(
                    ErrorCode::ReputationCheckUnavailable,
                    "URL safety verification is temporarily unavailable. Please try again shortly.",
                )
            })?;

        // 7b. Safe create-time redirect inspection for non-sensitive URLs (SSRF + DNS-pinned)
        if rep.verdict != ReputationVerdict::Malicious
            && self.config.redirect_unroll_enabled
            && !iced_reputation::has_sensitive_query_or_path(&sanitized.cleaned_url)
        {
            let inspected = crate::redirect_guard::inspect_redirect_chain(
                &sanitized.cleaned_url,
                &self.own_public_host,
                self.config.redirect_unroll_max_hops,
            )
            .await?;

            let elsewhere = inspected.destinations.iter();
            for url in elsewhere.filter(|url| **url != sanitized.cleaned_url) {
                self.add_redirect_destination(
                    &mut rep,
                    url,
                    req.allow_external_scan_of_sensitive_url,
                )
                .await?;
            }
            if inspected.crossed_host {
                validated.warnings.push(
                    "This URL redirects to another domain. Visitors should verify the destination."
                        .to_string(),
                );
            }
        }

        match rep.verdict {
            ReputationVerdict::Malicious => {
                return Err(ApiError::new(
                    ErrorCode::UnsafeDestination,
                    "This destination URL was flagged as unsafe (phishing or malware) and cannot be shortened.",
                ));
            }
            ReputationVerdict::Suspicious if !is_registered || rep.heuristic_score >= 70 => {
                let msg = if rep.is_young_domain {
                    format!(
                        "This destination domain was registered less than {} days ago and is blocked for safety.",
                        self.config.domain_min_age_days
                    )
                } else {
                    "This destination URL shows strong phishing or malware risk indicators and cannot be shortened."
                        .to_string()
                };
                return Err(ApiError::new(ErrorCode::UnsafeDestination, msg));
            }
            ReputationVerdict::Suspicious => {
                validated.warnings.push(
                    "This destination URL triggered security heuristics. Visitors will see a warning before redirect."
                        .to_string(),
                );
            }
            ReputationVerdict::Unknown if self.config.production_mode => {
                return Err(ApiError::new(
                    ErrorCode::ReputationCheckUnavailable,
                    "Unable to verify destination URL safety at this time.",
                ));
            }
            _ => {}
        }

        // 8. Reserve unique Base58 7-char ID with DB collision retry
        let id = self.allocate_unique_id(ResourceType::Link).await?;
        let admin_secret = generate_admin_secret();
        let admin_verifier =
            compute_admin_verifier(&self.config.admin_verifier_pepper, &id, &admin_secret);

        // 9. Envelope-encrypt destination URL at rest
        let cleaned_str = sanitized.cleaned_url.to_string();
        let envelope = self.envelope.encrypt_url(&id, &cleaned_str).map_err(|_| {
            ApiError::new(
                ErrorCode::InternalError,
                "Failed to encrypt destination URL.",
            )
        })?;

        let record = CreateLinkRecord {
            id: id.clone(),
            owner_user_id,
            envelope,
            destination_scheme: validated.scheme,
            admin_verifier: admin_verifier.to_vec(),
            geo_allow_countries: geo_allow,
            geo_block_countries: geo_block,
            block_tor: req.block_tor,
            block_vpn: req.block_vpn,
            allowed_os,
            allow_tracking_params: allow_tracking,
            allowed_attribution_keys,
            created_at: now,
            expires_at,
            max_expires_at,
            max_opens: req.max_opens,
            reputation_verdict: rep.verdict,
        };

        self.repo
            .create_link(record)
            .await
            .map_err(|_| ApiError::new(ErrorCode::InternalError, "Failed to store link."))?;

        let base = &self.config.public_base_url;
        Ok(CreateLinkResponse {
            public_url: format!("{base}/l#{id}"),
            admin_url: format!("{base}/l#{id}!{admin_secret}"),
            id,
            admin_secret,
            cleaned_url: cleaned_str,
            removed_tracking_params: sanitized.removed_params,
            expires_at,
            max_expires_at,
            max_opens: req.max_opens,
            warnings: validated.warnings,
        })
    }

    /// Scan a page that the destination redirects to. The worse of both verdicts counts.
    async fn add_redirect_destination(
        &self,
        rep: &mut ReputationAssessment,
        url: &Url,
        allow_external_scan_of_sensitive_url: bool,
    ) -> Result<(), ApiError> {
        let dns_signals = if self.config.production_mode {
            verify_dns_dual_public(url).await.map_err(|e| {
                // The submitted address itself is valid
                if e.code == ErrorCode::InvalidUrl {
                    ApiError::new(ErrorCode::UnsafeDestination, e.message)
                } else {
                    e
                }
            })?
        } else {
            iced_reputation::DnsThreatSignals::default()
        };
        let found = self
            .reputation
            .assess_with_dns(url, allow_external_scan_of_sensitive_url, dns_signals)
            .await
            .map_err(|_| {
                ApiError::new(
                    ErrorCode::ReputationCheckUnavailable,
                    "Redirect destination safety verification is temporarily unavailable.",
                )
            })?;
        rep.verdict = match (rep.verdict, found.verdict) {
            (ReputationVerdict::Malicious, _) | (_, ReputationVerdict::Malicious) => {
                ReputationVerdict::Malicious
            }
            (ReputationVerdict::Suspicious, _) | (_, ReputationVerdict::Suspicious) => {
                ReputationVerdict::Suspicious
            }
            (ReputationVerdict::Unknown, _) | (_, ReputationVerdict::Unknown) => {
                ReputationVerdict::Unknown
            }
            _ => ReputationVerdict::Safe,
        };
        rep.heuristic_score = rep.heuristic_score.max(found.heuristic_score);
        rep.reasons.extend(found.reasons);
        Ok(())
    }

    pub async fn issue_pow_challenge(
        &self,
        link_id: &str,
        client_session: &str,
        headers: RequestHeadersContext<'_>,
    ) -> Result<PowChallenge, ApiError> {
        if !is_valid_public_id(link_id) {
            return Err(ApiError::link_unavailable());
        }
        let ip_hash = self.rate_limiter.ip_hash(headers.client_ip);
        self.rate_limiter
            .check_window("pow_issue_ip", &ip_hash, 60, 60)
            .await?;

        let env = UserAgentAnalyzer::analyze(
            headers.user_agent,
            headers.sec_ch_ua_platform,
            headers.sec_ch_ua_mobile,
            None,
        );

        // Adaptive PoW difficulty: uses live runtime setting + slight bump when header risk is elevated
        let mut difficulty = self.pow_settings.snapshot().resolve_link_pow_difficulty;
        if env.consistency_risk_score >= 40 {
            difficulty = difficulty.saturating_add(2).min(22);
        }

        let now = self.clock.now();
        let challenge = self
            .pow
            .issue("resolve", link_id, client_session, difficulty, now);

        // Store single-use challenge marker in Valkey (consumed atomically on resolve)
        let key = format!("pow:used:{}", challenge.challenge_id);
        self.ephemeral
            .set_ex(&key, link_id, 120)
            .await
            .map_err(|_| {
                ApiError::new(
                    ErrorCode::ServiceUnavailable,
                    "Challenge store unavailable.",
                )
            })?;

        Ok(challenge)
    }

    pub async fn resolve_link(
        &self,
        req: ResolveLinkRequest,
        headers: RequestHeadersContext<'_>,
    ) -> Result<ResolveLinkResponse, ApiError> {
        if !is_valid_public_id(&req.id) {
            return Err(ApiError::link_unavailable());
        }

        // Public rate limit is completely independent of admin_auth bans!
        let ip_hash = self.rate_limiter.ip_hash(headers.client_ip);
        self.rate_limiter
            .check_window("link_resolve_ip", &ip_hash, 120, 60)
            .await?;

        let now = self.clock.now();

        // 1. Verify Mini PoW signature, binding, expiration, and work
        self.pow
            .verify(&req.pow, "resolve", &req.id, &req.client_session, now)?;

        // 2. Single-use anti-replay check (atomic GETDEL in Valkey)
        let pow_key = format!("pow:used:{}", req.pow.challenge.challenge_id);
        let consumed = self.ephemeral.get_del(&pow_key).await.map_err(|_| {
            ApiError::new(
                ErrorCode::ServiceUnavailable,
                "Challenge store unavailable.",
            )
        })?;
        if consumed.as_deref() != Some(req.id.as_str()) {
            return Err(ApiError::new(
                ErrorCode::PowInvalid,
                "Proof-of-work challenge has already been used or expired.",
            ));
        }

        // 3. Load link metadata for policy checks (do NOT consume open yet!)
        let Some(link) = self
            .repo
            .get_link(&req.id)
            .await
            .map_err(|_| ApiError::new(ErrorCode::InternalError, "Storage error."))?
        else {
            return Err(ApiError::link_unavailable());
        };

        if link.status == LinkStatus::BlockedMalicious {
            return Err(ApiError::new(
                ErrorCode::UnsafeDestination,
                "This link has been disabled due to a security threat.",
            ));
        }
        if link.status != LinkStatus::Active {
            return Err(ApiError::link_unavailable());
        }
        if link.expires_at <= now {
            let _ = self.repo.expire_and_wipe_destination(&req.id, now).await;
            return Err(ApiError::link_unavailable());
        }
        if let Some(max) = link.max_opens {
            if link.successful_opens >= max {
                let _ = self.repo.expire_and_wipe_destination(&req.id, now).await;
                return Err(ApiError::link_unavailable());
            }
        }

        // 4. Analyze UA + Client Hints + Consistency (server-side)
        let client_env = UserAgentAnalyzer::analyze(
            headers.user_agent,
            headers.sec_ch_ua_platform,
            headers.sec_ch_ua_mobile,
            req.platform_hint.as_deref(),
        );

        // Reject known preview/scraper bots without consuming open limit
        if client_env.is_known_bot {
            self.record_analytics(AnalyticsEvent {
                link_id: req.id.clone(),
                timestamp: now,
                successful_open: false,
                allowed_request: false,
                blocked_request: true,
                rejected_bot: true,
                country: None,
                os: None,
                browser_family: None,
                device_category: None,
                referrer_host: None,
                is_direct: false,
                attribution: vec![],
            })
            .await;
            return Err(ApiError::new(
                ErrorCode::PowRequired,
                "Automated preview or bot requests are not permitted to resolve links.",
            ));
        }

        // 5. GeoIP lookup (strictly server-side, fail-closed when policy active and country unknown)
        let has_geo_policy =
            !link.geo_allow_countries.is_empty() || !link.geo_block_countries.is_empty();
        let country_res = self.geoip.lookup_country(headers.client_ip).await;
        let detected_country = match country_res {
            Ok(c) => c,
            Err(_) if has_geo_policy => {
                return Err(ApiError::new(
                    ErrorCode::ServiceUnavailable,
                    "Geographic access verification is temporarily unavailable.",
                ));
            }
            Err(_) => None,
        };

        if !link.geo_allow_countries.is_empty() {
            let allowed = detected_country
                .as_ref()
                .map(|c| link.geo_allow_countries.iter().any(|a| a == c.as_str()))
                .unwrap_or(false); // Fail closed when country is unknown
            if !allowed {
                self.record_blocked(&req.id, now).await;
                return Err(ApiError::geo_blocked());
            }
        } else if !link.geo_block_countries.is_empty() {
            let Some(ref c) = detected_country else {
                // Fail closed when geographic policy is active and country cannot be determined
                self.record_blocked(&req.id, now).await;
                return Err(ApiError::geo_blocked());
            };
            if link.geo_block_countries.iter().any(|b| b == c.as_str()) {
                self.record_blocked(&req.id, now).await;
                return Err(ApiError::geo_blocked());
            }
        }

        // 6. Independent Tor & VPN blocking (fail-closed if required intelligence source unavailable)
        if link.block_tor || link.block_vpn {
            let intel = self
                .ip_intel
                .classify(headers.client_ip)
                .await
                .map_err(|_| {
                    ApiError::new(
                        ErrorCode::ServiceUnavailable,
                        "Network security verification is temporarily unavailable.",
                    )
                })?;

            if link.block_tor {
                if !intel.tor_source_available {
                    return Err(ApiError::new(
                        ErrorCode::ServiceUnavailable,
                        "Tor exit node verification source is temporarily unavailable.",
                    ));
                }
                if intel.is_tor_exit {
                    self.record_blocked(&req.id, now).await;
                    return Err(ApiError::tor_blocked());
                }
            }

            if link.block_vpn {
                if !intel.vpn_source_available {
                    return Err(ApiError::new(
                        ErrorCode::ServiceUnavailable,
                        "VPN intelligence verification source is temporarily unavailable.",
                    ));
                }
                // Block anonymous VPNs and public proxies; ordinary hosting IPs are NOT automatically treated as VPNs.
                if intel.is_vpn || intel.is_public_proxy {
                    self.record_blocked(&req.id, now).await;
                    return Err(ApiError::vpn_blocked());
                }
            }
        }

        // 7. Server-side OS restrictions (including UA / platform_hint consistency check when restricted)
        let os_restricted = link.allowed_os.len() < OsPlatform::all().len();
        if !link.allowed_os.contains(&client_env.os)
            || (os_restricted && client_env.consistency_risk_score > 0)
        {
            self.record_blocked(&req.id, now).await;
            return Err(ApiError::device_blocked());
        }

        // 7b. Defense-in-depth BEFORE consuming open: peek-decrypt, re-validate syntax/DNS, and run
        // fast local threat-feed + heuristic recheck so newly-compromised links are refused WITHOUT
        // burning a one-time open or returning a malicious URL!
        let peek_envelope = link
            .envelope
            .as_ref()
            .ok_or_else(ApiError::link_unavailable)?;
        let peeked_dest = self
            .envelope
            .decrypt_url(&req.id, peek_envelope)
            .map_err(|_| {
                ApiError::new(
                    ErrorCode::InternalError,
                    "Decryption failure (link was not consumed).",
                )
            })?;
        let validated_dest = match validate_destination_url(&peeked_dest, &self.own_public_host) {
            Ok(v) => v,
            Err(_) => {
                return Err(ApiError::new(
                    ErrorCode::UnsafeDestination,
                    "This link cannot be opened because its destination violates security policy.",
                ));
            }
        };
        // A refusal below applies to this visit only. DNS answers and feed entries can be wrong for
        // a while, and nobody could undo a stored block; moderators block links permanently.
        if self.config.production_mode {
            match verify_dns_dual_public(&validated_dest.url).await {
                Ok(_) => {}
                Err(e) if e.code == ErrorCode::InvalidUrl => {
                    return Err(ApiError::new(ErrorCode::UnsafeDestination, e.message));
                }
                Err(e) => return Err(e),
            }
        }

        let live_local_rep = self.reputation.assess_local(&validated_dest.url).await;
        if live_local_rep.verdict == ReputationVerdict::Malicious {
            return Err(ApiError::new(
                ErrorCode::UnsafeDestination,
                "This link cannot be opened because its destination is flagged as unsafe (phishing or malware).",
            ));
        }

        let warning_suspicious = live_local_rep.verdict == ReputationVerdict::Suspicious
            || link.reputation_verdict == ReputationVerdict::Suspicious;
        let warning_reasons = if warning_suspicious {
            if live_local_rep.reasons.is_empty() {
                vec!["Destination triggered security risk heuristics.".to_string()]
            } else {
                live_local_rep.reasons
            }
        } else {
            Vec::new()
        };

        // 8. Atomic open consumption WITH in-transaction decryption and optimistic access-policy guard
        let link_id_for_decrypt = req.id.clone();
        let evaluated_policy = iced_storage::EvaluatedLinkPolicy {
            geo_allow_countries: link.geo_allow_countries.clone(),
            geo_block_countries: link.geo_block_countries.clone(),
            block_tor: link.block_tor,
            block_vpn: link.block_vpn,
            allowed_os: link.allowed_os.clone(),
        };
        let consume_now = self.clock.now();
        let outcome = self
            .repo
            .atomic_consume_open(&req.id, consume_now, &evaluated_policy, &|env| {
                self.envelope.decrypt_url(&link_id_for_decrypt, env)
            })
            .await
            .map_err(|_| ApiError::new(ErrorCode::InternalError, "Storage error."))?;

        let (destination_url, destination_scheme) = match outcome {
            ResolveAttemptOutcome::Consumed {
                destination_url,
                destination_scheme,
                ..
            } => (destination_url, destination_scheme),
            ResolveAttemptOutcome::DecryptFailed => {
                return Err(ApiError::new(
                    ErrorCode::InternalError,
                    "Decryption failure (link was not consumed).",
                ));
            }
            ResolveAttemptOutcome::Unavailable => {
                return Err(ApiError::link_unavailable());
            }
        };

        // 9. Record privacy-preserving aggregated analytics (never stores raw IP or fingerprints)
        let referrer_host = normalize_referrer_host(req.referrer.as_deref());
        let is_direct = referrer_host.is_none();
        let attribution =
            sanitize_attribution_params(&req.attribution, &link.allowed_attribution_keys);

        self.record_analytics(AnalyticsEvent {
            link_id: req.id.clone(),
            timestamp: now,
            successful_open: true,
            allowed_request: true,
            blocked_request: false,
            rejected_bot: false,
            country: detected_country.map(|c| c.as_str().to_string()),
            os: Some(client_env.os.as_str().to_string()),
            browser_family: Some(client_env.browser_family),
            device_category: Some(client_env.device_category.as_str().to_string()),
            referrer_host,
            is_direct,
            attribution,
        })
        .await;

        Ok(ResolveLinkResponse {
            destination_url,
            warning_http: destination_scheme == "http",
            warning_suspicious,
            warning_reasons,
        })
    }

    async fn record_analytics(&self, event: AnalyticsEvent) {
        if let Err(e) = self.repo.record_analytics(event).await {
            tracing::warn!(error = %e, "Analytics event was not recorded");
        }
    }

    async fn record_blocked(&self, link_id: &str, now: DateTime<Utc>) {
        self.record_analytics(AnalyticsEvent {
            link_id: link_id.to_string(),
            timestamp: now,
            successful_open: false,
            allowed_request: false,
            blocked_request: true,
            rejected_bot: false,
            country: None,
            os: None,
            browser_family: None,
            device_category: None,
            referrer_host: None,
            is_direct: false,
            attribution: vec![],
        })
        .await;
    }

    /// Exchange `(link_id, admin_secret)` for a short-lived capability management session.
    /// Enforces per-IP and global limits, constant-time HMAC verification, uniform errors,
    /// and 3-strike escalating IP bans (15m -> 1h -> 24h) WITHOUT affecting public link opens.
    pub async fn authorize_management(
        &self,
        link_id: &str,
        admin_secret: &str,
        client_ip: IpAddr,
    ) -> Result<ManagementAuthResult, ApiError> {
        // 1. Check escalating IP ban strictly in the `admin_auth` namespace
        if let BanStatus::Banned { retry_after_secs } =
            self.rate_limiter.check_ban("admin_auth", client_ip).await?
        {
            return Err(ApiError::rate_limited(retry_after_secs));
        }

        // 2. Multi-dimensional rate limits
        self.rate_limiter
            .check_client_window("admin_auth_ip", client_ip, 15, 60)
            .await?;
        self.rate_limiter
            .check_window("admin_auth_global", "all", GLOBAL_LOAD_SHED_PER_MIN, 60)
            .await?;
        // No limit per link: strangers who know its public ID could use it up and lock the owner out,
        // and nobody can guess a secret of 44 characters at any rate.

        // Uniform error for both nonexistent IDs and invalid secrets
        let uniform_fail = || {
            ApiError::new(
                ErrorCode::AuthenticationFailed,
                "Invalid link identifier or administrative secret.",
            )
        };

        let valid_format = is_valid_public_id(link_id) && is_valid_admin_secret(admin_secret);
        let link_opt = if valid_format {
            // An outage must not look like a wrong secret: three of those ban the caller
            self.repo.get_link(link_id).await.map_err(|_| {
                ApiError::new(ErrorCode::ServiceUnavailable, "Link store unavailable.")
            })?
        } else {
            None
        };

        let verified = match &link_opt {
            Some(link) => verify_admin_secret(
                &self.config.admin_verifier_pepper,
                link_id,
                admin_secret,
                &link.admin_verifier,
            ),
            None => {
                // Constant-time dummy check to keep timing uniform for missing IDs
                let dummy = [0u8; 32];
                let _ = verify_admin_secret(
                    &self.config.admin_verifier_pepper,
                    "0000000",
                    admin_secret,
                    &dummy,
                );
                false
            }
        };

        if !verified {
            let strike = self
                .rate_limiter
                .record_auth_failure("admin_auth", client_ip)
                .await?;
            if strike.banned {
                return Err(ApiError::rate_limited(strike.ban_duration_secs));
            }
            return Err(uniform_fail());
        }

        let link = link_opt.unwrap();
        self.rate_limiter
            .clear_failures("admin_auth", client_ip)
            .await;

        let session_token = generate_token();
        let csrf_token = generate_token();
        let sess = ManagementSessionData {
            link_id: link.id.clone(),
            admin_key_version: link.admin_key_version,
            csrf_token: csrf_token.clone(),
        };
        let key = session_store_key("mgmt", &session_token);
        let serialized = serde_json::to_string(&sess)
            .map_err(|_| ApiError::new(ErrorCode::InternalError, "Session encoding failed."))?;
        self.ephemeral
            .set_ex(&key, &serialized, MGMT_SESSION_TTL_SECS)
            .await
            .map_err(|_| {
                ApiError::new(ErrorCode::ServiceUnavailable, "Session store unavailable.")
            })?;

        Ok(ManagementAuthResult {
            session_token,
            csrf_token,
            expires_in_secs: MGMT_SESSION_TTL_SECS,
        })
    }

    pub async fn validate_management_session(
        &self,
        session_token: &str,
        expected_link_id: &str,
        require_csrf: Option<&str>,
    ) -> Result<LinkRecord, ApiError> {
        let key = session_store_key("mgmt", session_token);
        let Some(raw) = self.ephemeral.get(&key).await.map_err(|_| {
            ApiError::new(ErrorCode::ServiceUnavailable, "Session store unavailable.")
        })?
        else {
            return Err(ApiError::new(
                ErrorCode::Unauthorized,
                "Management session expired or invalid.",
            ));
        };
        let sess: ManagementSessionData = serde_json::from_str(&raw)
            .map_err(|_| ApiError::new(ErrorCode::Unauthorized, "Invalid session."))?;

        if sess.link_id != expected_link_id {
            return Err(ApiError::new(
                ErrorCode::Forbidden,
                "Session is not authorized for this link.",
            ));
        }

        if let Some(csrf) = require_csrf {
            if !bool::from(sess.csrf_token.as_bytes().ct_eq(csrf.as_bytes())) {
                return Err(ApiError::new(
                    ErrorCode::Forbidden,
                    "CSRF token validation failed.",
                ));
            }
        }

        let Some(link) = self
            .repo
            .get_link(expected_link_id)
            .await
            .map_err(|_| ApiError::new(ErrorCode::InternalError, "Storage error."))?
        else {
            return Err(ApiError::link_unavailable());
        };

        // Key rotation immediately invalidates all prior management sessions! Do not delete this one:
        // it may be the one that rotates the key right now and has not been moved yet.
        if link.admin_key_version != sess.admin_key_version {
            return Err(ApiError::new(
                ErrorCode::Unauthorized,
                "Administrative key was rotated; please authenticate with the new key.",
            ));
        }

        Ok(link)
    }

    pub fn build_management_info(&self, link: &LinkRecord) -> LinkManagementInfo {
        let now = self.clock.now();
        let remaining_seconds = (link.expires_at - now).num_seconds().max(0);
        let remaining_opens = link.max_opens.map(|m| (m - link.successful_opens).max(0));

        LinkManagementInfo {
            id: link.id.clone(),
            status: if link.is_finished(now)
                && matches!(link.status, LinkStatus::Active | LinkStatus::Paused)
            {
                LinkStatus::Expired
            } else {
                link.status
            },
            created_at: link.created_at,
            expires_at: link.expires_at,
            max_expires_at: link.max_expires_at,
            remaining_seconds,
            max_opens: link.max_opens,
            successful_opens: link.successful_opens,
            remaining_opens,
            geo_allow_countries: link.geo_allow_countries.clone(),
            geo_block_countries: link.geo_block_countries.clone(),
            block_tor: link.block_tor,
            block_vpn: link.block_vpn,
            allowed_os: link.allowed_os.clone(),
            allowed_attribution_keys: link.allowed_attribution_keys.clone(),
            reputation_verdict: link.reputation_verdict,
        }
    }

    pub async fn get_analytics(
        &self,
        link_id: &str,
        granularity: AnalyticsGranularity,
    ) -> Result<AnalyticsSummary, ApiError> {
        self.repo
            .get_analytics(link_id, granularity)
            .await
            .map_err(|_| ApiError::new(ErrorCode::InternalError, "Storage error."))?
            .ok_or_else(ApiError::link_unavailable)
    }

    pub async fn update_policies(
        &self,
        existing: &LinkRecord,
        req: UpdateLinkPolicyRequest,
    ) -> Result<LinkManagementInfo, ApiError> {
        let next_allow = match &req.geo_allow_countries {
            Some(list) => Some(parse_country_list(list)?),
            None => None,
        };
        let next_block = match &req.geo_block_countries {
            Some(list) => Some(parse_country_list(list)?),
            None => None,
        };

        if let Some(ref os_list) = req.allowed_os {
            if os_list.is_empty() {
                return Err(ApiError::new(
                    ErrorCode::PolicyConflict,
                    "At least one operating system must remain allowed.",
                ));
            }
        }

        // Never allow extending expiration past original `max_expires_at`!
        if let Some(exp) = req.expires_at {
            if exp > existing.max_expires_at {
                return Err(ApiError::new(
                    ErrorCode::PolicyConflict,
                    "Cannot extend expiration beyond the link's original maximum lifetime.",
                ));
            }
        }

        if let Some(Some(max_opens)) = req.max_opens {
            if max_opens <= 0 || max_opens > 10_000_000 {
                return Err(ApiError::new(
                    ErrorCode::BadRequest,
                    "Maximum opens must be between 1 and 10,000,000.",
                ));
            }
        }

        if let Some(status) = req.status {
            if !matches!(status, LinkStatus::Active | LinkStatus::Paused) {
                return Err(ApiError::new(
                    ErrorCode::BadRequest,
                    "Only active or paused status transitions are permitted via PATCH.",
                ));
            }
            if existing.status == LinkStatus::Expired
                || existing.status == LinkStatus::BlockedMalicious
            {
                return Err(ApiError::new(
                    ErrorCode::PolicyConflict,
                    "Cannot reactivate an expired or security-blocked link.",
                ));
            }
        }

        let updated = self
            .repo
            .update_policies(
                &existing.id,
                self.clock.now(),
                LinkPolicyUpdate {
                    status: req.status,
                    geo_allow_countries: next_allow,
                    geo_block_countries: next_block,
                    block_tor: req.block_tor,
                    block_vpn: req.block_vpn,
                    allowed_os: req.allowed_os,
                    expires_at: req.expires_at,
                    max_opens: req.max_opens,
                    allowed_attribution_keys: req.allowed_attribution_keys.map(|keys| {
                        keys.into_iter()
                            .take(8)
                            .filter_map(|k| sanitize_attribution_label(&k, 32))
                            .collect()
                    }),
                },
            )
            .await
            .map_err(|e| match e {
                StorageError::Conflict(msg) => ApiError::new(ErrorCode::PolicyConflict, msg),
                StorageError::NotFound => ApiError::link_unavailable(),
                _ => ApiError::new(ErrorCode::InternalError, "Failed to update link."),
            })?;

        Ok(self.build_management_info(&updated))
    }

    /// `version` is the key version for which the request was authorized, and `session` the token and
    /// CSRF token of its management session, if it had one.
    pub async fn rotate_admin_key(
        &self,
        link_id: &str,
        version: i32,
        session: Option<(&str, &str)>,
    ) -> Result<(String, String), ApiError> {
        let new_secret = generate_admin_secret();
        let new_verifier =
            compute_admin_verifier(&self.config.admin_verifier_pepper, link_id, &new_secret);
        let new_version = self
            .repo
            .rotate_admin_verifier(link_id, version, new_verifier.to_vec())
            .await
            .map_err(|e| match e {
                StorageError::Conflict(msg) => ApiError::new(ErrorCode::PolicyConflict, msg),
                _ => ApiError::new(ErrorCode::InternalError, "Failed to rotate the admin key."),
            })?;
        if let Some((token, csrf)) = session {
            self.move_management_session(token, csrf, link_id, version, new_version)
                .await;
        }

        let new_admin_url = format!("{}/l#{link_id}!{new_secret}", self.config.public_base_url);
        Ok((new_secret, new_admin_url))
    }

    /// Keep the session that rotated the key. If the answer with the new key gets lost, it is the only
    /// way to ask again. It gets exactly the version it created: sessions opened with the old key end.
    async fn move_management_session(
        &self,
        session_token: &str,
        csrf_token: &str,
        link_id: &str,
        version: i32,
        new_version: i32,
    ) {
        let key = session_store_key("mgmt", session_token);
        let Ok(Some(raw)) = self.ephemeral.get(&key).await else {
            return;
        };
        let Ok(mut session) = serde_json::from_str::<ManagementSessionData>(&raw) else {
            return;
        };
        // The request may have been authorized by the account of the owner instead
        let csrf_ok = session.csrf_token.as_bytes().ct_eq(csrf_token.as_bytes());
        if session.link_id != link_id
            || session.admin_key_version != version
            || !bool::from(csrf_ok)
        {
            return;
        }
        session.admin_key_version = new_version;
        if let (Ok(Some(ttl)), Ok(moved)) = (
            self.ephemeral.ttl_secs(&key).await,
            serde_json::to_string(&session),
        ) {
            let _ = self
                .ephemeral
                .compare_and_swap(&key, Some(&raw), &moved, ttl)
                .await;
        }
    }

    pub async fn delete_link(&self, link_id: &str) -> Result<(), ApiError> {
        let deleted = self
            .repo
            .delete_link_permanently(link_id)
            .await
            .map_err(|_| ApiError::new(ErrorCode::InternalError, "Failed to delete link."))?;
        if !deleted {
            return Err(ApiError::link_unavailable());
        }
        Ok(())
    }

    pub async fn list_user_links(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<LinkManagementInfo>, ApiError> {
        let links =
            self.repo.list_user_links(user_id).await.map_err(|_| {
                ApiError::new(ErrorCode::InternalError, "Failed to list user links.")
            })?;
        Ok(links
            .iter()
            .map(|l| self.build_management_info(l))
            .collect())
    }

    /// Issue a single-use Mini PoW challenge for short link creation (respects live zero-restart PoW settings).
    pub async fn issue_create_link_pow_challenge(
        &self,
        client_session: &str,
        client_ip: IpAddr,
    ) -> Result<PowChallengeEnvelope, ApiError> {
        if !is_valid_client_session(client_session) {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                "Invalid client session identifier.",
            ));
        }

        self.rate_limiter
            .check_client_window("create_pow_ip", client_ip, 30, 60)
            .await?;
        self.rate_limiter
            .check_window("create_pow_global", "all", GLOBAL_LOAD_SHED_PER_MIN, 60)
            .await?;

        let pow_cfg = self.pow_settings.snapshot();
        if !pow_cfg.create_link_pow_enabled {
            return Ok(PowChallengeEnvelope {
                required: false,
                challenge: None,
            });
        }

        let now = self.clock.now();
        let challenge = self.pow.issue(
            "create_link",
            "create_link",
            client_session,
            pow_cfg.create_link_pow_difficulty,
            now,
        );

        let key = format!("pow:used:create:{}", challenge.challenge_id);
        self.ephemeral
            .set_ex(&key, "create_link", 120)
            .await
            .map_err(|_| {
                ApiError::new(
                    ErrorCode::ServiceUnavailable,
                    "Challenge store unavailable.",
                )
            })?;

        Ok(PowChallengeEnvelope {
            required: true,
            challenge: Some(challenge),
        })
    }

    /// Issue a single-use Mini PoW challenge for abuse reporting (zero existence oracle, live zero-restart settings).
    pub async fn issue_abuse_pow_challenge(
        &self,
        resource_id: &str,
        client_session: &str,
        client_ip: IpAddr,
    ) -> Result<PowChallengeEnvelope, ApiError> {
        if !is_valid_public_id(resource_id) {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                "Invalid 7-character Base58 link or room ID.",
            ));
        }
        if !is_valid_client_session(client_session) {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                "Invalid client session identifier.",
            ));
        }

        self.rate_limiter
            .check_client_window("abuse_pow_ip", client_ip, 10, 300)
            .await?;
        self.rate_limiter
            .check_window("abuse_pow_global", "all", GLOBAL_LOAD_SHED_PER_MIN, 60)
            .await?;

        let pow_cfg = self.pow_settings.snapshot();
        if !pow_cfg.abuse_report_pow_enabled {
            return Ok(PowChallengeEnvelope {
                required: false,
                challenge: None,
            });
        }

        let now = self.clock.now();
        let challenge = self.pow.issue(
            "abuse_report",
            resource_id,
            client_session,
            pow_cfg.abuse_report_pow_difficulty,
            now,
        );

        let key = format!("pow:used:abuse:{}", challenge.challenge_id);
        self.ephemeral
            .set_ex(&key, resource_id, 120)
            .await
            .map_err(|_| {
                ApiError::new(
                    ErrorCode::ServiceUnavailable,
                    "Challenge store unavailable.",
                )
            })?;

        Ok(PowChallengeEnvelope {
            required: true,
            challenge: Some(challenge),
        })
    }

    /// Submit a PoW-protected, anti-flood, existence-checked abuse report.
    /// Returns a uniform opaque receipt regardless of whether the resource existed,
    /// was deduplicated, or hit per-resource caps (prevents ID enumeration oracle).
    pub async fn report_abuse<F, Fut>(
        &self,
        req: AbuseReportRequest,
        client_ip: IpAddr,
        is_room_reportable: F,
    ) -> Result<AbuseReportOutcome, ApiError>
    where
        F: FnOnce(String) -> Fut,
        Fut: std::future::Future<Output = Result<bool, ApiError>>,
    {
        if !is_valid_public_id(&req.resource_id) {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                "Invalid 7-character Base58 link or room ID.",
            ));
        }

        let Some(canonical_cat) = validate_abuse_category(&req.category) else {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                "Invalid abuse category. Allowed: phishing, malware, scam, spam, illegal, other.",
            ));
        };

        let details =
            validate_and_sanitize_note(&req.details, MAX_ABUSE_DETAILS_LEN).map_err(|_| {
                ApiError::new(
                    ErrorCode::BadRequest,
                    format!(
                        "Abuse report notes must not exceed {MAX_ABUSE_DETAILS_LEN} characters."
                    ),
                )
            })?;

        let ip_hash = self.rate_limiter.ip_hash(client_ip);

        // 1. Per-IP intake rate limits (independent of resource existence)
        self.rate_limiter
            .check_client_window("abuse_report_ip_10m", client_ip, 5, 600)
            .await?;
        self.rate_limiter
            .check_client_window("abuse_report_ip_24h", client_ip, 20, 86_400)
            .await?;

        // 2. Dynamic runtime Mini PoW verification + atomic single-use replay consumption
        // (verified BEFORE consuming global intake quotas so unauthenticated spam cannot burn global budget)
        let now = self.clock.now();
        let pow_cfg = self.pow_settings.snapshot();
        if pow_cfg.abuse_report_pow_enabled {
            if !is_valid_client_session(&req.client_session) {
                return Err(ApiError::new(
                    ErrorCode::PowInvalid,
                    "Invalid client session identifier.",
                ));
            }
            let Some(pow_sol) = req.pow.as_ref() else {
                return Err(ApiError::new(
                    ErrorCode::PowInvalid,
                    "Proof-of-work verification is required to submit an abuse report.",
                ));
            };
            self.pow.verify(
                pow_sol,
                "abuse_report",
                &req.resource_id,
                &req.client_session,
                now,
            )?;

            let pow_key = format!("pow:used:abuse:{}", pow_sol.challenge.challenge_id);
            let consumed = self.ephemeral.get_del(&pow_key).await.map_err(|_| {
                ApiError::new(
                    ErrorCode::ServiceUnavailable,
                    "Challenge store unavailable.",
                )
            })?;
            if consumed.as_deref() != Some(req.resource_id.as_str()) {
                return Err(ApiError::new(
                    ErrorCode::PowInvalid,
                    "Proof-of-work challenge was already used or expired.",
                ));
            }
        }

        // 3. Global load shedding (checked after PoW). Reports about invented IDs count here, so a
        // small or daily budget would let a few clients switch off reporting for everyone.
        self.rate_limiter
            .check_window(
                "abuse_report_global_1m",
                "all",
                GLOBAL_LOAD_SHED_PER_MIN,
                60,
            )
            .await?;

        let reference = Uuid::new_v4();

        // 3. Canonical ID lookup in issued_ids (fail-closed on DB error, never insert unknown IDs)
        let Some(canonical_type) = self
            .repo
            .lookup_issued_id_type(&req.resource_id)
            .await
            .map_err(|_| ApiError::new(ErrorCode::ServiceUnavailable, "Storage unavailable."))?
        else {
            return Ok(AbuseReportOutcome {
                reference,
                persisted: false,
            });
        };

        // If the client explicitly asserted a resource type, require it to match the canonical type
        if let Some(explicit) = req.resource_type {
            if explicit != canonical_type {
                return Ok(AbuseReportOutcome {
                    reference,
                    persisted: false,
                });
            }
        }

        // 4. Live existence check: reject reports for expired, deleted, already-blocked, or non-existent resources
        let reportable = match canonical_type {
            ResourceType::Link => self
                .repo
                .is_reportable_link(&req.resource_id, now)
                .await
                .map_err(|_| {
                    ApiError::new(ErrorCode::ServiceUnavailable, "Storage unavailable.")
                })?,
            ResourceType::Room => is_room_reportable(req.resource_id.clone()).await?,
        };
        if !reportable {
            return Ok(AbuseReportOutcome {
                reference,
                persisted: false,
            });
        }

        let rt_str = match canonical_type {
            ResourceType::Link => "link",
            ResourceType::Room => "room",
        };

        // 5. Per-(IP, resource) 24-hour deduplication (prevents same IP spamming one link). Short
        // until the report is stored: a store that fails now may not be able to take it back.
        let dedup_key = format!("abuse:dedup:{rt_str}:{}:{ip_hash}", req.resource_id);
        let is_new_for_ip = self
            .ephemeral
            .set_nx_ex(&dedup_key, "1", 60)
            .await
            .map_err(|_| {
                ApiError::new(
                    ErrorCode::ServiceUnavailable,
                    "Rate limit store unavailable.",
                )
            })?;
        if !is_new_for_ip {
            return Ok(AbuseReportOutcome {
                reference,
                persisted: false,
            });
        }

        let stored = self
            .store_abuse_report(
                rt_str,
                AbuseReportInput {
                    resource_id: req.resource_id,
                    resource_type: canonical_type,
                    category: canonical_cat.to_string(),
                    details,
                    reporter_ip_hash: ip_hash,
                },
            )
            .await;
        let _ = match stored {
            Ok(_) => {
                self.ephemeral
                    .compare_and_expire(&dedup_key, "1", 86_400)
                    .await
            }
            Err(_) => self.ephemeral.compare_and_del(&dedup_key, "1").await,
        };
        Ok(AbuseReportOutcome {
            reference,
            persisted: stored?,
        })
    }

    /// Returns `false` if the resource has enough reports already.
    async fn store_abuse_report(
        &self,
        rt_str: &str,
        report: AbuseReportInput,
    ) -> Result<bool, ApiError> {
        // 6. Per-resource sliding intake caps (10/hour, 30/day) — silently drop without leaking oracle
        let res_hour_key = format!("abuse:res:1h:{rt_str}:{}", report.resource_id);
        let hour_cnt = self
            .ephemeral
            .incr_with_ttl(&res_hour_key, 3_600)
            .await
            .map_err(|_| {
                ApiError::new(
                    ErrorCode::ServiceUnavailable,
                    "Rate limit store unavailable.",
                )
            })?;
        if hour_cnt > 10 {
            return Ok(false);
        }

        let res_day_key = format!("abuse:res:24h:{rt_str}:{}", report.resource_id);
        let day_cnt = self
            .ephemeral
            .incr_with_ttl(&res_day_key, 86_400)
            .await
            .map_err(|_| {
                ApiError::new(
                    ErrorCode::ServiceUnavailable,
                    "Rate limit store unavailable.",
                )
            })?;
        if day_cnt > 30 {
            return Ok(false);
        }

        // 7. Persist into PostgreSQL with transactional existence check + per-resource (100) & global (100k) caps.
        let inserted =
            self.repo.create_abuse_report(report).await.map_err(|_| {
                ApiError::new(ErrorCode::InternalError, "Failed to save abuse report.")
            })?;
        Ok(inserted.is_some())
    }

    pub async fn allocate_unique_id(
        &self,
        resource_type: ResourceType,
    ) -> Result<String, ApiError> {
        for _ in 0..8 {
            let candidate = generate_public_id();
            match self.repo.reserve_issued_id(&candidate, resource_type).await {
                Ok(()) => return Ok(candidate),
                Err(StorageError::IdCollision) => continue,
                Err(_) => {
                    return Err(ApiError::new(
                        ErrorCode::InternalError,
                        "Failed to allocate unique identifier.",
                    ))
                }
            }
        }
        Err(ApiError::new(
            ErrorCode::InternalError,
            "Unable to allocate collision-free identifier.",
        ))
    }

    pub async fn get_link_raw(&self, id: &str) -> Result<Option<LinkRecord>, ApiError> {
        self.repo
            .get_link(id)
            .await
            .map_err(|_| ApiError::new(ErrorCode::InternalError, "Storage error."))
    }

    pub async fn run_cleanup(&self) -> Result<(u64, u64), ApiError> {
        self.repo
            .purge_expired(self.clock.now())
            .await
            .map_err(|e| ApiError::new(ErrorCode::InternalError, format!("Cleanup failed: {e}")))
    }

    pub async fn purge_abuse_reports(&self) -> Result<u64, ApiError> {
        self.repo
            .purge_abuse_reports(self.clock.now())
            .await
            .map_err(|e| ApiError::new(ErrorCode::InternalError, format!("Cleanup failed: {e}")))
    }
}

fn is_valid_client_session(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn parse_country_list(raw: &[String]) -> Result<Vec<String>, ApiError> {
    let mut out = Vec::with_capacity(raw.len());
    for item in raw {
        let code = CountryCode::parse(item).ok_or_else(|| {
            ApiError::new(
                ErrorCode::BadRequest,
                format!("Invalid ISO 3166-1 alpha-2 country code: {item}"),
            )
        })?;
        let s = code.as_str().to_string();
        if !out.contains(&s) {
            out.push(s);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use iced_core::{FixedClock, IPV6_SITE_SHARES};
    use iced_geoip::{TestGeoIpProvider, TestIpIntelligence};
    use iced_reputation::{HeuristicProvider, ThreatFeedStore};
    use iced_security::pow::solve_pow;
    use iced_storage::{MemoryEphemeralStore, MemoryLinkRepository};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct TestFixture {
        service: Arc<LinkService>,
        clock: Arc<FixedClock>,
        geoip: Arc<TestGeoIpProvider>,
        ip_intel: Arc<TestIpIntelligence>,
        repo: Arc<MemoryLinkRepository>,
        feeds: Arc<ThreatFeedStore>,
    }

    fn build_fixture() -> TestFixture {
        build_fixture_with(AppConfig::for_testing())
    }

    fn build_fixture_with(config: AppConfig) -> TestFixture {
        let config = Arc::new(config);
        let fixed_start = chrono::DateTime::parse_from_rfc3339("2026-06-15T12:10:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let clock = Arc::new(FixedClock::new(fixed_start));
        let repo = Arc::new(MemoryLinkRepository::new());
        let ephemeral = Arc::new(MemoryEphemeralStore::new(clock.clone()));
        let rl = Arc::new(RateLimiter::new(
            ephemeral.clone(),
            config.rate_limit_pepper,
        ));
        let geoip = Arc::new(TestGeoIpProvider::new());
        let ip_intel = Arc::new(TestIpIntelligence::default());
        let feeds = Arc::new(ThreatFeedStore::in_memory());
        let rep = Arc::new(
            ReputationEngine::builder(ephemeral.clone())
                .with_feed_store(feeds.clone())
                .with_local_provider(Arc::new(HeuristicProvider))
                .build(),
        );
        let pow_settings = Arc::new(RuntimePowSettings::new(
            iced_storage::DynamicPowSettings::testing_default(config.pow_base_difficulty),
        ));
        let service = Arc::new(LinkService::new(
            config,
            clock.clone(),
            repo.clone(),
            ephemeral,
            rl,
            geoip.clone(),
            ip_intel.clone(),
            rep,
            pow_settings,
        ));
        TestFixture {
            service,
            clock,
            geoip,
            ip_intel,
            repo,
            feeds,
        }
    }

    fn default_create_req(url: &str) -> CreateLinkRequest {
        CreateLinkRequest {
            url: url.into(),
            geo_allow_countries: vec![],
            geo_block_countries: vec![],
            block_tor: false,
            block_vpn: false,
            allowed_os: None,
            max_opens: None,
            expires_at: None,
            allow_tracking_params: false,
            custom_attribution_params: vec![],
            allowed_attribution_keys: vec![],
            allow_external_scan_of_sensitive_url: false,
            pow: None,
            client_session: None,
        }
    }

    #[tokio::test]
    async fn concurrent_one_time_link_100_requests_only_one_succeeds() {
        let f = build_fixture();
        let ip: IpAddr = "198.51.100.10".parse().unwrap();

        let mut req = default_create_req("https://example.org/secret-once");
        req.max_opens = Some(1);
        let created = f.service.create_link(req, None, ip).await.unwrap();

        // Issue 100 distinct valid PoW challenges & solutions from 100 different client IPs
        let mut challenges = Vec::with_capacity(100);
        for i in 0..100u8 {
            let client_ip: IpAddr = format!("203.0.113.{}", (i % 250) + 1).parse().unwrap();
            let sess = format!("sess-{i}");
            let ch = f
                .service
                .issue_pow_challenge(
                    &created.id,
                    &sess,
                    RequestHeadersContext {
                        client_ip,
                        user_agent: Some("Mozilla/5.0 (Linux) Firefox/131.0"),
                        sec_ch_ua_platform: Some("\"Linux\""),
                        sec_ch_ua_mobile: Some("?0"),
                    },
                )
                .await
                .unwrap();
            let sol = solve_pow(&ch);
            challenges.push((client_ip, sess, sol));
        }

        let success_count = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();
        for (client_ip, sess, sol) in challenges {
            let svc = f.service.clone();
            let id = created.id.clone();
            let sc = success_count.clone();
            handles.push(tokio::spawn(async move {
                let res = svc
                    .resolve_link(
                        ResolveLinkRequest {
                            id,
                            pow: sol,
                            client_session: sess,
                            referrer: None,
                            attribution: BTreeMap::new(),
                            platform_hint: None,
                        },
                        RequestHeadersContext {
                            client_ip,
                            user_agent: Some("Mozilla/5.0 (Linux) Firefox/131.0"),
                            sec_ch_ua_platform: Some("\"Linux\""),
                            sec_ch_ua_mobile: Some("?0"),
                        },
                    )
                    .await;
                if res.is_ok() {
                    sc.fetch_add(1, Ordering::SeqCst);
                }
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
        assert_eq!(
            success_count.load(Ordering::SeqCst),
            1,
            "Exactly 1 of 100 concurrent resolves must succeed for a one-time link"
        );

        // Destination ciphertext must be wiped immediately after hitting max_opens
        let stored = f.repo.get_link(&created.id).await.unwrap().unwrap();
        assert_eq!(stored.status, LinkStatus::Expired);
        assert!(stored.envelope.is_none());
    }

    #[tokio::test]
    async fn clients_over_their_own_limits_do_not_lock_out_everyone_else() {
        let f = build_fixture();
        let owner: IpAddr = "198.51.100.10".parse().unwrap();
        let noisy: IpAddr = "203.0.113.10".parse().unwrap();
        let created = f
            .service
            .create_link(default_create_req("https://example.org/a"), None, owner)
            .await
            .unwrap();
        let noisy_link = f
            .service
            .create_link(default_create_req("https://example.org/b"), None, noisy)
            .await
            .unwrap();

        // The shared budget is nearly used up: rejected requests must not take the rest of it
        for _ in 0..GLOBAL_LOAD_SHED_PER_MIN - 100 {
            f.service
                .rate_limiter
                .check_window("admin_auth_global", "all", GLOBAL_LOAD_SHED_PER_MIN, 60)
                .await
                .unwrap();
        }
        // Correct credentials, so the noisy client never gets a strike or a ban
        let mut rejected = 0;
        for _ in 0..200 {
            let res = f
                .service
                .authorize_management(&noisy_link.id, &noisy_link.admin_secret, noisy)
                .await;
            rejected += usize::from(res.is_err());
        }
        assert_eq!(rejected, 185, "15 per minute and address");
        assert!(f
            .service
            .authorize_management(&created.id, &created.admin_secret, owner)
            .await
            .is_ok());

        // A few dozen addresses that each stay within their own limit
        for i in 0..40u8 {
            let ip: IpAddr = format!("203.0.113.{}", i + 100).parse().unwrap();
            for _ in 0..10 {
                f.service
                    .issue_create_link_pow_challenge("sess", ip)
                    .await
                    .unwrap();
                f.service
                    .issue_abuse_pow_challenge(&created.id, "sess", ip)
                    .await
                    .unwrap();
            }
        }
        assert!(f
            .service
            .issue_create_link_pow_challenge("sess", owner)
            .await
            .is_ok());
    }

    /// Reports about invented IDs count too, and an IPv6 customer can hold 65,536 networks.
    #[tokio::test]
    async fn nobody_can_switch_off_abuse_reports_for_everyone_else() {
        let f = build_fixture();
        let mut pow = f.service.pow_settings.snapshot();
        pow.abuse_report_pow_enabled = false;
        f.service.pow_settings.update(pow);
        let visitor: IpAddr = "198.51.100.10".parse().unwrap();
        let report = |id: &str, ip: IpAddr| {
            let request = AbuseReportRequest {
                resource_id: id.into(),
                resource_type: None,
                category: "phishing".into(),
                details: String::new(),
                pow: None,
                client_session: "sess".into(),
            };
            f.service.report_abuse(request, ip, |_| async { Ok(false) })
        };

        // One IPv6 site: 5 reports in ten minutes and 20 a day for a network, eight times that here
        let mut accepted = Vec::new();
        for window in 0..6u32 {
            let mut count = 0;
            for network in window * 100..window * 100 + 100 {
                let ip = format!("2001:db8:1:{network:x}::1").parse().unwrap();
                count += usize::from(report("ahJ2bG3", ip).await.is_ok());
            }
            accepted.push(count);
            f.clock.advance(Duration::seconds(601));
        }
        assert_eq!(accepted, [40, 40, 40, 40, 0, 0]);

        // Many ordinary visitors in one minute
        for host in 0..2_100u32 {
            let ip = IpAddr::from((0x0a00_0000 + host).to_be_bytes());
            assert!(report("ahJ2bG3", ip).await.is_ok());
        }
        let created = f
            .service
            .create_link(default_create_req("https://example.org/a"), None, visitor)
            .await
            .unwrap();
        assert!(report(&created.id, visitor).await.unwrap().persisted);
        let elsewhere = "2001:db8:2::1".parse().unwrap();
        assert!(report(&created.id, elsewhere).await.unwrap().persisted);
    }

    #[tokio::test]
    async fn an_ipv6_site_gets_only_its_share_of_the_shared_budgets() {
        let f = build_fixture();
        let created = f
            .service
            .create_link(
                default_create_req("https://example.org/a"),
                None,
                "198.51.100.10".parse().unwrap(),
            )
            .await
            .unwrap();
        let (mut create_pow, mut abuse_pow, mut admin) = (0, 0, 0);
        for network in 0..300 {
            let ip = format!("2001:db8:1:{network:x}::1").parse().unwrap();
            let s = &f.service;
            create_pow += usize::from(s.issue_create_link_pow_challenge("s", ip).await.is_ok());
            abuse_pow += usize::from(
                s.issue_abuse_pow_challenge("ahJ2bG3", "s", ip)
                    .await
                    .is_ok(),
            );
            let refused = s
                .authorize_management(&created.id, "none", ip)
                .await
                .unwrap_err();
            admin += usize::from(refused.code != ErrorCode::RateLimited);
        }
        assert_eq!(
            (create_pow, abuse_pow, admin),
            (
                30 * IPV6_SITE_SHARES,
                10 * IPV6_SITE_SHARES,
                15 * IPV6_SITE_SHARES
            )
        );
        let elsewhere = "2001:db8:2::1".parse().unwrap();
        assert!(f
            .service
            .authorize_management(&created.id, &created.admin_secret, elsewhere)
            .await
            .is_ok());
    }

    #[tokio::test]
    async fn a_bad_page_among_the_redirect_destinations_counts() {
        let f = build_fixture();
        f.feeds.add_blocked_domain("bad.example");
        let page = |host: &str| Url::parse(&format!("https://{host}/")).unwrap();
        let mut rep = f
            .service
            .reputation
            .assess(&page("start.example"), false)
            .await
            .unwrap();
        for (host, verdict) in [
            ("check.example", ReputationVerdict::Safe),
            ("bad.example", ReputationVerdict::Malicious),
            ("start.example", ReputationVerdict::Malicious),
        ] {
            f.service
                .add_redirect_destination(&mut rep, &page(host), false)
                .await
                .unwrap();
            assert_eq!(rep.verdict, verdict, "{host}");
        }
    }

    #[tokio::test]
    async fn redirect_destinations_pass_the_protective_dns_check() {
        let f = build_fixture_with(AppConfig {
            production_mode: true,
            ..AppConfig::for_testing()
        });
        // The DNS check refuses an address without a name before it asks a resolver
        let page = Url::parse("https://93.184.215.14/").unwrap();
        let mut rep = f.service.reputation.assess(&page, false).await.unwrap();
        let err = f
            .service
            .add_redirect_destination(&mut rep, &page, false)
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::UnsafeDestination);
    }

    #[tokio::test]
    async fn geo_tor_vpn_os_pow_replay_and_admin_isolation() {
        let f = build_fixture();
        let creator_ip: IpAddr = "198.51.100.1".parse().unwrap();

        // Mutually exclusive geo policies rejected
        let mut bad_geo = default_create_req("https://example.org");
        bad_geo.geo_allow_countries = vec!["DE".into()];
        bad_geo.geo_block_countries = vec!["US".into()];
        assert_eq!(
            f.service
                .create_link(bad_geo, None, creator_ip)
                .await
                .unwrap_err()
                .code,
            ErrorCode::PolicyConflict
        );

        // Create link restricted to DE, no Tor, no VPN, Windows only
        let mut req = default_create_req("https://example.org/docs?utm_source=spam&id=42");
        req.geo_allow_countries = vec!["DE".into()];
        req.block_tor = true;
        req.block_vpn = true;
        req.allowed_os = Some(vec![OsPlatform::Windows]);
        let created = f.service.create_link(req, None, creator_ip).await.unwrap();
        assert_eq!(created.cleaned_url, "https://example.org/docs?id=42");

        let de_ip: IpAddr = "198.51.100.50".parse().unwrap();
        let us_ip: IpAddr = "198.51.100.51".parse().unwrap();
        let unk_ip: IpAddr = "198.51.100.52".parse().unwrap();
        let tor_ip: IpAddr = "198.51.100.53".parse().unwrap();
        let vpn_ip: IpAddr = "198.51.100.54".parse().unwrap();
        let host_ip: IpAddr = "198.51.100.55".parse().unwrap();

        f.geoip.insert(de_ip, "DE");
        f.geoip.insert(us_ip, "US");
        f.geoip.insert(tor_ip, "DE");
        f.geoip.insert(vpn_ip, "DE");
        f.geoip.insert(host_ip, "DE");
        f.ip_intel.set_tor(tor_ip);
        f.ip_intel.set_vpn(vpn_ip);
        f.ip_intel.set_hosting(host_ip);

        let win_ua = Some("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0");
        let mac_ua = Some("Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) Safari/605.1.15");

        let try_resolve = |ip: IpAddr, ua: Option<&'static str>, ch_os: Option<&'static str>| {
            let svc = f.service.clone();
            let id = created.id.clone();
            async move {
                let hdrs = RequestHeadersContext {
                    client_ip: ip,
                    user_agent: ua,
                    sec_ch_ua_platform: ch_os,
                    sec_ch_ua_mobile: Some("?0"),
                };
                let ch = svc
                    .issue_pow_challenge(
                        &id,
                        "s1",
                        RequestHeadersContext {
                            client_ip: ip,
                            user_agent: ua,
                            sec_ch_ua_platform: ch_os,
                            sec_ch_ua_mobile: Some("?0"),
                        },
                    )
                    .await
                    .unwrap();
                let sol = solve_pow(&ch);
                (
                    svc.resolve_link(
                        ResolveLinkRequest {
                            id,
                            pow: sol.clone(),
                            client_session: "s1".into(),
                            referrer: Some("https://t.me/channel?secret=123".into()),
                            attribution: BTreeMap::from([("source".into(), "telegram".into())]),
                            platform_hint: None,
                        },
                        hdrs,
                    )
                    .await,
                    sol,
                )
            }
        };

        // Geo blocked (US) & Unknown country (fail closed)
        assert_eq!(
            try_resolve(us_ip, win_ua, Some("\"Windows\""))
                .await
                .0
                .unwrap_err()
                .code,
            ErrorCode::GeoBlocked
        );
        assert_eq!(
            try_resolve(unk_ip, win_ua, Some("\"Windows\""))
                .await
                .0
                .unwrap_err()
                .code,
            ErrorCode::GeoBlocked
        );
        // Tor blocked
        assert_eq!(
            try_resolve(tor_ip, win_ua, Some("\"Windows\""))
                .await
                .0
                .unwrap_err()
                .code,
            ErrorCode::TorBlocked
        );
        // VPN blocked
        assert_eq!(
            try_resolve(vpn_ip, win_ua, Some("\"Windows\""))
                .await
                .0
                .unwrap_err()
                .code,
            ErrorCode::VpnBlocked
        );
        // Hosting IP is NOT automatically treated as VPN -> allowed!
        assert!(try_resolve(host_ip, win_ua, Some("\"Windows\""))
            .await
            .0
            .is_ok());
        // OS blocked (macOS)
        assert_eq!(
            try_resolve(de_ip, mac_ua, Some("\"macOS\""))
                .await
                .0
                .unwrap_err()
                .code,
            ErrorCode::DeviceBlocked
        );
        // Bot blocked (TelegramBot)
        assert_eq!(
            try_resolve(de_ip, Some("TelegramBot (like TwitterBot)"), None)
                .await
                .0
                .unwrap_err()
                .code,
            ErrorCode::PowRequired
        );

        // Valid open succeeds + PoW replay rejected!
        let (ok_res, used_sol) = try_resolve(de_ip, win_ua, Some("\"Windows\"")).await;
        assert_eq!(
            ok_res.unwrap().destination_url,
            "https://example.org/docs?id=42"
        );
        let replay = f
            .service
            .resolve_link(
                ResolveLinkRequest {
                    id: created.id.clone(),
                    pow: used_sol,
                    client_session: "s1".into(),
                    referrer: None,
                    attribution: BTreeMap::new(),
                    platform_hint: None,
                },
                RequestHeadersContext {
                    client_ip: de_ip,
                    user_agent: win_ua,
                    sec_ch_ua_platform: Some("\"Windows\""),
                    sec_ch_ua_mobile: Some("?0"),
                },
            )
            .await;
        assert_eq!(replay.unwrap_err().code, ErrorCode::PowInvalid);

        // 3 wrong admin auth attempts ban the attacker IP in admin_auth ONLY
        let wrong_secret = "1".repeat(44);
        assert_eq!(
            f.service
                .authorize_management(&created.id, &wrong_secret, de_ip)
                .await
                .unwrap_err()
                .code,
            ErrorCode::AuthenticationFailed
        );
        assert_eq!(
            f.service
                .authorize_management(&created.id, &wrong_secret, de_ip)
                .await
                .unwrap_err()
                .code,
            ErrorCode::AuthenticationFailed
        );
        assert_eq!(
            f.service
                .authorize_management(&created.id, &wrong_secret, de_ip)
                .await
                .unwrap_err()
                .code,
            ErrorCode::RateLimited
        );

        // CRITICAL: Public link resolution from the same IP is NOT blocked by admin key brute force!
        assert!(try_resolve(de_ip, win_ua, Some("\"Windows\""))
            .await
            .0
            .is_ok());

        // Key rotation invalidates prior management session
        let admin_ip: IpAddr = "198.51.100.99".parse().unwrap();
        let sess = f
            .service
            .authorize_management(&created.id, &created.admin_secret, admin_ip)
            .await
            .unwrap();
        // Whoever can list the keys of the store must not get usable sessions
        let plain_key = format!("mgmt:sess:{}", sess.session_token);
        assert_eq!(f.service.ephemeral.get(&plain_key).await.unwrap(), None);
        assert!(f
            .service
            .validate_management_session(&sess.session_token, &created.id, Some(&sess.csrf_token))
            .await
            .is_ok());

        let rotated = f.service.rotate_admin_key(&created.id, 1, None).await;
        let (new_secret, _) = rotated.unwrap();
        assert!(f
            .service
            .validate_management_session(&sess.session_token, &created.id, Some(&sess.csrf_token))
            .await
            .is_err());
        assert!(f
            .service
            .authorize_management(&created.id, &new_secret, admin_ip)
            .await
            .is_ok());

        // Expiration after 24h
        f.clock.advance(Duration::hours(25));
        assert_eq!(
            try_resolve(de_ip, win_ua, Some("\"Windows\""))
                .await
                .0
                .unwrap_err()
                .code,
            ErrorCode::LinkUnavailable
        );
    }

    /// The usual reason for a rotation is a leaked key, so somebody else may be signed in with it.
    #[tokio::test]
    async fn only_the_session_that_rotates_the_key_survives_the_rotation() {
        let f = build_fixture();
        let ip: IpAddr = "198.51.100.99".parse().unwrap();
        let req = default_create_req("https://example.org/a");
        let link = f.service.create_link(req, None, ip).await.unwrap();
        let sign_in = |secret: String| {
            let (service, id) = (f.service.clone(), link.id.clone());
            async move {
                let login = service.authorize_management(&id, &secret, ip).await;
                let login = login.unwrap();
                (login.session_token, login.csrf_token)
            }
        };
        let version_of = |(token, csrf): (String, String)| {
            let (service, id) = (f.service.clone(), link.id.clone());
            async move {
                let link = service.validate_management_session(&token, &id, Some(&csrf));
                link.await.ok().map(|link| link.admin_key_version)
            }
        };
        let rotate = |version: i32, (token, csrf): (String, String)| {
            let (service, id) = (f.service.clone(), link.id.clone());
            async move {
                let session = Some((token.as_str(), csrf.as_str()));
                let rotated = service.rotate_admin_key(&id, version, session).await;
                rotated.map(|(secret, _)| secret)
            }
        };
        let owner = sign_in(link.admin_secret.clone()).await;
        let thief = sign_in(link.admin_secret.clone()).await;

        // The answer gets lost, so the owner asks again
        rotate(1, owner.clone()).await.unwrap();
        assert_eq!(version_of(owner.clone()).await, Some(2));
        assert_eq!(version_of(thief.clone()).await, None);

        // A rotation of the thief that was authorized just before the one of the owner
        let late = rotate(1, thief.clone()).await;
        assert_eq!(late.unwrap_err().code, ErrorCode::PolicyConflict);
        assert_eq!(version_of(thief.clone()).await, None);

        // The account of the owner may authorize a request that carries some other session
        let secret = rotate(2, thief.clone()).await.unwrap();
        assert_eq!(version_of(thief).await, None);
        assert_eq!(version_of(owner).await, None);
        let owner = sign_in(secret).await;
        let wrong_csrf = (owner.0.clone(), "wrong".to_string());
        let secret = rotate(3, wrong_csrf).await.unwrap();
        assert_eq!(version_of(owner).await, None);

        // The session does not last longer than without a rotation
        let owner = sign_in(secret).await;
        f.clock.advance(Duration::minutes(20));
        rotate(4, owner.clone()).await.unwrap();
        assert_eq!(version_of(owner.clone()).await, Some(5));
        f.clock.advance(Duration::minutes(11));
        assert_eq!(version_of(owner).await, None);
    }

    #[tokio::test]
    async fn analytics_timeseries_minute_hour_and_day_granularity() {
        let f = build_fixture();
        let owner_id = Uuid::new_v4();
        let creator_ip: IpAddr = "198.51.100.10".parse().unwrap();

        let mut req = default_create_req("https://example.org/report");
        req.geo_allow_countries = vec!["DE".into()];
        let created = f
            .service
            .create_link(req, Some(owner_id), creator_ip)
            .await
            .unwrap();

        let de_ip: IpAddr = "198.51.100.20".parse().unwrap();
        let us_ip: IpAddr = "198.51.100.21".parse().unwrap();
        f.geoip.insert(de_ip, "DE");
        f.geoip.insert(us_ip, "US");

        let do_visit = |ip: IpAddr, sess: &'static str| {
            let svc = f.service.clone();
            let id = created.id.clone();
            async move {
                let hdrs = RequestHeadersContext {
                    client_ip: ip,
                    user_agent: Some("Mozilla/5.0 (Linux) Firefox/131.0"),
                    sec_ch_ua_platform: Some("\"Linux\""),
                    sec_ch_ua_mobile: Some("?0"),
                };
                let ch = svc
                    .issue_pow_challenge(
                        &id,
                        sess,
                        RequestHeadersContext {
                            client_ip: ip,
                            user_agent: Some("Mozilla/5.0 (Linux) Firefox/131.0"),
                            sec_ch_ua_platform: Some("\"Linux\""),
                            sec_ch_ua_mobile: Some("?0"),
                        },
                    )
                    .await
                    .unwrap();
                let sol = solve_pow(&ch);
                svc.resolve_link(
                    ResolveLinkRequest {
                        id,
                        pow: sol,
                        client_session: sess.into(),
                        referrer: None,
                        attribution: BTreeMap::new(),
                        platform_hint: None,
                    },
                    hdrs,
                )
                .await
            }
        };

        // Day 1, Hour 0, Minute 0: 1 open + 1 blocked
        assert!(do_visit(de_ip, "s1").await.is_ok());
        assert_eq!(
            do_visit(us_ip, "s2").await.unwrap_err().code,
            ErrorCode::GeoBlocked
        );

        // Day 1, Hour 0, Minute +5: 1 open
        f.clock.advance(Duration::minutes(5));
        assert!(do_visit(de_ip, "s3").await.is_ok());

        // Day 1, Hour +2: 1 open
        f.clock.advance(Duration::hours(2));
        assert!(do_visit(de_ip, "s4").await.is_ok());

        // Day 2 (+24h): 1 open
        f.clock.advance(Duration::hours(24));
        assert!(do_visit(de_ip, "s5").await.is_ok());

        let min_stats = f
            .service
            .get_analytics(&created.id, AnalyticsGranularity::Minute)
            .await
            .unwrap();
        assert_eq!(min_stats.granularity, AnalyticsGranularity::Minute);
        assert_eq!(min_stats.total_successful_opens, 4);
        assert_eq!(min_stats.blocked_requests, 1);
        assert_eq!(min_stats.timeseries.len(), 4);
        assert_eq!(min_stats.timeseries[0].successful_opens, 1);
        assert_eq!(min_stats.timeseries[0].blocked_requests, 1);
        assert_eq!(min_stats.timeseries[1].successful_opens, 1);

        let hour_stats = f
            .service
            .get_analytics(&created.id, AnalyticsGranularity::Hour)
            .await
            .unwrap();
        assert_eq!(hour_stats.granularity, AnalyticsGranularity::Hour);
        assert_eq!(hour_stats.timeseries.len(), 3);
        assert_eq!(hour_stats.timeseries[0].successful_opens, 2);
        assert_eq!(hour_stats.timeseries[0].blocked_requests, 1);
        assert_eq!(hour_stats.timeseries[1].successful_opens, 1);
        assert_eq!(hour_stats.timeseries[2].successful_opens, 1);

        let day_stats = f
            .service
            .get_analytics(&created.id, AnalyticsGranularity::Day)
            .await
            .unwrap();
        assert_eq!(day_stats.granularity, AnalyticsGranularity::Day);
        assert_eq!(day_stats.timeseries.len(), 2);
        assert_eq!(day_stats.timeseries[0].successful_opens, 3);
        assert_eq!(day_stats.timeseries[0].blocked_requests, 1);
        assert_eq!(day_stats.timeseries[1].successful_opens, 1);
        assert_eq!(day_stats.timeseries[1].blocked_requests, 0);
    }

    #[tokio::test]
    async fn listed_after_creation_is_refused_without_consuming_open_until_delisted() {
        let f = build_fixture();
        let ip: IpAddr = "198.51.100.10".parse().unwrap();

        let mut req = default_create_req("https://later-compromised.example/offer");
        req.max_opens = Some(1);
        let created = f.service.create_link(req, None, ip).await.unwrap();

        // Domain becomes malicious in local threat feeds AFTER link creation!
        f.feeds.add_blocked_domain("later-compromised.example");

        let open = || async {
            let hdrs = || RequestHeadersContext {
                client_ip: ip,
                user_agent: Some("Mozilla/5.0 (Linux) Firefox/131.0"),
                sec_ch_ua_platform: Some("\"Linux\""),
                sec_ch_ua_mobile: Some("?0"),
            };
            let ch = f
                .service
                .issue_pow_challenge(&created.id, "s1", hdrs())
                .await
                .unwrap();
            f.service
                .resolve_link(
                    ResolveLinkRequest {
                        id: created.id.clone(),
                        pow: solve_pow(&ch),
                        client_session: "s1".into(),
                        referrer: None,
                        attribution: BTreeMap::new(),
                        platform_hint: None,
                    },
                    hdrs(),
                )
                .await
        };
        assert_eq!(open().await.unwrap_err().code, ErrorCode::UnsafeDestination);

        // Refused without using up the open, and only for as long as the feed lists the domain
        let stored = f.repo.get_link(&created.id).await.unwrap().unwrap();
        assert_eq!(stored.status, LinkStatus::Active);
        assert_eq!(stored.successful_opens, 0);
        f.feeds.remove_blocked_domain("later-compromised.example");
        assert!(open().await.is_ok());
    }

    #[tokio::test]
    async fn policy_edits_cannot_revive_a_finished_link_or_keep_its_destination() {
        let f = build_fixture();
        let ip: IpAddr = "198.51.100.10".parse().unwrap();
        let edit = |id: String, body: serde_json::Value| {
            let f = &f;
            async move {
                let link = f.repo.get_link(&id).await.unwrap().unwrap();
                f.service
                    .update_policies(&link, serde_json::from_value(body).unwrap())
                    .await
            }
        };

        // Expired, but the cleanup worker has not run yet
        let mut req = default_create_req("https://example.org/expired");
        req.expires_at = Some(f.clock.now() + Duration::minutes(5));
        let expired = f.service.create_link(req, None, ip).await.unwrap();
        f.clock.advance(Duration::minutes(6));
        let later = f.clock.now() + Duration::hours(1);
        assert_eq!(
            edit(expired.id, serde_json::json!({ "expires_at": later }))
                .await
                .unwrap_err()
                .code,
            ErrorCode::PolicyConflict
        );

        // Lowering the limit to the opens already used finishes the link at once
        let link = f
            .service
            .create_link(default_create_req("https://example.org/used"), None, ip)
            .await
            .unwrap();
        let policy = iced_storage::EvaluatedLinkPolicy {
            geo_allow_countries: vec![],
            geo_block_countries: vec![],
            block_tor: false,
            block_vpn: false,
            allowed_os: OsPlatform::all(),
        };
        f.repo
            .atomic_consume_open(&link.id, f.clock.now(), &policy, &|_| Ok("x".into()))
            .await
            .unwrap();
        let info = edit(link.id.clone(), serde_json::json!({ "max_opens": 1 }))
            .await
            .unwrap();
        assert_eq!(info.status, LinkStatus::Expired);
        let mut stored = f.repo.get_link(&link.id).await.unwrap().unwrap();
        assert!(stored.envelope.is_none());
        // The same link as version 1.1.0 left it: used up, but neither expired nor wiped
        stored.status = LinkStatus::Paused;
        let info = f.service.build_management_info(&stored);
        assert_eq!(info.status, LinkStatus::Expired);
        assert!(edit(link.id, serde_json::json!({ "max_opens": 5 }))
            .await
            .is_err());

        // `null` removes the limit, a missing field keeps it
        let mut req = default_create_req("https://example.org/limited");
        req.max_opens = Some(3);
        let limited = f.service.create_link(req, None, ip).await.unwrap();
        let info = edit(limited.id.clone(), serde_json::json!({ "block_tor": true }))
            .await
            .unwrap();
        assert_eq!(info.max_opens, Some(3));
        let info = edit(limited.id, serde_json::json!({ "max_opens": null }))
            .await
            .unwrap();
        assert_eq!(info.max_opens, None);
    }

    #[tokio::test]
    async fn anonymous_suspicious_rejected_and_registered_gets_interstitial_warning() {
        let f = build_fixture();
        let ip: IpAddr = "198.51.100.11".parse().unwrap();

        // Direct archive download triggers Suspicious (score 40)
        let req_anon = default_create_req("https://files.example.org/release.zip");
        let err = f.service.create_link(req_anon, None, ip).await.unwrap_err();
        assert_eq!(err.code, ErrorCode::UnsafeDestination);

        // Registered user with moderate Suspicious (40..70) is allowed with warning + interstitial on resolve
        let owner = Uuid::new_v4();
        let req_reg = default_create_req("https://files.example.org/release.zip");
        let created = f
            .service
            .create_link(req_reg, Some(owner), ip)
            .await
            .unwrap();
        assert!(!created.warnings.is_empty());

        let hdrs = RequestHeadersContext {
            client_ip: ip,
            user_agent: Some("Mozilla/5.0 (Linux) Firefox/131.0"),
            sec_ch_ua_platform: Some("\"Linux\""),
            sec_ch_ua_mobile: Some("?0"),
        };
        let ch = f
            .service
            .issue_pow_challenge(
                &created.id,
                "s1",
                RequestHeadersContext {
                    client_ip: ip,
                    user_agent: Some("Mozilla/5.0 (Linux) Firefox/131.0"),
                    sec_ch_ua_platform: Some("\"Linux\""),
                    sec_ch_ua_mobile: Some("?0"),
                },
            )
            .await
            .unwrap();
        let sol = solve_pow(&ch);

        let resolved = f
            .service
            .resolve_link(
                ResolveLinkRequest {
                    id: created.id.clone(),
                    pow: sol,
                    client_session: "s1".into(),
                    referrer: None,
                    attribution: BTreeMap::new(),
                    platform_hint: None,
                },
                hdrs,
            )
            .await
            .unwrap();
        assert!(resolved.warning_suspicious);
        assert!(!resolved.warning_reasons.is_empty());
    }

    #[tokio::test]
    async fn abuse_reports_require_pow_reject_nonexistent_deduplicate_and_never_autoblock() {
        let f = build_fixture();
        let creator_ip: IpAddr = "198.51.100.12".parse().unwrap();
        let created = f
            .service
            .create_link(
                default_create_req("https://example.org/landing"),
                None,
                creator_ip,
            )
            .await
            .unwrap();

        let no_room = |_id: String| async { Ok(false) };

        // 1. Non-existent ID returns uniform receipt without persisting (zero oracle!)
        let ghost_ip: IpAddr = "203.0.113.99".parse().unwrap();
        let ghost_ch = f
            .service
            .issue_abuse_pow_challenge("2345678", "sess-ghost", ghost_ip)
            .await
            .unwrap()
            .challenge
            .unwrap();
        let ghost_sol = solve_pow(&ghost_ch);
        let ghost_res = f
            .service
            .report_abuse(
                AbuseReportRequest {
                    resource_id: "2345678".into(),
                    resource_type: None,
                    category: "phishing".into(),
                    details: "fake id spam".into(),
                    pow: Some(ghost_sol.clone()),
                    client_session: "sess-ghost".into(),
                },
                ghost_ip,
                no_room,
            )
            .await
            .unwrap();
        assert!(!ghost_res.persisted);

        // 2. Replaying the same PoW solution MUST fail
        let replay_err = f
            .service
            .report_abuse(
                AbuseReportRequest {
                    resource_id: "2345678".into(),
                    resource_type: None,
                    category: "phishing".into(),
                    details: "replay".into(),
                    pow: Some(ghost_sol),
                    client_session: "sess-ghost".into(),
                },
                ghost_ip,
                no_room,
            )
            .await
            .unwrap_err();
        assert_eq!(replay_err.code, ErrorCode::PowInvalid);

        // 3. Valid report for existing link persists; duplicate from same IP within 24h is silently dropped
        let ip1: IpAddr = "203.0.113.1".parse().unwrap();
        let ch1 = f
            .service
            .issue_abuse_pow_challenge(&created.id, "sess-1", ip1)
            .await
            .unwrap()
            .challenge
            .unwrap();
        let res1 = f
            .service
            .report_abuse(
                AbuseReportRequest {
                    resource_id: created.id.clone(),
                    resource_type: Some(ResourceType::Link),
                    category: "phishing".into(),
                    details: "looks like phishing".into(),
                    pow: Some(solve_pow(&ch1)),
                    client_session: "sess-1".into(),
                },
                ip1,
                no_room,
            )
            .await
            .unwrap();
        assert!(res1.persisted);

        let ch1_dup = f
            .service
            .issue_abuse_pow_challenge(&created.id, "sess-1b", ip1)
            .await
            .unwrap()
            .challenge
            .unwrap();
        let res1_dup = f
            .service
            .report_abuse(
                AbuseReportRequest {
                    resource_id: created.id.clone(),
                    resource_type: Some(ResourceType::Link),
                    category: "malware".into(),
                    details: "duplicate spam".into(),
                    pow: Some(solve_pow(&ch1_dup)),
                    client_session: "sess-1b".into(),
                },
                ip1,
                no_room,
            )
            .await
            .unwrap();
        assert!(!res1_dup.persisted);

        // 4. Multiple unique IPs persist WITHOUT auto-blocking the link
        for octet in 2u8..=4u8 {
            let ip: IpAddr = format!("203.0.113.{octet}").parse().unwrap();
            let sess = format!("sess-{octet}");
            let ch = f
                .service
                .issue_abuse_pow_challenge(&created.id, &sess, ip)
                .await
                .unwrap()
                .challenge
                .unwrap();
            let out = f
                .service
                .report_abuse(
                    AbuseReportRequest {
                        resource_id: created.id.clone(),
                        resource_type: None,
                        category: "phishing".into(),
                        details: "independent report".into(),
                        pow: Some(solve_pow(&ch)),
                        client_session: sess,
                    },
                    ip,
                    no_room,
                )
                .await
                .unwrap();
            assert!(out.persisted);
        }
        assert_eq!(
            f.repo.get_link(&created.id).await.unwrap().unwrap().status,
            LinkStatus::Active
        );

        // 5. Once blocked malicious, owner cannot reactivate via update_policies (C4 guard)
        f.repo.block_link(&created.id).await;
        let conflict = f
            .repo
            .update_policies(
                &created.id,
                f.clock.now(),
                LinkPolicyUpdate {
                    status: Some(LinkStatus::Active),
                    geo_allow_countries: None,
                    geo_block_countries: None,
                    block_tor: None,
                    block_vpn: None,
                    allowed_os: None,
                    expires_at: None,
                    max_opens: None,
                    allowed_attribution_keys: None,
                },
            )
            .await;
        assert!(matches!(conflict, Err(StorageError::Conflict(_))));
    }

    #[tokio::test]
    async fn stale_expiry_and_policy_change_guards_prevent_wipe_and_stale_consume() {
        let f = build_fixture();
        let ip: IpAddr = "198.51.100.77".parse().unwrap();
        let mut req = default_create_req("https://example.org/protected");
        req.expires_at = Some(f.clock.now() + Duration::minutes(5));
        req.max_opens = Some(1);
        let created = f.service.create_link(req, None, ip).await.unwrap();

        // API-02: Owner extends expires_at; stale resolver observation of old expiry must NOT wipe destination!
        let extended = f.clock.now() + Duration::hours(6);
        f.repo
            .update_policies(
                &created.id,
                f.clock.now(),
                LinkPolicyUpdate {
                    status: None,
                    geo_allow_countries: None,
                    geo_block_countries: None,
                    block_tor: None,
                    block_vpn: None,
                    allowed_os: None,
                    expires_at: Some(extended),
                    max_opens: None,
                    allowed_attribution_keys: None,
                },
            )
            .await
            .unwrap();
        let wiped = f
            .repo
            .expire_and_wipe_destination(&created.id, f.clock.now() + Duration::minutes(10))
            .await
            .unwrap();
        assert!(
            !wiped,
            "stale expiry check must not wipe an extended active link"
        );
        let after_wipe = f.repo.get_link(&created.id).await.unwrap().unwrap();
        assert_eq!(after_wipe.status, LinkStatus::Active);
        assert!(after_wipe.envelope.is_some());

        // API-03: any policy change after the evaluation makes the evaluated policy stale
        let policy = || async {
            let link = f.repo.get_link(&created.id).await.unwrap().unwrap();
            iced_storage::EvaluatedLinkPolicy {
                geo_allow_countries: link.geo_allow_countries,
                geo_block_countries: link.geo_block_countries,
                block_tor: link.block_tor,
                block_vpn: link.block_vpn,
                allowed_os: link.allowed_os,
            }
        };
        let (repo, id, now) = (&f.repo, &created.id, f.clock.now());
        let consume = |evaluated| async move {
            repo.atomic_consume_open(id, now, &evaluated, &|_env| {
                Ok("https://example.org/protected".into())
            })
            .await
            .unwrap()
        };
        let edits: [fn(&mut LinkPolicyUpdate); 5] = [
            |u| u.geo_allow_countries = Some(vec!["DE".into()]),
            |u| u.block_tor = Some(true),
            |u| u.block_vpn = Some(true),
            |u| u.allowed_os = Some(vec![OsPlatform::Linux]),
            |u| {
                u.geo_allow_countries = Some(vec![]);
                u.geo_block_countries = Some(vec!["US".into()]);
            },
        ];
        for edit in edits {
            let evaluated = policy().await;
            let mut update = LinkPolicyUpdate::default();
            edit(&mut update);
            f.repo
                .update_policies(&created.id, f.clock.now(), update)
                .await
                .unwrap();
            assert!(matches!(
                consume(evaluated).await,
                ResolveAttemptOutcome::Unavailable
            ));
        }
        assert!(matches!(
            consume(policy().await).await,
            ResolveAttemptOutcome::Consumed { .. }
        ));
    }

    #[tokio::test]
    async fn conflicting_country_edits_leave_the_stored_policy_intact() {
        let f = build_fixture();
        let ip = "198.51.100.1".parse().unwrap();
        let mut req = default_create_req("https://example.org/");
        req.geo_allow_countries = vec!["DE".into()];
        let link = f.service.create_link(req, None, ip).await.unwrap();
        let row = f.repo.get_link(&link.id).await.unwrap().unwrap();
        let edit = serde_json::from_value(serde_json::json!({
            "status":"paused","geo_block_countries":["US"]
        }))
        .unwrap();
        let error = f.service.update_policies(&row, edit).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::PolicyConflict);
        let stored = f.repo.get_link(&link.id).await.unwrap().unwrap();
        assert_eq!(stored.status, LinkStatus::Active);
        assert_eq!(stored.geo_allow_countries, ["DE"]);
        assert!(stored.geo_block_countries.is_empty());
    }
    #[tokio::test]
    async fn preview_and_creation_apply_the_same_account_permissions_and_live_lifetime() {
        let f = build_fixture();
        let svc = &f.service;
        let ip = "198.51.100.1".parse().unwrap();
        let mut settings = svc.pow_settings.snapshot();
        settings.anonymous_link_lifetime_days = 1;
        settings.registered_link_lifetime_days = 7;
        svc.pow_settings.update(settings);
        let preview = PreviewUrlRequest {
            url: "http://files.example/page?token=test&utm_source=News".into(),
            allow_tracking_params: true,
            custom_attribution_params: vec![("ref".into(), "Spring".into())],
        };
        for (owner, days, url, removed, keys) in [
            (
                None,
                1,
                "http://files.example/page?token=test",
                vec!["utm_source"],
                vec!["source"],
            ),
            (
                Some(Uuid::new_v4()),
                7,
                "http://files.example/page?token=test&utm_source=News&ref=Spring",
                vec![],
                vec!["campaign", "source"],
            ),
        ] {
            let view = svc.preview_url(&preview, owner.is_some()).unwrap();
            assert!(view.is_http && view.has_sensitive_params);
            assert_eq!(view.max_lifetime_days, days);
            assert_eq!(view.cleaned_url, url);
            assert_eq!(view.removed_tracking_params, removed);
            let mut req = default_create_req(&preview.url);
            req.allow_tracking_params = true;
            req.custom_attribution_params = preview.custom_attribution_params.clone();
            req.allowed_attribution_keys = vec!["Campaign".into(), "not valid".into()];
            let limit = f.clock.now() + Duration::days(days.into());
            req.expires_at = Some(limit + Duration::seconds(1));
            assert_eq!(
                svc.create_link(req.clone(), owner, ip)
                    .await
                    .unwrap_err()
                    .code,
                ErrorCode::PolicyConflict
            );
            req.expires_at = Some(limit);
            let link = svc.create_link(req, owner, ip).await.unwrap();
            assert_eq!(link.cleaned_url, url);
            assert_eq!(link.removed_tracking_params, removed);
            assert_eq!(link.expires_at, limit);
            let row = svc.get_link_raw(&link.id).await.unwrap().unwrap();
            assert_eq!(row.allowed_attribution_keys, keys);
            assert_eq!(row.allow_tracking_params, owner.is_some());
        }
    }

    #[tokio::test]
    async fn invalid_creation_policies_and_oversized_final_urls_leave_no_links() {
        let f = build_fixture();
        let owner = Uuid::new_v4();
        let ip = "198.51.100.1".parse().unwrap();
        let create = |req| f.service.create_link(req, Some(owner), ip);
        let mut req = default_create_req("https://files.example/page");
        req.allowed_os = Some(vec![]);
        assert_eq!(
            create(req.clone()).await.unwrap_err().code,
            ErrorCode::PolicyConflict
        );
        req.allowed_os = None;
        req.expires_at = Some(f.clock.now() + Duration::seconds(59));
        assert_eq!(
            create(req.clone()).await.unwrap_err().code,
            ErrorCode::BadRequest
        );
        req.expires_at = None;
        for max in [0, 10_000_001] {
            req.max_opens = Some(max);
            assert_eq!(
                create(req.clone()).await.unwrap_err().code,
                ErrorCode::BadRequest
            );
        }
        req.max_opens = Some(10_000_000);
        req.url
            .push_str(&"a".repeat(MAX_URL_LENGTH - req.url.len()));
        req.allow_tracking_params = true;
        req.custom_attribution_params
            .push(("campaign".into(), "new".into()));
        let view = PreviewUrlRequest {
            url: req.url.clone(),
            allow_tracking_params: true,
            custom_attribution_params: req.custom_attribution_params.clone(),
        };
        assert_eq!(
            f.service.preview_url(&view, true).unwrap_err().code,
            ErrorCode::InvalidUrl
        );
        assert_eq!(create(req).await.unwrap_err().code, ErrorCode::InvalidUrl);
        f.feeds.add_blocked_domain("danger.example");
        assert_eq!(
            create(default_create_req("https://danger.example/"))
                .await
                .unwrap_err()
                .code,
            ErrorCode::UnsafeDestination
        );
        assert!(f.service.list_user_links(owner).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn enabling_creation_pow_requires_a_session_bound_single_use_solution() {
        let f = build_fixture();
        let svc = &f.service;
        let ip = "198.51.100.1".parse().unwrap();
        let issue = |session| svc.issue_create_link_pow_challenge(session, ip);
        let disabled = issue("user").await.unwrap();
        assert!(!disabled.required && disabled.challenge.is_none());
        let mut settings = svc.pow_settings.snapshot();
        settings.create_link_pow_enabled = true;
        svc.pow_settings.update(settings);
        let too_long = "a".repeat(65);
        for bad in ["", "with spaces", &too_long] {
            assert_eq!(issue(bad).await.unwrap_err().code, ErrorCode::BadRequest);
        }
        let session = "x".repeat(64);
        let issued = issue(&session).await.unwrap();
        assert!(issued.required);
        let mut req = default_create_req("https://files.example/page");
        let owner = Uuid::new_v4();
        let create = |req| svc.create_link(req, Some(owner), ip);
        let missing_session = create(req.clone()).await.unwrap_err();
        assert_eq!(missing_session.code, ErrorCode::PowInvalid);
        assert!(missing_session.message.contains("verification is required"));
        req.client_session = Some("other".into());
        let missing_proof = create(req.clone()).await.unwrap_err();
        assert_eq!(missing_proof.code, ErrorCode::PowInvalid);
        assert!(missing_proof.message.contains("solution is required"));
        req.pow = Some(solve_pow(&issued.challenge.unwrap()));
        assert_eq!(
            create(req.clone()).await.unwrap_err().code,
            ErrorCode::PowInvalid
        );
        req.client_session = Some(session);
        let made = create(req.clone()).await.unwrap();
        assert_eq!(create(req).await.unwrap_err().code, ErrorCode::PowInvalid);
        let links = svc.list_user_links(owner).await.unwrap();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].id, made.id);
    }

    #[tokio::test]
    async fn management_is_bound_to_the_link_csrf_and_current_existence() {
        let f = build_fixture();
        let svc = &f.service;
        let ip = "198.51.100.1".parse().unwrap();
        let owner = Uuid::new_v4();
        let req = default_create_req("https://example.org/");
        let one = svc.create_link(req.clone(), Some(owner), ip).await.unwrap();
        let two = svc
            .create_link(req, Some(Uuid::new_v4()), ip)
            .await
            .unwrap();
        let mine = svc.list_user_links(owner).await.unwrap();
        assert_eq!(mine.len(), 1);
        assert_eq!(mine[0].id, one.id);
        let session = svc
            .authorize_management(&one.id, &one.admin_secret, ip)
            .await
            .unwrap();
        let check =
            |id, csrf| svc.validate_management_session(&session.session_token, id, Some(csrf));
        assert_eq!(
            check(&two.id, &session.csrf_token).await.unwrap_err().code,
            ErrorCode::Forbidden
        );
        assert_eq!(
            check(&one.id, "different").await.unwrap_err().code,
            ErrorCode::Forbidden
        );
        assert_eq!(
            check(&one.id, &session.csrf_token).await.unwrap().id,
            one.id
        );
        svc.delete_link(&one.id).await.unwrap();
        assert!(svc.list_user_links(owner).await.unwrap().is_empty());
        assert_eq!(
            check(&one.id, &session.csrf_token).await.unwrap_err().code,
            ErrorCode::LinkUnavailable
        );
        assert_eq!(
            svc.delete_link(&one.id).await.unwrap_err().code,
            ErrorCode::LinkUnavailable
        );
        assert!(svc.get_link_raw(&two.id).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn invalid_edits_do_not_change_limits_and_expired_links_stay_wiped() {
        use serde_json::json;
        let f = build_fixture();
        let svc = &f.service;
        let ip = "198.51.100.1".parse().unwrap();
        let mut req = default_create_req("https://example.org/");
        req.max_opens = Some(3);
        req.expires_at = Some(f.clock.now() + Duration::minutes(2));
        let link = svc.create_link(req, None, ip).await.unwrap();
        let row = svc.get_link_raw(&link.id).await.unwrap().unwrap();
        let patch = |body| serde_json::from_value::<UpdateLinkPolicyRequest>(body).unwrap();
        for (input, code) in [
            (json!({"allowed_os":[]}), ErrorCode::PolicyConflict),
            (
                json!({"geo_block_countries":["USA"]}),
                ErrorCode::BadRequest,
            ),
            (json!({"max_opens":0}), ErrorCode::BadRequest),
            (json!({"max_opens":10000001}), ErrorCode::BadRequest),
            (json!({"status":"deleted"}), ErrorCode::BadRequest),
            (
                json!({"expires_at":row.max_expires_at+Duration::seconds(1)}),
                ErrorCode::PolicyConflict,
            ),
        ] {
            assert_eq!(
                svc.update_policies(&row, patch(input.clone()))
                    .await
                    .unwrap_err()
                    .code,
                code,
                "{input}"
            );
        }
        let edit = patch(
            json!({"geo_allow_countries":["de","DE"],"allowed_attribution_keys":["News","bad key"]}),
        );
        let updated = svc.update_policies(&row, edit).await.unwrap();
        assert_eq!(updated.remaining_opens, Some(3));
        assert_eq!(updated.geo_allow_countries, ["DE"]);
        assert_eq!(updated.allowed_attribution_keys, ["news"]);
        f.clock.advance(Duration::minutes(2));
        assert_eq!(svc.run_cleanup().await.unwrap(), (1, 0));
        let expired = svc.get_link_raw(&link.id).await.unwrap().unwrap();
        assert_eq!(expired.status, LinkStatus::Expired);
        assert!(expired.envelope.is_none());
        let activate = patch(json!({"status":"active"}));
        assert_eq!(
            svc.update_policies(&expired, activate.clone())
                .await
                .unwrap_err()
                .code,
            ErrorCode::PolicyConflict
        );
        f.clock.advance(link.max_expires_at - f.clock.now());
        assert_eq!(svc.run_cleanup().await.unwrap(), (0, 1));
        assert!(svc.get_link_raw(&link.id).await.unwrap().is_none());
        assert_eq!(
            svc.update_policies(&row, activate).await.unwrap_err().code,
            ErrorCode::LinkUnavailable
        );
    }

    #[tokio::test]
    async fn unavailable_policy_sources_and_unknown_countries_preserve_the_last_open() {
        let f = build_fixture();
        let svc = &f.service;
        let ip = "198.51.100.1".parse().unwrap();
        let mut req = default_create_req("https://example.org/files");
        req.geo_block_countries = vec!["de".into()];
        req.block_vpn = true;
        req.block_tor = true;
        req.max_opens = Some(1);
        let link = svc.create_link(req, None, ip).await.unwrap();
        let headers = || RequestHeadersContext {
            client_ip: ip,
            user_agent: Some("Firefox/123 (Linux)"),
            sec_ch_ua_platform: None,
            sec_ch_ua_mobile: None,
        };
        let resolve = || async {
            let ch = svc
                .issue_pow_challenge(&link.id, "visitor", headers())
                .await
                .unwrap();
            let req = ResolveLinkRequest {
                id: link.id.clone(),
                pow: solve_pow(&ch),
                client_session: "visitor".into(),
                referrer: None,
                attribution: BTreeMap::new(),
                platform_hint: None,
            };
            svc.resolve_link(req, headers()).await
        };
        *f.geoip.available.write().unwrap() = false;
        assert_eq!(
            resolve().await.unwrap_err().code,
            ErrorCode::ServiceUnavailable
        );
        *f.geoip.available.write().unwrap() = true;
        assert_eq!(resolve().await.unwrap_err().code, ErrorCode::GeoBlocked);
        f.geoip.insert(ip, "DE");
        assert_eq!(resolve().await.unwrap_err().code, ErrorCode::GeoBlocked);
        f.geoip.insert(ip, "US");
        for source in [&f.ip_intel.tor_available, &f.ip_intel.vpn_available] {
            *source.write().unwrap() = false;
            assert_eq!(
                resolve().await.unwrap_err().code,
                ErrorCode::ServiceUnavailable
            );
            *source.write().unwrap() = true;
        }
        assert_eq!(
            resolve().await.unwrap().destination_url,
            "https://example.org/files"
        );
        assert_eq!(
            resolve().await.unwrap_err().code,
            ErrorCode::LinkUnavailable
        );
    }

    #[tokio::test]
    async fn room_reports_check_the_issued_type_and_live_room_before_deduplication() {
        let f = build_fixture();
        let svc = &f.service;
        let ip = "198.51.100.1".parse().unwrap();
        let id = svc.allocate_unique_id(ResourceType::Room).await.unwrap();
        let mut settings = svc.pow_settings.snapshot();
        settings.abuse_report_pow_enabled = false;
        svc.pow_settings.update(settings);
        let challenge = svc
            .issue_abuse_pow_challenge(&id, "visitor", ip)
            .await
            .unwrap();
        assert!(!challenge.required && challenge.challenge.is_none());
        let mut req = AbuseReportRequest {
            resource_id: id.clone(),
            resource_type: Some(ResourceType::Link),
            category: "scam".into(),
            details: "é".repeat(500),
            client_session: "visitor".into(),
            pow: None,
        };
        let wrong = svc
            .report_abuse(req.clone(), ip, |_| async {
                panic!("wrong type must not reach room service")
            })
            .await
            .unwrap();
        req.resource_type = None;
        let inactive = svc
            .report_abuse(req.clone(), ip, |_| async { Ok(false) })
            .await
            .unwrap();
        let active = svc
            .report_abuse(
                req.clone(),
                ip,
                |requested| async move { Ok(requested == id) },
            )
            .await
            .unwrap();
        let duplicate = svc
            .report_abuse(req, ip, |_| async { Ok(true) })
            .await
            .unwrap();
        assert!(
            !wrong.persisted && !inactive.persisted && active.persisted && !duplicate.persisted
        );
        for outcome in [wrong, inactive, active, duplicate] {
            assert_eq!(
                serde_json::to_value(&outcome).unwrap(),
                serde_json::json!({"reference":outcome.reference})
            );
        }
    }

    #[tokio::test]
    async fn malformed_reports_are_rejected_before_room_lookup() {
        let f = build_fixture();
        let svc = &f.service;
        let ip = "198.51.100.1".parse().unwrap();
        let id = svc.allocate_unique_id(ResourceType::Room).await.unwrap();
        for (resource, session) in [("bad", "visitor"), (id.as_str(), "!")] {
            assert_eq!(
                svc.issue_abuse_pow_challenge(resource, session, ip)
                    .await
                    .unwrap_err()
                    .code,
                ErrorCode::BadRequest
            );
        }
        let req = AbuseReportRequest {
            resource_id: id,
            resource_type: Some(ResourceType::Room),
            category: "spam".into(),
            details: String::new(),
            client_session: "visitor".into(),
            pow: None,
        };
        for (input, expected, message) in [
            (
                AbuseReportRequest {
                    resource_id: "bad".into(),
                    ..req.clone()
                },
                ErrorCode::BadRequest,
                "7-character",
            ),
            (
                AbuseReportRequest {
                    category: "unknown".into(),
                    ..req.clone()
                },
                ErrorCode::BadRequest,
                "category",
            ),
            (
                AbuseReportRequest {
                    details: "é".repeat(501),
                    ..req.clone()
                },
                ErrorCode::BadRequest,
                "500 characters",
            ),
            (
                AbuseReportRequest {
                    client_session: "!".into(),
                    ..req.clone()
                },
                ErrorCode::PowInvalid,
                "session identifier",
            ),
            (req, ErrorCode::PowInvalid, "verification is required"),
        ] {
            let error = svc
                .report_abuse(input, ip, |_| async { panic!("premature room check") })
                .await
                .unwrap_err();
            assert_eq!(error.code, expected);
            assert!(error.message.contains(message), "{error}");
        }
    }
}
