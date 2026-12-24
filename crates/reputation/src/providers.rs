use crate::canonical::has_sensitive_subdomain;
use crate::{ReputationError, ReputationProvider, UrlCheckTarget};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use iced_common::{ReputationVerdict, SecretString};
use iced_storage::EphemeralStore;
use serde::Deserialize;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Sanitize reqwest errors so API keys in query strings or target URLs never appear in logs.
pub(crate) fn sanitize_http_error(provider: &str, err: &reqwest::Error) -> ReputationError {
    if err.is_timeout() {
        ReputationError::ProviderUnavailable(format!("{provider} request timed out"))
    } else if err.is_connect() {
        ReputationError::ProviderUnavailable(format!("{provider} connection failed"))
    } else if let Some(status) = err.status() {
        ReputationError::ProviderUnavailable(format!("{provider} HTTP {}", status.as_u16()))
    } else {
        ReputationError::ProviderUnavailable(format!("{provider} transport error"))
    }
}

/// Detailed domain lookup result from VirusTotal API v3 (`/api/v3/domains/{domain}`).
#[derive(Debug, Clone)]
pub struct VtDomainReport {
    pub verdict: ReputationVerdict,
    pub reason: Option<String>,
    pub malicious: Option<i32>,
    pub suspicious: Option<i32>,
    pub creation_date: Option<DateTime<Utc>>,
}

/// VirusTotal API v3 **domain-only** provider:
/// - ALWAYS queries ONLY `GET /api/v3/domains/{host}` (never sends full URL paths, queries, or tokens!)
/// - Extracts both `last_analysis_stats` and `creation_date` (WHOIS domain registration timestamp) in 1 request
/// - Enforces shared Valkey quota (`rate_per_min` and `rate_per_day`) across all requests
/// - Skips unique high-entropy subdomains when the URL is sensitive
pub struct VirusTotalProvider {
    client: reqwest::Client,
    api_key: SecretString,
    base_url: String,
    quota_store: Arc<dyn EphemeralStore>,
    rate_per_min: u64,
    rate_per_day: u64,
}

#[derive(Deserialize)]
struct VtEnvelope {
    data: Option<VtData>,
}

#[derive(Deserialize)]
struct VtData {
    attributes: Option<VtAttributes>,
}

#[derive(Deserialize)]
struct VtAttributes {
    last_analysis_stats: Option<VtStats>,
    creation_date: Option<i64>,
}

#[derive(Deserialize, Default)]
struct VtStats {
    #[serde(default)]
    malicious: u32,
    #[serde(default)]
    suspicious: u32,
    #[serde(default)]
    harmless: u32,
    #[serde(default)]
    undetected: u32,
}

impl VirusTotalProvider {
    pub fn new(
        api_key: SecretString,
        quota_store: Arc<dyn EphemeralStore>,
        rate_per_min: u64,
        rate_per_day: u64,
    ) -> Self {
        Self::with_base_url(
            api_key,
            "https://www.virustotal.com".to_string(),
            quota_store,
            rate_per_min,
            rate_per_day,
        )
    }

    pub fn with_base_url(
        api_key: SecretString,
        base_url: String,
        quota_store: Arc<dyn EphemeralStore>,
        rate_per_min: u64,
        rate_per_day: u64,
    ) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(3))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("reqwest client");
        Self {
            client,
            api_key,
            base_url: base_url.trim_end_matches('/').to_string(),
            quota_store,
            rate_per_min: rate_per_min.max(1),
            rate_per_day: rate_per_day.max(1),
        }
    }

    async fn reserve_quota(&self) -> Result<(), ReputationError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let min_bucket = now / 60;
        let day_bucket = now / 86_400;

        let min_key = format!("rep:quota:vt:min:{min_bucket}");
        let min_count = self
            .quota_store
            .incr_with_ttl(&min_key, 90)
            .await
            .map_err(|_| {
                ReputationError::ProviderUnavailable("VT quota store unavailable".into())
            })?;
        if min_count > self.rate_per_min {
            return Err(ReputationError::RateLimited(
                "VirusTotal per-minute quota reached".into(),
            ));
        }

        let day_key = format!("rep:quota:vt:day:{day_bucket}");
        let day_count = self
            .quota_store
            .incr_with_ttl(&day_key, 90_000)
            .await
            .map_err(|_| {
                ReputationError::ProviderUnavailable("VT quota store unavailable".into())
            })?;
        if day_count > self.rate_per_day {
            return Err(ReputationError::RateLimited(
                "VirusTotal daily quota reached".into(),
            ));
        }

        Ok(())
    }

    /// Perform a domain-only VirusTotal v3 lookup returning stats and `creation_date`.
    pub async fn check_domain_detailed(
        &self,
        host: &str,
    ) -> Result<VtDomainReport, ReputationError> {
        let domain = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if domain.is_empty() || has_sensitive_subdomain(&domain) {
            return Ok(VtDomainReport {
                verdict: ReputationVerdict::Safe,
                reason: None,
                malicious: None,
                suspicious: None,
                creation_date: None,
            });
        }

        self.reserve_quota().await?;

        let endpoint = format!("{}/api/v3/domains/{domain}", self.base_url);
        let resp = self
            .client
            .get(&endpoint)
            .header("x-apikey", self.api_key.expose())
            .header("accept", "application/json")
            .send()
            .await
            .map_err(|e| sanitize_http_error("VirusTotal", &e))?;

        let status = resp.status().as_u16();
        if status == 404 {
            return Ok(VtDomainReport {
                verdict: ReputationVerdict::Safe,
                reason: None,
                malicious: None,
                suspicious: None,
                creation_date: None,
            });
        }
        if status == 429 {
            return Err(ReputationError::RateLimited(
                "VirusTotal returned HTTP 429".into(),
            ));
        }
        if status == 401 || status == 403 {
            return Err(ReputationError::ProviderUnavailable(format!(
                "VirusTotal authentication error HTTP {status}"
            )));
        }
        if !(200..300).contains(&status) {
            return Err(ReputationError::ProviderUnavailable(format!(
                "VirusTotal HTTP {status}"
            )));
        }

        let body: VtEnvelope = resp
            .json()
            .await
            .map_err(|_| ReputationError::ProviderUnavailable("VirusTotal invalid JSON".into()))?;

        let attrs = body.data.and_then(|d| d.attributes);
        let creation_date = attrs
            .as_ref()
            .and_then(|a| a.creation_date)
            .filter(|&ts| ts > 0)
            .and_then(|ts| DateTime::from_timestamp(ts, 0));

        let Some(stats) = attrs.and_then(|a| a.last_analysis_stats) else {
            return Ok(VtDomainReport {
                verdict: ReputationVerdict::Safe,
                reason: None,
                malicious: None,
                suspicious: None,
                creation_date,
            });
        };

        let (verdict, reason) = if stats.malicious >= 3 {
            (
                ReputationVerdict::Malicious,
                Some(format!(
                    "Domain flagged malicious by VirusTotal ({} engines)",
                    stats.malicious
                )),
            )
        } else if stats.malicious >= 1 || stats.suspicious >= 2 {
            (
                ReputationVerdict::Suspicious,
                Some(format!(
                    "Domain flagged suspicious by VirusTotal ({} malicious, {} suspicious)",
                    stats.malicious, stats.suspicious
                )),
            )
        } else {
            (ReputationVerdict::Safe, None)
        };

        let _ = (stats.harmless, stats.undetected);
        Ok(VtDomainReport {
            verdict,
            reason,
            malicious: Some(stats.malicious as i32),
            suspicious: Some(stats.suspicious as i32),
            creation_date,
        })
    }
}

#[async_trait]
impl ReputationProvider for VirusTotalProvider {
    fn name(&self) -> &'static str {
        "virustotal_domain"
    }

    fn safe_for_sensitive_urls(&self) -> bool {
        // Always domain-only; never sends path or query parameters.
        true
    }

    async fn check(
        &self,
        target: &UrlCheckTarget,
    ) -> Result<(ReputationVerdict, Option<String>), ReputationError> {
        let rep = self.check_domain_detailed(&target.host).await?;
        Ok((rep.verdict, rep.reason))
    }
}

/// Google Safe Browsing API v4 **domain-only** provider (`POST /v4/threatMatches:find`).
/// Checks ONLY `https://{host}/` and `http://{host}/` — never sends full URL paths or query secrets.
pub struct GoogleSafeBrowsingProvider {
    client: reqwest::Client,
    api_key: SecretString,
    base_url: String,
}

#[derive(Deserialize)]
struct GsbResponse {
    #[serde(default)]
    matches: Vec<GsbMatch>,
}

#[derive(Deserialize)]
struct GsbMatch {
    #[serde(rename = "threatType", default)]
    threat_type: String,
}

impl GoogleSafeBrowsingProvider {
    pub fn new(api_key: SecretString) -> Self {
        Self::with_base_url(api_key, "https://safebrowsing.googleapis.com".to_string())
    }

    pub fn with_base_url(api_key: SecretString, base_url: String) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(3))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("reqwest client");
        Self {
            client,
            api_key,
            base_url: base_url.trim_end_matches('/').to_string(),
        }
    }

    pub async fn check_domain(
        &self,
        host: &str,
    ) -> Result<(ReputationVerdict, Option<String>), ReputationError> {
        let domain = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if domain.is_empty() || has_sensitive_subdomain(&domain) {
            return Ok((ReputationVerdict::Safe, None));
        }

        let payload = serde_json::json!({
            "client": {
                "clientId": "iced-cloud",
                "clientVersion": "1.0.0"
            },
            "threatInfo": {
                "threatTypes": [
                    "MALWARE",
                    "SOCIAL_ENGINEERING",
                    "UNWANTED_SOFTWARE",
                    "POTENTIALLY_HARMFUL_APPLICATION"
                ],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [
                    { "url": format!("https://{domain}/") },
                    { "url": format!("http://{domain}/") }
                ]
            }
        });

        let resp = self
            .client
            .post(format!("{}/v4/threatMatches:find", self.base_url))
            .query(&[("key", self.api_key.expose())])
            .json(&payload)
            .send()
            .await
            .map_err(|e| sanitize_http_error("Google Safe Browsing", &e))?;

        let status = resp.status().as_u16();
        if status == 429 {
            return Err(ReputationError::RateLimited(
                "Google Safe Browsing rate limit exceeded".into(),
            ));
        }
        if !(200..300).contains(&status) {
            return Err(ReputationError::ProviderUnavailable(format!(
                "Google Safe Browsing HTTP {status}"
            )));
        }

        let body: GsbResponse = resp.json().await.map_err(|_| {
            ReputationError::ProviderUnavailable("Google Safe Browsing invalid JSON".into())
        })?;

        if !body.matches.is_empty() {
            let mut types: Vec<String> = body
                .matches
                .into_iter()
                .map(|m| m.threat_type)
                .filter(|t| !t.is_empty())
                .collect();
            types.sort();
            types.dedup();
            return Ok((
                ReputationVerdict::Malicious,
                Some(format!(
                    "Domain flagged by Google Safe Browsing ({})",
                    types.join(", ")
                )),
            ));
        }

        Ok((ReputationVerdict::Safe, None))
    }
}

#[async_trait]
impl ReputationProvider for GoogleSafeBrowsingProvider {
    fn name(&self) -> &'static str {
        "google_safe_browsing"
    }

    fn safe_for_sensitive_urls(&self) -> bool {
        // Always domain-only (`https://{host}/` and `http://{host}/`).
        true
    }

    async fn check(
        &self,
        target: &UrlCheckTarget,
    ) -> Result<(ReputationVerdict, Option<String>), ReputationError> {
        self.check_domain(&target.host).await
    }
}

/// URLhaus API provider (domain-only via `POST /v1/host/` when checking domains, or full URL).
pub struct UrlHausProvider {
    client: reqwest::Client,
    auth_key: SecretString,
    base_url: String,
}

#[derive(Deserialize)]
struct UrlHausHostResponse {
    query_status: String,
    #[serde(default)]
    url_count: Option<String>,
}

impl UrlHausProvider {
    pub fn new(auth_key: SecretString) -> Self {
        Self::with_base_url(auth_key, "https://urlhaus-api.abuse.ch".to_string())
    }

    pub fn with_base_url(auth_key: SecretString, base_url: String) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(3))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("reqwest client");
        Self {
            client,
            auth_key,
            base_url: base_url.trim_end_matches('/').to_string(),
        }
    }
}

#[async_trait]
impl ReputationProvider for UrlHausProvider {
    fn name(&self) -> &'static str {
        "urlhaus_host"
    }

    fn safe_for_sensitive_urls(&self) -> bool {
        true
    }

    async fn check(
        &self,
        target: &UrlCheckTarget,
    ) -> Result<(ReputationVerdict, Option<String>), ReputationError> {
        if has_sensitive_subdomain(&target.host) {
            return Ok((ReputationVerdict::Safe, None));
        }

        let resp = self
            .client
            .post(format!("{}/v1/host/", self.base_url))
            .header("Auth-Key", self.auth_key.expose())
            .form(&[("host", target.host.as_str())])
            .send()
            .await
            .map_err(|e| sanitize_http_error("URLhaus", &e))?;

        if !resp.status().is_success() {
            return Err(ReputationError::ProviderUnavailable(format!(
                "URLhaus HTTP {}",
                resp.status().as_u16()
            )));
        }

        let body: UrlHausHostResponse = resp
            .json()
            .await
            .map_err(|_| ReputationError::ProviderUnavailable("URLhaus invalid JSON".into()))?;

        match body.query_status.as_str() {
            "ok" => {
                let count = body
                    .url_count
                    .as_deref()
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(1);
                if count >= 1 && !crate::canonical::is_shared_hosting_domain(&target.host) {
                    Ok((
                        ReputationVerdict::Malicious,
                        Some("Domain flagged in URLhaus malware database".into()),
                    ))
                } else {
                    Ok((ReputationVerdict::Safe, None))
                }
            }
            "no_results" => Ok((ReputationVerdict::Safe, None)),
            other => Err(ReputationError::ProviderUnavailable(format!(
                "URLhaus unexpected status: {other}"
            ))),
        }
    }
}

/// Google Web Risk API provider (domain-only root check).
pub struct GoogleWebRiskProvider {
    client: reqwest::Client,
    api_key: SecretString,
    base_url: String,
}

#[derive(Deserialize)]
struct WebRiskResponse {
    threat: Option<WebRiskThreat>,
}

#[derive(Deserialize)]
struct WebRiskThreat {
    #[serde(rename = "threatTypes", default)]
    threat_types: Vec<String>,
}

impl GoogleWebRiskProvider {
    pub fn new(api_key: SecretString) -> Self {
        Self::with_base_url(api_key, "https://webrisk.googleapis.com".to_string())
    }

    pub fn with_base_url(api_key: SecretString, base_url: String) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(3))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("reqwest client");
        Self {
            client,
            api_key,
            base_url: base_url.trim_end_matches('/').to_string(),
        }
    }
}

#[async_trait]
impl ReputationProvider for GoogleWebRiskProvider {
    fn name(&self) -> &'static str {
        "google_webrisk"
    }

    fn safe_for_sensitive_urls(&self) -> bool {
        true
    }

    async fn check(
        &self,
        target: &UrlCheckTarget,
    ) -> Result<(ReputationVerdict, Option<String>), ReputationError> {
        if has_sensitive_subdomain(&target.host) {
            return Ok((ReputationVerdict::Safe, None));
        }
        let domain_uri = format!("https://{}/", target.host);
        let resp = self
            .client
            .get(format!("{}/v1/uris:search", self.base_url))
            .query(&[
                ("key", self.api_key.expose()),
                ("uri", domain_uri.as_str()),
                ("threatTypes", "MALWARE"),
                ("threatTypes", "SOCIAL_ENGINEERING"),
                ("threatTypes", "UNWANTED_SOFTWARE"),
            ])
            .send()
            .await
            .map_err(|e| sanitize_http_error("Google Web Risk", &e))?;

        if !resp.status().is_success() {
            return Err(ReputationError::ProviderUnavailable(format!(
                "Google Web Risk HTTP {}",
                resp.status().as_u16()
            )));
        }

        let body: WebRiskResponse = resp.json().await.map_err(|_| {
            ReputationError::ProviderUnavailable("Google Web Risk invalid JSON".into())
        })?;

        if let Some(threat) = body.threat {
            if !threat.threat_types.is_empty() {
                return Ok((
                    ReputationVerdict::Malicious,
                    Some(format!(
                        "Domain flagged by Google Web Risk ({})",
                        threat.threat_types.join(", ")
                    )),
                ));
            }
        }

        Ok((ReputationVerdict::Safe, None))
    }
}

/// PhishTank API lookup provider (domain-only root check).
pub struct PhishTankProvider {
    client: reqwest::Client,
    api_key: SecretString,
    base_url: String,
}

#[derive(Deserialize)]
struct PhishTankResponse {
    results: Option<PhishTankResults>,
}

#[derive(Deserialize)]
struct PhishTankResults {
    #[serde(default)]
    in_database: bool,
    #[serde(default)]
    verified: bool,
    #[serde(default)]
    valid: bool,
}

impl PhishTankProvider {
    pub fn new(api_key: SecretString) -> Self {
        Self::with_base_url(api_key, "https://checkurl.phishtank.com".to_string())
    }

    pub fn with_base_url(api_key: SecretString, base_url: String) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(3))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("phishtank/iced-cloud")
            .build()
            .expect("reqwest client");
        Self {
            client,
            api_key,
            base_url: base_url.trim_end_matches('/').to_string(),
        }
    }
}

#[async_trait]
impl ReputationProvider for PhishTankProvider {
    fn name(&self) -> &'static str {
        "phishtank"
    }

    fn safe_for_sensitive_urls(&self) -> bool {
        true
    }

    async fn check(
        &self,
        target: &UrlCheckTarget,
    ) -> Result<(ReputationVerdict, Option<String>), ReputationError> {
        if has_sensitive_subdomain(&target.host) {
            return Ok((ReputationVerdict::Safe, None));
        }
        let domain_uri = format!("https://{}/", target.host);
        let resp = self
            .client
            .post(format!("{}/checkurl/", self.base_url))
            .form(&[
                ("url", domain_uri.as_str()),
                ("format", "json"),
                ("app_key", self.api_key.expose()),
            ])
            .send()
            .await
            .map_err(|e| sanitize_http_error("PhishTank", &e))?;

        let status = resp.status().as_u16();
        if status == 509 || status == 429 {
            return Err(ReputationError::RateLimited(
                "PhishTank rate limit exceeded".into(),
            ));
        }
        if !(200..300).contains(&status) {
            return Err(ReputationError::ProviderUnavailable(format!(
                "PhishTank HTTP {status}"
            )));
        }

        let body: PhishTankResponse = resp
            .json()
            .await
            .map_err(|_| ReputationError::ProviderUnavailable("PhishTank invalid JSON".into()))?;

        if let Some(res) = body.results {
            if res.in_database && res.verified && res.valid {
                return Ok((
                    ReputationVerdict::Malicious,
                    Some("Domain flagged as verified phishing by PhishTank".into()),
                ));
            }
        }

        Ok((ReputationVerdict::Safe, None))
    }
}
