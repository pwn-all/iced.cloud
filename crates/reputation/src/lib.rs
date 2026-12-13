pub mod canonical;
pub mod dns;
pub mod feeds;
pub mod heuristics;
pub mod providers;
pub mod rdap;

pub use canonical::{
    canonical_origin, canonicalize_url, canonicalize_url_without_query, extract_registrable_domain,
    has_sensitive_query_or_path, has_sensitive_subdomain, is_shared_hosting_domain,
    shannon_entropy,
};
pub use dns::{check_domain_dns_dual, DnsLivenessOutcome};
pub use feeds::{FeedSnapshot, FeedStats, LocalDenylistProvider, ThreatFeedStore};
pub use heuristics::{
    evaluate_url_heuristics, HeuristicProvider, HeuristicReport, HEURISTIC_MALICIOUS_THRESHOLD,
    HEURISTIC_SUSPICIOUS_THRESHOLD,
};
pub use providers::{
    GoogleSafeBrowsingProvider, GoogleWebRiskProvider, PhishTankProvider, UrlHausProvider,
    VirusTotalProvider, VtDomainReport,
};
pub use rdap::RdapClient;

use async_trait::async_trait;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use futures_util::future::join_all;
use hmac::{Hmac, KeyInit, Mac};
use iced_common::ReputationVerdict;
use iced_storage::{
    is_record_fresh, DomainReputationRecord, DomainReputationStore, EphemeralStore,
};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use url::Url;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error)]
pub enum ReputationError {
    #[error("reputation provider timeout or network failure: {0}")]
    ProviderUnavailable(String),
    #[error("reputation provider rate limit exceeded: {0}")]
    RateLimited(String),
    #[error("sensitive URL cannot be sent to external scanner without explicit user consent")]
    SensitiveUrlRequiresConsent,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct DnsThreatSignals {
    pub cf_malware_blocked: bool,
    pub adguard_blocked: bool,
}

#[derive(Debug, Clone)]
pub struct ReputationAssessment {
    pub verdict: ReputationVerdict,
    pub reasons: Vec<String>,
    pub checked_providers: Vec<String>,
    pub had_provider_error: bool,
    pub heuristic_score: u8,
    pub domain_age_days: Option<i32>,
    pub is_young_domain: bool,
}

#[derive(Debug, Clone)]
pub struct UrlCheckTarget {
    pub full_url: String,
    pub full_url_without_fragment: String,
    pub host: String,
    pub registrable_domain: String,
    pub canonical_url: String,
    pub canonical_url_sha256: [u8; 32],
    pub canonical_url_no_query_sha256: [u8; 32],
    pub url_sha256_hex: String,
    pub origin_sha256_hex: String,
    pub contains_sensitive_params: bool,
    pub allow_external_scan_of_sensitive_url: bool,
}

impl UrlCheckTarget {
    pub fn from_url(url: &Url, allow_external_scan_of_sensitive_url: bool) -> Self {
        let full_url = url.as_str().to_string();
        let mut no_frag = url.clone();
        no_frag.set_fragment(None);
        let full_url_without_fragment = no_frag.to_string();

        let host = url
            .host_str()
            .unwrap_or("")
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let registrable_domain = extract_registrable_domain(&host).to_string();
        let canonical_url = canonicalize_url(url);
        let canonical_url_sha256 = canonical::sha256_bytes(&canonical_url);
        let canonical_url_no_query = canonicalize_url_without_query(url);
        let canonical_url_no_query_sha256 = canonical::sha256_bytes(&canonical_url_no_query);
        let url_sha256_hex = hex::encode(canonical_url_sha256);
        let origin_sha256_hex = hex::encode(canonical::sha256_bytes(&canonical_origin(url)));
        let contains_sensitive_params = has_sensitive_query_or_path(url);

        Self {
            full_url,
            full_url_without_fragment,
            host,
            registrable_domain,
            canonical_url,
            canonical_url_sha256,
            canonical_url_no_query_sha256,
            url_sha256_hex,
            origin_sha256_hex,
            contains_sensitive_params,
            allow_external_scan_of_sensitive_url,
        }
    }
}

#[async_trait]
pub trait ReputationProvider: Send + Sync {
    fn name(&self) -> &'static str;
    /// True if provider operates locally or strictly domain-only (safe for sensitive URLs).
    fn safe_for_sensitive_urls(&self) -> bool;
    /// True if provider does zero network I/O (local feeds / local heuristics).
    fn is_local(&self) -> bool {
        self.name() == "local_threat_feeds"
            || self.name() == "local_denylist"
            || self.name() == "local_heuristics"
    }
    async fn check(
        &self,
        target: &UrlCheckTarget,
    ) -> Result<(ReputationVerdict, Option<String>), ReputationError>;
}

/// Per-provider circuit breaker preventing cascading stalls if an external API degrades.
pub struct CircuitBreaker {
    failure_threshold: u32,
    cooldown_secs: u64,
    consecutive_failures: AtomicU32,
    opened_until_unix: AtomicU64,
}

impl CircuitBreaker {
    pub fn new(failure_threshold: u32, cooldown_secs: u64) -> Self {
        Self {
            failure_threshold,
            cooldown_secs,
            consecutive_failures: AtomicU32::new(0),
            opened_until_unix: AtomicU64::new(0),
        }
    }

    fn now_unix() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    pub fn allow_request(&self) -> bool {
        let until = self.opened_until_unix.load(Ordering::Relaxed);
        until == 0 || Self::now_unix() >= until
    }

    pub fn record_success(&self) {
        self.consecutive_failures.store(0, Ordering::Relaxed);
        self.opened_until_unix.store(0, Ordering::Relaxed);
    }

    pub fn record_failure(&self) {
        let count = self.consecutive_failures.fetch_add(1, Ordering::Relaxed) + 1;
        if count >= self.failure_threshold {
            self.opened_until_unix
                .store(Self::now_unix() + self.cooldown_secs, Ordering::Relaxed);
        }
    }

    pub fn trip_cooldown(&self, secs: u64) {
        self.opened_until_unix
            .store(Self::now_unix() + secs, Ordering::Relaxed);
    }
}

struct ManagedProvider {
    provider: Arc<dyn ReputationProvider>,
    breaker: CircuitBreaker,
    required: bool,
}

#[derive(Serialize, Deserialize)]
struct CachedRemoteVerdict {
    verdict: ReputationVerdict,
    #[serde(default)]
    reasons: Vec<String>,
}

/// Builder for configuring `ReputationEngine` with local feeds, heuristics, domain-only VirusTotal v3,
/// Google Safe Browsing v4, RDAP age checks, persistent PostgreSQL 24h domain cache, and optional providers.
pub struct ReputationEngineBuilder {
    local_providers: Vec<ManagedProvider>,
    remote_providers: Vec<ManagedProvider>,
    feed_store: Option<Arc<ThreatFeedStore>>,
    virustotal: Option<(Arc<VirusTotalProvider>, CircuitBreaker)>,
    google_safe_browsing: Option<(Arc<GoogleSafeBrowsingProvider>, CircuitBreaker)>,
    rdap: Option<Arc<RdapClient>>,
    domain_store: Option<Arc<dyn DomainReputationStore>>,
    cache: Arc<dyn EphemeralStore>,
    cache_hmac_key: [u8; 32],
    fail_closed_on_required_error: bool,
    external_timeout: Duration,
    domain_min_age_days: i64,
    domain_cache_ttl_hours: i64,
}

impl ReputationEngineBuilder {
    pub fn new(cache: Arc<dyn EphemeralStore>) -> Self {
        Self {
            local_providers: Vec::new(),
            remote_providers: Vec::new(),
            feed_store: None,
            virustotal: None,
            google_safe_browsing: None,
            rdap: None,
            domain_store: None,
            cache,
            cache_hmac_key: [0x5A; 32],
            fail_closed_on_required_error: true,
            external_timeout: Duration::from_millis(2500),
            domain_min_age_days: 30,
            domain_cache_ttl_hours: 24,
        }
    }

    pub fn with_feed_store(mut self, store: Arc<ThreatFeedStore>) -> Self {
        self.feed_store = Some(store.clone());
        self.local_providers.push(ManagedProvider {
            provider: Arc::new(LocalDenylistProvider::with_store(store)),
            breaker: CircuitBreaker::new(3, 60),
            required: true,
        });
        self
    }

    pub fn with_local_provider(mut self, provider: Arc<dyn ReputationProvider>) -> Self {
        self.local_providers.push(ManagedProvider {
            provider,
            breaker: CircuitBreaker::new(3, 60),
            required: true,
        });
        self
    }

    pub fn with_virustotal(mut self, vt: Arc<VirusTotalProvider>) -> Self {
        self.virustotal = Some((vt, CircuitBreaker::new(3, 60)));
        self
    }

    pub fn with_google_safe_browsing(mut self, gsb: Arc<GoogleSafeBrowsingProvider>) -> Self {
        self.google_safe_browsing = Some((gsb, CircuitBreaker::new(3, 60)));
        self
    }

    pub fn with_rdap(mut self, rdap: Arc<RdapClient>) -> Self {
        self.rdap = Some(rdap);
        self
    }

    pub fn with_domain_store(mut self, store: Arc<dyn DomainReputationStore>) -> Self {
        self.domain_store = Some(store);
        self
    }

    pub fn with_domain_age_policy(mut self, min_age_days: i64, cache_ttl_hours: i64) -> Self {
        self.domain_min_age_days = min_age_days.max(1);
        self.domain_cache_ttl_hours = cache_ttl_hours.max(1);
        self
    }

    pub fn with_remote_provider(
        mut self,
        provider: Arc<dyn ReputationProvider>,
        required: bool,
    ) -> Self {
        self.remote_providers.push(ManagedProvider {
            provider,
            breaker: CircuitBreaker::new(3, 60),
            required,
        });
        self
    }

    pub fn with_cache_hmac_key(mut self, key: [u8; 32]) -> Self {
        self.cache_hmac_key = key;
        self
    }

    pub fn with_fail_closed_on_required_error(mut self, fail_closed: bool) -> Self {
        self.fail_closed_on_required_error = fail_closed;
        self
    }

    pub fn with_external_timeout(mut self, timeout: Duration) -> Self {
        self.external_timeout = timeout;
        self
    }

    pub fn build(self) -> ReputationEngine {
        ReputationEngine {
            local_providers: self.local_providers,
            remote_providers: self.remote_providers,
            feed_store: self.feed_store,
            virustotal: self.virustotal,
            google_safe_browsing: self.google_safe_browsing,
            rdap: self.rdap,
            domain_store: self.domain_store,
            cache: self.cache,
            cache_hmac_key: self.cache_hmac_key,
            fail_closed_on_required_error: self.fail_closed_on_required_error,
            external_timeout: self.external_timeout,
            domain_min_age_days: self.domain_min_age_days,
            domain_cache_ttl_hours: self.domain_cache_ttl_hours,
        }
    }
}

/// Orchestrating Multi-Layer URL & Domain Reputation Engine:
/// 1. Local threat feeds (460k+ domains + exact URLs) + local heuristics ALWAYS run first.
/// 2. Persistent PostgreSQL 24h per-domain cache (`domain_reputation_cache`) deduplicates external scans.
/// 3. Domain-only external checks (VirusTotal `/domains/{host}` + `creation_date`, Google Safe Browsing v4
///    root domain, RDAP age fallback).
/// 4. Newly registered domain (< 30 days) + protective DNS (`1.1.1.3` / `94.140.14.15`) integration.
/// 5. Automatic 30-day DB cleanup via `purge_stale_domain_cache`.
pub struct ReputationEngine {
    local_providers: Vec<ManagedProvider>,
    remote_providers: Vec<ManagedProvider>,
    feed_store: Option<Arc<ThreatFeedStore>>,
    virustotal: Option<(Arc<VirusTotalProvider>, CircuitBreaker)>,
    google_safe_browsing: Option<(Arc<GoogleSafeBrowsingProvider>, CircuitBreaker)>,
    rdap: Option<Arc<RdapClient>>,
    domain_store: Option<Arc<dyn DomainReputationStore>>,
    cache: Arc<dyn EphemeralStore>,
    cache_hmac_key: [u8; 32],
    fail_closed_on_required_error: bool,
    external_timeout: Duration,
    domain_min_age_days: i64,
    domain_cache_ttl_hours: i64,
}

impl ReputationEngine {
    pub fn builder(cache: Arc<dyn EphemeralStore>) -> ReputationEngineBuilder {
        ReputationEngineBuilder::new(cache)
    }

    /// Backwards-compatible constructor used by existing unit/integration tests.
    pub fn new(
        providers: Vec<Arc<dyn ReputationProvider>>,
        cache: Arc<dyn EphemeralStore>,
        fail_closed_on_provider_error: bool,
    ) -> Self {
        let mut local_providers = Vec::new();
        let mut remote_providers = Vec::new();
        for p in providers {
            let is_local = p.is_local();
            let mp = ManagedProvider {
                provider: p,
                breaker: CircuitBreaker::new(3, 60),
                required: true,
            };
            if is_local {
                local_providers.push(mp);
            } else {
                remote_providers.push(mp);
            }
        }
        Self {
            local_providers,
            remote_providers,
            feed_store: None,
            virustotal: None,
            google_safe_browsing: None,
            rdap: None,
            domain_store: None,
            cache,
            cache_hmac_key: [0x5A; 32],
            fail_closed_on_required_error: fail_closed_on_provider_error,
            external_timeout: Duration::from_millis(2500),
            domain_min_age_days: 30,
            domain_cache_ttl_hours: 24,
        }
    }

    pub fn feed_stats(&self) -> Option<FeedStats> {
        self.feed_store.as_ref().map(|s| s.stats())
    }

    pub fn feed_store(&self) -> Option<Arc<ThreatFeedStore>> {
        self.feed_store.clone()
    }

    /// Purge domain reputation cache records not scanned within `retention_days` (default 30 days).
    pub async fn purge_stale_domain_cache(&self, retention_days: i64) -> Result<u64, String> {
        let Some(ref store) = self.domain_store else {
            return Ok(0);
        };
        let cutoff = Utc::now() - ChronoDuration::days(retention_days.max(1));
        store
            .purge_older_than(cutoff)
            .await
            .map_err(|e| e.to_string())
    }

    fn remote_cache_key(&self, target: &UrlCheckTarget) -> String {
        let mut mac =
            HmacSha256::new_from_slice(&self.cache_hmac_key).expect("HMAC key length valid");
        mac.update(b"domain:");
        mac.update(target.host.as_bytes());
        let tag = hex::encode(mac.finalize().into_bytes());
        format!("rep:v3:domain:{tag}")
    }

    /// Ultra-fast zero-network local assessment (local threat feeds + heuristics).
    pub async fn assess_local(&self, url: &Url) -> ReputationAssessment {
        let target = UrlCheckTarget::from_url(url, false);
        let heuristic = evaluate_url_heuristics(url);

        let mut worst_verdict = ReputationVerdict::Safe;
        let mut reasons = Vec::new();
        let mut checked_providers = Vec::new();

        for mp in &self.local_providers {
            if let Ok((verdict, reason)) = mp.provider.check(&target).await {
                checked_providers.push(mp.provider.name().to_string());
                if let Some(r) = reason {
                    reasons.push(r);
                }
                worst_verdict = combine_verdicts(worst_verdict, verdict);
                if worst_verdict == ReputationVerdict::Malicious {
                    break;
                }
            }
        }

        ReputationAssessment {
            verdict: worst_verdict,
            reasons,
            checked_providers,
            had_provider_error: false,
            heuristic_score: heuristic.score,
            domain_age_days: None,
            is_young_domain: false,
        }
    }

    pub async fn assess(
        &self,
        url: &Url,
        allow_external_scan_of_sensitive_url: bool,
    ) -> Result<ReputationAssessment, ReputationError> {
        self.assess_with_dns(
            url,
            allow_external_scan_of_sensitive_url,
            DnsThreatSignals::default(),
        )
        .await
    }

    /// Full multi-layer assessment combining:
    /// 1. Local feeds + heuristics (always fresh, overrides any cached Safe!)
    /// 2. Protective DNS signals (Cloudflare Family `1.1.1.3` / AdGuard Family `94.140.14.15`)
    /// 3. Persistent 24h per-domain PostgreSQL cache (skip re-scanning same domain within 24h)
    /// 4. Domain-only external APIs (VirusTotal `/domains/{host}` + `creation_date`, GSB v4 domain,
    ///    RDAP age `< 30 days`, optional providers)
    pub async fn assess_with_dns(
        &self,
        url: &Url,
        allow_external_scan_of_sensitive_url: bool,
        dns_signals: DnsThreatSignals,
    ) -> Result<ReputationAssessment, ReputationError> {
        let target = UrlCheckTarget::from_url(url, allow_external_scan_of_sensitive_url);
        let heuristic = evaluate_url_heuristics(url);
        let now = Utc::now();

        let mut worst_verdict = ReputationVerdict::Safe;
        let mut reasons = Vec::new();
        let mut checked_providers = Vec::new();
        let mut had_required_error = false;
        let mut had_any_error = false;

        // Stage 1: Local providers (feeds + heuristics) — always fresh, zero network
        for mp in &self.local_providers {
            match mp.provider.check(&target).await {
                Ok((verdict, reason)) => {
                    checked_providers.push(mp.provider.name().to_string());
                    if let Some(r) = reason {
                        reasons.push(r);
                    }
                    worst_verdict = combine_verdicts(worst_verdict, verdict);
                    if worst_verdict == ReputationVerdict::Malicious {
                        return Ok(ReputationAssessment {
                            verdict: ReputationVerdict::Malicious,
                            reasons,
                            checked_providers,
                            had_provider_error: false,
                            heuristic_score: heuristic.score,
                            domain_age_days: None,
                            is_young_domain: false,
                        });
                    }
                }
                Err(e) => {
                    tracing::warn!(provider = mp.provider.name(), error = %e, "Local reputation provider error");
                    had_any_error = true;
                    if mp.required {
                        had_required_error = true;
                    }
                }
            }
        }

        // Stage 1b: Apply protective DNS signals (Cloudflare 1.1.1.3 / AdGuard 94.140.14.15) for non-shared hosts
        let is_shared = is_shared_hosting_domain(&target.host);
        if !is_shared && (dns_signals.cf_malware_blocked || dns_signals.adguard_blocked) {
            reasons.push("Domain blocked by protective DNS (1.1.1.3 / 94.140.14.15)".into());
            checked_providers.push("protective_dns".into());
            return Ok(ReputationAssessment {
                verdict: ReputationVerdict::Malicious,
                reasons,
                checked_providers,
                had_provider_error: false,
                heuristic_score: heuristic.score,
                domain_age_days: None,
                is_young_domain: false,
            });
        }

        let has_domain_scanners =
            self.virustotal.is_some() || self.google_safe_browsing.is_some() || self.rdap.is_some();

        // Determine eligible additional remote providers
        let eligible_indices: Vec<usize> = self
            .remote_providers
            .iter()
            .enumerate()
            .filter_map(|(i, mp)| {
                if target.contains_sensitive_params
                    && !mp.provider.safe_for_sensitive_urls()
                    && !target.allow_external_scan_of_sensitive_url
                {
                    None
                } else {
                    Some(i)
                }
            })
            .collect();

        if !has_domain_scanners && eligible_indices.is_empty() {
            return Ok(ReputationAssessment {
                verdict: worst_verdict,
                reasons,
                checked_providers,
                had_provider_error: had_any_error,
                heuristic_score: heuristic.score,
                domain_age_days: None,
                is_young_domain: false,
            });
        }

        // Stage 2: Persistent PostgreSQL 24h per-domain cache check (skip re-scanning same domain within 24h!)
        if let Some(ref store) = self.domain_store {
            if let Ok(Some(cached_dom)) = store.get_domain(&target.host).await {
                if is_record_fresh(&cached_dom, now, self.domain_cache_ttl_hours) {
                    checked_providers.push("domain_db_cache_24h".into());
                    let age_days = cached_dom
                        .registered_at
                        .map(|reg| (now - reg).num_days().max(0) as i32)
                        .or(cached_dom.domain_age_days);
                    let is_young = age_days
                        .map(|d| (d as i64) < self.domain_min_age_days)
                        .unwrap_or(false);

                    let mut combined = combine_verdicts(worst_verdict, cached_dom.verdict);
                    reasons.extend(cached_dom.reasons);
                    if is_young
                        && (heuristic.score >= 20
                            || dns_signals.adguard_blocked
                            || dns_signals.cf_malware_blocked
                            || cached_dom.vt_malicious.unwrap_or(0) >= 1)
                    {
                        combined = ReputationVerdict::Malicious;
                    }
                    return Ok(ReputationAssessment {
                        verdict: combined,
                        reasons,
                        checked_providers,
                        had_provider_error: false,
                        heuristic_score: heuristic.score,
                        domain_age_days: age_days,
                        is_young_domain: is_young,
                    });
                }
            }
        } else {
            // Fallback to Valkey ephemeral cache when no PostgreSQL domain_store is configured (e.g. unit tests)
            let cache_key = self.remote_cache_key(&target);
            if let Ok(Some(cached)) = self.cache.get(&cache_key).await {
                if let Ok(entry) = serde_json::from_str::<CachedRemoteVerdict>(&cached) {
                    worst_verdict = combine_verdicts(worst_verdict, entry.verdict);
                    reasons.extend(entry.reasons);
                    checked_providers.push("remote_cache".into());
                    return Ok(ReputationAssessment {
                        verdict: worst_verdict,
                        reasons,
                        checked_providers,
                        had_provider_error: false,
                        heuristic_score: heuristic.score,
                        domain_age_days: None,
                        is_young_domain: false,
                    });
                }
            }
        }

        // Single-flight Valkey lease for domain scan (prevents concurrent bursts burning VT's 4 req/min quota)
        let lock_key = format!("rep:scanlock:{}", target.host);
        let acquired_scan_lease = self
            .cache
            .set_nx_ex(&lock_key, "1", 15)
            .await
            .unwrap_or(true);
        if !acquired_scan_lease && self.domain_store.is_some() {
            // Another worker is currently scanning this exact domain; wait briefly and re-read DB cache
            tokio::time::sleep(Duration::from_millis(350)).await;
            if let Some(ref store) = self.domain_store {
                if let Ok(Some(cached_dom)) = store.get_domain(&target.host).await {
                    if is_record_fresh(&cached_dom, Utc::now(), self.domain_cache_ttl_hours) {
                        let age_days = cached_dom
                            .registered_at
                            .map(|reg| (Utc::now() - reg).num_days().max(0) as i32)
                            .or(cached_dom.domain_age_days);
                        let is_young = age_days
                            .map(|d| (d as i64) < self.domain_min_age_days)
                            .unwrap_or(false);
                        checked_providers.push("domain_db_cache_24h".into());
                        reasons.extend(cached_dom.reasons);
                        return Ok(ReputationAssessment {
                            verdict: combine_verdicts(worst_verdict, cached_dom.verdict),
                            reasons,
                            checked_providers,
                            had_provider_error: false,
                            heuristic_score: heuristic.score,
                            domain_age_days: age_days,
                            is_young_domain: is_young,
                        });
                    }
                }
            }
        }

        // Stage 3: Execute domain-only external checks (VT domain, GSB v4 domain, extra providers) in parallel!
        let vt_fut = async {
            let (ref vt, ref breaker) = self.virustotal.as_ref()?;
            if is_shared || has_sensitive_subdomain(&target.host) {
                return None;
            }
            if !breaker.allow_request() {
                return Some(Err(ReputationError::ProviderUnavailable(
                    "VT circuit breaker open".into(),
                )));
            }
            match tokio::time::timeout(
                self.external_timeout,
                vt.check_domain_detailed(&target.host),
            )
            .await
            {
                Ok(res) => Some(res),
                Err(_) => Some(Err(ReputationError::ProviderUnavailable(
                    "VirusTotal domain lookup timed out".into(),
                ))),
            }
        };

        let gsb_fut = async {
            let (ref gsb, ref breaker) = self.google_safe_browsing.as_ref()?;
            if is_shared || has_sensitive_subdomain(&target.host) {
                return None;
            }
            if !breaker.allow_request() {
                return Some(Err(ReputationError::ProviderUnavailable(
                    "GSB circuit breaker open".into(),
                )));
            }
            match tokio::time::timeout(self.external_timeout, gsb.check_domain(&target.host)).await
            {
                Ok(res) => Some(res),
                Err(_) => Some(Err(ReputationError::ProviderUnavailable(
                    "Google Safe Browsing timed out".into(),
                ))),
            }
        };

        let extra_futs = join_all(eligible_indices.iter().map(|&idx| {
            let mp = &self.remote_providers[idx];
            let target_ref = &target;
            let budget = self.external_timeout;
            async move {
                if !mp.breaker.allow_request() {
                    return (
                        idx,
                        Err(ReputationError::ProviderUnavailable(
                            "circuit breaker open".into(),
                        )),
                    );
                }
                match tokio::time::timeout(budget, mp.provider.check(target_ref)).await {
                    Ok(res) => (idx, res),
                    Err(_) => (
                        idx,
                        Err(ReputationError::ProviderUnavailable(
                            "provider budget timed out".into(),
                        )),
                    ),
                }
            }
        }));

        let (vt_opt, gsb_opt, extra_results) = tokio::join!(vt_fut, gsb_fut, extra_futs);

        let mut domain_verdict = ReputationVerdict::Safe;
        let mut domain_reasons: Vec<String> = Vec::new();
        let mut vt_malicious: Option<i32> = None;
        let mut vt_suspicious: Option<i32> = None;
        let mut gsb_flagged = false;
        let mut registered_at: Option<DateTime<Utc>> = None;
        let mut remote_completed = 0usize;

        // Process VirusTotal domain result
        if let Some(vt_res) = vt_opt {
            let (_, ref breaker) = self.virustotal.as_ref().unwrap();
            match vt_res {
                Ok(rep) => {
                    breaker.record_success();
                    remote_completed += 1;
                    checked_providers.push("virustotal_domain".into());
                    vt_malicious = rep.malicious;
                    vt_suspicious = rep.suspicious;
                    registered_at = rep.creation_date;
                    if let Some(r) = rep.reason {
                        domain_reasons.push(r.clone());
                        reasons.push(r);
                    }
                    domain_verdict = combine_verdicts(domain_verdict, rep.verdict);
                    worst_verdict = combine_verdicts(worst_verdict, rep.verdict);
                }
                Err(ReputationError::RateLimited(msg)) => {
                    breaker.trip_cooldown(30);
                    tracing::warn!(provider = "virustotal_domain", error = %msg, "VirusTotal rate-limited");
                    had_any_error = true;
                }
                Err(e) => {
                    breaker.record_failure();
                    tracing::warn!(provider = "virustotal_domain", error = %e, "VirusTotal error");
                    had_any_error = true;
                }
            }
        }

        // Process Google Safe Browsing v4 domain result
        if let Some(gsb_res) = gsb_opt {
            let (_, ref breaker) = self.google_safe_browsing.as_ref().unwrap();
            match gsb_res {
                Ok((verdict, reason)) => {
                    breaker.record_success();
                    remote_completed += 1;
                    checked_providers.push("google_safe_browsing".into());
                    if verdict == ReputationVerdict::Malicious {
                        gsb_flagged = true;
                    }
                    if let Some(r) = reason {
                        domain_reasons.push(r.clone());
                        reasons.push(r);
                    }
                    domain_verdict = combine_verdicts(domain_verdict, verdict);
                    worst_verdict = combine_verdicts(worst_verdict, verdict);
                }
                Err(ReputationError::RateLimited(msg)) => {
                    breaker.trip_cooldown(30);
                    tracing::warn!(provider = "google_safe_browsing", error = %msg, "GSB rate-limited");
                    had_any_error = true;
                }
                Err(e) => {
                    breaker.record_failure();
                    tracing::warn!(provider = "google_safe_browsing", error = %e, "GSB error");
                    had_any_error = true;
                }
            }
        }

        // Process any additional remote providers
        for (idx, res) in extra_results {
            let mp = &self.remote_providers[idx];
            match res {
                Ok((verdict, reason)) => {
                    mp.breaker.record_success();
                    remote_completed += 1;
                    checked_providers.push(mp.provider.name().to_string());
                    if let Some(r) = reason {
                        domain_reasons.push(r.clone());
                        reasons.push(r);
                    }
                    domain_verdict = combine_verdicts(domain_verdict, verdict);
                    worst_verdict = combine_verdicts(worst_verdict, verdict);
                }
                Err(ReputationError::RateLimited(msg)) => {
                    mp.breaker.trip_cooldown(30);
                    tracing::warn!(provider = mp.provider.name(), error = %msg, "Provider rate-limited");
                    had_any_error = true;
                    if mp.required {
                        had_required_error = true;
                    }
                }
                Err(e) => {
                    mp.breaker.record_failure();
                    tracing::warn!(provider = mp.provider.name(), error = %e, "Provider error");
                    had_any_error = true;
                    if mp.required {
                        had_required_error = true;
                    }
                }
            }
        }

        // Stage 3b: RDAP fallback when VT didn't supply creation_date (skip on shared hosting)
        if registered_at.is_none() && !is_shared && !has_sensitive_subdomain(&target.host) {
            if let Some(ref rdap) = self.rdap {
                if let Some(dt) = rdap
                    .lookup_registration_date(&target.registrable_domain)
                    .await
                {
                    registered_at = Some(dt);
                    checked_providers.push("rdap".into());
                    remote_completed += 1;
                }
            }
        }

        // Stage 4: Evaluate newly registered domain (< 30 days) rule
        let domain_age_days = registered_at.map(|dt| (now - dt).num_days().max(0) as i32);
        let is_young_domain = domain_age_days
            .map(|days| (days as i64) < self.domain_min_age_days)
            .unwrap_or(false);

        if is_young_domain {
            let days = domain_age_days.unwrap_or(0);
            let msg = format!(
                "Domain was registered recently ({days} days ago, under {}-day threshold)",
                self.domain_min_age_days
            );
            domain_reasons.push(msg.clone());
            reasons.push(msg);

            // Escalate newly registered domain to Malicious if combined with ANY secondary risk signal,
            // otherwise flag as Suspicious!
            let has_secondary_risk = heuristic.score >= 20
                || dns_signals.adguard_blocked
                || dns_signals.cf_malware_blocked
                || vt_malicious.unwrap_or(0) >= 1
                || vt_suspicious.unwrap_or(0) >= 1
                || gsb_flagged;

            let age_verdict = if has_secondary_risk {
                ReputationVerdict::Malicious
            } else {
                ReputationVerdict::Suspicious
            };
            domain_verdict = combine_verdicts(domain_verdict, age_verdict);
            worst_verdict = combine_verdicts(worst_verdict, age_verdict);
        }

        // Include protective DNS blocks in stored domain verdict
        if !is_shared && (dns_signals.adguard_blocked || dns_signals.cf_malware_blocked) {
            domain_verdict = combine_verdicts(domain_verdict, ReputationVerdict::Malicious);
            if dns_signals.adguard_blocked {
                domain_reasons.push("Blocked by AdGuard Family (94.140.14.15) DNS".into());
            }
            if dns_signals.cf_malware_blocked {
                domain_reasons.push("Blocked by Cloudflare Family (1.1.1.3) DNS".into());
            }
        }

        // Fail closed ONLY if a required provider failed and we didn't already confirm Malicious
        if worst_verdict != ReputationVerdict::Malicious && had_required_error {
            if self.fail_closed_on_required_error {
                return Err(ReputationError::ProviderUnavailable(
                    "One or more required URL reputation providers are temporarily unavailable"
                        .into(),
                ));
            }
            if worst_verdict == ReputationVerdict::Safe {
                worst_verdict = ReputationVerdict::Unknown;
            }
        }

        // Stage 5: Persist per-domain scan result to PostgreSQL (24h dedup cache!) or Valkey fallback
        if remote_completed > 0 && !had_required_error {
            if let Some(ref store) = self.domain_store {
                let rec = DomainReputationRecord {
                    host: target.host.clone(),
                    registrable_domain: target.registrable_domain.clone(),
                    verdict: domain_verdict,
                    reasons: domain_reasons,
                    registered_at,
                    domain_age_days,
                    vt_malicious,
                    vt_suspicious,
                    gsb_flagged,
                    quad9_blocked: dns_signals.adguard_blocked,
                    cf_malware_blocked: dns_signals.cf_malware_blocked,
                    last_scanned_at: now,
                };
                if let Err(e) = store.upsert_domain(&rec).await {
                    tracing::warn!(error = %e, "Failed to persist domain reputation cache row");
                }
            } else if matches!(
                domain_verdict,
                ReputationVerdict::Safe
                    | ReputationVerdict::Suspicious
                    | ReputationVerdict::Malicious
            ) {
                let ttl = match domain_verdict {
                    ReputationVerdict::Malicious => 3600,
                    ReputationVerdict::Suspicious => 900,
                    _ => 600,
                };
                let entry = CachedRemoteVerdict {
                    verdict: domain_verdict,
                    reasons: domain_reasons,
                };
                if let Ok(serialized) = serde_json::to_string(&entry) {
                    let cache_key = self.remote_cache_key(&target);
                    let _ = self.cache.set_ex(&cache_key, &serialized, ttl).await;
                }
            }
        }

        if acquired_scan_lease {
            let _ = self.cache.del(&lock_key).await;
        }

        Ok(ReputationAssessment {
            verdict: worst_verdict,
            reasons,
            checked_providers,
            had_provider_error: had_any_error,
            heuristic_score: heuristic.score,
            domain_age_days,
            is_young_domain,
        })
    }
}

fn combine_verdicts(a: ReputationVerdict, b: ReputationVerdict) -> ReputationVerdict {
    use ReputationVerdict::*;
    match (a, b) {
        (Malicious, _) | (_, Malicious) => Malicious,
        (Suspicious, _) | (_, Suspicious) => Suspicious,
        (Unknown, _) | (_, Unknown) => Unknown,
        (Safe, Safe) => Safe,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iced_common::SecretString;
    use iced_core::SystemClock;
    use iced_storage::{MemoryDomainReputationStore, MemoryEphemeralStore};
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    struct FailingProvider;

    #[async_trait]
    impl ReputationProvider for FailingProvider {
        fn name(&self) -> &'static str {
            "failing_external"
        }
        fn safe_for_sensitive_urls(&self) -> bool {
            false
        }
        async fn check(
            &self,
            _: &UrlCheckTarget,
        ) -> Result<(ReputationVerdict, Option<String>), ReputationError> {
            Err(ReputationError::ProviderUnavailable("timeout".into()))
        }
    }

    struct CleanRemoteProvider;

    #[async_trait]
    impl ReputationProvider for CleanRemoteProvider {
        fn name(&self) -> &'static str {
            "clean_remote"
        }
        fn safe_for_sensitive_urls(&self) -> bool {
            false
        }
        async fn check(
            &self,
            _: &UrlCheckTarget,
        ) -> Result<(ReputationVerdict, Option<String>), ReputationError> {
            Ok((ReputationVerdict::Safe, None))
        }
    }

    #[tokio::test]
    async fn local_denylist_blocks_and_fail_closed_on_provider_outage() {
        let cache = Arc::new(MemoryEphemeralStore::new(Arc::new(SystemClock)));
        let engine = ReputationEngine::new(
            vec![Arc::new(LocalDenylistProvider::default())],
            cache.clone(),
            true,
        );

        let mal = Url::parse("https://phishing.iced.test/login").unwrap();
        let res = engine.assess(&mal, false).await.unwrap();
        assert_eq!(res.verdict, ReputationVerdict::Malicious);

        let safe = Url::parse("https://example.org/docs").unwrap();
        let res2 = engine.assess(&safe, false).await.unwrap();
        assert_eq!(res2.verdict, ReputationVerdict::Safe);

        // Fail closed when required external provider is down
        let strict_engine = ReputationEngine::new(
            vec![
                Arc::new(LocalDenylistProvider::default()),
                Arc::new(FailingProvider),
            ],
            Arc::new(MemoryEphemeralStore::new(Arc::new(SystemClock))),
            true,
        );
        assert!(strict_engine.assess(&safe, false).await.is_err());

        // Sensitive URL skips unsafe external scanner when consent is false -> succeeds via local denylist
        let signed = Url::parse("https://example.org/file?X-Amz-Signature=deadbeef").unwrap();
        let res_signed = strict_engine.assess(&signed, false).await.unwrap();
        assert_eq!(res_signed.verdict, ReputationVerdict::Safe);
    }

    #[tokio::test]
    async fn fresh_local_denylist_overrides_cached_safe_verdict() {
        let cache = Arc::new(MemoryEphemeralStore::new(Arc::new(SystemClock)));
        let store = Arc::new(ThreatFeedStore::in_memory());
        let domain_db = Arc::new(MemoryDomainReputationStore::new());
        let engine = ReputationEngine::builder(cache)
            .with_feed_store(store.clone())
            .with_domain_store(domain_db)
            .with_remote_provider(Arc::new(CleanRemoteProvider), false)
            .build();

        let target = Url::parse("https://freshly-compromised.example/login").unwrap();
        let first = engine.assess(&target, false).await.unwrap();
        assert_eq!(first.verdict, ReputationVerdict::Safe);

        // Domain added to local feed MUST immediately block despite 24h DB cache Safe!
        store.add_blocked_domain("freshly-compromised.example");
        let second = engine.assess(&target, false).await.unwrap();
        assert_eq!(second.verdict, ReputationVerdict::Malicious);
    }

    #[tokio::test]
    async fn optional_provider_outage_does_not_fail_or_erase_suspicious() {
        let cache = Arc::new(MemoryEphemeralStore::new(Arc::new(SystemClock)));
        let engine = ReputationEngine::builder(cache)
            .with_feed_store(Arc::new(ThreatFeedStore::in_memory()))
            .with_local_provider(Arc::new(HeuristicProvider))
            .with_remote_provider(Arc::new(FailingProvider), false)
            .build();

        let ok_url = Url::parse("https://example.org/article").unwrap();
        let res = engine.assess(&ok_url, false).await.unwrap();
        assert_eq!(res.verdict, ReputationVerdict::Safe);
        assert!(res.had_provider_error);

        let susp_url = Url::parse("https://files.example.org/archive.zip").unwrap();
        let res2 = engine.assess(&susp_url, false).await.unwrap();
        assert_eq!(res2.verdict, ReputationVerdict::Suspicious);
    }

    #[test]
    fn heuristics_detect_phishing_brands_redirects_and_disguised_archives() {
        for ok in [
            "https://www.paypal.com/myaccount/summary",
            "https://github.com/rust-lang/rust",
            "https://docs.google.com/document/d/12345",
            "https://example.org/blog/post-1",
        ] {
            let r = evaluate_url_heuristics(&Url::parse(ok).unwrap());
            assert_eq!(r.verdict, ReputationVerdict::Safe, "False positive on {ok}");
        }

        for mal in [
            "https://paypa1.com/signin",
            "https://payapl.com/account",
            "https://paypal-verify-account.xyz/login",
            "https://example.org/go?redirect=javascript:alert(1)",
        ] {
            let r = evaluate_url_heuristics(&Url::parse(mal).unwrap());
            assert_eq!(
                r.verdict,
                ReputationVerdict::Malicious,
                "Expected Malicious for {mal}"
            );
        }
    }

    #[tokio::test]
    async fn domain_only_vt_gsb_young_domain_24h_cache_and_30d_purge() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let vt_hits = Arc::new(AtomicUsize::new(0));
        let gsb_hits = Arc::new(AtomicUsize::new(0));
        let vt_hits_srv = vt_hits.clone();
        let gsb_hits_srv = gsb_hits.clone();

        let ten_days_ago = (Utc::now() - ChronoDuration::days(10)).timestamp();

        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let vt_hits_c = vt_hits_srv.clone();
                let gsb_hits_c = gsb_hits_srv.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = socket.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let first_line = req.lines().next().unwrap_or("");
                    let path = first_line.split_whitespace().nth(1).unwrap_or("/");

                    let (status, body) = if path == "/api/v3/domains/young-startup.example" {
                        vt_hits_c.fetch_add(1, Ordering::SeqCst);
                        (
                            "200 OK",
                            format!(
                                r#"{{"data":{{"attributes":{{"creation_date":{ten_days_ago},"last_analysis_stats":{{"malicious":0,"suspicious":0,"harmless":60,"undetected":10}}}}}}}}"#
                            ),
                        )
                    } else if path == "/api/v3/domains/gsb-phish.example" {
                        vt_hits_c.fetch_add(1, Ordering::SeqCst);
                        (
                            "200 OK",
                            r#"{"data":{"attributes":{"creation_date":946684800,"last_analysis_stats":{"malicious":0,"suspicious":0,"harmless":60,"undetected":10}}}}"#.to_string(),
                        )
                    } else if path.starts_with("/v4/threatMatches:find") {
                        gsb_hits_c.fetch_add(1, Ordering::SeqCst);
                        // Ensure GSB only receives domain roots, NEVER private path/query!
                        assert!(!req.contains("secret-path"));
                        assert!(!req.contains("token=TOPSECRET"));
                        if req.contains("gsb-phish.example") {
                            (
                                "200 OK",
                                r#"{"matches":[{"threatType":"SOCIAL_ENGINEERING"}]}"#.to_string(),
                            )
                        } else {
                            ("200 OK", r#"{}"#.to_string())
                        }
                    } else {
                        ("404 Not Found", r#"{}"#.to_string())
                    };

                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(resp.as_bytes()).await;
                });
            }
        });

        let ephemeral = Arc::new(MemoryEphemeralStore::new(Arc::new(SystemClock)));
        let domain_db = Arc::new(MemoryDomainReputationStore::new());
        let vt = Arc::new(VirusTotalProvider::with_base_url(
            SecretString::new("vt-key"),
            format!("http://{addr}"),
            ephemeral.clone(),
            10,
            500,
        ));
        let gsb = Arc::new(GoogleSafeBrowsingProvider::with_base_url(
            SecretString::new("gsb-key"),
            format!("http://{addr}"),
        ));

        let engine = ReputationEngine::builder(ephemeral)
            .with_feed_store(Arc::new(ThreatFeedStore::in_memory()))
            .with_local_provider(Arc::new(HeuristicProvider))
            .with_virustotal(vt)
            .with_google_safe_browsing(gsb)
            .with_domain_store(domain_db.clone())
            .with_domain_age_policy(30, 24)
            .build();

        // 1. First scan of young domain (10 days old < 30 days) -> Suspicious, hits VT & GSB once
        let u1 = Url::parse("https://young-startup.example/secret-path?token=TOPSECRET").unwrap();
        let r1 = engine.assess(&u1, false).await.unwrap();
        assert_eq!(r1.verdict, ReputationVerdict::Suspicious);
        assert!(r1.is_young_domain);
        assert_eq!(vt_hits.load(Ordering::SeqCst), 1);
        assert_eq!(gsb_hits.load(Ordering::SeqCst), 1);

        // 2. Second scan of a DIFFERENT path on the SAME domain within 24h -> served from DB cache, ZERO new API calls!
        let u2 = Url::parse("https://young-startup.example/another-page").unwrap();
        let r2 = engine.assess(&u2, false).await.unwrap();
        assert_eq!(r2.verdict, ReputationVerdict::Suspicious);
        assert!(r2
            .checked_providers
            .contains(&"domain_db_cache_24h".to_string()));
        assert_eq!(vt_hits.load(Ordering::SeqCst), 1);
        assert_eq!(gsb_hits.load(Ordering::SeqCst), 1);

        // 3. Google Safe Browsing v4 flags gsb-phish.example -> Malicious!
        let u3 = Url::parse("https://gsb-phish.example/secret-path?token=TOPSECRET").unwrap();
        let r3 = engine.assess(&u3, false).await.unwrap();
        assert_eq!(r3.verdict, ReputationVerdict::Malicious);

        // 4. Test 30-day inactivity purge removes old entries and preserves recent ones
        domain_db
            .upsert_domain(&DomainReputationRecord {
                host: "ancient-unused.example".into(),
                registrable_domain: "ancient-unused.example".into(),
                verdict: ReputationVerdict::Safe,
                reasons: vec![],
                registered_at: None,
                domain_age_days: None,
                vt_malicious: Some(0),
                vt_suspicious: Some(0),
                gsb_flagged: false,
                quad9_blocked: false,
                cf_malware_blocked: false,
                last_scanned_at: Utc::now() - ChronoDuration::days(35),
            })
            .await
            .unwrap();

        let purged = engine.purge_stale_domain_cache(30).await.unwrap();
        assert_eq!(purged, 1);
        assert!(domain_db
            .get_domain("ancient-unused.example")
            .await
            .unwrap()
            .is_none());
        assert!(domain_db
            .get_domain("young-startup.example")
            .await
            .unwrap()
            .is_some());
    }
}
