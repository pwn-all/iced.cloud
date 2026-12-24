use crate::ephemeral::EphemeralStore;
use iced_common::{ApiError, ErrorCode};
use iced_core::{ip_rate_limit_bucket, ipv6_site, IPV6_SITE_SHARES};
use iced_security::anonymize_ip_bucket;
use std::net::IpAddr;
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BanStatus {
    Allowed,
    Banned { retry_after_secs: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StrikeOutcome {
    pub failure_count: u64,
    pub banned: bool,
    pub ban_duration_secs: u64,
}

/// Privacy-preserving rate limiter and escalating ban engine.
/// IP addresses are bucketed (IPv4 /32, IPv6 /64, and also /48 before shared limits) and HMAC-hashed with a server pepper that stays the same until the operator changes it.
pub struct RateLimiter {
    store: Arc<dyn EphemeralStore>,
    pepper: [u8; 32],
}

impl RateLimiter {
    pub fn new(store: Arc<dyn EphemeralStore>, pepper: [u8; 32]) -> Self {
        Self { store, pepper }
    }

    pub fn ip_hash(&self, ip: IpAddr) -> String {
        let bucket = ip_rate_limit_bucket(ip);
        anonymize_ip_bucket(&self.pepper, &bucket)
    }

    /// Enforce a fixed-window rate limit for a scoped key (e.g. per-IP, per-link, global).
    /// Rejected requests count too, so check the caller's own window before any shared one:
    /// otherwise one client over its limit uses up the budget of everybody else.
    pub async fn check_window(
        &self,
        scope: &str,
        subject: &str,
        max_requests: u64,
        window_secs: u64,
    ) -> Result<(), ApiError> {
        let key = format!("rl:{scope}:{subject}");
        let count = self
            .store
            .incr_with_ttl(&key, window_secs)
            .await
            .map_err(|_| {
                ApiError::new(
                    ErrorCode::ServiceUnavailable,
                    "Rate limiting service temporarily unavailable.",
                )
            })?;
        if count > max_requests {
            let ttl = self
                .store
                .ttl_secs(&key)
                .await
                .ok()
                .flatten()
                .unwrap_or(window_secs);
            return Err(ApiError::rate_limited(ttl));
        }
        Ok(())
    }

    /// A client's own window in front of a shared one. Counts the whole /48 of an IPv6 client too:
    /// its many /64 networks could otherwise use up the shared window without reaching a limit.
    pub async fn check_client_window(
        &self,
        scope: &str,
        ip: IpAddr,
        max_requests: u64,
        window_secs: u64,
    ) -> Result<(), ApiError> {
        self.check_window(scope, &self.ip_hash(ip), max_requests, window_secs)
            .await?;
        let Some(site) = ipv6_site(ip) else {
            return Ok(());
        };
        let site_hash = anonymize_ip_bucket(&self.pepper, &format!("{site}/48"));
        let site_max = max_requests * IPV6_SITE_SHARES as u64;
        self.check_window(scope, &site_hash, site_max, window_secs)
            .await
    }

    /// Check if an IP is temporarily banned in a specific namespace (`admin_auth` or `room_auth`).
    /// Namespaces are isolated so an `admin_auth` ban NEVER blocks public link opens.
    pub async fn check_ban(&self, namespace: &str, ip: IpAddr) -> Result<BanStatus, ApiError> {
        let hash = self.ip_hash(ip);
        let ban_key = format!("ban:{namespace}:{hash}");
        if let Some(ttl) =
            self.store.ttl_secs(&ban_key).await.map_err(|_| {
                ApiError::new(ErrorCode::ServiceUnavailable, "Ban store unavailable.")
            })?
        {
            return Ok(BanStatus::Banned {
                retry_after_secs: ttl,
            });
        }
        Ok(BanStatus::Allowed)
    }

    /// Record an authentication failure for an IP in a namespace (`admin_auth` or `room_auth`).
    /// After 3 failures, escalates temporary bans:
    /// - 1st offense: 15 minutes (900s)
    /// - 2nd offense: 1 hour (3600s)
    /// - 3rd+ offense: 24 hours (86400s)
    pub async fn record_auth_failure(
        &self,
        namespace: &str,
        ip: IpAddr,
    ) -> Result<StrikeOutcome, ApiError> {
        let hash = self.ip_hash(ip);
        self.record_auth_failure_by_hash(namespace, &hash).await
    }

    pub async fn record_auth_failure_by_hash(
        &self,
        namespace: &str,
        hash: &str,
    ) -> Result<StrikeOutcome, ApiError> {
        let fail_key = format!("fail:{namespace}:{hash}");
        let failures = self
            .store
            .incr_with_ttl(&fail_key, 900)
            .await
            .map_err(|_| ApiError::new(ErrorCode::ServiceUnavailable, "Store unavailable."))?;

        if failures >= 3 {
            // Escalate offense counter retained for 24h
            let offense_key = format!("offense:{namespace}:{hash}");
            let offense = self
                .store
                .incr_with_ttl(&offense_key, 86_400)
                .await
                .unwrap_or(1);

            let ban_secs = match offense {
                1 => 15 * 60,      // 15 minutes
                2 => 60 * 60,      // 1 hour
                _ => 24 * 60 * 60, // 24 hours
            };

            let ban_key = format!("ban:{namespace}:{hash}");
            let _ = self.store.set_ex(&ban_key, "1", ban_secs).await;
            // Reset current 3-strike window so next cycle after ban expires counts freshly
            let _ = self.store.del(&fail_key).await;

            return Ok(StrikeOutcome {
                failure_count: failures,
                banned: true,
                ban_duration_secs: ban_secs,
            });
        }

        Ok(StrikeOutcome {
            failure_count: failures,
            banned: false,
            ban_duration_secs: 0,
        })
    }

    /// Clear transient failure counter after a valid auth (does NOT clear active bans).
    pub async fn clear_failures(&self, namespace: &str, ip: IpAddr) {
        let hash = self.ip_hash(ip);
        let fail_key = format!("fail:{namespace}:{hash}");
        let _ = self.store.del(&fail_key).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ephemeral::MemoryEphemeralStore;
    use chrono::{Duration, Utc};
    use iced_core::FixedClock;

    #[tokio::test]
    async fn three_strikes_escalate_ban_15m_1h_24h() {
        let clock = Arc::new(FixedClock::new(Utc::now()));
        let store = Arc::new(MemoryEphemeralStore::new(clock.clone()));
        let rl = RateLimiter::new(store, [0x77; 32]);
        let ip: IpAddr = "203.0.113.10".parse().unwrap();

        // 1st cycle: 3 failures -> 15 min ban
        assert!(
            !rl.record_auth_failure("admin_auth", ip)
                .await
                .unwrap()
                .banned
        );
        assert!(
            !rl.record_auth_failure("admin_auth", ip)
                .await
                .unwrap()
                .banned
        );
        let s3 = rl.record_auth_failure("admin_auth", ip).await.unwrap();
        assert!(s3.banned);
        assert_eq!(s3.ban_duration_secs, 900);
        assert!(matches!(
            rl.check_ban("admin_auth", ip).await.unwrap(),
            BanStatus::Banned { .. }
        ));
        // Isolated namespace: room_auth is unaffected!
        assert_eq!(
            rl.check_ban("room_auth", ip).await.unwrap(),
            BanStatus::Allowed
        );

        // Advance past 15m
        clock.advance(Duration::seconds(901));
        assert_eq!(
            rl.check_ban("admin_auth", ip).await.unwrap(),
            BanStatus::Allowed
        );

        // 2nd cycle: 3 failures -> 1h ban
        rl.record_auth_failure("admin_auth", ip).await.unwrap();
        rl.record_auth_failure("admin_auth", ip).await.unwrap();
        let s6 = rl.record_auth_failure("admin_auth", ip).await.unwrap();
        assert_eq!(s6.ban_duration_secs, 3600);

        // Advance past 1h
        clock.advance(Duration::seconds(3601));
        // 3rd cycle: 3 failures -> 24h ban
        rl.record_auth_failure("admin_auth", ip).await.unwrap();
        rl.record_auth_failure("admin_auth", ip).await.unwrap();
        let s9 = rl.record_auth_failure("admin_auth", ip).await.unwrap();
        assert_eq!(s9.ban_duration_secs, 86_400);
    }
}
