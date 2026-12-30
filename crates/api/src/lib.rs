pub mod accounts;
pub mod admin;
pub mod metrics;
pub mod middleware;
pub mod relay;
pub mod routes;
mod sockets;
pub mod ws;

use accounts::AccountService;
use admin::{AdminPanelService, PowSettingsBroadcast, POW_SETTINGS_BROADCAST_KIND};
use iced_common::generate_token;
use iced_core::{AppConfig, Clock};
use iced_geoip::{GeoIpProvider, IpIntelligenceProvider};
use iced_links::LinkService;
use iced_reputation::ReputationEngine;
use iced_rooms::RoomService;
use iced_signaling::{ClusterEnvelope, SignalingHub};
use iced_storage::{
    AccountRepository, AdminRepository, BusEvent, ClusterBus, EphemeralStore, LinkRepository,
    MemoryClusterBus, RateLimiter, RuntimePowSettings, CLUSTER_BROADCAST_CHANNEL,
};
use metrics::AppMetrics;
use std::sync::Arc;
use std::time::Duration;

const CLEANUP_LEADER_LOCK_KEY: &str = "lock:cleanup:main";
const CLEANUP_LEADER_LOCK_TTL_SECS: u64 = 55;

pub struct AppState {
    pub config: Arc<AppConfig>,
    pub clock: Arc<dyn Clock>,
    pub link_repo: Arc<dyn LinkRepository>,
    pub admin_repo: Arc<dyn AdminRepository>,
    pub ephemeral: Arc<dyn EphemeralStore>,
    pub cluster_bus: Arc<dyn ClusterBus>,
    pub pow_settings: Arc<RuntimePowSettings>,
    pub metrics: Arc<AppMetrics>,
    pub geoip: Arc<dyn GeoIpProvider>,
    pub reputation: Arc<ReputationEngine>,
    pub links: Arc<LinkService>,
    pub rooms: Arc<RoomService>,
    pub signaling: Arc<SignalingHub>,
    pub signaling_shutdown: tokio::sync::watch::Sender<bool>,
    pub accounts: Arc<AccountService>,
    pub admin_panel: Arc<AdminPanelService>,
}

impl AppState {
    #[allow(clippy::too_many_arguments)]
    pub fn assemble(
        config: Arc<AppConfig>,
        clock: Arc<dyn Clock>,
        link_repo: Arc<dyn LinkRepository>,
        account_repo: Arc<dyn AccountRepository>,
        admin_repo: Arc<dyn AdminRepository>,
        ephemeral: Arc<dyn EphemeralStore>,
        geoip: Arc<dyn GeoIpProvider>,
        ip_intel: Arc<dyn IpIntelligenceProvider>,
        reputation: Arc<ReputationEngine>,
        pow_settings: Arc<RuntimePowSettings>,
    ) -> Result<Arc<Self>, iced_common::ApiError> {
        Self::assemble_with_bus(
            config,
            clock,
            link_repo,
            account_repo,
            admin_repo,
            ephemeral,
            Arc::new(MemoryClusterBus::new()),
            geoip,
            ip_intel,
            reputation,
            pow_settings,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn assemble_with_bus(
        config: Arc<AppConfig>,
        clock: Arc<dyn Clock>,
        link_repo: Arc<dyn LinkRepository>,
        account_repo: Arc<dyn AccountRepository>,
        admin_repo: Arc<dyn AdminRepository>,
        ephemeral: Arc<dyn EphemeralStore>,
        cluster_bus: Arc<dyn ClusterBus>,
        geoip: Arc<dyn GeoIpProvider>,
        ip_intel: Arc<dyn IpIntelligenceProvider>,
        reputation: Arc<ReputationEngine>,
        pow_settings: Arc<RuntimePowSettings>,
    ) -> Result<Arc<Self>, iced_common::ApiError> {
        let metrics = Arc::new(AppMetrics::new());
        let rate_limiter = Arc::new(RateLimiter::new(
            ephemeral.clone(),
            config.rate_limit_pepper,
        ));
        let links = Arc::new(LinkService::new(
            config.clone(),
            clock.clone(),
            link_repo.clone(),
            ephemeral.clone(),
            rate_limiter.clone(),
            geoip.clone(),
            ip_intel,
            reputation.clone(),
            pow_settings.clone(),
        ));
        let rooms = Arc::new(RoomService::new(
            config.clone(),
            clock.clone(),
            link_repo.clone(),
            ephemeral.clone(),
            rate_limiter.clone(),
        ));
        let signaling = Arc::new(SignalingHub::new_with_bus(
            config.node_id.clone(),
            rooms.clone(),
            cluster_bus.clone(),
        ));
        let accounts = Arc::new(AccountService::new(
            &config,
            account_repo,
            ephemeral.clone(),
            rate_limiter.clone(),
        )?);
        let admin_panel = Arc::new(AdminPanelService::new(
            config.clone(),
            admin_repo.clone(),
            ephemeral.clone(),
            cluster_bus.clone(),
            rate_limiter,
            pow_settings.clone(),
        ));

        Ok(Arc::new(Self {
            config,
            clock,
            link_repo,
            admin_repo,
            ephemeral,
            cluster_bus,
            pow_settings,
            metrics,
            geoip,
            reputation,
            links,
            rooms,
            signaling,
            signaling_shutdown: tokio::sync::watch::Sender::new(false),
            accounts,
            admin_panel,
        }))
    }

    /// Start distributed cluster subscribers on this replica:
    /// 1. `SignalingHub` unicast inbox (`iced:node:{node_id}`) + room lifecycle broadcast listener.
    /// 2. `RuntimePowSettings` monotonic cross-replica invalidation listener (with reconnect PG resync),
    ///    which also ends the relay pairs of closed rooms.
    pub async fn start_cluster_workers(self: &Arc<Self>) -> Result<(), iced_common::ApiError> {
        self.signaling.start_cluster_listener().await?;

        let mut pow_sub = self
            .cluster_bus
            .subscribe(vec![CLUSTER_BROADCAST_CHANNEL.to_string()])
            .await
            .map_err(|_| {
                iced_common::ApiError::new(
                    iced_common::ErrorCode::ServiceUnavailable,
                    "Cluster bus unavailable for runtime config sync.",
                )
            })?;

        // A stalled settings query must not postpone room expiry or the next sweep.
        let (resync, mut room_sync) = tokio::sync::watch::channel(());
        let mut pow_sync = room_sync.clone();
        let rooms = self.rooms.clone();
        tokio::spawn(async move {
            while room_sync.changed().await.is_ok() {
                relay::end_pairs_of_finished_rooms(&rooms).await;
            }
        });
        let settings = self.clone();
        tokio::spawn(async move {
            while pow_sync.changed().await.is_ok() {
                settings.reconcile_pow_settings().await;
            }
        });
        let periodic = resync.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(30));
            interval.tick().await;
            loop {
                interval.tick().await;
                periodic.send_replace(());
            }
        });

        let state = Arc::clone(self);
        tokio::spawn(async move {
            while let Some(ev) = pow_sub.recv().await {
                match ev {
                    BusEvent::Message { payload, .. } => {
                        // The room may be closed on a replica other than the one relaying for it
                        if let Ok(ClusterEnvelope::RoomClosed { room_uid, .. }) =
                            serde_json::from_str(&payload)
                        {
                            relay::close_room(&room_uid);
                        }
                        if let Ok(msg) = serde_json::from_str::<PowSettingsBroadcast>(&payload) {
                            if msg.kind == POW_SETTINGS_BROADCAST_KIND
                                && state
                                    .pow_settings
                                    .update_if_newer(msg.settings, msg.version)
                            {
                                state.metrics.record_pow_sync_pubsub();
                                tracing::info!(
                                    version = msg.version,
                                    "Applied cross-replica runtime PoW settings update via Pub/Sub"
                                );
                            }
                        }
                    }
                    BusEvent::Reconnected => {
                        resync.send_replace(());
                    }
                }
            }
        });

        Ok(())
    }

    /// Pull the authoritative versioned runtime PoW settings from PostgreSQL and apply ONLY if newer.
    pub async fn reconcile_pow_settings(&self) -> bool {
        match self.admin_repo.get_pow_settings_versioned().await {
            Ok(Some(v)) => {
                if self.pow_settings.update_if_newer(v.settings, v.version) {
                    self.metrics.record_pow_sync_pg_reconcile();
                    tracing::info!(
                        version = v.version,
                        "Reconciled runtime PoW settings from PostgreSQL"
                    );
                    true
                } else {
                    false
                }
            }
            Ok(None) => false,
            Err(e) => {
                tracing::warn!(error = %e, "Periodic runtime PoW settings reconciliation failed");
                false
            }
        }
    }

    /// Execute one background cleanup cycle ONLY if this replica acquires the distributed Valkey leader lock.
    /// Renews the lock while work is running and performs a fenced `compare_and_del` upon completion.
    /// Returns `true` if this replica ran as leader, `false` if another replica already holds the lock.
    pub async fn run_cleanup_cycle_as_leader(&self, tick_count: u64) -> bool {
        let lock_val = format!("{}:{}", self.config.node_id, &generate_token()[..12]);
        let acquired = self
            .ephemeral
            .set_nx_ex(
                CLEANUP_LEADER_LOCK_KEY,
                &lock_val,
                CLEANUP_LEADER_LOCK_TTL_SECS,
            )
            .await;
        match acquired {
            Ok(true) => {}
            Ok(false) => {
                self.metrics.record_cleanup_leader(false);
                return false;
            }
            Err(e) => {
                tracing::error!(error = %e, "Cleanup cannot take its Valkey lock");
                self.metrics.record_cleanup_run(false);
                return false;
            }
        }

        // Resource-level PostgreSQL session advisory lock ensures mutual exclusion for cleanup SQL
        // even if Valkey lock renewal fails mid-cycle.
        let pg_lock = match self.link_repo.try_acquire_cleanup_advisory_lock().await {
            Ok(Some(guard)) => guard,
            other => {
                let _ = self
                    .ephemeral
                    .compare_and_del(CLEANUP_LEADER_LOCK_KEY, &lock_val)
                    .await;
                if let Err(e) = other {
                    tracing::error!(error = %e, "Cleanup cannot take its PostgreSQL lock");
                    self.metrics.record_cleanup_run(false);
                } else {
                    self.metrics.record_cleanup_leader(false);
                }
                return false;
            }
        };
        self.metrics.record_cleanup_leader(true);

        // Renew lock periodically while cleanup runs so long maintenance cannot race with a new leader
        let renew_store = self.ephemeral.clone();
        let renew_val = lock_val.clone();
        let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
        let renewer = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(20));
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = &mut stop_rx => break,
                    _ = ticker.tick() => {
                        let ok = renew_store
                            .compare_and_expire(CLEANUP_LEADER_LOCK_KEY, &renew_val, CLEANUP_LEADER_LOCK_TTL_SECS)
                            .await
                            .unwrap_or(false);
                        if !ok {
                            break;
                        }
                    }
                }
            }
        });

        let (mut wiped_urls, mut purged_links, mut purged_domains, mut purged_abuse) =
            (0u64, 0u64, 0u64, 0u64);

        let mut failed = false;

        match self.links.run_cleanup().await {
            Ok((wiped, deleted)) => {
                wiped_urls = wiped;
                purged_links = deleted;
                if wiped > 0 || deleted > 0 {
                    tracing::info!(
                        wiped_urls = wiped,
                        purged_links = deleted,
                        "Expiration cleanup cycle (leader)"
                    );
                }
            }
            Err(e) => {
                failed = true;
                tracing::error!(error = %e, "Failed to wipe or purge expired links");
            }
        }

        if tick_count % 15 == 1 {
            match self
                .reputation
                .purge_stale_domain_cache(self.config.domain_cache_retention_days)
                .await
            {
                Ok(purged) => {
                    purged_domains = purged;
                    if purged > 0 {
                        tracing::info!(
                            purged_domains = purged,
                            retention_days = self.config.domain_cache_retention_days,
                            "Purged stale domain reputation cache entries (leader)"
                        );
                    }
                }
                Err(e) => {
                    failed = true;
                    tracing::warn!(error = %e, "Failed to purge stale domain reputation cache");
                }
            }
            match self.links.purge_abuse_reports().await {
                Ok(purged) => {
                    purged_abuse = purged;
                    if purged > 0 {
                        tracing::info!(
                            purged_abuse_reports = purged,
                            "Purged abuse reports past their retention (leader)"
                        );
                    }
                }
                Err(e) => {
                    failed = true;
                    tracing::error!(error = %e, "Failed to purge abuse reports");
                }
            }
        }
        self.metrics.record_cleanup_run(!failed);

        self.metrics
            .record_cleanup_counts(wiped_urls, purged_links, purged_domains, purged_abuse);

        let _ = stop_tx.send(());
        let _ = renewer.await;
        pg_lock.release().await;
        // Fenced release: only deletes if our token still owns the lock
        let _ = self
            .ephemeral
            .compare_and_del(CLEANUP_LEADER_LOCK_KEY, &lock_val)
            .await;
        true
    }
}

#[cfg(test)]
mod tests {
    mod permissions;

    use super::*;
    use axum::{
        body::Body,
        extract::ConnectInfo,
        http::{header, Method, Request, StatusCode},
    };
    use chrono::Utc;
    use http_body_util::BodyExt;
    use iced_core::FixedClock;
    use iced_geoip::{TestGeoIpProvider, TestIpIntelligence};
    use iced_reputation::LocalDenylistProvider;
    use iced_security::pow::{solve_pow, PowChallenge};
    use iced_storage::{
        MemoryAccountRepository, MemoryAdminRepository, MemoryEphemeralStore, MemoryLinkRepository,
    };
    use std::net::SocketAddr;
    use tower::ServiceExt;

    pub(super) fn test_app() -> (axum::Router, Arc<AppState>, Arc<MemoryAdminRepository>) {
        test_app_with(
            Arc::new(MemoryLinkRepository::new()),
            Arc::new(MemoryAccountRepository::new()),
        )
    }

    fn test_app_with(
        link_repo: Arc<dyn LinkRepository>,
        acct_repo: Arc<dyn AccountRepository>,
    ) -> (axum::Router, Arc<AppState>, Arc<MemoryAdminRepository>) {
        configured_app(AppConfig::for_testing(), link_repo, acct_repo)
    }

    fn configured_app(
        config: AppConfig,
        link_repo: Arc<dyn LinkRepository>,
        acct_repo: Arc<dyn AccountRepository>,
    ) -> (axum::Router, Arc<AppState>, Arc<MemoryAdminRepository>) {
        let config = Arc::new(config);
        let clock = Arc::new(FixedClock::new(Utc::now()));
        let admin_repo = Arc::new(MemoryAdminRepository::new());
        let ephemeral = Arc::new(MemoryEphemeralStore::new(clock.clone()));
        let geoip = Arc::new(TestGeoIpProvider::new());
        let ip_intel = Arc::new(TestIpIntelligence::default());
        let rep = Arc::new(ReputationEngine::new(
            vec![Arc::new(LocalDenylistProvider::default())],
            ephemeral.clone(),
            true,
        ));
        let pow_settings = Arc::new(RuntimePowSettings::new(
            iced_storage::DynamicPowSettings::testing_default(config.pow_base_difficulty),
        ));
        let state = AppState::assemble(
            config,
            clock,
            link_repo,
            acct_repo,
            admin_repo.clone(),
            ephemeral,
            geoip,
            ip_intel,
            rep,
            pow_settings,
        )
        .unwrap();
        (routes::build_router(state.clone()), state, admin_repo)
    }

    fn with_peer(mut req: Request<Body>) -> Request<Body> {
        let addr: SocketAddr = "198.51.100.42:54321".parse().unwrap();
        req.extensions_mut().insert(ConnectInfo(addr));
        req
    }

    /// A PostgreSQL pool whose every query fails, as during an outage.
    fn unreachable_pg() -> sqlx::PgPool {
        sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(50))
            .connect_lazy("postgres://iced:x@127.0.0.1:1/none")
            .unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn readiness_reports_a_silent_postgres_before_the_probe_times_out() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let pool = sqlx::PgPool::connect_lazy(&format!("postgres://iced:x@{addr}/none")).unwrap();
        let (app, _, _) = test_app_with(
            Arc::new(iced_storage::PgLinkRepository::new(pool)),
            Arc::new(MemoryAccountRepository::new()),
        );
        let req = with_peer(Request::get("/readyz").body(Body::empty()).unwrap());
        let res = tokio::time::timeout(std::time::Duration::from_secs(3), app.oneshot(req))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = res.into_body().collect().await.unwrap().to_bytes();
        let status: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(status["postgres"], false);
        assert_eq!(status["valkey"], true);
    }

    #[tokio::test]
    async fn container_stays_live_when_postgres_is_unavailable() {
        let (app, _, _) = test_app_with(
            Arc::new(iced_storage::PgLinkRepository::new(unreachable_pg())),
            Arc::new(MemoryAccountRepository::new()),
        );
        let probe = include_str!("../../../infrastructure/docker/Dockerfile.api")
            .split_whitespace()
            .find_map(|word| word.strip_prefix("http://127.0.0.1:8080"))
            .unwrap();
        for (path, expected) in [
            (probe, StatusCode::OK),
            ("/readyz", StatusCode::SERVICE_UNAVAILABLE),
        ] {
            let req = with_peer(Request::get(path).body(Body::empty()).unwrap());
            assert_eq!(app.clone().oneshot(req).await.unwrap().status(), expected);
        }
    }

    #[tokio::test]
    async fn database_outage_is_not_counted_as_a_wrong_admin_secret() {
        let (_app, state, _admin_repo) = test_app_with(
            Arc::new(iced_storage::PgLinkRepository::new(unreachable_pg())),
            Arc::new(MemoryAccountRepository::new()),
        );
        let owner: std::net::IpAddr = "198.51.100.42".parse().unwrap();
        for _ in 0..3 {
            let err = state
                .links
                .authorize_management("ahJ2bG3", &iced_common::generate_admin_secret(), owner)
                .await
                .unwrap_err();
            assert_eq!(err.code, iced_common::ErrorCode::ServiceUnavailable);
        }
        // Nor does the link count as gone when its key cannot be stored
        let err = state.links.rotate_admin_key("ahJ2bG3", 1, None);
        let err = err.await.unwrap_err();
        assert_eq!(err.code, iced_common::ErrorCode::InternalError);
        let limiter = RateLimiter::new(state.ephemeral.clone(), state.config.rate_limit_pepper);
        assert_eq!(
            limiter.check_ban("admin_auth", owner).await.unwrap(),
            iced_storage::BanStatus::Allowed
        );
    }

    #[tokio::test]
    async fn account_lookup_outage_does_not_create_an_anonymous_link() {
        let (app, state, _admin_repo) = test_app_with(
            Arc::new(MemoryLinkRepository::new()),
            Arc::new(iced_storage::PgAccountRepository::new(unreachable_pg())),
        );
        let create = |cookie: &str| {
            with_peer(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/links")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::ORIGIN, "https://iced.cloud")
                    .header(header::COOKIE, cookie)
                    .body(Body::from(r#"{"url":"https://example.org/doc"}"#))
                    .unwrap(),
            )
        };
        let session = state
            .accounts
            .issue_session(uuid::Uuid::new_v4(), "alice".into(), "Alice".into())
            .await
            .unwrap()
            .session_token;
        let resp = app
            .clone()
            .oneshot(create(&format!("iced_account_session={session}")))
            .await
            .unwrap();
        assert!(resp.status().is_server_error(), "{}", resp.status());

        // An expired session is still an ordinary anonymous visitor
        let resp = app
            .clone()
            .oneshot(create("iced_account_session=long-gone"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
    }

    #[tokio::test]
    async fn an_outage_is_not_a_lost_login_to_a_link() {
        let (app, state, _admin_repo) = test_app_with(
            Arc::new(iced_storage::PgLinkRepository::new(unreachable_pg())),
            Arc::new(MemoryAccountRepository::new()),
        );
        let session = iced_links::service::ManagementSessionData {
            link_id: "ahJ2bG3".into(),
            admin_key_version: 1,
            csrf_token: "csrf".into(),
        };
        let key = iced_security::session_store_key("mgmt", "valid");
        let session = serde_json::to_string(&session).unwrap();
        state.ephemeral.set_ex(&key, &session, 60).await.unwrap();
        for (cookie, lost) in [("valid", false), ("long-gone", true)] {
            let request = Request::builder()
                .uri("/api/v1/manage/links/ahJ2bG3")
                .header(header::COOKIE, format!("iced_mgmt_session={cookie}"))
                .body(Body::empty())
                .unwrap();
            let status = app
                .clone()
                .oneshot(with_peer(request))
                .await
                .unwrap()
                .status();
            assert_eq!(
                status == StatusCode::UNAUTHORIZED,
                lost,
                "{cookie}: {status}"
            );
        }
    }

    #[tokio::test]
    async fn a_cleanup_that_cannot_ask_for_its_lock_has_failed() {
        let (_app, state, _admin_repo) = test_app_with(
            Arc::new(iced_storage::PgLinkRepository::new(unreachable_pg())),
            Arc::new(MemoryAccountRepository::new()),
        );
        assert!(!state.run_cleanup_cycle_as_leader(1).await);
        // Another replica is at work: nothing is wrong
        let lock = crate::CLEANUP_LEADER_LOCK_KEY;
        state.ephemeral.set_ex(lock, "other", 60).await.unwrap();
        assert!(!state.run_cleanup_cycle_as_leader(2).await);
        let metrics = state
            .metrics
            .render_prometheus(&state.signaling.metrics_snapshot().await, 0);
        assert!(metrics.contains("iced_cleanup_runs_total{outcome=\"failed\"} 1"));
        assert!(metrics.contains("iced_cleanup_leader_total{outcome=\"skipped\"} 1"));
    }

    #[tokio::test]
    async fn admin_login_with_a_wrong_url_hash_does_not_use_up_the_global_budget() {
        let (_app, state, _admin_repo) = test_app();
        let owner: std::net::IpAddr = "198.51.100.42".parse().unwrap();
        let password = "SuperStrong#Admin2026";
        let setup = state
            .admin_panel
            .complete_setup(
                crate::admin::AdminSetupRequest {
                    setup_token: None,
                    password: password.into(),
                    password_confirm: password.into(),
                },
                owner,
            )
            .await
            .unwrap();
        for i in 0..60u8 {
            let ip: std::net::IpAddr = format!("203.0.113.{i}").parse().unwrap();
            let err = state
                .admin_panel
                .login(
                    "11111111111111111111111111111111",
                    crate::admin::AdminLoginRequest {
                        password: "x".into(),
                    },
                    ip,
                )
                .await
                .err()
                .unwrap();
            assert_eq!(err.code, iced_common::ErrorCode::NotFound);
        }
        assert!(state
            .admin_panel
            .login(
                &setup.url_hash,
                crate::admin::AdminLoginRequest {
                    password: password.into()
                },
                owner,
            )
            .await
            .is_ok());
    }

    #[tokio::test]
    async fn a_forwarded_for_line_of_the_client_does_not_hide_the_one_of_the_proxy() {
        let (_app, state, _admin_repo) = test_app();
        let mut headers = axum::http::HeaderMap::new();
        headers.append("x-forwarded-for", "198.51.100.99".parse().unwrap());
        headers.append("x-forwarded-for", "203.0.113.7".parse().unwrap());
        let proxy: SocketAddr = "127.0.0.1:4000".parse().unwrap();
        assert_eq!(
            routes::client_ip_from(&state, proxy, &headers).to_string(),
            "203.0.113.7"
        );
    }

    #[tokio::test]
    async fn account_sessions_are_not_readable_from_the_store_keys() {
        let (_app, state, _admin_repo) = test_app();
        let token = state
            .accounts
            .issue_session(uuid::Uuid::new_v4(), "alice".into(), "Alice".into())
            .await
            .unwrap()
            .session_token;
        let stored = state.ephemeral.get(&format!("acct:sess:{token}")).await;
        assert_eq!(stored.unwrap(), None);
        let key = iced_security::session_store_key("acct", &token);
        assert!(state.ephemeral.get(&key).await.unwrap().is_some());
        state.accounts.revoke_session(&token).await.unwrap();
        assert_eq!(state.ephemeral.get(&key).await.unwrap(), None);
    }

    #[tokio::test]
    async fn session_cookies_alone_cannot_change_anything() {
        let accounts = Arc::new(MemoryAccountRepository::new());
        let user_id = uuid::Uuid::new_v4();
        accounts
            .create_user(user_id, "alice", "Alice")
            .await
            .unwrap();
        let (app, state, _admin_repo) =
            test_app_with(Arc::new(MemoryLinkRepository::new()), accounts);
        let ip = "127.0.0.1".parse().unwrap();
        let link = state
            .links
            .create_link(
                serde_json::from_value(serde_json::json!({ "url": "https://example.org/doc" }))
                    .unwrap(),
                None,
                ip,
            )
            .await
            .unwrap();
        let manage = state
            .links
            .authorize_management(&link.id, &link.admin_secret, ip)
            .await
            .unwrap();
        let account = state
            .accounts
            .issue_session(user_id, "alice".into(), "Alice".into())
            .await
            .unwrap();
        let link_path = format!("/api/v1/manage/links/{}", link.id);
        let rotate_path = format!("{link_path}/rotate-key");
        let manage_cookie = format!("iced_mgmt_session={}", manage.session_token);
        let account_cookie = format!("iced_account_session={}", account.session_token);
        for (method, path, cookie, csrf) in [
            ("PATCH", &link_path, &manage_cookie, &manage.csrf_token),
            ("POST", &rotate_path, &manage_cookie, &manage.csrf_token),
            (
                "POST",
                &"/api/v1/accounts/logout".to_string(),
                &account_cookie,
                &account.csrf_token,
            ),
        ] {
            let send = |token: Option<&str>| {
                let mut req = Request::builder()
                    .method(method)
                    .uri(path)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::ORIGIN, "https://iced.cloud")
                    .header(header::COOKIE, cookie);
                if let Some(token) = token {
                    req = req.header("x-csrf-token", token);
                }
                app.clone()
                    .oneshot(with_peer(req.body(Body::from("{}")).unwrap()))
            };
            for wrong in [None, Some(""), Some("wrong")] {
                let status = send(wrong).await.unwrap().status();
                assert!(
                    matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN),
                    "{method} {path} with {wrong:?}: {status}"
                );
            }
            let status = send(Some(csrf)).await.unwrap().status();
            assert_eq!(status, StatusCode::OK, "{method} {path}");
            if path == &rotate_path {
                // If the first answer got lost, the owner must be able to ask again
                let status = send(Some(csrf)).await.unwrap().status();
                assert_eq!(status, StatusCode::OK, "{method} {path} again");
            }
        }
    }

    #[tokio::test]
    async fn new_invitations_and_relay_credentials_are_limited_per_client() {
        let (app, state, _admin_repo) = test_app();
        for path in ["/api/v1/rooms/rotate", "/api/v1/rooms/ice"] {
            let req = iced_rooms::CreateRoomRequest {
                connection_mode: iced_common::ConnectionMode::AutomaticDirect,
                explicit_relay_consent: false,
                ttl_seconds: None,
            };
            let ip = "127.0.0.1".parse().unwrap();
            let mut room = state.rooms.create_room(req, ip).await.unwrap();
            let mut statuses = Vec::new();
            for _ in 0..21 {
                let body = serde_json::json!({
                    "room_id": room.room_id, "host_token": room.host_token,
                });
                let req = Request::builder()
                    .method("POST")
                    .uri(path)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::ORIGIN, "https://iced.cloud")
                    .extension(ConnectInfo("127.0.0.1:4000".parse::<SocketAddr>().unwrap()))
                    .body(Body::from(body.to_string()))
                    .unwrap();
                let res = app.clone().oneshot(req).await.unwrap();
                statuses.push(res.status());
                let body = res.into_body().collect().await.unwrap().to_bytes();
                let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
                if let Some(new_id) = json["new_room_id"].as_str() {
                    room.room_id = new_id.to_string();
                }
            }
            assert!(statuses[..20].iter().all(|s| *s == StatusCode::OK));
            assert_eq!(statuses[20], StatusCode::TOO_MANY_REQUESTS, "{path}");
        }
    }

    /// All of these leave something in a store, and an IPv6 customer can hold 65,536 networks.
    #[tokio::test]
    async fn an_ipv6_site_gets_only_its_share_of_what_fills_the_stores() {
        let (app, _state, _admin_repo) = test_app();
        for (path, body, limit) in [
            ("accounts/register/start", r#"{"handle":"nobody"}"#, 10),
            ("accounts/login/start", r#"{"handle":"nobody"}"#, 20),
            ("links", r#"{"url":"https://example.org/doc"}"#, 30),
            (
                "rooms/rotate",
                r#"{"room_id":"ahJ2bG3","host_token":""}"#,
                20,
            ),
        ] {
            let mut passed = 0;
            for network in 0..300 {
                let req = Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/{path}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::ORIGIN, "https://iced.cloud")
                    .header("x-forwarded-for", format!("2001:db8:1:{network:x}::1"))
                    .extension(ConnectInfo("127.0.0.1:4000".parse::<SocketAddr>().unwrap()))
                    .body(Body::from(body))
                    .unwrap();
                let status = app.clone().oneshot(req).await.unwrap().status();
                passed += usize::from(status != StatusCode::TOO_MANY_REQUESTS);
            }
            assert_eq!(passed, limit * iced_core::IPV6_SITE_SHARES, "{path}");
        }
    }

    /// Account sessions stay for a week, so the limit per minute alone lets one address pile them up.
    #[tokio::test]
    async fn one_address_gets_a_limited_number_of_account_sessions_per_day() {
        let (_app, state, _admin_repo) = test_app();
        let limiter = state.rooms.rate_limiter();
        let ip: std::net::IpAddr = "198.51.100.42".parse().unwrap();
        for _ in 0..crate::accounts::ACCOUNT_SESSIONS_PER_DAY {
            let scope = "acct_session_ip_24h";
            let day = limiter.check_client_window(scope, ip, u64::MAX / 8, 86_400);
            day.await.unwrap();
        }
        let request = r#"{"handle":"nobody"}"#;
        let register = serde_json::from_str(request).unwrap();
        let login = serde_json::from_str(request).unwrap();
        for refused in [
            state.accounts.register_start(register, ip).await.err(),
            state.accounts.login_start(login, ip).await.err(),
        ] {
            assert_eq!(refused.unwrap().code, iced_common::ErrorCode::RateLimited);
        }
    }

    #[tokio::test]
    async fn one_client_cannot_open_signaling_sockets_without_end() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (app, _state, _admin_repo) = test_app();
        let addr = serve(app).await;

        let open = || async {
            let mut socket = tokio::net::TcpStream::connect(addr).await.unwrap();
            let request = "GET /api/v1/signaling HTTP/1.1\r\nHost: localhost\r\n\
                Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
                Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
            socket.write_all(request.as_bytes()).await.unwrap();
            let mut status = [0u8; 12];
            socket.read_exact(&mut status).await.unwrap();
            (String::from_utf8_lossy(&status[9..]).into_owned(), socket)
        };
        let mut held = Vec::new();
        for _ in 0..128 {
            let (status, socket) = open().await;
            assert_eq!(status, "101");
            held.push(socket);
        }
        assert_eq!(open().await.0, "429");

        held.clear();
        for _ in 0..50 {
            tokio::time::sleep(Duration::from_millis(20)).await;
            if open().await.0 == "101" {
                return;
            }
        }
        panic!("closed sockets must free their places");
    }

    async fn serve(app: axum::Router) -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let service = app.into_make_service_with_connect_info::<SocketAddr>();
        tokio::spawn(async move { axum::serve(listener, service).await });
        addr
    }

    /// Address of the clients behind `open_websocket`. Another test uses up the limit of 127.0.0.1.
    const WS_CLIENT: &str = "198.51.100.77";

    async fn upgrade_websocket(addr: SocketAddr, path: &str) -> tokio::net::TcpStream {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut socket = tokio::net::TcpStream::connect(addr).await.unwrap();
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: {WS_CLIENT}\r\n\
             Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        );
        socket.write_all(request.as_bytes()).await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(socket.read_u8().await.unwrap());
        }
        assert!(head.starts_with(b"HTTP/1.1 101"));
        socket
    }

    /// Open a WebSocket and send its first message.
    async fn open_websocket(
        addr: SocketAddr,
        path: &str,
        hello: serde_json::Value,
    ) -> tokio::net::TcpStream {
        let mut socket = upgrade_websocket(addr, path).await;
        send_text(&mut socket, hello).await;
        socket
    }

    /// Like a browser: answer the Ping of the relay, then send the first message.
    async fn open_relay(addr: SocketAddr, hello: serde_json::Value) -> tokio::net::TcpStream {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut socket = upgrade_websocket(addr, "/api/v1/relay").await;
        assert_eq!(socket.read_u16().await.unwrap(), 0x8900);
        socket.write_all(&[0x8a, 0x80, 0, 0, 0, 0]).await.unwrap();
        send_text(&mut socket, hello).await;
        socket
    }

    /// Send one text frame of 126 bytes or more, with a mask of zeros.
    async fn send_text(socket: &mut tokio::net::TcpStream, message: serde_json::Value) {
        use tokio::io::AsyncWriteExt;
        let text = format!("{:<126}", message.to_string());
        let mut frame = vec![0x81, 0x80 | 126];
        frame.extend((text.len() as u16).to_be_bytes());
        frame.extend([0; 4]);
        frame.extend(text.as_bytes());
        socket.write_all(&frame).await.unwrap();
    }

    #[tokio::test]
    async fn shutdown_releases_slots_but_keeps_a_connecting_peer_on_the_roster() {
        use tokio::io::AsyncReadExt;
        let (app, state, _) = test_app();
        let addr = serve(app).await;
        let ip = WS_CLIENT.parse().unwrap();
        let room = state
            .rooms
            .create_room(
                iced_rooms::CreateRoomRequest {
                    connection_mode: iced_common::ConnectionMode::LocalNetworkOnly,
                    explicit_relay_consent: false,
                    ttl_seconds: None,
                },
                ip,
            )
            .await
            .unwrap();
        let uid = state.rooms.resolve_room_uid(&room.room_id).await.unwrap();
        let connect = |hello| open_websocket(addr, "/api/v1/signaling", hello);
        let mut host = connect(serde_json::json!({
            "type": "auth_host", "room_id": room.room_id, "host_token": room.host_token,
        }))
        .await;
        host.read_u8().await.unwrap();
        let join = || async {
            let admission = state
                .rooms
                .request_admission(&room.room_id, ip, "Firefox".into(), "Linux".into())
                .await
                .unwrap();
            let mut socket = connect(serde_json::json!({
                "type": "auth_peer", "room_id": room.room_id, "admission_token": admission.admission_token,
            })).await;
            socket.read_u8().await.unwrap();
            (socket, admission.peer_id)
        };
        let (_waiting, waiting_id) = join().await;
        let (mut connecting, connecting_id) = join().await;
        send_text(
            &mut host,
            serde_json::json!({
                "type": "host_auth_outcome", "peer_id": connecting_id, "authenticated": true
            }),
        )
        .await;
        send_text(
            &mut host,
            serde_json::json!({
                "type": "host_approve_peer", "peer_id": connecting_id
            }),
        )
        .await;
        async fn received(socket: &mut tokio::net::TcpStream, kind: &[u8]) {
            tokio::time::timeout(Duration::from_secs(2), async {
                let mut bytes = Vec::new();
                while !bytes.ends_with(kind) {
                    bytes.push(socket.read_u8().await.unwrap());
                }
            })
            .await
            .unwrap();
        }
        received(&mut connecting, b"peer_approved").await;
        send_text(
            &mut connecting,
            serde_json::json!({
                "type": "rtc_answer", "to_peer_id": room.host_peer_id, "sdp": "answer", "attempt_id": 1, "lane_id": 0
            }),
        )
        .await;
        received(&mut host, b"rtc_answer").await;
        let peers = iced_rooms::room_peers_zset_key(&uid);
        let data = iced_rooms::room_peer_data_hash_key(&uid);
        let live = |id| state.ephemeral.get_live_peer(&peers, &data, id);
        assert!(live(&waiting_id).await.unwrap().is_some());

        state.signaling_shutdown.send_replace(true);
        tokio::time::timeout(Duration::from_secs(3), state.signaling_shutdown.closed())
            .await
            .unwrap();
        assert!(live(&waiting_id).await.unwrap().is_none());
        assert!(live(&connecting_id).await.unwrap().is_some());
        assert!(state.rooms.get_host_lease(&uid).await.unwrap().is_none());
        let room = state.rooms.load_active_room_by_uid(&uid).await.unwrap();
        assert_eq!(
            room.reconnect_deadline,
            Some(state.clock.now() + chrono::Duration::minutes(10))
        );

        // A receiver on another replica can still be gathering candidates.
        let ice = iced_signaling::ClientSignal::RtcIceCandidate {
            to_peer_id: room.host_peer_id.clone(),
            candidate: serde_json::json!({"candidate": "late"}),
            attempt_id: 1,
            lane_id: 0,
            lane_incarnation: None,
        };
        state
            .signaling
            .handle_peer_signal(&uid, &connecting_id, ice)
            .await
            .unwrap();

        let answer = |lane| iced_signaling::ClientSignal::RtcAnswer {
            to_peer_id: room.host_peer_id.clone(),
            sdp: "answer".into(),
            attempt_id: 1,
            lane_id: lane,
            lane_incarnation: (lane != 0).then_some(1),
        };
        let send = |lane| {
            state
                .signaling
                .handle_peer_signal(&uid, &connecting_id, answer(lane))
        };
        send(1).await.unwrap();
        assert_eq!(
            send(0).await.unwrap_err().code,
            iced_common::ErrorCode::RoomUnavailable
        );
    }

    #[tokio::test]
    async fn a_receiver_cut_off_in_its_handshake_can_start_over_at_once() {
        use tokio::io::AsyncReadExt;
        let (app, state, _admin_repo) = test_app();
        let addr = serve(app).await;
        let ip = WS_CLIENT.parse().unwrap();
        let request = iced_rooms::CreateRoomRequest {
            connection_mode: iced_common::ConnectionMode::LocalNetworkOnly,
            explicit_relay_consent: false,
            ttl_seconds: None,
        };
        let room = state.rooms.create_room(request, ip).await.unwrap();
        let connect = |hello| open_websocket(addr, "/api/v1/signaling", hello);
        let auth_host = serde_json::json!({
            "type": "auth_host", "room_id": room.room_id, "host_token": room.host_token,
        });
        let mut host = connect(auth_host.clone()).await;
        host.read_u8().await.unwrap(); // Authenticated
        let admission = state
            .rooms
            .request_admission(&room.room_id, ip, "Firefox".into(), "Linux".into())
            .await
            .unwrap();
        let mut receiver = connect(serde_json::json!({
            "type": "auth_peer", "room_id": room.room_id, "admission_token": admission.admission_token,
        }))
        .await;
        send_text(
            &mut receiver,
            serde_json::json!({ "type": "crypto_client_hello", "payload": "hello" }),
        )
        .await;
        tokio::time::sleep(Duration::from_millis(200)).await;

        // The page of the host connects again. The next lease check is 15 seconds away.
        let _host = connect(auth_host).await;
        tokio::time::timeout(
            Duration::from_secs(5),
            receiver.read_to_end(&mut Vec::new()),
        )
        .await
        .expect("the server closes the socket")
        .unwrap();
    }

    #[tokio::test]
    async fn closing_an_unused_relay_socket_is_not_a_refusal() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (app, state, _) = test_app();
        let addr = serve(app).await;
        for (opcode, count) in [(0x88, 0), (0x82, 1)] {
            let mut socket = upgrade_websocket(addr, "/api/v1/relay").await;
            socket.write_all(&[opcode, 0x80, 0, 0, 0, 0]).await.unwrap();
            tokio::time::timeout(Duration::from_secs(2), socket.read_to_end(&mut Vec::new()))
                .await
                .unwrap()
                .unwrap();
            let metrics = state.metrics.render_prometheus(&Default::default(), 0);
            assert!(metrics.contains(&format!(
                "iced_relay_refusals_total{{reason=\"hello_required\"}} {count}\n"
            )));
        }
    }

    #[tokio::test]
    async fn relay_metrics_count_pairs_and_forwarded_binary_payloads() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let _serial = relay::PAIR_TESTS.lock().await;
        let (app, state, _admin_repo) = test_app();
        let addr = serve(app).await;
        let join = |hello| open_relay(addr, hello);
        let metrics = || state.metrics.render_prometheus(&Default::default(), 0);
        let mut bad = join(serde_json::json!({"role":"peer","ticket":"private","n":1})).await;
        bad.read_u8().await.unwrap();
        let room = state
            .rooms
            .create_room(
                iced_rooms::CreateRoomRequest {
                    connection_mode: iced_common::ConnectionMode::AutomaticDirect,
                    explicit_relay_consent: true,
                    ttl_seconds: None,
                },
                addr.ip(),
            )
            .await
            .unwrap();
        let ticket = "ab".repeat(32);
        let mut host = join(serde_json::json!({
            "role":"host", "room_id":room.room_id, "host_token":room.host_token, "ticket":ticket,
            "early":false, "n":1,
        }))
        .await;
        let mut peer = join(serde_json::json!({"role":"peer", "ticket":ticket, "n":1})).await;
        for socket in [&mut host, &mut peer] {
            socket.read_exact(&mut [0; 23]).await.unwrap();
        }
        assert!(metrics().contains("iced_relay_open_pairs 1\n"));
        host.write_all(&[0x82, 0x83, 0, 0, 0, 0, 1, 2, 3])
            .await
            .unwrap();
        peer.read_exact(&mut [0; 5]).await.unwrap();
        send_text(&mut peer, serde_json::json!({})).await;
        tokio::time::timeout(Duration::from_secs(2), host.read_to_end(&mut Vec::new()))
            .await
            .unwrap()
            .unwrap();
        let body = metrics();
        assert!(body.contains("iced_relay_open_pairs 0\n"));
        assert!(body.contains("iced_relay_forwarded_bytes_total 3\n"));
        assert!(body.contains("iced_relay_refusals_total{reason=\"bad_ticket\"} 1\n"));
        assert!(body.contains("iced_relay_ended_pairs_total{cause=\"unexpected_frame\"} 1\n"));
        assert!(
            !body.contains(&ticket) && !body.contains(&room.room_id) && !body.contains(WS_CLIENT)
        );
    }

    #[tokio::test]
    async fn a_relay_pair_does_not_outlive_its_room() {
        use tokio::io::AsyncReadExt;
        let _serial = relay::PAIR_TESTS.lock().await;
        let (app, state, _admin_repo) = test_app();
        let addr = serve(app).await;
        let join = |hello| open_relay(addr, hello);
        let mut rooms = Vec::new();
        for ticket in ["ab".repeat(32), "cd".repeat(32)] {
            let room = state
                .rooms
                .create_room(
                    iced_rooms::CreateRoomRequest {
                        connection_mode: iced_common::ConnectionMode::AutomaticDirect,
                        explicit_relay_consent: true,
                        ttl_seconds: None,
                    },
                    addr.ip(),
                )
                .await
                .unwrap();
            let uid = state.rooms.resolve_room_uid(&room.room_id).await.unwrap();
            let host = join(serde_json::json!({
                "role": "host", "room_id": room.room_id, "host_token": room.host_token, "ticket": ticket,
                "early": false, "n": 1,
            }))
            .await;
            rooms.push((iced_rooms::room_state_key(&uid), ticket, host));
        }
        // Both hosts are verified and wait
        tokio::time::sleep(Duration::from_millis(200)).await;
        let (closed_key, ticket, _host) = rooms.pop().unwrap();
        state.ephemeral.del(&closed_key).await.unwrap();
        let mut late = join(serde_json::json!({ "role": "peer", "ticket": ticket, "n": 2 })).await;
        let mut answer = [0u8; 24];
        late.read_exact(&mut answer).await.unwrap();
        assert_eq!(&answer[2..], br#"{"error":"unauthorized"#);

        let (open_key, ticket, _host) = rooms.pop().unwrap();
        let mut paired =
            join(serde_json::json!({ "role": "peer", "ticket": ticket, "n": 2 })).await;
        let mut answer = [0u8; 23];
        paired.read_exact(&mut answer).await.unwrap();
        assert_eq!(&answer[2..], br#"{"paired":true,"n":2}"#);
        relay::end_pairs_of_finished_rooms(&state.rooms).await;
        assert!(
            tokio::time::timeout(Duration::from_millis(200), paired.read_u8())
                .await
                .is_err(),
            "a pair of an open room stays"
        );
        // The closing message got lost
        state.ephemeral.del(&open_key).await.unwrap();
        relay::end_pairs_of_finished_rooms(&state.rooms).await;
        tokio::time::timeout(Duration::from_secs(2), paired.read_to_end(&mut Vec::new()))
            .await
            .expect("the pair ends with its room")
            .unwrap();
    }

    #[tokio::test]
    async fn security_headers_messenger_preview_and_full_link_flow() {
        let (app, _state, _admin_repo) = test_app();

        // 1. Create a one-time link
        let create_req = with_peer(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/links")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ORIGIN, "https://iced.cloud")
                .body(Body::from(
                    serde_json::json!({
                        "url": "https://example.org/doc?utm_source=x&v=9",
                        "max_opens": 1
                    })
                    .to_string(),
                ))
                .unwrap(),
        );
        let resp = app.clone().oneshot(create_req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        assert_eq!(
            resp.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
            "nosniff"
        );
        assert_eq!(
            resp.headers().get(header::REFERRER_POLICY).unwrap(),
            "no-referrer"
        );
        assert!(resp
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("'wasm-unsafe-eval'"));

        let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let created: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        let link_id = created["id"].as_str().unwrap().to_string();
        assert_eq!(created["cleaned_url"], "https://example.org/doc?v=9");

        // 2. Messenger preview GET /l and HEAD /l return generic shell and NEVER consume the open!
        for method in [Method::GET, Method::HEAD] {
            let preview_req = with_peer(
                Request::builder()
                    .method(method)
                    .uri("/l")
                    .header(header::USER_AGENT, "TelegramBot (like TwitterBot)")
                    .body(Body::empty())
                    .unwrap(),
            );
            let p_resp = app.clone().oneshot(preview_req).await.unwrap();
            assert_eq!(p_resp.status(), StatusCode::OK);
            let p_text =
                String::from_utf8_lossy(&p_resp.into_body().collect().await.unwrap().to_bytes())
                    .to_string();
            assert!(!p_text.contains("example.org"));
        }

        // 3. Cross-origin state-changing request from evil origin is blocked
        let evil_req = with_peer(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/links")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ORIGIN, "https://evil.example")
                .body(Body::from(r#"{"url":"https://example.org"}"#))
                .unwrap(),
        );
        let evil_resp = app.clone().oneshot(evil_req).await.unwrap();
        assert_eq!(evil_resp.status(), StatusCode::FORBIDDEN);

        // 4. Request PoW challenge, solve, and resolve once -> succeeds; second resolve -> melted (404)!
        let ch_req = with_peer(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/links/challenge")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::USER_AGENT, "Mozilla/5.0 (Linux) Firefox/131.0")
                .body(Body::from(
                    serde_json::json!({ "id": link_id, "client_session": "cs1" }).to_string(),
                ))
                .unwrap(),
        );
        let ch_resp = app.clone().oneshot(ch_req).await.unwrap();
        assert_eq!(ch_resp.status(), StatusCode::OK);
        let ch: PowChallenge =
            serde_json::from_slice(&ch_resp.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        let sol = solve_pow(&ch);

        let resolve_req = with_peer(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/links/resolve")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::USER_AGENT, "Mozilla/5.0 (Linux) Firefox/131.0")
                .body(Body::from(
                    serde_json::json!({
                        "id": link_id,
                        "pow": sol,
                        "client_session": "cs1",
                        "referrer": "https://news.ycombinator.com/item?id=1",
                        "attribution": { "source": "hn" }
                    })
                    .to_string(),
                ))
                .unwrap(),
        );
        let r_resp = app.clone().oneshot(resolve_req).await.unwrap();
        assert_eq!(r_resp.status(), StatusCode::OK);
        let resolved: serde_json::Value =
            serde_json::from_slice(&r_resp.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(resolved["destination_url"], "https://example.org/doc?v=9");
    }

    #[tokio::test]
    async fn admin_setup_hidden_hash_login_filter_sanitize_moderate_and_delete_flow() {
        let (app, _state, admin_repo) = test_app();

        // 1. Setup status is initially false
        let st_resp = app
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/admin/setup/status")
                    .body(Body::empty())
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(st_resp.status(), StatusCode::OK);
        let st_json: serde_json::Value =
            serde_json::from_slice(&st_resp.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(st_json["initialized"], false);

        // 2. Weak password rejected
        let weak_resp = app
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/admin/setup")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::ORIGIN, "https://iced.cloud")
                    .body(Body::from(
                        r#"{"password":"weak","password_confirm":"weak"}"#,
                    ))
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(weak_resp.status(), StatusCode::BAD_REQUEST);

        // 3. Strong password succeeds once and returns secret 32-char Base58 hash
        let setup_resp = app
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/admin/setup")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::ORIGIN, "https://iced.cloud")
                    .body(Body::from(
                        r#"{"password":"SuperStrong#Admin2026","password_confirm":"SuperStrong#Admin2026"}"#,
                    ))
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(setup_resp.status(), StatusCode::CREATED);
        let setup_json: serde_json::Value =
            serde_json::from_slice(&setup_resp.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        let url_hash = setup_json["url_hash"].as_str().unwrap().to_string();
        assert_eq!(url_hash.len(), 32);
        assert_eq!(setup_json["admin_path"], format!("/{url_hash}/admin"));

        // 4. Second setup attempt is permanently locked (404 Not Found)
        let setup2 = app
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/admin/setup")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::ORIGIN, "https://iced.cloud")
                    .body(Body::from(
                        r#"{"password":"OtherStrong#Admin2026","password_confirm":"OtherStrong#Admin2026"}"#,
                    ))
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(setup2.status(), StatusCode::NOT_FOUND);

        // 5. Wrong hidden hash returns uniform 404
        let wrong_hash = app
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/admin/11111111111111111111111111111111/me")
                    .body(Body::empty())
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(wrong_hash.status(), StatusCode::NOT_FOUND);

        // 6. Login with right hash + strong password -> sets HttpOnly cookie & CSRF token
        let login_resp = app
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/admin/{url_hash}/login"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::ORIGIN, "https://iced.cloud")
                    .body(Body::from(r#"{"password":"SuperStrong#Admin2026"}"#))
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(login_resp.status(), StatusCode::OK);
        let set_cookie = login_resp
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let cookie_pair = set_cookie.split(';').next().unwrap().to_string();
        let login_json: serde_json::Value =
            serde_json::from_slice(&login_resp.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        let csrf = login_json["csrf_token"].as_str().unwrap().to_string();

        // The cookie alone must not be enough to change settings
        let no_csrf_resp = app
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .method(Method::PUT)
                    .uri(format!("/api/v1/admin/{url_hash}/settings/pow"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::ORIGIN, "https://iced.cloud")
                    .header(header::COOKIE, &cookie_pair)
                    .body(Body::from(
                        serde_json::to_string(&iced_storage::DynamicPowSettings::testing_default(
                            8,
                        ))
                        .unwrap(),
                    ))
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(no_csrf_resp.status(), StatusCode::FORBIDDEN);

        // 7. Dynamic zero-restart PoW & link lifetime settings from admin panel:
        //    First verify out-of-range link lifetime (0 days) is rejected with 400
        let invalid_days_resp = app
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .method(Method::PUT)
                    .uri(format!("/api/v1/admin/{url_hash}/settings/pow"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::ORIGIN, "https://iced.cloud")
                    .header(header::COOKIE, &cookie_pair)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(
                        serde_json::json!({
                            "create_link_pow_enabled": true,
                            "create_link_pow_difficulty": 8,
                            "abuse_report_pow_enabled": true,
                            "abuse_report_pow_difficulty": 8,
                            "resolve_link_pow_difficulty": 8,
                            "anonymous_link_lifetime_days": 0,
                            "registered_link_lifetime_days": 31
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(invalid_days_resp.status(), StatusCode::BAD_REQUEST);

        //    Now enable create-link PoW + set anonymous link lifetime to 7 days live (zero restart)
        let enable_pow_resp = app
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .method(Method::PUT)
                    .uri(format!("/api/v1/admin/{url_hash}/settings/pow"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::ORIGIN, "https://iced.cloud")
                    .header(header::COOKIE, &cookie_pair)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(
                        serde_json::json!({
                            "create_link_pow_enabled": true,
                            "create_link_pow_difficulty": 8,
                            "abuse_report_pow_enabled": true,
                            "abuse_report_pow_difficulty": 8,
                            "resolve_link_pow_difficulty": 8,
                            "anonymous_link_lifetime_days": 7,
                            "registered_link_lifetime_days": 90
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(enable_pow_resp.status(), StatusCode::OK);
        let updated_settings_json: serde_json::Value = serde_json::from_slice(
            &enable_pow_resp
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes(),
        )
        .unwrap();
        assert_eq!(updated_settings_json["anonymous_link_lifetime_days"], 7);
        assert_eq!(updated_settings_json["registered_link_lifetime_days"], 90);

        // Creating a link without PoW must now fail with 400 POW_INVALID!
        let missing_pow_create = app
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/links")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::ORIGIN, "https://iced.cloud")
                    .body(Body::from(r#"{"url":"https://example.org/target"}"#))
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(missing_pow_create.status(), StatusCode::BAD_REQUEST);

        // Solve create-link PoW challenge and create the link cleanly
        let create_ch_resp = app
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/links/create-challenge")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::ORIGIN, "https://iced.cloud")
                    .body(Body::from(r#"{"client_session":"create-sess-1"}"#))
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(create_ch_resp.status(), StatusCode::OK);
        let create_ch_json: serde_json::Value = serde_json::from_slice(
            &create_ch_resp
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes(),
        )
        .unwrap();
        assert_eq!(create_ch_json["required"], true);
        let create_ch: PowChallenge =
            serde_json::from_value(create_ch_json["challenge"].clone()).unwrap();
        let create_sol = solve_pow(&create_ch);

        let create_resp = app
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/links")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::ORIGIN, "https://iced.cloud")
                    .body(Body::from(
                        serde_json::json!({
                            "url": "https://example.org/target",
                            "client_session": "create-sess-1",
                            "pow": create_sol
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(create_resp.status(), StatusCode::CREATED);
        let created: serde_json::Value =
            serde_json::from_slice(&create_resp.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        let link_id = created["id"].as_str().unwrap().to_string();
        let created_exp: chrono::DateTime<chrono::Utc> =
            serde_json::from_value(created["max_expires_at"].clone()).unwrap();
        let lifetime_hours = (created_exp - chrono::Utc::now()).num_hours();
        assert!(
            (167..=169).contains(&lifetime_hours),
            "expected ~7 days (168h) live lifetime, got {lifetime_hours}h"
        );

        // Oversized abuse report (>500 chars) rejected with 400
        let oversized_abuse = app
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/abuse/report")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::ORIGIN, "https://iced.cloud")
                    .body(Body::from(
                        serde_json::json!({
                            "resource_id": link_id,
                            "resource_type": "link",
                            "category": "phishing",
                            "details": "x".repeat(501)
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(oversized_abuse.status(), StatusCode::BAD_REQUEST);

        // Seed 2 reports for the SAME link_id (one long >140 chars) -> must collapse into 1 group with details_truncated=true!
        let rep_id_1 = uuid::Uuid::new_v4();
        let rep_id_2 = uuid::Uuid::new_v4();
        admin_repo
            .seed_report_with_reporter(
                iced_storage::AbuseReportRecord {
                    id: rep_id_1,
                    resource_id: link_id.clone(),
                    resource_type: "link".into(),
                    category: "phishing".into(),
                    details: "Suspicious login clone ".repeat(10),
                    status: "open".into(),
                    moderator_notes: String::new(),
                    created_at: Utc::now(),
                    updated_at: Utc::now(),
                    link_status: Some("active".into()),
                    link_reputation_verdict: Some("safe".into()),
                },
                "ip-hash-a",
            )
            .await;
        admin_repo
            .seed_report_with_reporter(
                iced_storage::AbuseReportRecord {
                    id: rep_id_2,
                    resource_id: link_id.clone(),
                    resource_type: "link".into(),
                    category: "malware".into(),
                    details: "Second independent report".into(),
                    status: "open".into(),
                    moderator_notes: String::new(),
                    created_at: Utc::now(),
                    updated_at: Utc::now(),
                    link_status: Some("active".into()),
                    link_reputation_verdict: Some("safe".into()),
                },
                "ip-hash-b",
            )
            .await;

        // 8. Invalid filter rejected (400), valid filter returns 1 grouped resource with 2 reports & truncated preview
        let bad_filter = app
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/admin/{url_hash}/abuse?status=invalid_val"))
                    .header(header::COOKIE, &cookie_pair)
                    .body(Body::empty())
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(bad_filter.status(), StatusCode::BAD_REQUEST);

        let list_resp = app
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!(
                        "/api/v1/admin/{url_hash}/abuse?status=open&category=phishing&resource_type=link"
                    ))
                    .header(header::COOKIE, &cookie_pair)
                    .body(Body::empty())
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(list_resp.status(), StatusCode::OK);
        let list_json: serde_json::Value =
            serde_json::from_slice(&list_resp.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(list_json["total"], 1);
        assert_eq!(list_json["groups"][0]["total_reports"], 2);
        assert_eq!(list_json["groups"][0]["unique_reporters"], 2);
        assert_eq!(list_json["groups"][0]["details_truncated"], true);

        // Expand resource reports endpoint returns both individual reports
        let expand_resp = app
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!(
                        "/api/v1/admin/{url_hash}/abuse/resources/link/{link_id}/reports"
                    ))
                    .header(header::COOKIE, &cookie_pair)
                    .body(Body::empty())
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(expand_resp.status(), StatusCode::OK);
        let expand_json: serde_json::Value =
            serde_json::from_slice(&expand_resp.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(expand_json["total"], 2);

        // 9. Transactional resource moderation blocks link + cascades actioned to all open reports with sanitized note
        let mod_resp = app
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!(
                        "/api/v1/admin/{url_hash}/abuse/resources/link/{link_id}/moderate"
                    ))
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::ORIGIN, "https://iced.cloud")
                    .header(header::COOKIE, &cookie_pair)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(
                        serde_json::json!({
                            "action": "block_link",
                            "moderator_notes": "=CMD <script>alert(1)</script> Confirmed phishing"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(mod_resp.status(), StatusCode::OK);
        let mod_json: serde_json::Value =
            serde_json::from_slice(&mod_resp.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(mod_json["updated_reports"], 2);
        assert_eq!(mod_json["link_status"], "blocked_malicious");

        // 10. DELETE individual report & bulk delete remaining resource reports
        let del_resp = app
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .method(Method::DELETE)
                    .uri(format!("/api/v1/admin/{url_hash}/abuse/{rep_id_1}"))
                    .header(header::ORIGIN, "https://iced.cloud")
                    .header(header::COOKIE, &cookie_pair)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(del_resp.status(), StatusCode::OK);

        let del_all_resp = app
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .method(Method::DELETE)
                    .uri(format!(
                        "/api/v1/admin/{url_hash}/abuse/resources/link/{link_id}/reports"
                    ))
                    .header(header::ORIGIN, "https://iced.cloud")
                    .header(header::COOKIE, &cookie_pair)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(del_all_resp.status(), StatusCode::OK);
        let del_all_json: serde_json::Value =
            serde_json::from_slice(&del_all_resp.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(del_all_json["deleted_count"], 1);
    }

    #[tokio::test]
    async fn multi_replica_pow_sync_leader_lock_and_prometheus_metrics() {
        // Its bus reconnects, which ends pairs of rooms that this test does not know
        let _serial = relay::PAIR_TESTS.lock().await;
        let clock = Arc::new(FixedClock::new(Utc::now()));
        let link_repo = Arc::new(MemoryLinkRepository::new());
        let acct_repo = Arc::new(MemoryAccountRepository::new());
        let admin_repo = Arc::new(MemoryAdminRepository::new());
        let ephemeral = Arc::new(MemoryEphemeralStore::new(clock.clone()));
        let bus = Arc::new(MemoryClusterBus::new());
        let geoip = Arc::new(TestGeoIpProvider::new());
        let ip_intel = Arc::new(TestIpIntelligence::default());

        let make_replica = |node_id: &str, metrics_token: Option<&str>| {
            let mut cfg = AppConfig::for_testing();
            cfg.node_id = node_id.to_string();
            cfg.metrics_bearer_token = metrics_token.map(iced_common::SecretString::new);
            let cfg = Arc::new(cfg);
            let rep = Arc::new(ReputationEngine::new(
                vec![Arc::new(LocalDenylistProvider::default())],
                ephemeral.clone(),
                true,
            ));
            let pow = Arc::new(RuntimePowSettings::new(
                iced_storage::DynamicPowSettings::testing_default(cfg.pow_base_difficulty),
            ));
            AppState::assemble_with_bus(
                cfg,
                clock.clone(),
                link_repo.clone(),
                acct_repo.clone(),
                admin_repo.clone(),
                ephemeral.clone(),
                bus.clone(),
                geoip.clone(),
                ip_intel.clone(),
                rep,
                pow,
            )
            .unwrap()
        };

        let api_a = make_replica("api-a", Some("secret-scrape-token"));
        let api_b = make_replica("api-b", None);
        let api_c = make_replica("api-c", None);
        api_a.start_cluster_workers().await.unwrap();
        api_b.start_cluster_workers().await.unwrap();
        api_c.start_cluster_workers().await.unwrap();

        // 1. Update PoW & lifetime settings on API C -> API A and API B converge immediately via Pub/Sub!
        let mut next = api_c.admin_panel.get_pow_settings();
        next.create_link_pow_enabled = true;
        next.create_link_pow_difficulty = 12;
        next.anonymous_link_lifetime_days = 14;
        api_c.admin_panel.update_pow_settings(next).await.unwrap();

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            api_a.pow_settings.snapshot().anonymous_link_lifetime_days,
            14
        );
        assert_eq!(api_b.pow_settings.snapshot().create_link_pow_difficulty, 12);
        assert_eq!(api_a.pow_settings.version(), api_c.pow_settings.version());

        // 2. Monotonic version guard prevents a stale version from rolling back newer settings
        let mut stale = next;
        stale.anonymous_link_lifetime_days = 1;
        assert!(!api_a.pow_settings.update_if_newer(stale, 0));
        assert_eq!(
            api_a.pow_settings.snapshot().anonymous_link_lifetime_days,
            14
        );

        // 3. Chaos: write a newer version straight to DB (bypassing Pub/Sub), trigger Pub/Sub reconnect -> self-heals!
        let mut next2 = next;
        next2.registered_link_lifetime_days = 120;
        let v2 = admin_repo.save_pow_settings_versioned(next2).await.unwrap();
        assert!(v2 > api_a.pow_settings.version());
        bus.trigger_reconnect_resync();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            api_a.pow_settings.snapshot().registered_link_lifetime_days,
            120
        );
        assert_eq!(
            api_b.pow_settings.snapshot().registered_link_lifetime_days,
            120
        );

        // 4. Cleanup leader lock: if held by another node, replica skips; once released, replica runs cleanly!
        assert!(ephemeral
            .set_nx_ex(CLEANUP_LEADER_LOCK_KEY, "other-node:xyz", 55)
            .await
            .unwrap());
        assert!(!api_a.run_cleanup_cycle_as_leader(1).await);
        ephemeral.del(CLEANUP_LEADER_LOCK_KEY).await.unwrap();
        assert!(api_a.run_cleanup_cycle_as_leader(1).await);
        // Lock was released after cycle completed
        assert!(ephemeral
            .get(CLEANUP_LEADER_LOCK_KEY)
            .await
            .unwrap()
            .is_none());

        // 5. Prometheus /metrics endpoint enforces Bearer auth and outputs clean exposition without PII
        let app_a = routes::build_router(api_a.clone());
        let unauth = app_a
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .method(Method::GET)
                    .uri("/metrics")
                    .body(Body::empty())
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        // Hit /healthz once so HTTP histogram/counter increments
        let _ = app_a
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .method(Method::GET)
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            ))
            .await
            .unwrap();

        let authed = app_a
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .method(Method::GET)
                    .uri("/metrics")
                    .header(header::AUTHORIZATION, "Bearer secret-scrape-token")
                    .body(Body::empty())
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(authed.status(), StatusCode::OK);
        let body = String::from_utf8_lossy(&authed.into_body().collect().await.unwrap().to_bytes())
            .to_string();
        assert!(body.contains("iced_http_requests_total{status_class=\"2xx\"}"));
        assert!(body.contains("iced_signaling_relays_total{path=\"cross_replica\"}"));
        assert!(body.contains("iced_pow_settings_sync_total{source=\"pubsub\"} 1"));
        assert!(body.contains("iced_cleanup_leader_total{outcome=\"acquired\"} 1"));
        assert!(body.contains("iced_cleanup_leader_total{outcome=\"skipped\"} 1"));
    }

    #[tokio::test]
    async fn production_admin_setup_requires_valid_setup_token() {
        let make_router = |cfg: AppConfig| {
            let config = Arc::new(cfg);
            let clock = Arc::new(FixedClock::new(Utc::now()));
            let ephemeral = Arc::new(MemoryEphemeralStore::new(clock.clone()));
            let state = AppState::assemble(
                config.clone(),
                clock,
                Arc::new(MemoryLinkRepository::new()),
                Arc::new(MemoryAccountRepository::new()),
                Arc::new(MemoryAdminRepository::new()),
                ephemeral.clone(),
                Arc::new(TestGeoIpProvider::new()),
                Arc::new(TestIpIntelligence::default()),
                Arc::new(ReputationEngine::new(
                    vec![Arc::new(LocalDenylistProvider::default())],
                    ephemeral,
                    true,
                )),
                Arc::new(RuntimePowSettings::new(
                    iced_storage::DynamicPowSettings::testing_default(config.pow_base_difficulty),
                )),
            )
            .unwrap();
            routes::build_router(state)
        };

        // 1. Unconfigured production instance rejects setup (403 Forbidden) so no external client can hijack it
        let mut cfg_no_tok = AppConfig::for_testing();
        cfg_no_tok.production_mode = true;
        cfg_no_tok.admin_setup_token = None;
        let app_locked = make_router(cfg_no_tok);
        let resp_forbidden = app_locked
            .oneshot(with_peer(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/admin/setup")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::ORIGIN, "https://iced.cloud")
                    .body(Body::from(
                        serde_json::json!({
                            "password": "Str0ng!AdminPassword99",
                            "password_confirm": "Str0ng!AdminPassword99"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(resp_forbidden.status(), StatusCode::FORBIDDEN);

        // 2. Production instance WITH ICED_ADMIN_SETUP_TOKEN rejects missing/wrong token (401) and accepts exact match (201)
        let mut cfg_with_tok = AppConfig::for_testing();
        cfg_with_tok.production_mode = true;
        cfg_with_tok.admin_setup_token =
            Some(iced_common::SecretString::new("deploy-secret-token-xyz"));
        let app_tok = make_router(cfg_with_tok);

        let resp_wrong = app_tok
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/admin/setup")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::ORIGIN, "https://iced.cloud")
                    .body(Body::from(
                        serde_json::json!({
                            "password": "Str0ng!AdminPassword99",
                            "password_confirm": "Str0ng!AdminPassword99",
                            "setup_token": "wrong-token"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(resp_wrong.status(), StatusCode::UNAUTHORIZED);

        let resp_ok = app_tok
            .oneshot(with_peer(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/admin/setup")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::ORIGIN, "https://iced.cloud")
                    .body(Body::from(
                        serde_json::json!({
                            "password": "Str0ng!AdminPassword99",
                            "password_confirm": "Str0ng!AdminPassword99",
                            "setup_token": "deploy-secret-token-xyz"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(resp_ok.status(), StatusCode::CREATED);
    }
}
