use axum::serve::ListenerExt;
use iced_api::{routes::build_router, AppState};
use iced_core::{AppConfig, SystemClock};
use iced_geoip::{CompositeIpIntelligence, MaxMindGeoIpProvider};
use iced_reputation::{
    GoogleSafeBrowsingProvider, GoogleWebRiskProvider, HeuristicProvider, PhishTankProvider,
    RdapClient, ReputationEngine, ThreatFeedStore, UrlHausProvider, VirusTotalProvider,
};
use iced_storage::{
    AdminRepository, ClusterBus, DynamicPowSettings, EphemeralStore, MemoryClusterBus,
    MemoryEphemeralStore, PgAccountRepository, PgAdminRepository, PgDomainReputationStore,
    PgLinkRepository, RuntimePowSettings, ValkeyClusterBus, ValkeyEphemeralStore,
};
use sqlx::postgres::PgPoolOptions;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Structured privacy-preserving JSON logging (zero sensitive fields logged)
    tracing_subscriber::registry()
        .with(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .with(tracing_subscriber::fmt::layer().json())
        .init();

    let config = Arc::new(AppConfig::from_env()?);
    let clock: Arc<dyn iced_core::Clock> = Arc::new(SystemClock);

    tracing::info!(
        bind_addr = %config.bind_addr,
        node_id = %config.node_id,
        production_mode = config.production_mode,
        "Starting iced.cloud backend"
    );

    // 1. Connect PostgreSQL & run SQLx migrations
    let pool = PgPoolOptions::new()
        .max_connections(config.pg_max_connections)
        .acquire_timeout(Duration::from_secs(5))
        .connect(config.database_url.expose())
        .await?;

    sqlx::migrate!("../../migrations").run(&pool).await?;

    let link_repo = Arc::new(PgLinkRepository::new(pool.clone()));
    let account_repo = Arc::new(PgAccountRepository::new(pool.clone()));
    let admin_repo = Arc::new(PgAdminRepository::new(pool.clone()));
    let domain_rep_store = Arc::new(PgDomainReputationStore::new(pool.clone()));

    // 2. Connect Valkey ephemeral store + Valkey Pub/Sub cluster bus (or in-memory fallback in dev mode)
    let (ephemeral, cluster_bus): (Arc<dyn EphemeralStore>, Arc<dyn ClusterBus>) =
        match &config.valkey_url {
            Some(url) => (
                Arc::new(ValkeyEphemeralStore::connect(url.expose()).await?),
                Arc::new(ValkeyClusterBus::connect(url.expose()).await?),
            ),
            None if !config.production_mode => {
                tracing::warn!(
                "VALKEY_URL not set; using in-memory ephemeral store & cluster bus (dev mode only)"
            );
                let store = Arc::new(MemoryEphemeralStore::new(clock.clone()));
                let sweeper = store.clone();
                tokio::spawn(async move {
                    loop {
                        tokio::time::sleep(Duration::from_secs(60)).await;
                        sweeper.remove_expired().await;
                    }
                });
                (store, Arc::new(MemoryClusterBus::new()))
            }
            None => {
                return Err("VALKEY_URL is required in production mode".into());
            }
        };

    // 3. GeoIP & IP Intelligence (MaxMind MMDB + Tor Exit List)
    let geoip = Arc::new(MaxMindGeoIpProvider::from_path(
        config.geoip_country_db_path.as_deref(),
    ));
    let ip_intel = Arc::new(CompositeIpIntelligence::from_paths(
        config.geoip_anonymous_db_path.as_deref(),
        config.tor_exit_list_path.as_deref(),
    ));

    // 4. Multi-Layer URL Reputation Engine (Local Feeds + Heuristics + Optional External APIs)
    let feed_dir = config
        .reputation_feed_dir
        .as_ref()
        .map(std::path::PathBuf::from);
    let feed_store = Arc::new(ThreatFeedStore::from_dir(feed_dir));
    let initial_feed_stats = feed_store.stats();
    tracing::info!(
        loaded_files = initial_feed_stats.loaded_files,
        malware_urls = initial_feed_stats.malware_url_count,
        phishing_urls = initial_feed_stats.phishing_url_count,
        blocked_domains = initial_feed_stats.blocked_domain_count,
        "Initialized local threat-intelligence feed store"
    );

    let mut rep_builder = ReputationEngine::builder(ephemeral.clone())
        .with_feed_store(feed_store.clone())
        .with_local_provider(Arc::new(HeuristicProvider))
        .with_domain_store(domain_rep_store)
        .with_domain_age_policy(config.domain_min_age_days, config.domain_cache_ttl_hours)
        .with_cache_hmac_key(config.rate_limit_pepper)
        .with_external_timeout(Duration::from_millis(2500))
        .with_fail_closed_on_required_error(config.production_mode);

    if config.rdap_enabled {
        tracing::info!(
            min_age_days = config.domain_min_age_days,
            "Enabled RDAP domain registration age check"
        );
        rep_builder = rep_builder.with_rdap(Arc::new(RdapClient::default()));
    }
    if let Some(ref key) = config.google_safe_browsing_api_key {
        tracing::info!("Enabled Google Safe Browsing v4 domain-only reputation provider");
        rep_builder = rep_builder
            .with_google_safe_browsing(Arc::new(GoogleSafeBrowsingProvider::new(key.clone())));
    }
    if let Some(ref key) = config.virustotal_api_key {
        tracing::info!(
            rate_per_min = config.virustotal_rate_per_min,
            rate_per_day = config.virustotal_rate_per_day,
            "Enabled VirusTotal v3 domain-only reputation provider"
        );
        rep_builder = rep_builder.with_virustotal(Arc::new(VirusTotalProvider::new(
            key.clone(),
            ephemeral.clone(),
            config.virustotal_rate_per_min,
            config.virustotal_rate_per_day,
        )));
    }
    if let Some(ref key) = config.google_webrisk_api_key {
        tracing::info!("Enabled Google Web Risk domain-only reputation provider");
        rep_builder = rep_builder
            .with_remote_provider(Arc::new(GoogleWebRiskProvider::new(key.clone())), false);
    }
    if let Some(ref key) = config.urlhaus_auth_key {
        tracing::info!("Enabled URLhaus host API reputation provider");
        rep_builder =
            rep_builder.with_remote_provider(Arc::new(UrlHausProvider::new(key.clone())), false);
    }
    if let Some(ref key) = config.phishtank_api_key {
        tracing::info!("Enabled PhishTank API reputation provider");
        rep_builder =
            rep_builder.with_remote_provider(Arc::new(PhishTankProvider::new(key.clone())), false);
    }

    let reputation = Arc::new(rep_builder.build());

    // Background reloader for threat feeds, GeoIP databases and the Tor exit list
    // (checks file mtimes every 60s without blocking requests)
    let reload_store = feed_store.clone();
    let (reload_geoip, reload_intel) = (geoip.clone(), ip_intel.clone());
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        interval.tick().await; // skip immediate tick (already loaded at startup)
        loop {
            interval.tick().await;
            let store = reload_store.clone();
            let (geoip, ip_intel) = (reload_geoip.clone(), reload_intel.clone());
            let _ = tokio::task::spawn_blocking(move || {
                geoip.reload_if_changed();
                ip_intel.reload_if_changed();
                if let Err(e) = store.reload_if_changed() {
                    tracing::warn!(error = %e, "Threat feed reload check failed");
                }
            })
            .await;
        }
    });

    let (initial_pow, initial_pow_version) = match admin_repo.get_pow_settings_versioned().await {
        Ok(Some(saved)) => (saved.settings, saved.version),
        Ok(None) => (
            DynamicPowSettings::production_default(config.pow_base_difficulty),
            0,
        ),
        Err(e) => {
            tracing::warn!(error = %e, "Failed to load runtime PoW settings; using defaults");
            (
                DynamicPowSettings::production_default(config.pow_base_difficulty),
                0,
            )
        }
    };
    let pow_settings = Arc::new(RuntimePowSettings::new_versioned(
        initial_pow,
        initial_pow_version,
    ));

    let state = AppState::assemble_with_bus(
        config.clone(),
        clock,
        link_repo,
        account_repo,
        admin_repo,
        ephemeral,
        cluster_bus,
        geoip,
        ip_intel,
        reputation,
        pow_settings,
    )?;

    // Start cluster Pub/Sub listeners (cross-replica signaling + PoW config invalidation)
    state.start_cluster_workers().await?;

    // 5. Distributed leader-locked expiration & retention cleanup loop
    // (only one replica per 60s window acquires `lock:cleanup:main` in Valkey)
    let cleanup_state = state.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        let mut tick_count: u64 = 0;
        loop {
            interval.tick().await;
            tick_count = tick_count.wrapping_add(1);
            cleanup_state.run_cleanup_cycle_as_leader(tick_count).await;
        }
    });

    let shutdown = state.signaling_shutdown.clone();
    let router = build_router(state.clone());
    // Use an explicit 4096 TCP listen backlog (capped by kernel net.core.somaxconn)
    // instead of Tokio's 128 default so burst TLS/WS proxy handshakes never overflow the accept queue.
    let tcp_sock = if config.bind_addr.is_ipv4() {
        tokio::net::TcpSocket::new_v4()?
    } else {
        tokio::net::TcpSocket::new_v6()?
    };
    tcp_sock.set_reuseaddr(true)?;
    tcp_sock.bind(config.bind_addr)?;
    let listener = tcp_sock.listen(4096)?;
    tracing::info!(addr = %config.bind_addr, listen_backlog = 4096, "iced.cloud API listening");

    axum::serve(
        listener.tap_io(configure_stream),
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        shutdown_signal().await;
        shutdown.send_replace(true);
    })
    .await?;

    // Axum no longer tracks upgraded sockets. Each registration holds a receiver through cleanup.
    if tokio::time::timeout(Duration::from_secs(3), state.signaling_shutdown.closed())
        .await
        .is_err()
    {
        tracing::warn!("Timed out draining signaling leases");
    }

    tracing::info!("iced.cloud API shut down cleanly");
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

fn configure_stream(stream: &mut tokio::net::TcpStream) {
    if let Err(e) = stream.set_nodelay(true) {
        tracing::warn!(error = %e, "Failed to set TCP_NODELAY");
    }
}

#[tokio::test]
async fn accepted_sockets_send_small_frames_immediately() {
    use axum::serve::Listener;
    let mut listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .tap_io(configure_stream);
    let _client = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (stream, _) = listener.accept().await;
    assert!(stream.nodelay().unwrap());
}
