//! Real-stack integration tests backed by live PostgreSQL (`PgLinkRepository`, `PgAdminRepository`,
//! `PgAccountRepository`) and live Valkey (`ValkeyEphemeralStore`).
//!
//! Run with:
//!   DATABASE_URL=postgres://... VALKEY_URL=redis://... \
//!     cargo test --locked -p iced-api --test real_stack_integration -- --nocapture

use chrono::Utc;
use iced_api::AppState;
use iced_core::{AppConfig, SystemClock};
use iced_geoip::{TestGeoIpProvider, TestIpIntelligence};
use iced_links::service::RequestHeadersContext;
use iced_links::{CreateLinkRequest, ResolveLinkRequest};
use iced_reputation::{LocalDenylistProvider, ReputationEngine};
use iced_security::pow::solve_pow;
use iced_storage::{
    AbuseReportInput, AdminRepository, AnalyticsEvent, AnalyticsGranularity, CreateLinkRecord,
    DynamicPowSettings, EphemeralStore, LinkPolicyUpdate, LinkRepository, PgAccountRepository,
    PgAdminRepository, PgLinkRepository, RuntimePowSettings, ValkeyEphemeralStore,
};
use sqlx::postgres::PgPoolOptions;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

mod real_stack;
mod support;

#[tokio::test]
async fn a_database_with_foreign_tables_is_not_used_for_tests() {
    let Some((_serial, pool, _valkey)) = connect_real_stack().await else {
        return;
    };
    let name = format!("iced_guard_{}", std::process::id());
    let sql = |text: String| sqlx::query(sqlx::AssertSqlSafe(text));
    sql(format!("CREATE DATABASE {name}"))
        .execute(&pool)
        .await
        .unwrap();
    let other = PgPoolOptions::new()
        .connect_with((*pool.connect_options()).clone().database(&name))
        .await
        .unwrap();

    sql("CREATE TABLE links (id text)".into())
        .execute(&other)
        .await
        .unwrap();
    let foreign = support::claim_database(&other).await;
    sql("DROP TABLE links".into())
        .execute(&other)
        .await
        .unwrap();
    let empty = support::claim_database(&other).await;
    sql("CREATE TABLE links (id text)".into())
        .execute(&other)
        .await
        .unwrap();
    let used_before = support::claim_database(&other).await;

    other.close().await;
    sql(format!("DROP DATABASE {name}"))
        .execute(&pool)
        .await
        .unwrap();
    assert!(foreign.is_err());
    assert_eq!((empty, used_before), (Ok(()), Ok(())));
}

/// These tests share one row of settings, one cleanup lock and the table of abuse reports.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn connect_real_stack() -> Option<(
    tokio::sync::MutexGuard<'static, ()>,
    sqlx::PgPool,
    Arc<ValkeyEphemeralStore>,
)> {
    let serial = SERIAL.lock().await;
    let (db_url, valkey_url) = support::stack_urls().await?;

    let pool = PgPoolOptions::new()
        .max_connections(32)
        .connect(&db_url)
        .await
        .expect("connect to real PostgreSQL");

    sqlx::migrate!("../../migrations")
        .run(&pool)
        .await
        .expect("run 0001_initial_schema.sql against real PostgreSQL");

    let valkey = Arc::new(
        ValkeyEphemeralStore::connect(&valkey_url)
            .await
            .expect("connect to real Valkey"),
    );
    valkey.ping().await.expect("ping real Valkey");

    Some((serial, pool, valkey))
}

#[tokio::test]
async fn real_postgres_valkey_100_concurrent_one_time_opens_only_one_succeeds() {
    let Some((_serial, pool, valkey)) = connect_real_stack().await else {
        return;
    };

    let mut cfg = AppConfig::for_testing();
    cfg.redirect_unroll_enabled = false;
    let cfg = Arc::new(cfg);

    let link_repo = Arc::new(PgLinkRepository::new(pool.clone()));
    let acct_repo = Arc::new(PgAccountRepository::new(pool.clone()));
    let admin_repo = Arc::new(PgAdminRepository::new(pool.clone()));
    let ephemeral: Arc<dyn EphemeralStore> = valkey.clone();
    let pow_settings = Arc::new(RuntimePowSettings::new(
        DynamicPowSettings::testing_default(8),
    ));
    let rep = Arc::new(ReputationEngine::new(
        vec![Arc::new(LocalDenylistProvider::default())],
        ephemeral.clone(),
        false,
    ));

    let state = AppState::assemble(
        cfg,
        Arc::new(SystemClock),
        link_repo,
        acct_repo,
        admin_repo.clone(),
        ephemeral,
        Arc::new(TestGeoIpProvider::new()),
        Arc::new(TestIpIntelligence::default()),
        rep,
        pow_settings,
    )
    .expect("assemble real-stack AppState");

    // 1. Verify live admin link lifetime persistence on real PostgreSQL (zero restart)
    let mut updated = DynamicPowSettings::testing_default(8);
    updated.anonymous_link_lifetime_days = 7;
    updated.registered_link_lifetime_days = 45;
    state
        .admin_panel
        .update_pow_settings(updated)
        .await
        .expect("persist runtime settings to real PostgreSQL");

    let reloaded = admin_repo
        .get_pow_settings()
        .await
        .expect("query runtime settings from real PostgreSQL")
        .expect("runtime_security_settings row exists");
    assert_eq!(reloaded.anonymous_link_lifetime_days, 7);
    assert_eq!(reloaded.registered_link_lifetime_days, 45);

    // 2. Create a one-time link (max_opens = 1) stored in real PostgreSQL
    let creator_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
    let created = state
        .links
        .create_link(
            CreateLinkRequest {
                url: "https://example.org/real-pg-one-time".into(),
                geo_allow_countries: vec![],
                geo_block_countries: vec![],
                block_tor: false,
                block_vpn: false,
                allowed_os: None,
                max_opens: Some(1),
                expires_at: None,
                allow_tracking_params: false,
                custom_attribution_params: vec![],
                allowed_attribution_keys: vec![],
                allow_external_scan_of_sensitive_url: false,
                pow: None,
                client_session: None,
            },
            None,
            creator_ip,
        )
        .await
        .expect("create one-time link in real PostgreSQL");

    let lifetime_hours = (created.max_expires_at - Utc::now()).num_hours();
    assert!(
        (167..=169).contains(&lifetime_hours),
        "expected live 7-day (~168h) lifetime from PostgreSQL settings, got {lifetime_hours}h"
    );

    // 3. Pre-issue and solve 100 distinct PoW challenges backed by real Valkey
    let mut prepared = Vec::with_capacity(100);
    for i in 0..100u32 {
        let sess = format!("pg-race-sess-{i:03}");
        let visitor_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, ((i % 200) + 1) as u8));
        let hdrs = RequestHeadersContext {
            client_ip: visitor_ip,
            user_agent: Some("Mozilla/5.0 (X11; Linux x86_64)"),
            sec_ch_ua_platform: Some("\"Linux\""),
            sec_ch_ua_mobile: Some("?0"),
        };
        let ch = state
            .links
            .issue_pow_challenge(&created.id, &sess, hdrs)
            .await
            .expect("issue resolve challenge in real Valkey");
        let sol = solve_pow(&ch);
        prepared.push((sess, sol, visitor_ip));
    }

    // 4. Fire all 100 concurrent resolve requests against REAL PostgreSQL + REAL Valkey
    let mut handles = Vec::with_capacity(100);
    for (sess, sol, visitor_ip) in prepared {
        let svc = state.links.clone();
        let id = created.id.clone();
        handles.push(tokio::spawn(async move {
            let hdrs = RequestHeadersContext {
                client_ip: visitor_ip,
                user_agent: Some("Mozilla/5.0 (X11; Linux x86_64)"),
                sec_ch_ua_platform: Some("\"Linux\""),
                sec_ch_ua_mobile: Some("?0"),
            };
            svc.resolve_link(
                ResolveLinkRequest {
                    id,
                    pow: sol,
                    client_session: sess,
                    referrer: None,
                    attribution: Default::default(),
                    platform_hint: None,
                },
                hdrs,
            )
            .await
        }));
    }

    let mut successes = 0usize;
    let mut failures = 0usize;
    for h in handles {
        match h.await.expect("task join") {
            Ok(res) => {
                assert_eq!(res.destination_url, "https://example.org/real-pg-one-time");
                successes += 1;
            }
            Err(_) => failures += 1,
        }
    }

    assert_eq!(
        successes, 1,
        "EXACTLY 1 of 100 concurrent opens on real PostgreSQL must succeed (got {successes})"
    );
    assert_eq!(failures, 99);

    // 5. Verify PostgreSQL row invariants: successful_opens == 1 AND ciphertext immediately wiped (NULL)
    let row: (i64, String, bool) = sqlx::query_as(
        "SELECT successful_opens, status, destination_ciphertext IS NULL FROM links WHERE id = $1",
    )
    .bind(&created.id)
    .fetch_one(&pool)
    .await
    .expect("read link row from real PostgreSQL");
    assert_eq!(row.0, 1, "successful_opens in PG must be 1");
    assert_eq!(
        row.1, "expired",
        "one-time link status in PG must be expired"
    );
    assert!(
        row.2,
        "destination_ciphertext in PG must be wiped to NULL after final open"
    );

    // 6. Verify real Valkey atomic single-use PoW replay rejection (GETDEL)
    let link2 = state
        .links
        .create_link(
            CreateLinkRequest {
                url: "https://example.org/real-valkey-pow-replay".into(),
                geo_allow_countries: vec![],
                geo_block_countries: vec![],
                block_tor: false,
                block_vpn: false,
                allowed_os: None,
                max_opens: Some(5),
                expires_at: None,
                allow_tracking_params: false,
                custom_attribution_params: vec![],
                allowed_attribution_keys: vec![],
                allow_external_scan_of_sensitive_url: false,
                pow: None,
                client_session: None,
            },
            None,
            creator_ip,
        )
        .await
        .expect("create second link in real PostgreSQL");

    let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 210));
    let hdrs = RequestHeadersContext {
        client_ip: ip,
        user_agent: Some("Mozilla/5.0 (X11; Linux x86_64)"),
        sec_ch_ua_platform: Some("\"Linux\""),
        sec_ch_ua_mobile: Some("?0"),
    };
    let replay_ch = state
        .links
        .issue_pow_challenge(&link2.id, "valkey-replay-sess", hdrs)
        .await
        .expect("issue Valkey PoW challenge");
    let replay_sol = solve_pow(&replay_ch);

    // Fire 10 concurrent replays of the EXACT SAME PoW solution against real Valkey GETDEL
    let mut replay_handles = Vec::with_capacity(10);
    for _ in 0..10 {
        let svc = state.links.clone();
        let id = link2.id.clone();
        let sol = replay_sol.clone();
        replay_handles.push(tokio::spawn(async move {
            let hdrs = RequestHeadersContext {
                client_ip: ip,
                user_agent: Some("Mozilla/5.0 (X11; Linux x86_64)"),
                sec_ch_ua_platform: Some("\"Linux\""),
                sec_ch_ua_mobile: Some("?0"),
            };
            svc.resolve_link(
                ResolveLinkRequest {
                    id,
                    pow: sol,
                    client_session: "valkey-replay-sess".into(),
                    referrer: None,
                    attribution: Default::default(),
                    platform_hint: None,
                },
                hdrs,
            )
            .await
        }));
    }

    let mut replay_ok = 0usize;
    for h in replay_handles {
        if h.await.expect("join").is_ok() {
            replay_ok += 1;
        }
    }
    assert_eq!(
        replay_ok, 1,
        "Real Valkey GETDEL must allow single-use PoW solution EXACTLY ONCE (got {replay_ok})"
    );
}

#[tokio::test]
async fn real_valkey_postgres_multi_replica_a_b_c_signaling_cas_rotation_pow_sync_and_chaos() {
    let Some((_serial, pool, valkey)) = connect_real_stack().await else {
        return;
    };
    let valkey_url = std::env::var("VALKEY_URL").unwrap();

    let make_real_replica = |node_id: &str| {
        let pool = pool.clone();
        let valkey = valkey.clone();
        let valkey_url = valkey_url.clone();
        let node_id = node_id.to_string();
        async move {
            let mut cfg = AppConfig::for_testing();
            cfg.redirect_unroll_enabled = false;
            cfg.node_id = node_id;
            let cfg = Arc::new(cfg);

            let link_repo = Arc::new(PgLinkRepository::new(pool.clone()));
            let acct_repo = Arc::new(PgAccountRepository::new(pool.clone()));
            let admin_repo = Arc::new(PgAdminRepository::new(pool.clone()));
            let ephemeral: Arc<dyn EphemeralStore> = valkey;
            let bus = Arc::new(
                iced_storage::ValkeyClusterBus::connect(&valkey_url)
                    .await
                    .expect("connect real ValkeyClusterBus"),
            );
            let initial_pow = admin_repo
                .get_pow_settings_versioned()
                .await
                .ok()
                .flatten()
                .map(|v| RuntimePowSettings::new_versioned(v.settings, v.version))
                .unwrap_or_else(|| RuntimePowSettings::new(DynamicPowSettings::testing_default(8)));
            let pow_settings = Arc::new(initial_pow);
            let rep = Arc::new(ReputationEngine::new(
                vec![Arc::new(LocalDenylistProvider::default())],
                ephemeral.clone(),
                false,
            ));

            let state = AppState::assemble_with_bus(
                cfg,
                Arc::new(SystemClock),
                link_repo,
                acct_repo,
                admin_repo,
                ephemeral,
                bus,
                Arc::new(TestGeoIpProvider::new()),
                Arc::new(TestIpIntelligence::default()),
                rep,
                pow_settings,
            )
            .expect("assemble real multi-replica AppState");
            state
                .start_cluster_workers()
                .await
                .expect("start real Valkey Pub/Sub workers");
            state
        }
    };

    let api_a = make_real_replica("real-api-a").await;
    let api_b = make_real_replica("real-api-b").await;
    let api_c = make_real_replica("real-api-c").await;

    let host_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    let peer1_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11));
    let peer2_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 12));

    // 1. Create room on API C; Peer 1 attempts join on API B while Host is OFFLINE -> token MUST NOT be burned!
    let room = api_c
        .rooms
        .create_room(
            iced_rooms::CreateRoomRequest {
                connection_mode: iced_common::ConnectionMode::LocalNetworkOnly,
                explicit_relay_consent: false,
                ttl_seconds: Some(3600),
            },
            host_ip,
        )
        .await
        .expect("create room on API C");

    let adm1 = api_b
        .rooms
        .request_admission(&room.room_id, peer1_ip, "Firefox".into(), "Linux".into())
        .await
        .expect("issue admission on API B");

    let (tmp_tx, _tmp_rx) = tokio::sync::mpsc::channel(8);
    let offline_err = api_b
        .signaling
        .register_peer(&room.room_id, &adm1.admission_token, peer1_ip, tmp_tx)
        .await
        .err()
        .expect("join must fail while host offline");
    assert_eq!(offline_err.code, iced_common::ErrorCode::RoomUnavailable);

    // 2. Host connects to API A -> Peer 1 retries on API B with the EXACT SAME admission token -> SUCCEEDS!
    let (host_a_tx, mut host_a_rx) = tokio::sync::mpsc::channel(64);
    let reg_host_a = api_a
        .signaling
        .register_host(&room.room_id, &room.host_token, host_a_tx)
        .await
        .expect("register host on API A");
    assert_eq!(reg_host_a.generation, 1);

    let (p1_tx, mut p1_rx) = tokio::sync::mpsc::channel(64);
    let reg_p1 = api_b
        .signaling
        .register_peer(&room.room_id, &adm1.admission_token, peer1_ip, p1_tx)
        .await
        .expect("same admission token must succeed once host is online on API A");

    let joined_ev = tokio::time::timeout(std::time::Duration::from_secs(3), host_a_rx.recv())
        .await
        .expect("Host on API A receives PeerJoined via real Valkey Pub/Sub")
        .unwrap();
    assert!(matches!(
        joined_ev,
        iced_signaling::ServerSignal::PeerJoined { ref peer_id, .. } if peer_id == &reg_p1.peer_id
    ));

    // 3. Cross-replica handshake + approval + SDP Offer/Answer (API B <-> API A)
    api_b
        .signaling
        .handle_peer_signal(
            &reg_p1.room_uid,
            &reg_p1.peer_id,
            iced_signaling::ClientSignal::CryptoClientHello {
                payload: "real-valkey-hello".into(),
            },
        )
        .await
        .unwrap();
    let hello_ev = tokio::time::timeout(std::time::Duration::from_secs(3), host_a_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        hello_ev,
        iced_signaling::ServerSignal::CryptoClientHello { ref payload, .. } if payload == "real-valkey-hello"
    ));

    api_a
        .signaling
        .handle_host_signal(
            &reg_host_a.room_uid,
            reg_host_a.generation,
            iced_signaling::ClientSignal::HostAuthOutcome {
                peer_id: reg_p1.peer_id.clone(),
                authenticated: true,
                sas_code: Some("1111-2222-3333".into()),
            },
        )
        .await
        .unwrap();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(3), p1_rx.recv())
        .await
        .unwrap();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(3), host_a_rx.recv())
        .await
        .unwrap();

    api_a
        .signaling
        .handle_host_signal(
            &reg_host_a.room_uid,
            reg_host_a.generation,
            iced_signaling::ClientSignal::HostApprovePeer {
                peer_id: reg_p1.peer_id.clone(),
            },
        )
        .await
        .unwrap();
    let approved_ev = tokio::time::timeout(std::time::Duration::from_secs(3), p1_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        approved_ev,
        iced_signaling::ServerSignal::PeerApproved { .. }
    ));
    let _ = host_a_rx.recv().await;

    // 4. Host failover / reconnect on API C (generation 2):
    //    API A receives HostSuperseded, stale API A renew/disconnect are fenced out,
    //    and API C receives replayed live peer roster from real Valkey!
    let (host_c_tx, mut host_c_rx) = tokio::sync::mpsc::channel(64);
    let reg_host_c = api_c
        .signaling
        .register_host(&room.room_id, &room.host_token, host_c_tx)
        .await
        .expect("host reconnect on API C");
    assert_eq!(reg_host_c.generation, 2);

    // Replayed roster on API C includes PeerJoined + PeerAuthUpdated (Approved)
    let replay1 = tokio::time::timeout(std::time::Duration::from_secs(3), host_c_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let replay2 = tokio::time::timeout(std::time::Duration::from_secs(3), host_c_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        replay1,
        iced_signaling::ServerSignal::PeerJoined { .. }
    ));
    assert!(matches!(
        replay2,
        iced_signaling::ServerSignal::PeerAuthUpdated {
            stage: iced_signaling::PeerAuthStage::Approved,
            ..
        }
    ));

    // Stale generation-1 Host on API A is fenced out on renew and disconnect
    assert!(!api_a
        .signaling
        .renew_host_lease(&reg_host_a.room_uid, &reg_host_a.lease)
        .await
        .unwrap());
    api_a
        .signaling
        .disconnect_host(&reg_host_a.room_uid, &reg_host_a.lease)
        .await;
    // Live generation-2 lease on API C is STILL intact AND its own fenced renew succeeds on real Valkey!
    assert!(
        api_c
            .signaling
            .renew_host_lease(&reg_host_c.room_uid, &reg_host_c.lease)
            .await
            .unwrap(),
        "live Host lease renewal must return true on real Valkey (exact JSON match)"
    );
    assert!(
        api_b
            .signaling
            .renew_peer_lease(&reg_p1.room_uid, &reg_p1.peer_id)
            .await
            .unwrap(),
        "live Peer lease renewal must return true on real Valkey without mutating peer JSON"
    );
    assert_eq!(
        api_c
            .rooms
            .get_host_lease(&reg_host_c.room_uid)
            .await
            .unwrap()
            .map(|l| l.generation),
        Some(2)
    );

    // Peer 1 (API B) sends WebRTC Offer -> automatically routes to Host's NEW replica (API C)!
    api_b
        .signaling
        .handle_peer_signal(
            &reg_p1.room_uid,
            &reg_p1.peer_id,
            iced_signaling::ClientSignal::RtcOffer {
                to_peer_id: room.host_peer_id.clone(),
                sdp: "v=0-routed-to-api-c".into(),
                stage: Some("lan".into()),
                attempt_id: Some(1),
                lane_id: None,
                lane_incarnation: None,
            },
        )
        .await
        .unwrap();
    let offer_on_c = tokio::time::timeout(std::time::Duration::from_secs(3), host_c_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        offer_on_c,
        iced_signaling::ServerSignal::RtcOffer { ref sdp, .. } if sdp == "v=0-routed-to-api-c"
    ));

    // 5. Unapproved Peer 2 joins on API A, then API B rotates invitation ->
    //    Peer 2 evicted, Peer 1 (API B) & Host (API C) survive & update active_room_id!
    let adm2 = api_a
        .rooms
        .request_admission(&room.room_id, peer2_ip, "Chrome".into(), "macOS".into())
        .await
        .unwrap();
    let (p2_tx, mut p2_rx) = tokio::sync::mpsc::channel(32);
    let _reg_p2 = api_a
        .signaling
        .register_peer(&room.room_id, &adm2.admission_token, peer2_ip, p2_tx)
        .await
        .unwrap();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(3), host_c_rx.recv())
        .await
        .unwrap();

    let rotated = api_b
        .rooms
        .rotate_invitation(&room.room_id, &room.host_token)
        .await
        .expect("rotate invitation on API B");
    api_b
        .signaling
        .migrate_room_id(
            &rotated.room_uid,
            &rotated.old_room_id,
            &rotated.new_room_id,
            rotated.rotation_epoch,
        )
        .await;

    let p2_closed = tokio::time::timeout(std::time::Duration::from_secs(3), p2_rx.recv())
        .await
        .expect("unapproved Peer 2 on API A evicted on rotation")
        .unwrap();
    assert!(matches!(
        p2_closed,
        iced_signaling::ServerSignal::RoomClosed { .. }
    ));

    // Wait briefly for Pub/Sub delivery to API C and verify approved Peer 1 + Host migrated
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    assert_eq!(*reg_host_c.active_room_id.read().await, rotated.new_room_id);
    assert_eq!(*reg_p1.active_room_id.read().await, rotated.new_room_id);

    // 6. 10 concurrent failed auth attempts across API A / B / C against REAL Valkey CAS -> exact count = 10 & Frozen!
    let mut strike_handles = Vec::with_capacity(10);
    for i in 0..10u8 {
        let svc = match i % 3 {
            0 => api_a.rooms.clone(),
            1 => api_b.rooms.clone(),
            _ => api_c.rooms.clone(),
        };
        let rid = rotated.new_room_id.clone();
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 50 + i));
        strike_handles.push(tokio::spawn(async move {
            svc.record_failed_auth_attempt(&rid, ip).await.unwrap()
        }));
    }
    for h in strike_handles {
        let _ = h.await.unwrap();
    }
    let frozen_room = api_a
        .rooms
        .load_active_room(&rotated.new_room_id)
        .await
        .unwrap();
    assert_eq!(frozen_room.failed_auth_attempts, 10);
    assert_eq!(frozen_room.state, iced_common::RoomState::Frozen);

    // 7. Close room on API A -> Host (API C) and Approved Peer 1 (API B) BOTH receive RoomClosed!
    let closed_uid = api_a
        .rooms
        .close_room(&rotated.new_room_id, &room.host_token)
        .await
        .unwrap();
    api_a
        .signaling
        .notify_room_closed(&closed_uid, "Closed from API A.")
        .await;
    let host_c_closed = tokio::time::timeout(std::time::Duration::from_secs(3), host_c_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let p1_closed = tokio::time::timeout(std::time::Duration::from_secs(3), p1_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        host_c_closed,
        iced_signaling::ServerSignal::RoomClosed { .. }
    ));
    assert!(matches!(
        p1_closed,
        iced_signaling::ServerSignal::RoomClosed { .. }
    ));

    // 8. Real PostgreSQL + Valkey Pub/Sub cross-replica RuntimePowSettings sync
    // Other values than the replicas started with, also in a database that was used before
    let mut new_pow = api_c.admin_panel.get_pow_settings();
    new_pow.anonymous_link_lifetime_days ^= 1;
    new_pow.create_link_pow_difficulty ^= 1;
    let started_with = api_c.pow_settings.version();
    api_c
        .admin_panel
        .update_pow_settings(new_pow)
        .await
        .unwrap();
    let written = api_c.pow_settings.version();
    assert!(written > started_with);

    // Poll up to 2s for Pub/Sub convergence on API A and API B
    let mut converged = false;
    for _ in 0..40 {
        if [&api_a, &api_b].iter().all(|api| {
            let got = api.pow_settings.versioned_snapshot();
            got.version == written && got.settings == new_pow
        }) {
            converged = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(
        converged,
        "API A and API B must receive RuntimePowSettings update over real Valkey Pub/Sub"
    );

    // 9. Real Valkey distributed cleanup leader lock
    let _ = valkey.del("lock:cleanup:main").await;
    assert!(valkey
        .set_nx_ex("lock:cleanup:main", "external-leader:1", 55)
        .await
        .unwrap());
    assert!(
        !api_a.run_cleanup_cycle_as_leader(1).await,
        "replica must skip cleanup when another leader holds Valkey lock"
    );
    valkey.del("lock:cleanup:main").await.unwrap();
    assert!(
        api_a.run_cleanup_cycle_as_leader(1).await,
        "replica must run cleanup and release lock cleanly when unlocked"
    );
    assert!(valkey.get("lock:cleanup:main").await.unwrap().is_none());
}

#[tokio::test]
async fn real_valkey_unreadable_roster_does_not_look_empty_to_the_host() {
    let Some((_serial, _pool, valkey)) = connect_real_stack().await else {
        return;
    };
    let config = Arc::new(AppConfig::for_testing());
    let limiter = iced_storage::RateLimiter::new(valkey.clone(), config.rate_limit_pepper);
    let rooms = Arc::new(iced_rooms::RoomService::new(
        config,
        Arc::new(SystemClock),
        Arc::new(iced_storage::MemoryLinkRepository::new()),
        valkey.clone(),
        Arc::new(limiter),
    ));
    let hub = iced_signaling::SignalingHub::new(rooms.clone());
    let request = iced_rooms::CreateRoomRequest {
        connection_mode: iced_common::ConnectionMode::LocalNetworkOnly,
        explicit_relay_consent: false,
        ttl_seconds: None,
    };
    let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 90));
    let room = rooms.create_room(request, ip).await.unwrap();
    let uid = rooms.resolve_room_uid(&room.room_id).await.unwrap();
    // A key of the wrong type makes only this read fail
    let roster = iced_rooms::room_peers_zset_key(&uid);
    valkey.set_ex(&roster, "x", 60).await.unwrap();

    let connect = || async {
        let (tx, _rx) = tokio::sync::mpsc::channel(8);
        hub.register_host(&room.room_id, &room.host_token, tx).await
    };
    let failed = connect().await.err().expect("the host has to try again");
    assert_eq!(failed.code, iced_common::ErrorCode::ServiceUnavailable);
    assert!(rooms.get_host_lease(&uid).await.unwrap().is_none());
    valkey.del(&roster).await.unwrap();
    assert!(connect().await.is_ok());
}

fn assemble_state(pool: sqlx::PgPool, ephemeral: Arc<dyn EphemeralStore>) -> Arc<AppState> {
    AppState::assemble(
        Arc::new(AppConfig::for_testing()),
        Arc::new(SystemClock),
        Arc::new(PgLinkRepository::new(pool.clone())),
        Arc::new(PgAccountRepository::new(pool.clone())),
        Arc::new(PgAdminRepository::new(pool)),
        ephemeral.clone(),
        Arc::new(TestGeoIpProvider::new()),
        Arc::new(TestIpIntelligence::default()),
        Arc::new(ReputationEngine::new(vec![], ephemeral, false)),
        Arc::new(RuntimePowSettings::new(
            DynamicPowSettings::testing_default(8),
        )),
    )
    .unwrap()
}

#[tokio::test]
async fn real_valkey_a_report_that_could_not_be_counted_can_be_sent_again() {
    let Some((_serial, pool, valkey)) = connect_real_stack().await else {
        return;
    };
    let id = insert_link(
        &PgLinkRepository::new(pool.clone()),
        chrono::Duration::hours(1),
    )
    .await;
    let state = assemble_state(pool, valkey.clone());
    // Another address each time, as the limits per address outlive a test run
    let ip = IpAddr::from((0x0A00_0000 | Utc::now().timestamp_subsec_micros()).to_be_bytes());
    let report = |session: &'static str| {
        let (state, id) = (state.clone(), id.clone());
        async move {
            let challenge = state
                .links
                .issue_abuse_pow_challenge(&id, session, ip)
                .await
                .unwrap()
                .challenge
                .unwrap();
            let request = iced_links::AbuseReportRequest {
                resource_id: id,
                resource_type: None,
                category: "spam".into(),
                details: String::new(),
                pow: Some(solve_pow(&challenge)),
                client_session: session.into(),
            };
            state
                .links
                .report_abuse(request, ip, |_| async { Ok(false) })
                .await
        }
    };
    let counter = format!("abuse:res:24h:link:{id}");
    valkey.set_ex(&counter, "damaged", 60).await.unwrap();
    assert!(report("report-1").await.is_err());
    valkey.del(&counter).await.unwrap();
    assert!(report("report-2").await.unwrap().persisted);
    assert!(!report("report-3").await.unwrap().persisted, "a duplicate");
    let limiter =
        iced_storage::RateLimiter::new(state.ephemeral.clone(), state.config.rate_limit_pepper);
    let marker = format!("abuse:dedup:link:{id}:{}", limiter.ip_hash(ip));
    assert!(valkey.ttl_secs(&marker).await.unwrap() > Some(80_000));
}

#[tokio::test]
async fn real_postgres_failing_cleanup_is_reported_although_the_leader_lock_works() {
    let Some((_serial, pool, _valkey)) = connect_real_stack().await else {
        return;
    };
    // Without a schema the advisory lock works, but no table is found
    let empty = PgPoolOptions::new()
        .connect_with(
            (*pool.connect_options())
                .clone()
                .options([("search_path", "no_such_schema")]),
        )
        .await
        .unwrap();
    let state = assemble_state(
        empty,
        Arc::new(iced_storage::MemoryEphemeralStore::new(Arc::new(
            SystemClock,
        ))),
    );

    assert!(state.run_cleanup_cycle_as_leader(1).await);
    let metrics = state
        .metrics
        .render_prometheus(&state.signaling.metrics_snapshot().await, 0);
    assert!(metrics.contains("iced_cleanup_runs_total{outcome=\"failed\"} 1"));
    assert!(metrics.contains("iced_cleanup_runs_total{outcome=\"success\"} 0"));
}

/// Store a link with a made-up envelope that lives for a day, and return its ID.
async fn insert_link(repo: &dyn LinkRepository, expires_in: chrono::Duration) -> String {
    let record = link_record(expires_in);
    let id = record.id.clone();
    repo.reserve_issued_id(&id, iced_common::ResourceType::Link)
        .await
        .unwrap();
    repo.create_link(record).await.unwrap();
    id
}

fn link_record(expires_in: chrono::Duration) -> CreateLinkRecord {
    let now = Utc::now();
    CreateLinkRecord {
        id: iced_common::generate_public_id(),
        owner_user_id: None,
        envelope: iced_security::EncryptedUrlEnvelope {
            destination_ciphertext: vec![1; 32],
            destination_nonce: vec![2; 24],
            wrapped_dek: vec![3; 48],
            wrapped_dek_nonce: vec![4; 24],
            kek_version: 1,
        },
        destination_scheme: "https".into(),
        admin_verifier: vec![5; 32],
        geo_allow_countries: vec![],
        geo_block_countries: vec![],
        block_tor: false,
        block_vpn: false,
        allowed_os: iced_common::OsPlatform::all(),
        allow_tracking_params: false,
        allowed_attribution_keys: vec![],
        created_at: now,
        expires_at: now + expires_in,
        max_expires_at: now + chrono::Duration::days(1),
        max_opens: None,
        reputation_verdict: iced_common::ReputationVerdict::Safe,
    }
}

#[tokio::test]
async fn real_postgres_policy_edits_respect_expiry_and_wipe_finished_links() {
    let Some((_serial, pool, _valkey)) = connect_real_stack().await else {
        return;
    };
    let repo = PgLinkRepository::new(pool.clone());

    let id = insert_link(&repo, chrono::Duration::minutes(5)).await;
    let late = Utc::now() + chrono::Duration::minutes(6);
    let revive = LinkPolicyUpdate {
        expires_at: Some(late + chrono::Duration::hours(1)),
        ..Default::default()
    };
    assert!(repo.update_policies(&id, late, revive).await.is_err());

    let id = insert_link(&repo, chrono::Duration::hours(1)).await;
    sqlx::query("UPDATE links SET successful_opens = 3 WHERE id = $1")
        .bind(&id)
        .execute(&pool)
        .await
        .unwrap();
    let max_opens = |n| LinkPolicyUpdate {
        max_opens: Some(Some(n)),
        ..Default::default()
    };
    let edited = repo
        .update_policies(&id, Utc::now(), max_opens(3))
        .await
        .unwrap();
    assert_eq!(edited.status, iced_common::LinkStatus::Expired);
    let (status, wiped): (String, bool) = sqlx::query_as(
        "SELECT status, num_nonnulls(destination_ciphertext, destination_nonce, wrapped_dek, wrapped_dek_nonce) = 0 FROM links WHERE id = $1",
    )
    .bind(&id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((status.as_str(), wiped), ("expired", true));
    assert!(repo
        .update_policies(&id, Utc::now(), max_opens(9))
        .await
        .is_err());

    // The link expires while the edit waits for its row
    let id = insert_link(&repo, chrono::Duration::milliseconds(300)).await;
    let mut other = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM links WHERE id = $1 FOR UPDATE")
        .bind(&id)
        .execute(&mut *other)
        .await
        .unwrap();
    let revive = LinkPolicyUpdate {
        expires_at: Some(late),
        ..Default::default()
    };
    let edit = repo.update_policies(&id, Utc::now(), revive);
    let (edited, ()) = tokio::join!(edit, async {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        other.commit().await.unwrap();
    });
    assert!(matches!(
        edited,
        Err(iced_storage::StorageError::Conflict(_))
    ));

    // Two edits that were each checked against an empty list
    let id = insert_link(&repo, chrono::Duration::hours(1)).await;
    let allow = LinkPolicyUpdate {
        geo_allow_countries: Some(vec!["DE".into()]),
        ..Default::default()
    };
    let block = LinkPolicyUpdate {
        geo_block_countries: Some(vec!["FR".into()]),
        ..Default::default()
    };
    repo.update_policies(&id, Utc::now(), allow).await.unwrap();
    let edited = repo.update_policies(&id, Utc::now(), block).await;
    assert!(matches!(
        edited,
        Err(iced_storage::StorageError::Conflict(_))
    ));

    // Two rotations that were each authorized with the first key
    let rotated = repo.rotate_admin_verifier(&id, 1, vec![1; 32]).await;
    assert_eq!(rotated.unwrap(), 2);
    let late = repo.rotate_admin_verifier(&id, 1, vec![2; 32]).await;
    assert!(matches!(late, Err(iced_storage::StorageError::Conflict(_))));
    let link = repo.get_link(&id).await.unwrap().unwrap();
    assert_eq!(
        (link.admin_key_version, link.admin_verifier),
        (2, vec![1; 32])
    );
}

#[tokio::test]
async fn real_postgres_cleanup_wipes_links_that_an_old_version_left_used_up() {
    let Some((_serial, pool, _valkey)) = connect_real_stack().await else {
        return;
    };
    let repo = PgLinkRepository::new(pool.clone());
    let mut left = Vec::new();
    for (status, opens, limit) in [
        ("paused", 3, Some(3)),
        ("active", 3, Some(2)),
        ("active", 2, Some(3)),
        ("active", 3, None::<i64>),
        ("blocked_malicious", 3, Some(3)),
    ] {
        let id = insert_link(&repo, chrono::Duration::hours(1)).await;
        sqlx::query(
            "UPDATE links SET status = $2, successful_opens = $3, max_opens = $4 WHERE id = $1",
        )
        .bind(&id)
        .bind(status)
        .bind(opens)
        .bind(limit)
        .execute(&pool)
        .await
        .unwrap();
        left.push(id);
    }
    repo.purge_expired(Utc::now()).await.unwrap();
    let mut seen = Vec::new();
    for id in &left {
        let link = repo.get_link(id).await.unwrap().unwrap();
        seen.push((link.status, link.envelope.is_some()));
    }
    use iced_common::LinkStatus::{Active, BlockedMalicious, Expired};
    assert_eq!(
        seen,
        [
            (Expired, false),
            (Expired, false),
            (Active, true),
            (Active, true),
            (BlockedMalicious, true)
        ]
    );
}

/// Two scans of one domain can overlap. The one that a provider did not answer is dated back.
#[tokio::test]
async fn real_postgres_an_incomplete_scan_does_not_replace_a_complete_one() {
    use iced_common::ReputationVerdict::{Malicious, Safe};
    use iced_storage::DomainReputationStore;
    let Some((_serial, pool, _valkey)) = connect_real_stack().await else {
        return;
    };
    let store = iced_storage::PgDomainReputationStore::new(pool);
    let host = format!("{}.example", uuid::Uuid::new_v4());
    let now = Utc::now();
    for (hours_ago, verdict, expected) in [
        (30, Safe, Safe),
        (0, Malicious, Malicious),
        (23, Safe, Malicious),
        (-1, Safe, Safe),
    ] {
        let scan = iced_storage::DomainReputationRecord {
            host: host.clone(),
            registrable_domain: host.clone(),
            verdict,
            reasons: vec![],
            registered_at: None,
            domain_age_days: None,
            vt_malicious: None,
            vt_suspicious: None,
            gsb_flagged: false,
            quad9_blocked: false,
            cf_malware_blocked: false,
            last_scanned_at: now - chrono::Duration::hours(hours_ago),
        };
        store.upsert_domain(&scan).await.unwrap();
        let row = store.get_domain(&host).await.unwrap().unwrap();
        assert_eq!(row.verdict, expected, "{hours_ago} hours ago");
    }
}

#[tokio::test]
async fn real_postgres_analytics_deduplicate_labels_and_cap_their_number() {
    let Some((_serial, pool, _valkey)) = connect_real_stack().await else {
        return;
    };
    let repo = Arc::new(PgLinkRepository::new(pool.clone()));
    let id = insert_link(repo.as_ref(), chrono::Duration::hours(1)).await;
    let open = |referrer: String, attribution: Vec<(String, String)>| {
        let repo = repo.clone();
        let event = AnalyticsEvent {
            link_id: id.clone(),
            timestamp: Utc::now(),
            successful_open: true,
            allowed_request: true,
            blocked_request: false,
            rejected_bot: false,
            country: Some("DE".into()),
            os: None,
            browser_family: None,
            device_category: None,
            referrer_host: Some(referrer),
            is_direct: false,
            attribution,
        };
        async move { repo.record_analytics(event).await }
    };

    // `Source=X` and `source=x` arrive here as the same pair
    let pair = ("source".to_string(), "x".to_string());
    open("first.example".into(), vec![pair.clone(), pair])
        .await
        .expect("a repeated pair must not lose the event");

    // Fill up to one label below the cap, then race new labels against it
    sqlx::query(
        "INSERT INTO link_analytics_dimensions (link_id, dimension, label, count)
         SELECT $1, 'referrer', 'r' || i || '.example', 5 FROM generate_series(1, 498) i",
    )
    .bind(&id)
    .execute(&pool)
    .await
    .unwrap();
    let racers: Vec<_> = (0..8)
        .map(|i| tokio::spawn(open(format!("late{i}.example"), vec![])))
        .collect();
    for r in racers {
        r.await.unwrap().unwrap();
    }
    open("r7.example".into(), vec![]).await.unwrap();

    // Several new labels in one event: together they must not exceed the cap either
    sqlx::query(
        "INSERT INTO link_analytics_dimensions (link_id, dimension, label, count)
         SELECT $1, 'attribution', 'n=' || i, 5 FROM generate_series(1, 497) i",
    )
    .bind(&id)
    .execute(&pool)
    .await
    .unwrap();
    let pairs = (0..5).map(|i| ("new".to_string(), i.to_string()));
    let known = ("source".to_string(), "x".to_string());
    open("r7.example".into(), pairs.chain([known]).collect())
        .await
        .unwrap();
    let more = ["y", "z"].map(|v| ("new".to_string(), v.to_string()));
    open("r7.example".into(), more.into()).await.unwrap();

    let sum = repo
        .get_analytics(&id, AnalyticsGranularity::Hour)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(sum.total_successful_opens, 12);
    assert_eq!(sum.countries[0].count, 12);
    assert_eq!(sum.attribution.len(), 501, "500 labels plus `other`");
    let attributed = |label: &str| sum.attribution.iter().find(|a| a.label == label);
    assert_eq!(attributed("source=x").unwrap().count, 2);
    assert_eq!(attributed("other").unwrap().count, 5);
    assert_eq!(sum.referrers.len(), 501, "500 labels plus `other`");
    let count = |label: &str| {
        sum.referrers
            .iter()
            .find(|r| r.label == label)
            .unwrap()
            .count
    };
    assert_eq!(count("other"), 7);
    assert_eq!(count("r7.example"), 8);
}

#[tokio::test]
async fn real_postgres_abuse_reports_expire_lose_the_reporter_and_share_one_cap() {
    let Some((_serial, pool, _valkey)) = connect_real_stack().await else {
        return;
    };
    let repo = Arc::new(PgLinkRepository::new(pool.clone()));
    let now = Utc::now();
    sqlx::query("TRUNCATE abuse_reports")
        .execute(&pool)
        .await
        .unwrap();
    let insert = |resource: &'static str,
                  status: &'static str,
                  reporter: &'static str,
                  days: i64| {
        let pool = pool.clone();
        async move {
            sqlx::query(
                "INSERT INTO abuse_reports (resource_id, resource_type, category, status, reporter_ip_hash, created_at, updated_at)
                 VALUES ($1, 'room', 'spam', $2, $3, $4, $4)",
            )
            .bind(resource)
            .bind(status)
            .bind(reporter)
            .bind(now - chrono::Duration::days(days))
            .execute(&pool)
            .await
            .unwrap();
        }
    };
    for status in ["open", "reviewing", "actioned", "dismissed"] {
        insert("zzzzzz1", status, "h1", 91).await;
    }
    insert("zzzzzz2", "dismissed", "h1", 31).await;
    for reporter in ["h1", "h1", "h2"] {
        insert("zzzzzz3", "open", reporter, 2).await;
    }
    insert("zzzzzz3", "open", "h3", 0).await;

    repo.purge_abuse_reports(now).await.unwrap();

    let left: Vec<(String, String)> = sqlx::query_as(
        "SELECT resource_id, reporter_ip_hash FROM abuse_reports WHERE resource_id LIKE 'zzzzzz%' ORDER BY created_at",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(left.len(), 4, "{left:?}");
    assert!(left.iter().all(|(id, _)| id == "zzzzzz3"));
    let hashes: Vec<&str> = left.iter().map(|(_, h)| h.as_str()).collect();
    assert!(
        !hashes.contains(&"h1") && !hashes.contains(&"h2"),
        "{left:?}"
    );
    assert!(hashes.contains(&"h3"));
    let distinct: std::collections::HashSet<_> = hashes.iter().collect();
    assert_eq!(distinct.len(), 3, "moderators still see three reporters");

    // More than one batch, as after an upgrade
    sqlx::query(
        "INSERT INTO abuse_reports (resource_id, resource_type, category, created_at)
         SELECT 'zzzzzz5', 'room', 'spam', $1 FROM generate_series(1, 2500)",
    )
    .bind(now - chrono::Duration::days(91))
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(repo.purge_abuse_reports(now).await.unwrap(), 2_500);

    // Two moderators edit one report: both get back what they wrote themselves
    let admin = Arc::new(PgAdminRepository::new(pool.clone()));
    let report: uuid::Uuid =
        sqlx::query_scalar("SELECT id FROM abuse_reports WHERE reporter_ip_hash = 'h3'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let moderators: Vec<_> = ["first", "second"]
        .into_iter()
        .map(|name| {
            let admin = admin.clone();
            tokio::spawn(async move {
                for i in 0..100 {
                    let notes = format!("{name} {i}");
                    let got = admin
                        .update_abuse_report(report, "reviewing", &notes)
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(
                        (got.status.as_str(), got.moderator_notes),
                        ("reviewing", notes)
                    );
                }
            })
        })
        .collect();
    for m in moderators {
        m.await.unwrap();
    }

    // One free slot: concurrent reports about different resources must not both take it
    sqlx::query("TRUNCATE abuse_reports")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO abuse_reports (resource_id, resource_type, category)
         SELECT 'zzzzzz4', 'room', 'spam' FROM generate_series(1, 99999)",
    )
    .execute(&pool)
    .await
    .unwrap();
    let racers: Vec<_> = (0..8)
        .map(|i| {
            let repo = repo.clone();
            tokio::spawn(async move {
                repo.create_abuse_report(AbuseReportInput {
                    resource_id: format!("yyyyyy{}", i + 1),
                    resource_type: iced_common::ResourceType::Room,
                    category: "spam".into(),
                    details: String::new(),
                    reporter_ip_hash: "h".into(),
                })
                .await
                .unwrap()
                .is_some()
            })
        })
        .collect();
    let mut stored = 0;
    for r in racers {
        stored += usize::from(r.await.unwrap());
    }
    sqlx::query("TRUNCATE abuse_reports")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(stored, 1);
}
