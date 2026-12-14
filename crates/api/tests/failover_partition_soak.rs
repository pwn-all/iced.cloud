//! Real PostgreSQL + Valkey network-partition, failover recovery, PostgreSQL advisory-lock
//! cleanup fencing, idempotent rotation recovery, and sustained multi-replica soak tests.
//!
//! Runs whenever `DATABASE_URL` and `VALKEY_URL` are set (executed automatically in GitHub CI
//! `real-stack-integration`).

use chrono::Utc;
use iced_common::{ConnectionMode, ErrorCode};
use iced_core::{AppConfig, SystemClock};
use iced_geoip::{TestGeoIpProvider, TestIpIntelligence};
use iced_reputation::{LocalDenylistProvider, ReputationEngine};
use iced_rooms::CreateRoomRequest;
use iced_signaling::{ClientSignal, ServerSignal};
use iced_storage::{
    node_outbox_data_key, node_outbox_pending_key, DynamicPowSettings, LinkRepository,
    PgAccountRepository, PgAdminRepository, PgLinkRepository, RuntimePowSettings, ValkeyClusterBus,
    ValkeyEphemeralStore,
};
use sqlx::postgres::PgPoolOptions;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Notify};

/// Minimal fault-injecting TCP proxy capable of severing all active sockets and rejecting new
/// connections on demand to simulate real Valkey/PostgreSQL network partitions and restarts.
struct FaultProxy {
    listen_addr: std::net::SocketAddr,
    partitioned: Arc<AtomicBool>,
    cut_notify: Arc<Notify>,
    _task: tokio::task::JoinHandle<()>,
}

impl FaultProxy {
    async fn start(upstream: String) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listener.local_addr().unwrap();
        let partitioned = Arc::new(AtomicBool::new(false));
        let cut_notify = Arc::new(Notify::new());

        let p_flag = partitioned.clone();
        let notify = cut_notify.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut client, _)) = listener.accept().await else {
                    break;
                };
                if p_flag.load(Ordering::SeqCst) {
                    drop(client);
                    continue;
                }
                let up = upstream.clone();
                let flag = p_flag.clone();
                let cut = notify.clone();
                tokio::spawn(async move {
                    let Ok(mut server) = TcpStream::connect(&up).await else {
                        return;
                    };
                    tokio::select! {
                        _ = copy_bidirectional(&mut client, &mut server) => {}
                        _ = async {
                            loop {
                                cut.notified().await;
                                if flag.load(Ordering::SeqCst) {
                                    break;
                                }
                            }
                        } => {
                            // Abruptly drop both TCP halves to simulate a hard network partition / crash
                            drop(client);
                            drop(server);
                        }
                    }
                });
            }
        });

        Self {
            listen_addr,
            partitioned,
            cut_notify,
            _task: task,
        }
    }

    fn sever(&self) {
        self.partitioned.store(true, Ordering::SeqCst);
        self.cut_notify.notify_waiters();
    }

    fn heal(&self) {
        self.partitioned.store(false, Ordering::SeqCst);
    }
}

fn rewrite_url_host_port(raw_url: &str, new_host_port: std::net::SocketAddr) -> (String, String) {
    let mut parsed = url::Url::parse(raw_url).expect("valid URL");
    let orig_host = parsed.host_str().unwrap_or("127.0.0.1").to_string();
    let orig_port = parsed.port().unwrap_or_else(|| {
        if parsed.scheme() == "redis" {
            6379
        } else {
            5432
        }
    });
    parsed
        .set_host(Some(&new_host_port.ip().to_string()))
        .unwrap();
    parsed.set_port(Some(new_host_port.port())).unwrap();
    (format!("{orig_host}:{orig_port}"), parsed.to_string())
}

#[tokio::test]
async fn real_valkey_partition_outbox_recovery_pg_advisory_fencing_and_soak() {
    let Ok(database_url) = std::env::var("DATABASE_URL") else {
        eprintln!("Skipping failover_partition_soak: DATABASE_URL not set");
        return;
    };
    let Ok(valkey_url) = std::env::var("VALKEY_URL") else {
        eprintln!("Skipping failover_partition_soak: VALKEY_URL not set");
        return;
    };

    // 1. Run migrations against real PostgreSQL
    let direct_pool = PgPoolOptions::new()
        .max_connections(16)
        .connect(&database_url)
        .await
        .expect("connect direct PostgreSQL");
    sqlx::migrate!("../../migrations")
        .run(&direct_pool)
        .await
        .expect("run migrations");

    // 2. Test PostgreSQL resource-level advisory lock fencing for cleanup leader (P2)
    let repo_a = PgLinkRepository::new(direct_pool.clone());
    let repo_b = PgLinkRepository::new(direct_pool.clone());
    let guard_a = repo_a
        .try_acquire_cleanup_advisory_lock()
        .await
        .unwrap()
        .expect("Replica A must acquire PostgreSQL session advisory lock");
    assert!(
        repo_b
            .try_acquire_cleanup_advisory_lock()
            .await
            .unwrap()
            .is_none(),
        "Replica B MUST be strictly blocked by PostgreSQL advisory lock even without Valkey lock"
    );
    guard_a.release().await;
    let guard_b = repo_b
        .try_acquire_cleanup_advisory_lock()
        .await
        .unwrap()
        .expect("Replica B must acquire PostgreSQL advisory lock immediately after release");
    guard_b.release().await;

    // 3. Test PostgreSQL TCP partition & clean recovery
    let (pg_upstream, _) = rewrite_url_host_port(&database_url, "127.0.0.1:1".parse().unwrap());
    let pg_proxy = FaultProxy::start(pg_upstream).await;
    let (_, proxied_pg_url) = rewrite_url_host_port(&database_url, pg_proxy.listen_addr);
    let proxied_pool = PgPoolOptions::new()
        .max_connections(4)
        .acquire_timeout(Duration::from_millis(800))
        .connect(&proxied_pg_url)
        .await
        .expect("connect PostgreSQL via proxy");
    let proxied_repo = PgLinkRepository::new(proxied_pool);
    assert!(proxied_repo.get_link("missing1").await.unwrap().is_none());

    pg_proxy.sever();
    assert!(
        proxied_repo.get_link("missing1").await.is_err(),
        "PostgreSQL queries MUST fail closed during network partition"
    );
    pg_proxy.heal();
    // Retry briefly for pool to establish fresh connection after partition heals
    let mut pg_recovered = false;
    for _ in 0..10 {
        if proxied_repo.get_link("missing1").await.is_ok() {
            pg_recovered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        pg_recovered,
        "PostgreSQL pool must recover cleanly after partition heals"
    );

    // 4. Real Valkey network partition + durable ACKed outbox delivery & dedup test (P1)
    let (vk_upstream, _) = rewrite_url_host_port(&valkey_url, "127.0.0.1:1".parse().unwrap());
    let vk_proxy = FaultProxy::start(vk_upstream).await;
    let (_, proxied_vk_url) = rewrite_url_host_port(&valkey_url, vk_proxy.listen_addr);

    let build_replica = |node_id: &str, vk_endpoint: String, pool: sqlx::PgPool| {
        let node = node_id.to_string();
        async move {
            let mut cfg = AppConfig::for_testing();
            cfg.node_id = node;
            let config = Arc::new(cfg);
            let clock = Arc::new(SystemClock);
            let ephemeral = Arc::new(ValkeyEphemeralStore::connect(&vk_endpoint).await.unwrap());
            let bus = Arc::new(ValkeyClusterBus::connect(&vk_endpoint).await.unwrap());
            let link_repo = Arc::new(PgLinkRepository::new(pool.clone()));
            let acct_repo = Arc::new(PgAccountRepository::new(pool.clone()));
            let admin_repo = Arc::new(PgAdminRepository::new(pool));
            let rep = Arc::new(ReputationEngine::new(
                vec![Arc::new(LocalDenylistProvider::default())],
                ephemeral.clone(),
                true,
            ));
            let pow = Arc::new(RuntimePowSettings::new(
                DynamicPowSettings::testing_default(8),
            ));
            let state = iced_api::AppState::assemble_with_bus(
                config,
                clock,
                link_repo,
                acct_repo,
                admin_repo,
                ephemeral,
                bus,
                Arc::new(TestGeoIpProvider::new()),
                Arc::new(TestIpIntelligence::default()),
                rep,
                pow,
            )
            .unwrap();
            state.signaling.start_cluster_listener().await.unwrap();
            state
        }
    };

    // Replica A connects to Valkey through the fault-injecting TCP proxy; Replica B connects directly.
    let node_a_id = format!("part-a-{}", Utc::now().timestamp_millis() % 100_000);
    let node_b_id = format!("part-b-{}", Utc::now().timestamp_millis() % 100_000);
    let rep_a = build_replica(&node_a_id, proxied_vk_url, direct_pool.clone()).await;
    let rep_b = build_replica(&node_b_id, valkey_url.clone(), direct_pool.clone()).await;

    let host_ip: IpAddr = "198.51.100.81".parse().unwrap();
    let peer_ip: IpAddr = "198.51.100.82".parse().unwrap();
    let room = rep_a
        .rooms
        .create_room(
            CreateRoomRequest {
                connection_mode: ConnectionMode::LocalNetworkOnly,
                explicit_relay_consent: false,
                ttl_seconds: Some(3600),
            },
            host_ip,
        )
        .await
        .unwrap();
    let (host_tx, mut host_rx) = mpsc::channel(64);
    let _reg_host = rep_a
        .signaling
        .register_host(&room.room_id, &room.host_token, host_tx)
        .await
        .unwrap();

    let adm = rep_b
        .rooms
        .request_admission(&room.room_id, peer_ip, "Firefox".into(), "Linux".into())
        .await
        .unwrap();
    let (peer_tx, _peer_rx) = mpsc::channel(64);
    let reg_peer = rep_b
        .signaling
        .register_peer(&room.room_id, &adm.admission_token, peer_ip, peer_tx)
        .await
        .unwrap();
    // Drain initial PeerJoined on Replica A
    let first = tokio::time::timeout(Duration::from_secs(3), host_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(first, ServerSignal::PeerJoined { .. }));

    // SEVER Replica A's TCP connection to Valkey!
    vk_proxy.sever();
    tokio::time::sleep(Duration::from_millis(150)).await;

    // While Replica A is completely partitioned, Peer on Replica B sends critical CryptoClientHello
    rep_b
        .signaling
        .handle_peer_signal(
            &reg_peer.room_uid,
            &reg_peer.peer_id,
            ClientSignal::CryptoClientHello {
                payload: "survived-valkey-partition".into(),
            },
        )
        .await
        .unwrap();

    // Hold partition for 500ms, then heal it -> Replica A must reconnect, claim outbox, deliver ONCE & ACK!
    tokio::time::sleep(Duration::from_millis(500)).await;
    vk_proxy.heal();

    let recovered = tokio::time::timeout(Duration::from_secs(6), host_rx.recv())
        .await
        .expect("Host on Replica A must receive message after Valkey partition heals")
        .unwrap();
    assert!(matches!(
        recovered,
        ServerSignal::CryptoClientHello { ref payload, .. } if payload == "survived-valkey-partition"
    ));

    // Confirm no duplicate delivery arrives across subsequent retry ticks
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert!(
        host_rx.try_recv().is_err(),
        "Dedup + ACK must prevent duplicate delivery after partition recovery"
    );

    // 5. Real Valkey idempotent rotation lost-reply recovery test (P1)
    let rot1 = rep_b
        .rooms
        .rotate_invitation(&room.room_id, &room.host_token)
        .await
        .unwrap();
    let rot2 = rep_b
        .rooms
        .rotate_invitation(&room.room_id, &room.host_token)
        .await
        .unwrap();
    assert_eq!(rot1.new_room_id, rot2.new_room_id);
    assert_eq!(rot1.rotation_epoch, rot2.rotation_epoch);
    assert_eq!(
        rep_b
            .rooms
            .request_admission(&room.room_id, peer_ip, "Chrome".into(), "Linux".into())
            .await
            .unwrap_err()
            .code,
        ErrorCode::RoomUnavailable
    );
    rep_b
        .rooms
        .close_room(&rot1.new_room_id, &room.host_token)
        .await
        .unwrap();
    rep_b
        .signaling
        .notify_room_closed(&rot1.room_uid, "done")
        .await;
    tokio::time::sleep(Duration::from_millis(150)).await;

    // 6. Sustained multi-replica soak test (60 full cross-replica room lifecycles with ACKed outbox)
    for i in 0..60u32 {
        let soak_ip: IpAddr = format!("198.51.101.{}", (i % 200) + 1).parse().unwrap();
        let r = rep_b
            .rooms
            .create_room(
                CreateRoomRequest {
                    connection_mode: ConnectionMode::LocalNetworkOnly,
                    explicit_relay_consent: false,
                    ttl_seconds: Some(300),
                },
                soak_ip,
            )
            .await
            .unwrap();
        let (htx, mut hrx) = mpsc::channel(16);
        let rh = rep_a
            .signaling
            .register_host(&r.room_id, &r.host_token, htx)
            .await
            .unwrap();
        let adm = rep_b
            .rooms
            .request_admission(&r.room_id, soak_ip, "Chrome".into(), "Linux".into())
            .await
            .unwrap();
        let (ptx, mut prx) = mpsc::channel(16);
        let rp = rep_b
            .signaling
            .register_peer(&r.room_id, &adm.admission_token, soak_ip, ptx)
            .await
            .unwrap();
        rep_b
            .signaling
            .handle_peer_signal(
                &rp.room_uid,
                &rp.peer_id,
                ClientSignal::CryptoClientHello {
                    payload: format!("soak-{i}"),
                },
            )
            .await
            .unwrap();

        let m1 = tokio::time::timeout(Duration::from_secs(3), hrx.recv())
            .await
            .unwrap()
            .unwrap();
        let m2 = tokio::time::timeout(Duration::from_secs(3), hrx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(m1, ServerSignal::PeerJoined { .. }));
        assert!(matches!(m2, ServerSignal::CryptoClientHello { .. }));

        rep_a
            .rooms
            .close_room(&r.room_id, &r.host_token)
            .await
            .unwrap();
        rep_a
            .signaling
            .notify_room_closed(&rh.room_uid, "soak_done")
            .await;
        let closed = tokio::time::timeout(Duration::from_secs(3), prx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(closed, ServerSignal::RoomClosed { .. }));
    }

    // Wait briefly for final ACKs and verify zero leaked handles and zero un-ACKed outbox items!
    tokio::time::sleep(Duration::from_millis(300)).await;
    let snap_a = rep_a.signaling.metrics_snapshot().await;
    let snap_b = rep_b.signaling.metrics_snapshot().await;
    assert_eq!(
        snap_a.active_local_hosts, 0,
        "no leaked local hosts on Replica A"
    );
    assert_eq!(
        snap_b.active_local_peers, 0,
        "no leaked local peers on Replica B"
    );
    assert!(
        snap_a.outbox_acked >= 120,
        "all soak critical frames must be explicitly ACKed"
    );
    let remaining_outbox = rep_b
        .ephemeral
        .outbox_claim_due(
            &node_outbox_data_key(&node_a_id),
            &node_outbox_pending_key(&node_a_id),
            64,
            1500,
            true,
        )
        .await
        .unwrap();
    assert!(
        remaining_outbox.is_empty(),
        "no un-ACKed outbox messages should remain after soak: {remaining_outbox:?}"
    );
}
