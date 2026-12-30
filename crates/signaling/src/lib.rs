use futures_util::StreamExt;
use iced_common::{generate_token, ApiError, ErrorCode, RoomState};
use iced_rooms::{
    room_admit_key, room_host_lease_key, room_peer_data_hash_key, room_peers_zset_key,
    room_state_key, AdmissionRecord, HostLease, RoomService, PEER_LEASE_TTL_SECS,
};
use iced_storage::{
    node_inbox_channel, node_outbox_data_key, node_outbox_pending_key, AtomicAdmitKeys,
    AtomicAdmitOutcome, AtomicAdmitParams, BusEvent, ClusterBus, MemoryClusterBus, PeerCasOutcome,
    PeerRemoveOutcome, CLUSTER_BROADCAST_CHANNEL,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::sync::{mpsc, Notify, RwLock};

/// Strict maximum WebSocket signaling message size (32 KiB).
/// Large enough for ML-KEM-768 keys & SDP, strictly prevents abuse or file tunneling via signaling.
pub const MAX_SIGNALING_MSG_BYTES: usize = 32 * 1024;
pub const MAX_PEERS_PER_ROOM: usize = 16;
/// Matches `iced_crypto::TransferSession::derive_lane` (`lane_id` in `1..=8`, plus primary lane `0` = 9 total lanes).
pub const MAX_PARALLEL_LANE_ID: u16 = 8;
const SIGNAL_SEND_TIMEOUT: Duration = Duration::from_secs(2);
/// The cluster listener serves every room of this replica, so one full queue may hold it up only briefly.
const CLUSTER_SEND_TIMEOUT: Duration = Duration::from_millis(50);
const PEER_CAS_MAX_RETRIES: usize = 12;
const NODE_OUTBOX_MAX_LEN: usize = 512;
/// Strictly greater than `HOST_LEASE_TTL_SECS` (45s) so buffered frames cannot expire while lease looks live.
const NODE_OUTBOX_TTL_SECS: u64 = 60;
const OUTBOX_RETRY_INTERVAL: Duration = Duration::from_millis(500);
const OUTBOX_INITIAL_RETRY_DELAY_MS: u64 = 400;
const OUTBOX_CLAIM_BACKOFF_MS: u64 = 1_500;
const OUTBOX_CLAIM_BATCH_SIZE: usize = 64;
const DEDUP_TTL: Duration = Duration::from_secs(60);
const DEDUP_MAX_ENTRIES: usize = 16_384;
const RECONCILE_INTERVAL: Duration = Duration::from_secs(15);
const RECONCILE_CONCURRENCY: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerAuthStage {
    /// Connected with single-use admission token; ONLY PAKE+PQ handshake messages allowed.
    Authenticating,
    /// PAKE+PQ succeeded; waiting for explicit Host approval. Still NO SDP/ICE allowed!
    AwaitingHostApproval,
    /// Host explicitly approved this peer; SDP/ICE negotiation permitted for this peer only.
    Approved,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OfferStage {
    Auto,
    TurnTls,
}

/// Messages sent from client -> signaling server.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientSignal {
    AuthHost {
        room_id: String,
        host_token: String,
    },
    AuthPeer {
        room_id: String,
        admission_token: String,
    },
    /// Receiver -> Host: PAKE + X25519 + ML-KEM-768 ClientHello (JSON string)
    CryptoClientHello {
        payload: String,
    },
    /// Host -> Receiver: PAKE + X25519 + ML-KEM-768 ServerHello (JSON string)
    CryptoServerHello {
        to_peer_id: String,
        payload: String,
    },
    /// Receiver -> Host: Key confirmation MAC (JSON string)
    CryptoClientConfirm {
        payload: String,
    },
    /// Receiver -> Host: Session-bound resume proof (strictly after fresh PQ auth, before WebRTC)
    CryptoResumeProof {
        proof: String,
    },
    /// Host -> Server: Result of PAKE + PQ key confirmation verification for a peer.
    HostAuthOutcome {
        peer_id: String,
        authenticated: bool,
    },
    /// Host -> Server: Explicitly approve a specific authenticated peer to start WebRTC & transfer.
    HostApprovePeer {
        peer_id: String,
    },
    /// Host -> Server: Reject or disconnect a specific peer.
    HostRejectPeer {
        peer_id: String,
    },
    /// WebRTC SDP Offer (STRICTLY gated on `PeerAuthStage::Approved`)
    RtcOffer {
        to_peer_id: String,
        sdp: String,
        stage: OfferStage,
        attempt_id: u32,
        lane_id: u16,
        #[serde(skip_serializing_if = "Option::is_none")]
        lane_incarnation: Option<u32>,
    },
    /// WebRTC SDP Answer (STRICTLY gated on `PeerAuthStage::Approved`)
    RtcAnswer {
        to_peer_id: String,
        sdp: String,
        attempt_id: u32,
        lane_id: u16,
        #[serde(skip_serializing_if = "Option::is_none")]
        lane_incarnation: Option<u32>,
    },
    /// WebRTC ICE Candidate (STRICTLY gated on `PeerAuthStage::Approved`)
    RtcIceCandidate {
        to_peer_id: String,
        candidate: serde_json::Value,
        attempt_id: u32,
        lane_id: u16,
        #[serde(skip_serializing_if = "Option::is_none")]
        lane_incarnation: Option<u32>,
    },
    Ping,
}

/// Messages sent from signaling server -> client.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerSignal {
    Authenticated {
        role: String,
        room_id: String,
        peer_id: String,
    },
    PeerJoined {
        peer_id: String,
        peer_name: String,
        browser_family: String,
        os_label: String,
        stage: PeerAuthStage,
    },
    PeerAuthUpdated {
        peer_id: String,
        stage: PeerAuthStage,
    },
    PeerApproved {
        peer_id: String,
    },
    PeerRejected {
        peer_id: String,
    },
    PeerDisconnected {
        peer_id: String,
    },
    CryptoClientHello {
        from_peer_id: String,
        payload: String,
    },
    CryptoServerHello {
        from_peer_id: String,
        payload: String,
    },
    CryptoClientConfirm {
        from_peer_id: String,
        payload: String,
    },
    CryptoResumeProof {
        from_peer_id: String,
        proof: String,
    },
    RtcOffer {
        from_peer_id: String,
        sdp: String,
        stage: OfferStage,
        attempt_id: u32,
        lane_id: u16,
        #[serde(skip_serializing_if = "Option::is_none")]
        lane_incarnation: Option<u32>,
    },
    RtcAnswer {
        from_peer_id: String,
        sdp: String,
        attempt_id: u32,
        lane_id: u16,
        #[serde(skip_serializing_if = "Option::is_none")]
        lane_incarnation: Option<u32>,
    },
    RtcIceCandidate {
        from_peer_id: String,
        candidate: serde_json::Value,
        attempt_id: u32,
        lane_id: u16,
        #[serde(skip_serializing_if = "Option::is_none")]
        lane_incarnation: Option<u32>,
    },
    RoomFrozen {
        title: String,
        message: String,
        failed_attempts: u32,
    },
    RoomClosed {
        reason: String,
    },
    Error {
        code: ErrorCode,
        message: String,
    },
    Pong,
}

/// Distributed peer metadata stored in Valkey (`room:{room_uid}:peer_data` HASH).
/// Authoritative across all replicas; stores keyed `ip_hash` (never raw peer IP).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct DistributedPeerRecord {
    peer_id: String,
    node_id: String,
    ip_hash: String,
    peer_name: String,
    browser_family: String,
    os_label: String,
    stage: PeerAuthStage,
    sent_hello: bool,
    /// Host connection that got the ClientHello. No other one can finish this handshake.
    #[serde(default)]
    hello_generation: u64,
    /// The ServerHello lets the peer check one PIN guess, so from here on leaving counts as a failure.
    #[serde(default)]
    received_server_hello: bool,
    sent_confirm: bool,
    sent_resume_proof: bool,
}

impl DistributedPeerRecord {
    fn has_unproven_guess(&self) -> bool {
        self.received_server_hello && self.stage == PeerAuthStage::Authenticating
    }

    /// The handshake needs messages that only an earlier host connection may have got.
    fn is_stranded(&self, host_generation: Option<u64>) -> bool {
        self.sent_hello
            && self.stage == PeerAuthStage::Authenticating
            && host_generation != Some(self.hello_generation)
    }
}

/// Cross-replica signaling envelope transported over `ClusterBus` (Valkey Pub/Sub).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ClusterEnvelope {
    /// Unicast signal delivered to the replica currently holding the room's Host WebSocket.
    ToHost {
        room_uid: String,
        expected_generation: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        msg_id: Option<String>,
        signal: ServerSignal,
    },
    /// Unicast signal delivered to the replica currently holding `peer_id`'s WebSocket.
    ToPeer {
        room_uid: String,
        peer_id: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        msg_id: Option<String>,
        signal: ServerSignal,
    },
    /// Evicts a superseded Host socket on another replica after a newer Host claimed ownership.
    HostSuperseded {
        room_uid: String,
        new_generation: u64,
    },
    /// Cluster-wide RoomFrozen notification (delivers to Host + AwaitingHostApproval/Approved peers).
    RoomFrozen {
        room_uid: String,
        failed_attempts: u32,
    },
    /// Cluster-wide RoomClosed notification (delivers to Host + ALL peers and drops local sockets).
    RoomClosed { room_uid: String, reason: String },
    /// Cluster-wide invitation rotation event: updates `active_room_id` on Host + Approved peers
    /// and evicts unapproved peers on every replica.
    RoomRotated { room_uid: String },
}

struct LocalHostHandle {
    lease: HostLease,
    active_room_id: Arc<RwLock<String>>,
    tx: mpsc::Sender<ServerSignal>,
    /// A true entry means this host owes the receiver a ServerHello. During an
    /// outage only those admissions can be abandoned without a store lookup.
    receivers: std::sync::Mutex<HashMap<String, bool>>,
}

impl LocalHostHandle {
    fn receivers(&self) -> std::sync::MutexGuard<'_, HashMap<String, bool>> {
        self.receivers.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn enqueue(&self, slot: mpsc::Permit<'_, ServerSignal>, signal: ServerSignal) {
        match &signal {
            ServerSignal::PeerJoined { peer_id, .. } => {
                let mut receivers = self.receivers();
                receivers.entry(peer_id.clone()).or_default();
                slot.send(signal);
            }
            ServerSignal::CryptoClientHello { from_peer_id, .. } => {
                self.receivers().insert(from_peer_id.clone(), true);
                slot.send(signal);
            }
            ServerSignal::PeerAuthUpdated { peer_id, .. }
            | ServerSignal::PeerApproved { peer_id } => {
                if let Some(waiting) = self.receivers().get_mut(peer_id) {
                    *waiting = false;
                }
                slot.send(signal);
            }
            ServerSignal::PeerDisconnected { peer_id } => {
                let mut receivers = self.receivers();
                let id = peer_id.clone();
                slot.send(signal);
                receivers.remove(&id);
            }
            _ => slot.send(signal),
        }
    }
}

struct LocalPeerHandle {
    // The host may have marked the guess in the store but lost the reply before dispatch.
    hello_sent: bool,
    active_room_id: Arc<RwLock<String>>,
    tx: mpsc::Sender<ServerSignal>,
}

#[derive(Default)]
struct LocalRoomSockets {
    host: Option<Arc<LocalHostHandle>>,
    peers: HashMap<String, LocalPeerHandle>,
    /// Monotonic local lifecycle watermarks to prevent stale out-of-order rotation/freeze events
    /// from rolling back newer state.
    rotation_epoch: u64,
    state_version: u64,
}

pub struct RegisteredHost {
    pub room_uid: String,
    pub host_peer_id: String,
    pub lease: HostLease,
    pub generation: u64,
    /// Dynamically updated across all replicas if the Host rotates the room invitation ID.
    pub active_room_id: Arc<RwLock<String>>,
}

pub struct RegisteredPeer {
    pub room_uid: String,
    pub peer_id: String,
    /// Dynamically updated across all replicas if the Host rotates the room invitation ID while approved.
    pub active_room_id: Arc<RwLock<String>>,
}

/// Lock-free signaling metrics snapshot for Prometheus `/metrics` exposition (zero PII/room_id labels).
#[derive(Debug, Default)]
pub struct SignalingMetricsSnapshot {
    pub active_local_hosts: u64,
    pub active_local_peers: u64,
    pub cross_replica_relays: u64,
    pub local_relays: u64,
    pub outbox_buffered: u64,
    pub outbox_enqueued: u64,
    pub outbox_acked: u64,
    pub outbox_retries: u64,
    pub outbox_deduped: u64,
    pub undelivered_relays: u64,
    pub room_freezes: u64,
    pub room_rotations: u64,
    pub room_closures: u64,
    pub bus_resyncs: u64,
    pub bus_reconnects: u64,
}

fn validate_lane(lane_id: u16, incarnation: Option<u32>) -> Result<(), ApiError> {
    if lane_id > MAX_PARALLEL_LANE_ID || (lane_id != 0 && !matches!(incarnation, Some(1..))) {
        return Err(ApiError::new(
            ErrorCode::BadRequest,
            "Invalid lane or incarnation.",
        ));
    }
    Ok(())
}

fn is_critical_signal(sig: &ServerSignal) -> bool {
    !matches!(
        sig,
        ServerSignal::Pong | ServerSignal::RtcIceCandidate { .. }
    )
}

#[derive(Default)]
struct DeduplicationCache {
    seen: std::sync::Mutex<HashMap<String, std::time::Instant>>,
}

impl DeduplicationCache {
    fn is_seen(&self, id: &str) -> bool {
        let now = std::time::Instant::now();
        let mut guard = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        match guard.get_mut(id) {
            Some(ts) if now.saturating_duration_since(*ts) <= DEDUP_TTL => {
                // A message whose ACK keeps failing is retried for longer than the TTL
                *ts = now;
                true
            }
            _ => false,
        }
    }

    fn mark_seen(&self, id: &str) {
        let now = std::time::Instant::now();
        let mut guard = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= DEDUP_MAX_ENTRIES / 4 {
            guard.retain(|_, ts| now.saturating_duration_since(*ts) <= DEDUP_TTL);
        }
        if guard.len() >= DEDUP_MAX_ENTRIES {
            // Bounded eviction of oldest half if flooded beyond 16k distinct IDs within 60s
            let mut entries: Vec<(String, std::time::Instant)> = guard.drain().collect();
            entries.sort_by_key(|(_, ts)| *ts);
            for (k, ts) in entries.into_iter().skip(DEDUP_MAX_ENTRIES / 2) {
                guard.insert(k, ts);
            }
        }
        guard.insert(id.to_string(), now);
    }
}

// A failed dispatch may already have reached the other page. Retry only the checks before it.
async fn check_signal<T, F>(mut check: impl FnMut() -> F) -> Result<T, ApiError>
where
    F: std::future::Future<Output = Result<T, ApiError>>,
{
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            match check().await {
                Err(e) if e.code == ErrorCode::ServiceUnavailable => {
                    tokio::time::sleep(Duration::from_millis(250)).await
                }
                result => return result,
            }
        }
    })
    .await
    .map_err(|_| ApiError::new(ErrorCode::ServiceUnavailable, "Room store unavailable."))?
}

/// The answer to a host whose lease is not in the store. Only a takeover is final: a host page that
/// is told `UNAUTHORIZED` drops the room and the selected files, otherwise it connects again.
fn host_lease_lost(current: &Result<Option<HostLease>, ApiError>) -> ApiError {
    match current {
        Ok(Some(_)) => ApiError::new(
            ErrorCode::Unauthorized,
            "Superseded by a newer Host connection.",
        ),
        _ => ApiError::new(
            ErrorCode::ServiceUnavailable,
            "Host connection lost. Please reconnect.",
        ),
    }
}

async fn deliver_local(tx: &mpsc::Sender<ServerSignal>, msg: ServerSignal) -> Result<(), ApiError> {
    reserve_local(tx).await?.send(msg);
    Ok(())
}

async fn reserve_local(
    tx: &mpsc::Sender<ServerSignal>,
) -> Result<mpsc::Permit<'_, ServerSignal>, ApiError> {
    match tokio::time::timeout(SIGNAL_SEND_TIMEOUT, tx.reserve()).await {
        Ok(Ok(slot)) => Ok(slot),
        Ok(Err(_)) => Err(ApiError::new(
            ErrorCode::RoomUnavailable,
            "Target peer disconnected.",
        )),
        Err(_) => Err(ApiError::new(
            ErrorCode::ServiceUnavailable,
            "Target signaling socket is congested.",
        )),
    }
}

/// Tell a socket about a state that already changed, without waiting for it. A socket too slow to
/// take the notice closes anyway once it fails to renew its lease, within 15 seconds.
fn send_notice(tx: &mpsc::Sender<ServerSignal>, msg: ServerSignal) {
    let _ = tx.try_send(msg);
}

/// Distributed, multi-replica WebSocket signaling hub.
///
/// Local memory holds **ONLY** live WebSocket `mpsc::Sender` handles for connections terminated on
/// this replica. Room ownership (`HostLease` + monotonic fencing generation), peer auth stages,
/// single-use handshake flags, and room lifecycle state live atomically in Valkey, while cross-replica
/// frames and control events travel over `ClusterBus` (Valkey Pub/Sub) with automatic reconnect resync.
pub struct SignalingHub {
    node_id: String,
    local_rooms: RwLock<HashMap<String, LocalRoomSockets>>,
    room_service: Arc<RoomService>,
    cluster_bus: Arc<dyn ClusterBus>,
    dedup: DeduplicationCache,
    outbox_seq: AtomicU64,
    cross_replica_relays: AtomicU64,
    local_relays: AtomicU64,
    outbox_buffered: AtomicU64,
    outbox_enqueued: AtomicU64,
    outbox_acked: AtomicU64,
    outbox_retries: AtomicU64,
    outbox_deduped: AtomicU64,
    undelivered_relays: AtomicU64,
    room_freezes: AtomicU64,
    room_rotations: AtomicU64,
    room_closures: AtomicU64,
    bus_resyncs: AtomicU64,
    #[cfg(test)]
    paused_until: std::sync::Mutex<Option<tokio::time::Instant>>,
    #[cfg(test)]
    fail_next_peer_read: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    lose_write_reply: std::sync::atomic::AtomicBool,
}

impl SignalingHub {
    /// Create a single-node hub backed by an in-memory cluster bus (convenience constructor for tests).
    pub fn new(room_service: Arc<RoomService>) -> Self {
        Self::new_with_bus(
            format!("node-{}", &generate_token()[..10]),
            room_service,
            Arc::new(MemoryClusterBus::new()),
        )
    }

    /// Create a multi-replica hub with an explicit `node_id` and shared `ClusterBus`.
    /// Call `Arc::new(hub).start_cluster_listener().await` before serving cross-replica traffic.
    pub fn new_with_bus(
        node_id: String,
        room_service: Arc<RoomService>,
        cluster_bus: Arc<dyn ClusterBus>,
    ) -> Self {
        Self {
            node_id,
            local_rooms: RwLock::new(HashMap::new()),
            room_service,
            cluster_bus,
            dedup: DeduplicationCache::default(),
            outbox_seq: AtomicU64::new(1),
            cross_replica_relays: AtomicU64::new(0),
            local_relays: AtomicU64::new(0),
            outbox_buffered: AtomicU64::new(0),
            outbox_enqueued: AtomicU64::new(0),
            outbox_acked: AtomicU64::new(0),
            outbox_retries: AtomicU64::new(0),
            outbox_deduped: AtomicU64::new(0),
            undelivered_relays: AtomicU64::new(0),
            room_freezes: AtomicU64::new(0),
            room_rotations: AtomicU64::new(0),
            room_closures: AtomicU64::new(0),
            bus_resyncs: AtomicU64::new(0),
            #[cfg(test)]
            paused_until: Default::default(),
            #[cfg(test)]
            fail_next_peer_read: Default::default(),
            #[cfg(test)]
            lose_write_reply: Default::default(),
        }
    }

    fn next_outbox_msg_id(&self) -> String {
        // Monotonic 16-hex-digit sequence prefix guarantees strict FIFO ordering in Valkey ZSET
        // tie-breaking when multiple signals are enqueued within the same millisecond.
        let seq = self.outbox_seq.fetch_add(1, Ordering::Relaxed);
        let tok = generate_token();
        let suffix = &tok[..tok.len().min(16)];
        format!("{seq:016x}-{suffix}")
    }

    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    pub fn cluster_bus(&self) -> &Arc<dyn ClusterBus> {
        &self.cluster_bus
    }

    /// Start the background cluster Pub/Sub subscriber for this replica's unicast inbox
    /// (`iced:node:{node_id}`) and cluster broadcast channel (`iced:cluster:broadcast`).
    /// Awaits initial subscription readiness so no early events are missed.
    pub async fn start_cluster_listener(self: &Arc<Self>) -> Result<(), ApiError> {
        let channels = vec![
            node_inbox_channel(&self.node_id),
            CLUSTER_BROADCAST_CHANNEL.to_string(),
        ];
        let mut sub = self.cluster_bus.subscribe(channels).await.map_err(|_| {
            ApiError::new(ErrorCode::ServiceUnavailable, "Cluster bus unavailable.")
        })?;

        // One round trip or more per room, so not in the task that delivers messages
        let resync = Arc::new(Notify::new());
        let reconciler = tokio::spawn({
            let (hub, resync) = (Arc::clone(self), resync.clone());
            async move {
                let mut tick = tokio::time::interval(RECONCILE_INTERVAL);
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                tick.tick().await;
                loop {
                    // The timer heals a dropped broadcast even without a reconnect event
                    tokio::select! {
                        _ = tick.tick() => {}
                        _ = resync.notified() => {}
                    }
                    hub.reconcile_local_rooms().await;
                }
            }
        });

        let hub = Arc::clone(self);
        // Non-destructively claim & deliver any pending outbox frames before subscriber became active
        hub.claim_and_deliver_outbox(true).await;
        tokio::spawn(async move {
            let mut outbox_tick = tokio::time::interval(OUTBOX_RETRY_INTERVAL);
            outbox_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            outbox_tick.tick().await;
            loop {
                tokio::select! {
                    ev = sub.recv() => {
                        let Some(ev) = ev else { break; };
                        match ev {
                            BusEvent::Message { payload, .. } => {
                                if let Ok(env) = serde_json::from_str::<ClusterEnvelope>(&payload) {
                                    hub.handle_cluster_envelope(env).await;
                                }
                            }
                            BusEvent::Reconnected => {
                                hub.bus_resyncs.fetch_add(1, Ordering::Relaxed);
                                hub.claim_and_deliver_outbox(true).await;
                                resync.notify_one();
                            }
                        }
                    }
                    _ = outbox_tick.tick() => {
                        if !hub.local_rooms.read().await.is_empty() {
                            hub.claim_and_deliver_outbox(false).await;
                        }
                    }
                }
            }
            reconciler.abort();
        });
        Ok(())
    }

    /// Non-destructively claim due messages from this replica's durable outbox, deliver them to local
    /// WebSocket queues with per-ID deduplication, and explicitly ACK ONLY after confirmed delivery.
    pub async fn claim_and_deliver_outbox(self: &Arc<Self>, force_all: bool) {
        let data_key = node_outbox_data_key(&self.node_id);
        let pending_key = node_outbox_pending_key(&self.node_id);
        let Ok(items) = self
            .room_service
            .ephemeral()
            .outbox_claim_due(
                &data_key,
                &pending_key,
                // A new ClientHello must not overtake its PeerJoined on reconnect.
                if force_all {
                    NODE_OUTBOX_MAX_LEN
                } else {
                    OUTBOX_CLAIM_BATCH_SIZE
                },
                OUTBOX_CLAIM_BACKOFF_MS,
                force_all,
            )
            .await
        else {
            return;
        };
        for (msg_id, payload) in items {
            if !force_all {
                self.outbox_retries.fetch_add(1, Ordering::Relaxed);
            }
            match serde_json::from_str::<ClusterEnvelope>(&payload) {
                Ok(env) => {
                    self.handle_cluster_envelope(env).await;
                }
                Err(_) => {
                    // Malformed payload cannot ever succeed -> ack & remove
                    let _ = self
                        .room_service
                        .ephemeral()
                        .outbox_ack(&data_key, &pending_key, &msg_id)
                        .await;
                }
            }
        }
    }

    async fn ack_outbox_msg(&self, msg_id: Option<&str>) {
        let Some(id) = msg_id else {
            return;
        };
        let data_key = node_outbox_data_key(&self.node_id);
        let pending_key = node_outbox_pending_key(&self.node_id);
        if matches!(
            self.room_service
                .ephemeral()
                .outbox_ack(&data_key, &pending_key, id)
                .await,
            Ok(true)
        ) {
            self.outbox_acked.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub async fn metrics_snapshot(&self) -> SignalingMetricsSnapshot {
        let map = self.local_rooms.read().await;
        let mut hosts = 0u64;
        let mut peers = 0u64;
        for sockets in map.values() {
            if sockets.host.is_some() {
                hosts += 1;
            }
            peers += sockets.peers.len() as u64;
        }
        SignalingMetricsSnapshot {
            active_local_hosts: hosts,
            active_local_peers: peers,
            cross_replica_relays: self.cross_replica_relays.load(Ordering::Relaxed),
            local_relays: self.local_relays.load(Ordering::Relaxed),
            outbox_buffered: self.outbox_buffered.load(Ordering::Relaxed),
            outbox_enqueued: self.outbox_enqueued.load(Ordering::Relaxed),
            outbox_acked: self.outbox_acked.load(Ordering::Relaxed),
            outbox_retries: self.outbox_retries.load(Ordering::Relaxed),
            outbox_deduped: self.outbox_deduped.load(Ordering::Relaxed),
            undelivered_relays: self.undelivered_relays.load(Ordering::Relaxed),
            room_freezes: self.room_freezes.load(Ordering::Relaxed),
            room_rotations: self.room_rotations.load(Ordering::Relaxed),
            room_closures: self.room_closures.load(Ordering::Relaxed),
            bus_resyncs: self.bus_resyncs.load(Ordering::Relaxed),
            bus_reconnects: self.cluster_bus.reconnect_count(),
        }
    }

    async fn handle_cluster_envelope(self: &Arc<Self>, env: ClusterEnvelope) {
        match env {
            ClusterEnvelope::ToHost {
                room_uid,
                expected_generation,
                msg_id,
                signal,
            } => {
                if let Some(ref id) = msg_id {
                    if self.dedup.is_seen(id) {
                        self.outbox_deduped.fetch_add(1, Ordering::Relaxed);
                        self.ack_outbox_msg(Some(id.as_str())).await;
                        return;
                    }
                }
                let host = {
                    let map = self.local_rooms.read().await;
                    map.get(&room_uid)
                        .and_then(|r| r.host.as_ref())
                        .filter(|h| h.lease.generation == expected_generation)
                        .cloned()
                };
                if let Some(host) = host {
                    match tokio::time::timeout(CLUSTER_SEND_TIMEOUT, host.tx.reserve()).await {
                        Ok(Ok(slot)) => {
                            host.enqueue(slot, signal);
                            if let Some(ref id) = msg_id {
                                self.dedup.mark_seen(id);
                            }
                        }
                        Ok(Err(_)) => {} // The socket is gone already
                        Err(_) => {
                            // Off the list at once, so it cannot hold up the listener again. The
                            // rest waits for the store.
                            let lease = host.lease.clone();
                            self.remove_local_host(&room_uid, &lease).await;
                            let hub = Arc::clone(self);
                            tokio::spawn(
                                async move { hub.disconnect_host(&room_uid, &lease).await },
                            );
                        }
                    }
                }
                // Delivered, or nobody left to deliver to: either way a retry is pointless.
                self.ack_outbox_msg(msg_id.as_deref()).await;
            }
            ClusterEnvelope::ToPeer {
                room_uid,
                peer_id,
                msg_id,
                signal,
            } => {
                if let Some(ref id) = msg_id {
                    if self.dedup.is_seen(id) {
                        self.outbox_deduped.fetch_add(1, Ordering::Relaxed);
                        self.ack_outbox_msg(Some(id.as_str())).await;
                        return;
                    }
                }
                let tx = {
                    let map = self.local_rooms.read().await;
                    map.get(&room_uid)
                        .and_then(|r| r.peers.get(&peer_id))
                        .map(|p| p.tx.clone())
                };
                if let Some(tx) = tx {
                    let is_server_hello = matches!(signal, ServerSignal::CryptoServerHello { .. });
                    match tokio::time::timeout(CLUSTER_SEND_TIMEOUT, tx.reserve()).await {
                        Ok(Ok(slot)) => {
                            self.enqueue_peer(&room_uid, &peer_id, slot, signal).await;
                            if let Some(ref id) = msg_id {
                                self.dedup.mark_seen(id);
                            }
                        }
                        Ok(Err(_)) if !is_server_hello => {} // The socket is gone already
                        _ => {
                            // Off the list at once, so it cannot hold up the listener again. The
                            // rest waits for the store and the host.
                            let peer = self.remove_local_peer(&room_uid, &peer_id).await;
                            let hub = Arc::clone(self);
                            tokio::spawn(async move {
                                if is_server_hello {
                                    hub.abandon_admission(&room_uid, &peer_id, None).await;
                                } else if let Some(peer) = peer {
                                    hub.finish_disconnect(&room_uid, &peer_id, peer.hello_sent)
                                        .await;
                                }
                            });
                        }
                    }
                }
                self.ack_outbox_msg(msg_id.as_deref()).await;
            }
            ClusterEnvelope::HostSuperseded {
                room_uid,
                new_generation,
            } => {
                let evicted_tx = {
                    let mut map = self.local_rooms.write().await;
                    let mut out = None;
                    if let Some(room) = map.get_mut(&room_uid) {
                        if let Some(ref host) = room.host {
                            if host.lease.generation < new_generation {
                                out = room.host.take().map(|h| h.tx.clone());
                            }
                        }
                        if room.host.is_none() && room.peers.is_empty() {
                            map.remove(&room_uid);
                        }
                    }
                    out
                };
                if let Some(tx) = evicted_tx {
                    send_notice(
                        &tx,
                        ServerSignal::Error {
                            code: ErrorCode::Unauthorized,
                            message: "Superseded by a newer Host connection.".into(),
                        },
                    );
                }
            }
            ClusterEnvelope::RoomFrozen {
                room_uid,
                failed_attempts,
            } => {
                self.deliver_local_room_frozen(&room_uid, failed_attempts)
                    .await;
            }
            ClusterEnvelope::RoomClosed { room_uid, reason } => {
                self.deliver_local_room_closed(&room_uid, &reason).await;
            }
            ClusterEnvelope::RoomRotated { room_uid } => {
                self.apply_local_room_rotated(&room_uid).await;
            }
        }
    }

    /// Reconcile every locally connected room against authoritative Valkey state after a Pub/Sub
    /// reconnect OR on the independent 15s periodic reconciliation timer.
    /// Captures local candidate snapshots before I/O so newly joined handles are never evicted by stale reads,
    /// and never evicts local sockets on transient backend errors.
    pub async fn reconcile_local_rooms(&self) {
        let snapshots: Vec<_> = {
            let map = self.local_rooms.read().await;
            map.iter()
                .map(|(uid, local)| {
                    (
                        uid.clone(),
                        local.host.as_ref().map(|h| h.lease.clone()),
                        local.peers.keys().cloned().collect(),
                        local
                            .host
                            .as_ref()
                            .map(|h| h.receivers().keys().cloned().collect()),
                    )
                })
                .collect()
        };

        futures_util::stream::iter(snapshots)
            .for_each_concurrent(
                RECONCILE_CONCURRENCY,
                |(uid, lease, peer_ids, receivers)| {
                    self.reconcile_local_room(uid, lease, peer_ids, receivers.unwrap_or_default())
                },
            )
            .await;
    }

    async fn reconcile_local_room(
        &self,
        uid: String,
        observed_host_lease: Option<HostLease>,
        observed_peer_ids: Vec<String>,
        known_receivers: HashSet<String>,
    ) {
        let room = match self.room_service.load_active_room_by_uid(&uid).await {
            Ok(room) => room,
            Err(e) if e.code == ErrorCode::RoomUnavailable => {
                // Authoritatively closed or expired -> close only handles observed prior to I/O
                // (or entire room since the room UID itself no longer exists).
                self.deliver_local_room_closed(&uid, "Room closed or expired.")
                    .await;
                return;
            }
            Err(_) => {
                // Transient Valkey/backend error: preserve local sockets and retry next tick!
                return;
            }
        };

        // Sync public invitation ID if rotation_epoch/version advanced
        let needs_rotation_sync = {
            let map = self.local_rooms.read().await;
            if let Some(local) = map.get(&uid) {
                room.rotation_epoch > local.rotation_epoch
                    || local.host.as_ref().is_some_and(|h| {
                        h.active_room_id
                            .try_read()
                            .is_ok_and(|id| *id != room.room_id)
                    })
            } else {
                false
            }
        };
        if needs_rotation_sync {
            self.apply_local_room_rotated(&uid).await;
        }

        if room.state == RoomState::Frozen {
            self.deliver_local_room_frozen(&uid, room.failed_auth_attempts)
                .await;
        }

        // Reconcile local Host lease ownership (skip on transient error; evict ONLY exact observed lease!)
        // A host whose lease merely lapsed is closed by its next ping and connects again.
        if let Some(expected_lease) = observed_host_lease {
            if let Ok(Some(live_lease)) = self.room_service.get_host_lease(&uid).await {
                if live_lease != expected_lease {
                    let superseded_host_tx = {
                        let mut map = self.local_rooms.write().await;
                        let mut out = None;
                        if let Some(local) = map.get_mut(&uid) {
                            if local
                                .host
                                .as_ref()
                                .map(|h| h.lease == expected_lease)
                                .unwrap_or(false)
                            {
                                out = local.host.take().map(|x| x.tx.clone());
                            }
                            if local.host.is_none() && local.peers.is_empty() {
                                map.remove(&uid);
                            }
                        }
                        out
                    };
                    if let Some(tx) = superseded_host_tx {
                        send_notice(
                            &tx,
                            ServerSignal::Error {
                                code: ErrorCode::Unauthorized,
                                message: "Superseded by a newer Host connection.".into(),
                            },
                        );
                    }
                }
            }
        }

        // Reconcile local Peers against authoritative live Valkey roster
        // (skip on transient error; ONLY evict candidates that existed prior to I/O!)
        if !observed_peer_ids.is_empty() || !known_receivers.is_empty() {
            let Ok(live_peers) = self
                .room_service
                .ephemeral()
                .list_live_peers(&room_peers_zset_key(&uid), &room_peer_data_hash_key(&uid))
                .await
            else {
                return;
            };
            let candidate_set: HashSet<String> = observed_peer_ids.into_iter().collect();
            self.abandon_stranded_admissions(&uid, &live_peers, &candidate_set)
                .await;
            let live_ids: HashSet<String> = live_peers.into_iter().map(|(pid, _)| pid).collect();

            let evicted_peer_txs = {
                let mut map = self.local_rooms.write().await;
                let mut evicted = Vec::new();
                if let Some(local) = map.get_mut(&uid) {
                    // Their replica crashed or their lease lapsed, so nobody told the host
                    if let Some(host) = &local.host {
                        let mut receivers = host.receivers();
                        for peer_id in known_receivers.difference(&live_ids) {
                            if receivers.contains_key(peer_id) {
                                let Ok(slot) = host.tx.try_reserve() else {
                                    break;
                                };
                                slot.send(ServerSignal::PeerDisconnected {
                                    peer_id: peer_id.clone(),
                                });
                                receivers.remove(peer_id);
                            }
                        }
                    }
                    local.peers.retain(|pid, handle| {
                        if !candidate_set.contains(pid) || live_ids.contains(pid) {
                            true
                        } else {
                            evicted.push((pid.clone(), handle.tx.clone()));
                            false
                        }
                    });
                    if local.host.is_none() && local.peers.is_empty() {
                        map.remove(&uid);
                    }
                }
                evicted
            };
            for (pid, tx) in evicted_peer_txs {
                // Not a rejection, which would end a running transfer: its lease may have lapsed
                send_notice(&tx, ServerSignal::PeerDisconnected { peer_id: pid });
            }
        }
    }

    fn buffered_signal(&self, mut env: ClusterEnvelope) -> Result<(String, String), ApiError> {
        let id = self.next_outbox_msg_id();
        match &mut env {
            ClusterEnvelope::ToHost { msg_id, .. } | ClusterEnvelope::ToPeer { msg_id, .. } => {
                *msg_id = Some(id.clone());
            }
            _ => unreachable!("only unicast signals use the outbox"),
        }
        let payload = serde_json::to_string(&env)
            .map_err(|_| ApiError::new(ErrorCode::InternalError, "Envelope encode failed."))?;
        Ok((id, payload))
    }

    async fn route_to_host(
        &self,
        room_uid: &str,
        lease: &HostLease,
        signal: ServerSignal,
    ) -> Result<(), ApiError> {
        if lease.node_id == self.node_id {
            self.local_relays.fetch_add(1, Ordering::Relaxed);
            let host = {
                let map = self.local_rooms.read().await;
                map.get(room_uid).and_then(|r| {
                    r.host
                        .as_ref()
                        .filter(|h| h.lease.generation == lease.generation)
                        .cloned()
                })
            }
            .ok_or_else(|| ApiError::new(ErrorCode::RoomUnavailable, "Host offline."))?;
            host.enqueue(reserve_local(&host.tx).await?, signal);
            Ok(())
        } else {
            let msg_id = is_critical_signal(&signal).then(|| self.next_outbox_msg_id());
            let env = ClusterEnvelope::ToHost {
                room_uid: room_uid.to_string(),
                expected_generation: lease.generation,
                msg_id: msg_id.clone(),
                signal,
            };
            let payload = serde_json::to_string(&env)
                .map_err(|_| ApiError::new(ErrorCode::InternalError, "Envelope encode failed."))?;
            let data_key = node_outbox_data_key(&lease.node_id);
            let pending_key = node_outbox_pending_key(&lease.node_id);

            // Critical signals (PAKE handshake, PeerJoined, SDP, approvals, closures) are written to
            // the target node's durable ACKed outbox BEFORE firing the Pub/Sub doorbell so even a
            // mid-flight Pub/Sub drop or subscriber crash never loses the frame!
            if let Some(msg_id) = &msg_id {
                let enqueued = self
                    .room_service
                    .ephemeral()
                    .outbox_enqueue(
                        &data_key,
                        &pending_key,
                        msg_id,
                        &payload,
                        NODE_OUTBOX_MAX_LEN,
                        NODE_OUTBOX_TTL_SECS,
                        OUTBOX_INITIAL_RETRY_DELAY_MS,
                    )
                    .await
                    .map_err(|_| {
                        ApiError::new(ErrorCode::ServiceUnavailable, "Cluster outbox unavailable.")
                    })?;
                if !enqueued {
                    self.undelivered_relays.fetch_add(1, Ordering::Relaxed);
                    return Err(ApiError::new(
                        ErrorCode::ServiceUnavailable,
                        "Target host replica signaling outbox is full; please retry.",
                    ));
                }
                self.outbox_enqueued.fetch_add(1, Ordering::Relaxed);
            }

            let receivers = self
                .cluster_bus
                .publish(&node_inbox_channel(&lease.node_id), &payload)
                .await
                .unwrap_or(0);
            if receivers > 0 {
                self.cross_replica_relays.fetch_add(1, Ordering::Relaxed);
                return Ok(());
            }

            // Zero active subscribers on target node's Pub/Sub channel:
            // verify whether the host lease is still live (brief Pub/Sub reconnect) or dead/superseded!
            let still_owner = self
                .room_service
                .get_host_lease(room_uid)
                .await?
                .map(|cur| cur == *lease)
                .unwrap_or(false);
            if !still_owner {
                if let Some(msg_id) = &msg_id {
                    let _ = self
                        .room_service
                        .ephemeral()
                        .outbox_ack(&data_key, &pending_key, msg_id)
                        .await;
                }
                self.undelivered_relays.fetch_add(1, Ordering::Relaxed);
                return Err(ApiError::new(
                    ErrorCode::RoomUnavailable,
                    "Target host replica is offline.",
                ));
            }
            if msg_id.is_none() {
                let (msg_id, payload) = self.buffered_signal(env)?;
                let enqueued = self
                    .room_service
                    .ephemeral()
                    .outbox_enqueue(
                        &data_key,
                        &pending_key,
                        &msg_id,
                        &payload,
                        NODE_OUTBOX_MAX_LEN,
                        NODE_OUTBOX_TTL_SECS,
                        0,
                    )
                    .await
                    .map_err(|_| {
                        ApiError::new(ErrorCode::ServiceUnavailable, "Cluster outbox unavailable.")
                    })?;
                if !enqueued {
                    self.undelivered_relays.fetch_add(1, Ordering::Relaxed);
                    return Err(ApiError::new(
                        ErrorCode::ServiceUnavailable,
                        "Target host replica signaling outbox is full; please retry.",
                    ));
                }
                self.outbox_enqueued.fetch_add(1, Ordering::Relaxed);
            }
            self.outbox_buffered.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }

    async fn route_to_peer(
        &self,
        room_uid: &str,
        peer: &DistributedPeerRecord,
        signal: ServerSignal,
    ) -> Result<(), ApiError> {
        self.route_to_peer_inner(room_uid, peer, signal, true)
            .await
            .map_err(|e| match e.code {
                // For the host this means one peer less, not the end of the room and its own socket
                ErrorCode::RoomUnavailable => ApiError::new(ErrorCode::BadRequest, e.message),
                _ => e,
            })
    }

    async fn route_to_peer_inner(
        &self,
        room_uid: &str,
        peer: &DistributedPeerRecord,
        signal: ServerSignal,
        require_live_for_outbox: bool,
    ) -> Result<(), ApiError> {
        if peer.node_id == self.node_id {
            self.local_relays.fetch_add(1, Ordering::Relaxed);
            let tx = {
                let map = self.local_rooms.read().await;
                map.get(room_uid)
                    .and_then(|r| r.peers.get(&peer.peer_id))
                    .map(|p| p.tx.clone())
            }
            .ok_or_else(|| {
                ApiError::new(ErrorCode::RoomUnavailable, "Target peer disconnected.")
            })?;
            self.enqueue_peer(room_uid, &peer.peer_id, reserve_local(&tx).await?, signal)
                .await;
            Ok(())
        } else {
            let msg_id = is_critical_signal(&signal).then(|| self.next_outbox_msg_id());
            let env = ClusterEnvelope::ToPeer {
                room_uid: room_uid.to_string(),
                peer_id: peer.peer_id.clone(),
                msg_id: msg_id.clone(),
                signal,
            };
            let payload = serde_json::to_string(&env)
                .map_err(|_| ApiError::new(ErrorCode::InternalError, "Envelope encode failed."))?;
            let data_key = node_outbox_data_key(&peer.node_id);
            let pending_key = node_outbox_pending_key(&peer.node_id);

            if let Some(msg_id) = &msg_id {
                let enqueued = self
                    .room_service
                    .ephemeral()
                    .outbox_enqueue(
                        &data_key,
                        &pending_key,
                        msg_id,
                        &payload,
                        NODE_OUTBOX_MAX_LEN,
                        NODE_OUTBOX_TTL_SECS,
                        OUTBOX_INITIAL_RETRY_DELAY_MS,
                    )
                    .await
                    .map_err(|_| {
                        ApiError::new(ErrorCode::ServiceUnavailable, "Cluster outbox unavailable.")
                    })?;
                if !enqueued {
                    self.undelivered_relays.fetch_add(1, Ordering::Relaxed);
                    return Err(ApiError::new(
                        ErrorCode::ServiceUnavailable,
                        "Target peer replica signaling outbox is full; please retry.",
                    ));
                }
                self.outbox_enqueued.fetch_add(1, Ordering::Relaxed);
            }

            let receivers = self
                .cluster_bus
                .publish(&node_inbox_channel(&peer.node_id), &payload)
                .await
                .unwrap_or(0);
            if receivers > 0 {
                self.cross_replica_relays.fetch_add(1, Ordering::Relaxed);
                return Ok(());
            }

            if require_live_for_outbox {
                let still_live = self
                    .room_service
                    .ephemeral()
                    .get_live_peer(
                        &room_peers_zset_key(room_uid),
                        &room_peer_data_hash_key(room_uid),
                        &peer.peer_id,
                    )
                    .await
                    .ok()
                    .flatten()
                    .is_some();
                if !still_live {
                    if let Some(msg_id) = &msg_id {
                        let _ = self
                            .room_service
                            .ephemeral()
                            .outbox_ack(&data_key, &pending_key, msg_id)
                            .await;
                    }
                    self.undelivered_relays.fetch_add(1, Ordering::Relaxed);
                    return Err(ApiError::new(
                        ErrorCode::RoomUnavailable,
                        "Target peer replica is offline.",
                    ));
                }
            }
            if msg_id.is_none() {
                let (msg_id, payload) = self.buffered_signal(env)?;
                let enqueued = self
                    .room_service
                    .ephemeral()
                    .outbox_enqueue(
                        &data_key,
                        &pending_key,
                        &msg_id,
                        &payload,
                        NODE_OUTBOX_MAX_LEN,
                        NODE_OUTBOX_TTL_SECS,
                        0,
                    )
                    .await
                    .map_err(|_| {
                        ApiError::new(ErrorCode::ServiceUnavailable, "Cluster outbox unavailable.")
                    })?;
                if !enqueued {
                    self.undelivered_relays.fetch_add(1, Ordering::Relaxed);
                    return Err(ApiError::new(
                        ErrorCode::ServiceUnavailable,
                        "Target peer replica signaling outbox is full; please retry.",
                    ));
                }
                self.outbox_enqueued.fetch_add(1, Ordering::Relaxed);
            }
            self.outbox_buffered.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }

    async fn publish_broadcast(&self, env: &ClusterEnvelope) {
        if let Ok(payload) = serde_json::to_string(env) {
            let _ = self
                .cluster_bus
                .publish(CLUSTER_BROADCAST_CHANNEL, &payload)
                .await;
        }
    }

    #[cfg(test)]
    fn store_paused(&self) -> bool {
        self.paused_until
            .lock()
            .unwrap()
            .is_some_and(|until| tokio::time::Instant::now() < until)
    }

    async fn signal_lease(&self, room_uid: &str) -> Result<Option<HostLease>, ApiError> {
        #[cfg(test)]
        if self.store_paused() {
            return Err(ApiError::new(ErrorCode::ServiceUnavailable, "timeout"));
        }
        self.room_service.load_active_room_by_uid(room_uid).await?;
        self.room_service.get_host_lease(room_uid).await
    }

    async fn load_live_peer(
        &self,
        room_uid: &str,
        peer_id: &str,
    ) -> Result<(String, DistributedPeerRecord), ApiError> {
        #[cfg(test)]
        if self.fail_next_peer_read.swap(false, Ordering::Relaxed) {
            return Err(ApiError::new(ErrorCode::ServiceUnavailable, "timeout"));
        }
        let Some(raw) = self
            .room_service
            .ephemeral()
            .get_live_peer(
                &room_peers_zset_key(room_uid),
                &room_peer_data_hash_key(room_uid),
                peer_id,
            )
            .await
            .map_err(|_| ApiError::new(ErrorCode::ServiceUnavailable, "Room store unavailable."))?
        else {
            return Err(ApiError::new(
                ErrorCode::Unauthorized,
                "Peer not registered.",
            ));
        };
        let rec: DistributedPeerRecord = serde_json::from_str(&raw)
            .map_err(|_| ApiError::new(ErrorCode::InternalError, "Corrupt peer record."))?;
        Ok((raw, rec))
    }

    async fn mutate_peer_cas<F>(
        &self,
        room_uid: &str,
        peer_id: &str,
        host_fence: Option<(&str, &str)>,
        mut mutator: F,
    ) -> Result<DistributedPeerRecord, ApiError>
    where
        F: FnMut(&mut DistributedPeerRecord) -> Result<(), ApiError>,
    {
        let zkey = room_peers_zset_key(room_uid);
        let hkey = room_peer_data_hash_key(room_uid);
        for _ in 0..PEER_CAS_MAX_RETRIES {
            let (raw, mut rec) = match self.load_live_peer(room_uid, peer_id).await {
                Ok(v) => v,
                Err(e) if e.code == ErrorCode::Unauthorized && host_fence.is_some() => {
                    return Err(ApiError::new(ErrorCode::BadRequest, "Unknown peer."));
                }
                Err(e) => return Err(e),
            };
            mutator(&mut rec)?;
            let next_raw = serde_json::to_string(&rec)
                .map_err(|_| ApiError::new(ErrorCode::InternalError, "Peer encode failed."))?;
            match self
                .room_service
                .ephemeral()
                .cas_live_peer(&zkey, &hkey, peer_id, &raw, &next_raw, host_fence)
                .await
                .map_err(|_| {
                    ApiError::new(ErrorCode::ServiceUnavailable, "Room store unavailable.")
                })? {
                #[cfg(test)]
                PeerCasOutcome::Applied if self.lose_write_reply.swap(false, Ordering::Relaxed) => {
                    return Err(ApiError::new(ErrorCode::ServiceUnavailable, "timeout"));
                }
                PeerCasOutcome::Applied => return Ok(rec),
                PeerCasOutcome::FencedOut => {
                    let current = self.room_service.get_host_lease(room_uid).await;
                    return Err(host_lease_lost(&current));
                }
                PeerCasOutcome::NotFound => {
                    return Err(if host_fence.is_some() {
                        ApiError::new(ErrorCode::BadRequest, "Unknown peer.")
                    } else {
                        ApiError::new(ErrorCode::Unauthorized, "Peer not registered.")
                    });
                }
                PeerCasOutcome::StateConflict => continue,
            }
        }
        Err(ApiError::new(
            ErrorCode::ServiceUnavailable,
            "Concurrent peer state contention; please retry.",
        ))
    }

    /// Authenticate Host, atomically claim the distributed Valkey host lease + monotonic fencing
    /// generation, enforce monotonic local generation guard (preventing out-of-order overwrites),
    /// evict any superseded host across replicas, and replay all live peers from Valkey.
    pub async fn register_host(
        &self,
        room_id: &str,
        host_token: &str,
        tx: mpsc::Sender<ServerSignal>,
    ) -> Result<RegisteredHost, ApiError> {
        let (host, replay) = self.begin_host(room_id, host_token, tx).await?;
        replay.await?;
        Ok(host)
    }

    /// The socket must drain its queue while awaiting the roster, before reading host commands.
    pub async fn begin_host(
        &self,
        room_id: &str,
        host_token: &str,
        tx: mpsc::Sender<ServerSignal>,
    ) -> Result<
        (
            RegisteredHost,
            impl std::future::Future<Output = Result<(), ApiError>> + '_,
        ),
        ApiError,
    > {
        let room = self.room_service.verify_host(room_id, host_token).await?;
        let room_uid = room.room_uid.clone();

        let (lease, prev_lease) = self
            .room_service
            .claim_host_lease(&room_uid, &room.host_peer_id, &self.node_id)
            .await?;

        let active_room_id = Arc::new(RwLock::new(room.room_id.clone()));

        // Install local host handle ONLY if no newer/equal generation already took ownership locally!
        let evicted_local_tx = {
            let mut map = self.local_rooms.write().await;
            let entry = map.entry(room_uid.clone()).or_default();
            if let Some(ref existing) = entry.host {
                if existing.lease.generation >= lease.generation {
                    return Err(ApiError::new(
                        ErrorCode::Unauthorized,
                        "Superseded by a newer Host connection.",
                    ));
                }
            }
            entry.rotation_epoch = entry.rotation_epoch.max(room.rotation_epoch);
            entry.state_version = entry.state_version.max(room.version);
            let prev_tx = entry.host.replace(Arc::new(LocalHostHandle {
                lease: lease.clone(),
                active_room_id: active_room_id.clone(),
                tx: tx.clone(),
                receivers: std::sync::Mutex::default(),
            }));
            prev_tx.map(|h| h.tx.clone())
        };

        let replay = self.replay_host(
            room_uid.clone(),
            lease.clone(),
            tx,
            evicted_local_tx,
            prev_lease,
        );
        Ok((
            RegisteredHost {
                room_uid,
                host_peer_id: room.host_peer_id,
                generation: lease.generation,
                lease,
                active_room_id,
            },
            replay,
        ))
    }

    async fn replay_host(
        &self,
        room_uid: String,
        lease: HostLease,
        tx: mpsc::Sender<ServerSignal>,
        evicted_local_tx: Option<mpsc::Sender<ServerSignal>>,
        prev_lease: Option<HostLease>,
    ) -> Result<(), ApiError> {
        // Recheck shared lease in Valkey to close out-of-order cross-replica registration windows.
        match self.room_service.get_host_lease(&room_uid).await {
            Ok(Some(cur)) if cur == lease => {}
            other => {
                self.disconnect_host(&room_uid, &lease).await;
                return Err(host_lease_lost(&other));
            }
        }

        if let Some(old_tx) = evicted_local_tx {
            let _ = deliver_local(
                &old_tx,
                ServerSignal::Error {
                    code: ErrorCode::Unauthorized,
                    message: "Superseded by a newer Host connection.".into(),
                },
            )
            .await;
        }

        // If previous host was on a different replica, notify that replica to close it
        if let Some(prev) = prev_lease {
            if prev.node_id != self.node_id {
                let env = ClusterEnvelope::HostSuperseded {
                    room_uid: room_uid.clone(),
                    new_generation: lease.generation,
                };
                if let Ok(payload) = serde_json::to_string(&env) {
                    let _ = self
                        .cluster_bus
                        .publish(&node_inbox_channel(&prev.node_id), &payload)
                        .await;
                }
            }
        }

        // Replay full live peer roster across ALL replicas from durable Valkey state!
        let live_peers = self
            .room_service
            .ephemeral()
            .list_live_peers(
                &room_peers_zset_key(&room_uid),
                &room_peer_data_hash_key(&room_uid),
            )
            .await;
        let Ok(live_peers) = live_peers else {
            // An empty list would hide receivers that are waiting. The host connects again.
            self.disconnect_host(&room_uid, &lease).await;
            return Err(ApiError::new(
                ErrorCode::ServiceUnavailable,
                "Room store unavailable.",
            ));
        };

        for (_, peer_json) in live_peers {
            let Ok(p) = serde_json::from_str::<DistributedPeerRecord>(&peer_json) else {
                continue;
            };
            if p.is_stranded(Some(lease.generation)) {
                self.abandon_admission(&room_uid, &p.peer_id, None).await;
                continue;
            }
            let joined = ServerSignal::PeerJoined {
                peer_id: p.peer_id.clone(),
                peer_name: p.peer_name,
                browser_family: p.browser_family,
                os_label: p.os_label,
                stage: p.stage,
            };
            let _ = self.route_to_host(&room_uid, &lease, joined).await;
            if matches!(
                p.stage,
                PeerAuthStage::AwaitingHostApproval | PeerAuthStage::Approved
            ) {
                let _ = deliver_local(
                    &tx,
                    ServerSignal::PeerAuthUpdated {
                        peer_id: p.peer_id,
                        stage: p.stage,
                    },
                )
                .await;
            }
        }

        Ok(())
    }

    /// Renew this Host's Valkey presence lease via room-state-guarded fenced `PEXPIRE` ONLY.
    /// Returns `false` if this host was superseded, the lease expired, or the room expired/closed.
    pub async fn renew_host_lease(
        &self,
        room_uid: &str,
        lease: &HostLease,
    ) -> Result<bool, ApiError> {
        self.room_service.renew_host_lease(room_uid, lease).await
    }

    /// Renew a Peer's Valkey lease expiry score ONLY using store server time (bounded by room state TTL).
    pub async fn renew_peer_lease(&self, room_uid: &str, peer_id: &str) -> Result<bool, ApiError> {
        let lease_ttl_ms = PEER_LEASE_TTL_SECS * 1000;
        let col_ttl = self.room_service.config().max_room_lifetime_secs.max(3600);
        self.room_service
            .ephemeral()
            .renew_peer_lease(
                &room_state_key(room_uid),
                &room_peers_zset_key(room_uid),
                &room_peer_data_hash_key(room_uid),
                peer_id,
                lease_ttl_ms,
                col_ttl,
            )
            .await
            .map_err(|_| ApiError::new(ErrorCode::ServiceUnavailable, "Room store unavailable."))
    }

    /// Atomically admit a Receiver peer in ONE Valkey script:
    /// checks room active/not-frozen + live Host lease across ANY replica + active peer count < MAX
    /// BEFORE consuming the single-use admission token!
    /// If the Host is offline or room is frozen/full, the admission token is NEVER burned.
    /// If delivering initial `PeerJoined` to Host fails, cleans up the peer admission fail-closed.
    pub async fn register_peer(
        &self,
        room_id: &str,
        admission_token: &str,
        peer_ip: IpAddr,
        tx: mpsc::Sender<ServerSignal>,
    ) -> Result<RegisteredPeer, ApiError> {
        let room_uid = self.room_service.resolve_room_uid(room_id).await?;
        let expected_ip_hash = self.room_service.rate_limiter().ip_hash(peer_ip);
        let peer_lease_ttl_ms = PEER_LEASE_TTL_SECS * 1000;
        let col_ttl = self.room_service.config().max_room_lifetime_secs.max(3600);

        let keys = AtomicAdmitKeys {
            room_state_key: room_state_key(&room_uid),
            host_lease_key: room_host_lease_key(&room_uid),
            peers_zset_key: room_peers_zset_key(&room_uid),
            peer_data_hash_key: room_peer_data_hash_key(&room_uid),
            admit_token_key: room_admit_key(&room_uid, admission_token),
        };
        let params = AtomicAdmitParams {
            expected_room_id: room_id.to_string(),
            expected_ip_hash,
            peer_node_id: self.node_id.clone(),
            max_peers: MAX_PEERS_PER_ROOM,
            peer_lease_ttl_ms,
            collection_ttl_secs: col_ttl,
        };

        let outcome = self
            .room_service
            .ephemeral()
            .atomic_admit_peer(&keys, &params)
            .await
            .map_err(|_| ApiError::new(ErrorCode::ServiceUnavailable, "Room store unavailable."))?;

        let (admit_json, host_lease_json) = match outcome {
            AtomicAdmitOutcome::Admitted {
                admit_json,
                host_lease_json,
            } => (admit_json, host_lease_json),
            AtomicAdmitOutcome::RoomFrozen => return Err(ApiError::room_frozen()),
            AtomicAdmitOutcome::HostOffline => {
                return Err(ApiError::new(
                    ErrorCode::RoomUnavailable,
                    "Host is not currently online in this room.",
                ));
            }
            AtomicAdmitOutcome::RoomFull => {
                return Err(ApiError::new(
                    ErrorCode::RateLimited,
                    "Room has reached its concurrent peer limit.",
                ));
            }
            AtomicAdmitOutcome::InvalidAdmission => {
                return Err(ApiError::new(
                    ErrorCode::AuthenticationFailed,
                    "Invalid or expired admission token.",
                ));
            }
            AtomicAdmitOutcome::ClientMismatch => {
                return Err(ApiError::new(
                    ErrorCode::AuthenticationFailed,
                    "Admission token does not match connecting client.",
                ));
            }
            AtomicAdmitOutcome::RoomUnavailable => {
                return Err(ApiError::new(
                    ErrorCode::RoomUnavailable,
                    "This file room is unavailable or has expired.",
                ));
            }
        };

        let adm: AdmissionRecord = serde_json::from_str(&admit_json).map_err(|_| {
            ApiError::new(
                ErrorCode::AuthenticationFailed,
                "Malformed admission record.",
            )
        })?;
        let host_lease: HostLease = serde_json::from_str(&host_lease_json)
            .map_err(|_| ApiError::new(ErrorCode::RoomUnavailable, "Invalid host lease record."))?;

        let active_room_id = Arc::new(RwLock::new(adm.room_id.clone()));
        let peer_id = adm.peer_id.clone();

        {
            let mut map = self.local_rooms.write().await;
            let entry = map.entry(room_uid.clone()).or_default();
            entry.peers.insert(
                peer_id.clone(),
                LocalPeerHandle {
                    active_room_id: active_room_id.clone(),
                    tx,
                    hello_sent: false,
                },
            );
        }

        let joined_msg = ServerSignal::PeerJoined {
            peer_id: peer_id.clone(),
            peer_name: adm.peer_name,
            browser_family: adm.browser_family,
            os_label: adm.os_label,
            stage: PeerAuthStage::Authenticating,
        };
        if let Err(err) = self.route_to_host(&room_uid, &host_lease, joined_msg).await {
            // Do not report a successful registration if PeerJoined could not be delivered to Host!
            self.remove_local_peer(&room_uid, &peer_id).await;
            let _ = self
                .room_service
                .ephemeral()
                .remove_peer(
                    &room_peers_zset_key(&room_uid),
                    &room_peer_data_hash_key(&room_uid),
                    &peer_id,
                    None,
                )
                .await;
            return Err(err);
        }

        Ok(RegisteredPeer {
            room_uid,
            peer_id,
            active_room_id,
        })
    }

    /// Migrate active room across ALL replicas after `RoomService::rotate_invitation` has already
    /// atomically updated `RoomRecord` and pruned old unapproved peers in Valkey.
    /// Does NOT perform a second destructive prune (which could evict newly admitted peers on the new invite!).
    pub async fn migrate_room_id(&self, room_uid: &str) {
        self.room_rotations.fetch_add(1, Ordering::Relaxed);
        let env = ClusterEnvelope::RoomRotated {
            room_uid: room_uid.to_string(),
        };
        self.apply_local_room_rotated(room_uid).await;
        self.publish_broadcast(&env).await;
    }

    async fn apply_local_room_rotated(&self, room_uid: &str) {
        // Capture local peer candidates BEFORE I/O so peers joining after rotation are never evicted.
        let candidate_peer_ids: HashSet<String> = {
            let map = self.local_rooms.read().await;
            match map.get(room_uid) {
                Some(local) => local.peers.keys().cloned().collect(),
                None => return,
            }
        };

        let room = match self.room_service.load_active_room_by_uid(room_uid).await {
            Ok(r) => r,
            Err(e) if e.code == ErrorCode::RoomUnavailable => {
                self.deliver_local_room_closed(room_uid, "Room closed or expired.")
                    .await;
                return;
            }
            Err(_) => return, // Transient backend failure: preserve handles for next reconciliation
        };

        let zkey = room_peers_zset_key(room_uid);
        let hkey = room_peer_data_hash_key(room_uid);
        let Ok(live_entries) = self
            .room_service
            .ephemeral()
            .list_live_peers(&zkey, &hkey)
            .await
        else {
            return; // Never treat backend error as empty roster!
        };
        // Keep EVERY peer present in the authoritative post-rotation roster (both Approved peers
        // and any brand-new peer already admitted on the new invitation!).
        let live_roster: HashSet<String> = live_entries.into_iter().map(|(pid, _)| pid).collect();

        let (handles_to_update, evicted_txs, canonical_room_id) = {
            let mut map = self.local_rooms.write().await;
            let Some(local) = map.get_mut(room_uid) else {
                return;
            };
            // Monotonic epoch/version guard prevents out-of-order events from rolling back active_room_id
            if room.rotation_epoch < local.rotation_epoch
                || (room.rotation_epoch == local.rotation_epoch
                    && room.version < local.state_version)
            {
                return;
            }
            local.rotation_epoch = room.rotation_epoch;
            local.state_version = room.version;

            let mut to_update = Vec::new();
            let mut evicted = Vec::new();
            if let Some(ref host) = local.host {
                to_update.push(host.active_room_id.clone());
            }
            local.peers.retain(|pid, peer| {
                if !candidate_peer_ids.contains(pid) || live_roster.contains(pid) {
                    to_update.push(peer.active_room_id.clone());
                    true
                } else {
                    evicted.push(peer.tx.clone());
                    false
                }
            });
            if local.host.is_none() && local.peers.is_empty() {
                map.remove(room_uid);
            }
            (to_update, evicted, room.room_id)
        };

        for rid_lock in handles_to_update {
            *rid_lock.write().await = canonical_room_id.clone();
        }
        for tx in evicted_txs {
            send_notice(
                &tx,
                ServerSignal::RoomClosed {
                    reason: "Room invitation was rotated.".into(),
                },
            );
        }
    }

    pub async fn handle_host_signal(
        &self,
        room_uid: &str,
        host_generation: u64,
        signal: ClientSignal,
    ) -> Result<(), ApiError> {
        let rejected = matches!(signal, ClientSignal::HostRejectPeer { .. });
        let target = OnceLock::new();
        let checked = check_signal(|| async {
            let lease = match self.signal_lease(room_uid).await? {
                Some(lease) if lease.generation == host_generation => lease,
                other => return Err(host_lease_lost(&Ok(other))),
            };
            let lease_key = room_host_lease_key(room_uid);
            let lease_json = serde_json::to_string(&lease)
                .map_err(|_| ApiError::new(ErrorCode::InternalError, "Lease encode failed."))?;
            let fence = Some((lease_key.as_str(), lease_json.as_str()));
            let peer = match &signal {
                ClientSignal::RtcOffer {
                    to_peer_id,
                    lane_id,
                    lane_incarnation,
                    ..
                }
                | ClientSignal::RtcIceCandidate {
                    to_peer_id,
                    lane_id,
                    lane_incarnation,
                    ..
                } => {
                    validate_lane(*lane_id, *lane_incarnation)?;
                    self.approved_peer(room_uid, to_peer_id)
                        .await
                        .map_err(|e| match e.code {
                            ErrorCode::Unauthorized => {
                                ApiError::new(ErrorCode::BadRequest, "Target peer not found.")
                            }
                            _ => e,
                        })?
                }
                ClientSignal::CryptoServerHello { to_peer_id, .. } => {
                    self.mutate_peer_cas(room_uid, to_peer_id, fence, |p| {
                        if p.stage != PeerAuthStage::Authenticating {
                            return Err(ApiError::new(
                                ErrorCode::Forbidden,
                                "Peer is not in authenticating stage.",
                            ));
                        }
                        p.received_server_hello = true;
                        Ok(())
                    })
                    .await?
                }
                ClientSignal::HostAuthOutcome {
                    peer_id,
                    authenticated: true,
                } => {
                    self.mutate_peer_cas(room_uid, peer_id, fence, |p| {
                        if !matches!(
                            p.stage,
                            PeerAuthStage::Authenticating | PeerAuthStage::AwaitingHostApproval
                        ) {
                            return Err(ApiError::new(
                                ErrorCode::Forbidden,
                                "Peer is not in authenticating stage.",
                            ));
                        }
                        p.stage = PeerAuthStage::AwaitingHostApproval;
                        Ok(())
                    })
                    .await?
                }
                ClientSignal::HostApprovePeer { peer_id } => {
                    self.mutate_peer_cas(room_uid, peer_id, fence, |p| {
                        if !matches!(
                            p.stage,
                            PeerAuthStage::AwaitingHostApproval | PeerAuthStage::Approved
                        ) {
                            return Err(ApiError::new(
                                ErrorCode::AuthenticationFailed,
                                "Peer must complete cryptographic authentication before approval.",
                            ));
                        }
                        p.stage = PeerAuthStage::Approved;
                        Ok(())
                    })
                    .await?
                }
                ClientSignal::HostRejectPeer { peer_id }
                | ClientSignal::HostAuthOutcome {
                    peer_id,
                    authenticated: false,
                } => {
                    // A retry after a lost removal reply finds no record to route the rejection by.
                    if rejected && target.get().is_none() {
                        match self.load_live_peer(room_uid, peer_id).await {
                            Ok((_, peer)) => {
                                let _ = target.set(peer);
                            }
                            Err(e) if e.code == ErrorCode::Unauthorized => {
                                return Ok((lease, None))
                            }
                            Err(e) => return Err(e),
                        }
                    }
                    let removed = self
                        .room_service
                        .ephemeral()
                        .remove_peer(
                            &room_peers_zset_key(room_uid),
                            &room_peer_data_hash_key(room_uid),
                            peer_id,
                            fence,
                        )
                        .await
                        .map_err(|_| {
                            ApiError::new(ErrorCode::ServiceUnavailable, "Room store unavailable.")
                        })?;
                    #[cfg(test)]
                    if self.lose_write_reply.swap(false, Ordering::Relaxed) {
                        return Err(ApiError::new(ErrorCode::ServiceUnavailable, "timeout"));
                    }
                    let PeerRemoveOutcome::Removed(prev) = removed else {
                        return Err(host_lease_lost(
                            &self.room_service.get_host_lease(room_uid).await,
                        ));
                    };
                    let peer = prev
                        .and_then(|raw| serde_json::from_str(&raw).ok())
                        .or_else(|| target.get().cloned());
                    return Ok((lease, peer));
                }
                _ => {
                    return Err(ApiError::new(
                        ErrorCode::Forbidden,
                        "Signal message not permitted for Host role.",
                    ))
                }
            };
            Ok((lease, Some(peer)))
        })
        .await;
        if let ClientSignal::CryptoServerHello { to_peer_id, .. } = &signal {
            // A timeout can precede even the lease check. Only abandon a handshake
            // this host was asked to answer, and fence removal against a takeover.
            let pending = self
                .local_rooms
                .read()
                .await
                .get(room_uid)
                .and_then(|r| r.host.as_ref())
                .filter(|h| h.lease.generation == host_generation)
                .filter(|h| {
                    h.receivers()
                        .get_mut(to_peer_id)
                        .is_some_and(std::mem::take)
                })
                .map(|h| h.lease.clone());
            if checked
                .as_ref()
                .is_err_and(|e| e.code == ErrorCode::ServiceUnavailable)
            {
                if let Some(lease) = pending {
                    self.abandon_admission(room_uid, to_peer_id, Some(&lease))
                        .await;
                }
            }
        }
        let (lease, peer) = checked?;
        let from_peer_id = lease.host_peer_id.clone();
        let msg = match signal {
            ClientSignal::HostRejectPeer { peer_id }
            | ClientSignal::HostAuthOutcome {
                peer_id,
                authenticated: false,
            } => {
                self.forget_receiver(room_uid, &peer_id).await;
                let Some(peer) = peer else { return Ok(()) };
                let msg = if rejected {
                    ServerSignal::PeerRejected {
                        peer_id: peer_id.clone(),
                    }
                } else {
                    ServerSignal::Error {
                        code: ErrorCode::AuthenticationFailed,
                        message: "Authentication failed. Incorrect PIN or password.".into(),
                    }
                };
                let _ = self.route_to_peer_inner(room_uid, &peer, msg, false).await;
                self.remove_local_peer(room_uid, &peer_id).await;
                if !rejected {
                    self.record_failed_guess(room_uid, &peer).await?;
                }
                return Ok(());
            }
            ClientSignal::HostAuthOutcome { peer_id, .. } => ServerSignal::PeerAuthUpdated {
                peer_id,
                stage: PeerAuthStage::AwaitingHostApproval,
            },
            ClientSignal::HostApprovePeer { peer_id } => ServerSignal::PeerApproved { peer_id },
            ClientSignal::CryptoServerHello { payload, .. } => ServerSignal::CryptoServerHello {
                from_peer_id,
                payload,
            },
            ClientSignal::RtcOffer {
                sdp,
                stage,
                attempt_id,
                lane_id,
                lane_incarnation,
                ..
            } => ServerSignal::RtcOffer {
                from_peer_id,
                sdp,
                stage,
                attempt_id,
                lane_id,
                lane_incarnation,
            },
            ClientSignal::RtcIceCandidate {
                candidate,
                attempt_id,
                lane_id,
                lane_incarnation,
                ..
            } => ServerSignal::RtcIceCandidate {
                from_peer_id,
                candidate,
                attempt_id,
                lane_id,
                lane_incarnation,
            },
            _ => unreachable!(),
        };
        let Some(peer) = peer else { return Ok(()) };
        if matches!(
            msg,
            ServerSignal::PeerAuthUpdated { .. } | ServerSignal::PeerApproved { .. }
        ) {
            self.route_to_peer(room_uid, &peer, msg.clone()).await?;
            let _ = self.route_to_host(room_uid, &lease, msg).await;
            return Ok(());
        }
        let hello = matches!(msg, ServerSignal::CryptoServerHello { .. });
        let sent = self.route_to_peer(room_uid, &peer, msg).await;
        if hello && sent.is_err() {
            self.abandon_admission(room_uid, &peer.peer_id, None).await;
        }
        sent
    }

    pub async fn handle_peer_signal(
        &self,
        room_uid: &str,
        peer_id: &str,
        signal: ClientSignal,
    ) -> Result<(), ApiError> {
        let from_peer_id = peer_id.to_string();
        let msg = match signal {
            ClientSignal::CryptoClientHello { payload } => ServerSignal::CryptoClientHello {
                from_peer_id,
                payload,
            },
            ClientSignal::CryptoClientConfirm { payload } => ServerSignal::CryptoClientConfirm {
                from_peer_id,
                payload,
            },
            ClientSignal::CryptoResumeProof { proof } => {
                if proof.len() != 64 || !proof.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(ApiError::new(
                        ErrorCode::BadRequest,
                        "Invalid resume proof format.",
                    ));
                }
                ServerSignal::CryptoResumeProof {
                    from_peer_id,
                    proof,
                }
            }
            ClientSignal::RtcAnswer {
                sdp,
                attempt_id,
                lane_id,
                lane_incarnation,
                ..
            } => ServerSignal::RtcAnswer {
                from_peer_id,
                sdp,
                attempt_id,
                lane_id,
                lane_incarnation,
            },
            ClientSignal::RtcIceCandidate {
                candidate,
                attempt_id,
                lane_id,
                lane_incarnation,
                ..
            } => ServerSignal::RtcIceCandidate {
                from_peer_id,
                candidate,
                attempt_id,
                lane_id,
                lane_incarnation,
            },
            _ => {
                return Err(ApiError::new(
                    ErrorCode::Forbidden,
                    "Privileged host command rejected for peer connection.",
                ))
            }
        };
        let rtc = matches!(
            msg,
            ServerSignal::RtcAnswer { .. } | ServerSignal::RtcIceCandidate { .. }
        );
        let optional = matches!(
            msg,
            ServerSignal::RtcAnswer { lane_id: 1.., .. } | ServerSignal::RtcIceCandidate { .. }
        );
        // Only this message may finish its own write after losing the CAS reply.
        let attempted = OnceLock::new();
        let checked = check_signal(|| async {
            let lease = self.signal_lease(room_uid).await?;
            if !optional && lease.is_none() {
                return Err(ApiError::new(ErrorCode::RoomUnavailable, "Host offline."));
            }
            match &msg {
                ServerSignal::RtcAnswer {
                    lane_id,
                    lane_incarnation,
                    ..
                }
                | ServerSignal::RtcIceCandidate {
                    lane_id,
                    lane_incarnation,
                    ..
                } => {
                    validate_lane(*lane_id, *lane_incarnation)?;
                    self.approved_peer(room_uid, peer_id).await?;
                }
                _ => {
                    let generation = lease.as_ref().unwrap().generation;
                    let retry = attempted.get() == Some(&generation);
                    self.mutate_peer_cas(room_uid, peer_id, None, |p| {
                        match &msg {
                            ServerSignal::CryptoClientHello { .. }
                                if p.stage == PeerAuthStage::Authenticating
                                    && (!p.sent_hello || retry) =>
                            {
                                p.sent_hello = true;
                                p.hello_generation = generation;
                            }
                            ServerSignal::CryptoClientConfirm { .. }
                                if p.stage == PeerAuthStage::Authenticating
                                    && p.sent_hello
                                    && (!p.sent_confirm || retry) =>
                            {
                                p.sent_confirm = true;
                            }
                            ServerSignal::CryptoResumeProof { .. }
                                if p.stage == PeerAuthStage::AwaitingHostApproval
                                    && (!p.sent_resume_proof || retry) =>
                            {
                                p.sent_resume_proof = true;
                            }
                            _ => {
                                return Err(ApiError::new(
                                    ErrorCode::Forbidden,
                                    "Handshake message repeated or out of order.",
                                ))
                            }
                        }
                        let _ = attempted.set(generation);
                        Ok(())
                    })
                    .await?;
                }
            }
            Ok(lease)
        })
        .await;
        let result = match checked {
            Ok(Some(lease)) => self.route_to_host(room_uid, &lease, msg).await,
            Ok(None) => return Ok(()),
            Err(e) if e.code != ErrorCode::ServiceUnavailable => return Err(e),
            Err(e) => Err(e),
        };
        if !rtc && result.is_err() {
            self.abandon_admission(room_uid, peer_id, None).await;
        }
        match result {
            Err(e) if optional && e.code == ErrorCode::RoomUnavailable => Ok(()),
            other => other,
        }
    }

    async fn approved_peer(
        &self,
        room_uid: &str,
        peer_id: &str,
    ) -> Result<DistributedPeerRecord, ApiError> {
        let (_, peer) = self.load_live_peer(room_uid, peer_id).await?;
        if peer.stage != PeerAuthStage::Approved {
            return Err(ApiError::new(
                ErrorCode::Forbidden,
                "Cannot exchange SDP/ICE with an unapproved peer.",
            ));
        }
        Ok(peer)
    }

    /// Count a failed PIN attempt of `peer`, unless it never got the ServerHello to test a PIN with
    /// (the host is out of attempts, or the ClientHello was malformed).
    async fn record_failed_guess(
        &self,
        room_uid: &str,
        peer: &DistributedPeerRecord,
    ) -> Result<(), ApiError> {
        if !peer.has_unproven_guess() || peer.ip_hash.is_empty() {
            return Ok(());
        }
        let report = self
            .room_service
            .record_failed_auth_attempt_by_uid_and_hash(room_uid, &peer.ip_hash)
            .await?;
        if report.room_frozen {
            self.broadcast_room_frozen(room_uid, report.failed_attempts)
                .await;
        }
        Ok(())
    }

    /// Broadcast RoomFrozen across ALL replicas (delivers to Host + already-authorized peers).
    pub async fn broadcast_room_frozen(&self, room_uid: &str, failed_attempts: u32) {
        self.room_freezes.fetch_add(1, Ordering::Relaxed);
        let env = ClusterEnvelope::RoomFrozen {
            room_uid: room_uid.to_string(),
            failed_attempts,
        };
        self.deliver_local_room_frozen(room_uid, failed_attempts)
            .await;
        self.publish_broadcast(&env).await;
    }

    async fn deliver_local_room_frozen(&self, room_uid: &str, failed_attempts: u32) {
        // Re-check authoritative room state so a stale RoomFrozen event cannot overwrite a newer unlock.
        let Ok(room) = self.room_service.load_active_room_by_uid(room_uid).await else {
            return;
        };
        if room.state != RoomState::Frozen {
            return;
        }
        let msg = ServerSignal::RoomFrozen {
            title: "Room temporarily frozen".into(),
            message: "Three unsuccessful authentication attempts have been detected. New connections have been suspended to protect your transfer.".into(),
            failed_attempts: room.failed_auth_attempts.max(failed_attempts),
        };
        let Ok(live_entries) = self
            .room_service
            .ephemeral()
            .list_live_peers(
                &room_peers_zset_key(room_uid),
                &room_peer_data_hash_key(room_uid),
            )
            .await
        else {
            return;
        };
        let authorized_peers: HashSet<String> = live_entries
            .into_iter()
            .filter_map(|(pid, json)| {
                serde_json::from_str::<DistributedPeerRecord>(&json)
                    .ok()
                    .filter(|p| {
                        matches!(
                            p.stage,
                            PeerAuthStage::AwaitingHostApproval | PeerAuthStage::Approved
                        )
                    })
                    .map(|_| pid)
            })
            .collect();

        let recipients = {
            let mut map = self.local_rooms.write().await;
            let Some(local) = map.get_mut(room_uid) else {
                return;
            };
            if room.version < local.state_version {
                return;
            }
            local.state_version = room.version;
            let mut list = Vec::new();
            if let Some(ref host) = local.host {
                list.push(host.tx.clone());
            }
            for (pid, peer) in &local.peers {
                if authorized_peers.contains(pid) {
                    list.push(peer.tx.clone());
                }
            }
            list
        };
        for tx in recipients {
            send_notice(&tx, msg.clone());
        }
    }

    pub async fn remove_local_host(&self, room_uid: &str, lease: &HostLease) {
        let mut map = self.local_rooms.write().await;
        if let Some(local) = map.get_mut(room_uid) {
            if local
                .host
                .as_ref()
                .is_some_and(|h| h.lease.generation == lease.generation)
            {
                local.host = None;
            }
            if local.host.is_none() && local.peers.is_empty() {
                map.remove(room_uid);
            }
        }
    }

    async fn enqueue_peer(
        &self,
        room_uid: &str,
        peer_id: &str,
        slot: mpsc::Permit<'_, ServerSignal>,
        signal: ServerSignal,
    ) {
        if matches!(signal, ServerSignal::CryptoServerHello { .. }) {
            let mut rooms = self.local_rooms.write().await;
            if let Some(peer) = rooms
                .get_mut(room_uid)
                .and_then(|r| r.peers.get_mut(peer_id))
            {
                peer.hello_sent = true;
                slot.send(signal);
            }
        } else {
            slot.send(signal);
        }
    }

    async fn remove_local_peer(&self, room_uid: &str, peer_id: &str) -> Option<LocalPeerHandle> {
        let mut map = self.local_rooms.write().await;
        let local = map.get_mut(room_uid)?;
        let removed_peer = local.peers.remove(peer_id);
        if local.host.is_none() && local.peers.is_empty() {
            map.remove(room_uid);
        }
        removed_peer
    }

    /// The host turned this receiver away itself and needs no notice that it is gone.
    async fn forget_receiver(&self, room_uid: &str, peer_id: &str) {
        let map = self.local_rooms.read().await;
        if let Some(host) = map.get(room_uid).and_then(|local| local.host.as_ref()) {
            host.receivers().remove(peer_id);
        }
    }

    /// End an admission whose handshake cannot finish because a message got lost on our side. The
    /// receiver connects again with a new one, and nobody is blamed for a wrong PIN.
    async fn abandon_admission(&self, room_uid: &str, peer_id: &str, lease: Option<&HostLease>) {
        let lease = lease.map(|l| serde_json::to_string(l).expect("serializable lease"));
        let gone = ServerSignal::PeerDisconnected {
            peer_id: peer_id.to_string(),
        };
        if let Some(peer) = self.remove_local_peer(room_uid, peer_id).await {
            send_notice(&peer.tx, gone.clone());
        }
        #[cfg(test)]
        if self.store_paused() {
            return;
        }
        let key = room_host_lease_key(room_uid);
        let removed = self
            .room_service
            .ephemeral()
            .remove_peer(
                &room_peers_zset_key(room_uid),
                &room_peer_data_hash_key(room_uid),
                peer_id,
                lease.as_deref().map(|value| (key.as_str(), value)),
            )
            .await;
        if lease.is_some() && !matches!(removed, Ok(PeerRemoveOutcome::Removed(_))) {
            return;
        }
        if let Ok(PeerRemoveOutcome::Removed(Some(raw))) = &removed {
            if let Ok(peer) = serde_json::from_str::<DistributedPeerRecord>(raw) {
                if peer.node_id != self.node_id {
                    let _ = self
                        .route_to_peer_inner(room_uid, &peer, gone.clone(), false)
                        .await;
                }
            }
        }
        if let Ok(Some(lease)) = self.room_service.get_host_lease(room_uid).await {
            let _ = self.route_to_host(room_uid, &lease, gone).await;
        }
    }

    /// End handshakes of local receivers whose host connection crashed or was replaced.
    async fn abandon_stranded_admissions(
        &self,
        room_uid: &str,
        live_peers: &[(String, String)],
        local_ids: &HashSet<String>,
    ) {
        let handshakes: Vec<DistributedPeerRecord> = live_peers
            .iter()
            .filter(|(pid, _)| local_ids.contains(pid))
            .filter_map(|(_, json)| serde_json::from_str(json).ok())
            .filter(|p: &DistributedPeerRecord| p.is_stranded(None))
            .collect();
        if handshakes.is_empty() {
            return;
        }
        let Ok(lease) = self.room_service.get_host_lease(room_uid).await else {
            return;
        };
        for peer in handshakes {
            if peer.is_stranded(lease.as_ref().map(|l| l.generation)) {
                self.abandon_admission(room_uid, &peer.peer_id, None).await;
            }
        }
    }

    /// Broadcast RoomClosed across ALL replicas (works even when HTTP close arrives on API C
    /// while Host is on API A and Peers are on API B!).
    pub async fn notify_room_closed(&self, room_uid: &str, reason: &str) {
        self.room_closures.fetch_add(1, Ordering::Relaxed);
        let env = ClusterEnvelope::RoomClosed {
            room_uid: room_uid.to_string(),
            reason: reason.to_string(),
        };
        self.deliver_local_room_closed(room_uid, reason).await;
        self.publish_broadcast(&env).await;
    }

    async fn deliver_local_room_closed(&self, room_uid: &str, reason: &str) {
        let removed = {
            let mut map = self.local_rooms.write().await;
            map.remove(room_uid)
        };
        if let Some(local) = removed {
            let msg = ServerSignal::RoomClosed {
                reason: reason.to_string(),
            };
            if let Some(host) = local.host {
                send_notice(&host.tx, msg.clone());
            }
            for peer in local.peers.into_values() {
                send_notice(&peer.tx, msg.clone());
            }
        }
    }

    pub async fn shutdown_peer(&self, room_uid: &str, peer_id: &str, connecting: bool) {
        self.remove_local_peer(room_uid, peer_id).await;
        if connecting {
            return;
        }
        let _ = self
            .room_service
            .ephemeral()
            .remove_peer(
                &room_peers_zset_key(room_uid),
                &room_peer_data_hash_key(room_uid),
                peer_id,
                None,
            )
            .await;
    }

    pub async fn shutdown_host(&self, room_uid: &str, lease: &HostLease) {
        self.remove_local_host(room_uid, lease).await;
        let _ = self
            .room_service
            .release_host_lease_on_shutdown(room_uid, lease)
            .await;
    }

    /// Fenced Host disconnect: removes local handle only if generation matches AND calls
    /// fenced `release_host_lease` in Valkey so a superseded socket NEVER clears a newer Host!
    pub async fn disconnect_host(&self, room_uid: &str, lease: &HostLease) {
        self.remove_local_host(room_uid, lease).await;
        let _ = self.room_service.release_host_lease(room_uid, lease).await;
    }

    /// Disconnect Peer: removes local handle, removes peer from Valkey roster, and notifies Host
    /// even if Host is connected to a DIFFERENT replica!
    pub async fn disconnect_peer(&self, room_uid: &str, peer_id: &str) {
        // An abandoned handshake may still be in the store if its removal timed out.
        if let Some(peer) = self.remove_local_peer(room_uid, peer_id).await {
            self.finish_disconnect(room_uid, peer_id, peer.hello_sent)
                .await;
        }
    }

    async fn finish_disconnect(&self, room_uid: &str, peer_id: &str, hello_sent: bool) {
        let removed = self
            .room_service
            .ephemeral()
            .remove_peer(
                &room_peers_zset_key(room_uid),
                &room_peer_data_hash_key(room_uid),
                peer_id,
                None,
            )
            .await;

        if let Ok(PeerRemoveOutcome::Removed(Some(raw))) = removed {
            if let Ok(Some(host_lease)) = self.room_service.get_host_lease(room_uid).await {
                // The host cannot report this one: a receiver that sees a wrong PIN just leaves.
                // Without a host the handshake could not finish, which is not the peer's fault.
                if hello_sent {
                    if let Ok(peer) = serde_json::from_str::<DistributedPeerRecord>(&raw) {
                        if let Err(e) = self.record_failed_guess(room_uid, &peer).await {
                            tracing::warn!(error = %e, "Could not count an abandoned PIN attempt");
                        }
                    }
                }
                let _ = self
                    .route_to_host(
                        room_uid,
                        &host_lease,
                        ServerSignal::PeerDisconnected {
                            peer_id: peer_id.to_string(),
                        },
                    )
                    .await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration as ChronoDuration, Utc};
    use iced_common::ConnectionMode;
    use iced_core::{AppConfig, FixedClock};
    use iced_rooms::{CreateRoomRequest, HOST_LEASE_TTL_SECS};
    use iced_storage::{EphemeralStore, MemoryEphemeralStore, MemoryLinkRepository, RateLimiter};

    #[tokio::test]
    async fn sdp_and_ice_strictly_blocked_before_auth_and_host_approval() {
        let config = Arc::new(AppConfig::for_testing());
        let clock = Arc::new(FixedClock::new(Utc::now()));
        let id_repo = Arc::new(MemoryLinkRepository::new());
        let ephemeral = Arc::new(MemoryEphemeralStore::new(clock.clone()));
        let rl = Arc::new(RateLimiter::new(
            ephemeral.clone(),
            config.rate_limit_pepper,
        ));
        let room_svc = Arc::new(RoomService::new(config, clock, id_repo, ephemeral, rl));
        let hub = Arc::new(SignalingHub::new(room_svc.clone()));
        hub.start_cluster_listener().await.unwrap();

        let host_ip: IpAddr = "198.51.100.1".parse().unwrap();
        let peer_ip: IpAddr = "198.51.100.2".parse().unwrap();

        let room = room_svc
            .create_room(
                CreateRoomRequest {
                    connection_mode: ConnectionMode::AutomaticDirect,
                    explicit_relay_consent: false,
                    ttl_seconds: Some(3600),
                },
                host_ip,
            )
            .await
            .unwrap();

        // Admission requested while Host is OFFLINE -> register_peer fails WITHOUT burning the token!
        let adm = room_svc
            .request_admission(&room.room_id, peer_ip, "Firefox".into(), "linux".into())
            .await
            .unwrap();
        let (tmp_tx, _tmp_rx) = mpsc::channel(8);
        let offline_err = hub
            .register_peer(&room.room_id, &adm.admission_token, peer_ip, tmp_tx)
            .await
            .err()
            .expect("must fail while host offline");
        assert_eq!(offline_err.code, ErrorCode::RoomUnavailable);

        // Now Host connects -> the EXACT SAME admission token still works (never burned)!
        let (host_tx, mut host_rx) = mpsc::channel(32);
        let reg_host = hub
            .register_host(&room.room_id, &room.host_token, host_tx)
            .await
            .unwrap();
        let room_uid = reg_host.room_uid.clone();
        let host_gen = reg_host.generation;

        let (peer_tx, mut peer_rx) = mpsc::channel(32);
        let reg_peer = hub
            .register_peer(&room.room_id, &adm.admission_token, peer_ip, peer_tx)
            .await
            .unwrap();
        let peer_id = reg_peer.peer_id;
        assert_eq!(peer_id, adm.peer_id);
        assert_eq!(reg_peer.room_uid, room_uid);

        // Host receives PeerJoined
        assert!(matches!(
            host_rx.recv().await.unwrap(),
            ServerSignal::PeerJoined { .. }
        ));

        // Attempt to send SDP answer BEFORE auth & host approval -> FORBIDDEN!
        let err = hub
            .handle_peer_signal(
                &room_uid,
                &peer_id,
                ClientSignal::RtcAnswer {
                    to_peer_id: room.host_peer_id.clone(),
                    sdp: "v=0...".into(),
                    attempt_id: 1,
                    lane_id: 0,
                    lane_incarnation: None,
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::Forbidden);

        // Attempt to spoof HostApprovePeer as a peer -> FORBIDDEN!
        let err2 = hub
            .handle_peer_signal(
                &room_uid,
                &peer_id,
                ClientSignal::HostApprovePeer {
                    peer_id: peer_id.clone(),
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err2.code, ErrorCode::Forbidden);

        // Host confirms PAKE+PQ auth succeeded -> peer enters AwaitingHostApproval
        hub.handle_host_signal(
            &room_uid,
            host_gen,
            ClientSignal::HostAuthOutcome {
                peer_id: peer_id.clone(),
                authenticated: true,
            },
        )
        .await
        .unwrap();

        // Still cannot send ICE before explicit Host approval!
        assert_eq!(
            hub.handle_peer_signal(
                &room_uid,
                &peer_id,
                ClientSignal::RtcIceCandidate {
                    to_peer_id: room.host_peer_id.clone(),
                    candidate: serde_json::json!({"candidate": "host"}),
                    attempt_id: 1,
                    lane_id: 0,
                    lane_incarnation: None,
                },
            )
            .await
            .unwrap_err()
            .code,
            ErrorCode::Forbidden
        );

        // Host approves peer -> now SDP & ICE succeed!
        hub.handle_host_signal(
            &room_uid,
            host_gen,
            ClientSignal::HostApprovePeer {
                peer_id: peer_id.clone(),
            },
        )
        .await
        .unwrap();
        let _ = peer_rx.recv().await; // PeerAuthUpdated
        let _ = peer_rx.recv().await; // PeerApproved

        assert!(hub
            .handle_peer_signal(
                &room_uid,
                &peer_id,
                ClientSignal::RtcAnswer {
                    to_peer_id: room.host_peer_id.clone(),
                    sdp: "v=0...".into(),
                    attempt_id: 1,
                    lane_id: 0,
                    lane_incarnation: None,
                },
            )
            .await
            .is_ok());

        // Rotating invitation migrates the live SignalingHub AND updates shared active_room_id for approved peers!
        let rotated = room_svc
            .rotate_invitation(&room.room_id, &room.host_token)
            .await
            .unwrap();
        hub.migrate_room_id(&rotated.room_uid).await;
        assert_eq!(*reg_host.active_room_id.read().await, rotated.new_room_id);
        assert_eq!(*reg_peer.active_room_id.read().await, rotated.new_room_id);

        // Existing approved peer keeps routing via immutable room_uid after rotation!
        assert!(hub
            .handle_peer_signal(
                &room_uid,
                &peer_id,
                ClientSignal::RtcIceCandidate {
                    to_peer_id: room.host_peer_id.clone(),
                    candidate: serde_json::json!({"candidate": "srflx"}),
                    attempt_id: 2,
                    lane_id: 0,
                    lane_incarnation: None,
                },
            )
            .await
            .is_ok());

        let adm2 = room_svc
            .request_admission(
                &rotated.new_room_id,
                peer_ip,
                "Chrome".into(),
                "macos".into(),
            )
            .await
            .unwrap();
        let (peer2_tx, _peer2_rx) = mpsc::channel(32);
        assert!(hub
            .register_peer(
                &rotated.new_room_id,
                &adm2.admission_token,
                peer_ip,
                peer2_tx
            )
            .await
            .is_ok());
    }

    /// Multi-replica A / B / C test:
    /// - Host connects to Replica A
    /// - Peer connects to Replica B (cross-replica handshake + approval + WebRTC SDP/ICE)
    /// - Unapproved Peer 2 connects to Replica B
    /// - Replica C rotates invitation -> Replica A & B update approved Peer 1, evict unapproved Peer 2
    /// - Replica C closes room -> Replica A (Host) and Replica B (Peer 1) both receive RoomClosed
    /// - Plus simulated Host Replica A crash (lease TTL expiry) -> Peer sees Host offline!
    #[tokio::test]
    async fn multi_replica_a_b_c_signaling_rotation_close_and_crash_lease_expiry() {
        let config = Arc::new(AppConfig::for_testing());
        let clock = Arc::new(FixedClock::new(Utc::now()));
        let id_repo = Arc::new(MemoryLinkRepository::new());
        let ephemeral = Arc::new(MemoryEphemeralStore::new(clock.clone()));
        let bus = Arc::new(MemoryClusterBus::new());
        let rl = Arc::new(RateLimiter::new(
            ephemeral.clone(),
            config.rate_limit_pepper,
        ));
        let room_svc = Arc::new(RoomService::new(
            config,
            clock.clone(),
            id_repo,
            ephemeral,
            rl,
        ));

        let hub_a = Arc::new(SignalingHub::new_with_bus(
            "api-a".into(),
            room_svc.clone(),
            bus.clone(),
        ));
        let hub_b = Arc::new(SignalingHub::new_with_bus(
            "api-b".into(),
            room_svc.clone(),
            bus.clone(),
        ));
        let hub_c = Arc::new(SignalingHub::new_with_bus(
            "api-c".into(),
            room_svc.clone(),
            bus.clone(),
        ));
        hub_a.start_cluster_listener().await.unwrap();
        hub_b.start_cluster_listener().await.unwrap();
        hub_c.start_cluster_listener().await.unwrap();

        let host_ip: IpAddr = "198.51.100.10".parse().unwrap();
        let peer1_ip: IpAddr = "198.51.100.11".parse().unwrap();
        let peer2_ip: IpAddr = "198.51.100.12".parse().unwrap();

        // 1. Room created on API C, Host connects to API A
        let room = room_svc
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
        let reg_host = hub_a
            .register_host(&room.room_id, &room.host_token, host_tx)
            .await
            .unwrap();
        let room_uid = reg_host.room_uid.clone();

        // 2. Peer 1 connects to API B -> Host on API A receives PeerJoined over ClusterBus!
        let adm1 = room_svc
            .request_admission(&room.room_id, peer1_ip, "Firefox".into(), "Linux".into())
            .await
            .unwrap();
        let (p1_tx, mut p1_rx) = mpsc::channel(64);
        let reg_p1 = hub_b
            .register_peer(&room.room_id, &adm1.admission_token, peer1_ip, p1_tx)
            .await
            .unwrap();
        let joined = tokio::time::timeout(Duration::from_secs(2), host_rx.recv())
            .await
            .expect("host on API A receives PeerJoined")
            .unwrap();
        assert!(
            matches!(joined, ServerSignal::PeerJoined { ref peer_id, .. } if peer_id == &reg_p1.peer_id)
        );

        // 3. Cross-replica PAKE+PQ handshake + approval (API B <-> API A)
        hub_b
            .handle_peer_signal(
                &room_uid,
                &reg_p1.peer_id,
                ClientSignal::CryptoClientHello {
                    payload: "hello-p1".into(),
                },
            )
            .await
            .unwrap();
        let hello = tokio::time::timeout(Duration::from_secs(2), host_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(hello, ServerSignal::CryptoClientHello { ref payload, .. } if payload == "hello-p1")
        );

        hub_a
            .handle_host_signal(
                &room_uid,
                reg_host.generation,
                ClientSignal::HostAuthOutcome {
                    peer_id: reg_p1.peer_id.clone(),
                    authenticated: true,
                },
            )
            .await
            .unwrap();
        let p1_auth = tokio::time::timeout(Duration::from_secs(2), p1_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            p1_auth,
            ServerSignal::PeerAuthUpdated {
                stage: PeerAuthStage::AwaitingHostApproval,
                ..
            }
        ));
        let _ = host_rx.recv().await; // Host echo of PeerAuthUpdated

        hub_a
            .handle_host_signal(
                &room_uid,
                reg_host.generation,
                ClientSignal::HostApprovePeer {
                    peer_id: reg_p1.peer_id.clone(),
                },
            )
            .await
            .unwrap();
        let p1_approved = tokio::time::timeout(Duration::from_secs(2), p1_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(p1_approved, ServerSignal::PeerApproved { .. }));
        let _ = host_rx.recv().await; // Host echo of PeerApproved

        // Cross-replica WebRTC SDP Answer (Peer 1 on API B -> Host on API A)
        hub_b
            .handle_peer_signal(
                &room_uid,
                &reg_p1.peer_id,
                ClientSignal::RtcAnswer {
                    to_peer_id: room.host_peer_id.clone(),
                    sdp: "v=0-cross-replica".into(),
                    attempt_id: 1,
                    lane_id: 0,
                    lane_incarnation: None,
                },
            )
            .await
            .unwrap();
        let answer = tokio::time::timeout(Duration::from_secs(2), host_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(answer, ServerSignal::RtcAnswer { ref sdp, .. } if sdp == "v=0-cross-replica")
        );

        // 4. Unapproved Peer 2 joins on API B, then API C rotates invitation!
        let adm2 = room_svc
            .request_admission(&room.room_id, peer2_ip, "Chrome".into(), "Linux".into())
            .await
            .unwrap();
        let (p2_tx, mut p2_rx) = mpsc::channel(64);
        let _reg_p2 = hub_b
            .register_peer(&room.room_id, &adm2.admission_token, peer2_ip, p2_tx)
            .await
            .unwrap();
        let _ = host_rx.recv().await; // PeerJoined for peer2

        let rotated = room_svc
            .rotate_invitation(&room.room_id, &room.host_token)
            .await
            .unwrap();
        hub_c.migrate_room_id(&rotated.room_uid).await;

        // Unapproved Peer 2 on API B is evicted with RoomClosed!
        let p2_evicted = tokio::time::timeout(Duration::from_secs(2), p2_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(p2_evicted, ServerSignal::RoomClosed { .. }));

        // Give broadcast a moment and verify approved Peer 1 (API B) & Host (API A) updated active_room_id!
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(*reg_host.active_room_id.read().await, rotated.new_room_id);
        assert_eq!(*reg_p1.active_room_id.read().await, rotated.new_room_id);

        // 5. HTTP Close executed on API C -> both Host (API A) and Peer 1 (API B) receive RoomClosed!
        let closed_uid = room_svc
            .close_room(&rotated.new_room_id, &room.host_token)
            .await
            .unwrap();
        assert_eq!(closed_uid, room_uid);
        hub_c
            .notify_room_closed(&closed_uid, "Host closed the room.")
            .await;

        let host_closed = tokio::time::timeout(Duration::from_secs(2), host_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let peer_closed = tokio::time::timeout(Duration::from_secs(2), p1_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(host_closed, ServerSignal::RoomClosed { .. }));
        assert!(matches!(peer_closed, ServerSignal::RoomClosed { .. }));

        // 6. Simulate Host replica crash (SIGKILL without disconnect_host) -> TTL expires cleanly!
        let room2 = room_svc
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
        let (crash_host_tx, _crash_host_rx) = mpsc::channel(8);
        let _crashed = hub_a
            .register_host(&room2.room_id, &room2.host_token, crash_host_tx)
            .await
            .unwrap();
        let adm3 = room_svc
            .request_admission(&room2.room_id, peer1_ip, "Firefox".into(), "Linux".into())
            .await
            .unwrap();

        // Advance clock past HOST_LEASE_TTL_SECS without renewing -> crashed replica lease expires!
        clock.advance(ChronoDuration::seconds(HOST_LEASE_TTL_SECS as i64 + 2));
        let (p3_tx, _p3_rx) = mpsc::channel(8);
        let err = hub_b
            .register_peer(&room2.room_id, &adm3.admission_token, peer1_ip, p3_tx)
            .await
            .err()
            .expect("peer must see crashed host as offline after lease expiry");
        assert_eq!(err.code, ErrorCode::RoomUnavailable);
    }

    #[tokio::test]
    async fn zero_subscriber_publish_buffers_in_outbox_and_delivers_on_reconnect() {
        let config = Arc::new(AppConfig::for_testing());
        let clock = Arc::new(FixedClock::new(Utc::now()));
        let id_repo = Arc::new(MemoryLinkRepository::new());
        let ephemeral = Arc::new(MemoryEphemeralStore::new(clock.clone()));
        let bus = Arc::new(MemoryClusterBus::new());
        let rl = Arc::new(RateLimiter::new(
            ephemeral.clone(),
            config.rate_limit_pepper,
        ));
        let room_svc = Arc::new(RoomService::new(
            config,
            clock.clone(),
            id_repo,
            ephemeral,
            rl,
        ));

        let hub_host = Arc::new(SignalingHub::new_with_bus(
            "api-host-reconnecting".into(),
            room_svc.clone(),
            bus.clone(),
        ));
        let hub_peer = Arc::new(SignalingHub::new_with_bus(
            "api-peer".into(),
            room_svc.clone(),
            bus.clone(),
        ));
        // Intentionally do NOT start hub_host's Pub/Sub listener yet (simulating Pub/Sub drop!)
        hub_peer.start_cluster_listener().await.unwrap();

        let host_ip: IpAddr = "198.51.100.20".parse().unwrap();
        let peer_ip: IpAddr = "198.51.100.21".parse().unwrap();

        let room = room_svc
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
        let (host_tx, mut host_rx) = mpsc::channel(32);
        let reg_host = hub_host
            .register_host(&room.room_id, &room.host_token, host_tx)
            .await
            .unwrap();

        let adm = room_svc
            .request_admission(&room.room_id, peer_ip, "Firefox".into(), "Linux".into())
            .await
            .unwrap();
        let (peer_tx, _peer_rx) = mpsc::channel(32);
        let reg_peer = hub_peer
            .register_peer(&room.room_id, &adm.admission_token, peer_ip, peer_tx)
            .await
            .unwrap();

        hub_peer
            .handle_peer_signal(
                &reg_peer.room_uid,
                &reg_peer.peer_id,
                ClientSignal::CryptoClientHello {
                    payload: "buffered-pake-hello".into(),
                },
            )
            .await
            .unwrap();
        let snap = hub_peer.metrics_snapshot().await;
        assert!(
            snap.outbox_buffered >= 2,
            "both PeerJoined and CryptoClientHello must be buffered when PUBLISH returns 0"
        );

        hub_host.start_cluster_listener().await.unwrap();
        let ev1 = tokio::time::timeout(Duration::from_secs(2), host_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let ev2 = tokio::time::timeout(Duration::from_secs(2), host_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(ev1, ServerSignal::PeerJoined { .. }));
        assert!(matches!(
            ev2,
            ServerSignal::CryptoClientHello { ref payload, .. } if payload == "buffered-pake-hello"
        ));
        assert_eq!(reg_host.generation, 1);
    }

    #[tokio::test]
    async fn rotation_keeps_new_invitation_peer_and_ignores_out_of_order_events() {
        let config = Arc::new(AppConfig::for_testing());
        let clock = Arc::new(FixedClock::new(Utc::now()));
        let id_repo = Arc::new(iced_storage::MemoryLinkRepository::new());
        let ephemeral = Arc::new(iced_storage::MemoryEphemeralStore::new(clock.clone()));
        let rl = Arc::new(iced_storage::RateLimiter::new(
            ephemeral.clone(),
            config.rate_limit_pepper,
        ));
        let room_svc = Arc::new(RoomService::new(config, clock, id_repo, ephemeral, rl));
        let bus = Arc::new(MemoryClusterBus::new());

        let hub_a = Arc::new(SignalingHub::new_with_bus(
            "api-a".into(),
            room_svc.clone(),
            bus.clone(),
        ));
        let hub_b = Arc::new(SignalingHub::new_with_bus(
            "api-b".into(),
            room_svc.clone(),
            bus,
        ));
        hub_a.start_cluster_listener().await.unwrap();
        hub_b.start_cluster_listener().await.unwrap();

        let room = room_svc
            .create_room(
                CreateRoomRequest {
                    connection_mode: ConnectionMode::LocalNetworkOnly,
                    explicit_relay_consent: false,
                    ttl_seconds: Some(3600),
                },
                "198.51.100.30".parse().unwrap(),
            )
            .await
            .unwrap();
        let (host_tx, _host_rx) = mpsc::channel(32);
        let reg_host = hub_a
            .register_host(&room.room_id, &room.host_token, host_tx)
            .await
            .unwrap();

        let new_peer_ip: IpAddr = "198.51.100.31".parse().unwrap();
        let request =
            |id| room_svc.request_admission(id, new_peer_ip, "Chrome".into(), "Linux".into());
        let old = request(&room.room_id).await.unwrap();
        let rot = room_svc
            .rotate_invitation(&room.room_id, &room.host_token)
            .await
            .unwrap();
        assert!(room_svc.is_reportable_room(&rot.new_room_id).await.unwrap());
        let (peer_tx, mut peer_rx) = mpsc::channel(32);
        for (id, code) in [
            (&room.room_id, ErrorCode::RoomUnavailable),
            (&rot.new_room_id, ErrorCode::AuthenticationFailed),
        ] {
            let result = hub_b
                .register_peer(id, &old.admission_token, new_peer_ip, peer_tx.clone())
                .await;
            assert!(matches!(result, Err(e) if e.code == code));
        }

        // A brand-new peer joins using the NEW invitation BEFORE migrate_room_id runs (SIG-01 race!)
        let adm = request(&rot.new_room_id).await.unwrap();
        let reg_peer = hub_b
            .register_peer(&rot.new_room_id, &adm.admission_token, new_peer_ip, peer_tx)
            .await
            .unwrap();

        assert_eq!(reg_peer.peer_id, adm.peer_id);

        // Now migrate_room_id runs -> must NOT evict the new peer admitted on the new invitation!
        hub_a.migrate_room_id(&rot.room_uid).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(*reg_host.active_room_id.read().await, rot.new_room_id);
        assert_eq!(*reg_peer.active_room_id.read().await, rot.new_room_id);
        assert!(
            peer_rx.try_recv().is_err(),
            "new peer on new invitation must NOT receive RoomClosed"
        );

        // A delayed rotation notice must not roll back the invitation.
        hub_a
            .handle_cluster_envelope(ClusterEnvelope::RoomRotated {
                room_uid: rot.room_uid.clone(),
            })
            .await;
        assert_eq!(*reg_host.active_room_id.read().await, rot.new_room_id);
    }

    #[tokio::test]
    async fn durable_outbox_ack_non_destructive_retry_and_deduplication() {
        let config = Arc::new(AppConfig::for_testing());
        let clock = Arc::new(FixedClock::new(Utc::now()));
        let id_repo = Arc::new(iced_storage::MemoryLinkRepository::new());
        let ephemeral = Arc::new(iced_storage::MemoryEphemeralStore::new(clock.clone()));
        let rl = Arc::new(iced_storage::RateLimiter::new(
            ephemeral.clone(),
            config.rate_limit_pepper,
        ));
        let room_svc = Arc::new(RoomService::new(
            config,
            clock.clone(),
            id_repo,
            ephemeral.clone(),
            rl,
        ));
        let bus = Arc::new(MemoryClusterBus::new());

        let hub_host = Arc::new(SignalingHub::new_with_bus(
            "outbox-host".into(),
            room_svc.clone(),
            bus.clone(),
        ));
        let hub_peer = Arc::new(SignalingHub::new_with_bus(
            "outbox-peer".into(),
            room_svc.clone(),
            bus,
        ));
        // Only start peer listener — host Pub/Sub is intentionally disconnected to test durable outbox!
        hub_peer.start_cluster_listener().await.unwrap();

        let room = room_svc
            .create_room(
                CreateRoomRequest {
                    connection_mode: ConnectionMode::LocalNetworkOnly,
                    explicit_relay_consent: false,
                    ttl_seconds: Some(3600),
                },
                "198.51.100.40".parse().unwrap(),
            )
            .await
            .unwrap();
        let (host_tx, mut host_rx) = mpsc::channel(32);
        let _reg_host = hub_host
            .register_host(&room.room_id, &room.host_token, host_tx)
            .await
            .unwrap();

        let peer_ip: IpAddr = "198.51.100.41".parse().unwrap();
        let adm = room_svc
            .request_admission(&room.room_id, peer_ip, "Firefox".into(), "Linux".into())
            .await
            .unwrap();
        let (peer_tx, _peer_rx) = mpsc::channel(32);
        let reg_peer = hub_peer
            .register_peer(&room.room_id, &adm.admission_token, peer_ip, peer_tx)
            .await
            .unwrap();

        hub_peer
            .handle_peer_signal(
                &reg_peer.room_uid,
                &reg_peer.peer_id,
                ClientSignal::CryptoClientHello {
                    payload: "acked-outbox-hello".into(),
                },
            )
            .await
            .unwrap();

        let dkey = node_outbox_data_key("outbox-host");
        let pkey = node_outbox_pending_key("outbox-host");

        // 1. Non-destructive claim simulates a replica claiming messages and crashing BEFORE ACK:
        //    messages MUST still exist in outbox after retry backoff elapses!
        let claimed = ephemeral
            .outbox_claim_due(&dkey, &pkey, 16, 1500, true)
            .await
            .unwrap();
        assert_eq!(
            claimed.len(),
            2,
            "PeerJoined + CryptoClientHello must be in durable outbox"
        );
        clock.advance(ChronoDuration::milliseconds(1600));
        let reclaimed = ephemeral
            .outbox_claim_due(&dkey, &pkey, 16, 1500, false)
            .await
            .unwrap();
        assert_eq!(
            reclaimed.len(),
            2,
            "un-ACKed messages must survive crash and be re-claimable"
        );

        // 2. Deliver & ACK via hub_host.claim_and_deliver_outbox -> both delivered + explicitly ACKed!
        clock.advance(ChronoDuration::milliseconds(1600));
        hub_host.claim_and_deliver_outbox(false).await;
        let ev1 = host_rx.try_recv().unwrap();
        let ev2 = host_rx.try_recv().unwrap();
        assert!(matches!(ev1, ServerSignal::PeerJoined { .. }));
        assert!(
            matches!(ev2, ServerSignal::CryptoClientHello { ref payload, .. } if payload == "acked-outbox-hello")
        );
        assert!(
            ephemeral
                .outbox_claim_due(&dkey, &pkey, 16, 1500, true)
                .await
                .unwrap()
                .is_empty(),
            "ACKed messages must be removed from durable outbox"
        );

        // 3. Replaying the exact same envelopes (e.g. late Pub/Sub doorbell + retry overlap) MUST deduplicate!
        for (_, payload) in reclaimed {
            let env: ClusterEnvelope = serde_json::from_str(&payload).unwrap();
            hub_host.handle_cluster_envelope(env).await;
        }
        assert!(
            host_rx.try_recv().is_err(),
            "deduplication cache must suppress duplicate delivery"
        );
        let snap = hub_host.metrics_snapshot().await;
        assert_eq!(snap.outbox_acked, 2);
        assert_eq!(snap.outbox_deduped, 2);
    }

    /// Two replicas on one store: rooms are hosted on the first, peers connect to the second.
    struct TwoReplicas {
        rooms: Arc<RoomService>,
        host_hub: Arc<SignalingHub>,
        peer_hub: Arc<SignalingHub>,
    }

    struct HostedRoom {
        room_id: String,
        host_token: String,
        uid: String,
        generation: u64,
        host_rx: mpsc::Receiver<ServerSignal>,
    }

    impl TwoReplicas {
        async fn start() -> Self {
            let config = Arc::new(AppConfig::for_testing());
            let clock = Arc::new(FixedClock::new(Utc::now()));
            let ephemeral = Arc::new(MemoryEphemeralStore::new(clock.clone()));
            let rl = Arc::new(RateLimiter::new(
                ephemeral.clone(),
                config.rate_limit_pepper,
            ));
            let ids = Arc::new(MemoryLinkRepository::new());
            let rooms = Arc::new(RoomService::new(config, clock, ids, ephemeral, rl));
            let bus = Arc::new(MemoryClusterBus::new());
            let hub = |name: &str| {
                Arc::new(SignalingHub::new_with_bus(
                    name.into(),
                    rooms.clone(),
                    bus.clone(),
                ))
            };
            let (host_hub, peer_hub) = (hub("node-host"), hub("node-peer"));
            host_hub.start_cluster_listener().await.unwrap();
            peer_hub.start_cluster_listener().await.unwrap();
            Self {
                rooms,
                host_hub,
                peer_hub,
            }
        }

        async fn host_room(&self) -> HostedRoom {
            let req = CreateRoomRequest {
                connection_mode: ConnectionMode::AutomaticDirect,
                explicit_relay_consent: false,
                ttl_seconds: Some(3600),
            };
            let host_ip = "198.51.100.1".parse().unwrap();
            let room = self.rooms.create_room(req, host_ip).await.unwrap();
            let (host_tx, host_rx) = mpsc::channel(64);
            let reg = self
                .host_hub
                .register_host(&room.room_id, &room.host_token, host_tx)
                .await
                .unwrap();
            HostedRoom {
                room_id: room.room_id,
                host_token: room.host_token,
                uid: reg.room_uid,
                generation: reg.generation,
                host_rx,
            }
        }

        /// Admit a peer whose outbound queue holds `queue` messages.
        async fn join(
            &self,
            room: &HostedRoom,
            ip: &str,
            queue: usize,
        ) -> (String, mpsc::Receiver<ServerSignal>) {
            self.join_on(&self.peer_hub, room, ip, queue).await
        }

        async fn join_on(
            &self,
            hub: &SignalingHub,
            room: &HostedRoom,
            ip: &str,
            queue: usize,
        ) -> (String, mpsc::Receiver<ServerSignal>) {
            let ip: IpAddr = ip.parse().unwrap();
            let adm = self
                .rooms
                .request_admission(&room.room_id, ip, "Firefox".into(), "Linux".into())
                .await
                .unwrap();
            let (tx, rx) = mpsc::channel(queue);
            let reg = hub
                .register_peer(&room.room_id, &adm.admission_token, ip, tx)
                .await
                .unwrap();
            (reg.peer_id, rx)
        }

        async fn peer_says_hello(&self, room: &HostedRoom, peer_id: &str) {
            let hello = ClientSignal::CryptoClientHello {
                payload: "hello".into(),
            };
            self.peer_hub
                .handle_peer_signal(&room.uid, peer_id, hello)
                .await
                .unwrap();
        }

        async fn host_sends(
            &self,
            room: &HostedRoom,
            signal: ClientSignal,
        ) -> Result<(), ApiError> {
            self.host_hub
                .handle_host_signal(&room.uid, room.generation, signal)
                .await
        }

        async fn strikes(&self, room: &HostedRoom) -> u32 {
            self.rooms
                .load_active_room_by_uid(&room.uid)
                .await
                .unwrap()
                .failed_auth_attempts
        }
    }

    fn auth_outcome(peer_id: &str, authenticated: bool) -> ClientSignal {
        ClientSignal::HostAuthOutcome {
            peer_id: peer_id.into(),
            authenticated,
        }
    }

    fn server_hello(peer_id: &str) -> ClientSignal {
        ClientSignal::CryptoServerHello {
            to_peer_id: peer_id.into(),
            payload: "server-hello".into(),
        }
    }

    async fn next(rx: &mut mpsc::Receiver<ServerSignal>) -> ServerSignal {
        tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("a message arrives in time")
            .expect("the hub still holds this socket")
    }

    fn is_farewell(signal: &ServerSignal, id: &str) -> bool {
        matches!(signal, ServerSignal::PeerDisconnected { peer_id } if peer_id == id)
    }

    fn candidate(peer_id: &str) -> ClientSignal {
        ClientSignal::RtcIceCandidate {
            to_peer_id: peer_id.into(),
            candidate: serde_json::json!({"candidate": "host"}),
            attempt_id: 1,
            lane_id: 0,
            lane_incarnation: None,
        }
    }

    #[tokio::test]
    async fn only_buffered_ice_candidates_need_an_outbox_ack() {
        let cluster = TwoReplicas::start().await;
        let mut room = cluster.host_room().await;
        let (id, mut rx) = cluster.join(&room, "198.51.100.10", 4).await;
        let host = &cluster.host_hub;
        let peer = &cluster.peer_hub;
        next(&mut room.host_rx).await;
        let lease = cluster
            .rooms
            .get_host_lease(&room.uid)
            .await
            .unwrap()
            .unwrap();
        let (_, mut record) = host.load_live_peer(&room.uid, &id).await.unwrap();
        let ice = ServerSignal::RtcIceCandidate {
            from_peer_id: id,
            candidate: serde_json::json!({}),
            attempt_id: 1,
            lane_id: 0,
            lane_incarnation: None,
        };
        peer.route_to_host(&room.uid, &lease, ice.clone())
            .await
            .unwrap();
        host.route_to_peer(&room.uid, &record, ice.clone())
            .await
            .unwrap();
        for queue in [&mut room.host_rx, &mut rx] {
            assert!(matches!(
                next(queue).await,
                ServerSignal::RtcIceCandidate { .. }
            ));
        }
        assert_eq!(host.dedup.seen.lock().unwrap().len(), 1); // PeerJoined
        assert!(peer.dedup.seen.lock().unwrap().is_empty());

        record.node_id = "offline".into();
        host.route_to_peer(&room.uid, &record, ice).await.unwrap();
        let buffered = cluster
            .rooms
            .ephemeral()
            .outbox_claim_due(
                &node_outbox_data_key("offline"),
                &node_outbox_pending_key("offline"),
                1,
                1500,
                true,
            )
            .await
            .unwrap();
        let (key, payload) = &buffered[0];
        let env = serde_json::from_str::<ClusterEnvelope>(payload).unwrap();
        assert!(matches!(env, ClusterEnvelope::ToPeer { msg_id: Some(id), .. } if &id == key));
    }

    #[tokio::test]
    async fn only_peers_that_could_test_the_pin_use_up_an_attempt() {
        let cluster = TwoReplicas::start().await;
        let room = cluster.host_room().await;

        // The ServerHello tells a guesser whether the PIN was right, so leaving after it counts
        let (guesser, mut rx) = cluster.join(&room, "198.51.100.10", 8).await;
        cluster.peer_says_hello(&room, &guesser).await;
        cluster
            .host_sends(&room, server_hello(&guesser))
            .await
            .unwrap();
        assert!(matches!(
            next(&mut rx).await,
            ServerSignal::CryptoServerHello { .. }
        ));
        cluster.peer_hub.disconnect_peer(&room.uid, &guesser).await;
        assert_eq!(cluster.strikes(&room).await, 1);

        // A host out of attempts turns newcomers away without having checked their PIN
        let (newcomer, _rx) = cluster.join(&room, "198.51.100.11", 8).await;
        cluster.peer_says_hello(&room, &newcomer).await;
        cluster
            .host_sends(&room, auth_outcome(&newcomer, false))
            .await
            .unwrap();
        assert_eq!(cluster.strikes(&room).await, 1);

        // So does a peer that leaves before the host answered
        let (visitor, _rx) = cluster.join(&room, "198.51.100.12", 8).await;
        cluster.peer_hub.disconnect_peer(&room.uid, &visitor).await;
        assert_eq!(cluster.strikes(&room).await, 1);
    }

    #[test]
    fn host_delivery_requires_a_lease_generation() {
        let wire = serde_json::json!({
            "kind": "to_host", "room_uid": "room", "signal": {"type": "pong"}
        });
        assert!(serde_json::from_value::<ClusterEnvelope>(wire).is_err());
    }

    #[tokio::test]
    async fn an_obsolete_room_state_cannot_admit_a_receiver() {
        let c = TwoReplicas::start().await;
        let room = c.host_room().await;
        let ip = "198.51.100.11".parse().unwrap();
        let adm = c
            .rooms
            .request_admission(&room.room_id, ip, "Firefox".into(), "Linux".into())
            .await
            .unwrap();
        let mut stale =
            serde_json::to_value(c.rooms.load_active_room(&room.room_id).await.unwrap()).unwrap();
        stale["state"] = "transferring".into();
        c.rooms
            .ephemeral()
            .set_ex(&room_state_key(&room.uid), &stale.to_string(), 60)
            .await
            .unwrap();
        let (tx, _rx) = mpsc::channel(4);
        let join = c
            .peer_hub
            .register_peer(&room.room_id, &adm.admission_token, ip, tx)
            .await;
        assert!(matches!(join, Err(e) if e.code == ErrorCode::RoomUnavailable));
        assert!(c.rooms.load_active_room(&room.room_id).await.is_err());
    }

    #[tokio::test]
    async fn a_peer_record_requires_a_keyed_ip_hash() {
        let c = TwoReplicas::start().await;
        let room = c.host_room().await;
        let (peer, _rx) = c.join(&room, "198.51.100.11", 4).await;
        let (raw, _) = c.peer_hub.load_live_peer(&room.uid, &peer).await.unwrap();
        let mut stale: serde_json::Value = serde_json::from_str(&raw).unwrap();
        stale.as_object_mut().unwrap().remove("ip_hash");
        stale["ip"] = "198.51.100.11".into();
        assert!(serde_json::from_value::<DistributedPeerRecord>(stale).is_err());
    }

    #[tokio::test]
    async fn a_busy_room_can_replay_its_roster_during_a_host_reconnect() {
        let cluster = TwoReplicas::start().await;
        let mut room = cluster.host_room().await;
        let (id, _peer_rx) = cluster.join(&room, "198.51.100.10", 8).await;
        cluster
            .host_sends(&room, auth_outcome(&id, true))
            .await
            .unwrap();
        let approve = ClientSignal::HostApprovePeer {
            peer_id: id.clone(),
        };
        cluster.host_sends(&room, approve).await.unwrap();
        let hub = &cluster.host_hub;
        let old = hub.local_rooms.read().await[&room.uid]
            .host
            .clone()
            .unwrap();
        while old.tx.try_send(ServerSignal::Pong).is_ok() {}

        let (tx, mut rx) = mpsc::channel(64);
        let (_, replay) = hub
            .begin_host(&room.room_id, &room.host_token, tx)
            .await
            .unwrap();
        let burst = async {
            for _ in 0..65 {
                cluster
                    .peer_hub
                    .handle_peer_signal(&room.uid, &id, candidate("host"))
                    .await
                    .unwrap();
            }
        };
        let writer = async {
            for _ in 0..65 {
                assert!(matches!(
                    next(&mut rx).await,
                    ServerSignal::RtcIceCandidate { .. }
                ));
            }
            // Only now can the superseded socket take its farewell and unblock replay.
            room.host_rx.recv().await.unwrap();
            assert!(matches!(
                next(&mut rx).await,
                ServerSignal::PeerJoined { peer_id, .. } if peer_id == id
            ));
        };
        let (result, (), ()) = tokio::time::timeout(Duration::from_secs(1), async {
            tokio::join!(replay, burst, writer)
        })
        .await
        .expect("replay must not wait for its own writer");
        result.unwrap();
        assert_eq!(hub.metrics_snapshot().await.active_local_hosts, 1);
    }

    #[tokio::test]
    async fn a_new_host_connection_ends_handshakes_it_cannot_continue() {
        let cluster = TwoReplicas::start().await;
        let mut room = cluster.host_room().await;
        let (cut_off, mut cut_off_rx) = cluster.join(&room, "198.51.100.10", 8).await;
        let (early, mut early_rx) = cluster.join(&room, "198.51.100.11", 8).await;
        let (waiting, _waiting_rx) = cluster.join(&room, "198.51.100.12", 8).await;
        cluster
            .host_sends(&room, auth_outcome(&waiting, true))
            .await
            .unwrap();
        // The socket of the host breaks with the ClientHello still in its queue. The answer to an
        // earlier one makes sure that this does not count as a wrong PIN.
        cluster.peer_says_hello(&room, &cut_off).await;
        cluster
            .host_sends(&room, server_hello(&cut_off))
            .await
            .unwrap();
        while !matches!(
            next(&mut cut_off_rx).await,
            ServerSignal::CryptoServerHello { .. }
        ) {}

        let (host_tx, mut host_rx) = mpsc::channel(64);
        let host = cluster
            .host_hub
            .register_host(&room.room_id, &room.host_token, host_tx)
            .await
            .unwrap();
        room.generation = host.generation;
        assert!(is_farewell(&next(&mut cut_off_rx).await, &cut_off));
        let mut told = vec![];
        while let Ok(signal) = host_rx.try_recv() {
            told.push(signal);
        }
        assert!(told.iter().any(|m| is_farewell(m, &cut_off)), "{told:?}");
        let joined: Vec<&String> = told
            .iter()
            .filter_map(|m| match m {
                ServerSignal::PeerJoined { peer_id, .. } => Some(peer_id),
                _ => None,
            })
            .collect();
        assert_eq!(joined.len(), 2);
        assert!(joined.contains(&&early) && joined.contains(&&waiting));
        assert_eq!(cluster.strikes(&room).await, 0);

        // Who had not started yet does so with the new connection
        cluster.peer_says_hello(&room, &early).await;
        cluster
            .host_sends(&room, server_hello(&early))
            .await
            .unwrap();
        assert!(matches!(
            next(&mut early_rx).await,
            ServerSignal::CryptoServerHello { .. }
        ));
    }

    #[tokio::test]
    async fn a_host_that_is_gone_does_not_keep_receivers_in_a_handshake() {
        let cluster = TwoReplicas::start().await;
        let room = cluster.host_room().await;
        let (cut_off, mut cut_off_rx) = cluster.join(&room, "198.51.100.10", 8).await;
        let (approved, mut approved_rx) = cluster.join(&room, "198.51.100.11", 8).await;
        cluster.peer_says_hello(&room, &cut_off).await;
        cluster
            .host_sends(&room, auth_outcome(&approved, true))
            .await
            .unwrap();
        next(&mut approved_rx).await;
        cluster.peer_hub.reconcile_local_rooms().await;
        assert!(cut_off_rx.try_recv().is_err(), "the host is still there");

        let lease = cluster.rooms.get_host_lease(&room.uid).await.unwrap();
        cluster
            .host_hub
            .disconnect_host(&room.uid, &lease.unwrap())
            .await;
        cluster.peer_hub.reconcile_local_rooms().await;
        assert!(is_farewell(&next(&mut cut_off_rx).await, &cut_off));
        assert!(approved_rx.try_recv().is_err(), "transfers may go on");
    }

    /// Whether the host is told for good that its room is in other hands. Its page then drops the
    /// room together with the selected files.
    fn is_takeover(err: &ApiError) -> bool {
        match err.code {
            ErrorCode::Unauthorized => true,
            ErrorCode::ServiceUnavailable => false,
            _ => panic!("{err:?}"),
        }
    }

    #[tokio::test]
    async fn only_a_takeover_is_final_for_a_host_that_connects() {
        for taken_over in [false, true] {
            let cluster = TwoReplicas::start().await;
            let room = cluster.host_room().await;
            let key = room_host_lease_key(&room.uid);

            // The new connection has its lease and waits for the lock when the lease goes away
            let lock = cluster.peer_hub.local_rooms.write().await;
            let hub = cluster.peer_hub.clone();
            let (id, token) = (room.room_id.clone(), room.host_token.clone());
            let connecting =
                tokio::spawn(
                    async move { hub.register_host(&id, &token, mpsc::channel(8).0).await },
                );
            let claimed = async {
                loop {
                    let lease = cluster.rooms.get_host_lease(&room.uid).await.unwrap();
                    if lease.is_some_and(|l| l.generation > room.generation) {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            };
            tokio::time::timeout(Duration::from_secs(3), claimed)
                .await
                .unwrap();
            if taken_over {
                cluster
                    .rooms
                    .claim_host_lease(&room.uid, "host", "node-host")
                    .await
                    .unwrap();
            } else {
                cluster.rooms.ephemeral().del(&key).await.unwrap();
            }
            drop(lock);
            let err = connecting.await.unwrap().err().expect("no lease, no host");
            assert_eq!(is_takeover(&err), taken_over, "{err:?}");
        }
    }

    fn client_confirm() -> ClientSignal {
        ClientSignal::CryptoClientConfirm {
            payload: "ok".into(),
        }
    }

    fn resume_proof() -> ClientSignal {
        ClientSignal::CryptoResumeProof {
            proof: "ab".repeat(32),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn both_sides_send_once_through_a_store_pause() {
        for seconds in [5, 8] {
            let c = TwoReplicas::start().await;
            let mut room = c.host_room().await;
            let hub = &c.host_hub;
            let (peer, mut rx) = c.join_on(hub, &room, "198.51.100.11", 8).await;
            next(&mut room.host_rx).await;
            let [offer, answer, ice] = lane_signals(&peer, 0);
            let host = &mut room.host_rx;
            let hello = ClientSignal::CryptoClientHello {
                payload: "hi".into(),
            };
            let approve = ClientSignal::HostApprovePeer {
                peer_id: peer.clone(),
            };
            let reject = ClientSignal::HostRejectPeer {
                peer_id: peer.clone(),
            };
            for (from_host, signal, expected) in [
                (false, hello, "crypto_client_hello"),
                (true, server_hello(&peer), "crypto_server_hello"),
                (false, client_confirm(), "crypto_client_confirm"),
                (true, auth_outcome(&peer, true), "peer_auth_updated"),
                (false, resume_proof(), "crypto_resume_proof"),
                (true, approve, "peer_approved"),
                (true, offer, "rtc_offer"),
                (false, answer, "rtc_answer"),
                (true, ice.clone(), "rtc_ice_candidate"),
                (false, ice, "rtc_ice_candidate"),
                (true, reject, "peer_rejected"),
            ] {
                let start = tokio::time::Instant::now();
                let pause = Duration::from_secs(seconds);
                *hub.paused_until.lock().unwrap() = Some(start + pause);
                let result = if from_host {
                    hub.handle_host_signal(&room.uid, room.generation, signal.clone())
                        .await
                } else {
                    hub.handle_peer_signal(&room.uid, &peer, signal.clone())
                        .await
                };
                assert!(result.is_ok(), "{signal:?}: {result:?}");
                assert!((pause..=pause + Duration::from_millis(250)).contains(&start.elapsed()));
                let msg = if from_host {
                    next(&mut rx).await
                } else {
                    next(host).await
                };
                assert_eq!(serde_json::to_value(msg).unwrap()["type"], expected);
                assert!(rx.try_recv().is_err());
                if let Ok(echo) = host.try_recv() {
                    assert!(matches!(
                        echo,
                        ServerSignal::PeerAuthUpdated { .. } | ServerSignal::PeerApproved { .. }
                    ));
                }
                assert!(host.try_recv().is_err());
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn expired_handshake_checks_end_the_attempt_without_a_pin_strike() {
        for step in 0..3 {
            let c = TwoReplicas::start().await;
            let room = c.host_room().await;
            let hub = &c.host_hub;
            let (peer, mut rx) = c.join_on(hub, &room, "198.51.100.11", 8).await;
            hub.handle_peer_signal(
                &room.uid,
                &peer,
                ClientSignal::CryptoClientHello {
                    payload: "hi".into(),
                },
            )
            .await
            .unwrap();
            if step >= 1 {
                c.host_sends(&room, server_hello(&peer)).await.unwrap();
                next(&mut rx).await;
            }
            if step == 2 {
                c.host_sends(&room, auth_outcome(&peer, true))
                    .await
                    .unwrap();
                next(&mut rx).await;
            }
            let start = tokio::time::Instant::now();
            *hub.paused_until.lock().unwrap() = Some(start + Duration::from_secs(20));
            let result = match step {
                0 => c.host_sends(&room, server_hello(&peer)).await,
                1 => {
                    hub.handle_peer_signal(&room.uid, &peer, client_confirm())
                        .await
                }
                _ => {
                    hub.handle_peer_signal(&room.uid, &peer, resume_proof())
                        .await
                }
            };
            assert_eq!(result.unwrap_err().code, ErrorCode::ServiceUnavailable);
            assert_eq!(start.elapsed(), Duration::from_secs(15));
            assert!(is_farewell(&rx.try_recv().unwrap(), &peer));
            hub.disconnect_peer(&room.uid, &peer).await;
            assert_eq!(c.strikes(&room).await, 0);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_undelivered_server_hello_on_another_replica_is_not_a_guess() {
        let c = TwoReplicas::start().await;
        let room = c.host_room().await;
        let (peer, mut rx) = c.join(&room, "198.51.100.11", 8).await;
        c.peer_says_hello(&room, &peer).await;
        let hub = &c.host_hub;
        hub.lose_write_reply.store(true, Ordering::Relaxed);
        let (result, _) = tokio::join!(c.host_sends(&room, server_hello(&peer)), async {
            tokio::time::sleep(Duration::from_millis(10)).await;
            *hub.paused_until.lock().unwrap() =
                Some(tokio::time::Instant::now() + Duration::from_secs(20));
        });
        assert_eq!(result.unwrap_err().code, ErrorCode::ServiceUnavailable);
        assert!(rx.try_recv().is_err());
        c.peer_hub.disconnect_peer(&room.uid, &peer).await;
        assert_eq!(c.strikes(&room).await, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_late_server_hello_timeout_cannot_erase_a_delivered_guess() {
        let c = TwoReplicas::start().await;
        let room = c.host_room().await;
        let hub = &c.host_hub;
        let (peer, mut rx) = c.join_on(hub, &room, "198.51.100.11", 8).await;
        hub.handle_peer_signal(
            &room.uid,
            &peer,
            ClientSignal::CryptoClientHello {
                payload: "hi".into(),
            },
        )
        .await
        .unwrap();
        c.host_sends(&room, server_hello(&peer)).await.unwrap();
        next(&mut rx).await;
        *hub.paused_until.lock().unwrap() =
            Some(tokio::time::Instant::now() + Duration::from_secs(20));
        c.host_sends(&room, server_hello(&peer)).await.unwrap_err();
        assert!(rx.try_recv().is_err());
        hub.disconnect_peer(&room.uid, &peer).await;
        assert_eq!(c.strikes(&room).await, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_lost_removal_reply_still_delivers_the_rejection() {
        let c = TwoReplicas::start().await;
        let room = c.host_room().await;
        let (peer_id, mut rx) = c.join(&room, "198.51.100.11", 8).await;
        c.host_hub.lose_write_reply.store(true, Ordering::Relaxed);
        c.host_sends(&room, ClientSignal::HostRejectPeer { peer_id })
            .await
            .unwrap();
        assert!(matches!(
            next(&mut rx).await,
            ServerSignal::PeerRejected { .. }
        ));
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn a_host_takeover_during_a_pause_fences_the_old_rejection() {
        let c = TwoReplicas::start().await;
        let room = c.host_room().await;
        let (peer, mut rx) = c.join_on(&c.host_hub, &room, "198.51.100.11", 8).await;
        *c.host_hub.paused_until.lock().unwrap() =
            Some(tokio::time::Instant::now() + Duration::from_secs(5));
        let reject = ClientSignal::HostRejectPeer { peer_id: peer };
        let (result, _) = tokio::join!(c.host_sends(&room, reject), async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            c.rooms
                .claim_host_lease(&room.uid, "host", "node-peer")
                .await
                .unwrap();
        });
        assert!(is_takeover(&result.unwrap_err()));
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn primary_offer_retries_the_approved_peer_lookup() {
        let c = TwoReplicas::start().await;
        let room = c.host_room().await;
        let (peer, mut rx) = c.join_on(&c.host_hub, &room, "198.51.100.11", 8).await;
        c.host_sends(&room, auth_outcome(&peer, true))
            .await
            .unwrap();
        c.host_sends(
            &room,
            ClientSignal::HostApprovePeer {
                peer_id: peer.clone(),
            },
        )
        .await
        .unwrap();
        while !matches!(next(&mut rx).await, ServerSignal::PeerApproved { .. }) {}
        c.host_hub
            .fail_next_peer_read
            .store(true, Ordering::Relaxed);
        c.host_sends(&room, lane_signals(&peer, 0)[0].clone())
            .await
            .unwrap();
        assert!(matches!(next(&mut rx).await, ServerSignal::RtcOffer { .. }));
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn server_hello_cas_is_idempotent_after_a_lost_reply_and_dispatches_once() {
        let c = TwoReplicas::start().await;
        let room = c.host_room().await;
        let (peer, mut rx) = c.join_on(&c.host_hub, &room, "198.51.100.11", 8).await;
        c.host_hub.lose_write_reply.store(true, Ordering::Relaxed);
        c.host_sends(&room, server_hello(&peer)).await.unwrap();
        let (_, record) = c.host_hub.load_live_peer(&room.uid, &peer).await.unwrap();
        assert!(record.received_server_hello);
        assert!(matches!(
            next(&mut rx).await,
            ServerSignal::CryptoServerHello { .. }
        ));
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn a_lapsed_lease_is_not_final_for_host_or_receiver() {
        let cluster = TwoReplicas::start().await;
        let mut room = cluster.host_room().await;
        let (peer_id, mut peer_rx) = cluster.join(&room, "198.51.100.2", 8).await;
        assert!(matches!(
            next(&mut room.host_rx).await,
            ServerSignal::PeerJoined { .. }
        ));
        let store = cluster.rooms.ephemeral();

        let key = room_host_lease_key(&room.uid);
        store.del(&key).await.unwrap();
        let reject = || ClientSignal::HostRejectPeer {
            peer_id: peer_id.clone(),
        };
        let err = cluster.host_sends(&room, reject()).await.unwrap_err();
        assert!(!is_takeover(&err), "{err:?}");
        cluster.host_hub.reconcile_local_rooms().await;
        assert!(room.host_rx.try_recv().is_err(), "the next ping closes it");

        // The receiver may be in the middle of a transfer that needs no server
        store
            .remove_peer(
                &room_peers_zset_key(&room.uid),
                &room_peer_data_hash_key(&room.uid),
                &peer_id,
                None,
            )
            .await
            .unwrap();
        cluster.peer_hub.reconcile_local_rooms().await;
        assert!(is_farewell(&next(&mut peer_rx).await, &peer_id));

        cluster
            .rooms
            .claim_host_lease(&room.uid, "host", "node-peer")
            .await
            .unwrap();
        let err = cluster.host_sends(&room, reject()).await.unwrap_err();
        assert!(is_takeover(&err), "{err:?}");
        cluster.host_hub.reconcile_local_rooms().await;
        assert!(matches!(
            next(&mut room.host_rx).await,
            ServerSignal::Error {
                code: ErrorCode::Unauthorized,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn reconnect_delivers_a_join_at_the_back_of_a_full_outbox() {
        let cluster = TwoReplicas::start().await;
        let mut room = cluster.host_room().await;
        let data = node_outbox_data_key("node-host");
        let pending = node_outbox_pending_key("node-host");
        for n in 1..NODE_OUTBOX_MAX_LEN {
            cluster
                .rooms
                .ephemeral()
                .outbox_enqueue(
                    &data,
                    &pending,
                    &n.to_string(),
                    "{}",
                    NODE_OUTBOX_MAX_LEN,
                    60,
                    100,
                )
                .await
                .unwrap();
        }
        let offline = SignalingHub::new_with_bus(
            "offline".into(),
            cluster.rooms.clone(),
            Arc::new(MemoryClusterBus::new()),
        );
        let (id, _rx) = cluster.join_on(&offline, &room, "198.51.100.2", 8).await;
        cluster.host_hub.claim_and_deliver_outbox(true).await;
        assert!(
            matches!(room.host_rx.try_recv(), Ok(ServerSignal::PeerJoined {peer_id, ..}) if peer_id == id)
        );
    }

    /// A crashed replica cannot say goodbye for its receivers. Their records just run out.
    #[tokio::test]
    async fn the_host_learns_of_receivers_that_vanished() {
        let cluster = TwoReplicas::start().await;
        let mut room = cluster.host_room().await;
        let (stays, _stays_rx) = cluster.join(&room, "198.51.100.2", 8).await;
        let (rejected, _rejected_rx) = cluster.join(&room, "198.51.100.3", 8).await;
        let (guessed, _guessed_rx) = cluster.join(&room, "198.51.100.6", 8).await;
        let (left, _left_rx) = cluster.join(&room, "198.51.100.4", 8).await;
        let (vanished, _vanished_rx) = cluster.join(&room, "198.51.100.5", 8).await;
        for _ in 0..5 {
            let signal = next(&mut room.host_rx).await;
            assert!(matches!(signal, ServerSignal::PeerJoined { .. }));
        }
        let reject = ClientSignal::HostRejectPeer {
            peer_id: rejected.clone(),
        };
        cluster.host_sends(&room, reject).await.unwrap();
        let wrong_pin = auth_outcome(&guessed, false);
        cluster.host_sends(&room, wrong_pin).await.unwrap();
        cluster.peer_hub.disconnect_peer(&room.uid, &left).await;
        let run_out = |peer_id: String| {
            let (zset, hash) = (
                room_peers_zset_key(&room.uid),
                room_peer_data_hash_key(&room.uid),
            );
            let store = cluster.rooms.ephemeral();
            async move {
                store
                    .remove_peer(&zset, &hash, &peer_id, None)
                    .await
                    .unwrap();
            }
        };
        run_out(vanished.clone()).await;
        while !is_farewell(&next(&mut room.host_rx).await, &left) {}

        cluster.host_hub.reconcile_local_rooms().await;
        let signal = next(&mut room.host_rx).await;
        assert!(is_farewell(&signal, &vanished), "{signal:?}");
        cluster.host_hub.reconcile_local_rooms().await;
        assert!(room.host_rx.try_recv().is_err(), "everybody else is known");

        // A host that connects again gets the list of receivers, and this one may be gone already
        let (host_tx, mut host_rx) = mpsc::channel(64);
        cluster
            .host_hub
            .register_host(&room.room_id, &room.host_token, host_tx)
            .await
            .unwrap();
        run_out(stays.clone()).await;
        cluster.host_hub.reconcile_local_rooms().await;
        assert!(matches!(
            next(&mut host_rx).await,
            ServerSignal::PeerJoined { peer_id, .. } if peer_id == stays
        ));
        assert!(is_farewell(&next(&mut host_rx).await, &stays));
    }

    #[tokio::test]
    async fn an_answer_that_never_arrived_is_not_a_wrong_pin() {
        let cluster = TwoReplicas::start().await;
        let mut room = cluster.host_room().await;

        // The receiver takes no more messages
        let (stalled, _stalled_rx) = cluster.join(&room, "198.51.100.10", 1).await;
        cluster.peer_says_hello(&room, &stalled).await;
        let tx = cluster.peer_hub.local_rooms.read().await[&room.uid].peers[&stalled]
            .tx
            .clone();
        tx.try_send(ServerSignal::Pong).unwrap();
        cluster
            .host_sends(&room, server_hello(&stalled))
            .await
            .unwrap();
        while !is_farewell(&next(&mut room.host_rx).await, &stalled) {}
        cluster.peer_hub.disconnect_peer(&room.uid, &stalled).await;
        assert_eq!(cluster.strikes(&room).await, 0);

        // Its replica takes no more messages
        let (unlucky, _unlucky_rx) = cluster.join(&room, "198.51.100.11", 8).await;
        cluster.peer_says_hello(&room, &unlucky).await;
        let (data, pending) = (
            node_outbox_data_key("node-peer"),
            node_outbox_pending_key("node-peer"),
        );
        for n in 0..NODE_OUTBOX_MAX_LEN {
            let id = format!("filler-{n}");
            cluster
                .rooms
                .ephemeral()
                .outbox_enqueue(&data, &pending, &id, "{}", usize::MAX, 60, 3_600_000)
                .await
                .unwrap();
        }
        let err = cluster
            .host_sends(&room, server_hello(&unlucky))
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::ServiceUnavailable);
        cluster.peer_hub.disconnect_peer(&room.uid, &unlucky).await;
        assert_eq!(cluster.strikes(&room).await, 0);
        while !is_farewell(&next(&mut room.host_rx).await, &unlucky) {}
    }

    #[tokio::test]
    async fn a_congested_host_learns_of_a_departure_when_its_queue_drains() {
        let cluster = TwoReplicas::start().await;
        let mut room = cluster.host_room().await;
        let hub = &cluster.host_hub;
        let (peer, _rx) = cluster.join_on(hub, &room, "198.51.100.10", 1).await;
        let tx = hub.local_rooms.read().await[&room.uid]
            .host
            .as_ref()
            .unwrap()
            .tx
            .clone();
        while tx.try_send(ServerSignal::Pong).is_ok() {}
        hub.disconnect_peer(&room.uid, &peer).await;
        hub.reconcile_local_rooms().await;
        while room.host_rx.try_recv().is_ok() {}
        hub.reconcile_local_rooms().await;
        assert!(is_farewell(&room.host_rx.try_recv().unwrap(), &peer));
        hub.reconcile_local_rooms().await;
        assert!(room.host_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn dropping_a_stalled_socket_does_not_wait_for_a_stalled_host() {
        let cluster = TwoReplicas::start().await;
        let room = cluster.host_room().await;
        let hub = &cluster.host_hub;
        let (peer, _peer_rx) = cluster.join_on(hub, &room, "198.51.100.10", 1).await;
        {
            let rooms = hub.local_rooms.read().await;
            let sockets = &rooms[&room.uid];
            let host = &sockets.host.as_ref().unwrap().tx;
            for tx in [host, &sockets.peers[&peer].tx] {
                while tx.try_send(ServerSignal::Pong).is_ok() {}
            }
        }
        let message = ClusterEnvelope::ToPeer {
            room_uid: room.uid.clone(),
            peer_id: peer,
            msg_id: None,
            signal: ServerSignal::Pong,
        };
        tokio::time::timeout(
            Duration::from_millis(500),
            hub.handle_cluster_envelope(message),
        )
        .await
        .expect("the listener goes on with the next message");
        assert_eq!(hub.metrics_snapshot().await.active_local_peers, 0);
    }

    #[tokio::test]
    async fn a_message_stays_known_while_it_is_retried() {
        let cache = DeduplicationCache::default();
        let nearly_forgotten = std::time::Instant::now() - DEDUP_TTL + Duration::from_secs(1);
        cache
            .seen
            .lock()
            .unwrap()
            .insert("id".into(), nearly_forgotten);
        assert!(cache.is_seen("id"));
        assert!(cache.seen.lock().unwrap()["id"].elapsed() < Duration::from_secs(1));
    }

    #[tokio::test]
    async fn host_auth_confirmation_waits_for_room_in_the_receiver_outbox() {
        let cluster = TwoReplicas::start().await;
        let mut room = cluster.host_room().await;
        let (peer, mut peer_rx) = cluster.join(&room, "198.51.100.10", 8).await;
        assert!(matches!(
            next(&mut room.host_rx).await,
            ServerSignal::PeerJoined { .. }
        ));
        let data = node_outbox_data_key("node-peer");
        let pending = node_outbox_pending_key("node-peer");
        let store = cluster.rooms.ephemeral();
        for n in 0..NODE_OUTBOX_MAX_LEN {
            let id = n.to_string();
            store
                .outbox_enqueue(&data, &pending, &id, "{}", usize::MAX, 60, 3_600_000)
                .await
                .unwrap();
        }

        let outcome = auth_outcome(&peer, true);
        let err = cluster
            .host_sends(&room, outcome.clone())
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::ServiceUnavailable);
        assert!(room.host_rx.try_recv().is_err());

        store.outbox_ack(&data, &pending, "0").await.unwrap();
        cluster.host_sends(&room, outcome).await.unwrap();
        for rx in [&mut peer_rx, &mut room.host_rx] {
            assert!(matches!(
                next(rx).await,
                ServerSignal::PeerAuthUpdated { peer_id, stage: PeerAuthStage::AwaitingHostApproval }
                    if peer_id == peer
            ));
        }
    }

    #[tokio::test]
    async fn approval_can_be_repeated_after_its_notice_was_lost() {
        let cluster = TwoReplicas::start().await;
        let room = cluster.host_room().await;
        // The replica of the peer has no room left in its outbox while the host approves
        let (peer, mut peer_rx) = cluster.join(&room, "198.51.100.10", 8).await;
        cluster
            .host_sends(&room, auth_outcome(&peer, true))
            .await
            .unwrap();
        let (data, pending) = (
            node_outbox_data_key("node-peer"),
            node_outbox_pending_key("node-peer"),
        );
        let store = cluster.rooms.ephemeral();
        for n in 0..NODE_OUTBOX_MAX_LEN {
            let id = format!("filler-{n}");
            store
                .outbox_enqueue(&data, &pending, &id, "{}", usize::MAX, 60, 3_600_000)
                .await
                .unwrap();
        }
        let approve = || ClientSignal::HostApprovePeer {
            peer_id: peer.clone(),
        };
        let err = cluster.host_sends(&room, approve()).await.unwrap_err();
        assert_eq!(err.code, ErrorCode::ServiceUnavailable);

        for n in 0..NODE_OUTBOX_MAX_LEN {
            let id = format!("filler-{n}");
            store.outbox_ack(&data, &pending, &id).await.unwrap();
        }
        cluster.host_sends(&room, approve()).await.unwrap();
        loop {
            let next = tokio::time::timeout(Duration::from_secs(2), peer_rx.recv());
            if matches!(
                next.await.unwrap().unwrap(),
                ServerSignal::PeerApproved { .. }
            ) {
                break;
            }
        }
    }

    #[tokio::test]
    async fn a_stalled_socket_does_not_hold_up_other_rooms() {
        let cluster = TwoReplicas::start().await;
        let mut slow_room = cluster.host_room().await;
        let fast_room = cluster.host_room().await;
        let (slow, _slow_rx) = cluster.join(&slow_room, "198.51.100.10", 2).await;
        let (fast, mut fast_rx) = cluster.join(&fast_room, "198.51.100.11", 32).await;
        for (room, peer) in [(&slow_room, &slow), (&fast_room, &fast)] {
            cluster
                .host_sends(room, auth_outcome(peer, true))
                .await
                .unwrap();
            let approve = ClientSignal::HostApprovePeer {
                peer_id: peer.clone(),
            };
            cluster.host_sends(room, approve).await.unwrap();
        }

        // Nobody reads the queue of the slow peer, and it is full by now
        for _ in 0..4 {
            cluster
                .host_sends(&slow_room, candidate(&slow))
                .await
                .unwrap();
        }
        cluster
            .host_sends(&fast_room, candidate(&fast))
            .await
            .unwrap();
        let delivered = tokio::time::timeout(Duration::from_secs(1), async {
            while !matches!(
                fast_rx.recv().await.unwrap(),
                ServerSignal::RtcIceCandidate { .. }
            ) {}
        });
        delivered
            .await
            .expect("another room must not wait for the stalled socket");

        // The stalled peer is dropped and its host learns about it
        let host_told = tokio::time::timeout(Duration::from_secs(1), async {
            while !matches!(
                slow_room.host_rx.recv().await.unwrap(),
                ServerSignal::PeerDisconnected { .. }
            ) {}
        });
        host_told.await.expect("the host must learn about the drop");
        assert_eq!(
            cluster.peer_hub.metrics_snapshot().await.active_local_peers,
            1
        );
    }

    #[tokio::test]
    async fn handshake_and_resume_are_forwarded_once_in_their_own_stages() {
        let c = TwoReplicas::start().await;
        let mut room = c.host_room().await;
        let (peer, mut rx) = c.join_on(&c.host_hub, &room, "198.51.100.10", 8).await;
        let send = |signal| c.host_hub.handle_peer_signal(&room.uid, &peer, signal);
        let hello = ClientSignal::CryptoClientHello {
            payload: "hello".into(),
        };
        let confirm = ClientSignal::CryptoClientConfirm {
            payload: "confirm".into(),
        };
        let resume = |proof| ClientSignal::CryptoResumeProof { proof };
        let proof = "aB".repeat(32);
        let approve = ClientSignal::HostApprovePeer {
            peer_id: peer.clone(),
        };

        assert_eq!(
            send(confirm.clone()).await.unwrap_err().code,
            ErrorCode::Forbidden
        );
        assert_eq!(
            c.host_sends(&room, hello.clone()).await.unwrap_err().code,
            ErrorCode::Forbidden
        );
        assert_eq!(
            c.host_sends(&room, approve.clone()).await.unwrap_err().code,
            ErrorCode::AuthenticationFailed
        );
        assert_eq!(
            c.host_sends(&room, candidate(&peer))
                .await
                .unwrap_err()
                .code,
            ErrorCode::Forbidden
        );
        assert!(
            matches!(next(&mut room.host_rx).await,ServerSignal::PeerJoined {peer_id,..} if peer_id==peer)
        );
        send(hello.clone()).await.unwrap();
        assert_eq!(send(hello).await.unwrap_err().code, ErrorCode::Forbidden);
        assert!(
            matches!(next(&mut room.host_rx).await, ServerSignal::CryptoClientHello {from_peer_id,payload} if from_peer_id==peer && payload=="hello")
        );
        c.host_sends(&room, server_hello(&peer)).await.unwrap();
        assert!(
            matches!(next(&mut rx).await, ServerSignal::CryptoServerHello {payload,..} if payload=="server-hello")
        );
        c.host_hub.lose_write_reply.store(true, Ordering::Relaxed);
        send(confirm.clone()).await.unwrap();
        assert_eq!(send(confirm).await.unwrap_err().code, ErrorCode::Forbidden);
        assert!(
            matches!(next(&mut room.host_rx).await, ServerSignal::CryptoClientConfirm {from_peer_id,payload} if from_peer_id==peer && payload=="confirm")
        );
        assert_eq!(
            send(resume(proof.clone())).await.unwrap_err().code,
            ErrorCode::Forbidden
        );
        c.host_sends(&room, auth_outcome(&peer, true))
            .await
            .unwrap();
        assert_eq!(
            serde_json::to_value(next(&mut room.host_rx).await).unwrap(),
            serde_json::json!({"type":"peer_auth_updated","peer_id":peer,"stage":"awaiting_host_approval"})
        );
        for bad in ["a".repeat(63), "a".repeat(65), "z".repeat(64)] {
            assert_eq!(
                send(resume(bad)).await.unwrap_err().code,
                ErrorCode::BadRequest
            );
        }
        send(resume(proof.clone())).await.unwrap();
        assert_eq!(
            send(resume(proof.clone())).await.unwrap_err().code,
            ErrorCode::Forbidden
        );
        assert!(
            matches!(next(&mut room.host_rx).await,ServerSignal::CryptoResumeProof {from_peer_id,proof:received} if from_peer_id==peer && received==proof)
        );
        assert!(room.host_rx.try_recv().is_err());
        c.host_sends(&room, approve).await.unwrap();
        for late in [server_hello(&peer), auth_outcome(&peer, true)] {
            assert_eq!(
                c.host_sends(&room, late).await.unwrap_err().code,
                ErrorCode::Forbidden
            );
        }
    }

    fn lane_signals(to: &str, lane_id: u16) -> [ClientSignal; 3] {
        let to_peer_id = to.to_owned();
        let attempt_id = 21;
        let lane_incarnation = (lane_id != 0).then_some(4);
        [
            ClientSignal::RtcOffer {
                to_peer_id: to_peer_id.clone(),
                sdp: "offer".into(),
                stage: OfferStage::TurnTls,
                attempt_id,
                lane_id,
                lane_incarnation,
            },
            ClientSignal::RtcAnswer {
                to_peer_id: to_peer_id.clone(),
                sdp: "answer".into(),
                attempt_id,
                lane_id,
                lane_incarnation,
            },
            ClientSignal::RtcIceCandidate {
                to_peer_id,
                candidate: serde_json::json!({"candidate":"relay"}),
                attempt_id,
                lane_id,
                lane_incarnation,
            },
        ]
    }

    #[test]
    fn rtc_signals_require_explicit_attempt_and_lane() {
        for signal in lane_signals("peer", 0) {
            for field in ["attempt_id", "lane_id"] {
                let mut wire = serde_json::to_value(&signal).unwrap();
                wire.as_object_mut().unwrap().remove(field);
                assert!(serde_json::from_value::<ClientSignal>(wire).is_err());
            }
        }
    }

    #[test]
    fn rtc_offer_requires_a_current_stage() {
        let mut wire = serde_json::to_value(&lane_signals("peer", 0)[0]).unwrap();
        for stage in ["lan", "turn", "p2p", "unknown"] {
            wire["stage"] = stage.into();
            assert!(serde_json::from_value::<ClientSignal>(wire.clone()).is_err());
        }
        wire.as_object_mut().unwrap().remove("stage");
        assert!(serde_json::from_value::<ClientSignal>(wire).is_err());
    }

    #[tokio::test]
    async fn approved_lanes_preserve_sender_attempt_and_incarnation_in_both_directions() {
        let c = TwoReplicas::start().await;
        let mut room = c.host_room().await;
        let host = c
            .rooms
            .get_host_lease(&room.uid)
            .await
            .unwrap()
            .unwrap()
            .host_peer_id;
        let (peer, mut rx) = c.join_on(&c.host_hub, &room, "198.51.100.11", 8).await;
        c.host_sends(&room, auth_outcome(&peer, true))
            .await
            .unwrap();
        c.host_sends(
            &room,
            ClientSignal::HostApprovePeer {
                peer_id: peer.clone(),
            },
        )
        .await
        .unwrap();
        for queue in [&mut rx, &mut room.host_rx] {
            while !matches!(next(queue).await, ServerSignal::PeerApproved {peer_id} if peer_id==peer)
            {
            }
        }
        assert_eq!(
            c.host_sends(&room, candidate("absent"))
                .await
                .unwrap_err()
                .code,
            ErrorCode::BadRequest
        );
        for from_host in [true, false] {
            let (to, from) = if from_host {
                (&peer, &host)
            } else {
                (&host, &peer)
            };
            let send = |signal| async {
                if from_host {
                    c.host_sends(&room, signal).await
                } else {
                    c.host_hub
                        .handle_peer_signal(&room.uid, &peer, signal)
                        .await
                }
            };
            let [offer, answer, ice] = lane_signals(to, 8);
            let (sdp, forbidden, kind) = if from_host {
                (offer, answer, "rtc_offer")
            } else {
                (answer, offer, "rtc_answer")
            };
            assert_eq!(
                send(forbidden).await.unwrap_err().code,
                ErrorCode::Forbidden
            );
            for signal in [sdp, ice] {
                for (field, value) in [
                    ("lane_id", 9.into()),
                    ("lane_incarnation", 0.into()),
                    ("lane_incarnation", serde_json::Value::Null),
                ] {
                    let mut wire = serde_json::to_value(&signal).unwrap();
                    wire[field] = value;
                    let invalid = serde_json::from_value(wire).unwrap();
                    assert_eq!(send(invalid).await.unwrap_err().code, ErrorCode::BadRequest);
                }
                send(signal).await.unwrap();
            }
            let queue = if from_host {
                &mut rx
            } else {
                &mut room.host_rx
            };
            for kind in [kind, "rtc_ice_candidate"] {
                let wire = serde_json::to_value(next(queue).await).unwrap();
                assert_eq!(wire["type"], kind);
                assert_eq!(wire["from_peer_id"], from.as_str());
                assert_eq!(wire["attempt_id"], 21);
                assert_eq!(wire["lane_id"], 8);
                assert_eq!(wire["lane_incarnation"], 4);
                match kind {
                    "rtc_offer" => {
                        assert_eq!(wire["stage"], "turn_tls");
                        assert_eq!(wire["sdp"], "offer");
                    }
                    "rtc_answer" => assert_eq!(wire["sdp"], "answer"),
                    _ => assert_eq!(wire["candidate"]["candidate"], "relay"),
                }
            }
        }
    }

    #[tokio::test]
    async fn the_third_failed_guess_freezes_new_admissions_and_notifies_only_authorized_sockets() {
        let c = TwoReplicas::start().await;
        let mut room = c.host_room().await;
        let hub = &c.host_hub;
        let (approved, mut active) = c.join_on(hub, &room, "198.51.100.10", 8).await;
        let (waiting, mut pending) = c.join_on(hub, &room, "198.51.100.11", 8).await;
        let (_, mut stranger) = c.join_on(hub, &room, "198.51.100.12", 8).await;
        for peer in [&approved, &waiting] {
            c.host_sends(&room, auth_outcome(peer, true)).await.unwrap();
        }
        c.host_sends(&room, ClientSignal::HostApprovePeer { peer_id: approved })
            .await
            .unwrap();
        let ip = "198.51.100.18".parse().unwrap();
        let admit = c
            .rooms
            .request_admission(&room.room_id, ip, "Firefox".into(), "Linux".into())
            .await
            .unwrap();
        for i in 1..=3 {
            let (id, mut rx) = c.join_on(hub, &room, &format!("198.51.100.2{i}"), 8).await;
            hub.handle_peer_signal(
                &room.uid,
                &id,
                ClientSignal::CryptoClientHello {
                    payload: "hello".into(),
                },
            )
            .await
            .unwrap();
            c.host_sends(&room, server_hello(&id)).await.unwrap();
            assert!(matches!(
                next(&mut rx).await,
                ServerSignal::CryptoServerHello { .. }
            ));
            for _ in 0..2 {
                c.host_sends(&room, auth_outcome(&id, false)).await.unwrap();
            }
            assert!(matches!(
                next(&mut rx).await,
                ServerSignal::Error {
                    code: ErrorCode::AuthenticationFailed,
                    ..
                }
            ));
            assert_eq!(c.strikes(&room).await, i);
            assert_eq!(hub.metrics_snapshot().await.room_freezes, u64::from(i == 3));
        }
        for queue in [&mut active, &mut pending, &mut room.host_rx] {
            while !matches!(
                next(queue).await,
                ServerSignal::RoomFrozen {
                    failed_attempts: 3,
                    ..
                }
            ) {}
        }
        assert!(matches!(
            stranger.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        let (tx, _rx) = mpsc::channel(8);
        let join = || hub.register_peer(&room.room_id, &admit.admission_token, ip, tx.clone());
        assert!(matches!(join().await, Err(e) if e.code==ErrorCode::RoomFrozen));
        c.rooms
            .unlock_room(&room.room_id, &room.host_token)
            .await
            .unwrap();
        assert_eq!(join().await.unwrap().peer_id, admit.peer_id);
    }

    #[tokio::test]
    async fn full_room_and_client_mismatch_leave_the_admission_for_a_retry() {
        let c = TwoReplicas::start().await;
        let room = c.host_room().await;
        let hub = &c.host_hub;
        let mut peers = Vec::new();
        for n in 1..=MAX_PEERS_PER_ROOM {
            peers.push(c.join_on(hub, &room, &format!("192.0.2.{n}"), 4).await);
        }
        let ip = "198.51.100.90".parse().unwrap();
        let admit = c
            .rooms
            .request_admission(&room.room_id, ip, "Firefox".into(), "Linux".into())
            .await
            .unwrap();
        let (tx, _rx) = mpsc::channel(4);
        let join = |ip| hub.register_peer(&room.room_id, &admit.admission_token, ip, tx.clone());
        assert!(matches!(join(ip).await,Err(e) if e.code==ErrorCode::RateLimited));
        let leaving = &peers[0].0;
        assert!(hub.renew_peer_lease(&room.uid, leaving).await.unwrap());
        hub.shutdown_peer(&room.uid, leaving, false).await;
        assert!(!hub.renew_peer_lease(&room.uid, leaving).await.unwrap());
        assert!(
            matches!(join("198.51.100.91".parse().unwrap()).await,Err(e) if e.code==ErrorCode::AuthenticationFailed)
        );
        assert_eq!(join(ip).await.unwrap().peer_id, admit.peer_id);
        hub.shutdown_peer(&room.uid, &admit.peer_id, false).await;
        assert!(matches!(join(ip).await,Err(e) if e.code==ErrorCode::AuthenticationFailed));
        assert_eq!(hub.metrics_snapshot().await.active_local_peers, 15);
    }

    #[tokio::test]
    async fn a_closed_host_socket_rolls_back_a_failed_join() {
        let c = TwoReplicas::start().await;
        let room = c.host_room().await;
        drop(room.host_rx);
        let ip = "198.51.100.90".parse().unwrap();
        let admit = c
            .rooms
            .request_admission(&room.room_id, ip, "Firefox".into(), "Linux".into())
            .await
            .unwrap();
        let (tx, _rx) = mpsc::channel(4);
        let hub = &c.host_hub;
        let joined = hub
            .register_peer(&room.room_id, &admit.admission_token, ip, tx)
            .await;
        assert!(matches!(joined,Err(e) if e.code==ErrorCode::RoomUnavailable));
        assert!(!hub
            .renew_peer_lease(&room.uid, &admit.peer_id)
            .await
            .unwrap());
        assert_eq!(hub.metrics_snapshot().await.active_local_peers, 0);
    }
}
