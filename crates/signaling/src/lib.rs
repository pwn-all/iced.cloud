use iced_common::{ApiError, ErrorCode};
use iced_rooms::RoomService;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, RwLock};

/// Strict maximum WebSocket signaling message size (32 KiB).
/// Large enough for ML-KEM-768 keys & SDP, strictly prevents abuse or file tunneling via signaling.
pub const MAX_SIGNALING_MSG_BYTES: usize = 32 * 1024;
pub const MAX_PEERS_PER_ROOM: usize = 16;
/// Matches `iced_crypto::TransferSession::derive_lane` (`lane_id` in `1..=8`, plus primary lane `0` = 9 total lanes).
pub const MAX_PARALLEL_LANE_ID: u16 = 8;
const SIGNAL_SEND_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerAuthStage {
    /// Connected with single-use admission token; ONLY PAKE+PQ handshake messages allowed.
    Authenticating,
    /// PAKE+PQ succeeded; waiting for explicit Host approval. Still NO SDP/ICE allowed!
    AwaitingHostApproval,
    /// Host explicitly approved this peer; SDP/ICE negotiation permitted for this peer only.
    Approved,
    /// Host rejected this peer.
    Rejected,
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
        sas_code: Option<String>,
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stage: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        attempt_id: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lane_id: Option<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lane_incarnation: Option<u32>,
    },
    /// WebRTC SDP Answer (STRICTLY gated on `PeerAuthStage::Approved`)
    RtcAnswer {
        to_peer_id: String,
        sdp: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        attempt_id: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lane_id: Option<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lane_incarnation: Option<u32>,
    },
    /// WebRTC ICE Candidate (STRICTLY gated on `PeerAuthStage::Approved`)
    RtcIceCandidate {
        to_peer_id: String,
        candidate: serde_json::Value,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        attempt_id: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lane_id: Option<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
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
        sas_code: Option<String>,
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stage: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        attempt_id: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lane_id: Option<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lane_incarnation: Option<u32>,
    },
    RtcAnswer {
        from_peer_id: String,
        sdp: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        attempt_id: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lane_id: Option<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lane_incarnation: Option<u32>,
    },
    RtcIceCandidate {
        from_peer_id: String,
        candidate: serde_json::Value,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        attempt_id: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lane_id: Option<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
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

struct PeerHandle {
    ip: IpAddr,
    peer_name: String,
    browser_family: String,
    os_label: String,
    stage: PeerAuthStage,
    sas_code: Option<String>,
    sent_hello: bool,
    sent_confirm: bool,
    sent_resume_proof: bool,
    tx: mpsc::Sender<ServerSignal>,
}

struct ActiveRoomHub {
    host_peer_id: String,
    host_generation: u64,
    /// Shared mutable room invitation ID kept in sync across Host and all active Peers on rotation.
    active_room_id: Arc<RwLock<String>>,
    host_tx: Option<mpsc::Sender<ServerSignal>>,
    peers: HashMap<String, PeerHandle>,
}

pub struct RegisteredHost {
    pub host_peer_id: String,
    pub generation: u64,
    /// Dynamically updated if the Host rotates the room invitation ID while connected.
    pub active_room_id: Arc<RwLock<String>>,
}

pub struct RegisteredPeer {
    pub peer_id: String,
    /// Shared room ID handle so approved peers keep routing seamlessly after invitation rotation.
    pub active_room_id: Arc<RwLock<String>>,
}

async fn deliver(tx: &mpsc::Sender<ServerSignal>, msg: ServerSignal) -> Result<(), ApiError> {
    match tokio::time::timeout(SIGNAL_SEND_TIMEOUT, tx.send(msg)).await {
        Ok(Ok(())) => Ok(()),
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

/// Per-room sharded signaling hub enforcing strict pre-approval SDP/ICE gating without global lock contention.
pub struct SignalingHub {
    rooms: RwLock<HashMap<String, Arc<RwLock<ActiveRoomHub>>>>,
    room_service: Arc<RoomService>,
}

impl SignalingHub {
    pub fn new(room_service: Arc<RoomService>) -> Self {
        Self {
            rooms: RwLock::new(HashMap::new()),
            room_service,
        }
    }

    async fn get_room_lock(&self, room_id: &str) -> Result<Arc<RwLock<ActiveRoomHub>>, ApiError> {
        let map = self.rooms.read().await;
        map.get(room_id)
            .cloned()
            .ok_or_else(|| ApiError::new(ErrorCode::RoomUnavailable, "Room not active."))
    }

    pub async fn register_host(
        &self,
        room_id: &str,
        host_token: &str,
        tx: mpsc::Sender<ServerSignal>,
    ) -> Result<RegisteredHost, ApiError> {
        let room = self.room_service.verify_host(room_id, host_token).await?;
        self.room_service.set_host_connected(room_id, true).await;

        let hub_lock = {
            let mut map = self.rooms.write().await;
            map.entry(room_id.to_string())
                .or_insert_with(|| {
                    Arc::new(RwLock::new(ActiveRoomHub {
                        host_peer_id: room.host_peer_id.clone(),
                        host_generation: 0,
                        active_room_id: Arc::new(RwLock::new(room_id.to_string())),
                        host_tx: None,
                        peers: HashMap::new(),
                    }))
                })
                .clone()
        };

        let (generation, active_room_id, replay_msgs) = {
            let mut hub = hub_lock.write().await;
            // Prune any dead peer sockets before replaying roster to reconnected Host
            hub.peers.retain(|_, p| !p.tx.is_closed());
            hub.host_generation = hub.host_generation.saturating_add(1);
            let gen = hub.host_generation;
            hub.host_tx = Some(tx.clone());

            let mut replay = Vec::with_capacity(hub.peers.len() * 2);
            for (pid, p) in &hub.peers {
                replay.push(ServerSignal::PeerJoined {
                    peer_id: pid.clone(),
                    peer_name: p.peer_name.clone(),
                    browser_family: p.browser_family.clone(),
                    os_label: p.os_label.clone(),
                    stage: p.stage,
                });
                if matches!(
                    p.stage,
                    PeerAuthStage::AwaitingHostApproval | PeerAuthStage::Approved
                ) {
                    replay.push(ServerSignal::PeerAuthUpdated {
                        peer_id: pid.clone(),
                        stage: p.stage,
                        sas_code: p.sas_code.clone(),
                    });
                }
            }
            (gen, hub.active_room_id.clone(), replay)
        };

        for msg in replay_msgs {
            let _ = deliver(&tx, msg).await;
        }

        Ok(RegisteredHost {
            host_peer_id: room.host_peer_id,
            generation,
            active_room_id,
        })
    }

    /// Atomically migrate an active signaling hub when Host rotates the room invitation ID.
    /// Keeps existing approved transfers alive (via shared `active_room_id`), disconnects unapproved peers on the old ID.
    pub async fn migrate_room_id(&self, old_room_id: &str, new_room_id: &str) {
        let hub_lock = {
            let mut map = self.rooms.write().await;
            let Some(hub_lock) = map.remove(old_room_id) else {
                return;
            };
            map.insert(new_room_id.to_string(), hub_lock.clone());
            hub_lock
        };

        let evicted_txs = {
            let mut hub = hub_lock.write().await;
            let mut evicted = Vec::new();
            hub.peers.retain(|_, peer| {
                if peer.stage == PeerAuthStage::Approved {
                    true
                } else {
                    evicted.push(peer.tx.clone());
                    false
                }
            });
            let mut rid = hub.active_room_id.write().await;
            *rid = new_room_id.to_string();
            evicted
        };

        for tx in evicted_txs {
            let _ = deliver(
                &tx,
                ServerSignal::RoomClosed {
                    reason: "Room invitation was rotated.".into(),
                },
            )
            .await;
        }
    }

    pub async fn register_peer(
        &self,
        room_id: &str,
        admission_token: &str,
        peer_ip: IpAddr,
        tx: mpsc::Sender<ServerSignal>,
    ) -> Result<RegisteredPeer, ApiError> {
        let adm = self
            .room_service
            .consume_admission_token(room_id, admission_token, peer_ip)
            .await?;

        let hub_lock = self.get_room_lock(room_id).await.map_err(|_| {
            ApiError::new(
                ErrorCode::RoomUnavailable,
                "Host is not currently online in this room.",
            )
        })?;

        let (peer_id, active_room_id, host_tx, joined_msg) = {
            let mut hub = hub_lock.write().await;
            hub.peers.retain(|_, p| !p.tx.is_closed());
            let Some(host_tx) = hub.host_tx.clone() else {
                return Err(ApiError::new(
                    ErrorCode::RoomUnavailable,
                    "Host is not currently connected.",
                ));
            };
            if hub.peers.len() >= MAX_PEERS_PER_ROOM {
                return Err(ApiError::new(
                    ErrorCode::RateLimited,
                    "Room has reached its concurrent peer limit.",
                ));
            }

            let peer_id = adm.peer_id.clone();
            let joined_msg = ServerSignal::PeerJoined {
                peer_id: peer_id.clone(),
                peer_name: adm.peer_name.clone(),
                browser_family: adm.browser_family.clone(),
                os_label: adm.os_label.clone(),
                stage: PeerAuthStage::Authenticating,
            };
            hub.peers.insert(
                peer_id.clone(),
                PeerHandle {
                    ip: peer_ip,
                    peer_name: adm.peer_name,
                    browser_family: adm.browser_family,
                    os_label: adm.os_label,
                    stage: PeerAuthStage::Authenticating,
                    sas_code: None,
                    sent_hello: false,
                    sent_confirm: false,
                    sent_resume_proof: false,
                    tx,
                },
            );
            (peer_id, hub.active_room_id.clone(), host_tx, joined_msg)
        };

        let _ = deliver(&host_tx, joined_msg).await;

        Ok(RegisteredPeer {
            peer_id,
            active_room_id,
        })
    }

    pub async fn handle_host_signal(
        &self,
        room_id: &str,
        host_generation: u64,
        signal: ClientSignal,
    ) -> Result<(), ApiError> {
        let hub_lock = self.get_room_lock(room_id).await?;

        // Verify generation under a short read lock (or write lock only for state mutations)
        {
            let hub = hub_lock.read().await;
            if hub.host_generation != host_generation {
                return Err(ApiError::new(
                    ErrorCode::Unauthorized,
                    "Superseded host connection rejected.",
                ));
            }
        }

        match signal {
            ClientSignal::CryptoServerHello {
                to_peer_id,
                payload,
            } => {
                let (peer_tx, host_peer_id) = {
                    let hub = hub_lock.read().await;
                    let peer = hub
                        .peers
                        .get(&to_peer_id)
                        .ok_or_else(|| ApiError::new(ErrorCode::BadRequest, "Unknown peer."))?;
                    (peer.tx.clone(), hub.host_peer_id.clone())
                };
                deliver(
                    &peer_tx,
                    ServerSignal::CryptoServerHello {
                        from_peer_id: host_peer_id,
                        payload,
                    },
                )
                .await
            }
            ClientSignal::HostAuthOutcome {
                peer_id,
                authenticated,
                sas_code,
            } => {
                let outcome = {
                    let mut hub = hub_lock.write().await;
                    if hub.host_generation != host_generation {
                        return Err(ApiError::new(
                            ErrorCode::Unauthorized,
                            "Superseded host connection rejected.",
                        ));
                    }
                    if authenticated {
                        let peer = hub
                            .peers
                            .get_mut(&peer_id)
                            .ok_or_else(|| ApiError::new(ErrorCode::BadRequest, "Unknown peer."))?;
                        if peer.stage != PeerAuthStage::Authenticating {
                            return Err(ApiError::new(
                                ErrorCode::Forbidden,
                                "Peer is not in authenticating stage.",
                            ));
                        }
                        peer.stage = PeerAuthStage::AwaitingHostApproval;
                        peer.sas_code = sas_code.clone();
                        let peer_tx = peer.tx.clone();
                        let host_tx = hub.host_tx.clone();
                        let msg = ServerSignal::PeerAuthUpdated {
                            peer_id: peer_id.clone(),
                            stage: PeerAuthStage::AwaitingHostApproval,
                            sas_code,
                        };
                        Ok((peer_tx, host_tx, msg))
                    } else {
                        // Remove failed peer immediately so a single admission can cause AT MOST 1 strike!
                        let Some(peer) = hub.peers.remove(&peer_id) else {
                            return Ok(());
                        };
                        Err((peer.ip, peer.tx))
                    }
                };

                match outcome {
                    Ok((peer_tx, host_tx, msg)) => {
                        let _ = deliver(&peer_tx, msg.clone()).await;
                        if let Some(htx) = host_tx {
                            let _ = deliver(&htx, msg).await;
                        }
                        Ok(())
                    }
                    Err((peer_ip, peer_tx)) => {
                        let _ = deliver(
                            &peer_tx,
                            ServerSignal::Error {
                                code: ErrorCode::AuthenticationFailed,
                                message: "Authentication failed. Incorrect PIN or password.".into(),
                            },
                        )
                        .await;
                        let report = self
                            .room_service
                            .record_failed_auth_attempt(room_id, peer_ip)
                            .await?;
                        if report.room_frozen {
                            self.broadcast_room_frozen(room_id, report.failed_attempts)
                                .await;
                        }
                        Ok(())
                    }
                }
            }
            ClientSignal::HostApprovePeer { peer_id } => {
                let (peer_tx, host_tx) = {
                    let mut hub = hub_lock.write().await;
                    if hub.host_generation != host_generation {
                        return Err(ApiError::new(
                            ErrorCode::Unauthorized,
                            "Superseded host connection rejected.",
                        ));
                    }
                    let peer = hub
                        .peers
                        .get_mut(&peer_id)
                        .ok_or_else(|| ApiError::new(ErrorCode::BadRequest, "Unknown peer."))?;
                    if peer.stage != PeerAuthStage::AwaitingHostApproval {
                        return Err(ApiError::new(
                            ErrorCode::AuthenticationFailed,
                            "Peer must complete cryptographic authentication before approval.",
                        ));
                    }
                    peer.stage = PeerAuthStage::Approved;
                    (peer.tx.clone(), hub.host_tx.clone())
                };
                let msg = ServerSignal::PeerApproved { peer_id };
                deliver(&peer_tx, msg.clone()).await?;
                if let Some(htx) = host_tx {
                    let _ = deliver(&htx, msg).await;
                }
                Ok(())
            }
            ClientSignal::HostRejectPeer { peer_id } => {
                let rejected_tx = {
                    let mut hub = hub_lock.write().await;
                    hub.peers.remove(&peer_id).map(|p| p.tx)
                };
                if let Some(tx) = rejected_tx {
                    let _ = deliver(&tx, ServerSignal::PeerRejected { peer_id }).await;
                }
                Ok(())
            }
            ClientSignal::RtcOffer {
                to_peer_id,
                sdp,
                stage,
                attempt_id,
                lane_id,
                lane_incarnation,
            } => {
                if let Some(ref s) = stage {
                    if !matches!(s.as_str(), "lan" | "p2p" | "turn" | "auto" | "turn_tls") {
                        return Err(ApiError::new(
                            ErrorCode::BadRequest,
                            "Invalid connection stage.",
                        ));
                    }
                }
                if let Some(lid) = lane_id {
                    if lid > MAX_PARALLEL_LANE_ID {
                        return Err(ApiError::new(
                            ErrorCode::BadRequest,
                            "Invalid parallel lane identifier.",
                        ));
                    }
                }
                self.route_host_to_approved_peer(&hub_lock, &to_peer_id, |from| {
                    ServerSignal::RtcOffer {
                        from_peer_id: from,
                        sdp,
                        stage,
                        attempt_id,
                        lane_id,
                        lane_incarnation,
                    }
                })
                .await
            }
            ClientSignal::RtcAnswer {
                to_peer_id,
                sdp,
                attempt_id,
                lane_id,
                lane_incarnation,
            } => {
                if let Some(lid) = lane_id {
                    if lid > MAX_PARALLEL_LANE_ID {
                        return Err(ApiError::new(
                            ErrorCode::BadRequest,
                            "Invalid parallel lane identifier.",
                        ));
                    }
                }
                self.route_host_to_approved_peer(&hub_lock, &to_peer_id, |from| {
                    ServerSignal::RtcAnswer {
                        from_peer_id: from,
                        sdp,
                        attempt_id,
                        lane_id,
                        lane_incarnation,
                    }
                })
                .await
            }
            ClientSignal::RtcIceCandidate {
                to_peer_id,
                candidate,
                attempt_id,
                lane_id,
                lane_incarnation,
            } => {
                if let Some(lid) = lane_id {
                    if lid > MAX_PARALLEL_LANE_ID {
                        return Err(ApiError::new(
                            ErrorCode::BadRequest,
                            "Invalid parallel lane identifier.",
                        ));
                    }
                }
                self.route_host_to_approved_peer(&hub_lock, &to_peer_id, |from| {
                    ServerSignal::RtcIceCandidate {
                        from_peer_id: from,
                        candidate,
                        attempt_id,
                        lane_id,
                        lane_incarnation,
                    }
                })
                .await
            }
            ClientSignal::Ping => Ok(()),
            _ => Err(ApiError::new(
                ErrorCode::Forbidden,
                "Signal message not permitted for Host role.",
            )),
        }
    }

    pub async fn handle_peer_signal(
        &self,
        room_id: &str,
        peer_id: &str,
        signal: ClientSignal,
    ) -> Result<(), ApiError> {
        let hub_lock = self.get_room_lock(room_id).await?;

        match signal {
            ClientSignal::CryptoClientHello { payload } => {
                let host_tx = {
                    let mut hub = hub_lock.write().await;
                    let host_tx = hub.host_tx.clone().ok_or_else(|| {
                        ApiError::new(ErrorCode::RoomUnavailable, "Host offline.")
                    })?;
                    let peer = hub.peers.get_mut(peer_id).ok_or_else(|| {
                        ApiError::new(ErrorCode::Unauthorized, "Peer not registered.")
                    })?;
                    if peer.stage != PeerAuthStage::Authenticating || peer.sent_hello {
                        return Err(ApiError::new(
                            ErrorCode::Forbidden,
                            "Only one handshake ClientHello is allowed per admission.",
                        ));
                    }
                    peer.sent_hello = true;
                    host_tx
                };
                deliver(
                    &host_tx,
                    ServerSignal::CryptoClientHello {
                        from_peer_id: peer_id.to_string(),
                        payload,
                    },
                )
                .await
            }
            ClientSignal::CryptoClientConfirm { payload } => {
                let host_tx = {
                    let mut hub = hub_lock.write().await;
                    let host_tx = hub.host_tx.clone().ok_or_else(|| {
                        ApiError::new(ErrorCode::RoomUnavailable, "Host offline.")
                    })?;
                    let peer = hub.peers.get_mut(peer_id).ok_or_else(|| {
                        ApiError::new(ErrorCode::Unauthorized, "Peer not registered.")
                    })?;
                    if peer.stage != PeerAuthStage::Authenticating
                        || !peer.sent_hello
                        || peer.sent_confirm
                    {
                        return Err(ApiError::new(
                            ErrorCode::Forbidden,
                            "Only one handshake confirmation is allowed per admission.",
                        ));
                    }
                    peer.sent_confirm = true;
                    host_tx
                };
                deliver(
                    &host_tx,
                    ServerSignal::CryptoClientConfirm {
                        from_peer_id: peer_id.to_string(),
                        payload,
                    },
                )
                .await
            }
            ClientSignal::CryptoResumeProof { proof } => {
                if proof.len() != 64 || !proof.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(ApiError::new(
                        ErrorCode::BadRequest,
                        "Invalid resume proof format.",
                    ));
                }
                let host_tx = {
                    let mut hub = hub_lock.write().await;
                    let host_tx = hub.host_tx.clone().ok_or_else(|| {
                        ApiError::new(ErrorCode::RoomUnavailable, "Host offline.")
                    })?;
                    let peer = hub.peers.get_mut(peer_id).ok_or_else(|| {
                        ApiError::new(ErrorCode::Unauthorized, "Peer not registered.")
                    })?;
                    if peer.stage != PeerAuthStage::AwaitingHostApproval || peer.sent_resume_proof {
                        return Err(ApiError::new(
                            ErrorCode::Forbidden,
                            "Resume proof is only allowed once after fresh authentication.",
                        ));
                    }
                    peer.sent_resume_proof = true;
                    host_tx
                };
                deliver(
                    &host_tx,
                    ServerSignal::CryptoResumeProof {
                        from_peer_id: peer_id.to_string(),
                        proof,
                    },
                )
                .await
            }
            // STRICT SECURITY GATE: SDP and ICE candidates are FORBIDDEN before Host approval!
            // Read-only hub lock (never blocks other peers or rooms!)
            ClientSignal::RtcOffer {
                sdp,
                stage,
                attempt_id,
                lane_id,
                lane_incarnation,
                ..
            } => {
                if let Some(lid) = lane_id {
                    if lid > MAX_PARALLEL_LANE_ID {
                        return Err(ApiError::new(
                            ErrorCode::BadRequest,
                            "Invalid parallel lane identifier.",
                        ));
                    }
                }
                let host_tx = self.verify_approved_peer_host(&hub_lock, peer_id).await?;
                deliver(
                    &host_tx,
                    ServerSignal::RtcOffer {
                        from_peer_id: peer_id.to_string(),
                        sdp,
                        stage,
                        attempt_id,
                        lane_id,
                        lane_incarnation,
                    },
                )
                .await
            }
            ClientSignal::RtcAnswer {
                sdp,
                attempt_id,
                lane_id,
                lane_incarnation,
                ..
            } => {
                if let Some(lid) = lane_id {
                    if lid > MAX_PARALLEL_LANE_ID {
                        return Err(ApiError::new(
                            ErrorCode::BadRequest,
                            "Invalid parallel lane identifier.",
                        ));
                    }
                }
                let host_tx = self.verify_approved_peer_host(&hub_lock, peer_id).await?;
                deliver(
                    &host_tx,
                    ServerSignal::RtcAnswer {
                        from_peer_id: peer_id.to_string(),
                        sdp,
                        attempt_id,
                        lane_id,
                        lane_incarnation,
                    },
                )
                .await
            }
            ClientSignal::RtcIceCandidate {
                candidate,
                attempt_id,
                lane_id,
                lane_incarnation,
                ..
            } => {
                if let Some(lid) = lane_id {
                    if lid > MAX_PARALLEL_LANE_ID {
                        return Err(ApiError::new(
                            ErrorCode::BadRequest,
                            "Invalid parallel lane identifier.",
                        ));
                    }
                }
                let host_tx = self.verify_approved_peer_host(&hub_lock, peer_id).await?;
                deliver(
                    &host_tx,
                    ServerSignal::RtcIceCandidate {
                        from_peer_id: peer_id.to_string(),
                        candidate,
                        attempt_id,
                        lane_id,
                        lane_incarnation,
                    },
                )
                .await
            }
            ClientSignal::Ping => Ok(()),
            // Peer can NEVER spoof Host commands!
            _ => Err(ApiError::new(
                ErrorCode::Forbidden,
                "Privileged host command rejected for peer connection.",
            )),
        }
    }

    async fn verify_approved_peer_host(
        &self,
        hub_lock: &Arc<RwLock<ActiveRoomHub>>,
        peer_id: &str,
    ) -> Result<mpsc::Sender<ServerSignal>, ApiError> {
        let hub = hub_lock.read().await;
        let host_tx = hub
            .host_tx
            .clone()
            .ok_or_else(|| ApiError::new(ErrorCode::RoomUnavailable, "Host offline."))?;
        let peer = hub
            .peers
            .get(peer_id)
            .ok_or_else(|| ApiError::new(ErrorCode::Unauthorized, "Peer not registered."))?;
        if peer.stage != PeerAuthStage::Approved {
            return Err(ApiError::new(
                ErrorCode::Forbidden,
                "WebRTC SDP/ICE negotiation is forbidden prior to authentication and Host approval.",
            ));
        }
        Ok(host_tx)
    }

    async fn route_host_to_approved_peer<F>(
        &self,
        hub_lock: &Arc<RwLock<ActiveRoomHub>>,
        to_peer_id: &str,
        build: F,
    ) -> Result<(), ApiError>
    where
        F: FnOnce(String) -> ServerSignal,
    {
        let (peer_tx, msg) = {
            let hub = hub_lock.read().await;
            let peer = hub
                .peers
                .get(to_peer_id)
                .ok_or_else(|| ApiError::new(ErrorCode::BadRequest, "Target peer not found."))?;
            if peer.stage != PeerAuthStage::Approved {
                return Err(ApiError::new(
                    ErrorCode::Forbidden,
                    "Cannot exchange SDP/ICE with an unapproved peer.",
                ));
            }
            (peer.tx.clone(), build(hub.host_peer_id.clone()))
        };
        deliver(&peer_tx, msg).await
    }

    /// Notify Host AND already-authorized peers when 3 failed auth attempts freeze the room.
    /// Does NOT reveal participant data to unauthenticated peers and does NOT interrupt active transfers.
    pub async fn broadcast_room_frozen(&self, room_id: &str, failed_attempts: u32) {
        let msg = ServerSignal::RoomFrozen {
            title: "Room temporarily frozen".into(),
            message: "Three unsuccessful authentication attempts have been detected. New connections have been suspended to protect your transfer.".into(),
            failed_attempts,
        };
        let Ok(hub_lock) = self.get_room_lock(room_id).await else {
            return;
        };
        let recipients = {
            let hub = hub_lock.read().await;
            let mut list = Vec::new();
            if let Some(ref host_tx) = hub.host_tx {
                list.push(host_tx.clone());
            }
            for peer in hub.peers.values() {
                if matches!(
                    peer.stage,
                    PeerAuthStage::AwaitingHostApproval | PeerAuthStage::Approved
                ) {
                    list.push(peer.tx.clone());
                }
            }
            list
        };
        for tx in recipients {
            let _ = deliver(&tx, msg.clone()).await;
        }
    }

    pub async fn notify_room_closed(&self, room_id: &str, reason: &str) {
        let hub_lock = {
            let mut map = self.rooms.write().await;
            map.remove(room_id)
        };
        if let Some(hub_lock) = hub_lock {
            let msg = ServerSignal::RoomClosed {
                reason: reason.to_string(),
            };
            let recipients = {
                let hub = hub_lock.read().await;
                let mut list = Vec::new();
                if let Some(ref host_tx) = hub.host_tx {
                    list.push(host_tx.clone());
                }
                for peer in hub.peers.values() {
                    list.push(peer.tx.clone());
                }
                list
            };
            for tx in recipients {
                let _ = deliver(&tx, msg.clone()).await;
            }
        }
    }

    pub async fn disconnect_host(&self, room_id: &str, host_generation: u64) {
        let Ok(hub_lock) = self.get_room_lock(room_id).await else {
            return;
        };
        let (should_mark_disconnected, should_evict) = {
            let mut hub = hub_lock.write().await;
            if hub.host_generation == host_generation {
                hub.host_tx = None;
                hub.peers.retain(|_, p| !p.tx.is_closed());
                (true, hub.peers.is_empty())
            } else {
                (false, false)
            }
        };
        if should_evict {
            let mut map = self.rooms.write().await;
            if let Some(existing) = map.get(room_id) {
                if Arc::ptr_eq(existing, &hub_lock) {
                    let hub = hub_lock.read().await;
                    if hub.host_tx.is_none() && hub.peers.is_empty() {
                        map.remove(room_id);
                    }
                }
            }
        }
        if should_mark_disconnected {
            self.room_service.set_host_connected(room_id, false).await;
        }
    }

    pub async fn disconnect_peer(&self, room_id: &str, peer_id: &str) {
        let Ok(hub_lock) = self.get_room_lock(room_id).await else {
            return;
        };
        let (host_tx, should_evict) = {
            let mut hub = hub_lock.write().await;
            let removed = hub.peers.remove(peer_id).is_some();
            let htx = if removed { hub.host_tx.clone() } else { None };
            (htx, hub.host_tx.is_none() && hub.peers.is_empty())
        };
        if let Some(htx) = host_tx {
            let _ = deliver(
                &htx,
                ServerSignal::PeerDisconnected {
                    peer_id: peer_id.to_string(),
                },
            )
            .await;
        }
        if should_evict {
            let mut map = self.rooms.write().await;
            if let Some(existing) = map.get(room_id) {
                if Arc::ptr_eq(existing, &hub_lock) {
                    let hub = hub_lock.read().await;
                    if hub.host_tx.is_none() && hub.peers.is_empty() {
                        map.remove(room_id);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use iced_common::ConnectionMode;
    use iced_core::{AppConfig, FixedClock};
    use iced_rooms::CreateRoomRequest;
    use iced_storage::{MemoryEphemeralStore, MemoryLinkRepository, RateLimiter};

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
        let hub = SignalingHub::new(room_svc.clone());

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

        let (host_tx, mut host_rx) = mpsc::channel(32);
        let reg_host = hub
            .register_host(&room.room_id, &room.host_token, host_tx)
            .await
            .unwrap();
        let host_gen = reg_host.generation;

        let adm = room_svc
            .request_admission(&room.room_id, peer_ip, "Firefox".into(), "linux".into())
            .await
            .unwrap();

        let (peer_tx, mut peer_rx) = mpsc::channel(32);
        let reg_peer = hub
            .register_peer(&room.room_id, &adm.admission_token, peer_ip, peer_tx)
            .await
            .unwrap();
        let peer_id = reg_peer.peer_id;
        assert_eq!(peer_id, adm.peer_id);

        // Host receives PeerJoined
        assert!(matches!(
            host_rx.recv().await.unwrap(),
            ServerSignal::PeerJoined { .. }
        ));

        // Attempt to send SDP offer BEFORE auth & host approval -> FORBIDDEN!
        let err = hub
            .handle_peer_signal(
                &room.room_id,
                &peer_id,
                ClientSignal::RtcOffer {
                    to_peer_id: room.host_peer_id.clone(),
                    sdp: "v=0...".into(),
                    stage: Some("lan".into()),
                    attempt_id: Some(1),
                    lane_id: None,
                    lane_incarnation: None,
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::Forbidden);

        // Attempt to spoof HostApprovePeer as a peer -> FORBIDDEN!
        let err2 = hub
            .handle_peer_signal(
                &room.room_id,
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
            &room.room_id,
            host_gen,
            ClientSignal::HostAuthOutcome {
                peer_id: peer_id.clone(),
                authenticated: true,
                sas_code: Some("1234-5678-ABCD".into()),
            },
        )
        .await
        .unwrap();

        // Still cannot send ICE before explicit Host approval!
        assert_eq!(
            hub.handle_peer_signal(
                &room.room_id,
                &peer_id,
                ClientSignal::RtcIceCandidate {
                    to_peer_id: room.host_peer_id.clone(),
                    candidate: serde_json::json!({"candidate": "host"}),
                    attempt_id: Some(1),
                    lane_id: None,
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
            &room.room_id,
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
                &room.room_id,
                &peer_id,
                ClientSignal::RtcOffer {
                    to_peer_id: room.host_peer_id.clone(),
                    sdp: "v=0...".into(),
                    stage: Some("lan".into()),
                    attempt_id: Some(1),
                    lane_id: None,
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
        hub.migrate_room_id(&rotated.old_room_id, &rotated.new_room_id)
            .await;
        assert_eq!(*reg_host.active_room_id.read().await, rotated.new_room_id);
        assert_eq!(*reg_peer.active_room_id.read().await, rotated.new_room_id);

        // Existing approved peer can still send ICE via its shared active_room_id after rotation!
        let cur_peer_room = reg_peer.active_room_id.read().await.clone();
        assert!(hub
            .handle_peer_signal(
                &cur_peer_room,
                &peer_id,
                ClientSignal::RtcIceCandidate {
                    to_peer_id: room.host_peer_id.clone(),
                    candidate: serde_json::json!({"candidate": "srflx"}),
                    attempt_id: Some(2),
                    lane_id: None,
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
}
