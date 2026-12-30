use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use chrono::{DateTime, Duration, Utc};
use hmac::{Hmac, KeyInit, Mac};
use iced_common::{
    generate_public_id, generate_random_peer_name, generate_token, is_valid_public_id, ApiError,
    ConnectionMode, ErrorCode, ResourceType, RoomState,
};
use iced_core::{AppConfig, Clock};
use iced_security::{compute_admin_verifier, verify_admin_secret};
use iced_storage::{
    AtomicHostClaim, AtomicHostClaimOutcome, BanStatus, EphemeralError, EphemeralStore,
    FencedCasOutcome, LinkRepository, RateLimiter, StorageError,
};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use std::net::IpAddr;
use std::sync::Arc;
use subtle::ConstantTimeEq;

pub const ADMISSION_TOKEN_TTL_SECS: u64 = 120;
pub const MAX_FAILED_AUTH_BEFORE_FREEZE: u32 = 3;
/// Distributed host presence lease TTL (renewed on WS heartbeat every ~15s via fenced EXPIRE).
pub const HOST_LEASE_TTL_SECS: u64 = 45;
/// Distributed peer presence lease TTL (renewed on WS heartbeat via ZSET score update only).
pub const PEER_LEASE_TTL_SECS: u64 = 45;
/// Short-lived TTL (5 min) keeping the retired alias pointing to `room_uid` SOLELY so an
/// authenticated Host retrying `rotate_invitation(old_id, host_token)` after a lost HTTP response
/// can idempotently recover the committed new invitation. Public accessors reject retired aliases.
const ROTATION_RECOVERY_ALIAS_TTL_SECS: u64 = 300;
/// Anybody can create rooms, so one whose host never connects ends soon. The page of the host first
/// loads its crypto module, which takes minutes on a very slow line.
const FIRST_CONNECT_SECS: u64 = 600;
const CAS_MAX_RETRIES: usize = 16;

// --- Valkey Cluster hash-tagged key helpers (`{room_uid}` ensures all per-room keys share one slot) ---

pub fn room_alias_key(public_room_id: &str) -> String {
    format!("room:alias:{public_room_id}")
}

pub fn room_state_key(room_uid: &str) -> String {
    format!("room:{{{room_uid}}}:state")
}

pub fn room_host_gen_key(room_uid: &str) -> String {
    format!("room:{{{room_uid}}}:host_gen")
}

pub fn room_host_lease_key(room_uid: &str) -> String {
    format!("room:{{{room_uid}}}:host_lease")
}

pub fn room_peers_zset_key(room_uid: &str) -> String {
    format!("room:{{{room_uid}}}:peers")
}

pub fn room_peer_data_hash_key(room_uid: &str) -> String {
    format!("room:{{{room_uid}}}:peer_data")
}

pub fn room_admit_key(room_uid: &str, admission_token: &str) -> String {
    format!("room:{{{room_uid}}}:admit:{admission_token}")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostLease {
    pub node_id: String,
    pub generation: u64,
    pub host_peer_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IceServerConfig {
    pub urls: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateRoomRequest {
    #[serde(default = "default_connection_mode")]
    pub connection_mode: ConnectionMode,
    /// Must be explicitly `true` when requesting `SecureRelay` mode.
    #[serde(default)]
    pub explicit_relay_consent: bool,
    pub ttl_seconds: Option<u64>,
}

fn default_connection_mode() -> ConnectionMode {
    ConnectionMode::AutomaticDirect
}

#[derive(Debug, Clone, Serialize)]
pub struct CreateRoomResponse {
    pub room_id: String,
    pub share_url: String,
    pub host_token: String,
    pub host_peer_id: String,
    pub state: RoomState,
    pub connection_mode: ConnectionMode,
    pub ice_servers: Vec<IceServerConfig>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RequestAdmissionRequest {
    pub room_id: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RequestAdmissionResponse {
    pub room_id: String,
    pub admission_token: String,
    pub peer_id: String,
    pub peer_name: String,
    pub host_peer_id: String,
    pub connection_mode: ConnectionMode,
    pub ice_servers: Vec<IceServerConfig>,
    /// The host allows the hosted relays, also where no TURN server is configured.
    pub hosted_relay: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct HostRoomActionRequest {
    pub room_id: String,
    pub host_token: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RotateInvitationResponse {
    pub old_room_id: String,
    pub new_room_id: String,
    pub new_share_url: String,
    #[serde(skip_serializing)]
    pub room_uid: String,
    #[serde(skip_serializing)]
    pub rotation_epoch: u64,
}

/// Recorded atomically inside `RoomRecord` during `atomic_rotate_room_and_prune` so a Host whose
/// HTTP response to `POST /api/v1/rooms/rotate` was lost can idempotently recover the committed
/// `new_room_id` by retrying with `(old_room_id, host_token)`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LastRotationRecord {
    pub old_room_id: String,
    pub old_host_token_verifier: Vec<u8>,
    pub new_room_id: String,
    pub rotation_epoch: u64,
}

/// Ephemeral room metadata stored in Valkey (NEVER contains PINs, filenames, sizes, or files).
/// Mutated exclusively via atomic compare-and-swap (`version` monotonically incremented).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoomRecord {
    /// Immutable internal room identifier stable across public invitation rotations.
    pub room_uid: String,
    /// Current public 7-character Base58 invitation ID.
    pub room_id: String,
    pub host_peer_id: String,
    pub host_token_verifier: Vec<u8>,
    pub state: RoomState,
    pub connection_mode: ConnectionMode,
    #[serde(default)]
    pub explicit_relay_consent: bool,
    pub failed_auth_attempts: u32,
    /// Monotonic CAS version bumped on every atomic room state transition.
    #[serde(default)]
    pub version: u64,
    /// Monotonic invitation rotation epoch bumped on every `rotate_invitation`.
    #[serde(default)]
    pub rotation_epoch: u64,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    /// Temporary shorter deadline applied only while Host is disconnected; cleared upon Host reconnect.
    #[serde(default)]
    pub reconnect_deadline: Option<DateTime<Utc>>,
    /// Atomic idempotency receipt for the most recent invitation rotation (lost-reply recovery).
    #[serde(default)]
    pub last_rotation: Option<LastRotationRecord>,
}

/// Single-use admission attempt record consumed atomically when Receiver opens signaling WS.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdmissionRecord {
    pub room_uid: String,
    pub room_id: String,
    pub peer_id: String,
    pub peer_name: String,
    pub client_ip_hash: String,
    pub browser_family: String,
    pub os_label: String,
}

#[derive(Debug, Clone)]
pub struct AuthFailureReport {
    pub room_uid: String,
    pub room_id: String,
    pub room_frozen: bool,
    pub failed_attempts: u32,
    pub ip_banned_secs: u64,
}

pub struct RoomService {
    config: Arc<AppConfig>,
    clock: Arc<dyn Clock>,
    id_repo: Arc<dyn LinkRepository>,
    ephemeral: Arc<dyn EphemeralStore>,
    rate_limiter: Arc<RateLimiter>,
}

impl RoomService {
    pub fn new(
        config: Arc<AppConfig>,
        clock: Arc<dyn Clock>,
        id_repo: Arc<dyn LinkRepository>,
        ephemeral: Arc<dyn EphemeralStore>,
        rate_limiter: Arc<RateLimiter>,
    ) -> Self {
        Self {
            config,
            clock,
            id_repo,
            ephemeral,
            rate_limiter,
        }
    }

    pub fn ephemeral(&self) -> &Arc<dyn EphemeralStore> {
        &self.ephemeral
    }

    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    pub fn rate_limiter(&self) -> &Arc<RateLimiter> {
        &self.rate_limiter
    }

    pub fn config(&self) -> &Arc<AppConfig> {
        &self.config
    }

    fn build_turn_ice_server(&self) -> Option<IceServerConfig> {
        let (urls, secret) = self.config.turn_server().ok()?;
        let expiry = self.clock.now().timestamp() + 3600;
        let tag = &generate_token()[..10];
        let username = format!("{expiry}:{tag}");
        let mut mac = Hmac::<Sha1>::new_from_slice(secret.expose().as_bytes())
            .expect("HMAC accepts any key size");
        mac.update(username.as_bytes());
        Some(IceServerConfig {
            urls,
            username: Some(username),
            credential: Some(BASE64.encode(mac.finalize().into_bytes())),
        })
    }

    pub fn ice_servers_for_mode(
        &self,
        mode: ConnectionMode,
        explicit_relay_consent: bool,
    ) -> Result<Vec<IceServerConfig>, ApiError> {
        match mode {
            // Local Network Only: NEVER configure STUN or TURN!
            ConnectionMode::LocalNetworkOnly => Ok(vec![]),
            // AutomaticDirect: STUN by default; appends ephemeral-credential TURN only if explicitly consented AND configured.
            ConnectionMode::AutomaticDirect => {
                let mut list: Vec<IceServerConfig> = self
                    .config
                    .stun_servers
                    .iter()
                    .map(|u| IceServerConfig {
                        urls: vec![u.clone()],
                        username: None,
                        credential: None,
                    })
                    .collect();
                if explicit_relay_consent {
                    if let Some(turn) = self.build_turn_ice_server() {
                        list.push(turn);
                    }
                }
                Ok(list)
            }
            // DirectP2pOnly: STUN only, NEVER TURN!
            ConnectionMode::DirectP2pOnly => Ok(self
                .config
                .stun_servers
                .iter()
                .map(|u| IceServerConfig {
                    urls: vec![u.clone()],
                    username: None,
                    credential: None,
                })
                .collect()),
            ConnectionMode::SecureRelay => {
                let Some(turn) = self.build_turn_ice_server() else {
                    return Err(ApiError::new(
                        ErrorCode::P2pUnavailable,
                        "Secure Relay (TURN) is not enabled on this deployment.",
                    ));
                };
                let mut list: Vec<IceServerConfig> = self
                    .config
                    .stun_servers
                    .iter()
                    .map(|u| IceServerConfig {
                        urls: vec![u.clone()],
                        username: None,
                        credential: None,
                    })
                    .collect();
                list.push(turn);
                Ok(list)
            }
        }
    }

    pub async fn create_room(
        &self,
        req: CreateRoomRequest,
        client_ip: IpAddr,
    ) -> Result<CreateRoomResponse, ApiError> {
        self.rate_limiter
            .check_client_window("room_create_ip", client_ip, 20, 60)
            .await?;
        self.rate_limiter
            .check_window(
                "room_create_global",
                "global",
                self.config.room_admit_global_per_min,
                60,
            )
            .await?;

        if req.connection_mode == ConnectionMode::SecureRelay && !req.explicit_relay_consent {
            return Err(ApiError::new(
                ErrorCode::PolicyConflict,
                "Secure Relay mode requires explicit_relay_consent=true.",
            ));
        }

        let ice_servers =
            self.ice_servers_for_mode(req.connection_mode, req.explicit_relay_consent)?;
        let ttl = req
            .ttl_seconds
            .unwrap_or(self.config.max_room_lifetime_secs)
            .clamp(300, self.config.max_room_lifetime_secs);

        let room_id = self.allocate_unique_room_id().await?;
        let room_uid = generate_token()[..24].to_string();
        let host_token = generate_token();
        let host_peer_id = format!("host-{}", &generate_token()[..12]);
        let verifier =
            compute_admin_verifier(&self.config.admin_verifier_pepper, &room_id, &host_token);

        let now = self.clock.now();
        let expires_at = now + Duration::seconds(ttl as i64);
        let first_connect = FIRST_CONNECT_SECS.max(self.config.room_host_reconnect_timeout_secs);
        let first_connect = now + Duration::seconds(first_connect as i64);

        let rec = RoomRecord {
            room_uid: room_uid.clone(),
            room_id: room_id.clone(),
            host_peer_id: host_peer_id.clone(),
            host_token_verifier: verifier.to_vec(),
            state: RoomState::WaitingForPeers,
            connection_mode: req.connection_mode,
            explicit_relay_consent: req.explicit_relay_consent,
            failed_auth_attempts: 0,
            version: 1,
            rotation_epoch: 0,
            created_at: now,
            expires_at,
            reconnect_deadline: Some(first_connect.min(expires_at)),
            last_rotation: None,
        };

        let remaining = self.remaining_ttl(&rec);
        let state_raw = serde_json::to_string(&rec)
            .map_err(|_| ApiError::new(ErrorCode::InternalError, "Room encode failed."))?;
        let created = self
            .ephemeral
            .compare_and_swap(&room_state_key(&room_uid), None, &state_raw, remaining)
            .await
            .map_err(|_| ApiError::new(ErrorCode::ServiceUnavailable, "Room store unavailable."))?;
        if !created {
            return Err(ApiError::new(
                ErrorCode::InternalError,
                "Room UID collision.",
            ));
        }
        self.ephemeral
            .set_ex(&room_alias_key(&room_id), &room_uid, self.alias_ttl(&rec))
            .await
            .map_err(|_| ApiError::new(ErrorCode::ServiceUnavailable, "Room store unavailable."))?;

        Ok(CreateRoomResponse {
            share_url: format!("{}/f#{room_id}", self.config.public_base_url),
            room_id,
            host_token,
            host_peer_id,
            state: rec.state,
            connection_mode: rec.connection_mode,
            ice_servers,
            expires_at,
        })
    }

    /// Resolve a public 7-char invitation ID to its immutable `room_uid`.
    pub async fn resolve_room_uid(&self, public_room_id: &str) -> Result<String, ApiError> {
        let Some(uid) = self
            .ephemeral
            .get(&room_alias_key(public_room_id))
            .await
            .map_err(|_| ApiError::new(ErrorCode::ServiceUnavailable, "Room store unavailable."))?
        else {
            return Err(ApiError::new(
                ErrorCode::RoomUnavailable,
                "This file room is unavailable or has expired.",
            ));
        };
        Ok(uid)
    }

    /// Issue a single-use admission attempt token for a Receiver (stored under `{room_uid}` slot).
    /// Does NOT expose any filenames, manifest, peer list, SDP, or ICE candidates.
    pub async fn request_admission(
        &self,
        room_id: &str,
        client_ip: IpAddr,
        browser_family: String,
        os_label: String,
    ) -> Result<RequestAdmissionResponse, ApiError> {
        if !is_valid_public_id(room_id) {
            return Err(ApiError::new(
                ErrorCode::RoomUnavailable,
                "This file room is unavailable or has expired.",
            ));
        }

        // Enforce per-IP ban in `room_auth` namespace
        if let BanStatus::Banned { retry_after_secs } =
            self.rate_limiter.check_ban("room_auth", client_ip).await?
        {
            return Err(ApiError::rate_limited(retry_after_secs));
        }

        self.rate_limiter
            .check_client_window("room_admit_ip", client_ip, 12, 60)
            .await?;
        self.rate_limiter
            .check_window(
                "room_admit_global",
                "global",
                self.config.room_admit_global_per_min,
                60,
            )
            .await?;
        self.rate_limiter
            .check_window("room_admit_room", room_id, 30, 60)
            .await?;

        let room = self.load_active_room(room_id).await?;
        if room.state == RoomState::Frozen {
            return Err(ApiError::room_frozen());
        }

        let admission_token = generate_token();
        let peer_id = format!("peer-{}", &generate_token()[..12]);
        let peer_name = generate_random_peer_name();

        let rec = AdmissionRecord {
            room_uid: room.room_uid.clone(),
            room_id: room.room_id.clone(),
            peer_id: peer_id.clone(),
            peer_name: peer_name.clone(),
            client_ip_hash: self.rate_limiter.ip_hash(client_ip),
            browser_family,
            os_label,
        };
        let key = room_admit_key(&room.room_uid, &admission_token);
        let encoded = serde_json::to_string(&rec).map_err(|_| {
            ApiError::new(ErrorCode::InternalError, "Admission serialization failed.")
        })?;
        self.ephemeral
            .set_ex(&key, &encoded, ADMISSION_TOKEN_TTL_SECS)
            .await
            .map_err(|_| ApiError::new(ErrorCode::ServiceUnavailable, "Room store unavailable."))?;

        let ice_servers =
            self.ice_servers_for_mode(room.connection_mode, room.explicit_relay_consent)?;
        Ok(RequestAdmissionResponse {
            room_id: room.room_id,
            admission_token,
            peer_id,
            peer_name,
            host_peer_id: room.host_peer_id,
            connection_mode: room.connection_mode,
            ice_servers,
            hosted_relay: room.explicit_relay_consent,
        })
    }

    /// Atomically consume a single-use admission token (retained for unit tests & standalone callers;
    /// `SignalingHub::register_peer` uses the single-script `atomic_admit_peer` so offline/frozen/full
    /// checks happen BEFORE consumption).
    pub async fn consume_admission_token(
        &self,
        expected_room_id: &str,
        admission_token: &str,
        connecting_ip: IpAddr,
    ) -> Result<AdmissionRecord, ApiError> {
        let room_uid = self.resolve_room_uid(expected_room_id).await?;
        let key = room_admit_key(&room_uid, admission_token);
        let Some(raw) =
            self.ephemeral.get_del(&key).await.map_err(|_| {
                ApiError::new(ErrorCode::ServiceUnavailable, "Room store unavailable.")
            })?
        else {
            return Err(ApiError::new(
                ErrorCode::AuthenticationFailed,
                "Invalid or expired admission token.",
            ));
        };
        let rec: AdmissionRecord = serde_json::from_str(&raw).map_err(|_| {
            ApiError::new(
                ErrorCode::AuthenticationFailed,
                "Malformed admission token.",
            )
        })?;
        if rec.room_id != expected_room_id {
            return Err(ApiError::new(
                ErrorCode::AuthenticationFailed,
                "Admission token does not match room.",
            ));
        }
        let connecting_hash = self.rate_limiter.ip_hash(connecting_ip);
        if !bool::from(
            rec.client_ip_hash
                .as_bytes()
                .ct_eq(connecting_hash.as_bytes()),
        ) {
            return Err(ApiError::new(
                ErrorCode::AuthenticationFailed,
                "Admission token does not match connecting client.",
            ));
        }
        let room = self.load_active_room_by_uid(&room_uid).await?;
        if room.room_id != expected_room_id {
            return Err(ApiError::new(
                ErrorCode::RoomUnavailable,
                "This file room invitation has been rotated.",
            ));
        }
        if room.state == RoomState::Frozen {
            return Err(ApiError::room_frozen());
        }
        Ok(rec)
    }

    pub async fn verify_host(
        &self,
        room_id: &str,
        host_token: &str,
    ) -> Result<RoomRecord, ApiError> {
        let room = self.load_active_room(room_id).await?;
        self.verify_host_on_record(&room, host_token)?;
        Ok(room)
    }

    fn verify_host_on_record(&self, room: &RoomRecord, host_token: &str) -> Result<(), ApiError> {
        if !verify_admin_secret(
            &self.config.admin_verifier_pepper,
            &room.room_id,
            host_token,
            &room.host_token_verifier,
        ) {
            return Err(ApiError::new(
                ErrorCode::Unauthorized,
                "Invalid host authorization capability token.",
            ));
        }
        Ok(())
    }

    /// Atomically verify room state is active, clear any `reconnect_deadline`, increment monotonic
    /// fencing generation, and write canonical host lease JSON (capped by room state TTL) in ONE
    /// atomic Valkey/Memory operation. Zero side effects if the room is missing/expired/closed.
    /// Returns `(new_lease, previous_lease)`.
    pub async fn claim_host_lease(
        &self,
        room_uid: &str,
        host_peer_id: &str,
        node_id: &str,
    ) -> Result<(HostLease, Option<HostLease>), ApiError> {
        let skey = room_state_key(room_uid);
        let gkey = room_host_gen_key(room_uid);
        let lkey = room_host_lease_key(room_uid);

        for _ in 0..CAS_MAX_RETRIES {
            let Some(raw) = self.ephemeral.get(&skey).await.map_err(|_| {
                ApiError::new(ErrorCode::ServiceUnavailable, "Room store unavailable.")
            })?
            else {
                return Err(ApiError::new(
                    ErrorCode::RoomUnavailable,
                    "This file room is unavailable or has expired.",
                ));
            };
            let mut room: RoomRecord = serde_json::from_str(&raw)
                .map_err(|_| ApiError::new(ErrorCode::RoomUnavailable, "Room state invalid."))?;
            if matches!(room.state, RoomState::Closed | RoomState::Expired) {
                return Err(ApiError::new(
                    ErrorCode::RoomUnavailable,
                    "This file room is closed or expired.",
                ));
            }
            let effective_exp = room
                .reconnect_deadline
                .map(|d| d.min(room.expires_at))
                .unwrap_or(room.expires_at);
            if effective_exp <= self.clock.now() {
                return Err(ApiError::new(
                    ErrorCode::RoomUnavailable,
                    "This file room has expired.",
                ));
            }

            let next_state = if room.reconnect_deadline.is_some() {
                room.reconnect_deadline = None;
                room.version = room.version.saturating_add(1);
                let next_raw = serde_json::to_string(&room)
                    .map_err(|_| ApiError::new(ErrorCode::InternalError, "Room encode failed."))?;
                Some((next_raw, self.remaining_ttl(&room)))
            } else {
                None
            };
            let room_ttl = self.remaining_ttl(&room);

            let claim = AtomicHostClaim {
                state_key: skey.clone(),
                gen_key: gkey.clone(),
                lease_key: lkey.clone(),
                expected_state: raw,
                next_state,
                node_id: node_id.to_string(),
                host_peer_id: host_peer_id.to_string(),
                lease_ttl_secs: HOST_LEASE_TTL_SECS,
                // Outlives the room, or a later claim would start again at 1
                gen_ttl_secs: room_ttl + HOST_LEASE_TTL_SECS,
            };

            match self.ephemeral.atomic_claim_host_lease(&claim).await {
                Ok(AtomicHostClaimOutcome::Claimed {
                    generation,
                    previous_lease_json,
                    ..
                }) => {
                    let prev_lease = previous_lease_json
                        .and_then(|s| serde_json::from_str::<HostLease>(&s).ok());
                    let new_lease = HostLease {
                        node_id: node_id.to_string(),
                        generation,
                        host_peer_id: host_peer_id.to_string(),
                    };
                    // Always, because the last attempt may have failed exactly here
                    self.ephemeral
                        .set_ex(&room_alias_key(&room.room_id), room_uid, room_ttl + 1)
                        .await
                        .map_err(|_| {
                            ApiError::new(ErrorCode::ServiceUnavailable, "Room store unavailable.")
                        })?;
                    return Ok((new_lease, prev_lease));
                }
                Ok(AtomicHostClaimOutcome::RoomMissing) => {
                    return Err(ApiError::new(
                        ErrorCode::RoomUnavailable,
                        "This file room is unavailable or has expired.",
                    ));
                }
                Ok(AtomicHostClaimOutcome::StateConflict) => continue,
                Err(EphemeralError::InvalidInput(msg)) => {
                    return Err(ApiError::new(ErrorCode::BadRequest, msg));
                }
                Err(EphemeralError::Backend(_)) => {
                    return Err(ApiError::new(
                        ErrorCode::ServiceUnavailable,
                        "Room store unavailable.",
                    ));
                }
            }
        }

        Err(ApiError::new(
            ErrorCode::ServiceUnavailable,
            "Concurrent room state contention while claiming host lease.",
        ))
    }

    /// Renew an active host lease using room-state-guarded, generation-checked `PEXPIRE` ONLY
    /// (never rewrites lease JSON and never outlives room state TTL).
    /// Returns `false` if this host was superseded, the lease expired, or the room closed/expired.
    pub async fn renew_host_lease(
        &self,
        room_uid: &str,
        lease: &HostLease,
    ) -> Result<bool, ApiError> {
        let expected = serde_json::to_string(lease)
            .map_err(|_| ApiError::new(ErrorCode::InternalError, "Lease encode failed."))?;
        self.ephemeral
            .compare_and_expire_if_present(
                &room_state_key(room_uid),
                &room_host_lease_key(room_uid),
                &expected,
                HOST_LEASE_TTL_SECS,
            )
            .await
            .map_err(|_| ApiError::new(ErrorCode::ServiceUnavailable, "Room store unavailable."))
    }

    pub async fn release_host_lease(
        &self,
        room_uid: &str,
        lease: &HostLease,
    ) -> Result<bool, ApiError> {
        self.release_host_lease_with_timeout(
            room_uid,
            lease,
            self.config.room_host_reconnect_timeout_secs,
        )
        .await
    }

    pub async fn release_host_lease_on_shutdown(
        &self,
        room_uid: &str,
        lease: &HostLease,
    ) -> Result<bool, ApiError> {
        let timeout = FIRST_CONNECT_SECS.max(self.config.room_host_reconnect_timeout_secs);
        self.release_host_lease_with_timeout(room_uid, lease, timeout)
            .await
    }

    /// Atomic fenced host disconnect: verifies `lease` ownership, deletes the host lease, AND sets
    /// `reconnect_deadline` on `RoomRecord` inside ONE atomic Valkey Lua script (eliminating any
    /// race where a new Host claims ownership between lease delete and deadline update).
    async fn release_host_lease_with_timeout(
        &self,
        room_uid: &str,
        lease: &HostLease,
        reconnect_timeout: u64,
    ) -> Result<bool, ApiError> {
        let expected_lease = serde_json::to_string(lease)
            .map_err(|_| ApiError::new(ErrorCode::InternalError, "Lease encode failed."))?;
        let lkey = room_host_lease_key(room_uid);
        let skey = room_state_key(room_uid);

        for _ in 0..CAS_MAX_RETRIES {
            let state_raw = self.ephemeral.get(&skey).await.map_err(|_| {
                ApiError::new(ErrorCode::ServiceUnavailable, "Room store unavailable.")
            })?;

            match state_raw {
                Some(raw) => {
                    let Ok(mut room) = serde_json::from_str::<RoomRecord>(&raw) else {
                        let res = self
                            .ephemeral
                            .atomic_fenced_release_and_cas(
                                &lkey,
                                &skey,
                                &expected_lease,
                                None,
                                None,
                            )
                            .await
                            .map_err(|_| {
                                ApiError::new(
                                    ErrorCode::ServiceUnavailable,
                                    "Room store unavailable.",
                                )
                            })?;
                        return Ok(res == FencedCasOutcome::Applied);
                    };
                    let now = self.clock.now();
                    let deadline = now + Duration::seconds(reconnect_timeout as i64);
                    room.reconnect_deadline = Some(deadline.min(room.expires_at));
                    room.version = room.version.saturating_add(1);
                    let next_raw = serde_json::to_string(&room).map_err(|_| {
                        ApiError::new(ErrorCode::InternalError, "Room encode failed.")
                    })?;
                    let remaining = self.remaining_ttl(&room);

                    match self
                        .ephemeral
                        .atomic_fenced_release_and_cas(
                            &lkey,
                            &skey,
                            &expected_lease,
                            Some(&raw),
                            Some((&next_raw, remaining)),
                        )
                        .await
                        .map_err(|_| {
                            ApiError::new(ErrorCode::ServiceUnavailable, "Room store unavailable.")
                        })? {
                        FencedCasOutcome::Applied => {
                            self.expire_with_room(&room, lease).await;
                            return Ok(true);
                        }
                        FencedCasOutcome::FencedOut => return Ok(false),
                        FencedCasOutcome::StateConflict => continue,
                    }
                }
                None => {
                    let res = self
                        .ephemeral
                        .atomic_fenced_release_and_cas(&lkey, &skey, &expected_lease, None, None)
                        .await
                        .map_err(|_| {
                            ApiError::new(ErrorCode::ServiceUnavailable, "Room store unavailable.")
                        })?;
                    return Ok(res == FencedCasOutcome::Applied);
                }
            }
        }
        Err(ApiError::new(
            ErrorCode::ServiceUnavailable,
            "Concurrent room state contention while releasing host lease.",
        ))
    }

    /// Let the alias and the generation of a room without a host end with its state. The alias has
    /// its own slot, so a host that came back in the meantime gets the full time again.
    async fn expire_with_room(&self, room: &RoomRecord, lease: &HostLease) {
        let uid = &room.room_uid;
        let ttl = self.alias_ttl(room);
        // Only while no later claim has raised the generation
        let _ = self
            .ephemeral
            .compare_and_expire(
                &room_host_gen_key(uid),
                &lease.generation.to_string(),
                ttl + HOST_LEASE_TTL_SECS,
            )
            .await;
        let _ = self
            .ephemeral
            .compare_and_expire(&room_alias_key(&room.room_id), uid, ttl)
            .await;
        if let Ok(now) = self.load_active_room_by_uid(uid).await {
            if now.reconnect_deadline.is_none() {
                let _ = self
                    .ephemeral
                    .set_ex(&room_alias_key(&now.room_id), uid, self.alias_ttl(&now))
                    .await;
            }
        }
    }

    /// Read the currently active distributed host lease (returns `None` if host offline or replica crashed & TTL expired).
    pub async fn get_host_lease(&self, room_uid: &str) -> Result<Option<HostLease>, ApiError> {
        let Some(raw) = self
            .ephemeral
            .get(&room_host_lease_key(room_uid))
            .await
            .map_err(|_| ApiError::new(ErrorCode::ServiceUnavailable, "Room store unavailable."))?
        else {
            return Ok(None);
        };
        Ok(serde_json::from_str::<HostLease>(&raw).ok())
    }

    /// Atomically record a failed authentication handshake (CAS loop prevents lost updates under concurrency).
    /// After 3 failures, atomically transitions `RoomRecord.state` to `RoomState::Frozen`.
    pub async fn record_failed_auth_attempt(
        &self,
        room_id: &str,
        peer_ip: IpAddr,
    ) -> Result<AuthFailureReport, ApiError> {
        let room_uid = self.resolve_room_uid(room_id).await?;
        self.record_failed_auth_attempt_by_uid(&room_uid, peer_ip)
            .await
    }

    pub async fn record_failed_auth_attempt_by_uid(
        &self,
        room_uid: &str,
        peer_ip: IpAddr,
    ) -> Result<AuthFailureReport, ApiError> {
        let ip_hash = self.rate_limiter.ip_hash(peer_ip);
        self.record_failed_auth_attempt_by_uid_and_hash(room_uid, &ip_hash)
            .await
    }

    pub async fn record_failed_auth_attempt_by_uid_and_hash(
        &self,
        room_uid: &str,
        peer_ip_hash: &str,
    ) -> Result<AuthFailureReport, ApiError> {
        let strike = self
            .rate_limiter
            .record_auth_failure_by_hash("room_auth", peer_ip_hash)
            .await?;

        let (updated_room, froze) = self
            .mutate_room_cas(room_uid, |room| {
                room.failed_auth_attempts = room.failed_auth_attempts.saturating_add(1);
                let froze = room.failed_auth_attempts >= MAX_FAILED_AUTH_BEFORE_FREEZE;
                if froze {
                    room.state = RoomState::Frozen;
                }
                Ok(froze)
            })
            .await?;

        Ok(AuthFailureReport {
            room_uid: updated_room.room_uid,
            room_id: updated_room.room_id,
            room_frozen: froze,
            failed_attempts: updated_room.failed_auth_attempts,
            ip_banned_secs: strike.ban_duration_secs,
        })
    }

    /// Atomically unlock a frozen room (Host only) via CAS. Explicitly preserves offending IP bans!
    pub async fn unlock_room(
        &self,
        room_id: &str,
        host_token: &str,
    ) -> Result<RoomRecord, ApiError> {
        let room_uid = self.resolve_room_uid(room_id).await?;
        let (room, _) = self
            .mutate_room_cas(&room_uid, |room| {
                if room.room_id != room_id {
                    return Err(ApiError::new(
                        ErrorCode::RoomUnavailable,
                        "This file room invitation has been rotated.",
                    ));
                }
                self.verify_host_on_record(room, host_token)?;
                room.state = RoomState::WaitingForPeers;
                room.failed_auth_attempts = 0;
                Ok(())
            })
            .await?;
        Ok(room)
    }

    fn try_recover_last_rotation(
        &self,
        room: &RoomRecord,
        requested_old_room_id: &str,
        host_token: &str,
    ) -> Result<Option<RotateInvitationResponse>, ApiError> {
        let Some(ref last) = room.last_rotation else {
            return Ok(None);
        };
        if last.old_room_id != requested_old_room_id {
            return Ok(None);
        }
        if !verify_admin_secret(
            &self.config.admin_verifier_pepper,
            &last.old_room_id,
            host_token,
            &last.old_host_token_verifier,
        ) {
            return Err(ApiError::new(
                ErrorCode::Unauthorized,
                "Invalid host authorization capability token.",
            ));
        }
        Ok(Some(RotateInvitationResponse {
            old_room_id: last.old_room_id.clone(),
            new_share_url: format!("{}/f#{}", self.config.public_base_url, last.new_room_id),
            new_room_id: last.new_room_id.clone(),
            room_uid: room.room_uid.clone(),
            rotation_epoch: last.rotation_epoch,
        }))
    }

    /// Atomically rotate the room's public 7-char invitation ID (Host only):
    /// 1. Supports idempotent lost-reply recovery: if the Host retries `rotate_invitation` with the
    ///    previous `room_id` and valid `host_token` after a dropped HTTP response, returns the exact
    ///    committed `RotateInvitationResponse` stored atomically inside `RoomRecord.last_rotation`.
    /// 2. Prepares the new alias key BEFORE the state CAS (inactive until commit because all public
    ///    readers verify `room.room_id == requested_public_id`).
    /// 3. Executes one single-slot `{room_uid}` Lua script (`atomic_rotate_room_and_prune`) that
    ///    CAS-updates `RoomRecord` (`room_id`, `host_token_verifier`, `last_rotation`, `state`,
    ///    `failed_auth_attempts`, `rotation_epoch`, `version`) AND prunes all non-approved peers atomically.
    /// 4. Shortens the retired alias TTL to 5 minutes (solely for authenticated lost-reply recovery).
    pub async fn rotate_invitation(
        &self,
        room_id: &str,
        host_token: &str,
    ) -> Result<RotateInvitationResponse, ApiError> {
        let room_uid = self.resolve_room_uid(room_id).await?;
        let existing = self.load_active_room_by_uid(&room_uid).await?;
        if existing.room_id != room_id {
            if let Some(recovered) =
                self.try_recover_last_rotation(&existing, room_id, host_token)?
            {
                return Ok(recovered);
            }
            return Err(ApiError::new(
                ErrorCode::RoomUnavailable,
                "This file room invitation is no longer active.",
            ));
        }
        self.verify_host_on_record(&existing, host_token)?;

        let new_room_id = self.allocate_unique_room_id().await?;
        let new_verifier =
            compute_admin_verifier(&self.config.admin_verifier_pepper, &new_room_id, host_token);

        let skey = room_state_key(&room_uid);
        let zkey = room_peers_zset_key(&room_uid);
        let hkey = room_peer_data_hash_key(&room_uid);

        let mut rotated_record: Option<(RoomRecord, String)> = None;
        for _ in 0..CAS_MAX_RETRIES {
            let Some(raw) = self.ephemeral.get(&skey).await.map_err(|_| {
                ApiError::new(ErrorCode::ServiceUnavailable, "Room store unavailable.")
            })?
            else {
                return Err(ApiError::new(
                    ErrorCode::RoomUnavailable,
                    "This file room is unavailable or has expired.",
                ));
            };
            let mut room: RoomRecord = serde_json::from_str(&raw)
                .map_err(|_| ApiError::new(ErrorCode::RoomUnavailable, "Room state invalid."))?;
            if matches!(room.state, RoomState::Closed | RoomState::Expired) {
                return Err(ApiError::new(
                    ErrorCode::RoomUnavailable,
                    "This file room is closed or expired.",
                ));
            }
            let effective_exp = room
                .reconnect_deadline
                .map(|d| d.min(room.expires_at))
                .unwrap_or(room.expires_at);
            if effective_exp <= self.clock.now() {
                return Err(ApiError::new(
                    ErrorCode::RoomUnavailable,
                    "This file room has expired.",
                ));
            }
            if room.room_id != room_id {
                if let Some(recovered) =
                    self.try_recover_last_rotation(&room, room_id, host_token)?
                {
                    return Ok(recovered);
                }
                return Err(ApiError::new(
                    ErrorCode::RoomUnavailable,
                    "Room invitation was already rotated.",
                ));
            }
            self.verify_host_on_record(&room, host_token)?;

            let prev = room.room_id.clone();
            let prev_verifier = room.host_token_verifier.clone();
            let next_epoch = room.rotation_epoch.saturating_add(1);
            room.room_id = new_room_id.clone();
            room.host_token_verifier = new_verifier.to_vec();
            room.state = RoomState::WaitingForPeers;
            room.failed_auth_attempts = 0;
            room.rotation_epoch = next_epoch;
            room.version = room.version.saturating_add(1);
            room.last_rotation = Some(LastRotationRecord {
                old_room_id: prev.clone(),
                old_host_token_verifier: prev_verifier,
                new_room_id: new_room_id.clone(),
                rotation_epoch: next_epoch,
            });
            let next_raw = serde_json::to_string(&room)
                .map_err(|_| ApiError::new(ErrorCode::InternalError, "Room encode failed."))?;
            let remaining = self.remaining_ttl(&room);

            // Prepare new alias BEFORE state CAS, with the lifetime of exactly this state.
            // Because every public accessor checks `room.room_id == public_room_id`, this alias
            // cannot authorize access until the authoritative state CAS commits.
            self.ephemeral
                .set_ex(
                    &room_alias_key(&new_room_id),
                    &room_uid,
                    self.alias_ttl(&room),
                )
                .await
                .map_err(|_| {
                    ApiError::new(ErrorCode::ServiceUnavailable, "Room store unavailable.")
                })?;

            if self
                .ephemeral
                .atomic_rotate_room_and_prune(&skey, &zkey, &hkey, &raw, &next_raw, remaining)
                .await
                .map_err(|_| {
                    ApiError::new(ErrorCode::ServiceUnavailable, "Room store unavailable.")
                })?
                .is_some()
            {
                rotated_record = Some((room, prev));
                break;
            }
        }

        let Some((updated, old_id)) = rotated_record else {
            return Err(ApiError::new(
                ErrorCode::ServiceUnavailable,
                "Concurrent room state contention during rotation; please retry.",
            ));
        };

        // Keep the retired alias briefly (5 min, capped by room TTL) ONLY to support authenticated
        // idempotent lost-reply recovery; all public accessors strictly reject `room.room_id != id`.
        let recovery_ttl = self
            .remaining_ttl(&updated)
            .min(ROTATION_RECOVERY_ALIAS_TTL_SECS);
        if let Err(e) = self
            .ephemeral
            .set_ex(&room_alias_key(&old_id), &room_uid, recovery_ttl)
            .await
        {
            tracing::warn!(error = %e, "Failed best-effort TTL update on retired room alias after rotation commit");
        }

        Ok(RotateInvitationResponse {
            old_room_id: old_id,
            new_share_url: format!("{}/f#{new_room_id}", self.config.public_base_url),
            new_room_id,
            room_uid,
            rotation_epoch: updated.rotation_epoch,
        })
    }

    /// Immediately destroy room state, host lease, and peer roster (Host only).
    /// Authoritatively deletes all `{room_uid}` keys in a single `DEL` command (propagating any error),
    /// then performs best-effort cleanup of the public alias (and any recent rotation recovery alias).
    pub async fn close_room(&self, room_id: &str, host_token: &str) -> Result<String, ApiError> {
        let room = self.verify_host(room_id, host_token).await?;
        let room_uid = room.room_uid;
        let prev_alias = room.last_rotation.map(|r| r.old_room_id);
        let state_k = room_state_key(&room_uid);
        let lease_k = room_host_lease_key(&room_uid);
        let zset_k = room_peers_zset_key(&room_uid);
        let hash_k = room_peer_data_hash_key(&room_uid);
        let gen_k = room_host_gen_key(&room_uid);

        self.ephemeral
            .del_many(&[&state_k, &lease_k, &zset_k, &hash_k, &gen_k])
            .await
            .map_err(|_| {
                ApiError::new(
                    ErrorCode::ServiceUnavailable,
                    "Failed to delete room state from ephemeral store.",
                )
            })?;
        // Best-effort alias cleanup: authoritative room state is already gone, so a dangling alias
        // cannot resolve to an active room and must not suppress RoomClosed notifications.
        if let Err(e) = self.ephemeral.del(&room_alias_key(room_id)).await {
            tracing::warn!(error = %e, "Failed best-effort cleanup of room alias after close commit");
        }
        if let Some(old_id) = prev_alias {
            let _ = self.ephemeral.del(&room_alias_key(&old_id)).await;
        }
        Ok(room_uid)
    }

    /// Check whether a room is currently active and reportable (never leaks secrets or alters state).
    pub async fn is_reportable_room(&self, room_id: &str) -> Result<bool, ApiError> {
        match self.load_active_room(room_id).await {
            Ok(_) => Ok(true),
            Err(e) if e.code == ErrorCode::RoomUnavailable => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Re-issue fresh short-lived HMAC TURN/STUN credentials for an authenticated Host.
    pub async fn refresh_host_ice(
        &self,
        room_id: &str,
        host_token: &str,
    ) -> Result<Vec<IceServerConfig>, ApiError> {
        let room = self.verify_host(room_id, host_token).await?;
        self.ice_servers_for_mode(room.connection_mode, room.explicit_relay_consent)
    }

    pub async fn load_active_room(&self, room_id: &str) -> Result<RoomRecord, ApiError> {
        let room_uid = self.resolve_room_uid(room_id).await?;
        let room = self.load_active_room_by_uid(&room_uid).await?;
        if room.room_id != room_id {
            return Err(ApiError::new(
                ErrorCode::RoomUnavailable,
                "This file room invitation is no longer active.",
            ));
        }
        Ok(room)
    }

    pub async fn load_active_room_by_uid(&self, room_uid: &str) -> Result<RoomRecord, ApiError> {
        let key = room_state_key(room_uid);
        let Some(raw) =
            self.ephemeral.get(&key).await.map_err(|_| {
                ApiError::new(ErrorCode::ServiceUnavailable, "Room store unavailable.")
            })?
        else {
            return Err(ApiError::new(
                ErrorCode::RoomUnavailable,
                "This file room is unavailable or has expired.",
            ));
        };
        let room: RoomRecord = serde_json::from_str(&raw)
            .map_err(|_| ApiError::new(ErrorCode::RoomUnavailable, "Room state invalid."))?;
        if matches!(room.state, RoomState::Closed | RoomState::Expired) {
            return Err(ApiError::new(
                ErrorCode::RoomUnavailable,
                "This file room is closed or expired.",
            ));
        }
        let effective_exp = room
            .reconnect_deadline
            .map(|d| d.min(room.expires_at))
            .unwrap_or(room.expires_at);
        if effective_exp <= self.clock.now() {
            // Never perform blind DEL on read path; let Valkey TTL expire stale keys safely.
            return Err(ApiError::new(
                ErrorCode::RoomUnavailable,
                "This file room has expired.",
            ));
        }
        Ok(room)
    }

    /// Atomic optimistic-CAS room state transition loop.
    /// Eliminates read-modify-write races across concurrent requests and multiple replicas.
    async fn mutate_room_cas<T, F>(
        &self,
        room_uid: &str,
        mut mutator: F,
    ) -> Result<(RoomRecord, T), ApiError>
    where
        F: FnMut(&mut RoomRecord) -> Result<T, ApiError>,
    {
        let key = room_state_key(room_uid);
        for _ in 0..CAS_MAX_RETRIES {
            let Some(raw) = self.ephemeral.get(&key).await.map_err(|_| {
                ApiError::new(ErrorCode::ServiceUnavailable, "Room store unavailable.")
            })?
            else {
                return Err(ApiError::new(
                    ErrorCode::RoomUnavailable,
                    "This file room is unavailable or has expired.",
                ));
            };
            let mut room: RoomRecord = serde_json::from_str(&raw)
                .map_err(|_| ApiError::new(ErrorCode::RoomUnavailable, "Room state invalid."))?;
            if matches!(room.state, RoomState::Closed | RoomState::Expired) {
                return Err(ApiError::new(
                    ErrorCode::RoomUnavailable,
                    "This file room is closed or expired.",
                ));
            }
            let effective_exp = room
                .reconnect_deadline
                .map(|d| d.min(room.expires_at))
                .unwrap_or(room.expires_at);
            if effective_exp <= self.clock.now() {
                return Err(ApiError::new(
                    ErrorCode::RoomUnavailable,
                    "This file room has expired.",
                ));
            }

            let val = mutator(&mut room)?;
            room.version = room.version.saturating_add(1);
            let next_raw = serde_json::to_string(&room)
                .map_err(|_| ApiError::new(ErrorCode::InternalError, "Room encode failed."))?;
            let remaining = self.remaining_ttl(&room);

            let swapped = self
                .ephemeral
                .compare_and_swap(&key, Some(&raw), &next_raw, remaining)
                .await
                .map_err(|_| {
                    ApiError::new(ErrorCode::ServiceUnavailable, "Room store unavailable.")
                })?;
            if swapped {
                return Ok((room, val));
            }
        }
        Err(ApiError::new(
            ErrorCode::ServiceUnavailable,
            "Concurrent room state contention; please retry.",
        ))
    }

    fn remaining_ttl(&self, room: &RoomRecord) -> u64 {
        let effective_exp = room
            .reconnect_deadline
            .map(|d| d.min(room.expires_at))
            .unwrap_or(room.expires_at);
        (effective_exp - self.clock.now()).num_seconds().max(1) as u64
    }

    /// The alias outlives the state of its room by a moment.
    fn alias_ttl(&self, room: &RoomRecord) -> u64 {
        self.remaining_ttl(room) + 1
    }

    async fn allocate_unique_room_id(&self) -> Result<String, ApiError> {
        for _ in 0..8 {
            let candidate = generate_public_id();
            match self
                .id_repo
                .reserve_issued_id(&candidate, ResourceType::Room)
                .await
            {
                Ok(()) => return Ok(candidate),
                Err(StorageError::IdCollision) => continue,
                Err(_) => {
                    return Err(ApiError::new(
                        ErrorCode::InternalError,
                        "Failed to allocate room ID.",
                    ))
                }
            }
        }
        Err(ApiError::new(
            ErrorCode::InternalError,
            "Unable to allocate unique room ID.",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iced_core::FixedClock;
    use iced_storage::{MemoryEphemeralStore, MemoryLinkRepository};

    #[tokio::test]
    async fn room_creation_admission_3_strike_freeze_and_unlock_preserves_ip_ban() {
        let config = Arc::new(AppConfig::for_testing());
        let clock = Arc::new(FixedClock::new(Utc::now()));
        let id_repo = Arc::new(MemoryLinkRepository::new());
        let ephemeral = Arc::new(MemoryEphemeralStore::new(clock.clone()));
        let rl = Arc::new(RateLimiter::new(
            ephemeral.clone(),
            config.rate_limit_pepper,
        ));
        let svc = RoomService::new(config, clock, id_repo, ephemeral, rl.clone());

        let host_ip: IpAddr = "198.51.100.1".parse().unwrap();
        let attacker_ip: IpAddr = "203.0.113.77".parse().unwrap();
        let honest_ip: IpAddr = "203.0.113.88".parse().unwrap();

        // SecureRelay without explicit consent is rejected
        assert_eq!(
            svc.create_room(
                CreateRoomRequest {
                    connection_mode: ConnectionMode::SecureRelay,
                    explicit_relay_consent: false,
                    ttl_seconds: None,
                },
                host_ip,
            )
            .await
            .unwrap_err()
            .code,
            ErrorCode::PolicyConflict
        );

        // LocalNetworkOnly produces zero STUN/TURN servers
        let lan_room = svc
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
        assert!(lan_room.ice_servers.is_empty());

        // Single-use admission token bound to requesting IP
        let adm = svc
            .request_admission(
                &lan_room.room_id,
                attacker_ip,
                "Chrome".into(),
                "Linux".into(),
            )
            .await
            .unwrap();
        // Wrong IP cannot redeem someone else's admission token
        let adm_mismatch = svc
            .request_admission(
                &lan_room.room_id,
                honest_ip,
                "Firefox".into(),
                "Linux".into(),
            )
            .await
            .unwrap();
        assert!(svc
            .consume_admission_token(
                &lan_room.room_id,
                &adm_mismatch.admission_token,
                attacker_ip
            )
            .await
            .is_err());

        assert!(svc
            .consume_admission_token(&lan_room.room_id, &adm.admission_token, attacker_ip)
            .await
            .is_ok());
        // Replay of admission token fails
        assert!(svc
            .consume_admission_token(&lan_room.room_id, &adm.admission_token, attacker_ip)
            .await
            .is_err());

        // 3 failed auth attempts freeze the room and ban attacker_ip
        assert!(
            !svc.record_failed_auth_attempt(&lan_room.room_id, attacker_ip)
                .await
                .unwrap()
                .room_frozen
        );
        assert!(
            !svc.record_failed_auth_attempt(&lan_room.room_id, attacker_ip)
                .await
                .unwrap()
                .room_frozen
        );
        let third = svc
            .record_failed_auth_attempt(&lan_room.room_id, attacker_ip)
            .await
            .unwrap();
        assert!(third.room_frozen);
        assert!(third.ip_banned_secs >= 900);

        // Honest peer sees ROOM_FROZEN while frozen
        assert_eq!(
            svc.request_admission(
                &lan_room.room_id,
                honest_ip,
                "Firefox".into(),
                "macOS".into()
            )
            .await
            .unwrap_err()
            .code,
            ErrorCode::RoomFrozen
        );

        // Host unlocks room: honest peer can now join, attacker IP REMAINS banned!
        svc.unlock_room(&lan_room.room_id, &lan_room.host_token)
            .await
            .unwrap();
        assert!(svc
            .request_admission(
                &lan_room.room_id,
                honest_ip,
                "Firefox".into(),
                "macOS".into()
            )
            .await
            .is_ok());
        assert_eq!(
            svc.request_admission(
                &lan_room.room_id,
                attacker_ip,
                "Chrome".into(),
                "Linux".into()
            )
            .await
            .unwrap_err()
            .code,
            ErrorCode::RateLimited
        );

        // Rotate invitation invalidates old room ID while preserving room_uid
        let old_uid = svc.resolve_room_uid(&lan_room.room_id).await.unwrap();
        let rotated = svc
            .rotate_invitation(&lan_room.room_id, &lan_room.host_token)
            .await
            .unwrap();
        assert_ne!(rotated.new_room_id, lan_room.room_id);
        assert_eq!(rotated.room_uid, old_uid);
        assert_eq!(
            svc.resolve_room_uid(&rotated.new_room_id).await.unwrap(),
            old_uid
        );
        assert_eq!(
            svc.request_admission(
                &lan_room.room_id,
                honest_ip,
                "Firefox".into(),
                "macOS".into()
            )
            .await
            .unwrap_err()
            .code,
            ErrorCode::RoomUnavailable
        );
    }

    #[tokio::test]
    async fn concurrent_failed_auth_attempts_cas_never_loses_updates() {
        let config = Arc::new(AppConfig::for_testing());
        let clock = Arc::new(FixedClock::new(Utc::now()));
        let id_repo = Arc::new(MemoryLinkRepository::new());
        let ephemeral = Arc::new(MemoryEphemeralStore::new(clock.clone()));
        let rl = Arc::new(RateLimiter::new(
            ephemeral.clone(),
            config.rate_limit_pepper,
        ));
        let svc = Arc::new(RoomService::new(config, clock, id_repo, ephemeral, rl));

        let host_ip: IpAddr = "198.51.100.1".parse().unwrap();
        let room = svc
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

        let mut handles = Vec::new();
        for i in 1..=10u8 {
            let s = svc.clone();
            let rid = room.room_id.clone();
            let ip: IpAddr = format!("203.0.113.{i}").parse().unwrap();
            handles.push(tokio::spawn(async move {
                s.record_failed_auth_attempt(&rid, ip).await.unwrap()
            }));
        }
        for h in handles {
            let _ = h.await.unwrap();
        }

        let final_room = svc.load_active_room(&room.room_id).await.unwrap();
        assert_eq!(final_room.failed_auth_attempts, 10);
        assert_eq!(final_room.state, RoomState::Frozen);
        assert!(final_room.version >= 11);
    }

    #[tokio::test]
    async fn one_client_over_its_limit_does_not_block_room_joins_for_others() {
        let mut config = AppConfig::for_testing();
        config.room_admit_global_per_min = 120;
        let config = Arc::new(config);
        let clock = Arc::new(FixedClock::new(Utc::now()));
        let ephemeral = Arc::new(MemoryEphemeralStore::new(clock.clone()));
        let rl = Arc::new(RateLimiter::new(
            ephemeral.clone(),
            config.rate_limit_pepper,
        ));
        let repo = Arc::new(MemoryLinkRepository::new());
        let svc = RoomService::new(config, clock, repo, ephemeral, rl);
        let room = svc
            .create_room(
                CreateRoomRequest {
                    connection_mode: ConnectionMode::LocalNetworkOnly,
                    explicit_relay_consent: false,
                    ttl_seconds: Some(3600),
                },
                "198.51.100.1".parse().unwrap(),
            )
            .await
            .unwrap();

        // One address, and the many networks of one IPv6 site
        let noisy = (0..150).map(|_| "203.0.113.77".to_string());
        let site = (0..150).map(|n| format!("2001:db8:1:{n:x}::1"));
        for ip in noisy.chain(site) {
            let ip = ip.parse().unwrap();
            let _ = svc
                .request_admission("ahJ2bG3", ip, "Chrome".into(), "Linux".into())
                .await;
        }
        assert!(svc
            .request_admission(
                &room.room_id,
                "203.0.113.88".parse().unwrap(),
                "Chrome".into(),
                "Linux".into()
            )
            .await
            .is_ok());
    }

    fn service() -> (RoomService, Arc<FixedClock>) {
        let config = Arc::new(AppConfig::for_testing());
        let clock = Arc::new(FixedClock::new(Utc::now()));
        let ephemeral = Arc::new(MemoryEphemeralStore::new(clock.clone()));
        let rl = Arc::new(RateLimiter::new(
            ephemeral.clone(),
            config.rate_limit_pepper,
        ));
        let repo = Arc::new(MemoryLinkRepository::new());
        let svc = RoomService::new(config, clock.clone(), repo, ephemeral, rl);
        (svc, clock)
    }

    #[tokio::test]
    async fn automatic_direct_only_advertises_usable_turn_servers() {
        let (mut svc, _) = service();
        let urls = "turn:relay.example:3478, turns:relay.example:5349";
        Arc::make_mut(&mut svc.config).turn_server_url = Some(urls.into());
        for secret in [None, Some("123456789012345")] {
            Arc::make_mut(&mut svc.config).turn_shared_secret =
                secret.map(iced_common::SecretString::new);
            let ice = svc
                .ice_servers_for_mode(ConnectionMode::AutomaticDirect, true)
                .unwrap();
            assert_eq!(ice.len(), svc.config.stun_servers.len());
        }
        Arc::make_mut(&mut svc.config).turn_shared_secret =
            Some(iced_common::SecretString::new("1234567890123456"));
        let turn = svc.build_turn_ice_server().unwrap();
        assert_eq!(
            turn.urls,
            ["turn:relay.example:3478", "turns:relay.example:5349"]
        );
        assert!(turn.username.is_some() && turn.credential.is_some());

        Arc::make_mut(&mut svc.config).turn_server_url =
            Some("turn:relay.example,stun:bad.example".into());
        assert!(svc.build_turn_ice_server().is_none());
    }

    async fn new_room(svc: &RoomService, ip: &str) -> Result<CreateRoomResponse, ApiError> {
        let req = CreateRoomRequest {
            connection_mode: ConnectionMode::LocalNetworkOnly,
            explicit_relay_consent: false,
            ttl_seconds: None,
        };
        svc.create_room(req, ip.parse().unwrap()).await
    }

    #[tokio::test]
    async fn an_admission_says_whether_the_host_allows_the_relays() {
        let (svc, _) = service();
        let ip = "198.51.100.7".parse().unwrap();
        for consent in [true, false] {
            let req = CreateRoomRequest {
                connection_mode: ConnectionMode::AutomaticDirect,
                explicit_relay_consent: consent,
                ttl_seconds: None,
            };
            let room_id = svc.create_room(req, ip).await.unwrap().room_id;
            let admission = svc
                .request_admission(&room_id, ip, "Chrome".into(), "Linux".into())
                .await
                .unwrap();
            assert_eq!(admission.hosted_relay, consent);
        }
    }

    /// Anybody can create rooms, so what one leaves in the store must not outlive its host for long.
    #[tokio::test]
    async fn a_room_without_its_host_leaves_nothing_behind() {
        let (svc, clock) = service();
        let abandoned = new_room(&svc, "198.51.100.1").await.unwrap();
        let used = new_room(&svc, "198.51.100.1").await.unwrap();
        let uid = svc.resolve_room_uid(&used.room_id).await.unwrap();
        let left = |id: String, uid: String| {
            let store = svc.ephemeral().clone();
            async move {
                let mut left = 0;
                for key in [
                    room_alias_key(&id),
                    room_state_key(&uid),
                    room_host_gen_key(&uid),
                    room_host_lease_key(&uid),
                ] {
                    left += store.get(&key).await.unwrap().is_some() as usize;
                }
                left
            }
        };

        // A slow client still gets its room after several minutes, and then for its whole lifetime
        clock.advance(Duration::seconds(590));
        let (lease, _) = svc.claim_host_lease(&uid, "host", "node-a").await.unwrap();
        clock.advance(Duration::seconds(20));
        assert!(svc.load_active_room(&abandoned.room_id).await.is_err());
        let abandoned_uid = svc.resolve_room_uid(&abandoned.room_id).await;
        assert!(abandoned_uid.is_err(), "the alias is still there");
        clock.advance(Duration::hours(20));
        assert!(svc.load_active_room(&used.room_id).await.is_ok());

        // The host goes and comes back in time
        svc.release_host_lease(&uid, &lease).await.unwrap();
        clock.advance(Duration::seconds(100));
        let (lease, _) = svc.claim_host_lease(&uid, "host", "node-b").await.unwrap();
        assert_eq!(lease.generation, 2);
        let rotated = svc.rotate_invitation(&used.room_id, &used.host_token);
        let room_id = rotated.await.unwrap().new_room_id;
        clock.advance(Duration::hours(3));
        assert!(svc.load_active_room(&room_id).await.is_ok());
        assert_eq!(left(room_id.clone(), uid.clone()).await, 3);

        // It goes for good
        svc.claim_host_lease(&uid, "host", "node-b").await.unwrap();
        let lease = svc.get_host_lease(&uid).await.unwrap().unwrap();
        svc.release_host_lease(&uid, &lease).await.unwrap();
        clock.advance(Duration::seconds(200));
        assert_eq!(left(room_id, uid).await, 0);
    }

    /// The host is back before the old connection has finished its clean-up.
    #[tokio::test]
    async fn a_late_clean_up_does_not_shorten_the_room_of_a_host_that_is_back() {
        let (svc, clock) = service();
        let room = new_room(&svc, "198.51.100.1").await.unwrap();
        let uid = svc.resolve_room_uid(&room.room_id).await.unwrap();
        let (old, _) = svc.claim_host_lease(&uid, "host", "node-a").await.unwrap();
        svc.release_host_lease(&uid, &old).await.unwrap();
        let released = svc.load_active_room(&room.room_id).await.unwrap();
        svc.claim_host_lease(&uid, "host", "node-b").await.unwrap();
        svc.expire_with_room(&released, &old).await;
        clock.advance(Duration::hours(1));
        assert!(svc.load_active_room(&room.room_id).await.is_ok());
        let (next, _) = svc.claim_host_lease(&uid, "host", "node-c").await.unwrap();
        assert_eq!(next.generation, 3);
    }

    #[tokio::test]
    async fn closing_a_room_deletes_all_its_keys() {
        let (svc, _clock) = service();
        let room = new_room(&svc, "198.51.100.1").await.unwrap();
        let uid = svc.resolve_room_uid(&room.room_id).await.unwrap();
        svc.claim_host_lease(&uid, "host", "node-a").await.unwrap();
        svc.close_room(&room.room_id, &room.host_token)
            .await
            .unwrap();
        for key in [
            room_alias_key(&room.room_id),
            room_state_key(&uid),
            room_host_gen_key(&uid),
            room_host_lease_key(&uid),
        ] {
            assert_eq!(svc.ephemeral().get(&key).await.unwrap(), None, "{key}");
        }
    }

    #[tokio::test]
    async fn an_ipv6_site_gets_only_its_share_of_new_rooms() {
        let (svc, _clock) = service();
        let mut created = 0;
        for n in 0..400 {
            let ip = format!("2001:db8:1:{n:x}::1");
            created += new_room(&svc, &ip).await.is_ok() as usize;
        }
        assert_eq!(created, 20 * iced_core::IPV6_SITE_SHARES);
        assert!(new_room(&svc, "2001:db8:2::1").await.is_ok());
    }

    #[tokio::test]
    async fn host_lease_fencing_and_crash_ttl_expiry() {
        let config = Arc::new(AppConfig::for_testing());
        let clock = Arc::new(FixedClock::new(Utc::now()));
        let id_repo = Arc::new(MemoryLinkRepository::new());
        let ephemeral = Arc::new(MemoryEphemeralStore::new(clock.clone()));
        let rl = Arc::new(RateLimiter::new(
            ephemeral.clone(),
            config.rate_limit_pepper,
        ));
        let svc = RoomService::new(config, clock.clone(), id_repo, ephemeral, rl);

        let room = svc
            .create_room(
                CreateRoomRequest {
                    connection_mode: ConnectionMode::LocalNetworkOnly,
                    explicit_relay_consent: false,
                    ttl_seconds: Some(3600),
                },
                "198.51.100.1".parse().unwrap(),
            )
            .await
            .unwrap();
        let uid = svc.resolve_room_uid(&room.room_id).await.unwrap();

        // Replica A claims generation 1
        let (lease_a, prev) = svc
            .claim_host_lease(&uid, &room.host_peer_id, "node-a")
            .await
            .unwrap();
        assert_eq!(lease_a.generation, 1);
        assert!(prev.is_none());

        // Replica B takes over -> generation 2, sees lease_a as previous
        let (lease_b, prev2) = svc
            .claim_host_lease(&uid, &room.host_peer_id, "node-b")
            .await
            .unwrap();
        assert_eq!(lease_b.generation, 2);
        assert_eq!(prev2, Some(lease_a.clone()));

        // Stale Replica A cannot renew OR release Replica B's live lease!
        assert!(!svc.renew_host_lease(&uid, &lease_a).await.unwrap());
        assert!(!svc.release_host_lease(&uid, &lease_a).await.unwrap());
        assert_eq!(
            svc.get_host_lease(&uid).await.unwrap(),
            Some(lease_b.clone())
        );

        // Replica B crashes (no release_host_lease) -> after HOST_LEASE_TTL_SECS, lease expires!
        clock.advance(Duration::seconds(HOST_LEASE_TTL_SECS as i64 + 1));
        assert!(svc.get_host_lease(&uid).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn closed_room_claim_has_no_side_effects_live_renew_succeeds_and_retired_alias_rejected()
    {
        let config = Arc::new(AppConfig::for_testing());
        let clock = Arc::new(FixedClock::new(Utc::now()));
        let id_repo = Arc::new(MemoryLinkRepository::new());
        let ephemeral = Arc::new(MemoryEphemeralStore::new(clock.clone()));
        let rl = Arc::new(RateLimiter::new(
            ephemeral.clone(),
            config.rate_limit_pepper,
        ));
        let svc = RoomService::new(config, clock.clone(), id_repo, ephemeral.clone(), rl);

        let room = svc
            .create_room(
                CreateRoomRequest {
                    connection_mode: ConnectionMode::LocalNetworkOnly,
                    explicit_relay_consent: false,
                    ttl_seconds: Some(3600),
                },
                "198.51.100.1".parse().unwrap(),
            )
            .await
            .unwrap();
        let uid = svc.resolve_room_uid(&room.room_id).await.unwrap();

        // Positive live host lease renew & release work identically in Memory backend (R8!)
        let (lease1, _) = svc
            .claim_host_lease(&uid, &room.host_peer_id, "node-a")
            .await
            .unwrap();
        assert!(svc.renew_host_lease(&uid, &lease1).await.unwrap());
        assert!(svc.release_host_lease(&uid, &lease1).await.unwrap());

        // Reclaim clears reconnect_deadline cleanly without shortening alias TTL (R2!)
        let (lease2, _) = svc
            .claim_host_lease(&uid, &room.host_peer_id, "node-a")
            .await
            .unwrap();
        assert_eq!(lease2.generation, 2);
        assert!(svc.renew_host_lease(&uid, &lease2).await.unwrap());

        // R4 + R2: Rotate prepares new alias before CAS; stale alias cannot authorize public access
        let old_id = room.room_id.clone();
        let rot = svc
            .rotate_invitation(&old_id, &room.host_token)
            .await
            .unwrap();
        // Even if the old alias were still present, load_active_room rejects it because room.room_id changed!
        ephemeral
            .set_ex(&room_alias_key(&old_id), &uid, 3600)
            .await
            .unwrap();
        assert!(svc.load_active_room(&old_id).await.is_err());
        assert!(svc.load_active_room(&rot.new_room_id).await.is_ok());

        // R1: After close, delayed claim_host_lease fails with RoomUnavailable and creates NO host lease!
        svc.close_room(&rot.new_room_id, &room.host_token)
            .await
            .unwrap();
        let err = svc
            .claim_host_lease(&uid, &room.host_peer_id, "node-b")
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::RoomUnavailable);
        assert!(svc.get_host_lease(&uid).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn idempotent_rotation_recovers_committed_result_on_lost_reply() {
        let config = Arc::new(AppConfig::for_testing());
        let clock = Arc::new(FixedClock::new(Utc::now()));
        let id_repo = Arc::new(MemoryLinkRepository::new());
        let ephemeral = Arc::new(MemoryEphemeralStore::new(clock.clone()));
        let rl = Arc::new(RateLimiter::new(
            ephemeral.clone(),
            config.rate_limit_pepper,
        ));
        let svc = RoomService::new(config, clock, id_repo, ephemeral, rl);

        let room = svc
            .create_room(
                CreateRoomRequest {
                    connection_mode: ConnectionMode::LocalNetworkOnly,
                    explicit_relay_consent: false,
                    ttl_seconds: Some(3600),
                },
                "198.51.100.5".parse().unwrap(),
            )
            .await
            .unwrap();
        let old_id = room.room_id.clone();

        // First rotation commits (simulate HTTP response lost in transit!)
        let rot1 = svc
            .rotate_invitation(&old_id, &room.host_token)
            .await
            .unwrap();

        // Peers can NEVER join via old_id even while the 5-min recovery alias exists
        let peer_err = svc
            .request_admission(
                &old_id,
                "198.51.100.9".parse().unwrap(),
                "Firefox".into(),
                "Linux".into(),
            )
            .await
            .unwrap_err();
        assert_eq!(peer_err.code, ErrorCode::RoomUnavailable);

        // Wrong host_token cannot recover the new_room_id
        let unauth = svc
            .rotate_invitation(&old_id, "wrong-host-token-value-123456")
            .await
            .unwrap_err();
        assert_eq!(unauth.code, ErrorCode::Unauthorized);

        // Authenticated Host retries the EXACT same rotate call with old_id -> idempotently recovers new_room_id!
        let rot2 = svc
            .rotate_invitation(&old_id, &room.host_token)
            .await
            .unwrap();
        assert_eq!(rot2.new_room_id, rot1.new_room_id);
        assert_eq!(rot2.rotation_epoch, rot1.rotation_epoch);
        assert_eq!(rot2.room_uid, rot1.room_uid);
    }

    #[tokio::test]
    async fn rotation_invalidates_outstanding_admissions_even_during_alias_recovery() {
        let (svc, _) = service();
        let ip = "198.51.100.8".parse().unwrap();
        let room = new_room(&svc, "198.51.100.7").await.unwrap();
        let admission = svc
            .request_admission(&room.room_id, ip, "Firefox".into(), "Linux".into())
            .await
            .unwrap();
        let rotated = svc
            .rotate_invitation(&room.room_id, &room.host_token)
            .await
            .unwrap();
        assert_eq!(
            svc.consume_admission_token(&room.room_id, &admission.admission_token, ip)
                .await
                .unwrap_err()
                .code,
            ErrorCode::RoomUnavailable
        );
        assert!(svc.is_reportable_room(&rotated.new_room_id).await.unwrap());
    }

    #[tokio::test]
    async fn relay_requires_consent_configuration_and_host_authorization_to_refresh() {
        let (mut svc, clock) = service();
        let ip = "198.51.100.10".parse().unwrap();
        let mut req = CreateRoomRequest {
            connection_mode: ConnectionMode::SecureRelay,
            explicit_relay_consent: false,
            ttl_seconds: Some(1),
        };
        assert_eq!(
            svc.create_room(req.clone(), ip).await.unwrap_err().code,
            ErrorCode::PolicyConflict
        );
        req.explicit_relay_consent = true;
        Arc::make_mut(&mut svc.config).turn_server_url = None;
        assert_eq!(
            svc.create_room(req.clone(), ip).await.unwrap_err().code,
            ErrorCode::P2pUnavailable
        );
        let cfg = Arc::make_mut(&mut svc.config);
        cfg.stun_servers = vec!["stun:discover.example".into()];
        cfg.turn_server_url = Some("turn:relay.example:3478".into());
        cfg.turn_shared_secret = Some(iced_common::SecretString::new("1234567890123456"));
        let room = svc.create_room(req, ip).await.unwrap();
        assert_eq!(room.expires_at, clock.now() + Duration::seconds(300));
        assert_eq!(room.ice_servers.len(), 2);
        assert_eq!(room.ice_servers[0].urls, ["stun:discover.example"]);
        let first = &room.ice_servers[1];
        assert_eq!(first.urls, ["turn:relay.example:3478"]);
        assert_eq!(
            svc.refresh_host_ice(&room.room_id, "wrong")
                .await
                .unwrap_err()
                .code,
            ErrorCode::Unauthorized
        );
        clock.advance(Duration::seconds(30));
        let fresh = svc
            .refresh_host_ice(&room.room_id, &room.host_token)
            .await
            .unwrap();
        let turn = &fresh[1];
        assert!(turn
            .username
            .as_ref()
            .unwrap()
            .starts_with(&format!("{}:", svc.clock().now().timestamp() + 3600)));
        assert_ne!(
            turn.credential.as_ref().unwrap(),
            first.credential.as_ref().unwrap()
        );
        for (mode, consent) in [
            (ConnectionMode::AutomaticDirect, false),
            (ConnectionMode::DirectP2pOnly, true),
        ] {
            let servers = svc.ice_servers_for_mode(mode, consent).unwrap();
            assert_eq!(servers.len(), 1);
            assert_eq!(servers[0].urls, ["stun:discover.example"]);
            assert!(servers[0].username.is_none() && servers[0].credential.is_none());
        }
        let auto = svc
            .ice_servers_for_mode(ConnectionMode::AutomaticDirect, true)
            .unwrap();
        assert_eq!(auto[1].urls, first.urls);
    }

    #[tokio::test]
    async fn only_the_last_rotation_is_recoverable_and_old_ids_cannot_unlock() {
        let (svc, _) = service();
        let room = new_room(&svc, "198.51.100.8").await.unwrap();
        let token = &room.host_token;
        let first = svc.rotate_invitation(&room.room_id, token).await.unwrap();
        let second = svc
            .rotate_invitation(&first.new_room_id, token)
            .await
            .unwrap();
        assert_eq!(
            svc.rotate_invitation(&room.room_id, token)
                .await
                .unwrap_err()
                .code,
            ErrorCode::RoomUnavailable
        );
        assert_eq!(
            svc.unlock_room(&first.new_room_id, token)
                .await
                .unwrap_err()
                .code,
            ErrorCode::RoomUnavailable
        );
        assert!(!svc.is_reportable_room(&first.new_room_id).await.unwrap());
        assert_eq!(
            svc.rotate_invitation(&first.new_room_id, token)
                .await
                .unwrap()
                .new_room_id,
            second.new_room_id
        );
        assert_eq!(
            svc.close_room(&second.new_room_id, "wrong")
                .await
                .unwrap_err()
                .code,
            ErrorCode::Unauthorized
        );
        assert!(svc.is_reportable_room(&second.new_room_id).await.unwrap());
        svc.close_room(&second.new_room_id, token).await.unwrap();
        assert!(!svc.is_reportable_room(&second.new_room_id).await.unwrap());
        assert_eq!(
            svc.resolve_room_uid(&first.new_room_id)
                .await
                .unwrap_err()
                .code,
            ErrorCode::RoomUnavailable
        );
    }

    #[tokio::test]
    async fn inactive_or_unreadable_room_records_cannot_be_revived_by_host_operations() {
        let (svc, clock) = service();
        let room = new_room(&svc, "198.51.100.8").await.unwrap();
        let mut record = svc.load_active_room(&room.room_id).await.unwrap();
        let uid = record.room_uid.clone();
        let key = room_state_key(&uid);
        let encoded = |r: &RoomRecord| serde_json::to_string(r).unwrap();
        record.state = RoomState::Closed;
        let closed = encoded(&record);
        record.state = RoomState::WaitingForPeers;
        record.reconnect_deadline = Some(clock.now());
        for stale in [
            Some(closed),
            Some(encoded(&record)),
            Some("broken".into()),
            None,
        ] {
            if let Some(raw) = &stale {
                svc.ephemeral().set_ex(&key, raw, 120).await.unwrap();
            } else {
                svc.ephemeral().del(&key).await.unwrap();
            }
            assert!(!svc.is_reportable_room(&room.room_id).await.unwrap());
            assert_eq!(
                svc.unlock_room(&room.room_id, &room.host_token)
                    .await
                    .unwrap_err()
                    .code,
                ErrorCode::RoomUnavailable
            );
            assert_eq!(
                svc.claim_host_lease(&uid, &room.host_peer_id, "node")
                    .await
                    .unwrap_err()
                    .code,
                ErrorCode::RoomUnavailable
            );
            assert_eq!(svc.get_host_lease(&uid).await.unwrap(), None);
            assert_eq!(svc.ephemeral().get(&key).await.unwrap(), stale);
        }
    }

    #[tokio::test]
    async fn missing_or_corrupt_state_still_allows_only_the_current_host_to_release() {
        for missing in [true, false] {
            let (svc, _) = service();
            let room = new_room(&svc, "198.51.100.8").await.unwrap();
            let uid = svc.resolve_room_uid(&room.room_id).await.unwrap();
            let (old, _) = svc
                .claim_host_lease(&uid, &room.host_peer_id, "first")
                .await
                .unwrap();
            let (current, _) = svc
                .claim_host_lease(&uid, &room.host_peer_id, "second")
                .await
                .unwrap();
            let key = room_state_key(&uid);
            if missing {
                svc.ephemeral().del(&key).await.unwrap();
            } else {
                svc.ephemeral().set_ex(&key, "broken", 60).await.unwrap();
            }
            assert!(!svc.release_host_lease(&uid, &old).await.unwrap());
            assert_eq!(
                svc.get_host_lease(&uid).await.unwrap(),
                Some(current.clone())
            );
            assert!(svc.release_host_lease(&uid, &current).await.unwrap());
            assert_eq!(svc.get_host_lease(&uid).await.unwrap(), None);
            assert!(!svc.is_reportable_room(&room.room_id).await.unwrap());
        }
    }

    #[tokio::test]
    async fn outstanding_tokens_do_not_bypass_a_freeze_or_cross_invitations() {
        let (svc, _) = service();
        let ip = "198.51.100.6".parse().unwrap();
        let room = new_room(&svc, "198.51.100.1").await.unwrap();
        let request = |id| svc.request_admission(id, ip, "Firefox".into(), "Linux".into());
        assert_eq!(
            request("bad").await.unwrap_err().code,
            ErrorCode::RoomUnavailable
        );
        let first = request(&room.room_id).await.unwrap();
        let second = request(&room.room_id).await.unwrap();
        for n in 1..=3 {
            svc.record_failed_auth_attempt(&room.room_id, format!("192.0.2.{n}").parse().unwrap())
                .await
                .unwrap();
        }
        assert_eq!(
            svc.consume_admission_token(&room.room_id, &first.admission_token, ip)
                .await
                .unwrap_err()
                .code,
            ErrorCode::RoomFrozen
        );
        let rotated = svc
            .rotate_invitation(&room.room_id, &room.host_token)
            .await
            .unwrap();
        assert_eq!(
            svc.consume_admission_token(&rotated.new_room_id, &second.admission_token, ip)
                .await
                .unwrap_err()
                .code,
            ErrorCode::AuthenticationFailed
        );
        let fresh = request(&rotated.new_room_id).await.unwrap();
        assert_eq!(
            svc.consume_admission_token(&rotated.new_room_id, &fresh.admission_token, ip)
                .await
                .unwrap()
                .peer_id,
            fresh.peer_id
        );
    }
}
