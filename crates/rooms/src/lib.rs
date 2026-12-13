use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use chrono::{DateTime, Duration, Utc};
use hmac::{Hmac, KeyInit, Mac};
use iced_common::{
    generate_public_id, generate_random_peer_name, generate_token, is_valid_public_id, ApiError,
    ConnectionMode, ErrorCode, ResourceType, RoomState,
};
use iced_core::{AppConfig, Clock};
use iced_security::{compute_admin_verifier, verify_admin_secret};
use iced_storage::{BanStatus, EphemeralStore, LinkRepository, RateLimiter, StorageError};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use std::net::IpAddr;
use std::sync::Arc;
use subtle::ConstantTimeEq;

pub const ADMISSION_TOKEN_TTL_SECS: u64 = 120;
pub const MAX_FAILED_AUTH_BEFORE_FREEZE: u32 = 3;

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
}

/// Ephemeral room metadata stored in Valkey (NEVER contains PINs, filenames, sizes, or files).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoomRecord {
    pub room_id: String,
    pub host_peer_id: String,
    pub host_token_verifier: Vec<u8>,
    pub state: RoomState,
    pub connection_mode: ConnectionMode,
    #[serde(default)]
    pub explicit_relay_consent: bool,
    pub failed_auth_attempts: u32,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    /// Temporary shorter deadline applied only while Host is disconnected; cleared upon Host reconnect.
    #[serde(default)]
    pub reconnect_deadline: Option<DateTime<Utc>>,
    pub host_connected: bool,
}

/// Single-use admission attempt record consumed when Receiver opens signaling WS.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdmissionRecord {
    pub room_id: String,
    pub peer_id: String,
    pub peer_name: String,
    pub client_ip_hash: String,
    pub browser_family: String,
    pub os_label: String,
}

#[derive(Debug, Clone)]
pub struct AuthFailureReport {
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

    fn build_turn_ice_server(&self) -> Option<IceServerConfig> {
        let raw = self.config.turn_server_url.as_ref()?;
        let urls: Vec<String> = raw
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if urls.is_empty() {
            return None;
        }
        let (username, credential) = if let Some(ref secret) = self.config.turn_shared_secret {
            let expiry = self.clock.now().timestamp() + 3600;
            let tag = &generate_token()[..10];
            let uname = format!("{expiry}:{tag}");
            let mut mac = Hmac::<Sha1>::new_from_slice(secret.expose().as_bytes())
                .expect("HMAC accepts any key size");
            mac.update(uname.as_bytes());
            let cred = BASE64.encode(mac.finalize().into_bytes());
            (Some(uname), Some(cred))
        } else {
            (None, None)
        };
        Some(IceServerConfig {
            urls,
            username,
            credential,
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
        let ip_hash = self.rate_limiter.ip_hash(client_ip);
        self.rate_limiter
            .check_window("room_create_ip", &ip_hash, 20, 60)
            .await?;

        if req.connection_mode == ConnectionMode::SecureRelay && !req.explicit_relay_consent {
            return Err(ApiError::new(
                ErrorCode::PolicyConflict,
                "Secure Relay mode requires explicit user consent and is disabled by default.",
            ));
        }

        let ice_servers =
            self.ice_servers_for_mode(req.connection_mode, req.explicit_relay_consent)?;
        let ttl = req
            .ttl_seconds
            .unwrap_or(self.config.max_room_lifetime_secs)
            .clamp(300, self.config.max_room_lifetime_secs);

        let room_id = self.allocate_unique_room_id().await?;
        let host_token = generate_token();
        let host_peer_id = format!("host-{}", &generate_token()[..12]);
        let verifier =
            compute_admin_verifier(&self.config.admin_verifier_pepper, &room_id, &host_token);

        let now = self.clock.now();
        let expires_at = now + Duration::seconds(ttl as i64);

        let rec = RoomRecord {
            room_id: room_id.clone(),
            host_peer_id: host_peer_id.clone(),
            host_token_verifier: verifier.to_vec(),
            state: RoomState::WaitingForPeers,
            connection_mode: req.connection_mode,
            explicit_relay_consent: req.explicit_relay_consent,
            failed_auth_attempts: 0,
            created_at: now,
            expires_at,
            reconnect_deadline: None,
            host_connected: false,
        };

        self.save_room(&rec).await?;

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

    /// Issue a single-use admission attempt token for a Receiver.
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

        let ip_hash = self.rate_limiter.ip_hash(client_ip);
        self.rate_limiter
            .check_window("room_admit_global", "global", 600, 60)
            .await?;
        self.rate_limiter
            .check_window("room_admit_ip", &ip_hash, 12, 60)
            .await?;
        self.rate_limiter
            .check_window("room_admit_room", room_id, 30, 60)
            .await?;

        let room = self.load_active_room(room_id).await?;
        if room.state == RoomState::Frozen {
            return Err(ApiError::room_frozen());
        }
        if matches!(room.state, RoomState::Closed | RoomState::Expired) {
            return Err(ApiError::new(
                ErrorCode::RoomUnavailable,
                "This file room is closed or expired.",
            ));
        }

        let admission_token = generate_token();
        let peer_id = format!("peer-{}", &generate_token()[..12]);
        let peer_name = generate_random_peer_name();

        let rec = AdmissionRecord {
            room_id: room.room_id.clone(),
            peer_id: peer_id.clone(),
            peer_name: peer_name.clone(),
            client_ip_hash: ip_hash,
            browser_family,
            os_label,
        };
        let key = format!("room:admit:{admission_token}");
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
        })
    }

    /// Atomically consume a single-use admission token when Receiver connects to WebSocket signaling.
    /// Verifies that the connecting IP matches the IP that requested the admission token.
    pub async fn consume_admission_token(
        &self,
        expected_room_id: &str,
        admission_token: &str,
        connecting_ip: IpAddr,
    ) -> Result<AdmissionRecord, ApiError> {
        let key = format!("room:admit:{admission_token}");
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
        let room = self.load_active_room(expected_room_id).await?;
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
        if !verify_admin_secret(
            &self.config.admin_verifier_pepper,
            room_id,
            host_token,
            &room.host_token_verifier,
        ) {
            return Err(ApiError::new(
                ErrorCode::Unauthorized,
                "Invalid host authorization capability token.",
            ));
        }
        Ok(room)
    }

    /// Record a failed authentication handshake (wrong PIN, invalid key confirmation, expired handshake).
    /// After 3 failures:
    /// 1. Freezes new connections to the room (`RoomState::Frozen`).
    /// 2. Temporarily bans the offending IP in `room_auth`.
    /// 3. Caller notifies Host and already-authorized peers (without terminating active transfers).
    pub async fn record_failed_auth_attempt(
        &self,
        room_id: &str,
        peer_ip: IpAddr,
    ) -> Result<AuthFailureReport, ApiError> {
        let strike = self
            .rate_limiter
            .record_auth_failure("room_auth", peer_ip, Some(room_id))
            .await?;

        let mut room = self.load_active_room(room_id).await?;
        room.failed_auth_attempts = room.failed_auth_attempts.saturating_add(1);

        let froze = room.failed_auth_attempts >= MAX_FAILED_AUTH_BEFORE_FREEZE;
        if froze {
            room.state = RoomState::Frozen;
        }
        self.save_room(&room).await?;

        Ok(AuthFailureReport {
            room_frozen: froze,
            failed_attempts: room.failed_auth_attempts,
            ip_banned_secs: strike.ban_duration_secs,
        })
    }

    /// Unlock a frozen room (Host only). Explicitly preserves the offending IP's active ban!
    pub async fn unlock_room(
        &self,
        room_id: &str,
        host_token: &str,
    ) -> Result<RoomRecord, ApiError> {
        let mut room = self.verify_host(room_id, host_token).await?;
        room.state = RoomState::WaitingForPeers;
        room.failed_auth_attempts = 0;
        self.save_room(&room).await?;
        Ok(room)
    }

    /// Rotate the room's public 7-char invitation ID (Host only), revoking the old link for new joins.
    pub async fn rotate_invitation(
        &self,
        room_id: &str,
        host_token: &str,
    ) -> Result<RotateInvitationResponse, ApiError> {
        let mut room = self.verify_host(room_id, host_token).await?;
        let new_room_id = self.allocate_unique_room_id().await?;

        // Recompute host verifier bound to the new room ID while keeping the same host_token
        let new_verifier =
            compute_admin_verifier(&self.config.admin_verifier_pepper, &new_room_id, host_token);

        let old_key = format!("room:state:{room_id}");
        let _ = self.ephemeral.del(&old_key).await;

        room.room_id = new_room_id.clone();
        room.host_token_verifier = new_verifier.to_vec();
        room.state = RoomState::WaitingForPeers;
        room.failed_auth_attempts = 0;
        self.save_room(&room).await?;

        Ok(RotateInvitationResponse {
            old_room_id: room_id.to_string(),
            new_share_url: format!("{}/f#{new_room_id}", self.config.public_base_url),
            new_room_id,
        })
    }

    /// Immediately destroy room state and credentials (Host only).
    pub async fn close_room(&self, room_id: &str, host_token: &str) -> Result<(), ApiError> {
        let _ = self.verify_host(room_id, host_token).await?;
        let key = format!("room:state:{room_id}");
        let _ = self.ephemeral.del(&key).await;
        Ok(())
    }

    /// Check whether a room is currently active and reportable (never leaks secrets or alters state).
    pub async fn is_reportable_room(&self, room_id: &str) -> Result<bool, ApiError> {
        match self.load_active_room(room_id).await {
            Ok(_) => Ok(true),
            Err(e) if e.code == ErrorCode::RoomUnavailable => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Re-issue fresh short-lived HMAC TURN/STUN credentials for an authenticated Host
    /// (e.g. after tab restore when credentials were stripped from sessionStorage, or near expiry).
    pub async fn refresh_host_ice(
        &self,
        room_id: &str,
        host_token: &str,
    ) -> Result<Vec<IceServerConfig>, ApiError> {
        let room = self.verify_host(room_id, host_token).await?;
        self.ice_servers_for_mode(room.connection_mode, room.explicit_relay_consent)
    }

    pub async fn set_host_connected(&self, room_id: &str, connected: bool) {
        if let Ok(mut room) = self.load_active_room(room_id).await {
            room.host_connected = connected;
            if connected {
                // Restore full original room lifetime upon successful Host reconnection!
                room.reconnect_deadline = None;
            } else {
                // Apply temporary reconnect deadline without mutating original `expires_at`
                let now = self.clock.now();
                let deadline =
                    now + Duration::seconds(self.config.room_host_reconnect_timeout_secs as i64);
                room.reconnect_deadline = Some(deadline.min(room.expires_at));
            }
            let _ = self.save_room(&room).await;
        }
    }

    pub async fn load_active_room(&self, room_id: &str) -> Result<RoomRecord, ApiError> {
        let key = format!("room:state:{room_id}");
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
        let effective_exp = room
            .reconnect_deadline
            .map(|d| d.min(room.expires_at))
            .unwrap_or(room.expires_at);
        if effective_exp <= self.clock.now() {
            let _ = self.ephemeral.del(&key).await;
            return Err(ApiError::new(
                ErrorCode::RoomUnavailable,
                "This file room has expired.",
            ));
        }
        Ok(room)
    }

    async fn save_room(&self, room: &RoomRecord) -> Result<(), ApiError> {
        let effective_exp = room
            .reconnect_deadline
            .map(|d| d.min(room.expires_at))
            .unwrap_or(room.expires_at);
        let remaining = (effective_exp - self.clock.now()).num_seconds().max(1) as u64;
        let key = format!("room:state:{}", room.room_id);
        let raw = serde_json::to_string(room)
            .map_err(|_| ApiError::new(ErrorCode::InternalError, "Room encode failed."))?;
        self.ephemeral
            .set_ex(&key, &raw, remaining)
            .await
            .map_err(|_| ApiError::new(ErrorCode::ServiceUnavailable, "Room store unavailable."))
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

        // Rotate invitation invalidates old room ID
        let rotated = svc
            .rotate_invitation(&lan_room.room_id, &lan_room.host_token)
            .await
            .unwrap();
        assert_ne!(rotated.new_room_id, lan_room.room_id);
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
}
