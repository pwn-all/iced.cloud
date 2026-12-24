use crate::handshake::{PeerRole, PROTOCOL_VERSION};
use chacha20poly1305::{AeadInOut, KeyInit, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha384;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const HEADER_LEN: usize = 26;
const TAG_LEN: usize = 16;
pub const FLAG_FINAL_CHUNK: u16 = 0x0001;
const REKEY_SEQUENCE_THRESHOLD: u64 = 1 << 24;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum FrameType {
    Manifest = 0x01,
    Control = 0x02,
    FileChunk = 0x03,
    FileComplete = 0x04,
    Rekey = 0x05,
}

impl TryFrom<u8> for FrameType {
    type Error = SessionError;

    fn try_from(v: u8) -> Result<Self, Self::Error> {
        match v {
            0x01 => Ok(Self::Manifest),
            0x02 => Ok(Self::Control),
            0x03 => Ok(Self::FileChunk),
            0x04 => Ok(Self::FileComplete),
            0x05 => Ok(Self::Rekey),
            _ => Err(SessionError::MalformedFrame),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Direction {
    HostToReceiver = 0x01,
    ReceiverToHost = 0x02,
}

impl TryFrom<u8> for Direction {
    type Error = SessionError;

    fn try_from(v: u8) -> Result<Self, Self::Error> {
        match v {
            0x01 => Ok(Self::HostToReceiver),
            0x02 => Ok(Self::ReceiverToHost),
            _ => Err(SessionError::MalformedFrame),
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SessionError {
    #[error("frame too short or malformed header")]
    MalformedFrame,
    #[error("protocol version mismatch in frame header")]
    VersionMismatch,
    #[error("unexpected frame direction (possible reflection attack)")]
    DirectionMismatch,
    #[error("sequence number mismatch or replay detected (expected {expected}, got {got})")]
    ReplayOrOutOfOrder { expected: u64, got: u64 },
    #[error("sequence counter exhausted; rekey required")]
    SequenceExhausted,
    #[error("AEAD encryption failed")]
    EncryptFailed,
    #[error("AEAD authentication tag mismatch — transfer aborted")]
    AuthenticationFailed,
    #[error("rekey derivation failed")]
    RekeyFailed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub protocol_version: u16,
    pub frame_type: FrameType,
    pub direction: Direction,
    pub file_id: u32,
    pub seq: u64,
    pub chunk_index: u64,
    pub flags: u16,
}

impl FrameHeader {
    pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut b = [0u8; HEADER_LEN];
        b[0..2].copy_from_slice(&self.protocol_version.to_be_bytes());
        b[2] = self.frame_type as u8;
        b[3] = self.direction as u8;
        b[4..8].copy_from_slice(&self.file_id.to_be_bytes());
        b[8..16].copy_from_slice(&self.seq.to_be_bytes());
        b[16..24].copy_from_slice(&self.chunk_index.to_be_bytes());
        b[24..26].copy_from_slice(&self.flags.to_be_bytes());
        b
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, SessionError> {
        if b.len() < HEADER_LEN {
            return Err(SessionError::MalformedFrame);
        }
        let protocol_version = u16::from_be_bytes([b[0], b[1]]);
        if protocol_version != PROTOCOL_VERSION {
            return Err(SessionError::VersionMismatch);
        }
        let frame_type = FrameType::try_from(b[2])?;
        let direction = Direction::try_from(b[3])?;
        let file_id = u32::from_be_bytes([b[4], b[5], b[6], b[7]]);
        let seq = u64::from_be_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
        let chunk_index =
            u64::from_be_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]);
        let flags = u16::from_be_bytes([b[24], b[25]]);
        Ok(Self {
            protocol_version,
            frame_type,
            direction,
            file_id,
            seq,
            chunk_index,
            flags,
        })
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct SessionKeys {
    pub session_id: [u8; 16],
    #[zeroize(skip)]
    pub sas_code: String,
    pub k_h2r_control: [u8; 32],
    pub k_r2h_control: [u8; 32],
    pub k_h2r_data: [u8; 32],
    pub k_r2h_data: [u8; 32],
    pub salt_h2r_control: [u8; 12],
    pub salt_r2h_control: [u8; 12],
    pub salt_h2r_data: [u8; 12],
    pub salt_r2h_data: [u8; 12],
    pub rekey_secret: [u8; 48],
    pub lane_root: [u8; 48],
}

/// Authenticated, post-quantum-hybrid-derived transfer session.
/// Enforces:
/// - Direction-separated keys (Host->Receiver vs Receiver->Host)
/// - Purpose-separated keys (Control/Manifest vs File Data)
/// - Strictly monotonic sequence numbers & non-repeating 24-byte XChaCha20 nonces
/// - Structured AAD binding session_id + frame header
/// - Immediate abort on any Poly1305 tag mismatch
/// - Epoch-based forward-secure rekeying
pub struct TransferSession {
    role: PeerRole,
    keys: SessionKeys,
    rekey_secret_h2r: [u8; 48],
    rekey_secret_r2h: [u8; 48],
    h2r_rekey_epoch: u32,
    r2h_rekey_epoch: u32,
    tx_control_seq: u64,
    rx_control_seq: u64,
    tx_data_seq: u64,
    rx_data_seq: u64,
    derived_lane_max_incarnation: [u32; 9],
}

impl Drop for TransferSession {
    fn drop(&mut self) {
        self.rekey_secret_h2r.zeroize();
        self.rekey_secret_r2h.zeroize();
    }
}

impl TransferSession {
    pub(crate) fn new(role: PeerRole, mut keys: SessionKeys) -> Self {
        // Split initial rekey_secret into two cryptographically independent directional chains
        // so Host->Receiver and Receiver->Host can ratchet independently without race conditions.
        let hk = Hkdf::<Sha384>::new(Some(&keys.session_id), &keys.rekey_secret);
        let mut rekey_secret_h2r = [0u8; 48];
        let mut rekey_secret_r2h = [0u8; 48];
        let _ = hk.expand(b"iced.cloud/v1/rekey/init/h2r", &mut rekey_secret_h2r);
        let _ = hk.expand(b"iced.cloud/v1/rekey/init/r2h", &mut rekey_secret_r2h);
        keys.rekey_secret.zeroize();

        Self {
            role,
            keys,
            rekey_secret_h2r,
            rekey_secret_r2h,
            h2r_rekey_epoch: 0,
            r2h_rekey_epoch: 0,
            tx_control_seq: 0,
            rx_control_seq: 0,
            tx_data_seq: 0,
            rx_data_seq: 0,
            derived_lane_max_incarnation: [0u32; 9],
        }
    }

    pub fn role(&self) -> PeerRole {
        self.role
    }

    pub fn session_id_hex(&self) -> String {
        hex::encode(self.keys.session_id)
    }

    pub fn sas_code(&self) -> &str {
        &self.keys.sas_code
    }

    pub fn rekey_epoch(&self) -> u32 {
        self.epoch_for_direction(self.tx_direction())
    }

    pub fn rx_rekey_epoch(&self) -> u32 {
        self.epoch_for_direction(self.expected_rx_direction())
    }

    pub fn tx_data_seq(&self) -> u64 {
        self.tx_data_seq
    }

    pub fn tx_control_seq(&self) -> u64 {
        self.tx_control_seq
    }

    fn epoch_for_direction(&self, dir: Direction) -> u32 {
        match dir {
            Direction::HostToReceiver => self.h2r_rekey_epoch,
            Direction::ReceiverToHost => self.r2h_rekey_epoch,
        }
    }

    pub fn rekey_threshold() -> u64 {
        REKEY_SEQUENCE_THRESHOLD
    }

    fn is_data_frame(ft: FrameType) -> bool {
        matches!(ft, FrameType::FileChunk | FrameType::FileComplete)
    }

    fn tx_direction(&self) -> Direction {
        match self.role {
            PeerRole::Host => Direction::HostToReceiver,
            PeerRole::Receiver => Direction::ReceiverToHost,
        }
    }

    fn expected_rx_direction(&self) -> Direction {
        match self.role {
            PeerRole::Host => Direction::ReceiverToHost,
            PeerRole::Receiver => Direction::HostToReceiver,
        }
    }

    fn select_key_and_salt(&self, dir: Direction, is_data: bool) -> (&[u8; 32], &[u8; 12]) {
        match (dir, is_data) {
            (Direction::HostToReceiver, false) => {
                (&self.keys.k_h2r_control, &self.keys.salt_h2r_control)
            }
            (Direction::ReceiverToHost, false) => {
                (&self.keys.k_r2h_control, &self.keys.salt_r2h_control)
            }
            (Direction::HostToReceiver, true) => (&self.keys.k_h2r_data, &self.keys.salt_h2r_data),
            (Direction::ReceiverToHost, true) => (&self.keys.k_r2h_data, &self.keys.salt_r2h_data),
        }
    }

    fn build_nonce(salt: &[u8; 12], epoch: u32, seq: u64) -> [u8; 24] {
        let mut n = [0u8; 24];
        n[0..12].copy_from_slice(salt);
        n[12..16].copy_from_slice(&epoch.to_be_bytes());
        n[16..24].copy_from_slice(&seq.to_be_bytes());
        n
    }

    fn build_aad(&self, header_bytes: &[u8; HEADER_LEN]) -> [u8; 16 + HEADER_LEN] {
        let mut aad = [0u8; 16 + HEADER_LEN];
        aad[0..16].copy_from_slice(&self.keys.session_id);
        aad[16..].copy_from_slice(header_bytes);
        aad
    }

    /// Encrypt a non-rekey frame (Manifest, Control, FileChunk, or FileComplete) into wire bytes.
    /// `FrameType::Rekey` MUST be created via `seal_rekey_and_ratchet()` so both sides ratchet atomically.
    pub fn seal_frame(
        &mut self,
        frame_type: FrameType,
        file_id: u32,
        chunk_index: u64,
        flags: u16,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, SessionError> {
        if frame_type == FrameType::Rekey {
            return Err(SessionError::RekeyFailed);
        }
        self.seal_frame_internal(frame_type, file_id, chunk_index, flags, plaintext)
    }

    fn seal_frame_internal(
        &mut self,
        frame_type: FrameType,
        file_id: u32,
        chunk_index: u64,
        flags: u16,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, SessionError> {
        let is_data = Self::is_data_frame(frame_type);
        let seq_counter = if is_data {
            &mut self.tx_data_seq
        } else {
            &mut self.tx_control_seq
        };
        if *seq_counter >= REKEY_SEQUENCE_THRESHOLD {
            return Err(SessionError::SequenceExhausted);
        }
        *seq_counter += 1;
        let seq = *seq_counter;

        let dir = self.tx_direction();
        let header = FrameHeader {
            protocol_version: PROTOCOL_VERSION,
            frame_type,
            direction: dir,
            file_id,
            seq,
            chunk_index,
            flags,
        };
        let header_bytes = header.to_bytes();
        let aad = self.build_aad(&header_bytes);
        let (key, salt) = self.select_key_and_salt(dir, is_data);
        let nonce_bytes = Self::build_nonce(salt, self.epoch_for_direction(dir), seq);

        let cipher = XChaCha20Poly1305::new(key.into());
        // Seal directly in the final allocation, leaving room for the trailing Poly1305 tag.
        let mut wire = Vec::with_capacity(HEADER_LEN + plaintext.len() + TAG_LEN);
        wire.extend_from_slice(&header_bytes);
        wire.extend_from_slice(plaintext);
        let tag = cipher
            .encrypt_inout_detached(
                &XNonce::from(nonce_bytes),
                &aad,
                (&mut wire[HEADER_LEN..]).into(),
            )
            .map_err(|_| SessionError::EncryptFailed)?;
        wire.extend_from_slice(&tag);
        Ok(wire)
    }

    /// Verify header, direction, monotonic sequence, AAD, and Poly1305 tag, returning decrypted payload.
    pub fn open_frame(&mut self, wire: &[u8]) -> Result<(FrameHeader, Vec<u8>), SessionError> {
        self.open_frame_with_prefix(wire, &[])
    }

    /// Open a frame into a single buffer containing a caller-provided prefix followed by
    /// the plaintext. The prefix is local output space and is never part of the wire format.
    pub fn open_frame_with_prefix(
        &mut self,
        wire: &[u8],
        prefix: &[u8],
    ) -> Result<(FrameHeader, Vec<u8>), SessionError> {
        let header = FrameHeader::from_bytes(wire)?;
        if header.direction != self.expected_rx_direction() {
            return Err(SessionError::DirectionMismatch);
        }

        let is_data = Self::is_data_frame(header.frame_type);
        let expected_seq = if is_data {
            self.rx_data_seq + 1
        } else {
            self.rx_control_seq + 1
        };

        if header.seq != expected_seq {
            return Err(SessionError::ReplayOrOutOfOrder {
                expected: expected_seq,
                got: header.seq,
            });
        }

        let header_bytes: [u8; HEADER_LEN] = wire[..HEADER_LEN]
            .try_into()
            .map_err(|_| SessionError::MalformedFrame)?;
        let aad = self.build_aad(&header_bytes);
        let (key, salt) = self.select_key_and_salt(header.direction, is_data);
        let nonce_bytes =
            Self::build_nonce(salt, self.epoch_for_direction(header.direction), header.seq);

        let cipher = XChaCha20Poly1305::new(key.into());
        let (ciphertext, tag) = wire[HEADER_LEN..]
            .split_last_chunk::<TAG_LEN>()
            .ok_or(SessionError::AuthenticationFailed)?;
        let mut out = Vec::with_capacity(prefix.len() + ciphertext.len());
        out.extend_from_slice(prefix);
        out.extend_from_slice(ciphertext);
        cipher
            .decrypt_inout_detached(
                &XNonce::from(nonce_bytes),
                &aad,
                (&mut out[prefix.len()..]).into(),
                tag.into(),
            )
            .map_err(|_| SessionError::AuthenticationFailed)?;

        // Advance sequence counter ONLY after AEAD verification succeeds
        if is_data {
            self.rx_data_seq = expected_seq;
        } else {
            self.rx_control_seq = expected_seq;
        }

        // Atomically ratchet ONLY the sender's incoming direction when an authenticated Rekey frame arrives.
        // Reverse-direction traffic (e.g., receiver credits) remains unaffected on its own epoch!
        if header.frame_type == FrameType::Rekey {
            let expected_next = self
                .epoch_for_direction(header.direction)
                .checked_add(1)
                .ok_or(SessionError::RekeyFailed)?;
            let got_epoch = <[u8; 4]>::try_from(&out[prefix.len()..])
                .map(u32::from_be_bytes)
                .map_err(|_| SessionError::RekeyFailed)?;
            if got_epoch != expected_next {
                return Err(SessionError::RekeyFailed);
            }
            self.ratchet_direction(header.direction, false)?;
        }

        Ok((header, out))
    }

    /// Seal an authenticated `FrameType::Rekey` control frame under the current TX epoch
    /// and immediately ratchet ONLY the outgoing direction to the next epoch.
    /// In-flight frames from the remote peer in the opposite direction remain decryptable.
    pub fn seal_rekey_and_ratchet(&mut self) -> Result<(Vec<u8>, u32), SessionError> {
        let tx_dir = self.tx_direction();
        let next_epoch = self
            .epoch_for_direction(tx_dir)
            .checked_add(1)
            .ok_or(SessionError::RekeyFailed)?;
        let wire =
            self.seal_frame_internal(FrameType::Rekey, 0, 0, 0, &next_epoch.to_be_bytes())?;
        let epoch = self.ratchet_direction(tx_dir, true)?;
        Ok((wire, epoch))
    }

    /// Internal directional epoch key ratchet invoked strictly at authenticated `FrameType::Rekey` boundaries.
    fn ratchet_direction(&mut self, dir: Direction, is_tx: bool) -> Result<u32, SessionError> {
        let next_epoch = self
            .epoch_for_direction(dir)
            .checked_add(1)
            .ok_or(SessionError::RekeyFailed)?;
        let current_secret = match dir {
            Direction::HostToReceiver => &self.rekey_secret_h2r,
            Direction::ReceiverToHost => &self.rekey_secret_r2h,
        };
        let hk = Hkdf::<Sha384>::new(Some(&self.keys.session_id), current_secret);
        let epoch_be = next_epoch.to_be_bytes();

        let expand = |label: &[u8], out: &mut [u8]| -> Result<(), SessionError> {
            let mut info = Vec::with_capacity(label.len() + 4);
            info.extend_from_slice(label);
            info.extend_from_slice(&epoch_be);
            hk.expand(&info, out).map_err(|_| SessionError::RekeyFailed)
        };

        let mut new_rekey = [0u8; 48];
        match dir {
            Direction::HostToReceiver => {
                expand(
                    b"iced.cloud/v1/rekey/h2r/control",
                    &mut self.keys.k_h2r_control,
                )?;
                expand(b"iced.cloud/v1/rekey/h2r/data", &mut self.keys.k_h2r_data)?;
                expand(
                    b"iced.cloud/v1/rekey/salt/h2r/control",
                    &mut self.keys.salt_h2r_control,
                )?;
                expand(
                    b"iced.cloud/v1/rekey/salt/h2r/data",
                    &mut self.keys.salt_h2r_data,
                )?;
                expand(b"iced.cloud/v1/rekey/next/h2r", &mut new_rekey)?;
                self.rekey_secret_h2r.zeroize();
                self.rekey_secret_h2r = new_rekey;
                self.h2r_rekey_epoch = next_epoch;
            }
            Direction::ReceiverToHost => {
                expand(
                    b"iced.cloud/v1/rekey/r2h/control",
                    &mut self.keys.k_r2h_control,
                )?;
                expand(b"iced.cloud/v1/rekey/r2h/data", &mut self.keys.k_r2h_data)?;
                expand(
                    b"iced.cloud/v1/rekey/salt/r2h/control",
                    &mut self.keys.salt_r2h_control,
                )?;
                expand(
                    b"iced.cloud/v1/rekey/salt/r2h/data",
                    &mut self.keys.salt_r2h_data,
                )?;
                expand(b"iced.cloud/v1/rekey/next/r2h", &mut new_rekey)?;
                self.rekey_secret_r2h.zeroize();
                self.rekey_secret_r2h = new_rekey;
                self.r2h_rekey_epoch = next_epoch;
            }
        }

        if is_tx {
            self.tx_control_seq = 0;
            self.tx_data_seq = 0;
        } else {
            self.rx_control_seq = 0;
            self.rx_data_seq = 0;
        }
        Ok(next_epoch)
    }

    /// Derive a cryptographically independent parallel lane session (`lane_id >= 1`, strictly monotonic `incarnation >= 1`)
    /// from the authenticated hybrid PQ `lane_root` via HKDF-SHA384.
    /// Enforces strictly increasing incarnation per lane on this parent session to prevent key/nonce reuse.
    pub fn derive_lane(
        &mut self,
        lane_id: u16,
        incarnation: u32,
    ) -> Result<TransferSession, SessionError> {
        if lane_id == 0 || lane_id > 8 || incarnation == 0 {
            return Err(SessionError::RekeyFailed);
        }
        // Reject derivation from an already-derived child lane (whose lane_root is zeroed)
        if self.keys.lane_root.iter().all(|&b| b == 0) {
            return Err(SessionError::RekeyFailed);
        }
        // Strictly enforce monotonic, non-reusable incarnation per lane_id under this parent session
        let slot = &mut self.derived_lane_max_incarnation[lane_id as usize];
        if incarnation <= *slot {
            return Err(SessionError::RekeyFailed);
        }
        *slot = incarnation;
        let hk = Hkdf::<Sha384>::new(Some(&self.keys.session_id), &self.keys.lane_root);
        let lane_be = lane_id.to_be_bytes();
        let inc_be = incarnation.to_be_bytes();

        let expand = |label: &[u8], out: &mut [u8]| -> Result<(), SessionError> {
            let mut info = Vec::with_capacity(label.len() + 6);
            info.extend_from_slice(label);
            info.extend_from_slice(&lane_be);
            info.extend_from_slice(&inc_be);
            hk.expand(&info, out).map_err(|_| SessionError::RekeyFailed)
        };

        let mut lane_session_id = [0u8; 16];
        let mut k_h2r_control = [0u8; 32];
        let mut k_r2h_control = [0u8; 32];
        let mut k_h2r_data = [0u8; 32];
        let mut k_r2h_data = [0u8; 32];
        let mut salt_h2r_control = [0u8; 12];
        let mut salt_r2h_control = [0u8; 12];
        let mut salt_h2r_data = [0u8; 12];
        let mut salt_r2h_data = [0u8; 12];
        let mut rekey_secret = [0u8; 48];

        expand(b"iced.cloud/v1/lane/session-id", &mut lane_session_id)?;
        expand(b"iced.cloud/v1/lane/h2r/control", &mut k_h2r_control)?;
        expand(b"iced.cloud/v1/lane/r2h/control", &mut k_r2h_control)?;
        expand(b"iced.cloud/v1/lane/h2r/data", &mut k_h2r_data)?;
        expand(b"iced.cloud/v1/lane/r2h/data", &mut k_r2h_data)?;
        expand(
            b"iced.cloud/v1/lane/salt/h2r/control",
            &mut salt_h2r_control,
        )?;
        expand(
            b"iced.cloud/v1/lane/salt/r2h/control",
            &mut salt_r2h_control,
        )?;
        expand(b"iced.cloud/v1/lane/salt/h2r/data", &mut salt_h2r_data)?;
        expand(b"iced.cloud/v1/lane/salt/r2h/data", &mut salt_r2h_data)?;
        expand(b"iced.cloud/v1/lane/rekey", &mut rekey_secret)?;

        Ok(TransferSession::new(
            self.role,
            SessionKeys {
                session_id: lane_session_id,
                sas_code: self.keys.sas_code.clone(),
                k_h2r_control,
                k_r2h_control,
                k_h2r_data,
                k_r2h_data,
                salt_h2r_control,
                salt_r2h_control,
                salt_h2r_data,
                salt_r2h_data,
                rekey_secret,
                lane_root: [0u8; 48],
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    use crate::handshake::*;
    use crate::manifest::*;
    use crate::session::*;
    use crate::CryptoError;

    fn run_handshake(
        host_pin: &str,
        recv_pin: &str,
        host_ctx: HandshakeContext,
        recv_ctx: HandshakeContext,
    ) -> Result<(TransferSession, TransferSession), CryptoError> {
        let (r_hs, m1) = ReceiverHandshake::start(recv_ctx, recv_pin);
        let (h_hs, m2) = HostHandshake::respond(host_ctx, host_pin, &m1)?;
        let (m3, r_sess) = r_hs.finish(&m2)?;
        let h_sess = h_hs.finish(&m3)?;
        Ok((h_sess, r_sess))
    }

    fn sample_ctx() -> HandshakeContext {
        HandshakeContext {
            room_id: "p4Xn8Ws".into(),
            host_peer_id: "host-peer-01".into(),
            receiver_peer_id: "recv-peer-99".into(),
        }
    }

    /// `Hkdf` and `Hmac` keep two hash states that yield the same keys as the secret itself. This
    /// does not compile without the `zeroize` feature of `sha2`.
    #[test]
    fn hash_states_are_wiped_when_they_are_dropped() {
        fn wiped<T: zeroize::ZeroizeOnDrop>() {}
        wiped::<sha2::Sha384>();
    }

    #[test]
    fn hybrid_pq_handshake_sas_and_transfer_roundtrip() {
        let ctx = sample_ctx();
        let (mut host, mut recv) =
            run_handshake("847291", "847291", ctx.clone(), ctx).expect("handshake must succeed");

        assert_eq!(host.session_id_hex(), recv.session_id_hex());
        assert_eq!(host.sas_code(), recv.sas_code());

        // Manifest encryption & validation
        let manifest = FileManifest {
            protocol_version: PROTOCOL_VERSION,
            total_files: 1,
            total_bytes: 11,
            entries: vec![ManifestEntry {
                file_id: 1,
                relative_path: "reports/ice.txt".into(),
                size: 11,
                mime_type: Some("text/plain".into()),
                sha256_hex: None,
            }],
        };
        let m_bytes = serde_json::to_vec(&manifest).unwrap();
        let m_wire = host
            .seal_frame(FrameType::Manifest, 0, 0, 0, &m_bytes)
            .unwrap();
        let (m_hdr, m_pt) = recv.open_frame(&m_wire).unwrap();
        assert_eq!(m_hdr.frame_type, FrameType::Manifest);
        let decoded: FileManifest = serde_json::from_slice(&m_pt).unwrap();
        decoded.validate().unwrap();

        // Data chunk encryption
        let chunk_wire = host
            .seal_frame(FrameType::FileChunk, 1, 0, FLAG_FINAL_CHUNK, b"hello frost")
            .unwrap();
        let (c_hdr, c_pt) = recv.open_frame(&chunk_wire).unwrap();
        assert_eq!(c_hdr.file_id, 1);
        assert_eq!(c_hdr.flags, FLAG_FINAL_CHUNK);
        assert_eq!(c_pt, b"hello frost");
    }

    #[test]
    fn in_place_frames_match_allocating_aead_and_reject_truncated_tags() {
        use chacha20poly1305::aead::{Aead, Payload};

        let ctx = sample_ctx();
        let (mut host, mut recv) = run_handshake("847291", "847291", ctx.clone(), ctx).unwrap();
        for (i, len) in [0, 1, 63, 64, 65, 64 * 1024].into_iter().enumerate() {
            let plaintext = vec![0x5a; len];
            let wire = host
                .seal_frame(FrameType::FileChunk, 7, i as u64, 0, &plaintext)
                .unwrap();
            let header = FrameHeader {
                protocol_version: PROTOCOL_VERSION,
                frame_type: FrameType::FileChunk,
                direction: Direction::HostToReceiver,
                file_id: 7,
                seq: i as u64 + 1,
                chunk_index: i as u64,
                flags: 0,
            };
            let aad = host.build_aad(&header.to_bytes());
            let nonce = TransferSession::build_nonce(&host.keys.salt_h2r_data, 0, header.seq);
            let expected = XChaCha20Poly1305::new((&host.keys.k_h2r_data).into())
                .encrypt(
                    &XNonce::from(nonce),
                    Payload {
                        msg: &plaintext,
                        aad: &aad,
                    },
                )
                .unwrap();
            assert_eq!(wire[..HEADER_LEN], header.to_bytes());
            assert_eq!(wire[HEADER_LEN..], expected);
            assert_eq!(
                recv.open_frame(&wire[..HEADER_LEN + TAG_LEN - 1]),
                Err(SessionError::AuthenticationFailed)
            );
            assert_eq!(recv.open_frame(&wire).unwrap(), (header, plaintext));
        }
    }

    #[test]
    fn wrong_pin_rejected() {
        let ctx = sample_ctx();
        let res = run_handshake("847291", "999111", ctx.clone(), ctx);
        assert!(matches!(res, Err(CryptoError::KeyConfirmationFailed)));
    }

    #[test]
    fn transcript_room_id_and_peer_role_mismatch_rejected() {
        let ctx_host = sample_ctx();
        let mut ctx_recv = sample_ctx();
        ctx_recv.room_id = "ahJ2bG3".into(); // Different room ID!
        let res = run_handshake("847291", "847291", ctx_host, ctx_recv);
        assert!(matches!(res, Err(CryptoError::KeyConfirmationFailed)));
    }

    #[test]
    fn downgrade_and_version_mismatch_rejected() {
        let ctx = sample_ctx();
        let (_r_hs, mut m1) = ReceiverHandshake::start(ctx.clone(), "847291");
        m1.suite_id = 0x0000; // Classical downgrade attempt
        assert!(matches!(
            HostHandshake::respond(ctx.clone(), "847291", &m1),
            Err(CryptoError::SuiteMismatch { .. })
        ));

        let (_r_hs2, mut m1_v) = ReceiverHandshake::start(ctx.clone(), "847291");
        m1_v.protocol_version = 99;
        assert!(matches!(
            HostHandshake::respond(ctx, "847291", &m1_v),
            Err(CryptoError::ProtocolVersionMismatch { .. })
        ));
    }

    #[test]
    fn mitm_ciphertext_tampering_rejected() {
        let ctx = sample_ctx();
        let (r_hs, m1) = ReceiverHandshake::start(ctx.clone(), "847291");
        let (_h_hs, mut m2) = HostHandshake::respond(ctx, "847291", &m1).unwrap();
        // Tamper ML-KEM-768 ciphertext in transit (MITM)
        m2.mlkem768_ciphertext[0] ^= 0xFF;
        assert!(matches!(
            r_hs.finish(&m2),
            Err(CryptoError::KeyConfirmationFailed)
        ));
    }

    #[test]
    fn invalid_client_confirm_rejected() {
        let ctx = sample_ctx();
        let (r_hs, m1) = ReceiverHandshake::start(ctx.clone(), "847291");
        let (h_hs, m2) = HostHandshake::respond(ctx, "847291", &m1).unwrap();
        let (mut m3, _r_sess) = r_hs.finish(&m2).unwrap();
        m3.receiver_confirm[0] ^= 0x01;
        assert!(matches!(
            h_hs.finish(&m3),
            Err(CryptoError::KeyConfirmationFailed)
        ));
    }

    #[test]
    fn modified_ciphertext_replay_reflection_and_rekey() {
        let ctx = sample_ctx();
        let (mut host, mut recv) = run_handshake("847291", "847291", ctx.clone(), ctx).unwrap();

        let wire1 = host
            .seal_frame(FrameType::FileChunk, 1, 0, 0, b"chunk-0")
            .unwrap();

        // Reflection attack (feeding host's own frame back to host) rejected
        assert!(matches!(
            host.open_frame(&wire1),
            Err(SessionError::DirectionMismatch)
        ));

        // Modified ciphertext rejected
        let mut tampered = wire1.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xAA;
        assert!(matches!(
            recv.open_frame(&tampered),
            Err(SessionError::AuthenticationFailed)
        ));

        // Modified header AAD rejected
        let mut tampered_hdr = wire1.clone();
        tampered_hdr[5] ^= 0x01; // file_id altered
        assert!(matches!(
            recv.open_frame(&tampered_hdr),
            Err(SessionError::AuthenticationFailed)
        ));

        // Valid open succeeds
        assert_eq!(recv.open_frame(&wire1).unwrap().1, b"chunk-0");

        // Replay of wire1 rejected
        assert!(matches!(
            recv.open_frame(&wire1),
            Err(SessionError::ReplayOrOutOfOrder {
                expected: 2,
                got: 1
            })
        ));

        // Synchronized directional rekeying: host seals Rekey frame and ratchets ONLY Host->Receiver;
        // in-flight Receiver->Host control frames sent under epoch 0 remain decryptable!
        let inflight_recv_credit = recv
            .seal_frame(FrameType::Control, 0, 0, 0, b"credit-epoch-0")
            .unwrap();

        let (rekey_msg, new_epoch) = host.seal_rekey_and_ratchet().unwrap();
        assert_eq!(new_epoch, 1);
        assert_eq!(host.rekey_epoch(), 1);
        assert_eq!(host.rx_rekey_epoch(), 0);

        // Host STILL decrypts in-flight Receiver control frame from epoch 0!
        assert_eq!(
            host.open_frame(&inflight_recv_credit).unwrap().1,
            b"credit-epoch-0"
        );

        let (rk_hdr, _) = recv.open_frame(&rekey_msg).unwrap();
        assert_eq!(rk_hdr.frame_type, FrameType::Rekey);
        assert_eq!(recv.rx_rekey_epoch(), 1);
        assert_eq!(recv.rekey_epoch(), 0); // Receiver TX epoch unchanged!

        let post_rekey = host
            .seal_frame(
                FrameType::FileChunk,
                1,
                1,
                FLAG_FINAL_CHUNK,
                b"chunk-1-new-key",
            )
            .unwrap();
        assert_eq!(recv.open_frame(&post_rekey).unwrap().1, b"chunk-1-new-key");

        // Receiver continues sending feedback on its own epoch 0 cleanly
        let post_recv_credit = recv
            .seal_frame(FrameType::Control, 0, 0, 0, b"credit-still-epoch-0")
            .unwrap();
        assert_eq!(
            host.open_frame(&post_recv_credit).unwrap().1,
            b"credit-still-epoch-0"
        );
    }

    #[test]
    fn independent_session_keys_per_peer() {
        let ctx1 = sample_ctx();
        let mut ctx2 = sample_ctx();
        ctx2.receiver_peer_id = "recv-peer-22".into();

        let (h1, r1) = run_handshake("847291", "847291", ctx1.clone(), ctx1).unwrap();
        let (h2, r2) = run_handshake("847291", "847291", ctx2.clone(), ctx2).unwrap();

        assert_ne!(h1.session_id_hex(), h2.session_id_hex());
        assert_eq!(h1.session_id_hex(), r1.session_id_hex());
        assert_eq!(h2.session_id_hex(), r2.session_id_hex());
    }

    #[test]
    fn parallel_lanes_have_independent_keys_and_block_cross_lane_replay() {
        let ctx = sample_ctx();
        let (mut host, mut recv) = run_handshake("847291", "847291", ctx.clone(), ctx).unwrap();
        let mut host_l1 = host.derive_lane(1, 1).expect("lane 1 host");
        let mut recv_l1 = recv.derive_lane(1, 1).expect("lane 1 recv");
        let mut recv_l2 = recv.derive_lane(2, 1).expect("lane 2 recv");
        let mut recv_l1_inc2 = recv.derive_lane(1, 2).expect("lane 1 inc 2");

        // Duplicate / non-monotonic incarnation reuse MUST fail (prevents nonce reuse!)
        assert!(host.derive_lane(1, 1).is_err());
        assert!(recv.derive_lane(1, 2).is_err());
        assert!(recv.derive_lane(1, 1).is_err());
        // Higher incarnation succeeds with distinct keys
        let _host_l1_inc2 = host.derive_lane(1, 2).expect("lane 1 inc 2 host");

        let mut recv_primary = recv;

        // Lane 0 alias & child-lane re-derivation must fail
        assert!(host.derive_lane(0, 1).is_err());
        assert!(host_l1.derive_lane(2, 1).is_err());

        let wire = host_l1
            .seal_frame(FrameType::FileChunk, 1, 7, 0, b"stripe payload")
            .unwrap();
        // Cross-lane & cross-incarnation decryption MUST fail AEAD tag check
        assert!(recv_primary.open_frame(&wire).is_err());
        assert!(recv_l2.open_frame(&wire).is_err());
        assert!(recv_l1_inc2.open_frame(&wire).is_err());

        // Matching lane & incarnation succeeds
        let (hdr, pt) = recv_l1.open_frame(&wire).unwrap();
        assert_eq!(hdr.chunk_index, 7);
        assert_eq!(pt, b"stripe payload");
    }

    mod prop_tests {
        use super::*;
        use crate::sanitize_relative_path;
        use proptest::prelude::*;

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(128))]

            #[test]
            fn arbitrary_frame_header_bytes_never_panic_and_roundtrip(bytes in prop::collection::vec(any::<u8>(), 0..96)) {
                if let Ok(hdr) = FrameHeader::from_bytes(&bytes) {
                    let encoded = hdr.to_bytes();
                    let decoded = FrameHeader::from_bytes(&encoded).expect("valid header must roundtrip");
                    prop_assert_eq!(hdr, decoded);
                }
            }

            #[test]
            fn arbitrary_manifest_paths_never_escape_sandbox(raw in "\\PC{0,160}") {
                if let Ok(clean) = sanitize_relative_path(&raw) {
                    prop_assert!(!clean.is_empty());
                    prop_assert!(!clean.starts_with('/'));
                    prop_assert!(!clean.contains('\0'));
                    prop_assert!(!clean.contains('\\'));
                    for seg in clean.split('/') {
                        prop_assert!(!seg.is_empty());
                        prop_assert_ne!(seg, ".");
                        prop_assert_ne!(seg, "..");
                    }
                }
            }

            #[test]
            fn arbitrary_payload_tampering_always_fails_aead_and_clean_roundtrips(
                payload in prop::collection::vec(any::<u8>(), 0..2048),
                flip_offset in any::<usize>(),
                flip_mask in 1u8..=255u8,
                lane_id in 1u16..=8u16,
                incarnation in 1u32..=100u32,
            ) {
                let ctx = sample_ctx();
                let (mut host, mut recv) = run_handshake("847291", "847291", ctx.clone(), ctx).unwrap();
                let mut h_lane = host.derive_lane(lane_id, incarnation).unwrap();
                let mut r_lane = recv.derive_lane(lane_id, incarnation).unwrap();

                let wire = h_lane
                    .seal_frame(FrameType::FileChunk, 1, 0, 0, &payload)
                    .unwrap();

                // Any 1-bit flip anywhere in header or ciphertext/tag MUST fail authentication
                let mut tampered = wire.clone();
                let idx = flip_offset % tampered.len();
                tampered[idx] ^= flip_mask;
                prop_assert!(r_lane.open_frame(&tampered).is_err());

                // Because authentication failed, rx sequence did not advance, so the authentic frame still opens!
                let (_hdr, pt) = r_lane.open_frame(&wire).unwrap();
                prop_assert_eq!(pt, payload);
            }
        }
    }
}
