use crate::session::{SessionKeys, TransferSession};
use crate::CryptoError;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{EncodedSizeUser, KemCore, MlKem768, MlKem768Params};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use spake2::{Ed25519Group, Identity, Password, Spake2};
use subtle::ConstantTimeEq;
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey};
use zeroize::Zeroize;

pub const PROTOCOL_ID: &str = "iced.cloud-p2p-v1";
pub const PROTOCOL_VERSION: u16 = 1;
pub const SUITE_ID: u16 = 0x0001;

type HmacSha384 = Hmac<Sha384>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerRole {
    Host,
    Receiver,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandshakeContext {
    pub room_id: String,
    pub host_peer_id: String,
    pub receiver_peer_id: String,
}

impl HandshakeContext {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        push_lp(&mut out, PROTOCOL_ID.as_bytes());
        out.extend_from_slice(&PROTOCOL_VERSION.to_be_bytes());
        out.extend_from_slice(&SUITE_ID.to_be_bytes());
        push_lp(&mut out, self.room_id.as_bytes());
        push_lp(&mut out, self.host_peer_id.as_bytes());
        push_lp(&mut out, self.receiver_peer_id.as_bytes());
        out
    }

    fn host_identity(&self) -> Identity {
        let mut id = b"host|".to_vec();
        id.extend_from_slice(&self.encode());
        Identity::new(&id)
    }

    fn receiver_identity(&self) -> Identity {
        let mut id = b"receiver|".to_vec();
        id.extend_from_slice(&self.encode());
        Identity::new(&id)
    }
}

/// Message 1: Receiver -> Host
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientHello {
    pub protocol_version: u16,
    pub suite_id: u16,
    pub receiver_nonce: Vec<u8>,
    pub pake_message: Vec<u8>,
    pub x25519_public: Vec<u8>,
    pub mlkem768_encap_key: Vec<u8>,
}

/// Message 2: Host -> Receiver
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerHello {
    pub protocol_version: u16,
    pub suite_id: u16,
    pub host_nonce: Vec<u8>,
    pub pake_message: Vec<u8>,
    pub x25519_public: Vec<u8>,
    pub mlkem768_ciphertext: Vec<u8>,
    pub host_confirm: Vec<u8>,
}

/// Message 3: Receiver -> Host
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientConfirm {
    pub receiver_confirm: Vec<u8>,
}

fn push_lp(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(data);
}

fn compute_transcript_2(ctx: &HandshakeContext, m1: &ClientHello, m2: &ServerHello) -> [u8; 48] {
    let mut h = Sha384::new();
    h.update(b"iced.cloud/v1/transcript2");
    push_hash(&mut h, &ctx.encode());
    h.update(m1.protocol_version.to_be_bytes());
    h.update(m1.suite_id.to_be_bytes());
    push_hash(&mut h, &m1.receiver_nonce);
    push_hash(&mut h, &m1.pake_message);
    push_hash(&mut h, &m1.x25519_public);
    push_hash(&mut h, &m1.mlkem768_encap_key);
    h.update(m2.protocol_version.to_be_bytes());
    h.update(m2.suite_id.to_be_bytes());
    push_hash(&mut h, &m2.host_nonce);
    push_hash(&mut h, &m2.pake_message);
    push_hash(&mut h, &m2.x25519_public);
    push_hash(&mut h, &m2.mlkem768_ciphertext);
    let res = h.finalize();
    let mut out = [0u8; 48];
    out.copy_from_slice(&res);
    out
}

fn compute_transcript_final(
    th2: &[u8; 48],
    host_confirm: &[u8],
    receiver_confirm: &[u8],
) -> [u8; 48] {
    let mut h = Sha384::new();
    h.update(b"iced.cloud/v1/transcript-final");
    h.update(th2);
    push_hash(&mut h, host_confirm);
    push_hash(&mut h, receiver_confirm);
    let res = h.finalize();
    let mut out = [0u8; 48];
    out.copy_from_slice(&res);
    out
}

fn push_hash(h: &mut Sha384, data: &[u8]) {
    h.update((data.len() as u32).to_be_bytes());
    h.update(data);
}

fn derive_prk(
    th2: &[u8; 48],
    ss_pake: &[u8],
    ss_x25519: &[u8; 32],
    ss_mlkem: &[u8; 32],
) -> Hkdf<Sha384> {
    let mut ikm = Vec::with_capacity(4 + ss_pake.len() + 4 + 32 + 4 + 32);
    push_lp(&mut ikm, ss_pake);
    push_lp(&mut ikm, ss_x25519);
    push_lp(&mut ikm, ss_mlkem);
    let hk = Hkdf::<Sha384>::new(Some(th2), &ikm);
    ikm.zeroize();
    hk
}

fn expand_label(
    hk: &Hkdf<Sha384>,
    label: &[u8],
    transcript: &[u8; 48],
    out: &mut [u8],
) -> Result<(), CryptoError> {
    let mut info = Vec::with_capacity(label.len() + transcript.len());
    info.extend_from_slice(label);
    info.extend_from_slice(transcript);
    hk.expand(&info, out).map_err(|_| CryptoError::KdfFailed)
}

fn compute_confirm_mac(key: &[u8; 48], role_tag: &[u8], th2: &[u8; 48]) -> [u8; 48] {
    let mut mac = HmacSha384::new_from_slice(key).expect("48-byte key");
    mac.update(role_tag);
    mac.update(th2);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 48];
    out.copy_from_slice(&bytes);
    out
}

fn derive_session_keys(hk: &Hkdf<Sha384>, th_final: &[u8; 48]) -> Result<SessionKeys, CryptoError> {
    let mut session_id = [0u8; 16];
    let mut sas_raw = [0u8; 6];
    let mut k_h2r_control = [0u8; 32];
    let mut k_r2h_control = [0u8; 32];
    let mut k_h2r_data = [0u8; 32];
    let mut k_r2h_data = [0u8; 32];
    let mut salt_h2r_control = [0u8; 12];
    let mut salt_r2h_control = [0u8; 12];
    let mut salt_h2r_data = [0u8; 12];
    let mut salt_r2h_data = [0u8; 12];
    let mut rekey_secret = [0u8; 48];
    let mut lane_root = [0u8; 48];

    expand_label(hk, b"iced.cloud/v1/session-id", th_final, &mut session_id)?;
    expand_label(hk, b"iced.cloud/v1/sas", th_final, &mut sas_raw)?;
    expand_label(
        hk,
        b"iced.cloud/v1/key/h2r/control",
        th_final,
        &mut k_h2r_control,
    )?;
    expand_label(
        hk,
        b"iced.cloud/v1/key/r2h/control",
        th_final,
        &mut k_r2h_control,
    )?;
    expand_label(hk, b"iced.cloud/v1/key/h2r/data", th_final, &mut k_h2r_data)?;
    expand_label(hk, b"iced.cloud/v1/key/r2h/data", th_final, &mut k_r2h_data)?;
    expand_label(
        hk,
        b"iced.cloud/v1/salt/h2r/control",
        th_final,
        &mut salt_h2r_control,
    )?;
    expand_label(
        hk,
        b"iced.cloud/v1/salt/r2h/control",
        th_final,
        &mut salt_r2h_control,
    )?;
    expand_label(
        hk,
        b"iced.cloud/v1/salt/h2r/data",
        th_final,
        &mut salt_h2r_data,
    )?;
    expand_label(
        hk,
        b"iced.cloud/v1/salt/r2h/data",
        th_final,
        &mut salt_r2h_data,
    )?;
    expand_label(hk, b"iced.cloud/v1/rekey", th_final, &mut rekey_secret)?;
    expand_label(hk, b"iced.cloud/v1/lane-root", th_final, &mut lane_root)?;

    // Encode all 6 derived bytes (48 full bits, zero modulo bias) as fixed-width SAS code.
    let sas_code = format!(
        "{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}",
        sas_raw[0], sas_raw[1], sas_raw[2], sas_raw[3], sas_raw[4], sas_raw[5]
    );

    Ok(SessionKeys {
        session_id,
        sas_code,
        k_h2r_control,
        k_r2h_control,
        k_h2r_data,
        k_r2h_data,
        salt_h2r_control,
        salt_r2h_control,
        salt_h2r_data,
        salt_r2h_data,
        rekey_secret,
        lane_root,
    })
}

/// Receiver-side state machine for PAKE + Hybrid X25519 + ML-KEM-768 handshake.
pub struct ReceiverHandshake {
    ctx: HandshakeContext,
    pake_state: Spake2<Ed25519Group>,
    x25519_secret: EphemeralSecret,
    mlkem_dk: ml_kem::kem::DecapsulationKey<MlKem768Params>,
    client_hello: ClientHello,
}

impl ReceiverHandshake {
    pub fn start(ctx: HandshakeContext, pin_or_password: &str) -> (Self, ClientHello) {
        let mut rng = OsRng;
        let mut receiver_nonce = vec![0u8; 32];
        rng.fill_bytes(&mut receiver_nonce);

        let (pake_state, pake_message) = Spake2::<Ed25519Group>::start_a(
            &Password::new(pin_or_password.as_bytes()),
            &ctx.receiver_identity(),
            &ctx.host_identity(),
        );

        let x25519_secret = EphemeralSecret::random_from_rng(OsRng);
        let x25519_public = X25519PublicKey::from(&x25519_secret).as_bytes().to_vec();

        let (mlkem_dk, mlkem_ek) = MlKem768::generate(&mut rng);
        let mlkem768_encap_key = mlkem_ek.as_bytes().to_vec();

        let client_hello = ClientHello {
            protocol_version: PROTOCOL_VERSION,
            suite_id: SUITE_ID,
            receiver_nonce,
            pake_message,
            x25519_public,
            mlkem768_encap_key,
        };

        let hs = Self {
            ctx,
            pake_state,
            x25519_secret,
            mlkem_dk,
            client_hello: client_hello.clone(),
        };
        (hs, client_hello)
    }

    pub fn finish(
        self,
        server_hello: &ServerHello,
    ) -> Result<(ClientConfirm, TransferSession), CryptoError> {
        if server_hello.protocol_version != PROTOCOL_VERSION {
            return Err(CryptoError::ProtocolVersionMismatch {
                expected: PROTOCOL_VERSION,
                got: server_hello.protocol_version,
            });
        }
        if server_hello.suite_id != SUITE_ID {
            return Err(CryptoError::SuiteMismatch {
                expected: SUITE_ID,
                got: server_hello.suite_id,
            });
        }
        if server_hello.host_nonce.len() != 32 || server_hello.host_confirm.len() != 48 {
            return Err(CryptoError::InvalidKeyMaterial);
        }

        // 1. Complete PAKE
        let mut ss_pake = self
            .pake_state
            .finish(&server_hello.pake_message)
            .map_err(|_| CryptoError::PakeFailed)?;

        // 2. Complete X25519 (reject all-zero low-order shared secret)
        let host_x25519_arr: [u8; 32] = server_hello
            .x25519_public
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidKeyMaterial)?;
        let shared_x = self
            .x25519_secret
            .diffie_hellman(&X25519PublicKey::from(host_x25519_arr));
        let mut ss_x25519 = *shared_x.as_bytes();
        if bool::from(ss_x25519.ct_eq(&[0u8; 32])) {
            ss_pake.zeroize();
            return Err(CryptoError::LowOrderKey);
        }

        // 3. Complete ML-KEM-768 decapsulation (mandatory PQ — no classical fallback!)
        let ct =
            ml_kem::Ciphertext::<MlKem768>::try_from(server_hello.mlkem768_ciphertext.as_slice())
                .map_err(|_| CryptoError::MlKemFailed)?;
        let mlkem_ss = self
            .mlkem_dk
            .decapsulate(&ct)
            .map_err(|_| CryptoError::MlKemFailed)?;
        let mut ss_mlkem = [0u8; 32];
        ss_mlkem.copy_from_slice(mlkem_ss.as_slice());

        // 4. Transcript & Hybrid HKDF-SHA-384
        let th2 = compute_transcript_2(&self.ctx, &self.client_hello, server_hello);
        let hk = derive_prk(&th2, &ss_pake, &ss_x25519, &ss_mlkem);
        ss_pake.zeroize();
        ss_x25519.zeroize();
        ss_mlkem.zeroize();

        let mut confirm_key_h2r = [0u8; 48];
        let mut confirm_key_r2h = [0u8; 48];
        expand_label(
            &hk,
            b"iced.cloud/v1/confirm/h2r",
            &th2,
            &mut confirm_key_h2r,
        )?;
        expand_label(
            &hk,
            b"iced.cloud/v1/confirm/r2h",
            &th2,
            &mut confirm_key_r2h,
        )?;

        // 5. Verify Host key confirmation in constant time
        let expected_h_confirm = compute_confirm_mac(&confirm_key_h2r, b"host-confirm", &th2);
        confirm_key_h2r.zeroize();
        if !bool::from(expected_h_confirm.ct_eq(&server_hello.host_confirm)) {
            confirm_key_r2h.zeroize();
            return Err(CryptoError::KeyConfirmationFailed);
        }

        // 6. Compute Receiver key confirmation
        let r_confirm = compute_confirm_mac(&confirm_key_r2h, b"receiver-confirm", &th2);
        confirm_key_r2h.zeroize();

        let th_final = compute_transcript_final(&th2, &server_hello.host_confirm, &r_confirm);
        let keys = derive_session_keys(&hk, &th_final)?;

        let session = TransferSession::new(PeerRole::Receiver, keys);
        Ok((
            ClientConfirm {
                receiver_confirm: r_confirm.to_vec(),
            },
            session,
        ))
    }
}

/// Host-side state machine for PAKE + Hybrid X25519 + ML-KEM-768 handshake.
pub struct HostHandshake {
    th2: [u8; 48],
    hk: Hkdf<Sha384>,
    host_confirm: [u8; 48],
    expected_receiver_confirm: [u8; 48],
}

impl HostHandshake {
    pub fn respond(
        ctx: HandshakeContext,
        pin_or_password: &str,
        client_hello: &ClientHello,
    ) -> Result<(Self, ServerHello), CryptoError> {
        if client_hello.protocol_version != PROTOCOL_VERSION {
            return Err(CryptoError::ProtocolVersionMismatch {
                expected: PROTOCOL_VERSION,
                got: client_hello.protocol_version,
            });
        }
        if client_hello.suite_id != SUITE_ID {
            return Err(CryptoError::SuiteMismatch {
                expected: SUITE_ID,
                got: client_hello.suite_id,
            });
        }
        if client_hello.receiver_nonce.len() != 32 {
            return Err(CryptoError::InvalidKeyMaterial);
        }

        let mut rng = OsRng;
        let mut host_nonce = vec![0u8; 32];
        rng.fill_bytes(&mut host_nonce);

        // 1. SPAKE2 responder
        let (pake_state, pake_message) = Spake2::<Ed25519Group>::start_b(
            &Password::new(pin_or_password.as_bytes()),
            &ctx.receiver_identity(),
            &ctx.host_identity(),
        );
        let mut ss_pake = pake_state
            .finish(&client_hello.pake_message)
            .map_err(|_| CryptoError::PakeFailed)?;

        // 2. X25519 ephemeral key agreement
        let client_x25519_arr: [u8; 32] = client_hello
            .x25519_public
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidKeyMaterial)?;
        let host_x25519_sk = EphemeralSecret::random_from_rng(OsRng);
        let host_x25519_pk = X25519PublicKey::from(&host_x25519_sk).as_bytes().to_vec();
        let shared_x = host_x25519_sk.diffie_hellman(&X25519PublicKey::from(client_x25519_arr));
        let mut ss_x25519 = *shared_x.as_bytes();
        if bool::from(ss_x25519.ct_eq(&[0u8; 32])) {
            ss_pake.zeroize();
            return Err(CryptoError::LowOrderKey);
        }

        // 3. ML-KEM-768 Encapsulation (NIST FIPS 203)
        let ek_bytes = ml_kem::Encoded::<ml_kem::kem::EncapsulationKey<MlKem768Params>>::try_from(
            client_hello.mlkem768_encap_key.as_slice(),
        )
        .map_err(|_| CryptoError::MlKemFailed)?;
        let ek = ml_kem::kem::EncapsulationKey::<MlKem768Params>::from_bytes(&ek_bytes);
        let (mlkem_ct, mlkem_ss) = ek
            .encapsulate(&mut rng)
            .map_err(|_| CryptoError::MlKemFailed)?;
        let mut ss_mlkem = [0u8; 32];
        ss_mlkem.copy_from_slice(mlkem_ss.as_slice());

        let mut server_hello = ServerHello {
            protocol_version: PROTOCOL_VERSION,
            suite_id: SUITE_ID,
            host_nonce,
            pake_message,
            x25519_public: host_x25519_pk,
            mlkem768_ciphertext: mlkem_ct.as_slice().to_vec(),
            host_confirm: Vec::new(),
        };

        // 4. Transcript & Hybrid HKDF-SHA-384
        let th2 = compute_transcript_2(&ctx, client_hello, &server_hello);
        let hk = derive_prk(&th2, &ss_pake, &ss_x25519, &ss_mlkem);
        ss_pake.zeroize();
        ss_x25519.zeroize();
        ss_mlkem.zeroize();

        let mut confirm_key_h2r = [0u8; 48];
        let mut confirm_key_r2h = [0u8; 48];
        expand_label(
            &hk,
            b"iced.cloud/v1/confirm/h2r",
            &th2,
            &mut confirm_key_h2r,
        )?;
        expand_label(
            &hk,
            b"iced.cloud/v1/confirm/r2h",
            &th2,
            &mut confirm_key_r2h,
        )?;

        let host_confirm = compute_confirm_mac(&confirm_key_h2r, b"host-confirm", &th2);
        let expected_receiver_confirm =
            compute_confirm_mac(&confirm_key_r2h, b"receiver-confirm", &th2);
        confirm_key_h2r.zeroize();
        confirm_key_r2h.zeroize();

        server_hello.host_confirm = host_confirm.to_vec();

        let hs = Self {
            th2,
            hk,
            host_confirm,
            expected_receiver_confirm,
        };
        Ok((hs, server_hello))
    }

    pub fn finish(
        mut self,
        client_confirm: &ClientConfirm,
    ) -> Result<TransferSession, CryptoError> {
        if client_confirm.receiver_confirm.len() != 48
            || !bool::from(
                self.expected_receiver_confirm
                    .ct_eq(&client_confirm.receiver_confirm),
            )
        {
            self.expected_receiver_confirm.zeroize();
            return Err(CryptoError::KeyConfirmationFailed);
        }

        let th_final = compute_transcript_final(
            &self.th2,
            &self.host_confirm,
            &client_confirm.receiver_confirm,
        );
        self.expected_receiver_confirm.zeroize();

        let keys = derive_session_keys(&self.hk, &th_final)?;
        Ok(TransferSession::new(PeerRole::Host, keys))
    }
}
