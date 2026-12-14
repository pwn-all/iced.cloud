pub mod handshake;
pub mod manifest;
pub mod password_policy;
pub mod session;

pub use handshake::{
    ClientConfirm, ClientHello, HandshakeContext, HostHandshake, PeerRole, ReceiverHandshake,
    ServerHello, PROTOCOL_ID, PROTOCOL_VERSION, SUITE_ID,
};
pub use manifest::{sanitize_relative_path, FileManifest, ManifestEntry, ManifestError};
pub use password_policy::{
    generate_secure_pin, validate_credential, CredentialKind, CredentialPolicyError,
    CredentialStrength,
};
pub use session::{FrameHeader, FrameType, SessionError, TransferSession, HEADER_LEN};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("unsupported protocol version: expected {expected}, got {got}")]
    ProtocolVersionMismatch { expected: u16, got: u16 },
    #[error("unsupported cipher suite: expected 0x{expected:04x}, got 0x{got:04x} (downgrade forbidden)")]
    SuiteMismatch { expected: u16, got: u16 },
    #[error("invalid key material length or encoding")]
    InvalidKeyMaterial,
    #[error("low-order X25519 public key rejected")]
    LowOrderKey,
    #[error("ML-KEM-768 encapsulation/decapsulation failed")]
    MlKemFailed,
    #[error("PAKE authentication failed")]
    PakeFailed,
    #[error("key confirmation failed (wrong PIN/password or active MITM)")]
    KeyConfirmationFailed,
    #[error("key derivation failed")]
    KdfFailed,
    #[error("handshake state invalid")]
    InvalidState,
}
