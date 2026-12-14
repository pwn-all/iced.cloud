use chrono::{DateTime, Duration, Utc};
use hmac::{Hmac, KeyInit, Mac};
use iced_common::{ApiError, ErrorCode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

const POW_DOMAIN: &[u8] = b"iced.cloud/pow/v1|";
pub const DEFAULT_POW_TTL_SECS: i64 = 90;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PowChallenge {
    pub challenge_id: String,
    pub operation: String,
    pub resource_id: String,
    pub client_session: String,
    pub salt_hex: String,
    pub difficulty_bits: u8,
    pub expires_at_unix: i64,
    pub signature_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PowSolution {
    pub challenge: PowChallenge,
    pub nonce: u64,
}

pub struct PowVerifier {
    signing_key: [u8; 32],
}

impl PowVerifier {
    pub fn new(signing_key: [u8; 32]) -> Self {
        Self { signing_key }
    }

    pub fn issue(
        &self,
        operation: &str,
        resource_id: &str,
        client_session: &str,
        difficulty_bits: u8,
        now: DateTime<Utc>,
    ) -> PowChallenge {
        let mut id_bytes = [0u8; 16];
        let mut salt_bytes = [0u8; 16];
        getrandom::fill(&mut id_bytes).expect("OS CSPRNG unavailable");
        getrandom::fill(&mut salt_bytes).expect("OS CSPRNG unavailable");

        let challenge_id = hex::encode(id_bytes);
        let salt_hex = hex::encode(salt_bytes);
        let expires_at_unix = (now + Duration::seconds(DEFAULT_POW_TTL_SECS)).timestamp();
        let difficulty_bits = difficulty_bits.clamp(4, 24);

        let mut ch = PowChallenge {
            challenge_id,
            operation: operation.to_string(),
            resource_id: resource_id.to_string(),
            client_session: client_session.to_string(),
            salt_hex,
            difficulty_bits,
            expires_at_unix,
            signature_hex: String::new(),
        };
        ch.signature_hex = hex::encode(self.sign(&ch));
        ch
    }

    fn sign(&self, ch: &PowChallenge) -> [u8; 32] {
        let mut mac = HmacSha256::new_from_slice(&self.signing_key).expect("32-byte key");
        mac.update(POW_DOMAIN);
        mac.update(ch.challenge_id.as_bytes());
        mac.update(b"|");
        mac.update(ch.operation.as_bytes());
        mac.update(b"|");
        mac.update(ch.resource_id.as_bytes());
        mac.update(b"|");
        mac.update(ch.client_session.as_bytes());
        mac.update(b"|");
        mac.update(ch.salt_hex.as_bytes());
        mac.update(b"|");
        mac.update(&[ch.difficulty_bits]);
        mac.update(b"|");
        mac.update(&ch.expires_at_unix.to_be_bytes());
        let bytes = mac.finalize().into_bytes();
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        out
    }

    /// Verify signature, binding, expiration, and leading-zero-bit work.
    /// Single-use replay protection MUST additionally consume `challenge_id` atomically in Valkey.
    pub fn verify(
        &self,
        solution: &PowSolution,
        expected_operation: &str,
        expected_resource_id: &str,
        expected_client_session: &str,
        now: DateTime<Utc>,
    ) -> Result<(), ApiError> {
        let ch = &solution.challenge;

        if ch.operation != expected_operation
            || ch.resource_id != expected_resource_id
            || ch.client_session != expected_client_session
        {
            return Err(ApiError::new(
                ErrorCode::PowInvalid,
                "Proof-of-work challenge does not match this request.",
            ));
        }

        if now.timestamp() > ch.expires_at_unix {
            return Err(ApiError::new(
                ErrorCode::PowInvalid,
                "Proof-of-work challenge has expired.",
            ));
        }

        let expected_sig = self.sign(ch);
        let provided_sig = hex::decode(&ch.signature_hex)
            .map_err(|_| ApiError::new(ErrorCode::PowInvalid, "Malformed challenge signature."))?;
        if provided_sig.len() != 32 || !bool::from(expected_sig.ct_eq(&provided_sig)) {
            return Err(ApiError::new(
                ErrorCode::PowInvalid,
                "Invalid challenge signature.",
            ));
        }

        let digest = compute_pow_hash(ch, solution.nonce);
        if !has_leading_zero_bits(&digest, ch.difficulty_bits) {
            return Err(ApiError::new(
                ErrorCode::PowInvalid,
                "Proof-of-work solution does not meet difficulty target.",
            ));
        }

        Ok(())
    }
}

/// Deterministic SHA-256 hash checked by both client Web Worker and backend:
/// SHA-256("iced-pow-v1:" + challenge_id + ":" + resource_id + ":" + salt_hex + ":" + nonce_decimal)
pub fn compute_pow_hash(ch: &PowChallenge, nonce: u64) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"iced-pow-v1:");
    hasher.update(ch.challenge_id.as_bytes());
    hasher.update(b":");
    hasher.update(ch.resource_id.as_bytes());
    hasher.update(b":");
    hasher.update(ch.salt_hex.as_bytes());
    hasher.update(b":");
    hasher.update(nonce.to_string().as_bytes());
    let res = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&res);
    out
}

pub fn has_leading_zero_bits(digest: &[u8; 32], bits: u8) -> bool {
    let full_bytes = (bits / 8) as usize;
    let rem_bits = bits % 8;
    if full_bytes > 32 {
        return false;
    }
    for &b in &digest[..full_bytes] {
        if b != 0 {
            return false;
        }
    }
    if rem_bits > 0 {
        let mask = 0xFFu8 << (8 - rem_bits);
        if (digest[full_bytes] & mask) != 0 {
            return false;
        }
    }
    true
}

/// Helper used in tests and benchmarks to solve a PoW challenge.
pub fn solve_pow(ch: &PowChallenge) -> PowSolution {
    for nonce in 0..u64::MAX {
        let digest = compute_pow_hash(ch, nonce);
        if has_leading_zero_bits(&digest, ch.difficulty_bits) {
            return PowSolution {
                challenge: ch.clone(),
                nonce,
            };
        }
    }
    unreachable!("exhausted u64 nonce space")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pow_issue_solve_verify_and_reject_tampering() {
        let verifier = PowVerifier::new([0x55; 32]);
        let now = Utc::now();
        let ch = verifier.issue("resolve", "ahJ2bG3", "sess1", 10, now);
        let sol = solve_pow(&ch);

        // Valid
        assert!(verifier
            .verify(&sol, "resolve", "ahJ2bG3", "sess1", now)
            .is_ok());

        // Wrong resource_id
        assert!(verifier
            .verify(&sol, "resolve", "p4Xn8Ws", "sess1", now)
            .is_err());

        // Wrong session
        assert!(verifier
            .verify(&sol, "resolve", "ahJ2bG3", "sess2", now)
            .is_err());

        // Expired
        let later = now + Duration::seconds(DEFAULT_POW_TTL_SECS + 5);
        assert!(verifier
            .verify(&sol, "resolve", "ahJ2bG3", "sess1", later)
            .is_err());

        // Wrong nonce
        let mut bad = sol.clone();
        bad.nonce = bad.nonce.wrapping_add(1);
        // Almost certainly invalid, try a few if accidental collision
        let bad_res = verifier.verify(&bad, "resolve", "ahJ2bG3", "sess1", now);
        if bad_res.is_ok() {
            bad.nonce = bad.nonce.wrapping_add(1);
            assert!(verifier
                .verify(&bad, "resolve", "ahJ2bG3", "sess1", now)
                .is_err());
        }
    }
}
