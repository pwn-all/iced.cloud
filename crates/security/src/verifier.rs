use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

const ADMIN_VERIFIER_DOMAIN: &[u8] = b"iced.cloud/admin-verifier/v1|";
const ADMIN_PANEL_HASH_DOMAIN: &[u8] = b"iced.cloud/admin-panel-path/v1|";
const RATE_LIMIT_IP_DOMAIN: &[u8] = b"iced.cloud/rate-limit-ip/v1|";

pub const ADMIN_PBKDF2_ITERATIONS: u32 = 310_000;
pub const ADMIN_PASSWORD_MIN_LEN: usize = 12;
pub const ADMIN_PASSWORD_MAX_LEN: usize = 128;

/// Compute a 32-byte domain-separated HMAC-SHA-256 verifier for an administrative secret.
/// The plaintext secret is NEVER stored in the database and cannot be recovered from this verifier.
pub fn compute_admin_verifier(pepper: &[u8; 32], link_id: &str, admin_secret: &str) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(pepper).expect("HMAC accepts 32-byte key");
    mac.update(ADMIN_VERIFIER_DOMAIN);
    mac.update(link_id.as_bytes());
    mac.update(b"|");
    mac.update(admin_secret.as_bytes());
    let result = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

/// Verify a candidate administrative secret against a stored verifier in constant time.
pub fn verify_admin_secret(
    pepper: &[u8; 32],
    link_id: &str,
    candidate_secret: &str,
    stored_verifier: &[u8],
) -> bool {
    let computed = compute_admin_verifier(pepper, link_id, candidate_secret);
    if stored_verifier.len() != 32 {
        let dummy = [0u8; 32];
        let _ = computed.ct_eq(&dummy);
        return false;
    }
    bool::from(computed.ct_eq(stored_verifier))
}

/// Validate hidden admin URL path hash format (32..=64 Base58 characters).
pub fn is_valid_admin_panel_hash(candidate: &str) -> bool {
    const BASE58: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let len = candidate.len();
    (32..=64).contains(&len) && candidate.bytes().all(|b| BASE58.contains(&b))
}

/// Compute a 32-byte domain-separated HMAC-SHA-256 digest of the hidden admin panel URL hash.
pub fn compute_admin_panel_hash_digest(pepper: &[u8; 32], url_hash: &str) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(pepper).expect("HMAC accepts 32-byte key");
    mac.update(ADMIN_PANEL_HASH_DOMAIN);
    mac.update(url_hash.as_bytes());
    let result = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

/// Verify candidate hidden admin panel URL hash in constant time.
pub fn verify_admin_panel_hash(
    pepper: &[u8; 32],
    candidate_hash: &str,
    stored_digest: &[u8],
) -> bool {
    if !is_valid_admin_panel_hash(candidate_hash) || stored_digest.len() != 32 {
        let dummy = [0u8; 32];
        let _ = dummy.ct_eq(&[0xFF; 32]);
        return false;
    }
    let computed = compute_admin_panel_hash_digest(pepper, candidate_hash);
    bool::from(computed.ct_eq(stored_digest))
}

/// Validate admin panel password strength (12..=128 chars, no control chars, >= 3 character classes).
pub fn validate_admin_password_policy(password: &str) -> Result<(), &'static str> {
    let char_count = password.chars().count();
    if char_count < ADMIN_PASSWORD_MIN_LEN {
        return Err("Admin password must be at least 12 characters long.");
    }
    if char_count > ADMIN_PASSWORD_MAX_LEN {
        return Err("Admin password must not exceed 128 characters.");
    }
    if password.chars().any(|c| c.is_control()) {
        return Err("Admin password must not contain control characters.");
    }
    let has_lower = password.chars().any(|c| c.is_lowercase());
    let has_upper = password.chars().any(|c| c.is_uppercase());
    let has_digit = password.chars().any(|c| c.is_ascii_digit());
    let has_symbol = password
        .chars()
        .any(|c| !c.is_alphanumeric() && !c.is_whitespace());
    let classes =
        u8::from(has_lower) + u8::from(has_upper) + u8::from(has_digit) + u8::from(has_symbol);
    if classes < 3 {
        return Err(
            "Admin password must include at least 3 character classes (lowercase, uppercase, digits, symbols).",
        );
    }
    Ok(())
}

/// RFC 2898 PBKDF2-HMAC-SHA256 deriving a 32-byte key (single block, dkLen = 32).
pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let iters = iterations.max(1);
    let mut mac = HmacSha256::new_from_slice(password).expect("HMAC accepts any key size");
    mac.update(salt);
    mac.update(&1u32.to_be_bytes());
    let mut u: [u8; 32] = mac.finalize().into_bytes().into();
    let mut out = u;

    for _ in 1..iters {
        let mut step = HmacSha256::new_from_slice(password).expect("HMAC accepts any key size");
        step.update(&u);
        u = step.finalize().into_bytes().into();
        for (o, b) in out.iter_mut().zip(u.iter()) {
            *o ^= *b;
        }
    }
    out
}

/// Verify an admin password against a stored PBKDF2-HMAC-SHA256 hash in constant time.
pub fn verify_pbkdf2_password(
    password: &str,
    salt: &[u8],
    iterations: u32,
    expected_hash: &[u8],
) -> bool {
    if salt.len() != 32 || expected_hash.len() != 32 || iterations < 10_000 {
        return false;
    }
    let computed = pbkdf2_hmac_sha256(password.as_bytes(), salt, iterations);
    bool::from(computed.ct_eq(expected_hash))
}

/// Store key of a session, without the token itself: key names show up in store dumps, slow logs and
/// `MONITOR`. A plain hash is enough because session tokens are 256-bit random values.
pub fn session_store_key(namespace: &str, session_token: &str) -> String {
    let digest = Sha256::digest(session_token.as_bytes());
    format!("{namespace}:sess:{}", hex::encode(digest))
}

/// Compute a privacy-preserving hex HMAC of a normalized IP bucket for ephemeral rate-limit keys.
pub fn anonymize_ip_bucket(pepper: &[u8; 32], ip_bucket: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(pepper).expect("HMAC accepts 32-byte key");
    mac.update(RATE_LIMIT_IP_DOMAIN);
    mac.update(ip_bucket.as_bytes());
    let bytes = mac.finalize().into_bytes();
    hex::encode(&bytes[..16])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admin_verifier_constant_time_check() {
        let pepper = [0xAB; 32];
        let v = compute_admin_verifier(
            &pepper,
            "ahJ2bG3",
            "MyVeryLongBase58AdminSecretValue123456789abc",
        );
        assert!(verify_admin_secret(
            &pepper,
            "ahJ2bG3",
            "MyVeryLongBase58AdminSecretValue123456789abc",
            &v
        ));
        assert!(!verify_admin_secret(
            &pepper,
            "ahJ2bG3",
            "MyVeryLongBase58AdminSecretValue123456789abd",
            &v
        ));
        assert!(!verify_admin_secret(
            &pepper,
            "p4Xn8Ws",
            "MyVeryLongBase58AdminSecretValue123456789abc",
            &v
        ));
    }

    #[test]
    fn pbkdf2_rfc6070_vector_and_password_policy() {
        // RFC 6070 / standard PBKDF2-HMAC-SHA256 vector: password="password", salt="salt", c=1
        let dk = pbkdf2_hmac_sha256(b"password", b"salt", 1);
        assert_eq!(
            hex::encode(dk),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
        let dk2 = pbkdf2_hmac_sha256(b"password", b"salt", 2);
        assert_eq!(
            hex::encode(dk2),
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );

        assert!(validate_admin_password_policy("short1A!").is_err());
        assert!(validate_admin_password_policy("alllowercasepassword").is_err());
        assert!(validate_admin_password_policy("StrongPass!2026").is_ok());

        let salt = [0x42u8; 32];
        let hash = pbkdf2_hmac_sha256(b"StrongPass!2026", &salt, 10_000);
        assert!(verify_pbkdf2_password(
            "StrongPass!2026",
            &salt,
            10_000,
            &hash
        ));
        assert!(!verify_pbkdf2_password(
            "WrongPass!2026",
            &salt,
            10_000,
            &hash
        ));
    }

    #[test]
    fn panel_hash_requires_base58_and_a_matching_full_digest() {
        let pepper = [7; 32];
        for length in [31, 32, 64, 65] {
            let path = "a".repeat(length);
            let digest = compute_admin_panel_hash_digest(&pepper, &path);
            assert_eq!(
                verify_admin_panel_hash(&pepper, &path, &digest),
                matches!(length, 32 | 64)
            );
            assert!(!verify_admin_panel_hash(&pepper, &path, &digest[..31]));
            assert!(!verify_admin_panel_hash(&[8; 32], &path, &digest));
            assert!(!verify_admin_panel_hash(
                &pepper,
                &"b".repeat(length),
                &digest
            ));
        }
        for invalid in ['0', 'O', 'I', 'l', '/'] {
            let path = format!("{}{invalid}", "a".repeat(31));
            let digest = compute_admin_panel_hash_digest(&pepper, &path);
            assert!(!verify_admin_panel_hash(&pepper, &path, &digest));
        }
    }
}
