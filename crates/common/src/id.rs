/// Base58 alphabet excluding visually ambiguous characters: 0, O, I, l.
pub const BASE58_ALPHABET: &[u8; 58] =
    b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

pub const PUBLIC_ID_LEN: usize = 7;
pub const MIN_ADMIN_SECRET_LEN: usize = 32;
pub const DEFAULT_ADMIN_SECRET_LEN: usize = 44;
pub const MAX_ADMIN_SECRET_LEN: usize = 64;

/// Rejection threshold to eliminate modulo bias when sampling in [0, 58) from a byte [0, 255].
/// floor(256 / 58) * 58 = 4 * 58 = 232.
const REJECTION_LIMIT: u8 = 232;

/// Generate a cryptographically secure random Base58 string of exact length `len`
/// using OS CSPRNG and rejection sampling (zero modulo bias).
pub fn generate_base58_csprng(len: usize) -> String {
    let mut out = String::with_capacity(len);
    let mut buf = [0u8; 64];

    while out.len() < len {
        getrandom::fill(&mut buf).expect("OS CSPRNG unavailable");
        for &byte in &buf {
            if byte < REJECTION_LIMIT {
                let idx = (byte % 58) as usize;
                out.push(BASE58_ALPHABET[idx] as char);
                if out.len() == len {
                    break;
                }
            }
        }
    }
    out
}

/// Generate a 7-character Base58 public identifier (58^7 ≈ 2.2e12 combinations, ~41 bits).
/// Never use as a secret or authorization capability.
pub fn generate_public_id() -> String {
    generate_base58_csprng(PUBLIC_ID_LEN)
}

/// Generate a 44-character Base58 administrative capability secret (~257 bits entropy).
pub fn generate_admin_secret() -> String {
    generate_base58_csprng(DEFAULT_ADMIN_SECRET_LEN)
}

/// Generate a high-entropy opaque token (44 Base58 chars) for host capabilities, sessions, etc.
pub fn generate_token() -> String {
    generate_base58_csprng(DEFAULT_ADMIN_SECRET_LEN)
}

/// Validate that every character belongs strictly to the Base58 alphabet (no 0, O, I, l).
pub fn is_valid_base58(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| BASE58_ALPHABET.contains(&b))
}

/// Validate a 7-character case-sensitive Base58 public ID.
pub fn is_valid_public_id(s: &str) -> bool {
    s.len() == PUBLIC_ID_LEN && is_valid_base58(s)
}

/// Validate an administrative capability secret (32..=64 Base58 characters).
pub fn is_valid_admin_secret(s: &str) -> bool {
    (MIN_ADMIN_SECRET_LEN..=MAX_ADMIN_SECRET_LEN).contains(&s.len()) && is_valid_base58(s)
}

const ADJECTIVES: &[&str] = &[
    "Arctic",
    "Boreal",
    "Crisp",
    "Crystalline",
    "Frost",
    "Glacial",
    "Ice",
    "Nordic",
    "Polar",
    "Rime",
    "Silver",
    "Snow",
    "Winter",
    "Alpine",
    "Tundra",
    "Chill",
];

const NOUNS: &[&str] = &[
    "Fox", "Owl", "Lynx", "Seal", "Bear", "Hare", "Wolf", "Tern", "Orca", "Pine", "Peak", "Fjord",
    "Drift", "Shard", "Flake", "Ridge",
];

/// Generate an anonymous random display name for a peer in a file-sharing room.
pub fn generate_random_peer_name() -> String {
    let mut bytes = [0u8; 4];
    getrandom::fill(&mut bytes).expect("OS CSPRNG unavailable");
    let adj = ADJECTIVES[(bytes[0] as usize) % ADJECTIVES.len()];
    let noun = NOUNS[(bytes[1] as usize) % NOUNS.len()];
    let num = u16::from_be_bytes([bytes[2], bytes[3]]) % 90 + 10;
    format!("{adj} {noun} #{num}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn public_id_format_and_forbidden_chars() {
        let forbidden = ['0', 'O', 'I', 'l'];
        let mut seen = HashSet::new();
        for _ in 0..5_000 {
            let id = generate_public_id();
            assert_eq!(id.len(), PUBLIC_ID_LEN);
            assert!(is_valid_public_id(&id));
            for ch in forbidden {
                assert!(!id.contains(ch), "Forbidden char {ch} appeared in {id}");
            }
            assert!(seen.insert(id), "Unexpected collision in 5000 draws");
        }
    }

    #[test]
    fn forbidden_chars_rejected() {
        assert!(!is_valid_public_id("0hJ2bG3"));
        assert!(!is_valid_public_id("OhJ2bG3"));
        assert!(!is_valid_public_id("IhJ2bG3"));
        assert!(!is_valid_public_id("lhJ2bG3"));
        assert!(!is_valid_public_id("ahJ2bG")); // too short
        assert!(!is_valid_public_id("ahJ2bG34")); // too long
        assert!(is_valid_public_id("ahJ2bG3"));
        assert!(is_valid_public_id("p4Xn8Ws"));
    }

    #[test]
    fn admin_secret_bounds() {
        let s = generate_admin_secret();
        assert_eq!(s.len(), DEFAULT_ADMIN_SECRET_LEN);
        assert!(is_valid_admin_secret(&s));
        assert!(!is_valid_admin_secret(&"a".repeat(31)));
        assert!(is_valid_admin_secret(&"a".repeat(32)));
        assert!(is_valid_admin_secret(&"a".repeat(64)));
        assert!(!is_valid_admin_secret(&"a".repeat(65)));
        assert!(!is_valid_admin_secret(&format!("{}0", "a".repeat(43))));
    }

    #[test]
    fn chi_square_no_modulo_bias() {
        // Sample 58,000 characters; expected count per symbol = 1,000.
        // With unbiased rejection sampling, chi-square with 57 dof should stay well below 110.
        let sample = generate_base58_csprng(58_000);
        let mut counts = [0u64; 58];
        for b in sample.bytes() {
            let idx = BASE58_ALPHABET.iter().position(|&c| c == b).unwrap();
            counts[idx] += 1;
        }
        let expected = 1000.0;
        let chi_sq: f64 = counts
            .iter()
            .map(|&c| {
                let d = c as f64 - expected;
                (d * d) / expected
            })
            .sum();
        assert!(
            chi_sq < 120.0,
            "Chi-square too high (possible bias): {chi_sq}"
        );
    }
}
