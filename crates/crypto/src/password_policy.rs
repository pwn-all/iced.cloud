use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialKind {
    Pin,
    Password,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialStrength {
    Acceptable,
    Strong,
}

#[derive(Debug, Clone, Error, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", content = "message", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CredentialPolicyError {
    #[error("PIN or password must be at least 6 characters long.")]
    TooShort,
    #[error("PIN or password exceeds maximum length (256 characters).")]
    TooLong,
    #[error("Numeric PIN must contain digits only.")]
    InvalidPinCharacters,
    #[error("This PIN or password is too common and easily guessed. Choose a stronger one.")]
    TooCommon,
    #[error("Avoid simple repeated digits, sequences, or keyboard patterns.")]
    WeakPattern,
}

const COMMON_BLOCKLIST: &[&str] = &[
    "000000",
    "111111",
    "222222",
    "333333",
    "444444",
    "555555",
    "666666",
    "777777",
    "888888",
    "999999",
    "123456",
    "654321",
    "123123",
    "112233",
    "121212",
    "012345",
    "543210",
    "1234567",
    "12345678",
    "123456789",
    "1234567890",
    "00000000",
    "11111111",
    "696969",
    "420420",
    "135790",
    "246810",
    "102030",
    "111222",
    "123321",
    "100200",
    "987654",
    "qwerty",
    "qwertyuiop",
    "qwerty123",
    "asdfgh",
    "asdfghjkl",
    "zxcvbn",
    "zxcvbnm",
    "qazwsx",
    "1qaz2wsx",
    "password",
    "password1",
    "password123",
    "passw0rd",
    "p@ssword",
    "letmein",
    "welcome",
    "admin123",
    "administrator",
    "test123",
    "testing",
    "iloveyou",
    "monkey",
    "dragon",
    "baseball",
    "football",
    "sunshine",
    "princess",
    "shadow",
    "master",
    "trustno1",
    "abc123",
    "abcdef",
    "aaaaaa",
    "secret",
    "secret123",
    "icedcloud",
    "freeze",
    "098765",
    "123450",
    "555666",
    "789456",
    "147258",
    "258369",
    "159753",
    "321654",
];

const KEYBOARD_ROWS: &[&str] = &[
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "1234567890",
    "0987654321",
    "poiuytrewq",
    "lkjhgfdsa",
    "mnbvcxz",
];

/// Validate a user-chosen PIN or password strictly on the client before creating a room.
/// Returns `CredentialStrength` (advising >= 12 chars for sensitive data).
pub fn validate_credential(
    value: &str,
    kind: CredentialKind,
) -> Result<CredentialStrength, CredentialPolicyError> {
    let char_count = value.chars().count();
    if char_count < 6 {
        return Err(CredentialPolicyError::TooShort);
    }
    if char_count > 256 {
        return Err(CredentialPolicyError::TooLong);
    }
    if kind == CredentialKind::Pin && !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CredentialPolicyError::InvalidPinCharacters);
    }

    let lower = value.to_ascii_lowercase();
    if COMMON_BLOCKLIST.contains(&lower.as_str()) {
        return Err(CredentialPolicyError::TooCommon);
    }

    // Reject all identical chars (e.g. "aaaaaa", "77777777")
    let chars: Vec<char> = lower.chars().collect();
    if chars.iter().all(|&c| c == chars[0]) {
        return Err(CredentialPolicyError::WeakPattern);
    }

    // Reject simple periodic repetitions of length 1, 2, or 3 (e.g. "121212", "abcabc", "123123")
    for period in 1..=3 {
        if chars.len() >= period * 2 && chars.len().is_multiple_of(period) {
            let pattern = &chars[..period];
            if chars.chunks(period).all(|chunk| chunk == pattern) {
                return Err(CredentialPolicyError::WeakPattern);
            }
        }
    }

    // Reject paired repetitions like "112233", "aabbcc"
    if chars.len() >= 6 && chars.len().is_multiple_of(2) {
        let all_pairs = chars.chunks(2).all(|c| c[0] == c[1]);
        if all_pairs && chars.len() <= 8 {
            return Err(CredentialPolicyError::WeakPattern);
        }
    }

    // Reject strict ascending/descending single-step arithmetic sequences (e.g. "345678", "fedcba")
    if chars.len() >= 6 {
        let mut asc = true;
        let mut desc = true;
        for w in chars.windows(2) {
            let diff = (w[1] as i64) - (w[0] as i64);
            if diff != 1 {
                asc = false;
            }
            if diff != -1 {
                desc = false;
            }
        }
        if asc || desc {
            return Err(CredentialPolicyError::WeakPattern);
        }
    }

    // Reject contiguous keyboard row walks
    if lower.len() <= 10 && KEYBOARD_ROWS.iter().any(|row| row.contains(&lower)) {
        return Err(CredentialPolicyError::WeakPattern);
    }

    // Strength guidance: >= 12 chars (or >= 10 digit PIN) marked Strong; shorter marked Acceptable
    let strong = match kind {
        CredentialKind::Pin => char_count >= 10,
        CredentialKind::Password => char_count >= 12,
    };

    Ok(if strong {
        CredentialStrength::Strong
    } else {
        CredentialStrength::Acceptable
    })
}

/// Generate a cryptographically random numeric PIN of `digits` length (default >= 6)
/// guaranteed to pass `validate_credential`.
pub fn generate_secure_pin(digits: usize) -> String {
    let digits = digits.clamp(6, 16);
    let mut buf = [0u8; 32];
    loop {
        let mut pin = String::with_capacity(digits);
        while pin.len() < digits {
            getrandom::fill(&mut buf).expect("OS CSPRNG unavailable");
            for &b in &buf {
                if b < 250 {
                    pin.push((b'0' + (b % 10)) as char);
                    if pin.len() == digits {
                        break;
                    }
                }
            }
        }
        if validate_credential(&pin, CredentialKind::Pin).is_ok() {
            return pin;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_required_weak_pins_and_passwords() {
        let blocked_pins = [
            "000000", "111111", "222222", "123456", "654321", "123123", "112233", "121212",
            "345678", "987654", "12345",
        ];
        for p in blocked_pins {
            assert!(
                validate_credential(p, CredentialKind::Pin).is_err(),
                "PIN {p} must be rejected"
            );
        }

        let blocked_pw = ["qwerty", "asdfgh", "password", "test123", "abcdef", "12345"];
        for p in blocked_pw {
            assert!(
                validate_credential(p, CredentialKind::Password).is_err(),
                "Password {p} must be rejected"
            );
        }

        assert_eq!(
            validate_credential("839204", CredentialKind::Pin),
            Ok(CredentialStrength::Acceptable)
        );
        assert_eq!(
            validate_credential("glacier-fjord-9472", CredentialKind::Password),
            Ok(CredentialStrength::Strong)
        );

        let generated = generate_secure_pin(8);
        assert_eq!(generated.len(), 8);
        assert!(validate_credential(&generated, CredentialKind::Pin).is_ok());
    }

    #[test]
    fn credential_length_and_strength_use_characters_and_the_selected_policy() {
        use CredentialKind::*;
        use CredentialPolicyError::*;
        use CredentialStrength::*;
        assert_eq!(validate_credential("839204317", Pin), Ok(Acceptable));
        assert_eq!(validate_credential("8392043175", Pin), Ok(Strong));
        assert_eq!(validate_credential("8392043175", Password), Ok(Acceptable));
        assert_eq!(
            validate_credential("83920９", Pin),
            Err(InvalidPinCharacters)
        );
        assert_eq!(validate_credential("aéøöñ", Password), Err(TooShort));
        let long = "café".repeat(64);
        assert_eq!(validate_credential(&long, Password), Ok(Strong));
        assert_eq!(validate_credential(&(long + "!"), Password), Err(TooLong));
        for weak in ["öööööö", "zQzQzQ", "pOtPoT", "qqrrtt", "ponmlk", "ertyuio"] {
            assert_eq!(
                validate_credential(weak, Password),
                Err(WeakPattern),
                "{weak}"
            );
        }
    }
}
