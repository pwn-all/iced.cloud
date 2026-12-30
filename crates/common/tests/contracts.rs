use iced_common::{
    error::ApiErrorEnvelope, ApiError, CountryCode, DeviceCategory, OsPlatform, SecretString,
};
use serde_json::json;

#[test]
fn denial_responses_distinguish_retries_from_policy_blocks() {
    for (error, status, code, reason) in [
        (ApiError::geo_blocked(), 403, "GEO_BLOCKED", "region"),
        (ApiError::vpn_blocked(), 403, "VPN_BLOCKED", "VPN"),
        (ApiError::tor_blocked(), 403, "TOR_BLOCKED", "Tor"),
        (
            ApiError::device_blocked(),
            403,
            "DEVICE_BLOCKED",
            "operating system",
        ),
        (
            ApiError::room_frozen(),
            423,
            "ROOM_FROZEN",
            "temporarily frozen",
        ),
        (
            ApiError::link_unavailable(),
            404,
            "LINK_UNAVAILABLE",
            "no longer available",
        ),
    ] {
        assert_eq!(error.code.http_status_code(), status);
        let wire = json!(ApiErrorEnvelope::from(error));
        assert_eq!(wire["error"]["code"], code);
        assert!(wire["error"]["message"].as_str().unwrap().contains(reason));
        assert!(wire["error"].get("details").is_none());
    }
    let limited = ApiError::rate_limited(73);
    assert_eq!(limited.code.http_status_code(), 429);
    assert_eq!(json!(limited)["details"], json!({"retry_after_seconds":73}));
}

#[test]
fn country_codes_normalize_ascii_and_reject_malformed_labels() {
    let code = CountryCode::parse("  dE\n").unwrap();
    assert_eq!(code.as_str(), "DE");
    assert_eq!(code.to_string(), "DE");
    for invalid in ["", "U", "usa", "é", "A2", "U S"] {
        assert!(CountryCode::parse(invalid).is_none());
    }
}

#[test]
fn analytics_labels_match_the_wire_format() {
    let platforms = OsPlatform::all();
    assert_eq!(
        json!(platforms),
        json!(["windows", "macos", "linux", "android", "ios", "other"])
    );
    for platform in platforms {
        assert_eq!(json!(platform), platform.as_str());
    }
    use DeviceCategory::*;
    for device in [Desktop, Mobile, Tablet, Bot, Unknown] {
        assert_eq!(json!(device), device.as_str());
    }
}

#[test]
fn owned_secrets_preserve_bytes_but_stay_redacted() {
    for value in ["", "é ", "a\0b"] {
        let secret = SecretString::from(value.to_owned());
        assert_eq!(secret.is_empty(), value.is_empty());
        assert_eq!(secret.len(), value.len());
        assert_eq!(secret.expose(), value);
        assert_eq!(format!("{secret:?}"), "[REDACTED]");
    }
}
