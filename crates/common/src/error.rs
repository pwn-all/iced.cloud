use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Standardized machine-readable error codes matching API Specification v1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    InvalidUrl,
    LinkUnavailable,
    GeoBlocked,
    VpnBlocked,
    TorBlocked,
    DeviceBlocked,
    UnsafeDestination,
    ReputationCheckUnavailable,
    PowRequired,
    PowInvalid,
    RateLimited,
    RoomUnavailable,
    RoomFrozen,
    AuthenticationFailed,
    PeerRejected,
    P2pUnavailable,
    CryptoNegotiationFailed,
    UnsupportedBrowser,
    TrackingPolicyConflict,
    PolicyConflict,
    Unauthorized,
    Forbidden,
    BadRequest,
    NotFound,
    ServiceUnavailable,
    InternalError,
}

impl ErrorCode {
    pub fn http_status_code(self) -> u16 {
        match self {
            Self::InvalidUrl
            | Self::BadRequest
            | Self::TrackingPolicyConflict
            | Self::PolicyConflict
            | Self::PowRequired
            | Self::PowInvalid
            | Self::UnsupportedBrowser
            | Self::CryptoNegotiationFailed
            | Self::P2pUnavailable => 400,
            Self::Unauthorized | Self::AuthenticationFailed => 401,
            Self::Forbidden
            | Self::GeoBlocked
            | Self::VpnBlocked
            | Self::TorBlocked
            | Self::DeviceBlocked
            | Self::UnsafeDestination
            | Self::PeerRejected => 403,
            Self::LinkUnavailable | Self::RoomUnavailable | Self::NotFound => 404,
            Self::RoomFrozen => 423,
            Self::RateLimited => 429,
            Self::ReputationCheckUnavailable | Self::ServiceUnavailable => 503,
            Self::InternalError => 500,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Error)]
#[error("{code:?}: {message}")]
pub struct ApiError {
    pub code: ErrorCode,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
}

impl ApiError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            details: None,
        }
    }

    pub fn with_details(mut self, details: serde_json::Value) -> Self {
        self.details = Some(details);
        self
    }

    pub fn link_unavailable() -> Self {
        Self::new(
            ErrorCode::LinkUnavailable,
            "This link has melted or is no longer available.",
        )
    }

    pub fn geo_blocked() -> Self {
        Self::new(
            ErrorCode::GeoBlocked,
            "This link is not available in your region.",
        )
    }

    pub fn tor_blocked() -> Self {
        Self::new(
            ErrorCode::TorBlocked,
            "Access via Tor is restricted for this link.",
        )
    }

    pub fn vpn_blocked() -> Self {
        Self::new(
            ErrorCode::VpnBlocked,
            "Access via VPN or anonymizing proxy is restricted for this link.",
        )
    }

    pub fn device_blocked() -> Self {
        Self::new(
            ErrorCode::DeviceBlocked,
            "This link is not available for your operating system.",
        )
    }

    pub fn rate_limited(retry_after_secs: u64) -> Self {
        Self::new(
            ErrorCode::RateLimited,
            "Too many requests. Please wait before trying again.",
        )
        .with_details(serde_json::json!({ "retry_after_seconds": retry_after_secs }))
    }

    pub fn room_frozen() -> Self {
        Self::new(
            ErrorCode::RoomFrozen,
            "Room temporarily frozen due to repeated failed authentication attempts.",
        )
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ApiErrorEnvelope {
    pub error: ApiError,
}

impl From<ApiError> for ApiErrorEnvelope {
    fn from(error: ApiError) -> Self {
        Self { error }
    }
}
