use crate::metrics::AppMetrics;
use axum::{
    extract::{Request, State},
    http::{header, HeaderValue, Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use iced_common::{error::ApiErrorEnvelope, ApiError, ErrorCode};
use iced_core::AppConfig;
use std::sync::Arc;
use std::time::Instant;

/// Lock-free privacy-preserving HTTP request metrics middleware (records ONLY status class & latency bucket).
pub async fn metrics_middleware(
    State(metrics): State<Arc<AppMetrics>>,
    req: Request,
    next: Next,
) -> Response {
    if req.uri().path() == "/metrics" {
        return next.run(req).await;
    }
    let started = Instant::now();
    let resp = next.run(req).await;
    let elapsed_ms = started.elapsed().as_millis().min(u64::MAX as u128) as u64;
    metrics.record_http_request(resp.status().as_u16(), elapsed_ms);
    resp
}

/// Enforce strict HTTP security headers on every response.
/// CSP allows WebAssembly compilation (`'wasm-unsafe-eval'`) without permitting `'unsafe-eval'`
/// or any external CDN scripts/fonts.
pub async fn security_headers_middleware(req: Request, next: Next) -> Response {
    let is_api = req.uri().path().starts_with("/api/");
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();

    headers.insert(
        header::STRICT_TRANSPORT_SECURITY,
        HeaderValue::from_static("max-age=63072000; includeSubDomains; preload"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; worker-src 'self' blob:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'",
        ),
    );
    headers.insert(
        header::HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static(
            "geolocation=(), microphone=(), camera=(), payment=(), usb=(), interest-cohort=(), local-network=(self), local-network-access=(self)",
        ),
    );
    headers.insert(
        header::HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );

    if is_api {
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store, no-cache, must-revalidate"),
        );
    }

    resp
}

/// Validate `Origin` header on state-changing HTTP requests (POST/PATCH/PUT/DELETE)
/// and handle strict allowlist-only CORS (including `OPTIONS` preflight) so an independent
/// static frontend (e.g. GitHub Pages or downloaded local bundle) can talk to any
/// `iced.cloud` backend whose `ICED_ALLOWED_ORIGINS` explicitly permits that origin.
pub async fn origin_validation_middleware(
    State(config): State<Arc<AppConfig>>,
    req: Request,
    next: Next,
) -> Response {
    let method = req.method().clone();
    let origin_hdr = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    let origin_allowed = origin_hdr.as_deref().is_some_and(|origin| {
        config
            .allowed_origins
            .iter()
            .any(|o| o.eq_ignore_ascii_case(origin))
    });

    // Handle CORS preflight requests strictly against the explicit allowlist
    if method == Method::OPTIONS {
        if let Some(ref origin) = origin_hdr {
            if origin_allowed {
                let mut resp = StatusCode::NO_CONTENT.into_response();
                apply_cors_headers(resp.headers_mut(), origin);
                return resp;
            }
            let err = ApiError::new(ErrorCode::Forbidden, "Cross-origin preflight rejected.");
            return (StatusCode::FORBIDDEN, Json(ApiErrorEnvelope::from(err))).into_response();
        }
    }

    if matches!(
        method,
        Method::POST | Method::PATCH | Method::PUT | Method::DELETE
    ) {
        match origin_hdr.as_deref() {
            Some(_) if origin_allowed => {}
            Some(_) => {
                let err = ApiError::new(ErrorCode::Forbidden, "Cross-origin request rejected.");
                return (StatusCode::FORBIDDEN, Json(ApiErrorEnvelope::from(err))).into_response();
            }
            None if config.production_mode => {
                let err = ApiError::new(
                    ErrorCode::Forbidden,
                    "Missing Origin header on state-changing request.",
                );
                return (StatusCode::FORBIDDEN, Json(ApiErrorEnvelope::from(err))).into_response();
            }
            None => {}
        }
    }

    let mut resp = next.run(req).await;
    if let Some(ref origin) = origin_hdr {
        if origin_allowed {
            apply_cors_headers(resp.headers_mut(), origin);
        }
    }
    resp
}

fn apply_cors_headers(headers: &mut header::HeaderMap, origin: &str) {
    if let Ok(val) = HeaderValue::from_str(origin) {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, val);
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
            HeaderValue::from_static("true"),
        );
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("GET, POST, PATCH, PUT, DELETE, OPTIONS"),
        );
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static("Content-Type, X-CSRF-Token"),
        );
        headers.insert(
            header::ACCESS_CONTROL_MAX_AGE,
            HeaderValue::from_static("600"),
        );
        headers.append(header::VARY, HeaderValue::from_static("Origin"));
    }
}
