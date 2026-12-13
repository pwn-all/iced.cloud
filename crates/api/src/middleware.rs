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
/// to harden against cross-origin CSRF and unauthorized API abuse.
pub async fn origin_validation_middleware(
    State(config): State<Arc<AppConfig>>,
    req: Request,
    next: Next,
) -> Response {
    let method = req.method().clone();
    if matches!(
        method,
        Method::POST | Method::PATCH | Method::PUT | Method::DELETE
    ) {
        match req
            .headers()
            .get(header::ORIGIN)
            .and_then(|v| v.to_str().ok())
        {
            Some(origin) => {
                let allowed = config
                    .allowed_origins
                    .iter()
                    .any(|o| o.eq_ignore_ascii_case(origin));
                if !allowed {
                    let err = ApiError::new(ErrorCode::Forbidden, "Cross-origin request rejected.");
                    return (StatusCode::FORBIDDEN, Json(ApiErrorEnvelope::from(err)))
                        .into_response();
                }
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
    next.run(req).await
}
