use crate::accounts::{
    LoginFinishRequest, LoginStartRequest, RegisterFinishRequest, RegisterStartRequest,
};
use crate::admin::{
    AdminAbuseListQuery, AdminLoginRequest, AdminSetupRequest, ModerateResourceRequest,
    ResourceReportsQuery, UpdateAbuseReportRequest, ADMIN_PANEL_SESSION_TTL_SECS,
};
use crate::relay::relay_ws_handler;
use crate::ws::signaling_ws_handler;
use crate::AppState;
use axum::{
    extract::{ConnectInfo, DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{get, patch, post},
    Json, Router,
};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use iced_common::{error::ApiErrorEnvelope, ApiError, ErrorCode};
use iced_core::extract_client_ip;
use iced_links::{
    service::RequestHeadersContext, AbuseReportRequest, CreateLinkRequest, PreviewUrlRequest,
    ResolveLinkRequest, UpdateLinkPolicyRequest,
};
use iced_rooms::{CreateRoomRequest, HostRoomActionRequest, RequestAdmissionRequest};
use iced_security::UserAgentAnalyzer;
use iced_storage::DynamicPowSettings;
use serde::Deserialize;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use time::Duration as CookieDuration;

const MGMT_COOKIE_NAME: &str = "iced_mgmt_session";
const ACCT_COOKIE_NAME: &str = "iced_account_session";
const PANEL_COOKIE_NAME: &str = "iced_panel_session";
const MAX_HTTP_BODY_BYTES: usize = 64 * 1024;

pub fn build_router(state: Arc<AppState>) -> Router {
    let api_v1 = Router::new()
        // URL Shortener
        .route("/links/preview", post(preview_url_handler))
        .route(
            "/links/create-challenge",
            post(create_link_challenge_handler),
        )
        .route("/links", post(create_link_handler))
        .route("/links/challenge", post(link_challenge_handler))
        .route("/links/resolve", post(link_resolve_handler))
        // Private Capability Management
        .route("/manage/session", post(manage_session_handler))
        .route(
            "/manage/links/{id}",
            get(manage_get_link_handler)
                .patch(manage_update_link_handler)
                .delete(manage_delete_link_handler),
        )
        .route(
            "/manage/links/{id}/analytics",
            get(manage_analytics_handler),
        )
        .route(
            "/manage/links/{id}/rotate-key",
            post(manage_rotate_key_handler),
        )
        // File Sharing Rooms (ZERO file upload endpoints!)
        .route("/rooms", post(create_room_handler))
        .route("/rooms/admission", post(room_admission_handler))
        .route("/rooms/close", post(room_close_handler))
        .route("/rooms/unlock", post(room_unlock_handler))
        .route("/rooms/rotate", post(room_rotate_handler))
        .route("/rooms/ice", post(room_ice_refresh_handler))
        .route("/signaling", get(signaling_ws_handler))
        .route("/relay", get(relay_ws_handler))
        // Abuse reporting (PoW-protected, anti-flood, zero existence oracle)
        .route("/abuse/challenge", post(abuse_challenge_handler))
        .route("/abuse/report", post(report_abuse_handler))
        // Hidden Admin Moderation Console (one-time /admin/setup -> /{hash}/admin)
        .route("/admin/setup/status", get(admin_setup_status_handler))
        .route("/admin/setup", post(admin_setup_handler))
        .route("/admin/{hash}/login", post(admin_panel_login_handler))
        .route("/admin/{hash}/logout", post(admin_panel_logout_handler))
        .route("/admin/{hash}/me", get(admin_panel_me_handler))
        .route("/admin/{hash}/abuse", get(admin_panel_list_abuse_handler))
        .route(
            "/admin/{hash}/abuse/resources/{resource_type}/{resource_id}/reports",
            get(admin_panel_resource_reports_handler)
                .delete(admin_panel_delete_resource_reports_handler),
        )
        .route(
            "/admin/{hash}/abuse/resources/{resource_type}/{resource_id}/moderate",
            post(admin_panel_moderate_resource_handler),
        )
        .route(
            "/admin/{hash}/abuse/{id}",
            patch(admin_panel_update_abuse_handler).delete(admin_panel_delete_abuse_handler),
        )
        .route(
            "/admin/{hash}/settings/pow",
            get(admin_panel_get_pow_settings_handler).put(admin_panel_update_pow_settings_handler),
        )
        // Optional Passkey / WebAuthn Accounts
        .route("/accounts/register/start", post(acct_register_start))
        .route("/accounts/register/finish", post(acct_register_finish))
        .route("/accounts/login/start", post(acct_login_start))
        .route("/accounts/login/finish", post(acct_login_finish))
        .route("/accounts/logout", post(acct_logout))
        .route("/accounts/me", get(acct_me).delete(acct_delete))
        .route("/accounts/links", get(acct_links));

    Router::new()
        .nest("/api/v1", api_v1)
        // Safe static HTML shells for /l and /f (generic OG tags; GET/HEAD never resolve or consume opens!)
        .route("/l", get(safe_link_shell_handler))
        .route("/f", get(safe_room_shell_handler))
        .route("/healthz", get(healthz_handler))
        .route("/readyz", get(readyz_handler))
        .route("/metrics", get(metrics_handler))
        .layer(DefaultBodyLimit::max(MAX_HTTP_BODY_BYTES))
        .layer(axum::middleware::from_fn_with_state(
            state.config.clone(),
            crate::middleware::origin_validation_middleware,
        ))
        .layer(axum::middleware::from_fn(
            crate::middleware::security_headers_middleware,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state.metrics.clone(),
            crate::middleware::metrics_middleware,
        ))
        .with_state(state)
}

fn api_err_response(err: ApiError) -> Response {
    let status = StatusCode::from_u16(err.code.http_status_code())
        .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    (status, Json(ApiErrorEnvelope::from(err))).into_response()
}

pub(crate) fn client_ip_from(state: &AppState, peer: SocketAddr, headers: &HeaderMap) -> IpAddr {
    // Some proxies add a line of their own instead of extending the client's one
    let forwarded_for: Vec<&str> = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    extract_client_ip(
        peer.ip(),
        (!forwarded_for.is_empty())
            .then(|| forwarded_for.join(","))
            .as_deref(),
        headers.get("x-real-ip").and_then(|v| v.to_str().ok()),
        &state.config.trusted_proxies,
    )
}

fn hdr_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

/// `None` for visitors without a valid session. An outage is an error, so a signed-in user's link
/// is never created as an anonymous one.
async fn optional_account_user_id(
    state: &AppState,
    jar: &CookieJar,
) -> Result<Option<uuid::Uuid>, ApiError> {
    let Some(cookie) = jar.get(ACCT_COOKIE_NAME) else {
        return Ok(None);
    };
    match state.accounts.validate_session(cookie.value(), None).await {
        Ok(s) => Ok(Some(s.user_id)),
        Err(e) if e.code == ErrorCode::Unauthorized => Ok(None),
        Err(e) => Err(e),
    }
}

// --- Safe HTML Shells (Messenger Preview Protection) ---

async fn safe_link_shell_handler() -> Html<&'static str> {
    Html(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>iced.cloud — Freeze. Share. Disappear.</title>
<meta property="og:title" content="iced.cloud — Ephemeral Link" />
<meta property="og:description" content="Freeze. Share. Disappear. Privacy-first temporary link sharing." />
<meta property="og:type" content="website" />
<meta name="robots" content="noindex, nofollow" />
</head>
<body style="background:#080E16;color:#DDF3FF;font-family:system-ui,sans-serif;display:grid;place-items:center;min-height:100vh;margin:0">
<main style="text-align:center"><h1>iced.cloud</h1><p>Open this page in a JavaScript-enabled browser to resolve the protected link.</p></main>
</body>
</html>"#,
    )
}

async fn safe_room_shell_handler() -> Html<&'static str> {
    Html(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>iced.cloud — Direct Encrypted File Room</title>
<meta property="og:title" content="iced.cloud — File Sharing Room" />
<meta property="og:description" content="End-to-end encrypted peer-to-peer file transfer." />
<meta property="og:type" content="website" />
<meta name="robots" content="noindex, nofollow" />
</head>
<body style="background:#080E16;color:#DDF3FF;font-family:system-ui,sans-serif;display:grid;place-items:center;min-height:100vh;margin:0">
<main style="text-align:center"><h1>iced.cloud</h1><p>Open this page in a WebRTC + WebAssembly capable browser to join the encrypted room.</p></main>
</body>
</html>"#,
    )
}

// --- Health & Readiness ---

async fn healthz_handler() -> impl IntoResponse {
    (StatusCode::OK, Json(serde_json::json!({ "status": "ok" })))
}

async fn readyz_handler(State(state): State<Arc<AppState>>) -> Response {
    let limit = std::time::Duration::from_secs(2);
    let (db, vk) = tokio::join!(
        tokio::time::timeout(limit, state.link_repo.health_check()),
        tokio::time::timeout(limit, state.ephemeral.ping()),
    );
    let db_ok = matches!(db, Ok(Ok(())));
    let vk_ok = matches!(vk, Ok(Ok(())));
    let geoip_loaded = state.geoip.is_available();
    let feed_stats = state.reputation.feed_stats();
    if db_ok && vk_ok {
        (
            StatusCode::OK,
            Json(serde_json::json!({
                "status": "ready",
                "postgres": true,
                "valkey": true,
                "geoip_country_loaded": geoip_loaded,
                "reputation_feeds": feed_stats,
            })),
        )
            .into_response()
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "status": "degraded",
                "postgres": db_ok,
                "valkey": vk_ok,
                "geoip_country_loaded": geoip_loaded,
                "reputation_feeds": feed_stats,
            })),
        )
            .into_response()
    }
}

// --- URL Shortener Handlers ---

async fn preview_url_handler(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    Json(req): Json<PreviewUrlRequest>,
) -> Response {
    let is_reg = match optional_account_user_id(&state, &jar).await {
        Ok(user) => user.is_some(),
        Err(e) => return api_err_response(e),
    };
    match state.links.preview_url(&req, is_reg) {
        Ok(res) => (StatusCode::OK, Json(res)).into_response(),
        Err(e) => api_err_response(e),
    }
}

#[derive(Deserialize)]
struct CreateLinkChallengeRequest {
    client_session: String,
}

async fn create_link_challenge_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<CreateLinkChallengeRequest>,
) -> Response {
    let ip = client_ip_from(&state, addr, &headers);
    match state
        .links
        .issue_create_link_pow_challenge(&req.client_session, ip)
        .await
    {
        Ok(env) => (StatusCode::OK, Json(env)).into_response(),
        Err(e) => api_err_response(e),
    }
}

async fn create_link_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    jar: CookieJar,
    Json(req): Json<CreateLinkRequest>,
) -> Response {
    let ip = client_ip_from(&state, addr, &headers);
    let user_id = match optional_account_user_id(&state, &jar).await {
        Ok(user) => user,
        Err(e) => return api_err_response(e),
    };
    match state.links.create_link(req, user_id, ip).await {
        Ok(res) => (StatusCode::CREATED, Json(res)).into_response(),
        Err(e) => api_err_response(e),
    }
}

#[derive(Deserialize)]
struct ChallengeRequest {
    id: String,
    client_session: String,
}

async fn link_challenge_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<ChallengeRequest>,
) -> Response {
    let ip = client_ip_from(&state, addr, &headers);
    let ctx = RequestHeadersContext {
        client_ip: ip,
        user_agent: hdr_str(&headers, "user-agent"),
        sec_ch_ua_platform: hdr_str(&headers, "sec-ch-ua-platform"),
        sec_ch_ua_mobile: hdr_str(&headers, "sec-ch-ua-mobile"),
    };
    match state
        .links
        .issue_pow_challenge(&req.id, &req.client_session, ctx)
        .await
    {
        Ok(ch) => (StatusCode::OK, Json(ch)).into_response(),
        Err(e) => api_err_response(e),
    }
}

async fn link_resolve_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<ResolveLinkRequest>,
) -> Response {
    let ip = client_ip_from(&state, addr, &headers);
    let ctx = RequestHeadersContext {
        client_ip: ip,
        user_agent: hdr_str(&headers, "user-agent"),
        sec_ch_ua_platform: hdr_str(&headers, "sec-ch-ua-platform"),
        sec_ch_ua_mobile: hdr_str(&headers, "sec-ch-ua-mobile"),
    };
    match state.links.resolve_link(req, ctx).await {
        Ok(res) => (StatusCode::OK, Json(res)).into_response(),
        Err(e) => api_err_response(e),
    }
}

// --- Private Capability Management Handlers ---

#[derive(Deserialize)]
struct ManageSessionRequest {
    id: String,
    admin_secret: String,
}

async fn manage_session_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    jar: CookieJar,
    Json(req): Json<ManageSessionRequest>,
) -> Response {
    let ip = client_ip_from(&state, addr, &headers);
    match state
        .links
        .authorize_management(&req.id, &req.admin_secret, ip)
        .await
    {
        Ok(res) => {
            let cookie = Cookie::build((MGMT_COOKIE_NAME, res.session_token.clone()))
                .path("/api/v1/manage")
                .http_only(true)
                .secure(state.config.cookie_secure)
                .same_site(SameSite::Strict)
                .max_age(CookieDuration::seconds(res.expires_in_secs as i64))
                .build();
            let jar = jar.add(cookie);
            (
                StatusCode::OK,
                jar,
                Json(serde_json::json!({
                    "csrf_token": res.csrf_token,
                    "expires_in_secs": res.expires_in_secs,
                })),
            )
                .into_response()
        }
        Err(e) => api_err_response(e),
    }
}

async fn authorize_link_manager(
    state: &AppState,
    link_id: &str,
    jar: &CookieJar,
    headers: &HeaderMap,
    require_csrf: bool,
) -> Result<iced_storage::LinkRecord, ApiError> {
    let csrf = if require_csrf {
        Some(hdr_str(headers, "x-csrf-token").unwrap_or(""))
    } else {
        None
    };

    // 1. Check capability management session cookie
    if let Some(cookie) = jar.get(MGMT_COOKIE_NAME) {
        match state
            .links
            .validate_management_session(cookie.value(), link_id, csrf)
            .await
        {
            Err(e) if matches!(e.code, ErrorCode::Unauthorized | ErrorCode::Forbidden) => {}
            // An outage is not a lost login
            other => return other,
        }
    }

    // 2. Or check registered account owner session
    if let Some(acct_cookie) = jar.get(ACCT_COOKIE_NAME) {
        let sess = state
            .accounts
            .validate_session(acct_cookie.value(), csrf)
            .await?;
        let Some(link) = state.links.get_link_raw(link_id).await? else {
            return Err(ApiError::link_unavailable());
        };
        if link.owner_user_id == Some(sess.user_id) {
            return Ok(link);
        }
    }

    Err(ApiError::new(
        ErrorCode::Unauthorized,
        "Management authorization required.",
    ))
}

async fn manage_get_link_handler(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    jar: CookieJar,
    headers: HeaderMap,
) -> Response {
    match authorize_link_manager(&state, &id, &jar, &headers, false).await {
        Ok(link) => (
            StatusCode::OK,
            Json(state.links.build_management_info(&link)),
        )
            .into_response(),
        Err(e) => api_err_response(e),
    }
}

#[derive(Deserialize)]
struct AnalyticsQuery {
    #[serde(default)]
    granularity: iced_storage::AnalyticsGranularity,
}

async fn manage_analytics_handler(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Query(query): Query<AnalyticsQuery>,
    jar: CookieJar,
    headers: HeaderMap,
) -> Response {
    if let Err(e) = authorize_link_manager(&state, &id, &jar, &headers, false).await {
        return api_err_response(e);
    }
    match state.links.get_analytics(&id, query.granularity).await {
        Ok(summary) => (StatusCode::OK, Json(summary)).into_response(),
        Err(e) => api_err_response(e),
    }
}

async fn manage_update_link_handler(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(req): Json<UpdateLinkPolicyRequest>,
) -> Response {
    let link = match authorize_link_manager(&state, &id, &jar, &headers, true).await {
        Ok(l) => l,
        Err(e) => return api_err_response(e),
    };
    match state.links.update_policies(&link, req).await {
        Ok(info) => (StatusCode::OK, Json(info)).into_response(),
        Err(e) => api_err_response(e),
    }
}

async fn manage_delete_link_handler(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    jar: CookieJar,
    headers: HeaderMap,
) -> Response {
    if let Err(e) = authorize_link_manager(&state, &id, &jar, &headers, true).await {
        return api_err_response(e);
    }
    match state.links.delete_link(&id).await {
        Ok(()) => (StatusCode::OK, Json(serde_json::json!({ "deleted": true }))).into_response(),
        Err(e) => api_err_response(e),
    }
}

async fn manage_rotate_key_handler(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    jar: CookieJar,
    headers: HeaderMap,
) -> Response {
    let link = match authorize_link_manager(&state, &id, &jar, &headers, true).await {
        Ok(link) => link,
        Err(e) => return api_err_response(e),
    };
    let csrf = hdr_str(&headers, "x-csrf-token").unwrap_or("");
    let session = jar.get(MGMT_COOKIE_NAME).map(|c| (c.value(), csrf));
    let version = link.admin_key_version;
    match state.links.rotate_admin_key(&id, version, session).await {
        Ok((new_secret, new_admin_url)) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "admin_secret": new_secret,
                "admin_url": new_admin_url,
            })),
        )
            .into_response(),
        Err(e) => api_err_response(e),
    }
}

// --- File Sharing Room Handlers ---

async fn create_room_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<CreateRoomRequest>,
) -> Response {
    let ip = client_ip_from(&state, addr, &headers);
    match state.rooms.create_room(req, ip).await {
        Ok(res) => (StatusCode::CREATED, Json(res)).into_response(),
        Err(e) => api_err_response(e),
    }
}

async fn room_admission_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<RequestAdmissionRequest>,
) -> Response {
    let ip = client_ip_from(&state, addr, &headers);
    let env = UserAgentAnalyzer::analyze(
        hdr_str(&headers, "user-agent"),
        hdr_str(&headers, "sec-ch-ua-platform"),
        hdr_str(&headers, "sec-ch-ua-mobile"),
        None,
    );
    match state
        .rooms
        .request_admission(
            &req.room_id,
            ip,
            env.browser_family,
            env.os.as_str().to_string(),
        )
        .await
    {
        Ok(res) => (StatusCode::OK, Json(res)).into_response(),
        Err(e) => api_err_response(e),
    }
}

async fn room_close_handler(
    State(state): State<Arc<AppState>>,
    Json(req): Json<HostRoomActionRequest>,
) -> Response {
    match state.rooms.close_room(&req.room_id, &req.host_token).await {
        Ok(room_uid) => {
            crate::relay::close_room(&room_uid); // Without waiting for the broadcast
            state
                .signaling
                .notify_room_closed(&room_uid, "Host closed the room.")
                .await;
            (StatusCode::OK, Json(serde_json::json!({ "closed": true }))).into_response()
        }
        Err(e) => api_err_response(e),
    }
}

async fn room_unlock_handler(
    State(state): State<Arc<AppState>>,
    Json(req): Json<HostRoomActionRequest>,
) -> Response {
    match state.rooms.unlock_room(&req.room_id, &req.host_token).await {
        Ok(room) => (
            StatusCode::OK,
            Json(serde_json::json!({ "room_id": room.room_id, "state": room.state })),
        )
            .into_response(),
        Err(e) => api_err_response(e),
    }
}

/// Limit host actions that hand out something new each time: a permanently reserved
/// invitation ID, or TURN credentials.
async fn check_host_action_limit(
    state: &AppState,
    scope: &str,
    peer: SocketAddr,
    headers: &HeaderMap,
) -> Result<(), ApiError> {
    let ip = client_ip_from(state, peer, headers);
    let limiter = state.rooms.rate_limiter();
    limiter.check_client_window(scope, ip, 20, 60).await
}

async fn room_rotate_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<HostRoomActionRequest>,
) -> Response {
    if let Err(e) = check_host_action_limit(&state, "room_rotate_ip", addr, &headers).await {
        return api_err_response(e);
    }
    match state
        .rooms
        .rotate_invitation(&req.room_id, &req.host_token)
        .await
    {
        Ok(res) => {
            // Atomically migrate the live SignalingHub across ALL cluster replicas!
            state
                .signaling
                .migrate_room_id(
                    &res.room_uid,
                    &res.old_room_id,
                    &res.new_room_id,
                    res.rotation_epoch,
                )
                .await;
            (StatusCode::OK, Json(res)).into_response()
        }
        Err(e) => api_err_response(e),
    }
}

async fn room_ice_refresh_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<HostRoomActionRequest>,
) -> Response {
    if let Err(e) = check_host_action_limit(&state, "room_ice_ip", addr, &headers).await {
        return api_err_response(e);
    }
    match state
        .rooms
        .refresh_host_ice(&req.room_id, &req.host_token)
        .await
    {
        Ok(ice_servers) => (
            StatusCode::OK,
            Json(serde_json::json!({ "ice_servers": ice_servers })),
        )
            .into_response(),
        Err(e) => api_err_response(e),
    }
}

// --- Abuse Reporting ---

#[derive(Deserialize)]
struct AbuseChallengeRequest {
    resource_id: String,
    client_session: String,
}

async fn abuse_challenge_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<AbuseChallengeRequest>,
) -> Response {
    let ip = client_ip_from(&state, addr, &headers);
    match state
        .links
        .issue_abuse_pow_challenge(&req.resource_id, &req.client_session, ip)
        .await
    {
        Ok(challenge) => (StatusCode::OK, Json(challenge)).into_response(),
        Err(e) => api_err_response(e),
    }
}

async fn report_abuse_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<AbuseReportRequest>,
) -> Response {
    let ip = client_ip_from(&state, addr, &headers);
    let rooms = state.rooms.clone();
    match state
        .links
        .report_abuse(req, ip, move |room_id| async move {
            rooms.is_reportable_room(&room_id).await
        })
        .await
    {
        Ok(outcome) => (
            StatusCode::ACCEPTED,
            Json(serde_json::json!({
                "status": "received",
                "reference": outcome.reference,
            })),
        )
            .into_response(),
        Err(e) => api_err_response(e),
    }
}

// --- Optional WebAuthn / Passkey Accounts ---

async fn acct_register_start(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<RegisterStartRequest>,
) -> Response {
    if !state.config.registration_enabled {
        return api_err_response(ApiError::new(
            ErrorCode::Forbidden,
            "Account registration is temporarily disabled.",
        ));
    }
    let ip = client_ip_from(&state, addr, &headers);
    match state.accounts.register_start(req, ip).await {
        Ok(res) => (StatusCode::OK, Json(res)).into_response(),
        Err(e) => api_err_response(e),
    }
}

async fn acct_register_finish(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    Json(req): Json<RegisterFinishRequest>,
) -> Response {
    if !state.config.registration_enabled {
        return api_err_response(ApiError::new(
            ErrorCode::Forbidden,
            "Account registration is temporarily disabled.",
        ));
    }
    match state.accounts.register_finish(req).await {
        Ok(res) => {
            let cookie = build_account_cookie(&state, res.session_token.clone());
            (
                StatusCode::CREATED,
                jar.add(cookie),
                Json(serde_json::json!({
                    "user_id": res.user_id,
                    "handle": res.handle,
                    "display_name": res.display_name,
                    "csrf_token": res.csrf_token,
                })),
            )
                .into_response()
        }
        Err(e) => api_err_response(e),
    }
}

async fn acct_login_start(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<LoginStartRequest>,
) -> Response {
    let ip = client_ip_from(&state, addr, &headers);
    match state.accounts.login_start(req, ip).await {
        Ok(res) => (StatusCode::OK, Json(res)).into_response(),
        Err(e) => api_err_response(e),
    }
}

async fn acct_login_finish(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    Json(req): Json<LoginFinishRequest>,
) -> Response {
    let old = jar.get(ACCT_COOKIE_NAME).map(|c| c.value().to_string());
    match state.accounts.login_finish(req, old.as_deref()).await {
        Ok(res) => {
            let cookie = build_account_cookie(&state, res.session_token.clone());
            (
                StatusCode::OK,
                jar.add(cookie),
                Json(serde_json::json!({
                    "user_id": res.user_id,
                    "handle": res.handle,
                    "display_name": res.display_name,
                    "csrf_token": res.csrf_token,
                })),
            )
                .into_response()
        }
        Err(e) => api_err_response(e),
    }
}

async fn acct_logout(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    headers: HeaderMap,
) -> Response {
    let Some(cookie) = jar.get(ACCT_COOKIE_NAME) else {
        return (
            StatusCode::OK,
            Json(serde_json::json!({ "logged_out": true })),
        )
            .into_response();
    };
    let csrf = hdr_str(&headers, "x-csrf-token").unwrap_or("");
    if let Err(e) = state
        .accounts
        .validate_session(cookie.value(), Some(csrf))
        .await
    {
        return api_err_response(e);
    }
    if let Err(e) = state.accounts.revoke_session(cookie.value()).await {
        return api_err_response(e);
    }
    let removal = clear_account_cookie(&state);
    (
        StatusCode::OK,
        jar.add(removal),
        Json(serde_json::json!({ "logged_out": true })),
    )
        .into_response()
}

async fn acct_me(State(state): State<Arc<AppState>>, jar: CookieJar) -> Response {
    let Some(cookie) = jar.get(ACCT_COOKIE_NAME) else {
        return api_err_response(ApiError::new(ErrorCode::Unauthorized, "Not signed in."));
    };
    let sess = match state.accounts.validate_session(cookie.value(), None).await {
        Ok(s) => s,
        Err(e) => return api_err_response(e),
    };
    match state.accounts.get_me(&sess).await {
        Ok(mut me) => {
            me.max_link_lifetime_days = i64::from(
                state
                    .admin_panel
                    .get_pow_settings()
                    .registered_link_lifetime_days,
            );
            (StatusCode::OK, Json(me)).into_response()
        }
        Err(e) => api_err_response(e),
    }
}

async fn acct_delete(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    headers: HeaderMap,
) -> Response {
    let Some(cookie) = jar.get(ACCT_COOKIE_NAME) else {
        return api_err_response(ApiError::new(ErrorCode::Unauthorized, "Not signed in."));
    };
    let csrf = hdr_str(&headers, "x-csrf-token").unwrap_or("");
    let sess = match state
        .accounts
        .validate_session(cookie.value(), Some(csrf))
        .await
    {
        Ok(s) => s,
        Err(e) => return api_err_response(e),
    };
    match state
        .accounts
        .delete_account(sess.user_id, cookie.value())
        .await
    {
        Ok(()) => {
            let removal = clear_account_cookie(&state);
            (
                StatusCode::OK,
                jar.add(removal),
                Json(serde_json::json!({ "deleted": true })),
            )
                .into_response()
        }
        Err(e) => api_err_response(e),
    }
}

async fn acct_links(State(state): State<Arc<AppState>>, jar: CookieJar) -> Response {
    let Some(cookie) = jar.get(ACCT_COOKIE_NAME) else {
        return api_err_response(ApiError::new(ErrorCode::Unauthorized, "Not signed in."));
    };
    let sess = match state.accounts.validate_session(cookie.value(), None).await {
        Ok(s) => s,
        Err(e) => return api_err_response(e),
    };
    match state.links.list_user_links(sess.user_id).await {
        Ok(links) => (StatusCode::OK, Json(serde_json::json!({ "links": links }))).into_response(),
        Err(e) => api_err_response(e),
    }
}

fn build_account_cookie(state: &AppState, token: String) -> Cookie<'static> {
    Cookie::build((ACCT_COOKIE_NAME, token))
        .path("/api/v1")
        .http_only(true)
        .secure(state.config.cookie_secure)
        .same_site(SameSite::Strict)
        .max_age(CookieDuration::seconds(
            crate::accounts::ACCOUNT_SESSION_TTL_SECS as i64,
        ))
        .build()
}

fn clear_account_cookie(state: &AppState) -> Cookie<'static> {
    Cookie::build((ACCT_COOKIE_NAME, ""))
        .path("/api/v1")
        .http_only(true)
        .secure(state.config.cookie_secure)
        .same_site(SameSite::Strict)
        .max_age(CookieDuration::seconds(0))
        .build()
}

// --- Hidden Admin Panel Handlers (/admin/setup -> /{hash}/admin) ---

fn build_panel_cookie(state: &AppState, token: String) -> Cookie<'static> {
    Cookie::build((PANEL_COOKIE_NAME, token))
        .path("/api/v1/admin")
        .http_only(true)
        .secure(state.config.cookie_secure)
        .same_site(SameSite::Strict)
        .max_age(CookieDuration::seconds(ADMIN_PANEL_SESSION_TTL_SECS as i64))
        .build()
}

fn clear_panel_cookie(state: &AppState) -> Cookie<'static> {
    Cookie::build((PANEL_COOKIE_NAME, ""))
        .path("/api/v1/admin")
        .http_only(true)
        .secure(state.config.cookie_secure)
        .same_site(SameSite::Strict)
        .max_age(CookieDuration::seconds(0))
        .build()
}

async fn admin_setup_status_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let ip = client_ip_from(&state, addr, &headers);
    match state.admin_panel.check_setup_status(ip).await {
        Ok(false) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "initialized": false,
                "setup_token_required": state.admin_panel.requires_setup_token(),
            })),
        )
            .into_response(),
        Ok(true) => api_err_response(ApiError::new(ErrorCode::NotFound, "Not found.")),
        Err(e) => api_err_response(e),
    }
}

async fn admin_setup_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<AdminSetupRequest>,
) -> Response {
    let ip = client_ip_from(&state, addr, &headers);
    match state.admin_panel.complete_setup(req, ip).await {
        Ok(res) => (StatusCode::CREATED, Json(res)).into_response(),
        Err(e) => api_err_response(e),
    }
}

async fn admin_panel_login_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(hash): Path<String>,
    headers: HeaderMap,
    jar: CookieJar,
    Json(req): Json<AdminLoginRequest>,
) -> Response {
    let ip = client_ip_from(&state, addr, &headers);
    match state.admin_panel.login(&hash, req, ip).await {
        Ok(res) => {
            let cookie = build_panel_cookie(&state, res.session_token);
            (
                StatusCode::OK,
                jar.add(cookie),
                Json(serde_json::json!({
                    "csrf_token": res.csrf_token,
                    "expires_in_secs": res.expires_in_secs,
                })),
            )
                .into_response()
        }
        Err(e) => api_err_response(e),
    }
}

async fn admin_panel_logout_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(hash): Path<String>,
    jar: CookieJar,
    headers: HeaderMap,
) -> Response {
    let ip = client_ip_from(&state, addr, &headers);
    let session = jar.get(PANEL_COOKIE_NAME).map(|c| c.value());
    let csrf = hdr_str(&headers, "x-csrf-token").unwrap_or("");
    if let Err(e) = state
        .admin_panel
        .validate_session(&hash, session, Some(csrf), Some(ip))
        .await
    {
        return api_err_response(e);
    }
    if let Some(tok) = session {
        if let Err(e) = state.admin_panel.logout(tok).await {
            return api_err_response(e);
        }
    }
    (
        StatusCode::OK,
        jar.add(clear_panel_cookie(&state)),
        Json(serde_json::json!({
            "logged_out": true,
            "server_revoked": true,
        })),
    )
        .into_response()
}

async fn admin_panel_me_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(hash): Path<String>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let ip = client_ip_from(&state, addr, &headers);
    let session = jar.get(PANEL_COOKIE_NAME).map(|c| c.value());
    match state
        .admin_panel
        .validate_session(&hash, session, None, Some(ip))
        .await
    {
        Ok(csrf_token) => (
            StatusCode::OK,
            Json(serde_json::json!({ "authenticated": true, "csrf_token": csrf_token })),
        )
            .into_response(),
        Err(e) => api_err_response(e),
    }
}

async fn admin_panel_list_abuse_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(hash): Path<String>,
    Query(query): Query<AdminAbuseListQuery>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let ip = client_ip_from(&state, addr, &headers);
    let session = jar.get(PANEL_COOKIE_NAME).map(|c| c.value());
    if let Err(e) = state
        .admin_panel
        .validate_session(&hash, session, None, Some(ip))
        .await
    {
        return api_err_response(e);
    }
    match state.admin_panel.list_abuse_groups(query).await {
        Ok(page) => (StatusCode::OK, Json(page)).into_response(),
        Err(e) => api_err_response(e),
    }
}

async fn admin_panel_resource_reports_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path((hash, resource_type, resource_id)): Path<(String, String, String)>,
    Query(query): Query<ResourceReportsQuery>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let ip = client_ip_from(&state, addr, &headers);
    let session = jar.get(PANEL_COOKIE_NAME).map(|c| c.value());
    if let Err(e) = state
        .admin_panel
        .validate_session(&hash, session, None, Some(ip))
        .await
    {
        return api_err_response(e);
    }
    match state
        .admin_panel
        .list_resource_reports(&resource_type, &resource_id, query)
        .await
    {
        Ok(page) => (StatusCode::OK, Json(page)).into_response(),
        Err(e) => api_err_response(e),
    }
}

async fn admin_panel_moderate_resource_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path((hash, resource_type, resource_id)): Path<(String, String, String)>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(req): Json<ModerateResourceRequest>,
) -> Response {
    let ip = client_ip_from(&state, addr, &headers);
    let session = jar.get(PANEL_COOKIE_NAME).map(|c| c.value());
    let csrf = hdr_str(&headers, "x-csrf-token").unwrap_or("");
    if let Err(e) = state
        .admin_panel
        .validate_session(&hash, session, Some(csrf), Some(ip))
        .await
    {
        return api_err_response(e);
    }
    match state
        .admin_panel
        .moderate_resource(&resource_type, &resource_id, req)
        .await
    {
        Ok(res) => (StatusCode::OK, Json(res)).into_response(),
        Err(e) => api_err_response(e),
    }
}

async fn admin_panel_delete_resource_reports_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path((hash, resource_type, resource_id)): Path<(String, String, String)>,
    jar: CookieJar,
    headers: HeaderMap,
) -> Response {
    let ip = client_ip_from(&state, addr, &headers);
    let session = jar.get(PANEL_COOKIE_NAME).map(|c| c.value());
    let csrf = hdr_str(&headers, "x-csrf-token").unwrap_or("");
    if let Err(e) = state
        .admin_panel
        .validate_session(&hash, session, Some(csrf), Some(ip))
        .await
    {
        return api_err_response(e);
    }
    match state
        .admin_panel
        .delete_resource_reports(&resource_type, &resource_id)
        .await
    {
        Ok(deleted_count) => (
            StatusCode::OK,
            Json(serde_json::json!({ "deleted": true, "deleted_count": deleted_count })),
        )
            .into_response(),
        Err(e) => api_err_response(e),
    }
}

async fn admin_panel_update_abuse_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path((hash, report_id)): Path<(String, uuid::Uuid)>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(req): Json<UpdateAbuseReportRequest>,
) -> Response {
    let ip = client_ip_from(&state, addr, &headers);
    let session = jar.get(PANEL_COOKIE_NAME).map(|c| c.value());
    let csrf = hdr_str(&headers, "x-csrf-token").unwrap_or("");
    if let Err(e) = state
        .admin_panel
        .validate_session(&hash, session, Some(csrf), Some(ip))
        .await
    {
        return api_err_response(e);
    }
    match state.admin_panel.update_abuse_report(report_id, req).await {
        Ok(updated) => (StatusCode::OK, Json(updated)).into_response(),
        Err(e) => api_err_response(e),
    }
}

async fn admin_panel_delete_abuse_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path((hash, report_id)): Path<(String, uuid::Uuid)>,
    jar: CookieJar,
    headers: HeaderMap,
) -> Response {
    let ip = client_ip_from(&state, addr, &headers);
    let session = jar.get(PANEL_COOKIE_NAME).map(|c| c.value());
    let csrf = hdr_str(&headers, "x-csrf-token").unwrap_or("");
    if let Err(e) = state
        .admin_panel
        .validate_session(&hash, session, Some(csrf), Some(ip))
        .await
    {
        return api_err_response(e);
    }
    match state.admin_panel.delete_abuse_report(report_id).await {
        Ok(()) => (StatusCode::OK, Json(serde_json::json!({ "deleted": true }))).into_response(),
        Err(e) => api_err_response(e),
    }
}

async fn admin_panel_get_pow_settings_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(hash): Path<String>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let ip = client_ip_from(&state, addr, &headers);
    let session = jar.get(PANEL_COOKIE_NAME).map(|c| c.value());
    if let Err(e) = state
        .admin_panel
        .validate_session(&hash, session, None, Some(ip))
        .await
    {
        return api_err_response(e);
    }
    let settings = state.admin_panel.get_pow_settings();
    (StatusCode::OK, Json(settings)).into_response()
}

async fn admin_panel_update_pow_settings_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(hash): Path<String>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(req): Json<DynamicPowSettings>,
) -> Response {
    let ip = client_ip_from(&state, addr, &headers);
    let session = jar.get(PANEL_COOKIE_NAME).map(|c| c.value());
    let csrf = hdr_str(&headers, "x-csrf-token").unwrap_or("");
    if let Err(e) = state
        .admin_panel
        .validate_session(&hash, session, Some(csrf), Some(ip))
        .await
    {
        return api_err_response(e);
    }
    match state.admin_panel.update_pow_settings(req).await {
        Ok(updated) => (StatusCode::OK, Json(updated)).into_response(),
        Err(e) => api_err_response(e),
    }
}

fn is_internal_metrics_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || ((v6.segments()[0] & 0xfe00) == 0xfc00)
                || ((v6.segments()[0] & 0xffc0) == 0xfe80)
        }
    }
}

async fn metrics_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if !state.config.metrics_enabled {
        return StatusCode::NOT_FOUND.into_response();
    }
    if let Some(ref expected) = state.config.metrics_bearer_token {
        use subtle::ConstantTimeEq;
        let provided = hdr_str(&headers, "authorization")
            .and_then(|v| v.strip_prefix("Bearer "))
            .unwrap_or("");
        if !bool::from(provided.as_bytes().ct_eq(expected.expose().as_bytes())) {
            return StatusCode::UNAUTHORIZED.into_response();
        }
    } else if state.config.production_mode {
        let ip = client_ip_from(&state, addr, &headers);
        if !is_internal_metrics_ip(ip) {
            return StatusCode::NOT_FOUND.into_response();
        }
    }

    let sig_snap = state.signaling.metrics_snapshot().await;
    let pow_ver = state.pow_settings.version();
    let body = state.metrics.render_prometheus(&sig_snap, pow_ver);
    (
        StatusCode::OK,
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
        .into_response()
}
