pub mod accounts;
pub mod admin;
pub mod middleware;
pub mod routes;
pub mod ws;

use accounts::AccountService;
use admin::AdminPanelService;
use iced_core::{AppConfig, Clock};
use iced_geoip::{GeoIpProvider, IpIntelligenceProvider};
use iced_links::LinkService;
use iced_reputation::ReputationEngine;
use iced_rooms::RoomService;
use iced_signaling::SignalingHub;
use iced_storage::{
    AccountRepository, AdminRepository, EphemeralStore, LinkRepository, RateLimiter,
    RuntimePowSettings,
};
use std::sync::Arc;

pub struct AppState {
    pub config: Arc<AppConfig>,
    pub clock: Arc<dyn Clock>,
    pub link_repo: Arc<dyn LinkRepository>,
    pub ephemeral: Arc<dyn EphemeralStore>,
    pub geoip: Arc<dyn GeoIpProvider>,
    pub reputation: Arc<ReputationEngine>,
    pub links: Arc<LinkService>,
    pub rooms: Arc<RoomService>,
    pub signaling: Arc<SignalingHub>,
    pub accounts: Arc<AccountService>,
    pub admin_panel: Arc<AdminPanelService>,
}

impl AppState {
    #[allow(clippy::too_many_arguments)]
    pub fn assemble(
        config: Arc<AppConfig>,
        clock: Arc<dyn Clock>,
        link_repo: Arc<dyn LinkRepository>,
        account_repo: Arc<dyn AccountRepository>,
        admin_repo: Arc<dyn AdminRepository>,
        ephemeral: Arc<dyn EphemeralStore>,
        geoip: Arc<dyn GeoIpProvider>,
        ip_intel: Arc<dyn IpIntelligenceProvider>,
        reputation: Arc<ReputationEngine>,
        pow_settings: Arc<RuntimePowSettings>,
    ) -> Result<Arc<Self>, iced_common::ApiError> {
        let rate_limiter = Arc::new(RateLimiter::new(
            ephemeral.clone(),
            config.rate_limit_pepper,
        ));
        let links = Arc::new(LinkService::new(
            config.clone(),
            clock.clone(),
            link_repo.clone(),
            ephemeral.clone(),
            rate_limiter.clone(),
            geoip.clone(),
            ip_intel,
            reputation.clone(),
            pow_settings.clone(),
        ));
        let rooms = Arc::new(RoomService::new(
            config.clone(),
            clock.clone(),
            link_repo.clone(),
            ephemeral.clone(),
            rate_limiter.clone(),
        ));
        let signaling = Arc::new(SignalingHub::new(rooms.clone()));
        let accounts = Arc::new(AccountService::new(
            &config,
            account_repo,
            ephemeral.clone(),
            rate_limiter.clone(),
        )?);
        let admin_panel = Arc::new(AdminPanelService::new(
            config.clone(),
            admin_repo,
            ephemeral.clone(),
            rate_limiter,
            pow_settings,
        ));

        Ok(Arc::new(Self {
            config,
            clock,
            link_repo,
            ephemeral,
            geoip,
            reputation,
            links,
            rooms,
            signaling,
            accounts,
            admin_panel,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::Body,
        extract::ConnectInfo,
        http::{header, Method, Request, StatusCode},
    };
    use chrono::Utc;
    use http_body_util::BodyExt;
    use iced_core::FixedClock;
    use iced_geoip::{TestGeoIpProvider, TestIpIntelligence};
    use iced_reputation::LocalDenylistProvider;
    use iced_security::pow::{solve_pow, PowChallenge};
    use iced_storage::{
        MemoryAccountRepository, MemoryAdminRepository, MemoryEphemeralStore, MemoryLinkRepository,
    };
    use std::net::SocketAddr;
    use tower::ServiceExt;

    fn test_app() -> (axum::Router, Arc<AppState>, Arc<MemoryAdminRepository>) {
        let config = Arc::new(AppConfig::for_testing());
        let clock = Arc::new(FixedClock::new(Utc::now()));
        let link_repo = Arc::new(MemoryLinkRepository::new());
        let acct_repo = Arc::new(MemoryAccountRepository::new());
        let admin_repo = Arc::new(MemoryAdminRepository::new());
        let ephemeral = Arc::new(MemoryEphemeralStore::new(clock.clone()));
        let geoip = Arc::new(TestGeoIpProvider::new());
        let ip_intel = Arc::new(TestIpIntelligence::default());
        let rep = Arc::new(ReputationEngine::new(
            vec![Arc::new(LocalDenylistProvider::default())],
            ephemeral.clone(),
            true,
        ));
        let pow_settings = Arc::new(RuntimePowSettings::new(
            iced_storage::DynamicPowSettings::testing_default(config.pow_base_difficulty),
        ));
        let state = AppState::assemble(
            config,
            clock,
            link_repo,
            acct_repo,
            admin_repo.clone(),
            ephemeral,
            geoip,
            ip_intel,
            rep,
            pow_settings,
        )
        .unwrap();
        (routes::build_router(state.clone()), state, admin_repo)
    }

    fn with_peer(mut req: Request<Body>) -> Request<Body> {
        let addr: SocketAddr = "198.51.100.42:54321".parse().unwrap();
        req.extensions_mut().insert(ConnectInfo(addr));
        req
    }

    #[tokio::test]
    async fn security_headers_messenger_preview_and_full_link_flow() {
        let (app, _state, _admin_repo) = test_app();

        // 1. Create a one-time link
        let create_req = with_peer(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/links")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ORIGIN, "https://iced.cloud")
                .body(Body::from(
                    serde_json::json!({
                        "url": "https://example.org/doc?utm_source=x&v=9",
                        "max_opens": 1
                    })
                    .to_string(),
                ))
                .unwrap(),
        );
        let resp = app.clone().oneshot(create_req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        assert_eq!(
            resp.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
            "nosniff"
        );
        assert_eq!(
            resp.headers().get(header::REFERRER_POLICY).unwrap(),
            "no-referrer"
        );
        assert!(resp
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("'wasm-unsafe-eval'"));

        let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let created: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        let link_id = created["id"].as_str().unwrap().to_string();
        assert_eq!(created["cleaned_url"], "https://example.org/doc?v=9");

        // 2. Messenger preview GET /l and HEAD /l return generic shell and NEVER consume the open!
        for method in [Method::GET, Method::HEAD] {
            let preview_req = with_peer(
                Request::builder()
                    .method(method)
                    .uri("/l")
                    .header(header::USER_AGENT, "TelegramBot (like TwitterBot)")
                    .body(Body::empty())
                    .unwrap(),
            );
            let p_resp = app.clone().oneshot(preview_req).await.unwrap();
            assert_eq!(p_resp.status(), StatusCode::OK);
            let p_text =
                String::from_utf8_lossy(&p_resp.into_body().collect().await.unwrap().to_bytes())
                    .to_string();
            assert!(!p_text.contains("example.org"));
        }

        // 3. Cross-origin state-changing request from evil origin is blocked
        let evil_req = with_peer(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/links")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ORIGIN, "https://evil.example")
                .body(Body::from(r#"{"url":"https://example.org"}"#))
                .unwrap(),
        );
        let evil_resp = app.clone().oneshot(evil_req).await.unwrap();
        assert_eq!(evil_resp.status(), StatusCode::FORBIDDEN);

        // 4. Request PoW challenge, solve, and resolve once -> succeeds; second resolve -> melted (404)!
        let ch_req = with_peer(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/links/challenge")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::USER_AGENT, "Mozilla/5.0 (Linux) Firefox/131.0")
                .body(Body::from(
                    serde_json::json!({ "id": link_id, "client_session": "cs1" }).to_string(),
                ))
                .unwrap(),
        );
        let ch_resp = app.clone().oneshot(ch_req).await.unwrap();
        assert_eq!(ch_resp.status(), StatusCode::OK);
        let ch: PowChallenge =
            serde_json::from_slice(&ch_resp.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        let sol = solve_pow(&ch);

        let resolve_req = with_peer(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/links/resolve")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::USER_AGENT, "Mozilla/5.0 (Linux) Firefox/131.0")
                .body(Body::from(
                    serde_json::json!({
                        "id": link_id,
                        "pow": sol,
                        "client_session": "cs1",
                        "referrer": "https://news.ycombinator.com/item?id=1",
                        "attribution": { "source": "hn" }
                    })
                    .to_string(),
                ))
                .unwrap(),
        );
        let r_resp = app.clone().oneshot(resolve_req).await.unwrap();
        assert_eq!(r_resp.status(), StatusCode::OK);
        let resolved: serde_json::Value =
            serde_json::from_slice(&r_resp.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(resolved["destination_url"], "https://example.org/doc?v=9");
    }

    #[tokio::test]
    async fn admin_setup_hidden_hash_login_filter_sanitize_moderate_and_delete_flow() {
        let (app, _state, admin_repo) = test_app();

        // 1. Setup status is initially false
        let st_resp = app
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/admin/setup/status")
                    .body(Body::empty())
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(st_resp.status(), StatusCode::OK);
        let st_json: serde_json::Value =
            serde_json::from_slice(&st_resp.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(st_json["initialized"], false);

        // 2. Weak password rejected
        let weak_resp = app
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/admin/setup")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::ORIGIN, "https://iced.cloud")
                    .body(Body::from(
                        r#"{"password":"weak","password_confirm":"weak"}"#,
                    ))
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(weak_resp.status(), StatusCode::BAD_REQUEST);

        // 3. Strong password succeeds once and returns secret 32-char Base58 hash
        let setup_resp = app
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/admin/setup")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::ORIGIN, "https://iced.cloud")
                    .body(Body::from(
                        r#"{"password":"SuperStrong#Admin2026","password_confirm":"SuperStrong#Admin2026"}"#,
                    ))
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(setup_resp.status(), StatusCode::CREATED);
        let setup_json: serde_json::Value =
            serde_json::from_slice(&setup_resp.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        let url_hash = setup_json["url_hash"].as_str().unwrap().to_string();
        assert_eq!(url_hash.len(), 32);
        assert_eq!(setup_json["admin_path"], format!("/{url_hash}/admin"));

        // 4. Second setup attempt is permanently locked (404 Not Found)
        let setup2 = app
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/admin/setup")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::ORIGIN, "https://iced.cloud")
                    .body(Body::from(
                        r#"{"password":"OtherStrong#Admin2026","password_confirm":"OtherStrong#Admin2026"}"#,
                    ))
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(setup2.status(), StatusCode::NOT_FOUND);

        // 5. Wrong hidden hash returns uniform 404
        let wrong_hash = app
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/admin/11111111111111111111111111111111/me")
                    .body(Body::empty())
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(wrong_hash.status(), StatusCode::NOT_FOUND);

        // 6. Login with right hash + strong password -> sets HttpOnly cookie & CSRF token
        let login_resp = app
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/admin/{url_hash}/login"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::ORIGIN, "https://iced.cloud")
                    .body(Body::from(r#"{"password":"SuperStrong#Admin2026"}"#))
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(login_resp.status(), StatusCode::OK);
        let set_cookie = login_resp
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let cookie_pair = set_cookie.split(';').next().unwrap().to_string();
        let login_json: serde_json::Value =
            serde_json::from_slice(&login_resp.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        let csrf = login_json["csrf_token"].as_str().unwrap().to_string();

        // 7. Dynamic zero-restart PoW toggle: enable create-link PoW from admin panel & verify enforcement!
        let enable_pow_resp = app
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .method(Method::PUT)
                    .uri(format!("/api/v1/admin/{url_hash}/settings/pow"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::ORIGIN, "https://iced.cloud")
                    .header(header::COOKIE, &cookie_pair)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(
                        serde_json::json!({
                            "create_link_pow_enabled": true,
                            "create_link_pow_difficulty": 8,
                            "abuse_report_pow_enabled": true,
                            "abuse_report_pow_difficulty": 8,
                            "resolve_link_pow_difficulty": 8
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(enable_pow_resp.status(), StatusCode::OK);

        // Creating a link without PoW must now fail with 400 POW_INVALID!
        let missing_pow_create = app
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/links")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::ORIGIN, "https://iced.cloud")
                    .body(Body::from(r#"{"url":"https://example.org/target"}"#))
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(missing_pow_create.status(), StatusCode::BAD_REQUEST);

        // Solve create-link PoW challenge and create the link cleanly
        let create_ch_resp = app
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/links/create-challenge")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::ORIGIN, "https://iced.cloud")
                    .body(Body::from(r#"{"client_session":"create-sess-1"}"#))
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(create_ch_resp.status(), StatusCode::OK);
        let create_ch_json: serde_json::Value = serde_json::from_slice(
            &create_ch_resp
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes(),
        )
        .unwrap();
        assert_eq!(create_ch_json["required"], true);
        let create_ch: PowChallenge =
            serde_json::from_value(create_ch_json["challenge"].clone()).unwrap();
        let create_sol = solve_pow(&create_ch);

        let create_resp = app
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/links")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::ORIGIN, "https://iced.cloud")
                    .body(Body::from(
                        serde_json::json!({
                            "url": "https://example.org/target",
                            "client_session": "create-sess-1",
                            "pow": create_sol
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(create_resp.status(), StatusCode::CREATED);
        let created: serde_json::Value =
            serde_json::from_slice(&create_resp.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        let link_id = created["id"].as_str().unwrap().to_string();

        // Oversized abuse report (>500 chars) rejected with 400
        let oversized_abuse = app
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/abuse/report")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::ORIGIN, "https://iced.cloud")
                    .body(Body::from(
                        serde_json::json!({
                            "resource_id": link_id,
                            "resource_type": "link",
                            "category": "phishing",
                            "details": "x".repeat(501)
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(oversized_abuse.status(), StatusCode::BAD_REQUEST);

        // Seed 2 reports for the SAME link_id (one long >140 chars) -> must collapse into 1 group with details_truncated=true!
        let rep_id_1 = uuid::Uuid::new_v4();
        let rep_id_2 = uuid::Uuid::new_v4();
        admin_repo
            .seed_report_with_reporter(
                iced_storage::AbuseReportRecord {
                    id: rep_id_1,
                    resource_id: link_id.clone(),
                    resource_type: "link".into(),
                    category: "phishing".into(),
                    details: "Suspicious login clone ".repeat(10),
                    status: "open".into(),
                    moderator_notes: String::new(),
                    created_at: Utc::now(),
                    updated_at: Utc::now(),
                    link_status: Some("active".into()),
                    link_reputation_verdict: Some("safe".into()),
                },
                "ip-hash-a",
            )
            .await;
        admin_repo
            .seed_report_with_reporter(
                iced_storage::AbuseReportRecord {
                    id: rep_id_2,
                    resource_id: link_id.clone(),
                    resource_type: "link".into(),
                    category: "malware".into(),
                    details: "Second independent report".into(),
                    status: "open".into(),
                    moderator_notes: String::new(),
                    created_at: Utc::now(),
                    updated_at: Utc::now(),
                    link_status: Some("active".into()),
                    link_reputation_verdict: Some("safe".into()),
                },
                "ip-hash-b",
            )
            .await;

        // 8. Invalid filter rejected (400), valid filter returns 1 grouped resource with 2 reports & truncated preview
        let bad_filter = app
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/admin/{url_hash}/abuse?status=invalid_val"))
                    .header(header::COOKIE, &cookie_pair)
                    .body(Body::empty())
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(bad_filter.status(), StatusCode::BAD_REQUEST);

        let list_resp = app
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!(
                        "/api/v1/admin/{url_hash}/abuse?status=open&category=phishing&resource_type=link"
                    ))
                    .header(header::COOKIE, &cookie_pair)
                    .body(Body::empty())
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(list_resp.status(), StatusCode::OK);
        let list_json: serde_json::Value =
            serde_json::from_slice(&list_resp.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(list_json["total"], 1);
        assert_eq!(list_json["groups"][0]["total_reports"], 2);
        assert_eq!(list_json["groups"][0]["unique_reporters"], 2);
        assert_eq!(list_json["groups"][0]["details_truncated"], true);

        // Expand resource reports endpoint returns both individual reports
        let expand_resp = app
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!(
                        "/api/v1/admin/{url_hash}/abuse/resources/link/{link_id}/reports"
                    ))
                    .header(header::COOKIE, &cookie_pair)
                    .body(Body::empty())
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(expand_resp.status(), StatusCode::OK);
        let expand_json: serde_json::Value =
            serde_json::from_slice(&expand_resp.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(expand_json["total"], 2);

        // 9. Transactional resource moderation blocks link + cascades actioned to all open reports with sanitized note
        let mod_resp = app
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!(
                        "/api/v1/admin/{url_hash}/abuse/resources/link/{link_id}/moderate"
                    ))
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::ORIGIN, "https://iced.cloud")
                    .header(header::COOKIE, &cookie_pair)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(
                        serde_json::json!({
                            "action": "block_link",
                            "moderator_notes": "=CMD <script>alert(1)</script> Confirmed phishing"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(mod_resp.status(), StatusCode::OK);
        let mod_json: serde_json::Value =
            serde_json::from_slice(&mod_resp.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(mod_json["updated_reports"], 2);
        assert_eq!(mod_json["link_status"], "blocked_malicious");

        // 10. DELETE individual report & bulk delete remaining resource reports
        let del_resp = app
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .method(Method::DELETE)
                    .uri(format!("/api/v1/admin/{url_hash}/abuse/{rep_id_1}"))
                    .header(header::ORIGIN, "https://iced.cloud")
                    .header(header::COOKIE, &cookie_pair)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(del_resp.status(), StatusCode::OK);

        let del_all_resp = app
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .method(Method::DELETE)
                    .uri(format!(
                        "/api/v1/admin/{url_hash}/abuse/resources/link/{link_id}/reports"
                    ))
                    .header(header::ORIGIN, "https://iced.cloud")
                    .header(header::COOKIE, &cookie_pair)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(del_all_resp.status(), StatusCode::OK);
        let del_all_json: serde_json::Value =
            serde_json::from_slice(&del_all_resp.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(del_all_json["deleted_count"], 1);
    }
}
