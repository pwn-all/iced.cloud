use super::*;
use serde_json::{json, Value};
use tokio::io::AsyncReadExt;

fn production_app(configure: impl FnOnce(&mut AppConfig)) -> axum::Router {
    let mut config = AppConfig::for_testing();
    config.production_mode = true;
    config.cookie_secure = true;
    configure(&mut config);
    configured_app(
        config,
        Arc::new(MemoryLinkRepository::new()),
        Arc::new(MemoryAccountRepository::new()),
    )
    .0
}

#[tokio::test]
async fn only_allowed_origins_get_credentialed_preflight_and_mutations() {
    let app = production_app(|_| {});
    let allowed = "https://iced.cloud";
    let foreign = "https://iced.cloud.example.org";
    let path = "/api/v1/accounts/logout";
    for (method, origin, expected) in [
        ("OPTIONS", Some(allowed), 204),
        ("OPTIONS", Some(foreign), 403),
        ("POST", Some(allowed), 200),
        ("POST", Some(foreign), 403),
        ("POST", None, 403),
    ] {
        let mut req = Request::builder().method(method).uri(path);
        if let Some(origin) = origin {
            req = req.header(header::ORIGIN, origin);
        }
        let reply = app
            .clone()
            .oneshot(with_peer(req.body(Body::empty()).unwrap()))
            .await
            .unwrap();
        assert_eq!(reply.status(), expected);
        let headers = reply.headers();
        assert!(headers[header::CACHE_CONTROL]
            .to_str()
            .unwrap()
            .contains("no-store"));
        if expected == 403 {
            assert!(!headers.contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN));
            let body: Value =
                serde_json::from_slice(&reply.into_body().collect().await.unwrap().to_bytes())
                    .unwrap();
            assert_eq!(body["error"]["code"], "FORBIDDEN");
        } else {
            assert_eq!(headers[header::ACCESS_CONTROL_ALLOW_ORIGIN], allowed);
            assert_eq!(headers[header::ACCESS_CONTROL_ALLOW_CREDENTIALS], "true");
            assert_eq!(headers[header::VARY], "Origin");
            assert!(headers[header::ACCESS_CONTROL_ALLOW_HEADERS]
                .to_str()
                .unwrap()
                .contains("X-CSRF-Token"));
            assert!(headers[header::ACCESS_CONTROL_ALLOW_METHODS]
                .to_str()
                .unwrap()
                .contains("DELETE"));
        }
    }
}

#[tokio::test]
async fn metrics_visibility_depends_on_network_token_and_enable_switch() {
    let internal = production_app(|_| {});
    let protected =
        production_app(|cfg| cfg.metrics_bearer_token = Some("test-token".to_owned().into()));
    let disabled = production_app(|cfg| cfg.metrics_enabled = false);
    for (app, ip, auth, status) in [
        (&internal, "10.0.0.2", "", 200),
        (&internal, "203.0.113.8", "", 404),
        (&internal, "fd12::5", "", 200),
        (&internal, "fe80::4", "", 200),
        (&internal, "2001:db8::8", "", 404),
        (&protected, "127.0.0.1", "", 401),
        (&protected, "10.0.0.1", "Basic test-token", 401),
        (&protected, "127.0.0.1", "Bearer test-tokeN", 401),
        (&protected, "203.0.113.8", "Bearer test-token", 200),
        (&disabled, "127.0.0.1", "", 404),
    ] {
        let peer = SocketAddr::new(ip.parse().unwrap(), 8080);
        let request = Request::get("/metrics")
            .extension(ConnectInfo(peer))
            .header(header::AUTHORIZATION, auth)
            .body(Body::empty())
            .unwrap();
        let reply = app.clone().oneshot(request).await.unwrap();
        assert_eq!(reply.status(), status, "{ip}");
        let bytes = reply.into_body().collect().await.unwrap().to_bytes();
        if status == 200 {
            let text = std::str::from_utf8(&bytes).unwrap();
            assert!(text.contains("iced_http_requests_total{status_class=\"2xx\"} 0\n"));
            assert!(!text.contains("test-token"));
        } else {
            assert!(bytes.is_empty());
        }
    }
}

#[tokio::test]
async fn a_room_preview_is_generic_and_the_api_body_limit_includes_whitespace() {
    let (app, _, _) = test_app();
    let reply = app
        .clone()
        .oneshot(Request::get("/f?room=abC1234").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(reply.status(), 200);
    let bytes = reply.into_body().collect().await.unwrap().to_bytes();
    let page = std::str::from_utf8(&bytes).unwrap();
    assert!(page.contains("File Sharing Room") && page.contains("noindex, nofollow"));
    assert!(!page.contains("abC1234"));
    for (size, status) in [(65536, 200), (65537, 413)] {
        let json = r#"{"url":"https://example.org/doc"}"#;
        let req = Request::post("/api/v1/links/preview")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json.to_owned() + &" ".repeat(size - json.len())))
            .unwrap();
        assert_eq!(app.clone().oneshot(req).await.unwrap().status(), status);
    }
}

#[tokio::test]
async fn production_socket_upgrades_reject_missing_and_foreign_origins() {
    let addr = serve(production_app(|_| {})).await;
    let client = reqwest::Client::new();
    for path in ["signaling", "relay"] {
        for origin in [
            None,
            Some("https://elsewhere.example"),
            Some("https://iced.cloud"),
        ] {
            let mut request = client
                .get(format!("http://{addr}/api/v1/{path}"))
                .header("connection", "Upgrade")
                .header("upgrade", "websocket")
                .header("sec-websocket-version", "13")
                .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
                .header("x-forwarded-for", WS_CLIENT);
            if let Some(value) = origin {
                request = request.header("origin", value);
            }
            let response = request.send().await.unwrap();
            assert_eq!(
                response.status(),
                if origin == Some("https://iced.cloud") {
                    101
                } else {
                    403
                }
            );
        }
    }
}

async fn relay_refusal(mut socket: tokio::net::TcpStream, reason: &str) {
    tokio::time::timeout(Duration::from_secs(3), async {
        assert_eq!(socket.read_u8().await.unwrap(), 0x81);
        let mut payload = vec![0; socket.read_u8().await.unwrap() as usize];
        socket.read_exact(&mut payload).await.unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&payload).unwrap(),
            json!({"error":reason})
        );
        assert_eq!(socket.read_u16().await.unwrap(), 0x8800);
    })
    .await
    .expect("relay must send an error and close");
}

#[tokio::test]
async fn relay_checks_host_consent_hello_size_and_both_sides_of_a_duplicate_ticket() {
    let _serial = relay::PAIR_TESTS.lock().await;
    let (app, state, _) = test_app();
    let addr = serve(app).await;
    let room = state
        .rooms
        .create_room(
            iced_rooms::CreateRoomRequest {
                connection_mode: iced_common::ConnectionMode::LocalNetworkOnly,
                explicit_relay_consent: false,
                ttl_seconds: None,
            },
            addr.ip(),
        )
        .await
        .unwrap();
    let ticket = "4b".repeat(32);
    let host = |token: &str| json!({"role":"host","room_id":room.room_id,"host_token":token,"ticket":ticket});
    for (hello, reason) in [
        (host("invalid"), "unauthorized"),
        (host(&room.host_token), "relay_not_allowed"),
        (
            json!({"role":"peer","ticket":ticket,"extra":1}),
            "bad_hello",
        ),
        (
            json!({"role":"peer","ticket":"x".repeat(1024)}),
            "hello_required",
        ),
        (json!({"role":"peer","ticket":"x".repeat(64)}), "bad_ticket"),
    ] {
        relay_refusal(open_relay(addr, hello).await, reason).await;
    }
    let peer = json!({"role":"peer","ticket":ticket});
    let first = open_relay(addr, peer.clone()).await;
    let second = open_relay(addr, peer).await;
    relay_refusal(first, "ticket_conflict").await;
    relay_refusal(second, "ticket_conflict").await;
}
