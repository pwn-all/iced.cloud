use super::{assemble_state, connect_real_stack};
use axum::{body::Body, extract::ConnectInfo, http::Request};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::net::SocketAddr;
use tower::ServiceExt;
use uuid::Uuid;

mod accounts;
mod admin;
mod links;
mod rooms;
mod storage;

#[derive(Clone)]
struct Client {
    app: axum::Router,
    peer: SocketAddr,
    cookie: String,
    csrf: String,
}

struct Reply {
    body: Value,
    cookie: Option<String>,
}

impl Client {
    fn new(state: std::sync::Arc<iced_api::AppState>) -> Self {
        // A fresh address because limits in Valkey survive a test run.
        let [a, b, c, ..] = *Uuid::new_v4().as_bytes();
        Self {
            app: iced_api::routes::build_router(state),
            peer: ([10, a, b, c], 4000).into(),
            cookie: String::new(),
            csrf: String::new(),
        }
    }

    fn signed_in(&self, reply: &Reply, name: &str, path: &str) -> Self {
        let header = reply.cookie.as_ref().unwrap();
        let mut parts = header.split("; ");
        let pair = parts.next().unwrap();
        let token = pair.strip_prefix(&format!("{name}=")).unwrap();
        assert!(!token.is_empty() && !reply.body.to_string().contains(token));
        let attributes: Vec<_> = parts.collect();
        for required in ["HttpOnly", "SameSite=Strict", path] {
            assert!(attributes.contains(&required), "{header}");
        }
        let csrf = reply.body["csrf_token"].as_str().unwrap();
        assert!(!csrf.is_empty());
        Self {
            cookie: pair.to_owned(),
            csrf: csrf.into(),
            ..self.clone()
        }
    }

    async fn request(&self, method: &str, path: &str, body: Value, status: u16) -> Reply {
        let mut request = Request::builder()
            .method(method)
            .uri(format!("/api/v1/{path}"))
            .extension(ConnectInfo(self.peer))
            .header("origin", "https://iced.cloud")
            .header("content-type", "application/json");
        if !self.cookie.is_empty() {
            request = request.header("cookie", &self.cookie);
        }
        if !self.csrf.is_empty() {
            request = request.header("x-csrf-token", &self.csrf);
        }
        let response = self
            .app
            .clone()
            .oneshot(request.body(Body::from(body.to_string())).unwrap())
            .await
            .unwrap();
        let actual = response.status();
        let cookie = response
            .headers()
            .get("set-cookie")
            .map(|v| v.to_str().unwrap().to_owned());
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            actual,
            status,
            "{method} {path}: {}",
            String::from_utf8_lossy(&bytes)
        );
        if status >= 400 {
            assert!(cookie.is_none(), "error response changed the session");
        }
        Reply {
            body: serde_json::from_slice(&bytes).unwrap(),
            cookie,
        }
    }

    async fn get(&self, path: &str, status: u16) -> Value {
        self.request("GET", path, Value::Null, status).await.body
    }

    async fn post(&self, path: &str, body: Value, status: u16) -> Reply {
        self.request("POST", path, body, status).await
    }
}
