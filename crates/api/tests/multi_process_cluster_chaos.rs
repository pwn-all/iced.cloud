//! Real Multi-Process Cluster Integration, SIGKILL Chaos & Load Tests.
//!
//! Spawns 3 separate `iced-api` OS processes (`proc-api-a`, `proc-api-b`, `proc-api-c`)
//! backed by live PostgreSQL and live Valkey, and exercises real TCP HTTP + real RFC 6455
//! WebSocket connections across OS process boundaries:
//!   1. Host WS on Process A, Receiver WS on Process B, HTTP create/admission/rotate/close on Process C.
//!   2. Real `SIGKILL` (`kill -9`) of Process A followed by rolling Host failover to Process C while
//!      Receiver stays connected to Process B with zero disconnect.
//!   3. Concurrent multi-process signaling burst across surviving replicas + Prometheus `/metrics` check.
//!
//! Run with:
//!   DATABASE_URL=postgres://... VALKEY_URL=redis://... \
//!     cargo test --locked -p iced-api --test multi_process_cluster_chaos -- --nocapture

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use serde_json::{json, Value};
use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

struct ApiProcess {
    node_id: String,
    port: u16,
    child: Option<Child>,
}

impl ApiProcess {
    fn spawn(node_id: &str, db_url: &str, valkey_url: &str) -> Self {
        Self::spawn_with(node_id, db_url, valkey_url, |_| {})
    }

    fn spawn_with(
        node_id: &str,
        db_url: &str,
        valkey_url: &str,
        configure: impl FnOnce(&mut Command),
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("allocate ephemeral port");
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let bin = env!("CARGO_BIN_EXE_iced-api");
        let origin = format!("http://127.0.0.1:{port}");
        let mut command = Command::new(bin);
        command
            .env("ICED_ENV", "development")
            .env("ICED_NODE_ID", node_id)
            .env("ICED_BIND_ADDR", format!("127.0.0.1:{port}"))
            .env("ICED_PUBLIC_BASE_URL", &origin)
            .env(
                "ICED_ALLOWED_ORIGINS",
                format!("{origin},http://localhost:4173,https://iced.cloud"),
            )
            .env("ICED_WEBAUTHN_RP_ID", "localhost")
            .env("ICED_WEBAUTHN_RP_ORIGIN", "http://localhost:4173")
            .env("ICED_COOKIE_SECURE", "false")
            .env("ICED_POW_DIFFICULTY", "8")
            .env("ICED_REDIRECT_UNROLL_ENABLED", "false")
            .env("ICED_METRICS_ENABLED", "true")
            .env("DATABASE_URL", db_url)
            .env("VALKEY_URL", valkey_url)
            .env("RUST_LOG", "warn")
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        configure(&mut command);
        let child = command.spawn().expect("spawn iced-api child process");

        Self {
            node_id: node_id.to_string(),
            port,
            child: Some(child),
        }
    }

    fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    async fn wait_ready(&self) {
        let client = reqwest::Client::new();
        let url = format!("{}/healthz", self.base_url());
        for _ in 0..60 {
            if let Ok(resp) = client.get(&url).send().await {
                if resp.status().is_success() {
                    return;
                }
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        panic!(
            "{} on port {} failed to become ready",
            self.node_id, self.port
        );
    }

    /// Hard-crash the replica via OS SIGKILL (`kill -9`) with zero graceful shutdown!
    fn sigkill(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl Drop for ApiProcess {
    fn drop(&mut self) {
        self.sigkill();
    }
}

/// Minimal RFC 6455 WebSocket client over raw `TcpStream` for real multi-process testing
/// without adding any extra third-party crate to `Cargo.lock`.
struct RawWsClient {
    stream: TcpStream,
    mask_seed: u32,
}

impl RawWsClient {
    async fn connect(port: u16) -> Self {
        Self::connect_with_xff(port, None).await
    }

    async fn connect_with_xff(port: u16, xff: Option<&str>) -> Self {
        let mut stream = TcpStream::connect(format!("127.0.0.1:{port}"))
            .await
            .expect("connect WS TCP");
        let mut key_bytes = [0u8; 16];
        getrandom::fill(&mut key_bytes).expect("random ws key");
        let ws_key = BASE64.encode(key_bytes);

        let xff_hdr = xff
            .map(|ip| format!("X-Forwarded-For: {ip}\r\n"))
            .unwrap_or_default();
        let req = format!(
            "GET /api/v1/signaling HTTP/1.1\r\n\
             Host: 127.0.0.1:{port}\r\n\
             Origin: http://127.0.0.1:{port}\r\n\
             {xff_hdr}\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {ws_key}\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
        );
        stream
            .write_all(req.as_bytes())
            .await
            .expect("write upgrade");

        let mut buf = Vec::with_capacity(512);
        let mut byte = [0u8; 1];
        while !buf.ends_with(b"\r\n\r\n") {
            stream
                .read_exact(&mut byte)
                .await
                .expect("read upgrade hdr");
            buf.push(byte[0]);
            assert!(buf.len() < 4096, "oversized upgrade response");
        }
        let hdr = String::from_utf8_lossy(&buf);
        assert!(
            hdr.starts_with("HTTP/1.1 101"),
            "expected 101 Switching Protocols, got: {hdr}"
        );
        Self {
            stream,
            mask_seed: 0x1357_9bdf,
        }
    }

    async fn send_json(&mut self, val: &Value) {
        let payload = val.to_string();
        let bytes = payload.as_bytes();
        self.mask_seed = self
            .mask_seed
            .wrapping_mul(1664525)
            .wrapping_add(1013904223);
        let mask = self.mask_seed.to_be_bytes();

        let mut frame = Vec::with_capacity(bytes.len() + 14);
        frame.push(0x81); // FIN + Text
        if bytes.len() < 126 {
            frame.push(0x80 | (bytes.len() as u8));
        } else if bytes.len() <= u16::MAX as usize {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        for (i, b) in bytes.iter().enumerate() {
            frame.push(b ^ mask[i % 4]);
        }
        self.stream.write_all(&frame).await.expect("write ws text");
    }

    async fn send_pong(&mut self, data: &[u8]) {
        let mask = [0x11, 0x22, 0x33, 0x44];
        let mut frame = Vec::with_capacity(data.len() + 6);
        frame.push(0x8A); // FIN + Pong
        frame.push(0x80 | (data.len().min(125) as u8));
        frame.extend_from_slice(&mask);
        for (i, b) in data.iter().take(125).enumerate() {
            frame.push(b ^ mask[i % 4]);
        }
        let _ = self.stream.write_all(&frame).await;
    }

    async fn recv_json_timeout(&mut self, timeout: Duration) -> Value {
        tokio::time::timeout(timeout, self.recv_json())
            .await
            .expect("timed out waiting for WS JSON frame")
    }

    async fn recv_json(&mut self) -> Value {
        loop {
            let mut hdr = [0u8; 2];
            self.stream
                .read_exact(&mut hdr)
                .await
                .expect("read ws frame header");
            let opcode = hdr[0] & 0x0f;
            let masked = (hdr[1] & 0x80) != 0;
            let mut len = (hdr[1] & 0x7f) as usize;
            if len == 126 {
                let mut ext = [0u8; 2];
                self.stream.read_exact(&mut ext).await.unwrap();
                len = u16::from_be_bytes(ext) as usize;
            } else if len == 127 {
                let mut ext = [0u8; 8];
                self.stream.read_exact(&mut ext).await.unwrap();
                len = u64::from_be_bytes(ext) as usize;
            }
            let mask = if masked {
                let mut m = [0u8; 4];
                self.stream.read_exact(&mut m).await.unwrap();
                Some(m)
            } else {
                None
            };
            let mut payload = vec![0u8; len];
            if len > 0 {
                self.stream.read_exact(&mut payload).await.unwrap();
            }
            if let Some(m) = mask {
                for (i, b) in payload.iter_mut().enumerate() {
                    *b ^= m[i % 4];
                }
            }
            match opcode {
                0x1 => {
                    return serde_json::from_slice(&payload).expect("parse WS JSON");
                }
                0x9 => {
                    // Reply to server Ping transparently
                    self.send_pong(&payload).await;
                }
                0x8 => panic!("unexpected WebSocket Close frame"),
                _ => continue,
            }
        }
    }
}

mod support;

async fn cross_replica_relays(http: &reqwest::Client, api: &ApiProcess) -> u64 {
    let metrics = http
        .get(format!("{}/metrics", api.base_url()))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    metrics
        .lines()
        .find_map(|l| l.strip_prefix("iced_signaling_relays_total{path=\"cross_replica\"} "))
        .expect("the relay counter is exported")
        .parse()
        .unwrap()
}

#[tokio::test]
async fn real_three_process_cluster_ws_sigkill_chaos_and_load_burst() {
    let Some((db_url, valkey_url)) = support::stack_urls().await else {
        return;
    };

    // Spawn 3 independent OS processes sharing real PostgreSQL + real Valkey
    let mut proc_a = ApiProcess::spawn("proc-api-a", &db_url, &valkey_url);
    let proc_b = ApiProcess::spawn("proc-api-b", &db_url, &valkey_url);
    let proc_c = ApiProcess::spawn("proc-api-c", &db_url, &valkey_url);
    tokio::join!(
        proc_a.wait_ready(),
        proc_b.wait_ready(),
        proc_c.wait_ready()
    );

    let http = reqwest::Client::new();
    let t_ws = Duration::from_secs(5);

    // === SCENARIO 1: Host WS on Process A, Peer WS on Process B, HTTP commands on Process C ===
    let created: Value = http
        .post(format!("{}/api/v1/rooms", proc_c.base_url()))
        .header("Origin", proc_c.base_url())
        .json(&json!({ "connection_mode": "local_network_only" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let room_id = created["room_id"].as_str().unwrap().to_string();
    let host_token = created["host_token"].as_str().unwrap().to_string();
    let host_peer_id = created["host_peer_id"].as_str().unwrap().to_string();

    // Host authenticates via real WebSocket on Process A
    let mut host_ws = RawWsClient::connect(proc_a.port).await;
    host_ws
        .send_json(&json!({
            "type": "auth_host",
            "room_id": room_id,
            "host_token": host_token,
        }))
        .await;
    let host_auth = host_ws.recv_json_timeout(t_ws).await;
    assert_eq!(host_auth["type"], "authenticated");
    assert_eq!(host_auth["role"], "host");

    // Receiver requests admission on Process C, opens real WebSocket on Process B
    let adm: Value = http
        .post(format!("{}/api/v1/rooms/admission", proc_c.base_url()))
        .header("Origin", proc_c.base_url())
        .json(&json!({ "room_id": room_id }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let peer_id = adm["peer_id"].as_str().unwrap().to_string();
    let admission_token = adm["admission_token"].as_str().unwrap().to_string();

    let mut peer_ws = RawWsClient::connect(proc_b.port).await;
    peer_ws
        .send_json(&json!({
            "type": "auth_peer",
            "room_id": room_id,
            "admission_token": admission_token,
        }))
        .await;
    let peer_auth = peer_ws.recv_json_timeout(t_ws).await;
    assert_eq!(peer_auth["type"], "authenticated");
    assert_eq!(peer_auth["role"], "peer");

    // Host on Process A receives PeerJoined from Process B over real Valkey Pub/Sub!
    let joined = host_ws.recv_json_timeout(t_ws).await;
    assert_eq!(joined["type"], "peer_joined");
    assert_eq!(joined["peer_id"], peer_id);

    peer_ws
        .send_json(&json!({
            "type": "crypto_client_hello",
            "payload": "3proc-pake-hello"
        }))
        .await;
    let hello = host_ws.recv_json_timeout(t_ws).await;
    assert_eq!(hello["type"], "crypto_client_hello");
    assert_eq!(hello["payload"], "3proc-pake-hello");

    host_ws
        .send_json(&json!({
            "type": "host_auth_outcome",
            "peer_id": peer_id,
            "authenticated": true
        }))
        .await;
    let _ = host_ws.recv_json_timeout(t_ws).await; // host echo
    let p_auth = peer_ws.recv_json_timeout(t_ws).await;
    assert_eq!(p_auth["type"], "peer_auth_updated");
    assert_eq!(p_auth["stage"], "awaiting_host_approval");

    host_ws
        .send_json(&json!({
            "type": "host_approve_peer",
            "peer_id": peer_id
        }))
        .await;
    host_ws
        .send_json(&json!({
            "type": "rtc_offer", "stage": "auto", "attempt_id": 1, "lane_id": 0,
            "to_peer_id": peer_id, "sdp": "v=0-three-process-offer"
        }))
        .await;
    let _ = host_ws.recv_json_timeout(t_ws).await; // host echo
    let p_approved = peer_ws.recv_json_timeout(t_ws).await;
    assert_eq!(p_approved["type"], "peer_approved");

    let offer = peer_ws.recv_json_timeout(t_ws).await;
    assert_eq!(offer["type"], "rtc_offer");
    assert_eq!(offer["stage"], "auto");
    assert_eq!(offer["sdp"], "v=0-three-process-offer");
    peer_ws
        .send_json(&json!({
            "type": "rtc_answer", "attempt_id": 1, "lane_id": 0,
            "to_peer_id": host_peer_id,
            "sdp": "v=0-three-process-sdp"
        }))
        .await;
    let answer = host_ws.recv_json_timeout(t_ws).await;
    assert_eq!(answer["type"], "rtc_answer");
    assert_eq!(answer["sdp"], "v=0-three-process-sdp");

    // Rotate invitation via HTTP on Process C -> old room ID dead, approved Peer on Process B STILL routes to Process A!
    let rotated: Value = http
        .post(format!("{}/api/v1/rooms/rotate", proc_c.base_url()))
        .header("Origin", proc_c.base_url())
        .json(&json!({ "room_id": room_id, "host_token": host_token }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let new_room_id = rotated["new_room_id"].as_str().unwrap().to_string();
    assert_ne!(new_room_id, room_id);

    // Old room_id immediately rejected on Process B
    let old_admit = http
        .post(format!("{}/api/v1/rooms/admission", proc_b.base_url()))
        .header("Origin", proc_b.base_url())
        .json(&json!({ "room_id": room_id }))
        .send()
        .await
        .unwrap();
    assert_eq!(old_admit.status(), reqwest::StatusCode::NOT_FOUND);

    let relays_before = cross_replica_relays(&http, &proc_b).await;
    // Approved Peer on Process B still sends ICE to Host on Process A after rotation!
    peer_ws
        .send_json(&json!({
            "type": "rtc_ice_candidate", "attempt_id": 1, "lane_id": 0,
            "to_peer_id": host_peer_id,
            "candidate": {"candidate": "candidate:post-rotation"}
        }))
        .await;
    let ice = host_ws.recv_json_timeout(t_ws).await;
    assert_eq!(ice["type"], "rtc_ice_candidate");

    // Process B counts after Valkey has answered, which can be later than the delivery to the host.
    let counted = async {
        while cross_replica_relays(&http, &proc_b).await <= relays_before {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(t_ws, counted)
        .await
        .expect("Process B counts the candidate it relayed to Process A");

    // Close room via HTTP on Process C -> BOTH Process A and Process B receive room_closed!
    let close_resp = http
        .post(format!("{}/api/v1/rooms/close", proc_c.base_url()))
        .header("Origin", proc_c.base_url())
        .json(&json!({ "room_id": new_room_id, "host_token": host_token }))
        .send()
        .await
        .unwrap();
    assert!(close_resp.status().is_success());
    let hc = host_ws.recv_json_timeout(t_ws).await;
    let pc = peer_ws.recv_json_timeout(t_ws).await;
    assert_eq!(hc["type"], "room_closed");
    assert_eq!(pc["type"], "room_closed");

    // === SCENARIO 2: Real SIGKILL (`kill -9`) of Process A + Rolling Host Failover to Process C ===
    let room2: Value = http
        .post(format!("{}/api/v1/rooms", proc_b.base_url()))
        .header("Origin", proc_b.base_url())
        .json(&json!({ "connection_mode": "local_network_only" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let r2_id = room2["room_id"].as_str().unwrap().to_string();
    let r2_token = room2["host_token"].as_str().unwrap().to_string();
    let r2_host_pid = room2["host_peer_id"].as_str().unwrap().to_string();

    let mut host2_ws_a = RawWsClient::connect(proc_a.port).await;
    host2_ws_a
        .send_json(&json!({ "type": "auth_host", "room_id": r2_id, "host_token": r2_token }))
        .await;
    assert_eq!(
        host2_ws_a.recv_json_timeout(t_ws).await["type"],
        "authenticated"
    );

    let adm2: Value = http
        .post(format!("{}/api/v1/rooms/admission", proc_c.base_url()))
        .header("Origin", proc_c.base_url())
        .json(&json!({ "room_id": r2_id }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let p2_id = adm2["peer_id"].as_str().unwrap().to_string();
    let mut peer2_ws_b = RawWsClient::connect(proc_b.port).await;
    peer2_ws_b
        .send_json(&json!({
            "type": "auth_peer",
            "room_id": r2_id,
            "admission_token": adm2["admission_token"].as_str().unwrap()
        }))
        .await;
    assert_eq!(
        peer2_ws_b.recv_json_timeout(t_ws).await["type"],
        "authenticated"
    );
    assert_eq!(
        host2_ws_a.recv_json_timeout(t_ws).await["type"],
        "peer_joined"
    );

    // Approve peer2 before killing Process A
    host2_ws_a
        .send_json(&json!({
            "type": "host_auth_outcome",
            "peer_id": p2_id,
            "authenticated": true
        }))
        .await;
    let _ = host2_ws_a.recv_json_timeout(t_ws).await;
    let _ = peer2_ws_b.recv_json_timeout(t_ws).await;
    host2_ws_a
        .send_json(&json!({ "type": "host_approve_peer", "peer_id": p2_id }))
        .await;
    let _ = host2_ws_a.recv_json_timeout(t_ws).await;
    assert_eq!(
        peer2_ws_b.recv_json_timeout(t_ws).await["type"],
        "peer_approved"
    );

    // HARD CRASH Process A via OS SIGKILL (`kill -9`)!
    proc_a.sigkill();
    drop(host2_ws_a);

    // Host fails over to Process C -> receives replayed live Peer 2 roster from Valkey!
    let mut host2_ws_c = RawWsClient::connect(proc_c.port).await;
    host2_ws_c
        .send_json(&json!({ "type": "auth_host", "room_id": r2_id, "host_token": r2_token }))
        .await;
    assert_eq!(
        host2_ws_c.recv_json_timeout(t_ws).await["type"],
        "authenticated"
    );
    let replayed_join = host2_ws_c.recv_json_timeout(t_ws).await;
    let replayed_auth = host2_ws_c.recv_json_timeout(t_ws).await;
    assert_eq!(replayed_join["type"], "peer_joined");
    assert_eq!(replayed_join["peer_id"], p2_id);
    assert_eq!(replayed_auth["type"], "peer_auth_updated");
    assert_eq!(replayed_auth["stage"], "approved");

    // Surviving Peer 2 on Process B immediately sends ICE -> routed seamlessly to new Host on Process C!
    peer2_ws_b
        .send_json(&json!({
            "type": "rtc_ice_candidate", "attempt_id": 1, "lane_id": 0,
            "to_peer_id": r2_host_pid,
            "candidate": {"candidate": "candidate:after-sigkill-failover"}
        }))
        .await;
    let ice_after_kill = host2_ws_c.recv_json_timeout(t_ws).await;
    assert_eq!(ice_after_kill["type"], "rtc_ice_candidate");
    assert_eq!(
        ice_after_kill["candidate"]["candidate"],
        "candidate:after-sigkill-failover"
    );

    // === SCENARIO 3: Multi-Process Concurrent Signaling Load Burst (24 concurrent cross-process rooms) ===
    let burst_start = Instant::now();
    let mut burst_tasks = Vec::with_capacity(24);
    for idx in 0..24u32 {
        let port_b = proc_b.port;
        let port_c = proc_c.port;
        let url_b = proc_b.base_url();
        let url_c = proc_c.base_url();
        let client = http.clone();
        burst_tasks.push(tokio::spawn(async move {
            let t0 = Instant::now();
            let user_ip = format!("198.51.100.{}", 20 + idx);
            let create_url = if idx % 2 == 0 { &url_b } else { &url_c };
            let r: Value = client
                .post(format!("{create_url}/api/v1/rooms"))
                .header("Origin", create_url)
                .header("X-Forwarded-For", &user_ip)
                .json(&json!({ "connection_mode": "local_network_only" }))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            let rid = r["room_id"].as_str().unwrap().to_string();
            let htok = r["host_token"].as_str().unwrap().to_string();

            let mut hws = RawWsClient::connect_with_xff(port_b, Some(&user_ip)).await;
            hws.send_json(&json!({ "type": "auth_host", "room_id": rid, "host_token": htok }))
                .await;
            assert_eq!(hws.recv_json_timeout(t_ws).await["type"], "authenticated");

            let adm: Value = client
                .post(format!("{url_c}/api/v1/rooms/admission"))
                .header("Origin", &url_c)
                .header("X-Forwarded-For", &user_ip)
                .json(&json!({ "room_id": rid }))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            let mut pws = RawWsClient::connect_with_xff(port_c, Some(&user_ip)).await;
            pws.send_json(&json!({
                "type": "auth_peer",
                "room_id": rid,
                "admission_token": adm["admission_token"].as_str().unwrap()
            }))
            .await;
            assert_eq!(pws.recv_json_timeout(t_ws).await["type"], "authenticated");
            assert_eq!(hws.recv_json_timeout(t_ws).await["type"], "peer_joined");

            pws.send_json(
                &json!({ "type": "crypto_client_hello", "payload": format!("burst-{idx}") }),
            )
            .await;
            let got = hws.recv_json_timeout(t_ws).await;
            assert_eq!(got["type"], "crypto_client_hello");

            let _ = client
                .post(format!("{url_b}/api/v1/rooms/close"))
                .header("Origin", &url_b)
                .json(&json!({ "room_id": rid, "host_token": htok }))
                .send()
                .await;
            t0.elapsed().as_millis() as u64
        }));
    }
    let mut latencies_ms = Vec::with_capacity(24);
    for h in burst_tasks {
        latencies_ms.push(h.await.expect("burst task join"));
    }
    latencies_ms.sort_unstable();
    let p50 = latencies_ms[latencies_ms.len() / 2];
    let p95 = latencies_ms[(latencies_ms.len() * 95) / 100];
    eprintln!(
        "3-Process Cluster Burst: 24/24 cross-process rooms OK in {}ms (p50={}ms, p95={}ms)",
        burst_start.elapsed().as_millis(),
        p50,
        p95
    );
}

#[cfg(unix)]
impl ApiProcess {
    async fn terminate(&mut self) -> String {
        let child = self.child.as_mut().unwrap();
        assert!(Command::new("kill")
            .args(["-TERM", &child.id().to_string()])
            .status()
            .unwrap()
            .success());
        // Retain the Drop guard in case the shutdown stalls.
        tokio::time::timeout(Duration::from_secs(8), async {
            while child.try_wait().unwrap().is_none() {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("SIGTERM did not stop the API");
        let output = self.child.take().unwrap().wait_with_output().unwrap();
        let log = String::from_utf8(output.stdout).unwrap();
        assert!(output.status.success(), "{log}");
        assert!(log.contains("iced.cloud API shut down cleanly"), "{log}");
        assert!(
            !log.contains("Timed out draining signaling leases"),
            "{log}"
        );
        log
    }
}

#[cfg(unix)]
#[tokio::test]
async fn graceful_shutdown_drains_a_live_host_and_logs_enabled_providers_without_keys() {
    let Some((db, valkey)) = support::stack_urls().await else {
        return;
    };
    let mut api = ApiProcess::spawn_with("shutdown-host", &db, &valkey, |cmd| {
        cmd.stdout(Stdio::piped())
            .env("RUST_LOG", "info")
            .env("ICED_RDAP_ENABLED", "true");
        for key in [
            "ICED_GOOGLE_SAFE_BROWSING_KEY",
            "ICED_GOOGLE_WEBRISK_KEY",
            "ICED_VIRUSTOTAL_API_KEY",
            "ICED_PHISHTANK_KEY",
            "ICED_URLHAUS_KEY",
        ] {
            cmd.env(key, "fixture-provider-secret");
        }
    });
    api.wait_ready().await;
    let http = reqwest::Client::new();
    let ready: Value = http
        .get(format!("{}/readyz", api.base_url()))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ready["status"], "ready");
    assert_eq!(ready["postgres"], true);
    assert_eq!(ready["valkey"], true);
    let room: Value = http
        .post(format!("{}/api/v1/rooms", api.base_url()))
        .header("Origin", api.base_url())
        .header("X-Forwarded-For", "192.0.2.207")
        .json(&json!({"connection_mode":"local_network_only"}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let auth =
        json!({"type":"auth_host","room_id":room["room_id"],"host_token":room["host_token"]});
    let mut host = RawWsClient::connect(api.port).await;
    host.send_json(&auth).await;
    let timeout = Duration::from_secs(3);
    let reply = host.recv_json_timeout(timeout).await;
    assert_eq!(reply["type"], "authenticated");
    assert_eq!(reply["peer_id"], room["host_peer_id"]);

    use iced_storage::{EphemeralStore, ValkeyEphemeralStore};
    let store = ValkeyEphemeralStore::connect(&valkey).await.unwrap();
    let id = room["room_id"].as_str().unwrap();
    let uid = store
        .get(&iced_rooms::room_alias_key(id))
        .await
        .unwrap()
        .unwrap();
    let host_key = iced_rooms::room_host_lease_key(&uid);
    let peers = iced_rooms::room_peers_zset_key(&uid);
    let data = iced_rooms::room_peer_data_hash_key(&uid);
    let admission: Value = http
        .post(format!("{}/api/v1/rooms/admission", api.base_url()))
        .header("Origin", api.base_url())
        .header("X-Forwarded-For", "192.0.2.208")
        .json(&json!({"room_id":id}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let mut peer = RawWsClient::connect_with_xff(api.port, Some("192.0.2.208")).await;
    peer.send_json(
        &json!({"type":"auth_peer","room_id":id,"admission_token":admission["admission_token"]}),
    )
    .await;
    let peer_id = admission["peer_id"].as_str().unwrap();
    assert_eq!(peer.recv_json_timeout(timeout).await["peer_id"], peer_id);
    assert_eq!(host.recv_json_timeout(timeout).await["peer_id"], peer_id);
    host.send_json(&json!({"type":"crypto_client_hello","payload":"wrong role"}))
        .await;
    assert_eq!(host.recv_json_timeout(timeout).await["code"], "FORBIDDEN");

    // Heartbeats follow successful lease renewals on both connections.
    tokio::time::timeout(Duration::from_secs(22), async {
        for ws in [&mut host, &mut peer] {
            assert_eq!(ws.stream.read_u16().await.unwrap(), 0x8900);
            ws.send_pong(&[]).await;
        }
    })
    .await
    .expect("host and peer heartbeats");
    assert!(store.get(&host_key).await.unwrap().is_some());
    assert!(store
        .get_live_peer(&peers, &data, peer_id)
        .await
        .unwrap()
        .is_some());
    let log = api.terminate().await;
    assert!(store.get(&host_key).await.unwrap().is_none());
    for key in [
        iced_rooms::room_alias_key(id),
        iced_rooms::room_state_key(&uid),
    ] {
        assert!(store.ttl_secs(&key).await.unwrap().unwrap() > 120);
    }
    assert!(store
        .get_live_peer(&peers, &data, peer_id)
        .await
        .unwrap()
        .is_none());
    assert_eq!(host.stream.read(&mut [0]).await.unwrap(), 0);
    for provider in [
        "RDAP",
        "Google Safe Browsing",
        "Google Web Risk",
        "VirusTotal",
        "PhishTank",
        "URLhaus",
    ] {
        assert!(log.contains(&format!("Enabled {provider}")), "{log}");
    }
    assert!(!log.contains("fixture-provider-secret"));
    assert!(!log.contains(room["host_token"].as_str().unwrap()));
}

#[cfg(unix)]
#[tokio::test]
async fn development_without_valkey_rejects_bad_signaling_and_recovers_after_a_schema_error() {
    let Some((db, valkey)) = support::stack_urls().await else {
        return;
    };
    let mut api = ApiProcess::spawn_with("standalone", &db, &valkey, |cmd| {
        cmd.env_remove("VALKEY_URL")
            .env("RUST_LOG", "info")
            .stdout(Stdio::piped());
    });
    api.wait_ready().await;
    let room: Value = reqwest::Client::new()
        .post(format!("{}/api/v1/rooms", api.base_url()))
        .header("Origin", api.base_url())
        .json(&json!({"connection_mode":"local_network_only"}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let timeout = Duration::from_secs(3);
    for (hello, code) in [
        (json!({"type":"unknown"}), "BAD_REQUEST"),
        (json!({"type":"ping"}), "UNAUTHORIZED"),
        (
            json!({"type":"auth_host","room_id":room["room_id"],"host_token":"wrong"}),
            "UNAUTHORIZED",
        ),
    ] {
        let mut ws = RawWsClient::connect(api.port).await;
        ws.send_json(&hello).await;
        let error = ws.recv_json_timeout(timeout).await;
        assert_eq!(error["type"], "error");
        assert_eq!(error["code"], code);
    }
    let mut host = RawWsClient::connect(api.port).await;
    host.send_json(
        &json!({"type":"auth_host","room_id":room["room_id"],"host_token":room["host_token"]}),
    )
    .await;
    assert_eq!(host.recv_json_timeout(timeout).await["role"], "host");
    let mut peer = RawWsClient::connect(api.port).await;
    peer.send_json(
        &json!({"type":"auth_peer","room_id":room["room_id"],"admission_token":"expired"}),
    )
    .await;
    assert_eq!(
        peer.recv_json_timeout(timeout).await["code"],
        "AUTHENTICATION_FAILED"
    );
    host.send_json(&json!({"type":"unknown"})).await;
    assert_eq!(host.recv_json_timeout(timeout).await["code"], "BAD_REQUEST");
    host.send_json(&json!({"type":"ping"})).await;
    assert_eq!(host.recv_json_timeout(timeout).await["type"], "pong");
    let log = api.terminate().await;
    assert!(log.contains("using in-memory ephemeral store"));
}
