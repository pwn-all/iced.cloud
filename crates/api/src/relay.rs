//! Byte relay for bulk transfer lanes between a room host and one receiver.
//!
//! Browsers pin WebRTC TCP relay sockets at a 128 KiB buffer, so a TURN TCP
//! lane carries at most one receive window per round trip. An ordinary
//! WebSocket uses the kernel's autotuned buffers. Clients use this endpoint
//! only on TCP-only paths.
//!
//! The relay never sees plaintext. Every message is a frame that is already
//! sealed with the lane key the two browsers derived from their end-to-end
//! session. The host proves room ownership with its host token. Both sides
//! present the same random 256-bit ticket, which the host sends to the
//! receiver over the encrypted control lane. Sockets pair on that ticket.

use crate::AppState;
use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        ConnectInfo, State,
    },
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use iced_core::extract_client_ip;
use serde::Deserialize;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::oneshot;

/// Largest relayed message: one sealed wire frame with headroom.
pub const RELAY_MAX_MSG_BYTES: usize = 256 * 1024;
const RELAY_HELLO_MAX_BYTES: usize = 1024;
const RELAY_HELLO_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the first side of a pair waits for the other.
const RELAY_PAIR_TIMEOUT: Duration = Duration::from_secs(20);
/// Close a pair when neither side sent anything for this long.
const RELAY_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const RELAY_MAX_PENDING: usize = 1024;
const RELAY_MAX_PENDING_PER_IP: usize = 16;
const RELAY_MAX_PAIRS: usize = 512;
const RELAY_MAX_PAIRS_PER_ROOM: usize = 8;
/// Per-direction write deadline. A reader that stops consuming for this long
/// ends the pair instead of holding server memory.
const RELAY_SEND_DEADLINE: Duration = Duration::from_secs(30);

#[derive(Deserialize)]
#[serde(tag = "role", rename_all = "snake_case", deny_unknown_fields)]
enum RelayHello {
    Host {
        room_id: String,
        host_token: String,
        ticket: String,
    },
    Peer {
        ticket: String,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Side {
    Host,
    Peer,
}

struct Pending {
    side: Side,
    ip: IpAddr,
    room_uid: Option<String>,
    since: Instant,
    tx: oneshot::Sender<(WebSocket, Option<String>)>,
}

#[derive(Default)]
struct Registry {
    pending: HashMap<[u8; 32], Pending>,
    pairs: usize,
    pairs_per_room: HashMap<String, usize>,
}

static REGISTRY: LazyLock<Mutex<Registry>> = LazyLock::new(|| Mutex::new(Registry::default()));

static RELAY_DISABLED: LazyLock<bool> = LazyLock::new(|| {
    std::env::var("ICED_RELAY_DISABLED").is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
});

fn parse_ticket(hex_ticket: &str) -> Option<[u8; 32]> {
    if hex_ticket.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(hex_ticket, &mut out).ok()?;
    Some(out)
}

pub async fn relay_ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if *RELAY_DISABLED {
        return StatusCode::NOT_FOUND.into_response();
    }
    match headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        Some(origin)
            if state
                .config
                .allowed_origins
                .iter()
                .any(|o| o.eq_ignore_ascii_case(origin)) => {}
        None if !state.config.production_mode => {}
        _ => return StatusCode::FORBIDDEN.into_response(),
    }
    let client_ip = extract_client_ip(
        addr.ip(),
        headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()),
        headers.get("x-real-ip").and_then(|v| v.to_str().ok()),
        &state.config.trusted_proxies,
    );
    ws.max_message_size(RELAY_MAX_MSG_BYTES)
        .max_frame_size(RELAY_MAX_MSG_BYTES)
        .read_buffer_size(64 * 1024)
        .write_buffer_size(64 * 1024)
        .max_write_buffer_size(RELAY_MAX_MSG_BYTES * 4)
        .on_upgrade(move |socket| handle_relay_socket(socket, state, client_ip))
}

async fn reject(mut socket: WebSocket, reason: &'static str) {
    let _ = tokio::time::timeout(
        Duration::from_secs(2),
        socket.send(Message::Text(format!("{{\"error\":\"{reason}\"}}").into())),
    )
    .await;
    let _ = tokio::time::timeout(Duration::from_secs(2), socket.send(Message::Close(None))).await;
}

async fn handle_relay_socket(mut socket: WebSocket, state: Arc<AppState>, client_ip: IpAddr) {
    let hello = match tokio::time::timeout(RELAY_HELLO_TIMEOUT, socket.next()).await {
        Ok(Some(Ok(Message::Text(txt)))) if txt.len() <= RELAY_HELLO_MAX_BYTES => txt,
        _ => return reject(socket, "hello_required").await,
    };
    let Ok(hello) = serde_json::from_str::<RelayHello>(&hello) else {
        return reject(socket, "bad_hello").await;
    };
    let (side, ticket, room_uid) = match hello {
        RelayHello::Host {
            room_id,
            host_token,
            ticket,
        } => match state.rooms.verify_host(&room_id, &host_token).await {
            Ok(room) => (Side::Host, ticket, Some(room.room_uid)),
            Err(_) => return reject(socket, "unauthorized").await,
        },
        RelayHello::Peer { ticket } => (Side::Peer, ticket, None),
    };
    let Some(key) = parse_ticket(&ticket) else {
        return reject(socket, "bad_ticket").await;
    };

    // Either take the waiting counterpart or wait for one.
    let waiter = join(key, side, client_ip, room_uid);
    match waiter {
        Join::Reject(reason) => reject(socket, reason).await,
        // Second arrival: hand this socket to the waiting task.
        Join::Handoff(tx, room) => {
            if let Err((socket, _)) = tx.send((socket, Some(room.clone()))) {
                release_pair(&room);
                reject(socket, "pair_expired").await;
            }
        }
        // First arrival: wait, then run the pipe with both sockets.
        Join::Wait(rx) => match tokio::time::timeout(RELAY_PAIR_TIMEOUT, rx).await {
            Ok(Ok((other, Some(room)))) => {
                pipe(socket, other).await;
                release_pair(&room);
            }
            _ => {
                {
                    let mut reg = REGISTRY.lock().unwrap_or_else(|e| e.into_inner());
                    if reg
                        .pending
                        .get(&key)
                        .is_some_and(|p| p.ip == client_ip && p.side == side)
                    {
                        reg.pending.remove(&key);
                    }
                }
                reject(socket, "pair_timeout").await;
            }
        },
    }
}

type Handoff = oneshot::Sender<(WebSocket, Option<String>)>;

enum Join {
    Wait(oneshot::Receiver<(WebSocket, Option<String>)>),
    Handoff(Handoff, String),
    Reject(&'static str),
}

fn join(key: [u8; 32], side: Side, ip: IpAddr, room_uid: Option<String>) -> Join {
    let mut reg = REGISTRY.lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    reg.pending
        .retain(|_, p| now.duration_since(p.since) < RELAY_PAIR_TIMEOUT && !p.tx.is_closed());
    match reg.pending.remove(&key) {
        Some(other) if other.side != side => {
            let Some(room) = room_uid.or(other.room_uid) else {
                return Join::Reject("ticket_conflict");
            };
            let in_room = reg.pairs_per_room.get(&room).copied().unwrap_or(0);
            if reg.pairs >= RELAY_MAX_PAIRS || in_room >= RELAY_MAX_PAIRS_PER_ROOM {
                return Join::Reject("relay_busy");
            }
            reg.pairs += 1;
            *reg.pairs_per_room.entry(room.clone()).or_insert(0) += 1;
            Join::Handoff(other.tx, room)
        }
        // The same side twice: drop both, the ticket is spent.
        Some(_) => Join::Reject("ticket_conflict"),
        None => {
            let from_ip = reg.pending.values().filter(|p| p.ip == ip).count();
            if reg.pending.len() >= RELAY_MAX_PENDING || from_ip >= RELAY_MAX_PENDING_PER_IP {
                return Join::Reject("relay_busy");
            }
            let (tx, rx) = oneshot::channel();
            reg.pending.insert(
                key,
                Pending {
                    side,
                    ip,
                    room_uid,
                    since: now,
                    tx,
                },
            );
            Join::Wait(rx)
        }
    }
}

fn release_pair(room: &str) {
    let mut reg = REGISTRY.lock().unwrap_or_else(|e| e.into_inner());
    reg.pairs = reg.pairs.saturating_sub(1);
    if let Some(n) = reg.pairs_per_room.get_mut(room) {
        *n = n.saturating_sub(1);
        if *n == 0 {
            reg.pairs_per_room.remove(room);
        }
    }
}

/// Forward binary messages both ways until either side closes, the pair goes
/// idle or a side sends anything else. A slow reader backs up into the
/// sender's TCP window.
async fn pipe(a: WebSocket, b: WebSocket) {
    let (mut a_tx, a_rx) = a.split();
    let (mut b_tx, b_rx) = b.split();
    let paired = Message::Text("{\"paired\":true}".into());
    if a_tx.send(paired.clone()).await.is_err() || b_tx.send(paired).await.is_err() {
        return;
    }
    // Bulk data usually flows one way. Idle means neither direction moved.
    let started = Instant::now();
    let last = Arc::new(AtomicU64::new(0));
    let forward = |mut rx: SplitStream<WebSocket>, mut tx: SplitSink<WebSocket, Message>| {
        let last = last.clone();
        async move {
            loop {
                let msg = match tokio::time::timeout(RELAY_IDLE_TIMEOUT, rx.next()).await {
                    Ok(Some(Ok(msg))) => msg,
                    Ok(_) => break,
                    Err(_) => {
                        let idle_ms = (started.elapsed().as_millis() as u64)
                            .saturating_sub(last.load(Ordering::Relaxed));
                        if idle_ms >= RELAY_IDLE_TIMEOUT.as_millis() as u64 {
                            break;
                        }
                        continue;
                    }
                };
                match msg {
                    Message::Binary(data) => {
                        last.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
                        match tokio::time::timeout(
                            RELAY_SEND_DEADLINE,
                            tx.send(Message::Binary(data)),
                        )
                        .await
                        {
                            Ok(Ok(())) => {}
                            _ => break,
                        }
                    }
                    Message::Ping(_) | Message::Pong(_) => {}
                    _ => break,
                }
            }
            let _ =
                tokio::time::timeout(Duration::from_secs(2), tx.send(Message::Close(None))).await;
        }
    };
    // Either direction ending closes the pair.
    tokio::select! {
        _ = forward(a_rx, b_tx) => {}
        _ = forward(b_rx, a_tx) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn key(n: u8) -> [u8; 32] {
        let mut k = [0u8; 32];
        k[0] = 0xA5;
        k[31] = n;
        k
    }

    #[test]
    fn tickets_are_64_hex_digits() {
        assert!(parse_ticket(&"ab".repeat(32)).is_some());
        assert!(parse_ticket(&"ab".repeat(31)).is_none());
        assert!(parse_ticket(&"zz".repeat(32)).is_none());
        assert!(parse_ticket(&format!("{}é", "a".repeat(62))).is_none());
    }

    #[test]
    fn pairs_one_host_with_one_peer() {
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let Join::Wait(_rx) = join(key(1), Side::Peer, ip, None) else {
            panic!("first arrival waits");
        };
        match join(key(1), Side::Host, ip, Some("room-a".into())) {
            Join::Handoff(_, room) => assert_eq!(room, "room-a"),
            _ => panic!("host pairs with the waiting peer"),
        }
        release_pair("room-a");
        // The ticket is spent once paired.
        assert!(matches!(
            join(key(1), Side::Host, ip, Some("room-a".into())),
            Join::Wait(_)
        ));
    }

    #[test]
    fn rejects_the_same_side_twice() {
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
        let Join::Wait(_rx) = join(key(2), Side::Peer, ip, None) else {
            panic!("first arrival waits");
        };
        assert!(matches!(
            join(key(2), Side::Peer, ip, None),
            Join::Reject("ticket_conflict")
        ));
        // Both peers are gone, so a host now waits alone.
        assert!(matches!(
            join(key(2), Side::Host, ip, Some("r".into())),
            Join::Wait(_)
        ));
    }

    #[test]
    fn bounds_pending_sockets_per_address() {
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3));
        let mut held = Vec::new();
        for n in 0..RELAY_MAX_PENDING_PER_IP as u8 {
            match join(key(100 + n), Side::Peer, ip, None) {
                Join::Wait(rx) => held.push(rx),
                _ => panic!("under the limit"),
            }
        }
        assert!(matches!(
            join(key(200), Side::Peer, ip, None),
            Join::Reject("relay_busy")
        ));
        drop(held);
        // Closed waiters no longer count.
        assert!(matches!(
            join(key(201), Side::Peer, ip, None),
            Join::Wait(_)
        ));
    }
}
