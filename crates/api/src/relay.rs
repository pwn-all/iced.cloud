//! Byte relay for bulk transfer lanes between a room host and one receiver.
//!
//! Browsers pin WebRTC TCP relay sockets at a 128 KiB buffer, so a TURN TCP
//! lane carries at most one receive window per round trip. An ordinary
//! WebSocket uses the kernel's autotuned buffers. Clients use this endpoint
//! only on TCP-only paths.
//!
//! The relay never sees plaintext. Every message is a frame that is already
//! sealed with the lane key the two browsers derived from their end-to-end
//! session. The host proves room ownership with its host token, and the
//! room must have accepted the hosted relays. Both sides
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
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::oneshot;

/// Largest relayed message: one sealed wire frame with headroom.
pub const RELAY_MAX_MSG_BYTES: usize = 256 * 1024;
const RELAY_HELLO_MAX_BYTES: usize = 1024;
const RELAY_HELLO_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the first side of a pair waits for the other. Clients give up
/// after 8 s.
const RELAY_PAIR_TIMEOUT: Duration = Duration::from_secs(12);
/// Close a pair when neither side sent anything for this long.
const RELAY_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Relay sockets at any stage, including before their hello.
const RELAY_MAX_SOCKETS: usize = 2048;
/// Per IPv4 address or IPv6 /64.
const RELAY_MAX_SOCKETS_PER_PREFIX: usize = 32;
const RELAY_MAX_PENDING: usize = 1024;
/// Peers present only a ticket. Keep room for authenticated hosts.
const RELAY_MAX_PENDING_PEERS: usize = 768;
const RELAY_MAX_PENDING_PER_PREFIX: usize = 16;
const RELAY_MAX_PAIRS: usize = 512;
const RELAY_MAX_PAIRS_PER_ROOM: usize = 8;
/// Per-direction write deadline. A reader that stops consuming for this long
/// ends the pair instead of holding server memory.
const RELAY_SEND_DEADLINE: Duration = Duration::from_secs(30);
const RELAY_CONTROL_DEADLINE: Duration = Duration::from_secs(5);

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

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Side {
    Host,
    Peer,
}

/// A paired socket travels with its own socket count and the pair slot.
type Handoff = (WebSocket, SocketGuard, PairGuard);

struct Pending {
    id: u64,
    side: Side,
    prefix: IpAddr,
    room_uid: Option<String>,
    since: Instant,
    tx: oneshot::Sender<Handoff>,
}

#[derive(Default)]
struct Registry {
    next_id: u64,
    pending: HashMap<[u8; 32], Pending>,
    pairs: usize,
    pairs_per_room: HashMap<String, usize>,
    sockets: usize,
    sockets_per_prefix: HashMap<IpAddr, usize>,
}

static REGISTRY: LazyLock<Mutex<Registry>> = LazyLock::new(|| Mutex::new(Registry::default()));

static RELAY_DISABLED: LazyLock<bool> = LazyLock::new(|| {
    std::env::var("ICED_RELAY_DISABLED").is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
});

fn registry() -> std::sync::MutexGuard<'static, Registry> {
    REGISTRY.lock().unwrap_or_else(|e| e.into_inner())
}

/// One address per IPv4 host and per IPv6 /64, the smallest common customer
/// allocation.
fn ip_prefix(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let s = v6.segments();
                IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
        },
    }
}

fn parse_ticket(hex_ticket: &str) -> Option<[u8; 32]> {
    if hex_ticket.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(hex_ticket, &mut out).ok()?;
    Some(out)
}

/// Counts a relay socket from upgrade to close.
struct SocketGuard {
    prefix: IpAddr,
}

impl SocketGuard {
    fn acquire(prefix: IpAddr) -> Option<Self> {
        let mut reg = registry();
        let from_prefix = reg.sockets_per_prefix.get(&prefix).copied().unwrap_or(0);
        if reg.sockets >= RELAY_MAX_SOCKETS || from_prefix >= RELAY_MAX_SOCKETS_PER_PREFIX {
            return None;
        }
        reg.sockets += 1;
        *reg.sockets_per_prefix.entry(prefix).or_insert(0) += 1;
        Some(Self { prefix })
    }
}

impl Drop for SocketGuard {
    fn drop(&mut self) {
        let mut reg = registry();
        reg.sockets = reg.sockets.saturating_sub(1);
        if let Some(n) = reg.sockets_per_prefix.get_mut(&self.prefix) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                reg.sockets_per_prefix.remove(&self.prefix);
            }
        }
    }
}

/// Holds one pair slot until dropped, on every path including a handoff
/// that the waiting side never receives.
struct PairGuard {
    room: String,
}

impl Drop for PairGuard {
    fn drop(&mut self) {
        let mut reg = registry();
        reg.pairs = reg.pairs.saturating_sub(1);
        if let Some(n) = reg.pairs_per_room.get_mut(&self.room) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                reg.pairs_per_room.remove(&self.room);
            }
        }
    }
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
    let prefix = ip_prefix(client_ip);
    let Some(guard) = SocketGuard::acquire(prefix) else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    let max_life = Duration::from_secs(state.config.max_room_lifetime_secs.max(60));
    ws.max_message_size(RELAY_MAX_MSG_BYTES)
        .max_frame_size(RELAY_MAX_MSG_BYTES)
        .read_buffer_size(64 * 1024)
        .write_buffer_size(64 * 1024)
        .max_write_buffer_size(RELAY_MAX_MSG_BYTES * 4)
        .on_upgrade(move |socket| handle_relay_socket(socket, guard, state, prefix, max_life))
}

async fn reject(mut socket: WebSocket, reason: &'static str) {
    let _ = tokio::time::timeout(
        Duration::from_secs(2),
        socket.send(Message::Text(format!("{{\"error\":\"{reason}\"}}").into())),
    )
    .await;
    let _ = tokio::time::timeout(Duration::from_secs(2), socket.send(Message::Close(None))).await;
}

async fn handle_relay_socket(
    mut socket: WebSocket,
    socket_guard: SocketGuard,
    state: Arc<AppState>,
    prefix: IpAddr,
    max_life: Duration,
) {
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
            // Only rooms that accepted the hosted relays may carry data here.
            Ok(room) if room.explicit_relay_consent => (Side::Host, ticket, Some(room.room_uid)),
            Ok(_) => return reject(socket, "relay_not_allowed").await,
            Err(_) => return reject(socket, "unauthorized").await,
        },
        RelayHello::Peer { ticket } => (Side::Peer, ticket, None),
    };
    let Some(key) = parse_ticket(&ticket) else {
        return reject(socket, "bad_ticket").await;
    };

    match join(key, side, prefix, room_uid) {
        Join::Reject(reason) => reject(socket, reason).await,
        // Second arrival: hand this socket to the waiting task, which then
        // owns its guards. If that task is gone, free the slot before replying.
        Join::Handoff(tx, pair_guard) => {
            if let Err((socket, socket_guard, pair_guard)) =
                tx.send((socket, socket_guard, pair_guard))
            {
                drop(pair_guard);
                reject(socket, "pair_expired").await;
                drop(socket_guard);
            }
        }
        // First arrival: wait for the other side while watching this socket,
        // so a client that gives up does not leave a dead entry to pair with.
        Join::Wait(id, mut rx) => {
            let deadline = tokio::time::sleep(RELAY_PAIR_TIMEOUT);
            tokio::pin!(deadline);
            let mut alive = true;
            let outcome = loop {
                tokio::select! {
                    handed = &mut rx => break handed.ok(),
                    _ = &mut deadline => break None,
                    msg = socket.next() => match msg {
                        Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                        _ => {
                            alive = false;
                            break None;
                        }
                    },
                }
            };
            forget_pending(&key, id);
            // Close first so a racing handoff either landed already or fails
            // on the sender's side, where it is rejected.
            rx.close();
            let outcome = outcome.or_else(|| rx.try_recv().ok());
            match outcome {
                Some((other, other_guard, pair_guard)) if alive => {
                    pipe(socket, other, max_life).await;
                    drop(pair_guard);
                    drop(other_guard);
                }
                Some((other, other_guard, pair_guard)) => {
                    drop(pair_guard);
                    reject(other, "pair_expired").await;
                    drop(other_guard);
                }
                None if alive => reject(socket, "pair_timeout").await,
                None => {}
            }
        }
    }
}

enum Join {
    Wait(u64, oneshot::Receiver<Handoff>),
    Handoff(oneshot::Sender<Handoff>, PairGuard),
    Reject(&'static str),
}

fn forget_pending(key: &[u8; 32], id: u64) {
    let mut reg = registry();
    if reg.pending.get(key).is_some_and(|p| p.id == id) {
        reg.pending.remove(key);
    }
}

fn join(key: [u8; 32], side: Side, prefix: IpAddr, room_uid: Option<String>) -> Join {
    let mut reg = registry();
    let now = Instant::now();
    reg.pending
        .retain(|_, p| now.duration_since(p.since) < RELAY_PAIR_TIMEOUT && !p.tx.is_closed());
    if let Some(other) = reg.pending.get(&key) {
        if other.side == side {
            // The same side twice: drop both, the ticket is spent.
            reg.pending.remove(&key);
            return Join::Reject("ticket_conflict");
        }
        let Some(room) = room_uid.or_else(|| other.room_uid.clone()) else {
            return Join::Reject("ticket_conflict");
        };
        let in_room = reg.pairs_per_room.get(&room).copied().unwrap_or(0);
        if reg.pairs >= RELAY_MAX_PAIRS || in_room >= RELAY_MAX_PAIRS_PER_ROOM {
            return Join::Reject("relay_busy");
        }
        let Some(other) = reg.pending.remove(&key) else {
            return Join::Reject("ticket_conflict");
        };
        reg.pairs += 1;
        *reg.pairs_per_room.entry(room.clone()).or_insert(0) += 1;
        return Join::Handoff(other.tx, PairGuard { room });
    }
    let from_prefix = reg.pending.values().filter(|p| p.prefix == prefix).count();
    let peers = reg
        .pending
        .values()
        .filter(|p| p.side == Side::Peer)
        .count();
    if reg.pending.len() >= RELAY_MAX_PENDING
        || from_prefix >= RELAY_MAX_PENDING_PER_PREFIX
        || (side == Side::Peer && peers >= RELAY_MAX_PENDING_PEERS)
    {
        return Join::Reject("relay_busy");
    }
    reg.next_id += 1;
    let id = reg.next_id;
    let (tx, rx) = oneshot::channel();
    reg.pending.insert(
        key,
        Pending {
            id,
            side,
            prefix,
            room_uid,
            since: now,
            tx,
        },
    );
    Join::Wait(id, rx)
}

/// Forward binary messages both ways until either side closes, the pair goes
/// idle, it outlives a room, or a side sends anything else. A slow reader
/// backs up into the sender's TCP window.
async fn pipe(a: WebSocket, b: WebSocket, max_life: Duration) {
    let (mut a_tx, a_rx) = a.split();
    let (mut b_tx, b_rx) = b.split();
    let paired = Message::Text("{\"paired\":true}".into());
    let sent = tokio::time::timeout(
        RELAY_CONTROL_DEADLINE,
        futures_util::future::try_join(a_tx.send(paired.clone()), b_tx.send(paired)),
    )
    .await;
    if !matches!(sent, Ok(Ok(_))) {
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
        _ = tokio::time::sleep(max_life) => {}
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

    fn v4(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, last))
    }

    #[test]
    fn tickets_are_64_hex_digits() {
        assert!(parse_ticket(&"ab".repeat(32)).is_some());
        assert!(parse_ticket(&"ab".repeat(31)).is_none());
        assert!(parse_ticket(&"zz".repeat(32)).is_none());
        assert!(parse_ticket(&format!("{}é", "a".repeat(62))).is_none());
    }

    #[test]
    fn groups_ipv6_by_64_and_unmaps_ipv4() {
        let a: IpAddr = "2001:db8:1:2:aaaa::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:bbbb::9".parse().unwrap();
        let c: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(ip_prefix(a), ip_prefix(b));
        assert_ne!(ip_prefix(a), ip_prefix(c));
        let mapped: IpAddr = "::ffff:192.0.2.7".parse().unwrap();
        assert_eq!(ip_prefix(mapped), v4(7));
    }

    #[test]
    fn pairs_one_host_with_one_peer_and_frees_the_slot() {
        let Join::Wait(_, _rx) = join(key(1), Side::Peer, v4(1), None) else {
            panic!("first arrival waits");
        };
        let guard = match join(key(1), Side::Host, v4(1), Some("room-a".into())) {
            Join::Handoff(_, guard) => guard,
            _ => panic!("host pairs with the waiting peer"),
        };
        assert_eq!(guard.room, "room-a");
        assert_eq!(registry().pairs_per_room.get("room-a"), Some(&1));
        drop(guard);
        assert_eq!(registry().pairs_per_room.get("room-a"), None);
        // The ticket is spent once paired.
        assert!(matches!(
            join(key(1), Side::Host, v4(1), Some("room-a".into())),
            Join::Wait(..)
        ));
    }

    #[test]
    fn rejects_the_same_side_twice() {
        let Join::Wait(_, _rx) = join(key(2), Side::Peer, v4(2), None) else {
            panic!("first arrival waits");
        };
        assert!(matches!(
            join(key(2), Side::Peer, v4(2), None),
            Join::Reject("ticket_conflict")
        ));
        // Both peers are gone, so a host now waits alone.
        assert!(matches!(
            join(key(2), Side::Host, v4(2), Some("r".into())),
            Join::Wait(..)
        ));
    }

    #[test]
    fn bounds_pending_sockets_per_prefix() {
        let ip = v4(3);
        let mut held = Vec::new();
        for n in 0..RELAY_MAX_PENDING_PER_PREFIX as u8 {
            match join(key(100 + n), Side::Peer, ip, None) {
                Join::Wait(_, rx) => held.push(rx),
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
            Join::Wait(..)
        ));
    }

    #[test]
    fn a_timed_out_waiter_removes_only_its_own_entry() {
        let Join::Wait(old, rx) = join(key(3), Side::Host, v4(4), Some("r3".into())) else {
            panic!("first arrival waits");
        };
        drop(rx);
        let Join::Wait(new, _rx) = join(key(3), Side::Host, v4(4), Some("r3".into())) else {
            panic!("a closed waiter is replaced");
        };
        forget_pending(&key(3), old);
        assert!(registry().pending.get(&key(3)).is_some_and(|p| p.id == new));
        forget_pending(&key(3), new);
        assert!(!registry().pending.contains_key(&key(3)));
    }

    #[test]
    fn counts_sockets_per_prefix() {
        let ip = v4(5);
        let guards: Vec<_> = (0..RELAY_MAX_SOCKETS_PER_PREFIX)
            .map(|_| SocketGuard::acquire(ip).expect("under the limit"))
            .collect();
        assert!(SocketGuard::acquire(ip).is_none());
        drop(guards);
        assert!(SocketGuard::acquire(ip).is_some());
    }
}
