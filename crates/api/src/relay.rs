//! WebSocket relay for encrypted transfers on long or UDP-blocked routes.
//! The host proves ownership of a room that allows hosted relays. Both
//! browsers derive the same 256-bit ticket for each lane from their session.

use crate::metrics::AppMetrics;
use crate::routes::client_ip_from;
use crate::sockets::{ip_prefix, SocketGuard, SocketLimit};
use crate::AppState;
use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        ConnectInfo, State,
    },
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use futures_util::{Sink, SinkExt, Stream, StreamExt};
use iced_common::ErrorCode;
use iced_core::{ipv6_site, IPV6_SITE_SHARES};
use iced_rooms::RoomService;
use serde::Deserialize;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::{oneshot, watch, Notify};

/// Largest relayed message: one sealed wire frame with headroom.
pub const RELAY_MAX_MSG_BYTES: usize = 256 * 1024;
const RELAY_HELLO_MAX_BYTES: usize = 1024;
const RELAY_HELLO_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the first side of a pair waits for the other.
const RELAY_PAIR_TIMEOUT: Duration = Duration::from_secs(12);
/// nginx times out a one-way transfer unless the server also writes to the sender.
const RELAY_PING_INTERVAL: Duration = Duration::from_secs(20);
/// Close a pair when neither side sent binary data for this long.
const RELAY_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// The same before the first data. The pages pair while the host still compares the code.
const RELAY_UNUSED_TIMEOUT: Duration = Duration::from_secs(300);
/// While the host still compares the code, the server opens the window of its connection to a
/// distant receiver with text messages that the page ignores. The first files leave in one flight
/// then, not in steps of 10, 20, 40... packets with a round trip each. BBR keeps the window.
const WARM_UP_MIN_RTT: Duration = Duration::from_millis(30);
const WARM_UP_PING: &[u8] = b"warm";
const WARM_UP_MSG_BYTES: usize = 16 * 1024;
/// Messages in the last step. 1 + 2 + 4 + 8 of them are a quarter of a megabyte, on each lane.
const WARM_UP_LAST_STEP: u32 = 8;
const RELAY_MAX_PAIRS_PER_ROOM: usize = iced_signaling::MAX_PEERS_PER_ROOM * 4;
/// Per IPv4 address or IPv6 /64; an IPv6 /48 gets `IPV6_SITE_SHARES` times as much.
const RELAY_MAX_SOCKETS_PER_PREFIX: usize = 2 * RELAY_MAX_PAIRS_PER_ROOM;
const RELAY_MAX_PENDING: usize = 1024;
/// Peers present only a ticket. Keep room for authenticated hosts.
const RELAY_MAX_PENDING_PEERS: usize = 768;
const RELAY_MAX_PENDING_PER_PREFIX: usize = RELAY_MAX_PAIRS_PER_ROOM;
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
        /// The pair waits for a click of the host.
        early: bool,
        n: u32,
    },
    Peer {
        ticket: String,
        /// The next number from which this side can derive keys for the lane. Both sides use the
        /// larger one: a key never serves two connections.
        n: u32,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Side {
    Host,
    Peer,
}

/// The room a host proved to own. A pair must not outlive it.
struct RelayRoom {
    uid: String,
    expires: Instant,
    early: bool,
}

/// Pairs of one room. Removing the entry drops the sender, which ends them.
struct RoomPairs {
    count: usize,
    closed: watch::Sender<()>,
}

/// A connected browser and its distance.
struct Client {
    socket: WebSocket,
    prefix: IpAddr,
    rtt: Duration,
    n: u32,
}

/// A paired client travels with its own socket count and the pair slot.
type Handoff = Result<(Client, SocketGuard, PairGuard), &'static str>;

struct Pending {
    id: u64,
    side: Side,
    prefix: IpAddr,
    room: Option<RelayRoom>,
    since: Instant,
    tx: oneshot::Sender<Handoff>,
}

#[derive(Default)]
struct Registry {
    next_id: u64,
    pending: HashMap<[u8; 32], Pending>,
    /// Pairs that carry files, and pairs that wait for a click. Those need a quarter as much.
    running: usize,
    waiting: usize,
    pairs_per_room: HashMap<String, RoomPairs>,
    /// Dropping the sender ends the pair that was made with this ticket.
    by_ticket: HashMap<[u8; 32], (u64, watch::Sender<AtomicBool>)>,
}

impl Registry {
    fn start_pair(&mut self, max_pairs: usize) {
        self.running += 1;
        if self.running == max_pairs {
            self.end_waiting_pairs();
        }
    }

    fn end_waiting_pairs(&mut self) {
        self.by_ticket
            .retain(|_, (_, running)| running.borrow().load(Ordering::Relaxed));
    }
}

static REGISTRY: LazyLock<Mutex<Registry>> = LazyLock::new(|| Mutex::new(Registry::default()));

fn sockets(max_pairs: usize) -> &'static SocketLimit {
    static SOCKETS: OnceLock<SocketLimit> = OnceLock::new();
    SOCKETS.get_or_init(|| {
        // Twice as many pairs may wait as can run, and half of the running ones fit beside them.
        SocketLimit::new(
            5 * max_pairs + RELAY_MAX_PENDING,
            RELAY_MAX_SOCKETS_PER_PREFIX,
        )
    })
}

static RELAY_DISABLED: LazyLock<bool> = LazyLock::new(|| {
    std::env::var("ICED_RELAY_DISABLED").is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
});

static WARM_UP_MSG: LazyLock<Message> =
    LazyLock::new(|| Message::Text("-".repeat(WARM_UP_MSG_BYTES).into()));

fn registry() -> std::sync::MutexGuard<'static, Registry> {
    REGISTRY.lock().unwrap_or_else(|e| e.into_inner())
}

fn parse_ticket(hex_ticket: &str) -> Option<[u8; 32]> {
    if hex_ticket.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(hex_ticket, &mut out).ok()?;
    Some(out)
}

/// Holds one pair slot until dropped, on every path including a handoff
/// that the waiting side never receives.
struct PairGuard {
    id: u64,
    key: [u8; 32],
    room: RelayRoom,
    closed: watch::Receiver<()>,
    /// Holds the running flag until a redial or a full relay ends the pair.
    replaced: watch::Receiver<AtomicBool>,
}

impl PairGuard {
    /// The first files turn a waiting pair into a running one, if there is room.
    fn run(&self, max_pairs: usize) -> bool {
        let mut reg = registry();
        if self.replaced.borrow().load(Ordering::Relaxed) {
            return true;
        }
        if reg.running >= max_pairs || self.replaced.has_changed().is_err() {
            return false;
        }
        reg.waiting -= 1;
        self.replaced.borrow().store(true, Ordering::Relaxed);
        reg.start_pair(max_pairs);
        true
    }

    /// Completes when the room expires, when its host closes it, or when the first data took too long.
    async fn ended(&self, last: &AtomicU64) -> &'static str {
        let (mut closed, mut replaced) = (self.closed.clone(), self.replaced.clone());
        let unused = async {
            tokio::time::sleep(RELAY_UNUSED_TIMEOUT).await;
            if last.load(Ordering::Relaxed) != 0 {
                std::future::pending::<()>().await;
            }
        };
        tokio::select! {
            _ = closed.changed() => "room_ended",
            _ = tokio::time::sleep_until(self.room.expires.into()) => "room_ended",
            _ = replaced.changed() => "replaced",
            _ = unused => "unused",
        }
    }
}

impl Drop for PairGuard {
    fn drop(&mut self) {
        let mut reg = registry();
        if self.replaced.borrow().load(Ordering::Relaxed) {
            reg.running -= 1;
        } else {
            reg.waiting -= 1;
        }
        if reg.by_ticket.get(&self.key).is_some_and(|p| p.0 == self.id) {
            reg.by_ticket.remove(&self.key);
        }
        if let Some(pairs) = reg.pairs_per_room.get_mut(&self.room.uid) {
            pairs.count = pairs.count.saturating_sub(1);
            if pairs.count == 0 {
                reg.pairs_per_room.remove(&self.room.uid);
            }
        }
    }
}

/// End every pair of a closed room, and stop waiting for new ones.
pub(crate) fn close_room(room_uid: &str) {
    let mut reg = registry();
    reg.pairs_per_room.remove(room_uid);
    reg.pending
        .retain(|_, p| p.room.as_ref().is_none_or(|r| r.uid != room_uid));
}

async fn room_is_finished(rooms: &RoomService, room_uid: &str) -> bool {
    // An outage of the store ends no transfer
    matches!(rooms.load_active_room_by_uid(room_uid).await,
        Err(e) if e.code == ErrorCode::RoomUnavailable)
}

/// End the pairs of rooms that no longer exist. `close_room` misses a lost broadcast, and a host
/// that did not come back in time.
pub(crate) async fn end_pairs_of_finished_rooms(rooms: &RoomService) {
    let uids: Vec<String> = registry().pairs_per_room.keys().cloned().collect();
    futures_util::stream::iter(uids)
        .for_each_concurrent(32, |uid| async move {
            if room_is_finished(rooms, &uid).await {
                close_room(&uid);
            }
        })
        .await;
}

pub async fn relay_ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if *RELAY_DISABLED {
        state.metrics.record_relay_refusal("disabled");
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
        _ => {
            state.metrics.record_relay_refusal("origin");
            return StatusCode::FORBIDDEN.into_response();
        }
    }
    let client_ip = client_ip_from(&state, addr, &headers);
    let prefix = ip_prefix(client_ip);
    let Some(guard) = sockets(state.config.relay_max_pairs).acquire(prefix) else {
        state.metrics.record_relay_refusal("socket_limit");
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    ws.max_message_size(RELAY_MAX_MSG_BYTES)
        .max_frame_size(RELAY_MAX_MSG_BYTES)
        .read_buffer_size(64 * 1024)
        .write_buffer_size(64 * 1024)
        .max_write_buffer_size(RELAY_MAX_MSG_BYTES * 4)
        .on_upgrade(move |socket| handle_relay_socket(socket, guard, state, prefix))
}

fn host_refusal(code: ErrorCode) -> &'static str {
    match code {
        ErrorCode::ServiceUnavailable => "store_unavailable",
        _ => "unauthorized",
    }
}

async fn reject(metrics: &AppMetrics, mut socket: WebSocket, reason: &'static str) {
    metrics.record_relay_refusal(reason);
    let reason = match reason {
        "store_unavailable" => "relay_busy",
        other => other,
    };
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
) {
    // Browsers answer a Ping by themselves, also while the page has nothing to say yet.
    let opened = Instant::now();
    let _ = socket.send(Message::Ping(Vec::new().into())).await;
    let mut rtt = None;
    let hello = loop {
        let msg =
            tokio::time::timeout_at((opened + RELAY_HELLO_TIMEOUT).into(), socket.next()).await;
        rtt.get_or_insert_with(|| opened.elapsed());
        match msg {
            Ok(Some(Ok(Message::Ping(_) | Message::Pong(_)))) => continue,
            Ok(Some(Ok(Message::Text(txt)))) if txt.len() <= RELAY_HELLO_MAX_BYTES => break txt,
            Ok(Some(Ok(Message::Close(_))) | None) => return,
            _ => return reject(&state.metrics, socket, "hello_required").await,
        }
    };
    let rtt = rtt.unwrap_or_default();
    let Ok(hello) = serde_json::from_str::<RelayHello>(&hello) else {
        return reject(&state.metrics, socket, "bad_hello").await;
    };
    let (side, ticket, n, room) = match hello {
        RelayHello::Host {
            room_id,
            host_token,
            ticket,
            early,
            n,
        } => match state.rooms.verify_host(&room_id, &host_token).await {
            // Only rooms that accepted the hosted relays may carry data here.
            Ok(room) if room.explicit_relay_consent => {
                let left = (room.expires_at - state.clock.now())
                    .to_std()
                    .unwrap_or_default();
                let room = RelayRoom {
                    uid: room.room_uid,
                    expires: Instant::now() + left,
                    early,
                };
                (Side::Host, ticket, n, Some(room))
            }
            Ok(_) => return reject(&state.metrics, socket, "relay_not_allowed").await,
            Err(e) => return reject(&state.metrics, socket, host_refusal(e.code)).await,
        },
        RelayHello::Peer { ticket, n } => (Side::Peer, ticket, n, None),
    };
    let Some(key) = parse_ticket(&ticket) else {
        return reject(&state.metrics, socket, "bad_ticket").await;
    };

    match join(key, side, prefix, room, state.config.relay_max_pairs) {
        Join::Reject(reason) => reject(&state.metrics, socket, reason).await,
        // Second arrival: hand this socket to the waiting task, which then
        // owns its guards. If that task is gone, free the slot before replying.
        Join::Handoff(tx, pair_guard) => {
            let client = Client {
                socket,
                prefix,
                rtt,
                n,
            };
            if let Err(Ok((client, socket_guard, pair_guard))) =
                tx.send(Ok((client, socket_guard, pair_guard)))
            {
                drop(pair_guard);
                reject(&state.metrics, client.socket, "pair_expired").await;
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
                    handed = &mut rx => break Some(handed.unwrap_or(Err("pair_expired"))),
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
                Some(Ok((other, other_guard, pair_guard))) if alive => {
                    // The room may have closed after its host was verified, but before
                    // `close_room` could find this pair
                    if room_is_finished(&state.rooms, &pair_guard.room.uid).await {
                        tokio::join!(
                            reject(&state.metrics, socket, "unauthorized"),
                            reject(&state.metrics, other.socket, "unauthorized")
                        );
                    } else {
                        let this = Client {
                            socket,
                            prefix,
                            rtt,
                            n,
                        };
                        let (host, peer) = match side {
                            Side::Host => (this, other),
                            Side::Peer => (other, this),
                        };
                        let max_pairs = state.config.relay_max_pairs;
                        pipe(host, peer, &pair_guard, max_pairs, &state.metrics).await;
                    }
                    drop(pair_guard);
                    drop(other_guard);
                }
                Some(Ok((other, other_guard, pair_guard))) => {
                    drop(pair_guard);
                    reject(&state.metrics, other.socket, "pair_expired").await;
                    drop(other_guard);
                }
                Some(Err(reason)) if alive => reject(&state.metrics, socket, reason).await,
                None if alive => reject(&state.metrics, socket, "pair_timeout").await,
                _ => {}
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

fn join(
    key: [u8; 32],
    side: Side,
    prefix: IpAddr,
    room: Option<RelayRoom>,
    max_pairs: usize,
) -> Join {
    let mut reg = registry();
    let now = Instant::now();
    reg.pending
        // The socket itself gives up first and says why.
        .retain(|_, p| now.duration_since(p.since) < 2 * RELAY_PAIR_TIMEOUT && !p.tx.is_closed());
    // Who dials again has lost the old connection. The other side learns that now, too.
    reg.by_ticket.remove(&key);
    let mut other = reg.pending.remove(&key);
    if let Some(old) = other.take_if(|p| p.side == side) {
        let _ = old.tx.send(Err("ticket_conflict"));
    }
    if let Some(other) = other {
        let refuse = |tx: oneshot::Sender<Handoff>, reason| {
            let _ = tx.send(Err(reason));
            Join::Reject(reason)
        };
        let Some(room) = room.or(other.room) else {
            return refuse(other.tx, "ticket_conflict");
        };
        let in_room = reg.pairs_per_room.get(&room.uid).map_or(0, |p| p.count);
        // People who compare a code leave half of the relay to running transfers, and give way to them.
        let load = 4 * reg.running + reg.waiting;
        let full = if room.early {
            load >= 2 * max_pairs
        } else {
            reg.running >= max_pairs
        };
        if full || in_room >= RELAY_MAX_PAIRS_PER_ROOM {
            return refuse(other.tx, "relay_busy");
        }
        if load >= 4 * max_pairs {
            reg.end_waiting_pairs();
        }
        let (replace, replaced) = watch::channel(AtomicBool::new(!room.early));
        reg.by_ticket.insert(key, (other.id, replace));
        if room.early {
            reg.waiting += 1;
        } else {
            reg.start_pair(max_pairs);
        }
        let pairs = reg
            .pairs_per_room
            .entry(room.uid.clone())
            .or_insert_with(|| RoomPairs {
                count: 0,
                closed: watch::Sender::new(()),
            });
        pairs.count += 1;
        let closed = pairs.closed.subscribe();
        let guard = PairGuard {
            id: other.id,
            key,
            room,
            closed,
            replaced,
        };
        return Join::Handoff(other.tx, guard);
    }
    let from_prefix = reg.pending.values().filter(|p| p.prefix == prefix).count();
    let site = ipv6_site(prefix);
    let from_site = reg
        .pending
        .values()
        .filter(|p| site.is_some() && ipv6_site(p.prefix) == site)
        .count();
    let peers = reg
        .pending
        .values()
        .filter(|p| p.side == Side::Peer)
        .count();
    if reg.pending.len() >= RELAY_MAX_PENDING
        || from_prefix >= RELAY_MAX_PENDING_PER_PREFIX
        || from_site >= RELAY_MAX_PENDING_PER_PREFIX * IPV6_SITE_SHARES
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
            room,
            since: now,
            tx,
        },
    );
    Join::Wait(id, rx)
}

/// Tells both browsers the number for their keys and how far each of them is from here, the host
/// first, so that they can guess the length of the direct route. Neighbours behind one address
/// differ only by chance.
fn paired_message(n: u32, host: (IpAddr, Duration), peer: (IpAddr, Duration)) -> String {
    if host.0 == peer.0 {
        return format!(r#"{{"paired":true,"n":{n}}}"#);
    }
    let (host, peer) = (host.1.as_millis(), peer.1.as_millis());
    format!(r#"{{"paired":true,"n":{n},"rtt_ms":[{host},{peer}]}}"#)
}

/// What both directions of a pair share.
struct Flow<'a> {
    started: Instant,
    /// Milliseconds after `started` of the last binary message, zero before the first.
    last: AtomicU64,
    metrics: &'a AppMetrics,
    /// The receiver has read everything sent before a ping.
    peer_pong: Notify,
    /// The host opens the window of its own connection with text, a step after each answer.
    host_text: Notify,
    /// Asked before the first binary message: whether the relay has room for it.
    run: &'a (dyn Fn() -> bool + Sync),
}

/// Forward binary messages both ways until either side closes, the pair goes
/// idle or the room ends. A slow reader backs up into the sender's TCP window.
async fn pipe(
    host: Client,
    peer: Client,
    pair: &PairGuard,
    max_pairs: usize,
    metrics: &AppMetrics,
) {
    if pair.replaced.has_changed().is_err() {
        return;
    }
    let mut open = metrics.open_relay_pair();
    let paired = paired_message(
        host.n.max(peer.n),
        (host.prefix, host.rtt),
        (peer.prefix, peer.rtt),
    );
    let warm_up = (pair.room.early && peer.rtt >= WARM_UP_MIN_RTT).then_some(peer.rtt);
    let (mut host_tx, host_rx) = host.socket.split();
    let (mut peer_tx, peer_rx) = peer.socket.split();
    let paired = Message::Text(paired.into());
    let sent = tokio::time::timeout(
        RELAY_CONTROL_DEADLINE,
        futures_util::future::try_join(host_tx.send(paired.clone()), peer_tx.send(paired)),
    )
    .await;
    if !matches!(sent, Ok(Ok(_))) {
        open.cause = if sent.is_err() {
            "write_timeout"
        } else {
            "write_error"
        };
        return;
    }
    let flow = Flow {
        started: Instant::now(),
        last: AtomicU64::new(0),
        metrics,
        peer_pong: Notify::new(),
        host_text: Notify::new(),
        run: &|| pair.run(max_pairs),
    };
    open.cause = tokio::select! {
        cause = forward(host_rx, peer_tx, &flow, Side::Peer, warm_up) => cause,
        cause = forward(peer_rx, host_tx, &flow, Side::Host, None) => cause,
        cause = pair.ended(&flow.last) => cause,
    };
}

/// `warm_up`: the distance of a receiver whose connection is to be prepared. Its pongs come in
/// through the other direction.
async fn forward(
    mut rx: impl Stream<Item = Result<Message, axum::Error>> + Unpin,
    mut tx: impl Sink<Message> + Unpin,
    flow: &Flow<'_>,
    to: Side,
    warm_up: Option<Duration>,
) -> &'static str {
    let Flow {
        started,
        last,
        metrics,
        peer_pong,
        host_text,
        run,
    } = flow;
    let started = *started;
    let mut ping_interval =
        tokio::time::interval_at((started + RELAY_PING_INTERVAL).into(), RELAY_PING_INTERVAL);
    ping_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut idle_deadline = started + RELAY_IDLE_TIMEOUT;
    let mut step = 1;
    // The messages of this step and the ping behind them
    let mut left = if warm_up.is_some() { step + 1 } else { 0 };
    let mut asked = Instant::now();
    let cause = loop {
        let msg = tokio::select! {
            _ = tokio::time::sleep_until(idle_deadline.into()) => {
                let elapsed = last.load(Ordering::Relaxed);
                if elapsed == 0 {
                    // `PairGuard::ended` limits the time before the first data
                    idle_deadline += RELAY_IDLE_TIMEOUT;
                    continue;
                }
                idle_deadline = started + Duration::from_millis(elapsed) + RELAY_IDLE_TIMEOUT;
                if Instant::now() >= idle_deadline {
                    break "idle";
                }
                continue;
            }
            _ = ping_interval.tick() => {
                Message::Ping(Vec::new().into())
            }
            _ = std::future::ready(()), if left > 0 => {
                if last.load(Ordering::Relaxed) != 0 {
                    left = 0;
                    continue;
                }
                left -= 1;
                if left > 0 {
                    WARM_UP_MSG.clone()
                } else {
                    asked = Instant::now();
                    Message::Ping(WARM_UP_PING.into())
                }
            }
            _ = peer_pong.notified(), if warm_up.is_some() && left == 0 => {
                // A line that needs longer for a step is slow and has its window by now
                if step < WARM_UP_LAST_STEP && warm_up.is_some_and(|rtt| asked.elapsed() < 3 * rtt) {
                    step *= 2;
                    left = step + 1;
                } else {
                    step = WARM_UP_LAST_STEP;
                }
                continue;
            }
            _ = host_text.notified(), if to == Side::Host => Message::Text("".into()),
            msg = rx.next() => match msg {
                Some(Ok(msg @ Message::Binary(_))) => {
                    if last.load(Ordering::Relaxed) == 0 && !run() {
                        break "busy";
                    }
                    // Bulk data usually flows one way. Idle means neither direction moved.
                    let now = started.elapsed().as_millis().max(1) as u64;
                    last.store(now, Ordering::Relaxed);
                    msg
                }
                Some(Ok(Message::Pong(data))) if to == Side::Host && data == WARM_UP_PING => {
                    peer_pong.notify_one();
                    continue;
                }
                Some(Ok(Message::Text(_))) => {
                    if to == Side::Peer {
                        host_text.notify_one();
                    }
                    continue;
                }
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                Some(Ok(Message::Close(_))) | None => break "closed",
                Some(Err(_)) => break "read_error",
            }
        };
        let bytes = if let Message::Binary(data) = &msg {
            data.len()
        } else {
            0
        };
        match tokio::time::timeout(RELAY_SEND_DEADLINE, tx.send(msg)).await {
            Ok(Ok(())) => metrics.record_relay_bytes(bytes),
            Ok(Err(_)) => return "write_error",
            Err(_) => return "write_timeout",
        }
    };
    let _ = tokio::time::timeout(Duration::from_secs(2), tx.send(Message::Close(None))).await;
    cause
}

/// `end_pairs_of_finished_rooms` also ends the pairs that other tests hold.
#[cfg(test)]
pub(crate) static PAIR_TESTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn join(key: [u8; 32], side: Side, prefix: IpAddr, room: Option<RelayRoom>) -> Join {
        super::join(key, side, prefix, room, 512)
    }

    fn key(n: u8) -> [u8; 32] {
        let mut k = [0u8; 32];
        k[0] = 0xA5;
        k[31] = n;
        k
    }

    fn room_for(uid: &str, life: Duration) -> RelayRoom {
        RelayRoom {
            uid: uid.into(),
            expires: Instant::now() + life,
            early: false,
        }
    }

    fn room(uid: &str) -> RelayRoom {
        room_for(uid, Duration::from_secs(3600))
    }

    fn v4(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, last))
    }

    fn flow(started: Instant, last: u64) -> Flow<'static> {
        static METRICS: LazyLock<AppMetrics> = LazyLock::new(AppMetrics::new);
        Flow {
            started,
            last: AtomicU64::new(last),
            metrics: &METRICS,
            peer_pong: Notify::new(),
            host_text: Notify::new(),
            run: &|| true,
        }
    }

    #[tokio::test]
    async fn a_failed_relay_write_ends_the_pair_without_another_write() {
        let unused = flow(Instant::now(), 0);
        let rx = futures_util::stream::iter([Ok(Message::Binary(Default::default()))]);
        let tx = futures_util::sink::unfold((), |(), msg| async move {
            assert!(matches!(msg, Message::Binary(_)));
            Err::<(), _>(())
        });
        tokio::pin!(tx);
        assert_eq!(
            forward(rx, tx, &unused, Side::Peer, None).await,
            "write_error"
        );
    }

    #[tokio::test]
    async fn a_slow_reader_gets_the_same_grace_during_a_ping() {
        let started = Instant::now() - RELAY_PING_INTERVAL;
        let unused = flow(started, 0);
        let (done, rx) = oneshot::channel();
        let tx = futures_util::sink::unfold(Some(done), |done, msg| async move {
            if let Message::Ping(_) = msg {
                tokio::time::sleep(RELAY_CONTROL_DEADLINE + Duration::from_secs(1)).await;
                done.unwrap().send(()).unwrap();
            }
            Ok::<_, ()>(None)
        });
        tokio::pin!(tx);
        let rx = futures_util::stream::once(async {
            rx.await.unwrap();
            Ok(Message::Close(None))
        });
        tokio::pin!(rx);
        assert_eq!(forward(rx, tx, &unused, Side::Peer, None).await, "closed");
    }

    #[test]
    fn a_store_outage_does_not_count_as_an_unauthorized_relay_host() {
        let metrics = AppMetrics::new();
        metrics.record_relay_refusal(host_refusal(ErrorCode::ServiceUnavailable));
        let body = metrics.render_prometheus(&Default::default(), 0);
        assert!(body.contains("iced_relay_refusals_total{reason=\"unauthorized\"} 0\n"));
        assert!(body.contains("iced_relay_refusals_total{reason=\"store_unavailable\"} 1\n"));
        assert_eq!(host_refusal(ErrorCode::Unauthorized), "unauthorized");
    }

    #[test]
    fn only_different_addresses_report_their_distances() {
        let ms = Duration::from_millis;
        assert_eq!(
            paired_message(3, (v4(1), ms(119)), (v4(2), ms(205))),
            r#"{"paired":true,"n":3,"rtt_ms":[119,205]}"#
        );
        assert_eq!(
            paired_message(1, (v4(1), ms(300)), (v4(1), ms(4))),
            r#"{"paired":true,"n":1}"#
        );
    }

    #[tokio::test]
    async fn a_pair_waits_longer_for_its_first_data() {
        let started = Instant::now() - RELAY_IDLE_TIMEOUT - Duration::from_secs(1);
        let idle = async |last| {
            let flow = flow(started, last);
            let mut sent = Vec::new();
            let rx = futures_util::stream::pending();
            tokio::time::timeout(
                Duration::from_millis(50),
                forward(rx, &mut sent, &flow, Side::Peer, None),
            )
            .await
        };
        assert!(idle(0).await.is_err());
        assert_eq!(idle(1).await, Ok("idle"));
    }

    #[tokio::test]
    async fn waiting_pairs_need_a_quarter_and_leave_half_of_the_relay() {
        let _serial = PAIR_TESTS.lock().await;
        let max_pairs = 2;
        let pair = |n, early| {
            let _wait = super::join(key(n), Side::Peer, v4(n), None, max_pairs);
            let room = RelayRoom {
                early,
                ..room("half")
            };
            match super::join(key(n), Side::Host, v4(n + 1), Some(room), max_pairs) {
                Join::Handoff(_, guard) => Some(guard),
                _ => None,
            }
        };
        let mut waiting: Vec<_> = (130..134).map(|n| pair(n, true).unwrap()).collect();
        assert!(pair(134, true).is_none(), "four times a quarter is half");
        let running = pair(134, false).unwrap();
        // The first files need a full place
        assert!(waiting[0].run(max_pairs));
        assert!(waiting[0].run(max_pairs), "only once");
        assert!(!waiting[1].run(max_pairs));
        assert!(pair(135, false).is_none());
        assert!(waiting[0].replaced.has_changed().is_ok());
        assert!(running.replaced.has_changed().is_ok());
        for pair in &waiting[1..] {
            assert!(pair.replaced.has_changed().is_err());
        }
        waiting.remove(0);
        assert!(!waiting[0].run(max_pairs), "already evicted");
        drop((waiting, running));

        let waiting = pair(135, true).unwrap();
        let first = pair(136, false).unwrap();
        assert!(waiting.replaced.has_changed().is_ok());
        let last = pair(137, false).unwrap();
        assert!(waiting.replaced.has_changed().is_err());
        assert!(first.replaced.has_changed().is_ok());
        assert!(last.replaced.has_changed().is_ok());
        drop((waiting, first, last));
        let left = registry();
        assert_eq!((left.running, left.waiting), (0, 0));
    }

    #[tokio::test]
    async fn waiting_pairs_give_way_to_a_running_one_that_has_a_place() {
        let _serial = PAIR_TESTS.lock().await;
        let pair = |n, early| {
            let _wait = super::join(key(n), Side::Peer, v4(n), None, 3);
            let room = RelayRoom {
                early,
                ..room("way")
            };
            match super::join(key(n), Side::Host, v4(n + 1), Some(room), 3) {
                Join::Handoff(_, guard) => guard,
                _ => panic!("pair {n} is refused"),
            }
        };
        let waiting: Vec<_> = (150..156).map(|n| pair(n, true)).collect();
        let running: Vec<_> = (156..158).map(|n| pair(n, false)).collect();
        assert!(waiting.iter().all(|p| p.replaced.has_changed().is_ok()));
        let _last = pair(158, false);
        assert!(waiting.iter().all(|p| p.replaced.has_changed().is_err()));
        assert!(running.iter().all(|p| p.replaced.has_changed().is_ok()));
    }

    #[tokio::test]
    async fn a_relay_without_room_ends_a_pair_at_its_first_files() {
        let files = || futures_util::stream::iter([Ok(Message::Binary(Default::default()))]);
        let full = Flow {
            run: &|| false,
            ..flow(Instant::now(), 0)
        };
        let mut sent = Vec::new();
        assert_eq!(
            forward(files(), &mut sent, &full, Side::Peer, None).await,
            "busy"
        );
        assert!(matches!(sent.as_slice(), [Message::Close(_)]));
    }

    #[tokio::test]
    async fn who_dials_again_replaces_its_old_connection() {
        let _serial = PAIR_TESTS.lock().await;
        // While it still waits
        let Join::Wait(_, mut old) = join(key(140), Side::Peer, v4(140), None) else {
            panic!("first arrival waits");
        };
        let Join::Wait(_, _newer) = join(key(140), Side::Peer, v4(140), None) else {
            panic!("the newer one waits instead");
        };
        assert!(matches!(old.try_recv(), Ok(Err("ticket_conflict"))));
        // And in a pair, where the other side has to dial again as well
        let _wait = join(key(141), Side::Peer, v4(140), None);
        let host = || join(key(141), Side::Host, v4(141), Some(room("again")));
        let Join::Handoff(_, pair) = host() else {
            panic!("second side pairs");
        };
        let Join::Wait(_, _again) = host() else {
            panic!("its new connection waits");
        };
        let used = AtomicU64::new(1);
        let ended = tokio::time::timeout(Duration::from_secs(1), pair.ended(&used)).await;
        assert_eq!(ended, Ok("replaced"));
        let Join::Handoff(_, next) = join(key(141), Side::Peer, v4(140), None) else {
            panic!("both are there again");
        };
        // The end of the old pair does not end the new one
        drop(pair);
        let ended = tokio::time::timeout(Duration::from_millis(50), next.ended(&used)).await;
        assert!(ended.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn a_pair_that_nobody_uses_ends_and_a_used_one_does_not() {
        let _serial = PAIR_TESTS.lock().await;
        let _wait = join(key(120), Side::Peer, v4(120), None);
        let Join::Handoff(_, pair) = join(key(120), Side::Host, v4(121), Some(room("nobody uses")))
        else {
            panic!("second side pairs");
        };
        let since = tokio::time::Instant::now();
        assert_eq!(pair.ended(&AtomicU64::new(0)).await, "unused");
        assert_eq!(since.elapsed(), RELAY_UNUSED_TIMEOUT);
        let used = AtomicU64::new(1);
        let wait = tokio::time::timeout(2 * RELAY_UNUSED_TIMEOUT, pair.ended(&used));
        assert!(wait.await.is_err());
        close_room("nobody uses");
        assert_eq!(pair.ended(&used).await, "room_ended");
    }

    #[tokio::test]
    async fn relay_pings_and_pongs_do_not_count_as_data() {
        let started = Instant::now() - RELAY_PING_INTERVAL;
        let flow = flow(started, 0);
        let rx = futures_util::stream::iter([Ok(Message::Pong(Default::default()))])
            .chain(futures_util::stream::pending());
        let mut sent = Vec::new();
        let result = tokio::time::timeout(
            Duration::from_millis(50),
            forward(rx, &mut sent, &flow, Side::Peer, None),
        )
        .await;
        assert!(result.is_err());
        assert!(matches!(sent.as_slice(), [Message::Ping(_)]));
        assert_eq!(flow.last.load(Ordering::Relaxed), 0);
    }

    /// How many messages each step brings a receiver whose pongs take `pong_after`.
    async fn warm_up_steps(
        rtt: Duration,
        pong_after: Duration,
        host: impl Stream<Item = Result<Message, axum::Error>> + Unpin,
    ) -> Vec<usize> {
        use futures_util::FutureExt;
        let flow = flow(Instant::now(), 0);
        let steps = Mutex::new(vec![0]);
        let used = std::cell::Cell::new(false);
        let tx = futures_util::sink::unfold((), |(), msg| {
            let ping = match &msg {
                Message::Ping(data) => Some(data.clone()),
                _ => None,
            };
            match msg {
                Message::Text(text) => {
                    assert_eq!(text.len(), WARM_UP_MSG_BYTES);
                    assert!(!used.get(), "nothing comes between the files");
                    *steps.lock().unwrap().last_mut().unwrap() += 1;
                }
                Message::Binary(_) => used.set(true),
                _ => steps.lock().unwrap().push(0),
            }
            let flow = &flow;
            async move {
                if let Some(data) = ping {
                    let pong = async |data| {
                        let rx = futures_util::stream::iter([Ok(Message::Pong(data))]);
                        forward(rx, &mut Vec::new(), flow, Side::Host, None).await;
                    };
                    pong(Default::default()).await;
                    assert!(flow.peer_pong.notified().now_or_never().is_none());
                    tokio::time::sleep(pong_after).await;
                    pong(data).await;
                }
                Ok::<_, ()>(())
            }
        });
        tokio::pin!(tx);
        let _ = tokio::time::timeout(
            Duration::from_millis(200),
            forward(host, tx, &flow, Side::Peer, Some(rtt)),
        )
        .await;
        let steps = steps.lock().unwrap();
        steps.clone()
    }

    #[tokio::test]
    async fn a_waiting_receiver_gets_a_wide_window_in_steps() {
        let (ms, idle) = (Duration::from_millis, futures_util::stream::pending);
        let steps = warm_up_steps(ms(1000), ms(0), idle()).await;
        assert_eq!(steps, [1, 2, 4, 8, 0]);
        // A slow line gets no more than it can take
        let steps = warm_up_steps(ms(1), ms(20), idle()).await;
        assert_eq!(steps, [1, 0]);
        let files = futures_util::stream::iter([Ok(Message::Binary(Default::default()))]);
        let steps = warm_up_steps(ms(1000), ms(0), files.chain(idle())).await;
        assert!(steps.iter().sum::<usize>() < 15);
    }

    #[tokio::test]
    async fn text_of_the_host_is_answered_not_forwarded() {
        let text = || Ok(Message::Text("-".into()));
        let flow = flow(Instant::now(), 0);
        let (mut to_peer, mut to_host) = (Vec::new(), Vec::new());
        let from_host = [text(), Ok(Message::Binary(Default::default())), text()];
        let host = futures_util::stream::iter(from_host);
        forward(host, &mut to_peer, &flow, Side::Peer, None).await;
        assert!(matches!(
            to_peer.as_slice(),
            [Message::Binary(_), Message::Close(_)]
        ));
        let peer = futures_util::stream::pending();
        let answers = forward(peer, &mut to_host, &flow, Side::Host, None);
        let _ = tokio::time::timeout(Duration::from_millis(50), answers).await;
        assert_eq!(to_host, [Message::Text("".into())]);
    }

    #[tokio::test]
    async fn text_does_not_turn_a_waiting_pair_into_a_running_one() {
        let flow = flow(Instant::now(), 0);
        let host = futures_util::stream::iter([Ok(Message::Text("-".into()))]);
        let cause = forward(host, &mut Vec::new(), &flow, Side::Peer, None).await;
        assert_eq!(cause, "closed");
        assert_eq!(flow.last.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn tickets_are_64_hex_digits() {
        assert!(parse_ticket(&"ab".repeat(32)).is_some());
        assert!(parse_ticket(&"ab".repeat(31)).is_none());
        assert!(parse_ticket(&"zz".repeat(32)).is_none());
        assert!(parse_ticket(&format!("{}é", "a".repeat(62))).is_none());
    }

    #[test]
    fn pairs_one_host_with_one_peer_and_frees_the_slot() {
        let _serial = PAIR_TESTS.blocking_lock();
        let Join::Wait(_, _rx) = join(key(1), Side::Peer, v4(1), None) else {
            panic!("first arrival waits");
        };
        let guard = match join(key(1), Side::Host, v4(1), Some(room("room-a"))) {
            Join::Handoff(_, guard) => guard,
            _ => panic!("host pairs with the waiting peer"),
        };
        assert_eq!(guard.room.uid, "room-a");
        assert_eq!(registry().pairs_per_room["room-a"].count, 1);
        drop(guard);
        assert!(!registry().pairs_per_room.contains_key("room-a"));
        // The ticket is spent once paired.
        assert!(matches!(
            join(key(1), Side::Host, v4(1), Some(room("room-a"))),
            Join::Wait(..)
        ));
    }

    #[tokio::test]
    async fn a_full_room_wakes_the_waiting_peer_at_once() {
        let _serial = PAIR_TESTS.lock().await;
        let mut guards = Vec::new();
        for n in 0..=RELAY_MAX_PAIRS_PER_ROOM {
            let ticket = key(20 + n as u8);
            let Join::Wait(_, mut rx) = join(ticket, Side::Peer, v4(7), None) else {
                panic!("first arrival waits");
            };
            let host = join(ticket, Side::Host, v4(7), Some(room("full")));
            if n == RELAY_MAX_PAIRS_PER_ROOM {
                assert!(matches!(host, Join::Reject("relay_busy")));
                assert!(matches!(rx.try_recv(), Ok(Err("relay_busy"))));
                assert!(!registry().pending.contains_key(&ticket));
            } else if let Join::Handoff(_, guard) = host {
                guards.push(guard);
            } else {
                panic!("under the room limit");
            }
        }
    }

    #[test]
    fn four_lanes_per_receiver_fit_behind_one_address() {
        let _serial = PAIR_TESTS.blocking_lock();
        let ip = v4(9);
        let mut held = Vec::new();
        let mut waiting = Vec::new();
        let mut pairs = Vec::new();
        for n in 0..16 * 4 {
            held.push(sockets(512).acquire(ip).unwrap());
            let Join::Wait(_, rx) = join([n; 32], Side::Host, ip, Some(room("shared"))) else {
                panic!("host lane {n} should wait");
            };
            waiting.push(rx);
        }
        for n in 0..16 * 4 {
            held.push(sockets(512).acquire(ip).unwrap());
            let Join::Handoff(_, guard) = join([n; 32], Side::Peer, ip, None) else {
                panic!("receiver lane {n} should pair");
            };
            pairs.push(guard);
        }
        let Join::Wait(_, _rx) = join([99; 32], Side::Peer, ip, None) else {
            panic!("first arrival waits");
        };
        assert!(matches!(
            super::join([99; 32], Side::Host, ip, Some(room("other")), 64),
            Join::Reject("relay_busy")
        ));
    }

    #[test]
    fn bounds_pending_sockets_per_prefix() {
        let _serial = PAIR_TESTS.blocking_lock();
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
    fn one_ipv6_site_cannot_fill_the_pending_table() {
        let _serial = PAIR_TESTS.blocking_lock();
        let waits = |site: u16, network: u16| {
            let mut ticket = [0x51; 32];
            ticket[..2].copy_from_slice(&site.to_be_bytes());
            ticket[2..4].copy_from_slice(&network.to_be_bytes());
            let ip = IpAddr::from([0x2001, 0xdb8, site, network, 0, 0, 0, 0]);
            match join(ticket, Side::Peer, ip, None) {
                Join::Wait(_, rx) => Some(rx),
                _ => None,
            }
        };
        let limit = RELAY_MAX_PENDING_PER_PREFIX * IPV6_SITE_SHARES;
        let held: Vec<_> = (0..=limit as u16).filter_map(|n| waits(1, n)).collect();
        assert_eq!(held.len(), limit);
        assert!(waits(2, 0).is_some(), "another site");
        drop(held);
        assert!(waits(1, 200).is_some(), "closed waiters no longer count");
    }

    #[test]
    fn a_timed_out_waiter_removes_only_its_own_entry() {
        let _serial = PAIR_TESTS.blocking_lock();
        let Join::Wait(old, rx) = join(key(3), Side::Host, v4(4), Some(room("r3"))) else {
            panic!("first arrival waits");
        };
        drop(rx);
        let Join::Wait(new, _rx) = join(key(3), Side::Host, v4(4), Some(room("r3"))) else {
            panic!("a closed waiter is replaced");
        };
        forget_pending(&key(3), old);
        assert!(registry().pending.get(&key(3)).is_some_and(|p| p.id == new));
        forget_pending(&key(3), new);
        assert!(!registry().pending.contains_key(&key(3)));
    }

    #[tokio::test]
    async fn reconnect_ends_expired_pairs_while_postgres_is_stalled() {
        let _serial = PAIR_TESTS.lock().await;
        let (_, mut state, _) = crate::tests::test_app();
        let bus = Arc::new(iced_storage::MemoryClusterBus::new());
        let pg = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let pool = sqlx::PgPool::connect_lazy(&format!(
            "postgres://iced@{}/iced",
            pg.local_addr().unwrap()
        ))
        .unwrap();
        let app = Arc::get_mut(&mut state).unwrap();
        app.admin_repo = Arc::new(iced_storage::PgAdminRepository::new(pool));
        app.cluster_bus = bus.clone();
        state.start_cluster_workers().await.unwrap();

        let Join::Wait(_, _rx) = join(key(14), Side::Peer, v4(6), None) else {
            panic!("first arrival waits");
        };
        let Join::Handoff(_, pair) = join(key(14), Side::Host, v4(6), Some(room("expired"))) else {
            panic!("second arrival pairs");
        };
        bus.trigger_reconnect_resync();
        tokio::time::timeout(Duration::from_secs(2), pair.ended(&AtomicU64::new(1)))
            .await
            .expect("the room sweep must not wait for PostgreSQL");
    }

    #[tokio::test]
    async fn a_pair_ends_with_its_room_whoever_came_first() {
        let _serial = PAIR_TESTS.lock().await;
        let soon = Duration::from_millis(50);
        for (n, first, second) in [(10, Side::Host, Side::Peer), (11, Side::Peer, Side::Host)] {
            let of = |side| (side == Side::Host).then(|| room_for("short", soon));
            let Join::Wait(_, _rx) = join(key(n), first, v4(6), of(first)) else {
                panic!("first arrival waits");
            };
            let Join::Handoff(_, pair) = join(key(n), second, v4(6), of(second)) else {
                panic!("second arrival pairs");
            };
            tokio::time::timeout(Duration::from_secs(2), pair.ended(&AtomicU64::new(1)))
                .await
                .expect("an expired room ends its pair");
        }

        let of = |uid| Some(room(uid));
        let Join::Wait(_, _rx) = join(key(12), Side::Peer, v4(6), None) else {
            panic!("first arrival waits");
        };
        let Join::Handoff(_, pair) = join(key(12), Side::Host, v4(6), of("closing")) else {
            panic!("second arrival pairs");
        };
        let Join::Wait(_, waiting) = join(key(13), Side::Host, v4(6), of("closing")) else {
            panic!("first arrival waits");
        };
        close_room("another");
        assert!(tokio::time::timeout(soon, pair.ended(&AtomicU64::new(1)))
            .await
            .is_err());
        close_room("closing");
        tokio::time::timeout(Duration::from_secs(2), pair.ended(&AtomicU64::new(1)))
            .await
            .expect("a closed room ends its pair");
        assert!(waiting.await.is_err(), "nobody may join a closed room");
    }
}
