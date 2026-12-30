use crate::routes::client_ip_from;
use crate::sockets::{ip_prefix, MessageBudget, SocketGuard, SocketLimit};
use crate::AppState;
use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        ConnectInfo, State,
    },
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use futures_util::{SinkExt, StreamExt};
use iced_common::{error::ApiErrorEnvelope, ApiError, ErrorCode};
use iced_rooms::{HostLease, HOST_LEASE_TTL_SECS, PEER_LEASE_TTL_SECS};
use iced_signaling::{ClientSignal, ServerSignal, MAX_SIGNALING_MSG_BYTES};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

const WS_AUTH_TIMEOUT: Duration = Duration::from_secs(15);
const WS_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
/// Heartbeat & distributed Valkey lease renewal interval (15s = 1/3 of 45s lease TTL).
const WS_PING_INTERVAL: Duration = Duration::from_secs(15);
/// Per-frame outbound WebSocket write deadline so stalled readers cannot block heartbeat/cleanup.
const WS_SEND_DEADLINE: Duration = Duration::from_secs(5);
/// Below the smallest file descriptor limit we ship (65,536), so HTTP requests still get through.
const WS_MAX_SOCKETS: usize = 50_000;
/// Per IPv4 address or IPv6 /64; an IPv6 /48 gets `IPV6_SITE_SHARES` times as much.
/// Many people can share one address behind a carrier or an office.
const WS_MAX_SOCKETS_PER_PREFIX: usize = 128;

static SOCKETS: LazyLock<SocketLimit> =
    LazyLock::new(|| SocketLimit::new(WS_MAX_SOCKETS, WS_MAX_SOCKETS_PER_PREFIX));

pub async fn signaling_ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    // 1. Strict Origin validation before WebSocket upgrade
    if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        let allowed = state
            .config
            .allowed_origins
            .iter()
            .any(|o| o.eq_ignore_ascii_case(origin));
        if !allowed {
            let err = ApiError::new(ErrorCode::Forbidden, "WebSocket origin not permitted.");
            return (StatusCode::FORBIDDEN, Json(ApiErrorEnvelope::from(err))).into_response();
        }
    } else if state.config.production_mode {
        let err = ApiError::new(ErrorCode::Forbidden, "Missing Origin header.");
        return (StatusCode::FORBIDDEN, Json(ApiErrorEnvelope::from(err))).into_response();
    }

    let client_ip = client_ip_from(&state, addr, &headers);
    let Some(guard) = SOCKETS.acquire(ip_prefix(client_ip)) else {
        let err = ApiError::new(ErrorCode::RateLimited, "Too many open connections.");
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(ApiErrorEnvelope::from(err)),
        )
            .into_response();
    };

    ws.max_message_size(MAX_SIGNALING_MSG_BYTES)
        .max_frame_size(MAX_SIGNALING_MSG_BYTES)
        .read_buffer_size(8 * 1024)
        .write_buffer_size(8 * 1024)
        .max_write_buffer_size(64 * 1024)
        .on_upgrade(move |socket| handle_signaling_socket(socket, guard, state, client_ip))
}

#[derive(Clone)]
enum WsRole {
    Host { room_uid: String, lease: HostLease },
    Peer { room_uid: String, peer_id: String },
}

async fn handle_signaling_socket(
    socket: WebSocket,
    _guard: SocketGuard,
    state: Arc<AppState>,
    client_ip: IpAddr,
) {
    let (mut ws_tx, mut ws_rx) = socket.split();
    let (out_tx, mut out_rx) = mpsc::channel::<ServerSignal>(64);

    // First message MUST authenticate within WS_AUTH_TIMEOUT (never trust bare WS connection!)
    let auth_frame = match tokio::time::timeout(WS_AUTH_TIMEOUT, ws_rx.next()).await {
        Ok(Some(Ok(Message::Text(txt)))) if txt.len() <= MAX_SIGNALING_MSG_BYTES => txt,
        _ => {
            let _ = send_signal(
                &mut ws_tx,
                &ServerSignal::Error {
                    // Not a refusal: on a slow network the message may just come too late
                    code: ErrorCode::BadRequest,
                    message: "Authentication required as first WebSocket message.".into(),
                },
            )
            .await;
            return;
        }
    };

    let Ok(first_msg) = serde_json::from_str::<ClientSignal>(&auth_frame) else {
        let _ = send_signal(
            &mut ws_tx,
            &ServerSignal::Error {
                code: ErrorCode::BadRequest,
                message: "Malformed signaling authentication payload.".into(),
            },
        )
        .await;
        return;
    };

    let mut shutdown = state.signaling_shutdown.subscribe();
    if *shutdown.borrow() {
        return;
    }
    let registered = Instant::now();
    let mut roster = None;
    let role = match first_msg {
        ClientSignal::AuthHost {
            room_id,
            host_token,
        } => match state
            .signaling
            .begin_host(&room_id, &host_token, out_tx.clone())
            .await
        {
            Ok((reg, replay)) => {
                roster = Some(replay);
                state.metrics.record_ws_host_connected();
                let _ = send_signal(
                    &mut ws_tx,
                    &ServerSignal::Authenticated {
                        role: "host".into(),
                        room_id: room_id.clone(),
                        peer_id: reg.host_peer_id,
                    },
                )
                .await;
                WsRole::Host {
                    room_uid: reg.room_uid,
                    lease: reg.lease,
                }
            }
            Err(e) => {
                let _ = send_signal(
                    &mut ws_tx,
                    &ServerSignal::Error {
                        code: e.code,
                        message: e.message,
                    },
                )
                .await;
                return;
            }
        },
        ClientSignal::AuthPeer {
            room_id,
            admission_token,
        } => match state
            .signaling
            .register_peer(&room_id, &admission_token, client_ip, out_tx.clone())
            .await
        {
            Ok(reg) => {
                state.metrics.record_ws_peer_connected();
                let _ = send_signal(
                    &mut ws_tx,
                    &ServerSignal::Authenticated {
                        role: "peer".into(),
                        room_id: room_id.clone(),
                        peer_id: reg.peer_id.clone(),
                    },
                )
                .await;
                WsRole::Peer {
                    room_uid: reg.room_uid,
                    peer_id: reg.peer_id,
                }
            }
            Err(e) => {
                let _ = send_signal(
                    &mut ws_tx,
                    &ServerSignal::Error {
                        code: e.code,
                        message: e.message,
                    },
                )
                .await;
                return;
            }
        },
        _ => {
            let _ = send_signal(
                &mut ws_tx,
                &ServerSignal::Error {
                    code: ErrorCode::Unauthorized,
                    message: "First WebSocket frame must be auth_host or auth_peer.".into(),
                },
            )
            .await;
            return;
        }
    };

    // Outbound pump + periodic server-side WS Ping + distributed Valkey TTL lease renewal
    let writer_state = state.clone();
    let writer_role = role.clone();
    let mut writer = tokio::spawn(async move {
        let ttl = match writer_role {
            WsRole::Host { .. } => HOST_LEASE_TTL_SECS,
            WsRole::Peer { .. } => PEER_LEASE_TTL_SECS,
        };
        let lifetime = Duration::from_secs(ttl);
        let mut expires = registered + lifetime;
        let mut deadline = expires;
        let mut ping_interval = heartbeat(registered);
        loop {
            tokio::select! {
                _ = tokio::time::sleep_until(deadline.into()) => break,
                msg = out_rx.recv() => {
                    let Some(msg) = msg else { break; };
                    let is_terminal = matches!(
                        msg,
                        ServerSignal::RoomClosed { .. }
                            | ServerSignal::PeerRejected { .. }
                            | ServerSignal::Error { code: ErrorCode::Unauthorized, .. }
                    ) || (matches!(writer_role, WsRole::Peer { .. })
                        && matches!(msg, ServerSignal::PeerDisconnected { .. }));
                    if send_signal(&mut ws_tx, &msg).await.is_err() {
                        break;
                    }
                    if is_terminal {
                        let _ = tokio::time::timeout(
                            WS_SEND_DEADLINE,
                            ws_tx.send(Message::Close(None)),
                        )
                        .await;
                        break;
                    }
                }
                _ = ping_interval.tick() => {
                    if Instant::now() >= deadline {
                        break;
                    }
                    let renewal = async {
                        match &writer_role {
                            WsRole::Host { room_uid, lease } => {
                                writer_state.signaling.renew_host_lease(room_uid, lease).await
                            }
                            WsRole::Peer { room_uid, peer_id } => {
                                writer_state.signaling.renew_peer_lease(room_uid, peer_id).await
                            }
                        }
                    };
                    let Some(next) = renew_until(&mut ping_interval, &mut expires, lifetime, renewal).await else {
                        let _ = tokio::time::timeout(
                            WS_SEND_DEADLINE,
                            ws_tx.send(Message::Close(None)),
                        )
                        .await;
                        break;
                    };
                    deadline = next;
                    if !matches!(
                        tokio::time::timeout(
                            WS_SEND_DEADLINE,
                            ws_tx.send(Message::Ping(Vec::new().into())),
                        )
                        .await,
                        Ok(Ok(()))
                    ) {
                        break;
                    }
                }
            }
        }
    });

    // The host treats our first Pong as the end of the roster.
    if let Some(replay) = roster {
        if let Err(e) = replay.await {
            let _ = out_tx.try_send(ServerSignal::Error {
                code: e.code,
                message: e.message,
            });
            return;
        }
    }

    // Inbound loop with writer supervision, idle timeout, & per-message size enforcement
    let mut writer_finished = false;
    let mut primary_answer = None;
    let mut budget = MessageBudget::new(Instant::now());
    loop {
        let frame = tokio::select! {
            _ = shutdown.changed() => break,
            _ = &mut writer => {
                writer_finished = true;
                break;
            }
            next = tokio::time::timeout(WS_IDLE_TIMEOUT, ws_rx.next()) => {
                match next {
                    Ok(Some(Ok(msg))) => msg,
                    _ => break,
                }
            }
        };

        // Every message costs several round trips to the store all rooms share
        let wait = budget.take(Instant::now());
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }

        match frame {
            Message::Text(txt) => {
                if txt.len() > MAX_SIGNALING_MSG_BYTES {
                    let _ = out_tx.try_send(ServerSignal::Error {
                        code: ErrorCode::BadRequest,
                        message: "Signaling message exceeds maximum size.".into(),
                    });
                    break;
                }
                let Ok(signal) = serde_json::from_str::<ClientSignal>(&txt) else {
                    let _ = out_tx.try_send(ServerSignal::Error {
                        code: ErrorCode::BadRequest,
                        message: "Malformed signaling message schema.".into(),
                    });
                    continue;
                };

                if matches!(signal, ClientSignal::Ping) {
                    let _ = out_tx.try_send(ServerSignal::Pong);
                    continue;
                }

                let res = while_checking(&out_tx, async {
                    match &role {
                        WsRole::Host { room_uid, lease } => {
                            state
                                .signaling
                                .handle_host_signal(room_uid, lease.generation, signal)
                                .await
                        }
                        WsRole::Peer { room_uid, peer_id } => {
                            let answering =
                                matches!(signal, ClientSignal::RtcAnswer { lane_id: 0, .. });
                            let result = state
                                .signaling
                                .handle_peer_signal(room_uid, peer_id, signal)
                                .await;
                            if answering && result.is_ok() {
                                primary_answer = Some(Instant::now());
                            }
                            result
                        }
                    }
                })
                .await;
                if let Err(err) = res {
                    let terminal = matches!(
                        err.code,
                        ErrorCode::Unauthorized | ErrorCode::RoomUnavailable
                    );
                    let _ = out_tx.try_send(ServerSignal::Error {
                        code: err.code,
                        message: err.message,
                    });
                    if terminal {
                        break;
                    }
                }
            }
            Message::Ping(_) => {
                let _ = out_tx.try_send(ServerSignal::Pong);
            }
            Message::Close(_) => break,
            _ => {}
        }
    }

    // Fenced cleanup on disconnect (superseded host sockets can never clear live host lease!)
    let shutting_down = *shutdown.borrow();
    match role {
        WsRole::Peer { room_uid, peer_id } if shutting_down => {
            // A missing roster entry cancels a channel still opening after the answer.
            // Allow the browser's 12s ICE and 6s DTLS windows.
            let connecting = primary_answer.is_some_and(|t| t.elapsed() < Duration::from_secs(18));
            state
                .signaling
                .shutdown_peer(&room_uid, &peer_id, connecting)
                .await;
        }
        WsRole::Host { room_uid, lease } if shutting_down => {
            state.signaling.shutdown_host(&room_uid, &lease).await;
        }
        WsRole::Host { room_uid, lease } => {
            state.signaling.disconnect_host(&room_uid, &lease).await;
        }
        WsRole::Peer { room_uid, peer_id } => {
            state.signaling.disconnect_peer(&room_uid, &peer_id).await;
        }
    }
    drop(out_tx);
    if !writer_finished {
        let _ = tokio::time::timeout(Duration::from_millis(250), &mut writer).await;
        writer.abort();
    }
}

async fn while_checking<T>(
    tx: &mpsc::Sender<ServerSignal>,
    check: impl std::future::Future<Output = T>,
) -> T {
    // A waking page allows five seconds for a reply. Its ping queues behind this signal.
    tokio::pin!(check);
    loop {
        tokio::select! {
            result = &mut check => return result,
            _ = tokio::time::sleep(Duration::from_secs(1)) => {
                let _ = tx.try_send(ServerSignal::Pong);
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn long_checks_keep_a_waking_page_alive() {
    let (tx, mut rx) = mpsc::channel(8);
    let start = tokio::time::Instant::now();
    let check = while_checking(&tx, tokio::time::sleep(Duration::from_secs(15)));
    let listen = async {
        while start.elapsed() < Duration::from_secs(12) {
            let msg = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .unwrap();
            assert!(matches!(msg, Some(ServerSignal::Pong)));
        }
    };
    tokio::join!(check, listen);
    assert_eq!(start.elapsed(), Duration::from_secs(15));
}

async fn send_signal(
    ws_tx: &mut futures_util::stream::SplitSink<WebSocket, Message>,
    msg: &ServerSignal,
) -> Result<(), ()> {
    let txt = serde_json::to_string(msg).map_err(|_| ())?;
    match tokio::time::timeout(WS_SEND_DEADLINE, ws_tx.send(Message::Text(txt.into()))).await {
        Ok(Ok(())) => Ok(()),
        _ => Err(()),
    }
}

fn heartbeat(registered: Instant) -> tokio::time::Interval {
    // Registration can spend several heartbeats replaying the roster after claiming the lease.
    let mut ping =
        tokio::time::interval_at((registered + WS_PING_INTERVAL).into(), WS_PING_INTERVAL);
    ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    ping
}

async fn renew_until(
    ping: &mut tokio::time::Interval,
    expires: &mut Instant,
    lifetime: Duration,
    renewal: impl std::future::Future<Output = Result<bool, ApiError>>,
) -> Option<Instant> {
    let started = Instant::now();
    match tokio::time::timeout_at((*expires).into(), renewal).await {
        Ok(Ok(true)) => {
            *expires = started + lifetime;
            Some(*expires)
        }
        // After a store error leave time for an in-flight write before expiry.
        Ok(Err(_)) if Instant::now() + WS_SEND_DEADLINE < *expires => {
            let cutoff = *expires - WS_SEND_DEADLINE;
            if ping.deadline().into_std() >= cutoff {
                ping.reset_after(Duration::from_secs(2));
            }
            Some(cutoff)
        }
        _ => None,
    }
}

#[tokio::test]
async fn heartbeat_retries_before_the_cutoff_after_two_store_timeouts() {
    let lifetime = Duration::from_secs(HOST_LEASE_TTL_SECS);
    let registered = Instant::now() - Duration::from_secs(33);
    let mut ping = heartbeat(registered);
    ping.tick().await;
    let mut expires = registered + lifetime;
    let error = || std::future::ready(Err(ApiError::new(ErrorCode::ServiceUnavailable, "down")));
    let cutoff = renew_until(&mut ping, &mut expires, lifetime, error())
        .await
        .unwrap();
    assert_eq!(expires, registered + lifetime);
    assert_eq!(cutoff, expires - WS_SEND_DEADLINE);
    assert!(ping.deadline().into_std() < cutoff);

    // A delayed renewal can leave the regular tick just inside the cutoff.
    let regular = (cutoff - Duration::from_secs(1)).into();
    ping.reset_at(regular);
    renew_until(&mut ping, &mut expires, lifetime, error())
        .await
        .unwrap();
    assert_eq!(ping.deadline(), regular);
}

#[tokio::test]
async fn store_errors_preserve_but_never_extend_the_signaling_lease() {
    use std::future::{pending, ready};
    let mut ping = heartbeat(Instant::now() - Duration::from_secs(31));
    tokio::time::timeout(Duration::from_secs(1), ping.tick())
        .await
        .expect("a slow roster replay must not delay the first renewal another 15 seconds");
    let lifetime = Duration::from_secs(HOST_LEASE_TTL_SECS);
    let mut expires = Instant::now() + lifetime - WS_PING_INTERVAL;
    let error = || ready(Err(ApiError::new(ErrorCode::ServiceUnavailable, "down")));
    let cutoff = expires - WS_SEND_DEADLINE;
    for _ in 0..2 {
        assert_eq!(
            renew_until(&mut ping, &mut expires, lifetime, error()).await,
            Some(cutoff)
        );
    }
    let renewed = renew_until(&mut ping, &mut expires, lifetime, ready(Ok(true)))
        .await
        .unwrap();
    assert_eq!(renewed, expires);
    assert!(renewed > cutoff + WS_SEND_DEADLINE);
    // A server pause can delay a healthy heartbeat until four seconds before expiry.
    let mut late = renewed - Duration::from_secs(HOST_LEASE_TTL_SECS - 4);
    let response = async {
        tokio::time::sleep(Duration::from_millis(5)).await;
        Ok(true)
    };
    assert!(renew_until(&mut ping, &mut late, lifetime, response)
        .await
        .is_some());
    assert_eq!(
        renew_until(&mut ping, &mut expires, lifetime, error()).await,
        Some(renewed - WS_SEND_DEADLINE)
    );
    assert_eq!(
        renew_until(&mut ping, &mut expires, lifetime, ready(Ok(false))).await,
        None
    );
    expires = Instant::now();
    assert_eq!(
        renew_until(&mut ping, &mut expires, lifetime, error()).await,
        None
    );
    assert_eq!(
        renew_until(&mut ping, &mut expires, lifetime, pending()).await,
        None
    );
}
