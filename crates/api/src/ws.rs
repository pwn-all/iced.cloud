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
use iced_rooms::HostLease;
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

    let role = match first_msg {
        ClientSignal::AuthHost {
            room_id,
            host_token,
        } => match state
            .signaling
            .register_host(&room_id, &host_token, out_tx.clone())
            .await
        {
            Ok(reg) => {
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
        let mut ping_interval = tokio::time::interval(WS_PING_INTERVAL);
        ping_interval.tick().await; // skip immediate first tick
        loop {
            tokio::select! {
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
                    // Fail closed on lease expiry OR store error (never assume renewal succeeded!)
                    let still_alive = match &writer_role {
                        WsRole::Host { room_uid, lease } => {
                            matches!(
                                writer_state.signaling.renew_host_lease(room_uid, lease).await,
                                Ok(true)
                            )
                        }
                        WsRole::Peer { room_uid, peer_id } => {
                            matches!(
                                writer_state.signaling.renew_peer_lease(room_uid, peer_id).await,
                                Ok(true)
                            )
                        }
                    };
                    if !still_alive {
                        let _ = tokio::time::timeout(
                            WS_SEND_DEADLINE,
                            ws_tx.send(Message::Close(None)),
                        )
                        .await;
                        break;
                    }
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

    // Inbound loop with writer supervision, idle timeout, & per-message size enforcement
    let mut writer_finished = false;
    let mut budget = MessageBudget::new(Instant::now());
    loop {
        let frame = tokio::select! {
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

                let res = match &role {
                    WsRole::Host { room_uid, lease } => {
                        state
                            .signaling
                            .handle_host_signal(room_uid, lease.generation, signal)
                            .await
                    }
                    WsRole::Peer { room_uid, peer_id } => {
                        state
                            .signaling
                            .handle_peer_signal(room_uid, peer_id, signal)
                            .await
                    }
                };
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
    match role {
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
