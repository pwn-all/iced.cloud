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
use iced_core::extract_client_ip;
use iced_signaling::{ClientSignal, ServerSignal, MAX_SIGNALING_MSG_BYTES};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;

const WS_AUTH_TIMEOUT: Duration = Duration::from_secs(15);
const WS_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
const WS_PING_INTERVAL: Duration = Duration::from_secs(25);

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

    let client_ip = extract_client_ip(
        addr.ip(),
        headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()),
        headers.get("x-real-ip").and_then(|v| v.to_str().ok()),
        &state.config.trusted_proxies,
    );

    ws.max_message_size(MAX_SIGNALING_MSG_BYTES)
        .max_frame_size(MAX_SIGNALING_MSG_BYTES)
        .on_upgrade(move |socket| handle_signaling_socket(socket, state, client_ip))
}

enum WsRole {
    Host {
        active_room_id: Arc<tokio::sync::RwLock<String>>,
        generation: u64,
    },
    Peer {
        active_room_id: Arc<tokio::sync::RwLock<String>>,
        peer_id: String,
    },
}

async fn handle_signaling_socket(socket: WebSocket, state: Arc<AppState>, client_ip: IpAddr) {
    let (mut ws_tx, mut ws_rx) = socket.split();
    let (out_tx, mut out_rx) = mpsc::channel::<ServerSignal>(256);

    // First message MUST authenticate within WS_AUTH_TIMEOUT (never trust bare WS connection!)
    let auth_frame = match tokio::time::timeout(WS_AUTH_TIMEOUT, ws_rx.next()).await {
        Ok(Some(Ok(Message::Text(txt)))) if txt.len() <= MAX_SIGNALING_MSG_BYTES => txt,
        _ => {
            let _ = send_signal(
                &mut ws_tx,
                &ServerSignal::Error {
                    code: ErrorCode::Unauthorized,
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
                    active_room_id: reg.active_room_id,
                    generation: reg.generation,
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
                    active_room_id: reg.active_room_id,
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

    // Outbound pump task with periodic server-side WebSocket Ping heartbeat (prevents 90s idle disconnects during long transfers!)
    let writer = tokio::spawn(async move {
        let mut ping_interval = tokio::time::interval(WS_PING_INTERVAL);
        ping_interval.tick().await; // skip immediate first tick
        loop {
            tokio::select! {
                msg = out_rx.recv() => {
                    let Some(msg) = msg else { break; };
                    if send_signal(&mut ws_tx, &msg).await.is_err() {
                        break;
                    }
                }
                _ = ping_interval.tick() => {
                    if ws_tx.send(Message::Ping(Vec::new().into())).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    // Inbound loop with idle timeout & per-message size enforcement
    loop {
        let next = tokio::time::timeout(WS_IDLE_TIMEOUT, ws_rx.next()).await;
        let frame = match next {
            Ok(Some(Ok(msg))) => msg,
            _ => break,
        };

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
                    WsRole::Host {
                        active_room_id,
                        generation,
                    } => {
                        let current_room = active_room_id.read().await.clone();
                        state
                            .signaling
                            .handle_host_signal(&current_room, *generation, signal)
                            .await
                    }
                    WsRole::Peer {
                        active_room_id,
                        peer_id,
                    } => {
                        let current_room = active_room_id.read().await.clone();
                        state
                            .signaling
                            .handle_peer_signal(&current_room, peer_id, signal)
                            .await
                    }
                };
                if let Err(err) = res {
                    let _ = out_tx.try_send(ServerSignal::Error {
                        code: err.code,
                        message: err.message,
                    });
                }
            }
            Message::Ping(_) => {
                let _ = out_tx.try_send(ServerSignal::Pong);
            }
            Message::Close(_) => break,
            _ => {}
        }
    }

    // Cleanup on disconnect (generation-checked so superseded host sockets cannot clear live host)
    match role {
        WsRole::Host {
            active_room_id,
            generation,
        } => {
            let current_room = active_room_id.read().await.clone();
            state
                .signaling
                .disconnect_host(&current_room, generation)
                .await;
        }
        WsRole::Peer {
            active_room_id,
            peer_id,
        } => {
            let current_room = active_room_id.read().await.clone();
            state
                .signaling
                .disconnect_peer(&current_room, &peer_id)
                .await
        }
    }
    writer.abort();
}

async fn send_signal(
    ws_tx: &mut futures_util::stream::SplitSink<WebSocket, Message>,
    msg: &ServerSignal,
) -> Result<(), ()> {
    let txt = serde_json::to_string(msg).map_err(|_| ())?;
    ws_tx.send(Message::Text(txt.into())).await.map_err(|_| ())
}
