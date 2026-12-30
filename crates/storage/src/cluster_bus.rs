use async_trait::async_trait;
use futures_util::StreamExt;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{broadcast, mpsc};

use crate::ephemeral::EphemeralError;

/// Canonical cluster broadcast channel for room lifecycle events (closed/frozen/rotated)
/// and versioned runtime security settings invalidation.
pub const CLUSTER_BROADCAST_CHANNEL: &str = "iced:cluster:broadcast";

/// Per-replica unicast inbox channel for low-latency cross-replica WebSocket signal delivery.
pub fn node_inbox_channel(node_id: &str) -> String {
    format!("iced:node:{node_id}")
}

/// Bounded durable Valkey mailbox key used as legacy fallback.
pub fn node_mailbox_key(node_id: &str) -> String {
    format!("iced:mailbox:{node_id}")
}

/// Hash-tagged durable outbox payload HASH (`{node_id}` keeps data + pending in one slot).
pub fn node_outbox_data_key(node_id: &str) -> String {
    format!("iced:outbox:{{{node_id}}}:data")
}

/// Hash-tagged durable outbox pending ZSET (scored by next-delivery timestamp ms).
pub fn node_outbox_pending_key(node_id: &str) -> String {
    format!("iced:outbox:{{{node_id}}}:pending")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BusEvent {
    Message {
        channel: String,
        payload: String,
    },
    /// Emitted when the underlying Pub/Sub stream reconnects after a disconnect or lag,
    /// signalling subscribers to drain durable mailboxes and reconcile state from Valkey/PostgreSQL.
    Reconnected,
}

/// Subscription handle delivering ordered `BusEvent`s from the cluster bus.
/// Dropping the handle cancels the underlying background subscriber task.
pub struct ClusterSubscription {
    rx: mpsc::Receiver<BusEvent>,
    _cancel: tokio::sync::oneshot::Sender<()>,
}

impl ClusterSubscription {
    pub fn new(rx: mpsc::Receiver<BusEvent>, cancel: tokio::sync::oneshot::Sender<()>) -> Self {
        Self {
            rx,
            _cancel: cancel,
        }
    }

    pub async fn recv(&mut self) -> Option<BusEvent> {
        self.rx.recv().await
    }
}

#[async_trait]
pub trait ClusterBus: Send + Sync {
    /// Publish `payload` to `channel` and return the exact number of active subscribers that received it.
    /// Returning `0` signals to unicast senders that no live Pub/Sub listener was attached to `channel`.
    async fn publish(&self, channel: &str, payload: &str) -> Result<usize, EphemeralError>;
    async fn subscribe(&self, channels: Vec<String>)
        -> Result<ClusterSubscription, EphemeralError>;
    /// Total number of Pub/Sub reconnects observed on this bus instance (for Prometheus metrics).
    fn reconnect_count(&self) -> u64 {
        0
    }
}

/// Production Valkey/Redis Pub/Sub bus with automatic exponential-backoff reconnect & resync events.
pub struct ValkeyClusterBus {
    client: redis::Client,
    pub_conn: redis::aio::ConnectionManager,
    reconnects: Arc<AtomicU64>,
}

const PUBSUB_TIMEOUT: Duration = Duration::from_secs(3);

async fn open_subscription(
    client: &redis::Client,
    channels: &[String],
) -> Result<redis::aio::PubSub, EphemeralError> {
    let mut ps = tokio::time::timeout(PUBSUB_TIMEOUT, client.get_async_pubsub())
        .await
        .map_err(|_| EphemeralError::Backend("Valkey Pub/Sub connection timed out".into()))?
        .map_err(|e| EphemeralError::Backend(e.to_string()))?;
    tokio::time::timeout(PUBSUB_TIMEOUT, ps.subscribe(channels))
        .await
        .map_err(|_| EphemeralError::Backend("Valkey subscription timed out".into()))?
        .map_err(|e| EphemeralError::Backend(e.to_string()))?;
    Ok(ps)
}

impl ValkeyClusterBus {
    pub async fn connect(url: &str) -> Result<Self, EphemeralError> {
        let client =
            redis::Client::open(url).map_err(|e| EphemeralError::Backend(e.to_string()))?;
        let cfg = redis::aio::ConnectionManagerConfig::new()
            .set_connection_timeout(Some(Duration::from_secs(3)))
            .set_response_timeout(Some(Duration::from_secs(3)));
        let pub_conn = redis::aio::ConnectionManager::new_with_config(client.clone(), cfg)
            .await
            .map_err(|e| EphemeralError::Backend(e.to_string()))?;
        Ok(Self {
            client,
            pub_conn,
            reconnects: Arc::new(AtomicU64::new(0)),
        })
    }
}

#[async_trait]
impl ClusterBus for ValkeyClusterBus {
    async fn publish(&self, channel: &str, payload: &str) -> Result<usize, EphemeralError> {
        let mut last_err = None;
        for attempt in 0..3 {
            let mut c = self.pub_conn.clone();
            match redis::cmd("PUBLISH")
                .arg(channel)
                .arg(payload)
                .query_async::<i64>(&mut c)
                .await
            {
                Ok(receivers) => return Ok(receivers.max(0) as usize),
                Err(e) => {
                    last_err = Some(e);
                    if attempt < 2 {
                        // A silently severed idle TCP socket fails on the first command while
                        // triggering ConnectionManager reconnect; retry briefly once reconnected.
                        tokio::time::sleep(Duration::from_millis(50 * (attempt as u64 + 1))).await;
                    }
                }
            }
        }
        Err(EphemeralError::Backend(
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "PUBLISH failed".into()),
        ))
    }

    async fn subscribe(
        &self,
        channels: Vec<String>,
    ) -> Result<ClusterSubscription, EphemeralError> {
        // Establish initial subscription synchronously so callers know the subscriber is ready
        // before returning (critical for race-free startup and integration tests).
        let initial_pubsub = open_subscription(&self.client, &channels).await?;

        let (tx, rx) = mpsc::channel::<BusEvent>(2048);
        let (cancel_tx, mut cancel_rx) = tokio::sync::oneshot::channel::<()>();
        let client = self.client.clone();
        let reconnects = self.reconnects.clone();

        tokio::spawn(async move {
            let mut active_pubsub = Some(initial_pubsub);
            let mut backoff_ms = 200u64;

            loop {
                let pubsub = match active_pubsub.take() {
                    Some(ps) => ps,
                    None => {
                        tokio::select! {
                            _ = &mut cancel_rx => break,
                            _ = tokio::time::sleep(Duration::from_millis(backoff_ms)) => {}
                        }
                        match open_subscription(&client, &channels).await {
                            Ok(ps) => {
                                backoff_ms = 200;
                                reconnects.fetch_add(1, Ordering::Relaxed);
                                tracing::info!(
                                    "Valkey Pub/Sub reconnected; draining mailbox and triggering state resync"
                                );
                                if tx.send(BusEvent::Reconnected).await.is_err() {
                                    break;
                                }
                                ps
                            }
                            Err(e) => {
                                tracing::warn!(error = %e, "Valkey Pub/Sub reconnect attempt failed");
                                backoff_ms = (backoff_ms * 2).min(5_000);
                                continue;
                            }
                        }
                    }
                };

                let (mut sink, mut stream) = pubsub.split();
                let heartbeat = async {
                    loop {
                        tokio::time::sleep(Duration::from_secs(15)).await;
                        if !matches!(
                            tokio::time::timeout(PUBSUB_TIMEOUT, sink.ping::<()>()).await,
                            Ok(Ok(()))
                        ) {
                            break;
                        }
                    }
                };
                tokio::pin!(heartbeat);
                let mut cancelled = false;
                loop {
                    tokio::select! {
                        _ = &mut cancel_rx => {
                            cancelled = true;
                            break;
                        }
                        _ = &mut heartbeat => {
                            tracing::warn!("Valkey Pub/Sub ping failed; scheduling reconnect");
                            break;
                        }
                        maybe_msg = stream.next() => {
                            let Some(msg) = maybe_msg else {
                                tracing::warn!("Valkey Pub/Sub stream ended; scheduling reconnect");
                                break;
                            };
                            let channel = msg.get_channel_name().to_string();
                            let Ok(payload) = msg.get_payload::<String>() else {
                                continue;
                            };
                            if tx.send(BusEvent::Message { channel, payload }).await.is_err() {
                                cancelled = true;
                                break;
                            }
                        }
                    }
                }
                if cancelled {
                    break;
                }
            }
        });

        Ok(ClusterSubscription::new(rx, cancel_tx))
    }

    fn reconnect_count(&self) -> u64 {
        self.reconnects.load(Ordering::Relaxed)
    }
}

/// In-memory cluster pub/sub broker for deterministic multi-replica (API A / B / C) unit & chaos tests.
/// Tracks exact per-channel subscriber counts so `publish()` accurately reports `0` when no listener exists.
pub struct MemoryClusterBus {
    tx: broadcast::Sender<(String, String)>,
    channel_subs: Arc<Mutex<HashMap<String, usize>>>,
    reconnects: Arc<AtomicU64>,
}

impl Default for MemoryClusterBus {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryClusterBus {
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(4096);
        Self {
            tx,
            channel_subs: Arc::new(Mutex::new(HashMap::new())),
            reconnects: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Simulate a Pub/Sub disconnect/reconnect event for chaos testing mailbox drain & resync.
    pub fn trigger_reconnect_resync(&self) {
        self.reconnects.fetch_add(1, Ordering::Relaxed);
        let _ = self
            .tx
            .send(("__iced_internal_resync__".into(), String::new()));
    }
}

#[async_trait]
impl ClusterBus for MemoryClusterBus {
    async fn publish(&self, channel: &str, payload: &str) -> Result<usize, EphemeralError> {
        let count = {
            let guard = self.channel_subs.lock().unwrap_or_else(|e| e.into_inner());
            guard.get(channel).copied().unwrap_or(0)
        };
        if count > 0 {
            let _ = self.tx.send((channel.to_string(), payload.to_string()));
        }
        Ok(count)
    }

    async fn subscribe(
        &self,
        mut channels: Vec<String>,
    ) -> Result<ClusterSubscription, EphemeralError> {
        // A subscription receives a message once even if it named a channel twice.
        channels.sort_unstable();
        channels.dedup();
        {
            let mut guard = self.channel_subs.lock().unwrap_or_else(|e| e.into_inner());
            for ch in &channels {
                *guard.entry(ch.clone()).or_insert(0) += 1;
            }
        }
        let mut b_rx = self.tx.subscribe();
        let (tx, rx) = mpsc::channel::<BusEvent>(2048);
        let (cancel_tx, mut cancel_rx) = tokio::sync::oneshot::channel::<()>();
        let channel_subs = self.channel_subs.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut cancel_rx => break,
                    res = b_rx.recv() => {
                        match res {
                            Ok((ch, payload)) => {
                                if ch == "__iced_internal_resync__" {
                                    if tx.send(BusEvent::Reconnected).await.is_err() {
                                        break;
                                    }
                                } else if channels.iter().any(|c| c == &ch)
                                    && tx.send(BusEvent::Message { channel: ch, payload }).await.is_err()
                                {
                                    break;
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => {
                                if tx.send(BusEvent::Reconnected).await.is_err() {
                                    break;
                                }
                            }
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                }
            }
            let mut guard = channel_subs.lock().unwrap_or_else(|e| e.into_inner());
            for ch in &channels {
                if let Some(c) = guard.get_mut(ch) {
                    *c = c.saturating_sub(1);
                    if *c == 0 {
                        guard.remove(ch);
                    }
                }
            }
        });

        Ok(ClusterSubscription::new(rx, cancel_tx))
    }

    fn reconnect_count(&self) -> u64 {
        self.reconnects.load(Ordering::Relaxed)
    }
}

#[tokio::test]
async fn silent_pubsub_connections_time_out_and_resubscribe() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::time::timeout;

    async fn accept(listener: &TcpListener) -> tokio::net::TcpStream {
        let (mut socket, _) = listener.accept().await.unwrap();
        socket.write_all(b"+OK\r\n+OK\r\n").await.unwrap(); // CLIENT SETINFO
        socket
    }

    async fn subscribed(listener: &TcpListener) -> tokio::net::TcpStream {
        let mut socket = accept(listener).await;
        let mut request = Vec::new();
        while !request.ends_with(b"\r\ninbox\r\n") {
            assert_ne!(socket.read_buf(&mut request).await.unwrap(), 0);
        }
        socket
            .write_all(b"*3\r\n$9\r\nsubscribe\r\n$5\r\ninbox\r\n:1\r\n")
            .await
            .unwrap();
        socket
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("redis://{}", listener.local_addr().unwrap());
    let (bus, _publisher) = tokio::join!(ValkeyClusterBus::connect(&url), accept(&listener));
    let bus = bus.unwrap();
    let subscribe = || bus.subscribe(vec!["inbox".into()]);
    let (result, _silent) = tokio::join!(
        timeout(Duration::from_secs(5), subscribe()),
        accept(&listener)
    );
    assert!(result.unwrap().is_err());

    let (sub, _half_open) = tokio::join!(subscribe(), subscribed(&listener));
    let mut sub = sub.unwrap();
    timeout(Duration::from_secs(24), async {
        let _stalled = accept(&listener).await;
        let _recovered = subscribed(&listener).await;
        assert_eq!(sub.recv().await, Some(BusEvent::Reconnected));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn publishing_counts_each_subscriber_once_even_with_repeated_channels() {
    let bus = MemoryClusterBus::default();
    let mut first = bus
        .subscribe(vec!["a".into(), "b".into(), "a".into()])
        .await
        .unwrap();
    let mut second = bus.subscribe(vec!["b".into()]).await.unwrap();
    assert_eq!(bus.publish("a", "private").await.unwrap(), 1);
    assert_eq!(bus.publish("b", "shared").await.unwrap(), 2);
    for (sub, channel, payload) in [(&mut first, "a", "private"), (&mut second, "b", "shared")] {
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), sub.recv())
                .await
                .unwrap(),
            Some(BusEvent::Message {
                channel: channel.into(),
                payload: payload.into()
            })
        );
    }
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), first.recv())
            .await
            .unwrap(),
        Some(BusEvent::Message {
            channel: "b".into(),
            payload: "shared".into()
        })
    );
    drop(first);
    tokio::time::timeout(Duration::from_secs(2), async {
        while bus.publish("a", "after drop").await.unwrap() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("unsubscribing removes the final listener for a");
    assert_eq!(bus.publish("b", "still live").await.unwrap(), 1);
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), second.recv())
            .await
            .unwrap(),
        Some(BusEvent::Message {
            channel: "b".into(),
            payload: "still live".into()
        })
    );
}
