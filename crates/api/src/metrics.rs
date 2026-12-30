use iced_signaling::SignalingMetricsSnapshot;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

const LATENCY_BUCKETS_MS: [u64; 10] = [5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000];

/// Lock-free, privacy-preserving Prometheus metrics registry.
/// NEVER records IP addresses, URLs, room IDs, link IDs, user agents, or tokens in any label.
pub struct AppMetrics {
    http_1xx: AtomicU64,
    http_2xx: AtomicU64,
    http_3xx: AtomicU64,
    http_4xx: AtomicU64,
    http_5xx: AtomicU64,
    http_duration_buckets: [AtomicU64; 11],
    http_duration_ms_sum: AtomicU64,
    http_duration_count: AtomicU64,

    ws_hosts_connected: AtomicU64,
    ws_peers_connected: AtomicU64,

    relay_open_pairs: AtomicU64,
    relay_forwarded_bytes: AtomicU64,
    relay_refusals: BTreeMap<&'static str, AtomicU64>,
    relay_ended_pairs: BTreeMap<&'static str, AtomicU64>,

    pow_sync_pubsub: AtomicU64,
    pow_sync_pg_reconcile: AtomicU64,

    cleanup_leader_acquired: AtomicU64,
    cleanup_leader_skipped: AtomicU64,
    cleanup_succeeded: AtomicU64,
    cleanup_failed: AtomicU64,
    cleanup_wiped_urls: AtomicU64,
    cleanup_purged_links: AtomicU64,
    cleanup_purged_domains: AtomicU64,
    cleanup_purged_abuse: AtomicU64,
}

pub(crate) struct OpenRelayPair<'a> {
    metrics: &'a AppMetrics,
    pub cause: &'static str,
}

impl Drop for OpenRelayPair<'_> {
    fn drop(&mut self) {
        self.metrics
            .relay_open_pairs
            .fetch_sub(1, Ordering::Relaxed);
        if let Some(count) = self.metrics.relay_ended_pairs.get(self.cause) {
            count.fetch_add(1, Ordering::Relaxed);
        }
    }
}

impl Default for AppMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl AppMetrics {
    pub fn new() -> Self {
        Self {
            http_1xx: AtomicU64::new(0),
            http_2xx: AtomicU64::new(0),
            http_3xx: AtomicU64::new(0),
            http_4xx: AtomicU64::new(0),
            http_5xx: AtomicU64::new(0),
            http_duration_buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            http_duration_ms_sum: AtomicU64::new(0),
            http_duration_count: AtomicU64::new(0),
            ws_hosts_connected: AtomicU64::new(0),
            ws_peers_connected: AtomicU64::new(0),
            relay_open_pairs: AtomicU64::new(0),
            relay_forwarded_bytes: AtomicU64::new(0),
            relay_refusals: BTreeMap::from(
                [
                    "disabled",
                    "origin",
                    "socket_limit",
                    "hello_required",
                    "bad_hello",
                    "relay_not_allowed",
                    "unauthorized",
                    "store_unavailable",
                    "bad_ticket",
                    "ticket_conflict",
                    "relay_busy",
                    "pair_expired",
                    "pair_timeout",
                ]
                .map(|reason| (reason, AtomicU64::new(0))),
            ),
            relay_ended_pairs: BTreeMap::from(
                [
                    "cancelled",
                    "closed",
                    "room_ended",
                    "unused",
                    "idle",
                    "replaced",
                    "busy",
                    "unexpected_frame",
                    "read_error",
                    "write_error",
                    "write_timeout",
                ]
                .map(|cause| (cause, AtomicU64::new(0))),
            ),
            pow_sync_pubsub: AtomicU64::new(0),
            pow_sync_pg_reconcile: AtomicU64::new(0),
            cleanup_leader_acquired: AtomicU64::new(0),
            cleanup_leader_skipped: AtomicU64::new(0),
            cleanup_succeeded: AtomicU64::new(0),
            cleanup_failed: AtomicU64::new(0),
            cleanup_wiped_urls: AtomicU64::new(0),
            cleanup_purged_links: AtomicU64::new(0),
            cleanup_purged_domains: AtomicU64::new(0),
            cleanup_purged_abuse: AtomicU64::new(0),
        }
    }

    pub fn record_http_request(&self, status_code: u16, elapsed_ms: u64) {
        match status_code {
            100..=199 => self.http_1xx.fetch_add(1, Ordering::Relaxed),
            200..=299 => self.http_2xx.fetch_add(1, Ordering::Relaxed),
            300..=399 => self.http_3xx.fetch_add(1, Ordering::Relaxed),
            400..=499 => self.http_4xx.fetch_add(1, Ordering::Relaxed),
            _ => self.http_5xx.fetch_add(1, Ordering::Relaxed),
        };
        let mut placed = false;
        for (idx, bound) in LATENCY_BUCKETS_MS.iter().enumerate() {
            if elapsed_ms <= *bound {
                self.http_duration_buckets[idx].fetch_add(1, Ordering::Relaxed);
                placed = true;
                break;
            }
        }
        if !placed {
            self.http_duration_buckets[LATENCY_BUCKETS_MS.len()].fetch_add(1, Ordering::Relaxed);
        }
        self.http_duration_ms_sum
            .fetch_add(elapsed_ms, Ordering::Relaxed);
        self.http_duration_count.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_ws_host_connected(&self) {
        self.ws_hosts_connected.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_ws_peer_connected(&self) {
        self.ws_peers_connected.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_relay_refusal(&self, reason: &'static str) {
        if let Some(count) = self.relay_refusals.get(reason) {
            count.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(crate) fn open_relay_pair(&self) -> OpenRelayPair<'_> {
        self.relay_open_pairs.fetch_add(1, Ordering::Relaxed);
        OpenRelayPair {
            metrics: self,
            cause: "cancelled",
        }
    }

    pub(crate) fn record_relay_bytes(&self, bytes: usize) {
        self.relay_forwarded_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn record_pow_sync_pubsub(&self) {
        self.pow_sync_pubsub.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_pow_sync_pg_reconcile(&self) {
        self.pow_sync_pg_reconcile.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_cleanup_leader(&self, acquired: bool) {
        if acquired {
            self.cleanup_leader_acquired.fetch_add(1, Ordering::Relaxed);
        } else {
            self.cleanup_leader_skipped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Outcome of the work itself; `record_cleanup_leader` only says who does it.
    pub fn record_cleanup_run(&self, succeeded: bool) {
        if succeeded {
            self.cleanup_succeeded.fetch_add(1, Ordering::Relaxed);
        } else {
            self.cleanup_failed.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn record_cleanup_counts(
        &self,
        wiped_urls: u64,
        purged_links: u64,
        purged_domains: u64,
        purged_abuse: u64,
    ) {
        if wiped_urls > 0 {
            self.cleanup_wiped_urls
                .fetch_add(wiped_urls, Ordering::Relaxed);
        }
        if purged_links > 0 {
            self.cleanup_purged_links
                .fetch_add(purged_links, Ordering::Relaxed);
        }
        if purged_domains > 0 {
            self.cleanup_purged_domains
                .fetch_add(purged_domains, Ordering::Relaxed);
        }
        if purged_abuse > 0 {
            self.cleanup_purged_abuse
                .fetch_add(purged_abuse, Ordering::Relaxed);
        }
    }

    /// Render standard Prometheus text exposition format (0.0.4).
    pub fn render_prometheus(
        &self,
        signaling: &SignalingMetricsSnapshot,
        pow_settings_version: u64,
    ) -> String {
        let mut out = String::with_capacity(2048);

        out.push_str("# HELP iced_http_requests_total Total HTTP requests by status class.\n");
        out.push_str("# TYPE iced_http_requests_total counter\n");
        out.push_str(&format!(
            "iced_http_requests_total{{status_class=\"1xx\"}} {}\n",
            self.http_1xx.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "iced_http_requests_total{{status_class=\"2xx\"}} {}\n",
            self.http_2xx.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "iced_http_requests_total{{status_class=\"3xx\"}} {}\n",
            self.http_3xx.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "iced_http_requests_total{{status_class=\"4xx\"}} {}\n",
            self.http_4xx.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "iced_http_requests_total{{status_class=\"5xx\"}} {}\n",
            self.http_5xx.load(Ordering::Relaxed)
        ));

        out.push_str("# HELP iced_http_request_duration_ms HTTP request duration histogram in milliseconds.\n");
        out.push_str("# TYPE iced_http_request_duration_ms histogram\n");
        let mut cumulative = 0u64;
        for (idx, bound) in LATENCY_BUCKETS_MS.iter().enumerate() {
            cumulative += self.http_duration_buckets[idx].load(Ordering::Relaxed);
            out.push_str(&format!(
                "iced_http_request_duration_ms_bucket{{le=\"{bound}\"}} {cumulative}\n"
            ));
        }
        cumulative += self.http_duration_buckets[LATENCY_BUCKETS_MS.len()].load(Ordering::Relaxed);
        out.push_str(&format!(
            "iced_http_request_duration_ms_bucket{{le=\"+Inf\"}} {cumulative}\n"
        ));
        out.push_str(&format!(
            "iced_http_request_duration_ms_sum {}\n",
            self.http_duration_ms_sum.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "iced_http_request_duration_ms_count {}\n",
            self.http_duration_count.load(Ordering::Relaxed)
        ));

        out.push_str("# HELP iced_signaling_active_connections Active local WebSocket signaling connections.\n");
        out.push_str("# TYPE iced_signaling_active_connections gauge\n");
        out.push_str(&format!(
            "iced_signaling_active_connections{{role=\"host\"}} {}\n",
            signaling.active_local_hosts
        ));
        out.push_str(&format!(
            "iced_signaling_active_connections{{role=\"peer\"}} {}\n",
            signaling.active_local_peers
        ));

        out.push_str("# HELP iced_signaling_connections_total Cumulative authenticated WebSocket signaling sessions.\n");
        out.push_str("# TYPE iced_signaling_connections_total counter\n");
        out.push_str(&format!(
            "iced_signaling_connections_total{{role=\"host\"}} {}\n",
            self.ws_hosts_connected.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "iced_signaling_connections_total{{role=\"peer\"}} {}\n",
            self.ws_peers_connected.load(Ordering::Relaxed)
        ));

        out.push_str("# HELP iced_signaling_relays_total Signaling frames relayed locally vs across cluster replicas.\n");
        out.push_str("# TYPE iced_signaling_relays_total counter\n");
        out.push_str(&format!(
            "iced_signaling_relays_total{{path=\"local\"}} {}\n",
            signaling.local_relays
        ));
        out.push_str(&format!(
            "iced_signaling_relays_total{{path=\"cross_replica\"}} {}\n",
            signaling.cross_replica_relays
        ));
        out.push_str(&format!(
            "iced_signaling_relays_total{{path=\"outbox_buffered\"}} {}\n",
            signaling.outbox_buffered
        ));
        out.push_str(&format!(
            "iced_signaling_relays_total{{path=\"outbox_enqueued\"}} {}\n",
            signaling.outbox_enqueued
        ));
        out.push_str(&format!(
            "iced_signaling_relays_total{{path=\"outbox_acked\"}} {}\n",
            signaling.outbox_acked
        ));
        out.push_str(&format!(
            "iced_signaling_relays_total{{path=\"outbox_retries\"}} {}\n",
            signaling.outbox_retries
        ));
        out.push_str(&format!(
            "iced_signaling_relays_total{{path=\"outbox_deduped\"}} {}\n",
            signaling.outbox_deduped
        ));
        out.push_str(&format!(
            "iced_signaling_relays_total{{path=\"undelivered\"}} {}\n",
            signaling.undelivered_relays
        ));

        out.push_str(
            "# HELP iced_signaling_room_events_total Cluster-wide room lifecycle control events.\n",
        );
        out.push_str("# TYPE iced_signaling_room_events_total counter\n");
        out.push_str(&format!(
            "iced_signaling_room_events_total{{event=\"freeze\"}} {}\n",
            signaling.room_freezes
        ));
        out.push_str(&format!(
            "iced_signaling_room_events_total{{event=\"rotation\"}} {}\n",
            signaling.room_rotations
        ));
        out.push_str(&format!(
            "iced_signaling_room_events_total{{event=\"close\"}} {}\n",
            signaling.room_closures
        ));

        out.push_str("# HELP iced_relay_open_pairs Open WebSocket relay pairs.\n");
        out.push_str("# TYPE iced_relay_open_pairs gauge\n");
        out.push_str(&format!(
            "iced_relay_open_pairs {}\n",
            self.relay_open_pairs.load(Ordering::Relaxed)
        ));
        out.push_str("# HELP iced_relay_forwarded_bytes_total Binary payload bytes forwarded in both directions.\n");
        out.push_str("# TYPE iced_relay_forwarded_bytes_total counter\n");
        out.push_str(&format!(
            "iced_relay_forwarded_bytes_total {}\n",
            self.relay_forwarded_bytes.load(Ordering::Relaxed)
        ));
        out.push_str("# HELP iced_relay_refusals_total Refused relay sockets by reason.\n");
        out.push_str("# TYPE iced_relay_refusals_total counter\n");
        for (reason, count) in &self.relay_refusals {
            out.push_str(&format!(
                "iced_relay_refusals_total{{reason=\"{reason}\"}} {}\n",
                count.load(Ordering::Relaxed)
            ));
        }
        out.push_str("# HELP iced_relay_ended_pairs_total WebSocket relay pairs ended by cause.\n");
        out.push_str("# TYPE iced_relay_ended_pairs_total counter\n");
        for (cause, count) in &self.relay_ended_pairs {
            out.push_str(&format!(
                "iced_relay_ended_pairs_total{{cause=\"{cause}\"}} {}\n",
                count.load(Ordering::Relaxed)
            ));
        }

        out.push_str("# HELP iced_cluster_bus_events_total Valkey Pub/Sub reconnect and state resync counters.\n");
        out.push_str("# TYPE iced_cluster_bus_events_total counter\n");
        out.push_str(&format!(
            "iced_cluster_bus_events_total{{event=\"reconnect\"}} {}\n",
            signaling.bus_reconnects
        ));
        out.push_str(&format!(
            "iced_cluster_bus_events_total{{event=\"resync\"}} {}\n",
            signaling.bus_resyncs
        ));

        out.push_str("# HELP iced_pow_settings_version Current monotonic runtime security settings version.\n");
        out.push_str("# TYPE iced_pow_settings_version gauge\n");
        out.push_str(&format!(
            "iced_pow_settings_version {pow_settings_version}\n"
        ));

        out.push_str(
            "# HELP iced_pow_settings_sync_total Runtime PoW settings updates applied by source.\n",
        );
        out.push_str("# TYPE iced_pow_settings_sync_total counter\n");
        out.push_str(&format!(
            "iced_pow_settings_sync_total{{source=\"pubsub\"}} {}\n",
            self.pow_sync_pubsub.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "iced_pow_settings_sync_total{{source=\"pg_reconcile\"}} {}\n",
            self.pow_sync_pg_reconcile.load(Ordering::Relaxed)
        ));

        out.push_str("# HELP iced_cleanup_leader_total Distributed leader-lock outcomes for background cleanup.\n");
        out.push_str("# TYPE iced_cleanup_leader_total counter\n");
        out.push_str(&format!(
            "iced_cleanup_leader_total{{outcome=\"acquired\"}} {}\n",
            self.cleanup_leader_acquired.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "iced_cleanup_leader_total{{outcome=\"skipped\"}} {}\n",
            self.cleanup_leader_skipped.load(Ordering::Relaxed)
        ));

        out.push_str(
            "# HELP iced_cleanup_runs_total Background cleanup cycles by outcome; failed ones include those that could not ask for their lock.\n",
        );
        out.push_str("# TYPE iced_cleanup_runs_total counter\n");
        out.push_str(&format!(
            "iced_cleanup_runs_total{{outcome=\"success\"}} {}\n",
            self.cleanup_succeeded.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "iced_cleanup_runs_total{{outcome=\"failed\"}} {}\n",
            self.cleanup_failed.load(Ordering::Relaxed)
        ));

        out.push_str(
            "# HELP iced_cleanup_items_total Expired/stale records purged by background cleanup.\n",
        );
        out.push_str("# TYPE iced_cleanup_items_total counter\n");
        out.push_str(&format!(
            "iced_cleanup_items_total{{kind=\"wiped_urls\"}} {}\n",
            self.cleanup_wiped_urls.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "iced_cleanup_items_total{{kind=\"purged_links\"}} {}\n",
            self.cleanup_purged_links.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "iced_cleanup_items_total{{kind=\"purged_domains\"}} {}\n",
            self.cleanup_purged_domains.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "iced_cleanup_items_total{{kind=\"purged_abuse\"}} {}\n",
            self.cleanup_purged_abuse.load(Ordering::Relaxed)
        ));

        out
    }
}
