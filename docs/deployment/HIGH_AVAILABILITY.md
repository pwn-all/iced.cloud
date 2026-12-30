# iced.cloud — High-Availability Multi-Replica Deployment Guide

The default `docker-compose.yml` is intentionally optimized for single-node self-hosting (one PostgreSQL container, one Valkey container, one `iced-api` container). The following topology distributes HTTP and signaling across replicas. The WebSocket relay has one active replica.

## 1. Multi-replica topology

```mermaid
flowchart LR
    LB["L7 Load Balancer (Caddy / HAProxy / Envoy)\n/api/v1/relay goes to one replica, everything else to any"]
    LB --> A["iced-api replica A\nICED_NODE_ID=api-a"]
    LB --> B["iced-api replica B\nICED_NODE_ID=api-b"]
    LB --> C["iced-api replica C\nICED_NODE_ID=api-c"]

    subgraph PG_HA["PostgreSQL 19 HA (Patroni + pgBouncer)"]
        PGP[("Primary")]
        PGS[("Sync Standby")]
        PGP --> PGS
    end

    subgraph VK_HA["Valkey 9 HA (Primary-Aware Endpoint)"]
        VKP[("Primary")]
        VKS1[("Replica 1")]
        VKS2[("Replica 2")]
        VKP --> VKS1 & VKS2
    end

    A & B & C --> PG_HA
    A & B & C --> VK_HA
    PROM["Prometheus"] -. "/metrics (Bearer token)" .-> A & B & C
```

## 2. Routing and signaling

HTTP requests and signaling sockets can go to any replica, without sticky sessions. The WebSocket relay is the exception: it pairs the sockets of host and receiver in the memory of one process, and the two arrive from different addresses, so sticky sessions do not bring them together. Send `/api/v1/relay` to one fixed replica, or set `ICED_RELAY_DISABLED=1` on all of them. On failure, switch the entire relay path to one healthy replica. Both pages redial lost lanes with fresh key incarnations. Without the relay, all transfers use WebRTC alone (direct or TURN), which is slower on long routes and TCP-only paths.

The load balancer must append the client address to `X-Forwarded-For`, and its own address must be in `ICED_TRUSTED_PROXIES`. Otherwise all visitors share one set of rate limits and bans.

- Set a unique `ICED_NODE_ID` per replica (or leave unset to auto-generate a unique CSPRNG `node-<id>` per process).
- Every replica subscribes to:
  - `iced:node:{node_id}` (unicast cross-replica WebSocket frame delivery)
  - `iced:cluster:broadcast` (`RoomClosed`, `RoomRotated`, `RoomFrozen`, and versioned `RuntimePowSettings` invalidation)
- Signaling sockets renew their 45 s leases every 15 s. A store error leaves the last confirmed expiry in force. Before dispatch, both sides retry temporary store failures every 250 ms for up to 15 s per message. Relay traffic on established pairs can continue during a store outage.
- **Cross-replica signaling delivery:**
  - Critical cross-replica frames (PAKE/ML-KEM handshake messages, WebRTC SDP offers/answers, approvals, rejections) are enqueued with a unique `msg_id` in the target replica's bounded Valkey outbox (`iced:outbox:{node_id}:data` + `iced:outbox:{node_id}:pending`, max 512 entries; the outbox expires 60s after the last message was added) **before** firing the Valkey Pub/Sub doorbell.
  - Receivers hand the frame to the send queue of the target WebSocket first and then explicitly ACK (`outbox_ack`: atomic `ZREM` + `HDEL`), while tracking recently processed `msg_id` values in a bounded deduplication cache (60s after the last attempt) so Pub/Sub + retry races do not deliver duplicate frames. They also ACK a frame whose socket is gone, because a retry cannot reach it.
  - Live ICE candidates go straight to Pub/Sub. If no subscriber is listening and the target is still live, the sender buffers the candidate in the outbox.
  - Room lifecycle events (`RoomClosed`, `RoomFrozen`, `RoomRotated`) do not use the outbox. A rotation carries only `room_uid` so each replica reads the current invitation and epoch from Valkey. They are best-effort broadcasts, and every replica compares its rooms with Valkey every 15s and after a Pub/Sub reconnect.
  - Non-destructive `outbox_claim_due` runs on startup, Pub/Sub reconnect, and a 500ms retry tick (re-scheduling un-ACKed messages after a 1.5s backoff rather than popping/losing them on crash).
  - A crashed replica cannot report that its receivers are gone. The replica of the host compares the receivers it announced with the live leases every 15s and sends `peer_disconnected` for those that ran out, at most about a minute after the crash. Running direct transfers are not affected.
  - An ACK ends outbox retries once the replica queues the frame or gives up on a gone or stalled socket. It does not confirm browser delivery. If the socket breaks before the frame is written, the frame is lost with it. A host that reconnects gets the list of its peers again; receivers that were in the middle of the handshake with the old connection are disconnected and join again.
  - The cluster listener disconnects a socket whose queue of 64 frames stays full for 50 ms, so that one stalled browser cannot hold up the rooms of all others.
- **Idempotent invitation rotation recovery:**
  - `POST /api/v1/rooms/rotate` atomically stores `last_rotation` (capturing `old_room_id`, constant-time `old_host_token_verifier`, `new_room_id`, and `rotation_epoch`) inside the same CAS commit and keeps the retired `room:alias:{old_room_id}` pointer for 5 minutes (capped by room TTL).
  - If the HTTP response is lost mid-flight after Valkey commits, an authenticated Host retry against the old `room_id` deterministically recovers the committed `new_room_id`, while all public/admission endpoints strictly reject the retired ID.
- Health checks for your load balancer:
  - Liveness: `GET /healthz`
  - Readiness: `GET /readyz` (verifies PostgreSQL + Valkey connectivity)

## 3. Valkey High-Availability & Correctness Requirements

Valkey stores strictly ephemeral correctness state (room state, monotonic fencing generation counters, host/peer leases, peer rosters, PoW challenges, rate limits, sessions) with disk persistence disabled (`save ""`, `appendonly no`).

- **Memory policy (`noeviction`):**
  - `infrastructure/docker/valkey.conf` sets `maxmemory-policy noeviction`. Never use `volatile-lru` or `allkeys-lru` on the correctness store: evicting a generation counter or room state independently of a live lease breaks fencing invariants.
  - Size `maxmemory` with operational headroom, alert on `used_memory` saturation and `evicted_keys > 0`, and place any optional disposable cache on a separate instance.
- **Client topology support (important limitation):**
  - `iced-api` connects via a single `VALKEY_URL` using `redis::Client` / `ConnectionManager`. It does **not** currently implement native Valkey Sentinel discovery or native Valkey Cluster `MOVED`/`ASK` slot routing.
  - For redundant primary deployments, place `VALKEY_URL` behind a primary-aware endpoint or managed HA Valkey service that preserves authentication, Lua script execution, and Pub/Sub semantics across failovers.
  - Failover duration and recovery time depend on your external Valkey failover layer (no fixed `< 5 s` SLA is guaranteed by `iced-api`). `ValkeyClusterBus` reconnects with exponential backoff, claims due entries from `iced:outbox:{node_id}:pending`, and runs `reconcile_local_rooms` (also triggered independently every 15s).
  - Verified in CI by `crates/api/tests/failover_partition_soak.rs`, which exercises real TCP network partitions against both PostgreSQL and Valkey via a kill-switch proxy, verifies `pg_try_advisory_lock` cleanup fencing, checks that frames in the outbox arrive after a partition + idempotent rotation recovery, and runs a sustained cross-replica soak test.
  - **Async replication caveat:** If an ungraceful primary failover drops unreplicated writes, in-flight rooms or sessions may require clients to reconnect; all per-room Lua scripts use `{room_uid}` hash tags so future native cluster support avoids `CROSSSLOT` errors on per-room keys (note `room:alias:{public_room_id}` is intentionally keyed by public ID).

## 4. Eliminating the PostgreSQL Single Point of Failure

PostgreSQL holds encrypted links, issued-ID uniqueness registry, abuse reports, optional Passkey accounts, and versioned `runtime_security_settings`.

- **Recommended HA mode:** PostgreSQL 19 Primary + Synchronous Standby managed by **Patroni** (with `etcd`/`Consul` DCS) fronted by **pgBouncer** with **session pooling** (`pool_mode = session`, with a pool of at least `replicas * ICED_PG_MAX_CONNECTIONS` server connections). Do not use transaction pooling: `iced-api` has one `DATABASE_URL`, and its cleanup and migrations take session-level advisory locks. With transaction pooling, a lock can stay behind on a pooled connection, and the cleanup then no longer deletes expired data.
- **Consistency guarantees:**
  - One-time / N-time link open decrements execute inside a single conditional SQL `UPDATE ... RETURNING` on the primary, with an optimistic access-policy guard.
  - `RuntimePowSettings` commits a strictly monotonic microsecond timestamp version (`GREATEST(NOW(), updated_at + 1us)`) to PostgreSQL first, broadcasts over Valkey Pub/Sub, and reconciles every 30s using `update_if_newer(settings, version)` so lagging read replicas can never revert a newer setting.
  - Background expiration & retention cleanup acquires **both** a Valkey leader lease (`lock:cleanup:main`, renewed every 20s, fenced `compare_and_del` on release) **and** a resource-level PostgreSQL session advisory lock (`pg_try_advisory_lock`) on a dedicated connection so at most **1 replica** executes cleanup SQL concurrently even if Valkey lock renewal drops mid-cycle.

## 5. Privacy-Preserving Monitoring & Alerts

Configure `ICED_METRICS_TOKEN` on every replica and scrape `/metrics` with [infrastructure/monitoring/prometheus.yml](../../infrastructure/monitoring/prometheus.yml). Recommended alert rules:

- `increase(iced_relay_refusals_total{reason="relay_busy"}[5m]) > 0` — the relay is refusing new pairs or pending sockets. Check `iced_relay_open_pairs` (waiting and running) and `rate(iced_relay_forwarded_bytes_total[5m])` on the relay replica.
- `increase(iced_signaling_relays_total{path="undelivered"}[5m]) > 0` — frames aimed at dead/expired replica leases.
- `increase(iced_cluster_bus_events_total{event="reconnect"}[5m]) > 3` — Valkey Pub/Sub instability.
- `rate(iced_http_requests_total{status_class="5xx"}[5m]) > 0.01` — backend errors.
- `increase(iced_cleanup_runs_total{outcome="success"}[10m]) == 0` — no replica completes the expiration cleanup.
- `increase(iced_cleanup_runs_total{outcome="failed"}[10m]) > 0` — something could not be deleted, or a replica could not ask for the cleanup lock.
