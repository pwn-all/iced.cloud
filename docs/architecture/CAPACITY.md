# Signaling capacity and failover

These are historical load tests from before the 15 December 2026 transfer study. The figures describe individual setups. WebSocket connections, file transfer throughput and TURN capacity measure different workloads. See the [load generator](../../scripts/bench/README.md) and [browser measurements](BENCHMARKS.md).

## Three-replica cluster and failover

Measured against **3 separate `--release` `iced-api` OS processes** (`bench-api-1`, `bench-api-2`, `bench-api-3`) sharing live **PostgreSQL 19** and **Valkey 9** over real TCP HTTP and RFC 6455 WebSockets with **zero sticky sessions** (automated in CI via `crates/api/tests/multi_process_cluster_chaos.rs`):

| Benchmark Scenario | Measured Result | Latency Percentiles / Details |
| :--- | :--- | :--- |
| **Cross-Process WS Signaling Relay** (`1,000` sequential `rtc_ice_candidate` frames: Replica B → Valkey Pub/Sub → Replica A) | **1,542 frames/s** (`648.6 ms` total) | **`p50 = 0.52 ms`** · **`p95 = 1.15 ms`** · **`p99 = 1.58 ms`** (`0` dropped) |
| **Concurrent 3-Replica Room Lifecycle Burst** (`60` concurrent rooms: `POST /rooms` on A, Host WS on B, Admission + Peer WS on C, PAKE `ClientHello`, `POST /close` on A → `room_closed` on B & C) | **236.1 full rooms/s** (`254.1 ms` wall-clock, `60/60` OK) | **`p50 = 237.5 ms`** · **`p95 = 239.9 ms`** · **`p99 = 240.7 ms`** |
| **Real `SIGKILL` (`kill -9`) Failover** (Kill Replica A → Host reconnects to Replica C → Valkey roster replay → first ICE frame from Receiver on Replica B) | **48.09 ms** end-to-end recovery | **Zero disconnect** for Receiver on surviving Replica B |
| **Per-Replica Baseline RSS** (3 release `iced-api` processes under load, without optional 464k threat feeds) | **13.5 – 14.3 MiB** / replica | Scales horizontally without sticky sessions |

> See [docs/deployment/HIGH_AVAILABILITY.md](../deployment/HIGH_AVAILABILITY.md) for the PostgreSQL (Patroni + pgBouncer) and Valkey (Primary-Aware HA Endpoint) production deployment architecture.

## WebSocket capacity on one host

Measured on a single **8 vCPU (AMD EPYC 9354P) / 31 GiB RAM** `iced.cloud` host (with all **464,597** local threat-feed domains + MaxMind GeoIP MMDB loaded) driven simultaneously from **4 external WAN servers** (`84.4 ms`, `88.1 ms`, `100.1 ms`, and `116.5 ms` RTT), holding every room open across multiple 15-second heartbeat & Valkey lease renewal cycles.

> **Important distinction — Production TLS 1.3 WSS vs Direct WS:** Direct `iced-api` WebSockets isolate the Rust backend (~`18 KiB/WS`), whereas real production traffic terminates TLS 1.3 at the reverse proxy (`Nginx` / `Caddy`), which adds OpenSSL/TLS per-connection buffers (`~55–77 KiB/WSS`) and upstream loopback sockets. The table below explicitly separates **untuned Nginx** (default single-loopback cap at `16,568`), **tuned production Nginx TLS 1.3** (`infrastructure/nginx/iced.cloud.conf` + `infrastructure/sysctl/99-iced-wss.conf`), and **direct `iced-api` WS**, reporting **all 5 production stack components** (`Nginx + iced-api + iced-web + Valkey + PostgreSQL`).

### Full-Stack Production TLS 1.3 WSS Capacity (Tuned Nginx → `iced-api` → Valkey + PostgreSQL)

| Stage (4 External WAN Servers) | Target / Established WSS | Hold Drops | Tuned Nginx TLS 1.3 RSS / steady CPU | `iced-api` RSS / steady CPU | Valkey RSS / steady CPU / ops/s | `iced-web` RSS | Estimated True Physical 5-Component Stack PSS* | Server NIC RX / TX (steady) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **10k Tuned TLS 1.3 WSS** *(5,000 rooms)* | **10,000 / 10,000** (`100%`) | **`0`** (`30,042` pings) | **717.8 MiB** / `23.4%` *(was `771.7 MiB`)* | **256.2 MiB** / `33.9%` | `30.5 MiB` / `20.9%` / `7,285/s` | `76.0 MiB` | **~1.20 GiB** *(~125 KiB/WSS incl. PG)* | **1.46 / 2.32 Mbps** |
| **20k Tuned TLS 1.3 WSS** *(10,000 rooms)* | **20,000 / 20,000** (`100%`, *above the old `16,568` cap*) | **`0`** (`73,792` pings) | **1,251.6 MiB** / `53.9%` (`62.6 KiB/WSS`) | **446.9 MiB** / `67.0%` | `39.9 MiB` / `39.6%` / `14,179/s` | `76.0 MiB` | **~1.95 GiB** | **2.40 / 3.85 Mbps** |
| **30k Tuned TLS 1.3 WSS** *(15,000 rooms)* | **29,974 / 30,000** (`99.91%`, peak `28,426` simultaneous) | **`0`** (`129,079` pings) | **1,706.0 MiB** / `76.0%` (`56.9 KiB/WSS`) | **619.9 MiB** / `88.3%` | `50.8 MiB` / `46.0%` / `22,544/s` | `76.0 MiB` | **~2.60 GiB** | **4.60 / 7.51 Mbps** |
| **40k Tuned TLS 1.3 WSS** *(20,000 rooms)* | **39,898 / 40,000** (`99.75%`, peak `37,401` simultaneous, `0` Nginx errors) | **`0`** (`218,543` pings) | **2,178.9 MiB** / `105.8%` (`54.6 KiB/WSS`) | **789.1 MiB** / `93.7%` | `59.8 MiB` / `41.7%` / `23,368/s` | `76.1 MiB` | **~3.25 GiB** *(summed RSS incl. PG shared buffers: `5.04 GiB`)* | **4.86 / 8.24 Mbps** |
| **Baseline: 40k Direct WAN WS** *(no TLS proxy, 1 `iced-api`)* | **40,000 / 40,000** (`100%`) | **`0`** (`172,744` pings) | — | **810.8 MiB** / `67.1%` (`18.1 KiB/WS`) | `64.9 MiB` / `23.9%` / `14,480/s` | — | *(backend-only RSS: `875.7 MiB`)* | **3.21 / 6.78 Mbps** |
| **Historical Untuned Nginx** *(single loopback, default `16k` SSL buf)* | `16,568 / 20,000` *(proxy limit hit)* | `0` on established | `1,201.6 MiB` / `91.5%` | `373.5 MiB` / `42.9%` | `39.5 MiB` / `18.9%` / `7,021/s` | `76.0 MiB` | *(demonstrates why sysctl + 4-loopback tuning is mandatory >16k WSS)* | `4.03 / 5.78 Mbps` |

*\*Note on RAM accounting (`PSS` vs summed `VmRSS`): Summing `VmRSS` across 60 forked PostgreSQL backends counts `shared_buffers` up to 60 times (inflating PostgreSQL from ~`180 MiB` actual physical `PSS` to `1.5–1.9 GiB` summed `VmRSS`). Section 6 below measures exact Linux `/proc/<pid>/smaps_rollup` physical `PSS` directly for every component (`Nginx + iced-api + iced-web + Valkey + PostgreSQL`).*

> **WAN signaling relay latency at 40,000 concurrent TLS 1.3 WebSockets:** median end-to-end relay overhead was **`+1.3 to +7.8 ms`** above bare WAN RTT (`p50 = 92.1–92.2 ms` on `84.4 ms` base path; `p50 = 118.6 ms` on `116.5 ms` base path).

### Pre-Tuning vs Post-Tuning WebSocket Memory Footprint

| Live WAN WebSockets | Pre-Tuning `iced-api` RSS *(default 128 KiB WS buffers)* | Post-Tuning `iced-api` RSS *(8 KiB WS buffers, `mpsc(64)`)* | Reduction |
| :---: | :---: | :---: | :---: |
| **5,000 WS** *(2,500 rooms)* | `740.6 MiB` (`133 KiB/WS`) | ~`170 MiB` (`~18 KiB/WS`) | **~4.4×** |
| **10,000 WS** *(5,000 rooms)* | `1,420.3 MiB` (`136 KiB/WS`) | **`256.2 MiB`** (`18.0 KiB/WS`) | **~5.5×** |
| **20,000 WS** *(10,000 rooms)* | *(would require ~2.8 GiB)* | **`446.9 MiB`** (`18.1 KiB/WS`) | **~6.2×** |
| **40,000 WS** *(20,000 rooms)* | *(would require ~5.5 GiB)* | **`789.1–810.8 MiB`** (`18.1 KiB/WS`) | **~6.9×** |

## Reconnection and sustained load from four hosts

Measured directly with [scripts/bench/wan_soak_and_storm.mjs](../../scripts/bench/wan_soak_and_storm.mjs) against the full tuned production stack (**Nginx TLS 1.3 + `iced-api` + `iced-web` + Valkey + PostgreSQL**) using exact kernel **Proportional Set Size (`PSS`)** from `/proc/<pid>/smaps_rollup` across all 5 components:

| Scenario (4 External WAN Servers, Live TLS 1.3 WSS) | Result / Reliability | Latency / Recovery | True 5-Component Stack Physical `PSS` | Peak / Steady CPU (of 800%) | Post-Test Leaked Connections |
| :--- | :--- | :--- | :--- | :--- | :---: |
| **Thundering-Herd Reconnect Storm** (`8,000` live TLS 1.3 WSS = `4,000` rooms severed simultaneously at `t = 0`, reconnected after `1.5 s` gap) | **`7,976 / 8,000` WSS restored (`99.70%`)** · `0` post-storm drops (`12,000` pings) | **15.1–23.5 s** full burst (~460 TLS 1.3 WSS/s) · per-room full reconnect **`p50 = 833–1,065 ms`**, **`p99 = 964–1,128 ms`** | **Peak `1,076.6 MiB` total PSS** (`Nginx 558.2` + `iced-api 245.5` + `PG 178.6` + `iced-web 73.5` + `Valkey 20.8 MiB`) | Peak: `Nginx 134.1%`, `iced-api 88.4%`, `Valkey 58.7%` | **`0` hosts / `0` peers** |
| **10-Minute Continuous Production WAN Soak** (`602 s`, 40 heartbeat cycles: `2,000` held TLS 1.3 WSS + continuous room churn + **4 scheduled 25% reconnect waves** every `120 s`) | **`2,000 / 2,000` held WSS alive (`100%`, `38,080` pings)** · **`4,376 / 4,376` churn rooms OK (`100%`, `0` errors)** · **`1,000 / 1,000` wave reconnects OK (`100%`)** | Churn WAN relay **`p50 = 91.1–117.9 ms`**, **`p99 = 113.1–135.9 ms`** · wave reconnect **`p50 = 1.02–1.31 s`** | **`1,073.5 → 1,115.5 MiB` total PSS** (`+42.0 MiB` allocator arena settling over 10m; Nginx flat `557.8 MiB`, Valkey flat `17.3 MiB`, PG `183.3 MiB`, `iced-web 73.5 MiB`) | Steady avg: `iced-api 13.6%`, `Nginx 10.0%`, `Valkey 7.9%` (**~4% of 8 vCPU**) | **`0` hosts / `0` peers** |

The continuous workload ran for 602 seconds. For longer runs, set `SOAK_SECS` on the [load generator](../../scripts/bench/README.md) to the required duration in seconds.

## Earlier parallel transfers on iced.cloud

Simultaneous browser-to-browser encrypted file transfers (`SPAKE2 + X25519 + ML-KEM-768 + XChaCha20-Poly1305` in WASM, incompressible random payloads, SHA-256 verified) across all 4 external servers:

| Inter-Client Distance (RTT) | Parallel Pairs Tested | Measured Client-to-Client Speed | Live `iced.cloud` Server Load |
| :--- | :---: | :---: | :--- |
| **Same-DC / Metro** (`0.42–0.46 ms` RTT) | 2 parallel × 15 MiB | **3.95 MiB/s per pair** (`7.90 MiB/s` combined) | **`0.24%` avg CPU**, `111.8 MiB` RSS |
| **Regional WAN** (`84.4 ms` RTT) | 5 parallel × 20 MiB (`100 MiB`) | **1.83 MiB/s avg/pair** (6.72 MiB/s aggregate) | **`0.055 Mbps` RX / `0.256 Mbps` TX** avg (signaling only; **0 B/s** file payload) |
| **Intercontinental WAN** (`208.8 ms` RTT) | 6 parallel × 15 MiB | **0.53 – 1.32 MiB/s per pair** | **0 B/s** file payload on server |

## Resource planning

Valkey rejects writes when it is full, and then no request passes its rate limit. A room needs about 0.9 KiB there, and 0.4 KiB more per receiver. New rooms are limited to 20 per minute for one IPv4 address or IPv6 /64 and to 160 for an IPv6 /48. Watch `used_memory` against `maxmemory`.

One `iced-api` process accepts 50,000 signaling sockets, 128 from one IPv4 address or IPv6 /64, and 1,024 from one IPv6 /48. The limits are constants in `crates/api/src/ws.rs`; the /48 gets `IPV6_SITE_SHARES` (`crates/core/src/network.rs`) times the limit of a /64. The load tests above predate them. To repeat one from a few hosts, the test system must trust the client addresses that the load generator simulates in `X-Forwarded-For`; the bundled Nginx configuration overwrites them.

The 8 KiB read and write buffers in `crates/api/src/ws.rs` reduced measured API memory per connection from 136 KiB to 18.1 KiB at 10,000 connections. See the [Nginx configuration](../../infrastructure/nginx/iced.cloud.conf) and [kernel settings](../../infrastructure/sysctl/99-iced-wss.conf) for the tested setup.

The five components used roughly 1.1–1.2 GiB of physical RAM at 8,000–10,000 TLS connections and about 3.3 GiB at the 40,000-connection target. That run established 39,898 connections and peaked at 37,401 simultaneous connections.

Direct transfers on routes up to 50 ms RTT (when the browsers are close enough to the server not to start on the relay), or with hosted relays turned off, send no file payload through the signaling API. Hosted web rooms allow hosted relays by default. As soon as the PIN is proven, both browsers open three waiting WebSocket lanes to `/api/v1/relay` (counting as a quarter of a running pair each), and the server sends up to 240 KiB of filler text per lane to receivers at least 30 ms away to open their TCP window before the host clicks Send. Distant hosts send up to 210 KiB per lane for the same reason, on Windows once and elsewhere whenever the pointer reaches the Send button. Transfers that choose the WebSocket relay (distant pairs up to 64 MiB, routes above 50 ms RTT, or when ICE finds no path in time) carry all traffic over those lanes, consuming ingress and egress on the API host, while TURN-relayed WebRTC transfers consume ingress and egress on the TURN server. One API process allows 512 running relay pairs by default (`ICED_RELAY_MAX_PAIRS`, up to 2,560), 64 pairs per room, 128 relay sockets per IPv4 address or IPv6 /64, and 1,024 per IPv6 /48. Waiting pairs are admitted while `4 * running + waiting < 2 * ICED_RELAY_MAX_PAIRS`. A pair starts running on its first binary frame or immediately if the host dials after Send. Taking the last running place closes all remaining waiting pairs. Size relay bandwidth and sockets separately from signaling. These load tests predate the relay.
