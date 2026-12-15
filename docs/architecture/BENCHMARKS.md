# iced.cloud — Performance & Memory Benchmarks

## 500 MiB file transfers

On 15 December 2026 we ran the updated WebRTC client on three Linux servers in Germany. The closest pair reached **30.05 MiB/s** over a full file. For the same B → C payload, median throughput was **13.79 MiB/s through Germany** and **4.86 MiB/s through the US**. These are small samples with different relay configurations. They cannot isolate the effect of distance or predict a particular phone’s speed.

| Path | Verified files | RTT during transfer (ms) | Median time (s) | Median rate (MiB/s) | Range (MiB/s) | Highest displayed peak (MiB/s) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| A → B, direct UDP | 3 | 1 | 17.68 | 28.28 | 20.15–30.05 | 65.7 |
| B → C, direct UDP | 2 | 6–12 | 38.28 | 13.10 | 12.41–13.79 | 21.6 |
| B → C, German TURN TCP | 3 | 6–10 | 36.27 | 13.79 | 13.61–14.19 | 21.3 |
| B → C, US TURN TCP/TLS | 2 | 183–192 | 103.25 | 4.86 | 4.59–5.12 | 7.4 |
| C → A, direct UDP | 1 | 7 | 36.86 | 13.56 | — | 19.4 |
| A → C, direct UDP | 1 | 10 | 40.95 | 12.21 | — | 18.9 |

**Method.** A and B each had eight vCPUs, C had two. Playwright loaded the test build in Chromium 160 and used live iced.cloud rooms and signaling. The receiver used an iPhone user agent and viewport with OPFS storage. Physical iPhones and Safari were outside this series. Each sender reused its own random 500 MiB file. Direct runs used automatic ICE. Relay runs restricted both browsers to a temporary TCP relay on A without TLS or to the hosted US TCP/TLS options. We added no artificial delay.

The timer ran from sender approval to sender completion, polled every 0.5 s, including connection setup. We divided 500 MiB by each elapsed time and took the median of the individual rates. The peak is a short-lived UI reading. RTT shows the range of nonzero per-run medians. After timing, the receiver checked all 524,288,000 bytes by length and SHA-256.

**[All 18 attempts](transfers-500MiB.csv).** Twelve files passed. Two browsers failed to launch until fonts were installed. One room creation timed out. Two transfers exhausted the receiver’s private storage quota. Subsequent runs on C used a fresh persistent profile. One C → A transfer disconnected at 62% and passed on retry. The cause is unresolved. Only verified runs contribute to the speed table.

### Concurrent high-latency soak

A separate test ran two overlapping Chromium pairs in isolated network namespaces on one Linux host with live TURN TCP/TLS. Each run started fresh browsers. We increased the artificial delay from 35 to 114 ms per shaped leg and back four times in the first 18 transfers. The last two used constant delay. Across the pairs we observed about **30 min 55 s** of active transfer time, counting overlaps once from sampled progress. [All 20 files](soak-500MiB.csv) passed SHA-256 (10,000 MiB). Median per-file throughput was **2.89 MiB/s** (2.10–3.37 MiB/s). This measures repeated transfers under load. It does not establish the maximum number of simultaneous rooms or endurance of a single browser session.

## Earlier measurements

The crypto and memory tests below used `crates/crypto/examples/bench_protocol.rs` and live systemd services (`iced-api` and `iced-web`).

## Test Environment

| Parameter | Value |
| :--- | :--- |
| **CPU** | AMD EPYC 9354P (8 vCPUs allocated, single-threaded crypto benchmark) |
| **Kernel / OS** | Linux `6.12.117+deb13-amd64` (Debian 13 Trixie) |
| **Rust Toolchain** | `rustc 1.100.1` (`--release`, `lto = true`, `codegen-units = 1`) |
| **Node.js Runtime** | `v26.15.0` LTS (`SvelteKit 3.5.2`, `Vite 8.4.2`) |

## 1. Hybrid Post-Quantum Protocol Throughput (Single Thread, Release)

Measured with:

```bash
cargo run --locked --release -p iced-crypto --example bench_protocol
```

| Operation | Measured Result | Notes |
| :--- | :--- | :--- |
| **Full Hybrid PQ Handshake** (`SPAKE2 + X25519 + ML-KEM-768 + HKDF-SHA-384`) | **0.53 ms / handshake** (**1,869 handshakes/s**) | Complete 3-message (`ClientHello` → `ServerHello` → `ClientConfirm`) mutual authentication |
| **XChaCha20-Poly1305 Frame Open** (64 KiB chunks, 256 MiB) | **1,108.4 MiB/s** | Authenticated decryption + AAD + monotonic sequence verification |
| **XChaCha20-Poly1305 Frame Seal** (64 KiB chunks, 256 MiB) | **174.5 MiB/s** | Allocation-heavy buffered vector benchmark (allocates 4,096 wire buffers) |
| **Combined 1 GiB Streaming Seal + Open** (64 KiB chunks) | **585.4 MiB/s** | End-to-end encrypt + decrypt (~1.17 GiB/s combined crypto bandwidth) |
| **Parallel Lane Derivation** (`derive_lane`, HKDF-SHA-384) | **12.36 µs / lane** | Independent `L1..L8` keys + nonce salts + rekey chain |
| **Directional Rekey Roundtrip** (`seal_rekey_and_ratchet` + RX ratchet) | **14.75 µs / rekey** | Atomic per-direction epoch ratchet + key zeroization |
| **Steady-State Streaming Process RSS** (`VmRSS` after 1 GiB transfer) | **2.63 MiB** | Constant memory footprint regardless of file size |

## 2. Live Production Server RAM Footprint

Measured directly on live `https://iced.cloud` via `ps -o pid,comm,rss,vsz` with **464,573** active phishing/malware domains (`ArcSwap` in-memory snapshot), **1,342** Tor exit nodes, and **MaxMind GeoLite2-Country MMDB** loaded:

| Service | Runtime | Steady-State RSS | Docker Memory Limit |
| :--- | :--- | :--- | :--- |
| **`iced-api`** | Rust `1.100.1` (`Axum` + `SQLx` + `Valkey` + 464k Threat Feeds + GeoIP) | **88.6 MiB** (`90,744 KiB`) | `1536 MiB` |
| **`iced-web`** | Node.js `26.15.0` LTS (`SvelteKit 3` SSR) | **77.2 MiB** (`79,056 KiB`) | `256 MiB` |

> **Why is `iced-api` RAM so low?**
> Because iced.cloud stores **zero uploaded files** on the server — WebRTC transfers use direct or TURN-relayed paths, and the signaling API holds only compact in-memory threat-feed hash sets (`ArcSwap`), MaxMind MMDB pages, and lightweight async signaling handles.

## 3. Real Cross-WAN File Transfer Benchmarks (200 KiB & 100 MiB, Interleaved Multi-Run)

Measured end-to-end across two separate Linux servers over the public internet using identical headless Chromium instances on both sender and receiver, fresh incompressible random payloads (`/dev/urandom`), interleaved round-robin execution (`iced.cloud → Wormhole → Send → FilePizza` per round to avoid time-of-day bias), and **SHA-256 bit-exact verification** on every downloaded file (**38 / 38 verified**).

### Cross-Server WAN Testbed

| Parameter | Value |
| :--- | :--- |
| **Sender Node (Server A)** | AMD EPYC 9354P (Debian 13, Chromium headless, live `https://iced.cloud`) |
| **Receiver Node (Server B)** | 8 vCPU / 31 GiB RAM (Ubuntu, Chromium headless, separate provider/region) |
| **Measured WAN Latency (RTT)** | **84.4 ms avg** (`min 84.2 ms / max 84.9 ms / mdev 0.18 ms`, `0%` packet loss) |
| **Raw TCP/HTTP Baseline** | **200 KiB:** `0.53 s` (`0.37 MiB/s`) · **100 MiB:** `2.88 s` (`34.7 MiB/s` / `291 Mbps`) |
| **Test Payloads** | `204,800 B` (`200 KiB`) & `104,857,600 B` (`100 MiB`) incompressible random data |

### Small File — 200 KiB (`204,800 B`, `N = 5` interleaved runs each)

| Service | Transport & Cryptography | Median E2E Time | Mean ± StdDev | Min – Max E2E | Server File Storage | SHA-256 Match |
| :--- | :--- | :---: | :---: | :---: | :--- | :---: |
| **Send** (`send.vis.ee`) | Server HTTP upload → download (`AES-128-GCM` E2EE) | **3.58 s** | `3.58 ± 0.11 s` | `3.47 – 3.73 s` | Temporary ciphertext | `5 / 5` |
| **iced.cloud** *(live)* | Direct WebRTC P2P + **SPAKE2 + X25519 + ML-KEM-768 + XChaCha20-Poly1305** (WASM) | **4.29 s** | `4.32 ± 0.12 s` | `4.21 – 4.52 s` | **None (0 B)** | `5 / 5` |
| **FilePizza** (`file.pizza`) | Direct WebRTC P2P (DTLS-only, no PAKE / no PQ) | **4.94 s** | `4.92 ± 0.28 s` | `4.50 – 5.23 s` | **None (0 B)** | `5 / 5` |
| **Wormhole.app** | Cloud-relay streaming (`AES-128-GCM` E2EE) | **5.66 s** | `5.69 ± 0.23 s` | `5.40 – 6.05 s` | Temporary ciphertext (24h) | `5 / 5` |

### Large File — 100 MiB (`104,857,600 B`, `N = 5` for iced/Wormhole/Send; `N = 3` for FilePizza)

| Service | Transport & Cryptography | Median E2E Time | Mean ± StdDev | Min – Max E2E | Implied Median E2E Rate | Server File Storage | SHA-256 Match |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- | :---: |
| **Wormhole.app** | Cloud-relay streaming (`AES-128-GCM` E2EE) | **27.35 s** | `27.64 ± 0.92 s` | `26.86 – 29.24 s` | `3.66 MiB/s` | Temporary ciphertext (24h) | `5 / 5` |
| **iced.cloud** *(live)* | Direct WebRTC P2P + **SPAKE2 + X25519 + ML-KEM-768 + XChaCha20-Poly1305** (WASM, adaptive multi-lane) | **27.68 s** | **`27.49 ± 4.83 s`** | **`22.45`** – `34.75 s` | `3.61 MiB/s` (`4.45 MiB/s` best) | **None (0 B)** | `5 / 5` |
| **Send** (`send.vis.ee`) | Server HTTP upload → download (`AES-128-GCM` E2EE) | **60.82 s** | `50.30 ± 15.79 s` | `28.28 – 62.27 s` | `1.64 MiB/s` | Temporary ciphertext | `5 / 5` |
| **FilePizza** (`file.pizza`) | Direct WebRTC P2P (DTLS-only, single channel) | **128.69 s** | `134.97 ± 38.16 s` | `100.34 – 175.88 s` | `0.78 MiB/s` | **None (0 B)** | `3 / 3` |

### Key Takeaways & Honest Limitations

- **200 KiB small-file trade-off:** Plain HTTP upload/download (`Send`, `3.58 s` median) finishes `~0.7 s` faster than `iced.cloud` (`4.29 s` median) because `iced.cloud` performs room setup, full `SPAKE2 + X25519 + ML-KEM-768` mutual authentication, explicit Host approval, and WebRTC ICE negotiation before sending bytes. `iced.cloud` still finishes faster end-to-end than `FilePizza` (`4.94 s`) and `Wormhole.app` (`5.66 s`) while keeping **0 B** on any server.
- **100 MiB large-file performance (`N = 5`):** `iced.cloud` (`mean 27.49 s`, `median 27.68 s`, `best 22.45 s`) is **statistically on par with cloud-relay streaming (`Wormhole.app`, `mean 27.64 s`, `median 27.35 s`)**, **2.2× faster median than `Send` (`60.82 s`)**, and **4.6× faster median than single-channel WebRTC (`FilePizza`, `128.69 s`)** — while storing **zero bytes** on any server and adding hybrid post-quantum E2EE.
- **Variance honesty:** Direct UDP/SCTP multi-lane adaptation over public WAN exhibits higher run-to-run variance on 100 MiB (`σ = 4.83 s`, range `22.45–34.75 s`) than Wormhole's TCP/CDN cloud relay (`σ = 0.92 s`), though far lower variance than `Send` (`σ = 15.79 s`) and `FilePizza` (`σ = 38.16 s`).
- **Honest ceiling vs raw TCP:** Raw unencrypted TCP reaches `34.7 MiB/s` on the same `84.4 ms` path. Browser WebRTC SCTP/DTLS pacing and Web Worker IPC overhead currently bound in-browser P2P well below raw kernel TCP on high-BDP WAN links, though on low-latency LAN links (`<1 ms` RTT) multi-lane WebRTC scales dramatically higher.
- **Methodology note:** Public competitor timings reflect live production instances (`wormhole.app`, `file.pizza`, `send.vis.ee`) measured on 2026-12-14 in interleaved rounds from the same two hosts; external CDN/server load varies over time. `iced.cloud` E2E times include navigation, PAKE/PQ handshake, host approval, ICE negotiation, encrypted transfer, and SHA-256 verification.

## 4. Multi-Replica 3-Process Cluster Load & `SIGKILL` Failover Benchmarks

Measured against **3 separate `--release` `iced-api` OS processes** (`bench-api-1`, `bench-api-2`, `bench-api-3`) sharing live **PostgreSQL 19** and **Valkey 9** over real TCP HTTP and RFC 6455 WebSockets with **zero sticky sessions** (automated in CI via `crates/api/tests/multi_process_cluster_chaos.rs`):

| Benchmark Scenario | Measured Result | Latency Percentiles / Details |
| :--- | :--- | :--- |
| **Cross-Process WS Signaling Relay** (`1,000` sequential `rtc_ice_candidate` frames: Replica B → Valkey Pub/Sub → Replica A) | **1,542 frames/s** (`648.6 ms` total) | **`p50 = 0.52 ms`** · **`p95 = 1.15 ms`** · **`p99 = 1.58 ms`** (`0` dropped) |
| **Concurrent 3-Replica Room Lifecycle Burst** (`60` concurrent rooms: `POST /rooms` on A, Host WS on B, Admission + Peer WS on C, PAKE `ClientHello`, `POST /close` on A → `room_closed` on B & C) | **236.1 full rooms/s** (`254.1 ms` wall-clock, `60/60` OK) | **`p50 = 237.5 ms`** · **`p95 = 239.9 ms`** · **`p99 = 240.7 ms`** |
| **Real `SIGKILL` (`kill -9`) Failover** (Kill Replica A → Host reconnects to Replica C → Valkey roster replay → first ICE frame from Receiver on Replica B) | **48.09 ms** end-to-end recovery | **Zero disconnect** for Receiver on surviving Replica B |
| **Per-Replica Baseline RSS** (3 release `iced-api` processes under load, without optional 464k threat feeds) | **13.5 – 14.3 MiB** / replica | Scales horizontally without sticky sessions |

> See [docs/deployment/HIGH_AVAILABILITY.md](../deployment/HIGH_AVAILABILITY.md) for the PostgreSQL (Patroni + pgBouncer) and Valkey (Primary-Aware HA Endpoint) production deployment architecture.

## 5. Single-Server External WAN Capacity — Full-Stack Production TLS 1.3 WSS vs Direct WS (4 External Generators)

Measured on a single **8 vCPU (AMD EPYC 9354P) / 31 GiB RAM** `iced.cloud` host (`76.13.30.7`, with all **464,597** local threat-feed domains + MaxMind GeoIP MMDB loaded) driven simultaneously from **4 external WAN servers** (`84.4 ms`, `88.1 ms`, `100.1 ms`, and `116.5 ms` RTT), holding every room open across multiple 15-second heartbeat & Valkey lease renewal cycles.

> **Important distinction — Production TLS 1.3 WSS vs Direct WS:** Direct `iced-api` WebSockets isolate the Rust backend (~`18 KiB/WS`), whereas real production traffic terminates TLS 1.3 at the reverse proxy (`Nginx` / `Caddy`), which adds OpenSSL/TLS per-connection buffers (`~55–77 KiB/WSS`) and upstream loopback sockets. The table below explicitly separates **untuned Nginx** (default single-loopback cap at `16,568`), **tuned production Nginx TLS 1.3** (`infrastructure/nginx/iced.cloud.conf` + `infrastructure/sysctl/99-iced-wss.conf`), and **direct `iced-api` WS**, reporting **all 5 production stack components** (`Nginx + iced-api + iced-web + Valkey + PostgreSQL`).

### Full-Stack Production TLS 1.3 WSS Capacity (Tuned Nginx → `iced-api` → Valkey + PostgreSQL)

| Stage (4 External WAN Servers) | Target / Established WSS | Hold Drops | Tuned Nginx TLS 1.3 RSS / steady CPU | `iced-api` RSS / steady CPU | Valkey RSS / steady CPU / ops/s | `iced-web` RSS | Estimated True Physical 5-Component Stack PSS* | Server NIC RX / TX (steady) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **10k Tuned TLS 1.3 WSS** *(5,000 rooms)* | **10,000 / 10,000** (`100%`) | **`0`** (`30,042` pings) | **717.8 MiB** / `23.4%` *(was `771.7 MiB`)* | **256.2 MiB** / `33.9%` | `30.5 MiB` / `20.9%` / `7,285/s` | `76.0 MiB` | **~1.20 GiB** *(~125 KiB/WSS incl. PG)* | **1.46 / 2.32 Mbps** |
| **20k Tuned TLS 1.3 WSS** *(10,000 rooms)* | **20,000 / 20,000** (`100%`, *shattered old `16,568` cap*) | **`0`** (`73,792` pings) | **1,251.6 MiB** / `53.9%` (`62.6 KiB/WSS`) | **446.9 MiB** / `67.0%` | `39.9 MiB` / `39.6%` / `14,179/s` | `76.0 MiB` | **~1.95 GiB** | **2.40 / 3.85 Mbps** |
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

## 6. 4-Server Thundering-Herd Reconnect Storm & Continuous WAN Soak (True Full-Stack `PSS`)

Measured directly with [scripts/bench/wan_soak_and_storm.mjs](../../scripts/bench/wan_soak_and_storm.mjs) against the full tuned production stack (**Nginx TLS 1.3 + `iced-api` + `iced-web` + Valkey + PostgreSQL**) using exact kernel **Proportional Set Size (`PSS`)** from `/proc/<pid>/smaps_rollup` across all 5 components:

| Scenario (4 External WAN Servers, Live TLS 1.3 WSS) | Result / Reliability | Latency / Recovery | True 5-Component Stack Physical `PSS` | Peak / Steady CPU (of 800%) | Post-Test Leaked Connections |
| :--- | :--- | :--- | :--- | :--- | :---: |
| **Thundering-Herd Reconnect Storm** (`8,000` live TLS 1.3 WSS = `4,000` rooms severed simultaneously at `t = 0`, reconnected after `1.5 s` gap) | **`7,976 / 8,000` WSS restored (`99.70%`)** · `0` post-storm drops (`12,000` pings) | **15.1–23.5 s** full burst (~460 TLS 1.3 WSS/s) · per-room full reconnect **`p50 = 833–1,065 ms`**, **`p99 = 964–1,128 ms`** | **Peak `1,076.6 MiB` total PSS** (`Nginx 558.2` + `iced-api 245.5` + `PG 178.6` + `iced-web 73.5` + `Valkey 20.8 MiB`) | Peak: `Nginx 134.1%`, `iced-api 88.4%`, `Valkey 58.7%` | **`0` hosts / `0` peers** |
| **10-Minute Continuous Production WAN Soak** (`602 s`, 40 heartbeat cycles: `2,000` held TLS 1.3 WSS + continuous room churn + **4 scheduled 25% reconnect waves** every `120 s`) | **`2,000 / 2,000` held WSS alive (`100%`, `38,080` pings)** · **`4,376 / 4,376` churn rooms OK (`100%`, `0` errors)** · **`1,000 / 1,000` wave reconnects OK (`100%`)** | Churn WAN relay **`p50 = 91.1–117.9 ms`**, **`p99 = 113.1–135.9 ms`** · wave reconnect **`p50 = 1.02–1.31 s`** | **`1,073.5 → 1,115.5 MiB` total PSS** (`+42.0 MiB` allocator arena settling over 10m; Nginx flat `557.8 MiB`, Valkey flat `17.3 MiB`, PG `183.3 MiB`, `iced-web 73.5 MiB`) | Steady avg: `iced-api 13.6%`, `Nginx 10.0%`, `Valkey 7.9%` (**~4% of 8 vCPU**) | **`0` hosts / `0` peers** |

> **Honest scope note on multi-hour soak duration:** The continuous soak above was executed live for **10 minutes (`602 s`, 40 lease/heartbeat cycles, 4 reconnect waves, 4,376 full room lifecycles)** — not a multi-hour overnight run. Operators who want to validate 4-hour, 12-hour, or 24-hour memory stability on their own target hardware can run the exact same generator with `SOAK_SECS=14400` or `SOAK_SECS=86400` using [scripts/bench/README.md](../../scripts/bench/README.md).

## 7. Real Cross-Server Bidirectional P2P File Transfer Mesh (Live `https://iced.cloud`)

Simultaneous browser-to-browser encrypted file transfers (`SPAKE2 + X25519 + ML-KEM-768 + XChaCha20-Poly1305` in WASM, incompressible random payloads, SHA-256 verified) across all 4 external servers:

| Inter-Client Distance (RTT) | Parallel Pairs Tested | Measured Client-to-Client Speed | Live `iced.cloud` Server Load |
| :--- | :---: | :---: | :--- |
| **Same-DC / Metro** (`0.42–0.46 ms` RTT) | 2 parallel × 15 MiB | **3.95 MiB/s per pair** (`7.90 MiB/s` combined) | **`0.24%` avg CPU**, `111.8 MiB` RSS |
| **Regional WAN** (`84.4 ms` RTT) | 5 parallel × 20 MiB (`100 MiB`) | **1.83 MiB/s avg/pair** (**`6.72 MiB/s`** aggregate; single 100 MiB = **`3.61 MiB/s` median / `4.45 MiB/s` best E2E**) | **`0.055 Mbps` RX / `0.256 Mbps` TX** avg (signaling only; **0 B/s** file payload) |
| **Intercontinental WAN** (`208.8 ms` RTT) | 6 parallel × 15 MiB | **0.53 – 1.32 MiB/s per pair** | **0 B/s** file payload on server |

> **Key engineering takeaways:**
> 1. Compact `8 KiB` WebSocket read/write buffers (`crates/api/src/ws.rs`) reduced `iced-api` RAM per WebSocket by **~5.5–6.9×** (`136 KiB/WS` → `18.1 KiB/WS`), while tuned Nginx TLS 1.3 (`ssl_buffer_size 4k`, `proxy_buffering off`, `reuseport backlog=8192`, 4 loopback upstreams in [infrastructure/nginx/iced.cloud.conf](../../infrastructure/nginx/iced.cloud.conf) + [infrastructure/sysctl/99-iced-wss.conf](../../infrastructure/sysctl/99-iced-wss.conf)) lifts real production TLS 1.3 WSS capacity from the untuned `16,568` wall to **39,898 / 40,000 established TLS 1.3 WSS** (`~3.25 GiB` total 5-component physical RAM, `0` hold drops, `0` Nginx errors).
> 2. **Full-stack planning rule of thumb:** Budget roughly **`~1.1–1.2 GiB` total physical RAM** for the complete 5-component production stack at **8,000–10,000 live TLS 1.3 WSS** (`4,000–5,000` concurrent P2P rooms), or **`~3.3 GiB` total physical RAM** at **40,000 live TLS 1.3 WSS** (`20,000` rooms) — roughly `~80–125 KiB/WSS` end-to-end across TLS proxy + Rust API + Valkey + PostgreSQL + SSR web.
> 3. **Signaling and relay capacity.** Direct transfers send no file payload through the signaling API. Hosted web rooms allow TURN by default. Each relayed transfer consumes ingress and egress on the TURN server. Size that service separately from the WebSocket benchmarks above.
