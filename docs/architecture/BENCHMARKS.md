# Performance measurements

[Direct P2P comparison](P2P.md) · [Browser comparison](TRANSFERS.md) · [500 MiB transfers](#500-mib-file-transfers) · [Crypto and memory](#crypto-and-memory) · [Earlier capacity tests](CAPACITY.md)

The [cross-service study](TRANSFERS.md) times file selection through download. The tests below start at sender approval and measure the transport. Keep these clocks separate.

These 500 MiB tests predate the 16 December release. For rate control on direct paths, the WebSocket relay on TCP-only paths and the before/after runs against iced.cloud, see [P2P-RATE](P2P-RATE.md).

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

![Median file rates for the three routes between B and C](charts/routes.svg)

**Method.** A and B each had eight vCPUs, C had two. Playwright loaded the test build in Chromium 160 and used live iced.cloud rooms and signaling. The receiver used an iPhone user agent and viewport with OPFS storage. Physical iPhones and Safari were outside this series. Each sender reused its own random 500 MiB file. Direct runs used automatic ICE. Relay runs restricted both browsers to a temporary TCP relay on A without TLS or to the hosted US TCP/TLS options. We added no artificial delay.

The timer ran from sender approval to sender completion, polled every 0.5 s, including connection setup. We divided 500 MiB by each elapsed time and took the median of the individual rates. The peak is a short-lived UI reading. RTT shows the range of nonzero per-run medians. After timing, the receiver checked all 524,288,000 bytes by length and SHA-256.

**[All 18 attempts](transfers-500MiB.csv).** Twelve files passed. Two browsers failed to launch until fonts were installed. One room creation timed out. Two transfers exhausted the receiver’s private storage quota. Subsequent runs on C used a fresh persistent profile. One C → A transfer disconnected at 62% and passed on retry. The cause is unresolved. Only verified runs contribute to the speed table.

### Concurrent high-latency soak

A separate test ran two overlapping Chromium pairs in isolated network namespaces on one Linux host with live TURN TCP/TLS. Each run started fresh browsers. We increased the artificial delay from 35 to 114 ms per shaped leg and back four times in the first 18 transfers. The last two used constant delay. Across the pairs we observed about **30 min 55 s** of active transfer time, counting overlaps once from sampled progress. [All 20 files](soak-500MiB.csv) passed SHA-256 (10,000 MiB). Median per-file throughput was **2.89 MiB/s** (2.10–3.37 MiB/s). This measures repeated transfers under load. It does not establish the maximum number of simultaneous rooms or endurance of a single browser session.

## Crypto and memory

We ran the native Rust benchmark three times on 15 December 2026 at tag `v1.0.5`. The machine ran Debian 13, kernel `6.12.117+deb13-amd64`, Rust 1.100.1 and an AMD EPYC 9354P with eight allocated vCPUs. These single-threaded native measurements exclude WebRTC, disk, and browser overhead.

```bash
cargo run --locked --release -p iced-crypto --example bench_protocol
```

| Operation | Median | Range |
| --- | ---: | ---: |
| Hybrid handshake, 200 per run | 0.51 ms | 0.51–0.56 ms |
| Frame seal, 256 MiB | 543.5 MiB/s | 521.5–552.1 |
| Frame open, 256 MiB | 1,075.6 MiB/s | 1,022.7–1,083.9 |
| Streaming seal and open, 1 GiB | 584.1 MiB/s | 572.7–593.3 |
| Lane key derivation | 10.97 µs | 10.75–13.22 |
| Directional rekey | 13.22 µs | 13.10–14.85 |

The [benchmark](../../crates/crypto/examples/bench_protocol.rs) uses 64 KiB frames. Median process RSS was 2.64 MiB at the end and peak RSS was 258.82 MiB. The buffered frame test holds many allocations at once. [Individual measurements](crypto.csv)

### Live service memory

We sampled the main processes on the live iced.cloud host five times, roughly five seconds apart at 16:17 UTC on 15 December 2026. All five samples showed **211.7 MiB** for `iced-api` (216,760 KiB) and **93.1 MiB** for `iced-web` (95,352 KiB). This snapshot covers the running deployment, which can differ from the release build. RSS includes shared pages. It excludes separate database, cache and relay processes. Use the [capacity study](CAPACITY.md) for the earlier whole-stack PSS measurements.
