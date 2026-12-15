# WebRTC client experiments with 500 MiB files

15 December 2026 · [Follow-up observations](p2p-direct.csv) · [First series](p2p-feedback.csv) · [Earlier public-site tests](P2P.md)

## Follow-up with updated startup and SIMD support

After timing the root build, we made the preconnect hint respect the configured site prefix for GitHub Pages. The root target remains `/`. We checked static builds for both paths and the Node build.

Two German servers ran the same desktop Chromium build. We compared a local client build against public sites, using the timing and independent SHA-256 checks described below. The final client had the shortest median in the follow-up. The earlier FilePizza median of **10.217 s** is a useful check on how much the machines and services varied.

| Client | Time to save in run order (s) | Median (s) | MiB/s at median | Shared host (s) |
| --- | --- | ---: | ---: | ---: |
| iced.cloud final client, vector | 10.925, 10.454, 11.637 | 10.925 | 45.767 | 16.322 |
| iced.cloud portable, guard | 10.030, 12.878, 11.337 | 11.337 | 44.103 | 19.482 |
| FilePizza | 21.176, 15.032, 12.627 | 15.032 | 33.262 | 39.824 |
| PairDrop | 14.778 | 14.778 | 33.834 | 30.621 |

Only one observation per client on the shared host, and one PairDrop transfer on separate machines. The 180 ms target applied to sites and signaling. In this follow-up, peer RTT on the shared host ranged from 2 to 7 ms across the builds. The direct comparisons used WebRTC without a relay. The portable build and FilePizza runs alternated. The final build ran later, so time of day and server load are potential confounders. The median change from the previous client (11.417 s) is 4.3%. Neither this change nor the service ranking establishes a universal advantage.

### Changes in the local patch

- Room creation no longer waits for a minimum overlay interval. The file summary fades without moving the next action. The client hints that a connection to the page origin will be used. A warm connection on the deployed site may already provide that benefit.
- On desktop direct P2P paths with measured initial RTT up to 10 ms, transfers of at least 128 MiB can start with three bulk lanes. Existing hard caps remain. A fresh direct lane with RTT at most 5 ms, fast ACKs and an almost empty queue can probe up to six times its current pace within the first 1.5 s. It retains the rate ceiling and byte gates. Eligible fast lanes can encrypt up to eight frames per call. Each still uses a separate 16 KiB or smaller SCTP message.
- Run `sh scripts/build-web-crypto.sh` to build the portable and SIMD versions of the same Rust code. Browsers validate a tiny SIMD module locally and fetch one JS/WASM pair. Failure loading SIMD retries the portable pair. Run `node scripts/bench/crypto_variants.mjs` with Node 26 to verify cross-build handshakes, lane rekey, payloads and SHA-256 before timing. On this host two portable SHA-256 samples measured 176 and 173 MiB/s versus 218 and 233 with SIMD. Combined seal and open measured 78 and 114 versus 94 and 142 MiB/s. These time only the local WASM calls.

### Diagnostics and rejected variants

The instrumented final08 receiver spent 2.444 s in writes in aggregate. These writes overlap other work. Its last large SCTP message arrived at 11.171 s, the last decrypted payload at 11.174 s, and the writer closed at 11.178 s. The download finished at 11.533 s. The time columns in the follow-up CSV are milliseconds from the first action, except for separate verification and summed write durations. Blank cells indicate missing instrumentation or a different storage API.

Larger records (size64), four prewarmed lanes (early4), a queued asynchronous write (write1), an initial pacing experiment (rise) and combined synchronous OPFS and hashing in a separate worker (sync) were explored. None is enabled as a separate mode. The exploratory boost run took 9.751 s. It lacked the final routing and pressure restrictions and is excluded from the final client median. The simd prototype forced a single binary for measurement. Vector includes runtime selection and portable fallback.

## First series

The experimental browser client reduced median time to save from **20.099 s to 11.417 s** between two servers in Germany. All three valid runs of the changed client finished faster than all three baseline runs. FilePizza finished faster in this setting. The ordering changed on the shared test host.

### Two servers in Germany

Timings cover the first sharing action on an open page through completion of the browser download. Each row shows medians over eligible runs in the `DE-DE` profile. Rate is 500 MiB divided by total time. The two phases have independent medians, so they need not add up to the median total.

| Service and build | Runs | First connection (s) | Connection to save (s) | Total (s) | Total range (s) | MiB/s |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| iced.cloud baseline | 3 | 2.718 | 17.469 | 20.099 | 18.536–23.472 | 24.877 |
| iced.cloud final08 | 3 | 2.200 | 8.711 | 11.417 | 10.873–11.813 | 43.794 |
| FilePizza | 3 | 1.621 | 8.631 | 10.217 | 9.975–10.442 | 48.938 |
| PairDrop | 1 | 1.201 | 12.688 | 13.889 | — | 36.000 |

Time fell by 43.2% and effective throughput rose by 76.0% over baseline. In the first comparison with FilePizza, the 1.200 s gap included 1.120 s before the first receiver connection. Across three runs the difference in median connection times was 0.579 s. The first comparison alone overstates the contribution of startup. The connection event can occur before a user request in PairDrop. Its phase boundaries differ from the other two applications.

### Two isolated browsers on one server

In the `matched` profile, traffic shaping targeted **180 ms RTT to websites and signaling** and **2 ms RTT between peers**. These figures refer to different paths. The sampled WebRTC RTT was 3 ms for the first four observations and 4 ms for the last two. Each row is one observation. The second comparison reversed the order of the two iced.cloud builds.

| Service and build | First connection (s) | Total (s) | MiB/s |
| --- | ---: | ---: | ---: |
| iced.cloud baseline | 4.710 | 21.795 | 22.941 |
| iced.cloud final08 | 3.703 | 13.231 | 37.790 |
| FilePizza | 5.544 | 31.517 | 15.864 |
| PairDrop | 4.437 | 34.957 | 14.303 |
| iced.cloud final08, repeat | 3.722 | 16.330 | 30.618 |
| iced.cloud baseline, repeat | 4.309 | 27.848 | 17.955 |

The browsers shared CPU, memory and storage on this host. Check the separate-server results before drawing conclusions from the ranking.

### How to read the data

- A fresh session used two headless Chromium 160.0.8195.19 browsers and a random 524,288,000-byte file. The sender page was already open. The timer included file selection, room or link creation, link handoff, receiver navigation, the service's required interaction, transfer and browser download. For iced.cloud that included PIN entry and host approval. Playwright waited for a completed download path and then verified byte count and SHA-256 independently. The extra verification time has its own column. This does not measure a filesystem durability guarantee.
- The [baseline](https://github.com/pwn-all/iced.cloud/commit/2331d103bbdab8baecc6041baa7db8cd81f6dabedd5600586be645619c270953) is called `candidate` in the data. All iced.cloud clients here used local static builds with live API and signaling. The test intercepted assets with a delay per request of 86 and 92 ms on A and B respectively, or 180 ms on the shared host. Asset transfer cost is omitted. The baseline used the SPA fallback. The new client served prerendered `f.html` on the receiver route. The directory picker was hidden to exercise OPFS and export. FilePizza and PairDrop used public sites. Service workflows, protection and storage choices differ. These results cannot establish a public-site ranking.
- The WebRTC timing uses the first connected peer connection seen by the receiver. It can precede bulk channel readiness. RTT comes from positive samples on ICE pairs carrying over 8 KiB, preferring the sender. All measured routes here were direct. The data do not establish performance with TURN, cellular networks, high peer RTT, real phones or sustained competing traffic.
- `DE-DE-profile` adds instrumentation and uses different browser flags. `local` is an initial single-host diagnostic. Neither enters the main tables. Rows for 18:43:31 and 18:43:39 UTC overlapped on the same machines and were excluded from comparison. The two builds were then run separately. Earlier `early03` and `stripe04` had a receiver callback error caught by type checking and are also excluded. Their files still passed the independent digest check.
- Small samples and variable host load limit interpretation. There is no raw WebRTC plus storage reference in this series. No percentage of link capacity, tail latency or long-run reliability follows from these observations.

### What changed

In `final08` each bulk connection tracks its selected ICE pair and resets path-dependent statistics after a switch. Retries and local queue drains no longer renew the remote-progress timeout. Slow delivery alone cannot quarantine a lane. Recovery can probe a reduced buffer ceiling after sustained clean delivery. The sender counts outstanding records per lane and samples health outside the per-frame loop.

Low-delay direct lanes can raise their pacing rate after 80 ms of fresh delivery when ACKs, queue occupancy, credit and reorder pressure allow it. The maximum rate, frame sizes and receiver memory limits stay unchanged. TURN retains separate limits. The current wire format only conveys the remote control path relay protocol, so the remote leg of a mixed route can remain ambiguous.

The file page warms the crypto worker. A fresh large transfer can start its first bulk connection after the approved control offer. The receiver overlaps admission with worker initialization and checks available OPFS space. Quota estimates cannot reserve storage, so write and close errors still trigger cleanup. The worker can take ownership of single-use ciphertext, and the receiver keeps a view into the decrypted record. Rust uses in-place authenticated encryption. The sender retains its retry data.

### Experiments and remaining work

`feedback01` tested early accounting and buffer changes. `quick02` added faster direct pacing and rebuilt WASM. `fast05` included startup overlap. These builds combine changes, which prevents attributing the total gain to one mechanism.

`open06` grouped queued decryptions, reducing receiver calls from 32,129 to 19,609 single calls plus 2,915 batch calls in one profile. `pipe07` allowed two concurrent sender jobs. Neither demonstrated a repeatable end-to-end improvement. A separate hash worker (`hash09`, 11.107 s), a one-job hash pipeline (`hash10`, 11.593 s), and a 40 ms direct probe interval (`probe11`, 12.209 s) did not beat the fastest `final08` observation on separate servers. The patch leaves these experiments out.

The next comparison should isolate admission, authenticated negotiation, lane readiness, first verified chunk and final OPFS export. Keep the user approval step and measure a raw transport with the same storage path. Test higher peer RTT and loss separately before changing windows. A different protocol for folders, persistent range resume and a native QUIC client would require their own compatibility tests.

## TURN TCP with Android emulation

The host and receiver ran in separate Chromium contexts on one Linux machine. The receiver used the Pixel 7 browser profile and OPFS. The test used an existing European TURN endpoint over TCP on both sides. Only client assets were substituted locally. We checked SAS in the browser and SHA-256 on the downloaded 500 MiB file. Neither a physical phone nor a cellular network was involved.

[Per-run data](p2p-turn-tcp.csv) compare the preceding direct-optimization build (A) with the TCP relay changes (B). Time fields up to and including `tail` use milliseconds. Rates use MiB/s. Each timer starts as described in the [single-file benchmark](../../scripts/bench/README.md#one-browser-transfer-over-turn-tcp). The external digest check comes after the last timer. The first script measured wall time from file selection and recorded diagnostic samples during the transfer. The packaged script in B2 also checks the observed pair on each side separately. A1 lacked usable diagnostic samples. B1 overlapped local checks and had a throughput dip. Both runs remain in the results. Use A2 and B2 for the isolated comparison. Two trials per build cannot separate modest changes from network variation.

The samples cover only the six-lane transfer phase. `ackMsMedian` summarizes the rolling lane medians. `queueNonemptyMsMedian` summarizes nonempty local buffers divided by recent confirmed rate. This estimates time to drain, which can differ from measured delay. `bufferSharePctMedian` summarizes the new `bufWait` field. For each transport wait we count the fraction of healthy bulk lanes without room for one more frame, then average those fractions weighted by wait duration within the scaling interval. This can be high during a wait classified as pacing. `ctrlRxMax` counts received feedback frames up to the last available sample. Empty cells mean unavailable data.

### Control and queues

- With a known TCP/TLS relay control path, the receiver schedules a combined feedback message after 40 ms. While a gap remains it can send earlier after 128 KiB of new authenticated data. Only contiguous bytes replenish credit. The 256 KiB contiguous threshold and immediate gap closure still apply. Other paths keep the 150 ms fallback.
- After eight first-attempt ACK samples, each TCP lane targets 100–200 ms of recently confirmed throughput in the browser queue, rounded up to 16 KiB and bounded by 48–112 KiB. The original high-water steps and lower discard ceiling still apply. Slow lanes drain naturally without dropping their queued frames.
- A faster pacing increase requires fresh delivery, spare queue capacity, low reorder pressure, adequate credit and a stable RTT. The sender still enforces per-frame pacing, at most 36 outstanding frames per TCP bulk lane, and the shared receiver lead and credit limits.

Across the two observations per build, the median bulk interval changed from 160.287 s to 158.237 s. The isolated runs A2 and B2 achieved 3.201 and 3.306 MiB/s during that interval.
