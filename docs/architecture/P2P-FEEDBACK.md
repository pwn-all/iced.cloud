# WebRTC client experiments

[16 December relay measurements and channel reference](#android-tcp-relay-and-channel-reference)

[December comparison and Android relay experiments](#medium-files-on-a-tcp-relay-and-comparison-with-other-clients)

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
- After eight first-attempt ACK samples, each TCP lane targets 100–200 ms of recently confirmed throughput in the browser queue, rounded up to 16 KiB and normally bounded by 48–112 KiB. At base RTT ≥250 ms the sender tries 32 KiB when both recent delivery and 75% of the decaying peak are at most 200 KiB/s. The exit threshold is 240 KiB/s. Local discards cannot increase this limit. Slow lanes drain naturally without dropping their queued frames.
- A faster pacing increase requires fresh delivery, spare queue capacity, low reorder pressure, adequate credit and a stable RTT. The sender still enforces per-frame pacing, at most 36 outstanding frames per TCP bulk lane, and the shared receiver lead and credit limits.

Across the two observations per build, the median bulk interval changed from 160.287 s to 158.237 s. The isolated runs A2 and B2 achieved 3.201 and 3.306 MiB/s during that interval.

## Relay scheduler and crypto pipeline

[Measurements](relay-pipeline.csv) · [Single-file harness](../../scripts/bench/README.md#one-browser-transfer-over-turn-tcp)

Each transfer used the same 500 MiB random payload and a real European TURN TCP relay with two Chromium contexts on a single Linux host. The receiver used the Pixel 7 browser profile. This setup does not simulate the radio, processor, storage or thermal behavior of a phone. Each result includes a comparison of the SAS codes and an independent SHA-256 check after the browser download.

- A1 and A2 use the static build from `e9fac44`. Local checks overlapped part of A1.
- B1 uses the adaptive window, shorter feedback deadlines on lower RTT routes, aligned file reads, and same-turn sealing of frames on independently ready TCP lanes.
- C1 also lets an already eligible sibling seal up to 4 ms before its pacing deadline and preserves evidence of a saturated window across a one-frame ACK dip.
- D1 adds one-frame window recovery below both estimates. C1, A2 and D1 use the same worker message counter and ran separately from builds and tests.

### How the controls interact

Every 250 ms the sender checks remaining credit, reorder occupancy, lead, retries and recovery for the whole transfer. Each healthy TCP bulk lane estimates the required number of outstanding frames from authenticated bytes per second and a bounded sample of send-to-ACK time. ACK samples already include receiver hold time. The legacy estimate covers startup. The new controller limits each increase to three frames, requires fresh delivery, and permits only a one-frame probe when RTT is elevated. New discards cut the window immediately. C1 hit the outstanding limit in 31.1% of sampled lanes, compared to 21.1% in A2. Its median cap fell to 14 frames, compared to 18 for A2. In D1, if both the propagation estimate and measured feedback support a higher limit, the sender can reclaim one slot after a fresh interval even on a partially drained queue. This recovery requires a near-full outstanding window, at least half the local queue free, an RTT consistent with measured ACKs and no signs of receiver overload. A path change drops the estimate. The unconfirmed cold limit stays at 12 frames and the proven range is 14–36.

The scheduler ranks available lanes by estimated arrival time. It reserves credit and space on each lane before sealing. One crypto worker message can serve up to eight distinct sessions. Each frame keeps its own sequence and authentication tag. Independent lanes dispatch their frames at their own deadlines. The sender waits for all reservations in the group to settle before the next group or end-of-file marker. Single-lane retransmissions, rekey and control messages retain their separate ordering. For large files on a confirmed TCP relay, a 16-frame slice is read ahead while the current slice is consumed. The two source slices occupy at most 522,240 payload bytes at the normal frame size, excluding worker and retransmission buffers.

The receiver scales the feedback deadline between 12 and 40 ms on known TCP relay paths. Small gap closures within 8 ms can share a response. Large credit grants and the end of a gap at the file boundary bypass this delay. Selective acknowledgements release confirmed outstanding frames, while the receiver grants credit for contiguous bytes only.

### Reading the data

The time columns through `tail` use milliseconds. The speed columns use MiB/s. The diagnostic medians cover sampled periods with six bulk lanes. `ackMsMedian` summarizes the rolling per-lane medians, and `qMsMedian` estimates drain time for nonempty browser queues. `capHitPct` counts sampled lanes at or above their current outstanding limit. `groupedFramesMax` and `groupsMax` are scheduler counters at the last observed six-lane sample. The last five columns count actual sender worker operations over the full transfer. Blank entries indicate missing instrumentation. A single run per variant cannot establish a reliable speedup.

### Matched runs

The comparison uses A2 as the reference. A1 and B1 are also in the CSV for context.

| Run | Bulk MiB/s | vs A2 | Seconds from approval | Worker requests for data frames | vs A2 |
| --- | ---: | ---: | ---: | ---: | ---: |
| C1 | 3.062 | -4.1% | 167.873 | 19,308 | -39.9% |
| A2 | 3.194 | +0.0% | 161.028 | 32,126 | +0.0% |
| D1 | 3.127 | -2.1% | 166.711 | 20,271 | -36.9% |

Each of these runs sealed 32,126 file data frames. The requests column counts messages from the sender to the worker. It does not measure CPU time or energy consumption. These single comparisons do not isolate the effect of each change.

In D1 the median outstanding limit rose from C1's 14 to 16 frames. The fraction of sampled lanes at the limit fell from 31.1% to 29.1%. Compared with A2, median reorder occupancy increased from 199 to 446 KiB. The 5.683 s gap from approval to download comprises 0.282 s before the first large message, 3.355 s in the bulk interval and 2.046 s after the last large message. These timers cannot attribute that last interval to one browser operation. Around 66 seconds in D1 the reported rate dipped to 1.6 MiB/s and recovered to 3.6 MiB/s by 70 seconds. The data do not establish a sustained throughput improvement.

### Recovery on a stalled TCP relay

The sender still waits for the normal startup grace and quarantine deadline. It can skip the extra three-second replacement delay for a previously productive TCP relay when another lane is delivering, all outstanding chunks have moved off the stalled lane, and the full local queue has stayed unchanged for at least two RTTs and one second. A send, a new authenticated byte count, a queue change or a new path invalidates the observation. The room controller still enforces the replacement cooldown. Measure the interval from the last useful delivery to the first send on the replacement connection separately from whole-file completion.

### Control path loss and long-delay probes

The host suspends new bulk connections while the primary PC or ICE state is disconnected. An established primary that fails or closes stops the scaler and tears down its bulk connections, even when the control data channel still reports open. Before the channel opens, the existing ICE fallback still runs. A new authenticated attempt can use the live resume ticket. Stale callbacks cannot tear down another attempt.

On Android TURN TCP/TLS paths with at least 250 ms baseline RTT, the last permitted bulk connection can have one additional evaluation period of up to two seconds if observed gain is between 5% and 10%. This requires a productive lane, high demand, spare receiver credit, low backlog, sufficient remaining time and no new discards. The original 10% gain threshold still applies.

### Shaped TURN TCP and lane recovery, 32 MiB

[Individual results](relay-netem.csv) · [Runner and prerequisites](../../scripts/bench/README.md#isolated-turn-tcp-comparison-on-linux)

Two separate Chromium 160 processes ran in Linux network namespaces on one server. The receiver used Pixel 7 emulation. All 32 timed transfers used the same random file, matched the session SAS, reported relay pairs on both sides and passed a byte count and SHA-256 check. An initial lab configuration attempt using anonymous TURN failed before data transfer. We switched to an isolated authenticated relay and excluded setup and the warm-up from the timed series.

Sender RTT to the relay was 20 ms at 300 Mbit/s. The receiver added 360 ms with 10/4 Mbit/s down/up for the long profile (roam in the CSV) or 100 ms with 50/20 Mbit/s for the short profile (wifi). Signaling was separate. The labels describe emulated conditions. No random loss was injected. Each series used ABBA for the long profile and BAAB for the short profile. Times below run from the approval action to download availability, in seconds. The independent hash check ran afterwards.

| Series | Profile | A | A times | B | B times | Median time change |
| --- | --- | --- | --- | --- | --- | ---: |
| 1 | 380 ms | E4 | 53.593, 45.879 | E5 | 49.609, 46.488 | -3.4% |
| 1 | 120 ms | E4 | 14.466, 14.094 | E5 | 13.653, 14.031 | -3.1% |
| 2 | 380 ms | E6 | 45.993, 46.049 | E7 | 46.281, 43.033 | -3.0% |
| 2 | 120 ms | E6 | 13.785, 13.655 | E7 | 14.037, 14.017 | +2.2% |
| 3 | 380 ms | E4 | 43.637, 44.142 | E8 | 46.305, 44.265 | +3.2% |
| 3 | 120 ms | E4 | 14.262, 13.351 | E8 | 13.331, 13.786 | -1.8% |
| 4 | 380 ms | E4 | 46.726, 44.401 | E9 | 43.519, 43.770 | -4.2% |
| 4 | 120 ms | E4 | 13.934, 14.086 | E9 | 13.869, 13.722 | -1.5% |

Changes across the series

- E4 was the last sender used in the phone tests. E5 limited the startup queue on late high-delay TCP lanes when most proven sibling queues were already small.
- E6 began opening the initial Android relay lanes as soon as the selected TCP pair qualified. The size threshold is 32 MiB and the initial RTT threshold for four lanes is 100 ms. The connection limit and manifest gate remain in force.
- E7 replaced the sibling test with a 32 KiB initial queue for each TCP bulk path reporting at least 250 ms RTT. Growth requires at least eight ACK samples and a positive recent delivery rate.
- In series 1 a stalled E4 lane had already opened before it was replaced. The original deadline expired while the new channel was opening. E8 grants one new opening deadline for a connecting replacement with the same ID. A never-opened channel keeps its original timeout.
- In series 3 an E8 lane drained and received additional authenticated data during quarantine. E9 allows that connection to recover before replacement starts when unique authenticated bytes advance after quarantine, the queue has drained and no pending or reserved data remains on the lane. The three-second grace period does not restart.

The experiment is descriptive. Two observations per build and profile are sensitive to isolated stalls. Compare versions within each series. The CSV preserves all timings even for transfers that never reached six active lanes. The diagnostic medians and maxima use six-lane samples. Worker counts, firstFourMs, firstSixMs and maxActive cover all lane counts. Sampling every 500 ms limits precision for lane transitions.

## Medium files on a TCP relay and comparison with other clients

15–16 December 2026 UTC · [All attempts](p2p-dec15.csv) · [Sender samples](p2p-dec15-telemetry.csv) · [Recalculate](../../scripts/bench/comparison_summary.py)

The clearest gain was on the simulated Android receiver with an 8 MiB file. On the long profile, E9 first reported four active bulk lanes about 20 s after the initial action. E10 reached four in about 6.6 s. The sender could use more of the available transfer time with four lanes already delivering.

| Controlled change | Profile | A times (s) | B times (s) | Change in median time |
| --- | --- | --- | --- | ---: |
| E9 → E10, earlier Android TCP startup | TURN 120 ms | 9.520, 9.791 | 7.208, 7.395 | −24.4% |
| E9 → E10, earlier Android TCP startup | TURN 380 ms | 25.209, 25.320 | 18.337, 18.672 | −26.8% |
| E9 → E11, bounded aligned reads and read watchdog | Direct 500 MiB | 10.888, 11.394, 11.959 | 12.181, 11.513, 15.648 | +6.9% |
| E9 → E12, pipelined signaling | 200 KiB | 2.584, 2.033, 2.038 | 2.037, 2.038, 2.049 | 0.0% |

E9 is commit `1b9c9c5`. E10 moves the Android relay setup threshold from 32 to 8 MiB. A fresh TCP-only retry can start two bulk connections alongside L0. The selected relay still needs TCP and an initial RTT of at least 100 ms to start four. Devices with iOS retain their separate limits. E11 tried the aligned read path on direct connections. E12 also queued the first handshake message behind peer registration. Both experiments passed integrity checks but neither improved the target median. Both changes were dropped.

E13 retains the E10 threshold and adds two safeguards. A first RTT arriving after ICE selection can cap a cold long-RTT TCP lane at 32 KiB. The existing 250 ms telemetry tick also checks delivery progress while source reads are pending. Cancellation releases the waiting sender even if the storage backend never settles. Once a read has timed out the sender ignores late data. The backing operation for a Blob slice may still finish. The tests cover cancellation, user pause, timeout and late completion.

### Six initial lanes for a limited size range

On the 8 MiB profile E14 opened six bulk channels on the selected Android TCP path instead of four. The short runs took 6.326 and 6.286 s, the long runs 15.676 and 15.753 s. An additional E13 reference took 7.026 and 18.111 s respectively. The existing six-lane limit stays in force. Two extra early connections cost CPU and TURN resources. In particular, the long r21 sample reached 861 KiB of reordering, compared with 335 KiB in r24.

E15 restricted the six-channel start to 8–32 MiB (exclusive upper bound), with one verification at each regular delay. Results were 6.935 and 15.720 s. On direct paths the corresponding checks took 12.045 s for 500 MiB and 2.050 s for 200 KiB.

We also reduced the 380 ms receiver link to 2/1 Mbit/s with a 92-packet netem limit. On that link E13 took 47.272 s and E14 took 47.635 s. In the sender samples the maximum reorder buffer rose from 877 to 1,307 KiB and the maximum rescue counter from 4 to 16. The median sampled control RTT rose from 613 to 700 ms. This is one paired observation. We dropped the six-channel start because the sender cannot distinguish these two bandwidth profiles from their initial RTT.

E16 uses the E13 starting count. If four or more Android bulk lanes already run on TCP TURN, the controller defers a new probe while local buffer occupancy reaches 80% and RTT reaches 135% of the initial measurement of at least 100 ms. These thresholds are heuristics. It checks again on the next evaluation. It does not reduce the lane cap or prevent replacement. No changes were made to direct paths after E13.

E16 completed the narrow transfer in 46.703 s, reaching five lanes, 685 KiB of sampled reorder, 20 retry frames queued and a rescue counter of two. Its median control RTT was 685 ms. The other E16 checks took 7.804 s on the short route and 19.287 s on the long route. These are slower than E13's two-run medians on the wider links. The E16 auth-to-approval intervals were 896 and 987 ms respectively. This sample cannot separate scheduling effects from startup variance. E16 prioritizes keeping queues bounded on a busy link over the best single time.

### Time from the first sharing action through download

| Test | iced.cloud E13 | FilePizza | PairDrop | WebWormhole |
| --- | ---: | ---: | ---: | ---: |
| 500 MiB, German server pair | 12.764 s (3/3) | 17.224 s (3/3) | 17.007 s (3/3) | Not run |
| 200 KiB, German server pair | 2.143 s (3/3) | 2.252 s (3/3) | 2.128 s (3/3) | 0.645 s (3/3) |
| 8 MiB, TURN 120 ms | 7.284 s (2/2) | 19.032 s (1/1) | 20.528 s (1/1) | 16.606 s (1/1) |
| 8 MiB, TURN 380 ms | 18.566 s (2/2) | 57.566 s (1/1) | 61.254 s (1/1) | Incomplete (0/1) |

Each cell shows the median of verified downloads and the number verified over attempted. The comparison phase interleaved E9 with public sites. E13 ran separately in validation. A single observation and small median differences cannot establish a ranking. E13 took about 25% less time on the large file than either FilePizza or PairDrop in these samples. WebWormhole took about 30% of E13's time on the small file. E13 did not improve on E9's direct median.

The 380 ms WebWormhole attempt did not yield a verified download within the 95 s harness window. No completed ICE report was returned for it. It contributes no timing.

The first 500 MiB E9 attempt stopped advancing at 51.7% and missed the runner deadline of 110 s. Its successful comparison runs took 9.557 and 14.229 s. The first attempt lacks detailed lane traces. We could not determine the cause. Unit tests reproduced a stall with a deliberately unresponsive source. There is no evidence that the same fault caused the observed timeout.

### Scope and measurements

- Two fresh Chromium 160.0.8195.19 processes per attempt. The server-pair tests ran between two German hosts with variable background load. The TURN runs used separate network namespaces on one host with a desktop sender and Pixel 7 browser emulation. This does not capture a real phone, battery, roaming carrier, changing signal or radio handover.
- For all TURN clients the harness set relay-only ICE and a private TCP TURN server on the test browsers. The host leg used 20 ms RTT at 300 Mbit/s. The receiver leg used 100 ms at 50/20 Mbit/s or 360 ms at 10/4 Mbit/s. The shaper applied to relay traffic only, without injected loss. A verified relay result requires both endpoints to report relay candidates and TCP. RTT in the CSV is derived from active ICE reports and can exceed the configured delay.
- The iced.cloud frontend used a local static build and the live signaling service. The harness added 86/92 ms to frontend asset responses on the server pair and 90 ms in the TURN lab. Other clients fetched live assets. This approximates page latency and omits the cost of transferring the local assets. Signaling geography, handshakes and save behavior vary by service.
- The sender page was open before timing. File selection started the clock for iced.cloud and FilePizza. PairDrop and WebWormhole started with room creation and selected the file when possible. Browser automation entered the PIN and approved the peer on iced.cloud. The clock stopped when Playwright returned a downloaded file path. Size and SHA-256 were checked independently after timing. This metric includes setup and differs from the earlier 32 MiB series timed from approval.
- The four stage columns cover share creation, harness handoff, receiver setup and remaining time to save. The last two split at the receiver action or the WebWormhole socket event for automatic downloads. Only totals are comparable across different flows. Brief transfers can finish before useful ICE counters were sampled. They retain an unknown path when that happens.
- Sender telemetry contains sampled numeric counters for instrumented iced.cloud runs at roughly 500 ms intervals. Missing fields represent unreported values. Times are relative to the same sender action as the total. Counters such as retry queue length are snapshots. These samples cannot exclude brief intervening events. The published files omit network addresses, room links, user data and credentials.

## Android TCP relay and channel reference

16 December 2026 · [Individual runs](p2p-limits.csv) · [Harness](../../scripts/bench/README.md#raw-webrtc-reference)

### Download and transfer time

The comparison uses the same v1 frame timer on both builds. E16 is `4de39e0`. E23 starts six bulk connections on a confirmed Android TCP relay at 100 ms RTT or higher for transfers of at least 8 MiB. It bounds initial and delayed traffic on long TCP paths. Transfers of at least 32 MiB may probe a seventh and an eighth connection. The direct and iOS lane counts stay unchanged.

Each row has **two runs per build**. The table gives median times in seconds. Speed change uses the ratio of median bulk times for equal file sizes. Approval includes the wait for connection setup after the sender's click and ends when Playwright has the downloaded file. All twelve downloads matched the source length and SHA-256. Hash comparison is outside both clocks.

| RTT, receiver down/up | File | E16 bulk | E23 bulk | Speed change | E16 approval | E23 approval | E23 payload Mbit/s |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 120 ms, 50/20 Mbit/s | 32 MiB | 12.455 | 9.683 | +28.6% | 13.813 | 11.148 | 27.72 |
| 380 ms, 10/4 Mbit/s | 32 MiB | 39.815 | 37.050 | +7.5% | 43.489 | 40.776 | 7.25 |
| 380 ms, 2/1 Mbit/s | 8 MiB | 41.041 | 38.946 | +5.4% | 44.818 | 42.703 | 1.72 |

The 2 Mbit/s result gives the clearest queue improvement. Sampled maximum out-of-order data fell from 893 and 1,626 KiB to 112 and 64 KiB. The two E16 receivers saw 391,680 and 179,520 bytes of duplicate payload. E23 saw zero in both runs. Median sampled control RTT fell from 606.5 to 583 ms across runs. The receiver downlink still dropped packets. On the 50 Mbit/s profile the median of peak reorder samples increased from 375 to 518 KiB. The sample is too small to estimate failure rates or tail latency.

### What controls throughput

On a long TCP relay each new bulk lane starts with two unconfirmed frames until the first median of four first-attempt ACKs, or eight frames of progress if samples are sparse. Below 128 KiB/s per lane, a median at least twice the minimum observed RTT can cap admission at 1.75 propagation windows of authenticated data, rounded up to whole frames with a floor of two. The cap uses the negotiated payload size. It preserves the underlying window controller so that a faster lane can recover. TCP paths with a minimum RTT below 250 ms skip both limits.

The Android controller checks each active TCP path, delivery rate and age of outstanding work before adding a seventh or eighth lane. Low receiver credit, skew, busy queues, elevated RTT, recovery and socket discards can defer the attempt. The pre-probe rate uses the greater of aggregate goodput and the sum of incumbent rates. A healthy new lane needs a measured gain of at least 10% to be retained at normal evaluation. The existing faster promotion requires 15%. The implementation can use up to nine PeerConnections including L0. CPU, energy and relay allocation costs on real phones remain unmeasured.

E17 started five lanes. E18 started six and allowed at least three outstanding frames when delayed. E19 started eight unconditionally on the qualifying route. E19 had the shortest single application times on the wider profiles, 8.406 and 33.772 s. At 380 ms it reached 2,996 KiB of reorder, 130,560 duplicate bytes and 81 receiver downlink drops. Both E23 runs there had zero duplicate bytes and zero downlink drops. E23 keeps the extra lanes conditional. E20 through E22 were local tuning experiments with smaller budgets and staged probes.

### Relative to raw WebRTC

Each reference median uses two matching-size transfers on the same shaped profile, at the maximum active lane count sampled in E23. The application can spend part of the transfer with fewer lanes. The last column is payload divided by configured downlink capacity.

| Profile | Raw lanes | Reference bulk (s) | E23 bulk (s) | E23 / reference speed | E23 / nominal link |
| --- | ---: | ---: | ---: | ---: | ---: |
| 120 ms, 50 Mbit/s | 7 | 9.079 | 9.683 | 93.8% | 55.4% |
| 380 ms, 10 Mbit/s | 7 | 33.921 | 37.050 | 91.6% | 72.5% |
| 380 ms, 2 Mbit/s | 6 | 38.743 | 38.946 | 99.5% | 86.2% |

### Timing and scope

One German server ran Chromium 160.0.8195.19 in two isolated namespaces with Pixel 7 emulation at the receiver. A separate private coturn namespace relayed data over TCP with a 20 ms, 300 Mbit/s sender leg. The data link alone was shaped. Signaling used the existing service. Static assets were intercepted locally. The receiver-side netem limits were 400, 240 and 92 packets in table order. No random loss was injected. Results on a physical phone or a roaming network can differ.

The CSV keeps two lab setup failures before Chromium launched. The early `size_threshold` clock can miss the last short message. It was excluded from all build comparisons above. In `chunk_index` rows, the receiver counts every unique v1 FileChunk index for one file. Bulk starts at the first such message and ends at the last new index. Timings are in ms. Counts are endpoint pair observations. Peak lanes, reorder and retry queue length use all transferring samples, approximately 500 ms apart. The diagnostic retry queue is a snapshot. Duplicate payload is measured independently on the receiving channels. Network drops use differences of cumulative receiver downlink counters within the same netem instance.

Raw `sequence` trials use independent ordered, reliable WebRTC associations already open before the first message. They check message indices, ordering, lengths and byte totals. They use the same 16,320-byte payload and 42-byte framing allowance with up to 16 buffered frames per channel. They omit the application handshake, file reads, application encryption and file storage. Their lane count is fixed. The application's lane count evolves during each transfer. No raw result proves a physical bound. The configured bit rate includes headers, control traffic and retransmissions. Public competitors were outside this lab series.

The `final` smoke row used the packaged build with the cold-start test written as an absent ACK median. The transfer engine populates that median on the fourth sample and clears it with the samples on route change. This expresses the same guard used by E23. The smoke download verified all 32 MiB and took 9.664 s for the bulk interval. It stays separate from the two E23 observations per profile. In an additional isolated local fixture, a 64 MiB download took 20.296 s of bulk time on E16 and 16.400 s on the packaged build. A separate eight-association raw control failed during transfer at the 140 s timeout in that fixture. It gives no usable speed. These local checks are excluded from the German server CSV.

### Time until PIN entry

The room now preloads the SvelteKit root error component's static dependencies while parsing the page. The build resolves the actual output filenames and emits nonblocking CSS preloads. A local Chromium test used a fresh context per navigation and added 90 ms to each asset response. With just the three additional hints removed, times until the PIN field appeared were 384, 341, 428, 361, 339 and 366 ms. With the hints they were 290, 264, 279, 258, 272 and 272 ms. Median readiness improved from 363.5 to 272 ms. This stop point precedes authorization and file transfer.

## E24–E29 direct-only frame and pacing trials

The baseline was E23 (`aab784a`). Two Chromium 160.0.8195.19 processes ran in separate Linux network namespaces on the same machine. The receiving browser emulated a Pixel 7. The test used local signaling and no ICE servers. Each endpoint used its own side of a direct veth pair, with segmentation and receive offload disabled. The main profile applied netem with 10 ms delay, 100 Mbit/s and a 1,000-packet queue in each direction. Each run used a fresh pair of browsers, the same random 16 MiB file, the normal crypto worker and a browser download. The direct harness checked ICE candidates on both sides, unique payload bytes, downloaded size and SHA-256. The digest check followed the download timer.

E24 used 65,472-byte payloads instead of 16,320. At zero added delay the 128 MiB bulk median fell from 239.2 to 178.6 Mbit/s (three per build). On the main profile the first three bulk medians in seconds were 5.327 for E23, 5.098 for E24 and 2.897 for E25. E25 returned credit after two large frames during startup and four thereafter. It also allowed bounded rate probes at up to 35 ms of measured RTT with fresh delivery, spare credit and low local buffering. Four large payloads miss the prior 256 KiB grant threshold by 256 bytes. E26 tested the pacing change alone at 16 KiB (3.456 s). E27 added earlier startup credit at 16 KiB (4.202 s, including an 8.693 s run). These small trials guided selection.

E28 restricted large messages to transfers of at least 8 MiB on a direct primary route with measured RTT above 15 and at most 35 ms. Both sides must support the extension and the active associations must support 64 KiB messages. The transfer keeps its chunk geometry during a file. The receiver reports large-frame partial progress on authenticated resume. An incompatible replacement path can require a fresh transfer. The trial does not disable the application's existing relay fallback. Only the direct test runner removes ICE servers.

In a separate five-pair series E28 reached a 2.364 s median but one transfer took 8.089 s. During that run the first lane had 24 unconfirmed frames and a multi-second ACK gap. E29 caps a warmed direct bulk lane at 12 large frames. The five E23 controls from the E28 series and five subsequent E29 runs were followed by two additional E23/E29 comparisons with reversed order. Timing drift and the small sample limit generalization. This is a local software test with simulated latency. Physical phones, roaming, packet loss and non-Chromium browsers remain untested here.

| Build | Bulk times in ms | Median Mbit/s | Median approval to download in ms | Median worker calls |
| --- | --- | ---: | ---: | ---: |
| E23 | 6458, 5295, 5997, 5827, 6397, 5298, 5532 | 23.03 | 6149 | 278 |
| E29 | 2929, 2787, 2337, 1965, 2950, 2346, 2378 | 56.44 | 2749 | 160 |

The 8 MiB, 10 Mbit/s, 20 ms check took 7.310 s on E23 and 7.217 s on E29 (one run each). Both mixed-version directions used 16,362-byte wire frames. A simulated primary failure at chunk 100 resumed at chunk 96 on E29 and completed with the original digest. The resume and mixed-version checks are excluded from the timing table.

## E30 direct transfers above 35 ms

E30 retains E29's authenticated capability, SCTP size checks and 8 MiB minimum. A measured direct RTT above 15 ms now qualifies with no upper cutoff. The size stays fixed during a file. The sender probes at most once per baseline RTT or 80 ms, whichever is longer. Above 35 ms it limits each increase to 1.65 times both the measured rate and previous pacing rate. A high ACK median, inflated RTT or insufficient queue headroom holds the probe. The receiver returns contiguous credit every large frame during the first 2 MiB on these paths, then every two. The per-lane outstanding ceiling can grow from 12 to 24 frames on clean feedback. Actual admission also requires available credit, lead, pacing and queue space.

Two exploratory sweeps compared 16, 32 and 64 KiB envelopes with normal lane startup and with two initial lanes on high-delay host pairs. No size won every profile. At 90 ms with normal startup, the respective 8 MiB bulk rates were 32.62, 16.53 and 37.72 Mbit/s. With two initial lanes they were 38.48, 23.63 and 34.72 Mbit/s. These are single observations with experimental settings. E30 retains the existing lane controller and uses the already negotiated 64 KiB format. The unshipped 32 KiB variant has no new wire capability in E30.

The comparison below used the direct-only Chromium fixture described above. Each direction had half the stated delay and a 100 Mbit/s rate. The numbers are medians of three separate transfers per version and delay, interleaving E29 and E30. Bulk measures the first through last distinct chunk. Approval time includes startup and download completion. File size was 8 MiB.

| Added RTT | E29 Mbit/s | E30 Mbit/s | E29 approval ms | E30 approval ms | E29 first chunk ms | E30 first chunk ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 70 ms | 18.25 | 23.16 | 4307 | 3619 | 543 | 693 |
| 90 ms | 16.63 | 22.79 | 4713 | 3867 | 660 | 855 |
| 110 ms | 15.85 | 23.96 | 5077 | 3843 | 784 | 1005 |

E30 delivered the first chunk later at all three delays. In one 70 ms pair the download also finished 160 ms later. Single 8 MiB checks at 200 and 300 ms reduced approval times from 6.923 to 5.878 s and from 9.816 to 8.429 s respectively. A single 90 ms comparison capped at 10 Mbit/s took 8.243 vs 8.239 s. The small sample and emulated network do not establish mobile carrier performance or tail latency.

For 16 MiB at 90 ms and 100 Mbit/s the three E29 approval times were 6.605, 13.736 and 7.749 s. E30 took 6.488, 4.034 and 5.276 s. Median bulk rates were 19.34 and 31.03 Mbit/s respectively. The outlying E29 run was retained.

[All 62 transfers](p2p-direct-e30.csv) passed direct route, size and SHA-256 checks. T and U indicate exploratory builds with normal and two-lane startup respectively. Their suffix gives the envelope size in multiples of 16 KiB. The main30 rows compare E29 and E30 with 8 MiB files. The 16 MiB series combines deep, deep2 and deep3. The separate resume trial simulated a primary failure at frame 100 and restarted at 93, with 196,416 duplicate bytes observed. Mixed runs used E23 as receiver (oldrx) or sender (oldtx) and both used legacy frames. Recovery, mixed versions and exploratory runs are excluded from the comparison table.

## E32 · Parallel startup on delayed direct UDP

This experiment tests why repeated transfers with the same nominal RTT finish at different times. E30 is `0fe9b7f`. E32 keeps its wire format and capability checks. For direct UDP with an initial RTT above 35 ms and at least 8 MiB, it starts four bulk associations, except on iOS. A host pair gets a maximum of four in that profile. The other direct routes retain their previous platform ceilings. Unknown or conflicting transport details skip this extra startup. The initial association count is selected before file geometry negotiation, so even an older peer may see additional connections.

On a delayed large-frame direct path with at least three active bulk lanes, each lane targets at most 128 KiB of queued data. The outstanding budget uses a baseline RTT times the estimated delivery rate with 25% margin, rounded up to whole frames. Clean feedback permits two additional frames. The minimum is four and the existing per-lane ceiling, shared credit and lead gates still apply. The receiver reports progress after two large frames of new authenticated data during reordering. It returns credit for the contiguous prefix only. These changes let the receiver report progress while waiting for a slower association. A selective acknowledgment does not commit a file to disk.

### Controlled comparison

The [individual file runs](p2p-direct-e32.csv) use two Chromium 160.0.8195.19 processes on one machine in isolated Linux namespaces. The receiver emulates Pixel 7. The selected paths were host UDP across a virtual Ethernet pair, classified as Local network. Netem added half the stated RTT on each egress and applied the nominal bit rate in both directions with a 1,000-packet queue. Segmentation and receive offloads were disabled. The local signaling service handled setup. File bytes went over WebRTC directly. Neither a physical phone, a public NAT traversal path nor a carrier was involved.

The table uses the compare32, wide32 and long32 series with alternating version order. Times start at sender approval and end with the browser download available. SHA-256 verification follows. Bulk speed divides payload bits by time from the first to last new chunk index at the receiver. The values are medians per build, except the single 10 Mbit/s observation. No injected loss was configured here. Each speed and completion time is summarized independently.

| MiB | Added RTT ms | Mbit/s limit | Pairs | E30 bulk Mbit/s | E32 bulk Mbit/s | E30 completion ms | E32 completion ms |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 8 | 70 | 100 | 3 | 30.55 | 54.21 | 3,081 | 1,979 |
| 8 | 90 | 100 | 7 | 28.11 | 46.70 | 3,296 | 2,373 |
| 8 | 110 | 100 | 3 | 24.72 | 40.26 | 3,752 | 2,745 |
| 16 | 90 | 100 | 3 | 36.60 | 57.24 | 4,593 | 3,339 |
| 128 | 90 | 100 | 3 | 28.54 | 56.44 | 38,775 | 20,354 |
| 8 | 90 | 10 | 1 | 9.14 | 9.28 | 8,363 | 8,168 |

In seven pairs at 8 MiB and 90 ms on the 100 Mbit/s link, E30 took 2,785–8,186 ms and E32 took 2,266–2,926 ms. One association contributed data in five E30 runs and two contributed in the other two. Four contributed in all seven E32 runs. The medians of the per-run sampled ACK p50 summaries were 145 and 147 ms respectively. Typical feedback latency changed little. Parallel delivery and the shorter slowest runs explain the observed improvement. The sample is too small to estimate rare stalls.

Pair d4 illustrates the distinction. The first data took 836 ms on E30 and 916 ms on E32. Bulk lasted 7,282 and 1,952 ms respectively. E30 had a sampled ACK median of 295 ms, two gaps exceeding 250 ms and no netem drops. E32 received new data on three additional channels within 230 ms of the first. The counters distinguish packet drops in the test queue from duplicate application payload. The observations cannot identify all sources of SCTP or browser timing variance.

### Other experiments

- The P variants used bit 1 for a 128 KiB queue target, bit 2 for two starting associations on delayed host pairs and bit 4 for a 1.35 ramp factor. These changes alone produced inconsistent results on 16 MiB. In main31, E31 applied the delivery window even to a pair of lanes. Its 16 MiB median completion was 7,400 ms versus 4,418 ms on E30.
- Q combined four lanes, shorter local queues and selective feedback. Two of its three 16 MiB trials dropped packets at the sender. R applied the new window only with at least three active lanes. All nine R trials had zero emulated drops. R and Q were exploratory builds. E32B in final32 and confirm32 repeats selected direct cases after adding an explicit UDP guard to E32. Its eight runs passed size and digest checks with no netem drops. At 90 ms and 100 Mbit/s, its single 8 and 128 MiB checks took 2,408 and 22,349 ms respectively. Its results are separate from the paired comparison.
- For loss32, both egress queues independently injected 0.1% random loss. The two completion times were 6,624 and 9,115 ms for E30 and 3,810 and 3,438 ms for E32. No matching loss sequence was enforced.
- In resume32 a primary failure at frame 100 restarted at frame 96. The receiver counted 130,944 duplicate bytes. Both directions with E23 in mix32 used a 16,362-byte maximum application message. No netem counters were recorded for resume32 or mix32. Other drop columns use deltas within each series. The ACK column takes the median of all sampled lane p50 values per run.

### Transport controls

The [reference runs](p2p-direct-e32-reference.csv) used four pre-opened reliable ordered associations with 65,472 bytes of synthetic payload and 42 bytes of framing, at 90 ms and 100 Mbit/s. A single timer in paced mode targeted 80 Mbit/s across all four. Both variants allow up to two queued messages per channel. These tests check indices, order and lengths and omit file work and application encryption.

| Refill policy | MiB | Completed / attempted | Median bulk Mbit/s | Host drops across trials |
|---|---:|---:|---:|---:|
| Immediate | 8 | 3 / 3 | 3.00 | 2,592 |
| Immediate | 16 | 3 / 3 | 6.63 | 2,294 |
| Immediate | 128 | 1 / 1 | 40.18 | 541 |
| 80 Mbit/s target | 8 | 3 / 3 | 61.73 | 0 |
| 80 Mbit/s target | 16 | 3 / 3 | 66.77 | 0 |

Every immediately refilled trial overflowed the emulator queue. These results are sensitive to burst size, queue model and target rate. They do not establish a browser throughput ceiling. The application runs also differ in when each channel starts delivering.

The paced reference medians give E32 bulk ratios of 75.7% at 8 MiB and 85.7% at 16 MiB. These ratios describe the selected test configurations. The 80 Mbit/s target and fixed channel count are experimental controls. Device load, competing traffic, browser implementation and the actual network path can change the ordering.

## E34 · Recovery of a stalled ordered TURN TCP lane

[Per-transfer results](p2p-frontier-e34.csv) · [Reproduction instructions](../../scripts/bench/README.md#receiver-stalls-and-throttling)

16 December 2026. The control was E32 (`8e9d871`). E34 (`0877fb8`) keeps the existing WebRTC framing, ordered crypto sessions, credit accounting and retransmission path. This is a sender scheduling change. A peer on the existing protocol needs no negotiated extension.

### What changed

A delayed TCP relay channel can block assembly of the file while sibling connections keep delivering. The new check requires a healthy, previously delivering TCP relay owner, an outstanding first attempt in the same path epoch, at least 16 payloads of reorder data and recent receiver-confirmed progress on a healthy sibling. The initial delay is the maximum of 900 ms, 2.5 times the larger of control RTT and the lane's minimum RTT, and 1.75 times median feedback latency. When feedback latency is unavailable the RTT term supplies the fallback. This heuristic can trigger on a temporary delay. A low local send queue alone cannot establish arrival, since [WebRTC bufferedAmount](https://www.w3.org/TR/webrtc/#dom-rtcdatachannel-bufferedamount) excludes buffering by the OS and network hardware.

The first probe queues at most two missing chunks. After the head advances, the sender can refill up to six outstanding early copies across lanes, reconsidering each record’s current owner. It checks for another silent owner within eight indices of the same hole. The normal retry path rechecks SACKs before sealing and respects pacing. No second credit is charged. Fresh progress, a path change, loss of the delivering alternative or an eight-second timeout releases the scheduling deferral. The existing EOF, suspect and quarantine paths still apply. Six is a concurrent limit on this new mechanism. The sampled `frontier` counter accumulates early enqueues over the whole file and can exceed six. Legacy recovery can enqueue additional retries.

### Isolated comparison

Two Chromium 160.0.8195.19 processes, Pixel 7 emulation on the receiver, a private coturn TCP relay and separate Linux network namespaces. Both clients selected TCP relay candidates. The receiver delayed ordered L4 message events for 6,900 ms after the first 1 MiB of an 8 MiB random file. SCTP and TCP were free to continue. Delay and rate limits applied on the relay interfaces. The test measured when the same file index first became available over any channel. The download time starts at approval and ends at download availability. SHA-256 and size were checked separately. Three runs per build per profile, interleaved on one otherwise idle test host. All times below are medians in milliseconds.

| RTT / downlink | Build | First held index | Longest assembly pause | Approval to download | Extra frame seals |
|---|---|---:|---:|---:|---:|
| 120 ms / 50 Mbit/s | E32 | 3,292 | 3,262 | 8,007 | 24 |
| 120 ms / 50 Mbit/s | E34 | 1,105 | 1,113 | 4,815 | 14 |
| 380 ms / 10 Mbit/s | E32 | 4,584 | 4,201 | 17,181 | 27 |
| 380 ms / 10 Mbit/s | E34 | 3,496 | 2,939 | 16,747 | 21 |

At 120 ms the median completion time fell 39.9%. At 380 ms it fell 2.5%, with substantial overlap between individual trials. The 380 ms control without the L4 hold took 14,779 ms on E32 and 14,797 ms on E34, one observation each. There is no basis here for a general speedup claim on healthy connections.

### High RTT repeatability

An additional 30 consecutive E34 runs used 380 ms RTT, 10 Mbit/s down and a 6,900 ms L4 pause. All 30 downloads matched the expected size and SHA-256. The median time from approval to download was 16,590.5 ms and p90 was 16,978 ms. The first held index returned in 3,255 ms at the median and 3,590 ms at p90, with a maximum of 3,955 ms. The longest assembly pause per transfer had a median of 2,766 ms and p90 of 3,151 ms. Each p90 is the 27th sorted observation. These descriptive quantiles apply only to this setup.

### Scope of the data

- `clean` is the isolated comparison above, `idle` its no-hold control and `tail` the separate E34 repetition series. The two delayed channels in `d` had 6,900 ms and 2,600 ms holds after warmup. Under that concurrent impairment, median completion at 380 ms went from 18,031 to 18,140 ms. Earlier L4 delivery did not ensure earlier completion.
- `p`, `d`, `direct`, `loss` and `ab` include exploratory trials under variable host load. Some overlapped other runs or build work. They are useful for correctness and diagnostics. Only `clean` is the primary paired timing comparison. E33A and E33 are intermediate prototypes. The `ab` runs used the default long and short queue profiles from the harness.
- The complete matrix includes direct UDP from 1 to 380 ms, TCP relay from 8 to 600 ms, a 2 Mbit/s bottleneck, a shorter 800 ms hold and 0.1% random receiver downlink loss. `earlyQueuedSampleMax` is the maximum sampled sender counter across all lane counts. Samples can miss events at completion. `dupBytes` counts copies observed before measurement ends. `extraSeals` is the worker frame count less the minimum file frame count for the observed payload size.
- A separate temporary European test deployment passed five Chromium downloads of 4 or 32 MiB, including a simulated primary failure and reconnect during a 32 MiB transfer. All five downloaded digests matched. No physical handset, mobile operator or real radio handoff was exercised in this series. Files and file contents are absent from the telemetry.
