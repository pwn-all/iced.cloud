# How quickly can two browsers exchange a file?

**15 December 2026** · [Run data](p2p-startup.csv) · [500 MiB client experiments](P2P-FEEDBACK.md) · [Transport and relay tests](BENCHMARKS.md) · [Other sharing services](TRANSFERS.md) · [README](../../README.md)

These runs predate the 16 December release, which changed lane counts on long direct paths and added the WebSocket relay. Updated Germany–Brazil results are in [TRANSFERS](TRANSFERS.md); the transport changes are in [P2P-RATE](P2P-RATE.md).

**WebWormhole had the shortest median for 200 KiB at matched latency.** The new iced.cloud client cut its own median by 1.35 s in a separate build comparison. The time saved came almost entirely before host approval. The tests below used direct WebRTC between browsers.

## Public sites · 200 KiB

Three trials per cell. Times are medians in seconds, from the first sharing action on an open page until the other browser saved the file. Each run included creating a new session and passing the link. Shorter is faster.

| Public site | Matched 180 ms | Germany → Brazil | Brazil → Germany |
| --- | ---: | ---: | ---: |
| [WebWormhole](https://webwormhole.com/) | **5.480** | 5.384 | **3.450** |
| [PairDrop](https://pairdrop.net/) | 7.716 | 8.444 | 4.769 |
| [iced.cloud](https://iced.cloud/file) | 8.065 | 6.425 | 5.733 |
| [FilePizza](https://file.pizza/) | 8.244 | **4.953** | 4.908 |

At matched latency the receiver first reported a connected WebRTC peer after a median of 4.204 s for WebWormhole and 6.411 s for public iced.cloud. From that event to save took another 1.276 and 1.514 s respectively. Most of the observed gap preceded the connection.

The first column controls latency. The other columns show real routes with different distances to each site. The fastest site changed with direction. The sites also have different approval steps, so this measures the complete user flow. A few trials cannot establish a general ranking.

## 500 MiB · Germany

### Matched website latency

![End-to-end delivery of 500 MiB, split at the first receiver WebRTC connection](charts/direct-large.svg)

For this comparison we used the same host and namespaces as the small-file control. We kept the sites at **180 ms RTT** and reduced the browser path to **2 ms RTT** to model two nearby peers with distant signaling. The five-probe means before testing were 179.58–180.04 ms to the sites and 2.05–2.08 ms between clients. Each service attempted the same random file once, sequentially with a pause between sessions.

| Public site | WebRTC RTT (ms) | Time to WebRTC (s) | Connected to saved (s) | Total (s) | MiB/s |
| --- | ---: | ---: | ---: | ---: | ---: |
| PairDrop | 2 | 4.548 | 17.076 | 21.624 | 23.12 |
| FilePizza | 3 | 5.646 | 16.765 | 22.411 | 22.31 |
| iced.cloud | 2 | 5.941 | 19.000 | 24.941 | 20.05 |
| WebWormhole | — | — | — | Incomplete | — |

The matched WebWormhole attempt remained at 0.2% until the 90 s harness limit.

A separate run with the **candidate** took 4.198 s to connect and 16.650 s to save, or **20.848 s overall (23.98 MiB/s)**. It used locally served assets with simulated delivery time. The table and chart include only live sites. Timings after connection include protocol setup, disk I/O and browser download handling.

### Two separate German servers

The direct WebRTC RTT was 1 ms for all verified runs below. Distance to each website differed. Each rate divides 500 MiB by the **entire** time from the initial sharing action to the saved file.

| Public site | Website ping, sender / receiver (ms) | Time to WebRTC (s) | Connected to saved (s) | Total (s) | MiB/s |
| --- | ---: | ---: | ---: | ---: | ---: |
| FilePizza | 0.64 / 0.67 | 1.680 | 8.673 | 10.353 | 48.30 |
| PairDrop | 13.73 / 13.76 | 1.110 | 14.577 | 15.687 | 31.87 |
| iced.cloud | 89.90 / 85.61 | 3.266 | 16.444 | 19.710 | 25.37 |
| WebWormhole | — | — | — | Incomplete | — |

WebWormhole reached the harness limit of 340 s without a verified download. A diagnostic retry stopped after 150 s. Both browsers showed 0.2% and the receiving candidate pair reported about 1.1 MB while still connected. The cause remains unknown. Neither attempt contributes a speed value.

The [final test build](https://github.com/pwn-all/iced.cloud/commit/640f2b76a11691608c2dab7e89bdb440d0ee1ecf9c9bab17d626d54661046791) saved the same 500 MiB file in **19.704 s (25.38 MiB/s)**. The pilot baseline took 20.050 s and an intermediate version took 18.474 s. These are single observations. FilePizza’s shorter interval after connecting suggests we should profile the data path separately from the room setup.

## Method and server locations

### How sharing starts

[WebWormhole](https://github.com/saljam/webwormhole) uses a password-authenticated exchange and WebRTC. Its sender can [queue files while connecting](https://github.com/saljam/webwormhole/blob/master/web/main.ts). [PairDrop](https://github.com/schlagmichdoch/PairDrop) lets devices discover one another in a temporary room before choosing a file. [FilePizza](https://github.com/kern/filepizza) streams from the sender into a browser download. In iced.cloud the receiver must authenticate and the sender must approve the peer. We kept these steps and moved work that needs neither a peer nor permission earlier. A repeat-send comparison in an already connected room would answer a different question.

### Where the browsers connected

Five ICMP probes per endpoint, mean reply time in milliseconds. We reused measurements for repeated endpoints. The two right columns are **natural** paths for the small file. A site can serve the page or coordinate peers while the file travels directly between clients.

| Site | Observed website region or CDN edge | German client | Brazilian client |
| --- | --- | ---: | ---: |
| WebWormhole | AWS London | 12.35 | 190.45 |
| PairDrop | Germany | 13.73 | 196.18 |
| iced.cloud | United States | 89.90 | 116.33 |
| FilePizza | Düsseldorf or Amsterdam / São Paulo | 0.76 | 2.31 |

We matched both WebWormhole addresses against [AWS IP ranges](https://ip-ranges.amazonaws.com/ip-ranges.json) for [eu-west-2](https://docs.aws.amazon.com/global-infrastructure/latest/regions/aws-regions.html). Other country estimates use GeoLite2 Country. Cloudflare response headers identify edge locations only. FilePizza also contacted PeerJS. A five-probe check of one observed PeerJS endpoint gave 5.18 ms from Germany and 2.60 ms from Brazil. These observations cannot establish the hardware or location of a hidden origin.

For the small-file control, two isolated network namespaces shared a German server. Linux netem delayed outbound traffic separately for each destination and added 90 ms each way between browsers. Mid-run five-probe means were 179.6–180.0 ms to the sites and PeerJS, and 180.2 ms between clients. Median selected WebRTC RTT was 181 ms. Sharing hardware and adding fixed delay cannot reproduce real congestion, loss or mobile scheduling.

## What changed in iced.cloud

![Median time for each build at matched latency and in both directions between Germany and Brazil](charts/startup.svg)

| Test | Trials per build | Baseline → optimized, seconds | Receiver click to first auth frame, ms |
| --- | ---: | ---: | ---: |
| Matched 180 ms | 3 | 7.549 → 6.195 | 1,352 → 623 |
| Germany → Brazil | 5 | 6.260 → 5.324 | 1,005 → 496 |
| Brazil → Germany | 5 | 5.594 → 5.109 | 728 → 327 |

At matched latency, median time to host approval fell from **5.192 to 3.846 s**. Median time from approval to save was almost unchanged at **2.352 and 2.358 s**. These are independent medians. The 200 KiB payload uses the primary channel. The client starts parallel bulk lanes only for transfers of at least 4 MiB.

1. The sender starts the crypto worker when the user selects files. Manifest validation and the file room share it. The worker fetches the JavaScript loader and WASM binary in parallel. A failed startup can retry.
2. The receiver prepares local crypto while the user enters a PIN. After submit and any required folder selection, it starts opening the signaling socket while the client finishes crypto setup and requests admission. The first authentication frame waits for admission.
3. A cancelled attempt discards late results. A socket that closed or spent ten seconds open before admission gets one replacement without repeating admission. The [handshake and host approval](adr/ADR-003-hybrid-pq-pake-file-transfer-protocol.md) still precede peer negotiation and file delivery.

The baseline uses [0fa558e](https://github.com/pwn-all/iced.cloud/commit/0fa558ea285d690d263553b59a4faa587a0650de8e8f1f4c3855ad407c009385). Both builds used the same live API and signaling. Playwright served their static HTML, app and WASM locally with a per-request delay of 180 ms in the lab, 92 or 86 ms in Germany and 116 ms in Brazil. This isolates client changes but omits real asset transfer costs. The public-site rows above use the deployed assets without substitution. Comparing those rows directly to the test builds would confound deployment and code changes.

## How to read the data

- Fresh headless Chromium 160 contexts on Linux. One random payload per sender and size. The receiver used the browser download path. A controller passed the link over an existing connection and automated PIN entry, acceptance and approval without human pauses. We checked length and SHA-256 after the timer stopped.
- The clock starts at file selection for iced.cloud and FilePizza, at Create for [WebWormhole](https://github.com/saljam/webwormhole), and at temporary room creation for [PairDrop](https://github.com/schlagmichdoch/PairDrop). PairDrop requires pairing before file selection. WebWormhole starts the download automatically. Timing from file selection alone would hide those differences.
- The CSV records start time in UTC. Columns ending in `Ms` are milliseconds. `shareMs`, `selectionMs`, `requestMs`, `authSentMs` and `approvedMs` are offsets from the start. The last three apply to iced.cloud. `connectedMs` is the first receiver WebRTC connection event, measured from the same start. `handoffMs` and `hashMs` are durations. Hashing is outside `totalMs`. Browser clocks were synchronized.
- We sampled the selected WebRTC candidate pair about every 100 ms. `iceRttMs` is the median positive RTT for pairs carrying over 8 KiB, using sender samples first and receiver samples if needed. Direct means we observed no relay in those samples. `srcSiteMs` and `dstSiteMs` are website ping means, averaged across observed addresses if needed.
- The 500 MiB controls use `matched-large`. The two-server runs use `large` and `retry`. The startup chart uses the interleaved `both` and `control` series. `public` covers natural site comparisons. Exploratory `pilot` and receiver-only `receiver` runs are separate. The `pre-final` build added disconnect handling. The `candidate` also handles a disconnect while waiting for approval and clears the ping timer on cancellation. Run `python3 scripts/bench/render_transfers.py` to check the rows and regenerate the figures.

These trials cover individual transfers. They do not establish sustained capacity, iOS Safari performance or relay throughput.
