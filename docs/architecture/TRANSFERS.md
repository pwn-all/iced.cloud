# How long does a file take to arrive?

**16 December 2026**　·　[Direct P2P comparison](P2P.md)　·　[16 December runs](transfers-public-dec16.csv)　·　[15 December runs](transfers-public.csv)　·　[500 MiB transport tests](BENCHMARKS.md)　·　[Back to README](../../README.md)

## 16 December: Germany and Brazil after the relay release

We repeated the real-network series with the same worker and the same two eight-vCPU machines, a German host and a Brazilian host with a mean ping of 211 ms between them. iced.cloud served the release from this branch (`app.B3NcYlvF.js` with the WebSocket relay API). FilePizza, Send and Wormhole were measured as served that evening. The clock started at file selection on the open sender page and stopped when Chromium saved the receiver's download. Every transfer passed the length and SHA-256 check. The runs started between 21:00 and 21:27 UTC. We did not repeat the controlled-latency series or the endpoint pings.

| Direction | Size | iced.cloud | FilePizza | Send | Wormhole |
| --- | --- | ---: | ---: | ---: | ---: |
| Germany → Brazil | 200 KiB, median of 5 | **4.97 s** | 5.41 s | 6.02 s | 6.12 s |
| Brazil → Germany | 200 KiB, median of 5 | 4.87 s | 5.09 s | **2.94 s** | 8.95 s |
| Germany → Brazil | 100 MiB, one run | 73.15 s | 497.71 s | 76.85 s | **36.14 s** |
| Brazil → Germany | 100 MiB, one run | 41.13 s | 350.47 s | **33.12 s** | 46.26 s |

iced.cloud and FilePizza used direct WebRTC in every run, with selected-pair RTTs of 192–209 ms. On 15 December the same iced.cloud transfers of 100 MiB took 114.55 s and 49.26 s. The release starts long direct paths with six lanes instead of four (see [P2P-RATE](P2P-RATE.md#long-direct-p2p-paths)). Send's totals include its upload: 55.5 s of the 76.85 s from Germany and 30.9 s of the 33.12 s from Brazil passed before the link existed. Wormhole can download while it uploads. Single large runs cannot establish a ranking; the 200 KiB medians come from five rounds with rotated service order.

The sections below are the 15 December study.

## 15 December study

We sent one random file per sender and size through [FilePizza](https://file.pizza/), [iced.cloud](https://iced.cloud/file), [Send](https://send.vis.ee/) and [Wormhole](https://wormhole.app/). The clock started at file selection on the open sender page and stopped when Chromium saved the receiver’s download. We checked file length and SHA-256 afterwards.

## 200 KiB with comparable latency

![Spread and median of five verified file transfers per service at a target RTT of 180 ms](charts/control.svg)

Send had the shortest median in this setup. The **28 ms** gap between iced.cloud and FilePizza was smaller than the variation across runs. Five trials cannot establish a general speed ranking.

### Where the time went

Each row describes the actual run at the median, in seconds. The first stage ends when the share link appears. The controller passes that link to a waiting browser, which opens it and prepares the download request. The last stage ends when the file is saved. The automation entered the PIN and approved the receiver without adding a human reaction delay.

| Service | Create link | Pass link | Open to request | Request to saved file | Total |
| --- | ---: | ---: | ---: | ---: | ---: |
| FilePizza | 2.163 | 0.091 | 4.520 | 1.200 | **7.974** |
| iced.cloud | 1.310 | 0.094 | 1.555 | 4.987 | **7.946** |
| Send | 2.266 | 0.090 | 4.041 | 0.536 | **6.933** |
| Wormhole | 1.397 | 0.090 | 2.155 | 9.441 | **13.083** |

Send completed its upload before returning the link. Wormhole could overlap uploading and downloading. For iced.cloud the request starts authentication, followed by automatic approval through the host UI and ICE setup. FilePizza can establish a connection before the download button appears. The request-to-save stage therefore includes different work across products.

### What we matched

We ran two Chromium clients in separate network namespaces on one German host. The original endpoint RTTs differed by over 150 ms. Linux `netem` added outbound delay in each namespace, based on destination. The added delay was 94 ms for the iced.cloud host, 175 ms for Send, 19 ms for the observed Backblaze network and 179 ms for remaining public destinations including CDN and signaling traffic. DNS was exempt. STUN followed the same destination rules. A separate virtual link added 90 ms each way between the browsers. We targeted **180 ms per measured connection** and checked the resulting round trips against a ±10% tolerance. We used the public application code and live responses.

| Service | Sender → website | Receiver → website | File path |
| --- | ---: | ---: | --- |
| FilePizza | 179.8 ms | 179.9 ms | Direct WebRTC, 181.3 ms |
| iced.cloud | 179.6 ms | 180.0 ms | Direct WebRTC, 183.1 ms |
| Send | 180.9 ms | 180.6 ms | Upload and download used the same host as the website |
| Wormhole | 179.8 ms | 179.8 ms | Backblaze upload 178.7 ms, receiver endpoint 180.2 ms |

Website and storage figures average ICMP measurements for the endpoints observed in these five trials. Direct WebRTC figures average the sender’s per-run median selected-pair RTT. Upload and download are separate connections. Matching their delays does not equalize the number of round trips, caching, server load, throughput or how much work overlaps. The first two calibration rounds had a different peer route. iced.cloud used TURN and FilePizza timed out twice before download. We retained those eight attempts in the CSV and excluded both complete rounds for all services.

## Germany and Brazil on real networks

Both machines had eight vCPUs. Neither hosted iced.cloud. We reversed their roles and left the routes unmodified. The mean client-to-client ping was **209.4 ms from Germany** and **209.3 ms from Brazil**. The public services had very different distances from each machine.

![Median time to save a 200 KiB file in each direction, five verified transfers per service and direction](charts/directions.svg)

Send’s median was 5.59 s from Germany to Brazil and 3.03 s from Brazil to Germany. A single direction would hide this effect. These observations describe those two locations and that time window.

### Endpoint geography and mean ping

| Endpoint observed | Location estimate | From Germany | From Brazil |
| --- | --- | ---: | ---: |
| iced.cloud web and signaling | US | 85.7 ms | 116.3 ms |
| Send web and storage | Netherlands | 6.5 ms | 188.5 ms |
| FilePizza web | Cloudflare edge | 0.8–0.9 ms | 2.4–2.5 ms |
| Wormhole web | Cloudflare edge | 1.6 ms | 2.1–2.4 ms |
| Wormhole upload | Backblaze, US | 160.1 ms | 168.2 ms |
| Wormhole receiver endpoint | Backblaze, US | 160.0 ms | 161.8 ms |

The table uses the 200 KiB series. We sent five ICMP probes per endpoint from each client and averaged the replies. Some storage endpoints answered fewer than five probes. Where Chromium showed only a storage hostname, we resolved that hostname on the same client. We reused a measurement when runs shared an endpoint. Ranges cover the two directional means. GeoLite2 Country gives approximate countries. Cloudflare response codes included DUS and AMS in Europe and GRU in Brazil. A CDN edge reveals neither the origin location nor a direct WebRTC data path. In the live 200 KiB series, we observed direct WebRTC in 7 of 10 iced.cloud runs and 6 of 10 FilePizza runs. Instrumentation started partway through the series. The other seven are marked `unobserved`.

## 100 MiB

Each scenario has **one timed attempt per service**. Use these to see where the time went. More repetitions are needed to estimate typical performance.

### Controlled latency

![Elapsed seconds split by stage at a target RTT of 180 ms](charts/stages.svg)

The controlled runs took place from 16:36 to 16:45 UTC with the same delay settings as the 200 KiB study. A final ping check on the virtual link averaged 180.2 ms in each direction. Before each large transfer we waited for at least 55% idle CPU over four seconds on the German test host. Load could still change during the transfer.

### Germany and Brazil

![Single 100 MiB transfers over the two real directions](charts/large.svg)

The direct iced.cloud path had similar WebRTC RTT in both directions (197 and 198 ms). Delivery still took 114.55 s from Germany and 49.26 s from Brazil. RTT alone cannot explain that difference.

**Send includes both upload and download.** For Germany → Brazil, uploading and obtaining the link took 55.339 s. Passing it took 0.107 s and opening it took 4.058 s. From download request to saved file took another 10.394 s. The total was **69.898 s**. Checking SHA-256 took 0.345 s outside that timer.

The large-file series on the final pair ran from 16:25 to 16:51 UTC. The original German client was busy during the initial large-file run. We set aside both attempts on that pair (one verified iced.cloud transfer in 89.504 s and one interrupted Wormhole upload) and started over with a second eight-vCPU German host. Ping between the new pair averaged 209.6 ms from Germany and 209.5 ms from Brazil. FilePizza’s first sender page in Brazil timed out before file selection at 22 s. We kept that attempt in the CSV and retried after the other services.

### 100 MiB timing and network paths

Website and storage columns show mean ping in milliseconds from **sender / receiver**. WebRTC shows the median selected-pair RTT during the transfer. A dash means that the path was unused or no measurement was available. The [CSV](transfers-public.csv) includes the four timing stages and edge codes.

| Scenario | Service | Total (s) | Website (ms) | Storage (ms) | WebRTC (ms) |
| --- | --- | ---: | ---: | ---: | ---: |
| Controlled | FilePizza | 253.566 | 179.8 / 179.9 | — | 181.0 |
| Controlled | iced.cloud | 71.698 | 179.6 / 180.0 | — | 181.0 |
| Controlled | Send | 75.022 | 180.9 / 180.6 | 180.9 / 180.6 | — |
| Controlled | Wormhole | 35.204 | 179.8 / 179.7 | 179.3 / 180.2 | — |
| DE → BR | FilePizza | 479.111 | 0.7 / 2.2 | — | 198.0 |
| DE → BR | iced.cloud | 114.549 | 92.2 / 116.3 | — | 197.0 |
| DE → BR | Send | 69.898 | 7.7 / 188.5 | 7.7 / 188.5 | — |
| DE → BR | Wormhole | 126.678 | 3.9 / 1.8 | 159.7 / 161.8 | — |
| BR → DE | FilePizza | 216.323 | 2.7 / 0.7 | — | 192.0 |
| BR → DE | iced.cloud | 49.255 | 116.3 / 92.2 | — | 198.0 |
| BR → DE | Send | 61.334 | 188.5 / 7.7 | 188.5 / 7.7 | — |
| BR → DE | Wormhole | 315.196 | 2.9 / 0.6 | 165.2 / 160.2 | — |

## Reproduction and limitations

1. Use Chromium 160 and Playwright 1.66 on both clients. Prepare the same random binary per sender and size (204,800 or 104,857,600 bytes). Launch fresh browser contexts and prepare the receiver before timing. Disable the native directory picker on the receiver. In the controlled setup only, expose the isolated interfaces to Chromium so the browsers can connect directly.
2. Start on the loaded sender page. Select the file, generate the share link and pass it through the already connected test controller. Open it immediately, then request the file through the normal interface. Automate PIN entry and approval without adding human reaction time. Record timestamps on synchronized hosts. All clients reported NTP synchronization. At 16:31 UTC the latest reported offsets were below 0.7 ms in magnitude. This spot check does not bound clock error over the entire run. The controlled tests used one system clock.
3. Stop when the browser finishes saving, then verify byte count and SHA-256. For 100 MiB, the automation allowed 140 s for a share link, 480 s after clicking for a browser download event and 580 s for the worker overall. Rotate service order between rounds. Keep unsuccessful attempts in the dataset. One live iced.cloud test timed out at the request button during harness setup. We kept the timeout in the CSV and repeated the test after fixing the automation. The unmodified 200 KiB runs spanned 16:12–16:20 UTC, including the retry. The controlled 200 KiB series ran at 16:15–16:23 UTC including calibration. The two small-file series shared a German machine during the overlap. The first large-file attempts on that machine also overlapped the controlled small-file series from 16:19:47 UTC. Browser timings may reflect resource contention. See `utc` for each launch time.
4. Check endpoint timings separately from application timings. The CSV gives milliseconds, UTC start times, abbreviated edge locations and route observations. WebRTC samples came from `getStats()` on the sender every 300 ms when the selected candidate pair had sent over 8 KiB. RTT includes congestion. ICMP is a separate path measurement.
5. Regenerate the figures from the CSV files with `python3 scripts/bench/render_transfers.py` from the repository root.

The public comparison used the site as served (`app.BHa1HXEo.js` for iced.cloud). The published v1.0.5 web archive has a different frontend bundle. The [500 MiB transport study](BENCHMARKS.md) used the updated test build and started timing at approval.

### Why the 14 December comparison was retired

The earlier 84.4 ms figure measured the two clients only. The old runner looked for a receiver field that iced.cloud did not emit, then fell back to elapsed time **after approval**. The other timers started at file selection and included starting the remote browser. The old 200 KiB and 100 MiB tables therefore used different clocks. Their speed ratios should be discarded.
