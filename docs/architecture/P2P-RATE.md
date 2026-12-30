# Direct-path rate control

16 December 2026 · [Controller](../../apps/web/src/lib/webrtc/directRate.ts) · [Model](../../apps/web/src/lib/webrtc/directRateSim.ts) · [Lab script](../../scripts/bench/direct_matrix.sh) · [Earlier experiments](P2P-FEEDBACK.md)

Direct UDP transfers with an initial ICE round trip of at most 50 ms use one shared rate controller for all bulk lanes. In rooms that allow hosted relays, distant transfers, routes above 50 ms, and paths where ICE finds nothing in time run completely over the WebSocket relay instead of WebRTC. When the relay is off or unavailable, longer direct paths and TURN paths keep the per-lane logic of E34 (`85f63de`). The receiver reports deliveries on a channel of the control connection, described below.

## Results

Chromium 160 on both ends, direct UDP between two network namespaces, 100 Mbit/s each way with a 50 ms bottleneck queue, 64 MiB of random data, SHA-256 checked after every download. A 100 Mbit/s link carries at most about 91.6 Mbit/s of file payload. Values are the median bulk throughput in Mbit/s from the first to the last chunk, with the number of transfers in brackets. Two machines (an isolated test host and B) ran the builds interleaved. A third host with default 208 KiB UDP buffers is listed separately because receive-buffer drops dominated there.

| RTT | `main` (`2331d10`) | E34 (`85f63de`) | This build | vs `main` | vs E34 |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 2 ms | 59.1 (1) | 88.7 (9) | **91.1** (6) | +54% | +3% |
| 30 ms | 32.5 (1) | 62.5 (10) | **87.7** (7) | ×2.7 | +40% |
| 30 ms, 150 MiB | 48.8 (1) | 56.1 (1) | **77.8** (1) | +59% | +39% |
| 70 ms | 33.8 (3) | 80.8 (11) | 84.2 (2), E34 logic | ×2.5 | same logic |
| 110 ms | 28.6 (3) | 59.3 (10) | 62.8 (2), E34 logic | ×2.2 | same logic |
| 200 ms | 25.6 (3) | 43.3 (9) | 48.1 (2), E34 logic | ×1.9 | same logic |
| 200 KiB from approval, 30 ms | 618 ms | 621 ms | 590 ms | — | — |

On 2 ms the gain is mostly consistency: E34 ranged from 57 to 90 Mbit/s, this build from 90.7 to 91.8. Above 50 ms the shared controller still lost to E34 in browsers (for example 50–55 against 81 Mbit/s at 70 ms), so those paths keep E34's per-lane windows. The two transfers per cell of this build there fall within E34's spread on the same host (70 ms: 55.7–81.9). The model predicts better results for the shared controller, so browser-specific effects, listed below, remain to be resolved. A 200 KiB file never opens bulk lanes, so connection setup sets its time for every build (host with default UDP buffers).

The host with default UDP buffers measured `main`, E34 and this build at 31.9/67.0/85.2 Mbit/s on 2 ms and 32.3/43.7/77.8 on 30 ms.

## How the controller works

`DirectRateController` keeps one estimate for all direct lanes, since they share the bottleneck.

- **Bandwidth** is the maximum over two seconds or ten rounds of the delivery rate, measured over a window of at least two round trips or eight confirmation intervals, plus the exact delivery of each round. Single confirmations batch up to 256 KiB and would overstate the rate. Samples taken just after a late frame are skipped, because ordered delivery releases everything queued behind a repaired SCTP packet at once.
- **Startup** allows twice the estimated BDP in flight (1.35× above 1 MiB) and ends after two rounds without 25% (12%) growth or on a local discard. SCTP slow start sets the pace.
- **Cruise** paces at the estimate. A probe runs at 1.25× and continues while each round delivers 10% more. SCTP grows a window only while it has data waiting, so a short probe followed by a deep drain starves it. A round that was limited only by pacing yet delivered less than 93% of the pace lowers the estimate.
- **The window** bounds data that has left the browser queues: twice the BDP over the ICE round trip plus the median confirmation delay beyond it. Browser confirmations typically take twice the path RTT, so a window from the minimum would cap the rate.
- **Lanes**: four fixed bulk connections. Each keeps two frames, or about 20 ms of its share, queued so SCTP always has data. Lanes are chosen by expected completion from their own delivery rate.
- **Recovery**: a lane that stays silent for max(1 s, 6 RTT) while siblings deliver is replaced, since an SCTP association in timeout backs off for seconds. A lane that is window-limited at under half the best sibling's rate for eight RTTs is also replaced: after one loss its ssthresh caps it near ssthresh/RTT for the rest of the transfer, while a new association starts in slow start. A frontier frame missing for three RTTs is resent with up to 16 frames behind it.

### Receipt channel

Both ends open a negotiated, unordered and unreliable channel `iced-receipts` (id 77) on the control connection. The receiver reports, every 5 ms, the wire bytes each bulk lane has delivered to the page before decryption. The sender maps these counts onto its own send order per lane and feeds the controller within one path RTT. The sender does not repeat chunks that already reached the page, because a busy disk only delays their confirmation. Authenticated feedback still governs credit and completion. The channel carries no file data or secrets. A forged receipt could change the sender's pace or delay a repeat, but it cannot confirm data.

The controller does not act on delay. Probes through the encrypted control frames picked up queueing in both crypto workers, up to 200 ms on a 30 ms path, and echoes on the plain channel showed similar noise from the receiver's scheduling, so both are gone.

## What we learned about Chromium's SCTP

Measured with two blank pages and raw `RTCDataChannel`s (64 KiB messages, 70 ms, 100 Mbit/s):

| Sender | Mbit/s | Drops |
| --- | ---: | ---: |
| One channel, 4 MiB buffered | 5.6 | 915 |
| Four channels, paced at 88 Mbit/s, unbounded queue | 15.7 | 1,007 |
| Four channels, paced at 88 Mbit/s, at most one queued message per channel | 80.1 | 0 |
| Four channels, paced at 120 Mbit/s, one queued message | 48.3 | 318 |
| Four channels, 64 KiB queued each, no pacing (corrected queue) | 38.1 | 667 |

- dcSCTP runs NewReno per association. Slow start reaches line rate within a few RTTs, but one burst loss halves the window, and repeated losses end in retransmission timeouts with exponential backoff. The application must pace and must bound the data in flight.
- `bufferedAmount` falls when dcSCTP accepts data, and the update reaches the page late. A frame can be confirmed before its release is visible.
- Pacing below SCTP's capacity leaves it application-limited, and its window stops growing. Probes have to be sustained to let it grow.
- After a loss, an association stays in congestion avoidance at about ssthresh/RTT: on a 200 ms path all four lanes stayed near 57 Mbit/s for the rest of a model run after four drops.

## Lab method

`scripts/bench/direct_matrix.sh` shapes a veth pair between the `iced-host` and `iced-recv` namespaces, runs `turn_file.mjs --direct` per key and samples the sender queue every 100 ms. Keys name the build, file size, RTT, rate, loss and bottleneck queue in milliseconds. `direct_summary.py` prints one line per transfer.

Earlier runs set `netem limit 1000`. netem counts packets in its delay line against that limit, and at 100 Mbit/s the one-way delay line alone holds about 490 packets at 100 ms RTT and 1,480 at 300 ms. Those paths had almost no queue or none at all, so every ramp-up overflowed. With the limit covering the delay line plus a 50 ms queue, E34 measured about 49 Mbit/s at 300 ms rather than 25. Results from before this correction above about 100 ms RTT understate every build.

`directRateSim.ts` models NewReno lanes, a tail-drop bottleneck, ordered delivery and receiver confirmation delays. Use it to compare controller variants in seconds (`ICED_SIM2=30,70,110 npx vitest run src/lib/webrtc/sim/sweep2`), then confirm in browsers. It does not model timer jitter, browser IPC or receiver CPU.

## TCP relay to a phone without UDP

A phone on mobile data in roaming offered no ICE candidates at all. Every transfer to it ran over TURN TCP/TLS at 300–390 ms RTT, so the direct controller never applies there.

Two limits sat outside the network:

- Stock coturn pins its TCP socket buffers at 64 KiB, which disables kernel autotuning. One lane then carries about 80 KB per round trip. The LD_PRELOAD shim in `infrastructure/turn` restores autotuning. Production already used it, but the phone test stand did not: 64 MiB took 77 s before the shim and 38 s after.
- Chromium pins its own relay TCP sockets at 128 KiB (`skmem rb262144`). The receiver advertises a window of about 127 KB on Android and 153 KB on Linux, and never more. One lane therefore cannot exceed that window per round trip: about 0.33–0.4 MB/s at 390 ms, whatever the path. TURN-side `ss -ti` shows the bulk connections `rwnd_limited` with a standing queue in the relay's send buffer. That queue is why ACKs took 870 ms on a 390 ms path. The 2.8 MiB/s plateau seen on the phone was seven lanes times this window, not the cellular capacity.

On the client side:

- Throughput on a long relay scales with the number of lanes. Large Android transfers on a relay of at least 250 ms now start all eight bulk lanes instead of six (`computeAdaptiveLaneLimits`). A forced TCP retry for at least 32 MiB opens them together with L0 instead of a round trip after it (`earlyBulkLaneCount`).
- A long TCP lane no longer waits at two frames until eight are confirmed. It starts at four frames and gains one per authenticated frame, so the window doubles each round trip until the feedback window takes over (`relayStartWindow`). The long-haul delay cap and pacing cuts do not apply during that phase, because ACKs lag sends by a round trip while the window grows. Sustained ACKs above 2.5 times the base RTT end it.
- The host retries over TCP 1.2 s after an Android receiver's answer arrives without candidates, instead of after 2 s.
- The receiver reports how long it took to flush, verify and export the last file (`done: rxFinalize=…`). On the phone the transfer completed 2.2 s after the last authenticated byte.

`ICED_LAB_FALLBACK=1` makes the `turn_file.mjs` receiver offer no candidate until the TCP retry, as the phone did. Medians of 64 MiB transfers from approval, with production coturn settings (shim, BBR, 16 MiB buffers) unless noted. The receiver leg had a 500 ms queue. Single runs unless two values are given:

| Receiver leg | Before (`050ab65`) | Eight lanes and slow start |
|---|---:|---:|
| 390 ms, 25 Mbit/s | 38.1 / 36.1 s | 32.7 / 32.2 s |
| 390 ms, 50 Mbit/s | 35.2 s | 30.5 s |
| 120 ms, 50 Mbit/s, 200 ms queue | 16.9 s | 16.1 s |
| 390 ms, 25 Mbit/s, stock coturn | 76.7 / 68.3 s | 58.6 / 58.4 s |

At 390 ms and 50 Mbit/s six lanes stayed near 2.2 MiB/s and eight near 3.0 MiB/s. Both match lanes times window over RTT. More than eight lanes needs a protocol change: `derive_lane` and the signaling server accept lane IDs 1–8.

## WebSocket relay

Eight lanes still cap a long TCP relay at eight receive windows per round trip. A browser WebSocket is an ordinary connection whose buffers the kernel autotunes: in the lab one fetch reached 79 Mbit/s and four reached 131 Mbit/s over 390 ms, where eight TURN TCP lanes stayed near 25 Mbit/s. On long Internet routes (above 50 ms round trip), packet reordering also makes browser SCTP treat out-of-order packets as loss; direct transfers between continents ran at 9–50 Mbit/s compared with 60–200 Mbit/s over the relay.

A transfer runs either completely over WebRTC (direct or TURN) or completely over the WebSocket relay (`/api/v1/relay`, `crates/api/src/relay.rs`, `apps/web/src/lib/webrtc/relayLane.ts`, `apps/web/src/lib/webrtc/relayStream.ts`). There is no mix of the two.

- As soon as the PIN is proven, while the host still compares the code, both pages open three WebSockets ("lanes") to `/api/v1/relay` in rooms that allow hosted relays. Each lane uses a 256-bit ticket derived from the shared session ID and lane number (`relay-lane:1..3`), so nothing is announced over signaling.
- The host sends `{"role":"host","room_id","host_token","ticket","early","n"}` and the receiver sends `{"role":"peer","ticket","n"}`. `n` is the next key incarnation that side can derive for the lane; the server answers both with the larger one in `{"paired":true,"n":1,"rtt_ms":[host,receiver]}`. `rtt_ms` gives both browsers' round trips to the server, measured from an initial WebSocket ping, and is left out when both share the same IPv4 address or IPv6 /64 prefix.
- `early: true` means the host is still comparing the code. These pairs wait for the first binary frame and count as a quarter of a running pair. After Send the host dials with `early: false`, so a new pair runs immediately. The server admits waiting pairs while `4 * running + waiting` is below twice `ICED_RELAY_MAX_PAIRS`, and running pairs while a running place is free. All waiting pairs close when the last running place is taken, or when that sum has reached four times the limit and another running pair comes. The pages dial again and can choose WebRTC while the relay is full. A pair without file data ends after 5 minutes and both pages dial again. A new hello with the ticket of a waiting socket of the same side replaces that socket; with the ticket of a running pair it ends that pair so the other side dials again too.
- While a waiting pair sits idle, if the receiver is at least 30 ms from the server, the server sends up to 240 KiB of filler text per lane in steps of 16, 32, 64 and 128 KiB, each after the pong for the previous step (stopping early if a step takes three round trips or once file data starts); the page ignores text frames. This opens the TCP congestion window before the click, and BBR keeps it. A host at least 30 ms away does the same in its direction, in steps of 14, 28, 56 and 112 KiB. The server answers each step with an empty text and forwards none of it. Windows keeps the window of an idle connection, so the page of a Windows host sends the filler as soon as a lane is up. Other systems shrink the window again within a second, so there it waits until the pointer reaches the Send button. No file data moves before the click.
- Route choice on click: if the two distances from the server differ by more than 25 ms and the transfer is at most 64 MiB, it starts over the relay at once without any WebRTC offer. Otherwise ICE runs: a route with a round trip above 50 ms (the lowest of the first checks for transfers from 4 MiB on) or through TURN takes the relay whatever the size. If ICE finds nothing 350 ms (below 4 MiB), 1.2 s (up to 64 MiB) or 4.5 s (larger; 1.2 s if UDP is visibly blocked) after the receiver's answer, the relay takes over. Everything else runs over WebRTC. If the relay is unavailable, WebRTC continues alone, trying TURN over TLS last if the room has such a server.
- The host sends one stream: a 4-byte length, the file list, then all files one after the other. Frames carry up to 65,472 bytes of payload (12 KiB for the first 256 KiB and on slow lines, so that a cold connection takes one at once and a slow one keeps answering), are sealed with the keys of their lane (`derive_lane` with slots 6 to 8 and `n`; WebRTC lanes use the numbers from 2^31 on, so the two never share a key), and store their byte offset in the stream (`file_id` and `flags` are 0). Any lane may carry any frame. The relay sees neither names nor contents nor the number of files, only the total volume and timing.
- The receiver confirms on each lane how many frames of that lane arrived, up to where the stream is contiguous, how far the host may send (16 MiB beyond what is written), and how many files are saved. There is no per-file confirmation. The host sends at most 4 MiB before the first confirmation. A lane that owes an answer for 5 s, or three times as long as the slowest recent answer, is replaced. If the end of the stream or the position everybody waits for is late on one lane, the host repeats those frames on another lane (at most 2 MiB at the end).
- A lost or silent lane is dialled again by both pages on their own for up to 10 minutes with fresh keys of the same session (`n` incremented), without a new join or approval; unconfirmed frames move over the other lanes. If the server answers but the host does not come back to the relay (for example after a page reload), the receiver rejoins the room with its resume ticket, as on direct transfers.
- On the server, sockets are counted from upgrade to close globally, per IPv4 address or IPv6 /64, and per IPv6 /48. Unauthenticated waiting peers cannot fill the pending table. Pairs end after 5 minutes without file data, after 60 s idle once data has flowed, when the room ends, or when a reader stops consuming for 30 s. `ICED_RELAY_DISABLED=1` turns the endpoint off. The Nginx site needs the `/api/v1/relay` WebSocket location in `infrastructure/nginx`.

Measured on 30 December, from the click on Send to the saved file, in seconds: median of two runs, headless Chromium on servers. Version 1.2.0 ran on iced.cloud, this version on a copy of the service in another data centre in Germany. Three of the 72 runs of 1.2.0 were stopped after 72 s, two did not get as far as the transfer and are left out. Round trip to either: Germany 4 ms, US 86 ms, India 119 ms, Brazil 205 ms.

| Route | 200 KB, 1.2.0 | 200 KB | 10 MB, 1.2.0 | 10 MB | 64 MB, 1.2.0 | 64 MB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Germany to US | 1.02 | 0.15 | 5.23 | 0.53 | 34 | 1.53 |
| Germany to India | 1.39 | 0.19 | 8.07 | 0.90 | 50 | 4.47 |
| Germany to Brazil | 2.28 | 0.18 | 8.71 | 1.13 | 61 | 2.94 |
| US to Germany | 1.03 | 0.23 | 3.34 | 0.97 | 19 | 1.93 |
| US to India | 3.29 | 0.33 | 14 | 1.18 | 63 | 3.77 |
| US to Brazil | 1.48 | 0.36 | 3.85 | 1.27 | 21 | 3.35 |
| India to Germany | 1.47 | 0.33 | 4.06 | 1.29 | 34 | 3.03 |
| India to US | 3.03 | 0.39 | 9.68 | 1.13 | 64, one over 72 | 3.35 |
| India to Brazil | 3.22 | 0.46 | 8.44 | 1.46 | 44 | 3.69 |
| Brazil to Germany | 2.39 | 0.54 | 8.92 | 2.05 | 58 | 4.24 |
| Brazil to US | 1.48 | 0.63 | 5.48 | 2.32 | 44 | 4.58 |
| Brazil to India | 3.15 | 0.64 | 16 | 2.38 | over 72 | 4.56 |

The pointer that reaches the Send button opens the window of the host's connections. With 300 ms between the two, 200 KB from India to the US take 0.24 s and 10 MB from Brazil to Germany 1.8 s. Twenty photos (87 MiB) from India to Brazil took 5.6 s (15.5 s in 1.2.0). After an outage of 8 to 30 s, data flowed again 1 to 3 s after its end; after a restart of the API, within 1.7 s. A line of 32 KB/s carried 1 MB in 51 s without a new connection.

Earlier mixed-mode relay (16 December, before the rewrite, when the control lane still ran over WebRTC and needed TURN TCP on UDP-blocked paths, with first data arriving after 6.9 s on iced.cloud): `scripts/bench/wan` ran the receiver on a second server behind a shaped, optionally UDP-blocked namespace with NAT (`ICED_LAB_RECV_IP_POLICY=disable_non_proxied_udp` reproduces a phone that offers no candidates).

| 64 MiB from approval (earlier mixed-mode relay) | WebRTC, TURN TCP | Old mixed relay |
|---|---:|---:|
| Lab, 390 ms, 200 Mbit/s | 30.9 s | 11.5–13.7 s |
| Second server over the internet, 300 ms, 100 Mbit/s, 150 MiB | 45.9 s | 19.6 s |
| Android phone, 5G roaming (no UDP), test deployment behind a Cloudflare quick tunnel | 31.5 s | 20.5 s |
| iced.cloud from the second server, 300 ms, 50 Mbit/s, no UDP (TLS TURN for L0) | 62.3 s | 22.6 s |
| iced.cloud from the second server, 300 ms, 100 Mbit/s, no UDP, 150 MiB | 103.0 s | 26.6 s |

The same phone took 77 s before the coturn buffer fix and 38 s after it. On the phone the receiver spent 2.2–2.5 s closing the file when the user had picked a save folder: Chrome checks files written through the File System Access API on close. Without a folder the in-memory export took 15 ms.

## Long Direct P2P paths

Above 50 ms, rooms with hosted relays off (or when the WebSocket relay is unavailable) still run the per-lane WebRTC logic. One SCTP association settles near 1.22 MSS / (RTT √p) after random loss, about 5 Mbit/s at 100 ms and 0.05%, so long Direct P2P paths now start with six lanes (iPhones with four of their five). Over the internet from the second server at 100 ms, 50 Mbit/s and 0.05% loss this cut 64 MiB from 20–28 s to 15–21 s. On an iPhone over Wi-Fi at 110 ms a 64 MiB transfer took 20.5 s instead of 25.0 s.

## Limitations and next steps

- The shared controller is limited to paths up to 50 ms. In browsers it still ramps slower than E34 above that.
- The relay pairs sockets inside one API process. With several API instances `/api/v1/relay` must go to one fixed instance; sticky sessions do not bring the two sockets together.
- Relay traffic passes through the API host twice, like TURN traffic.
- No physical phones or cellular paths were tested in this series. Receive-buffer drops on hosts with default UDP buffers cut every build's throughput.
- Most cells are medians of a few transfers on shared virtual machines. The local host showed bimodal results for the same build (E34 at 70 ms: 42–84 Mbit/s).
