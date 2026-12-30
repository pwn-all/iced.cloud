# Direct-path rate control

16 December 2026 · [Controller](../../apps/web/src/lib/webrtc/directRate.ts) · [Model](../../apps/web/src/lib/webrtc/directRateSim.ts) · [Lab script](../../scripts/bench/direct_matrix.sh) · [Earlier experiments](P2P-FEEDBACK.md)

Direct UDP transfers with an initial ICE round trip of at most 50 ms now use one shared rate controller for all bulk lanes. Longer routes (above 50 ms) and TCP-only paths use the WebSocket relay when hosted relays are enabled; when the relay is off or unavailable, longer direct paths and TURN paths keep the per-lane logic of E34 (`85f63de`). The wire format, crypto and receiver limits are unchanged. Two optional additions travel on a new pre-negotiated channel of the control connection, described below. Older peers ignore them.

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

### Probe channel

Both ends open a negotiated, unordered and unreliable channel `iced-rtt` (id 77) on the control connection. The sender sends 8-byte probes, and the receiver echoes them and reports, every 5 ms, the wire bytes each bulk lane has delivered to the page before decryption. The sender maps these counts onto its own send order per lane and feeds the controller within one path RTT. The sender does not repeat chunks that already reached the page, because a busy disk only delays their confirmation. Authenticated feedback still governs credit and completion. The channel carries no file data or secrets. A forged receipt could change the sender's pace or delay a repeat, but it cannot confirm data. An older peer never opens the channel, and the browser drops its packets.

Probes through the encrypted control frames picked up queueing in both crypto workers, up to 200 ms on a 30 ms path. Echoes on the plain channel avoid that, but the controller still does not act on probe delay because receiver scheduling adds similar noise. They are reported in the diagnostics (`q=`).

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

`/api/v1/relay` (`crates/api/src/relay.rs`) pairs two WebSockets and forwards binary messages between them:

- The host authenticates with its host token. Both sides present a random 256-bit ticket that the host sends to the receiver over the encrypted control lane. Each frame stays sealed with the lane key from `derive_lane`, so the relay cannot read file contents or names. Unlike TURN it can read the frame headers, which show the number and size of the files.
- Sockets are counted from upgrade to close, globally, per IPv4 address or IPv6 /64, and per IPv6 /48, including those still waiting for their hello. Unauthenticated waiting peers cannot fill the pending table. Pair slots are RAII guards that travel with the handed-off socket. Pairs end when idle for 60 s, after the room lifetime, or when a reader stops consuming for 30 s. `ICED_RELAY_DISABLED=1` turns the endpoint off. The nginx site needs the `/api/v1/relay` WebSocket location in `infrastructure/nginx`.
- For transfers of 4 MiB or more in rooms that allow hosted relays, when L0 runs over TCP TURN or has a round trip above 50 ms, the host offers two relay lanes with the manifest (the route badge shows `Secure Relay · WebSocket` when L0 is direct). A receiver on a TCP retry opens the sockets while L0 is still being set up. If none pairs, or the receiver does not advertise `relay_ws`, the host opens WebRTC lanes. A failed connection pauses relay plans for a minute.
- TCP paces relay lanes. Each lane may keep twice its peak rate times its lowest ACK delay in flight. A lane that keeps up with the fastest one may also hold an even share of the receiver's credit, which the receiver raises to 16 MiB once a relay lane carries data. A lane that falls behind keeps the smaller window, and HOL rescue copies its head frame once it is three times slower than the fastest relay lane. On the phone one lane once ran at 0.5 MB/s next to 3 MB/s and queued 15 s of data before these limits existed.

`scripts/bench/wan` runs the receiver on a second server behind a shaped, optionally UDP-blocked namespace with NAT, against a public test deployment. `ICED_LAB_RECV_IP_POLICY=disable_non_proxied_udp` reproduces a phone that offers no candidates.

| 64 MiB from approval | WebRTC, TURN TCP | Relay |
|---|---:|---:|
| Lab, 390 ms, 200 Mbit/s | 30.9 s | 11.5–13.7 s |
| Second server over the internet, 300 ms, 100 Mbit/s, 150 MiB | 45.9 s | 19.6 s |
| Android phone, 5G roaming (no UDP), test deployment behind a Cloudflare quick tunnel | 31.5 s | 20.5 s |
| iced.cloud from the second server, 300 ms, 50 Mbit/s, no UDP (TLS TURN for L0) | 62.3 s | 22.6 s |
| iced.cloud from the second server, 300 ms, 100 Mbit/s, no UDP, 150 MiB | 103.0 s | 26.6 s |

The iced.cloud rows ran on 16 December after the release, with the previous client build (`R4`, WebRTC lanes) and the new one against the same API, coturn and nginx. First data arrived after 6.9 s with the new client, 10.6 s with the old.

The same phone took 77 s before the coturn buffer fix and 38 s after it. On the phone the receiver spent 2.2–2.5 s closing the file when the user had picked a save folder: Chrome checks files written through the File System Access API on close. Without a folder the in-memory export took 15 ms.

## Long Direct P2P paths

Above 50 ms, rooms with hosted relays off (or when the WebSocket relay is unavailable) still run the per-lane WebRTC logic. One SCTP association settles near 1.22 MSS / (RTT √p) after random loss, about 5 Mbit/s at 100 ms and 0.05%, so long Direct P2P paths now start with six lanes (iPhones with four of their five). Over the internet from the second server at 100 ms, 50 Mbit/s and 0.05% loss this cut 64 MiB from 20–28 s to 15–21 s. On an iPhone over Wi-Fi at 110 ms a 64 MiB transfer took 20.5 s instead of 25.0 s.

## Limitations and next steps

- The shared controller is limited to paths up to 50 ms. In browsers it still ramps slower than E34 above that.
- On a TCP-only path L0 still needs TURN TCP: the first relay data arrives 4–7 s after approval. Carrying L0 over the relay would save the TURN, ICE, DTLS and SCTP setup.
- The relay pairs sockets inside one API process. With several API instances `/api/v1/relay` must go to one fixed instance; sticky sessions do not bring the two sockets together.
- Relay traffic passes through the API host twice, like TURN traffic.
- No physical phones or cellular paths were tested in this series. Receive-buffer drops on hosts with default UDP buffers cut every build's throughput.
- Most cells are medians of a few transfers on shared virtual machines. The local host showed bimodal results for the same build (E34 at 70 ms: 42–84 Mbit/s).
