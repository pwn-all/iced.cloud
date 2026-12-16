# Direct-path rate control

16 December 2026 · [Controller](../../apps/web/src/lib/webrtc/directRate.ts) · [Model](../../apps/web/src/lib/webrtc/directRateSim.ts) · [Lab script](../../scripts/bench/direct_matrix.sh) · [Earlier experiments](P2P-FEEDBACK.md)

Direct UDP transfers with an initial ICE round trip of at most 50 ms now use one shared rate controller for all bulk lanes. Longer direct paths and every relay path keep the per-lane logic of E34 (`85f63de`). The wire format, crypto and receiver limits are unchanged. Two optional additions travel on a new pre-negotiated channel of the control connection, described below. Older peers ignore them.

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

Both ends open a negotiated, unordered and unreliable channel `iced-rtt` (id 77) on the control connection. The sender sends 8-byte probes, and the receiver echoes them and reports, every 5 ms, the wire bytes each bulk lane has delivered to the page before decryption. The sender maps these counts onto its own send order per lane and feeds the controller within one path RTT. Authenticated feedback still governs credit, retransmission and completion. The channel carries no file data or secrets. A forged receipt could only change the sender's own pace. An older peer never opens the channel, and the browser drops its packets.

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

## Limitations and next steps

- The shared controller is limited to paths up to 50 ms. In browsers it still ramps slower than E34 above that.
- No physical phones or cellular paths were tested in this series. Receive-buffer drops on hosts with default UDP buffers cut every build's throughput.
- Most cells are medians of a few transfers on shared virtual machines. The local host showed bimodal results for the same build (E34 at 70 ms: 42–84 Mbit/s).
