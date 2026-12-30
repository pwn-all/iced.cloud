# iced.cloud — Reproducible Reconnect Storm & Multi-Hour Soak Harness

This directory ships the standalone Node.js generator used to measure **thundering-herd TLS 1.3 WSS reconnect storms** and **continuous multi-hour soak runs** against a live `iced.cloud` production stack (Nginx/Caddy TLS 1.3 + `iced-api` + Valkey + PostgreSQL).

## 1. Thundering-Herd Reconnect Storm (`MODE=storm`)

Ramps `TARGET_ROOMS` (`2 × TARGET_ROOMS` live TLS 1.3 WebSockets: Host + Peer), synchronizes across multiple external servers via `STORM_AT_EPOCH_MS`, simultaneously destroys 100% of TLS sockets, waits `STORM_GAP_MS`, and reconnects every Host + Peer in a burst while reporting exact `p50 / p95 / p99` reconnect latency and restoration rate:

```bash
ulimit -n 65535
MODE=storm \
SERVER_IDX=0 \
USE_TLS=1 \
TARGET_HOST=your.iced.host \
TARGET_PORT=443 \
TARGET_ROOMS=1200 \
CONCURRENCY=70 \
STORM_AT_EPOCH_MS=$(( $(date +%s%3N) + 60000 )) \
STORM_GAP_MS=1500 \
HOLD_POST_SECS=20 \
node --max-old-space-size=4096 scripts/bench/wan_soak_and_storm.mjs
```

## 2. Multi-Hour Continuous Production Soak (`MODE=soak`)

Holds `STEADY_ROOMS` live TLS 1.3 rooms across `SOAK_SECS` (e.g., `3600` for 1h, `14400` for 4h, `86400` for 24h) while continuously creating, PAKE-signaling, approving, and closing short-lived rooms (`CHURN_CONCURRENCY`) and firing periodic reconnect waves (`WAVE_FRACTION` of held rooms every `WAVE_INTERVAL_SECS`):

```bash
ulimit -n 65535
MODE=soak \
SERVER_IDX=0 \
USE_TLS=1 \
TARGET_HOST=your.iced.host \
TARGET_PORT=443 \
STEADY_ROOMS=300 \
SOAK_SECS=14400 \
CHURN_CONCURRENCY=4 \
WAVE_INTERVAL_SECS=300 \
WAVE_FRACTION=0.25 \
CONCURRENCY=50 \
node --max-old-space-size=4096 scripts/bench/wan_soak_and_storm.mjs
```

The held rooms have to outlive the soak. The run ends with an error if the server allows them less than `SOAK_SECS`, so a 24-hour soak needs `ICED_MAX_ROOM_LIFETIME_SECS=87300` or more on the test server (default 86400).

> **Tip:** Run against an isolated staging PostgreSQL database and Valkey DB index with `ICED_ROOM_ADMIT_GLOBAL_PER_MIN` raised above your target burst rate, and monitor true physical `PSS` (`/proc/<pid>/smaps_rollup`) across Nginx/Caddy, `iced-api`, `iced-web`, Valkey, and PostgreSQL to avoid double-counting PostgreSQL `shared_buffers` in summed `VmRSS`.

## One browser transfer over TURN TCP

Use `turn_file.mjs` to compare a root-path static build with a second build on the same test deployment. Each invocation transfers one file. The test deployment must support authenticated TURN over TCP and allow the test origin for the API and signaling. Use a generated file on a machine that has Chromium installed for the Playwright version in `apps/web`. Keep each run separate from builds and other tests.

```sh
sh scripts/build-web-crypto.sh
(cd apps/web && pnpm run build:static)
work=$(mktemp -d)
dd if=/dev/urandom of="$work/input.bin" bs=1048576 count=500
node scripts/bench/turn_file.mjs "$TEST_ORIGIN" apps/web/build-static "$work/input.bin" > "$work/result.json"
```

Set `TEST_ORIGIN` to the HTTPS origin you operate without a trailing slash. The script intercepts client assets locally, uses two isolated Chromium contexts, emulates Pixel 7 on the receiver, filters ICE servers to plain TURN TCP, and requires relay candidates. It checks the first selected pair observed on each reporting connection, matches SAS, waits for a completed browser download and compares SHA-256. A failed route check, digest mismatch or missing bulk timing exits nonzero. It never deploys the build. Clear the temporary directory after retaining any results you need.

Times are in milliseconds. `total` starts at file selection, `fromApproval` at the sender approval action. Both end when the downloaded file is available. `toFirst` ends at the first v1 FileChunk. `bulk` runs from the first to the last new chunk index received across all lanes. The runner includes a short final frame in any arrival order, counts repeated payload in `duplicateBytes`, and requires `measuredBytes` to match the source size. The runner only handles one file per invocation. Older results without `measuredBytes` used a message size threshold of 10,000 bytes and can omit the tail. `tail` covers the remaining time until download completion. The independent hash check follows those timers. The `logs` array samples the host diagnostics every 1.2 seconds. Pixel emulation leaves the host CPU, network and storage unchanged. Compare matched runs and keep failures.

The receiver records the first arrival of each unique chunk index using a monotonic clock. In `arrivals`, `bytesPer250ms` starts with the first such message, includes empty intervals and ends with a potentially partial interval. Its sum should equal `measuredBytes`. `maxGapMs` is the longest interval between new indices, rounded to milliseconds. `gapsOver250ms` counts intervals longer than 250 ms before rounding. `laneStartsMs` gives the relative time each channel first contributed a new index, in arrival order. These counters measure transport delivery before decryption. They exclude startup and finalization.

The sender records aggregate crypto worker counters in `dataSeals`. Each successful `postMessage` containing file data increments `calls` once. `frames` includes every file frame submitted, including any retries. `groupCalls` and `groupFrames` cover requests spanning independent sessions. `largest` is the largest number of data frames in a single request. A fallback running WASM on the main thread produces zero worker calls. These counts describe IPC overhead. They do not measure CPU usage or energy consumption.

Run the same harness against both builds, one transfer at a time. In the sender diagnostic report, `grouped=frames/groups` counts completed multi-lane dispatch groups up to the sample. The harness measures worker messages separately because a rekey, session change or another operation can split a group. The `win` field reports the last window decision on each TCP bulk lane.

To reproduce the CSV columns from individual JSON files, run `python3 scripts/bench/turn_summary.py A1.json B1.json C1.json A2.json D1.json > summary.csv`. Each row uses the filename stem as the run label. By default the diagnostic medians and maxima use samples with six active bulk lanes. Change that filter with `--lanes`. Timing and worker counts cover the full transfer. Missing counters stay blank. Failed integrity or route checks leave the speed columns blank.

## Direct-only browser comparison

Append `--direct` to the single-file command above to start separate Chromium processes, remove ICE servers and require host UDP on each sampled connection. The remote candidate may be host or peer-reflexive. Use a test network where the peers can reach one another directly. The signaling origin still handles room setup. A local fixture can use `http://localhost:4173` with API and WebSocket forwarding in each namespace. No relay process is needed.

```sh
node scripts/bench/turn_file.mjs "$TEST_ORIGIN" apps/web/build-static "$work/input.bin" --direct > "$work/direct.json"
```

Require a successful exit and check `direct`, `verified` and `ok`. The largest observed encrypted data message is `maxWire` in bytes. The normal v1 envelope reaches 16,362 bytes and the large envelope reaches 65,514. Compare the median of `bytes * 8 / (bulk * 1000)` in decimal Mbit/s and the median of `fromApproval` in milliseconds. Keep the per-run times and sample size alongside the medians. For isolated launches `ICED_NETEM_DIR/launch` must run Chromium in the namespace indicated by `ICED_LAB_SIDE` (iced-host or iced-recv).

## Two phone passes on a temporary test room

Run `node scripts/bench/phone_pair.mjs "$TEST_ORIGIN" apps/web/build-static /path/to/new-private-directory` from the repository root. Only use a test origin you operate. The host serves the local build to its own browser, leaving the public receiver unchanged. Keep the printed invitation, PIN and QR private. The sender automatically approves two sequential authenticated requests for the same randomly generated 64 MiB file. If a pass disconnects or fails, it allows one extra attempt for the interrupted pass. That attempt uses a separate `-retry` log. The overall limit is three approvals. No local user file is selected. Join on cellular first, wait for the download, close that tab, switch to Wi-Fi, and open the invitation in a new tab. Each download uses additional transport traffic. Append `--wifi-first` to reverse the planned order. Each JSON summary records `passNumber` and `plannedOrder`. Confirm the actual order with the tester before comparing networks. Browser stats cannot verify the phone's carrier.

The host waits up to 40 minutes for the planned starts, including any retry. Each pass has a 12 minute transfer limit. Separate JSONL logs sample sender state and feedback every 500 ms, with finer monotonic timestamps on connection events. Serial numbers identify local peer connections within each pass. Counter deltas for a selected pair are meaningful only within the same serial and epoch. Per-worker request timings, inter-send gaps and file slice timings are cumulative histograms in milliseconds with upper bounds 0.25, 0.5, 1, 2, 4, 8, 16, 32, 64, 128, 256 and overflow. Unsupported stats are omitted. Transport counters include overhead. Sender completion does not establish a phone-side file digest. Only share the JSON and JSONL files after review. Delete the local test file and invitation when finished.

Append `--smoke` to check the harness with two fresh Chromium receiver contexts and 4 MiB transfers. The cellular pass simulates missing remote UDP candidates. The Wi-Fi pass uses normal ICE. Both require matching SAS and downloaded SHA-256. These are functional checks only.

Use `--smoke-large` for a 32 MiB transfer, exercising early L2 setup on forced Android TCP retries. For each local connection, `firstBulkMs` and `lastBulkMs` mark dispatch of messages larger than 10,000 bytes on bulk channels. The per-channel receive counters and timestamps describe data received by the sender. `statsDurationMs` measures the duration of the sender's stats polling round. Channel error events include a numeric SCTP cause code when available.

The test sender samples each open bulk channel every 100 ms after its first send. The cumulative `queue` fields count samples with bytes pending and samples above the current low-water threshold (`blocked`). These are sampled observations. They cannot establish whether the scheduler was waiting. `flatMs` and `longestFlatMs` track unchanged nonempty buffers without new sends. A sampling gap above 250 ms resets the interval. `queueFlat` marks one second of unchanged backlog and `queueChanged` marks the next change or sampling gap. Use receiver progress and transport counters to interpret these events.

Use `--smoke-loss` for a single isolated Chromium check. It simulates a failed primary connection while the control data channel still reports open, then closes the receiving tab. After four seconds, the sender must report transport loss with no new peer connections and no remaining active lanes.

Use `--smoke-resume` to leave the receiving tab open on a simulated primary failure after at least 450 sealed frames of a 32 MiB transfer. The check requires a new connection, a transport interruption, successful completion and a matching SHA-256. During a live test the recorder waits up to 20 seconds after `stop=transport_lost` for a new approved receiver row. It follows a unique new approval without pressing another button and emits a `resumeRow` event. Keep the room private and use one test phone at a time. Summaries include the number of interruptions. Exclude interrupted runs from ordinary speed comparisons.

## Isolated TURN TCP comparison on Linux

Run on a dedicated test machine with root access, iproute2, ethtool, iputils, OpenSSL, coturn, Node and the web workspace's Playwright dependencies. Prepare two idle test network namespaces named `iced-host` and `iced-recv`, each with HTTPS, WebSocket and DNS access to your test origin. Leave 10.237.41.0/30 and 10.237.42.0/30 free. Use two static builds, a random sample file and a new output directory. Set `ICED_LAB_CHROME` to an installed Playwright Chromium or headless shell executable if necessary.

```bash
bash scripts/bench/netem_pair.sh "$TEST_ORIGIN" build-A build-B sample.bin results
python3 scripts/bench/turn_summary.py results/*.json > runs.csv
```

The runner starts a disposable TCP-only TURN listener in a third namespace with no default route. Only the new veth pairs get netem queues. Signaling remains on the existing interfaces. Sender latency is 10 ms each way at 300 Mbit/s. The long profile adds 180 ms each way at the receiver with 10 Mbit/s down and 4 up. The short profile adds 50 ms each way with 50 down and 20 up. Neither profile injects random loss. The fixed delay models the path to the relay. It cannot reproduce a carrier or radio stack.

The long profile runs A B B A and the short profile runs B A A B. Use `ICED_NETEM_SMOKE=1` for one short A transfer. The script records ping, queue statistics, JSON results and stderr separately, continues after a failed transfer and returns nonzero if any trial failed. Check failed.txt before summarizing and retain failed trials separately. The runner records receiver downlink queue counters before and after each run. The summary reports the difference in dropped packets in `netemDrops` and leaves it blank on older single-snapshot files. The harness removes its private relay, configuration and veth interfaces on exit. Keep logs private.

In isolated mode the two browsers run separately. Diagnostics sample every 500 ms. The firstFourMs and firstSixMs fields mark the first transferring sample with at least that many active bulk lanes. maxActive and observedLaneEvents also cover all transferring samples. Missing events can fall between samples.

### Receiver stalls and throttling

Use the isolated TURN setup above. An 8 MiB random payload gives the fourth lane time to open. A run fails if a requested stall never happens or its first affected chunk never arrives. To delay ordered application delivery on L4 for 6.9 s and L3 for 2.6 s, run

```bash
ICED_LAB_HOLD_MS=6900 ICED_LAB_SECOND_HOLD_MS=2600 \
  bash scripts/bench/netem_pair.sh "$TEST_ORIGIN" build-A build-B sample.bin two-stalls
python3 scripts/bench/turn_summary.py two-stalls/*.json > two-stalls.csv
```

Omit the second variable for L4 alone. Each stall starts at that lane's next file chunk after 1 MiB of unique payload has arrived. The harness queues subsequent events on that channel in order for up to 15 seconds. L0, the transport and other channels keep running. A retry on another channel may deliver the delayed index first. This models a receiver delivery pause. It leaves the SCTP and TCP acknowledgment mechanisms running.

- `hold_recoveredMs` and `secondHold_recoveredMs` measure time from intercepting the first affected index to its first delivery on any channel.
- `maxFrontierGapMs` measures the longest pause between advances of the contiguous file prefix at the browser's incoming data events. It excludes local decryption, storage and export.
- `frontierMax` counts early copies queued as observed at the selected lane count. A racing ACK can cancel one before encryption. The `frames` column measures actual worker encryptions. Late copies arriving after the download can be absent from `duplicateBytes`.
- `fromApproval` ends when the download is available. The runner separately compares the downloaded size and SHA-256 with the input.

For a longer A B B A sweep, use

```bash
ICED_NETEM_SWEEP=1 bash scripts/bench/netem_pair.sh "$TEST_ORIGIN" build-A build-B sample.bin sweep
python3 scripts/bench/turn_summary.py sweep/*.json > sweep.csv
```

The seven profiles cover 8/120/200/380/600 ms at 100/50/20/10/8 Mbit/s down, plus 380 ms at 10 Mbit/s with 0.1% random downlink loss and 380 ms at 2 Mbit/s. Uplink is half the downlink rounded down plus 1 Mbit/s. The downlink queue holds 60 packets plus the configured rate in Mbit/s times receiver one-way delay in ms divided by 12, rounded down. Sweep mode supersedes the narrow series and requires two application builds. Smoke mode selects a single short run. Keep builds and other benchmarks off the measurement host during timing comparisons.

Use `ICED_NETEM_SWEEP=frontier` for the E34 comparison of 8 MiB files, three trials per build at each of 120 and 380 ms. Use `ICED_NETEM_SWEEP=tail` for 30 consecutive trials of build B at 380 ms. Both presets default to a 6,900 ms L4 hold. Override with `ICED_LAB_HOLD_MS=0` for a control. The tail preset still takes both build paths. Use a new results directory for each preset.

### Raw WebRTC reference

Set `ICED_NETEM_REFERENCE_LANES=6` (1 through 8) to bracket A and B with two R runs on each profile. With `ICED_NETEM_SMOKE=1` this runs one short A and one short R. Set `ICED_NETEM_NARROW=1` for a separate 380 ms series at 2/1 Mbit/s with a 92-packet queue. Use a fresh results directory for each series. Smoke mode takes precedence. The file must be at least 1 MiB.

`rtc_reference.mjs` sends the sample byte count on already-open, ordered and reliable channels, each on its own PeerConnection. It uses a reusable synthetic payload, 16,320 bytes and 42 bytes of framing per full message. The receiver checks unique indices, per-lane order, lengths and total bytes. Both endpoints must report TCP relays on all connections in the isolated harness. Use `node scripts/bench/rtc_reference.mjs 33554432 6 --local` for a separate unshaped sanity check without TURN.

Compare the R bulk interval only. It includes SCTP startup from the first data message and omits connection establishment, the product handshake, application encryption, storage and file verification. The sender can buffer 16 messages per lane. The R result is sensitive to buffer depth, lane count and variation in the path. Record the number of lanes used by each application run alongside the reference. The physical limit of the link cannot be inferred from this control.

For a large-frame direct reference use `node scripts/bench/rtc_reference.mjs 8388608 4 --direct`. Set `ICED_NETEM_DIR` to the directory containing the lab's executable `launch` wrapper. It starts Chromium in the namespace named by `ICED_LAB_SIDE` (`iced-host` or `iced-recv`). Provide a routed UDP link between these namespaces and apply the same shaping as in the file test. This mode needs no TURN configuration. It checks the selected host UDP pairs on both ends, sends 65,472 payload bytes plus 42 framing bytes per full message, and refills to two messages per lane. The four associations are open before the measurement starts. Compare only the bulk interval at the same size and shape.

An optional fourth argument sets a target aggregate payload rate in Mbit/s. For example, `node scripts/bench/rtc_reference.mjs 8388608 4 --direct 80` uses one timer across four lanes and skips full queues. It sends at most one message per tick. Timer granularity, queue pressure and SCTP ramp-up can all reduce the measured rate. Omit the argument for immediate refill. Report paced and unpaced results separately along with queue drops.

## Direct UDP matrix with a corrected bottleneck queue

`direct_matrix.sh HTTPS_ORIGIN BUILDS_DIR SAMPLES_DIR RESULTS_DIR KEY...` runs one direct transfer per key between the `iced-host` and `iced-recv` namespaces over a shaped veth pair. Set `ICED_NETEM_DIR` to the directory with the `launch` wrapper described above, which starts the browsers in these namespaces. A run whose bytes did not cross the shaped link fails. The default routes of both namespaces point to the pair during the runs and are restored afterwards. A key `E61-64-70-100-0-50-1` selects `BUILDS_DIR/E61`, `SAMPLES_DIR/64.bin`, 70 ms RTT, 100 Mbit/s each way, no random loss, a 50 ms bottleneck queue and trial 1. netem counts packets in its delay line against `limit`, so the script sizes the limit for the delay line plus the queue. A fixed `limit 1000` leaves no queue at all from about 200 ms RTT at 100 Mbit/s. The script samples the sender queue every 100 ms into `.q`, saves UDP buffer error counters for both namespaces in `.udp`, streams sender diagnostics to `.err` (`ICED_TRACE`) and keeps the usual JSON result. Summarize with `python3 -I direct_summary.py RESULTS_DIR/*.json`. See [P2P-RATE.md](../../docs/architecture/P2P-RATE.md) for results and the shared direct controller.

## Other services

`compare_services.mjs HOST RECV FILE ROUNDS SERVICE...` sends one file through iced.cloud, FilePizza, Send or Wormhole between two servers and prints one CSV line per transfer. The comment at its top says what the servers need. [Results](../../docs/architecture/BENCHMARKS.md)

## Comparing verified downloads

Run `python3 scripts/bench/comparison_summary.py` from the repository root to recalculate the [December comparison](../../docs/architecture/P2P-FEEDBACK.md#medium-files-on-a-tcp-relay-and-comparison-with-other-clients). Pass a CSV path to use another file with the same columns. The summary keeps attempts and successes separate by phase, profile, build and size. Join the numeric sender samples by the `run` field. Times use milliseconds unless otherwise labeled.
