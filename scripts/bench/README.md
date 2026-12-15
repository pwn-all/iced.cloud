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

Times are in milliseconds. `total` starts at file selection, `fromApproval` at the sender approval action. Both end when the downloaded file is available. `toFirst` ends at the first receiver message larger than 10,000 bytes. `bulk` runs between the first and last such messages. `tail` covers the remaining time until download completion. The independent hash check follows those timers. The `logs` array samples the host diagnostics every 1.2 seconds. Pixel emulation leaves the host CPU, network and storage unchanged. Compare matched runs and keep failures.
