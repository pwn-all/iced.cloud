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
