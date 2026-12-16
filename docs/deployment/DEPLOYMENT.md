# iced.cloud — Deployment & Operations Guide

## 1. One-Click Production Deployment (Recommended)

On any fresh Ubuntu 22.04+ / 24.04+ / 26.04+ or Debian 12+ server with ports **80** and **443** reachable:

```bash
curl -fsSL https://raw.githubusercontent.com/pwn-all/iced.cloud/main/scripts/install.sh | sudo bash
```

See [installation options](INSTALL.md) for native binaries, source builds, resource profiles and the complete flag list. For unattended installation, run the following commands on the server.

```bash
git clone https://github.com/pwn-all/iced.cloud.git /opt/iced-cloud
cd /opt/iced-cloud
sudo ./scripts/install.sh \
  --domain iced.example.com \
  --email admin@example.com \
  --maxmind-account-id YOUR_ACCOUNT_ID \
  --maxmind-license-key YOUR_LICENSE_KEY \
  --gsb-key YOUR_GOOGLE_SAFE_BROWSING_KEY \
  --vt-key YOUR_VIRUSTOTAL_KEY \
  --non-interactive
```

### WebRTC connectivity

The web app enables hosted STUN/TURN fallback for new rooms. The provider uses the selected API deployment. The sample environment and installer configure STUN and leave TURN unconfigured.

- `ICED_STUN_SERVERS` lists comma-separated STUN URLs for direct Internet connectivity.
- Set `ICED_TURN_SERVER_URL` to the comma-separated URLs served by your TURN deployment. Include a UDP endpoint for the first attempt and a TCP or TLS endpoint for restrictive networks.
- Set `ICED_TURN_SHARED_SECRET` on the API to match the TURN service when using shared-secret authentication. The API then issues credentials valid for one hour.

- With coturn, install the files in [`infrastructure/turn`](../../infrastructure/turn): the sysctls, the `LD_PRELOAD` shim and its systemd drop-in. coturn otherwise fixes every socket buffer at 64 KiB, which turns off TCP autotuning. A phone on a 300 ms roaming path then receives at most about 80 KB per round trip on each TCP/TLS connection. In a test with six relay lanes and no packet loss this capped a 64 MiB transfer at about 1 MiB/s, and the shim raised it to 2.8 MiB/s. Confirm with `ss -tm '( sport = :3478 )'`: `tb` and `rb` must exceed 131072 on loaded connections.

- The API's WebSocket relay (`/api/v1/relay`) carries bulk data on TCP-only paths in rooms that accepted the hosted relays. Caddy forwards it under `/api/*`. With Nginx add the `location = /api/v1/relay` block from [`infrastructure/nginx`](../../infrastructure/nginx/iced.cloud.conf). Relay pairs live in one API process, so several API instances need sticky routing for this path. Set `ICED_RELAY_DISABLED=1` to turn it off; clients then fall back to WebRTC lanes.

Check the route badge during a transfer. **Secure Relay** means the relay forwards encrypted traffic. A direct connection can still have gathered relay candidates. Plan for relay bandwidth separately from the signaling API. [Measured transfer rates](../architecture/BENCHMARKS.md#500-mib-file-transfers)

### Automatic HTTPS (Let's Encrypt)
Caddy 2.9 automatically requests, validates (HTTP-01 / TLS-ALPN-01), and renews **Let's Encrypt** certificates for `ICED_DOMAIN` as soon as DNS `A`/`AAAA` points to the server and ports `80`/`443` are open. Certificates are persisted in the `caddy_data` Docker volume.

---

## 2. Manual Docker Compose Setup

```bash
cp .env.example .env
chmod 600 .env
```

Generate all required secrets (all-zero keys are rejected in `production` mode):

```bash
openssl rand -hex 32   # ICED_MASTER_KEK_HEX
openssl rand -hex 32   # ICED_ADMIN_VERIFIER_PEPPER_HEX
openssl rand -hex 32   # ICED_RATE_LIMIT_PEPPER_HEX
openssl rand -hex 32   # ICED_TOKEN_SIGNING_KEY_HEX
```

Populate `ICED_DOMAIN`, `ICED_PUBLIC_BASE_URL`, `ICED_ALLOWED_ORIGINS`, `POSTGRES_PASSWORD`, `DATABASE_URL`, `VALKEY_PASSWORD`, `VALKEY_URL`, and the 4 hex keys in `.env`, then fetch initial feeds and start the stack:

```bash
MAXMIND_ACCOUNT_ID=... MAXMIND_LICENSE_KEY=... ./scripts/update-geoip.sh ./data/geoip
ICED_REPUTATION_FEED_DIR=./data/reputation ./infrastructure/reputation/update-feeds.sh
docker compose up -d --build
```

Verify readiness:

```bash
docker compose ps
curl -fsS https://<your-domain>/healthz
curl -fsS https://<your-domain>/readyz
```

---

## 3. Keeping Threat Feeds & GeoIP Fresh

`install.sh` automatically configures `/etc/cron.d/iced-cloud-feeds`:
- **Local Anti-Phishing & Anti-Malware Feeds** (`./infrastructure/reputation/update-feeds.sh`) — refreshed every **30 minutes** into `./data/reputation` (`iced-api` atomically reloads changed files every 60s via `ArcSwap` with zero downtime).
- **Tor Exit List & MaxMind GeoLite2** (`./scripts/update-geoip.sh`) — refreshed daily using `.maxmind.env` (`chmod 600`).

---

## 4. Container Security Hardening

- Both `api` (`UID 10001`) and `web` (`UID 10002`) run as unprivileged non-root users with `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, `ulimits.core: 0`, and explicit CPU/memory limits.
- `postgres` and `valkey` live exclusively on an `internal: true` Docker network with zero public exposure.
- `valkey` runs with `save ""` and `appendonly no` so ephemeral rooms, PoW challenges, sessions, and rate-limit hashes never write to disk.
- Caddy redacts client IPs, full URIs/query strings, `Cookie`, `Authorization`, `X-Csrf-Token`, and `Referer` from access logs, and intentionally delegates `Content-Security-Policy` to SvelteKit (per-request nonce) and `iced-api`.
- All base images use pinned versions (no floating `latest` tags).

---

## 5. Backups & Data Retention

- Perform daily encrypted `pg_dump` backups retained for a maximum of **7 days** (rolling purge).
- Do **not** back up Valkey (strictly ephemeral state).
- Expired destination URLs are wiped immediately on expiration or `max_opens` exhaustion; `domain_reputation_cache` rows not scanned within **30 days** are automatically purged in the background.
