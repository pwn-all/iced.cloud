# iced.cloud — Deployment & Operations Guide

## 1. One-Click Production Deployment (Recommended)

On any fresh Ubuntu 22.04+ or Debian 12+ server (native binaries need Ubuntu 24.04+) with ports **80** and **443** reachable:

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

### Choosing the domain

The site tells browsers to use HTTPS only, for two years and for all subdomains (`Strict-Transport-Security: max-age=63072000; includeSubDomains; preload`). With `--domain example.com`, visitors of the site can no longer open `http://intranet.example.com`. Use a name of its own, such as `iced.example.com`, unless everything below the domain works over HTTPS.

### WebRTC connectivity

The web app enables hosted relays (TURN and the WebSocket relay) for new rooms. The provider uses the selected API deployment. The sample environment and installer configure STUN and leave TURN unconfigured.

- `ICED_STUN_SERVERS` lists comma-separated STUN URLs for direct Internet connectivity.
- Set `ICED_TURN_SERVER_URL` to the comma-separated URLs served by your TURN deployment. Include a UDP endpoint for the first attempt and a TCP or TLS endpoint for restrictive networks.
- Set `ICED_TURN_SHARED_SECRET` on the API to match the TURN service when using shared-secret authentication. The API then issues credentials valid for one hour. The web app requests new ones before it opens a connection with credentials that end within ten minutes. coturn checks the end only when a connection starts, so a running transfer can take longer.
- Anyone who opens a room can get these credentials, so the TURN service itself must limit what they allow. With coturn, block your own networks with `denied-peer-ip` (at least `0.0.0.0-0.255.255.255`, `10.0.0.0-10.255.255.255`, `100.64.0.0-100.127.255.255`, `127.0.0.0-127.255.255.255`, `169.254.0.0-169.254.255.255`, `172.16.0.0-172.31.255.255`, `192.168.0.0-192.168.255.255`, `::1` and `fc00::-fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff`), set `no-multicast-peers`, and bound use with `user-quota`, `total-quota` and `max-bps`.

- With coturn, install the files in [`infrastructure/turn`](../../infrastructure/turn): the sysctls, the `LD_PRELOAD` shim and its systemd drop-in. coturn otherwise fixes every socket buffer at 64 KiB, which turns off TCP autotuning. A phone on a 300 ms roaming path then receives at most about 80 KB per round trip on each TCP/TLS connection. In a test with six relay lanes and no packet loss this capped a 64 MiB transfer at about 1 MiB/s, and the shim raised it to 2.8 MiB/s. Confirm with `ss -tm '( sport = :3478 )'`: `tb` and `rb` must exceed 131072 on loaded connections.

- The API's WebSocket relay (`/api/v1/relay`) carries full transfers (three lanes per session) in rooms that accepted the hosted relays when the two browsers' distances from the server differ by more than 25 ms (up to 64 MiB), when ICE measures a round trip above 50 ms or selects TURN TCP/TLS, or when ICE finds no path in time. Both browsers open waiting lanes as soon as the PIN is verified. `ICED_RELAY_MAX_PAIRS` sets the limit of running pairs per API process (range `1` to `2560`). The API uses 512 if unset. The sample environment sets 42 and the [installer sizes it from memory](INSTALL.md). Waiting pairs count as a quarter of a running pair and are admitted while `4 * running + waiting < 2 * ICED_RELAY_MAX_PAIRS`. A pair starts running on its first binary frame or immediately if the host dials after Send. Taking the last running place closes all remaining waiting pairs so the pages can choose WebRTC. A pair without binary data ends after five minutes. Caddy forwards `/api/v1/relay` under `/api/*`. With Nginx include both WebSocket locations (`/api/v1/signaling` and `/api/v1/relay`) from [`infrastructure/nginx`](../../infrastructure/nginx/iced.cloud.conf). Relay pairs live in one API process, and host and receiver connect separately. With several API instances, route this path to one fixed instance; sticky sessions do not bring the two together. Set `ICED_RELAY_DISABLED=1` to disable the endpoint (it returns 404); clients then use WebRTC alone.

Check the route badge during a transfer. **Secure Relay · WebSocket** means the transfer runs over the API's WebSocket relay, and **Secure Relay** with TURN means a TURN server forwards WebRTC traffic. A direct connection can still have gathered relay candidates. Plan for relay bandwidth separately from the signaling API. [Measured transfer rates](../architecture/BENCHMARKS.md#500-mib-file-transfers)

### Automatic HTTPS (Let's Encrypt)
Caddy automatically requests, validates (HTTP-01 / TLS-ALPN-01), and renews **Let's Encrypt** certificates for `ICED_DOMAIN` as soon as DNS `A`/`AAAA` points to the server and ports `80`/`443` are open. Certificates are persisted in the `caddy_data` Docker volume.

### IPv6
Publish an `AAAA` record only with `ICED_DOCKER_IPV6=true` in `.env`. Without it, Docker passes every IPv6 visitor to Caddy under the same bridge address, so all of them share one rate limit, one ban and no country. The installer sets the key if `.env` does not have it yet, to `true` with an IPv6 route and Docker Engine 27 or newer. This also happens when you update an installation from before this setting existed, but it only works with a `docker-compose.yml` that knows it ([updating](INSTALL.md#updating)). An existing value stays. If the setting no longer matches the running network, the installer stops the containers once and creates the network anew. To change it by hand on a running stack:

```bash
docker compose down
# set ICED_DOCKER_IPV6 in .env
docker compose up -d
```

Without `down`, Docker Compose recreates the network but loses the service names, and Caddy answers with 502.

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
openssl rand -hex 32   # ICED_ADMIN_SETUP_TOKEN
```

Populate `ICED_DOMAIN`, `ICED_PUBLIC_BASE_URL`, `ICED_ALLOWED_ORIGINS`, `ICED_WEBAUTHN_RP_ID` (the domain), `ICED_WEBAUTHN_RP_ORIGIN` (the web address), `POSTGRES_PASSWORD`, `DATABASE_URL`, `VALKEY_PASSWORD`, `VALKEY_URL`, and the 5 hex keys in `.env`. The first administrator can only be created with `ICED_ADMIN_SETUP_TOKEN`. Keep `ICED_MASTER_KEK_HEX`: without it the destinations of existing links cannot be decrypted, and replacing it is not supported. Then set the kernel's defaults for long routes (BBR, larger buffers), fetch initial feeds and start the stack:

```bash
sudo cp infrastructure/sysctl/99-iced-wss.conf /etc/sysctl.d/ && sudo sysctl --system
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
- **Local Anti-Phishing & Anti-Malware Feeds** (`./infrastructure/reputation/update-feeds.sh`) — refreshed every **30 minutes** into `./data/reputation` (`iced-api` atomically reloads changed files every 60s via `ArcSwap` with zero downtime). A download that is not a list, such as an error page, does not replace the last good copy; `/var/log/iced-feeds.log` names the feed.
- **Tor Exit List & MaxMind GeoLite2** (`./scripts/update-geoip.sh`) — refreshed daily using `.maxmind.env` (`chmod 600`). The API loads changed files within a minute.

---

## 4. Container Security Hardening

- Both `api` (`UID 10001`) and `web` (`UID 10002`) run as unprivileged non-root users with `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, `ulimits.core: 0`, and explicit CPU/memory limits.
- `postgres` and `valkey` live exclusively on an `internal: true` Docker network with zero public exposure.
- `valkey` runs with `save ""` and `appendonly no` so ephemeral rooms, PoW challenges, sessions, and rate-limit hashes never write to disk.
- Docker keeps at most 30 MB of logs per container (`logging` in `docker-compose.yml`).
- Caddy leaves client IPs, URIs/query strings and all request headers out of its access log. It does not log failed requests a second time, because that entry would contain them. Caddy intentionally delegates `Content-Security-Policy` to SvelteKit (per-request nonce) and `iced-api`.
- All base images use pinned versions (no floating `latest` tags).

---

## 5. Backups & Data Retention

- Perform daily encrypted `pg_dump` backups retained for a maximum of **7 days** (rolling purge).
- Do **not** back up Valkey (strictly ephemeral state).
- Destination URLs are wiped by the open that reaches `max_opens`, and after expiration by the next visit or the cleanup that runs every minute; `domain_reputation_cache` rows not scanned within **30 days** are automatically purged in the background.
