<div align="center">

<h1>❄️ iced.cloud</h1>

<h3><em>Freeze. Share. Disappear.</em></h3>

<p>
  <strong>Privacy-first ephemeral URL shortener &amp; post-quantum P2P file transfer platform</strong><br />
  Built with Rust, WebAssembly, SvelteKit, PostgreSQL, Valkey, and Automatic HTTPS.
</p>

<p>
  <a href="https://github.com/pwn-all/iced.cloud/actions/workflows/ci.yml">
    <img src="https://img.shields.io/github/actions/workflow/status/pwn-all/iced.cloud/ci.yml?branch=main&style=flat-square&label=CI&logo=githubactions&logoColor=white" alt="CI Status" />
  </a>
  <img src="https://img.shields.io/badge/Rust-1.100%2B-orange?style=flat-square&logo=rust&logoColor=white" alt="Rust 1.100+" />
  <img src="https://img.shields.io/badge/Crypto-X25519%20%2B%20ML--KEM--768-0ea5e9?style=flat-square" alt="Hybrid Post-Quantum" />
  <img src="https://img.shields.io/badge/Frontend-SvelteKit%20%2B%20WASM-ff3e00?style=flat-square&logo=svelte&logoColor=white" alt="SvelteKit + WASM" />
  <img src="https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-22c55e?style=flat-square" alt="License" />
</p>

<p>
  <a href="#one-click-setup">One-Click Setup</a> ·
  <a href="#features">Features</a> ·
  <a href="#comparison">Comparison</a> ·
  <a href="#threat-defense">Threat Defense</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#documentation">Docs</a> ·
  <a href="#local-development--testing">Development</a>
</p>

</div>

---

## Features

**iced.cloud** brings two privacy-hardened ephemeral tools into one self-hostable stack:

| Product | Route | Highlights |
| :--- | :--- | :--- |
| **🔗 Ephemeral URL Shortener** | `/l#<id>` | Envelope-encrypted destination URLs, auto-expiry & one-time links, server-side GeoIP / Tor / VPN / OS access policies, ClearURLs tracking parameter stripping, Mini PoW anti-bot shield, 5-layer anti-phishing & anti-malware screening, and capability-based private analytics (`#ID!ADMIN_SECRET`). |
| **🧊 Zero-Storage P2P File Rooms** | `/f#<id>` | WebRTC file and folder transfers with direct connections preferred and encrypted TURN relay available by default. Zero file upload endpoints exist on the server. End-to-end encrypted in Rust/WASM with **SPAKE2 PAKE + Hybrid X25519 & ML-KEM-768 (FIPS 203) + HKDF-SHA-384 + XChaCha20-Poly1305**. |

**How file rooms connect.** New rooms in the iced.cloud web app have **Fallback to TURN / STUN** enabled with the hosted provider. The browser can contact STUN and TURN while checking direct paths. The route badge shows whether file traffic actually uses **Secure Relay**. To prevent relay use, turn off the switch in **File Sharing Settings** before creating the room. STUN can still help establish a direct connection. [Self-hosted TURN setup](docs/deployment/DEPLOYMENT.md#webrtc-connectivity)

> **Security Transparency Notice:** All cryptographic primitives come from reviewed Rust crates (`x25519-dalek`, `ml-kem`, `spake2`, `hkdf`, `chacha20poly1305`), but this repository has not yet completed an independent third-party cryptographic audit. See [SECURITY.md](SECURITY.md) for honest scope & limitations.

---

## Comparison

Unlike single-purpose tools, **iced.cloud** combines an ephemeral privacy URL shortener and zero-storage post-quantum P2P file rooms in a single self-hostable stack. Below is a factual comparison across both categories.

### Ephemeral & Self-Hostable URL Shorteners

| Feature | **iced.cloud** | **Bitly** | **Shlink** | **YOURLS** | **Dub.co** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Model & License** | Ephemeral privacy utility (`MIT OR Apache-2.0`) | Proprietary SaaS | Self-hosted shortener (`MIT`) | Self-hosted PHP shortener (`MIT`) | Open-core marketing platform (`AGPLv3` + `/ee`) |
| **Self-Hosting** | One-click `install.sh` (Rust API + SvelteKit + PG 19 + Valkey 9 + Caddy TLS + feeds + GeoIP) | Cloud-only | Docker / PHP | PHP + MySQL | Hosted or multi-service self-host (Tinybird, Upstash, S3/R2) |
| **URL Storage & IDs** | Envelope-encrypted at rest; fragment IDs (`/l#<id>`) & capability analytics (`#ID!SECRET`) | Plaintext operator-managed URLs; path short-codes | Plaintext in DB; path short-codes | Plaintext in DB; path keywords | Plaintext in DB/cache; path short-codes |
| **Built-in Threat Defense** | 5-layer **domain-only** pipeline (`1.1.1.3`/`94.140.14.15` DNS, heuristics, 460k+ local feeds, VT v3/GSB v4/RDAP cache, DNS-pinned redirect guard + resolve-time recheck) | Vendor threat detection service (cloud-managed) | None built-in | Optional third-party plugins | No comparable multi-layer malware/phishing pipeline |
| **Access Policies** | Server-side **GeoIP / Tor / VPN / OS** allow-deny rules at resolve | Geo/device analytics (not Tor/VPN deny rules) | Geo/IP/device conditional redirects | Geo stats only | Geo/device targeting & password protection |
| **Lifetime & Anti-Abuse** | Ephemeral auto-expiry + atomic one-time opens, ClearURLs stripping, dynamic Mini PoW, hidden moderation console | Persistent by default (scheduled expiry on paid plans) | Persistent (optional date/visit limits) | Persistent (expiry via plugins) | Persistent (optional expiry/password) |
| **Trade-offs** | Ephemeral only (not a marketing LMS); domain-only external scan never sends full URLs; no third-party crypto audit yet | Closed source; operator sees destinations & click graphs; not self-hostable | Plaintext URLs in DB; no envelope encryption or built-in 5-layer threat pipeline | Plaintext URLs in DB; security relies on community plugins | Plaintext URLs in DB; self-hosting requires multiple external services |

### Ephemeral & P2P File Transfer

| Feature | **iced.cloud** | **WeTransfer** | **Wormhole.app** | **PairDrop** | **Send (`timvisee/send`)** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Transfer & Storage** | WebRTC over direct LAN, Internet P2P or encrypted TURN · **zero server file storage** & no upload API | Server-hosted object storage | Hybrid WebRTC P2P + temporary server ciphertext storage (`≤5 GB / 24h`) | WebRTC P2P (LAN-first; optional WebSocket fallback) | Temporary encrypted ciphertext upload to host disk/S3 |
| **Encryption** | In-browser **Rust/WASM E2EE**: **SPAKE2 PAKE + Hybrid X25519 + ML-KEM-768 (FIPS 203)** + HKDF-SHA-384 + XChaCha20-Poly1305 | TLS + AES-256 with operator keys (E2EE is Enterprise add-on only) | Browser AES-128-GCM E2EE (`#fragment` key) + WebRTC DTLS | WebRTC DTLS only (no app-layer E2EE; signaling server must be trusted) | Browser AES-128-GCM E2EE (`#fragment` key) + HKDF-SHA-256 |
| **Post-Quantum / PAKE** | **Yes** (`ML-KEM-768` + `SPAKE2` + SAS verification) | No | No | No | No |
| **Both Peers Online?** | **Yes** (live room) | No | Only for `>5 GB` P2P transfers | **Yes** | No |
| **Self-Hosting** | Same one-click Docker + Caddy stack as links | Cloud-only | Cloud-only (closed source) | Docker (+ own TURN for WAN) | Docker + Redis (`MPL-2.0`) |
| **Trade-offs** | Sender must stay online (no async mailbox); no third-party crypto audit yet | Operator can access standard uploads; not self-hostable | Closed source; `≤5 GB` ciphertext stored on vendor servers for 24h; AES-128, no PQ | DTLS-only transport; relies on trusted signaling | Stores encrypted files on server disk; classical AES-128, no PQ/PAKE |

> *Comparison reflects each project's public documentation as of December 2026. iced.cloud is intentionally ephemeral and operator-neutral — see `/terms#disclaimer` for full terms and limitation of liability.*

---

## One-Click Setup

Deploy the complete production stack (**Rust API + Rust/WASM SvelteKit 3 Web + PostgreSQL 19 + Valkey 9 + Automatic Let's Encrypt HTTPS + Live Threat Feeds + GeoIP**) on any fresh Ubuntu / Debian server in a single command — with **automatic adaptive resource tuning** based on your server's CPU & RAM, and your choice of **Docker Compose** or **Native Linux Binaries** (either **official signed prebuilt releases** or **local compilation from source**).

### 1. One-Click Docker Install *(Recommended — Official Signed Prebuilt GHCR Images, Zero Compile)*

```bash
curl -fsSL https://raw.githubusercontent.com/pwn-all/iced.cloud/main/scripts/install.sh | sudo bash
```

### 2. One-Click Docker Install *(Compile Containers Locally from Source)*

```bash
curl -fsSL https://raw.githubusercontent.com/pwn-all/iced.cloud/main/scripts/install.sh | sudo bash -s -- --mode docker --build
```

### 3. One-Click Native Linux Binary Install *(Official SHA-256-Verified GitHub Release Binaries)*

```bash
curl -fsSL https://raw.githubusercontent.com/pwn-all/iced.cloud/main/scripts/install.sh | sudo bash -s -- --mode binary --version 1.0.4
```

### 4. One-Click Native Linux Binary Install *(Compile Rust + WASM + Web Locally from Source)*

```bash
curl -fsSL https://raw.githubusercontent.com/pwn-all/iced.cloud/main/scripts/install.sh | sudo bash -s -- --mode binary --build
```

### Non-Interactive / Automated Mode *(Pass Domain, Profile & Optional API Keys via Flags)*

```bash
curl -fsSL https://raw.githubusercontent.com/pwn-all/iced.cloud/main/scripts/install.sh | sudo bash -s -- \
  --mode docker \
  --version 1.0.4 \
  --profile auto \
  --domain iced.example.com \
  --email admin@example.com \
  --maxmind-account-id YOUR_MAXMIND_ACCOUNT_ID \
  --maxmind-license-key YOUR_MAXMIND_LICENSE_KEY \
  --gsb-key YOUR_GOOGLE_SAFE_BROWSING_KEY \
  --vt-key YOUR_VIRUSTOTAL_KEY \
  --non-interactive
```

### Adaptive Resource Auto-Tuning (`--profile auto`)

`scripts/install.sh` inspects host `nproc` and `/proc/meminfo` automatically (preview anytime with `./scripts/install.sh --print-profile`), writes tuned limits to `.env` for `docker-compose.yml` / `systemd`, and applies high-concurrency kernel TCP/WSS sysctl defaults ([`infrastructure/sysctl/99-iced-wss.conf`](infrastructure/sysctl/99-iced-wss.conf)):

| Auto Profile | Host Hardware | `iced-api` RAM / CPU | `iced-web` RAM / Heap | PostgreSQL RAM / `shared_buffers` / Pool | Valkey `maxmemory` (`noeviction`) | `nofile` Limit |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **`small`** | `1–2 vCPU`, `≤ 2 GiB` | `768M` / `≤ 1.0` | `256M` / `192 MB` | `384M` / `128 MB` / `20` | `192mb` | `65,536` |
| **`medium`** | `2–4 vCPU`, `2–6 GiB` | `1536M` / `≤ 2.0` | `384M` / `256 MB` | `768M` / `256 MB` / `40` | `384mb` | `131,072` |
| **`large`** | `4–8 vCPU`, `6–16 GiB` | `3072M` / `≤ 4.0` | `512M` / `384 MB` | `1536M` / `512 MB` / `60` | `768mb` | `262,144` |
| **`xl`** | `8+ vCPU`, `> 16 GiB` | `20% RAM (4–8G)` | `768M` / `512 MB` | `15% RAM (2–4G)` / `100` | `2048mb` | `262,144` |

### What `install.sh` automates out of the box

- **Docker or Native Binary:** Installs Docker Engine + Compose v2 (`--mode docker`) OR local PostgreSQL + Valkey + Node.js 26 + Caddy + hardened `systemd` units (`--mode binary`).
- **Prebuilt or Local Build:** Pulls signed GHCR images / downloads SHA-256-verified GitHub Release binaries by default (`--prebuilt`), or compiles everything locally from source (`--build`).
- **Hardened Secrets:** Atomically generates 5 independent 256-bit cryptographic secrets (`ICED_MASTER_KEK_HEX`, peppers, signing key, `ICED_ADMIN_SETUP_TOKEN`) plus PostgreSQL & Valkey passwords in `chmod 600 .env` (preserving existing keys on re-run).
- **Automatic Let's Encrypt HTTPS:** Caddy provisions and auto-renews TLS certificates on ports `80`/`443` (or defaults to `<ip>.sslip.io` when no domain is supplied).
- **Live Threat Feeds & GeoIP:** Downloads MaxMind GeoLite2-Country (if configured), Tor exit nodes, and 460,000+ phishing/malware domains, scheduling automatic refreshes via `/etc/cron.d/iced-cloud-feeds`.

<details>
<summary><strong>All Installer Options</strong></summary>

| Flag | Environment Variable | Description |
| :--- | :--- | :--- |
| `--mode <docker\|binary>` | `ICED_DEPLOY_MODE` | Deployment mode: `docker` (default) or native `binary` + systemd |
| `--prebuilt` | — | Use official signed GHCR images or SHA-256-verified GitHub Release binaries (default) |
| `--build` | — | Compile Docker images or native Rust/WASM/Web binaries locally from source |
| `--profile <auto\|small\|medium\|large\|xl>` | `ICED_RESOURCE_PROFILE` | Adaptive hardware resource profile (default: `auto`) |
| `--print-profile` | — | Dry-run: print detected hardware & adaptive limits and exit |
| `--version <VER>` | `ICED_VERSION` | Release tag/version (default: `1.0.4`, e.g. `v1.0.4` or `latest`) |
| `--domain <DOMAIN>` | `ICED_DOMAIN` | Public domain for Automatic Let's Encrypt HTTPS |
| `--email <EMAIL>` | `ACME_EMAIL` | Optional ACME contact email |
| `--maxmind-account-id <ID>` | `MAXMIND_ACCOUNT_ID` | Optional MaxMind Account ID (`GeoLite2-Country.mmdb`) |
| `--maxmind-license-key <KEY>` | `MAXMIND_LICENSE_KEY` | Optional MaxMind License Key |
| `--gsb-key <KEY>` | `ICED_GOOGLE_SAFE_BROWSING_KEY` | Optional Google Safe Browsing v4 key (domain-only lookup) |
| `--vt-key <KEY>` | `ICED_VIRUSTOTAL_API_KEY` | Optional VirusTotal v3 key (domain-only lookup + `creation_date`) |
| `--dir <PATH>` | `ICED_INSTALL_DIR` | Installation path (default: `/opt/iced-cloud`) |
| `--enable-registration` | `ICED_REGISTRATION_ENABLED=true` | Enable optional WebAuthn/Passkey accounts |
| `--non-interactive` | — | Run unattended without TTY prompts |
| `--skip-cron` | — | Skip installing `/etc/cron.d/iced-cloud-feeds` |
| `--skip-sysctl` | — | Skip writing `/etc/sysctl.d/99-iced-wss.conf` |

</details>

---

## Threat Defense

Every shortened link passes through a **5-layer defense pipeline** designed to stop phishing, malware droppers, and shortener-chaining immediately while preserving URL privacy:

```mermaid
flowchart LR
  A["URL Submission"] --> B["Layer 0<br/>Hard Validator &amp;<br/>1.1.1.3 / 94.140.14.15 DNS"]
  B --> C["Layer 1<br/>Local Heuristics<br/>(Brands, Redirects, Archives)"]
  C --> D["Layer 2<br/>Atomic Local Feeds<br/>(460k+ Domains &amp; URL Hashes)"]
  D --> E["Layer 3<br/>24h PostgreSQL Domain Cache<br/>VT v3 · GSB v4 · RDAP &lt;30d"]
  E --> F["Layer 4<br/>DNS-Pinned Redirect Guard<br/>(Create-Time, Non-Sensitive)"]
  F --> G["Envelope Encrypt<br/>&amp; Issue Short Link"]
```

- **Layer 0 — Hard Deterministic Rules & Protective DNS (`1.1.1.3` + `94.140.14.15`):**
  - Blocks non-HTTP(S) schemes, non-standard ports (only `80`/`443`), bare IP literals, nested URL shorteners (`bit.ly`, `tinyurl.com`, `t.co`, `clck.ru`, etc.), direct executable/installer/disk-image downloads (`.exe`, `.apk`, `.msi`, `.ps1`, `.iso`, `.dmg`, double extensions like `.pdf.exe`), embedded credentials, and mixed-script IDN homographs.
  - Resolves every domain live against **Cloudflare Family (`1.1.1.3`)** and **AdGuard Family (`94.140.14.15`)**: immediately rejects inactive/non-existent domains, private/loopback/metadata IPs, and domains blocked by protective DNS sinkholes.
- **Layer 1 — Local Heuristic Risk Scoring:** Zero-network scoring for brand impersonation / Unicode confusables / Damerau-Levenshtein typosquatting, open-redirect query payloads (`javascript:` / external hosts), risky TLDs, disguised double-extension archives, and raw-host abuse.
- **Layer 2 — Atomic Local Threat Feeds (`ArcSwap`):** Lock-free in-memory snapshots (URLhaus, Phishing.Database, Phishing Army, malware-filter) reloaded every 60s without downtime. Shared multi-tenant hosts (`docs.google.com`, `github.io`, `dropbox.com`, etc.) are matched strictly by exact canonical URL hash so one bad link never blocks an entire platform.
- **Layer 3 — Domain-Only External Scanning & 24h/30d PostgreSQL Cache:**
  - External checks scan **only the domain** — never full URL paths, query strings, or secret tokens (`GET /api/v3/domains/{host}` on VirusTotal, root domain on Google Safe Browsing v4).
  - **Domain Age `< 30 days`**: checks registration date via VirusTotal `creation_date` with automatic RDAP fallback; newly registered domains are blocked for anonymous users (and hard-blocked for everyone when combined with any second risk signal).
  - **24-hour deduplication & 30-day auto-purge**: results are stored in `domain_reputation_cache` so the same domain is never re-scanned more than once per 24 hours, and unused rows older than 30 days are automatically purged. Fresh local feeds always override cached `Safe` verdicts.
- **Layer 4 — Create-Time DNS-Pinned Redirect Guard:** Unrolls up to 5 hops on non-sensitive URLs with per-hop SSRF re-validation, `SocketAddr` DNS pinning (anti-DNS-rebinding), and `Content-Type`/`Content-Disposition` executable inspection.
- **Layer 5 — Resolve-Time Recheck, Dynamic PoW & Admin Moderation Console:** On every visit (`/api/v1/links/resolve`), the destination is peek-decrypted and re-checked against fresh local feeds and protective DNS **before** consuming one-time opens. Link creation, abuse reporting, and link opening are protected by dynamic Proof-of-Work configurable live (without restarting the server) from the hidden, password-protected moderation console (initialized once at `/admin/setup` → `/{hash}/admin`), where abuse reports are existence-checked, hard-sanitized, deduplicated, and grouped per URL/room.

---

## Architecture

```mermaid
flowchart TB
  Client["Browser<br/>SvelteKit + Rust/WASM Crypto + WebRTC"]
  Caddy["Caddy 2.11<br/>Automatic Let's Encrypt TLS 1.3 · HTTP/3"]
  Web["iced-web<br/>Node 26 SvelteKit 3 SSR (read-only)"]
  Api["iced-api<br/>Rust Axum API + Signaling + Reputation (read-only)"]
  PG["PostgreSQL 19<br/>Encrypted Links · Analytics · 24h Domain Cache"]
  VK["Valkey 9<br/>Ephemeral Rooms · PoW · Quotas · Rate Limits"]
  Data["Mounted Read-Only<br/>GeoIP MMDB · Tor Exits · 460k+ Threat Feeds"]

  Client -->|HTTPS / WSS| Caddy
  Client <-.->|Direct E2E Encrypted WebRTC P2P| Client
  Caddy -->|/api/* /healthz /readyz| Api
  Caddy -->|/*| Web
  Api --> PG
  Api --> VK
  Api -.->|ro| Data
```

### Workspace Crates

| Crate | Purpose |
| :--- | :--- |
| `crates/api` | Axum HTTP/WebSocket server, middleware, security headers, Passkey/WebAuthn auth |
| `crates/links` | Link shortener service, Layer 0 URL validator, DNS-pinned redirect guard, tracking sanitizer |
| `crates/reputation` | Multi-layer threat engine: `1.1.1.3`/`94.140.14.15` DNS, heuristics, `ArcSwap` feeds, VT v3, GSB v4, RDAP |
| `crates/crypto` | SPAKE2 + Hybrid X25519/ML-KEM-768 + HKDF-SHA-384 + XChaCha20-Poly1305 session engine |
| `crates/crypto-wasm` | WebAssembly bindings for in-browser E2E encryption |
| `crates/security` | Envelope encryption (AEAD), Mini PoW, constant-time HMAC verifiers, UA/Client-Hints analysis |
| `crates/geoip` | Local MaxMind MMDB & Tor exit node intelligence (zero visitor IP leakage) |
| `crates/storage` | PostgreSQL repositories (`links`, `accounts`, `domain_reputation_cache`) & Valkey ephemeral store |
| `crates/rooms` & `crates/signaling` | Ephemeral P2P room lifecycle, 3-strike freeze, host approval & WebRTC signaling relay |

---

## Stress-Test & Performance Benchmarks

**500 MiB transfers, 15 December 2026.** On three German servers, the closest pair achieved a median **28.28 MiB/s** over direct UDP. For the same B → C file, median throughput was **13.79 MiB/s** via German TURN and **4.86 MiB/s** via US TURN. The receiver used Chromium with an iPhone profile. In a separate 30-minute high-latency soak, **20/20** transfers passed SHA-256. See [per-route results, failed attempts and methodology](docs/architecture/BENCHMARKS.md#500-mib-file-transfers).

### Earlier signaling and load tests

Measured on a single **8 vCPU (AMD EPYC 9354P) / 31 GiB RAM** `iced.cloud` host (with all **464k** local threat-feed domains + MaxMind GeoIP loaded) driven simultaneously from **4 external WAN servers** (`84.4–116.5 ms` RTT), separating **full production TLS 1.3 WSS** (through tuned Nginx in [`infrastructure/nginx/iced.cloud.conf`](infrastructure/nginx/iced.cloud.conf)) from direct `iced-api` WS:

| Stress-Test Scenario | Active P2P Rooms | Live WAN WebSockets | Success / Hold Drops | Full 5-Component Stack RAM* | `iced-api` / Nginx CPU (steady) | Valkey (steady) | Server NIC RX / TX |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **10k Production TLS 1.3 WSS** *(tuned Nginx → `iced-api`)* | **5,000** | **10,000** | **100% / 0** (`30,042` pings) | **~1.20 GiB** (`Nginx 717.8` + `api 256.2` + `vk 30.5` + `web 76` + PG) | **33.9%** / **23.4%** | `30.5 MiB` · `7,285 ops/s` | **1.46 / 2.32 Mbps** |
| **20k Production TLS 1.3 WSS** *(tuned Nginx → `iced-api`)* | **10,000** | **20,000** | **100% / 0** (`73,792` pings) | **~1.95 GiB** (`Nginx 1,252` + `api 447` + `vk 40` + `web 76` + PG) | **67.0%** / **53.9%** | `39.9 MiB` · `14,179 ops/s` | **2.40 / 3.85 Mbps** |
| **40k Production TLS 1.3 WSS** *(tuned Nginx → `iced-api`)* | **19,949** *(peak `18,700` simultaneous)* | **39,898** *(peak `37,401`)* | **99.75% / 0** (`218,543` pings, `0` Nginx errors) | **~3.25 GiB** (`Nginx 2,179` + `api 789` + `vk 60` + `web 76` + PG) | **93.7%** / **105.8%** | `59.8 MiB` · `23,368 ops/s` | **4.86 / 8.24 Mbps** |
| **8k WSS Thundering-Herd Reconnect Storm** *(100% simultaneous drop)* | **4,000** | **7,976 / 8,000** restored | **99.70% / 0** (`0` leaked) | **1,076.6 MiB exact PSS** (`Nginx 558` + `api 246` + `PG 179` + `web 74` + `vk 21`) | Peak `88.4%` / `134.1%` (~460 WSS/s) | `20.8 MiB` · `p50 0.83–1.06 s` | — |
| **10-Min Continuous WAN Soak** *(held + churn + 4×25% reconnect waves)* | **1,000 held** + **4,376 churn** | **2,000 / 2,000** alive | **100% / 0** (`0` errors, `0` leaked) | **1,073.5 → 1,115.5 MiB exact PSS** | **13.6%** / **10.0%** (~4% of 8 vCPU) | `17.3 MiB` · `7.9%` | — |
| **40k Direct WAN WS** *(backend-only baseline, no TLS proxy)* | **20,000** | **40,000** | **100% / 0** (`172,744` pings) | `875.7 MiB` *(api `810.8` + vk `64.9`)* | **67.1%** / — | `64.9 MiB` · `14,480 ops/s` | **3.21 / 6.78 Mbps** |
| **3-Process Cluster `SIGKILL` Failover** *(zero sticky sessions)* | 60-room burst | 3 OS `iced-api` processes | **60/60 OK** · `0` drops | **13.5–14.3 MiB** / replica | **`48.1 ms`** host failover | **`p50 = 0.52 ms`** relay | `236.1` full rooms/s |

*\*Full-stack RAM reports true physical memory (`PSS`) rather than summed `VmRSS` (which double-counts PostgreSQL `shared_buffers` across pooled workers).*

- **Interleaved `N = 5` cross-WAN 100 MiB file transfer (`84.4 ms` RTT, SHA-256 `100%` verified):** `iced.cloud` (`median 27.68 s`, `mean 27.49 ± 4.83 s`, `best 22.45 s`, **0 B** server storage + hybrid PQ E2EE) is statistically on par with cloud-relay `Wormhole.app` (`median 27.35 s`, `mean 27.64 ± 0.92 s`), **2.2× faster median** than `Send` (`60.82 s`), and **4.6× faster median** than single-channel WebRTC `FilePizza` (`128.69 s`).
- **Full tables, `N = 5` 200 KiB & 100 MiB statistics, tuned Nginx/sysctl configs, and reproducible multi-hour soak harness (`scripts/bench/`):** see **[Performance & Memory Benchmarks](docs/architecture/BENCHMARKS.md)**.

---

## Local Development & Testing

### Prerequisites
- Rust `1.100+` (`rustfmt`, `clippy`, `wasm32-unknown-unknown` target)
- `wasm-bindgen-cli` `0.2.130`
- Node.js `26+` & `pnpm` `12+`

### Run the full test suite

```bash
# 1. Rust formatting, strict Clippy lints, and 53+ unit/concurrency/security tests
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --exclude iced-crypto-wasm -- -D warnings
cargo test --locked --workspace --exclude iced-crypto-wasm

# 2. Build Rust/WASM cryptographic module for the browser
cargo build --locked --release --target wasm32-unknown-unknown -p iced-crypto-wasm
wasm-bindgen --target web --out-dir apps/web/static/wasm \
  target/wasm32-unknown-unknown/release/iced_crypto_wasm.wasm

# 3. Frontend typecheck, Vitest unit tests, and production build
cd apps/web
pnpm install --frozen-lockfile
pnpm run check
pnpm run test
pnpm run build
```

---

## Documentation

- **[Deployment & Operations Guide](docs/deployment/DEPLOYMENT.md)** — Production setup, MaxMind GeoIP, backups, hardening
- **[Performance & Memory Benchmarks](docs/architecture/BENCHMARKS.md)** — Reproducible PQ crypto throughput & live server RSS measurements
- **[System Architecture](docs/architecture/ARCHITECTURE.md)** — Component topology & trust boundaries
- **[Threat Model](docs/threat-model/THREAT_MODEL.md)** — Adversary assumptions, SSRF/redirect-guard boundaries & mitigations
- **[Cryptographic Protocol](docs/crypto-protocol/CRYPTO_PROTOCOL.md)** — Hybrid PQ handshake, directional rekeying & parallel bulk lanes
- **[Data Retention Policy](docs/architecture/DATA_RETENTION.md)** — Auto-expiration & zero-retention guarantees
- **[API Specification](docs/api/API_SPECIFICATION.md)** & **[OpenAPI 3.1](docs/api/openapi.yaml)**
- **[Architecture Decision Records](docs/architecture/adr/)** — Fail-closed IP intelligence, reputation, P2P crypto choices
- **[Security Policy](SECURITY.md)** & **[Contributing Guide](CONTRIBUTING.md)**

### Independent Static Frontend (GitHub Pages & Offline Bundle)

To eliminate reliance on a hosting server's frontend delivery, **iced.cloud** also publishes a standalone static frontend + Rust/WASM bundle:

- **GitHub Pages:** Deployed automatically via [`.github/workflows/pages.yml`](.github/workflows/pages.yml) to `https://pwn-all.github.io/iced.cloud/`.
- **Offline Downloadable ZIP:** Attached to every GitHub Release as `iced-web-static-<tag>.zip` (with `SHA256SUMS` + SLSA provenance). Extract and serve it from localhost or any static host.
- **Connect to Any Instance:** Click **`Backend: ...`** in the footer to point the static UI to any self-hosted `iced.cloud` API server (the target server simply adds your frontend origin to `ICED_ALLOWED_ORIGINS` in `.env`).

### Supply Chain & Verification

- Every GitHub Action in `.github/workflows/` is pinned to an immutable 40-character commit SHA.
- Every production base image in `docker-compose.yml`, `Dockerfile.api`, `Dockerfile.web`, and CI service containers is pinned by immutable SHA-256 digest (`@sha256:...`).
- Releases (`v*`) are built reproducibly (`SOURCE_DATE_EPOCH`, `--locked`, `--remap-path-prefix`), signed keylessly with **Sigstore Cosign**, and published with attached **SPDX SBOMs** and **SLSA build provenance attestations**.
- Main CI enforces `cargo audit`, `cargo deny`, real **PostgreSQL 19 + Valkey 9** 100-concurrent-open race tests, **cross-browser Chromium ↔ Firefox WebRTC PQ E2E tests** (`@playwright/test`), `proptest`, and `cargo-fuzz` smoke fuzzing (plus weekly deep fuzzing in `.github/workflows/fuzz.yml`).

---

## License

Dual-licensed under either **[MIT](LICENSE-MIT)** or **[Apache-2.0](LICENSE-APACHE)** at your option.
