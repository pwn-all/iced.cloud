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
| **🧊 Zero-Storage P2P File Rooms** | `/f#<id>` | Direct browser-to-browser / LAN-first WebRTC DataChannel file & folder transfers. Zero file upload endpoints exist on the server. End-to-end encrypted in Rust/WASM with **SPAKE2 PAKE + Hybrid X25519 & ML-KEM-768 (FIPS 203) + HKDF-SHA-384 + XChaCha20-Poly1305**. |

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
| **Transfer & Storage** | Direct WebRTC DataChannel P2P (LAN-first); **zero server file storage** & no upload API | Server-hosted object storage | Hybrid WebRTC P2P + temporary server ciphertext storage (`≤5 GB / 24h`) | WebRTC P2P (LAN-first; optional WebSocket fallback) | Temporary encrypted ciphertext upload to host disk/S3 |
| **Encryption** | In-browser **Rust/WASM E2EE**: **SPAKE2 PAKE + Hybrid X25519 + ML-KEM-768 (FIPS 203)** + HKDF-SHA-384 + XChaCha20-Poly1305 | TLS + AES-256 with operator keys (E2EE is Enterprise add-on only) | Browser AES-128-GCM E2EE (`#fragment` key) + WebRTC DTLS | WebRTC DTLS only (no app-layer E2EE; signaling server must be trusted) | Browser AES-128-GCM E2EE (`#fragment` key) + HKDF-SHA-256 |
| **Post-Quantum / PAKE** | **Yes** (`ML-KEM-768` + `SPAKE2` + SAS verification) | No | No | No | No |
| **Both Peers Online?** | **Yes** (live room) | No | Only for `>5 GB` P2P transfers | **Yes** | No |
| **Self-Hosting** | Same one-click Docker + Caddy stack as links | Cloud-only | Cloud-only (closed source) | Docker (+ own TURN for WAN) | Docker + Redis (`MPL-2.0`) |
| **Trade-offs** | Sender must stay online (no async mailbox); no third-party crypto audit yet | Operator can access standard uploads; not self-hostable | Closed source; `≤5 GB` ciphertext stored on vendor servers for 24h; AES-128, no PQ | DTLS-only transport; relies on trusted signaling | Stores encrypted files on server disk; classical AES-128, no PQ/PAKE |

> *Comparison reflects each project's public documentation as of December 2026. iced.cloud is intentionally ephemeral and operator-neutral — see `/terms#disclaimer` for full terms and limitation of liability.*

---

## One-Click Setup

Deploy the complete production stack (**Rust API + Rust/WASM SvelteKit 3 Web + PostgreSQL 19 + Valkey 9 + Caddy with Automatic Let's Encrypt HTTPS + Live Threat Feeds + GeoIP**) on any fresh Ubuntu / Debian server in a single command.

### Interactive Mode (prompts for domain, Let's Encrypt email, MaxMind & optional API keys)

```bash
curl -fsSL https://raw.githubusercontent.com/pwn-all/iced.cloud/main/scripts/install.sh | sudo bash
```

### Non-Interactive / Automated Mode (pass all parameters via flags)

```bash
git clone https://github.com/pwn-all/iced.cloud.git /opt/iced-cloud
cd /opt/iced-cloud
sudo ./scripts/install.sh \
  --domain iced.example.com \
  --email admin@example.com \
  --maxmind-account-id YOUR_MAXMIND_ACCOUNT_ID \
  --maxmind-license-key YOUR_MAXMIND_LICENSE_KEY \
  --gsb-key YOUR_GOOGLE_SAFE_BROWSING_KEY \
  --vt-key YOUR_VIRUSTOTAL_KEY \
  --non-interactive
```

### What `install.sh` automates out of the box

- Installs **Docker Engine** & **Docker Compose v2** if missing.
- Generates 4 independent 256-bit cryptographic master keys (`openssl rand -hex 32`) plus strong PostgreSQL & Valkey passwords in `chmod 600 .env`.
- Provisions **Automatic Let's Encrypt TLS** via Caddy (when no certificate exists, Caddy obtains and renews it automatically on ports `80`/`443`). If no custom domain is provided, it defaults to an auto-detected `<ip>.sslip.io` hostname for instant HTTPS testing.
- Downloads **MaxMind GeoLite2-Country** (when Account ID + License Key are supplied), official **Tor Project exit nodes**, and **460,000+ active phishing & malware domains** into `./data/geoip` and `./data/reputation`.
- Schedules automatic background updates via `/etc/cron.d/iced-cloud-feeds` (threat feeds every 30 min, GeoIP & Tor list daily).
- Builds, starts, and runs live readiness (`/readyz`) + anti-malware smoke checks.

<details>
<summary><strong>All Installer Options</strong></summary>

| Flag | Environment Variable | Description |
| :--- | :--- | :--- |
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
- **[System Architecture](docs/architecture/ARCHITECTURE.md)** — Component topology & trust boundaries
- **[Threat Model](docs/threat-model/THREAT_MODEL.md)** — Adversary assumptions & mitigations
- **[Cryptographic Protocol](docs/crypto-protocol/CRYPTO_PROTOCOL.md)** — Hybrid PQ handshake & framing specification
- **[Data Retention Policy](docs/architecture/DATA_RETENTION.md)** — Auto-expiration & zero-retention guarantees
- **[API Specification](docs/api/API_SPECIFICATION.md)** & **[OpenAPI 3.1](docs/api/openapi.yaml)**
- **[Architecture Decision Records](docs/architecture/adr/)** — Fail-closed IP intelligence, reputation, P2P crypto choices
- **[Security Policy](SECURITY.md)** & **[Contributing Guide](CONTRIBUTING.md)**

---

## License

Dual-licensed under either **[MIT](LICENSE-MIT)** or **[Apache-2.0](LICENSE-APACHE)** at your option.
