# iced.cloud — System Architecture

**Status:** Active Blueprint (v1.0)
**Domain:** `https://iced.cloud`
**Tagline:** *Freeze. Share. Disappear.*

## 1. Architectural Philosophy

`iced.cloud` is a privacy-first, security-by-design modular monolith uniting two ephemeral information-sharing products under a single minimalist interface:

1. **Secure URL Shortener (`/l#<7-char-base58>`)** — policy-governed, auto-expiring links with server-side GeoIP / Tor / VPN / OS enforcement, URL reputation screening, tracking-parameter sanitization, mini Proof-of-Work anti-bot protection, and capability-authorized private analytics (`!ADMIN_SECRET`).
2. **Secure File Sharing (`/f#<7-char-base58>`)** — zero-server-storage, direct peer-to-peer (LAN-first, WebRTC DataChannel) file and folder transfer protected by an application-layer PAKE + Hybrid Post-Quantum (X25519 + ML-KEM-768) + XChaCha20-Poly1305 cryptographic protocol compiled from Rust to WebAssembly.

### Priority Hierarchy
1. Security
2. Privacy
3. Correctness
4. Reliability
5. Performance
6. User experience
7. Maintainability

## 2. High-Level System Topology

```mermaid
flowchart LR
    subgraph ClientA["Client Browser (Creator / Host)"]
        UI_A["SvelteKit UI (Freeze Selector)"]
        WASM_A["Rust/WASM Crypto Worker"]
        POW_A["PoW Web Worker"]
        RTC_A["RTCPeerConnection + DataChannel"]
    end

    subgraph ClientB["Client Browser (Visitor / Receiver)"]
        UI_B["SvelteKit UI"]
        WASM_B["Rust/WASM Crypto Worker"]
        POW_B["PoW Web Worker"]
        RTC_B["RTCPeerConnection + DataChannel"]
    end

    subgraph Edge["Edge / Reverse Proxy"]
        CADDY["Caddy (TLS 1.3, HSTS, CSP, Trusted Proxy)"]
    end

    subgraph Backend["Rust Modular Monolith (Axum + Tokio)"]
        API["crates/api (HTTP /api/v1 & WS /api/v1/signaling)"]
        LINKS["crates/links (Resolver, Policy, Analytics, Sanitizer)"]
        ROOMS["crates/rooms (Lifecycle, Admission, Freeze)"]
        SIG["crates/signaling (Room-Isolated WS Router)"]
        SEC["crates/security (PoW, Rate Limit, Verifiers, Envelope Crypto)"]
        GEO["crates/geoip (MaxMind MMDB + Tor/VPN Intel)"]
        REP["crates/reputation (URL Reputation Engine)"]
        STORE["crates/storage (SQLx PG + Valkey)"]
    end

    subgraph Data["Persistence & Ephemeral State"]
        PG[("PostgreSQL 17\n(Encrypted URLs, Accounts, Issued IDs, Aggregated Stats)")]
        VK[("Valkey\n(Rooms, PoW, Bans, Sessions, Cache)")]
    end

    ClientA -->|HTTPS / WSS| CADDY
    ClientB -->|HTTPS / WSS| CADDY
    CADDY --> API
    API --> LINKS & ROOMS & SIG & SEC
    LINKS --> GEO & REP & STORE
    ROOMS --> STORE & SEC
    SIG --> ROOMS & STORE
    STORE --> PG & VK

    RTC_A <== "E2EE Application-Layer Ciphertext\n(LAN Host / mDNS / Direct P2P)\nNEVER touches Backend" ==> RTC_B
```

## 3. Repository & Cargo Workspace Structure

```text
iced-cloud/
├── apps/
│   └── web/                  # SvelteKit + TypeScript frontend (no 3rd-party runtime CDNs)
├── crates/
│   ├── common/               # Base58 CSPRNG IDs, API error codes, domain types, redaction helpers
│   ├── core/                 # Configuration, clock/ID abstractions, application traits
│   ├── crypto/               # Pure Rust PAKE (SPAKE2) + Hybrid X25519/ML-KEM-768 + XChaCha20-Poly1305
│   ├── crypto-wasm/          # wasm-bindgen bindings compiled to wasm32-unknown-unknown
│   ├── security/             # Envelope encryption, HMAC verifiers, PoW, rate limiting, OS/UA parser, secret redaction
│   ├── geoip/                # MaxMind GeoIP2/Anonymous IP reader, Tor exit list, pluggable IP intelligence
│   ├── reputation/           # URL Reputation Engine (local denylist, URLhaus, Google Web Risk, PhishTank, circuit breaker)
│   ├── storage/              # PostgreSQL (SQLx) repository & Valkey/in-memory ephemeral store
│   ├── links/                # URL parsing, ClearURLs sanitizer, creation, atomic resolution, management, analytics
│   ├── rooms/                # File sharing room state machine, admission tokens, 3-strike freeze, host capabilities
│   ├── signaling/            # Authenticated WebSocket signaling hub with strict pre-approval SDP/ICE gating
│   └── api/                  # Axum HTTP/WS server, security headers, WebAuthn accounts, OpenAPI, graceful shutdown
├── migrations/               # SQLx PostgreSQL migrations
├── infrastructure/
│   ├── docker/               # Hardened multi-stage non-root Dockerfiles
│   ├── caddy/                # Production Caddyfile (TLS 1.3, CSP, header hardening)
│   └── monitoring/           # Privacy-preserving Prometheus/metrics config
├── tests/
│   ├── integration/          # End-to-end backend & DB/Valkey tests
│   ├── e2e/                  # Playwright browser E2E suite
│   ├── security/             # Concurrency, brute-force, XSS, SSRF, crypto tamper tests
│   └── fuzz/                 # Fuzz targets for binary wire protocol & parsers
└── docs/
    ├── architecture/         # Architecture, Data Retention, Browser Compatibility, ADRs
    ├── threat-model/         # Comprehensive Threat Model
    ├── crypto-protocol/      # Cryptographic Protocol Specification
    ├── api/                  # API & OpenAPI Specification
    └── deployment/           # Deployment, Secrets & Backup Runbook
```

## 4. Trust Boundaries

1. **Client Browser ↔ Edge/Backend (HTTPS/WSS):**
   - Fragment (`#ID` and `#ID!ADMIN_SECRET`) never leaves the browser on initial document load.
   - Public link IDs are sent over authenticated API calls (`/api/v1/links/challenge`, `/api/v1/links/resolve`).
   - Destination URLs are decrypted server-side only after all policy, expiration, open-limit, and PoW checks succeed.
   - For File Sharing, **PINs, passwords, file contents, filenames, directory trees, and session keys NEVER leave the client unencrypted** (and file contents never transit the backend at all).
2. **Backend ↔ PostgreSQL:**
   - Destination URLs are encrypted at rest via envelope encryption (DEK encrypted under external KEK/Master Key not stored in DB).
   - Admin secrets are stored only as domain-separated HMAC-SHA-256 verifiers; plaintext secrets cannot be recovered.
   - Issued ID registry stores only the 7-char ID (and creation timestamp) to prevent reassignment after deletion.
3. **Backend ↔ Valkey:**
   - Stores strictly ephemeral state with explicit TTLs: active room metadata, admission attempt tokens, single-use PoW challenges, HMAC-hashed IP rate limits/bans, short-lived management/auth sessions, and URL reputation TTL cache.
   - Persistence disabled (`save ""`, `appendonly no`) for the ephemeral instance.
4. **Peer ↔ Peer (WebRTC DataChannel):**
   - Direct LAN (host/mDNS candidates) preferred over Direct Internet P2P (STUN).
   - TURN relay is disabled by default and never activated silently.
   - DTLS-SCTP transport is treated as untrusted against future quantum adversaries; application-layer PAKE + X25519 + ML-KEM-768 + XChaCha20-Poly1305 runs end-to-end above DataChannel.
5. **Backend ↔ External Intelligence Providers:**
   - GeoIP and Tor exit lists operate locally from periodically refreshed files/databases (zero per-request visitor IP leakage).
   - URL Reputation checks local denylist and hash-prefix/domain lookups first; full URLs with sensitive tokens/signatures are never sent to third-party scanners without explicit consent.

## 5. Module Decomposition & Scaling Strategy

Although deployed initially as a modular monolith (`iced-api`), every domain crate communicates via explicit Rust traits (`LinkStore`, `EphemeralStore`, `GeoIpProvider`, `IpIntelligenceProvider`, `ReputationProvider`, `SignalingBus`):
- **Stateless HTTP scaling:** Multiple `iced-api` replicas share PostgreSQL and Valkey.
- **Horizontal Signaling scaling:** `crates/signaling` abstracts room fan-out via a pub/sub trait backed by Valkey Pub/Sub in multi-node deployments and local tokio broadcast channels in single-node mode.
- **Atomic Concurrency:** One-time / N-time link open counters are incremented via a single PostgreSQL atomic conditional `UPDATE ... WHERE status = 'active' AND expires_at > NOW() AND (max_opens IS NULL OR successful_opens < max_opens) RETURNING ...` inside a transaction, eliminating TOCTOU race conditions.
