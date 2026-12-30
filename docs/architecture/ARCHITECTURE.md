# iced.cloud — System Architecture

**Status:** Active Blueprint (v1.0)
**Domain:** `https://iced.cloud`
**Tagline:** *Freeze. Share. Disappear.*

## 1. Architectural Philosophy

`iced.cloud` is a privacy-first, security-by-design modular monolith uniting two ephemeral information-sharing products under a single minimalist interface:

1. **Secure URL Shortener (`/l#<7-char-base58>`)** — policy-governed, auto-expiring links with server-side GeoIP / Tor / VPN / OS enforcement, URL reputation screening, tracking-parameter sanitization, mini Proof-of-Work anti-bot protection, and capability-authorized private analytics (`!ADMIN_SECRET`).
2. **Secure File Sharing (`/f#<7-char-base58>`)** — zero-server-storage file and folder transfer over WebRTC DataChannel (direct or TURN-relayed) or the API's WebSocket relay, protected by an application-layer PAKE + Hybrid Post-Quantum (X25519 + ML-KEM-768) + XChaCha20-Poly1305 cryptographic protocol compiled from Rust to WebAssembly.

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
        PG[("PostgreSQL 19\n(Encrypted URLs, Accounts, Issued IDs, Aggregated Stats)")]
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

    RTC_A <== "E2EE Application-Layer Ciphertext\n(LAN Host / mDNS / Direct P2P)\nBackend sees at most sealed relay frames" ==> RTC_B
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
│   ├── reputation/           # URL Reputation Engine (local feeds, VirusTotal, Google Safe Browsing, RDAP, circuit breaker)
│   ├── storage/              # PostgreSQL (SQLx) repository & Valkey/in-memory ephemeral store
│   ├── links/                # URL parsing, ClearURLs sanitizer, creation, atomic resolution, management, analytics
│   ├── rooms/                # File sharing room state machine, admission tokens, 3-strike freeze, host capabilities
│   ├── signaling/            # Authenticated WebSocket signaling hub with strict pre-approval SDP/ICE gating
│   └── api/                  # Axum HTTP/WS server, security headers, WebAuthn accounts, graceful shutdown; tests/ runs against real PostgreSQL & Valkey
├── migrations/               # SQLx PostgreSQL migrations
├── infrastructure/
│   ├── docker/               # Hardened multi-stage non-root Dockerfiles
│   ├── caddy/                # Production Caddyfile (TLS 1.3, CSP, header hardening)
│   └── monitoring/           # Privacy-preserving Prometheus/metrics config
├── tests/
│   └── e2e/                  # Playwright browser E2E suite
├── fuzz/                     # Fuzz targets for binary wire protocol & parsers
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
   - For File Sharing, **PINs, passwords, file contents, filenames, directory trees, and session keys NEVER leave the client unencrypted**. The backend sees file contents at most as sealed frames, which its WebSocket relay forwards in memory when a transfer runs over the relay (see 4.).
2. **Backend ↔ PostgreSQL:**
   - Destination URLs are encrypted at rest via envelope encryption (DEK encrypted under external KEK/Master Key not stored in DB).
   - Admin secrets are stored only as domain-separated HMAC-SHA-256 verifiers; plaintext secrets cannot be recovered.
   - Issued ID registry stores only the 7-char ID (and creation timestamp) to prevent reassignment after deletion.
3. **Backend ↔ Valkey:**
   - Stores strictly ephemeral state with explicit TTLs: active room metadata, admission attempt tokens, single-use PoW challenges, HMAC-hashed IP rate limits/bans, short-lived management/auth sessions, and URL reputation TTL cache.
   - Persistence disabled (`save ""`, `appendonly no`) for the ephemeral instance.
4. **Peer ↔ Peer (WebRTC DataChannel or WebSocket Relay):**
   - A transfer runs either completely over WebRTC (direct or TURN) or completely over the API's WebSocket relay (`/api/v1/relay`, shown as `Secure Relay · WebSocket`).
   - New web rooms use `automatic_direct` with hosted relays enabled. As soon as the PIN is proven, while the host still compares the code, both browsers open three WebSocket lanes to `/api/v1/relay` using tickets derived from their shared session and lane number. No file data moves before the host clicks Send.
   - If the two browsers' distances from the server differ by more than 25 ms and the transfer is at most 64 MiB, it starts over the relay on the click without any WebRTC offer. Otherwise ICE runs, gathering host, STUN and UDP TURN candidates in parallel. A route with a round trip above 50 ms (the lowest of the first checks for transfers from 4 MiB on) or through TURN takes the relay whatever the size; if ICE finds nothing 350 ms (below 4 MiB), 1.2 s (up to 64 MiB) or 4.5 s (larger; 1.2 s if UDP is visibly blocked) after the receiver's answer, the relay takes over. Everything else runs over WebRTC (direct or TURN). A relay candidate alone does not establish which route carried the file.
   - If the WebSocket relay is unavailable, WebRTC continues alone. If the first attempt fails and the deployment offers TURN over TCP or TLS, both peers retry with relay-only ICE. If only TCP/TLS TURN is configured, those URLs can already participate in the first attempt.
   - Turning relays off keeps configured STUN for direct P2P and excludes both TURN and the WebSocket relay. Choosing a custom provider adds its ICE servers locally on the host and also excludes the hosted WebSocket relay. See the [room API](../api/API_SPECIFICATION.md#file-sharing-rooms--signaling) for the separate API defaults.
   - Browsers pin WebRTC TCP sockets at a 128 KiB buffer, which limits each TURN TCP lane to one receive window per round trip, and on long Internet routes packet reordering makes browser SCTP treat out-of-order packets as loss. The WebSocket relay avoids both limits while forwarding one encrypted byte stream across the lanes, so the server sees neither file names nor contents nor the number of files. See [P2P-RATE](P2P-RATE.md#websocket-relay).
   - Both DTLS-SCTP and WebSocket transport are treated as untrusted against future quantum adversaries; application-layer PAKE + X25519 + ML-KEM-768 + XChaCha20-Poly1305 runs end-to-end above either transport.
5. **Backend ↔ External Intelligence Providers:**
   - GeoIP and Tor exit lists operate locally from periodically refreshed files/databases (zero per-request visitor IP leakage).
   - URL Reputation checks local denylist and hash-prefix/domain lookups first; full URLs with sensitive tokens/signatures are never sent to third-party scanners without explicit consent.

## 5. Module Decomposition & Multi-Replica Scaling Strategy

Although deployed as a modular Rust monolith (`iced-api`), every domain crate communicates via explicit Rust traits (`LinkRepository`, `EphemeralStore`, `ClusterBus`, `GeoIpProvider`, `IpIntelligenceProvider`, `ReputationProvider`) so multiple `iced-api` replicas scale horizontally behind any L7 load balancer **without sticky sessions**. Only the WebSocket relay needs a [fixed replica](../deployment/HIGH_AVAILABILITY.md#2-stateless-iced-api-replicas):

- **Stateless HTTP scaling:** Multiple `iced-api` replicas share PostgreSQL and Valkey.
- **Distributed Multi-Replica Signaling (`crates/signaling`):**
  - Local replica memory holds **only** live WebSocket `mpsc::Sender` handles; zero authoritative room or peer state is local-only.
  - Every room has an immutable internal `room_uid` (the keys of one room share the `{room_uid}` hash tag; the public alias does not, and the client supports a single Valkey endpoint, not Valkey Cluster) and a rotatable public 7-character alias (`room:alias:{room_id} -> room_uid`).
  - **Host Ownership & Presence Lease:** `room:{room_uid}:host_gen` (monotonic fencing generation) and `room:{room_uid}:host_lease` (45s TTL) are claimed atomically in one Lua script (`atomic_claim_host_lease`). Heartbeat ticks (15s) renew the lease via fenced `EXPIRE` (`compare_and_expire`) without rewriting state; disconnect releases the lease via fenced `DEL` (`compare_and_del`). If a replica crashes (`SIGKILL`), the TTL lease expires cleanly.
  - **Peer Presence & Zero-Burn Atomic Admission:** Peers are tracked in `room:{room_uid}:peers` (expiry-scored ZSET) + `room:{room_uid}:peer_data` (HASH). `register_peer()` runs one atomic Valkey Lua script (`atomic_admit_peer`) that verifies room active/not-frozen, live host lease across any replica, and live peer count `< MAX_PEERS_PER_ROOM` **before** consuming the single-use admission token — hitting an offline host, frozen room, or full room never burns the admission token.
  - **Cross-Replica Pub/Sub + Reconnect Resync:** Every replica subscribes to its unicast inbox (`iced:node:{node_id}`) and cluster broadcast channel (`iced:cluster:broadcast`) via `ValkeyClusterBus` (with exponential-backoff auto-reconnect). On every Pub/Sub reconnect (`BusEvent::Reconnected`), each replica reconciles all locally connected rooms against durable Valkey state (`RoomRecord`, host lease, peer roster), and also every 15 seconds. `RoomClosed`, `RoomFrozen` and `RoomRotated` are best-effort broadcasts; a lost one takes effect with the next reconciliation.
- **Atomic Room State Transitions (`crates/rooms`):** All `RoomRecord` updates (`record_failed_auth_attempt`, `unlock_room`, `rotate_invitation`, reconnect deadline updates) use optimistic Compare-and-Swap (`compare_and_swap` Lua script + monotonic `version`), eliminating read-modify-write races.
- **Cross-Replica Runtime Config Sync:** `RuntimePowSettings` updates commit a strictly monotonic microsecond version in PostgreSQL (`runtime_security_settings.updated_at`), publish a versioned invalidation on `iced:cluster:broadcast`, and reconcile every 30 seconds from PostgreSQL using monotonic `update_if_newer(settings, version)` so out-of-order polls can never roll back a newer change.
- **Leader-Locked Background Maintenance:** Periodic link expiration, stale domain-cache purge, and closed-abuse cleanup acquire a Valkey leader lease (`lock:cleanup:main`, renewed during execution, fenced `compare_and_del` on release) so N replicas do not duplicate maintenance queries.
- **Privacy-Preserving Observability:** Lock-free Prometheus `/metrics` (`crates/api/src/metrics.rs`) exports HTTP status-class counts, latency histogram buckets, active/cumulative WS hosts & peers, local vs cross-replica/outbox/undelivered signaling relays, WebSocket relay pairs and traffic, room freezes/rotations/closures, cluster bus reconnect/resync counts, PoW sync version/counts, and cleanup leader outcomes — with **zero** PII, IP addresses, URLs, or room/link IDs in any label. The byte relay reports `iced_relay_open_pairs`, `iced_relay_forwarded_bytes_total` (binary payloads successfully sent in either direction), `iced_relay_refusals_total{reason}` per refused socket and `iced_relay_ended_pairs_total{cause}` once per pair. Protected by optional `ICED_METRICS_TOKEN` Bearer auth (or restricted to loopback/private CIDRs in production when unset).
- **High-Availability Deployment (Zero SPOF):** See [docs/deployment/HIGH_AVAILABILITY.md](../deployment/HIGH_AVAILABILITY.md) for the multi-replica production topology using Patroni + pgBouncer (PostgreSQL HA) and one Valkey endpoint with an external failover layer.
- **Atomic Link Concurrency:** One-time / N-time link open counters are incremented via a single PostgreSQL atomic conditional `UPDATE ... WHERE status = 'active' AND expires_at > NOW() AND (max_opens IS NULL OR successful_opens < max_opens) RETURNING ...` inside a transaction, eliminating TOCTOU race conditions.

## Workspace crates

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
