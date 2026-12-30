# Feature comparison

These tables are a December 2026 snapshot of project descriptions. For measured transfer times, see the [direct P2P tests](architecture/P2P.md) and [browser comparison](architecture/TRANSFERS.md).

## Ephemeral & Self-Hostable URL Shorteners

| Feature | **iced.cloud** | **Bitly** | **Shlink** | **YOURLS** | **Dub.co** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Model & License** | Ephemeral privacy utility (`MIT OR Apache-2.0`) | Proprietary SaaS | Self-hosted shortener (`MIT`) | Self-hosted PHP shortener (`MIT`) | Open-core marketing platform (`AGPLv3` + `/ee`) |
| **Self-Hosting** | One-click `install.sh` (Rust API + SvelteKit + PG 19 + Valkey 9 + Caddy TLS + feeds + GeoIP) | Cloud-only | Docker / PHP | PHP + MySQL | Hosted or multi-service self-host (Tinybird, Upstash, S3/R2) |
| **URL Storage & IDs** | Envelope-encrypted at rest; fragment IDs (`/l#<id>`) & capability analytics (`#ID!SECRET`) | Plaintext operator-managed URLs; path short-codes | Plaintext in DB; path short-codes | Plaintext in DB; path keywords | Plaintext in DB/cache; path short-codes |
| **Built-in Threat Defense** | 5-layer **domain-only** pipeline (`1.1.1.3`/`94.140.14.15` DNS, heuristics, 460k+ local feeds, VT v3/GSB v4/RDAP cache, DNS-pinned redirect guard + resolve-time recheck) | Vendor threat detection service (cloud-managed) | None built-in | Optional third-party plugins | No comparable multi-layer malware/phishing pipeline |
| **Access Policies** | Server-side **GeoIP / Tor / VPN / OS** allow-deny rules at resolve | Geo/device analytics (not Tor/VPN deny rules) | Geo/IP/device conditional redirects | Geo stats only | Geo/device targeting & password protection |
| **Lifetime & Anti-Abuse** | Ephemeral auto-expiry + atomic one-time opens, ClearURLs stripping, dynamic Mini PoW, hidden moderation console | Persistent by default (scheduled expiry on paid plans) | Persistent (optional date/visit limits) | Persistent (expiry via plugins) | Persistent (optional expiry/password) |
| **Trade-offs** | Ephemeral only (not a marketing LMS); domain-only external scan never sends full URLs; no third-party crypto audit yet | Closed source; operator sees destinations & click graphs; not self-hostable | Plaintext URLs in DB; no envelope encryption or built-in 5-layer threat pipeline | Plaintext URLs in DB; security relies on community plugins | Plaintext URLs in DB; self-hosting requires multiple external services |

## Ephemeral & P2P File Transfer

| Feature | **iced.cloud** | **WeTransfer** | **Wormhole.app** | **PairDrop** | **Send (`timvisee/send`)** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Transfer & Storage** | WebRTC over direct LAN, Internet P2P or encrypted TURN, or an end-to-end encrypted WebSocket relay in the API (for distant routes, paths above 50 ms RTT, or when direct setup times out) · **zero server file storage** & no upload API | Server-hosted object storage | Hybrid WebRTC P2P + temporary server ciphertext storage (`≤5 GB / 24h`) | WebRTC P2P (LAN-first; optional WebSocket fallback) | Temporary encrypted ciphertext upload to host disk/S3 |
| **Encryption** | In-browser **Rust/WASM E2EE**: **SPAKE2 PAKE + Hybrid X25519 + ML-KEM-768 (FIPS 203)** + HKDF-SHA-384 + XChaCha20-Poly1305 | TLS + AES-256 with operator keys (E2EE is Enterprise add-on only) | Browser AES-128-GCM E2EE (`#fragment` key) + WebRTC DTLS | WebRTC DTLS only (no app-layer E2EE; signaling server must be trusted) | Browser AES-128-GCM E2EE (`#fragment` key) + HKDF-SHA-256 |
| **Post-Quantum / PAKE** | **Yes** (`ML-KEM-768` + `SPAKE2` + SAS verification) | No | No | No | No |
| **Both Peers Online?** | **Yes** (live room) | No | Only for `>5 GB` P2P transfers | **Yes** | No |
| **Self-Hosting** | Same one-click Docker + Caddy stack as links | Cloud-only | Cloud-only (closed source) | Docker (+ own TURN for WAN) | Docker + Redis (`MPL-2.0`) |
| **Trade-offs** | Sender must stay online (no async mailbox); no third-party crypto audit yet | Operator can access standard uploads; not self-hostable | Closed source; `≤5 GB` ciphertext stored on vendor servers for 24h; AES-128, no PQ | DTLS-only transport; relies on trusted signaling | Stores encrypted files on server disk; classical AES-128, no PQ/PAKE |
