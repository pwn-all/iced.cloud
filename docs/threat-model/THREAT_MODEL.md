# iced.cloud — Threat Model

**Version:** 1.0
**Scope:** Secure URL Shortener, Secure File Sharing (P2P + Rust/WASM PQ Crypto), Accounts (WebAuthn), Signaling, Storage, and Deployment Pipeline.

## 1. Protected Assets

| Asset | Sensitivity | Storage Location |
|---|---|---|
| Shared file contents, filenames, directory trees | Critical | Client memory/disk only (never stored on server) |
| File transfer session keys & PAKE credentials (PIN/password) | Critical | Client ephemeral memory only |
| Link destination URLs | High | PostgreSQL (envelope-encrypted at rest); deleted on expiry |
| Link `ADMIN_SECRET` | High | Never stored in plaintext; HMAC-SHA-256 verifier in PostgreSQL |
| Host capability tokens & admission tokens | High | Ephemeral in Valkey with short TTL |
| Master KEK & HMAC pepper secrets | Critical | External secret manager / environment (never in DB or git) |
| Visitor IP addresses | High (Privacy) | Processed in RAM only; HMAC-keyed with rotating pepper for rate-limit TTLs |
| Aggregated link analytics | Medium | PostgreSQL (retained only until original max lifetime) |
| Passkey public keys & user accounts | Medium | PostgreSQL |

## 2. Trust Boundaries & What Each Party Sees

| Actor | Sees | Does NOT See |
|---|---|---|
| **Signaling Server (`iced-api`)** | Public room ID, peer random IDs, client public IP, connection timestamps, opaque PAKE/PQ handshake messages, host approval decisions, SDP/ICE only *after* host approval | PIN/password, file contents, filenames, folder structure, manifest, file sizes, transfer session keys |
| **STUN Server** | Client public IP & reflexive port during ICE gathering (when Direct P2P mode enabled) | Room ID, peer identity, PIN, files, signaling payloads |
| **TURN Server (disabled by default)** | Relayed UDP/TCP packets (double-encrypted: DTLS + app-layer PQ AEAD), client IPs | Plaintext files, filenames, manifest, PIN, application keys |
| **Other Peer (Receiver)** | Host's IP (via ICE in direct P2P), SAS fingerprint; after approval: manifest & transferred files | Host's other local files, absolute filesystem paths, host capability token |
| **External URL Reputation Providers** | URLs or URL hash prefixes submitted for scanning (sensitive URLs with tokens/secrets excluded unless user consents) | Visitor IPs, admin secrets, file sharing data |
| **Database Compromise (PG only)** | Encrypted URL ciphertexts (unreadable without external KEK), HMAC verifiers (cannot reconstruct admin keys), aggregated counts, issued IDs | Plaintext URLs (unless KEK also compromised), plaintext admin secrets, file data |

> **Critical Honest Disclosure — Frontend Compromise Threat:**
> Because `iced.cloud` is delivered as a web application (HTML/JS/WASM) from the origin server, a compromised server or deployment pipeline could serve malicious JavaScript/WASM to exfiltrate PINs or files before encryption. Mitigations include strict CSP (no third-party scripts/CDNs), dependency pinning, reproducible builds where feasible, signed releases, and open-source auditability, **but browser web delivery cannot fully eliminate trust in the server operator at page load time**.

## 3. Threat Matrix

| # | Threat / Adversary | Attack Surface | Mitigations | Residual Risk | Automated Security Test |
|---|---|---|---|---|---|
| T1 | **Passive Network Attacker (HNDL — Harvest Now, Decrypt Later)** | Network traffic between peers (LAN/WAN) | Hybrid X25519 + ML-KEM-768 (FIPS 203) key establishment feeding HKDF-SHA-384 + XChaCha20-Poly1305 AEAD; no downgrade allowed | Metadata (IPs, packet sizes/timing) still observable on wire | `crypto::tests::hybrid_handshake_and_transfer` |
| T2 | **Active Classical MITM / Malicious Signaling Server** | WebSocket signaling, SDP/ICE exchange | Peer-to-peer SPAKE2 PAKE binds PIN/password directly between Host and Receiver; full transcript binding (room ID, peer IDs, roles, suite, version) + key confirmation + Short Authentication String (SAS) verified out-of-band | Weak 6-digit PIN has limited entropy (~20 bits) against active online guessing if both server & host rate limits are bypassed; quantum active MITM requires high-entropy out-of-band auth or PQ signatures | `crypto::tests::mitm_transcript_mismatch_rejected`, `crypto::tests::wrong_pin_rejected` |
| T3 | **Active Quantum Adversary** | Live handshake interception | Hybrid ML-KEM-768 protects confidentiality against future quantum decryption. Classic SPAKE2 is NOT post-quantum authenticated; high-entropy passphrase / SAS verification / optional ML-DSA-65 extension documented | Classic PAKE does not provide PQ authentication against a *live* cryptographically relevant quantum computer | Documented in `CRYPTO_PROTOCOL.md` & `/security` |
| T4 | **Malicious Peer / Unapproved Receiver** | File room link | Receiver cannot see manifest, filenames, sizes, or ICE/SDP until (1) PAKE authentication succeeds AND (2) Host explicitly clicks Send for that specific peer; per-peer isolated session keys | Approved malicious peer can save and redistribute files received | `signaling::tests::no_sdp_before_approval`, `rooms::tests::admission_gating` |
| T5 | **PIN / Password Brute Force** | Room admission & PAKE | Common PIN/password blocklist; single-use admission tokens; 3 failed attempts freeze new connections + ban IP + alert Host & peers; host-side independent handshake cap; per-IP, per-room, global limits | Distributed botnet can trigger room freeze (availability impact — mitigated by Host unlock without lifting attacker ban) | `rooms::tests::three_failures_freeze_room` |
| T6 | **Admin Secret Brute Force / Leakage** | `/l#ID!ADMIN_SECRET`, `/api/v1/manage/session` | 44-char Base58 CSPRNG (~257 bits entropy); fragment never sent on GET; History API strips secret after session exchange; constant-time HMAC-SHA-256 verification; 3 failures trigger escalating IP ban (15m → 1h → 24h); uniform errors; public link unaffected | Browser history/clipboard/shoulder surfing before secret is stripped | `links::tests::admin_bruteforce_ban_does_not_block_public` |
| T7 | **Link Enumeration** | `/l#<7-char>` | 58^7 ≈ 2.2 × 10¹² space via unbiased CSPRNG; PoW required before resolve; rate limiting; uniform `LINK_UNAVAILABLE` errors; no sequential IDs | 41-bit IDs are NOT secret capabilities (must never be treated as auth tokens) | `common::tests::base58_unbiased_and_valid` |
| T8 | **Race Condition on One-Time Links** | Concurrent POST `/api/v1/links/resolve` | Atomic SQL conditional `UPDATE` inside transaction + single-use PoW token consumed atomically in Valkey | None for single-DB atomic counter | `integration::tests::concurrent_one_time_link_100_requests` |
| T9 | **Messenger Preview Consuming Opens** | GET/HEAD `/l` by Telegram, Discord, Slack, WhatsApp | GET `/l` returns generic static HTML shell with generic OG tags; GET/HEAD never resolve; resolve requires POST + JS Web Worker PoW | Advanced JS-executing bots can still execute PoW (PoW raises cost, does not prove humanity) | `api::tests::get_head_never_consumes_open` |
| T10 | **Phishing / Malware URL Distribution** | Link creation & redirection | Strict URL parser (no `javascript:`, `data:`, creds, CRLF, homograph warning, private IPs); URL Reputation Engine (local denylist + external providers + periodic rescan + Abuse Report kill switch) | Zero-day phishing sites not yet in reputation feeds; compromised destination after creation | `links::tests::malicious_and_invalid_urls_rejected` |
| T11 | **SSRF / DNS Rebinding** | Link validation / scanner | Main backend NEVER performs outbound HTTP requests to user URLs; private/loopback/link-local/metadata IPs blocked at creation | Any future active scanner must run in isolated egress-restricted sandbox | `links::tests::ssrf_private_targets_blocked` |
| T12 | **XSS / Injection via Referrer or Attribution** | Analytics ingestion & UI rendering | Referrer normalized to hostname only; strict allowlist & regex on attribution labels; length & cardinality caps; zero `innerHTML`; strict CSP (`script-src 'self' 'wasm-unsafe-eval'`); parameterized SQLx queries | Misconfigured downstream export (mitigated via CSV formula prefix escaping) | `security::tests::xss_and_sqli_sanitization` |
| T13 | **Path Traversal & Malicious File Metadata** | Folder sharing manifest | Reject `..`, leading `/`, Windows drive letters (`C:`), UNC (`\\`), NUL bytes, Windows reserved names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`..`LPT9`), Unicode bidi overrides, excessive depth (>32) & count (>10,000), collisions; never overwrite silently | OS/filesystem-specific edge cases on uncommon filesystems | `crypto::tests::manifest_path_traversal_rejected` |
| T14 | **Protocol Downgrade / Replay / Tampering** | WebRTC DataChannel & Signaling | Version & cipher suite bound in PAKE+PQ transcript; mandatory ML-KEM-768 (no classical fallback); monotonic chunk sequence numbers & directional keys; AAD binds session/file/chunk/version; tag mismatch aborts transfer immediately | DoS by dropping/corrupting packets terminates transfer | `crypto::tests::downgrade_replay_tamper_rejected` |
| T15 | **CSRF & Session Hijacking** | Account & management APIs | `HttpOnly`, `Secure`, `SameSite=Lax/Strict` cookies; `Origin` header validation on state-changing requests & WebSockets; CSRF token on cookie-authenticated mutations; session rotation on privilege change | Compromised user browser extension | `api::tests::origin_and_csrf_enforced` |
| T16 | **Resource Exhaustion / OOM / DoS** | Large file transfer, API floods, WS spam | Streaming `File.stream()` + `bufferedAmount` backpressure (16–64 KiB chunks); explicit size cap when streaming sink unavailable; HTTP body size limits; WS per-message size & connection limits; tiered rate limits | Volumetric L3/L4 DDoS requires upstream edge protection | `rooms::tests::ws_rate_and_size_limits` |
| T17 | **Shared NAT False Positives** | IP rate limiting & bans | Escalating per-IP+resource counters separated from per-link/per-room counters; public link resolution isolated from admin key bans; IPv6 `/64` prefix bucketing | Users behind strict CGNAT may share temporary rate limits | Documented in `SECURITY.md` |
