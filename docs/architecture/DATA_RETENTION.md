# iced.cloud — Data Retention & Minimization Policy

## 1. Retention Schedule

| Data Category | Storage | Maximum Retention | Deletion Mechanism |
|---|---|---|---|
| Anonymous destination URLs (encrypted) | PostgreSQL | **24 hours** (or earlier via custom TTL, max opens, or manual delete) | Immediate ciphertext zeroing (`destination_ciphertext = NULL`) on expiration/limit/delete + periodic hard purge |
| Registered destination URLs (encrypted) | PostgreSQL | **1 calendar month** (or earlier via custom TTL, max opens, or manual delete) | Immediate ciphertext zeroing on expiration/limit/delete + periodic hard purge |
| Aggregated link analytics | PostgreSQL | **Original maximum link lifetime** (24h anonymous / 1 month registered) | Deleted immediately on manual permanent delete, or purged automatically after `max_expires_at` |
| Link admin key verifier (HMAC-SHA-256) | PostgreSQL | **Original maximum link lifetime** | Deleted with analytics or on manual delete; rotated immediately on key rotation |
| Issued 7-char Base58 ID registry | PostgreSQL (`issued_ids`) | Retained minimally to prevent ID reassignment | Contains **only** `(id, resource_type, issued_at)` — zero destination URLs, zero metadata, zero user references |
| File contents, filenames, directory trees | **Never stored** | **0 seconds** | Transmitted P2P over E2EE WebRTC DataChannel, or as sealed frames that TURN or the API's WebSocket relay forward in memory without storing |
| WebSocket relay pairing state | API process memory | Until paired or 12 s; pairs until idle 60 s or the room lifetime | Ticket and room ID held in memory only; never logged or persisted |
| File encryption keys & PIN/password | **Never stored** | **0 seconds** | Ephemeral client RAM only |
| Active File Room state & peer roster | Valkey (no disk persistence) | Configurable max 24h; idle/host-less rooms expire in 120s; peer leases expire in 45s (collection TTL bounded by room state TTL); retired invitation alias retained up to 5m solely for authenticated idempotent rotation recovery | Valkey TTL + immediate DEL on `close`; peer records store keyed HMAC-SHA-256 `ip_hash` only (never raw IP); public accessors strictly reject retired aliases |
| Signaling messages | RAM / Valkey PubSub + ACKed durable outbox | Transient delivery; critical signaling frames (PAKE/KEM handshake, SDP, approvals, control) are persisted in bounded per-node Valkey outbox (`iced:outbox:{node_id}:data` & `:pending`, max 1,024 entries, 60s TTL) until explicit delivery ACK | Delivered via Pub/Sub doorbell or non-destructive 500ms retry claim, deleted immediately on delivery ACK (`ZREM`+`HDEL`), deduplicated via bounded 60s receiver cache, or expired via Valkey TTL |
| PoW challenges & admission tokens | Valkey | 60–120 seconds (single-use) | Atomic `GETDEL` on use or TTL expiry |
| Rate-limit counters & temporary IP bans | Valkey | Window duration (60s) or ban duration (15m / 1h / 24h) | Stored keyed by HMAC-SHA-256(rotating_pepper, ip_bucket); auto-expired via TTL |
| Short-lived management & auth sessions | Valkey | 30 min (management) / 7 days (account, revocable) | Valkey TTL + explicit DEL on logout/rotation/deletion |
| Abuse reports | PostgreSQL | 90 days (operational triage) | Contains link ID, category, sanitized notes; no reporter IP stored beyond anti-spam HMAC TTL |
| Registered accounts & passkeys | PostgreSQL | Until user deletes account | Immediate cascade deletion via `/account` |

## 2. Logs, Backups, and Crash Dumps

- **Application & Reverse Proxy Logs:**
  - Structured JSON logs retain only error codes, HTTP status, latency, route templates (never fragments or secrets), and aggregate metrics.
  - Explicit redaction filters strip Authorization headers, cookies, `admin_secret`, `pin`, `password`, destination URLs, SDP/ICE payloads, and filenames.
  - Access logs are rotated and purged after **7 days**; visitor IPs are excluded or truncated in reverse proxy logs.
- **Database Backups:**
  - Automated encrypted PostgreSQL backups are retained for a maximum of **7 days** (rolling).
  - Because PostgreSQL stores destination URLs encrypted with an external KEK and deleted URLs are cleared before expiration, expired links remain unreadable without the KEK; however, **we explicitly do not promise instant physical erasure from rolling point-in-time backups prior to the 7-day backup window expiry**.
- **Crash Dumps:** Core dumps are disabled (`ulimit -c 0`) in all production containers to prevent accidental persistence of in-memory keys or IPs.
