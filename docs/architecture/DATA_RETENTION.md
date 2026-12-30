# iced.cloud — Data Retention & Minimization Policy

## 1. Retention Schedule

| Data Category | Storage | Maximum Retention | Deletion Mechanism |
|---|---|---|---|
| Anonymous destination URLs (encrypted) | PostgreSQL | **24 hours** by default (or earlier via custom TTL, max opens, or manual delete) | Ciphertext cleared (`destination_ciphertext = NULL`) by the open that reaches the limit, by a manual delete, or by the cleanup that runs every minute after expiration; row deleted after the maximum lifetime |
| Registered destination URLs (encrypted) | PostgreSQL | **31 days** by default (or earlier via custom TTL, max opens, or manual delete) | Same as anonymous URLs |
| Aggregated link analytics | PostgreSQL | **Original maximum link lifetime** (24 hours anonymous / 31 days registered by default) | Deleted immediately on manual permanent delete, or purged automatically after `max_expires_at` |
| Link admin key verifier (HMAC-SHA-256) | PostgreSQL | **Original maximum link lifetime** | Deleted with analytics or on manual delete; rotated immediately on key rotation |
| Host names of scanned destinations, without path or parameters | PostgreSQL (`domain_reputation_cache`) | **30 days** after the last scan (`ICED_DOMAIN_CACHE_RETENTION_DAYS`), also when the link is gone earlier | In plain text, with the verdict, its reasons and the times of the first and last scan, but without a reference to a link, an account or an IP address; deleted by the regular cleanup |
| Issued 7-char Base58 ID registry | PostgreSQL (`issued_ids`) | Retained minimally to prevent ID reassignment | Contains **only** `(id, resource_type, issued_at)` — zero destination URLs, zero metadata, zero user references |
| File contents, filenames, directory trees | **Never stored** | **0 seconds** | Transmitted P2P over E2EE WebRTC DataChannel, or as sealed frames that TURN or the API's WebSocket relay forward in memory without storing |
| WebSocket relay pairing state | API process memory | Pending socket until paired, replaced or 12 s; waiting pair up to 5 minutes without file data; running pair until idle 60 s, replaced or room end | Ticket, room UID, IP prefix (for limits and same-prefix check) and measured RTT held in memory only; never logged or persisted |
| File encryption keys & PIN/password | **Never stored** | **0 seconds** | Ephemeral client RAM only |
| Active File Room state & peer roster | Valkey (no disk persistence) | The room lifetime, at most 24h by default (`ICED_MAX_ROOM_LIFETIME_SECS`). When the host disconnects, the room ends after 120s unless the host returns (`ICED_ROOM_HOST_RECONNECT_SECS`). On a planned API restart, or if the host never connects, the room waits up to 10 minutes for the host, or longer if that setting is higher. The room lifetime still applies. After a crash of the API replica of the host, the room stays until its lifetime ends, but nobody can join it once the host lease has run out after at most 45s. A receiver that joins before that is disconnected within about a minute. Peer leases expire in 45s; a retired invitation alias is kept up to 5m solely for authenticated idempotent rotation recovery | Valkey TTL + immediate DEL on `close`; peer records store keyed HMAC-SHA-256 `ip_hash` only (never raw IP); public accessors strictly reject retired aliases |
| Signaling messages | RAM / Valkey PubSub + ACKed durable outbox | Transient delivery; critical signaling frames (PAKE/KEM handshake, SDP, approvals, rejections) that go to another replica are kept in the outbox of that replica (`iced:outbox:{node_id}:data` & `:pending`, max 512 entries) until it acknowledges them. The outbox expires 60s after the last message was added to it | Delivered via Pub/Sub doorbell or non-destructive 500ms retry claim, deleted on ACK (`ZREM`+`HDEL`) once the frame reached the queue of its socket or the socket is gone, deduplicated via a bounded receiver cache for 60s after the last attempt, or expired via Valkey TTL |
| PoW challenges & admission tokens | Valkey | 60–120 seconds (single-use) | Atomic deletion on use or TTL expiry |
| Rate-limit counters & temporary IP bans | Valkey | Window duration (one minute to one day) or ban duration (15m / 1h / 24h) | Stored under HMAC-SHA-256(`ICED_RATE_LIMIT_PEPPER_HEX`, ip_bucket); the pepper changes only when the operator replaces it; auto-expired via TTL |
| Short-lived management & auth sessions | Valkey | 30 min (management, admin panel) / 7 days (account, revocable) | Stored under a hash of the session token; Valkey TTL + explicit DEL on logout/rotation/deletion |
| Abuse reports | PostgreSQL | 90 days, or 30 days after a moderator closed the report; the cleanup runs every 15 minutes | Contains link or room ID, category, sanitized notes and a keyed hash of the reporter IP against duplicate reports; the cleanup replaces that hash after 24 hours |
| Registered accounts & passkeys | PostgreSQL | Until user deletes account | Immediate cascade deletion via `/account` |

The administrator can set both link lifetimes between 1 and 3,650 days in the admin panel. An operator who changes them should publish the new values.

## 2. Logs, Backups, and Crash Dumps

- **Application & Reverse Proxy Logs:**
  - Structured JSON logs retain only error codes, HTTP status, latency, route templates (never fragments or secrets), and aggregate metrics.
  - Explicit redaction filters strip Authorization headers, cookies, `admin_secret`, `pin`, `password`, destination URLs, SDP/ICE payloads, and filenames.
  - Visitor IPs, URIs and request headers are left out of the logs of the bundled Caddy configurations, also when a request fails; the bundled Nginx configuration writes no access or error log for this site.
  - Docker keeps at most 30 MB of logs per container. That limits their size, not their age: an operator who promises a period, for example 7 days, must delete older logs with their own tooling.
- **Database Backups:**
  - `iced.cloud` creates no backups. Operators who back up PostgreSQL should encrypt the dumps and keep them for at most **7 days** (rolling).
  - Because PostgreSQL stores destination URLs encrypted with an external KEK and deleted URLs are cleared before expiration, expired links remain unreadable without the KEK; however, **we explicitly do not promise instant physical erasure from rolling point-in-time backups prior to the 7-day backup window expiry**.
- **Crash Dumps:** Core dumps are disabled (`ulimit -c 0`) in the API and web containers to prevent accidental persistence of in-memory keys or IPs.
