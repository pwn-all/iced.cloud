# iced.cloud — API Specification (v1)

**Base Path:** `/api/v1`
**Content-Type:** `application/json` (strict schema validation, max body 64 KiB for REST endpoints)
**Security Headers:** `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, strict CORS & `Origin` validation.

## 1. Uniform Error Envelope

Every error response of an endpoint uses:
```json
{
  "error": {
    "code": "ERROR_CODE",
    "message": "Human-readable safe explanation",
    "details": {}
  }
}
```

A request body that is not JSON (400, or 415 without the JSON content type) or lacks a required field (422) is refused before that, with a reason in plain text.

### Standard Error Codes
`INVALID_URL`, `LINK_UNAVAILABLE`, `GEO_BLOCKED`, `VPN_BLOCKED`, `TOR_BLOCKED`, `DEVICE_BLOCKED`, `UNSAFE_DESTINATION`, `REPUTATION_CHECK_UNAVAILABLE`, `POW_REQUIRED`, `POW_INVALID`, `RATE_LIMITED`, `ROOM_UNAVAILABLE`, `ROOM_FROZEN`, `AUTHENTICATION_FAILED`, `P2P_UNAVAILABLE`, `TRACKING_POLICY_CONFLICT`, `POLICY_CONFLICT`, `UNAUTHORIZED`, `FORBIDDEN`, `BAD_REQUEST`, `NOT_FOUND`, `SERVICE_UNAVAILABLE`, `INTERNAL_ERROR`.

### Requests that change something

- `POST`, `PATCH`, `PUT` and `DELETE` need an `Origin` header that `ICED_ALLOWED_ORIGINS` contains, also outside a browser. Another origin, or none, is answered with 403. Only development mode accepts requests without the header.
- Requests that a session cookie authorizes also need the `csrf_token` of that session in the `X-CSRF-Token` header.

### Proof of work

Opening a link always needs a proof of work. Creating a link and reporting abuse need one unless the administrator turned it off; a new installation has both turned on.

1. Choose a `client_session` of 1–64 letters, digits, `-` or `_`, and request a challenge with it.
2. `/links/create-challenge` and `/abuse/challenge` answer `{ "required": true, "challenge": {…} }`, or `{ "required": false }` when no proof is needed. `/links/challenge` answers with the challenge itself: `{ challenge_id, operation, resource_id, client_session, salt_hex, difficulty_bits, expires_at_unix, signature_hex }`.
3. Find a decimal `nonce` for which `SHA-256("iced-pow-v1:" + challenge_id + ":" + resource_id + ":" + salt_hex + ":" + nonce)` starts with `difficulty_bits` zero bits.
4. Send `"pow": { "challenge": <the unchanged challenge>, "nonce": <number> }` and the same `client_session` with the request. A challenge works once and only until `expires_at_unix`. A wrong proof returns `POW_INVALID` (400), and so does a missing one for creating or reporting. Opening without `pow` lacks a required field (422).

## 2. Endpoints

### URL Shortener
| Method | Path | Auth | Purpose |
|---|---|---|---|
| `POST` | `/api/v1/links/preview` | Optional session | Parse, validate, remove known tracking parameters (by exact name, such as `utm_source` or `fbclid`; `feature`, `pp`, `ref_url`, `sc_cid` and `spm` only on the services they belong to), and return cleaned URL preview + warnings (HTTP, IDN/punycode, removed params) |
| `POST` | `/api/v1/links/create-challenge` | Public | Proof-of-work challenge for creating a link. Body: `{ client_session }` |
| `POST` | `/api/v1/links` | Optional session + PoW | Create shortened link; returns `{ id, public_url, admin_url, admin_secret, cleaned_url, removed_tracking_params, expires_at, max_expires_at, max_opens, warnings }` |
| `POST` | `/api/v1/links/challenge` | Public | Issue single-use Mini PoW challenge bound to the link, operation `resolve`, and ephemeral client token. Body: `{ id, client_session }` |
| `POST` | `/api/v1/links/resolve` | Public + PoW | Verify PoW, GeoIP, Tor/VPN, OS/UA hints, expiration, atomic open limit. Body: `{ id, pow, client_session, referrer?, attribution?, platform_hint? }`; returns `{ destination_url, warning_http, warning_suspicious, warning_reasons? }` or uniform block/expired error |

### Private Link Management (Capability-Based)
| Method | Path | Auth | Purpose |
|---|---|---|---|
| `POST` | `/api/v1/manage/session` | `id` + `admin_secret` | Constant-time HMAC verifier check (3-strike IP ban 15m/1h/24h); sets short-lived `HttpOnly` session cookie + returns CSRF token |
| `GET` | `/api/v1/manage/links/{id}` | Mgmt session OR owner account | Fetch policy, status, remaining opens, remaining lifetime (never plaintext admin secret) |
| `GET` | `/api/v1/manage/links/{id}/analytics` | Mgmt session OR owner account | Fetch aggregated analytics (totals, hourly timeline, countries, OS, browser families, device categories, referrers, allowed attribution) |
| `PATCH` | `/api/v1/manage/links/{id}` | Mgmt session + CSRF OR owner | Update geo/Tor/VPN/OS policies, active/paused toggle, or change expiration/max_opens (cannot exceed original `max_expires_at`). Missing fields stay unchanged; `"max_opens": null` removes the limit. A link that has expired or used up its opens can no longer be changed (`POLICY_CONFLICT`) |
| `DELETE` | `/api/v1/manage/links/{id}` | Mgmt session + CSRF OR owner | Permanently delete destination URL, policies, verifier, and analytics (keeps only minimal ID in `issued_ids`) |
| `POST` | `/api/v1/manage/links/{id}/rotate-key` | Mgmt session + CSRF OR owner | Generate new 44-char Base58 admin secret, replace verifier, invalidate all prior management sessions except the one that sent this request. If the answer gets lost, send the request again with the same session; the last key counts. Two rotations at the same moment: one gets `POLICY_CONFLICT` |

### File Sharing Rooms & Signaling

The web app sends `{"connection_mode":"automatic_direct","explicit_relay_consent":true}` by default. This allows the API to include configured TURN URLs alongside STUN and lets the room use the WebSocket relay. Turning relays off or choosing custom servers sets the flag to `false`. The host adds custom servers locally.

For raw API requests, omitting both fields selects `automatic_direct` with `explicit_relay_consent=false`. Configured STUN servers remain available. The `local_network_only` mode returns an empty ICE list. The separate `secure_relay` mode requires both the flag and a configured TURN server.

| Method | Path | Auth | Purpose |
|---|---|---|---|
| `POST` | `/api/v1/rooms` | Public | Create room; returns `{ room_id, share_url, host_token, host_peer_id, expires_at, connection_mode, ice_servers }`. The host must connect within 10 minutes, or the room ends; 20 per minute and client address |
| `POST` | `/api/v1/rooms/admission` | Public | Issue single-use admission attempt token & ephemeral `peer_id` for a Receiver, with `ice_servers` and the required boolean `hosted_relay` (host consent, independent of TURN availability) (blocked if room frozen or IP banned) |
| `POST` | `/api/v1/rooms/close` | `host_token` | Immediately destroy room state, disconnect peers, clear ephemeral metadata |
| `POST` | `/api/v1/rooms/unlock` | `host_token` | Unfreeze room after 3-strike freeze (does **not** clear attacker IP ban) |
| `POST` | `/api/v1/rooms/rotate` | `host_token` | Return the 7-character `new_room_id` and `new_share_url`, revoking old ID for new joins while keeping active approved transfers intact. Receivers connected at that moment get the new ID over the encrypted channel; 20 per minute and client address |
| `POST` | `/api/v1/rooms/ice` | `host_token` | Fresh ICE servers with new short-lived TURN credentials for the host; 20 per minute and client address |
| `WS` | `/api/v1/signaling` | `host_token` or `admission_token` | Room-isolated WebSocket signaling with strict state gating (PAKE/PQ messages allowed during auth; SDP/ICE strictly gated on Host approval). Limits: 128 sockets per IPv4 address or IPv6 /64 and 1,024 per IPv6 /48 (HTTP 429), and 50 messages per second after a burst of 1,024; faster senders are slowed down. For a host, `UNAUTHORIZED` is final: the token is wrong or a newer connection has taken over. The web client still tries once more within 60 seconds, because older servers also used this code for short outages. After `SERVICE_UNAVAILABLE` or a closed socket it connects again |
| `WS` | `/api/v1/relay` | `host_token` plus a 256-bit ticket (host); the same ticket (receiver) | Byte relay for full transfers (three lanes per session) in rooms with `explicit_relay_consent`. The first text message is `{"role":"host","room_id","host_token","ticket","early","n"}` or `{"role":"peer","ticket","n"}`, where `early` marks a pair waiting for Send and `n` is the next lane key incarnation. The server answers `{"paired":true,"n":<max>,"rtt_ms":[host,receiver]}`, omitting `rtt_ms` when both share the same IPv4 address or IPv6 /64 prefix. While an `early` pair waits with no binary data and the receiver is at least 30 ms away, the server sends up to 240 KiB of filler text per lane in steps of 16, 32, 64 and 128 KiB (each after a pong, stopping early on slow lines or once binary data arrives) to open the TCP window; clients ignore the content of text frames after pairing. The server forwards no text either. It answers a text message of the host with an empty one, so that a host can open the window of its own connection in the same way. Both sockets then carry end-to-end sealed binary frames of at most 256 KiB (the web client sends up to 65,536 bytes). A pair starts running on its first binary frame or immediately for `early: false` (the host dialled after Send). Either event closes all remaining waiting pairs if it takes the last running place. A new hello with the ticket of a waiting socket of the same side replaces it; with the ticket of a running pair it ends that pair so the other side dials again. Limits: 128 sockets per IPv4 address or IPv6 /64 and 1,024 per IPv6 /48, 64 pairs per room, 512 running pairs per API process by default (`ICED_RELAY_MAX_PAIRS`, 1 to 4,096). Waiting pairs count as a quarter of a running pair and are admitted while `4 * running + waiting < 2 * ICED_RELAY_MAX_PAIRS`. A pair ends after 5 minutes without binary data, after 60 s idle once data has flowed, after a 30 s write timeout, when its room closes or expires, or within 30 seconds after a disconnected host missed its reconnect deadline. `ICED_RELAY_DISABLED=1` returns 404. |

Each browser computes the SAS locally. The host sends `host_auth_outcome` with `peer_id` and `authenticated`. The server reports `peer_auth_updated` with `peer_id` and `stage`.

After approval, only the host sends `rtc_offer` (with `stage` set to `auto` or `turn_tls`) and only the receiver sends `rtc_answer`. Both sides send `rtc_ice_candidate`. All three messages require `attempt_id` and `lane_id`. Lane 0 is the primary lane. Bulk lanes 1–8 also require a positive `lane_incarnation` that increases with each replacement.

### Accounts (Passkeys / WebAuthn) & Abuse
| Method | Path | Auth | Purpose |
|---|---|---|---|
| `POST` | `/api/v1/accounts/register/start` | Public | Start WebAuthn passkey registration challenge; 10 in 5 minutes and, together with `login/start`, 500 per day and client address |
| `POST` | `/api/v1/accounts/register/finish` | Public | Verify attestation, create account, issue `HttpOnly` session cookie |
| `POST` | `/api/v1/accounts/login/start` | Public | Start WebAuthn passkey authentication challenge; 20 in 5 minutes and client address |
| `POST` | `/api/v1/accounts/login/finish` | Public | Verify assertion, rotate session |
| `POST` | `/api/v1/accounts/logout` | Account session + CSRF | Revoke current session |
| `GET` | `/api/v1/accounts/me` | Account session | Account info + passkey metadata |
| `DELETE` | `/api/v1/accounts/me` | Account session + CSRF | Delete account, passkeys, sessions, and owned links |
| `GET` | `/api/v1/accounts/links` | Account session | List registered user's active & recently expired links |
| `POST` | `/api/v1/abuse/challenge` | Public | Proof-of-work challenge for a report. Body: `{ resource_id, client_session }` |
| `POST` | `/api/v1/abuse/report` | Public (rate-limited) + PoW | Report a link or room. Body: `{ resource_id, resource_type?, category, details?, pow, client_session }` with category `phishing`, `malware`, `scam`, `spam`, `illegal` or `other` and at most 500 characters of details. A valid report gets 202 with `{ status, reference }`, whether or not the ID exists |
| `GET` | `/healthz` / `/readyz` | Public | Liveness and PostgreSQL/Valkey readiness checks |
| `GET` | `/metrics` | `ICED_METRICS_TOKEN` as bearer token, or a private address when none is set | Prometheus metrics |

### Moderation Console

`{hash}` is the secret part of the console address that setup returns once. All calls after the login need the console session, and changing calls its CSRF token.

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/v1/admin/setup/status` | Whether setup is still open and needs a token; 404 once it is done |
| `POST` | `/api/v1/admin/setup` | One-time setup: `{ password, password_confirm, setup_token? }`; returns `{ url_hash, admin_path }` |
| `POST` | `/api/v1/admin/{hash}/login` | `{ password }`; sets the session cookie and returns the CSRF token |
| `POST` | `/api/v1/admin/{hash}/logout` | End the session |
| `GET` | `/api/v1/admin/{hash}/me` | Check the session and get its CSRF token |
| `GET` | `/api/v1/admin/{hash}/abuse` | Reports grouped by link or room; filters `status`, `category`, `resource_type`, `resource_id`, `q`, `limit`, `offset` |
| `GET` / `DELETE` | `/api/v1/admin/{hash}/abuse/resources/{resource_type}/{resource_id}/reports` | List or delete all reports about one link or room |
| `POST` | `/api/v1/admin/{hash}/abuse/resources/{resource_type}/{resource_id}/moderate` | `{ action, moderator_notes? }` with `block_link`, `delete_link`, `mark_reviewing`, `dismiss_all` or `reopen_all` |
| `PATCH` / `DELETE` | `/api/v1/admin/{hash}/abuse/{id}` | Change status and notes of one report, or delete it |
| `GET` / `PUT` | `/api/v1/admin/{hash}/settings/pow` | Read or change proof-of-work and link lifetime settings |

[`openapi.yaml`](openapi.yaml) describes the link, room and report endpoints as an OpenAPI 3.1 schema.
