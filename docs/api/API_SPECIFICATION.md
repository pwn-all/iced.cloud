# iced.cloud — API Specification (v1)

**Base Path:** `/api/v1`
**Content-Type:** `application/json` (strict schema validation, max body 64 KiB for REST endpoints)
**Security Headers:** `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, strict CORS & `Origin` validation.

## 1. Uniform Error Envelope

Every error response uses:
```json
{
  "error": {
    "code": "ERROR_CODE",
    "message": "Human-readable safe explanation",
    "details": {}
  }
}
```

### Standard Error Codes
`INVALID_URL`, `LINK_UNAVAILABLE`, `GEO_BLOCKED`, `VPN_BLOCKED`, `TOR_BLOCKED`, `DEVICE_BLOCKED`, `UNSAFE_DESTINATION`, `REPUTATION_CHECK_UNAVAILABLE`, `POW_REQUIRED`, `POW_INVALID`, `RATE_LIMITED`, `ROOM_UNAVAILABLE`, `ROOM_FROZEN`, `AUTHENTICATION_FAILED`, `PEER_REJECTED`, `P2P_UNAVAILABLE`, `CRYPTO_NEGOTIATION_FAILED`, `UNSUPPORTED_BROWSER`, `TRACKING_POLICY_CONFLICT`, `POLICY_CONFLICT`, `UNAUTHORIZED`, `FORBIDDEN`, `BAD_REQUEST`, `INTERNAL_ERROR`.

## 2. Endpoints

### URL Shortener
| Method | Path | Auth | Purpose |
|---|---|---|---|
| `POST` | `/api/v1/links/preview` | Optional session | Parse, validate, sanitize tracking params, and return cleaned URL preview + warnings (HTTP, IDN/punycode, removed params) |
| `POST` | `/api/v1/links` | Optional session | Create shortened link; returns `{ id, public_url, admin_url, admin_secret, cleaned_url, removed_tracking_params, expires_at, max_expires_at, max_opens, warnings }` |
| `POST` | `/api/v1/links/challenge` | Public | Issue single-use Mini PoW challenge bound to `link_id`, operation `resolve`, and ephemeral client token |
| `POST` | `/api/v1/links/resolve` | Public + PoW | Verify PoW, GeoIP, Tor/VPN, OS/UA hints, expiration, atomic open limit; returns `{ destination_url, warning_http }` or uniform block/expired error |

### Private Link Management (Capability-Based)
| Method | Path | Auth | Purpose |
|---|---|---|---|
| `POST` | `/api/v1/manage/session` | `link_id` + `admin_secret` | Constant-time HMAC verifier check (3-strike IP ban 15m/1h/24h); sets short-lived `HttpOnly` session cookie + returns CSRF token |
| `GET` | `/api/v1/manage/links/{id}` | Mgmt session OR owner account | Fetch policy, status, remaining opens, remaining lifetime (never plaintext admin secret) |
| `GET` | `/api/v1/manage/links/{id}/analytics` | Mgmt session OR owner account | Fetch aggregated analytics (totals, hourly timeline, countries, OS, browser families, device categories, referrers, allowed attribution) |
| `PATCH` | `/api/v1/manage/links/{id}` | Mgmt session + CSRF OR owner | Update geo/Tor/VPN/OS policies, active/paused toggle, or tighten expiration/max_opens (cannot exceed original `max_expires_at`) |
| `DELETE` | `/api/v1/manage/links/{id}` | Mgmt session + CSRF OR owner | Permanently delete destination URL, policies, verifier, and analytics (keeps only minimal ID in `issued_ids`) |
| `POST` | `/api/v1/manage/links/{id}/rotate-key` | Mgmt session + CSRF OR owner | Generate new 44-char Base58 admin secret, replace verifier, invalidate all prior management sessions |

### File Sharing Rooms & Signaling

The web app sends `{"connection_mode":"automatic_direct","explicit_relay_consent":true}` by default. This allows the API to include configured TURN URLs alongside STUN. Turning fallback off or choosing custom servers sets the flag to `false`. The host adds custom servers locally.

For raw API requests, omitting both fields selects `automatic_direct` with `explicit_relay_consent=false`. Configured STUN servers remain available. The `local_network_only` mode returns an empty ICE list. The separate `secure_relay` mode requires both the flag and a configured TURN server.

| Method | Path | Auth | Purpose |
|---|---|---|---|
| `POST` | `/api/v1/rooms` | Public | Create room; returns `{ room_id, share_url, host_token, host_peer_id, expires_at, connection_mode, ice_servers }` |
| `POST` | `/api/v1/rooms/admission` | Public | Issue single-use admission attempt token & ephemeral `peer_id` for a Receiver (blocked if room frozen or IP banned) |
| `POST` | `/api/v1/rooms/close` | `host_token` | Immediately destroy room state, disconnect peers, clear ephemeral metadata |
| `POST` | `/api/v1/rooms/unlock` | `host_token` | Unfreeze room after 3-strike freeze (does **not** clear attacker IP ban) |
| `POST` | `/api/v1/rooms/rotate` | `host_token` | Issue new 7-char room invitation ID, revoking old ID for new joins while keeping active approved transfers intact |
| `WS` | `/api/v1/signaling` | `host_token` or `admission_token` | Room-isolated WebSocket signaling with strict state gating (PAKE/PQ messages allowed during auth; SDP/ICE strictly gated on Host approval) |
| `WS` | `/api/v1/relay` | `host_token` plus a 256-bit ticket (host); the same ticket (receiver) | Byte relay for bulk lanes on TCP-only paths. The first text message is `{"role":"host","room_id","host_token","ticket"}` or `{"role":"peer","ticket"}`. The room must have `explicit_relay_consent`. After `{"paired":true}` both sockets carry binary frames of at most 256 KiB, sealed end to end. Limits: 32 sockets per IPv4 address or IPv6 /64, 8 pairs per room, 60 s idle, room lifetime. `ICED_RELAY_DISABLED=1` returns 404. |

### Accounts (Passkeys / WebAuthn) & Abuse
| Method | Path | Auth | Purpose |
|---|---|---|---|
| `POST` | `/api/v1/accounts/register/start` | Public | Start WebAuthn passkey registration challenge |
| `POST` | `/api/v1/accounts/register/finish` | Public | Verify attestation, create account, issue `HttpOnly` session cookie |
| `POST` | `/api/v1/accounts/login/start` | Public | Start WebAuthn passkey authentication challenge |
| `POST` | `/api/v1/accounts/login/finish` | Public | Verify assertion, rotate session |
| `POST` | `/api/v1/accounts/logout` | Account session + CSRF | Revoke current session |
| `GET` | `/api/v1/accounts/me` | Account session | Account info + passkey metadata |
| `DELETE` | `/api/v1/accounts/me` | Account session + CSRF | Delete account, passkeys, sessions, and owned links |
| `GET` | `/api/v1/accounts/links` | Account session | List registered user's active & recently expired links |
| `POST` | `/api/v1/abuse/report` | Public (rate-limited) | Report phishing/malware/abusive link |
| `GET` | `/healthz` / `/readyz` | Public | Liveness and PostgreSQL/Valkey readiness checks |

Full machine-readable OpenAPI 3.1 schema is maintained at `docs/api/openapi.yaml`.
