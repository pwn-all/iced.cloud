# ADR-004: Envelope Encryption at Rest & Ephemeral Valkey Separation

- **Status:** Accepted
- **Date:** 2026-12-12

## Context
Shortened destination URLs must be stored temporarily in PostgreSQL so the backend can evaluate policies and resolve links, while minimizing blast radius if a database backup or SQL dump is leaked. Conversely, rooms, PoW challenges, IP rate limits, and management sessions are strictly transient.

## Decision
1. Encrypt every destination URL at rest using **envelope encryption**: a per-link random 256-bit DEK encrypts the destination URL with XChaCha20-Poly1305 (AAD = `"iced.cloud/url-data/v1|" || link_id`), and the DEK is wrapped the same way (AAD = `"iced.cloud/url-dek/v1|" || link_id || "|" || kek_version`) with an external Master KEK supplied via environment/secret manager (never stored in PostgreSQL).
2. Store admin secrets solely as domain-separated `HMAC-SHA-256(admin_verifier_pepper, "iced.cloud/admin-verifier/v1|" || link_id || "|" || secret)` compared in constant time.
3. Store all transient state (rooms, PoW tokens, HMAC-hashed IP rate limits/bans, sessions, signaling routes) in **Valkey** with disk persistence disabled (`save ""`, `appendonly no`) and strict per-key TTLs.

## Consequences
- Database-only compromise does not reveal destination URLs or admin secrets.
- Honest terminology: shortened URLs are *envelope-encrypted at rest*, NOT end-to-end encrypted.
- Every encrypted link records a `kek_version`, but the service holds only one Master KEK. Rotation is not implemented: links created under another KEK cannot be opened after the key is replaced.
