# ADR-002: Base58 7-Character Identifiers & URL Fragment Capability Model

- **Status:** Accepted
- **Date:** 2026-12-12

## Context
Public links must be compact, visually unambiguous when transcribed manually, non-sequential, non-reusable, and safe against messenger preview bots consuming open limits. Private link management must work without mandatory user accounts while never leaking the management secret in HTTP request logs or Referer headers.

## Decision
1. Use the **Base58** alphabet (`123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz`) excluding `0`, `O`, `I`, `l`.
2. Generate 7-character public IDs (`58^7 = 2,207,984,167,552`, ~41 bits) and 44-character admin secrets (~257 bits) via OS CSPRNG using rejection sampling to completely eliminate modulo bias.
3. Place both the public ID and `!ADMIN_SECRET` in `location.hash` (`/l#<id>`, `/l#<id>!<secret>`, `/f#<id>`):
   - Initial `GET /l` or `GET /f` never receives the fragment or resolves any resource, protecting against link-preview bots.
   - Frontend strips `!ADMIN_SECRET` from `window.location` via `history.replaceState` immediately after exchanging it for an `HttpOnly` short-lived management session.
4. Persist every issued ID in a minimal `issued_ids` table so deleted/expired IDs are never reassigned.

## Consequences
- 41-bit public IDs are strictly routing identifiers, never treated as secrets or authorization proofs.
- Anonymous users who lose their `!ADMIN_SECRET` after their session expires cannot recover management access (by design).
