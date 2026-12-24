# ADR-003: Peer-to-Peer SPAKE2 + Hybrid X25519/ML-KEM-768 File Transfer Protocol

- **Status:** Accepted
- **Date:** 2026-12-12

## Context
WebRTC DTLS-SCTP provides classical transport encryption only and is vulnerable to Harvest-Now-Decrypt-Later (HNDL) quantum adversaries. Additionally, PINs/passwords must never be sent to the signaling server, and unauthorized peers must never receive SDP, ICE candidates, or file manifests.

## Decision
Implement an application-layer protocol in Rust (`crates/crypto`) compiled to WASM (`crates/crypto-wasm`):
- **PAKE:** Peer-to-peer **SPAKE2** (Ed25519) between Host and Receiver over signaling before SDP/ICE exchange.
- **Hybrid KEM:** Ephemeral **X25519** + **ML-KEM-768** (NIST FIPS 203) combined with SPAKE2 shared secret via **HKDF-SHA-384** with full transcript, room ID, peer IDs, roles, protocol version, and suite ID binding.
- **Key Confirmation & SAS:** Mutual HMAC-SHA-384 key confirmation plus a Short Authentication String (SAS) of 12 hexadecimal digits that both sides see before the approval.
- **Record Encryption:** **XChaCha20-Poly1305** with directional & purpose-separated keys, deterministic nonces (`salt || epoch || seq`), monotonic sequence checking, and structured AAD.
- **No Downgrade:** Failure in ML-KEM-768 or version mismatch aborts immediately; silent classical fallback is forbidden.

## Consequences
- Strong confidentiality against passive quantum adversaries (HNDL) and classical active MITM.
- Explicitly documented limitation: classical SPAKE2 with a 6-digit PIN does not defend against a live active quantum MITM, who could also search for the PIN offline afterwards, nor against online guessing if rate limits are bypassed; high-entropy passphrases + SAS verification are recommended for sensitive data.
- Requires independent cryptographic audit prior to high-assurance production claims.
