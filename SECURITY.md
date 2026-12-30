# Security Policy — iced.cloud

## Supported Versions & Audit Status

`iced.cloud` is currently in **pre-audit engineering release**. While all cryptographic primitives come from established Rust libraries (`x25519-dalek`, `ml-kem`, `spake2`, `hkdf`, `chacha20poly1305`; `ml-kem` and `spake2` never had an independent audit) and follow our documented threat model (`docs/threat-model/THREAT_MODEL.md`), **an independent third-party cryptographic and application security audit is required before declaring production readiness for high-stakes adversarial use**.

## Security Architecture Summary

- **End-to-End Encrypted File Transfers:** Files, filenames, directory trees, and manifests are encrypted in-browser via Rust/WASM using SPAKE2 PAKE + Hybrid X25519 + ML-KEM-768 (FIPS 203) + HKDF-SHA-384 + XChaCha20-Poly1305 before entering `RTCDataChannel` or the WebSocket relay.
- **Zero Server-Side File Storage:** No file upload endpoints exist in the backend. Signaling routes only room control, authentication handshake messages, and (post-host-approval) WebRTC SDP/ICE. On TCP-only paths, and on routes with a round trip above 50 ms when hosted relays are enabled, the WebSocket relay forwards encrypted bulk frames in memory; it can see traffic timing and volume as well as the number and size of the files.
- **Envelope-Encrypted Shortened URLs:** Destination URLs are encrypted at rest in PostgreSQL using an external KEK. Note that shortened URLs are **not** end-to-end encrypted because the server must evaluate policies and deliver the URL on resolve.
- **Capability-Based Link Management:** Private analytics and management use a 44-character Base58 secret in the URL fragment (`#ID!ADMIN_SECRET`), stored server-side only as a domain-separated HMAC-SHA-256 verifier checked in constant time.
- **Fail-Closed Policies:** GeoIP, Tor/VPN blocking, the local and DNS checks of link destinations, and PQ key establishment fail closed when required checks cannot be completed safely. The optional external reputation providers are advisory: an outage of one of them does not stop link creation.
- **Zero Sensitive Logging:** PINs, passwords, admin secrets, session tokens, destination URLs, file metadata, and SDP/ICE payloads are excluded from logs across application and reverse proxy layers.

## Honest Security Limitations

We explicitly avoid inflated claims. Users should understand:
1. **Web Delivery Trust:** When loaded directly from a hosted origin, a compromised `iced.cloud` server could serve modified JavaScript/WASM. To remove runtime reliance on the API/signaling host for frontend delivery, download and verify the standalone static frontend + Rust/WASM bundle (`iced-web-static-<tag>.zip` with `SHA256SUMS` and SLSA provenance from GitHub Releases, or build from source / use GitHub Pages), host it locally, and point it to any `iced.cloud` signaling/API backend via the **`Backend`** selector in the footer. An invitation link opens the server's own page. For the same protection the receiver must open a trusted copy too, at `/f#ROOM_ID`.
2. **Direct P2P IP Visibility:** Direct LAN or Internet P2P connections expose your IP address to the peer you approve.
3. **6-Digit PIN Entropy:** Short numeric PINs rely on online rate limiting and 3-strike room freezing; use a ≥12-character passphrase and verify the Short Authentication String (SAS) for sensitive transfers.
4. **No Server-Side Malware Scanning of Files:** Because file transfers are end-to-end encrypted, `iced.cloud` cannot inspect transferred files for malware.
5. **Heuristic OS & GeoIP Enforcement:** Browser OS hints and GeoIP databases can have false positives/negatives and are not hardware attestation.

## Reporting a Vulnerability

Please report security vulnerabilities responsibly via GitHub Private Security Advisories at `https://github.com/pwn-all/iced.cloud/security/advisories/new` or via `security@iced.cloud` with reproduction steps and impact assessment. Do not disclose active vulnerabilities publicly before a coordinated fix window.
