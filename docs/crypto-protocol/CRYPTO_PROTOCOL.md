# iced.cloud — Cryptographic Protocol Specification (v1)

**Protocol Identifier:** `iced.cloud-p2p-v1`
**Cipher Suite ID:** `SPAKE2-Ed25519_X25519_MLKEM768_HKDFSHA384_XCHACHA20POLY1305` (Wire ID: `0x0001`)
**Implementation:** Pure Rust (`crates/crypto`) compiled to WebAssembly (`crates/crypto-wasm`).

> [!IMPORTANT]
> This protocol has **not** undergone an independent third-party cryptographic audit. Do not claim audited production assurance until an independent review is completed.

## 1. Security Goals & Explicit Non-Goals

### Goals
1. **Harvest-Now, Decrypt-Later (HNDL) Confidentiality:** Session traffic keys combine an ephemeral classical **X25519** shared secret with an ephemeral post-quantum **ML-KEM-768** (NIST FIPS 203) shared secret via **HKDF-SHA-384** with domain separation and full handshake transcript binding.
2. **Password-Authenticated Peer Verification:** Host and Receiver authenticate using peer-to-peer **SPAKE2** over the Ed25519 group using the user-supplied PIN/password without ever sending the PIN, password, or a server-verifiable hash to the signaling server.
3. **Host-Approved Per-Peer Isolation:** Each Receiver establishes an independent session with fresh ephemeral keys. No file manifest, metadata, or ICE/SDP is exchanged until PAKE succeeds and Host explicitly approves that peer.
4. **Integrity, Ordering, & Anti-Replay:** Every manifest, control frame, and file chunk is encrypted with **XChaCha20-Poly1305** using direction-separated, purpose-separated keys, deterministic non-repeating nonces derived from monotonic 64-bit sequence numbers, and structured AAD.
5. **Downgrade Prevention:** Protocol version (`1`), suite ID (`0x0001`), room ID, host peer ID, receiver peer ID, and all handshake public payloads are hashed into a running SHA-384 transcript digest bound into key derivation and mutual key confirmation MACs. No fallback to classical-only mode exists.

### Explicit Limitations / Non-Goals
- **Not full active PQ authentication with a 6-digit PIN:** Classical SPAKE2 does not resist an *active* cryptographically relevant quantum adversary, and a 6-digit PIN has only ~20 bits of entropy (protected online by server + host rate limiting and 3-strike room freezing, NOT offline brute-force proof if the handshake is captured without high-entropy passphrases). Users transferring highly sensitive data are advised to use a ≥12-character passphrase and compare the **Short Authentication String (SAS)** out of band.
- **Browser Memory Zeroization:** Rust structs implement `Zeroize` / `ZeroizeOnDrop`, but WebAssembly linear memory and JavaScript GC copies cannot guarantee physical zeroization across all browser engines.

## 2. Cryptographic Primitives & Audited Crates

| Purpose | Primitive | Standard | Rust Crate |
|---|---|---|---|
| PAKE | SPAKE2 (Ed25519 group) | RFC 9382 / Ed25519 | `spake2` |
| Classical Key Agreement | X25519 | RFC 7748 | `x25519-dalek` |
| Post-Quantum KEM | ML-KEM-768 | NIST FIPS 203 | `ml-kem` |
| KDF | HKDF-SHA-384 | RFC 5869 | `hkdf` + `sha2` |
| AEAD | XChaCha20-Poly1305 | draft-irtf-cfrg-xchacha | `chacha20poly1305` |
| MAC / Transcript Hash | HMAC-SHA-384 / SHA-384 | FIPS 180-4 / RFC 2104 | `hmac` + `sha2` |
| CSPRNG | OS / Browser `crypto.getRandomValues` | — | `rand` / `getrandom` (`js` feature on WASM) |
| Memory Hygiene | Best-effort zeroization | — | `zeroize` |

## 3. Handshake State Machine

Roles:
- **Host (`H`)**: Room creator, holds files and PIN/password.
- **Receiver (`R`)**: Joining peer, enters PIN/password.

### Context Binding (`ctx`)
```text
ctx = len_prefixed("iced.cloud-p2p-v1")
   || u16_be(0x0001)                     // Suite ID
   || len_prefixed(room_id)              // 7-char Base58
   || len_prefixed(host_peer_id)         // Ephemeral peer ID
   || len_prefixed(receiver_peer_id)     // Ephemeral peer ID
```

### Phase A — Authenticated PAKE + Hybrid PQ Key Establishment (Over Signaling Before SDP/ICE)

1. **Message 1 (`R -> H`, `ClientHello`):**
   - `protocol_version = 1`, `suite_id = 0x0001`
   - `r_nonce`: 32 random bytes
   - `r_pake_msg`: SPAKE2 outbound message (role `Receiver`, identity bound to `ctx`)
   - `r_x25519_pk`: ephemeral X25519 public key (32 bytes)
   - `r_mlkem_ek`: ephemeral ML-KEM-768 encapsulation key (1184 bytes)
2. **Message 2 (`H -> R`, `ServerHello`):**
   - Host verifies `protocol_version == 1` and `suite_id == 0x0001` (otherwise aborts immediately; no downgrade).
   - `h_nonce`: 32 random bytes
   - `h_pake_msg`: SPAKE2 outbound message (role `Host`, identity bound to `ctx`) -> derives `ss_pake` (32 bytes)
   - `h_x25519_pk`: ephemeral X25519 public key (32 bytes) -> derives `ss_x25519 = X25519(h_sk, r_x25519_pk)` (32 bytes, rejects all-zero output)
   - `(h_mlkem_ct, ss_mlkem) = ML-KEM-768.Encaps(r_mlkem_ek)` (`h_mlkem_ct`: 1088 bytes, `ss_mlkem`: 32 bytes)
   - Compute transcript hash:
     `TH_2 = SHA-384(ctx || encode(M1) || encode(M2_without_confirm))`
   - Combine hybrid secrets via HKDF-SHA-384 (matching NIST SP 800-56C / hybrid combiner best practices: all shared secrets + public transcript bound in salt/info):
     ```text
     IKM = len_prefixed(ss_pake) || len_prefixed(ss_x25519) || len_prefixed(ss_mlkem)
     PRK = HKDF-Extract(salt = TH_2, ikm = IKM)
     confirm_key_h2r = HKDF-Expand(PRK, "iced.cloud/v1/confirm/h2r" || TH_2, 48)
     confirm_key_r2h = HKDF-Expand(PRK, "iced.cloud/v1/confirm/r2h" || TH_2, 48)
     h_confirm = HMAC-SHA-384(confirm_key_h2r, "host-confirm" || TH_2)
     ```
   - Host sends `M2 = (protocol_version, suite_id, h_nonce, h_pake_msg, h_x25519_pk, h_mlkem_ct, h_confirm)`.
3. **Message 3 (`R -> H`, `ClientConfirm`):**
   - Receiver verifies `protocol_version == 1`, `suite_id == 0x0001`.
   - Receiver completes SPAKE2 -> `ss_pake`, X25519 -> `ss_x25519` (rejects all-zero), and `ML-KEM-768.Decaps(r_dk, h_mlkem_ct)` -> `ss_mlkem`.
   - Receiver recomputes `TH_2`, `PRK`, `confirm_key_h2r`, `confirm_key_r2h`.
   - Receiver verifies `h_confirm` in constant time. **Failure aborts immediately (wrong PIN or MITM).**
   - Receiver computes `r_confirm = HMAC-SHA-384(confirm_key_r2h, "receiver-confirm" || TH_2)` and sends `M3 = (r_confirm)`.
4. **Host Verification & Final Session Key Derivation:**
   - Host verifies `r_confirm` in constant time. Failure triggers a failed admission strike (reported by Host to server via Host Capability Token) and increments local Host rate limit.
   - On success, compute final transcript `TH_final = SHA-384(TH_2 || h_confirm || r_confirm)`.
   - Derive independent, purpose- and direction-separated keys via HKDF-Expand(PRK, label || TH_final):
     - `session_id` (16 bytes): `"iced.cloud/v1/session-id"`
     - `sas_bytes` (6 bytes → 6-digit + emoji/hex fingerprint): `"iced.cloud/v1/sas"`
     - `k_h2r_control` (32 bytes): `"iced.cloud/v1/key/h2r/control"`
     - `k_r2h_control` (32 bytes): `"iced.cloud/v1/key/r2h/control"`
     - `k_h2r_data` (32 bytes): `"iced.cloud/v1/key/h2r/data"`
     - `k_r2h_data` (32 bytes): `"iced.cloud/v1/key/r2h/data"`
     - `nonce_salt_h2r_control` (12 bytes), `nonce_salt_r2h_control` (12 bytes), `nonce_salt_h2r_data` (12 bytes), `nonce_salt_r2h_data` (12 bytes)
     - `rekey_secret` (48 bytes): `"iced.cloud/v1/rekey"`
   - Ephemeral private keys (`x25519_sk`, `mlkem_dk`, `ss_*`, `PRK`) are immediately zeroized.
   - Peer enters `AwaitingHostApproval`. Host displays peer metadata + **SAS fingerprint**. Only after Host clicks **Send** does signaling unlock SDP/ICE exchange.

## 4. Record & File Chunk Encryption Format

Every DataChannel frame has a binary header + XChaCha20-Poly1305 ciphertext (with 16-byte Poly1305 tag):

```text
Header (26 bytes, passed as AAD):
  [0..2]   protocol_version : u16_be (= 1)
  [2]      frame_type       : u8 (0x01=Manifest, 0x02=Control, 0x03=FileChunk, 0x04=FileComplete, 0x05=Rekey)
  [3]      direction        : u8 (0x01=HostToReceiver, 0x02=ReceiverToHost)
  [4..8]   file_id          : u32_be (0 for Manifest/Control/Rekey)
  [8..16]  seq              : u64_be (strictly monotonic per key+direction, starts at 1; overflow aborts)
  [16..24] chunk_index      : u64_be (0 for non-chunk frames)
  [24..26] flags            : u16_be (bit 0 = final chunk of file)

Nonce (24 bytes for XChaCha20-Poly1305):
  nonce = nonce_salt (12 bytes) || u32_be(rekey_epoch) || u64_be(seq)

AAD:
  aad = session_id (16 bytes) || Header (26 bytes)

Wire Frame:
  Header (26 bytes) || AEAD_Encrypt(key, nonce, plaintext, aad)
```

### Strict Verification Rules
- Receiver tracks `expected_seq` (or strict monotonic check `seq == last_seq + 1` on ordered reliable DataChannel). Any out-of-order, replayed, or skipped `seq` aborts the transfer.
- Any Poly1305 authentication tag mismatch aborts the transfer immediately and clears unverified buffers.
- Every file in the manifest carries a SHA-256 hash verified incrementally upon completion (`FileComplete` frame).
- **Rekeying:** Triggered explicitly or automatically after `2^24` frames via `HKDF-Expand(rekey_secret, "iced.cloud/v1/rekey/step" || u32_be(epoch), ...)` incrementing `rekey_epoch` and resetting `seq = 1`.

## 5. Manifest Validation & Path Sanitization

Before displaying or saving any file from a decrypted manifest:
- Reject empty paths, paths > 1024 bytes, > 32 directory depth, > 10,000 entries.
- Reject absolute paths (`/`, `\`), Windows drive letters (`C:`), UNC paths (`\\server`), NUL bytes (`\0`), control chars (`< 0x20`, `0x7F`), Unicode bidi overrides (`U+202A..U+202E`, `U+2066..U+2069`).
- Reject `.` or `..` segments anywhere in path.
- Reject Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`, with or without extensions).
- Reject case-insensitive duplicate normalized paths (collision protection).
