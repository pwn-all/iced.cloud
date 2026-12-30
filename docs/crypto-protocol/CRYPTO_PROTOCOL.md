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
3. **Host-Approved Per-Peer Isolation:** Each Receiver establishes an independent session with fresh ephemeral keys. No file manifest, metadata, or ICE/SDP is exchanged until PAKE succeeds and Host explicitly approves that peer. The only exception is a receiver that returns to a transfer the Host already approved, see [Phase B](#phase-b--returning-to-an-approved-transfer).
4. **Integrity, Ordering, & Anti-Replay:** Every manifest, control frame, and file chunk is encrypted with **XChaCha20-Poly1305** using direction-separated, purpose-separated keys, deterministic non-repeating nonces derived from monotonic 64-bit sequence numbers, and structured AAD.
5. **Downgrade Prevention:** Protocol version (`1`), suite ID (`0x0001`), room ID, host peer ID, receiver peer ID, and all handshake public payloads are hashed into a running SHA-384 transcript digest bound into key derivation and mutual key confirmation MACs. No fallback to classical-only mode exists.

### Explicit Limitations / Non-Goals
- **Not full active PQ authentication with a 6-digit PIN:** Classical SPAKE2 does not resist an *active* cryptographically relevant quantum adversary, and a 6-digit PIN has only ~20 bits of entropy (protected online by server + host rate limiting and 3-strike room freezing). Passive capture does not allow an offline PIN search, but a quantum attacker who actively takes part in one handshake could search for the PIN offline. Users transferring highly sensitive data are advised to use a ≥12-character passphrase and compare the **Short Authentication String (SAS)** out of band.
- **Browser Memory Zeroization:** Rust structs implement `Zeroize` / `ZeroizeOnDrop`, but WebAssembly linear memory and JavaScript GC copies cannot guarantee physical zeroization across all browser engines.

## 2. Cryptographic Primitives & Crates

`ml-kem` and `spake2` state themselves that they never had an independent audit.

| Purpose | Primitive | Standard | Rust Crate |
|---|---|---|---|
| PAKE | SPAKE2 (Ed25519 group) | As in python-spake2, not compatible with RFC 9382 | `spake2` |
| Classical Key Agreement | X25519 | RFC 7748 | `x25519-dalek` |
| Post-Quantum KEM | ML-KEM-768 | NIST FIPS 203 | `ml-kem` |
| KDF | HKDF-SHA-384 | RFC 5869 | `hkdf` + `sha2` |
| AEAD | XChaCha20-Poly1305 | draft-irtf-cfrg-xchacha | `chacha20poly1305` |
| MAC / Transcript Hash | HMAC-SHA-384 / SHA-384 | FIPS 180-4 / RFC 2104 | `hmac` + `sha2` |
| CSPRNG | OS / Browser `crypto.getRandomValues` | — | `getrandom` (`sys_rng` native, `wasm_js` on WASM) |
| Memory Hygiene | Best-effort zeroization | — | `zeroize` |

## 3. Handshake State Machine

Roles:
- **Host (`H`)**: Room creator, holds files and PIN/password.
- **Receiver (`R`)**: Joining peer, enters PIN/password.

### Context Binding (`ctx`)
`len_prefixed(x)` is `u32_be(length of x) || x`.
```text
ctx = len_prefixed("iced.cloud-p2p-v1")
   || u16_be(1)                          // Protocol Version
   || u16_be(0x0001)                     // Suite ID
   || len_prefixed(room_id)              // 7-char Base58
   || len_prefixed(host_peer_id)         // Ephemeral peer ID
   || len_prefixed(receiver_peer_id)     // Ephemeral peer ID
```
The SPAKE2 identities are `"host|" || ctx` and `"receiver|" || ctx`.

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
     ```text
     TH_2 = SHA-384("iced.cloud/v1/transcript2" || len_prefixed(ctx)
              || u16_be(M1.protocol_version) || u16_be(M1.suite_id)
              || len_prefixed(r_nonce) || len_prefixed(r_pake_msg)
              || len_prefixed(r_x25519_pk) || len_prefixed(r_mlkem_ek)
              || u16_be(M2.protocol_version) || u16_be(M2.suite_id)
              || len_prefixed(h_nonce) || len_prefixed(h_pake_msg)
              || len_prefixed(h_x25519_pk) || len_prefixed(h_mlkem_ct))
     ```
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
   - On success, compute final transcript `TH_final = SHA-384("iced.cloud/v1/transcript-final" || TH_2 || len_prefixed(h_confirm) || len_prefixed(r_confirm))`.
   - Derive independent, purpose- and direction-separated keys via HKDF-Expand(PRK, label || TH_final):
     - `session_id` (16 bytes): `"iced.cloud/v1/session-id"`
     - `sas_bytes` (6 bytes, shown as 12 hexadecimal digits `XXXX-XXXX-XXXX`): `"iced.cloud/v1/sas"`
     - `k_h2r_control` (32 bytes): `"iced.cloud/v1/key/h2r/control"`
     - `k_r2h_control` (32 bytes): `"iced.cloud/v1/key/r2h/control"`
     - `k_h2r_data` (32 bytes): `"iced.cloud/v1/key/h2r/data"`
     - `k_r2h_data` (32 bytes): `"iced.cloud/v1/key/r2h/data"`
     - `nonce_salt_h2r_control` (12 bytes), `nonce_salt_r2h_control` (12 bytes), `nonce_salt_h2r_data` (12 bytes), `nonce_salt_r2h_data` (12 bytes): `"iced.cloud/v1/salt/{h2r,r2h}/{control,data}"`
     - `rekey_secret` (48 bytes): `"iced.cloud/v1/rekey"`
     - `lane_root` (48 bytes): `"iced.cloud/v1/lane-root"` (used exclusively by the parent control session to derive independent parallel bulk lanes)
   - Ephemeral private keys (`x25519_sk`, `mlkem_dk`, `ss_*`) are immediately zeroized. HKDF keeps the `PRK` as its keyed state, which is zeroized when it is dropped, at the latest with the handshake object.
   - Peer enters `AwaitingHostApproval`. Host displays peer metadata + **SAS fingerprint**. Only after Host clicks **Send** does signaling unlock SDP/ICE exchange.

### Phase B — Returning to an Approved Transfer

A receiver whose connection broke gets back in without another click by the Host and without a new comparison of the SAS. It must complete Phase A again, including the PIN/password, and then prove that it holds the resume ticket of the approved transfer.

- **Ticket:** 256 random bits (64 hexadecimal digits) that Host creates for each connection and sends over the encrypted channel (WebRTC control lane or a relay control frame) after approval. Both pages keep it in memory only. The signaling server never sees it.
- **Proof:** the receiver sends `SHA-256("iced.cloud/p2p-resume-proof/v1:" || ticket || ":" || session_id_hex)` through signaling. `session_id` comes from the new handshake, so a proof is useless in any other session, and somebody between the two peers, whose two sessions have different identifiers, cannot pass it on. Host compares it in constant time.
- **Lifetime:** a ticket is valid while its connection exists and for 10 minutes after that. It admits one connection at a time: Host closes the previous connection when the ticket is used again.
- **Revocation:** a completed or cancelled transfer, rejecting the peer, and closing or reloading the Host's page end it at once.
- Without a valid proof, the receiver waits for the Host's click like any other, and the transfer starts from the beginning.

## 4. Record & File Chunk Encryption Format

Every DataChannel frame has a binary header + XChaCha20-Poly1305 ciphertext (with 16-byte Poly1305 tag):

```text
Header (26 bytes, passed as AAD):
  [0..2]   protocol_version : u16_be (= 1)
  [2]      frame_type       : u8 (0x01=Manifest, 0x02=Control, 0x03=FileChunk, 0x04=FileComplete, 0x05=Rekey)
  [3]      direction        : u8 (0x01=HostToReceiver, 0x02=ReceiverToHost)
  [4..8]   file_id          : u32_be (0 for Manifest/Control/Rekey)
  [8..16]  seq              : u64_be (strictly monotonic per key+direction, starts at 1; overflow aborts)
  [16..24] chunk_index      : u64_be (also counts the parts of a manifest; otherwise 0)
  [24..26] flags            : u16_be (bit 0 = final chunk of a file or manifest, bit 1 = FileComplete asks for a receipt before the file is saved)

Nonce (24 bytes for XChaCha20-Poly1305):
  nonce = nonce_salt (12 bytes) || u32_be(rekey_epoch) || u64_be(seq)

AAD:
  aad = session_id (16 bytes) || Header (26 bytes)

Wire Frame:
  Header (26 bytes) || AEAD_Encrypt(key, nonce, plaintext, aad)
```

The header is authenticated but not encrypted. On WebRTC DataChannels, `file_id`, `chunk_index` and `flags` mark individual files and final chunks. Over the WebSocket relay, the host encodes a single byte stream (4-byte big-endian length, JSON file list, then all files one after the other) using only `FileChunk` (`0x03`) frames for stream data and `Control` (`0x02`) frames for acknowledgements, keepalives, resume tickets and cancellation. On the relay, `file_id` and `flags` are always `0`, and `chunk_index` holds the byte offset in the stream (or `0` for control frames). The relay therefore sees `frame_type`, `direction`, `seq`, stream offset, total volume and timing, but not file names, file contents, individual file sizes or the number of files.

A separate data channel (ID 77, unordered, unreliable) carries no file data. It is outside this format: the receiver reports received bytes as `u32_be(0x69637278) || u8 count`, then `u8 lane_id || f64_be bytes` per lane.

### Strict Verification Rules
- Receiver tracks `expected_seq` (or strict monotonic check `seq == last_seq + 1` on ordered reliable DataChannel). Any out-of-order, replayed, or skipped `seq` aborts the transfer.
- Any Poly1305 authentication tag mismatch aborts the transfer immediately and clears unverified buffers.
- Every file chunk (and `FileComplete` marker on WebRTC) is authenticated via XChaCha20-Poly1305 AEAD bound to `(session_id, lane_id, file_id, chunk_index, seq)`. Over the WebSocket relay there are no `Manifest` or `FileComplete` frames; the manifest is inside the encrypted stream and confirmations travel in encrypted `Control` frames. Additionally, if a manifest entry specifies an optional `sha256_hex` (64 hex characters), the receiver flushes all pending bytes and verifies the incremental SHA-256 digest before committing or presenting the download (the streaming browser sender currently omits pre-hashing, setting `sha256_hex: null`, so large transfers start immediately without pre-reading the file).

## 5. Independent Directional Rekeying

To prevent race conditions between simultaneous traffic in opposite directions (e.g., Host streaming chunks while Receiver sends flow-control/SACK frames), `TransferSession` maintains **two independent directional rekey chains and epoch counters** (`h2r_rekey_epoch` and `r2h_rekey_epoch`, both initialized to `0`):

1. **Chain Initialization:** On session creation, `rekey_secret` is split via `HKDF-SHA-384(salt = session_id, ikm = rekey_secret)` and immediately zeroized:
   - `rekey_secret_h2r` (48 bytes): `HKDF-Expand(..., "iced.cloud/v1/rekey/init/h2r")`
   - `rekey_secret_r2h` (48 bytes): `HKDF-Expand(..., "iced.cloud/v1/rekey/init/r2h")`
2. **Sender Ratchet (`seal_rekey_and_ratchet`):** Triggered explicitly or before reaching `REKEY_SEQUENCE_THRESHOLD` (`2^24` frames per direction):
   - Sender seals an authenticated `FrameType::Rekey` (`0x05`) control frame under the **current** TX epoch containing `u32_be(next_epoch)` as plaintext.
   - Immediately after sealing, Sender ratchets **only its own outgoing direction** (`dir = tx_direction()`):
     ```text
     HK = HKDF-Extract(salt = session_id, ikm = current_rekey_secret_dir)
     k_{dir}_control      = HKDF-Expand(HK, "iced.cloud/v1/rekey/{dir}/control"      || u32_be(next_epoch), 32)
     k_{dir}_data         = HKDF-Expand(HK, "iced.cloud/v1/rekey/{dir}/data"         || u32_be(next_epoch), 32)
     salt_{dir}_control   = HKDF-Expand(HK, "iced.cloud/v1/rekey/salt/{dir}/control" || u32_be(next_epoch), 12)
     salt_{dir}_data      = HKDF-Expand(HK, "iced.cloud/v1/rekey/salt/{dir}/data"    || u32_be(next_epoch), 12)
     next_rekey_secret    = HKDF-Expand(HK, "iced.cloud/v1/rekey/next/{dir}"         || u32_be(next_epoch), 48)
     ```
     Old directional `rekey_secret` and `HK` are zeroized, `{dir}_rekey_epoch` increments to `next_epoch`, and `tx_control_seq` / `tx_data_seq` reset to `0` (next frame uses `seq = 1`).
3. **Receiver Ratchet (`open_frame`):** When an authenticated `FrameType::Rekey` arrives:
   - Receiver verifies `u32_be(plaintext) == expected_next_epoch` for `header.direction` (rejecting any out-of-sync or forged epoch).
   - Receiver ratchets **only `header.direction`** using the identical HKDF schedule and resets `rx_control_seq` / `rx_data_seq` to `0`.
   - In-flight frames in the opposite direction remain completely unaffected on their own epoch and sequence counters.

## 6. Cryptographically Independent Parallel Lanes

For parallel transfers over multiple WebRTC DataChannels (`L1..L8` bulk lanes alongside dedicated control plane `L0`) and for WebSocket relay transfers (three lanes with `lane_id` 6 to 8 that carry both data and control frames; the parent session itself seals nothing on the relay), the parent session derives isolated child `TransferSession` instances via `derive_lane(lane_id, incarnation)`:

- **Bounds & Non-Reuse:**
  - `lane_id` MUST be in `1..=8` and `incarnation` MUST be `>= 1`.
  - The parent tracks `derived_lane_max_incarnation[lane_id]` and **strictly enforces monotonically increasing `incarnation`** per lane (`incarnation > prev`), guaranteeing a replaced/reconnected lane never reuses keys or nonces.
  - Child lane sessions are constructed with `lane_root = [0u8; 48]`, preventing nested lane derivation from a child session.
- **HKDF Derivation:**
  ```text
  HK = HKDF-Extract(salt = parent.session_id, ikm = parent.lane_root)
  suffix = u16_be(lane_id) || u32_be(incarnation)

  lane_session_id      = HKDF-Expand(HK, "iced.cloud/v1/lane/session-id"       || suffix, 16)
  k_{dir}_{purpose}    = HKDF-Expand(HK, "iced.cloud/v1/lane/{dir}/{purpose}"  || suffix, 32)
  salt_{dir}_{purpose} = HKDF-Expand(HK, "iced.cloud/v1/lane/salt/{dir}/{purpose}" || suffix, 12)
  lane_rekey_secret    = HKDF-Expand(HK, "iced.cloud/v1/lane/rekey"            || suffix, 48)
  ```
- **WebSocket Relay Ticket & Key Agreement:**
  - Both sides derive the 256-bit pairing ticket (64 lowercase hex digits) of relay lane `i` (`"1"`, `"2"` or `"3"`) locally from the shared `session_id`, without signaling:
    ```text
    ticket = hex(SHA-256("iced.cloud/p2p-resume-proof/v1:relay-lane:" || i || ":" || session_id_hex))
    ```
  - In its relay hello, each side sends `n`, the next unused incarnation number for that lane. The server answers both with the larger `n`, and both derive `derive_lane(5 + i, n)`. On any redial after a lost or silent lane, both sides advance `n` and derive fresh keys from the same parent session without a new handshake or approval. `n` stays below 2^31. WebRTC bulk lanes use `incarnation = 2^31 + k` for their `k`-th connection, so the two transports never share a key even where they use the same `lane_id`.
- **Isolation Guarantee:** Because every lane receives a unique `lane_session_id` (bound into every frame's AAD), unique directional keys, unique nonce salts, and its own directional rekey chains, frames encrypted on lane `i` (or incarnation `k`) are cryptographically rejected if replayed onto lane `j` (or incarnation `k'`).

## 7. Manifest Validation & Path Sanitization

Before displaying or saving any file from a decrypted manifest:
- Reject empty paths, paths > 1024 bytes, > 32 directory depth, > 10,000 entries.
- Reject paths that start or end with `/`, any backslash (UNC paths such as `\\server`), any colon (drive letters such as `C:`), control characters (`U+0000..U+001F`, `U+007F..U+009F`), Unicode bidi controls (`U+061C`, `U+200E`, `U+200F`, `U+202A..U+202E`, `U+2066..U+2069`) and `U+FEFF`.
- Reject segments that are empty, `.` or `..`, and segments that end in a dot or a space.
- Reject Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`, with or without extensions).
- Reject case-insensitive duplicate normalized paths (collision protection).
