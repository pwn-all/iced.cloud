# iced.cloud — Browser Compatibility Matrix & Platform Constraints

This document honestly records real-world browser capabilities and limitations across target browsers. We do **not** claim uniform behavior where browser APIs diverge.

## 1. Compatibility Matrix

| Feature | Chrome / Chromium / Edge (Desktop) | Firefox (Desktop) | Safari (macOS) | Chrome (Android) | Safari (iOS / iPadOS) |
|---|---|---|---|---|---|
| **Freeze Selector (Pointer + Keyboard)** | Full | Full | Full | Full (Touch) | Full (Touch) |
| **WebAssembly (`crypto-wasm` ML-KEM-768)** | Full | Full | Full | Full | Full |
| **Web Workers (PoW & Crypto)** | Full | Full | Full | Full | Full |
| **WebRTC DataChannel (`RTCPeerConnection`)** | Full | Full | Full | Full | Full |
| **WebAuthn / Passkeys** | Full | Full | Full | Full | Full |
| **Multi-file selection** | Full | Full | Full | Full | Full |
| **Folder selection (`webkitdirectory` / DnD)** | Full (incl. nested DnD) | Full | Full (single folder via picker; nested DnD) | Limited (varies by OS picker) | Limited (iOS picker restricts folder upload) |
| **File System Access API (Streaming Disk Write)** | Full (`showDirectoryPicker`) | Not supported (uses safe fallback) | Partial (OPFS only, no `showDirectoryPicker`) | Supported since Chrome 132 | Not supported (uses safe fallback) |
| **mDNS Local ICE Candidates (`.local`)** | Supported | Supported | Supported | Supported | Supported (subject to Local Network permission) |
| **Background Tab Transfer** | Throttled after timeout; active DataChannel stays open briefly | Throttled | Aggressively suspended in background | Suspended when screen locked | **Aggressively suspended** when backgrounded or screen locked |

## 2. Explicit Technical Limitations & Mitigations

### 2.1. Streaming File Save & Large File RAM Limits
- **Chromium Desktop:** Uses **File System Access API** (`showDirectoryPicker`) to stream decrypted chunks directly to disk via `FileSystemWritableFileStream` with bounded RAM usage regardless of the transfer size: on WebRTC up to 12 MiB under way and 8 MiB out of order (6 MiB and 4 MiB on mobile), or over the WebSocket relay up to 16 MiB beyond what is written, plus write batches of 1 MiB. While the disk is busy, encrypted frames wait in a queue of at most 24.5 MiB on desktop WebRTC, 12.5 MiB on mobile WebRTC, or 33 MiB (and at most 4,096 frames) over the WebSocket relay.
- **Browsers without a file picker** can use the origin private file system (OPFS) when available. A transfer can fail partway through if the site runs out of storage quota, especially in private browsing. For large files, use a regular browser profile with sufficient free space. When no streaming destination is available, the receiver limits in-memory buffering.

### 2.2. Local Network Only Mode & mDNS Restrictions
- Modern browsers conceal local LAN IPs behind `.local` mDNS hostnames unless media permissions are granted (which `iced.cloud` intentionally does **not** request to preserve privacy).
- In `Local Network Only` mode, `iceServers: []` is configured so zero STUN/TURN servers are contacted. However, `RTCPeerConnection.getStats()` may report `candidateType: "host"` for either a true LAN interface, a local VPN tunnel, or a loopback interface. We validate candidate pair stats carefully and display **"Local network"** only when `local.candidateType === "host"` AND `remote.candidateType === "host"` with no relay/srflx candidates, while clearly documenting that browser ICE stats alone are not a cryptographic proof of physical LAN locality.
- **Guest Wi-Fi, AP isolation and iOS local network permissions** can prevent a LAN connection even on the same SSID. The web app uses automatic routing by default. The separate `local_network_only` API mode restricts ICE to host candidates.

### 2.3. NAT, CGNAT, and Corporate Firewalls
- **Allow relays (TURN / WebSocket)** starts on with the hosted provider. A transfer runs either completely over WebRTC or completely over the API's WebSocket relay (shown as **Secure Relay · WebSocket**). Both browsers open three relay lanes as soon as the PIN is verified. If their distances from the server differ by more than 25 ms and the transfer is at most 64 MiB, it starts over the relay on Send without WebRTC setup. Otherwise WebRTC ICE runs, contacting STUN and gathering UDP TURN candidates while checking direct routes; routes above 50 ms round trip, or ICE attempts that find no path in time (350 ms below 4 MiB, 1.2 s up to 64 MiB, 4.5 s above that, or 1.2 s when UDP is blocked), switch to the WebSocket relay. The connection badge shows **Secure Relay** whenever TURN or the WebSocket relay carries the transfer.
- Restrictive NATs and firewalls can block direct connectivity. If the WebSocket relay is unavailable and TURN over TCP or TLS is configured, WebRTC tries that last. Throughput depends on the relay path, congestion and browser resources.
- Turn relays off in **File Sharing Settings** to allow direct paths only (excluding both TURN and the WebSocket relay). Configured STUN servers can still be contacted. If no direct route works, the transfer cannot start in this mode.

### 2.4. OS Detection for URL Shortener
- Server-side OS enforcement uses `Sec-CH-UA-Platform` (User-Agent Client Hints) combined with `User-Agent` parsing and consistency validation. Browser headers are client-supplied heuristics and can be spoofed by determined attackers; `iced.cloud` explicitly documents that OS restrictions are not hardware device attestation.
