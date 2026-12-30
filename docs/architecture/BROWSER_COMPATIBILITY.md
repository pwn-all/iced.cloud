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
- **Chromium Desktop:** Uses **File System Access API** (`showDirectoryPicker`) to stream decrypted chunks directly to disk via `FileSystemWritableFileStream` with bounded RAM usage regardless of the transfer size: up to 12 MiB under way and 8 MiB out of order, up to 16 MiB each over the WebSocket relay, plus write batches of 1 MiB. While the disk is busy, encrypted frames wait in a queue of at most two credit windows plus 0.5 MiB: 24.5 MiB on desktop, 32.5 MiB over the relay, 12.5 MiB on mobile.
- **Browsers without a file picker** can use the origin private file system (OPFS) when available. A transfer can fail partway through if the site runs out of storage quota, especially in private browsing. For large files, use a regular browser profile with sufficient free space. When no streaming destination is available, the receiver limits in-memory buffering.

### 2.2. Local Network Only Mode & mDNS Restrictions
- Modern browsers conceal local LAN IPs behind `.local` mDNS hostnames unless media permissions are granted (which `iced.cloud` intentionally does **not** request to preserve privacy).
- In `Local Network Only` mode, `iceServers: []` is configured so zero STUN/TURN servers are contacted. However, `RTCPeerConnection.getStats()` may report `candidateType: "host"` for either a true LAN interface, a local VPN tunnel, or a loopback interface. We validate candidate pair stats carefully and display **"Local network"** only when `local.candidateType === "host"` AND `remote.candidateType === "host"` with no relay/srflx candidates, while clearly documenting that browser ICE stats alone are not a cryptographic proof of physical LAN locality.
- **Guest Wi-Fi, AP isolation and iOS local network permissions** can prevent a LAN connection even on the same SSID. The web app uses automatic routing by default. The separate `local_network_only` API mode restricts ICE to host candidates.

### 2.3. NAT, CGNAT, and Corporate Firewalls
- **Allow relays (TURN / WebSocket)** starts on with the hosted provider. The browser can contact STUN to discover a public address and gather UDP TURN candidates while it checks direct routes. Transfers use the API's WebSocket relay on networks without UDP, on routes above about 50 ms round trip, and for small transfers when no direct connection is ready at once (shown as **Secure Relay · WebSocket**). The connection badge shows **Secure Relay** whenever TURN or the WebSocket relay carries the transfer.
- Restrictive NATs and firewalls can block direct connectivity. When configured, TURN over TCP or TLS can provide an alternative if UDP fails. Throughput depends on the relay path, congestion and browser resources.
- Turn relays off in **File Sharing Settings** to allow direct paths only (excluding both TURN and the WebSocket relay). Configured STUN servers can still be contacted. If no direct route works, the transfer cannot start in this mode.

### 2.4. OS Detection for URL Shortener
- Server-side OS enforcement uses `Sec-CH-UA-Platform` (User-Agent Client Hints) combined with `User-Agent` parsing and consistency validation. Browser headers are client-supplied heuristics and can be spoofed by determined attackers; `iced.cloud` explicitly documents that OS restrictions are not hardware device attestation.
