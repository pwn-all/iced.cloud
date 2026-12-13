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
| **File System Access API (Streaming Disk Write)** | Full (`showDirectoryPicker` / `showSaveFilePicker`) | Not supported (uses safe fallback) | Partial (OPFS only, no `showDirectoryPicker`) | Not supported (uses safe fallback) | Not supported (uses safe fallback) |
| **mDNS Local ICE Candidates (`.local`)** | Supported | Supported | Supported | Supported | Supported (subject to Local Network permission) |
| **Background Tab Transfer** | Throttled after timeout; active DataChannel stays open briefly | Throttled | Aggressively suspended in background | Suspended when screen locked | **Aggressively suspended** when backgrounded or screen locked |

## 2. Explicit Technical Limitations & Mitigations

### 2.1. Streaming File Save & Large File RAM Limits
- **Chromium Desktop:** Uses **File System Access API** (`showSaveFilePicker` / `showDirectoryPicker`) to stream decrypted chunks directly to disk via `FileSystemWritableFileStream` with bounded RAM usage (~1–4 MiB regardless of multi-GB transfer size).
- **Firefox / Safari / Mobile Browsers (No direct disk streaming API):**
  - We **never** silently accumulate multi-gigabyte files into an in-memory `Blob` that crashes the browser tab.
  - When File System Access API is unavailable, the receiver enforces an explicit safe in-memory ceiling (**256 MiB** on desktop fallback, **64 MiB** on mobile) and warns the user clearly before starting larger transfers.
  - For multiple files without `showDirectoryPicker`, individual files are downloaded cleanly or streamed into a bounded archive with explicit size warnings.

### 2.2. Local Network Only Mode & mDNS Restrictions
- Modern browsers conceal local LAN IPs behind `.local` mDNS hostnames unless media permissions are granted (which `iced.cloud` intentionally does **not** request to preserve privacy).
- In `Local Network Only` mode, `iceServers: []` is configured so zero STUN/TURN servers are contacted. However, `RTCPeerConnection.getStats()` may report `candidateType: "host"` for either a true LAN interface, a local VPN tunnel, or a loopback interface. We validate candidate pair stats carefully and display **"Local network"** only when `local.candidateType === "host"` AND `remote.candidateType === "host"` with no relay/srflx candidates, while clearly documenting that browser ICE stats alone are not a cryptographic proof of physical LAN locality.
- **Guest Wi-Fi / AP Isolation / iOS Local Network Permission:** Devices on isolated wireless networks cannot communicate over LAN even on the same SSID; the UI displays an explicit diagnostic message rather than silently falling back to relay.

### 2.3. NAT, CGNAT, and Corporate Firewalls
- Direct P2P (STUN-only) succeeds for Full Cone, Restricted Cone, and Port-Restricted NATs, but **cannot** punch through dual Symmetric NATs or restrictive UDP-blocking corporate firewalls without a TURN relay.
- Because `iced.cloud` disables TURN relay by default and never activates it silently, users encountering NAT traversal failure receive a clear `P2P_UNAVAILABLE` explanation.

### 2.4. OS Detection for URL Shortener
- Server-side OS enforcement uses `Sec-CH-UA-Platform` (User-Agent Client Hints) combined with `User-Agent` parsing and consistency validation. Browser headers are client-supplied heuristics and can be spoofed by determined attackers; `iced.cloud` explicitly documents that OS restrictions are not hardware device attestation.
