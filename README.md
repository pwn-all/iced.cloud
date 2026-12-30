<div align="center">

<h1>❄️ iced.cloud</h1>

<h3><em>Freeze. Share. Disappear.</em></h3>

<p>
  <strong>Privacy-first ephemeral URL shortener &amp; post-quantum P2P file transfer platform</strong><br />
  Built with Rust, WebAssembly, SvelteKit, PostgreSQL, Valkey, and automatic HTTPS.
</p>

<p>
  <a href="https://github.com/pwn-all/iced.cloud/actions/workflows/ci.yml">
    <img src="https://img.shields.io/github/actions/workflow/status/pwn-all/iced.cloud/ci.yml?branch=main&style=flat-square&label=CI&logo=githubactions&logoColor=white" alt="CI Status" />
  </a>
  <img src="https://img.shields.io/badge/Rust-1.100%2B-orange?style=flat-square&logo=rust&logoColor=white" alt="Rust 1.100+" />
  <img src="https://img.shields.io/badge/Crypto-X25519%20%2B%20ML--KEM--768-0ea5e9?style=flat-square" alt="Hybrid Post-Quantum" />
  <img src="https://img.shields.io/badge/Frontend-SvelteKit%20%2B%20WASM-ff3e00?style=flat-square&logo=svelte&logoColor=white" alt="SvelteKit + WASM" />
  <img src="https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-22c55e?style=flat-square" alt="License" />
</p>

<p>
  <a href="https://iced.cloud/"><strong>Open&nbsp;iced.cloud</strong></a> ·
  <a href="#self-host">Install</a> ·
  <a href="https://github.com/pwn-all/iced.cloud/releases">Releases</a> ·
  <a href="docs/architecture/ARCHITECTURE.md">Architecture</a> ·
  <a href="#reference">Docs</a> ·
  <a href="CONTRIBUTING.md">Contributing</a>
  <br />
  <a href="docs/architecture/BENCHMARKS.md"><strong>Benchmarks</strong></a> ·
  <a href="docs/architecture/BENCHMARKS.md#500-mib-file-transfers">500&nbsp;MiB&nbsp;transfers</a> ·
  <a href="docs/architecture/TRANSFERS.md">Compare&nbsp;services</a> ·
  <a href="docs/architecture/CAPACITY.md">Load&nbsp;tests</a>
</p>

</div>

---

## Sharing

**🔗 Expiring links** let you set a lifetime, cap opens, or restrict access by country or device. Keep the management link private. It lets you change a policy, view aggregate analytics, or delete the destination. [How link checks work](docs/threat-model/LINK_CHECKS.md)

**🧊 File rooms** send files and folders over WebRTC. Share the room link and PIN separately, compare the verification codes, then approve the receiver. Both browsers stay online. The service stores no file copies.

Direct connections are used on local and nearby paths. Hosted relays are **on by default**. A transfer runs either completely over WebRTC (direct or TURN) or completely over the API's WebSocket relay (shown as **Secure Relay · WebSocket**), which takes long routes and transfers for which no direct connection is ready in time. The relay forwards end-to-end encrypted frames as a single stream without storing them and sees only client addresses, timing, and total volume, not file names, contents, or the number of files. Turn relays off in File Sharing Settings, or choose your own TURN server, to exclude both. STUN may still see your public IP. [Connection modes](docs/architecture/BROWSER_COMPATIBILITY.md)

The browser combines SPAKE2, X25519 and ML-KEM-768 for the handshake and uses XChaCha20-Poly1305 for file encryption. The project has not undergone an independent cryptographic audit. [Protocol](docs/crypto-protocol/CRYPTO_PROTOCOL.md) · [Threat model](docs/threat-model/THREAT_MODEL.md) · [Security policy](SECURITY.md)

## Self-host

Point a domain at a Debian or Ubuntu server and open ports 80 and 443. Review the [installer](scripts/install.sh) before running it with administrator privileges.

```bash
curl -fsSLo install.sh https://raw.githubusercontent.com/pwn-all/iced.cloud/main/scripts/install.sh
sudo bash install.sh --mode docker
```

The installer sets up the API, web client, PostgreSQL, Valkey and automatic HTTPS, with STUN only. The API includes the WebSocket relay for long routes and networks without UDP, so transfers work there without TURN. Add a TURN service separately if you want relayed WebRTC connections as well.

[Native binaries and installer flags](docs/deployment/INSTALL.md) · [Operations](docs/deployment/DEPLOYMENT.md) · [High availability](docs/deployment/HIGH_AVAILABILITY.md)

For a standalone client, open [GitHub Pages](https://pwn-all.github.io/iced.cloud/) or serve the static ZIP from a [release](https://github.com/pwn-all/iced.cloud/releases/latest). Select your API under **Backend** in the footer and allow the frontend origin on that API. Accounts and link management work only if client and API share a site, because browsers do not send their cookies otherwise.

## Transfer performance

[![500 MiB on the updated test build between two German hosts, timed from approval. Median throughput was 13.10 MiB/s direct, 13.79 via German TURN and 4.86 via US TURN.](docs/architecture/charts/routes.svg)](docs/architecture/BENCHMARKS.md)

All **20 transfers of 500 MiB** passed SHA-256 in a separate high-latency test with two concurrent pairs. The [test report](docs/architecture/BENCHMARKS.md) also covers six unsuccessful attempts in the German route study.

Through a copy of the service in Germany (headless Chromium on servers, click on Send to saved file, median of three runs), the WebSocket relay delivered 200 KB in **0.18 s** (Germany to US) to **0.57 s** (Brazil to Germany), 10 MB in **0.52 to 2.25 s**, and 64 MB in **1.55 s** (Germany to US, 35 s in version 1.2.0) to **4.34 s** (US to India; India to Brazil took **3.75 s**, compared with 34 s and two of three runs failing in 1.2.0). Twenty photos (87 MiB) from India to Brazil took **6.3 s** (15.5 s in 1.2.0). After an outage of 8 to 30 s, data flowed again within 1.6 to 2.2 s, and within 1.75 s after an API restart. [Rate control and relay study](docs/architecture/P2P-RATE.md)

[Direct P2P comparison](docs/architecture/P2P.md) · [Sharing services](docs/architecture/TRANSFERS.md) · [Signaling capacity](docs/architecture/CAPACITY.md) · [Feature comparison](docs/COMPARISON.md)

## Reference

[Architecture](docs/architecture/ARCHITECTURE.md) · [Design decisions](docs/architecture/adr/) · [API](docs/api/API_SPECIFICATION.md) · [OpenAPI](docs/api/openapi.yaml) · [Data retention](docs/architecture/DATA_RETENTION.md)

Licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
