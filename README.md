# iced.cloud

**Share a link that expires or send a file while both browsers are online.** Self-host the Rust API and SvelteKit client, or use [iced.cloud](https://iced.cloud/).

[![CI](https://github.com/pwn-all/iced.cloud/actions/workflows/ci.yml/badge.svg)](https://github.com/pwn-all/iced.cloud/actions/workflows/ci.yml)　[Releases](https://github.com/pwn-all/iced.cloud/releases) · [Install](#self-host) · [Benchmarks](docs/architecture/BENCHMARKS.md) · [Contributing](CONTRIBUTING.md)

## Sharing

**Expiring links** let you set a lifetime, cap opens, or restrict access by country or device. Keep the management link private. It lets you change a policy, view aggregate analytics, or delete the destination. [How link checks work](docs/threat-model/LINK_CHECKS.md)

**File rooms** send files and folders over WebRTC. Share the room link and PIN separately, compare the verification codes, then approve the receiver. Both browsers stay online. The service stores no file copies.

Direct connections are preferred. Hosted STUN/TURN fallback is **on by default**. A TURN relay can forward encrypted traffic. Turn fallback off in File Sharing Settings to exclude TURN. STUN may still see your public IP. [Connection modes](docs/architecture/BROWSER_COMPATIBILITY.md)

The browser combines SPAKE2, X25519 and ML-KEM-768 for the handshake and uses XChaCha20-Poly1305 for file encryption. The project has not undergone an independent cryptographic audit. [Protocol](docs/crypto-protocol/CRYPTO_PROTOCOL.md) · [Threat model](docs/threat-model/THREAT_MODEL.md) · [Security policy](SECURITY.md)

## Self-host

Point a domain at a Debian or Ubuntu server and open ports 80 and 443. Review the [installer](scripts/install.sh) before running it with administrator privileges.

```bash
curl -fsSLo install.sh https://raw.githubusercontent.com/pwn-all/iced.cloud/main/scripts/install.sh
sudo bash install.sh --mode docker
```

The installer sets up the API, web client, PostgreSQL, Valkey and automatic HTTPS. Configure a TURN service separately if you need relayed transfers.

[Native binaries and installer flags](docs/deployment/INSTALL.md) · [Operations](docs/deployment/DEPLOYMENT.md) · [High availability](docs/deployment/HIGH_AVAILABILITY.md)

For a standalone client, open [GitHub Pages](https://pwn-all.github.io/iced.cloud/) or serve the static ZIP from a [release](https://github.com/pwn-all/iced.cloud/releases/latest). Select your API under **Backend** in the footer and allow the frontend origin on that API.

## Transfer performance

[![500 MiB on the updated test build between two German hosts, timed from approval. Median throughput was 13.10 MiB/s direct, 13.79 via German TURN and 4.86 via US TURN.](docs/architecture/charts/routes.svg)](docs/architecture/BENCHMARKS.md)

All **20 transfers of 500 MiB** passed SHA-256 in a separate high-latency test with two concurrent pairs. The [test report](docs/architecture/BENCHMARKS.md) also covers six unsuccessful attempts in the German route study.

[Compare four services by route and latency](docs/architecture/TRANSFERS.md) · [Signaling capacity](docs/architecture/CAPACITY.md) · [Feature comparison](docs/COMPARISON.md)

## Reference

[Architecture](docs/architecture/ARCHITECTURE.md) · [Design decisions](docs/architecture/adr/) · [API](docs/api/API_SPECIFICATION.md) · [OpenAPI](docs/api/openapi.yaml) · [Data retention](docs/architecture/DATA_RETENTION.md)

Licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
