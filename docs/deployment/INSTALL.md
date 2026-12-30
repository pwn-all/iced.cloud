# Installation options

Deploy the complete production stack (**Rust API + Rust/WASM SvelteKit 3 Web + PostgreSQL 19 + Valkey 9 + Automatic Let's Encrypt HTTPS + Live Threat Feeds + GeoIP**) on any fresh Ubuntu / Debian server in a single command — with **automatic adaptive resource tuning** based on your server's CPU & RAM, and your choice of **Docker Compose** or **Native Linux Binaries** (either **official prebuilt releases** or **local compilation from source**).

## Docker with prebuilt images

```bash
curl -fsSL https://raw.githubusercontent.com/pwn-all/iced.cloud/main/scripts/install.sh | sudo bash
```

## Docker from source

```bash
curl -fsSL https://raw.githubusercontent.com/pwn-all/iced.cloud/main/scripts/install.sh | sudo bash -s -- --mode docker --build
```

## Native Linux binaries

Needs Ubuntu 24.04+ or Debian 12+ (Valkey, or Redis 6.2 and newer) and a server where nothing else uses Valkey, Redis or Caddy. The installer stops before it changes anything if it finds a store configuration or a Caddyfile that someone else wrote.

The release binary needs the glibc of a current distribution. If the server has an older one, as Debian 12 may, the installer says so and you need the [build from source](#native-build-from-source) or Docker.

```bash
curl -fsSL https://raw.githubusercontent.com/pwn-all/iced.cloud/main/scripts/install.sh | sudo bash -s -- --mode binary --version 1.3.2
```

## Native build from source

```bash
curl -fsSL https://raw.githubusercontent.com/pwn-all/iced.cloud/main/scripts/install.sh | sudo bash -s -- --mode binary --build
```

## Unattended installation

```bash
curl -fsSL https://raw.githubusercontent.com/pwn-all/iced.cloud/main/scripts/install.sh | sudo bash -s -- \
  --mode docker \
  --version 1.3.2 \
  --profile auto \
  --domain iced.example.com \
  --email admin@example.com \
  --maxmind-account-id YOUR_MAXMIND_ACCOUNT_ID \
  --maxmind-license-key YOUR_MAXMIND_LICENSE_KEY \
  --gsb-key YOUR_GOOGLE_SAFE_BROWSING_KEY \
  --vt-key YOUR_VIRUSTOTAL_KEY \
  --non-interactive
```

### Adaptive Resource Auto-Tuning (`--profile auto`)

`scripts/install.sh` inspects host `nproc` and `/proc/meminfo` automatically (preview anytime with `./scripts/install.sh --print-profile`), writes tuned limits to `.env` for `docker-compose.yml` / `systemd`, and applies high-concurrency kernel TCP/WSS sysctl defaults ([`infrastructure/sysctl/99-iced-wss.conf`](../../infrastructure/sysctl/99-iced-wss.conf)):

| Auto Profile | Host Hardware | `iced-api` RAM / CPU | `iced-web` RAM / Heap | PostgreSQL RAM / `shared_buffers` / Pool | Valkey `maxmemory` (`noeviction`) | `nofile` Limit |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **`small`** | `1–2 vCPU`, `≤ 2 GiB` | `768M` / `≤ 1.0` | `256M` / `192 MB` | `384M` / `128 MB` / `20` | `192mb` | `65,536` |
| **`medium`** | `2–4 vCPU`, `2–6 GiB` | `1536M` / `≤ 2.0` | `384M` / `256 MB` | `768M` / `256 MB` / `40` | `384mb` | `131,072` |
| **`large`** | `4–8 vCPU`, `6–16 GiB` | `3072M` / `≤ 4.0` | `512M` / `384 MB` | `1536M` / `512 MB` / `60` | `768mb` | `262,144` |
| **`xl`** | `8+ vCPU`, `> 16 GiB` | `20% RAM (4–8G)` | `768M` / `512 MB` | `15% RAM (2–4G)` / `100` | `2048mb` | `262,144` |

The installer reserves half of the smaller of the API and Caddy memory limits for relay queues and budgets 6 MiB per running pair. It sets `ICED_RELAY_MAX_PAIRS` to 21, 42 or 128 for small, medium or large, and caps the calculated value at 512. A transfer normally uses three pairs. A manual setting overrides automatic sizing.

### What `install.sh` automates out of the box

- **Docker or Native Binary:** Installs Docker Engine + Compose v2 (`--mode docker`) OR local PostgreSQL + Valkey + Node.js 26 + Caddy + `systemd` units that run without root rights (`--mode binary`).
- **Prebuilt or Local Build:** Pulls GHCR images / downloads GitHub Release binaries and checks them against the published `SHA256SUMS` by default (`--prebuilt`), or compiles everything locally from source (`--build`). The installer does not check signatures, see [below](#release-artifacts).
- **Hardened Secrets:** Atomically generates 5 independent 256-bit cryptographic secrets (`ICED_MASTER_KEK_HEX`, peppers, signing key, `ICED_ADMIN_SETUP_TOKEN`) plus PostgreSQL & Valkey passwords in `chmod 600 .env`.
- **Automatic Let's Encrypt HTTPS:** Caddy provisions and auto-renews TLS certificates on ports `80`/`443` (or defaults to `<ip>.sslip.io` when no domain is supplied).
- **Live Threat Feeds & GeoIP:** Downloads MaxMind GeoLite2-Country (if configured), Tor exit nodes, and 460,000+ phishing/malware domains, scheduling automatic refreshes via `/etc/cron.d/iced-cloud-feeds`.

### Running it again

A second run keeps the deployment mode, all secrets and every setting in `.env`, including keys the installer does not know. It replaces only the version, the resource limits and what you pass as an option or environment variable. The previous file stays next to it as `.env.previous`. If the installer cannot tell which `ICED_MASTER_KEK_HEX` is in use, it stops without changing anything, because existing links cannot be read with another key. With a new `--domain`, the web address, the passkey domain and the matching allowed origin follow; existing passkeys do not work on another domain.

In native mode the installer replaces `/etc/caddy/Caddyfile` only if nobody changed it, and keeps the old one as `Caddyfile.previous`. A file you changed by hand stays as it is on a rerun; with a new `--domain` the installer stops until you have changed the domain in that file yourself.

The command ends with an error if a requested release does not exist or if the site does not work. In the first case nothing that runs is touched. The site works if `/readyz` reports `ready`, the start page is the web client and the API refuses a link to an `.exe` file, all over HTTPS at the public address. Otherwise the services keep running, and the output names the failed check and shows their state.

### Updating

The installer brings the API and the web client of the requested release. It does not touch the other files in the installation directory, such as `docker-compose.yml`, the Caddyfile and the update scripts, because you may have changed them. It warns if they are not from that release. Update them first, then run the installer:

```bash
cd /opt/iced-cloud
VERSION=1.3.2
sudo git fetch --depth 1 origin tag "v${VERSION}"
sudo git checkout "v${VERSION}"
sudo ./scripts/install.sh --version "${VERSION}"
sudo docker compose restart caddy # Docker only: a running Caddy does not notice a new Caddyfile
```

`.env` and the data stay. `git checkout` keeps files you changed and stops if the release changed the same file. In that case put your changes aside and apply them again afterwards:

```bash
sudo git diff | sudo tee /root/iced-changes.patch
sudo git checkout -- .
sudo git checkout "v${VERSION}"
sudo git apply --3way /root/iced-changes.patch
```

With an older `docker-compose.yml`, new settings have no effect. An example is `ICED_DOCKER_IPV6`: without it, all IPv6 visitors share one address and its limits.

<details>
<summary><strong>All Installer Options</strong></summary>

| Flag | Environment Variable | Description |
| :--- | :--- | :--- |
| `--mode <docker\|binary>` | `ICED_DEPLOY_MODE` | Deployment mode: `docker` (default) or native `binary` + systemd |
| `--prebuilt` | — | Use official GHCR images or SHA-256-verified GitHub Release binaries (default) |
| `--build` | — | Compile Docker images or native Rust/WASM/Web binaries locally from source |
| `--profile <auto\|small\|medium\|large\|xl>` | `ICED_RESOURCE_PROFILE` | Adaptive hardware resource profile (default: `auto`) |
| `--print-profile` | — | Dry-run: print detected hardware & adaptive limits and exit |
| `--version <VER>` | `ICED_VERSION` | Release tag/version (default: `1.3.2`, e.g. `v1.3.2` or `latest`) |
| `--domain <DOMAIN>` | `ICED_DOMAIN` | Public domain for Automatic Let's Encrypt HTTPS |
| `--email <EMAIL>` | `ACME_EMAIL` | Optional contact address. Stored in `.env`, not sent to Let's Encrypt |
| `--maxmind-account-id <ID>` | `MAXMIND_ACCOUNT_ID` | Optional MaxMind Account ID (`GeoLite2-Country.mmdb`) |
| `--maxmind-license-key <KEY>` | `MAXMIND_LICENSE_KEY` | Optional MaxMind License Key |
| `--gsb-key <KEY>` | `ICED_GOOGLE_SAFE_BROWSING_KEY` | Optional Google Safe Browsing v4 key (domain-only lookup) |
| `--vt-key <KEY>` | `ICED_VIRUSTOTAL_API_KEY` | Optional VirusTotal v3 key (domain-only lookup + `creation_date`) |
| `--dir <PATH>` | `ICED_INSTALL_DIR` | Installation path (default: the checkout it runs in, or `/opt/iced-cloud`) |
| `--enable-registration` | `ICED_REGISTRATION_ENABLED=true` | Enable optional WebAuthn/Passkey accounts |
| `--non-interactive` | — | Run unattended without TTY prompts |
| `--skip-cron` | — | Skip installing `/etc/cron.d/iced-cloud-feeds` |
| `--skip-sysctl` | — | Skip writing `/etc/sysctl.d/99-iced-wss.conf` |

</details>

[Deployment and operations](DEPLOYMENT.md) · [High availability](HIGH_AVAILABILITY.md)

## Release artifacts

Use the matching version from [GitHub Releases](https://github.com/pwn-all/iced.cloud/releases). Each release includes Linux x86-64 API binaries, the Node.js web bundle, a standalone static client ZIP, an SPDX software bill of materials, Docker Compose and the installer.

Download the six files and the accompanying `SHA256SUMS` into one folder. On Linux, run the following command there.

```bash
sha256sum --check SHA256SUMS
```

Checksums verify the local files against the manifest. The [release workflow](../../.github/workflows/release.yml) also signs the API and web container images using Cosign and generates GitHub build provenance attestations. The installer does not verify either. To check an image yourself before starting it, use the [GitHub CLI](https://cli.github.com):

```bash
gh attestation verify oci://ghcr.io/pwn-all/iced.cloud/api:1.3.2 --repo pwn-all/iced.cloud
```

The standalone frontend can connect to a different API deployment of the same version. Select **Backend** in the footer and configure `ICED_ALLOWED_ORIGINS` on that deployment to include the frontend origin.

Session cookies are `SameSite=Strict`, so browsers send them only if both share one registrable domain, for example `app.example.com` and `api.example.com`. From any other site the frontend can create and open links and share files, but managing links, accounts and the admin panel do not work.
