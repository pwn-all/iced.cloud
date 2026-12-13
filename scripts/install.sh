#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# iced.cloud — One-Click Production Installer (Docker Compose + Automatic HTTPS)
# Repository: https://github.com/pwn-all/iced.cloud
#
# Supports both interactive prompts and non-interactive CLI flags / env vars:
#   curl -fsSL https://raw.githubusercontent.com/pwn-all/iced.cloud/main/scripts/install.sh | sudo bash
#   ./scripts/install.sh --domain iced.example.com --email admin@example.com \
#     --maxmind-account-id 123456 --maxmind-license-key xxxxx \
#     --gsb-key AIza... --vt-key ...
# ==============================================================================

REPO_URL="${ICED_REPO_URL:-https://github.com/pwn-all/iced.cloud.git}"
INSTALL_DIR="${ICED_INSTALL_DIR:-/opt/iced-cloud}"
DOMAIN="${ICED_DOMAIN:-}"
ACME_EMAIL="${ACME_EMAIL:-}"
MAXMIND_ACCOUNT_ID="${MAXMIND_ACCOUNT_ID:-}"
MAXMIND_LICENSE_KEY="${MAXMIND_LICENSE_KEY:-}"
GSB_KEY="${ICED_GOOGLE_SAFE_BROWSING_KEY:-}"
VT_KEY="${ICED_VIRUSTOTAL_API_KEY:-}"
ENABLE_REGISTRATION="${ICED_REGISTRATION_ENABLED:-false}"
NON_INTERACTIVE=0
SKIP_CRON=0

# Colors
BLUE='\033[1;34m'
CYAN='\033[1;36m'
GREEN='\033[1;32m'
YELLOW='\033[1;33m'
RED='\033[1;31m'
NC='\033[0m'

log()  { echo -e "${CYAN}[iced.cloud]${NC} $*"; }
ok()   { echo -e "${GREEN}[ok]${NC} $*"; }
warn() { echo -e "${YELLOW}[warn]${NC} $*" >&2; }
err()  { echo -e "${RED}[error]${NC} $*" >&2; exit 1; }

usage() {
  cat <<'EOF'
iced.cloud One-Click Installer

Usage:
  ./scripts/install.sh [OPTIONS]

Options:
  --domain <DOMAIN>                Public domain for Automatic Let's Encrypt TLS (e.g. iced.example.com)
  --email <EMAIL>                  Email for Let's Encrypt ACME registration (optional)
  --maxmind-account-id <ID>        MaxMind Account ID for GeoLite2-Country.mmdb (optional)
  --maxmind-license-key <KEY>      MaxMind License Key for GeoLite2-Country.mmdb (optional)
  --gsb-key <KEY>                  Google Safe Browsing v4 API key (optional, domain-only)
  --vt-key <KEY>                   VirusTotal v3 API key (optional, domain-only)
  --dir <PATH>                     Install directory (default: /opt/iced-cloud or current repo)
  --enable-registration            Enable optional Passkey account registration
  --non-interactive                Do not prompt; use flags/env/defaults
  --skip-cron                      Skip installing cron jobs for feed/GeoIP auto-updates
  -h, --help                       Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain) DOMAIN="$2"; shift 2 ;;
    --email) ACME_EMAIL="$2"; shift 2 ;;
    --maxmind-account-id) MAXMIND_ACCOUNT_ID="$2"; shift 2 ;;
    --maxmind-license-key) MAXMIND_LICENSE_KEY="$2"; shift 2 ;;
    --gsb-key) GSB_KEY="$2"; shift 2 ;;
    --vt-key) VT_KEY="$2"; shift 2 ;;
    --dir) INSTALL_DIR="$2"; shift 2 ;;
    --enable-registration) ENABLE_REGISTRATION="true"; shift ;;
    --non-interactive) NON_INTERACTIVE=1; shift ;;
    --skip-cron) SKIP_CRON=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) err "Unknown option: $1 (use --help)" ;;
  esac
done

echo -e "${BLUE}"
cat <<'BANNER'
   _               _      _                 _
  (_) ___ ___   __| | ___| | ___  _   _  __| |
  | |/ __/ _ \ / _` |/ __| |/ _ \| | | |/ _` |
  | | (_|  __/| (_| | (__| | (_) | |_| | (_| |
  |_|\___\___| \__,_|\___|_|\___/ \__,_|\__,_|
           Freeze. Share. Disappear.
BANNER
echo -e "${NC}"

if [[ "${EUID}" -ne 0 ]]; then
  err "Please run as root (e.g. sudo ./scripts/install.sh)."
fi

# Detect if we are already running inside an iced.cloud git checkout
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd || true)"
if [[ -f "./docker-compose.yml" && -f "./Cargo.toml" && -d "./crates" ]]; then
  INSTALL_DIR="$(pwd)"
elif [[ -n "${SCRIPT_DIR}" && -f "${SCRIPT_DIR}/../docker-compose.yml" && -f "${SCRIPT_DIR}/../Cargo.toml" ]]; then
  INSTALL_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
fi

# 1. Ensure prerequisites (curl, openssl, git, docker, docker compose v2)
ensure_packages() {
  local missing=()
  for bin in curl openssl git tar; do
    command -v "${bin}" >/dev/null 2>&1 || missing+=("${bin}")
  done
  if [[ ${#missing[@]} -gt 0 ]]; then
    log "Installing base utilities: ${missing[*]}"
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ca-certificates "${missing[@]}"
  fi

  if ! command -v docker >/dev/null 2>&1; then
    log "Docker not found — installing official Docker Engine..."
    curl -fsSL https://get.docker.com | sh
    systemctl enable --now docker
  fi

  if ! docker compose version >/dev/null 2>&1; then
    log "Installing docker-compose-plugin..."
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq docker-compose-plugin
  fi
  ok "Docker & Docker Compose ready ($(docker compose version --short 2>/dev/null || docker compose version))"
}

ensure_packages

# 2. Clone repository if not already in a checkout
if [[ ! -f "${INSTALL_DIR}/docker-compose.yml" ]]; then
  log "Cloning iced.cloud into ${INSTALL_DIR}..."
  git clone --depth 1 "${REPO_URL}" "${INSTALL_DIR}"
fi
cd "${INSTALL_DIR}"
ok "Working directory: ${INSTALL_DIR}"

# 3. Interactive prompts (only when stdin is a TTY and --non-interactive is not set)
is_tty() {
  [[ "${NON_INTERACTIVE}" -eq 0 && -t 0 ]]
}

if [[ -z "${DOMAIN}" ]]; then
  PUBLIC_IP="$(curl -fsS --max-time 5 https://api.ipify.org 2>/dev/null || curl -fsS --max-time 5 https://ifconfig.me 2>/dev/null || true)"
  DEFAULT_DOMAIN="localhost"
  if [[ -n "${PUBLIC_IP}" && "${PUBLIC_IP}" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    DEFAULT_DOMAIN="${PUBLIC_IP//./-}.sslip.io"
  fi
  if is_tty; then
    read -r -p "Public domain for Let's Encrypt HTTPS [${DEFAULT_DOMAIN}]: " input_domain
    DOMAIN="${input_domain:-${DEFAULT_DOMAIN}}"
  else
    DOMAIN="${DEFAULT_DOMAIN}"
  fi
fi

if [[ -z "${ACME_EMAIL}" && "${DOMAIN}" != "localhost" ]]; then
  if is_tty; then
    read -r -p "Let's Encrypt contact email (optional, press Enter to skip): " input_email
    ACME_EMAIL="${input_email:-}"
  fi
fi

if [[ -z "${MAXMIND_ACCOUNT_ID}" && -z "${MAXMIND_LICENSE_KEY}" ]] && is_tty; then
  echo ""
  log "MaxMind GeoLite2 (optional — enables country-level GeoIP link policies)"
  read -r -p "MaxMind Account ID (press Enter to skip): " input_mm_id
  if [[ -n "${input_mm_id}" ]]; then
    MAXMIND_ACCOUNT_ID="${input_mm_id}"
    read -r -s -p "MaxMind License Key: " input_mm_key
    echo ""
    MAXMIND_LICENSE_KEY="${input_mm_key}"
  fi
fi

if [[ -z "${GSB_KEY}" ]] && is_tty; then
  read -r -s -p "Google Safe Browsing v4 API key (optional, Enter to skip): " input_gsb
  echo ""
  GSB_KEY="${input_gsb}"
fi

if [[ -z "${VT_KEY}" ]] && is_tty; then
  read -r -s -p "VirusTotal v3 API key (optional, Enter to skip): " input_vt
  echo ""
  VT_KEY="${input_vt}"
fi

# 4. Generate strong cryptographic keys & write `.env` (preserving existing keys on re-run)
if [[ -f "${INSTALL_DIR}/.env" ]]; then
  warn "Existing ${INSTALL_DIR}/.env found — preserving existing cryptographic keys and updating settings."
  # shellcheck disable=SC1091
  source "${INSTALL_DIR}/.env" || true
fi

rand_hex32() { openssl rand -hex 32; }
rand_pass()  { openssl rand -base64 32 | tr -dc 'A-Za-z0-9' | head -c 32; }

POSTGRES_PASSWORD="${POSTGRES_PASSWORD:-$(rand_pass)}"
VALKEY_PASSWORD="${VALKEY_PASSWORD:-$(rand_pass)}"
ICED_MASTER_KEK_HEX="${ICED_MASTER_KEK_HEX:-$(rand_hex32)}"
ICED_ADMIN_VERIFIER_PEPPER_HEX="${ICED_ADMIN_VERIFIER_PEPPER_HEX:-$(rand_hex32)}"
ICED_RATE_LIMIT_PEPPER_HEX="${ICED_RATE_LIMIT_PEPPER_HEX:-$(rand_hex32)}"
ICED_TOKEN_SIGNING_KEY_HEX="${ICED_TOKEN_SIGNING_KEY_HEX:-$(rand_hex32)}"

PUBLIC_BASE_URL="https://${DOMAIN}"
COOKIE_SECURE="true"
ENV_MODE="production"
if [[ "${DOMAIN}" == "localhost" || "${DOMAIN}" == "127.0.0.1" ]]; then
  PUBLIC_BASE_URL="https://localhost"
fi

cat > "${INSTALL_DIR}/.env" <<EOF
# Generated by iced.cloud install.sh on $(date -u +%Y-%m-%dT%H:%M:%SZ)
ICED_DOMAIN=${DOMAIN}
ACME_EMAIL=${ACME_EMAIL}

ICED_ENV=${ENV_MODE}
ICED_BIND_ADDR=0.0.0.0:8080
ICED_PUBLIC_BASE_URL=${PUBLIC_BASE_URL}
ICED_ALLOWED_ORIGINS=${PUBLIC_BASE_URL}

POSTGRES_PASSWORD=${POSTGRES_PASSWORD}
DATABASE_URL=postgres://iced:${POSTGRES_PASSWORD}@postgres:5432/iced_cloud

VALKEY_PASSWORD=${VALKEY_PASSWORD}
VALKEY_URL=redis://:${VALKEY_PASSWORD}@valkey:6379

ICED_MASTER_KEK_HEX=${ICED_MASTER_KEK_HEX}
ICED_KEK_VERSION=1
ICED_ADMIN_VERIFIER_PEPPER_HEX=${ICED_ADMIN_VERIFIER_PEPPER_HEX}
ICED_RATE_LIMIT_PEPPER_HEX=${ICED_RATE_LIMIT_PEPPER_HEX}
ICED_TOKEN_SIGNING_KEY_HEX=${ICED_TOKEN_SIGNING_KEY_HEX}

ICED_TRUSTED_PROXIES=127.0.0.1/32,::1/128,172.16.0.0/12,10.0.0.0/8,192.168.0.0/16
ICED_COOKIE_SECURE=${COOKIE_SECURE}
ICED_POW_DIFFICULTY=16

ICED_GEOIP_COUNTRY_DB=/var/lib/iced/geoip/GeoLite2-Country.mmdb
ICED_GEOIP_ANONYMOUS_DB=/var/lib/iced/geoip/GeoIP2-Anonymous-IP.mmdb
ICED_TOR_EXIT_LIST_PATH=/var/lib/iced/geoip/tor-exit-nodes.txt
ICED_REPUTATION_FEED_DIR=/var/lib/iced/reputation

ICED_GOOGLE_SAFE_BROWSING_KEY=${GSB_KEY}
ICED_VIRUSTOTAL_API_KEY=${VT_KEY}
ICED_VT_RATE_PER_MIN=4
ICED_VT_RATE_PER_DAY=500

ICED_DOMAIN_MIN_AGE_DAYS=30
ICED_DOMAIN_CACHE_TTL_HOURS=24
ICED_DOMAIN_CACHE_RETENTION_DAYS=30
ICED_RDAP_ENABLED=true

ICED_REDIRECT_UNROLL_ENABLED=true
ICED_REDIRECT_UNROLL_MAX_HOPS=5

ICED_STUN_SERVERS=stun:stun.l.google.com:19302
ICED_MAX_ROOM_LIFETIME_SECS=86400
ICED_ROOM_HOST_RECONNECT_SECS=120

ICED_REGISTRATION_ENABLED=${ENABLE_REGISTRATION}
ICED_WEBAUTHN_RP_ID=${DOMAIN}
ICED_WEBAUTHN_RP_ORIGIN=${PUBLIC_BASE_URL}

RUST_LOG=info,iced_api=info
EOF
chmod 600 "${INSTALL_DIR}/.env"
ok "Wrote hardened ${INSTALL_DIR}/.env (chmod 600)"

# 5. Populate GeoIP (MaxMind + Tor) and Local Threat-Intelligence Feeds
mkdir -p "${INSTALL_DIR}/data/geoip" "${INSTALL_DIR}/data/reputation"

if [[ -n "${MAXMIND_ACCOUNT_ID}" && -n "${MAXMIND_LICENSE_KEY}" ]]; then
  cat > "${INSTALL_DIR}/.maxmind.env" <<EOF
MAXMIND_ACCOUNT_ID=${MAXMIND_ACCOUNT_ID}
MAXMIND_LICENSE_KEY=${MAXMIND_LICENSE_KEY}
EOF
  chmod 600 "${INSTALL_DIR}/.maxmind.env"
fi

log "Downloading Tor exit list & MaxMind GeoIP (if configured)..."
ICED_MAXMIND_ENV_FILE="${INSTALL_DIR}/.maxmind.env" \
  bash "${INSTALL_DIR}/scripts/update-geoip.sh" "${INSTALL_DIR}/data/geoip"

log "Downloading local anti-phishing & anti-malware threat feeds..."
ICED_REPUTATION_FEED_DIR="${INSTALL_DIR}/data/reputation" \
  bash "${INSTALL_DIR}/infrastructure/reputation/update-feeds.sh"

# 6. Install automatic refresh cron jobs (threat feeds every 30m, Tor/GeoIP daily)
if [[ "${SKIP_CRON}" -eq 0 && -d /etc/cron.d ]]; then
  cat > /etc/cron.d/iced-cloud-feeds <<EOF
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin
*/30 * * * * root ICED_REPUTATION_FEED_DIR=${INSTALL_DIR}/data/reputation ${INSTALL_DIR}/infrastructure/reputation/update-feeds.sh >/var/log/iced-feeds.log 2>&1
15 3 * * * root ICED_MAXMIND_ENV_FILE=${INSTALL_DIR}/.maxmind.env ${INSTALL_DIR}/scripts/update-geoip.sh ${INSTALL_DIR}/data/geoip >/var/log/iced-geoip.log 2>&1
EOF
  chmod 644 /etc/cron.d/iced-cloud-feeds
  ok "Installed automatic threat-feed & GeoIP refresh schedule (/etc/cron.d/iced-cloud-feeds)"
fi

# 7. Build & start Docker Compose stack (Caddy automatically provisions Let's Encrypt TLS!)
log "Building and starting iced.cloud containers (first build compiles Rust + WASM + SvelteKit)..."
docker compose up -d --build

# 8. Wait for readiness and run smoke tests
log "Waiting for services and TLS certificate provisioning on ${PUBLIC_BASE_URL}..."
READY=0
for i in $(seq 1 45); do
  if curl -fsS --max-time 5 "${PUBLIC_BASE_URL}/readyz" >/tmp/iced-readyz.json 2>/dev/null; then
    READY=1
    break
  fi
  sleep 2
done

if [[ "${READY}" -eq 1 ]]; then
  ok "iced.cloud is LIVE with valid HTTPS at ${PUBLIC_BASE_URL}!"
  echo "    /readyz: $(cat /tmp/iced-readyz.json)"
  rm -f /tmp/iced-readyz.json

  # Smoke test: verify malicious .exe URL is blocked on preview
  smoke_code="$(curl -s -o /dev/null -w '%{http_code}' -X POST "${PUBLIC_BASE_URL}/api/v1/links/preview" \
    -H 'Content-Type: application/json' \
    -H "Origin: ${PUBLIC_BASE_URL}" \
    -d '{"url":"https://example.org/payload.exe"}' || true)"
  if [[ "${smoke_code}" == "403" ]]; then
    ok "Anti-malware smoke test passed (.exe blocked with HTTP 403)"
  else
    warn "Anti-malware smoke test returned HTTP ${smoke_code} (check logs: docker compose logs api)"
  fi
else
  warn "HTTPS readiness check timed out on ${PUBLIC_BASE_URL}/readyz."
  warn "Ensure DNS A/AAAA for ${DOMAIN} points to this server and ports 80/443 are open."
  docker compose ps
fi

echo ""
echo -e "${GREEN}==================================================================${NC}"
echo -e "  ${BLUE}iced.cloud${NC} deployed at: ${GREEN}${PUBLIC_BASE_URL}${NC}"
echo -e "  Install directory:       ${INSTALL_DIR}"
echo -e "  View logs:               cd ${INSTALL_DIR} && docker compose logs -f"
echo -e "  Update feeds manually:   ICED_REPUTATION_FEED_DIR=${INSTALL_DIR}/data/reputation ${INSTALL_DIR}/infrastructure/reputation/update-feeds.sh"
echo -e "${GREEN}==================================================================${NC}"
