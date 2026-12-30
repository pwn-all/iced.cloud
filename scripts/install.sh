#!/usr/bin/env bash
set -euo pipefail
umask 022 # The services do not run as root and must be able to read what is installed here

# ==============================================================================
# iced.cloud — One-Click Adaptive Production Installer
# Repository: https://github.com/pwn-all/iced.cloud
#
# Supports:
#   - Docker Compose deployment (--mode docker, default):
#       * Zero-compile prebuilt GHCR images (default / --prebuilt)
#       * Local Docker source build (--build)
#   - Native Linux Binary + systemd deployment (--mode binary):
#       * Zero-compile SHA-256-verified GitHub Release binaries (default / --prebuilt)
#       * Local Rust + WASM + SvelteKit compilation from source (--build)
#   - Automatic adaptive CPU / RAM / PostgreSQL / Valkey / FD / sysctl resource tuning
#     based on detected host hardware (--profile auto|small|medium|large|xl)
#
# Examples:
#   # 1-Click Docker (prebuilt images + adaptive hardware auto-tuning):
#   curl -fsSL https://raw.githubusercontent.com/pwn-all/iced.cloud/main/scripts/install.sh | sudo bash
#
#   # 1-Click Docker (build from source locally):
#   curl -fsSL https://raw.githubusercontent.com/pwn-all/iced.cloud/main/scripts/install.sh | sudo bash -s -- --mode docker --build
#
#   # 1-Click Native Binary (use official SHA-256-verified release binaries):
#   curl -fsSL https://raw.githubusercontent.com/pwn-all/iced.cloud/main/scripts/install.sh | sudo bash -s -- --mode binary --version 1.3.2
#
#   # 1-Click Native Binary (compile Rust + WASM + Web locally from source):
#   curl -fsSL https://raw.githubusercontent.com/pwn-all/iced.cloud/main/scripts/install.sh | sudo bash -s -- --mode binary --build
# ==============================================================================

REPO_SLUG="${ICED_REPO_SLUG:-pwn-all/iced.cloud}"
REPO_URL="${ICED_REPO_URL:-https://github.com/${REPO_SLUG}.git}"
INSTALL_DIR="${ICED_INSTALL_DIR:-}" # Empty: the current checkout, or /opt/iced-cloud
ICED_VERSION="${ICED_VERSION:-1.3.2}"
DEPLOY_MODE="${ICED_DEPLOY_MODE:-}" # docker | binary
FORCE_BUILD=0
SOURCE="official prebuilt"
RESOURCE_PROFILE="${ICED_RESOURCE_PROFILE:-auto}" # auto | small | medium | large | xl
PRINT_PROFILE_ONLY=0
DOMAIN="${ICED_DOMAIN:-}"
ACME_EMAIL="${ACME_EMAIL:-}"
MAXMIND_ACCOUNT_ID="${MAXMIND_ACCOUNT_ID:-}"
MAXMIND_LICENSE_KEY="${MAXMIND_LICENSE_KEY:-}"
GSB_KEY="${ICED_GOOGLE_SAFE_BROWSING_KEY:-}"
VT_KEY="${ICED_VIRUSTOTAL_API_KEY:-}"
ENABLE_REGISTRATION="${ICED_REGISTRATION_ENABLED:-}"
NON_INTERACTIVE=0
SKIP_CRON=0
SKIP_SYSCTL=0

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
iced.cloud One-Click Adaptive Production Installer

Usage:
  ./scripts/install.sh [OPTIONS]

Deployment & Build Modes:
  --mode <docker|binary>           Deployment mode (default: docker)
                                     docker = Docker Compose (PG 19 + Valkey 9 + API + Web + Caddy HTTPS)
                                     binary = Native systemd services + Caddy HTTPS (PG + Valkey + Node 26)
  --prebuilt                       Use official prebuilt GHCR images or GitHub Release binaries (default)
  --build                          Compile locally from source instead of pulling prebuilt images/binaries
  --version <VER>                  Release version tag (default: 1.3.2; accepts 1.3.2, v1.3.2, or latest)

Adaptive Resource Auto-Tuning:
  --profile <auto|small|medium|large|xl>
                                   Hardware resource profile (default: auto — detects host CPUs & RAM)
  --print-profile                  Print detected adaptive resource settings and exit (dry-run)
  --skip-sysctl                    Skip writing /etc/sysctl.d/99-iced-wss.conf kernel tuning

Domain & Optional Threat/GeoIP Keys:
  --domain <DOMAIN>                Public domain for Automatic Let's Encrypt TLS (e.g. iced.example.com)
  --email <EMAIL>                  Contact address, only stored in .env (optional)
  --maxmind-account-id <ID>        MaxMind Account ID for GeoLite2-Country.mmdb (optional)
  --maxmind-license-key <KEY>      MaxMind License Key for GeoLite2-Country.mmdb (optional)
  --gsb-key <KEY>                  Google Safe Browsing v4 API key (optional, domain-only)
  --vt-key <KEY>                   VirusTotal v3 API key (optional, domain-only)
  --dir <PATH>                     Install directory (default: /opt/iced-cloud or current checkout)
  --enable-registration            Enable optional Passkey account registration
  --non-interactive                Do not prompt; use flags/env/defaults
  --skip-cron                      Skip installing cron jobs for feed/GeoIP auto-updates
  -h, --help                       Show this help message

Running it again keeps the secrets and every setting of an existing .env, except for the version,
the resource limits and what you pass on the command line. The old file stays as .env.previous.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode) DEPLOY_MODE="$2"; shift 2 ;;
    --prebuilt) FORCE_BUILD=0; shift ;;
    --build) FORCE_BUILD=1; shift ;;
    --profile) RESOURCE_PROFILE="$2"; shift 2 ;;
    --print-profile) PRINT_PROFILE_ONLY=1; shift ;;
    --skip-sysctl) SKIP_SYSCTL=1; shift ;;
    --domain) DOMAIN="$2"; shift 2 ;;
    --email) ACME_EMAIL="$2"; shift 2 ;;
    --maxmind-account-id) MAXMIND_ACCOUNT_ID="$2"; shift 2 ;;
    --maxmind-license-key) MAXMIND_LICENSE_KEY="$2"; shift 2 ;;
    --gsb-key) GSB_KEY="$2"; shift 2 ;;
    --vt-key) VT_KEY="$2"; shift 2 ;;
    --dir) INSTALL_DIR="$2"; shift 2 ;;
    --version) ICED_VERSION="$2"; shift 2 ;;
    --enable-registration) ENABLE_REGISTRATION="true"; shift ;;
    --non-interactive) NON_INTERACTIVE=1; shift ;;
    --skip-cron) SKIP_CRON=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) err "Unknown option: $1 (use --help)" ;;
  esac
done

# A directory the operator names wins over the checkout this script runs in
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd || true)"
if [[ -n "${INSTALL_DIR}" ]]; then
  INSTALL_DIR="$(realpath -ms -- "${INSTALL_DIR}")"
elif [[ -f "./docker-compose.yml" && -f "./Cargo.toml" && -d "./crates" ]]; then
  INSTALL_DIR="$(pwd)"
elif [[ -n "${SCRIPT_DIR}" && -f "${SCRIPT_DIR}/../docker-compose.yml" && -f "${SCRIPT_DIR}/../Cargo.toml" ]]; then
  INSTALL_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
else
  INSTALL_DIR="/opt/iced-cloud"
fi

WORK_TMP="$(mktemp -d)"
trap 'rm -rf "${WORK_TMP}" "${INSTALL_DIR}/.new-release"' EXIT

# Settings of an earlier run, read as text: .env is not a shell script, and nothing in it may run as
# root. The copy has no indentation, no `export` and no CR, which other readers of .env accept.
ENV_FILE="${INSTALL_DIR}/.env"
OLD_ENV="${WORK_TMP}/old.env"
if [[ -r "${ENV_FILE}" ]]; then
  sed -E 's/\r$//; s/^[[:space:]]*(export[[:space:]]+)?([A-Za-z_][A-Za-z0-9_]*)=/\2=/' "${ENV_FILE}" > "${OLD_ENV}"
else
  : > "${OLD_ENV}"
fi

old_values() { # Every value of a key, without quotes and trailing comments
  sed -n "s/^$1=//p" "${OLD_ENV}" \
    | sed -E "s/^\"([^\"]*)\"([[:space:]].*)?\$/\1/; t; s/^'([^']*)'([[:space:]].*)?\$/\1/; t; s/[[:space:]]+#.*//; s/[[:space:]]+\$//"
}
old_env() { old_values "$1" | tail -n 1; }

# Existing links cannot be read without the master key. Stop rather than write a new one over it.
OLD_KEK="$(old_env ICED_MASTER_KEK_HEX)"
if [[ "$(old_values ICED_MASTER_KEK_HEX | grep . | sort -u)" != "${OLD_KEK}" ]] \
  || grep -qE '^[^#]*[^#A-Za-z0-9_]ICED_MASTER_KEK_HEX[[:space:]]*[=:]|^ICED_MASTER_KEK_HEX([[:space:]]+=|:)' "${OLD_ENV}" \
  || [[ -n "${OLD_KEK}" && ! "${OLD_KEK}" =~ ^[0-9A-Fa-f]{64}$ ]]; then
  err "Cannot tell which ICED_MASTER_KEK_HEX in ${ENV_FILE} is in use. Leave exactly one line ICED_MASTER_KEK_HEX=<64 hex digits> and run this again. Nothing was changed."
fi
PREVIOUS_KEK="$(sed -nE 's/^[[:space:]]*(export[[:space:]]+)?ICED_MASTER_KEK_HEX=["'\'']?([0-9A-Fa-f]{64}).*/\2/p' "${ENV_FILE}.previous" 2>/dev/null | tail -n 1 || true)"
if [[ -z "${OLD_KEK}" && -n "${PREVIOUS_KEK}" ]]; then
  err "${ENV_FILE} has no ICED_MASTER_KEK_HEX, but ${ENV_FILE}.previous does. Restore that file, or move it away for a new installation. Nothing was changed."
fi
# Without a master key the file is only a copy of .env.example
RERUN=1
[[ -n "${OLD_KEK}" ]] || { RERUN=0; : > "${OLD_ENV}"; }

# Precedence: command line, environment, earlier run, default
OLD_MODE="$(sed -n 's/^# Deployment mode: \([a-z]*\).*/\1/p' "${OLD_ENV}" | tail -n 1)"
[[ -n "${OLD_MODE}" || "${RERUN}" -eq 0 ]] || OLD_MODE="docker" # Set up by hand
OLD_DOMAIN="$(old_env ICED_DOMAIN)"
DOMAIN="${DOMAIN:-${OLD_DOMAIN}}"
ACME_EMAIL="${ACME_EMAIL:-$(old_env ACME_EMAIL)}"
GSB_KEY="${GSB_KEY:-$(old_env ICED_GOOGLE_SAFE_BROWSING_KEY)}"
VT_KEY="${VT_KEY:-$(old_env ICED_VIRUSTOTAL_API_KEY)}"
ENABLE_REGISTRATION="${ENABLE_REGISTRATION:-$(old_env ICED_REGISTRATION_ENABLED)}"
ENABLE_REGISTRATION="${ENABLE_REGISTRATION:-false}"
DEPLOY_MODE="${DEPLOY_MODE:-${OLD_MODE}}"
ASK_MODE=0
[[ -n "${DEPLOY_MODE}" ]] || { DEPLOY_MODE="docker"; ASK_MODE=1; }

case "${DEPLOY_MODE}" in
  docker|binary) ;;
  *) err "Invalid --mode '${DEPLOY_MODE}' (expected: docker or binary)" ;;
esac

case "${RESOURCE_PROFILE}" in
  auto|small|medium|large|xl) ;;
  *) err "Invalid --profile '${RESOURCE_PROFILE}' (expected: auto, small, medium, large, xl)" ;;
esac

# Normalize release version / tag (e.g. v1.0.5 -> ver=1.0.5, tag=v1.0.5; latest -> ver=latest, tag=latest)
ICED_VERSION_CLEAN="${ICED_VERSION#v}"
if [[ "${ICED_VERSION_CLEAN}" == "latest" ]]; then
  RELEASE_TAG="latest"
  DOCKER_TAG="latest"
else
  RELEASE_TAG="v${ICED_VERSION_CLEAN}"
  DOCKER_TAG="${ICED_VERSION_CLEAN}"
fi

# ==============================================================================
# Adaptive Hardware Detection & Resource Auto-Tuning
# ==============================================================================
detect_adaptive_resources() {
  HOST_CPUS="${ICED_OVERRIDE_CPUS:-$(nproc 2>/dev/null || echo 2)}"
  if [[ -n "${ICED_OVERRIDE_RAM_MB:-}" ]]; then
    HOST_RAM_MB="${ICED_OVERRIDE_RAM_MB}"
  elif [[ -r /proc/meminfo ]]; then
    HOST_RAM_MB="$(awk '/^MemTotal:/ { printf "%d", $2 / 1024 }' /proc/meminfo)"
  else
    HOST_RAM_MB=4096
  fi

  local tier="${RESOURCE_PROFILE}"
  if [[ "${tier}" == "auto" ]]; then
    if (( HOST_RAM_MB <= 2400 || HOST_CPUS <= 1 )); then
      tier="small"
    elif (( HOST_RAM_MB <= 6400 || HOST_CPUS <= 3 )); then
      tier="medium"
    elif (( HOST_RAM_MB <= 16800 || HOST_CPUS <= 7 )); then
      tier="large"
    else
      tier="xl"
    fi
  fi
  DETECTED_PROFILE="${tier}"

  # Scale CPU caps safely against actual host vCPU count (never exceed host CPUs)
  cap_cpu() {
    local want="$1"
    awk -v w="${want}" -v h="${HOST_CPUS}" 'BEGIN {
      max_v = (h > 1 ? h - 0.25 : 0.9);
      v = (w < max_v ? w : max_v);
      if (v < 0.25) v = 0.25;
      printf "%.2f", v;
    }'
  }

  case "${tier}" in
    small)
      # 1-2 vCPU, <= 2 GiB RAM (compact single-node VPS, ~2,000+ TLS WSS)
      ICED_API_MEM_LIMIT="768M"
      ICED_API_CPU_LIMIT="$(cap_cpu 1.0)"
      ICED_WEB_MEM_LIMIT="256M"
      ICED_WEB_CPU_LIMIT="$(cap_cpu 0.5)"
      ICED_WEB_NODE_HEAP_MB="192"
      ICED_PG_MEM_LIMIT="384M"
      ICED_PG_CPU_LIMIT="$(cap_cpu 0.5)"
      ICED_PG_SHARED_BUFFERS="128MB"
      ICED_PG_EFFECTIVE_CACHE="256MB"
      ICED_PG_WORK_MEM="2MB"
      ICED_PG_MAX_CONNECTIONS="20"
      ICED_PG_SERVER_MAX_CONN="60"
      ICED_VALKEY_MEM_LIMIT="256M"
      ICED_VALKEY_CPU_LIMIT="$(cap_cpu 0.5)"
      VALKEY_MAXMEMORY="192mb"
      ICED_CADDY_MEM_LIMIT="256M"
      ICED_CADDY_CPU_LIMIT="$(cap_cpu 0.5)"
      ICED_ROOM_ADMIT_GLOBAL_PER_MIN="12000"
      ICED_NOFILE_LIMIT="65536"
      ;;
    medium)
      # 2-4 vCPU, 2-6 GiB RAM (~5,000-10,000 TLS WSS)
      ICED_API_MEM_LIMIT="1536M"
      ICED_API_CPU_LIMIT="$(cap_cpu 2.0)"
      ICED_WEB_MEM_LIMIT="384M"
      ICED_WEB_CPU_LIMIT="$(cap_cpu 1.0)"
      ICED_WEB_NODE_HEAP_MB="256"
      ICED_PG_MEM_LIMIT="768M"
      ICED_PG_CPU_LIMIT="$(cap_cpu 1.0)"
      ICED_PG_SHARED_BUFFERS="256MB"
      ICED_PG_EFFECTIVE_CACHE="512MB"
      ICED_PG_WORK_MEM="4MB"
      ICED_PG_MAX_CONNECTIONS="40"
      ICED_PG_SERVER_MAX_CONN="100"
      ICED_VALKEY_MEM_LIMIT="512M"
      ICED_VALKEY_CPU_LIMIT="$(cap_cpu 1.0)"
      VALKEY_MAXMEMORY="384mb"
      ICED_CADDY_MEM_LIMIT="512M"
      ICED_CADDY_CPU_LIMIT="$(cap_cpu 1.0)"
      ICED_ROOM_ADMIT_GLOBAL_PER_MIN="30000"
      ICED_NOFILE_LIMIT="131072"
      ;;
    large)
      # 4-8 vCPU, 6-16 GiB RAM (~15,000-25,000 TLS WSS)
      ICED_API_MEM_LIMIT="3072M"
      ICED_API_CPU_LIMIT="$(cap_cpu 4.0)"
      ICED_WEB_MEM_LIMIT="512M"
      ICED_WEB_CPU_LIMIT="$(cap_cpu 1.5)"
      ICED_WEB_NODE_HEAP_MB="384"
      ICED_PG_MEM_LIMIT="1536M"
      ICED_PG_CPU_LIMIT="$(cap_cpu 2.0)"
      ICED_PG_SHARED_BUFFERS="512MB"
      ICED_PG_EFFECTIVE_CACHE="1536MB"
      ICED_PG_WORK_MEM="8MB"
      ICED_PG_MAX_CONNECTIONS="60"
      ICED_PG_SERVER_MAX_CONN="150"
      ICED_VALKEY_MEM_LIMIT="1024M"
      ICED_VALKEY_CPU_LIMIT="$(cap_cpu 1.5)"
      VALKEY_MAXMEMORY="768mb"
      ICED_CADDY_MEM_LIMIT="1536M"
      ICED_CADDY_CPU_LIMIT="$(cap_cpu 2.5)"
      ICED_ROOM_ADMIT_GLOBAL_PER_MIN="120000"
      ICED_NOFILE_LIMIT="262144"
      ;;
    xl)
      # 8+ vCPU, > 16 GiB RAM (30,000-40,000+ TLS 1.3 WSS high-capacity host)
      local api_mb=$(( HOST_RAM_MB * 20 / 100 ))
      (( api_mb < 4096 )) && api_mb=4096
      (( api_mb > 8192 )) && api_mb=8192
      local caddy_mb=$(( HOST_RAM_MB * 15 / 100 ))
      (( caddy_mb < 2560 )) && caddy_mb=2560
      (( caddy_mb > 6144 )) && caddy_mb=6144
      local pg_mb=$(( HOST_RAM_MB * 15 / 100 ))
      (( pg_mb < 2048 )) && pg_mb=2048
      (( pg_mb > 4096 )) && pg_mb=4096
      local pg_sb=$(( pg_mb / 2 ))
      (( pg_sb > 2048 )) && pg_sb=2048

      ICED_API_MEM_LIMIT="${api_mb}M"
      ICED_API_CPU_LIMIT="$(cap_cpu "$(( HOST_CPUS > 4 ? HOST_CPUS - 2 : HOST_CPUS ))")"
      ICED_WEB_MEM_LIMIT="768M"
      ICED_WEB_CPU_LIMIT="$(cap_cpu 2.0)"
      ICED_WEB_NODE_HEAP_MB="512"
      ICED_PG_MEM_LIMIT="${pg_mb}M"
      ICED_PG_CPU_LIMIT="$(cap_cpu 3.0)"
      ICED_PG_SHARED_BUFFERS="${pg_sb}MB"
      ICED_PG_EFFECTIVE_CACHE="$(( pg_mb * 2 ))MB"
      ICED_PG_WORK_MEM="16MB"
      ICED_PG_MAX_CONNECTIONS="100"
      ICED_PG_SERVER_MAX_CONN="250"
      ICED_VALKEY_MEM_LIMIT="2560M"
      ICED_VALKEY_CPU_LIMIT="$(cap_cpu 2.0)"
      VALKEY_MAXMEMORY="2048mb"
      ICED_CADDY_MEM_LIMIT="${caddy_mb}M"
      ICED_CADDY_CPU_LIMIT="$(cap_cpu "$(( HOST_CPUS > 2 ? HOST_CPUS / 2 : 2 ))")"
      ICED_ROOM_ADMIT_GLOBAL_PER_MIN="300000"
      ICED_NOFILE_LIMIT="262144"
      ;;
  esac
}

detect_adaptive_resources

# A transfer queues at most its 16 MiB credit window, normally on three pairs, and
# the queues count against container memory. Leave half for signaling and the processes.
relay_pairs=$(( ${ICED_CADDY_MEM_LIMIT%M} / 2 / 6 ))
api_pairs=$(( ${ICED_API_MEM_LIMIT%M} / 2 / 6 ))
(( relay_pairs > api_pairs )) && relay_pairs=${api_pairs}
(( relay_pairs > 512 )) && relay_pairs=512
relay_marker=""
old_pairs="$(old_env ICED_RELAY_MAX_PAIRS)"
if grep -qxF "# Adaptive relay pairs: ${old_pairs}" "${OLD_ENV}"; then
  old_pairs=""
fi
ICED_RELAY_MAX_PAIRS="${ICED_RELAY_MAX_PAIRS:-${old_pairs}}"
if [[ -z "${ICED_RELAY_MAX_PAIRS}" ]]; then
  ICED_RELAY_MAX_PAIRS="${relay_pairs}"
  relay_marker="# Adaptive relay pairs: ${relay_pairs}"
fi

pg_pool_size() {
  # Only Compose raises PostgreSQL's limit above the stock 97 ordinary connections.
  if [[ "${DEPLOY_MODE}" == "binary" && "${ICED_PG_MAX_CONNECTIONS}" -gt 90 ]]; then
    echo 90
  else
    echo "${ICED_PG_MAX_CONNECTIONS}"
  fi
}

if [[ "${PRINT_PROFILE_ONLY}" -eq 1 ]]; then
  cat <<EOF
HOST_CPUS=${HOST_CPUS}
HOST_RAM_MB=${HOST_RAM_MB}
DETECTED_PROFILE=${DETECTED_PROFILE}
DEPLOY_MODE=${DEPLOY_MODE}
FORCE_BUILD=${FORCE_BUILD}
ICED_VERSION=${DOCKER_TAG}
RELEASE_TAG=${RELEASE_TAG}
ICED_API_MEM_LIMIT=${ICED_API_MEM_LIMIT}
ICED_API_CPU_LIMIT=${ICED_API_CPU_LIMIT}
ICED_WEB_MEM_LIMIT=${ICED_WEB_MEM_LIMIT}
ICED_WEB_CPU_LIMIT=${ICED_WEB_CPU_LIMIT}
ICED_WEB_NODE_HEAP_MB=${ICED_WEB_NODE_HEAP_MB}
ICED_PG_MEM_LIMIT=${ICED_PG_MEM_LIMIT}
ICED_PG_CPU_LIMIT=${ICED_PG_CPU_LIMIT}
ICED_PG_SHARED_BUFFERS=${ICED_PG_SHARED_BUFFERS}
ICED_PG_EFFECTIVE_CACHE=${ICED_PG_EFFECTIVE_CACHE}
ICED_PG_WORK_MEM=${ICED_PG_WORK_MEM}
ICED_PG_MAX_CONNECTIONS=$(pg_pool_size)
ICED_PG_SERVER_MAX_CONN=${ICED_PG_SERVER_MAX_CONN}
ICED_VALKEY_MEM_LIMIT=${ICED_VALKEY_MEM_LIMIT}
ICED_VALKEY_CPU_LIMIT=${ICED_VALKEY_CPU_LIMIT}
VALKEY_MAXMEMORY=${VALKEY_MAXMEMORY}
ICED_CADDY_MEM_LIMIT=${ICED_CADDY_MEM_LIMIT}
ICED_CADDY_CPU_LIMIT=${ICED_CADDY_CPU_LIMIT}
ICED_ROOM_ADMIT_GLOBAL_PER_MIN=${ICED_ROOM_ADMIT_GLOBAL_PER_MIN}
ICED_RELAY_MAX_PAIRS=${ICED_RELAY_MAX_PAIRS}
ICED_NOFILE_LIMIT=${ICED_NOFILE_LIMIT}
EOF
  exit 0
fi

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
if [[ ! -r "${ENV_FILE}" && ( -e "${ENV_FILE}" || -L "${ENV_FILE}" ) ]]; then
  err "Cannot read ${ENV_FILE}. It may hold the keys of an existing installation."
fi

ok "Detected hardware: ${HOST_CPUS} vCPU / ${HOST_RAM_MB} MiB RAM -> adaptive profile: ${DETECTED_PROFILE} (API ${ICED_API_MEM_LIMIT}/${ICED_API_CPU_LIMIT} CPU, Valkey ${VALKEY_MAXMEMORY}, PG ${ICED_PG_SHARED_BUFFERS} shared_buffers, nofile ${ICED_NOFILE_LIMIT})"

is_tty() {
  [[ "${NON_INTERACTIVE}" -eq 0 && -t 0 ]]
}

# Interactive selection of deployment & build strategy if running interactively without explicit flags
if is_tty && [[ "${ASK_MODE}" -eq 1 ]]; then
  echo ""
  log "Deployment mode:"
  echo "  1) Docker Compose (recommended — isolated containers, automatic Caddy HTTPS)"
  echo "  2) Native Linux Binary + systemd (bare-metal binary + local PG/Valkey/Node/Caddy)"
  read -r -p "Choose deployment mode [1]: " mode_choice
  if [[ "${mode_choice}" == "2" ]]; then
    DEPLOY_MODE="binary"
  else
    DEPLOY_MODE="docker"
  fi
fi

if is_tty && [[ "${FORCE_BUILD}" -eq 0 ]]; then
  echo ""
  if [[ "${DEPLOY_MODE}" == "docker" ]]; then
    log "Image source:"
    echo "  1) Pull official prebuilt GHCR images (fast, zero compile) [default]"
    echo "  2) Build Docker images locally from source"
  else
    log "Binary source:"
    echo "  1) Download official SHA-256-verified GitHub Release binaries (fast, zero compile) [default]"
    echo "  2) Compile Rust + WASM + SvelteKit binaries locally from source"
  fi
  read -r -p "Choose source [1]: " src_choice
  if [[ "${src_choice}" == "2" ]]; then
    FORCE_BUILD=1
  fi
fi

render_caddyfile() { # site address
  # Entries about a failed request hold the visitor IP and the full URI
  cat <<CADDY
{
    log default {
        exclude http.log.error
        format filter {
            wrap json
            fields {
                request delete
                error regexp "->[^ ]+" "->"
            }
        }
    }
    servers {
        protocols h1 h2 h3
    }
}

$1 {
    encode zstd gzip
    header {
        Strict-Transport-Security "max-age=63072000; includeSubDomains; preload"
        X-Content-Type-Options "nosniff"
        Referrer-Policy "no-referrer"
        X-Frame-Options "DENY"
        Permissions-Policy "geolocation=(), microphone=(), camera=(), payment=(), usb=(), interest-cohort=(), local-network=(self), local-network-access=(self)"
        -Server
    }
    handle /api/* {
        reverse_proxy 127.0.0.1:8080
    }
    handle /healthz {
        reverse_proxy 127.0.0.1:8080
    }
    handle /readyz {
        reverse_proxy 127.0.0.1:8080
    }
    handle {
        reverse_proxy 127.0.0.1:3000
    }
}
CADDY
}

CADDYFILE=/etc/caddy/Caddyfile
CADDYFILE_MARK="# Written by iced.cloud install.sh. Left alone after a change by hand. sha256"

# Nothing is lost by replacing a file that this installer or the package wrote and nobody changed
caddyfile_is_unchanged() {
  local sum
  sum="$(tail -n +2 "${CADDYFILE}" | sha256sum | cut -d ' ' -f 1)"
  [[ "$(head -n 1 "${CADDYFILE}")" == "${CADDYFILE_MARK} ${sum}" ]] && return
  # Up to 1.1.0 this installer wrote no checksum. This is the one of its text around the site address
  sum="$(sed -E 's/^[^[:space:]{}].* \{$/SITE {/' "${CADDYFILE}" | sha256sum | cut -d ' ' -f 1)"
  [[ "${sum}" == 3d907e7efc7663463546d5003991449fdea1a361588bbdc3c3ffabc9b8183bc8 ]] && return
  grep -qF "${CADDYFILE} $(md5sum < "${CADDYFILE}" | cut -d ' ' -f 1)" \
    <<<"$(dpkg-query -W -f='${Conffiles}\n' caddy 2>/dev/null)"
}

# A native install takes over the Valkey/Redis and Caddy of this host. Stop before changing anything
# if they already serve something else, or if the services could not read their files.
KEEP_CADDYFILE=0
check_native_host() {
  local conf
  for conf in /etc/valkey/valkey.conf /etc/redis/redis.conf; do
    if [[ -f "${conf}" ]] && ! grep -q '^# Managed by iced.cloud' "${conf}"; then
      err "${conf} belongs to an existing Valkey/Redis. A native install would replace its password, switch off persistence and restart it. Use --mode docker, or remove it first if nothing needs it."
    fi
  done
  if [[ -f "${CADDYFILE}" ]] && ! caddyfile_is_unchanged; then
    if [[ "${OLD_MODE}" == "binary" ]] && { [[ "${DOMAIN}" == "${OLD_DOMAIN}" ]] || grep -qwF -- "${DOMAIN}" "${CADDYFILE}"; }; then
      KEEP_CADDYFILE=1
    else
      err "${CADDYFILE} was written by hand, and a native install for ${DOMAIN:-a new domain} would replace it. Use --mode docker, or move its sites to another server first. If this file already serves iced.cloud, change its domain by hand and run this again."
    fi
  fi

  local dir="${INSTALL_DIR}"
  while [[ ! -d "${dir}" ]]; do dir="$(dirname "${dir}")"; done
  if ! runuser -u nobody -- test -x "${dir}"; then
    err "The services run without root rights and cannot read ${INSTALL_DIR}. Move the checkout to /opt/iced-cloud or pass --dir."
  fi
}

# 1. Ensure base prerequisites
ensure_base_packages() {
  local missing=()
  for bin in curl openssl git tar sha256sum; do
    command -v "${bin}" >/dev/null 2>&1 || missing+=("${bin}")
  done
  if [[ ${#missing[@]} -gt 0 ]]; then
    log "Installing base utilities: ${missing[*]}"
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ca-certificates curl openssl git tar coreutils
  fi
}

ensure_docker() {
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

[[ "${DEPLOY_MODE}" == "docker" ]] || check_native_host
ensure_base_packages

# The checkout and the images or binaries must be the same release. A build takes "latest" from main.
if [[ "${RELEASE_TAG}" == "latest" && "${FORCE_BUILD}" -eq 0 ]]; then
  RELEASE_TAG="$(curl -fsSL "https://api.github.com/repos/${REPO_SLUG}/releases/latest" \
    | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1 || true)"
  [[ -n "${RELEASE_TAG}" ]] || err "Could not look up the latest release. Name one with --version."
  DOCKER_TAG="${RELEASE_TAG#v}"
  log "The latest release is ${RELEASE_TAG}"
fi

if [[ "${DEPLOY_MODE}" == "docker" ]]; then
  ensure_docker
fi

checkout_is_release() {
  grep -qx "${RELEASE_TAG}" <<<"$(git -c safe.directory='*' -C "${INSTALL_DIR}" tag --points-at HEAD 2>/dev/null)"
}
checkout_name() {
  git -c safe.directory='*' -C "${INSTALL_DIR}" describe --tags --always --dirty 2>/dev/null || echo "local checkout"
}

# 2. Clone repository if not already in a checkout
OTHER_FILES=""
if [[ ! -f "${INSTALL_DIR}/docker-compose.yml" ]]; then
  log "Cloning iced.cloud into ${INSTALL_DIR}..."
  if [[ "${RELEASE_TAG}" != "latest" ]]; then
    git clone --depth 1 --branch "${RELEASE_TAG}" "${REPO_URL}" "${INSTALL_DIR}" \
      || err "Could not fetch release ${RELEASE_TAG} from ${REPO_URL}. Choose another one with --version."
  else
    git clone --depth 1 "${REPO_URL}" "${INSTALL_DIR}"
  fi
elif [[ "${FORCE_BUILD}" -eq 0 ]] && ! checkout_is_release; then
  # Not updated here: an operator may have changed these files
  OTHER_FILES="$(checkout_name)"
  warn "${INSTALL_DIR} (${OTHER_FILES}) is not a checkout of ${RELEASE_TAG}. Its docker-compose.yml, Caddyfile and update scripts stay as they are. They may not fit this release, and new settings may have no effect. See \"Updating\" in docs/deployment/INSTALL.md."
fi
cd "${INSTALL_DIR}"
ok "Working directory: ${INSTALL_DIR}"

# Building from source may replace a missing download only if the checkout is the requested release
fall_back_to_build() {
  if ! checkout_is_release; then
    err "$1, and ${INSTALL_DIR} is not a checkout of ${RELEASE_TAG}. Pass --build to build what is there."
  fi
  warn "$1; building from source instead."
  use_local_build
}

# A build contains what is checked out, whatever version was asked for
use_local_build() {
  SOURCE="local source build"
  INSTALLED="$(checkout_name)"
}
INSTALLED="${RELEASE_TAG}"

check_wan_queues() {
  local devices dev queues
  devices="$({ ip -4 route show default || true; ip -6 route show default || true; } 2>/dev/null |
    awk '{ for (i=1; i<NF; i++) if ($i=="dev") print $(i+1) }' | sort -u)"
  if [[ -z "${devices}" ]] || ! command -v tc >/dev/null; then
    warn "Could not check the active WAN queue. The fq default only applies when a queue is created."
    return
  fi
  while read -r dev; do
    queues="$(tc qdisc show dev "${dev}" 2>/dev/null |
      awk '$1=="qdisc" && $2 !~ /^(mq|clsact|ingress)$/ { print $2 }' | sort -u | paste -sd, || true)"
    if [[ -z "${queues}" ]]; then
      warn "Could not check the active queue on ${dev}."
    elif [[ "${queues}" != fq ]]; then
      warn "${dev} still uses ${queues}. The fq default takes effect on interface recreation. Review custom queues during planned maintenance."
    fi
  done <<<"${devices}"
}

# 3. Apply kernel TCP/WSS sysctl tuning (best-effort; skipped inside unprivileged containers)
if [[ "${SKIP_SYSCTL}" -eq 0 && -f "${INSTALL_DIR}/infrastructure/sysctl/99-iced-wss.conf" && -d /etc/sysctl.d ]]; then
  cp "${INSTALL_DIR}/infrastructure/sysctl/99-iced-wss.conf" /etc/sysctl.d/99-iced-wss.conf
  if sysctl --system >/dev/null 2>&1; then
    ok "Applied high-concurrency kernel TCP/WSS tuning (/etc/sysctl.d/99-iced-wss.conf)"
    check_wan_queues
  else
    warn "Could not apply sysctl tuning (likely inside a container); continuing."
  fi
fi

# 4. Interactive domain & optional API key prompts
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

# 5. Generate strong cryptographic keys & write hardened `.env` (keeping the settings of an earlier run)
if [[ "${RERUN}" -eq 1 ]]; then
  warn "Existing ${ENV_FILE} found: keeping its secrets and settings, renewing version and resource limits."
elif [[ -e "${ENV_FILE}" ]]; then
  warn "${ENV_FILE} has no master key: writing a new file. The old one stays as ${ENV_FILE}.previous."
fi

rand_hex32() { openssl rand -hex 32; }
rand_pass()  { openssl rand -base64 32 | tr -dc 'A-Za-z0-9' | head -c 32; }

# A secret of an earlier run always wins: data in the database depends on it
old_or() {
  local value
  value="$(old_env "$1")"
  echo "${value:-${!1:-$("$2")}}"
}

write_secret_file() {
  local target="$1"
  local dir base tmp
  dir="$(dirname "${target}")"
  base="$(basename "${target}")"
  (
    umask 077
    tmp="$(mktemp "${dir}/.${base}.tmp.XXXXXX")"
    trap 'rm -f "${tmp}"' EXIT
    cat > "${tmp}"
    chmod 600 "${tmp}"
    mv -fT "${tmp}" "${target}"
    trap - EXIT
  )
}

POSTGRES_PASSWORD="$(old_or POSTGRES_PASSWORD rand_pass)"
VALKEY_PASSWORD="$(old_or VALKEY_PASSWORD rand_pass)"
ICED_MASTER_KEK_HEX="$(old_or ICED_MASTER_KEK_HEX rand_hex32)"
ICED_ADMIN_VERIFIER_PEPPER_HEX="$(old_or ICED_ADMIN_VERIFIER_PEPPER_HEX rand_hex32)"
ICED_RATE_LIMIT_PEPPER_HEX="$(old_or ICED_RATE_LIMIT_PEPPER_HEX rand_hex32)"
ICED_TOKEN_SIGNING_KEY_HEX="$(old_or ICED_TOKEN_SIGNING_KEY_HEX rand_hex32)"
ICED_ADMIN_SETUP_TOKEN="$(old_or ICED_ADMIN_SETUP_TOKEN rand_hex32)"

PUBLIC_BASE_URL="https://${DOMAIN}"
COOKIE_SECURE="true"
ENV_MODE="production"
if [[ "${DOMAIN}" == "localhost" || "${DOMAIN}" == "127.0.0.1" ]]; then
  # Caddy's certificate and the allowed origin must name the same address
  DOMAIN="localhost"
  PUBLIC_BASE_URL="https://localhost"
fi
OLD_BASE_URL="$(old_env ICED_PUBLIC_BASE_URL)"
if [[ -n "${OLD_BASE_URL}" && "${DOMAIN}" == "${OLD_DOMAIN}" ]]; then
  PUBLIC_BASE_URL="${OLD_BASE_URL}"
fi

# Follow a changed domain, but keep other origins the operator allowed
ALLOWED_ORIGINS="$(old_env ICED_ALLOWED_ORIGINS)"
ALLOWED_ORIGINS="${ALLOWED_ORIGINS:-${PUBLIC_BASE_URL}}"
if [[ -n "${OLD_BASE_URL}" ]]; then
  IFS=, read -ra origins <<<"${ALLOWED_ORIGINS}"
  for i in "${!origins[@]}"; do
    origin="${origins[i]//[[:space:]]/}"
    [[ "${origin,,}" != "${OLD_BASE_URL,,}" ]] || origins[i]="${PUBLIC_BASE_URL}"
  done
  ALLOWED_ORIGINS="$(IFS=,; echo "${origins[*]}")"
fi

# IPv6 needs an engine that assigns private subnets by itself. See docker-compose.yml.
DOCKER_IPV6="false"
if [[ "${DEPLOY_MODE}" == "docker" && -n "$(ip -6 route show default 2>/dev/null)" ]]; then
  DOCKER_MAJOR="$(docker version --format '{{.Server.Version}}' 2>/dev/null | cut -d. -f1)"
  if [[ "${DOCKER_MAJOR}" =~ ^[0-9]+$ && "${DOCKER_MAJOR}" -ge 27 ]]; then DOCKER_IPV6="true"; fi
fi

if [[ "${DEPLOY_MODE}" == "binary" ]]; then
  API_BIND_ADDR="127.0.0.1:8080"
  DB_HOST="127.0.0.1"
  VK_HOST="127.0.0.1"
  GEOIP_PATH_PREFIX="${INSTALL_DIR}/data/geoip"
  REP_PATH_PREFIX="${INSTALL_DIR}/data/reputation"
else
  API_BIND_ADDR="0.0.0.0:8080"
  DB_HOST="postgres"
  VK_HOST="valkey"
  GEOIP_PATH_PREFIX="/var/lib/iced/geoip"
  REP_PATH_PREFIX="/var/lib/iced/reputation"
fi

# Keys whose new value replaces the one of an earlier run
OWNED_KEYS="ICED_VERSION ICED_DOMAIN ACME_EMAIL ICED_RESOURCE_PROFILE
  ICED_API_MEM_LIMIT ICED_API_CPU_LIMIT ICED_WEB_MEM_LIMIT ICED_WEB_CPU_LIMIT ICED_WEB_NODE_HEAP_MB
  ICED_PG_MEM_LIMIT ICED_PG_CPU_LIMIT ICED_PG_SHARED_BUFFERS ICED_PG_EFFECTIVE_CACHE ICED_PG_WORK_MEM
  ICED_PG_MAX_CONNECTIONS ICED_PG_SERVER_MAX_CONN ICED_VALKEY_MEM_LIMIT ICED_VALKEY_CPU_LIMIT
  VALKEY_MAXMEMORY ICED_CADDY_MEM_LIMIT ICED_CADDY_CPU_LIMIT ICED_NOFILE_LIMIT ICED_ROOM_ADMIT_GLOBAL_PER_MIN
  ICED_RELAY_MAX_PAIRS
  POSTGRES_PASSWORD VALKEY_PASSWORD ICED_MASTER_KEK_HEX ICED_ADMIN_VERIFIER_PEPPER_HEX
  ICED_RATE_LIMIT_PEPPER_HEX ICED_TOKEN_SIGNING_KEY_HEX ICED_ADMIN_SETUP_TOKEN
  ICED_ALLOWED_ORIGINS ICED_GOOGLE_SAFE_BROWSING_KEY ICED_VIRUSTOTAL_API_KEY ICED_REGISTRATION_ENABLED"
if [[ "${DOMAIN}" != "${OLD_DOMAIN}" ]]; then
  OWNED_KEYS+=" ICED_PUBLIC_BASE_URL ICED_WEBAUTHN_RP_ID ICED_WEBAUTHN_RP_ORIGIN"
fi
if [[ "${DEPLOY_MODE}" != "${OLD_MODE}" ]]; then
  OWNED_KEYS+=" ICED_BIND_ADDR DATABASE_URL VALKEY_URL ICED_GEOIP_COUNTRY_DB ICED_GEOIP_ANONYMOUS_DB"
  OWNED_KEYS+=" ICED_TOR_EXIT_LIST_PATH ICED_REPUTATION_FEED_DIR"
fi

# Print the generated settings from stdin, with the earlier value of every key that is not owned,
# followed by the keys this script does not know.
keep_old_settings() {
  awk -v owned=" $(tr -s ' \n' ' ' <<<"${OWNED_KEYS}") " -v old="${OLD_ENV}" '
    function key(line) { return match(line, /^[A-Za-z_][A-Za-z0-9_]*=/) ? substr(line, 1, RLENGTH - 1) : "" }
    BEGIN {
      while ((getline line < old) > 0) {
        k = key(line)
        if (k == "" || index(owned, " " k " ")) continue
        if (!(k in kept)) order[++n] = k
        kept[k] = line
      }
    }
    { k = key($0); if (k in kept) { print kept[k]; delete kept[k] } else print }
    END {
      for (i = 1; i <= n; i++) if (order[i] in kept) {
        if (!titled++) print "\n# Kept from the previous .env"
        print kept[order[i]]
      }
    }'
}

if [[ -e "${ENV_FILE}" ]]; then
  # A backup with another master key is the only copy of that key
  [[ -z "${PREVIOUS_KEK}" || "${PREVIOUS_KEK}" == "${OLD_KEK}" ]] || mv "${ENV_FILE}.previous" "${ENV_FILE}.previous.$(date +%s)"
  cp -p "${ENV_FILE}" "${ENV_FILE}.previous"
fi
keep_old_settings > "${WORK_TMP}/env" <<EOF
# Generated by iced.cloud install.sh on $(date -u +%Y-%m-%dT%H:%M:%SZ)
# Deployment mode: ${DEPLOY_MODE} | Adaptive profile: ${DETECTED_PROFILE} (${HOST_CPUS} vCPU / ${HOST_RAM_MB} MiB RAM)
ICED_VERSION=${DOCKER_TAG}
ICED_DOMAIN=${DOMAIN}
ACME_EMAIL=${ACME_EMAIL}

# Adaptive resource auto-tuning (used by docker-compose.yml & systemd units)
ICED_RESOURCE_PROFILE=${DETECTED_PROFILE}
ICED_API_MEM_LIMIT=${ICED_API_MEM_LIMIT}
ICED_API_CPU_LIMIT=${ICED_API_CPU_LIMIT}
ICED_WEB_MEM_LIMIT=${ICED_WEB_MEM_LIMIT}
ICED_WEB_CPU_LIMIT=${ICED_WEB_CPU_LIMIT}
ICED_WEB_NODE_HEAP_MB=${ICED_WEB_NODE_HEAP_MB}
ICED_PG_MEM_LIMIT=${ICED_PG_MEM_LIMIT}
ICED_PG_CPU_LIMIT=${ICED_PG_CPU_LIMIT}
ICED_PG_SHARED_BUFFERS=${ICED_PG_SHARED_BUFFERS}
ICED_PG_EFFECTIVE_CACHE=${ICED_PG_EFFECTIVE_CACHE}
ICED_PG_WORK_MEM=${ICED_PG_WORK_MEM}
ICED_PG_MAX_CONNECTIONS=$(pg_pool_size)
ICED_PG_SERVER_MAX_CONN=${ICED_PG_SERVER_MAX_CONN}
ICED_VALKEY_MEM_LIMIT=${ICED_VALKEY_MEM_LIMIT}
ICED_VALKEY_CPU_LIMIT=${ICED_VALKEY_CPU_LIMIT}
VALKEY_MAXMEMORY=${VALKEY_MAXMEMORY}
ICED_CADDY_MEM_LIMIT=${ICED_CADDY_MEM_LIMIT}
ICED_CADDY_CPU_LIMIT=${ICED_CADDY_CPU_LIMIT}
ICED_NOFILE_LIMIT=${ICED_NOFILE_LIMIT}
ICED_ROOM_ADMIT_GLOBAL_PER_MIN=${ICED_ROOM_ADMIT_GLOBAL_PER_MIN}
${relay_marker}
ICED_RELAY_MAX_PAIRS=${ICED_RELAY_MAX_PAIRS}

ICED_ENV=${ENV_MODE}
ICED_BIND_ADDR=${API_BIND_ADDR}
ICED_PUBLIC_BASE_URL=${PUBLIC_BASE_URL}
ICED_ALLOWED_ORIGINS=${ALLOWED_ORIGINS}

POSTGRES_PASSWORD=${POSTGRES_PASSWORD}
DATABASE_URL=postgres://iced:${POSTGRES_PASSWORD}@${DB_HOST}:5432/iced_cloud

VALKEY_PASSWORD=${VALKEY_PASSWORD}
VALKEY_URL=redis://:${VALKEY_PASSWORD}@${VK_HOST}:6379

ICED_MASTER_KEK_HEX=${ICED_MASTER_KEK_HEX}
ICED_KEK_VERSION=1
ICED_ADMIN_VERIFIER_PEPPER_HEX=${ICED_ADMIN_VERIFIER_PEPPER_HEX}
ICED_RATE_LIMIT_PEPPER_HEX=${ICED_RATE_LIMIT_PEPPER_HEX}
ICED_TOKEN_SIGNING_KEY_HEX=${ICED_TOKEN_SIGNING_KEY_HEX}
ICED_ADMIN_SETUP_TOKEN=${ICED_ADMIN_SETUP_TOKEN}

ICED_TRUSTED_PROXIES=127.0.0.1/32,::1/128,172.16.0.0/12,10.0.0.0/8,192.168.0.0/16
ICED_COOKIE_SECURE=${COOKIE_SECURE}
ICED_DOCKER_IPV6=${DOCKER_IPV6}

ICED_GEOIP_COUNTRY_DB=${GEOIP_PATH_PREFIX}/GeoLite2-Country.mmdb
ICED_GEOIP_ANONYMOUS_DB=${GEOIP_PATH_PREFIX}/GeoIP2-Anonymous-IP.mmdb
ICED_TOR_EXIT_LIST_PATH=${GEOIP_PATH_PREFIX}/tor-exit-nodes.txt
ICED_REPUTATION_FEED_DIR=${REP_PATH_PREFIX}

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
write_secret_file "${ENV_FILE}" < "${WORK_TMP}/env"
ok "Atomically wrote hardened ${INSTALL_DIR}/.env (mode 0600, ICED_ADMIN_SETUP_TOKEN generated — not logged)"

# 6. Populate GeoIP (MaxMind + Tor) and Local Threat-Intelligence Feeds
mkdir -p "${INSTALL_DIR}/data/geoip" "${INSTALL_DIR}/data/reputation"

if [[ -n "${MAXMIND_ACCOUNT_ID}" && -n "${MAXMIND_LICENSE_KEY}" ]]; then
  write_secret_file "${INSTALL_DIR}/.maxmind.env" <<EOF
MAXMIND_ACCOUNT_ID=${MAXMIND_ACCOUNT_ID}
MAXMIND_LICENSE_KEY=${MAXMIND_LICENSE_KEY}
EOF
fi

log "Downloading Tor exit list & MaxMind GeoIP (if configured)..."
ICED_MAXMIND_ENV_FILE="${INSTALL_DIR}/.maxmind.env" \
  bash "${INSTALL_DIR}/scripts/update-geoip.sh" "${INSTALL_DIR}/data/geoip"

log "Downloading local anti-phishing & anti-malware threat feeds..."
ICED_REPUTATION_FEED_DIR="${INSTALL_DIR}/data/reputation" ICED_ENV_FILE="${INSTALL_DIR}/.env" \
  bash "${INSTALL_DIR}/infrastructure/reputation/update-feeds.sh"

# 7. Install automatic refresh cron jobs (threat feeds every 30m, Tor/GeoIP daily)
if [[ "${SKIP_CRON}" -eq 0 && -d /etc/cron.d ]]; then
  cat > /etc/cron.d/iced-cloud-feeds <<EOF
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin
*/30 * * * * root ICED_REPUTATION_FEED_DIR=${INSTALL_DIR}/data/reputation ICED_ENV_FILE=${INSTALL_DIR}/.env ${INSTALL_DIR}/infrastructure/reputation/update-feeds.sh >/var/log/iced-feeds.log 2>&1
15 3 * * * root ICED_MAXMIND_ENV_FILE=${INSTALL_DIR}/.maxmind.env ${INSTALL_DIR}/scripts/update-geoip.sh ${INSTALL_DIR}/data/geoip >/var/log/iced-geoip.log 2>&1
EOF
  chmod 644 /etc/cron.d/iced-cloud-feeds
  ok "Installed automatic threat-feed & GeoIP refresh schedule (/etc/cron.d/iced-cloud-feeds)"
fi

# ==============================================================================
# 8A. Docker Compose Deployment (prebuilt GHCR images OR local --build)
# ==============================================================================
# Compose changes a network in place but loses its service names, and Caddy no longer finds the API
remove_changed_network() {
  local config wanted=false current
  config="$(docker compose config)"
  grep -q '^    enable_ipv6: true' <<<"${config}" && wanted=true
  current="$(docker network inspect --format '{{.EnableIPv6}}' "$(sed -n 's/^name: //p' <<<"${config}")_public" 2>/dev/null || true)"
  if [[ -n "${current}" && "${current}" != "${wanted}" ]]; then
    warn "IPv6 of the public network changes to ${wanted}: stopping the containers once to create it anew."
    docker compose down
  fi
}

deploy_docker() {
  if [[ "${FORCE_BUILD}" -eq 1 ]]; then
    log "Building and starting iced.cloud containers locally (--build requested)..."
    use_local_build
    docker compose build
    remove_changed_network
    docker compose up -d --no-build
  else
    log "Pulling official prebuilt GHCR images (tag: ${DOCKER_TAG}) — zero compilation required..."
    if docker compose pull; then
      ok "Pulled prebuilt images cleanly; starting stack with adaptive profile '${DETECTED_PROFILE}'..."
      remove_changed_network
      docker compose up -d --no-build
    else
      fall_back_to_build "No prebuilt images for tag '${DOCKER_TAG}'"
      docker compose build
      remove_changed_network
      docker compose up -d --no-build
    fi
  fi
}

# ==============================================================================
# 8B. Native Linux Binary + systemd Deployment (prebuilt Release OR local --build)
# ==============================================================================
install_binary_packages() {
  log "Ensuring native runtime dependencies (PostgreSQL, Valkey/Redis, Node.js, Caddy)..."
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq postgresql curl gnupg apt-transport-https

  # Valkey or Redis server
  if ! command -v valkey-server >/dev/null 2>&1 && ! command -v redis-server >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq valkey-server 2>/dev/null \
      || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq redis-server
    # The check for a foreign store must not stop the next try if a later step fails
    local conf
    for conf in /etc/valkey/valkey.conf /etc/redis/redis.conf; do
      [[ ! -f "${conf}" ]] || echo "# Managed by iced.cloud install.sh" >> "${conf}"
    done
  fi
  # Older Redis has no GETDEL, so creating and opening links would fail (Ubuntu 22.04 ships 6.0)
  if ! command -v valkey-server >/dev/null 2>&1; then
    local redis_version
    redis_version="$(redis-server --version | sed -n 's/.*v=\([0-9.]*\).*/\1/p')"
    if [[ "$(printf '6.2\n%s\n' "${redis_version}" | sort -V | head -n 1)" != "6.2" ]]; then
      err "Redis ${redis_version:-of unknown version} is too old: a native install needs Valkey or Redis 6.2+. Use Ubuntu 24.04+ or Debian 12+, or --mode docker."
    fi
  fi

  # Node.js 26 (or >= 22) for SvelteKit SSR
  if ! command -v node >/dev/null 2>&1 || [[ "$(node -v | tr -d 'v' | cut -d. -f1)" -lt 22 ]]; then
    log "Installing Node.js 26..."
    curl -fsSL https://deb.nodesource.com/setup_26.x | bash -
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nodejs
  fi

  # Caddy for automatic Let's Encrypt HTTPS
  if ! command -v caddy >/dev/null 2>&1; then
    log "Installing Caddy (Automatic Let's Encrypt HTTPS)..."
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq caddy 2>/dev/null || {
      curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
      curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' > /etc/apt/sources.list.d/caddy-stable.list
      apt-get update -qq
      DEBIAN_FRONTEND=noninteractive apt-get install -y -qq caddy
    }
  fi

}

configure_local_services() {
  # Provision local PostgreSQL role & database idempotently
  systemctl enable --now postgresql
  su - postgres -c "psql -v ON_ERROR_STOP=1" <<SQL >/dev/null
DO \$\$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'iced') THEN
    CREATE ROLE iced LOGIN PASSWORD '${POSTGRES_PASSWORD}';
  ELSE
    ALTER ROLE iced WITH PASSWORD '${POSTGRES_PASSWORD}';
  END IF;
END
\$\$;
SQL
  if ! grep -q 1 <<<"$(su - postgres -c "psql -tAc \"SELECT 1 FROM pg_database WHERE datname='iced_cloud'\"")"; then
    su - postgres -c "createdb -O iced iced_cloud"
  fi
  ok "Local PostgreSQL database 'iced_cloud' ready"

  # Configure Valkey/Redis ephemeral noeviction + password
  vk_svc="valkey-server"
  local vk_conf="/etc/valkey/valkey.conf"
  if ! grep -q '^valkey-server' <<<"$(systemctl list-unit-files)"; then
    vk_svc="redis-server"
    vk_conf="/etc/redis/redis.conf"
  fi
  systemctl enable --now "${vk_svc}"
  if [[ -f "${vk_conf}" ]]; then
    local vk_new="${WORK_TMP}/store.conf"
    sed -E '/^(requirepass|maxmemory|maxmemory-policy|appendonly|save) |^# Managed by iced.cloud/d' "${vk_conf}" > "${vk_new}"
    cat >> "${vk_new}" <<VKCONF
# Managed by iced.cloud install.sh (adaptive profile: ${DETECTED_PROFILE})
save ""
appendonly no
maxmemory ${VALKEY_MAXMEMORY}
maxmemory-policy noeviction
requirepass ${VALKEY_PASSWORD}
VKCONF
    # A restart ends every open room and session, because nothing is written to disk
    if ! cmp -s "${vk_new}" "${vk_conf}"; then
      [[ "${RERUN}" -eq 0 ]] || warn "The settings of ${vk_svc} changed: restarting it, which ends open rooms and sessions."
      cat "${vk_new}" > "${vk_conf}" # Keeps owner and mode
      systemctl restart "${vk_svc}"
    fi
  fi
  ok "Local ephemeral ${vk_svc} ready (maxmemory=${VALKEY_MAXMEMORY}, policy=noeviction)"
}

stage_prebuilt_release() {
  local arch
  arch="$(uname -m)"
  if [[ "${arch}" != "x86_64" ]]; then
    fall_back_to_build "Prebuilt binaries exist only for linux-x86_64 (detected: ${arch})"
    stage_local_build
    return
  fi

  local tag="${RELEASE_TAG}"
  INSTALLED="${tag}"
  local base_url="https://github.com/${REPO_SLUG}/releases/download/${tag}"
  local api_tar="iced-api-${tag}-linux-x86_64.tar.gz"
  local web_tar="iced-web-${tag}-node26.tar.gz"
  local tmp_dl="${WORK_TMP}"

  log "Downloading official release binaries (${tag}) from ${base_url}..."
  if ! (
    curl -fsSL "${base_url}/SHA256SUMS" -o "${tmp_dl}/SHA256SUMS" &&
    curl -fsSL "${base_url}/${api_tar}" -o "${tmp_dl}/${api_tar}" &&
    curl -fsSL "${base_url}/${web_tar}" -o "${tmp_dl}/${web_tar}"
  ); then
    fall_back_to_build "Release archives for '${tag}' are not available"
    stage_local_build
    return
  fi

  log "Verifying SHA-256 checksums against SHA256SUMS..."
  (cd "${tmp_dl}" && sha256sum --ignore-missing -c SHA256SUMS)
  ok "SHA-256 checksums verified for ${api_tar} and ${web_tar}"

  tar -xzf "${tmp_dl}/${api_tar}" -C "${NEW_RELEASE}/bin"
  tar -xzf "${tmp_dl}/${web_tar}" -C "${NEW_RELEASE}/web"
  if grep -q 'not found' <<<"$(ldd "${NEW_RELEASE}/bin/iced-api" 2>&1)"; then
    fall_back_to_build "The release binary needs newer system libraries than this server has"
    stage_local_build
  fi
}

stage_local_build() {
  log "Compiling iced.cloud Rust API + WASM + SvelteKit locally from source..."
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq build-essential pkg-config libssl-dev

  # sudo leaves the tools of an earlier build out of the PATH
  PATH="${HOME}/.cargo/bin:${PATH}"
  if ! command -v cargo >/dev/null 2>&1; then
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
  fi
  rustup target add wasm32-unknown-unknown
  # The tool must match the library in the sources that are built
  local bindgen
  bindgen="$(awk '/^name = "wasm-bindgen"$/ { getline; gsub(/[^0-9.]/, ""); print }' "${INSTALL_DIR}/Cargo.lock")"
  if [[ "$(wasm-bindgen --version 2>/dev/null)" != "wasm-bindgen ${bindgen}" ]]; then
    cargo install --locked wasm-bindgen-cli --version "${bindgen}"
  fi
  if ! command -v pnpm >/dev/null 2>&1; then
    corepack enable || npm install -g pnpm
  fi

  (
    cd "${INSTALL_DIR}"
    cargo build --release --locked --bin iced-api
    sh scripts/build-web-crypto.sh
    (cd apps/web && pnpm install --frozen-lockfile && pnpm run build && pnpm prune --prod)
  )

  rm -rf "${NEW_RELEASE}"
  mkdir -p "${NEW_RELEASE}/bin" "${NEW_RELEASE}/web"
  cp -a "${INSTALL_DIR}/target/release/iced-api" "${NEW_RELEASE}/bin/iced-api"
  cp -a "${INSTALL_DIR}"/apps/web/{build,package.json,node_modules} "${NEW_RELEASE}/web/"
}

deploy_binary() {
  # The running services are not touched before the new release is complete
  install_binary_packages
  NEW_RELEASE="${INSTALL_DIR}/.new-release"
  rm -rf "${NEW_RELEASE}"
  mkdir -p "${NEW_RELEASE}/bin" "${NEW_RELEASE}/web"
  if [[ "${FORCE_BUILD}" -eq 1 ]]; then
    use_local_build
    stage_local_build
  else
    stage_prebuilt_release
  fi

  local node_bin
  node_bin="$(command -v node)"
  runuser -u nobody -- test -x "${node_bin}" \
    || err "The web service runs without root rights and cannot start ${node_bin}. Install Node.js system-wide."

  configure_local_services
  mkdir -p "${INSTALL_DIR}/bin" "${INSTALL_DIR}/web"
  install -m 0755 "${NEW_RELEASE}/bin/iced-api" "${INSTALL_DIR}/bin/iced-api"
  # Keep the backup outside .new-release so the EXIT trap cannot erase it on failure.
  local old_web
  old_web="$(mktemp -d "${INSTALL_DIR}/.old-web.XXXXXX")"
  mv -T "${INSTALL_DIR}/web" "${old_web}"
  if ! mv -T "${NEW_RELEASE}/web" "${INSTALL_DIR}/web"; then
    mv -T "${old_web}" "${INSTALL_DIR}/web"
    err "Could not install the staged web release."
  fi
  find "${old_web}" -mindepth 1 -maxdepth 1 ! -name build ! -name node_modules ! -name package.json \
    -exec mv -t "${INSTALL_DIR}/web" -- {} +
  ok "Installed ${INSTALLED} (${SOURCE}) into ${INSTALL_DIR}/bin/iced-api and ${INSTALL_DIR}/web"

  local api_cpu_quota_pct
  api_cpu_quota_pct="$(awk -v c="${ICED_API_CPU_LIMIT}" 'BEGIN { printf "%d%%", c * 100 }')"
  local web_cpu_quota_pct
  web_cpu_quota_pct="$(awk -v c="${ICED_WEB_CPU_LIMIT}" 'BEGIN { printf "%d%%", c * 100 }')"

  # systemd reads the root-only .env itself, and neither service writes to disk
  local sandbox="DynamicUser=yes
CapabilityBoundingSet=
PrivateDevices=yes
ProtectControlGroups=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
RestrictSUIDSGID=yes
NoNewPrivileges=yes"

  cat > /etc/systemd/system/iced-api.service <<UNIT
[Unit]
Description=iced.cloud Rust API & Post-Quantum Signaling Server
After=network-online.target postgresql.service ${vk_svc}.service
Wants=network-online.target ${vk_svc}.service

[Service]
Type=simple
WorkingDirectory=${INSTALL_DIR}
EnvironmentFile=${INSTALL_DIR}/.env
ExecStart=${INSTALL_DIR}/bin/iced-api
Restart=always
RestartSec=2
LimitNOFILE=${ICED_NOFILE_LIMIT}
LimitCORE=0
MemoryMax=${ICED_API_MEM_LIMIT}
CPUQuota=${api_cpu_quota_pct}
${sandbox}

[Install]
WantedBy=multi-user.target
UNIT

  cat > /etc/systemd/system/iced-web.service <<UNIT
[Unit]
Description=iced.cloud SvelteKit 3 + WASM Frontend Server
After=network-online.target iced-api.service
Wants=iced-api.service

[Service]
Type=simple
WorkingDirectory=${INSTALL_DIR}/web
Environment=HOST=127.0.0.1
Environment=PORT=3000
Environment=ORIGIN=${PUBLIC_BASE_URL}
Environment=NODE_OPTIONS=--max-old-space-size=${ICED_WEB_NODE_HEAP_MB}
ExecStart=${node_bin} ${INSTALL_DIR}/web/build/index.js
Restart=always
RestartSec=2
LimitCORE=0
MemoryMax=${ICED_WEB_MEM_LIMIT}
CPUQuota=${web_cpu_quota_pct}
${sandbox}

[Install]
WantedBy=multi-user.target
UNIT

  # Configure Caddy reverse proxy for Automatic Let's Encrypt HTTPS
  if [[ "${KEEP_CADDYFILE}" -eq 1 ]]; then
    warn "${CADDYFILE} was changed by hand and stays as it is."
  else
    [[ ! -f "${CADDYFILE}" ]] || cp -p "${CADDYFILE}" "${CADDYFILE}.previous"
    render_caddyfile "${DOMAIN}" > "${WORK_TMP}/Caddyfile"
    { echo "${CADDYFILE_MARK} $(sha256sum < "${WORK_TMP}/Caddyfile" | cut -d ' ' -f 1)"; cat "${WORK_TMP}/Caddyfile"; } > "${CADDYFILE}"
  fi

  systemctl daemon-reload
  systemctl enable --now iced-api.service iced-web.service caddy.service
  systemctl restart iced-api.service iced-web.service caddy.service
  rm -rf "${old_web}"
  ok "Started hardened systemd units (iced-api, iced-web, caddy) with adaptive profile '${DETECTED_PROFILE}'"
}

if [[ "${DEPLOY_MODE}" == "binary" ]]; then
  deploy_binary
else
  deploy_docker
fi

# 9. Wait until the site works as a visitor sees it: API, web client and link checks
CURL=(curl -s --max-time 5)
[[ "${PUBLIC_BASE_URL}" != "https://localhost" ]] || CURL+=(-k) # Caddy signs localhost itself
shows() { # path, expected text
  [[ "$("${CURL[@]}" -o "${WORK_TMP}/body" -w '%{http_code}' "${PUBLIC_BASE_URL}$1")" == 200 ]] \
    && grep -qF "$2" "${WORK_TMP}/body"
}
site_works() {
  PROBLEM="${PUBLIC_BASE_URL}/readyz does not report ready"
  shows /readyz '"status":"ready"' || return
  PROBLEM="${PUBLIC_BASE_URL}/ does not show the web client"
  shows / '_app/immutable' || return
  PROBLEM="the API at ${PUBLIC_BASE_URL} does not refuse a link to an .exe file"
  [[ "$("${CURL[@]}" -o /dev/null -w '%{http_code}' -X POST "${PUBLIC_BASE_URL}/api/v1/links/preview" \
    -H 'Content-Type: application/json' -H "Origin: ${PUBLIC_BASE_URL}" \
    -d '{"url":"https://example.org/payload.exe"}')" == 403 ]]
}

log "Waiting for services and TLS certificate provisioning on ${PUBLIC_BASE_URL}..."
READY=0
for _ in $(seq 1 45); do
  if site_works; then
    READY=1
    break
  fi
  sleep 2
done

if [[ "${READY}" -eq 1 ]]; then
  ok "iced.cloud is LIVE at ${PUBLIC_BASE_URL}!"
else
  warn "The site does not work yet: ${PROBLEM}."
  warn "Ensure DNS A/AAAA for ${DOMAIN} points to this server and ports 80/443 are open."
  if [[ "${DEPLOY_MODE}" == "docker" ]]; then
    docker compose ps
  else
    systemctl status iced-api.service iced-web.service caddy.service --no-pager || true
  fi
fi

echo ""
echo -e "${GREEN}==================================================================${NC}"
if [[ "${READY}" -eq 1 ]]; then
  echo -e "  ${BLUE}iced.cloud${NC} (${INSTALLED}) deployed at: ${GREEN}${PUBLIC_BASE_URL}${NC}"
else
  echo -e "  ${BLUE}iced.cloud${NC} (${INSTALLED}) started, but ${YELLOW}not reachable yet${NC} at ${PUBLIC_BASE_URL}"
fi
echo -e "  Mode / Source:           ${DEPLOY_MODE} (${SOURCE})"
echo -e "  Adaptive profile:        ${DETECTED_PROFILE} (${HOST_CPUS} vCPU / ${HOST_RAM_MB} MiB RAM)"
echo -e "  Install directory:       ${INSTALL_DIR}"
if [[ -n "${OTHER_FILES}" ]]; then
  echo -e "  Deployment files:        ${YELLOW}${OTHER_FILES}, not ${RELEASE_TAG}${NC}. See \"Updating\" in docs/deployment/INSTALL.md"
fi
if [[ "${DEPLOY_MODE}" == "docker" ]]; then
  echo -e "  View logs:               cd ${INSTALL_DIR} && docker compose logs -f"
else
  echo -e "  View logs:               journalctl -u iced-api -u iced-web -f"
fi
echo -e "  Update feeds manually:   ICED_REPUTATION_FEED_DIR=${INSTALL_DIR}/data/reputation ${INSTALL_DIR}/infrastructure/reputation/update-feeds.sh"
echo -e "${GREEN}==================================================================${NC}"

[[ "${READY}" -eq 1 ]] || exit 1
