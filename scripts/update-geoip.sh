#!/usr/bin/env bash
set -euo pipefail

# Download / refresh MaxMind GeoLite2-Country MMDB (optional) and official Tor exit node list.
# Usage:
#   MAXMIND_ACCOUNT_ID=123456 MAXMIND_LICENSE_KEY=xxxx ./scripts/update-geoip.sh [TARGET_DIR]

GEOIP_DIR="${1:-${ICED_GEOIP_DIR:-./data/geoip}}"
MAXMIND_ENV_FILE="${ICED_MAXMIND_ENV_FILE:-}"

if [[ -n "${MAXMIND_ENV_FILE}" && -f "${MAXMIND_ENV_FILE}" ]]; then
  # shellcheck disable=SC1090
  source "${MAXMIND_ENV_FILE}"
fi

mkdir -p "${GEOIP_DIR}"

# 1. Official Tor Project bulk exit list (no account required)
tor_tmp="${GEOIP_DIR}/.tor-exit-nodes.txt.tmp.$$"
if curl -fsSL --connect-timeout 10 --max-time 30 -o "${tor_tmp}" "https://check.torproject.org/torbulkexitlist"; then
  # An error page or a cut-off list would replace the last good copy. Tor has over 1,000 exits.
  if [[ "$(grep -c . "${tor_tmp}")" -ge 100 ]] \
    && ! grep -qvE '^([0-9]{1,3}(\.[0-9]{1,3}){3}|[0-9A-Fa-f:]+)?$' "${tor_tmp}"; then
    chmod 0644 "${tor_tmp}"
    mv -f "${tor_tmp}" "${GEOIP_DIR}/tor-exit-nodes.txt"
    echo "[ok] updated tor-exit-nodes.txt ($(wc -l < "${GEOIP_DIR}/tor-exit-nodes.txt") IPs)"
  else
    rm -f "${tor_tmp}"
    echo "[warn] the Tor exit node list is damaged; keeping existing snapshot" >&2
  fi
else
  rm -f "${tor_tmp}"
  echo "[warn] failed to fetch Tor exit node list; keeping existing snapshot" >&2
fi

# 2. MaxMind GeoLite2-Country.mmdb (requires Account ID + License Key)
if [[ -n "${MAXMIND_ACCOUNT_ID:-}" && -n "${MAXMIND_LICENSE_KEY:-}" ]]; then
  # Same file system as the target, so the API never sees a half-copied database
  tmp_dir="$(mktemp -d "${GEOIP_DIR}/.tmp.XXXXXX")"
  trap 'rm -rf "${tmp_dir}"' EXIT

  download_mmdb() {
    local edition="$1"
    local out_file="$2"
    local url="https://download.maxmind.com/geoip/databases/${edition}/download?suffix=tar.gz"
    if curl -fsSL --connect-timeout 15 --max-time 90 \
      -u "${MAXMIND_ACCOUNT_ID}:${MAXMIND_LICENSE_KEY}" \
      -o "${tmp_dir}/${edition}.tar.gz" "${url}"; then
      tar -xzf "${tmp_dir}/${edition}.tar.gz" -C "${tmp_dir}"
      local found
      found="$(find "${tmp_dir}" -name "${edition}.mmdb" -type f | head -n 1 || true)"
      if [[ -n "${found}" && -s "${found}" ]]; then
        chmod 0644 "${found}"
        mv -f "${found}" "${GEOIP_DIR}/${out_file}"
        echo "[ok] updated ${out_file} ($(du -h "${GEOIP_DIR}/${out_file}" | awk '{print $1}'))"
        return 0
      fi
    fi
    return 1
  }

  if ! download_mmdb "GeoLite2-Country" "GeoLite2-Country.mmdb"; then
    echo "[warn] failed to download GeoLite2-Country.mmdb (check MaxMind Account ID / License Key)" >&2
  fi

  # Optional: GeoIP2-Anonymous-IP if the account has a commercial Anonymous IP license
  download_mmdb "GeoIP2-Anonymous-IP" "GeoIP2-Anonymous-IP.mmdb" 2>/dev/null || true
else
  echo "[info] MAXMIND_ACCOUNT_ID / MAXMIND_LICENSE_KEY not set — skipping MaxMind MMDB download."
fi
