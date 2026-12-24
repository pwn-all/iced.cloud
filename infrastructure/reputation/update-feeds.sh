#!/usr/bin/env bash
set -euo pipefail

# Out-of-band atomic threat-intelligence feed updater for iced.cloud.
# Runs under its own systemd timer so iced-api stays ProtectSystem=strict with ReadOnlyPaths.

FEED_DIR="${ICED_REPUTATION_FEED_DIR:-/var/lib/iced/reputation}"
MAX_BYTES="${ICED_FEED_MAX_BYTES:-41943040}" # 40 MiB cap per feed
CURL_OPTS=(
  --fail
  --silent
  --show-error
  --location
  --max-redirs 3
  --connect-timeout 10
  --max-time 60
  --max-filesize "${MAX_BYTES}"
  -A "iced-cloud-threat-feeds/1.0"
)

mkdir -p "${FEED_DIR}"

# Domains (also as hosts or adblock lines), IPv6 addresses and URLs
FEED_ENTRY='^(((0\.0\.0\.0|127\.0\.0\.1|::1?)[[:space:]]+)?(\|\||\*\.)?[[:alnum:]_-]+(\.[[:alnum:]_-]+)+\.?\^?|[0-9A-Fa-f:]*:[0-9A-Fa-f:]+|https?://[^[:space:]<>"]+)[[:space:]]*$'
CSV_ENTRY='^(phish_id|[0-9]+),'

# An error page would replace the last good copy, as with the Tor list in update-geoip.sh. Feeds may
# be short, or empty but for their header, and real ones have a few odd lines: most must be entries.
store_feed() { # file, name, pattern of an entry
  local file="$1" name="$2" entries others
  entries="$(LC_ALL=C grep -acE "$3" "${file}" || true)"
  others="$(LC_ALL=C grep -avE "$3" "${file}" | LC_ALL=C grep -acvE '^[[:space:]]*([#!;].*)?$' || true)"
  if grep -aq '[^[:space:]]' "${file}" && ((entries > others || others == 0)); then
    chmod 0644 "${file}" # Public data, and the API runs as another user
    mv -f "${file}" "${FEED_DIR}/${name}"
    echo "[ok] updated ${name} (${entries} entries)"
  else
    rm -f "${file}"
    echo "[warn] ${name} is damaged; keeping previous snapshot" >&2
    return 1
  fi
}

fetch_atomic() {
  local name="$1"
  local url="$2"
  local tmp="${FEED_DIR}/.${name}.tmp.$$"

  if curl "${CURL_OPTS[@]}" -o "${tmp}" "${url}"; then
    store_feed "${tmp}" "${name}" "${FEED_ENTRY}"
  else
    rm -f "${tmp}"
    echo "[warn] failed to fetch ${name} from ${url}, keeping previous snapshot" >&2
    return 1
  fi
}

# 1. URLhaus active online malware domains (updated hourly via malware-filter from abuse.ch URLhaus API)
fetch_atomic "urlhaus-domains.txt" "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-domains-online.txt" || true

# 2. Phishing.Database active phishing domains (MIT license)
fetch_atomic "phishing-domains.txt" "https://phish.co.za/latest/phishing-domains-ACTIVE.txt" || true

# 3. Phishing Army aggregated phishing blocklist
fetch_atomic "phishing-army.txt" "https://phishing.army/download/phishing_army_blocklist.txt" || true

# 4. Curben malware-filter phishing domains
fetch_atomic "malware-filter-phishing.txt" "https://malware-filter.gitlab.io/malware-filter/phishing-filter-domains.txt" || true

# 5. Optional: OpenPhish feed (enable only if compliant with OpenPhish terms for your deployment)
if [[ "${ICED_ENABLE_OPENPHISH_FEED:-0}" == "1" ]]; then
  fetch_atomic "openphish.txt" "https://openphish.com/feed.txt" || true
fi

# 6. Optional: PhishTank verified online CSV (uses ICED_PHISHTANK_KEY, or the one in ICED_ENV_FILE)
if [[ -z "${ICED_PHISHTANK_KEY:-}" && -r "${ICED_ENV_FILE:-}" ]]; then
  ICED_PHISHTANK_KEY="$(sed -nE "s/^[[:space:]]*(export[[:space:]]+)?ICED_PHISHTANK_KEY=[\"']?([A-Za-z0-9]+).*/\2/p" "${ICED_ENV_FILE}" | tail -n 1)"
fi
if [[ -n "${ICED_PHISHTANK_KEY:-}" ]]; then
  tmp_gz="${FEED_DIR}/.phishtank.csv.gz.tmp.$$"
  tmp_csv="${FEED_DIR}/.phishtank.csv.tmp.$$"
  # The address contains the key, and every local user can read the arguments of a process
  if printf 'url = "https://data.phishtank.com/data/%s/online-valid.csv.gz"\n' "${ICED_PHISHTANK_KEY}" \
    | curl "${CURL_OPTS[@]}" -o "${tmp_gz}" --config -; then
    if gzip -dc "${tmp_gz}" > "${tmp_csv}"; then
      store_feed "${tmp_csv}" "phishtank.csv" "${CSV_ENTRY}" || true
    else
      rm -f "${tmp_csv}"
      echo "[warn] failed to decompress phishtank.csv.gz" >&2
    fi
  fi
  rm -f "${tmp_gz}"
fi
