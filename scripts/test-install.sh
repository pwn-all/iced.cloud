#!/usr/bin/env bash
# The stubs are written unexpanded, and the checks call their functions by name:
# shellcheck disable=SC2016,SC2329
set -euo pipefail

# Runs install.sh several times in a throwaway container, with stubs for everything that would
# download, install or start something. Usage: scripts/test-install.sh [path to install.sh]

if [[ "${1:-}" != "--inside" ]]; then
  root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
  installer="$(realpath "${1:-${root}/scripts/install.sh}")"
  exec docker run --rm --network none -v "${root}:/repo:ro" -v "${installer}:/installer.sh:ro" \
    debian:12-slim bash /repo/scripts/test-install.sh --inside
fi

APP=/opt/app
STUBS=/stubs
FAILED=0
# The version that the installer sets up unless told otherwise; the stub of git names it too
RELEASE="$(sed -n 's/^ICED_VERSION="${ICED_VERSION:-\(.*\)}"$/v\1/p' /installer.sh)"
export RELEASE
mkdir -p "${STUBS}" /etc/caddy /etc/redis /etc/systemd/system
export PATH="${STUBS}:${PATH}"

stub() { printf '#!/bin/bash\n%s\n' "$2" > "${STUBS}/$1"; chmod +x "${STUBS}/$1"; }
for name in sysctl sleep gpg; do stub "${name}" 'exit 0'; done
stub systemctl 'echo "systemctl $*" >> /tmp/calls.log'
stub ip '[[ -z "${HAS_IPV6:-}" ]] || echo "default via fe80::1 dev eth0"'
stub ldd '[[ -z "${OLD_LIBC:-}" ]] || echo "libc.so.6: version GLIBC_2.99 not found"'
stub dpkg-query 'cat /tmp/conffiles 2>/dev/null'
stub apt-get '
case "$*" in
  *valkey-server*) exit 1 ;;
  *redis-server*) mv /tmp/redis-server /stubs/; echo "save 900 1" > /etc/redis/redis.conf ;;
esac'
stub node 'echo v26.0.0'
stub caddy 'exit 0'
stub redis-server 'echo "Redis server v=${REDIS_VERSION:-7.0.15} sha=0"'
stub su 'cat >/dev/null 2>&1 </dev/null; echo 1'
stub openssl 'shift; [[ "$1" == -hex ]] && head -c 32 /dev/urandom | od -An -v -tx1 | tr -d " \n" || head -c 32 /dev/urandom | base64'
stub docker '
case "$*" in
  "compose pull") [[ -z "${NO_IMAGES:-}" ]] ;;
  "compose config") printf "name: app\nnetworks:\n  public:\n    enable_ipv6: %s\n" "$(sed -n s/^ICED_DOCKER_IPV6=//p .env)" ;;
  "network inspect"*) [[ "$*" == *" app_public" && -n "${NET_IPV6:-}" ]] && echo "${NET_IPV6}" ;;
  version*) echo 29.1.3 ;;
  *) echo "docker $*" >> /tmp/calls.log ;;
esac'
stub git '
case "$*" in
  clone*--branch*) exit 128 ;;
  clone*) cp -r "${FRESH}" "${!#}" ;;
  *"tag --points-at"*) echo "${CHECKOUT_TAG:-}" ;;
  *describe*) echo "${RELEASE}-3-gabcdef" ;;
esac'
# Answers the release downloads and shows the finished site
stub curl '
out=/dev/stdout; url=""; format=""; fail=0; insecure=0; code=200; body=""
while [[ $# -gt 0 ]]; do case "$1" in
  -o) out="$2"; shift ;; -w) format="$2"; shift ;; -k) insecure=1 ;; -d|-H|-X) shift ;;
  --config) url="$(sed -n "s/^url = \"\(.*\)\"$/\1/p")"; shift ;; -f*) fail=1 ;; http*) url="$1" ;;
esac; shift; done
case "${url}" in
  */SHA256SUMS) [[ -z "${NO_RELEASE:-}" ]] || exit 22
    (cd "$(dirname "${out}")" && cp /release/* . && sha256sum *.tar.gz > SHA256SUMS); exit ;;
  */releases/download/*) exit 0 ;;
  */releases/latest) [[ -n "${LATEST:-}" ]] || exit 22; body="{ \"tag_name\": \"${LATEST}\" }" ;;
  */online-valid.csv.gz) echo "${url}" > /tmp/phishtank; [[ -e /tmp/feed.csv ]] || exit 22; gzip -c /tmp/feed.csv > "${out}"; exit ;;
  */urlhaus-filter-domains-online.txt) [[ -e /tmp/feed ]] || exit 22; body="$(cat /tmp/feed)" ;;
  */readyz) body="{\"status\":\"ready\"}"; [[ -z "${NOT_READY:-}" ]] || { code=503; body="{\"status\":\"degraded\"}"; } ;;
  */torbulkexitlist) [[ -e /tmp/tor ]] || exit 22; body="$(cat /tmp/tor)" ;;
  */api/v1/links/preview) code="${PREVIEW_CODE:-403}" ;;
  https://*.example/|https://localhost/) body="<link href=/_app/immutable/start.js>" ;;
  *) exit 22 ;;
esac
[[ "${url}" != https://localhost/* || "${insecure}" -eq 1 ]] || exit 60
[[ -z "${WRONG_PAGE:-}" ]] || { code=200; body="<h1>It works!</h1>"; }
[[ "${fail}" -eq 0 || "${code}" -lt 400 ]] || exit 22
echo "${body}" > "${out}"
[[ -z "${format}" ]] || echo -n "${code}"'
mkdir -p /release /tmp/r/build && touch /tmp/r/iced-api
tar -czf "/release/iced-api-${RELEASE}-linux-x86_64.tar.gz" -C /tmp/r iced-api
tar -czf "/release/iced-web-${RELEASE}-node26.tar.gz" -C /tmp/r build

check() { # description, command...
  local what="$1"; shift
  if "$@"; then echo "ok   ${what}"; else echo "FAIL ${what}"; FAILED=1; fi
}
run() { : > /tmp/calls.log; (cd "${APP}" && bash /installer.sh --non-interactive --skip-cron --skip-sysctl "$@") > /tmp/out.log 2>&1; }
fails() { ! run "$@"; }
has() { grep -qxF -- "$1" "${APP}/.env"; }
called() { grep -qF -- "$1" /tmp/calls.log; }
says() { grep -qF -- "$1" /tmp/out.log; }
# Neither the settings nor a service may change
refuses() { # text of the error, options...
  local text="$1" before; shift
  before="$(cat "${APP}"/.env* /etc/caddy/* 2>/dev/null | sha256sum)"
  fails "$@" && says "${text}" && [[ ! -s /tmp/calls.log ]] \
    && [[ "$(cat "${APP}"/.env* /etc/caddy/* 2>/dev/null | sha256sum)" == "${before}" ]]
}
value() { sed -n "s/^$1=//p" "${APP}/.env"; }
fresh() {
  rm -rf "${APP}"; mkdir -p "${APP}/scripts"
  cp -R /repo/docker-compose.yml /repo/Cargo.toml /repo/infrastructure "${APP}/"
  # No feeds in this test, and the stub for curl does not know them
  printf '#!/bin/bash\n' > "${APP}/infrastructure/reputation/update-feeds.sh"
  mkdir "${APP}/crates"; cp /repo/scripts/update-geoip.sh "${APP}/scripts/"
}

relay_tuning() {
  local host="${APP}/infrastructure/sysctl/99-iced-wss.conf" compose="${APP}/docker-compose.yml"
  grep -qxF 'net.core.default_qdisc = fq' "${host}" || return 1
  grep -qxF 'net.ipv4.tcp_congestion_control = bbr' "${host}" || return 1
  for setting in 'tcp_rmem = 4096 131072 16777216' 'tcp_wmem = 4096 16384 16777216'; do
    grep -qxF "net.ipv4.${setting}" "${host}" || return 1
    grep -qxF "  net.ipv4.${setting/ =/:}" "${compose}" || return 1
  done
  sed -n '/^  api:/,/^  [a-z]/p' "${compose}" | grep -qxF '    sysctls: *relay-sysctls' || return 1
  sed -n '/^  caddy:/,/^  [a-z]/p' "${compose}" | grep -qxF '      <<: *relay-sysctls'
}

nginx_buffers() {
  local site="${APP}/infrastructure/nginx/iced.cloud.conf"
  sed -n '/proxy_pass http:\/\/iced_web;/,/^    }/p' "${site}" | grep -qw 'proxy_max_temp_file_size 0;' || return 1
  ! grep -qw proxy_busy_buffers_size "${site}"
}

nginx_headers() {
  local site="${APP}/infrastructure/nginx/iced.cloud.conf" header
  for header in Strict-Transport-Security X-Content-Type-Options Referrer-Policy X-Frame-Options Permissions-Policy; do
    grep -q "^    add_header ${header} .* always;" "${site}" || return 1
    grep -qxF "    proxy_hide_header ${header};" "${site}" || return 1
  done
}

nginx_compression() {
  local site="${APP}/infrastructure/nginx/iced.cloud.conf"
  grep -qxF '    gzip on;' "${site}" &&
    grep -qxF '    gzip_vary on;' "${site}" &&
    grep -qxF '    gzip_types application/json application/manifest+json;' "${site}"
}

quic_buffers() {
  local host="${APP}/infrastructure/sysctl/99-iced-wss.conf" setting limit
  for setting in rmem_max wmem_max; do
    limit="$(sed -n "s/^net.core.${setting} = //p" "${host}")"
    (( limit >= 7 * 1024 * 1024 )) || return 1
  done
}

caddy_ports() {
  sed -n '/^  caddy:/,/^  [a-z]/p' "${APP}/docker-compose.yml" | grep -qxF '      net.ipv4.ip_local_port_range: 1024 65535' || return 1
  sed -n '/^  caddy:/,/^  [a-z]/p' "${APP}/docker-compose.yml" | grep -qxF '      net.ipv4.tcp_tw_reuse: 1'
}

relay_capacity() {
  local profile
  for profile in small medium large xl; do
    run --domain one.example --profile "${profile}" || return 1
    local pairs api proxy
    pairs="$(value ICED_RELAY_MAX_PAIRS)"
    api="$(value ICED_API_MEM_LIMIT)"
    proxy="$(value ICED_CADDY_MEM_LIMIT)"
    (( pairs > 0 && pairs * 6 <= ${proxy%M} / 2 && pairs * 6 <= ${api%M} / 2 )) || return 1
  done
  (( pairs >= 80 )) || return 1
  run --profile small && has ICED_RELAY_MAX_PAIRS=21 || return 1
  sed -i 's/^ICED_RELAY_MAX_PAIRS=.*/ICED_RELAY_MAX_PAIRS=75/' "${APP}/.env"
  run --profile medium && has ICED_RELAY_MAX_PAIRS=75 || return 1
  ICED_RELAY_MAX_PAIRS=80 run --profile small && has ICED_RELAY_MAX_PAIRS=80
}

active_queue() {
  mkdir -p /etc/sysctl.d
  stub tc 'echo "tc $*" >> /tmp/calls.log; echo "qdisc ${QUEUE} 0: root"'
  local -x HAS_IPV6=1
  for queue in fq_codel fq; do
    : > /tmp/calls.log
    (cd "${APP}" && QUEUE="${queue}" bash /installer.sh --domain one.example --non-interactive --skip-cron) >/tmp/out.log 2>&1 || return 1
    [[ "$(grep '^tc ' /tmp/calls.log)" == "tc qdisc show dev eth0" ]] || return 1
    if [[ "${queue}" == fq_codel ]]; then
      says "eth0 still uses fq_codel" || return 1
    else
      ! says "eth0 still uses" || return 1
    fi
  done
}

fresh
check "setting fq reports existing queues without replacing them" active_queue
fresh
check "relay pairs fit both budgets and preserve operator overrides" relay_capacity
fresh
check "the host and both relay services have WAN TCP settings" relay_tuning
check "Nginx keeps slow web responses off disk and streams relay frames" nginx_buffers
check "Nginx sends one copy of each shared API header" nginx_headers
check "Nginx varies compressed pages and covers JSON and the manifest" nginx_compression
check "Caddy can request both 7 MiB QUIC buffers" quic_buffers
check "Caddy can reuse upstream ports across the Docker bridge" caddy_ports
check "first run succeeds" run --domain one.example --profile large
check "mode and profile are recorded" has "ICED_RESOURCE_PROFILE=large"
secret="$(value ICED_MASTER_KEK_HEX)"; pg="$(value POSTGRES_PASSWORD)"

# What an operator changes by hand
sed -i -E 's/^ICED_KEK_VERSION=.*/ICED_KEK_VERSION=2/; s/^ICED_STUN_SERVERS=.*/ICED_STUN_SERVERS=/;
  s/^ICED_REGISTRATION_ENABLED=.*/ICED_REGISTRATION_ENABLED=true/; s/^ICED_RDAP_ENABLED=.*/ICED_RDAP_ENABLED=false/;
  s|^ICED_ALLOWED_ORIGINS=.*|ICED_ALLOWED_ORIGINS=https://One.example,https://one.example.org,https://app.example|' "${APP}/.env"
cat >> "${APP}/.env" <<'EOF'
ICED_TURN_SHARED_SECRET=turn secret with spaces
ICED_METRICS_TOKEN=metrics-token
ICED_PHISHTANK_KEY="$(touch /tmp/executed)"
EOF

ICED_VERSION=1.2.0 check "second run without a domain succeeds" run --profile small
for line in ICED_DOMAIN=one.example ICED_PUBLIC_BASE_URL=https://one.example ICED_KEK_VERSION=2 ICED_STUN_SERVERS= \
  ICED_REGISTRATION_ENABLED=true ICED_RDAP_ENABLED=false ICED_METRICS_TOKEN=metrics-token \
  "ICED_ALLOWED_ORIGINS=https://one.example,https://one.example.org,https://app.example" "ICED_TURN_SHARED_SECRET=turn secret with spaces" \
  "ICED_MASTER_KEK_HEX=${secret}" "POSTGRES_PASSWORD=${pg}" ICED_VERSION=1.2.0 ICED_RESOURCE_PROFILE=small; do
  check "second run has ${line%%=*}" has "${line}"
done
check "no key is written twice" test -z "$(sed -n 's/=.*//p' "${APP}/.env" | sort | uniq -d)"
check "nothing in .env is executed" test ! -e /tmp/executed
check ".env stays private" test "$(stat -c %a "${APP}/.env")" = 600

LATEST=v9.8.7 check "latest is accepted" run --version latest
check "as the version of the newest release" has ICED_VERSION=9.8.7
check "which the older files do not match" says "is not a checkout of v9.8.7"
check "latest needs an answer from GitHub" refuses "Could not look up the latest release" --version latest

check "a new domain is accepted" run --domain two.example
check "the web address follows the domain" has "ICED_PUBLIC_BASE_URL=https://two.example"
check "passkeys follow the domain" has "ICED_WEBAUTHN_RP_ID=two.example"
check "other origins stay" has "ICED_ALLOWED_ORIGINS=https://two.example,https://one.example.org,https://app.example"

tor_list="${APP}/data/geoip/tor-exit-nodes.txt"
refresh_tor() { bash "${APP}/scripts/update-geoip.sh" "${APP}/data/geoip" > /tmp/out.log 2>&1; }
printf '192.0.2.%s\n' {1..200} > /tmp/tor
check "a list of Tor exits is stored" refresh_tor
cp /tmp/tor /tmp/tor.good
check "completely" cmp -s /tmp/tor.good "${tor_list}"
for bad in '<html>maintenance</html>' 192.0.2.1 "$(cat /tmp/tor.good; echo '<html>')"; do
  echo "${bad}" > /tmp/tor
  check "a damaged one is not an error" refresh_tor
  check "but the good one stays" cmp -s /tmp/tor.good "${tor_list}"
done
rm /tmp/tor

# Whatever the file looks like, the key that reads the links must survive
cp "${APP}/.env" /tmp/good.env
for form in "  ICED_MASTER_KEK_HEX=${secret}" "export ICED_MASTER_KEK_HEX=\"${secret}\"" "ICED_MASTER_KEK_HEX='${secret}' # keep" \
  "ICED_MASTER_KEK_HEX=${secret}"$'\r'; do
  sed '/^ICED_MASTER_KEK_HEX=/d' /tmp/good.env > "${APP}/.env"; echo "${form}" >> "${APP}/.env"
  check "the master key survives as: ${form/${secret}/KEY}" eval 'run && has "ICED_MASTER_KEK_HEX=${secret}"'
done
other="$(openssl rand -hex 32)"
unclear="Cannot tell which ICED_MASTER_KEK_HEX"
{ cat /tmp/good.env; echo "ICED_MASTER_KEK_HEX=${other}"; } > "${APP}/.env"
check "two different master keys stop the run" refuses "${unclear}"
sed "s/^ICED_MASTER_KEK_HEX=/ICED_MASTER_KEK_HEX: /" /tmp/good.env > "${APP}/.env"
check "a master key in another notation stops the run" refuses "${unclear}"
sed "s/^ICED_MASTER_KEK_HEX=.*/ICED_MASTER_KEK_HEX=tooshort/" /tmp/good.env > "${APP}/.env"
check "a damaged master key stops the run" refuses "${unclear}"
grep -v '^ICED_MASTER_KEK_HEX=' /tmp/good.env > "${APP}/.env"
check "a master key that is only in the backup stops the run" refuses "Restore that file"
rm "${APP}/.env.previous"
check "a file without a master key is replaced" run
check "but kept as a backup" grep -qxF "ICED_METRICS_TOKEN=metrics-token" "${APP}/.env.previous"
cp /tmp/good.env "${APP}/.env"
sed "s/^ICED_MASTER_KEK_HEX=.*/ICED_MASTER_KEK_HEX=${other}/" /tmp/good.env > "${APP}/.env.previous"
check "a run beside a backup with another master key succeeds" run
check "that backup stays" eval 'grep -qxF "ICED_MASTER_KEK_HEX=${other}" "${APP}"/.env.previous.*'

HAS_IPV6=1 NET_IPV6=false check "a server with IPv6 keeps the setting of the first run" run
check "and its network" eval '! called "compose down"'
sed -i 's/^ICED_DOCKER_IPV6=.*/ICED_DOCKER_IPV6=true/' "${APP}/.env"
NET_IPV6=false check "a changed network setting is applied" run
check "after the containers left the old network" called "docker compose down"
NET_IPV6=true check "the next run succeeds" run
check "and does not stop the containers" eval '! called "compose down"'

NOT_READY=1 check "an unreachable site is an error" fails
WRONG_PAGE=1 check "another site at this address is an error" fails
PREVIEW_CODE=200 check "a site without link checks is an error" fails
# The images of a release beside the Compose file of another one
outdated="is not a checkout of ${RELEASE}"
CHECKOUT_TAG=v1.0.0 check "an older checkout does not stop an update" run
check "but is named at the start" says "${outdated}"
check "and at the end" says "${RELEASE}-3-gabcdef, not ${RELEASE}"
check "its files stay" cmp -s /repo/docker-compose.yml "${APP}/docker-compose.yml"
CHECKOUT_TAG="${RELEASE}" check "the checkout of the release is fine" eval 'run && ! says "${outdated}" && ! says "not ${RELEASE}"'
check "so is a build of what is there" eval 'run --build && ! says "${outdated}" && ! says "not ${RELEASE}"'
NO_IMAGES=1 CHECKOUT_TAG=v1.0.0 check "missing images do not build another version" fails
NO_IMAGES=1 CHECKOUT_TAG="${RELEASE}" check "missing images are built from the same version" run
check "the summary names the source" eval 'says "local source build" && says "(${RELEASE}-3-gabcdef)"'

fresh; FRESH="$(mktemp -d)/app"; export FRESH; mv "${APP}" "${FRESH}"
missing_release() { (cd / && bash /installer.sh --non-interactive --skip-cron --skip-sysctl --dir "${APP}" --version 9.9.9) >/tmp/out.log 2>&1; }
check "a missing release is an error" eval '! missing_release'
check "no other version is installed instead" test ! -e "${APP}/.env"

echo 'export ICED_PHISHTANK_KEY="abc123" # feed' > /tmp/feeds.env
refresh_feeds() { ICED_REPUTATION_FEED_DIR=/tmp/feeds ICED_ENV_FILE=/tmp/feeds.env bash /repo/infrastructure/reputation/update-feeds.sh > /tmp/out.log 2>&1; }
stored() { cmp -s /tmp/feed "/tmp/feeds/urlhaus-domains.txt"; }
refresh_feeds
check "the feed update reads a quoted key" grep -q "/data/abc123/online-valid" /tmp/phishtank
header='# Title: Online Malicious Domains'
for list in "${header}"$'\n1.example.org\n2.example.org\n::ffff:b2a2:ecde' "0.0.0.0 bad.example.org"$'\r' '||bad.example.org^' \
  'https://bad.example.org/login?a=1' "${header}"; do
  echo "${list}" > /tmp/feed
  check "a feed is stored: ${list##*$'\n'}" eval 'refresh_feeds && stored'
done
printf '%s\n' "${header}" {1..50}.example.org > /tmp/feed; refresh_feeds; cp /tmp/feed /tmp/feed.good
for bad in $'<!doctype html>\n<title>Maintenance</title>\n<p>\nback soon' '404: Not Found' '{"error":"rate limit"}' ''; do
  echo "${bad}" > /tmp/feed
  check "a page instead of a feed is not an error" refresh_feeds
  check "but the good feed stays" cmp -s /tmp/feed.good /tmp/feeds/urlhaus-domains.txt
done
printf '%s\n' phish_id,url,phish_detail_url '1,"https://bad.example.org/",x' > /tmp/feed.csv; refresh_feeds; cp /tmp/feed.csv /tmp/feed.good
echo '<html>' > /tmp/feed.csv
check "a page instead of the PhishTank list is not an error" refresh_feeds
check "but the good list stays" cmp -s /tmp/feed.good /tmp/feeds/phishtank.csv
rm /tmp/feed /tmp/feed.csv

# --dir wins over the checkout this runs in, also as a relative path
fresh
named="$(mktemp -d)/named"; cp -R "${APP}" "${named}"; chmod -R a+rX "$(dirname "${named}")"
check "--dir works inside another checkout" run --domain one.example --dir "$(realpath --relative-to="${APP}" "${named}")"
check "and only the named directory is used" test -f "${named}/.env" -a ! -e "${APP}/.env"

fresh
check "localhost works with the certificate of Caddy itself" run --domain localhost

fresh
echo "save 900 1" > /etc/redis/redis.conf
check "a foreign Redis stops a native install" refuses "belongs to an existing Valkey/Redis" --mode binary --domain one.example
check "its configuration is untouched" test "$(cat /etc/redis/redis.conf)" = "save 900 1"
rm /etc/redis/redis.conf

caddyfile=/etc/caddy/Caddyfile
stock=':80 {
	root * /usr/share/caddy
	file_server
}'
hand="was written by hand"
for sites in 'blog.example { respond hi }' "${stock}"$'\nblog.example {\n\trespond hi\n}' \
  $'app.example {\n\treverse_proxy 127.0.0.1:8080\n}'; do
  echo "${sites}" > "${caddyfile}"
  check "foreign Caddy sites stop a native install" refuses "${hand}" --mode binary --domain one.example
done
echo "${stock}" > "${caddyfile}"
echo " ${caddyfile} $(md5sum < "${caddyfile}" | cut -d ' ' -f 1)" > /tmp/conffiles

REDIS_VERSION=6.0.16 check "a Redis without GETDEL is refused" fails --mode binary --domain one.example
OLD_LIBC=1 check "a binary for newer system libraries is refused" fails --mode binary --domain one.example
check "before any service changes" test ! -s /tmp/calls.log
mv "${STUBS}/redis-server" /tmp/
NO_RELEASE=1 check "a native install without its release fails" fails --mode binary --domain one.example
check "after it installed Redis" test -f /etc/redis/redis.conf
check "the next try runs to the end over the Caddyfile of the package" run --mode binary --domain one.example --profile small
check "it reports success" says "is LIVE"
for unit in iced-api iced-web; do
  check "${unit} does not run as root" grep -qx "DynamicUser=yes" "/etc/systemd/system/${unit}.service"
done
touch "${APP}/web/.local" "${APP}/web/build/stale"
stub tar '
/bin/tar "$@" || exit 1
if [[ "${!#}" == */.new-release/web ]]; then stat -c %i "${!#}/build" > /tmp/staged-inode; fi'
check "a native install stays native" run --profile small
check "the staged web tree moves into place without copying or losing local files" eval '
  [[ "$(stat -c %i "${APP}/web/build")" == "$(cat /tmp/staged-inode)" &&
     -f "${APP}/web/.local" && ! -e "${APP}/web/build/stale" ]]'
rm "${STUBS}/tar"
check "its database address stays local" grep -q "@127.0.0.1:5432/" "${APP}/.env"
check "an unchanged store keeps running" eval '! called "restart redis-server"'
NO_RELEASE=1 check "a missing download is an error" fails
check "and no running service was touched" test ! -s /tmp/calls.log
check "another profile succeeds" run --profile large
check "and restarts the store" called "restart redis-server"

mkdir -p "${APP}/apps/web"; touch "${APP}/apps/web/package.json" "${APP}/scripts/build-web-crypto.sh"
printf 'name = "wasm-bindgen"\nversion = "9.9.9"\n' > "${APP}/Cargo.lock"
stub cargo 'echo "cargo $*" >> /tmp/calls.log; mkdir -p target/release && touch target/release/iced-api'
stub rustup 'exit 0'
stub wasm-bindgen 'echo "wasm-bindgen 0.0.1"'
stub pnpm '
case "$*" in
  install*) mkdir -p node_modules/qrcode node_modules/vite ;;
  "run build") mkdir -p build && touch build/index.js ;;
  "prune --prod") rm -r node_modules/vite ;;
esac'
OLD_LIBC=1 check "a native build from source succeeds" run --build
check "with the binding tool of its own sources" called "cargo install --locked wasm-bindgen-cli --version 9.9.9"
check "with the packages that the web service loads" test -f "${APP}/web/build/index.js" -a -d "${APP}/web/node_modules/qrcode"
check "and without the build tools" test ! -e "${APP}/web/node_modules/vite"

check "an unchanged Caddyfile follows the domain" run --domain two.example
check "with the new site" grep -qx "two.example {" "${caddyfile}"
check "its logs leave out who asked for what" eval 'grep -qF "exclude http.log.error" "${caddyfile}" && grep -qF "request delete" "${caddyfile}"'
# As released up to 1.1.0
sed -i '1d; /^    log default {/,/^    }/d' "${caddyfile}"
check "one from an earlier installer does too" run --domain one.example
check "again with the new site" grep -qx "one.example {" "${caddyfile}"
echo '# mine' >> "${caddyfile}"
check "a Caddyfile changed by hand does not stop a rerun" run
check "and stays" grep -qx '# mine' "${caddyfile}"
check "it stops a new domain" refuses "${hand}" --domain three.example
sed -i 's/^one.example {/three.example {/' "${caddyfile}"
check "until the file has that domain" run --domain three.example
check "which keeps the change by hand" grep -qx '# mine' "${caddyfile}"

exit "${FAILED}"
