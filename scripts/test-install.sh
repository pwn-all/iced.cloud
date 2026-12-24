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
mkdir -p "${STUBS}" /etc/caddy /etc/redis /etc/systemd/system
export PATH="${STUBS}:${PATH}"

stub() { printf '#!/bin/bash\n%s\n' "$2" > "${STUBS}/$1"; chmod +x "${STUBS}/$1"; }
for name in apt-get systemctl sysctl sleep gpg; do stub "${name}" 'exit 0'; done
stub ip 'exit 0'
stub node 'echo v26.0.0'
stub caddy 'exit 0'
stub redis-server 'echo "Redis server v=${REDIS_VERSION:-7.0.15} sha=0"'
stub su 'cat >/dev/null 2>&1 </dev/null; echo 1'
stub openssl 'shift; [[ "$1" == -hex ]] && head -c 32 /dev/urandom | od -An -v -tx1 | tr -d " \n" || head -c 32 /dev/urandom | base64'
stub docker 'if [[ "$*" == "compose pull" ]]; then [[ -z "${NO_IMAGES:-}" ]]; else echo "docker $*" >> /tmp/docker.log; fi'
stub git 'if [[ "$1" == clone ]]; then [[ "$*" != *--branch* ]] || exit 128; cp -r "${FRESH}" "${!#}"; elif [[ "$*" == *"tag --points-at"* ]]; then echo "${CHECKOUT_TAG:-}"; fi'
# Answers the release downloads and the readiness check
stub curl '
out=""; url=""
while [[ $# -gt 0 ]]; do case "$1" in -o) out="$2"; shift ;; http*) url="$1" ;; esac; shift; done
case "${url}" in
  */SHA256SUMS) (cd "$(dirname "${out}")" && cp /release/* . && sha256sum *.tar.gz > SHA256SUMS) ;;
  */releases/download/*) exit 0 ;;
  */readyz) [[ -z "${NOT_READY:-}" ]] && echo "{\"ready\":true}" ;;
  *) exit 22 ;;
esac'
mkdir -p /release /tmp/r/build && touch /tmp/r/iced-api
tar -czf /release/iced-api-v1.1.0-linux-x86_64.tar.gz -C /tmp/r iced-api
tar -czf /release/iced-web-v1.1.0-node26.tar.gz -C /tmp/r build

check() { # description, command...
  local what="$1"; shift
  if "$@"; then echo "ok   ${what}"; else echo "FAIL ${what}"; FAILED=1; fi
}
run() { (cd "${APP}" && bash /installer.sh --non-interactive --skip-cron --skip-sysctl "$@") > /tmp/out.log 2>&1; }
fails() { ! run "$@"; }
has() { grep -qxF -- "$1" "${APP}/.env"; }
value() { sed -n "s/^$1=//p" "${APP}/.env"; }
fresh() {
  rm -rf "${APP}"; mkdir -p "${APP}/scripts"
  cp -R /repo/docker-compose.yml /repo/Cargo.toml /repo/infrastructure "${APP}/"
  mkdir "${APP}/crates"; cp /repo/scripts/update-geoip.sh "${APP}/scripts/"
}

fresh
check "first run succeeds" run --domain one.example --profile large
check "mode and profile are recorded" has "ICED_RESOURCE_PROFILE=large"
secret="$(value ICED_MASTER_KEK_HEX)"; pg="$(value POSTGRES_PASSWORD)"

# What an operator changes by hand
sed -i -E 's/^ICED_KEK_VERSION=.*/ICED_KEK_VERSION=2/; s/^ICED_STUN_SERVERS=.*/ICED_STUN_SERVERS=/;
  s/^ICED_REGISTRATION_ENABLED=.*/ICED_REGISTRATION_ENABLED=true/; s/^ICED_RDAP_ENABLED=.*/ICED_RDAP_ENABLED=false/;
  s|^ICED_ALLOWED_ORIGINS=.*|ICED_ALLOWED_ORIGINS=https://one.example,https://app.example|' "${APP}/.env"
cat >> "${APP}/.env" <<'EOF'
ICED_TURN_SHARED_SECRET=turn secret with spaces
ICED_METRICS_TOKEN=metrics-token
ICED_PHISHTANK_KEY="$(touch /tmp/executed)"
EOF

ICED_VERSION=1.2.0 check "second run without a domain succeeds" run --profile small
for line in ICED_DOMAIN=one.example ICED_PUBLIC_BASE_URL=https://one.example ICED_KEK_VERSION=2 ICED_STUN_SERVERS= \
  ICED_REGISTRATION_ENABLED=true ICED_RDAP_ENABLED=false ICED_METRICS_TOKEN=metrics-token \
  "ICED_ALLOWED_ORIGINS=https://one.example,https://app.example" "ICED_TURN_SHARED_SECRET=turn secret with spaces" \
  "ICED_MASTER_KEK_HEX=${secret}" "POSTGRES_PASSWORD=${pg}" ICED_VERSION=1.2.0 ICED_RESOURCE_PROFILE=small; do
  check "second run has ${line%%=*}" has "${line}"
done
check "no key is written twice" test -z "$(sed -n 's/=.*//p' "${APP}/.env" | sort | uniq -d)"
check "nothing in .env is executed" test ! -e /tmp/executed
check ".env stays private" test "$(stat -c %a "${APP}/.env")" = 600

check "a new domain is accepted" run --domain two.example
check "the web address follows the domain" has "ICED_PUBLIC_BASE_URL=https://two.example"
check "passkeys follow the domain" has "ICED_WEBAUTHN_RP_ID=two.example"
check "other origins stay" has "ICED_ALLOWED_ORIGINS=https://two.example,https://app.example"

NOT_READY=1 check "an unreachable site is an error" fails
NO_IMAGES=1 CHECKOUT_TAG=v1.0.0 check "missing images do not build another version" fails
NO_IMAGES=1 CHECKOUT_TAG=v1.1.0 check "missing images are built from the same version" run
check "the summary names the source" grep -q "local source build" /tmp/out.log

fresh; FRESH="$(mktemp -d)/app"; export FRESH; mv "${APP}" "${FRESH}"
missing_release() { (cd / && bash /installer.sh --non-interactive --skip-cron --skip-sysctl --dir "${APP}" --version 9.9.9) >/tmp/out.log 2>&1; }
check "a missing release is an error" eval '! missing_release'
check "no other version is installed instead" test ! -e "${APP}/.env"

fresh
echo "save 900 1" > /etc/redis/redis.conf
check "a foreign Redis stops a native install" fails --mode binary --domain one.example
check "its configuration is untouched" test "$(cat /etc/redis/redis.conf)" = "save 900 1"
rm /etc/redis/redis.conf
echo "blog.example { respond hi }" > /etc/caddy/Caddyfile
check "foreign Caddy sites stop a native install" fails --mode binary --domain one.example
rm /etc/caddy/Caddyfile
REDIS_VERSION=6.0.16 check "a Redis without GETDEL is refused" fails --mode binary --domain one.example
check "a native install runs to the end" run --mode binary --domain one.example
check "it reports success" grep -q "is LIVE" /tmp/out.log
for unit in iced-api iced-web; do
  check "${unit} does not run as root" grep -qx "DynamicUser=yes" "/etc/systemd/system/${unit}.service"
done
check "a native install stays native" run
check "its database address stays local" grep -q "@127.0.0.1:5432/" "${APP}/.env"
echo '# mine' >> /etc/caddy/Caddyfile
check "the own Caddyfile is recognised" run

exit "${FAILED}"
