#!/bin/bash
# Usage: run.sh BUILD FILE OUTKEY  (env: POLICY)
cd ${ICED_REPO:-/root/iced-lab/iced-cloud}
export ICED_NETEM_DIR=${ICED_WAN_DIR:-/root/iced-lab/wan} ICED_LAB_WAN=1 ICED_TRACE=1
export ICED_LAB_CHROME=$HOME/.cache/ms-playwright/chromium_headless_shell-1259/chrome-headless-shell-linux64/chrome-headless-shell
export ICED_LAB_RECV_IP_POLICY=${POLICY:-disable_non_proxied_udp}
mkdir -p ${ICED_WAN_DIR:-/root/iced-lab/wan}/out
timeout 400 node scripts/bench/turn_file.mjs "$ORIGIN" "${ICED_BUILDS:-/root/iced-lab/builds}/$1" "${ICED_WORK:-/root/iced-lab/work}/$2" > "${ICED_WAN_DIR:-/root/iced-lab/wan}/out/$3.json" 2> "${ICED_WAN_DIR:-/root/iced-lab/wan}/out/$3.err"
code=$?
echo "$3 exit=$code"
exit $code
