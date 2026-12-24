#!/usr/bin/env bash
# Direct UDP transfers between the iced-host and iced-recv namespaces over a
# shaped veth pair, one browser transfer per key.
#
# Usage: ICED_NETEM_DIR=DIR direct_matrix.sh HTTPS_ORIGIN BUILDS_DIR SAMPLES_DIR RESULTS_DIR KEY...
# DIR holds the executable "launch", which starts Chromium in the namespace $ICED_LAB_SIDE.
# KEY = build-file-rttMs-rateMbit-lossPct-queueMs-trial, for example
#       E61-64-70-100-0-50-1 uses BUILDS_DIR/E61 and SAMPLES_DIR/64.bin.
#
# netem counts packets waiting in its delay line against "limit". A fixed
# limit of 1000 packets leaves no room for a queue once the one-way delay
# line alone holds more (about 1480 packets at 150 ms and 100 Mbit/s), so
# every ramp-up overflows. The limit here covers the delay line plus a
# bottleneck queue of queueMs at the link rate (1270-byte packets).
set -euo pipefail
if (( $# < 5 )); then
	echo "Usage: $0 HTTPS_ORIGIN BUILDS_DIR SAMPLES_DIR RESULTS_DIR KEY..." >&2
	exit 2
fi
# Without it both browsers run on the host's own network, outside the shaped link
if [[ ! -x ${ICED_NETEM_DIR:-}/launch ]]; then
	echo "Set ICED_NETEM_DIR to the directory with the launch wrapper (see README.md)." >&2
	exit 2
fi
ICED_NETEM_DIR=$(realpath -e "$ICED_NETEM_DIR")
export ICED_NETEM_DIR
origin=$1
builds=$(realpath -e "$2")
samples=$(realpath -e "$3")
mkdir -p -m 700 -- "$4"
out=$(realpath -e "$4")
shift 4
cd "$(dirname "$0")"
declare -A routes
for ns in iced-host iced-recv; do
	ip netns pids "$ns" >/dev/null
	routes[$ns]=$(ip -n "$ns" route show default)
done
cleanup() {
	ip -n iced-host link del fast0 2>/dev/null || true
	for ns in iced-host iced-recv; do
		while read -ra route; do
			(( ${#route[@]} == 0 )) || ip -n "$ns" route replace "${route[@]}" || true
		done <<< "${routes[$ns]}"
	done
}
ip -n iced-host link add fast0 type veth peer name fast1 netns iced-recv
trap cleanup EXIT # Only now: a fast0 that existed before is not ours
trap 'exit 130' INT TERM
ip -n iced-host addr add 10.177.0.1/30 dev fast0
ip -n iced-recv addr add 10.177.0.2/30 dev fast1
ip -n iced-host link set fast0 up
ip -n iced-recv link set fast1 up
ip -n iced-host route replace default via 10.177.0.2
ip -n iced-recv route replace default via 10.177.0.1
ip netns exec iced-host ethtool -K fast0 tso off gso off gro off >/dev/null
ip netns exec iced-recv ethtool -K fast1 tso off gso off gro off >/dev/null
udp() { ip netns exec "$1" awk '/^Udp:/{n++} n==2 && /^Udp:/{print $6, $7; exit}' /proc/net/snmp; }
sent() { ip netns exec iced-host cat /sys/class/net/fast0/statistics/tx_bytes; }
status=0
for key in "$@"; do
	IFS=- read -r build size rtt rate loss qms trial <<< "$key"
	delay=$(awk -v a="$rtt" 'BEGIN {print a / 2}')
	limit=$(awk -v r="$rate" -v d="$delay" -v q="$qms" 'BEGIN {printf "%d", r*1e6/8*(d+q)/1000/1270 + 64}')
	lossarg=()
	[[ $loss != 0 ]] && lossarg=(loss random "${loss}%")
	for side in host recv; do
		dev=fast0
		[[ $side == recv ]] && dev=fast1
		ip netns exec "iced-$side" tc qdisc replace dev "$dev" root netem limit "$limit" delay "${delay}ms" \
			rate "${rate}mbit" "${lossarg[@]}"
	done
	# Sample drops and backlog of the sender's egress queue every 100 ms.
	( t0=$(date +%s%3N); while :; do
		l=$(ip netns exec iced-host tc -s qdisc show dev fast0 | tr '\n' ' ')
		echo "$(( $(date +%s%3N) - t0 )) $(grep -o 'dropped [0-9]*' <<< "$l" | head -1 | cut -d' ' -f2) \
$(grep -o 'backlog [0-9]*b [0-9]*p' <<< "$l" | head -1)"
		sleep 0.1
	done ) > "$out/$key.q" 2>/dev/null &
	sampler=$!
	before="recv $(udp iced-recv) host $(udp iced-host)"
	sent=$(sent)
	echo "$key $(date -u +%FT%TZ)"
	if ! ICED_TRACE=1 timeout "${ICED_TIMEOUT:-300}" node turn_file.mjs "$origin" "$builds/$build" \
		"$samples/$size.bin" --direct > "$out/$key.json" 2> "$out/$key.err"; then
		echo "FAILED $key"
		status=1
	elif (( $(sent) - sent < $(stat -Lc %s "$samples/$size.bin") )); then
		echo "FAILED $key: the file did not cross the shaped link"
		status=1
	fi
	kill "$sampler" 2>/dev/null || true
	wait "$sampler" 2>/dev/null || true
	echo "udp RcvbufErrors SndbufErrors before: $before after: recv $(udp iced-recv) host $(udp iced-host)" \
		> "$out/$key.udp"
done
exit "$status"
