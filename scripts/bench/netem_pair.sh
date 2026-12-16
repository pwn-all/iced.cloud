#!/usr/bin/env bash
# Run an interleaved browser comparison on two dedicated Linux test namespaces.
set -euo pipefail
if (( $# != 5 )); then
	echo "Usage: $0 HTTPS_ORIGIN BUILD_A BUILD_B SAMPLE_FILE NEW_RESULTS_DIR" >&2
	exit 2
fi
reference=${ICED_NETEM_REFERENCE_LANES:-}
if [[ -n $reference && ! $reference =~ ^[1-8]$ ]]; then
	echo 'ICED_NETEM_REFERENCE_LANES must be 1..8' >&2
	exit 2
fi
sweep=${ICED_NETEM_SWEEP:-0}
case "$sweep" in
	0|1|frontier|tail) ;;
	*) echo 'Expected ICED_NETEM_SWEEP=0, 1, frontier or tail' >&2; exit 2 ;;
esac
if [[ $sweep != 0 && -n $reference ]]; then
	echo 'Sweep mode compares two application builds only.' >&2
	exit 2
fi
origin=$1
a=$(realpath -e "$2")
b=$(realpath -e "$3")
file=$(realpath -e "$4")
mkdir -m 700 -- "$5"
out=$(realpath -e "$5")
cd "$(dirname "$0")"
for ns in iced-host iced-recv; do
	test -z "$(ip netns pids "$ns")"
	ip -n "$ns" link show lo >/dev/null
done
for tool in turnserver tc ethtool node openssl ping; do command -v "$tool" >/dev/null; done
tmp=$(mktemp -d)
lab="iced-rate-$$"
created=0
server=
cleanup() {
	if [[ -n "$server" ]]; then
		kill -TERM "$server" 2>/dev/null || true
		wait "$server" || true
	fi
	# The veth pairs vanish with the new, unrouted relay namespace.
	rm -rf -- "$tmp"
	if (( created )); then ip netns del "$lab"; fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM
ip netns add "$lab"
created=1
ip -n "$lab" link set lo up
for i in 1 2; do
	ns=iced-host
	if (( i == 2 )); then ns=iced-recv; fi
	ip -n "$lab" link add "lab$i" type veth peer name "probe$i" netns "$ns"
	ip -n "$lab" addr add "10.237.4$i.1/30" dev "lab$i"
	ip -n "$lab" link set "lab$i" up
	ip -n "$ns" addr add "10.237.4$i.2/30" dev "probe$i"
	ip -n "$ns" link set "probe$i" up
	ip netns exec "$ns" ethtool -K "probe$i" tso off gso off gro off >/dev/null
	ip netns exec "$lab" ethtool -K "lab$i" tso off gso off gro off >/dev/null
done
export ICED_NETEM_DIR=$tmp
ICED_NETEM_PASSWORD=$(openssl rand -hex 20)
export ICED_NETEM_PASSWORD
printf 'user=lab:%s\n' "$ICED_NETEM_PASSWORD" >"$tmp/turn.conf"
# Without infrastructure/turn/coturn_keep_kernel_bufs.c coturn pins TCP buffers
# at 64 KiB, unlike the production relay. Point ICED_TURN_PRELOAD at the
# built shim to measure the production behavior.
preload=()
if [[ -n ${ICED_TURN_PRELOAD:-} ]]; then preload=(env LD_PRELOAD="$(realpath -e "$ICED_TURN_PRELOAD")"); fi
ip netns exec "$lab" "${preload[@]}" turnserver -c "$tmp/turn.conf" --no-cli --no-tls --no-dtls --no-udp \
	--no-tcp-relay --lt-cred-mech --no-multicast-peers -r iced-lab.invalid \
	-L 10.237.41.1 -L 10.237.42.1 -E 10.237.41.1 --pidfile="$tmp/turn.pid" \
	--log-file=stdout >"$tmp/turn.log" 2>&1 &
server=$!
sleep 1
kill -0 "$server"
# Resolve Chromium from the same Playwright installation as the runner.
export ICED_LAB_CHROME
if [[ -z ${ICED_LAB_CHROME:-} ]]; then
	ICED_LAB_CHROME=$(node -e 'const {createRequire}=require("node:module"); const req=createRequire(require("node:path").resolve("../../apps/web/package.json"));console.log(req("@playwright/test").chromium.executablePath())')
fi
test -x "$ICED_LAB_CHROME"
cat >"$tmp/launch" <<'WRAPPER'
#!/bin/sh
exec ip netns exec "$ICED_LAB_SIDE" "$ICED_LAB_CHROME" "$@"
WRAPPER
chmod 700 "$tmp/launch"
shape() {
	local delay rate up limit host=10 loss=0
	local rtt
	case "$1" in
		sweep*)
			IFS=_ read -r _ rtt rate loss <<<"$1"
			if (( rtt <= 20 )); then host=$((rtt / 4)); fi
			delay=$((rtt / 2 - host))
			up=$((rate / 2 + 1))
			limit=$((60 + rate * delay / 12))
			;;
		long) delay=180; rate=10; up=4; limit=240 ;;
		short) delay=50; rate=50; up=20; limit=400 ;;
		narrow) delay=180; rate=2; up=1; limit=92 ;;
	esac
	ip netns exec iced-host tc qdisc replace dev probe1 root netem limit 800 delay "${host}ms" rate 300mbit
	ip netns exec "$lab" tc qdisc replace dev lab1 root netem limit 800 delay "${host}ms" rate 300mbit
	ip netns exec iced-recv tc qdisc replace dev probe2 root netem limit "$limit" delay "${delay}ms" rate "${up}mbit"
	ip netns exec "$lab" tc qdisc replace dev lab2 root netem limit "$limit" delay "${delay}ms" rate "${rate}mbit" loss random "${loss}%"
	ip netns exec iced-host ping -q -c 2 -i 0.5 -W 2 10.237.41.1
	ip netns exec iced-recv ping -q -c 2 -i 0.5 -W 2 10.237.42.1
}
status=0
trials=(A-long-1 B-long-1 B-short-1 A-short-1 A-short-2 B-short-2 B-long-2 A-long-2)
if [[ -n $reference ]]; then
	trials=(R-long-1 A-long-1 B-long-1 B-short-1 A-short-1 R-short-1
		R-short-2 A-short-2 B-short-2 B-long-2 A-long-2 R-long-2)
fi
if [[ ${ICED_NETEM_NARROW:-0} == 1 ]]; then
	trials=(A-narrow-1 B-narrow-1 B-narrow-2 A-narrow-2)
	if [[ -n $reference ]]; then trials=(R-narrow-1 "${trials[@]}" R-narrow-2); fi
fi
if [[ $sweep == 1 ]]; then
	trials=()
	for profile in sweep_8_100_0 sweep_120_50_0 sweep_200_20_0 sweep_380_10_0 sweep_600_8_0 sweep_380_10_0.1 sweep_380_2_0; do
		trials+=("A-$profile-1" "B-$profile-1" "B-$profile-2" "A-$profile-2")
	done
fi
if [[ $sweep == frontier || $sweep == tail ]]; then
	export ICED_LAB_HOLD_MS=${ICED_LAB_HOLD_MS:-6900}
	long=sweep_380_10_0
	short=sweep_120_50_0
	if [[ $sweep == tail ]]; then
		trials=()
		for ((n=1; n<=30; n++)); do trials+=("B-$long-$n"); done
	else
		trials=("A-$long-1" "B-$long-1" "B-$short-1" "A-$short-1"
			"A-$short-2" "B-$short-2" "B-$long-2" "A-$long-2"
			"B-$long-3" "A-$long-3" "A-$short-3" "B-$short-3")
	fi
fi
if [[ ${ICED_NETEM_SMOKE:-0} == 1 ]]; then
	trials=(A-short-1)
	if [[ -n $reference ]]; then trials+=(R-short-1); fi
fi
for trial in "${trials[@]}"; do
	IFS=- read -r version profile _ <<<"$trial"
	build=$a
	if [[ $version == B ]]; then build=$b; fi
	shape "$profile" >"$out/$trial.net"
	# Replacing netem settings can preserve the cumulative counters.
	ip netns exec "$lab" tc -s qdisc show dev lab2 >>"$out/$trial.net"
	echo "$trial" >&2
	args=(turn_file.mjs "$origin" "$build" "$file")
	if [[ $version == R ]]; then
		args=(rtc_reference.mjs "$(stat -c %s -- "$file")" "$reference")
	fi
	if ! node "${args[@]}" >"$out/$trial.json" 2>"$out/$trial.err"; then
		status=1
		echo "$trial" >>"$out/failed.txt"
	fi
	ip netns exec "$lab" tc -s qdisc show dev lab2 >>"$out/$trial.net"
done
exit "$status"
