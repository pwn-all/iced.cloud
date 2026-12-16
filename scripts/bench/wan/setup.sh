#!/bin/bash
# Receiver namespace with NAT to the internet, UDP blocked (except DNS).
# Usage: setup.sh up | down | shape RTT_MS DOWN_MBIT UP_MBIT QUEUE_MS [LOSS%]
set -eu
NS=icedrx; V=icedrx0
BLOCK_UDP_RULE=drop; [ "${ALLOW_UDP:-0}" = 1 ] && BLOCK_UDP_RULE=accept
case "$1" in
up)
  ip netns add $NS 2>/dev/null || true
  ip link show $V >/dev/null 2>&1 || ip link add $V type veth peer name eth0 netns $NS
  ip addr replace 10.44.0.1/24 dev $V; ip link set $V up
  ip -n $NS addr replace 10.44.0.2/24 dev eth0; ip -n $NS link set eth0 up; ip -n $NS link set lo up
  ip -n $NS route replace default via 10.44.0.1
  mkdir -p /etc/netns/$NS; echo "nameserver 1.1.1.1" > /etc/netns/$NS/resolv.conf
  ethtool -K $V tso off gso off gro off >/dev/null 2>&1 || true
  ip netns exec $NS ethtool -K eth0 tso off gso off gro off >/dev/null 2>&1 || true
  nft delete table inet iced_lab 2>/dev/null || true
  nft -f - <<NFT
table inet iced_lab {
  chain lab_forward {
    type filter hook forward priority 0; policy drop;
    ct state established,related accept
    iifname "$V" udp dport 53 accept
    iifname "$V" meta l4proto udp ${BLOCK_UDP_RULE}
    iifname "$V" accept
  }
  chain lab_postrouting {
    type nat hook postrouting priority 100;
    ip saddr 10.44.0.0/24 oifname != "$V" masquerade
  }
}
NFT
  sysctl -qw net.ipv4.ip_forward=1
  ;;
down)
  sysctl -qw net.ipv4.ip_forward=0
  nft delete table inet iced_lab 2>/dev/null || true
  ip link del $V 2>/dev/null || true
  ip netns del $NS 2>/dev/null || true
  rm -rf /etc/netns/$NS
  ;;
shape)
  rtt=$2; down=$3; up=$4; q=$5; loss=${6:-0}
  d=$((rtt/2))
  lim=$(awk -v r=$down -v d=$d -v q=$q 'BEGIN{printf "%d", r*1e6/8*(d+q)/1000/1500+64}')
  ulim=$(awk -v r=$up -v d=$d -v q=$q 'BEGIN{printf "%d", r*1e6/8*(d+q)/1000/1500+64}')
  lossarg=""; [ "$loss" != 0 ] && lossarg="loss random ${loss}%"
  tc qdisc replace dev $V root netem limit $lim delay ${d}ms rate ${down}mbit $lossarg
  ip netns exec $NS tc qdisc replace dev eth0 root netem limit $ulim delay ${d}ms rate ${up}mbit
  ;;
esac
