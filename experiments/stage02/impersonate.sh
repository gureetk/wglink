#!/bin/sh
# Stage 0.2 item 3, CF-01 (c): after "state rebuild" takes unreachable member
# u's key from a lying peer l, every peer that gets a re-rendered config
# trusts that key for u's tunnel address. Shows what l can then do from t's
# point of view. Run as root: sh impersonate.sh HARNESS
# Uses two network namespaces, s02-t and s02-l, joined by a veth pair.
set -u
h=${1:?usage: impersonate.sh path/to/stage02}
t=$(mktemp -d)
cleanup() {
	for ns in s02-t s02-l; do
		for p in $(ip netns pids $ns 2>/dev/null); do kill "$p" 2>/dev/null; done
	done
	sleep 1
	ip netns del s02-t 2>/dev/null; ip netns del s02-l 2>/dev/null
	rm -f /run/wireguard/s2t.sock /run/wireguard/s2l.sock /run/wireguard/s2x.sock
	rm -rf "$t"
}
trap cleanup EXIT
ip netns add s02-t && ip netns add s02-l || exit 1
ip link add s2v-t type veth peer name s2v-l
ip link set s2v-t netns s02-t; ip link set s2v-l netns s02-l
T() { ip netns exec s02-t "$@"; }
L() { ip netns exec s02-l "$@"; }
T ip link set lo up; L ip link set lo up
T ip addr add 192.168.250.1/24 dev s2v-t; T ip link set s2v-t up
L ip addr add 192.168.250.2/24 dev s2v-l; L ip link set s2v-l up
dev() { # ns name: an empty WireGuard device
	ip netns exec "$1" ip link add "$2" type wireguard 2>/dev/null ||
		ip netns exec "$1" wireguard-go "$2" >/dev/null 2>&1 || exit 1
}
kt=$(wg genkey); pt=$(printf '%s\n' "$kt" | wg pubkey)
kl=$(wg genkey); pl=$(printf '%s\n' "$kl" | wg pubkey)
kx=$(wg genkey); px=$(printf '%s\n' "$kx" | wg pubkey) # made by l, claimed to be u's
pu=$(wg genkey | wg pubkey)                              # u's real key, now lost

load_t() { # claimed-key-for-u
	cat >"$t/t.json" <<EOF
{"Network":"lab","Addresses":["10.82.0.1/24"],"ListenPort":51920,"Peers":[
 {"Name":"l","PublicKey":"$pl","AllowedIPs":["10.82.0.2/32"],"Endpoint":"192.168.250.2:51921"},
 {"Name":"u","PublicKey":"$1","AllowedIPs":["10.82.0.9/32"],"Endpoint":"192.0.2.99:51820"}]}
EOF
	"$h" render <"$t/t.json" >"$t/t.render"
	awk -v k="$kt" '{print} /^\[Interface\]$/{print "PrivateKey = " k}' "$t/t.render" >"$t/s2t.conf"
	wg-quick strip "$t/s2t.conf" >"$t/s2t.strip"
	T wg setconf s2t "$t/s2t.strip"
}
dev s02-t s2t; T ip addr add 10.82.0.1/24 dev s2t; T ip link set s2t up
dev s02-l s2l; L ip addr add 10.82.0.2/24 dev s2l; L ip link set s2l up

echo "== c1: l claims u's key is l's own key"
load_t "$pl"
echo "  rendered for t:"; sed 's/^/    /' "$t/t.render"
echo "  t: wg show s2t dump (after setconf)"; T wg show s2t dump | sed 's/^/    /'
printf '%s\n' "$kl" >"$t/kl"
L wg set s2l private-key "$t/kl" listen-port 51921 peer "$pt" allowed-ips 10.82.0.0/24 endpoint 192.168.250.1:51920
L ip addr add 10.82.0.9/32 dev s2l # l takes u's tunnel address too
echo "  l pings t from u's address 10.82.0.9:"; L ping -c 2 -W 2 -I 10.82.0.9 10.82.0.1 | sed -n 's/^/    /;/packets/p'
echo "  l pings t from l's own address 10.82.0.2:"; L ping -c 2 -W 2 -I 10.82.0.2 10.82.0.1 | sed -n 's/^/    /;/packets/p'
echo "  t pings u's address 10.82.0.9 (answered by l):"; T ping -c 2 -W 2 10.82.0.9 | sed -n 's/^/    /;/packets/p'
echo "  t: wg show s2t dump"; T wg show s2t dump | sed 's/^/    /'

echo "== c2: l claims u's key is a fresh key kx that l made"
T ip link del s2t 2>/dev/null; sleep 1; dev s02-t s2t; T ip addr add 10.82.0.1/24 dev s2t; T ip link set s2t up
load_t "$px"
L ip addr del 10.82.0.9/32 dev s2l
# t's device was recreated: drop l's old session so l handshakes again.
L wg set s2l peer "$pt" remove
L wg set s2l peer "$pt" allowed-ips 10.82.0.0/24 endpoint 192.168.250.1:51920
dev s02-l s2x
printf '%s\n' "$kx" >"$t/kx"
L wg set s2x private-key "$t/kx" listen-port 51922 peer "$pt" allowed-ips 10.82.0.1/32 endpoint 192.168.250.1:51920
L ip addr add 10.82.0.9/32 dev s2x; L ip link set s2x up
echo "  t: wg show s2t dump (after setconf)"; T wg show s2t dump | sed 's/^/    /'
echo "  l (as u, via s2x) pings t:"; L ping -c 2 -W 2 -I s2x 10.82.0.1 | sed -n 's/^/    /;/packets/p'
echo "  l (as l, via s2l) pings t:"; L ping -c 2 -W 2 -I s2l 10.82.0.1 | sed -n 's/^/    /;/packets/p'
echo "  t: wg show s2t dump"; T wg show s2t dump | sed 's/^/    /'
echo "  (u's real key $pu is in no config on t)"
echo "== done"
