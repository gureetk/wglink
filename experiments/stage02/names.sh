#!/bin/sh
# Stage 0.2 item 1 (CF-14, Gemini F-01): links named all, default and
# interfaces. Run as root in a private network and mount namespace:
#   ip netns add s02-names && ip netns exec s02-names sh names.sh HARNESS [WGLINK]
# WGLINK, if given, is a wglink binary for "status --local --json".
set -u
h=${1:?usage: names.sh path/to/stage02 [wglink]}
wgl=${2:-}
mount -t tmpfs -o mode=700 none /etc/wireguard || exit 1
# Userspace WireGuard keeps sockets here; the kernel module does not need it.
[ -d /sys/module/wireguard ] || { mkdir -p /run/wireguard && mount -t tmpfs none /run/wireguard; } || exit 1
ip link set lo up
# Under /etc/wireguard: AppArmor profiles for wg (Ubuntu 26.04) refuse files elsewhere.
t=$(mktemp -d /etc/wireguard/s02.XXXXXX)
trap 'rm -rf "$t"' EXIT
r() { out=$("$@" 2>&1); rc=$?; printf 'rc=%s %s' "$rc" "$(printf '%s' "$out" | grep -v '^[│┌└]' | tr '\n' '|' | cut -c1-300)"; }
echo "RESULT kernel $(uname -r); wireguard module: $([ -d /sys/module/wireguard ] && echo loaded || echo absent)"
for n in all default interfaces; do
	echo "RESULT create $n: wireguard: $(r ip link add "$n" type wireguard); tun: $(r ip tuntap add dev "$n" mode tun); veth: $(r ip link add "$n" type veth peer name "p-$n")"
	ip link del "$n" 2>/dev/null; ip link del "p-$n" 2>/dev/null
	echo "RESULT wireguard-go $n: $(r timeout 3 wireguard-go -f "$n")"
	ip link del "$n" 2>/dev/null
	printf '[Interface]\nPrivateKey = %s\nAddress = 198.18.50.1/24\n' "$(wg genkey)" >/etc/wireguard/$n.conf
	echo "RESULT wg-quick up $n: $(r wg-quick up "$n")"
	echo "RESULT wg-quick up /etc/wireguard/$n.conf: $(r wg-quick up /etc/wireguard/$n.conf)"
	wg-quick down "$n" >/dev/null 2>&1; ip link del "$n" 2>/dev/null; rm -f /etc/wireguard/$n.conf
done

echo "== rename other kinds of link to all and default"
for kind in veth tun dummy; do
	case $kind in
	veth) ip link add rn0 type veth peer name rn1 ;;
	tun) ip tuntap add dev rn0 mode tun ;;
	dummy) ip link add rn0 type dummy ;;
	esac 2>/dev/null || { echo "RESULT rename $kind: cannot create rn0"; continue; }
	echo "RESULT rename $kind rn0 -> all: $(r ip link set dev rn0 name all)"
	ip link del all 2>/dev/null
	ip link del rn0 2>/dev/null
done

echo "== rename an existing WireGuard device to all"
ip link add wgk type wireguard 2>/dev/null || wireguard-go wgk >/dev/null 2>&1 || exit 1
priv=$(wg genkey); psk=$(wg genpsk); peer=$(wg genkey | wg pubkey)
printf '%s\n' "$priv" >"$t/priv"; printf '%s\n' "$psk" >"$t/psk"
wg set wgk private-key "$t/priv" listen-port 51940 peer "$peer" preshared-key "$t/psk" allowed-ips 198.18.51.2/32 endpoint 192.0.2.7:51820
ip addr add 198.18.51.1/24 dev wgk
echo "RESULT test secrets: private key $priv ; preshared key $psk"
echo "RESULT rename wgk -> all: $(r ip link set dev wgk name all)"
if ! ip link show dev all >/dev/null 2>&1; then
	# With IPv6 on, the rename is refused by addrconf's sysctl check. A link
	# whose MTU is below 1280 has no IPv6 state, so try that way round.
	echo "RESULT set wgk mtu 1200: $(r ip link set dev wgk mtu 1200)"
	echo "RESULT rename wgk (mtu 1200) -> all: $(r ip link set dev wgk name all)"
	echo "RESULT raise all mtu to 1420: $(r ip link set dev all mtu 1420)"
	echo "RESULT ip -6 addr on all: $(ip -6 addr show dev all 2>&1 | tr '\n' '|')"
fi
ip link set dev all up 2>/dev/null
echo "RESULT ip link: $(ip -br link | awk '{printf "%s ", $1}')"
echo "RESULT wg show interfaces: $(wg show interfaces)"
echo "RESULT sysctl dirs: $(ls /proc/sys/net/ipv4/conf | tr '\n' ' ')"
echo "RESULT wglink status, inventory iface 'all':"
"$h" status -iface all -service none 2>&1 | sed 's/^/    /'
echo "RESULT wglink status, every interface ('*', as status --local does):"
"$h" status -iface '*' -service none 2>&1 | sed 's/^/    /'
if [ -n "$wgl" ]; then
	echo "RESULT wglink status --local --json --no-ping:"
	"$wgl" status --local --json --no-ping 2>&1 | sed 's/^/    /'
	echo "RESULT wglink status --local --no-ping:"
	"$wgl" status --local --no-ping 2>&1 | sed 's/^/    /'
fi
for s in "$priv" "$psk"; do
	p=$(printf '%s' "$s" | cut -c1-40)
	echo "RESULT secret ${p%"${p#????}"}... seen by wglink: inventory-status=$("$h" status -iface all -service none 2>&1 | grep -cF "$p") local-status=$("$h" status -iface '*' -service none 2>&1 | grep -cF "$p")${wgl:+ cli-json=$("$wgl" status --local --json --no-ping 2>&1 | grep -cF "$p") cli-text=$("$wgl" status --local --no-ping 2>&1 | grep -cF "$p")}"
done
ip link del all 2>/dev/null
echo "== done"
