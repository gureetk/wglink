#!/bin/sh
# Stage 0.2 item 3: how wg handles two [Peer] sections with one public key.
# Run as root inside a private network and mount namespace, e.g.
#   ip netns add s02-dup && ip netns exec s02-dup sh dupkeys.sh HARNESS
# HARNESS is the stage02 binary (renders configs with wglink's own Render).
set -u
h=${1:?usage: dupkeys.sh path/to/stage02}
mount -t tmpfs -o mode=700 none /etc/wireguard || exit 1
[ -d /sys/module/wireguard ] || { mkdir -p /run/wireguard && mount -t tmpfs none /run/wireguard; } || exit 1
ip link set lo up
# Under /etc/wireguard: AppArmor profiles for wg (Ubuntu 26.04) refuse files elsewhere.
t=$(mktemp -d /etc/wireguard/s02.XXXXXX)
trap 'rm -rf "$t"' EXIT

up_dev() { # name: an empty WireGuard device, kernel if possible
	ip link add "$1" type wireguard 2>/dev/null || wireguard-go "$1" >/dev/null 2>&1 || exit 1
}
show() { echo "  wg show $1 dump:"; wg show "$1" dump | sed 's/^/    /'; }

kself=$(wg genkey); pself=$(printf '%s\n' "$kself" | wg pubkey)
kv=$(wg genkey); pv=$(printf '%s\n' "$kv" | wg pubkey)
psk1=$(wg genpsk); psk2=$(wg genpsk)

cat >"$t/dup.conf" <<EOF
[Interface]
PrivateKey = $kself
ListenPort = 51910

[Peer]
# first
PublicKey = $pv
PresharedKey = $psk1
AllowedIPs = 10.79.0.2/32
Endpoint = 192.0.2.1:51820
PersistentKeepalive = 25

[Peer]
# second
PublicKey = $pv
AllowedIPs = 10.79.0.3/32, 10.80.0.0/24
Endpoint = 192.0.2.2:51820
EOF
grep -v '^#' "$t/dup.conf" | sed -e 's/^PrivateKey.*/PrivateKey = (hidden)/' >"$t/dup.public"
echo "RESULT dup.conf (keys: self=$pself, peer=$pv)"; sed 's/^/    /' "$t/dup.public"

echo "== 3a: wg setconf with two [Peer] sections for one key"
up_dev wgd
wg setconf wgd "$t/dup.conf"; echo "  exit=$?"
show wgd
echo "  peers: $(wg show wgd peers | wc -l)"

echo "== 3b: wg syncconf, starting from a device that has the peer with the first section only"
sed '/^# second/,$d' "$t/dup.conf" | sed '$d' >"$t/first.conf"
wg setconf wgd "$t/first.conf"
show wgd
wg syncconf wgd "$t/dup.conf"; echo "  syncconf exit=$?"
show wgd

echo "== 3c: sections in the other order (second section first)"
awk 'BEGIN{RS="";ORS="\n\n"} NR==1{h=$0; next} {s[NR]=$0} END{print h; print s[3]; print s[2]}' "$t/dup.conf" >"$t/swap.conf"
wg setconf wgd "$t/swap.conf"; echo "  exit=$?"
show wgd
ip link del wgd 2>/dev/null

echo "== 3d: wg-quick up with the duplicate config (routes come from wg show allowed-ips)"
{ echo "[Interface]"; echo "Address = 10.79.0.1/24"; sed -n '/^PrivateKey/,$p' "$t/dup.conf"; } >/etc/wireguard/wgq.conf
wg-quick up wgq 2>&1 | grep -v '^[│┌└]' | sed 's/^/  /'
show wgq
echo "  routes:"; ip route show dev wgq | sed 's/^/    /'
wg-quick down wgq >/dev/null 2>&1 || ip link del wgq 2>/dev/null

echo "== 3e: a [Peer] carrying the device's own public key"
up_dev wgs
cat >"$t/self.conf" <<EOF
[Interface]
PrivateKey = $kself

[Peer]
PublicKey = $pself
AllowedIPs = 10.79.0.9/32
EOF
wg setconf wgs "$t/self.conf"; echo "  exit=$?"
show wgs
ip link del wgs 2>/dev/null

echo "== 3f: what wglink renders for CF-01 (b): node n reports victim v's key; third party t"
kn_claim=$pv # n lies: reports v's public key as its own
for order in "n v" "z v"; do
	set -- $order
	cat >"$t/t.json" <<EOF
{"Network":"lab","Addresses":["10.81.0.3/24"],"ListenPort":51911,"Peers":[
 {"Name":"$1","PublicKey":"$kn_claim","AllowedIPs":["10.81.0.1/32"],"Endpoint":"192.0.2.10:51820"},
 {"Name":"$2","PublicKey":"$pv","AllowedIPs":["10.81.0.2/32"],"Endpoint":"192.0.2.20:51820"}]}
EOF
	"$h" render <"$t/t.json" >"$t/t.conf"
	echo "  -- liar named '$1', victim named '$2'; rendered config for t:"
	sed 's/^/    /' "$t/t.conf"
	# Fill in t's private key the way write.sh does, then load it as wg-quick would.
	awk -v k="$kself" '{print} /^\[Interface\]$/{print "PrivateKey = " k}' "$t/t.conf" >/etc/wireguard/wgt.conf
	wg-quick up wgt >/dev/null 2>&1 || { echo "  wg-quick up failed"; wg-quick up wgt 2>&1 | tail -3; }
	show wgt
	echo "  routes:"; ip route show dev wgt | sed 's/^/    /'
	wg-quick down wgt >/dev/null 2>&1 || ip link del wgt 2>/dev/null
done
rm -f /etc/wireguard/*.conf
echo "== done"
