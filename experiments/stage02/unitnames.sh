#!/bin/sh
# Stage 0.2 item 2 (CF-14): odd interface names through wglink's own scripts
# under real systemd (wg-quick@ units and the revert timer).
# Needs root, systemd, wireguard-tools and the kernel module. Changes this
# machine's /etc/wireguard and units: throwaway machines only.
# Usage: sh unitnames.sh HARNESS
set -u
h=${1:?usage: unitnames.sh path/to/stage02}
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
i=0
conf() { # file network addr port [peer-name peer-key]
	if [ $# -gt 4 ]; then
		peers=",\"Peers\":[{\"Name\":\"$5\",\"PublicKey\":\"$6\",\"PresharedKey\":true,\"AllowedIPs\":[\"198.18.99.2/32\"]}]"
	else
		peers=
	fi
	printf '{"Network":"%s","Addresses":["%s/24"],"ListenPort":%s%s}\n' "$2" "$3" "$4" "$peers" | "$h" render >"$1"
}
units() {
	systemctl list-units --all --plain --no-legend 'wg-quick@*' 'wglink-revert-*' 2>/dev/null |
		awk '{printf "%s=%s/%s ", $1, $3, $4}'
	echo
}
links() { ip -br link | awk '$1 !~ /^(lo|eth|en|docker|veth|br-)/ {printf "%s(%s) ", $1, $2}'; echo; }
files() { ls -A /etc/wireguard | tr '\n' ' '; echo; }
port() { wg show "$1" listen-port 2>/dev/null || echo none; }
w() { "$h" "$@" -service systemd 2>&1 | grep -v '^[│┌└]' | tr '\n' '|' | cut -c1-700; echo; }

echo "RESULT systemd: $(systemctl --version | head -n 1)"
echo "RESULT wg-quick@.service ExecStart: $(systemctl cat wg-quick@.service | grep '^ExecStart')"

for n in x_y 'a+b' 'a=b' '-x' 'a.b'; do
	i=$((i + 1))
	p1=$((51800 + i * 2)); p2=$((p1 + 1))
	conf "$t/c$i.1" lab "198.18.$((10 + i)).1" $p1
	conf "$t/c$i.2" lab "198.18.$((10 + i)).1" $p2
	echo "== name '$n'"
	echo "RESULT [$n] systemctl resolves wg-quick@$n to: $(systemctl show -p Id --value -- "wg-quick@$n" 2>&1 | tr '\n' ' ')"
	echo "RESULT [$n] key: $(w key -iface "$n")"
	echo "RESULT [$n] write: $(w write -iface "$n" -config "$t/c$i.1")"
	echo "RESULT [$n] unit state: $(systemctl show -p Id -p ActiveState -p SubState -p UnitFileState -- "wg-quick@$n" 2>/dev/null | tr '\n' ' ')"
	echo "RESULT [$n] unit ExecStart argv: $(systemctl show -p ExecStart --value -- "wg-quick@$n" 2>/dev/null | sed -n 's/.*argv\[\]=\([^;]*\);.*/\1/p')"
	echo "RESULT [$n] links: $(links)"
	echo "RESULT [$n] port: $(port "$n")"
	echo "RESULT [$n] journal: $(journalctl -u "wg-quick@$n" -n 6 --no-pager -o cat 2>/dev/null | tr '\n' '|' | cut -c1-500)"
	echo "RESULT [$n] probe: $(w probe -iface "$n")"
	echo "RESULT [$n] status: $(w status -iface "$n")"
	echo "RESULT [$n] write with revert 30s: $(w write -iface "$n" -config "$t/c$i.2" -mode live -revert 30s)"
	echo "RESULT [$n] timers: $(systemctl list-timers --all --plain --no-legend 'wglink-revert-*' 2>/dev/null | awk '{for (f = 1; f <= NF; f++) if ($f ~ /^wglink-revert/) printf "%s ", $f}')"
	echo "RESULT [$n] confirm: $(w confirm -iface "$n")"
	echo "RESULT [$n] port after confirm: $(port "$n") (wanted $p2)"
	echo "RESULT [$n] write with revert 3s, not confirmed: $(w write -iface "$n" -config "$t/c$i.1" -mode live -revert 3s)"
	sleep 7
	echo "RESULT [$n] port 7s later: $(port "$n") (revert should give $p2)"
	echo "RESULT [$n] revert unit journal: $(journalctl -u "wglink-revert-$n.service" -n 8 --no-pager -o cat 2>/dev/null | tr '\n' '|' | cut -c1-500)"
	echo "RESULT [$n] files: $(files)"
	echo "RESULT [$n] remove: $(w remove -iface "$n")"
	echo "RESULT [$n] after remove: units: $(units)"
	echo "RESULT [$n] after remove: links: $(links)"
	echo "RESULT [$n] after remove: files: $(files)"
	# Leave nothing behind for the next name.
	systemctl stop "wglink-revert-$n.timer" 2>/dev/null
	systemctl disable --now "wg-quick@$n" 2>/dev/null
	ip link del dev "$n" 2>/dev/null
	find /etc/wireguard -mindepth 1 -delete
done

echo "== wg0 and wg0.psk on one node (file-name collision)"
conf "$t/psk.1" one 198.18.20.1 51850
conf "$t/psk.2" two 198.18.21.1 51851
echo "RESULT [wg0.psk] key: $(w key -iface wg0.psk)"
echo "RESULT [wg0.psk] write: $(w write -iface wg0.psk -config "$t/psk.2")"
echo "RESULT [wg0] key: $(w key -iface wg0)"
echo "RESULT files before writing wg0: $(files)"
echo "RESULT [wg0] write: $(w write -iface wg0 -config "$t/psk.1")"
echo "RESULT files after writing wg0: $(files)"
echo "RESULT [wg0.psk] links: $(links)"
echo "RESULT [wg0.psk] probe: $(w probe -iface wg0.psk)"
echo "RESULT [wg0.psk] restart wg-quick@wg0.psk: $(systemctl restart wg-quick@wg0.psk 2>&1; echo rc=$?) :: $(journalctl -u wg-quick@wg0.psk -n 3 --no-pager -o cat | tr '\n' '|')"
w key -iface wg0.psk >/dev/null
w write -iface wg0.psk -config "$t/psk.2" >/dev/null
echo "RESULT files after rewriting wg0.psk: $(files)"
echo "RESULT [wg0] remove: $(w remove -iface wg0)"
echo "RESULT files after removing wg0: $(files)"
systemctl disable --now wg-quick@wg0 wg-quick@wg0.psk 2>/dev/null
ip link del wg0 2>/dev/null; ip link del wg0.psk 2>/dev/null
find /etc/wireguard -mindepth 1 -delete

echo "== wg9.service, with an admin's own wg9 already running"
k=$(wg genkey)
printf '[Interface]\nPrivateKey = %s\nAddress = 198.18.30.1/24\nListenPort = 51860\n' "$k" >/etc/wireguard/wg9.conf
systemctl enable --now wg-quick@wg9 2>&1 | sed 's/^/  /'
echo "RESULT before: wg9 port $(port wg9); units: $(units)"
conf "$t/svc.1" lab 198.18.31.1 51861
echo "RESULT [wg9.service] systemctl resolves wg-quick@wg9.service to: $(systemctl show -p Id --value -- wg-quick@wg9.service)"
echo "RESULT [wg9.service] key: $(w key -iface wg9.service)"
echo "RESULT [wg9.service] write: $(w write -iface wg9.service -config "$t/svc.1")"
echo "RESULT [wg9.service] links: $(links)"
echo "RESULT [wg9.service] units: $(units)"
echo "RESULT [wg9.service] write with revert 30s: $(w write -iface wg9.service -config "$t/svc.1" -mode live -revert 30s)"
echo "RESULT [wg9.service] timers: $(systemctl list-timers --all --plain --no-legend 'wglink-revert-*' | awk '{for (f = 1; f <= NF; f++) if ($f ~ /^wglink-revert/) printf "%s ", $f}')"
echo "RESULT [wg9.service] confirm: $(w confirm -iface wg9.service)"
echo "RESULT [wg9.service] timers after confirm: $(systemctl list-timers --all --plain --no-legend 'wglink-revert-*' | awk '{for (f = 1; f <= NF; f++) if ($f ~ /^wglink-revert/) printf "%s ", $f}')"
echo "RESULT [wg9.service] remove: $(w remove -iface wg9.service)"
echo "RESULT after remove: wg9 port $(port wg9); wg9 unit: $(systemctl show -p ActiveState -p UnitFileState wg-quick@wg9 | tr '\n' ' '); links: $(links)"
echo "RESULT after remove: files: $(files)"
systemctl stop wglink-revert-wg9.timer wglink-revert-wg9.service.timer 2>/dev/null
systemctl disable --now wg-quick@wg9 2>/dev/null
ip link del wg9 2>/dev/null; ip link del wg9.service 2>/dev/null
find /etc/wireguard -mindepth 1 -delete
echo "== done"
