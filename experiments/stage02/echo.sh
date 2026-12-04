#!/bin/sh
# Stage 0.2 item 4 (CF-24, CF-22): does wg echo a bad key value, or a damaged
# key file's content, in its error text; and what reaches the controller
# through wglink's own scripts. Every key here is made for the test.
# Run as root in a private network and mount namespace:
#   ip netns add s02-echo && ip netns exec s02-echo sh echo.sh HARNESS [systemd]
# With "systemd" (needs real systemd) wglink's scripts use wg-quick@ units.
set -u
h=${1:?usage: echo.sh path/to/stage02 [systemd]}
svc=${2:-none}
if [ "$svc" = none ]; then
	mount -t tmpfs -o mode=700 none /etc/wireguard || exit 1
	[ -d /sys/module/wireguard ] || { mkdir -p /run/wireguard && mount -t tmpfs none /run/wireguard; } || exit 1
fi
ip link set lo up
# Under /etc/wireguard: AppArmor profiles for wg (Ubuntu 26.04) refuse files elsewhere.
t=$(mktemp -d /etc/wireguard/s02.XXXXXX)
# Under systemd, clear the unit's failed state and start-rate limit between attempts.
rf() { if [ "$svc" = systemd ]; then systemctl reset-failed wg-quick@wge 2>/dev/null; sleep 0.5; fi; }
trap 'rm -rf "$t"' EXIT
CR=$(printf '\r')

good=$(wg genkey); goodpub=$(printf '%s\n' "$good" | wg pubkey)
psk=$(wg genpsk)
peerpub=$(wg genkey | wg pubkey)
# Variants of a damaged key; KEY stands for a valid key.
variants="badb64 garbage cr extraline"
damage() { # variant key -> file content on stdout
	case $1 in
	badb64) printf '%s\n' "$(printf '%s' "$2" | cut -c1-40)!!!=" ;; # 44 chars, not base64
	garbage) printf '%sTRAILING-GARBAGE\n' "$2" ;;
	cr) printf '%s\r\n' "$2" ;;
	extraline) printf '%s\nSECOND-LINE-OF-THE-FILE %s\n' "$2" "$2" ;;
	esac
}
mark() { # mark text: says whether the error quotes the secret
	if printf '%s' "$1" | grep -qF -- "$2"; then echo "SECRET ECHOED"; else echo "secret not echoed"; fi
}

echo "== 4a: wg itself (device wga, userspace or kernel)"
ip link add wga type wireguard 2>/dev/null || wireguard-go wga >/dev/null 2>&1 || exit 1
for v in $variants; do
	damage "$v" "$good" >"$t/key"
	{ echo "[Interface]"; printf 'PrivateKey = '; cat "$t/key"; } >"$t/conf"
	out=$(wg setconf wga "$t/conf" 2>&1); rc=$?
	echo "RESULT 4a setconf PrivateKey  $v: rc=$rc $(mark "$out" "$(printf '%s' "$good" | cut -c1-40)") :: $(printf '%s' "$out" | tr '\n' '|')"
	{ echo "[Interface]"; echo "[Peer]"; echo "PublicKey = $peerpub"; printf 'PresharedKey = '; damage "$v" "$psk"; } >"$t/conf"
	out=$(wg setconf wga "$t/conf" 2>&1); rc=$?
	echo "RESULT 4a setconf PresharedKey $v: rc=$rc $(mark "$out" "$(printf '%s' "$psk" | cut -c1-40)") :: $(printf '%s' "$out" | tr '\n' '|')"
	out=$(wg set wga private-key "$t/key" 2>&1); rc=$?
	echo "RESULT 4a set private-key FILE $v: rc=$rc $(mark "$out" "$(printf '%s' "$good" | cut -c1-40)") :: $(printf '%s' "$out" | tr '\n' '|')"
	damage "$v" "$psk" >"$t/psk"
	out=$(wg set wga peer "$peerpub" preshared-key "$t/psk" 2>&1); rc=$?
	echo "RESULT 4a set preshared-key FILE $v: rc=$rc $(mark "$out" "$(printf '%s' "$psk" | cut -c1-40)") :: $(printf '%s' "$out" | tr '\n' '|')"
	out=$(wg pubkey <"$t/key" 2>&1); rc=$?
	echo "RESULT 4a pubkey <FILE $v: rc=$rc $(mark "$out" "$(printf '%s' "$good" | cut -c1-40)") :: $(printf '%s' "$out" | tr '\n' '|')"
done
ip link del wga 2>/dev/null

echo "== 4b: through wglink (probe, key, write) with service=$svc"
I=wge
rm -f /etc/wireguard/$I.*
cat >"$t/net.json" <<EOF
{"Network":"lab","Addresses":["10.83.0.1/24"],"ListenPort":51930,"Peers":[
 {"Name":"b","PublicKey":"$peerpub","PresharedKey":true,"AllowedIPs":["10.83.0.2/32"]}]}
EOF
"$h" render <"$t/net.json" >"$t/net.conf"
"$h" key -iface $I -service "$svc" | sed 's/^/  /'
cp /etc/wireguard/$I.key "$t/goodkey"; good=$(cat "$t/goodkey")
printf '%s\n' "$psk" >/etc/wireguard/$I.psk.b; chmod 600 /etc/wireguard/$I.psk.b
"$h" write -iface $I -config "$t/net.conf" -service "$svc" | sed -n '1p;s/^ERROR/  ERROR/p'
for mode in restart live; do
	for v in $variants; do
		# Start from a good, running config each time, with a new key, so a
		# match can only come from this attempt.
		psk=$(wg genpsk)
		printf '%s\n' "$psk" | cut -c1-40 >>"$t/psk-secrets"
		cp "$t/goodkey" /etc/wireguard/$I.key
		printf '%s\n' "$psk" >/etc/wireguard/$I.psk.b
		rf; "$h" write -iface $I -config "$t/net.conf" -service "$svc" >/dev/null 2>&1
		damage "$v" "$psk" >/etc/wireguard/$I.psk.b
		rf; out=$("$h" write -iface $I -config "$t/net.conf" -mode $mode -service "$svc" 2>&1)
		echo "RESULT 4b write($mode) damaged psk file $v: $(mark "$out" "$(printf '%s' "$psk" | cut -c1-40)") :: $(printf '%s' "$out" | grep -v '^[│┌└]' | tr '\n' '|' | cut -c1-900)"
	done
done
for v in $variants; do
	good=$(wg genkey)
	printf '%s\n' "$good" | cut -c1-40 >>"$t/key-secrets"
	printf '%s\n' "$good" >/etc/wireguard/$I.key
	printf '%s\n' "$psk" >/etc/wireguard/$I.psk.b
	rf; "$h" write -iface $I -config "$t/net.conf" -service "$svc" >/dev/null 2>&1
	damage "$v" "$good" >/etc/wireguard/$I.key
	g=$(printf '%s' "$good" | cut -c1-40)
	out=$("$h" probe -iface $I -service "$svc" 2>&1)
	echo "RESULT 4b probe with damaged private key file $v: $(mark "$out" "$g") :: $(printf '%s' "$out" | tr '\n' '|')"
	out=$("$h" key -iface $I -service "$svc" 2>&1)
	echo "RESULT 4b key (EnsureKey) with damaged private key file $v: $(mark "$out" "$g") :: $(printf '%s' "$out" | tr '\n' '|')"
	for mode in restart live; do
		rf; out=$("$h" write -iface $I -config "$t/net.conf" -mode $mode -service "$svc" 2>&1)
		echo "RESULT 4b write($mode) damaged private key file $v (only if the file changes after the probe): $(mark "$out" "$g") :: $(printf '%s' "$out" | grep -v '^[│┌└]' | tr '\n' '|' | cut -c1-900)"
	done
done

if [ "$svc" = systemd ]; then
	echo "RESULT 4d journal lines quoting one of the test preshared keys: $(journalctl --no-pager -o cat | grep -cF -f "$t/psk-secrets")"
	echo "RESULT 4d journal lines quoting one of the test private keys: $(journalctl --no-pager -o cat | grep -cF -f "$t/key-secrets")"
	echo "RESULT 4d example: $(journalctl --no-pager -o short -u wg-quick@$I | grep -F -f "$t/psk-secrets" | head -n 1)"
	for f in /var/log/journal/*/system.journal /run/log/journal/*/system.journal; do
		[ -f "$f" ] && echo "RESULT 4d journal file: $(ls -l "$f") acl: $(getfacl -cp "$f" 2>/dev/null | tr '\n' ' ')"
	done
fi

echo "== 4c: CF-22, a carriage return after the key in the config file"
cp "$t/goodkey" /etc/wireguard/$I.key
printf '%s\n' "$psk" >/etc/wireguard/$I.psk.b
rf; "$h" write -iface $I -config "$t/net.conf" -service "$svc" >/dev/null 2>&1
sed -i "s/^\(PrivateKey = .*\)\$/\1$CR/" /etc/wireguard/$I.conf
echo "  last bytes of the PrivateKey line: $(grep '^PrivateKey' /etc/wireguard/$I.conf | tail -c 3 | od -An -c)"
grep -c "$CR" /etc/wireguard/$I.conf | sed 's/^/  lines with CR in config: /'
"$h" probe -iface $I -service "$svc" | sed 's/^/  /'
echo "  wg pubkey on the key with a CR, as probe.sh conf_key feeds it:"
printf '%s\r\n' "$good" | wg pubkey >/dev/null 2>&1 && echo "  accepted" || echo "  rejected"
echo "  trailing spaces:"; printf '%s   \n' "$good" | wg pubkey >/dev/null 2>&1 && echo "  accepted" || echo "  rejected"
echo "  whole config with CRLF line endings, loaded by wg-quick up:"
sed -i "s/\$/$CR/" /etc/wireguard/$I.conf
if [ "$svc" = none ]; then wg-quick down $I >/dev/null 2>&1; out=$(wg-quick up $I 2>&1); else rf; out=$(systemctl restart wg-quick@$I 2>&1); fi
echo "  rc=$? up=$(ip link show dev $I >/dev/null 2>&1 && echo yes || echo no) :: $(printf '%s' "$out" | grep -v '^[│┌└]' | tr '\n' '|' | cut -c1-400)"
"$h" probe -iface $I -service "$svc" | sed 's/^/  /'

echo "== cleanup"
if [ "$svc" = none ]; then wg-quick down $I >/dev/null 2>&1; else systemctl disable --now wg-quick@$I >/dev/null 2>&1; fi
ip link del $I 2>/dev/null
rm -f /etc/wireguard/$I.* /etc/wireguard/.$I.*
echo "== done"
