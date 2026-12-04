#!/bin/bash
# Scratch diagnostics (Stage 0.3), not for merging. Runs as root on a GitHub
# ubuntu-latest (26.04) runner, in the host's own namespaces: no test lab, no
# bind mounts. What do Ubuntu's wg and wg-quick AppArmor profiles do to
# wglink's hub hooks, to wg-quick down, to wg show, and under systemd?
set -u
step() { printf '\n=== %s\n' "$*"; }
try() {
	printf '$ %s\n' "$*"
	"$@"
	printf '[exit %s]\n' "$?"
}

step versions
grep -E '^(PRETTY_NAME|VERSION_ID)=' /etc/os-release
uname -r
systemctl --version | head -n 1
dpkg-query -W apparmor wireguard-tools
aa-status 2>&1 | grep -E 'profiles are|^ +wg'
ls -l /etc/apparmor.d/wg /etc/apparmor.d/wg-quick /etc/apparmor.d/local/ 2>&1

step "is /run/wireguard there before anything?"
ls -ld /run/wireguard 2>&1

umask 077
k1=$(wg genkey)
k2=$(wg genkey)
k3=$(wg genkey)
# A plain interface, as wglink writes one.
cat >/etc/wireguard/wgdplain.conf <<EOF
[Interface]
PrivateKey = $k1
Address = 198.18.7.1/24
ListenPort = 51997
EOF
# A hub, with wgconf.ForwardHook and wgconf.Forward6Hook as wgconf.Render writes them.
cat >/etc/wireguard/wgdhub.conf <<EOF
[Interface]
PrivateKey = $k2
Address = 198.18.8.1/24, fd77:9:9::1/64
ListenPort = 51998
PostUp = echo 1 > /proc/sys/net/ipv4/conf/%i/forwarding
PostUp = if [ -e /proc/sys/net/ipv6/conf/%i/force_forwarding ]; then echo 1 > /proc/sys/net/ipv6/conf/%i/force_forwarding; fi
EOF
# The same hook through sysctl, which wg-quick runs in its //sysctl child profile.
cat >/etc/wireguard/wgdsysctl.conf <<EOF
[Interface]
PrivateKey = $k3
Address = 198.18.9.1/24
ListenPort = 51999
PostUp = sysctl -q -w net.ipv4.conf.%i.forwarding=1
EOF

step "A. no /run/wireguard: plain interface up, list, down"
try wg-quick up wgdplain
try wg show interfaces
try wg show all listen-port
try wg-quick down wgdplain

step "B. /run/wireguard present (the lab bind-mounts one; wireguard-go makes one)"
mkdir -p /run/wireguard
try wg-quick up wgdplain
try wg show interfaces
try wg show all listen-port
try wg show wgdplain listen-port
try wg-quick down wgdplain
ip link del wgdplain 2>/dev/null
rmdir /run/wireguard

step "C. hub hooks under wg-quick, host namespace"
try wg-quick up wgdhub
try ip -br link show wgdhub
wg-quick down wgdhub 2>/dev/null
ip link del wgdhub 2>/dev/null

step "D. the hook through sysctl"
try wg-quick up wgdsysctl
ip link del wgdsysctl 2>/dev/null

step "E. hub under systemd, as write.sh and the revert script start it"
try systemctl start wg-quick@wgdhub
systemctl --no-pager status wg-quick@wgdhub 2>&1 | tail -n 12
try ip -br link show wgdhub
systemctl reset-failed wg-quick@wgdhub 2>/dev/null

step "F. plain under systemd: start, restart (write.sh's restart, the revert script), stop"
try systemctl start wg-quick@wgdplain
try systemctl restart wg-quick@wgdplain
try systemctl stop wg-quick@wgdplain

step "F2. the same with /run/wireguard present"
mkdir -p /run/wireguard
try systemctl start wg-quick@wgdplain
try systemctl restart wg-quick@wgdplain
journalctl -u wg-quick@wgdplain --no-pager 2>&1 | tail -n 8
systemctl stop wg-quick@wgdplain 2>/dev/null
ip link del wgdplain 2>/dev/null
systemctl reset-failed wg-quick@wgdplain 2>/dev/null
rmdir /run/wireguard

step "G. allow the forwarding writes in local/wg-quick, then the hub again"
printf '%s\n' '@{PROC}/sys/net/ipv4/conf/*/forwarding w,' '@{PROC}/sys/net/ipv6/conf/*/force_forwarding w,' >>/etc/apparmor.d/local/wg-quick
try apparmor_parser -r /etc/apparmor.d/wg-quick
try wg-quick up wgdhub
cat /proc/sys/net/ipv4/conf/wgdhub/forwarding 2>&1
try wg-quick down wgdhub

step "H. AppArmor messages in the kernel log"
journalctl -k --no-pager 2>&1 | grep -E 'apparmor="(DENIED|ALLOWED)"' | sed 's/^.*audit: //'
