# shellcheck shell=sh
# Turns on forwarding for WG_IFACE, a hub's interface that is up, for the
# address families in WG_FORWARD, as write.sh does after each start it
# makes (forward, in lib.sh). It is for a hub that something other than
# wglink started, as an rc script or "wg-quick up" by hand where no
# drop-in of wglink's runs, so that nothing turned it on.
#
# It changes nothing else: no file here (the config, the keys, a backup or
# a pending file), no unit, drop-in or timer. So it has nothing to clean up
# however it ends, and a change that waits for its confirmation stays as it
# is, with its timer. Turning forwarding on changes no address, route, port
# or key, so it can't cut wglink off from this node, and wglink sets no
# timer to undo it.
#
# It acts only on what wglink planned it from: WG_HAVE, the config in the
# public form the probe sent it in, must still be the one here, and
# WG_IFACE a WireGuard interface that is up. Otherwise it prints "@stale"
# and changes nothing.

main() {
	exec </dev/null
	conf="$WG_DIR/$WG_IFACE.conf"
	# Names wglink creates (Go checks them too); never "all" or "default",
	# whose sysctl files are the whole machine's.
	case $WG_IFACE in '' | [!a-zA-Z0-9]* | *[!a-zA-Z0-9_-]*) die "invalid interface name" ;; esac
	if reserved "$WG_IFACE"; then die "invalid interface name"; fi
	[ -n "$WG_FORWARD" ] || die "no address family to forward on $WG_IFACE"
	have wg || die "wg is not installed; install wireguard-tools"
	node_lock
	# The "." keeps the newlines at the end, which $() drops.
	if [ ! -f "$conf" ] || [ "$(public "$conf" && echo .)" != "$WG_HAVE." ]; then
		out "@stale"
		die "$conf changed on this node after wglink planned to turn on forwarding for $WG_IFACE, so wglink changed nothing; plan again"
	fi
	if ! is_up "$WG_IFACE" || ! is_wg "$WG_IFACE"; then
		out "@stale"
		die "$WG_IFACE isn't up on this node as a WireGuard interface any more, so wglink changed nothing; plan again"
	fi
	forward
	out "@forwarded"
}
