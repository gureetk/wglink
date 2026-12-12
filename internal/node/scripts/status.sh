# shellcheck shell=sh
# Reports interfaces, their peers and configs, and pings peers through the
# tunnel. WG_IFACES="*" means every WireGuard interface and wglink config.

main() {
	exec </dev/null
	have wg || die "wg is not installed; install wireguard-tools"
	if [ "$WG_IFACES" = "*" ]; then
		# If wg can't list its interfaces, as under Ubuntu 26.04's
		# AppArmor profile where /run/wireguard exists, only the configs
		# wglink wrote are left to go by, and wglink says so.
		if ! wgs=$(wg show interfaces 2>/dev/null); then
			out "@wglist failed"
			wgs=
		fi
		WG_IFACES=$(all_ifaces "$wgs")
	fi
	# Names and ping targets are split on spaces below, and must not be
	# taken as patterns: a link can be named "*".
	set -f
	# The pings come first: a ping through an idle tunnel makes WireGuard
	# handshake, and the dumps below should count that handshake.
	if [ -n "$WG_PING" ]; then
		if have ping; then
			# shellcheck disable=SC2086 # "iface,addr" pairs, split on purpose
			for target in $WG_PING; do
				ping_one "${target%%,*}" "${target#*,}" &
			done
			wait
		else
			# Not a failed ping: nothing was tested.
			out "@noping"
		fi
	fi
	# Handshake times are by this clock, so report it too.
	out "@now $(date +%s)"
	# shellcheck disable=SC2086 # names wglink checked, or those wg lists, which status_iface checks; split on purpose
	for iface in $WG_IFACES; do
		status_iface "$iface"
	done
	out "@end"
}

# status_iface NAME reports one interface: "@iface NAME STATE", where STATE
# is "up" (followed by wg's dump), "down" (no link of that name), "other"
# (a link that wg doesn't list, so not WireGuard), "unread" (up, but wg
# can't show it) or "skipped" (a name wglink doesn't read, which only the
# list of every interface can hold); for one that is up, whether it
# forwards; then the config, if wglink wrote it, and a change that waits
# for its confirmation.
status_iface() {
	case $1 in
	-* | . | .. | *[!a-zA-Z0-9_=+.-]*)
		# Tools read a leading "-" as an option, and wglink reads no
		# name that wg-quick wouldn't take.
		out "@iface $1 skipped"
		return 0
		;;
	esac
	if ! is_up "$1"; then
		out "@iface $1 down"
	elif [ "$(link_kind "$1")" = other ]; then
		out "@iface $1 other"
	elif reserved "$1"; then
		# "wg show all dump" would dump every interface, each field one
		# place to the right, where the mask misses the keys.
		out "@iface $1 up"
	elif d=$(wg show "$1" dump 2>/dev/null); then
		out "@iface $1 up"
		printf '%s\n' "$d" | mask_dump | raw
		forwarding "$1" "@forwarding $1"
	else
		out "@iface $1 unread"
		forwarding "$1" "@forwarding $1"
	fi
	# Only a config wglink wrote leaves this node.
	if [ -f "$WG_DIR/$1.conf" ] && is_managed "$WG_DIR/$1.conf"; then
		out "@config $1"
		public "$WG_DIR/$1.conf" | raw
	fi
	if p=$(pending_state "$1") && [ -n "$p" ]; then
		out "@pending $1 $p"
	fi
}

# mask_dump masks the keys in wg's dump of one interface: the first line
# holds the private key, peer lines hold preshared keys. The mask goes by
# field, so a line without the 4 fields of an interface line, or the 8 of
# a peer line, is replaced, and Go refuses the dump.
mask_dump() {
	awk '
		BEGIN { FS = OFS = "\t" }
		NF != (NR == 1 ? 4 : 8) { print "(malformed)"; next }
		NR == 1 { $1 = "(hidden)" }
		NR > 1 && $2 != "(none)" { $2 = "(set)" }
		{ print }
	'
}

# all_ifaces WGS lists the live WireGuard interfaces in WGS, which is what
# "wg show interfaces" printed, and the configs wglink wrote.
all_ifaces() {
	{
		printf '%s\n' "$1" | tr ' ' '\n'
		for f in "$WG_DIR"/*.conf; do
			if [ -f "$f" ] && is_managed "$f"; then
				f=${f##*/}
				out "${f%.conf}"
			fi
		done
	} | grep . | sort -u
}

ping_one() {
	if res=$(ping -c 1 -W 1 -I "$1" "$2" 2>/dev/null); then
		rtt=$(printf '%s\n' "$res" | sed -n 's/.*time[=<]\([0-9.]*\).*/\1/p' | head -n 1)
		out "@ping $1 $2 ok ${rtt:-0}"
	else
		out "@ping $1 $2 fail"
	fi
}
