# shellcheck shell=sh
# Reports what wglink needs to know about this node. Prints no secrets.

main() {
	exec </dev/null
	out "@probe 1"
	out "@hostname $(cat /proc/sys/kernel/hostname 2>/dev/null || hostname)"
	out "@uid $(id -u)"
	if [ -r /etc/os-release ]; then
		out "@os $(sed -n 's/^ID=//p' /etc/os-release | tr -d '"')"
	fi
	for c in wg wg-quick ip systemctl systemd-run ping sha256sum; do
		if have "$c"; then out "@have $c"; fi
	done
	if use_systemd; then out "@service systemd"; else out "@service none"; fi
	if [ -d /sys/module/wireguard ]; then out "@module"; fi
	out "@forward4 $(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null || echo 0)"
	out "@forward6 $(cat /proc/sys/net/ipv6/conf/all/forwarding 2>/dev/null || echo 0)"
	# Newer kernels can forward IPv6 on one interface alone.
	if [ -e /proc/sys/net/ipv6/conf/lo/force_forwarding ]; then out "@forward6iface"; fi
	if have ip; then
		out "@section addr"
		ip -o addr show 2>/dev/null | raw || true
		out "@section route"
		# Each family on its own: a dump that fails doesn't take the
		# other family's routes with it.
		ip -o -4 route show table all 2>/dev/null | raw || true
		ip -o -6 route show table all 2>/dev/null | raw || true
	fi
	out "@section udp"
	cat /proc/net/udp /proc/net/udp6 2>/dev/null | raw || true
	# Which of those ports WireGuard interfaces hold. If wg can't list its
	# interfaces, as under Ubuntu 26.04's AppArmor profile where
	# /run/wireguard exists, the section is left out: that says the ports
	# are unknown. An empty section would say that none is WireGuard's, and
	# wglink's own port would look like someone else's.
	if have wg && ports=$(wg show all listen-port 2>/dev/null); then
		out "@section wgports"
		if [ -n "$ports" ]; then out "$ports" | wg_ports | raw; fi
	fi
	for f in "$WG_DIR"/*.conf; do
		if [ -f "$f" ] && is_managed "$f"; then
			name=${f##*/}
			name=${name%.conf}
			out "@managed $name $(sed -n '1s/^# Managed by wglink (network \([a-z0-9-]*\)).*/\1/p' -- "$f")"
			# A link of that name that wg doesn't list isn't the config's
			# interface: removing the config leaves the link as it is.
			case $name in
			-* | *[!a-zA-Z0-9_=+.-]*) ;;
			*) if have ip && is_up "$name" && [ "$(link_kind "$name")" = other ]; then out "@otherlink $name"; fi ;;
			esac
		fi
	done
	# shellcheck disable=SC2086 # validated names, split on purpose
	for iface in $WG_IFACES; do
		probe_iface "$iface"
	done
	out "@end"
}

probe_iface() {
	conf="$WG_DIR/$1.conf"
	managed=
	out "@iface $1"
	# Of a config wglink didn't write, only that it exists and its listen
	# port leave this node.
	if [ -f "$conf" ] && is_managed "$conf"; then
		managed=1
		out "@conf managed"
		out "@section config"
		public "$conf" | raw
	elif [ -f "$conf" ]; then
		out "@conf unmanaged"
	fi
	# wireguard-go on a host without IPv6 reports listen port 0, so the
	# plan takes the config's, also from a line public hides.
	if [ -f "$conf" ] && port=$(conf_port "$conf") && [ -n "$port" ]; then
		out "@confport $port"
	fi
	if [ -s "$WG_DIR/$1.key" ] && have wg; then
		out "@pub $(wg pubkey <"$WG_DIR/$1.key")"
		# Which key the config file and the running interface use, so a key
		# that changed but wasn't loaded shows up. Of a config wglink wrote,
		# also that it has no private key, or one wg can't read: the text
		# plan compares leaves the key out, so it looks the same, and the
		# interface fails at its next start.
		if [ -f "$conf" ] && pub=$(conf_key "$conf" | wg pubkey 2>/dev/null); then
			out "@confpub $pub"
		elif [ -n "$managed" ]; then
			if conf_key "$conf" >/dev/null; then out "@confkey invalid"; else out "@confkey missing"; fi
		fi
	fi
	# @up says a link of that name exists, and @link whether wg lists it as
	# one of its interfaces: "ip -d link" can't tell, since it calls
	# wireguard-go's interfaces "tun".
	if have ip && is_up "$1"; then
		out "@up"
		kind=$(link_kind "$1")
		out "@link $kind"
		if [ "$kind" = wireguard ] && ! reserved "$1" && pub=$(wg show "$1" public-key 2>/dev/null); then out "@livepub $pub"; fi
	fi
	# A change write.sh made with a timer that was neither confirmed nor
	# undone since, or that the timer's script hasn't finished undoing:
	# "armed" while its timer runs or its script is at work, "stale" if
	# neither is, as after a reboot, so that nothing will undo it. Only
	# names wglink writes configs for can have one.
	case $1 in
	*[!a-zA-Z0-9_-]*) ;;
	*)
		if [ -e "$WG_DIR/.$1.pending" ] || [ -e "$WG_DIR/.$1.rearming" ] || [ -e "$WG_DIR/.$1.reverting" ]; then
			if use_systemd && { systemctl is-active --quiet "wglink-revert-$1.timer" 2>/dev/null || fired "wglink-revert-$1.service"; }; then
				out "@pending armed"
			else
				out "@pending stale"
			fi
		fi
		;;
	esac
	# Preshared keys, by hash: in their files, and as the config has them.
	if have sha256sum; then
		psk_peers "$1" | while read -r peer; do
			out "@pskfile $peer $(key_hash "$(cat -- "$WG_DIR/$1.psk.$peer")")"
		done
		if [ -n "$managed" ]; then
			conf_psks "$conf" | while read -r peer psk; do
				out "@pskconf $peer $(key_hash "$psk")"
			done
		fi
	fi
}

# wg_ports passes on "wg show all listen-port", with the port of an
# interface that wg reports as 0 taken from its config in WG_DIR, if it
# has one that names a port: wireguard-go on a host without IPv6 reports
# 0, and the plan needs the port of each of its own interfaces, also of
# those of networks it doesn't ask about here (WG_IFACES), to tell their
# ports from what else is in use on this node. Interface names have no
# spaces, tabs or slashes.
wg_ports() {
	while read -r name port; do
		if [ "$port" = 0 ] && [ -f "$WG_DIR/$name.conf" ] && conf=$(conf_port "$WG_DIR/$name.conf") && [ -n "$conf" ]; then
			port=$conf
		fi
		printf '%s\t%s\n' "$name" "$port"
	done
}

# key_hash prints a key's SHA-256, which reveals nothing about the key.
key_hash() { printf '%s\n' "$1" | sha256sum | cut -d ' ' -f 1; }

# conf_port prints the listen port a config gives its interface, as wg
# reads it: in [Interface], the last ListenPort line, with spaces, tabs and
# anything from "#" on taken out and the key in any case. Only a number
# from 1 to 65535 is printed, never other text of the line.
conf_port() {
	LC_ALL=C tr '\000' '\001' <"$1" | LC_ALL=C awk '
		{ line = $0; sub(/#.*/, "", line); gsub(/[ \t\r]/, "", line) }
		line ~ /^\[/ { section = tolower(line); next }
		section == "[interface]" && tolower(substr(line, 1, 11)) == "listenport=" {
			v = substr(line, 12)
			port = ""
			if (v ~ /^[0-9]+$/ && length(v) <= 5 && v + 0 >= 1 && v + 0 <= 65535) port = v + 0
		}
		END { if (port != "") print port }
	'
}

# conf_key prints the private key in a config, which stays on this node, as
# wg reads it: in [Interface], the last PrivateKey line, with spaces, tabs
# and anything from "#" on taken out and the key in any case. It fails if
# there is no such line.
conf_key() {
	LC_ALL=C tr '\000' '\001' <"$1" | LC_ALL=C awk '
		{ line = $0; sub(/#.*/, "", line); gsub(/[ \t\r]/, "", line) }
		line ~ /^\[/ { section = tolower(line); next }
		section == "[interface]" && tolower(substr(line, 1, 11)) == "privatekey=" { key = substr(line, 12); found = 1 }
		END { if (!found) exit 1; print key }
	'
}
