# shellcheck shell=sh
# Stops the interface and deletes the files wglink wrote for it, including
# its drop-in for wg-quick@IFACE.
#
# Only a config with wglink's marker makes a name wglink's here, so without
# one nothing is touched. Even with one, the link of that name is taken
# down and deleted only if wg lists it as a WireGuard interface: the name
# can be that of another kind of link, such as the machine's eth0, with a
# config left by a write that failed. Then wglink's files go, the link
# stays as it is, and "@kept" says so. If wg can't say what the link is,
# nothing is touched either.

main() {
	exec </dev/null
	conf="$WG_DIR/$WG_IFACE.conf"
	node_lock
	[ -f "$conf" ] || die "there is no $conf, so wglink can't tell that $WG_IFACE is its own; leaving it alone"
	is_managed "$conf" || die "$conf was not written by wglink; leaving it alone"
	kept=
	if is_up "$WG_IFACE"; then
		case $(link_kind "$WG_IFACE") in
		wireguard) ;;
		other) kept=1 ;;
		*) die "couldn't tell whether $WG_IFACE on this node is a WireGuard interface (wg is missing, or \"wg show interfaces\" failed), so wglink left it and its files alone" ;;
		esac
	fi
	if use_systemd; then
		# A change to the interface may still wait for its confirmation.
		# Its timer goes; if it has run out already, its script is putting
		# a config back and starting the interface at this moment, and a
		# removal next to that could leave either behind.
		systemctl stop "$WG_REVERT_UNIT.timer" 2>/dev/null || true
		undoing="this node is undoing an earlier change to $WG_IFACE that wasn't confirmed, so wglink removed nothing; apply again in a moment"
		if fired "$WG_REVERT_UNIT.service"; then die "$undoing"; fi
		# The script acts only if it can rename the pending file, so
		# renaming it first keeps a script that systemd started unseen
		# from doing anything.
		pending="$WG_DIR/.$WG_IFACE.pending"
		if [ -e "$pending" ] && ! mv -f -- "$pending" "$WG_DIR/.$WG_IFACE.rearming" 2>/dev/null; then die "$undoing"; fi
		if [ -n "$kept" ]; then
			# Not stopped: stopping the unit runs "wg-quick down".
			systemctl disable --quiet "$WG_UNIT" 2>/dev/null || true
		else
			systemctl disable --now --quiet "$WG_UNIT" 2>/dev/null || true
		fi
	fi
	if [ -z "$kept" ]; then
		# Through keyless: what the config's hooks print is not this
		# script's to pass on.
		if is_up "$WG_IFACE"; then keyless wg-quick down "$WG_IFACE" 2>/dev/null || true; fi
		# Still there, as without wg-quick: delete it, if it is still WireGuard's.
		if is_up "$WG_IFACE"; then
			if is_wg "$WG_IFACE"; then ip link del dev "$WG_IFACE"; else kept=1; fi
		fi
	fi
	# Every file wglink makes for the interface, also the ones a script
	# that was cut off can leave on its way. The config goes last: it is
	# what says the rest is wglink's, so a removal that is cut off can be
	# run again and finishes. (What wg or wg-quick printed, ".IFACE.err",
	# goes in cleanup, however this ends.)
	psk_peers "$WG_IFACE" | while read -r peer; do rm -f -- "$WG_DIR/$WG_IFACE.psk.$peer"; done
	drop_new_psks "$WG_IFACE"
	rm -f -- "$WG_DIR/$WG_IFACE.key" "$WG_DIR/$WG_IFACE.key.new" \
		"$conf.prev" "$conf.new" "$conf.revert" \
		"$WG_DIR/.$WG_IFACE.strip" "$WG_DIR/.$WG_IFACE.strip.raw" \
		"$WG_DIR/.$WG_IFACE.pending" "$WG_DIR/.$WG_IFACE.rearming" "$WG_DIR/.$WG_IFACE.revert" \
		"$WG_DIR/.$WG_IFACE.confirming" "$WG_DIR/.$WG_IFACE.reverting"
	set_dropin ''
	rm -f -- "$conf"
	if [ -n "$kept" ]; then out "@kept"; fi
	out "@removed"
}

# cleanup: what wg-quick printed, if this is cut off while it runs, or what
# a write that was killed outright left of it.
cleanup() { rm -f -- "$WG_DIR/.$WG_IFACE.err"; }
