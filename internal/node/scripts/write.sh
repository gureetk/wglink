# shellcheck shell=sh
# Writes WG_CONFIG with this node's secrets filled in, then loads it: live
# with wg syncconf, or by (re)starting. With WG_REVERT seconds, a timer
# undoes the change unless confirm.sh runs first.
#
# What a change replaces is kept until the change is settled. Without a
# timer that is at once: the old file becomes IFACE.conf.prev, and preshared
# key files the new config doesn't use are deleted. With a timer the old
# file waits as IFACE.conf.revert, and the key files stay, until confirm.sh
# settles the change the same way, or the timer puts the old file back. A
# change that still waits when the next write comes keeps what it kept: the
# last confirmed config, not the unconfirmed one, is what the timer puts
# back, and with it how the interface and its unit were before.
#
# With WG_HAVE, the write is made only if the config here is still that
# one: the config wglink planned the write from. With WG_NEW=1 it is made
# only if there is still no config here. See check_have.
#
# A hub's interface forwards, for the address families in WG_FORWARD. This
# script turns that on once the interface is up, and under systemd a
# drop-in for wg-quick@IFACE turns it on at every start. wg-quick's own
# hooks can't: where AppArmor confines wg-quick, as on Ubuntu 26.04, they
# may not write to /proc/sys, and wg-quick deletes the interface when one
# fails.

main() {
	exec </dev/null
	conf="$WG_DIR/$WG_IFACE.conf"
	key="$WG_DIR/$WG_IFACE.key"
	strip="$WG_DIR/.$WG_IFACE.strip"
	script="$WG_DIR/.$WG_IFACE.revert"
	pending="$WG_DIR/.$WG_IFACE.pending"
	mine="$WG_DIR/.$WG_IFACE.rearming"
	have wg-quick || die "wg-quick is not installed; install wireguard-tools"
	have wg || die "wg is not installed; install wireguard-tools"
	node_lock
	# A key that key.sh or psk.sh had on its way when it was killed
	# outright, by kill -9, the OOM killer or a power cut, which run no
	# cleanup. Those scripts delete it however else they end, and run only
	# when there is a key to make or store, so without this it would stay
	# until a rotation or a removal. With the lock held, none of them runs.
	rm -f -- "$key.new"
	drop_new_psks "$WG_IFACE"
	check_link
	[ -s "$key" ] || die "no private key at $key"
	check_key "$key" "private key"
	if [ -f "$conf" ] && ! is_managed "$conf" && [ "$WG_ADOPT" != 1 ]; then
		die "$conf was not written by wglink; use --adopt to replace it"
	fi
	if [ "$WG_REVERT" -gt 0 ] && { ! use_systemd || ! have systemd-run; }; then
		die "undoing a change needs systemd; apply with --no-revert to go ahead without it"
	fi
	waiting=
	# Before anything changes here, a timer included; and again once no
	# timer's script can put another config in place any more.
	check_have
	# A new file, never one that is there already: it gets the key.
	rm -f -- "$conf.new"
	fill >"$conf.new"
	take_pending
	check_have
	unused=$(unused_psks)
	if [ "$WG_REVERT" -gt 0 ]; then
		arm_revert
	elif [ -n "$waiting" ]; then
		# No timer this time, so this write settles the earlier change
		# too: the config that one replaced is the previous one.
		if [ -f "$conf.revert" ]; then settle_backup "$conf.revert" "$conf.new" "$conf.prev"; fi
		rm -f -- "$script" "$mine"
	elif [ -f "$conf" ]; then
		if keep_copy "$conf" "$conf.new"; then backup "$conf" "$conf.prev"; else rm -f -- "$conf.prev"; fi
	fi
	mv -f -- "$conf.new" "$conf"
	if use_systemd; then set_dropin "$(dropin_text)"; fi
	load
	note_loaded
	forward
	# The config holds the preshared keys it uses. Files for any others go
	# now, or with a timer once the change is confirmed: the config the
	# timer would put back may use them.
	if [ "$WG_REVERT" -eq 0 ]; then
		for peer in $unused; do rm -f -- "$WG_DIR/$WG_IFACE.psk.$peer"; done
	fi
	out "@section config"
	public "$conf" | raw
}

# note_loaded notes in the pending file, with a line "@loaded", that the
# config of the change that waits there is loaded, once load has returned.
# The probe reports it, and wglink settles such a change with a live write;
# one the note is missing from is restarted, since the interface may still
# run the config from before: a write cut off between putting the config in
# place and loading it leaves no note. The note goes through descriptor 8,
# which arm_revert opened on the file before it was in place, so it never
# makes a pending file: if the timer's script has taken the change by then,
# the note goes to its file, which it deletes.
note_loaded() {
	if [ "$WG_REVERT" -gt 0 ]; then
		out "@loaded" >&8
		exec 8>&-
	fi
}

# unused_psks prints the peers that have a preshared key file which
# WG_CONFIG doesn't use.
unused_psks() {
	psk_peers "$WG_IFACE" | while read -r peer; do
		if ! printf '%s\n' "$WG_CONFIG" | grep -qxF "PresharedKey = @$peer"; then out "$peer"; fi
	done
}

# take_pending looks for an earlier change to WG_IFACE that was neither
# confirmed nor undone. If there is one, it stops that change's timer and
# renames its pending file, as confirm.sh and the timer's script do before
# they act, so the timer's script can't run across this write; then it sets
# "waiting". If the timer has already run out, its script is undoing the
# change, and this write stops before it changes anything.
#
# .IFACE.rearming is the pending file while a write holds it. One left by a
# write that was killed counts as a pending file.
take_pending() {
	reverting="$WG_DIR/.$WG_IFACE.reverting"
	confirming="$WG_DIR/.$WG_IFACE.confirming"
	if [ -e "$pending" ] || [ -e "$mine" ] || [ -e "$reverting" ] || [ -e "$confirming" ]; then
		undoing="this node is undoing an earlier change to $WG_IFACE that wasn't confirmed, so wglink changed nothing; plan again in a moment"
		if use_systemd; then
			systemctl stop "$WG_REVERT_UNIT.timer" 2>/dev/null || true
			if fired "$WG_REVERT_UNIT.service"; then die "$undoing"; fi
		fi
		# What a timer's script or a confirmation left that was cut off.
		rm -f -- "$reverting" "$confirming"
		if [ -e "$pending" ] || [ -e "$mine" ]; then
			if ! mv -f -- "$pending" "$mine" 2>/dev/null && [ ! -e "$mine" ]; then die "$undoing"; fi
			# Without its script nothing can undo that change any more.
			if [ -f "$script" ]; then waiting=1; fi
		fi
	fi
	# No change waits, so a backup or a script that is still there is what
	# a run that was cut off left: no later run would take it for its own.
	if [ -z "$waiting" ]; then rm -f -- "$mine" "$script" "$conf.revert"; fi
}

# cleanup: the new config and the stripped copies hold the private key and
# the preshared keys, and what wg printed can quote one.
cleanup() {
	rm -f -- "$WG_DIR/$WG_IFACE.conf.new" "$WG_DIR/.$WG_IFACE.strip" "$WG_DIR/.$WG_IFACE.strip.raw" \
		"$WG_DIR/.$WG_IFACE.err"
}

# check_have stops this write if the config on this node is no longer the
# one wglink planned the write from: WG_HAVE, that config in the public form
# the probe sent it in, or none at all with WG_NEW=1. With WG_HAVE empty and
# WG_NEW not 1, nothing is checked. A write it stops prints "@stale" first.
#
# A write that creates the interface comes with WG_NEW=1. A config that is
# here now and wasn't when wglink planned is one no plan has seen: another
# inventory that manages this node may have written it in the meantime, or
# someone by hand. Whether wglink may replace a config that isn't this
# inventory's own is decided when it plans (--adopt, and what its state
# file records), and that was never asked about this one.
#
# A live write comes with one. "wg syncconf" loads peers and keys and
# nothing else, so a live write is right only over a config that differs
# from the new one in nothing else, and wglink worked that out from the
# config its plan saw. Loaded over another config, the new file would say
# one address or MTU and the interface keep another, and the next plan,
# which compares files, would find nothing to do. The node's own timer
# makes that case: it runs out between the plan and this write, and puts
# back the config from before a change that wasn't confirmed.
check_have() {
	if [ "$WG_NEW" = 1 ]; then
		# -f, as the probe looks for a config.
		if [ ! -f "$conf" ]; then return 0; fi
		out "@stale"
		die "$conf is on this node now and wasn't when wglink planned to create $WG_IFACE, as when another wglink inventory set it up in the meantime, so wglink changed nothing; plan again"
	fi
	if [ -z "$WG_HAVE" ]; then return 0; fi
	# The "." keeps the newlines at the end, which $() drops.
	if [ -f "$conf" ] && [ "$(public "$conf" && echo .)" = "$WG_HAVE." ]; then return 0; fi
	changed="$conf changed on this node after wglink planned this change, as when the node undoes a change that wasn't confirmed"
	# "@stale" tells wglink that this node is not as its plan found it.
	out "@stale"
	if [ -n "$waiting" ]; then
		# take_pending has stopped that change's timer by now.
		die "$changed, so wglink didn't write the new config; an earlier change to $WG_IFACE that wasn't confirmed stays there, and its timer is stopped; plan again"
	fi
	die "$changed, so wglink changed nothing; plan again"
}

# check_link refuses, before anything on this node changes, a link named
# WG_IFACE that isn't wglink's to load a config into, restart or replace: a
# link that isn't a WireGuard interface, which --adopt doesn't change, and a
# WireGuard interface that runs without a config here, as one that
# something else set up does, unless WG_ADOPT says to take it over. With a
# config here, main goes by wglink's marker in it.
check_link() {
	is_up "$WG_IFACE" || return 0
	case $(link_kind "$WG_IFACE") in
	wireguard) ;;
	other) die "$WG_IFACE is a network link on this node that isn't a WireGuard interface, so wglink leaves it alone; give the network another interface name" ;;
	*) die "couldn't tell whether $WG_IFACE on this node is a WireGuard interface (\"wg show interfaces\" failed), so wglink leaves it alone" ;;
	esac
	if [ ! -f "$conf" ] && [ "$WG_ADOPT" != 1 ]; then
		die "$WG_IFACE is running on this node without a config at $conf, so it may not be wglink's, and wglink leaves it alone; use --adopt to replace it"
	fi
}

# fill prints WG_CONFIG with the private key after [Interface] and each
# "PresharedKey = @peer" replaced by that peer's key file, once check_key
# has taken it; or, for a peer WG_PSK_KEEP names, by the key the config
# here has for that peer now.
#
# WG_PSK_KEEP is for a peer whose own config wglink doesn't write this time.
# The key file here can hold a key that peer doesn't run, as when an apply
# stored a new key here and stopped before it got to the peer; this config
# then keeps the key it shares with the peer. The file stays as it is.
fill() {
	printf '%s' "$WG_CONFIG" | while IFS= read -r line || [ -n "$line" ]; do
		case $line in
		'[Interface]')
			out "$line"
			out "PrivateKey = $(cat -- "$key")"
			;;
		'PresharedKey = @'*)
			peer=${line#'PresharedKey = @'}
			case " $WG_PSK_KEEP " in
			*" $peer "*)
				# An assignment, so that set -e stops the write if it fails.
				psk=$(kept_psk "$peer")
				out "PresharedKey = $psk"
				continue
				;;
			esac
			psk="$WG_DIR/$WG_IFACE.psk.$peer"
			[ -s "$psk" ] || die "no preshared key for $peer at $psk"
			check_key "$psk" "preshared key for $peer"
			out "PresharedKey = $(cat -- "$psk")"
			;;
		*) out "$line" ;;
		esac
	done
}

# kept_psk PEER prints the preshared key the config here has for PEER, once
# wg takes it as a key, and stops the write if there is none: the config
# changed since wglink planned the write. Of two lines for PEER it keeps the
# last, which is the one wg runs and the probe reports.
kept_psk() {
	kept=
	if [ -f "$conf" ]; then
		kept=$(conf_psks "$conf" | awk -v peer="$1" 'index($0, peer " ") == 1 { k = substr($0, length(peer) + 2) } END { if (k != "") print k }')
	fi
	[ -n "$kept" ] || die "$conf has no preshared key for $1 any more, so wglink changed nothing; plan again"
	printf '%s\n' "$kept" | wg pubkey >/dev/null 2>&1 ||
		die "$conf doesn't hold a valid preshared key for $1, so wglink changed nothing; \"wglink rotate\" replaces the node's keys"
	out "$kept"
}

load() {
	unit=$WG_UNIT
	if use_systemd; then systemctl enable --quiet "$unit"; fi
	if is_up "$WG_IFACE"; then
		if [ "$WG_MODE" = live ]; then
			rm -f -- "$strip" "$strip.raw"
			wg-quick strip "$WG_IFACE" >"$strip.raw"
			zero_unset "$strip.raw" >"$strip"
			keyless wg syncconf "$WG_IFACE" "$strip"
			out "@loaded live"
			return 0
		fi
		if use_systemd && systemctl is-active --quiet "$unit"; then
			was=$(invocation "$unit")
			restart "$unit" || unit_failed "$unit" "$was"
			out "@loaded restart"
			return 0
		fi
		keyless wg-quick down "$WG_IFACE"
	fi
	if use_systemd; then
		was=$(invocation "$unit")
		restart "$unit" || unit_failed "$unit" "$was"
	else
		keyless wg-quick up "$WG_IFACE"
	fi
	out "@loaded start"
}

# restart UNIT restarts it, first clearing systemd's count of its recent
# starts. systemd refuses to start a unit more than a few times in a short
# while (by default 5 times in 10 seconds), and a restart it refuses has
# already stopped the unit, so the interface would stay down. The limit is
# there for units that fail and start over and over; wglink starts this one
# once per change, because it was asked to.
restart() {
	systemctl reset-failed "$1" 2>/dev/null || true
	systemctl restart "$1"
}

# forward_file FAMILY prints the file that turns on forwarding for WG_IFACE
# alone: IPv4's, or IPv6's, which kernels have from Linux 6.17 on (older
# ones forward IPv6 only for the whole machine).
forward_file() {
	case $1 in
	ipv4) out "$WG_SYSCTL/net/ipv4/conf/$WG_IFACE/forwarding" ;;
	ipv6) out "$WG_SYSCTL/net/ipv6/conf/$WG_IFACE/force_forwarding" ;;
	esac
}

# forward turns on forwarding for a hub's interface, which is up by now.
forward() {
	for family in $WG_FORWARD; do
		f=$(forward_file "$family")
		if [ "$family" = ipv6 ] && [ ! -e "$f" ]; then continue; fi
		echo 1 >"$f" || die "couldn't turn on forwarding for $WG_IFACE"
	done
}

# dropin_text prints the drop-in that has systemd turn on a hub's forwarding
# each time wg-quick@IFACE starts, as forward does. Systemd runs it outside
# wg-quick, so AppArmor's profile for wg-quick doesn't apply. "-" keeps the
# unit, and the interface, up if it fails. Prints nothing for other interfaces.
dropin_text() {
	[ -n "$WG_FORWARD" ] || return 0
	out "# Written by wglink: turns on forwarding for $WG_IFACE, a hub, each time it"
	out "# starts, outside wg-quick, whose hooks AppArmor may confine. wglink removes"
	out "# this file when $WG_IFACE stops being a hub or is removed."
	out "[Service]"
	for family in $WG_FORWARD; do
		f=$(forward_file "$family")
		case $family in
		ipv4) out "ExecStartPost=-/bin/sh -c 'echo 1 > $f'" ;;
		ipv6) out "ExecStartPost=-/bin/sh -c 'if [ -e $f ]; then echo 1 > $f; fi'" ;;
		esac
	done
}

# zero_unset FILE prints a stripped config with a zero preshared key and
# keepalive for each peer that has none: wg syncconf leaves out settings a
# config omits, so turning them off would otherwise wait for a restart.
zero_unset() {
	awk '
		function flush() {
			if (peer && !psk) print "PresharedKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
			if (peer && !ka) print "PersistentKeepalive = 0"
		}
		/^[ \t]*\[/ { flush(); peer = tolower($0) ~ /\[peer\]/; psk = ka = 0 }
		tolower($0) ~ /^[ \t]*presharedkey[ \t]*=/ { psk = 1 }
		tolower($0) ~ /^[ \t]*persistentkeepalive[ \t]*=/ { ka = 1 }
		{ print }
		END { flush() }
	' "$1"
}

# arm_revert sets a systemd timer that undoes this change if wglink loses
# contact and can't confirm it: it puts the current config back, or takes a
# new interface down. Which of the two is decided here and written into the
# script the timer runs, so the script never has to work it out from the
# files it finds when it runs.
#
# .IFACE.pending marks the change as neither confirmed nor undone yet.
# confirm.sh and the timer's script each rename it before they act, and
# only the one whose rename works acts: a file can be renamed away once.
#
# If an earlier change still waits ("waiting"), its backup and its script
# stay as they are: they hold the last confirmed config and how the
# interface was then, which is what an unconfirmed change must go back to,
# however many writes it takes. Only the timer starts over.
#
# The pending file lists the peers whose preshared key files this change
# stops using; confirm.sh deletes those files. A line "@live" says the
# write is a live one, and note_loaded adds "@loaded" once the config is
# loaded; neither can be a peer's name.
arm_revert() {
	timer=$WG_REVERT_UNIT
	if [ -z "$waiting" ]; then
		systemctl stop "$timer.timer" 2>/dev/null || true
		if [ -f "$conf" ]; then
			backup "$conf" "$conf.revert"
			revert_script restore >"$script"
		else
			rm -f -- "$conf.revert"
			revert_script remove >"$script"
		fi
	fi
	systemctl reset-failed "$timer.timer" "$timer.service" 2>/dev/null || true
	# Descriptor 8 stays open on the file for note_loaded.
	exec 8>"$mine"
	out "$unused" >&8
	if [ "$WG_MODE" = live ]; then out "@live" >&8; fi
	mv -f -- "$mine" "$pending"
	# Named in full: systemd-run names the timer after the service.
	if ! systemd-run --quiet --collect --unit="$timer.service" --on-active="${WG_REVERT}s" \
		--timer-property=AccuracySec=1s /bin/sh "$script"; then
		# A change that was already waiting keeps waiting, without a timer.
		if [ -z "$waiting" ]; then rm -f -- "$pending" "$script" "$conf.revert"; fi
		die "couldn't set the timer that undoes this change; apply with --no-revert to go ahead without it"
	fi
	out "@revert ${WG_REVERT}s"
}

# revert_script MODE prints what the timer runs. For "restore": put the
# config kept as IFACE.conf.revert back, and the interface and its unit as
# they are now, before the change: up or down, enabled or not. For
# "remove": take down the interface this change creates and delete its
# config. Either way wglink's drop-in for the unit goes back to what it is
# now. Interface and unit names need no escaping: wglink writes only names
# of letters, digits, "-" and "_". File names get "--" all the same, since
# they are relative here.
revert_script() {
	cat <<EOF
#!/bin/sh
# Written by wglink: undoes a change to $WG_IFACE that wasn't confirmed.
cd "\$(dirname "\$0")" || exit 1
# Only one of this script and wglink's confirmation acts on the change: the
# one that renames this file first. If it is gone, there is nothing to undo.
mv -f -- '.$WG_IFACE.pending' '.$WG_IFACE.reverting' 2>/dev/null || exit 0
EOF
	case $1 in
	restore)
		was=down
		enabled="not enabled"
		if is_up "$WG_IFACE"; then was=up; fi
		if systemctl is-enabled --quiet "$WG_UNIT" 2>/dev/null; then enabled=enabled; fi
		out "# The change replaced a config. Put that config back, with $WG_IFACE $was"
		out "# and its unit $enabled, as they were."
		out "[ -f '$WG_IFACE.conf.revert' ] || exit 1"
		if [ "$was" = down ]; then out "systemctl stop '$WG_UNIT'"; fi
		out "mv -f -- '$WG_IFACE.conf.revert' '$WG_IFACE.conf' || exit 1"
		revert_dropin
		if [ "$was" = up ]; then
			# See restart: a refused start would leave the interface down.
			out "systemctl reset-failed '$WG_UNIT' 2>/dev/null"
			out "systemctl restart '$WG_UNIT'"
		fi
		if [ "$enabled" != enabled ]; then out "systemctl disable '$WG_UNIT'"; fi
		;;
	remove)
		cat <<EOF
# The change created $WG_IFACE. Take it down and delete its config.
systemctl disable --now '$WG_UNIT'
rm -f -- '$WG_IFACE.conf'
EOF
		revert_dropin
		;;
	esac
	out "rm -f -- '.$WG_IFACE.reverting' \"\$0\""
}

# revert_dropin prints the revert script's lines that put the drop-in back
# as it is now, whatever the writes before the timer runs out make of it.
revert_dropin() {
	file=$(dropin)
	old=
	if [ -f "$file" ]; then old=$(cat -- "$file"); fi
	if [ -n "$old" ]; then
		out "mkdir -p -- '${file%/*}'"
		out "cat >'$file' <<'WGLINK_EOF'"
		out "$old"
		out "WGLINK_EOF"
		out "systemctl daemon-reload"
	else
		out "if [ -e '$file' ]; then"
		out "	rm -f -- '$file'"
		out "	rmdir -- '${file%/*}' 2>/dev/null"
		out "	systemctl daemon-reload"
		out "fi"
	fi
}

# invocation UNIT prints the id systemd gave the unit's latest start, or
# nothing if it has none.
invocation() {
	systemctl show -p InvocationID --value "$1" 2>/dev/null || true
}

# unit_failed UNIT WAS reports the journal lines of the start of UNIT that
# just failed, in which wg-quick may have quoted a key, and fails. WAS is
# the unit's invocation id before that start. Only that start's lines: the
# unit's journal also holds its earlier starts and stops, and wg-quick
# writes there every hook it runs ("[#] HOOK"), so under a config wglink
# didn't write they can hold its hooks' text. If the unit has no new id,
# its start never began, and nothing of the journal is sent.
unit_failed() {
	id=$(invocation "$1")
	case $id in
	'' | "$2" | *[!0-9a-f]*) ;;
	*)
		journalctl --no-pager -n 15 "_SYSTEMD_INVOCATION_ID=$id" + "INVOCATION_ID=$id" 2>/dev/null |
			hide_keys >&2 || true
		;;
	esac
	die "$1 failed to start"
}
