# shellcheck shell=sh
# Confirms a change to WG_IFACE: stops the timer write.sh set to undo it,
# makes sure the timer's script can't act on the change any more, and
# settles it: the config the change replaced becomes IFACE.conf.prev, and
# the preshared key files the new config stopped using are deleted. Until
# here write.sh kept both, for the timer to go back to.
#
# The script may be about to run, or running: a timer that has run out
# can't be stopped. So the change counts as confirmed only once this script
# has renamed .IFACE.pending, which the timer's script renames too before
# it does anything. A file can be renamed away once, so of the two only one
# acts, however their steps fall. systemd is asked first all the same, and
# a change its timer has started on is left to the timer.

main() {
	exec </dev/null
	timer=$WG_REVERT_UNIT
	pending="$WG_DIR/.$WG_IFACE.pending"
	mine="$WG_DIR/.$WG_IFACE.confirming"
	node_lock
	# Once the timer is stopped it can't run out; then see whether it has.
	systemctl stop "$timer.timer" 2>/dev/null || true
	if fired "$timer.service"; then
		die "its timer is already undoing the change to $WG_IFACE"
	fi
	mv -f -- "$pending" "$mine" 2>/dev/null ||
		die "its timer already undid the change to $WG_IFACE"
	claimed=1
	systemctl reset-failed "$timer.timer" "$timer.service" 2>/dev/null || true
	settle
	out "@confirmed"
}

# settle finishes a confirmation that has renamed the pending file. From
# the rename on nothing undoes the change, so each step here can run again
# after one that was cut off.
settle() {
	conf="$WG_DIR/$WG_IFACE.conf"
	mine="$WG_DIR/.$WG_IFACE.confirming"
	if [ -f "$conf.revert" ]; then settle_backup "$conf.revert" "$conf" "$conf.prev"; fi
	# The pending file lists the peers whose key files the change stopped
	# using, one name a line, as write.sh found them. Its lines "@live" and
	# "@loaded" (see write.sh's arm_revert) are no peer's name.
	while read -r peer; do
		case $peer in '' | *[!a-z0-9-]*) continue ;; esac
		rm -f -- "$WG_DIR/$WG_IFACE.psk.$peer"
	done <"$mine"
	rm -f -- "$WG_DIR/.$WG_IFACE.revert" "$mine"
}

# cleanup: a confirmation that a signal cut off after its rename is
# finished here. The change stays in any case, and without this the backup
# and the timer's script would stay too. Only after this run's own rename:
# before it, the change may be the timer's to undo.
cleanup() {
	if [ -n "${claimed-}" ] && [ -f "$WG_DIR/.$WG_IFACE.confirming" ]; then settle; fi
}
