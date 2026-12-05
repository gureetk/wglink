# shellcheck shell=sh
# Confirms a change to WG_IFACE: stops the timer write.sh set to undo it,
# and makes sure the timer's script can't act on the change any more.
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
	# Once the timer is stopped it can't run out; then see whether it has.
	systemctl stop "$timer.timer" 2>/dev/null || true
	if fired "$timer.service"; then
		die "its timer is already undoing the change to $WG_IFACE"
	fi
	mv -f -- "$pending" "$mine" 2>/dev/null ||
		die "its timer already undid the change to $WG_IFACE"
	systemctl reset-failed "$timer.timer" "$timer.service" 2>/dev/null || true
	rm -f -- "$WG_DIR/$WG_IFACE.conf.revert" "$WG_DIR/.$WG_IFACE.revert" "$mine"
	out "@confirmed"
}
