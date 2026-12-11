# shellcheck shell=sh
# Creates the interface's private key if missing, or a new one with
# WG_ROTATE=1, and prints its public key. The private key never leaves this
# node.

main() {
	exec </dev/null
	have wg || die "wg is not installed; install wireguard-tools"
	key="$WG_DIR/$WG_IFACE.key"
	mkdir -p "$WG_DIR"
	node_lock
	if [ ! -s "$key" ] || [ "$WG_ROTATE" = 1 ]; then
		# A new file that only root can read, never one that is there
		# already; it takes the key's place once the key is whole.
		rm -f -- "$key.new"
		wg genkey >"$key.new"
		mv -f -- "$key.new" "$key"
		out "@created"
	fi
	# "--" before the mode: with POSIXLY_CORRECT set, GNU and busybox chmod
	# read no option after their first operand, and "600 --" names a file.
	chmod -- 600 "$key"
	out "@pub $(wg pubkey <"$key")"
}

# cleanup: a key that didn't get to its place.
cleanup() { rm -f -- "$WG_DIR/$WG_IFACE.key.new"; }
