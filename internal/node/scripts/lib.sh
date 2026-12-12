# shellcheck shell=sh
# Helpers shared by every node script. wglink prepends "set -eu", "set +f
# +C +x +v +a" and "set +o pipefail" where the shell has it (whatever
# SHELLOPTS turned on), a umask of 077, LC_ALL=C and the WG_* variables,
# then calls main.

out() { printf '%s\n' "$*"; }

die() {
	printf 'wglink: %s\n' "$*" >&2
	exit 1
}

have() { command -v "$1" >/dev/null 2>&1; }

# cleanup deletes what a script must not leave behind, such as a file with
# a key in it that was on its way to its place. A script that makes such
# files has its own cleanup; this one is for the others. It runs when the
# script ends at its last line, when a command fails, or on a signal that
# ends it. dash and busybox sh run an EXIT trap only when the shell exits
# by itself, not when a signal ends it, so the signals that end a script
# are trapped and turned into an exit. PIPE is the one a script gets when
# it prints after wglink's connection is gone. SIGKILL, as from kill -9 or
# the OOM killer, can't be trapped, and nor can a power cut: what a script
# ended that way leaves, the next write.sh or remove.sh for the interface
# deletes.
cleanup() { :; }
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 141' PIPE
trap 'exit 143' TERM

# node_lock makes this the only wglink script that changes files in WG_DIR
# for as long as it runs. The lock in the inventory's directory keeps two
# wglink commands apart only when they share that directory; two
# inventories that manage this node, or two copies of one, don't, and the
# scripts give the files they have on their way fixed names
# (IFACE.conf.new, .IFACE.strip, IFACE.key.new and so on), so of two that
# ran here at once one could move the other's half-written file into
# place. The scripts that change something call this first: write, remove,
# key, psk and confirm. probe, status and discover only read, and don't.
#
# The lock is flock's, on WG_DIR itself, held through descriptor 9. The
# kernel drops it when the last process that has the descriptor ends, so a
# script that is killed, however, leaves nothing locked and no lock file.
# Commands that can leave a program running, as wg-quick leaves
# wireguard-go, are started without the descriptor: see keyless.
#
# A script waits WG_LOCK_WAIT seconds for another to finish, then stops
# without having changed anything. Until it holds the lock, the files in
# WG_DIR with those names are the other script's, so its own cleanup is off
# while it waits.
#
# The script a revert timer runs doesn't take the lock: it has to run
# whatever else is stuck here. write, remove and confirm keep it apart by
# renaming its pending file, as before.
#
# Where there is no flock, or flock says it can't lock WG_DIR at all, the
# script goes on without a lock, as every script did before. "Held by
# another" is a status of 1 with nothing on standard error, from
# util-linux's flock and from busybox's alike. Anything else says it
# can't lock: util-linux's flock exits with another status (65 on a
# filesystem that can't lock a directory), and busybox's exits 1 too but
# says why ("flock: Bad file descriptor").
node_lock() {
	if ! have flock || [ ! -d "$WG_DIR" ] || [ ! -r "$WG_DIR" ]; then return 0; fi
	exec 9<"$WG_DIR"
	trap - EXIT
	lock_wait=$WG_LOCK_WAIT
	while :; do
		lock_rc=0
		lock_err=$(flock -n 9 2>&1) || lock_rc=$?
		case $lock_rc:$lock_err in
		0:*) break ;;
		1:) ;;
		*)
			exec 9<&-
			break
			;;
		esac
		if [ "$lock_wait" -le 0 ]; then
			die "another wglink run is changing files in $WG_DIR on this node, so this one changed nothing; try again when that one has finished"
		fi
		lock_wait=$((lock_wait - 1))
		sleep 1
	done
	trap cleanup EXIT
}

# backup SRC DST copies a config to a new file that only root can read,
# whatever SRC's mode is: a config wglink takes over can be readable by
# everyone, and a copy made with cp -p would be too. DST is deleted first,
# so the copy never goes through a file or link that is already there.
backup() {
	rm -f -- "$2"
	cat -- "$1" >"$2"
}

# retired OLD NEW: the config OLD holds a private or preshared key that
# the config NEW doesn't, so a copy of OLD would keep a key that is no
# longer in use. OLD can have been edited by hand since wglink wrote it, so
# its key lines are read the way wg reads them: without spaces and tabs,
# without a comment, and with the name in any case. Both names are files
# in WG_DIR, so neither can pass for one of awk's assignments.
retired() {
	LC_ALL=C awk '
		{
			line = $0
			sub(/#.*/, "", line)
			gsub(/[ \t\r]/, "", line)
			eq = index(line, "=")
			name = tolower(substr(line, 1, eq - 1))
			if (eq == 0 || (name != "privatekey" && name != "presharedkey")) next
			key = substr(line, eq + 1)
			if (new) inuse[key] = 1
			else if (!(key in inuse)) gone = 1
		}
		END { exit !gone }
	' new=1 "$2" new=0 "$1"
}

# keep_copy OLD NEW: a copy of the config OLD may stay on this node once
# NEW has replaced it. Not if wglink wrote OLD and a key in it was replaced
# since, as by "wglink rotate": wglink keeps no copy of a key it retired. A
# config wglink took over is kept as it was, keys and all: it is the only
# copy of what was there.
keep_copy() { ! is_managed "$1" || ! retired "$1" "$2"; }

# settle_backup OLD NEW PREV: OLD, the backup of the config that NEW
# replaced, becomes PREV, the copy wglink keeps of the config before the
# last change. If no copy of OLD may stay, the PREV there was goes too: it
# holds the same key.
settle_backup() {
	if keep_copy "$1" "$2"; then
		mv -f -- "$1" "$3"
	else
		rm -f -- "$1" "$3"
	fi
}

# raw marks lines of command output so they can't pass for directives. awk
# also ends a last line that has no newline, which would swallow the next
# directive.
raw() { awk '{ print "|" $0 }'; }

# is_managed FILE: the file starts with wglink's marker.
is_managed() {
	first=
	IFS= read -r first <"$1" || true
	case $first in "# Managed by wglink"*) return 0 ;; esac
	return 1
}

# public FILE prints what may leave this node of a config wglink wrote:
# only the lines wglink writes, in the form it writes them. The private key
# after [Interface] is left out, each "PresharedKey = " line's value becomes
# "(set)", and every other line, such as a comment, a hook or a key written
# another way, becomes a line that says one was hidden, so an edit still
# shows. wgconf.Public does the same, so hashes match; keep the two in step.
# In the C locale awk reads bytes; tr turns NUL bytes, which some awks end a
# line at, into another byte no rule takes.
public() {
	LC_ALL=C tr '\000' '\001' <"$1" | LC_ALL=C awk -v q="'" '
		BEGIN {
			first = "^# (Managed by wglink [(]network [a-z0-9-]+[)][.] Edits here are replaced on the next apply[.]|Exported by wglink for [a-z0-9-]+ [(]network [a-z0-9-]+[)][.] wglink can" q "t update this copy;)$"
			prefixes = "([0-9a-f.:]+/[0-9]+(, [0-9a-f.:]+/[0-9]+)*)?"
			setting = "^((Address|AllowedIPs) = " prefixes "|(ListenPort|MTU|PersistentKeepalive) = [0-9]+|Endpoint = ([A-Za-z0-9._-]+|[[][0-9A-Fa-f:.]+[]]):[0-9]+)$"
			keep["[Interface]"] = keep["[Peer]"] = 1
			keep["# Hub: wglink turns on forwarding for this interface, outside wg-quick."] = 1
			keep["# export again when wglink plan says so."] = 1
			keep["PostUp = echo 1 > /proc/sys/net/ipv4/conf/%i/forwarding"] = 1
			keep["PostUp = if [ -e /proc/sys/net/ipv6/conf/%i/force_forwarding ]; then echo 1 > /proc/sys/net/ipv6/conf/%i/force_forwarding; fi"] = 1
		}
		{ after = prev; prev = $0 }
		$0 == "" || ($0 in keep) { print; next }
		NR == 1 && $0 ~ first { print; next }
		after == "[Peer]" && length($0) <= 34 && $0 ~ /^# [a-z][a-z0-9-]*$/ { print; next }
		after == "[Interface]" && index($0, "PrivateKey = ") == 1 { next }
		index($0, "PresharedKey = ") == 1 { print "PresharedKey = (set)"; next }
		$0 ~ setting || (length($0) == 56 && $0 ~ "^PublicKey = [A-Za-z0-9+/]+=$") { print; next }
		{ print "# (wglink hid a line here that it did not write)" }
	'
}

use_systemd() {
	case $WG_SERVICE in
	systemd) return 0 ;;
	none) return 1 ;;
	esac
	[ -d /run/systemd/system ] && have systemctl
}

# Interface names reach wg, wg-quick and ip where none of them reads
# options (after "show", "up", "dev" and so on), and none of them takes
# "--" there. Other tools get "--" before operands.

# is_up NAME: a link named NAME exists, of any kind and in any state.
is_up() { ip link show dev "$1" >/dev/null 2>&1; }

# link_kind NAME says what wg makes of the link NAME: "wireguard" if wg
# lists it among its interfaces, "other" if wg lists them without it, and
# "unknown" if wg is missing or can't list them. wg's list is what tells:
# it holds kernel interfaces and userspace ones, such as wireguard-go's,
# which ip calls "tun" like any other tun device, and wg-quick goes by it
# too. The name is matched as text, as wg-quick matches it.
link_kind() {
	if ! have wg || ! wgs=$(wg show interfaces 2>/dev/null); then
		out unknown
		return 0
	fi
	case " $(printf '%s\n' "$wgs" | tr '\n\t' '  ') " in
	*" $1 "*) out wireguard ;;
	*) out other ;;
	esac
}

# is_wg NAME: NAME is a WireGuard interface, for certain. wglink takes
# down, deletes or loads a config into a link only if this holds, whatever
# the files in WG_DIR say: a name in wglink.yaml can be that of the
# machine's own network link, such as eth0.
is_wg() { [ "$(link_kind "$1")" = wireguard ]; }

# reserved NAME: wg show reads "all" and "interfaces" as keywords, not as
# interface names, and Linux keeps "all" and "default" for its sysctls,
# though a link can be renamed to one. wglink never asks wg about them.
reserved() {
	case $1 in all | default | interfaces) return 0 ;; esac
	return 1
}

# forward_file FAMILY IFACE prints the file that turns on forwarding for
# IFACE alone: IPv4's, or IPv6's, which kernels have from Linux 6.17 on
# (older ones forward IPv6 only for the whole machine).
forward_file() {
	case $1 in
	ipv4) out "$WG_SYSCTL/net/ipv4/conf/$2/forwarding" ;;
	ipv6) out "$WG_SYSCTL/net/ipv6/conf/$2/force_forwarding" ;;
	esac
}

# forward turns on forwarding for WG_IFACE, a hub's interface that is up,
# for the address families in WG_FORWARD: write.sh after each start it
# makes, and forward.sh for a hub that something else started.
forward() {
	for family in $WG_FORWARD; do
		f=$(forward_file "$family" "$WG_IFACE")
		if [ "$family" = ipv6 ] && [ ! -e "$f" ]; then continue; fi
		echo 1 >"$f" || die "couldn't turn on forwarding for $WG_IFACE"
	done
}

# forwarding IFACE PREFIX prints "PREFIX FAMILY STATE" for each address
# family that this node can forward on IFACE alone, from the file that
# turns it on (forward_file): STATE is 1 if IFACE forwards that family, 0 if
# it doesn't, and "unknown" if the file holds anything else or can't be
# read. IPv6 arriving on any interface is forwarded while the machine
# forwards IPv6 (net.ipv6.conf.all.forwarding), whatever IFACE's own file
# says, so then it is 1. A hub that something other than wglink started,
# as an rc script or "wg-quick up" by hand where no drop-in runs, has it
# off. This only reads. It prints nothing for a link that is gone, whose
# files are gone with it, and nothing for a name that isn't one, or is one
# of Linux's own sysctl directories ("all", "default"), whose files are the
# whole machine's.
forwarding() {
	case $1 in '' | . | .. | *[!a-zA-Z0-9_=+.-]*) return 0 ;; esac
	if reserved "$1"; then return 0; fi
	for fwd_family in ipv4 ipv6; do
		fwd_file=$(forward_file "$fwd_family" "$1")
		if [ ! -e "$fwd_file" ]; then continue; fi
		fwd_state=$(cat -- "$fwd_file" 2>/dev/null) || fwd_state=
		if [ "$fwd_family" = ipv6 ] && [ "$(cat -- "$WG_SYSCTL/net/ipv6/conf/all/forwarding" 2>/dev/null)" = 1 ]; then fwd_state=1; fi
		# Only the two values the kernel writes go on; not a byte of
		# anything else in the file leaves this node.
		case $fwd_state in 0 | 1) ;; *) fwd_state=unknown ;; esac
		out "$2 $fwd_family $fwd_state"
	done
}

# WG_UNIT and WG_REVERT_UNIT name WG_IFACE's units in full, such as
# wg-quick@wg0.service, with the name escaped as systemctl escapes unit
# names, so that systemd takes the whole interface name as the instance,
# even one that ends in a unit type.
#
# dropin prints where wglink keeps its drop-in for WG_UNIT.
dropin() { out "$WG_UNITS/$WG_UNIT.d/wglink-forwarding.conf"; }

# set_dropin TEXT makes that drop-in hold TEXT, or removes it when TEXT is
# empty, and has systemd load the change.
set_dropin() {
	file=$(dropin)
	if [ -n "$1" ]; then
		if [ -f "$file" ] && [ "$(cat -- "$file")" = "$1" ]; then return 0; fi
		mkdir -p -- "${file%/*}"
		out "$1" >"$file"
	elif [ -e "$file" ]; then
		rm -f -- "$file"
		rmdir -- "${file%/*}" 2>/dev/null || true
	else
		return 0
	fi
	if use_systemd; then systemctl daemon-reload; fi
}

# fired UNIT: systemd is running the service UNIT, is starting or stopping
# it, or has it queued to start. That is how a revert timer's service is
# from the moment its timer runs out: at first only queued, which
# "systemctl is-active" doesn't show.
fired() {
	systemctl show -p ActiveState -p Job "$1" 2>/dev/null |
		grep -Eqx 'ActiveState=(active|activating|deactivating|reloading)|Job=.+'
}

# pending_state NAME prints how a change that write.sh made to interface
# NAME, and that was neither confirmed nor undone since, stands: "armed"
# while its timer runs or the timer's script is at work, "stale" if
# neither is, as after a reboot, so that nothing will undo it. It prints
# nothing if no change waits, and for a name wglink writes no configs for.
pending_state() {
	case $1 in *[!a-zA-Z0-9_-]*) return 0 ;; esac
	if [ -e "$WG_DIR/.$1.pending" ] || [ -e "$WG_DIR/.$1.rearming" ] || [ -e "$WG_DIR/.$1.reverting" ]; then
		if use_systemd && { systemctl is-active --quiet "wglink-revert-$1.timer" 2>/dev/null || fired "wglink-revert-$1.service"; }; then
			out armed
		else
			out stale
		fi
	fi
}

# pending_load NAME prints how far write.sh got with loading the config of
# such a change, as it notes it in the change's pending file: "loaded" once
# it has loaded it, "live" while it hasn't yet and the write is a live one,
# which a live load finishes. It prints nothing otherwise: for a change cut
# off before its load, and for a pending file an older wglink wrote, which
# lists peers alone. Only .NAME.pending itself counts, not the names a
# write or the timer's script gives it while they hold the change, and only
# a line that is one of the two words, exactly; tr makes sure that no NUL
# byte has grep take the file for binary data, which it may split at bytes
# that aren't text.
pending_load() {
	case $1 in *[!a-zA-Z0-9_-]*) return 0 ;; esac
	f="$WG_DIR/.$1.pending"
	[ -f "$f" ] || return 0
	if tr '\000' '\001' <"$f" | grep -qxF -- @loaded; then
		out loaded
	elif tr '\000' '\001' <"$f" | grep -qxF -- @live; then
		out live
	fi
}

# check_key FILE WHAT refuses a key file wg can't read, naming the file
# but not what is in it. wg quotes a key it can't read when it reads a
# config ("Key is not the correct length or format: `KEY'"), so a damaged
# file must not reach the config. wg pubkey reads a key as wg does and
# never quotes it.
check_key() {
	wg pubkey <"$1" >/dev/null 2>&1 ||
		die "$1 doesn't hold a valid $2, so wglink changed nothing; \"wglink rotate\" replaces the node's keys"
}

# hide_keys copies its input, with the value hidden on each line where wg
# quotes something in a config it can't read, since that can be a key:
# "Key is not the correct length or format: `VALUE'" and
# "Line unrecognized: `LINE'". The message itself stays, also in journal
# lines, which put the program's name and more before it. sed runs in the
# C locale: in a UTF-8 one, GNU sed's ".*" doesn't match a byte that isn't
# UTF-8, which a damaged key file often holds, and the line would go
# through as it is.
hide_keys() {
	LC_ALL=C sed -e 's/\(Key is not the correct length or format\): `.*$/\1 (wglink hid the value)/' \
		-e 's/\(Line unrecognized\): `.*$/\1 (wglink hid the line)/'
}

# keyless CMD... runs CMD, which reads a config with keys in it, and
# returns its status. What CMD prints, on either stream, goes to a file
# first and from there to this script's stderr through hide_keys.
#
# So nothing CMD prints passes for a line of the script's own: wg-quick
# runs the config's hooks, and what those print is the node's text, not
# wglink's. And the script doesn't wait for a program CMD leaves running.
# Read through a pipe, CMD's output ends only when every program that holds
# the pipe has closed it, and wg-quick leaves wireguard-go running on a
# node without the kernel module.
#
# CMD runs without LOG_LEVEL. With it set, to anything but "silent",
# wireguard-go keeps the output it was started with and writes its log
# there for as long as the interface is up. Here that is the file, which
# is deleted by then: nothing on the node would list it, and it would grow
# until the interface goes down. Without LOG_LEVEL wireguard-go takes
# /dev/null, as it does by default. This script's own environment has the
# variable when the controller's has, on a node wglink reaches as "local"
# or through "exec".
#
# The file is in WG_DIR, where AppArmor's profiles for wg and wg-quick let
# them write. The programs wg-quick starts under profiles of their own (ip,
# nft and sysctl on Ubuntu 26.04) may not write there, so what those print
# is lost on such a node; wg-quick's own lines, which name each command it
# runs, and its status are not. The file can hold a key that wg quoted, so
# cleanup deletes it too.
#
# CMD runs without descriptor 9, which holds this script's lock on WG_DIR
# (node_lock): a program CMD leaves running, as wg-quick leaves
# wireguard-go or a hook leaves a daemon, would keep the lock with it, and
# no wglink script could change this node until that program ended. Nor
# with descriptor 8, which write.sh holds open on a pending file.
#
# CMD runs without SHELLOPTS and BASH_ENV, which this script's environment
# has when the node's has. wg-quick is a bash script: bash turns on the
# options SHELLOPTS names, and runs the file BASH_ENV names, before its
# first line, and with xtrace on, as from SHELLOPTS=xtrace or a "set -x"
# in that file, it prints each line of the config it reads, the private
# key with it. The header turns this script's own options off, but bash
# alone keeps an exported SHELLOPTS in step with them, and dash and busybox
# sh pass it on as it came. env is a program, so it takes them out also
# where bash keeps SHELLOPTS read-only and "unset" fails. write.sh starts
# "wg-quick strip" the same way.
keyless() {
	errf="$WG_DIR/.$WG_IFACE.err"
	rm -f -- "$errf"
	if (
		unset LOG_LEVEL
		exec env -u SHELLOPTS -u BASH_ENV "$@"
	) >"$errf" 2>&1 8>&- 9>&-; then rc=0; else rc=$?; fi
	hide_keys <"$errf" >&2 || true
	rm -f -- "$errf"
	return "$rc"
}

# drop_new_psks IFACE deletes the preshared keys of IFACE that psk.sh had
# on their way: "IFACE.psk.PEER.new". PEER must be a peer's name, as in
# psk_peers, so that no file of an interface named "IFACE.psk.…" is taken
# for one.
drop_new_psks() {
	for f in "$WG_DIR/$1".psk.*.new; do
		peer=${f#"$WG_DIR/$1.psk."}
		peer=${peer%.new}
		case $peer in '' | *[!a-z0-9-]*) continue ;; esac
		rm -f -- "$f"
	done
}

# conf_psks FILE prints "peer key" for each preshared key in a config,
# naming peers by the comment wglink writes right after [Peer], and only one
# of the form public passes on, so no other comment leaves this node. The
# keys stay on this node: the probe sends their hashes, and write.sh can
# keep one in a config it writes (WG_PSK_KEEP). A key line is read as wg
# reads it: any case, a comment cut, spaces, tabs and CR removed. A peer
# with more than one prints each; wg runs the last.
conf_psks() {
	LC_ALL=C awk '
		{ after = prev; prev = $0 }
		/^\[/ { name = ""; next }
		after == "[Peer]" && length($0) <= 34 && $0 ~ /^# [a-z][a-z0-9-]*$/ { name = substr($0, 3); next }
		{ line = $0; sub(/#.*/, "", line); gsub(/[ \t\r]/, "", line) }
		tolower(substr(line, 1, 13)) == "presharedkey=" {
			if (name != "") print name, substr(line, 14)
		}
	' "$1"
}

# psk_peers IFACE prints the peers that have a preshared key file for IFACE.
psk_peers() {
	for f in "$WG_DIR/$1".psk.*; do
		peer=${f#"$WG_DIR/$1.psk."}
		case $peer in '' | *[!a-z0-9-]*) continue ;; esac
		if [ -f "$f" ]; then out "$peer"; fi
	done
}
