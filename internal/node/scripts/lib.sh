# shellcheck shell=sh
# Helpers shared by every node script. wglink prepends "set -eu", a umask
# of 077 and the WG_* variables, then calls main.

out() { printf '%s\n' "$*"; }

die() {
	printf 'wglink: %s\n' "$*" >&2
	exit 1
}

have() { command -v "$1" >/dev/null 2>&1; }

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

# keyless CMD... runs CMD, which reads a config with keys in it, with what
# it prints on stderr passed through hide_keys, and returns its status.
keyless() {
	{ if msg=$("$@" 2>&1 >&3 3>&-); then rc=0; else rc=$?; fi; } 3>&1
	if [ -n "$msg" ]; then printf '%s\n' "$msg" | hide_keys >&2; fi
	return "$rc"
}

# psk_peers IFACE prints the peers that have a preshared key file for IFACE.
psk_peers() {
	for f in "$WG_DIR/$1".psk.*; do
		peer=${f#"$WG_DIR/$1.psk."}
		case $peer in '' | *[!a-z0-9-]*) continue ;; esac
		if [ -f "$f" ]; then out "$peer"; fi
	done
}
