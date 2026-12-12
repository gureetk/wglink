// Package nodetest fakes nodes for tests: wglink's real scripts run under a
// real shell, with stub WireGuard, systemd and iproute2 tools that keep their
// state in temp directories.
//
// Everything else the scripts run (sed, awk, grep, coreutils) comes from a
// userland: this machine's own tools, or with WGLINK_TEST_USERLAND=busybox
// only busybox's applets, as on a busybox-only node such as Alpine.
package nodetest

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gureetk/wglink/internal/runner"
)

// UserlandEnv names the variable that picks the default userland for fakes:
// "system" (the default) or "busybox".
const UserlandEnv = "WGLINK_TEST_USERLAND"

// The userlands a fake can run with.
const (
	System  = "system"  // this machine's tools from /usr/bin and /bin
	Busybox = "busybox" // only busybox applets
)

// Userland returns the userland fakes use unless a test picks one.
func Userland() string {
	if os.Getenv(UserlandEnv) == Busybox {
		return Busybox
	}
	return System
}

// Userlands lists the userlands this machine can run fakes with, for tests
// that cover every one whatever the default.
func Userlands() []string {
	if _, err := exec.LookPath("busybox"); err == nil {
		return []string{System, Busybox}
	}
	return []string{System}
}

// stubs stand in for system tools. They keep state in $STUB and log every
// call to $STUB/log. Private keys look like "priv000…1A=" and their public
// keys like "pub0000…1A=": canonical base64 of 32 bytes, as wg prints keys,
// so that wglink's key validator takes them.
//
// A test can make a script wait inside a stub (Fake.Hold): "wg genkey"
// waits once it has printed the key ("wg-genkey"), "wg syncconf" before it
// reads the config ("wg-syncconf"), "wg-quick down" once the hooks have
// printed and before the link goes ("wg-quick-down"), and "pvesh get"
// before it answers ("pvesh"). It can also have a stub kill the script
// that calls it (Fake.KillAt).
//
// Like the real tools, wg pubkey refuses a damaged key without quoting it,
// while wg syncconf and wg-quick up quote the value they can't read (Stage
// 0.2 item 4), and wg-quick up echoes each PreUp and PostUp hook it runs
// ("[#] HOOK", wg-quick:294). Under systemd that goes to the journal
// ($STUB/journal), each line after the id of the unit's start that wrote
// it, as systemd records the invocation id; journalctl prints the lines of
// one start, or all of them.
var stubs = map[string]string{
	"wg": `#!/bin/sh
echo "wg $*" >> "$STUB/log"
case $1 in
genkey) n=$(cat "$STUB/keyseq" 2>/dev/null || echo 0); n=$((n + 1)); echo "$n" > "$STUB/keyseq"; printf 'priv%038dA=\n' "$((n + ${STUB_KEYBASE:-0}))"
	` + holdLine("wg-genkey") + ` ;;
pubkey)
	# A key, then nothing but whitespace, or a message without the key.
	in=$(cat)
	if ! printf '%s\n' "$in" | awk 'NR == 1 { k = $0; sub(/[ \t\r]+$/, "", k); ok = length(k) == 44 && k ~ /^[A-Za-z0-9+\/]+=$/; next } /[^ \t\r]/ { ok = 0 } END { exit !ok }'; then
		echo "wg: Key is not the correct length or format" >&2
		exit 1
	fi
	printf '%s\n' "$in" | head -n 1 | tr -d ' \t\r' | sed 's/^priv/pub0/' ;;
syncconf) ` + holdLine("wg-syncconf") + `
	` + killLine("syncconf") + `
	stub-wg-read "$3" >&2 || exit 1; cp "$3" "$STUB/synced.$2" ;;
show)
	# With $STUB/cant-list, wg can't list interfaces, as where AppArmor
	# denies it its userspace socket directory (Ubuntu 26.04 with a
	# /run/wireguard); it can still show one it is asked for by name.
	if [ -e "$STUB/cant-list" ] && { [ "$2" = all ] || [ "$2" = interfaces ]; }; then
		echo "Unable to list interfaces: Permission denied" >&2
		exit 1
	fi
	if [ "$2" = all ] && [ "$3" = listen-port ]; then cat "$STUB/listen" 2>/dev/null; exit 0; fi
	if [ "$2" = interfaces ]; then
		# Links that SetLink made some other kind aren't WireGuard's.
		for f in "$STUB"/up/*; do
			[ -e "$f" ] || continue
			[ "$(cat "$STUB/kind/${f##*/}" 2>/dev/null || echo wireguard)" = wireguard ] && printf '%s ' "${f##*/}"
		done
		echo
		exit 0
	fi
	if [ "$(cat "$STUB/kind/$2" 2>/dev/null || echo wireguard)" != wireguard ]; then
		echo "Unable to access interface: Protocol not supported" >&2
		exit 1
	fi
	if [ "$3" = public-key ]; then
		# The running key: the dump's if there is one, else the config's.
		if [ -e "$STUB/dump.$2" ]; then head -n 1 "$STUB/dump.$2" | cut -f 2; exit 0; fi
		sed -n 's/^PrivateKey = priv/pub0/p' "$STUB_WGDIR/$2.conf"
		exit 0
	fi
	if [ -e "$STUB/dump.$2" ]; then cat "$STUB/dump.$2"; exit 0; fi
	# Build a dump from the config; every peer was last seen at $STUB/handshake.
	hs=$(cat "$STUB/handshake" 2>/dev/null || echo 0)
	awk -v hs="$hs" '
	function flush() { if (pk != "") peers[n++] = pk "\t" psk "\t" ep "\t" aips "\t" hs "\t1000\t2000\t" ka }
	BEGIN { FS = " = " }
	/^PrivateKey/ { priv = $2 }
	/^ListenPort/ { port = $2 }
	/^\[Peer\]/ { flush(); pk = ""; psk = "(none)"; ep = "(none)"; aips = "(none)"; ka = "off"; next }
	/^PublicKey/ { pk = $2 }
	/^PresharedKey/ { psk = $2 }
	/^Endpoint/ { ep = $2 }
	/^AllowedIPs/ { aips = $2; gsub(/, /, ",", aips) }
	/^PersistentKeepalive/ { ka = $2 }
	END { flush(); pub = priv; sub(/^priv/, "pub0", pub); print priv "\t" pub "\t" port "\toff"; for (i = 0; i < n; i++) print peers[i] }
	' "$STUB_WGDIR/$2.conf" ;;
esac
`,
	// A link wg-quick makes has its own sysctls under $STUB_SYSCTL, with
	// forwarding off. With $STUB/hook-says, "wg-quick up" and "wg-quick
	// down" print that file, as the hooks of the config they run would;
	// a unit's output goes to the journal instead. With $STUB/daemon,
	// "wg-quick up" leaves a program running for that many seconds that
	// keeps its output. With $STUB/wireguard-go, it leaves one running for
	// that many seconds that does with its output what wireguard-go does:
	// it keeps the output it was started with if LOG_LEVEL is set and
	// isn't "silent", and takes /dev/null otherwise. Where its output
	// goes, it notes in $STUB/wireguard-go.fds. With
	// $STUB/confined, wg-quick is confined as by
	// Ubuntu 26.04's AppArmor profile: a PostUp hook can't write to
	// /proc/sys, and wg-quick deletes the link again.
	"wg-quick": `#!/bin/sh
[ -n "$STUB_QUIET" ] || echo "wg-quick $*" >> "$STUB/log"
case $1 in
up)
	# A link of that name, of any kind, is in the way.
	if [ -e "$STUB/up/$2" ]; then
		echo "wg-quick: ` + "\\`" + `$2' already exists" >&2
		exit 1
	fi
	# wg setconf reads the config before the hooks run.
	stub-wg-read "$STUB_WGDIR/$2.conf" >&2 || exit 1
	sed -n 's/^P[a-z]*Up = /[#] /p' "$STUB_WGDIR/$2.conf" >&2
	if [ -e "$STUB/confined" ] && grep -q '^PostUp = .*/proc/sys/' "$STUB_WGDIR/$2.conf"; then
		echo "/usr/bin/wg-quick: line 295: /proc/sys/net/ipv4/conf/$2/forwarding: Permission denied" >&2
		exit 1
	fi
	mkdir -p "$STUB/up" "$STUB_SYSCTL/net/ipv4/conf/$2" "$STUB_SYSCTL/net/ipv6/conf/$2"
	# What wg-quick sets on the link from the config (Fake.Link).
	{ grep -e '^Address = ' -e '^MTU = ' -e '^ListenPort = ' "$STUB_WGDIR/$2.conf" || :; } > "$STUB/up/$2"
	echo 0 > "$STUB_SYSCTL/net/ipv4/conf/$2/forwarding"
	echo 0 > "$STUB_SYSCTL/net/ipv6/conf/$2/force_forwarding"
	if [ -z "$STUB_QUIET" ] && [ -e "$STUB/hook-says" ]; then cat "$STUB/hook-says"; fi
	if [ -z "$STUB_QUIET" ] && [ -e "$STUB/daemon" ]; then sleep "$(cat "$STUB/daemon")" & fi
	if [ -z "$STUB_QUIET" ] && [ -e "$STUB/wireguard-go" ]; then
		go='out=$(readlink "/proc/$$/fd/1"); err=$(readlink "/proc/$$/fd/2"); printf "%s\\n" "$out" "$err" > "$STUB/wireguard-go.new"; mv "$STUB/wireguard-go.new" "$STUB/wireguard-go.fds"; sleep "$(cat "$STUB/wireguard-go")"'
		if [ -n "${LOG_LEVEL:-}" ] && [ "$LOG_LEVEL" != silent ]; then sh -c "$go" & else sh -c "$go" > /dev/null 2>&1 & fi
	fi
	;;
down)
	if [ "$(cat "$STUB/kind/$2" 2>/dev/null || echo wireguard)" != wireguard ]; then
		echo "wg-quick: ` + "\\`" + `$2' is not a WireGuard interface" >&2
		exit 1
	fi
	if [ -z "$STUB_QUIET" ] && [ -e "$STUB/hook-says" ]; then cat "$STUB/hook-says"; fi
	` + holdLine("wg-quick-down") + `
	rm -rf "$STUB/up/$2" "$STUB_SYSCTL/net/ipv4/conf/$2" "$STUB_SYSCTL/net/ipv6/conf/$2" ;;
strip) grep -v '^Address' "$STUB_WGDIR/$2.conf" ;;
esac
`,
	// Units run wg-quick as systemd's wg-quick@.service does, then the
	// ExecStartPost lines of drop-ins as of the last daemon-reload. A unit
	// is named as systemd names it: as given if it ends in a unit type,
	// else with ".service" added, so wg-quick@wg9.service is wg9's unit.
	// wg-quick gets the instance as it is, as from %i. Each start gets a new
	// invocation id, which "show -p InvocationID --value" prints. With
	// $STUB/refuse-start, a restart fails before the start begins, as when
	// a dependency fails: the unit keeps its id.
	//
	// "show -p ActiveState -p Job UNIT" prints what a test wrote to
	// $STUB/state.UNIT and $STUB/job.UNIT: a timer's service that systemd
	// has queued to start has a job, and is "activating" and then "active"
	// while it runs. Without those files a unit is "active" if it was
	// started here, else "inactive", and has no job.
	//
	// "enable" and "disable" keep $STUB/enabled/UNIT, which "is-enabled"
	// reads; "stop" of a wg-quick unit takes its interface down, as its
	// ExecStop does. A timer is active while $STUB/timers has it.
	//
	// With $STUB/start-limit holding a number, a unit starts at most that
	// many times until "reset-failed" names it, as systemd's
	// StartLimitBurst allows a unit 5 starts in 10 seconds: a restart past
	// the limit stops the unit and then fails to start it.
	//
	// A call waits at a hold a test placed on its verb (Fake.Hold).
	"systemctl": `#!/bin/sh
echo "systemctl $*" >> "$STUB/log"
` + holdLine("$1") + `
unit=
for a; do unit=$a; done
case $unit in
*.service | *.socket | *.device | *.mount | *.automount | *.swap | *.target | *.path | *.timer | *.slice | *.scope) ;;
*) unit=$unit.service ;;
esac
iface=${unit#wg-quick@}
iface=${iface%.service}
case $1 in
daemon-reload) rm -rf "$STUB/loaded"; cp -R "$STUB_UNITS" "$STUB/loaded" ;;
is-active) [ -e "$STUB/active/$unit" ] || [ -e "$STUB/timers/$unit" ] ;;
is-enabled) [ -e "$STUB/enabled/$unit" ] ;;
enable) mkdir -p "$STUB/enabled"; touch "$STUB/enabled/$unit" ;;
reset-failed) shift; for u; do rm -f "$STUB/starts.$u"; done ;;
show)
	case "$2 $3 $4 $5" in
	"-p InvocationID --value "*) cat "$STUB/invocation.$unit" 2>/dev/null; echo ;;
	"-p ActiveState -p Job")
		if [ -e "$STUB/state.$unit" ]; then echo "ActiveState=$(cat "$STUB/state.$unit")"
		elif [ -e "$STUB/active/$unit" ]; then echo "ActiveState=active"
		else echo "ActiveState=inactive"; fi
		echo "Job=$(cat "$STUB/job.$unit" 2>/dev/null)" ;;
	esac ;;
restart|start)
	` + killLine("restart") + `
	if [ -e "$STUB/refuse-start" ]; then
		echo "Job for $unit failed. See \"systemctl status $unit\" for details." >&2
		exit 1
	fi
	mkdir -p "$STUB/active"
	STUB_QUIET=1 wg-quick down "$iface"
	if [ -e "$STUB/start-limit" ]; then
		starts=$(cat "$STUB/starts.$unit" 2>/dev/null || echo 0); starts=$((starts + 1)); echo "$starts" > "$STUB/starts.$unit"
		if [ "$starts" -gt "$(cat "$STUB/start-limit")" ]; then
			rm -f "$STUB/active/$unit"
			echo "Job for $unit failed. See \"systemctl status $unit\" for details. (start-limit-hit: Start request repeated too quickly.)" >&2
			exit 1
		fi
	fi
	n=$(cat "$STUB/invocations" 2>/dev/null || echo 0); n=$((n + 1)); echo "$n" > "$STUB/invocations"
	id=$(printf '%032x' "$n")
	printf '%s' "$id" > "$STUB/invocation.$unit"
	# What the unit prints goes to the journal, not to systemctl's caller.
	STUB_QUIET=1 wg-quick up "$iface" 2>"$STUB/unit.err"
	up=$?
	sed "s/^/$id wg-quick[1]: /" "$STUB/unit.err" >> "$STUB/journal"
	if [ "$up" != 0 ]; then
		rm -f "$STUB/active/$unit"
		echo "Job for $unit failed because the control process exited with error code." >&2
		exit 1
	fi
	touch "$STUB/active/$unit"
	cat "$STUB/loaded/$unit.d"/*.conf 2>/dev/null | sed -n 's/^ExecStartPost=-\{0,1\}//p' |
		while IFS= read -r cmd; do eval "$cmd" || true; done
	` + killLine("restarted") + `
	if [ -e "$STUB/fail" ]; then
		echo "$id journal: handshake failed" >> "$STUB/journal"
		exit 1
	fi ;;
disable)
	rm -f "$STUB/enabled/$unit"
	# Only --now stops the unit, which runs wg-quick down.
	case " $* " in *" --now "*) rm -f "$STUB/active/$unit"; STUB_QUIET=1 wg-quick down "$iface" ;; esac ;;
stop)
	shift
	for u; do
		case $u in
		wg-quick@*.service) rm -f "$STUB/active/$u"; u=${u#wg-quick@}; STUB_QUIET=1 wg-quick down "${u%.service}" ;;
		*) rm -f "$STUB/timers/$u" ;;
		esac
	done ;;
esac
`,
	// pvesh answers "get PATH" from $STUB/pvesh_PATH, with slashes as
	// underscores, or fails with $STUB/pvesh_PATH.err.
	"pvesh": `#!/bin/sh
echo "pvesh $*" >> "$STUB/log"
[ "$1" = get ] || exit 2
` + holdLine("pvesh") + `
f="$STUB/pvesh$(printf '%s' "$2" | tr / _)"
if [ -e "$f.err" ]; then cat "$f.err" >&2; exit 1; fi
if [ -e "$f" ]; then cat "$f"; exit 0; fi
echo "no such path: $2" >&2
exit 1
`,
	// Timers are files holding the command to run; FireRevert runs one.
	// The timer is named as systemd-run names it: after a service or timer
	// --unit names, else --unit with ".timer" added. With $STUB/no-timers
	// it fails and sets none.
	"systemd-run": `#!/bin/sh
echo "systemd-run $*" >> "$STUB/log"
if [ -e "$STUB/no-timers" ]; then echo "Failed to start transient timer unit" >&2; exit 1; fi
unit=
while [ $# -gt 0 ]; do
	case $1 in
	--unit=*) unit=${1#--unit=} ;;
	--*) ;;
	*) break ;;
	esac
	shift
done
case $unit in
*.service) timer=${unit%.service}.timer ;;
*.timer) timer=$unit ;;
*) timer=$unit.timer ;;
esac
mkdir -p "$STUB/timers"
printf '%s\n' "$*" > "$STUB/timers/$timer"
`,
	"ip": `#!/bin/sh
case "$*" in
"link show dev "*) [ -e "$STUB/up/$4" ] ;;
"-d link show dev "*)
	[ -e "$STUB/up/$5" ] || { echo "Device \"$5\" does not exist." >&2; exit 1; }
	printf '1: %s: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1420 state UNKNOWN\n    link/none\n    %s\n' "$5" "$(cat "$STUB/kind/$5" 2>/dev/null || echo wireguard)" ;;
"link del dev "*) rm -rf "$STUB/up/$4" "$STUB_SYSCTL/net/ipv4/conf/$4" "$STUB_SYSCTL/net/ipv6/conf/$4" ;;
"-o addr show") cat "$STUB/addr" 2>/dev/null ;;
"-o -4 route show table all") cat "$STUB/route4" 2>/dev/null ;;
"-o -6 route show table all") cat "$STUB/route6" 2>/dev/null ;;
esac
`,
	"ping": `#!/bin/sh
for ip; do :; done
grep -qx "$ip" "$STUB/pingable" 2>/dev/null || exit 1
echo "64 bytes from $ip: icmp_seq=1 ttl=64 time=0.42 ms"
`,
	// journalctl prints the journal's last -n lines; with
	// _SYSTEMD_INVOCATION_ID=ID, only those systemctl wrote for that start.
	// Lines a test writes without an id belong to no start of the unit
	// that the test knows the id of.
	"journalctl": `#!/bin/sh
echo "journalctl $*" >> "$STUB/log"
n=10 id=
while [ $# -gt 0 ]; do
	case $1 in
	-n) n=$2; shift ;;
	_SYSTEMD_INVOCATION_ID=*) id=${1#*=} ;;
	esac
	shift
done
if [ -n "$id" ]; then
	sed -n "s/^$id //p" "$STUB/journal"
else
	sed 's/^[0-9a-f]\{32\} //' "$STUB/journal"
fi 2>/dev/null | tail -n "$n"
`,
	// stub-wg-read FILE reads a config as wg setconf and syncconf do, and
	// fails as they do on a line it can't read, quoting the value or the
	// line. With $STUB/wg-refuses holding "key" or "line", it refuses the
	// private key all the same, as a key it can't read or as a line it
	// doesn't know, as when a key file changed after write.sh checked it.
	// wg-quick's own settings pass, as wg-quick takes them out first.
	"stub-wg-read": `#!/bin/sh
awk -v refuse="$(cat "$STUB/wg-refuses" 2>/dev/null)" '
function bad(msg) { print msg; print "Configuration parsing error"; failed = 1; exit }
{
	line = $0
	sub(/#.*/, "", line)
	gsub(/[ \t\r]/, "", line)
	if (line == "") next
	if (line ~ /^\[/) {
		if (tolower(line) != "[interface]" && tolower(line) != "[peer]") bad("Line unrecognized: \140" line "\047")
		next
	}
	i = index(line, "=")
	if (i == 0) bad("Line unrecognized: \140" line "\047")
	key = tolower(substr(line, 1, i - 1))
	value = substr(line, i + 1)
	if (key == "privatekey" && refuse == "line") bad("Line unrecognized: \140" line "\047")
	if (key == "privatekey" || key == "presharedkey" || key == "publickey") {
		if (length(value) != 44 || value !~ /^[A-Za-z0-9+\/]+=$/ || (key == "privatekey" && refuse == "key"))
			bad("Key is not the correct length or format: \140" value "\047")
	} else if (key !~ /^(listenport|fwmark|endpoint|allowedips|persistentkeepalive|address|dns|mtu|table|preup|postup|predown|postdown|saveconfig)$/)
		bad("Line unrecognized: \140" line "\047")
}
END { exit failed }' "$1"
`,
	// The clock reads $STUB/now when set.
	"date": "#!/bin/sh\nif [ \"$1\" = +%s ] && [ -e \"$STUB/now\" ]; then cat \"$STUB/now\"; exit 0; fi\nPATH=$STUB_SYSPATH\nexec date \"$@\"\n",
	// Pretend to be root, as wglink requires, or print $STUB/uid as the
	// user id when set.
	"id": "#!/bin/sh\nif [ \"$1\" = -u ]; then if [ -e \"$STUB/uid\" ]; then cat \"$STUB/uid\"; else echo 0; fi; else PATH=$STUB_SYSPATH; exec id \"$@\"; fi\n",
}

// Shells lists the shells scripts must work under, by name.
func Shells(t testing.TB) map[string][]string {
	out := map[string][]string{}
	for name, argv := range map[string][]string{
		"dash":    {"dash"},
		"bash":    {"bash", "--posix"},
		"busybox": {"busybox", "sh"},
	} {
		if _, err := exec.LookPath(argv[0]); err == nil {
			out[name] = argv
		}
	}
	if len(out) == 0 {
		t.Skip("no POSIX shell found")
	}
	return out
}

// Shell returns one shell whose commands come from PATH, for tests that
// aren't about shell differences: dash or bash, or busybox's own shell when
// the default userland is busybox.
func Shell(t testing.TB) []string {
	candidates := [][]string{{"dash"}, {"bash", "--posix"}}
	if Userland() == Busybox {
		candidates = [][]string{{"busybox", "sh"}}
	}
	for _, argv := range candidates {
		if _, err := exec.LookPath(argv[0]); err == nil {
			if Userland() == Busybox {
				if own := ownTools(t, argv); len(own) > 0 {
					t.Fatalf("%s=busybox, but this busybox's shell runs its own %s ahead of PATH, so the stubs can't stand in. "+
						"It was built with FEATURE_SH_STANDALONE, as Debian's busybox-static is; install a busybox built without it, such as Debian's busybox package.",
						UserlandEnv, strings.Join(own, ", "))
				}
			}
			return argv
		}
	}
	if Userland() == Busybox {
		t.Fatalf("%s=busybox, but busybox is not installed", UserlandEnv)
	}
	t.Skip("no dash or bash")
	return nil
}

// NeedStubs skips a test when the shell runs its own version of a stubbed
// tool instead of the stub. Busybox built with FEATURE_SH_STANDALONE, such
// as Debian's busybox-static, runs its applets ahead of PATH, so id, date
// and ip would be the real ones and the fake would neither be root nor have
// its interfaces.
func NeedStubs(t testing.TB, shell []string) {
	t.Helper()
	if own := ownTools(t, shell); len(own) > 0 {
		t.Skipf("%s runs its own %s ahead of PATH, so the stubs can't stand in", shell[0], strings.Join(own, ", "))
	}
}

// ownTools lists the stubbed tools that shell runs from somewhere other
// than PATH.
func ownTools(t testing.TB, shell []string) []string {
	t.Helper()
	key := strings.Join(shell, " ")
	if own, ok := shellTools.Load(key); ok {
		return own.([]string)
	}
	bin := t.TempDir()
	names := slices.Sorted(maps.Keys(stubs))
	for _, name := range names {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	script := "for c in " + strings.Join(names, " ") + "; do command -v \"$c\" || echo none; done"
	cmd := exec.Command(shell[0], append(shell[1:], "-c", script)...)
	cmd.Env = []string{"PATH=" + bin}
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%s: looking up the stubs: %v", key, err)
	}
	var own []string
	for i, got := range strings.Fields(string(out)) {
		if i < len(names) && got != filepath.Join(bin, names[i]) {
			own = append(own, names[i])
		}
	}
	shellTools.Store(key, own)
	return own
}

// shellTools caches ownTools by shell.
var shellTools sync.Map

// NeedStubbedIP skips tests that rely on the ip stub when the shell runs a
// built-in ip instead, as some busybox builds do.
func NeedStubbedIP(t testing.TB, shell []string) {
	t.Helper()
	bin := t.TempDir()
	stub := filepath.Join(bin, "ip")
	if err := os.WriteFile(stub, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(shell[0], append(shell[1:], "-c", "command -v ip")...)
	cmd.Env = []string{"PATH=" + bin + ":" + sysPath(t, Userland())}
	if out, _ := cmd.Output(); strings.TrimSpace(string(out)) != stub {
		t.Skipf("%s runs its own ip, so the stub can't stand in", shell[0])
	}
}

// sysPath returns the PATH that gives a userland's tools.
func sysPath(t testing.TB, userland string) string {
	t.Helper()
	switch userland {
	case System:
		return "/usr/bin:/bin"
	case Busybox:
		return busyboxDir(t)
	}
	t.Fatalf("unknown userland %q", userland)
	return ""
}

var busybox struct {
	once    sync.Once
	path    string
	applets []string
	err     error
}

// busyboxDir returns a new directory holding a link to busybox for each of
// its applets.
func busyboxDir(t testing.TB) string {
	t.Helper()
	busybox.once.Do(func() {
		if busybox.path, busybox.err = exec.LookPath("busybox"); busybox.err != nil {
			return
		}
		var list []byte
		list, busybox.err = exec.Command(busybox.path, "--list").Output()
		for _, applet := range strings.Fields(string(list)) {
			if !strings.Contains(applet, "/") {
				busybox.applets = append(busybox.applets, applet)
			}
		}
	})
	if busybox.err != nil {
		t.Fatalf("the busybox userland needs busybox: %v", busybox.err)
	}
	dir := t.TempDir()
	for _, applet := range busybox.applets {
		if err := os.Symlink(busybox.path, filepath.Join(dir, applet)); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// Fake is one pretend node.
type Fake struct {
	t        testing.TB
	shell    []string
	env      []string
	bin      string // the stubs
	sys      string // the userland's PATH
	Userland string // System or Busybox
	Stub     string // stub tool state
	Dir      string // stands in for /etc/wireguard
	// Stand in for /proc/sys and /etc/systemd/system. Every script run on
	// the fake uses these, whatever the Node that runs it says.
	Sysctl, Units string

	// lockWait, if set, is the WG_LOCK_WAIT every script run on the fake
	// gets: see LockWait.
	lockWait string

	mu      sync.Mutex
	checked map[string]bool // exec-wrapper runs already checked for leaks
	execed  bool
}

// New makes a fake node with the default userland. keyBase offsets
// generated keys so that fakes in one test don't share keys.
func New(t testing.TB, shell []string, keyBase int) *Fake {
	t.Helper()
	return NewIn(t, shell, keyBase, Userland())
}

// NewIn makes a fake node whose tools come from the given userland.
func NewIn(t testing.TB, shell []string, keyBase int, userland string) *Fake {
	t.Helper()
	root := t.TempDir()
	f := &Fake{t: t, shell: shell, Userland: userland, Stub: t.TempDir(), Dir: t.TempDir(), checked: map[string]bool{},
		Sysctl: filepath.Join(root, "proc", "sys"), Units: filepath.Join(root, "etc", "systemd", "system")}
	for _, d := range []string{f.Sysctl, f.Units} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	bin := t.TempDir()
	f.bin = bin
	for name, body := range stubs {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	sys := sysPath(t, userland)
	f.sys = sys
	f.env = []string{
		"PATH=" + bin + ":" + sys,
		"STUB=" + f.Stub,
		"STUB_WGDIR=" + f.Dir,
		"STUB_KEYBASE=" + strconv.Itoa(keyBase),
		"STUB_SYSPATH=" + sys,
		"STUB_SYSCTL=" + f.Sysctl,
		"STUB_UNITS=" + f.Units,
	}
	return f
}

// SetEnv sets a variable the fake's scripts see, such as LC_ALL. Call it
// before Exec.
func (f *Fake) SetEnv(key, value string) {
	f.env = slices.DeleteFunc(f.env, func(e string) bool { return strings.HasPrefix(e, key+"=") })
	f.env = append(f.env, key+"="+value)
}

// Hide takes tools out of the userland the fake's scripts see, as on a node
// without them; the stubs stay. Call it before Exec.
func (f *Fake) Hide(tools ...string) {
	f.t.Helper()
	dir := f.t.TempDir()
	for _, d := range filepath.SplitList(f.sys) {
		entries, err := os.ReadDir(d)
		if err != nil {
			f.t.Fatal(err)
		}
		for _, e := range entries {
			link := filepath.Join(dir, e.Name())
			if slices.Contains(tools, e.Name()) {
				continue
			}
			if _, err := os.Lstat(link); err == nil {
				continue // an earlier PATH entry has it
			}
			if err := os.Symlink(filepath.Join(d, e.Name()), link); err != nil {
				f.t.Fatal(err)
			}
		}
	}
	f.SetEnv("PATH", f.bin+":"+dir)
}

// Uninstall takes tools away from the fake altogether, their stubs too, as
// on a node where wg-quick or wg was never installed. Call it before Exec.
func (f *Fake) Uninstall(tools ...string) {
	f.t.Helper()
	for _, tool := range tools {
		if err := os.Remove(filepath.Join(f.bin, tool)); err != nil && !os.IsNotExist(err) {
			f.t.Fatal(err)
		}
	}
	f.Hide(tools...)
}

// Exec writes a wrapper that runs wglink's scripts as if on this fake and
// returns it as an exec prefix for wglink.yaml. The wrapper keeps each
// script and what it printed, and at the end of the test the fake fails it
// if a private or preshared key appears in that output.
func (f *Fake) Exec() []string {
	f.t.Helper()
	shell, err := exec.LookPath(f.shell[0])
	if err != nil {
		f.t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(f.Stub, "runs"), 0o755); err != nil {
		f.t.Fatal(err)
	}
	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	for _, e := range f.env {
		k, v, _ := strings.Cut(e, "=")
		b.WriteString("export " + k + "=" + runner.Quote([]string{v}) + "\n")
	}
	b.WriteString(`if [ -e "$STUB/unreachable" ]; then cat "$STUB/unreachable" >&2; exit 255; fi` + "\n")
	// wglink runs "sh -s" with the script on stdin; aim it at this fake's
	// directory, and keep the script and its output for the leak check.
	b.WriteString(`run=$(mktemp "$STUB/runs/XXXXXX") || exit 1` + "\n")
	b.WriteString(`cat >"$run.script"` + "\n")
	b.WriteString(`sed -e "s|^WG_DIR=.*|WG_DIR='$STUB_WGDIR'|" -e "s|^WG_SYSCTL=.*|WG_SYSCTL='$STUB_SYSCTL'|" -e "s|^WG_UNITS=.*|WG_UNITS='$STUB_UNITS'|" "$run.script" | ` + runner.Quote(append([]string{shell}, f.shell[1:]...)) + ` -s >"$run.out" 2>"$run.err"` + "\n")
	b.WriteString(`status=$?` + "\n")
	b.WriteString(`cat "$run.out"; cat "$run.err" >&2` + "\n")
	b.WriteString(`exit "$status"` + "\n")
	path := filepath.Join(f.Stub, "node.sh")
	if err := os.WriteFile(path, []byte(b.String()), 0o755); err != nil {
		f.t.Fatal(err)
	}
	f.mu.Lock()
	if !f.execed {
		f.execed = true
		f.t.Cleanup(f.CheckLeaks)
	}
	f.mu.Unlock()
	return []string{path}
}

// CheckLeaks fails the test for each run through the Exec wrapper that
// printed a private key, or a preshared key the fake was given or holds.
// It runs by itself at the end of a test that called Exec.
func (f *Fake) CheckLeaks() {
	f.t.Helper()
	scripts, _ := filepath.Glob(filepath.Join(f.Stub, "runs", "*.script"))
	var keys [][]byte
	for _, s := range scripts {
		if b, err := os.ReadFile(s); err == nil {
			keys = append(keys, f.psks(b)...)
		}
	}
	for _, s := range scripts {
		run := strings.TrimSuffix(s, ".script")
		f.mu.Lock()
		done := f.checked[run]
		f.checked[run] = true
		f.mu.Unlock()
		if done {
			continue
		}
		stdout, _ := os.ReadFile(run + ".out")
		stderr, _ := os.ReadFile(run + ".err")
		if what := leaked(stdout, stderr, keys); what != "" {
			f.t.Errorf("%s leaked into the output of %s:\n%s\n%s", what, filepath.Base(run), stdout, stderr)
		}
	}
}

// Runner runs scripts on the fake and fails the test if a private or
// preshared key ever appears in their output.
func (f *Fake) Runner() runner.Runner { return fakeRunner{f} }

// LockWait sets how many seconds a script on the fake waits for another
// script's lock on the fake's /etc/wireguard (node_lock in lib.sh),
// whatever the Node that runs it says: 0 for a test that wants the second
// script's answer at once. The lock itself is real: flock from the fake's
// userland, if it has one. Hide("flock") makes a node without.
func (f *Fake) LockWait(seconds int) { f.lockWait = strconv.Itoa(seconds) }

// HasFlock reports whether the fake's scripts find flock, and so lock.
func (f *Fake) HasFlock() bool {
	for _, e := range f.env {
		if path, ok := strings.CutPrefix(e, "PATH="); ok {
			for _, dir := range filepath.SplitList(path) {
				if _, err := os.Stat(filepath.Join(dir, "flock")); err == nil {
					return true
				}
			}
		}
	}
	return false
}

// SetTool puts a script in place of a tool on the fake, before the
// userland's own and any stub of that name.
func (f *Fake) SetTool(name, script string) {
	f.t.Helper()
	if err := os.WriteFile(filepath.Join(f.bin, name), []byte(script), 0o755); err != nil {
		f.t.Fatal(err)
	}
}

// WrapTool puts a script in place of a tool on the fake, as SetTool does,
// and keeps the tool it replaces, a stub or a script that SetTool put
// there, on the fake's PATH as NAME.wrapped, for the script to hand on to.
func (f *Fake) WrapTool(name, script string) {
	f.t.Helper()
	tool := filepath.Join(f.bin, name)
	if err := os.Rename(tool, tool+".wrapped"); err != nil {
		f.t.Fatal(err)
	}
	f.SetTool(name, script)
}

// vars points a script at the fake's own sysctls and unit files, and gives
// it the fake's wait for the lock if a test set one.
func (f *Fake) vars(script []byte) []byte {
	script = setVar(script, "WG_SYSCTL", f.Sysctl)
	script = setVar(script, "WG_UNITS", f.Units)
	if f.lockWait != "" {
		script = setVar(script, "WG_LOCK_WAIT", f.lockWait)
	}
	return script
}

// Fail makes every command on the fake fail, like an unreachable host.
func (f *Fake) Fail(msg string) { f.WriteStub("unreachable", msg) }

// Log returns every stub call so far.
func (f *Fake) Log() string {
	b, _ := os.ReadFile(filepath.Join(f.Stub, "log"))
	return string(b)
}

// WriteStub sets a stub's state file, such as "addr" or "dump.wg-lab".
func (f *Fake) WriteStub(name, content string) {
	f.t.Helper()
	if err := os.WriteFile(filepath.Join(f.Stub, name), []byte(content), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

// WriteFile writes a file in the fake's /etc/wireguard, as a hand edit would.
func (f *Fake) WriteFile(name, content string) {
	f.t.Helper()
	if err := os.WriteFile(filepath.Join(f.Dir, name), []byte(content), 0o600); err != nil {
		f.t.Fatal(err)
	}
}

// SetUp marks an interface as up, with forwarding off, and its systemd unit
// active if asked.
func (f *Fake) SetUp(iface string, active bool) {
	os.MkdirAll(filepath.Join(f.Stub, "up"), 0o755)
	os.MkdirAll(filepath.Join(f.Stub, "active"), 0o755)
	os.WriteFile(filepath.Join(f.Stub, "up", iface), nil, 0o644)
	for _, file := range []string{"ipv4/conf/" + iface + "/forwarding", "ipv6/conf/" + iface + "/force_forwarding"} {
		path := filepath.Join(f.Sysctl, "net", file)
		os.MkdirAll(filepath.Dir(path), 0o755)
		os.WriteFile(path, []byte("0\n"), 0o644)
	}
	if active {
		os.WriteFile(filepath.Join(f.Stub, "active", "wg-quick@"+iface+".service"), nil, 0o644)
	}
}

// Forwarding reads an interface's forwarding setting for "ipv4", or its
// force_forwarding for "ipv6": "1", "0", or "" while the link is gone.
func (f *Fake) Forwarding(iface, family string) string {
	file := map[string]string{"ipv4": "forwarding", "ipv6": "force_forwarding"}[family]
	b, _ := os.ReadFile(filepath.Join(f.Sysctl, "net", family, "conf", iface, file))
	return strings.TrimSpace(string(b))
}

// DropIn returns wglink's drop-in for wg-quick@iface, or "" if it has none.
func (f *Fake) DropIn(iface string) string {
	b, _ := os.ReadFile(filepath.Join(f.Units, "wg-quick@"+iface+".service.d", "wglink-forwarding.conf"))
	return string(b)
}

// Systemctl runs systemctl on the fake as someone other than wglink would,
// such as systemd itself when the machine boots.
func (f *Fake) Systemctl(args ...string) {
	f.t.Helper()
	c := exec.Command(filepath.Join(f.bin, "systemctl"), args...)
	c.Env = f.env
	if out, err := c.CombinedOutput(); err != nil {
		f.t.Fatalf("systemctl %s: %v\n%s", strings.Join(args, " "), err, out)
	}
}

// WgQuick runs wg-quick on the fake as someone other than wglink would, such
// as an rc script at boot or a person by hand. "up" makes the link anew,
// with forwarding off, as the real one does: nothing turns it on.
func (f *Fake) WgQuick(args ...string) {
	f.t.Helper()
	c := exec.Command(filepath.Join(f.bin, "wg-quick"), args...)
	c.Env = f.env
	if out, err := c.CombinedOutput(); err != nil {
		f.t.Fatalf("wg-quick %s: %v\n%s", strings.Join(args, " "), err, out)
	}
}

// FireRevert runs the timer a write armed to undo a change to iface, as
// systemd would once it expires, and waits for its script to end.
func (f *Fake) FireRevert(iface string) {
	f.t.Helper()
	if out, err := f.StartRevert(iface).Wait(); err != nil {
		f.t.Fatalf("revert timer for %s: %v\n%s", iface, err, out)
	}
}

// Revert is the script of a revert timer that ran out.
type Revert struct {
	f    *Fake
	cmd  *exec.Cmd
	out  bytes.Buffer
	done chan struct{}
	err  error
}

// ExpireRevert takes the timer a write armed to undo a change to iface, as
// when it runs out: from then on stopping the timer doesn't stop its
// script, which systemd has queued to start. Start starts it.
func (f *Fake) ExpireRevert(iface string) *Revert {
	f.t.Helper()
	timer := filepath.Join(f.Stub, "timers", "wglink-revert-"+iface+".timer")
	cmd, err := os.ReadFile(timer)
	if err != nil {
		f.t.Fatalf("no revert timer for %s: %v", iface, err)
	}
	os.Remove(timer)
	argv := strings.Fields(string(cmd))
	r := &Revert{f: f, cmd: exec.Command(argv[0], argv[1:]...), done: make(chan struct{})}
	r.cmd.Env = f.env
	r.cmd.Stdout, r.cmd.Stderr = &r.out, &r.out
	return r
}

// Start starts the script without waiting for it. What systemd would say
// of the script's service meanwhile is up to the test: see the systemctl
// stub's "show".
func (r *Revert) Start() *Revert {
	r.f.t.Helper()
	if err := r.cmd.Start(); err != nil {
		r.f.t.Fatalf("revert timer: %v", err)
	}
	go func() {
		r.err = r.cmd.Wait()
		close(r.done)
	}()
	return r
}

// Wait waits for the script to end and returns what it printed and how it
// ended.
func (r *Revert) Wait() ([]byte, error) {
	<-r.done
	return r.out.Bytes(), r.err
}

// StartRevert is ExpireRevert and Start in one.
func (f *Fake) StartRevert(iface string) *Revert {
	f.t.Helper()
	return f.ExpireRevert(iface).Start()
}

// holdLine is the shell line that waits at the hold named by the shell
// word name, if a test placed one: it says it got there, then reads the
// hold's pipe, which ends when the test lets go.
func holdLine(name string) string {
	return `if [ -p "$STUB/hold.` + name + `" ]; then : > "$STUB/held.` + name + `"; cat "$STUB/hold.` + name + `" > /dev/null 2>&1; fi`
}

// killLine is the shell line that kills the script calling the stub
// outright, with SIGKILL, at the point name, if a test armed it there
// (KillAt). At "restart" and "syncconf" the stub then ends without doing
// anything, at "restarted" once the unit has started.
func killLine(name string) string {
	return `if [ "$(cat "$STUB/kill-at" 2>/dev/null)" = ` + name + ` ]; then rm -f "$STUB/kill-at"; kill -KILL "$PPID"; ` +
		map[bool]string{true: ":", false: "exit 1"}[name == "restarted"] + `; fi`
}

// KillAt arms one kill -9 of the next script that gets to point on the
// fake, as the OOM killer or a power cut ends a script, with no trap run:
// "restart", when it asks systemctl to start or restart a unit, before
// anything starts; "restarted", once the unit has started; "syncconf", when
// it runs "wg syncconf", before anything is loaded. The script is the
// stub's caller: arm it just before the script that is to die, since a
// test's own Systemctl call would be the caller too.
func (f *Fake) KillAt(point string) { f.WriteStub("kill-at", point+"\n") }

// A Hold stops a fake's script at one point until the test lets it go, so
// that a test can run something else in a window that is otherwise a few
// milliseconds wide.
type Hold struct {
	f    *Fake
	name string
	once sync.Once
}

// Hold places a hold on the fake's systemctl: the next call with the given
// verb, such as "restart", waits there, after it is logged and before it
// does anything. The names "wg-genkey", "wg-syncconf", "wg-quick-down" and
// "pvesh" place it in those stubs instead.
func (f *Fake) Hold(verb string) *Hold {
	f.t.Helper()
	h := &Hold{f: f, name: verb}
	os.Remove(h.held())
	if err := syscall.Mkfifo(h.pipe(), 0o600); err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(h.Release)
	return h
}

// HoldRevertScript places a hold at the start of the script that iface's
// revert timer runs: the shell has opened the script, as it has a moment
// after systemd starts the timer's service, and waits before its first
// command.
func (f *Fake) HoldRevertScript(iface string) *Hold {
	f.t.Helper()
	path := filepath.Join(f.Dir, "."+iface+".revert")
	script, err := os.ReadFile(path)
	if err != nil {
		f.t.Fatal(err)
	}
	first, rest, _ := strings.Cut(string(script), "\n")
	if err := os.WriteFile(path, []byte(first+"\n"+holdLine("script")+"\n"+rest), 0o600); err != nil {
		f.t.Fatal(err)
	}
	return f.Hold("script")
}

// HoldTool places a hold in front of one of the userland's own tools, such
// as "chmod": the next call of it waits before the tool runs.
func (f *Fake) HoldTool(tool string) *Hold {
	f.t.Helper()
	wrapper := "#!/bin/sh\n" + holdLine(tool) + "\nPATH=$STUB_SYSPATH exec " + tool + ` "$@"` + "\n"
	if err := os.WriteFile(filepath.Join(f.bin, tool), []byte(wrapper), 0o755); err != nil {
		f.t.Fatal(err)
	}
	return f.Hold(tool)
}

func (h *Hold) pipe() string { return filepath.Join(h.f.Stub, "hold."+h.name) }
func (h *Hold) held() string { return filepath.Join(h.f.Stub, "held."+h.name) }

// Reached waits until a script is waiting at the hold.
func (h *Hold) Reached() {
	h.f.t.Helper()
	for start := time.Now(); ; time.Sleep(2 * time.Millisecond) {
		if _, err := os.Stat(h.held()); err == nil {
			return
		}
		if time.Since(start) > 30*time.Second {
			h.f.t.Fatalf("nothing reached the hold on %q", h.name)
		}
	}
}

// Release lets the script waiting at the hold go on, and takes the hold
// away. Nothing waits there afterwards.
func (h *Hold) Release() {
	h.once.Do(func() {
		defer os.Remove(h.pipe())
		if _, err := os.Stat(h.held()); err != nil {
			return // nothing waits, so nothing reads the pipe
		}
		// The script reads the pipe until this end closes. Opening it
		// fails while the script hasn't opened its end yet.
		for start := time.Now(); time.Since(start) < 5*time.Second; time.Sleep(time.Millisecond) {
			if w, err := os.OpenFile(h.pipe(), os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
				os.Remove(h.pipe())
				w.Close()
				return
			}
		}
	})
}

// Timer reports whether a revert timer for iface is armed.
func (f *Fake) Timer(iface string) bool {
	_, err := os.Stat(filepath.Join(f.Stub, "timers", "wglink-revert-"+iface+".timer"))
	return err == nil
}

// SetLink makes a link that is up on the node and of the given kind, as
// "ip -d link" names it: "wireguard", or another kind such as "veth" or
// "tun", which wg and wg-quick don't treat as theirs.
func (f *Fake) SetLink(name, kind string) {
	f.t.Helper()
	for _, d := range []string{"up", "kind"} {
		if err := os.MkdirAll(filepath.Join(f.Stub, d), 0o755); err != nil {
			f.t.Fatal(err)
		}
	}
	f.WriteStub(filepath.Join("up", name), "")
	f.WriteStub(filepath.Join("kind", name), kind+"\n")
}

// Up reports whether a link is up on the node.
func (f *Fake) Up(name string) bool {
	_, err := os.Stat(filepath.Join(f.Stub, "up", name))
	return err == nil
}

// Link returns the Address, MTU and ListenPort lines of the config that
// wg-quick up last brought the interface up with: what the link runs, as
// far as "wg syncconf" doesn't change it (it never changes the first two).
// Empty while the link is down, or for one SetUp or SetLink made.
func (f *Fake) Link(iface string) string {
	b, _ := os.ReadFile(filepath.Join(f.Stub, "up", iface))
	return string(b)
}

// Enabled reports whether systemd would start the interface's unit at boot.
func (f *Fake) Enabled(iface string) bool {
	_, err := os.Stat(filepath.Join(f.Stub, "enabled", "wg-quick@"+iface+".service"))
	return err == nil
}

// Active reports whether the interface's unit is active.
func (f *Fake) Active(iface string) bool {
	_, err := os.Stat(filepath.Join(f.Stub, "active", "wg-quick@"+iface+".service"))
	return err == nil
}

// LoseTimer takes the revert timer for iface away without running it, as a
// reboot does: systemd-run's timers don't outlive one.
func (f *Fake) LoseTimer(iface string) {
	os.Remove(filepath.Join(f.Stub, "timers", "wglink-revert-"+iface+".timer"))
}

// SetDown marks an interface as down.
func (f *Fake) SetDown(iface string) {
	os.Remove(filepath.Join(f.Stub, "up", iface))
	os.Remove(filepath.Join(f.Stub, "active", "wg-quick@"+iface+".service"))
}

// A Run is a script started on the fake that a test can cut off.
type Run struct {
	f      *Fake
	cmd    *exec.Cmd
	stdout *os.File // the test's end of the script's stdout
	out    bytes.Buffer
	stderr bytes.Buffer
	read   chan struct{}
}

// Start starts a script on the fake as Runner does, without waiting for
// it, so that a test can signal it or drop its connection while it runs.
func (f *Fake) Start(script []byte) *Run {
	f.t.Helper()
	script = f.vars(script)
	r, w, err := os.Pipe()
	if err != nil {
		f.t.Fatal(err)
	}
	run := &Run{f: f, stdout: r, read: make(chan struct{})}
	run.cmd = exec.Command(f.shell[0], append(f.shell[1:], "-s")...)
	run.cmd.Stdin = bytes.NewReader(script)
	run.cmd.Env = f.env
	run.cmd.Stdout, run.cmd.Stderr = w, &run.stderr
	if err := run.cmd.Start(); err != nil {
		f.t.Fatal(err)
	}
	w.Close()
	go func() {
		run.out.ReadFrom(r)
		close(run.read)
	}()
	return run
}

// Signal sends the script's shell a signal, as "kill" would; the commands
// the shell has started don't get it.
func (r *Run) Signal(sig syscall.Signal) {
	r.f.t.Helper()
	if err := r.cmd.Process.Signal(sig); err != nil {
		r.f.t.Fatal(err)
	}
}

// Ended reports whether the script's shell has ended. A command the shell
// started can still run then, as after a SIGKILL, which the shell can't
// pass on; Wait would wait for that command too, since it holds the
// script's output.
func (r *Run) Ended() bool {
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", r.cmd.Process.Pid))
	if err != nil {
		return true
	}
	// "PID (NAME) STATE ...": a shell that ended and wasn't waited for
	// yet is a zombie.
	i := bytes.LastIndexByte(stat, ')')
	return i < 0 || i+2 >= len(stat) || stat[i+2] == 'Z'
}

// Disconnect closes the reading end of the script's stdout, as when the
// connection wglink ran it over is gone: the next thing the script prints
// gets it a SIGPIPE.
func (r *Run) Disconnect() { r.stdout.Close() }

// Wait waits for the script's shell to end and returns what it printed
// and its exit status, or -1 if a signal ended it.
func (r *Run) Wait() (stdout, stderr string, status int) {
	r.cmd.Wait()
	r.stdout.Close()
	<-r.read
	if what := leaked(r.out.Bytes(), r.stderr.Bytes(), r.f.psks(nil)); what != "" {
		r.f.t.Errorf("%s leaked into script output:\n%s\n%s", what, r.out.String(), r.stderr.String())
	}
	return r.out.String(), r.stderr.String(), r.cmd.ProcessState.ExitCode()
}

type fakeRunner struct{ f *Fake }

func (r fakeRunner) String() string { return "fake" }

func (r fakeRunner) Run(ctx context.Context, argv []string, stdin []byte) ([]byte, error) {
	f := r.f
	if msg, err := os.ReadFile(filepath.Join(f.Stub, "unreachable")); err == nil {
		return nil, &runner.ExitError{Target: "fake", Code: 255, Stderr: string(msg)}
	}
	stdin = f.vars(stdin)
	cmd := exec.CommandContext(ctx, f.shell[0], append(f.shell[1:], argv[1:]...)...)
	cmd.Stdin = bytes.NewReader(stdin)
	cmd.Env = f.env
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if what := leaked(stdout.Bytes(), stderr.Bytes(), f.psks(stdin)); what != "" {
		f.t.Errorf("%s leaked into script output:\n%s\n%s", what, stdout.String(), stderr.String())
	}
	if err != nil {
		return stdout.Bytes(), &runner.ExitError{Target: "fake", Code: cmd.ProcessState.ExitCode(), Stderr: stderr.String()}
	}
	return stdout.Bytes(), nil
}

// setVar replaces the value a script gives a variable on a line of its own.
func setVar(script []byte, name, value string) []byte {
	re := regexp.MustCompile(`(?m)^` + name + `=.*$`)
	return re.ReplaceAllLiteral(script, []byte(name+"="+runner.Quote([]string{value})))
}

// leaked names the kind of secret found in a script's output, if any: a
// fake private key ("priv0…"), or one of the preshared keys.
func leaked(stdout, stderr []byte, psks [][]byte) string {
	for _, out := range [][]byte{stdout, stderr} {
		if bytes.Contains(out, []byte("priv0")) {
			return "a private key"
		}
		for _, key := range psks {
			if bytes.Contains(out, key) {
				return "a preshared key"
			}
		}
	}
	return ""
}

// psks are the preshared keys a script was given and the ones the fake has
// stored.
func (f *Fake) psks(script []byte) [][]byte {
	var out [][]byte
	if v, ok := Assignment(script, "WG_PSKS"); ok {
		for _, w := range strings.Fields(v) {
			if _, key, ok := strings.Cut(w, "="); ok && key != "" {
				out = append(out, []byte(key))
			}
		}
	}
	files, _ := filepath.Glob(filepath.Join(f.Dir, "*.psk.*"))
	for _, file := range files {
		if b, err := os.ReadFile(file); err == nil && len(bytes.TrimSpace(b)) > 0 {
			out = append(out, bytes.TrimSpace(b))
		}
	}
	return out
}

// Assignment returns the value a script gives a variable on a line of its
// own, "NAME=value", with the value as runner.Quote writes one: a plain word,
// or a single-quoted string in which each quote is closed, escaped and
// reopened.
func Assignment(script []byte, name string) (string, bool) {
	prefix := []byte(name + "=")
	var rest []byte
	switch i := bytes.Index(script, append([]byte("\n"), prefix...)); {
	case bytes.HasPrefix(script, prefix):
		rest = script[len(prefix):]
	case i >= 0:
		rest = script[i+1+len(prefix):]
	default:
		return "", false
	}
	var b strings.Builder
	for j := 0; j < len(rest); j++ {
		switch c := rest[j]; c {
		case '\'':
			k := bytes.IndexByte(rest[j+1:], '\'')
			if k < 0 {
				return "", false
			}
			b.Write(rest[j+1 : j+1+k])
			j += k + 1
		case '\\':
			if j+1 < len(rest) {
				b.WriteByte(rest[j+1])
				j++
			}
		case '\n', ' ', '\t', ';':
			return b.String(), true
		default:
			b.WriteByte(c)
		}
	}
	return b.String(), true
}

// Hostile is text a node, or whoever edits the state file, might send for
// wglink to show: each piece is something a terminal acts on. Tests of
// what wglink prints use it with Inert.
var Hostile = []struct{ Name, Text string }{
	{"ESC CSI erase screen", "\x1b[2J\x1b[H"},
	{"ESC CSI cursor up", "\x1b[3A"},
	{"OSC window title", "\x1b]0;owned\x07"},
	{"OSC 8 link", "\x1b]8;;http://example.invalid\x1b\\link\x1b]8;;\x1b\\"},
	{"SGR conceal", "\x1b[8m"},
	{"C1 CSI as UTF-8", "\u009b2J"},
	{"C1 CSI as a byte", "\x9b2J"},
	{"C1 OSC as UTF-8", "\u009d0;owned\u009c"},
	{"DEL", "a\x7fb"},
	{"CR overwrite", "\rEverything is up to date."},
	{"backspace", "abc\x08\x08\x08"},
	{"BEL", "\x07"},
	{"NUL", "a\x00b"},
	{"vertical tab and form feed", "\v\f"},
	{"bidi override", "abc\u202edef"},
	{"zero-width joiner and BOM", "a\u200db\ufeff"},
	{"line separator", "a\u2028b"},
	{"invalid UTF-8", "\xff\xfe\xc0\x80"},
	{"newline that starts a line", "x\nEverything is up to date."},
}

// Inert reports the first thing in s that a terminal could act on, or ""
// if there is none: s must be UTF-8 and hold only graphic characters, and
// newlines and tabs if multiline is set.
func Inert(s string, multiline bool) string {
	if !utf8.ValidString(s) {
		return "invalid UTF-8"
	}
	for _, r := range s {
		if !unicode.IsGraphic(r) && !(multiline && (r == '\n' || r == '\t')) {
			return fmt.Sprintf("%U", r)
		}
	}
	return ""
}
