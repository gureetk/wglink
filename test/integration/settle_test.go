//go:build integration

package integration

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// F-03 of the final check (its s16): an apply that adds an MTU and moves a
// node's address is cut off on that node, by a kill -9, between putting
// the new config in place and restarting the interface. The node's timer
// is set. An apply inside the minute must restart the interface: before,
// it settled the change with a live write, which loads no address or MTU,
// so the interface kept the old ones while the file, the state file and
// every later plan and status said it had the new ones.
//
// The node is reached over SSH, with a timer, in two ways: a namespace
// node whose systemd is a stand-in (standInSystemd), which runs anywhere,
// and this machine with its real systemd, in CI (WGLINK_INTEGRATION_HOST).
// Either way the node's SSH sessions find the lab's hooks (cutHooks) first
// in PATH, which cut a write off where a test asks.

// standInSystemd stands in for systemctl, systemd-run and journalctl on a
// node, with just enough of them for wglink's node scripts. It is the
// final check's stand-in, without that lab's hooks (see cutHooks). Its
// state is in $STANDIN_SD:
//
//	enabled.UNIT   the unit is enabled
//	active.UNIT    wg-quick@IFACE.service is up
//	T.timer        the pid of timer T's sleeper, while it runs
//	T.state        "queued", then "active", once timer T ran out
//
// Like the real programs, which ask PID 1 to act, it keeps none of its
// caller's descriptors: wglink's node lock is descriptor 9.
const standInSystemd = `#!/bin/sh
SD=${STANDIN_SD:?STANDIN_SD not set}
exec 3>&- 4>&- 5>&- 6>&- 7>&- 8>&- 9>&-
me=${0##*/}
echo "$me $*" >>"$SD/log"

kill_timer() {
	if [ -f "$SD/$1.timer" ]; then
		pid=$(cat "$SD/$1.timer")
		# Stopped first, so that it can't go on when its sleep dies.
		kill -STOP "$pid" 2>/dev/null
		pkill -KILL -P "$pid" 2>/dev/null
		kill -KILL "$pid" 2>/dev/null
		rm -f "$SD/$1.timer"
	fi
}
unit_iface() { u=${1%.service}; echo "${u#wg-quick@}"; }
dropin_post() {
	d=/etc/systemd/system/$1.d/wglink-forwarding.conf
	[ -f "$d" ] || return 0
	sed -n "s/^ExecStartPost=-\{0,1\}\/bin\/sh -c '\(.*\)'\$/\1/p" "$d" | while IFS= read -r c; do /bin/sh -c "$c" || true; done
}
start_unit() {
	case $1 in
	wg-quick@*)
		i=$(unit_iface "$1")
		wg-quick down "$i" >/dev/null 2>&1
		if wg-quick up "$i" >>"$SD/unit.log" 2>&1; then : >"$SD/active.$1"; dropin_post "$1"; else rm -f "$SD/active.$1"; return 1; fi ;;
	esac
}
stop_unit() {
	case $1 in
	*.timer) kill_timer "${1%.timer}" ;;
	wg-quick@*) wg-quick down "$(unit_iface "$1")" >>"$SD/unit.log" 2>&1; rm -f "$SD/active.$1" ;;
	esac
	return 0
}

case $me in
systemd-run)
	unit= secs=
	while [ $# -gt 0 ]; do
		case $1 in
		--unit=*) unit=${1#--unit=}; shift ;;
		--on-active=*) secs=${1#--on-active=}; secs=${secs%s}; shift ;;
		--*) shift ;;
		*) break ;;
		esac
	done
	t=${unit%.service}
	kill_timer "$t"
	(
		sleep "$secs"
		echo queued >"$SD/$t.state"
		rm -f "$SD/$t.timer"
		echo active >"$SD/$t.state"
		"$@" >>"$SD/$t.out" 2>&1
		rm -f "$SD/$t.state"
	) </dev/null >/dev/null 2>&1 &
	echo $! >"$SD/$t.timer"
	;;
journalctl) exit 0 ;;
systemctl)
	now= props= args=
	while [ $# -gt 0 ]; do
		case $1 in
		--now) now=1 ;;
		-p) props="$props $2"; shift ;;
		--*) ;;
		*) args="$args $1" ;;
		esac
		shift
	done
	# shellcheck disable=SC2086
	set -- $args
	cmd=$1
	shift
	case $cmd in
	daemon-reload | reset-failed) exit 0 ;;
	enable) for u; do : >"$SD/enabled.$u"; done ;;
	disable) for u; do rm -f "$SD/enabled.$u"; [ -z "$now" ] || stop_unit "$u"; done ;;
	is-enabled) [ -e "$SD/enabled.$1" ] ;;
	is-active)
		case $1 in
		*.timer) [ -f "$SD/${1%.timer}.timer" ] && kill -0 "$(cat "$SD/${1%.timer}.timer")" 2>/dev/null ;;
		wglink-revert-*.service) [ "$(cat "$SD/${1%.service}.state" 2>/dev/null)" = active ] ;;
		*) [ -e "$SD/active.$1" ] ;;
		esac ;;
	start | restart) for u; do start_unit "$u" || exit 1; done ;;
	stop) for u; do stop_unit "$u"; done ;;
	show)
		case $props in *InvocationID*) exit 0 ;; esac
		case $(cat "$SD/${1%.service}.state" 2>/dev/null) in
		queued) echo "ActiveState=inactive"; echo "Job=1" ;;
		active) echo "ActiveState=active"; echo "Job=" ;;
		*) echo "ActiveState=inactive"; echo "Job=" ;;
		esac ;;
	*) echo "systemctl $cmd: not in the stand-in" >>"$SD/log"; exit 1 ;;
	esac
	;;
esac
`

// cutHooks writes the lab's hooks into dir: a systemctl, a systemd-run and
// an awk that hand on to the tools in real, unless a file in dir arms one:
//
//	die-at-restart   the script that asks systemctl to restart a wg-quick
//	                 unit is killed outright, before the restart
//	die-after-load   the script that runs awk once the pending file of the
//	                 node's interface iface says "@loaded" is killed
//	                 outright: write.sh, after its load and its note of it
//	timer-seconds    the next timer runs out after that many seconds
//
// Each is used once. The script killed is wglink's: the topmost "sh -s"
// above the hook, as a kill -9, the OOM killer or a power cut ends it,
// with no trap run.
func cutHooks(t *testing.T, dir, iface string, real map[string]string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	const killScript = `kill_script() {
	pid=$$ top=
	while [ "$pid" -gt 1 ]; do
		read -r stat </proc/$pid/stat || break
		set -- ${stat##*) }
		pid=$2
		case $(tr '\0' ' ' </proc/$pid/cmdline 2>/dev/null) in
		"sh -s ") top=$pid ;;
		*) [ -z "$top" ] || break ;;
		esac
	done
	[ -z "$top" ] || kill -KILL "$top"
}
`
	hooks := map[string]string{
		"systemctl": `case " $* " in
*" restart wg-quick@"*)
	if [ -e '` + dir + `/die-at-restart' ]; then
		rm -f '` + dir + `/die-at-restart'
		kill_script
		exit 1
	fi ;;
esac
`,
		"systemd-run": `if [ -e '` + dir + `/timer-seconds' ]; then
	s=$(cat '` + dir + `/timer-seconds')
	rm -f '` + dir + `/timer-seconds'
	for a; do
		shift
		case $a in --on-active=*) a=--on-active=${s}s ;; esac
		set -- "$@" "$a"
	done
fi
`,
		"awk": `if [ -e '` + dir + `/die-after-load' ] && grep -qx @loaded '/etc/wireguard/.` + iface + `.pending' 2>/dev/null; then
	rm -f '` + dir + `/die-after-load'
	kill_script
fi
`,
	}
	for name, body := range hooks {
		script := "#!/bin/sh\n# The integration lab's hook for " + name + " (see cutHooks).\n" + killScript + body + "exec '" + real[name] + "' \"$@\"\n"
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

// lookPath finds a tool on this machine.
func lookPath(t *testing.T, name string) string {
	t.Helper()
	p, err := exec.LookPath(name)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// addStandInNode adds a namespace node, reached over SSH as root, whose
// systemd is standInSystemd, with its own /etc/systemd/system, so that
// wglink sets its timer there. Its SSH sessions find cutHooks's hooks
// first in PATH. It returns the hooks' directory and the stand-in's state.
func (l *lab) addStandInNode(name string, n int, iface string) (hooks, sd string) {
	l.t.Helper()
	nd := l.netnsNode(name, n)
	home := filepath.Join(l.work, name)
	tools, units := filepath.Join(home, "standin"), filepath.Join(home, "units")
	hooks, sd = filepath.Join(home, "hooks"), filepath.Join(home, "sd")
	for _, d := range []string{tools, units, sd} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			l.t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(tools, "systemctl"), []byte(standInSystemd), 0o755); err != nil {
		l.t.Fatal(err)
	}
	for _, tool := range []string{"systemd-run", "journalctl"} {
		if err := os.Symlink("systemctl", filepath.Join(tools, tool)); err != nil {
			l.t.Fatal(err)
		}
	}
	cutHooks(l.t, hooks, iface, map[string]string{
		"systemctl": filepath.Join(tools, "systemctl"), "systemd-run": filepath.Join(tools, "systemd-run"), "awk": lookPath(l.t, "awk"),
	})
	run := append(slices.Clone(nd.run), "sh", "-c", `mkdir -p /etc/systemd/system && mount --bind "$0" /etc/systemd/system && exec "$@"`, units)
	sshd := l.startSSHD(name, run, nd.lan, 22,
		"SetEnv PATH="+hooks+":"+tools+":/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin STANDIN_SD="+sd)
	l.t.Cleanup(func() {
		l.removeNetns("wgl-" + name)
		if !sshd.wait() {
			l.t.Errorf("sshd on %s didn't stop", name)
		}
	})
	l.wglink("node", "add", name, "--ssh", "root@"+nd.lan, "--service", "systemd")
	return hooks, sd
}

// TestSettleAfterACutOffWrite runs the final check's s16 and its variants
// with each kind of systemd.
func TestSettleAfterACutOffWrite(t *testing.T) {
	const iface = "wg-settle"
	t.Run("stand-in systemd", func(t *testing.T) {
		l := newLab(t)
		l.addExecNode("alpha", 1)
		hooks, sd := l.addStandInNode("bravo", 2, iface)
		timer := func() bool {
			_, err := os.Stat(filepath.Join(sd, "wglink-revert-"+iface+".timer"))
			return err == nil
		}
		cutOffWrites(t, l, "bravo", "alpha", iface, hooks, timer)
	})
	t.Run("real systemd", func(t *testing.T) {
		if os.Getenv("WGLINK_INTEGRATION_HOST") != "1" {
			t.Skip("set WGLINK_INTEGRATION_HOST=1 to run: it adds wg-quick and timer units to this machine")
		}
		if _, err := os.Stat("/run/systemd/system"); err != nil {
			t.Skip("systemd is not running this machine")
		}
		l := newLab(t)
		l.addExecNode("alpha", 1)
		hooks := filepath.Join(l.work, "host", "hooks")
		cutHooks(t, hooks, iface, map[string]string{
			"systemctl": lookPath(t, "systemctl"), "systemd-run": lookPath(t, "systemd-run"), "awk": lookPath(t, "awk"),
		})
		l.sshHostNode("host", iface, "systemd", "SetEnv PATH="+hooks+":/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
		timer := func() bool {
			out, _ := l.tryRoot("systemctl", "is-active", "wglink-revert-"+iface+".timer")
			return strings.TrimSpace(out) == "active"
		}
		cutOffWrites(t, l, "host", "alpha", iface, hooks, timer)
	})
}

// cutOffWrites runs the cases on a lab with the nodes cut, reached over
// SSH with a timer and cutHooks's hooks in hooks, and other; timer reports
// whether cut's timer for iface is set.
func cutOffWrites(t *testing.T, l *lab, cut, other, iface, hooks string, timer func() bool) {
	network := strings.TrimPrefix(iface, "wg-")
	l.wglink("connect", other, cut, "--name", network)
	l.wglink("apply", "--yes")
	wgDir := l.nodes[cut].wgDir

	arm := func(l *lab, hook, content string) { l.writeFile(filepath.Join(hooks, hook), content) }
	fired := func(hook string) bool {
		_, err := os.Stat(filepath.Join(hooks, hook))
		return os.IsNotExist(err)
	}
	mtu := func(l *lab) string {
		out, err := l.on(cut, "cat", "/sys/class/net/"+iface+"/mtu")
		if err != nil {
			return "(down)"
		}
		return strings.TrimSpace(out)
	}
	addr := func(l *lab) string {
		out, _ := l.on(cut, "ip", "-4", "-o", "addr", "show", "dev", iface)
		if f := strings.Fields(out); len(f) >= 4 {
			return f[3]
		}
		return "(none)"
	}
	inFile := func(l *lab, line string) bool { return strings.Contains(l.nodeFile(cut, iface+".conf"), line+"\n") }
	exists := func(l *lab, file string) bool {
		_, err := l.tryRoot("test", "-e", filepath.Join(wgDir, file))
		return err == nil
	}
	// planLine is cut's line in the plan.
	planLine := func(l *lab) string {
		out := l.wglink("plan")
		for _, line := range strings.Split(out, "\n") {
			if f := strings.Fields(line); len(f) > 1 && f[1] == cut {
				return line
			}
		}
		l.t.Fatalf("no line for %s in the plan:\n%s", cut, out)
		return ""
	}
	// cutApply applies with a hook armed, which must cut cut's write off
	// after its timer was set.
	cutApply := func(l *lab, hook string) {
		l.t.Helper()
		out, err := l.tryWglink("apply", "--yes")
		if !fired(hook) {
			os.Remove(filepath.Join(hooks, hook))
			l.t.Fatalf("the hook %s didn't cut the write on %s off: %v\n%s", hook, cut, err, out)
		}
		if err == nil || !strings.Contains(out, "writing "+iface+" on "+cut+": ") || !strings.Contains(out, cut+" had set its timer by then") {
			l.t.Fatalf("apply with %s's write cut off: %v\n%s", cut, err, out)
		}
		if !timer() {
			l.t.Fatalf("no timer on %s after its write was cut off", cut)
		}
	}
	// settled checks that cut runs its config, with the given MTU and an
	// address that ends in host, and that nothing is left to settle.
	settled := func(l *lab, wantMTU, host string) {
		l.t.Helper()
		if got := mtu(l); got != wantMTU || !strings.Contains(addr(l), host+"/") {
			l.t.Errorf("%s's %s has MTU %s and address %s, want %s and %s", cut, iface, got, addr(l), wantMTU, host)
		}
		if out := l.wglink("plan"); !strings.Contains(out, "Everything is up to date.") {
			l.t.Errorf("plan:\n%s", out)
		}
		if timer() {
			l.t.Errorf("%s's timer is still set", cut)
		}
		for _, f := range []string{"." + iface + ".pending", "." + iface + ".rearming", "." + iface + ".confirming", "." + iface + ".reverting", "." + iface + ".revert", iface + ".conf.revert"} {
			if exists(l, f) {
				l.t.Errorf("%s is left on %s", f, cut)
			}
		}
		if out, err := l.tryWglink("status", "--exit-code"); err != nil || !strings.Contains(out, "The link is ok.") {
			l.t.Errorf("status: %v\n%s", err, out)
		}
		l.ping(other, l.addrs(network)[cut])
	}
	waitFor := func(l *lab, what string, ok func() bool) {
		l.t.Helper()
		for start := time.Now(); !ok(); time.Sleep(200 * time.Millisecond) {
			if time.Since(start) > 40*time.Second {
				l.t.Fatalf("waited 40s for %s", what)
			}
		}
	}

	t.Run("killed before the restart", func(t *testing.T) {
		// The final check's s16.
		l := l.in(t)
		mtuBefore, addrBefore := mtu(l), addr(l)
		l.wglink("net", "set", network, "--mtu", "1300")
		l.wglink("ip", network, cut, ".50")
		arm(l, "die-at-restart", "")
		cutApply(l, "die-at-restart")
		if !inFile(l, "MTU = 1300") || mtu(l) != mtuBefore || addr(l) != addrBefore {
			t.Fatalf("after the cut-off write: MTU %s, address %s, config on %s:\n%s", mtu(l), addr(l), cut, l.nodeFile(cut, iface+".conf"))
		}
		const why = "settle a change that wasn't confirmed, %s doesn't record that config as loaded, as when an apply is cut off between putting it in place and loading it (restart)"
		if line := planLine(l); !strings.HasSuffix(line, fmt.Sprintf(why, cut)) {
			t.Errorf("plan inside the minute: %q", line)
		}
		if out := l.wglink("apply", "--yes"); !strings.Contains(out, cut+": restarted "+iface) {
			t.Errorf("apply inside the minute:\n%s", out)
		}
		settled(l, "1300", ".50")
	})

	t.Run("killed after the load", func(t *testing.T) {
		// The node loaded the config and noted it: a live write settles
		// it, as before.
		l := l.in(t)
		l.wglink("net", "set", network, "--mtu", "1280")
		arm(l, "die-after-load", "")
		cutApply(l, "die-after-load")
		if mtu(l) != "1280" {
			t.Fatalf("after the write that was killed after its load: MTU %s", mtu(l))
		}
		if line := planLine(l); !strings.HasSuffix(line, "settle a change that wasn't confirmed (live)") {
			t.Errorf("plan inside the minute: %q", line)
		}
		if out := l.wglink("apply", "--yes"); !strings.Contains(out, cut+": updated live "+iface) {
			t.Errorf("apply inside the minute:\n%s", out)
		}
		settled(l, "1280", ".50")
	})

	t.Run("timer ran out", func(t *testing.T) {
		// The timer runs out first, and its script is still at work when
		// the next apply comes: the node refuses that write, as before
		// (CF-06), and the plan after the script is done restarts.
		l := l.in(t)
		l.wglink("net", "set", network, "--mtu", "1360")
		arm(l, "timer-seconds", "6")
		arm(l, "die-at-restart", "")
		cutApply(l, "die-at-restart")
		if !fired("timer-seconds") {
			t.Fatal("the timer wasn't shortened")
		}
		// The timer's script waits after it has taken the change, so
		// that the apply comes while it is at work.
		script := filepath.Join(wgDir, "."+iface+".revert")
		l.root("sed", "-i", `/^mv -f -- .*reverting/a sleep 10`, script)
		if n := strings.Count(l.nodeFile(cut, "."+iface+".revert"), "\nsleep 10\n"); n != 1 {
			t.Fatalf("the timer's script has %d sleeps", n)
		}
		waitFor(l, "the timer's script to start", func() bool { return exists(l, "."+iface+".reverting") })
		out, err := l.tryWglink("apply", "--yes")
		if err == nil || !strings.Contains(out, "this node is undoing an earlier change to "+iface+" that wasn't confirmed, so wglink changed nothing; plan again in a moment") {
			t.Errorf("apply while the timer's script was at work: %v\n%s", err, out)
		}
		waitFor(l, "the timer's script to end", func() bool { return !exists(l, "."+iface+".reverting") && !exists(l, "."+iface+".revert") })
		if mtu(l) != "1280" || !inFile(l, "MTU = 1280") {
			t.Errorf("after the timer: MTU %s, config on %s:\n%s", mtu(l), cut, l.nodeFile(cut, iface+".conf"))
		}
		if line := planLine(l); !strings.HasSuffix(line, "mtu 1280 -> 1360 (restart)") || strings.Contains(line, "settle") {
			t.Errorf("plan after the timer: %q", line)
		}
		l.wglink("apply", "--yes")
		settled(l, "1360", ".50")
	})
}
