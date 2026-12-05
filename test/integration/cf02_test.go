//go:build integration

package integration

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/wgconf"
)

// Tests for CF-02 with real WireGuard and real links: wglink leaves alone
// what it doesn't own.

// TestForeignInterface: alpha already runs a wg-lab that wg-quick brought
// up from some other config than /etc/wireguard/wg-lab.conf, as a hand-made
// tunnel or another tool's would be. Before, the plan called it a new
// interface with no warning, and apply replaced it without --adopt: a new
// key, a new ifindex, and wglink's wg-lab.conf and wg-lab.key installed.
func TestForeignInterface(t *testing.T) {
	l := newLab(t)
	alpha := l.netnsNode("alpha", 1)
	l.wglink("node", "add", "alpha", "--exec", alpha.run[0], "--endpoint", alpha.lan, "--service", "none")
	l.addExecNode("bravo", 2)
	// The config sits in a subdirectory: Ubuntu 26.04's AppArmor profile
	// lets wg-quick read configs only under /etc/wireguard.
	if err := os.MkdirAll(filepath.Join(alpha.wgDir, "vpn"), 0o700); err != nil {
		t.Fatal(err)
	}
	key := strings.TrimSpace(l.run("wg", "genkey"))
	l.writeFile(filepath.Join(alpha.wgDir, "vpn", "wg-lab.conf"), "[Interface]\nPrivateKey = "+key+"\nListenPort = 51999\n")
	l.mustOn("alpha", "wg-quick", "up", "/etc/wireguard/vpn/wg-lab.conf")
	pub := strings.TrimSpace(l.mustOn("alpha", "wg", "show", "wg-lab", "public-key"))
	index := l.ifindex("alpha", "wg-lab")
	// wireguard-go on a machine without IPv6 reports port 0 for the port
	// it listens on, so go by what wg said before, and by the socket.
	port := strings.TrimSpace(l.mustOn("alpha", "wg", "show", "wg-lab", "listen-port"))
	listening := func() bool {
		out, _ := l.on("alpha", "sh", "-c", "cat /proc/net/udp /proc/net/udp6 2>/dev/null")
		return regexp.MustCompile(`(?i):CB1F\s`).MatchString(out) // 51999
	}
	if !listening() {
		t.Fatal("alpha's wg-lab doesn't listen on 51999")
	}
	l.wglink("connect", "alpha", "bravo", "--name", "lab")

	t.Run("plan", func(t *testing.T) {
		out, err := l.tryWglink("plan")
		// A plan that couldn't reach alpha says nothing about its wg-lab,
		// whatever its problems say.
		if unreachable(out, "alpha") {
			t.Fatalf("plan couldn't reach alpha (%v):\n%s", err, out)
		}
		if !slices.ContainsFunc(planProblems(out), func(p string) bool {
			return strings.Contains(p, "alpha") && strings.Contains(p, "wg-lab") && strings.Contains(p, "--adopt")
		}) {
			t.Errorf("plan named no problem with wg-lab on alpha, which is up and not wglink's (%v):\n%s", err, out)
		}
	})
	// Stage 2's exit condition: without --adopt, apply leaves a foreign
	// interface as it was.
	t.Run("apply without --adopt", func(t *testing.T) {
		out, err := l.tryWglink("apply", "--yes")
		if err == nil {
			t.Errorf("apply without --adopt went ahead:\n%s", out)
		}
		// What follows looks at alpha; a lab that can't reach it says
		// nothing about apply.
		if out, err := l.on("alpha", "true"); err != nil {
			t.Fatalf("can't run commands on alpha: %v\n%s", err, out)
		}
		if got, err := l.on("alpha", "wg", "show", "wg-lab", "public-key"); err != nil || strings.TrimSpace(got) != pub {
			t.Errorf("apply without --adopt replaced alpha's wg-lab key %s: now %q (%v)", pub, strings.TrimSpace(got), err)
		}
		if got, err := l.on("alpha", "cat", "/sys/class/net/wg-lab/ifindex"); err != nil || strings.TrimSpace(got) != index {
			t.Errorf("apply without --adopt recreated alpha's wg-lab: ifindex %q, was %s (%v)", strings.TrimSpace(got), index, err)
		}
		if got, err := l.on("alpha", "wg", "show", "wg-lab", "listen-port"); err != nil || strings.TrimSpace(got) != port || !listening() {
			t.Errorf("apply without --adopt changed alpha's wg-lab listen port: wg says %q, said %s; listening on 51999: %v (%v)", strings.TrimSpace(got), port, listening(), err)
		}
		for _, f := range []string{"wg-lab.conf", "wg-lab.key"} {
			if _, err := l.tryRoot("test", "-e", filepath.Join(alpha.wgDir, f)); err == nil {
				t.Errorf("apply without --adopt installed /etc/wireguard/%s on alpha", f)
			}
		}
	})
	// --adopt takes it over, and the plan says that it replaces an
	// interface.
	if out := l.wglink("plan", "--adopt"); !strings.Contains(out, "replace a running interface that has no config from wglink") {
		t.Errorf("plan --adopt:\n%s", out)
	}
	l.wglink("apply", "--yes", "--adopt")
	if got := strings.TrimSpace(l.mustOn("alpha", "wg", "show", "wg-lab", "public-key")); got == pub {
		t.Errorf("after apply --adopt, alpha's wg-lab still has the foreign key")
	}
	l.ping("bravo", l.addrs("lab")["alpha"])
}

// TestOtherLinkName: the network's interface name is that of a link that
// isn't WireGuard: tun0, a tun device, and eth0, the node's LAN link (a
// veth, as in a container). With wireguard-go, wglink's own interfaces are
// tun devices too, so only wg can tell them apart.
//
// Before, apply installed a config and failed when wg-quick refused the
// link; the config stayed, and once the name was corrected, removing the
// "renamed" interface deleted the link: for eth0, the node's way to the
// network.
func TestOtherLinkName(t *testing.T) {
	l := newLab(t)
	l.addExecNode("alpha", 1)
	l.addExecNode("bravo", 2)
	alpha := l.nodes["alpha"]
	if out, err := l.on("alpha", "ip", "tuntap", "add", "dev", "tun0", "mode", "tun"); err != nil {
		// No tun devices here; any link that isn't WireGuard's will do.
		t.Logf("no tun device (%v: %s); tun0 is a veth instead", err, strings.TrimSpace(out))
		l.mustOn("alpha", "ip", "link", "add", "tun0", "type", "veth", "peer", "name", "tun0-peer")
	}
	l.mustOn("alpha", "ip", "link", "set", "dev", "tun0", "up")
	index := map[string]string{"tun0": l.ifindex("alpha", "tun0"), "eth0": l.ifindex("alpha", "eth0")}
	l.wglink("connect", "alpha", "bravo", "--name", "lab")

	// intact checks that alpha's links are the ones it started with and
	// that it is still on the LAN.
	intact := func(t *testing.T, when string) {
		t.Helper()
		for _, link := range []string{"tun0", "eth0"} {
			if got, err := l.on("alpha", "cat", "/sys/class/net/"+link+"/ifindex"); err != nil || strings.TrimSpace(got) != index[link] {
				t.Errorf("%s, alpha's %s was deleted or replaced: ifindex %q, was %s (%v)", when, link, strings.TrimSpace(got), index[link], err)
			}
		}
		l.in(t).ping("bravo", alpha.lan)
	}
	has := func(file string) bool {
		_, err := l.tryRoot("test", "-e", filepath.Join(alpha.wgDir, file))
		return err == nil
	}

	for _, link := range []string{"tun0", "eth0"} {
		t.Run("iface "+link, func(t *testing.T) {
			l.wglink("net", "set", "lab", "--iface", link)
			out, err := l.tryWglink("plan")
			if unreachable(out, "alpha") {
				t.Fatalf("plan couldn't reach alpha (%v):\n%s", err, out)
			}
			if !slices.ContainsFunc(planProblems(out), func(p string) bool {
				return strings.Contains(p, "alpha: "+link+" is a network link there that isn't a WireGuard interface")
			}) {
				t.Errorf("plan named no problem with %s on alpha, which isn't a WireGuard interface (%v):\n%s", link, err, out)
			}
			for _, args := range [][]string{{"apply", "--yes"}, {"apply", "--yes", "--adopt"}} {
				if out, err := l.tryWglink(args...); err == nil {
					t.Errorf("wglink %s went ahead with iface %s:\n%s", strings.Join(args, " "), link, out)
				}
				intact(t, "after "+strings.Join(args, " "))
				for _, f := range []string{link + ".conf", link + ".key"} {
					if has(f) {
						t.Errorf("wglink %s installed /etc/wireguard/%s on alpha", strings.Join(args, " "), f)
					}
				}
			}
		})
	}

	// What a wglink from before this check left on alpha after such an
	// apply failed: its config and key for the name, and a state file with
	// the public key of the key it made last, here for eth0. The name is
	// then corrected.
	//
	// Only what the state file records is removed (CF-07). eth0.conf is
	// found by that key, since the state file has no interface name yet;
	// tun0.conf, from the attempt before, is listed, and --prune removes
	// it. Either way the link stays.
	t.Run("name corrected", func(t *testing.T) {
		for _, link := range []string{"tun0", "eth0"} {
			l.writeFile(filepath.Join(alpha.wgDir, link+".conf"), wgconf.Marker("lab")+"\n[Interface]\nPrivateKey = "+strings.TrimSpace(l.run("wg", "genkey"))+"\nAddress = 10.99.0.1/24\nListenPort = 51820\n")
			l.writeFile(filepath.Join(alpha.wgDir, link+".key"), l.run("wg", "genkey"))
		}
		pub := strings.TrimSpace(l.run("sh", "-c", `wg pubkey < "$1"`, "sh", filepath.Join(alpha.wgDir, "eth0.key")))
		l.writeFile(filepath.Join(l.dir, "wglink.state.json"), `{"version": 1, "networks": {"lab": {"members": {"alpha": {"pubkey": "`+pub+`"}}}}}`+"\n")
		l.wglink("net", "set", "lab", "--iface", "auto")
		out := l.wglink("plan")
		kept := func(link string) string {
			return "; only wglink's files go: the link " + link + " there isn't a WireGuard interface and stays"
		}
		if want := "- alpha eth0   interface renamed to wg-lab" + kept("eth0"); !strings.Contains(out, want) {
			t.Errorf("plan doesn't say %q:\n%s", want, out)
		}
		if want := `alpha: tun0 there has wglink's marker, for a network named lab, but this inventory's state file doesn't record it`; !strings.Contains(out, want) || strings.Contains(out, "- alpha tun0") {
			t.Errorf("plan doesn't list tun0 with %q, or removes it:\n%s", want, out)
		}
		out = l.wglink("plan", "--prune", "tun0")
		if want := "- alpha tun0   has wglink's marker, for a network named lab, but isn't in this inventory's state file; removed because of --prune" + kept("tun0"); !strings.Contains(out, want) {
			t.Errorf("plan --prune tun0 doesn't say %q:\n%s", want, out)
		}
		out = l.wglink("apply", "--yes", "--prune", "tun0")
		intact(t, "after the apply that removes the old names")
		for _, link := range []string{"tun0", "eth0"} {
			if !strings.Contains(out, "alpha: removed wglink's files for "+link+"; the link "+link+" isn't a WireGuard interface, so it stays as it is") {
				t.Errorf("apply doesn't say it left %s:\n%s", link, out)
			}
			for _, f := range []string{link + ".conf", link + ".key"} {
				if has(f) {
					t.Errorf("apply left /etc/wireguard/%s on alpha", f)
				}
			}
		}
		l.in(t).ping("bravo", l.addrs("lab")["alpha"])
		if out := l.wglink("plan"); !strings.Contains(out, "Everything is up to date.") {
			t.Errorf("plan after the apply:\n%s", out)
		}
	})
}

// planProblems returns the lines plan lists under "problems".
func planProblems(out string) []string {
	_, rest, ok := strings.Cut(out, "problems (apply refuses until these are fixed)\n")
	if !ok {
		return nil
	}
	var lines []string
	for _, line := range strings.Split(rest, "\n") {
		if strings.TrimSpace(line) == "" {
			break
		}
		lines = append(lines, strings.TrimSpace(line))
	}
	return lines
}

// unreachable reports whether plan lists node as unreachable.
func unreachable(out, node string) bool {
	return regexp.MustCompile(`(?m)^\s+\S\s+` + regexp.QuoteMeta(node) + `\s.*\bunreachable\s*$`).MatchString(out)
}
