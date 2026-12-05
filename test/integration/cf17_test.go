//go:build integration

package integration

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestExportsOfADeviceInTwoNetworks (CF-17, the Stage 4 sign-off's
// TestSignoffCF17) exports a device, phone, a network namespace on the
// lab's LAN that loads each config with the real wg-quick, in two
// networks: lab (alpha, bravo, phone; preshared keys) and road (alpha,
// phone). Exports that can't be delivered change nothing; one that makes a
// new key pair marks road; a peer that can't store its key is recorded; -o
// refuses a symlink and a FIFO. Nothing here prints a key: the configs go
// to files, and the private key is copied between them in the test.
func TestExportsOfADeviceInTwoNetworks(t *testing.T) {
	l := newLab(t)
	l.addExecNode("alpha", 1)
	l.addExecNode("bravo", 2)
	l.netnsNode("phone", 9)
	l.wglink("node", "add", "phone", "--manual", "--keepalive", "5")
	l.wglink("connect", "alpha", "bravo", "phone", "--name", "lab", "--psk")
	l.wglink("connect", "alpha", "phone", "--name", "road")
	l.wglink("apply", "--yes")
	labIPs, roadIPs := l.addrs("lab"), l.addrs("road")
	labConf, roadConf := filepath.Join(l.work, "lab.conf"), filepath.Join(l.work, "road.conf")
	privLine := regexp.MustCompile(`(?m)^PrivateKey = (.*)$`)
	private := ""
	// fill keeps the private key of an export that made one, and puts it
	// into an export that has the placeholder instead.
	fill := func(file string) {
		t.Helper()
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		m := privLine.FindSubmatch(data)
		if m == nil {
			t.Fatalf("%s has no PrivateKey line", file)
		}
		if k := string(m[1]); !strings.HasPrefix(k, "(") {
			private = k
		} else if err := os.WriteFile(file, privLine.ReplaceAll(data, []byte("PrivateKey = "+private)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	load := func(file, iface string) {
		t.Helper()
		l.on("phone", "wg-quick", "down", iface)
		l.root("install", "-m", "600", file, filepath.Join(l.nodes["phone"].wgDir, iface+".conf"))
		l.mustOn("phone", "wg-quick", "up", iface)
	}
	upToDate := func(t *testing.T, ll *lab, when string) {
		t.Helper()
		if out := ll.wglink("plan"); !strings.Contains(out, "Everything is up to date.") || strings.Contains(out, "export") {
			t.Errorf("plan %s:\n%s", when, out)
		}
	}

	if out := l.wglink("export", "lab", "phone", "-o", labConf); !strings.Contains(out, "phone is also in road: export phone there too") {
		t.Errorf("the first export doesn't name road:\n%s", out)
	}
	fill(labConf)
	l.wglink("export", "road", "phone", "-o", roadConf)
	fill(roadConf)
	l.wglink("apply", "--yes")
	load(labConf, "wg-lab")
	load(roadConf, "wg-road")
	l.ping("phone", labIPs["alpha"])
	l.ping("phone", labIPs["bravo"])
	l.ping("phone", roadIPs["alpha"])
	upToDate(t, l, "after the exports")

	snap := func() string {
		t.Helper()
		return l.inventoryFile("wglink.yaml") + "\n--state--\n" + l.inventoryFile("wglink.state.json") + "\n--psk--\n" +
			l.nodeFile("alpha", "wg-lab.psk.phone") + l.nodeFile("bravo", "wg-lab.psk.phone")
	}
	before := snap()
	t.Run("undeliverable", func(t *testing.T) {
		ll := l.in(t)
		// -o names a directory.
		if out, err := ll.tryWglink("export", "lab", "phone", "--new-key", "-o", l.work); err == nil || !strings.Contains(out, "is a directory") {
			t.Errorf("-o DIR wasn't refused: %v\n%s", err, out)
		}
		if snap() != before {
			t.Errorf("-o DIR changed the inventory, the state file or a peer's key")
		}
		// -o a symlink, and a FIFO: refused before a key pair is made, and
		// left as they are.
		target := filepath.Join(l.work, "target.conf")
		if err := os.WriteFile(target, []byte("was here\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		link, fifo := filepath.Join(l.work, "link.conf"), filepath.Join(l.work, "fifo")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		ll.run("mkfifo", fifo)
		for path, what := range map[string]string{link: "is a symlink", fifo: "is a FIFO"} {
			if out, err := ll.tryWglink("export", "lab", "phone", "--new-key", "-o", path); err == nil || !strings.Contains(out, what) {
				t.Errorf("-o %s wasn't refused: %v\n%s", path, err, out)
			}
		}
		if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
			t.Errorf("the symlink was replaced")
		}
		if fi, err := os.Lstat(fifo); err != nil || fi.Mode()&os.ModeNamedPipe == 0 {
			t.Errorf("the FIFO was replaced")
		}
		if was, _ := os.ReadFile(target); string(was) != "was here\n" {
			t.Errorf("the symlink's target changed")
		}
		if snap() != before {
			t.Errorf("-o a symlink or a FIFO changed the inventory, the state file or a peer's key")
		}
		// A file on a full filesystem: the temp file is made, the write fails.
		full := filepath.Join(l.work, "full")
		if err := os.Mkdir(full, 0o700); err != nil {
			t.Fatal(err)
		}
		ll.root("mount", "-t", "tmpfs", "-o", "size=4k", "tmpfs", full)
		t.Cleanup(func() {
			// As root: in CI the tests run as a user with sudo.
			argv := append(sudo(), "umount", full)
			exec.Command(argv[0], argv[1:]...).Run()
		})
		ll.tryRoot("sh", "-c", `head -c 8192 /dev/zero >"$1/fill"`, "sh", full)
		if out, err := ll.tryWglink("export", "lab", "phone", "--new-key", "-o", filepath.Join(full, "phone.conf")); err == nil || !strings.Contains(out, "stored and recorded nothing") {
			t.Errorf("an undeliverable export didn't fail as one: %v\n%s", err, out)
		}
		if snap() != before {
			t.Errorf("an undeliverable export changed the inventory, the state file or a peer's key")
		}
		if left, _ := filepath.Glob(filepath.Join(full, ".wglink-export-*")); len(left) > 0 {
			t.Errorf("left %v", left)
		}
		// stdout is a pipe whose reader is gone. Nothing of the config is
		// kept: the pipe's reader drops it.
		cmd := exec.Command("bash", "-c", `"$0" --dir "$1" export lab phone --new-key 2>/dev/null | true; echo "status ${PIPESTATUS[0]}"`, bin, l.dir)
		cmd.Env = append(os.Environ(), *l.env...)
		if o, _ := cmd.CombinedOutput(); !strings.HasPrefix(string(o), "status ") || strings.Contains(string(o), "status 0") {
			t.Errorf("wglink didn't fail writing to a closed pipe: %s", o)
		}
		if snap() != before {
			t.Errorf("an export to a closed pipe changed the inventory, the state file or a peer's key")
		}
		upToDate(t, ll, "after the exports that failed")
		ll.ping("phone", labIPs["alpha"])
		ll.ping("phone", roadIPs["alpha"])
	})

	t.Run("new key pair", func(t *testing.T) {
		ll := l.in(t)
		if out := ll.wglink("export", "lab", "phone", "--new-key", "-o", labConf); !strings.Contains(out, "phone is also in road. Its config there still has the old key pair") {
			t.Errorf("the export doesn't name road:\n%s", out)
		}
		fill(labConf)
		const mark = `its key pair changed since this config was exported: run "wglink export road phone"`
		if plan := ll.wglink("plan"); !strings.Contains(plan, mark) {
			t.Errorf("road isn't marked:\n%s", plan)
		}
		ll.wglink("apply", "--yes")
		load(labConf, "wg-lab")
		ll.ping("phone", labIPs["alpha"])
		ll.ping("phone", labIPs["bravo"])
		if plan := ll.wglink("plan"); !strings.Contains(plan, mark) || !strings.Contains(plan, "Nothing for apply to change; 1 manual config to export.") {
			t.Errorf("road isn't marked after apply:\n%s", plan)
		}
		// As the plan says: road's config has the old key pair, which alpha
		// no longer takes.
		if o, err := ll.on("phone", "ping", "-c", "2", "-W", "1", roadIPs["alpha"]); err == nil {
			t.Errorf("road works with the old key pair?\n%s", o)
		}
		ll.wglink("export", "road", "phone", "-o", roadConf)
		fill(roadConf)
		load(roadConf, "wg-road")
		ll.ping("phone", roadIPs["alpha"])
		upToDate(t, ll, "after road's export")
	})

	t.Run("a peer can't store its key", func(t *testing.T) {
		ll := l.in(t)
		back := ll.failsScript("bravo", "WG_PSKS=")
		out, err := ll.tryWglink("export", "lab", "phone", "-o", labConf)
		back()
		if err == nil || !strings.Contains(out, "the config was given out, but: storing a preshared key for phone on bravo") {
			t.Errorf("want the failure named: %v\n%s", err, out)
		}
		fill(labConf)
		if plan := ll.wglink("plan"); !strings.Contains(plan, "preshared key changed on bravo") {
			t.Errorf("plan doesn't ask for an export naming bravo:\n%s", plan)
		}
		ll.wglink("apply", "--yes")
		load(labConf, "wg-lab")
		ll.ping("phone", labIPs["alpha"])
		ll.wglink("export", "lab", "phone", "-o", labConf)
		fill(labConf)
		ll.wglink("apply", "--yes")
		load(labConf, "wg-lab")
		ll.ping("phone", labIPs["alpha"])
		ll.ping("phone", labIPs["bravo"])
		ll.ping("phone", roadIPs["alpha"])
		upToDate(t, ll, "at the end")
	})
}
