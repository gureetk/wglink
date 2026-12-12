// Package node runs wglink's fixed shell scripts on a node and parses what
// they print. Scripts are POSIX sh, embedded in the binary, and fed to
// "sh -s" on stdin; only the WG_* variables vary, and every value is
// validated and quoted.
package node

import (
	"bytes"
	"context"
	"embed"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gureetk/wglink/internal/runner"
	"github.com/gureetk/wglink/internal/wgconf"
)

//go:embed scripts/*.sh
var scripts embed.FS

// DefaultDir is where wg-quick looks for configs.
const DefaultDir = "/etc/wireguard"

// Where scripts find per-interface sysctls and put drop-ins for systemd
// units. Only tests' fake nodes point them elsewhere.
const (
	sysctlDir = "/proc/sys"
	unitDir   = "/etc/systemd/system"
)

// lockWait is how many seconds a script that changes files on a node waits
// for another wglink script there to finish (node_lock in lib.sh) before
// it gives up, having changed nothing. A script holds the node's lock for
// as long as it runs: a second or two as a rule, longer when it restarts
// an interface whose config names a host that is slow to resolve.
const lockWait = "10"

// Node runs scripts on one machine.
type Node struct {
	Runner  runner.Runner
	Dir     string // config directory; DefaultDir when empty
	Service string // auto, systemd or none
}

// run builds the named script with vars and runs it.
func (n Node) run(ctx context.Context, name string, vars map[string]string) ([]byte, error) {
	dir := n.Dir
	if dir == "" {
		dir = DefaultDir
	}
	service := n.Service
	if service == "" {
		service = "auto"
	}
	all := map[string]string{"WG_DIR": dir, "WG_SERVICE": service, "WG_SYSCTL": sysctlDir, "WG_UNITS": unitDir, "WG_LOCK_WAIT": lockWait}
	if iface, ok := vars["WG_IFACE"]; ok {
		// Units named in full, so systemd takes the whole interface name as
		// the instance: for "wg9.service", wg-quick@wg9.service.service,
		// never the admin's own wg-quick@wg9.
		inst := unitInstance(iface)
		all["WG_UNIT"] = "wg-quick@" + inst + ".service"
		all["WG_REVERT_UNIT"] = "wglink-revert-" + inst
	}
	for k, v := range vars {
		all[k] = v
	}
	script, err := build(name, all)
	if err != nil {
		return nil, err
	}
	return n.Runner.Run(ctx, []string{"sh", "-s"}, script)
}

// build assembles a complete script: settings, the C locale, variables,
// helpers, then main.
func build(name string, vars map[string]string) ([]byte, error) {
	lib, err := scripts.ReadFile("scripts/lib.sh")
	if err != nil {
		return nil, err
	}
	body, err := scripts.ReadFile("scripts/" + name + ".sh")
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	// Where sh is bash and the node's environment exports SHELLOPTS, bash
	// turns on the options it names before the first line. These five
	// change what a script does: noglob finds no file by a pattern,
	// noclobber can't replace a file with ">", xtrace and verbose print the
	// script and the keys it handles on stderr, and allexport puts every
	// variable it sets into the environment of the programs it runs. dash
	// and busybox sh take the line too. It comes before the variables, so
	// that neither verbose nor xtrace prints them.
	//
	// pipefail, too, changes what a script does: a pipeline fails when any
	// command in it fails, as when grep -q has found its line and stopped
	// reading, and SIGPIPE ends the command that writes to it. The test
	// "! printf … | grep -q" in write.sh then took a peer's preshared key
	// for unused once the config was bigger than a pipe holds, and its
	// file was deleted. dash doesn't know the option, and a plain "set +o
	// pipefail" would end the script there, so the third line tries it in
	// a subshell first; busybox sh knows it where it was built with bash's
	// features. Neither verbose nor xtrace is on by then.
	//
	// SSH passes the controller's locale on, and in a UTF-8 one GNU sed and
	// awk don't match "." against a byte that isn't UTF-8, so a mask would
	// miss a line. The C locale reads bytes.
	b.WriteString("set -eu\nset +f +C +x +v +a\nif (set +o pipefail) 2>/dev/null; then set +o pipefail; fi\numask 077\nLC_ALL=C\nexport LC_ALL\n")
	keys := make([]string, 0, len(vars))
	for k := range vars {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(&b, "%s=%s\n", k, runner.Quote([]string{vars[k]}))
	}
	b.Write(lib)
	b.Write(body)
	b.WriteString("main\n")
	return b.Bytes(), nil
}

// unitInstance escapes an interface name for a systemd unit instance as
// systemctl escapes a unit name it is given (systemd-escape --mangle): a
// byte a unit name can't hold becomes \xNN. Names wglink creates need no
// escaping, so their units are named as before; for an older name with "+"
// or "=" this is the unit systemctl made of it. Not systemd-escape's full
// escaping, which also escapes "-": wg-quick@.service passes the instance
// to wg-quick as it is (%i), and wg-quick@wg\x2dlab is not wg-quick@wg-lab.
func unitInstance(iface string) string {
	var b strings.Builder
	for i := 0; i < len(iface); i++ {
		c := iface[i]
		if 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || strings.IndexByte(":-_.\\", c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, `\x%02x`, c)
		}
	}
	return b.String()
}

// checkNewIface checks a name before anything is created or changed for it:
// it must be one wglink creates (decision D1 of the hardening plan).
func checkNewIface(iface string) error {
	if !wgconf.ValidIface(iface) {
		return fmt.Errorf("invalid interface name %q: wglink only creates names of %s", iface, wgconf.IfaceRule)
	}
	return nil
}

// existingIface reports whether wglink may probe, read the status of, or
// remove an interface named s: wg-quick's wider pattern, so that a name
// from before D1 can still be looked at and cleaned up, minus a leading
// "-", which tools would read as an option, and "." and "..", which can't
// name a device and would name directories.
func existingIface(s string) bool {
	return wgconf.QuickIface(s) && s[0] != '-' && s != "." && s != ".."
}

// Removable reports whether Probe and Remove take an interface named s: a
// name wglink creates, or one from before it narrowed those (existingIface).
func Removable(s string) bool { return existingIface(s) }

// checkIfaces checks names to probe, read or remove.
func checkIfaces(ifaces []string) error {
	for _, i := range ifaces {
		switch {
		case strings.HasPrefix(i, "-"):
			return fmt.Errorf("interface name %q starts with \"-\", which tools read as an option, so wglink leaves it alone; remove it by hand", i)
		case !existingIface(i):
			return fmt.Errorf("invalid interface name %q", i)
		}
	}
	return nil
}

// EnsureKey creates the interface's private key if missing and returns the public key.
func (n Node) EnsureKey(ctx context.Context, iface string) (pub string, created bool, err error) {
	return n.key(ctx, iface, false)
}

// RotateKey replaces the interface's private key and returns the new public
// key. The interface keeps the old one until its config is written again.
func (n Node) RotateKey(ctx context.Context, iface string) (string, error) {
	pub, _, err := n.key(ctx, iface, true)
	return pub, err
}

func (n Node) key(ctx context.Context, iface string, rotate bool) (pub string, created bool, err error) {
	if err := checkNewIface(iface); err != nil {
		return "", false, err
	}
	out, err := n.run(ctx, "key", map[string]string{"WG_IFACE": iface, "WG_ROTATE": map[bool]string{true: "1", false: "0"}[rotate]})
	if err != nil {
		return "", false, err
	}
	for _, d := range parse(out) {
		switch d.key {
		case "created":
			created = true
		case "pub":
			pub = d.arg
		}
	}
	if !wgconf.ValidKey(pub) {
		return "", false, fmt.Errorf("%s: got no valid public key for %s", n.Runner, iface)
	}
	return pub, created, nil
}

// SetPSKs stores preshared keys for iface, by peer name, replacing any the
// node has for those peers. Configs load them when next written.
func (n Node) SetPSKs(ctx context.Context, iface string, psks map[string]string) error {
	if err := checkNewIface(iface); err != nil {
		return err
	}
	words := make([]string, 0, len(psks))
	for peer, key := range psks {
		if !wgconf.ValidNodeName(peer) || !wgconf.ValidKey(key) {
			return fmt.Errorf("invalid preshared key for %q", peer)
		}
		words = append(words, peer+"="+key)
	}
	sort.Strings(words)
	out, err := n.run(ctx, "psk", map[string]string{"WG_IFACE": iface, "WG_PSKS": strings.Join(words, " ")})
	if err != nil {
		return err
	}
	for _, d := range parse(out) {
		if d.key == "stored" {
			return nil
		}
	}
	return fmt.Errorf("%s: storing preshared keys for %s didn't finish", n.Runner, iface)
}

// Write is a config to install.
type Write struct {
	Iface  string
	Config []byte        // from wgconf.Render
	Mode   wgconf.Change // Live or Restart
	// Adopt: replace a config wglink didn't write, or a WireGuard interface
	// that runs without a config in the node's directory.
	Adopt bool
	// Revert, if set, has systemd undo the change after this long unless
	// Confirm runs first.
	Revert time.Duration
	// Have, if set, is the config the caller planned this write from: the
	// one Probe found on the node, in the public form Iface.Config has it
	// in. The node then writes only if it still holds that config, and
	// otherwise changes nothing. A Live write needs it. Loading a config
	// live sets peers and keys and nothing else, so Live is right only
	// over the config it was worked out from, and a node can hold another
	// by the time the write comes: its timer may have undone a change in
	// between.
	Have []byte
	// New says the caller planned this write for a node on which Probe
	// found no config for Iface. The node then writes only if it still has
	// none, and otherwise changes nothing: a config that came since, as
	// from another inventory that manages the node, is one no plan has
	// seen, and whether wglink may replace it (Adopt, and what the state
	// file records) was never asked about it.
	New bool
	// KeepPSKs names peers whose preshared key the config keeps as the
	// node's current config has it, instead of the key the node has stored
	// for the peer: the peer, whose own config isn't written this time,
	// may not have the stored one (see the write script's fill). Each must
	// be a peer that Config gives a preshared key.
	KeepPSKs []string
}

// StaleError is why a Write with Have or New failed: the node no longer has
// the config, or the lack of one, that the caller planned the write from.
// The write changed no config. (If a change that was never confirmed waited
// there, its timer is stopped, as the message says.)
type StaleError struct{ Err error }

func (e *StaleError) Error() string { return e.Err.Error() }
func (e *StaleError) Unwrap() error { return e.Err }

// ArmedError is why a Write with Revert failed after the node had set its
// timer: whatever the write changed by then, the node undoes when the
// timer runs out.
type ArmedError struct{ Err error }

func (e *ArmedError) Error() string { return e.Err.Error() }
func (e *ArmedError) Unwrap() error { return e.Err }

// Write installs and loads a config, and returns its public form as now on
// disk. If it fails with the revert timer already set, the error is an
// *ArmedError.
func (n Node) Write(ctx context.Context, w Write) ([]byte, error) {
	if err := checkNewIface(w.Iface); err != nil {
		return nil, err
	}
	i, err := checkConfig(w.Config)
	if err != nil {
		return nil, fmt.Errorf("config for %s: %w", w.Iface, err)
	}
	// A hub's interface forwards: the node turns it on outside wg-quick.
	forward := strings.Join(ForwardFamilies(i), " ")
	mode := "restart"
	if w.Mode == wgconf.Live {
		mode = "live"
	}
	adopt := "0"
	if w.Adopt {
		adopt = "1"
	}
	// Have is the node's own text on its way back to it. Only what the
	// scripts' public function prints goes: lines wglink writes, and the
	// line that stands for any other.
	if !bytes.Equal(wgconf.Public(w.Have), w.Have) {
		return nil, fmt.Errorf("config for %s: the config the node reported isn't in the form wglink's scripts send one in, so wglink can't tell the node to check for it", w.Iface)
	}
	for _, peer := range w.KeepPSKs {
		if !slices.ContainsFunc(i.Peers, func(p wgconf.Peer) bool { return p.Name == peer && p.PresharedKey }) {
			return nil, fmt.Errorf("config for %s: no preshared key for a peer named %q to keep", w.Iface, peer)
		}
	}
	isNew := "0"
	if w.New {
		if len(w.Have) > 0 || w.Mode == wgconf.Live {
			return nil, fmt.Errorf("config for %s: a write can't be both for a node without a config and over one", w.Iface)
		}
		isNew = "1"
	}
	out, err := n.run(ctx, "write", map[string]string{
		"WG_IFACE": w.Iface, "WG_CONFIG": string(w.Config), "WG_MODE": mode, "WG_ADOPT": adopt,
		"WG_REVERT": strconv.Itoa(int(w.Revert.Seconds())), "WG_FORWARD": forward, "WG_HAVE": string(w.Have), "WG_NEW": isNew,
		"WG_PSK_KEEP": strings.Join(w.KeepPSKs, " "),
	})
	if err != nil {
		// The script says so as soon as its timer is set, and when it
		// stops because the node isn't as planned (check_have).
		for _, d := range parse(out) {
			switch d.key {
			case "revert":
				return nil, &ArmedError{Err: err}
			case "stale":
				return nil, &StaleError{Err: err}
			}
		}
		return nil, err
	}
	for _, d := range parse(out) {
		if d.key == "section" && d.arg == "config" {
			return d.raw, nil
		}
	}
	return nil, fmt.Errorf("%s: write of %s printed no config", n.Runner, w.Iface)
}

// ForwardFamilies lists the address families the node turns forwarding on
// for, outside wg-quick, on an interface with config i: for a hub's config,
// "ipv4", and "ipv6" if it has an IPv6 address. None for any other config,
// and none for one whose PostUp lines have wg-quick turn it on (an export,
// or a hub that wglink 0.4 or earlier set up). Write, Forward, plan and
// status go by it.
func ForwardFamilies(i wgconf.Interface) []string {
	switch {
	case !i.Forward || i.ForwardHooks:
		return nil
	case i.HasIPv6():
		return []string{"ipv4", "ipv6"}
	}
	return []string{"ipv4"}
}

// Forward turns on forwarding for iface, a hub's interface that is up, for
// the address families its config gives it (ForwardFamilies), as Write does
// after each start: for a hub that something other than wglink started,
// such as "wg-quick up" by hand on a node without systemd. It changes
// nothing else on the node: no file, unit or timer. Turning forwarding on
// changes no address, route, port or key, so it can't cut wglink off from
// the node, and nothing arms a timer to undo it.
//
// config is the config wglink wrote there, as Write takes it, and have is
// the same config in the public form Probe sent it in. The node acts only
// if it still holds have and iface is up as a WireGuard interface, and
// otherwise changes nothing; the error is then a *StaleError.
func (n Node) Forward(ctx context.Context, iface string, config, have []byte) error {
	if err := checkNewIface(iface); err != nil {
		return err
	}
	i, err := checkConfig(config)
	if err != nil {
		return fmt.Errorf("config for %s: %w", iface, err)
	}
	families := ForwardFamilies(i)
	if len(families) == 0 {
		return fmt.Errorf("config for %s: not a hub's, so there is no forwarding to turn on", iface)
	}
	// Have is the node's own text on its way back to it, as in Write.
	if len(have) == 0 || !bytes.Equal(wgconf.Public(have), have) || wgconf.Hash(have) != wgconf.Hash(config) {
		return fmt.Errorf("config for %s: turning on forwarding needs the config the node reported, in the form wglink's scripts send one in, and the same as the one wglink would write", iface)
	}
	out, err := n.run(ctx, "forward", map[string]string{"WG_IFACE": iface, "WG_FORWARD": strings.Join(families, " "), "WG_HAVE": string(have)})
	if err != nil {
		for _, d := range parse(out) {
			if d.key == "stale" {
				return &StaleError{Err: err}
			}
		}
		return err
	}
	return finished(out, "forwarded", "%s: turning on forwarding for %s didn't finish", n.Runner, iface)
}

// checkConfig is the last check before a config goes to a node, where root
// loads it: it must be exactly what wgconf.Render makes of its own settings,
// so that nothing else, such as a second [Interface] or a PostUp, can ride
// in on a value; every peer must have a valid public key of its own; and
// peer names, which become file names on the node, must be plain.
func checkConfig(text []byte) (wgconf.Interface, error) {
	if !wgconf.IsManaged(text) {
		return wgconf.Interface{}, fmt.Errorf("lacks the wglink marker")
	}
	i, err := wgconf.Parse(text)
	if err != nil {
		return i, err
	}
	if !bytes.Equal(wgconf.Render(i), text) {
		return i, fmt.Errorf("not in the form wglink writes configs in")
	}
	seen := map[string]string{}
	for _, p := range i.Peers {
		if !wgconf.ValidNodeName(p.Name) {
			return i, fmt.Errorf("invalid peer name %q", p.Name)
		}
		if !wgconf.ValidKey(p.PublicKey) {
			return i, fmt.Errorf("peer %s has no valid public key", p.Name)
		}
		if other, ok := seen[p.PublicKey]; ok {
			return i, fmt.Errorf("peers %s and %s have the same public key", other, p.Name)
		}
		seen[p.PublicKey] = p.Name
	}
	return i, nil
}

// Confirm keeps a change made by Write with Revert set: the node then
// keeps the config the change replaced as IFACE.conf.prev and deletes the
// preshared key files the new config stopped using. It fails if the timer
// has already undone the change, or is undoing it.
func (n Node) Confirm(ctx context.Context, iface string) error {
	if err := checkNewIface(iface); err != nil {
		return err
	}
	out, err := n.run(ctx, "confirm", map[string]string{"WG_IFACE": iface})
	if err != nil {
		return err
	}
	return finished(out, "confirmed", "%s: confirming the change to %s didn't finish", n.Runner, iface)
}

// Remove stops an interface wglink set up and deletes wglink's files for
// it. It takes names from before D1 too, so they can be cleaned up. The
// node refuses unless the interface's config is one wglink wrote, and it
// takes down and deletes only a WireGuard interface: if the link of that
// name is of another kind, the files go, the link stays as it is, and
// kept is true.
func (n Node) Remove(ctx context.Context, iface string) (kept bool, err error) {
	if err := checkIfaces([]string{iface}); err != nil {
		return false, err
	}
	out, err := n.run(ctx, "remove", map[string]string{"WG_IFACE": iface})
	if err != nil {
		return false, err
	}
	for _, d := range parse(out) {
		if d.key == "kept" {
			kept = true
		}
	}
	return kept, finished(out, "removed", "%s: removing %s didn't finish", n.Runner, iface)
}

// finished checks that a script printed its last line, "@" + last: a
// transport that exits 0 without running the script, or cuts its output
// short, must not count as done. Otherwise it returns the error format
// describes.
func finished(out []byte, last, format string, args ...any) error {
	for _, d := range parse(out) {
		if d.key == last {
			return nil
		}
	}
	return fmt.Errorf(format, args...)
}

// directive is one "@key arg" line from a script, with any "|" lines after it.
type directive struct {
	key, arg string
	raw      []byte
}

// parse splits script output into directives.
func parse(out []byte) []directive {
	var ds []directive
	for _, line := range strings.SplitAfter(string(out), "\n") {
		switch {
		case strings.HasPrefix(line, "@"):
			key, arg, _ := strings.Cut(strings.TrimRight(line[1:], "\n"), " ")
			ds = append(ds, directive{key: key, arg: arg})
		case strings.HasPrefix(line, "|") && len(ds) > 0:
			d := &ds[len(ds)-1]
			d.raw = append(d.raw, line[1:]...)
		}
	}
	return ds
}

// parseAddr accepts "a/b" or a bare address as a host prefix.
func parseAddr(s string) (netip.Prefix, bool) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p, true
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	return netip.Prefix{}, false
}
