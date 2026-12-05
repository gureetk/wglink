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
	"regexp"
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

// Node runs scripts on one machine.
type Node struct {
	Runner  runner.Runner
	Dir     string // config directory; DefaultDir when empty
	Service string // auto, systemd or none
}

var (
	ifaceRE = regexp.MustCompile(`^[a-zA-Z0-9_=+.-]{1,15}$`)
	nameRE  = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
)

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
	all := map[string]string{"WG_DIR": dir, "WG_SERVICE": service, "WG_SYSCTL": sysctlDir, "WG_UNITS": unitDir}
	for k, v := range vars {
		all[k] = v
	}
	script, err := build(name, all)
	if err != nil {
		return nil, err
	}
	return n.Runner.Run(ctx, []string{"sh", "-s"}, script)
}

// build assembles a complete script: settings, variables, helpers, then main.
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
	b.WriteString("set -eu\numask 077\n")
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

func checkIfaces(ifaces []string) error {
	for _, i := range ifaces {
		if !ifaceRE.MatchString(i) {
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
	if err := checkIfaces([]string{iface}); err != nil {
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
	if err := checkIfaces([]string{iface}); err != nil {
		return err
	}
	words := make([]string, 0, len(psks))
	for peer, key := range psks {
		if !nameRE.MatchString(peer) || !wgconf.ValidKey(key) {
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
	Adopt  bool          // replace a config wglink didn't write
	// Revert, if set, has systemd undo the change after this long unless
	// Confirm runs first.
	Revert time.Duration
}

// Write installs and loads a config, and returns its public form as now on disk.
func (n Node) Write(ctx context.Context, w Write) ([]byte, error) {
	if err := checkIfaces([]string{w.Iface}); err != nil {
		return nil, err
	}
	i, err := checkConfig(w.Config)
	if err != nil {
		return nil, fmt.Errorf("config for %s: %w", w.Iface, err)
	}
	// A hub's interface forwards: the node turns it on outside wg-quick.
	forward := ""
	if i.Forward && !i.ForwardHooks {
		forward = "ipv4"
		if i.HasIPv6() {
			forward += " ipv6"
		}
	}
	mode := "restart"
	if w.Mode == wgconf.Live {
		mode = "live"
	}
	adopt := "0"
	if w.Adopt {
		adopt = "1"
	}
	out, err := n.run(ctx, "write", map[string]string{
		"WG_IFACE": w.Iface, "WG_CONFIG": string(w.Config), "WG_MODE": mode, "WG_ADOPT": adopt,
		"WG_REVERT": strconv.Itoa(int(w.Revert.Seconds())), "WG_FORWARD": forward,
	})
	if err != nil {
		return nil, err
	}
	for _, d := range parse(out) {
		if d.key == "section" && d.arg == "config" {
			return d.raw, nil
		}
	}
	return nil, fmt.Errorf("%s: write of %s printed no config", n.Runner, w.Iface)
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
		if !nameRE.MatchString(p.Name) {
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

// Confirm keeps a change made by Write with Revert set. It fails if the
// timer has already undone the change.
func (n Node) Confirm(ctx context.Context, iface string) error {
	if err := checkIfaces([]string{iface}); err != nil {
		return err
	}
	_, err := n.run(ctx, "confirm", map[string]string{"WG_IFACE": iface})
	return err
}

// Remove stops the interface and deletes wglink's files for it.
func (n Node) Remove(ctx context.Context, iface string) error {
	if err := checkIfaces([]string{iface}); err != nil {
		return err
	}
	_, err := n.run(ctx, "remove", map[string]string{"WG_IFACE": iface})
	return err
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
