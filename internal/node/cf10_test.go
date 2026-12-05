package node

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/gureetk/wglink/internal/nodetest"
)

// CF-10: what status.sh reports, under every shell: no ping, the dump read
// after the pings, a link that isn't WireGuard, an interface wg can't show,
// a list wg can't give, names wglink doesn't read, and a change that waits
// for its confirmation.

// statusLab is a node with wglink's wg-lab up and its config written; its
// one peer is at 10.99.0.2.
func statusLab(t *testing.T, shell []string) *env {
	t.Helper()
	nodetest.NeedStubbedIP(t, shell)
	e := setup(t, shell, "none")
	if _, _, err := e.n.EnsureKey(ctx, "wg-lab"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: rendered(false)}); err != nil {
		t.Fatal(err)
	}
	e.WriteStub("now", "1700000100\n")
	e.WriteStub("handshake", "1699999500\n") // 10 minutes before
	return e
}

var toNas = PingTarget{"wg-lab", netip.MustParseAddr("10.99.0.2")}

func TestStatusScript(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			t.Run("no ping", func(t *testing.T) {
				e := statusLab(t, shell)
				e.Uninstall("ping")
				st, err := e.n.Status(ctx, []string{"wg-lab"}, []PingTarget{toNas})
				if err != nil {
					t.Fatal(err)
				}
				if !st.NoPing || len(st.Pings) != 0 || !st.Ifaces["wg-lab"].Up {
					t.Errorf("status = %+v, pings %v", st, st.Pings)
				}
				// Without pings to make, nothing is said of ping.
				if st, _ := e.n.Status(ctx, []string{"wg-lab"}, nil); st == nil || st.NoPing {
					t.Errorf("status without pings = %+v", st)
				}
			})
			t.Run("dump after the pings", func(t *testing.T) {
				e := statusLab(t, shell)
				e.SetTool("ping", "#!/bin/sh\ncat \"$STUB/now\" > \"$STUB/handshake\"\nexit 1\n")
				st, err := e.n.Status(ctx, []string{"wg-lab"}, []PingTarget{toNas})
				if err != nil {
					t.Fatal(err)
				}
				lab := st.Ifaces["wg-lab"]
				if p, ok := st.Pings[toNas]; !ok || p.OK || len(lab.Peers) != 1 || lab.Peers[0].Handshake.Unix() != 1700000100 {
					t.Errorf("ping %+v %v, wg-lab %+v", p, ok, lab)
				}
			})
			t.Run("a link that isn't WireGuard", func(t *testing.T) {
				e := statusLab(t, shell)
				e.SetLink("wg-lab", "veth")
				st, err := e.n.Status(ctx, []string{"wg-lab"}, nil)
				if err != nil {
					t.Fatal(err)
				}
				if lab := st.Ifaces["wg-lab"]; lab.Up || !lab.Other || lab.Unread || lab.Config == nil {
					t.Errorf("wg-lab = %+v", lab)
				}
			})
			t.Run("wg can't show it", func(t *testing.T) {
				e := statusLab(t, shell)
				e.WriteStub("cant-list", "")
				e.SetLink("wg-lab", "tun")
				st, err := e.n.Status(ctx, []string{"wg-lab"}, nil)
				if err != nil {
					t.Fatal(err)
				}
				if lab := st.Ifaces["wg-lab"]; !lab.Up || lab.Other || !lab.Unread || len(lab.Peers) != 0 {
					t.Errorf("wg-lab = %+v", lab)
				}
				// A WireGuard interface wg shows by name is read, though
				// wg can't list them.
				e.SetLink("wg-lab", "wireguard")
				st, err = e.n.Status(ctx, []string{"wg-lab"}, nil)
				if err != nil {
					t.Fatal(err)
				}
				if lab := st.Ifaces["wg-lab"]; !lab.Up || lab.Unread || len(lab.Peers) != 1 {
					t.Errorf("wg-lab, listed by name = %+v", lab)
				}
			})
			t.Run("wg can't list", func(t *testing.T) {
				e := statusLab(t, shell)
				e.SetUp("wg0", false)
				e.WriteStub("cant-list", "")
				st, err := e.n.Status(ctx, AllInterfaces, nil)
				if err != nil {
					t.Fatal(err)
				}
				if !st.ListFailed || len(st.Ifaces) != 1 || st.Ifaces["wg-lab"] == nil {
					t.Errorf("list failed %v, interfaces %v", st.ListFailed, st.Ifaces)
				}
				// It lists, and says nothing.
				os.Remove(filepath.Join(e.Stub, "cant-list"))
				if st, _ := e.n.Status(ctx, AllInterfaces, nil); st == nil || st.ListFailed || len(st.Ifaces) != 2 {
					t.Errorf("listed: %+v", st)
				}
			})
			t.Run("names wglink doesn't read", func(t *testing.T) {
				e := statusLab(t, shell)
				odd := []string{"*", "-x", "wg@x", "wg?"}
				for _, n := range odd {
					e.SetUp(n, false)
				}
				st, err := e.n.Status(ctx, AllInterfaces, nil)
				if err != nil {
					t.Fatal(err)
				}
				var names []string
				for n, is := range st.Ifaces {
					names = append(names, n)
					if slices.Contains(odd, n) && (!is.Skipped || is.Up || is.Config != nil) {
						t.Errorf("%s = %+v", n, is)
					}
				}
				slices.Sort(names)
				want := append(slices.Clone(odd), "wg-lab")
				slices.Sort(want)
				if !slices.Equal(names, want) {
					// "*" taken as a pattern lists the files here.
					t.Errorf("interfaces = %q, want %q", names, want)
				}
			})
			t.Run("pending", func(t *testing.T) {
				e := statusLab(t, shell)
				e.WriteFile(".wg-lab.pending", "")
				st, err := e.n.Status(ctx, []string{"wg-lab"}, nil)
				if err != nil {
					t.Fatal(err)
				}
				// No systemd here, so no timer: nothing will undo it.
				if lab := st.Ifaces["wg-lab"]; lab.Pending != PendingStale {
					t.Errorf("wg-lab = %+v", lab)
				}
			})
		})
	}
}
