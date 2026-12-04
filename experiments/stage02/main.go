// Command stage02 drives wglink's own node and runner code for the Stage 0.2
// experiments of the hardening plan, so each experiment runs the exact
// scripts, variables and ssh arguments wglink uses. Experiment use only: it
// is not part of wglink and must only run on a throwaway machine.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"
	"time"

	"github.com/gureetk/wglink/internal/node"
	"github.com/gureetk/wglink/internal/runner"
	"github.com/gureetk/wglink/internal/wgconf"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: stage02 key|write|confirm|probe|status|remove|render|ssh|muxdir [flags]")
		os.Exit(2)
	}
	cmd := os.Args[1]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	iface := fs.String("iface", "", "interface")
	dir := fs.String("dir", "", "WG_DIR (default /etc/wireguard)")
	service := fs.String("service", "auto", "auto, systemd or none")
	sudo := fs.Bool("sudo", false, "run node scripts through sudo -n")
	confFile := fs.String("config", "", "rendered config file for write")
	mode := fs.String("mode", "restart", "live or restart")
	revert := fs.Duration("revert", 0, "revert timer")
	adopt := fs.Bool("adopt", false, "adopt")
	dest := fs.String("dest", "", "ssh destination")
	sshConfig := fs.String("ssh-config", "", "ssh -F file")
	muxDir := fs.String("muxdir", "", "control socket directory")
	_ = fs.Parse(os.Args[2:])

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	n := node.Node{Runner: runner.Local{Sudo: *sudo}, Dir: *dir, Service: *service}
	var err error
	switch cmd {
	case "key":
		var pub string
		var created bool
		pub, created, err = n.EnsureKey(ctx, *iface)
		if err == nil {
			fmt.Printf("RESULT key pub=%s created=%v\n", pub, created)
		}
	case "write":
		var text []byte
		if text, err = os.ReadFile(*confFile); err != nil {
			break
		}
		m := wgconf.Restart
		if *mode == "live" {
			m = wgconf.Live
		}
		var pubConf []byte
		pubConf, err = n.Write(ctx, node.Write{Iface: *iface, Config: text, Mode: m, Adopt: *adopt, Revert: *revert})
		if err == nil {
			fmt.Printf("RESULT write ok\n%s", pubConf)
		}
	case "confirm":
		if err = n.Confirm(ctx, *iface); err == nil {
			fmt.Println("RESULT confirm ok")
		}
	case "remove":
		if err = n.Remove(ctx, *iface); err == nil {
			fmt.Println("RESULT remove ok")
		}
	case "probe":
		var f *node.Facts
		if f, err = n.Probe(ctx, []string{*iface}); err == nil {
			i := f.Ifaces[*iface]
			fmt.Printf("RESULT probe conf=%d up=%v pub=%q confpub=%q livepub=%q stale=%v\n", i.Conf, i.Up, i.PubKey, i.ConfPub, i.LivePub, i.StaleKey())
			managed := make([]string, 0, len(f.Managed))
			for k, v := range f.Managed {
				managed = append(managed, k+"="+v)
			}
			sort.Strings(managed)
			fmt.Printf("RESULT probe managed=%v\n", managed)
		}
	case "status":
		// -iface NAME, or "*" for every interface, as "wglink status" asks.
		var st *node.Status
		if st, err = n.Status(ctx, []string{*iface}, nil); err == nil {
			for name, is := range st.Ifaces {
				fmt.Printf("RESULT status iface=%q up=%v publickey-field=%q port=%d\n", name, is.Up, is.PublicKey, is.ListenPort)
				for _, p := range is.Peers {
					fmt.Printf("RESULT status   peer publickey-field=%q psk=%v endpoint-field=%q allowed=%v\n", p.PublicKey, p.PresharedKey, p.Endpoint, p.AllowedIPs)
				}
			}
		}
	case "render":
		// stdin: a JSON wgconf.Interface; stdout: exactly what apply sends.
		var i wgconf.Interface
		if err = json.NewDecoder(os.Stdin).Decode(&i); err == nil {
			os.Stdout.Write(wgconf.Render(i))
		}
	case "ssh":
		r := runner.SSH{Dest: *dest, Config: *sshConfig, MuxDir: *muxDir}
		var out []byte
		out, err = r.Run(ctx, fs.Args(), nil)
		if err == nil {
			fmt.Printf("RESULT ssh ok: %s", out)
		}
	case "muxdir":
		var d string
		if d, err = runner.MuxDir(); err == nil {
			fmt.Printf("RESULT muxdir %s (len %d)\n", d, len(d))
		}
	default:
		err = fmt.Errorf("unknown command %q", cmd)
	}
	if err != nil {
		// This is the text the wglink CLI prints after its own context prefix.
		fmt.Printf("ERROR %s\n", err)
		os.Exit(1)
	}
}
