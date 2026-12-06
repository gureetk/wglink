package cli

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gureetk/wglink/internal/atomicfile"
	"github.com/gureetk/wglink/internal/engine"
	"github.com/gureetk/wglink/internal/wgconf"
)

func (a *app) newExportCmd() *cobra.Command {
	var output string
	var newKey bool
	cmd := &cobra.Command{
		Use:   "export NETWORK NODE",
		Short: "Print the config for a manual node, such as a phone",
		Long: `Print the wg-quick config for a manual node: a device wglink can't reach,
such as a phone. The first export makes the device's key pair. The private
key goes into the printed config and is kept nowhere else; the public key is
saved in wglink.yaml. Later exports leave a placeholder for the private key,
unless --new-key replaces the pair.

In a network with preshared keys, every export makes new ones: the peers
wglink can reach store theirs, and the config carries the device's.

The config is written first: nothing is stored on a peer or recorded until
it is, so an export whose config can't be written can just be run again. A
device has one key pair for all its networks; after a new one, export it
for each of the others too.

-o writes a new file, mode 0600, and moves it into place. It refuses a path
that is a symlink, a FIFO, a device or a directory, which the move would
replace with a file holding the private key; "-o -" is stdout.

Then run "wglink apply" so the other members add the device as a peer.
"wglink plan" says when a device's config has changed and needs exporting
again.`,
		Example: `  wglink node add phone --manual --keepalive 25
  wglink net join lab phone
  wglink export lab phone -o phone.conf
  qrencode -t ansiutf8 < phone.conf    # scan with the WireGuard app
  wglink apply`,
		GroupID: "run",
		Args:    exactArgs(2, "a network and a node"),
		RunE: func(cmd *cobra.Command, args []string) error {
			network, name := args[0], args[1]
			i, err := a.open()
			if err != nil {
				return err
			}
			if err := i.needNetwork(network); err != nil {
				return err
			}
			if err := i.needNode(name); err != nil {
				return err
			}
			n := i.inv.Nodes[name]
			if n.Manual == nil {
				return fmt.Errorf("%s isn't a manual node; wglink sets it up with apply", name)
			}
			if _, ok := i.inv.Networks[network].Member(name); !ok {
				return fmt.Errorf("%s isn't in %s; add it with: wglink net join %s %s", name, network, network, name)
			}
			errOut := cmd.ErrOrStderr()
			if output == "-" {
				output = "" // stdout, as without -o
			}
			if output != "" {
				if err := checkOutput(output); err != nil {
					return err
				}
			}
			// Make sure the config has somewhere to go before making a key.
			// os.CreateTemp makes the file readable by its owner alone, and
			// atomicfile.Finish moves it into place with that mode.
			var file *os.File
			if output != "" {
				if file, err = exportFile(output); err != nil {
					return err
				}
				defer os.Remove(file.Name())
				defer file.Close()
			}

			s, err := engine.Open(i.dir)
			if err != nil {
				return err
			}
			// The export hands the config to deliver before it stores a
			// key on a peer or records anything, and a new public key goes
			// into wglink.yaml only once the config with its private key
			// is out. A config that can't be written, as to a pipe whose
			// reader is gone, changes nothing.
			private, pub := "", n.Manual.PubKey
			hadKey := pub != ""
			delivered := false
			deliver := func(ex *engine.Exported) error {
				key := private
				if key == "" {
					key = fmt.Sprintf("(the private key from %s's first export)", name)
				}
				text := wgconf.WithPresharedKeys(wgconf.WithPrivateKey(ex.Config, key), ex.PSKs)
				if file == nil {
					if _, err := cmd.OutOrStdout().Write(text); err != nil {
						return fmt.Errorf("couldn't write the config: %w", err)
					}
				} else {
					_, err := file.Write(text)
					if err == nil {
						err = atomicfile.Finish(file, output)
					}
					if err != nil {
						return fmt.Errorf("couldn't write the config to %s: %w", output, err)
					}
				}
				delivered = true
				return nil
			}
			var ex *engine.Exported
			if pub == "" || newKey {
				if private, pub, err = wgconf.GenerateKey(); err != nil {
					return err
				}
				ex, err = s.ExportNewKey(cmd.Context(), network, name, pub, deliver)
			} else {
				ex, err = s.Export(cmd.Context(), network, name, deliver)
			}
			if !delivered {
				if ex != nil && ex.Plan != nil {
					engine.WritePlan(errOut, ex.Plan, style(errOut))
				}
				return err
			}

			// The config is out. What follows holds even if storing a key
			// or recording the export failed after that (err).
			switch {
			case private != "":
				fmt.Fprintf(errOut, "Made a new key pair for %s. Its private key is only in this config, so keep it safe.\n", name)
			default:
				fmt.Fprintf(errOut, "wglink doesn't keep %s's private key: fill in the one from its first export, or use --new-key.\n", name)
			}
			if private != "" {
				warnOtherNetworks(errOut, i, network, name, hadKey)
			}
			if len(ex.Missing) > 0 {
				fmt.Fprintf(errOut, "Left out %s, which %s no key yet; run \"wglink apply\", then export again.\n", strings.Join(ex.Missing, ", "), engine.Plural(len(ex.Missing), "has", "have"))
			}
			if len(ex.NoPSK) > 0 {
				fmt.Fprintf(errOut, "Couldn't reach %s to give %s a preshared key, so the config has none for %s; export again once %s.\n",
					strings.Join(ex.NoPSK, ", "), engine.Plural(len(ex.NoPSK), "it", "them"), engine.Plural(len(ex.NoPSK), "it", "them"), engine.Plural(len(ex.NoPSK), "it's reachable", "they're reachable"))
			}
			if len(ex.PSKs) > 0 && err == nil {
				fmt.Fprintf(errOut, "Stored new preshared keys for %s on %s.\n", name, strings.Join(slices.Sorted(maps.Keys(ex.PSKs)), ", "))
			}
			if !ex.Plan.Empty() || private != "" || len(ex.PSKs) > 0 {
				fmt.Fprintf(errOut, "Run \"wglink apply\" so the other members of %s update their side.\n", network)
			}
			return err
		},
	}
	cmd.Flags().StringVarP(&output, "output", "o", "", "write the config to this file (mode 0600) instead of stdout; a path that exists must be a regular file, and - is stdout")
	cmd.Flags().BoolVar(&newKey, "new-key", false, "make a new key pair; the device needs the new config")
	return cmd
}

// exportTemp names the file "export -o" writes the config to before it
// moves it into place, as a pattern for os.CreateTemp, which puts a random
// number for the "*". The file holds the device's private key and its
// preshared keys. A kill -9, an OOM kill or a power cut between the write
// and the move leaves it, and nothing deletes it then, so it ends in
// ".conf": the .gitignore that init writes keeps "*.conf" out of git, as
// README has users export into the inventory's directory.
const exportTemp = ".wglink-export-*.conf"

// exportFile makes the file export -o writes the config for output to, in
// output's directory, so that the move into place is a rename.
func exportFile(output string) (*os.File, error) {
	return os.CreateTemp(filepath.Dir(output), exportTemp)
}

// warnOtherNetworks says, after an export that made the device a new key
// pair, that its configs for its other networks need the new private key
// too: a device has one key pair for all of them. With a key pair before
// (hadKey), those configs still have the old one, which stops working
// there once their other members are applied; plan says so too.
func warnOtherNetworks(w io.Writer, i *inventory, network, name string, hadKey bool) {
	var others, cmds []string
	for _, other := range i.inv.NetworkNames() {
		if _, ok := i.inv.Networks[other].Member(name); ok && other != network {
			others = append(others, other)
			cmds = append(cmds, fmt.Sprintf("\"wglink export %s %s\"", other, name))
		}
	}
	if len(others) == 0 {
		return
	}
	if hadKey {
		fmt.Fprintf(w, "%s is also in %s. %s there still %s the old key pair, which stops working once the other members are applied: export %s again with %s, and fill in the private key from this config.\n",
			name, strings.Join(others, ", "), engine.Plural(len(others), "Its config", "Its configs"), engine.Plural(len(others), "has", "have"), engine.Plural(len(others), "it", "them"), strings.Join(cmds, ", "))
		return
	}
	fmt.Fprintf(w, "%s is also in %s: export %s there too with %s, and fill in the private key from this config.\n",
		name, strings.Join(others, ", "), name, strings.Join(cmds, ", "))
}

// checkOutput refuses an -o path that exists and isn't a regular file,
// before a key pair is made. The config is written to a temp file and
// renamed over the path, which would replace a symlink, a FIFO or a device
// with a file holding the private key: run as root, "-o /dev/stdout" would
// replace /dev/stdout itself. A directory can't take the rename at all. A
// symlink is refused whatever it points to: the rename would replace the
// link, not write to its target.
func checkOutput(path string) error {
	fi, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		return fmt.Errorf("-o %s: %w", path, err)
	case fi.Mode().IsRegular():
		return nil
	case fi.IsDir():
		return fmt.Errorf("-o %s is a directory; give the name of the file to write the config to", path)
	}
	what := "isn't a regular file"
	switch m := fi.Mode(); {
	case m&fs.ModeSymlink != 0:
		what = "is a symlink"
	case m&fs.ModeNamedPipe != 0:
		what = "is a FIFO"
	case m&fs.ModeDevice != 0:
		what = "is a device"
	case m&fs.ModeSocket != 0:
		what = "is a socket"
	}
	return fmt.Errorf("-o %s %s, which wglink would replace with a file holding the private key; give the name of a regular file, or leave -o out to write the config to stdout", path, what)
}
