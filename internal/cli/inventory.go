package cli

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/gureetk/wglink/internal/config"
	"github.com/gureetk/wglink/internal/edit"
	"github.com/gureetk/wglink/internal/sanitize"
	"github.com/gureetk/wglink/internal/state"
)

// inventory is wglink.yaml opened for reading or editing.
type inventory struct {
	dir  string
	path string
	data []byte // the file as read
	doc  *config.Doc
	inv  *config.Inventory
	// unlock gives back the inventory's lock, which edit and editToFix
	// take before they read the file. Nil when it isn't held.
	unlock func()
}

// find is config.Find. An inventory found in the working directory, not
// named by --dir or $WGLINK_DIR and not the user's own in ~/.config/wglink,
// can be one that came with a downloaded project, and its exec: commands
// run on this machine, even for plan, status and ui. So the command says
// which file it uses, once, on the error stream: stdout, which scripts read
// and --json fills, stays as it was.
func (a *app) find() (string, error) {
	dir, src, err := config.Locate(a.dir)
	if err != nil {
		return "", err
	}
	if src == config.FromWorkingDir && !a.told {
		a.told = true
		path, err := filepath.Abs(filepath.Join(dir, config.FileName))
		if err != nil {
			path = filepath.Join(dir, config.FileName)
		}
		fmt.Fprintf(a.root.ErrOrStderr(), "wglink: using %s from the current directory; its exec: commands run here (--dir or $WGLINK_DIR picks another inventory)\n", sanitize.Line(path))
	}
	return dir, nil
}

// open finds and loads the inventory, to read it.
func (a *app) open() (*inventory, error) { return a.openWith(edit.Parse, false) }

// edit finds and loads the inventory for a command that changes it: it
// takes the inventory's lock first and holds it until save has written the
// file, so no other wglink command changes wglink.yaml in between, and none
// that holds the lock for its work on nodes, such as apply, has it changed
// under it. If another wglink holds the lock, edit fails and says so. The
// caller defers done, for the ways out that don't save.
func (a *app) edit() (*inventory, error) { return a.openWith(edit.Parse, true) }

// editToFix is edit without validating the inventory, so that an edit can
// correct what validation refuses; save validates the result.
func (a *app) editToFix() (*inventory, error) { return a.openWith(edit.ParseToFix, true) }

func (a *app) openWith(parse func(string, []byte) (*config.Doc, *config.Inventory, error), lock bool) (*inventory, error) {
	dir, err := a.find()
	if err != nil {
		return nil, err
	}
	i := &inventory{dir: dir, path: filepath.Join(dir, config.FileName)}
	if lock {
		if i.unlock, err = state.Lock(dir); err != nil {
			return nil, err
		}
	}
	if i.data, err = os.ReadFile(i.path); err == nil {
		i.doc, i.inv, err = parse(i.path, i.data)
	}
	if err != nil {
		i.done()
		return nil, err
	}
	return i, nil
}

// save validates and writes the edited inventory, always under the
// inventory's lock, and gives the lock back.
//
// A command that opened the inventory with edit holds the lock since
// before it read the file. One that used open, because it talks to a node
// between reading and saving and the lock isn't held meanwhile (discover),
// takes the lock now and reads the file again: if it is no longer what the
// command read, save writes nothing, since that would undo someone's change.
func (i *inventory) save() error {
	if i.unlock == nil {
		unlock, err := state.Lock(i.dir)
		if err != nil {
			return err
		}
		i.unlock = unlock
		now, err := os.ReadFile(i.path)
		if err == nil && !bytes.Equal(now, i.data) {
			err = fmt.Errorf("%s changed while this command ran (another wglink command, or an edit), so wglink didn't save over it; run the command again", config.FileName)
		}
		if err != nil {
			i.done()
			return err
		}
	}
	defer i.done()
	data, err := i.doc.Write(i.path)
	if err != nil {
		return err
	}
	i.data = data
	return nil
}

// done gives back the inventory's lock, if this command holds it.
func (i *inventory) done() {
	if i.unlock != nil {
		i.unlock()
		i.unlock = nil
	}
}

// state loads the state file beside the inventory.
func (i *inventory) state() (*state.State, error) { return state.Load(i.dir) }

func (i *inventory) needNode(name string) error {
	if _, ok := i.inv.Nodes[name]; !ok {
		return fmt.Errorf("no node named %s (see \"wglink node list\")", name)
	}
	return nil
}

func (i *inventory) needNetwork(name string) error {
	if _, ok := i.inv.Networks[name]; !ok {
		return fmt.Errorf("no network named %s (see \"wglink net list\")", name)
	}
	return nil
}

// table prints aligned columns. Cells can come from nodes, such as a
// guest's name, so each is shown through sanitize.Line, which also keeps
// a tab in one from adding a column.
func table(w io.Writer, header string, rows [][]string) {
	tw := tabwriter.NewWriter(w, 0, 0, 3, ' ', 0)
	fmt.Fprintln(tw, strings.ReplaceAll(header, " ", "\t"))
	for _, r := range rows {
		cells := make([]string, len(r))
		for i, c := range r {
			cells[i] = sanitize.Line(c)
		}
		fmt.Fprintln(tw, strings.Join(cells, "\t"))
	}
	tw.Flush()
}

// exactArgs is cobra.ExactArgs with the expected words in the message.
func exactArgs(n int, what string) cobra.PositionalArgs {
	return func(cmd *cobra.Command, args []string) error {
		if len(args) != n {
			return fmt.Errorf("want %s, got %d %s", what, len(args), plural(len(args), "argument", "arguments"))
		}
		return nil
	}
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
