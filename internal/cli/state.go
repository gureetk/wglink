package cli

import (
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/gureetk/wglink/internal/config"
	"github.com/gureetk/wglink/internal/engine"
	"github.com/gureetk/wglink/internal/sanitize"
	"github.com/gureetk/wglink/internal/state"
)

func (a *app) newStateCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "state",
		Short:   "Look after wglink.state.json",
		GroupID: "run",
	}
	cmd.AddCommand(a.newStateRebuildCmd())
	return cmd
}

func (a *app) newStateRebuildCmd() *cobra.Command {
	var nets []string
	var yes bool
	cmd := &cobra.Command{
		Use:   "rebuild",
		Short: "Recover wglink.state.json from the configs on the nodes",
		Long: `Read each member's config and put wglink.state.json back together: every
network's subnet and port, and every member's address, public key and config
hash. Use it when the state file is lost, damaged or out of date. The file
that was there is kept beside the new one, under a name with the time in it,
such as wglink.state.json.20261205T143012Z.bak.

Rebuild goes member by member. A member whose config it can read is recorded
from that config. One it can't read, because its node is unreachable or has
no config for the network, keeps what the state file records for it. One the
state file doesn't know either, such as a manual node after the file was
lost, is taken from its peers' configs: its address only if every peer that
gives it one gives the same, its public key only if every peer that names it
gives the same valid key and no other member has it; a manual node's key
comes from wglink.yaml, and manual nodes are assumed to have their current
config. Where one peer's config is all there is to go by, the output says
so.

If a node can't be reached, or the state file is there and can't be read,
rebuild shows what it would save and asks first; --yes saves without asking.
A state file that can't be read is kept like any other, and rebuild starts
from what the nodes have.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			dir, err := config.Find(a.dir)
			if err != nil {
				return err
			}
			s, err := engine.OpenForRebuild(dir)
			if err != nil {
				return err
			}
			rp, err := s.PlanRebuild(cmd.Context(), nets)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			st := style(out)
			writeRebuild(out, st, rp)
			if rp.NeedsAnswer() && !yes {
				ok, err := confirm(cmd.InOrStdin(), out, "Save this as "+state.FileName+"?")
				if err != nil {
					return err
				}
				if !ok {
					fmt.Fprintln(out, "Nothing saved.")
					return nil
				}
				fmt.Fprintln(out)
			}
			backup, err := s.SaveRebuild(cmd.Context(), rp)
			kept := ""
			if backup != "" {
				kept = "the file that was there is kept as " + backup
			}
			if err != nil {
				if kept != "" {
					return fmt.Errorf("%w (%s)", err, kept)
				}
				return err
			}
			saved := "Saved " + state.FileName
			if kept != "" {
				saved += " (" + kept + ")"
			}
			fmt.Fprintf(out, "%s. Run \"wglink plan\" to check it against wglink.yaml.\n", saved)
			return nil
		},
	}
	cmd.Flags().StringSliceVar(&nets, "net", nil, "only these networks (repeatable)")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "don't ask before saving when a node couldn't be reached or the state file couldn't be read")
	return cmd
}

// writeRebuild prints what rebuild found and would save.
func writeRebuild(out io.Writer, st engine.Style, rp *engine.RebuildPlan) {
	if rp.Unreadable != nil {
		fmt.Fprintf(out, "%s %s\n", st.Red("unreadable:"), sanitize.Text(rp.Unreadable.Error()))
		fmt.Fprintf(out, "  Rebuild starts without it, from what the nodes have, and keeps the file under another name.\n\n")
	}
	for _, r := range rp.Networks {
		head := st.Bold("network "+sanitize.Line(r.Name)) + "   " + sanitize.Line(r.Iface)
		switch {
		case r.Subnet.IsValid():
			head += fmt.Sprintf("   %s   udp/%d", engine.Subnets(r.Subnet, r.Subnet6), r.Port)
			if r.Kept {
				head += "   kept as the state file has it"
				if r.Read == 0 {
					head += ": rebuild could use no member's config"
				}
			}
		case r.Read == 0 && (len(r.Unreachable) > 0 || len(r.Problems) > 0):
			// Not "not set up": rebuild can't tell.
			head += "   rebuild could use no member's config, and the state file has nothing for the network"
		case r.Read == 0:
			head += "   not set up on any member"
		default:
			head += "   nothing recorded"
		}
		fmt.Fprintln(out, head)
		if r.Subnet.IsValid() {
			tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
			for _, m := range r.Members {
				addr := "-"
				if m.Addr.IsValid() {
					addr = m.Addr.String()
				}
				fmt.Fprintf(tw, "  %s\t%s\t%s\n", sanitize.Line(m.Node), addr, sanitize.Line(m.From))
			}
			tw.Flush()
		}
		for _, n := range r.Notes {
			fmt.Fprintf(out, "  %s %s\n", st.Yellow("note:"), sanitize.Text(n))
		}
		for _, p := range r.Problems {
			fmt.Fprintf(out, "  %s %s\n", st.Red("problem:"), sanitize.Text(p))
		}
		fmt.Fprintln(out)
	}
	for _, u := range rp.Unreachable {
		fmt.Fprintf(out, "%s %s: %s\n", st.Red("unreachable:"), sanitize.Line(u.Node), sanitize.Text(u.Err.Error()))
	}
	if len(rp.Unreachable) > 0 {
		fmt.Fprintf(out, "  A member on a node that can't be reached keeps what the state file has for it. One the state file\n  doesn't know is taken from its peers' configs, as far as they agree. Run rebuild again when the %s reachable\n  to record %s from %s own %s.\n\n",
			plural(len(rp.Unreachable), "node is", "nodes are"), plural(len(rp.Unreachable), "it", "them"), plural(len(rp.Unreachable), "its", "their"), plural(len(rp.Unreachable), "config", "configs"))
	}
}
