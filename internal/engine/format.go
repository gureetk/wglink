package engine

import (
	"fmt"
	"io"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/gureetk/wglink/internal/node"
	"github.com/gureetk/wglink/internal/sanitize"
)

// Style colors terminal output; the zero value prints plain text.
type Style struct{ Color bool }

func (s Style) wrap(code, text string) string {
	if !s.Color || text == "" {
		return text
	}
	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

func (s Style) Bold(t string) string   { return s.wrap("1", t) }
func (s Style) Dim(t string) string    { return s.wrap("2", t) }
func (s Style) Green(t string) string  { return s.wrap("32", t) }
func (s Style) Yellow(t string) string { return s.wrap("33", t) }
func (s Style) Red(t string) string    { return s.wrap("31", t) }

// Plural picks one for a count of 1, and many for any other.
func Plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// Subnets shows a network's IPv4 subnet, and its IPv6 one if it has one.
func Subnets(v4, v6 netip.Prefix) string {
	if v6.IsValid() {
		return v4.String() + ", " + v6.String()
	}
	return v4.String()
}

// WritePlan prints a plan for people. Names and messages can come from
// nodes and the state file, so they are shown through sanitize.
func WritePlan(w io.Writer, p *Plan, st Style) {
	for i, n := range p.Networks {
		if i > 0 {
			fmt.Fprintln(w)
		}
		subnets := Subnets(n.Subnet, n.Subnet6)
		if n.New6 {
			// A plan that isn't applied throws its draw away, and the
			// next one draws another.
			subnets = n.Subnet.String() + ", IPv6 not chosen yet"
		}
		fmt.Fprintf(w, "%s   %s   %s   udp/%d\n", st.Bold("network "+sanitize.Line(n.Name)), sanitize.Line(n.Iface), subnets, n.Port)
		width := 0
		for _, m := range n.Members {
			width = max(width, len(sanitize.Line(m.Node)))
		}
		for _, m := range n.Members {
			sym, text := memberLine(m)
			fmt.Fprintf(w, "  %s %-*s  %-15s %s\n", colorSym(st, sym), width, sanitize.Line(m.Node), addrOrDash(m), sanitize.Line(text))
		}
	}
	if len(p.Removals) > 0 {
		if len(p.Networks) > 0 {
			fmt.Fprintln(w)
		}
		fmt.Fprintln(w, st.Bold("remove"))
		for _, r := range p.Removals {
			node, iface, reason := sanitize.Line(r.Node), sanitize.Line(r.Iface), sanitize.Line(r.Reason)
			if r.stateOnly() {
				fmt.Fprintf(w, "  %s %s %s   %s (forget only)\n", st.Dim("-"), node, iface, reason)
				continue
			}
			fmt.Fprintf(w, "  %s %s %s   %s\n", st.Red("-"), node, iface, reason)
		}
	}
	if len(p.Warnings) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, st.Yellow("warnings"))
		for _, msg := range p.Warnings {
			fmt.Fprintf(w, "  %s\n", indentRest(msg))
		}
	}
	if len(p.Problems) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, st.Red("problems (apply refuses until these are fixed)"))
		for _, msg := range p.Problems {
			fmt.Fprintf(w, "  %s\n", indentRest(msg))
		}
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, Summary(p))
}

// Summary is the one-line verdict under a plan.
func Summary(p *Plan) string {
	if len(p.Problems) > 0 {
		return fmt.Sprintf("%d %s to fix before apply.", len(p.Problems), Plural(len(p.Problems), "problem", "problems"))
	}
	if p.Empty() {
		// A "!" line asks for an export, which apply doesn't do.
		if e := p.Exports(); e > 0 {
			return fmt.Sprintf("Nothing for apply to change; %d manual %s to export.", e, Plural(e, "config", "configs"))
		}
		return "Everything is up to date."
	}
	c, l, r, d := p.Changes()
	line := fmt.Sprintf("%d to create, %d to change live, %d to restart, %d to remove.", c, l, r, d)
	if f := p.Forgets(); f > 0 {
		line += fmt.Sprintf(" %d to forget in the state file only.", f)
	}
	if e := p.Exports(); e > 0 {
		line += fmt.Sprintf(" %d manual %s to export.", e, Plural(e, "config", "configs"))
	}
	return line
}

func memberLine(m *MemberPlan) (sym, text string) {
	why := strings.Join(m.Reasons, ", ")
	switch m.Action {
	case Create:
		return "+", why
	case Live:
		return "~", why + " (live)"
	case Restart:
		return "~", why + " (restart)"
	case Start:
		return "~", "start: " + why
	case Skip:
		return "?", why
	case Export:
		return "!", why
	}
	return "=", "up to date"
}

func colorSym(st Style, sym string) string {
	switch sym {
	case "+":
		return st.Green(sym)
	case "~":
		return st.Yellow(sym)
	case "-":
		return st.Red(sym)
	case "!":
		return st.Yellow(sym)
	}
	return st.Dim(sym)
}

func addrOrDash(m *MemberPlan) string {
	if m.Addr.IsValid() {
		return m.Addr.String()
	}
	return "-"
}

// indentRest shows a message, which may hold text from a node, through
// sanitize.Text, and keeps its lines aligned under the first.
func indentRest(s string) string {
	return strings.ReplaceAll(sanitize.Text(strings.TrimSpace(s)), "\n", "\n    ")
}

// WriteStatus prints a status report for people.
func WriteStatus(w io.Writer, r *Report, st Style) {
	if len(r.Networks) == 0 {
		fmt.Fprintln(w, "No networks yet. Connect two nodes with: wglink connect NODE NODE")
		return
	}
	for i, n := range r.Networks {
		if i > 0 {
			fmt.Fprintln(w)
		}
		where := "not applied yet"
		if n.Subnet.IsValid() {
			where = fmt.Sprintf("%s   udp/%d", Subnets(n.Subnet, n.Subnet6), n.Port)
		}
		fmt.Fprintf(w, "%s   %s   %s\n", st.Bold("network "+sanitize.Line(n.Name)), sanitize.Line(n.Iface), where)
		width := 0
		for _, m := range n.Members {
			width = max(width, len(sanitize.Line(m.Node)))
		}
		for _, m := range n.Members {
			addr := "-"
			if m.Addr.IsValid() {
				addr = m.Addr.String()
			}
			fmt.Fprintf(w, "  %-*s  %-15s %s\n", width, sanitize.Line(m.Node), addr, memberStatus(st, m))
		}
		if len(n.Links) == 0 {
			continue
		}
		fmt.Fprintln(w)
		var rows [][3]string
		var states []LinkState
		for _, l := range n.Links {
			rows = append(rows, [3]string{sanitize.Line(l.A + " <-> " + l.B), sanitize.Line(l.Note), traffic(l.Health)})
			states = append(states, l.State)
		}
		writeHealth(w, rows, states, st)
	}
	if len(r.Errors) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, st.Red("unreachable"))
		for _, name := range slices.Sorted(maps.Keys(r.Errors)) {
			fmt.Fprintf(w, "  %s: %s\n", sanitize.Line(name), indentRest(r.Errors[name].Error()))
		}
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, StatusSummary(r))
}

// StatusSummary is the one-line verdict under a status report.
func StatusSummary(r *Report) string {
	var states []LinkState
	for _, n := range r.Networks {
		for _, l := range n.Links {
			states = append(states, l.State)
		}
	}
	s := "No links yet: a network needs two members."
	if len(states) > 0 {
		s = summarize(states, "link", "links")
	}
	if len(r.Errors) > 0 {
		s += sanitize.Line(fmt.Sprintf(" Couldn't reach %s.", strings.Join(slices.Sorted(maps.Keys(r.Errors)), ", ")))
	}
	var armed, stale, hubs []string
	for _, n := range r.Networks {
		for _, m := range n.Members {
			name := m.Node + "'s " + n.Iface
			switch m.Pending {
			case node.PendingArmed:
				armed = append(armed, name)
			case node.PendingStale:
				stale = append(stale, name)
			}
			if len(m.ForwardingOff) > 0 {
				hubs = append(hubs, name)
			}
		}
	}
	if len(armed) > 0 {
		s += sanitize.Line(fmt.Sprintf(" A change to %s waits for its confirmation: wglink apply settles it, or the node's timer undoes it.", strings.Join(armed, ", ")))
	}
	if len(stale) > 0 {
		s += sanitize.Line(fmt.Sprintf(" A change to %s wasn't confirmed, and no timer will undo it: wglink apply settles it.", strings.Join(stale, ", ")))
	}
	if n := len(hubs); n > 0 {
		s += sanitize.Line(fmt.Sprintf(" %s %s, so the members %s connects can't reach each other through %s: wglink apply turns %s forwarding on.",
			strings.Join(hubs, ", "), Plural(n, "is a hub that doesn't forward", "are hubs that don't forward"), Plural(n, "it", "they"), Plural(n, "it", "them"), Plural(n, "its", "their")))
	}
	return s
}

// AllOK reports whether every link is ok and every member wglink asks
// about is up, which a member whose node couldn't be reached isn't: a
// network of one member has no link to judge, but its node can be
// unreachable or its interface down. A hub must forward: the links to it
// can all be ok while the members behind it can't reach each other.
func (r *Report) AllOK() bool {
	for _, n := range r.Networks {
		for _, m := range n.Members {
			if m.State != MemberUp && m.State != MemberManual || len(m.ForwardingOff) > 0 {
				return false
			}
		}
		for _, l := range n.Links {
			if l.State != LinkOK {
				return false
			}
		}
	}
	return true
}

// WriteLocalStatus prints one machine's interfaces for people.
func WriteLocalStatus(w io.Writer, lr *LocalReport, st Style) {
	for i, r := range lr.Ifaces {
		if i > 0 {
			fmt.Fprintln(w)
		}
		head := []string{st.Bold("interface " + sanitize.Line(r.Name))}
		if r.Network != "" {
			head = append(head, "network "+sanitize.Line(r.Network))
		}
		for _, a := range r.Addresses {
			head = append(head, a.String())
		}
		if r.Port != 0 {
			head = append(head, fmt.Sprintf("udp/%d", r.Port))
		}
		switch {
		case r.Note != "":
			head = append(head, st.Yellow(r.Note))
		case !r.Up:
			head = append(head, st.Red("down"))
		}
		if p := pendingText(r.Pending); p != "" {
			head = append(head, st.Yellow(p))
		}
		fmt.Fprintln(w, strings.Join(head, "   "))
		if r.Up && r.Note == "" && len(r.Peers) == 0 {
			fmt.Fprintln(w, "  no peers")
		}
		var rows [][3]string
		var states []LinkState
		for _, p := range r.Peers {
			name := sanitize.Line(p.Name)
			if name == "" {
				name = shortKey(p.PublicKey)
			}
			rows = append(rows, [3]string{name, sanitize.Line(p.Note), traffic(p.Health)})
			states = append(states, p.State)
		}
		writeHealth(w, rows, states, st)
	}
	if len(lr.Ifaces) > 0 {
		fmt.Fprintln(w)
	}
	fmt.Fprintln(w, LocalSummary(lr))
}

// LocalSummary is the one-line verdict under a machine's interfaces.
func LocalSummary(lr *LocalReport) string {
	s := "No WireGuard interfaces here."
	if len(lr.Ifaces) > 0 {
		var states []LinkState
		down, unread := 0, 0
		for _, r := range lr.Ifaces {
			switch {
			case r.Skipped || r.Up && r.Note != "":
				unread++
			case !r.Up:
				down++
			}
			for _, p := range r.Peers {
				states = append(states, p.State)
			}
		}
		s = "No peers yet."
		if len(states) > 0 {
			s = summarize(states, "peer", "peers")
		}
		if unread > 0 {
			s = fmt.Sprintf("%d %s not read. %s", unread, Plural(unread, "interface", "interfaces"), s)
		}
		if down > 0 {
			s = fmt.Sprintf("%d %s down. %s", down, Plural(down, "interface is", "interfaces are"), s)
		}
	}
	if lr.ListFailed {
		s += " wg couldn't list this machine's WireGuard interfaces, so only those wglink wrote configs for are shown."
	}
	return s
}

// LocalOK reports whether every interface was read and is up, and every
// peer is ok.
func LocalOK(lr *LocalReport) bool {
	if lr.ListFailed {
		return false
	}
	for _, r := range lr.Ifaces {
		if !r.Up || r.Note != "" {
			return false
		}
		for _, p := range r.Peers {
			if p.State != LinkOK {
				return false
			}
		}
	}
	return true
}

// pendingText says how a change that waits for its confirmation stands.
func pendingText(p node.Pending) string {
	switch p {
	case node.PendingArmed:
		return "a change waits for its confirmation"
	case node.PendingStale:
		return "a change wasn't confirmed, and no timer will undo it"
	}
	return ""
}

// writeHealth prints rows of name, state, note and traffic in columns.
func writeHealth(w io.Writer, rows [][3]string, states []LinkState, st Style) {
	nameW, stateW, noteW := 0, 0, 0
	for i, r := range rows {
		nameW = max(nameW, len(r[0]))
		stateW = max(stateW, len(states[i]))
		if r[2] != "" {
			noteW = max(noteW, len(r[1]))
		}
	}
	for i, r := range rows {
		s := string(states[i])
		line := fmt.Sprintf("  %-*s  %s%s  %s", nameW, r[0], colorState(st, states[i]), strings.Repeat(" ", stateW-len(s)), r[1])
		if r[2] != "" {
			line += strings.Repeat(" ", noteW-len(r[1])) + "  " + r[2]
		}
		fmt.Fprintln(w, line)
	}
}

func memberStatus(st Style, m *MemberReport) string {
	var s string
	switch m.State {
	case MemberUp:
		s = st.Green("up")
	case MemberDown:
		s = st.Red("down")
	case MemberNew:
		s = st.Yellow("not applied yet")
	case MemberManual:
		s = st.Dim("manual")
	case MemberUnreachable:
		s = st.Red("unreachable")
	}
	if m.Note != "" {
		s += ", " + st.Yellow(sanitize.Line(m.Note))
	}
	if p := pendingText(m.Pending); p != "" {
		s += ", " + st.Yellow(p)
	}
	if m.Drift {
		s += ", " + st.Yellow("edited on the node since the last apply")
	}
	if len(m.ForwardingOff) > 0 {
		s += ", " + st.Yellow(forwardingText(m.ForwardingOff, max(m.forwards, len(m.ForwardingOff))))
	}
	return s
}

func colorState(st Style, s LinkState) string {
	switch s {
	case LinkOK:
		return st.Green(string(s))
	case LinkIdle, LinkUnknown:
		return st.Yellow(string(s))
	}
	return st.Red(string(s))
}

// traffic shows bytes moved, once there are any.
func traffic(h Health) string {
	if h.RX == 0 && h.TX == 0 {
		return ""
	}
	return fmt.Sprintf("rx %s  tx %s", Bytes(h.RX), Bytes(h.TX))
}

// summarize counts states into one line, such as "3 links: 2 ok, 1 down."
func summarize(states []LinkState, one, many string) string {
	counts := map[LinkState]int{}
	for _, s := range states {
		counts[s]++
	}
	if counts[LinkOK] == len(states) {
		if len(states) == 1 {
			return "The " + one + " is ok."
		}
		return fmt.Sprintf("All %d %s are ok.", len(states), many)
	}
	var parts []string
	for _, s := range []LinkState{LinkOK, LinkIdle, LinkDown, LinkMissing, LinkUnknown} {
		if c := counts[s]; c > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", c, s))
		}
	}
	return fmt.Sprintf("%d %s: %s.", len(states), Plural(len(states), one, many), strings.Join(parts, ", "))
}

// shortKey abbreviates a public key for display. The keys it gets have
// been checked, but it shows them through sanitize.Line as well, so that
// this path has a second guard.
func shortKey(k string) string {
	if len(k) > 10 {
		return sanitize.Line(k[:10]) + "..."
	}
	return sanitize.Line(k)
}

// Bytes formats a byte count, such as 1.2 MiB.
func Bytes(n uint64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := uint64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}
