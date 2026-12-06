package config

import (
	"bytes"
	"fmt"
	"net/netip"
	"slices"

	"go.yaml.in/yaml/v4"

	"github.com/gureetk/wglink/internal/atomicfile"
)

// Doc is an editable wglink.yaml that keeps comments and key order.
type Doc struct {
	doc *yaml.Node
}

// Field is one key and value to write; a nil value deletes the key.
type Field struct {
	Key   string
	Value any
}

// Flow wraps a value that should be written inline, e.g. [a, b] or {via: h}.
type Flow struct{ V any }

// ParseDoc parses inventory data for editing.
func ParseDoc(data []byte) (*Doc, error) {
	var doc yaml.Node
	if len(bytes.TrimSpace(data)) > 0 {
		if err := yaml.Load(data, &doc); err != nil {
			return nil, loadError(FileName, err)
		}
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		doc = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{mapping()}}
	}
	if doc.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("%s: top level must be a mapping", FileName)
	}
	return &Doc{doc: &doc}, nil
}

// Bytes encodes the document.
func (d *Doc) Bytes() ([]byte, error) {
	var buf bytes.Buffer
	enc, err := yaml.NewDumper(&buf, yaml.WithIndent(2), yaml.WithLineWidth(-1))
	if err != nil {
		return nil, err
	}
	if err := enc.Dump(d.doc); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return spaceSections(buf.Bytes()), nil
}

// spaceSections puts a blank line before each top-level key or comment block,
// since the encoder drops blank lines.
func spaceSections(b []byte) []byte {
	lines := bytes.Split(b, []byte("\n"))
	out := make([][]byte, 0, len(lines)+8)
	for i, l := range lines {
		if i > 0 && len(l) > 0 && l[0] != ' ' && l[0] != '-' {
			prev := lines[i-1]
			if len(prev) > 0 && prev[0] != '#' {
				out = append(out, nil)
			}
		}
		out = append(out, l)
	}
	return bytes.Join(out, []byte("\n"))
}

// Inventory parses and validates the document as it now stands.
func (d *Doc) Inventory() (*Inventory, error) {
	data, err := d.Bytes()
	if err != nil {
		return nil, err
	}
	return Parse(FileName, data)
}

// SetNode adds the node, or replaces its fields if it exists.
func (d *Doc) SetNode(name string, fields ...Field) error {
	m, err := d.section("nodes")
	if err != nil {
		return err
	}
	n := mapping()
	if err := setFields(n, fields); err != nil {
		return err
	}
	setKey(m, name, n)
	return nil
}

// AddNode adds the node; it fails if the name is taken.
func (d *Doc) AddNode(name string, fields ...Field) error {
	m, err := d.section("nodes")
	if err != nil {
		return err
	}
	if lookup(m, name) != nil {
		return fmt.Errorf("node %s already exists", name)
	}
	return d.SetNode(name, fields...)
}

// SetNodeFields changes some of an existing node's fields, keeping the rest.
func (d *Doc) SetNodeFields(name string, fields ...Field) error {
	m := lookup(d.root(), "nodes")
	var n *yaml.Node
	if m != nil {
		n = lookup(m, name)
	}
	if n == nil || n.Kind != yaml.MappingNode {
		return fmt.Errorf("no node named %s", name)
	}
	return setFields(n, fields)
}

// RemoveNode deletes the node and reports whether it existed.
func (d *Doc) RemoveNode(name string) bool {
	m := lookup(d.root(), "nodes")
	return m != nil && deleteKey(m, name)
}

// AddNetwork creates a network; it fails if the name is taken.
func (d *Doc) AddNetwork(name string, fields ...Field) error {
	m, err := d.section("networks")
	if err != nil {
		return err
	}
	if lookup(m, name) != nil {
		return fmt.Errorf("network %s already exists", name)
	}
	n := mapping()
	if err := setFields(n, fields); err != nil {
		return err
	}
	if lookup(n, "members") == nil {
		setKey(n, "members", flowSeq())
	}
	setKey(m, name, n)
	return nil
}

// RemoveNetwork deletes the network and reports whether it existed.
func (d *Doc) RemoveNetwork(name string) bool {
	m := lookup(d.root(), "networks")
	return m != nil && deleteKey(m, name)
}

// SetNetworkFields sets or, for nil values, deletes keys on a network.
func (d *Doc) SetNetworkFields(name string, fields ...Field) error {
	n, err := d.network(name)
	if err != nil {
		return err
	}
	return setFields(n, fields)
}

// Members are written in one of two shapes: a list of names, while no
// member has a setting of its own, or a map of name to setting. wglink
// turns a list into a map when a member first gets a setting, keeping
// every comment, and never turns a map back into a list (CF-25). A
// member's {ip, routes} goes back to its ip when its routes are cleared,
// as long as nothing in the map would be lost.

// SetMember adds node to the network or changes its address spec.
func (d *Doc) SetMember(network, node string, addr AddrSpec) error {
	n, err := d.network(network)
	if err != nil {
		return err
	}
	members := lookup(n, "members")
	if members == nil || isNull(members) {
		members = flowSeq()
		setKey(n, "members", members)
	}
	if members.Kind == yaml.SequenceNode {
		if addr.Kind == AddrAuto {
			for _, c := range members.Content {
				if c.Value == node {
					return nil
				}
			}
			members.Content = append(members.Content, scalar(node))
			return nil
		}
		members = listToMap(n, members)
	}
	if members.Kind != yaml.MappingNode {
		return fmt.Errorf("network %s: members must be a list or a map", network)
	}
	if v := lookup(members, node); v != nil && v.Kind == yaml.MappingNode {
		if lookup(v, "ip") == nil {
			// ip first, as README writes it: {ip: ".10", routes: [...]}.
			v.Content = append([]*yaml.Node{scalar("ip"), addrNode(addr)}, v.Content...)
			return nil
		}
		setKey(v, "ip", addrNode(addr))
		return nil
	}
	setKey(members, node, addrNode(addr))
	return nil
}

// SetMemberRoutes sets the subnets a member routes for the others; none
// clears them. The member's entry grows into {ip, routes}; cleared, it
// becomes its ip again (or auto if nothing is left), unless the map holds
// something that would be lost: a comment inside it, or a block layout a
// person chose.
func (d *Doc) SetMemberRoutes(network, node string, routes []netip.Prefix) error {
	n, err := d.network(network)
	if err != nil {
		return err
	}
	members := lookup(n, "members")
	if members == nil || isNull(members) {
		return fmt.Errorf("%s isn't in network %s", node, network)
	}
	if members.Kind == yaml.SequenceNode {
		if !slices.ContainsFunc(members.Content, func(c *yaml.Node) bool { return c.Value == node }) {
			return fmt.Errorf("%s isn't in network %s", node, network)
		}
		if len(routes) == 0 {
			return nil
		}
		members = listToMap(n, members)
	}
	if members.Kind != yaml.MappingNode {
		return fmt.Errorf("network %s: members must be a list or a map", network)
	}
	v := lookup(members, node)
	if v == nil {
		return fmt.Errorf("%s isn't in network %s", node, network)
	}
	if len(routes) == 0 {
		if v.Kind == yaml.MappingNode {
			deleteKey(v, "routes")
			if one := onlyIP(v); one != nil {
				one.HeadComment, one.LineComment, one.FootComment = v.HeadComment, v.LineComment, v.FootComment
				setValue(members, node, one)
			}
		}
		return nil
	}
	if v.Kind != yaml.MappingNode {
		m := mapping()
		m.Style = yaml.FlowStyle
		m.HeadComment, m.LineComment, m.FootComment = v.HeadComment, v.LineComment, v.FootComment
		if !isNull(v) && v.Value != "auto" {
			// The address moves into the map; its comments stay on the map.
			ip := *v
			ip.HeadComment, ip.LineComment, ip.FootComment = "", "", ""
			setKey(m, "ip", &ip)
		}
		setValue(members, node, m)
		v = m
	}
	list := flowSeq()
	for _, r := range routes {
		list.Content = append(list.Content, scalar(r.String()))
	}
	setKey(v, "routes", list)
	return nil
}

// onlyIP returns what a member's map of settings comes down to once its
// routes are gone: auto when it is empty, its ip when that is all a flow
// map holds and no comment is inside it; nil to keep the map.
func onlyIP(m *yaml.Node) *yaml.Node {
	switch {
	case len(m.Content) == 0:
		return scalar("auto")
	case len(m.Content) != 2 || m.Style&yaml.FlowStyle == 0 || m.Content[0].Value != "ip" || m.Content[1].Kind != yaml.ScalarNode:
		return nil
	}
	for _, n := range m.Content {
		if n.HeadComment != "" || n.LineComment != "" || n.FootComment != "" {
			return nil
		}
	}
	if isNull(m.Content[1]) {
		return scalar("auto")
	}
	ip := *m.Content[1]
	return &ip
}

// addrNode quotes host parts, since a bare .10 would read as a number.
func addrNode(a AddrSpec) *yaml.Node {
	n := scalar(a.String())
	if a.Kind == AddrHost {
		n.Style = yaml.DoubleQuotedStyle
	}
	return n
}

// RemoveMember takes node out of the network and reports whether it was there.
func (d *Doc) RemoveMember(network, node string) bool {
	n, err := d.network(network)
	if err != nil {
		return false
	}
	members := lookup(n, "members")
	if members == nil {
		return false
	}
	switch members.Kind {
	case yaml.SequenceNode:
		for i, c := range members.Content {
			if c.Value == node {
				members.Content = append(members.Content[:i], members.Content[i+1:]...)
				return true
			}
		}
	case yaml.MappingNode:
		return deleteKey(members, node)
	}
	return false
}

// Save validates the document and writes it to path atomically.
func (d *Doc) Save(path string) error {
	_, err := d.Write(path)
	return err
}

// Write is Save, and also returns the content it wrote.
func (d *Doc) Write(path string) ([]byte, error) {
	if _, err := d.Inventory(); err != nil {
		return nil, err
	}
	data, err := d.Bytes()
	if err != nil {
		return nil, err
	}
	if err := atomicfile.Write(path, data, 0o644); err != nil {
		return nil, err
	}
	return data, nil
}

// Template returns the content of a new wglink.yaml.
func Template(pool netip.Prefix, prefix, port int) []byte {
	return fmt.Appendf(nil, `# wglink inventory: the machines wglink manages and the networks between them.
# Edit it by hand or with wglink commands, then run "wglink plan" to preview.
version: 1

defaults:
  pool: %s # automatic subnets come from here
  prefix: %d # size of each automatic subnet
  port: %d # first listen port tried

nodes: {}

networks: {}
`, pool, prefix, port)
}

func (d *Doc) root() *yaml.Node { return d.doc.Content[0] }

// section returns the top-level mapping for key, creating it if needed.
func (d *Doc) section(key string) (*yaml.Node, error) {
	v := lookup(d.root(), key)
	if v == nil || isNull(v) {
		v = mapping()
		setKey(d.root(), key, v)
	}
	if v.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("%s must be a mapping", key)
	}
	v.Style = 0 // entries we add read best as blocks
	return v, nil
}

func (d *Doc) network(name string) (*yaml.Node, error) {
	m := lookup(d.root(), "networks")
	if m == nil {
		return nil, fmt.Errorf("no network named %s", name)
	}
	n := lookup(m, name)
	if n == nil {
		return nil, fmt.Errorf("no network named %s", name)
	}
	if n.Kind != yaml.MappingNode {
		n.Kind, n.Tag, n.Value, n.Content = yaml.MappingNode, "", "", nil
	}
	return n, nil
}

func setFields(m *yaml.Node, fields []Field) error {
	for _, f := range fields {
		if f.Value == nil {
			deleteKey(m, f.Key)
			continue
		}
		v, err := valueNode(f.Value)
		if err != nil {
			return fmt.Errorf("%s: %w", f.Key, err)
		}
		setKey(m, f.Key, v)
	}
	return nil
}

func valueNode(v any) (*yaml.Node, error) {
	var n yaml.Node
	style := yaml.Style(0)
	if f, ok := v.(Flow); ok {
		v, style = f.V, yaml.FlowStyle
	}
	if err := n.Encode(v); err != nil {
		return nil, err
	}
	n.Style |= style
	return &n, nil
}

func mapping() *yaml.Node { return &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"} }

func flowSeq() *yaml.Node {
	return &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Style: yaml.FlowStyle}
}

func scalar(s string) *yaml.Node {
	var n yaml.Node
	n.SetString(s)
	return &n
}

func isNull(n *yaml.Node) bool { return n.Kind == yaml.ScalarNode && n.ShortTag() == "!!null" }

func lookup(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

// setKey replaces key's value, keeping comments, or appends the key.
func setKey(m *yaml.Node, key string, v *yaml.Node) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			old := m.Content[i+1]
			v.LineComment = old.LineComment
			if v.Kind == yaml.MappingNode && old.Kind == yaml.MappingNode {
				v.HeadComment, v.FootComment = old.HeadComment, old.FootComment
			}
			m.Content[i+1] = v
			return
		}
	}
	m.Content = append(m.Content, scalar(key), v)
}

func deleteKey(m *yaml.Node, key string) bool {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			m.Content = append(m.Content[:i], m.Content[i+2:]...)
			return true
		}
	}
	return false
}

// setValue replaces key's value as it is, comments included, and returns
// the key; setKey keeps the old value's comments instead.
func setValue(m *yaml.Node, key string, v *yaml.Node) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			m.Content[i+1] = v
			return m.Content[i]
		}
	}
	k := scalar(key)
	m.Content = append(m.Content, k, v)
	return k
}

// addComment puts comment c after those already in *to.
func addComment(to *string, c string) {
	switch {
	case c == "":
	case *to == "":
		*to = c
	default:
		*to += "\n" + c
	}
}

// listToMap turns network n's list of members into a map of name to
// "auto", in its place, and returns the map. Comments go along: those
// above and below a name to its key, the one after it to its value. The
// list's own go where they read the same: the one after a flow list after
// "members:" (above the first member if that has one already), one above
// the list above the first member, one below it below the last.
func listToMap(n, seq *yaml.Node) *yaml.Node {
	m := mapping()
	m.HeadComment = seq.HeadComment
	for _, c := range seq.Content {
		k, v := scalar(c.Value), scalar("auto")
		k.HeadComment, k.FootComment = c.HeadComment, c.FootComment
		v.LineComment = c.LineComment
		m.Content = append(m.Content, k, v)
	}
	key := setValue(n, "members", m)
	if key.LineComment == "" {
		key.LineComment = seq.LineComment
	} else {
		addComment(&m.HeadComment, seq.LineComment)
	}
	if len(m.Content) > 0 {
		addComment(&m.Content[len(m.Content)-2].FootComment, seq.FootComment)
	} else {
		addComment(&m.HeadComment, seq.FootComment)
	}
	return m
}
