//go:build ui

package cli

// The dashboard opens the inventory, then checks for a terminal. The
// default build's "wglink ui" reads no inventory (CF-33).
func init() { cf26Commands = append(cf26Commands, []string{"ui"}) }
