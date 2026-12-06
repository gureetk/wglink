//go:build !ui

package cli

import (
	"errors"
	"fmt"
	"regexp"

	"github.com/spf13/cobra"
)

// newUICmd is "wglink ui" in the default build, which leaves the dashboard
// and the modules only it needs out of the binary (CF-33): it says where
// to get the wglink-ui build, which has it, and fails. ui.go is the
// dashboard's command, built with the ui tag.
func (a *app) newUICmd() *cobra.Command {
	return &cobra.Command{
		Use:     "ui",
		Aliases: []string{"tui"},
		Short:   "Watch your networks from a dashboard (in the wglink-ui build)",
		Long:    "The dashboard isn't in this build of wglink: " + uiElsewhere(a.root.Version),
		GroupID: "run",
		// The dashboard's flags and anything else get the same answer.
		DisableFlagParsing: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			for _, arg := range args {
				if arg == "-h" || arg == "--help" {
					return cmd.Help()
				}
			}
			return errors.New("this build of wglink has no dashboard: " + uiElsewhere(cmd.Root().Version))
		},
	}
}

// releaseVersion matches the versions releases have.
var releaseVersion = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`)

// uiElsewhere says where to get the wglink-ui build: the release this
// wglink comes from, or for any other build the latest.
func uiElsewhere(version string) string {
	release, at := "releases/latest", "latest"
	if releaseVersion.MatchString(version) {
		release, at = "releases/tag/"+version, version
	}
	return fmt.Sprintf(`"wglink ui" is in the wglink-ui build.
Get its package or archive, which replaces this wglink, from
  https://github.com/gureetk/wglink/%s
or build it with Go 1.26 or newer:
  go install -tags ui github.com/gureetk/wglink/cmd/wglink@%s
"wglink status" checks the same links without it.`, release, at)
}
