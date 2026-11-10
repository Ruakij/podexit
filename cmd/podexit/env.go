// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"flag"
	"fmt"
	"strings"
)

// envName is the environment variable for a flag: -tunnel-driver is TUNNEL_DRIVER.
func envName(flagName string) string {
	return strings.ToUpper(strings.ReplaceAll(flagName, "-", "_"))
}

// defaulter is implemented by repeatable flags. The value of an environment
// variable counts as a default, so the first flag on the command line replaces it
// instead of adding to it.
type defaulter interface{ MarkDefault() }

// applyEnv sets every flag of fs from its environment variable, if present, and
// names that variable in the help. Called before parsing, so a command-line flag
// still wins over the environment, which wins over the default.
func applyEnv(fs *flag.FlagSet, lookup func(string) (string, bool)) error {
	var err error
	fs.VisitAll(func(f *flag.Flag) {
		name := envName(f.Name)
		f.Usage += " [$" + name + "]"
		v, ok := lookup(name)
		if !ok || err != nil {
			return
		}
		if setErr := f.Value.Set(v); setErr != nil {
			err = fmt.Errorf("invalid $%s %q: %w", name, v, setErr)
			return
		}
		if d, ok := f.Value.(defaulter); ok {
			d.MarkDefault()
		}
	})
	return err
}
