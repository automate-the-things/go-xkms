package main

import (
	"slices"
	"testing"

	"github.com/jeremyhahn/go-xkms/test/integration/api/commands"
)

// TestMatrixInventoryCoversRegisteredCommands: the CLI protocol matrix
// (docs/SPEC.md:80) gives every command family a run or a named skip on
// every transport. Its family list is checked against the commands xkmsctl
// really registers, not against the matrix's own definitions, so a family
// missing from both (ssh, pkcs11) cannot drop out silently (Codex P1, PR
// #2324 round 9).
func TestMatrixInventoryCoversRegisteredCommands(t *testing.T) {
	families := commands.CommandFamilies()
	// Each top-level command maps to the families of the definitions that
	// invoke it.
	covered := map[string][]commands.CommandCategory{}
	for _, def := range commands.AllCommands() {
		if len(def.Command) > 0 {
			covered[def.Command[0]] = append(covered[def.Command[0]], def.Category)
		}
	}
	for _, c := range rootCmd.Commands() {
		name := c.Name()
		if c.Hidden || name == "help" || name == "completion" {
			continue
		}
		cats, ok := covered[name]
		if !ok {
			t.Errorf("xkmsctl registers %q, and no matrix definition invokes it", name)
			continue
		}
		for _, cat := range cats {
			if !slices.Contains(families, cat) {
				t.Errorf("xkmsctl %q is defined under family %q, which commands.CommandFamilies omits", name, cat)
			}
		}
	}
}
