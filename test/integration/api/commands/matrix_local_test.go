package commands

import "testing"

// TestMatrixSkipReason_LocalCommandsOnlyOnEmbedded: a RequiresLocal command
// always runs with --transport embedded, so a pass on a remote cell (frost
// list on MCP) is embedded coverage counted as remote. Such commands run on
// the embedded cell and skip every other cell with a named reason (Codex P1,
// PR #2324 round 9).
func TestMatrixSkipReason_LocalCommandsOnlyOnEmbedded(t *testing.T) {
	tags := []string{"frost", "fido2"}
	seen := 0
	for _, def := range AllCommands() {
		if !def.RequiresLocal || def.Skip != "" || def.Unsupported != "" {
			continue
		}
		seen++
		for _, p := range AllProtocols() {
			reason, skip := MatrixSkipReason(def, p, tags)
			if p == ProtocolEmbedded {
				continue
			}
			if !skip || reason == "" {
				t.Errorf("(%s, %s) RequiresLocal command runs on a remote cell (skip=%v reason=%q)", def.Name, p, skip, reason)
			}
		}
	}
	if seen == 0 {
		t.Fatal("no RequiresLocal command to check")
	}

	frostList := CommandDefinition{Name: "frost-list", RequiresLocal: true}
	if _, skip := MatrixSkipReason(frostList, ProtocolMCP, nil); !skip {
		t.Error("frost-list counts as MCP coverage")
	}
	if r, skip := MatrixSkipReason(frostList, ProtocolEmbedded, nil); skip {
		t.Errorf("frost-list skipped on embedded: %s", r)
	}
}
