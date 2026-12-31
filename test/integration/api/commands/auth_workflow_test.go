package commands

import (
	"slices"
	"testing"
)

// TestAuthCommandsRunInWorkflowOnQRDBControlTransports pins the auth cell:
// every auth verb runs, in order, in the auth workflow test on the
// transports that serve the auth-factor service (unix and gRPC), and every
// other transport skips it with the named control-plane reason rather than
// a missing-fixture skip.
func TestAuthCommandsRunInWorkflowOnQRDBControlTransports(t *testing.T) {
	tags := []string{"integration"}
	var names []string
	for _, cmd := range CommandsByCategory(CategoryAuth) {
		names = append(names, cmd.Name)
		if cmd.Workflow != "TestCLIAuthMatrix" {
			t.Errorf("%s: Workflow = %q, want TestCLIAuthMatrix", cmd.Name, cmd.Workflow)
		}
		for _, p := range []ProtocolType{ProtocolUnix, ProtocolGRPC} {
			if reason, skip := MatrixSkipReason(cmd, p, tags); skip {
				t.Errorf("%s on %s skipped: %s", cmd.Name, p, reason)
			}
		}
		for _, p := range []ProtocolType{ProtocolREST, ProtocolQUIC, ProtocolMCP, ProtocolEmbedded} {
			reason, skip := MatrixSkipReason(cmd, p, tags)
			if !skip || reason != ReasonQRDBControlPlane {
				t.Errorf("%s on %s: skip=%t reason=%q, want %q", cmd.Name, p, skip, reason, ReasonQRDBControlPlane)
			}
		}
	}
	// add binds the factor every later verb reads, rotates, relabels, logs
	// in with and finally removes.
	want := []string{"auth-factor-add", "auth-factor-list", "auth-factor-rotate",
		"auth-factor-relabel", "auth-login", "auth-factor-remove"}
	if !slices.Equal(names, want) {
		t.Errorf("auth workflow order = %v, want %v", names, want)
	}
	for _, p := range []ProtocolType{ProtocolUnix, ProtocolGRPC} {
		if cell := MatrixCellFor(CategoryAuth, p, tags); cell.Runs != len(want) {
			t.Errorf("auth cell on %s runs %d commands, want %d (%s)", p, cell.Runs, len(want), cell.Reason)
		}
	}
}
