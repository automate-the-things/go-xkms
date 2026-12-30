package commands

import (
	"slices"
	"testing"
)

// TestKeyRotateAll_NeverRunsOnSharedTenant: "key rotate-all" advances every
// key of the caller's own tenant and takes no --tenant flag, so the matrix
// must never run it as the fixture's system principal. Until the fixture can
// sign in as a principal of a disposable tenant, the cell is a named skip on
// every transport, and it passes no flag the CLI does not accept.
func TestKeyRotateAll_NeverRunsOnSharedTenant(t *testing.T) {
	all := AllCommands()
	i := slices.IndexFunc(all, func(d CommandDefinition) bool { return d.Name == "key-rotate-all" })
	if i < 0 {
		t.Fatal("no key-rotate-all definition")
	}
	def := all[i]
	for _, a := range append(slices.Clone(def.RequiredArgs), def.OptionalArgs...) {
		if a.Flag == "tenant" {
			t.Errorf("key-rotate-all passes --tenant, which xkmsctl key rotate-all does not accept")
		}
	}
	for _, p := range append(slices.Clone(serverCellTransports), ProtocolEmbedded) {
		r, skip := MatrixSkipReason(def, p, nil)
		if !skip || r == "" {
			t.Errorf("(key, %s) key-rotate-all runs on the shared tenant", p)
		}
		if p != ProtocolEmbedded && r != ReasonRotateAllNeedsTenantPrincipal {
			t.Errorf("(key, %s) key-rotate-all skip reason %q, want %q", p, r, ReasonRotateAllNeedsTenantPrincipal)
		}
	}
}
