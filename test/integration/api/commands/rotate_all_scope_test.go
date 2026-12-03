package commands

import (
	"slices"
	"testing"
)

// TestKeyRotateAll_ScopedToDisposableTenant: "key rotate-all" advances every
// key of a tenant, so the matrix must never run it against the caller's own
// (system) tenant on a shared endpoint. It names the disposable tenant that
// tenant-create made earlier in the same pass, and runs before tenant-delete
// removes it.
func TestKeyRotateAll_ScopedToDisposableTenant(t *testing.T) {
	all := AllCommands()
	idx := func(name string) int {
		return slices.IndexFunc(all, func(d CommandDefinition) bool { return d.Name == name })
	}
	rotate, create, del := idx("key-rotate-all"), idx("tenant-create"), idx("tenant-delete")
	if rotate < 0 || create < 0 || del < 0 {
		t.Fatalf("missing definitions: key-rotate-all=%d tenant-create=%d tenant-delete=%d", rotate, create, del)
	}
	tenantID := ""
	for _, a := range all[create].RequiredArgs {
		if a.Flag == "id" {
			tenantID = a.Value
		}
	}
	def := all[rotate]
	scoped := false
	for _, a := range def.RequiredArgs {
		if a.Flag == "tenant" && a.Value != "" && a.Value == tenantID {
			scoped = true
		}
	}
	if !scoped {
		t.Errorf("key-rotate-all args %+v do not name the disposable tenant %q", def.RequiredArgs, tenantID)
	}
	if !slices.Contains(def.SetupSteps, "tenant-create") {
		t.Errorf("key-rotate-all setup %v does not create its tenant", def.SetupSteps)
	}
	if !(create < rotate && rotate < del) {
		t.Errorf("order tenant-create=%d key-rotate-all=%d tenant-delete=%d; rotate must run between them", create, rotate, del)
	}
}
