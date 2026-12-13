package loginca

import "testing"

// The login CA key name and its "-" prefix are reserved in every process:
// no factory has to run, and nothing a process does releases them.
func TestIsKeyName_ReservedUnconditionally(t *testing.T) {
	for _, name := range []string{KeyCN, KeyCN + "-acme", KeyCN + "-"} {
		if !IsKeyName(name) {
			t.Errorf("IsKeyName(%q) = false, want the name reserved", name)
		}
	}
	for _, name := range []string{"qrdb-login-cache", "qrdb-login", "app", "", "x-" + KeyCN} {
		if IsKeyName(name) {
			t.Errorf("IsKeyName(%q) = true, want a name outside the prefix free", name)
		}
	}
}
