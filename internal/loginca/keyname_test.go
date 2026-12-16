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
	// Some backends (Azure Key Vault) name keys case-insensitively.
	for _, name := range []string{"QRDB-LOGIN-CA", "QRDB-LOGIN-CA-acme", "Qrdb-Login-Ca-acme"} {
		if !IsKeyName(name) {
			t.Errorf("IsKeyName(%q) = false, want the name reserved in any case", name)
		}
	}
	for _, name := range []string{"QRDB-LOGIN-CACHE", "qrdb-login-cache", "qrdb-login", "app", "", "x-" + KeyCN} {
		if IsKeyName(name) {
			t.Errorf("IsKeyName(%q) = true, want a name outside the prefix free", name)
		}
	}
}
