package tenantca

import "testing"

func TestIsKeyName(t *testing.T) {
	for name, want := range map[string]bool{
		"tenant-ca-acme-root": true,
		"TENANT-CA-acme-int":  true,
		"tenant-ca-":          false,
		"tenant-ca":           false,
		"my-tenant-ca-notes":  false,
		"qrdb-login-ca":       false,
		"":                    false,
	} {
		if got := IsKeyName(name); got != want {
			t.Errorf("IsKeyName(%q) = %v, want %v", name, got, want)
		}
	}
}
