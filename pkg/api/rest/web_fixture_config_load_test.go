package rest

import (
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/config"
)

// The browser suites' xkmsd configs must pass config.Load, as xkmsd init loads them before the server starts.
func TestWebFixtureConfigsLoad(t *testing.T) {
	for _, path := range []string{
		"../../../test/integration/web/config.yaml",
		"../../../test/integration/web/config-node.yaml",
	} {
		t.Run(path, func(t *testing.T) {
			if _, err := config.Load(path); err != nil {
				t.Fatalf("config.Load(%s) = %v, want nil", path, err)
			}
		})
	}
}
