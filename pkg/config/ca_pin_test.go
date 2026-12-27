// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package config

import (
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/ca"
)

// ca.expected-root-spki is checked when the configuration is loaded, so a
// mistyped pin fails the start before any store is opened.
func TestValidate_CAExpectedRootSPKI(t *testing.T) {
	base := func(pin string) Config {
		return Config{
			Protocols: ProtocolsConfig{REST: true},
			Server:    ServerConfig{RESTPort: 8443},
			Logging:   LoggingConfig{Level: "info", Format: "json"},
			TLS:       TLSConfig{Enabled: true, ServerCN: "test-server"},
			Datastore: DatastoreConfig{Path: "/data"},
			Default:   "pkcs8",
			Backends:  BackendsConfig{PKCS8: &PKCS8Config{Enabled: true, Path: "/data/pkcs8"}},
			CA:        &ca.MultiIdentityCAConfig{ExpectedRootSPKI: pin},
		}
	}
	good := strings.Repeat("ab", 32)
	for _, pin := range []string{"", good, strings.ToUpper(good)} {
		cfg := base(pin)
		if err := cfg.Validate(); err != nil {
			t.Errorf("pin %q: Validate() = %v, want nil", pin, err)
		}
	}
	for _, pin := range []string{"ab", strings.Repeat("zz", 32), good + "ab"} {
		cfg := base(pin)
		if err := cfg.Validate(); err == nil {
			t.Errorf("pin %q: Validate() = nil, want an error", pin)
		}
	}
}
